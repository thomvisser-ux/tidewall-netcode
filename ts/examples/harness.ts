import { ProtocolError } from '../src/core/bytes.ts';
import { fnv1a32 } from '../src/core/hash.ts';
import { LockstepClient } from '../src/lockstep/client.ts';
import { LockstepServer, hashState } from '../src/lockstep/server.ts';
import { NetClient } from '../src/net/client.ts';
import { NetServer, type ConnId } from '../src/net/server.ts';
import type { MessageLink } from '../src/core/types.ts';
import { SimNetwork, linkStreamSeed, type LinkConditions, type StreamMode } from '../src/net/simulated.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { ReplicationClient } from '../src/replication/client.ts';
import { ReplicationServer } from '../src/replication/server.ts';
import type { EntityState } from '../src/replication/snapshot.ts';
import { randomKey } from '../src/security/crypto.ts';
import { osEntropy } from '../src/security/entropy.ts';
import { SeededTestEntropy, TestEntropyError, issueConnectTokenForTest, testKey } from '../src/security/test-seam.ts';
import { issueConnectToken, type IssueTokenOptions } from '../src/security/token.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput, type ArenaState } from './arena-lockstep.ts';
import { ArenaGame, arenaSchema, avatarPredictor, type ArenaGameOptions } from './arena-replicated.ts';

/**
 * Wires the full production stack (tokens → handshake → AEAD → reliability → model) onto a
 * deterministic simulated network. Shared by the tests and the demo.
 */

export const PROTOCOL_ID = 0x4d500001;
export const SERVER_ADDRESS = 'server:40000';
/** The server's configured public address: opaque bytes that every token's address must equal. */
export const SERVER_PUBLIC_ADDRESS = new TextEncoder().encode(SERVER_ADDRESS);

/**
 * The non-link streams' kinds (docs/m2/CONTRACTS.md C16 › Streams): the byte values are part of
 * the layout, shared with Rust's netcore_dst::StreamKind.
 */
export const StreamKind = { Clock: 0, ProtocolEntropy: 1, PolicyEntropy: 2, TokenKeys: 3, Driver: 4 } as const;
export type StreamKind = (typeof StreamKind)[keyof typeof StreamKind];

/**
 * The seed of `node`'s stream of kind `kind` (C16, M2PREP-C3): fnv1a32(u32le(seed) ‖
 * u32le(0xFFFFFFFF) ‖ u8 kind ‖ u32le(len node) ‖ node), the node name as UTF-8. Bytes 4..8 of a
 * SimNetwork link encoding hold a name length, never 0xFFFFFFFF, so no non-link stream's encoding
 * equals a link stream's. The same function as Rust's netcore_dst::stream_seed.
 */
export function streamSeed(seed: number, kind: StreamKind, node: string): number {
  // DataView.setUint32 and a Uint8Array store wrap out-of-range values (-1 as 0xFFFFFFFF), which
  // would alias two runs' streams: refuse instead (review G).
  if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff) throw new TestEntropyError('invalid_seed', `seed ${String(seed)} is not a u32`);
  if (!Object.values(StreamKind).includes(kind)) throw new TestEntropyError('invalid_stream_kind', `stream kind ${String(kind)} is not in C16's layout`);
  const name = new TextEncoder().encode(node);
  const bytes = new Uint8Array(13 + name.length);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, seed, true);
  view.setUint32(4, 0xffffffff, true);
  bytes[8] = kind;
  view.setUint32(9, name.length, true);
  bytes.set(name, 13);
  return fnv1a32(bytes);
}

/** Why the harness refused a roster. stream_collision: see checkStreams. */
export type StackErrorCode = 'stream_collision';

/** A refused stack or client; nothing was created. */
export class StackError extends Error {
  override name = 'StackError';
  readonly code: StackErrorCode;

  constructor(code: StackErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/**
 * Refuses a roster in which any non-link stream's seed (streamSeed, every kind of every node)
 * equals another stream's seed, link streams included (SimNetwork's linkStreamSeed over every
 * ordered pair): such a run would be silently correlated. Two link streams that collide are
 * allowed, as in SimNetwork. This is Rust netcore-dst's StreamCollision rule (C16 › Collisions).
 */
export function checkStreams(seed: number, addresses: readonly string[]): void {
  const kinds = Object.values(StreamKind);
  const nonLink = new Map<number, string>();
  for (const node of addresses) {
    for (const kind of kinds) {
      const s = streamSeed(seed, kind, node);
      const other = nonLink.get(s);
      if (other !== undefined) throw new StackError('stream_collision', `seed ${seed}: stream ${kind} of ${node} and ${other} share ${s}`);
      nonLink.set(s, `stream ${kind} of ${node}`);
    }
  }
  for (const a of addresses) {
    for (const b of addresses) {
      if (a === b) continue;
      const s = linkStreamSeed(seed, a, b);
      const other = nonLink.get(s);
      if (other !== undefined) throw new StackError('stream_collision', `seed ${seed}: link ${a} -> ${b} and ${other} share ${s}`);
    }
  }
}

/**
 * Where the stack's keys, tokens and endpoint entropy come from. 'seeded' (the default): every
 * one from its own SeededTestEntropy stream of the run seed, so one seed gives byte-identical
 * runs (M2PREP-P3). 'os': node:crypto, as production; only the replay test's control uses it.
 */
export type StackEntropy = 'seeded' | 'os';

export interface SimStack {
  net: SimNetwork;
  seed: number;
  entropy: StackEntropy;
  /** The issuer's TokenKeys stream: the server key, then every token's nonce and keys ('seeded' only). */
  tokens: SeededTestEntropy | undefined;
  serverKey: Uint8Array;
  server: NetServer;
  clients: NetClient[];
  addresses: string[];
  tap: SocketTap;
}

/**
 * Wraps every socket the stack creates, server's included, before anything uses it: a read-only
 * recorder for tests (the SPEC §5 R2 projection's packet times), or a planted fault in a control.
 */
export type SocketTap = (address: string, socket: DatagramSocket, now: () => number) => DatagramSocket;

export interface StackOptions {
  /** SimNetwork's random streams; default per directed link. */
  streams?: StreamMode;
  tap?: SocketTap;
  /** Default 'seeded'. */
  entropy?: StackEntropy;
}

export function createStack(seed: number, o: StackOptions = {}): SimStack {
  const net = new SimNetwork(seed, undefined, o.streams === undefined ? {} : { streams: o.streams });
  const tap = o.tap ?? ((_address: string, socket: DatagramSocket) => socket);
  const entropy = o.entropy ?? 'seeded';
  if (entropy !== 'seeded' && entropy !== 'os') throw new Error(`unknown stack entropy ${String(entropy)}`);
  // No check here: the server alone has no link, and an exhaustive search of all 2^32 seeds
  // finds no two of SERVER_ADDRESS's five non-link streams sharing a seed, so a check could never
  // refuse. Every client's roster check (addNetClient) includes the server.
  const seeded = (kind: StreamKind, node: string) => new SeededTestEntropy(streamSeed(seed, kind, node));
  const tokens = entropy === 'seeded' ? seeded(StreamKind.TokenKeys, SERVER_ADDRESS) : undefined;
  const serverKey = tokens === undefined ? randomKey() : testKey(tokens);
  const server = new NetServer({
    socket: tap(SERVER_ADDRESS, net.createSocket(SERVER_ADDRESS), () => net.now),
    protocolId: PROTOCOL_ID,
    serverKey,
    protocolEntropy: entropy === 'seeded' ? seeded(StreamKind.ProtocolEntropy, SERVER_ADDRESS) : osEntropy,
    policyEntropy: entropy === 'seeded' ? seeded(StreamKind.PolicyEntropy, SERVER_ADDRESS) : osEntropy,
    now: () => net.now,
    // The simulated network's clock doubles as Unix time: tokens are issued against it too.
    unixNow: () => net.now,
    publicAddress: SERVER_PUBLIC_ADDRESS,
  });
  return { net, seed, entropy, tokens, serverKey, server, clients: [], addresses: [], tap };
}

export function addNetClient(stack: SimStack, link: Partial<LinkConditions>): NetClient {
  const index = stack.clients.length;
  const address = `client${index}:5000`;
  // Before anything is drawn or created, so a refused client changes nothing.
  if (stack.entropy === 'seeded') checkStreams(stack.seed, [SERVER_ADDRESS, ...stack.addresses, address]);
  const issue: IssueTokenOptions = {
    protocolId: PROTOCOL_ID,
    serverKey: stack.serverKey,
    clientId: index + 1,
    address: SERVER_PUBLIC_ADDRESS,
    nowMs: stack.net.now,
    ttlSeconds: 30, // the default maxTtl (30 s); a longer lifetime is refused at ConnectRequest step 3
  };
  const token = stack.tokens === undefined ? issueConnectToken(issue) : issueConnectTokenForTest(issue, stack.tokens);
  const protocolEntropy = stack.entropy === 'seeded' ? new SeededTestEntropy(streamSeed(stack.seed, StreamKind.ProtocolEntropy, address)) : osEntropy;
  const socket = stack.tap(address, stack.net.createSocket(address, link), () => stack.net.now);
  const client = new NetClient({ socket, token, now: () => stack.net.now, serverAddress: SERVER_ADDRESS, protocolEntropy });
  stack.clients.push(client);
  stack.addresses.push(address);
  client.connect();
  return client;
}

/** Game-layer ProtocolErrors disconnect the offender instead of crashing the process. */
function guarded(fn: () => void, onViolation: () => void): void {
  try {
    fn();
  } catch (e) {
    if (e instanceof ProtocolError) onViolation();
    else throw e;
  }
}

/** A model server keyed by player: the clientId, which the connect event names before any message. */
interface ModelServer {
  join(clientId: number, link: MessageLink): unknown;
  leave(clientId: number): void;
  receive(clientId: number, payload: Uint8Array): void;
}

/** Wires a model server to the net server, mapping each connection handle to its clientId. */
function wireModel(stack: SimStack, model: ModelServer): void {
  const players = new Map<ConnId, number>();
  stack.server.onConnect = (conn, clientId) => {
    players.set(conn, clientId);
    model.join(clientId, stack.server.link(conn));
  };
  stack.server.onClose = (conn) => {
    const clientId = players.get(conn);
    players.delete(conn);
    if (clientId !== undefined) model.leave(clientId);
  };
  stack.server.onMessage = (conn, payload) => {
    const clientId = players.get(conn);
    // C7 orders a connection's connect event before any of its messages.
    if (clientId === undefined) throw new Error(`message on connection ${conn} before its connect event`);
    guarded(
      () => model.receive(clientId, payload),
      () => stack.server.disconnect(conn),
    );
  };
}

// ---------------------------------------------------------------- lockstep

export interface LockstepMatch {
  stack: SimStack;
  server: LockstepServer<ArenaState, ArenaInput>;
  clients: LockstepClient<ArenaState, ArenaInput>[];
  /** Authoritative state hash after every committed tick. */
  serverHashes: Map<number, number>;
}

export function createLockstepMatch(
  o: {
    seed: number;
    links: Partial<LinkConditions>[];
    tickRate?: number;
    playerCount?: number;
    onInputCommitted?: (clientId: number, inputTick: number, commitTick: number) => void;
  } & StackOptions,
): LockstepMatch {
  const stack = createStack(o.seed, o);
  const serverHashes = new Map<number, number>();
  const serverSim = {
    ...arenaSim,
    step(s: ArenaState, inputs: readonly ArenaInput[], tick: number) {
      arenaSim.step(s, inputs, tick);
      serverHashes.set(tick, hashState(arenaSim, s));
    },
  };
  const server = new LockstepServer({
    sim: serverSim,
    playerCount: o.playerCount ?? o.links.length,
    tickRate: o.tickRate ?? 30,
    seed: o.seed,
    now: () => stack.net.now,
    ...(o.onInputCommitted !== undefined ? { onInputCommitted: o.onInputCommitted } : {}),
  });
  wireModel(stack, server);
  const match: LockstepMatch = { stack, server, clients: [], serverHashes };
  for (const link of o.links) addLockstepClient(match, link);
  return match;
}

export function addLockstepClient(m: LockstepMatch, link: Partial<LinkConditions>): LockstepClient<ArenaState, ArenaInput> {
  const nc = addNetClient(m.stack, link);
  const lc = new LockstepClient({ sim: arenaSim, link: nc, linkStats: () => nc.stats });
  nc.onMessage = (payload) => guarded(() => lc.receive(payload, m.stack.net.now), () => nc.disconnect());
  m.clients.push(lc);
  return lc;
}

export function runLockstep(m: LockstepMatch, ms: number, stepMs = 5): void {
  const { net } = m.stack;
  for (let elapsed = 0; elapsed < ms; elapsed += stepMs) {
    net.advance(stepMs);
    const now = net.now;
    m.server.update(now);
    for (const lc of m.clients) lc.update(now, () => botInput(lc.slot, lc.localTick + 1));
    m.stack.server.update(now);
    for (const c of m.stack.clients) c.update(now);
  }
}

// ------------------------------------------------------------- replication

export interface ReplicationMatch {
  stack: SimStack;
  game: ArenaGame;
  server: ReplicationServer<ArenaInput>;
  clients: ReplicationClient<ArenaInput, Int32Array>[];
  /** Authoritative world at every snapshot tick. */
  serverWorlds: Map<number, Map<number, EntityState>>;
}

export function createReplicationMatch(o: {
  seed: number;
  links: Partial<LinkConditions>[];
  game?: ArenaGameOptions;
  tickRate?: number;
  snapshotEveryTicks?: number;
  maxSnapshotBytes?: number;
  onInputProcessed?: (clientId: number, seq: number, tick: number) => void;
} & StackOptions): ReplicationMatch {
  const stack = createStack(o.seed, o);
  const game = new ArenaGame(o.game);
  const snapshotEveryTicks = o.snapshotEveryTicks ?? 2;
  const serverWorlds = new Map<number, Map<number, EntityState>>();
  const step = game.step.bind(game);
  game.step = (tick) => {
    step(tick);
    if (tick % snapshotEveryTicks === 0) {
      serverWorlds.set(tick, new Map([...game.entities()].map(([id, e]) => [id, { type: e.type, fields: e.fields.slice() }])));
    }
  };
  const server = new ReplicationServer({
    game,
    now: () => stack.net.now,
    tickRate: o.tickRate ?? 60,
    snapshotEveryTicks,
    ...(o.maxSnapshotBytes !== undefined ? { maxSnapshotBytes: o.maxSnapshotBytes } : {}),
    ...(o.onInputProcessed !== undefined ? { onInputProcessed: o.onInputProcessed } : {}),
  });
  wireModel(stack, server);

  const match: ReplicationMatch = { stack, game, server, clients: [], serverWorlds };
  for (const link of o.links) {
    const nc = addNetClient(stack, link);
    const clientId = stack.clients.length;
    const rc = new ReplicationClient<ArenaInput, Int32Array>({ schema: arenaSchema, input: arenaInputCodec, link: nc, predictor: avatarPredictor(clientId) });
    nc.onMessage = (payload) => guarded(() => rc.receive(payload, stack.net.now), () => nc.disconnect());
    match.clients.push(rc);
  }
  return match;
}

export function runReplication(
  m: ReplicationMatch,
  ms: number,
  input: (clientIndex: number, tick: number) => ArenaInput = botInput,
  stepMs = 4,
): void {
  const { net } = m.stack;
  let frame = 0;
  for (let elapsed = 0; elapsed < ms; elapsed += stepMs) {
    net.advance(stepMs);
    const now = net.now;
    m.server.update(now);
    frame++;
    m.clients.forEach((rc, i) => {
      rc.update(now, () => input(i, frame));
      rc.render(now);
    });
    m.stack.server.update(now);
    for (const c of m.stack.clients) c.update(now);
  }
}
