import { ByteWriter, ProtocolError } from '../core/bytes.ts';
import { NetClient, type ClientCanonicalState } from '../net/client.ts';
import { PacketType, type Disposition } from '../net/packet.ts';
import { ReliableCore, WriteError, type CoreInitialState } from '../net/reliable.ts';
import { NetServer, type CanonicalAddress } from '../net/server.ts';
import type { DatagramSocket } from '../net/transport.ts';
import { COUNTER_LIMIT, ReplayWindow, seal } from '../security/crypto.ts';
import { ByteStreamEntropy, EntropyError } from '../security/entropy.ts';
import { encodeTokenPlaintext, sealToken, type ConnectToken } from '../security/token.ts';

/**
 * The one TypeScript trace engine (CONTRACTS C9 0x0C–0x0E, WP-T 10). Each function takes a parsed
 * trace and returns structured results, running the code the reference ships: the replay window,
 * the reliable core, and NetServer and NetClient under the C7 reference policy. The vector
 * generator (WP7) calls it from C8 JSON and the oracle (WP8) from binary payloads, so neither keeps
 * a copy. A trace outside its target's domain throws ProtocolError, which both report as a reject;
 * a harness failure (a Data transmit under the null scheduler) throws TraceHarnessError, which the
 * oracle reports as oracle_error.
 */

/** A harness failure: the engine itself is mis-wired. Never a reject. */
export class TraceHarnessError extends Error {
  override name = 'TraceHarnessError';
}

const PROTOCOL_ID = 0x4d500001;
/** The pinned test token key: byte i is i (C9). Test data, never a deployment key. */
export const PINNED_TOKEN_KEY = new Uint8Array(32).map((_, i) => i);
/** The one counter limit (security/crypto.ts), as a bigint for judging u64 counters exactly. */
const COUNTER_LIMIT_U64 = BigInt(COUNTER_LIMIT);

function domain(ok: boolean, what: string): void {
  if (!ok) throw new ProtocolError(`trace outside its domain: ${what}`);
}

const isInt = (v: number, lo: number, hi: number): boolean => Number.isSafeInteger(v) && v >= lo && v <= hi;

// ------------------------------------------------------------------ 0x0C replay ops

export interface ReplayOp {
  op: 'check' | 'commit';
  /** Any u64; a counter at or above 2^53 is judged before it is converted. */
  counter: bigint;
}

/** C9 0x0C: the ops run in order on one fresh window; one bool per op. */
export function runReplayOps(ops: readonly ReplayOp[]): boolean[] {
  const w = new ReplayWindow();
  return ops.map(({ op, counter }) => {
    domain(counter >= 0n && counter < 2n ** 64n, `counter ${counter} is not a u64`);
    if (counter >= COUNTER_LIMIT_U64) return false;
    return op === 'check' ? w.check(Number(counter)) : w.commit(Number(counter));
  });
}

// ------------------------------------------------------------------ 0x0D receiver traces

export interface ReceiverTrace {
  /** The receive direction's maximum, at most 2^20. */
  maxMessage: number;
  init?: CoreInitialState;
  events: readonly ({ event: 'tx'; count: number } | { event: 'rx'; plaintext: Uint8Array })[];
}

export type ReceiverResult =
  | { code: 'tx_ok' }
  | { code: 'tx_fatal' }
  | {
      code: 'accept' | 'ignore_after_auth';
      deliveries: { kind: 'unreliable' | 'reliable'; bytes: Uint8Array }[];
      /** Local seqs newly acknowledged among the 256 most recently sent (RX2), ascending. */
      acknowledged: number[];
      ack: number;
      ackBits: number;
    }
  | { code: 'fatal' };

/**
 * C9 0x0D: drives the reliable core directly with the target's fixed body limit (1167), fragment
 * window (1024) and send history (256). A tx writes count packets with empty plans, and its FATAL
 * is the S2 SendLimit; an rx is receive. Results stop after the first FATAL.
 */
export function runReceiverTrace(t: ReceiverTrace): ReceiverResult[] {
  domain(isInt(t.maxMessage, 0, 2 ** 20), `maxMessage ${t.maxMessage}`);
  let sends = t.init?.n ?? 0;
  for (const e of t.events) {
    if (e.event === 'tx') {
      domain(isInt(e.count, 1, 0xffff), `tx count ${e.count}`);
      sends += e.count;
    }
  }
  domain(sends < 2 ** 53, 'n plus every tx count reaches 2^53');
  const config = { maxReceiveMessage: t.maxMessage, sendHistory: 256 };
  const core = t.init === undefined ? new ReliableCore(config) : ReliableCore.fromInitialState(config, t.init);
  const results: ReceiverResult[] = [];
  for (const e of t.events) {
    if (e.event === 'tx') {
      try {
        for (let i = 0; i < e.count; i++) core.writePacket({ fragmentIds: [], tickets: [] });
      } catch (err) {
        if (err instanceof WriteError && err.code === 'send_limit') {
          results.push({ code: 'tx_fatal' });
          return results;
        }
        throw err;
      }
      results.push({ code: 'tx_ok' });
      continue;
    }
    const r = core.receive(e.plaintext);
    if (r.disposition === 'fatal') {
      results.push({ code: 'fatal' });
      return results;
    }
    const { ack, ackBits } = core.ackState();
    if (r.disposition === 'ignore_after_auth') {
      results.push({ code: 'ignore_after_auth', deliveries: [], acknowledged: [], ack, ackBits });
      continue;
    }
    results.push({
      code: 'accept',
      deliveries: r.deliveries.map((d) => ({ kind: d.reliable ? 'reliable' : 'unreliable', bytes: d.bytes })),
      acknowledged: r.acknowledged,
      ack,
      ackBits,
    });
  }
  return results;
}

// ------------------------------------------------------------------ 0x0E connection traces

export interface ConnTraceToken {
  clientId: number;
  expiresAt: number;
  nonce: Uint8Array;
  address: Uint8Array;
  c2sKey: Uint8Array;
  s2cKey: Uint8Array;
  userData: Uint8Array;
  /** Client j's protocol entropy stream: 8 bytes. */
  clientEntropy: Uint8Array;
}

export type ConnChoice =
  | { choice: 'deliver' }
  | { choice: 'replay'; index: number }
  | { choice: 'corrupt'; index: number; offset: number; xor: number }
  | { choice: 'seal'; type: number; counter: bigint; token: number; key: 'c2s' | 's2c'; plaintext: Uint8Array }
  | { choice: 'disconnect'; token: number }
  | { choice: 'raw'; bytes: Uint8Array };

/** target 0 is the server and 1 + j client j; source is a harness address 0..3; unix only for the server. */
export type ConnTraceEvent = { target: number; source: number; unix?: number } & ConnChoice;

export interface ConnTrace {
  maxTtl: number;
  publicAddress: Uint8Array;
  maxC2S: number;
  tokens: readonly ConnTraceToken[];
  /** The server's protocol stream: 24 bytes per header token. */
  serverEntropy: Uint8Array;
  events: readonly ConnTraceEvent[];
}

export interface ConnTransmit {
  /** 0 the server, 1 + j client j. */
  sender: number;
  /** A harness address 0..3. */
  destination: number;
  datagram: Uint8Array;
}

export type ConnCode = Disposition | 'no_datagram' | 'entropy_refused';

export interface ConnTraceResult {
  code: ConnCode;
  server: {
    tokenTime: number;
    /** Harness addresses 0–3, in order. */
    addresses: CanonicalAddress[];
    usedTokens: { nonce: Uint8Array; source: number; expiresAt: number }[];
  };
  clients: { phase: Exclude<ClientCanonicalState['phase'], 'idle'>; window: ClientCanonicalState['window'] }[];
  transmits: ConnTransmit[];
}

const ADDRESSES = ['h0', 'h1', 'h2', 'h3'] as const;

function addressIndex(a: string): number {
  const i = (ADDRESSES as readonly string[]).indexOf(a);
  if (i < 0) throw new TraceHarnessError(`an endpoint sent to ${a}, outside the harness addresses`);
  return i;
}

/** A socket that records each send for the drain; delivery is the engine's, through handleDatagram. */
class RecordingSocket implements DatagramSocket {
  readonly address: string;
  readonly queue: { to: string; data: Uint8Array }[] = [];

  constructor(address: string) {
    this.address = address;
  }

  send(to: string, data: Uint8Array): void {
    this.queue.push({ to, data: data.slice() });
  }

  onReceive(): void {}

  close(): void {}
}

function sealDirect(type: number, counter: bigint, key: Uint8Array, plaintext: Uint8Array): Uint8Array {
  // The harness seals with the AEAD directly, so any type byte and any u64 counter (C9 choices 3 and 4).
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setBigUint64(4, counter, true);
  const aad = new ByteWriter(5).u32(PROTOCOL_ID).u8(type).finish();
  const body = seal(key, nonce, aad, plaintext);
  const out = new Uint8Array(9 + body.length);
  out[0] = type;
  new DataView(out.buffer).setBigUint64(1, counter, true);
  out.set(body, 9);
  return out;
}

function checkHeader(t: ConnTrace): void {
  domain(isInt(t.maxTtl, 0, 0xffffffff), `maxTtl ${t.maxTtl}`);
  domain(t.publicAddress.length >= 1 && t.publicAddress.length <= 256, 'publicAddress length');
  domain(isInt(t.maxC2S, 0, 2 ** 20), `maxC2S ${t.maxC2S}`);
  domain(t.tokens.length >= 1 && t.tokens.length <= 4, `${t.tokens.length} tokens`);
  for (const k of t.tokens) {
    domain(isInt(k.clientId, 0, 0xffffffff) && isInt(k.expiresAt, 0, 0xffffffff), 'token clientId or expiresAt');
    domain(k.nonce.length === 12 && k.c2sKey.length === 32 && k.s2cKey.length === 32 && k.clientEntropy.length === 8, 'token field lengths');
    domain(k.address.length >= 1 && k.address.length <= 256 && k.userData.length <= 256, 'token address or userData length');
  }
  domain(t.serverEntropy.length === 24 * t.tokens.length, 'serverEntropy is 24 bytes per token');
  for (const e of t.events) {
    domain(isInt(e.target, 0, t.tokens.length) && isInt(e.source, 0, 3), `event target ${e.target} or source ${e.source}`);
    domain(e.target === 0 ? e.unix !== undefined && isInt(e.unix, 0, 2 ** 53 - 1) : e.unix === undefined, 'unix on server targets only');
    if (e.choice === 'seal' || e.choice === 'disconnect') domain(isInt(e.token, 0, t.tokens.length - 1), `token index ${e.token}`);
    if (e.choice === 'seal') domain(isInt(e.type, 0, 255) && e.counter >= 0n && e.counter < 2n ** 64n, 'seal type or counter');
    if (e.choice === 'replay' || e.choice === 'corrupt') domain(isInt(e.index, 0, 0xffff), 'index');
    if (e.choice === 'corrupt') domain(isInt(e.offset, 0, 0xffff) && isInt(e.xor, 0, 255), 'offset or xor');
  }
}

/**
 * Test only (review C7): an injection seam for C9's two engine rules, which no well-formed trace
 * reaches. `deliver` wraps each event's delivery, so a test can throw from it in place of the
 * endpoint; `send` returns datagrams that endpoints transmit before each drain (sender 0 is the
 * server, j + 1 client j). The engine never passes one; the vector generator and the oracle never
 * either.
 */
export interface ConnTraceTestSeam {
  deliver?: (eventIndex: number, deliver: () => Disposition) => Disposition;
  send?: (eventIndex: number) => { sender: number; to: string; data: Uint8Array }[];
}

/**
 * C9 0x0E: one server and one to four clients, timing-free (a monotonic now of 0 throughout),
 * under the C7 reference policy (null scheduler included). Before the first event and after each,
 * the transmits are drained server first, then clients in index order; handshake transmits are kept,
 * Disconnect transmits discarded, and a Data transmit is a harness failure.
 */
export function runConnTrace(t: ConnTrace, testOnlySeam?: ConnTraceTestSeam): { initial: ConnTransmit[]; results: ConnTraceResult[] } {
  checkHeader(t);
  const serverSocket = new RecordingSocket('h0');
  const server = new NetServer({
    socket: serverSocket,
    protocolId: PROTOCOL_ID,
    serverKey: PINNED_TOKEN_KEY,
    now: () => 0,
    unixNow: () => 0,
    maxTtlMs: t.maxTtl,
    maxClientToServer: t.maxC2S,
    publicAddress: t.publicAddress,
    protocolEntropy: new ByteStreamEntropy(t.serverEntropy),
    // A policy stream of its own, longer than any policy draw (the reference policy draws none).
    policyEntropy: new ByteStreamEntropy(new Uint8Array(64)),
    policy: 'reference',
  });
  const clientSockets = t.tokens.map((_, j) => new RecordingSocket(`client${j}`));
  const clients = t.tokens.map((k, j) => {
    const sealed = sealToken(PINNED_TOKEN_KEY, k.nonce, PROTOCOL_ID, k.expiresAt, encodeTokenPlaintext({ clientId: k.clientId, address: k.address, clientToServerKey: k.c2sKey, serverToClientKey: k.s2cKey, userData: k.userData }));
    const token: ConnectToken = { protocolId: PROTOCOL_ID, clientId: k.clientId, expiresAt: k.expiresAt, nonce: k.nonce, sealed, address: k.address, clientToServerKey: k.c2sKey, serverToClientKey: k.s2cKey };
    const c = new NetClient({
      socket: clientSockets[j]!,
      token,
      now: () => 0,
      serverAddress: 'h0',
      protocolEntropy: new ByteStreamEntropy(k.clientEntropy),
      maxClientToServer: t.maxC2S,
      policy: 'reference',
    });
    c.connect(0);
    return c;
  });

  // Each target's peers' handshake transmits, in drain order.
  const fromServer: Uint8Array[] = [];
  const fromClients: Uint8Array[] = [];
  const drain = (): ConnTransmit[] => {
    server.update(0);
    for (const c of clients) c.update(0);
    const out: ConnTransmit[] = [];
    const take = (queue: RecordingSocket['queue'], sender: number): void => {
      for (const { to, data } of queue.splice(0)) {
        const type = data[0];
        if (type === PacketType.Data) throw new TraceHarnessError(`endpoint ${sender} sent a Data packet under the null scheduler`);
        if (type === PacketType.Disconnect) continue; // its copy count is local
        out.push({ sender, destination: sender === 0 ? addressIndex(to) : 0, datagram: data });
        (sender === 0 ? fromServer : fromClients).push(data);
      }
    };
    take(serverSocket.queue, 0);
    clientSockets.forEach((s, j) => take(s.queue, 1 + j));
    return out;
  };

  const initial = drain();
  const results: ConnTraceResult[] = [];
  for (const [index, e] of t.events.entries()) {
    const peers = e.target === 0 ? fromClients : fromServer;
    let datagram: Uint8Array | null = null;
    switch (e.choice) {
      case 'deliver':
        datagram = peers.at(-1) ?? null;
        break;
      case 'replay':
        datagram = peers.length === 0 ? null : peers[e.index % peers.length]!;
        break;
      case 'corrupt':
        if (peers.length > 0) {
          datagram = peers[e.index % peers.length]!.slice();
          const at = e.offset % datagram.length;
          datagram[at] = datagram[at]! ^ e.xor;
        }
        break;
      case 'seal': {
        const k = t.tokens[e.token]!;
        datagram = sealDirect(e.type, e.counter, e.key === 'c2s' ? k.c2sKey : k.s2cKey, e.plaintext);
        break;
      }
      case 'disconnect': {
        const k = t.tokens[e.token]!;
        const window = e.target === 0 ? serverWindow(server, ADDRESSES[e.source]!) : clients[e.target - 1]!.canonicalState().window;
        const counter = window === null ? 0n : BigInt(window.H) + 1n;
        datagram = sealDirect(PacketType.Disconnect, counter, e.target === 0 ? k.c2sKey : k.s2cKey, new Uint8Array(0));
        break;
      }
      case 'raw':
        datagram = e.bytes;
        break;
    }
    let code: ConnCode;
    if (datagram === null) code = 'no_datagram';
    else {
      try {
        const from = ADDRESSES[e.source]!;
        const d = datagram;
        const deliver = (): Disposition => (e.target === 0 ? server.handleDatagram(from, d, 0, e.unix!) : clients[e.target - 1]!.handleDatagram(from, d, 0));
        code = testOnlySeam?.deliver ? testOnlySeam.deliver(index, deliver) : deliver();
      } catch (err) {
        // Exactly the C7 entropy error maps to code 7; every other exception stays a failure.
        if (!(err instanceof EntropyError)) throw err;
        code = 'entropy_refused';
      }
    }
    for (const x of testOnlySeam?.send?.(index) ?? []) (x.sender === 0 ? serverSocket : clientSockets[x.sender - 1]!).send(x.to, x.data);
    const transmits = drain();
    const state = server.canonicalState(ADDRESSES);
    results.push({
      code,
      server: { tokenTime: state.tokenTime, addresses: state.addresses, usedTokens: state.usedTokens.map((u) => ({ ...u, source: addressIndex(u.source) })) },
      clients: clients.map((c) => {
        const s = c.canonicalState();
        if (s.phase === 'idle') throw new TraceHarnessError('a client was never connected');
        return { phase: s.phase, window: s.window };
      }),
      transmits,
    });
  }
  return { initial, results };
}

function serverWindow(server: NetServer, address: string): { H: number } | null {
  const [a] = server.canonicalState([address]).addresses;
  return a !== undefined && a.phase === 'connected' ? a.window : null;
}
