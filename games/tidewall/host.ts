import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ProtocolError } from '../../ts/src/core/bytes.ts';
import { LockstepServerV2 } from '../../ts/src/lockstep/server-v2.ts';
import type { Admission } from '../../ts/src/net/policy-v2.ts';
import { NetServerV2, type ConnIdV2 } from '../../ts/src/net/server-v2.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { parseSocketAddress } from '../../ts/src/net/wire-v2.ts';
import type { Entropy } from '../../ts/src/security/entropy.ts';
import { encodeClientToken, issueTokenV2, type IssuerEpochKey } from '../../ts/src/security/token-v2.ts';
import { SendErrorV2 } from '../../ts/src/net/reliable-v2.ts';
import { FeedWriter, encodeState } from './feed.ts';
import { TICK_RATE, create, tideSim, type TideInput, type TideState } from './sim.ts';

/** Wire v2 (the low half), Tidewall (the high half). */
export const PROTOCOL_ID = 0x54440002;
/** Over the largest State: the sim's worst-case serialization is under it (test: "the largest state fits"). */
export const MAX_STATE_BYTES = 16_384;
const INVITE_PREFIX = { play: 'tidewall1', watch: 'tidewall1-watch' } as const;
export type Purpose = keyof typeof INVITE_PREFIX;
/** Watchers' numbers in a token start here; below are the seats. */
const FIRST_WATCHER = 128;
export const MAX_WATCHERS = 8;
/** A message to the watchers each 200 ms. */
const WATCH_ROWS = 4;
const TOKENS_PER_INVITE = 8;
const INVITE_TTL_MS = 4 * 3_600_000;

/** The rules' identity: builds whose sim.ts differs refuse each other instead of desyncing. */
export const SIM_ID = new Uint8Array(createHash('sha256').update(readFileSync(new URL('./sim.ts', import.meta.url), 'utf8').replaceAll('\r\n', '\n')).digest());

export interface HostOptions {
  socket: DatagramSocket;
  /** The address players connect to, ip:port. */
  address: string;
  seats: 2 | 4;
  seed: number;
  /** What the first match is: one of Mode. The players can choose another between matches. */
  mode?: number;
  now: () => number;
  unixNow: () => number;
  entropy: Entropy;
  /** Sees every tick once it is made: its inputs, and the state after them. It must not change either. */
  onTick?: (tick: number, inputs: readonly TideInput[], state: TideState) => void;
}

export class Host {
  readonly net: NetServerV2;
  readonly game: LockstepServerV2<TideState, TideInput>;
  private readonly o: HostOptions;
  private readonly epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(randomBytes(32)), seals: 0 };
  private readonly allocation = new Uint8Array(randomBytes(16));
  private readonly conns = new Map<number, ConnIdV2>();
  private readonly watchers = new Set<ConnIdV2>();
  private readonly feed = new FeedWriter(WATCH_ROWS, (message) => this.watchers.forEach((conn) => this.show(conn, message)));

  constructor(o: HostOptions) {
    this.o = o;
    const same = (a: Uint8Array, b: Uint8Array): boolean => Buffer.from(a).equals(b);
    const admission: Admission = {
      atRequest: (allocation, simId) => {
        if (!same(allocation, this.allocation)) return { admit: false, reason: 'allocation_unknown' };
        return same(simId, SIM_ID) ? { admit: true } : { admit: false, reason: 'incompatible' };
      },
      atResponse: () => 'admit',
      connectionConfig: () => ({ maxServerToClient: MAX_STATE_BYTES, tickRate: TICK_RATE }),
    };
    this.net = new NetServerV2({
      socket: o.socket,
      protocolId: PROTOCOL_ID,
      addressSet: [parseSocketAddress(o.address)],
      epochKeys: [{ keyId: this.epoch.keyId, key: this.epoch.key }],
      admission,
      now: o.now,
      unixNow: o.unixNow,
      protocolEntropy: o.entropy,
      policyEntropy: o.entropy,
      maxTtlMs: INVITE_TTL_MS,
    });
    this.game = new LockstepServerV2<TideState, TideInput>({
      sim: {
        ...tideSim,
        create: (seed, players) => create(seed, players, o.mode),
        step: (state, inputs, tick) => {
          tideSim.step(state, inputs, tick);
          this.feed.tick(tick, inputs, state);
          o.onTick?.(tick, inputs, state);
        },
      },
      playerCount: o.seats,
      tickRate: TICK_RATE,
      seed: o.seed,
      now: o.now,
      simId: SIM_ID,
      onFloor: (client) => this.net.onFloor(this.conns.get(client)!),
      onModelClose: (client, close) => this.net.disconnect(this.conns.get(client)!, close),
    });
    const clients = new Map<ConnIdV2, number>();
    this.net.onConnect = (conn, { player }) => {
      if (player[0]! >= FIRST_WATCHER) {
        const { authoritativeState, headTick } = this.game;
        this.feed.flush(authoritativeState); // the others get the ticks before this state, and everybody those after
        this.watchers.add(conn);
        this.show(conn, encodeState(authoritativeState, headTick));
        return;
      }
      const client = player[0]! + 1;
      clients.set(conn, client);
      this.conns.set(client, conn);
      this.game.join(client, this.net.link(conn), player[0]!); // the invite names the seat
    };
    this.net.onClose = (conn) => {
      this.watchers.delete(conn);
      const client = clients.get(conn);
      clients.delete(conn);
      if (client === undefined) return;
      this.game.leave(client);
      this.conns.delete(client);
    };
    this.net.onMessage = (conn, payload) => {
      // A watcher has nothing to say.
      if (this.watchers.has(conn)) return this.net.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
      try {
        this.game.receive(clients.get(conn)!, payload);
      } catch (e) {
        if (!(e instanceof ProtocolError)) throw e;
        this.net.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
      }
    };
  }

  /** A watcher who cannot keep up is let go; its client comes back for a fresh state. */
  private show(conn: ConnIdV2, message: Uint8Array): void {
    try {
      this.net.link(conn).sendReliable(message);
    } catch (e) {
      if (!(e instanceof SendErrorV2)) throw e;
      this.watchers.delete(conn);
      if (this.net.connections.includes(conn)) this.net.disconnect(conn, { reason: 'closed' });
    }
  }

  get watching(): number {
    return this.watchers.size;
  }

  update(): void {
    const now = this.o.now();
    this.game.update(now);
    this.net.update(now);
  }

  /** A seat's invite: a bearer secret holding one single-use token per connection attempt. */
  invite(seat: number): string {
    if (!Number.isInteger(seat) || seat < 0 || seat >= this.o.seats) throw new RangeError(`no seat ${seat}`);
    return this.issue('play', seat);
  }

  /** An invite to look on, one for each watcher: it can take no seat and press nothing. */
  watchInvite(watcher: number): string {
    if (!Number.isInteger(watcher) || watcher < 0 || watcher >= MAX_WATCHERS) throw new RangeError(`no watcher ${watcher}`);
    return this.issue('watch', FIRST_WATCHER + watcher);
  }

  private issue(purpose: Purpose, who: number): string {
    const player = new Uint8Array(32);
    player[0] = who;
    const tokens = Array.from({ length: TOKENS_PER_INVITE }, () =>
      encodeClientToken(issueTokenV2({
        protocolId: PROTOCOL_ID,
        epoch: this.epoch,
        suite: 1,
        addrSet: [parseSocketAddress(this.o.address)],
        allocationId: this.allocation,
        playerId: player,
        simId: SIM_ID,
        nowMs: Math.floor(this.o.unixNow()),
        ttlSeconds: INVITE_TTL_MS / 1000 - 1,
        maxTtlMs: INVITE_TTL_MS,
      })),
    );
    return [INVITE_PREFIX[purpose], this.o.address, ...tokens.map((t) => Buffer.from(t).toString('base64url'))].join('\n');
  }

  close(): void {
    for (const conn of this.net.connections) this.net.disconnect(conn, { reason: 'server_shutdown' });
    this.net.update(this.o.now());
  }
}

/** The lines of an invite: the server's address, then its tokens. */
export function splitInvite(text: string): { purpose: Purpose; address: string; tokens: Uint8Array[] } | null {
  const [prefix, address, ...tokens] = text.trim().split(/\s+/);
  const purpose = prefix === INVITE_PREFIX.play ? 'play' : prefix === INVITE_PREFIX.watch ? 'watch' : undefined;
  if (purpose === undefined || address === undefined || tokens.length === 0 || tokens.length > 64) return null;
  return { purpose, address, tokens: tokens.map((t) => new Uint8Array(Buffer.from(t, 'base64url'))) };
}
