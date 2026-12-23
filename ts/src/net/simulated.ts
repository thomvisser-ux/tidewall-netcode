import { fnv1a32 } from '../core/hash.ts';
import { rngNext, rngSeed, type RngState } from '../core/rng.ts';
import { DEFAULT_MTU, type DatagramSocket } from './transport.ts';

/**
 * Deterministic in-memory network on a virtual clock. Each node has its own link
 * conditions applied to both directions, so a single bad client can be modelled
 * without degrading anyone else's path, exactly the scenario the models must survive.
 *
 * Random streams (SPEC §7 M2 prep). By default every directed link src → dst draws from its
 * own xoshiro128** stream, so one link's conditions or traffic cannot shift another link's
 * loss, duplication or jitter draws, and a paired run that degrades one client leaves every
 * other link's draws identical (SPEC §5 R2 projection). The stream of src → dst starts from
 *
 *   rngSeed(fnv1a32(u32le(seed) || u32le(len(src)) || src || u32le(len(dst)) || dst))
 *
 * where src and dst are the socket addresses as UTF-8, len is their UTF-8 byte length, fnv1a32
 * is core/hash.ts's and rngSeed is core/rng.ts's splitmix32 expansion. The encoding is
 * injective: the length prefixes separate "a"+"bc" from "ab"+"c", and an address must be
 * well-formed UTF-16 (`invalid_address` otherwise), because UTF-8 would encode every lone
 * surrogate as U+FFFD and so merge distinct addresses. It depends only on the
 * network seed and the link's identity, never on creation order or on any other link; it is
 * created at the link's first routable packet. Two links whose 32-bit seeds collide draw equal
 * (correlated) sequences, but still cannot shift each other.
 *
 * `streams: 'shared'` is the pre-M2 behaviour, kept only as the control that shows a shared
 * stream couples links: one stream rngSeed(seed) that every link draws from in enqueue order.
 * Tests: test/simulated.test.ts (the streams and refusals), test/r2-projection.ts (the paired-run
 * projection), and the paired R2 tests and their controls in test/lockstep.test.ts and
 * test/replication.test.ts.
 *
 * Per packet, a link draws in this order: src loss; dst loss (only when src did not drop it);
 * duplication; then src jitter and dst jitter for each copy. Oversize packets and packets to
 * or from an unknown address draw nothing.
 */
export interface LinkConditions {
  /** One-way delay added to every packet entering or leaving this node. */
  latencyMs: number;
  /** Uniform extra one-way delay in [0, jitterMs); produces reordering. */
  jitterMs: number;
  /** Independent drop probability per direction. */
  loss: number;
  /** Probability a packet is delivered twice. */
  duplicate: number;
}

export const PERFECT_LINK: LinkConditions = { latencyMs: 0, jitterMs: 0, loss: 0, duplicate: 0 };

/** Which random stream a packet's draws come from (see the module header). */
export type StreamMode = 'per-link' | 'shared';

export interface SimNetworkOptions {
  /** Default 'per-link'. */
  streams?: StreamMode;
}

export type SimNetworkErrorCode =
  | 'invalid_seed'
  | 'invalid_mtu'
  | 'invalid_stream_mode'
  | 'invalid_conditions'
  | 'invalid_duration'
  | 'invalid_address'
  | 'address_in_use'
  | 'unknown_address'
  | 'socket_closed';

/**
 * A refused SimNetwork call; no state changed. `invalid_seed`: not a u32. `invalid_mtu`: not a
 * positive safe integer. `invalid_stream_mode`: not a StreamMode. `invalid_conditions`: a latency
 * or jitter that is not a finite number ≥ 0, or a loss or duplicate probability outside [0, 1].
 * `invalid_duration`: an advance that is not a finite number ≥ 0, or one whose target time is not
 * finite. `invalid_address`: an address that is not well-formed UTF-16 (a lone surrogate).
 * `address_in_use`: createSocket on a taken address. `unknown_address`: setConditions on
 * an absent one. `socket_closed`: send on a closed socket, which node:dgram (udp.ts) refuses too,
 * synchronously, with ERR_SOCKET_DGRAM_NOT_RUNNING.
 */
export class SimNetworkError extends Error {
  override name = 'SimNetworkError';
  readonly code: SimNetworkErrorCode;

  constructor(code: SimNetworkErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

function validConditions(c: LinkConditions): LinkConditions {
  const nonNegative = (v: number): boolean => Number.isFinite(v) && v >= 0;
  const probability = (v: number): boolean => Number.isFinite(v) && v >= 0 && v <= 1;
  if (!nonNegative(c.latencyMs) || !nonNegative(c.jitterMs) || !probability(c.loss) || !probability(c.duplicate)) {
    throw new SimNetworkError('invalid_conditions', `invalid link conditions ${JSON.stringify(c)}`);
  }
  return c;
}

const utf8 = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * The UTF-8 bytes of `address`, refusing one that is not well-formed UTF-16: the encoder turns a
 * lone surrogate into U+FFFD, so the round trip then differs from the original. (ES2023 has no
 * String.prototype.isWellFormed.) ignoreBOM keeps a leading U+FEFF, which is well-formed, from
 * being stripped as a byte order mark and so refused.
 */
function addressBytes(address: string): Uint8Array {
  const bytes = utf8.encode(address);
  if (strictUtf8.decode(bytes) !== address) throw new SimNetworkError('invalid_address', `address ${JSON.stringify(address)} is not well-formed UTF-16`);
  return bytes;
}

/** Returns `seed` when it is a u32; otherwise refuses it with `invalid_seed`. */
function u32Seed(seed: number): number {
  if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff) throw new SimNetworkError('invalid_seed', `seed ${seed} is not a u32`);
  return seed;
}

/** The seed of directed link from → to's stream, as the module header specifies. A `seed` that is not a u32 is refused. */
export function linkStreamSeed(seed: number, from: string, to: string): number {
  u32Seed(seed);
  const src = addressBytes(from);
  const dst = addressBytes(to);
  const bytes = new Uint8Array(12 + src.length + dst.length);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, seed, true);
  view.setUint32(4, src.length, true);
  bytes.set(src, 8);
  view.setUint32(8 + src.length, dst.length, true);
  bytes.set(dst, 12 + src.length);
  return fnv1a32(bytes);
}

interface Pending {
  at: number;
  order: number;
  from: string;
  to: string;
  data: Uint8Array;
}

class SimSocket implements DatagramSocket {
  readonly address: string;
  conditions: LinkConditions;
  handler: ((from: string, data: Uint8Array) => void) | undefined;
  closed = false;
  private readonly net: SimNetwork;

  constructor(net: SimNetwork, address: string, conditions: LinkConditions) {
    this.net = net;
    this.address = address;
    this.conditions = conditions;
  }

  send(to: string, data: Uint8Array): void {
    if (this.closed) throw new SimNetworkError('socket_closed', `send on closed socket ${this.address}`);
    this.net.enqueue(this.address, to, data);
  }

  onReceive(handler: (from: string, data: Uint8Array) => void): void {
    this.handler = handler;
  }

  close(): void {
    this.closed = true;
  }
}

export class SimNetwork {
  /** Virtual time in ms; only advance moves it. */
  private clock = 0;
  /**
   * Every packet not delivered is counted under exactly one reason: `oversize` (over the MTU),
   * `unknownAddress` (no socket at the source or destination), `lost` (a loss draw), or
   * `undeliverable` (it arrived at a closed socket or one with no handler).
   */
  readonly stats = { sent: 0, delivered: 0, duplicated: 0, oversize: 0, unknownAddress: 0, lost: 0, undeliverable: 0 };
  readonly streams: StreamMode;
  private readonly nodes = new Map<string, SimSocket>();
  private readonly queue: Pending[] = [];
  private order = 0;
  private readonly seed: number;
  /** The one stream of 'shared' mode; undefined in 'per-link' mode. */
  private readonly shared: RngState | undefined;
  /** 'per-link' mode: src → dst → that directed link's stream. */
  private readonly links = new Map<string, Map<string, RngState>>();
  private readonly mtu: number;

  constructor(seed = 1, mtu = DEFAULT_MTU, options: SimNetworkOptions = {}) {
    u32Seed(seed);
    if (!Number.isSafeInteger(mtu) || mtu < 1) throw new SimNetworkError('invalid_mtu', `mtu ${mtu} is not a positive integer`);
    const streams = options.streams ?? 'per-link';
    if (streams !== 'per-link' && streams !== 'shared') throw new SimNetworkError('invalid_stream_mode', `unknown stream mode ${String(streams)}`);
    this.seed = seed;
    this.streams = streams;
    this.shared = streams === 'shared' ? rngSeed(seed) : undefined;
    this.mtu = mtu;
  }

  get now(): number {
    return this.clock;
  }

  createSocket(address: string, conditions: Partial<LinkConditions> = {}): DatagramSocket {
    addressBytes(address);
    if (this.nodes.has(address)) throw new SimNetworkError('address_in_use', `address in use: ${address}`);
    const socket = new SimSocket(this, address, validConditions({ ...PERFECT_LINK, ...conditions }));
    this.nodes.set(address, socket);
    return socket;
  }

  setConditions(address: string, conditions: Partial<LinkConditions>): void {
    const node = this.nodes.get(address);
    if (!node) throw new SimNetworkError('unknown_address', `unknown address: ${address}`);
    node.conditions = validConditions({ ...node.conditions, ...conditions });
  }

  /** Advances virtual time, delivering packets in arrival order with `now` set to each arrival. */
  advance(ms: number): void {
    const target = this.clock + ms;
    if (!Number.isFinite(ms) || ms < 0 || !Number.isFinite(target)) throw new SimNetworkError('invalid_duration', `cannot advance by ${ms} ms`);
    while (this.queue.length > 0 && this.queue[0]!.at <= target) {
      const p = this.queue.shift()!;
      this.clock = Math.max(this.clock, p.at);
      const node = this.nodes.get(p.to);
      if (node && !node.closed && node.handler) {
        this.stats.delivered++;
        node.handler(p.from, p.data);
      } else {
        this.stats.undeliverable++;
      }
    }
    this.clock = target;
  }

  enqueue(from: string, to: string, data: Uint8Array): void {
    this.stats.sent++;
    if (data.length > this.mtu) {
      this.stats.oversize++;
      return;
    }
    const src = this.nodes.get(from);
    const dst = this.nodes.get(to);
    if (!src || !dst) {
      this.stats.unknownAddress++;
      return;
    }
    const rng = this.stream(from, to);
    const random = (): number => rngNext(rng) / 0x100000000;
    if (random() < src.conditions.loss || random() < dst.conditions.loss) {
      this.stats.lost++;
      return;
    }
    const copies = random() < src.conditions.duplicate + dst.conditions.duplicate ? 2 : 1;
    if (copies === 2) this.stats.duplicated++;
    for (let i = 0; i < copies; i++) {
      const delay =
        src.conditions.latencyMs +
        dst.conditions.latencyMs +
        random() * src.conditions.jitterMs +
        random() * dst.conditions.jitterMs;
      this.insert({ at: this.clock + delay, order: this.order++, from, to, data: data.slice() });
    }
  }

  private stream(from: string, to: string): RngState {
    if (this.shared !== undefined) return this.shared;
    let bySrc = this.links.get(from);
    if (bySrc === undefined) {
      bySrc = new Map<string, RngState>();
      this.links.set(from, bySrc);
    }
    let rng = bySrc.get(to);
    if (rng === undefined) {
      rng = rngSeed(linkStreamSeed(this.seed, from, to));
      bySrc.set(to, rng);
    }
    return rng;
  }

  private insert(p: Pending): void {
    let lo = 0;
    let hi = this.queue.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const q = this.queue[mid]!;
      if (q.at < p.at || (q.at === p.at && q.order < p.order)) lo = mid + 1;
      else hi = mid;
    }
    this.queue.splice(lo, 0, p);
  }
}
