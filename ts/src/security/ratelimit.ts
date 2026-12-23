import { createHmac } from 'node:crypto';
import { ConfigError, checkNumber } from '../core/config.ts';
import { ClockError } from '../time/clock.ts';
import type { Entropy } from './entropy.ts';

/** Token bucket on the caller's monotonic clock: sustained `ratePerSecond`, bursts up to `burst`. */
export class TokenBucket {
  private tokens: number;
  private last: number;
  private readonly rate: number;
  private readonly burst: number;

  constructor(ratePerSecond: number, burst: number, now: number) {
    this.rate = ratePerSecond;
    this.burst = burst;
    this.tokens = burst;
    this.last = now;
  }

  /** Takes `cost` tokens if available. Throws ClockError for a `now` before the last one. */
  take(now: number, cost = 1): boolean {
    this.refill(now);
    if (this.tokens < cost) return false;
    this.tokens -= cost;
    return true;
  }

  /** Returns tokens taken earlier (a refunded charge), never beyond the burst. */
  refund(cost = 1): void {
    this.tokens = Math.min(this.burst, this.tokens + cost);
  }

  private refill(now: number): void {
    if (now < this.last) throw new ClockError('backward_time', `now ${now} is before ${this.last}`);
    // The burst is the bucket's capacity: refill stops there by design, not as an error fallback.
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.last) * this.rate) / 1000);
    this.last = now;
  }
}

/**
 * The source a handshake budget accounts: the host without its port, so every port of one host
 * shares one share (a multi-port flood gains nothing), and an IPv6 address by its /64, since one
 * subscriber can hold a whole /64 (SPEC §4.5). Addresses this stack does not parse as IP (the
 * simulated network's names) are keyed by their host part the same way.
 */
export function sourceKey(address: string): string {
  if (address.startsWith('[')) {
    const close = address.indexOf(']');
    const host = close > 0 ? address.slice(1, close) : address;
    return `v6:${ipv6Prefix64(host)}`;
  }
  const colon = address.lastIndexOf(':');
  return colon > 0 ? address.slice(0, colon) : address;
}

/** The first four 16-bit groups of an IPv6 address, expanded; the input itself when it does not parse. */
function ipv6Prefix64(host: string): string {
  const zone = host.indexOf('%');
  const bare = zone >= 0 ? host.slice(0, zone) : host;
  const halves = bare.split('::');
  if (halves.length > 2) return bare;
  const head = halves[0] === '' ? [] : halves[0]!.split(':');
  const tail = halves.length === 2 && halves[1] !== '' ? halves[1]!.split(':') : [];
  const groups = halves.length === 2 ? [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  return groups
    .slice(0, 4)
    .map((g) => g.toLowerCase().replace(/^0+(?=.)/, ''))
    .join(':');
}

export interface HandshakeLimiterConfig {
  /** Fixed number of shares; a power of two. */
  slots: number;
  /** Each share's sustained rate and burst, in ConnectRequests. */
  slotRatePerSecond: number;
  slotBurst: number;
  /** The one budget shared by the whole server once a share is spent. */
  globalRatePerSecond: number;
  globalBurst: number;
}

/** The largest limiter table, 2^16 shares (Rust MAX_LIMITER_SLOTS_LOG2 = 16). */
export const MAX_LIMITER_SLOTS = 1 << 16;

export const DEFAULT_HANDSHAKE_LIMITER: Readonly<HandshakeLimiterConfig> = {
  slots: 4096,
  slotRatePerSecond: 10,
  slotBurst: 20,
  globalRatePerSecond: 1000,
  globalBurst: 1000,
};

/** Which budget paid for a request, so a request that turns out to need no work can be refunded. */
export type HandshakeCharge = { kind: 'slot'; slot: number } | { kind: 'global' };

/**
 * The handshake budget (ConnectRequest step 4; SPEC §4.5): a fixed-size, O(1) structure. A
 * source's share is chosen by a keyed hash of its source key under a secret drawn from the
 * policy entropy, so no one can aim at another source's share. When a share is spent the
 * request falls back to one bounded budget shared by the whole server: service degrades, and no
 * source is ever refused because a table of sources is full. Sources that collide in a share
 * split it; the global budget is their fairness floor.
 */
export class HandshakeLimiter {
  private readonly key: Uint8Array;
  private readonly mask: number;
  private readonly tokens: Float64Array;
  private readonly last: Float64Array;
  private readonly config: HandshakeLimiterConfig;
  private readonly global: TokenBucket;

  /** Draws its 32-byte key from the policy entropy (throws EntropyError if refused). */
  constructor(config: HandshakeLimiterConfig, policyEntropy: Entropy, now: number) {
    checkNumber(config.slots, 'handshakeLimiter.slots', { min: 1, max: MAX_LIMITER_SLOTS, integer: true });
    if ((config.slots & (config.slots - 1)) !== 0) throw new ConfigError('handshakeLimiter.slots', 'not_power_of_two', `${config.slots} is not a power of two`);
    this.config = config;
    this.key = new Uint8Array(32);
    policyEntropy.fill(this.key);
    this.mask = config.slots - 1;
    this.tokens = new Float64Array(config.slots).fill(config.slotBurst);
    this.last = new Float64Array(config.slots).fill(now);
    this.global = new TokenBucket(config.globalRatePerSecond, config.globalBurst, now);
  }

  /** Charges one request from `address`, or returns null when both its share and the global budget are spent. */
  take(address: string, now: number): HandshakeCharge | null {
    const slot = this.slotOf(sourceKey(address));
    const elapsed = now - this.last[slot]!;
    if (elapsed < 0) throw new ClockError('backward_time', `now ${now} is before ${this.last[slot]}`);
    const refilled = Math.min(this.config.slotBurst, this.tokens[slot]! + (elapsed * this.config.slotRatePerSecond) / 1000);
    this.last[slot] = now;
    if (refilled >= 1) {
      this.tokens[slot] = refilled - 1;
      return { kind: 'slot', slot };
    }
    this.tokens[slot] = refilled;
    return this.global.take(now) ? { kind: 'global' } : null;
  }

  refund(charge: HandshakeCharge): void {
    if (charge.kind === 'global') this.global.refund();
    else this.tokens[charge.slot] = Math.min(this.config.slotBurst, this.tokens[charge.slot]! + 1);
  }

  private slotOf(key: string): number {
    const digest = createHmac('sha256', this.key).update(key).digest();
    return digest.readUInt32LE(0) & this.mask;
  }
}

export interface VerifyBudgetConfig {
  /** Each connection's own budget of failed verifications. */
  connectionRatePerSecond: number;
  connectionBurst: number;
  /** Each handshake state's own budget of failed verifications. */
  handshakeRatePerSecond: number;
  handshakeBurst: number;
  /** The pool every connection and handshake state falls back to. */
  sharedRatePerSecond: number;
  sharedBurst: number;
  /**
   * The server-wide pool that alone pays for Data and Disconnect whose counter lies outside the
   * connection's plausible range (review S3), so junk with off-path counters never spends a
   * connection's budget or the shared pool. Legitimate traffic never needs it, so it is small:
   * each token is a pre-authentication AEAD check spoofed junk can force.
   */
  implausibleRatePerSecond: number;
  implausibleBurst: number;
}

export const DEFAULT_VERIFY_BUDGET: Readonly<VerifyBudgetConfig> = {
  connectionRatePerSecond: 100,
  connectionBurst: 50,
  handshakeRatePerSecond: 20,
  handshakeBurst: 10,
  sharedRatePerSecond: 5000,
  sharedBurst: 5000,
  // Small on purpose: legitimate traffic never needs it, and every token is one more AEAD check
  // spoofed junk can force before authentication.
  implausibleRatePerSecond: 100,
  implausibleBurst: 100,
};

export type VerifyCharge = 'own' | 'shared';

/**
 * The pre-authentication verify budget of one connection or handshake state (PROTOCOL Data
 * step 1, ChallengeResponse step 1; SPEC §4.5). Work-conserving: a datagram is verified when
 * its own budget or the server-wide shared pool has room, and a datagram that authenticates is
 * refunded, so only failed verifications spend either. Spoofed junk at a victim's address whose
 * counter is plausible for the victim (an on-path attacker's) spends the victim's own budget and
 * then competes for the shared pool; it never starves the victim while the pool has room. Junk
 * with an implausible counter (an off-path spoofer's) is charged to a VerifyPool instead and never
 * reaches this budget (review S3). Authenticated traffic is bounded by the post-authentication
 * limit instead.
 */
export class VerifyBudget {
  private readonly own: TokenBucket;
  private readonly shared: TokenBucket;

  constructor(own: TokenBucket, shared: TokenBucket) {
    this.own = own;
    this.shared = shared;
  }

  take(now: number): VerifyCharge | null {
    if (this.own.take(now)) return 'own';
    if (this.shared.take(now)) return 'shared';
    return null;
  }

  /** The datagram authenticated: it cost nothing. */
  refund(charge: VerifyCharge): void {
    if (charge === 'own') this.own.refund();
    else this.shared.refund();
  }
}

/**
 * A server-wide verify pool with no per-connection share (Data step 1 for an implausible counter;
 * review S3): a datagram is verified while the pool has room, and one that authenticates is
 * refunded, so only failed verifications spend it. Its one pool is server-wide, so every charge
 * is 'shared'.
 */
export class VerifyPool {
  private readonly pool: TokenBucket;

  constructor(pool: TokenBucket) {
    this.pool = pool;
  }

  take(now: number): VerifyCharge | null {
    return this.pool.take(now) ? 'shared' : null;
  }

  /** The datagram authenticated: it cost nothing. */
  refund(_charge: VerifyCharge): void {
    this.pool.refund();
  }
}
