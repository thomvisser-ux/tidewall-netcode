import { ConfigError, checkNumber, definedOnly } from '../core/config.ts';
import type { Entropy } from '../security/entropy.ts';
import {
  DEFAULT_HANDSHAKE_LIMITER,
  DEFAULT_VERIFY_BUDGET,
  HandshakeLimiter,
  MAX_LIMITER_SLOTS,
  TokenBucket,
  VerifyBudget,
  VerifyPool,
  type HandshakeCharge,
  type HandshakeLimiterConfig,
  type VerifyBudgetConfig,
  type VerifyCharge,
} from '../security/ratelimit.ts';

/**
 * The server's local policy (PROTOCOL §Receive processing "local" steps; CONTRACTS C7): every
 * step the peer cannot see, behind one seam. Each can only IGNORE, or IGNORE-AFTER-AUTH once a
 * packet has authenticated. Production policy is SPEC §4.5's v1 policy; the reference policy
 * (test only) makes every step non-binding, never discards handshake state, and selects the null
 * scheduler, so connection traces depend on no budget, cap, timer or sending schedule.
 */
export interface ServerLocalPolicy {
  readonly kind: 'production' | 'reference';
  /** The reliable scheduler every connection runs. */
  readonly scheduler: 'default' | 'null';
  /** The handshake state's discard timer, ms after creation; null: never. */
  readonly handshakeLifetimeMs: number | null;
  /** ConnectRequest step 4: the handshake budget. Null refuses (IGNORE). */
  takeHandshake(from: string, now: number): HandshakeCharge | null;
  /** Returns a step-4 charge when the request then failed on an implementation fault. */
  refundHandshake(charge: HandshakeCharge): void;
  /** ConnectRequest step 10: a free connection slot and room under the handshake-state cap. */
  admitsHandshake(connections: number, handshakes: number): boolean;
  /** ChallengeResponse step 5: a free connection slot. */
  admitsConnection(connections: number): boolean;
  /**
   * Data and ChallengeResponse step 1: a pre-authentication verify budget for one connection or
   * handshake state. Data and Disconnect use it only when counterPlausible() holds.
   */
  verifyGate(kind: 'connection' | 'handshake', now: number): VerifyGate;
  /**
   * Data step 1 (review S3): the one server-wide pool that pays for Data and Disconnect whose
   * counter is not plausible for its connection, instead of that connection's verify gate.
   */
  readonly implausibleVerify: VerifyGate;
  /** Data step 5: the post-authentication rate limit of one connection. */
  postAuthGate(now: number): RateGate;
}

export interface VerifyGate {
  take(now: number): VerifyCharge | null;
  refund(charge: VerifyCharge): void;
}

export interface RateGate {
  take(now: number): boolean;
}

export interface ProductionPolicyOptions {
  maxClients: number;
  maxHandshakes: number;
  handshakeLifetimeMs: number;
  maxPacketsPerSecond: number;
  verifyBudget: Partial<VerifyBudgetConfig>;
  handshakeLimiter: Partial<HandshakeLimiterConfig>;
}

/** The verify budget's configuration, defaults filled and every field checked (ConfigError). */
export function verifyBudgetConfig(partial: Partial<VerifyBudgetConfig>): VerifyBudgetConfig {
  const c = { ...DEFAULT_VERIFY_BUDGET, ...definedOnly(partial) };
  for (const k of ['connectionRatePerSecond', 'handshakeRatePerSecond', 'sharedRatePerSecond', 'implausibleRatePerSecond'] as const) checkNumber(c[k], `verifyBudget.${k}`, { min: 0, exclusiveMin: true });
  for (const k of ['connectionBurst', 'handshakeBurst', 'sharedBurst', 'implausibleBurst'] as const) checkNumber(c[k], `verifyBudget.${k}`, { min: 1 });
  return c;
}

/** How far below H a plausible counter may lie: the replay window, W = 256. */
const PLAUSIBLE_LAG = 256;
/** How far above H a plausible counter may lie. */
const PLAUSIBLE_LEAD = 2 ** 20;

/**
 * Counter plausibility (Data step 1, local; review S3; SPEC §4.5). A connection's packets carry
 * counters near its window's highest committed counter H, and counter starts are uniform in
 * [0, 2^52), so an off-path spoofer, who cannot see them, lands in [H − 256, H + 2^20] with
 * probability about 2^-32. A Data or Disconnect counter outside that range is charged to the
 * server-wide implausible-counter pool alone, never to the connection's budget or the shared
 * pool, so such junk at any rate cannot starve the connection. The range follows H, never the
 * counter start: a legitimate sender passes start + 2^20 after about a million packets.
 * Dispositions and the step order are unchanged; only which local budget pays differs.
 *
 * Exact for every counter rule 3 admits: H and the counter are integers below 2^53, so their
 * difference is exact, and below H = 256 the range starts at 0. With nothing committed (null)
 * every counter is acceptable to the window, so none is implausible.
 */
export function counterPlausible(highest: number | null, counter: number): boolean {
  if (highest === null) return true;
  return counter >= highest ? counter - highest <= PLAUSIBLE_LEAD : highest - counter <= PLAUSIBLE_LAG;
}

/** The handshake limiter's configuration, defaults filled and every field checked (ConfigError). */
export function handshakeLimiterConfig(partial: Partial<HandshakeLimiterConfig>): HandshakeLimiterConfig {
  const c = { ...DEFAULT_HANDSHAKE_LIMITER, ...definedOnly(partial) };
  checkNumber(c.slots, 'handshakeLimiter.slots', { min: 1, max: MAX_LIMITER_SLOTS, integer: true });
  if ((c.slots & (c.slots - 1)) !== 0) throw new ConfigError('handshakeLimiter.slots', 'not_power_of_two', `${c.slots} is not a power of two`);
  checkNumber(c.slotRatePerSecond, 'handshakeLimiter.slotRatePerSecond', { min: 0, exclusiveMin: true });
  checkNumber(c.globalRatePerSecond, 'handshakeLimiter.globalRatePerSecond', { min: 0, exclusiveMin: true });
  checkNumber(c.slotBurst, 'handshakeLimiter.slotBurst', { min: 1 });
  checkNumber(c.globalBurst, 'handshakeLimiter.globalBurst', { min: 1 });
  return c;
}

/** SPEC §4.5's v1 local policy. Draws the limiter's key from the policy entropy. */
export function productionPolicy(o: ProductionPolicyOptions, policyEntropy: Entropy, now: number): ServerLocalPolicy {
  checkNumber(o.maxClients, 'maxClients', { min: 1, integer: true });
  checkNumber(o.maxHandshakes, 'maxHandshakes', { min: 1, integer: true });
  checkNumber(o.handshakeLifetimeMs, 'handshakeLifetimeMs', { min: 1 });
  checkNumber(o.maxPacketsPerSecond, 'maxPacketsPerSecond', { min: 0, exclusiveMin: true });
  const limiter = new HandshakeLimiter(handshakeLimiterConfig(o.handshakeLimiter), policyEntropy, now);
  const verify = verifyBudgetConfig(o.verifyBudget);
  const shared = new TokenBucket(verify.sharedRatePerSecond, verify.sharedBurst, now);
  const implausibleVerify = new VerifyPool(new TokenBucket(verify.implausibleRatePerSecond, verify.implausibleBurst, now));
  return {
    kind: 'production',
    scheduler: 'default',
    handshakeLifetimeMs: o.handshakeLifetimeMs,
    takeHandshake: (from, at) => limiter.take(from, at),
    refundHandshake: (charge) => limiter.refund(charge),
    admitsHandshake: (connections, handshakes) => connections < o.maxClients && handshakes < o.maxHandshakes,
    admitsConnection: (connections) => connections < o.maxClients,
    verifyGate: (kind, at) =>
      new VerifyBudget(
        kind === 'connection'
          ? new TokenBucket(verify.connectionRatePerSecond, verify.connectionBurst, at)
          : new TokenBucket(verify.handshakeRatePerSecond, verify.handshakeBurst, at),
        shared,
      ),
    implausibleVerify,
    postAuthGate: (at) => new TokenBucket(o.maxPacketsPerSecond, o.maxPacketsPerSecond / 2, at),
  };
}

const OPEN_VERIFY: VerifyGate = { take: () => 'own', refund: () => {} };
const OPEN_RATE: RateGate = { take: () => true };

/** Test only: the C7 reference policy for connection traces. Draws nothing. */
export function referencePolicy(): ServerLocalPolicy {
  return {
    kind: 'reference',
    scheduler: 'null',
    handshakeLifetimeMs: null,
    takeHandshake: () => ({ kind: 'global' }),
    refundHandshake: () => {},
    admitsHandshake: () => true,
    admitsConnection: () => true,
    verifyGate: () => OPEN_VERIFY,
    implausibleVerify: OPEN_VERIFY,
    postAuthGate: () => OPEN_RATE,
  };
}
