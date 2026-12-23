import { createHmac } from 'node:crypto';
import { ConfigError, checkNumber, definedOnly } from '../core/config.ts';
import type { Entropy } from '../security/entropy.ts';
import { TokenBucket } from '../security/ratelimit.ts';
import { GUARANTEED_CHUNK } from './reliable-v2.ts';
import { deepFreeze } from './test-hooks-read-v2.ts';
import { mintProductionPolicy } from './test-hooks-v2.ts';
import { SEALED_OVERHEAD_V2, encodeAddr, type Addr, type RefuseReasonName } from './wire-v2.ts';

/**
 * Wire v2's local policy (H.6, H.7, H.9, P.7's *local* steps; handshake.md §2.3, §2.5): every step
 * the peer cannot see, behind one seam, and the admission seam C19 implements. A local step can
 * only IGNORE (IGNORE-AFTER-AUTH once authenticated), except the cookie's CookieReply. The
 * reference policy (test only) makes every step non-binding, for traces.
 */

// ------------------------------------------------------------------ admission (C7v2)

/** at_request's answer: admit, or the first failing reason in H.7's order. */
export type Admit = { admit: true } | { admit: false; reason: 'rejoin_backoff'; retryAfterMs: number } | { admit: false; reason: Exclude<RefuseReasonName, 'rejoin_backoff'> };

/** at_response's answer: a ChallengeResponse is never refused, only dropped under a counted reason. */
export type AdmitResponse = 'admit' | 'refused_since' | 'capacity';

/** What a connection takes from its allocation (C7v2, C15v2's connection_config). */
export interface ConnectionConfig {
  /** The model's largest reliable message, server to client (C6v2). */
  maxServerToClient: number;
  /** The session's tick rate: the inbound budget's 256 B per tick. */
  tickRate: number;
  /** The reliable rate (budgets.md G1); none means an unlimited allowance. */
  reliableRate?: { bytesPerSecond: number; depthBytes: number };
  /** The allocation's cap on live used-token entries (default 4 × slots + 8). */
  tokenCap?: number;
  /** The allocation's handshake budget (default slots per second, burst 2 × slots). */
  handshakeBudget?: { perSecond: number; burst: number };
}

export interface Admission {
  /** H.7 step 13, called once. Never sees key material, never draws entropy. */
  atRequest(allocation: Uint8Array, simId: Uint8Array, identity: Uint8Array): Admit;
  /** H.7 ChallengeResponse step 9, called once, judged at that moment. */
  atResponse(allocation: Uint8Array, identity: Uint8Array): AdmitResponse;
  connectionConfig(allocation: Uint8Array): ConnectionConfig;
}

// ------------------------------------------------------------------ the hierarchical limiter

export interface HierarchicalLimiterConfig {
  /** Slots per level; the table is bounded by it, so a flood cannot grow memory. */
  slots: number;
  bytesPerSecond: number;
  burstBytes: number;
  sharedBytesPerSecond: number;
  sharedBurstBytes: number;
  /** One CID bucket's small guaranteed share (review I); the default is Rust's, 2,400 B/s of depth 4,800. */
  cidBytesPerSecond?: number;
  cidBurstBytes?: number;
}

export interface LimiterCharge {
  keys: readonly number[];
  bytes: number;
  shared: boolean;
}

/** IPv4 /32 within /24; IPv6 /64 within /56 within /48 (handshake.md §2.5). A key holds no port. */
function prefixes(a: Addr): readonly Uint8Array[] {
  if (a.family === 4) return [a.bytes, a.bytes.subarray(0, 3)];
  return [a.bytes.subarray(0, 8), a.bytes.subarray(0, 7), a.bytes.subarray(0, 6)];
}

/**
 * The byte-charging hierarchical limiter (handshake.md §2.5): a datagram is charged at every prefix
 * level; it passes if every level has budget, and otherwise falls to the shared pool. A level is a
 * fairness share, never a hard key. A response's CID bucket comes first and stands alone.
 */
export class HierarchicalLimiter {
  private readonly key: Uint8Array;
  private readonly cfg: HierarchicalLimiterConfig;
  private readonly buckets = new Map<number, TokenBucket>();
  private readonly shared: TokenBucket;

  constructor(cfg: HierarchicalLimiterConfig, policyEntropy: Entropy, now: number) {
    this.cfg = cfg;
    this.key = new Uint8Array(32);
    policyEntropy.fill(this.key);
    this.shared = new TokenBucket(cfg.sharedBytesPerSecond, cfg.sharedBurstBytes, now);
  }

  private slot(level: number, id: Uint8Array): number {
    const mac = createHmac('sha256', this.key).update(new Uint8Array([level])).update(id).digest();
    return (mac.readUInt32LE(0) % this.cfg.slots) * 8 + level;
  }

  private bucket(k: number, now: number): TokenBucket {
    let b = this.buckets.get(k);
    if (b === undefined) {
      b = k % 8 === 7 ? new TokenBucket(this.cfg.cidBytesPerSecond ?? 2400, this.cfg.cidBurstBytes ?? 4800, now) : new TokenBucket(this.cfg.bytesPerSecond, this.cfg.burstBytes, now);
      this.buckets.set(k, b);
    }
    return b;
  }

  /**
   * `extra` is a CID's own bucket (handshake.md §2.5, review I; H.7 step 2): a response passes on it
   * alone, and only past it falls through to the prefixes and the shared pool.
   */
  take(source: Addr, bytes: number, now: number, extra?: Uint8Array): LimiterCharge | null {
    if (extra !== undefined) {
      const k = this.slot(7, extra);
      if (this.bucket(k, now).take(now, bytes)) return { keys: [k], bytes, shared: false };
    }
    const keys = prefixes(source).map((p, i) => this.slot(i, p));
    const taken: number[] = [];
    for (const k of keys) {
      if (!this.bucket(k, now).take(now, bytes)) {
        for (const t of taken) this.bucket(t, now).refund(bytes);
        return this.shared.take(now, bytes) ? { keys: [], bytes, shared: true } : null;
      }
      taken.push(k);
    }
    return { keys, bytes, shared: false };
  }

  refund(charge: LimiterCharge, now: number): void {
    if (charge.shared) this.shared.refund(charge.bytes);
    for (const k of charge.keys) this.bucket(k, now).refund(charge.bytes);
  }
}

// ------------------------------------------------------------------ the policy

/** A budget charge that can be returned: draw before state (H.7), a verify refund (C7v2). */
export interface Charge {
  refund(): void;
}

export interface VerifyBudgetV2 {
  take(now: number): Charge | null;
}

export interface InboundBudget {
  /** P.7 step 7: charged at least 128 bytes. False: over it. */
  take(datagramBytes: number, now: number): boolean;
}

export interface ServerPolicyV2 {
  readonly kind: 'production' | 'reference';
  readonly scheduler: 'default' | 'null';
  /** H.7 step 6: whether this request must carry a cookie. */
  cookieRequired(now: number): boolean;
  cookieBudget(source: Addr, bytes: number, now: number): Charge | null;
  /** H.7 step 7. */
  openBudget(source: Addr, bytes: number, now: number): Charge | null;
  /** H.7 step 15's allocation budget. */
  allocationBudget(allocationKey: string, config: ConnectionConfig, now: number): Charge | null;
  /** H.7 step 15's server-wide budget. */
  handshakeBudget(now: number): Charge | null;
  /** H.7 ChallengeResponse step 2: the CID bucket first, then the source's prefixes and the shared pool. */
  responseVerify(source: Addr, cid: Uint8Array, bytes: number, now: number): Charge | null;
  /** P.7 step 2, a datagram from a source that is not the current path. */
  prefixVerify(source: Addr, bytes: number, now: number): Charge | null;
  /** P.7 step 2, the connection's own budget, in work-conserving token-bucket form. */
  connectionVerify(now: number): VerifyBudgetV2;
  /** C7v2: the core's verify pool, past a connection's bucket. Work units. */
  verifyPool(bytes: number, now: number): Charge | null;
  /** P.7 step 7's byte-charged inbound budget. */
  inbound(tickRate: number, now: number): InboundBudget;
  readonly challengePacingMs: number;
  readonly challengeCap: number;
  readonly coreTokenCap: number;
  /** The identity's cap of unconsumed entries, evicting its oldest. */
  readonly identityTokenCap: number;
  readonly defaultAllocationTokenCap: number;
  /** At most 10 s (H.6). */
  readonly blobLifetimeMs: number;
  /** How long a previous key still opens packets after an update (H.8; local). */
  readonly previousKeyGraceMs: number;
  /** A path challenge's retry interval (H.9; local). */
  readonly pathRetryMs: number;
  /** A validation timeout returns the connection to its last validated path (H.9; local). */
  readonly pathValidationTimeoutMs: number;
  /** A capacity of live connections on the core; a superseded one counts as replaced. */
  readonly maxConnections: number;
  /** Rotation periods; null: never rotates (a trace pins its keys). */
  readonly cookiePeriodMs: number | null;
  readonly blobPeriodMs: number | null;
}

/** The largest open's work (budgets.md §3.1): 505 + ⌈1,173 × 5 ÷ 4⌉. */
const CEILING_OPEN_WU = 1972;

/** The work an AEAD open of a `bytes`-byte datagram costs (budgets.md §3.1): 505, and 5 wu per 4 B of plaintext. */
export function openWorkUnits(bytes: number): number {
  return 505 + Math.ceil((Math.max(0, bytes - SEALED_OVERHEAD_V2) * 5) / 4);
}

export interface ProductionPolicyV2Options {
  /** `never`, `always`, or the request rate above which the core asks for a cookie. */
  cookie: 'never' | 'always' | { aboveRequestsPerSecond: number };
  maxConnections: number;
  openLimiter: HierarchicalLimiterConfig;
  /** The server-wide handshake budget, sized from the host's X25519 measurement (M2-WP24). */
  handshakesPerSecond: number;
  handshakeBurst: number;
  connectionVerifyPerSecond: number;
  connectionVerifyBurst: number;
  /** The core's verify pool, separate from the handshake's shared pool: work units (budgets.md §3.1). */
  verifyPoolWuPerSecond: number;
  verifyPoolBurstWu: number;
  coreTokenCap: number;
  blobLifetimeMs: number;
  previousKeyGraceMs: number;
  pathRetryMs: number;
  pathValidationTimeoutMs: number;
  inboundBytesPerTick: number;
  inboundDepthBytes: number;
  /** The default allocation cap and budget, when the allocation names none. */
  allocationTokenCap: number;
  allocationHandshakesPerSecond: number;
  allocationHandshakeBurst: number;
}

/**
 * The defaults. Numbers the design names are its own: pacing, the cap, the inbound budget's
 * 256 B per tick and 2,400 B depth (a floor: budgets.md §4). The rest are development defaults
 * M2-WP11 B calibrates on the §9.1 host.
 */
export const DEFAULT_POLICY_V2: ProductionPolicyV2Options = deepFreeze({
  cookie: { aboveRequestsPerSecond: 2000 },
  maxConnections: 4096,
  openLimiter: { slots: 4096, bytesPerSecond: 120_000, burstBytes: 24_000, sharedBytesPerSecond: 6_000_000, sharedBurstBytes: 600_000 },
  handshakesPerSecond: 1000,
  handshakeBurst: 1000,
  connectionVerifyPerSecond: 2000,
  connectionVerifyBurst: 40,
  verifyPoolWuPerSecond: 5000 * CEILING_OPEN_WU,
  verifyPoolBurstWu: 100 * CEILING_OPEN_WU,
  coreTokenCap: 65_536,
  blobLifetimeMs: 5000,
  previousKeyGraceMs: 3000,
  pathRetryMs: 500,
  pathValidationTimeoutMs: 3000,
  inboundBytesPerTick: 256,
  inboundDepthBytes: 2400,
  allocationTokenCap: 4 * 32 + 8,
  allocationHandshakesPerSecond: 32,
  allocationHandshakeBurst: 64,
});

/** At least 128 bytes per authenticated datagram, P.7 step 7. */
const INBOUND_MIN_CHARGE = 128;

/** An integer at least `min`, or, in a reference policy only, an infinity: no cap. */
function checkCap(v: number, field: string, min: number, infinite: boolean): void {
  if (!infinite || v !== Number.POSITIVE_INFINITY) checkNumber(v, field, { min, integer: true });
}

/** Every number a policy holds, judged at construction: none reaches a BigInt or a comparison as NaN. */
export function checkServerPolicy(p: ServerPolicyV2): void {
  checkNumber(p.challengePacingMs, 'challengePacingMs', { min: 0 });
  const infinite = p.kind === 'reference';
  checkCap(p.challengeCap, 'challengeCap', 0, infinite);
  checkCap(p.coreTokenCap, 'coreTokenCap', 0, infinite);
  checkCap(p.identityTokenCap, 'identityTokenCap', 1, infinite);
  checkCap(p.defaultAllocationTokenCap, 'defaultAllocationTokenCap', 0, infinite);
  checkNumber(p.blobLifetimeMs, 'blobLifetimeMs', { min: 1, max: 10_000, integer: true });
  checkNumber(p.previousKeyGraceMs, 'previousKeyGraceMs', { min: 0 });
  checkNumber(p.pathRetryMs, 'pathRetryMs', { min: 0, exclusiveMin: true });
  checkNumber(p.pathValidationTimeoutMs, 'pathValidationTimeoutMs', { min: 0, exclusiveMin: true });
  checkCap(p.maxConnections, 'maxConnections', 1, infinite);
  if (p.cookiePeriodMs !== null) checkNumber(p.cookiePeriodMs, 'cookiePeriodMs', { min: 0, exclusiveMin: true });
  if (p.blobPeriodMs !== null) checkNumber(p.blobPeriodMs, 'blobPeriodMs', { min: 0, exclusiveMin: true });
}

function refuseShape(field: string, value: unknown): never {
  throw new ConfigError(field, 'wrong_shape', `${String(value)} is not what ${field} holds`);
}

const isObject = (v: unknown): boolean => v !== null && typeof v === 'object';
const REFUSALS: readonly string[] = ['allocation_unknown', 'identity_refused', 'rejoin_backoff', 'incompatible', 'session_full', 'server_full'];
const VERDICTS: readonly unknown[] = ['admit', 'refused_since', 'capacity'];

/** at_request's answer, judged where it enters: a ConfigError here is a counted drop. */
export function checkAdmit(a: Admit): Admit {
  if (!isObject(a) || typeof a.admit !== 'boolean') refuseShape('admit', a);
  if (!a.admit) {
    if (!REFUSALS.includes(a.reason)) refuseShape('reason', a.reason);
    if (a.reason === 'rejoin_backoff') checkNumber(a.retryAfterMs, 'retryAfterMs', { min: 0, max: 0xffffffff, integer: true });
  }
  return a;
}

/** at_response's answer. Anything else fails closed: only `admit` admits, and only as itself. */
export function checkVerdict(v: AdmitResponse): AdmitResponse {
  if (!VERDICTS.includes(v)) refuseShape('verdict', v);
  return v;
}

/** What an Admission returns, judged where it enters: the callback runs on a datagram's path. */
export function checkConnectionConfig(c: ConnectionConfig): ConnectionConfig {
  if (!isObject(c)) refuseShape('connectionConfig', c);
  if (c.reliableRate !== undefined && !isObject(c.reliableRate)) refuseShape('reliableRate', c.reliableRate);
  if (c.handshakeBudget !== undefined && !isObject(c.handshakeBudget)) refuseShape('handshakeBudget', c.handshakeBudget);
  checkNumber(c.maxServerToClient, 'maxServerToClient', { min: 0, max: 1 << 20, integer: true });
  checkNumber(c.tickRate, 'tickRate', { min: 1, max: 1000, integer: true });
  if (c.tokenCap !== undefined) checkNumber(c.tokenCap, 'tokenCap', { min: 0, integer: true });
  if (c.reliableRate !== undefined) {
    checkNumber(c.reliableRate.bytesPerSecond, 'bytesPerSecond', { min: 0, exclusiveMin: true });
    // Below the largest chunk no fragment could ever be sent: the allowance would never reach it.
    checkNumber(c.reliableRate.depthBytes, 'depthBytes', { min: GUARANTEED_CHUNK });
  }
  if (c.handshakeBudget !== undefined) {
    checkNumber(c.handshakeBudget.perSecond, 'perSecond', { min: 0 });
    checkNumber(c.handshakeBudget.burst, 'burst', { min: 0 });
  }
  return c;
}

function bucketCharge(b: TokenBucket, cost: number, now: number): Charge | null {
  return b.take(now, cost) ? { refund: () => b.refund(cost) } : null;
}

export function productionPolicyV2(options: Partial<ProductionPolicyV2Options>, policyEntropy: Entropy, start: number): ServerPolicyV2 {
  const given: ProductionPolicyV2Options = { ...DEFAULT_POLICY_V2, ...definedOnly(options) };
  if (given.cookie !== 'never' && given.cookie !== 'always' && !(isObject(given.cookie) && !Array.isArray(given.cookie))) refuseShape('cookie', given.cookie);
  if (!isObject(given.openLimiter)) refuseShape('openLimiter', given.openLimiter);
  // Its own copy: a caller keeps no way to change a limit after it was judged.
  const o: ProductionPolicyV2Options = deepFreeze({ ...given, cookie: typeof given.cookie === 'object' ? { ...given.cookie } : given.cookie, openLimiter: { ...given.openLimiter } });
  checkNumber(o.blobLifetimeMs, 'blobLifetimeMs', { min: 1, max: 10_000, integer: true });
  checkNumber(o.handshakesPerSecond, 'handshakesPerSecond', { min: 0 });
  checkNumber(o.handshakeBurst, 'handshakeBurst', { min: 0 });
  checkNumber(o.connectionVerifyPerSecond, 'connectionVerifyPerSecond', { min: 0 });
  checkNumber(o.connectionVerifyBurst, 'connectionVerifyBurst', { min: 0 });
  checkNumber(o.verifyPoolWuPerSecond, 'verifyPoolWuPerSecond', { min: 0 });
  checkNumber(o.verifyPoolBurstWu, 'verifyPoolBurstWu', { min: 0 });
  checkCap(o.coreTokenCap, 'coreTokenCap', 0, false);
  checkNumber(o.previousKeyGraceMs, 'previousKeyGraceMs', { min: 0 });
  checkNumber(o.pathRetryMs, 'pathRetryMs', { min: 0, exclusiveMin: true });
  checkNumber(o.pathValidationTimeoutMs, 'pathValidationTimeoutMs', { min: 0, exclusiveMin: true });
  checkNumber(o.inboundBytesPerTick, 'inboundBytesPerTick', { min: 0 });
  checkCap(o.allocationTokenCap, 'allocationTokenCap', 0, false);
  if (typeof o.cookie === 'object') checkNumber(o.cookie.aboveRequestsPerSecond, 'aboveRequestsPerSecond', { min: 0 });
  checkNumber(o.openLimiter.slots, 'slots', { min: 1, integer: true });
  checkNumber(o.openLimiter.bytesPerSecond, 'bytesPerSecond', { min: 0 });
  checkNumber(o.openLimiter.burstBytes, 'burstBytes', { min: 0 });
  checkNumber(o.openLimiter.sharedBytesPerSecond, 'sharedBytesPerSecond', { min: 0 });
  checkNumber(o.openLimiter.sharedBurstBytes, 'sharedBurstBytes', { min: 0 });
  checkNumber(o.openLimiter.cidBytesPerSecond ?? 0, 'cidBytesPerSecond', { min: 0 });
  checkNumber(o.openLimiter.cidBurstBytes ?? 0, 'cidBurstBytes', { min: 0 });
  checkNumber(o.allocationHandshakesPerSecond, 'allocationHandshakesPerSecond', { min: 0 });
  checkNumber(o.allocationHandshakeBurst, 'allocationHandshakeBurst', { min: 0 });
  checkNumber(o.inboundDepthBytes, 'inboundDepthBytes', { min: 2400 }); // a floor set by the wire (C7v2)
  checkNumber(o.maxConnections, 'maxConnections', { min: 1, integer: true });
  const limiter = new HierarchicalLimiter(o.openLimiter, policyEntropy, start);
  const handshake = new TokenBucket(o.handshakesPerSecond, o.handshakeBurst, start);
  const verifyPool = new TokenBucket(o.verifyPoolWuPerSecond, o.verifyPoolBurstWu, start);
  const allocations = new Map<string, TokenBucket>();
  let requestWindowStart = start;
  let requestsInWindow = 0;
  const limiterCharge = (source: Addr, bytes: number, now: number, extra?: Uint8Array): Charge | null => {
    const c = limiter.take(source, bytes, now, extra);
    return c === null ? null : { refund: () => limiter.refund(c, now) };
  };
  return mintProductionPolicy<Omit<ServerPolicyV2, 'kind' | 'scheduler'>>({
    cookieRequired(now) {
      if (o.cookie === 'never') return false;
      if (o.cookie === 'always') return true;
      if (now >= requestWindowStart + 1000) {
        requestWindowStart = now;
        requestsInWindow = 0;
      }
      requestsInWindow++;
      return requestsInWindow > o.cookie.aboveRequestsPerSecond;
    },
    cookieBudget: limiterCharge,
    openBudget: limiterCharge,
    allocationBudget(key, config, now) {
      let b = allocations.get(key);
      if (b === undefined) {
        const budget = config.handshakeBudget ?? { perSecond: o.allocationHandshakesPerSecond, burst: o.allocationHandshakeBurst };
        b = new TokenBucket(budget.perSecond, budget.burst, now);
        allocations.set(key, b);
      }
      return bucketCharge(b, 1, now);
    },
    handshakeBudget: (now) => bucketCharge(handshake, 1, now),
    responseVerify: (source, cid, bytes, now) => limiterCharge(source, bytes, now, cid),
    prefixVerify: limiterCharge,
    connectionVerify(now) {
      const b = new TokenBucket(o.connectionVerifyPerSecond, o.connectionVerifyBurst, now);
      return { take: (at) => bucketCharge(b, 1, at) };
    },
    verifyPool: (bytes, now) => bucketCharge(verifyPool, openWorkUnits(bytes), now),
    inbound(tickRate, now) {
      const b = new TokenBucket(o.inboundBytesPerTick * tickRate, o.inboundDepthBytes, now);
      return { take: (bytes, at) => b.take(at, Math.max(INBOUND_MIN_CHARGE, bytes)) };
    },
    challengePacingMs: 250,
    challengeCap: 16,
    coreTokenCap: o.coreTokenCap,
    identityTokenCap: 4,
    defaultAllocationTokenCap: o.allocationTokenCap,
    blobLifetimeMs: o.blobLifetimeMs,
    previousKeyGraceMs: o.previousKeyGraceMs,
    pathRetryMs: o.pathRetryMs,
    pathValidationTimeoutMs: o.pathValidationTimeoutMs,
    maxConnections: o.maxConnections,
    cookiePeriodMs: 60_000,
    blobPeriodMs: 30_000,
  });
}

/** The canonical source bytes (for a used-token binding or a blob). */
export function sourceKey(a: Addr): string {
  return Buffer.from(encodeAddr(a)).toString('hex');
}
