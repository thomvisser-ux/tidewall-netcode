/**
 * Timing primitives shared by every model. These use floats deliberately: they decide
 * *when* ticks run, never *what* a tick computes.
 */

/** Fixed-timestep accumulator with adjustable rate and a catch-up cap (no spiral of death). */
export class FixedStepClock {
  readonly stepMs: number;
  /** >1 runs ticks faster than real time, <1 slower. Used by lead/lag controllers. */
  timeScale = 1;
  private accumulator = 0;
  private last: number | undefined;
  private readonly maxCatchUpSteps: number;

  constructor(tickRate: number, maxCatchUpSteps = 8) {
    if (!(tickRate > 0 && tickRate <= 1000)) throw new RangeError(`bad tick rate ${tickRate}`);
    this.stepMs = 1000 / tickRate;
    this.maxCatchUpSteps = maxCatchUpSteps;
  }

  /** Returns how many fixed steps should run now. */
  advance(now: number): number {
    if (this.last === undefined) {
      this.last = now;
      return 0;
    }
    this.accumulator += Math.max(0, now - this.last) * this.timeScale;
    this.last = now;
    let steps = Math.floor(this.accumulator / this.stepMs);
    if (steps > this.maxCatchUpSteps) {
      steps = this.maxCatchUpSteps;
      this.accumulator = 0;
    } else {
      this.accumulator -= steps * this.stepMs;
    }
    return steps;
  }

  /** Fraction of the next step already elapsed; for render interpolation. */
  get alpha(): number {
    return this.accumulator / this.stepMs;
  }
}

export type ClockErrorCode = 'backward_time' | 'time_overflow';

/**
 * A refused `now` (CONTRACTS C2): lower than one already supplied, or not a finite number. It is
 * the caller's error, never clamped, and the refused call changes no state.
 */
export class ClockError extends Error {
  override name = 'ClockError';
  readonly code: ClockErrorCode;

  constructor(code: ClockErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** Tracks the latest monotonic `now` a component accepted. */
export class MonotonicGuard {
  private last = -Infinity;

  /** Throws ClockError for a `now` that is not finite or is lower than the latest accepted. */
  check(now: number): void {
    if (!Number.isFinite(now) || now > Number.MAX_SAFE_INTEGER) throw new ClockError('time_overflow', `now ${now} is not a finite time within 2^53 − 1 ms`);
    if (now < this.last) throw new ClockError('backward_time', `now ${now} is before ${this.last}`);
  }

  /** Records `now` as accepted; call only after check(now) passed and the call committed. */
  advance(now: number): void {
    if (now > this.last) this.last = now;
  }
}

/** S9(1): the timeout until a round-trip sample exists. */
export const INITIAL_RTO_MS = 1000;
/** S9(4) forbids a ceiling below 60 s; the backoff stops exactly there. */
export const MAX_RTO_MS = 60_000;
/** RFC 6298's clock granularity term G: the least the variance term adds. */
const RTO_GRANULARITY_MS = 10;

/**
 * RFC 6298 smoothed RTT and variance, and the retransmission timeout PROTOCOL S9 bounds:
 * 1 s until the first sample, doubled on each timeout up to 60 s, and recomputed from the
 * estimate (clearing any backoff) on each fresh sample. Every packet carries a fresh seq,
 * so no sample is ambiguous (S9(2)).
 */
export class RttEstimator {
  srtt = 0;
  rttvar = 0;
  /** RTT samples taken since the connection began. */
  samples = 0;
  /** Retransmission timeouts since the connection began. */
  timeouts = 0;
  private rtoMs = INITIAL_RTO_MS;

  get rto(): number {
    return this.rtoMs;
  }

  sample(rttMs: number): void {
    if (this.samples === 0) {
      this.srtt = rttMs;
      this.rttvar = rttMs / 2;
    } else {
      this.rttvar = 0.75 * this.rttvar + 0.25 * Math.abs(this.srtt - rttMs);
      this.srtt = 0.875 * this.srtt + 0.125 * rttMs;
    }
    this.samples++;
    this.rtoMs = Math.min(MAX_RTO_MS, this.srtt + Math.max(RTO_GRANULARITY_MS, 4 * this.rttvar));
  }

  /** A retransmission timeout: exponential backoff, which only a fresh sample clears. */
  backoff(): void {
    this.timeouts++;
    this.rtoMs = Math.min(MAX_RTO_MS, this.rtoMs * 2);
  }
}

/**
 * Maximum of noisy samples that decays slowly so it can follow drift or a lasting route
 * change. Fed with (remoteTime - localArrivalTime), it tracks the least-delayed packet,
 * which is the best available estimate of the true clock offset: queueing only ever
 * adds delay, so the maximum rejects it.
 */
export class DecayingMax {
  private value: number | undefined;
  private lastAt = 0;
  private readonly decayPerSecond: number;

  constructor(decayPerSecond: number) {
    this.decayPerSecond = decayPerSecond;
  }

  sample(v: number, now: number): void {
    const current = this.get(now);
    this.value = current === undefined || v > current ? v : current;
    this.lastAt = now;
  }

  /** Replaces the estimate outright: the caller has judged the old maximum stale (resilience.md §5). */
  reseed(v: number, now: number): void {
    this.value = v;
    this.lastAt = now;
  }

  get(now: number): number | undefined {
    if (this.value === undefined) return undefined;
    return this.value - (this.decayPerSecond * Math.max(0, now - this.lastAt)) / 1000;
  }
}
