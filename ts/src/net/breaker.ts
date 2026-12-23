import { testHooksOf } from './test-hooks-read-v2.ts';
import { PollErrorV2, type PacketSchedulerV2, type PollLimits, type ReceiveResultV2, type ReliableCoreV2, type SchedulerStatsV2 } from './reliable-v2.ts';
import { SEALED_OVERHEAD_V2, SHORT_HEADER_BYTES } from './wire-v2.ts';

/**
 * The circuit breaker (C6v2's breaker rows; SPEC §4.8; docs/m2/design/resilience.md §1), in the
 * scheduler seam. It wraps a connection's scheduler at each endpoint and forwards every call
 * unchanged until it trips. It reads only that connection's own sends and acknowledgements.
 *
 * Signal: each Data packet is recorded with its UDP payload bytes, the fragments it carried and
 * its loss deadline: send + base RTO + 100 ms, the base RTO never backed off. A packet not newly
 * acknowledged by its deadline is lost; a delivered packet's chunk bytes of fragments that an
 * earlier, acknowledged packet already carried count as lost too. Packets are binned by send time
 * into 1 s intervals, and an interval closes once each of its packets has settled and every
 * earlier interval has closed. The last 15 closed intervals slide across the floor: its intervals
 * count, exit clears nothing, and no trip is evaluated while the floor holds (M2-E7).
 */

export const INTERVAL_MS = 1000;
export const TRIP_WINDOW = 15;
export const TRIP_BAD = 10;
export const FLOOR_PACKET_MS = 100;
export const FLOOR_HOLD_MS = 10_000;
export const REPEAT_TRIP_WITHIN_MS = 60_000;
export const FLOOR_CLOSE_MS = 60_000;
export const EXIT_GOOD_INTERVALS = 3;
export const MAX_TRIPS = 3;
const LOSS_GRACE_MS = 100;
const INITIAL_BASE_RTO_MS = 1000;
const MIN_BASE_RTO_MS = 200;
const MAX_RTO_MS = 60_000;

export interface BreakerStats {
  trips: number;
  /** Floor time, µs, up to the last poll. */
  floorTimeUs: number;
  exits: number;
  congestionCloses: number;
  /** Unreliable messages the newest-wins queue dropped on the floor. */
  floorDrops: number;
  onFloor: boolean;
  /** When it first tripped, relative to the connection's start, ms; null if it never did. */
  firstTripMs: number | null;
  /** The most bad intervals among any 15 closed ones, for the margin reports. */
  worstBadOf15: number;
  /** The largest aggregate loss over 15 closed intervals, ppm, for the margin reports. */
  worstAggregatePpm: number;
}

/** Test only: a breaker that breaks one rule on purpose, so the trip rows can show they need it. */
export type BreakerMutant = 'no_spurious' | 'no_aggregate';

interface SentRecord {
  seq: number;
  at: number;
  bytes: number;
  deadline: number;
  fragments: readonly { id: number; bytes: number }[];
  ackAt: number | null;
}

interface Bin {
  records: SentRecord[];
}

interface Closed {
  sent: number;
  lost: number;
}

/** A bad interval: lost bytes × 10⁶ ≥ 500,000 × sent bytes. An empty one is good. */
function isBad(c: Closed): boolean {
  return c.sent > 0 && c.lost * 2 >= c.sent;
}

/**
 * The base RTO the stats describe: SRTT + max(1 ms, 4 × RTTVAR), at least 200 ms and at most 60 s,
 * or 1 s before the first sample, never backed off. The bounds are the contract's, not a fallback.
 */
export function baseRtoMs(s: SchedulerStatsV2): number {
  if (s.rttSamples === 0) return INITIAL_BASE_RTO_MS;
  return Math.min(MAX_RTO_MS, Math.max(MIN_BASE_RTO_MS, s.rttMs + Math.max(1, 4 * s.rttVarMs)));
}

export class Breaker implements PacketSchedulerV2 {
  private readonly inner: PacketSchedulerV2;
  private readonly core: ReliableCoreV2;
  private readonly origin: number;
  private readonly overhead: number;
  private readonly historyLimit: number;

  private readonly bins = new Map<number, Bin>();
  private nextClose = 0;
  private readonly window: Closed[] = [];
  /** Every recent send by counter, for late acknowledgements. */
  private readonly history = new Map<number, SentRecord>();
  /** Fragment id → the lowest counter of an acknowledged packet carrying it. */
  private readonly ackedCarrier = new Map<number, number>();
  /** Fragment id → the newest counter carrying it, so the map above can be pruned. */
  private readonly lastCarrier = new Map<number, number>();

  private onFloor = false;
  private floorStart = 0;
  private holdMs = FLOOR_HOLD_MS;
  private lastExitAt: number | null = null;
  private goodRun = 0;
  private lastFloorSendAt = -Infinity;
  private closed = false;
  private lastNow: number;

  private trips = 0;
  private exits = 0;
  private floorTimeMs = 0;
  private congestionCloses = 0;
  private firstTripMs: number | null = null;
  private worstBad = 0;
  private worstAggregate = 0;

  private readonly mutant: BreakerMutant | undefined;

  constructor(inner: PacketSchedulerV2, core: ReliableCoreV2, now: number, options: object = {}) {
    this.mutant = testHooksOf(options).breakerMutant;
    this.inner = inner;
    this.core = core;
    this.origin = now;
    this.lastNow = now;
    this.overhead = core.config.profile === 0 ? SEALED_OVERHEAD_V2 : SHORT_HEADER_BYTES;
    this.historyLimit = core.config.sendHistory;
  }

  get stats(): SchedulerStatsV2 {
    return this.inner.stats;
  }

  get floor(): boolean {
    return this.onFloor;
  }

  get breakerStats(): BreakerStats {
    return {
      trips: this.trips,
      floorTimeUs: Math.round((this.floorTimeMs + (this.onFloor ? this.lastNow - this.floorStart : 0)) * 1000),
      exits: this.exits,
      congestionCloses: this.congestionCloses,
      floorDrops: this.core.stats.floorDrops,
      onFloor: this.onFloor,
      firstTripMs: this.firstTripMs,
      worstBadOf15: this.worstBad,
      worstAggregatePpm: this.worstAggregate,
    };
  }

  checkNow(now: number): void {
    this.inner.checkNow(now);
  }

  owesS7(now: number): boolean {
    return this.inner.owesS7(now);
  }

  onReceive(now: number, result: ReceiveResultV2): void {
    this.inner.onReceive(now, result);
    this.lastNow = now;
    if (result.disposition !== 'accept') return;
    for (const seq of result.acknowledged) {
      const rec = this.history.get(seq);
      if (rec === undefined || rec.ackAt !== null) continue;
      rec.ackAt = now;
      for (const f of rec.fragments) {
        const low = this.ackedCarrier.get(f.id);
        if (this.lastCarrier.has(f.id) && (low === undefined || seq < low)) this.ackedCarrier.set(f.id, seq);
      }
    }
  }

  pollPacket(now: number, limits?: PollLimits): Uint8Array | null {
    this.inner.checkNow(now);
    if (!this.closed) this.judge(now);
    if (this.closed) throw new PollErrorV2('congestion', 'the circuit breaker closed the connection');
    this.lastNow = now;
    if (!this.onFloor) {
      const packet = this.inner.pollPacket(now, limits);
      if (packet !== null) this.record(now);
      return packet;
    }
    // The floor (M2-E8): one scheduled packet per 100 ms, its first sends held. An off-cadence packet
    // S7 forces carries only acknowledgements or a ping, and neither starts a flush nor moves the
    // cadence, or a peer's pings would starve the floor's data.
    const early = now < this.lastFloorSendAt + FLOOR_PACKET_MS;
    if (early && !this.inner.owesS7(now)) return null;
    const packet = this.inner.pollPacket(now, { ...limits, ...(early ? { ackOnly: true } : { holdFirst: true, newestOnly: true }) });
    if (packet !== null) {
      this.record(now);
      if (!early) this.lastFloorSendAt = now;
    }
    return packet;
  }

  noteWritten(now: number): void {
    this.inner.noteWritten(now);
    this.record(now);
  }

  nextDeadline(): number | null {
    const at = this.inner.nextDeadline();
    if (at === null || !this.onFloor) return at;
    const s7 = this.inner.s7Deadline();
    return Math.min(Math.max(at, this.lastFloorSendAt + FLOOR_PACKET_MS), s7 ?? Infinity);
  }

  s7Deadline(): number | null {
    return this.inner.s7Deadline();
  }

  get heldByBodyLimit(): boolean {
    return this.inner.heldByBodyLimit;
  }

  private binOf(at: number): number {
    return Math.floor((at - this.origin) / INTERVAL_MS);
  }

  private record(now: number): void {
    const w = this.core.lastWritten;
    if (w === null) return;
    const deadline = now + baseRtoMs(this.inner.stats) + LOSS_GRACE_MS;
    const rec: SentRecord = { seq: w.counter, at: now, bytes: w.plaintextBytes + this.overhead, deadline, fragments: w.fragments, ackAt: null };
    const k = this.binOf(now);
    let bin = this.bins.get(k);
    if (bin === undefined) {
      bin = { records: [] };
      this.bins.set(k, bin);
    }
    bin.records.push(rec);
    for (const f of w.fragments) this.lastCarrier.set(f.id, w.counter);
    this.history.set(w.counter, rec);
    if (this.history.size > this.historyLimit) this.history.delete(w.counter - this.historyLimit);
  }

  /** Closes every interval that can close at `now`, oldest first, and applies the rule after each. */
  private judge(now: number): void {
    for (;;) {
      const k = this.nextClose;
      if (now < this.origin + (k + 1) * INTERVAL_MS) break;
      const bin = this.bins.get(k);
      if (bin === undefined) {
        // A clock jump (C7): nothing was sent, so the empty intervals past a full window judge nothing.
        const stop = Math.min(this.firstBin(), Math.floor((now - this.origin) / INTERVAL_MS));
        if (stop - k > TRIP_WINDOW) {
          for (let i = 0; i < TRIP_WINDOW; i++) {
            this.onIntervalClosed({ sent: 0, lost: 0 }, now);
            if (this.closed) return;
          }
          this.nextClose = stop;
          continue;
        }
      } else if (bin.records.some((rec) => rec.ackAt === null && now < rec.deadline)) break;
      const closed = bin === undefined ? { sent: 0, lost: 0 } : this.tally(bin);
      this.bins.delete(k);
      this.nextClose = k + 1;
      this.prune();
      this.onIntervalClosed(closed, now);
      if (this.closed) return;
    }
    if (this.onFloor && now >= this.floorStart + FLOOR_CLOSE_MS) this.close(now);
  }

  /** The oldest bin still open: Map order is insertion order, and sends only move forward. */
  private firstBin(): number {
    for (const k of this.bins.keys()) return k;
    return Infinity;
  }

  private tally(bin: Bin): Closed {
    let sent = 0;
    let lost = 0;
    for (const rec of bin.records) {
      sent += rec.bytes;
      if (rec.ackAt === null || rec.ackAt > rec.deadline) {
        lost += rec.bytes;
        continue;
      }
      if (this.mutant === 'no_spurious') continue;
      for (const f of rec.fragments) {
        const low = this.ackedCarrier.get(f.id);
        if (low !== undefined && low < rec.seq) lost += f.bytes;
      }
    }
    return { sent, lost };
  }

  /** Drops fragment entries no open bin's packet can still consult. */
  private prune(): void {
    let lowestOpen = Infinity;
    for (const bin of this.bins.values()) {
      const first = bin.records[0];
      if (first !== undefined && first.seq < lowestOpen) lowestOpen = first.seq;
    }
    for (const [id, seq] of this.lastCarrier) {
      if (seq < lowestOpen) {
        this.lastCarrier.delete(id);
        this.ackedCarrier.delete(id);
      }
    }
  }

  private onIntervalClosed(c: Closed, now: number): void {
    this.window.push(c);
    if (this.window.length > TRIP_WINDOW) this.window.shift();
    let bad = 0;
    let sent = 0;
    let lost = 0;
    for (const w of this.window) {
      if (isBad(w)) bad++;
      sent += w.sent;
      lost += w.lost;
    }
    const full = this.window.length === TRIP_WINDOW;
    if (bad > this.worstBad) this.worstBad = bad;
    if (full && sent > 0) this.worstAggregate = Math.max(this.worstAggregate, Math.floor((lost * 1_000_000) / sent));
    if (this.onFloor) {
      this.goodRun = isBad(c) ? 0 : this.goodRun + 1;
      if (now >= this.floorStart + this.holdMs && this.goodRun >= EXIT_GOOD_INTERVALS) this.exitFloor(now);
      return;
    }
    // Trip: 10 bad of the last 15, or, once 15 have closed, lost × 10⁶ ≥ 700,000 × sent over them.
    if (bad >= TRIP_BAD || (this.mutant !== 'no_aggregate' && full && lost * 10 >= sent * 7 && sent > 0)) this.trip(now);
  }

  private trip(now: number): void {
    this.trips++;
    if (this.firstTripMs === null) this.firstTripMs = now - this.origin;
    this.holdMs = this.lastExitAt !== null && now - this.lastExitAt <= REPEAT_TRIP_WITHIN_MS ? this.holdMs * 2 : FLOOR_HOLD_MS;
    if (this.trips >= MAX_TRIPS) {
      this.close(now);
      return;
    }
    this.onFloor = true;
    this.floorStart = now;
    this.goodRun = 0;
    this.lastFloorSendAt = -Infinity;
    this.core.newestWins = true;
    this.inner.floorEntered?.();
  }

  private exitFloor(now: number): void {
    this.onFloor = false;
    this.exits++;
    this.lastExitAt = now;
    this.floorTimeMs += now - this.floorStart;
    this.core.newestWins = false;
    // M2-E7: the last 15 closed intervals slide across the floor; exit clears nothing.
  }

  private close(now: number): void {
    if (this.onFloor) this.floorTimeMs += now - this.floorStart;
    this.onFloor = false;
    this.closed = true;
    this.congestionCloses++;
    this.core.newestWins = false;
  }
}
