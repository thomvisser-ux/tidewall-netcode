import { TickBuffer } from '../core/ring.ts';
import type { Tick } from '../core/types.ts';

/**
 * Server-side lag compensation ("favor the shooter, within limits").
 *
 * The server records hit-relevant state per tick. When a client acts on what it saw at
 * `viewTick`, the server evaluates against that past state, so a player with 150 ms of
 * latency can still hit what was on their screen. The rewind is clamped to `maxRewindTicks`:
 * beyond that a high-latency player must lead their target instead of everyone else being
 * hit behind cover, so one bad connection cannot degrade the experience of the rest.
 */
export class LagCompensation<T> {
  private readonly history: TickBuffer<T>;
  private readonly maxRewindTicks: number;

  constructor(historyTicks: number, maxRewindTicks: number) {
    if (maxRewindTicks >= historyTicks) throw new RangeError('maxRewindTicks must be < historyTicks');
    this.history = new TickBuffer<T>(historyTicks);
    this.maxRewindTicks = maxRewindTicks;
  }

  record(tick: Tick, state: T): void {
    this.history.set(tick, state);
  }

  /**
   * States bracketing the (clamped) view time, and the blend factor between them.
   * Returns undefined only if no history exists for the clamped range: no rewind, not a failure.
   */
  resolve(currentTick: Tick, viewTick: number): { tick: number; from: T; to: T; alpha: number } | undefined {
    const clamped = Math.max(currentTick - this.maxRewindTicks, Math.min(currentTick, viewTick));
    const lower = Math.floor(clamped);
    const from = this.history.get(lower);
    if (from === undefined) {
      // A game applies inputs before it steps, so the current tick is not recorded yet: its top reads the newest.
      if (clamped !== currentTick || currentTick < 1) return undefined;
      const newest = this.history.get(currentTick - 1);
      return newest === undefined ? undefined : { tick: currentTick - 1, from: newest, to: newest, alpha: 0 };
    }
    const to = this.history.get(lower + 1) ?? from;
    return { tick: clamped, from, to, alpha: clamped - lower };
  }
}
