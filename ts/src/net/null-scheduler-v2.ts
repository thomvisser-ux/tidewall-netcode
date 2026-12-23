import { ConfigError } from '../core/config.ts';
import { INITIAL_RTO_MS } from '../time/clock.ts';
import { checkTime, type PacketSchedulerV2, type SchedulerStatsV2 } from './reliable-v2.ts';

/** The null scheduler (test only, C6): no Data packet, no deadline. */
export class NullSchedulerV2 implements PacketSchedulerV2 {
  private lastNow: number;

  constructor(now: number) {
    if (!Number.isFinite(now)) throw new ConfigError('now', 'not_a_number', `${now} is not a finite time`);
    this.lastNow = now;
  }

  get stats(): SchedulerStatsV2 {
    return { rtoMs: INITIAL_RTO_MS, rttSamples: 0, timeouts: 0, rttMs: 0, rttVarMs: 0, loss: 0, inFlight: 0, collapsed: false };
  }

  owesS7(): boolean {
    return false;
  }

  s7Deadline(): null {
    return null;
  }

  get heldByBodyLimit(): boolean {
    return false;
  }

  checkNow(now: number): void {
    checkTime(now, this.lastNow);
  }

  onReceive(now: number): void {
    this.lastNow = now;
  }

  pollPacket(now: number): null {
    this.checkNow(now);
    this.lastNow = now;
    return null;
  }

  nextDeadline(): null {
    return null;
  }

  noteWritten(now: number): void {
    this.lastNow = now;
  }
}
