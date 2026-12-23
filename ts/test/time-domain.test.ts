import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { NullScheduler, PollError, ReliableConfigError, ReliableEndpoint } from '../src/net/reliable.ts';
import { ClockError, MonotonicGuard } from '../src/time/clock.ts';

/**
 * The time domain (CONTRACTS C2; review finding S4): a `now` beyond Number.MAX_SAFE_INTEGER is
 * time_overflow, never accepted to round or spin; a flush interval is a whole number of
 * milliseconds, at least 1.
 */

describe('time domain (review S4)', () => {
  test('a now above 2^53 − 1 is time_overflow, in the scheduler and in the guard', () => {
    const e = new ReliableEndpoint({ now: 0, flushIntervalMs: 5 });
    assert.throws(() => e.pollPacket(2 ** 56), (err) => err instanceof PollError && err.code === 'time_overflow');
    assert.notEqual(e.pollPacket(0), null, 'the refused call changed state');
    const g = new MonotonicGuard();
    assert.throws(() => g.check(2 ** 56), (err) => err instanceof ClockError && err.code === 'time_overflow');
    assert.doesNotThrow(() => g.check(Number.MAX_SAFE_INTEGER));
  });

  test('a flush interval must be a safe integer of at least 1 ms', () => {
    const cases: [number, string][] = [
      [1e-300, 'not_an_integer'],
      [0.5, 'not_an_integer'],
      [1.5, 'not_an_integer'],
      [0, 'below_minimum'],
      [-5, 'below_minimum'],
      [2 ** 60, 'not_an_integer'], // beyond 2^53: no longer a distinguishable integer (V3)
      [3_600_001, 'above_maximum'],
      [Number.NaN, 'not_a_number'],
    ];
    for (const [bad, reason] of cases) {
      const refused = (e: unknown): boolean => e instanceof ReliableConfigError && e.field === 'flushIntervalMs' && e.reason === reason;
      assert.throws(() => new ReliableEndpoint({ now: 0, flushIntervalMs: bad }), refused, String(bad));
    }
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY]) {
      const refused = (e: unknown): boolean => e instanceof ReliableConfigError && e.field === 'now' && e.reason === 'not_a_number';
      assert.throws(() => new ReliableEndpoint({ now }), refused, String(now));
      assert.throws(() => new NullScheduler(now), refused, `null scheduler ${now}`);
    }
    assert.doesNotThrow(() => new ReliableEndpoint({ now: 0, flushIntervalMs: 1 }));
  });
});
