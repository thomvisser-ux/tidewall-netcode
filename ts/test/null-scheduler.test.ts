import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { PollError, ReliableEndpoint } from '../src/net/reliable.ts';

/**
 * The null scheduler (CONTRACTS C6, test only): pollPacket always returns nothing and
 * nextDeadline is null, so the endpoint never writes a Data packet and its send count n stays 0.
 * It exists for connection traces under the C7 reference policy.
 */

describe('null scheduler (WP-T 10)', () => {
  test('never writes a packet, names no deadline, and still receives', () => {
    const e = new ReliableEndpoint({ now: 0, scheduler: 'null' });
    e.sendReliable(new Uint8Array(10));
    e.sendUnreliable(new Uint8Array(10));
    for (const t of [0, 100, 1000, 60_000]) assert.equal(e.pollPacket(t), null, `at ${t} ms`);
    assert.equal(e.nextDeadline(), null);
    assert.equal(e.core.sendCount, 0);
    const r = e.receive(new ByteWriter(8).u16(1).u16(0).u32(0).finish(), 60_000);
    assert.equal(r.disposition, 'accept');
    assert.deepEqual(e.core.ackState(), { ack: 1, ackBits: 0 });
    assert.equal(e.pollPacket(60_000), null, 'a receipt made no packet due');
    assert.throws(() => e.pollPacket(59_999), (err) => err instanceof PollError && err.code === 'backward_time');
  });

  test('the default scheduler, by contrast, owes a packet at once', () => {
    const e = new ReliableEndpoint({ now: 0 });
    assert.notEqual(e.pollPacket(0), null);
    assert.notEqual(e.nextDeadline(), null);
  });

  test('a deadline the default scheduler names is due at exactly that time, whatever the float (fractional clocks)', () => {
    // A deadline computed as t + 100 and a check computed as now − t ≥ 100 disagree in binary
    // floating point for some t; the scheduler then names a deadline and finds nothing due there.
    for (let i = 0; i < 2000; i++) {
      const start = 1954.217 + i * 0.137;
      const e = new ReliableEndpoint({ now: start, flushIntervalMs: 250 });
      assert.notEqual(e.pollPacket(start), null);
      const d = e.nextDeadline()!;
      assert.notEqual(e.pollPacket(d), null, `nothing due at the deadline ${d} named after a send at ${start}`);
    }
  });
});
