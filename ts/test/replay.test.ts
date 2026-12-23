import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { COUNTER_LIMIT as PACKET_COUNTER_LIMIT, readSealedHeader } from '../src/net/packet.ts';
import { COUNTER_LIMIT, NonceError, ReplayWindow, nonceFromCounter } from '../src/security/crypto.ts';

const MAX_COUNTER = 2 ** 53 - 1;

describe('ReplayWindow (PROTOCOL §Replay window, CONTRACTS C5)', () => {
  test('commit re-checks: a counter checked twice commits once (replay-c)', () => {
    const w = new ReplayWindow();
    assert.equal(w.check(7), true);
    assert.equal(w.check(7), true);
    assert.equal(w.commit(7), true);
    assert.equal(w.commit(7), false, 'a second commit of one counter must be refused');
    assert.equal(w.check(7), false);
  });

  test('a stale commit is refused and cannot evict a committed counter that shares its slot', () => {
    const w = new ReplayWindow();
    assert.equal(w.commit(773), true);
    assert.equal(w.commit(1000), true);
    // 5 ≤ H − W, so it is not acceptable; 773 and 5 share slot 5 of the 256-entry ring.
    assert.equal(w.commit(5), false);
    assert.equal(w.check(773), false, 'committed counter 773 became acceptable again');
    assert.equal(w.check(5), false);
  });

  test('counters at and above 2^53 are never acceptable and never commit', () => {
    const w = new ReplayWindow();
    assert.equal(w.check(2 ** 53), false);
    assert.equal(w.commit(2 ** 53), false);
    assert.equal(w.check(MAX_COUNTER), true);
    assert.equal(w.commit(MAX_COUNTER), true);
    assert.equal(w.check(MAX_COUNTER), false);
  });

  test('one counter limit (WP4-2): net/packet re-exports security/crypto, and it is 2^53', () => {
    assert.equal(PACKET_COUNTER_LIMIT, COUNTER_LIMIT);
    assert.equal(COUNTER_LIMIT, 2 ** 53);
    // The window, the sealed-header decoder and the seal all bound by it, at 2^53 − 1 and 2^53.
    const w = new ReplayWindow();
    assert.equal(w.check(COUNTER_LIMIT - 1), true);
    assert.equal(w.check(COUNTER_LIMIT), false);
    for (const [counter, ok] of [[COUNTER_LIMIT - 1, true], [COUNTER_LIMIT, false]] as const) {
      const d = new Uint8Array(25);
      new DataView(d.buffer).setBigUint64(1, BigInt(counter), true);
      assert.equal(readSealedHeader(d)?.counter ?? null, ok ? counter : null, `counter ${counter}`);
    }
  });

  test('nonceFromCounter refuses a counter outside [0, 2^53) itself (nonce uniqueness, defense in depth)', () => {
    const nonce = nonceFromCounter(COUNTER_LIMIT - 1);
    assert.deepEqual([...nonce], [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0]);
    assert.deepEqual([...nonceFromCounter(0)], new Array(12).fill(0));
    for (const c of [COUNTER_LIMIT, COUNTER_LIMIT + 2, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_VALUE]) {
      assert.throws(() => nonceFromCounter(c), (e: unknown) => e instanceof NonceError && e.code === 'counter_out_of_range', `counter ${c}`);
    }
  });

  test('the window edge: H − 255 is acceptable, H − 256 is not, H + 1000 is (replay-a)', () => {
    const w = new ReplayWindow();
    assert.equal(w.commit(5000), true);
    assert.equal(w.check(5000 - 255), true);
    assert.equal(w.check(5000 - 256), false);
    assert.equal(w.commit(5000 - 256), false);
    assert.equal(w.check(6000), true);
    assert.equal(w.commit(5000 - 255), true);
    assert.equal(w.commit(6000), true);
    // The commit of 6000 moved H, so 5000 − 255 is now below H − W and reads as not acceptable.
    assert.equal(w.check(5000 - 255), false);
  });

  test('non-integer and negative counters are refused', () => {
    const w = new ReplayWindow();
    for (const c of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.equal(w.check(c), false, String(c));
      assert.equal(w.commit(c), false, String(c));
    }
  });
});
