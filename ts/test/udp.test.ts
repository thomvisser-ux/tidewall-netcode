import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { bindUdp, formatAddress } from '../src/net/udp.ts';

/**
 * The UDP driver builds addresses canonically (SPEC §4.4): an IPv4-mapped IPv6 source
 * (::ffff:a.b.c.d, in any case) becomes plain IPv4, so a dual-stack listener names an IPv4 peer the
 * way an IPv4 socket would (review finding S2).
 */

describe('UDP driver addresses (review S2)', () => {
  test('formatAddress maps IPv4-mapped IPv6 to IPv4, case-insensitively, and leaves others alone', () => {
    assert.equal(formatAddress('::ffff:10.0.0.1', 5), '10.0.0.1:5');
    assert.equal(formatAddress('::FFFF:10.0.0.1', 5), '10.0.0.1:5');
    assert.equal(formatAddress('10.0.0.1', 5), '10.0.0.1:5');
    assert.equal(formatAddress('2001:db8::1', 5), '[2001:db8::1]:5');
    assert.equal(formatAddress('::ffff:abcd:1', 5), '[::ffff:abcd:1]:5', 'not a dotted IPv4 tail');
  });

  test('a dual-stack socket names a udp4 sender by its IPv4 address', async () => {
    const dual = await bindUdp('::', 0);
    const v4 = await bindUdp('127.0.0.1', 0);
    const port = Number(dual.address.slice(dual.address.lastIndexOf(':') + 1));
    try {
      const from = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('no datagram')), 3000);
        dual.onReceive((f) => {
          clearTimeout(timer);
          resolve(f);
        });
        v4.send(`127.0.0.1:${port}`, new Uint8Array([1]));
      });
      assert.equal(from, v4.address);
    } finally {
      dual.close();
      v4.close();
    }
  });
});
