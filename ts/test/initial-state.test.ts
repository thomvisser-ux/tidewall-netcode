import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import { ReliableCore, type CoreInitialState } from '../src/net/reliable.ts';

/**
 * The reliable core's test-only initial-state constructor (CONTRACTS C8 receiver traces, WP-T 10):
 * local seqs 1..acked acknowledged, (acked, n] unacknowledged and fragment-free, nothing stored or
 * queued; valid only under C8's rules, and an invalid state is a trace reject (ProtocolError).
 */

const base: CoreInitialState = { n: 0, acked: 0, hasRemote: false, remoteSeq: 0, bits: 0, nextExpected: 0 };
const core = (init: Partial<CoreInitialState>): ReliableCore => ReliableCore.fromInitialState({}, { ...base, ...init });

function pkt(seq: number, ack: number, ackBits: number, frags: { id: number; c: number[]; fin?: boolean }[] = []): Uint8Array {
  const w = new ByteWriter(64).u16(seq).u16(ack).u32(ackBits);
  for (const f of frags) w.u8(f.fin === false ? 1 : 2).varU(f.id).varBytes(new Uint8Array(f.c));
  return w.finish();
}

describe('reliable core initial state (WP-T 10)', () => {
  test('the state means what C8 says: acks, ack state, and the S2 count follow from it', () => {
    const c = core({ n: 10, acked: 5, hasRemote: true, remoteSeq: 300, bits: 0b101, nextExpected: 3 });
    assert.deepEqual(c.ackState(), { ack: 300, ackBits: 0b101 });
    const r = c.receive(pkt(301, 7, 0b1));
    assert.equal(r.disposition, 'accept');
    assert.deepEqual(r.disposition === 'accept' && r.acknowledged, [6, 7], 'seqs up to acked were already acknowledged');
    assert.equal(c.writePacket({ fragmentIds: [], tickets: [] }).seq, 11);
    // Ids below nextExpected are retransmissions of delivered fragments: skipped.
    const skip = c.receive(pkt(302, 11, 0, [{ id: 2, c: [1] }]));
    assert.deepEqual(skip.disposition === 'accept' && skip.deliveries, []);
  });

  test('n = 5 and a newest packet with ack = 65535 is ACCEPT, acknowledging nothing (rx-o)', () => {
    const r = core({ n: 5 }).receive(pkt(1, 65535, 0xffffffff));
    assert.equal(r.disposition, 'accept');
    assert.deepEqual(r.disposition === 'accept' && r.acknowledged, []);
  });

  test('nextExpected = 2^32 − 1 delivers the last id; at 2^32 every fragment is a retransmission (rx-p)', () => {
    const c = core({ hasRemote: true, nextExpected: 2 ** 32 - 1 });
    const r = c.receive(pkt(1, 0, 0, [{ id: 2 ** 32 - 1, c: [7] }]));
    assert.deepEqual(r.disposition === 'accept' && r.deliveries.map((d) => [...d.bytes]), [[7]]);
    const d = core({ hasRemote: true, nextExpected: 2 ** 32 });
    const s = d.receive(pkt(1, 0, 0, [{ id: 2 ** 32 - 1, c: [8] }, { id: 0, c: [9] }]));
    assert.equal(s.disposition, 'accept');
    assert.deepEqual(s.disposition === 'accept' && s.deliveries, []);
  });

  test('an invalid initial state is a trace reject', () => {
    const invalid: [string, Partial<CoreInitialState>][] = [
      ['acked > n', { n: 3, acked: 4, hasRemote: true }],
      ['n ≥ 2^52', { n: 2 ** 52 }],
      ['n − acked ≥ 2^15', { n: 2 ** 15 }],
      ['nextExpected > 2^32', { hasRemote: true, nextExpected: 2 ** 32 + 1 }],
      ['no remote, remoteSeq set', { remoteSeq: 1 }],
      ['no remote, bits set', { bits: 1 }],
      ['acked without a remote', { n: 2, acked: 1 }],
      ['nextExpected without a remote', { nextExpected: 1 }],
      ['a fractional n', { n: 1.5 }],
      ['remoteSeq over u16', { hasRemote: true, remoteSeq: 65536 }],
    ];
    for (const [name, init] of invalid) assert.throws(() => core(init), ProtocolError, name);
    assert.doesNotThrow(() => core({ n: 2 ** 15 - 1 }));
    assert.doesNotThrow(() => core({ n: 2 ** 52 - 1, acked: 2 ** 52 - 1, hasRemote: true }));
  });
});
