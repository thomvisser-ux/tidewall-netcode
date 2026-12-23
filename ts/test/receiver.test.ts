import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { ReliableCore } from '../src/net/reliable.ts';

/**
 * The reliable receive path, PROTOCOL §Receive processing Data steps 8–12, §Sequence model,
 * §Fragments and delivery and RX1–RX3. Packets are synthesized byte by byte, so shapes a
 * conforming sender never emits (conflicting repeats, empty non-final chunks, out-of-window
 * ids) reach the receiver.
 */

type Msg = { u: Uint8Array } | { id: number; c: Uint8Array; fin?: boolean };
type Code = 'accept' | 'ignore_after_auth' | 'fatal';

const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);
const text = (b: Uint8Array): string => new TextDecoder().decode(b);

function pkt(seq: number, msgs: Msg[], ack = 0, ackBits = 0): Uint8Array {
  const w = new ByteWriter(64).u16(seq & 0xffff).u16(ack).u32(ackBits);
  for (const m of msgs) {
    if ('u' in m) w.u8(0).varBytes(m.u);
    else w.u8(m.fin === false ? 1 : 2).varU(m.id).varBytes(m.c);
  }
  return w.finish();
}

function make(maxReceiveMessage = 1 << 20): ReliableCore {
  return new ReliableCore({ maxReceiveMessage });
}

/** Has the core write `count` packets with empty plans (local seqs n+1..n+count), as a C8 `tx` event does. */
function sendEmpty(e: ReliableCore, count: number): void {
  for (let i = 0; i < count; i++) e.writePacket({ fragmentIds: [], tickets: [] });
}

function rx(e: ReliableCore, p: Uint8Array): { code: Code; got: string[] } {
  const r = e.receive(p);
  if (r.disposition !== 'accept') return { code: r.disposition, got: [] };
  return { code: 'accept', got: r.deliveries.map((d) => `${d.reliable ? 'r' : 'u'}:${text(d.bytes)}`) };
}

describe('reliable receiver (Data steps 8–12)', () => {
  test('step 8: a 1175-byte plaintext (1167-byte body) is ACCEPT and a 1176-byte one FATAL (rx-m)', () => {
    const ok = pkt(1, [{ u: new Uint8Array(1164).fill(0x61) }]);
    assert.equal(ok.length, 1175);
    assert.equal(rx(make(), ok).code, 'accept');
    const over = pkt(1, [{ u: new Uint8Array(1165).fill(0x61) }]);
    assert.equal(over.length, 1176);
    assert.equal(rx(make(), over).code, 'fatal');
    assert.equal(rx(make(), new Uint8Array(7)).code, 'fatal');
  });

  test('step 8 precedes step 9: an oversize body on a duplicate seq is FATAL, not IGNORE-AFTER-AUTH', () => {
    const e = make();
    assert.equal(rx(e, pkt(5, [])).code, 'accept');
    assert.equal(rx(e, pkt(5, [{ u: new Uint8Array(1165) }])).code, 'fatal');
  });

  test('step 9: a duplicate or stale seq is IGNORE-AFTER-AUTH and its body is not parsed', () => {
    const e = make();
    assert.equal(rx(e, pkt(100, [])).code, 'accept');
    const garbage = new Uint8Array([0xff, 0xff]); // kind 255 would be FATAL if parsed
    const dup = new Uint8Array([...pkt(100, []), ...garbage]);
    assert.equal(rx(e, dup).code, 'ignore_after_auth');
    const stale = new Uint8Array([...pkt(100 - 33, []), ...garbage]);
    assert.equal(rx(e, stale).code, 'ignore_after_auth');
  });

  test('step 10: an empty non-final chunk is FATAL; an empty final fragment is an empty message', () => {
    assert.equal(rx(make(), pkt(1, [{ id: 0, c: new Uint8Array(0), fin: false }])).code, 'fatal');
    assert.deepEqual(rx(make(), pkt(1, [{ id: 0, c: new Uint8Array(0) }])), { code: 'accept', got: ['r:'] });
  });

  test('step 11: a fragment id at nextExpected + 1024 is FATAL; + 1023 is stored (rx-f)', () => {
    assert.equal(rx(make(), pkt(1, [{ id: 1024, c: bytes('x') }])).code, 'fatal');
    assert.deepEqual(rx(make(), pkt(1, [{ id: 1023, c: bytes('x') }])), { code: 'accept', got: [] });
  });

  test('RX1: a differing duplicate of a stored fragment is FATAL; an identical one is accepted (rx-d)', () => {
    const e = make();
    assert.equal(rx(e, pkt(1, [{ id: 1, c: bytes('one'), fin: false }])).code, 'accept');
    assert.equal(rx(e, pkt(2, [{ id: 1, c: bytes('one'), fin: false }])).code, 'accept');
    assert.equal(rx(e, pkt(3, [{ id: 1, c: bytes('ONE'), fin: false }])).code, 'fatal');
    const f = make();
    assert.equal(rx(f, pkt(1, [{ id: 1, c: bytes('one'), fin: false }])).code, 'accept');
    assert.equal(rx(f, pkt(2, [{ id: 1, c: bytes('one') }])).code, 'fatal', 'a differing final flag is a difference');
  });

  test('RX1 within one packet: a differing repeat below nextExpected is ACCEPT, at nextExpected FATAL (rx-n)', () => {
    const e = make();
    assert.deepEqual(rx(e, pkt(1, [{ id: 0, c: bytes('a') }])), { code: 'accept', got: ['r:a'] });
    assert.deepEqual(rx(e, pkt(2, [{ id: 0, c: bytes('b') }, { id: 0, c: bytes('c') }])), { code: 'accept', got: [] });
    // Id 1's first copy would complete a message; the conflict is judged before anything changes.
    assert.equal(rx(e, pkt(3, [{ id: 1, c: bytes('d') }, { id: 1, c: bytes('e') }])).code, 'fatal');
  });

  test('a FATAL packet changes nothing: the same fragment, resent clean, is then delivered', () => {
    const e = make();
    assert.equal(rx(e, pkt(1, [{ id: 0, c: bytes('ok') }, { id: 5, c: bytes('x') }, { id: 5, c: bytes('y') }])).code, 'fatal');
    assert.deepEqual(rx(e, pkt(1, [{ id: 0, c: bytes('ok') }])), { code: 'accept', got: ['r:ok'] });
  });

  test('the over-maximum FATAL fires before the final fragment arrives (rx-k)', () => {
    const e = make(2000);
    const chunk = new Uint8Array(1000).fill(0x62);
    assert.equal(rx(e, pkt(1, [{ id: 0, c: chunk, fin: false }])).code, 'accept');
    assert.equal(rx(e, pkt(2, [{ id: 1, c: chunk, fin: false }])).code, 'accept');
    assert.equal(rx(e, pkt(3, [{ id: 2, c: bytes('z'), fin: false }])).code, 'fatal');
  });

  test('exactly-maximum and maximum + 1 messages (rx-g)', () => {
    assert.equal(rx(make(1000), pkt(1, [{ id: 0, c: new Uint8Array(1000) }])).code, 'accept');
    assert.equal(rx(make(999), pkt(1, [{ id: 0, c: new Uint8Array(1000) }])).code, 'fatal');
  });

  test('acknowledgements are processed only from the newest packet (rx-l)', () => {
    const e = make();
    sendEmpty(e, 3);
    assert.equal(rx(e, pkt(10, [], 3)).code, 'accept');
    // Seq 9 is older than 10 and not yet received: accepted, but its ack (7, never sent) is not processed.
    assert.equal(rx(e, pkt(9, [], 7)).code, 'accept');
    // On the newest packet the same ack is FATAL (rx-e).
    assert.equal(rx(e, pkt(11, [], 7)).code, 'fatal');
  });

  test('n = 5 and a newest packet with ack = 65535 is ACCEPT, acknowledging nothing (rx-o)', () => {
    const e = make();
    sendEmpty(e, 5);
    assert.equal(rx(e, pkt(1, [], 65535, 0xffffffff)).code, 'accept');
  });

  test('delivery order: completed reliable messages in id order, then unreliable in wire order', () => {
    const e = make();
    const got = rx(e, pkt(1, [{ u: bytes('u1') }, { id: 1, c: bytes('m1') }, { u: bytes('u2') }, { id: 0, c: bytes('m0') }]));
    assert.deepEqual(got, { code: 'accept', got: ['r:m0', 'r:m1', 'u:u1', 'u:u2'] });
  });
});
