import { ProtocolError } from '../../../core/bytes.ts';
import { ReliableCore, decodeReliablePacket, seqDiff, type CoreInitialState } from '../../../net/reliable.ts';
import { runReceiverTrace, type ReceiverTrace } from '../../trace.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, fill, hex, u64, verdict, type Json } from '../record.ts';
import { dataPlaintext as pkt, u16le, u32le, varBytes, varU, varUPadded, type SynthMessage } from '../synth.ts';

/**
 * The reliability categories: `seq_diff`, `reliable_packet` and `receiver_trace` (CONTRACTS C6, C8;
 * C9 0x0B, 0x0D). Receiver traces run through the one TS trace engine (runReceiverTrace); their
 * plaintexts come from the packet synthesizer, plus a few written by the reference's own sender core
 * (C8 › Receiver traces › Sources).
 */

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

const note = (n: string | undefined): { note?: string } => (n === undefined ? {} : { note: n });

// ------------------------------------------------------------------ seq_diff

export function seqDiffRecords(): RecordSet {
  const set = new RecordSet();
  const pairs: [number, number][] = [
    [0, 0],
    [1, 0],
    [0, 1],
    [0xffff, 0xffff],
    [0x7fff, 0],
    [0x8000, 0],
    [0x8001, 0],
    [0, 0x7fff],
    [0, 0x8000],
    [0, 0x8001],
    [0xffff, 0],
    [0, 0xffff],
    [5, 0xfffb],
    [0xfffb, 5],
    [32, 0],
    [0, 32],
    [33, 0],
    [0, 33],
    [100, 68],
    [68, 100],
    [100, 67],
    [67, 100],
    [0x8000, 0xffff],
    [0xffff, 0x8000],
    [0x7fff, 0xffff],
    [0xffff, 0x7fff],
    [0x1234, 0x9234],
    [0x9234, 0x1234],
    [0x1234, 0x9233],
    [0x9233, 0x1234],
    [40000, 7000],
    [7000, 40000],
    [65534, 32767],
    [32766, 65535],
    [12345, 12345],
    [1, 0x8001],
  ];
  for (const [a, b] of pairs) set.add({ case: `sd-${a}-${b}`, in: { a, b }, out: { d: seqDiff(a, b) } });
  return set;
}

// ------------------------------------------------------------------ reliable_packet

export function reliablePacketRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeReliablePacket(b), ProtocolError);
    check(name, expect, v.ok);
    set.add({
      case: name,
      in: { bytes: hex(b) },
      out: v.ok
        ? {
            seq: v.value.seq,
            ack: v.value.ack,
            ackBits: v.value.ackBits,
            messages: v.value.messages.map((m): Json =>
              m.kind === 'unreliable' ? { kind: 'unreliable', bytes: hex(m.bytes) } : { kind: m.final ? 'final' : 'fragment', id: m.id, bytes: hex(m.bytes) },
            ),
          }
        : 'reject',
      ...note(n),
    });
  };
  const raw = (b: Uint8Array): SynthMessage => ({ k: 'raw', bytes: b });
  add('rp-header-only', pkt(1, 0, 0), 'accept', 'an empty body');
  add('rp-header-max', pkt(0xffff, 0xffff, 0xffffffff), 'accept');
  add('rp-header-le', concat(u16le(0x0201), u16le(0x0403), u32le(0x08070605)), 'accept');
  add('rp-unreliable', pkt(2, 1, 1, [{ k: 'u', b: bytes(0x41, 0x42) }]), 'accept');
  add('rp-unreliable-empty', pkt(2, 1, 1, [{ k: 'u', b: bytes() }]), 'accept', 'an empty unreliable message');
  add('rp-fragment', pkt(3, 0, 0, [{ k: 'f', id: 0, b: bytes(1, 2, 3) }]), 'accept');
  add('rp-final', pkt(3, 0, 0, [{ k: 'F', id: 7, b: bytes(9) }]), 'accept');
  add('rp-final-empty', pkt(3, 0, 0, [{ k: 'F', id: 0, b: bytes() }]), 'accept', 'an empty message is one empty final fragment');
  add('rp-id-max', pkt(4, 0, 0, [{ k: 'F', id: 0xffffffff, b: bytes(1) }]), 'accept', 'id 2^32 − 1');
  add(
    'rp-mixed',
    pkt(5, 4, 0x80000001, [
      { k: 'u', b: bytes(1) },
      { k: 'f', id: 10, b: bytes(2, 2) },
      { k: 'F', id: 11, b: bytes(3) },
      { k: 'u', b: bytes(4) },
    ]),
    'accept',
    'unreliable after reliable: wire order is kept',
  );
  add('rp-descending', pkt(6, 0, 0, [{ k: 'F', id: 9, b: bytes(9) }, { k: 'f', id: 8, b: bytes(8) }]), 'accept', 'descending ids');
  add('rp-repeated-id', pkt(6, 0, 0, [{ k: 'f', id: 3, b: bytes(1) }, { k: 'f', id: 3, b: bytes(2) }]), 'accept', 'a repeated id decodes; RX1 is judged by the receiver');
  add('rp-body-1167', pkt(7, 0, 0, [{ k: 'u', b: fill(1164, (i) => i) }]), 'accept', 'a 1175-byte plaintext: the largest body');
  add('rp-message-length-is-remaining', pkt(7, 0, 0, [{ k: 'u', b: fill(1000, (i) => i) }]), 'accept');
  add('rp-reject-body-1168', pkt(7, 0, 0, [{ k: 'u', b: fill(1165, (i) => i) }]), 'reject', 'over a field maximum: a body over 1167 bytes (step 8)');
  add('rp-reject-body-1168-raw', concat(pkt(7, 0, 0), fill(1168, () => 0)), 'reject', 'over a field maximum: a body over 1167 bytes, judged before parsing');
  add('rp-reject-7-bytes', fill(7, () => 0), 'reject', 'truncated: under the 8-byte header');
  add('rp-reject-empty', bytes(), 'reject', 'truncated');
  add('rp-reject-kind-3', pkt(1, 0, 0, [raw(bytes(3, 0))]), 'reject', 'out of range: a reserved kind (step 10)');
  add('rp-reject-kind-255', pkt(1, 0, 0, [{ k: 'u', b: bytes(1) }, raw(bytes(255))]), 'reject', 'out of range: a reserved kind (step 10)');
  add('rp-reject-empty-nonfinal', pkt(1, 0, 0, [{ k: 'f', id: 0, b: bytes() }]), 'reject', 'an empty non-final chunk (step 10)');
  add('rp-reject-trunc-kind-only', pkt(1, 0, 0, [raw(bytes(1))]), 'reject', 'truncated: a kind with no id');
  add('rp-reject-trunc-id', pkt(1, 0, 0, [raw(bytes(1, 0x80))]), 'reject', 'truncated: a varint id');
  add('rp-reject-trunc-length', pkt(1, 0, 0, [raw(bytes(0))]), 'reject', 'truncated: no length');
  add('rp-reject-trunc-chunk', pkt(1, 0, 0, [raw(concat(bytes(2), varU(5), varU(3), bytes(1, 2)))]), 'reject', 'truncated: a length beyond the remaining bytes');
  add('rp-reject-length-over-remaining', pkt(1, 0, 0, [raw(concat(bytes(0), varU(2), bytes(1)))]), 'reject', 'over a field maximum: a length bounded by the bytes remaining');
  add('rp-reject-noncanon-id', pkt(1, 0, 0, [raw(concat(bytes(2), varUPadded(5, 1), varBytes(bytes(1))))]), 'reject', 'non-canonical varint');
  add('rp-reject-noncanon-length', pkt(1, 0, 0, [raw(concat(bytes(0), varUPadded(1, 1), bytes(1)))]), 'reject', 'non-canonical varint');
  add('rp-reject-id-out-of-range', pkt(1, 0, 0, [raw(concat(bytes(1), bytes(0xff, 0xff, 0xff, 0xff, 0x10), varBytes(bytes(1))))]), 'reject', 'out of range: an id above 2^32 − 1');
  add('rp-reject-id-5th-continuation', pkt(1, 0, 0, [raw(concat(bytes(2), bytes(0xff, 0xff, 0xff, 0xff, 0x8f), varBytes(bytes(1))))]), 'reject', 'non-canonical varint (WP1-1)');
  add('rp-two-unreliable', pkt(9, 8, 0x7fffffff, [{ k: 'u', b: bytes(1) }, { k: 'u', b: bytes(2, 3) }]), 'accept');
  add('rp-fragment-two-byte-length', pkt(9, 0, 0, [{ k: 'f', id: 300, b: fill(200, (i) => i) }]), 'accept', 'a 2-byte id and length');
  add('rp-reject-kind-only-unreliable', pkt(1, 0, 0, [{ k: 'F', id: 1, b: bytes(1) }, raw(bytes(0, 0x80))]), 'reject', 'truncated: a length varint cut short');
  add('rp-reject-trailing-after-message', pkt(1, 0, 0, [{ k: 'u', b: bytes(1) }, raw(bytes(0))]), 'reject', 'truncated: a second message with no length');
  return set;
}

// ------------------------------------------------------------------ receiver_trace

type Ev = { event: 'tx'; count: number } | { event: 'rx'; plaintext: Uint8Array };
const tx = (count: number): Ev => ({ event: 'tx', count });
const rx = (plaintext: Uint8Array): Ev => ({ event: 'rx', plaintext });
const u = (b: Uint8Array): SynthMessage => ({ k: 'u', b });
const f = (id: number, b: Uint8Array): SynthMessage => ({ k: 'f', id, b });
const F = (id: number, b: Uint8Array): SynthMessage => ({ k: 'F', id, b });

const initJson = (i: CoreInitialState): Json => ({
  n: u64(i.n),
  acked: u64(i.acked),
  hasRemote: i.hasRemote,
  remoteSeq: i.remoteSeq,
  bits: i.bits,
  nextExpected: u64(i.nextExpected),
});

export function receiverTraceRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, maxMessage: number, events: readonly Ev[], init?: CoreInitialState, opts: { expect?: Expect; n?: string; codes?: string[] } = {}): void => {
    if (omitted(name)) return;
    const trace: ReceiverTrace = { maxMessage, events, ...(init === undefined ? {} : { init }) };
    const v = verdict(() => runReceiverTrace(trace), ProtocolError);
    check(name, opts.expect ?? 'accept', v.ok);
    if (v.ok && opts.codes !== undefined) {
      const got = v.value.map((r) => r.code);
      if (got.join(',') !== opts.codes.join(',')) throw new GeneratorError('unexpected_verdict', `${name}: built for codes ${opts.codes.join(',')}, the reference gave ${got.join(',')}`);
    }
    set.add({
      case: name,
      in: {
        maxMessage,
        ...(init === undefined ? {} : { init: initJson(init) }),
        events: events.map((e): Json => (e.event === 'tx' ? { event: 'tx', count: e.count } : { event: 'rx', plaintext: hex(e.plaintext) })),
      },
      out: v.ok
        ? {
            results: v.value.map((r): Json =>
              r.code === 'accept' || r.code === 'ignore_after_auth'
                ? {
                    code: r.code,
                    deliveries: r.deliveries.map((d) => ({ kind: d.kind, bytes: hex(d.bytes) })),
                    acknowledged: r.acknowledged.map((s) => u64(s)),
                    ack: r.ack,
                    ackBits: r.ackBits,
                  }
                : { code: r.code },
            ),
          }
        : 'reject',
      ...note(opts.n),
    });
  };
  const M = 1 << 20;
  const init = (o: Partial<CoreInitialState>): CoreInitialState => ({ n: 0, acked: 0, hasRemote: false, remoteSeq: 0, bits: 0, nextExpected: 0, ...o });

  // (a) the diff = 32 bitfield edge.
  add('rx-a-1', M, [rx(pkt(1, 0, 0)), rx(pkt(33, 0, 0)), rx(pkt(1, 0, 0))], undefined, { codes: ['accept', 'accept', 'ignore_after_auth'], n: 'd = 32 sets bit 31 for seq 1' });
  add('rx-a-2', M, [rx(pkt(1, 0, 0)), rx(pkt(2, 0, 0)), rx(pkt(34, 0, 0)), rx(pkt(2, 0, 0))], undefined, { codes: ['accept', 'accept', 'accept', 'ignore_after_auth'], n: 'd = 32 shifts the old bits out and keeps bit 31' });
  add('rx-a-3', M, [rx(pkt(1, 0, 0)), rx(pkt(34, 0, 0)), rx(pkt(2, 0, 0))], undefined, { codes: ['accept', 'accept', 'accept'], n: 'd = 33 clears every bit; seq 2 is d = −32, accepted' });
  // (b) diff −32 with the bit clear (ACCEPT) and set (IGNORE-AFTER-AUTH).
  add('rx-b-1', M, [rx(pkt(33, 0, 0)), rx(pkt(1, 0, 0, [u(bytes(1))]))], undefined, { codes: ['accept', 'accept'] });
  add('rx-b-2', M, [rx(pkt(33, 0, 0)), rx(pkt(1, 0, 0)), rx(pkt(1, 0, 0, [u(bytes(1))]))], undefined, { codes: ['accept', 'accept', 'ignore_after_auth'] });
  // (c) diff −33.
  add('rx-c', M, [rx(pkt(34, 0, 0)), rx(pkt(1, 0, 0, [u(bytes(1))]))], undefined, { codes: ['accept', 'ignore_after_auth'], n: 'stale: the body is not parsed' });
  // (d) identical and differing duplicate fragments (RX1).
  add('rx-d-1', M, [rx(pkt(1, 0, 0, [f(1, bytes(0x61, 0x62))])), rx(pkt(2, 0, 0, [f(1, bytes(0x61, 0x62))])), rx(pkt(3, 0, 0, [F(0, bytes(0x30))]))], undefined, { codes: ['accept', 'accept', 'accept'], n: 'an identical stored duplicate' });
  add('rx-d-2', M, [rx(pkt(1, 0, 0, [f(1, bytes(0x61, 0x62))])), rx(pkt(2, 0, 0, [f(1, bytes(0x61, 0x63))]))], undefined, { codes: ['accept', 'fatal'], n: 'a stored duplicate with different bytes' });
  add('rx-d-3', M, [rx(pkt(1, 0, 0, [f(1, bytes(0x61))])), rx(pkt(2, 0, 0, [F(1, bytes(0x61))]))], undefined, { codes: ['accept', 'fatal'], n: 'a stored duplicate with a different final flag' });
  add('rx-d-4', M, [rx(pkt(1, 0, 0, [f(2, bytes(5)), f(2, bytes(5))]))], undefined, { codes: ['accept'], n: 'an identical repeat within one packet' });
  add('rx-d-5', M, [rx(pkt(1, 0, 0, [f(2, bytes(5)), f(2, bytes(6))]))], undefined, { codes: ['fatal'], n: 'a differing repeat within one packet' });
  add('rx-d-6', M, [rx(pkt(1, 0, 0, [f(1, bytes(7))])), rx(pkt(2, 0, 0, [f(1, bytes(7, 7))]))], undefined, { codes: ['accept', 'fatal'], n: 'a stored duplicate of a different length' });
  // (e) an ack of a never-sent packet.
  add('rx-e-1', M, [rx(pkt(1, 1, 0))], undefined, { codes: ['fatal'], n: 'n = 0, ack 1' });
  add('rx-e-2', M, [tx(5), rx(pkt(1, 6, 0))], undefined, { codes: ['tx_ok', 'fatal'], n: 'n = 5, ack 6' });
  add('rx-e-3', M, [tx(5), rx(pkt(1, 5, 0x0f))], undefined, { codes: ['tx_ok', 'accept'], n: 'n = 5, ack 5: the boundary is accepted' });
  // (f) an id ≥ next + 1024.
  add('rx-f-1', M, [rx(pkt(1, 0, 0, [f(1024, bytes(1))]))], undefined, { codes: ['fatal'] });
  add('rx-f-2', M, [rx(pkt(1, 0, 0, [f(1023, bytes(1))]))], undefined, { codes: ['accept'], n: 'id 1023 is stored' });
  add('rx-f-3', M, [rx(pkt(1, 0, 0, [F(0, bytes(1)), f(1025, bytes(1))]))], undefined, { codes: ['fatal'], n: 'judged against nextExpected before the packet: 1025 ≥ 0 + 1024' });
  // (g) empty, exactly-maximum and maximum + 1 messages.
  add('rx-g-1', 10, [rx(pkt(1, 0, 0, [F(0, bytes())]))], undefined, { codes: ['accept'], n: 'an empty message' });
  add('rx-g-2', 10, [rx(pkt(1, 0, 0, [f(0, fill(6, (i) => i)), F(1, fill(4, (i) => 0x10 + i))]))], undefined, { codes: ['accept'], n: 'exactly the maximum' });
  add('rx-g-3', 10, [rx(pkt(1, 0, 0, [f(0, fill(6, (i) => i)), F(1, fill(5, (i) => 0x10 + i))]))], undefined, { codes: ['fatal'], n: 'maximum + 1' });
  add('rx-g-4', 0, [rx(pkt(1, 0, 0, [F(0, bytes())])), rx(pkt(2, 0, 0, [F(1, bytes(1))]))], undefined, { codes: ['accept', 'fatal'], n: 'a maximum of 0: only empty messages' });
  // (h) acks inside and outside the newest 256.
  add('rx-h-1', M, [tx(300), rx(pkt(1, 300, 0x80000001))], undefined, { codes: ['tx_ok', 'accept'], n: 'names 300, 299 and 268: all inside' });
  add('rx-h-2', M, [tx(300), rx(pkt(1, 40, 0xffffffff)), tx(1)], undefined, { codes: ['tx_ok', 'accept', 'tx_ok'], n: 'names 8..40: outside the newest 256, so none is reported; acked still becomes 40' });
  add('rx-h-3', M, [tx(300), rx(pkt(1, 60, 0xffffffff))], undefined, { codes: ['tx_ok', 'accept'], n: 'names 28..60: 45..60 are inside' });
  add('rx-h-4', M, [tx(300), rx(pkt(1, 290, 0)), rx(pkt(2, 300, 0xffffffff))], undefined, { codes: ['tx_ok', 'accept', 'accept'], n: 'an already acknowledged seq is not reported again' });
  // (i) the 16-bit wrap, locally and remotely.
  add('rx-i-1', M, [tx(30000), rx(pkt(1, 30000, 0)), tx(30000), rx(pkt(2, 60000, 0)), tx(30000), rx(pkt(3, 90000 & 0xffff, 1)), tx(32767), rx(pkt(4, 122767 & 0xffff, 0))], undefined, {
    codes: ['tx_ok', 'accept', 'tx_ok', 'accept', 'tx_ok', 'accept', 'tx_ok', 'accept'],
    n: '122,767 sends; each rx acknowledges the newest seq',
  });
  add('rx-i-2', M, [rx(pkt(40000, 0, 0)), rx(pkt(65530, 0, 0)), rx(pkt(5, 0, 0)), rx(pkt(65535, 0, 0)), rx(pkt(20000, 0, 0)), rx(pkt(52000, 0, 0))], undefined, {
    codes: ['accept', 'accept', 'accept', 'accept', 'accept', 'accept'],
    n: 'remote seqs cross 0xFFFF → 0 in steps below 2^15; 65535 arrives late (d = −6)',
  });
  // (j) the S2 limit.
  add('rx-j-1', M, [tx(32767), tx(1), rx(pkt(1, 0, 0))], undefined, { codes: ['tx_ok', 'tx_fatal'] });
  add('rx-j-2', M, [tx(32767), rx(pkt(1, 0, 0)), rx(pkt(2, 0, 0)), rx(pkt(3, 0, 0xffffffff)), tx(1)], undefined, { codes: ['tx_ok', 'accept', 'accept', 'accept', 'tx_fatal'], n: 'one-way loss: acks that do not advance never extend the limit' });
  add('rx-j-3', M, [tx(32767), rx(pkt(1, 1, 0)), tx(1)], undefined, { codes: ['tx_ok', 'accept', 'tx_ok'], n: 'an ack of seq 1 moves the limit by one' });
  // (k) the over-maximum FATAL firing before the final fragment arrives.
  add('rx-k-1', 10, [rx(pkt(1, 0, 0, [f(0, fill(8, (i) => i))])), rx(pkt(2, 0, 0, [f(1, fill(3, (i) => i))]))], undefined, { codes: ['accept', 'fatal'] });
  add('rx-k-2', 10, [rx(pkt(1, 0, 0, [f(0, fill(11, (i) => i))]))], undefined, { codes: ['fatal'], n: 'one non-final fragment over the maximum' });
  add('rx-k-3', 10, [rx(pkt(1, 0, 0, [f(1, fill(3, (i) => i)), F(2, bytes(1))])), rx(pkt(2, 0, 0, [f(0, fill(8, (i) => i))]))], undefined, {
    codes: ['accept', 'fatal'],
    n: 'fragments that become contiguous are judged as they would be appended',
  });
  // (l) a reordered (not newest) packet whose acks are not processed.
  add('rx-l-1', M, [tx(10), rx(pkt(5, 3, 0)), rx(pkt(4, 10, 0xffffffff)), tx(1)], undefined, { codes: ['tx_ok', 'accept', 'accept', 'tx_ok'], n: 'seq 4 is older: its acks are not processed' });
  add('rx-l-2', M, [tx(10), rx(pkt(5, 0, 0)), rx(pkt(4, 20, 0))], undefined, { codes: ['tx_ok', 'accept', 'accept'], n: 'an older packet whose ack names a never-sent packet: not processed, so ACCEPT' });
  // (m) plaintexts of 1175 (ACCEPT) and 1176 bytes (FATAL).
  add('rx-m-1', M, [rx(pkt(1, 0, 0, [u(fill(1164, (i) => i))]))], undefined, { codes: ['accept'], n: 'body 1167' });
  add('rx-m-2', M, [rx(pkt(1, 0, 0, [u(fill(1165, (i) => i))]))], undefined, { codes: ['fatal'], n: 'body 1168' });
  // (n) differing repeats below and at nextExpected.
  add('rx-n-1', M, [rx(pkt(1, 0, 0, [F(0, bytes(1))])), rx(pkt(2, 0, 0, [F(0, bytes(2)), F(0, bytes(3)), u(bytes(4))]))], undefined, { codes: ['accept', 'accept'], n: 'ids below nextExpected are never compared' });
  add('rx-n-2', M, [rx(pkt(1, 0, 0, [F(0, bytes(0x61)), F(0, bytes(0x62))]))], undefined, { codes: ['fatal'], n: 'judged before anything changes: nothing is delivered' });
  // (o) n = 5 and a newest packet with ack = 65535.
  add('rx-o', M, [rx(pkt(1, 65535, 0xffffffff))], init({ n: 5 }), { codes: ['accept'], n: 'back = 6: names nothing' });
  // (p) initial states where a u32 port would wrap.
  add('rx-p-1', M, [rx(pkt(101, 0, 0, [F(0xffffffff, bytes(0x7a))])), rx(pkt(102, 0, 0, [F(1022, bytes(1)), f(0, bytes(2))]))], init({ hasRemote: true, remoteSeq: 100, nextExpected: 0xffffffff }), {
    codes: ['accept', 'accept'],
    n: 'nextExpected 2^32 − 1: id 2^32 − 1 is delivered; then every id is below nextExpected',
  });
  add('rx-p-2', M, [rx(pkt(101, 0, 0, [F(1022, bytes(1)), f(0xffffffff, bytes(2)), F(0, bytes())]))], init({ hasRemote: true, remoteSeq: 100, nextExpected: 2 ** 32 }), { codes: ['accept'], n: 'nextExpected 2^32: every fragment is a retransmission' });
  add('rx-p-3', M, [rx(pkt(101, 0, 0, [f(1022, bytes(1))]))], init({ hasRemote: true, remoteSeq: 100, nextExpected: 0xffffffff }), {
    codes: ['accept'],
    n: 'a u32 window end would wrap to 1022 and call this out of window',
  });
  add('rx-p-4', M, [rx(pkt(101, 0, 0, [f(0xffffffff, bytes(1))])), rx(pkt(102, 0, 0, [F(0xffffffff, bytes(1))]))], init({ hasRemote: true, remoteSeq: 100, nextExpected: 0xfffffc00 }), {
    codes: ['accept', 'fatal'],
    n: 'id 2^32 − 1 inside the window of nextExpected 2^32 − 1024, stored; a differing copy is FATAL',
  });

  // Further shapes: initial states, seq handling, delivery order, TS sender output.
  add('rx-dup-seq', M, [rx(pkt(7, 0, 0, [u(bytes(1))])), rx(pkt(7, 0, 0, [u(bytes(2))]))], undefined, { codes: ['accept', 'ignore_after_auth'], n: 'd = 0' });
  add('rx-delivery-order', M, [rx(pkt(1, 0, 0, [u(bytes(0x75, 1)), F(1, bytes(0x62)), u(bytes(0x75, 2)), F(0, bytes(0x61))]))], undefined, { codes: ['accept'], n: 'reliable messages in id order, then unreliable in wire order' });
  add('rx-reassembly-out-of-order', M, [
    rx(pkt(1, 0, 0, [F(2, bytes(3))])),
    rx(pkt(2, 0, 0, [f(1, bytes(2))])),
    rx(pkt(3, 0, 0, [f(0, bytes(1)), F(4, bytes(5))])),
    rx(pkt(4, 0, 0, [f(3, bytes(4))])),
  ], undefined, { codes: ['accept', 'accept', 'accept', 'accept'], n: 'two messages assembled from fragments that arrive in reverse' });
  add('rx-reserved-kind', M, [rx(pkt(1, 0, 0, [raw(bytes(3, 0))]))], undefined, { codes: ['fatal'] });
  add('rx-empty-nonfinal', M, [rx(pkt(1, 0, 0, [f(0, bytes())]))], undefined, { codes: ['fatal'], n: 'an empty non-final chunk' });
  add('rx-truncated-body', M, [rx(pkt(1, 0, 0, [raw(bytes(2, 0, 5, 1))]))], undefined, { codes: ['fatal'] });
  add('rx-short-plaintext', M, [rx(fill(7, () => 0))], undefined, { codes: ['fatal'], n: 'under the 8-byte header (step 8)' });
  add('rx-empty-plaintext', M, [rx(bytes())], undefined, { codes: ['fatal'] });
  add('rx-stale-not-parsed', M, [rx(pkt(100, 0, 0)), rx(pkt(60, 0, 0, [raw(bytes(9))]))], undefined, { codes: ['accept', 'ignore_after_auth'], n: 'a stale packet with a malformed body: step 9 comes first' });
  add('rx-dup-acks-not-processed', M, [tx(3), rx(pkt(1, 0, 0)), rx(pkt(1, 3, 7))], undefined, { codes: ['tx_ok', 'accept', 'ignore_after_auth'], n: 'a duplicate never acknowledges' });
  add('rx-init-acked', M, [tx(2), rx(pkt(51, 4, 0xffffffff))], init({ n: 3, acked: 2, hasRemote: true, remoteSeq: 50, bits: 0xf0f0f0f0, nextExpected: 77 }), {
    codes: ['tx_ok', 'accept'],
    n: 'seqs 1..2 start acknowledged; the ack names 1..4, and 3 and 4 are reported',
  });
  add('rx-init-bits', M, [rx(pkt(49, 0, 0)), rx(pkt(48, 0, 0)), rx(pkt(18, 0, 0))], init({ hasRemote: true, remoteSeq: 50, bits: 0x00000001 }), {
    codes: ['ignore_after_auth', 'accept', 'accept'],
    n: 'bit 0 marks seq 49 received',
  });
  add('rx-init-high-n', M, [rx(pkt(1, (2 ** 52 - 1) % 65536, 0)), tx(32767), tx(1)], init({ n: 2 ** 52 - 1, acked: 2 ** 52 - 32768, hasRemote: true }), {
    codes: ['accept', 'tx_ok', 'tx_fatal'],
    n: 'n = 2^52 − 1 and n − acked = 2^15 − 1; acking n moves the S2 limit to n + 2^15',
  });
  add('rx-init-fragments-below', M, [rx(pkt(201, 0, 0, [F(76, bytes(1)), F(77, bytes(2))]))], init({ hasRemote: true, remoteSeq: 200, nextExpected: 77 }), { codes: ['accept'], n: 'id 76 is below nextExpected' });
  // Invalid initial states are trace rejects (C8).
  add('rx-reject-init-acked-above-n', M, [], init({ n: 1, acked: 2, hasRemote: true }), { expect: 'reject', n: 'acked > n' });
  add('rx-reject-init-s2', M, [], init({ n: 32768, acked: 0 }), { expect: 'reject', n: 'n − acked = 2^15' });
  add('rx-reject-init-n-2^52', M, [], init({ n: 2 ** 52, acked: 2 ** 52 - 1, hasRemote: true }), { expect: 'reject', n: 'n = 2^52' });
  add('rx-reject-init-next-above-2^32', M, [], init({ hasRemote: true, nextExpected: 2 ** 32 + 1 }), { expect: 'reject' });
  add('rx-reject-init-remote-without', M, [], init({ remoteSeq: 1 }), { expect: 'reject', n: 'remoteSeq without a remote' });
  add('rx-reject-init-bits-without', M, [], init({ bits: 1 }), { expect: 'reject', n: 'bits without a remote' });
  add('rx-reject-init-acked-without', M, [], init({ n: 2, acked: 1 }), { expect: 'reject', n: 'acked above 0 without a remote' });
  add('rx-reject-init-next-without', M, [], init({ nextExpected: 1 }), { expect: 'reject', n: 'nextExpected above 0 without a remote' });
  add('rx-reject-max-message', 2 ** 20 + 1, [rx(pkt(1, 0, 0))], undefined, { expect: 'reject', n: 'maxMessage above 2^20' });
  add('rx-max-message-2^20', 2 ** 20, [rx(pkt(1, 0, 0))], undefined, { codes: ['accept'] });

  // TS sender output: the reference's own core writes the plaintexts.
  const sender = new ReliableCore({ maxSendMessage: M });
  const big = fill(3000, (i) => (i * 7) & 0xff);
  const id = sender.sendReliable(big); // ids 0..2: chunks of 1159, 1159 and 682 bytes
  sender.sendReliable(bytes()); // id 3: an empty final fragment
  const t1 = sender.sendUnreliable(bytes(0xaa));
  const p1 = sender.writePacket({ fragmentIds: [id], tickets: [] });
  const p2 = sender.writePacket({ fragmentIds: [id + 1], tickets: [] });
  const p3 = sender.writePacket({ fragmentIds: [id + 2, id + 3], tickets: [t1] });
  const p4 = sender.writePacket({ fragmentIds: [id + 1], tickets: [] });
  add('rx-ts-sender', 3000, [rx(p3.bytes), rx(p1.bytes), rx(p2.bytes), rx(p4.bytes), rx(p1.bytes)], undefined, {
    codes: ['accept', 'accept', 'accept', 'accept', 'ignore_after_auth'],
    n: 'packets written by the reference sender, out of order; a retransmission in a new packet; a repeated packet',
  });
  const back = new ReliableCore({ maxSendMessage: M });
  back.sendReliable(fill(10, (i) => i));
  const q1 = back.writePacket({ fragmentIds: [0], tickets: [] });
  const q2 = back.writePacket({ fragmentIds: [0], tickets: [] });
  add('rx-ts-sender-retransmit', M, [rx(q2.bytes), rx(q1.bytes)], undefined, { codes: ['accept', 'accept'], n: 'a retransmission arrives first; the original copy is below nextExpected' });
  return set;
}

const raw = (b: Uint8Array): SynthMessage => ({ k: 'raw', bytes: b });
