import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { ConfigError, type ConfigErrorReason } from '../src/core/config.ts';
import { DEFAULT_RELIABLE_CONFIG, ReliableCore, SendError, WriteError, decodeReliablePacket, type BodyMessage, type PacketPlan, type ReliableConfig } from '../src/net/reliable.ts';

/**
 * The C6 core's send side: submission (S3, S4, S6, the byte-bounded queues and tickets) and
 * write_packet (S1, S2, S5, the 1175-byte limit, plan validation, atomicity).
 */

const EMPTY: PacketPlan = { fragmentIds: [], tickets: [] };

function core(config: Partial<ReliableConfig> = {}): ReliableCore {
  return new ReliableCore(config);
}

function fragments(bytes: Uint8Array): Extract<BodyMessage, { kind: 'fragment' }>[] {
  return decodeReliablePacket(bytes).messages.flatMap((m) => (m.kind === 'fragment' ? [m] : []));
}

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof SendError || e instanceof WriteError) return e.code;
    throw e;
  }
  return 'ok';
}

/** A Data plaintext from the peer acknowledging local seq `ack` (no other bits). */
function ackFrom(seq: number, ack: number): Uint8Array {
  return new ByteWriter(8).u16(seq).u16(ack & 0xffff).u32(0).finish();
}

/**
 * C-E15 parity with Rust's Config::new (local defaults, not conformance): a reliable queue bound
 * below maxSendMessage + 1 is refused (Rust QueueBelowMaxMessage, 0x1534), as is either queue
 * bound above 2^30 (Rust QueueTooLarge); the default reliable queue is 2 MiB. Each refusal is the
 * shared ConfigError naming the field.
 */
describe('reliable Config queue bounds (C-E15 parity)', () => {
  const refused = (field: string, reason: ConfigErrorReason, config: Partial<ReliableConfig>): void =>
    assert.throws(() => core(config), (e: unknown) => e instanceof ConfigError && e.field === field && e.reason === reason, JSON.stringify(config));

  test('the default reliable queue is 2 MiB, and the defaults construct', () => {
    assert.equal(DEFAULT_RELIABLE_CONFIG.reliableQueueBytes, 2 << 20);
    assert.equal(DEFAULT_RELIABLE_CONFIG.unreliableQueueBytes, 64 << 10);
    assert.doesNotThrow(() => core());
  });

  test('a reliable queue bound below the send maximum + 1 is refused, at the boundary', () => {
    for (const max of [0, 1, 5000, 1 << 20]) {
      assert.doesNotThrow(() => core({ maxSendMessage: max, reliableQueueBytes: max + 1 }), `max ${max}, queue ${max + 1}`);
      refused('reliableQueueBytes', 'queue_below_max_message', { maxSendMessage: max, reliableQueueBytes: max });
    }
    // The default maximum (1 MiB) with a smaller queue, and a queue of 0.
    refused('reliableQueueBytes', 'queue_below_max_message', { reliableQueueBytes: 1 << 20 });
    refused('reliableQueueBytes', 'queue_below_max_message', { maxSendMessage: 0, reliableQueueBytes: 0 });
  });

  test('sendHistory is in [256, 2^15], as Rust MIN_SEND_HISTORY and MAX_SEND_HISTORY', () => {
    assert.doesNotThrow(() => core({ sendHistory: 256 }));
    assert.doesNotThrow(() => core({ sendHistory: 2 ** 15 }));
    refused('sendHistory', 'send_history_too_small', { sendHistory: 255 });
    refused('sendHistory', 'send_history_too_large', { sendHistory: 2 ** 15 + 1 });
    refused('sendHistory', 'send_history_too_large', { sendHistory: 1 << 20 });
    refused('sendHistory', 'not_an_integer', { sendHistory: 256.5 });
  });

  test('a per-direction maximum over 1 MiB is maximum_too_large; a test-only fragment id outside its range is refused', () => {
    refused('maxSendMessage', 'maximum_too_large', { maxSendMessage: (1 << 20) + 1 });
    refused('maxReceiveMessage', 'maximum_too_large', { maxReceiveMessage: (1 << 20) + 1 });
    refused('maxReceiveMessage', 'below_minimum', { maxReceiveMessage: -1 });
    const fragmentId = (reason: ConfigErrorReason) => (e: unknown): boolean => e instanceof ConfigError && e.field === 'nextFragmentId' && e.reason === reason;
    assert.throws(() => new ReliableCore({}, { nextFragmentId: 2 ** 32 + 1 }), fragmentId('above_maximum'));
    assert.throws(() => new ReliableCore({}, { nextFragmentId: -1 }), fragmentId('below_minimum'));
    assert.throws(() => new ReliableCore({}, { nextFragmentId: 0.5 }), fragmentId('not_an_integer'));
    const c = new ReliableCore({}, { nextFragmentId: 10 });
    assert.throws(() => c.testOnlySetNextFragmentId(9), fragmentId('below_minimum'));
    assert.throws(() => c.testOnlySetNextFragmentId(2 ** 32 + 1), fragmentId('above_maximum'));
    assert.doesNotThrow(() => c.testOnlySetNextFragmentId(2 ** 32));
  });

  test('either queue bound above 2^30 is refused, at the boundary; a small unreliable bound stays legal', () => {
    assert.doesNotThrow(() => core({ reliableQueueBytes: 2 ** 30 }));
    refused('reliableQueueBytes', 'queue_too_large', { reliableQueueBytes: 2 ** 30 + 1 });
    refused('reliableQueueBytes', 'below_minimum', { reliableQueueBytes: -1 });
    assert.doesNotThrow(() => core({ unreliableQueueBytes: 2 ** 30 }));
    refused('unreliableQueueBytes', 'queue_too_large', { unreliableQueueBytes: 2 ** 30 + 1 });
    refused('unreliableQueueBytes', 'not_a_number', { unreliableQueueBytes: Number.NaN });
    assert.doesNotThrow(() => core({ unreliableQueueBytes: 0 }));
  });
});

describe('reliable core, send side (CONTRACTS C6 core; PROTOCOL S1–S6)', () => {
  test('the payload is copied at submission, so every transmission is byte-identical (S4)', () => {
    const c = core();
    const payload = new TextEncoder().encode('original');
    const id = c.sendReliable(payload);
    payload.fill(0x21);
    const first = c.writePacket({ fragmentIds: [id], tickets: [] });
    const again = c.writePacket({ fragmentIds: [id], tickets: [] });
    assert.equal(new TextDecoder().decode(fragments(first.bytes)[0]!.bytes), 'original');
    assert.deepEqual(fragments(again.bytes), fragments(first.bytes));
    const u = new Uint8Array([1, 2, 3]);
    const ticket = c.sendUnreliable(u);
    u[0] = 9;
    const carried = decodeReliablePacket(c.writePacket({ fragmentIds: [], tickets: [ticket] }).bytes).messages[0];
    assert.deepEqual(carried, { kind: 'unreliable', bytes: new Uint8Array([1, 2, 3]) });
  });

  test('chunks are fixed at submission; only the last is final and only an empty message has an empty chunk (S3)', () => {
    const c = core();
    const sizes = [0, 1, 1159, 1160, 2 * 1159, 2 * 1159 + 1];
    const expected = [[0], [1], [1159], [1159, 1], [1159, 1159], [1159, 1159, 1]];
    sizes.forEach((n, i) => {
      const first = c.sendReliable(new Uint8Array(n));
      const chunks = expected[i]!.map((_, k) => fragments(c.writePacket({ fragmentIds: [first + k], tickets: [] }).bytes)[0]!);
      assert.deepEqual(chunks.map((f) => f.bytes.length), expected[i], `message of ${n} bytes`);
      assert.deepEqual(chunks.map((f) => f.final), expected[i]!.map((_, k) => k === expected[i]!.length - 1));
      assert.deepEqual(chunks.map((f) => f.id), expected[i]!.map((_, k) => first + k), 'consecutive ids');
    });
  });

  test('an id above 2^32 − 1 is never assigned: IdsExhausted, nothing queued (S3)', () => {
    const c = new ReliableCore({}, { nextFragmentId: 2 ** 32 - 2 });
    assert.equal(c.sendReliable(new Uint8Array(1159 * 2)), 2 ** 32 - 2);
    assert.equal(code(() => c.sendReliable(new Uint8Array(0))), 'ids_exhausted');
    const d = new ReliableCore({}, { nextFragmentId: 2 ** 32 - 2 });
    assert.equal(code(() => d.sendReliable(new Uint8Array(1159 * 2 + 1))), 'ids_exhausted');
    assert.equal(d.stats.reliableQueuedBytes, 0);
    assert.equal(d.sendReliable(new Uint8Array(5)), 2 ** 32 - 2);
  });

  test('TooLarge: a reliable message over the send maximum, an unreliable one over 1164 bytes (S6)', () => {
    const c = core({ maxSendMessage: 5000 });
    assert.equal(code(() => c.sendReliable(new Uint8Array(5000))), 'ok');
    assert.equal(code(() => c.sendReliable(new Uint8Array(5001))), 'too_large');
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(1164))), 'ok');
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(1165))), 'too_large');
  });

  test('both queues are bounded in bytes, each message charged its length + 1; a full queue is Backpressure', () => {
    const c = core({ maxSendMessage: 1009, reliableQueueBytes: 1010, unreliableQueueBytes: 101 });
    for (let i = 0; i < 10; i++) c.sendReliable(new Uint8Array(100));
    assert.equal(code(() => c.sendReliable(new Uint8Array(0))), 'backpressure');
    assert.equal(c.stats.reliableQueuedBytes, 1010);
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(60))), 'ok');
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(40))), 'backpressure');
    assert.equal(c.sendUnreliable(new Uint8Array(39)), 1, 'the refused submission consumed no ticket');
    assert.equal(c.stats.unreliableQueuedBytes, 101);
    // Acknowledgement releases reliable bytes (RX2), the message's extra byte included.
    c.writePacket({ fragmentIds: [0, 1, 2], tickets: [] });
    const r = c.receive(ackFrom(1, 1));
    assert.equal(r.disposition, 'accept');
    assert.equal(c.stats.reliableQueuedBytes, 707);
    assert.equal(code(() => c.sendReliable(new Uint8Array(302))), 'ok');
    // Sending or dropping an unreliable message releases its charge too.
    c.writePacket({ fragmentIds: [], tickets: [0] });
    c.dropUnreliableThrough(1);
    assert.equal(c.stats.unreliableQueuedBytes, 0);
  });

  test('empty messages are charged one byte each, so their count is bounded too', () => {
    const c = core({ maxSendMessage: 4, reliableQueueBytes: 5, unreliableQueueBytes: 5 });
    for (let i = 0; i < 5; i++) {
      c.sendReliable(new Uint8Array(0));
      c.sendUnreliable(new Uint8Array(0));
    }
    assert.equal(code(() => c.sendReliable(new Uint8Array(0))), 'backpressure');
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(0))), 'backpressure');
    // A multi-fragment message pays its extra byte once.
    const d = core({ maxSendMessage: 2 * 1159, reliableQueueBytes: 2 * 1159 + 1 });
    assert.equal(code(() => d.sendReliable(new Uint8Array(2 * 1159))), 'ok');
    assert.equal(d.stats.reliableQueuedBytes, 2 * 1159 + 1);
  });

  test('tickets are assigned in order; dropUnreliableThrough drops and counts', () => {
    const c = core();
    assert.deepEqual([0, 1, 2, 3].map(() => c.sendUnreliable(new Uint8Array(1))), [0, 1, 2, 3]);
    c.dropUnreliableThrough(1);
    assert.equal(c.stats.unreliableDropped, 2);
    assert.equal(code(() => c.writePacket({ fragmentIds: [], tickets: [1] })), 'invalid_plan');
    assert.equal(code(() => c.writePacket({ fragmentIds: [], tickets: [2, 3] })), 'ok');
    assert.equal(c.sendUnreliable(new Uint8Array(1)), 4, 'tickets are never reused');
  });

  test('S2: a seq 2^15 or more above acked is SendLimit, atomically; only processed acks extend it (rx-j)', () => {
    const c = core();
    for (let i = 1; i <= 32767; i++) assert.equal(c.writePacket(EMPTY).seq, i);
    assert.equal(code(() => c.writePacket(EMPTY)), 'send_limit');
    assert.equal(code(() => c.writePacket(EMPTY)), 'send_limit', 'the refusal changed state');
    // Packets whose ack does not advance (one-way loss) do not extend the limit.
    for (let s = 1; s <= 20; s++) assert.equal(c.receive(ackFrom(s, 0)).disposition, 'accept');
    assert.equal(code(() => c.writePacket(EMPTY)), 'send_limit');
    // An acknowledgement of seq 1 moves acked to 1 and allows exactly one more.
    assert.equal(c.receive(ackFrom(21, 1)).disposition, 'accept');
    assert.equal(c.writePacket(EMPTY).seq, 32768);
    assert.equal(code(() => c.writePacket(EMPTY)), 'send_limit');
  });

  test('write_packet refuses a plan outside S5, naming an unknown or released id, or over 1175 bytes', () => {
    const c = core();
    for (let i = 0; i < 1025; i++) c.sendReliable(new Uint8Array(1));
    assert.equal(code(() => c.writePacket({ fragmentIds: [1024], tickets: [] })), 'invalid_plan');
    assert.equal(code(() => c.writePacket({ fragmentIds: [5000], tickets: [] })), 'invalid_plan');
    assert.equal(code(() => c.writePacket({ fragmentIds: [], tickets: [0] })), 'invalid_plan');
    const big = core();
    const a = big.sendReliable(new Uint8Array(1159));
    const b = big.sendReliable(new Uint8Array(5));
    assert.equal(code(() => big.writePacket({ fragmentIds: [a, b], tickets: [] })), 'invalid_plan');
    assert.equal(big.stats.packetsSent, 0, 'a refused plan sent nothing');
    // Release id 0 by acknowledgement; it can no longer be named, and S5's window moves.
    const s = c.writePacket({ fragmentIds: [0], tickets: [] }).seq;
    assert.equal(c.receive(ackFrom(1, s)).disposition, 'accept');
    assert.equal(code(() => c.writePacket({ fragmentIds: [0], tickets: [] })), 'invalid_plan');
    assert.equal(code(() => c.writePacket({ fragmentIds: [1024], tickets: [] })), 'ok');
  });

  test('write_packet refuses a plan naming one fragment id twice, changing no state (C-E22, as Rust plan_len)', () => {
    const c = core();
    const a = c.sendReliable(new Uint8Array(1));
    const b = c.sendReliable(new Uint8Array(2));
    const before = { stats: c.stats, ack: c.ackState() };
    // Small chunks: every plan here fits 1175 bytes, so the repeat alone refuses it.
    for (const fragmentIds of [[a, a], [a, b, a], [b, b, b], [a, b, b]]) {
      assert.equal(code(() => c.writePacket({ fragmentIds, tickets: [] })), 'invalid_plan', `plan ${JSON.stringify(fragmentIds)}`);
      assert.deepEqual({ stats: c.stats, ack: c.ackState() }, before, `plan ${JSON.stringify(fragmentIds)} changed state`);
    }
    // A repeated ticket stays refused too (C-E22 names both).
    const t = c.sendUnreliable(new Uint8Array(1));
    assert.equal(code(() => c.writePacket({ fragmentIds: [], tickets: [t, t] })), 'invalid_plan');
    // Nothing was consumed: the next valid plan is seq 1 and carries each fragment once.
    const w = c.writePacket({ fragmentIds: [a, b], tickets: [t] });
    assert.equal(w.seq, 1);
    assert.deepEqual(fragments(w.bytes).map((f) => f.id), [a, b]);
  });

  test('a plan is written unreliable messages first, then fragments, each in plan order (review ORD)', () => {
    const c = core();
    c.sendReliable(new Uint8Array([0xa1])); // fragment 0, final
    c.sendReliable(new Uint8Array([0xb1, 0xb2])); // fragment 1, final
    const t0 = c.sendUnreliable(new Uint8Array([0xc1]));
    const t1 = c.sendUnreliable(new Uint8Array([0xd1, 0xd2, 0xd3]));
    const w = c.writePacket({ fragmentIds: [1, 0], tickets: [t1, t0] });
    assert.equal(w.seq, 1);
    // Rust's write_packet_writes_unreliable_then_fragments_in_plan_order expects these bytes too.
    const expected = [1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0xd1, 0xd2, 0xd3, 0, 1, 0xc1, 2, 1, 2, 0xb1, 0xb2, 2, 0, 1, 0xa1];
    assert.deepEqual([...w.bytes], expected);
  });

  test('every written packet carries seq n + 1 and the receive state at writing (S1, S10)', () => {
    const c = core();
    assert.equal(c.receive(ackFrom(700, 0)).disposition, 'accept');
    assert.equal(c.receive(ackFrom(698, 0)).disposition, 'accept');
    const p = decodeReliablePacket(c.writePacket(EMPTY).bytes);
    assert.deepEqual([p.seq, p.ack, p.ackBits], [1, 700, 0b10]);
    assert.deepEqual(c.ackState(), { ack: 700, ackBits: 0b10 });
  });
});
