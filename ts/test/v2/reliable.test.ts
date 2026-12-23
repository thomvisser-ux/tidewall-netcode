import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Gen, onlyTypedErrorEscapes } from './prop.ts';
import { ByteWriter } from '../../src/core/bytes.ts';
import { ConfigError } from '../../src/core/config.ts';
import { G_C2S, G_S2C, GUARANTEED_CHUNK, ReliableCoreV2, ReliableEndpointV2, SendErrorV2, WriteErrorV2, parseReliableV2, perModelReliableConfig, type ReceiveResultV2 } from '../../src/net/reliable-v2.ts';

const start = { sent: 0, remote: 0 };
const ctx = (over: Partial<Parameters<ReliableCoreV2['receive']>[1]> = {}): Parameters<ReliableCoreV2['receive']>[1] => ({ counter: 1, newest: true, datagramBytes: 100, receiver: 'client', ...over });
const client = (): ReliableCoreV2 => new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, start);
const server = (): ReliableCoreV2 => new ReliableCoreV2({ sendWindow: G_S2C, receiveWindow: G_C2S }, start);
const plain = (...body: number[]): Uint8Array => new Uint8Array([0, 0, 0, 0, 0, 0, ...body]);
const fatal = (r: ReceiveResultV2, cause: string): void => {
  assert.equal(r.disposition, 'fatal');
  if (r.disposition === 'fatal') assert.equal(r.cause, cause);
};
const accepted = (r: ReceiveResultV2): Extract<ReceiveResultV2, { disposition: 'accept' }> => {
  assert.equal(r.disposition, 'accept', JSON.stringify(r));
  return r as Extract<ReceiveResultV2, { disposition: 'accept' }>;
};

describe('P.5 the reliability plaintext', () => {
  test('the header is u16 ack, u32 ackBits; a Data seq is its counter from n + 1', () => {
    const c = client();
    const p = c.writePacket({ fragmentIds: [], tickets: [], ping: true });
    assert.equal(p.counter, 1);
    assert.deepEqual([...p.bytes], [0, 0, 0, 0, 0, 0, 4]);
    assert.equal(c.sendCount, 1);
  });

  test('every kind parses, and each malformed form has its cause', () => {
    assert.equal(accepted(client().receive(plain(4), ctx())).ackEliciting, true);
    assert.equal(accepted(client().receive(plain(), ctx())).ackEliciting, false);
    assert.equal(accepted(client().receive(plain(3, 0, 0), ctx())).ackEliciting, false);
    assert.equal(accepted(client().receive(plain(0, 1, 9), ctx())).ackEliciting, true);
    assert.equal(accepted(client().receive(plain(0x41, 1, 5), ctx())).ackEliciting, false);
    fatal(client().receive(new Uint8Array(5), ctx()), 'body_size');
    fatal(client().receive(new Uint8Array(6 + 1168), ctx()), 'body_size');
    fatal(client().receive(plain(7), ctx()), 'kind');
    fatal(client().receive(plain(0x3f), ctx()), 'kind');
    fatal(client().receive(plain(0, 2, 1), ctx()), 'truncated');
    fatal(client().receive(plain(0), ctx()), 'truncated');
    fatal(client().receive(plain(1, 0, 0), ctx()), 'empty_chunk');
    fatal(client().receive(plain(0, 0x80, 0), ctx()), 'noncanonical');
    fatal(client().receive(plain(1, 0x80, 0, 1, 1), ctx()), 'noncanonical');
    fatal(client().receive(plain(0, 0xff, 0xff, 0xff, 0xff, 0x7f), ctx()), 'noncanonical');
    fatal(client().receive(plain(3, 0, 1), ctx()), 'padding');
  });

  test('padding is the last message by construction; an empty final chunk is the empty message', () => {
    const r = accepted(client().receive(plain(2, 0, 0, 3, 0, 0), ctx()));
    assert.deepEqual(r.deliveries.map((d) => d.bytes.length), [0]);
  });

  test('extensions: parsed in every packet, a bad known one is FATAL even when not newest', () => {
    fatal(client().receive(plain(0x41, 2, 0x80, 0x00), ctx({ newest: false })), 'extension');
    fatal(client().receive(plain(0x41, 2, 1, 2), ctx()), 'extension'); // trailing in the body
    fatal(client().receive(plain(0x41, 2, 0xf5, 0x61), ctx()), 'extension'); // ack_delay 12,533
    fatal(client().receive(plain(0x40, 2, 1, 1), ctx()), 'extension'); // ECN short
    fatal(client().receive(plain(0x41, 1, 1, 0x41, 1, 1), ctx()), 'extension'); // twice
    fatal(client().receive(plain(0x41, 5, 1), ctx()), 'extension'); // truncated
    fatal(client().receive(plain(0x41), ctx()), 'extension');
    fatal(client().receive(new Uint8Array([0, 0, 0, 0, 0, 0, 0x50, 0x80, 0x02, ...new Uint8Array(256)]), ctx()), 'extension'); // an unknown kind over 255
  });

  test('V5: a non-canonical extension length, of a known or an unknown kind, is FATAL `noncanonical`', () => {
    fatal(client().receive(plain(0x41, 0x81, 0x00, 7), ctx()), 'noncanonical');
    fatal(client().receive(plain(0x50, 0x81, 0x00, 7), ctx()), 'noncanonical');
  });

  test('a body of exactly 255 bytes passes; a plaintext of exactly the ceiling passes', () => {
    const r = accepted(client().receive(new Uint8Array([0, 0, 0, 0, 0, 0, 0x50, 0xff, 0x01, ...new Uint8Array(255)]), ctx()));
    assert.equal(r.extensionsSkipped, 1);
    const full = new Uint8Array(6 + 1167);
    full[6] = 3;
    assert.equal(client().receive(full, ctx()).disposition, 'accept');
    assert.equal(accepted(client().receive(plain(0x41, 2, 0xd4, 0x61), ctx())).ackDelay, 12_500, 'ack_delay at its limit');
  });

  test('an unknown extension is skipped and counted; a known one is applied only from the newest', () => {
    const r = accepted(client().receive(plain(0x50, 2, 9, 9, 0x50, 0), ctx()));
    assert.equal(r.extensionsSkipped, 2);
    assert.equal(accepted(client().receive(plain(0x41, 1, 7), ctx())).ackDelay, 7);
    assert.equal(accepted(client().receive(plain(0x41, 1, 7), ctx({ newest: false }))).ackDelay, null);
  });

  test('ECN counts: increments mod 2^32, a decrease not applied, a total past n + 1 FATAL', () => {
    const c = client();
    c.writePacket({ fragmentIds: [], tickets: [], ping: true });
    assert.deepEqual(accepted(c.receive(plain(0x40, 3, 1, 0, 1), ctx())).ecnApplied, [1, 0, 1]);
    assert.equal(accepted(c.receive(plain(0x40, 3, 0, 0, 0), ctx({ counter: 2 }))).ecnDecreased, true);
    fatal(c.receive(plain(0x40, 3, 2, 0, 1), ctx({ counter: 3 })), 'extension');
    // Not the newest: parsed and valid, never applied, never judged against the total.
    assert.equal(accepted(c.receive(plain(0x40, 3, 100, 0, 0), ctx({ counter: 4, newest: false }))).ecnApplied, null);
  });

  test('path frames: direction, padding and truncation are FATAL path; a good one is reported', () => {
    const frame = (kind: number, n = 8): number[] => [kind, ...new Array<number>(n).fill(1)];
    fatal(client().receive(plain(...frame(6)), ctx({ datagramBytes: 1200 })), 'path'); // a response at the client
    fatal(server().receive(plain(...frame(5)), ctx({ datagramBytes: 1200, receiver: 'server' })), 'path'); // a challenge at the server
    fatal(client().receive(plain(...frame(5)), ctx({ datagramBytes: 1199 })), 'path');
    fatal(client().receive(plain(...frame(5, 7)), ctx({ datagramBytes: 1200 })), 'path');
    fatal(client().receive(plain(...frame(5)), ctx({ datagramBytes: 1148, transportSecured: true })), 'path');
    assert.equal(accepted(client().receive(plain(...frame(5)), ctx({ datagramBytes: 1200 }))).pathChallenges.length, 1);
    assert.equal(accepted(server().receive(plain(...frame(6)), ctx({ datagramBytes: 1200, receiver: 'server' }))).pathResponses.length, 1);
    assert.equal(accepted(client().receive(plain(...frame(5)), ctx({ datagramBytes: 1200 }))).ackEliciting, true);
  });

  test('the parser only ever lets ProtocolError-free results out: any bytes give a typed verdict', () => {
    const seeds = [plain(0, 1, 9, 2, 0, 1, 7), plain(0x40, 3, 1, 0, 1, 4), plain(3, 0, 0), plain(5, 1, 2, 3, 4, 5, 6, 7, 8)];
    const r = onlyTypedErrorEscapes(21, 5000, seeds, (b) => parseReliableV2(b, ctx({ datagramBytes: 1200 }), 1167), () => false);
    assert.equal(r.refused, 0);
    const g = new Gen(22);
    for (let i = 0; i < 2000; i++) {
      const d = client().receive(g.bytes(g.int(40)), ctx());
      assert.ok(['accept', 'fatal', 'ignore_after_auth'].includes(d.disposition));
    }
  });
});

describe('P.5, P.7 the sequence model over counters', () => {
  test('the first ack may name the handshake packet, which releases nothing (review F)', () => {
    const s = new ReliableCoreV2({ sendWindow: G_S2C, receiveWindow: G_C2S }, { sent: 0, remote: 3 });
    assert.deepEqual(s.ackState(), { ack: 3, ackBits: 0 });
    // The client names the server's Challenge, counter 0: no FATAL ack_unsent.
    assert.deepEqual(accepted(s.receive(plain(), ctx({ counter: 4, receiver: 'server' }))).acknowledged, []);
    const never = new ByteWriter(8).u16(1).u32(0).finish();
    fatal(new ReliableCoreV2({ sendWindow: G_S2C, receiveWindow: G_C2S }, { sent: 0, remote: 0 }).receive(never, ctx({ counter: 1, receiver: 'server' })), 'ack_unsent');
    // Not the newest: its ack is not processed, so it cannot be FATAL.
    assert.equal(new ReliableCoreV2({ sendWindow: G_S2C, receiveWindow: G_C2S }, { sent: 0, remote: 0 }).receive(never, ctx({ counter: 1, newest: false, receiver: 'server' })).disposition, 'accept');
  });

  test('acknowledged names Data packets only; ackBits below 0 are skipped', () => {
    const c = client();
    const a = c.writePacket({ fragmentIds: [], tickets: [], ping: true });
    c.writePacket({ fragmentIds: [], tickets: [] });
    const ack = new ByteWriter(8).u16(2).u32(0xffffffff).finish();
    assert.deepEqual(accepted(c.receive(ack, ctx())).acknowledged, [a.counter, 2]);
  });

  test('stale: more than 32 below remoteSeq is IGNORE-AFTER-AUTH with nothing parsed', () => {
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 100 });
    assert.equal(c.receive(plain(7), ctx({ counter: 67, newest: false })).disposition, 'ignore_after_auth');
    assert.equal(c.receive(plain(), ctx({ counter: 68, newest: false })).disposition, 'accept');
    assert.deepEqual(c.ackState(), { ack: 100, ackBits: 2 ** 31 });
  });

  test('V4: a counter that aliases remoteSeq (d = 0, a peer breaking S2) is stale, IGNORE-AFTER-AUTH', () => {
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 100 });
    const before = c.ackState();
    assert.deepEqual(c.receive(plain(7), ctx({ counter: 100 + 65536, newest: true })), { disposition: 'ignore_after_auth', reason: 'stale' });
    assert.deepEqual(c.ackState(), before);
  });

  test('S2: no counter at or above acked + 2^15, from the first counter of the attempt', () => {
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0x7ffe, remote: 0 });
    assert.equal(c.writePacket({ fragmentIds: [], tickets: [] }).counter, 0x7fff);
    assert.throws(() => c.writePacket({ fragmentIds: [], tickets: [] }), (e: unknown) => e instanceof WriteErrorV2 && e.code === 'send_limit');
    assert.throws(() => c.takeCounter(), (e: unknown) => e instanceof WriteErrorV2 && e.code === 'send_limit');
  });

  test('COUNTER_LIMIT: a sender closes rather than seal 2^53', () => {
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 2 ** 53 - 1, remote: 0, acked: 2 ** 53 - 2 });
    assert.throws(() => c.writePacket({ fragmentIds: [], tickets: [] }), (e: unknown) => e instanceof WriteErrorV2 && e.code === 'counter_limit');
  });

  test('S5: the window is min(1024, G), per direction; a receiver holds G fragments', () => {
    const c = client();
    for (let i = 0; i < 17; i++) c.sendReliable(new Uint8Array(1));
    assert.throws(() => c.writePacket({ fragmentIds: [16], tickets: [] }), (e: unknown) => e instanceof WriteErrorV2 && e.code === 'invalid_plan');
    assert.equal(c.writePacket({ fragmentIds: [15], tickets: [] }).counter, 1);
    const frag = (id: number): Uint8Array => new ByteWriter(16).u16(0).u32(0).u8(2).varU(id).varBytes(new Uint8Array(1)).finish();
    fatal(server().receive(frag(16), ctx({ receiver: 'server' })), 'fragment_window');
    assert.equal(server().receive(frag(15), ctx({ receiver: 'server' })).disposition, 'accept');
    fatal(client().receive(frag(1024), ctx()), 'fragment_window');
    assert.equal(client().receive(frag(1023), ctx()).disposition, 'accept');
  });

  test('RX1 and the message maximum keep their causes', () => {
    const f = (b: number): Uint8Array => new ByteWriter(16).u16(0).u32(0).u8(1).varU(1).varBytes(new Uint8Array([b])).finish();
    const c = client();
    accepted(c.receive(f(1), ctx()));
    fatal(c.receive(f(2), ctx({ counter: 2 })), 'fragment_conflict');
    const small = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C, maxReceiveMessage: 1 }, start);
    const two = new ByteWriter(16).u16(0).u32(0).u8(1).varU(0).varBytes(new Uint8Array(2)).finish();
    fatal(small.receive(two, ctx()), 'message_size');
  });

  test('every refusal to send leaves the state as it was', () => {
    const c = client();
    assert.throws(() => c.writePacket({ fragmentIds: [5], tickets: [] }), WriteErrorV2);
    assert.equal(c.sendCount, 0);
    assert.throws(() => c.sendUnreliable(new Uint8Array(1165)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'too_large');
  });

  test('padding fills to the plaintext ceiling, 1,200 bytes on the wire', () => {
    const c = client();
    const p = c.writePacket({ fragmentIds: [], tickets: [], pathResponse: new Uint8Array(8), pad: true });
    assert.equal(p.bytes.length, 1173);
    assert.deepEqual([...p.bytes.subarray(6, 7)], [6]);
    assert.equal(p.bytes[6 + 9], 3);
    assert.equal(accepted(server().receive(p.bytes, ctx({ receiver: 'server', datagramBytes: 1200 }))).pathResponses.length, 1);
  });
});

describe('C6v2 configuration', () => {
  test('TS reliable Config parity: a queue below the maximum + 1 is refused, the default is 2 MiB (0x1534)', () => {
    assert.throws(() => new ReliableCoreV2({ maxSendMessage: 100, reliableQueueBytes: 100, sendWindow: 16, receiveWindow: 1024 }, start), (e: unknown) => e instanceof ConfigError && e.reason === 'queue_below_max_message');
    assert.equal(client().config.reliableQueueBytes, 2 << 20);
  });

  test('a guarantee is one of the protocol constants', () => {
    assert.equal(G_C2S, 16);
    assert.equal(G_S2C, 1024);
    assert.throws(() => new ReliableCoreV2({ sendWindow: 2000, receiveWindow: 16 }, start), ConfigError);
  });

  test('the per-model Config formula (resilience.md §2.3): queue = maximum + 1, unreliable 2 × 1,165 B, history 256', () => {
    const s = perModelReliableConfig({ role: 'server', maxServerToClient: 4000 });
    assert.deepEqual(s, { maxSendMessage: 4000, maxReceiveMessage: GUARANTEED_CHUNK, sendHistory: 256, reliableQueueBytes: 4001, unreliableQueueBytes: 2330, sendWindow: 1024, receiveWindow: 16 });
    const c = perModelReliableConfig({ role: 'client', maxServerToClient: 4000 });
    assert.deepEqual(c, { maxSendMessage: GUARANTEED_CHUNK, maxReceiveMessage: 4000, sendHistory: 256, reliableQueueBytes: GUARANTEED_CHUNK + 1, unreliableQueueBytes: 2330, sendWindow: 16, receiveWindow: 1024 });
  });
});

/** Two endpoints on a clean link of `oneWayMs`, on a virtual clock. */
function runIdle(oneWayMs: number, seconds: number): { a: Uint8Array[]; b: Uint8Array[]; times: number[] } {
  const ep = [new ReliableEndpointV2({ now: 0, config: { sendWindow: G_S2C, receiveWindow: G_C2S }, start, receiver: 'server', flushIntervalMs: 16 }), new ReliableEndpointV2({ now: 0, config: { sendWindow: G_C2S, receiveWindow: G_S2C }, start, receiver: 'client', flushIntervalMs: 16 })];
  const seen: Uint8Array[][] = [[], []];
  const times: number[] = [];
  const queue: { at: number; to: number; bytes: Uint8Array; counter: number; size: number }[] = [];
  const horizon = seconds * 1000;
  let now = 0;
  const drain = (i: number): void => {
    for (let p = ep[i]!.pollPacket(now); p !== null; p = ep[i]!.pollPacket(now)) {
      seen[i]!.push(p);
      if (i === 0) times.push(now);
      queue.push({ at: now + oneWayMs, to: 1 - i, bytes: p, counter: ep[i]!.core.sendCount, size: p.length + 27 });
      queue.sort((x, y) => x.at - y.at);
    }
  };
  const newest = [0, 0];
  drain(0);
  drain(1);
  for (;;) {
    const next = Math.min(queue[0]?.at ?? Infinity, ep[0]!.nextDeadline() ?? Infinity, ep[1]!.nextDeadline() ?? Infinity);
    if (next > horizon) break;
    now = Math.max(now, next);
    while (queue.length > 0 && queue[0]!.at <= now) {
      const f = queue.shift()!;
      const isNewest = f.counter > newest[f.to]!;
      if (isNewest) newest[f.to] = f.counter;
      ep[f.to]!.receive(f.bytes, now, { counter: f.counter, newest: isNewest, datagramBytes: f.size });
      drain(f.to);
    }
    drain(0);
    drain(1);
  }
  return { a: seen[0]!, b: seen[1]!, times };
}

describe('S7: ack-eliciting (M2SPIKE-ACK)', () => {
  for (const oneWay of [0, 20, 75, 250]) {
    test(`two idle peers send only pings, 10 a second each way (RTT ${2 * oneWay} ms)`, () => {
      const { a, b } = runIdle(oneWay, 30);
      for (const side of [a, b]) {
        assert.ok(side.length >= 300 && side.length <= 301, `${side.length} packets in 30 s`);
        for (const p of side) assert.deepEqual([...p.subarray(6)], [4], 'a packet that is not a lone ping');
      }
    });
  }

  test('control: a ping elicits; an ack-only packet does not (so the ping-pong cannot start)', () => {
    const e = new ReliableEndpointV2({ now: 0, config: { sendWindow: G_C2S, receiveWindow: G_S2C }, start, receiver: 'client', flushIntervalMs: 16 });
    assert.notEqual(e.pollPacket(0), null); // the first poll owes its ping
    assert.equal(e.pollPacket(1), null);
    e.receive(plain(), 1, { counter: 1, newest: true, datagramBytes: 33 });
    assert.equal(e.pollPacket(50), null); // ack-only: nothing owed, flush or not
    e.receive(plain(0, 1, 9), 51, { counter: 2, newest: true, datagramBytes: 36 });
    assert.notEqual(e.pollPacket(64), null); // data: acknowledged at the next flush
  });

  test('S7: at most 16 ack-eliciting packets go unanswered', () => {
    const e = new ReliableEndpointV2({ now: 0, config: { sendWindow: G_C2S, receiveWindow: G_S2C }, start, receiver: 'client', flushIntervalMs: 1000 });
    e.pollPacket(0);
    for (let i = 1; i <= 15; i++) e.receive(plain(4), 1, { counter: i, newest: true, datagramBytes: 28 });
    assert.equal(e.pollPacket(1), null);
    e.receive(plain(4), 1, { counter: 16, newest: true, datagramBytes: 28 });
    assert.notEqual(e.pollPacket(1), null);
  });

  test('feedback_rate: a second extension within 100 ms is applied and counted', () => {
    const e = new ReliableEndpointV2({ now: 0, config: { sendWindow: G_C2S, receiveWindow: G_S2C }, start, receiver: 'client' });
    e.receive(plain(0x41, 1, 7), 1, { counter: 1, newest: true, datagramBytes: 36 });
    e.receive(plain(0x41, 1, 8), 2, { counter: 2, newest: true, datagramBytes: 36 });
    assert.equal(e.stats.feedbackRate, 1);
    assert.equal(e.stats.peerAckDelay, 8);
    e.receive(plain(0x41, 1, 9), 200, { counter: 3, newest: true, datagramBytes: 36 });
    assert.equal(e.stats.feedbackRate, 1);
  });

  test('S11: ECN counts go at most once per 100 ms, only after a change, until acknowledged', () => {
    const e = new ReliableEndpointV2({ now: 0, config: { sendWindow: G_C2S, receiveWindow: G_S2C }, start, receiver: 'client', flushIntervalMs: 16 });
    assert.deepEqual([...e.pollPacket(0)!.subarray(6)], [4]); // nothing marked: no extension
    e.core.noteEcn(3);
    const p = e.pollPacket(100)!;
    assert.deepEqual([...p.subarray(6)], [0x40, 3, 0, 0, 1, 4]);
    e.core.noteEcn(3);
    e.core.sendUnreliable(new Uint8Array(1));
    assert.deepEqual([...e.pollPacket(116)!.subarray(6)], [0, 1, 0]); // within 100 ms of the last
    const q = e.pollPacket(216)!;
    assert.deepEqual([...q.subarray(6)], [0x40, 3, 0, 0, 2, 4]);
    // Acknowledged at counts (0, 0, 2): no further extension until a count changes.
    const ack = new ByteWriter(8).u16(e.core.sendCount).u32(0).finish();
    e.receive(ack, 217, { counter: 1, newest: true, datagramBytes: 33 });
    assert.deepEqual([...e.pollPacket(316)!.subarray(6)], [4]);
  });
});
