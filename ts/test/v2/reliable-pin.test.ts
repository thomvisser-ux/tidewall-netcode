import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError } from '../../src/core/config.ts';
import { G_C2S, G_S2C, GUARANTEED_CHUNK, PollErrorV2, ReliableCoreV2, ReliableEndpointV2, SchedulerV2, SendErrorV2, WriteErrorV2, type PollLimits, type ReceiveResultV2 } from '../../src/net/reliable-v2.ts';
import { MAX_IN_FLIGHT } from '../../src/net/reliable.ts';
import { bodyCeiling, plaintextCeiling } from '../../src/net/wire-v2.ts';

/**
 * C6v2 and P.5–P.6 at their exact boundaries, for the sites the mutant sweep found unpinned: the
 * core's queues and plans, then S5, S7 and S11 in the scheduler, with acknowledgements the test places.
 */

const start = { sent: 0, remote: 0 };
const config = { sendWindow: G_C2S, receiveWindow: G_S2C };
const core = (over: Partial<ConstructorParameters<typeof ReliableCoreV2>[0]> = {}, s: ConstructorParameters<typeof ReliableCoreV2>[1] = start): ReliableCoreV2 => new ReliableCoreV2({ ...config, ...over }, s);
const plain = (...body: number[]): Uint8Array => new Uint8Array([0, 0, 0, 0, 0, 0, ...body]);
const ctx = (counter: number, newest = true) => ({ counter, newest, datagramBytes: 1200, receiver: 'client' as const });
const invalidPlan = (e: unknown): boolean => e instanceof WriteErrorV2 && e.code === 'invalid_plan';
const backpressure = (e: unknown): boolean => e instanceof SendErrorV2 && e.code === 'backpressure';
const tooLarge = (e: unknown): boolean => e instanceof SendErrorV2 && e.code === 'too_large';

describe('P.5 varU and extensions at their limits', () => {
  test('2^32 − 1 is the largest canonical varU: five bytes ending in 0x0f', () => {
    const big = core().receive(plain(1, 0xff, 0xff, 0xff, 0xff, 0x0f, 1, 9), ctx(1));
    assert.equal(big.disposition, 'fatal');
    if (big.disposition === 'fatal') assert.equal(big.cause, 'fragment_window', 'it decoded, and is outside the window');
    const over = core().receive(plain(1, 0xff, 0xff, 0xff, 0xff, 0x10, 1, 9), ctx(1));
    if (over.disposition === 'fatal') assert.equal(over.cause, 'noncanonical');
    else assert.fail('over 2^32 − 1 was accepted');
  });

  test('ack_delay at exactly 12,500 is accepted', () => {
    const r = core().receive(plain(0x41, 2, 0xd4, 0x61), ctx(1));
    assert.equal(r.disposition, 'accept');
    if (r.disposition === 'accept') assert.equal(r.ackDelay, 12_500);
  });

  test('ECN: a wire increase of exactly 2^31 is an increase, so the total check judges it', () => {
    const at = (a: number, b: number, c: number, d: number, e: number) => core().receive(plain(0x40, 7, a, b, c, d, e, 0, 0), ctx(1));
    const half = at(0x80, 0x80, 0x80, 0x80, 0x08); // 2^31
    assert.equal(half.disposition, 'fatal');
    if (half.disposition === 'fatal') assert.equal(half.cause, 'extension');
    const past = at(0x81, 0x80, 0x80, 0x80, 0x08); // 2^31 + 1 reads as a decrease
    assert.equal(past.disposition, 'accept');
    if (past.disposition === 'accept') assert.equal(past.ecnDecreased, true);
  });

  test('a packet that is not the newest names no acknowledgement', () => {
    const named = (newest: boolean): number | null => {
      const c = core();
      c.writePacket({ fragmentIds: [], tickets: [], ping: true });
      const r = c.receive(new Uint8Array([1, 0, 0, 0, 0, 0]), ctx(1, newest));
      assert.equal(r.disposition, 'accept');
      return r.disposition === 'accept' ? r.ackNamed : null;
    };
    assert.equal(named(true), 1);
    assert.equal(named(false), null);
  });

  test('a gap of exactly 32 keeps the old remoteSeq as bit 31; of 33 it falls out of the window', () => {
    const c = core();
    assert.equal(c.receive(plain(), ctx(32)).disposition, 'accept');
    const old = c.receive(plain(), ctx(0, false));
    assert.equal(old.disposition, 'ignore_after_auth', 'the handshake counter is held at bit 31');
    assert.equal(c.ackState().ackBits, 0x80000000);
    const d = core();
    assert.equal(d.receive(plain(), ctx(33)).disposition, 'accept');
    assert.equal(d.ackState().ackBits, 0);
  });
});

describe('C6v2 the core: queues and plans at exactly their limits', () => {
  test('each varU size boundary: a plan one byte over the limit is refused, one at it is written', () => {
    const limit = plaintextCeiling(0);
    for (const [v, s] of [[0x7f, 1], [0x80, 2], [0x3fff, 2], [0x4000, 3], [0x1fffff, 3], [0x200000, 4], [0xfffffff, 4], [0x10000000, 5]] as const) {
      // header 6, ECN 2 + s + 1 + 1, the message's kind and two-byte length.
      const fit = limit - (6 + 2 + s + 2 + 3);
      const over = core();
      const t = over.sendUnreliable(new Uint8Array(fit + 1));
      assert.throws(() => over.writePacket({ fragmentIds: [], tickets: [t], ecn: [v, 0, 0] }), invalidPlan, `${v}: one over`);
      const exact = core();
      const u = exact.sendUnreliable(new Uint8Array(fit));
      assert.equal(exact.writePacket({ fragmentIds: [], tickets: [u], ecn: [v, 0, 0] }).bytes.length, limit, `${v}: exact`);
    }
  });

  test('a fragment’s chunk is 1,159 on UDP and 1,123 on the transport-secured profile', () => {
    const udp = core();
    udp.sendReliable(new Uint8Array(GUARANTEED_CHUNK + 1));
    assert.equal(udp.fragmentChunkBytes(0), 1159);
    const wt = core({ profile: 1 });
    wt.sendReliable(new Uint8Array(1124));
    assert.equal(wt.fragmentChunkBytes(0), 1123);
    assert.equal(wt.nextFragmentId, 2);
  });

  test('a message makes exactly its fragments', () => {
    const c = core();
    c.sendReliable(new Uint8Array(GUARANTEED_CHUNK * 2));
    assert.equal(c.stats.pendingFragments, 2);
    assert.equal(c.isPending(c.nextFragmentId), false);
  });

  test('an unreliable message of exactly the body ceiling less 3 is queued; one more is too large', () => {
    const max = bodyCeiling(0) - 3;
    assert.equal(core().sendUnreliable(new Uint8Array(max)), 0);
    assert.throws(() => core().sendUnreliable(new Uint8Array(max + 1)), tooLarge);
  });

  test('newest-wins: a message charged exactly the queue evicts the rest; one charged more is refused', () => {
    const c = core({ unreliableQueueBytes: 101 });
    c.newestWins = true;
    c.sendUnreliable(new Uint8Array(10));
    c.sendUnreliable(new Uint8Array(100));
    assert.equal(c.stats.floorDrops, 1);
    assert.equal(c.stats.unreliableQueuedBytes, 101);
    assert.throws(() => c.sendUnreliable(new Uint8Array(101)), backpressure);
  });

  test('dropping through a ticket drops that ticket and no later one', () => {
    const c = core();
    for (let i = 0; i < 3; i++) c.sendUnreliable(new Uint8Array(1));
    c.dropUnreliableThrough(1);
    assert.deepEqual([...c.queuedUnreliable()].map(([t]) => t), [2]);
    assert.equal(c.stats.unreliableDropped, 2);
  });

  test('the reliable queue takes a message that exactly fills it, and refuses the next', () => {
    const c = core({ maxSendMessage: 99, reliableQueueBytes: 100 });
    c.sendReliable(new Uint8Array(99));
    assert.equal(c.stats.reliableQueuedBytes, 100);
    assert.throws(() => c.sendReliable(new Uint8Array(0)), backpressure);
  });

  test('2^32 − 1 is the last fragment id', () => {
    const c = core({}, { sent: 0, remote: 0, nextFragmentId: 0xffffffff });
    assert.equal(c.sendReliable(new Uint8Array(0)), 0xffffffff);
    assert.throws(() => c.sendReliable(new Uint8Array(0)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'ids_exhausted');
    const two = core({}, { sent: 0, remote: 0, nextFragmentId: 0xffffffff });
    assert.throws(() => two.sendReliable(new Uint8Array(GUARANTEED_CHUNK + 1)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'ids_exhausted');
  });

  test('a plan’s ack_delay: an integer from 0 to 12,500', () => {
    for (const ok of [0, 12_500]) assert.equal(core().writePacket({ fragmentIds: [], tickets: [], ackDelay: ok }).counter, 1);
    for (const bad of [-1, 12_501, 1.5]) assert.throws(() => core().writePacket({ fragmentIds: [], tickets: [], ackDelay: bad }), invalidPlan, String(bad));
  });

  test('a plan’s ticket must be queued, and named once', () => {
    assert.throws(() => core().writePacket({ fragmentIds: [], tickets: [7] }), invalidPlan);
    const c = core();
    const t = c.sendUnreliable(new Uint8Array(1));
    assert.throws(() => c.writePacket({ fragmentIds: [], tickets: [t, t] }), invalidPlan);
    assert.equal(c.stats.unreliableQueuedBytes, 2, 'a refused plan changes nothing');
  });

  test('padding a plan that already fills the ceiling adds nothing', () => {
    const limit = plaintextCeiling(0);
    const c = core();
    const t = c.sendUnreliable(new Uint8Array(limit - 9));
    assert.equal(c.writePacket({ fragmentIds: [], tickets: [t], pad: true }).bytes.length, limit);
  });

  test('ack-eliciting: a message, a fragment, a ping or a path frame; never an ack alone', () => {
    const eliciting = (build: (c: ReliableCoreV2) => Parameters<ReliableCoreV2['writePacket']>[0]): boolean => {
      const c = core();
      c.writePacket(build(c));
      return c.lastWritten!.ackEliciting;
    };
    const data = new Uint8Array(8);
    assert.equal(eliciting(() => ({ fragmentIds: [], tickets: [] })), false);
    assert.equal(eliciting(() => ({ fragmentIds: [], tickets: [], ecn: [1, 0, 0] })), false);
    assert.equal(eliciting(() => ({ fragmentIds: [], tickets: [], ping: true })), true);
    assert.equal(eliciting((c) => ({ fragmentIds: [], tickets: [c.sendUnreliable(new Uint8Array(1))] })), true);
    assert.equal(eliciting((c) => ({ fragmentIds: [c.sendReliable(new Uint8Array(1))], tickets: [] })), true);
    assert.equal(eliciting(() => ({ fragmentIds: [], tickets: [], pathChallenge: data })), true);
    assert.equal(eliciting(() => ({ fragmentIds: [], tickets: [], pathResponse: data })), true);
  });
});

/** A real core under the real scheduler; receipts are placed by the test. */
class Sched {
  readonly core: ReliableCoreV2;
  readonly s: SchedulerV2;

  constructor(flushIntervalMs = 5, over: Partial<ConstructorParameters<typeof ReliableCoreV2>[0]> = {}) {
    this.core = core(over);
    this.s = new SchedulerV2(this.core, { flushIntervalMs }, 0);
  }

  got(now: number, over: { carriesData?: boolean; ackEliciting?: boolean; acknowledged?: number[]; ackNamed?: number | null } = {}): void {
    const r: ReceiveResultV2 = { disposition: 'accept', deliveries: [], acknowledged: over.acknowledged ?? [], ackNamed: over.ackNamed ?? null, ackEliciting: over.ackEliciting ?? true, carriesData: over.carriesData ?? false, pathChallenges: [], pathResponses: [], ackDelay: null, ecnApplied: null, ecnDecreased: false, extensionsSkipped: 0 };
    this.s.onReceive(now, r);
  }

  poll(now: number, limits?: PollLimits): Uint8Array | null {
    return this.s.pollPacket(now, limits);
  }

  /** The fragments of the packet the last poll wrote. */
  polled(now: number, limits?: PollLimits): number[] | null {
    return this.poll(now, limits) === null ? null : this.core.lastWritten!.fragments.map((f) => f.id);
  }

  /** The start: one ping at 0 uses up the first S7 packet. */
  static idle(flushIntervalMs = 5, over: Partial<ConstructorParameters<typeof ReliableCoreV2>[0]> = {}): Sched {
    const r = new Sched(flushIntervalMs, over);
    assert.notEqual(r.poll(0), null);
    return r;
  }
}

const ping = [4];
const bodyOf = (p: Uint8Array | null): number[] => {
  assert.notEqual(p, null);
  return [...p!.subarray(6)];
};

describe('P.6 S7: a ping, an answer, and an empty packet', () => {
  test('a ping is owed at exactly 100 ms since the last ack-eliciting packet', () => {
    const r = Sched.idle();
    assert.equal(r.s.owesS7(99), false);
    assert.equal(r.s.owesS7(100), true);
    assert.equal(r.poll(99), null);
    assert.deepEqual(bodyOf(r.poll(100)), ping);
  });

  test('16 ack-eliciting packets make the answer due now; 15 do not', () => {
    const r = Sched.idle();
    for (let i = 0; i < 15; i++) r.got(10);
    assert.equal(r.s.s7Deadline(), 100);
    assert.equal(r.s.nextDeadline(), 100);
    r.got(10);
    assert.equal(r.s.s7Deadline(), 10);
    assert.equal(r.s.nextDeadline(), 10);
  });

  test('with no room for a ping, an answer goes at exactly 100 ms from the first receipt', () => {
    const r = Sched.idle();
    r.got(10);
    r.got(40);
    const room = { maxBodyBytes: 0 };
    assert.equal(r.poll(109, room), null);
    assert.deepEqual(bodyOf(r.poll(110, room)), [], 'an ack-only packet');
  });

  test('a ping needs one byte, and takes exactly that', () => {
    const r = new Sched();
    assert.equal(r.poll(0, { maxBodyBytes: 0 }), null);
    assert.deepEqual(bodyOf(r.poll(1, { maxBodyBytes: 1 })), ping);
  });

  test('a received ping alone starts no flush answer', () => {
    const r = Sched.idle();
    r.got(10);
    assert.equal(r.poll(10), null);
    r.got(10, { ackEliciting: false });
    assert.equal(r.poll(11), null);
  });

  test('received data is answered at a flush, the receipt paying when the free window is shut', () => {
    const r = Sched.idle();
    r.got(11, { carriesData: true });
    assert.deepEqual(bodyOf(r.poll(12)), [], 'free: the first in its window');
    r.got(15, { carriesData: true });
    assert.deepEqual(bodyOf(r.poll(15)), [], 'paid: 15 is under 12 + 5, and the receipt is at this instant');
  });

  test('data from an earlier instant waits for the free window', () => {
    const r = Sched.idle();
    r.got(11, { carriesData: true });
    assert.notEqual(r.poll(12), null);
    r.got(14, { carriesData: true });
    assert.equal(r.poll(15), null, 'neither paid nor free');
    assert.deepEqual(bodyOf(r.poll(20)), [], 'free again, at the next flush');
  });

  test('only an empty packet spends the free window', () => {
    const r = Sched.idle();
    r.core.sendUnreliable(new Uint8Array(1));
    assert.notEqual(r.poll(13), null, 'a data packet at its flush');
    r.got(14, { carriesData: true });
    assert.deepEqual(bodyOf(r.poll(15)), [], 'free: the data packet took none of the window');
  });

  test('nextDeadline: received data brings the next flush in, and nothing else does', () => {
    const r = Sched.idle();
    assert.equal(r.s.nextDeadline(), 100);
    r.got(3, { carriesData: true });
    assert.equal(r.s.nextDeadline(), 5);
    const q = Sched.idle();
    q.got(3);
    assert.equal(q.s.nextDeadline(), 100, 'a ping received brings nothing in');
  });

  test('nextDeadline: a queued message is due at the flush', () => {
    const r = Sched.idle(16);
    assert.equal(r.s.nextDeadline(), 100);
    r.core.sendUnreliable(new Uint8Array(1));
    assert.equal(r.s.nextDeadline(), 16);
  });

  test('nextDeadline: a first send is due at the flush; once all are sent, only S7 is', () => {
    const r = Sched.idle(16);
    r.core.sendReliable(new Uint8Array(1));
    assert.equal(r.s.nextDeadline(), 16);
    assert.deepEqual(r.polled(16), [0]);
    assert.equal(r.s.nextDeadline(), 116);
  });

  test('nextDeadline: the first unresolved packet that carried fragments sets the loss deadline', () => {
    const r = Sched.idle(1);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10), [0]);
    assert.deepEqual(bodyOf(r.poll(1050)), ping);
    assert.equal(r.s.nextDeadline(), 10 + 1000 + 100, 'not the ping at 0, which carried none, and before the next ping');
  });

  test('now is finite and within 2^53 − 1', () => {
    const overflow = (e: unknown): boolean => e instanceof PollErrorV2 && e.code === 'time_overflow';
    assert.throws(() => new Sched(1).poll(Number.NaN), overflow);
    assert.throws(() => new Sched(1).poll(2 ** 53 + 2), overflow);
    assert.notEqual(new Sched(1).poll(Number.MAX_SAFE_INTEGER), null);
  });
});

describe('P.6 S5 and the flush: what a poll takes', () => {
  test('a fragment is lost at exactly RTO + 100 ms', () => {
    const r = Sched.idle(1);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10), [0]);
    assert.deepEqual(r.polled(1109), [], 'a ping, and no retransmission');
    assert.deepEqual(r.polled(1110), [0]);
    assert.equal(r.s.stats.timeouts, 1);
  });

  test('a carrier lost after a late acknowledgement released its fragment is no timeout', () => {
    const r = Sched.idle(1);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10), [0]);
    const first = r.core.sendCount;
    assert.deepEqual(r.polled(1110), [0]);
    assert.equal(r.s.stats.timeouts, 1);
    const late = r.core.receive(new Uint8Array([first, 0, 0, 0, 0, 0]), { ...ctx(1), receiver: 'server' });
    assert.equal(late.disposition, 'accept');
    r.s.onReceive(1200, late);
    assert.equal(r.core.isPending(0), false);
    r.poll(20_000);
    assert.equal(r.s.stats.timeouts, 1);
  });

  test('a message unsent through one whole flush is dropped at the next, and never sent', () => {
    const r = Sched.idle(5);
    const small = { maxBodyBytes: 1 };
    r.core.sendUnreliable(new Uint8Array(20));
    assert.equal(r.poll(5, small), null);
    assert.equal(r.s.heldByBodyLimit, true);
    assert.equal(r.core.stats.unreliableDropped, 0);
    r.core.sendUnreliable(new Uint8Array(20));
    assert.equal(r.poll(10, small), null);
    assert.equal(r.core.stats.unreliableDropped, 1, 'the first, marked at 5');
    assert.equal(r.poll(15, small), null);
    assert.equal(r.core.stats.unreliableDropped, 2, 'the second, marked at 10');
  });

  test('with room, a message marked last flush is dropped rather than sent', () => {
    const r = Sched.idle(5);
    r.core.sendUnreliable(new Uint8Array(20));
    assert.equal(r.poll(5, { maxBodyBytes: 1 }), null);
    assert.equal(r.poll(10), null);
    assert.equal(r.core.stats.unreliableDropped, 1);
  });

  test('a message fits a budget of exactly its size; held counts only a body limit', () => {
    const exact = Sched.idle(5);
    exact.core.sendUnreliable(new Uint8Array(10));
    assert.equal(bodyOf(exact.poll(5, { maxBodyBytes: 12 })).length, 12);
    const unlimited = Sched.idle(5);
    unlimited.core.sendUnreliable(new Uint8Array(1000));
    unlimited.core.sendUnreliable(new Uint8Array(1000));
    assert.notEqual(unlimited.poll(5), null);
    assert.equal(unlimited.s.heldByBodyLimit, false, 'the second waits for the next packet, and no limit held it');
  });

  // 10 chunk bytes on the wire: kind, id, length, 10.
  const SIZE = 13;

  /** Its fragment first-sent, or due for retransmission, at the poll the limits are given to. */
  const takes = (retransmit: boolean, limits: PollLimits): { ids: number[] | null; held: boolean } => {
    const r = Sched.idle(1);
    r.core.sendReliable(new Uint8Array(10));
    if (retransmit) assert.deepEqual(r.polled(10), [0]);
    const ids = r.polled(retransmit ? 1110 : 10, limits);
    return { ids: ids?.includes(0) === true ? [0] : [], held: r.s.heldByBodyLimit };
  };

  for (const retransmit of [false, true]) {
    const which = retransmit ? 'a retransmission' : 'a first send';

    test(`${which} fits a budget and an allowance of exactly its size`, () => {
      assert.deepEqual(takes(retransmit, { maxBodyBytes: SIZE }), { ids: [0], held: false });
      assert.deepEqual(takes(retransmit, { reliableAllowance: 10 }), { ids: [0], held: false });
    });

    test(`${which} held by the body limit counts as held`, () => {
      assert.deepEqual(takes(retransmit, { maxBodyBytes: SIZE - 1 }), { ids: [], held: true });
    });

    test(`${which} held by the allowance does not, whatever the body limit`, () => {
      assert.deepEqual(takes(retransmit, { reliableAllowance: 9 }), { ids: [], held: false });
      assert.deepEqual(takes(retransmit, { maxBodyBytes: 1000, reliableAllowance: 9 }), { ids: [], held: false });
      assert.deepEqual(takes(retransmit, { maxBodyBytes: SIZE, reliableAllowance: 9 }), { ids: [], held: false });
    });
  }

  test('fragments that do not fit one packet are not held by any limit', () => {
    const first = Sched.idle(1);
    first.core.sendReliable(new Uint8Array(1100));
    first.core.sendReliable(new Uint8Array(1100));
    assert.deepEqual(first.polled(10), [0]);
    assert.equal(first.s.heldByBodyLimit, false);
    assert.deepEqual(first.polled(10), [1]);
    assert.deepEqual(first.polled(1110), [0]);
    assert.equal(first.s.heldByBodyLimit, false, 'the retransmission of 1 waits the same way');
  });

  test('retransmission leads when both are ready, however many first sends came before', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 3; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1, one), [0]);
    assert.deepEqual(r.polled(2, one), [1]);
    assert.deepEqual(r.polled(3, one), [2]);
    const acked = r.core.receive(new Uint8Array([r.core.sendCount, 0, 1, 0, 0, 0]), { ...ctx(1), receiver: 'server' });
    r.s.onReceive(10, acked);
    assert.equal(r.core.isPending(1) || r.core.isPending(2), false);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1101, one), [0]);
    assert.equal(r.s.stats.timeouts, 0, 'a later packet was acknowledged');
  });

  test('both ready take turns, and a first send alone between them does not reset the turn', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    const ack = (at: number): void => r.s.onReceive(at, r.core.receive(new Uint8Array([r.core.sendCount, 0, 0, 0, 0, 0]), { ...ctx(at), receiver: 'server' }));
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1, one), [0]);
    assert.deepEqual(r.polled(2, one), [1]);
    ack(10);
    for (let i = 0; i < 3; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1101, one), [0], 'both ready: retransmission’s turn');
    assert.deepEqual(r.polled(1102, one), [2], 'nothing else due');
    ack(1103);
    assert.deepEqual(r.polled(2201, one), [3], 'both ready again: the first send’s turn');
    assert.equal(r.s.stats.timeouts, 0);
  });

  test('a retransmission with no first send waiting does not use up retransmission’s turn', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1, one), [0]);
    assert.deepEqual(r.polled(2, one), [1]);
    r.s.onReceive(10, r.core.receive(new Uint8Array([r.core.sendCount, 0, 0, 0, 0, 0]), { ...ctx(1), receiver: 'server' }));
    assert.deepEqual(r.polled(1101, one), [0], 'alone');
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1102, one), [2]);
    r.s.onReceive(1103, r.core.receive(new Uint8Array([r.core.sendCount, 0, 0, 0, 0, 0]), { ...ctx(2), receiver: 'server' }));
    assert.deepEqual(r.polled(2201, one), [0], 'lost again; both ready; its turn');
    assert.equal(r.s.stats.timeouts, 0);
  });

  test('128 packets in flight is the cap: at it no fragment goes, and none is due', () => {
    const r = Sched.idle(1, { sendWindow: G_S2C });
    const one = { reliableAllowance: 1 };
    for (let i = 0; i <= MAX_IN_FLIGHT; i++) r.core.sendReliable(new Uint8Array(1));
    for (let i = 0; i < MAX_IN_FLIGHT; i++) assert.deepEqual(r.polled(1 + i, one), [i]);
    const last = MAX_IN_FLIGHT;
    assert.equal(r.s.nextDeadline(), last + 100, 'S7 only, though a first send waits');
    assert.equal(r.poll(last + 1, one), null);
  });

  test('in recovery a fragment waits for the flight to empty; then it is due at the flush', () => {
    const r = Sched.idle(5);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10), [0]);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(20), [1]);
    assert.deepEqual(r.polled(1110), [], 'a ping: 0 is lost, 1 is in flight, and the flight collapses');
    assert.equal(r.s.stats.timeouts, 1);
    assert.equal(r.s.nextDeadline(), 1210, 'S7, and 0 is not due while 1 flies');
    assert.deepEqual(r.polled(2119), [], 'a ping');
    assert.equal(r.poll(2120, { maxBodyBytes: 0 }), null, '1 is lost and nothing fits');
    assert.equal(r.s.stats.inFlight, 0);
    assert.equal(r.s.nextDeadline(), 2125);
  });
});

describe('P.6 S11 and P.5 feedback: exactly 100 ms', () => {
  const ecnBody = (p: Uint8Array | null): boolean => bodyOf(p)[0] === 0x40;

  test('ECN counts fit a body of exactly their size, and take their bytes from it', () => {
    const exact = Sched.idle(5);
    exact.got(0);
    exact.core.noteEcn(1);
    assert.deepEqual(bodyOf(exact.poll(100, { maxBodyBytes: 5 })), [0x40, 3, 0, 1, 0]);
    const over = Sched.idle(5);
    over.core.noteEcn(1);
    assert.deepEqual(bodyOf(over.poll(100, { maxBodyBytes: 4 })), ping);
    const share = Sched.idle(5);
    share.core.noteEcn(1);
    share.core.sendUnreliable(new Uint8Array(6));
    assert.ok(bodyOf(share.poll(100, { maxBodyBytes: 10 })).length <= 10);
  });

  test('ECN counts go again at exactly 100 ms', () => {
    const r = Sched.idle(1);
    r.core.noteEcn(1);
    assert.equal(ecnBody(r.poll(100)), true);
    r.core.noteEcn(1);
    r.core.sendUnreliable(new Uint8Array(1));
    assert.equal(ecnBody(r.poll(199)), false);
    r.core.sendUnreliable(new Uint8Array(1));
    assert.equal(ecnBody(r.poll(200)), true);
  });

  test('feedback_rate: 99 ms apart is counted; exactly 100 ms is not', () => {
    const endpoint = () => new ReliableEndpointV2({ now: 0, config, start, receiver: 'client' });
    const at = (body: number[], a: number, b: number): number => {
      const e = endpoint();
      e.receive(plain(...body), a, { counter: 1, newest: true, datagramBytes: 36 });
      e.receive(plain(...body), b, { counter: 2, newest: true, datagramBytes: 36 });
      return e.stats.feedbackRate;
    };
    for (const body of [[0x41, 1, 7], [0x40, 3, 0, 0, 0]]) {
      assert.equal(at(body, 1, 100), 1, String(body));
      assert.equal(at(body, 1, 101), 0, String(body));
    }
  });

  test('an endpoint’s flush interval is its option; 5 ms by default', () => {
    const queued = (flushIntervalMs?: number): number | null => {
      const e = new ReliableEndpointV2({ now: 0, config, start, receiver: 'client', ...(flushIntervalMs === undefined ? {} : { flushIntervalMs }) });
      e.pollPacket(0);
      e.sendUnreliable(new Uint8Array(1));
      return e.nextDeadline();
    };
    assert.equal(queued(), 5);
    assert.equal(queued(16), 16);
  });
});

describe('W12-R2-5, R2-10: the core’s arithmetic', () => {
  test('a plan one byte over the limit is refused, whichever item makes it so', () => {
    const limit = plaintextCeiling(0);
    const frame = new Uint8Array(8);
    const fits = (over: (c: ReliableCoreV2) => { fragmentIds?: number[]; ackDelay?: number; ping?: true; pathChallenge?: Uint8Array; pathResponse?: Uint8Array }, itemBytes: number): void => {
      const message = limit - (6 + 3 + itemBytes); // the header, the message's kind and two-byte length
      const exact = core({ sendWindow: G_S2C });
      const a = over(exact);
      const t = exact.sendUnreliable(new Uint8Array(message));
      assert.equal(exact.writePacket({ fragmentIds: a.fragmentIds ?? [], tickets: [t], ...('ackDelay' in a ? { ackDelay: a.ackDelay! } : {}), ...('ping' in a ? { ping: true } : {}), ...(a.pathChallenge ? { pathChallenge: a.pathChallenge } : {}), ...(a.pathResponse ? { pathResponse: a.pathResponse } : {}) }).bytes.length, limit);
      const over1 = core({ sendWindow: G_S2C });
      const b = over(over1);
      const u = over1.sendUnreliable(new Uint8Array(message + 1));
      assert.throws(() => over1.writePacket({ fragmentIds: b.fragmentIds ?? [], tickets: [u], ...('ackDelay' in b ? { ackDelay: b.ackDelay! } : {}), ...('ping' in b ? { ping: true } : {}), ...(b.pathChallenge ? { pathChallenge: b.pathChallenge } : {}), ...(b.pathResponse ? { pathResponse: b.pathResponse } : {}) }), invalidPlan);
    };
    fits(() => ({ ping: true }), 1);
    fits(() => ({ pathChallenge: frame }), 9);
    fits(() => ({ pathResponse: frame }), 9);
    fits(() => ({ ackDelay: 1 }), 3);
    fits((c) => ({ fragmentIds: [c.sendReliable(new Uint8Array(4))] }), 1 + 1 + 1 + 4);
  });

  test('a fragment’s wire bytes are what it writes', () => {
    const c = core();
    const id = c.sendReliable(new Uint8Array(200));
    const bytes = c.fragmentWireBytes(id)!;
    assert.equal(bytes, 1 + 1 + 2 + 200);
    assert.equal(c.writePacket({ fragmentIds: [id], tickets: [] }).bytes.length, 6 + bytes);
  });

  test('the queues’ bytes come back: on a drop, on a write, and on an acknowledgement', () => {
    const c = core();
    c.sendUnreliable(new Uint8Array(10));
    c.sendUnreliable(new Uint8Array(20));
    assert.equal(c.stats.unreliableQueuedBytes, 11 + 21);
    c.dropUnreliableThrough(0);
    assert.equal(c.stats.unreliableQueuedBytes, 21);
    const t = [...c.queuedUnreliable()][0]![0];
    c.writePacket({ fragmentIds: [], tickets: [t] });
    assert.equal(c.stats.unreliableQueuedBytes, 0);
    const big = core();
    const first = big.sendReliable(new Uint8Array(GUARANTEED_CHUNK + 5));
    assert.equal(big.stats.reliableQueuedBytes, GUARANTEED_CHUNK + 6);
    big.writePacket({ fragmentIds: [first], tickets: [] });
    big.writePacket({ fragmentIds: [first + 1], tickets: [] });
    assert.equal(big.receive(new Uint8Array([2, 0, 1, 0, 0, 0]), ctx(1)).disposition, 'accept');
    assert.equal(big.stats.reliableQueuedBytes, 0);
    assert.equal(big.stats.pendingFragments, 0);
  });

  test('start.sent and start.remote run to 2^53 − 1', () => {
    assert.equal(core({}, { sent: 2 ** 53 - 1, remote: 0, acked: 2 ** 53 - 1 }).sendCount, 2 ** 53 - 1);
    assert.equal(core({}, { sent: 0, remote: 2 ** 53 - 1 }).remoteCounter, 2 ** 53 - 1);
    const refused = (e: unknown): boolean => e instanceof ConfigError;
    assert.throws(() => core({}, { sent: 2 ** 53, remote: 0 }), refused);
    assert.throws(() => core({}, { sent: 0, remote: 2 ** 53 }), refused);
  });

  test('S2 counts from acked, not from 0', () => {
    const c = core({}, { sent: 100_000, remote: 0, acked: 100_000 - 32_766 });
    assert.equal(c.writePacket({ fragmentIds: [], tickets: [], ping: true }).counter, 100_001, '2^15 − 1 above acked');
    assert.throws(() => c.writePacket({ fragmentIds: [], tickets: [], ping: true }), (e: unknown) => e instanceof WriteErrorV2 && e.code === 'send_limit');
  });

  test('ECN: the total counts every codepoint, and what was counted before', () => {
    const sendN = (n: number): ReliableCoreV2 => {
      const c = core();
      for (let i = 0; i < n; i++) c.writePacket({ fragmentIds: [], tickets: [], ping: true });
      return c;
    };
    const ecn = (a: number, b: number, c: number) => plain(0x40, 3, a, b, c);
    // 1, 1, 1 then 2, 2, 2: a total of 6, against n + 1.
    const fine = sendN(5);
    assert.equal(fine.receive(ecn(1, 1, 1), ctx(1)).disposition, 'accept');
    assert.equal(fine.receive(ecn(2, 2, 2), ctx(2)).disposition, 'accept', 'exactly n + 1');
    const later = sendN(8);
    assert.equal(later.receive(ecn(1, 1, 1), ctx(1)).disposition, 'accept');
    assert.equal(later.receive(ecn(2, 2, 2), ctx(2)).disposition, 'accept');
    assert.equal(later.receive(ecn(3, 3, 3), ctx(3)).disposition, 'accept', 'only the increase since the last counts: 9 of n + 1 = 9');
    const over = sendN(4);
    assert.equal(over.receive(ecn(1, 1, 1), ctx(1)).disposition, 'accept');
    const r = over.receive(ecn(2, 2, 2), ctx(2));
    assert.equal(r.disposition, 'fatal');
    if (r.disposition === 'fatal') assert.equal(r.cause, 'extension');
    for (const counts of [[6, 0, 0], [0, 6, 0], [0, 0, 6]] as const) {
      const c = sendN(4);
      assert.equal(c.receive(ecn(counts[0], counts[1], counts[2]), ctx(1)).disposition, 'fatal', String(counts));
    }
  });

  test('the transport-secured profile refuses a path frame under `path`', () => {
    const c = core({ profile: 1 });
    const r = c.receive(plain(5, 0, 0, 0, 0, 0, 0, 0, 0), { counter: 1, newest: true, datagramBytes: 1200, receiver: 'client', transportSecured: true });
    assert.equal(r.disposition, 'fatal');
    if (r.disposition === 'fatal') assert.equal(r.cause, 'path');
  });
});

describe('W12-R2-5: the scheduler’s arithmetic', () => {
  const ack = (r: Sched, at: number): void => r.s.onReceive(at, r.core.receive(new Uint8Array([r.core.sendCount, 0, 0, 0, 0, 0]), { ...ctx(at), receiver: 'server' }));

  test('due fragments go in ascending order, whichever was lost first', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10, one), [0]);
    assert.deepEqual(r.polled(20, one), [1]);
    assert.equal(r.poll(1110, { maxBodyBytes: 0 }), null, '0 is lost, and nothing fits');
    assert.deepEqual(r.polled(5000, one), [0], '1 is lost too, and is merged after it');
  });

  test('a lower id lost after a higher one still goes first', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 3; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10, one), [0]);
    assert.deepEqual(r.polled(20, one), [1]);
    assert.deepEqual(r.polled(30, one), [2]);
    ack(r, 40);
    assert.deepEqual(r.polled(1110, one), [0], '0 is lost, with no timeout: a later packet was acknowledged');
    assert.equal(r.poll(1120, { maxBodyBytes: 0 }), null, '1 is lost, and nothing fits: 1 is due');
    assert.deepEqual(r.polled(2210, one), [0], 'the retransmission of 0 is lost too: the merge puts it before 1');
  });

  test('when the first send leads, the packet is still written in ascending order', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1, one), [0]);
    assert.deepEqual(r.polled(2, one), [1]);
    ack(r, 10);
    for (let i = 0; i < 3; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1101, one), [0], 'both ready: the retransmission’s turn');
    assert.deepEqual(r.polled(1102, one), [2], 'nothing else due');
    ack(r, 1103);
    assert.deepEqual(r.polled(2201), [0, 3, 4], 'both ready: the first send’s turn, and sorted');
  });

  test('a packet’s fragments are written in ascending order', () => {
    const r = Sched.idle(1);
    const one = { reliableAllowance: 1 };
    for (let i = 0; i < 2; i++) r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10, one), [0]);
    assert.deepEqual(r.polled(20, one), [1]);
    ack(r, 30);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(1110), [0, 2], 'the retransmission leads and the first send follows');
    const s = Sched.idle(1);
    for (let i = 0; i < 4; i++) s.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(s.polled(10), [0, 1, 2, 3]);
  });

  test('the loss estimate moves 5% of the way to 1 on a loss', () => {
    const r = Sched.idle(1);
    r.core.sendReliable(new Uint8Array(1));
    assert.deepEqual(r.polled(10), [0]);
    r.poll(1110);
    assert.ok(Math.abs(r.s.stats.loss - (1 - 0.95 ** 2)) < 1e-12, 'the first ping and the fragment');
  });

  test('nextDeadline: received data waits for the free window', () => {
    const r = Sched.idle();
    r.got(11, { carriesData: true });
    assert.notEqual(r.poll(12), null, 'free, at 12');
    r.got(14, { carriesData: true });
    assert.equal(r.s.nextDeadline(), 20, 'the flush at or after 12 + 5');
  });
});

describe('W12-R3-2: a fractional flush interval is legal', () => {
  test('the cadence adds whole intervals in one step, so its rounding stays that of the one addition', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'client', start, flushIntervalMs: 1.1, config });
    let t = 0;
    const times: number[] = [];
    for (let i = 0; i < 40; i++) {
      t += i % 2 === 0 ? 1 : 4;
      e.sendUnreliable(new Uint8Array(10));
      while (e.pollPacket(t) !== null) times.push(t);
    }
    // At 56 the flush is not due: nextFlushAt rounds above it. Adding interval by interval, it is due.
    assert.deepEqual(times.filter((v) => v >= 50 && v <= 71), [50, 51, 55, 60, 61, 65, 66, 70, 71]);
    assert.equal(times.length, 39);
  });
});
