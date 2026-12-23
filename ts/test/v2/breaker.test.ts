import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { Breaker, baseRtoMs } from '../../src/net/breaker.ts';
import { MAX_IN_FLIGHT } from '../../src/net/reliable.ts';
import { PollErrorV2, ReliableCoreV2, ReliableEndpointV2, SendErrorV2, parseReliableV2, type PacketSchedulerV2, type PollLimits, type ReceiveResultV2, type SchedulerStatsV2 } from '../../src/net/reliable-v2.ts';

/**
 * The breaker at exact byte and time boundaries (C6v2's rows, M2-E7, M2-E8, M2-E9): a real core, a
 * scripted inner scheduler, and acknowledgements the test places. With one RTT sample of 50 ms the
 * base RTO is its 200 ms floor, so a packet's loss deadline is its send + 300 ms, and an interval
 * whose packets go out in its first 700 ms closes exactly at its end.
 */

class ScriptedInner implements PacketSchedulerV2 {
  readonly polls: { now: number; limits: PollLimits | undefined }[] = [];
  plan: { tickets?: number[]; fragmentIds?: number[] } | null = null;
  owes = false;
  samples = 1;
  rttMs = 50;
  rttVarMs = 0;
  rtoMs = 200;
  private readonly core: ReliableCoreV2;

  constructor(core: ReliableCoreV2) {
    this.core = core;
  }

  get stats(): SchedulerStatsV2 {
    return { rtoMs: this.rtoMs, rttSamples: this.samples, timeouts: 0, rttMs: this.rttMs, rttVarMs: this.rttVarMs, loss: 0, inFlight: 0, collapsed: false };
  }

  checkNow(): void {}
  onReceive(): void {}

  pollPacket(now: number, limits?: PollLimits): Uint8Array | null {
    this.polls.push({ now, limits });
    if (this.plan === null) return null;
    const plan = this.plan;
    this.plan = null;
    return this.core.writePacket({ tickets: plan.tickets ?? [], fragmentIds: plan.fragmentIds ?? [], ping: (plan.tickets ?? []).length === 0 && (plan.fragmentIds ?? []).length === 0 }).bytes;
  }

  deadline: number | null = 1e15;

  nextDeadline(): number | null {
    return this.deadline;
  }

  noteWritten(): void {}

  owesS7(): boolean {
    return this.owes;
  }

  s7At = 1e15;

  s7Deadline(): number {
    return this.s7At;
  }

  get heldByBodyLimit(): boolean {
    return false;
  }
}

const accepted = (acknowledged: number[]): ReceiveResultV2 => ({ disposition: 'accept', deliveries: [], acknowledged, ackNamed: null, ackEliciting: false, carriesData: false, pathChallenges: [], pathResponses: [], ackDelay: null, ecnApplied: null, ecnDecreased: false, extensionsSkipped: 0 });

class Rig {
  readonly core: ReliableCoreV2;
  readonly inner: ScriptedInner;
  readonly breaker: Breaker;

  constructor(unreliableQueueBytes = 1 << 20) {
    this.core = new ReliableCoreV2({ sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes, sendHistory: 256 }, { sent: 0, remote: 0 });
    this.inner = new ScriptedInner(this.core);
    this.breaker = new Breaker(this.inner, this.core, 0);
  }

  /** Sends one packet of `plaintext` bytes at `at`, returning its counter. Bytes on the wire are plaintext + 27. */
  send(at: number, plaintext: number): number {
    assert.ok(plaintext >= 8 && plaintext < 128, 'plaintext = payload + 2 (kind, length) + 6');
    const ticket = this.core.sendUnreliable(new Uint8Array(plaintext - 8));
    this.inner.plan = { tickets: [ticket] };
    assert.notEqual(this.breaker.pollPacket(at), null, `a send at ${at} was held`);
    return this.core.sendCount;
  }

  ack(at: number, ...counters: number[]): void {
    this.breaker.onReceive(at, accepted(counters));
  }

  /** Polls with nothing to send: judges what can close at `at`. */
  tick(at: number): void {
    this.breaker.pollPacket(at);
  }

  /**
   * One interval per letter, from second `from`: g, both packets acknowledged; b, neither; ending with
   * a poll exactly at each interval's end. Returns the next second.
   */
  run(from: number, pattern: string): number {
    let k = from;
    for (const c of pattern) {
      const at = k * 1000;
      const a = this.send(at + 100, 100);
      const b = this.send(at + 200, 100);
      if (c === 'g') this.ack(at + 250, a, b);
      this.tick((k + 1) * 1000);
      k++;
    }
    return k;
  }

  get stats() {
    return this.breaker.breakerStats;
  }

  /** Whether the connection has closed `congestion`. */
  closed(at: number): boolean {
    try {
      this.breaker.pollPacket(at);
      return false;
    } catch (e) {
      if (e instanceof PollErrorV2 && e.code === 'congestion') return true;
      throw e;
    }
  }
}

describe('the bad-interval boundary: lost × 10⁶ ≥ 500,000 × sent', () => {
  test('exactly 50% of the bytes is bad', () => {
    const r = new Rig();
    let k = 0;
    for (; k < 10; k++) {
      r.send(k * 1000 + 100, 100); // lost
      const b = r.send(k * 1000 + 200, 100);
      r.ack(k * 1000 + 250, b);
      r.tick((k + 1) * 1000);
    }
    assert.equal(r.stats.worstBadOf15, 10);
    assert.equal(r.stats.trips, 1);
  });

  test('one byte under 50% is good', () => {
    const r = new Rig();
    for (let k = 0; k < 12; k++) {
      r.send(k * 1000 + 100, 100); // 127 B lost
      const b = r.send(k * 1000 + 200, 101); // 128 B delivered
      r.ack(k * 1000 + 250, b);
      r.tick((k + 1) * 1000);
    }
    assert.equal(r.stats.worstBadOf15, 0);
    assert.equal(r.stats.trips, 0);
  });

  test('bytes are plaintext + 27, P.2 (M2-E9): a lost packet bad only without the overhead, or only at v1\'s 25', () => {
    const interval = (lost: number, delivered: number): number => {
      const r = new Rig();
      for (let k = 0; k < 3; k++) {
        r.send(k * 1000 + 100, lost);
        const a = r.send(k * 1000 + 200, delivered);
        const b = r.send(k * 1000 + 300, delivered);
        r.ack(k * 1000 + 350, a, b);
        r.tick((k + 1) * 1000);
      }
      return r.stats.worstBadOf15;
    };
    // bad ⟺ lost + o ≥ 2 × delivered + 2 × o ⟺ lost ≥ 2 × delivered + o.
    assert.equal(interval(2 * 30 + 27, 30), 3, 'at o = 27 exactly');
    assert.equal(interval(2 * 30 + 26, 30), 0, 'one under, which o = 25 would call bad');
  });
});

describe('the trip rule', () => {
  test('10 bad of the last 15 trips at the close of the tenth; 9 does not', () => {
    const r = new Rig();
    r.run(0, 'bbbbbbbbb');
    assert.equal(r.stats.trips, 0);
    assert.equal(r.stats.worstBadOf15, 9);
    r.run(9, 'b');
    assert.equal(r.stats.trips, 1);
    assert.equal(r.stats.firstTripMs, 10_000);
    assert.equal(r.breaker.floor, true);
  });

  test('bad intervals that slide out of the 15 stop counting', () => {
    const r = new Rig();
    r.run(0, 'bbbbbbbbb'); // 9 bad
    let k = r.run(9, 'gggggg'); // 15 closed
    assert.equal(r.stats.trips, 0);
    k = r.run(k, 'gb'); // the first bad slid out as the second g closed; 8, then 9
    assert.equal(r.stats.trips, 0);
    assert.equal(r.stats.worstBadOf15, 9);
    assert.equal(k, 17);
  });

  /** 9 bad intervals, then 6 good ones; `lastLost` and `lastDelivered` make the sixth. All sizes are wire bytes. */
  const aggregate = (lastLost: number, lastDelivered: number): Rig => {
    const r = new Rig();
    let k = 0;
    const closeAt = (): void => {
      r.tick((k + 1) * 1000);
      k++;
    };
    for (const lost of [120, 120, 120, 120, 120, 120, 120, 120, 140]) {
      r.send(k * 1000 + 100, lost - 27);
      closeAt();
    }
    const mix = (lost: number, delivered: number): void => {
      r.send(k * 1000 + 100, lost - 27);
      const c = r.send(k * 1000 + 200, delivered - 27);
      r.ack(k * 1000 + 250, c);
      closeAt();
    };
    for (let i = 0; i < 5; i++) mix(50, 100);
    assert.equal(r.stats.trips, 0, 'no aggregate before 15 have closed, though it reads 79% here');
    mix(lastLost, lastDelivered);
    return r;
  };

  test('the aggregate trips at exactly 70% once 15 have closed, with only 9 bad', () => {
    const r = aggregate(50, 100); // lost 1,400 of 2,000
    assert.equal(r.stats.worstAggregatePpm, 700_000);
    assert.equal(r.stats.worstBadOf15, 9);
    assert.equal(r.stats.trips, 1);
    assert.equal(r.stats.firstTripMs, 15_000);
  });

  test('one byte under 70% does not trip', () => {
    const r = aggregate(49, 101); // lost 1,399 of 2,000
    assert.ok(r.stats.worstAggregatePpm < 700_000);
    assert.equal(r.stats.worstBadOf15, 9);
    assert.equal(r.stats.trips, 0);
  });
});

describe('the signal', () => {
  test('a packet acknowledged at its deadline is delivered; a millisecond late it is lost', () => {
    const at = (ackAfterMs: number): number => {
      const r = new Rig();
      for (let k = 0; k < 3; k++) {
        const a = r.send(k * 1000 + 100, 100);
        r.ack(k * 1000 + 100 + ackAfterMs, a);
        r.tick((k + 1) * 1000);
      }
      return r.stats.worstBadOf15;
    };
    assert.equal(at(300), 0);
    assert.equal(at(301), 3);
  });

  test('the deadline is send + the base RTO + 100 ms, never the backed-off RTO', () => {
    const r = new Rig();
    r.inner.rtoMs = 60_000; // a backed-off RTO the signal must not read
    const a = r.send(100, 100);
    r.ack(401, a);
    r.tick(1000);
    assert.equal(r.stats.worstBadOf15, 1);
    assert.equal(baseRtoMs({ ...r.inner.stats, rttMs: 300, rttVarMs: 25 }), 400);
  });

  test('before any sample the deadline is send + 1.1 s', () => {
    const r = new Rig();
    r.inner.samples = 0;
    const a = r.send(100, 100);
    r.ack(1200, a);
    r.tick(1999);
    assert.equal(r.stats.worstBadOf15, 0);
    r.tick(2000);
    assert.equal(r.stats.worstBadOf15, 0, 'delivered at the deadline');
    const b = new Rig();
    b.inner.samples = 0;
    const c = b.send(100, 100);
    b.ack(1201, c);
    b.tick(2000);
    assert.equal(b.stats.worstBadOf15, 1);
  });

  test('P6: an interval closes once its unacknowledged packets are past their own deadlines', () => {
    const r = new Rig();
    r.inner.samples = 0;
    r.send(100, 100); // lost, deadline 1,200
    r.inner.rttMs = 1000;
    r.inner.samples = 1;
    const b = r.send(900, 100); // deadline 900 + 1,001 + 100 = 2,001
    r.ack(950, b);
    r.tick(1199);
    assert.equal(r.stats.worstBadOf15, 0, 'not closed: the lost packet is before its deadline');
    r.tick(1200);
    assert.equal(r.stats.worstBadOf15, 1, 'closed at 1,200, not at the later packet\'s 2,001');
  });

  test('an interval with an unsettled packet stays open, and every later one waits behind it', () => {
    const r = new Rig();
    r.inner.rttMs = 5000;
    r.send(100, 100); // deadline 100 + 5,001 + 100 = 5,201
    r.inner.rttMs = 50;
    for (let k = 1; k < 5; k++) {
      r.send(k * 1000 + 100, 100);
      r.tick((k + 1) * 1000);
    }
    assert.equal(r.stats.worstBadOf15, 0);
    r.tick(5201);
    assert.equal(r.stats.worstBadOf15, 5);
  });

  test('K: a jump to 2^52 ms ends within its watchdog, in its own thread, so a spin fails instead of hanging', async () => {
    const worker = new Worker(new URL('./jump-probe.ts', import.meta.url));
    try {
      const stats = await new Promise<{ trips: number; worstBadOf15: number }>((resolve, reject) => {
        const watchdog = setTimeout(() => reject(new Error('the jump did not end within 20 s: a spin')), 20_000);
        worker.once('message', (m: { trips: number; worstBadOf15: number }) => {
          clearTimeout(watchdog);
          resolve(m);
        });
        worker.once('error', (e) => {
          clearTimeout(watchdog);
          reject(e);
        });
      });
      assert.equal(stats.trips, 0);
      assert.equal(stats.worstBadOf15, 0);
    } finally {
      await worker.terminate();
    }
  });

  test('a clock jump closes empty intervals at once, and never trips on them (C7)', () => {
    const r = new Rig();
    r.tick(2 ** 40);
    assert.equal(r.stats.trips, 0);
    assert.equal(r.stats.worstBadOf15, 0);
    assert.equal(r.stats.worstAggregatePpm, 0);
    r.send(2 ** 40 + 100, 100);
    assert.equal(r.closed(2 ** 40 + 200), false);
  });

  for (const [jump, name] of [[15, 'R5'], [16, 'R5b'], [40, 'a longer jump']] as const) {
    test(`${name}: a jump of ${jump} intervals that trips a third time closes once, and stops counting`, () => {
      const r = new Rig();
      let k = r.run(0, 'b'.repeat(10));
      k = r.run(k, 'g'.repeat(10));
      k = r.run(k, 'b'.repeat(10));
      k = r.run(k, 'b'.repeat(20));
      assert.equal(r.stats.trips, 2, 'the window holds the bad intervals, on the floor; empty intervals will end it');
      assert.equal(r.closed((k + jump) * 1000), true);
      assert.deepEqual([r.stats.trips, r.stats.congestionCloses], [3, 1]);
    });
  }

  test('the window keeps the jump\'s 15 empty intervals, which weigh nothing in the aggregate', () => {
    const r = new Rig();
    const k = r.run(0, 'ggggg');
    r.tick(k * 1000 + 1_000_000);
    assert.equal(r.stats.trips, 0);
    r.run(k + 1000, 'g');
    assert.equal(r.stats.trips, 0);
    r.run(k + 1001, 'b'); // 14 intervals of no or delivered bytes, then one bad: 2 × 127 lost of 4 × 127
    assert.equal(r.stats.trips, 0, '50% aggregate');
    r.run(k + 1002, 'b');
    assert.equal(r.stats.trips, 0, '66.7% aggregate');
    r.run(k + 1003, 'b');
    assert.equal(r.stats.trips, 1, '75% aggregate, with 3 bad of 15');
  });

  test('a late jump past a closed run with packets beyond still closes in order', () => {
    const r = new Rig();
    const a = r.send(100, 100);
    r.ack(150, a);
    r.send(100_100, 100); // bin 100, after 99 empty ones
    r.tick(101_000);
    assert.equal(r.stats.worstBadOf15, 1);
  });
});

describe('spurious retransmissions', () => {
  /** A fragment carried by two packets, the first acknowledged. Returns worstBad over `intervals`. */
  function twoCarriers(firstAcked: boolean): Rig {
    const r = new Rig();
    const id = r.core.sendReliable(new Uint8Array(110));
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(100);
    const first = r.core.sendCount;
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(200);
    const second = r.core.sendCount;
    if (firstAcked) r.ack(250, first);
    r.ack(260, second);
    r.tick(1000);
    return r;
  }

  test('a delivered packet\'s fragments that an earlier, acknowledged packet carried count as lost', () => {
    // 2 × (6 + 3 + 110 + 27) = 292 B sent; 110 lost is under half, so count through the aggregate.
    const r = twoCarriers(true);
    assert.equal(r.stats.worstBadOf15, 0);
    // Bad needs lost ≥ half: a chunk of 110 in packets of 146. Three carriers make it 220 of 438.
    const three = new Rig();
    const id = three.core.sendReliable(new Uint8Array(110));
    const carriers: number[] = [];
    for (let i = 0; i < 3; i++) {
      three.inner.plan = { fragmentIds: [id] };
      three.breaker.pollPacket(100 + i * 100);
      carriers.push(three.core.sendCount);
    }
    three.ack(350, ...carriers);
    three.tick(1000);
    assert.equal(three.stats.worstBadOf15, 1, '2 × 110 of 3 × 146 is 50.2%');
  });

  test('an acknowledgement of a counter it holds no record of, or of one acknowledged already, moves nothing', () => {
    const r = new Rig();
    const a = r.send(100, 100);
    r.ack(150, 999);
    r.ack(200, a);
    r.ack(900, a); // past its deadline, and the first one stands
    r.tick(1000);
    assert.equal(r.stats.worstBadOf15, 0);
  });

  test('an interval that closes first keeps what a later open interval still consults', () => {
    // 2,000 ms of RTO holds interval 0 open while 1 and 2 fill. Interval 1 is one spurious carrier.
    const r = new Rig();
    r.inner.rttMs = 2000;
    const id = r.core.sendReliable(new Uint8Array(110));
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(100);
    const carrier = r.core.sendCount;
    r.ack(150, carrier);
    const holdsOpen = r.send(200, 100);
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(1100);
    const spurious = r.core.sendCount;
    r.ack(1200, spurious);
    const later = r.send(2100, 100);
    r.ack(2150, later);
    r.ack(2160, holdsOpen);
    r.tick(3000);
    assert.equal(r.stats.worstBadOf15, 1, 'interval 1 is bad, once interval 0 has closed and pruned');
  });

  test('its own first carrier is not spurious, however large the chunk', () => {
    const r = new Rig();
    for (let k = 0; k < 3; k++) {
      const id = r.core.sendReliable(new Uint8Array(1000));
      r.inner.plan = { fragmentIds: [id] };
      r.breaker.pollPacket(k * 1000 + 100);
      r.ack(k * 1000 + 150, r.core.sendCount);
      r.tick((k + 1) * 1000);
    }
    assert.equal(r.stats.worstBadOf15, 0);
  });

  test('an earlier carrier acknowledged after its own deadline still makes the later one spurious', () => {
    const r = new Rig();
    const id = r.core.sendReliable(new Uint8Array(110));
    const carriers: number[] = [];
    for (const at of [100, 600, 700]) {
      r.inner.plan = { fragmentIds: [id] };
      r.breaker.pollPacket(at);
      carriers.push(r.core.sendCount);
    }
    r.ack(800, carriers[0]!); // 400 ms past its deadline of 400: lost itself, but it was delivered
    r.ack(810, carriers[1]!, carriers[2]!);
    r.tick(1000);
    // Lost: carrier 0's 146 B, then 110 B each from 1 and 2: 366 of 438.
    assert.equal(r.stats.worstBadOf15, 1);
  });

  test('the retransmission alone in the next interval still sees the earlier ack', () => {
    const r = new Rig();
    const id = r.core.sendReliable(new Uint8Array(110));
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(900);
    const first = r.core.sendCount;
    r.inner.plan = { fragmentIds: [id] };
    r.breaker.pollPacket(1100); // the first packet of the next bin
    const second = r.core.sendCount;
    r.ack(1150, first, second);
    r.tick(2000);
    // Bin 1: 110 of 146 lost, though bin 0 closed at 1,000 and pruned what it could.
    assert.equal(r.stats.worstBadOf15, 1);
  });
});

describe('the floor: hold, exit and close', () => {
  /** A rig that has just tripped, at second 10. */
  const tripped = (): { r: Rig; k: number } => {
    const r = new Rig();
    const k = r.run(0, 'bbbbbbbbbb');
    assert.equal(r.stats.trips, 1);
    return { r, k };
  };

  test('M2-E7: the hold passes at exactly 10 s, with 3 good closed intervals: exit at 20 s', () => {
    const { r, k } = tripped();
    r.run(k, 'ggggggggg');
    assert.equal(r.breaker.floor, true, 'at 19 s the hold has not passed');
    r.run(19, 'g');
    assert.equal(r.breaker.floor, false);
    assert.equal(r.stats.exits, 1);
    assert.equal(r.stats.floorTimeUs, 10_000_000);
  });

  test('the hold passed but only 2 good: it stays; the third exits', () => {
    const { r, k } = tripped();
    r.run(k, 'gggggggbgg');
    assert.equal(r.breaker.floor, true, 'at 20 s: 2 good since the bad one');
    r.run(20, 'g');
    assert.equal(r.breaker.floor, false);
  });

  test('M2-E7: no trip is evaluated while the floor holds, however bad its intervals', () => {
    const { r, k } = tripped();
    r.run(k, 'bbbbbbbbbbbbbbbbbbbb');
    assert.equal(r.stats.trips, 1);
    assert.equal(r.breaker.floor, true);
  });

  test('M2-E7: the window slides across the floor, and exit clears nothing: its bad intervals count at once', () => {
    const r = new Rig();
    let k = r.run(0, 'bbbbbbbbbb'); // trip at 10
    k = r.run(k, 'bbbbbggggg'); // 5 more bad on the floor, then 5 good: exit at 20
    assert.equal(r.stats.exits, 1);
    assert.equal(r.stats.trips, 1);
    // The last 15 at exit hold 10 bad (5..14). The next close, a good one, leaves 5..: bad still 9 + … so:
    r.run(k, 'g');
    assert.equal(r.stats.trips, 1, 'indices 6–20 hold 9 bad');
    const again = new Rig();
    let m = again.run(0, 'bbbbbbbbbb');
    m = again.run(m, 'bbbbbbbggg'); // bad to 16, exit at 20
    assert.equal(again.stats.exits, 1);
    again.run(m, 'g'); // indices 6–20: 11 bad, so it trips on the first close after exit
    assert.equal(again.stats.trips, 2, 'with a reset window this would take 10 more bad intervals');
  });

  test('M2-E7: the floor\'s good intervals count too: a long healed floor leaves a clean window', () => {
    const r = new Rig();
    let k = r.run(0, 'bbbbbbbbbb');
    k = r.run(k, 'ggggggggggggggg'); // exit at 20, 15 good by 25
    assert.equal(r.stats.exits, 1);
    r.run(k, 'bbbbbbbbb');
    assert.equal(r.stats.trips, 1, '9 bad in a clean window');
    r.run(k + 9, 'b');
    assert.equal(r.stats.trips, 2);
  });

  test('a trip within 60 s of the last exit doubles the hold, at exactly 60 s too', () => {
    const r = new Rig();
    let k = r.run(0, 'bbbbbbbbbb');
    k = r.run(k, 'gggggggggg'); // exit at 20
    k = r.run(k, 'g'.repeat(50)); // to 70
    k = r.run(k, 'bbbbbbbbbb'); // trip at exactly 80, 60 s after the exit
    assert.equal(r.stats.trips, 2);
    r.run(k, 'g'.repeat(10)); // 90: a 10 s hold would have passed
    assert.equal(r.breaker.floor, true, 'the hold doubled to 20 s');
    r.run(90, 'g'.repeat(9));
    assert.equal(r.breaker.floor, true);
    r.run(99, 'g');
    assert.equal(r.breaker.floor, false);
    assert.equal(r.stats.exits, 2);
  });

  test('a trip more than 60 s after the last exit holds 10 s again', () => {
    const r = new Rig();
    let k = r.run(0, 'bbbbbbbbbb');
    k = r.run(k, 'gggggggggg');
    k = r.run(k, 'g'.repeat(51)); // to 71
    k = r.run(k, 'bbbbbbbbbb'); // trip at 81
    assert.equal(r.stats.trips, 2);
    r.run(k, 'g'.repeat(10)); // 91
    assert.equal(r.breaker.floor, false);
  });

  test('the third trip closes, whatever the gap: the count never resets', () => {
    const r = new Rig();
    let k = r.run(0, 'bbbbbbbbbb');
    k = r.run(k, 'gggggggggg');
    k = r.run(k, 'g'.repeat(100));
    k = r.run(k, 'bbbbbbbbbb');
    k = r.run(k, 'gggggggggg');
    assert.equal(r.stats.exits, 2);
    k = r.run(k, 'g'.repeat(100));
    assert.equal(r.closed(k * 1000), false);
    k = r.run(k, 'bbbbbbbbb');
    assert.equal(r.closed(k * 1000), false);
    r.send(k * 1000 + 100, 100);
    assert.equal(r.closed((k + 1) * 1000), true);
    assert.equal(r.stats.trips, 3);
    assert.equal(r.stats.congestionCloses, 1);
    assert.equal(r.closed((k + 1) * 1000), true, 'and it stays closed');
    assert.equal(r.stats.congestionCloses, 1);
  });

  test('60 s of continuous floor closes at exactly 60 s, no sooner', () => {
    const { r, k } = tripped();
    const end = r.run(k, 'b'.repeat(59));
    assert.equal(end, 69);
    r.send(69_100, 100);
    assert.equal(r.closed(69_999), false);
    assert.equal(r.closed(70_000), true);
    assert.equal(r.stats.floorTimeUs, 60_000_000);
    assert.equal(r.stats.exits, 0);
  });
});

describe('the floor: what goes out (M2-E8)', () => {
  const onFloor = (): Rig => {
    const r = new Rig();
    r.run(0, 'bbbbbbbbbb');
    assert.equal(r.breaker.floor, true);
    return r;
  };

  test('one packet per 100 ms: exactly at 100 ms it may, a millisecond before it may not', () => {
    const r = onFloor();
    r.send(10_100, 100);
    r.inner.plan = { tickets: [r.core.sendUnreliable(new Uint8Array(4))] };
    assert.equal(r.breaker.pollPacket(10_199), null);
    assert.notEqual(r.breaker.pollPacket(10_200), null);
  });

  test('a scheduled floor packet holds first sends; S7\'s forced one is ack-only and moves nothing', () => {
    const r = onFloor();
    r.send(10_100, 100);
    // Inside the cadence, S7 owes: the poll goes through as ack-only.
    r.inner.owes = true;
    r.inner.plan = { tickets: [] };
    assert.notEqual(r.breaker.pollPacket(10_150), null);
    const forced = r.inner.polls.at(-1)!;
    assert.equal(forced.limits?.ackOnly, true);
    r.inner.owes = false;
    // The cadence still counts from 10,100, not from the forced send.
    r.inner.plan = { tickets: [] };
    assert.notEqual(r.breaker.pollPacket(10_200), null);
    const scheduled = r.inner.polls.at(-1)!;
    assert.equal(scheduled.limits?.holdFirst, true);
    assert.equal(scheduled.limits?.ackOnly, undefined);
  });

  test('inside the cadence with nothing owed the scheduler is not even polled', () => {
    const r = onFloor();
    r.send(10_100, 100);
    const polls = r.inner.polls.length;
    assert.equal(r.breaker.pollPacket(10_150), null);
    assert.equal(r.inner.polls.length, polls);
  });

  test('off the floor limits pass through untouched', () => {
    const r = new Rig();
    const limits = { maxBodyBytes: 50 };
    r.breaker.pollPacket(1, limits);
    assert.equal(r.inner.polls.at(-1)!.limits, limits);
  });

  test('the floor is newest-wins; exit restores the queue\'s refusal (C6v2)', () => {
    const small = new ReliableCoreV2({ sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 12 }, { sent: 0, remote: 0 });
    const inner = new ScriptedInner(small);
    const b = new Breaker(inner, small, 0);
    const send = (at: number): void => {
      inner.plan = { tickets: [] };
      b.pollPacket(at);
    };
    for (let k = 0; k < 10; k++) {
      send(k * 1000 + 100);
      send(k * 1000 + 200);
      b.pollPacket((k + 1) * 1000);
    }
    assert.equal(b.floor, true);
    small.sendUnreliable(new Uint8Array(10));
    small.sendUnreliable(new Uint8Array(10)); // drops the oldest instead of refusing
    assert.equal(b.breakerStats.floorDrops, 1);
    for (let k = 10; k < 20; k++) {
      inner.plan = { tickets: [] };
      b.pollPacket(k * 1000 + 100);
      const c = small.sendCount;
      b.onReceive(k * 1000 + 150, accepted([c]));
      b.pollPacket((k + 1) * 1000);
    }
    assert.equal(b.floor, false);
    assert.throws(() => small.sendUnreliable(new Uint8Array(10)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
  });

  test('the close restores the queue too', () => {
    const r = new Rig(300);
    const k = r.run(0, 'bbbbbbbbbb');
    r.run(k, 'b'.repeat(59));
    assert.equal(r.closed(70_000), true);
    assert.equal(r.breaker.floor, false);
    r.core.sendUnreliable(new Uint8Array(290));
    assert.throws(() => r.core.sendUnreliable(new Uint8Array(290)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
  });
});

describe('the floor on the real scheduler (M2-E8; S5, C3)', () => {
  const tripEndpoint = (): ReliableEndpointV2 => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 2330 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    return e;
  };

  test('C3: a State submitted on the floor has no fragment first-sent while it holds', () => {
    const e = tripEndpoint();
    e.sendReliable(new Uint8Array(20_000));
    let frags = 0;
    let packets = 0;
    for (let t = 13_000; t <= 22_900 && e.onFloor; t += 10) {
      const p = e.pollPacket(t);
      if (p === null) continue;
      packets++;
      const parsed = parseReliableV2(p, { datagramBytes: 1200, receiver: 'client' }, 1167);
      assert.ok(parsed.ok);
      if (parsed.ok) frags += parsed.messages.filter((m) => m.kind === 'fragment').length;
    }
    assert.ok(packets > 50);
    assert.equal(frags, 0);
  });

  test('retransmissions continue on the floor, as (h)\'s 60 s RTO predicate needs', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 2330 } });
    e.sendReliable(new Uint8Array(1000));
    const carrying = (t: number): number => {
      const p = e.pollPacket(t);
      if (p === null) return 0;
      const parsed = parseReliableV2(p, { datagramBytes: 1200, receiver: 'client' }, 1167);
      return parsed.ok ? parsed.messages.filter((m) => m.kind === 'fragment').length : 0;
    };
    let t = 0;
    for (; !e.onFloor; t += 10) carrying(t);
    let sent = 0;
    for (const end = t + 40_000; t < end && e.onFloor; t += 10) sent += carrying(t);
    assert.ok(sent >= 2, `${sent} retransmissions in 40 s of floor`);
    assert.ok(e.stats.rtoMs >= 16_000);
  });

  /** C6v2 › Floor: "its newest snapshot". One message per 35 ms: what each 100 ms packet carried, and the drops. */
  const windows = (size: number): { log: [number, number[]][]; floorDrops: number; dropped: number } => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    const dropped0 = e.stats.unreliableDropped;
    const log: [number, number[]][] = [];
    let seq = 10;
    for (let k = 0; k <= 600; k++) {
      const t = 13_000 + k * 5;
      if (t % 35 === 0) {
        seq = seq >= 250 ? 11 : seq + 1;
        e.sendUnreliable(new Uint8Array(size).fill(seq));
      }
      const p = e.pollPacket(t);
      if (p === null || p.length <= 200) continue;
      const counts = new Array<number>(256).fill(0);
      for (const b of p) counts[b]!++;
      const carried: number[] = [];
      for (let v = 11; v <= 250; v++) if (counts[v]! >= size - 1) carried.push(v);
      log.push([seq, carried]);
    }
    return { log, floorDrops: e.stats.floorDrops - floor0, dropped: e.stats.unreliableDropped - dropped0 };
  };

  test('C6v2: a floor packet carries the newest snapshot, and each one passed over is counted', () => {
    for (const size of [1100, 700]) {
      const { log, floorDrops, dropped } = windows(size);
      assert.ok(log.length >= 25, `${size} B: ${log.length} packets in 3 s`);
      for (const [newest, carried] of log) assert.deepEqual(carried, [newest], `${size} B: the newest of its window`);
      assert.ok(floorDrops > 30, `${size} B: passed over, counted: ${floorDrops}`);
      assert.equal(dropped, 0, `${size} B: none aged out unsent`);
    }
    const { log, floorDrops, dropped } = windows(300);
    assert.ok(log.some(([, carried]) => carried.length > 1), '300 B: several fit');
    for (const [newest, carried] of log) assert.equal(carried.at(-1), newest, 'ascending, ending at the newest');
    assert.deepEqual([floorDrops, dropped], [0, 0], '300 B: all of each window goes');
  });

  test('C6v2: a newest message past the path cap waits, and nothing is passed over for it', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    e.sendUnreliable(new Uint8Array(200).fill(21));
    e.sendUnreliable(new Uint8Array(1000).fill(22));
    for (let t = 13_100; t <= 13_300; t += 100) {
      const p = e.pollPacket(t, { maxBodyBytes: 400 });
      if (p !== null) assert.ok(p.filter((b) => b === 21 || b === 22).length < 150, 'neither fit whole');
    }
    assert.equal(e.stats.floorDrops, floor0);
  });

  test('C6v2, M2-E8: on the floor retransmissions alternate with unreliable traffic, and reliable messages complete', () => {
    const run = (unreliable: boolean, every: number, floor: { limits?: PollLimits; dark?: boolean; inFlight?: number; oneAtATime?: boolean } = {}): { frags: number; msgs: number; delivered: number; aged: number; turns: boolean[]; heldFrags: number; heldMsgs: number; agedOnFloor: number; floorDrops: number } => {
      const mk = (receiver: 'server' | 'client'): ReliableEndpointV2 =>
        new ReliableEndpointV2({ now: 0, receiver, flushIntervalMs: 5, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 1024, unreliableQueueBytes: 64 * 1024, maxReceiveMessage: 1 << 20, maxSendMessage: 1 << 20, reliableQueueBytes: 1 << 21 } } as never);
      const s = mk('server');
      const c = mk('client');
      let sSent = 0;
      let cSent = 0;
      let floorAt: number | null = null;
      let frags = 0;
      let msgs = 0;
      let delivered = 0;
      let aged = 0;
      const turns: boolean[] = [];
      let heldFrags = 0;
      let heldMsgs = 0;
      for (let ms = 0; floorAt === null || ms < floorAt + 9_000; ms += 5) {
        const lossy = floorAt === null;
        if (ms % every === 0 && lossy) s.sendReliable(new Uint8Array(3_477).fill(0xee)); // 3 full fragments
        if (ms % 30 === 0) {
          // One at a time, as a model queues a Snapshot only once its last one went.
          const queued = (s as unknown as { core: { queuedUnreliable(): Iterable<unknown> } }).core.queuedUnreliable();
          const waiting = floor.oneAtATime === true && [...queued].length > 0;
          if (unreliable && !waiting) s.sendUnreliable(new Uint8Array(40).fill(0x55));
          c.sendUnreliable(new Uint8Array(40).fill(7));
        }
        const limits = lossy ? undefined : floor.limits;
        const dark = !lossy && floor.dark === true;
        // Held in flight before each poll for 300 ms from 2 s into the floor, once the trip's losses are all
        // found and before holding the ring full starts a timeout's recovery, whose collapse would mask the
        // limit: the inner scheduler's count of packets that carry fragments, which only acks and losses move.
        const holding = floorAt !== null && ms >= floorAt + 2_000 && ms < floorAt + 2_300 && floor.inFlight !== undefined;
        if (holding) ((s as unknown as { scheduler: { inner: { inFlight: number } } }).scheduler.inner).inFlight = floor.inFlight!;
        for (let p = s.pollPacket(ms, limits); p !== null; p = s.pollPacket(ms, limits)) {
          sSent++;
          if (floorAt !== null) {
            const frag = p.filter((b) => b === 0xee).length > 1_000;
            if (frag) frags++;
            if (holding) {
              if (frag) heldFrags++;
              if (p.filter((b) => b === 0x55).length >= 39) heldMsgs++;
            }
            turns.push(frag);
            if (p.filter((b) => b === 0x55).length >= 39) msgs++;
          }
          if (!((lossy && sSent % 10 < 7) || dark)) {
            const r = c.receive(p, ms, { counter: sSent, newest: true, datagramBytes: p.length + 27 });
            if (!lossy) delivered += ((r as { deliveries?: { reliable: boolean; bytes: Uint8Array }[] }).deliveries ?? []).filter((d) => d.reliable && d.bytes.length === 3_477).length;
          }
        }
        for (let p = c.pollPacket(ms); p !== null; p = c.pollPacket(ms)) {
          cSent++;
          if (!((lossy && cSent % 10 < 7) || dark)) s.receive(p, ms, { counter: cSent, newest: true, datagramBytes: p.length + 27 });
        }
        if (floorAt === null && s.onFloor) {
          floorAt = ms;
          aged = s.stats.unreliableDropped;
        }
      }
      assert.equal(s.onFloor, true, 'the run ends inside the first hold');
      return { frags, msgs, delivered, aged, turns, heldFrags, heldMsgs, agedOnFloor: s.stats.unreliableDropped - aged, floorDrops: s.stats.floorDrops };
    };
    const r = run(true, 500);
    assert.ok(r.frags > 0, `${r.frags} of the floor's packets carried a retransmission`);
    assert.ok(r.delivered > 0, `reliable messages complete on the floor: ${r.delivered}`);
    assert.ok(r.msgs >= 30, `the unreliable traffic goes on: ${r.msgs}`);
    assert.equal(r.aged, 0, 'off the floor a retransmission takes no room from a message');
    const alone = run(false, 500);
    assert.ok(alone.frags > 0 && alone.delivered > 0 && alone.msgs === 0, 'the control');
    // While a retransmission is due, turn and turn about: never two of either in a row.
    const busy = run(true, 100);
    assert.ok(busy.frags >= 10, `${busy.frags} retransmissions`);
    const due = busy.turns.slice(0, busy.turns.lastIndexOf(true) + 1);
    assert.ok(due.every((f, i) => i === 0 || f !== due[i - 1]), due.join());
    assert.equal(busy.aged, 0);
    // A retransmission that cannot go takes no turn: it does not fit the cap or the allowance, or the
    // link has gone dark, so the one in flight is all the collapse lets out (S5).
    for (const [what, limits] of [['cap', { maxBodyBytes: 300 }], ['allowance', { reliableAllowance: 100 }]] as const) {
      const r = run(true, 100, { limits });
      assert.equal(r.frags, 0, what);
      assert.ok(r.msgs >= 80, `${what}: ${r.msgs}`);
    }
    const dark = run(true, 100, { dark: true });
    assert.ok(dark.frags <= 12 && dark.msgs >= 70, `dark: ${dark.frags} and ${dark.msgs}`);
    assert.ok(busy.msgs < 85, 'the control');
    // At the in-flight limit no fragment-carrying packet may go, so a due retransmission takes no turn;
    // one short of it, it does.
    const full = run(true, 100, { inFlight: MAX_IN_FLIGHT });
    assert.ok(full.heldFrags === 0 && full.heldMsgs >= 3, `at the limit: ${full.heldFrags} and ${full.heldMsgs}`);
    const short = run(true, 100, { inFlight: MAX_IN_FLIGHT - 1 });
    assert.ok(short.heldFrags >= 1 && short.heldMsgs <= short.heldFrags + 1, `one short: ${short.heldFrags} and ${short.heldMsgs}`);
    // The newest queued message is the next floor packet's whatever this one goes to: it never ages out.
    const lone = run(true, 100, { oneAtATime: true });
    assert.ok(lone.frags >= 10 && lone.msgs >= 30, `the control: ${lone.frags} and ${lone.msgs}`);
    assert.equal(lone.agedOnFloor, 0, 'none aged out on the floor');
    assert.equal(lone.floorDrops, 0, 'and none passed over');
  });

  test("C6v2: only a trip sets the floor's turn; no poll off the floor moves it", () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 5, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    const inner = (e as unknown as { scheduler: { inner: { floorRetxTurn: boolean; floorEntered(): void; pollPacket(now: number, limits?: PollLimits): Uint8Array | null } } }).scheduler.inner;
    const poll = (ms: number, limits: PollLimits): void => {
      for (let p = inner.pollPacket(ms, limits); p !== null; p = inner.pollPacket(ms, limits));
    };
    inner.floorRetxTurn = false;
    poll(10, { ackOnly: true });
    poll(20, {});
    assert.equal(inner.floorRetxTurn, false, 'no poll off the floor moves it');
    inner.floorEntered();
    assert.equal(inner.floorRetxTurn, true, 'a trip sets it');
  });

  test("C6v2: each hold's first floor packet is a due retransmission's turn, set by each trip", () => {
    const mk = (receiver: 'server' | 'client'): ReliableEndpointV2 =>
      new ReliableEndpointV2({ now: 0, receiver, flushIntervalMs: 5, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 1024, unreliableQueueBytes: 64 * 1024, maxReceiveMessage: 1 << 20, maxSendMessage: 1 << 20, reliableQueueBytes: 1 << 21 } } as never);
    const s = mk('server');
    const c = mk('client');
    const inner = (): { floorRetxTurn: boolean; floorEntered(): void } => (s as unknown as { scheduler: { inner: { floorRetxTurn: boolean; floorEntered(): void } } }).scheduler.inner;
    // Each trip tells the inner scheduler, and the turn is the retransmission's right after: read there,
    // since the trip happens inside a poll whose own floor packet then moves the turn.
    const entered: boolean[] = [];
    const tell = inner().floorEntered.bind(inner());
    inner().floorEntered = () => {
      tell();
      entered.push(inner().floorRetxTurn);
    };
    const turn = (): boolean => inner().floorRetxTurn;

    let sSent = 0;
    let cSent = 0;
    let holds = 0;
    let wasFloor = false;
    const first: boolean[] = [];
    for (let ms = 0; holds < 2 || s.onFloor; ms += 5) {
      assert.ok(ms < 300_000, `two holds in 300 s: ${holds}`);
      const lossy = !s.onFloor;
      if (ms % 100 === 0 && lossy) s.sendReliable(new Uint8Array(3_477).fill(0xee));
      if (ms % 30 === 0) {
        s.sendUnreliable(new Uint8Array(40).fill(0x55));
        c.sendUnreliable(new Uint8Array(40).fill(7));
      }
      const floorPoll = s.onFloor;
      if (floorPoll && !wasFloor) {
        wasFloor = true;
        holds++;
        first.push(turn());
      }
      for (let p = s.pollPacket(ms); p !== null; p = s.pollPacket(ms)) {
        sSent++;
        if (!(lossy && sSent % 10 < 7)) c.receive(p, ms, { counter: sSent, newest: true, datagramBytes: p.length + 27 });
      }
      // The hold just ended: as if on a packet that carried a retransmission. Only the next trip sets it again.
      if (!s.onFloor && wasFloor) inner().floorRetxTurn = false;
      if (!s.onFloor) wasFloor = false;
      for (let p = c.pollPacket(ms); p !== null; p = c.pollPacket(ms)) {
        cSent++;
        if (!(lossy && cSent % 10 < 7)) s.receive(p, ms, { counter: cSent, newest: true, datagramBytes: p.length + 27 });
      }
    }
    assert.equal(first.length, 2, 'the control: two holds');
    assert.deepEqual(entered, [true, true], 'each trip told the scheduler, and set the turn');
  });

  test('C6v2: an aged-out message does not crowd out a newer one on the floor', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    const dropped0 = e.stats.unreliableDropped;
    e.sendUnreliable(new Uint8Array(1000).fill(0x31));
    let carried = 0;
    for (let k = 0; k < 4; k++) {
      if (k === 1) e.sendUnreliable(new Uint8Array(300).fill(0x32));
      const t = 13_100 + k * 100;
      for (let p = e.pollPacket(t, { maxBodyBytes: 400 }); p !== null; p = e.pollPacket(t, { maxBodyBytes: 400 })) carried += p.filter((b) => b === 0x32).length;
    }
    assert.ok(carried >= 299, `the newer one went: ${carried}`);
    assert.equal(e.stats.unreliableDropped - dropped0, 1, 'the old one aged out');
    assert.equal(e.stats.floorDrops, floor0, 'and was not the floor\'s');
  });

  test('C6v2: a kept newest still ages out once a newer one comes, on the floor', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    const dropped0 = e.stats.unreliableDropped;
    e.sendUnreliable(new Uint8Array(1000).fill(0x31));
    let carried = 0;
    for (let k = 0; k < 5; k++) {
      if (k === 2) e.sendUnreliable(new Uint8Array(300).fill(0x32));
      const t = 13_100 + k * 100;
      for (let p = e.pollPacket(t, { maxBodyBytes: 400 }); p !== null; p = e.pollPacket(t, { maxBodyBytes: 400 })) carried += p.filter((b) => b === 0x32).length;
    }
    assert.ok(carried >= 299, `the newer one went: ${carried}`);
    assert.equal(e.stats.unreliableDropped - dropped0, 1, 'the old one aged out');
    assert.equal(e.stats.floorDrops, floor0, 'and was not the floor\'s');
  });

  test('C6v2: off the floor the newest message still ages out', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    e.sendUnreliable(new Uint8Array(1000).fill(0x31));
    for (const t of [20, 40, 60]) for (let p = e.pollPacket(t, { maxBodyBytes: 400 }); p !== null; p = e.pollPacket(t, { maxBodyBytes: 400 }));
    assert.equal(e.onFloor, false, 'the control');
    assert.equal(e.stats.unreliableDropped, 1, 'aged out');
    assert.equal(e.unreliableQueued, false);
  });

  test('C6v2: a discard releases its queue charge, and a held newest reports the cap', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 2330 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    const cycles = 40;
    for (let k = 1; k <= cycles; k++) {
      e.sendUnreliable(new Uint8Array(1100).fill(0x41));
      e.sendUnreliable(new Uint8Array(1100).fill(0x42));
      const t = 13_000 + k * 100;
      for (let p = e.pollPacket(t); p !== null; p = e.pollPacket(t));
    }
    assert.equal(e.stats.floorDrops - floor0, cycles, 'one passed over a cycle, and no eviction by a leaked charge');
    e.sendUnreliable(new Uint8Array(1000).fill(0x43));
    const held = 13_000 + (cycles + 1) * 100;
    for (let p = e.pollPacket(held, { maxBodyBytes: 400 }); p !== null; p = e.pollPacket(held, { maxBodyBytes: 400 }));
    assert.equal(e.heldByBodyLimit, true, 'the body cap is reported');
    // The control: unlimited, nothing is held.
    const free = held + 100;
    e.sendUnreliable(new Uint8Array(1000).fill(0x44));
    for (let p = e.pollPacket(free); p !== null; p = e.pollPacket(free));
    assert.equal(e.heldByBodyLimit, false);
  });

  /** The kinds each packet carries, by message. */
  const kindsOf = (p: Uint8Array): string[] => {
    const parsed = parseReliableV2(p, { datagramBytes: 1200, receiver: 'client' }, 1167);
    assert.ok(parsed.ok);
    return parsed.ok ? parsed.messages.map((m) => m.kind) : [];
  };

  for (const [what, limits] of [
    ['no limit', (_wire: number, _chunk: number): PollLimits => ({})],
    ['a body cap of exactly the fragment', (wire: number, _chunk: number): PollLimits => ({ maxBodyBytes: wire })],
    ['an allowance of exactly its chunk', (_wire: number, chunk: number): PollLimits => ({ reliableAllowance: chunk })],
  ] as const) {
    test(`C6v2, M2-E8: in a collapse, the floor's first retransmission takes its turn alone, at ${what}`, () => {
      // A timeout leaves nothing in flight, so a collapse still lets the retransmission go, and it is its turn.
      const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 2330 } });
      e.sendReliable(new Uint8Array(1000).fill(0xee));
      const inner = (e as unknown as { scheduler: { inner: { recovery: boolean; core: { lowestPendingId: number; fragmentWireBytes(id: number): number | undefined; fragmentChunkBytes(id: number): number | undefined } } } }).scheduler.inner;
      let t = 0;
      for (; !e.onFloor; t += 10) e.pollPacket(t);
      const id = inner.core.lowestPendingId;
      const lim = limits(inner.core.fragmentWireBytes(id)!, inner.core.fragmentChunkBytes(id)!);
      let carried: string[] | null = null;
      for (const end = t + 30_000; carried === null && t < end; t += 10) {
        if (t % 100 === 0) e.sendUnreliable(new Uint8Array(100).fill(0x55));
        const p = e.pollPacket(t, lim);
        if (p === null) continue;
        const kinds = kindsOf(p);
        if (kinds.includes('fragment')) {
          assert.equal(inner.recovery, true, 'the control: the collapse holds');
          carried = kinds;
        }
      }
      assert.deepEqual(carried?.filter((k) => k !== 'ping'), ['fragment'], 'the retransmission, and no unreliable message beside it');
    });
  }

  test('C6v2: off the floor messages past one packet go in the next ones of the flush, none passed over', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (const fill of [0x61, 0x62, 0x63]) e.sendUnreliable(new Uint8Array(600).fill(fill));
    const seen = new Set<number>();
    for (let p = e.pollPacket(20); p !== null; p = e.pollPacket(20)) for (const v of [0x61, 0x62, 0x63]) if (p.filter((b) => b === v).length >= 600) seen.add(v);
    assert.equal(e.onFloor, false, 'the control');
    assert.deepEqual([...seen].sort(), [0x61, 0x62, 0x63]);
    assert.equal(e.stats.floorDrops, 0);
    assert.equal(e.stats.unreliableDropped, 0);
  });

  test('C6v2: on the floor a message the flush ages out does not delay a newer one by a packet', () => {
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 64 * 1024 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    e.sendUnreliable(new Uint8Array(1000).fill(0x31));
    const first: number[] = [];
    for (let k = 0; k < 4; k++) {
      if (k === 1) e.sendUnreliable(new Uint8Array(300).fill(0x32));
      const t = 13_100 + k * 100;
      for (let p = e.pollPacket(t, { maxBodyBytes: 400 }); p !== null; p = e.pollPacket(t, { maxBodyBytes: 400 })) if (p.filter((b) => b === 0x32).length >= 299) first.push(k);
    }
    assert.deepEqual(first, [1], 'the first floor packet after it carried it');
  });

  test('C6v2: a floor discard releases its whole charge: two messages that fit the queue both go after it', () => {
    // 2,240 B holds two 1,100 B messages (1,101 B charged each); after one is passed over, two of 580 B fit with
    // room. A discard that kept its charge would leave 1,101 B, and the second of them would evict the first.
    const e = new ReliableEndpointV2({ now: 0, receiver: 'server', flushIntervalMs: 16, start: { sent: 0, remote: 0 }, config: { sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 2240 } });
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
    const floor0 = e.stats.floorDrops;
    e.sendUnreliable(new Uint8Array(1100).fill(0x41));
    e.sendUnreliable(new Uint8Array(1100).fill(0x42));
    for (let p = e.pollPacket(13_100); p !== null; p = e.pollPacket(13_100));
    assert.equal(e.stats.floorDrops - floor0, 1, 'the control: one passed over');
    e.sendUnreliable(new Uint8Array(580).fill(0x43));
    e.sendUnreliable(new Uint8Array(580).fill(0x44));
    const seen = new Set<number>();
    for (let p = e.pollPacket(13_200); p !== null; p = e.pollPacket(13_200)) for (const v of [0x43, 0x44]) if (p.filter((b) => b === v).length >= 580) seen.add(v);
    assert.deepEqual([...seen].sort(), [0x43, 0x44], 'both went');
    assert.equal(e.stats.floorDrops - floor0, 1, 'and none was evicted');
  });

  /** S5's PoC: a peer's ping rate against the floor, 5 s of it, with 1,100 B submissions at 60 Hz. */
  const pump = (floodPerSecond: number): { packets: number; bytes: number; dataBytes: number; forcedWithData: number } => {
    const e = tripEndpoint();
    let counter = 1;
    let packets = 0;
    let bytes = 0;
    let dataBytes = 0;
    let forcedWithData = 0;
    let lastScheduled = -Infinity;
    const start = 13_001;
    const spacing = floodPerSecond > 0 ? 1000 / floodPerSecond : Infinity;
    let nextFlood = start;
    let nextSubmit = start;
    for (let t = start; t < start + 5000; t += 0.5) {
      if (t >= nextSubmit) {
        try {
          e.sendUnreliable(new Uint8Array(1100));
        } catch (err) {
          if (!(err instanceof SendErrorV2)) throw err;
        }
        nextSubmit += 16.667;
      }
      while (t >= nextFlood) {
        const plain = new Uint8Array(7);
        plain[6] = 4;
        assert.equal(e.receive(plain, t, { counter: counter++, newest: true, datagramBytes: 34 }).disposition, 'accept');
        nextFlood += spacing;
      }
      for (let p = e.pollPacket(t); p !== null; p = e.pollPacket(t)) {
        packets++;
        bytes += p.length + 27;
        const parsed = parseReliableV2(p, { datagramBytes: 1200, receiver: 'client' }, 1167);
        assert.ok(parsed.ok);
        const data = parsed.ok ? parsed.messages.some((m) => m.kind === 'unreliable' || m.kind === 'fragment') : false;
        if (data) {
          dataBytes += p.length + 27;
          if (t < lastScheduled + 100) forcedWithData++;
          lastScheduled = t;
        }
      }
    }
    return { packets, bytes, dataBytes, forcedWithData };
  };

  test('S5: 2,000 pings/s cannot lift the floor: forced packets carry no data', () => {
    const quiet = pump(0);
    const flood = pump(2000);
    assert.equal(flood.forcedWithData, 0);
    assert.ok(flood.dataBytes <= quiet.dataBytes * 1.05, `${flood.dataBytes} data bytes against ${quiet.dataBytes}`);
    assert.ok(flood.bytes <= quiet.bytes + flood.packets * 40, `${flood.bytes} bytes against ${quiet.bytes}`);
  });

  test('the trap: a forced poll starting a flush or moving the cadence would starve the floor\'s data', () => {
    const quiet = pump(0);
    const flood = pump(2000);
    assert.ok(quiet.dataBytes > 50_000, `${quiet.dataBytes} data bytes in 5 s of quiet floor`);
    assert.ok(flood.dataBytes >= quiet.dataBytes * 0.9, `${flood.dataBytes} data bytes under the flood against ${quiet.dataBytes}: starved`);
  });
});

/** The floor's deadline rule: only on the floor, and only for a deadline the inner scheduler has. */
describe('C6v2 the floor: nextDeadline', () => {
  test('off the floor it is the inner scheduler’s; on it the cadence, S7 first', () => {
    const r = new Rig();
    r.inner.deadline = 500;
    r.inner.s7At = 300;
    assert.equal(r.breaker.nextDeadline(), 500, 'off the floor, S7 changes nothing');
    r.inner.deadline = 1e15;
    r.inner.s7At = 1e15;
    r.run(0, 'b'.repeat(10));
    assert.equal(r.stats.onFloor, true);
    r.inner.deadline = null;
    r.inner.s7At = 5;
    assert.equal(r.breaker.nextDeadline(), null, 'nothing owed is nothing owed, on the floor too');
    r.inner.deadline = 12_000;
    r.inner.s7At = 11_000;
    assert.equal(r.breaker.nextDeadline(), 11_000);
  });
});

describe('W12-R2-5: a breaker that starts at a time that is not 0', () => {
  const ORIGIN = 1500;

  class Late {
    readonly core = new ReliableCoreV2({ sendWindow: 1024, receiveWindow: 16, unreliableQueueBytes: 1 << 20, sendHistory: 256 }, { sent: 0, remote: 0 });
    readonly inner = new ScriptedInner(this.core);
    readonly breaker = new Breaker(this.inner, this.core, ORIGIN);

    send(at: number): void {
      this.inner.plan = { tickets: [this.core.sendUnreliable(new Uint8Array(92))] };
      assert.notEqual(this.breaker.pollPacket(at), null);
    }

    /** `count` wholly lost intervals, the first starting `from` ms after the origin. */
    bad(from: number, count: number): void {
      for (let k = 0; k < count; k++) {
        const at = ORIGIN + from + k * 1000;
        this.send(at + 100);
        this.breaker.pollPacket(at + 1000);
      }
    }
  }

  test('intervals are binned from the origin, and the trip’s time reads from it', () => {
    const r = new Late();
    r.bad(0, 9);
    assert.equal(r.breaker.breakerStats.trips, 0);
    r.bad(9000, 1);
    assert.equal(r.breaker.breakerStats.trips, 1, 'exactly at the tenth interval’s end');
    assert.equal(r.breaker.breakerStats.firstTripMs, 10_000);
  });

  test('a jump lands on the interval now is in, from the origin', () => {
    const r = new Late();
    r.breaker.pollPacket(ORIGIN + 100_000);
    r.bad(100_000, 1);
    assert.equal(r.breaker.breakerStats.firstTripMs, 101_000, 'the window holds 14 empties and this: 100% in the aggregate, at its own interval’s end');
  });

  test('floor time counts from the floor’s start, and adds across floors', () => {
    const r = new Late();
    r.bad(0, 10);
    assert.equal(r.breaker.breakerStats.onFloor, true);
    r.breaker.pollPacket(ORIGIN + 10_500);
    assert.equal(r.breaker.breakerStats.floorTimeUs, 500_000);
    r.breaker.pollPacket(ORIGIN + 10_900);
    assert.equal(r.breaker.breakerStats.floorTimeUs, 900_000);
  });

  test('the send history stays at its limit', () => {
    const r = new Rig();
    for (let i = 0; i < 300; i++) r.send(1 + i, 8);
    assert.equal((r.breaker as unknown as { history: Map<number, unknown> }).history.size, 256);
  });
});
