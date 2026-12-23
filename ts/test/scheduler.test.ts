import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { decodeReliablePacket, ReliableEndpoint, type ReliableConfig, type SchedulerMutant } from '../src/net/reliable.ts';
import { CollapseCheck } from './collapse-check.ts';

/**
 * The C6 scheduler requirements (CONTRACTS C6, PROTOCOL S7 and S9), checked on the virtual-time
 * transmit trace of two endpoints joined by a scripted link. The driver follows the C6 driver
 * rule: it delivers each datagram at its arrival time, polls the receiving endpoint until it
 * returns nothing after every delivery, and polls each endpoint at every deadline it names.
 */

interface Ep {
  sendReliable(b: Uint8Array): void;
  sendUnreliable(b: Uint8Array): void;
  poll(now: number): Uint8Array | null;
  deadline(): number;
  /** Returns the local seqs this receipt newly acknowledged. */
  receive(b: Uint8Array, now: number): number[];
  sendCount(): number;
  stats(): { rtoMs: number; rttSamples: number; timeouts: number; collapsed: boolean; inFlight: number };
}

function endpoint(now: number, flushIntervalMs: number, config: Partial<ReliableConfig> = {}, testMutant?: SchedulerMutant): Ep {
  const e = new ReliableEndpoint({ now, flushIntervalMs, config, ...(testMutant === undefined ? {} : { testMutant }) });
  return {
    sendReliable: (b) => void e.sendReliable(b),
    sendUnreliable: (b) => void e.sendUnreliable(b),
    poll: (t) => e.pollPacket(t),
    deadline: () => e.nextDeadline() ?? Infinity, // the default scheduler always names one
    receive: (b, t) => {
      const r = e.receive(b, t);
      assert.equal(r.disposition === 'fatal', false, 'receive-path FATAL');
      return r.disposition === 'accept' ? r.acknowledged : [];
    },
    sendCount: () => e.core.sendCount,
    stats: () => e.stats,
  };
}

type Side = 'a' | 'b';
interface Tx {
  t: number;
  from: Side;
  seq: number;
  frags: { id: number; retx: boolean }[];
  unreliable: number;
  empty: boolean;
  stats: { rtoMs: number; rttSamples: number; timeouts: number; collapsed: boolean; inFlight: number };
}

/** One entry of the driver's call log: a receipt, a poll that sent a packet, or a poll that sent nothing. */
type LogEntry =
  | { side: Side; kind: 'rx'; acked: number[] }
  | { side: Side; kind: 'tx'; t: number; seqU: number; ids: number[]; rtoMs: number; timeouts: number; inFlight: number }
  | { side: Side; kind: 'idle'; t: number; nextSeqU: number; rtoMs: number; timeouts: number };

class Sim {
  now = 0;
  readonly trace: Tx[] = [];
  readonly received: { t: Side; at: number }[] = [];
  /** Every receipt and poll, in the order the driver made the calls. */
  readonly log: LogEntry[] = [];
  private readonly queue: { at: number; order: number; to: Side; bytes: Uint8Array }[] = [];
  private order = 0;
  private readonly sentIds = { a: new Set<number>(), b: new Set<number>() };
  private readonly eps: Record<Side, Ep>;
  private readonly oneWayMs: number;
  private readonly drop: (tx: Tx) => boolean;

  constructor(eps: Record<Side, Ep>, oneWayMs: number, drop: (tx: Tx) => boolean = () => false) {
    this.eps = eps;
    this.oneWayMs = oneWayMs;
    this.drop = drop;
  }

  run(until: number): void {
    for (let guard = 0; ; guard++) {
      assert.ok(guard < 5_000_000, 'sim did not settle');
      const head = this.queue[0]?.at ?? Infinity;
      const next = Math.min(head, this.eps.a.deadline(), this.eps.b.deadline());
      if (next > until) break;
      this.now = Math.max(this.now, next);
      while (this.queue.length > 0 && this.queue[0]!.at <= this.now) {
        const d = this.queue.shift()!;
        this.received.push({ t: d.to, at: this.now });
        const acked = this.eps[d.to].receive(d.bytes, this.now);
        this.log.push({ side: d.to, kind: 'rx', acked });
        this.drain(d.to);
      }
      this.drain('a');
      this.drain('b');
      for (const side of ['a', 'b'] as const) {
        assert.ok(this.eps[side].deadline() > this.now, `${side}'s deadline ${this.eps[side].deadline()} is not after ${this.now} once drained`);
      }
    }
    this.now = until;
  }

  private drain(from: Side): void {
    for (;;) {
      const p = this.eps[from].poll(this.now);
      if (p === null) {
        // A poll that sent nothing still reads the RTO, which the collapse predicate's bound uses.
        const st = this.eps[from].stats();
        this.log.push({ side: from, kind: 'idle', t: this.now, nextSeqU: this.eps[from].sendCount() + 1, rtoMs: st.rtoMs, timeouts: st.timeouts });
        return;
      }
      const decoded = decodeReliablePacket(p);
      const frags = decoded.messages.flatMap((m) => (m.kind === 'fragment' ? [{ id: m.id, retx: this.sentIds[from].has(m.id) }] : []));
      for (const f of frags) this.sentIds[from].add(f.id);
      const unreliable = decoded.messages.filter((m) => m.kind === 'unreliable').length;
      const tx: Tx = { t: this.now, from, seq: decoded.seq, frags, unreliable, empty: decoded.messages.length === 0, stats: { ...this.eps[from].stats() } };
      this.trace.push(tx);
      this.log.push({ side: from, kind: 'tx', t: this.now, seqU: this.eps[from].sendCount(), ids: frags.map((f) => f.id), rtoMs: tx.stats.rtoMs, timeouts: tx.stats.timeouts, inFlight: tx.stats.inFlight });
      if (this.drop(tx)) continue;
      const to: Side = from === 'a' ? 'b' : 'a';
      this.queue.push({ at: this.now + this.oneWayMs, order: this.order++, to, bytes: p });
      this.queue.sort((x, y) => x.at - y.at || x.order - y.order);
    }
  }
}

const fill = (n: number, v = 7): Uint8Array => new Uint8Array(n).fill(v);
const sendsOf = (sim: Sim, side: Side, id: number): Tx[] => sim.trace.filter((x) => x.from === side && x.frags.some((f) => f.id === id));

describe('reliable scheduler (CONTRACTS C6 scheduler requirements)', () => {
  test('RTO: 1 s initially, doubled on each timeout up to 60 s, counted in stats (S9(1), S9(4))', () => {
    const eps = { a: endpoint(0, 10), b: endpoint(0, 10) };
    eps.a.sendReliable(fill(100));
    const sim = new Sim(eps, 50, (tx) => tx.from === 'a'); // a → b black-holed
    sim.run(300_000);
    const sends = sendsOf(sim, 'a', 0);
    assert.ok(sends.length >= 9, `only ${sends.length} sends of fragment 0`);
    let expected = 1000;
    for (let i = 1; i < sends.length; i++) {
      const gap = sends[i]!.t - sends[i - 1]!.t;
      assert.ok(gap >= expected, `retransmission ${i} after ${gap} ms, before the ${expected} ms RTO`);
      assert.ok(gap <= expected + 150, `retransmission ${i} after ${gap} ms, long after the ${expected} ms RTO`);
      expected = Math.min(expected * 2, 60_000);
    }
    const s = eps.a.stats();
    assert.equal(s.rtoMs, 60_000);
    assert.equal(s.rttSamples, 0);
    assert.equal(s.timeouts, sends.length - 1);
  });

  test('a fresh RTT sample clears the backoff', () => {
    const eps = { a: endpoint(0, 10), b: endpoint(0, 10) };
    eps.a.sendReliable(fill(100));
    const sim = new Sim(eps, 50, (tx) => tx.from === 'a' && tx.t < 20_000);
    sim.run(20_000);
    assert.ok(eps.a.stats().rtoMs >= 8000, `rto ${eps.a.stats().rtoMs} after 20 s of black hole`);
    sim.run(200_000);
    const s = eps.a.stats();
    assert.ok(s.rttSamples >= 1);
    assert.ok(s.rtoMs < 1000, `rto ${s.rtoMs} after samples of a 100 ms RTT`);
  });

  test('at most 128 fragment-carrying packets in flight, and a packet is lost only by the RTO rule', () => {
    const eps = { a: endpoint(0, 5), b: endpoint(0, 5) };
    eps.a.sendReliable(fill(1 << 20));
    const sim = new Sim(eps, 50, (tx) => tx.from === 'a');
    sim.run(1099);
    const carrying = sim.trace.filter((x) => x.from === 'a' && x.frags.length > 0);
    assert.equal(carrying.length, 128);
  });

  test('a timeout during an outage costs one packet, not a window', () => {
    const eps = { a: endpoint(0, 5), b: endpoint(0, 5) };
    eps.a.sendReliable(fill(1 << 20));
    const sim = new Sim(eps, 50, (tx) => tx.from === 'a');
    sim.run(30_000);
    const carrying = sim.trace.filter((x) => x.from === 'a' && x.frags.length > 0);
    const timeouts = eps.a.stats().timeouts;
    assert.ok(timeouts >= 4, `${timeouts} timeouts in 30 s`);
    assert.ok(carrying.length <= 128 + timeouts, `${carrying.length} fragment-carrying packets for ${timeouts} timeouts`);
  });

  test('after a timeout, at most one packet carrying retransmissions is in flight until a fresh sample', () => {
    // a → b is blacked out from 1 s to 40 s of a 500 ms-RTT transfer while b → a stays clean:
    // b's packets keep arriving, but once the acks of packets sent before the blackout are in
    // (by 1.6 s), their acks cannot advance, so no RTT sample arrives and no packet is
    // acknowledged. Two retransmission-carrying packets are then both in flight unless a timeout
    // (the first one's loss) came between them.
    const eps = { a: endpoint(0, 5), b: endpoint(0, 5) };
    eps.a.sendReliable(fill(1 << 20));
    const sim = new Sim(eps, 250, (tx) => tx.from === 'a' && tx.t >= 1000 && tx.t < 40_000);
    sim.run(40_000);
    const blackout = sim.trace.filter((x) => x.from === 'a' && x.t >= 1600 && x.t < 40_000);
    const retx = blackout.filter((x) => x.frags.some((f) => f.retx));
    assert.ok(retx.length >= 3, `${retx.length} retransmission packets in the blackout`);
    assert.equal(new Set(blackout.map((x) => x.stats.rttSamples)).size, 1, 'an RTT sample arrived during the blackout');
    for (let i = 1; i < retx.length; i++) {
      assert.ok(retx[i]!.stats.timeouts > retx[i - 1]!.stats.timeouts, `two retransmission packets in flight at ${retx[i]!.t} ms`);
    }
    sim.run(200_000);
    assert.ok(sendsOf(sim, 'a', 904).length >= 1, 'the transfer did not finish after the blackout');
  });

  test('the timeout collapse holds every fragment-carrying packet to one in flight, led by the oldest unacknowledged fragment (C-E3, C-E8)', () => {
    // Every packet carrying fragment 3 is lost for 10 s while the rest of the path is clean.
    const eps = { a: endpoint(0, 5), b: endpoint(0, 5) };
    for (let i = 0; i < 1100; i++) eps.a.sendReliable(fill(1000, i & 0xff));
    const sim = new Sim(eps, 25, (tx) => tx.from === 'a' && tx.t < 10_000 && tx.frags.some((f) => f.id === 3));
    sim.run(12_000);
    assert.deepEqual(collapseViolations(sim.log), []);
    assert.ok(sendsOf(sim, 'a', 3).length >= 3, 'fragment 3 was not retransmitted');
  });

  test('retransmissions never starve first transmissions: a held head fragment does not stop the window', () => {
    const eps = { a: endpoint(0, 5), b: endpoint(0, 5) };
    for (let i = 0; i < 1100; i++) eps.a.sendReliable(fill(1000, i & 0xff));
    const sim = new Sim(eps, 25, (tx) => tx.from === 'a' && tx.frags.some((f) => f.id === 0) && tx.t < 20_000);
    sim.run(19_000);
    // S5 lets the sender reach id 1023 while id 0 is unacknowledged, and never 1024.
    assert.ok(sendsOf(sim, 'a', 1023).length >= 1, 'first transmissions stalled behind the held head fragment');
    assert.equal(sendsOf(sim, 'a', 1024).length, 0);
    assert.ok(sendsOf(sim, 'a', 0).length >= 3, 'the head fragment was not retransmitted');
  });

  test('a packet goes out after at most 16 received Data packets (S7)', () => {
    const eps = { a: endpoint(0, 5), b: endpoint(0, 100) };
    eps.a.sendReliable(fill(200_000));
    const sim = new Sim(eps, 10);
    sim.run(3000);
    let run = 0;
    let maxRun = 0;
    for (const e of sim.log.filter((x) => x.side === 'b' && x.kind !== 'idle')) {
      run = e.kind === 'rx' ? run + 1 : 0;
      maxRun = Math.max(maxRun, run);
    }
    assert.ok(maxRun <= 16, `${maxRun} Data packets received without a reply`);
    assert.ok(maxRun >= 10, `the scenario never stressed the rule (longest run ${maxRun})`);
  });

  test('S7 timing: a packet at least every 100 ms, and within 100 ms of a receipt even with a 250 ms flush', () => {
    const eps = { a: endpoint(0, 250), b: endpoint(0, 250) };
    const sim = new Sim(eps, 30);
    sim.run(2000);
    eps.b.sendUnreliable(fill(10));
    sim.run(10_000);
    for (const side of ['a', 'b'] as const) {
      const times = sim.trace.filter((x) => x.from === side).map((x) => x.t);
      assert.ok(times[0]! <= 100, `${side}'s first packet at ${times[0]}`);
      for (let i = 1; i < times.length; i++) assert.ok(times[i]! - times[i - 1]! <= 100, `${side} silent from ${times[i - 1]} to ${times[i]}`);
      for (const r of sim.received.filter((x) => x.t === side)) {
        assert.ok(times.some((t) => t >= r.at && t <= r.at + 100), `${side} did not answer the receipt at ${r.at}`);
      }
    }
  });

  test('empty packets: at most one per min(flush, 100 ms) window plus one per Data packet received in it', () => {
    for (const flush of [5, 33, 100, 250]) {
      const eps = { a: endpoint(0, flush), b: endpoint(0, flush) };
      eps.a.sendReliable(fill(300_000));
      const sim = new Sim(eps, 40);
      sim.run(8000);
      const window = Math.min(flush, 100);
      for (const side of ['a', 'b'] as const) {
        const empties = sim.trace.filter((x) => x.from === side && x.empty).map((x) => x.t);
        const receipts = sim.received.filter((r) => r.t === side).map((r) => r.at);
        // The counts over [s, s + window) change only where s crosses an event time or an event
        // time less the window, so checking at and just after each of those covers every window.
        const points = [...empties, ...receipts].flatMap((t) => [t, t - window]).flatMap((t) => [t, t + 1e-6]);
        for (const s0 of points) {
          const inWindow = empties.filter((t) => t >= s0 && t < s0 + window).length;
          const rx = receipts.filter((t) => t >= s0 && t < s0 + window).length;
          assert.ok(inWindow <= 1 + rx, `flush ${flush}: ${side} sent ${inWindow} empty packets in [${s0}, ${s0 + window}) with ${rx} receipts`);
        }
      }
    }
  });

  test('the flush rule: a message queued at a flush start is dropped at the next if still unsent', () => {
    const e = new ReliableEndpoint({ now: 0, flushIntervalMs: 10 });
    for (let i = 0; i < 3; i++) e.sendUnreliable(fill(1164, i));
    assert.notEqual(e.pollPacket(0), null); // the flush at 0 marks tickets 0–2 and carries ticket 0
    // The driver stops early. A message submitted mid-flush is not marked by the flush at 0.
    e.sendUnreliable(fill(1164, 9));
    const next = e.pollPacket(10); // the flush at 10 drops the marked tickets 1 and 2, unsent
    assert.notEqual(next, null);
    const carried = decodeReliablePacket(next!).messages;
    assert.deepEqual(carried.map((m) => (m.kind === 'unreliable' ? m.bytes[0] : -1)), [9]);
    assert.equal(e.stats.unreliableDropped, 2);
  });

  test('determinism: the same inputs give the same transmit trace', () => {
    const traces = [0, 1].map(() => {
      const eps = { a: endpoint(0, 5), b: endpoint(0, 33) };
      eps.a.sendReliable(fill(500_000));
      const sim = new Sim(eps, 60, (tx) => tx.seq % 7 === 3);
      sim.run(30_000);
      return JSON.stringify(sim.trace);
    });
    assert.equal(traces[0], traces[1]);
  });
});

/**
 * The C-E8 collapse predicate on side a's call log: after the timeout count rises, until a
 * fragment-carrying packet sent from that call on is acknowledged, at most one fragment-carrying
 * packet is in flight, judged by the RTO-floor bound the Rust sim uses (CollapseCheck), and the
 * scheduler's own in-flight count is 1 after each such packet. Each one also carries the oldest
 * unacknowledged fragment, when one is outstanding.
 */
function collapseViolations(log: readonly LogEntry[]): string[] {
  const out: string[] = [];
  const check = new CollapseCheck();
  const fragsOf = new Map<number, number[]>();
  const acked = new Set<number>();
  const sent = new Set<number>();
  let timeouts = 0;
  for (const e of log) {
    if (e.side !== 'a') continue;
    if (e.kind === 'rx') {
      for (const seq of e.acked) {
        for (const id of fragsOf.get(seq) ?? []) acked.add(id);
        check.onAck(seq);
      }
      continue;
    }
    const rose = e.timeouts > timeouts;
    timeouts = e.timeouts;
    check.onCall(e.rtoMs, rose, e.kind === 'tx' ? e.seqU : e.nextSeqU);
    if (e.kind === 'idle' || e.ids.length === 0) continue;
    fragsOf.set(e.seqU, e.ids);
    const v = check.onFragmentPacket(e.seqU, e.t);
    if (v !== null) out.push(v);
    if (check.collapsing) {
      if (e.inFlight !== 1) out.push(`the scheduler counts ${e.inFlight} in flight after the collapse probe ${e.seqU}`);
      const oldest = Math.min(...[...sent].filter((id) => !acked.has(id)));
      if (Number.isFinite(oldest) && Math.min(...e.ids) !== oldest) out.push(`the collapse probe ${e.seqU} leads with ${Math.min(...e.ids)}, not the oldest due ${oldest}`);
    }
    for (const id of e.ids) sent.add(id);
  }
  return out;
}

/** A Data packet with an empty body, from the peer: its seq and its acknowledgement of `ack`. */
function ackOnly(seq: number, ack: number): Uint8Array {
  const p = new Uint8Array(8);
  const v = new DataView(p.buffer);
  v.setUint16(0, seq, true);
  v.setUint16(2, ack & 0xffff, true);
  v.setUint32(4, 0, true);
  return p;
}

/**
 * C-E31's case (the C10 impaired interop wedge): a timeout's probe is lost, and a late acknowledgement
 * of the fragment's ORIGINAL carrier then releases it. Nothing is due any more, so no probe can end the
 * collapse; new data must still go out, one fragment-carrying packet, and its acknowledgement must end
 * the collapse. The trace is judged by the C-E8 collapse predicate. Returns what went wrong, or null.
 */
function lateRelease(mutant?: SchedulerMutant): string | null {
  const e = new ReliableEndpoint({ now: 0, flushIntervalMs: 10, ...(mutant === undefined ? {} : { testMutant: mutant }) });
  const log: LogEntry[] = [];
  const sends: { t: number; seqU: number; ids: number[] }[] = [];
  const pollAt = (t: number): void => {
    for (;;) {
      const p = e.pollPacket(t);
      const st = e.stats;
      if (p === null) {
        log.push({ side: 'a', kind: 'idle', t, nextSeqU: e.core.sendCount + 1, rtoMs: st.rtoMs, timeouts: st.timeouts });
        return;
      }
      const ids = decodeReliablePacket(p).messages.flatMap((m) => (m.kind === 'fragment' ? [m.id] : []));
      const seqU = e.core.sendCount;
      log.push({ side: 'a', kind: 'tx', t, seqU, ids, rtoMs: st.rtoMs, timeouts: st.timeouts, inFlight: st.inFlight });
      if (ids.length > 0) sends.push({ t, seqU, ids });
    }
  };
  const receive = (seq: number, ack: number, t: number): boolean => {
    const r = e.receive(ackOnly(seq, ack), t);
    log.push({ side: 'a', kind: 'rx', acked: r.disposition === 'accept' ? r.acknowledged : [] });
    return r.disposition === 'accept';
  };
  const watch = (from: number, to: number): void => {
    for (let t = from; t <= to; t += 10) pollAt(t);
  };

  e.sendReliable(fill(100, 3));
  pollAt(0);
  const s0 = sends[0];
  if (s0 === undefined || sends.length !== 1 || s0.ids.join() !== '0') return `first send ${JSON.stringify(sends)}`;
  watch(10, 1500);
  const probes = sends.slice(1);
  if (probes.length !== 1 || probes[0]!.ids.join() !== '0' || e.stats.timeouts !== 1) return `expected one timeout probe of [0]: ${JSON.stringify(sends)}`;
  // The probe is lost; the original carrier's acknowledgement arrives late.
  if (!receive(1, s0.seqU, 1500) || e.core.isPending(0) || !e.stats.collapsed) return 'fragment 0 not released under the collapse';
  e.sendReliable(fill(5000, 4));
  // TS samples RTT from the late acknowledgement (1.5 s, so RTO 4.5 s): the lost probe leaves flight
  // at about 5.7 s, and the new-data packet's own loss would come after 10 s.
  watch(1510, 9000);
  const next = sends.slice(2);
  const first = next[0];
  if (first === undefined) return `wedged: no fragment-carrying packet by 9 s, ${e.core.sendCount} sent`;
  if (next.length !== 1 || first.ids.some((id) => id < 1)) return `not one new-data packet while collapsed: ${JSON.stringify(next)}`;
  if (e.stats.timeouts !== 1) return `the new-data send counted as a timeout: ${e.stats.timeouts} timeouts`;
  // Its acknowledgement ends the collapse: the rest of the message goes out at once.
  receive(2, first.seqU, 9005);
  if (e.stats.collapsed) return `the acknowledgement of the new-data packet (sent at ${first.t} ms) did not end the collapse`;
  const before = sends.length;
  pollAt(9010);
  if (sends.length - before < 2) return `collapse did not end: ${sends.length - before} packets at 9010 ms`;
  const v = collapseViolations(log);
  return v.length === 0 ? null : v.join('; ');
}

describe('C-E8 scheduler regressions, each with a positive control', () => {
  const collapseRun = (mutant?: SchedulerMutant): Sim => {
    // A window in flight when a → b goes dark at 1 s of a 500 ms-RTT transfer; the RTO passes with
    // no acknowledgement.
    const eps = { a: endpoint(0, 5, {}, mutant), b: endpoint(0, 5) };
    eps.a.sendReliable(fill(1 << 20));
    const sim = new Sim(eps, 250, (tx) => tx.from === 'a' && tx.t >= 1000 && tx.t < 6000);
    sim.run(15_000);
    return sim;
  };

  test('the collapse predicate: a lost probe does not stay in flight past its RTO floor (C-E31), a burst inside it does', () => {
    // C-E31's legitimate trace: fragment 0 goes out at 0 (seq 1) and its timeout probe at 1.1 s
    // (seq 2) is lost; a late acknowledgement of seq 1 releases fragment 0, and once the probe
    // leaves flight a first transmission (seq 3) goes out with the timeout count unchanged.
    const trace = (newDataAt: number): LogEntry[] => [
      { side: 'a', kind: 'tx', t: 0, seqU: 1, ids: [0], rtoMs: 1000, timeouts: 0, inFlight: 1 },
      { side: 'a', kind: 'idle', t: 0, nextSeqU: 2, rtoMs: 1000, timeouts: 0 },
      { side: 'a', kind: 'tx', t: 1100, seqU: 2, ids: [0], rtoMs: 2000, timeouts: 1, inFlight: 1 },
      { side: 'a', kind: 'idle', t: 1100, nextSeqU: 3, rtoMs: 2000, timeouts: 1 },
      { side: 'a', kind: 'rx', acked: [1] },
      { side: 'a', kind: 'idle', t: 1500, nextSeqU: 3, rtoMs: 2000, timeouts: 1 },
      { side: 'a', kind: 'tx', t: newDataAt, seqU: 3, ids: [1], rtoMs: 2000, timeouts: 1, inFlight: 1 },
    ];
    assert.deepEqual(collapseViolations(trace(3200)), []);
    // Control: the same packet while the probe can still be in flight (inside the 1 s floor of the
    // call that backed off) is two in flight.
    assert.notDeepEqual(collapseViolations(trace(1600)), [], "control: a packet inside the probe's RTO floor passed");
  });

  test('the timeout collapse: one fragment-carrying packet, the oldest due, until one is acknowledged', () => {
    const sim = collapseRun();
    assert.deepEqual(collapseViolations(sim.log), []);
    assert.ok(sim.trace.some((x) => x.from === 'a' && x.stats.timeouts > 0), 'no timeout happened');
    assert.notDeepEqual(collapseViolations(collapseRun('no_collapse').log), [], 'control: a scheduler without the collapse passed');
  });

  test('a release under the collapse (C-E31): the probe lost, a late acknowledgement of the original carrier, new data still goes out', () => {
    assert.equal(lateRelease(), null);
    const control = lateRelease('hold_when_nothing_due');
    assert.ok(control?.startsWith('wedged') === true, `control: a scheduler holding first transmissions while collapsed passed (${control})`);
  });

  test('no starvation: a new message goes out while retransmissions stay due', () => {
    // Every packet carrying fragment 0 of a 1 MiB transfer is lost, so its retransmission stays
    // outstanding, while the path carries everything else (so those losses are isolated, not
    // timeouts); a message submitted mid-transfer must still get its first transmission (fragment 905).
    const run = (mutant?: SchedulerMutant): Sim => {
      const eps = { a: endpoint(0, 5, {}, mutant), b: endpoint(0, 5) };
      eps.a.sendReliable(fill(1 << 20));
      const sim = new Sim(eps, 25, (tx) => tx.from === 'a' && tx.frags.some((f) => f.id === 0));
      sim.run(300);
      eps.a.sendReliable(fill(500, 99));
      sim.run(20_000);
      return sim;
    };
    assert.ok(sendsOf(run(), 'a', 905).length >= 1, 'the new message never went out');
    assert.equal(sendsOf(run('starve_first'), 'a', 905).length, 0, 'control: a starving scheduler sent the new message');
  });

  test('a size-selective black hole: ack-only packets pass, fragment-carrying ones never do (120 s)', () => {
    const run = (mutant?: SchedulerMutant): Sim => {
      const eps = { a: endpoint(0, 5, {}, mutant), b: endpoint(0, 5) };
      eps.a.sendReliable(fill(1 << 20));
      const sim = new Sim(eps, 25, (tx) => tx.from === 'a' && tx.frags.length > 0);
      sim.run(120_000);
      return sim;
    };
    const sim = run();
    assert.deepEqual(collapseViolations(sim.log), []);
    const carrying = sim.trace.filter((x) => x.from === 'a' && x.frags.length > 0).length;
    const timeouts = sim.trace.filter((x) => x.from === 'a').at(-1)!.stats.timeouts;
    assert.ok(carrying <= 128 + timeouts, `${carrying} fragment-carrying packets for ${timeouts} timeouts`);
    assert.notDeepEqual(collapseViolations(run('ack_only_ends_collapse').log), [], 'control: ack-only samples ending the collapse passed');
  });
});
