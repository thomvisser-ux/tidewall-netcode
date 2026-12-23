import { createHash } from 'node:crypto';
import { rngInt, rngSeed, type RngState } from '../../src/core/rng.ts';
import { G_C2S, G_S2C, PollErrorV2, ReliableEndpointV2, SendErrorV2, parseReliableV2, type SchedulerMutantV2 } from '../../src/net/reliable-v2.ts';
import type { BreakerStats } from '../../src/net/breaker.ts';
import { ReplayWindow } from '../../src/security/crypto.ts';
import { SEALED_OVERHEAD_V2 } from '../../src/net/wire-v2.ts';
import { withTestHooks } from '../../src/security/test-seam.ts';
import { CollapseCheck } from '../collapse-check.ts';
import { busiestSecond, cumulativeF, payload, relativeBoundMs, type Row } from './sim.ts';

/**
 * The TS side of exit 9 under v2 (C6v2; PLAN X5b): the M1 rows on the v2 endpoints, the breaker in
 * each seam, driven as C6's driver says. The window is the connection's one replay window: a
 * duplicate stops there, as P.5 says it does. Rows, seeds and impairment draws are the M1 sim's.
 */

type Side = 'a' | 'b';

export interface RunResultV2 {
  delivered: (number | null)[];
  chunkBytes: number;
  senderSends: { t: number; bytes: number }[];
  liftMs: number;
  /** When each endpoint closed, ms, and why. */
  closed: Record<Side, { atMs: number; why: 'send_limit' | 'congestion' } | null>;
  maxSenderRtoMs: number;
  /** The sender's RTO peak before its close, for (h)'s predicate. */
  breaker: Record<Side, BreakerStats>;
  violations: string[];
  traceHash: string;
  endMs: number;
}

const S7_MS = 100;

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export interface RunOptions {
  senderMutant?: SchedulerMutantV2;
  /** Test only: false runs no breaker, the positive control of (h)'s expectation. */
  breaker?: boolean;
}

export function runScenarioV2(row: Row, seed: number, impaired: boolean, options: RunOptions = {}): RunResultV2 {
  const make = (side: Side): ReliableEndpointV2 => {
    const e = side === 'a' ? row.sender : row.receiver;
    const isSender = side === 'a';
    const hooks = { ...(options.breaker === undefined ? {} : { breaker: options.breaker }), ...(isSender && options.senderMutant !== undefined ? { schedulerMutant: options.senderMutant } : {}) };
    return new ReliableEndpointV2(withTestHooks({
      now: 0,
      receiver: isSender ? 'server' as const : 'client' as const,
      start: { sent: 0, remote: 0 },
      flushIntervalMs: e.flushIntervalUs / 1000,
      config: {
        maxSendMessage: isSender ? e.config.maxSenderToReceiver : e.config.maxReceiverToSender,
        maxReceiveMessage: isSender ? e.config.maxReceiverToSender : e.config.maxSenderToReceiver,
        sendHistory: e.config.sendHistory,
        reliableQueueBytes: e.config.reliableQueueBytes,
        unreliableQueueBytes: e.config.unreliableQueueBytes,
        sendWindow: isSender ? G_S2C : G_C2S,
        receiveWindow: isSender ? G_C2S : G_S2C,
      },
    }, hooks));
  };
  const ep: Record<Side, ReliableEndpointV2> = { a: make('a'), b: make('b') };
  const violations: string[] = [];
  const fail = (what: string): void => {
    if (violations.length < 20) violations.push(what);
  };
  const payloads = row.messages.map((size, i) => payload(i, size));
  for (const [i, size] of row.messages.entries()) {
    try {
      ep.a.sendReliable(payloads[i]!);
    } catch (e) {
      if (e instanceof SendErrorV2) fail(`submission of message ${i} (${size} B) refused: ${e.code}`);
      else throw e;
    }
  }

  const oneWay = row.rttUs / 2000;
  const horizon = row.horizonUs / 1000;
  const streams: Record<Side, RngState> = { a: rngSeed(seed >>> 0), b: rngSeed((seed ^ 0x9e3779b9) >>> 0) };
  const imp = { a: row.impairments.senderToReceiver, b: row.impairments.receiverToSender };
  const uniformMs = (s: RngState, [lo, hi]: [number, number]): number => (hi > lo ? lo + rngInt(s, hi - lo + 1) : lo) / 1000;
  const chance = (s: RngState, ppm: number): boolean => rngInt(s, 1_000_000) < ppm;

  const windows: Record<Side, ReplayWindow> = { a: new ReplayWindow(), b: new ReplayWindow() };
  windows.a.commit(0);
  windows.b.commit(0);
  const sends: Record<Side, number[]> = { a: [], b: [] };
  const elicitingSends: Record<Side, number[]> = { a: [], b: [] };
  const ackOnly: Record<Side, number[]> = { a: [], b: [] };
  const receipts: Record<Side, number[]> = { a: [], b: [] };
  const callLog: Record<Side, ('rx' | 'tx')[]> = { a: [], b: [] };
  const closed: RunResultV2['closed'] = { a: null, b: null };
  const collapse = new CollapseCheck();
  let lastTimeouts = 0;
  let maxSenderRtoMs = 0;

  const delivered: (number | null)[] = row.messages.map(() => null);
  let deliveredCount = 0;
  let chunkBytes = 0;
  const senderSends: { t: number; bytes: number }[] = [];
  const hash = createHash('sha256');
  let blackoutStart: number | null = null;
  let t1023: number | null = null;

  interface Flight {
    at: number;
    order: number;
    to: Side;
    bytes: Uint8Array;
    counter: number;
  }
  const queue: Flight[] = [];
  let order = 0;
  const enqueue = (f: Flight): void => {
    let lo = 0;
    let hi = queue.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const q = queue[mid]!;
      if (q.at < f.at || (q.at === f.at && q.order < f.order)) lo = mid + 1;
      else hi = mid;
    }
    queue.splice(lo, 0, f);
  };

  let now = 0;
  const drain = (side: Side): void => {
    if (closed[side] !== null) return;
    const e = ep[side];
    for (;;) {
      let p: Uint8Array | null;
      try {
        p = e.pollPacket(now);
      } catch (err) {
        if (err instanceof PollErrorV2 && (err.code === 'send_limit' || err.code === 'congestion')) {
          closed[side] = { atMs: now, why: err.code };
          return;
        }
        throw err;
      }
      if (side === 'a') {
        const st = e.stats;
        maxSenderRtoMs = Math.max(maxSenderRtoMs, st.rtoMs);
        collapse.onCall(st.rtoMs, st.timeouts > lastTimeouts, p === null ? e.core.sendCount + 1 : e.core.sendCount);
        lastTimeouts = st.timeouts;
      }
      if (p === null) return;
      const counter = e.core.sendCount;
      const parsed = parseReliableV2(p, { datagramBytes: 1200, receiver: side === 'a' ? 'client' : 'server' }, 1167);
      if (!parsed.ok) {
        fail(`a sent packet does not parse: ${parsed.cause}`);
        return;
      }
      const frags = parsed.messages.flatMap((m) => (m.kind === 'fragment' ? [{ id: m.id, len: m.bytes.length }] : []));
      sends[side].push(now);
      if (parsed.ackEliciting) elicitingSends[side].push(now);
      else ackOnly[side].push(now);
      callLog[side].push('tx');
      hash.update(`${now}|${side}|${counter}|`).update(p);
      if (side === 'a') {
        senderSends.push({ t: now, bytes: p.length + SEALED_OVERHEAD_V2 });
        const st = e.stats;
        if (frags.length > 0) {
          const v = collapse.onFragmentPacket(counter, now);
          if (v !== null) fail(v);
          if (collapse.collapsing && st.inFlight !== 1) fail(`collapse: ${st.inFlight} fragment-carrying packets in flight after ${counter} at ${now} ms`);
        }
        for (const f of frags) {
          chunkBytes += f.len;
          if (f.id === 1023 && t1023 === null) t1023 = now;
          if (impaired && row.blackout !== null && blackoutStart === null && f.id === row.blackout.startFragment) blackoutStart = now;
        }
      }
      if (!impaired) {
        enqueue({ at: now + oneWay, order: order++, to: side === 'a' ? 'b' : 'a', bytes: p, counter });
        continue;
      }
      const s = streams[side];
      const im = imp[side];
      const lost = chance(s, im.lossPpm);
      const reorder = chance(s, im.reorder.ppm) ? uniformMs(s, im.reorder.extraDelayUs) : 0;
      const copy = chance(s, im.duplicate.ppm) ? uniformMs(s, im.duplicate.extraDelayUs) : null;
      const blackedOut = blackoutStart !== null && now >= blackoutStart && now < blackoutStart + row.blackout!.durationUs / 1000;
      const held = row.scenario === 'g' && side === 'a' && frags.some((f) => f.id === 0) && (t1023 === null || now < t1023 + 1000);
      if (lost || blackedOut || held) continue;
      const to: Side = side === 'a' ? 'b' : 'a';
      enqueue({ at: now + oneWay + reorder, order: order++, to, bytes: p, counter });
      if (copy !== null) enqueue({ at: now + oneWay + copy, order: order++, to, bytes: p, counter });
    }
  };

  const deliver = (f: Flight, driven = true): void => {
    const side = f.to;
    if (closed[side] !== null) return;
    const e = ep[side];
    const w = windows[side];
    if (!w.check(f.counter)) return; // P.7 step 3: the one window drops a replay before the reliability layer
    const before = w.highest()!;
    w.commit(f.counter);
    const result = e.receive(f.bytes, now, { counter: f.counter, newest: f.counter > before, datagramBytes: f.bytes.length + SEALED_OVERHEAD_V2 });
    if (result.disposition === 'fatal') {
      fail(`receive-path FATAL at ${side}, ${now} ms: ${result.detail}`);
      return;
    }
    if (result.disposition !== 'accept') return;
    if (driven && result.ackEliciting) {
      receipts[side].push(now);
      callLog[side].push('rx');
    }
    if (side === 'a') for (const seq of result.acknowledged) collapse.onAck(seq);
    if (side === 'b') {
      for (const d of result.deliveries) {
        if (!d.reliable) continue;
        const i = deliveredCount++;
        if (i >= delivered.length) fail(`delivery: an extra delivery (${d.bytes.length} B) at ${now} ms`);
        else {
          if (!sameBytes(d.bytes, payloads[i]!)) fail(`delivery: message ${i} delivered with different bytes at ${now} ms`);
          delivered[i] = now;
        }
      }
    }
  };

  const isH = row.scenario === 'h';
  drain('a');
  drain('b');
  for (let guard = 0; ; guard++) {
    if (guard > 20_000_000) throw new Error(`${row.row}: the sim did not settle`);
    const deadlineOf = (side: Side): number => (closed[side] !== null ? Infinity : (ep[side].nextDeadline() ?? Infinity));
    const next = Math.min(queue[0]?.at ?? Infinity, deadlineOf('a'), deadlineOf('b'));
    if (next === Infinity || next > horizon) break;
    now = Math.max(now, next);
    while (queue.length > 0 && queue[0]!.at <= now) {
      const f = queue.shift()!;
      deliver(f);
      drain(f.to);
    }
    drain('a');
    drain('b');
    if (!isH && deliveredCount >= delivered.length) break;
    if (isH && closed.a !== null && closed.b !== null) break;
  }
  const endMs = now;
  while (!isH && queue.length > 0) {
    const f = queue.shift()!;
    now = Math.max(now, f.at);
    deliver(f, false);
  }

  // S7 under v2: an ack-eliciting packet at least every 100 ms, an answer within 100 ms of an
  // ack-eliciting packet, and after at most 16 of them.
  for (const side of ['a', 'b'] as const) {
    const until = closed[side]?.atMs ?? endMs;
    let prev = 0;
    for (const t of elicitingSends[side]) {
      if (t > prev + S7_MS) fail(`S7: ${side} sent nothing ack-eliciting from ${prev} to ${t} ms`);
      prev = t;
    }
    const ts = sends[side];
    let j = 0;
    for (const t of receipts[side]) {
      if (t + S7_MS > until) break;
      while (j < ts.length && ts[j]! < t) j++;
      if (j >= ts.length || ts[j]! > t + S7_MS) {
        fail(`S7: ${side} did not answer the receipt at ${t} ms within 100 ms`);
        break;
      }
    }
    let run = 0;
    for (const c of callLog[side]) {
      run = c === 'rx' ? run + 1 : 0;
      if (run > 16) {
        fail(`S7: ${side} received 17 ack-eliciting packets without sending`);
        break;
      }
    }
  }
  let liftMs = 0;
  if (impaired && row.blackout !== null && blackoutStart !== null) liftMs = blackoutStart + row.blackout.durationUs / 1000;
  if (impaired && row.scenario === 'g' && t1023 !== null) liftMs = t1023 + 1000;
  const breakerStats = (side: Side): BreakerStats => ep[side].stats.breaker ?? { trips: 0, floorTimeUs: 0, exits: 0, congestionCloses: 0, floorDrops: 0, onFloor: false, firstTripMs: null, worstBadOf15: 0, worstAggregatePpm: 0 };
  return { delivered, chunkBytes, senderSends, liftMs, closed, maxSenderRtoMs, breaker: { a: breakerStats('a'), b: breakerStats('b') }, violations, traceHash: hash.digest('hex'), endMs };
}

export interface SeedVerdictV2 {
  seed: number;
  violations: string[];
  worstDelivery: { ms: number; boundMs: number };
  bytesRatio: number;
  /** (h): the earliest congestion close, ms; null elsewhere. */
  closeMs: number | null;
  worstBadOf15: number;
}

export const H_CLOSE_FLOOR_MS = 63_000;
export const H_RTO_PREDICATE_MS = 60_000;

/** C6v2's expectations and C6's acceptance bounds, for one seed, run twice. */
export function judgeSeedV2(row: Row, seed: number, t0: RunResultV2 | null, options: RunOptions = {}): SeedVerdictV2 {
  const first = runScenarioV2(row, seed, true, options);
  const second = runScenarioV2(row, seed, true, options);
  const violations = [...first.violations];
  if (first.traceHash !== second.traceHash) violations.push('determinism: two runs of one seed gave different transmit traces');
  const worstBadOf15 = Math.max(first.breaker.a.worstBadOf15, first.breaker.b.worstBadOf15);
  if (row.scenario === 'h') {
    const closes = [first.closed.a, first.closed.b].filter((c) => c !== null && c.why === 'congestion').map((c) => c!.atMs);
    const closeMs = closes.length === 0 ? null : Math.min(...closes);
    if (first.breaker.a.trips === 0) violations.push('(h): the sender did not trip');
    if (closeMs === null) violations.push('(h): no congestion close by the horizon');
    else if (closeMs < H_CLOSE_FLOOR_MS) violations.push(`(h): a congestion close at ${closeMs} ms, under the ${H_CLOSE_FLOOR_MS} ms floor`);
    if (first.maxSenderRtoMs < H_RTO_PREDICATE_MS) violations.push(`(h): the sender's RTO peaked at ${first.maxSenderRtoMs} ms before its close`);
    return { seed, violations, worstDelivery: { ms: closeMs ?? Infinity, boundMs: row.horizonUs / 1000 }, bytesRatio: 0, closeMs, worstBadOf15 };
  }
  for (const side of ['a', 'b'] as const) if (first.breaker[side].trips > 0) violations.push(`no-trip row: ${side} tripped at ${first.breaker[side].firstTripMs} ms`);
  for (const side of ['a', 'b'] as const) if (first.closed[side] !== null) violations.push(`an endpoint closed (${first.closed[side].why}) at ${first.closed[side].atMs} ms`);
  if (t0 === null) throw new Error(`${row.row}: rows (a)–(g) are judged against a T₀ run`);
  violations.push(...t0.violations.map((v) => `T₀ run: ${v}`));
  const rtt = row.rttUs / 1000;
  const submitted = row.messages.reduce((x, y) => x + y, 0);
  let worst = { ms: 0, boundMs: Infinity };
  const F = cumulativeF(row.messages);
  const impairedRow = ['a', 'c', 'e', 'g'].includes(row.scenario);
  const busiestT0 = busiestSecond(t0.senderSends);
  const busiest = busiestSecond(first.senderSends);
  if (impairedRow && busiest > 2 * busiestT0) violations.push(`egress: the sender's busiest second ${busiest} B exceeds 2 × T₀'s ${busiestT0} B`);
  row.messages.forEach((_, i) => {
    const t0i = t0.delivered[i];
    const ti = first.delivered[i];
    const ceiling = (Math.ceil(F[i]! / 64) + 2) * rtt + 1000;
    if (t0i === null || t0i === undefined) violations.push(`T₀: message ${i} undelivered`);
    else if (t0i > ceiling) violations.push(`clean-path ceiling: message ${i} T₀ ${t0i} ms > ${ceiling} ms`);
    if (ti === null || ti === undefined) {
      violations.push(`horizon: message ${i} undelivered by ${row.horizonUs / 1000} ms`);
      return;
    }
    const bound = impairedRow && t0i !== null && t0i !== undefined ? relativeBoundMs(row, t0i, first.liftMs) : row.horizonUs / 1000;
    if (ti > bound) violations.push(`${impairedRow ? 'relative bound' : 'horizon'}: message ${i} delivered at ${ti} ms > ${bound} ms`);
    if (ti / bound > worst.ms / worst.boundMs || worst.boundMs === Infinity) worst = { ms: ti, boundMs: bound };
  });
  const bytesRatio = first.chunkBytes / submitted;
  if (bytesRatio > 1.5) violations.push(`bytes: ${first.chunkBytes} chunk bytes are ${bytesRatio.toFixed(3)} × the ${submitted} submitted`);
  return { seed, violations, worstDelivery: worst, bytesRatio, closeMs: null, worstBadOf15 };
}

export function t0RunV2(row: Row): RunResultV2 | null {
  return row.scenario === 'h' ? null : runScenarioV2(row, row.seeds[0]!, false);
}
