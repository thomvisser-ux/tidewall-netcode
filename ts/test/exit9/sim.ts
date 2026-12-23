import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { rngInt, rngSeed, type RngState } from '../../src/core/rng.ts';
import { PollError, ReliableEndpoint, SendError, decodeReliablePacket, seqDiff, type ReliableConfig, type SchedulerMutant } from '../../src/net/reliable.ts';
import { CollapseCheck } from '../collapse-check.ts';

/**
 * The TS side of SPEC M1 exit 9: the CONTRACTS C6 scenarios (as amended by C-E2 and C-E3) on the
 * TS reliable endpoints, in a deterministic virtual-time sim. Rows come from docs/m1/c6-scenarios.json,
 * the one file both harnesses read. Times here are milliseconds (the file's µs ÷ 1000).
 *
 * Driver (C6): every datagram is delivered at its arrival time; after each delivery the receiving
 * endpoint is polled until it returns nothing, and every endpoint is polled at each deadline it
 * names. An endpoint whose poll returns SendLimit is polled no more.
 */

interface Impairment {
  lossPpm: number;
  reorder: { ppm: number; extraDelayUs: [number, number] };
  duplicate: { ppm: number; extraDelayUs: [number, number] };
}

interface EndpointRow {
  config: { maxSenderToReceiver: number; maxReceiverToSender: number; sendHistory: number; reliableQueueBytes: number; unreliableQueueBytes: number };
  flushIntervalUs: number;
}

export interface Row {
  row: string;
  scenario: string;
  messages: number[];
  sender: EndpointRow;
  receiver: EndpointRow;
  rttUs: number;
  horizonUs: number;
  impairments: { senderToReceiver: Impairment; receiverToSender: Impairment };
  blackout: { durationUs: number; startFragment: number } | null;
  seeds: number[];
}

export function loadRows(): Row[] {
  const file = new URL('../../../docs/m1/c6-scenarios.json', import.meta.url);
  return (JSON.parse(readFileSync(file, 'utf8')) as { rows: Row[] }).rows;
}

type Side = 'a' | 'b'; // a: the sender, b: the receiver

interface Stats {
  rtoMs: number;
  rttSamples: number;
  timeouts: number;
}

export interface RunResult {
  /** Delivery time of each message (ms from the start), or null if undelivered. */
  delivered: (number | null)[];
  /** Chunk bytes of every fragment transmission, first sends and retransmissions. */
  chunkBytes: number;
  /** The sender's datagrams: send time and size (plaintext + 25). */
  senderSends: { t: number; bytes: number }[];
  /** When the blackout or (g)'s hold lifted, ms from the start (C-E2); 0 without one. */
  liftMs: number;
  /** The sender's S2 close time, (h). */
  senderSendLimitAt: number | null;
  /** Every predicate or invariant violation, described. */
  violations: string[];
  /** SHA-256 over the transmit trace, for the determinism rule. */
  traceHash: string;
  endMs: number;
}

const OVERHEAD = 25;
const S7_MS = 100;

function config(e: EndpointRow, isSender: boolean): Partial<ReliableConfig> {
  return {
    maxSendMessage: isSender ? e.config.maxSenderToReceiver : e.config.maxReceiverToSender,
    maxReceiveMessage: isSender ? e.config.maxReceiverToSender : e.config.maxSenderToReceiver,
    sendHistory: e.config.sendHistory,
    reliableQueueBytes: e.config.reliableQueueBytes,
    unreliableQueueBytes: e.config.unreliableQueueBytes,
  };
}

/**
 * Message i's payload. It varies with the offset (not only the index), so a delivery with two of a
 * message's chunks swapped differs from the message (C1).
 */
export function payload(i: number, size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (let j = 0; j < size; j++) out[j] = (i * 31 + j * 7 + (j >>> 8) * 13) & 0xff;
  return out;
}

/** Test only: tampers with what the receiver delivers, so the controls can show the delivery check fails. */
export type DeliveryMutant = 'corrupt' | 'duplicate' | 'swap';

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** One scenario run. `impaired` false is the T₀ run: no loss, reordering, duplication, blackout or hold. */
export function runScenario(row: Row, seed: number, impaired: boolean, senderMutant?: SchedulerMutant, deliveryMutant?: DeliveryMutant): RunResult {
  const ep: Record<Side, ReliableEndpoint> = {
    a: new ReliableEndpoint({
      now: 0,
      flushIntervalMs: row.sender.flushIntervalUs / 1000,
      config: config(row.sender, true),
      ...(senderMutant === undefined ? {} : { testMutant: senderMutant }),
    }),
    b: new ReliableEndpoint({ now: 0, flushIntervalMs: row.receiver.flushIntervalUs / 1000, config: config(row.receiver, false) }),
  };
  const violations: string[] = [];
  const fail = (what: string): void => {
    if (violations.length < 20) violations.push(what);
  };
  // Submission: every message at the start, reliable, in order. A refusal fails the scenario.
  const payloads = row.messages.map((size, i) => payload(i, size));
  for (const [i, size] of row.messages.entries()) {
    try {
      ep.a.sendReliable(payloads[i]!);
    } catch (e) {
      if (e instanceof SendError) fail(`submission of message ${i} (${size} B) refused: ${e.code}`);
      else throw e;
    }
  }

  const oneWay = row.rttUs / 2000;
  const horizon = row.horizonUs / 1000;
  const streams: Record<Side, RngState> = { a: rngSeed(seed >>> 0), b: rngSeed((seed ^ 0x9e3779b9) >>> 0) };
  const imp: Record<Side, Impairment> = { a: row.impairments.senderToReceiver, b: row.impairments.receiverToSender };
  const uniformMs = (s: RngState, [lo, hi]: [number, number]): number => (hi > lo ? lo + rngInt(s, hi - lo + 1) : lo) / 1000;
  const chance = (s: RngState, ppm: number): boolean => rngInt(s, 1_000_000) < ppm;

  // Per-endpoint records for the predicates.
  const sends: Record<Side, number[]> = { a: [], b: [] };
  const empties: Record<Side, number[]> = { a: [], b: [] };
  const receipts: Record<Side, number[]> = { a: [], b: [] };
  const callLog: Record<Side, ('rx' | 'tx')[]> = { a: [], b: [] };
  const closedAt: Record<Side, number | null> = { a: null, b: null };
  const remoteU: Record<Side, number | null> = { a: null, b: null };
  const prevStats: Record<Side, Stats | null> = { a: null, b: null };
  const fragLast = new Map<number, { t: number; rto: number; samples: number }>();
  const firstSend = new Map<number, number>();
  let maxSenderRto = 0;
  // The C-E8 collapse predicate (CollapseCheck, the Rust sim's RTO-floor bound) and the sender's
  // timeout count after its previous poll call.
  const collapse = new CollapseCheck();
  let lastTimeouts = 0;

  const delivered: (number | null)[] = row.messages.map(() => null);
  let deliveredCount = 0;
  let tampered = false;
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
    seqU: number;
    ackU: number;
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
  const readStats = (side: Side): void => {
    const s = ep[side].stats;
    const prev = prevStats[side];
    // S9(4), first clause: a timeout without a sample at least doubles the RTO (up to 60 s).
    if (prev !== null && s.timeouts > prev.timeouts && s.rttSamples === prev.rttSamples && s.rtoMs < Math.min(2 * prev.rtoMs, 60_000)) {
      fail(`S9(4): ${side} at ${now} ms: timeouts rose with no sample, RTO ${prev.rtoMs} → ${s.rtoMs}`);
    }
    prevStats[side] = { rtoMs: s.rtoMs, rttSamples: s.rttSamples, timeouts: s.timeouts };
    if (side === 'a') maxSenderRto = Math.max(maxSenderRto, s.rtoMs);
  };

  const drain = (side: Side): void => {
    if (closedAt[side] !== null) return;
    const e = ep[side];
    for (;;) {
      let p: Uint8Array | null;
      try {
        p = e.pollPacket(now);
      } catch (err) {
        if (err instanceof PollError && err.code === 'send_limit') {
          closedAt[side] = now;
          return;
        }
        throw err;
      }
      readStats(side);
      if (side === 'a') {
        const st = e.stats;
        collapse.onCall(st.rtoMs, st.timeouts > lastTimeouts, p === null ? e.core.sendCount + 1 : e.core.sendCount);
        lastTimeouts = st.timeouts;
      }
      if (p === null) return;
      const decoded = decodeReliablePacket(p);
      const seqU = e.core.sendCount;
      const frags = decoded.messages.flatMap((m) => (m.kind === 'fragment' ? [{ id: m.id, len: m.bytes.length }] : []));
      sends[side].push(now);
      callLog[side].push('tx');
      if (decoded.messages.length === 0) empties[side].push(now);
      hash.update(`${now}|${side}|`).update(p);
      if (side === 'a') {
        senderSends.push({ t: now, bytes: p.length + OVERHEAD });
        const st = e.stats;
        // C-E8: after the timeout count rises, until a fragment-carrying packet sent from that call
        // on is acknowledged, at most one fragment-carrying packet is in flight.
        if (frags.length > 0) {
          const v = collapse.onFragmentPacket(seqU, now);
          if (v !== null) fail(v);
          if (collapse.collapsing && st.inFlight !== 1) fail(`collapse: ${st.inFlight} fragment-carrying packets in flight after ${seqU} at ${now} ms`);
        }
        for (const f of frags) {
          chunkBytes += f.len;
          const first = firstSend.get(f.id);
          if (first === undefined) firstSend.set(f.id, now);
          else {
            // S9(1): no retransmission within 1 s of the first send while no RTT sample exists.
            if (st.rttSamples === 0 && now - first < 1000) fail(`S9(1): fragment ${f.id} retransmitted ${now - first} ms after its first send with no sample`);
            // S9(4), second clause: with no sample since its previous transmission, not before that call's RTO.
            const last = fragLast.get(f.id);
            if (last !== undefined && st.rttSamples === last.samples && now < last.t + last.rto) {
              fail(`S9(4): fragment ${f.id} resent ${now - last.t} ms after its previous send, before that send's RTO ${last.rto}`);
            }
          }
          fragLast.set(f.id, { t: now, rto: st.rtoMs, samples: st.rttSamples });
          if (f.id === 1023 && t1023 === null) t1023 = now;
          if (impaired && row.blackout !== null && blackoutStart === null && f.id === row.blackout.startFragment) blackoutStart = now;
        }
      }
      if (!impaired) {
        enqueue({ at: now + oneWay, order: order++, to: side === 'a' ? 'b' : 'a', bytes: p, seqU, ackU: remoteU[side] ?? 0 });
        continue;
      }
      // The direction's stream draws for every datagram, in a fixed order: loss, reorder, duplicate.
      const s = streams[side];
      const im = imp[side];
      const lost = chance(s, im.lossPpm);
      const reorder = chance(s, im.reorder.ppm) ? uniformMs(s, im.reorder.extraDelayUs) : 0;
      const copy = chance(s, im.duplicate.ppm) ? uniformMs(s, im.duplicate.extraDelayUs) : null;
      // The blackout drops every datagram, either way, sent in [start, start + duration).
      const blackedOut = blackoutStart !== null && now >= blackoutStart && now < blackoutStart + row.blackout!.durationUs / 1000;
      // (g): every packet carrying fragment 0 is held lost until 1 s after fragment 1023's first send.
      const held = row.scenario === 'g' && side === 'a' && frags.some((f) => f.id === 0) && (t1023 === null || now < t1023 + 1000);
      if (lost || blackedOut || held) continue;
      const to: Side = side === 'a' ? 'b' : 'a';
      const ackU = remoteU[side] ?? 0;
      enqueue({ at: now + oneWay + reorder, order: order++, to, bytes: p, seqU, ackU });
      if (copy !== null) enqueue({ at: now + oneWay + copy, order: order++, to, bytes: p, seqU, ackU });
    }
  };

  /** `driven` false: the post-run flush, which delivers without polling, so S7's receipt checks skip it. */
  const deliver = (f: Flight, driven = true): void => {
    const side = f.to;
    if (closedAt[side] !== null) return;
    const e = ep[side];
    // Every diff16 result equals the difference of the unwrapped values (C6).
    const r = remoteU[side];
    if (r !== null && seqDiff(f.seqU & 0xffff, r & 0xffff) !== f.seqU - r) fail(`diff16: seq ${f.seqU} against remote ${r} at ${side}`);
    const result = e.receive(f.bytes, now);
    if (driven) {
      receipts[side].push(now);
      callLog[side].push('rx');
    }
    if (result.disposition === 'fatal') {
      fail(`receive-path FATAL at ${side}, ${now} ms: ${result.detail}`);
      return;
    }
    if (result.disposition !== 'accept') return;
    if (side === 'a') for (const seq of result.acknowledged) collapse.onAck(seq);
    if (r === null || f.seqU > r) {
      const n = e.core.sendCount;
      if (seqDiff(n & 0xffff, f.ackU & 0xffff) !== n - f.ackU) fail(`diff16: ack ${f.ackU} against n ${n} at ${side}`);
      remoteU[side] = f.seqU;
    }
    if (side === 'b') {
      const reliable = result.deliveries.filter((d) => d.reliable).map((d) => d.bytes);
      // The controls' tampering, applied to the first delivery big enough to show it.
      if (deliveryMutant !== undefined && !tampered && reliable.length > 0 && reliable[0]!.length > 2 * 1159) {
        tampered = true;
        const m = reliable[0]!.slice();
        if (deliveryMutant === 'corrupt') m[m.length >> 1] = m[m.length >> 1]! ^ 1;
        if (deliveryMutant === 'swap') {
          const first = m.slice(0, 1159);
          m.copyWithin(0, 1159, 2 * 1159);
          m.set(first, 1159);
        }
        reliable[0] = m;
        if (deliveryMutant === 'duplicate') reliable.push(m);
      }
      // Every delivery is checked byte for byte against message i, in order; no extra delivery.
      for (const bytes of reliable) {
        const i = deliveredCount++;
        if (i >= delivered.length) fail(`delivery: an extra delivery (${bytes.length} B) at ${now} ms after all ${delivered.length} messages`);
        else {
          if (!sameBytes(bytes, payloads[i]!)) fail(`delivery: message ${i} delivered with different bytes at ${now} ms`);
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
    const deadlineOf = (side: Side): number => (closedAt[side] !== null ? Infinity : (ep[side].nextDeadline() ?? Infinity));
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
    if (isH && closedAt.a !== null) break;
  }
  const endMs = now;
  // Late duplicates: deliver every datagram already in flight, without polling on (C1).
  while (!isH && queue.length > 0) {
    const f = queue.shift()!;
    now = Math.max(now, f.at);
    deliver(f, false);
  }

  // S7: a packet at least every 100 ms, within 100 ms of each receipt, and after at most 16 receipts.
  for (const side of ['a', 'b'] as const) {
    const until = closedAt[side] ?? endMs;
    let prev = 0;
    for (const t of sends[side]) {
      // "Within 100 ms" includes 100 (PROTOCOL header); compared as t > prev + 100, the form a
      // deadline is computed in, since t − prev can round above 100 for a send at exactly prev + 100.
      if (t > prev + S7_MS) fail(`S7: ${side} silent from ${prev} to ${t} ms`);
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
        fail(`S7: ${side} received 17 Data packets without sending`);
        break;
      }
    }
    // The empty-packet rule: in every half-open window of min(flush, 100 ms), at most one empty
    // packet plus one per Data packet received in it.
    const window = Math.min((side === 'a' ? row.sender : row.receiver).flushIntervalUs / 1000, S7_MS);
    const E = empties[side];
    const R = receipts[side];
    const count = (xs: number[], lo: number, hi: number): number => lowerBound(xs, hi) - lowerBound(xs, lo);
    for (const p of [...E, ...E.map((t) => t - window)]) {
      for (const s0 of [p, p + 1e-6]) {
        const n = count(E, s0, s0 + window);
        if (n > 1 + count(R, s0, s0 + window)) {
          fail(`empty packets: ${side} sent ${n} in [${s0}, ${s0 + window}) with ${count(R, s0, s0 + window)} receipts`);
          break;
        }
      }
    }
  }
  if (isH) {
    if (closedAt.a === null) fail(`(h): no sender SendLimit by the horizon (${horizon} ms)`);
    else if (maxSenderRto < 60_000) fail(`(h): the sender's RTO peaked at ${maxSenderRto} ms before its S2 close`);
  } else if (closedAt.a !== null || closedAt.b !== null) {
    fail(`an endpoint closed on SendLimit at ${closedAt.a ?? closedAt.b} ms`);
  }

  if (!isH && deliveredCount < delivered.length && delivered.every((d) => d !== null)) fail('delivery: fewer deliveries than messages');
  let liftMs = 0;
  if (impaired && row.blackout !== null && blackoutStart !== null) liftMs = blackoutStart + row.blackout.durationUs / 1000;
  if (impaired && row.scenario === 'g' && t1023 !== null) liftMs = t1023 + 1000;
  return { delivered, chunkBytes, senderSends, liftMs, senderSendLimitAt: closedAt.a, violations, traceHash: hash.digest('hex'), endMs };
}

function lowerBound(xs: number[], v: number): number {
  let lo = 0;
  let hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (xs[mid]! < v) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** The busiest 1 s window of datagram bytes sent. */
export function busiestSecond(sends: { t: number; bytes: number }[]): number {
  let best = 0;
  let sum = 0;
  let lo = 0;
  for (let hi = 0; hi < sends.length; hi++) {
    sum += sends[hi]!.bytes;
    while (sends[lo]!.t <= sends[hi]!.t - 1000) sum -= sends[lo++]!.bytes;
    best = Math.max(best, sum);
  }
  return best;
}

export interface SeedVerdict {
  seed: number;
  violations: string[];
  /** The worst message's delivery time and the bound it was held to (ms). */
  worstDelivery: { ms: number; boundMs: number };
  bytesRatio: number;
}

/**
 * C6's relative bound for (a), (c), (e) and (g), as amended by C-E2 and C-E9: 2 × T₀ + the outage
 * (the blackout or hold, from the scenario's start until it lifts) + one RTT (the collapse probe's
 * round trip) + 4 s (rounds of random loss after it).
 */
export function relativeBoundMs(row: Row, t0Ms: number, liftMs: number): number {
  return 2 * t0Ms + liftMs + row.rttUs / 1000 + 4000;
}

/** F for each message: Σ ⌈bytes ÷ 1159⌉ over it and every message before it. */
export function cumulativeF(messages: number[]): number[] {
  let f = 0;
  return messages.map((m) => (f += Math.max(1, Math.ceil(m / 1159))));
}

/**
 * Judges one seed: runs it twice (identical transmit traces), and holds it to the C6 acceptance
 * bounds against the row's T₀ run.
 */
export function judgeSeed(row: Row, seed: number, t0: RunResult | null, senderMutant?: SchedulerMutant): SeedVerdict {
  const first = runScenario(row, seed, true, senderMutant);
  const second = runScenario(row, seed, true, senderMutant);
  const violations = [...first.violations];
  if (first.traceHash !== second.traceHash) violations.push('determinism: two runs of one seed gave different transmit traces');
  const rtt = row.rttUs / 1000;
  const submitted = row.messages.reduce((x, y) => x + y, 0);
  let worst = { ms: 0, boundMs: Infinity };
  if (row.scenario === 'h') return { seed, violations, worstDelivery: { ms: first.senderSendLimitAt ?? Infinity, boundMs: row.horizonUs / 1000 }, bytesRatio: 0 };
  if (t0 === null) throw new Error(`${row.row}: rows (a)–(g) are judged against a T₀ run`);
  violations.push(...t0.violations.map((v) => `T₀ run: ${v}`));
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
  return { seed, violations, worstDelivery: worst, bytesRatio };
}

/** The T₀ run a row's seeds are judged against; (h) has none. With no impairment it is seed-independent. */
export function t0Run(row: Row): RunResult | null {
  return row.scenario === 'h' ? null : runScenario(row, row.seeds[0]!, false);
}

/**
 * The parameter-file check (CONTRACTS C6 Scenario definitions, erratum C-E8): every field has its
 * type (so no NaN flows from a missing one), and every row meets what C6 fixes and the file cannot
 * change. Returns the violations; an empty list passes.
 */
export function checkRow(row: Row): string[] {
  const out: string[] = [];
  const int = (v: unknown, what: string): number => {
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
      out.push(`${what}: ${String(v)} is not a non-negative integer`);
      return Number.NaN;
    }
    return v;
  };
  const r = row as unknown as Record<string, unknown>;
  if (typeof r['row'] !== 'string' || typeof r['scenario'] !== 'string') out.push('row or scenario is not a string');
  if (!Array.isArray(row.messages) || row.messages.length === 0) {
    out.push('messages is not a non-empty array');
    return out;
  }
  row.messages.forEach((m, i) => int(m, `messages[${i}]`));
  for (const side of ['sender', 'receiver'] as const) {
    const e = row[side];
    if (typeof e !== 'object' || e === null || typeof e.config !== 'object' || e.config === null) {
      out.push(`${side} is malformed`);
      return out;
    }
    for (const k of ['maxSenderToReceiver', 'maxReceiverToSender', 'sendHistory', 'reliableQueueBytes', 'unreliableQueueBytes'] as const) int(e.config[k], `${side}.config.${k}`);
    int(e.flushIntervalUs, `${side}.flushIntervalUs`);
  }
  int(row.rttUs, 'rttUs');
  int(row.horizonUs, 'horizonUs');
  const imps: Impairment[] = [];
  for (const dir of ['senderToReceiver', 'receiverToSender'] as const) {
    const im = row.impairments?.[dir];
    if (im === undefined || typeof im !== 'object' || im.reorder === undefined || im.duplicate === undefined) {
      out.push(`impairments.${dir} is malformed`);
      return out;
    }
    int(im.lossPpm, `${dir}.lossPpm`);
    int(im.reorder.ppm, `${dir}.reorder.ppm`);
    int(im.duplicate.ppm, `${dir}.duplicate.ppm`);
    const ranges: [string, unknown][] = [
      ['reorder', im.reorder.extraDelayUs],
      ['duplicate', im.duplicate.extraDelayUs],
    ];
    for (const [k, range] of ranges) {
      if (!Array.isArray(range) || range.length !== 2) out.push(`${dir}.${k}.extraDelayUs is not a pair`);
      else if (int(range[0], `${dir}.${k}.extraDelayUs[0]`) > int(range[1], `${dir}.${k}.extraDelayUs[1]`)) out.push(`${dir}.${k}.extraDelayUs is reversed`);
    }
    imps.push(im);
  }
  if (row.blackout !== null) {
    int(row.blackout?.durationUs, 'blackout.durationUs');
    int(row.blackout?.startFragment, 'blackout.startFragment');
  }
  if (!Array.isArray(row.seeds) || row.seeds.length !== 32) out.push('seeds: not 32 of them');
  else row.seeds.forEach((s, i) => int(s, `seeds[${i}]`));
  if (out.length > 0) return out;

  // Bounds every row must leave attainable (C6 Parameter file; C-E4: bytes plus the message count).
  const total = row.messages.reduce((x, y) => x + y, 0);
  const largest = Math.max(...row.messages);
  for (const side of ['sender', 'receiver'] as const) {
    const c = row[side].config;
    if (c.reliableQueueBytes < total + row.messages.length) out.push(`${side}: reliableQueueBytes below the submitted bytes plus the message count`);
    if (c.maxSenderToReceiver < largest) out.push(`${side}: maxSenderToReceiver below the largest message`);
  }
  const clean = (im: Impairment): boolean => im.lossPpm === 0 && im.reorder.ppm === 0 && im.duplicate.ppm === 0;
  const flush = [row.sender.flushIntervalUs, row.receiver.flushIntervalUs];
  const need = (ok: boolean, what: string): void => {
    if (!ok) out.push(`(${row.scenario}) ${what}`);
  };
  const c10 = (im: Impairment): boolean =>
    im.lossPpm === 100_000 &&
    im.reorder.ppm === 100_000 &&
    im.reorder.extraDelayUs[0] === 0 &&
    im.reorder.extraDelayUs[1] === 50_000 &&
    im.duplicate.ppm === 20_000 &&
    im.duplicate.extraDelayUs[0] === 0 &&
    im.duplicate.extraDelayUs[1] === 50_000;
  switch (row.scenario) {
    case 'a':
      need(row.messages.length === 1 && row.messages[0] === 1 << 20, 'one 1 MiB message');
      need(row.rttUs === 500_000, 'RTT 500 ms');
      need(imps.every((im) => im.lossPpm === 100_000), '10% loss each way');
      need((flush[0] === 5000 || flush[0] === 33_000) && flush[1] === flush[0], 'both endpoints flush every 5 ms or every 33 ms');
      need(row.blackout === null, 'no blackout');
      break;
    case 'b':
      need(flush[0] === 5000 && (flush[1] === 33_000 || flush[1] === 100_000), 'the sender flushes every 5 ms, the receiver every 33 ms or 100 ms');
      need(imps.every(clean) && row.blackout === null, 'no impairment (its T0 is the run itself)');
      break;
    case 'c':
      need(row.blackout !== null && row.blackout.durationUs === 3_000_000 && row.blackout.startFragment > 0, 'a 3 s blackout mid-transfer');
      break;
    case 'd':
      need(row.rttUs === 2_500_000, 'RTT 2.5 s');
      need(total >= 1_190_912, 'messages totalling at least 1,190,912 bytes');
      need(imps.every(clean) && row.blackout === null, 'no impairment (its T0 is the run itself)');
      break;
    case 'e':
      need(row.rttUs === 500_000, 'RTT 500 ms (250 ms one way)');
      need(imps.every(c10), 'the C10 impairment values each way');
      need(row.blackout !== null && row.blackout.durationUs === 3_000_000, 'one 3 s blackout');
      break;
    case 'f':
      need(row.sender.config.sendHistory > 256, 'a send history larger than 256');
      need(imps.every(clean) && row.blackout === null, 'no impairment (its T0 is the run itself)');
      break;
    case 'g':
      need(total > 1_190_912, 'messages totalling more than 1,190,912 bytes');
      break;
    case 'h':
      need(flush[0] === 100_000 && flush[1] === 100_000, 'both endpoints flush every 100 ms');
      need(imps[0]!.lossPpm === 1_000_000 && clean(imps[1]!), 'sender to receiver black-holed, the reverse clean');
      need(row.messages.length === 1 && row.messages[0]! <= 1159, 'one single-fragment message');
      break;
    default:
      out.push(`unknown scenario ${row.scenario}`);
  }
  return out;
}
