import { readFileSync } from 'node:fs';
import { G_C2S, G_S2C, PollErrorV2, ReliableEndpointV2, SendErrorV2, WriteErrorV2 } from '../../src/net/reliable-v2.ts';
import type { BreakerMutant, BreakerStats } from '../../src/net/breaker.ts';
import { SEALED_OVERHEAD_V2 } from '../../src/net/wire-v2.ts';
import { withTestHooks } from '../../src/security/test-seam.ts';

/**
 * The C6-level link of docs/m2/c6v2-scenarios.json on the TS v2 endpoints, the breaker in each
 * seam: what the M1 parameter file cannot express, loss by datagram size, a duty cycle, periodic
 * submissions and a breaker expectation per row. Times here are milliseconds (the file's µs ÷ 1000).
 */

export interface Duty {
  periodUs: number;
  lossyUs: number;
  phaseUs: number;
  lateUs: number;
}

export interface LinkDir {
  smallPpm: number;
  largePpm: number;
  largeOverBytes: number | null;
  duty: Duty | null;
}

export interface Periodic {
  everyUs: number;
  bytes: number;
  reliable: boolean;
  count?: number;
}

export type Expect = 'trip' | 'no_trip' | 'any';

export interface LinkRow {
  row: string;
  driver: 'link';
  rttUs: number;
  flushUs: [number, number];
  bulk: [number[], number[]];
  periodic: [Periodic[], Periodic[]];
  dir: [LinkDir, LinkDir];
  blackout: { startUs: number; durationUs: number } | null;
  /** Test only: more blackouts, for the breaker's own recovery tests; never in the file. */
  blackouts?: { startUs: number; durationUs: number }[];
  horizonUs: number;
  seeds: number[];
  /** ep0Trips: its exact trip count. ep0CloseByUs: it closes `congestion` no later than this. */
  expect: { ep0: Expect; ep1: Expect; ep0Trips?: number; ep0CloseByUs?: number };
}

export interface Exit9Entry {
  row: string;
  driver: 'exit9';
  m1Rows: string;
  expect: { sender: Expect; receiver: Expect; closeFloorUs?: number; rtoPredicateUs?: number };
}

export type ScenarioRow = LinkRow | Exit9Entry;

export function loadScenarioFile(): { rows: ScenarioRow[] } {
  return JSON.parse(readFileSync(new URL('../../../docs/m2/c6v2-scenarios.json', import.meta.url), 'utf8')) as { rows: ScenarioRow[] };
}

export function linkRows(): LinkRow[] {
  return loadScenarioFile().rows.filter((r): r is LinkRow => r.driver === 'link');
}

/** The file's splitmix64 stream, one draw per datagram. */
class Stream {
  private s: bigint;

  constructor(seed: bigint) {
    this.s = seed & 0xffffffffffffffffn;
  }

  draw(): bigint {
    this.s = (this.s + 0x9e3779b97f4a7c15n) & 0xffffffffffffffffn;
    let z = this.s;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffffffffffffffffn;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffffffffffffffffn;
    return z ^ (z >> 31n);
  }
}

export interface LinkOutcome {
  breaker: [BreakerStats, BreakerStats];
  /** The UDP payload bytes each endpoint sent. */
  egress: [number, number];
  closedAtMs: [number | null, number | null];
  refused: number;
  fatal: string[];
  endMs: number;
  /** Each endpoint's send times, ms. */
  sendsMs: [number[], number[]];
}

interface Flight {
  at: number;
  order: number;
  to: 0 | 1;
  counter: number;
  bytes: Uint8Array;
}

/**
 * Runs a link row: each delivery at its arrival, the receiver polled until it returns nothing,
 * each endpoint polled at its deadline. `breaker` false is the control with none in the seam.
 */
export function runLink(row: LinkRow, seed: number, breaker: boolean | BreakerMutant = true): LinkOutcome {
  const eps = [0, 1].map((e) => {
    const server = e === 0;
    return new ReliableEndpointV2(withTestHooks({
      now: 0,
      receiver: server ? 'server' as const : 'client' as const,
      flushIntervalMs: row.flushUs[e]! / 1000,
      start: { sent: 0, remote: 0 },
      config: { maxSendMessage: 1 << 20, maxReceiveMessage: 1 << 20, sendHistory: 256, reliableQueueBytes: 4 << 20, unreliableQueueBytes: 64 << 10, sendWindow: server ? G_S2C : G_C2S, receiveWindow: server ? G_C2S : G_S2C },
    }, { breaker: breaker !== false, ...(typeof breaker === 'string' ? { breakerMutant: breaker } : {}) }));
  }) as [ReliableEndpointV2, ReliableEndpointV2];
  const streams = [new Stream(BigInt(seed) ^ 0xb4ea000000000001n), new Stream(BigInt(seed) ^ 0xb4ea000000000002n)];
  const closedAtMs: [number | null, number | null] = [null, null];
  const egress: [number, number] = [0, 0];
  const sendsMs: [number[], number[]] = [[], []];
  const newest = [0, 0];
  const fatal: string[] = [];
  const queue: Flight[] = [];
  let order = 0;
  let refused = 0;
  let now = 0;
  const horizon = row.horizonUs / 1000;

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

  const transmit = (e: 0 | 1, plain: Uint8Array, counter: number): void => {
    const bytes = plain.length + SEALED_OVERHEAD_V2;
    egress[e] += bytes;
    sendsMs[e].push(now);
    const d = row.dir[e];
    const tUs = Math.round(now * 1000);
    const lossy = d.duty === null || (tUs + d.duty.phaseUs) % d.duty.periodUs < d.duty.lossyUs;
    const large = d.largeOverBytes !== null && bytes > d.largeOverBytes;
    const late = d.duty !== null && !lossy && large ? d.duty.lateUs : 0;
    const ppm = !lossy ? 0 : large ? d.largePpm : d.smallPpm;
    const lost = streams[e]!.draw() % 1_000_000n < BigInt(ppm);
    const inside = (b: { startUs: number; durationUs: number }): boolean => b.startUs <= tUs && tUs < b.startUs + b.durationUs;
    const dark = (row.blackout !== null && inside(row.blackout)) || (row.blackouts?.some(inside) ?? false);
    if (lost || dark) return;
    enqueue({ at: now + (row.rttUs / 2 + late) / 1000, order: order++, to: e === 0 ? 1 : 0, counter, bytes: plain });
  };

  const poll = (e: 0 | 1): void => {
    while (closedAtMs[e] === null) {
      let p: Uint8Array | null;
      try {
        p = eps[e].pollPacket(now);
      } catch (err) {
        if (err instanceof PollErrorV2 && (err.code === 'send_limit' || err.code === 'congestion')) {
          closedAtMs[e] = now;
          return;
        }
        throw err;
      }
      if (p === null) return;
      transmit(e, p, eps[e].core.sendCount);
    }
  };

  const deliver = (f: Flight): void => {
    const e = f.to;
    if (closedAtMs[e] !== null) return;
    const isNewest = f.counter > newest[e]!;
    if (isNewest) newest[e] = f.counter;
    const r = eps[e].receive(f.bytes, now, { counter: f.counter, newest: isNewest, datagramBytes: f.bytes.length + SEALED_OVERHEAD_V2 });
    if (r.disposition === 'fatal') fatal.push(`${e} at ${now}: ${r.cause}: ${r.detail}`);
    poll(e);
  };

  for (const e of [0, 1] as const) {
    row.bulk[e].forEach((len, i) => {
      eps[e].sendReliable(new Uint8Array(len).fill((i ^ e) & 0xff));
    });
  }
  const periodic: { nextUs: number; e: 0 | 1; spec: Periodic; left: number }[] = [];
  for (const e of [0, 1] as const) for (const spec of row.periodic[e]) periodic.push({ nextUs: spec.everyUs, e, spec, left: spec.count ?? Infinity });

  poll(0);
  poll(1);
  for (let guard = 0; ; guard++) {
    if (guard > 50_000_000) throw new Error(`${row.row}: the link did not settle`);
    const deadlines = ([0, 1] as const).map((e) => (closedAtMs[e] !== null ? Infinity : (eps[e].nextDeadline() ?? Infinity)));
    let next = Math.min(queue[0]?.at ?? Infinity, deadlines[0]!, deadlines[1]!);
    for (const p of periodic) if (p.left > 0) next = Math.min(next, p.nextUs / 1000);
    if (next === Infinity || next > horizon || (closedAtMs[0] !== null && closedAtMs[1] !== null)) break;
    now = Math.max(now, next);
    while (queue.length > 0 && queue[0]!.at <= now) deliver(queue.shift()!);
    for (const p of periodic) {
      if (p.left > 0 && p.nextUs / 1000 <= now) {
        if (closedAtMs[p.e] === null) {
          const msg = new Uint8Array(p.spec.bytes).fill(0x5a);
          try {
            if (p.spec.reliable) eps[p.e].sendReliable(msg);
            else eps[p.e].sendUnreliable(msg);
          } catch (err) {
            if (err instanceof SendErrorV2 || err instanceof WriteErrorV2) refused++;
            else throw err;
          }
        }
        p.nextUs += p.spec.everyUs;
        p.left--;
      }
    }
    poll(0);
    poll(1);
  }
  const stats = (e: 0 | 1): BreakerStats => {
    const b = eps[e].stats.breaker;
    if (b !== null) return b;
    return { trips: 0, floorTimeUs: 0, exits: 0, congestionCloses: 0, floorDrops: 0, onFloor: false, firstTripMs: null, worstBadOf15: 0, worstAggregatePpm: 0 };
  };
  return { breaker: [stats(0), stats(1)], egress, closedAtMs, refused, fatal, endMs: now, sendsMs };
}

/** A row's verdict on one seed: every expectation that failed, described. */
export function judgeLink(row: LinkRow, seed: number): { violations: string[]; outcome: LinkOutcome } {
  const outcome = runLink(row, seed);
  const violations = outcome.fatal.map((f) => `receive-path FATAL: ${f}`);
  for (const e of [0, 1] as const) {
    const want = e === 0 ? row.expect.ep0 : row.expect.ep1;
    const b = outcome.breaker[e];
    if (want === 'trip' && b.trips === 0) violations.push(`ep${e} did not trip (worst ${b.worstBadOf15} bad of 15, aggregate ${b.worstAggregatePpm} ppm)`);
    if (want === 'no_trip' && b.trips > 0) violations.push(`ep${e} tripped at ${b.firstTripMs} ms (worst ${b.worstBadOf15} bad of 15, aggregate ${b.worstAggregatePpm} ppm)`);
  }
  if (row.expect.ep0Trips !== undefined && outcome.breaker[0].trips !== row.expect.ep0Trips) violations.push(`ep0 tripped ${outcome.breaker[0].trips} times, not ${row.expect.ep0Trips}`);
  if (row.expect.ep0CloseByUs !== undefined && (outcome.closedAtMs[0] === null || outcome.closedAtMs[0] * 1000 > row.expect.ep0CloseByUs)) violations.push(`ep0 closed at ${String(outcome.closedAtMs[0])} ms, not by ${row.expect.ep0CloseByUs / 1000} ms`);
  return { violations, outcome };
}
