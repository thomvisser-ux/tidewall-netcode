import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { checkRow, loadRows } from './exit9/sim.ts';
import { H_CLOSE_FLOOR_MS, judgeSeedV2, runScenarioV2, t0RunV2 } from './exit9/sim-v2.ts';
import { judgeLink, linkRows, loadScenarioFile, runLink, type LinkRow } from './exit9/link-v2.ts';
import { ReliableCoreV2, ReliableEndpointV2, SendErrorV2 } from '../src/net/reliable-v2.ts';
import { baseRtoMs } from '../src/net/breaker.ts';

/**
 * Exit 9 under v2 on the TS side, the fast subset (C6v2; PLAN X5b): every row of
 * docs/m2/c6v2-scenarios.json on its first seed. `pnpm run test:exit9v2` runs all of their seeds.
 */

const m1Rows = loadRows();
const rows = linkRows();
const byName = (name: string): LinkRow => structuredClone(rows.find((r) => r.row === name)!);
const silentDir = { smallPpm: 1_000_000, largePpm: 1_000_000, largeOverBytes: null, duty: null };

describe('exit 9 under v2, the fast subset', () => {
  for (const row of m1Rows) {
    test(`M1 row ${row.row}`, () => {
      assert.deepEqual(checkRow(row), []);
      assert.deepEqual(judgeSeedV2(row, row.seeds[0]!, t0RunV2(row)).violations, []);
    });
  }
  for (const row of rows) {
    test(`link row ${row.row}`, () => {
      assert.deepEqual(judgeLink(row, row.seeds[0]!).violations, []);
    });
  }

  test('the parameter file holds every C6v2 row, each with its expectation and seeds', () => {
    const file = loadScenarioFile().rows;
    const names = file.map((r) => r.row);
    for (const want of ['exit9-a-g', 'exit9-h', 'exit2-impaired', 'c-e32-case1', 'c-e32-case2', 'c-e32-duty-9-15-case1', 'c-e32-duty-9-15-case2', 'c-e32-duty-3-5', 'c-e32-late-2.5-5-170', 'c-e32-late-2.35-5-150', 'c-e32-late-2.25-5-180', 'r2-degraded-l32', 'r2-degraded-r32']) assert.ok(names.includes(want), want);
    for (const start of [500, 1000, 2000, 4000]) for (const s of ['c', 'e']) assert.ok(names.includes(`exit9-${s}-extended-${start}`));
    for (const phase of [0, 300, 500, 800]) assert.ok(names.includes(`outage-8.5s-phase-${phase}`));
    for (const r of rows) {
      assert.ok(r.seeds.length >= 8, r.row);
      assert.ok(['trip', 'no_trip', 'any'].includes(r.expect.ep0) && ['trip', 'no_trip', 'any'].includes(r.expect.ep1), r.row);
    }
    assert.ok(m1Rows.every((r) => r.seeds.length === 32));
  });

  test('(h): the sender trips near 11 s, the earliest close is at least 63 s, the RTO reaches 60 s', () => {
    const h = m1Rows.find((r) => r.row === 'h')!;
    const run = runScenarioV2(h, h.seeds[0]!, true);
    assert.ok(run.breaker.a.firstTripMs! >= 11_000 && run.breaker.a.firstTripMs! < 11_200, String(run.breaker.a.firstTripMs));
    assert.equal(run.closed.a?.why, 'congestion');
    assert.ok(run.closed.a!.atMs >= H_CLOSE_FLOOR_MS && run.closed.a!.atMs < 72_000, String(run.closed.a!.atMs));
    assert.ok(run.maxSenderRtoMs >= 60_000);
    assert.equal(run.breaker.a.congestionCloses, 1);
    assert.ok(run.breaker.a.floorTimeUs >= 59_900_000);
  });
});

describe('positive controls: the expectations can fail', () => {
  test('(h) without a breaker: no trip, so the judge fails it', () => {
    const h = structuredClone(m1Rows.find((r) => r.row === 'h')!);
    h.horizonUs = 80_000_000;
    const v = judgeSeedV2(h, h.seeds[0]!, null, { breaker: false });
    assert.ok(v.violations.some((x) => x.includes('did not trip')));
    assert.ok(v.violations.some((x) => x.includes('no congestion close')));
  });

  test('C-E32 without a breaker never closes, and sends far more than with one', () => {
    const row = byName('c-e32-case1');
    const off = runLink(row, 1, false);
    const on = runLink(row, 1);
    assert.equal(off.breaker[0].trips, 0);
    assert.ok(off.egress[0] > 2 * on.egress[0], `${off.egress[0]} against ${on.egress[0]}`);
  });

  test('the aggregate rule is needed: the duty-cycled rows do not trip by 10 of 15 alone (review P1)', () => {
    for (const name of ['c-e32-duty-9-15-case1', 'c-e32-duty-3-5']) {
      const run = runLink(byName(name), 1, 'no_aggregate');
      assert.equal(run.breaker[0].trips, 0, name);
      assert.ok(runLink(byName(name), 1).breaker[0].firstTripMs! >= 15_000, name);
    }
  });

  test('the spurious-retransmission signal is needed: the late rows do not trip without it (review V1)', () => {
    for (const name of ['c-e32-late-2.5-5-170', 'c-e32-late-2.35-5-150', 'c-e32-late-2.25-5-180']) {
      assert.equal(runLink(byName(name), 1, 'no_spurious').breaker[0].trips, 0, name);
      assert.ok(runLink(byName(name), 1).breaker[0].trips > 0, name);
    }
  });

  test('a no-trip row under heavier loss trips, so the judge fails it', () => {
    const row = byName('r2-degraded-l32');
    row.dir = [
      { ...row.dir[0], smallPpm: 800_000, largePpm: 800_000 },
      { ...row.dir[1], smallPpm: 800_000, largePpm: 800_000 },
    ];
    assert.notDeepEqual(judgeLink(row, 1).violations, []);
  });

  test('the exit 9 judge still fails a sender without the collapse, and a short horizon', () => {
    const c = m1Rows.find((r) => r.row === 'c')!;
    assert.ok(judgeSeedV2(c, c.seeds[0]!, t0RunV2(c), { senderMutant: 'no_collapse' }).violations.some((x) => x.startsWith('collapse')));
    const a = structuredClone(m1Rows.find((r) => r.row === 'a-5ms')!);
    const t0 = t0RunV2(a);
    a.horizonUs = 2_000_000;
    assert.ok(judgeSeedV2(a, a.seeds[0]!, t0).violations.some((x) => x.startsWith('horizon')));
  });
});

/** A clean two-way game link; each test adds its outages. */
function outageRow(horizonS: number): LinkRow {
  const row = byName('r2-degraded-l32');
  row.dir = [
    { smallPpm: 0, largePpm: 0, largeOverBytes: null, duty: null },
    { smallPpm: 0, largePpm: 0, largeOverBytes: null, duty: null },
  ];
  row.rttUs = 100_000;
  row.bulk = [[], []];
  row.horizonUs = horizonS * 1_000_000;
  return row;
}

describe('the breaker: the floor, its exit, its close', () => {
  test('a floor holds one packet per 100 ms, whatever is submitted', () => {
    const row = outageRow(40);
    row.dir = [structuredClone(silentDir), structuredClone(silentDir)];
    const run = runLink(row, 1);
    const trip = run.breaker[0].firstTripMs!;
    assert.ok(trip >= 11_000 && trip < 11_200, String(trip));
    const onFloor = run.sendsMs[0].filter((t) => t > trip + 100);
    assert.ok(onFloor.length > 200);
    for (let i = 1; i < onFloor.length; i++) assert.ok(onFloor[i]! - onFloor[i - 1]! >= 99.999, `${onFloor[i - 1]} then ${onFloor[i]}`);
    assert.ok(onFloor.every((t, i) => i === 0 || t - onFloor[i - 1]! <= 100.001), 'S7 takes precedence: a packet at least every 100 ms');
    assert.ok(run.breaker[0].floorDrops > 0 || run.egress[0] > 0);
  });

  test('an outage just long enough to trip: a hold of 10 s, 3 good intervals, exit, and it stays exited', () => {
    const row = outageRow(40);
    row.blackout = { startUs: 1_000_000, durationUs: 10_500_000 };
    const run = runLink(row, 1);
    const b = run.breaker[0];
    assert.equal(b.trips, 1);
    assert.equal(b.exits, 1);
    assert.equal(b.onFloor, false);
    assert.equal(run.closedAtMs[0], null);
    assert.ok(b.floorTimeUs >= 10_000_000 && b.floorTimeUs < 20_000_000, String(b.floorTimeUs));
  });

  test('re-trip rows (M2-E7): the window slides across the floor, so a healed 25 s outage takes a second trip and no close', () => {
    const row = byName('retrip-outage-25s');
    const b = runLink(row, 1).breaker[0];
    assert.equal(b.trips, 2);
    assert.equal(b.congestionCloses, 0);
  });

  test('re-trip rows (M2-E7): a peer timing its losses is closed at its third trip, under the bound the reset gave away', () => {
    const row = byName('retrip-duty-10-20-late-170');
    const run = runLink(row, 1);
    assert.equal(run.breaker[0].trips, 3);
    assert.notEqual(run.closedAtMs[0], null);
    assert.ok(run.closedAtMs[0]! < 70_000, String(run.closedAtMs[0]));
    assert.ok(run.egress[0] < 6_000_000, `${run.egress[0]} bytes before the close`);
  });

  test('re-trips within 60 s double the hold; the third trip closes, the count never reset', () => {
    const row = outageRow(120);
    const dark: [number, number][] = [[1, 15], [32, 47], [75, 90]];
    row.blackouts = dark.map(([a, b]) => ({ startUs: a * 1_000_000, durationUs: (b - a) * 1_000_000 }));
    const run = runLink(row, 1);
    const b = run.breaker[0];
    assert.equal(b.trips, 3, JSON.stringify(b));
    assert.equal(b.congestionCloses, 1);
    assert.notEqual(run.closedAtMs[0], null);
  });

  test('60 s of continuous floor closes at the 60 s mark, measured from the trip', () => {
    const row = outageRow(90);
    row.dir = [structuredClone(silentDir), structuredClone(silentDir)];
    const run = runLink(row, 1);
    const closed = run.closedAtMs[0]!;
    const trip = run.breaker[0].firstTripMs!;
    assert.ok(closed >= trip + 60_000 && closed < trip + 60_200, `${trip} then ${closed}`);
    assert.equal(run.breaker[0].exits, 0);
  });

  test('the floor is newest-wins; off it the queue refuses, as C6 says', () => {
    const core = new ReliableCoreV2({ sendWindow: 16, receiveWindow: 1024, unreliableQueueBytes: 20 }, { sent: 0, remote: 0 });
    core.sendUnreliable(new Uint8Array(9));
    core.sendUnreliable(new Uint8Array(9));
    assert.throws(() => core.sendUnreliable(new Uint8Array(9)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
    core.newestWins = true;
    core.sendUnreliable(new Uint8Array(9));
    assert.equal(core.stats.floorDrops, 1);
    assert.equal(core.stats.unreliableQueuedBytes, 20);
    assert.deepEqual([...core.queuedUnreliable()].map(([t]) => t), [1, 2]);
    assert.throws(() => core.sendUnreliable(new Uint8Array(20)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
  });

  test('the base RTO is never backed off; 1 s before a sample, at least 200 ms, at most 60 s', () => {
    const stat = (rttSamples: number, rttMs: number, rttVarMs: number): Parameters<typeof baseRtoMs>[0] => ({ rtoMs: 999_999, rttSamples, timeouts: 9, rttMs, rttVarMs, loss: 0, inFlight: 0, collapsed: false });
    assert.equal(baseRtoMs(stat(0, 0, 0)), 1000);
    assert.equal(baseRtoMs(stat(1, 10, 1)), 200);
    assert.equal(baseRtoMs(stat(1, 300, 25)), 400);
    assert.equal(baseRtoMs(stat(1, 100_000, 0)), 60_000);
  });

  test('an endpoint reports its floor to the model layer', () => {
    const e = new ReliableEndpointV2({ now: 0, config: { sendWindow: 1024, receiveWindow: 16 }, start: { sent: 0, remote: 0 }, receiver: 'server', flushIntervalMs: 16 });
    assert.equal(e.onFloor, false);
    assert.equal(e.stats.breaker?.trips, 0);
    for (let t = 0; t <= 13_000; t += 50) e.pollPacket(t);
    assert.equal(e.onFloor, true);
  });
});
