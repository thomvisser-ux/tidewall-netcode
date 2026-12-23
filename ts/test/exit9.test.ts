import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { checkRow, judgeSeed, loadRows, relativeBoundMs, runScenario, t0Run, type Row } from './exit9/sim.ts';

/**
 * SPEC M1 exit 9 on the TS reliable endpoints, the fast subset (CONTRACTS C6): every row of
 * docs/m1/c6-scenarios.json on its first seed, run twice, against its acceptance bounds, trace
 * predicates and the determinism rule. `pnpm run test:exit9` runs all 32 seeds of every row.
 */

const rows = loadRows();

describe('M1 exit 9, fast subset (one seed per row)', () => {
  for (const row of rows) {
    test(`row ${row.row}`, () => {
      assert.deepEqual(checkRow(row), [], 'the row breaks the scenario definitions');
      const v = judgeSeed(row, row.seeds[0]!, t0Run(row));
      assert.deepEqual(v.violations, []);
    });
  }

  test('the parameter file holds every C6 scenario, each with 32 seeds', () => {
    assert.deepEqual([...new Set(rows.map((r) => r.scenario))].sort(), ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']);
    assert.ok(rows.every((r) => r.seeds.length === 32));
  });

  test('positive controls: the judge fails a horizon too short, and a black-holed transfer', () => {
    const a = rows.find((r) => r.row === 'a-5ms')!;
    const short: Row = { ...a, horizonUs: 2_000_000 };
    assert.ok(judgeSeed(short, a.seeds[0]!, t0Run(a)).violations.some((v) => v.startsWith('horizon')), 'an undelivered message passed');
    // A 100% loss sender-to-receiver direction must leave every message undelivered, and the judge must say so.
    const dead: Row = { ...a, horizonUs: 3_000_000, impairments: { ...a.impairments, senderToReceiver: { ...a.impairments.senderToReceiver, lossPpm: 1_000_000 } } };
    const run = runScenario(dead, a.seeds[0]!, true);
    assert.ok(run.delivered.every((d) => d === null));
    assert.ok(judgeSeed(dead, a.seeds[0]!, t0Run(a)).violations.length > 0);
  });

  test('positive control: a sender without the timeout collapse fails the C-E8 predicate (row c)', () => {
    const c = rows.find((r) => r.row === 'c')!;
    const v = judgeSeed(c, c.seeds[0]!, t0Run(c), 'no_collapse');
    assert.ok(v.violations.some((x) => x.startsWith('collapse')), `no collapse violation: ${v.violations.join('; ')}`);
  });

  test('the relative bound is 2 × T₀ + the outage (from the start until it lifts) + one RTT + 4 s (C-E2, C-E9)', () => {
    const e = rows.find((r) => r.row === 'e')!; // RTT 500 ms
    assert.equal(relativeBoundMs(e, 250, 4500), 2 * 250 + 4500 + 500 + 4000);
    assert.equal(relativeBoundMs(rows.find((r) => r.row === 'a-5ms')!, 1000, 0), 2000 + 500 + 4000);
  });

  test('positive controls: a corrupted, duplicated or intra-message-swapped delivery fails the judge (C1)', () => {
    const b = rows.find((r) => r.row === 'b-33ms')!; // three messages, the largest of 226 fragments
    for (const mutant of ['corrupt', 'duplicate', 'swap'] as const) {
      const run = runScenario(b, b.seeds[0]!, true, undefined, mutant);
      assert.ok(run.violations.some((v) => v.startsWith('delivery')), `${mutant}: ${run.violations.join('; ') || 'no violation'}`);
    }
    assert.deepEqual(runScenario(b, b.seeds[0]!, true).violations, []);
  });

  test('every row meets the scenario definitions C6 fixes; a mutated row fails the check (C2, C-E8)', () => {
    for (const row of rows) assert.deepEqual(checkRow(row), [], row.row);
    const by = (id: string): Row => structuredClone(rows.find((r) => r.row === id)!);
    const mutants: [string, Row][] = [];
    const a = by('a-5ms');
    a.rttUs = 400_000;
    mutants.push(['(a) RTT', a]);
    const b = by('b-33ms');
    b.impairments.receiverToSender.lossPpm = 1;
    mutants.push(['(b) impairment', b]);
    const c = by('c');
    c.blackout = { durationUs: 2_000_000, startFragment: 300 };
    mutants.push(['(c) blackout', c]);
    const d = by('d');
    d.messages = [1_000_000];
    mutants.push(['(d) total', d]);
    const e = by('e');
    e.impairments.senderToReceiver.reorder.ppm = 50_000;
    mutants.push(['(e) C10 values', e]);
    const f = by('f');
    f.sender.config.sendHistory = 256;
    mutants.push(['(f) history', f]);
    const g = by('g');
    g.messages = [1_048_576];
    mutants.push(['(g) total', g]);
    const h = by('h');
    h.receiver.flushIntervalUs = 50_000;
    mutants.push(['(h) flush', h]);
    const q = by('a-33ms');
    q.sender.config.reliableQueueBytes = 1_048_576; // below the submitted bytes plus the message count
    mutants.push(['queue bound', q]);
    for (const [name, row] of mutants) assert.notDeepEqual(checkRow(row), [], `control ${name} passed the check`);
    const missing = by('a-5ms') as unknown as Record<string, unknown>;
    delete missing['rttUs'];
    assert.notDeepEqual(checkRow(missing as unknown as Row), [], 'a missing field passed');
  });
});
