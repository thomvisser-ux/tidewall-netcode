import { checkRow, loadRows } from './sim.ts';
import { judgeSeedV2, t0RunV2, type SeedVerdictV2 } from './sim-v2.ts';
import { judgeLink, linkRows } from './link-v2.ts';

/**
 * Exit 9 under v2 on the TS side (C6v2; PLAN X5b): every row of docs/m2/c6v2-scenarios.json on all
 * its seeds, with the breaker. Prints one line per row and exits 1 if any seed of any row fails.
 * Usage: pnpm run test:exit9v2 [-- <row> ...]
 */

const only = process.argv.slice(2);
const want = (name: string): boolean => only.length === 0 || only.includes(name);
let failed = 0;
let printed = 0;
console.log('row                        | seeds failing | worst bad of 15 | detail | wall');
for (const row of loadRows()) {
  if (!want(row.row)) continue;
  const started = performance.now();
  const definitionErrors = checkRow(row);
  if (definitionErrors.length > 0) {
    console.log(`${row.row.padEnd(26)} | the row breaks C6's scenario definitions: ${definitionErrors.join('; ')}`);
    failed += row.seeds.length;
    continue;
  }
  const t0 = t0RunV2(row);
  const verdicts: SeedVerdictV2[] = row.seeds.map((seed) => judgeSeedV2(row, seed, t0));
  const bad = verdicts.filter((v) => v.violations.length > 0);
  const worstBad = Math.max(...verdicts.map((v) => v.worstBadOf15));
  const closes = verdicts.flatMap((v) => (v.closeMs === null ? [] : [v.closeMs]));
  const detail = closes.length > 0 ? `earliest congestion close ${(Math.min(...closes) / 1000).toFixed(1)} s` : `worst bytes ${Math.max(...verdicts.map((v) => v.bytesRatio)).toFixed(3)}`;
  console.log(`${row.row.padEnd(26)} | ${String(bad.length).padStart(2)} / ${row.seeds.length}       | ${String(worstBad).padStart(15)} | ${detail} | ${((performance.now() - started) / 1000).toFixed(1)} s`);
  for (const v of bad.slice(0, 3)) console.log(`         seed ${v.seed}: ${v.violations.slice(0, 3).join('; ')}`);
  failed += bad.length;
  printed++;
}
for (const row of linkRows()) {
  if (!want(row.row)) continue;
  const started = performance.now();
  const results = row.seeds.map((seed) => ({ seed, ...judgeLink(row, seed) }));
  const bad = results.filter((r) => r.violations.length > 0);
  const worstBad = Math.max(...results.map((r) => Math.max(r.outcome.breaker[0].worstBadOf15, r.outcome.breaker[1].worstBadOf15)));
  const worstAggregate = Math.max(...results.map((r) => Math.max(r.outcome.breaker[0].worstAggregatePpm, r.outcome.breaker[1].worstAggregatePpm)));
  const trips = results.flatMap((r) => (r.outcome.breaker[0].firstTripMs === null ? [] : [r.outcome.breaker[0].firstTripMs]));
  const detail = `aggregate ${(worstAggregate / 10_000).toFixed(0)}%${trips.length > 0 ? `, ep0 trips ${trips.length} at ${(Math.min(...trips) / 1000).toFixed(1)}..${(Math.max(...trips) / 1000).toFixed(1)} s` : ''}`;
  console.log(`${row.row.padEnd(26)} | ${String(bad.length).padStart(2)} / ${row.seeds.length}       | ${String(worstBad).padStart(15)} | ${detail} | ${((performance.now() - started) / 1000).toFixed(1)} s`);
  for (const r of bad.slice(0, 3)) console.log(`         seed ${r.seed}: ${r.violations.slice(0, 3).join('; ')}`);
  failed += bad.length;
  printed++;
}
if (only.length === 0 && printed === 0) failed++;
if (failed > 0) {
  console.log(`FAIL: ${failed} seed(s) failed`);
  process.exitCode = 1;
} else console.log('PASS');
