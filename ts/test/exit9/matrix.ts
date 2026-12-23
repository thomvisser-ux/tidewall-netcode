import { checkRow, judgeSeed, loadRows, t0Run, type SeedVerdict } from './sim.ts';

/**
 * The full M1 exit 9 matrix on the TS reliable endpoints: every row of docs/m1/c6-scenarios.json,
 * every one of its 32 seeds, each run twice. Prints one line per row and exits 1 if any seed of any
 * row fails. Usage: pnpm run test:exit9 [-- <row> ...]
 */

const only = process.argv.slice(2);
let failed = 0;
console.log('row      | seeds failing | worst delivery vs bound (ms)       | worst bytes ratio | wall');
for (const row of loadRows()) {
  if (only.length > 0 && !only.includes(row.row)) continue;
  const started = performance.now();
  const definitionErrors = checkRow(row);
  if (definitionErrors.length > 0) {
    console.log(`${row.row.padEnd(8)} | the row breaks C6's scenario definitions: ${definitionErrors.join('; ')}`);
    failed += row.seeds.length;
    continue;
  }
  const t0 = t0Run(row);
  const verdicts: SeedVerdict[] = row.seeds.map((seed) => judgeSeed(row, seed, t0));
  const bad = verdicts.filter((v) => v.violations.length > 0);
  const worst = verdicts.reduce((w, v) => (v.worstDelivery.ms / v.worstDelivery.boundMs > w.worstDelivery.ms / w.worstDelivery.boundMs ? v : w));
  const bytes = Math.max(...verdicts.map((v) => v.bytesRatio));
  const wall = ((performance.now() - started) / 1000).toFixed(1);
  console.log(
    `${row.row.padEnd(8)} | ${String(bad.length).padStart(2)} / ${row.seeds.length}       | ${worst.worstDelivery.ms.toFixed(0).padStart(9)} vs ${worst.worstDelivery.boundMs.toFixed(0).padStart(9)} (seed ${String(worst.seed).padStart(10)}) | ${bytes.toFixed(3).padStart(17)} | ${wall} s`,
  );
  for (const v of bad.slice(0, 3)) console.log(`         seed ${v.seed}: ${v.violations.slice(0, 3).join('; ')}`);
  failed += bad.length;
}
if (failed > 0) {
  console.log(`FAIL: ${failed} seed(s) failed`);
  process.exitCode = 1;
} else console.log('PASS');
