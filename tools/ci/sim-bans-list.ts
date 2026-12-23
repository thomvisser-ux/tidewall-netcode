// The ban list of one model crate's clippy.toml, for tools/ci/sim-bans-canary.sh, read by the
// same TOML parser as item sim-bans in tools/check-settings.ts, so the canary plants exactly
// what the checker reads (M2-WP1 review, finding G: the canary's own awk skipped a ban written
// on the `disallowed-types = [` line).
//
//   node tools/ci/sim-bans-list.ts <clippy.toml>
//
// Prints one line per entry, `<type|method> <path> <resolve|invalid>` (`invalid` for an entry
// marked allow-invalid = true), and exits 1 when either array is missing or an entry has no path.

import { readFileSync } from 'node:fs';
import { clippyBans } from '../check-settings.ts';

const file = process.argv[2];
if (file === undefined || process.argv.length !== 3) {
  console.error('usage: node tools/ci/sim-bans-list.ts <clippy.toml>');
  process.exit(2);
}
const text = readFileSync(file, 'utf8');
let failed = false;
for (const [kind, key] of [['type', 'disallowed-types'], ['method', 'disallowed-methods']] as const) {
  const bans = clippyBans(text, key);
  if (bans === undefined) {
    console.error(`sim-bans-list: ${file} has no ${key} array`);
    failed = true;
    continue;
  }
  for (const b of bans) {
    if (b.path === '') {
      console.error(`sim-bans-list: ${file}: a ${key} entry with no path`);
      failed = true;
    } else console.log(`${kind} ${b.path} ${b.allowInvalid ? 'invalid' : 'resolve'}`);
  }
}
process.exit(failed ? 1 : 0);
