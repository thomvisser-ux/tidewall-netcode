import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { lockstepCommitV2Records, lockstepResyncV2Records } from '../../src/conformance/gen/categories/lockstep-traces-v2.ts';

// Each file by its own URL, so the mutant lane's closure (test/lane-paths.ts) names both as data.
const COMMIT = new URL('../../../vectors/v2/lockstep_commit_v2.jsonl', import.meta.url);
const RESYNC = new URL('../../../vectors/v2/lockstep_resync_v2.jsonl', import.meta.url);

test('the committed lockstep traces are what TS generates (M2-WP15 Done 1; C8v2 lcm2-, lrs2-)', () => {
  for (const [file, set] of [[COMMIT, lockstepCommitV2Records()], [RESYNC, lockstepResyncV2Records()]] as const) {
    assert.equal(readFileSync(file, 'utf8').replaceAll('\r\n', '\n'), set.text(), file.pathname);
  }
});
