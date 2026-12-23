import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { closure, dataInClosure, laneData, lanePaths, laneRoots, readFromRepo, testListing, v2TestsOnDisk } from './lane-paths.ts';

/**
 * W12-R3-7: the mutant lane costs over 2 hours a firing, so its workflow's paths are exactly what it
 * depends on: a file it can reach and the filter misses goes unswept, and a file the filter names that it
 * cannot reach fires it for nothing. A change to either list fails here, naming the difference.
 */

function workflowPaths(text: string): string[] {
  const block = /pull_request:\n\s+paths:\n((?:\s+- "[^"]+"\n)+)/.exec(text);
  assert.ok(block !== null, 'the workflow has a pull_request paths block');
  return [...block[1]!.matchAll(/- "([^"]+)"/g)].map((m) => m[1]!);
}

const workflow = readFileSync(new URL('../../.github/workflows/v2-mutants.yml', import.meta.url), 'utf8');

test('the workflow’s paths are exactly the lane’s closure', () => {
  const want = lanePaths();
  const have = workflowPaths(workflow);
  assert.ok(want.length > 80, `${want.length} paths`);
  assert.deepEqual(have.filter((p) => !want.includes(p)), [], 'a path the lane does not depend on: it fires the lane for nothing');
  assert.deepEqual(want.filter((p) => !have.includes(p)), [], 'a file the lane depends on: a change to it would not fire the lane');
  for (const p of have) if (!p.includes('*')) assert.notEqual(readFromRepo(p), null, `${p} matches nothing`);
  assert.ok(have.filter((p) => p.includes('*')).length === 1, 'only the lane’s own files are named by a glob');
});

test('the workflow runs on a pull request or on demand, never on a schedule or a push', () => {
  assert.match(workflow, /^on:\n {2}workflow_dispatch:\n {2}pull_request:\n/m);
  assert.doesNotMatch(workflow, /^\s*(schedule|push):/m);
});

test('the walk follows imports, re-exports and URLs, and reports what is missing', () => {
  const files: Record<string, string> = {
    'ts/a.ts': "import { x } from './b.ts';\nexport * from '../ts/c.ts';\nconst d = new URL('./d.json', import.meta.url);",
    'ts/b.ts': "import type { Y } from './e.ts';\nimport { z } from 'node:fs';",
    'ts/c.ts': "const m = await import('./f.ts');",
    'ts/d.json': '{}',
    'ts/e.ts': '',
    'ts/f.ts': "import './gone.ts';",
    'ts/unreached.ts': '',
  };
  const { files: found, missing } = closure(['ts/a.ts'], (p) => files[p] ?? null);
  assert.deepEqual(found, ['ts/a.ts', 'ts/b.ts', 'ts/c.ts', 'ts/d.json', 'ts/e.ts', 'ts/f.ts']);
  assert.deepEqual(missing, ['ts/gone.ts']);
});

test('the plants: a new import, a dropped import, and a lane list that moved are each noticed', () => {
  const lane = readFromRepo('tools/ci/v2-mutants.ts')!;
  const base = lanePaths();
  const withImport = (path: string, source: string) => (p: string): string | null => (p === path ? source : p === 'ts/src/net/zz-new.ts' ? '' : readFromRepo(p));
  const breaker = readFromRepo('ts/src/net/breaker.ts')!;
  const planted = lanePaths(withImport('ts/src/net/breaker.ts', `import { q } from './zz-new.ts';\n${breaker}`));
  assert.deepEqual(planted.filter((p) => !base.includes(p)), ['ts/src/net/zz-new.ts'], 'a new import joins the closure');
  assert.throws(() => laneRoots(lane.replace('const MODULES', 'const OTHER'), []), /lists have moved/);
  assert.throws(() => lanePaths((p) => (p === 'ts/src/net/breaker.ts' ? "import './zz-gone.ts';" : readFromRepo(p))), /do not exist/);
  assert.ok(laneRoots(lane, []).includes('ts/src/net/breaker.ts') && laneRoots(lane, []).includes('ts/test/v2/breaker.test.ts'));
});

/**
 * A v2 test in no module's list never runs against a mutant, so what it would kill reads as a survivor:
 * M2-WP26's full lane reported 57 false survivors from one such file. Every test/v2 test is listed, or
 * excluded in NOT_RUN with its reason.
 */
const LANE = readFromRepo('tools/ci/v2-mutants.ts')!;
const ON_DISK = v2TestsOnDisk();
const AGREE = { unlisted: [], gone: [], both: [], unreasoned: [] };

test('every test/v2 test runs against the mutants, or NOT_RUN says why not', () => {
  assert.ok(ON_DISK.length >= 30, `${ON_DISK.length} test files read`);
  assert.ok(ON_DISK.includes('test/v2/loss-recovery.test.ts') && ON_DISK.includes('test/v2/rule-table.test.ts'), 'the walk reads the files it must');
  assert.deepEqual(testListing(LANE, ON_DISK), AGREE);
});

test('the controls: an unlisted test, a dropped exclusion or list entry, and a bad exclusion each fail', () => {
  // A new file on disk, in no list.
  assert.deepEqual(testListing(LANE, [...ON_DISK, 'test/v2/zz-new.test.ts']), { ...AGREE, unlisted: ['test/v2/zz-new.test.ts'] });
  // The walk reads a subdirectory, and only test files.
  const dir = mkdtempSync(join(tmpdir(), 'lane-paths-'));
  try {
    mkdirSync(join(dir, 'sub'));
    for (const f of ['a.test.ts', 'helper.ts', 'sub/b.test.ts']) writeFileSync(join(dir, f), '');
    assert.deepEqual(v2TestsOnDisk(dir), ['test/v2/a.test.ts', 'test/v2/sub/b.test.ts']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  // NOT_RUN's entry removed.
  const noExclusion = LANE.replace(/^\s*'test\/v2\/rule-table\.test\.ts': .*\n/m, '');
  assert.notEqual(noExclusion, LANE, 'the plant changed the source');
  assert.deepEqual(testListing(noExclusion, ON_DISK), { ...AGREE, unlisted: ['test/v2/rule-table.test.ts'] });
  // A MODULES entry removed: the case WP26 hit, loss-recovery named nowhere.
  const noList = LANE.replace("'test/v2/loss-recovery.test.ts', ", '');
  assert.notEqual(noList, LANE, 'the plant changed the source');
  assert.deepEqual(testListing(noList, ON_DISK), { ...AGREE, unlisted: ['test/v2/loss-recovery.test.ts'] });
  // Named only in OUTSIDE_MODULES is not listed: the sweep counts MODULES alone.
  const outsideOnly = LANE.replace(/'test\/v2\/wipes\.test\.ts', /g, '').replace("const OUTSIDE_MODULES = [", "const OUTSIDE_MODULES = ['test/v2/wipes.test.ts', ");
  assert.ok(/const OUTSIDE_MODULES = \['test\/v2\/wipes\.test\.ts', /.test(outsideOnly) && !/const MODULES[^]*'test\/v2\/wipes\.test\.ts'[^]*const FLIPS/.test(outsideOnly), 'the plant moved wipes to OUTSIDE_MODULES alone');
  assert.deepEqual(testListing(outsideOnly, ON_DISK), { ...AGREE, unlisted: ['test/v2/wipes.test.ts'] });
  // An exclusion for a file that is gone, one for a listed file, and one with no reason.
  const planted = (line: string): string => LANE.replace('const NOT_RUN: Record<string, string> = {\n', `const NOT_RUN: Record<string, string> = {\n${line}\n`);
  assert.deepEqual(testListing(planted("  'test/v2/zz-gone.test.ts': 'a reason',"), ON_DISK), { ...AGREE, gone: ['test/v2/zz-gone.test.ts'] });
  assert.deepEqual(testListing(planted("  'test/v2/conn.test.ts': 'a reason',"), ON_DISK), { ...AGREE, both: ['test/v2/conn.test.ts'] });
  assert.deepEqual(testListing(planted("  'test/v2/zz-new.test.ts': ' ',"), [...ON_DISK, 'test/v2/zz-new.test.ts']), { ...AGREE, unreasoned: ['test/v2/zz-new.test.ts'] });
  assert.deepEqual(testListing(planted("  'test/v2/zz-new.test.ts': REASON,"), [...ON_DISK, 'test/v2/zz-new.test.ts']), { ...AGREE, unreasoned: ['test/v2/zz-new.test.ts'] });
  // A list that moved is refused, not read as empty.
  assert.throws(() => testListing(LANE.replace('const NOT_RUN', 'const OTHER'), ON_DISK), /NOT_RUN has moved/);
});

test('the sweep’s private copy takes every file its closure reaches outside ts/', () => {
  const data = laneData(LANE);
  assert.ok(data.length >= 5, `${data.length} DATA entries read`);
  assert.deepEqual(data, dataInClosure(lanePaths()));
  // The control: a lane test that starts reading a new file outside ts/ joins the closure, and DATA is then short.
  const trace = readFromRepo('ts/test/v2/floor-trace.test.ts')!;
  const planted = lanePaths((p) => (p === 'ts/test/v2/floor-trace.test.ts' ? `${trace}\nconst zz = new URL('../../../crates/zz-new.txt', import.meta.url);\n` : p === 'crates/zz-new.txt' ? '' : readFromRepo(p)));
  assert.deepEqual(dataInClosure(planted).filter((p) => !data.includes(p)), ['crates/zz-new.txt']);
  assert.throws(() => laneData(LANE.replace('const DATA = [', 'const OTHER = [')), /DATA has moved/);
});
