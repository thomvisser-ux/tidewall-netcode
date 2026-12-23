// The v2 mutant sweep's flake decisions (tools/ci/v2-mutants-recheck.ts), and its reporter
// (tools/ci/v2-mutants-reporter.ts) run through the real `node --test`: what a failing run names,
// which files a together-pass failure rechecks alone, and decide(), each arm of the flake rule. The
// sweep's own flake plant drives three arms end to end; the others are held here.
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { FAIL_LINE, type Failed, type Hit, type Runners, decide, failuresOf, recheckSet } from './v2-mutants-recheck.ts';

const reporter = pathToFileURL(fileURLToPath(new URL('./v2-mutants-reporter.ts', import.meta.url))).href;
const line = (o: unknown): string => `${FAIL_LINE}${JSON.stringify(o)}`;
const REST = ['test/v2/a.test.ts', 'test/v2/b.test.ts', 'test/v2/c.test.ts'];

test('a failure line is matched to the run by its path suffix, any case or slash', () => {
  const out = [line({ file: 'C:\\Users\\X\\AppData\\Local\\Temp\\v2-mutants-1\\ts\\test\\v2\\B.test.ts', test: 'it fails', leaf: true }), 'other output', line({ file: '/tmp/v2-mutants-2/ts/test/v2/a.test.ts', test: 'a', leaf: true })].join('\n');
  assert.deepEqual(failuresOf(out, REST), { failures: [{ file: 'test/v2/b.test.ts', test: 'it fails' }, { file: 'test/v2/a.test.ts', test: 'a' }], unmatched: 0 });
});

test('a path that is the file itself matches, and a longer name that only ends the same does not', () => {
  const out = [line({ file: 'test/v2/a.test.ts', test: 'x', leaf: true }), line({ file: '/w/ts/test/v2/xa.test.ts', test: 'y', leaf: true })].join('\n');
  assert.deepEqual(failuresOf(out, ['test/v2/a.test.ts']), { failures: [{ file: 'test/v2/a.test.ts', test: 'x' }], unmatched: 1 });
});

test('a file is named once, with its first leaf failure: a suite that failed by its subtests names no test', () => {
  const out = [line({ file: '/w/ts/test/v2/c.test.ts', test: 'suite', leaf: false }), line({ file: '/w/ts/test/v2/c.test.ts', test: 'inner', leaf: true }), line({ file: '/w/ts/test/v2/c.test.ts', test: 'later', leaf: true })].join('\n');
  assert.deepEqual(failuresOf(out, REST).failures, [{ file: 'test/v2/c.test.ts', test: 'inner' }]);
});

test('a line that names no file of the run, or does not parse, is counted and never dropped', () => {
  const out = [line({ file: '/w/ts/test/helper.ts', test: 'from a helper', leaf: true }), line({ file: null, test: 'no file', leaf: true }), `${FAIL_LINE}{"file":"/w/ts/te`, line({ file: '/w/ts/test/v2/a.test.ts', test: 'a', leaf: true })].join('\n');
  assert.deepEqual(failuresOf(out, REST), { failures: [{ file: 'test/v2/a.test.ts', test: 'a' }], unmatched: 3 });
});

const failed = (death: Failed['death'], files: string[], unmatched = 0): Failed => ({ death, failures: files.map((file) => ({ file, test: null })), unmatched });

test('the recheck: the named files when every failure was named', () => {
  assert.deepEqual(recheckSet(failed('assertion', ['test/v2/b.test.ts']), REST), { files: ['test/v2/b.test.ts'], wide: null });
});

test('the recheck: every file of the pass after a timeout, named files or not', () => {
  assert.deepEqual(recheckSet(failed('timeout', ['test/v2/b.test.ts']), REST), { files: REST, wide: 'timeout' });
  assert.deepEqual(recheckSet(failed('timeout', []), REST), { files: REST, wide: 'timeout' });
});

test('the recheck: every file of the pass when no file, or not every failure, was named', () => {
  assert.deepEqual(recheckSet(failed('assertion', []), REST), { files: REST, wide: 'unnamed' });
  assert.deepEqual(recheckSet(failed('assertion', ['test/v2/b.test.ts'], 1), REST), { files: REST, wide: 'unnamed' });
});

// The real reporter, through the real runner, two files at a time as the together pass runs them.
test('the reporter names each failing file and its first failing test, a file that dies outside a test, and nothing that passed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'v2-mutants-recheck-'));
  try {
    mkdirSync(join(dir, 'test/v2'), { recursive: true });
    const files: Record<string, string> = {
      'test/v2/pass.test.ts': "import { test } from 'node:test';\ntest('passes', () => {});\n",
      'test/v2/nested.test.ts': "import { describe, test } from 'node:test';\ndescribe('suite', () => { test('inner fails', () => { throw new Error('x'); }); });\n",
      'test/v2/dies.test.ts': "throw new Error('the import dies');\n",
      'test/v2/exits.test.ts': "import { test } from 'node:test';\ntest('exits', () => { process.exit(3); });\n",
    };
    for (const [f, src] of Object.entries(files)) writeFileSync(join(dir, f), src);
    const names = Object.keys(files);
    // Under an outer `node --test`, NODE_TEST_CONTEXT would make this runner report to it instead.
    const env = { ...process.env };
    delete env['NODE_TEST_CONTEXT'];
    const r = spawnSync(process.execPath, ['--test', '--test-concurrency=2', `--test-reporter=${reporter}`, ...names], { cwd: dir, encoding: 'utf8', timeout: 60_000, env });
    assert.equal(r.status, 1);
    const seen = failuresOf(r.stdout, names);
    assert.equal(seen.unmatched, 0);
    assert.deepEqual(
      seen.failures.map((f) => f.file).sort(),
      ['test/v2/dies.test.ts', 'test/v2/exits.test.ts', 'test/v2/nested.test.ts'],
    );
    assert.equal(seen.failures.find((f) => f.file === 'test/v2/nested.test.ts')?.test, 'inner fails');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// decide(), the flake rule, against scripted runners: each arm, and each call it makes.
interface Script {
  alone: (Hit | null)[];
  together: (Failed | null)[];
}
function scripted(s: Script): { runners: Runners; calls: string[] } {
  const calls: string[] = [];
  let clock = 0;
  return {
    calls,
    runners: {
      alone(files) {
        calls.push(`alone ${files.join(',')}`);
        assert.ok(s.alone.length > 0, `an unscripted alone run of ${files.join(',')}`);
        return s.alone.shift()!;
      },
      together(files) {
        calls.push(`together ${files.join(',')}`);
        assert.ok(s.together.length > 0, `an unscripted together run of ${files.join(',')}`);
        return s.together.shift()!;
      },
      now: () => (clock += 10),
    },
  };
}
const FIRST = ['test/v2/f1.test.ts', 'test/v2/f2.test.ts', 'test/v2/f3.test.ts'];
const hit = (file: string, death: Hit['death'] = 'assertion'): Hit => ({ file, test: `in ${file}`, death, ms: 5 });

test('decide: a first-pass failure kills an unannotated mutant at once, unchecked, and counts toward first_kill_wall', () => {
  const { runners, calls } = scripted({ alone: [hit('test/v2/f2.test.ts')], together: [] });
  const d = decide(FIRST, REST, false, runners);
  assert.deepEqual(d.killer, { ...hit('test/v2/f2.test.ts'), pass: 'first', confirmed: 'unchecked' });
  assert.deepEqual([d.rechecked, d.firstKillMs, d.flakes.length], [0, 5, 0]);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`]);
});

test('decide: a first-pass failure of an annotated id that repeats alone kills, and is not counted toward first_kill_wall', () => {
  const { runners, calls } = scripted({ alone: [hit('test/v2/f2.test.ts'), hit('test/v2/f2.test.ts')], together: [] });
  const d = decide(FIRST, REST, true, runners);
  assert.deepEqual([d.killer?.pass, d.killer?.confirmed, d.killer?.file, d.rechecked, d.firstKillMs], ['first', 'alone', 'test/v2/f2.test.ts', 1, 0]);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`, 'alone test/v2/f2.test.ts']);
});

test('decide: an annotated first-pass flake goes on from the next file, and a later first-choice file can still kill', () => {
  const { runners, calls } = scripted({ alone: [hit('test/v2/f1.test.ts'), null, hit('test/v2/f3.test.ts'), hit('test/v2/f3.test.ts')], together: [] });
  const d = decide(FIRST, REST, true, runners);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`, 'alone test/v2/f1.test.ts', 'alone test/v2/f2.test.ts,test/v2/f3.test.ts', 'alone test/v2/f3.test.ts']);
  assert.deepEqual([d.killer?.file, d.killer?.pass, d.killer?.confirmed, d.flakes.length, d.rechecked], ['test/v2/f3.test.ts', 'first', 'alone', 1, 2]);
  assert.deepEqual(d.flakes[0], { pass: 'first', failed: { death: 'assertion', failures: [{ file: 'test/v2/f1.test.ts', test: 'in test/v2/f1.test.ts' }], unmatched: 0 } });
});

test('decide: an annotated first-pass flake on the last file, then a clean together pass, is a survivor with one flake', () => {
  const { runners, calls } = scripted({ alone: [hit('test/v2/f3.test.ts'), null], together: [null] });
  const d = decide(FIRST, REST, true, runners);
  assert.equal(d.killer, null);
  assert.equal(d.flakes.length, 1);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`, 'alone test/v2/f3.test.ts', `together ${REST.join(',')}`]);
});

test('decide: a file listed twice cannot send the first pass back to it', () => {
  const twice = ['test/v2/f1.test.ts', 'test/v2/f2.test.ts', 'test/v2/f1.test.ts'];
  // A flake on f2, then one on the second f1: the pass must end there, not step back to f2.
  const { runners, calls } = scripted({ alone: [hit('test/v2/f2.test.ts'), null, hit('test/v2/f1.test.ts'), null], together: [null] });
  const d = decide(twice, REST, true, runners);
  assert.equal(d.killer, null);
  assert.equal(d.flakes.length, 2);
  assert.deepEqual(calls, [`alone ${twice.join(',')}`, 'alone test/v2/f2.test.ts', 'alone test/v2/f1.test.ts', 'alone test/v2/f1.test.ts', `together ${REST.join(',')}`]);
});

test('decide: a together-pass failure whose named file fails again alone kills, confirmed alone', () => {
  const { runners, calls } = scripted({ alone: [null, hit('test/v2/b.test.ts')], together: [failed('assertion', ['test/v2/b.test.ts'])] });
  const d = decide(FIRST, REST, false, runners);
  assert.deepEqual([d.killer?.file, d.killer?.pass, d.killer?.confirmed, d.rechecked, d.unnamed], ['test/v2/b.test.ts', 'together', 'alone', 1, 0]);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`, `together ${REST.join(',')}`, 'alone test/v2/b.test.ts']);
});

test('decide: a together-pass failure that passes alone and together again is a flake, not a kill', () => {
  const once = failed('assertion', ['test/v2/b.test.ts']);
  const { runners, calls } = scripted({ alone: [null, null], together: [once, null] });
  const d = decide(FIRST, REST, false, runners);
  assert.equal(d.killer, null);
  assert.deepEqual(d.flakes, [{ pass: 'together', failed: once }]);
  assert.deepEqual(calls, [`alone ${FIRST.join(',')}`, `together ${REST.join(',')}`, 'alone test/v2/b.test.ts', `together ${REST.join(',')}`]);
});

test('decide: a together pass that fails twice kills, confirmed together, whichever way the second run failed', () => {
  const cases: [Failed['death'], Failed][] = [
    ['timeout', failed('timeout', [])],
    ['timeout', failed('assertion', ['test/v2/c.test.ts'])],
    ['assertion', failed('timeout', [])],
  ];
  for (const [firstDeath, second] of cases) {
    const { runners, calls } = scripted({ alone: [null, null], together: [failed(firstDeath, firstDeath === 'timeout' ? [] : ['test/v2/a.test.ts']), second] });
    const d = decide(FIRST, REST, true, runners);
    assert.deepEqual([d.killer?.pass, d.killer?.confirmed, d.killer?.death, d.killer?.file ?? null], ['together', 'together', second.death, second.failures[0]?.file ?? null]);
    assert.deepEqual(d.flakes, []);
    // A timeout rechecks every file alone; a named assertion only its file.
    assert.equal(calls[2], firstDeath === 'timeout' ? `alone ${REST.join(',')}` : 'alone test/v2/a.test.ts');
  }
});

test('decide: an assertion failure the reporter did not fully name counts under unnamed and rechecks every file', () => {
  const { runners, calls } = scripted({ alone: [null, null], together: [failed('assertion', ['test/v2/a.test.ts'], 1), null] });
  const d = decide(FIRST, REST, false, runners);
  assert.deepEqual([d.unnamed, calls[2]], [1, `alone ${REST.join(',')}`]);
});

test('decide: a timeout widens the recheck without counting as unnamed', () => {
  const { runners } = scripted({ alone: [null, null], together: [failed('timeout', []), null] });
  assert.equal(decide(FIRST, REST, false, runners).unnamed, 0);
});
