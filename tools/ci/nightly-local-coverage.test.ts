// Controls for the local nightly's coverage check (tools/ci/nightly-local-coverage.ts): each
// test fails when the check stops seeing the drift it plants.
//
// Run from the repo root: node --test tools/ci/nightly-local-coverage.test.ts

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';

import { check, parseJobs, repoInputs } from './nightly-local-coverage.ts';

const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: import.meta.dirname, env: cleanEnv, encoding: 'utf8' }).trim();
const real = repoInputs(root);

const extraJob = (wf: string, block: string): string => `${wf.trimEnd()}\n\n${block}`;

test('the repo: every nightly.yml and v2-mutants.yml job has its legs, and the sweep read something', () => {
  const r = check(real);
  assert.deepEqual(r.problems, []);
  assert.ok(r.jobs >= 12, `jobs=${r.jobs}`);
  assert.ok(r.legs >= 15, `legs=${r.legs}`);
});

test('positive control: a nightly.yml job with no leg fails', () => {
  const nightly = extraJob(real.nightly, '  extra-check:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash tools/ci/extra-check.sh\n');
  const r = check({ ...real, nightly });
  assert.ok(r.problems.some((p) => p.includes('job extra-check:linux has no leg')), r.problems.join('\n'));
  assert.ok(r.problems.some((p) => p.includes("detect's outputs")), r.problems.join('\n'));
});

test('positive control: a matrix job that gains windows-2025 needs its Windows leg', () => {
  const nightly = real.nightly.replace(
    /( {2}kani:\n(?: {4}.*\n)*? {4})runs-on: ubuntu-24\.04/,
    '$1strategy:\n      matrix:\n        os: [ubuntu-24.04, windows-2025]\n    runs-on: ${{ matrix.os }}',
  );
  assert.notEqual(nightly, real.nightly, 'the fixture edit matched nothing');
  const r = check({ ...real, nightly });
  assert.ok(r.problems.some((p) => p.includes('job kani:windows has no leg')), r.problems.join('\n'));
});

test('positive control: a leg naming no job fails (the vice-versa direction)', () => {
  const r = check({ ...real, legs: `${real.legs}gone-check:linux\tnightly\tall\n` });
  assert.ok(r.problems.some((p) => p.includes('leg gone-check:linux (source nightly) names no job')), r.problems.join('\n'));
});

test('positive control: a v2-mutants.yml job with no leg, and a ci leg naming no ci.yml job, fail', () => {
  const v2Mutants = extraJob(real.v2Mutants, '  v2-extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n');
  const r = check({ ...real, v2Mutants, legs: `${real.legs}ci.nope:linux\tci\tall\n` });
  assert.ok(r.problems.some((p) => p.includes('job v2-extra:linux has no leg')), r.problems.join('\n'));
  assert.ok(r.problems.some((p) => p.includes('leg ci.nope:linux (source ci) names no job')), r.problems.join('\n'));
});

test('a sweep that reads nothing fails: prose quoting the patterns, and an empty leg list', () => {
  const prose = '# jobs:\n#   kani:\n#     runs-on: ubuntu-24.04\n';
  const r = check({ nightly: prose, v2Mutants: prose, ci: prose, legs: '' });
  assert.ok(r.problems.some((p) => p.includes('no-jobs-block')), r.problems.join('\n'));
  assert.ok(r.problems.some((p) => p.includes('no leg read (swept=0)')), r.problems.join('\n'));
  assert.equal(parseJobs('jobs:\n').length, 0);
  const empty = check({ ...real, nightly: 'jobs:\n' });
  assert.ok(empty.problems.some((p) => p.includes('nightly.yml: no job read (swept=0)')), empty.problems.join('\n'));
});

test('a runner the legs cannot map is a typed error, not a silent pass', () => {
  const nightly = extraJob(real.nightly, '  mac:\n    runs-on: macos-15\n    steps:\n      - run: true\n');
  const r = check({ ...real, nightly });
  assert.ok(r.problems.some((p) => p.includes('unknown-runner')), r.problems.join('\n'));
});

test('the entry point finds the repo under a git hook, where GIT_DIR is set and the cwd is not the root', () => {
  // A pre-push hook exports GIT_DIR; `git rev-parse --show-toplevel` then answers the cwd, not
  // the repo root, and the check read workflows from tools/ci/.github (found by the push gate).
  const gitDir = execFileSync('git', ['rev-parse', '--absolute-git-dir'], { cwd: root, env: cleanEnv, encoding: 'utf8' }).trim();
  const out = execFileSync(process.execPath, [`${import.meta.dirname}/nightly-local-coverage.ts`], {
    cwd: import.meta.dirname,
    env: { ...cleanEnv, GIT_DIR: gitDir },
    encoding: 'utf8',
  });
  assert.match(out.trimEnd().split('\n').at(-1) ?? '', /^nightly-local-coverage: OK \(/);
});
