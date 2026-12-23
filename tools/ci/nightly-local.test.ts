// Controls for the local nightly (tools/ci/nightly-local.sh): its verdict lines and its
// refusals, in a throwaway repo holding the script, the workflows and rust-toolchain.toml,
// with a stand-in wsl-ci.sh, so no leg builds anything.
//
// Run from the repo root: node --test tools/ci/nightly-local.test.ts

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';

const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: import.meta.dirname, env: cleanEnv, encoding: 'utf8' }).trim();
const nightly = readFileSync(join(root, '.github', 'workflows', 'nightly.yml'), 'utf8');
const scratch = mkdtempSync(join(tmpdir(), 'nightly-local-test-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const detectChecks = /for c in (.*); do/.exec(nightly)?.[1]?.split(' ') ?? [];

function fixtureRepo(name: string, withScripts: boolean): string {
  const dir = join(scratch, name);
  for (const f of ['tools/ci/nightly-local.sh', '.github/workflows/nightly.yml', '.github/workflows/ci.yml', 'rust-toolchain.toml']) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    copyFileSync(join(root, f), join(dir, f));
  }
  if (withScripts) for (const c of detectChecks) writeFileSync(join(dir, 'tools', 'ci', `${c}.sh`), '#!/usr/bin/env bash\n');
  const git = (...a: string[]): void => {
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'core.autocrlf=false', ...a], { cwd: dir, env: cleanEnv });
  };
  git('init', '-q');
  git('add', '-A');
  git('commit', '-q', '-m', 'fixture');
  return dir;
}

// Runs the command in the repo itself, as wsl-ci.sh does in its mirror, and prints its verdict.
const fakeWslCi = join(scratch, 'fake-wsl-ci.sh');
writeFileSync(fakeWslCi, 'repo=$1; shift; shift\ncd "$repo" || exit 2\n"$@"; rc=$?\nif [ "$rc" = 0 ]; then echo "wsl-ci: PASS rc=0"; else echo "wsl-ci: FAIL rc=$rc"; fi\nexit "$rc"\n');

function runScript(dir: string, args: string[], env: Record<string, string>): { status: number | null; lines: string[] } {
  const r = spawnSync('bash', [join(dir, 'tools', 'ci', 'nightly-local.sh'), ...args], {
    cwd: dir,
    env: { ...cleanEnv, NIGHTLY_LOCAL_WSL_DISK: scratch, ...env },
    encoding: 'utf8',
  });
  return { status: r.status, lines: r.stdout.trimEnd().split(/\r?\n/) };
}

test('script: a leg passes, and the last line counts it (stand-in wsl-ci.sh)', () => {
  const dir = fixtureRepo('pass', true);
  const r = runScript(dir, ['--only', 'detect:linux'], { NIGHTLY_LOCAL_WSL_CI: fakeWslCi });
  assert.equal(r.status, 0, r.lines.join('\n'));
  assert.ok(detectChecks.length > 0, "nightly.yml's detect step names no check");
  const want = `nightly-local: detect:linux OK (detect: OK (${detectChecks.length} checks`;
  assert.ok(r.lines.some((l) => l.startsWith(want)), r.lines.join('\n'));
  assert.equal(r.lines.at(-1), 'nightly-local: OK (legs=1 ok=1 fail=0)');
});

test('script: finds its repo when GIT_DIR is set and the cwd is not the root, as under a git hook', () => {
  const dir = fixtureRepo('hook', true);
  const r = spawnSync('bash', [join(dir, 'tools', 'ci', 'nightly-local.sh'), '--only', 'detect:linux'], {
    cwd: join(dir, 'tools', 'ci'),
    env: { ...cleanEnv, GIT_DIR: join(dir, '.git'), NIGHTLY_LOCAL_WSL_DISK: scratch, NIGHTLY_LOCAL_WSL_CI: fakeWslCi },
    encoding: 'utf8',
  });
  const lines = r.stdout.trimEnd().split(/\r?\n/);
  assert.equal(r.status, 0, `${lines.join('\n')}\n${r.stderr}`);
  assert.equal(lines.at(-1), 'nightly-local: OK (legs=1 ok=1 fail=0)');
});

test('script: a missing tools/ci script fails detect with its name', () => {
  const dir = fixtureRepo('missing-script', false);
  const r = runScript(dir, ['--only', 'detect:linux'], { NIGHTLY_LOCAL_WSL_CI: fakeWslCi });
  assert.equal(r.status, 1, r.lines.join('\n'));
  assert.ok(r.lines.some((l) => /^nightly-local: detect:linux FAIL \(tools\/ci\/[a-z0-9-]+\.sh is missing/.test(l)), r.lines.join('\n'));
  assert.equal(r.lines.at(-1), 'nightly-local: FAIL (legs=1 ok=0 fail=1)');
});

test('script: a missing wsl-ci.sh fails the leg with a named reason, never a skip', () => {
  const dir = fixtureRepo('no-wsl-ci', true);
  const r = runScript(dir, ['--only', 'detect:linux'], { NIGHTLY_LOCAL_WSL_CI: join(scratch, 'absent.sh') });
  assert.equal(r.status, 1);
  assert.ok(r.lines.some((l) => /^nightly-local: detect:linux FAIL \(tool missing: wsl-ci\.sh at /.test(l)), r.lines.join('\n'));
  assert.equal(r.lines.at(-1), 'nightly-local: FAIL (legs=1 ok=0 fail=1)');
});

for (const name of ['NIGHTLY_LOCAL_WSL_CI', 'NIGHTLY_LOCAL_WSL_DISK']) {
  test(`script: refuses to start without ${name}, naming it; --list needs neither`, () => {
    const dir = fixtureRepo(`unset-${name}`, true);
    const env = { ...cleanEnv, NIGHTLY_LOCAL_WSL_CI: fakeWslCi, NIGHTLY_LOCAL_WSL_DISK: scratch, [name]: '' };
    const run = (...args: string[]) => spawnSync('bash', [join(dir, 'tools', 'ci', 'nightly-local.sh'), ...args], { cwd: dir, env, encoding: 'utf8' });
    const r = run('--only', 'detect:linux');
    assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`);
    assert.ok(r.stderr.includes(`nightly-local: ${name} is not set; it is required`), r.stderr);
    assert.equal(r.stdout, '');
    assert.equal(run('--list').status, 0);
  });
}

test('script: low disk fails the leg and every later one as not run', () => {
  const dir = fixtureRepo('disk', true);
  const r = runScript(dir, ['--only', 'detect:linux,kani:linux'], { NIGHTLY_LOCAL_WSL_CI: fakeWslCi, NIGHTLY_LOCAL_MIN_FREE_GB: '100000000' });
  assert.equal(r.status, 1);
  assert.ok(r.lines.some((l) => /^nightly-local: detect:linux FAIL \(disk: [0-9]+ GB free for .*, below 100000000 GB/.test(l)), r.lines.join('\n'));
  assert.ok(r.lines.some((l) => /^nightly-local: kani:linux FAIL \(not run: the run stopped at detect:linux on low disk\)/.test(l)), r.lines.join('\n'));
  assert.equal(r.lines.at(-1), 'nightly-local: FAIL (legs=2 ok=0 fail=2)');
});

test('script: a dirty tracked tree is refused, since the Linux legs run the committed HEAD', () => {
  const dir = fixtureRepo('dirty', true);
  writeFileSync(join(dir, 'rust-toolchain.toml'), `${readFileSync(join(dir, 'rust-toolchain.toml'), 'utf8')}# edit\n`);
  const r = runScript(dir, ['--only', 'detect:linux'], { NIGHTLY_LOCAL_WSL_CI: fakeWslCi });
  assert.equal(r.status, 1);
  assert.equal(r.lines.at(-1), 'nightly-local: FAIL (legs=0 ok=0 fail=0)');
});

test('script: a pin the workflow no longer names fails the leg with that reason', () => {
  const dir = fixtureRepo('pin', true);
  const ci = join(dir, '.github', 'workflows', 'ci.yml');
  writeFileSync(ci, readFileSync(ci, 'utf8').replace(/osv-scanner@[0-9.]+/, 'osv-scanner'));
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qam', 'unpin'], { cwd: dir, env: cleanEnv });
  const r = runScript(dir, ['--only', 'detect:linux'], { NIGHTLY_LOCAL_WSL_CI: fakeWslCi });
  assert.equal(r.status, 1);
  assert.ok(r.lines.some((l) => /^nightly-local: detect:linux FAIL \(pin: none found in \.github\/workflows\/ci\.yml/.test(l)), r.lines.join('\n'));
});

test('script: usage errors exit 2', () => {
  const dir = fixtureRepo('usage', true);
  assert.equal(runScript(dir, ['--only', 'no-such-leg:linux'], {}).status, 2);
  assert.equal(runScript(dir, ['--only'], {}).status, 2);
  assert.equal(runScript(dir, ['bogus'], {}).status, 2);
});
