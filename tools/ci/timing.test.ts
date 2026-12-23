// tools/ci/timing.sh must never touch M1's signed-off C12 records (docs/m1/baselines,
// exit 6's evidence): it requires its output path, refuses that directory however the
// path spells it, and removes a previous record only after the build. Both timing scripts refuse
// a run with no SMT sibling state, because the time row's reading depends on it (budgets.md
// §3.3). The cargo here is a stub that records its calls and fails, so these cases build nothing
// and run on either OS, and a refusal is shown to come before cargo, not just to end nonzero.
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';

const os = process.platform === 'win32' ? 'windows' : 'linux';
const signedOff = `docs/m1/baselines/c12-timing-${os}.json`;
const SIBLING = { NETCORE_TIMING_SIBLING: 'idle, by inspection' };

function run(script: string, args: string[], extra: Record<string, string> = SIBLING) {
  const dir = mkdtempSync(join(tmpdir(), 'timing-test-'));
  const calls = join(dir, 'calls');
  const stub = join(dir, 'cargo');
  writeFileSync(stub, `#!/bin/sh\necho "$*" >> '${calls.replaceAll('\\', '/')}'\nexit 101\n`);
  chmodSync(stub, 0o755);
  const env: Record<string, string | undefined> = {
    ...process.env,
    PATH: `${dir}${delimiter}${process.env.PATH}`,
    NETCORE_TIMING_SIBLING: undefined,
    ...extra,
  };
  const r = spawnSync('bash', [script, ...args], { encoding: 'utf8', env });
  const cargoCalled = existsSync(calls);
  rmSync(dir, { recursive: true, force: true });
  return { ...r, cargoCalled };
}

const refused: [string, string[]][] = [
  ['no output path', []],
  ['the signed-off record', [signedOff]],
  ['a path that reaches it through a dot-dot', [`docs/m2/../m1/baselines/c12-timing-${os}.json`]],
  ['the record in another case', [`docs/M1/baselines/c12-timing-${os}.json`]],
  ['the directory in another case, with an absolute path', [`${process.cwd()}/DOCS/m1/baselines/x.json`]],
];
for (const [name, args] of refused) {
  test(`refuses ${name}, before cargo, leaving the record intact`, () => {
    const before = readFileSync(signedOff);
    const r = run('tools/ci/timing.sh', args);
    const after = existsSync(signedOff) ? readFileSync(signedOff) : Buffer.alloc(0);
    assert.notEqual(r.status, 0, 'it must refuse');
    assert.equal(r.cargoCalled, false, 'cargo must not run');
    assert.ok(after.equals(before), `${signedOff} changed`);
    assert.match(`${r.stdout}${r.stderr}`, /timing: (usage|FAIL \(refusing)/);
  });
}

for (const script of ['tools/ci/timing.sh', 'tools/ci/aead-cost.sh']) {
  for (const [name, extra] of [
    ['no sibling state', {}],
    ['a blank sibling state', { NETCORE_TIMING_SIBLING: ' \t ' }],
  ] as [string, Record<string, string>][]) {
    test(`${script} refuses ${name}, before cargo`, () => {
      const dir = mkdtempSync(join(tmpdir(), 'timing-out-'));
      const r = run(script, [join(dir, 'x.out')], extra);
      rmSync(dir, { recursive: true, force: true });
      assert.notEqual(r.status, 0);
      assert.equal(r.cargoCalled, false, 'cargo must not run');
      assert.match(`${r.stdout}${r.stderr}`, /NETCORE_TIMING_SIBLING/);
    });
  }
  test(`${script} reaches cargo with a path and a sibling state`, () => {
    // The control: the refusals above mean nothing if the stub is never reached at all.
    const dir = mkdtempSync(join(tmpdir(), 'timing-out-'));
    const r = run(script, [join(dir, 'x.out')]);
    rmSync(dir, { recursive: true, force: true });
    assert.notEqual(r.status, 0, 'the stub cargo fails');
    assert.equal(r.cargoCalled, true);
  });
}

test('a failed build leaves an existing record in place', () => {
  const dir = mkdtempSync(join(tmpdir(), 'timing-out-'));
  const out = join(dir, 'kept.json');
  writeFileSync(out, 'kept');
  const r = run('tools/ci/timing.sh', [out]);
  assert.notEqual(r.status, 0);
  assert.equal(r.cargoCalled, true);
  assert.equal(readFileSync(out, 'utf8'), 'kept');
  rmSync(dir, { recursive: true, force: true });
});

test('the backend check passes soft and fails anything else', () => {
  const dir = mkdtempSync(join(tmpdir(), 'timing-out-'));
  const record = (text: string) => {
    const p = join(dir, 'r.json');
    writeFileSync(p, text);
    return run('tools/ci/timing.sh', ['--check-backend', p]);
  };
  assert.equal(record('{"machine": {\n    "poly1305_backend": "soft",\n}}').status, 0);
  assert.notEqual(record('{"machine": {\n    "poly1305_backend": "autodetect",\n}}').status, 0);
  assert.notEqual(record('{"machine": {}}').status, 0);
  rmSync(dir, { recursive: true, force: true });
});
