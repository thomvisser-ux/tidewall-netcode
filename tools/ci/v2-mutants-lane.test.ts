// tools/ci/v2-mutants.sh decides on the sweep's last line, and a sweep costs two hours, so its
// decisions are tested here against a stub node that answers each of its four runs. Each answer
// ends with a line on stderr, as Node's ExperimentalWarning really does: it arrives after the
// verdict, and a script that read both streams as one took a passing sweep for one with no verdict.
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));

const STUB = `#!/bin/sh
case "$*" in
  *TRIP_BAD*) v="$STUB_CONTROL" ;;
  *'syntax plant'*) v="$STUB_PLANT" ;;
  *'flake plant'*) v="$STUB_FLAKE" ;;
  *) v="$STUB_MAIN" ;;
esac
line="\${v#*|}"
[ -n "$line" ] && printf '%s\\n' "$line"
echo '(node:1) ExperimentalWarning: arrives after the verdict' >&2
exit "\${v%%|*}"
`;

const SWEEP_OK = '0|v2-mutants: OK mutants=2028 (sites=1848 curated=180) killed=1966 (assertion=1954 timeout=12 syntax=0) survived=62 equivalent=62 flaky=0 rechecked=40 unnamed=0 modules=17 wall=7174s recheck_wall=90s first_kill_wall=3000s';
const CONTROL_FAILS = '1|v2-mutants: FAIL (mutants=1 (sites=0 curated=1) killed=0 (assertion=0 timeout=0 syntax=0) survived=1 equivalent=0 modules=17 wall=1s unexplained=1 stale=0 anchors_gone=0)';
const PLANT_FAILS = '1|v2-mutants: FAIL (mutants=1 (sites=0 curated=1) killed=0 (assertion=0 timeout=0 syntax=1) survived=0 equivalent=0 modules=17 wall=1s)';
// The flake plant's run: its two flake lines, then its verdict. `flake(rc, lines)` builds a variant.
const ONCE = '  flake: flake plant: once (together pass: assertion, test/v2/flake-plant.test.ts › the flake plant; not repeated when rechecked, so not a kill)';
const FIRST = '  flake: flake plant: first pass (first pass: assertion, test/v2/flake-plant.test.ts › the flake plant; not repeated when rechecked, so not a kill)';
const FLAKE_LINE = 'v2-mutants: OK mutants=3 (sites=0 curated=3) killed=1 (assertion=1 timeout=0 syntax=0) survived=2 equivalent=2 flaky=2 rechecked=3 unnamed=0 modules=17 wall=43s recheck_wall=1s first_kill_wall=0s';
const flake = (rc: number, ...lines: string[]): string => `${rc}|${lines.join('\n')}`;
const FLAKE_TOLD = flake(0, ONCE, FIRST, FLAKE_LINE);
/** The plant's verdict line with one field changed. */
const off = (from: string, to: string): string => {
  assert.ok(FLAKE_LINE.includes(from), from);
  return flake(0, ONCE, FIRST, FLAKE_LINE.replace(from, to));
};

type Answers = { main?: string; control?: string; plant?: string; flake?: string };

function lane(answers: Answers): { status: number | null; last: string } {
  const dir = mkdtempSync(join(tmpdir(), 'v2-mutants-lane-'));
  const stub = join(dir, 'node');
  writeFileSync(stub, STUB);
  chmodSync(stub, 0o755);
  const r = spawnSync('bash', ['tools/ci/v2-mutants.sh'], {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...process.env,
      PATH: `${dir}${delimiter}${process.env.PATH}`,
      STUB_MAIN: answers.main ?? SWEEP_OK,
      STUB_CONTROL: answers.control ?? CONTROL_FAILS,
      STUB_PLANT: answers.plant ?? PLANT_FAILS,
      STUB_FLAKE: answers.flake ?? FLAKE_TOLD,
    },
  });
  rmSync(dir, { recursive: true, force: true });
  return { status: r.status, last: r.stdout.trimEnd().split('\n').at(-1)!.trimEnd() };
}

test('a passing sweep, with every control answering as it must, is the lane’s OK', () => {
  const r = lane({});
  assert.equal(r.last, 'v2-mutants-lane: OK');
  assert.equal(r.status, 0);
});

const FLAKE_REFUSED = "v2-mutants-lane: FAIL (the flake plant was not told from a kill; rc=";
const refused: [string, Answers, string][] = [
  ['a sweep that fails', { main: '1|v2-mutants: FAIL (unexplained=1)' }, 'v2-mutants-lane: FAIL (sweep rc=1)'],
  ['a sweep with no verdict', { main: '0|' }, 'v2-mutants-lane: FAIL (no verdict line with a denominator)'],
  ['a sweep that read almost nothing', { main: '0|v2-mutants: OK mutants=17 (sites=17 curated=0)' }, 'v2-mutants-lane: FAIL (no verdict line with a denominator)'],
  ['a blinded sweep that passes', { control: SWEEP_OK }, "v2-mutants-lane: FAIL (the control's blinded sweep did not fail; rc=0)"],
  ['a blinded sweep that fails for another reason', { control: '1|v2-mutants: FAIL (the unmutated tree fails)' }, "v2-mutants-lane: FAIL (the control's blinded sweep did not fail; rc=1)"],
  ['a syntax plant that passes', { plant: SWEEP_OK }, 'v2-mutants-lane: FAIL (the syntax plant did not fail the lane; rc=0)'],
  ['a syntax plant read as a kill', { plant: '1|v2-mutants: FAIL (mutants=1 (sites=0 curated=1) killed=1 (assertion=1 timeout=0 syntax=0) survived=0)' }, 'v2-mutants-lane: FAIL (the syntax plant did not fail the lane; rc=1)'],
  // A sweep with no recheck counts each one-off failure as a kill: every plant killed, nothing flaky.
  ['a flake plant read as a kill', { flake: flake(0, 'v2-mutants: OK mutants=3 (sites=0 curated=3) killed=3 (assertion=3 timeout=0 syntax=0) survived=0 equivalent=0 flaky=0 rechecked=0 unnamed=0 modules=17 wall=50s recheck_wall=0s first_kill_wall=0s') }, `${FLAKE_REFUSED}0)`],
  ['a flake plant sweep that fails', { flake: flake(1, ONCE, FIRST, FLAKE_LINE) }, `${FLAKE_REFUSED}1)`],
  ['a flake plant sweep that ran no plant', { flake: flake(0, 'v2-mutants: OK mutants=0 (sites=0 curated=0) killed=0 (assertion=0 timeout=0 syntax=0) survived=0 equivalent=0 flaky=0 rechecked=0 unnamed=0 modules=17 wall=50s recheck_wall=0s first_kill_wall=0s') }, `${FLAKE_REFUSED}0)`],
  // Each field of the plant's verdict, changed alone, is refused: so each is pinned.
  ['a first-pass plant read as a kill (no first-pass recheck)', { flake: off('killed=1 (assertion=1', 'killed=2 (assertion=2') }, `${FLAKE_REFUSED}0)`],
  ['a kill plant read as a flake (a recheck that never fails)', { flake: off('killed=1 (assertion=1', 'killed=0 (assertion=0') }, `${FLAKE_REFUSED}0)`],
  ['a plant run with one survivor', { flake: off('survived=2', 'survived=1') }, `${FLAKE_REFUSED}0)`],
  ['a plant survivor not annotated', { flake: off('equivalent=2', 'equivalent=1') }, `${FLAKE_REFUSED}0)`],
  ['a plant run with one flake', { flake: off('flaky=2', 'flaky=1') }, `${FLAKE_REFUSED}0)`],
  ['a plant run with a recheck missing', { flake: off('rechecked=3', 'rechecked=2') }, `${FLAKE_REFUSED}0)`],
  ['a plant run whose failure the reporter did not name', { flake: off('unnamed=0', 'unnamed=1') }, `${FLAKE_REFUSED}0)`],
  ['a plant run with a timeout', { flake: off('timeout=0 syntax=0', 'timeout=1 syntax=0') }, `${FLAKE_REFUSED}0)`],
  ['a plant run with the right verdict and rc 1', { flake: flake(1, ONCE, FIRST, FLAKE_LINE) }, `${FLAKE_REFUSED}1)`],
  ['a plant run with the right verdict but no together-pass flake line naming the plant', { flake: flake(0, FIRST, FLAKE_LINE) }, `${FLAKE_REFUSED}0)`],
  ['a plant run with the right verdict but no first-pass flake line naming the plant', { flake: flake(0, ONCE, FLAKE_LINE) }, `${FLAKE_REFUSED}0)`],
  ['a plant run whose flake names no file', { flake: flake(0, ONCE.replace('test/v2/flake-plant.test.ts › the flake plant', 'no file named'), FIRST, FLAKE_LINE) }, `${FLAKE_REFUSED}0)`],
];
for (const [name, answers, want] of refused) {
  test(`refuses ${name}`, () => {
    const r = lane(answers);
    assert.equal(r.last, want);
    assert.equal(r.status, 1);
  });
}

// A golden test told to write its record (NETCORE_*_WRITE) passes any mutant, and the sweep's test runs
// inherit its environment, so the sweep refuses to start, by name. This runs the real sweep, which stops
// before it copies anything.
test('the sweep refuses to start with a golden-record write switch set', () => {
  const env: Record<string, string | undefined> = { ...process.env, NETCORE_VECTORS_WRITE: '1', NETCORE_TRACES_WRITE: '' };
  const r = spawnSync(process.execPath, ['--experimental-vm-modules', 'tools/ci/v2-mutants.ts'], { cwd: root, encoding: 'utf8', env, timeout: 120_000 });
  assert.equal(r.stdout.trimEnd().split('\n').at(-1), 'v2-mutants: FAIL (a golden-record write switch is set, so those tests would pass any mutant: NETCORE_TRACES_WRITE, NETCORE_VECTORS_WRITE)');
  assert.equal(r.status, 1);
});
