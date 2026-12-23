#!/usr/bin/env bash
# The v2 mutant sweep (M2-WP12; docs/review/m2-wp12-exit8.md): every mechanical flip in every v2 TS
# module, plus the review's hand-made mutants, against the v2 tests. A lane, not the pre-push gate:
# one process, about 132 minutes on the development PC. Runs in CI (v2-mutants.yml, on a pull request or on demand) and,
# under the development-PC fallback, attended.
#
# A sweep that read nothing reports what a clean one reports, so this script requires the sweep's
# own verdict line with a denominator, and then proves the sweep can fail: with the breaker's tests
# and exit 9 removed, a flip of the trip threshold survives and that run must end in FAIL. Two more
# controls: a mutant that does not parse fails the lane, and a failure is rechecked before it counts,
# so a planted one-off failure reads as a flake, in either pass, and a planted steady one as a kill.
#
# The verdict is the last line of stdout. stderr stays out of the file it is read from: Node's
# ExperimentalWarning arrives after the verdict. tools/ci/v2-mutants-lane.test.ts holds these decisions.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

log=$(mktemp)
trap 'rm -f "$log"' EXIT

set +e
node --experimental-vm-modules tools/ci/v2-mutants.ts | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ]; then
  echo "v2-mutants-lane: FAIL (sweep rc=$rc)"
  exit 1
fi
if ! tail -1 "$log" | grep -qE '^v2-mutants: OK mutants=[0-9]{3,} '; then
  echo "v2-mutants-lane: FAIL (no verdict line with a denominator)"
  exit 1
fi

# The control: the sweep must notice a real survivor. A copy of the v2 tests with every test that
# trips the breaker removed (its unit tests, exit 9, and the floor traces, which run a lossy link
# until it trips) cannot kill the trip threshold, so that run must end in FAIL.
set +e
V2_MUTANTS_DROP_TESTS='test/v2/breaker.test.ts,test/exit9v2.test.ts,test/v2/floor-trace.test.ts' node --experimental-vm-modules tools/ci/v2-mutants.ts --only 'TRIP_BAD' > "$log"
rc=$?
set -e
if [ "$rc" -ne 1 ] || ! tail -1 "$log" | grep -qE '^v2-mutants: FAIL .*unexplained=[1-9]'; then
  echo "v2-mutants-lane: FAIL (the control's blinded sweep did not fail; rc=$rc)"
  exit 1
fi

# And a mutant that does not parse must fail the lane, under `syntax`, rather than pass for a kill.
set +e
V2_MUTANTS_SYNTAX_PLANT=1 node --experimental-vm-modules tools/ci/v2-mutants.ts --only 'syntax plant' > "$log"
rc=$?
set -e
if [ "$rc" -ne 1 ] || ! tail -1 "$log" | grep -qE '^v2-mutants: FAIL .*killed=0 .*syntax=1\)'; then
  echo "v2-mutants-lane: FAIL (the syntax plant did not fail the lane; rc=$rc)"
  exit 1
fi

# And a failure is rechecked before it counts (the flake rule in v2-mutants.ts). Three comment-only
# mutants and a planted test that fails while it sees one: once in the together pass, which must read
# as a flake and survive; every time there, a kill; and once in the first pass, of an annotated id, a
# flake again. The sweep annotates both survivors. `unnamed=0` and the two flake lines prove the
# reporter named the planted file and test. Which files a recheck runs, and the rule's other arms, are
# held by tools/ci/v2-mutants-recheck.test.ts.
set +e
V2_MUTANTS_FLAKE_PLANT=1 node --experimental-vm-modules tools/ci/v2-mutants.ts --only 'flake plant' > "$log"
rc=$?
set -e
if [ "$rc" -ne 0 ] \
  || ! tail -1 "$log" | grep -qE '^v2-mutants: OK mutants=3 \(sites=0 curated=3\) killed=1 \(assertion=1 timeout=0 syntax=0\) survived=2 equivalent=2 flaky=2 rechecked=3 unnamed=0 ' \
  || ! grep -qF '  flake: flake plant: once (together pass: assertion, test/v2/flake-plant.test.ts › the flake plant;' "$log" \
  || ! grep -qF '  flake: flake plant: first pass (first pass: assertion, test/v2/flake-plant.test.ts › the flake plant;' "$log"; then
  echo "v2-mutants-lane: FAIL (the flake plant was not told from a kill; rc=$rc)"
  exit 1
fi
echo "v2-mutants-lane: OK"
