#!/usr/bin/env bash
# The vector generator's coverage gate (SPEC M1 exit 1; SPEC §4.10.1; CONTRACTS.md C8 ›
# Coverage): 100% of the in-scope branches of the conformance-relevant M1 TS modules over the
# generator's run, less the two reviewed allowlists in ts/src/conformance/gen/. Runs in CI
# (nightly.yml › vectors-coverage) and, under the development-PC fallback, attended.
#
# A coverage run that read nothing reports what a full one reports, so this script requires the
# gate's own verdict line, and then proves the gate can fail: omitting one minimum case (hs-l,
# the only vector that reaches the server's refused-entropy path) must make it exit 1.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root/ts"

log=$(mktemp)
trap 'rm -f "$log"' EXIT

set +e
corepack pnpm run --silent vectors:coverage 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ]; then
  echo "vectors-coverage: FAIL (coverage gate rc=$rc)"
  exit 1
fi

set +e
corepack pnpm run --silent vectors:coverage --omit-case hs-l >"$log" 2>&1
rc=$?
set -e
if [ "$rc" -ne 1 ]; then
  echo "vectors-coverage: FAIL (the negative control, --omit-case hs-l, exited $rc instead of 1)"
  cat "$log"
  exit 1
fi
echo "vectors-coverage: OK (gate passes; its negative control fails as it must)"
