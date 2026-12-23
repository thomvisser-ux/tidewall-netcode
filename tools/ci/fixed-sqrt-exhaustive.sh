#!/usr/bin/env bash
# The exhaustive fixed-point sqrt check (CONTRACTS.md C11 fixed-point, for the one op Kani
# cannot finish): every i32 operand of `Fx::sqrt`, in release with overflow checks on, so a
# panic path anywhere in its domain fails the run. `sqrt` has no Kani harness because CBMC
# did not finish `u64::isqrt` over a symbolic operand (crates/netcore-base/src/fixed/proofs.rs).
#
# An ignored test that matches no name reports what a passing run reports, so this script
# requires libtest's summary to show exactly one test run and passed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
  cargo test --release --locked -p netcore-base --lib -- --ignored --exact fixed::tests::sqrt_exhaustive 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e

if [ "$rc" -ne 0 ]; then
  echo "fixed-sqrt-exhaustive: FAIL (cargo test rc=$rc)"
  exit 1
fi
if ! grep -qE '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$log"; then
  echo "fixed-sqrt-exhaustive: FAIL (the summary does not show exactly one test passing)"
  exit 1
fi
echo "fixed-sqrt-exhaustive: OK"
