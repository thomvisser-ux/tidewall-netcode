#!/usr/bin/env bash
# The release C12 allocation sweep (SPEC §5; CONTRACTS.md C12; M1 exit 6): every profile of
# crates/netcore-proto/tests/alloc_conn.rs in release: the 4 x K measured window, and
# variable_sizes over seeds 1-16 plus 102. A debug build, the every-push lane's, measures a
# K / 4 window and runs seed 102 alone, so no test nears 60 s, past which libtest's own
# warning allocates on another thread (the test file's module docs). Nightly, on Linux and
# Windows (SPEC §5: both OSes).
#
# A run that matched fewer tests reports what a passing run reports, so this script counts
# the #[test] functions in the file and requires libtest's summary to show exactly that many
# run and passed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

file=crates/netcore-proto/tests/alloc_conn.rs
tests=$(grep -cE '^#\[test\]$' "$file" || true)
if ! [ "$tests" -gt 0 ] 2>/dev/null; then
  echo "alloc-release: FAIL ($file holds no #[test])"
  exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
# One test thread: dhat counts process-wide, and libtest's main thread allocates when it reports
# a finished test, which a concurrent test's open window would be charged for. nextest lanes
# already give each test its own process.
cargo test --release --locked -p netcore-proto --test alloc_conn -- --test-threads=1 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e

if [ "$rc" -ne 0 ]; then
  echo "alloc-release: FAIL (cargo test rc=$rc)"
  exit 1
fi
if ! grep -qE "^test result: ok\. $tests passed; 0 failed; 0 ignored" "$log"; then
  echo "alloc-release: FAIL (the summary does not show all $tests tests passing)"
  exit 1
fi
echo "alloc-release: OK ($tests tests)"
