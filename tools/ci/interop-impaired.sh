#!/usr/bin/env bash
# The nightly impaired interop matrix (SPEC M1 exit 2; CONTRACTS.md C10): every C10 pair
# (Rust client and Rust server, TS client and Rust server, Rust client and TS server) over
# real UDP on IPv4 loopback, through the seeded impairment relay with C10's profile, once
# per seed. Each run must pass the transcript within its 135 s deadline, with no S1–S6
# violation at the relay and the negative cases refused. The clean leg runs on every push
# instead (ci.yml › rust, crates/netcore-interop/tests/clean.rs).
#
# Runs in CI (nightly.yml › interop-impaired, Linux and Windows) and, under the
# development-PC fallback, attended: natively on Windows, and under WSL2 for Linux.
#
# NETCORE_INTEROP_SEEDS overrides the seed list (comma-separated). A failed run keeps its
# directory (call logs, the relay log, and the test-key files a replay needs) under
# $NETCORE_INTEROP_OUT, and the matrix prints its path.
#
# A matrix that ran nothing reports what a passing one reports, so the script counts the
# per-run verdict lines and requires one PASS for every pair and seed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

seeds=${NETCORE_INTEROP_SEEDS:-1,2}
out=${NETCORE_INTEROP_OUT:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/netcore-interop}
pairs=3
IFS=, read -r -a seed_list <<< "$seeds"
expected=$(( pairs * ${#seed_list[@]} ))
if [ "$expected" -le 0 ]; then
  echo "interop-impaired: FAIL (no seeds)"
  exit 1
fi

if ! node --version > /dev/null 2>&1; then
  echo "interop-impaired: FAIL (node is not on the PATH; the TS pairs need it)"
  exit 1
fi

cargo build --release --locked -p netcore-interop

log=$(mktemp)
trap 'rm -f "$log"' EXIT

set +e
cargo run --release --locked -q -p netcore-interop -- \
  matrix --leg impaired --seeds "$seeds" --out "$out" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e

passed=$(grep -cE '^PASS (rust|ts)-(rust|ts) impaired\(seed [0-9]+\):' "$log" || true)
failed=$(grep -cE '^FAIL (rust|ts)-(rust|ts) impaired\(seed [0-9]+\):' "$log" || true)
if [ "$rc" -ne 0 ] || [ "$failed" -ne 0 ]; then
  echo "interop-impaired: FAIL (matrix rc=$rc, $failed of $expected runs failed)"
  exit 1
fi
if [ "$passed" -ne "$expected" ] || ! grep -qxE "interop-impaired: PASS \($expected runs, 0 failed\)" "$log"; then
  echo "interop-impaired: FAIL ($passed runs passed; $expected expected)"
  exit 1
fi
echo "interop-impaired: PASS ($passed runs: $pairs pairs x seeds $seeds)"
