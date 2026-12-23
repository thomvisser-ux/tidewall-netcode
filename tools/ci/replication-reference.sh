#!/usr/bin/env bash
# The v2 replication models at SPEC's reference sizes (docs/m2/CONTRACTS.md C15v2; M2-WP16): R2 paired
# and exact at R32 and R64, 2 seeds each, release, under DST. The normal suite runs the same check on 4
# clients; this is the size that binds. A run that matched no test reports what a passing run reports,
# so the script requires libtest's summary to show exactly one run and passed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
cargo test --release --locked -p netcore-dst --test replication_v2 -- --ignored --nocapture --exact replication_v2_reference_sizes 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ]; then
  echo "replication-reference: FAIL (rc=$rc)"
  exit 1
fi
if ! grep -qE '^test result: ok\. 1 passed; 0 failed' "$log"; then
  echo "replication-reference: FAIL (the test did not run)"
  exit 1
fi
# R64's reservation rows, staggered and stagger-then-move, and R32's leave, refusal, floor and stale-ack rows, too slow for a debug suite under dhat. One
# test thread: dhat counts process-wide.
set +e
cargo test --release --locked -p netcore-dst --test replication_reservation -- --ignored --nocapture --test-threads=1 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ] || ! grep -qE '^test result: ok\. 10 passed; 0 failed' "$log"; then
  echo "replication-reference: FAIL (R64's reservation rows, rc=$rc)"
  exit 1
fi
# Informative, wall-clock: never a gate. Part B reads the §9.1 host.
# The floor against the same link without it, at equal Snapshots and acks delivered (M2-WP16 round 7):
# 120 independent pairs a cell, frozen pickups integrated over time; the bar is the assertion.
set +e
cargo test --release --locked -p netcore-dst --test replication_floor_parity -- --ignored --nocapture 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ] || ! grep -qE '^test result: ok\. 1 passed; 0 failed' "$log"; then
  echo "replication-reference: FAIL (the floor's parity, rc=$rc)"
  exit 1
fi
# A v2 client's memory at the reference sizes (M2-E23): report-only.
cargo test --release --locked -p netcore-dst --test replication_client_memory -- --ignored --nocapture 2>&1 \
  | grep -E 'client peak' || true
# Loss recovery (M2-WP26): per loss rate, world size and link, 120 independently seeded runs against the record of
# the server before it; a stale ack's Snapshot takes nothing, and the frozen sum holds its bar. The bar is the assertion.
set +e
cargo test --release --locked -p netcore-dst --test replication_loss_recovery -- --ignored --nocapture 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ] || ! grep -qE '^test result: ok\. 1 passed; 0 failed' "$log"; then
  echo "replication-reference: FAIL (loss recovery, rc=$rc)"
  exit 1
fi
cargo test --release --locked -p netcore-dst --test replication_tick_time -- --ignored --nocapture 2>&1 \
  | grep -E 'snapshot tick' || true
echo "replication-reference: PASS"
