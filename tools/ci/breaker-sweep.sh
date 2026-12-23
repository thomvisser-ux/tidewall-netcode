#!/usr/bin/env bash
# The circuit-breaker threshold sweep (docs/m2/design/resilience.md §1; M2-WP10): every exit 9
# row on all of its seeds with the breaker's probe in the scheduler seam, C-E32's two trip
# cases, exit 2's impaired leg, the loss, outage and large-packet-loss boundary sweeps
# (crates/netcore-proto/tests/breaker_sweep.rs), and the SPEC §5 R1/R2 degraded client on
# L32 and R32 under DST (crates/netcore-dst/tests/breaker_r2.rs). Both are deterministic, so
# the output is a record: docs/m2/baselines/breaker-sweep-v1.txt.
#
#   tools/ci/breaker-sweep.sh check    rerun (release) and fail on any difference from the record
#   tools/ci/breaker-sweep.sh write    rerun and rewrite the record
#
# Its own lane, not in tools/check.sh: the DST half runs the §5 sizes for about 4 minutes and
# holds a few hundred MB per session. The normal suite runs a short-seed version of both
# (breaker_short, breaker_r2_short). The whole-state resync timing (tests/resync_cost.rs in
# netcore-dst) is wall-clock, so it is printed after the verdict's inputs and never recorded.
# The last line is the verdict.
set -Eeuo pipefail
trap 'rc=$?; echo "breaker-sweep: FAIL (a step failed, rc=$rc, line $LINENO)"; exit "$rc"' ERR
root=$(git rev-parse --show-toplevel)
cd "$root"

mode=${1:-}
case "$mode" in
  check | write) ;;
  *) echo "usage: tools/ci/breaker-sweep.sh check | write" >&2; exit 2 ;;
esac

record=docs/m2/baselines/breaker-sweep-v1.txt
out=$(mktemp)
log=$(mktemp)
trap 'rm -f "$out" "$log"' EXIT

# Each run prints its record between libtest's "running 1 test" and its "test ... ok" line;
# only the lines the tests print are kept (no timings, no paths).
run() {
  local pkg=$1 test=$2 name=$3
  cargo test -p "$pkg" --release --locked --test "$test" -- --ignored --nocapture --exact "$name" \
    >"$log" 2>&1 || { cat "$log"; echo "breaker-sweep: FAIL ($pkg $test $name)"; exit 1; }
  if ! grep -qE "^test $name \.\.\. ok$" "$log"; then
    cat "$log"
    echo "breaker-sweep: FAIL ($name did not pass)"
    exit 1
  fi
  sed -n '/^running 1 test$/,/^test '"$name"' \.\.\. ok$/p' "$log" \
    | grep -vE '^(running 1 test|test .* \.\.\. ok|test .* has been running for over [0-9]+ seconds)$' >>"$out"
}

run netcore-proto breaker_sweep breaker_sweep_full
run netcore-dst breaker_r2 breaker_r2_full

if ! grep -q '^verdict: PASS$' "$out"; then
  cat "$out"
  echo "breaker-sweep: FAIL (the sweep's own verdict is not PASS)"
  exit 1
fi

# Informative, wall-clock: whole-state serialize + hash cost (resilience.md §6).
cargo test -p netcore-dst --release --locked --test resync_cost -- --ignored --nocapture --exact resync_cost \
  2>&1 | grep -E '^(## |arena|ballast)' || true

case "$mode" in
  write)
    tr -d '\r' <"$out" >"$record"
    echo "breaker-sweep: PASS (wrote $record)"
    ;;
  check)
    if ! diff -u "$record" <(tr -d '\r' <"$out"); then
      echo "breaker-sweep: FAIL (the rerun differs from $record)"
      exit 1
    fi
    echo "breaker-sweep: PASS (the rerun matches $record)"
    ;;
esac
