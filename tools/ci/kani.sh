#!/usr/bin/env bash
# The nightly Kani check (SPEC M1 exit 4; CONTRACTS.md C11): every Kani harness in
# netcore-base and netcore-proto. Runs in CI (nightly.yml › kani) and, under the
# development-PC fallback, in WSL2 (CONTRIBUTING.md).
#
# A Kani run that finds nothing reports what a clean run reports, so this script counts the
# harnesses and cover checks in the source itself and requires Kani's output to match:
# - netcore-base must hold at least one harness (WP1's varint harnesses; WP2 adds more);
# - netcore-proto is run once it holds any (WP4's replay harnesses), and skipped, loudly,
#   before then;
# - every harness must verify, and every `kani::cover!` must be satisfied, so a harness whose
#   assumptions admit only trivial inputs fails instead of passing vacuously (C11).
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

command -v cargo-kani >/dev/null 2>&1 || { echo "kani: cargo-kani is not installed" >&2; exit 1; }

# cargo kani takes no --locked (below): refuse a lockfile it would have to change, first,
# as fuzz-smoke.sh does for cargo-fuzz.
cargo metadata --locked --format-version 1 >/dev/null \
  || { echo "kani: Cargo.lock is not current (cargo --locked)" >&2; exit 1; }

# Counts the lines under crates/<crate>/src matching an extended regex. A match must be the
# line's only text (anchored), so a comment or a string quoting it is not counted. grep
# exits 1 on no match, which is a count of 0; any other grep failure stops the script.
count_lines() {
  local dir="crates/$1/src" pattern=$2
  [ -d "$dir" ] || { echo "kani: no source directory $dir" >&2; return 1; }
  { grep -rhE "$pattern" --include='*.rs' "$dir" || [ $? -eq 1 ]; } | awk 'END { print NR }'
}

harness_re='^[[:space:]]*#\[kani::proof(_for_contract\(.*\))?\][[:space:]]*$'
cover_re='^[[:space:]]*kani::cover!\('
summary_re='^Complete - ([0-9]+) successfully verified harnesses, ([0-9]+) failures, ([0-9]+) total\.$'
# Kani prints this, indented, once per harness that has cover checks.
cover_summary_re='^[[:space:]]*\*\* [0-9]+ of [0-9]+ cover properties satisfied'

failed=0
run_crate() {
  local crate=$1 required=$2
  local expected covers_expected log rc summary verified failures total
  local cover_lines covers_reported uncovered
  expected=$(count_lines "$crate" "$harness_re")
  covers_expected=$(count_lines "$crate" "$cover_re")
  if [ "$expected" -eq 0 ]; then
    if [ "$required" = required ]; then
      echo "kani: FAIL $crate: no harness found; it must hold at least one" >&2
      failed=1
    else
      echo "kani: SKIP $crate: no harness yet"
    fi
    return 0
  fi
  echo "kani: $crate: $expected harness(es), $covers_expected cover check(s) in source"
  log=$(mktemp)
  set +e
  # cargo kani takes no --locked: Kani 0.68.0 rejects it as an unexpected argument and
  # passes no cargo arguments through (measured 2026-10-16). Exempt in check-settings.ts.
  cargo kani -p "$crate" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  set -e

  summary=$(grep -E "$summary_re" "$log" | tail -n 1 || [ $? -eq 1 ])
  if [ "$rc" -ne 0 ] || [ -z "$summary" ]; then
    echo "kani: FAIL $crate: cargo kani rc=$rc, summary '${summary:-none}'" >&2
    failed=1
    rm -f "$log"
    return 0
  fi
  read -r verified failures total < <(sed -E "s/$summary_re/\1 \2 \3/" <<<"$summary")
  if [ "$failures" -ne 0 ] || [ "$verified" -ne "$total" ] || [ "$total" -ne "$expected" ]; then
    echo "kani: FAIL $crate: verified=$verified failures=$failures total=$total, source holds $expected" >&2
    failed=1
  fi

  # The reported cover totals must sum to the source's cover call sites, so an output format
  # this script no longer matches fails here instead of reading as "nothing unsatisfied".
  cover_lines=$(grep -E "$cover_summary_re" "$log" || [ $? -eq 1 ])
  covers_reported=$(awk 'NF { m += $4 } END { print m + 0 }' <<<"$cover_lines")
  uncovered=$(awk 'NF && $2 != $4' <<<"$cover_lines")
  if [ "$covers_reported" -ne "$covers_expected" ]; then
    echo "kani: FAIL $crate: Kani reported $covers_reported cover check(s), source holds $covers_expected" >&2
    failed=1
  fi
  if [ -n "$uncovered" ]; then
    echo "kani: FAIL $crate: unsatisfied cover checks:" >&2
    printf '%s\n' "$uncovered" >&2
    failed=1
  fi
  rm -f "$log"
  echo "kani: $crate: $verified of $expected harness(es) verified, $covers_reported cover check(s) reported"
}

run_crate netcore-base required
run_crate netcore-proto optional

if [ "$failed" -ne 0 ]; then
  echo "kani: FAIL"
  exit 1
fi
echo "kani: OK"
