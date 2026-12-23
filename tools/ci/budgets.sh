#!/usr/bin/env bash
# The host-independent budgets record (docs/m2/design/budgets.md; M2-WP11 A): worst-state
# sizes through the arena ballast (K6), the state-transfer budget, the cost ceilings in work
# units and the per-client caps, computed by netcore_dst::budgets from the real codecs and
# configurations. Bytes, counts and work units only, so the output is a record:
# docs/m2/baselines/budgets-v1.txt. The lane runs the whole test target: the record
# comparison (the_record_matches) and the check that SPEC §5 and budgets.md carry the
# record's summary lines verbatim (spec_and_budgets_md_carry_the_summary). The normal suite
# runs the same tests: the record is cheap.
#
#   tools/ci/budgets.sh check    rerun and fail on any difference from the record
#   tools/ci/budgets.sh write    rerun and rewrite the record
#
# After the verdict's inputs it prints the wall-clock ballast timing (release; one heavy
# process, a few seconds), which is informative and never recorded: part B calibrates work
# units against time on the §9.1 host. The last line is the verdict.
set -Eeuo pipefail
trap 'rc=$?; echo "budgets: FAIL (a step failed, rc=$rc, line $LINENO)"; exit "$rc"' ERR
root=$(git rev-parse --show-toplevel)
cd "$root"

mode=${1:-}
case "$mode" in
  check | write) ;;
  *) echo "usage: tools/ci/budgets.sh check | write" >&2; exit 2 ;;
esac

log=$(mktemp)
trap 'rm -f "$log"' EXIT

if [ "$mode" = write ]; then
  export NETCORE_BUDGETS_WRITE=1
fi
if ! cargo test -p netcore-dst --locked --test budgets >"$log" 2>&1; then
  cat "$log"
  echo "budgets: FAIL (the record or a document drifted from the computation, or the tests did not run)"
  exit 1
fi
for t in the_record_matches spec_and_budgets_md_carry_the_summary the_documents_carry_the_rule_and_the_rulings the_aead_rule_is_the_least_that_covers_the_record the_aead_cost_records_name_the_locked_crates the_tick_figures_come_from_the_cost_records; do
  if ! grep -qE "^test $t \.\.\. ok$" "$log"; then
    cat "$log"
    echo "budgets: FAIL ($t did not pass)"
    exit 1
  fi
done

# Informative, wall-clock: the ballast codec's one-shot encode and the work-unit classes.
cargo test -p netcore-dst --release --locked --test budgets -- --ignored --nocapture --exact ballast_timing \
  2>&1 | grep -E '^(## |ballast|encode|pass)' || true

case "$mode" in
  write) echo "budgets: PASS (wrote docs/m2/baselines/budgets-v1.txt)" ;;
  check) echo "budgets: PASS (the rerun matches docs/m2/baselines/budgets-v1.txt)" ;;
esac
