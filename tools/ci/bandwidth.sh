#!/usr/bin/env bash
# The bandwidth record (docs/m2/PLAN.md §2.1; docs/m2/CONTRACTS.md C17): every reference
# session at C1, C2 and C3, 8 seeds x 120 s of virtual time after a 10 s warm-up, under DST,
# written to docs/m2/baselines/bandwidth-v1.json (schema netcore-m2-bandwidth/1), and the TS
# cross-check (L32 and R32 at C1, the same seeds) in docs/m2/baselines/bandwidth-v1-ts.tsv.
#
#   tools/ci/bandwidth.sh check        rerun every Rust seed (release build) and fail on any
#                                      difference from the committed record outside its
#                                      provenance line: the record's drift test
#   tools/ci/bandwidth.sh check --ts   also rerun the TS cross-check and compare its rows
#   tools/ci/bandwidth.sh write        take the TS rows and the record, and write both
#   tools/ci/bandwidth.sh write --rust-only
#                                      rewrite the record from the committed TS rows
#
# Its own lane, not in tools/check.sh: the Rust record takes minutes in release, and the TS
# runs about 20 more. tests/bandwidth.rs (netcore-dst) carries a short-seed drift test in the
# normal suite. Wire bytes are deterministic under DST, so a rerun on Windows or Linux that
# differs anywhere but the provenance is a defect, or a deliberate change that rewrites the
# record in the same commit. NETCORE_BW_JOBS sets how many Rust runs go at once (default 2).
# TS runs are memory-heavy (up to about 3 GB each): at most two run
# at once. The last line is the verdict.
set -Eeuo pipefail
# Every way out ends on a verdict line: a failed build or TS run included.
trap 'rc=$?; echo "bandwidth: FAIL (a step failed, rc=$rc, line $LINENO)"; exit "$rc"' ERR
root=$(git rev-parse --show-toplevel)
cd "$root"

mode=${1:-}
opt=${2:-}
record=docs/m2/baselines/bandwidth-v1.json
ts_rows=docs/m2/baselines/bandwidth-v1-ts.tsv
case "$mode:$opt" in
  check: | check:--ts | write: | write:--rust-only) ;;
  *) echo "usage: tools/ci/bandwidth.sh check [--ts] | write [--rust-only]" >&2; exit 2 ;;
esac

case "$(uname -s)" in
  Linux) os=linux ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) echo "bandwidth: FAIL (unsupported OS $(uname -s))"; exit 1 ;;
esac

mkdir -p "$(dirname "$record")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

seeds="1 2 3 4 5 6 7 8"
# Rust runs at once (NETCORE_BW_JOBS, default 2: an R64 run holds gigabytes, and more at once
# thrash): the record is the same for any value.
jobs=${NETCORE_BW_JOBS:-2}

# The TS cross-check: L32 and R32 at C1, every seed, two at a time; rows in a fixed order.
ts_run() {
  local out=$1
  local t0=$SECONDS
  # The reference run last: R32 with its TS clients not rendering (their view tick stays 0).
  { for s in L32 R32; do for seed in $seeds; do echo "$s $seed"; done; done; echo "R32 1 --no-render"; } |
    xargs -P 2 -L 1 sh -c 'cd ts && node --max-old-space-size=3072 test/bandwidth/cross-check.ts "$0" "$1" 10 120 $2 > "'"$work"'/ts-$0-$1$2.tsv"'
  {
    echo "# The TS half of the bandwidth record's cross-check (tools/ci/bandwidth.sh; docs/m2/CONTRACTS.md C17)."
    echo "# session, condition, seed, direction, model payload bytes over the measured 120 s summed over clients, client-seconds"
    echo "# node $(node --version)"
    for s in L32 R32; do for seed in $seeds; do
      f="$work/ts-$s-$seed.tsv"
      if [ "$(grep -c . "$f" || true)" -ne 2 ]; then
        echo "bandwidth: FAIL (TS run $s seed $seed wrote no rows)" >&2
        exit 1
      fi
      cat "$f"
    done; done
    if [ "$(grep -c . "$work/ts-R32-1--no-render.tsv" || true)" -ne 2 ]; then
      echo "bandwidth: FAIL (the TS reference run wrote no rows)" >&2
      exit 1
    fi
    cat "$work/ts-R32-1--no-render.tsv"
  } > "$out"
  echo "bandwidth: TS cross-check took $((SECONDS - t0)) s" >&2
}

if [ "$opt" = --ts ] || { [ "$mode" = write ] && [ "$opt" != --rust-only ]; }; then
  ts_run "$work/ts.tsv"
  if [ "$mode" = check ]; then
    if ! diff <(grep -v '^#' "$ts_rows") <(grep -v '^#' "$work/ts.tsv"); then
      echo "bandwidth: DRIFT (the TS rows differ from $ts_rows)"
      exit 1
    fi
  else
    cp "$work/ts.tsv" "$ts_rows"
  fi
fi
if [ ! -s "$ts_rows" ]; then
  echo "bandwidth: FAIL (no TS rows at $ts_rows; run tools/ci/bandwidth.sh write)"
  exit 1
fi

cargo build --release --locked -p netcore-dst --example bandwidth
bin=${CARGO_TARGET_DIR:-$root/target}/release/examples/bandwidth
# The provenance names the code that took the record, so that code must be committed: only
# the record and its TS rows may differ from HEAD.
dirty=$(git status --porcelain --untracked-files=no | grep -vE " (docs/m2/baselines/bandwidth-v1\.json|docs/m2/baselines/bandwidth-v1-ts\.tsv)$" || true)
if [ -n "$dirty" ]; then
  echo "bandwidth: FAIL (uncommitted changes besides the record: commit the code first)"
  printf '%s\n' "$dirty" >&2
  exit 1
fi
commit=$(git rev-parse HEAD)
t0=$SECONDS
"$bin" --jobs "$jobs" --out "$work/record.json" --commit "$commit" --rustc "$(rustc --version)" --os "$os" --ts "$ts_rows"
echo "bandwidth: the Rust record took $((SECONDS - t0)) s" >&2

if [ "$mode" = write ]; then
  cp "$work/record.json" "$record"
  echo "bandwidth: WROTE $record"
  exit 0
fi
if [ ! -s "$record" ]; then
  echo "bandwidth: FAIL (no committed record at $record)"
  exit 1
fi
# The provenance is the one line that names the commit, rustc, Node and the OS.
if [ "$(grep -c '^  "provenance": {' "$record")" -ne 1 ]; then
  echo "bandwidth: FAIL ($record has no one-line provenance)"
  exit 1
fi
if ! diff <(grep -v '^  "provenance": {' "$record") <(grep -v '^  "provenance": {' "$work/record.json") > "$work/diff"; then
  head -40 "$work/diff"
  echo "bandwidth: DRIFT (the rerun differs from $record; $(grep -c '^[<>]' "$work/diff") lines)"
  exit 1
fi
echo "bandwidth: OK (every seed reran identically to $record on $os)"
