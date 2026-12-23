#!/usr/bin/env bash
# The AEAD cost record (docs/m2/design/budgets.md §3.1): seal_packet and open_packet_in_place at
# every plaintext length, the median of several full sweeps, pinned to one logical CPU, and the
# derivation of the charge from it. An attended run, like tools/ci/timing.sh, on the host being
# calibrated: wall-clock, so never in a gate. tests/budgets.rs checks the committed record.
#
#   tools/ci/aead-cost.sh <out.csv>      measure, write the record, print the derivation
#   tools/ci/aead-cost.sh --derive <csv> print the derivation of an existing record
#
# NETCORE_TIMING_SIBLING (required to measure) says what the pinned CPU's SMT sibling is doing,
# since it moves the result (budgets.md §3.3). NETCORE_TIMING_CPU picks the CPU (default 2);
# NETCORE_TIMING_NOTE goes into the record; AEAD_COST_ROUNDS sets the sweeps (default 5). The last
# line is the verdict.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

case "$(uname -s)" in
  Linux) os=linux ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) echo "aead-cost: FAIL (unsupported OS $(uname -s))"; exit 1 ;;
esac

bin=${CARGO_TARGET_DIR:-$root/target}/release/examples/aead_cost
if [ "${1:-}" = --derive ]; then
  [ $# -eq 2 ] || { echo "aead-cost: usage: tools/ci/aead-cost.sh --derive <csv>" >&2; exit 2; }
  cargo build --release --locked -p netcore-dst --example aead_cost
  "$bin" derive "$2"
  echo "aead-cost: DERIVED from $2"
  exit 0
fi
if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "aead-cost: usage: tools/ci/aead-cost.sh <out.csv>" >&2
  exit 2
fi
if [ -z "${NETCORE_TIMING_SIBLING//[[:space:]]/}" ]; then
  echo "aead-cost: FAIL (NETCORE_TIMING_SIBLING is empty: say what the SMT sibling is doing)"
  exit 2
fi
cargo build --release --locked -p netcore-dst --example aead_cost
out=$1
cpu=${NETCORE_TIMING_CPU:-2}
rounds=${AEAD_COST_ROUNDS:-5}
mkdir -p "$(dirname "$out")"
tmp="$out.tmp"
rm -f "$tmp"

lock_version() {
  awk -v want="$1" '$0 == "name = \"" want "\"" { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock
}
crates="poly1305=$(lock_version poly1305) chacha20=$(lock_version chacha20) chacha20poly1305=$(lock_version chacha20poly1305)"
export AEAD_COST_HEADER_A="crates: $crates"
export AEAD_COST_HEADER_B="commit=$(git rev-parse HEAD) dirty_paths=$(git status --porcelain | wc -l)"
AEAD_COST_HEADER_C=$(rustc -V)
export AEAD_COST_HEADER_C

set +e
if [ "$os" = linux ]; then
  export AEAD_COST_HEADER_D="os=linux pinning=cpus-allowed-$cpu sibling=$NETCORE_TIMING_SIBLING note=${NETCORE_TIMING_NOTE:-}"
  taskset -c "$cpu" "$bin" measure --out "$tmp" --rounds "$rounds"
  rc=$?
else
  mask=$(printf '%X' $((1 << cpu)))
  exe=$(cygpath -w "$bin.exe")
  tmp_w=$(cygpath -w "$tmp")
  export AEAD_COST_HEADER_D="os=windows pinning=affinity-0x$mask-high sibling=$NETCORE_TIMING_SIBLING note=${NETCORE_TIMING_NOTE:-}"
  # As timing.sh: cmd's start sets the affinity and priority before the process runs.
  powershell -NoProfile -NonInteractive -Command \
    "cmd /c 'start \"\" /affinity $mask /high /wait /b \"$exe\" measure --out \"$tmp_w\" --rounds $rounds'; exit \$LASTEXITCODE"
  rc=$?
fi
set -e
if [ "$rc" -ne 0 ] || [ ! -s "$tmp" ]; then
  echo "aead-cost: FAIL (aead_cost rc=$rc, or no record)"
  exit 1
fi
rows=$(grep -cE '^[0-9]+,[0-9]+,[0-9]+$' "$tmp" || true)
if [ "$rows" -ne 1174 ]; then
  echo "aead-cost: FAIL ($rows rows in $tmp, want every length 0..=1173)"
  exit 1
fi
mv -f "$tmp" "$out"
"$bin" derive "$out"
echo "aead-cost: RECORDED $out ($rows lengths, $rounds rounds)"
