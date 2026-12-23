#!/usr/bin/env bash
# The C12 timing baseline (SPEC M1 exit 6; CONTRACTS.md C12): an attended check on the
# development PC, run natively on Windows and under WSL2 for Linux (CONTRIBUTING.md). It
# builds crates/netcore-proto/examples/c12_timing.rs in release and runs it pinned to one
# logical CPU (Linux: taskset; Windows: `start /affinity` at high priority), writing the
# baseline record (commit, rustc, CPU, OS, power plan, core pinning, and p50, p99, the mean
# and the iteration count per workload) as JSON.
#
#   tools/ci/timing.sh <out.json>     NETCORE_TIMING_SIBLING (required) says what the pinned
#                                     CPU's SMT sibling is doing, because the time row's
#                                     reading depends on it (budgets.md §3.3);
#                                     NETCORE_TIMING_CPU picks the CPU (default 2);
#                                     NETCORE_TIMING_NOTE is copied into the record.
#   tools/ci/timing.sh --check-backend <record.json>
#
# The output path is required, and docs/m1/ is refused: docs/m1/baselines/c12-timing-*.json
# are M1's signed-off evidence (exit 6, at 99598bf) and stay as they are. M2's
# records are docs/m2/baselines/c12-timing-polysoft-{windows,linux}.json: commit the run you
# keep there. An earlier record at the path is removed only after the build succeeds.
#
# Wall-clock times are tracked, not gated (SPEC §5), so a missed budget does not fail this
# script; a record that is missing, short, unpinned or on the wrong AEAD backend does. Note in
# NETCORE_TIMING_NOTE anything else running on the machine, and repeat the run when it was busy.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

cpu=${NETCORE_TIMING_CPU:-2}
case "$(uname -s)" in
  Linux) os=linux ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) echo "timing: FAIL (unsupported OS $(uname -s))"; exit 1 ;;
esac
# The AEAD's cost depends on the build (docs/m2/design/budgets.md §3.1). The compile-time
# assert in netcore-proto refuses the wrong backend; this checks what the record says.
check_backend() {
  case "$(uname -m)" in
    x86_64 | i?86)
      if ! grep -qE '"poly1305_backend": "soft"' "$1"; then
        echo "timing: FAIL (the record's Poly1305 backend is not soft)"
        return 1
      fi
      ;;
  esac
}

lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }

# Whether a path lies under docs/m1. realpath resolves dots, symlinks and junctions. Case is folded
# because NTFS folds it: docs/M1 is the same directory, and a real run overwrote the signed-off
# record that way.
under_docs_m1() {
  case "$(lower "$(realpath -m -- "$1")")/" in
    "$(lower "$(realpath -m -- docs/m1)")"/*) return 0 ;;
  esac
  return 1
}

if [ "${1:-}" = --check-backend ]; then
  [ $# -eq 2 ] || { echo "timing: usage: tools/ci/timing.sh --check-backend <record.json>" >&2; exit 2; }
  check_backend "$2"
  exit 0
fi
if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "timing: usage: tools/ci/timing.sh <out.json>" >&2
  exit 2
fi
out=$1
out_abs=$out
if [ "$os" = windows ]; then
  out_abs=$(cygpath -u -- "$out")
fi
if under_docs_m1 "$out_abs"; then
  echo "timing: FAIL (refusing $out: docs/m1 is M1's signed-off evidence)"
  exit 2
fi
if [ -z "${NETCORE_TIMING_SIBLING//[[:space:]]/}" ]; then
  echo "timing: FAIL (NETCORE_TIMING_SIBLING is empty: say what the SMT sibling is doing)"
  exit 2
fi
mkdir -p "$(dirname "$out")"

cargo build --release --locked -p netcore-proto --example c12_timing
rm -f "$out"
bin=${CARGO_TARGET_DIR:-$root/target}/release/examples/c12_timing

set +e
if [ "$os" = linux ]; then
  taskset -c "$cpu" "$bin" --out "$out"
  rc=$?
  pinned="cpus allowed $cpu,"
else
  mask=$(printf '%X' $((1 << cpu)))
  exe=$(cygpath -w "$bin.exe")
  out_w=$(cygpath -w "$out")
  # cmd's `start` sets the affinity and priority before the process runs; PowerShell
  # passes the quoted command line through intact, which MSYS argument conversion does not.
  powershell -NoProfile -NonInteractive -Command \
    "cmd /c 'start \"\" /affinity $mask /high /wait /b \"$exe\" --out \"$out_w\"'; exit \$LASTEXITCODE"
  rc=$?
  pinned="affinity mask 0x$mask, priority High"
fi
set -e
if [ "$rc" -ne 0 ]; then
  echo "timing: FAIL (c12_timing rc=$rc)"
  exit 1
fi
if [ ! -s "$out" ]; then
  echo "timing: FAIL (no record at $out)"
  exit 1
fi

# An instrument that measured nothing writes what a fast one writes: require every
# workload, each with at least C12's 10,000 iterations and a p99, and the pinning applied.
for w in decode_server decode_client seal open timer; do
  line=$(grep -E "\"name\": \"$w\"" "$out" || true)
  iters=$(printf '%s\n' "$line" | sed -nE 's/.*"iterations": ([0-9]+).*/\1/p')
  if [ -z "$iters" ] || [ "$iters" -lt 10000 ]; then
    echo "timing: FAIL (workload $w has ${iters:-no} iterations in $out)"
    exit 1
  fi
  if printf '%s\n' "$line" | grep -q '"p99_ns": null'; then
    echo "timing: FAIL (workload $w has no p99 below 1 ms)"
    exit 1
  fi
done
if ! grep -qF "$pinned" "$out"; then
  echo "timing: FAIL (the record does not show the pinning \"$pinned\")"
  exit 1
fi
check_backend "$out" || exit 1
echo "timing: RECORDED $out ($(grep -c '"budget": "p99 <= [0-9]* ns: MISSED"' "$out" || true) budget rows missed)"
