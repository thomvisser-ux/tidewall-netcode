#!/usr/bin/env bash
# The full exit 9 matrix (SPEC M1 exit 9; CONTRACTS.md C6): every row of
# docs/m1/c6-scenarios.json on all of its seeds, on both reliable endpoints — the TS
# reference (`pnpm run test:exit9`) and the Rust endpoint in release
# (`reliable_scenarios::full_matrix`). The every-push lane runs only the reduced default set.
# Runs in CI (nightly.yml › exit9) and, under the development-PC fallback, attended
# (CONTRIBUTING.md).
#
# A matrix that ran nothing reports what a passing matrix reports, so this script counts
# the rows in the parameter file and requires the TS run to print a verdict line for each,
# and requires libtest's summary to show exactly one test run and passed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

rows=$(node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync("docs/m1/c6-scenarios.json","utf8")).rows.length))')
if ! [ "$rows" -gt 0 ] 2>/dev/null; then
  echo "exit9: FAIL (docs/m1/c6-scenarios.json holds no rows)"
  exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT

# TS. Each row prints "<name> | <failing> / <seeds> ..."; the run ends with PASS or FAIL.
set +e
(cd ts && corepack pnpm run --silent test:exit9) 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
ts_rows=$(grep -cE '^[a-z0-9-]+ +\| +[0-9]+ / [0-9]+ ' "$log" || true)
if [ "$rc" -ne 0 ] || ! grep -qx 'PASS' "$log"; then
  echo "exit9: FAIL (TS matrix rc=$rc)"
  exit 1
fi
if [ "$ts_rows" -ne "$rows" ]; then
  echo "exit9: FAIL (TS matrix printed $ts_rows row verdicts; the parameter file has $rows rows)"
  exit 1
fi

# TS under wire v2, with the breaker (C6v2, PLAN X5b): every row of docs/m2/c6v2-scenarios.json, the
# M1 rows and the link rows. The Rust half follows the v1 Rust matrix below.
v2_rows=$(node -e 'const f=require("fs");const m=JSON.parse(f.readFileSync("docs/m1/c6-scenarios.json","utf8")).rows.length;const l=JSON.parse(f.readFileSync("docs/m2/c6v2-scenarios.json","utf8")).rows.filter((r)=>r.driver==="link").length;process.stdout.write(String(l>0?m+l:0))')
if ! [ "$v2_rows" -gt "$rows" ] 2>/dev/null; then
  echo "exit9: FAIL (docs/m2/c6v2-scenarios.json holds no link rows)"
  exit 1
fi
set +e
(cd ts && corepack pnpm run --silent test:exit9v2) 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
ts_v2_rows=$(grep -cE '^[a-z0-9.-]+ +\| +[0-9]+ / [0-9]+ ' "$log" || true)
if [ "$rc" -ne 0 ] || ! grep -qx 'PASS' "$log"; then
  echo "exit9: FAIL (TS v2 matrix rc=$rc)"
  exit 1
fi
if [ "$ts_v2_rows" -ne "$v2_rows" ]; then
  echo "exit9: FAIL (TS v2 matrix printed $ts_v2_rows row verdicts; the parameter files have $v2_rows rows)"
  exit 1
fi

# Rust.
set +e
cargo test --release --locked -p netcore-proto --test reliable_scenarios -- --ignored --exact --nocapture full_matrix 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
rust_rows=$(grep -cE '^\| [a-z0-9-]+ \| (pass|FAIL) \|' "$log" || true)
if [ "$rc" -ne 0 ]; then
  echo "exit9: FAIL (Rust full_matrix rc=$rc)"
  exit 1
fi
if ! grep -qE '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$log"; then
  echo "exit9: FAIL (the Rust summary does not show exactly one test passing)"
  exit 1
fi
if [ "$rust_rows" -ne "$rows" ]; then
  echo "exit9: FAIL (Rust matrix printed $rust_rows row verdicts; the parameter file has $rows rows)"
  exit 1
fi

# Rust under wire v2, with the breaker (C6v2, M2-WP14 Done (3)): the same two parameter files.
set +e
cargo test --release --locked -p netcore-proto --test reliable_v2_scenarios -- --ignored --exact --nocapture full_matrix 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
rust_v2_rows=$(grep -cE '^\| [a-z0-9.-]+ \| (pass|FAIL) \|' "$log" || true)
if [ "$rc" -ne 0 ]; then
  echo "exit9: FAIL (Rust v2 full_matrix rc=$rc)"
  exit 1
fi
if ! grep -qE '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$log"; then
  echo "exit9: FAIL (the Rust v2 summary does not show exactly one test passing)"
  exit 1
fi
if [ "$rust_v2_rows" -ne "$v2_rows" ]; then
  echo "exit9: FAIL (Rust v2 matrix printed $rust_v2_rows row verdicts; the parameter files have $v2_rows rows)"
  exit 1
fi
echo "exit9: OK ($rows rows, TS and Rust; $v2_rows rows under v2, TS and Rust)"
