#!/usr/bin/env bash
# The exhaustive and sampled kernel digests (SPEC M1 exit 1; CONTRACTS.md C8 `fx_digest`):
# the Rust recomputation in crates/netcore-vectors/tests/digests.rs, in release, compared
# against every record in vectors/v1/fx_digest.jsonl. The TS side regenerates the same
# records on every push (`pnpm run vectors:check`).
#
# The digest tests print "computed; no vectors/v1/fx_digest.jsonl to compare against" and
# pass when the file is absent, and an ignored test that matches no name reports what a
# passing run reports. So this script requires the file, one "matches" line per record in
# it, no "computed;" line, and libtest's summary to show exactly that many tests passing.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

records=vectors/v1/fx_digest.jsonl
if [ ! -f "$records" ]; then
  echo "digests: FAIL ($records is missing)"
  exit 1
fi
want=$(grep -c '"case":"fx_digest-' "$records" || true)
if [ "$want" -eq 0 ]; then
  echo "digests: FAIL ($records holds no fx_digest record)"
  exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
cargo test --release --locked -p netcore-vectors --test digests -- --ignored --nocapture 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e

if [ "$rc" -ne 0 ]; then
  echo "digests: FAIL (cargo test rc=$rc)"
  exit 1
fi
if grep -q ' computed; no vectors/' "$log"; then
  echo "digests: FAIL (a digest was computed without a committed record to compare)"
  exit 1
fi
matched=$(grep -cE '^fx_digest [a-z_]+ (exhaustive|sampled) [0-9a-f]{64} matches ' "$log" || true)
if [ "$matched" -ne "$want" ]; then
  echo "digests: FAIL ($matched digests matched, $records holds $want records)"
  exit 1
fi
if ! grep -qE "^test result: ok\. $want passed; 0 failed; 0 ignored" "$log"; then
  echo "digests: FAIL (the summary does not show exactly $want tests passing)"
  exit 1
fi
echo "digests: OK ($matched of $want fx_digest records match)"
