#!/usr/bin/env bash
# The receiver-mutant positive control (CONTRACTS.md C8 › Coverage, last sentence; SPEC M1
# exit 1): a vector runner that passes a broken receiver proves nothing, so each mutant
# below breaks one receive-path rule in a temp copy of the tree, and the runner must FAIL
# on it with a vector mismatch. Runs in CI (nightly.yml › vectors-mutants) and, under the
# development-PC fallback, attended (CONTRIBUTING.md).
#
# - The tree is never edited: the copy holds the tracked and untracked-unignored files as
#   they are in the working tree. Nor is the caller's target directory (below).
# - The unmutated copy must pass first; otherwise every "kill" below would be void.
# - A mutant must compile, and the runner's failure must carry a mismatch finding
#   (`[0x2010 mismatch]`): a build error or a parse error is not a kill.
# - Each anchor must match exactly once in its file, so a refactor that moves the code
#   fails this script loudly instead of turning a mutant into a no-op.
# - The decoder mutants are caught by the hand-written samples now and by vectors/v1 once
#   it lands. The receiver-trace mutants need WP10's trace engine; they join when
#   TRACE_ENGINE_LANDED is true in crates/netcore-vectors/tests/support/mod.rs, whose guard
#   test fails while that flag is stale. Until then their anchors are still held.
#
# Usage: bash tools/ci/vectors-mutants.sh [VECTORS_MUTANTS_TARGET_DIR=<dir>]. The last line
# is the verdict.
set -euo pipefail
root=$(git rev-parse --show-toplevel)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
copy="$tmp/tree"
mkdir -p "$copy"
git -C "$root" ls-files -z --cached --others --exclude-standard \
  | while IFS= read -r -d '' f; do
      if [ -f "$root/$f" ]; then printf '%s\0' "$f"; fi
    done \
  | tar -C "$root" --null -T - -cf - \
  | tar -C "$copy" -xmf -
[ -f "$copy/Cargo.toml" ] || { echo "vectors-mutants: the copy of the tree is empty" >&2; exit 1; }

# Never the caller's CARGO_TARGET_DIR: cargo keys a workspace crate's artifacts by name
# and checks freshness by mtime, not path, so a mutant built here would be reused, still
# mutated, by the caller's next build of the real tree. A fresh directory per run unless
# VECTORS_MUTANTS_TARGET_DIR names one kept for this script alone; the copy is extracted
# with fresh mtimes (tar -m), so an artifact a previous run left there is rebuilt too.
export CARGO_TARGET_DIR="${VECTORS_MUTANTS_TARGET_DIR:-$tmp/target}"
test_cmd=(cargo test --locked -p netcore-vectors --test runner)

# name|file|anchor|replacement, one per line; `\n` in an anchor or replacement is a
# newline. Each mutant breaks one rule a sample pins.
decoder_mutants='body-limit-off-by-one|crates/netcore-proto/src/reliable/packet.rs|if plaintext.len() > MAX_PLAINTEXT {|if plaintext.len() >= MAX_PLAINTEXT {
short-header-off-by-one|crates/netcore-proto/src/reliable/packet.rs|if plaintext.len() < HEADER_LEN {|if plaintext.len() <= HEADER_LEN {
empty-non-final-accepted|crates/netcore-proto/src/reliable/packet.rs|if matches!(fragment, Some((_, false))) && bytes.is_empty() {|if matches!(fragment, Some((_, false))) && bytes.is_empty() && false {
final-flag-inverted|crates/netcore-proto/src/reliable/packet.rs|kind == KIND_FINAL,|kind == KIND_FRAGMENT,
datagram-limit-off-by-one|crates/netcore-proto/src/wire.rs|if datagram.len() > MAX_DATAGRAM {|if datagram.len() >= MAX_DATAGRAM {
counter-limit-off-by-one|crates/netcore-proto/src/wire.rs|let counter = r.read_u64()?;\n    if counter >= COUNTER_LIMIT {|let counter = r.read_u64()?;\n    if counter > COUNTER_LIMIT {'
trace_mutants='duplicate-seq-accepted|crates/netcore-proto/src/reliable/normative.rs|if d == 0 {\n                return Err(RxOutcome::Duplicate);|if d == 0 && false {\n                return Err(RxOutcome::Duplicate);
stale-bit-ignored|crates/netcore-proto/src/reliable/normative.rs|if (self.bits >> bit) & 1 == 1 {|if (self.bits >> bit) & 1 == 2 {
send-limit-off-by-one|crates/netcore-proto/src/reliable/normative.rs|(seq.checked_sub(self.acked)? < S2_LIMIT).then_some(seq)|(seq.checked_sub(self.acked)? <= S2_LIMIT).then_some(seq)'

# Writes file $1 with anchor $2 replaced by $3 (each with `\n` escapes) to stdout; fails
# unless the anchor occurs exactly once.
mutate() {
  FROM="$2" TO="$3" perl -0777 -pe '
    my ($f, $t) = ($ENV{FROM}, $ENV{TO});
    s/\\n/\n/g for $f, $t;
    my $n = () = /\Q$f\E/g;
    die "anchor matched $n times\n" unless $n == 1;
    s/\Q$f\E/$t/;
  ' "$1"
}

mutants="$decoder_mutants"
if grep -qE '^pub const TRACE_ENGINE_LANDED: bool = true;$' \
    "$copy/crates/netcore-vectors/tests/support/mod.rs"; then
  mutants="$mutants
$trace_mutants"
else
  # Not run yet, but their anchors are held now, so a refactor cannot void them unseen.
  while IFS='|' read -r name file anchor replacement; do
    if ! mutate "$copy/$file" "$anchor" "$replacement" >/dev/null; then
      echo "vectors-mutants: FAIL: the anchor of $name is not found exactly once in $file"
      exit 1
    fi
  done <<<"$trace_mutants"
  echo "vectors-mutants: the receiver-trace mutants wait for WP10's engine (TRACE_ENGINE_LANDED is false); their anchors hold"
fi

log="$tmp/run.log"
echo "vectors-mutants: baseline (unmutated copy)"
if ! (cd "$copy" && "${test_cmd[@]}") >"$log" 2>&1; then
  tail -n 40 "$log" >&2
  echo "vectors-mutants: FAIL: the unmutated copy does not pass, so no kill would mean anything"
  exit 1
fi

total=0
killed=0
failed=()
while IFS='|' read -r name file anchor replacement; do
  total=$((total + 1))
  target="$copy/$file"
  cp "$target" "$tmp/original"
  if ! mutate "$tmp/original" "$anchor" "$replacement" >"$target"; then
    cp "$tmp/original" "$target"
    failed+=("$name (anchor not found exactly once in $file)")
    continue
  fi
  if ! (cd "$copy" && "${test_cmd[@]}" --no-run) </dev/null >"$log" 2>&1; then
    tail -n 20 "$log" >&2
    failed+=("$name (does not compile)")
  elif (cd "$copy" && "${test_cmd[@]}") </dev/null >"$log" 2>&1; then
    failed+=("$name (survived: the runner passed)")
  elif ! grep -qF '[0x2010 mismatch]' "$log"; then
    tail -n 20 "$log" >&2
    failed+=("$name (the runner failed, but with no vector mismatch)")
  else
    killed=$((killed + 1))
    echo "vectors-mutants: killed $name"
  fi
  cp "$tmp/original" "$target"
done <<<"$mutants"

if [ "$total" -eq 0 ]; then
  echo "vectors-mutants: FAIL: no mutants ran"
  exit 1
fi
if [ "${#failed[@]}" -ne 0 ]; then
  for f in "${failed[@]}"; do echo "vectors-mutants: not killed: $f" >&2; done
  echo "vectors-mutants: FAIL: $killed/$total mutants killed"
  exit 1
fi
echo "vectors-mutants: PASS: $killed/$total mutants killed"
