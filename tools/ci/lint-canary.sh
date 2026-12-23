#!/usr/bin/env bash
# The untrusted-input lint canary (docs/settings-checklist.md item 44). Items 4, 5 and 41 read
# the lint profile from the source text, so a silencing they do not recognise would pass them.
# This compiles the profile instead: for each crate that carries it, a throwaway copy of the
# workspace gets one planted function per denied lint (unwrap, expect, panic!, indexing,
# arithmetic) at the end of the crate root, and `cargo clippy -D warnings` must report every
# one of the five lints in that crate. Whatever silences a lint at the root, the canary sees it.
#
#   bash tools/ci/lint-canary.sh            check every crate; the last line is the verdict
#   bash tools/ci/lint-canary.sh --control  plant a silenced canary in one crate and require
#                                           the check to see all five lints missing there
#
# The copy and its build live under ${CARGO_TARGET_DIR:-<repo>/target}/lint-canary, reused
# between runs, so only the crates themselves rebuild.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

crates=(netcore-base netcore-proto netcore-sim netcore-lockstep netcore-replication netcore-async netcore-io netcore-server)
lints=(unwrap_used expect_used panic indexing_slicing arithmetic_side_effects)
mode=check
case "${1:-}" in
  "") ;;
  --control) mode=control; crates=(netcore-sim) ;;
  *) echo "lint-canary: unknown argument $1" >&2; exit 2 ;;
esac

base="${CARGO_TARGET_DIR:-$root/target}/lint-canary"
work="$base/src"
rm -rf "$work"
mkdir -p "$work"
# The tracked workspace inputs, from the working tree (the gate checks what is about to land).
files=$(git ls-files -- crates Cargo.toml Cargo.lock rust-toolchain.toml .cargo)
if [ -z "$files" ]; then
  echo "lint-canary: FAIL: no workspace files to copy; the canary built nothing" >&2
  exit 1
fi
while IFS= read -r f; do
  mkdir -p "$work/$(dirname "$f")"
  cp "$f" "$work/$f"
done <<< "$files"

prefix=""
# The five lints by name: clippy::restriction would hold float_arithmetic, which the model
# crate roots forbid (item 43), so allowing the group is a build error there.
[ "$mode" = control ] && prefix="#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]"
canary="
/// The lint canary's planted violations (tools/ci/lint-canary.sh); never committed.
$prefix
pub mod lint_canary {
    /// unwrap_used.
    pub fn unwrap_used(o: Option<u8>) -> u8 { o.unwrap() }
    /// expect_used.
    pub fn expect_used(o: Option<u8>) -> u8 { o.expect(\"canary\") }
    /// panic.
    pub fn panic() { panic!(\"canary\") }
    /// indexing_slicing.
    pub fn indexing_slicing(s: &[u8]) -> u8 { s[0] }
    /// arithmetic_side_effects.
    pub fn arithmetic_side_effects(a: u32, b: u32) -> u32 { a + b }
}
"

failed=0
checked=0
for c in "${crates[@]}"; do
  lib="$work/crates/$c/src/lib.rs"
  if [ ! -f "$lib" ]; then
    echo "lint-canary: FAIL: $c has no src/lib.rs in the copy" >&2
    exit 1
  fi
  cp "$lib" "$lib.orig"
  printf '%s' "$canary" >> "$lib"
  json="$base/$c.json"
  # rc is not the verdict: the lints reported in this crate are.
  (cd "$work" && CARGO_TARGET_DIR="$base/build" cargo clippy -p "$c" --locked --message-format=json -- -D warnings >"$json" 2>"$base/$c.stderr") || true
  mv "$lib.orig" "$lib"
  mine=$(grep -F "crates/$c#" "$json" || true)
  if [ -z "$mine" ]; then
    echo "lint-canary: FAIL: cargo reported nothing for $c; the canary built nothing (see $base/$c.stderr)" >&2
    exit 1
  fi
  found=$(grep -oE '"code":\{"code":"clippy::[a-z_]+"' <<< "$mine" | sed -E 's/.*clippy::([a-z_]+)"/\1/' | sort -u || true)
  missing=()
  for l in "${lints[@]}"; do
    if ! grep -qx "$l" <<< "$found"; then missing+=("$l"); fi
  done
  checked=$((checked + 1))
  if [ "$mode" = check ]; then
    if [ "${#missing[@]}" -gt 0 ]; then
      echo "lint-canary: $c does not deny clippy::${missing[*]} at its root" >&2
      failed=1
    else
      echo "lint-canary: $c denies all five"
    fi
  else
    # The control's canary is silenced, so a working check must find every lint missing, and
    # the crate must still have compiled (a compiler-artifact for it).
    if [ "${#missing[@]}" -ne "${#lints[@]}" ]; then
      echo "lint-canary: control FAIL: the silenced canary in $c still reported a lint, so the control proves nothing" >&2
      exit 1
    fi
    if ! grep -q '"reason":"compiler-artifact"' <<< "$mine"; then
      echo "lint-canary: control FAIL: $c did not compile in the control (see $base/$c.stderr)" >&2
      exit 1
    fi
  fi
done

if [ "$checked" -ne "${#crates[@]}" ]; then
  echo "lint-canary: FAIL: checked $checked of ${#crates[@]} crates" >&2
  exit 1
fi
if [ "$mode" = control ]; then
  echo "lint-canary: control OK: a silenced canary in ${crates[*]} reports none of the five lints, so the check would fail it"
elif [ "$failed" -ne 0 ]; then
  echo "lint-canary: FAIL" >&2
  exit 1
else
  echo "lint-canary: OK ($checked crates, each reporting all ${#lints[@]} denied lints)"
fi
