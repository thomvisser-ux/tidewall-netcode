#!/usr/bin/env bash
# The determinism-ban canary (docs/settings-checklist.md item 43). Each model crate's
# clippy.toml bans floats, clock and time types, hash-ordered collections and ambient
# randomness through clippy's disallowed_types and disallowed_methods. Item 43 reads those
# files as text, but clippy says nothing at all about an unresolved path under std:: (the
# model crates are no_std, so std is outside their graph) or in a crate it does not know,
# and only a warning that -D warnings leaves a warning about one under core:: or alloc::
# (measured with clippy 1.99.0, 2026-10-25), so a mistyped ban would pass the gate while
# banning nothing. This compiles the bans instead: for each model crate, a throwaway
# copy of the workspace gets one planted use of every entry its clippy.toml says must
# resolve, and `cargo clippy -D warnings` must report every one of them in that crate.
#
#   bash tools/ci/sim-bans-canary.sh            check every model crate; the last line is the verdict
#   bash tools/ci/sim-bans-canary.sh --control  remove netcore-sim's bans in the copy (its clippy.toml
#                                               and its root forbid), and require the check to see
#                                               every ban missing and every evasion build to pass
#
# Each crate root forbids the clippy bans and float_arithmetic, so rustc refuses any allow or
# expect of them below it (E0453). The canary also proves that: for each evasion in its table
# (a renamed lint, a raw identifier, a macro-built attribute, an allow after a C raw string,
# the groups clippy::style, clippy::all, clippy::restriction and warnings, an inner allow), a
# copy holding that evasion over a banned use must fail to build, with E0453 or the ban.
#
# Entries marked `allow-invalid = true` name crates outside the build graph (hashbrown, ahash,
# rand, ...); they cannot be planted, and item 43 refuses that mark on a core, alloc or std path.
# Such an entry is planted the day its crate arrives: the canary fails while a crate an
# allow-invalid entry names is in the model crate's dependency graph (`cargo tree --all-features
# --target all`, so optional and other-target dependencies count), so the
# mark has to come off and the entry be compiled (M2-WP1 review, finding H).
# The copy and its build live under ${CARGO_TARGET_DIR:-<repo>/target}/sim-bans-canary.
#
# Two entry points expose the canary's own steps to its committed tests
# (tools/ci/sim-bans-canary.test.ts), so reverting either step fails a test:
#   bash tools/ci/sim-bans-canary.sh --list <clippy.toml>     the entries it plants
#   bash tools/ci/sim-bans-canary.sh --graph <Cargo.toml> <package> <clippy.toml>
#                                    the allow-invalid graph check, rc 1 on a violation
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

crates=(netcore-sim netcore-lockstep netcore-replication netcore-async)
mode=check
case "${1:-}" in
  "") ;;
  --control) mode=control; crates=(netcore-sim) ;;
  --list)
    [ "$#" -eq 2 ] || { echo "usage: sim-bans-canary.sh --list <clippy.toml>" >&2; exit 2; }
    mode=list ;;
  --graph)
    [ "$#" -eq 4 ] || { echo "usage: sim-bans-canary.sh --graph <Cargo.toml> <package> <clippy.toml>" >&2; exit 2; }
    mode=graph ;;
  *) echo "sim-bans-canary: unknown argument $1" >&2; exit 2 ;;
esac

fail() {
  echo "sim-bans-canary: FAIL: $*" >&2
  exit 1
}

# How each banned function is planted: as a function path, turbofished where clippy needs
# the generic arguments to name it. A banned type needs no entry: `use <path> as _;` names
# any type. A method ban with no entry here fails loudly below, so a new ban cannot go
# unplanted.
declare -A call=(
  ["std::time::Instant::now"]='let _ = std::time::Instant::now;'
  ["std::time::SystemTime::now"]='let _ = std::time::SystemTime::now;'
  ["std::hash::RandomState::new"]='let _ = std::hash::RandomState::new;'
  ["std::env::var"]='let _ = std::env::var::<&str>;'
  ["std::env::var_os"]='let _ = std::env::var_os::<&str>;'
  ["std::thread::spawn"]='let _ = std::thread::spawn::<fn(), ()>;'
  # The allow-invalid method bans, ready for the day their crate arrives (finding H).
  ["getrandom::getrandom"]='let _ = getrandom::getrandom;'
  ["getrandom::fill"]='let _ = getrandom::fill;'
  ["rand::random"]='let _ = rand::random::<u8>;'
  ["rand::thread_rng"]='let _ = rand::thread_rng;'
  ["rand::rng"]='let _ = rand::rng;'
)

# Every entry of a clippy.toml, `<kind> <path> <resolve|invalid>`, and below, the ones that
# must resolve (no allow-invalid) as `<kind> <path>`. Both are read
# by item sim-bans' own TOML parser (tools/ci/sim-bans-list.ts), so a ban the checker counts
# is a ban the canary plants, wherever on its line it is written.
all_entries() {
  node tools/ci/sim-bans-list.ts "$1" || fail "$1: the ban list does not parse"
}
entries() {
  local all
  all=$(all_entries "$1") || exit 1
  awk '$3 == "resolve" { print $1, $2 }' <<< "$all"
}

# The allow-invalid graph check: rc 1 when a crate an allow-invalid entry of <toml> names is
# in <package>'s dependency graph under <manifest>, which must then lose the mark.
graph_check() {
  local manifest=$1 pkg=$2 toml=$3 everything graph rc=0
  everything=$(all_entries "$toml") || return 2
  # Every feature and every target: an optional or target-specific dependency is in the
  # graph some build sees (M2-WP1 verification pass, V2).
  graph=$(cargo tree --manifest-path "$manifest" -p "$pkg" --locked --all-features --target all -e normal,build,dev --prefix none --format '{lib}') \
    || { echo "sim-bans-canary: FAIL: cargo tree -p $pkg failed" >&2; return 2; }
  [ -n "$graph" ] || { echo "sim-bans-canary: FAIL: cargo tree -p $pkg listed nothing; the graph check would read nothing" >&2; return 2; }
  while read -r kind path mark; do
    [ "$mark" = invalid ] || continue
    local krate=${path%%::*}
    if grep -qxF "$krate" <<< "$graph"; then
      echo "sim-bans-canary: $toml marks $path allow-invalid, but $krate is in $pkg's dependency graph: drop the mark so the canary compiles it" >&2
      rc=1
    fi
  done <<< "$everything"
  return "$rc"
}

case $mode in
  list) entries "$2"; exit 0 ;;
  graph) rc=0; graph_check "$2" "$3" "$4" || rc=$?; exit "$rc" ;;
esac

base="${CARGO_TARGET_DIR:-$root/target}/sim-bans-canary"
work="$base/src"
rm -rf "$work"
mkdir -p "$work"
files=$(git ls-files -- crates Cargo.toml Cargo.lock rust-toolchain.toml .cargo)
[ -n "$files" ] || fail "no workspace files to copy; the canary built nothing"
while IFS= read -r f; do
  mkdir -p "$work/$(dirname "$f")"
  cp "$f" "$work/$f"
done <<< "$files"

# The evasions: each wraps a banned use (an f64 parameter) in an attempt to silence the ban.
# `allow(warnings)` draws no E0453; the forbidden lint keeps its level, so the ban fires.
evasion_names=(renamed raw_ident macro_attr after_c_raw_string style all restriction warnings inner)
declare -A evasion=(
  [renamed]='#[allow(renamed_and_removed_lints, clippy::disallowed_type)]
pub fn sim_bans_evasion(_x: f64) {}'
  [raw_ident]='#[allow(clippy::r#disallowed_types)]
pub fn sim_bans_evasion(_x: f64) {}'
  [macro_attr]='macro_rules! sim_bans_q { ($a:meta, $i:item) => { #[$a] $i }; }
sim_bans_q!(allow(clippy::disallowed_types), pub fn sim_bans_evasion(_x: f64) {});'
  [after_c_raw_string]='pub const SIM_BANS_C: &core::ffi::CStr = cr#"x\"#;
#[allow(clippy::disallowed_types)]
pub fn sim_bans_evasion(_x: f64) {}'
  [style]='#[allow(clippy::style)]
pub fn sim_bans_evasion(_x: f64) {}'
  [all]='#[allow(clippy::all)]
pub fn sim_bans_evasion(_x: f64) {}'
  [restriction]='#[allow(clippy::restriction)]
pub fn sim_bans_evasion(_x: f64) {}'
  [warnings]='#[allow(warnings)]
pub fn sim_bans_evasion(_x: f64) {}'
  [inner]='pub mod sim_bans_evasion {
    #![allow(clippy::disallowed_types)]
    pub fn e(_x: f64) {}
}'
)

failed=0
checked=0
for c in "${crates[@]}"; do
  toml="crates/$c/clippy.toml"
  lib="$work/crates/$c/src/lib.rs"
  [ -f "$toml" ] || fail "$c has no clippy.toml"
  [ -f "$lib" ] || fail "$c has no src/lib.rs in the copy"
  list=$(entries "$toml") || exit 1
  [ -n "$list" ] || fail "$toml lists no ban that must resolve; the canary would plant nothing"
  # Every method ban, allow-invalid or not, has a planted call ready.
  everything=$(all_entries "$toml") || exit 1
  while read -r kind path _; do
    if [ "$kind" = method ] && [ -z "${call[$path]+x}" ]; then
      fail "$toml bans $path, which this script has no planted call for: add one to its table"
    fi
  done <<< "$everything"
  # An allow-invalid entry whose crate is in this crate's graph must be compiled instead.
  grc=0
  graph_check Cargo.toml "$c" "$toml" || grc=$?
  [ "$grc" -le 1 ] || fail "the graph check of $c read nothing"
  [ "$grc" -eq 0 ] || failed=1

  uses=""
  calls=""
  want=()
  while read -r kind path; do
    want+=("$path")
    if [ "$kind" = type ]; then
      uses+="    use $path as _;"$'\n'
    else
      [ -n "${call[$path]+x}" ] || fail "$toml bans $path, which this script has no planted call for: add one to its table"
      calls+="        ${call[$path]}"$'\n'
    fi
  done <<< "$list"

  if [ "$mode" = control ]; then
    # Remove the bans rather than silence them: inside the crate, the root forbid makes
    # silencing a build error.
    rm -f "$work/$toml"
    # The root's forbid, on one line or as rustfmt lays it out, through its closing `)]`.
    awk '/^#!\[forbid\(/ { skip = 1 } skip { if ($0 ~ /\)\]/) skip = 0; next } { print }' "$lib" >"$lib.tmp"
    cmp -s "$lib" "$lib.tmp" && fail "control: $c's root holds no forbid line to remove"
    mv "$lib.tmp" "$lib"
  fi
  cp "$lib" "$lib.orig"
  cat >> "$lib" <<EOF

extern crate std;

/// The determinism-ban canary's planted uses (tools/ci/sim-bans-canary.sh); never committed.
#[allow(unused_imports)]
pub mod sim_bans_canary {
$uses
    /// Every banned function, named as a value.
    pub fn calls() {
$calls    }

    /// Float arithmetic on literals, which names no float type: the crate root's
    /// forbid(clippy::float_arithmetic) is what catches it.
    pub fn float_literals() -> bool {
        let a = 1.5;
        a * 2.0 > 2.0
    }
}
EOF
  json="$base/$c.json"
  # rc is not the verdict: the bans reported in this crate are.
  (cd "$work" && CARGO_TARGET_DIR="$base/build" cargo clippy -p "$c" --locked --message-format=json -- -D warnings >"$json" 2>"$base/$c.stderr") || true
  mv "$lib.orig" "$lib"
  mine=$(grep -F "crates/$c#" "$json" || true)
  [ -n "$mine" ] || fail "cargo reported nothing for $c; the canary built nothing (see $base/$c.stderr)"
  # One "use of a disallowed type `X`" or "... method `X`" per planted entry, X as written.
  found=$(grep -oE 'use of a disallowed (type|method) `[^`]+`' <<< "$mine" | sed -E 's/.*`([^`]+)`$/\1/' | sort -u || true)
  missing=()
  for p in "${want[@]}"; do
    if ! grep -qxF "$p" <<< "$found"; then missing+=("$p"); fi
  done
  # The planted float arithmetic counts as one more ban.
  want+=("clippy::float_arithmetic")
  if ! grep -qF '"code":{"code":"clippy::float_arithmetic"' <<< "$mine"; then missing+=("clippy::float_arithmetic"); fi
  # The evasions: each must fail to build here (check), or build (control: no bans).
  for e in "${evasion_names[@]}"; do
    cp "$lib" "$lib.orig"
    printf '\n%s\n' "${evasion[$e]}" >>"$lib"
    ej="$base/$c.evasion-$e.json"
    erc=0
    (cd "$work" && CARGO_TARGET_DIR="$base/build" cargo clippy -p "$c" --locked --message-format=json -- -D warnings >"$ej" 2>"$base/$c.evasion-$e.stderr") || erc=$?
    mv "$lib.orig" "$lib"
    emine=$(grep -F "crates/$c#" "$ej" || true)
    if [ "$mode" = check ]; then
      if [ "$erc" -eq 0 ]; then
        echo "sim-bans-canary: $c builds with the $e evasion: it silences the bans" >&2
        failed=1
      elif ! grep -qE '"code":\{"code":"E0453"|use of a disallowed type' <<< "$emine"; then
        echo "sim-bans-canary: $c fails to build with the $e evasion, but not by E0453 or the ban (see $base/$c.evasion-$e.stderr)" >&2
        failed=1
      fi
    elif [ "$erc" -ne 0 ]; then
      fail "control: without the bans, $c does not build with the $e evasion, so the check's failure would prove nothing (see $base/$c.evasion-$e.stderr)"
    fi
  done
  checked=$((checked + 1))
  if [ "$mode" = check ]; then
    if [ "${#missing[@]}" -gt 0 ]; then
      echo "sim-bans-canary: $c does not ban ${missing[*]}" >&2
      failed=1
    else
      echo "sim-bans-canary: $c reports all ${#want[@]} planted bans; ${#evasion_names[@]} evasions checked"
    fi
  else
    # The control's canary is silenced, so a working check must find every ban missing, and
    # the crate must still have compiled.
    [ "${#missing[@]}" -eq "${#want[@]}" ] || fail "control: the silenced canary in $c still reported a ban, so the control proves nothing"
    grep -q '"reason":"compiler-artifact"' <<< "$mine" || fail "control: $c did not compile in the control (see $base/$c.stderr)"
  fi
done

[ "$checked" -eq "${#crates[@]}" ] || fail "checked $checked of ${#crates[@]} crates"
if [ "$mode" = control ]; then
  echo "sim-bans-canary: control OK: with its bans removed, ${crates[*]} reports none of them and builds every evasion, so the check would fail it"
elif [ "$failed" -ne 0 ]; then
  echo "sim-bans-canary: FAIL" >&2
  exit 1
else
  echo "sim-bans-canary: OK ($checked crates, each reporting every planted ban)"
fi
