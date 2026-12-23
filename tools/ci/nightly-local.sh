#!/usr/bin/env bash
# The local nightly: every job of .github/workflows/nightly.yml (and v2-mutants.yml, and the
# ci.yml steps that neither tools/check.sh nor the WSL leg runs) as a named leg on the
# development PC
# (CONTRIBUTING.md › CI › Local nightly).
#
#   bash tools/ci/nightly-local.sh --list               legs, their source workflow and scope
#   bash tools/ci/nightly-local.sh [all]                every leg whose scope is `all`
#   bash tools/ci/nightly-local.sh --only <leg,...>     those legs, in the order given
#
# Each leg prints `nightly-local: <leg> OK|FAIL (<detail>; <seconds>s)`. The LAST line is
# `nightly-local: OK|FAIL (legs=N ok=M fail=K)` and the exit status matches it (0 only when
# every selected leg passed; 2 on a usage error). Legs run one after another, never two at once.
#
# Legs, named <job>:<os> after the workflow job and the runner OS it runs on:
# - `:linux` legs run the job's commands under WSL2 through wsl-ci.sh, which mirrors the
#   COMMITTED HEAD (so a tree with uncommitted tracked changes is refused: both OS legs must
#   test one sha). WSL here is Ubuntu 26.04; the runner is ubuntu-24.04.
# - `:windows` legs run natively in this tree. This box is Windows 10 (19045); the runner is
#   windows-2025 (Server 2025).
# - `ci.<job>[.<part>]:<os>` legs are the ci.yml steps tools/check.sh (Windows) and the WSL
#   leg (Linux) do not run: the TS demo on both OSes; on Linux the clippy variants, canaries,
#   node tests and the lib --no-run build, the six-crate no_std builds, and supply chain's
#   guest deny, cargo vet, dependency rows and settings checklist. `ci.supply-chain.osv:windows`
#   runs osv-scanner natively: it reads only the lockfiles, so its verdict does not depend on
#   the OS, and its Linux binary is not installable from crates.io or npm.
# - `v2-mutants:linux` (about 2.5 h) has scope `long`: `all` leaves it out and says so; run it
#   with --only.
#
# Tools are checked, never installed: a leg FAILS with a named reason when a tool is missing
# or its version differs from the pin its workflow installs (read from the workflow file, so a
# bumped pin fails here until the box catches up). Nothing is skipped.
#
# Environment, required for every run but --list (unset or empty exits 2 before any leg):
#   NIGHTLY_LOCAL_WSL_CI      the path of your wsl-ci.sh, called as `bash wsl-ci.sh <repo> --
#                             <command...>`: it runs the command in a WSL copy of <repo>'s
#                             committed HEAD, prints `wsl-ci: PASS ...` or `wsl-ci: FAIL ...`
#                             as its last line, and exits with the command's status
#   NIGHTLY_LOCAL_WSL_DISK    a directory on the drive holding the WSL disk
# Environment, optional:
#   NIGHTLY_LOCAL_MIN_FREE_GB free space each leg needs before it starts (default 8); below
#                             it the leg fails and every later leg fails as not run
#   NIGHTLY_LOCAL_TIMEOUT     seconds per leg (default 21600, a hosted job's own limit)
#   FUZZ_SMOKE_SECONDS        passed to fuzz-smoke.sh (the workflow leaves it at its 60)
#   CARGO_TARGET_DIR, CARGO_BUILD_JOBS
#                             Windows legs use the caller's; Linux legs build in the WSL mirror
#                             with CARGO_BUILD_JOBS (default 4)
# Every leg sets CI=true and CARGO_INCREMENTAL=0 as the runner and the workflow do, and
# CARGO_TERM_COLOR=never (the workflow's `always` only colours the log).
#
# Measurement-sensitive legs run on this box's hardware, not a runner's: see CONTRIBUTING.md ›
# CI › Local nightly for which legs assert hard thresholds and which of those are wall-clock.
set -euo pipefail

self_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The root is this script's place in the tree, not git's answer: under a hook GIT_DIR is set and
# `git rev-parse --show-toplevel` answers the cwd.
root=$(cd "$self_dir/../.." && pwd)
cd "$root"

wsl_ci=${NIGHTLY_LOCAL_WSL_CI:-}
wsl_disk=${NIGHTLY_LOCAL_WSL_DISK:-}
min_free_gb=${NIGHTLY_LOCAL_MIN_FREE_GB:-8}
leg_timeout=${NIGHTLY_LOCAL_TIMEOUT:-21600}
jobs=${CARGO_BUILD_JOBS:-4}

# id|source workflow|scope. Order is run order: the detect job, then nightly.yml's jobs in its
# order (Linux before Windows), then the ci.yml gaps, then the long v2 mutant sweep.
LEGS='detect:linux|nightly|all
kani:linux|nightly|all
fuzz-smoke:linux|nightly|all
interop-impaired:linux|nightly|all
interop-impaired:windows|nightly|all
digests:linux|nightly|all
digests:windows|nightly|all
fixed-sqrt-exhaustive:linux|nightly|all
exit9:linux|nightly|all
exit9:windows|nightly|all
vectors-mutants:linux|nightly|all
vectors-coverage:linux|nightly|all
alloc-release:linux|nightly|all
alloc-release:windows|nightly|all
replication-reference:linux|nightly|all
ci.ts:linux|ci|all
ci.ts:windows|ci|all
ci.rust:linux|ci|all
ci.no-std:linux|ci|all
ci.supply-chain:linux|ci|all
ci.supply-chain.osv:windows|ci|all
v2-mutants:linux|v2-mutants|long'

usage() {
  echo "usage: nightly-local.sh [--list] [--only <leg,...>] [all]" >&2
  exit 2
}

leg_ids() { while IFS='|' read -r id _ _; do printf '%s\n' "$id"; done <<<"$LEGS"; }
leg_field() { # <id> <field 2|3>
  local id src scope
  while IFS='|' read -r id src scope; do
    if [ "$id" = "$1" ]; then
      if [ "$2" = 2 ]; then printf '%s\n' "$src"; else printf '%s\n' "$scope"; fi
      return 0
    fi
  done <<<"$LEGS"
  return 1
}

mode=all
only=""
case $# in
  0) ;;
  1)
    case $1 in
      --list) mode=list ;;
      all) ;;
      *) usage ;;
    esac
    ;;
  2)
    [ "$1" = --only ] && [ -n "$2" ] || usage
    mode=only
    only=$2
    ;;
  *) usage ;;
esac

if [ "$mode" = list ]; then
  while IFS='|' read -r id src scope; do printf '%s\t%s\t%s\n' "$id" "$src" "$scope"; done <<<"$LEGS"
  exit 0
fi

selected=()
if [ "$mode" = only ]; then
  IFS=, read -r -a wanted <<<"$only"
  for w in "${wanted[@]}"; do
    if ! leg_field "$w" 2 >/dev/null; then
      echo "nightly-local: no leg named '$w' (--list names them)" >&2
      exit 2
    fi
    selected+=("$w")
  done
else
  while IFS= read -r id; do
    if [ "$(leg_field "$id" 3)" = all ]; then
      selected+=("$id")
    else
      echo "nightly-local: $id is not in all (scope $(leg_field "$id" 3)); run it with --only $id"
    fi
  done < <(leg_ids)
fi
[ "${#selected[@]}" -gt 0 ] || usage

# No default: both paths belong to the machine, so a guess would be somebody else's.
for v in NIGHTLY_LOCAL_WSL_CI NIGHTLY_LOCAL_WSL_DISK; do
  if [ -z "${!v:-}" ]; then
    echo "nightly-local: $v is not set; it is required (this script's header says what it names)" >&2
    exit 2
  fi
done

# ---------------------------------------------------------------------------------------
# Pins, read from the files that set them. Each must name exactly one value.

pin() { # <file> <sed -E expression printing the value>
  local v
  [ -f "$1" ] || { echo "pin: $1 is missing"; return 1; }
  v=$(sed -nE "$2" "$1" | sort -u)
  case $v in
    '') echo "pin: none found in $1"; return 1 ;;
    *$'\n'*) echo "pin: more than one in $1: $(tr '\n' ' ' <<<"$v")"; return 1 ;;
  esac
  printf '%s\n' "$v"
}

pins() {
  local nightly=.github/workflows/nightly.yml ci=.github/workflows/ci.yml
  local toolchain fuzz_toolchain kani fuzz node deny vet osv
  toolchain=$(pin rust-toolchain.toml 's/^channel = "([^"]+)"$/\1/p') || { echo "$toolchain"; return 1; }
  fuzz_toolchain=$(pin "$nightly" 's/^.*rustup toolchain install (nightly-[0-9-]+).*$/\1/p') || { echo "$fuzz_toolchain"; return 1; }
  kani=$(pin "$nightly" 's/^.*cargo install --locked kani-verifier --version ([0-9][0-9.]*).*$/\1/p') || { echo "$kani"; return 1; }
  fuzz=$(pin "$nightly" 's/^.*tool: cargo-fuzz@([0-9][0-9.]*).*$/\1/p') || { echo "$fuzz"; return 1; }
  node=$(pin "$nightly" 's/^[[:space:]]*node-version: ([0-9]+)[[:space:]]*$/\1/p') || { echo "$node"; return 1; }
  deny=$(pin "$ci" 's/^.*tool: .*cargo-deny@([0-9][0-9.]*).*$/\1/p') || { echo "$deny"; return 1; }
  vet=$(pin "$ci" 's/^.*tool: .*cargo-vet@([0-9][0-9.]*).*$/\1/p') || { echo "$vet"; return 1; }
  osv=$(pin "$ci" 's/^.*tool: .*osv-scanner@([0-9][0-9.]*).*$/\1/p') || { echo "$osv"; return 1; }
  printf 'pin_toolchain=%q pin_fuzz_toolchain=%q pin_kani=%q pin_fuzz=%q pin_node=%q pin_deny=%q pin_vet=%q pin_osv=%q\n' \
    "$toolchain" "$fuzz_toolchain" "$kani" "$fuzz" "$node" "$deny" "$vet" "$osv"
}

# ---------------------------------------------------------------------------------------
# What every leg runs first, on either OS: the runner's environment and the tool checks.

read -r -d '' PREAMBLE <<'EOS' || true
set -euo pipefail
export CI=true CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
nl_fail() { echo "nightly-local-leg: FAIL ($*)"; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || nl_fail "tool missing: $1"; }
# need_version <tool> <pinned version> <probe command...>: the probe's first line must name it.
need_version() {
  local tool=$1 want=$2 got
  shift 2
  need_cmd "$1"
  got=$("$@" 2>&1) || nl_fail "$tool: '$*' failed"
  got=${got%%$'\n'*}
  got=${got%$'\r'}
  case " $got " in
    *" $want "* | *" v$want "*) ;;
    *) nl_fail "$tool: the workflow pins $want, this box has '$got'" ;;
  esac
}
need_node() {
  local major
  need_cmd node
  major=$(node -p 'process.versions.node.split(".")[0]')
  major=${major%$'\r'}
  [ "$major" = "$pin_node" ] || nl_fail "node: the workflow pins $pin_node, this box has $(node --version)"
}
need_toolchain() {
  local list
  need_cmd rustup
  list=$(rustup toolchain list) || nl_fail "rustup toolchain list failed"
  grep -qE "^$1-" <<<"$list" || nl_fail "rust toolchain $1 is not installed"
}
EOS

# The body of each leg: the job's own steps, after the checks that stand in for its setup
# steps (checkout is the mirror or this tree; rustup, setup-node and install-action are checks).
leg_body() {
  case $1 in
    detect:linux)
      cat <<'EOS'
list=$(sed -nE 's/^[[:space:]]*for c in (.*); do$/\1/p' .github/workflows/nightly.yml)
[ -n "$list" ] || nl_fail "nightly.yml's detect step names no check"
n=0
for c in $list; do
  [ -f "tools/ci/$c.sh" ] || nl_fail "tools/ci/$c.sh is missing, so nightly.yml would skip its job"
  n=$((n + 1))
done
echo "detect: OK ($n checks, each with its tools/ci script)"
EOS
      ;;
    kani:linux)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_version kani "$pin_kani" cargo-kani --version
bash tools/ci/kani.sh
EOS
      ;;
    fuzz-smoke:linux)
      cat <<'EOS'
need_toolchain "$pin_fuzz_toolchain"
need_node
need_version cargo-fuzz "$pin_fuzz" cargo-fuzz --version
echo "nightly-local: FUZZ_SMOKE_SECONDS=${FUZZ_SMOKE_SECONDS:-60}"
bash tools/ci/fuzz-smoke.sh
EOS
      ;;
    interop-impaired:*)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_node
bash tools/ci/interop-impaired.sh
EOS
      ;;
    digests:*)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_node
bash tools/ci/digests.sh
EOS
      ;;
    fixed-sqrt-exhaustive:linux)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
bash tools/ci/fixed-sqrt-exhaustive.sh
EOS
      ;;
    exit9:*)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_node
(cd ts && corepack pnpm install --frozen-lockfile)
bash tools/ci/exit9.sh
EOS
      ;;
    vectors-mutants:linux)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_cmd perl
bash tools/ci/vectors-mutants.sh
EOS
      ;;
    vectors-coverage:linux)
      cat <<'EOS'
need_node
(cd ts && corepack pnpm install --frozen-lockfile)
bash tools/ci/vectors-coverage.sh
EOS
      ;;
    alloc-release:*)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
bash tools/ci/alloc-release.sh
EOS
      ;;
    replication-reference:linux)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
bash tools/ci/replication-reference.sh
EOS
      ;;
    ci.ts:*)
      # check and vectors:check run in tools/check.sh (Windows) and the WSL leg (Linux).
      cat <<'EOS'
need_node
cd ts
corepack pnpm install --frozen-lockfile
corepack pnpm run demo
echo "ci.ts: OK (demo)"
EOS
      ;;
    ci.rust:linux)
      # fmt, the workspace clippy, the fuzz/ check and nextest run in the WSL leg.
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_node
cargo clippy -p netcore-base -p netcore-proto -p netcore-sim -p netcore-lockstep -p netcore-replication -p netcore-async --locked -- -D warnings
cargo clippy -p netcore-dst --all-targets --locked -- -D warnings
cargo clippy -p netcore-server --locked -- -D warnings
cargo clippy -p netcore-server --no-default-features --locked -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings
bash tools/ci/lint-canary.sh --control
bash tools/ci/lint-canary.sh
node --test tools/ci/sim-bans-canary.test.ts
bash tools/ci/sim-bans-canary.sh --control
bash tools/ci/sim-bans-canary.sh
node --test tools/ci/timing.test.ts
node --test tools/ci/v2-mutants-lane.test.ts tools/ci/v2-mutants-recheck.test.ts
cargo test -p netcore-proto --lib --locked --no-run
echo "ci.rust: OK (the Linux steps the WSL leg does not run)"
EOS
      ;;
    ci.no-std:linux)
      cat <<'EOS'
need_toolchain "$pin_toolchain"
cargo build -p netcore-base -p netcore-proto -p netcore-sim -p netcore-lockstep -p netcore-replication -p netcore-async --target wasm32-unknown-unknown --locked
cargo build -p netcore-base -p netcore-proto -p netcore-sim -p netcore-lockstep -p netcore-replication -p netcore-async --target x86_64-unknown-none --locked
echo "ci.no-std: OK (six crates, two targets)"
EOS
      ;;
    ci.supply-chain:linux)
      # The workspace and fuzz/ deny run in the WSL leg; osv-scanner is ci.supply-chain.osv.
      cat <<'EOS'
need_toolchain "$pin_toolchain"
need_node
need_version cargo-deny "$pin_deny" cargo-deny --version
need_version cargo-vet "$pin_vet" cargo-vet --version
cargo deny --locked --manifest-path crates/netcore-dst/guest/Cargo.toml check
cargo vet --locked
(cd fuzz && cargo vet --locked)
node tools/check-dependencies.ts
node --test tools/check-settings.test.ts
node tools/check-settings.ts
echo "ci.supply-chain: OK (guest deny, vet, dependency rows, settings checklist)"
EOS
      ;;
    ci.supply-chain.osv:windows)
      cat <<'EOS'
need_version osv-scanner "$pin_osv" osv-scanner --version
osv-scanner scan source -L Cargo.lock -L fuzz/Cargo.lock -L crates/netcore-dst/guest/Cargo.lock -L ts/pnpm-lock.yaml
echo "ci.supply-chain.osv: OK (four lockfiles)"
EOS
      ;;
    v2-mutants:linux)
      cat <<'EOS'
need_node
bash tools/ci/v2-mutants.sh
EOS
      ;;
    *) return 1 ;;
  esac
}

# Free space, in whole GB, on the drive holding the path (or its nearest existing ancestor).
free_gb() {
  local p=$1 kb
  while [ ! -e "$p" ] && [ "$p" != "$(dirname "$p")" ]; do p=$(dirname "$p"); done
  [ -e "$p" ] || return 1
  kb=$(df -Pk "$p" | awk 'NR == 2 { print $4 }') || return 1
  case $kb in '' | *[!0-9]*) return 1 ;; esac
  echo $((kb / 1048576))
}

# ---------------------------------------------------------------------------------------

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "nightly-local: refused: the tree has uncommitted tracked changes, and the Linux legs run the committed HEAD"
  echo "nightly-local: FAIL (legs=0 ok=0 fail=0)"
  exit 1
fi
sha=$(git rev-parse HEAD)
echo "nightly-local: head $sha; Windows legs on $(uname -s) here (the runner is windows-2025), Linux legs under WSL2 (the runner is ubuntu-24.04)"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

ok=0
fail=0
stopped=""
for id in "${selected[@]}"; do
  if [ -n "$stopped" ]; then
    echo "nightly-local: $id FAIL (not run: $stopped)"
    fail=$((fail + 1))
    continue
  fi
  started=$SECONDS
  os=${id##*:}
  log="$scratch/leg.log"
  : >"$log"
  detail=""
  rc=0

  if [ "$os" = linux ]; then disk_path=$wsl_disk; else disk_path=${CARGO_TARGET_DIR:-$root/target}; fi
  if ! gb=$(free_gb "$disk_path"); then
    detail="disk: cannot read the free space for $disk_path"
    rc=1
  elif [ "$gb" -lt "$min_free_gb" ]; then
    detail="disk: ${gb} GB free for $disk_path, below ${min_free_gb} GB"
    stopped="the run stopped at $id on low disk"
    rc=1
  elif ! pin_vars=$(pins); then
    detail=$pin_vars
    rc=1
  else
    script="$PREAMBLE
$pin_vars
export CARGO_BUILD_JOBS=$jobs
$(leg_body "$id")"
    echo "nightly-local: $id starting (${gb} GB free for $disk_path)"
    set +e
    if [ "$os" = linux ]; then
      if [ ! -f "$wsl_ci" ]; then
        detail="tool missing: wsl-ci.sh at $wsl_ci"
        rc=1
      else
        timeout "$leg_timeout" bash "$wsl_ci" "$root" -- bash -c "$script" 2>&1 | tee "$log"
        rc=${PIPESTATUS[0]}
        if [ "$rc" -eq 0 ] && ! tail -n 1 "$log" | grep -qE '^wsl-ci: PASS '; then
          detail="wsl-ci.sh exited 0 without a PASS verdict"
          rc=1
        fi
      fi
    else
      timeout "$leg_timeout" bash -c "$script" 2>&1 | tee "$log"
      rc=${PIPESTATUS[0]}
    fi
    set -e
  fi

  if [ -z "$detail" ]; then
    if [ "$rc" -eq 124 ]; then
      detail="timed out after ${leg_timeout}s"
    else
      # The leg's own verdict: a named leg failure, else its last line of output.
      detail=$(grep -E '^nightly-local-leg: FAIL ' "$log" | tail -n 1 | sed -E 's/^nightly-local-leg: FAIL \((.*)\)$/\1/' || true)
      if [ -z "$detail" ]; then
        detail=$(tr -d '\r' <"$log" | grep -vE '^wsl-ci: |^[[:space:]]*$' | tail -n 1 | cut -c1-200 || true)
        [ "$rc" -eq 0 ] || detail="rc=$rc: ${detail:-no output}"
      fi
    fi
  fi
  secs=$((SECONDS - started))
  if [ "$rc" -eq 0 ]; then
    echo "nightly-local: $id OK (${detail:-no output}; ${secs}s)"
    ok=$((ok + 1))
  else
    echo "nightly-local: $id FAIL (${detail}; ${secs}s)"
    fail=$((fail + 1))
  fi
done

total=$((ok + fail))
if [ "$fail" -eq 0 ] && [ "$total" -gt 0 ]; then
  echo "nightly-local: OK (legs=$total ok=$ok fail=$fail)"
  exit 0
fi
echo "nightly-local: FAIL (legs=$total ok=$ok fail=$fail)"
exit 1
