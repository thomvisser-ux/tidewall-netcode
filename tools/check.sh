#!/bin/sh
# The repo's full check on this OS: the pre-push gate (.githooks/pre-push) runs it, and CI
# runs the same steps per job (SPEC §6). The nightly-lane checks are not in it; they run in
# CI, or on the development PC through tools/ci/nightly-local.sh
# (CONTRIBUTING.md › CI › Local nightly).
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"

# An unwired clone must not pass silently. CI sets CI and skips only this test.
if [ -z "${CI:-}" ]; then
  if [ "$(git config core.hooksPath || true)" != ".githooks" ]; then
    echo "check: the pre-push hook is not wired; run: git config core.hooksPath .githooks" >&2
    exit 1
  fi
fi

step() { echo "check: $*"; }

step "TypeScript (ts/)"
(cd ts && corepack pnpm run --silent check)

step "Tidewall (games/tidewall, netcore's first consumer): types, then its tests"
node ts/node_modules/typescript/bin/tsc -p games/tidewall/tsconfig.json
node ts/node_modules/typescript/bin/tsc -p games/tidewall/web/tsconfig.json
node --test games/tidewall/tidewall.test.ts

step "conformance vectors drift (SPEC §4.10.1: regenerate, compare outside provenance)"
(cd ts && corepack pnpm run --silent vectors:check)

step "cargo fmt"
cargo fmt --all -- --check

step "cargo clippy"
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

step "cargo clippy, shipped configuration"
# The T0 crates without the test hooks: base and proto, and the M2 model crates.
cargo clippy -p netcore-base -p netcore-proto -p netcore-sim -p netcore-lockstep -p netcore-replication -p netcore-async --locked -- -D warnings

step "cargo clippy, the crates outside the workspace"
cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings

step "cargo clippy, netcore-dst alone"
# Alone, so feature unification with netcore-vectors and netcore-difftest cannot switch on
# netcore-proto's test-hooks for it: DST must build without them (docs/m2/CONTRACTS.md C16).
cargo clippy -p netcore-dst --all-targets --locked -- -D warnings

step "cargo clippy, netcore-server as it ships and as DST builds it"
# --all-features above switches on its test-hooks, which neither build has: its default (the
# runtime on) and DST's (no runtime, so no tokio and no socket; docs/m2/CONTRACTS.md C19).
cargo clippy -p netcore-server --locked -- -D warnings
cargo clippy -p netcore-server --no-default-features --locked -- -D warnings

step "netcore-dst's build holds no tokio and no netcore-io (C19: DST drives the shard without the runtime)"
dst_tree=$(cargo tree -p netcore-dst -e normal,dev --prefix none --locked)
# The instrument read the tree: netcore-server must be in it.
if ! printf '%s\n' "$dst_tree" | grep -q '^netcore-server '; then
  echo "check: netcore-dst's tree names no netcore-server; the check read nothing" >&2
  exit 1
fi
if printf '%s\n' "$dst_tree" | grep -qE '^(tokio|netcore-io) '; then
  echo "check: netcore-dst's build pulls in the runtime (tokio or netcore-io)" >&2
  exit 1
fi

step "untrusted-input lint canary (checklist item 44): its control, then every crate"
bash tools/ci/lint-canary.sh --control
bash tools/ci/lint-canary.sh

step "determinism-ban canary (checklist item 43): its tests, its control, then every model crate"
node --test tools/ci/sim-bans-canary.test.ts
bash tools/ci/sim-bans-canary.sh --control
bash tools/ci/sim-bans-canary.sh

step "the C12 timing script's refusals (its M1 records are signed-off evidence)"
node --test tools/ci/timing.test.ts

step "the v2 mutant lane's decisions, on a stub, and its flake recheck's (the sweep itself is its own workflow)"
node --test tools/ci/v2-mutants-lane.test.ts tools/ci/v2-mutants-recheck.test.ts

step "the local nightly: its script's refusals, then a leg for every nightly.yml and v2-mutants.yml job"
# tools/ci/nightly-local.sh runs the nightly lane on the development PC; a job it has no leg
# for would never run there (CONTRIBUTING.md › CI › Local nightly).
node --test tools/ci/nightly-local.test.ts tools/ci/nightly-local-coverage.test.ts
node tools/ci/nightly-local-coverage.ts

step "the lib tests build without the test-hooks feature"
# A unit test that reaches a feature-gated hook compiles under --all-features and nowhere else.
cargo test -p netcore-proto --lib --locked --no-run

step "cargo nextest"
cargo nextest run --workspace --all-features --locked

step "no_std builds (exit 7)"
# base and proto (M1 exit 7), and the M2 model crates, which are no_std + alloc T0 crates
# (SPEC §3) and build for wasm32 from M2-WP0 on (docs/m2/PLAN.md §6 K3/K4).
for target in wasm32-unknown-unknown x86_64-unknown-none; do
  cargo build -p netcore-base -p netcore-proto -p netcore-sim -p netcore-lockstep -p netcore-replication -p netcore-async --target "$target" --locked
done

step "cargo deny"
cargo deny --locked check
cargo deny --locked --manifest-path fuzz/Cargo.toml check
cargo deny --locked --manifest-path crates/netcore-dst/guest/Cargo.toml check

step "cargo vet"
cargo vet --locked
(cd fuzz && cargo vet --locked)

step "dependency rows"
node tools/check-dependencies.ts

step "coding-preferences settings checklist (exit 5)"
# docs/settings-checklist.md: its negative controls first (each violation must be caught),
# then the repo itself.
node --test tools/check-settings.test.ts
node tools/check-settings.ts

step "workflow script references"
# A workflow step that runs a missing script fails only when CI runs it, and the nightly lane
# may not run for weeks: tools/ci/digests.sh was referenced
# from WP0 on and never existed. Comment lines are skipped; a sweep that finds no reference
# fails rather than passing on nothing.
refs=$(grep -hvE '^[[:space:]]*#' .github/workflows/*.yml | grep -oE 'tools/[A-Za-z0-9_./-]+\.(sh|ts)' | sort -u)
if [ -z "$refs" ]; then
  echo "check: found no tools/ script reference in .github/workflows; the sweep read nothing" >&2
  exit 1
fi
for f in $refs; do
  if [ ! -f "$f" ]; then
    echo "check: a workflow runs $f, which does not exist" >&2
    exit 1
  fi
done

step "AEAD and HMAC state wiping (CONTRACTS.md erratum C-E1; docs/m2/CONTRACTS.md C4v2)"
features=$(cargo tree -p netcore-proto -e features --edges normal --locked)
# Anchored on the crate name: "poly1305" alone would also match "chacha20poly1305".
for crate in poly1305 block-buffer chacha20 sha2; do
  if ! printf '%s\n' "$features" | grep -qE "(^|[^a-z0-9_-])$crate feature \"zeroize\""; then
    echo "check: netcore-proto's tree lacks $crate feature \"zeroize\": the AEAD or HMAC state would not be wiped" >&2
    exit 1
  fi
done

# osv-scanner and the fuzz/ compile check run in CI (ci.yml): the first is a Linux
# binary there, and libFuzzer's C++ build is a Linux concern.

echo "check: OK"
