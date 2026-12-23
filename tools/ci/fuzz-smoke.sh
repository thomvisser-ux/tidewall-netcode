#!/usr/bin/env bash
# The fuzz smoke (SPEC M1 exit 3; CONTRACTS.md C9 › Liveness). Linux only: cargo-fuzz and
# libFuzzer. Runs nightly in CI (nightly.yml › fuzz-smoke) and, under the
# development-PC fallback, in WSL2:
#   bash tools/ci/fuzz-smoke.sh
#
# 1. Builds the 14 C9 targets, the C9v2 targets (M2-WP21) and the model-crate targets twice with cargo-fuzz: the normal
#    build, and the canary build (--cfg netcore_canary) in its own target directory, so
#    neither reuses the other's workspace-crate artifacts.
# 2. Normal build, per target: libFuzzer runs differentially against the TS oracle
#    (NETCORE_ORACLE) from a copy of the committed corpus, for FUZZ_SMOKE_SECONDS seconds
#    (default 60). A crash (a divergence, a harness failure, an oracle failure or a panic)
#    fails the smoke, and its input is kept under FUZZ_SMOKE_ARTIFACTS when that is set.
# 3. Canary build, per target: each canary seed must crash with its planted canary
#    reported, and a libFuzzer run from the corpus must report one within 2^20 executions.
# 4. The replay binary, normal build: the committed corpus replays with no divergence and
#    every class and code reached; canary build: both canaries of every target reported.
# 5. The M2 model-crate targets (M2-WP1's sim_arena_* codecs; M2-WP17's sim_tictactoe_*; M2-WP2's lockstep_inputs on the
#    server side, lockstep_state and lockstep_confirm on the client side, and lockstep_sequence,
#    message sequences on one client, seeded with the review A and B attacks; M2-WP3's
#    replication_input on the server side and replication_snapshot on the client side), which
#    are not C9 targets: no oracle, no canary and no committed corpus (the replay binary knows
#    only C9's). Each runs for FUZZ_SMOKE_SECONDS from its seeds in fuzz/seeds/<target>, if any
#    (sim_arena_state: one maximal 697-byte state; the lockstep and replication targets:
#    accepted messages from vectors/v1), and M2-WP13's v2_* wire decoders; a panic, a broken codec
#    law or a broken model property or invariant is a crash. Each v2_* target must also still accept
#    every committed seed (fuzz/seeds/<target>, written by the vector generator), with an empty input
#    as the control that must be refused: a target that stops reaching its decoder fails loudly.
#    async_log's seeds are the TS generator's too (ts/src/conformance/gen/cli.ts gen-async; vectors:check
#    compares them), and netcore-async's the_fuzz_seeds_reach_past_the_session_check holds each to its depth.
#
# The committed corpus is never written. The last line is the verdict.
set -euo pipefail

# cargo-fuzz sets RUSTFLAGS, and a RUSTFLAGS variable replaces .cargo/config.toml's rustflags,
# so fuzz binaries and the replay would otherwise run an AEAD backend that never ships. The
# compile-time assert in crates/netcore-proto/src/lib.rs refuses that, in every build below, the
# replay's included. cargo-fuzz appends what it finds here.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg poly1305_backend=\"soft\""

root=$(git rev-parse --show-toplevel)
cd "$root"
toolchain=${FUZZ_TOOLCHAIN:-nightly-2026-09-27}
seconds=${FUZZ_SMOKE_SECONDS:-60}
target_root=${FUZZ_SMOKE_TARGET_DIR:-$root/fuzz/target/smoke}
oracle="$root/ts/src/conformance/oracle/main.ts"
canary_runs=1048576 # 2^20 (C9)
max_len=8192
triple=x86_64-unknown-linux-gnu
targets=(varu vari primitives runs rows sealed_header connect_request token_plaintext
  token_open_random client_token reliable_packet_decode replay_ops reliable_receiver_trace
  conn_trace keyschedule cookie token_v2 connect_request_v2 cookie_reply challenge challenge_response refuse refuse_plaintext blob addr_set client_token_v2 short_header counter_reconstruct reliable_packet_v2 disconnect lockstep_state_v2 lockstep_inputs_v2 lockstep_confirm_v2 replication_welcome_v2 replication_input_v2 replication_snapshot_v2 replication_apply_v2 receiver_trace_v2 handshake_trace_v2 key_phase_trace_v2 migration_trace_v2)
model_targets=(sim_arena_input sim_arena_state sim_tictactoe_input sim_tictactoe_state lockstep_inputs lockstep_state lockstep_confirm
  lockstep_sequence lockstep_v2_inputs lockstep_v2_state lockstep_v2_confirm lockstep_v2_sequence
  replication_input replication_snapshot replication_v2_input replication_v2_snapshot
  v2_connect_request v2_cookie_reply v2_challenge v2_challenge_response v2_refuse
  v2_token_plaintext v2_client_token v2_blob_plaintext v2_open_blob v2_short_header v2_disconnect v2_reliable_plaintext
  v2_addr_set async_log)

fail() {
  echo "fuzz-smoke: FAIL: $*"
  exit 1
}

case $seconds in '' | *[!0-9]*) fail "FUZZ_SMOKE_SECONDS=$seconds is not a whole number" ;; esac
[ "$seconds" -ge 1 ] || fail "FUZZ_SMOKE_SECONDS must be at least 1"
[ -f "$oracle" ] || fail "no TS oracle at $oracle"
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' \
  || fail "the TS oracle needs Node 24 or later (found $(node --version))"
# The fuzz targets refuse to run without it: a smoke that compared nothing would pass.
export NETCORE_ORACLE="$oracle"

# Every target the manifest declares is one this script runs, and the reverse.
declared=$(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | grep -v '^netcore-fuzz$' | sort)
listed=$(printf '%s\n' "${targets[@]}" "${model_targets[@]}" | sort)
[ "$declared" = "$listed" ] || fail "fuzz/Cargo.toml's targets differ from this script's list"
for t in "${targets[@]}"; do
  for c in canary-verdict canary-output; do
    [ -f "fuzz/corpus/$t/seed-$c" ] || fail "fuzz/corpus/$t has no seed-$c"
  done
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "fuzz-smoke: building the normal and canary targets ($toolchain)"
# cargo-fuzz takes no --locked (0.13.2 rejects it, measured 2026-10-16; exempt in
# tools/check-settings.ts): refuse a lockfile it would have to change, first.
cargo +"$toolchain" metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml \
  >/dev/null 2>"$work/metadata.log" \
  || { cat "$work/metadata.log"; fail "fuzz/Cargo.lock is not current (cargo --locked)"; }
cargo +"$toolchain" fuzz build --target "$triple" --target-dir "$target_root/normal" >"$work/build.log" 2>&1 \
  || { tail -n 40 "$work/build.log"; fail "cargo fuzz build"; }
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg netcore_canary" \
  cargo +"$toolchain" fuzz build --target "$triple" --target-dir "$target_root/canary" >"$work/build-canary.log" 2>&1 \
  || { tail -n 40 "$work/build-canary.log"; fail "cargo fuzz build (canary)"; }

total_execs=0
canaries=0
for t in "${targets[@]}"; do
  bin="$target_root/normal/$triple/release/$t"
  cbin="$target_root/canary/$triple/release/$t"
  [ -x "$bin" ] && [ -x "$cbin" ] || fail "$t: a fuzz binary is missing"

  # Normal build: a differential run from the committed corpus.
  mkdir -p "$work/corpus/$t" "$work/artifacts/$t"
  cp -rp "fuzz/corpus/$t/." "$work/corpus/$t/"
  log="$work/$t.log"
  if ! "$bin" -max_total_time="$seconds" -max_len="$max_len" -timeout=30 \
    -rss_limit_mb=4096 -print_final_stats=1 -artifact_prefix="$work/artifacts/$t/" \
    "$work/corpus/$t" >"$log" 2>&1; then
    grep -E 'DIVERGENCE|harness|oracle|panicked|ERROR' "$log" | head -n 20 || true
    tail -n 30 "$log"
    if [ -n "${FUZZ_SMOKE_ARTIFACTS:-}" ]; then
      mkdir -p "$FUZZ_SMOKE_ARTIFACTS/$t"
      cp -rp "$work/artifacts/$t/." "$FUZZ_SMOKE_ARTIFACTS/$t/"
    fi
    fail "$t: the differential run crashed"
  fi
  execs=$(sed -n 's/^stat::number_of_executed_units: *\([0-9]*\)$/\1/p' "$log" | tail -n 1)
  [ -n "$execs" ] && [ "$execs" -gt 0 ] || { tail -n 20 "$log"; fail "$t: no executions counted"; }
  total_execs=$((total_execs + execs))

  # Canary build: each canary seed, then a libFuzzer run from the corpus.
  for c in canary-verdict canary-output; do
    clog="$work/$t-$c.log"
    if "$cbin" -artifact_prefix="$work/artifacts/$t/canary-" "fuzz/corpus/$t/seed-$c" >"$clog" 2>&1; then
      fail "$t: the canary build passed seed-$c: the comparison is not live"
    fi
    grep -q 'DIVERGENCE.*(planted canary)' "$clog" || { tail -n 20 "$clog"; fail "$t: seed-$c crashed without a planted-canary divergence"; }
    canaries=$((canaries + 1))
  done
  mkdir -p "$work/canary-corpus/$t"
  cp -rp "fuzz/corpus/$t/." "$work/canary-corpus/$t/"
  clog="$work/$t-canary-run.log"
  if "$cbin" -runs="$canary_runs" -max_len="$max_len" -timeout=30 \
    -artifact_prefix="$work/artifacts/$t/canary-" "$work/canary-corpus/$t" >"$clog" 2>&1; then
    fail "$t: a canary-build run of $canary_runs executions reported no canary"
  fi
  grep -q 'DIVERGENCE.*(planted canary)' "$clog" || { tail -n 20 "$clog"; fail "$t: the canary-build run crashed without a planted canary"; }
  echo "fuzz-smoke: $t: $execs differential executions in ${seconds}s, no crash; both canaries reported"
done

# The model-crate codec targets: a run each, from their seeds under fuzz/seeds/<target>
# (outside fuzz/corpus, whose directories the replay binary reads as C9 targets).
model_execs=0
v2_seeds=0
for t in "${model_targets[@]}"; do
  bin="$target_root/normal/$triple/release/$t"
  [ -x "$bin" ] || fail "$t: the fuzz binary is missing"
  case $t in
    v2_*)
      [ -d "fuzz/seeds/$t" ] || fail "$t: no seeds in fuzz/seeds/$t"
      : >"$work/empty-input"
      if NETCORE_FUZZ_REQUIRE_ACCEPT=1 "$bin" "$work/empty-input" >/dev/null 2>&1; then
        fail "$t: the accept check passed an empty input, so it proves nothing"
      fi
      seen=0
      for seed in "fuzz/seeds/$t"/*; do
        NETCORE_FUZZ_REQUIRE_ACCEPT=1 "$bin" "$seed" >/dev/null 2>&1 \
          || fail "$t: seed $seed is no longer accepted"
        seen=$((seen + 1))
      done
      [ "$seen" -ge 1 ] || fail "$t: fuzz/seeds/$t is empty"
      v2_seeds=$((v2_seeds + seen))
      ;;
  esac
  mkdir -p "$work/corpus/$t" "$work/artifacts/$t"
  if [ -d "fuzz/seeds/$t" ]; then cp -rp "fuzz/seeds/$t/." "$work/corpus/$t/"; fi
  log="$work/$t.log"
  if ! "$bin" -max_total_time="$seconds" -max_len="$max_len" -timeout=30 \
    -rss_limit_mb=4096 -print_final_stats=1 -artifact_prefix="$work/artifacts/$t/" \
    "$work/corpus/$t" >"$log" 2>&1; then
    grep -E 'panicked|ERROR' "$log" | head -n 20 || true
    tail -n 30 "$log"
    if [ -n "${FUZZ_SMOKE_ARTIFACTS:-}" ]; then
      mkdir -p "$FUZZ_SMOKE_ARTIFACTS/$t"
      cp -rp "$work/artifacts/$t/." "$FUZZ_SMOKE_ARTIFACTS/$t/"
    fi
    fail "$t: the run crashed"
  fi
  execs=$(sed -n 's/^stat::number_of_executed_units: *\([0-9]*\)$/\1/p' "$log" | tail -n 1)
  [ -n "$execs" ] && [ "$execs" -gt 0 ] || { tail -n 20 "$log"; fail "$t: no executions counted"; }
  model_execs=$((model_execs + execs))
  echo "fuzz-smoke: $t: $execs executions in ${seconds}s, no crash"
done

# The corpus replay, on both builds.
echo "fuzz-smoke: replaying the committed corpus"
cargo +"$toolchain" build --locked -p netcore-difftest --bin replay \
  --target-dir "$target_root/replay" >"$work/replay-build.log" 2>&1 \
  || { tail -n 40 "$work/replay-build.log"; fail "building the replay binary"; }
"$target_root/replay/debug/replay" --oracle "$oracle" --require-coverage fuzz/corpus \
  >"$work/replay.log" 2>&1 || { cat "$work/replay.log"; fail "the corpus replay"; }
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg netcore_canary" \
  cargo +"$toolchain" build --locked -p netcore-difftest --bin replay \
  --target-dir "$target_root/replay-canary" >"$work/replay-canary-build.log" 2>&1 \
  || { tail -n 40 "$work/replay-canary-build.log"; fail "building the canary replay binary"; }
"$target_root/replay-canary/debug/replay" --oracle "$oracle" --expect-canaries fuzz/corpus \
  >"$work/replay-canary.log" 2>&1 || { cat "$work/replay-canary.log"; fail "the canary-build corpus replay"; }

echo "fuzz-smoke: v2 seeds accepted: $v2_seeds"
echo "fuzz-smoke: PASS targets=${#targets[@]} seconds_per_target=$seconds executions=$total_execs canaries=$canaries model_targets=${#model_targets[@]} model_executions=$model_execs replay=normal+canary"
