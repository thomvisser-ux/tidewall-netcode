//! Whole or sliced resync (`docs/m2/design/resilience.md` §6, M2-WP10; PLAN §6 K6; SPEC §7
//! M2 › Lockstep resync): the cost of serializing and hashing a lockstep state whole, at
//! the arena's size and at K6's ballast sizes (64 KiB, and the largest state whose State
//! message fits 2²⁰ bytes), against the §5 lockstep tick budget of 0.2 ms.
//!
//! The ballast sims are M2-WP11's; until they land, the ballast sizes are measured as their
//! floor: a serialization is at least a copy of its bytes, and the hash is FNV-1a 32 over
//! them (PROTOCOL §Determinism specification › State hash), so copy + hash bounds a real
//! codec's cost from below. The arena is measured through its own codec.
//!
//! Wall-clock, so ignored and never asserted (SPEC §5: timing is tracked, not gated): run in
//! release with `--ignored --nocapture`. The output recorded in
//! `docs/m2/baselines/breaker-sweep-v1.txt` is from the development PC; the §9.1 host
//! re-runs it (M2-WP11 B).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::hint::black_box;
use std::time::Instant;

use netcore_base::codec::Writer;
use netcore_base::hash::fnv1a32;
use netcore_dst::lockstep::state_hash;
use netcore_sim::arena::Arena;
use netcore_sim::{PlayerCount, Simulation, StateCodec};

/// The §5 lockstep tick budget at p99, ns.
const TICK_BUDGET_NS: f64 = 200_000.0;

/// The median of `rounds` timings of `f`, each over `reps` calls, in ns per call.
fn median_ns(rounds: usize, reps: usize, mut f: impl FnMut()) -> f64 {
    let mut v: Vec<f64> = (0..rounds)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..reps {
                f();
            }
            t.elapsed().as_nanos() as f64 / reps as f64
        })
        .collect();
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

#[test]
#[ignore = "wall-clock: run in release with --ignored --nocapture"]
fn resync_cost() {
    println!("## whole-state serialize + hash cost (resilience.md §6), median of 31 rounds");
    let sim = Arena::new();
    let state = sim.create(7, PlayerCount::new(32).unwrap()).unwrap();
    let codec = sim.state_codec();
    let mut buf = vec![0_u8; codec.max_len()];
    let arena_ns = median_ns(31, 20_000, || {
        let mut w = Writer::new(&mut buf);
        codec.encode(black_box(&state), &mut w).unwrap();
        black_box(fnv1a32(w.written().unwrap()));
    });
    assert_eq!(
        state_hash(&sim, &state).unwrap(),
        {
            let mut w = Writer::new(&mut buf);
            codec.encode(&state, &mut w).unwrap();
            fnv1a32(w.written().unwrap())
        },
        "the measured path is the state hash"
    );
    println!(
        "arena, 32 players ({} B max): {:.2} us, {:.2}% of the 0.2 ms tick",
        codec.max_len(),
        arena_ns / 1e3,
        arena_ns / TICK_BUDGET_NS * 100.0
    );
    // 2²⁰ less a State header's worst case (a few dozen bytes) is the K6 upper size; 2²⁰ is
    // close enough for a floor measurement.
    for bytes in [64 << 10, 1 << 20] {
        let src: Vec<u8> = (0..bytes).map(|i| (i * 131 % 251) as u8).collect();
        let mut dst = vec![0_u8; bytes];
        let reps = if bytes > 100_000 { 50 } else { 1_000 };
        let ns = median_ns(31, reps, || {
            dst.copy_from_slice(black_box(&src));
            black_box(fnv1a32(&dst));
        });
        let hash_ns = median_ns(31, reps, || {
            black_box(fnv1a32(black_box(&src)));
        });
        println!(
            "ballast floor {:>7} B: copy + hash {:.1} us ({:.0}% of the tick), hash alone {:.1} us",
            bytes,
            ns / 1e3,
            ns / TICK_BUDGET_NS * 100.0,
            hash_ns / 1e3
        );
    }
}
