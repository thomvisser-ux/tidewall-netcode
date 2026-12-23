//! The kit over the ballast (docs/m2/CONTRACTS.md C14 › The kit; budgets.md §1.1): L1–L7, the
//! meter's laws and every declaration, at K6's sizes and at the small sizes where a declaration
//! is tightest.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use core::mem::{size_of, size_of_val};
use core::num::NonZeroU32;

use netcore_base::codec::{Reader, Writer};
use netcore_dst::ballast::{Ballast, BallastState, Prop};
use netcore_sim::arena::ArenaInput;
use netcore_sim::kit::sims::{arena_input, arena_state};
use netcore_sim::kit::{KitConfig, KitRng, LockstepFuzz, check_lockstep};
use netcore_sim::{PlayerCount, SimError, Simulation, StateCodec};

struct BallastFuzz {
    sim: Ballast,
    players: PlayerCount,
}

impl LockstepFuzz for BallastFuzz {
    type Sim = Ballast;

    fn sim(&self) -> &Ballast {
        &self.sim
    }

    fn players(&self) -> PlayerCount {
        self.players
    }

    fn state(&self, rng: &mut KitRng) -> Result<BallastState, SimError> {
        let arena = arena_state(rng, self.players.get())?;
        let cap = usize::try_from(self.sim.props()).map_err(|_| SimError::Param)?;
        let mut props = Vec::with_capacity(cap);
        for _ in 0..self.sim.props() {
            props.push(Prop {
                x: rng.word().cast_signed(),
                y: rng.word().cast_signed(),
                vx: rng.word().cast_signed(),
                vy: rng.word().cast_signed(),
                tag: rng.word() >> rng.below(NonZeroU32::new(32).unwrap()),
            });
        }
        Ok(BallastState { arena, props })
    }

    fn input(&self, rng: &mut KitRng) -> ArenaInput {
        arena_input(rng)
    }

    /// Measured from outside the sim: the struct, the players' and the props' allocations by
    /// capacity, so a `Vec` that grew past its length counts.
    fn state_mem_bytes(&self, s: &BallastState) -> u64 {
        mem_bytes(s)
    }
}

fn mem_bytes(s: &BallastState) -> u64 {
    (size_of::<BallastState>()
        + size_of_val(s.arena.players())
        + s.props.capacity() * size_of::<Prop>()) as u64
}

fn run(props: u32, players: u8, cases: u32, shadow_ticks: u32) {
    let fuzz = BallastFuzz {
        sim: Ballast::new(props).unwrap(),
        players: PlayerCount::new(players).unwrap(),
    };
    let r = check_lockstep(
        &fuzz,
        KitConfig {
            seed: 0xBA11 ^ props,
            cases,
            shadow_ticks,
        },
    )
    .unwrap();
    assert_eq!(r.cases, cases);
    assert!(r.clean_steps > 0, "{r:?}");
    assert!(r.slices_run > 0, "{r:?}");
    assert_eq!(
        r.max_charged,
        fuzz.sim.max_step_wu(fuzz.players),
        "the worst charge is the declaration: {r:?}"
    );
}

#[test]
fn the_ballast_passes_the_kit_at_small_sizes() {
    for props in [0, 1, 5, 31, 32, 33, 127, 128] {
        run(props, 2, 400, 200);
        run(props, 32, 200, 100);
    }
}

/// K6's first size: `max_len` ≤ 64 KiB (budgets.md §1.2).
#[test]
fn the_ballast_passes_the_kit_at_64k() {
    run(3_087, 32, 12, 12);
}

/// K6's largest: the v2 State fits C6's 2²⁰-byte message.
#[test]
fn the_ballast_passes_the_kit_at_k6() {
    run(49_894, 32, 2, 2);
}

/// A decoded state is in memory within the declaration, at every size that matters. A `Vec`
/// grown by pushes reaches a capacity of 65,536 at K6's 49,894 props, 1.3 MB against a declared
/// 1.05 MB: found by the kit's declaration check.
#[test]
fn a_decoded_or_created_state_stays_within_the_declared_memory() {
    for props in [0, 5, 3_087, 49_894] {
        let sim = Ballast::new(props).unwrap();
        let s = sim.create_widest(1).unwrap();
        assert!(mem_bytes(&s) <= sim.max_state_mem_bytes(), "create {props}");
        let mut buf = vec![0_u8; sim.state_codec().max_len()];
        let mut w = Writer::new(&mut buf);
        sim.state_codec().encode(&s, &mut w).unwrap();
        let len = w.len();
        let mut r = Reader::new(&buf[..len]);
        let back = sim.state_codec().decode(&mut r).unwrap();
        assert_eq!(back, s);
        assert!(
            mem_bytes(&back) <= sim.max_state_mem_bytes(),
            "decode {props}: {} over {}",
            mem_bytes(&back),
            sim.max_state_mem_bytes()
        );
    }
}
