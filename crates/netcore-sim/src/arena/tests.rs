//! The lockstep arena against the TS reference's rules: spawn columns, the step, the
//! pickups, the faults, and `botInput`. The per-tick hashes against TS itself are the
//! `arena_hash` vectors (netcore-vectors).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::collections::BTreeSet;
use std::vec;
use std::vec::Vec;

use netcore_base::fixed::Fx;

use crate::meter::Meter;
use netcore_base::rng::Xoshiro128ss;

use super::{
    ACCEL, ARENA, Arena, ArenaInput, ArenaPlayer, ArenaState, Axis, BOOST_ACCEL, DRAG, MAX_SPEED,
    bot_input,
};
use crate::{PlayerCount, SimError, Simulation, Slot, Tick};

fn count(n: u8) -> PlayerCount {
    PlayerCount::new(n).unwrap()
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

#[test]
fn the_constants_are_ts_fx_ratios() {
    assert_eq!(Fx::ratio(1, 4), Ok(ACCEL));
    assert_eq!(Fx::ratio(1, 2), Ok(BOOST_ACCEL));
    assert_eq!(Fx::ratio(9, 10), Ok(DRAG));
    assert_eq!(MAX_SPEED, Fx(3 << 16));
    assert_eq!(ARENA, Fx(100 << 16));
}

/// TS's spawn columns, `(10 + i × 80 / max(1, n − 1)) | 0`, printed by Node 24 for these
/// player counts: the oracle, written out because the model crates ban floats even in tests.
const TS_COLUMNS: [(u8, &[i32]); 5] = [
    (1, &[10]),
    (2, &[10, 90]),
    (3, &[10, 50, 90]),
    (7, &[10, 23, 36, 50, 63, 76, 90]),
    (
        32,
        &[
            10, 12, 15, 17, 20, 22, 25, 28, 30, 33, 35, 38, 40, 43, 46, 48, 51, 53, 56, 59, 61, 64,
            66, 69, 71, 74, 77, 79, 82, 84, 87, 90,
        ],
    ),
];

#[test]
fn create_spawns_ts_columns_and_places_the_coin() {
    let sim = Arena::new();
    for (n, columns) in TS_COLUMNS {
        let s = sim.create(9, count(n)).unwrap();
        let xs: Vec<Fx> = s.players().iter().map(|p| p.x).collect();
        let want: Vec<Fx> = columns.iter().map(|&c| Fx::from_int(c)).collect();
        assert_eq!(xs, want, "n={n}");
    }
    for n in 1..=32_u8 {
        let s = sim.create(9, count(n)).unwrap();
        assert_eq!(s.players().len(), usize::from(n));
        for p in s.players() {
            assert_eq!(p.y, Fx::from_int(50));
            assert_eq!((p.vx, p.vy, p.score), (Fx::ZERO, Fx::ZERO, 0));
        }
        // The coin is two draws below 100 from the seeded RNG.
        let mut rng = Xoshiro128ss::seed(9);
        let bound = core::num::NonZeroU32::new(100).unwrap();
        let cx = rng.int(bound);
        let cy = rng.int(bound);
        assert_eq!(
            (s.coin_x, s.coin_y),
            (Fx::from_int(cx as i32), Fx::from_int(cy as i32))
        );
        assert_eq!(s.rng, rng);
    }
}

#[test]
fn step_refuses_another_input_count() {
    let sim = Arena::new();
    let mut s = sim.create(1, count(3)).unwrap();
    let before = s.clone();
    let two = [ArenaInput::default(); 2];
    assert_eq!(
        sim.step(&mut s, &two, tick(0), &mut Meter::new(u64::MAX)),
        Err(SimError::InputCount)
    );
    assert_eq!(s, before);
}

#[test]
fn step_moves_drags_clamps_and_draws() {
    let sim = Arena::new();
    let mut s = sim.create(5, count(1)).unwrap();
    s.coin_x = Fx::from_int(0);
    s.coin_y = Fx::from_int(0);
    let right = ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: true,
    };
    let rng_before = s.rng;
    sim.step(&mut s, &[right], tick(0), &mut Meter::new(u64::MAX))
        .unwrap();
    let p = s.players()[0];
    assert_eq!(p.vx, BOOST_ACCEL);
    assert_eq!(p.vy, -BOOST_ACCEL);
    assert_eq!(p.x, Fx::from_int(10) + BOOST_ACCEL);
    assert_eq!(p.y, Fx::from_int(50) - BOOST_ACCEL);
    let mut r = rng_before;
    r.next();
    assert_eq!(s.rng, r, "one ambient draw per tick, and no coin draw");
    // Many ticks to the right: the speed saturates at MAX_SPEED and x at ARENA.
    for t in 1..200 {
        sim.step(&mut s, &[right], tick(t), &mut Meter::new(u64::MAX))
            .unwrap();
    }
    let p = s.players()[0];
    assert!(p.vx <= MAX_SPEED && p.vx > Fx::from_int(2));
    assert_eq!(p.x, ARENA);
    assert_eq!(p.y, Fx::ZERO);
}

#[test]
fn a_pickup_scores_and_moves_the_coin_in_slot_order() {
    let sim = Arena::new();
    let mut s = sim.create(11, count(2)).unwrap();
    // Both players on the coin: slot 0 takes it, and slot 1 then tests the new coin.
    s.coin_x = Fx::from_int(40);
    s.coin_y = Fx::from_int(40);
    for p in s.players_mut() {
        p.x = Fx::from_int(40);
        p.y = Fx::from_int(40);
    }
    let mut want = s.rng;
    let bound = core::num::NonZeroU32::new(100).unwrap();
    let (nx, ny) = (want.int(bound), want.int(bound));
    sim.step(
        &mut s,
        &[ArenaInput::default(); 2],
        tick(0),
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(s.players()[0].score, 1);
    let second = (Fx::from_int(nx as i32), Fx::from_int(ny as i32));
    let near = |a: Fx, b: Fx| (i64::from(a.0) - i64::from(b.0)).abs() < 3 << 16;
    let p1 = s.players()[1];
    let p1_scores = near(p1.x, second.0) && near(p1.y, second.1);
    assert_eq!(p1.score, u32::from(p1_scores));
}

fn one_player(p: ArenaPlayer) -> ArenaState {
    ArenaState::new(
        Xoshiro128ss::seed(1),
        Fx::from_int(0),
        Fx::from_int(0),
        vec![p],
    )
    .unwrap()
}

#[test]
fn a_position_sum_outside_int32_is_the_ts_fault() {
    let sim = Arena::new();
    // TS: fxClamp(p.x + p.vx, 0, ARENA) with p.x + p.vx > INT_MAX faults in int32().
    let mut s = one_player(ArenaPlayer {
        x: Fx(i32::MAX),
        vx: MAX_SPEED,
        ..ArenaPlayer::default()
    });
    let right = ArenaInput {
        dx: Axis::Pos,
        ..ArenaInput::default()
    };
    assert_eq!(
        sim.step(&mut s, &[right], tick(0), &mut Meter::new(u64::MAX)),
        Err(SimError::Overflow)
    );
    // Below INT_MAX the sum is in range, and clamps to ARENA.
    let mut s = one_player(ArenaPlayer {
        x: Fx(i32::MAX - (1 << 20)),
        ..ArenaPlayer::default()
    });
    sim.step(
        &mut s,
        &[ArenaInput::default()],
        tick(0),
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(s.players()[0].x, ARENA);
    // A hostile velocity is dragged and clamped, never a fault (fxMul is total).
    let mut s = one_player(ArenaPlayer {
        vx: Fx(i32::MIN),
        vy: Fx(i32::MAX),
        x: Fx::from_int(50),
        y: Fx::from_int(50),
        score: 0,
    });
    sim.step(
        &mut s,
        &[ArenaInput::default()],
        tick(0),
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(
        (s.players()[0].vx, s.players()[0].vy),
        (-MAX_SPEED, MAX_SPEED)
    );
}

/// One player at `(x, y)` moving at `(vx, vy)`, stepped once with no stick: the velocity
/// after the drag is `fxMul(v, DRAG)`, so `x + vx'` is exactly the sum TS checks.
fn step_one(x: i32, y: i32, vx: Fx, vy: Fx) -> Result<ArenaPlayer, SimError> {
    let sim = Arena::new();
    let mut s = one_player(ArenaPlayer {
        x: Fx(x),
        y: Fx(y),
        vx,
        vy,
        score: 0,
    });
    sim.step(
        &mut s,
        &[ArenaInput::default()],
        tick(0),
        &mut Meter::new(u64::MAX),
    )?;
    Ok(s.players()[0])
}

#[test]
fn the_int32_bound_holds_on_both_axes_and_both_sides() {
    // Review C: each axis and side, one past the bound (a fault) and exactly at it (in
    // range, then clamped). The same cases are arena_hash records, from TS.
    let v = MAX_SPEED.mul(DRAG).0;
    let (fx_max, fx_min) = (i32::MAX - v, i32::MIN + v);
    let mid = 50 << 16;
    let (pos, neg) = (MAX_SPEED, -MAX_SPEED);
    let z = Fx::ZERO;
    assert_eq!(step_one(fx_max + 1, mid, pos, z), Err(SimError::Overflow));
    assert_eq!(step_one(fx_min - 1, mid, neg, z), Err(SimError::Overflow));
    assert_eq!(step_one(mid, fx_max + 1, z, pos), Err(SimError::Overflow));
    assert_eq!(step_one(mid, fx_min - 1, z, neg), Err(SimError::Overflow));
    assert_eq!(step_one(fx_max, mid, pos, z).map(|p| p.x), Ok(ARENA));
    assert_eq!(step_one(fx_min, mid, neg, z).map(|p| p.x), Ok(Fx::ZERO));
    assert_eq!(step_one(mid, fx_max, z, pos).map(|p| p.y), Ok(ARENA));
    assert_eq!(step_one(mid, fx_min, z, neg).map(|p| p.y), Ok(Fx::ZERO));
}

#[test]
fn a_pickup_needs_a_distance_under_3_on_each_axis() {
    // Review F: TS's test is strict (dx < 3 and dy < 3). With no velocity and no stick the
    // player stays put, so the distance tested is exactly the one set here.
    let sim = Arena::new();
    let score = |x: i32, y: i32| -> u32 {
        let mut s = ArenaState::new(
            Xoshiro128ss::seed(13),
            Fx::from_int(30),
            Fx::from_int(30),
            vec![ArenaPlayer {
                x: Fx(x),
                y: Fx(y),
                ..ArenaPlayer::default()
            }],
        )
        .unwrap();
        sim.step(
            &mut s,
            &[ArenaInput::default()],
            tick(0),
            &mut Meter::new(u64::MAX),
        )
        .unwrap();
        s.players()[0].score
    };
    let r = 3 << 16;
    let c = 30 << 16;
    assert_eq!(score(c + r, c), 0);
    assert_eq!(score(c + r - 1, c), 1);
    assert_eq!(score(c - r, c), 0);
    assert_eq!(score(c - r + 1, c), 1);
    assert_eq!(score(c, c + r), 0);
    assert_eq!(score(c, c + r - 1), 1);
    assert_eq!(score(c, c - r), 0);
    assert_eq!(score(c, c - r + 1), 1);
}

#[test]
fn a_score_past_u32_max_is_a_fault() {
    let sim = Arena::new();
    let mut s = one_player(ArenaPlayer {
        score: u32::MAX,
        ..ArenaPlayer::default()
    });
    assert_eq!(
        sim.step(
            &mut s,
            &[ArenaInput::default()],
            tick(0),
            &mut Meter::new(u64::MAX)
        ),
        Err(SimError::Overflow)
    );
    let mut s = one_player(ArenaPlayer {
        score: u32::MAX - 1,
        ..ArenaPlayer::default()
    });
    sim.step(
        &mut s,
        &[ArenaInput::default()],
        tick(0),
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(s.players()[0].score, u32::MAX);
}

#[test]
fn zero_players_step_draws_only() {
    let sim = Arena::new();
    let mut s = ArenaState::new(Xoshiro128ss::seed(2), Fx(5), Fx(6), Vec::new()).unwrap();
    let mut r = s.rng;
    sim.step(&mut s, &[], tick(0), &mut Meter::new(u64::MAX))
        .unwrap();
    r.next();
    assert_eq!(s.rng, r);
}

#[test]
fn bot_input_is_ts_bot_input() {
    let mut seen = BTreeSet::new();
    for player in 0..32_u8 {
        for t in (0..2000_u32).chain([u32::MAX - 1, u32::MAX - 30, 0x8000_0000]) {
            let Ok(tk) = Tick::new(t) else { continue };
            let i = bot_input(Slot::new(player).unwrap(), tk);
            // TS: phase = floor((tick + player × 7) / 12) % 9.
            let phase = (u64::from(t) + 7 * u64::from(player)) / 12 % 9;
            assert_eq!(i.dx.get(), (phase % 3) as i32 - 1);
            assert_eq!(i.dy.get(), (phase / 3 % 3) as i32 - 1);
            assert_eq!(i.boost, (u64::from(t) + u64::from(player)) % 30 < 3);
            seen.insert((i.dx, i.dy, i.boost));
        }
    }
    assert_eq!(
        seen.len(),
        18,
        "every stick position, with and without boost"
    );
}

/// C14 › The meter: the arena charges 24 + 20 per player, and that is its declaration.
#[test]
fn a_step_charges_its_declared_cost() {
    let sim = Arena::new();
    for n in [1_u8, 2, 31, 32] {
        let players = PlayerCount::new(n).unwrap();
        let mut s = sim.create(9, players).unwrap();
        let inputs = vec![ArenaInput::default(); usize::from(n)];
        let mut meter = Meter::new(u64::MAX);
        sim.step(&mut s, &inputs, tick(0), &mut meter).unwrap();
        assert_eq!(meter.charged(), 24 + 20 * u64::from(n));
        assert_eq!(meter.charged(), sim.max_step_wu(players));
    }
    assert_eq!(sim.max_step_wu(PlayerCount::new(32).unwrap()), 664);
}

/// C14 L6: over the ceiling, the state is exactly as before the call.
#[test]
fn a_step_over_the_ceiling_changes_nothing() {
    let sim = Arena::new();
    let players = PlayerCount::new(4).unwrap();
    let mut s = sim.create(9, players).unwrap();
    let before = s.clone();
    let inputs = vec![ArenaInput::default(); 4];
    let mut meter = Meter::new(sim.max_step_wu(players) - 1);
    assert_eq!(
        sim.step(&mut s, &inputs, tick(0), &mut meter),
        Err(SimError::OverCeiling)
    );
    assert_eq!(s, before);
    assert_eq!(meter.charged(), 0);
    let mut meter = Meter::new(sim.max_step_wu(players));
    sim.step(&mut s, &inputs, tick(0), &mut meter).unwrap();
    assert_ne!(s, before, "at exactly the ceiling the step runs");
}

/// C14 L6: a fault part-way through the players, or at the pickups, changes nothing.
#[test]
fn a_fault_in_any_slot_changes_nothing() {
    let sim = Arena::new();
    let players = PlayerCount::new(3).unwrap();
    let inputs = vec![ArenaInput::default(); 3];
    for slot in 0..3 {
        let mut s = sim.create(9, players).unwrap();
        // A position past int32 once the velocity is added: an Overflow in this slot, after
        // the earlier slots have been computed.
        s.players_mut()[slot].x = Fx(i32::MAX);
        s.players_mut()[slot].vx = Fx(0x0003_0000);
        let before = s.clone();
        assert_eq!(
            sim.step(&mut s, &inputs, tick(0), &mut Meter::new(u64::MAX)),
            Err(SimError::Overflow)
        );
        assert_eq!(s, before, "slot {slot}");
    }
    // The last operation that can fail: a pickup by the last slot, with its score at the
    // maximum, after an earlier slot has already picked the coin up and moved it.
    let mut s = sim.create(9, players).unwrap();
    let coin = (s.coin_x, s.coin_y);
    for p in s.players_mut() {
        (p.x, p.y) = coin;
        p.score = u32::MAX;
    }
    let before = s.clone();
    assert_eq!(
        sim.step(&mut s, &inputs, tick(0), &mut Meter::new(u64::MAX)),
        Err(SimError::Overflow)
    );
    assert_eq!(s, before);
}
