//! The replication arena against the TS reference's rules. Its world over a session is
//! vectored against TS itself (`arena_world`, netcore-vectors).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec::Vec;

use core::num::NonZeroU32;

use crate::meter::Meter;

use super::{
    ARENA_MM, AVATAR, ArenaGame, ArenaOptions, MAX_PICKUPS, OWN_PRIORITY, PICKUP, PICKUP_ID_BASE,
    move_avatar,
};
use crate::arena::{ArenaInput, Axis};
use crate::{Authoritative, EntityId, EntityRef, InputContext, PlayerHandle, SimError, Tick};

fn ctx() -> InputContext {
    InputContext {
        tick: Tick::ZERO,
        view_tick_256: 0,
        repeated: false,
    }
}

fn world(g: &ArenaGame) -> Vec<(u32, u32, Vec<i32>)> {
    g.entities()
        .map(|(id, e)| (id.get(), e.kind, e.fields.to_vec()))
        .collect()
}

#[test]
fn pickups_start_where_ts_puts_them() {
    let g = ArenaGame::new(ArenaOptions {
        pickups: 3,
        ..ArenaOptions::default()
    })
    .unwrap();
    assert_eq!(
        world(&g),
        [
            (PICKUP_ID_BASE, PICKUP, std::vec![0, 0]),
            (PICKUP_ID_BASE + 1, PICKUP, std::vec![7919, 4729]),
            (PICKUP_ID_BASE + 2, PICKUP, std::vec![15838, 9458]),
        ]
    );
    assert_eq!(g.schema().field_count(AVATAR).map(|c| c.get()), Some(4));
    assert_eq!(g.schema().field_count(PICKUP).map(|c| c.get()), Some(2));
    let too_many = ArenaOptions {
        pickups: MAX_PICKUPS + 1,
        ..ArenaOptions::default()
    };
    assert_eq!(ArenaGame::new(too_many), Err(SimError::Param));
}

#[test]
fn avatars_keep_join_order_and_rejoin_appends() {
    let mut g = ArenaGame::new(ArenaOptions {
        pickups: 1,
        ..ArenaOptions::default()
    })
    .unwrap();
    for h in [5, 2, 9] {
        g.on_join(PlayerHandle::new(h)).unwrap();
    }
    g.on_leave(PlayerHandle::new(2)).unwrap();
    g.on_join(PlayerHandle::new(2)).unwrap();
    let ids: Vec<u32> = world(&g).iter().map(|e| e.0).collect();
    assert_eq!(ids, [5, 9, 2, PICKUP_ID_BASE]);
    assert_eq!(world(&g)[0].2, [50_000, 50_000, 5, 0]);
    assert_eq!(
        g.on_join(PlayerHandle::new(5)),
        Err(SimError::DuplicatePlayer)
    );
    assert_eq!(
        g.on_leave(PlayerHandle::new(77)),
        Err(SimError::UnknownPlayer)
    );
    // The owner field is the handle, as TS's Int32Array.of(clientId) stores it.
    g.on_join(PlayerHandle::new(999_999)).unwrap();
    assert_eq!(world(&g)[3].2[2], 999_999);
}

#[test]
fn inputs_move_and_clamp_the_avatar() {
    let mut g = ArenaGame::new(ArenaOptions::default()).unwrap();
    let h = PlayerHandle::new(1);
    g.on_join(h).unwrap();
    let boost_right = ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: true,
    };
    g.apply_input(h, &boost_right, ctx(), &mut Meter::new(u64::MAX))
        .unwrap();
    assert_eq!(g.avatar(h).unwrap()[..2], [50_120, 49_880]);
    for _ in 0..1000 {
        g.apply_input(h, &boost_right, ctx(), &mut Meter::new(u64::MAX))
            .unwrap();
    }
    assert_eq!(g.avatar(h).unwrap()[..2], [ARENA_MM, 0]);
    assert_eq!(
        g.apply_input(
            PlayerHandle::new(2),
            &boost_right,
            ctx(),
            &mut Meter::new(u64::MAX)
        ),
        Err(SimError::UnknownPlayer)
    );
    // Any int32 coordinate, as a client's predictor may hold, clamps without a wrap.
    let left = ArenaInput {
        dx: Axis::Neg,
        dy: Axis::Pos,
        boost: false,
    };
    assert_eq!(move_avatar([i32::MIN, i32::MAX], &left), [0, ARENA_MM]);
    assert_eq!(
        move_avatar([i32::MAX, i32::MIN], &boost_right),
        [ARENA_MM, 0]
    );
}

#[test]
fn moving_pickups_follow_ts_step() {
    let mut g = ArenaGame::new(ArenaOptions {
        pickups: 2,
        moving_pickups: true,
        ..ArenaOptions::default()
    })
    .unwrap();
    for t in [0_u32, 1, 7, 99_999, 0xFFFF_FFFE] {
        g.step(Tick::new(t).unwrap(), &mut Meter::new(u64::MAX))
            .unwrap();
        for (i, e) in world(&g).iter().enumerate() {
            let i = i as u64;
            let t = u64::from(t);
            assert_eq!(e.2[0] as u64, (i * 7919 + t * 37) % 100_000);
            assert_eq!(e.2[1] as u64, (i * 104_729 + t * 11) % 100_000);
        }
    }
    let mut still = ArenaGame::new(ArenaOptions {
        pickups: 2,
        ..ArenaOptions::default()
    })
    .unwrap();
    let before = world(&still);
    still
        .step(Tick::new(5).unwrap(), &mut Meter::new(u64::MAX))
        .unwrap();
    assert_eq!(world(&still), before);
}

#[test]
fn priorities_are_ts_integers() {
    let mut g = ArenaGame::new(ArenaOptions {
        pickups: 1,
        ..ArenaOptions::default()
    })
    .unwrap();
    let (a, b) = (PlayerHandle::new(1), PlayerHandle::new(2));
    g.on_join(a).unwrap();
    g.on_join(b).unwrap();
    let e = |g: &ArenaGame, id: u32| -> (EntityId, Vec<i32>, u32) {
        let (eid, r) = g.entities().find(|(i, _)| i.get() == id).unwrap();
        (eid, r.fields.to_vec(), r.kind)
    };
    for id in [1, 2, PICKUP_ID_BASE] {
        let (eid, fields, kind) = e(&g, id);
        let r = EntityRef {
            kind,
            fields: &fields,
        };
        let want = if id == 1 { OWN_PRIORITY } else { 1 };
        assert_eq!(g.priority(a, eid, r), Ok(want));
    }
    // Under a radius: 1 + floor(10 (r − d) / r) inside, 0 beyond.
    let mut g = ArenaGame::new(ArenaOptions {
        interest_radius_mm: NonZeroU32::new(1000),
        ..ArenaOptions::default()
    })
    .unwrap();
    g.on_join(a).unwrap();
    let at = |x: i32| [x, 50_000];
    for (x, want) in [
        (50_000, 11),
        (50_100, 10),
        (50_999, 1),
        (51_000, 1),
        (51_001, 0),
        (49_250, 3),
    ] {
        let f = at(x);
        let r = EntityRef {
            kind: PICKUP,
            fields: &f,
        };
        assert_eq!(
            g.priority(a, EntityId::new(PICKUP_ID_BASE), r),
            Ok(want),
            "x={x}"
        );
    }
    // A player with no avatar sees everything at 1, as TS.
    let f = at(0);
    let r = EntityRef {
        kind: PICKUP,
        fields: &f,
    };
    assert_eq!(g.priority(b, EntityId::new(PICKUP_ID_BASE), r), Ok(1));
}

#[test]
fn the_handle_ceiling_sits_below_the_pickup_ids() {
    // Review B: the replication server's handles count up from 0 and are never reused, so a
    // long session reaches PICKUP_ID_BASE. The game declares its ceiling; M2-WP3's server
    // stops with HandlesExhausted there, instead of joins that fail for good.
    let mut g = ArenaGame::new(ArenaOptions::default()).unwrap();
    assert_eq!(g.max_handle(), PICKUP_ID_BASE - 1);
    g.on_join(PlayerHandle::new(PICKUP_ID_BASE - 1)).unwrap();
    // Above the ceiling, even with no pickup holding that id.
    assert_eq!(
        g.on_join(PlayerHandle::new(PICKUP_ID_BASE)),
        Err(SimError::HandleOutOfRange)
    );
    assert_eq!(
        g.on_join(PlayerHandle::new(u32::MAX)),
        Err(SimError::HandleOutOfRange)
    );
}

#[test]
fn a_malformed_entity_is_a_typed_error_not_a_priority() {
    // Review E: an entity without x and y used to get priority 0, a default on error.
    let mut g = ArenaGame::new(ArenaOptions {
        interest_radius_mm: NonZeroU32::new(1000),
        ..ArenaOptions::default()
    })
    .unwrap();
    let a = PlayerHandle::new(1);
    g.on_join(a).unwrap();
    let one = [7];
    let r = EntityRef {
        kind: PICKUP,
        fields: &one,
    };
    assert_eq!(
        g.priority(a, EntityId::new(PICKUP_ID_BASE), r),
        Err(SimError::MalformedEntity)
    );
}

/// C14 › The meter: 8 per moving pickup per step, 16 per input applied, and those are the
/// declarations; R32's 468 moving pickups declare 3,744, as budgets.md §0 says.
#[test]
fn charges_are_the_declarations() {
    let mut g = ArenaGame::new(ArenaOptions {
        pickups: 468,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    assert_eq!(g.max_step_wu(), 3_744);
    assert_eq!(g.max_apply_input_wu(), 16);
    let mut meter = Meter::new(u64::MAX);
    g.step(Tick::new(1).unwrap(), &mut meter).unwrap();
    assert_eq!(meter.charged(), 3_744);
    let h = PlayerHandle::new(1);
    g.on_join(h).unwrap();
    let mut meter = Meter::new(u64::MAX);
    g.apply_input(h, &ArenaInput::default(), ctx(), &mut meter)
        .unwrap();
    assert_eq!(meter.charged(), 16);

    let mut still = ArenaGame::new(ArenaOptions {
        pickups: 468,
        moving_pickups: false,
        interest_radius_mm: None,
    })
    .unwrap();
    assert_eq!(still.max_step_wu(), 0);
    let mut meter = Meter::new(0);
    still.step(Tick::new(1).unwrap(), &mut meter).unwrap();
    assert_eq!(meter.charged(), 0);
}

/// C14 L6: over the ceiling, a step or an applied input changes nothing.
#[test]
fn over_the_ceiling_changes_nothing() {
    let mut g = ArenaGame::new(ArenaOptions {
        pickups: 3,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let h = PlayerHandle::new(1);
    g.on_join(h).unwrap();
    let before = g.clone();
    let boost = ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Pos,
        boost: true,
    };
    assert_eq!(
        g.apply_input(h, &boost, ctx(), &mut Meter::new(15)),
        Err(SimError::OverCeiling)
    );
    assert_eq!(g, before);
    assert_eq!(
        g.step(Tick::new(5).unwrap(), &mut Meter::new(23)),
        Err(SimError::OverCeiling)
    );
    assert_eq!(g, before);
}

/// Review H: a pickup's coordinate cannot fail, so a step has nothing to fail on after its charge
/// (C14 L6). It is TS's number arithmetic exactly, at the largest operands the game holds.
#[test]
fn a_pickup_coordinate_is_exact_and_infallible() {
    let i: u32 = 65_535;
    let t: u32 = 0xFFFF_FFFE;
    let x: i32 = super::pickup_coord(i, 104_729, t, 11);
    let want = (u128::from(i) * 104_729 + u128::from(t) * 11) % 100_000;
    assert_eq!(i128::from(x), want as i128);
    let y: i32 = super::pickup_coord(0, 7919, 0, 37);
    assert_eq!(y, 0);
}
