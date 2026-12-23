//! M2-WP19 Done (11): CPU admission (C19 › CPU admission; SPEC §4.7), and the CPU gauges of (9).
//! - The start is refused for a core budget of zero or a margin below 25%.
//! - A session reserves its on-time cost × its tick rate, the replication one's too (not its snapshot
//!   rate); one past the budget less the margin is `OverCoreBudget`.
//! - The reservation is released in SPEC §4.7's three cases: at session end, at the join deadline,
//!   and once the maximum token lifetime has passed since the registry recorded the session lost,
//!   unless a heartbeat restores it.
//!
//! Sessions bursting together run late without closing anyone: `netcore-dst`'s `shard_signals.rs`.

use std::num::NonZeroU32;

use super::rig::{MAX_TTL_MS, Outcome, Rig, SECOND, SIM, id, unix};
use crate::alloc_agent::AllocationError;
use crate::budget::{SessionCostInput, on_time_cost_wu, reservation_wu_per_s};
use crate::config::{ConfigError, UNCALIBRATED_CORE_BUDGET_WU_PER_S};
use crate::session::{ReplicationHost, SimHost, Terms};

/// The scripted sessions' cost input (the rig's): two slots at 60 Hz.
fn script_cost() -> SessionCostInput {
    SessionCostInput::lockstep(
        NonZeroU32::new(2).unwrap(),
        NonZeroU32::new(60).unwrap(),
        100,
        64,
        128,
        64,
    )
    .unwrap()
}

fn rig(budget: u64, margin: u8) -> Result<Rig, ConfigError> {
    Rig::with_cpu(64, 512 << 20, 4, 1 << 20, Vec::new(), (budget, margin))
}

#[test]
fn the_start_is_refused_for_no_budget_or_a_margin_under_25_percent() {
    assert_eq!(rig(0, 25).err(), Some(ConfigError::CoreBudget));
    assert_eq!(
        rig(UNCALIBRATED_CORE_BUDGET_WU_PER_S, 24).err(),
        Some(ConfigError::CoreBudget)
    );
    assert_eq!(
        rig(UNCALIBRATED_CORE_BUDGET_WU_PER_S, 100).err(),
        Some(ConfigError::OutOfDomain)
    );
    // Controls: 25% exactly, and any budget above zero.
    assert!(rig(UNCALIBRATED_CORE_BUDGET_WU_PER_S, 25).is_ok());
    assert!(rig(1, 25).is_ok());
}

#[test]
fn a_session_reserves_its_on_time_cost_times_its_tick_rate_within_the_budget_less_the_margin() {
    let cpu = reservation_wu_per_s(&script_cost());
    assert_eq!(cpu, on_time_cost_wu(&script_cost()) * 60);
    // Room for two such sessions, not three, once 25% is set aside.
    let budget = (2 * cpu * 100).div_ceil(75);
    let mut rig = rig(budget, 25).unwrap();
    let capacity = budget * 75 / 100;
    assert!(capacity >= 2 * cpu && capacity < 3 * cpu);
    let a = rig.allocate(SIM, 2).unwrap();
    rig.allocate(SIM, 2).unwrap();
    let s = rig.shard.signals();
    assert_eq!(s.cpu_reserved_wu_per_s, 2 * cpu);
    assert_eq!(s.cpu_headroom_wu_per_s, capacity - 2 * cpu);
    assert_eq!(rig.allocate(SIM, 2), Err(AllocationError::OverCoreBudget));
    // Released at session end: the third now fits.
    let now = rig.t();
    rig.agent.release(&mut rig.shard, now, a).unwrap();
    assert_eq!(rig.shard.signals().cpu_reserved_wu_per_s, cpu);
    assert!(rig.allocate(SIM, 2).is_ok());
}

#[test]
fn a_replication_session_reserves_at_its_tick_rate_not_its_snapshot_rate() {
    let (mut rig, sim) = super::churn::rig_and_sim();
    let host = ReplicationHost::new(super::churn::small_game());
    let sizing = host
        .size(
            &super::churn::params(),
            &Terms {
                slice_bytes: NonZeroU32::new(1_000).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(sizing.cost.tick_rate_hz(), 60);
    let on_time = on_time_cost_wu(&sizing.cost);
    rig.allocate_params(sim, super::churn::params()).unwrap();
    // 60 a second, though it snapshots at 30.
    assert_eq!(rig.shard.signals().cpu_reserved_wu_per_s, on_time * 60);
}

#[test]
fn an_allocation_nobody_joins_is_released_at_its_join_deadline() {
    let mut rig = Rig::new(64);
    let idle = rig.allocate(SIM, 2).unwrap();
    let used = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(used, id(1)), Outcome::Connected);
    let both = rig.shard.signals();
    rig.advance(59 * SECOND);
    assert!(rig.shard.hosts(idle));
    rig.advance(2 * SECOND);
    let s = rig.shard.signals();
    assert!(!rig.shard.hosts(idle));
    assert_eq!(s.session_ends.join_deadline, 1);
    assert_eq!(s.cpu_reserved_wu_per_s, both.cpu_reserved_wu_per_s / 2);
    assert_eq!(s.reserved_bytes, both.reserved_bytes / 2);
    // Control: the session a player joined stays, though its client has since gone.
    assert!(rig.shard.hosts(used));
}

#[test]
fn a_session_recorded_lost_is_released_after_the_token_lifetime_unless_a_heartbeat_restores_it() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    let ttl = u64::from(MAX_TTL_MS) * 1_000;
    // A heartbeat inside the lifetime restores it. The agent's own timer (the shipped composition,
    // `AllocAgent::on_timer`) runs at every step of the rig's clock.
    rig.agent.record_lost(&rig.shard, a, unix(rig.now)).unwrap();
    rig.advance(ttl / 2);
    rig.agent.heartbeat(&rig.shard, a).unwrap();
    rig.advance(ttl);
    assert!(rig.shard.hosts(a));
    assert_eq!(rig.agent.counts().expired, 0);
    // Recorded lost and silent for the lifetime: released, by the timer.
    rig.agent.record_lost(&rig.shard, a, unix(rig.now)).unwrap();
    rig.advance(ttl - SECOND);
    assert!(rig.shard.hosts(a));
    rig.advance(SECOND);
    assert!(!rig.shard.hosts(a));
    assert_eq!(rig.agent.counts().expired, 1);
    assert_eq!(rig.shard.signals().session_ends.released, 1);
    assert_eq!(rig.shard.signals().cpu_reserved_wu_per_s, 0);
    // An explicit sweep now finds nothing left.
    let (now, u) = (rig.t(), unix(rig.now));
    assert_eq!(rig.agent.expire_lost(&mut rig.shard, now, u), Ok(0));
}
