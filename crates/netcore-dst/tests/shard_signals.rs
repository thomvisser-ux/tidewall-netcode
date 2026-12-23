//! M2-WP19 Done (9): the per-core signals are readable and move with what they count, under DST.
//! - The breakers' counters on a client whose path loses 60% each way, against the same run without
//!   the loss, whose counters stay at zero (the control); and they stay counted once that client's
//!   connection has closed.
//! - Commit lateness when the shard is driven late, against the run driven on time.
//!
//! `supersedes` per identity, handles per replication session, admission's decisions by reason and
//! the memory gauges are the unit tests' (`netcore-server`'s `tests`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test harness: a failed expectation is the test failing"
)]

#[path = "support/shard.rs"]
mod harness;

use harness::{Net, SIM_A, SIM_B, T0, arena_catalogue, arena_params, identity};
use netcore_proto::conn::v2::{ClientClose, CloseReasonV2};
use netcore_proto::wire::v2::CloseReason as WireClose;
use netcore_server::signals::Signals;

fn net() -> Net {
    let mut net = Net::new(5, arena_catalogue(), Net::shard_config(512 << 20));
    let a = net.allocate(SIM_A, arena_params(2, 11));
    net.add_client(a, identity(1), SIM_A);
    net.add_client(a, identity(2), SIM_A);
    net.run_until(T0 + 3_000_000);
    assert!(net.connected(0) && net.connected(1));
    net
}

/// Two sessions on the shard, their clients 0, 1 and 2, 3.
fn two_sessions() -> Net {
    let mut net = Net::new(6, arena_catalogue(), Net::shard_config(512 << 20));
    let a = net.allocate(SIM_A, arena_params(2, 11));
    let b = net.allocate(SIM_B, arena_params(2, 12));
    net.add_client(a, identity(1), SIM_A);
    net.add_client(a, identity(2), SIM_A);
    net.add_client(b, identity(1), SIM_B);
    net.add_client(b, identity(2), SIM_B);
    net.run_until(T0 + 3_000_000);
    for i in 0..4 {
        assert!(net.connected(i), "client {i}");
    }
    net
}

fn lossy_run(loss_permille: u32) -> (Signals, Signals) {
    let mut net = net();
    net.degrade(1, 20_000, loss_permille);
    net.run_until(T0 + 40_000_000);
    let live = net.shard.signals();
    // The client leaves: its connection's counters stay in the core's.
    net.degrade(1, 20_000, 0);
    net.clients[1].conn.disconnect(ClientClose::Closed).unwrap();
    net.run_until(T0 + 41_000_000);
    assert_eq!(net.shard.signals().sessions, 1);
    (live, net.shard.signals())
}

#[test]
fn the_breaker_counters_move_on_a_lossy_client_and_outlive_its_connection() {
    let (calm, _) = lossy_run(0);
    assert_eq!(calm.breaker.trips, 0);
    assert_eq!(calm.breaker.floor_time_us, 0);
    let (live, after) = lossy_run(600);
    assert!(live.breaker.trips >= 1, "{:?}", live.breaker);
    assert!(live.breaker.floor_time_us > 0);
    assert!(after.breaker.trips >= live.breaker.trips);
    assert!(after.breaker.floor_time_us >= live.breaker.floor_time_us);
}

#[test]
fn sessions_driven_late_together_run_late_with_the_lateness_signal_and_close_nobody() {
    // C19 › CPU admission: sessions that burst together run late, by decision. Under DST the burst is
    // an injected late `now`: the shard's timer comes 200 ms after its deadline for both sessions.
    let mut on_time = two_sessions();
    on_time.run_until(T0 + 6_000_000);
    let s = on_time.shard.signals().lateness;
    assert!(s.updates > 200);
    assert_eq!(s.late_ticks, 0, "{s:?}");
    assert!(s.max_us < 16_667);
    let mut late = two_sessions();
    late.run_until(T0 + 5_000_000);
    late.jump(200_000);
    late.run_until(T0 + 6_000_000);
    let s = late.shard.signals();
    // Both sessions' updates ran a whole tick or more late.
    assert!(s.lateness.late_ticks >= 2, "{:?}", s.lateness);
    assert!(s.lateness.max_us >= 190_000, "{:?}", s.lateness);
    // Running late closed nobody and ended no session.
    assert_eq!(s.sessions, 2);
    for i in 0..4 {
        assert!(late.connected(i), "client {i}");
    }
}

#[test]
fn a_client_held_on_the_floor_for_60_s_is_closed_congestion_and_counted() {
    // C6v2: 60 s of continuous floor closes the connection `congestion`. A path losing 60% each way
    // trips the breaker and never shows three good intervals in a row, so its floor holds.
    let mut net = net();
    net.degrade(1, 20_000, 600);
    net.run_until(T0 + 100_000_000);
    let s = net.shard.signals();
    assert_eq!(s.breaker.congestion_closes, 1, "{:?}", s.breaker);
    // Its floor time as last read, at its session's last update before the close.
    assert!(s.breaker.floor_time_us >= 59_000_000, "{:?}", s.breaker);
    assert_eq!(
        net.clients[1].closed,
        Some(CloseReasonV2::Wire(WireClose::Congestion))
    );
    // The other client of the session was untouched.
    assert!(net.connected(0));
    assert_eq!(s.sessions, 1);
}

/// Review SC12, PC10 (fix round 1, H): the breaker counters only grow, a close included. Read every
/// 100 ms through a client's whole floor to its `congestion` close: no count ever falls, and at the
/// close the floor time is the breaker's own, the full 60 s hold, not a reading from the session's
/// last update before it.
#[test]
fn the_breaker_counters_never_fall_across_a_congestion_close() {
    let mut net = net();
    net.degrade(1, 20_000, 600);
    let mut last = net.shard.signals().breaker;
    let mut at = T0 + 3_000_000;
    while at < T0 + 100_000_000 {
        at += 100_000;
        net.run_until(at);
        let b = net.shard.signals().breaker;
        for (name, was, now) in [
            ("trips", last.trips, b.trips),
            ("floor_time_us", last.floor_time_us, b.floor_time_us),
            ("exits", last.exits, b.exits),
            ("floor_drops", last.floor_drops, b.floor_drops),
            (
                "congestion_closes",
                last.congestion_closes,
                b.congestion_closes,
            ),
        ] {
            assert!(now >= was, "{name} fell from {was} to {now} at {at}");
        }
        last = b;
    }
    assert_eq!(last.congestion_closes, 1, "{last:?}");
    assert!(last.floor_time_us >= 60_000_000, "{last:?}");
}
