//! budgets.md H2's measurement: R32's and R64's snapshot tick on this machine, with no transport, the
//! replication server's own work. Machine-dependent, so never a gate; part B reads the §9.1 host.
//! Release: `cargo test --release -p netcore-dst --test replication_tick_time -- --ignored --nocapture`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a measurement: a failed expectation is the run failing"
)]

use netcore_base::codec::Writer;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{InputV2Fields, encode_input_v2};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, Tick};

struct Null;

impl MessageLink for Null {
    type Peer = u32;

    fn send(&mut self, _: u32, _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        Some(LinkStats::new(Some(20_000), Some(0)))
    }

    /// Each message is kept nowhere: nothing waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: u32, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

const STEP_US: u64 = 16_667;

fn identity(i: u32) -> PlayerId {
    let mut b = [0_u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    PlayerId(b)
}

fn config(players: u32, entities: u32) -> ServerConfigV2 {
    let game = ArenaGame::new(ArenaOptions {
        pickups: entities - players,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap()
    .max_state_mem_bytes(players);
    ServerConfigV2::new(
        ServerConfig::new(),
        [1; 32],
        entities,
        players,
        entities,
        game,
    )
    .unwrap()
}

/// One session's snapshot tick, 1,000 ticks with the first 100 dropped. `ack`: every client acknowledges
/// at once, so a record fills and a baseline is read; without, no client holds a baseline, the budget
/// binds and every entity changes, SPEC §5's row's own state.
fn measure(label: &str, players: u32, pickups: u32, ack: bool, shares: bool) -> u64 {
    let c = config(players, players + pickups);
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let mut s = ReplicationServerV2::<ArenaGame, u32>::new(game, c).unwrap();
    if shares {
        // The retained limit's share pass on every snapshot tick, as a session held near its limit
        // pays it (M2-WP19 fix round 4, EST3-2): here the session is far from its limit.
        s.read_shares_always();
    }
    let mut l = Null;
    for p in 0..players {
        s.join(p, identity(p), &mut l).unwrap();
    }
    s.update(Time::ZERO, &mut l).unwrap();
    let mut now = 0;
    let mut times = Vec::new();
    let input = [ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: true,
    }];
    for seq in 0..1_000_u32 {
        now += STEP_US;
        let t0 = std::time::Instant::now();
        s.update(Time::from_micros(now), &mut l).unwrap();
        let t = s.tick().unwrap();
        if seq > 100 && t.get().is_multiple_of(2) {
            times.push(t0.elapsed().as_micros() as u64);
        }
        if !ack {
            continue;
        }
        let ack = Tick::new(t.get() & !1).unwrap();
        let views = [Some(i64::from(ack.get()) * 256)];
        let mut b = [0_u8; 64];
        let mut w = Writer::new(&mut b);
        encode_input_v2(
            &ArenaInputCodec,
            &mut w,
            &InputV2Fields {
                newest_seq: seq,
                inputs: &input,
                ack: Some(ack),
                views: &views,
            },
        )
        .unwrap();
        let msg = w.written().unwrap();
        for p in 0..players {
            s.receive(Time::from_micros(now), p, msg).unwrap();
        }
    }
    times.sort_unstable();
    println!(
        "{label} snapshot tick: p50 {} µs, p99 {} µs, over {} ticks (with no transport)",
        times[times.len() / 2],
        times[times.len() * 99 / 100],
        times.len()
    );
    times[times.len() / 2]
}

/// budgets.md H2: every client's priority and diff read the whole world, so a snapshot tick grows as
/// clients × entities.
#[test]
#[ignore = "release: H2's measurement on this machine"]
fn snapshot_tick_time() {
    measure("R32", 32, 468, true, false);
    measure("R32 no-ack", 32, 468, false, false);
    measure("R64", 64, 1_936, true, false);
    measure("R64 no-ack", 64, 1_936, false, false);
    // The retained limit's share pass (fix rounds 4 and 5, EST3-2, RUN4-2): R64 with it on every
    // snapshot tick against without, interleaved five times; the cost is the median of the five
    // per-pair differences (on less off). Report-only: wall clock.
    let mut diffs = Vec::new();
    let mut off_p50s = Vec::new();
    for _ in 0..5 {
        let off = measure("R64 (shares off)", 64, 1_936, true, false);
        let on = measure("R64 (shares read)", 64, 1_936, true, true);
        diffs.push(i128::from(on) - i128::from(off));
        off_p50s.push(off);
    }
    diffs.sort_unstable();
    off_p50s.sort_unstable();
    println!(
        "R64 share pass: {} us a snapshot tick, the median of five paired differences ({:?} us), against a median shares-off p50 of {} us",
        diffs[2], diffs, off_p50s[2]
    );
}
