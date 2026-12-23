//! The v2 replication models over real reliable endpoints whose breaker holds the floor (C15v2; C6v2 ›
//! Floor; SPEC §4.8). The model asks the link whether its last Snapshot still waits unsent
//! (`MessageLink::unreliable_queued`) and submits the next only once it went, so the floor, one packet
//! per 100 ms, never has two to choose between and discards none: what a Snapshot cleared went, and an
//! entity's turn comes round whatever the driver's order and step. Nothing tells the model about the
//! floor. Without that, the connection's discards hid entities for the whole hold, with no signal.
//!
//! The link loses 7 packets in 10 until the floor holds, then none, inside the first floor hold's 10 s.
//! The control is the same world on a clean link: staleness is the floor's only if it is not there too.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a test: a failed expectation is the test failing"
)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use netcore_dst::replication::game_world;

use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::reliable::v2::{ConfigV2, EndpointV2, PollLimits, RxCtx};
use netcore_proto::reliable::{DeliveryKind, FlushConfig};
use netcore_proto::wire::v2::Role;
use netcore_proto::{Counter, LinkStats, MessageLink, SendBudget, Time};
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{NoPrediction, ReplicationClientV2};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::WELCOME_V2_MAX_LEN;
use netcore_sim::Authoritative;
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;

const SIM: [u8; 32] = [3; 32];
const STEP_US: u64 = 1_000;

struct Link<'a>(&'a mut EndpointV2);

impl<P: Copy + Ord + core::fmt::Debug> MessageLink for Wrap<'_, P> {
    type Peer = P;

    fn send(&mut self, _: P, r: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        let sent = match r {
            Reliability::Reliable => self.link.0.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => self.link.0.send_unreliable(msg).map(Sent::Unreliable),
        };
        sent.map_err(|_| SendError::Backpressure)
    }

    fn stats(&self, _: P) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: P) -> bool {
        self.link.0.core().has_unreliable_queued()
    }

    fn close(&mut self, _: P, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: P, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Err(SendError::WrongRole)
    }
}

struct Wrap<'a, P> {
    link: Link<'a>,
    _peer: core::marker::PhantomData<P>,
}

fn wrap<P>(e: &mut EndpointV2) -> Wrap<'_, P> {
    Wrap {
        link: Link(e),
        _peer: core::marker::PhantomData,
    }
}

fn endpoint(role: Role) -> EndpointV2 {
    EndpointV2::new(
        ConfigV2::per_model(role, WELCOME_V2_MAX_LEN as u32).unwrap(),
        FlushConfig::new(NonZeroU64::new(16_667).unwrap()),
        Counter::ZERO,
        Counter::ZERO,
        Time::from_micros(1),
    )
    .unwrap()
}

/// One way of the link: delivers to `to` what the loss pattern lets through. `lossy` drops 7 in 10.
fn transfer(
    from: &mut EndpointV2,
    to: &mut EndpointV2,
    now: Time,
    sent: &mut u64,
    lossy: bool,
    floor_loss: u64,
    mut each: impl FnMut(DeliveryKind, &[u8]),
) -> u64 {
    let mut out = vec![0_u8; 1_200];
    let mut packets = 0;
    let mut b = SendBudget::UNLIMITED;
    while let Some(n) = from
        .poll_packet(now, &mut b, PollLimits::default(), &mut out)
        .unwrap()
    {
        packets += 1;
        *sent += 1;
        if lossy && *sent % 10 < 7 {
            continue;
        }
        // On the floor, `floor_loss` in 10 lost, spread.
        if !lossy && floor_loss > 0 && (*sent * 7) % 10 < floor_loss {
            continue;
        }
        let ctx = RxCtx {
            counter: Counter::new(*sent).unwrap(),
            newest: true,
            datagram_len: n + 27,
        };
        to.receive(&out[..n], ctx, now).unwrap();
        while let Some((kind, m)) = to.poll_delivery() {
            each(kind, m);
        }
    }
    packets
}

/// What one run ends with.
struct Outcome {
    floor_packets: u64,
    floor_drops: u64,
    delivered_on_floor: u32,
    worst_age: u32,
    on_floor: bool,
    stalled: bool,
    evicted: u64,
    /// Whether the client's newest world is exactly the server's at that tick.
    converged: bool,
    /// Entities the client has not seen change for over 3 s at the run's end: every pickup moves.
    frozen: usize,
    entities: usize,
    /// Snapshots the model submitted on the floor.
    submitted_on_floor: u64,
    /// Unreliable messages the flush aged out on the floor.
    aged_on_floor: u64,
    /// Snapshot ticks the model waited, its last Snapshot still queued.
    waited: u64,
    /// FNV-1a over every message the client was delivered, in order.
    digest: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Link2 {
    /// 7 in 10 lost until the breaker trips, then clean.
    TripsTheFloor,
    /// Clean from the start, for the same length.
    Clean,
}

fn run(pickups: u32) -> Outcome {
    run_on(pickups, Link2::TripsTheFloor)
}

fn run_on(pickups: u32, shape: Link2) -> Outcome {
    run_at(pickups, shape, STEP_US, Order::UpdateFirst)
}

/// As [`run_on`], with the driver polling every `step_us`.
/// When the driver polls the connection at each step: after the model's update, or both before and
/// after it. The floor must hold either way: the model only knows that it is on the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    UpdateFirst,
    PollFirst,
}

fn run_at(pickups: u32, shape: Link2, step_us: u64, order: Order) -> Outcome {
    run_with(pickups, shape, step_us, order, Rel::NONE)
}

/// Reliable traffic contending with the Snapshots: `len` bytes from the server every `every_us`, which the
/// client's model never sees, and `floor_loss` in 10 lost on the floor.
#[derive(Clone, Copy)]
struct Rel {
    every_us: u64,
    len: usize,
    floor_loss: u64,
}

impl Rel {
    const NONE: Self = Self {
        every_us: 0,
        len: 0,
        floor_loss: 0,
    };
}

/// A reliable message the driver sends of its own: all 0xEE, which no model message is.
fn is_contending(kind: DeliveryKind, m: &[u8]) -> bool {
    kind == DeliveryKind::Reliable && m.len() >= 2 && m[0] == 0xEE && m[1] == 0xEE
}

fn run_with(pickups: u32, shape: Link2, step_us: u64, order: Order, rel: Rel) -> Outcome {
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let n = pickups + 2;
    let config = ServerConfigV2::new(
        ServerConfig::new(),
        SIM,
        n,
        2,
        n,
        game.max_state_mem_bytes(2),
    )
    .unwrap();
    let mut server = ReplicationServerV2::<ArenaGame, u32>::new(game, config).unwrap();
    let mut client = ReplicationClientV2::new(
        ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec),
        SIM,
        NoPrediction,
    )
    .unwrap();
    let mut se = endpoint(Role::Server);
    let mut ce = endpoint(Role::Client);
    server
        .join(1, PlayerId([1; 32]), &mut wrap::<u32>(&mut se))
        .unwrap();
    let input = || ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: false,
    };
    let mut worlds = BTreeMap::new();
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut lossy = shape == Link2::TripsTheFloor;
    let mut changed_at: BTreeMap<u32, (Vec<i32>, u64)> = BTreeMap::new();
    let mut floor_since = None;
    let mut floor_packets = 0_u64;
    let mut worst_age = 0_u32;
    let mut delivered_on_floor = 0_u32;
    let mut sent_at_trip = 0_u64;
    let mut aged_at_trip = 0_u64;
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    let mut us = 1_u64;
    while us < 40_000_000 {
        let now = Time::from_micros(us);
        if rel.every_us > 0 && us % rel.every_us < step_us {
            // A full reliable queue refuses it, as it would a model's: the contention is what matters.
            let _ = se.send_reliable(&vec![0xEE; rel.len]);
        }
        let mut inbox: Vec<Vec<u8>> = Vec::new();
        let mut packets = 0;
        if order == Order::PollFirst {
            packets = transfer(
                &mut se,
                &mut ce,
                now,
                &mut s_sent,
                lossy,
                rel.floor_loss,
                |k, m| {
                    if !is_contending(k, m) {
                        inbox.push(m.to_vec());
                    }
                },
            );
        }
        let before = server.tick();
        server.update(now, &mut wrap::<u32>(&mut se)).unwrap();
        if let Some(t) = server.tick().filter(|t| Some(*t) != before) {
            worlds.insert(t.get(), game_world(server.game()).unwrap());
        }
        if client.welcome().is_some() {
            client.update(now, &mut wrap::<()>(&mut ce), input).unwrap();
        }
        packets += transfer(
            &mut se,
            &mut ce,
            now,
            &mut s_sent,
            lossy,
            rel.floor_loss,
            |k, m| {
                if !is_contending(k, m) {
                    inbox.push(m.to_vec());
                }
            },
        );
        for m in inbox {
            digest = m.iter().fold(digest, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
            });
            let newest = client.latest_tick();
            client.receive(now, &m, &mut wrap::<()>(&mut ce)).unwrap();
            if let (Some(_), Some(t), Some(c)) = (floor_since, server.tick(), client.latest_tick())
                && client.latest_tick() != newest
            {
                worst_age = worst_age.max(t.get() - c.get());
                delivered_on_floor += 1;
            }
            if client.latest_tick() != newest {
                for (id, e) in client.world().iter() {
                    let fields = e.fields().to_vec();
                    let at = changed_at.get(&id.get());
                    if at.is_none_or(|(old, _)| *old != fields) {
                        changed_at.insert(id.get(), (fields, us));
                    }
                }
            }
        }
        let mut inbox: Vec<Vec<u8>> = Vec::new();
        transfer(&mut ce, &mut se, now, &mut c_sent, lossy, 0, |_, m| {
            inbox.push(m.to_vec());
        });
        for m in inbox {
            server.receive(now, 1, &m).unwrap();
        }
        if floor_since.is_none() && se.on_floor() {
            floor_since = Some(us);
            lossy = false;
        }
        if floor_since.is_some() && se.on_floor() {
            floor_packets += packets;
        }
        if floor_since.is_none() {
            sent_at_trip = server.player_stats(1).map_or(0, |st| st.snapshots_sent);
            aged_at_trip = se.stats().core.unreliable_dropped;
        }
        if floor_since.is_some_and(|s| us > s + 9_000_000) {
            break;
        }
        if shape == Link2::Clean && us > 20_000_000 {
            break;
        }
        us += step_us;
    }
    assert_eq!(
        floor_since.is_some(),
        shape == Link2::TripsTheFloor,
        "7 in 10 lost trips the breaker, and a clean link does not"
    );
    let t = client.latest_tick().unwrap().get();
    let st = server.player_stats(1).unwrap();
    Outcome {
        floor_packets,
        floor_drops: se.stats().core.floor_drops,
        delivered_on_floor,
        worst_age,
        on_floor: se.on_floor(),
        stalled: client.closed().is_some(),
        evicted: st.inputs_evicted,
        converged: worlds.get(&t) == Some(client.world()),
        frozen: changed_at
            .values()
            .filter(|(_, at)| us.saturating_sub(*at) > 3_000_000)
            .count(),
        entities: client.world().len(),
        submitted_on_floor: st.snapshots_sent - sent_at_trip,
        aged_on_floor: se.stats().core.unreliable_dropped - aged_at_trip,
        waited: st.snapshots_waited,
        digest,
    }
}

/// Snapshots at the byte budget: each packet has room for one, so the floor chooses, and it chooses the
/// newest. A Snapshot is at most a floor packet's period old, 6 ticks, and 2 for its own snapshot
/// interval, on a link with no delay. The Input run covers what the floor batches: 16 a message against 6
/// ticks a packet, so no input queue overflows.
#[test]
fn on_the_floor_a_client_gets_the_newest_snapshot() {
    let o = run(300);
    assert!(o.on_floor, "still inside the first hold");
    assert!(!o.stalled, "it never stalled");
    assert!(
        o.floor_packets >= 80,
        "{} packets in 9 s of floor",
        o.floor_packets
    );
    assert!(
        o.floor_packets <= 130,
        "{} packets in 9 s of floor",
        o.floor_packets
    );
    assert!(
        o.delivered_on_floor >= 50,
        "{} delivered",
        o.delivered_on_floor
    );
    assert!(
        o.worst_age <= 8,
        "a Snapshot {} ticks old on the floor",
        o.worst_age
    );
    assert_eq!(o.evicted, 0);
    assert!(
        o.submitted_on_floor <= o.floor_packets + 1,
        "a Snapshot per floor packet: {} submitted, {} floor packets",
        o.submitted_on_floor,
        o.floor_packets
    );
    assert_eq!(o.entities, 301, "the avatar and the pickups, within 9 s");
}

/// Every entity gets its turn on the floor: none sits still while every tick looks fresh. The worst of a
/// sweep from 150 to 500 pickups read 207 of 361 frozen for the whole hold. The one that may read frozen
/// is the avatar, against the arena's edge, as it does on a clean link.
#[test]
fn on_the_floor_no_entity_is_left_behind() {
    for pickups in [150, 300, 360, 400, 500] {
        let clean = run_on(pickups, Link2::Clean);
        assert!(
            clean.frozen <= 1,
            "the control, {pickups} pickups: {}",
            clean.frozen
        );
        let o = run(pickups);
        assert!(o.on_floor, "{pickups} pickups: still inside the first hold");
        assert!(
            o.frozen <= 1,
            "{pickups} pickups: {} frozen of {}",
            o.frozen,
            o.entities
        );
    }
}

/// Whatever the driver's poll step, and whichever it does first, update or poll: the model waits while its
/// last Snapshot is queued, so the floor discards none and none ages out (the M2-WP16 review, at a 30 Hz
/// poll: 99 of 501 frozen; polling first, 0 Snapshots and a stalled client).
#[test]
fn on_the_floor_no_entity_is_left_behind_at_any_poll_step_and_order() {
    for order in [Order::UpdateFirst, Order::PollFirst] {
        for step_us in [1_000, 16_000, 20_000, 25_000, 33_333] {
            for pickups in [451, 501] {
                let what = format!("{order:?}, {step_us} µs, {pickups} pickups");
                let clean = run_at(pickups, Link2::Clean, step_us, order);
                // Off the floor every poll drains the queue: the model never waits, so each Snapshot
                // is the one it always was.
                assert_eq!(clean.waited, 0, "the control, {what}: waited off the floor");
                assert!(clean.frozen <= 1, "the control, {what}: {}", clean.frozen);
                let o = run_at(pickups, Link2::TripsTheFloor, step_us, order);
                assert!(o.on_floor, "{what}: still inside the first hold");
                assert!(!o.stalled, "{what}: stalled");
                assert!(
                    o.delivered_on_floor >= 50,
                    "{what}: {} delivered",
                    o.delivered_on_floor
                );
                assert!(
                    o.frozen <= 1,
                    "{what}: {} frozen of {}",
                    o.frozen,
                    o.entities
                );
                assert_eq!(o.floor_drops, 0, "{what}: the floor discarded a Snapshot");
                assert_eq!(o.aged_on_floor, 0, "{what}: a Snapshot aged out");
            }
        }
    }
}

/// Reliable traffic contending with the Snapshots on the floor (C6v2, M2-E8): a due retransmission takes
/// every other floor packet, so a Snapshot waits through one it did not get, and the flush must not age it
/// out (the newest queued message is the next floor packet's). No Snapshot is discarded, none ages out,
/// and the newest the client holds is at most two floor packets old: 16 ticks at 60 Hz.
#[test]
fn on_the_floor_with_retransmissions_due_no_snapshot_is_lost() {
    let rows = [
        (
            "40 B every 50 ms",
            Rel {
                every_us: 50_000,
                len: 40,
                floor_loss: 0,
            },
        ),
        (
            "40 B every 50 ms, 3 in 10 lost",
            Rel {
                every_us: 50_000,
                len: 40,
                floor_loss: 3,
            },
        ),
        (
            "40 B every 16 ms, 3 in 10 lost",
            Rel {
                every_us: 16_000,
                len: 40,
                floor_loss: 3,
            },
        ),
        (
            "3,477 B every 100 ms",
            Rel {
                every_us: 100_000,
                len: 3_477,
                floor_loss: 0,
            },
        ),
    ];
    for (label, rel) in rows {
        for order in [Order::UpdateFirst, Order::PollFirst] {
            for step_us in [1_000, 16_667, 33_333] {
                for pickups in [300, 501] {
                    let what = format!("{label}, {order:?}, {step_us} µs, {pickups} pickups");
                    let o = run_with(pickups, Link2::TripsTheFloor, step_us, order, rel);
                    assert!(o.on_floor, "{what}: still inside the first hold");
                    assert!(!o.stalled, "{what}: stalled");
                    assert_eq!(o.floor_drops, 0, "{what}: the floor discarded a Snapshot");
                    assert_eq!(o.aged_on_floor, 0, "{what}: a Snapshot aged out");
                    assert!(
                        o.worst_age <= 16,
                        "{what}: a Snapshot {} ticks old",
                        o.worst_age
                    );
                    assert!(
                        o.waited > 0,
                        "{what}: the control, the model waited for the floor"
                    );
                }
            }
        }
    }
}

/// A small world, whose whole change fits a packet: the client's world is exactly the server's at the
/// client's newest tick, through the ack-based baseline, with the floor holding.
#[test]
fn on_the_floor_a_client_converges() {
    let o = run(8);
    assert!(o.on_floor, "still inside the first hold");
    assert!(!o.stalled);
    assert!(o.converged, "the world at its newest tick");
    assert_eq!(o.entities, 9);
    assert_eq!(o.evicted, 0);
}

/// For review: each clean-link run's delivery digest at every poll step and both call orders, to hold
/// against the model before it asked the link (off the floor, the bytes must not move).
#[test]
#[ignore = "prints the off-floor digests for a review to compare"]
fn off_the_floor_digests() {
    for order in [Order::UpdateFirst, Order::PollFirst] {
        for step_us in [1_000, 16_000, 16_667, 20_000, 25_000, 33_333] {
            let o = run_at(451, Link2::Clean, step_us, order);
            println!("DIGEST {order:?} {step_us} {:016x}", o.digest);
        }
    }
}
