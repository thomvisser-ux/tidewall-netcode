//! The replication client (C15 › Replication client): the Welcome, the pinned Snapshot
//! order and its drops, the atomic apply and `max_world_entities`, acknowledgements, input
//! sending with its pending buffer (M2PREP-C4's `inputs_evicted`), and an end-to-end run
//! against the server.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use netcore_base::codec::{CodecError, Writer};
use netcore_proto::Time;
use netcore_proto::conn::{Reliability, SendError};
use netcore_sim::arena::{ArenaInput, Axis, bot_input};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, EntityId, Schema, Slot, Tick};

use super::{ClientConfig, ClientError, ClientStats, ReplicationClient};
use crate::server::{ReplicationServer, ServerConfig};
use crate::testlink::TestLink;
use crate::wire::{
    Entity, INPUTS_PER_PACKET, InputMsg, MAX_ENTITY_LEN, SNAPSHOT_HEADER_MAX_LEN, SnapshotHeader,
    WireError, World, decode_input, encode_entity, encode_snapshot,
};

fn at(us: u64) -> Time {
    Time::from_micros(us)
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

fn client() -> ReplicationClient<ArenaInputCodec> {
    ReplicationClient::new(ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec)).unwrap()
}

/// 50 Hz (a 20 ms step), a snapshot every tick.
const WELCOME_50: [u8; 4] = [0x20, 50, 1, 0];

fn pickup(x: i32) -> Entity {
    Entity::new(2, &[x, 0]).unwrap()
}

/// A Snapshot from `base` to `next` (every entity of `next` that differs is updated).
fn snapshot(
    t: u32,
    baseline: Option<u32>,
    seq: Option<u32>,
    base: &World,
    next: &World,
) -> Vec<u8> {
    let mut d = vec![0_u8; 5 * (base.len() + 1)];
    let mut dw = Writer::new(&mut d);
    let mut dn = 0;
    for (id, _) in base.iter() {
        if next.get(id).is_none() {
            dw.write_var_u32(id.get()).unwrap();
            dn += 1;
        }
    }
    let mut u = vec![0_u8; MAX_ENTITY_LEN * (next.len() + 1)];
    let mut uw = Writer::new(&mut u);
    let mut un = 0;
    for (id, e) in next.iter() {
        if base.get(id) != Some(e) {
            encode_entity(&mut uw, id, base.get(id), e).unwrap();
            un += 1;
        }
    }
    let (d, u) = (dw.written().unwrap(), uw.written().unwrap());
    let mut out = vec![0_u8; SNAPSHOT_HEADER_MAX_LEN + d.len() + u.len()];
    let mut w = Writer::new(&mut out);
    let h = SnapshotHeader {
        tick: tick(t),
        baseline: baseline.map(tick),
        last_processed_seq: seq,
    };
    encode_snapshot(&mut w, &h, dn, d, un, u).unwrap();
    w.written().unwrap().to_vec()
}

fn pickups(xs: &[(u32, i32)]) -> World {
    xs.iter()
        .map(|(id, x)| (EntityId::new(*id), pickup(*x)))
        .collect()
}

fn last_input(link: &TestLink<()>) -> (InputMsg, Vec<ArenaInput>) {
    let (_, r, m) = link.sent.last().expect("an Input");
    assert_eq!(*r, Reliability::Unreliable);
    let mut out = [ArenaInput::default(); INPUTS_PER_PACKET];
    let msg = decode_input(&ArenaInputCodec, m, Some(Tick::MAX), &mut out).unwrap();
    (msg, out[..usize::from(msg.count)].to_vec())
}

#[test]
fn config_domains() {
    let c = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
    assert_eq!(
        (
            c.world_history(),
            c.max_pending_inputs().get(),
            c.max_world_entities().get()
        ),
        (128, 256, 8192)
    );
    assert_eq!(c.clone().with_world_history(0), Err(ClientError::Config));
    assert_eq!(c.clone().with_world_history(100), Err(ClientError::Config));
    assert_eq!(
        c.clone().with_world_history(1 << 17),
        Err(ClientError::Config)
    );
    assert_eq!(
        c.clone().with_max_pending_inputs(0),
        Err(ClientError::Config)
    );
    assert_eq!(
        c.clone().with_max_world_entities(0),
        Err(ClientError::Config)
    );
    assert!(c.with_world_history(1).is_ok());
}

#[test]
fn before_the_welcome() {
    let mut c = client();
    let mut link = TestLink::default();
    assert_eq!(c.next_deadline(), None);
    assert_eq!(
        c.update(at(0), &mut link, ArenaInput::default),
        Err(ClientError::NotStarted)
    );
    // A Snapshot before the Welcome is dropped unread, however malformed.
    c.receive(at(0), &[0x22, 0xFF, 0xFF]).unwrap();
    c.receive(at(0), &[0x22]).unwrap();
    assert_eq!(c.stats().snapshots_before_welcome, 2);
    // Anything else is read: an unknown type, an Input, a bad Welcome are FATAL.
    assert_eq!(
        c.receive(at(0), &[]),
        Err(ClientError::Fatal(WireError::Empty))
    );
    assert_eq!(
        c.receive(at(0), &[0x21, 0, 0, 0, 0, 0]),
        Err(ClientError::Fatal(WireError::UnexpectedType(0x21)))
    );
    assert_eq!(
        c.receive(at(0), &[0x20, 0, 1, 0]),
        Err(ClientError::Fatal(WireError::Codec(CodecError::OutOfRange)))
    );
    assert_eq!(c.welcome(), None);
    c.receive(at(0), &WELCOME_50).unwrap();
    assert_eq!(c.welcome().unwrap().tick_rate.get(), 50);
    assert_eq!(c.next_deadline(), Some(at(0)));
    assert_eq!(c.stats().snapshots_before_welcome, 2);
}

#[test]
fn snapshots_apply_in_the_pinned_order() {
    let mut c = client();
    c.receive(at(0), &WELCOME_50).unwrap();
    let empty = World::new();
    let w5 = pickups(&[(1_000_000, 5), (1_000_001, 9)]);
    c.receive(at(1), &snapshot(5, None, None, &empty, &w5))
        .unwrap();
    assert_eq!(
        (c.latest_tick(), c.ack_tick()),
        (Some(tick(5)), Some(tick(5)))
    );
    assert_eq!(*c.world(), w5);
    // A tick the client holds is dropped, even with a broken body.
    let mut held = snapshot(5, None, None, &empty, &w5);
    held.push(0xFF);
    c.receive(at(2), &held).unwrap();
    assert_eq!(c.stats().snapshots_held, 1);
    // A baseline the client lacks is dropped, body unread; the ack stays.
    let mut missing = snapshot(9, Some(7), None, &empty, &w5);
    missing.push(0xFF);
    c.receive(at(3), &missing).unwrap();
    assert_eq!(c.stats().missing_baseline, 1);
    assert_eq!(c.ack_tick(), Some(tick(5)));
    // The FATAL header check comes before both drops.
    assert_eq!(
        c.receive(at(3), &[0x22, 5, 6, 0]),
        Err(ClientError::Fatal(WireError::Codec(CodecError::OutOfRange)))
    );
    // A delta against tick 5.
    let w8 = pickups(&[(1_000_001, -4), (1_000_002, 1)]);
    c.receive(at(4), &snapshot(8, Some(5), Some(3), &w5, &w8))
        .unwrap();
    assert_eq!(*c.world(), w8);
    assert_eq!(c.last_processed_seq(), Some(3));
    // An older snapshot still applies (and is acknowledged no further), but is not the
    // newest world.
    let w6 = pickups(&[(1_000_000, 6)]);
    c.receive(at(5), &snapshot(6, Some(5), Some(9), &w5, &w6))
        .unwrap();
    assert_eq!(c.world_at(tick(6)), Some(&w6));
    assert_eq!(
        (c.latest_tick(), c.ack_tick()),
        (Some(tick(8)), Some(tick(8)))
    );
    assert_eq!(
        c.last_processed_seq(),
        Some(3),
        "only a newer snapshot reports a seq"
    );
    let s = c.stats();
    assert_eq!(
        (s.snapshots_received, s.snapshots_held, s.missing_baseline),
        (3, 1, 1)
    );
}

#[test]
fn a_fatal_snapshot_changes_nothing() {
    let mut c = client();
    c.receive(at(0), &WELCOME_50).unwrap();
    let w5 = pickups(&[(1_000_000, 5)]);
    c.receive(at(0), &snapshot(5, None, None, &World::new(), &w5))
        .unwrap();
    let stats = c.stats();
    for (msg, e) in [
        (
            vec![0x22, 6, 6, 0, 0, 1, 77, 0b10, 2],
            WireError::UnknownEntity,
        ),
        (
            vec![0x22, 6, 6, 0, 0, 1, 77, 0b11, 9, 2],
            WireError::UnknownEntityType,
        ),
        (
            vec![0x22, 6, 6, 0, 0, 0, 0],
            WireError::Codec(CodecError::TrailingBytes),
        ),
    ] {
        assert_eq!(c.receive(at(1), &msg), Err(ClientError::Fatal(e)));
    }
    assert_eq!(c.stats(), stats);
    assert_eq!(c.latest_tick(), Some(tick(5)));
    assert_eq!(c.world_at(tick(6)), None);
    // Backward time.
    assert_eq!(c.receive(at(0), &WELCOME_50), Ok(()));
    c.receive(at(9), &WELCOME_50).unwrap();
    assert_eq!(c.receive(at(8), &WELCOME_50), Err(ClientError::Backward));
}

#[test]
fn the_world_limit_is_atomic() {
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec)
        .with_max_world_entities(2)
        .unwrap();
    let mut c = ReplicationClient::new(config).unwrap();
    c.receive(at(0), &WELCOME_50).unwrap();
    let w2 = pickups(&[(1, 1), (2, 2)]);
    c.receive(at(0), &snapshot(1, None, None, &World::new(), &w2))
        .unwrap();
    let w3 = pickups(&[(1, 1), (2, 2), (3, 3)]);
    assert_eq!(
        c.receive(at(0), &snapshot(2, Some(1), None, &w2, &w3)),
        Err(ClientError::WorldTooLarge)
    );
    assert_eq!((c.latest_tick(), c.world()), (Some(tick(1)), &w2));
    assert_eq!(c.stats().snapshots_received, 1);
    // A despawn first keeps the world within the limit.
    let w = pickups(&[(2, 2), (3, 3)]);
    c.receive(at(0), &snapshot(2, Some(1), None, &w2, &w))
        .unwrap();
    assert_eq!(c.world(), &w);
}

#[test]
fn update_sends_the_newest_inputs_and_the_ack() {
    let mut c = client();
    let mut link = TestLink::default();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(1_000), &mut link, || panic!("no tick yet"))
        .unwrap();
    assert!(link.sent.is_empty());
    assert_eq!(c.next_deadline(), Some(at(21_000)));
    c.update(at(20_999), &mut link, || panic!("no tick yet"))
        .unwrap();
    let mut n = 0_u8;
    let mut sample = || {
        n += 1;
        ArenaInput {
            dx: Axis::Pos,
            dy: Axis::Zero,
            boost: n.is_multiple_of(3),
        }
    };
    c.update(at(21_000), &mut link, &mut sample).unwrap();
    let (m, inputs) = last_input(&link);
    assert_eq!(
        (m.newest_seq, m.count, m.ack, m.view_tick_256),
        (0, 1, None, 0)
    );
    assert_eq!(inputs.len(), 1);
    // Five ticks at once: seqs 1..=5, sent with seq 0 as six inputs.
    c.update(at(121_000), &mut link, &mut sample).unwrap();
    let (m, inputs) = last_input(&link);
    assert_eq!((m.newest_seq, m.count), (5, 6));
    assert!(inputs[2].boost);
    // A snapshot acknowledging seq 3 trims the pending buffer; the ack goes out.
    let w = pickups(&[(1, 1)]);
    c.receive(at(121_000), &snapshot(4, None, Some(3), &World::new(), &w))
        .unwrap();
    assert_eq!(c.pending_inputs(), 2);
    c.update(at(141_000), &mut link, &mut sample).unwrap();
    let (m, _) = last_input(&link);
    assert_eq!((m.newest_seq, m.count, m.ack), (6, 3, Some(tick(4))));
    // Never more than 16: a stall runs 8 ticks (seqs 7..=14), then 5 more.
    c.update(at(1_000_000), &mut link, &mut sample).unwrap();
    assert_eq!(last_input(&link).0.newest_seq, 14);
    c.update(at(1_100_000), &mut link, &mut sample).unwrap();
    let (m, _) = last_input(&link);
    assert_eq!((m.newest_seq, m.count), (19, 16));
    // A refused send is counted; the tick still happened.
    link.refuse_unreliable = Some(SendError::Backpressure);
    c.update(at(1_120_000), &mut link, &mut sample).unwrap();
    assert_eq!(c.stats().unreliable_refused, 1);
    link.refuse_unreliable = None;
    c.update(at(1_140_000), &mut link, &mut sample).unwrap();
    assert_eq!(last_input(&link).0.newest_seq, 21);
}

#[test]
fn a_full_pending_buffer_counts_its_evictions() {
    // As ts/test/replication-input.test.ts's M2PREP-C4 test: 50 Hz, 5 ticks an update.
    let mut c = client();
    let mut link = TestLink::default();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(0), &mut link, ArenaInput::default).unwrap();
    let mut now = 0;
    for _ in 0..51 {
        now += 100_000;
        c.update(at(now), &mut link, ArenaInput::default).unwrap();
    }
    assert_eq!((c.pending_inputs(), c.stats().inputs_evicted), (255, 0));
    now += 100_000;
    c.update(at(now), &mut link, ArenaInput::default).unwrap();
    assert_eq!((c.pending_inputs(), c.stats().inputs_evicted), (256, 4));
    now += 100_000;
    c.update(at(now), &mut link, ArenaInput::default).unwrap();
    assert_eq!(c.stats().inputs_evicted, 9);
    // A small buffer: the Input carries what the buffer keeps.
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec)
        .with_max_pending_inputs(3)
        .unwrap();
    let mut c = ReplicationClient::new(config).unwrap();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(0), &mut link, ArenaInput::default).unwrap();
    c.update(at(100_000), &mut link, ArenaInput::default)
        .unwrap();
    assert_eq!((c.pending_inputs(), c.stats().inputs_evicted), (3, 2));
    assert_eq!(last_input(&link).0.count, 3);
}

#[test]
fn an_input_that_does_not_fit_changes_nothing() {
    let mut c = ReplicationClient::new(ClientConfig::new(
        Schema::default(),
        crate::wire::tests::Fat,
    ))
    .unwrap();
    let mut link = TestLink::default();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(0), &mut link, || 0).unwrap();
    // Eight ticks of distinct inputs: 8 × 100 bytes fit.
    let mut n = 0_u8;
    c.update(at(160_000), &mut link, || {
        n += 1;
        n
    })
    .unwrap();
    assert_eq!(c.pending_inputs(), 8);
    // Eight more: sixteen distinct inputs do not fit 1164 bytes.
    let r = c.update(at(320_000), &mut link, || {
        n += 1;
        n
    });
    assert_eq!(r, Err(ClientError::Encode(CodecError::BufferTooSmall)));
    assert_eq!(c.pending_inputs(), 8, "nothing committed");
    assert_eq!(link.sent.len(), 1);
    // The clock did not move either: the same ticks are due again.
    assert_eq!(c.next_deadline(), Some(at(180_000)));
}

/// The server and clients over an in-memory link, every message delivered at once except
/// a deterministic share of the server's Snapshots: each client ends holding exactly the
/// server's world at its newest tick.
#[test]
fn clients_converge_on_the_servers_world() {
    let game = ArenaGame::new(ArenaOptions {
        pickups: 30,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let mut server: ReplicationServer<ArenaGame, u32> =
        ReplicationServer::new(game, ServerConfig::new()).unwrap();
    let mut slink: TestLink<u32> = TestLink::default();
    let mut clients: Vec<ReplicationClient<ArenaInputCodec>> = (0..3).map(|_| client()).collect();
    let mut clinks: Vec<TestLink<()>> = (0..3).map(|_| TestLink::default()).collect();
    let mut worlds: BTreeMap<u32, World> = BTreeMap::new();
    for p in 0..3 {
        server.join(p, &mut slink).unwrap();
    }
    let mut dropped = 0;
    for step in 0..400_u64 {
        let now = at(step * 5_000);
        server.update(now, &mut slink).unwrap();
        if let Some(t) = server.tick() {
            worlds.entry(t.get()).or_insert_with(|| {
                server
                    .game()
                    .entities()
                    .map(|(id, e)| (id, Entity::new(e.kind, e.fields).unwrap()))
                    .collect()
            });
        }
        for (i, (p, _, m)) in slink.take().into_iter().enumerate() {
            // Drop every seventh Snapshot.
            if m[0] == 0x22 && (step + i as u64).is_multiple_of(7) {
                dropped += 1;
                continue;
            }
            clients[p as usize].receive(now, &m).unwrap();
        }
        for (p, c) in clients.iter_mut().enumerate() {
            let mut t = 0;
            c.update(now, &mut clinks[p], || {
                t += 1;
                bot_input(Slot::new(p as u8).unwrap(), tick(t))
            })
            .unwrap();
            for (_, _, m) in clinks[p].take() {
                server.receive(now, p as u32, &m).unwrap();
            }
        }
    }
    assert!(dropped > 10);
    for (p, c) in clients.iter().enumerate() {
        let t = c.latest_tick().unwrap();
        assert!(t.get() > 100, "client {p} is behind: {t:?}");
        assert_eq!(c.world(), &worlds[&t.get()], "client {p} at {t:?}");
        let s: ClientStats = c.stats();
        assert!(
            s.snapshots_received > 50 && s.missing_baseline == 0,
            "{s:?}"
        );
        let ps = server.player_stats(p as u32).unwrap();
        assert!(ps.full_snapshots < ps.snapshots_sent / 4, "{ps:?}");
        // The server applied this client's inputs: its avatar moved.
        let avatar = server
            .game()
            .avatar(server.handle(p as u32).unwrap())
            .unwrap();
        assert_ne!(avatar[..2], [50_000, 50_000]);
    }
}

#[test]
fn a_snapshot_a_history_behind_is_stale_and_keeps_the_newest_world() {
    // Review M2-WP3 A: tick 2 shares tick 130's slot in a 128-tick history.
    let mut c = client();
    c.receive(at(0), &WELCOME_50).unwrap();
    let w = pickups(&[(5, 7)]);
    c.receive(at(0), &snapshot(130, None, None, &World::new(), &w))
        .unwrap();
    c.receive(at(0), &snapshot(3, None, None, &World::new(), &w))
        .unwrap();
    assert_eq!(c.stats().snapshots_stale, 0, "127 behind: applied");
    c.receive(at(0), &snapshot(2, None, None, &World::new(), &w))
        .unwrap();
    let s = c.stats();
    assert_eq!((s.snapshots_stale, s.snapshots_received), (1, 2));
    assert_eq!(
        (c.latest_tick(), c.ack_tick()),
        (Some(tick(130)), Some(tick(130)))
    );
    assert_eq!(c.world(), &w, "the newest world is still held");
    assert_eq!(c.world_at(tick(2)), None);
    // A delta against the newest still applies.
    let w2 = pickups(&[(5, 8)]);
    c.receive(at(0), &snapshot(132, Some(130), None, &w, &w2))
        .unwrap();
    assert_eq!(c.world(), &w2);
}

#[test]
fn the_worlds_held_are_bounded_in_total() {
    // Review M2-WP3 B: world_history × max_world_entities ≤ 2²⁰ map entries, refused at new.
    let base = || ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
    assert_eq!(base().max_world_entities().get(), 8192);
    let new = |c: ClientConfig<ArenaInputCodec>| ReplicationClient::new(c).map(|_| ());
    assert_eq!(new(base()), Ok(()), "128 × 8192 = 2²⁰");
    let past = |c: Result<ClientConfig<ArenaInputCodec>, ClientError>| new(c.unwrap());
    assert_eq!(
        past(base().with_world_history(256)),
        Err(ClientError::Config)
    );
    assert_eq!(
        past(base().with_max_world_entities(8193)),
        Err(ClientError::Config)
    );
    assert_eq!(
        past(
            base()
                .with_world_history(1 << 16)
                .and_then(|c| c.with_max_world_entities(16))
        ),
        Ok(())
    );
    assert_eq!(
        past(
            base()
                .with_world_history(1 << 16)
                .and_then(|c| c.with_max_world_entities(17))
        ),
        Err(ClientError::Config)
    );
}

#[test]
fn a_second_welcome_restarts_the_clock() {
    // Review M2-WP3 J: as TS's, a second Welcome builds a new clock at its rate; the next
    // update only starts it, and the worlds are kept.
    let mut c = client();
    let mut link = TestLink::default();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(0), &mut link, ArenaInput::default).unwrap();
    c.update(at(30_000), &mut link, ArenaInput::default)
        .unwrap();
    assert_eq!(c.pending_inputs(), 1, "one 20 ms tick");
    let w = pickups(&[(5, 7)]);
    c.receive(at(30_000), &snapshot(4, None, None, &World::new(), &w))
        .unwrap();
    // 10 Hz, a snapshot every tick.
    c.receive(at(35_000), &[0x20, 10, 1, 0]).unwrap();
    assert_eq!(c.welcome().unwrap().tick_rate.get(), 10);
    assert_eq!(
        c.next_deadline(),
        Some(at(35_000)),
        "due at once: the clock is not started"
    );
    c.update(at(35_000), &mut link, || {
        panic!("the restarted clock runs no tick")
    })
    .unwrap();
    assert_eq!(
        c.next_deadline(),
        Some(at(135_000)),
        "a 100 ms step from the restart"
    );
    c.update(at(135_000), &mut link, ArenaInput::default)
        .unwrap();
    assert_eq!(c.pending_inputs(), 2);
    assert_eq!(c.world(), &w);
}

#[test]
fn the_stale_drop_comes_before_the_baseline_lookup() {
    // Review M2-WP3 A, verification V1: tick 2 against an unheld baseline 1, with the newest
    // at 130 (2 + 128 = 130, exactly a history behind), is stale, never missing_baseline.
    let mut c = client();
    c.receive(at(0), &WELCOME_50).unwrap();
    let w = pickups(&[(5, 7)]);
    c.receive(at(0), &snapshot(130, None, None, &World::new(), &w))
        .unwrap();
    c.receive(at(0), &snapshot(2, Some(1), None, &World::new(), &w))
        .unwrap();
    let s = c.stats();
    assert_eq!((s.snapshots_stale, s.missing_baseline), (1, 0));
    // A stale Snapshot's body is never read: an unknown type there is not FATAL.
    let mut bad = snapshot(2, None, None, &World::new(), &World::new());
    bad.truncate(bad.len() - 1);
    bad.extend_from_slice(&[1, 9, 0b1, 77, 1]);
    assert_eq!(c.receive(at(0), &bad), Ok(()));
    assert_eq!(c.stats().snapshots_stale, 2);
    assert_eq!(c.world(), &w);
}

/// M2-WP5 review F6: a caller that renders sets the view tick the next Input carries, as
/// TS's `render` does; until then it is 0.
#[test]
fn the_view_tick_the_caller_sets_goes_out_with_the_next_input() {
    let mut c = client();
    let mut link = TestLink::default();
    c.receive(at(0), &WELCOME_50).unwrap();
    c.update(at(1_000), &mut link, || panic!("no tick yet"))
        .unwrap();
    let input = || ArenaInput {
        dx: Axis::Zero,
        dy: Axis::Zero,
        boost: false,
    };
    c.update(at(21_000), &mut link, input).unwrap();
    assert_eq!(last_input(&link).0.view_tick_256, 0, "nothing rendered yet");
    c.set_view_tick_256(7_812 * 256 + 128);
    assert_eq!(c.view_tick_256(), 7_812 * 256 + 128);
    c.update(at(41_000), &mut link, input).unwrap();
    assert_eq!(last_input(&link).0.view_tick_256, 7_812 * 256 + 128);
    // It stays set: the next Input carries it too, until the caller sets another.
    c.update(at(61_000), &mut link, input).unwrap();
    assert_eq!(
        last_input(&link).0.view_tick_256,
        7_812 * 256 + 128,
        "the view tick persists across sends"
    );
}
