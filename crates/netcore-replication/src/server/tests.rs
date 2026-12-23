//! The replication server (C15 › Replication server): join and its atomicity, the handle
//! ceiling, the tick schedule, the input queue and its counters, the FATAL checks, the
//! snapshot baselines, the byte budget and its starvation-free accumulators, interest, and
//! the terminal faults.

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
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::{Time, TimeError};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, Tick,
};

use super::{PlayerStats, ReplicationServer, ServerConfig, ServerError};
use crate::testlink::TestLink;
use crate::wire::{
    ServerMessage, SnapshotHeader, WireError, World, decode_server_message, encode_input,
};

/// 60 Hz: tick k (after the starting update at 0) is due at ⌈(k + 1) × 10⁶ ÷ 60⌉ µs.
fn at(us: u64) -> Time {
    Time::from_micros(us)
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

fn input_msg(newest: u32, inputs: &[ArenaInput], ack: Option<u32>, view: u32) -> Vec<u8> {
    let mut b = [0_u8; 64];
    let mut w = Writer::new(&mut b);
    encode_input(
        &ArenaInputCodec,
        &mut w,
        newest,
        inputs,
        ack.map(tick),
        view,
    )
    .unwrap();
    w.written().unwrap().to_vec()
}

fn right(n: u8) -> ArenaInput {
    ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Zero,
        boost: n % 2 == 1,
    }
}

/// A game for the server's own paths: a fixed world, a priority table, a handle ceiling and
/// faults on demand. It records what it was asked.
#[derive(Debug)]
struct TestGame {
    schema: Schema,
    codec: ArenaInputCodec,
    max_handle: u32,
    /// Each entity: id, kind and fields.
    world: Vec<(u32, u32, Vec<i32>)>,
    /// (player, entity) → priority; absent is 1.
    priority: BTreeMap<(u32, u32), u32>,
    players: Vec<u32>,
    applied: Vec<(u32, ArenaInput, InputContext)>,
    refuse_join: bool,
    refuse_leave: bool,
    fault_step_at: Option<u32>,
    /// `apply_input` and `priority` fault from this tick on (review M2-WP3 J).
    fault_input_at: Option<u32>,
    fault_priority_at: Option<u32>,
    /// The tick being stepped, for `priority` (it has no tick of its own).
    now: u32,
}

impl TestGame {
    fn new() -> Self {
        Self {
            schema: arena_schema().unwrap(),
            codec: ArenaInputCodec,
            max_handle: u32::MAX,
            world: Vec::new(),
            priority: BTreeMap::new(),
            players: Vec::new(),
            applied: Vec::new(),
            refuse_join: false,
            refuse_leave: false,
            fault_step_at: None,
            fault_input_at: None,
            fault_priority_at: None,
            now: 0,
        }
    }

    fn with_pickups(mut self, n: u32) -> Self {
        for i in 0..n {
            self.world
                .push((1_000 + i, 2, vec![i as i32 * 1_000, -(i as i32)]));
        }
        self
    }
}

impl Authoritative for TestGame {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        &self.codec
    }

    fn neutral_input(&self) -> ArenaInput {
        ArenaInput::default()
    }

    fn schema(&self) -> &Schema {
        &self.schema
    }

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        if self.refuse_join {
            return Err(SimError::DuplicatePlayer);
        }
        self.players.push(player.get());
        Ok(())
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        if self.refuse_leave {
            return Err(SimError::UnknownPlayer);
        }
        let i = self
            .players
            .iter()
            .position(|p| *p == player.get())
            .ok_or(SimError::UnknownPlayer)?;
        self.players.remove(i);
        Ok(())
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        meter.charge(1)?;
        if self.fault_input_at.is_some_and(|t| ctx.tick.get() >= t) {
            return Err(SimError::Overflow);
        }
        self.applied.push((player.get(), *input, ctx));
        Ok(())
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        meter.charge(1)?;
        self.now = tick.get();
        if self.fault_step_at == Some(tick.get()) {
            return Err(SimError::Overflow);
        }
        Ok(())
    }

    fn max_step_wu(&self) -> u64 {
        1
    }

    fn max_apply_input_wu(&self) -> u64 {
        1
    }

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        (core::mem::size_of::<Self>() as u64) + u64::from(slots) * 4
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        netcore_sim::SimId::UNBOUND
    }

    fn input_codec_id(&self) -> &'static str {
        "test"
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.world.iter().map(|(id, kind, fields)| {
            (
                EntityId::new(*id),
                EntityRef {
                    kind: *kind,
                    fields,
                },
            )
        })
    }

    fn max_handle(&self) -> u32 {
        self.max_handle
    }

    fn priority(
        &self,
        player: PlayerHandle,
        id: EntityId,
        _: EntityRef<'_>,
    ) -> Result<u32, SimError> {
        if self.fault_priority_at.is_some_and(|t| self.now >= t) {
            return Err(SimError::MalformedEntity);
        }
        Ok(self
            .priority
            .get(&(player.get(), id.get()))
            .copied()
            .unwrap_or(1))
    }
}

type Server<G> = ReplicationServer<G, u32>;

fn server<G: Authoritative>(game: G, config: ServerConfig) -> Server<G> {
    ReplicationServer::new(game, config).unwrap()
}

/// The Snapshots in `sent`, to `peer`, decoded against the empty world when full, and
/// against `held` otherwise.
fn snapshots(sent: &[(u32, Reliability, Vec<u8>)], peer: u32) -> Vec<Vec<u8>> {
    sent.iter()
        .filter(|(p, r, m)| *p == peer && *r == Reliability::Unreliable && m[0] == 0x22)
        .map(|(_, _, m)| m.clone())
        .collect()
}

fn header_of(msg: &[u8]) -> SnapshotHeader {
    let Ok(ServerMessage::Snapshot(s)) = decode_server_message(msg) else {
        panic!("not a Snapshot")
    };
    s.header().unwrap().0
}

/// A client's view: applies every snapshot it can, as the replication client does.
#[derive(Default)]
struct View {
    worlds: BTreeMap<u32, World>,
    ack: Option<u32>,
}

impl View {
    fn apply(&mut self, msg: &[u8], schema: &Schema) {
        let Ok(ServerMessage::Snapshot(s)) = decode_server_message(msg) else {
            panic!("not a Snapshot")
        };
        let (h, body) = s.header().unwrap();
        let empty = World::new();
        let base = match h.baseline {
            None => &empty,
            Some(b) => self.worlds.get(&b.get()).expect("baseline held"),
        };
        let w = body.apply(base, schema).unwrap();
        self.worlds.insert(h.tick.get(), w);
        self.ack = Some(h.tick.get());
    }

    fn latest(&self) -> &World {
        self.worlds.values().next_back().unwrap()
    }
}

fn world_of<G: Authoritative>(g: &G) -> World {
    g.entities()
        .map(|(id, e)| (id, crate::wire::Entity::new(e.kind, e.fields).unwrap()))
        .collect()
}

#[test]
fn config_domains() {
    let c = ServerConfig::new();
    assert_eq!(c, ServerConfig::default());
    assert_eq!(
        (
            c.tick_rate().get(),
            c.snapshot_every_ticks().get(),
            c.max_snapshot_bytes(),
            c.max_input_queue().get(),
            c.history_ticks()
        ),
        (60, 2, 1100, 8, 64)
    );
    for hz in [0, 1001, u32::MAX] {
        assert_eq!(c.with_tick_rate(hz), Err(ServerError::Config));
    }
    assert!(c.with_tick_rate(1).is_ok() && c.with_tick_rate(1000).is_ok());
    assert_eq!(c.with_snapshot_every_ticks(0), Err(ServerError::Config));
    assert_eq!(c.with_max_input_queue(0), Err(ServerError::Config));
    // 24 is the least; 20 + max(b, ⌊b ÷ 4⌋ + 5) ≤ 1164 bounds b at 1144, so n at 1168.
    assert_eq!(c.with_max_snapshot_bytes(23), Err(ServerError::Config));
    assert!(c.with_max_snapshot_bytes(24).is_ok());
    assert!(c.with_max_snapshot_bytes(1168).is_ok());
    assert_eq!(c.with_max_snapshot_bytes(1169), Err(ServerError::Config));
    for h in [0, 3, 100, 1 << 17] {
        assert_eq!(c.with_history_ticks(h), Err(ServerError::Config));
    }
    assert!(c.with_history_ticks(1).is_ok() && c.with_history_ticks(1 << 16).is_ok());
}

#[test]
fn join_sends_welcome_and_counts_handles_up() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    assert_eq!(s.join(7, &mut link), Ok(PlayerHandle::new(1)));
    assert_eq!(s.join(3, &mut link), Ok(PlayerHandle::new(2)));
    assert_eq!(s.join(7, &mut link), Err(ServerError::AlreadyJoined));
    assert_eq!(
        link.take(),
        vec![
            (7, Reliability::Reliable, vec![0x20, 60, 2, 0]),
            (3, Reliability::Reliable, vec![0x20, 60, 2, 0]),
        ]
    );
    assert_eq!(s.game().players, [1, 2]);
    // A later join carries the server's tick + 1.
    s.update(at(0), &mut link).unwrap();
    s.update(at(50_000), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(2)));
    link.take();
    assert_eq!(s.join(9, &mut link), Ok(PlayerHandle::new(3)));
    assert_eq!(
        link.take(),
        [(9, Reliability::Reliable, vec![0x20, 60, 2, 3])]
    );
    // A leave frees the peer, never the handle.
    s.leave(3).unwrap();
    assert_eq!(s.leave(3), Err(ServerError::UnknownPeer));
    assert_eq!(s.join(3, &mut link), Ok(PlayerHandle::new(4)));
    assert_eq!(s.game().players, [1, 3, 4]);
    assert_eq!(s.handle(3), Some(PlayerHandle::new(4)));
    assert_eq!(
        s.receive(at(60_000), 99, &[0x21]),
        Err(ServerError::UnknownPeer)
    );
    assert_eq!(s.player_stats(99), None);
}

#[test]
fn handles_stop_at_the_games_ceiling() {
    let mut g = TestGame::new();
    g.max_handle = 2;
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    s.join(10, &mut link).unwrap();
    s.join(11, &mut link).unwrap();
    assert_eq!(s.join(12, &mut link), Err(ServerError::HandlesExhausted));
    s.leave(10).unwrap();
    // Handles are never reused, so a free slot does not help.
    assert_eq!(s.join(12, &mut link), Err(ServerError::HandlesExhausted));
    assert_eq!(s.game().players, [2]);
    assert_eq!(link.take().len(), 2);
}

#[test]
fn handles_stop_at_the_arena_ceiling() {
    // The arena's ceiling is 999,999 (C14): the server must refuse the next join itself,
    // where the game would refuse every later one for good.
    let game = ArenaGame::new(ArenaOptions::default()).unwrap();
    assert_eq!(game.max_handle(), 999_999);
    let mut s: Server<ArenaGame> = server(game, ServerConfig::new());
    s.next_handle = 999_999;
    let mut link = TestLink::default();
    assert_eq!(s.join(1, &mut link), Ok(PlayerHandle::new(999_999)));
    assert_eq!(s.join(2, &mut link), Err(ServerError::HandlesExhausted));
    assert!(s.game().avatar(PlayerHandle::new(999_999)).is_some());
}

#[test]
fn join_is_atomic() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    link.refuse_reliable = Some(SendError::Backpressure);
    assert_eq!(
        s.join(1, &mut link),
        Err(ServerError::Link(SendError::Backpressure))
    );
    assert!(s.game().players.is_empty(), "on_leave undid on_join");
    assert_eq!(s.player_stats(1), None);
    link.refuse_reliable = None;
    // The handle the refused join drew is the next one again: nothing committed.
    assert_eq!(s.join(1, &mut link), Ok(PlayerHandle::new(1)));
    // A game that refuses the player changes nothing either.
    s.game.refuse_join = true;
    assert_eq!(
        s.join(2, &mut link),
        Err(ServerError::Sim(SimError::DuplicatePlayer))
    );
    assert_eq!(s.player_stats(2), None);
    // A failed undo faults the session.
    s.game.refuse_join = false;
    s.game.refuse_leave = true;
    link.refuse_reliable = Some(SendError::TooLarge);
    assert_eq!(
        s.join(2, &mut link),
        Err(ServerError::Sim(SimError::UnknownPlayer))
    );
    assert_eq!(s.fault(), Some(ServerError::Sim(SimError::UnknownPlayer)));
    assert_eq!(
        s.update(at(0), &mut link),
        Err(ServerError::Sim(SimError::UnknownPlayer))
    );
}

#[test]
fn leave_refused_by_the_game_changes_nothing() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.game.refuse_leave = true;
    assert_eq!(s.leave(1), Err(ServerError::Sim(SimError::UnknownPlayer)));
    assert!(s.player_stats(1).is_some());
    assert_eq!(s.fault(), None);
}

#[test]
fn the_tick_schedule_is_exact_and_caps_catch_up() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    assert_eq!(s.next_deadline(), Some(Time::ZERO));
    s.update(at(1_000), &mut link).unwrap();
    assert_eq!(s.tick(), None, "the first update only starts the clock");
    // ⌈10⁶ ÷ 60⌉ = 16,667 µs.
    assert_eq!(s.next_deadline(), Some(at(17_667)));
    s.update(at(17_666), &mut link).unwrap();
    assert_eq!(s.tick(), None);
    s.update(at(17_667), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(0)));
    // 1/3 µs carried: the next tick is due 16,666 µs on, at 34,333 + 1/3.
    assert_eq!(s.next_deadline(), Some(at(34_334)));
    s.update(at(34_334), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(1)));
    // A stall: more than 8 ticks due runs 8 and drops the rest.
    s.update(at(10_000_000), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(9)));
    s.update(at(10_016_666), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(9)));
    s.update(at(10_016_667), &mut link).unwrap();
    assert_eq!(s.tick(), Some(tick(10)));
    // Backward time changes nothing.
    assert_eq!(s.update(at(5), &mut link), Err(ServerError::Backward));
    assert_eq!(s.receive(at(5), 1, &[]), Err(ServerError::Backward));
    assert_eq!(s.tick(), Some(tick(10)));
}

#[test]
fn the_input_queue_evicts_the_oldest_and_repeats_the_last() {
    let config = ServerConfig::new().with_snapshot_every_ticks(1).unwrap();
    let mut s = server(TestGame::new(), config);
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    // Twelve inputs, seq 0..=11, before any tick: the queue keeps the newest 8.
    let inputs: Vec<ArenaInput> = (0..12).map(right).collect();
    s.receive(at(0), 1, &input_msg(11, &inputs, None, 0))
        .unwrap();
    assert_eq!(s.player_stats(1).unwrap().inputs_evicted, 4);
    // A repeat of seqs already held adds nothing; a newer one joins and evicts one more.
    s.receive(at(0), 1, &input_msg(11, &inputs[4..], None, 0))
        .unwrap();
    assert_eq!(s.player_stats(1).unwrap().inputs_evicted, 4);
    s.receive(at(0), 1, &input_msg(12, &[right(12)], None, 0))
        .unwrap();
    assert_eq!(s.player_stats(1).unwrap().inputs_evicted, 5);
    s.update(at(0), &mut link).unwrap();
    // Ten ticks: seqs 5..=12, then the last repeated twice.
    for k in 1..=10 {
        s.update(at(k * 16_667), &mut link).unwrap();
    }
    let applied: Vec<(ArenaInput, bool)> = s
        .game()
        .applied
        .iter()
        .map(|(_, i, c)| (*i, c.repeated))
        .collect();
    let mut want: Vec<(ArenaInput, bool)> = (5..=12).map(|n| (right(n), false)).collect();
    want.extend([(right(12), true), (right(12), true)]);
    assert_eq!(applied, want);
    let stats = s.player_stats(1).unwrap();
    assert_eq!((stats.inputs_repeated, stats.inputs_evicted), (2, 5));
    // Each snapshot reports the newest applied seq.
    let seqs: Vec<Option<u32>> = snapshots(&link.take(), 1)
        .iter()
        .map(|m| header_of(m).last_processed_seq)
        .collect();
    assert_eq!(seqs, [5, 6, 7, 8, 9, 10, 11, 12, 12, 12].map(Some).to_vec());
}

#[test]
fn input_contexts_carry_the_clamped_view_tick() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    // Before any tick the clamp is 0.
    s.receive(at(0), 1, &input_msg(0, &[right(0)], None, 5_000))
        .unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    s.update(at(33_334), &mut link).unwrap();
    // At tick 1: min(v, 256).
    s.receive(at(33_334), 1, &input_msg(1, &[right(1)], Some(0), 5_000))
        .unwrap();
    s.receive(at(33_334), 1, &input_msg(2, &[right(2)], Some(0), 100))
        .unwrap();
    s.update(at(50_001), &mut link).unwrap();
    s.update(at(66_668), &mut link).unwrap();
    let views: Vec<(u32, u64, bool)> = s
        .game()
        .applied
        .iter()
        .map(|(_, _, c)| (c.tick.get(), c.view_tick_256, c.repeated))
        .collect();
    assert_eq!(
        views,
        [
            (0, 0, false),
            (1, 0, true),
            (2, 100, false),
            (3, 100, false)
        ]
    );
}

#[test]
fn a_fatal_input_changes_nothing() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    let before = s.player_stats(1).unwrap();
    for (msg, e) in [
        (vec![], WireError::Empty),
        (vec![0x22, 0, 0], WireError::UnexpectedType(0x22)),
        (
            input_msg(3, &[right(0)], Some(1), 0),
            WireError::AckBeyondTick,
        ),
        (vec![0x21, 0, 2], WireError::Codec(CodecError::OutOfRange)),
    ] {
        assert_eq!(s.receive(at(16_667), 1, &msg), Err(ServerError::Fatal(e)));
    }
    assert_eq!(s.player_stats(1).unwrap(), before);
    // A Fatal is the peer's, not the session's.
    assert_eq!(s.fault(), None);
    s.receive(at(16_667), 1, &input_msg(0, &[right(0)], Some(0), 0))
        .unwrap();
}

#[test]
fn snapshots_delta_against_the_acknowledged_baseline() {
    let mut s = server(TestGame::new().with_pickups(3), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    link.take();
    s.update(at(0), &mut link).unwrap();
    // Ticks 0 and 1: one snapshot, at tick 0 (every 2 ticks).
    s.update(at(33_334), &mut link).unwrap();
    let sent = snapshots(&link.take(), 1);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        header_of(&sent[0]),
        SnapshotHeader {
            tick: tick(0),
            baseline: None,
            last_processed_seq: None
        }
    );
    let schema = arena_schema().unwrap();
    let mut view = View::default();
    view.apply(&sent[0], &schema);
    assert_eq!(*view.latest(), world_of(s.game()));
    // Unacknowledged, the next one is full again.
    s.update(at(66_667), &mut link).unwrap();
    let sent = snapshots(&link.take(), 1);
    assert_eq!(header_of(&sent[0]).baseline, None);
    // Acknowledged, it deltas against tick 2, and an unchanged world costs nothing.
    s.receive(at(66_667), 1, &input_msg(0, &[right(0)], Some(2), 0))
        .unwrap();
    view.apply(&sent[0], &schema);
    s.update(at(100_001), &mut link).unwrap();
    let sent = snapshots(&link.take(), 1);
    assert_eq!(
        sent[0],
        [0x22, 4, 3, 1, 0, 0],
        "tick 4 against tick 2, seq 0 applied, nothing changed"
    );
    // A change: one entity's field.
    s.game.world[1].2[0] = 77;
    s.update(at(133_334), &mut link).unwrap();
    let sent = snapshots(&link.take(), 1);
    assert_eq!(header_of(&sent[0]).baseline, Some(tick(2)));
    view.apply(&sent[0], &schema);
    assert_eq!(*view.latest(), world_of(s.game()));
    let stats = s.player_stats(1).unwrap();
    assert_eq!((stats.snapshots_sent, stats.full_snapshots), (4, 2));
}

#[test]
fn a_stale_ack_falls_back_to_a_full_snapshot() {
    let config = ServerConfig::new()
        .with_snapshot_every_ticks(1)
        .unwrap()
        .with_history_ticks(4)
        .unwrap();
    let mut s = server(TestGame::new().with_pickups(2), config);
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    s.receive(at(16_667), 1, &input_msg(0, &[right(0)], Some(0), 0))
        .unwrap();
    // Ticks 1..=3 delta against 0; tick 4 is 4 ticks on, outside the history of 4.
    for k in 2..=5 {
        s.update(at(k * 16_667), &mut link).unwrap();
    }
    let baselines: Vec<Option<Tick>> = snapshots(&link.take(), 1)
        .iter()
        .map(|m| header_of(m).baseline)
        .collect();
    assert_eq!(
        baselines,
        [None, Some(tick(0)), Some(tick(0)), Some(tick(0)), None]
    );
}

#[test]
fn the_budget_defers_and_the_accumulators_starve_nobody() {
    // 64 static pickups, a budget of 40 bytes: a handful of updates per snapshot.
    let config = ServerConfig::new()
        .with_snapshot_every_ticks(1)
        .unwrap()
        .with_max_snapshot_bytes(64)
        .unwrap();
    let mut g = TestGame::new().with_pickups(64);
    // One entity is the player's favourite: it wins every snapshot it changes in.
    g.priority.insert((1, 1_063), 1_000);
    let mut s = server(g, config);
    let mut link = TestLink::default();
    let schema = arena_schema().unwrap();
    let mut view = View::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let mut first = true;
    for k in 1..=40 {
        s.update(at(k * 16_667), &mut link).unwrap();
        for m in snapshots(&link.take(), 1) {
            assert!(m.len() <= 64, "{} bytes", m.len());
            view.apply(&m, &schema);
            if first {
                // The favourite goes first.
                assert!(view.latest().get(EntityId::new(1_063)).is_some());
                first = false;
            }
        }
        let ack = view.ack.unwrap();
        s.receive(
            at(k * 16_667),
            1,
            &input_msg(k as u32, &[right(0)], Some(ack), 0),
        )
        .unwrap();
    }
    // Every entity arrived, the budget having deferred most of them at first.
    assert_eq!(*view.latest(), world_of(s.game()));
    let stats = s.player_stats(1).unwrap();
    assert!(stats.entities_deferred > 64, "{stats:?}");
    assert!(stats.largest_snapshot_bytes <= 64);
    assert!(s.players[0].accumulators.is_empty(), "nothing left to send");
}

#[test]
fn interest_withholds_and_despawns() {
    let config = ServerConfig::new().with_snapshot_every_ticks(1).unwrap();
    let mut s = server(TestGame::new().with_pickups(3), config);
    let mut link = TestLink::default();
    let schema = arena_schema().unwrap();
    s.join(1, &mut link).unwrap();
    s.join(2, &mut link).unwrap();
    // Player 1 cannot see pickup 1001.
    s.game.priority.insert((1, 1_001), 0);
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    let sent = link.take();
    let mut v1 = View::default();
    let mut v2 = View::default();
    v1.apply(&snapshots(&sent, 1)[0], &schema);
    v2.apply(&snapshots(&sent, 2)[0], &schema);
    assert!(v1.latest().get(EntityId::new(1_001)).is_none());
    assert_eq!(v1.latest().len(), 2);
    assert_eq!(
        *v2.latest(),
        world_of(s.game()),
        "the other player's stream is whole"
    );
    // Now 1000 leaves player 1's interest: a despawn against the acknowledged tick 0.
    s.receive(at(16_667), 1, &input_msg(0, &[right(0)], Some(0), 0))
        .unwrap();
    s.game.priority.insert((1, 1_000), 0);
    s.update(at(33_334), &mut link).unwrap();
    let m = &snapshots(&link.take(), 1)[0];
    assert_eq!(*m, [0x22, 1, 1, 1, 1, 0xE8, 0x07, 0], "despawn 1000");
    v1.apply(m, &schema);
    assert_eq!(v1.latest().len(), 1);
}

#[test]
fn the_record_keeps_ts_map_order() {
    // An entity the baseline holds keeps its place when updated; new ones append in the
    // order written. The despawn list follows the record, so its bytes depend on it.
    let config = ServerConfig::new().with_snapshot_every_ticks(1).unwrap();
    let mut g = TestGame::new();
    g.world = vec![(5, 2, vec![0, 0]), (9, 2, vec![0, 0])];
    let mut s = server(g, config);
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    s.receive(at(16_667), 1, &input_msg(0, &[right(0)], Some(0), 0))
        .unwrap();
    // Tick 1: entity 3 is new (high priority, written first), 9 changes, 5 stays.
    s.game.world.push((3, 2, vec![1, 1]));
    s.game.world[1].2[0] = 4;
    s.game.priority.insert((1, 3), 50);
    s.update(at(33_334), &mut link).unwrap();
    s.receive(at(33_334), 1, &input_msg(1, &[right(0)], Some(1), 0))
        .unwrap();
    // Tick 2: everything leaves interest; the despawns follow the record: 5, 9, 3.
    for id in [3, 5, 9] {
        s.game.priority.insert((1, id), 0);
    }
    link.take();
    s.update(at(50_001), &mut link).unwrap();
    let m = &snapshots(&link.take(), 1)[0];
    assert_eq!(*m, [0x22, 2, 2, 2, 3, 5, 9, 3, 0]);
}

#[test]
fn a_refused_snapshot_is_counted_and_the_tick_goes_on() {
    let mut s = server(TestGame::new().with_pickups(1), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    link.refuse_unreliable = Some(SendError::Backpressure);
    s.update(at(0), &mut link).unwrap();
    s.update(at(100_000), &mut link).unwrap();
    let stats = s.player_stats(1).unwrap();
    assert_eq!(
        (
            stats.unreliable_refused,
            stats.snapshots_sent,
            stats.bytes_sent
        ),
        (3, 0, 0)
    );
    assert_eq!(s.tick(), Some(tick(5)));
    // Review M2-WP3 H: deferral is the budget's decision, made (with the accumulators and
    // the record) before the send, so a refused Snapshot still counts its deferrals.
    let config = ServerConfig::new().with_max_snapshot_bytes(40).unwrap();
    let mut s = server(TestGame::new().with_pickups(10), config);
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(16_667), &mut link).unwrap();
    let stats = s.player_stats(1).unwrap();
    assert_eq!((stats.unreliable_refused, stats.snapshots_sent), (1, 0));
    assert!(stats.entities_deferred > 0, "{stats:?}");
}

#[test]
fn a_schema_mismatch_faults_the_session() {
    let mut g = TestGame::new();
    g.world = vec![(1, 2, vec![1, 2, 3])];
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    assert_eq!(
        s.update(at(16_667), &mut link),
        Err(ServerError::SchemaMismatch)
    );
    assert_eq!(s.fault(), Some(ServerError::SchemaMismatch));
    assert_eq!(s.next_deadline(), None);
    for r in [
        s.update(at(20_000), &mut link),
        s.receive(at(20_000), 1, &[0x21]),
        s.leave(1),
        s.join(2, &mut link).map(|_| ()),
    ] {
        assert_eq!(r, Err(ServerError::SchemaMismatch));
    }
    // A type the schema lacks is a mismatch too.
    let mut g = TestGame::new();
    g.world = vec![(1, 7, vec![1])];
    let mut s = server(g, ServerConfig::new());
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    assert_eq!(
        s.update(at(16_667), &mut link),
        Err(ServerError::SchemaMismatch)
    );
}

#[test]
fn a_sim_fault_faults_the_session() {
    let mut g = TestGame::new();
    g.fault_step_at = Some(3);
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    s.update(at(0), &mut link).unwrap();
    assert_eq!(
        s.update(at(100_000), &mut link),
        Err(ServerError::Sim(SimError::Overflow))
    );
    assert_eq!(s.tick(), Some(tick(3)));
    assert_eq!(
        s.update(at(200_000), &mut link),
        Err(ServerError::Sim(SimError::Overflow))
    );
}

#[test]
fn time_overflow_is_typed() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    s.update(at(u64::MAX - 10), &mut link).unwrap();
    // The next tick is past the last representable Time.
    assert_eq!(s.next_deadline(), None);
    assert_eq!(
        ServerError::from(TimeError::Overflow),
        ServerError::TimeOverflow
    );
}

#[test]
fn stats_start_at_zero() {
    let mut s = server(TestGame::new(), ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    assert_eq!(s.player_stats(1), Some(PlayerStats::default()));
}

/// The despawn count and ids of the Snapshot after 20 one-byte ids all leave interest, under
/// `max_snapshot_bytes`.
fn despawns_under(max_snapshot_bytes: u32) -> (u8, Vec<u8>) {
    let config = ServerConfig::new()
        .with_snapshot_every_ticks(1)
        .unwrap()
        .with_max_snapshot_bytes(max_snapshot_bytes)
        .unwrap();
    let mut g = TestGame::new();
    g.world = (1..=20).map(|id| (id, 2, vec![1, 1])).collect();
    let mut s = server(g, config);
    let mut link = TestLink::default();
    s.join(100, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    // A few updates fit each snapshot: ack each until the player holds all 20.
    let mut k = 0;
    loop {
        k += 1;
        s.update(at(k * 16_667), &mut link).unwrap();
        link.take();
        let t = s.tick().unwrap().get();
        s.receive(at(k * 16_667), 100, &input_msg(t, &[right(0)], Some(t), 0))
            .unwrap();
        if s.players[0]
            .sent
            .get(tick(t))
            .is_some_and(|r| r.len() == 20)
        {
            break;
        }
        assert!(k < 20, "the world never arrived");
    }
    for id in 1..=20 {
        s.game.priority.insert((1, id), 0);
    }
    s.update(at((k + 1) * 16_667), &mut link).unwrap();
    let m = snapshots(&link.take(), 100).remove(0);
    // [0x22, tick, baseline + 1, seq + 1, despawnCount, ids...], every field one byte.
    (m[4], m[5..5 + usize::from(m[4])].to_vec())
}

#[test]
fn the_despawn_cut_binds_at_a_quarter_of_the_budget() {
    // Review M2-WP3 C. TS writes another id while 4 × length ≤ budget. Budget 24: at 6
    // one-byte ids 4 × 6 = 24 still writes a 7th; budget 23: 4 × 6 = 24 > 23 stops at 6.
    // Only the ids the baseline holds despawn, in the record's order.
    let (n24, ids24) = despawns_under(48);
    let (n23, ids23) = despawns_under(47);
    assert_eq!((n24, n23), (7, 6));
    assert_eq!(
        ids24,
        ids23.iter().copied().chain([ids24[6]]).collect::<Vec<_>>()
    );
}

#[test]
fn a_duplicate_entity_id_faults_the_session() {
    // Review M2-WP3 D: the record would hold both copies and the bytes diverge from TS.
    let mut g = TestGame::new();
    g.world = vec![(4, 2, vec![1, 1]), (5, 2, vec![2, 2]), (4, 2, vec![3, 3])];
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    assert_eq!(
        s.update(at(16_667), &mut link),
        Err(ServerError::DuplicateEntity)
    );
    assert_eq!(s.fault(), Some(ServerError::DuplicateEntity));
    assert!(snapshots(&link.take(), 1).is_empty(), "nothing was sent");
}

#[test]
fn handles_issued_counts_every_join_and_reaches_the_ceiling() {
    // Review M2-WP3 E: churn spends handles for good, so the count is observable.
    let mut g = TestGame::new();
    g.max_handle = 3;
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    assert_eq!(s.handles_issued(), 0);
    s.join(1, &mut link).unwrap();
    s.leave(1).unwrap();
    s.join(1, &mut link).unwrap();
    link.refuse_reliable = Some(SendError::Backpressure);
    assert!(s.join(2, &mut link).is_err());
    assert_eq!(s.handles_issued(), 2, "a refused join issues none");
    link.refuse_reliable = None;
    s.join(2, &mut link).unwrap();
    assert_eq!(s.handles_issued(), 3);
    assert_eq!(s.join(3, &mut link), Err(ServerError::HandlesExhausted));
    assert_eq!(s.handles_issued(), 3);
}

#[test]
fn a_priority_or_input_fault_faults_the_session() {
    // Review M2-WP3 J: the game's priority and apply_input errors are terminal, as step's.
    let mut g = TestGame::new().with_pickups(2);
    g.fault_priority_at = Some(2);
    let mut s = server(g, ServerConfig::new());
    let mut link = TestLink::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(33_334), &mut link).unwrap();
    assert_eq!(snapshots(&link.take(), 1).len(), 1, "tick 0 ranked fine");
    let e = ServerError::Sim(SimError::MalformedEntity);
    assert_eq!(s.update(at(66_668), &mut link), Err(e));
    assert_eq!((s.fault(), s.tick()), (Some(e), Some(tick(2))));
    assert!(snapshots(&link.take(), 1).is_empty());
    assert_eq!(s.update(at(100_000), &mut link), Err(e));

    let mut g = TestGame::new();
    g.fault_input_at = Some(1);
    let mut s = server(g, ServerConfig::new());
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let e = ServerError::Sim(SimError::Overflow);
    assert_eq!(s.update(at(33_334), &mut link), Err(e));
    assert_eq!((s.fault(), s.tick()), (Some(e), Some(tick(1))));
    assert_eq!(s.game().applied.len(), 1, "tick 0 applied, tick 1 faulted");
    assert_eq!(s.receive(at(40_000), 1, &[0x21]), Err(e));
}
