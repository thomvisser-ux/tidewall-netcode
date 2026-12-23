//! The v2 replication server (C15v2): the identity binding, the held entity, rejoin and
//! supersede; the per-input view's clamps; the windows; the world cap; a refused send; faults
//! and the session's end. Each guard here has its control beside it, and tick arithmetic is
//! pinned from non-zero starts and at exact boundaries.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use core::mem::size_of;
use std::vec;
use std::vec::Vec;

use netcore_base::codec::Writer;
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::link::{ModelClose, PlayerId};
use netcore_proto::{LinkStats, Time};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, Tick,
};

use super::{
    FAULT_WINDOW_US, PINNED_RECORDS, ReplicationServerV2, ServerConfigV2, ServerError,
    SessionEndReason, TICK_WINDOW,
};
use crate::server::ServerConfig;
use crate::testlink::TestLink;
use crate::wire::{
    InputV2Fields, ServerMessageV2, SnapshotHeader, WireError, World, decode_server_message_v2,
    encode_input_v2,
};

const SIM: [u8; 32] = [7; 32];
/// A placeholder game state: every server here is built through `fit`, which puts its game's own
/// `max_state_mem_bytes` in its place (M2-E20).
const GAME: u64 = 1;
/// Past every test's world but one's.
const WORLD: u32 = 10_000;
/// One tick at 60 Hz, rounded up to a µs: each `run` runs exactly one tick.
const TICK_US: u64 = 16_667;

fn at(us: u64) -> Time {
    Time::from_micros(us)
}

fn id(n: u8) -> PlayerId {
    PlayerId([n; 32])
}

fn right(n: u8) -> ArenaInput {
    let x = [Axis::Zero, Axis::Pos, Axis::Neg];
    ArenaInput {
        dx: x[usize::from(n % 3)],
        dy: x[usize::from((n / 3) % 3)],
        boost: n.is_multiple_of(2),
    }
}

/// A game whose world and faults a test controls.
struct Game {
    schema: Schema,
    codec: ArenaInputCodec,
    world: Vec<(u32, u32, Vec<i32>)>,
    players: Vec<u32>,
    left: Vec<u32>,
    applied: Vec<(u32, ArenaInput, InputContext)>,
    /// Inputs equal to this fault.
    fault_input: Option<ArenaInput>,
    /// Over its ceiling instead of faulting.
    over_input: bool,
    /// This error instead of either.
    input_error: Option<SimError>,
    fault_step_at: Option<u32>,
    over_step_at: Option<u32>,
    /// A step's charge.
    step_wu: u64,
    /// Every pickup's field changes each tick, so everything is always owed.
    churn: bool,
    max_handle: u32,
    refuse_join: bool,
}

impl Game {
    fn new() -> Self {
        Self {
            schema: arena_schema().unwrap(),
            codec: ArenaInputCodec,
            world: Vec::new(),
            players: Vec::new(),
            left: Vec::new(),
            applied: Vec::new(),
            fault_input: None,
            over_input: false,
            input_error: None,
            fault_step_at: None,
            over_step_at: None,
            step_wu: 8,
            churn: false,
            max_handle: u32::MAX,
            refuse_join: false,
        }
    }

    fn with_pickups(mut self, n: u32) -> Self {
        for i in 0..n {
            self.world.push((1_000 + i, 2, vec![i as i32, -(i as i32)]));
        }
        self
    }

    fn views_of(&self, player: u32) -> Vec<(u32, u64, bool)> {
        self.applied
            .iter()
            .filter(|(p, ..)| *p == player)
            .map(|(_, _, c)| (c.tick.get(), c.view_tick_256, c.repeated))
            .collect()
    }

    fn holds_avatar(&self, player: u32) -> bool {
        self.world.iter().any(|(i, ..)| *i == player)
    }
}

impl Authoritative for Game {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        &self.codec
    }

    fn neutral_input(&self) -> ArenaInput {
        ArenaInput {
            dx: Axis::Zero,
            dy: Axis::Zero,
            boost: false,
        }
    }

    fn schema(&self) -> &Schema {
        &self.schema
    }

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        if self.refuse_join {
            return Err(SimError::DuplicatePlayer);
        }
        self.players.push(player.get());
        self.world.insert(0, (player.get(), 1, vec![0, 0, 0, 0]));
        Ok(())
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.players.retain(|p| *p != player.get());
        self.left.push(player.get());
        self.world.retain(|(i, ..)| *i != player.get());
        Ok(())
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        if self.fault_input.as_ref() == Some(input) {
            if let Some(e) = self.input_error {
                return Err(e);
            }
            return Err(if self.over_input {
                SimError::OverCeiling
            } else {
                SimError::Overflow
            });
        }
        meter.charge(16)?;
        self.applied.push((player.get(), *input, ctx));
        Ok(())
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        if self.fault_step_at == Some(tick.get()) {
            return Err(SimError::Overflow);
        }
        if self.over_step_at == Some(tick.get()) {
            meter.charge(u64::MAX)?;
        }
        meter.charge(self.step_wu)?;
        if self.churn {
            for (i, _, f) in &mut self.world {
                if *i >= 1_000 {
                    f[0] = f[0].wrapping_add(1);
                }
            }
        }
        Ok(())
    }

    fn max_step_wu(&self) -> u64 {
        1_000
    }

    fn max_apply_input_wu(&self) -> u64 {
        16
    }

    /// No test here measures it: a figure that grows with the players, so a wrong `slots` shows.
    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        (size_of::<Self>() as u64) + u64::from(slots) * 64
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        netcore_sim::SimId::UNBOUND
    }

    fn input_codec_id(&self) -> &'static str {
        "test"
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.world.iter().map(|(i, k, f)| {
            (
                EntityId::new(*i),
                EntityRef {
                    kind: *k,
                    fields: f,
                },
            )
        })
    }

    fn max_handle(&self) -> u32 {
        self.max_handle
    }
}

type Server = ReplicationServerV2<Game, u32>;
type Link = TestLink<u32>;

/// `c` with `game`'s own state declaration, as `ReplicationServerV2::new` requires.
fn fit<G: Authoritative>(game: &G, c: ServerConfigV2) -> ServerConfigV2 {
    ServerConfigV2 {
        game_state_bytes: game.max_state_mem_bytes(c.max_players.get()),
        ..c
    }
}

fn config() -> ServerConfigV2 {
    ServerConfigV2::new(ServerConfig::new(), SIM, 1_000, 8, WORLD, GAME)
        .unwrap()
        .with_max_rewind_ticks(60)
        .with_grace_ms(1_000)
}

/// A driver with a clock: each `run` advances one tick.
struct S {
    s: Server,
    l: Link,
    now: u64,
}

impl S {
    fn new(game: Game, c: ServerConfigV2) -> Self {
        let mut s = Self {
            s: {
                let c = fit(&game, c);
                Server::new(game, c).unwrap()
            },
            l: Link::default(),
            now: 0,
        };
        s.s.update(at(0), &mut s.l).unwrap();
        s
    }

    fn run(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.now += TICK_US;
            self.s.update(at(self.now), &mut self.l).unwrap();
        }
    }

    fn tick(&self) -> u32 {
        self.s.tick().unwrap().get()
    }

    fn join(&mut self, peer: u32, who: u8) -> u32 {
        self.s.join(peer, id(who), &mut self.l).unwrap().get()
    }

    fn input(&mut self, peer: u32, m: &[u8]) -> Result<(), ServerError> {
        self.s.receive(at(self.now), peer, m)
    }

    fn snapshots(&mut self, peer: u32) -> Vec<Vec<u8>> {
        self.l
            .take()
            .into_iter()
            .filter(|(p, r, _)| *p == peer && *r == Reliability::Unreliable)
            .map(|(_, _, m)| m)
            .collect()
    }

    fn set_rtt(&mut self, rtt_us: u64) {
        self.l.stats = Some(LinkStats::new(Some(rtt_us), Some(0)));
    }
}

fn input_msg(newest: u32, n: usize, ack: Option<u32>, views: &[Option<i64>]) -> Vec<u8> {
    let inputs: Vec<ArenaInput> = (0..n).map(|i| right((newest as usize + i) as u8)).collect();
    input_msg_of(newest, &inputs, ack, views)
}

fn input_msg_of(
    newest: u32,
    inputs: &[ArenaInput],
    ack: Option<u32>,
    views: &[Option<i64>],
) -> Vec<u8> {
    let mut b = [0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_input_v2(
        &ArenaInputCodec,
        &mut w,
        &InputV2Fields {
            newest_seq: newest,
            inputs,
            ack: ack.map(|a| Tick::new(a).unwrap()),
            views,
        },
    )
    .unwrap();
    w.written().unwrap().to_vec()
}

fn header_of(msg: &[u8]) -> SnapshotHeader {
    let ServerMessageV2::Snapshot(s) = decode_server_message_v2(msg).unwrap() else {
        panic!("not a Snapshot");
    };
    s.header().unwrap().0
}

fn apply(world: &World, msg: &[u8], cap: u32) -> Result<World, WireError> {
    let ServerMessageV2::Snapshot(s) = decode_server_message_v2(msg).unwrap() else {
        panic!("not a Snapshot");
    };
    s.header()
        .unwrap()
        .1
        .apply_v2(world, &arena_schema().unwrap(), cap)
}

// ---- C13: the identity binding ----

#[test]
fn config_domains_are_refused() {
    let base = ServerConfig::new();
    // A client's world is at most 8,192 entities (M2-E23): a cap past it could serve no client.
    for (cap, players) in [(0, 1), (8_193, 1), (1, 0), (1, (1 << 16) + 1)] {
        assert_eq!(
            ServerConfigV2::new(base, SIM, cap, players, WORLD, GAME).unwrap_err(),
            ServerError::Config,
            "cap {cap} players {players}"
        );
    }
    assert_eq!(
        ServerConfigV2::new(base, SIM, 1, 1, 0, GAME).unwrap_err(),
        ServerError::Config,
        "a game's world of 0"
    );
    let top = ServerConfigV2::new(base, SIM, 8_192, 1 << 16, WORLD, GAME).unwrap();
    assert!(
        ServerConfigV2::new(base, SIM, 8_192, 1, 100_000, GAME).is_ok(),
        "the game's own world may pass it: a client's cap holds its world within it"
    );
    assert_eq!(top.with_max_identities(0).unwrap_err(), ServerError::Config);
    assert_eq!(top.max_rewind_ticks(), 60, "one second of ticks, as TS");
}

/// C6v2: a floor packet has no room to spare. The largest Snapshot, its unreliable frame and the largest ECN
/// block together must fit one packet's body, or a full-size Snapshot waits behind ECN for the whole hold.
/// At 1,151 B the worst Snapshot is 1,147 B and fits; at 1,152 it does not, though v1 still takes up to
/// 1,168. The default, 1,100, passes.
/// M2-E20 (M2-WP16 Done 10): the game's state comes from its own `max_state_mem_bytes` at the session's
/// players. A declaration of 0 is refused at the config, and one the game disagrees with at the server.
#[test]
fn a_game_state_of_0_or_one_the_game_disagrees_with_is_refused() {
    assert_eq!(
        ServerConfigV2::new(ServerConfig::new(), SIM, 8, 2, WORLD, 0).unwrap_err(),
        ServerError::GameStateUndeclared
    );
    let right = Game::new().max_state_mem_bytes(2);
    for wrong in [1, right - 1, right + 1, Game::new().max_state_mem_bytes(1)] {
        let c = ServerConfigV2::new(ServerConfig::new(), SIM, 8, 2, WORLD, wrong).unwrap();
        assert_eq!(
            Server::new(Game::new(), c).map(|_| ()).unwrap_err(),
            ServerError::GameStateDisagrees,
            "{wrong} against {right}"
        );
    }
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 8, 2, WORLD, right).unwrap();
    assert_eq!(
        ReplicationServerV2::<Game, u32>::reservation(&c)
            .unwrap()
            .game_state,
        right
    );
    assert!(Server::new(Game::new(), c).is_ok());
}

#[test]
fn a_snapshot_too_large_for_a_floor_packet_is_refused() {
    let at = |n: u32| {
        let base = ServerConfig::new().with_max_snapshot_bytes(n).unwrap();
        ServerConfigV2::new(base, SIM, 8, 1, WORLD, GAME).map(|_| ())
    };
    assert_eq!(at(1_151), Ok(()));
    assert_eq!(at(1_152), Err(ServerError::Config));
    assert_eq!(at(1_168), Err(ServerError::Config), "v1's own bound");
    assert!(
        ServerConfig::new().with_max_snapshot_bytes(1_168).is_ok(),
        "which v1 still takes"
    );
    assert_eq!(at(1_100), Ok(()), "the default");
    assert_eq!(
        ServerConfigV2::new(ServerConfig::new(), SIM, 8, 1, WORLD, GAME).map(|_| ()),
        Ok(())
    );
}

/// handshake.md T21: two identities from one address get two handles (the model never sees an
/// address); one identity on a new connection gets its handle back.
#[test]
fn a_handle_belongs_to_the_identity_never_the_connection() {
    let mut x = S::new(Game::new(), config());
    assert_eq!((x.join(1, 1), x.join(2, 2)), (1, 2));
    x.s.leave(1).unwrap();
    assert_eq!(x.join(3, 1), 1, "the same identity, on a new connection");
    assert_eq!(x.s.handle(3).unwrap().get(), 1);
    assert_eq!(x.s.handle(1), None, "the old connection holds nothing");
    assert_eq!(x.s.handles_issued(), 2, "a rejoin spends no handle");
    assert_eq!(x.join(4, 3), 3, "a new identity takes the next");
}

/// C13's order: `leave(old)` precedes `join(new)`; against it, a typed error and no change.
#[test]
fn a_superseding_join_before_the_leave_is_refused_and_changes_nothing() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    assert_eq!(
        x.s.join(2, id(1), &mut x.l).unwrap_err(),
        ServerError::IdentityLive
    );
    assert_eq!(x.s.handle(1).unwrap().get(), 1);
    assert_eq!(x.s.handle(2), None);
    assert_eq!(
        x.s.join(1, id(2), &mut x.l).unwrap_err(),
        ServerError::AlreadyJoined
    );
    assert_eq!(x.s.leave(9).unwrap_err(), ServerError::UnknownPeer);
}

/// The held entity: through the grace period it stays and takes no input; at exactly its end it
/// goes, and the identity joining later is a new identity.
#[test]
fn the_entity_is_held_for_exactly_the_grace_period() {
    let mut x = S::new(Game::new(), config()); // 1,000 ms
    x.join(1, 1);
    x.run(3);
    x.s.leave(1).unwrap();
    let since = x.now;
    let applied = x.s.game().applied.len();
    assert!(x.s.game().holds_avatar(1));
    x.run(10);
    assert_eq!(
        x.s.game().applied.len(),
        applied,
        "a held player takes no input"
    );
    assert_eq!(x.snapshots(1).len(), 2, "served only before the leave");

    // The last µs of the grace period, then its end.
    x.s.update(at(since + 999_999), &mut x.l).unwrap();
    assert!(x.s.game().holds_avatar(1), "held 1 µs before the end");
    assert_eq!(x.s.identity_handle(&id(1)).unwrap().get(), 1);
    x.s.update(at(since + 1_000_000), &mut x.l).unwrap();
    assert!(!x.s.game().holds_avatar(1), "released at the end");
    assert_eq!(x.s.game().left, [1]);
    assert_eq!(x.s.identity_handle(&id(1)), None);
    x.now = since + 1_000_000;
    assert_eq!(x.join(2, 1), 2, "too late: a new identity's next handle");
}

/// `next_deadline` wakes the server for a grace period's end, when that is the next work.
#[test]
fn the_deadline_includes_the_grace_periods_end() {
    let mut c = S::new(Game::new(), config().with_grace_ms(1));
    c.join(1, 1);
    c.s.leave(1).unwrap();
    // No `now` beyond 0 has been seen: the grace period ends 1 ms from it, before the next tick.
    assert_eq!(c.s.next_deadline(), Some(at(1_000)));
    // The control: with no one held the next tick is the deadline.
    let k = S::new(Game::new(), config().with_grace_ms(1));
    assert_eq!(k.s.next_deadline(), Some(at(TICK_US)));
}

/// A leave before any time was seen: the next `update` starts the grace period, in full.
#[test]
fn a_leave_before_any_time_starts_the_grace_at_the_next_update() {
    let mut s = Server::new(Game::new(), fit(&Game::new(), config())).unwrap();
    let mut l = Link::default();
    s.join(1, id(1), &mut l).unwrap();
    s.leave(1).unwrap();
    s.update(at(5_000_000), &mut l).unwrap();
    assert!(s.game().holds_avatar(1), "the grace period starts now");
    s.update(at(5_999_999), &mut l).unwrap();
    assert!(s.game().holds_avatar(1));
    s.update(at(6_000_000), &mut l).unwrap();
    assert!(!s.game().holds_avatar(1));
}

/// Done (5), server side: a rejoin's first snapshot is full and within the budget, and nobody
/// else's bytes change, against a twin in which the player never left.
#[test]
fn a_rejoin_gets_a_full_snapshot_within_budget_and_the_others_bytes_stand() {
    let run = |rejoin: bool| {
        let mut x = S::new(Game::new().with_pickups(600), config());
        x.join(1, 1);
        x.join(2, 2);
        x.run(9);
        let last = x.tick() & !1;
        x.input(1, &input_msg(0, 1, Some(last), &[Some(0)]))
            .unwrap();
        x.input(2, &input_msg(0, 1, Some(last), &[Some(0)]))
            .unwrap();
        x.l.take();
        x.run(1);
        if rejoin {
            x.s.leave(1).unwrap();
            x.run(4);
            assert_eq!(x.join(3, 1), 1);
            assert_eq!(x.s.identity_stats(&id(1)).unwrap().full_snapshots, 5);
        } else {
            x.run(4);
        }
        x.run(2);
        let all = x.l.take();
        let others: Vec<Vec<u8>> = all
            .iter()
            .filter(|(p, ..)| *p == 2)
            .map(|(.., m)| m.clone())
            .collect();
        let mine: Vec<Vec<u8>> = all
            .iter()
            .filter(|(p, r, _)| *p == 3 && *r == Reliability::Unreliable)
            .map(|(.., m)| m.clone())
            .collect();
        (others, mine)
    };
    let (twin, none) = run(false);
    assert!(none.is_empty());
    let (others, mine) = run(true);
    assert_eq!(others, twin, "the other client's bytes");
    assert!(!mine.is_empty());
    for m in &mine {
        assert_eq!(header_of(m).baseline, None, "against the empty baseline");
        assert!(m.len() <= 1_100, "{} B over the Snapshot budget", m.len());
    }
    assert!(apply(&World::new(), &mine[0], 1_000).is_ok());
}

/// SPEC §7 M2 › Supersede: the old connection's pending inputs go; an old peer's late delivery
/// is dropped and counted, never applied; and the new connection's sequence numbers stand alone.
#[test]
fn a_supersede_discards_the_old_ledger_and_keeps_the_handle_and_entity() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1);
    x.input(1, &input_msg(40, 3, None, &[None, None, None]))
        .unwrap();
    x.s.leave(1).unwrap();
    x.join(2, 1);
    let applied = x.s.game().applied.len();
    x.input(1, &input_msg(43, 1, None, &[None])).unwrap();
    assert_eq!(x.s.session_stats().inputs_unknown_peer, 1);

    // R restarted at 0 on the new connection, so sequence 0 is new; with R kept it would be
    // older than everything seen, and dropped.
    let fresh = ArenaInput {
        dx: Axis::Neg,
        dy: Axis::Neg,
        boost: true,
    };
    x.input(
        2,
        &input_msg_of(0, core::slice::from_ref(&fresh), None, &[None]),
    )
    .unwrap();
    x.run(1);
    let new = &x.s.game().applied[applied..];
    assert_eq!(new.len(), 1, "one input this tick");
    assert_eq!(
        new[0].1, fresh,
        "the new connection's, never the old queue's"
    );
    assert!(!new[0].2.repeated);

    // Before the new connection's first input, the slot repeats neutral, not the old input.
    let mut y = S::new(Game::new(), config());
    y.join(1, 1);
    y.run(1);
    y.input(
        1,
        &input_msg_of(0, core::slice::from_ref(&fresh), None, &[None]),
    )
    .unwrap();
    y.run(1);
    y.s.leave(1).unwrap();
    y.join(2, 1);
    y.run(1);
    let last = y.s.game().applied.last().unwrap();
    assert_eq!(last.1, y.s.game().neutral_input());
    assert!(last.2.repeated);
    assert_eq!(y.s.identity_stats(&id(1)).unwrap().inputs_repeated, 2);
}

/// R (P.8) is the connection's: past 2¹⁵ on the old one, a new connection's sequence 0 is still 0.
#[test]
fn a_new_connection_reconstructs_its_sequence_numbers_from_zero() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1);
    x.input(1, &input_msg(30_000, 1, None, &[None])).unwrap();
    x.input(1, &input_msg(60_000, 1, None, &[None])).unwrap();
    x.run(3);
    let last = x.snapshots(1).pop().unwrap();
    assert_eq!(header_of(&last).last_processed_seq, Some(60_000), "control");
    x.s.leave(1).unwrap();
    x.join(2, 1);
    x.input(2, &input_msg(0, 1, None, &[None])).unwrap();
    x.run(2);
    let last = x.snapshots(2).pop().unwrap();
    assert_eq!(header_of(&last).last_processed_seq, Some(0));
}

/// R only rises: a late Input with a lower `newestSeq` moves no later reconstruction.
#[test]
fn a_late_input_does_not_lower_the_reconstruction_reference() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1);
    x.input(1, &input_msg(30_000, 1, None, &[None])).unwrap();
    x.input(1, &input_msg(40_000, 1, None, &[None])).unwrap();
    x.input(1, &input_msg(8_000, 1, None, &[None])).unwrap();
    // Against an R of 8,000 this would reconstruct below 0, and be FATAL.
    x.input(1, &input_msg(41_000, 1, None, &[None])).unwrap();
    x.run(4);
    assert_eq!(
        header_of(&x.snapshots(1).pop().unwrap()).last_processed_seq,
        Some(41_000)
    );
}

/// The acknowledgement only rises, whatever order the Inputs come in.
#[test]
fn a_late_ack_does_not_move_the_baseline_back() {
    let mut x = S::new(Game::new().with_pickups(3), config());
    x.join(1, 1);
    x.run(3);
    let older = x.tick() & !1;
    x.run(2);
    let newer = x.tick() & !1;
    assert!(newer > older);
    x.input(1, &input_msg(0, 0, Some(newer), &[])).unwrap();
    x.input(1, &input_msg(0, 0, Some(older), &[])).unwrap();
    x.l.take();
    x.run(2);
    assert_eq!(
        header_of(&x.snapshots(1).pop().unwrap()).baseline,
        Some(Tick::new(newer).unwrap())
    );
}

/// A full input queue evicts the oldest and counts it, in sequence order, keeping the newest depth.
#[test]
fn a_full_queue_evicts_the_oldest_and_counts_it() {
    let mut x = S::new(Game::new(), config()); // a depth of 8
    x.join(1, 1);
    x.run(1);
    let inputs: Vec<ArenaInput> = (0..11).map(|i| right(i as u8 + 1)).collect();
    x.input(1, &input_msg_of(10, &inputs, None, &[None; 11]))
        .unwrap();
    assert_eq!(x.s.player_stats(1).unwrap().inputs_evicted, 3);
    x.run(8);
    let applied: Vec<ArenaInput> =
        x.s.game()
            .applied
            .iter()
            .filter(|(_, _, c)| !c.repeated)
            .map(|(_, i, _)| *i)
            .collect();
    assert_eq!(applied, inputs[3..]);
    assert_eq!(x.s.player_stats(1).unwrap().inputs_repeated, 1, "tick 0's");
}

/// An ack carried over the supersede names a baseline the new connection never held.
#[test]
fn a_rejoin_forgets_every_baseline() {
    let mut x = S::new(Game::new().with_pickups(4), config());
    x.join(1, 1);
    x.run(3);
    let acked = x.tick() & !1;
    x.input(1, &input_msg(0, 1, Some(acked), &[Some(0)]))
        .unwrap();
    x.run(2);
    let last = x.snapshots(1).pop().unwrap();
    assert_eq!(
        header_of(&last).baseline,
        Some(Tick::new(acked).unwrap()),
        "control"
    );
    x.s.leave(1).unwrap();
    x.join(2, 1);
    x.input(2, &input_msg(0, 1, Some(acked), &[Some(0)]))
        .unwrap();
    x.run(2);
    assert_eq!(header_of(&x.snapshots(2).pop().unwrap()).baseline, None);
}

#[test]
fn a_session_with_no_room_refuses_only_a_new_identity_and_atomically() {
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 100, 2, WORLD, GAME).unwrap();
    let mut x = S::new(Game::new(), c);
    x.join(1, 1);
    x.join(2, 2);
    assert_eq!(
        x.s.join(3, id(3), &mut x.l).unwrap_err(),
        ServerError::SessionFull
    );
    assert_eq!(x.s.game().players.len(), 2);
    assert_eq!(x.s.handles_issued(), 2);
    x.s.leave(1).unwrap();
    assert_eq!(
        x.s.join(3, id(3), &mut x.l).unwrap_err(),
        ServerError::SessionFull,
        "a held handle still holds its place"
    );
    assert_eq!(x.join(4, 1), 1, "its holder gets it back");

    // The handle ceiling, and a game's refusal.
    let mut g = Game::new();
    g.max_handle = 1;
    let mut y = S::new(g, config());
    y.join(1, 1);
    assert_eq!(
        y.s.join(2, id(2), &mut y.l).unwrap_err(),
        ServerError::HandlesExhausted
    );
    let mut g = Game::new();
    g.refuse_join = true;
    let mut z = S::new(g, config());
    assert_eq!(
        z.s.join(1, id(1), &mut z.l).unwrap_err(),
        ServerError::Sim(SimError::DuplicatePlayer)
    );
    assert_eq!(z.s.handles_issued(), 0);
}

/// `join` is atomic under a refused Welcome, for a new identity and for a rejoin.
#[test]
fn a_refused_welcome_changes_nothing() {
    let mut x = S::new(Game::new(), config());
    x.l.refuse_reliable = Some(SendError::Backpressure);
    assert_eq!(
        x.s.join(1, id(1), &mut x.l).unwrap_err(),
        ServerError::Link(SendError::Backpressure)
    );
    assert!(x.s.game().players.is_empty());
    assert_eq!(x.s.game().left, [1], "on_leave undid on_join");
    assert_eq!(x.s.handles_issued(), 0);
    assert_eq!(x.s.identity_handle(&id(1)), None);

    x.l.refuse_reliable = None;
    x.join(1, 1);
    x.s.leave(1).unwrap();
    x.l.refuse_reliable = Some(SendError::Backpressure);
    assert_eq!(
        x.s.join(2, id(1), &mut x.l).unwrap_err(),
        ServerError::Link(SendError::Backpressure)
    );
    assert_eq!(x.s.handle(2), None, "still held");
    x.l.refuse_reliable = None;
    assert_eq!(x.join(2, 1), 1);
}

// ---- P.8: the view ----

/// A session at tick `t` with one player, `maxRewindTicks` 60, measured RTT 0 and the floor
/// widened out of the way by `rtt_us`.
fn at_tick(t: u32, rtt_us: u64) -> S {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.set_rtt(rtt_us);
    x.run(t);
    x
}

/// One claim, the view the game sees for it, and the counters' change, at a non-zero tick.
fn claim(x: &mut S, seq: u32, ack: u32, v: i64) -> (u64, [u64; 3]) {
    let before = x.s.player_stats(1).unwrap();
    x.input(1, &input_msg(seq, 1, Some(ack), &[Some(v)]))
        .unwrap();
    x.run(1);
    let (.., c) = x.s.game().applied.last().unwrap();
    let after = x.s.player_stats(1).unwrap();
    (
        c.view_tick_256,
        [
            after.view_future - before.view_future,
            after.view_bounded - before.view_bounded,
            after.view_none - before.view_none,
        ],
    )
}

#[test]
fn a_view_inside_its_bounds_reaches_the_game_unchanged_and_uncounted() {
    let mut x = at_tick(5_000, 1_000_000); // an RTT of 1 s: the floor is past maxRewind
    let t = i64::from(x.tick()) + 1;
    let (v, counts) = claim(&mut x, 0, 4_990, (t - 5) * 256 + 17);
    assert_eq!(v, ((t - 5) * 256 + 17) as u64);
    assert_eq!(counts, [0, 0, 0]);
}

/// `view_future`, at the exact boundary: the input's tick × 256 is allowed, one more is not.
#[test]
fn view_future_replaces_a_claim_after_its_tick() {
    let mut x = at_tick(5_000, 1_000_000);
    let t = i64::from(x.tick()) + 1;
    assert_eq!(
        claim(&mut x, 0, 4_990, t * 256),
        ((t * 256) as u64, [0, 0, 0])
    );
    let t = t + 1;
    assert_eq!(
        claim(&mut x, 1, 4_990, t * 256 + 1),
        ((t * 256) as u64, [1, 0, 0])
    );
}

/// `view_bounded` at `maxRewindTicks`, exactly, with `maxRewindTicks` the binding bound.
#[test]
fn view_bounded_replaces_a_claim_past_max_rewind() {
    let mut x = at_tick(5_000, 2_000_000); // floor 150 ticks back: maxRewind's 60 binds
    let t = i64::from(x.tick()) + 1;
    let bound = (t - 60) * 256;
    assert_eq!(claim(&mut x, 0, 4_990, bound), (bound as u64, [0, 0, 0]));
    let bound = (t + 1 - 60) * 256;
    assert_eq!(
        claim(&mut x, 1, 4_990, bound - 1),
        (bound as u64, [0, 1, 0])
    );
    let bound = (t + 2 - 60) * 256;
    assert_eq!(
        claim(&mut x, 2, 10, -5_000),
        (bound as u64, [0, 1, 0]),
        "a negative claim"
    );
}

/// Near tick 0 the bound is 0, and a negative claim is below it: counted, unlike a claim of 0, though
/// the game sees 0 either way (review F).
#[test]
fn a_negative_claim_near_tick_zero_counts_view_bounded() {
    let mut x = at_tick(3, 0);
    assert_eq!(claim(&mut x, 0, 1, -5_000), (0, [0, 1, 0]));
    assert_eq!(claim(&mut x, 1, 1, 0), (0, [0, 0, 0]), "the control");
}

/// C15v2 `connection_config`: replication's one reliable message is the Welcome, and it is unpaced.
#[test]
fn connection_config_holds_replications_numbers() {
    let c = ServerConfigV2::new(
        ServerConfig::new().with_tick_rate(30).unwrap(),
        SIM,
        100,
        4,
        WORLD,
        GAME,
    )
    .unwrap()
    .connection_config()
    .unwrap();
    assert_eq!(
        c.max_server_to_client as usize,
        crate::wire::WELCOME_V2_MAX_LEN
    );
    assert_eq!(
        c.tick_rate,
        netcore_proto::conn::v2::TickRate::new(30).unwrap()
    );
    assert_eq!(c.reliable_rate, None, "its transfer is its Snapshot budget");
    assert_eq!(
        (c.token_cap, c.handshake_budget),
        (None, None),
        "the policy's"
    );
}

/// The floor binds, and it is the RTT plus the bounded interpolation delay.
#[test]
fn the_view_floor_tracks_the_measured_rtt() {
    // 100 ms at 60 Hz is exactly 6 ticks; 30 more for the delay: 36 back, inside maxRewind.
    let mut x = at_tick(5_000, 100_000);
    let t = i64::from(x.tick()) + 1;
    let floor = (t - 36) * 256;
    assert_eq!(claim(&mut x, 0, 4_990, floor), (floor as u64, [0, 0, 0]));
    let floor = (t + 1 - 36) * 256;
    assert_eq!(
        claim(&mut x, 1, 4_990, floor - 1),
        (floor as u64, [0, 1, 0])
    );
    // 1 µs more of RTT rounds up to one tick more.
    x.set_rtt(100_001);
    let floor = (t + 2 - 37) * 256;
    assert_eq!(claim(&mut x, 2, 4_990, floor), (floor as u64, [0, 0, 0]));
}

/// With no RTT sample the floor counts 0, so a client that starves the server of samples gets
/// less rewind, not more.
#[test]
fn no_rtt_sample_gives_the_tightest_floor() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1_000);
    let t = i64::from(x.tick()) + 1;
    let floor = (t - 30) * 256;
    assert_eq!(
        claim(&mut x, 0, 990, (t - 40) * 256),
        (floor as u64, [0, 1, 0])
    );
}

/// `view_none`: a viewless input is given the floor, counted once per input applied, and the
/// bound never goes below tick 0.
#[test]
fn a_viewless_input_takes_the_bound() {
    let mut x = at_tick(5_000, 100_000);
    let t = u64::from(x.tick()) + 1;
    let (v, counts) = {
        let before = x.s.player_stats(1).unwrap();
        x.input(1, &input_msg(0, 1, None, &[None])).unwrap();
        x.run(1);
        let (.., c) = x.s.game().applied.last().unwrap();
        (
            c.view_tick_256,
            x.s.player_stats(1).unwrap().view_none - before.view_none,
        )
    };
    assert_eq!((v, counts), ((t - 36) * 256, 1));

    let mut y = S::new(Game::new(), config());
    y.join(1, 1);
    y.input(1, &input_msg(0, 1, None, &[None])).unwrap();
    y.run(1);
    let (.., c) = y.s.game().applied.last().unwrap();
    assert_eq!((c.tick.get(), c.view_tick_256), (0, 0));
}

/// A repeat keeps the last view, within the bounds as they move, and counts nothing: the client
/// claimed nothing.
#[test]
fn a_repeated_input_keeps_the_last_view_and_the_bound_catches_it() {
    let mut x = at_tick(5_000, 0);
    let t = u64::from(x.tick()) + 1;
    let (v, _) = claim(&mut x, 0, 4_990, ((t - 10) * 256) as i64);
    assert_eq!(v, (t - 10) * 256);
    let before = x.s.player_stats(1).unwrap();
    x.run(25);
    let views = x.s.game().views_of(1);
    let n = views.len();
    assert_eq!(
        views[n - 1],
        ((t + 25) as u32, (t + 25 - 30) * 256, true),
        "the bound moved up"
    );
    assert_eq!(views[n - 25].1, (t - 10) * 256, "held while inside");
    let after = x.s.player_stats(1).unwrap();
    assert_eq!(after.view_bounded, before.view_bounded);
    assert_eq!(after.inputs_repeated - before.inputs_repeated, 25);
}

/// `view_unsteady` counts a run with more than one non-zero d, per Input, and it is not FATAL.
#[test]
fn view_unsteady_counts_and_never_closes() {
    let mut x = at_tick(100, 0);
    let t = i64::from(x.tick()) * 256;
    let steady = [t - 256 * 2, t - 256, t].map(Some);
    x.input(1, &input_msg(2, 3, Some(90), &steady)).unwrap();
    assert_eq!(x.s.player_stats(1).unwrap().view_unsteady, 0, "control");
    let one = [t + 256 - 256 * 2 - 9, t, t + 256].map(Some);
    x.input(1, &input_msg(5, 3, Some(90), &one)).unwrap();
    assert_eq!(
        x.s.player_stats(1).unwrap().view_unsteady,
        0,
        "one change is steady"
    );
    let two = [t - 700, t - 300, t].map(Some);
    x.input(1, &input_msg(8, 3, Some(90), &two)).unwrap();
    assert_eq!(x.s.player_stats(1).unwrap().view_unsteady, 1);
    x.run(1);
    assert!(x.l.closed.is_empty());
}

/// X6, the first test: a 20 ms client claims the maximum rewind and gets its floor.
#[test]
fn x6_a_20_ms_client_claiming_the_maximum_rewind_gets_the_floor() {
    let mut x = at_tick(5_000, 20_000);
    let t = i64::from(x.tick()) + 1;
    // ⌈20 ms × 60 Hz⌉ = 2 ticks, and 30 of delay: 32 back, against 60 claimed.
    let (v, counts) = claim(&mut x, 0, 4_990, (t - 60) * 256);
    assert_eq!(v, ((t - 32) * 256) as u64);
    assert_eq!(counts, [0, 1, 0], "the cheat signal");
}

/// X6, the second test: stale acks with prompt inputs fake latency. The anchor follows the ack, so
/// the claim can be anything; the rewind never passes `maxRewindTicks`, whatever the RTT reads.
#[test]
fn x6_a_fake_latency_client_never_rewinds_past_max_rewind() {
    for rtt_us in [0_u64, 20_000, 2_000_000, 1 << 40] {
        let mut x = at_tick(6_000, rtt_us);
        for i in 0..50_u32 {
            // The newest ack it will ever send, thousands of ticks stale, every input prompt.
            let view = 1_000_i64 * 256 - i64::from(i);
            x.input(1, &input_msg(i, 1, Some(1_000), &[Some(view)]))
                .unwrap();
            x.run(1);
            let (.., c) = x.s.game().applied.last().unwrap();
            let t = u64::from(c.tick.get());
            assert!(
                c.view_tick_256 >= (t - 60) * 256,
                "rtt {rtt_us}: view {} at tick {t}",
                c.view_tick_256
            );
            assert!(c.view_tick_256 <= t * 256);
        }
        assert_eq!(x.s.player_stats(1).unwrap().view_bounded, 50);
    }
}

/// A game that rewinds with `LagCompensation`, built from the server's own bound: records each tick
/// when stepped, resolves each input when applied, and treats `NoHistory` as no rewind.
struct Rewinding {
    inner: Game,
    history: crate::lagcomp::LagCompensation<u32>,
    resolved: Vec<(u32, u64, Option<u32>)>,
    refused: Vec<ServerError>,
    /// Goes over its ceiling at this rewind or deeper, in 1/256 ticks: a charge that depends on the view.
    over_from_depth: Option<u64>,
    /// What a call at the top returns, whatever it would otherwise do.
    at_top: Option<SimError>,
    /// What a call at the top charges.
    charge_at_top: u64,
    calls_over: u32,
    /// Each call at the top's `repeated`.
    top_calls: Vec<bool>,
}

impl Authoritative for Rewinding {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        self.inner.input_codec()
    }

    fn neutral_input(&self) -> ArenaInput {
        self.inner.neutral_input()
    }

    fn schema(&self) -> &Schema {
        self.inner.schema()
    }

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.inner.on_join(player)
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.inner.on_leave(player)
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let top = u64::from(ctx.tick.get()) * 256;
        if ctx.view_tick_256 == top {
            self.top_calls.push(ctx.repeated);
            meter.charge(self.charge_at_top)?;
            if let Some(e) = self.at_top {
                return Err(e);
            }
        }
        if self
            .over_from_depth
            .is_some_and(|d| top - ctx.view_tick_256 >= d)
        {
            meter.charge(9)?;
            self.calls_over += 1;
            return Err(SimError::OverCeiling);
        }
        match self.history.resolve(ctx.tick, ctx.view_tick_256) {
            Ok(r) => self
                .resolved
                .push((ctx.tick.get(), ctx.view_tick_256, Some(*r.from))),
            Err(ServerError::NoHistory) => {
                self.resolved
                    .push((ctx.tick.get(), ctx.view_tick_256, None));
            }
            Err(e) => self.refused.push(e),
        }
        self.inner.apply_input(player, input, ctx, meter)
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        self.inner.step(tick, meter)?;
        self.history
            .record(tick, tick.get())
            .map_err(|_| SimError::Overflow)
    }

    fn max_step_wu(&self) -> u64 {
        self.inner.max_step_wu()
    }

    fn max_apply_input_wu(&self) -> u64 {
        self.inner.max_apply_input_wu()
    }

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        self.inner.max_state_mem_bytes(slots)
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        self.inner.sim_id()
    }

    fn input_codec_id(&self) -> &'static str {
        self.inner.input_codec_id()
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.inner.entities()
    }
}

/// Server, game and history together: a future claim and a tick-0 viewless input both end in a state
/// or a documented no-rewind, never an error, whatever bound the configuration sets.
#[test]
fn every_view_the_server_hands_a_game_resolves() {
    for rewind in [20_u32, 60] {
        let c = config().with_max_rewind_ticks(rewind);
        let game = Rewinding {
            inner: Game::new(),
            history: crate::lagcomp::LagCompensation::for_server(128, &c).unwrap(),
            resolved: Vec::new(),
            refused: Vec::new(),
            over_from_depth: None,
            at_top: None,
            calls_over: 0,
            charge_at_top: 0,
            top_calls: Vec::new(),
        };
        let c = fit(&game, c);
        let mut s = ReplicationServerV2::<Rewinding, u32>::new(game, c).unwrap();
        let mut l = Link::default();
        l.stats = Some(LinkStats::new(Some(10_000_000), Some(0))); // the floor out of the way
        s.join(1, id(1), &mut l).unwrap();
        s.update(at(0), &mut l).unwrap();
        // Tick 0, viewless: nothing recorded yet.
        s.receive(at(0), 1, &input_msg(0, 1, None, &[None]))
            .unwrap();
        let mut now = TICK_US;
        s.update(at(now), &mut l).unwrap();
        assert_eq!(s.game().resolved[0], (0, 0, None), "no rewind at tick 0");
        for seq in 1..100_u32 {
            let t = s.tick().unwrap().get();
            let claim = match seq % 3 {
                0 => i64::from(t) * 256 + 100_000, // the future
                1 => 0,                            // past the bound
                _ => i64::from(t) * 256,
            };
            let ack = t.saturating_sub(5);
            s.receive(at(now), 1, &input_msg(seq, 1, Some(ack), &[Some(claim)]))
                .unwrap();
            now += TICK_US;
            s.update(at(now), &mut l).unwrap();
        }
        assert_eq!(s.game().refused, [], "maxRewindTicks {rewind}");
        let st = s.player_stats(1).unwrap();
        assert!(
            st.view_future > 0 && st.view_bounded > 0,
            "the control: {st:?}"
        );
        assert!(
            s.game().resolved[1..].iter().all(|r| r.2.is_some()),
            "every later one reads a state"
        );
    }
}

// ---- P.8: reconstruction, FATAL, and the tick window ----

/// A FATAL Input changes nothing, against a twin that never got it.
#[test]
fn a_fatal_input_changes_nothing() {
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x20],
        vec![0x22, 0, 0],
        // count 2 with newestSeq 0: below sequence 0.
        input_msg(1, 2, None, &[None, None])
            .into_iter()
            .enumerate()
            .map(|(i, b)| if i == 1 { 0 } else { b })
            .collect(),
        // An ack with a low 16 bits above the server's tick, so before tick 0.
        input_msg(0, 1, Some(9_000), &[Some(9_000 * 256)]),
    ];
    for m in &bad {
        let run = |send: bool| {
            let mut x = S::new(Game::new().with_pickups(2), config());
            x.join(1, 1);
            x.run(3);
            if send {
                assert!(
                    matches!(x.input(1, m), Err(ServerError::Fatal(_))),
                    "{m:02x?}"
                );
            }
            x.run(2);
            (x.l.take(), x.s.player_stats(1), x.s.next_deadline())
        };
        assert_eq!(run(true), run(false), "{m:02x?}");
    }
    // Before the first tick an ack is FATAL even at low bits 0.
    let mut x = Server::new(Game::new(), fit(&Game::new(), config())).unwrap();
    let mut l = Link::default();
    x.join(1, id(1), &mut l).unwrap();
    assert_eq!(
        x.receive(at(0), 1, &input_msg(0, 1, Some(0), &[Some(0)]))
            .unwrap_err(),
        ServerError::Fatal(WireError::AckBeyondTick)
    );
}

/// `newestSeq` and the ack reconstruct across their 2¹⁶ wraps, in a session that runs past both.
#[test]
fn sequence_numbers_and_acks_cross_the_16_bit_wrap() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.set_rtt(1_000_000);
    let mut seq = 0_u32;
    let wrap = (1_u32 << 16) + 50;
    for _ in 0..wrap {
        x.run(1);
        let t = x.tick();
        x.input(1, &input_msg(seq, 1, Some(t), &[Some(i64::from(t) * 256)]))
            .unwrap();
        seq += 1;
        x.l.take();
    }
    x.run(2);
    let t = x.tick();
    assert!(t > 1 << 16);
    assert_eq!(x.s.player_stats(1).unwrap().inputs_evicted, 0);
    assert!(x.l.closed.is_empty(), "the acks kept the window open");
    let last = x.snapshots(1).pop().unwrap();
    let h = header_of(&last);
    assert_eq!(h.last_processed_seq, Some(seq - 1));
    let b = h.baseline.expect("a baseline past the wrap").get();
    assert!(t - b <= 4, "a baseline at {b} against tick {t}");
}

#[test]
fn the_tick_window_closes_at_exactly_past_its_edge_from_the_join() {
    let mut x = S::new(Game::new(), config());
    x.run(10); // joined at a non-zero tick
    let joined = x.tick();
    x.join(1, 1);
    x.run(TICK_WINDOW as u32);
    assert_eq!(x.tick(), joined + TICK_WINDOW as u32);
    assert!(x.l.closed.is_empty(), "at the edge: not past it");
    assert_eq!(x.s.handle(1).unwrap().get(), 1);
    x.run(1);
    assert_eq!(x.l.closed, [(1, ModelClose::TickWindow)]);
    assert_eq!(x.s.handle(1), None);
    assert_eq!(
        x.s.identity_handle(&id(1)).unwrap().get(),
        1,
        "held, like any close"
    );
}

#[test]
fn a_join_before_the_first_tick_counts_its_window_from_minus_one_as_ts() {
    let mut s = Server::new(Game::new(), fit(&Game::new(), config())).unwrap();
    let mut l = Link::default();
    s.join(1, id(1), &mut l).unwrap();
    s.update(at(0), &mut l).unwrap();
    let mut now = 0;
    for _ in 0..TICK_WINDOW {
        now += TICK_US;
        s.update(at(now), &mut l).unwrap();
    }
    assert_eq!(s.tick().unwrap().get() as u64, TICK_WINDOW - 1);
    assert!(l.closed.is_empty());
    now += TICK_US;
    s.update(at(now), &mut l).unwrap();
    assert_eq!(l.closed, [(1, ModelClose::TickWindow)]);
}

#[test]
fn the_tick_window_runs_from_the_newest_ack_and_a_rejoin_restarts_it() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(100);
    let acked = x.tick() - 3;
    x.input(1, &input_msg(0, 0, Some(acked), &[])).unwrap();
    let edge = acked + TICK_WINDOW as u32;
    x.run(edge - x.tick());
    assert!(x.l.closed.is_empty());
    x.l.take();
    x.run(1);
    assert_eq!(x.l.closed, [(1, ModelClose::TickWindow)]);
    x.s.leave(1).unwrap();
    x.join(2, 1);
    x.run(100);
    assert_eq!(
        x.l.closed.len(),
        1,
        "the new connection starts its own window"
    );
}

/// A connection closed during `update` is served by no later loop: not by the rest of that tick's
/// snapshot loop, not by the later ticks of a catch-up, and not by `receive`, whose late deliveries
/// are counted; the driver's `leave` for it then closes the books.
#[test]
fn a_connection_closed_during_update_is_never_served() {
    let mut x = S::new(Game::new().with_pickups(3), config());
    x.join(1, 1);
    x.run(100);
    x.join(2, 2);
    let keep_open = |x: &mut S, seq: u32| {
        let t = x.tick();
        x.input(2, &input_msg(seq, 0, Some(t), &[])).unwrap();
    };
    let acked = x.tick();
    x.input(1, &input_msg(0, 0, Some(acked), &[])).unwrap();
    let mut seq = 0;
    while x.tick() < acked + TICK_WINDOW as u32 - 4 {
        x.run(1);
        keep_open(&mut x, seq);
        seq += 1;
        x.l.take();
    }
    // A catch-up of 8 ticks whose 5th passes peer 1's edge.
    x.now += TICK_US * 8;
    x.s.update(at(x.now), &mut x.l).unwrap();
    assert_eq!(x.l.closed, [(1, ModelClose::TickWindow)]);
    let all = x.l.take();
    let ticks = |peer: u32| -> Vec<u32> {
        all.iter()
            .filter(|(p, r, _)| *p == peer && *r == Reliability::Unreliable)
            .map(|(.., m)| header_of(m).tick.get())
            .collect()
    };
    let edge = acked + TICK_WINDOW as u32;
    assert!(ticks(1).iter().all(|t| *t <= edge), "{:?}", ticks(1));
    assert!(
        ticks(2).iter().any(|t| *t > edge),
        "the control: {:?}",
        ticks(2)
    );
    let applied = x.s.game().views_of(1);
    assert!(
        applied.iter().all(|(t, ..)| *t <= edge),
        "applied after its close"
    );

    // A late delivery is dropped and counted, and the driver's `leave` is accepted once.
    x.input(1, &input_msg(0, 1, None, &[None])).unwrap();
    assert_eq!(x.s.session_stats().inputs_unknown_peer, 1);
    assert_eq!(
        x.s.join(1, id(9), &mut x.l).unwrap_err(),
        ServerError::AlreadyJoined,
        "the closing peer's handle is the link's, until its leave"
    );
    x.s.leave(1).unwrap();
    assert_eq!(x.s.leave(1).unwrap_err(), ServerError::UnknownPeer);
}

/// A close the link refuses (the connection is already gone) is counted, and the player is still
/// detached.
#[test]
fn a_refused_model_close_is_counted_and_the_tick_goes_on() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.l.refuse_close = Some(SendError::UnknownConnection);
    x.run(TICK_WINDOW as u32 + 2);
    assert_eq!(x.s.identity_stats(&id(1)).unwrap().close_refused, 1);
    assert_eq!(x.s.handle(1), None);
}

// ---- the world cap ----

/// Done (4): the server never makes a client's world exceed `maxWorldEntities`. New entities past
/// it stay owed and counted; what the client holds still updates; and once a despawn frees room
/// an owed entity arrives. Every snapshot is canonical, so the client's apply accepts it.
#[test]
fn the_world_cap_holds_and_a_deferred_entity_stays_owed() {
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 5, 2, WORLD, GAME).unwrap();
    let mut x = S::new(Game::new().with_pickups(9), c);
    x.join(1, 1);
    let mut world = World::new();
    let mut acked = None::<u32>;
    let mut max = 0;
    let drive = |x: &mut S,
                 world: &mut World,
                 acked: &mut Option<u32>,
                 max: &mut usize,
                 seq: &mut u32,
                 ticks: u32| {
        for _ in 0..ticks {
            x.run(1);
            for m in x.snapshots(1) {
                let h = header_of(&m);
                assert_eq!(h.baseline.map(|b| b.get()), *acked, "acked at once");
                *world = apply(world, &m, 5).expect("canonical, and within the cap");
                *max = (*max).max(world.len());
                *acked = Some(h.tick.get());
            }
            if let Some(a) = *acked {
                x.input(1, &input_msg(*seq, 0, Some(a), &[])).unwrap();
                *seq += 1;
            }
        }
    };
    let mut seq = 0;
    drive(&mut x, &mut world, &mut acked, &mut max, &mut seq, 8);
    assert_eq!(max, 5, "filled to the cap, and no further");
    let deferred = x.s.player_stats(1).unwrap().entities_deferred;
    assert!(deferred > 0, "the owed entities are counted");

    // What it holds still updates, past the owed new ones.
    let pick =
        x.s.game()
            .world
            .iter()
            .find(|(i, ..)| world.get(EntityId::new(*i)).is_some())
            .unwrap()
            .0;
    x.s.game_mut_for_test()
        .world
        .iter_mut()
        .find(|(i, ..)| *i == pick)
        .unwrap()
        .2[0] = 777;
    drive(&mut x, &mut world, &mut acked, &mut max, &mut seq, 4);
    assert_eq!(world.get(EntityId::new(pick)).unwrap().fields()[0], 777);
    assert_eq!(max, 5);

    // A despawn frees room, and the owed entity lands.
    let held: Vec<u32> = world.iter().map(|(i, _)| i.get()).collect();
    let owed =
        x.s.game()
            .world
            .iter()
            .map(|(i, ..)| *i)
            .find(|i| !held.contains(i))
            .unwrap();
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i != pick);
    drive(&mut x, &mut world, &mut acked, &mut max, &mut seq, 4);
    assert!(world.get(EntityId::new(pick)).is_none(), "despawned");
    assert!(
        world.get(EntityId::new(owed)).is_some() || world.len() == 5,
        "room was filled"
    );
    assert_eq!(world.len(), 5);
    assert_eq!(max, 5);
}

/// A type change is no growth: at the cap it still goes out.
#[test]
fn a_type_change_at_the_cap_is_not_a_new_entity() {
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 1, 1, WORLD, GAME).unwrap();
    let mut x = S::new(Game::new(), c);
    x.join(1, 1); // the avatar fills the cap
    x.run(1);
    let m = x.snapshots(1).pop().unwrap();
    let world = apply(&World::new(), &m, 1).unwrap();
    assert_eq!(world.len(), 1);
    x.input(1, &input_msg(0, 0, Some(x.tick()), &[])).unwrap();
    let before = x.tick();
    x.s.game_mut_for_test().world[0].1 = 2;
    x.s.game_mut_for_test().world[0].2 = vec![5, 6];
    x.run(2);
    let m = x.snapshots(1).pop().unwrap();
    assert_eq!(header_of(&m).baseline.unwrap().get(), before);
    let world = apply(&world, &m, 1).unwrap();
    assert_eq!(world.get(EntityId::new(1)).unwrap().fields(), [5, 6]);
}

/// A despawn makes its room in the same snapshot: the owed entity needs no second one.
#[test]
fn an_owed_entity_takes_the_room_a_despawn_frees_in_the_same_snapshot() {
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 2, 2, WORLD, GAME).unwrap();
    let mut x = S::new(Game::new(), c);
    x.join(1, 1);
    x.s.game_mut_for_test()
        .world
        .extend([(1_000, 2, vec![1, 1]), (1_001, 2, vec![2, 2])]);
    x.run(1);
    let m = x.snapshots(1).pop().unwrap();
    let world = apply(&World::new(), &m, 2).unwrap();
    assert_eq!(world.len(), 2, "the cap holds, and 1_001 is owed");
    assert!(world.get(EntityId::new(1_001)).is_none());
    let t = x.tick();
    x.input(1, &input_msg(0, 0, Some(t), &[])).unwrap();
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i != 1_000);
    x.run(2);
    let m = x.snapshots(1).pop().unwrap();
    assert_eq!(header_of(&m).baseline.unwrap().get(), t);
    let world = apply(&world, &m, 2).unwrap();
    assert!(world.get(EntityId::new(1_000)).is_none());
    assert!(
        world.get(EntityId::new(1_001)).is_some(),
        "in the despawn's own snapshot"
    );
}

/// Runs a client that applies each snapshot and acks at once, to its new world.
fn converge(
    x: &mut S,
    world: &mut World,
    cap: u32,
    seq: &mut u32,
    ticks: u32,
) -> Vec<SnapshotHeader> {
    let mut seen = Vec::new();
    for _ in 0..ticks {
        x.run(1);
        for m in x.snapshots(1) {
            seen.push(header_of(&m));
            *world = apply(world, &m, cap).expect("canonical");
            let t = header_of(&m).tick.get();
            x.input(1, &input_msg(*seq, 0, Some(t), &[])).unwrap();
            *seq += 1;
        }
    }
    seen
}

/// A sustained run of low-id despawns must not starve a high id's: records are sorted by id, so a scan from
/// the bottom each time would write the low ones for ever (M2-WP16 review). 600 low ids flip every tick,
/// more than a quarter of the budget can despawn, and 20 high ids go for good: each is written, soon.
#[test]
fn a_despawn_does_not_starve_under_a_binding_budget() {
    let run = |flip: bool| {
        let mut g = Game::new();
        for i in 0..600 {
            g.world.push((1_000 + i, 2, vec![0, 0]));
        }
        let kept = g.world.clone();
        for i in 0..20 {
            g.world.push((5_000 + i, 2, vec![0, 0]));
        }
        let mut x = S::new(g, config());
        x.join(1, 1);
        let (mut world, mut seq) = (World::new(), 0);
        converge(&mut x, &mut world, 1_000, &mut seq, 40);
        assert_eq!(world.len(), 621);
        x.s.game_mut_for_test().world.retain(|(i, ..)| *i < 5_000);
        let mut gone_at = None;
        let mut most = 0;
        for tick in 0..400_u32 {
            if flip {
                let g = x.s.game_mut_for_test();
                g.world.retain(|(i, ..)| *i < 1_000);
                let odd = tick / 2 % 2;
                g.world
                    .extend(kept.iter().filter(|(i, ..)| i % 2 == odd).cloned());
                g.world.sort_by_key(|e| e.0);
            }
            let held = world.len();
            converge(&mut x, &mut world, 1_000, &mut seq, 1);
            most = most.max(held.saturating_sub(world.len()));
            if gone_at.is_none() && !world.iter().any(|(i, _)| i.get() >= 5_000) {
                gone_at = Some(tick);
            }
        }
        (gone_at, most)
    };
    let (gone_at, most) = run(true);
    assert!(
        most >= 100,
        "the control: the budget binds, {most} went in one"
    );
    assert!(
        gone_at.is_some_and(|t| t < 60),
        "the high ids went at {gone_at:?}"
    );
    assert!(
        run(false).0.is_some_and(|t| t < 2),
        "the control: unopposed, at once"
    );
}

/// The rotation is committed by a send that went: a refused Snapshot leaves it where it was, and a budget
/// that stops binding goes back to writing by id.
#[test]
fn a_refused_snapshot_does_not_move_the_despawn_rotation() {
    let snapshot_despawns = |m: &[u8]| -> Vec<u32> {
        let ServerMessageV2::Snapshot(s) = decode_server_message_v2(m).unwrap() else {
            panic!("not a Snapshot");
        };
        let ids = s.header().unwrap().1.despawn_ids().unwrap();
        ids.iter().map(|i| i.get()).collect()
    };
    let mut g = Game::new();
    for i in 0..400 {
        g.world.push((1_000 + i, 2, vec![0, 0]));
    }
    let mut x = S::new(g, config());
    x.join(1, 1);
    let (mut world, mut seq) = (World::new(), 0);
    converge(&mut x, &mut world, 1_000, &mut seq, 40);
    assert_eq!(world.len(), 401);
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i < 1_000);
    // One Snapshot goes: the lowest ids, as many as fit, unacknowledged.
    let mut sent = Vec::new();
    while sent.is_empty() {
        x.run(1);
        sent = x.snapshots(1);
    }
    let first = snapshot_despawns(&sent[0]);
    assert!(first.len() < 300, "the budget binds: {}", first.len());
    assert_eq!(first[0], 1_000, "from the bottom");
    assert!(first.windows(2).all(|w| w[0] < w[1]));
    let last = *first.last().unwrap();
    // Refused: no commit. Then one that goes: the rotation moved only with the send before.
    x.l.refuse_unreliable = Some(SendError::Backpressure);
    x.run(2);
    x.l.refuse_unreliable = None;
    x.l.take();
    let mut next = Vec::new();
    while next.is_empty() {
        x.run(1);
        next = x.snapshots(1);
    }
    let second = snapshot_despawns(&next[0]);
    assert_eq!(second[0], last + 1, "the first the last Snapshot left");
    // Unacknowledged, all of them are still owed: the rotation comes round, in one Snapshot.
    let mut wrapped = false;
    for _ in 0..12 {
        for m in x.snapshots(1) {
            let ids = snapshot_despawns(&m);
            wrapped |= ids.windows(2).any(|w| w[1] < w[0]);
        }
        x.run(2);
    }
    assert!(wrapped, "the rotation wraps within one Snapshot");
    // Acknowledged all along, every despawn goes and the next burst starts from the bottom again.
    let mut left = true;
    while left {
        converge(&mut x, &mut world, 1_000, &mut seq, 2);
        left = world.iter().any(|(i, _)| i.get() >= 1_000);
    }
    converge(&mut x, &mut world, 1_000, &mut seq, 4);
    // Both sides of where the rotation last stood: from the bottom, so 1_000 first.
    for i in [0, 399] {
        x.s.game_mut_for_test()
            .world
            .push((1_000 + i, 2, vec![0, 0]));
    }
    converge(&mut x, &mut world, 1_000, &mut seq, 8);
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i < 1_000);
    x.run(2);
    let msgs = x.snapshots(1);
    assert_eq!(
        snapshot_despawns(msgs.last().unwrap()),
        [1_000, 1_399],
        "by id again"
    );
}

/// A despawn the budget defers stays in the record, so it is still owed: a burst past a quarter of the
/// budget empties the client's world over several snapshots, every one canonical.
#[test]
fn despawns_past_the_budget_stay_owed_until_written() {
    let mut x = S::new(Game::new().with_pickups(600), config());
    x.join(1, 1);
    let (mut world, mut seq) = (World::new(), 0);
    converge(&mut x, &mut world, 1_000, &mut seq, 40);
    assert_eq!(world.len(), 601);
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i < 1_000);
    converge(&mut x, &mut world, 1_000, &mut seq, 2);
    assert!(
        world.len() > 1,
        "the control: one snapshot holds too few despawns: {}",
        world.len()
    );
    converge(&mut x, &mut world, 1_000, &mut seq, 20);
    assert_eq!(world.len(), 1, "only the avatar is left");
    assert!(x.s.player_stats(1).unwrap().snapshots_sent > 0);
}

/// The entity with the highest id goes too: nothing after it in the merge names it.
#[test]
fn the_highest_entity_can_despawn() {
    let mut x = S::new(Game::new().with_pickups(3), config());
    x.join(1, 1);
    let (mut world, mut seq) = (World::new(), 0);
    converge(&mut x, &mut world, 1_000, &mut seq, 6);
    assert!(world.get(EntityId::new(1_002)).is_some());
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i != 1_002);
    converge(&mut x, &mut world, 1_000, &mut seq, 4);
    assert!(world.get(EntityId::new(1_002)).is_none());
    assert_eq!(world.len(), 3);
}

/// A game's order is its own (C14): the merge sorts it, so an entity in no id order is no change, no
/// spurious new entity, and the despawn and update land on the right ones.
#[test]
fn a_world_in_no_id_order_diffs_as_a_sorted_one() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    for id in [2_000, 1_000, 3_000, 1_500] {
        x.s.game_mut_for_test()
            .world
            .push((id, 2, vec![id as i32, 1]));
    }
    let (mut world, mut seq) = (World::new(), 0);
    converge(&mut x, &mut world, 1_000, &mut seq, 6);
    assert_eq!(world.len(), 5);
    let before = x.s.player_stats(1).unwrap().bytes_sent;
    let seen = converge(&mut x, &mut world, 1_000, &mut seq, 4);
    assert!(!seen.is_empty());
    let per = (x.s.player_stats(1).unwrap().bytes_sent - before) / seen.len() as u64;
    assert!(
        per < 12,
        "a still world sends no updates: {per} B a snapshot"
    );
    x.s.game_mut_for_test()
        .world
        .iter_mut()
        .find(|(i, ..)| *i == 1_500)
        .unwrap()
        .2[0] = 77;
    x.s.game_mut_for_test().world.retain(|(i, ..)| *i != 2_000);
    converge(&mut x, &mut world, 1_000, &mut seq, 4);
    assert_eq!(world.get(EntityId::new(1_500)).unwrap().fields()[0], 77);
    assert!(world.get(EntityId::new(2_000)).is_none());
}

/// C14: ids are unique, and the server refuses a repeat, terminally.
#[test]
fn a_repeated_entity_id_is_terminal() {
    let mut x = S::new(Game::new().with_pickups(2), config());
    x.join(1, 1);
    x.run(3);
    let e = x.s.game().world[1].clone();
    x.s.game_mut_for_test().world.push(e);
    x.now += TICK_US * 2;
    assert_eq!(
        x.s.update(at(x.now), &mut x.l).unwrap_err(),
        ServerError::DuplicateEntity
    );
    assert_eq!(x.s.fault(), Some(ServerError::DuplicateEntity));
}

/// The floor (C15v2, C6v2): while a client's last Snapshot is queued unsent, as the connection's floor
/// holds it until its next packet, the model submits it nothing, counts the tick, and nobody else's
/// stream moves. Once it went, the next snapshot tick goes, with all it was owed.
#[test]
fn a_snapshot_waits_while_the_last_is_queued() {
    let run = |wait: bool| {
        let mut x = S::new(Game::new().with_pickups(4), config());
        x.join(1, 1);
        x.join(2, 2);
        x.run(10);
        x.l.take();
        if wait {
            x.l.queued.push(1);
        }
        x.run(12);
        let held = x.l.take();
        x.l.queued.clear();
        x.run(2);
        let after = x.l.take();
        let of = |m: &Vec<(u32, Reliability, Vec<u8>)>, p: u32| {
            m.iter()
                .filter(|(q, ..)| *q == p)
                .cloned()
                .collect::<Vec<_>>()
        };
        (of(&held, 1), of(&held, 2), of(&after, 1), x)
    };
    let (off1, off2, _, _) = run(false);
    assert_eq!(off1.len(), 6, "the control");
    let (on1, on2, after, x) = run(true);
    assert_eq!(on2, off2, "the other client's stream");
    assert!(on1.is_empty(), "nothing while the last waits");
    assert_eq!(x.s.player_stats(1).unwrap().snapshots_waited, 6);
    assert_eq!(after.len(), 1, "the next snapshot tick goes once it went");
}

/// What the link took is written: its scores clear on accept, on the floor as off it, since the model never
/// gives the floor a second to discard. 900 pickups that all change each tick, a budget that writes a
/// fraction of them, and a link holding each Snapshot for five snapshot ticks, as the floor does for its
/// 100 ms: every pickup reaches the client, and none falls far behind.
#[test]
fn waiting_for_the_floor_loses_nothing() {
    let run = |hold: u32| {
        let mut x = S::new(Game::new().with_pickups(900), config());
        x.s.game_mut_for_test().churn = true;
        x.join(1, 1);
        let mut world = World::new();
        let mut seq = 0;
        let mut worst = 0_i64;
        let mut since = 0;
        for k in 0..800_u32 {
            if since >= hold * 2 {
                x.l.queued.clear();
            }
            x.run(1);
            since += 1;
            for m in x.snapshots(1) {
                world = apply(&world, &m, 1_000).expect("canonical");
                let t = header_of(&m).tick.get();
                x.input(1, &input_msg(seq, 0, Some(t), &[])).unwrap();
                seq += 1;
                if hold > 0 {
                    x.l.queued.push(1);
                    since = 0;
                }
            }
            if k >= 600 {
                let behind = world
                    .iter()
                    .filter(|(id, _)| id.get() >= 1_000)
                    .map(|(_, e)| i64::from(x.tick()) - i64::from(e.fields()[0]))
                    .max()
                    .unwrap_or(i64::MAX);
                worst = worst.max(behind);
            }
        }
        (world.len(), worst)
    };
    let (held_off, worst_off) = run(0);
    assert_eq!(held_off, 901, "the control");
    let (held, worst) = run(3);
    assert_eq!(held, 901, "every pickup reached the client");
    assert!(
        worst <= worst_off * 4 + 12,
        "one Snapshot per three snapshot ticks: the worst {worst} ticks behind, {worst_off} off the floor"
    );
}

// ---- a refused send ----

fn busy_session(refuse: Option<(u32, SendError)>) -> S {
    let mut x = S::new(Game::new().with_pickups(200), config());
    x.s.game_mut_for_test().churn = true;
    x.join(1, 1);
    x.join(2, 2);
    x.join(3, 3);
    x.l.take();
    x.l.refuse_peer = refuse;
    x
}

/// For every refusal a link can give: the tick goes on, and every other client's bytes are exactly
/// a control run's. A congested peer spends nothing of another's budget.
#[test]
fn a_refused_send_aborts_nothing_and_spends_nothing_of_another_client() {
    let mut control = busy_session(None);
    control.run(30);
    let want: Vec<_> = control
        .l
        .take()
        .into_iter()
        .filter(|(p, ..)| *p != 2)
        .collect();
    for e in [
        SendError::TooLarge,
        SendError::Backpressure,
        SendError::IdsExhausted,
        SendError::UnknownConnection,
        SendError::NotConnected,
        SendError::WrongRole,
    ] {
        let mut x = busy_session(Some((2, e)));
        x.run(30);
        let got = x.l.take();
        assert!(
            got.iter().all(|(p, ..)| *p != 2),
            "{e:?}: nothing accepted for peer 2"
        );
        assert_eq!(got, want, "{e:?}");
        let s = x.s.player_stats(2).unwrap();
        assert_eq!(
            s.unreliable_refused, 15,
            "{e:?}: every snapshot tick counted"
        );
        assert_eq!(s.snapshots_sent, 0, "{e:?}");
        assert_eq!(s.bytes_sent, 0, "{e:?}");
        assert!(s.entities_deferred > 0, "{e:?}");
        assert_eq!(x.s.fault(), None, "{e:?}");
    }
}

/// Nothing advances on a refused send. Its entities stay owed with their scores, so the next
/// snapshot writes what the refused one would have, where a served client moves on to the next;
/// and no record exists for the tick, so an ack of it gives no baseline the client doesn't hold.
#[test]
fn a_refused_send_commits_nothing() {
    let ids = |m: &[u8]| -> Vec<u32> {
        let world = apply(&World::new(), m, 1_000).unwrap();
        world.iter().map(|(i, _)| i.get()).collect()
    };
    let run = |refuse_first: bool| {
        let mut x = S::new(Game::new().with_pickups(800), config());
        x.join(1, 1);
        x.l.refuse_peer = refuse_first.then_some((1, SendError::Backpressure));
        x.run(1); // tick 0's snapshot
        x.l.refuse_peer = None;
        let first = x.snapshots(1).pop();
        x.run(2); // tick 2's, with no ack: full again
        (first, x.snapshots(1).pop().unwrap())
    };
    let (served_first, served_next) = run(false);
    let served_first = ids(&served_first.unwrap());
    let served_next = ids(&served_next);
    assert_ne!(
        served_first, served_next,
        "control: credit moved a served client on"
    );
    let (refused, next) = run(true);
    assert_eq!(refused, None);
    assert_eq!(
        ids(&next),
        served_first,
        "what the refused snapshot owed comes first"
    );

    // An ack of a tick whose send was refused names no record: the next is full.
    let mut y = S::new(Game::new().with_pickups(3), config());
    y.join(1, 1);
    y.run(1);
    y.l.refuse_peer = Some((1, SendError::Backpressure));
    y.run(2);
    let refused_tick = y.tick();
    assert_eq!(refused_tick % 2, 0);
    y.l.refuse_peer = None;
    y.l.take();
    y.input(1, &input_msg(0, 0, Some(refused_tick), &[]))
        .unwrap();
    y.run(2);
    assert_eq!(header_of(&y.snapshots(1).pop().unwrap()).baseline, None);
    // The control: an accepted tick's record is there.
    let mut z = S::new(Game::new().with_pickups(3), config());
    z.join(1, 1);
    z.run(3);
    let accepted = z.tick();
    z.l.take();
    z.input(1, &input_msg(0, 0, Some(accepted), &[])).unwrap();
    z.run(2);
    assert_eq!(
        header_of(&z.snapshots(1).pop().unwrap()).baseline,
        Some(Tick::new(accepted).unwrap())
    );
}

// ---- faults (resilience.md §3) ----

fn poison() -> ArenaInput {
    ArenaInput {
        dx: Axis::Neg,
        dy: Axis::Neg,
        boost: true,
    }
}

fn faulting_session() -> S {
    let mut g = Game::new();
    g.fault_input = Some(poison());
    let mut x = S::new(g, config().with_grace_ms(10_000));
    x.join(1, 1);
    x.join(2, 2);
    x.run(2);
    x
}

fn send_poison(x: &mut S, seq: u32) {
    x.input(1, &input_msg_of(seq, &[poison()], None, &[None]))
        .unwrap();
}

/// A faulting input is dropped: nothing applied, its sequence consumed, counted once, and it never
/// becomes the input repeated.
#[test]
fn a_faulting_input_is_dropped_and_never_repeated() {
    let mut x = faulting_session();
    let good = right(1);
    x.input(
        1,
        &input_msg_of(0, core::slice::from_ref(&good), None, &[None]),
    )
    .unwrap();
    x.run(1);
    send_poison(&mut x, 1);
    let before = x.s.game().applied.len();
    x.run(1);
    assert_eq!(x.s.player_stats(1).unwrap().fault_inputs, 1);
    let of_one = x.s.game().applied[before..]
        .iter()
        .filter(|(p, ..)| *p == 1)
        .count();
    assert_eq!(of_one, 0, "the drop applied nothing");
    x.run(1);
    let (p, i, c) =
        x.s.game()
            .applied
            .iter()
            .rev()
            .find(|(p, ..)| *p == 1)
            .unwrap();
    assert_eq!(
        (*p, i, c.repeated),
        (1, &good, true),
        "the last good input repeats"
    );
    assert_eq!(
        x.s.player_stats(1).unwrap().fault_inputs,
        1,
        "one input, one count"
    );
    x.l.take();
    x.run(2);
    assert_eq!(
        header_of(&x.snapshots(1).pop().unwrap()).last_processed_seq,
        Some(1),
        "the input was consumed, so the client stops resending it"
    );
}

/// The third in 60 s closes `sim_culprit`, with no grace, and leaves the others alone. The window's
/// edge is exact: the third at 60 s closes.
#[test]
fn the_third_fault_within_60_s_closes_sim_culprit_at_the_exact_edge() {
    let mut x = faulting_session();
    send_poison(&mut x, 0);
    x.run(1);
    let first = x.now;
    send_poison(&mut x, 1);
    x.run(1);
    assert!(x.l.closed.is_empty(), "two faults");
    // The next tick that lands at exactly first + 60 s: drive the clock there.
    x.now = first + FAULT_WINDOW_US - TICK_US;
    x.s.update(at(x.now), &mut x.l).unwrap();
    send_poison(&mut x, 2);
    x.now = first + FAULT_WINDOW_US;
    x.l.take();
    let applied = x.s.game().applied.len();
    x.s.update(at(x.now), &mut x.l).unwrap();
    assert_eq!(x.l.closed, [(1, ModelClose::SimCulprit)]);
    assert_eq!(x.s.game().left, [1], "released with no grace");
    assert_eq!(x.s.identity_handle(&id(1)), None);
    assert_eq!(x.s.session_stats().culprit_closes, 1);
    assert!(
        x.s.game().applied[applied..].iter().all(|(p, ..)| *p == 2),
        "the other client's input went on"
    );
    assert!(
        x.l.take().iter().all(|(p, ..)| *p == 2),
        "the culprit is not served"
    );
    assert!(x.s.player_stats(2).unwrap().fault_inputs == 0);
    x.s.leave(1).unwrap();
}

#[test]
fn the_third_fault_past_60_s_does_not_close() {
    let mut x = faulting_session();
    send_poison(&mut x, 0);
    x.run(1);
    let first = x.now;
    send_poison(&mut x, 1);
    x.run(1);
    x.now = first + FAULT_WINDOW_US - TICK_US + 1;
    x.s.update(at(x.now), &mut x.l).unwrap();
    send_poison(&mut x, 2);
    x.now = first + FAULT_WINDOW_US + 1;
    x.s.update(at(x.now), &mut x.l).unwrap();
    assert!(x.l.closed.is_empty(), "the first has aged out by 1 µs");
    assert_eq!(x.s.player_stats(1).unwrap().fault_inputs, 3);
}

/// Neither a rejoin nor a released grace period launders the count: it follows the identity.
#[test]
fn a_rejoin_or_a_release_does_not_reset_the_fault_window() {
    let mut x = faulting_session();
    send_poison(&mut x, 0);
    x.run(1);
    send_poison(&mut x, 1);
    x.run(1);
    x.s.leave(1).unwrap();
    x.join(3, 1);
    x.input(3, &input_msg_of(0, &[poison()], None, &[None]))
        .unwrap();
    x.run(1);
    assert_eq!(x.l.closed, [(3, ModelClose::SimCulprit)], "after a rejoin");

    let mut g = Game::new();
    g.fault_input = Some(poison());
    let mut y = S::new(g, config().with_grace_ms(100));
    y.join(1, 1);
    y.run(1);
    send_poison(&mut y, 0);
    y.run(1);
    send_poison(&mut y, 1);
    y.run(1);
    y.s.leave(1).unwrap();
    y.run(10); // past the grace period: the handle and the entity are gone
    assert_eq!(y.s.identity_handle(&id(1)), None);
    assert_eq!(y.join(2, 1), 2, "a new handle");
    y.input(2, &input_msg_of(0, &[poison()], None, &[None]))
        .unwrap();
    y.run(1);
    assert_eq!(y.l.closed, [(2, ModelClose::SimCulprit)], "after a release");
}

/// A dead window's record is reclaimed (C19 › Identity records), so an honest return starts fresh.
#[test]
fn an_expired_fault_window_is_reclaimed_and_counts_nothing() {
    let mut g = Game::new();
    g.fault_input = Some(poison());
    let mut x = S::new(g, config().with_grace_ms(100));
    x.join(1, 1);
    x.run(1);
    send_poison(&mut x, 0);
    x.run(1);
    send_poison(&mut x, 1);
    x.run(1);
    x.s.leave(1).unwrap();
    x.run(10);
    assert_eq!(x.s.fault_records.len(), 1, "control: the live one is kept");
    x.now += FAULT_WINDOW_US + 1;
    x.s.update(at(x.now), &mut x.l).unwrap();
    x.join(2, 3);
    x.s.leave(2).unwrap();
    x.now += 200_000;
    x.s.update(at(x.now), &mut x.l).unwrap();
    assert!(x.s.fault_records.is_empty(), "swept at the next release");
    let h = x.join(3, 1);
    x.input(3, &input_msg_of(0, &[poison()], None, &[None]))
        .unwrap();
    x.run(1);
    assert!(
        x.l.closed.is_empty(),
        "handle {h}: one fault, in a new window"
    );
}

/// An over-ceiling `apply_input` is treated as a fault, not a session end (L6, atomic).
#[test]
fn an_over_ceiling_input_is_dropped_like_a_fault() {
    let mut g = Game::new();
    g.fault_input = Some(poison());
    g.over_input = true;
    let mut x = S::new(g, config());
    x.join(1, 1);
    x.run(1);
    send_poison(&mut x, 0);
    x.run(1);
    assert_eq!(x.s.player_stats(1).unwrap().fault_inputs, 1);
    assert_eq!(x.s.session_end(), None);
}

/// A repeated input that faults counts once and does not fault again.
#[test]
fn a_repeat_that_faults_falls_back_to_neutral() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1);
    let later = right(1);
    x.input(
        1,
        &input_msg_of(0, core::slice::from_ref(&later), None, &[None]),
    )
    .unwrap();
    x.run(1);
    x.s.game_mut_for_test().fault_input = Some(later);
    x.run(5);
    assert_eq!(x.s.player_stats(1).unwrap().fault_inputs, 1);
    assert!(x.l.closed.is_empty());
}

/// An `Authoritative::step` fault ends the session `sim_fault`; polled, final, and nothing is
/// served for that tick.
#[test]
fn a_step_fault_ends_the_session() {
    let mut g = Game::new().with_pickups(1);
    g.fault_step_at = Some(6);
    let mut x = S::new(g, config());
    x.join(1, 1);
    x.run(6);
    assert_eq!(x.s.session_end(), None, "control: ticks 0 to 5 ran");
    x.l.take();
    x.run(1);
    let end = x.s.session_end().unwrap();
    assert_eq!(end.reason, SessionEndReason::SimFault);
    assert_eq!(end.tick.get(), 6);
    assert_eq!(end.error, SimError::Overflow);
    assert!(
        x.l.take().is_empty(),
        "no snapshot of a tick that did not step"
    );
    assert_eq!(x.s.next_deadline(), None);
    x.run(5);
    assert_eq!(x.s.tick().unwrap().get(), 6, "no tick after the end");
    assert_eq!(
        x.s.join(2, id(2), &mut x.l).unwrap_err(),
        ServerError::SessionEnded
    );
    x.input(1, &input_msg(0, 1, None, &[None])).unwrap();
    assert_eq!(x.s.session_stats().inputs_after_end, 1);
    x.s.leave(1).unwrap();
}

/// A catch-up stops at the step that ended the session.
#[test]
fn a_catch_up_stops_at_the_ending_step() {
    let mut g = Game::new();
    g.fault_step_at = Some(2);
    let mut x = S::new(g, config());
    x.join(1, 1);
    x.now += TICK_US * 8;
    x.s.update(at(x.now), &mut x.l).unwrap();
    assert_eq!(x.s.tick().unwrap().get(), 2);
    assert_eq!(x.s.game().views_of(1).len(), 3);
}

/// An over-ceiling step ends it `session_cost`, under a ceiling the configuration can set.
#[test]
fn an_over_ceiling_step_ends_the_session_session_cost() {
    let mut g = Game::new();
    g.over_step_at = Some(1);
    let mut x = S::new(g, config());
    x.join(1, 1);
    x.run(2);
    let end = x.s.session_end().unwrap();
    assert_eq!(end.reason, SessionEndReason::SessionCost);
    assert_eq!(end.error, SimError::OverCeiling);
    assert_eq!(end.ceiling_wu, 1_000, "the game's declaration");

    let mut y = S::new(Game::new(), config().with_step_ceiling_wu(7));
    y.join(1, 1);
    y.run(1);
    let end = y.s.session_end().unwrap();
    assert_eq!(
        (end.reason, end.ceiling_wu),
        (SessionEndReason::SessionCost, 7)
    );
    // The control: a ceiling at the step's charge passes.
    let mut z = S::new(Game::new(), config().with_step_ceiling_wu(8));
    z.join(1, 1);
    z.run(1);
    assert_eq!(z.s.session_end(), None);
}

/// The neutral input faulting is the sim's own fault (P.11, codes 12 and 15): the server's own repeat
/// or a client's explicit neutral, it blames no client, and it ends the session as a step's would.
fn neutral_faults(over: bool, explicit: bool) -> S {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.join(2, 2);
    x.run(1);
    let neutral = x.s.game().neutral_input();
    x.s.game_mut_for_test().fault_input = Some(neutral);
    x.s.game_mut_for_test().over_input = over;
    if explicit {
        x.input(
            1,
            &input_msg_of(0, core::slice::from_ref(&neutral), None, &[None]),
        )
        .unwrap();
    }
    x.l.take();
    x
}

#[test]
fn a_neutral_input_that_faults_ends_the_session_and_blames_nobody() {
    for (over, explicit, reason, error) in [
        (false, false, SessionEndReason::SimFault, SimError::Overflow),
        (false, true, SessionEndReason::SimFault, SimError::Overflow),
        (
            true,
            false,
            SessionEndReason::SessionCost,
            SimError::OverCeiling,
        ),
        (
            true,
            true,
            SessionEndReason::SessionCost,
            SimError::OverCeiling,
        ),
    ] {
        let mut x = neutral_faults(over, explicit);
        let steps = x.tick();
        x.run(6);
        let what = (over, explicit);
        let end =
            x.s.session_end()
                .unwrap_or_else(|| panic!("{what:?}: no end"));
        assert_eq!((end.reason, end.error), (reason, error), "{what:?}");
        assert_eq!(end.tick.get(), steps + 1, "{what:?}: the first such tick");
        assert!(
            x.l.closed.is_empty(),
            "{what:?}: no sim_culprit: {:?}",
            x.l.closed
        );
        assert_eq!(x.s.session_stats().culprit_closes, 0, "{what:?}");
        assert_eq!(
            x.s.player_stats(1).unwrap().fault_inputs,
            0,
            "{what:?}: it counts against no one"
        );
        assert_eq!(x.tick(), steps + 1, "{what:?}: nothing runs after it");
        assert!(
            x.l.take().is_empty(),
            "{what:?}: nothing is served for that tick"
        );
    }
}

/// `tick_world`: a game's entity that its schema does not declare ends the update, typed; so does one it
/// yields twice, and it does not matter that the two are not adjacent.
#[test]
fn a_world_that_is_not_the_schemas_is_refused() {
    let run = |e: (u32, u32, Vec<i32>)| {
        let mut x = S::new(Game::new().with_pickups(3), config());
        x.join(1, 1);
        x.run(1);
        x.s.game_mut_for_test().world.push(e);
        // The world is read on a snapshot tick: every other one.
        x.now += TICK_US;
        x.s.update(at(x.now), &mut x.l)?;
        x.now += TICK_US;
        x.s.update(at(x.now), &mut x.l)
    };
    assert_eq!(run((9_000, 2, vec![1, 2])), Ok(()), "the control");
    assert_eq!(
        run((9_000, 2, vec![1])),
        Err(ServerError::SchemaMismatch),
        "too few"
    );
    assert_eq!(
        run((9_000, 2, vec![1, 2, 3])),
        Err(ServerError::SchemaMismatch),
        "too many"
    );
    assert_eq!(
        run((9_000, 77, vec![1, 2])),
        Err(ServerError::SchemaMismatch),
        "no such kind"
    );
    assert_eq!(
        run((1_001, 2, vec![1, 2])),
        Err(ServerError::DuplicateEntity)
    );
}

/// A neutral input whose error is neither a fault nor a cost is a bug: terminal, not a session end.
#[test]
fn a_neutral_inputs_bug_error_is_terminal() {
    for explicit in [false, true] {
        let mut x = neutral_faults(false, explicit);
        x.s.game_mut_for_test().input_error = Some(SimError::UnknownPlayer);
        x.now += TICK_US;
        assert_eq!(
            x.s.update(at(x.now), &mut x.l),
            Err(ServerError::Sim(SimError::UnknownPlayer)),
            "explicit: {explicit}"
        );
        assert_eq!(x.s.session_end(), None, "explicit: {explicit}");
    }
}

/// M2-WP16 review: a client must not reach the session through the view it chooses. A neutral input whose
/// cost is a matter of how deep it rewinds is run again at the top: clean there, the depth was the client's
/// choice and counts against it, once; not clean there, it is the sim's own, and it ends the session.
fn rewinding_session(
    depth: Option<u64>,
    at_top: Option<SimError>,
) -> (ReplicationServerV2<Rewinding, u32>, Link, u64) {
    let c = config().with_max_rewind_ticks(60);
    let game = Rewinding {
        inner: Game::new(),
        history: crate::lagcomp::LagCompensation::for_server(128, &c).unwrap(),
        resolved: Vec::new(),
        refused: Vec::new(),
        over_from_depth: None,
        at_top: None,
        calls_over: 0,
        charge_at_top: 0,
        top_calls: Vec::new(),
    };
    let c = fit(&game, c);
    let mut s = ReplicationServerV2::<Rewinding, u32>::new(game, c).unwrap();
    let mut l = Link::default();
    l.stats = Some(LinkStats::new(Some(10_000_000), Some(0))); // the floor out of the way
    s.join(1, id(1), &mut l).unwrap();
    s.join(2, id(2), &mut l).unwrap();
    let mut now = 0;
    for _ in 0..100 {
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
    }
    let g = s.game_mut_for_test();
    g.over_from_depth = depth;
    g.at_top = at_top;
    (s, l, now)
}

fn deep_neutral(s: &mut ReplicationServerV2<Rewinding, u32>, now: u64, seq: u32) {
    let t = i64::from(s.tick().unwrap().get());
    let neutral = s.game().neutral_input();
    let m = input_msg_of(
        seq,
        core::slice::from_ref(&neutral),
        Some(u32::try_from(t).unwrap()),
        &[Some((t + 1 - 40) * 256)],
    );
    s.receive(at(now), 1, &m).unwrap();
}

#[test]
fn a_deep_view_on_a_neutral_input_counts_against_the_client_not_the_session() {
    let (mut s, mut l, mut now) = rewinding_session(Some(256), None);
    for seq in 0..3_u32 {
        let before = s.player_stats(1).unwrap().fault_inputs;
        deep_neutral(&mut s, now, seq);
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
        assert_eq!(s.session_end(), None, "strike {seq}");
        if seq < 2 {
            assert_eq!(
                s.player_stats(1).unwrap().fault_inputs,
                before + 1,
                "strike {seq}"
            );
        }
        // Everyone else repeats at the top's depth, or under it: the other client is untouched.
        assert_eq!(s.player_stats(2).unwrap().fault_inputs, 0);
    }
    assert_eq!(
        s.session_stats().culprit_closes,
        1,
        "the third closes that client"
    );
    assert!(s.player_stats(1).is_none());
    assert_eq!(s.session_end(), None);
    for _ in 0..4 {
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
    }
    assert_eq!(s.session_end(), None, "and the session goes on");
    assert_eq!(s.game().refused, []);
}

/// The server's own repeat of a neutral input runs at the top, always: a client that sends nothing costs
/// one call a tick, at the top, and no view of its choosing is ever the server's (M2-WP16 review N1). The
/// game here goes over below the top, so any repeat below it would show.
#[test]
fn a_repeated_neutral_runs_at_the_top() {
    // Two clients that send nothing: their repeats are neutral from the join.
    let (mut s, mut l, mut now) = rewinding_session(Some(256), None);
    s.game_mut_for_test().top_calls.clear();
    for _ in 0..10 {
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
    }
    assert_eq!(s.game().calls_over, 0, "no repeat below the top");
    assert_eq!(
        s.game().top_calls.len(),
        20,
        "one call a tick each, at the top"
    );
    assert!(s.game().top_calls.iter().all(|r| *r), "each a repeat");
    for p in [1, 2] {
        assert_eq!(s.player_stats(p).unwrap().fault_inputs, 0);
    }
    assert_eq!(s.session_end(), None);
}

/// A client choosing its depth: an explicit neutral clean at 40 ticks, then a tick of silence, each cycle.
/// Its repeat runs at the top, not at its view, so nothing goes over for the server to own; and a
/// neutral it sends too deep counts against it (M2-WP16 review N2).
#[test]
fn a_neutral_depth_the_client_chose_is_never_the_servers() {
    let (mut s, mut l, mut now) = rewinding_session(Some(41 * 256), None);
    for seq in 0..20 {
        deep_neutral(&mut s, now, seq);
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
        s.update(at(now), &mut l).unwrap();
        now += TICK_US;
    }
    assert_eq!(
        s.game().calls_over,
        0,
        "the explicit ones were clean, and no repeat went deep"
    );
    assert_eq!(s.player_stats(1).unwrap().fault_inputs, 0);
    // The control: one tick deeper than it may go, it counts against the client.
    s.game_mut_for_test().over_from_depth = Some(40 * 256);
    deep_neutral(&mut s, now, 20);
    s.update(at(now), &mut l).unwrap();
    assert_eq!(s.player_stats(1).unwrap().fault_inputs, 1);
    assert_eq!(s.session_end(), None);
}

/// Over its ceiling at the top too: the sim's own cost. The end is the re-run's, with its charge.
#[test]
fn a_neutral_input_over_its_ceiling_at_the_top_too_ends_the_session() {
    let (mut s, mut l, now) = rewinding_session(Some(0), None);
    deep_neutral(&mut s, now, 0);
    s.update(at(now), &mut l).unwrap();
    let end = s.session_end().expect("the session ends");
    assert_eq!(end.reason, SessionEndReason::SessionCost);
    assert_eq!(end.error, SimError::OverCeiling);
    assert_eq!((end.charged_wu, end.ceiling_wu), (9, 16));
    assert_eq!(
        s.player_stats(1).unwrap().fault_inputs,
        0,
        "it blames no one"
    );
    assert_eq!(s.session_stats().culprit_closes, 0);
}

/// The re-run has the ceiling too: it does not get to run for free because the first call went over.
#[test]
fn a_neutral_re_run_is_metered() {
    let (mut s, mut l, now) = rewinding_session(Some(256), None);
    s.game_mut_for_test().charge_at_top = 17;
    deep_neutral(&mut s, now, 0);
    s.update(at(now), &mut l).unwrap();
    let end = s.session_end().expect("the session ends");
    assert_eq!(
        (end.reason, end.error),
        (SessionEndReason::SessionCost, SimError::OverCeiling)
    );
    assert_eq!(end.ceiling_wu, 16);
}

/// A deep neutral that counts against its client is dropped like any other fault: the input repeated after
/// it is the one before it.
#[test]
fn a_neutral_that_counts_against_its_client_does_not_become_the_one_repeated() {
    let (mut s, mut l, mut now) = rewinding_session(None, None);
    let t = s.tick().unwrap().get();
    let mine = right(1);
    let m = input_msg_of(0, core::slice::from_ref(&mine), Some(t), &[None]);
    s.receive(at(now), 1, &m).unwrap();
    s.update(at(now), &mut l).unwrap();
    now += TICK_US;
    s.game_mut_for_test().over_from_depth = Some(256);
    deep_neutral(&mut s, now, 1);
    s.update(at(now), &mut l).unwrap();
    now += TICK_US;
    assert_eq!(s.player_stats(1).unwrap().fault_inputs, 1);
    s.game_mut_for_test().over_from_depth = None;
    s.update(at(now), &mut l).unwrap();
    let last = s
        .game()
        .inner
        .applied
        .iter()
        .rev()
        .find(|(p, ..)| *p == 1)
        .unwrap();
    assert_eq!(last.1, mine);
    assert!(last.2.repeated);
}

/// Faulting at the top where the deep view went over: the end names what the top said.
#[test]
fn the_end_a_neutral_re_run_reports_is_what_the_top_said() {
    let (mut s, mut l, now) = rewinding_session(Some(256), Some(SimError::Overflow));
    deep_neutral(&mut s, now, 0);
    s.update(at(now), &mut l).unwrap();
    let end = s.session_end().expect("the session ends");
    assert_eq!(
        (end.reason, end.error),
        (SessionEndReason::SimFault, SimError::Overflow)
    );
    assert_eq!((end.charged_wu, end.ceiling_wu), (0, 16));
}

/// A bug at the top is terminal, as a bug anywhere is.
#[test]
fn a_bug_in_a_neutral_re_run_is_terminal() {
    let (mut s, mut l, now) = rewinding_session(Some(256), Some(SimError::UnknownPlayer));
    deep_neutral(&mut s, now, 0);
    assert_eq!(
        s.update(at(now), &mut l),
        Err(ServerError::Sim(SimError::UnknownPlayer))
    );
    assert_eq!(s.session_end(), None);
}

/// The control: at the top already there is no second call, and the session ends.
#[test]
fn a_neutral_input_at_the_top_is_not_run_twice() {
    let (mut s, mut l, now) = rewinding_session(Some(0), None);
    let t = s.tick().unwrap().get();
    let neutral = s.game().neutral_input();
    let m = input_msg_of(
        0,
        core::slice::from_ref(&neutral),
        Some(t),
        &[Some(i64::from(t + 1) * 256)],
    );
    s.receive(at(now), 1, &m).unwrap();
    s.update(at(now), &mut l).unwrap();
    assert_eq!(
        s.session_end().map(|e| (e.reason, e.charged_wu)),
        Some((SessionEndReason::SessionCost, 9))
    );
    // One charge of 9, not the sum of two meters: each call has its own, so the count is the game's.
    assert_eq!(s.game().calls_over, 1);
}

/// `run_tick` stops before `step`: the tick that ended the session steps nothing.
#[test]
fn a_neutral_fault_stops_the_tick_before_its_step() {
    let mut x = neutral_faults(false, false);
    x.s.game_mut_for_test().over_step_at = Some(x.tick() + 1);
    x.run(1);
    assert_eq!(
        x.s.session_end().unwrap().error,
        SimError::Overflow,
        "the step's over-ceiling never ran"
    );
}

/// The control: a non-neutral repeat still counts once against its client, and ends nothing.
#[test]
fn a_non_neutral_repeat_that_faults_is_the_clients() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.run(1);
    let mine = right(1);
    x.input(
        1,
        &input_msg_of(0, core::slice::from_ref(&mine), None, &[None]),
    )
    .unwrap();
    x.run(1);
    x.s.game_mut_for_test().fault_input = Some(mine);
    x.run(3);
    assert_eq!(x.s.player_stats(1).unwrap().fault_inputs, 1);
    assert_eq!(x.s.session_end(), None);
}

/// A world past its declaration is typed and terminal, at its exact edge: the reservation no longer
/// holds past it. A game's bug: no client's bytes reach it.
#[test]
fn a_world_past_max_game_entities_is_typed() {
    let c = ServerConfigV2::new(ServerConfig::new(), SIM, 100, 2, 6, GAME).unwrap();
    let mut x = S::new(Game::new().with_pickups(5), c);
    x.join(1, 1);
    x.run(3);
    assert_eq!(x.s.fault(), None, "exactly 6 entities: the control");
    assert!(!x.snapshots(1).is_empty());
    x.s.game_mut_for_test().world.push((5_000, 2, vec![0, 0]));
    x.now += TICK_US * 2;
    assert_eq!(
        x.s.update(at(x.now), &mut x.l).unwrap_err(),
        ServerError::GameWorldTooLarge
    );
    assert_eq!(x.s.fault(), Some(ServerError::GameWorldTooLarge));
    assert_eq!(x.s.next_deadline(), None);
}

/// The formula's own terms, exactly, each min's branches bound one at a time: a term dropped under-reserves
/// with no row failing where another term has room, and one over-counted turns a session away for
/// nothing. The default config's budget is 1,076 B, so 358 writes a snapshot, in 32 filled ring slots.
#[test]
fn reservation_holds_each_term_exactly() {
    let figure = |base: ServerConfig, cap, players, world| {
        let c = ServerConfigV2::new(base, SIM, cap, players, world, GAME).unwrap();
        ReplicationServerV2::<Game, u32>::reservation(&c).unwrap()
    };
    let d = ServerConfig::new();
    let arc = super::arc_bytes::<crate::wire::Entity>();
    // Each pinned record keeps one Snapshot's writes per client past the ring (M2-WP26): `pinned` each.
    let pins = super::PINNED_RECORDS as u64;
    let rcs = |written: u64, pinned: u64, cap: u64, players: u64, world: u64| {
        arc * (32 * written + cap * players + players * pinned * pins + world)
    };
    for (cap, players, world, written, pinned, why) in [
        (
            100,
            4,
            500,
            400,
            100,
            "the cap binds a client's writes, across the players",
        ),
        (500, 4, 5_000, 1_432, 358, "the budget binds them: 358 each"),
        (500, 1, 500, 358, 358, "one client's budget"),
        (100, 1, 50, 50, 50, "the world binds them"),
        (10, 1, 100, 10, 10, "the cap, alone"),
        (
            1_000,
            8,
            1_000,
            1_000,
            358,
            "every client together is past the world",
        ),
    ] {
        let r = figure(d, cap, players, world);
        assert_eq!(
            r.entities,
            rcs(
                written,
                pinned,
                u64::from(cap),
                u64::from(players),
                u64::from(world)
            ),
            "{why}"
        );
    }
    // The budget itself: 300 B is 100 writes.
    let small = ServerConfig::new().with_max_snapshot_bytes(324).unwrap();
    assert_eq!(
        figure(small, 500, 1, 500).entities,
        rcs(100, 100, 500, 1, 500)
    );

    // What follows the cap and what follows the world, a unit at a time.
    let record_entry = size_of::<(EntityId, std::rc::Rc<crate::wire::Entity>)>() as u64;
    let (a, more_cap, more_world) = (
        figure(d, 200, 3, 300),
        figure(d, 201, 3, 300),
        figure(d, 200, 3, 301),
    );
    assert_eq!(
        more_cap.scratch - a.scratch,
        size_of::<super::Plan>() as u64 + 2 * record_entry,
        "per held: the plan, the record being built and the spare"
    );
    assert_eq!(
        more_world.scratch - a.scratch,
        (size_of::<super::Owed>()
            + size_of::<super::Acc>()
            + 4
            + size_of::<(EntityId, core::num::NonZeroU64)>()) as u64
            + 3 * record_entry,
        "per entity: owed, its score, appended, written, and the tick's world"
    );
    assert_eq!(
        more_cap.world_history - a.world_history,
        3 * (32 + super::PINNED_RECORDS as u64) * record_entry,
        "records follow the cap: the ring's and the pinned ones"
    );
    assert_eq!(
        more_world.world_history, a.world_history,
        "and not the world"
    );
    assert_eq!(
        more_world.per_client - a.per_client,
        3 * size_of::<super::Acc>() as u64,
        "accumulators follow the world"
    );
    assert_eq!(more_cap.per_client, a.per_client, "and not the cap");
}

/// `reservation` follows the game's world where it passes the cap: the rows the counting allocator pins
/// at the reference sizes are in netcore-dst, and these are the formula's own moving parts.
#[test]
fn reservation_grows_with_each_of_its_terms() {
    let figure = |cap, players, world| {
        let c = ServerConfigV2::new(ServerConfig::new(), SIM, cap, players, world, GAME).unwrap();
        ReplicationServerV2::<Game, u32>::reservation(&c).unwrap()
    };
    let base = figure(100, 4, 100);
    let past = figure(100, 4, 500);
    assert!(past.entities > base.entities);
    assert!(
        past.per_client > base.per_client,
        "accumulators follow the world"
    );
    assert!(past.scratch > base.scratch, "working maps follow the world");
    assert_eq!(
        past.world_history, base.world_history,
        "records follow the cap"
    );
    let more = figure(100, 8, 100);
    assert!(more.entities > base.entities, "a client's own older Arcs");
    let arc = |r: &super::Reservation| r.entities;
    assert!(
        arc(&figure(500, 4, 500)) > arc(&figure(100, 4, 500)),
        "and they follow the cap"
    );
}

/// A game's refusal that is neither a fault nor a cost is a bug no client's bytes reach: terminal.
#[test]
fn a_game_bug_is_terminal_not_a_session_end() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    x.s.game_mut_for_test().world[0].2.clear();
    x.now += TICK_US;
    assert_eq!(
        x.s.update(at(x.now), &mut x.l).unwrap_err(),
        ServerError::SchemaMismatch
    );
    assert_eq!(x.s.fault(), Some(ServerError::SchemaMismatch));
    assert_eq!(x.s.next_deadline(), None);
    assert_eq!(
        x.s.update(at(x.now + 1), &mut x.l).unwrap_err(),
        ServerError::SchemaMismatch
    );
    assert_eq!(x.s.leave(1).unwrap_err(), ServerError::SchemaMismatch);
}

#[test]
fn the_welcome_bound_is_exact() {
    let mut w = [0_u8; crate::wire::WELCOME_V2_MAX_LEN];
    let welcome = crate::wire::WelcomeV2 {
        tick_rate: crate::wire::TickRate::new(1000).unwrap(),
        snapshot_every_ticks: core::num::NonZeroU32::new(u32::MAX).unwrap(),
        server_tick: Some(Tick::MAX),
        sim_id: SIM,
        max_world_entities: core::num::NonZeroU32::new(1 << 20).unwrap(),
    };
    let mut wr = Writer::new(&mut w);
    crate::wire::encode_welcome_v2(&mut wr, &welcome).unwrap();
    assert_eq!(
        wr.len(),
        crate::wire::WELCOME_V2_MAX_LEN,
        "the bound is exact"
    );
}

// ---- loss recovery (M2-WP26) ----

/// The pickups a Snapshot wrote: those whose value the client's world changes on applying it. Every
/// pickup changes each tick here, so a write always shows.
fn written_by(world: &World, msg: &[u8]) -> Vec<u32> {
    let next = apply(world, msg, 1_000).expect("canonical");
    next.iter()
        .filter(|(i, e)| world.get(*i) != Some(*e))
        .map(|(i, _)| i.get())
        .collect()
}

/// A session whose budget writes a fraction of its changing pickups each Snapshot, converged: the
/// client holds every entity and has acknowledged the newest. Returns the acknowledged tick too.
fn rotating(pickups: u32) -> (S, World, u32, u32) {
    let small = ServerConfig::new()
        .with_max_snapshot_bytes(24 + 48)
        .unwrap();
    let c = ServerConfigV2::new(small, SIM, 1_000, 8, WORLD, GAME).unwrap();
    let mut x = S::new(Game::new().with_pickups(pickups), c);
    x.s.game_mut_for_test().churn = true;
    x.join(1, 1);
    let (mut world, mut seq) = (World::new(), 0);
    let seen = converge(&mut x, &mut world, 1_000, &mut seq, 80);
    assert_eq!(world.len() as u32, pickups + 1, "converged");
    let acked = seen.last().unwrap().tick.get();
    (x, world, seq, acked)
}

/// Runs to the next Snapshot and takes it.
fn next_snapshot(x: &mut S) -> Vec<u8> {
    for _ in 0..8 {
        x.run(1);
        if let Some(m) = x.snapshots(1).pop() {
            return m;
        }
    }
    panic!("no Snapshot in 8 ticks");
}

/// A write the client never got comes back to the top once a later ack shows it lost: its entities'
/// scores, cleared when the link took it, are restored, so the next Snapshot writes them before
/// the group whose turn it would be. Before M2-WP26 they waited a whole rotation, and a group whose
/// turns kept landing on lost Snapshots stayed frozen. The control acknowledges every Snapshot: no
/// score comes back, and the rotation goes on to the next group.
#[test]
fn a_lost_writes_scores_come_back_once_a_later_ack_shows_it_lost() {
    let scenario = |lose_first: bool| {
        let (mut x, mut world, mut seq, _) = rotating(30);
        let ack = |x: &mut S, m: &[u8], seq: &mut u32| {
            x.input(1, &input_msg(*seq, 0, Some(header_of(m).tick.get()), &[]))
                .unwrap();
            *seq += 1;
        };
        let m1 = next_snapshot(&mut x);
        let w1 = written_by(&world, &m1);
        if !lose_first {
            world = apply(&world, &m1, 1_000).unwrap();
            ack(&mut x, &m1, &mut seq);
        }
        let m2 = next_snapshot(&mut x);
        let w2 = written_by(&world, &m2);
        world = apply(&world, &m2, 1_000).unwrap();
        ack(&mut x, &m2, &mut seq);
        let m3 = next_snapshot(&mut x);
        let w3 = written_by(&world, &m3);
        let lost: Vec<u32> = w1.iter().copied().filter(|i| !w2.contains(i)).collect();
        (lost, w3, x.s.player_stats(1).unwrap().scores_restored)
    };
    let (lost, w3, restored) = scenario(true);
    assert!(
        lost.len() >= 5 && w3.len() >= 5,
        "the budget binds: {lost:?} {w3:?}"
    );
    if lost.len() >= w3.len() {
        assert!(
            w3.iter().all(|i| lost.contains(i)),
            "the next Snapshot writes the lost ones first: lost {lost:?}, written {w3:?}"
        );
    } else {
        assert!(lost.iter().all(|i| w3.contains(i)), "{lost:?} {w3:?}");
    }
    assert_eq!(restored, lost.len() as u64);
    let (delivered, control, restored) = scenario(false);
    assert_eq!(restored, 0, "the control: nothing restored");
    assert!(
        !control.iter().all(|i| delivered.contains(i)),
        "the control: the rotation moves on past a delivered write, {delivered:?} {control:?}"
    );
    assert_ne!(control, w3, "the restore is what changed the order");
}

/// An ack more than a history old still names a world the client holds (it acknowledges its newest), so
/// the server diffs against it instead of sending a full Snapshot from the empty world, which the byte
/// budget would cap and the client would take as its whole world: before M2-WP26 it kept about what one
/// Snapshot carries. Held through each way the ring can displace that record: a Snapshot sent, one
/// waiting on the link's queue, one the link refused.
#[test]
fn a_stale_ack_diffs_against_the_world_the_client_acknowledged() {
    #[derive(Clone, Copy, Debug)]
    enum Gap {
        Lost,
        Waited,
        Refused,
    }
    for gap in [Gap::Lost, Gap::Waited, Gap::Refused] {
        for (silent, stale) in [(40_u32, false), (80, true), (300, true)] {
            let (mut x, world, seq, acked) = rotating(60);
            let full_before = x.s.player_stats(1).unwrap().full_snapshots;
            match gap {
                Gap::Lost => {}
                Gap::Waited => x.l.queued.push(1),
                Gap::Refused => x.l.refuse_peer = Some((1, SendError::Backpressure)),
            }
            x.run(silent);
            x.l.take();
            x.l.queued.clear();
            x.l.refuse_peer = None;
            let m = next_snapshot(&mut x);
            let why = std::format!("{gap:?}, {silent} ticks");
            assert!(x.tick() - acked >= 64 || !stale, "{why}: stale");
            assert_eq!(
                header_of(&m).baseline,
                Some(Tick::new(acked).unwrap()),
                "{why}"
            );
            let next = apply(&world, &m, 1_000).unwrap();
            assert_eq!(
                next.len(),
                61,
                "{why}: the client keeps every entity it held"
            );
            let s = x.s.player_stats(1).unwrap();
            // Each Snapshot sent on it counts: the lost ones too, which the waited and refused never sent.
            assert_eq!(s.stale_baselines > 0, stale, "{why}");
            if !matches!(gap, Gap::Lost) {
                assert_eq!(s.stale_baselines, u64::from(stale), "{why}");
            }
            assert_eq!(s.full_snapshots, full_before, "{why}");

            // The ack moves on: the next Snapshot is on it, and nothing stale follows.
            let t = header_of(&m).tick.get();
            x.input(1, &input_msg(seq, 0, Some(t), &[])).unwrap();
            let m2 = next_snapshot(&mut x);
            assert_eq!(
                header_of(&m2).baseline,
                Some(Tick::new(t).unwrap()),
                "{why}"
            );
            assert_eq!(
                x.s.player_stats(1).unwrap().stale_baselines,
                s.stale_baselines,
                "{why}"
            );
        }
    }

    // A new connection holds no baseline, a pinned one included.
    let (mut x, _, _, acked) = rotating(60);
    x.run(80);
    x.s.leave(1).unwrap();
    x.join(2, 1);
    x.input(2, &input_msg(0, 0, Some(acked), &[])).unwrap();
    x.l.take();
    x.run(2);
    assert_eq!(header_of(&x.snapshots(2).pop().unwrap()).baseline, None);
}

/// Review round 1, F1: an ack that arrives after its Snapshot's slot was reused names no record, but the
/// ack before it is pinned and the client still holds that world: the Snapshot diffs against it rather than
/// going out full from the empty world.
#[test]
fn a_late_ack_whose_record_is_gone_diffs_against_the_ack_before_it() {
    // `silence`: ticks with nothing delivered either way after T was applied; `after`: ticks after the ack
    // of T arrives before the Snapshot judged.
    let case = |silence: u32, after: u32| {
        let (mut x, world, seq, acked) = rotating(60);
        let mut worlds = std::collections::BTreeMap::new();
        worlds.insert(acked, world.clone());
        // The client applies T, built on `acked`; its acks of T are all lost.
        let m = next_snapshot(&mut x);
        let t = header_of(&m).tick.get();
        assert_eq!(header_of(&m).baseline, Some(Tick::new(acked).unwrap()));
        worlds.insert(t, apply(&world, &m, 1_000).unwrap());
        x.run(silence);
        x.l.take();
        x.input(1, &input_msg(seq, 0, Some(t), &[])).unwrap();
        x.run(after);
        x.l.take();
        let m = next_snapshot(&mut x);
        let h = header_of(&m);
        let held = h.baseline.and_then(|b| {
            worlds
                .get(&b.get())
                .map(|w| apply(w, &m, 1_000).unwrap().len())
        });
        (
            acked,
            h.baseline.map(Tick::get),
            held,
            x.s.player_stats(1).unwrap(),
        )
    };
    // T's slot is reused before its ack arrives: the ack before it is the baseline.
    let (acked, baseline, held, s) = case(80, 0);
    assert_eq!(
        baseline,
        Some(acked),
        "on the world the client acknowledged before"
    );
    assert_eq!(held, Some(61), "the client keeps every entity it held");
    assert_eq!(s.older_baselines, 1);
    // The control: an ack arriving while its record is held is the baseline itself.
    let (_, baseline, _, s) = case(10, 0);
    assert!(baseline.is_some_and(|b| b > acked), "{baseline:?}");
    assert_eq!(s.older_baselines, 0);
    // A long silence alone changes nothing: the client's newest is still older than the slot's next tick.
    let (acked, baseline, held, _) = case(140, 0);
    assert_eq!((baseline, held), (Some(acked), Some(61)), "a long silence");
    // Nothing has been sent on the older world's slot, so the client still holds it, however long the ack stays.
    let (acked, baseline, held, _) = case(80, 300);
    assert_eq!(
        (baseline, held),
        (Some(acked), Some(61)),
        "held, however long"
    );
}

/// Review round 1, F3: a write that landed while a rewrite of it was in flight gives back nothing later.
/// Acks lag two Snapshots and every pickup is written in every Snapshot: each write is superseded before its
/// ack comes, and an ack at the superseded write's tick drops that part, so what a lost write would give
/// back stays within the last few writes' scores instead of growing for the session.
#[test]
fn the_carry_stays_bounded_while_acks_lag() {
    let mut x = S::new(Game::new().with_pickups(6), config());
    x.s.game_mut_for_test().churn = true;
    x.join(1, 1);
    let mut acks: std::collections::VecDeque<u32> = std::collections::VecDeque::new();
    let mut seq = 0;
    let mut most = 0;
    for k in 0..400 {
        x.run(1);
        for m in x.snapshots(1) {
            acks.push_back(header_of(&m).tick.get());
        }
        // Each ack reaches the server two Snapshots late.
        while acks.len() > 2 {
            let a = acks.pop_front().unwrap();
            x.input(1, &input_msg(seq, 0, Some(a), &[])).unwrap();
            seq += 1;
        }
        if k > 100 {
            for (_, c) in x.s.carries_for_test(0) {
                most = most.max(c);
            }
        }
    }
    assert!(most > 0, "the control: writes were in flight");
    // Each Snapshot adds 1 to an owed entity's score; three writes in flight at most.
    assert!(most <= 3, "a carry of {most} after 400 ticks");
}

/// Review round 1, F1, the rule itself: when a client whose newest is `ack` holds a pinned world.
#[test]
fn a_pinned_world_is_held_only_as_the_rule_says() {
    let t = |n: u32| Tick::new(n).unwrap();
    let pin = |acked: bool, shadow: Option<u32>| super::Pin {
        tick: t(100),
        record: Vec::new(),
        share: 0,
        acked,
        shadow: shadow.map(t),
    };
    use super::pin_holds as holds;
    assert!(holds(&pin(true, None), t(100)), "the ack's own");
    assert!(holds(&pin(true, None), t(240)), "an earlier ack's");
    assert!(!holds(&pin(false, None), t(180)), "never acknowledged");
    assert!(
        !holds(&pin(true, Some(228)), t(200)),
        "a Snapshot on its slot was sent, even after the client's newest: it may arrive first"
    );
    assert!(!holds(&pin(true, Some(228)), t(240)), "and before it");
    assert!(!holds(&pin(true, None), t(99)), "newer than the ack");
}

/// Review round 1, F1: what is pinned. A record newer than the ack is kept when the ring reuses its slot, and
/// becomes acknowledged when an ack names it; one the ack passed unnamed is dropped; a pin's Snapshots-sent range
/// grows with each Snapshot sent on it after it was pinned.
#[test]
fn records_past_the_ring_are_pinned_and_tracked() {
    let (mut x, _, seq, acked) = rotating(60);
    // Nothing more is sent for a while: the client's last Snapshot T waits on the link.
    let m = next_snapshot(&mut x);
    let t = header_of(&m).tick.get();
    x.l.queued.push(1);
    x.run(70);
    x.l.queued.clear();
    let pins = x.s.pins_for_test(0);
    assert!(
        pins.iter().any(|p| p.0 == t && !p.1),
        "T, newer than the ack, is kept: {pins:?}"
    );
    assert!(
        pins.iter().any(|p| p.0 == acked && p.1),
        "the ack's: {pins:?}"
    );
    // The ack names T: it is the baseline, and becomes acknowledged.
    x.input(1, &input_msg(seq, 0, Some(t), &[])).unwrap();
    let m2 = next_snapshot(&mut x);
    assert_eq!(header_of(&m2).baseline, Some(Tick::new(t).unwrap()));
    let pins = x.s.pins_for_test(0);
    assert!(pins.iter().any(|p| p.0 == t && p.1), "{pins:?}");
    assert_eq!(
        pins.iter().filter(|p| p.1).count(),
        1,
        "one acknowledged record, the newest: {pins:?}"
    );
    // An ack past a pin never acknowledged drops it.
    let (mut y, _, seq_y, _) = rotating(60);
    let my = next_snapshot(&mut y);
    let ty = header_of(&my).tick.get();
    y.l.queued.push(1);
    y.run(70);
    y.l.queued.clear();
    assert!(y.s.pins_for_test(0).iter().any(|p| p.0 == ty));
    let m4 = next_snapshot(&mut y);
    let newer = header_of(&m4).tick.get();
    y.input(1, &input_msg(seq_y, 0, Some(newer), &[])).unwrap();
    next_snapshot(&mut y);
    assert!(
        !y.s.pins_for_test(0).iter().any(|p| p.0 == ty),
        "{:?}",
        y.s.pins_for_test(0)
    );
}

/// A client as the reference one holds worlds: a 128-tick ring, a Snapshot applied in any order on a world it holds.
struct Held {
    worlds: crate::history::TickRing<World>,
    missing: u32,
}

impl Held {
    fn new(tick: u32, world: World) -> Self {
        let mut worlds = crate::history::TickRing::new(128).unwrap();
        worlds.set(Tick::new(tick).unwrap(), world).unwrap();
        Self { worlds, missing: 0 }
    }

    fn offer(&mut self, m: &[u8]) {
        let h = header_of(m);
        let empty = World::new();
        let base = match h.baseline {
            None => Some(&empty),
            Some(b) => self.worlds.get(b),
        };
        let Some(base) = base else {
            self.missing += 1;
            return;
        };
        let next = apply(base, m, 1_000).expect("canonical");
        // A newer tick in the slot refuses an older one, as the client's ring does.
        let _ = self.worlds.set(h.tick, next);
    }
}

/// Review round 2, G2: a Snapshot applied after a newer one could overwrite the world the server still builds on,
/// and then every Snapshot was dropped until the client closed `stalled`. A Snapshot on its own baseline's slot is
/// no longer sent, so a client that acknowledged a world holds it for as long as the server builds on it.
#[test]
fn a_reordered_snapshot_cannot_strand_the_client() {
    let (mut x, world, seq, p) = rotating(60);
    let mut c = Held::new(p, world);
    // Nothing reaches the client for 128 ticks.
    let mut kept = Vec::new();
    while x.tick() < p + 132 {
        x.run(1);
        kept.extend(x.snapshots(1));
    }
    let at = |n: u32| kept.iter().find(|m| header_of(m).tick.get() == n);
    assert!(at(p + 128).is_none(), "not sent on its own baseline's slot");
    assert_eq!(x.s.player_stats(1).unwrap().own_slot_skips, 1);
    let a = at(p + 130).expect("the next Snapshot goes").clone();
    let t = at(p + 126).expect("and the one before").clone();
    // The newer arrives first; the older after it; and the acks are all lost until the newer's record has gone.
    c.offer(&a);
    c.offer(&t);
    x.run(72);
    x.l.take();
    x.input(1, &input_msg(seq, 0, Some(p + 130), &[])).unwrap();
    for _ in 0..4 {
        let m = next_snapshot(&mut x);
        c.offer(&m);
    }
    assert_eq!(c.missing, 0, "every Snapshot was on a world it holds");
}

/// Review round 2, G2: a Snapshot on a kept world's slot, sent before the server knew the world was acknowledged,
/// disqualifies it: the client may have applied that Snapshot.
#[test]
fn a_snapshot_on_a_worlds_slot_disqualifies_it() {
    let (mut x, _, seq, _) = rotating(60);
    let m = next_snapshot(&mut x);
    let p = header_of(&m).tick.get();
    // Nothing is sent until P's slot comes round, so nothing displaces P from the pins.
    x.l.queued.push(1);
    while x.tick() + 1 < p + 128 {
        x.run(1);
    }
    x.l.queued.clear();
    x.l.take();
    let shadow = next_snapshot(&mut x);
    assert_eq!(header_of(&shadow).tick.get(), p + 128);
    x.input(1, &input_msg(seq, 0, Some(p), &[])).unwrap();
    let m = next_snapshot(&mut x);
    assert_eq!(
        header_of(&m).baseline,
        None,
        "not P, which the client may have displaced: full, as before: {:?}",
        x.s.pins_for_test(0)
    );
}

/// Review round 2, G3: a waited tick's displacement must not evict the record the newest ack names, which was only
/// marked acknowledged at the next send.
#[test]
fn a_waited_tick_keeps_the_record_the_ack_names() {
    let (mut x, _, seq, _) = rotating(60);
    x.run(80);
    x.l.take();
    let pins = x.s.pins_for_test(0);
    let named = pins
        .iter()
        .filter(|p| !p.1)
        .map(|p| p.0)
        .min()
        .expect("kept records newer than the ack");
    x.input(1, &input_msg(seq, 0, Some(named), &[])).unwrap();
    x.l.queued.push(1);
    x.run(2);
    x.l.queued.clear();
    x.l.take();
    let m = next_snapshot(&mut x);
    assert_eq!(header_of(&m).baseline, Some(Tick::new(named).unwrap()));
}

/// Review round 2, G4: a record must reach the pins before the client's history wraps, or a Snapshot on its slot
/// goes unseen. `history_ticks` above the client's history is refused.
#[test]
fn a_history_above_the_clients_is_refused() {
    let of = |n: u32| {
        ServerConfigV2::new(
            ServerConfig::new().with_history_ticks(n).unwrap(),
            SIM,
            100,
            1,
            WORLD,
            GAME,
        )
    };
    assert!(of(128).is_ok());
    assert_eq!(of(256).unwrap_err(), ServerError::Config);
}

/// Review round 2, G2: a cadence that is a multiple of 128 has every Snapshot on one slot, so a Snapshot on its
/// baseline's slot must still go, or nothing ever would.
#[test]
fn a_multiple_cadence_still_sends() {
    let base = ServerConfig::new().with_snapshot_every_ticks(128).unwrap();
    let mut x = S::new(
        Game::new().with_pickups(3),
        ServerConfigV2::new(base, SIM, 100, 8, WORLD, GAME).unwrap(),
    );
    x.join(1, 1);
    let mut seq = 0;
    for _ in 0..600 {
        x.run(1);
        for m in x.snapshots(1) {
            x.input(1, &input_msg(seq, 0, Some(header_of(&m).tick.get()), &[]))
                .unwrap();
            seq += 1;
        }
    }
    let st = x.s.player_stats(1).unwrap();
    assert!(st.snapshots_sent >= 4, "{st:?}");
    assert_eq!(st.own_slot_skips, 0);
}

/// Review round 2, G6: an ack naming a tick never sent has no record of its own. A kept world the client acknowledged
/// earlier and still holds is the baseline; with none, the Snapshot is full.
#[test]
fn an_ack_naming_a_tick_never_sent_has_no_record_of_its_own() {
    let (mut x, _, seq, acked) = rotating(60);
    x.run(70);
    x.l.take();
    assert!(x.s.pins_for_test(0).contains(&(acked, true)));
    x.input(1, &input_msg(seq, 0, Some(acked + 1), &[]))
        .unwrap();
    let m = next_snapshot(&mut x);
    assert_eq!(header_of(&m).baseline, Some(Tick::new(acked).unwrap()));
    assert_eq!(x.s.player_stats(1).unwrap().older_baselines, 1);

    let (mut y, _, seq, acked) = rotating(60);
    assert!(y.s.pins_for_test(0).is_empty());
    y.input(1, &input_msg(seq, 0, Some(acked + 1), &[]))
        .unwrap();
    let m = next_snapshot(&mut y);
    assert_eq!(header_of(&m).baseline, None);
}

/// Review PC1, CC1 (M2-WP19 fix round 1): a retained-versions reset never moves the tick window's
/// anchor. A client that joined more than 2¹⁵ ticks ago, acking all along, is reset and then sends no
/// ack for a tick: it is not closed `exhausted (tick_window)`. (The first reset cleared the ack, so the
/// window fell back to the join tick and closed it.)
#[test]
fn a_reset_client_long_past_its_join_keeps_its_tick_window() {
    let mut x = S::new(Game::new(), config());
    x.join(1, 1);
    let mut seq = 0;
    let mut acked;
    loop {
        x.run(100);
        acked = header_of(&x.snapshots(1).pop().unwrap()).tick.get();
        x.input(1, &input_msg(seq, 1, Some(acked), &[None]))
            .unwrap();
        seq += 1;
        if x.tick() > TICK_WINDOW as u32 + 200 {
            break;
        }
    }
    x.run(1);
    assert!(x.l.closed.is_empty());
    assert!(
        x.s.reset_retained_for_test(1),
        "the client had an acknowledged world to keep"
    );
    x.l.take();
    x.run(1);
    assert!(
        x.l.closed.is_empty(),
        "closed after a reset: {:?}",
        x.l.closed
    );
    // Its next Snapshot is a delta on the world it acknowledged, never full from empty.
    x.run(2);
    let last = x.snapshots(1).pop().unwrap();
    assert_eq!(header_of(&last).baseline, Some(Tick::new(acked).unwrap()));
}

/// Fix round 1, B1: the retained-versions limit never acts on a client with no ack yet: it has no
/// acknowledged world to keep, and a reset to empty would take its entities. A tick that ends over the
/// limit with no client left to reset is counted `retained_over`, never silent. Control: the same client
/// acknowledging is reset, to its acknowledged world.
#[test]
fn the_retained_limit_never_resets_a_client_with_no_ack_and_counts_the_tick_it_could_not_hold() {
    for acks in [false, true] {
        let mut x = S::new(Game::new().with_pickups(3), config());
        x.s.set_version_limit_for_test(1);
        x.join(1, 1);
        x.join(2, 2);
        for seq in 0..20 {
            x.run(2);
            let acked = acks.then(|| header_of(&x.snapshots(1).pop().unwrap()).tick.get());
            x.l.take();
            for peer in [1, 2] {
                x.input(peer, &input_msg(seq, 1, acked, &[None])).unwrap();
            }
        }
        let resets: u64 = [1, 2]
            .iter()
            .map(|w| x.s.identity_stats(&id(*w)).unwrap().baseline_resets)
            .sum();
        assert!(x.l.closed.is_empty());
        assert!(x.s.session_stats().retained_over > 0, "acks {acks}");
        assert_eq!(resets > 0, acks, "acks {acks}: {resets} resets");
        assert_eq!(x.s.session_stats().retained_resets, resets);
    }
}

/// M2-WP19 fix round 2, AB-1: choosing the offenders costs at most one visit per record per snapshot
/// tick, whatever the passes: each client's records are ranked once, never rescanned entry by entry per
/// pass. Eight clients at a spread of ack depths over a limit that forces resets every tick. (The
/// first fix round's choice rescanned every entry of every client's records on every pass: 38 ms a
/// tick at R64.)
#[test]
fn choosing_the_retained_limits_offenders_visits_each_record_once_a_tick() {
    let mut x = S::new(Game::new().with_pickups(30), config());
    x.s.set_version_limit_for_test(200);
    let players: u32 = 8;
    for p in 1..=players {
        x.join(p, u8::try_from(p).unwrap());
    }
    let mut sent: Vec<Vec<u32>> = vec![Vec::new(); players as usize];
    for seq in 0..120 {
        x.run(2);
        for (peer, r, m) in x.l.take() {
            if r == Reliability::Unreliable
                && let Some(v) = sent.get_mut(peer as usize - 1)
            {
                v.push(header_of(&m).tick.get());
            }
        }
        for p in 1..=players {
            // Client p acks the Snapshot p sends back.
            let mine = &sent[p as usize - 1];
            let ack = mine
                .len()
                .checked_sub(p as usize)
                .and_then(|i| mine.get(i))
                .copied();
            x.input(p, &input_msg(seq, 1, ack, &[None])).unwrap();
        }
    }
    let st = x.s.session_stats();
    assert!(st.retained_resets > 0, "the limit never acted: {st:?}");
    // The records a client can hold: the ring's slots its snapshot cadence fills (history ÷
    // gcd(every, history), as `reservation()` counts them) and the pins. A re-ranking per pass
    // visits them again.
    let (history, every) = (
        u64::from(config().base.history_ticks()),
        u64::from(config().base.snapshot_every_ticks().get()),
    );
    let (mut a, mut b) = (history, every);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    let records = u64::from(players) * (history / a + PINNED_RECORDS as u64);
    assert!(
        st.retained_visits_max <= records,
        "{} visits in one tick, over one per record ({records})",
        st.retained_visits_max
    );
    assert!(st.retained_visits_max > 0, "the instrument read nothing");
    // The choice read no ring record, its ranking, its resets and every exit included (fix rounds 5
    // and 6, EST4-2, EST5-2), counted where records are handed out.
    assert_eq!(
        x.s.choice_record_reads_for_test(),
        0,
        "the choice read ring records"
    );
    // Each choice ranks each client once, however many passes it resets in: more resets than
    // choices, so some choice made several passes.
    assert!(st.retained_resets > st.retained_choices, "{st:?}");
    assert_eq!(
        st.retained_ranked,
        u64::from(players) * st.retained_choices,
        "{st:?}"
    );
}

/// M2-WP19 fix round 3, AB2-1: a client's rank does not depend on who was built before it in the tick.
/// Two clients that join, play and ack alike hold alike: their ranks are equal. (A share read as each
/// record was built counted the first client's clones in the second client's holders, so the first
/// client ranked higher.) Larger pickups' worlds move, so the records carry and share versions.
#[test]
fn two_clients_alike_rank_alike_whatever_their_join_order() {
    let mut x = S::new(Game::new().with_pickups(30), config());
    x.s.read_shares_always();
    x.join(1, 1);
    x.join(2, 2);
    let mut sent: Vec<Vec<u32>> = vec![Vec::new(); 2];
    for seq in 0..60 {
        x.run(2);
        for (peer, r, m) in x.l.take() {
            if r == Reliability::Unreliable
                && let Some(v) = sent.get_mut(peer as usize - 1)
            {
                v.push(header_of(&m).tick.get());
            }
        }
        for p in 1..=2_u32 {
            // Both ack the Snapshot four back, so each carries a chain of its own baselines.
            let mine = &sent[p as usize - 1];
            let ack = mine.len().checked_sub(4).and_then(|i| mine.get(i)).copied();
            x.input(p, &input_msg(seq, 1, ack, &[None])).unwrap();
        }
    }
    let ranks = x.s.ranks_for_test();
    assert!(ranks[0] > 0, "nothing ranked: {ranks:?}");
    assert_eq!(ranks[0], ranks[1], "join order moved the rank");
}

/// M2-WP19 fix rounds 4 and 5, EST3-1: a periodic layout can line up with one tick's stride, and only
/// for that tick. A world of 64 entities whose every eighth (ids 0, 8, ...) is written fresh into the
/// record and whose others are carried, held by this record alone: at a tick whose salted offset is 0
/// the stride reads only fresh entries and the share is 0; at the other offsets it reads carried ones.
/// Since the estimate only orders the limit's candidates, the aligned tick changes an order and never
/// whether the limit acts (`netcore-dst`'s `with_every_estimate_zero_the_limit_still_holds`).
#[test]
fn a_periodic_layout_lines_up_with_the_stride_only_at_aligned_ticks() {
    use super::{Entity, Version};
    use std::rc::Rc;
    let live = Rc::new(core::cell::Cell::new(0_u64));
    let e = || Entity::new(1, &[0]).unwrap();
    let world: super::Record = (0..64_u32)
        .map(|id| (EntityId::new(id), Rc::new(Version::new(e(), &live))))
        .collect();
    let record: super::Record = world
        .iter()
        .map(|(id, v)| {
            if id.get().is_multiple_of(8) {
                (*id, Rc::clone(v))
            } else {
                (*id, Rc::new(Version::new(e(), &live)))
            }
        })
        .collect();
    let (mut zero, mut read) = (0, 0);
    for t in 1..=64 {
        let tick = Tick::new(t).unwrap();
        let share = super::record_share(&record, &world, tick);
        assert_eq!(share == 0, super::stride_offset(tick) == 0, "tick {t}");
        if share == 0 {
            zero += 1;
        } else {
            read += 1;
        }
    }
    // Both happen: the aligned ticks, and the rest, so the offset does move.
    assert!(zero > 0 && read > 0, "{zero} aligned ticks, {read} read");
}

/// M2-WP19 fix round 4, EST3-2, DOC3-8: shares are read only past half the limit's target. A session
/// far below it builds records whose shares are all 0; lowered so that its versions sit between half
/// the target and the target, its new records carry shares, and no reset is needed yet.
#[test]
fn shares_are_read_only_past_half_the_target() {
    let mut x = S::new(Game::new().with_pickups(30), config());
    x.join(1, 1);
    let mut sent = Vec::new();
    let step = |x: &mut S, seq: u32, sent: &mut Vec<u32>| {
        x.run(2);
        for (_, r, m) in x.l.take() {
            if r == Reliability::Unreliable {
                sent.push(header_of(&m).tick.get());
            }
        }
        let ack = sent.len().checked_sub(3).and_then(|i| sent.get(i)).copied();
        x.input(1, &input_msg(seq, 1, ack, &[None])).unwrap();
    };
    // Long enough for the ring to fill and the count to settle.
    for seq in 0..100 {
        step(&mut x, seq, &mut sent);
    }
    let below = x.s.ring_shares_for_test(1);
    assert!(!below.is_empty());
    assert!(
        below.iter().all(|s| *s == 0),
        "far below the gate: {below:?}"
    );
    // Between half the target and the target at every snapshot tick: the peak (the tick's world
    // counted) at two thirds of the target, the target the limit less the game's entity cap.
    let (_, _, peak) = x.s.retained_versions();
    let world = u64::from(config().max_game_entities.get());
    x.s.set_version_limit_for_test(peak * 3 / 2 + world);
    for seq in 100..140 {
        step(&mut x, seq, &mut sent);
    }
    let above = x.s.ring_shares_for_test(1);
    assert!(above.iter().any(|s| *s > 0), "past the gate: {above:?}");
    assert_eq!(x.s.session_stats().retained_resets, 0, "the limit acted");
}
