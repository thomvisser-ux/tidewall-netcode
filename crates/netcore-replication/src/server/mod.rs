//! The replication server (docs/m2/CONTRACTS.md C15 › Replication server). Security-class
//! (docs/m2/PLAN.md §3.1): it handles every client's input. [`ServerError`] and
//! [`PlayerStats`] are owned by M2-WP0; the server by M2-WP3 (item 1: acknowledged
//! baselines, the byte budget, priority accumulators, interest, the input queue) and
//! M2-WP16 (lag compensation and the view floor, rejoin, supersede).
//!
//! Only the server steps the game. Each snapshot is delta-encoded against the newest one the
//! client has acknowledged, within that client's own byte budget, so a congested client gets
//! fewer entity updates per snapshot and nobody else's stream changes. It names peers by
//! the C13 link's handle and decodes only through [`crate::wire`].

use core::fmt;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{MessageLink, MonotonicGuard, Time, TimeError};
use netcore_sim::{Authoritative, EntityId, InputContext, Meter, PlayerHandle, SimError, Tick};

use crate::clock::StepClock;
use crate::history::TickRing;
use crate::wire::{
    Entity, INPUTS_PER_PACKET, MAX_ENTITIES_PER_SNAPSHOT, MAX_ENTITY_LEN, SNAPSHOT_HEADER_MAX_LEN,
    SnapshotHeader, TickRate, WELCOME_MAX_LEN, Welcome, WireError, decode_input, encode_despawn,
    encode_entity, encode_snapshot, encode_welcome,
};
use crate::{bump, len64};

pub mod v2;

/// One client's counters (C15 › Per-client counters). Polled; each only grows except the
/// gauge noted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlayerStats {
    /// Ticks that repeated the previous input because the queue was empty.
    pub inputs_repeated: u64,
    /// Queued inputs evicted, oldest first, by a full queue: TS's `inputsDropped`, renamed
    /// `inputsEvicted` by M2PREP-C4 (TS first).
    pub inputs_evicted: u64,
    /// Snapshots sent.
    pub snapshots_sent: u64,
    /// Snapshots sent against the empty baseline.
    pub full_snapshots: u64,
    /// Entity updates the byte budget deferred to a later snapshot.
    pub entities_deferred: u64,
    /// Snapshot bytes sent.
    pub bytes_sent: u64,
    /// The largest snapshot sent, in bytes (a gauge).
    pub largest_snapshot_bytes: u64,
    /// Unreliable sends (Snapshot) the link refused.
    pub unreliable_refused: u64,
    /// v2: claims after the input's tick × 256, replaced by it (P.8).
    pub view_future: u64,
    /// v2: claims older than the floor or `maxRewindTicks` before the tick, replaced by that
    /// bound (P.8; SPEC §4.5's cheat signal).
    pub view_bounded: u64,
    /// v2: viewless inputs, given the bound (P.8).
    pub view_none: u64,
    /// v2: Inputs whose view run held more than one non-zero d (P.8's steady rule).
    pub view_unsteady: u64,
    /// v2: inputs dropped because `apply_input` faulted (resilience.md §3).
    pub fault_inputs: u64,
    /// v2: model closes the link refused: the connection was already gone.
    pub close_refused: u64,
    /// v2: snapshot ticks that sent this client nothing, its last Snapshot still queued unsent
    /// (`MessageLink::unreliable_queued`), as on the connection's floor.
    pub snapshots_waited: u64,
    /// v2: entities whose cleared score came back because the newest ack passed the Snapshot that
    /// wrote them without naming it (M2-WP26).
    pub scores_restored: u64,
    /// v2: Snapshots built on a baseline `history_ticks` or more old, the newest ack's record held past
    /// the ring (M2-WP26).
    pub stale_baselines: u64,
    /// v2: Snapshots built on an older ack's record because the newest ack named one the ring had
    /// already reused (M2-WP26).
    pub older_baselines: u64,
    /// v2: snapshot ticks that sent nothing because the tick shared the slot of the world the Snapshot would
    /// be built on, in a client's world history (M2-WP26, review round 2).
    pub own_slot_skips: u64,
    /// v2: times this client's baselines were reset to keep the session's retained entity versions
    /// within its reservation (M2WP26-RESERVATION-LAG), each to its newest acknowledged world: its next
    /// Snapshot was a delta on that world, taking no entity from it (M2-WP19 fix round 1).
    pub baseline_resets: u64,
}

/// A refused replication server call (C15). Codes `0x3900..=0x39FF`.
///
/// - A failure found before anything commits (a backward `now`, a bad config, an unknown or
///   already joined peer, a FATAL message) changes no state.
/// - `join` is atomic: if its Welcome cannot be sent (`Link`), the player is removed again
///   and the game's `on_leave` undoes its `on_join`.
/// - A `Sim` or `SchemaMismatch` error from `update` faults the session terminally: the
///   server keeps the error and every later call returns it. The long-term response is
///   M2-WP10's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerError {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed.
    TimeOverflow,
    /// A configuration value outside its domain.
    Config,
    /// `join` for a peer that is already in the session.
    AlreadyJoined,
    /// A call named a peer that is not in the session.
    UnknownPeer,
    /// The peer's message is FATAL (PROTOCOL §Model messages): the driver closes that
    /// connection.
    Fatal(WireError),
    /// The game's step or apply failed; the response is M2-WP10's (C14 › Faults).
    Sim(SimError),
    /// The link refused a reliable send (Welcome).
    Link(SendError),
    /// `join` when every `PlayerHandle` of the session has been assigned (handles are never
    /// reused).
    HandlesExhausted,
    /// The game returned an entity whose field count differs from its schema's for its type
    /// (TS: "does not match schema").
    SchemaMismatch,
    /// A message did not fit the server's buffers, which are sized for the largest Welcome
    /// and the configured snapshot budget, so no call reaches it (M2-WP3). From `update` it
    /// faults the session terminally, as `Sim` does.
    Encode(CodecError),
    /// A priority accumulator passed `u64::MAX`. Unreachable: a session has fewer than 2³²
    /// snapshot ticks, each adding less than 2³² (M2-WP3). Terminal, as `Sim` is.
    ScoreOverflow,
    /// A snapshot record refused by the player's history because its slot holds a later
    /// tick. Unreachable: the server stores records only at its current tick, the latest it
    /// has run (review M2-WP3 A). Terminal, as `Sim` is.
    HistoryOrder,
    /// The game returned two entities with one id (review M2-WP3 D; C14: ids are unique).
    /// Terminal, as `SchemaMismatch` is.
    DuplicateEntity,
    /// v2: `join` of a new identity when `max_players` identities hold handles. The handshake
    /// refuses it first (`session_full`, C13).
    SessionFull,
    /// v2: `join` after the session ended (C15v2 `SessionEnd`).
    SessionEnded,
    /// v2: `join` of an identity whose old connection has had no `leave`, against C13's order.
    IdentityLive,
    /// v2: the game's world passed its declared `max_game_entities`, past which the session's
    /// reservation no longer holds. A game's bug, no client's: terminal, as `SchemaMismatch` is.
    GameWorldTooLarge,
    /// A game's rewind named a view outside its tick and the history's `maxRewindTicks`
    /// ([`crate::lagcomp::LagCompensation`]). A history built with `for_server` never meets it.
    ViewOutOfBounds,
    /// A game's rewind named a tick its history does not hold: no rewind, never a failure.
    NoHistory,
    /// v2: a configuration declaring 0 bytes of game state (M2-E20: C15v2's `reservation` takes the
    /// game's own `max_state_mem_bytes`, with no 0 default).
    GameStateUndeclared,
    /// v2: a configuration whose declared game state is not the game's own
    /// `max_state_mem_bytes(max_players)` (M2-E20).
    GameStateDisagrees,
}

impl From<TimeError> for ServerError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

impl ErrorCode for ServerError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x3900,
            Self::TimeOverflow => 0x3901,
            Self::Config => 0x3902,
            Self::AlreadyJoined => 0x3903,
            Self::UnknownPeer => 0x3904,
            Self::Fatal(_) => 0x3905,
            Self::Sim(_) => 0x3906,
            Self::Link(_) => 0x3907,
            Self::HandlesExhausted => 0x3908,
            Self::SchemaMismatch => 0x3909,
            Self::Encode(_) => 0x390A,
            Self::ScoreOverflow => 0x390B,
            Self::DuplicateEntity => 0x390C,
            Self::HistoryOrder => 0x390D,
            Self::SessionFull => 0x390E,
            Self::SessionEnded => 0x390F,
            Self::IdentityLive => 0x3910,
            Self::ViewOutOfBounds => 0x3911,
            Self::NoHistory => 0x3912,
            Self::GameWorldTooLarge => 0x3913,
            Self::GameStateUndeclared => 0x3914,
            Self::GameStateDisagrees => 0x3915,
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Config => f.write_str("replication server config outside its domain"),
            Self::AlreadyJoined => f.write_str("peer already in the session"),
            Self::UnknownPeer => f.write_str("peer not in the session"),
            Self::Fatal(e) => write!(f, "fatal client message: {e}"),
            Self::Sim(e) => write!(f, "replication server: {e}"),
            Self::Link(e) => write!(f, "replication server send: {e}"),
            Self::HandlesExhausted => f.write_str("player handles exhausted"),
            Self::SchemaMismatch => f.write_str("entity does not match the schema"),
            Self::Encode(e) => write!(f, "replication server encode: {e}"),
            Self::ScoreOverflow => f.write_str("priority accumulator overflowed"),
            Self::HistoryOrder => f.write_str("snapshot record older than the history's"),
            Self::DuplicateEntity => f.write_str("the game returned one entity id twice"),
            Self::SessionFull => f.write_str("every player handle of the session is held"),
            Self::SessionEnded => f.write_str("the session has ended"),
            Self::IdentityLive => f.write_str("the identity's old connection has had no leave"),
            Self::ViewOutOfBounds => f.write_str("a rewind outside the view's bounds"),
            Self::NoHistory => f.write_str("a rewind to a tick the history does not hold"),
            Self::GameWorldTooLarge => f.write_str("the game's world passed max_game_entities"),
            Self::GameStateUndeclared => f.write_str("the configuration declares no game state"),
            Self::GameStateDisagrees => {
                f.write_str("the configuration's game state is not the game's own declaration")
            }
        }
    }
}

impl core::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fatal(e) => Some(e),
            Self::Sim(e) => Some(e),
            Self::Link(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

/// The replication server's configuration (C15 › Replication server), with TS's defaults,
/// which are also R32's and R64's values (docs/m2/PLAN.md §2.1). Every value is in its
/// domain: each setter refuses one outside it with [`ServerError::Config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    tick_rate: TickRate,
    snapshot_every_ticks: NonZeroU32,
    max_snapshot_bytes: u32,
    max_input_queue: NonZeroU32,
    history_ticks: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerConfig {
    /// The smallest `max_snapshot_bytes`: the 24 bytes TS reserves for the header.
    pub const MIN_SNAPSHOT_BYTES: u32 = 24;

    /// TS's defaults: 60 Hz, a snapshot every 2 ticks, 1100 bytes, a queue of 8 and a
    /// history of 64 ticks.
    #[must_use]
    #[allow(
        clippy::unwrap_used,
        reason = "consts: a None would fail the build, never a run"
    )]
    pub const fn new() -> Self {
        Self {
            tick_rate: TickRate::DEFAULT,
            snapshot_every_ticks: const { NonZeroU32::new(2).unwrap() },
            max_snapshot_bytes: 1100,
            max_input_queue: const { NonZeroU32::new(8).unwrap() },
            history_ticks: 64,
        }
    }

    /// The tick rate, 1..=1000 Hz.
    ///
    /// # Errors
    /// [`ServerError::Config`] outside it.
    pub fn with_tick_rate(self, hz: u32) -> Result<Self, ServerError> {
        let tick_rate = TickRate::new(hz).map_err(|_| ServerError::Config)?;
        Ok(Self { tick_rate, ..self })
    }

    /// A snapshot every `n ≥ 1` ticks.
    ///
    /// # Errors
    /// [`ServerError::Config`] for 0.
    pub fn with_snapshot_every_ticks(self, n: u32) -> Result<Self, ServerError> {
        let snapshot_every_ticks = NonZeroU32::new(n).ok_or(ServerError::Config)?;
        Ok(Self {
            snapshot_every_ticks,
            ..self
        })
    }

    /// The snapshot size target, TS's `maxSnapshotBytes`: each snapshot's despawns and
    /// updates fill at most `n − 24` bytes.
    ///
    /// # Errors
    /// [`ServerError::Config`] below 24, or when the worst-case Snapshot (its header of at
    /// most 20 bytes, plus a body of at most `max(n − 24, ⌊(n − 24) ÷ 4⌋ + 5)` bytes) would
    /// exceed the largest unreliable message (`MAX_UNRELIABLE`, 1164 bytes), so a Snapshot
    /// never meets C6's `TooLarge`.
    pub fn with_max_snapshot_bytes(self, n: u32) -> Result<Self, ServerError> {
        let budget = n
            .checked_sub(Self::MIN_SNAPSHOT_BYTES)
            .ok_or(ServerError::Config)?;
        let body = budget.max((budget / 4).wrapping_add(5));
        let worst = u64::from(body).wrapping_add(len64(SNAPSHOT_HEADER_MAX_LEN));
        if worst > len64(MAX_UNRELIABLE) {
            return Err(ServerError::Config);
        }
        Ok(Self {
            max_snapshot_bytes: n,
            ..self
        })
    }

    /// The input queue's depth per player, `n ≥ 1` (TS `maxInputQueue`, its jitter buffer).
    ///
    /// # Errors
    /// [`ServerError::Config`] for 0.
    pub fn with_max_input_queue(self, n: u32) -> Result<Self, ServerError> {
        let max_input_queue = NonZeroU32::new(n).ok_or(ServerError::Config)?;
        Ok(Self {
            max_input_queue,
            ..self
        })
    }

    /// The baselines kept per player, in ticks: a power of two, at most 2¹⁶.
    ///
    /// # Errors
    /// [`ServerError::Config`] otherwise.
    pub fn with_history_ticks(self, n: u32) -> Result<Self, ServerError> {
        if TickRing::<()>::new(n).is_none() {
            return Err(ServerError::Config);
        }
        Ok(Self {
            history_ticks: n,
            ..self
        })
    }

    /// The tick rate.
    #[must_use]
    pub const fn tick_rate(&self) -> TickRate {
        self.tick_rate
    }

    /// The snapshot interval, in ticks.
    #[must_use]
    pub const fn snapshot_every_ticks(&self) -> NonZeroU32 {
        self.snapshot_every_ticks
    }

    /// The snapshot size target, in bytes.
    #[must_use]
    pub const fn max_snapshot_bytes(&self) -> u32 {
        self.max_snapshot_bytes
    }

    /// The input queue's depth.
    #[must_use]
    pub const fn max_input_queue(&self) -> NonZeroU32 {
        self.max_input_queue
    }

    /// The baselines kept per player, in ticks.
    #[must_use]
    pub const fn history_ticks(&self) -> u32 {
        self.history_ticks
    }

    /// The body budget, `max_snapshot_bytes − 24`, which the setter keeps non-negative.
    fn budget(&self) -> Result<u32, ServerError> {
        self.max_snapshot_bytes
            .checked_sub(Self::MIN_SNAPSHOT_BYTES)
            .ok_or(ServerError::Config)
    }
}

/// What a player holds after a snapshot: every entity, in TS's `Map` insertion order (C15 ›
/// Order of the per-client records).
type Record = Vec<(EntityId, Arc<Entity>)>;

/// One player's server-side state (TS's `Client`).
#[derive(Debug)]
struct Player<P, I> {
    peer: P,
    handle: PlayerHandle,
    /// Inputs not yet applied, oldest first, at most `max_input_queue`.
    queue: VecDeque<(u32, I)>,
    highest_seq: Option<u32>,
    last_processed_seq: Option<u32>,
    last_input: I,
    ack_tick: Option<Tick>,
    view_tick_256: u32,
    /// For each snapshot tick: the world this player holds once it applies that snapshot.
    sent: TickRing<Record>,
    accumulators: BTreeMap<EntityId, u64>,
    stats: PlayerStats,
}

/// The per-snapshot scratch space, sized once from the configuration.
#[derive(Debug)]
struct Scratch {
    despawns: Vec<u8>,
    updates: Vec<u8>,
    message: Vec<u8>,
}

/// The authoritative replication server (C15 › Replication server; TS `ReplicationServer`),
/// generic over the game and the link's peer handle (C13).
#[derive(Debug)]
pub struct ReplicationServer<G: Authoritative, P> {
    game: G,
    config: ServerConfig,
    budget: u32,
    guard: MonotonicGuard,
    clock: StepClock,
    tick: Option<Tick>,
    /// In join order (TS's `Map` insertion order): a leave removes, a join appends.
    players: Vec<Player<P, G::Input>>,
    /// The next handle to assign; handles count up from 1 and are never reused.
    next_handle: u64,
    /// The terminal fault, once `update` has hit one.
    fault: Option<ServerError>,
    /// Storage for one Input's inputs.
    inputs: [G::Input; INPUTS_PER_PACKET],
    scratch: Scratch,
}

impl<G: Authoritative, P: Copy + Ord + core::fmt::Debug> ReplicationServer<G, P> {
    /// A server running `game` under `config`. The clock starts at the first `update`.
    ///
    /// # Errors
    /// [`ServerError::Config`] for a configuration whose budget does not fit this target's
    /// `usize` (none does on a supported target).
    pub fn new(game: G, config: ServerConfig) -> Result<Self, ServerError> {
        let budget = config.budget()?;
        let room = usize::try_from(budget).map_err(|_| ServerError::Config)?;
        let neutral = game.neutral_input();
        Ok(Self {
            inputs: core::array::from_fn(|_| neutral.clone()),
            scratch: Scratch {
                // Despawns stop once past a quarter of the budget, overshooting by one id.
                despawns: vec![0; (room / 4).wrapping_add(5)],
                // Updates stop at the budget, after trying one more entity.
                updates: vec![0; room.wrapping_add(MAX_ENTITY_LEN)],
                message: vec![0; MAX_UNRELIABLE],
            },
            game,
            config,
            budget,
            guard: MonotonicGuard::new(),
            clock: StepClock::new(config.tick_rate),
            tick: None,
            players: Vec::new(),
            next_handle: 1,
            fault: None,
        })
    }

    /// The game.
    #[must_use]
    pub const fn game(&self) -> &G {
        &self.game
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The last tick run, `None` before the first.
    #[must_use]
    pub const fn tick(&self) -> Option<Tick> {
        self.tick
    }

    /// The terminal fault, if `update` has hit one; every call then returns it.
    #[must_use]
    pub const fn fault(&self) -> Option<ServerError> {
        self.fault
    }

    /// `peer`'s counters, or `None` for a peer not in the session.
    #[must_use]
    pub fn player_stats(&self, peer: P) -> Option<PlayerStats> {
        self.player(peer).map(|p| p.stats)
    }

    /// How many handles the session has issued (review M2-WP3 E). Handles are never reused,
    /// so join and leave churn spends them for good: at the game's `max_handle()` every
    /// later join is `HandlesExhausted`. Limiting churn is the transport's admission
    /// (M2-WP19).
    #[must_use]
    pub const fn handles_issued(&self) -> u64 {
        self.next_handle.wrapping_sub(1)
    }

    /// `peer`'s handle, or `None` for a peer not in the session.
    #[must_use]
    pub fn handle(&self, peer: P) -> Option<PlayerHandle> {
        self.player(peer).map(|p| p.handle)
    }

    /// When `update` next has work: the next tick's due time, or, before the clock starts,
    /// the latest `now` seen (the first `update` starts the clock, so it is due at once).
    /// `None` once faulted, or when the next tick is past the last representable `Time`.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        if self.fault.is_some() {
            return None;
        }
        if !self.clock.started() {
            return Some(self.guard.last().unwrap_or(Time::ZERO));
        }
        self.clock.next_due()
    }

    fn player(&self, peer: P) -> Option<&Player<P, G::Input>> {
        self.players.iter().find(|p| p.peer == peer)
    }

    fn check_fault(&self) -> Result<(), ServerError> {
        self.fault.map_or(Ok(()), Err)
    }

    /// Adds `peer` to the session with the next handle, and sends it Welcome (TS `join`).
    /// Atomic: if the game refuses the player, nothing changes; if the Welcome cannot be
    /// sent, the game's `on_leave` undoes its `on_join` and the server is as before.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::AlreadyJoined`];
    /// [`ServerError::HandlesExhausted`] once the next handle would pass the game's
    /// `max_handle()` (C14); [`ServerError::Sim`] when the game's `on_join` refuses;
    /// [`ServerError::Link`] when the Welcome is refused (and [`ServerError::Sim`],
    /// terminal, if the game's `on_leave` then refuses to undo the join).
    pub fn join<L: MessageLink<Peer = P>>(
        &mut self,
        peer: P,
        link: &mut L,
    ) -> Result<PlayerHandle, ServerError> {
        self.check_fault()?;
        if self.player(peer).is_some() {
            return Err(ServerError::AlreadyJoined);
        }
        if self.next_handle > u64::from(self.game.max_handle()) {
            return Err(ServerError::HandlesExhausted);
        }
        let handle = u32::try_from(self.next_handle)
            .map(PlayerHandle::new)
            .map_err(|_| ServerError::HandlesExhausted)?;
        let sent = TickRing::new(self.config.history_ticks).ok_or(ServerError::Config)?;
        let welcome = Welcome {
            tick_rate: self.config.tick_rate,
            snapshot_every_ticks: self.config.snapshot_every_ticks,
            server_tick: self.tick,
        };
        let mut buf = [0_u8; WELCOME_MAX_LEN];
        let mut w = Writer::new(&mut buf);
        encode_welcome(&mut w, &welcome).map_err(ServerError::Encode)?;
        let msg = w.written().map_err(ServerError::Encode)?;
        self.game.on_join(handle).map_err(ServerError::Sim)?;
        if let Err(e) = link.send(peer, Reliability::Reliable, msg) {
            if let Err(undo) = self.game.on_leave(handle) {
                self.fault = Some(ServerError::Sim(undo));
                return Err(ServerError::Sim(undo));
            }
            return Err(ServerError::Link(e));
        }
        self.players.push(Player {
            peer,
            handle,
            queue: VecDeque::new(),
            highest_seq: None,
            last_processed_seq: None,
            last_input: self.game.neutral_input(),
            ack_tick: None,
            view_tick_256: 0,
            sent,
            accumulators: BTreeMap::new(),
            stats: PlayerStats::default(),
        });
        self.next_handle = self.next_handle.wrapping_add(1);
        Ok(handle)
    }

    /// Removes `peer` (TS `leave`), once the game's `on_leave` accepts it.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::UnknownPeer`]; [`ServerError::Sim`] when the
    /// game's `on_leave` refuses, and then nothing changes.
    pub fn leave(&mut self, peer: P) -> Result<(), ServerError> {
        self.check_fault()?;
        let i = self.index(peer)?;
        let handle = self
            .players
            .get(i)
            .map(|p| p.handle)
            .ok_or(ServerError::UnknownPeer)?;
        self.game.on_leave(handle).map_err(ServerError::Sim)?;
        self.players.remove(i);
        Ok(())
    }

    fn index(&self, peer: P) -> Result<usize, ServerError> {
        self.players
            .iter()
            .position(|p| p.peer == peer)
            .ok_or(ServerError::UnknownPeer)
    }

    /// One delivery from `peer`: an Input (TS `receive`). Its new inputs join the player's
    /// queue, which keeps the newest `max_input_queue` and evicts the oldest
    /// (`inputs_evicted`); the acknowledgement and the clamped view tick are recorded.
    ///
    /// TS trims the queue at the next tick; the port trims as inputs arrive, so it never
    /// holds more than its depth. At every tick the two hold the same inputs and have
    /// counted the same evictions.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::Backward`]; [`ServerError::UnknownPeer`];
    /// [`ServerError::Fatal`] for a message the server does not accept (C15 › FATAL checks),
    /// after which the driver closes the connection. Nothing changes on an error.
    pub fn receive(&mut self, now: Time, peer: P, msg: &[u8]) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        let tick = self.tick;
        let i = self.index(peer)?;
        let m = decode_input(self.game.input_codec(), msg, tick, &mut self.inputs)
            .map_err(ServerError::Fatal)?;
        let depth = self.config.max_input_queue.get();
        let p = self.players.get_mut(i).ok_or(ServerError::UnknownPeer)?;
        self.guard.advance(now)?;
        for (k, input) in (0..m.count).zip(self.inputs.iter()) {
            let Some(seq) = m.seq(k) else { break };
            if p.highest_seq.is_some_and(|h| seq <= h) {
                continue;
            }
            p.queue.push_back((seq, input.clone()));
            p.highest_seq = Some(seq);
            if len64(p.queue.len()) > u64::from(depth) {
                p.queue.pop_front();
                bump(&mut p.stats.inputs_evicted, 1);
            }
        }
        if let Some(a) = m.ack
            && p.ack_tick.is_none_or(|b| a > b)
        {
            p.ack_tick = Some(a);
        }
        p.view_tick_256 = m.view_tick_256_at(tick);
        Ok(())
    }

    /// Runs every tick due at `now` (TS `update`): each applies one input per player, steps
    /// the game, and on a snapshot tick sends each player its snapshot.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::Backward`] (nothing changes). A
    /// [`ServerError::Sim`], [`ServerError::SchemaMismatch`], [`ServerError::DuplicateEntity`],
    /// [`ServerError::Encode`], [`ServerError::ScoreOverflow`] or
    /// [`ServerError::HistoryOrder`] faults the session terminally (C15 › Error rules): the
    /// server keeps it, and every later call returns it. A refused Snapshot send is counted
    /// (`unreliable_refused`), never an error.
    pub fn update<L: MessageLink<Peer = P>>(
        &mut self,
        now: Time,
        link: &mut L,
    ) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        let (steps, clock) = self.clock.advance(now)?;
        self.guard.advance(now)?;
        self.clock = clock;
        for _ in 0..steps {
            if let Err(e) = self.run_tick(link) {
                self.fault = Some(e);
                return Err(e);
            }
        }
        Ok(())
    }

    /// One tick (TS `simulateTick`).
    fn run_tick<L: MessageLink<Peer = P>>(&mut self, link: &mut L) -> Result<(), ServerError> {
        let tick = match self.tick {
            None => Tick::ZERO,
            Some(t) => t.next().map_err(ServerError::Sim)?,
        };
        self.tick = Some(tick);
        for p in &mut self.players {
            let repeated = match p.queue.pop_front() {
                Some((seq, input)) => {
                    p.last_input = input;
                    p.last_processed_seq = Some(seq);
                    false
                }
                None => {
                    bump(&mut p.stats.inputs_repeated, 1);
                    true
                }
            };
            let ctx = InputContext {
                tick,
                view_tick_256: u64::from(p.view_tick_256),
                repeated,
            };
            let mut meter = Meter::new(self.game.max_apply_input_wu());
            self.game
                .apply_input(p.handle, &p.last_input, ctx, &mut meter)
                .map_err(ServerError::Sim)?;
        }
        let mut meter = Meter::new(self.game.max_step_wu());
        self.game.step(tick, &mut meter).map_err(ServerError::Sim)?;
        if !tick
            .get()
            .is_multiple_of(self.config.snapshot_every_ticks.get())
            || self.players.is_empty()
        {
            return Ok(());
        }
        let world = record_world(&self.game)?;
        let s = Snap {
            game: &self.game,
            history: self.config.history_ticks,
            budget: u64::from(self.budget),
            world: &world,
            tick,
        };
        for p in &mut self.players {
            s.send(&mut self.scratch, p, link)?;
        }
        Ok(())
    }
}

/// The game's entities now, each checked against the schema and for a repeated id, and copied
/// once, shared by every player's record.
fn record_world<G: Authoritative>(game: &G) -> Result<Record, ServerError> {
    let schema = game.schema();
    let mut seen = BTreeSet::new();
    game.entities()
        .map(|(id, e)| {
            // The record follows the game's order, so ids cannot be required sorted; each
            // must be unique (C14).
            if !seen.insert(id) {
                return Err(ServerError::DuplicateEntity);
            }
            let declared = schema.field_count(e.kind).map(|c| usize::from(c.get()));
            if declared != Some(e.fields.len()) {
                return Err(ServerError::SchemaMismatch);
            }
            let entity = Entity::new(e.kind, e.fields).map_err(|_| ServerError::SchemaMismatch)?;
            Ok((id, Arc::new(entity)))
        })
        .collect()
}

/// One snapshot tick's shared inputs.
struct Snap<'a, G> {
    game: &'a G,
    history: u32,
    budget: u64,
    world: &'a Record,
    tick: Tick,
}

impl<G: Authoritative> Snap<'_, G> {
    /// One player's snapshot (TS `sendSnapshot`): delta-encoded against the newest snapshot
    /// the player acknowledged, if the history still holds it, within the player's byte
    /// budget, the changed entities in priority order with starvation-free accumulators.
    fn send<P: Copy, L: MessageLink<Peer = P>>(
        &self,
        scratch: &mut Scratch,
        p: &mut Player<P, G::Input>,
        link: &mut L,
    ) -> Result<(), ServerError> {
        let empty: Record = Vec::new();
        let tick = self.tick;
        let within = |ack: Tick| {
            tick.get()
                .checked_sub(ack.get())
                .is_some_and(|d| d < self.history)
        };
        let (baseline, base) = match p.ack_tick.filter(|a| within(*a)) {
            Some(ack) => match p.sent.get(ack) {
                Some(b) => (Some(ack), b),
                None => (None, &empty),
            },
            None => (None, &empty),
        };
        let by_id: BTreeMap<EntityId, &Arc<Entity>> = base.iter().map(|(id, e)| (*id, e)).collect();

        // Visibility, and the changed entities with their accumulated scores.
        let mut visible = BTreeSet::new();
        let mut changed: Vec<(EntityId, &Arc<Entity>, u64)> = Vec::new();
        for (id, entity) in self.world {
            let priority = self
                .game
                .priority(p.handle, *id, entity.as_ref().as_ref())
                .map_err(ServerError::Sim)?;
            if priority == 0 {
                continue;
            }
            visible.insert(*id);
            if by_id.get(id).is_some_and(|b| ***b == **entity) {
                p.accumulators.remove(id);
                continue;
            }
            let held = p.accumulators.get(id).copied().unwrap_or(0);
            let score = held
                .checked_add(u64::from(priority))
                .ok_or(ServerError::ScoreOverflow)?;
            p.accumulators.insert(*id, score);
            changed.push((*id, entity, score));
        }
        p.accumulators.retain(|id, _| visible.contains(id));
        changed.sort_unstable_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));

        // Despawns: the baseline's entities no longer visible, in the record's order, until
        // they pass a quarter of the budget (TS `despawns.length > budget / 4`, exactly
        // `4 × length > budget` in integers).
        let mut despawned = BTreeSet::new();
        let mut d = Writer::new(&mut scratch.despawns);
        let mut despawn_count = 0_u32;
        for (id, _) in base {
            if visible.contains(id)
                || despawn_count >= MAX_ENTITIES_PER_SNAPSHOT
                || len64(d.len()).wrapping_mul(4) > self.budget
            {
                continue;
            }
            encode_despawn(&mut d, *id).map_err(ServerError::Encode)?;
            despawned.insert(*id);
            despawn_count = despawn_count.wrapping_add(1);
        }
        let despawns = d.written().map_err(ServerError::Encode)?;

        // Updates, by score, until the next one would pass the budget.
        let mut updated: BTreeMap<EntityId, &Arc<Entity>> = BTreeMap::new();
        let mut appended: Vec<(EntityId, &Arc<Entity>)> = Vec::new();
        let mut u = Writer::new(&mut scratch.updates);
        let mut update_count = 0_u32;
        for (i, (id, entity, _)) in changed.iter().enumerate() {
            let mark = u.len();
            let prev = by_id.get(id).map(|b| b.as_ref());
            encode_entity(&mut u, *id, prev, entity).map_err(ServerError::Encode)?;
            if len64(despawns.len()).wrapping_add(len64(u.len())) > self.budget
                || update_count >= MAX_ENTITIES_PER_SNAPSHOT
            {
                u.truncate(mark).map_err(ServerError::Encode)?;
                bump(
                    &mut p.stats.entities_deferred,
                    len64(changed.len().wrapping_sub(i)),
                );
                break;
            }
            updated.insert(*id, entity);
            if !by_id.contains_key(id) {
                appended.push((*id, entity));
            }
            p.accumulators.remove(id);
            update_count = update_count.wrapping_add(1);
        }
        let updates = u.written().map_err(ServerError::Encode)?;

        // The player's record: the baseline in its order, less the despawns, an updated
        // entity in its place, then the new ones in the order written (TS `new Map(base)`,
        // `delete`, `set`).
        let mut record: Record = Vec::with_capacity(base.len().wrapping_add(appended.len()));
        for (id, e) in base {
            if despawned.contains(id) {
                continue;
            }
            let e = updated.get(id).copied().unwrap_or(e);
            record.push((*id, Arc::clone(e)));
        }
        record.extend(appended.into_iter().map(|(id, e)| (id, Arc::clone(e))));

        let header = SnapshotHeader {
            tick,
            baseline,
            last_processed_seq: p.last_processed_seq,
        };
        let mut w = Writer::new(&mut scratch.message);
        encode_snapshot(
            &mut w,
            &header,
            despawn_count,
            despawns,
            update_count,
            updates,
        )
        .map_err(ServerError::Encode)?;
        let msg = w.written().map_err(ServerError::Encode)?;
        // The record is stored at the server's current tick, later than every earlier one
        // (`Tick::next`), so its slot never holds a newer tick.
        p.sent
            .set(tick, record)
            .map_err(|_| ServerError::HistoryOrder)?;
        match link.send(p.peer, Reliability::Unreliable, msg) {
            Ok(_) => {
                let s = &mut p.stats;
                bump(&mut s.snapshots_sent, 1);
                if baseline.is_none() {
                    bump(&mut s.full_snapshots, 1);
                }
                bump(&mut s.bytes_sent, len64(msg.len()));
                s.largest_snapshot_bytes = s.largest_snapshot_bytes.max(len64(msg.len()));
            }
            Err(_) => bump(&mut p.stats.unreliable_refused, 1),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
