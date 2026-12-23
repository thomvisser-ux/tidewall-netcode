//! The bandwidth record (docs/m2/PLAN.md §2.1; docs/m2/CONTRACTS.md C17, schema
//! `netcore-m2-bandwidth/1`). Owned by M2-WP5.
//!
//! Each reference session runs under DST v0 over the C7 endpoints and the C13 seam, once
//! per (condition, seed), for a warm-up and then the measured duration. Every model is
//! driven once per tick ([`crate::cadence::Paced`], 16,667 µs) and every endpoint flushes
//! once per tick (the same interval), so the packet rate is the tick rate (PLAN §2.1 ›
//! Rates). A client steps its model 1 µs before its endpoint's flush, as a game loop steps
//! and then flushes (TS's `runLockstep`); the server's per-connection flush grids start
//! when each connection is accepted.
//!
//! What is measured, per client and direction, in 1-second windows aligned to the end of
//! the warm-up: every datagram as its sender wrote it (the transmit trace, drained each
//! second and checked against the meter's per-link totals), with IPv4 (+28 B) and IPv6
//! (+48 B) header accounting; the model payload by message kind, as submitted at the C13
//! seam (the meter); the redundancy depth of every Inputs or Input message; and, for
//! replication, the server's snapshot counters. [`Record::to_json`] writes C17's record.
//!
//! Every value is an integer. A measurement with nothing to measure (a client that never
//! connected, an empty window) is [`DstError::Unmeasured`], never a clean zero.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use netcore_base::rng::Xoshiro128ss;
use netcore_lockstep::client::{Client, ClientConfig as LockstepClientConfig};
use netcore_lockstep::server::{Server, ServerConfig as LockstepServerConfig};
use netcore_lockstep::wire::TickRate;
use netcore_proto::Time;
use netcore_replication::client::{ClientConfig as ReplicationClientConfig, ReplicationClient};
use netcore_replication::server::{ReplicationServer, ServerConfig as ReplicationServerConfig};
use netcore_sim::arena::{Arena, bot_input};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{PlayerCount, Slot, Tick};

use crate::cadence::Paced;
use crate::lockstep::{self, Histogram};
use crate::meter::{Count, window_of};
use crate::network::{Conditions, Network, NetworkConfig, StreamMode, TokenRequest, TraceEntry};
use crate::node::{ClientModel, ServerModel};
use crate::replication;
use crate::stream::{StreamKind, stream_seed};
use crate::{DstError, NodeName, model_error};

/// C17's schema id.
pub const SCHEMA: &str = "netcore-m2-bandwidth/1";
/// The tick, and every driver's and endpoint's interval: 60 Hz rounded to the µs.
pub const TICK_US: u64 = 16_667;
/// The tick rate of every reference session (PLAN §2.1).
pub const TICK_RATE_HZ: u32 = 60;
/// IPv4 and UDP headers per datagram.
pub const IPV4_UDP_BYTES: u64 = 28;
/// IPv6 and UDP headers per datagram.
pub const IPV6_UDP_BYTES: u64 = 48;
/// A sealed packet's overhead: type, counter and tag (PROTOCOL §Sizes).
pub const SEALED_BYTES: u64 = 25;
/// The reliability header of a Data packet: `u16 seq | u16 ack | u32 ackBits`.
pub const RELIABILITY_HEADER_BYTES: u64 = 8;
/// A Data packet's type byte.
const DATA: u8 = 3;
/// A Data packet that carries no message: the sealed overhead and the reliability header.
const ACK_ONLY_LEN: usize = 33;
/// The server node's name.
pub const SERVER: &str = "server";
/// One second.
const SECOND_US: u64 = 1_000_000;

/// A link condition (PLAN §2.1 › Link conditions). The server node is perfect; each client
/// node gets the condition's one-way latency and loss, which the network applies to both
/// directions of its link, so the RTT is twice the latency and the loss is drawn once per
/// direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Condition {
    /// `C1`, `C2` or `C3`.
    pub id: &'static str,
    /// Whether the target binds on it.
    pub binding: bool,
    /// One-way latency, µs.
    pub one_way_latency_us: u64,
    /// Loss each way, ppm.
    pub loss_ppm: u32,
}

/// C1: RTT 40 ms, clean.
pub const C1: Condition = Condition {
    id: "C1",
    binding: true,
    one_way_latency_us: 20_000,
    loss_ppm: 0,
};
/// C2: RTT 150 ms, 2% loss each way.
pub const C2: Condition = Condition {
    id: "C2",
    binding: true,
    one_way_latency_us: 75_000,
    loss_ppm: 20_000,
};
/// C3: SPEC §5's R2 degraded profile (250 ms one way, 10% loss), on every client;
/// recorded for M2-WP10, not binding.
pub const C3: Condition = Condition {
    id: "C3",
    binding: false,
    one_way_latency_us: 250_000,
    loss_ppm: 100_000,
};

impl Condition {
    fn client(&self) -> Result<Conditions, DstError> {
        Conditions::new(self.one_way_latency_us, 0, self.loss_ppm, 0)
    }
}

/// A reference session's model and sizes (PLAN §2.1 › Reference sessions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelSpec {
    /// Lockstep over `arena`: 60 Hz, a hash every 30 ticks, a history of 1024 ticks and a
    /// maximum lead of 120.
    Lockstep {
        /// Players, 1..=32.
        players: u8,
        /// How often each client steps its model per tick.
        cadence: ClientCadence,
    },
    /// Replication over `arena_replicated`: 60 Hz, a snapshot every 2 ticks, an 1100-byte
    /// budget, an input queue of 8; `entities` avatars and moving pickups.
    Replication {
        /// Players.
        players: u32,
        /// Entities: one avatar per player, the rest moving pickups.
        entities: u32,
        /// The interest radius, or none (the binding case).
        interest_radius_mm: Option<NonZeroU32>,
    },
}

impl ModelSpec {
    /// The number of clients.
    #[must_use]
    pub fn players(&self) -> u32 {
        match *self {
            Self::Lockstep { players, .. } => u32::from(players),
            Self::Replication { players, .. } => players,
        }
    }
}

/// How often a lockstep client steps its model per tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientCadence {
    /// Once per tick: the record's cadence.
    One,
    /// Twice per tick (informative).
    Two,
}

impl ClientCadence {
    /// Updates per tick.
    #[must_use]
    pub const fn per_tick(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// A reference session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSpec {
    /// `L32`, `R32`, …
    pub id: &'static str,
    /// Whether a target is set for it.
    pub binding: bool,
    /// Its model and sizes.
    pub model: ModelSpec,
}

/// Lockstep's rates (PLAN §2.1; C15 › Lockstep server).
const HASH_INTERVAL: u32 = 30;
const HISTORY_TICKS: u32 = 1024;
const MAX_LEAD_TICKS: u32 = 120;
/// Replication's rates (TS's defaults; C15 › Replication server).
const SNAPSHOT_EVERY_TICKS: u32 = 2;
const MAX_SNAPSHOT_BYTES: u32 = 1100;
const MAX_INPUT_QUEUE: u32 = 8;

/// PLAN §2.1's reference sessions: L32, R32 and R64 bind; L2, L8, R8×100, R32 under an
/// interest radius, and L32 with its clients stepping twice per tick are informative.
#[must_use]
pub fn reference_sessions() -> Vec<SessionSpec> {
    vec![
        SessionSpec {
            id: "L32",
            binding: true,
            model: ModelSpec::Lockstep {
                players: 32,
                cadence: ClientCadence::One,
            },
        },
        SessionSpec {
            id: "R32",
            binding: true,
            model: ModelSpec::Replication {
                players: 32,
                entities: 500,
                interest_radius_mm: None,
            },
        },
        SessionSpec {
            id: "R64",
            binding: true,
            model: ModelSpec::Replication {
                players: 64,
                entities: 2000,
                interest_radius_mm: None,
            },
        },
        SessionSpec {
            id: "L2",
            binding: false,
            model: ModelSpec::Lockstep {
                players: 2,
                cadence: ClientCadence::One,
            },
        },
        SessionSpec {
            id: "L8",
            binding: false,
            model: ModelSpec::Lockstep {
                players: 8,
                cadence: ClientCadence::One,
            },
        },
        SessionSpec {
            id: "L32-u2",
            binding: false,
            model: ModelSpec::Lockstep {
                players: 32,
                cadence: ClientCadence::Two,
            },
        },
        SessionSpec {
            id: "R8x100",
            binding: false,
            model: ModelSpec::Replication {
                players: 8,
                entities: 100,
                interest_radius_mm: None,
            },
        },
        SessionSpec {
            id: "R32-radius",
            binding: false,
            model: ModelSpec::Replication {
                players: 32,
                entities: 500,
                interest_radius_mm: NonZeroU32::new(RADIUS_MM),
            },
        },
    ]
}

/// The informative interest radius: a quarter of the arena's side.
pub const RADIUS_MM: u32 = 25_000;

/// How a record is taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// The warm-up, whole seconds.
    pub warmup_s: u32,
    /// The measured duration, whole seconds.
    pub duration_s: u32,
    /// The seeds.
    pub seeds: Vec<u32>,
    /// The conditions.
    pub conditions: Vec<Condition>,
}

impl Method {
    /// PLAN §2.1's: 8 seeds × 120 s after a 10 s warm-up, at C1, C2 and C3.
    #[must_use]
    pub fn plan() -> Self {
        Self {
            warmup_s: 10,
            duration_s: 120,
            seeds: (1..=8).collect(),
            conditions: vec![C1, C2, C3],
        }
    }

    fn end_s(&self) -> Result<u32, DstError> {
        self.warmup_s
            .checked_add(self.duration_s)
            .ok_or(DstError::TimeOverflow)
    }
}

// ---- observation ------------------------------------------------------------------------

/// One client's traffic in one direction, over the measured windows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Flow {
    /// Per measured window: datagrams, UDP bytes, ack-only datagrams.
    windows: Vec<Win>,
    /// Model payload by kind (the first byte), as the seam accepted it.
    payload: BTreeMap<Option<u8>, Count>,
    /// Model payload the seam refused.
    refused: Count,
    /// Datagrams that are not Data packets.
    non_data: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Win {
    datagrams: u64,
    bytes: u64,
    ack_only: u64,
}

fn add(a: u64, b: u64) -> Result<u64, DstError> {
    a.checked_add(b).ok_or(DstError::MeterOverflow)
}

fn mul(a: u64, b: u64) -> Result<u64, DstError> {
    a.checked_mul(b).ok_or(DstError::MeterOverflow)
}

fn len64(n: usize) -> Result<u64, DstError> {
    u64::try_from(n).map_err(|_| DstError::MeterOverflow)
}

/// What a session's models report at one instant (for the measured difference).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Probe {
    /// Per client: inputs per Inputs or Input message, so far.
    redundancy: BTreeMap<NodeName, Histogram>,
    /// Replication only: the server's counters summed over players.
    snapshots: Option<SnapshotCounters>,
}

/// The replication server's snapshot counters, summed over players.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotCounters {
    /// Snapshots sent.
    pub snapshots: u64,
    /// Snapshots sent against the empty baseline.
    pub full_snapshots: u64,
    /// Snapshot bytes sent.
    pub bytes: u64,
    /// Entity updates the budget deferred.
    pub entities_deferred: u64,
    /// The largest snapshot any player was sent (a gauge).
    pub largest_bytes: u64,
}

impl SnapshotCounters {
    fn since(&self, earlier: &Self) -> Result<Self, DstError> {
        let d = |a: u64, b: u64| a.checked_sub(b).ok_or(DstError::MeterMismatch);
        Ok(Self {
            snapshots: d(self.snapshots, earlier.snapshots)?,
            full_snapshots: d(self.full_snapshots, earlier.full_snapshots)?,
            bytes: d(self.bytes, earlier.bytes)?,
            entities_deferred: d(self.entities_deferred, earlier.entities_deferred)?,
            largest_bytes: self.largest_bytes,
        })
    }
}

/// `later − earlier`, value by value.
fn histogram_since(later: &Histogram, earlier: &Histogram) -> Result<Histogram, DstError> {
    let mut out = Histogram::new();
    for (&v, &n) in later {
        let before = earlier.get(&v).copied().unwrap_or(0);
        let m = n.checked_sub(before).ok_or(DstError::MeterMismatch)?;
        if m > 0 {
            out.insert(v, m);
        }
    }
    if earlier.keys().any(|v| !later.contains_key(v)) {
        return Err(DstError::MeterMismatch);
    }
    Ok(out)
}

/// A session's network, whichever its models.
trait Session {
    /// Runs to `t`.
    fn run_until(&mut self, t: Time) -> Result<(), DstError>;
    /// Drains the trace's kept entries.
    fn take_entries(&mut self) -> Result<Vec<TraceEntry>, DstError>;
    /// The meter.
    fn meter(&self) -> &crate::Meter;
    /// Whether every client has started (lockstep: holds its State; replication: its
    /// Welcome).
    fn all_started(&self, clients: &[NodeName]) -> bool;
    /// The models' counters now.
    fn probe(&self, clients: &[NodeName]) -> Result<Probe, DstError>;
}

type LockstepNet = Network<Paced<lockstep::ServerNode<Arena>>, Paced<lockstep::ClientNode<Arena>>>;
type ReplicationNet = Network<
    Paced<replication::ServerNode<ArenaGame>>,
    Paced<replication::ClientNode<ArenaInputCodec>>,
>;

fn take<S: ServerModel, C: ClientModel>(
    n: &mut Network<S, C>,
) -> Result<Vec<TraceEntry>, DstError> {
    n.take_trace_entries().ok_or(DstError::InvalidSession)
}

impl Session for LockstepNet {
    fn run_until(&mut self, t: Time) -> Result<(), DstError> {
        Network::run_until(self, t)
    }
    fn take_entries(&mut self) -> Result<Vec<TraceEntry>, DstError> {
        take(self)
    }
    fn meter(&self) -> &crate::Meter {
        Network::meter(self)
    }
    fn all_started(&self, clients: &[NodeName]) -> bool {
        clients.iter().all(|c| {
            self.client_model(c)
                .is_some_and(|m| m.model.client.slot().is_some())
        })
    }
    fn probe(&self, clients: &[NodeName]) -> Result<Probe, DstError> {
        let mut p = Probe::default();
        for c in clients {
            let m = self.client_model(c).ok_or(DstError::UnknownNode)?;
            p.redundancy.insert(c.clone(), m.model.redundancy.clone());
        }
        Ok(p)
    }
}

impl Session for ReplicationNet {
    fn run_until(&mut self, t: Time) -> Result<(), DstError> {
        Network::run_until(self, t)
    }
    fn take_entries(&mut self) -> Result<Vec<TraceEntry>, DstError> {
        take(self)
    }
    fn meter(&self) -> &crate::Meter {
        Network::meter(self)
    }
    fn all_started(&self, clients: &[NodeName]) -> bool {
        clients.iter().all(|c| {
            self.client_model(c)
                .is_some_and(|m| m.model.client.welcome().is_some())
        })
    }
    fn probe(&self, clients: &[NodeName]) -> Result<Probe, DstError> {
        let mut p = Probe::default();
        for c in clients {
            let m = self.client_model(c).ok_or(DstError::UnknownNode)?;
            p.redundancy.insert(c.clone(), m.model.redundancy.clone());
        }
        let server = NodeName::new(SERVER)?;
        let model = &self
            .server_model(&server)
            .ok_or(DstError::UnknownNode)?
            .model;
        let conn = self.server(&server).ok_or(DstError::UnknownNode)?;
        let mut s = SnapshotCounters::default();
        for peer in conn.connections() {
            if let Some(st) = model.server.player_stats(peer) {
                s.snapshots = add(s.snapshots, st.snapshots_sent)?;
                s.full_snapshots = add(s.full_snapshots, st.full_snapshots)?;
                s.bytes = add(s.bytes, st.bytes_sent)?;
                s.entities_deferred = add(s.entities_deferred, st.entities_deferred)?;
                s.largest_bytes = s.largest_bytes.max(st.largest_snapshot_bytes);
            }
        }
        p.snapshots = Some(s);
        Ok(p)
    }
}

fn tick() -> Result<NonZeroU64, DstError> {
    NonZeroU64::new(TICK_US).ok_or(DstError::TimeOverflow)
}

/// The client names, `client-0` upward.
fn client_names(n: u32) -> Result<Vec<NodeName>, DstError> {
    (0..n)
        .map(|i| NodeName::new(&format!("client-{i}")))
        .collect()
}

fn network_config(seed: u32) -> NetworkConfig {
    NetworkConfig::new(seed)
        .with_streams(StreamMode::PerLink)
        .with_trace_entries(true)
}

/// The server model's grid: every tick from the first.
fn server_grid() -> Result<(Time, NonZeroU64), DstError> {
    Ok((Time::from_micros(TICK_US), tick()?))
}

/// A client's phase within the tick, in µs before its endpoint's flush (review F1): uniform
/// over `0..TICK_US`, ⌊d × TICK_US ÷ 2³²⌋ for d the first word of the client's `Driver`
/// stream (C16 › Streams), so it is fixed for the session and set by the seed and the name.
/// The bandwidth models draw nothing else from that stream.
fn client_phase_us(seed: u32, name: &NodeName) -> u64 {
    let d = Xoshiro128ss::seed(stream_seed(seed, StreamKind::Driver, name)).next();
    // d < 2³², so the product fits u64 and the quotient is below TICK_US.
    u64::from(d).wrapping_mul(TICK_US) >> 32
}

/// A client's grid: every tick, `1 + phase` µs before each of its endpoint's flushes (the
/// endpoint is created at virtual 0, so it flushes at k × tick). Each client steps at its own
/// time within the tick, as real clients' game loops do; a phase of 0 steps it 1 µs before
/// its flush, the best case for latency.
fn client_grid(seed: u32, name: &NodeName) -> Result<(Time, NonZeroU64), DstError> {
    let first = TICK_US
        .checked_sub(1)
        .and_then(|t| t.checked_sub(client_phase_us(seed, name)))
        .ok_or(DstError::TimeOverflow)?;
    Ok((Time::from_micros(first), tick()?))
}

/// The informative twice-per-tick client grid: from the client's phase (as
/// [`client_grid`]), every 8,333 µs (half a tick, rounded down), so an update always falls
/// in the 8.3 ms before each flush.
fn half_tick_grid(seed: u32, name: &NodeName) -> Result<(Time, NonZeroU64), DstError> {
    let (first, _) = client_grid(seed, name)?;
    Ok((
        first,
        NonZeroU64::new(TICK_US / 2).ok_or(DstError::TimeOverflow)?,
    ))
}

fn build_lockstep(
    players: u8,
    cadence: ClientCadence,
    seed: u32,
    cond: Condition,
) -> Result<LockstepNet, DstError> {
    let flush = tick()?;
    let count = PlayerCount::new(players).map_err(|e| model_error(&e))?;
    let rate = TickRate::new(TICK_RATE_HZ).ok_or(DstError::InvalidSession)?;
    let config = LockstepServerConfig::new(count, rate, seed)
        .with_hash_interval(HASH_INTERVAL)
        .and_then(|c| c.with_history_ticks(HISTORY_TICKS))
        .and_then(|c| c.with_max_lead_ticks(MAX_LEAD_TICKS))
        .map_err(|e| model_error(&e))?;
    let server = Server::new(Arena::new(), config).map_err(|e| model_error(&e))?;
    let (first, period) = server_grid()?;
    let mut net = Network::new(network_config(seed));
    net.add_server(
        SERVER,
        Conditions::PERFECT,
        Paced::new(
            lockstep::ServerNode::new(server, Arena::new(), false),
            first,
            period,
        ),
        |c| c.flush_interval_us = flush,
    )?;
    for (i, name) in client_names(u32::from(players))?.iter().enumerate() {
        let (first, period) = match cadence {
            ClientCadence::One => client_grid(seed, name)?,
            ClientCadence::Two => half_tick_grid(seed, name)?,
        };
        let client =
            Client::new(Arena::new(), LockstepClientConfig::new()).map_err(|e| model_error(&e))?;
        let node = lockstep::ClientNode::new(client, Arena::new(), bot_input, false);
        let id = u32::try_from(i)
            .ok()
            .and_then(|i| i.checked_add(1))
            .ok_or(DstError::TooManyNodes)?;
        net.add_client(
            name.as_str(),
            cond.client()?,
            TokenRequest::new(SERVER, id),
            Paced::new(node, first, period),
            |c| c.flush_interval_us = flush,
        )?;
    }
    Ok(net)
}

fn build_replication(
    players: u32,
    entities: u32,
    radius: Option<NonZeroU32>,
    seed: u32,
    cond: Condition,
) -> Result<ReplicationNet, DstError> {
    let flush = tick()?;
    let pickups = entities
        .checked_sub(players)
        .ok_or(DstError::InvalidSession)?;
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: radius,
    })
    .map_err(|e| model_error(&e))?;
    let config = ReplicationServerConfig::new()
        .with_tick_rate(TICK_RATE_HZ)
        .and_then(|c| c.with_snapshot_every_ticks(SNAPSHOT_EVERY_TICKS))
        .and_then(|c| c.with_max_snapshot_bytes(MAX_SNAPSHOT_BYTES))
        .and_then(|c| c.with_max_input_queue(MAX_INPUT_QUEUE))
        .map_err(|e| model_error(&e))?;
    let server = ReplicationServer::new(game, config).map_err(|e| model_error(&e))?;
    let (first, period) = server_grid()?;
    let mut net = Network::new(network_config(seed));
    net.add_server(
        SERVER,
        Conditions::PERFECT,
        Paced::new(replication::ServerNode::new(server, false), first, period),
        |c| c.flush_interval_us = flush,
    )?;
    let schema = arena_schema().map_err(|e| model_error(&e))?;
    for (i, name) in client_names(players)?.iter().enumerate() {
        let (first, period) = client_grid(seed, name)?;
        let config = ReplicationClientConfig::new(schema.clone(), ArenaInputCodec);
        let client = ReplicationClient::new(config).map_err(|e| model_error(&e))?;
        let table = bot_table(u32::try_from(i).map_err(|_| DstError::TooManyNodes)?)?;
        let node = replication::ClientNode::new(client, move |n| {
            // `table` holds one whole period of the bot's inputs (BOT_PERIOD entries), so
            // n mod BOT_PERIOD always indexes it; u32 → usize is lossless here.
            table[(n % BOT_PERIOD) as usize]
        })
        .rendering(replication::ts_render_delay_ticks(SNAPSHOT_EVERY_TICKS));
        let id = u32::try_from(i)
            .ok()
            .and_then(|i| i.checked_add(1))
            .ok_or(DstError::TooManyNodes)?;
        net.add_client(
            name.as_str(),
            cond.client()?,
            TokenRequest::new(SERVER, id),
            Paced::new(node, first, period),
            |c| c.flush_interval_us = flush,
        )?;
    }
    Ok(net)
}

/// The period of TS's `botInput` in its tick: its phase repeats every 12 × 9 ticks and its
/// boost every 30, so every input repeats after lcm(108, 30) = 540.
const BOT_PERIOD: u32 = 540;

/// One period of TS's `botInput(player, t)` for `t` in `0..540`, for any player (TS's
/// replication bots are numbered by client index, past the arena's 32 slots at R64).
/// netcore-sim's `bot_input` takes a `Slot` (below 32), so player p is played as slot
/// p − 30k at tick t + 210k, k = ⌊p ÷ 30⌋: both of TS's terms, t + 7p and t + p (mod 30),
/// are unchanged (7 × 30k = 210k, and 210k − 30k = 180k ≡ 0 mod 30).
fn bot_table(player: u32) -> Result<Vec<netcore_sim::arena::ArenaInput>, DstError> {
    let k = player / 30;
    let slot = u8::try_from(player % 30)
        .map_err(|_| DstError::TooManyNodes)
        .and_then(|p| Slot::new(p).map_err(|e| model_error(&e)))?;
    let shift = k.checked_mul(210).ok_or(DstError::TooManyNodes)?;
    (0..BOT_PERIOD)
        .map(|t| {
            let t = t.checked_add(shift).ok_or(DstError::TooManyNodes)?;
            Tick::new(t)
                .map(|t| bot_input(slot, t))
                .map_err(|e| model_error(&e))
        })
        .collect()
}

/// One run's measurements, before summary.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Observed {
    clients: Vec<NodeName>,
    up: BTreeMap<NodeName, Flow>,
    down: BTreeMap<NodeName, Flow>,
    redundancy: Histogram,
    snapshots: Option<SnapshotCounters>,
}

/// Checks the drained trace's per-window counts against the meter's, link by link, and that
/// every client sent something in every measured window. The trace and the meter record the
/// same datagrams at one point (`Network::route`), so a disagreement is a drain or windowing
/// defect in this module, not a second opinion on the wire.
///
/// # Errors
/// [`DstError::MeterMismatch`] for a window the two count differently;
/// [`DstError::Unmeasured`] for a link with no record or a window with no datagram.
fn check_windows(
    up: &BTreeMap<NodeName, Flow>,
    down: &BTreeMap<NodeName, Flow>,
    meter: &crate::Meter,
    server: &NodeName,
    warm: u64,
) -> Result<(), DstError> {
    for (dir, flows) in [(true, up), (false, down)] {
        for (c, f) in flows {
            let (src, dst) = if dir { (c, server) } else { (server, c) };
            let link = meter
                .links()
                .get(&(src.clone(), Some(dst.clone())))
                .ok_or(DstError::Unmeasured)?;
            for (i, win) in f.windows.iter().enumerate() {
                let w = add(warm, len64(i)?)?;
                let sent = link.get(&w).map(|l| l.sent).unwrap_or_default();
                if sent.datagrams != win.datagrams || sent.bytes != win.bytes {
                    return Err(DstError::MeterMismatch);
                }
                if win.datagrams == 0 {
                    return Err(DstError::Unmeasured);
                }
            }
        }
    }
    Ok(())
}

/// Runs a session for the method's warm-up and duration, observing every datagram.
fn observe<N: Session>(net: &mut N, players: u32, method: &Method) -> Result<Observed, DstError> {
    let clients = client_names(players)?;
    let server = NodeName::new(SERVER)?;
    let warm = u64::from(method.warmup_s);
    let windows = usize::try_from(method.duration_s).map_err(|_| DstError::MeterOverflow)?;
    let end = u64::from(method.end_s()?);
    let blank = Flow {
        windows: vec![Win::default(); windows],
        ..Flow::default()
    };
    let mut up: BTreeMap<NodeName, Flow> =
        clients.iter().map(|c| (c.clone(), blank.clone())).collect();
    let mut down = up.clone();
    let mut start = Probe::default();
    for s in 1..=end {
        net.run_until(Time::from_micros(mul(s, SECOND_US)?))?;
        for e in net.take_entries()? {
            let w = window_of(e.at);
            if w < warm || w >= end {
                continue;
            }
            let idx = usize::try_from(w.wrapping_sub(warm)).map_err(|_| DstError::MeterOverflow)?;
            let flow = if e.src == server {
                let dst = e.dst.as_ref().ok_or(DstError::MeterMismatch)?;
                down.get_mut(dst).ok_or(DstError::MeterMismatch)?
            } else if e.dst.as_ref() == Some(&server) {
                up.get_mut(&e.src).ok_or(DstError::MeterMismatch)?
            } else {
                return Err(DstError::MeterMismatch);
            };
            let win = flow.windows.get_mut(idx).ok_or(DstError::MeterMismatch)?;
            win.datagrams = add(win.datagrams, 1)?;
            win.bytes = add(win.bytes, len64(e.bytes.len())?)?;
            if e.bytes.first() != Some(&DATA) {
                flow.non_data = add(flow.non_data, 1)?;
            } else if e.bytes.len() == ACK_ONLY_LEN {
                win.ack_only = add(win.ack_only, 1)?;
            }
        }
        if s == warm {
            if !net.all_started(&clients) {
                return Err(DstError::Unmeasured);
            }
            start = net.probe(&clients)?;
        }
    }
    let finish = net.probe(&clients)?;
    let meter = net.meter();
    check_windows(&up, &down, meter, &server, warm)?;
    // Model payload, as submitted at the seam: a client's to the server, the server's to
    // each client.
    for (node, record) in meter.payload_record() {
        for ((w, dst, key), p) in record {
            if *w < warm || *w >= end {
                continue;
            }
            let flow = if *node == server {
                let d = dst.as_ref().ok_or(DstError::MeterMismatch)?;
                down.get_mut(d).ok_or(DstError::MeterMismatch)?
            } else if dst.as_ref() == Some(&server) {
                up.get_mut(node).ok_or(DstError::MeterMismatch)?
            } else {
                return Err(DstError::MeterMismatch);
            };
            let c = flow.payload.entry(key.kind).or_default();
            c.datagrams = add(c.datagrams, p.accepted.datagrams)?;
            c.bytes = add(c.bytes, p.accepted.bytes)?;
            flow.refused.datagrams = add(flow.refused.datagrams, p.refused.datagrams)?;
            flow.refused.bytes = add(flow.refused.bytes, p.refused.bytes)?;
        }
    }
    let mut redundancy = Histogram::new();
    for c in &clients {
        let later = finish.redundancy.get(c).ok_or(DstError::Unmeasured)?;
        let earlier = start.redundancy.get(c).ok_or(DstError::Unmeasured)?;
        for (v, n) in histogram_since(later, earlier)? {
            let e = redundancy.entry(v).or_insert(0);
            *e = add(*e, n)?;
        }
    }
    let snapshots = match (finish.snapshots, start.snapshots) {
        (Some(a), Some(b)) => Some(a.since(&b)?),
        (None, None) => None,
        _ => return Err(DstError::MeterMismatch),
    };
    Ok(Observed {
        clients,
        up,
        down,
        redundancy,
        snapshots,
    })
}

// ---- summary ------------------------------------------------------------------------------

/// The nearest-rank percentile: the ⌈p ÷ 100 × n⌉-th smallest of `sorted` (C17).
///
/// # Errors
/// [`DstError::Unmeasured`] for an empty sample.
pub fn percentile(sorted: &[u64], p: u64) -> Result<u64, DstError> {
    let n = len64(sorted.len())?;
    if n == 0 {
        return Err(DstError::Unmeasured);
    }
    let rank = mul(p, n)?.div_ceil(100).max(1);
    let i = usize::try_from(rank.wrapping_sub(1)).map_err(|_| DstError::MeterOverflow)?;
    sorted.get(i).copied().ok_or(DstError::Unmeasured)
}

/// The nearest-rank percentile of a histogram.
fn histogram_percentile(h: &Histogram, p: u64) -> Result<u32, DstError> {
    let n = h.values().try_fold(0_u64, |a, &b| add(a, b))?;
    if n == 0 {
        return Err(DstError::Unmeasured);
    }
    let rank = mul(p, n)?.div_ceil(100).max(1);
    let mut seen = 0_u64;
    for (&v, &k) in h {
        seen = add(seen, k)?;
        if seen >= rank {
            return Ok(v);
        }
    }
    Err(DstError::Unmeasured)
}

/// p50, p99 and the maximum of a sample.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Spread {
    /// The median.
    pub p50: u64,
    /// The 99th percentile.
    pub p99: u64,
    /// The maximum.
    pub max: u64,
}

impl Spread {
    fn of(mut v: Vec<u64>) -> Result<Self, DstError> {
        v.sort_unstable();
        Ok(Self {
            p50: percentile(&v, 50)?,
            p99: percentile(&v, 99)?,
            max: percentile(&v, 100)?,
        })
    }
}

/// One direction of one run, over every client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectionRecord {
    /// IPv4 bytes per client-window, pooled over clients.
    pub ipv4: Spread,
    /// IPv6 bytes per client-window, pooled over clients.
    pub ipv6: Spread,
    /// The largest and smallest per-client p99, IPv4.
    pub ipv4_client_p99: (u64, u64),
    /// The largest and smallest per-client p99, IPv6.
    pub ipv6_client_p99: (u64, u64),
    /// Datagrams per client-window, pooled.
    pub pps: Spread,
    /// Datagrams.
    pub datagrams: u64,
    /// Data packets carrying no message.
    pub ack_only: u64,
    /// Datagrams that are not Data packets.
    pub non_data: u64,
    /// UDP payload bytes.
    pub udp_bytes: u64,
    /// Model payload by kind, as the seam accepted it.
    pub payload: BTreeMap<Option<u8>, Count>,
    /// Model payload the seam refused.
    pub refused: Count,
    /// Inputs per Inputs or Input message (upstream only): p50 and the maximum.
    pub redundancy: Option<(u32, u32)>,
}

impl DirectionRecord {
    /// The model payload's bytes.
    fn payload_bytes(&self) -> Result<u64, DstError> {
        self.payload.values().try_fold(0, |a, c| add(a, c.bytes))
    }

    /// Framing and retransmission: UDP bytes less the sealed overhead, the reliability
    /// headers and the model payload. Signed: an unreliable message the seam accepted but
    /// no flush carried, or a message submitted in the window before the one its datagram
    /// left in, counts against it.
    fn residual(&self) -> Result<i128, DstError> {
        let sealed = mul(self.datagrams, SEALED_BYTES)?;
        let data = self
            .datagrams
            .checked_sub(self.non_data)
            .ok_or(DstError::MeterMismatch)?;
        let header = mul(data, RELIABILITY_HEADER_BYTES)?;
        Ok(i128::from(self.udp_bytes)
            - i128::from(sealed)
            - i128::from(header)
            - i128::from(self.payload_bytes()?))
    }
}

fn summarize(
    flows: &BTreeMap<NodeName, Flow>,
    redundancy: Option<&Histogram>,
) -> Result<DirectionRecord, DstError> {
    let mut r = DirectionRecord::default();
    let (mut v4, mut v6, mut pps) = (Vec::new(), Vec::new(), Vec::new());
    let mut c4 = Vec::new();
    let mut c6 = Vec::new();
    for f in flows.values() {
        let (mut f4, mut f6) = (Vec::new(), Vec::new());
        for w in &f.windows {
            let b4 = add(w.bytes, mul(w.datagrams, IPV4_UDP_BYTES)?)?;
            let b6 = add(w.bytes, mul(w.datagrams, IPV6_UDP_BYTES)?)?;
            f4.push(b4);
            f6.push(b6);
            pps.push(w.datagrams);
            r.datagrams = add(r.datagrams, w.datagrams)?;
            r.ack_only = add(r.ack_only, w.ack_only)?;
            r.udp_bytes = add(r.udp_bytes, w.bytes)?;
        }
        v4.extend_from_slice(&f4);
        v6.extend_from_slice(&f6);
        c4.push(Spread::of(f4)?.p99);
        c6.push(Spread::of(f6)?.p99);
        r.non_data = add(r.non_data, f.non_data)?;
        for (k, c) in &f.payload {
            let e = r.payload.entry(*k).or_default();
            e.datagrams = add(e.datagrams, c.datagrams)?;
            e.bytes = add(e.bytes, c.bytes)?;
        }
        r.refused.datagrams = add(r.refused.datagrams, f.refused.datagrams)?;
        r.refused.bytes = add(r.refused.bytes, f.refused.bytes)?;
    }
    r.ipv4 = Spread::of(v4)?;
    r.ipv6 = Spread::of(v6)?;
    r.pps = Spread::of(pps)?;
    let minmax = |v: &[u64]| -> Result<(u64, u64), DstError> {
        Ok((
            v.iter().copied().max().ok_or(DstError::Unmeasured)?,
            v.iter().copied().min().ok_or(DstError::Unmeasured)?,
        ))
    };
    r.ipv4_client_p99 = minmax(&c4)?;
    r.ipv6_client_p99 = minmax(&c6)?;
    if let Some(h) = redundancy {
        r.redundancy = Some((histogram_percentile(h, 50)?, histogram_percentile(h, 100)?));
    }
    Ok(r)
}

/// The server's per-session egress, per window, both header accountings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Egress {
    /// IPv4 bytes per window.
    pub ipv4: Spread,
    /// IPv6 bytes per window.
    pub ipv6: Spread,
}

fn egress(down: &BTreeMap<NodeName, Flow>, windows: usize) -> Result<Egress, DstError> {
    let mut d = vec![0_u64; windows];
    let mut b = vec![0_u64; windows];
    for f in down.values() {
        for (i, w) in f.windows.iter().enumerate() {
            let di = d.get_mut(i).ok_or(DstError::MeterMismatch)?;
            *di = add(*di, w.datagrams)?;
            let bi = b.get_mut(i).ok_or(DstError::MeterMismatch)?;
            *bi = add(*bi, w.bytes)?;
        }
    }
    let at = |h: u64| -> Result<Vec<u64>, DstError> {
        d.iter()
            .zip(&b)
            .map(|(&n, &x)| add(x, mul(n, h)?))
            .collect()
    };
    Ok(Egress {
        ipv4: Spread::of(at(IPV4_UDP_BYTES)?)?,
        ipv6: Spread::of(at(IPV6_UDP_BYTES)?)?,
    })
}

/// One run: a condition and a seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    /// The condition.
    pub condition: Condition,
    /// The seed.
    pub seed: u32,
    /// Client → server.
    pub up: DirectionRecord,
    /// Server → client.
    pub down: DirectionRecord,
    /// The server's per-session egress.
    pub egress: Egress,
    /// Replication only: the server's snapshot counters over the measured duration.
    pub snapshots: Option<SnapshotCounters>,
}

/// Runs one session at one condition and seed.
///
/// # Errors
/// The run's [`DstError`]: a model's error, an endpoint's, or [`DstError::Unmeasured`] or
/// [`DstError::MeterMismatch`] when the measurement fails its own checks.
pub fn run(
    session: &SessionSpec,
    condition: Condition,
    seed: u32,
    method: &Method,
) -> Result<RunRecord, DstError> {
    let players = session.model.players();
    let observed = match session.model {
        ModelSpec::Lockstep { players, cadence } => {
            let mut net = build_lockstep(players, cadence, seed, condition)?;
            observe(&mut net, u32::from(players), method)?
        }
        ModelSpec::Replication {
            players,
            entities,
            interest_radius_mm,
        } => {
            let mut net =
                build_replication(players, entities, interest_radius_mm, seed, condition)?;
            observe(&mut net, players, method)?
        }
    };
    if len64(observed.clients.len())? != u64::from(players) {
        return Err(DstError::MeterMismatch);
    }
    let windows = usize::try_from(method.duration_s).map_err(|_| DstError::MeterOverflow)?;
    Ok(RunRecord {
        condition,
        seed,
        up: summarize(&observed.up, Some(&observed.redundancy))?,
        down: summarize(&observed.down, None)?,
        egress: egress(&observed.down, windows)?,
        snapshots: observed.snapshots,
    })
}

// ---- message density (M2-WP8's budget premise) ---------------------------------------------

/// One direction's per-window maxima over every client link and measured window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowMaxima {
    /// The most datagrams one directed link carried in one window.
    pub datagrams: u64,
    /// By model message kind (its first byte): the most messages one node submitted for one
    /// peer in one window. An empty message has no kind and is not counted.
    pub messages: BTreeMap<u8, u64>,
}

/// Runs `session` at `condition` and `seed` for `method`'s warm-up and duration, and returns
/// the per-window maxima (up, down). M2-WP8's byte budget (`docs/m2/design/wire-v2.md`
/// §8.2) counts a per-message growth in every packet of the busiest window, which bounds a
/// window's growth only if no window holds more messages of one kind than that; its test
/// checks this per window here, where the record keeps only run totals (review L).
///
/// # Errors
/// The run's [`DstError`], or [`DstError::MeterMismatch`] for a link that names neither
/// end as the server.
pub fn window_maxima(
    session: &SessionSpec,
    condition: Condition,
    seed: u32,
    method: &Method,
) -> Result<(WindowMaxima, WindowMaxima), DstError> {
    match session.model {
        ModelSpec::Lockstep { players, cadence } => {
            let mut net = build_lockstep(players, cadence, seed, condition)?;
            maxima(&mut net, method)
        }
        ModelSpec::Replication {
            players,
            entities,
            interest_radius_mm,
        } => {
            let mut net =
                build_replication(players, entities, interest_radius_mm, seed, condition)?;
            maxima(&mut net, method)
        }
    }
}

fn maxima<N: Session>(
    net: &mut N,
    method: &Method,
) -> Result<(WindowMaxima, WindowMaxima), DstError> {
    let server = NodeName::new(SERVER)?;
    let warm = u64::from(method.warmup_s);
    let end = u64::from(method.end_s()?);
    for s in 1..=end {
        net.run_until(Time::from_micros(mul(s, SECOND_US)?))?;
        // Drained only to bound memory; the meter holds what this measures.
        net.take_entries()?;
    }
    let meter = net.meter();
    let (mut up, mut down) = (WindowMaxima::default(), WindowMaxima::default());
    for ((src, dst), record) in meter.links() {
        let into = if *src == server {
            &mut down
        } else if dst.as_ref() == Some(&server) {
            &mut up
        } else {
            return Err(DstError::MeterMismatch);
        };
        for (w, link) in record {
            if (warm..end).contains(w) {
                into.datagrams = into.datagrams.max(link.sent.datagrams);
            }
        }
    }
    for (node, record) in meter.payload_record() {
        let into = if *node == server { &mut down } else { &mut up };
        for ((w, _, key), p) in record {
            let Some(kind) = key.kind else { continue };
            if (warm..end).contains(w) {
                let m = into.messages.entry(kind).or_insert(0);
                *m = (*m).max(p.accepted.datagrams);
            }
        }
    }
    Ok((up, down))
}

// ---- targets -------------------------------------------------------------------------------

/// One binding session's target in one direction (PLAN §2.1 › Target rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// The largest per-client IPv6 p99 window over the binding conditions and every seed,
    /// bytes per second.
    pub max_p99_ipv6: u64,
    /// Where it was found.
    pub condition: &'static str,
    /// Its seed.
    pub seed: u32,
    /// ⌈1.10 × `max_p99_ipv6` × 8 ÷ 1000⌉, kbit/s.
    pub kbit_per_s: u64,
    /// The pooled p50 packet rate of the run that set it.
    pub pps: u64,
    /// The v1 overhead share at the IPv6 layer over the binding runs: everything but the
    /// model payload, ppm.
    pub overhead_ppm: u64,
    /// The per-packet allowance before rounding, 10% of `max_p99_ipv6` ÷ `pps`, millibytes.
    pub allowance_mb: u64,
    /// The allowance after rounding to whole kbit/s, (target − `max_p99_ipv6`) ÷ `pps`,
    /// millibytes.
    pub allowance_rounded_mb: u64,
}

/// ⌈1.10 × `bytes_per_s` × 8 ÷ 1000⌉ kbit/s, in integers: ⌈88 × bytes ÷ 10⁴⌉.
///
/// # Errors
/// [`DstError::MeterOverflow`].
pub fn target_kbit(bytes_per_s: u64) -> Result<u64, DstError> {
    Ok(mul(bytes_per_s, 88)?.div_ceil(10_000))
}

fn target(runs: &[RunRecord], up: bool) -> Result<Target, DstError> {
    let mut best: Option<&RunRecord> = None;
    let mut max = 0;
    let (mut total, mut payload) = (0_u64, 0_u64);
    for r in runs.iter().filter(|r| r.condition.binding) {
        let d = if up { &r.up } else { &r.down };
        if best.is_none() || d.ipv6_client_p99.0 > max {
            max = d.ipv6_client_p99.0;
            best = Some(r);
        }
        total = add(total, add(d.udp_bytes, mul(d.datagrams, IPV6_UDP_BYTES)?)?)?;
        payload = add(payload, d.payload_bytes()?)?;
    }
    let best = best.ok_or(DstError::Unmeasured)?;
    let d = if up { &best.up } else { &best.down };
    let pps = d.pps.p50;
    if pps == 0 || total == 0 {
        return Err(DstError::Unmeasured);
    }
    let kbit = target_kbit(max)?;
    let target_bytes = mul(kbit, 125)?;
    let overhead = total.checked_sub(payload).ok_or(DstError::MeterMismatch)?;
    Ok(Target {
        max_p99_ipv6: max,
        condition: best.condition.id,
        seed: best.seed,
        kbit_per_s: kbit,
        pps,
        overhead_ppm: mul(overhead, 1_000_000)? / total,
        allowance_mb: mul(max, 100)? / pps,
        allowance_rounded_mb: mul(
            target_bytes
                .checked_sub(max)
                .ok_or(DstError::MeterMismatch)?,
            1000,
        )? / pps,
    })
}

// ---- the record ----------------------------------------------------------------------------

/// One session's runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    /// The session.
    pub spec: SessionSpec,
    /// Its runs, by condition then seed.
    pub runs: Vec<RunRecord>,
    /// Binding sessions: the upstream and downstream targets.
    pub targets: Option<(Target, Target)>,
}

/// One TS cross-check measurement (C17 › `ts_cross_check`), read from the TS run's TSV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsRow {
    /// The session, `L32` or `R32`.
    pub session: String,
    /// The condition, `C1`.
    pub condition: String,
    /// The seed.
    pub seed: u32,
    /// `up` or `down`.
    pub direction: String,
    /// Model-message bytes over the measured duration, summed over clients.
    pub payload_bytes: u64,
    /// Clients × measured seconds.
    pub client_seconds: u64,
}

/// The TS cross-check's inputs: the TS rows, and the Node version that produced them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsInput {
    /// `node --version` of the TS run.
    pub node: String,
    /// One row per (session, condition, seed, direction).
    pub rows: Vec<TsRow>,
}

impl TsInput {
    /// Parses the TS cross-check's TSV: `#`-lines are comments (`# node <version>` names
    /// the Node version), and every other line is `session condition seed direction
    /// payload_bytes client_seconds`, tab-separated.
    ///
    /// # Errors
    /// [`DstError::TsRow`] for a malformed line, no rows, or no Node version.
    pub fn parse(text: &str) -> Result<Self, DstError> {
        let mut out = Self::default();
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            if let Some(c) = line.strip_prefix('#') {
                if let Some(v) = c.trim().strip_prefix("node ") {
                    v.trim().clone_into(&mut out.node);
                }
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            let [session, condition, seed, direction, bytes, cs] = f.as_slice() else {
                return Err(DstError::TsRow);
            };
            let num = |s: &str| s.parse::<u64>().map_err(|_| DstError::TsRow);
            out.rows.push(TsRow {
                session: (*session).to_owned(),
                condition: (*condition).to_owned(),
                seed: u32::try_from(num(seed)?).map_err(|_| DstError::TsRow)?,
                direction: (*direction).to_owned(),
                payload_bytes: num(bytes)?,
                client_seconds: num(cs)?,
            });
        }
        if out.rows.is_empty() || out.node.is_empty() {
            return Err(DstError::TsRow);
        }
        Ok(out)
    }
}

/// Where a record was taken. Excluded from the drift comparison, as C8's provenance is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenance {
    /// The commit.
    pub commit: String,
    /// `rustc --version`.
    pub rustc: String,
    /// The OS.
    pub os: String,
}

/// The whole record (C17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Provenance.
    pub provenance: Provenance,
    /// The method.
    pub method: Method,
    /// Every session.
    pub sessions: Vec<SessionRecord>,
    /// The TS cross-check's inputs, when given.
    pub ts: Option<TsInput>,
}

/// The sessions the TS cross-check covers, at C1 (PLAN §2.1 › TS cross-check).
pub const CROSS_CHECK_SESSIONS: [&str; 2] = ["L32", "R32"];

/// The condition suffix of a TS reference row whose clients do not render.
pub const NO_RENDER: &str = "-norender";

/// The cross-check's tolerance, ppm: 2%.
pub const CROSS_CHECK_TOLERANCE_PPM: u64 = 20_000;

/// A run's rough cost, for scheduling the longest first: replication's snapshot work grows
/// with players × entities.
fn cost(spec: &SessionSpec) -> Result<u64, DstError> {
    match spec.model {
        ModelSpec::Lockstep { players, .. } => Ok(u64::from(players)),
        ModelSpec::Replication {
            players, entities, ..
        } => mul(u64::from(players), u64::from(entities)),
    }
}

/// Takes the record: every session in `sessions`, every condition and seed of `method`, on
/// `jobs` threads (runs are independent and deterministic, so the record is the same for
/// any `jobs`). `progress` hears of each run as it ends, with its wall-clock time (which the
/// record never holds).
///
/// # Errors
/// The first failed run's error, in record order.
pub fn take_record(
    sessions: &[SessionSpec],
    method: &Method,
    provenance: Provenance,
    ts: Option<TsInput>,
    jobs: NonZeroUsize,
    progress: impl Fn(&SessionSpec, Condition, u32, std::time::Duration) + Sync,
) -> Result<Record, DstError> {
    let mut work = Vec::new();
    for (i, spec) in sessions.iter().enumerate() {
        for &c in &method.conditions {
            for &seed in &method.seeds {
                work.push((i, spec, c, seed));
            }
        }
    }
    // Longest first, stable, so the slowest runs do not start last.
    let mut keyed = Vec::with_capacity(work.len());
    for (k, w) in work.iter().enumerate() {
        keyed.push((core::cmp::Reverse(cost(w.1)?), k));
    }
    keyed.sort();
    let order: Vec<usize> = keyed.into_iter().map(|(_, k)| k).collect();
    let results: Vec<Mutex<Option<Result<RunRecord, DstError>>>> =
        work.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs.get().min(work.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&k) = order.get(n) else { break };
                    let (Some(&(_, spec, c, seed)), Some(slot)) = (work.get(k), results.get(k))
                    else {
                        break;
                    };
                    let t0 = std::time::Instant::now();
                    let r = run(spec, c, seed, method);
                    progress(spec, c, seed, t0.elapsed());
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                }
            });
        }
    });
    let mut runs: Vec<Vec<RunRecord>> = sessions.iter().map(|_| Vec::new()).collect();
    for ((i, ..), slot) in work.iter().zip(results) {
        let r = slot
            .into_inner()
            .map_err(|_| DstError::Poisoned)?
            .ok_or(DstError::Poisoned)??;
        runs.get_mut(*i).ok_or(DstError::Poisoned)?.push(r);
    }
    let mut out = Vec::new();
    for (spec, runs) in sessions.iter().zip(runs) {
        let targets = if spec.binding {
            Some((target(&runs, true)?, target(&runs, false)?))
        } else {
            None
        };
        out.push(SessionRecord {
            spec: *spec,
            runs,
            targets,
        });
    }
    Ok(Record {
        provenance,
        method: method.clone(),
        sessions: out,
        ts,
    })
}

// ---- JSON ----------------------------------------------------------------------------------

/// A JSON value, integers only (C17).
#[derive(Clone, Debug, PartialEq, Eq)]
enum J {
    Int(i128),
    Str(String),
    Bool(bool),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

fn obj(fields: Vec<(&str, J)>) -> J {
    J::Obj(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn int(v: impl Into<i128>) -> J {
    J::Int(v.into())
}

fn s(v: &str) -> J {
    J::Str(v.to_owned())
}

fn escape(out: &mut String, v: &str) {
    out.push('"');
    for ch in v.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl J {
    /// Whether every value inside is a scalar: such an object or array is written on one
    /// line.
    fn flat(&self) -> bool {
        match self {
            Self::Arr(v) => v.iter().all(|x| !matches!(x, Self::Arr(_) | Self::Obj(_))),
            Self::Obj(v) => v
                .iter()
                .all(|(_, x)| !matches!(x, Self::Arr(_) | Self::Obj(_))),
            _ => true,
        }
    }

    fn write(&self, out: &mut String, indent: usize) {
        let pad = |out: &mut String, n: usize| out.extend(core::iter::repeat_n(' ', n));
        match self {
            Self::Int(v) => {
                let _ = write!(out, "{v}");
            }
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Str(v) => escape(out, v),
            Self::Arr(v) if self.flat() => {
                out.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    x.write(out, indent);
                }
                out.push(']');
            }
            Self::Obj(v) if self.flat() => {
                out.push('{');
                for (i, (k, x)) in v.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    escape(out, k);
                    out.push_str(": ");
                    x.write(out, indent);
                }
                out.push('}');
            }
            Self::Arr(v) => {
                out.push_str("[\n");
                for (i, x) in v.iter().enumerate() {
                    pad(out, indent + 2);
                    x.write(out, indent + 2);
                    out.push_str(if i + 1 < v.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push(']');
            }
            Self::Obj(v) => {
                out.push_str("{\n");
                for (i, (k, x)) in v.iter().enumerate() {
                    pad(out, indent + 2);
                    escape(out, k);
                    out.push_str(": ");
                    x.write(out, indent + 2);
                    out.push_str(if i + 1 < v.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

fn spread(v: &Spread) -> J {
    obj(vec![
        ("p50", int(v.p50)),
        ("p99", int(v.p99)),
        ("max", int(v.max)),
    ])
}

fn kind_name(k: Option<u8>) -> String {
    match k {
        Some(0x10) => "0x10 lockstep State".to_owned(),
        Some(0x11) => "0x11 lockstep Inputs".to_owned(),
        Some(0x12) => "0x12 lockstep Confirm".to_owned(),
        Some(0x20) => "0x20 replication Welcome".to_owned(),
        Some(0x21) => "0x21 replication Input".to_owned(),
        Some(0x22) => "0x22 replication Snapshot".to_owned(),
        Some(k) => format!("{k:#04x}"),
        None => "empty".to_owned(),
    }
}

fn count(c: &Count) -> J {
    obj(vec![
        ("messages", int(c.datagrams)),
        ("bytes", int(c.bytes)),
    ])
}

fn direction(d: &DirectionRecord) -> Result<J, DstError> {
    let payload = J::Obj(
        d.payload
            .iter()
            .map(|(k, c)| (kind_name(*k), count(c)))
            .collect(),
    );
    let mut fields = vec![
        (
            "ipv4_bytes_per_window",
            obj(vec![
                ("p50", int(d.ipv4.p50)),
                ("p99", int(d.ipv4.p99)),
                ("max", int(d.ipv4.max)),
                ("client_p99_max", int(d.ipv4_client_p99.0)),
                ("client_p99_min", int(d.ipv4_client_p99.1)),
            ]),
        ),
        (
            "ipv6_bytes_per_window",
            obj(vec![
                ("p50", int(d.ipv6.p50)),
                ("p99", int(d.ipv6.p99)),
                ("max", int(d.ipv6.max)),
                ("client_p99_max", int(d.ipv6_client_p99.0)),
                ("client_p99_min", int(d.ipv6_client_p99.1)),
            ]),
        ),
        ("packets_per_window", spread(&d.pps)),
        (
            "datagrams",
            obj(vec![
                ("all", int(d.datagrams)),
                ("ack_only", int(d.ack_only)),
                ("not_data", int(d.non_data)),
            ]),
        ),
        (
            "bytes_by_layer",
            obj(vec![
                ("ip_udp_ipv4", int(mul(d.datagrams, IPV4_UDP_BYTES)?)),
                ("ip_udp_ipv6", int(mul(d.datagrams, IPV6_UDP_BYTES)?)),
                ("sealed", int(mul(d.datagrams, SEALED_BYTES)?)),
                (
                    "reliability_header",
                    int(mul(
                        d.datagrams
                            .checked_sub(d.non_data)
                            .ok_or(DstError::MeterMismatch)?,
                        RELIABILITY_HEADER_BYTES,
                    )?),
                ),
                ("model_payload", int(d.payload_bytes()?)),
                ("framing_and_retransmission", int(d.residual()?)),
                ("udp_payload", int(d.udp_bytes)),
            ]),
        ),
        ("model_payload_by_kind", payload),
        ("model_payload_refused", count(&d.refused)),
    ];
    if let Some((p50, max)) = d.redundancy {
        fields.push((
            "redundancy_inputs_per_message",
            obj(vec![("p50", int(p50)), ("max", int(max))]),
        ));
    }
    Ok(obj(fields))
}

fn condition(c: &Condition) -> Result<J, DstError> {
    Ok(obj(vec![
        ("id", s(c.id)),
        ("binding", J::Bool(c.binding)),
        (
            "rtt_us",
            int(c
                .one_way_latency_us
                .checked_mul(2)
                .ok_or(DstError::TimeOverflow)?),
        ),
        ("one_way_latency_us", int(c.one_way_latency_us)),
        ("loss_each_way_ppm", int(c.loss_ppm)),
        ("jitter_us", int(0_u64)),
    ]))
}

fn session_spec(spec: &SessionSpec) -> Result<J, DstError> {
    let mut f = vec![("id", s(spec.id)), ("binding", J::Bool(spec.binding))];
    match spec.model {
        ModelSpec::Lockstep { players, cadence } => f.extend([
            ("model", s("lockstep")),
            ("sim", s("arena")),
            ("players", int(players)),
            ("client_updates_per_tick", int(cadence.per_tick())),
            ("tick_rate_hz", int(TICK_RATE_HZ)),
            ("hash_interval_ticks", int(HASH_INTERVAL)),
            ("history_ticks", int(HISTORY_TICKS)),
            ("max_lead_ticks", int(MAX_LEAD_TICKS)),
            ("interest", s("none")),
        ]),
        ModelSpec::Replication {
            players,
            entities,
            interest_radius_mm,
        } => f.extend([
            ("model", s("replication")),
            ("sim", s("arena_replicated")),
            ("players", int(players)),
            ("entities", int(entities)),
            (
                "moving_pickups",
                int(entities
                    .checked_sub(players)
                    .ok_or(DstError::InvalidSession)?),
            ),
            ("tick_rate_hz", int(TICK_RATE_HZ)),
            ("snapshot_every_ticks", int(SNAPSHOT_EVERY_TICKS)),
            ("max_snapshot_bytes", int(MAX_SNAPSHOT_BYTES)),
            ("max_input_queue", int(MAX_INPUT_QUEUE)),
            (
                "interest",
                match interest_radius_mm {
                    Some(r) => obj(vec![("radius_mm", int(r.get()))]),
                    None => s("none"),
                },
            ),
        ]),
    }
    Ok(obj(f))
}

fn target_json(t: &Target) -> J {
    obj(vec![
        ("target_kbit_per_s", int(t.kbit_per_s)),
        ("max_client_p99_ipv6_bytes_per_s", int(t.max_p99_ipv6)),
        ("set_by_condition", s(t.condition)),
        ("set_by_seed", int(t.seed)),
        ("packets_per_s_p50", int(t.pps)),
        ("v1_overhead_share_ppm", int(t.overhead_ppm)),
        ("allowance_per_packet_millibytes", int(t.allowance_mb)),
        (
            "allowance_per_packet_after_rounding_millibytes",
            int(t.allowance_rounded_mb),
        ),
    ])
}

impl Record {
    /// The Rust side of the cross-check: model payload bytes over the measured duration,
    /// summed over clients, for (session, condition, seed, direction).
    fn rust_payload(
        &self,
        session: &str,
        cond: &str,
        seed: u32,
        up: bool,
    ) -> Result<(u64, u64), DstError> {
        let s = self
            .sessions
            .iter()
            .find(|s| s.spec.id == session)
            .ok_or(DstError::CrossCheckMismatch)?;
        let r = s
            .runs
            .iter()
            .find(|r| r.condition.id == cond && r.seed == seed)
            .ok_or(DstError::CrossCheckMismatch)?;
        let d = if up { &r.up } else { &r.down };
        let cs = mul(
            u64::from(s.spec.model.players()),
            u64::from(self.method.duration_s),
        )?;
        Ok((d.payload_bytes()?, cs))
    }

    fn cross_check(&self) -> Result<J, DstError> {
        let Some(ts) = &self.ts else {
            return Ok(s("not run"));
        };
        let mut rows = Vec::new();
        let mut reference = Vec::new();
        let mut worst = 0_u64;
        for row in &ts.rows {
            let up = match row.direction.as_str() {
                "up" => true,
                "down" => false,
                _ => return Err(DstError::CrossCheckMismatch),
            };
            // A reference row (`C1-norender`: TS's clients not rendering) is set against the
            // same Rust run as its condition's, and is not part of the tolerance.
            let (condition, is_reference) = match row.condition.strip_suffix(NO_RENDER) {
                Some(c) => (c, true),
                None => (row.condition.as_str(), false),
            };
            let (rust, cs) = self.rust_payload(&row.session, condition, row.seed, up)?;
            if cs != row.client_seconds {
                return Err(DstError::CrossCheckMismatch);
            }
            if rust == 0 || cs == 0 {
                return Err(DstError::Unmeasured);
            }
            let gap =
                (i128::from(row.payload_bytes) - i128::from(rust)) * 1_000_000 / i128::from(rust);
            if !is_reference {
                worst = worst
                    .max(u64::try_from(gap.unsigned_abs()).map_err(|_| DstError::MeterOverflow)?);
            }
            let out = if is_reference {
                &mut reference
            } else {
                &mut rows
            };
            out.push(obj(vec![
                ("session", s(&row.session)),
                ("condition", s(&row.condition)),
                ("seed", int(row.seed)),
                ("direction", s(&row.direction)),
                ("client_seconds", int(cs)),
                ("rust_model_bytes", int(rust)),
                ("ts_model_bytes", int(row.payload_bytes)),
                ("rust_model_bytes_per_client_second", int(rust / cs)),
                (
                    "ts_model_bytes_per_client_second",
                    int(row.payload_bytes / cs),
                ),
                ("gap_ppm", J::Int(gap)),
                (
                    "within_tolerance",
                    J::Bool(gap.unsigned_abs() <= u128::from(CROSS_CHECK_TOLERANCE_PPM)),
                ),
            ]));
        }
        Ok(obj(vec![
            ("tolerance_ppm", int(CROSS_CHECK_TOLERANCE_PPM)),
            (
                "ts_driver",
                s(
                    "ts/test/bandwidth/cross-check.ts: tickRate 60, a step of 1000/60 ms, a 16 ms flush interval (TS takes whole ms), so one flush per step",
                ),
            ),
            ("largest_gap_ppm", int(worst)),
            (
                "explanations",
                s("docs/m2/design/bandwidth.md, TS cross-check"),
            ),
            ("runs", J::Arr(rows)),
            ("reference_runs", J::Arr(reference)),
            (
                "reference_note",
                s(
                    "C1-norender: the TS clients do not render, so their Inputs carry a view tick of 0, set against the rendering Rust run: what the view tick costs",
                ),
            ),
        ]))
    }

    /// C17's JSON. Provenance is written on one line, so a drift check can compare every
    /// other line.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`]; [`DstError::InvalidSession`] for a session with fewer
    /// entities than players; the cross-check's [`DstError::CrossCheckMismatch`] for a TS
    /// row that matches no Rust run, or [`DstError::Unmeasured`] for one with no bytes.
    pub fn to_json(&self) -> Result<String, DstError> {
        let m = &self.method;
        let warm_us = mul(u64::from(m.warmup_s), SECOND_US)?;
        let dur_us = mul(u64::from(m.duration_s), SECOND_US)?;
        let mut provenance = vec![
            ("commit", s(&self.provenance.commit)),
            ("rustc", s(&self.provenance.rustc)),
        ];
        if let Some(ts) = &self.ts {
            provenance.push(("node", s(&ts.node)));
        }
        provenance.push(("os", s(&self.provenance.os)));
        let method = obj(vec![
            ("warmup_us", int(warm_us)),
            ("duration_us", int(dur_us)),
            ("window_us", int(SECOND_US)),
            (
                "window_alignment",
                s("windows start at virtual 0, so the warm-up ends on a boundary"),
            ),
            ("seeds", J::Arr(m.seeds.iter().map(|&x| int(x)).collect())),
            (
                "conditions",
                J::Arr(
                    m.conditions
                        .iter()
                        .map(condition)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "ip_udp_header_bytes",
                obj(vec![
                    ("ipv4", int(IPV4_UDP_BYTES)),
                    ("ipv6", int(IPV6_UDP_BYTES)),
                ]),
            ),
            (
                "percentile",
                s("nearest rank: p is the ceil(p / 100 * n)-th smallest of n"),
            ),
            (
                "driver",
                obj(vec![
                    ("tick_us", int(TICK_US)),
                    ("flush_interval_us", int(TICK_US)),
                    ("server_model_first_update_us", int(TICK_US)),
                    (
                        "client_phase",
                        s(
                            "each client steps 1 + phase us before its flush, phase uniform over the tick from the first word of its Driver stream, fixed for the session",
                        ),
                    ),
                ]),
            ),
            (
                "per_client",
                s(
                    "each direction pools every client's windows (p50, p99, max) and also gives the largest and smallest per-client p99; the target uses the largest per-client IPv6 p99",
                ),
            ),
        ]);
        let mut sessions = Vec::new();
        for sr in &self.sessions {
            let mut runs = Vec::new();
            for r in &sr.runs {
                let mut f = vec![
                    ("condition", s(r.condition.id)),
                    ("seed", int(r.seed)),
                    ("up", direction(&r.up)?),
                    ("down", direction(&r.down)?),
                    (
                        "server_egress_bytes_per_window",
                        obj(vec![
                            ("ipv4", spread(&r.egress.ipv4)),
                            ("ipv6", spread(&r.egress.ipv6)),
                        ]),
                    ),
                ];
                if let Some(sn) = &r.snapshots {
                    f.push((
                        "snapshots",
                        obj(vec![
                            ("sent", int(sn.snapshots)),
                            ("full", int(sn.full_snapshots)),
                            ("bytes", int(sn.bytes)),
                            ("entities_deferred", int(sn.entities_deferred)),
                            ("largest_bytes", int(sn.largest_bytes)),
                        ]),
                    ));
                }
                runs.push(obj(f));
            }
            let mut f = vec![("session", session_spec(&sr.spec)?), ("runs", J::Arr(runs))];
            if let Some((up, down)) = &sr.targets {
                f.push((
                    "target",
                    obj(vec![("up", target_json(up)), ("down", target_json(down))]),
                ));
            }
            sessions.push(obj(f));
        }
        let root = obj(vec![
            ("schema", s(SCHEMA)),
            ("provenance", obj(provenance)),
            ("method", method),
            ("sessions", J::Arr(sessions)),
            ("ts_cross_check", self.cross_check()?),
        ]);
        let mut out = String::new();
        root.write(&mut out, 0);
        out.push('\n');
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flows(windows: &[(u64, u64)]) -> BTreeMap<NodeName, Flow> {
        let f = Flow {
            windows: windows
                .iter()
                .map(|&(datagrams, bytes)| Win {
                    datagrams,
                    bytes,
                    ack_only: 0,
                })
                .collect(),
            ..Flow::default()
        };
        BTreeMap::from([(NodeName::new("client-0").unwrap(), f)])
    }

    /// A meter holding `windows` (from window 10) on both links of client-0.
    fn meter(windows: &[(u64, u64)]) -> crate::Meter {
        let (s, c) = (
            NodeName::new(SERVER).unwrap(),
            NodeName::new("client-0").unwrap(),
        );
        let mut m = crate::Meter::new();
        for (i, &(n, b)) in windows.iter().enumerate() {
            let t = Time::from_micros((10 + i as u64) * SECOND_US);
            for _ in 0..n {
                let len = usize::try_from(b / n).unwrap();
                m.sent(&s, Some(&c), t, len).unwrap();
                m.sent(&c, Some(&s), t, len).unwrap();
            }
        }
        m
    }

    #[test]
    fn the_window_check_refuses_a_mismatch_and_an_empty_window() {
        let server = NodeName::new(SERVER).unwrap();
        let w = [(2, 66), (1, 33)];
        assert_eq!(
            check_windows(&flows(&w), &flows(&w), &meter(&w), &server, 10),
            Ok(())
        );
        // The trace saw one datagram more than the meter in the second window.
        let off = [(2, 66), (2, 66)];
        assert_eq!(
            check_windows(&flows(&off), &flows(&w), &meter(&w), &server, 10),
            Err(DstError::MeterMismatch)
        );
        // A window in which the client sent nothing, which both instruments agree on.
        let empty = [(2, 66), (0, 0)];
        assert_eq!(
            check_windows(&flows(&empty), &flows(&empty), &meter(&empty), &server, 10),
            Err(DstError::Unmeasured)
        );
        // No record of the link at all.
        assert_eq!(
            check_windows(&flows(&w), &flows(&w), &crate::Meter::new(), &server, 10),
            Err(DstError::Unmeasured)
        );
    }

    #[test]
    fn a_client_that_never_starts_is_unmeasured_and_a_bad_session_is_refused() {
        let method = Method {
            warmup_s: 1,
            duration_s: 1,
            seeds: vec![1],
            conditions: vec![],
        };
        let lost = Condition {
            id: "lost",
            binding: false,
            one_way_latency_us: 1_000,
            loss_ppm: 1_000_000,
        };
        let l2 = SessionSpec {
            id: "L2",
            binding: false,
            model: ModelSpec::Lockstep {
                players: 2,
                cadence: ClientCadence::One,
            },
        };
        assert_eq!(run(&l2, lost, 1, &method), Err(DstError::Unmeasured));
        let bad = SessionSpec {
            id: "bad",
            binding: false,
            model: ModelSpec::Replication {
                players: 4,
                entities: 3,
                interest_radius_mm: None,
            },
        };
        assert_eq!(run(&bad, C1, 1, &method), Err(DstError::InvalidSession));
    }

    /// Review F1: each client steps at its own time within the tick, drawn from the seed and
    /// fixed for the session; the same seed and name give the same time.
    #[test]
    fn each_client_steps_at_its_own_time_within_the_tick() {
        let names = client_names(32).unwrap();
        let firsts: Vec<u64> = names
            .iter()
            .map(|n| client_grid(1, n).unwrap().0.as_micros())
            .collect();
        for &f in &firsts {
            assert!(f < TICK_US, "the first update {f} is inside the first tick");
        }
        let distinct: std::collections::BTreeSet<u64> = firsts.iter().copied().collect();
        assert!(
            distinct.len() > 28,
            "32 clients share {} timings",
            distinct.len()
        );
        let spread = distinct.last().unwrap() - distinct.first().unwrap();
        assert!(
            spread > TICK_US / 2,
            "the timings span only {spread} us of the tick"
        );
        assert_eq!(
            client_grid(1, &names[5]).unwrap(),
            client_grid(1, &names[5]).unwrap(),
            "fixed by seed and name"
        );
        assert_ne!(
            client_grid(1, &names[5]).unwrap(),
            client_grid(2, &names[5]).unwrap()
        );
    }

    #[test]
    fn nearest_rank_percentiles() {
        let v: Vec<u64> = (1..=120).collect();
        assert_eq!(percentile(&v, 50).unwrap(), 60);
        assert_eq!(percentile(&v, 99).unwrap(), 119, "ceil(0.99 * 120) = 119");
        assert_eq!(percentile(&v, 100).unwrap(), 120);
        assert_eq!(percentile(&[7], 99).unwrap(), 7);
        assert_eq!(percentile(&[], 50), Err(DstError::Unmeasured));
        let h = Histogram::from([(1, 1), (3, 2), (9, 1)]);
        assert_eq!(histogram_percentile(&h, 50).unwrap(), 3);
        assert_eq!(histogram_percentile(&h, 100).unwrap(), 9);
        assert_eq!(
            histogram_percentile(&Histogram::new(), 50),
            Err(DstError::Unmeasured)
        );
    }

    #[test]
    fn the_target_rounds_up_to_a_whole_kbit() {
        // The spike's L32 up: 5,911 B/s → 1.10 × 5,911 × 8 / 1000 = 52.0168 → 53.
        assert_eq!(target_kbit(5_911).unwrap(), 53);
        // Exactly on a kbit stays: 1.10 × 12,500 × 8 / 1000 = 110.
        assert_eq!(target_kbit(12_500).unwrap(), 110);
        assert_eq!(target_kbit(12_501).unwrap(), 111);
        assert_eq!(target_kbit(u64::MAX), Err(DstError::MeterOverflow));
    }

    #[test]
    fn histogram_differences_refuse_a_count_that_went_down() {
        let a = Histogram::from([(1, 5), (2, 1)]);
        let b = Histogram::from([(1, 2)]);
        assert_eq!(
            histogram_since(&a, &b).unwrap(),
            Histogram::from([(1, 3), (2, 1)])
        );
        assert_eq!(histogram_since(&b, &a), Err(DstError::MeterMismatch));
    }

    #[test]
    fn ts_rows_parse_and_refuse_malformed_lines() {
        let t = TsInput::parse("# node v24.18.0\nL32\tC1\t1\tup\t1000\t3840\n").unwrap();
        assert_eq!(t.node, "v24.18.0");
        assert_eq!(t.rows.len(), 1);
        assert_eq!(t.rows[0].payload_bytes, 1000);
        assert_eq!(
            TsInput::parse("# node v1\nL32\tC1\tx\tup\t1\t1\n"),
            Err(DstError::TsRow)
        );
        assert_eq!(
            TsInput::parse("L32\tC1\t1\tup\t1\t1\n"),
            Err(DstError::TsRow),
            "no node"
        );
        assert_eq!(
            TsInput::parse("# node v1\n"),
            Err(DstError::TsRow),
            "no rows"
        );
    }

    #[test]
    fn json_is_integers_strings_and_flat_objects_on_one_line() {
        let j = obj(vec![
            ("a", int(1)),
            ("b", obj(vec![("x", s("q\"\\\n")), ("y", J::Bool(false))])),
            ("c", J::Arr(vec![obj(vec![("z", int(-2))])])),
        ]);
        let mut out = String::new();
        j.write(&mut out, 0);
        assert_eq!(
            out,
            "{\n  \"a\": 1,\n  \"b\": {\"x\": \"q\\\"\\\\\\u000a\", \"y\": false},\n  \"c\": [\n    {\"z\": -2}\n  ]\n}"
        );
    }
}
