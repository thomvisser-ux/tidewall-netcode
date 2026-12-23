//! The sans-IO shard (docs/m2/CONTRACTS.md C19 › The shard): one per core. It owns the core's C7v2
//! endpoint, its sessions and its meters, and is driven by calls that take `now` and return
//! `Result` as C7 does. DST drives it directly; the runtime only feeds it sockets and a clock.
//!
//! - **Inbound** (C13): after every endpoint call the shard drains the endpoint's events, then its
//!   deliveries, into the sessions: `Connected` joins, `Closed` leaves, a delivery is received.
//! - **Failures**, sorted by what they end. A FATAL message closes that connection
//!   `protocol_violation` (`model`); a refused join closes that connection; a model's `SessionEnd`
//!   closes every client of the session with its reason; a terminal model fault or a panic ends
//!   the session `internal`, with a [`Diagnostic`].
//! - **Panic containment** (X3): every call into one session runs inside an unwind boundary, so a
//!   panic ends that session alone; the other sessions' state is never borrowed by it.
//! - **Isolation** (R2): a session's link reaches only its own connections, and every
//!   per-session resource (memory, its slots) is reserved at allocation.

use core::fmt;
use core::num::NonZeroU64;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};

use core::mem::size_of;
use netcore_base::ErrorCode;
use netcore_proto::conn::ConnError;

use netcore_proto::conn::v2::{
    CloseOrigin, CloseReasonV2, DropsV2, HandledV2, RecvMetaV2, ServerClose, ServerEventV2,
    ServerV2 as Endpoint, TransmitV2, map_share_bytes, shard_map_bytes,
};
use netcore_proto::keys::EpochKeys;
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::reliable::v2::{BreakerStats, StatsV2};
use netcore_proto::wire::v2::{AddrSet, CloseReason as WireClose, FatalCause};
use netcore_proto::{ConnId, Entropy, MonotonicGuard, SendBudget, Time, TimeError, UnixMs};
use netcore_sim::SimId;

use crate::admission::{AllocState, IdentityRecord, Registry, ShardAdmission};
use crate::alloc_agent::{AllocAgent, AllocationError};
use crate::budget::slice_bytes;
use crate::budget::{client_budget_wu, reservation_wu_per_s, seal_wu};
use crate::config::{ConfigError, MIN_SIZING_MARGIN_PCT, ShardConfig};
use crate::hosted::{ClientMeter, Costs, Failure, Hosted, JoinRefusal, PeerOf, SessionLink};
use crate::session::{EndReason, SessionParams, SimHost, Sizing, Terms};
use crate::signals::Signals;

/// The most diagnostics the shard keeps unread; past it each is counted
/// (`Signals::diagnostics_dropped`).
pub const DIAGNOSTICS_KEPT: usize = 64;

/// A shard call's failure (C19; codes `0x4400..=0x447F`, while `0x4480..=0x44FF` is
/// `netcore_server::budget`'s). An `Err` changes no state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardError {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed.
    TimeOverflow,
    /// The C7 endpoint's own error.
    Endpoint(ConnError),
    /// The agent's keys could not be delivered to the store (C4v2's refusal).
    KeyDelivery,
}

impl ErrorCode for ShardError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x4400,
            Self::TimeOverflow => 0x4401,
            Self::Endpoint(_) => 0x4402,
            Self::KeyDelivery => 0x4403,
        }
    }
}

impl fmt::Display for ShardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Endpoint(_) => f.write_str("the connection endpoint failed"),
            Self::KeyDelivery => f.write_str("the epoch keys could not be delivered"),
        }
    }
}

impl std::error::Error for ShardError {}

impl From<TimeError> for ShardError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

/// Which call into a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Call {
    /// `join`.
    Join,
    /// `leave`.
    Leave,
    /// `receive`.
    Receive,
    /// `update`.
    Update,
    /// A read of the session's state for admission: whether an identity holds a slot, and the
    /// handles left (the game's `max_handle()`); fix round 1, F.
    Admission,
}

/// Why a session was ended `internal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cause {
    /// A panic, contained.
    Panic,
    /// A terminal model fault: its error code.
    Fault(u16),
}

/// A session ended `internal` (C19 › Panic containment): the session, the call, the tick and the
/// build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// The allocation.
    pub allocation: AllocationId,
    /// The call.
    pub call: Call,
    /// The session's tick, `None` before its first.
    pub tick: Option<u64>,
    /// The session's build: its `simId`.
    pub build: [u8; 32],
    /// What happened.
    pub cause: Cause,
}

/// A catalogue entry (C19 › Allocations): a sim the shard hosts, and the largest session it is
/// configured to host of it, which the startup check sizes (WP13-S1).
pub struct Hosting {
    /// The sim or game.
    pub host: Box<dyn SimHost>,
    /// The largest session's parameters.
    pub largest: SessionParams,
}

impl fmt::Debug for Hosting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hosting")
            .field("sim_id", &self.host.sim_id())
            .field("largest", &self.largest)
            .finish()
    }
}

/// One hosted session.
struct HostedSession {
    session: Box<dyn Hosted>,
    sim_id: [u8; 32],
    reserved_bytes: u64,
    /// Its CPU reservation, wu/s.
    cpu_wu_per_s: u64,
    /// Its join deadline, until a player first joins (SPEC §4.7).
    deadline: Option<Time>,
    costs: Costs,
    /// The identities the session has joined, least recently first: the eviction order. At most
    /// `max_identities`, the issuance bound.
    seen: VecDeque<PlayerId>,
    /// `identity_records`: above it a new identity's record evicts the least recently used
    /// evictable one (C19 › Identity records; 8 × slots).
    record_cap: usize,
}

/// A shard's identity in its process (fix round 1, D): the allocation agent, which every core shares,
/// records which shard hosts each allocation and acts on it only through that shard. Drawn from a
/// process-wide counter at [`Shard::new`], so two shards are never equal, whatever they bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShardId(u64);

/// The next [`ShardId`]. 2⁶⁴ shards in one process cannot be built, so it never wraps in practice;
/// it compares ids for equality only.
static NEXT_SHARD: AtomicU64 = AtomicU64::new(0);

/// The sans-IO shard (C19).
pub struct Shard {
    id: ShardId,
    endpoint: Endpoint<ShardAdmission>,
    catalogue: Vec<Hosting>,
    terms: Terms,
    /// Each catalogue entry's `simId`, in its order, read once at start inside the unwind boundary.
    sim_ids: Vec<SimId>,
    sessions: BTreeMap<AllocationId, HostedSession>,
    peers: BTreeMap<ConnId, PeerOf>,
    /// Clients a session call put over their budget, closed after it (reused).
    over: Vec<ConnId>,
    addr_set: AddrSet,
    /// The budget less the endpoint's map roots.
    budget_bytes: u64,
    reserved_bytes: u64,
    /// The core budget less the margin, wu/s.
    cpu_capacity: u64,
    reserved_cpu: u64,
    join_deadline_us: NonZeroU64,
    signals: Signals,
    diagnostics: VecDeque<Diagnostic>,
    guard: MonotonicGuard,
    delivered_key: Option<u32>,
}

impl fmt::Debug for Shard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shard")
            .field("sessions", &self.sessions.len())
            .field("peers", &self.peers.len())
            .field("reserved_bytes", &self.reserved_bytes)
            .field("signals", &self.signals)
            .finish_non_exhaustive()
    }
}

impl Shard {
    /// A shard, started at `now`, hosting the sims of `catalogue`, with the agent's keys delivered
    /// to its store. Refuses to start when the endpoint's map roots plus `max_sessions` × the
    /// largest reservation of the catalogue (with its token share) exceed `shard_memory_bytes`
    /// (WP13-S1, M2-E17).
    ///
    /// # Errors
    /// [`ConfigError::MemoryBudget`], [`ConfigError::Catalogue`] for a sim whose `simId` is
    /// `SimId::UNBOUND` (M2-E20) or a largest session that cannot be sized, [`ConfigError::OutOfDomain`] for an empty catalogue, two entries of one `simId`, or a listener
    /// whose `max_ttl_ms` is not the agent's issuer's,
    /// and [`ConfigError::Endpoint`].
    pub fn new<E: Entropy + ?Sized, P: Entropy + ?Sized>(
        config: ShardConfig,
        catalogue: Vec<Hosting>,
        agent: &AllocAgent,
        protocol: &mut E,
        policy_entropy: &mut P,
        now: Time,
    ) -> Result<Self, ConfigError> {
        // The caller may hold the agent's lock (a core's start does), so no sim code runs here outside
        // the unwind boundary (review AG2-2): each entry's `simId` is read once, inside it, and kept,
        // so allocation's lookup runs none; and a refused start drops the catalogue (the sims' own
        // `Drop`) inside it too.
        let Ok(sim_ids) = contained(|| {
            catalogue
                .iter()
                .map(|h| h.host.sim_id())
                .collect::<Vec<SimId>>()
        }) else {
            drop_contained(catalogue);
            return Err(ConfigError::Catalogue);
        };
        match Self::start(
            config,
            &catalogue,
            &sim_ids,
            agent,
            protocol,
            policy_entropy,
            now,
        ) {
            Ok(mut shard) => {
                shard.catalogue = catalogue;
                shard.sim_ids = sim_ids;
                Ok(shard)
            }
            Err(e) => {
                drop_contained(catalogue);
                Err(e)
            }
        }
    }

    /// [`Shard::new`]'s checks and construction, its catalogue lent: the shard it returns holds an
    /// empty catalogue, which `new` then moves in.
    fn start<E: Entropy + ?Sized, P: Entropy + ?Sized>(
        config: ShardConfig,
        catalogue: &[Hosting],
        sim_ids: &[SimId],
        agent: &AllocAgent,
        protocol: &mut E,
        policy_entropy: &mut P,
        now: Time,
    ) -> Result<Self, ConfigError> {
        // The listener accepts tokens under the same maxTtl the agent's issuer signs them with, and
        // R13's window is built on (review CC4).
        if catalogue.is_empty() || config.listener.max_ttl_ms != agent.max_ttl_ms() {
            return Err(ConfigError::OutOfDomain);
        }
        let terms = Terms {
            slice_bytes: slice_bytes(config.fold_share_wu).ok_or(ConfigError::OutOfDomain)?,
        };
        let mut largest = 0_u64;
        for (i, (h, id)) in catalogue.iter().zip(sim_ids).enumerate() {
            if sim_ids.iter().skip(i.wrapping_add(1)).any(|o| o == id) {
                return Err(ConfigError::OutOfDomain);
            }
            // M2-E20: an unbound `simId` would void X4's binding, so no such sim is hosted at all.
            if !id.is_bound() {
                return Err(ConfigError::Catalogue);
            }
            // The sim's declarations run inside the unwind boundary too: a sim that panics sizing
            // its largest session refuses the start (fix round 1, F).
            let bytes = contained(|| h.host.size(&h.largest, &terms))
                .map_err(|()| ConfigError::Catalogue)?
                .and_then(|s| s.total_bytes())
                .map_err(|_| ConfigError::Catalogue)?;
            largest = largest.max(bytes);
        }
        if config.core_budget_wu_per_s == 0 || config.sizing_margin_pct < MIN_SIZING_MARGIN_PCT {
            return Err(ConfigError::CoreBudget);
        }
        if config.sizing_margin_pct >= 100 {
            return Err(ConfigError::OutOfDomain);
        }
        // The budget less the margin; at most the budget, so it fits a u64.
        let cpu_capacity = u64::try_from(
            u128::from(config.core_budget_wu_per_s)
                .wrapping_mul(u128::from(100_u8.wrapping_sub(config.sizing_margin_pct)))
                / 100,
        )
        .map_err(|_| ConfigError::CoreBudget)?;
        let join_deadline_us = config.join_deadline_us;
        let roots = shard_map_bytes();
        let needed = u64::from(config.max_sessions.get())
            .checked_mul(largest)
            .and_then(|n| n.checked_add(roots))
            .ok_or(ConfigError::MemoryBudget)?;
        let budget = config.shard_memory_bytes.get();
        if needed > budget {
            return Err(ConfigError::MemoryBudget);
        }
        let mut keys = EpochKeys::new(config.listener.max_ttl_ms);
        agent
            .issuer()
            .deliver_to(&mut keys)
            .map_err(|_| ConfigError::OutOfDomain)?;
        let registry = Registry::new(now, config.listener.policy.max_connections);
        let addr_set = config.listener.addr_set;
        let endpoint = Endpoint::new(
            config.listener,
            keys,
            ShardAdmission::new(registry),
            protocol,
            policy_entropy,
            now,
        )
        .map_err(ConfigError::Endpoint)?;
        let mut guard = MonotonicGuard::new();
        guard.advance(now).map_err(|_| ConfigError::OutOfDomain)?;
        let budget_bytes = budget.wrapping_sub(roots);
        Ok(Self {
            id: ShardId(NEXT_SHARD.fetch_add(1, Ordering::Relaxed)),
            endpoint,
            catalogue: Vec::new(),
            sim_ids: Vec::new(),
            terms,
            sessions: BTreeMap::new(),
            peers: BTreeMap::new(),
            over: Vec::new(),
            addr_set,
            budget_bytes,
            reserved_bytes: 0,
            cpu_capacity,
            reserved_cpu: 0,
            join_deadline_us,
            signals: Signals {
                memory_headroom_bytes: budget_bytes,
                cpu_headroom_wu_per_s: cpu_capacity,
                ..Signals::default()
            },
            diagnostics: VecDeque::with_capacity(DIAGNOSTICS_KEPT),
            guard,
            delivered_key: Some(agent.key_id()),
        })
    }

    // ---- reads ---------------------------------------------------------------------------

    /// The shard's identity in its process.
    #[must_use]
    pub const fn id(&self) -> ShardId {
        self.id
    }

    /// The core's address set.
    #[must_use]
    pub const fn addr_set(&self) -> &AddrSet {
        &self.addr_set
    }

    /// The `keyId` this shard's store last took from the agent (M2-E1).
    #[must_use]
    pub const fn delivered_key_id(&self) -> Option<u32> {
        self.delivered_key
    }

    /// Sessions ended so far, for any reason (`Signals::session_ends`, summed): a driver that sees
    /// it move runs the agent's timer, which drops the ended sessions' records (fix round 1, D).
    #[must_use]
    pub const fn sessions_ended(&self) -> u64 {
        let e = &self.signals.session_ends;
        e.sim_fault
            .wrapping_add(e.session_cost)
            .wrapping_add(e.panicked)
            .wrapping_add(e.faulted)
            .wrapping_add(e.released)
            .wrapping_add(e.join_deadline)
    }

    /// Whether `allocation`'s session is hosted and live.
    #[must_use]
    pub fn hosts(&self, allocation: AllocationId) -> bool {
        self.sessions.contains_key(&allocation)
    }

    /// The signals (C19 › Signals).
    #[must_use]
    pub fn signals(&self) -> Signals {
        let mut s = self.signals;
        s.admission = self.endpoint.admission().decisions();
        for h in self.sessions.values() {
            s.retained_resets = s.retained_resets.wrapping_add(h.session.retained_resets());
            s.retained_over = s.retained_over.wrapping_add(h.session.retained_over());
        }
        for c in self.peers.keys() {
            if let Some(st) = self.endpoint.stats(*c) {
                add_breaker(&mut s.breaker, &st.breaker, st.core.floor_drops);
            }
        }
        s
    }

    /// The endpoint's drops and refusals by reason (C7v2).
    #[must_use]
    pub const fn endpoint_drops(&self) -> &DropsV2 {
        self.endpoint.drops()
    }

    /// The endpoint's epoch-key store (C4v2).
    #[must_use]
    pub const fn epoch_keys(&self) -> &EpochKeys {
        self.endpoint.epoch_keys()
    }

    /// The endpoint's token time.
    #[must_use]
    pub const fn token_time(&self) -> UnixMs {
        self.endpoint.token_time()
    }

    /// An identity's record, as admission reads it (C19 › Identity records).
    #[must_use]
    pub fn identity_record(
        &self,
        allocation: &AllocationId,
        identity: &PlayerId,
    ) -> Option<crate::admission::IdentityRecord> {
        self.endpoint
            .admission()
            .registry
            .allocations
            .get(allocation)?
            .records
            .get(identity)
            .copied()
    }

    /// The connections a session holds, live.
    pub fn connections_of(&self, allocation: AllocationId) -> impl Iterator<Item = ConnId> + '_ {
        self.peers
            .iter()
            .filter(move |(_, p)| p.allocation == allocation)
            .map(|(c, _)| *c)
    }

    /// Whose a live connection is: its allocation and identity.
    #[must_use]
    pub fn peer(&self, conn: ConnId) -> Option<(AllocationId, PlayerId)> {
        self.peers.get(&conn).map(|p| (p.allocation, p.identity))
    }

    /// A session's tick: the lockstep head or the replication tick, `None` before its first or for
    /// an allocation not hosted.
    #[must_use]
    pub fn session_tick(&self, allocation: AllocationId) -> Option<u64> {
        self.sessions.get(&allocation)?.session.tick()
    }

    /// The identity records a session's model keeps, for a model that keeps a table the shard evicts
    /// from (lockstep); `None` otherwise.
    #[must_use]
    pub fn model_identity_records(&self, allocation: AllocationId) -> Option<usize> {
        self.sessions.get(&allocation)?.session.identity_records()
    }

    /// A replication session's handles issued over its life (C19 › Signals); `None` for lockstep or
    /// an allocation not hosted.
    #[must_use]
    pub fn handles_issued(&self, allocation: AllocationId) -> Option<u64> {
        self.sessions.get(&allocation)?.session.handles_issued()
    }

    /// The endpoint, for a unit test to read its canonical state.
    #[cfg(test)]
    pub(crate) const fn endpoint_for_test(&self) -> &Endpoint<ShardAdmission> {
        &self.endpoint
    }

    /// A live connection's meter in its current tick (test only).
    #[cfg(test)]
    pub(crate) fn meter_spent(&self, conn: ConnId) -> Option<u64> {
        self.peers.get(&conn).map(|p| p.meter.spent())
    }

    /// Takes the oldest unread diagnostic.
    pub fn poll_diagnostic(&mut self) -> Option<Diagnostic> {
        self.diagnostics.pop_front()
    }

    /// Takes a lockstep session's commit records since the last call: (connection, input tick,
    /// commit tick), C15v2's, for DST's R2 projection.
    #[cfg(feature = "test-hooks")]
    pub fn drain_commit_records(&mut self, allocation: AllocationId) -> Vec<(ConnId, u32, u32)> {
        self.sessions
            .get_mut(&allocation)
            .map(|s| s.session.drain_commit_records())
            .unwrap_or_default()
    }

    // ---- allocations (the agent's) ------------------------------------------------------

    /// Hosts a session: sized from the catalogue entry of `sim_id`, its whole reservation and token
    /// share reserved, then built (C19 › The memory budget).
    pub(crate) fn host(
        &mut self,
        now: Time,
        allocation: AllocationId,
        sim_id: SimId,
        params: &SessionParams,
    ) -> Result<Sizing, AllocationError> {
        // `check` refuses only a backward `now`.
        self.guard
            .check(now)
            .map_err(|_| AllocationError::Backward)?;
        if self.sessions.contains_key(&allocation) {
            return Err(AllocationError::AllocationExists);
        }
        // The `simId`s read at start: no sim code runs for the lookup (review AG2-2).
        let host = self
            .sim_ids
            .iter()
            .position(|id| *id == sim_id)
            .and_then(|i| self.catalogue.get(i))
            .ok_or(AllocationError::UnknownSim)?;
        // Sizing and building run the sim's and game's own code (its declarations, its `clone`,
        // `neutral_input`, the model's constructor, `max_handle()`), so each runs inside the unwind
        // boundary: a panic refuses this allocation, counted, reserves nothing, and never unwinds
        // through the caller, who may hold the agent's lock (review SC9, CE5, CC7).
        let terms = &self.terms;
        let Ok(sizing) = contained(|| host.host.size(params, terms)) else {
            bump(&mut self.signals.allocations_panicked);
            return Err(AllocationError::SimPanicked);
        };
        let sizing = sizing?;
        let bytes = sizing.total_bytes()?;
        let reserved = self
            .reserved_bytes
            .checked_add(bytes)
            .filter(|r| *r <= self.budget_bytes)
            .ok_or(AllocationError::OverBudget)?;
        // C19 › CPU admission: the session's on-time cost × its tick rate, within the budget less the
        // margin.
        let cpu = reservation_wu_per_s(&sizing.cost);
        let reserved_cpu = self
            .reserved_cpu
            .checked_add(cpu)
            .filter(|r| *r <= self.cpu_capacity)
            .ok_or(AllocationError::OverCoreBudget)?;
        let costs = Costs {
            budget_wu: client_budget_wu(&sizing.cost),
            tick_us: NonZeroU64::new(
                1_000_000_u64
                    .checked_div(u64::from(sizing.cost.tick_rate_hz()))
                    .ok_or(AllocationError::Config)?,
            )
            .ok_or(AllocationError::Config)?,
        };
        // Everything that can refuse is decided before the session is built, so a built session is
        // never dropped here, outside the boundary (review FH-3).
        let deadline = now
            .checked_add_micros(self.join_deadline_us.get())
            .map_err(|_| AllocationError::Config)?;
        let record_cap =
            usize::try_from(sizing.identity_records).map_err(|_| AllocationError::Config)?;
        let Ok(built) = contained(|| {
            host.host
                .build(params, terms)
                .map(|s| (s.handles_left(), s))
        }) else {
            bump(&mut self.signals.allocations_panicked);
            return Err(AllocationError::SimPanicked);
        };
        let (handles_left, session) = built?;
        self.sessions.insert(
            allocation,
            HostedSession {
                session,
                sim_id: sim_id.0,
                reserved_bytes: bytes,
                cpu_wu_per_s: cpu,
                deadline: Some(deadline),
                costs,
                seen: VecDeque::new(),
                record_cap,
            },
        );
        self.reserved_bytes = reserved;
        self.reserved_cpu = reserved_cpu;
        {
            self.endpoint.admission_mut().registry.allocations.insert(
                allocation,
                AllocState {
                    sim_id: sim_id.0,
                    config: sizing.connection,
                    open: true,
                    capacity: sizing.capacity,
                    holders: 0,
                    handles_left,
                    records: BTreeMap::new(),
                },
            );
        }
        self.note_gauges();
        Ok(sizing)
    }

    /// Ends a session on release: every client closes `closed`.
    pub(crate) fn unhost(
        &mut self,
        now: Time,
        allocation: AllocationId,
    ) -> Result<(), AllocationError> {
        self.guard
            .check(now)
            .map_err(|_| AllocationError::Backward)?;
        if !self.sessions.contains_key(&allocation) {
            return Err(AllocationError::UnknownAllocation);
        }
        self.end_session(allocation, ServerClose::Closed);
        bump(&mut self.signals.session_ends.released);
        self.pump(now);
        Ok(())
    }

    /// Delivers the agent's keys to this core's store when its `keyId` changed since the last
    /// delivery, erasing ended keys first (M2-E1). Whether it delivered.
    ///
    /// # Errors
    /// [`ShardError::KeyDelivery`]; the store is as before the call's delivery.
    pub fn accept_keys(&mut self, agent: &AllocAgent) -> Result<bool, ShardError> {
        if self.delivered_key == Some(agent.key_id()) {
            return Ok(false);
        }
        let token_time = self.endpoint.token_time();
        let keys = self.endpoint.epoch_keys_mut();
        keys.erase_expired(token_time);
        agent
            .issuer()
            .deliver_to(keys)
            .map_err(|_| ShardError::KeyDelivery)?;
        self.delivered_key = Some(agent.key_id());
        Ok(true)
    }

    // ---- the C7 calls -----------------------------------------------------------------------

    fn begin(&mut self, now: Time) -> Result<(), ShardError> {
        self.guard.check(now)?;
        self.endpoint.admission_mut().registry.now = now;
        Ok(())
    }

    /// One received datagram (C7v2), then its events and deliveries into the sessions.
    ///
    /// # Errors
    /// [`ShardError::Backward`], and the endpoint's as [`ShardError::Endpoint`]; nothing changes.
    pub fn handle_datagram<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        meta: RecvMetaV2,
        buf: &mut [u8],
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<HandledV2, ShardError> {
        self.begin(now)?;
        let handled = self
            .endpoint
            .handle_datagram(now, unix, meta, buf, protocol, out)
            .map_err(ShardError::Endpoint)?;
        self.guard.advance(now)?;
        self.pump(now);
        Ok(handled)
    }

    /// When the next unjoined session's join deadline falls, for the timer.
    fn next_join_deadline(&self) -> Option<Time> {
        self.sessions.values().filter_map(|h| h.deadline).min()
    }

    /// The timers: the endpoint's (which supply Unix time, rotate the core's cookie and blob keys
    /// and erase ended epoch keys, M2-E1), then every session whose deadline has come.
    ///
    /// # Errors
    /// [`ShardError::Backward`], and the endpoint's as [`ShardError::Endpoint`]; nothing changes.
    pub fn handle_timeout<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
    ) -> Result<(), ShardError> {
        self.begin(now)?;
        self.endpoint
            .handle_timeout(now, unix, protocol)
            .map_err(ShardError::Endpoint)?;
        self.guard.advance(now)?;
        self.pump(now);
        self.release_unjoined(now);
        self.update_sessions(now);
        self.pump(now);
        Ok(())
    }

    /// At most one datagram (C7v2), within `budget`, the per-call egress allowance; the endpoint
    /// serves its connections round-robin from a rotating cursor.
    ///
    /// # Errors
    /// [`ShardError::Backward`], and the endpoint's as [`ShardError::Endpoint`].
    pub fn poll_transmit<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<Option<TransmitV2>, ShardError> {
        self.begin(now)?;
        let t = self
            .endpoint
            .poll_transmit(now, budget, protocol, out)
            .map_err(ShardError::Endpoint)?;
        self.guard.advance(now)?;
        if let Some(tx) = t {
            self.charge_seal(now, tx);
        }
        // A connection the poll closed queues its `Closed`.
        self.pump(now);
        Ok(t)
    }

    /// When the shard next wants `handle_timeout`: the endpoint's, or the earliest session's.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Time> {
        self.sessions
            .values()
            .filter_map(|s| s.session.next_deadline())
            .chain(self.endpoint.poll_timeout())
            .chain(self.next_join_deadline())
            .min()
    }

    // ---- inbound -------------------------------------------------------------------------------

    /// Drains the endpoint's events, then its deliveries (C13 › Inbound), until both are empty.
    fn pump(&mut self, now: Time) {
        loop {
            let mut moved = false;
            while let Some(e) = self.endpoint.poll_event() {
                moved = true;
                match e {
                    ServerEventV2::Connected {
                        conn,
                        allocation,
                        player,
                        ..
                    } => self.on_connected(now, conn, allocation, player),
                    ServerEventV2::Closed {
                        conn,
                        reason,
                        origin,
                        stats,
                    } => self.on_closed(now, conn, reason, origin, &stats),
                }
            }
            while let Some((conn, _, msg)) = self.endpoint.poll_delivery() {
                moved = true;
                let Some(peer) = self.peers.get(&conn).copied().filter(|p| p.joined) else {
                    bump(&mut self.signals.delivery_orphaned);
                    continue;
                };
                let Some(h) = self.sessions.get_mut(&peer.allocation) else {
                    bump(&mut self.signals.delivery_orphaned);
                    continue;
                };
                let session = &mut h.session;
                let out = contained(|| session.receive(now, conn, msg));
                self.after_call(peer.allocation, Call::Receive, conn, out);
            }
            if !moved {
                break;
            }
        }
    }

    fn on_connected(
        &mut self,
        now: Time,
        conn: ConnId,
        allocation: AllocationId,
        identity: PlayerId,
    ) {
        if !self.sessions.contains_key(&allocation) {
            bump(&mut self.signals.connected_unknown);
            self.disconnect(conn, ServerClose::Closed);
            return;
        }
        self.peers.insert(
            conn,
            PeerOf {
                allocation,
                identity,
                joined: false,
                meter: ClientMeter::default(),
            },
        );
        self.with_record(allocation, identity, |r, live| {
            r.live = r.live.wrapping_add(1);
            *live = live.wrapping_add(1);
        });
        let Some(h) = self.sessions.get_mut(&allocation) else {
            return;
        };
        let mut link = SessionLink {
            endpoint: &mut self.endpoint,
            allocation,
            peers: &mut self.peers,
            now,
            crossed: 0,
            costs: h.costs,
            over: &mut self.over,
        };
        let session = &mut h.session;
        let out = contained(|| session.join(now, conn, identity, &mut link));
        let crossed = link.crossed;
        self.signals.cross_session = self.signals.cross_session.wrapping_add(crossed);
        self.close_over_budget();
        if out == Ok(Ok(()))
            && let Some(p) = self.peers.get_mut(&conn)
        {
            p.joined = true;
        }
        let joined = out == Ok(Ok(()));
        if joined && let Some(h) = self.sessions.get_mut(&allocation) {
            h.deadline = None;
        }
        self.after_call(allocation, Call::Join, conn, out);
        if joined {
            self.touch_and_evict(allocation, identity);
        }
        self.refresh(allocation);
    }

    fn on_closed(
        &mut self,
        now: Time,
        conn: ConnId,
        reason: CloseReasonV2,
        origin: CloseOrigin,
        stats: &StatsV2,
    ) {
        let Some(peer) = self.peers.remove(&conn) else {
            return;
        };
        // A closed connection's breaker counters, as they stood when it closed, stay in the core's:
        // the live sum `signals` reads loses it and this gains it in one step, so no count falls
        // (review SC12, PC10).
        add_breaker(
            &mut self.signals.breaker,
            &stats.breaker,
            stats.core.floor_drops,
        );
        if origin == CloseOrigin::Local && reason == CloseReasonV2::Wire(WireClose::Congestion) {
            bump(&mut self.signals.breaker.congestion_closes);
        }
        let superseded =
            origin == CloseOrigin::Local && reason == CloseReasonV2::Wire(WireClose::Superseded);
        if superseded {
            bump(&mut self.signals.supersedes);
        }
        self.with_record(peer.allocation, peer.identity, |r, live| {
            r.live = r.live.wrapping_sub(1);
            *live = live.wrapping_sub(1);
            if superseded {
                r.supersedes = r.supersedes.wrapping_add(1);
            }
        });
        if peer.joined
            && let Some(h) = self.sessions.get_mut(&peer.allocation)
        {
            let session = &mut h.session;
            let out = contained(|| session.leave(now, conn));
            self.after_call(peer.allocation, Call::Leave, conn, out);
        }
        self.refresh(peer.allocation);
    }

    /// Runs every session whose deadline has come, without a list: the walk goes by key.
    fn update_sessions(&mut self, now: Time) {
        let mut from = Bound::Unbounded;
        while let Some((&allocation, h)) = self.sessions.range_mut((from, Bound::Unbounded)).next()
        {
            from = Bound::Excluded(allocation);
            let Some(deadline) = h.session.next_deadline().filter(|d| *d <= now) else {
                continue;
            };
            // Lateness only for a started session: before its first tick it is due at once.
            if h.session.tick().is_some()
                && let Ok(late) = now.micros_since(deadline)
            {
                let l = &mut self.signals.lateness;
                bump(&mut l.updates);
                l.max_us = l.max_us.max(late);
                if late >= h.costs.tick_us.get() {
                    bump(&mut l.late_ticks);
                }
            }
            let mut link = SessionLink {
                endpoint: &mut self.endpoint,
                allocation,
                peers: &mut self.peers,
                now,
                crossed: 0,
                costs: h.costs,
                over: &mut self.over,
            };
            let session = &mut h.session;
            let out = contained(|| session.update(now, &mut link));
            let crossed = link.crossed;
            self.signals.cross_session = self.signals.cross_session.wrapping_add(crossed);
            self.close_over_budget();
            if out == Ok(Ok(()))
                && let Some(end) = self
                    .sessions
                    .get(&allocation)
                    .and_then(|h| h.session.ended())
            {
                match end {
                    EndReason::SimFault => {
                        bump(&mut self.signals.session_ends.sim_fault);
                        self.end_session(allocation, ServerClose::SimFault);
                    }
                    EndReason::SessionCost => {
                        bump(&mut self.signals.session_ends.session_cost);
                        bump(&mut self.signals.ticks_over_ceiling);
                        self.end_session(allocation, ServerClose::SessionCost);
                    }
                }
                continue;
            }
            // Only a session's own failure can come out of `update`; it names no peer.
            self.after_session_call(allocation, Call::Update, out);
            self.refresh(allocation);
        }
    }

    /// Acts on a call's outcome: a peer's failure closes that peer, a session's ends the session.
    fn after_call(
        &mut self,
        allocation: AllocationId,
        call: Call,
        conn: ConnId,
        out: Result<Result<(), Failure>, ()>,
    ) {
        match out {
            Ok(Ok(())) => {}
            Ok(Err(Failure::Fatal)) => {
                bump(&mut self.signals.fatal_closes);
                self.disconnect(conn, ServerClose::ProtocolViolation(FatalCause::Model));
            }
            Ok(Err(Failure::Refused(why))) => {
                let r = &mut self.signals.join_refused;
                bump(match why {
                    JoinRefusal::SessionFull => &mut r.session_full,
                    JoinRefusal::AlreadyJoined => &mut r.already_joined,
                    JoinRefusal::Identity => &mut r.identity,
                    JoinRefusal::HandlesExhausted => &mut r.handles_exhausted,
                    JoinRefusal::Link => &mut r.link,
                    JoinRefusal::Other => &mut r.other,
                });
                self.disconnect(conn, ServerClose::Closed);
            }
            Ok(Err(Failure::Session(_))) | Err(()) => {
                self.after_session_call(allocation, call, out);
            }
        }
    }

    fn after_session_call(
        &mut self,
        allocation: AllocationId,
        call: Call,
        out: Result<Result<(), Failure>, ()>,
    ) {
        let cause = match out {
            Ok(Ok(())) => return,
            Err(()) => {
                bump(&mut self.signals.session_ends.panicked);
                Cause::Panic
            }
            Ok(Err(Failure::Session(code))) => {
                bump(&mut self.signals.session_ends.faulted);
                Cause::Fault(code)
            }
            // A join refusal is the peer's (`after_call`), never a session's end.
            Ok(Err(Failure::Refused(_))) => return,
            Ok(Err(Failure::Fatal)) => {
                bump(&mut self.signals.session_ends.faulted);
                Cause::Fault(0)
            }
        };
        let Some(h) = self.sessions.get(&allocation) else {
            return;
        };
        let tick = h.session.tick();
        let d = Diagnostic {
            allocation,
            call,
            tick,
            build: h.sim_id,
            cause,
        };
        if self.diagnostics.len() >= DIAGNOSTICS_KEPT {
            bump(&mut self.signals.diagnostics_dropped);
        } else {
            self.diagnostics.push_back(d);
        }
        self.end_session(allocation, ServerClose::Internal);
    }

    /// Closes every client of the session with `reason`, drops the session and releases its
    /// reservation. Its `Closed` events find no session and only update the counts.
    fn end_session(&mut self, allocation: AllocationId, reason: ServerClose) {
        let Some(h) = self.sessions.remove(&allocation) else {
            return;
        };
        self.reserved_bytes = self.reserved_bytes.wrapping_sub(h.reserved_bytes);
        // An ended session's resets stay in the core's count.
        self.signals.retained_resets = self
            .signals
            .retained_resets
            .wrapping_add(h.session.retained_resets());
        self.signals.retained_over = self
            .signals
            .retained_over
            .wrapping_add(h.session.retained_over());
        self.reserved_cpu = self.reserved_cpu.wrapping_sub(h.cpu_wu_per_s);
        let mut from = Bound::Unbounded;
        while let Some((&conn, p)) = self.peers.range((from, Bound::Unbounded)).next() {
            from = Bound::Excluded(conn);
            if p.allocation == allocation {
                self.disconnect(conn, reason);
            }
        }
        if let Some(a) = self
            .endpoint
            .admission_mut()
            .registry
            .allocations
            .get_mut(&allocation)
        {
            a.open = false;
        }
        // The session's own `Drop` (the sim's or the game's) runs inside the unwind boundary too: a
        // release ends it under the agent's lock (review FH-3). Its end is already counted.
        if contained(|| drop(h)).is_err() {
            bump(&mut self.signals.drop_panicked);
        }
        self.note_gauges();
        // With no connection left to close, admission forgets it now; else at the last `Closed`.
        self.refresh(allocation);
    }

    /// Releases every session no player joined by its join deadline (SPEC §4.7), without a list.
    fn release_unjoined(&mut self, now: Time) {
        let mut from = Bound::Unbounded;
        while let Some((&allocation, h)) = self.sessions.range((from, Bound::Unbounded)).next() {
            from = Bound::Excluded(allocation);
            if h.deadline.is_some_and(|d| now >= d) {
                bump(&mut self.signals.session_ends.join_deadline);
                self.end_session(allocation, ServerClose::Closed);
            }
        }
    }

    /// Closes every client a session call put over its budget, `client_cost`, that client alone
    /// (budgets.md §3.2; C19 › Cost ceilings).
    fn close_over_budget(&mut self) {
        while let Some(conn) = self.over.pop() {
            self.close_client_cost(conn);
        }
    }

    fn close_client_cost(&mut self, conn: ConnId) {
        bump(&mut self.signals.client_cost);
        bump(&mut self.signals.ticks_over_ceiling);
        self.disconnect(conn, ServerClose::ClientCost);
    }

    /// Charges a sent datagram's seal to the meter of the connection the endpoint sealed it for
    /// (review SC1: never by its destination, which a client can move to another's address). A
    /// datagram of no live connection (a handshake reply, a closed one's Disconnect) charges nobody.
    fn charge_seal(&mut self, now: Time, tx: TransmitV2) {
        let Some(conn) = tx.conn else {
            return;
        };
        let Some(p) = self.peers.get_mut(&conn) else {
            return;
        };
        let Some(costs) = self.sessions.get(&p.allocation).map(|h| h.costs) else {
            return;
        };
        if p.meter
            .charge(now, costs.tick_us, seal_wu(tx.len), costs.budget_wu)
        {
            self.close_client_cost(conn);
        }
    }

    /// Marks `identity` most recently used in its session, then, while the model's identity table is
    /// above its cap, evicts the least recently used evictable record (C19 › Identity records),
    /// counted `identity_evicted`. The model is the judge: it refuses any record that holds a slot
    /// (a live identity's included), a refusal or a count. When none is evictable the table grows, within the
    /// reservation, which reserves every record up to `max_identities`.
    fn touch_and_evict(&mut self, allocation: AllocationId, identity: PlayerId) {
        let Some(h) = self.sessions.get_mut(&allocation) else {
            return;
        };
        if let Some(i) = h.seen.iter().position(|x| *x == identity) {
            h.seen.remove(i);
        }
        h.seen.push_back(identity);
        let mut i = 0;
        while h
            .session
            .identity_records()
            .is_some_and(|n| n > h.record_cap)
        {
            let Some(&candidate) = h.seen.get(i) else {
                break;
            };
            let session = &mut h.session;
            match contained(|| session.evict_identity(&candidate)) {
                Ok(true) => {
                    h.seen.remove(i);
                    bump(&mut self.signals.identity_evicted);
                }
                Ok(false) => i = i.wrapping_add(1),
                Err(()) => {
                    self.after_session_call(allocation, Call::Join, Err(()));
                    return;
                }
            }
        }
    }

    fn disconnect(&mut self, conn: ConnId, reason: ServerClose) {
        if self.endpoint.disconnect(conn, reason).is_err() {
            bump(&mut self.signals.disconnect_gone);
        }
    }

    /// Applies `f` to the identity's record and the shard's live count.
    fn with_record(
        &mut self,
        allocation: AllocationId,
        identity: PlayerId,
        f: impl FnOnce(&mut crate::admission::IdentityRecord, &mut u32),
    ) {
        let r = &mut self.endpoint.admission_mut().registry;
        let live = &mut r.live;
        if let Some(a) = r.allocations.get_mut(&allocation) {
            f(a.records.entry(identity).or_default(), live);
        } else {
            let mut scratch = crate::admission::IdentityRecord::default();
            f(&mut scratch, live);
        }
    }

    /// Refreshes what admission reads of a session: who holds a slot, the handles left; and
    /// reclaims every record equal to a fresh one (C19 › Reclaim). The reads run inside the unwind
    /// boundary (`handles_left` is the game's `max_handle()`): a panic ends that session
    /// `internal`, as any of its calls' would (review SC9, CC7).
    fn refresh(&mut self, allocation: AllocationId) {
        let r = &mut self.endpoint.admission_mut().registry;
        let session = self.sessions.get(&allocation);
        let Some(a) = r.allocations.get_mut(&allocation) else {
            return;
        };
        let Some(h) = session else {
            // An ended session: once its last connection is gone, admission forgets it.
            a.records.retain(|_, rec| rec.live > 0);
            if a.records.is_empty() {
                r.allocations.remove(&allocation);
            }
            return;
        };
        let records = &mut a.records;
        let read = contained(|| {
            let mut holders = 0_u32;
            for (id, rec) in records.iter_mut() {
                rec.holds = h.session.holds(id);
                holders = holders.wrapping_add(u32::from(rec.holds));
            }
            (holders, h.session.handles_left())
        });
        let Ok((holders, handles_left)) = read else {
            self.after_session_call(allocation, Call::Admission, Err(()));
            return;
        };
        a.records.retain(|_, rec| !rec.is_fresh());
        a.holders = holders;
        a.handles_left = handles_left;
    }

    fn note_gauges(&mut self) {
        self.signals.sessions = self.sessions.len() as u64;
        self.signals.reserved_bytes = self.reserved_bytes;
        self.signals.memory_headroom_bytes = self.budget_bytes.wrapping_sub(self.reserved_bytes);
        self.signals.cpu_reserved_wu_per_s = self.reserved_cpu;
        self.signals.cpu_headroom_wu_per_s = self.cpu_capacity.wrapping_sub(self.reserved_cpu);
    }
}

/// Adds one connection's breaker counters to the core's. `congestion` closes are counted at the
/// close itself, from its `Closed` event.
fn add_breaker(b: &mut crate::signals::BreakerSignals, s: &BreakerStats, floor_drops: u64) {
    b.trips = b.trips.wrapping_add(u64::from(s.trips));
    b.floor_time_us = b.floor_time_us.wrapping_add(s.floor_time_us);
    b.exits = b.exits.wrapping_add(u64::from(s.exits));
    b.floor_drops = b.floor_drops.wrapping_add(floor_drops);
}

/// What the shard and the agent keep for one allocation beside its session (C19 › Identity records:
/// churn may not grow memory outside the reservation), at a B-tree's worst fill (M2-E17's share):
/// per identity up to `max_identities`, its admission record, its issuance window (at most 4 times)
/// and its place in the join order; per slot, a connection's entry; per allocation,
/// its entries in the shard's and the agent's maps.
///
/// Public so the capacity record (netcore-dst's budgets) states what C19 reserves through this one
/// function (fix round 1, K).
///
/// # Errors
/// [`AllocationError::Config`] past `u64`.
pub fn shard_share_bytes(capacity: u32, max_identities: u32) -> Result<u64, AllocationError> {
    let window = map_share_bytes(size_of::<(PlayerId, VecDeque<UnixMs>)>())
        .wrapping_add(crate::alloc_agent::window_bytes());
    let per_identity = map_share_bytes(size_of::<(PlayerId, IdentityRecord)>())
        .wrapping_add(window)
        // The join order: a VecDeque grows to the next power of two, so twice its entries.
        .wrapping_add((size_of::<PlayerId>() as u64).wrapping_mul(2));
    let per_slot = map_share_bytes(size_of::<(ConnId, PeerOf)>());
    let per_allocation = map_share_bytes(size_of::<(AllocationId, HostedSession)>())
        .wrapping_add(map_share_bytes(size_of::<(AllocationId, AllocState)>()))
        .wrapping_add(crate::alloc_agent::issued_bytes());
    u64::from(max_identities)
        .checked_mul(per_identity)
        .and_then(|n| n.checked_add(u64::from(capacity).checked_mul(per_slot)?))
        .and_then(|n| n.checked_add(per_allocation))
        .ok_or(AllocationError::Config)
}

/// Runs one session call inside an unwind boundary (C19 › Panic containment): `Err(())` is a
/// panic, which ends that session alone.
fn contained<T>(f: impl FnOnce() -> T) -> Result<T, ()> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| ())
}

/// Drops a refused start's catalogue inside the unwind boundary, each entry in a boundary of its own
/// (review AG2-2, DOC3-4): a sim's `Drop` that panics does not unwind through a caller holding the
/// agent's lock, and a second that panics is not a panic during unwinding, which would abort. The
/// start's own refusal is what it returns, so a panic here is contained, uncounted (no shard exists to
/// count it), and the refusal stands.
fn drop_contained(catalogue: Vec<Hosting>) {
    for entry in catalogue {
        let _ = contained(move || drop(entry));
    }
}

fn bump(n: &mut u64) {
    *n = n.wrapping_add(1);
}
