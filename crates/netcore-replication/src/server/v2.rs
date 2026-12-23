//! The replication server under wire v2 (docs/m2/CONTRACTS.md C15v2; PROTOCOL v2 P.8, P.13;
//! SPEC §7 M2 › Rejoin). Security-class (docs/m2/PLAN.md §3.1). Owned by M2-WP16.
//!
//! Beside v1's server, which the port's DST runs and vectors keep. What this one adds:
//! - **The identity binding** (C13): a handle belongs to a [`PlayerId`]. `leave` detaches the
//!   peer and holds the player's entity for the grace period; a rejoin or a supersede gets the
//!   handle and the entity back, with a full snapshot; the end of the grace period releases
//!   them.
//! - **Per-input views** clamped when applied: `view_future`, `view_bounded`, `view_none`, and
//!   `view_unsteady` when received, each counted and none FATAL. The bound is the later of
//!   `maxRewindTicks` before the input's tick and the view floor (SPEC §4.5).
//! - **The world cap**: a client's world never exceeds `maxWorldEntities`. A new entity past it
//!   stays owed and is counted, as one past the byte budget is.
//! - **Faults** (resilience.md §3): a faulting input is dropped and counted, its third in 60 s
//!   closes the client `sim_culprit`; a faulting or over-ceiling step ends the session, read
//!   through [`ReplicationServerV2::session_end`].
//! - **The tick window**: `exhausted` (4) when the tick passes 2¹⁵ beyond the newest ack.
//!
//! A snapshot's record and its accumulators commit only once the link accepted the send, so a
//! refused send leaves that client owed everything it was owed, and spends nothing of another
//! client's. A connection this server closes is served by no later loop.
//!
//! **Loss recovery** (M2-WP26): a write's score clears when the link takes it and comes back when
//! the newest ack passes its Snapshot without naming it, so a lost write is written again next
//! instead of waiting a rotation; and the newest ack's record is kept past the history ring, so a
//! stale ack still has its baseline and the client keeps the world it holds.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::mem::size_of;
use core::num::{NonZeroU32, NonZeroU64};

use netcore_base::codec::Writer;
use netcore_proto::conn::Reliability;
use netcore_proto::conn::v2::{ConnectionConfig, TickRate as ConnTickRate, map_share_bytes};
use netcore_proto::link::{ModelClose, PlayerId};
use netcore_proto::reliable::{MAX_BODY, MAX_UNRELIABLE};
use netcore_proto::wire::v2::{ecn_size, unreliable_size};
use netcore_proto::{LinkStats, MessageLink, MonotonicGuard, Time};
use netcore_sim::{Authoritative, EntityId, InputContext, Meter, PlayerHandle, SimError, Tick};

use super::{PlayerStats, Scratch, ServerConfig, ServerError};
use crate::client::v2::{MAX_WORLD_ENTITIES_V2, MIN_WORLD_HISTORY};
use crate::clock::StepClock;
use crate::history::TickRing;
use crate::wire::{
    Entity, INPUTS_PER_PACKET, MAX_ENTITIES_PER_SNAPSHOT, MAX_ENTITY_LEN, SIM_ID_LEN,
    SNAPSHOT_HEADER_MAX_LEN, SnapshotHeader, WELCOME_V2_MAX_LEN, WelcomeV2, WireError,
    decode_input_v2, encode_despawn, encode_entity, encode_snapshot, encode_welcome_v2,
    reconstruct_ack, reconstruct_seq,
};
use crate::{MAX_INTERPOLATION_TICKS, bump, len64};

/// The tick window (P.8): the tick passing this far beyond the newest ack closes `exhausted` (4).
pub const TICK_WINDOW: u64 = 1 << 15;
/// The window of `fault_inputs` that closes a client `sim_culprit`, in µs (resilience.md §3).
pub const FAULT_WINDOW_US: u64 = 60_000_000;
/// The fewest bytes an entity update takes: an id, its flags and a delta or type, 1 byte each.
const MIN_ENTITY_LEN: u64 = 3;
/// The most players a configuration may declare.
pub const MAX_PLAYERS: u32 = 1 << 16;
/// The world history every v2 client keeps at least (M2-E23): it holds an acknowledged world until it applies
/// a Snapshot whose tick shares that world's slot, at least this many ticks later.
pub const CLIENT_WORLD_HISTORY: u32 = MIN_WORLD_HISTORY;
/// How many records a client's ring keeps past it (M2-WP26): one acknowledged, the newest, which the client
/// holds, and the newest others sent after it, which an ack arriving after the ring reused its slot may name.
pub const PINNED_RECORDS: usize = 3;

/// A record the ring moved past (M2-WP26).
#[derive(Debug)]
struct Pin {
    tick: Tick,
    record: Record,
    /// Its share of the retained versions, read after its tick's records were built ([`record_share`]).
    share: u64,
    /// Whether an ack named it: the client applied it, so holds it until it applies a Snapshot on its
    /// slot in its world history.
    acked: bool,
    /// The first Snapshot sent to this client after it whose tick shares its slot in a
    /// `CLIENT_WORLD_HISTORY` ring. From then the client may no longer hold it, whatever order Snapshots
    /// arrive in.
    shadow: Option<Tick>,
}

/// The v2 server's configuration: v1's and what C15v2 adds. Every value is in its domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConfigV2 {
    base: ServerConfig,
    sim_id: [u8; SIM_ID_LEN],
    max_world_entities: NonZeroU32,
    max_players: NonZeroU32,
    max_identities: NonZeroU32,
    max_game_entities: NonZeroU32,
    max_rewind_ticks: u32,
    grace_us: u64,
    step_ceiling_wu: Option<u64>,
    game_state_bytes: u64,
}

/// What a floor packet's body has left beside the largest Snapshot `base` allows, its unreliable frame
/// and the largest ECN block (C6v2, S11): `None` if they do not fit. The packet header and the ack are
/// outside the body.
fn floor_room_left(base: ServerConfig) -> Option<usize> {
    let budget = base
        .max_snapshot_bytes()
        .checked_sub(ServerConfig::MIN_SNAPSHOT_BYTES)?;
    let body = budget.max((budget / 4).checked_add(5)?);
    let worst = usize::try_from(body)
        .ok()?
        .checked_add(SNAPSHOT_HEADER_MAX_LEN)?;
    let frame = unreliable_size(worst)?;
    let ecn = ecn_size(&[u32::MAX; 3]);
    MAX_BODY.checked_sub(frame)?.checked_sub(ecn)
}

impl ServerConfigV2 {
    /// `base` for a game with `sim_id`, a client's world cap of `max_world_entities` (`1..=8,192`: no v2
    /// client can hold more, M2-E23, so a larger cap would close every client `incompatible` at its Welcome),
    /// room for `max_players` (`1..=2¹⁶`) identities at once, the most entities the game's own world
    /// ever holds, `max_game_entities`, which can pass a client's cap, and the game's worst-case
    /// memory, `game_state_bytes`: its own `Authoritative::max_state_mem_bytes(max_players)` (M2-E20).
    /// [`ReplicationServerV2::reservation`] reads the last two and has no game to ask, so both are
    /// required, and [`ReplicationServerV2::new`] refuses a game state its game disagrees with: a
    /// default would be a silent hole in C19's sum. A world past `max_game_entities` is [`ServerError::GameWorldTooLarge`]. `maxRewindTicks` starts at one second of ticks
    /// (TS's default), the grace period at 30 s, `max_identities` at 16 × `max_players` (C19), and
    /// the step ceiling at the game's declaration.
    ///
    /// # Errors
    /// [`ServerError::GameStateUndeclared`] for a game state of 0; [`ServerError::Config`] outside
    /// those domains, for a `base` whose `history_ticks` is above [`CLIENT_WORLD_HISTORY`], and for a `base`
    /// whose largest Snapshot, with its
    /// unreliable frame and the largest ECN block, would not fit a floor packet's body (C6v2): it would
    /// wait behind the ECN block for the whole hold. That bounds `maxSnapshotBytes` at 1,151; v1, which
    /// has no floor, takes up to 1,168.
    pub fn new(
        base: ServerConfig,
        sim_id: [u8; SIM_ID_LEN],
        max_world_entities: u32,
        max_players: u32,
        max_game_entities: u32,
        game_state_bytes: u64,
    ) -> Result<Self, ServerError> {
        let max_world_entities = NonZeroU32::new(max_world_entities)
            .filter(|c| c.get() <= MAX_WORLD_ENTITIES_V2)
            .ok_or(ServerError::Config)?;
        let max_players = NonZeroU32::new(max_players)
            .filter(|c| c.get() <= MAX_PLAYERS)
            .ok_or(ServerError::Config)?;
        let max_game_entities = NonZeroU32::new(max_game_entities).ok_or(ServerError::Config)?;
        // A record must be kept, and its Snapshots-on-its-slot seen, from before the client's history wraps.
        if base.history_ticks() > CLIENT_WORLD_HISTORY {
            return Err(ServerError::Config);
        }
        if game_state_bytes == 0 {
            return Err(ServerError::GameStateUndeclared);
        }
        if floor_room_left(base).is_none() {
            return Err(ServerError::Config);
        }
        let max_identities = max_players
            .get()
            .checked_mul(16)
            .and_then(NonZeroU32::new)
            .ok_or(ServerError::Config)?;
        Ok(Self {
            base,
            sim_id,
            max_world_entities,
            max_players,
            max_identities,
            max_game_entities,
            max_rewind_ticks: base.tick_rate().get(),
            grace_us: 30_000_000,
            step_ceiling_wu: None,
            game_state_bytes,
        })
    }

    /// `maxRewindTicks`, the hard bound on rewind, a title parameter (SPEC §4.5).
    #[must_use]
    pub const fn with_max_rewind_ticks(self, n: u32) -> Self {
        Self {
            max_rewind_ticks: n,
            ..self
        }
    }

    /// The grace period, in ms: a session parameter of the allocation (C13, C19).
    #[must_use]
    pub const fn with_grace_ms(self, ms: u32) -> Self {
        Self {
            // ms < 2³², so × 1000 fits a u64.
            grace_us: (ms as u64).wrapping_mul(1000),
            ..self
        }
    }

    /// The most distinct identities over the session (C19's issuance bound).
    ///
    /// # Errors
    /// [`ServerError::Config`] for 0.
    pub fn with_max_identities(self, n: u32) -> Result<Self, ServerError> {
        let max_identities = NonZeroU32::new(n).ok_or(ServerError::Config)?;
        Ok(Self {
            max_identities,
            ..self
        })
    }

    /// The session's limit per step, in work units; the game's `max_step_wu()` until set.
    #[must_use]
    pub const fn with_step_ceiling_wu(self, wu: u64) -> Self {
        Self {
            step_ceiling_wu: Some(wu),
            ..self
        }
    }

    /// v1's part.
    #[must_use]
    pub const fn base(&self) -> &ServerConfig {
        &self.base
    }

    /// `maxRewindTicks`.
    #[must_use]
    pub const fn max_rewind_ticks(&self) -> u32 {
        self.max_rewind_ticks
    }

    /// The per-model numbers C7v2 takes per allocation (C15v2 `connection_config`): the Welcome
    /// is replication's one reliable message, and its reliable rate is unpaced, its transfer
    /// being its Snapshot budget.
    ///
    /// # Errors
    /// [`ServerError::Config`] for a tick rate the connection layer refuses.
    pub fn connection_config(&self) -> Result<ConnectionConfig, ServerError> {
        let hz = u16::try_from(self.base.tick_rate().get()).map_err(|_| ServerError::Config)?;
        Ok(ConnectionConfig {
            max_server_to_client: u32::try_from(WELCOME_V2_MAX_LEN)
                .map_err(|_| ServerError::Config)?,
            tick_rate: ConnTickRate::new(hz).ok_or(ServerError::Config)?,
            reliable_rate: None,
            token_cap: None,
            handshake_budget: None,
        })
    }
}

/// A session's declared worst-case memory (C15v2 `reservation`; M2-E17), by what holds it, in
/// bytes. C19 sums [`Reservation::total`] at admission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reservation {
    /// `conn::v2::connection_reservation` per player. Replication pins no shared body, so its
    /// `pinned_generation_bytes` is 0.
    pub connections: u64,
    /// The players' own state: each record, its input queue and its accumulators.
    pub per_client: u64,
    /// The world history: each player's records of what it holds, in every ring slot.
    pub world_history: u64,
    /// The entities those records share, and the tick's world.
    pub entities: u64,
    /// One fault-window record per identity at `max_identities` (C19 › Identity records).
    pub identity_records: u64,
    /// The per-snapshot scratch, and one snapshot's working maps.
    pub scratch: u64,
    /// The game's declared state ([`ServerConfigV2::new`]'s `game_state_bytes`).
    pub game_state: u64,
}

impl Reservation {
    /// The session's reservation; `None` past `u64`.
    #[must_use]
    pub fn total(&self) -> Option<u64> {
        [
            self.connections,
            self.per_client,
            self.world_history,
            self.entities,
            self.identity_records,
            self.scratch,
            self.game_state,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
    }

    /// All of it but the connections, which `tests/conn_v2_reservation.rs` pins: what this
    /// crate's own allocations must stay within.
    #[must_use]
    pub fn model_bytes(&self) -> Option<u64> {
        self.total()?.checked_sub(self.connections)
    }
}

/// Why a session ended (P.11's rows 12 and 18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEndReason {
    /// `sim_fault`: an `Authoritative::step` fault, which no client's input can be blamed for.
    SimFault,
    /// `session_cost`: a step over its ceiling.
    SessionCost,
}

/// A session end (C15v2): polled, and applied by C19 to every client of the session, which adds
/// the build to this diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEnd {
    /// The reason every client closes with.
    pub reason: SessionEndReason,
    /// The tick whose step failed.
    pub tick: Tick,
    /// The sim's error.
    pub error: SimError,
    /// What the step had charged when it failed.
    pub charged_wu: u64,
    /// The ceiling it ran under.
    pub ceiling_wu: u64,
}

/// The session's own counters: drops with no client to count them against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStats {
    /// Inputs from a peer the session does not hold: one this server closed, or one whose
    /// `leave` crossed the delivery.
    pub inputs_unknown_peer: u64,
    /// Inputs after the session ended.
    pub inputs_after_end: u64,
    /// Fault windows lost because `max_identities` records already held one: unreachable under
    /// C19's issuance bound, so a count above 0 means that bound broke.
    pub fault_records_dropped: u64,
    /// Clients closed `sim_culprit`.
    pub culprit_closes: u64,
    /// `sim_culprit` closes the link refused.
    pub close_refused: u64,
    /// Baseline resets the retained-versions limit made (M2WP26-RESERVATION-LAG), every client's.
    pub retained_resets: u64,
    /// Snapshot ticks that ended with the retained versions above the limit and no client left to
    /// reset: the reservation did not hold.
    pub retained_over: u64,
    /// The most records one snapshot tick's ranking of offenders visited (each once, its share read,
    /// none of its entries): the retained-versions limit's cost, at most players × (the ring's slots
    /// the snapshot cadence fills + `PINNED_RECORDS`). C19's CPU admission does not reserve it: at
    /// R64 that bound, 2,240 visits, is shown to be under 1% of the on-time snapshot tick (M2-WP19 fix
    /// rounds 2 and 3, AB-1, AB2-4). The share pass that feeds it (its `record_share`: each new record
    /// walked beside the world once, one count read per eighth entry) is neither counted here
    /// nor reserved: it runs only while the session is past half its target. On the development PC
    /// it measured about 0.53 ms of a 7.1 ms R64 snapshot tick, about 7.4% (the median of five
    /// interleaved shares-on less shares-off p50 differences, 0.38 to 0.79 ms; `replication_tick_time`,
    /// report-only; fix rounds 4 and 5, EST3-2, RUN4-2). Above 1%, it is an input to M2-WP11 B's
    /// calibration and sizing margin, beside the verify pool.
    pub retained_visits_max: u64,
    /// Snapshot ticks whose records passed the limit, so the limit chose offenders.
    pub retained_choices: u64,
    /// Clients ranked by those choices: one per client per choice, never one per pass (AB-1).
    pub retained_ranked: u64,
}

/// One input waiting for its tick.
#[derive(Clone, Debug)]
struct Queued<I> {
    seq: u32,
    input: I,
    /// The claim, unclamped; `None` for a viewless input.
    view: Option<i64>,
}

/// One version of an entity, as a tick's world made it, counted live while any record or world holds
/// it (M2WP26-RESERVATION-LAG): the session's retained versions are a count, read in O(1).
#[derive(Debug)]
struct Version {
    entity: Entity,
    live: Rc<Cell<u64>>,
}

impl Version {
    fn new(entity: Entity, live: &Rc<Cell<u64>>) -> Self {
        // One per entity per snapshot tick, each dropped once: far below 2⁶⁴.
        live.set(live.get().wrapping_add(1));
        Self {
            entity,
            live: Rc::clone(live),
        }
    }
}

impl Drop for Version {
    fn drop(&mut self) {
        self.live.set(self.live.get().wrapping_sub(1));
    }
}

impl core::ops::Deref for Version {
    type Target = Entity;

    fn deref(&self) -> &Entity {
        &self.entity
    }
}

/// What a client holds after a snapshot, sorted by id. Its entities are the session's own, shard-local
/// as `SharedMessage` is, so they share without an atomic per clone and per drop: a record is rebuilt
/// per client per snapshot, and those were much of its cost.
type Record = Vec<(EntityId, Rc<Version>)>;

/// A record with its share of the retained versions, as it moves in and out of a client's ring
/// ([`record_share`]). In the ring the two are stored apart ([`ring::RecordRing`]).
#[derive(Debug)]
struct Held {
    record: Record,
    share: u64,
}

/// A client's ring of records, with each record's share of the retained versions stored beside it in a
/// ring of its own (M2-WP19 fix round 4, AB2-2, DOC3-2). The ranking reads only the shares' ring, a
/// `TickRing<u64>`, so it cannot reach an entry. Both rings take the same operations on the same ticks
/// here and nowhere else, so they always hold the same ticks.
mod ring {
    use netcore_sim::Tick;

    use super::{Held, Record};
    use crate::history::{Newer, TickRing};

    #[derive(Debug)]
    pub(super) struct RecordRing {
        records: TickRing<Record>,
        shares: TickRing<u64>,
        /// Test only: records handed out by `get` and `for_each`, so a test can see that the
        /// retained limit's choice reads none (fix round 5, EST4-2).
        #[cfg(test)]
        reads: core::cell::Cell<u64>,
    }

    impl RecordRing {
        pub(super) fn new(capacity: u32) -> Option<Self> {
            Some(Self {
                records: TickRing::new(capacity)?,
                shares: TickRing::new(capacity)?,
                #[cfg(test)]
                reads: core::cell::Cell::new(0),
            })
        }

        /// Both rings' entries for one tick, joined. The shares' ring holds an entry for every
        /// record's tick, so a missing share cannot be; were it, the record would rank as holding
        /// nothing, which orders it last and never stops the limit (L1).
        fn join(
            record: Option<(Tick, Record)>,
            share: Option<(Tick, u64)>,
        ) -> Option<(Tick, Held)> {
            record.map(|(tick, record)| {
                let share = share.filter(|(t, _)| *t == tick).map_or(0, |(_, s)| s);
                (tick, Held { record, share })
            })
        }

        /// Stores `held` for `tick`, returning what it displaced.
        pub(super) fn replace(
            &mut self,
            tick: Tick,
            held: Held,
        ) -> Result<Option<(Tick, Held)>, Newer> {
            let record = self.records.replace(tick, held.record)?;
            let share = self.shares.replace(tick, held.share)?;
            Ok(Self::join(record, share))
        }

        /// Takes the entry in `tick`'s slot if it is for an earlier tick.
        pub(super) fn evict_older(&mut self, tick: Tick) -> Option<(Tick, Held)> {
            let record = self.records.evict_older(tick);
            let share = self.shares.evict_older(tick);
            Self::join(record, share)
        }

        /// Takes the entry for `tick`.
        pub(super) fn take(&mut self, tick: Tick) -> Option<Held> {
            let record = self.records.take(tick).map(|r| (tick, r));
            let share = self.shares.take(tick).map(|s| (tick, s));
            Self::join(record, share).map(|(_, h)| h)
        }

        /// The record for `tick`.
        pub(super) fn get(&self, tick: Tick) -> Option<&Record> {
            let r = self.records.get(tick);
            #[cfg(test)]
            self.reads
                .set(self.reads.get().wrapping_add(u64::from(r.is_some())));
            r
        }

        /// Sets the share of the record for `tick`, if the ring holds it.
        pub(super) fn set_share(&mut self, tick: Tick, share: u64) {
            if self.records.get(tick).is_some() {
                let _ = self.shares.set(tick, share);
            }
        }

        /// Each record held.
        pub(super) fn for_each(&self, mut f: impl FnMut(&Record)) {
            self.records.for_each(|r| {
                #[cfg(test)]
                self.reads.set(self.reads.get().wrapping_add(1));
                f(r);
            });
        }

        /// Test only: the records handed out so far.
        #[cfg(test)]
        pub(super) fn reads(&self) -> u64 {
            self.reads.get()
        }

        /// The shares, alone: what the ranking reads.
        pub(super) const fn shares(&self) -> &TickRing<u64> {
            &self.shares
        }

        /// Forgets every record and share.
        pub(super) fn clear(&mut self) {
            self.records.clear();
            self.shares.clear();
        }
    }
}

/// One whole version in a record's share of the retained versions: 2^20.
const SHARE_ONE: u32 = 1 << 20;

/// One record entry in this many, by position from a per-tick salted offset, is read for its share
/// ([`record_share`]).
const SHARE_STRIDE: usize = 8;

/// One read entry's whole version: [`SHARE_ONE`] × [`SHARE_STRIDE`], since it stands for that many.
const SAMPLE_ONE: u32 = 1 << 23;
const _: () = assert!(SAMPLE_ONE == SHARE_ONE << 3 && SHARE_STRIDE == 1 << 3);

/// Where a snapshot tick's stride of [`SHARE_STRIDE`] starts in each record: a splitmix64 finaliser
/// of the tick, so the read positions move every tick (fix round 5, seat item 3). A periodic layout can
/// line up with one tick's offset, and that record's share then reads low or 0; the estimate only
/// orders the limit's candidates (fix round 4, EST3-1), so that changes an order, never whether the
/// limit acts.
fn stride_offset(tick: Tick) -> usize {
    let mut z = u64::from(tick.get()).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // The low 3 bits: below SHARE_STRIDE.
    let [low, ..] = z.to_le_bytes();
    usize::from(low & 7)
}

/// Half the retained-versions limit's target (the limit less the next tick's world): from there a
/// snapshot tick's records' shares are read. The limit counts the world, so it is at least the world.
fn shares_from(version_limit: u64, max_game_entities: NonZeroU32) -> u64 {
    version_limit
        .checked_sub(u64::from(max_game_entities.get()))
        .map_or(0, |target| target / 2)
}

/// A record's share of the retained versions, in 2^-20 of a version (M2-WP19 fix rounds 2 and 3, AB-1,
/// AB2-1), read once every record of its snapshot tick is built, so that no client's share depends on
/// which clients were built before it: each carried entry counts one over its version's holders then.
/// An entry from the tick's world (the same `Rc`) counts nothing: the world holds it while the records
/// are built, and it is counted in the records that carry it on. A version only this client's records
/// hold counts about whole across them; one many clients hold counts little. It is an estimate:
/// holders as the record was built, not when the limit acts. Both lists are sorted by id.
///
/// Only one entry in [`SHARE_STRIDE`] is read, by position from a per-tick salted offset
/// ([`stride_offset`]), each counted [`SHARE_STRIDE`] times; the others are not touched. Reading a
/// version's count is a load from its own allocation, and reading every one cost about 10% of an R64
/// snapshot tick on the development PC (fix round 3, AB2-3). The estimate only orders the limit's
/// candidates, so a stride that lines up with a periodic layout changes an order, never whether the
/// limit acts (fix rounds 4 and 5).
fn record_share(record: &Record, world: &Record, tick: Tick) -> u64 {
    let mut share = 0_u64;
    let mut w = world.iter().peekable();
    for (id, v) in record
        .iter()
        .skip(stride_offset(tick))
        .step_by(SHARE_STRIDE)
    {
        while w.next_if(|(wid, _)| wid < id).is_some() {}
        let fresh = w
            .peek()
            .is_some_and(|(wid, wv)| wid == id && Rc::ptr_eq(wv, v));
        if !fresh {
            // The entry holds the version, so the count is at least 1; one past u32 counts nothing.
            if let Some(holders) = u32::try_from(Rc::strong_count(v))
                .ok()
                .and_then(NonZeroU32::new)
            {
                share = share.wrapping_add(u64::from(SAMPLE_ONE / holders));
            }
        }
    }
    share
}

/// The two newest faults of an identity, for "the third in 60 s".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FaultWindow {
    older: Option<Time>,
    newer: Option<Time>,
}

impl FaultWindow {
    /// Records a fault at `now`, reporting whether it is the third within the window (exactly
    /// 60 s after the first still counts).
    fn note(&mut self, now: Time) -> Result<bool, ServerError> {
        let third = match self.older {
            Some(t) => now.micros_since(t)? <= FAULT_WINDOW_US,
            None => false,
        };
        self.older = self.newer;
        self.newer = Some(now);
        Ok(third)
    }

    /// Whether no fault in it can still count at `now`: dropping it changes nothing a later
    /// fault would see, so such a record is reclaimed (C19 › Identity records).
    fn expired(&self, now: Time) -> bool {
        self.newer
            .is_none_or(|t| now.micros_since(t).is_ok_and(|e| e > FAULT_WINDOW_US))
    }
}

/// A player's connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conn<P> {
    Live(P),
    /// Detached, its entity held; `since` is `None` when no call had yet shown a time, and the
    /// next `update` starts the grace period.
    Held {
        since: Option<Time>,
    },
}

/// One identity's state in the session.
#[derive(Debug)]
struct Player<P, I> {
    identity: PlayerId,
    handle: PlayerHandle,
    conn: Conn<P>,
    queue: VecDeque<Queued<I>>,
    /// R (P.8): the highest `newestSeq` received on the connection, 0 before any.
    highest_newest: u32,
    highest_seq: Option<u32>,
    last_processed_seq: Option<u32>,
    last_input: I,
    last_view: Option<u64>,
    /// The newest ack applied from the connection.
    ack_tick: Option<Tick>,
    /// The tick the connection joined at, `None` before the server's first.
    join_tick: Option<Tick>,
    sent: ring::RecordRing,
    /// Records the ring moved past (M2-WP26): at most one acknowledged, the newest, a baseline however old
    /// and, for an ack that names a record the server no longer holds, the world the client still holds; and
    /// the newest sent after the ack, which a late ack may name.
    pinned: [Option<Pin>; PINNED_RECORDS],
    /// By id: only what the client is owed, with its score and its write in flight.
    accumulators: Vec<Acc>,
    /// Where the next Snapshot's despawns start, when the budget left some unwritten; else from the
    /// lowest id. A scan always from the bottom would starve the high ids.
    despawn_from: Option<EntityId>,
    faults: FaultWindow,
    stats: PlayerStats,
    /// The ack at this client's last retained-versions reset: until a newer ack is applied it holds
    /// only that baseline and what was sent since, and is not reset again.
    reset_ack: Option<Tick>,
    /// The retained-versions limit's place for it, set once per snapshot tick that passes the limit
    /// ([`rank_of`]), and cleared when the client is reset or is no candidate.
    rank: Option<RankKey>,
}

/// The replication server under wire v2, generic over the game and the link's peer handle.
#[derive(Debug)]
pub struct ReplicationServerV2<G: Authoritative, P> {
    game: G,
    config: ServerConfigV2,
    budget: u32,
    guard: MonotonicGuard,
    clock: StepClock,
    tick: Option<Tick>,
    /// In first-join order; a rejoin keeps its place, a release removes.
    players: Vec<Player<P, G::Input>>,
    /// Peers this server closed whose `leave` has not come yet.
    closing: Vec<P>,
    /// The fault windows of identities with no player, while one can still count.
    fault_records: BTreeMap<PlayerId, FaultWindow>,
    next_handle: u64,
    fault: Option<ServerError>,
    end: Option<SessionEnd>,
    session: SessionStats,
    inputs: [G::Input; INPUTS_PER_PACKET],
    scratch: Scratch,
    lists: Working,
    /// Entity versions alive: in the tick's world or any record (M2WP26-RESERVATION-LAG).
    versions: Rc<Cell<u64>>,
    /// The versions `reservation()` reserves, the tick's world included.
    version_limit: u64,
    /// The most versions alive at once, read at each snapshot tick once its world exists.
    version_peak: u64,
    /// Past this many versions alive at a snapshot tick, its records' shares are read
    /// ([`record_share`]): half the limit's target. Below it no choice is near, and the share pass's
    /// walk of each new record is skipped (fix round 3, AB2-3).
    shares_from: u64,
    /// Test only: ring records read anywhere in the retained limit's choice, its ranking and its resets
    /// and every exit (fix rounds 5 and 6, EST4-2, EST5-2): the choice reads shares, never records, so
    /// this stays 0.
    #[cfg(test)]
    choice_record_reads: u64,
}

impl<G: Authoritative, P: Copy + Ord + core::fmt::Debug> ReplicationServerV2<G, P> {
    /// A server running `game` under `config`. The clock starts at the first `update`.
    ///
    /// # Errors
    /// [`ServerError::GameStateDisagrees`] for a configuration whose game state is not `game`'s own
    /// `max_state_mem_bytes(max_players)` (M2-E20), and [`ServerError::Config`] for a budget that does
    /// not fit this target's `usize`.
    pub fn new(game: G, config: ServerConfigV2) -> Result<Self, ServerError> {
        if game.max_state_mem_bytes(config.max_players.get()) != config.game_state_bytes {
            return Err(ServerError::GameStateDisagrees);
        }
        let budget = config.base.budget()?;
        let room = usize::try_from(budget).map_err(|_| ServerError::Config)?;
        let neutral = game.neutral_input();
        // Both at their bound now, so `reservation` is what they ever hold.
        let players = usize::try_from(config.max_players.get()).map_err(|_| ServerError::Config)?;
        let version_limit = reserved_versions(&config)?;
        Ok(Self {
            inputs: core::array::from_fn(|_| neutral.clone()),
            scratch: Scratch {
                despawns: vec![0; (room / 4).wrapping_add(5)],
                updates: vec![0; room.wrapping_add(MAX_ENTITY_LEN)],
                message: vec![0; MAX_UNRELIABLE],
            },
            lists: Working::default(),
            game,
            config,
            budget,
            guard: MonotonicGuard::new(),
            clock: StepClock::new(config.base.tick_rate()),
            tick: None,
            players: Vec::with_capacity(players),
            closing: Vec::with_capacity(players),
            fault_records: BTreeMap::new(),
            next_handle: 1,
            fault: None,
            end: None,
            session: SessionStats::default(),
            versions: Rc::new(Cell::new(0)),
            version_limit,
            version_peak: 0,
            shares_from: shares_from(version_limit, config.max_game_entities),
            #[cfg(test)]
            choice_record_reads: 0,
        })
    }

    /// The game.
    #[must_use]
    pub const fn game(&self) -> &G {
        &self.game
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ServerConfigV2 {
        &self.config
    }

    /// The last tick run, `None` before the first.
    #[must_use]
    pub const fn tick(&self) -> Option<Tick> {
        self.tick
    }

    /// The terminal fault (C15 › Error rules), if `update` has hit one.
    #[must_use]
    pub const fn fault(&self) -> Option<ServerError> {
        self.fault
    }

    /// The session's end, once a step has ended it (C15v2). No tick runs after it.
    #[must_use]
    pub const fn session_end(&self) -> Option<SessionEnd> {
        self.end
    }

    /// The session's own counters.
    #[must_use]
    pub const fn session_stats(&self) -> SessionStats {
        self.session
    }

    /// The counters of a peer the session holds live.
    #[must_use]
    pub fn player_stats(&self, peer: P) -> Option<PlayerStats> {
        self.player(peer).map(|p| p.stats)
    }

    /// The counters of an identity holding a handle, live or held.
    #[must_use]
    pub fn identity_stats(&self, identity: &PlayerId) -> Option<PlayerStats> {
        self.players
            .iter()
            .find(|p| p.identity == *identity)
            .map(|p| p.stats)
    }

    /// The handle of a peer the session holds live.
    #[must_use]
    pub fn handle(&self, peer: P) -> Option<PlayerHandle> {
        self.player(peer).map(|p| p.handle)
    }

    /// The handle `identity` holds, live or held.
    #[must_use]
    pub fn identity_handle(&self, identity: &PlayerId) -> Option<PlayerHandle> {
        self.players
            .iter()
            .find(|p| p.identity == *identity)
            .map(|p| p.handle)
    }

    /// How many handles the session has issued (review M2-WP3 E; C19's churn limit reads it).
    #[must_use]
    pub const fn handles_issued(&self) -> u64 {
        self.next_handle.wrapping_sub(1)
    }

    /// When `update` next has work: the next tick, or the first grace period's end, or the
    /// latest `now` seen before the clock starts. `None` once ended or faulted.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        if self.fault.is_some() || self.end.is_some() {
            return None;
        }
        let last = self.guard.last().unwrap_or(Time::ZERO);
        if !self.clock.started() {
            return Some(last);
        }
        let grace = self.config.grace_us;
        self.players
            .iter()
            .filter_map(|p| match p.conn {
                Conn::Live(_) => None,
                Conn::Held { since: None } => Some(last),
                Conn::Held { since: Some(t) } => t.checked_add_micros(grace).ok(),
            })
            .chain(self.clock.next_due())
            .min()
    }

    fn player(&self, peer: P) -> Option<&Player<P, G::Input>> {
        self.players.iter().find(|p| p.conn == Conn::Live(peer))
    }

    fn check_fault(&self) -> Result<(), ServerError> {
        self.fault.map_or(Ok(()), Err)
    }

    /// Binds `peer` to `identity` and sends it Welcome (C13). An identity that holds a handle
    /// gets it back with its entity, a rejoin or a supersede, and its next snapshot is full. A
    /// new identity takes the next handle. Atomic: on any error the server is as before.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::SessionEnded`]; [`ServerError::AlreadyJoined`];
    /// [`ServerError::IdentityLive`] when the identity's old connection has had no `leave`,
    /// against C13's order; [`ServerError::SessionFull`] for a new identity with no room;
    /// [`ServerError::HandlesExhausted`]; [`ServerError::Sim`] when the game's `on_join`
    /// refuses; [`ServerError::Link`] when the Welcome is refused.
    pub fn join<L: MessageLink<Peer = P>>(
        &mut self,
        peer: P,
        identity: PlayerId,
        link: &mut L,
    ) -> Result<PlayerHandle, ServerError> {
        self.check_fault()?;
        if self.end.is_some() {
            return Err(ServerError::SessionEnded);
        }
        if self.player(peer).is_some() || self.closing.contains(&peer) {
            return Err(ServerError::AlreadyJoined);
        }
        if let Some(last) = self.guard.last() {
            self.release_expired(last)?;
        }
        let welcome = WelcomeV2 {
            tick_rate: self.config.base.tick_rate(),
            snapshot_every_ticks: self.config.base.snapshot_every_ticks(),
            server_tick: self.tick,
            sim_id: self.config.sim_id,
            max_world_entities: self.config.max_world_entities,
        };
        let mut buf = [0_u8; WELCOME_V2_MAX_LEN];
        let mut w = Writer::new(&mut buf);
        encode_welcome_v2(&mut w, &welcome).map_err(ServerError::Encode)?;
        let msg = w.written().map_err(ServerError::Encode)?;
        let sent =
            ring::RecordRing::new(self.config.base.history_ticks()).ok_or(ServerError::Config)?;
        let neutral = self.game.neutral_input();
        let tick = self.tick;

        if let Some(p) = self.players.iter_mut().find(|p| p.identity == identity) {
            if matches!(p.conn, Conn::Live(_)) {
                return Err(ServerError::IdentityLive);
            }
            link.send(peer, Reliability::Reliable, msg)
                .map_err(ServerError::Link)?;
            // The new connection's state: nothing of the old one's ledger, baselines or claims
            // survives (SPEC §7 M2 › Supersede). The handle, the entity, the counters and the
            // fault window do.
            p.conn = Conn::Live(peer);
            p.highest_newest = 0;
            p.highest_seq = None;
            p.last_processed_seq = None;
            p.last_input = neutral;
            p.last_view = None;
            p.ack_tick = None;
            p.join_tick = tick;
            p.sent = sent;
            p.pinned = Default::default();
            p.reset_ack = None;
            p.accumulators.clear();
            return Ok(p.handle);
        }

        let held = len64(self.players.len());
        if held >= u64::from(self.config.max_players.get()) {
            return Err(ServerError::SessionFull);
        }
        if self.next_handle > u64::from(self.game.max_handle()) {
            return Err(ServerError::HandlesExhausted);
        }
        let handle = u32::try_from(self.next_handle)
            .map(PlayerHandle::new)
            .map_err(|_| ServerError::HandlesExhausted)?;
        self.game.on_join(handle).map_err(ServerError::Sim)?;
        if let Err(e) = link.send(peer, Reliability::Reliable, msg) {
            if let Err(undo) = self.game.on_leave(handle) {
                self.fault = Some(ServerError::Sim(undo));
                return Err(ServerError::Sim(undo));
            }
            return Err(ServerError::Link(e));
        }
        let faults = self.fault_records.remove(&identity).unwrap_or_default();
        let queue = usize::try_from(self.config.base.max_input_queue().get())
            .map_err(|_| ServerError::Config)?
            .wrapping_add(1);
        self.players.push(Player {
            identity,
            handle,
            conn: Conn::Live(peer),
            queue: VecDeque::with_capacity(queue),
            highest_newest: 0,
            highest_seq: None,
            last_processed_seq: None,
            last_input: neutral,
            last_view: None,
            ack_tick: None,
            join_tick: tick,
            sent,
            pinned: Default::default(),
            accumulators: Vec::new(),
            despawn_from: None,
            faults,
            stats: PlayerStats::default(),
            reset_ack: None,
            rank: None,
        });
        self.next_handle = self.next_handle.wrapping_add(1);
        Ok(handle)
    }

    /// `peer`'s connection closed (C13): the player's entity is held for the grace period, its
    /// pending inputs discarded. The peer of a connection this server closed is forgotten.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::UnknownPeer`] for a peer it never held or has
    /// already had a `leave` for.
    pub fn leave(&mut self, peer: P) -> Result<(), ServerError> {
        self.check_fault()?;
        if let Some(i) = self.closing.iter().position(|c| *c == peer) {
            self.closing.swap_remove(i);
            return Ok(());
        }
        let since = self.guard.last();
        let p = self
            .players
            .iter_mut()
            .find(|p| p.conn == Conn::Live(peer))
            .ok_or(ServerError::UnknownPeer)?;
        detach(p, since);
        Ok(())
    }

    /// One delivery from `peer`: an Input (P.8). Its new inputs join the queue with their
    /// claimed views, and the acknowledgement is recorded. An Input from a peer the session
    /// does not hold, or after the session's end, is dropped and counted.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::Backward`]; [`ServerError::Fatal`] for a message
    /// the server does not accept, after which the driver closes the connection
    /// `protocol_violation` (`model`). Nothing changes on an error.
    pub fn receive(&mut self, now: Time, peer: P, msg: &[u8]) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        let tick = self.tick;
        let depth = self.config.base.max_input_queue().get();
        if self.end.is_some() {
            bump(&mut self.session.inputs_after_end, 1);
            self.guard.advance(now)?;
            return Ok(());
        }
        let Some(p) = self.players.iter_mut().find(|p| p.conn == Conn::Live(peer)) else {
            bump(&mut self.session.inputs_unknown_peer, 1);
            self.guard.advance(now)?;
            return Ok(());
        };
        let m = decode_input_v2(self.game.input_codec(), msg, &mut self.inputs)
            .map_err(ServerError::Fatal)?;
        let newest =
            reconstruct_seq(m.newest_seq_low, p.highest_newest).map_err(ServerError::Fatal)?;
        // P.8 keeps v1's rule: inputs below sequence number 0 do not exist.
        if u64::from(m.count) > u64::from(newest).wrapping_add(1) {
            return Err(ServerError::Fatal(WireError::Codec(
                netcore_base::codec::CodecError::OutOfRange,
            )));
        }
        let ack = match m.ack_low {
            Some(low) => Some(reconstruct_ack(low, tick).map_err(ServerError::Fatal)?),
            None => None,
        };
        let views = ack.map_or([None; INPUTS_PER_PACKET], |a| m.views(a));

        // Commit.
        self.guard.advance(now)?;
        if m.unsteady() {
            bump(&mut p.stats.view_unsteady, 1);
        }
        p.highest_newest = p.highest_newest.max(newest);
        // count ≤ newest + 1, so first + i ≤ newest ≤ MAX_INPUT_SEQ.
        let first = newest.wrapping_add(1).wrapping_sub(u32::from(m.count));
        let items = self.inputs.iter().zip(views);
        for (k, (input, view)) in (0..u32::from(m.count)).zip(items) {
            let seq = first.wrapping_add(k);
            if p.highest_seq.is_some_and(|h| seq <= h) {
                continue;
            }
            p.queue.push_back(Queued {
                seq,
                input: input.clone(),
                view,
            });
            p.highest_seq = Some(seq);
            if len64(p.queue.len()) > u64::from(depth) {
                p.queue.pop_front();
                bump(&mut p.stats.inputs_evicted, 1);
            }
        }
        if let Some(a) = ack
            && p.ack_tick.is_none_or(|b| a > b)
        {
            p.ack_tick = Some(a);
        }
        Ok(())
    }

    /// Runs every tick due at `now`, and ends any grace period that has passed. A refused send
    /// or close is counted and the tick goes on for everyone else.
    ///
    /// # Errors
    /// The fault, if faulted; [`ServerError::Backward`] (nothing changes). A game or encoder
    /// failure no client's bytes can cause ([`ServerError::Sim`] other than a fault or an
    /// over-ceiling step, [`ServerError::SchemaMismatch`], [`ServerError::DuplicateEntity`],
    /// [`ServerError::Encode`], [`ServerError::ScoreOverflow`], [`ServerError::HistoryOrder`])
    /// faults the session terminally (C15 › Error rules).
    pub fn update<L: MessageLink<Peer = P>>(
        &mut self,
        now: Time,
        link: &mut L,
    ) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        if self.end.is_some() {
            self.guard.advance(now)?;
            return Ok(());
        }
        let (steps, clock) = self.clock.advance(now)?;
        self.guard.advance(now)?;
        self.clock = clock;
        for p in &mut self.players {
            if let Conn::Held {
                since: since @ None,
            } = &mut p.conn
            {
                *since = Some(now);
            }
        }
        if let Err(e) = self.release_expired(now) {
            self.fault = Some(e);
            return Err(e);
        }
        for _ in 0..steps {
            if self.end.is_some() {
                break;
            }
            if let Err(e) = self.run_tick(now, link) {
                self.fault = Some(e);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Ends every grace period that has passed at `now`: the entity goes, the handle is spent.
    fn release_expired(&mut self, now: Time) -> Result<(), ServerError> {
        let grace = self.config.grace_us;
        let mut i = 0_usize;
        while let Some(p) = self.players.get(i) {
            let over = match p.conn {
                Conn::Held { since: Some(t) } => now.micros_since(t)? >= grace,
                _ => false,
            };
            if over {
                self.release(i, now)?;
            } else {
                i = i.wrapping_add(1);
            }
        }
        Ok(())
    }

    /// Removes player `i`, its entity with it, and keeps its fault window while one can count.
    fn release(&mut self, i: usize, now: Time) -> Result<(), ServerError> {
        let p = self.players.get(i).ok_or(ServerError::UnknownPeer)?;
        let (handle, identity, faults) = (p.handle, p.identity, p.faults);
        self.game.on_leave(handle).map_err(ServerError::Sim)?;
        self.players.remove(i);
        self.keep_faults(identity, faults, now);
        Ok(())
    }

    fn keep_faults(&mut self, identity: PlayerId, faults: FaultWindow, now: Time) {
        self.fault_records.retain(|_, f| !f.expired(now));
        if faults.expired(now) {
            return;
        }
        if len64(self.fault_records.len()) >= u64::from(self.config.max_identities.get()) {
            bump(&mut self.session.fault_records_dropped, 1);
            return;
        }
        self.fault_records.insert(identity, faults);
    }

    /// One tick.
    fn run_tick<L: MessageLink<Peer = P>>(
        &mut self,
        now: Time,
        link: &mut L,
    ) -> Result<(), ServerError> {
        let tick = match self.tick {
            None => Tick::ZERO,
            Some(t) => t.next().map_err(ServerError::Sim)?,
        };
        self.tick = Some(tick);
        let mut i = 0_usize;
        while let Some(p) = self.players.get(i) {
            let Conn::Live(peer) = p.conn else {
                i = i.wrapping_add(1);
                continue;
            };
            if past_tick_window(p, tick) {
                self.close_for_window(i, peer, now, link)?;
                i = i.wrapping_add(1);
                continue;
            }
            if self.apply_one(i, peer, tick, now, &*link)? {
                self.close_culprit(i, peer, link)?;
            } else {
                i = i.wrapping_add(1);
            }
            if self.end.is_some() {
                return Ok(());
            }
        }
        let ceiling = self
            .config
            .step_ceiling_wu
            .unwrap_or_else(|| self.game.max_step_wu());
        let mut meter = Meter::new(ceiling);
        if let Err(error) = self.game.step(tick, &mut meter) {
            let reason = end_reason(error).ok_or(ServerError::Sim(error))?;
            self.end = Some(SessionEnd {
                reason,
                tick,
                error,
                charged_wu: meter.charged(),
                ceiling_wu: ceiling,
            });
            return Ok(());
        }
        let every = self.config.base.snapshot_every_ticks().get();
        let any_live = self.players.iter().any(|p| matches!(p.conn, Conn::Live(_)));
        if !tick.get().is_multiple_of(every) || !any_live {
            return Ok(());
        }
        let world = tick_world(
            &self.game,
            u64::from(self.config.max_game_entities.get()),
            &self.versions,
        )?;
        self.version_peak = self.version_peak.max(self.versions.get());
        let s = Snap {
            game: &self.game,
            budget: u64::from(self.budget),
            cap: u64::from(self.config.max_world_entities.get()),
            history: self.config.base.history_ticks(),
            every,
            world: &world,
            tick,
        };
        for p in &mut self.players {
            if let Conn::Live(peer) = p.conn {
                if link.unreliable_queued(peer) {
                    // The last Snapshot waits unsent, as on the connection's floor (C6v2: one packet per
                    // 100 ms): a second would make it discard the first, with what the first cleared.
                    // This tick's slot keeps a record at least a history old, which is no baseline; as a
                    // refused Snapshot's does, it goes, or the client would keep a ring past the window.
                    bump(&mut p.stats.snapshots_waited, 1);
                    if let Some(old) = p.sent.evict_older(tick) {
                        retire(p, &mut self.lists.spare, old);
                    }
                } else {
                    s.send(&mut self.scratch, &mut self.lists, p, peer, link)?;
                }
            }
        }
        // Every record of the tick is built: their shares now, read alike for every client (AB2-1),
        // once the session is near enough its limit for a choice to come (AB2-3).
        if self.versions.get() > self.shares_from {
            for p in &mut self.players {
                if let Some(share) = p.sent.get(tick).map(|r| record_share(r, &world, tick)) {
                    p.sent.set_share(tick, share);
                }
            }
        }
        drop(world);
        self.hold_versions();
        Ok(())
    }

    /// The runtime limit on retained memory (M2WP26-RESERVATION-LAG; the maintainer's ruling of
    /// 2026-11-10; redesigned in M2-WP19's fix rounds 1 to 3). Once a snapshot tick's world is
    /// dropped, the versions the records keep must leave room for the next tick's world, so the
    /// reservation holds at the peak: while they pass `reserved_versions` less `max_game_entities`,
    /// the client ranked highest is reset.
    /// - **An order, never a gate.** While the versions pass the target, a client is reset, whatever
    ///   the estimates (fix round 4, EST3-1). Every client with an ack, an acknowledged world held to
    ///   keep and at least one other record is a candidate; one with no ack yet, or reset with no newer
    ///   ack since, is not. A tick with no candidate left is `retained_over`.
    /// - **The order, once a tick.** Candidates are ordered by [`RankKey`]: the estimate of the versions
    ///   only the client's records hold (their shares less that of the record a reset keeps), then the
    ///   records a reset drops, then the ack's lag; the first in join order wins a tie. Each record's
    ///   share is read once its tick's records are all built, so no join order moves it, from one entry
    ///   in eight by position, starting at an offset salted with the tick ([`stride_offset`],
    ///   [`record_share`]), and only while the session is past half the target. The order reads the shares' ring and what the
    ///   pins say of themselves ([`rank_of`]), never a record: one read per record, never one per entry,
    ///   and a reset of one client leaves the others' places as they were (fix rounds 2 to 4, AB-1,
    ///   AB2-1, AB2-2).
    /// - **A reset to a delta, not to empty.** The client keeps its newest acknowledged record as its one
    ///   pin and drops the rest of its ring and pins, so its next Snapshot is a delta on that world through
    ///   M2-E23's older-baseline path: no entity is taken from its world. Its ack, and with it the tick
    ///   window's anchor, is untouched. No wire change.
    /// - Counted per client (`baseline_resets`) and per session (`retained_resets`); a tick that still
    ///   ends above the limit with no client left to reset is `retained_over`. The records the ranking
    ///   visits are `retained_visits_max`'s.
    /// - In test builds every ring record handed out across the whole choice, every exit included, is
    ///   counted, and the lib test asserts none is (fix round 6, EST5-2).
    fn hold_versions(&mut self) {
        #[cfg(test)]
        let reads_before: u64 = self.players.iter().map(|p| p.sent.reads()).sum();
        self.choose_and_reset();
        #[cfg(test)]
        {
            let after: u64 = self.players.iter().map(|p| p.sent.reads()).sum();
            self.choice_record_reads = self
                .choice_record_reads
                .wrapping_add(after.wrapping_sub(reads_before));
        }
    }

    /// [`Self::hold_versions`]'s body: the ranking, then the resets.
    fn choose_and_reset(&mut self) {
        let world = u64::from(self.config.max_game_entities.get());
        let target = self.version_limit.saturating_sub(world);
        if self.versions.get() <= target {
            return;
        }
        let mut visits = 0_u64;
        bump(&mut self.session.retained_choices, 1);
        let now = self.tick;
        for p in &mut self.players {
            p.rank = rank_player(p, now, &mut visits);
            bump(&mut self.session.retained_ranked, 1);
        }
        self.session.retained_visits_max = self.session.retained_visits_max.max(visits);
        while self.versions.get() > target {
            // The highest key; the first in join order wins a tie.
            let mut worst: Option<(RankKey, usize)> = None;
            for (i, p) in self.players.iter().enumerate() {
                if let Some(k) = p.rank
                    && worst.is_none_or(|(w, _)| k > w)
                {
                    worst = Some((k, i));
                }
            }
            let Some((_, i)) = worst else {
                bump(&mut self.session.retained_over, 1);
                return;
            };
            let Some(p) = self.players.get_mut(i) else {
                return;
            };
            p.rank = None;
            if !reset_to_ack(p) {
                // Unreachable while the rank is right (a client with no world to keep ranks 0). Were it
                // reached: no acknowledged world to keep, so it is not reset (to empty would take
                // entities), and not chosen again before its next ack.
                p.reset_ack = p.ack_tick;
                continue;
            }
            bump(&mut p.stats.baseline_resets, 1);
            bump(&mut self.session.retained_resets, 1);
        }
    }

    /// Each client's rank as the retained-versions limit would read it now, in join order (test only).
    #[cfg(test)]
    pub(crate) fn ranks_for_test(&self) -> Vec<u64> {
        let mut visits = 0;
        self.players
            .iter()
            .map(|p| rank_player(p, self.tick, &mut visits).map_or(0, |k| k.share))
            .collect()
    }

    /// The first fix round's choice of offender, run for real as a measuring control (fix round 3,
    /// AB2-2): every entry of every ranked client's ring records and pins, one `Rc` count read each.
    /// Returns the entries it visited, counted where it visits them. The limit never calls it: its cost
    /// is what the ranking by shares replaced (about 38 ms a tick at R64). O(entries).
    #[must_use]
    pub fn retained_walk_entries(&self) -> u64 {
        let mut entries = 0_u64;
        let mut holders = 0_u64;
        let mut walk = |record: &Record| {
            for (_, v) in record {
                entries = entries.wrapping_add(1);
                holders = holders.wrapping_add(len64(Rc::strong_count(v)));
            }
        };
        for p in &self.players {
            let Some(ack) = p.ack_tick else { continue };
            if p.reset_ack == Some(ack) {
                continue;
            }
            p.sent.for_each(|r| walk(r));
            for pin in p.pinned.iter().flatten() {
                walk(&pin.record);
            }
        }
        // The counts were read, so the walk is not optimised away; their sum is not used.
        core::hint::black_box(holders);
        entries
    }

    /// Ring records read anywhere in the limit's choice, every choice's (test only).
    #[cfg(test)]
    pub(crate) const fn choice_record_reads_for_test(&self) -> u64 {
        self.choice_record_reads
    }

    /// Reads every snapshot tick's shares, however far below its limit the session is: the share
    /// pass's cost measured on demand (`test-hooks` only; fix round 4, EST3-2).
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn read_shares_always(&mut self) {
        self.shares_from = 0;
    }

    /// Never reads a share, so every estimate is 0: the limit must hold regardless, the estimate only
    /// ordering it (`test-hooks` only; fix round 4, EST3-1).
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn read_shares_never(&mut self) {
        self.shares_from = u64::MAX;
    }

    /// The shares of `peer`'s ring records, in slot order (test only).
    #[cfg(test)]
    pub(crate) fn ring_shares_for_test(&self, peer: P) -> Vec<u64>
    where
        P: PartialEq,
    {
        self.players
            .iter()
            .find(|p| p.conn == Conn::Live(peer))
            .map(|p| p.sent.shares().iter().map(|(_, s)| *s).collect())
            .unwrap_or_default()
    }

    /// Sets the retained-versions limit (test only).
    #[cfg(test)]
    pub(crate) fn set_version_limit_for_test(&mut self, limit: u64) {
        self.version_limit = limit;
        self.shares_from = shares_from(limit, self.config.max_game_entities);
    }

    /// Resets one client's baselines as the retained-versions limit would (test only); whether it did.
    #[cfg(test)]
    pub(crate) fn reset_retained_for_test(&mut self, peer: P) -> bool {
        self.players
            .iter_mut()
            .find(|p| p.conn == Conn::Live(peer))
            .is_some_and(reset_to_ack)
    }

    /// Entity versions alive now, what the reservation holds them to, and the most alive at once so
    /// far, a snapshot tick's world included (M2WP26-RESERVATION-LAG).
    #[must_use]
    pub fn retained_versions(&self) -> (u64, u64, u64) {
        (self.versions.get(), self.version_limit, self.version_peak)
    }

    /// Player `i`'s input for `tick`. Returns whether it was the client's third fault in 60 s.
    fn apply_one<L: MessageLink<Peer = P>>(
        &mut self,
        i: usize,
        peer: P,
        tick: Tick,
        now: Time,
        link: &L,
    ) -> Result<bool, ServerError> {
        let bound = view_bound_256(
            link.stats(peer),
            tick,
            self.config.max_rewind_ticks,
            self.config.base.tick_rate().get(),
        );
        let neutral = self.game.neutral_input();
        let wu = self.game.max_apply_input_wu();
        let p = self.players.get_mut(i).ok_or(ServerError::UnknownPeer)?;
        let top = u64::from(tick.get()).wrapping_mul(256);
        let (fresh, repeated, view) = match p.queue.pop_front() {
            Some(q) => {
                let view = clamp_view(q.view, bound, top, &mut p.stats);
                p.last_processed_seq = Some(q.seq);
                (Some(q.input), false, view)
            }
            // A neutral repeat runs at the top, always. Its view would be the client's last, or the
            // bound, and neither is the server's to answer for: under a game whose charge depends on
            // the view, a repeat below the top could cost a second call every tick, or carry a depth
            // the client chose with no input that counts against it.
            None if p.last_input == neutral => {
                bump(&mut p.stats.inputs_repeated, 1);
                (None, true, top)
            }
            None => {
                bump(&mut p.stats.inputs_repeated, 1);
                (None, true, p.last_view.unwrap_or(bound).max(bound).min(top))
            }
        };
        let ctx = InputContext {
            tick,
            view_tick_256: view,
            repeated,
        };
        let mut meter = Meter::new(wu);
        let input = fresh.as_ref().unwrap_or(&p.last_input);
        match self.game.apply_input(p.handle, input, ctx, &mut meter) {
            Ok(()) => {
                if let Some(input) = fresh {
                    p.last_input = input;
                }
                p.last_view = Some(view);
                Ok(false)
            }
            // The neutral input faulting is the sim's own fault, whoever's turn it was: it blames
            // no client (P.11, codes 12 and 15) and ends the session as a step's would. But the view
            // is the client's choice, and a game's charge may depend on how deep it rewinds, so
            // below the top the call runs again at the top (L6: the first left the game as it was).
            // Clean there, the depth was the client's, and the input counts against it. A neutral
            // repeat runs at the top already, so only an input the client sent is ever run again.
            Err(error) if end_reason(error).is_some() && *input == neutral => {
                let (error, charged_wu) = if view == top {
                    (error, meter.charged())
                } else {
                    let mut at_top = Meter::new(wu);
                    let retry = InputContext {
                        tick,
                        view_tick_256: top,
                        repeated,
                    };
                    match self.game.apply_input(p.handle, input, retry, &mut at_top) {
                        Ok(()) => {
                            bump(&mut p.stats.fault_inputs, 1);
                            return p.faults.note(now);
                        }
                        Err(e) => (e, at_top.charged()),
                    }
                };
                let reason = end_reason(error).ok_or(ServerError::Sim(error))?;
                self.end = Some(SessionEnd {
                    reason,
                    tick,
                    error,
                    charged_wu,
                    ceiling_wu: wu,
                });
                Ok(false)
            }
            // L6: the game is as before the call, so the input is simply dropped. A dropped
            // input never becomes the one repeated, and a repeat that faults is not repeated
            // again: each input the client sent can count once.
            Err(e) if e.is_fault() || e == SimError::OverCeiling => {
                bump(&mut p.stats.fault_inputs, 1);
                if repeated {
                    p.last_input = neutral;
                }
                p.faults.note(now)
            }
            Err(e) => Err(ServerError::Sim(e)),
        }
    }

    /// `exhausted` (4): the player is held for the grace period like any other close (C13).
    fn close_for_window<L: MessageLink<Peer = P>>(
        &mut self,
        i: usize,
        peer: P,
        now: Time,
        link: &mut L,
    ) -> Result<(), ServerError> {
        let p = self.players.get_mut(i).ok_or(ServerError::UnknownPeer)?;
        if link.close(peer, ModelClose::TickWindow).is_err() {
            bump(&mut p.stats.close_refused, 1);
        }
        detach(p, Some(now));
        self.closing.push(peer);
        Ok(())
    }

    /// `sim_culprit`: the handle and the entity go at once, with no grace (C13).
    fn close_culprit<L: MessageLink<Peer = P>>(
        &mut self,
        i: usize,
        peer: P,
        link: &mut L,
    ) -> Result<(), ServerError> {
        let p = self.players.get(i).ok_or(ServerError::UnknownPeer)?;
        self.game.on_leave(p.handle).map_err(ServerError::Sim)?;
        // A refused close means the connection is already gone and its `leave` is queued. The
        // stats go with the player, so both are counted on the session.
        bump(&mut self.session.culprit_closes, 1);
        if link.close(peer, ModelClose::SimCulprit).is_err() {
            bump(&mut self.session.close_refused, 1);
        }
        self.players.remove(i);
        self.closing.push(peer);
        Ok(())
    }
}

#[cfg(test)]
impl<G: Authoritative, P> ReplicationServerV2<G, P> {
    /// The game, for a test to change the world under the server.
    pub(crate) const fn game_mut_for_test(&mut self) -> &mut G {
        &mut self.game
    }

    /// The pinned records of the player at `i`: tick, whether acknowledged.
    pub(crate) fn pins_for_test(&self, i: usize) -> Vec<(u32, bool)> {
        self.players.get(i).map_or_else(Vec::new, |p| {
            p.pinned
                .iter()
                .flatten()
                .map(|pin| (pin.tick.get(), pin.acked))
                .collect()
        })
    }

    /// Per owed entity of the player at `i`, what a write found lost would give back.
    pub(crate) fn carries_for_test(&self, i: usize) -> Vec<(EntityId, u64)> {
        self.players.get(i).map_or_else(Vec::new, |p| {
            p.accumulators
                .iter()
                .filter_map(|a| a.pending.map(|w| (a.id, w.own.get())))
                .collect()
        })
    }
}

impl<G: Authoritative, P> ReplicationServerV2<G, P> {
    /// The session's declared worst-case memory under `config` (C15v2 `reservation`). Pinned
    /// against a counting allocator in `tests/reservation.rs`.
    ///
    /// # Errors
    /// [`ServerError::Config`] for a configuration whose figure does not fit a `u64`, or that
    /// the connection layer refuses.
    pub fn reservation(config: &ServerConfigV2) -> Result<Reservation, ServerError> {
        let e = || ServerError::Config;
        let mul = |a: u64, b: u64| a.checked_mul(b).ok_or(e());
        let add = |a: u64, b: u64| a.checked_add(b).ok_or(e());
        let players = u64::from(config.max_players.get());
        let cap = u64::from(config.max_world_entities.get());
        let world = u64::from(config.max_game_entities.get());
        let identities = u64::from(config.max_identities.get());
        let history = u64::from(config.base.history_ticks());
        let every = u64::from(config.base.snapshot_every_ticks().get());
        let budget = u64::from(config.base.budget()?);
        let depth = u64::from(config.base.max_input_queue().get());

        let per_conn =
            netcore_proto::conn::v2::connection_reservation(&config.connection_config()?)
                .map_err(|_| e())?;
        // A ring's slots hold what its multiples of `every` reach: history ÷ gcd(every, history).
        let filled = history.checked_div(gcd(every, history)).ok_or(e())?;
        let record_entry = len64(size_of::<(EntityId, Rc<Version>)>());
        // A ring slot: its record, and beside it its share (fix round 4, AB2-2).
        let slot = len64(size_of::<Option<(Tick, Record)>>())
            .wrapping_add(len64(size_of::<Option<(Tick, u64)>>()));
        let one_record = mul(record_entry, cap)?;
        // The ring's records, and the newest ack's once the ring has moved past it (M2-WP26).
        let world_history = mul(
            players,
            add(
                mul(filled.wrapping_add(len64(PINNED_RECORDS)), one_record)?,
                mul(history, slot)?,
            )?,
        )?;
        // Each tick's world makes one Rc per entity, and a record keeps an entity's Rc until it
        // writes a newer one. What this counts as outliving the tick is: per ring slot, what its
        // snapshot wrote, at most the world or what the budget lets every client write; and per client
        // one older Rc per entity it holds, since clients joining one snapshot apart each keep their
        // own. It is not a worst-case bound under lagging acks: sibling Snapshots keep separate chains,
        // each with its own Rc per entity (`replication_reservation.rs`'s lag-spread rows, report-only).
        let entities = mul(arc_bytes::<Version>(), reserved_versions(config)?)?;
        let per_client_one = add(
            add(
                len64(size_of::<Player<P, G::Input>>()).wrapping_add(len64(size_of::<P>())),
                mul(depth.wrapping_add(1), len64(size_of::<Queued<G::Input>>()))?,
            )?,
            mul(world, len64(size_of::<Acc>()))?,
        )?;
        let per_client = mul(players, per_client_one)?;
        let identity_records = mul(
            identities,
            map_share_bytes(size_of::<(PlayerId, FaultWindow)>()),
        )?;
        // The three buffers `new` allocates, and [`Working`] at its largest.
        let buffers = budget
            .wrapping_div(4)
            .wrapping_add(5)
            .wrapping_add(budget)
            .wrapping_add(len64(MAX_ENTITY_LEN))
            .wrapping_add(len64(MAX_UNRELIABLE));
        let per_entity = len64(size_of::<Owed>())
            .wrapping_add(len64(size_of::<Acc>()))
            .wrapping_add(4) // appended
            .wrapping_add(len64(size_of::<(EntityId, NonZeroU64)>()))
            // The tick's world, which grows to it if the game's iterator gives no hint: at most 2×,
            // and the old list too, 3×, while it moves.
            .wrapping_add(record_entry.wrapping_mul(3));
        // The baseline's plan, the record being built and the spare list follow the cap.
        let per_held = len64(size_of::<Plan>()).wrapping_add(record_entry.wrapping_mul(2));
        let working = add(mul(world, per_entity)?, mul(cap, per_held)?)?;
        Ok(Reservation {
            connections: mul(players, per_conn)?,
            per_client,
            world_history,
            entities,
            identity_records,
            scratch: add(buffers, working)?,
            game_state: config.game_state_bytes,
        })
    }
}

/// The entity versions a session's reservation holds (C15v2 `reservation`): each tick's world makes one
/// per entity, and a record keeps one until it writes a newer one. Per ring slot, what its snapshot
/// wrote, at most the world or what the budget lets every client write; per client one older version
/// per entity it holds, since clients joining one snapshot apart each keep their own; per client what
/// its pinned records' snapshots wrote; and the tick's world. It is not a bound under lagging acks:
/// sibling Snapshots keep separate chains, each with its own version per entity, so the server holds
/// the count to it at run time (M2WP26-RESERVATION-LAG; [`ReplicationServerV2::update`]).
fn reserved_versions(config: &ServerConfigV2) -> Result<u64, ServerError> {
    let e = || ServerError::Config;
    let mul = |a: u64, b: u64| a.checked_mul(b).ok_or(e());
    let add = |a: u64, b: u64| a.checked_add(b).ok_or(e());
    let players = u64::from(config.max_players.get());
    let cap = u64::from(config.max_world_entities.get());
    let world = u64::from(config.max_game_entities.get());
    let history = u64::from(config.base.history_ticks());
    let every = u64::from(config.base.snapshot_every_ticks().get());
    let budget = u64::from(config.base.budget()?);
    let filled = history.checked_div(gcd(every, history)).ok_or(e())?;
    let per_snapshot = cap.min(budget.checked_div(MIN_ENTITY_LEN).ok_or(e())?);
    let written = world.min(mul(players, per_snapshot)?);
    // A pinned record keeps what its own snapshot wrote past its ring slot, `PINNED_RECORDS` per client.
    let pinned_writes = mul(world.min(per_snapshot), len64(PINNED_RECORDS))?;
    add(
        add(
            add(mul(filled, written)?, mul(cap, players)?)?,
            mul(players, pinned_writes)?,
        )?,
        world,
    )
}

/// An `Rc<T>` allocation: its two counts, then `T`, rounded up to the allocator's 16-byte size
/// classes on the hosts a server runs on.
const fn arc_bytes<T>() -> u64 {
    let n = size_of::<T>().wrapping_add(16);
    n.next_multiple_of(16) as u64
}

fn gcd(a: u64, b: u64) -> u64 {
    let (mut a, mut b) = (a, b);
    while let Some(r) = a.checked_rem(b) {
        a = b;
        b = r;
    }
    a
}

/// The session end a sim's error means, on a step or on the neutral input; `None` for one that is
/// neither a fault nor a cost: a bug, terminal.
fn end_reason(error: SimError) -> Option<SessionEndReason> {
    if error.is_fault() {
        Some(SessionEndReason::SimFault)
    } else if error == SimError::OverCeiling {
        Some(SessionEndReason::SessionCost)
    } else {
        None
    }
}

/// Detaches a player from its connection, discarding what the connection left queued.
fn detach<P, I>(p: &mut Player<P, I>, since: Option<Time>) {
    p.conn = Conn::Held { since };
    p.queue.clear();
    // A new connection holds no baseline, so the ring is dead now, and a client that left must not keep
    // the Rcs its last snapshots hold: clients leaving at different times hold disjoint ones.
    p.sent.clear();
    p.pinned = Default::default();
}

/// What the ranking reads of a pinned record (fix round 3, AB2-2): its tick, its share, and what
/// [`pin_holds`] reads. No entry.
#[derive(Clone, Copy, Debug)]
struct PinShare {
    tick: Tick,
    share: u64,
    acked: bool,
    shadow: Option<Tick>,
}

impl Pin {
    const fn share_view(&self) -> PinShare {
        PinShare {
            tick: self.tick,
            share: self.share,
            acked: self.acked,
            shadow: self.shadow,
        }
    }
}

/// A client's place in the retained-versions limit's order (M2-WP19 fix round 4, EST3-1): its
/// estimate first ([`record_share`]), then the records a reset of it drops, then how far its ack lags
/// the tick. The estimate only orders the candidates: a client with an ack, a held acknowledged world
/// to keep and at least one other record is a candidate whatever its estimate, 0 included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct RankKey {
    share: u64,
    records: u64,
    lag: u64,
}

/// A client's [`RankKey`], or `None` when it is no candidate: no ack yet, reset with no newer ack since,
/// no acknowledged world held to keep, or nothing beside it to drop (M2-WP19 fix rounds 2 to 4, AB-1,
/// AB2-2, EST3-1). It reads the ring's shares (a `TickRing<u64>`, apart from the records) and what the
/// pins say of themselves, never a record, so it cannot reach an entry: one read per record, counted
/// in `visits`.
fn rank_of(
    ack: Option<Tick>,
    reset_ack: Option<Tick>,
    now: Option<Tick>,
    shares: &TickRing<u64>,
    pins: &[Option<PinShare>; PINNED_RECORDS],
    visits: &mut u64,
) -> Option<RankKey> {
    let ack = ack?;
    if reset_ack == Some(ack) {
        return None;
    }
    let kept = shares.get(ack).copied().or_else(|| {
        pins.iter()
            .flatten()
            .find(|pin| pin_share_holds(pin, ack))
            .map(|pin| pin.share)
    })?;
    let (mut share, mut records) = (0_u64, 0_u64);
    for (_, s) in shares.iter() {
        *visits = visits.wrapping_add(1);
        records = records.wrapping_add(1);
        share = share.wrapping_add(*s);
    }
    for pin in pins.iter().flatten() {
        *visits = visits.wrapping_add(1);
        records = records.wrapping_add(1);
        share = share.wrapping_add(pin.share);
    }
    // The kept record is one of those counted, so neither difference passes below 0.
    let records = records.wrapping_sub(1);
    if records == 0 {
        return None;
    }
    Some(RankKey {
        share: share.wrapping_sub(kept),
        records,
        lag: u64::from(now.map_or(0, |t| t.get().abs_diff(ack.get()))),
    })
}

/// [`rank_of`] for a player.
fn rank_player<P, I>(p: &Player<P, I>, now: Option<Tick>, visits: &mut u64) -> Option<RankKey> {
    let pins = p
        .pinned
        .each_ref()
        .map(|slot| slot.as_ref().map(Pin::share_view));
    rank_of(p.ack_tick, p.reset_ack, now, p.sent.shares(), &pins, visits)
}

/// Resets a client's baselines to its newest acknowledged world (M2WP26, redesigned): that record is
/// kept as its one pin, acknowledged and unshadowed (the ring's records are all within a world history
/// of it), and the rest of the ring and the pins go. Whether there was such a world to keep.
fn reset_to_ack<P, I>(p: &mut Player<P, I>) -> bool {
    let Some(ack) = p.ack_tick else {
        return false;
    };
    let kept = match p.sent.take(ack) {
        Some(Held { record, share }) => Some(Pin {
            tick: ack,
            record,
            share,
            acked: true,
            shadow: None,
        }),
        None => {
            let held = p
                .pinned
                .iter()
                .position(|slot| slot.as_ref().is_some_and(|pin| pin_holds(pin, ack)));
            held.and_then(|i| p.pinned.get_mut(i))
                .and_then(Option::take)
        }
    };
    let Some(pin) = kept else {
        return false;
    };
    p.sent.clear();
    p.pinned = Default::default();
    if let Some(first) = p.pinned.first_mut() {
        *first = Some(pin);
    }
    p.reset_ack = Some(ack);
    true
}

/// Brings the pins up to the newest ack (M2-WP26): one it names is acknowledged; an unacknowledged one it passed
/// is recycled, and so is an acknowledged one older than the newest. At most one acknowledged record stays, so
/// the record of a world the client acknowledged long ago cannot accumulate beside it.
fn settle_pins<P, I>(p: &mut Player<P, I>, spare: &mut Record) {
    let Some(ack) = p.ack_tick else { return };
    for pin in p.pinned.iter_mut().flatten() {
        if pin.tick == ack {
            pin.acked = true;
        }
    }
    let newest = p
        .pinned
        .iter()
        .flatten()
        .filter(|pin| pin.acked)
        .map(|pin| pin.tick)
        .max();
    for slot in &mut p.pinned {
        if slot.as_ref().is_some_and(|pin| {
            if pin.acked {
                Some(pin.tick) != newest
            } else {
                pin.tick < ack
            }
        }) && let Some(mut dead) = slot.take()
        {
            dead.record.clear();
            *spare = dead.record;
        }
    }
}

/// A record the ring displaced: the newest ack's is pinned, replacing the acknowledged one; one newer than the
/// ack, which a late ack may name, is pinned in the slots left, replacing the oldest such; any other is recycled.
fn retire<P, I>(
    p: &mut Player<P, I>,
    spare: &mut Record,
    (tick, Held { record, share }): (Tick, Held),
) {
    settle_pins(p, spare);
    let ack = p.ack_tick;
    let acked = ack == Some(tick);
    if !acked && ack.is_some_and(|a| tick < a) {
        let mut free = record;
        free.clear();
        *spare = free;
        return;
    }
    let unacked = p.pinned.iter().flatten().filter(|pin| !pin.acked).count();
    let replaced = if acked {
        p.pinned
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|pin| pin.acked))
    } else if unacked >= PINNED_RECORDS.wrapping_sub(1) {
        p.pinned
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.as_ref().map(|pin| (i, pin)))
            .filter(|(_, pin)| !pin.acked)
            .min_by_key(|(_, pin)| pin.tick)
            .map(|(i, _)| i)
    } else {
        None
    };
    let victim = replaced.or_else(|| p.pinned.iter().position(Option::is_none));
    let new = Pin {
        tick,
        record,
        share,
        acked,
        shadow: None,
    };
    let mut free = match victim.and_then(|i| p.pinned.get_mut(i)) {
        Some(slot) => match slot.replace(new) {
            Some(old) => old.record,
            None => return,
        },
        None => new.record,
    };
    free.clear();
    *spare = free;
}

/// Whether a client whose newest is `ack` holds the pinned world (M2-WP26): it acknowledged it, so applied it, and
/// no Snapshot on its slot in a `CLIENT_WORLD_HISTORY` ring has been sent since, so nothing can have displaced
/// it, in whatever order Snapshots arrived. Every v2 client keeps at least that many worlds (M2-E23).
fn pin_holds(pin: &Pin, ack: Tick) -> bool {
    pin_share_holds(&pin.share_view(), ack)
}

/// [`pin_holds`], on what the ranking reads of a pin.
const fn pin_share_holds(pin: &PinShare, ack: Tick) -> bool {
    pin.acked && pin.tick.get() <= ack.get() && pin.shadow.is_none()
}

/// Whether `tick` has passed 2¹⁵ beyond the newest ack applied, or before one the join tick
/// (P.8). A join before the first tick counts from −1, as TS's does.
fn past_tick_window<P, I>(p: &Player<P, I>, tick: Tick) -> bool {
    let from = p
        .ack_tick
        .or(p.join_tick)
        .map_or(-1, |t| i64::from(t.get()));
    i64::from(tick.get()).wrapping_sub(from) > TICK_WINDOW as i64
}

/// The lower bound on a view at `tick`, in 1/256 ticks (SPEC §4.5; C15v2): the later of
/// `maxRewindTicks` before the tick and the view floor, the server-measured RTT plus the
/// client's bounded interpolation delay, and never before tick 0. With no RTT sample yet the
/// floor counts an RTT of 0: a client cannot widen its rewind by keeping the server from
/// measuring it.
fn view_bound_256(stats: Option<LinkStats>, tick: Tick, max_rewind: u32, rate: u32) -> u64 {
    let t = i128::from(tick.get());
    let rtt_us = stats.and_then(|s| s.srtt_us).unwrap_or(0);
    // ⌈rtt × rate ÷ 10⁶⌉: both below 2⁷⁴, so nothing wraps in an i128.
    let rtt_ticks = i128::from(rtt_us)
        .wrapping_mul(i128::from(rate))
        .wrapping_add(999_999)
        .wrapping_div(1_000_000);
    let floor = t
        .wrapping_sub(rtt_ticks)
        .wrapping_sub(i128::from(MAX_INTERPOLATION_TICKS));
    let rewind = t.wrapping_sub(i128::from(max_rewind));
    let bound = floor.max(rewind).max(0);
    // bound ≤ t < 2³², so × 256 fits a u64.
    u64::try_from(bound).map_or(0, |b| b.wrapping_mul(256))
}

/// One input's claim as the game sees it (P.8), each replacement counted. A viewless input takes
/// the bound.
fn clamp_view(claim: Option<i64>, bound: u64, top: u64, stats: &mut PlayerStats) -> u64 {
    let Some(claim) = claim else {
        bump(&mut stats.view_none, 1);
        return bound;
    };
    match u64::try_from(claim) {
        Ok(v) if v > top => {
            bump(&mut stats.view_future, 1);
            top
        }
        Ok(v) if v >= bound => v,
        // Below the bound, a negative claim included.
        _ => {
            bump(&mut stats.view_bounded, 1);
            bound
        }
    }
}

/// The game's entities now, sorted by id, each checked against the schema and for a repeated id, and
/// copied once, shared by every player's record.
fn tick_world<G: Authoritative>(
    game: &G,
    limit: u64,
    versions: &Rc<Cell<u64>>,
) -> Result<Record, ServerError> {
    let schema = game.schema();
    let mut world = Record::with_capacity(game.entities().size_hint().0);
    for (id, e) in game.entities() {
        if len64(world.len()) >= limit {
            return Err(ServerError::GameWorldTooLarge);
        }
        let declared = schema.field_count(e.kind).map(|c| usize::from(c.get()));
        if declared != Some(e.fields.len()) {
            return Err(ServerError::SchemaMismatch);
        }
        let entity = Entity::new(e.kind, e.fields).map_err(|_| ServerError::SchemaMismatch)?;
        world.push((id, Rc::new(Version::new(entity, versions))));
    }
    world.sort_unstable_by_key(|e| e.0);
    if world.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
        return Err(ServerError::DuplicateEntity);
    }
    Ok(world)
}

/// What the merge decided for one entity of a client's baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// It stays as it is.
    Keep,
    /// It is no longer visible: a despawn, if the budget has room for one.
    Gone,
    /// A despawn this snapshot writes.
    Despawned,
    /// An update this snapshot writes, of the tick's world's entity at this position.
    Replace(u32),
}

/// One entity a client is owed.
#[derive(Clone, Copy, Debug)]
struct Owed {
    id: EntityId,
    /// Its position in the tick's world.
    world: u32,
    /// Its position in the client's baseline, if it holds it.
    base: Option<u32>,
    /// At least its priority, which is not 0 for an entity owed.
    score: NonZeroU64,
}

/// An entity's newest accepted write not yet resolved by an ack (M2-WP26): its Snapshot's tick and the
/// score it cleared, which the write gives back if found lost. Only the newest write is kept: a rewrite
/// supersedes the one before it, whose score is not carried over, so what a lost write gives back is never
/// more than its own clearing (review round 1, F3: a carried chain grew without bound while acks lagged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    tick: Tick,
    own: NonZeroU64,
}

/// One owed entity's priority accumulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Acc {
    id: EntityId,
    /// 0 once its write is accepted, until the next snapshot adds its priority.
    score: u64,
    pending: Option<Pending>,
}

/// The per-snapshot buffers and lists, sized by use and kept, so a snapshot allocates only its record.
#[derive(Debug, Default)]
struct Working {
    /// Per baseline position.
    plan: Vec<Plan>,
    owed: Vec<Owed>,
    /// The accumulators as this snapshot leaves them, swapped with the player's.
    accumulators: Vec<Acc>,
    /// The tick's world's positions of the new entities written, in the order written.
    appended: Vec<u32>,
    /// The ids written with their scores, for clearing their accumulators once the link accepts.
    written: Vec<(EntityId, NonZeroU64)>,
    /// A retired record's list, for the next.
    spare: Record,
}

/// A position in a list this crate sized from a `u32` count, or past every list if it does not fit.
fn at(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}

/// One snapshot tick's shared inputs.
struct Snap<'a, G> {
    game: &'a G,
    budget: u64,
    cap: u64,
    history: u32,
    /// `snapshot_every_ticks`.
    every: u32,
    /// The tick's world, sorted by id.
    world: &'a Record,
    tick: Tick,
}

impl<G: Authoritative> Snap<'_, G> {
    /// One player's snapshot: as v1's, under the world cap, and with its record and its cleared
    /// accumulators committed only once the link accepted it. Its work is merges of the tick's world,
    /// the baseline and the accumulators, all by id, in place of a map per client per snapshot: a
    /// session's snapshot tick is clients × entities, so this is what SPEC §5's row reads.
    fn send<P: Copy, L: MessageLink<Peer = P>>(
        &self,
        scratch: &mut Scratch,
        lists: &mut Working,
        p: &mut Player<P, G::Input>,
        peer: P,
        link: &mut L,
    ) -> Result<bool, ServerError> {
        let empty: Record = Vec::new();
        let tick = self.tick;
        let within = |ack: Tick| {
            tick.get()
                .checked_sub(ack.get())
                .is_some_and(|d| d < self.history)
        };
        // The newest ack's record: in the ring, or pinned once the ring moved past it. When the ack names
        // a record the server no longer holds (its slot was reused before the ack arrived), the newest
        // pinned record of an earlier ack that the client still holds is the baseline (M2-WP26; review
        // round 1, F1); `held` below says when. A pinned record never acknowledged that the ack passed is
        // recycled. An ack naming no record the server ever held (a refused send's tick, one never sent)
        // has no record of its own, and takes the same fallback; with no such pin the Snapshot is full.
        let ack = p.ack_tick;
        settle_pins(p, &mut lists.spare);
        let held = |pin: &&Pin| ack.is_some_and(|a| pin_holds(pin, a));
        let (baseline, base) = match ack {
            Some(a) => match p.sent.get(a).map(|r| (a, r)).or_else(|| {
                p.pinned
                    .iter()
                    .flatten()
                    .filter(held)
                    .max_by_key(|pin| pin.tick)
                    .map(|pin| (pin.tick, &pin.record))
            }) {
                Some((t, b)) => (Some(t), b),
                None => (None, &empty),
            },
            None => (None, &empty),
        };
        // A Snapshot on its own baseline's slot would, once applied, displace the world later Snapshots are built
        // on while the client's ack of it is outstanding: skipped, as a waited tick (review round 2, G2). A
        // cadence that is a multiple of the history has every Snapshot on one slot, so nothing can be skipped.
        if let Some(b) = baseline
            && b < tick
            && !self.every.is_multiple_of(CLIENT_WORLD_HISTORY)
            && tick
                .get()
                .wrapping_sub(b.get())
                .is_multiple_of(CLIENT_WORLD_HISTORY)
        {
            bump(&mut p.stats.own_slot_skips, 1);
            if let Some(old) = p.sent.evict_older(tick) {
                retire(p, &mut lists.spare, old);
            }
            return Ok(false);
        }
        let fallback = baseline.is_some() && baseline != ack;
        let stale = baseline.is_some_and(|b| !within(b));
        let Working {
            plan,
            owed,
            accumulators,
            appended,
            written,
            spare,
        } = lists;
        plan.clear();
        plan.resize(base.len(), Plan::Keep);
        owed.clear();
        accumulators.clear();

        // The merge: visibility, what changed, and each changed entity's accumulated score. A write in
        // flight is resolved by the newest ack: at its tick it landed; past it, the client acknowledged a
        // later Snapshot and not that one, so the write is not in the world it holds and its cleared score
        // comes back (M2-WP26); before it, it is still in flight.
        let ack = p.ack_tick;
        let mut restored = 0_u64;
        let mut bases = (0_u32..).zip(base).peekable();
        let mut held_scores = p.accumulators.iter().copied().peekable();
        let mut mark_gone = |pos: u32| {
            if let Some(slot) = plan.get_mut(at(pos)) {
                *slot = Plan::Gone;
            }
        };
        for (i, (id, entity)) in (0_u32..).zip(self.world) {
            let priority = self
                .game
                .priority(p.handle, *id, entity.as_ref().as_ref())
                .map_err(ServerError::Sim)?;
            while let Some((pos, _)) = bases.next_if(|(_, b)| b.0 < *id) {
                mark_gone(pos);
            }
            let here = bases.next_if(|(_, b)| b.0 == *id);
            if priority == 0 {
                if let Some((pos, _)) = here {
                    mark_gone(pos);
                }
                continue;
            }
            if here.is_some_and(|(_, (_, b))| b.entity == entity.entity) {
                continue;
            }
            let here = here.map(|(pos, _)| pos);
            while held_scores.next_if(|a| a.id < *id).is_some() {}
            let (mut held, mut pending) = held_scores
                .next_if(|a| a.id == *id)
                .map_or((0, None), |a| (a.score, a.pending));
            if let (Some(w), Some(a)) = (pending, ack)
                && w.tick <= a
            {
                if w.tick < a {
                    held = held
                        .checked_add(w.own.get())
                        .ok_or(ServerError::ScoreOverflow)?;
                    restored = restored.wrapping_add(1);
                }
                pending = None;
            }
            // Not 0: an entity of priority 0 is not visible, and went above.
            let score = NonZeroU64::new(u64::from(priority))
                .and_then(|p| p.checked_add(held))
                .ok_or(ServerError::ScoreOverflow)?;
            accumulators.push(Acc {
                id: *id,
                score: score.get(),
                pending,
            });
            owed.push(Owed {
                id: *id,
                world: i,
                base: here,
                score,
            });
        }
        for (pos, _) in bases {
            mark_gone(pos);
        }
        core::mem::swap(&mut p.accumulators, accumulators);
        bump(&mut p.stats.scores_restored, restored);
        // Only as many as a budget can write need an order: the highest scores, by score then id,
        // and the rest stay unordered unless the cap passes over enough of those.
        let by_score = |a: &Owed, b: &Owed| b.score.cmp(&a.score).then(a.id.cmp(&b.id));
        let most = usize::try_from(self.budget.checked_div(MIN_ENTITY_LEN).unwrap_or(0))
            .unwrap_or(usize::MAX)
            .wrapping_add(1);
        let mut ordered = owed.len().min(most);
        if ordered < owed.len() {
            owed.select_nth_unstable_by(ordered.wrapping_sub(1), by_score);
        }
        if let Some(top) = owed.get_mut(..ordered) {
            top.sort_unstable_by(by_score);
        }

        let mut d = Writer::new(&mut scratch.despawns);
        let mut despawn_count = 0_u32;
        // From the first the last Snapshot left unwritten, round the id-sorted list. Each limit, once
        // reached, stays reached, so the first this one leaves is where the next starts. With none
        // left it starts from the bottom again: a budget that does not bind writes them by id.
        let from = p
            .despawn_from
            .map_or(0, |f| base.partition_point(|(id, _)| *id < f));
        let (low, high) = base
            .split_at_checked(from)
            .ok_or(ServerError::HistoryOrder)?;
        let (low_plan, high_plan) = plan
            .split_at_mut_checked(from)
            .ok_or(ServerError::HistoryOrder)?;
        let mut unwritten = None;
        for ((id, _), slot) in high.iter().zip(high_plan).chain(low.iter().zip(low_plan)) {
            if *slot != Plan::Gone {
                continue;
            }
            if despawn_count >= MAX_ENTITIES_PER_SNAPSHOT
                || len64(d.len()).wrapping_mul(4) > self.budget
            {
                unwritten = Some(*id);
                break;
            }
            encode_despawn(&mut d, *id).map_err(ServerError::Encode)?;
            *slot = Plan::Despawned;
            despawn_count = despawn_count.wrapping_add(1);
        }
        let despawns = d.written().map_err(ServerError::Encode)?;

        // What the client's world holds as this snapshot is built: the cap's measure.
        let mut holds = len64(base.len()).wrapping_sub(u64::from(despawn_count));
        appended.clear();
        written.clear();
        let mut u = Writer::new(&mut scratch.updates);
        let mut update_count = 0_u32;
        let mut next = 0_usize;
        loop {
            if next == ordered {
                if let Some(rest) = owed.get_mut(next..) {
                    rest.sort_unstable_by(by_score);
                }
                ordered = owed.len();
            }
            let Some(o) = owed.get(next).copied() else {
                break;
            };
            next = next.wrapping_add(1);
            let entity = self
                .world
                .get(at(o.world))
                .map(|e| &e.1)
                .ok_or(ServerError::HistoryOrder)?;
            let prev = match o.base {
                Some(pos) => Some(
                    base.get(at(pos))
                        .map(|b| &b.1.entity)
                        .ok_or(ServerError::HistoryOrder)?,
                ),
                None => None,
            };
            // Past the cap a new entity stays owed; updates of what the client holds still fit.
            if prev.is_none() && holds >= self.cap {
                continue;
            }
            let mark = u.len();
            encode_entity(&mut u, o.id, prev, entity).map_err(ServerError::Encode)?;
            if len64(despawns.len()).wrapping_add(len64(u.len())) > self.budget
                || update_count >= MAX_ENTITIES_PER_SNAPSHOT
            {
                u.truncate(mark).map_err(ServerError::Encode)?;
                break;
            }
            written.push((o.id, o.score));
            match o.base {
                Some(pos) => {
                    if let Some(slot) = plan.get_mut(at(pos)) {
                        *slot = Plan::Replace(o.world);
                    }
                }
                None => {
                    appended.push(o.world);
                    holds = holds.wrapping_add(1);
                }
            }
            update_count = update_count.wrapping_add(1);
        }
        let updates = u.written().map_err(ServerError::Encode)?;
        // Everything changed and not written, each once, whichever limit held it back. It is
        // the budget's decision, so a refused Snapshot counts it too (review M2-WP3 H).
        bump(
            &mut p.stats.entities_deferred,
            len64(owed.len()).wrapping_sub(u64::from(update_count)),
        );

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
        if link.send(peer, Reliability::Unreliable, msg).is_err() {
            // Refused: nothing commits. The client holds what it held, is owed what it was, and
            // the accumulators keep the scores this snapshot gave them. This tick's slot holds a
            // record at least a history old, which is no baseline; a client refused for long must
            // not keep a ring of them, so it goes as it would have.
            bump(&mut p.stats.unreliable_refused, 1);
            if let Some(old) = p.sent.evict_older(tick) {
                retire(p, spare, old);
            }
            return Ok(false);
        }
        p.despawn_from = unwritten;
        let s = &mut p.stats;
        bump(&mut s.snapshots_sent, 1);
        if baseline.is_none() {
            bump(&mut s.full_snapshots, 1);
        }
        if stale {
            bump(&mut s.stale_baselines, 1);
        }
        if fallback {
            bump(&mut s.older_baselines, 1);
        }
        bump(&mut s.bytes_sent, len64(msg.len()));
        s.largest_snapshot_bytes = s.largest_snapshot_bytes.max(len64(msg.len()));

        // The client's record: the baseline less the despawns, each updated entity in its place, and
        // the new ones merged in. Sorted by id, as the baseline and the world are.
        let mut record = core::mem::take(spare);
        // What it holds, despawns out: a list is recycled with its capacity, which must stay the cap.
        record.reserve_exact(usize::try_from(holds).map_err(|_| ServerError::HistoryOrder)?);
        appended.sort_unstable();
        let mut news = appended.iter().copied().peekable();
        // Its share of the retained versions is read once the tick's records are all built
        // ([`record_share`]).
        let share = 0_u64;
        let keep = |record: &mut Record, id: EntityId, v: &Rc<Version>| {
            record.push((id, Rc::clone(v)));
        };
        for ((id, e), slot) in base.iter().zip(plan.iter()) {
            while let Some(i) = news.next_if(|i| self.world.get(at(*i)).is_some_and(|n| n.0 < *id))
            {
                let (nid, n) = self.world.get(at(i)).ok_or(ServerError::HistoryOrder)?;
                keep(&mut record, *nid, n);
            }
            match *slot {
                Plan::Despawned => {}
                Plan::Keep | Plan::Gone => keep(&mut record, *id, e),
                Plan::Replace(i) => {
                    let (_, next) = self.world.get(at(i)).ok_or(ServerError::HistoryOrder)?;
                    keep(&mut record, *id, next);
                }
            }
        }
        for i in news {
            let (id, e) = self.world.get(at(i)).ok_or(ServerError::HistoryOrder)?;
            keep(&mut record, *id, e);
        }
        // What the link took is written: its scores clear now, each remembered with this tick until an
        // ack resolves the write (M2-WP26); a write still in flight from before is superseded. The model
        // sends a client a Snapshot only once its last one went, so the connection's floor has none to
        // discard (C15v2, C6v2).
        written.sort_unstable_by_key(|(id, _)| *id);
        let mut took = written.iter().peekable();
        for a in &mut p.accumulators {
            while took.next_if(|(id, _)| *id < a.id).is_some() {}
            if let Some((_, score)) = took.next_if(|(id, _)| *id == a.id) {
                a.score = 0;
                a.pending = Some(Pending { tick, own: *score });
            }
        }
        let retired = p
            .sent
            .replace(tick, Held { record, share })
            .map_err(|_| ServerError::HistoryOrder)?;
        if let Some(old) = retired {
            retire(p, spare, old);
        }
        // For a pinned record, the first Snapshot on its slot in the client's world history, which displaces
        // that world once the client applies it.
        for pin in p.pinned.iter_mut().flatten() {
            if pin.shadow.is_none()
                && tick > pin.tick
                && (tick.get().wrapping_sub(pin.tick.get())).is_multiple_of(CLIENT_WORLD_HISTORY)
            {
                pin.shadow = Some(tick);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
