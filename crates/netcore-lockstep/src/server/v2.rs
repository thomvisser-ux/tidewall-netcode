//! The lockstep server under wire v2 (docs/m2/CONTRACTS.md C13, C15v2; PROTOCOL v2 P.8). Security-class
//! (docs/m2/PLAN.md §3.1). v1's [`super::Server`] stays as the port and DST v0 use it; this is the
//! session M2-WP19 hosts.
//!
//! - **The identity binding** (C13): a slot belongs to a [`PlayerId`]. A leave holds it for the grace
//!   period, committing neutral input; a rejoin or supersede gets it back with a start State, and
//!   its inputs count only for ticks after the head at that moment. A rejoin resets no count: they
//!   live in the identity's record.
//! - **The resync rework** (SPEC §7 M2; resilience.md §4; budgets.md §2): `receive` never sends, so
//!   a message cannot end another client's tick. It records what is wanted, and `update` acts: closes
//!   first, then at most one State per head tick in join order, then Confirms. At most one State
//!   generation is in flight per client: a retry re-sends the same body at the same tick.
//! - **The sim-fault response and cost attribution** (resilience.md §3; budgets.md §3.2): one procedure,
//!   [`ServerV2::attribute`]. A session end is polled ([`ServerV2::session_end`]); C19 applies it.
//! - **A send refusal** never leaves the tick (C13, M2-E6): it changes no state and is counted.
//! - **A receive path** returns only `Fatal` (the driver closes that connection) and C2's `Backward`.
//!   Everything else is dropped and counted.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::mem::size_of;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Writer, var_u32_len};
use netcore_base::hash::{FNV_OFFSET_BASIS, fnv1a32_seeded};
use netcore_proto::conn::v2::{
    BucketRate, ConfigErrorV2, ConnectionConfig, ReliableRate, TickRate as ConnTickRate,
    allocation_budget_bytes, connection_reservation, transfer_bucket_bytes,
};
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{LinkStats, MessageLink, MonotonicGuard, Time};
use netcore_sim::{Meter, Progress, SimError, Simulation, SliceError, Slot, StateCodec, Tick};

use super::{
    CATCH_UP_SECONDS, CONFIRM_HEARTBEAT_US, CONFIRM_SLACK, HashDrops, History, KeyRing,
    MICROS_PER_SECOND, Pending, ServerConfig, ServerError, bump, signed,
};
use crate::fold::{HashFold, fold_buf_len};
use crate::wire::v2::{
    EPOCH_LIMIT, MAX_WINDOW_TICKS, STATE_FIXED_MAX, SimId, StateHeaderV2, decode_inputs_v2,
    encode_state_prefix_v2, reconstruct_tick,
};
use crate::wire::{
    self, ConfirmBody, InputStorage, MAX_CONFIRM_TICKS, MAX_STATE_BYTES, Reason, SLICE_BYTES,
    WHOLE_STATE_LIMIT_BYTES, WireError,
};

/// The state-transfer budget (budgets.md §2), bytes per second per identity.
pub const TRANSFER_BYTES_PER_S: u32 = 262_144;
/// The largest reliable chunk on UDP, the least a transfer bucket's depth may be (C15v2, finding N).
const CHUNK_BYTES: u32 = 1_159;
/// The scheduler's in-flight limit in the R1 bound (SPEC §5).
const WINDOW_CHUNKS: u128 = 128;
/// C15v2: at most 4 commits per catch-up iteration.
const COMMITS_PER_UPDATE: u32 = 4;
/// C15v2: a State not acknowledged within 3 s is re-sent (TS's `RESYNC_RETRY_MS`).
const STATE_RETRY_US: u64 = 3_000_000;
/// SPEC §4.8's floor: Confirms batched to one packet per 100 ms.
const FLOOR_CONFIRM_US: u64 = 100_000;
/// resilience.md §4: 3 behind-history resyncs in 300 s close `too_slow`.
const TOO_SLOW_WINDOW_US: u64 = 300_000_000;
/// resilience.md §3: the third substitution within 60 s ends the session.
const SUBSTITUTION_WINDOW_US: u64 = 60_000_000;
/// resilience.md §3.
const SUBSTITUTIONS_TO_END: usize = 3;
/// resilience.md §4: the third mismatch-caused resync of an identity closes it.
const MISMATCH_RESYNCS_TO_CLOSE: u8 = 2;
/// resilience.md §4: a mismatch at either of the first 2 hash ticks after a resync's State tick.
const RECURRENCE_HASH_TICKS: u64 = 2;
/// The endpoint's default flush interval (C6v2), in the R1 bound.
const FLUSH_US: u64 = 5_000;
/// The loss the R1 bound is evaluated with: SPEC §5's R2 degraded profile. `LinkStats` carries no
/// measured loss, so the bound takes the worst scenario it must not misjudge.
const RESYNC_LOSS_PERMILLE: u32 = 100;
/// The most a config's `resync_loss_permille` may be: above it the tail allowance is meaningless.
const MAX_RESYNC_LOSS_PERMILLE: u32 = 500;
/// A row's mask at its widest.
const ROW_MASK_MAX: u32 = 5;
/// The longest grace period: 285 years, so `now + grace` cannot overflow a real clock.
const MAX_GRACE_US: u64 = 1 << 53;
/// C19's default: 16 × slots.
const IDENTITIES_PER_SLOT: u32 = 16;

/// What one `Rc<[u8]>` of `len` bytes allocates: two counts, then the bytes, rounded up.
const fn rc_bytes(len: u64) -> u64 {
    len.wrapping_add(16).next_multiple_of(8)
}

/// A v2 lockstep session's configuration (C15v2). It holds what the sim declares, so
/// [`reservation`] and [`connection_config`] are functions of it alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConfigV2 {
    base: ServerConfig,
    sim_id: SimId,
    grace_us: u64,
    input_max_bytes: NonZeroU32,
    state_max_len: u32,
    state_mem_bytes: u64,
    step_wu: u64,
    whole_state_limit_bytes: u32,
    slice_bytes: NonZeroU32,
    min_slice_bytes: Option<NonZeroU32>,
    max_identities: u32,
    resync_loss_permille: u32,
    record_commits: bool,
}

impl ServerConfigV2 {
    /// A session of `sim`, under `base`, whose `simId` is `sim_id`, whose grace period is `grace_us`
    /// (C13; 0 releases a slot at the leave), and whose inputs encode to at most `input_max_bytes`
    /// (the State's row is bounded by it).
    ///
    /// # Errors
    /// [`ServerError::Config`] for a history or lead above 2¹⁴ (P.8), a grace period above 2⁵³ µs, or a
    /// sim whose declared state does not fit a State's field.
    pub fn new<S: Simulation>(
        sim: &S,
        sim_id: SimId,
        base: ServerConfig,
        grace_us: u64,
        input_max_bytes: NonZeroU32,
    ) -> Result<Self, ServerError> {
        if base.history_ticks() > MAX_WINDOW_TICKS || base.max_lead_ticks() > MAX_WINDOW_TICKS {
            return Err(ServerError::Config);
        }
        if grace_us > MAX_GRACE_US {
            return Err(ServerError::Config);
        }
        let state_max_len =
            u32::try_from(sim.state_codec().max_len()).map_err(|_| ServerError::Config)?;
        if state_max_len > MAX_STATE_BYTES {
            return Err(ServerError::Config);
        }
        let identities = IDENTITIES_PER_SLOT.wrapping_mul(u32::from(base.player_count().get()));
        Ok(Self {
            base,
            sim_id,
            grace_us,
            input_max_bytes,
            state_max_len,
            state_mem_bytes: sim.max_state_mem_bytes(),
            step_wu: sim.max_step_wu(base.player_count()),
            whole_state_limit_bytes: WHOLE_STATE_LIMIT_BYTES,
            slice_bytes: SLICE_BYTES,
            min_slice_bytes: sim.state_codec().min_slice_bytes(),
            max_identities: identities,
            resync_loss_permille: RESYNC_LOSS_PERMILLE,
            record_commits: false,
        })
    }

    /// Whether a session can run under this configuration: its State fits C6's maximum, a Confirm
    /// holds two declared rows, and a sliced fold ends within one hash interval, the clone's tick and
    /// L7's slices, with its rows still in the history (C15v2, C19). `ServerV2::new` judges it, and
    /// C19 admits only such sessions.
    ///
    /// # Errors
    /// [`ServerError::StateNeedsSlicing`] for a state above the whole-state limit that cannot slice,
    /// [`ServerError::SliceTooSmall`] for a slice below the codec's minimum,
    /// [`ServerError::SlicesExceedHashInterval`] for a fold longer than the interval, and
    /// [`ServerError::Config`] otherwise.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.state_msg_max()? > netcore_proto::reliable::MAX_MESSAGE {
            return Err(ServerError::Config);
        }
        // A Confirm carries two declared rows: at one, a client can never catch up, and every client
        // closes `too_slow` (measured at 8 players: budgets of 38 B stall, 44 B do not).
        let players = u32::from(self.base.player_count().get());
        let mask = 1_u32
            .checked_shl(players)
            .map_or(u32::MAX, |v| v.wrapping_sub(1));
        let rows = self
            .input_max_bytes
            .get()
            .checked_mul(players)
            .and_then(|r| r.checked_add(var_u32_len(mask) as u32))
            .and_then(|r| r.checked_mul(2))
            .ok_or(ServerError::Config)?;
        let budget = self
            .base
            .confirm_budget_bytes()
            .checked_sub(CONFIRM_SLACK)
            .ok_or(ServerError::Config)?;
        if rows > budget {
            return Err(ServerError::Config);
        }
        if self.sliced() {
            let min = self.min_slice_bytes.ok_or(ServerError::StateNeedsSlicing)?;
            let slice = self.slice_bytes.get();
            if slice < min.get() {
                return Err(ServerError::SliceTooSmall);
            }
            if slice > MAX_STATE_BYTES {
                return Err(ServerError::Config);
            }
            // L7: a `More` writes more than m − min, so the encoding takes at most this many calls.
            // `slice >= min`, so the divisor is at least 1.
            let per_call = slice.wrapping_sub(min.get()).wrapping_add(1);
            let slices = self.state_max_len.div_ceil(per_call);
            let interval = self.base.hash_interval().get();
            if slices >= interval {
                return Err(ServerError::SlicesExceedHashInterval);
            }
            let twice = interval.checked_mul(2).ok_or(ServerError::Config)?;
            if self.base.history_ticks() <= twice {
                return Err(ServerError::Config);
            }
        }
        Ok(())
    }

    /// The whole-state limit (C15v2), its default 32,768 B.
    #[must_use]
    pub const fn with_whole_state_limit_bytes(mut self, bytes: u32) -> Self {
        self.whole_state_limit_bytes = bytes;
        self
    }

    /// The most encoded bytes one tick folds in a sliced session (C15v2: the per-tick share).
    #[must_use]
    pub const fn with_slice_bytes(mut self, bytes: NonZeroU32) -> Self {
        self.slice_bytes = bytes;
        self
    }

    /// C19's `max_identities`, its default 16 × slots. Every identity record is reserved.
    ///
    /// # Errors
    /// [`ServerError::Config`] below the slot count.
    pub fn with_max_identities(mut self, n: u32) -> Result<Self, ServerError> {
        if n < u32::from(self.base.player_count().get()) {
            return Err(ServerError::Config);
        }
        self.max_identities = n;
        Ok(self)
    }

    /// The loss, in thousandths, at which the `resync_timeout` bound is evaluated (SPEC §5; default
    /// 100, the R2 degraded profile's, since `LinkStats` carries no measured loss).
    ///
    /// # Errors
    /// [`ServerError::Config`] below 10 (SPEC's 1% floor) or above 500.
    pub const fn with_resync_loss_permille(mut self, p: u32) -> Result<Self, ServerError> {
        if p < 10 || p > MAX_RESYNC_LOSS_PERMILLE {
            return Err(ServerError::Config);
        }
        self.resync_loss_permille = p;
        Ok(self)
    }

    /// Keeps C15v2's commit records for [`ServerV2::drain_commit_records`] (M2-WP20's R2
    /// projection). Off by default: it keeps every input apart, so it is outside `reservation()`.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn with_commit_records(mut self) -> Self {
        self.record_commits = true;
        self
    }

    /// The v1 part.
    #[must_use]
    pub const fn base(&self) -> &ServerConfig {
        &self.base
    }

    /// The session's `simId`.
    #[must_use]
    pub const fn sim_id(&self) -> &SimId {
        &self.sim_id
    }

    /// Whether the state is serialized in slices (C15v2 › Whole or sliced).
    #[must_use]
    pub const fn sliced(&self) -> bool {
        self.state_max_len > self.whole_state_limit_bytes
    }

    /// `state_buf`: the declared maximum, and a slice's room past it when sliced.
    fn state_buf_len(&self) -> Result<u32, ServerError> {
        if self.sliced() {
            fold_buf_len(self.state_max_len, self.slice_bytes).ok_or(ServerError::Config)
        } else {
            Ok(self.state_max_len)
        }
    }

    /// The largest State this session sends.
    fn state_msg_max(&self) -> Result<u32, ServerError> {
        let players = u32::from(self.base.player_count().get());
        self.input_max_bytes
            .get()
            .checked_mul(players)
            .and_then(|row| row.checked_add(STATE_FIXED_MAX))
            .and_then(|n| n.checked_add(ROW_MASK_MAX))
            .and_then(|n| n.checked_add(var_u32_len(self.state_max_len) as u32))
            .and_then(|n| n.checked_add(self.state_max_len))
            .ok_or(ServerError::Config)
    }

    /// The hash ring's entries: the next power of two of ⌈history ÷ hash interval⌉ (SPEC §7 M2).
    fn hash_ring_len(&self) -> u32 {
        // history ≤ 2¹⁴ and the interval ≥ 1: the ceiling is at most 2¹⁴, a power of two's domain.
        self.base
            .history_ticks()
            .div_ceil(self.base.hash_interval().get())
            .next_power_of_two()
            .max(64)
    }

    /// Reports held per client (C15v2): ⌈history ÷ hash interval⌉.
    fn held_cap(&self) -> u32 {
        self.base
            .history_ticks()
            .div_ceil(self.base.hash_interval().get())
    }
}

/// The per-model `Config` C7v2 takes per allocation (C15v2; resilience.md §2.3; budgets.md §2, §4):
/// the reliable rate is the state-transfer budget, its depth max(⌈r ÷ tickRate⌉, one chunk).
///
/// # Errors
/// [`ServerError::Config`], which a config that passed its constructor never meets.
pub fn connection_config(config: &ServerConfigV2) -> Result<ConnectionConfig, ServerError> {
    let rate = config.base.tick_rate().get();
    let depth = TRANSFER_BYTES_PER_S.div_ceil(rate).max(CHUNK_BYTES);
    let per_second = NonZeroU32::new(TRANSFER_BYTES_PER_S).ok_or(ServerError::Config)?;
    let depth = NonZeroU32::new(depth).ok_or(ServerError::Config)?;
    Ok(ConnectionConfig {
        max_server_to_client: config.state_msg_max()?,
        tick_rate: u16::try_from(rate)
            .ok()
            .and_then(ConnTickRate::new)
            .ok_or(ServerError::Config)?,
        reliable_rate: Some(ReliableRate::new(per_second, depth).ok_or(ServerError::Config)?),
        token_cap: None,
        handshake_budget: None::<BucketRate>,
    })
}

/// The working message buffer: a Confirm, or the largest State's per-client prefix.
fn msg_buf_len(config: &ServerConfigV2) -> Result<u32, ServerError> {
    let prefix = config
        .state_msg_max()?
        .checked_sub(config.state_max_len)
        .ok_or(ServerError::Config)?;
    let confirm = u32::try_from(MAX_UNRELIABLE).map_err(|_| ServerError::Config)?;
    Ok(prefix.max(confirm))
}

/// A player's pending inputs at most: one per tick in (head, head + lead], and the fold of late ones.
/// Commit records (`test-hooks`) keep late inputs apart, so a client can pass this bound under them.
fn pending_cap(config: &ServerConfigV2) -> Result<usize, ServerError> {
    config
        .base
        .max_lead_ticks()
        .checked_add(2)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(ServerError::Config)
}

/// Whether a step's error goes to the attribution: a fault, or an overrun (C14; C15v2).
const fn routes(e: SimError) -> bool {
    e.is_fault() || matches!(e, SimError::OverCeiling)
}

/// The tick a player next needs (TS's `from`).
fn next_needed<P, I>(p: &PlayerV2<P, I>) -> i64 {
    let after_state = if p.state_pending {
        signed(p.state_tick).wrapping_add(1)
    } else {
        0
    };
    signed(p.ack).wrapping_add(1).max(after_state)
}

/// The RTT and RTO_b a link's figures give, µs. No sample yet, which is the normal case at a join
/// since a connection has none: the RTT is unknown and taken as 0, and RTO_b is S9's initial 1 s.
/// `PlayerStatsV2::deadlines_without_rtt` marks a deadline armed so.
fn rtt_terms(link: Option<LinkStats>) -> (u128, u128) {
    let (srtt, rttvar) = match link {
        Some(LinkStats {
            srtt_us: Some(s),
            rttvar_us: Some(v),
            ..
        }) => (u128::from(s), u128::from(v)),
        _ => (0, 0),
    };
    // Each is below 2⁶⁴, so neither sum overflows.
    let rto = srtt
        .wrapping_add(rttvar.wrapping_mul(4))
        .max(u128::from(MICROS_PER_SECOND));
    (srtt, rto)
}

/// Whether `link` holds an RTT sample.
const fn has_rtt(link: Option<LinkStats>) -> bool {
    matches!(
        link,
        Some(LinkStats {
            srtt_us: Some(_),
            rttvar_us: Some(_),
            ..
        })
    )
}

/// Whether a bundle's rows, those after `base`, have left a `history`-tick history at `head`.
fn rows_gone(base: Option<Tick>, head: i64, history: i64) -> bool {
    // Each is within −1..2³², and the history at most 2¹⁴: no overflow in i64.
    signed(base).wrapping_add(1) < head.wrapping_sub(history).wrapping_add(1)
}

/// Whether a player's wanted State may take this head's turn: not closing, not on the floor, and not
/// waiting out a refusal.
fn can_queue<P, I>(p: &PlayerV2<P, I>, now: Time) -> bool {
    p.want.is_some()
        && p.close_wanted.is_none()
        && p.floor_since.is_none()
        && !p.not_before.is_some_and(|t| now <= t)
}

/// A State the link or the encoder refused.
#[derive(Clone, Copy, Debug)]
enum StateSendError {
    /// The link's refusal: C13 says what follows.
    Link(SendError),
    /// The session's own: `StateTooLarge` or `Encode`.
    Own(ServerError),
}

/// A session's declared worst-case memory, by part (C15v2; budgets.md §1.3, H4). Each is bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reservation {
    /// One connection's reservation per slot (`conn::v2::connection_reservation`).
    pub connections: u64,
    /// The state.
    pub state: u64,
    /// The per-head-tick State cache and the buffer the next one is built in (a fold's, when sliced).
    pub caches: u64,
    /// The hash-tick clone a sliced fold encodes from; 0 whole.
    pub clone: u64,
    /// The sim-fault path's pre-step copy.
    pub fault_copy: u64,
    /// A restore's transient: `Clone::clone_from` defaults to a clone and a drop, so the old and the
    /// new state are both live for a moment (measured: `tests/lockstep_reservation.rs`).
    pub restore_transient: u64,
    /// One desync bundle per client: its fields and a reference, never a copy (C13).
    pub bundles: u64,
    /// The input history.
    pub history: u64,
    /// The hash ring.
    pub hash_ring: u64,
    /// One generation of the State body per client: what a stalled client's connection, or its
    /// bundle, keeps alive after the cache moves on.
    pub pinned: u64,
    /// One more body per slot: the generation a desync bundle keeps from before its mismatch (SPEC
    /// §5), which the client's newest State has moved on from. Independent of the history, so it is
    /// conservative where the history is short: a sliced L32 session holds about 49 distinct bodies at
    /// most against the 64 declared, since a live bundle's base and its newer State both lie in the last
    /// 1,024 ticks, which hold 35 generations at interval 30. Tight for a whole session (a generation a
    /// tick). Decided: the simpler formula, at k6's 4 sessions for 5 and 64k's 37 for 40 per 512 MiB
    /// shard, the shard's own share included (`docs/m2/baselines/budgets-v1.txt` computes them).
    pub bundle_bodies: u64,
    /// Per-client state: its record in the players list, its pending inputs and held reports.
    pub per_client: u64,
    /// The identity records at their cap, each with its transfer bucket, and the allocation's budget.
    pub identities: u64,
    /// The session object and its working buffers.
    pub session: u64,
}

impl Reservation {
    /// The total.
    ///
    /// # Errors
    /// [`ServerError::Config`] past `u64`.
    pub fn total(&self) -> Result<u64, ServerError> {
        [
            self.state,
            self.caches,
            self.clone,
            self.fault_copy,
            self.restore_transient,
            self.bundles,
            self.history,
            self.hash_ring,
            self.pinned,
            self.bundle_bodies,
            self.per_client,
            self.identities,
            self.session,
        ]
        .into_iter()
        .try_fold(self.connections, u64::checked_add)
        .ok_or(ServerError::Config)
    }
}

/// `n × each`, typed.
fn times(n: u64, each: u64) -> Result<u64, ServerError> {
    n.checked_mul(each).ok_or(ServerError::Config)
}

/// A `usize` size as `u64`.
const fn sz(n: usize) -> u64 {
    n as u64
}

/// The per-slot working state a session of `config` allocates, without the session's own object.
///
/// # Errors
/// [`ServerError::Config`] past `u64`, or for a maximum the per-model `Config` refuses.
pub fn reservation<S: Simulation, P>(config: &ServerConfigV2) -> Result<Reservation, ServerError> {
    let slots = u64::from(config.base.player_count().get());
    let input = sz(size_of::<S::Input>());
    let mem = config.state_mem_bytes;
    let body = u64::from(config.state_max_len);
    let history = u64::from(config.base.history_ticks());
    let conn = connection_reservation(&connection_config(config)?)
        .map_err(|_: ConfigErrorV2| ServerError::Config)?;
    let pending = u64::from(config.base.max_lead_ticks())
        .wrapping_add(2)
        .checked_mul(sz(size_of::<Pending<S::Input>>()))
        .ok_or(ServerError::Config)?;
    let held = times(u64::from(config.held_cap()), sz(size_of::<HeldReport>()))?;
    let player = sz(size_of::<PlayerV2<P, S::Input>>())
        .checked_add(pending)
        .and_then(|n| n.checked_add(held))
        .ok_or(ServerError::Config)?;
    let identity = sz(size_of::<IdentityRecord>())
        .checked_add(transfer_bucket_bytes())
        .ok_or(ServerError::Config)?;
    let row = times(slots, input)?;
    // The working buffers: `msg_buf`, the Confirm rows' budget, the two rows, the decoder's 32
    // inputs, the slot table and the two substitution windows.
    let budget = u64::from(config.base.confirm_budget_bytes());
    let session = sz(size_of::<ServerV2<S, P>>())
        .checked_add(u64::from(msg_buf_len(config)?))
        .and_then(|n| n.checked_add(budget))
        .and_then(|n| n.checked_add(row.checked_mul(3)?))
        .and_then(|n| n.checked_add(input.checked_mul(32)?))
        .and_then(|n| n.checked_add(slots.checked_mul(sz(size_of::<SlotState>()))?))
        .and_then(|n| n.checked_add(sz(size_of::<Time>()).checked_mul(8)?))
        .ok_or(ServerError::Config)?;
    Ok(Reservation {
        connections: times(slots, conn)?,
        state: mem,
        caches: rc_bytes(body)
            .checked_add(u64::from(config.state_buf_len()?))
            .ok_or(ServerError::Config)?,
        clone: if config.sliced() { mem } else { 0 },
        fault_copy: mem,
        restore_transient: mem,
        bundles: times(slots, sz(size_of::<Option<SlotBundle>>()))?,
        history: times(history, sz(size_of::<Option<Tick>>()))?
            .checked_add(times(history, row)?)
            .ok_or(ServerError::Config)?,
        hash_ring: times(
            u64::from(config.hash_ring_len()),
            sz(size_of::<Option<(u32, u32)>>()),
        )?,
        pinned: times(slots, rc_bytes(body))?,
        bundle_bodies: times(slots, rc_bytes(body))?,
        per_client: times(slots, player)?,
        identities: times(u64::from(config.max_identities), identity)?
            .checked_add(allocation_budget_bytes())
            .ok_or(ServerError::Config)?,
        session,
    })
}

/// Why a session ended (C15v2): C19 closes every client with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEndReason {
    /// PROTOCOL v2 P.11 row 12.
    SimFault,
    /// PROTOCOL v2 P.11 row 18.
    SessionCost,
}

/// A polled session end, with its diagnostic (C15v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEnd {
    /// The reason.
    pub reason: SessionEndReason,
    /// The tick being committed.
    pub tick: Tick,
    /// The step's error.
    pub error: SimError,
    /// What the last step charged.
    pub charged_wu: u64,
    /// The sim's declaration, the session ceiling.
    pub declared_wu: u64,
    /// The session's build: its `simId`.
    pub build: SimId,
}

/// Why an identity is refused for the session (C13). C19 reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A `nondeterminism` close.
    Nondeterminism,
    /// A `sim_culprit` close.
    SimCulprit,
}

/// One received input's commit (C15v2; TS's `onInputCommitted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitRecord<P> {
    /// Who sent it.
    pub peer: P,
    /// The input's tick.
    pub input_tick: Tick,
    /// The tick that committed it.
    pub commit_tick: Tick,
}

/// The server side of a desync bundle (SPEC §5; C15v2). One per slot, overwritten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesyncBundle {
    /// The hash tick that mismatched.
    pub mismatch_tick: Tick,
    /// The server's hash there.
    pub server_hash: u32,
    /// The client's.
    pub client_hash: u32,
    /// The tick of the State the client held at the mismatch; `None` is before the first commit.
    /// [`ServerV2::committed_row`] reads the rows since, while the history holds them.
    pub base_tick: Option<Tick>,
    /// The State the client held at the mismatch, and its tick: a reference to the shared
    /// serialization, never a copy (C13). A resync or a rejoin leaves it here, since replaying the
    /// divergence needs a State from before it, so a slot holds this generation beside its client's
    /// newest (`Reservation::bundle_bodies`). `None` once hashes-only, or once the slot has a new
    /// occupant.
    pub state: Option<(Option<Tick>, SharedMessage)>,
    /// Whether the rows since `base_tick` have left the history: the bundle then keeps the hashes
    /// only, and [`SessionStats::bundles_hashes_only`] counted it, once. `update` derives it, so C19
    /// must read a bundle within the history window: the rows are not copied.
    pub hashes_only: bool,
}

/// An identity's slot bundle.
#[derive(Clone, Debug)]
struct SlotBundle {
    identity: PlayerId,
    bundle: DesyncBundle,
}

/// One player's counters over wire v2 (C15v2 › Counters added). Polled; each only grows, except
/// `held_reports`, a gauge. Per connection: what no rejoin resets is in the identity's record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlayerStatsV2 {
    /// As v1's.
    pub late_inputs: u64,
    /// As v1's.
    pub substituted_ticks: u64,
    /// As v1's.
    pub rejected_inputs: u64,
    /// One per mismatching hash tick.
    pub hash_mismatches: u64,
    /// Hash reports dropped, by reason.
    pub hash_drops: HashDrops,
    /// Confirm opportunities withheld because the player's next needed tick left the history.
    pub behind_history: u64,
    /// As v1's.
    pub unreliable_refused: u64,
    /// Resync States, one per divergence; a retry is `state_retries`.
    pub resyncs: u64,
    /// Those caused by falling behind the history.
    pub resyncs_behind_history: u64,
    /// Inputs of an older epoch whose acknowledgement was ignored.
    pub stale_epoch_acks: u64,
    /// Inputs of an older epoch whose hash was ignored.
    pub stale_epoch_hashes: u64,
    /// A State that waited: for the one-per-tick rule, or refused with `Backpressure`.
    pub state_deferred: u64,
    /// A State the link refused as too large (M2-E6).
    pub state_too_large: u64,
    /// A State on a connection the link no longer holds (M2-E6).
    pub state_unknown_conn: u64,
    /// A State the link refused with `IdsExhausted`: it closes the connection (C13).
    pub state_ids_exhausted: u64,
    /// Accepted re-sends of a State not acknowledged in time (C15v2).
    pub state_retries: u64,
    /// Confirms that carried no row because the first did not fit the budget: `input_max_bytes` was
    /// wrong, since `validate` admits two declared rows.
    pub confirm_rows_unfit: u64,
    /// Inputs at or before the head that an accepted State dropped (TS's filter too).
    pub inputs_dropped_at_state: u64,
    /// Reports for a held tick whose hash differs from the one held: the first stands.
    pub held_report_conflicts: u64,
    /// `resync_timeout` deadlines armed with no RTT sample: normal at a join, whose connection has
    /// none yet. RTT is taken as 0 and RTO_b as S9's initial 1 s.
    pub deadlines_without_rtt: u64,
    /// A gauge: hash reports held until the server's own hash exists.
    pub held_reports: u64,
}

/// A session's counters (C15v2). Polled; each only grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStats {
    /// Pair faults substituted by the all-neutral row.
    pub fault_substitutions: u64,
    /// Overruns needing two inputs together, substituted likewise.
    pub cost_substitutions: u64,
    /// Every `step`, trial steps included.
    pub steps: u64,
    /// Pre-step copies: one per faulting tick.
    pub copies: u64,
    /// Restores from the copy.
    pub restores: u64,
    /// Work units charged by every `step`, trial steps included.
    pub step_wu: u64,
    /// A hash tick that met a fold still running, so it recorded no hash.
    pub fold_overruns: u64,
    /// A gauge: the most encoded bytes one tick's fold wrote (C15v2: at most the per-tick share).
    pub largest_fold_slice: u64,
    /// Bundles whose rows had left the history (SPEC §5's typed reason).
    pub bundles_hashes_only: u64,
    /// Messages from a peer that holds no slot, or arriving after the session ended, dropped.
    pub messages_dropped: u64,
    /// A model close the link refused because the connection had already gone.
    pub close_unknown_conn: u64,
    /// Slots whose grace period ended.
    pub grace_expired: u64,
}

/// What an identity's record shows (C19 › Identity records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentityView {
    /// Mismatch-caused resyncs in the session.
    pub mismatch_resyncs: u8,
    /// `too_slow` closes in the session (C19's backoff doubles on it).
    pub too_slow_closes: u32,
    /// The refusal, if any.
    pub refused: Option<Refusal>,
    /// The slot it holds, live or in grace.
    pub slot: Option<Slot>,
}

/// One identity's record (C19 › Identity records): what no rejoin or supersede resets.
#[derive(Clone, Copy, Debug)]
struct IdentityRecord {
    id: PlayerId,
    mismatch_resyncs: u8,
    /// The two newest behind-history resyncs; a third within 300 s of the older closes `too_slow`.
    behind: [Option<Time>; 2],
    /// The newest resync's State tick, for the recurrence rule.
    resync_tick: Option<Option<Tick>>,
    too_slow_closes: u32,
    refused: Option<Refusal>,
}

impl IdentityRecord {
    const fn new(id: PlayerId) -> Self {
        Self {
            id,
            mismatch_resyncs: 0,
            behind: [None, None],
            resync_tick: None,
            too_slow_closes: 0,
            refused: None,
        }
    }

    /// Whether evicting it loses nothing the identity would notice (C19).
    fn evictable(&self) -> bool {
        self.mismatch_resyncs == 0
            && self.behind == [None, None]
            && self.resync_tick.is_none()
            && self.too_slow_closes == 0
            && self.refused.is_none()
    }
}

/// A slot's binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Free,
    Live(PlayerId),
    Held(PlayerId, Time),
}

/// What a State is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    /// The connection's first State.
    Start,
    Mismatch,
    BehindHistory,
    /// A re-send of the unacknowledged State.
    Retry,
}

/// A hash report held until the server's own hash exists (C15v2).
#[derive(Clone, Copy, Debug)]
struct HeldReport {
    tick: u32,
    hash: u32,
}

/// One live connection.
#[derive(Debug)]
struct PlayerV2<P, I> {
    peer: P,
    identity: PlayerId,
    slot: Slot,
    pending: VecDeque<Pending<I>>,
    highest: Option<Tick>,
    last_committed: I,
    /// The acknowledgement in the current epoch; monotonic (SPEC §7 M2).
    ack: Option<Tick>,
    /// The newest `confirmedTick` applied, for the tick window.
    confirmed_applied: Option<Tick>,
    join_tick: Option<Tick>,
    /// The newest State the link accepted.
    epoch: Option<u32>,
    state_tick: Option<Tick>,
    state_pending: bool,
    /// The generation of the newest accepted State: a retry re-sends it.
    state_body: Option<SharedMessage>,
    /// A State the next free turn should queue.
    want: Option<Cause>,
    /// This State's wait for its turn has been counted.
    waited: bool,
    /// No attempt before this: a link refusal waits for the retry clock (C13).
    not_before: Option<Time>,
    last_send_at: Option<Time>,
    /// Armed when a State is first wanted, and kept across retries (C15v2).
    resync_deadline: Option<Time>,
    close_wanted: Option<ModelClose>,
    floor_since: Option<Time>,
    last_confirm_at: Option<Time>,
    last_confirm_head: Option<Tick>,
    /// The hash keys counted as mismatches, as v1's: each counts once however it is repeated.
    mismatched: KeyRing<Option<u32>>,
    held: VecDeque<HeldReport>,
    stats: PlayerStatsV2,
}

/// The per-head-tick cache of the serialized state.
#[derive(Clone, Debug)]
struct Cache {
    tick: Option<Tick>,
    body: SharedMessage,
}

/// The authoritative-timeline lockstep server under wire v2.
#[derive(Debug)]
pub struct ServerV2<S: Simulation, P> {
    sim: S,
    config: ServerConfigV2,
    state: S::State,
    head: Option<Tick>,
    start: Option<Time>,
    skipped: u64,
    guard: MonotonicGuard,
    fault: Option<ServerError>,
    end: Option<SessionEnd>,
    slots: Vec<SlotState>,
    players: Vec<PlayerV2<P, S::Input>>,
    identities: Vec<IdentityRecord>,
    bundles: Vec<Option<SlotBundle>>,
    history: History<S::Input>,
    hashes: Vec<Option<(u32, u32)>>,
    /// The newest hash tick whose hash is recorded.
    hashed_through: Option<Tick>,
    neutral: S::Input,
    row: Vec<S::Input>,
    neutral_row: Vec<S::Input>,
    trial_row: Vec<S::Input>,
    inputs: InputStorage<S::Input>,
    /// Serialized state: the hash tick's, or a fold's.
    state_buf: Vec<u8>,
    /// `state_buf` holds the state at this tick (whole sessions), `state_buf_len` bytes of it.
    state_buf_tick: Option<Option<Tick>>,
    state_buf_len: usize,
    cache: Option<Cache>,
    fold: Option<HashFold<<S::StateCodec as StateCodec>::Cursor>>,
    clone_state: Option<S::State>,
    /// The newest clone's generation, bumped at each clone (C15v2).
    fold_generation: u64,
    fault_copy: Option<S::State>,
    msg_buf: Vec<u8>,
    body_buf: Vec<u8>,
    /// The head at which the session last queued a State (one per tick).
    state_turn: Option<Option<Tick>>,
    fault_subs: VecDeque<Time>,
    cost_subs: VecDeque<Time>,
    records: Vec<CommitRecord<P>>,
    stats: SessionStats,
}

impl<S: Simulation, P: Copy + Ord + fmt::Debug> ServerV2<S, P> {
    /// A session, its state the sim's `create(seed, player_count)`.
    ///
    /// # Errors
    /// [`ServerError::Sim`] when `create` fails, [`ServerError::Encode`] when the sim's codec refuses
    /// its own initial state, or [`ServerError::Config`].
    pub fn new(sim: S, config: ServerConfigV2) -> Result<Self, ServerError> {
        config.validate()?;
        let base = config.base;
        let state = sim
            .create(base.seed(), base.player_count())
            .map_err(ServerError::Sim)?;
        let neutral = sim.neutral_input();
        let players = usize::from(base.player_count().get());
        let budget = base
            .confirm_budget_bytes()
            .checked_sub(CONFIRM_SLACK)
            .and_then(|b| usize::try_from(b).ok())
            .ok_or(ServerError::Config)?;
        let state_len =
            usize::try_from(config.state_buf_len()?).map_err(|_| ServerError::Config)?;
        let ring = usize::try_from(config.hash_ring_len()).map_err(|_| ServerError::Config)?;
        let identities = usize::try_from(config.max_identities).map_err(|_| ServerError::Config)?;
        let mut server = Self {
            history: History::new(base.history_ticks(), base.player_count(), &neutral)?,
            hashes: vec![None; ring],
            hashed_through: None,
            row: vec![neutral.clone(); players],
            neutral_row: vec![neutral.clone(); players],
            trial_row: vec![neutral.clone(); players],
            inputs: InputStorage::new(neutral.clone()),
            slots: vec![SlotState::Free; players],
            players: Vec::with_capacity(players),
            identities: Vec::with_capacity(identities),
            bundles: vec![None; players],
            neutral,
            state_buf: vec![0; state_len],
            state_buf_tick: None,
            state_buf_len: 0,
            cache: None,
            fold: None,
            clone_state: None,
            fold_generation: 0,
            fault_copy: None,
            msg_buf: vec![
                0;
                usize::try_from(msg_buf_len(&config)?).map_err(|_| ServerError::Config)?
            ],
            body_buf: vec![0; budget],
            state_turn: None,
            fault_subs: VecDeque::with_capacity(SUBSTITUTIONS_TO_END),
            cost_subs: VecDeque::with_capacity(SUBSTITUTIONS_TO_END),
            records: Vec::new(),
            stats: SessionStats::default(),
            sim,
            config,
            state,
            head: None,
            start: None,
            skipped: 0,
            guard: MonotonicGuard::new(),
            fault: None,
            end: None,
        };
        if config.sliced() {
            // A join before the first fold reads the initial state's serialization. This encode stays
            // one-shot: it runs once, at construction, before any tick has a share to keep.
            server.ensure_cache_whole()?;
        }
        Ok(server)
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ServerConfigV2 {
        &self.config
    }

    /// The sim.
    #[must_use]
    pub const fn sim(&self) -> &S {
        &self.sim
    }

    /// The committed head.
    #[must_use]
    pub const fn head(&self) -> Option<Tick> {
        self.head
    }

    /// The authoritative state at the head.
    #[must_use]
    pub const fn state(&self) -> &S::State {
        &self.state
    }

    /// The terminal fault, if one occurred.
    #[must_use]
    pub const fn fault(&self) -> Option<ServerError> {
        self.fault
    }

    /// The session end, once one happened: C19 closes every client with it (C15v2).
    #[must_use]
    pub const fn session_end(&self) -> Option<SessionEnd> {
        self.end
    }

    /// `peer`'s counters.
    #[must_use]
    pub fn player_stats(&self, peer: P) -> Option<PlayerStatsV2> {
        self.player(peer).map(|p| p.stats)
    }

    /// The session's counters.
    #[must_use]
    pub const fn session_stats(&self) -> SessionStats {
        self.stats
    }

    /// `peer`'s slot.
    #[must_use]
    pub fn slot(&self, peer: P) -> Option<Slot> {
        self.player(peer).map(|p| p.slot)
    }

    /// `peer`'s epoch: that of the newest State the link accepted for it.
    #[must_use]
    pub fn epoch(&self, peer: P) -> Option<u32> {
        self.player(peer).and_then(|p| p.epoch)
    }

    /// An identity's record, if the session holds one (C19).
    #[must_use]
    pub fn identity(&self, id: &PlayerId) -> Option<IdentityView> {
        let r = self.identities.iter().find(|r| r.id == *id)?;
        Some(IdentityView {
            mismatch_resyncs: r.mismatch_resyncs,
            too_slow_closes: r.too_slow_closes,
            refused: r.refused,
            slot: self.slot_of(id),
        })
    }

    /// How many identity records the session holds.
    #[must_use]
    pub const fn identity_records(&self) -> usize {
        self.identities.len()
    }

    /// Evicts `id`'s record, when it holds no slot, no refusal and no count (C19 › Identity
    /// records); whether it did.
    pub fn evict_identity(&mut self, id: &PlayerId) -> bool {
        if self.slot_of(id).is_some() {
            return false;
        }
        let Some(i) = self
            .identities
            .iter()
            .position(|r| r.id == *id && r.evictable())
        else {
            return false;
        };
        self.identities.swap_remove(i);
        true
    }

    /// The desync bundle of the slot, if any (SPEC §5).
    #[must_use]
    pub fn desync_bundle(&self, slot: Slot) -> Option<(&PlayerId, &DesyncBundle)> {
        self.bundles
            .get(usize::from(slot.get()))?
            .as_ref()
            .map(|b| (&b.identity, &b.bundle))
    }

    /// A committed row, while the history holds it.
    #[must_use]
    pub fn committed_row(&self, tick: Tick) -> Option<&[S::Input]> {
        self.history.get(tick)
    }

    /// Takes the commit records kept since the last call (C15v2; empty unless the configuration
    /// asked for them).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn drain_commit_records(&mut self) -> Vec<CommitRecord<P>> {
        core::mem::take(&mut self.records)
    }

    /// The driver's report of `peer`'s breaker floor (C6v2): a pending State pauses, and
    /// `resync_timeout` and the behind-history count are suspended, their time excluded.
    ///
    /// # Errors
    /// [`ServerError::Backward`]; [`ServerError::TimeOverflow`] when moving a deadline overflows,
    /// the floor being recorded all the same. A peer holding no slot changes nothing.
    pub fn set_floor(&mut self, now: Time, peer: P, on: bool) -> Result<(), ServerError> {
        self.guard.check(now)?;
        self.guard.advance(now)?;
        let Some(p) = self.players.iter_mut().find(|p| p.peer == peer) else {
            return Ok(());
        };
        match (on, p.floor_since) {
            (true, None) => p.floor_since = Some(now),
            (false, Some(since)) => {
                p.floor_since = None;
                let held = now.micros_since(since)?;
                // The floor's time is out of the retry clock too: a part-sent State gets no first
                // send while it holds (M2-E8), so its first copy is still in flight at the exit.
                if let Some(at) = p.last_send_at {
                    p.last_send_at = Some(at.checked_add_micros(held)?);
                }
                if let Some(at) = p.not_before {
                    p.not_before = Some(at.checked_add_micros(held)?);
                }
                if let Some(d) = p.resync_deadline {
                    p.resync_deadline = Some(d.checked_add_micros(held)?);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn player(&self, peer: P) -> Option<&PlayerV2<P, S::Input>> {
        self.players.iter().find(|p| p.peer == peer)
    }

    fn slot_of(&self, id: &PlayerId) -> Option<Slot> {
        self.slots.iter().enumerate().find_map(|(i, s)| match s {
            SlotState::Live(x) | SlotState::Held(x, _) if x == id => {
                u8::try_from(i).ok().and_then(|n| Slot::new(n).ok())
            }
            _ => None,
        })
    }

    fn record_mut(&mut self, id: &PlayerId) -> Option<&mut IdentityRecord> {
        self.identities.iter_mut().find(|r| r.id == *id)
    }

    /// Binds `identity`, at the slot it holds or the lowest free one, and queues its start State
    /// (C13): at once, unless this head tick's State has gone or an older client can take the turn
    /// (C15v2: one State per tick, in join order), when the State waits, counted, for `update`. A
    /// waiting State the link then refuses is counted and retried, never returned.
    ///
    /// # Errors
    /// [`ServerError::SessionEnded`], [`ServerError::AlreadyJoined`], [`ServerError::IdentityRefused`],
    /// [`ServerError::IdentityLive`] (C13: a supersede's `leave` comes first),
    /// [`ServerError::IdentityCap`], [`ServerError::SessionFull`], [`ServerError::Backward`],
    /// [`ServerError::StateTooLarge`], and [`ServerError::Link`] when the link refuses a State sent at
    /// once.
    /// Atomic on all of them: no slot is taken, no record made, and nothing sent. The terminal
    /// fault, as `Encode` is one (C15).
    pub fn join(
        &mut self,
        now: Time,
        peer: P,
        identity: PlayerId,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<Slot, ServerError> {
        self.fault.map_or(Ok(()), Err)?;
        if self.end.is_some() {
            return Err(ServerError::SessionEnded);
        }
        self.guard.check(now)?;
        self.expire_grace(now);
        if self.player(peer).is_some() {
            return Err(ServerError::AlreadyJoined);
        }
        let known = self.identities.iter().find(|r| r.id == identity);
        if known.is_some_and(|r| r.refused.is_some()) {
            return Err(ServerError::IdentityRefused);
        }
        if known.is_none() && self.identities.len() >= self.identities.capacity() {
            return Err(ServerError::IdentityCap);
        }
        let mut free = None;
        let mut held = None;
        for (i, s) in self.slots.iter().enumerate() {
            match *s {
                SlotState::Live(x) if x == identity => return Err(ServerError::IdentityLive),
                SlotState::Held(x, _) if x == identity => held = Some(i),
                SlotState::Free if free.is_none() => free = Some(i),
                _ => {}
            }
        }
        let index = held.or(free).ok_or(ServerError::SessionFull)?;
        let slot = u8::try_from(index)
            .ok()
            .and_then(|n| Slot::new(n).ok())
            .ok_or(ServerError::SessionFull)?;
        let mut player = PlayerV2 {
            peer,
            identity,
            slot,
            pending: VecDeque::with_capacity(pending_cap(&self.config)?),
            highest: self.head,
            last_committed: self.neutral.clone(),
            ack: None,
            confirmed_applied: None,
            join_tick: self.head,
            epoch: None,
            state_tick: self.head,
            state_pending: true,
            state_body: None,
            want: Some(Cause::Start),
            waited: false,
            not_before: None,
            last_send_at: None,
            resync_deadline: None,
            close_wanted: None,
            floor_since: None,
            last_confirm_at: None,
            last_confirm_head: None,
            mismatched: KeyRing::new(None),
            held: VecDeque::with_capacity(
                usize::try_from(self.config.held_cap()).map_err(|_| ServerError::Config)?,
            ),
            stats: PlayerStatsV2::default(),
        };
        let stats = link.stats(peer);
        player.resync_deadline = Some(self.resync_deadline(now, stats)?);
        if !has_rtt(stats) {
            bump(&mut player.stats.deadlines_without_rtt);
        }
        // C15v2: one State per tick, in join order, so a join queues behind anyone who can go.
        let older_waiting = self.players.iter().any(|p| can_queue(p, now));
        if self.state_turn == Some(self.head) || older_waiting {
            bump(&mut player.stats.state_deferred);
            player.waited = true;
        } else {
            let source = self.state_source();
            let sent = source.and_then(|(tick, body)| {
                self.send_state(peer, slot, Reason::Start, 0, tick, &body, link)
                    .map(|()| (tick, body))
                    .map_err(|e| match e {
                        StateSendError::Link(l) => ServerError::Link(l),
                        StateSendError::Own(o) => o,
                    })
            });
            let (tick, body) = match sent {
                Ok(v) => v,
                Err(e) => {
                    if matches!(e, ServerError::Encode(_)) {
                        self.fault = Some(e);
                    }
                    return Err(e);
                }
            };
            self.state_turn = Some(self.head);
            player.want = None;
            player.epoch = Some(0);
            player.state_tick = tick;
            player.state_body = Some(body);
            player.last_send_at = Some(now);
        }
        self.guard.advance(now)?;
        if self.bundles.get(index).is_some_and(|b| {
            b.as_ref()
                .is_some_and(|b| b.identity != identity && b.bundle.state.is_some())
        }) && let Some(Some(b)) = self.bundles.get_mut(index)
        {
            b.bundle.state = None;
        }
        if let Some(s) = self.slots.get_mut(index) {
            *s = SlotState::Live(identity);
        }
        if self.record_mut(&identity).is_none() {
            self.identities.push(IdentityRecord::new(identity));
        }
        self.players.push(player);
        Ok(slot)
    }

    /// `peer`'s connection closed: its identity's slot is held for the grace period (C13), committing
    /// neutral input, and its pending inputs are gone.
    ///
    /// # Errors
    /// [`ServerError::Backward`], [`ServerError::TimeOverflow`], or [`ServerError::UnknownPeer`],
    /// which is what a driver sees for a peer the model has already closed itself.
    pub fn leave(&mut self, now: Time, peer: P) -> Result<(), ServerError> {
        self.guard.check(now)?;
        let i = self
            .players
            .iter()
            .position(|p| p.peer == peer)
            .ok_or(ServerError::UnknownPeer)?;
        let owed = self.players.get(i).and_then(|p| p.close_wanted);
        let until = self.held_until(now, owed)?;
        self.guard.advance(now)?;
        let p = self.players.remove(i);
        self.hold_slot(&p, now, until);
        Ok(())
    }

    /// How long a closed connection's slot is held (C13): `nondeterminism` and `sim_culprit` release
    /// it at once, whichever of the close and the leave comes first; every other close holds it.
    fn held_until(&self, now: Time, reason: Option<ModelClose>) -> Result<Time, ServerError> {
        if matches!(
            reason,
            Some(ModelClose::Nondeterminism | ModelClose::SimCulprit)
        ) {
            Ok(now)
        } else {
            Ok(now.checked_add_micros(self.config.grace_us)?)
        }
    }

    fn hold_slot(&mut self, p: &PlayerV2<P, S::Input>, now: Time, until: Time) {
        if let Some(s) = self.slots.get_mut(usize::from(p.slot.get())) {
            *s = if until > now {
                SlotState::Held(p.identity, until)
            } else {
                SlotState::Free
            };
        }
    }

    fn expire_grace(&mut self, now: Time) {
        for s in &mut self.slots {
            if let SlotState::Held(_, until) = *s
                && until <= now
            {
                *s = SlotState::Free;
                bump(&mut self.stats.grace_expired);
            }
        }
    }

    /// One message from `peer`: an Inputs (PROTOCOL v2 P.8). Sends nothing. A message from a peer
    /// holding no slot, or after the session ended, is dropped and counted.
    ///
    /// # Errors
    /// [`ServerError::Fatal`] for a message the server refuses: the driver closes the connection,
    /// and nothing changed. [`ServerError::Backward`]. The terminal fault.
    pub fn receive(&mut self, now: Time, peer: P, msg: &[u8]) -> Result<(), ServerError> {
        self.fault.map_or(Ok(()), Err)?;
        self.guard.check(now)?;
        if self.end.is_some() {
            self.guard.advance(now)?;
            bump(&mut self.stats.messages_dropped);
            return Ok(());
        }
        let Some(i) = self.players.iter().position(|p| p.peer == peer) else {
            self.guard.advance(now)?;
            bump(&mut self.stats.messages_dropped);
            return Ok(());
        };
        let m = decode_inputs_v2(self.sim.input_codec(), msg, &mut self.inputs)
            .map_err(ServerError::Fatal)?;
        let head = self.head;
        let start = reconstruct_tick(m.start_low, head).map_err(ServerError::Fatal)?;
        let Some(p) = self.players.get_mut(i) else {
            return Ok(());
        };
        if p.close_wanted.is_some() {
            self.guard.advance(now)?;
            bump(&mut self.stats.messages_dropped);
            return Ok(());
        }
        let current = match p.epoch {
            Some(e) if m.epoch > e => {
                return Err(ServerError::Fatal(WireError::EpochAboveNewest));
            }
            Some(e) => m.epoch == e,
            None => return Err(ServerError::Fatal(WireError::EpochAboveNewest)),
        };
        // P.8 (V7): an older epoch's acknowledgement and hash skip their range checks.
        let (ack, report) = if current {
            let ack = match m.confirmed_low {
                Some(low) => {
                    let t = reconstruct_tick(low, head).map_err(ServerError::Fatal)?;
                    if t > signed(head) {
                        return Err(ServerError::Fatal(WireError::AckBeyondHead));
                    }
                    Some(
                        u32::try_from(t)
                            .ok()
                            .and_then(|t| Tick::new(t).ok())
                            .ok_or(ServerError::Fatal(WireError::AckBeyondHead))?,
                    )
                }
                None => None,
            };
            let report = match m.hash {
                Some(h) => Some((
                    reconstruct_tick(h.low, head).map_err(ServerError::Fatal)?,
                    h.hash,
                )),
                None => None,
            };
            (ack, report)
        } else {
            if m.confirmed_low.is_some() {
                bump(&mut p.stats.stale_epoch_acks);
            }
            if m.hash.is_some() {
                bump(&mut p.stats.stale_epoch_hashes);
            }
            (None, None)
        };
        self.guard.advance(now)?;
        if current {
            if signed(ack) > signed(p.ack) {
                p.ack = ack;
            }
            if let Some(a) = ack
                && signed(ack) > signed(p.confirmed_applied)
            {
                p.confirmed_applied = Some(a);
            }
            // The echo proves the State applied: its tick is the client's floor from here.
            if p.state_pending && signed(ack) >= signed(p.state_tick) {
                p.state_pending = false;
                p.resync_deadline = None;
                if p.want == Some(Cause::Retry) {
                    p.want = None;
                }
                p.not_before = None;
            }
        }
        let limit = signed(head).wrapping_add(i64::from(self.config.base.max_lead_ticks()));
        let folds = !self.config.record_commits;
        let mut rejected = 0_u64;
        for (k, input) in (0_i64..).zip(m.inputs.iter()) {
            let t = start.wrapping_add(k);
            if t <= signed(p.highest) {
                continue;
            }
            let tick = u32::try_from(t).ok().and_then(|t| Tick::new(t).ok());
            match tick {
                Some(tick) if t <= limit => {
                    match p.pending.back_mut() {
                        Some(back) if folds && t <= signed(head) => {
                            back.input = self.sim.merge_inputs(&back.input, input);
                            back.tick = tick;
                            back.inputs = back.inputs.wrapping_add(1);
                        }
                        _ => p.pending.push_back(Pending {
                            tick,
                            input: input.clone(),
                            inputs: 1,
                        }),
                    }
                    p.highest = Some(tick);
                }
                _ => {
                    // m.inputs holds at most 32, and k is below that.
                    rejected = (m.inputs.len() as u64).wrapping_sub(k.cast_unsigned());
                    break;
                }
            }
        }
        p.stats.rejected_inputs = p.stats.rejected_inputs.wrapping_add(rejected);
        if let Some((tick, hash)) = report {
            self.judge_report(i, tick, hash);
        }
        Ok(())
    }

    /// C15's drop reasons, in their order, and the held rule (C15v2).
    fn judge_report(&mut self, i: usize, tick: i64, hash: u32) {
        let interval = self.config.base.hash_interval();
        let held_cap = usize::try_from(self.config.held_cap()).unwrap_or(usize::MAX);
        let history = i64::from(self.config.base.history_ticks());
        let head = signed(self.head);
        let through = signed(self.hashed_through);
        let Some(p) = self.players.get_mut(i) else {
            return;
        };
        let t = u32::try_from(tick).ok();
        let key_ok = t.is_some_and(|t| t % interval == 0);
        if !key_ok {
            // A value past u32 is no hash tick either: it reconstructs only near 2³².
            bump(&mut p.stats.hash_drops.not_a_hash_tick);
            return;
        }
        let Some(t) = t else {
            return;
        };
        if tick <= signed(p.state_tick) {
            bump(&mut p.stats.hash_drops.resync_pending);
            return;
        }
        if tick > through {
            // The server's own hash for it does not exist yet: held, at most one per hash tick and
            // ⌈history ÷ hash interval⌉ per client, and never beyond what the history can reach.
            if let Some(h) = p.held.iter().find(|h| h.tick == t) {
                // A client repeats a report by design; only a different hash is something to count.
                if h.hash != hash {
                    bump(&mut p.stats.held_report_conflicts);
                }
                return;
            }
            if p.held.len() >= held_cap || tick > head.wrapping_add(history) {
                bump(&mut p.stats.hash_drops.future);
                return;
            }
            p.held.push_back(HeldReport { tick: t, hash });
            p.stats.held_reports = p.held.len() as u64;
            return;
        }
        match self.own_hash(t) {
            None => {
                if let Some(p) = self.players.get_mut(i) {
                    bump(&mut p.stats.hash_drops.expired);
                }
            }
            Some(expected) if expected != hash => self.on_mismatch(i, t, expected, hash),
            Some(_) => {}
        }
    }

    fn own_hash(&self, tick: u32) -> Option<u32> {
        let key = tick / self.config.base.hash_interval();
        let mask = self.config.hash_ring_len().wrapping_sub(1);
        let i = usize::try_from(key & mask).ok()?;
        match *self.hashes.get(i)? {
            Some((k, h)) if k == key => Some(h),
            _ => None,
        }
    }

    /// A mismatch at hash tick `tick`: counted once, the bundle overwritten, and the response
    /// recorded for `update` (resilience.md §4).
    fn on_mismatch(&mut self, i: usize, tick: u32, server_hash: u32, client_hash: u32) {
        let hash_nz = self.config.base.hash_interval();
        let interval = u64::from(hash_nz.get());
        let history = i64::from(self.config.base.history_ticks());
        let head = signed(self.head);
        let Some(p) = self.players.get_mut(i) else {
            return;
        };
        let key = tick / self.config.base.hash_interval();
        let seen = p.mismatched.slot_mut(key);
        if *seen == Some(key) {
            return;
        }
        *seen = Some(key);
        bump(&mut p.stats.hash_mismatches);
        let (identity, slot, base) = (p.identity, p.slot, p.state_tick);
        let hashes_only = rows_gone(base, head, history);
        let body = if hashes_only {
            None
        } else {
            p.state_body.clone()
        };
        let Ok(mismatch_tick) = Tick::new(tick) else {
            return;
        };
        let bundle = DesyncBundle {
            mismatch_tick,
            server_hash,
            client_hash,
            base_tick: base,
            state: body.map(|b| (base, b)),
            hashes_only,
        };
        if hashes_only {
            bump(&mut self.stats.bundles_hashes_only);
        }
        if let Some(b) = self.bundles.get_mut(usize::from(slot.get())) {
            *b = Some(SlotBundle { identity, bundle });
        }
        let Some(p) = self.players.get_mut(i) else {
            return;
        };
        if p.want.is_some() || p.state_pending {
            return;
        }
        let Some(r) = self.identities.iter_mut().find(|r| r.id == identity) else {
            return;
        };
        // The first 2 hash ticks after the State's tick: multiples of the interval above it.
        let recurs = r.resync_tick.is_some_and(|st| {
            let above = match st {
                Some(t) => u64::from(t.get() / hash_nz).wrapping_add(1),
                None => 0,
            };
            // Each factor fits 33 bits.
            let last = u128::from(above.wrapping_add(RECURRENCE_HASH_TICKS).wrapping_sub(1))
                .wrapping_mul(u128::from(interval));
            u128::from(tick) <= last
        });
        if recurs || r.mismatch_resyncs >= MISMATCH_RESYNCS_TO_CLOSE {
            r.refused = Some(Refusal::Nondeterminism);
            p.close_wanted = Some(ModelClose::Nondeterminism);
        } else {
            p.want = Some(Cause::Mismatch);
        }
    }

    /// When `update` next has work: the next tick, or a Confirm heartbeat if sooner.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        let start = self.start?;
        let next = signed(self.head).wrapping_add(2).cast_unsigned();
        let ticks = next.checked_add(self.skipped)?;
        let rate = u64::from(self.config.base.tick_rate().get());
        let us = ticks.checked_mul(MICROS_PER_SECOND)?.div_ceil(rate);
        let mut at = start.checked_add_micros(us).ok()?;
        for p in &self.players {
            if let Some(last) = p.last_confirm_at
                && let Ok(beat) = last.checked_add_micros(CONFIRM_HEARTBEAT_US)
            {
                at = at.min(beat);
            }
        }
        Some(at)
    }

    /// Commits at most 4 due ticks (C15v2), then, in order: the closes owed, each client's window
    /// and deadline checks, at most one State, and each remaining client's Confirm.
    ///
    /// # Errors
    /// [`ServerError::Backward`] or [`ServerError::TimeOverflow`], changing nothing. Terminally,
    /// [`ServerError::Sim`] for a step's refusal that is neither a fault nor an overrun, or the tick
    /// passing [`Tick::MAX`]; [`ServerError::Encode`] when its codecs refuse. [`ServerError::Link`]
    /// only for a refusal a server's link never gives (`NotConnected`, `WrongRole`), after the tick
    /// has finished. A session end is polled, and `update` is then a no-op.
    pub fn update(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<(), ServerError> {
        self.fault.map_or(Ok(()), Err)?;
        self.guard.check(now)?;
        if self.end.is_some() {
            self.guard.advance(now)?;
            return Ok(());
        }
        let target = self.schedule(now)?;
        self.guard.advance(now)?;
        self.expire_grace(now);
        let mut odd = None;
        self.apply_closes(now, link, &mut odd)?;
        let mut commits = 0;
        while i128::from(signed(self.head)) < target && commits < COMMITS_PER_UPDATE {
            if let Err(e) = self.commit(now) {
                self.fault = Some(e);
                return Err(e);
            }
            if self.end.is_some() {
                return Ok(());
            }
            commits = commits.wrapping_add(1);
            if let Err(e) = self.advance_fold() {
                self.fault = Some(e);
                return Err(e);
            }
            self.apply_closes(now, link, &mut odd)?;
        }
        self.age_bundles();
        self.check_players(now, link, &mut odd);
        if let Err(e) = self.queue_state(now, link, &mut odd) {
            if matches!(e, ServerError::Encode(_)) {
                self.fault = Some(e);
            }
            return Err(e);
        }
        self.apply_closes(now, link, &mut odd)?;
        for i in 0..self.players.len() {
            if let Err(e) = self.send_confirm(i, now, link) {
                self.fault = Some(e);
                return Err(e);
            }
        }
        odd.map_or(Ok(()), Err)
    }

    /// C15 › Tick schedule: the tick `update` commits through, with the catch-up cap applied.
    fn schedule(&mut self, now: Time) -> Result<i128, ServerError> {
        let start = self.start.unwrap_or(now);
        let elapsed = now.micros_since(start)?;
        let rate = self.config.base.tick_rate().get();
        let due = u128::from(elapsed)
            .wrapping_mul(u128::from(rate))
            .checked_div(u128::from(MICROS_PER_SECOND))
            .and_then(|d| u64::try_from(d).ok())
            .ok_or(ServerError::TimeOverflow)?;
        let head = i128::from(signed(self.head));
        let mut target = i128::from(due)
            .wrapping_sub(1)
            .wrapping_sub(i128::from(self.skipped));
        let cap = i128::from(CATCH_UP_SECONDS.wrapping_mul(rate));
        let mut skipped = self.skipped;
        if target.wrapping_sub(head) > cap {
            let excess = target.wrapping_sub(head).wrapping_sub(cap);
            skipped = u64::try_from(i128::from(skipped).wrapping_add(excess))
                .map_err(|_| ServerError::TimeOverflow)?;
            target = head.wrapping_add(cap);
        }
        self.start = Some(start);
        self.skipped = skipped;
        Ok(target)
    }

    /// Applies every close the model owes, and removes those players, so no later loop serves them.
    fn apply_closes(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
        odd: &mut Option<ServerError>,
    ) -> Result<(), ServerError> {
        let mut i = 0;
        while let Some(p) = self.players.get(i) {
            let Some(reason) = p.close_wanted else {
                i = i.wrapping_add(1);
                continue;
            };
            let until = self.held_until(now, Some(reason))?;
            let p = self.players.remove(i);
            match link.close(p.peer, reason) {
                Ok(()) => {}
                Err(SendError::UnknownConnection) => bump(&mut self.stats.close_unknown_conn),
                Err(e) => *odd = Some(ServerError::Link(e)),
            }
            self.hold_slot(&p, now, until);
        }
        Ok(())
    }

    /// Commits the tick after the head, through the sim-fault response.
    fn commit(&mut self, now: Time) -> Result<(), ServerError> {
        let tick = match self.head {
            None => Tick::ZERO,
            Some(h) => h.next().map_err(ServerError::Sim)?,
        };
        self.row.fill(self.neutral.clone());
        for p in &mut self.players {
            let take = p.pending.iter().take_while(|e| e.tick <= tick).count();
            if take == 0 {
                bump(&mut p.stats.substituted_ticks);
            } else {
                let mut merged: Option<S::Input> = None;
                for Pending {
                    tick: t,
                    input,
                    inputs,
                } in p.pending.drain(..take)
                {
                    if t < tick {
                        p.stats.late_inputs = p.stats.late_inputs.wrapping_add(inputs);
                    }
                    if self.config.record_commits {
                        self.records.push(CommitRecord {
                            peer: p.peer,
                            input_tick: t,
                            commit_tick: tick,
                        });
                    }
                    merged = Some(match merged {
                        None => input,
                        Some(older) => self.sim.merge_inputs(&older, &input),
                    });
                }
                if let Some(m) = merged {
                    p.last_committed = m;
                }
            }
            if let Some(slot) = self.row.get_mut(usize::from(p.slot.get())) {
                slot.clone_from(&p.last_committed);
            }
        }
        let limit = self.config.step_wu;
        let mut meter = Meter::new(limit);
        let first = self.sim.step(&mut self.state, &self.row, tick, &mut meter);
        self.count_step(&meter);
        match first {
            Ok(()) => {}
            Err(e) if routes(e) => {
                // `e` only says to search: the trials below name the outcome.
                if !self.attribute(now, tick)? {
                    return Ok(());
                }
            }
            Err(e) => return Err(ServerError::Sim(e)),
        }
        self.history
            .set(tick, &self.row)
            .ok_or(ServerError::Encode(WireError::Codec(
                CodecError::OutOfRange,
            )))?;
        self.head = Some(tick);
        self.state_buf_tick = None;
        if tick.get() % self.config.base.hash_interval() == 0 {
            self.hash_tick(tick)?;
        }
        Ok(())
    }

    fn count_step(&mut self, meter: &Meter) {
        bump(&mut self.stats.steps);
        self.stats.step_wu = self.stats.step_wu.wrapping_add(meter.charged());
    }

    /// resilience.md §3's procedure, after `step(R)` faulted or overran; the state is the pre-step state P (C14
    /// L6). `true`: `self.row` holds the row to publish, the state stepped by it. `false`: the
    /// session ended.
    fn attribute(&mut self, now: Time, tick: Tick) -> Result<bool, ServerError> {
        let limit = self.config.step_wu;
        bump(&mut self.stats.copies);
        // The old copy goes first, so a copy never costs two.
        self.fault_copy = None;
        self.fault_copy = Some(self.state.clone());
        // 2. The all-neutral row.
        let mut meter = Meter::new(limit);
        let n = self
            .sim
            .step(&mut self.state, &self.neutral_row, tick, &mut meter);
        self.count_step(&meter);
        match n {
            Ok(()) => self.restore(),
            Err(ne) if routes(ne) => {
                self.end_session(tick, ne, meter.charged());
                return Ok(false);
            }
            Err(ne) => return Err(ServerError::Sim(ne)),
        }
        // 3. Each non-neutral input alone, in slot order.
        let mut culprits = 0_u32;
        for (bit, s) in (0_u32..).zip(0..self.row.len()) {
            let Some(input) = self.row.get(s).filter(|i| **i != self.neutral).cloned() else {
                continue;
            };
            self.trial_row.clone_from(&self.neutral_row);
            if let Some(t) = self.trial_row.get_mut(s) {
                *t = input;
            }
            let mut meter = Meter::new(limit);
            let r = self
                .sim
                .step(&mut self.state, &self.trial_row, tick, &mut meter);
            self.count_step(&meter);
            match r {
                Ok(()) => self.restore(),
                Err(te) if routes(te) => culprits |= 1_u32.wrapping_shl(bit),
                Err(te) => return Err(ServerError::Sim(te)),
            }
        }
        // 4. The committed row with the culprits neutral.
        for (bit, item) in (0_u32..).zip(self.row.iter_mut()) {
            if culprits & 1_u32.wrapping_shl(bit) != 0 {
                item.clone_from(&self.neutral);
            }
        }
        let mut meter = Meter::new(limit);
        let r = self.sim.step(&mut self.state, &self.row, tick, &mut meter);
        self.count_step(&meter);
        self.close_culprits(culprits);
        let mut ended = None;
        match r {
            Ok(()) => {}
            Err(se) if routes(se) => {
                // 5. It needs two inputs together: publish the all-neutral row, which stepped
                // cleanly from this same state.
                self.row.clone_from(&self.neutral_row);
                let mut meter = Meter::new(limit);
                let again = self
                    .sim
                    .step(&mut self.state, &self.neutral_row, tick, &mut meter);
                self.count_step(&meter);
                match again {
                    Ok(()) => {}
                    Err(ae) if routes(ae) => {
                        self.end_session(tick, ae, meter.charged());
                        return Ok(false);
                    }
                    Err(ae) => return Err(ServerError::Sim(ae)),
                }
                if self.substitution(now, se)? {
                    ended = Some((se, meter.charged()));
                }
            }
            Err(se) => return Err(ServerError::Sim(se)),
        }
        if let Some((error, charged)) = ended {
            self.end_session(tick, error, charged);
            return Ok(false);
        }
        // Sticky inputs commit what was published: a substituted input does not recur by itself.
        for p in &mut self.players {
            if let Some(i) = self.row.get(usize::from(p.slot.get())) {
                p.last_committed.clone_from(i);
            }
        }
        Ok(true)
    }

    fn restore(&mut self) {
        if let Some(copy) = self.fault_copy.as_ref() {
            self.state.clone_from(copy);
            bump(&mut self.stats.restores);
        }
    }

    /// Counts a substitution under `e`'s kind; whether it is the third in 60 s.
    fn substitution(&mut self, now: Time, e: SimError) -> Result<bool, ServerError> {
        let cost = matches!(e, SimError::OverCeiling);
        let (window, count) = if cost {
            (&mut self.cost_subs, &mut self.stats.cost_substitutions)
        } else {
            (&mut self.fault_subs, &mut self.stats.fault_substitutions)
        };
        bump(count);
        while let Some(&t) = window.front() {
            if now.micros_since(t)? >= SUBSTITUTION_WINDOW_US {
                window.pop_front();
            } else {
                break;
            }
        }
        window.push_back(now);
        Ok(window.len() >= SUBSTITUTIONS_TO_END)
    }

    fn close_culprits(&mut self, culprits: u32) {
        for p in &mut self.players {
            if culprits & 1_u32.wrapping_shl(u32::from(p.slot.get())) != 0 {
                p.close_wanted = Some(ModelClose::SimCulprit);
                if let Some(r) = self.identities.iter_mut().find(|r| r.id == p.identity) {
                    r.refused = Some(Refusal::SimCulprit);
                }
            }
        }
    }

    fn end_session(&mut self, tick: Tick, error: SimError, charged_wu: u64) {
        self.end = Some(SessionEnd {
            reason: if matches!(error, SimError::OverCeiling) {
                SessionEndReason::SessionCost
            } else {
                SessionEndReason::SimFault
            },
            tick,
            error,
            charged_wu,
            declared_wu: self.config.step_wu,
            build: self.config.sim_id,
        });
    }

    /// A hash tick: the whole hash now, or a sliced fold's start (C15v2 › Whole or sliced).
    fn hash_tick(&mut self, tick: Tick) -> Result<(), ServerError> {
        if !self.config.sliced() {
            let len = self.encode_state()?;
            self.state_buf_tick = Some(Some(tick));
            self.state_buf_len = len;
            let bytes = self
                .state_buf
                .get(..len)
                .ok_or(ServerError::Encode(WireError::Codec(
                    CodecError::OutOfRange,
                )))?;
            let hash = fnv1a32_seeded(FNV_OFFSET_BASIS, bytes);
            self.record_hash(tick, hash);
            return Ok(());
        }
        if self.fold.is_some() {
            bump(&mut self.stats.fold_overruns);
            return Ok(());
        }
        self.fold_generation = self
            .fold_generation
            .checked_add(1)
            .ok_or(ServerError::Slice(SliceError::CursorMismatch))?;
        // The old clone goes first, so a clone never costs two.
        self.clone_state = None;
        self.clone_state = Some(self.state.clone());
        self.fold = Some(HashFold::new(tick, self.fold_generation));
        Ok(())
    }

    /// One tick's slice of a running fold: encoded and hashed within the share. The clone's tick is
    /// the fold's first and writes nothing (C19 counts it), so its slices start on the next.
    fn advance_fold(&mut self) -> Result<(), ServerError> {
        let Some(fold) = self.fold.as_mut() else {
            return Ok(());
        };
        if Some(fold.tick) == self.head {
            return Ok(());
        }
        let bad = ServerError::Encode(WireError::Codec(CodecError::OutOfRange));
        let clone = self.clone_state.as_ref().ok_or(bad)?;
        let (progress, wrote) = fold
            .step(
                self.sim.state_codec(),
                clone,
                &mut self.state_buf,
                self.config.slice_bytes,
            )
            .map_err(ServerError::Slice)?;
        self.stats.largest_fold_slice = self.stats.largest_fold_slice.max(wrote);
        if progress == Progress::More {
            return Ok(());
        }
        let (tick, hash, len) = (fold.tick, fold.hash, fold.len);
        self.fold = None;
        let body_bytes = self.state_buf.get(..len).ok_or(bad)?;
        // The old generation goes first, so at most one cache and the buffer are ever live.
        self.cache = None;
        self.cache = Some(Cache {
            tick: Some(tick),
            body: SharedMessage::new(body_bytes),
        });
        self.record_hash(tick, hash);
        Ok(())
    }

    /// Bundles whose rows have left the history keep the hashes only, and let their body go (SPEC §5).
    fn age_bundles(&mut self) {
        let head = signed(self.head);
        let history = i64::from(self.config.base.history_ticks());
        for b in self.bundles.iter_mut().flatten() {
            if !b.bundle.hashes_only && rows_gone(b.bundle.base_tick, head, history) {
                b.bundle.hashes_only = true;
                b.bundle.state = None;
                bump(&mut self.stats.bundles_hashes_only);
            }
        }
    }

    /// Records the server's hash for `tick`, and judges the reports held for it.
    fn record_hash(&mut self, tick: Tick, hash: u32) {
        let key = tick.get() / self.config.base.hash_interval();
        let mask = self.config.hash_ring_len().wrapping_sub(1);
        if let Some(e) = usize::try_from(key & mask)
            .ok()
            .and_then(|i| self.hashes.get_mut(i))
        {
            *e = Some((key, hash));
        }
        self.hashed_through = Some(tick);
        for i in 0..self.players.len() {
            let Some(p) = self.players.get_mut(i) else {
                continue;
            };
            let mut report = None;
            p.held.retain(|h| {
                if h.tick == tick.get() {
                    report = Some(h.hash);
                    false
                } else {
                    true
                }
            });
            // A report held for an older tick has met the fold's skip: its own hash never came.
            let before = p.held.len();
            p.held.retain(|h| h.tick > tick.get());
            let expired = before.wrapping_sub(p.held.len()) as u64;
            p.stats.hash_drops.expired = p.stats.hash_drops.expired.wrapping_add(expired);
            p.stats.held_reports = p.held.len() as u64;
            if let Some(h) = report
                && h != hash
            {
                self.on_mismatch(i, tick.get(), hash, h);
            }
        }
    }

    /// Encodes the state at the head into `state_buf`; its length.
    fn encode_state(&mut self) -> Result<usize, ServerError> {
        let mut w = Writer::new(&mut self.state_buf);
        self.sim
            .state_codec()
            .encode(&self.state, &mut w)
            .map_err(|e| ServerError::Encode(e.into()))?;
        Ok(w.len())
    }

    /// The whole-mode cache at the head: built once per head tick, reusing a hash tick's bytes.
    fn ensure_cache_whole(&mut self) -> Result<(), ServerError> {
        if self.cache.as_ref().is_some_and(|c| c.tick == self.head) {
            return Ok(());
        }
        let bad = ServerError::Encode(WireError::Codec(CodecError::OutOfRange));
        let len = if self.state_buf_tick == Some(self.head) {
            self.state_buf_len
        } else {
            let n = self.encode_state()?;
            self.state_buf_tick = Some(self.head);
            self.state_buf_len = n;
            n
        };
        let bytes = self.state_buf.get(..len).ok_or(bad)?;
        self.cache = None;
        self.cache = Some(Cache {
            tick: self.head,
            body: SharedMessage::new(bytes),
        });
        Ok(())
    }

    /// The serialization a new State carries, with its tick: the head's whole, the last complete
    /// fold's sliced, whose rows the history still holds (C15v2 › Whole or sliced).
    fn state_source(&mut self) -> Result<(Option<Tick>, SharedMessage), ServerError> {
        if !self.config.sliced() {
            self.ensure_cache_whole()?;
        }
        self.cache
            .as_ref()
            .map(|c| (c.tick, c.body.clone()))
            .ok_or(ServerError::Encode(WireError::Codec(
                CodecError::OutOfRange,
            )))
    }

    /// Writes the per-client prefix and hands the link `prefix ‖ body` (C13 `send_shared`).
    #[allow(
        clippy::too_many_arguments,
        reason = "the State's fields; a struct would only move them"
    )]
    fn send_state(
        &mut self,
        peer: P,
        slot: Slot,
        reason: Reason,
        epoch: u32,
        tick: Option<Tick>,
        body: &SharedMessage,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<(), StateSendError> {
        let base = self.config.base;
        let header = StateHeaderV2 {
            reason,
            epoch,
            sim_id: self.config.sim_id,
            slot,
            player_count: base.player_count(),
            tick_rate: base.tick_rate(),
            hash_interval: base.hash_interval(),
            tick,
        };
        // Only a session with no commit yet has no row; anything else is a real row or an error.
        let last = match tick {
            None => &self.neutral_row,
            Some(t) => self
                .history
                .get(t)
                .ok_or(StateSendError::Own(ServerError::RowOutOfHistory))?,
        };
        let state_len = u32::try_from(body.len())
            .map_err(|_| StateSendError::Own(ServerError::StateTooLarge))?;
        let mut w = Writer::new(&mut self.msg_buf);
        match encode_state_prefix_v2(self.sim.input_codec(), &mut w, &header, last, state_len) {
            Ok(()) => {}
            Err(WireError::Codec(CodecError::BufferTooSmall | CodecError::OverMaximum)) => {
                return Err(StateSendError::Own(ServerError::StateTooLarge));
            }
            Err(e) => return Err(StateSendError::Own(ServerError::Encode(e))),
        }
        let prefix = w
            .written()
            .map_err(|e| StateSendError::Own(ServerError::Encode(e.into())))?;
        link.send_shared(peer, prefix, body)
            .map(|_| ())
            .map_err(StateSendError::Link)
    }

    /// `resync_timeout`'s deadline: twice the R1 bound from `now`, with the link's measured RTT, the
    /// transfer rate r in it and the configured loss (SPEC §5, §7 M2; C15v2).
    fn resync_deadline(&self, now: Time, link: Option<LinkStats>) -> Result<Time, ServerError> {
        let bound = self.r1_bound_us(link)?;
        let deadline = bound.checked_mul(2).ok_or(ServerError::TimeOverflow)?;
        Ok(now.checked_add_micros(deadline)?)
    }

    fn r1_bound_us(&self, link: Option<LinkStats>) -> Result<u64, ServerError> {
        const MILLE: u128 = 1_000;
        let over = ServerError::TimeOverflow;
        let (srtt, rto) = rtt_terms(link);
        let base = &self.config.base;
        let rate = u128::from(base.tick_rate().get());
        let tick_us = u128::from(MICROS_PER_SECOND).div_ceil(rate);
        let p = u128::from(self.config.resync_loss_permille);
        let bytes = u128::from(self.config.state_msg_max()?);
        let transfer = self.transfer_us(srtt, rto)?;
        // A = (2^k − 1) × RTO_b, k the least with ⌈bytes ÷ c⌉ × q^(k+1) ≤ 10⁻⁴.
        let q_num = MILLE.wrapping_mul(MILLE).wrapping_mul(MILLE).wrapping_sub(
            MILLE
                .wrapping_sub(p)
                .wrapping_mul(MILLE.wrapping_mul(MILLE).wrapping_sub(p.wrapping_mul(p))),
        );
        let q_den = MILLE.wrapping_mul(MILLE).wrapping_mul(MILLE);
        let chunks = bytes.div_ceil(u128::from(CHUNK_BYTES));
        // Fixed point at 2³²; q < 1 for p ≤ 500, so this ends within 64 rounds on every config.
        let one = 1_u128 << 32;
        let mut v = chunks.wrapping_mul(10_000).wrapping_mul(one);
        let mut k = 0_u32;
        v = v.wrapping_mul(q_num).div_ceil(q_den);
        while v > one && k < 64 {
            v = v.wrapping_mul(q_num).div_ceil(q_den);
            k = k.wrapping_add(1);
        }
        let tail = 1_u128
            .checked_shl(k)
            .ok_or(over)?
            .wrapping_sub(1)
            .checked_mul(rto)
            .ok_or(over)?;
        let flush = u128::from(FLUSH_US).max(tick_us);
        let total = u128::from(base.hash_interval().get())
            .wrapping_mul(tick_us)
            .wrapping_add(flush.wrapping_mul(2))
            .wrapping_add(srtt)
            .wrapping_add(u128::from(FLUSH_US))
            .wrapping_add(transfer)
            .wrapping_add(tail);
        u64::try_from(total).map_err(|_| over)
    }

    /// SPEC §5's transfer term, bytes ÷ (r × (1 − p)), at this link's RTT and RTO_b.
    fn transfer_us(&self, srtt: u128, rto: u128) -> Result<u128, ServerError> {
        const MILLE: u128 = 1_000;
        let over = ServerError::TimeOverflow;
        let p = u128::from(self.config.resync_loss_permille);
        let bytes = u128::from(self.config.state_msg_max()?);
        // r: the budget, or the window term with the grace at one RTO.
        let window_rate = WINDOW_CHUNKS
            .wrapping_mul(u128::from(CHUNK_BYTES))
            .wrapping_mul(u128::from(MICROS_PER_SECOND))
            .wrapping_mul(MILLE)
            .checked_div(
                srtt.wrapping_mul(MILLE)
                    .wrapping_add(p.wrapping_mul(rto).wrapping_mul(2))
                    .max(1),
            )
            .ok_or(over)?;
        let r = u128::from(TRANSFER_BYTES_PER_S).min(window_rate).max(1);
        bytes
            .wrapping_mul(u128::from(MICROS_PER_SECOND))
            .wrapping_mul(MILLE)
            .checked_div(r.wrapping_mul(MILLE.wrapping_sub(p)))
            .ok_or(over)
    }

    /// The re-send period (SPEC §7 M2: derived from RTT or delivery, never two in flight): the
    /// longer of 3 s and an RTT, an RTO_b and the transfer at this link's figures. With no sample,
    /// RTT is 0 and RTO_b S9's initial 1 s.
    fn retry_after_us(&self, link: Option<LinkStats>) -> Result<u64, ServerError> {
        let (srtt, rto) = rtt_terms(link);
        let wait = srtt
            .wrapping_add(rto)
            .wrapping_add(self.transfer_us(srtt, rto)?);
        let wait = u64::try_from(wait).map_err(|_| ServerError::TimeOverflow)?;
        Ok(STATE_RETRY_US.max(wait))
    }

    /// Checks each client's windows and deadlines (P.8; C15v2; resilience.md §4), in join order, and
    /// records what `apply_closes` and `queue_state` then do.
    fn check_players(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
        odd: &mut Option<ServerError>,
    ) {
        let head = signed(self.head);
        let history = i64::from(self.config.base.history_ticks());
        let oldest = head.wrapping_sub(history).wrapping_add(1);
        let window = i64::from(MAX_WINDOW_TICKS);
        for i in 0..self.players.len() {
            let Some(p) = self.players.get(i) else {
                continue;
            };
            if p.close_wanted.is_some() {
                continue;
            }
            let (peer, identity) = (p.peer, p.identity);
            let base = p
                .confirmed_applied
                .map_or(signed(p.join_tick), |t| i64::from(t.get()));
            let mut close = None;
            let mut want = None;
            let mut drop_retry = false;
            if head.wrapping_sub(base) > window {
                close = Some(ModelClose::TickWindow);
            } else if p.floor_since.is_some() {
                continue;
            } else if p.resync_deadline.is_some_and(|d| now >= d) {
                close = Some(ModelClose::ResyncTimeout);
            } else if p.state_pending {
                // A retry re-sends the same State, never a second generation, so once its tick has
                // left the history a retry can do nothing: the deadline bounds it, and a retry
                // already wanted goes with it. Its body would need a row no one holds.
                if signed(p.state_tick) < oldest {
                    drop_retry = p.want == Some(Cause::Retry);
                } else if p.want.is_none() {
                    let waited = p.last_send_at.and_then(|at| now.micros_since(at).ok());
                    match self.retry_after_us(link.stats(peer)) {
                        Ok(after) => {
                            if waited.is_some_and(|d| d > after) {
                                want = Some(Cause::Retry);
                            }
                        }
                        Err(e) => *odd = Some(e),
                    }
                }
            } else if p.want.is_none() && next_needed(p) < oldest {
                let in_window = |t: Option<Time>| {
                    t.and_then(|t| now.micros_since(t).ok())
                        .is_some_and(|d| d < TOO_SLOW_WINDOW_US)
                };
                let third = self
                    .identities
                    .iter()
                    .find(|r| r.id == identity)
                    .is_some_and(|r| r.behind.iter().copied().all(in_window));
                if third {
                    close = Some(ModelClose::TooSlow);
                } else {
                    want = Some(Cause::BehindHistory);
                }
            }
            let armed = p.resync_deadline.is_some();
            let wanted = p.want.is_some() || want.is_some();
            let mut no_rtt = false;
            let deadline = if wanted && !armed && close.is_none() {
                let stats = link.stats(peer);
                no_rtt = !has_rtt(stats);
                match self.resync_deadline(now, stats) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        *odd = Some(e);
                        None
                    }
                }
            } else {
                None
            };
            if close == Some(ModelClose::TooSlow)
                && let Some(r) = self.record_mut(&identity)
            {
                r.too_slow_closes = r.too_slow_closes.wrapping_add(1);
            }
            if let Some(p) = self.players.get_mut(i) {
                if drop_retry {
                    p.want = None;
                    p.not_before = None;
                }
                if close.is_some() {
                    p.close_wanted = close;
                }
                if want.is_some() {
                    p.want = want;
                }
                if deadline.is_some() {
                    p.resync_deadline = deadline;
                    if no_rtt {
                        bump(&mut p.stats.deadlines_without_rtt);
                    }
                }
            }
        }
    }

    /// Queues the first waiting State in join order, at most one per head tick (C15v2). The link's
    /// refusals are C13's: nothing changes, it is counted, and it waits for the 3 s retry.
    fn queue_state(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
        odd: &mut Option<ServerError>,
    ) -> Result<(), ServerError> {
        // In join order, each client that can take the turn is offered it until one is accepted: a
        // refusal (counted, its retry 3 s out) hands the turn on, so steady backpressure on some
        // clients never holds a healthy one, or a join, behind them. At most one State per head tick.
        let mut accepted = self.state_turn == Some(self.head);
        for i in 0..self.players.len() {
            if !self.players.get(i).is_some_and(|p| can_queue(p, now)) {
                continue;
            }
            if !accepted {
                accepted = self.offer_state(i, now, link, odd)?;
            } else if let Some(p) = self.players.get_mut(i)
                && !p.waited
                && p.want != Some(Cause::Retry)
            {
                p.waited = true;
                bump(&mut p.stats.state_deferred);
            }
        }
        Ok(())
    }

    /// Offers player `i` this head tick's State: whether the link accepted it. A refusal changes
    /// nothing but its count and its retry time (M2-E6).
    fn offer_state(
        &mut self,
        i: usize,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
        odd: &mut Option<ServerError>,
    ) -> Result<bool, ServerError> {
        let Some(p) = self.players.get(i) else {
            return Ok(false);
        };
        let (peer, slot, identity) = (p.peer, p.slot, p.identity);
        let Some(cause) = p.want else {
            return Ok(false);
        };
        let next = p.epoch.map_or(0, |e| e.wrapping_add(1));
        if next >= EPOCH_LIMIT {
            if let Some(p) = self.players.get_mut(i) {
                p.close_wanted = Some(ModelClose::ResyncEpochExhausted);
            }
            return Ok(false);
        }
        let reason = if p.epoch.is_none() {
            Reason::Start
        } else {
            Reason::Resync
        };
        let retried = if cause == Cause::Retry {
            p.state_body.clone().map(|b| (p.state_tick, b))
        } else {
            None
        };
        let (tick, body) = match retried {
            Some(v) => v,
            None => self.state_source()?,
        };
        let sent = self.send_state(peer, slot, reason, next, tick, &body, link);
        let head = signed(self.head);
        let retry_at = now.checked_add_micros(STATE_RETRY_US)?;
        let Some(p) = self.players.get_mut(i) else {
            return Ok(false);
        };
        match sent {
            Ok(()) => {}
            Err(StateSendError::Link(e)) => {
                match e {
                    SendError::Backpressure => bump(&mut p.stats.state_deferred),
                    SendError::TooLarge => bump(&mut p.stats.state_too_large),
                    SendError::UnknownConnection => bump(&mut p.stats.state_unknown_conn),
                    SendError::IdsExhausted => bump(&mut p.stats.state_ids_exhausted),
                    SendError::NotConnected | SendError::WrongRole => {
                        *odd = Some(ServerError::Link(e));
                    }
                }
                p.not_before = Some(retry_at);
                return Ok(false);
            }
            Err(StateSendError::Own(ServerError::StateTooLarge)) => {
                bump(&mut p.stats.state_too_large);
                p.not_before = Some(retry_at);
                return Ok(false);
            }
            Err(StateSendError::Own(e @ ServerError::RowOutOfHistory)) => {
                // Unreachable: `check_players` drops a retry whose row has gone, in this same update,
                // and a new State reads the head or a fold the history is configured to hold. The error
                // stays typed, and never out of the tick for the others, should that reasoning break.
                *odd = Some(e);
                p.not_before = Some(retry_at);
                return Ok(false);
            }
            Err(StateSendError::Own(e)) => return Err(e),
        }
        // Accepted: only now does anything advance (M2-E6).
        self.state_turn = Some(self.head);
        p.epoch = Some(next);
        p.want = None;
        p.waited = false;
        p.not_before = None;
        p.last_send_at = Some(now);
        let dropped = p
            .pending
            .iter()
            .take_while(|e| i64::from(e.tick.get()) <= head)
            .fold(0_u64, |n, e| n.wrapping_add(e.inputs));
        p.stats.inputs_dropped_at_state = p.stats.inputs_dropped_at_state.wrapping_add(dropped);
        p.pending.retain(|e| i64::from(e.tick.get()) > head);
        // A State always moves the epoch, so what it clears are an older epoch's hashes.
        p.stats.stale_epoch_hashes = p.stats.stale_epoch_hashes.wrapping_add(p.held.len() as u64);
        p.held.clear();
        p.stats.held_reports = 0;
        if cause == Cause::Retry {
            bump(&mut p.stats.state_retries);
            return Ok(true);
        }
        p.state_tick = tick;
        p.state_pending = true;
        p.ack = None;
        p.state_body = Some(body);
        if matches!(cause, Cause::Mismatch | Cause::BehindHistory) {
            bump(&mut p.stats.resyncs);
        }
        if cause == Cause::BehindHistory {
            bump(&mut p.stats.resyncs_behind_history);
        }
        if let Some(r) = self.identities.iter_mut().find(|r| r.id == identity) {
            match cause {
                Cause::Mismatch => {
                    r.mismatch_resyncs = r.mismatch_resyncs.wrapping_add(1);
                    r.resync_tick = Some(tick);
                }
                Cause::BehindHistory => {
                    let [_, newer] = r.behind;
                    r.behind = [newer, Some(now)];
                }
                Cause::Start | Cause::Retry => {}
            }
        }
        Ok(true)
    }

    /// Player `i`'s Confirm, as v1's (TS `sendConfirm`). A floor's cadence is one per 100 ms, and
    /// its withheld Confirm is no behind-history count (C15v2 › The floor). A refusal is counted.
    fn send_confirm(
        &mut self,
        i: usize,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<(), ServerError> {
        let head = self.head;
        let history = i64::from(self.config.base.history_ticks());
        let Some(p) = self.players.get_mut(i) else {
            return Ok(());
        };
        // A client that has no State yet could only drop it (C15 › Dropped).
        if p.epoch.is_none() || p.close_wanted.is_some() {
            return Ok(());
        }
        let on_floor = p.floor_since.is_some();
        if let Some(at) = p.last_confirm_at {
            let since = now.micros_since(at)?;
            if (p.last_confirm_head == head && since < CONFIRM_HEARTBEAT_US)
                || (on_floor && since < FLOOR_CONFIRM_US)
            {
                return Ok(());
            }
        }
        p.last_confirm_at = Some(now);
        p.last_confirm_head = head;
        let oldest = signed(head).wrapping_sub(history).wrapping_add(1);
        let from = next_needed(p);
        if from < oldest {
            if !on_floor {
                bump(&mut p.stats.behind_history);
            }
            return Ok(());
        }
        let highest = p.highest;
        let start = u32::try_from(from)
            .map_err(|_| ServerError::Encode(WireError::Codec(CodecError::OutOfRange)))?;
        let mut body = ConfirmBody::new(&mut self.body_buf);
        let mut prev: Option<&[S::Input]> = None;
        let mut t = from;
        while t <= signed(head) && body.count() < MAX_CONFIRM_TICKS {
            let row = u32::try_from(t)
                .ok()
                .and_then(|t| Tick::new(t).ok())
                .and_then(|t| self.history.get(t))
                .ok_or(ServerError::Encode(WireError::Codec(
                    CodecError::OutOfRange,
                )))?;
            if !body
                .push_row(self.sim.input_codec(), row, prev)
                .map_err(ServerError::Encode)?
            {
                break;
            }
            prev = Some(row);
            t = t.wrapping_add(1);
        }
        if body.count() == 0 && from <= signed(head) {
            bump(&mut p.stats.confirm_rows_unfit);
        }
        let mut w = Writer::new(&mut self.msg_buf);
        wire::encode_confirm(&mut w, highest, head, start, &body).map_err(ServerError::Encode)?;
        let msg = w.written().map_err(|e| ServerError::Encode(e.into()))?;
        if link.send(p.peer, Reliability::Unreliable, msg).is_err() {
            bump(&mut p.stats.unreliable_refused);
        }
        Ok(())
    }

    /// Test seams: crate-private, compiled only for this crate's own unit tests, so nothing outside
    /// the crate can reach them.
    #[cfg(test)]
    pub(crate) fn set_epoch_for_test(&mut self, peer: P, epoch: u32) {
        if let Some(p) = self.players.iter_mut().find(|p| p.peer == peer) {
            p.epoch = Some(epoch);
        }
    }

    /// See [`ServerV2::set_epoch_for_test`]: a session whose head starts at `tick`.
    #[cfg(test)]
    pub(crate) fn set_head_for_test(&mut self, tick: Tick) {
        self.head = Some(tick);
        self.state_buf_tick = None;
        self.cache = None;
        self.state_turn = None;
        let row = self.neutral_row.clone();
        let _ = self.history.set(tick, &row);
    }
}

#[cfg(test)]
pub(crate) mod tests;
