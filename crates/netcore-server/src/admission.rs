//! C7v2's `Admission` seam, answered from the shard's state (docs/m2/CONTRACTS.md C19 ›
//! Admission; handshake.md §2.10).
//!
//! **One owner.** The endpoint holds this [`ShardAdmission`] and calls it as `&self`; the shard,
//! the only writer, reaches it as `&mut` through the endpoint between calls
//! (`ServerV2::admission_mut`). Nothing is shared, so no borrow can conflict.
//!
//! **Decisions by reason.** Every refusal is decided here, so here it is counted ([`Decisions`]):
//! each `at_request` answer and each `at_response` drop, by reason. A step-16 answer (`incompatible`,
//! `session_full`, `server_full`) is applied only after step 15 passes, so a request the endpoint
//! drops at step 15 is counted here as decided and there under its own drop reason.
//!
//! **What it answers** (H.7 step 13, 14, 16; step 9 of a ChallengeResponse):
//! - `allocation_unknown`: the allocation is not hosted here, or its session has ended;
//! - `identity_refused`: the identity was closed `nondeterminism` or `sim_culprit` in the session
//!   (SPEC L705);
//! - `rejoin_backoff`: inside its `too_slow` backoff, 5 s doubling per `too_slow` close of the
//!   identity in the session, at most 300 s (resilience.md §4), with the time left;
//! - `incompatible`: the token's `simId` is not the session's (X4);
//! - `session_full`: a new identity, and every slot is held (live or in grace), or a replication
//!   session's issued handles would reach the game's `max_handle()` with its join, so join and
//!   leave churn never takes a session to its last handle (M2WP3-HANDLE-CHURN);
//! - `server_full`: the shard's live connections are at its capacity, a supersede counting as
//!   replaced.
//!
//! At a ChallengeResponse it answers again: refused since, or inside the backoff now, is
//! `refused_since` (finding E); a full shard is `capacity`.

use std::cell::Cell;
use std::collections::BTreeMap;

use netcore_proto::Time;
use netcore_proto::conn::v2::{Admission, Admit, AdmitResponse, ConnectionConfig};
use netcore_proto::link::{AllocationId, PlayerId};

/// The first `too_slow` backoff (resilience.md §4).
pub const BACKOFF_FIRST_MS: u32 = 5_000;
/// The longest (resilience.md §4).
pub const BACKOFF_MAX_MS: u32 = 300_000;

/// The backoff after an identity's `n`-th `too_slow` close in the session: 5 s doubling, at most
/// 300 s. `n` = 0 has none.
#[must_use]
pub const fn backoff_ms(n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    // 5,000 << 5 = 160,000 is the last doubling under the cap; the next, 320,000, is past it.
    let shift = n.wrapping_sub(1);
    if shift >= 6 {
        BACKOFF_MAX_MS
    } else {
        BACKOFF_FIRST_MS << shift
    }
}

/// Why an identity is refused for the session (SPEC L705; C13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// A `nondeterminism` close.
    Nondeterminism,
    /// A `sim_culprit` close.
    SimCulprit,
}

/// A `too_slow` backoff (resilience.md §4): when it began, in the shard's time, and how long it lasts.
/// Kept as a start and a length, never as an end, so no clock can put its end past `Time`'s range
/// (review SC13: an end that overflowed fell back to a magic end of time, shortening the backoff).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// The `too_slow` close that began it.
    pub since: Time,
    /// Its length, at most 300 s.
    pub ms: u32,
}

/// What the shard keeps per (allocation, identity) for admission (C19 › Identity records).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityRecord {
    /// `too_slow` closes of the identity in the session.
    pub too_slow_closes: u32,
    /// Its current `too_slow` backoff.
    pub backoff: Option<Backoff>,
    /// The refusal, held for the session.
    pub refused: Option<Refusal>,
    /// Whether it holds a slot or a handle, live or in grace (refreshed from the session).
    pub holds: bool,
    /// Its live connections on this shard (one, or two for a moment of a supersede).
    pub live: u32,
    /// Supersedes of its connections (handshake.md T22), a signal.
    pub supersedes: u64,
}

impl IdentityRecord {
    /// A `too_slow` close at `now`: one more close, and the backoff it earns from now.
    pub(crate) fn note_too_slow(&mut self, now: Time) {
        // 2³² closes, each a connection held at least 5 s, cannot happen; at the bound the
        // count stays, so the backoff stays at its 300 s cap.
        if let Some(n) = self.too_slow_closes.checked_add(1) {
            self.too_slow_closes = n;
        }
        self.backoff = Some(Backoff {
            since: now,
            ms: backoff_ms(self.too_slow_closes),
        });
    }

    /// Whether it equals a fresh record in everything admission reads: dropping it changes nothing
    /// an honest rejoin would see (C19 › Reclaim). The supersede count is a signal, not state.
    #[must_use]
    pub const fn is_fresh(&self) -> bool {
        self.too_slow_closes == 0
            && self.backoff.is_none()
            && self.refused.is_none()
            && !self.holds
            && self.live == 0
    }
}

/// One hosted allocation, as admission sees it.
#[derive(Clone, Debug)]
pub(crate) struct AllocState {
    /// The session's `simId`.
    pub(crate) sim_id: [u8; 32],
    /// What a connection takes from it (C7v2).
    pub(crate) config: ConnectionConfig,
    /// Hosted and live: false once its session ended.
    pub(crate) open: bool,
    /// Its slots (lockstep) or players (replication).
    pub(crate) capacity: u32,
    /// Identities holding a slot or a handle, live or in grace.
    pub(crate) holders: u32,
    /// Replication: handles left before the game's `max_handle()`. `None` for lockstep. A new
    /// identity is refused once the join would make the issued handles reach `max_handle()`
    /// (M2WP3-HANDLE-CHURN): at most one left.
    pub(crate) handles_left: Option<u64>,
    /// The identity records.
    pub(crate) records: BTreeMap<PlayerId, IdentityRecord>,
}

/// What the shard and its admission share.
#[derive(Debug)]
pub(crate) struct Registry {
    /// The shard's `now` at the current call.
    pub(crate) now: Time,
    pub(crate) allocations: BTreeMap<AllocationId, AllocState>,
    /// Live connections on the shard.
    pub(crate) live: u32,
    /// The shard's connection capacity.
    pub(crate) max_connections: u32,
}

impl Registry {
    pub(crate) const fn new(now: Time, max_connections: u32) -> Self {
        Self {
            now,
            allocations: BTreeMap::new(),
            live: 0,
            max_connections,
        }
    }

    fn record(&self, allocation: &AllocationId, identity: &PlayerId) -> Option<&IdentityRecord> {
        self.allocations.get(allocation)?.records.get(identity)
    }

    /// The time left in `identity`'s backoff, in whole ms rounded up; `None` outside one.
    pub(crate) fn backoff_left_ms(&self, record: &IdentityRecord) -> Option<u32> {
        let b = record.backoff?;
        // The shard's monotonic guard refuses a `now` behind one it has seen before admission reads
        // it, so `now` is never before the close that began the backoff. Were it, the backoff holds
        // whole: refusing, never admitting.
        let Ok(elapsed) = self.now.micros_since(b.since) else {
            return Some(b.ms);
        };
        // At most 300 s: 3 × 10⁸ µs, far inside u64.
        let length = u64::from(b.ms).wrapping_mul(1000);
        let left = length.checked_sub(elapsed).filter(|us| *us > 0)?;
        // At most 300 s in µs, so the ms fit a u32.
        u32::try_from(left.div_ceil(1000)).ok()
    }

    fn at_request(&self, allocation: AllocationId, sim_id: &[u8; 32], identity: PlayerId) -> Admit {
        let Some(a) = self.allocations.get(&allocation).filter(|a| a.open) else {
            return Admit::AllocationUnknown;
        };
        let record = a.records.get(&identity).copied().unwrap_or_default();
        if record.refused.is_some() {
            return Admit::IdentityRefused;
        }
        if let Some(retry_after_ms) = self.backoff_left_ms(&record) {
            return Admit::RejoinBackoff { retry_after_ms };
        }
        if a.sim_id != *sim_id {
            return Admit::Incompatible;
        }
        let churned = a.handles_left.is_some_and(|left| left <= 1);
        if !record.holds && (a.holders >= a.capacity || churned) {
            return Admit::SessionFull;
        }
        if record.live == 0 && self.live >= self.max_connections {
            return Admit::ServerFull;
        }
        Admit::Admit
    }

    fn at_response(&self, allocation: AllocationId, identity: PlayerId) -> AdmitResponse {
        let record = self
            .record(&allocation, &identity)
            .copied()
            .unwrap_or_default();
        if record.refused.is_some() || self.backoff_left_ms(&record).is_some() {
            return AdmitResponse::RefusedSince;
        }
        if record.live == 0 && self.live >= self.max_connections {
            return AdmitResponse::Capacity;
        }
        AdmitResponse::Admit
    }

    fn too_slow_retry_after_ms(&self, allocation: AllocationId, identity: PlayerId) -> u32 {
        let n = self
            .record(&allocation, &identity)
            .map_or(0, |r| r.too_slow_closes);
        backoff_ms(n)
    }
}

/// Admission's decisions, by reason (C19 › Signals: "every drop and refusal reason by count").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decisions {
    /// `at_request` admitted.
    pub admitted: u64,
    /// `allocation_unknown`.
    pub allocation_unknown: u64,
    /// `identity_refused`.
    pub identity_refused: u64,
    /// `rejoin_backoff`.
    pub rejoin_backoff: u64,
    /// `incompatible`.
    pub incompatible: u64,
    /// `session_full`.
    pub session_full: u64,
    /// `server_full`.
    pub server_full: u64,
    /// `at_response` admitted.
    pub response_admitted: u64,
    /// `at_response`: `refused_since`.
    pub refused_since: u64,
    /// `at_response`: `capacity`.
    pub capacity: u64,
}

/// One count, bumped through `&self`: a `Cell` of a `Copy` value is never borrowed.
#[derive(Debug, Default)]
struct Count(Cell<u64>);

impl Count {
    fn bump(&self) {
        self.0.set(self.0.get().wrapping_add(1));
    }

    fn get(&self) -> u64 {
        self.0.get()
    }
}

/// C19's [`Admission`]: it owns the registry the shard writes.
#[derive(Debug)]
pub struct ShardAdmission {
    pub(crate) registry: Registry,
    counts: [Count; 10],
}

impl ShardAdmission {
    pub(crate) fn new(registry: Registry) -> Self {
        Self {
            registry,
            counts: Default::default(),
        }
    }

    /// The decisions so far, by reason.
    #[must_use]
    pub fn decisions(&self) -> Decisions {
        let c = |i: usize| self.counts.get(i).map_or(0, Count::get);
        Decisions {
            admitted: c(0),
            allocation_unknown: c(1),
            identity_refused: c(2),
            rejoin_backoff: c(3),
            incompatible: c(4),
            session_full: c(5),
            server_full: c(6),
            response_admitted: c(7),
            refused_since: c(8),
            capacity: c(9),
        }
    }

    fn count(&self, i: usize) {
        if let Some(c) = self.counts.get(i) {
            c.bump();
        }
    }
}

impl Admission for ShardAdmission {
    fn at_request(&self, allocation: AllocationId, sim_id: &[u8; 32], identity: PlayerId) -> Admit {
        let a = self.registry.at_request(allocation, sim_id, identity);
        self.count(match a {
            Admit::Admit => 0,
            Admit::AllocationUnknown => 1,
            Admit::IdentityRefused => 2,
            Admit::RejoinBackoff { .. } => 3,
            Admit::Incompatible => 4,
            Admit::SessionFull => 5,
            Admit::ServerFull => 6,
        });
        a
    }

    fn at_response(&self, allocation: AllocationId, identity: PlayerId) -> AdmitResponse {
        let a = self.registry.at_response(allocation, identity);
        self.count(match a {
            AdmitResponse::Admit => 7,
            AdmitResponse::RefusedSince => 8,
            AdmitResponse::Capacity => 9,
        });
        a
    }

    fn connection_config(&self, allocation: AllocationId) -> Option<ConnectionConfig> {
        self.registry
            .allocations
            .get(&allocation)
            .filter(|a| a.open)
            .map(|a| a.config)
    }

    fn too_slow_retry_after_ms(&self, allocation: AllocationId, identity: PlayerId) -> u32 {
        self.registry.too_slow_retry_after_ms(allocation, identity)
    }
}
