//! The local allocation agent and M2's token issuer (docs/m2/CONTRACTS.md C19 › Allocations; the
//! M3 backend replaces it).
//!
//! - **`allocate`** draws an [`AllocationId`] and has the shard host the session (the shard sizes,
//!   reserves and builds it); **`release`** ends it.
//! - **`issue`** is C4v2's `issue_v2` under two limits:
//!   - R13's issuance limit over a **sliding window** of `maxTtl` + `TOKEN_SKEW` + the maximum
//!     blob lifetime (10 s; H.6): at most 4 tokens per (allocation, identity) in any such window
//!     (finding Q), so one identity holds at most 4 consumed used-token entries at a time;
//!   - the issuance bound of C19 › Identity records: at most `max_identities` distinct identities
//!     per allocation over the session, after which it issues to no new identity.
//! - **The agent's timer** ([`AllocAgent::on_timer`], one composition every driver runs: the
//!   runtime's core, DST and the tests' rig; review CC10): at [`AllocAgent::epoch_end`] it rotates
//!   (M2-E1), a refused rotation counted and tried again at the next timer; the shard takes the
//!   agent's keys whenever the `keyId` changed since its last delivery (`Shard::accept_keys`); the
//!   shard's lost allocations past the token lifetime are released (`expire_lost`); and records of
//!   sessions the shard ended itself are dropped (`reap`).
//! - **One agent, every core** (review SE3, PE1; fix round 1, D). Each allocation's record names
//!   the shard that hosts it ([`ShardId`]). `issue`, `release`, `record_lost`, `heartbeat` and
//!   `expire_lost` act only through that shard: another core's is refused
//!   [`AllocationError::WrongShard`] and changes nothing. A record is removed only once its shard
//!   has ended the session: after `unhost` succeeds, or, for a session the shard ended itself (its
//!   join deadline, a fault, a panic, `session_cost`), by [`AllocAgent::reap`] on the shard's
//!   timer; and every record of a shard whose core has stopped, by [`AllocAgent::retire_shard`]
//!   (the runtime's `run` calls it as it returns; review DG-1). So the map holds no allocation that
//!   no running shard hosts.

use core::fmt;
use core::mem::size_of;
use std::collections::{BTreeMap, VecDeque};

use netcore_base::ErrorCode;
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::token::TOKEN_SKEW_MS;
use netcore_proto::token::v2::{
    ClientTokenEntryV2, EpochIssuer, IssueErrorV2, IssueParamsV2, issue_v2,
};
use netcore_proto::wire::v2::Suite;
use netcore_proto::{Entropy, Time, UnixMs};
use netcore_sim::SimId;

use crate::session::SessionParams;
use crate::shard::{Shard, ShardError, ShardId};

/// R13's limit: tokens per (allocation, identity) in any window.
pub const TOKENS_PER_WINDOW: usize = 4;
/// H.6's longest blob lifetime, the window's last term.
pub const MAX_BLOB_LIFETIME_MS: u64 = 10_000;
/// C19's default `max_identities`: 16 × slots.
pub const IDENTITIES_PER_SLOT: u32 = 16;

/// An allocation the shard or the agent refuses, or a token the agent will not issue (C19; codes
/// `0x4500..=0x45FF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationError {
    /// Its memory reservation does not fit the shard's budget.
    OverBudget,
    /// Its CPU reservation does not fit the core's budget less the margin.
    OverCoreBudget,
    /// Its state is above the whole-state limit, with a codec that cannot slice.
    StateNeedsSlicing,
    /// The slice the shard would pass is below the codec's minimum.
    SliceTooSmall,
    /// The fold's ticks exceed the hash interval.
    SlicesExceedHashInterval,
    /// The shard hosts no such sim.
    UnknownSim,
    /// A session parameter outside its domain, or of the other model.
    Config,
    /// The sim's `simId` is `SimId::UNBOUND` (M2-E20): it would void X4's binding.
    UnboundSimId,
    /// No such allocation is hosted.
    UnknownAllocation,
    /// The drawn id is already hosted.
    AllocationExists,
    /// A fifth token for the (allocation, identity) inside R13's window (finding Q).
    IssueLimit,
    /// A new identity past the allocation's `max_identities` (C19 › Identity records).
    IdentitiesExhausted,
    /// `issue_v2`'s refusal.
    Issue(IssueErrorV2),
    /// The entropy source refused the id's draw.
    Entropy,
    /// The shard passed does not host the allocation: another core's (fix round 1, D). Nothing
    /// changes.
    WrongShard,
    /// The sim or game panicked while its session was sized or built (fix round 1, F): the
    /// allocation is refused, counted `allocations_panicked`, and nothing is reserved.
    SimPanicked,
    /// A `now` behind the shard's clock at an allocation or a release (fix round 1, F): nothing
    /// changes.
    Backward,
}

impl ErrorCode for AllocationError {
    fn code(&self) -> u16 {
        match self {
            Self::OverBudget => 0x4500,
            Self::OverCoreBudget => 0x4501,
            Self::StateNeedsSlicing => 0x4502,
            Self::SliceTooSmall => 0x4503,
            Self::SlicesExceedHashInterval => 0x4504,
            Self::UnknownSim => 0x4505,
            Self::Config => 0x4506,
            Self::UnboundSimId => 0x4507,
            Self::UnknownAllocation => 0x4508,
            Self::AllocationExists => 0x4509,
            Self::IssueLimit => 0x450A,
            Self::IdentitiesExhausted => 0x450B,
            Self::Issue(_) => 0x450C,
            Self::Entropy => 0x450D,
            Self::WrongShard => 0x450E,
            Self::SimPanicked => 0x450F,
            Self::Backward => 0x4510,
        }
    }
}

impl fmt::Display for AllocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the allocation does not fit the memory budget",
            Self::OverCoreBudget => "the allocation does not fit the core budget",
            Self::StateNeedsSlicing => "the sim's state needs slicing",
            Self::SliceTooSmall => "the per-tick slice is too small for the codec",
            Self::SlicesExceedHashInterval => "the fold exceeds the hash interval",
            Self::UnknownSim => "unknown sim",
            Self::Config => "a session parameter is outside its domain",
            Self::UnboundSimId => "the sim's simId is unbound",
            Self::UnknownAllocation => "no such allocation is hosted",
            Self::AllocationExists => "the allocation id is already hosted",
            Self::IssueLimit => "a fifth token for the identity inside the issuance window",
            Self::IdentitiesExhausted => "the allocation issues to no new identity",
            Self::Issue(_) => "the issuer refused the token",
            Self::Entropy => "the entropy source refused a draw",
            Self::WrongShard => "the allocation is hosted by another shard",
            Self::SimPanicked => "the sim panicked while its session was sized or built",
            Self::Backward => "the time is behind the shard's clock",
        })
    }
}

impl std::error::Error for AllocationError {}

/// An allocation request (C19 › Allocations): the sim by its `simId`, and the session's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationRequest {
    /// The sim, by its `simId`, from the shard's catalogue.
    pub sim_id: SimId,
    /// The model's parameters.
    pub params: SessionParams,
}

/// One allocation's issuance state.
#[derive(Debug)]
struct Issued {
    /// The shard hosting it.
    shard: ShardId,
    /// When the registry recorded the session lost (SPEC §4.7), until a heartbeat restores it.
    lost_since: Option<UnixMs>,
    sim_id: [u8; 32],
    max_identities: u32,
    /// Per identity, its newest issue times, at most [`TOKENS_PER_WINDOW`].
    identities: BTreeMap<PlayerId, VecDeque<UnixMs>>,
}

/// What the agent did beyond its calls' answers, each modulo 2⁶⁴ (fix round 1, D).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgentCounts {
    /// Allocations released by `expire_lost`, SPEC §4.7's third case.
    pub expired: u64,
    /// Records removed because their shard had ended the session itself.
    pub reaped: u64,
    /// Calls refused [`AllocationError::WrongShard`].
    pub wrong_shard: u64,
    /// Rotations the timer found due and the entropy source refused: nothing changed, and the next
    /// timer tries again (fix round 1, F).
    pub rotation_refused: u64,
    /// Records removed because their shard's core stopped ([`AllocAgent::retire_shard`]; review DG-1).
    pub retired: u64,
}

/// What one run of [`AllocAgent::on_timer`] did on one shard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgentTick {
    /// The epoch key rotated.
    pub rotated: bool,
    /// A rotation was due and refused: its error. Nothing changed; counted `rotation_refused`.
    pub rotation_refused: Option<AllocationError>,
    /// The shard's store took the agent's keys.
    pub delivered: bool,
    /// Lost allocations released (SPEC §4.7's third case).
    pub expired: usize,
    /// Records of sessions the shard ended itself, dropped.
    pub reaped: usize,
}

/// The local allocation agent (C19).
#[derive(Debug)]
pub struct AllocAgent {
    issuer: EpochIssuer,
    max_ttl_ms: u32,
    window_ms: u64,
    allocations: BTreeMap<AllocationId, Issued>,
    counts: AgentCounts,
}

impl AllocAgent {
    /// An agent issuing under `issuer`. R13's window and the lost allocation's expiry take the issuer's
    /// own `maxTtl` (review PC4, CC4): no token it signs outlives the window.
    ///
    /// # Errors
    /// [`AllocationError::Config`] if the window overflows.
    pub fn new(issuer: EpochIssuer) -> Result<Self, AllocationError> {
        let max_ttl_ms = issuer.max_ttl_ms();
        let window_ms = u64::from(max_ttl_ms)
            .checked_add(u64::from(TOKEN_SKEW_MS))
            .and_then(|n| n.checked_add(MAX_BLOB_LIFETIME_MS))
            .ok_or(AllocationError::Config)?;
        Ok(Self {
            issuer,
            max_ttl_ms,
            window_ms,
            allocations: BTreeMap::new(),
            counts: AgentCounts::default(),
        })
    }

    /// The issuer's `maxTtl`, in ms: what a shard's listener must accept tokens under.
    #[must_use]
    pub const fn max_ttl_ms(&self) -> u32 {
        self.max_ttl_ms
    }

    /// R13's sliding window, in ms: `maxTtl` + `TOKEN_SKEW` + the maximum blob lifetime.
    #[must_use]
    pub const fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// The issuer's current `keyId`.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.issuer.key_id()
    }

    /// When the current epoch ends: the agent's timer deadline (M2-E1).
    #[must_use]
    pub const fn epoch_end(&self) -> UnixMs {
        self.issuer.epoch_end()
    }

    /// The agent's counts.
    #[must_use]
    pub const fn counts(&self) -> AgentCounts {
        self.counts
    }

    /// The record of `allocation` if `shard` hosts it; else [`AllocationError::UnknownAllocation`],
    /// or [`AllocationError::WrongShard`], counted.
    fn record_on(
        &mut self,
        shard: ShardId,
        allocation: &AllocationId,
    ) -> Result<&mut Issued, AllocationError> {
        let a = self
            .allocations
            .get_mut(allocation)
            .ok_or(AllocationError::UnknownAllocation)?;
        if a.shard != shard {
            self.counts.wrong_shard = self.counts.wrong_shard.wrapping_add(1);
            return Err(AllocationError::WrongShard);
        }
        Ok(a)
    }

    /// The agent's timer for `shard` (M2-E1; SPEC §4.7; fix round 1, D, E, F): the one composition
    /// the runtime's core, DST and the tests' rig all run.
    /// - At [`AllocAgent::epoch_end`] the epoch key rotates; a refused rotation (its entropy draw) is
    ///   counted and changes nothing, so the next timer tries again.
    /// - The shard's store takes the agent's keys when its `keyId` changed (`Shard::accept_keys`).
    /// - The shard's allocations recorded lost for the token lifetime are released (`expire_lost`).
    /// - Records of sessions the shard ended itself are dropped (`reap`).
    ///
    /// # Errors
    /// [`ShardError::KeyDelivery`], and [`ShardError::Backward`] for a `now` behind the shard's
    /// clock (`expire_lost`'s only refusal), before anything is released.
    pub fn on_timer<E: Entropy + ?Sized>(
        &mut self,
        shard: &mut Shard,
        now: Time,
        unix: UnixMs,
        entropy: &mut E,
    ) -> Result<AgentTick, ShardError> {
        let mut tick = AgentTick::default();
        if unix >= self.epoch_end() {
            let before = self.key_id();
            match self.handle_timeout(unix, entropy) {
                Ok(()) => tick.rotated = self.key_id() != before,
                Err(e) => {
                    self.counts.rotation_refused = self.counts.rotation_refused.wrapping_add(1);
                    tick.rotation_refused = Some(e);
                }
            }
        }
        tick.delivered = shard.accept_keys(self)?;
        tick.expired = self
            .expire_lost(shard, now, unix)
            .map_err(|_| ShardError::Backward)?;
        tick.reaped = self.reap(shard);
        Ok(tick)
    }

    pub(crate) const fn issuer(&self) -> &EpochIssuer {
        &self.issuer
    }

    /// R13's window set by a test: the control that shortens it to R13's original `maxTtl` +
    /// `TOKEN_SKEW` (finding Q's defect) must let one identity hold more than 4 consumed entries.
    #[cfg(test)]
    pub(crate) const fn set_window_for_test(&mut self, window_ms: u64) {
        self.window_ms = window_ms;
    }

    /// The issuer itself, so a test can seal a token the agent would refuse (a foreign `simId`).
    #[cfg(test)]
    pub(crate) const fn issuer_mut(&mut self) -> &mut EpochIssuer {
        &mut self.issuer
    }

    /// The agent's timer (M2-E1): rotates the epoch key once it is due, erasing the old one. An
    /// agent that issues nothing still rotates here.
    ///
    /// # Errors
    /// [`AllocationError::Issue`] with the rotation's refusal; nothing changes.
    pub fn handle_timeout<E: Entropy + ?Sized>(
        &mut self,
        unix: UnixMs,
        entropy: &mut E,
    ) -> Result<(), AllocationError> {
        self.issuer
            .rotate_if_due(unix, entropy)
            .map_err(AllocationError::Issue)
    }

    /// Hosts a session on `shard` and records it for issuance (C19 › Allocations).
    ///
    /// # Errors
    /// [`AllocationError::UnboundSimId`] for `SimId::UNBOUND` (M2-E20), [`AllocationError::Entropy`],
    /// [`AllocationError::AllocationExists`], [`AllocationError::Backward`] for a `now` behind the
    /// shard's clock, [`AllocationError::SimPanicked`], and the shard's refusals (`UnknownSim`, `Config`,
    /// `OverBudget`, the lockstep state refusals).
    pub fn allocate<E: Entropy + ?Sized>(
        &mut self,
        shard: &mut Shard,
        now: Time,
        request: &AllocationRequest,
        entropy: &mut E,
    ) -> Result<AllocationId, AllocationError> {
        if !request.sim_id.is_bound() {
            return Err(AllocationError::UnboundSimId);
        }
        let mut id = [0_u8; 16];
        entropy
            .fill(&mut id)
            .map_err(|_| AllocationError::Entropy)?;
        let allocation = AllocationId(id);
        if self.allocations.contains_key(&allocation) {
            return Err(AllocationError::AllocationExists);
        }
        let sizing = shard.host(now, allocation, request.sim_id, &request.params)?;
        self.allocations.insert(
            allocation,
            Issued {
                shard: shard.id(),
                lost_since: None,
                sim_id: request.sim_id.0,
                max_identities: sizing.max_identities,
                identities: BTreeMap::new(),
            },
        );
        Ok(allocation)
    }

    /// Ends the allocation's session on `shard`, its host: every client closes `closed`, and its
    /// reservations are released. The record is removed only once the shard has ended the session.
    ///
    /// # Errors
    /// [`AllocationError::UnknownAllocation`]; [`AllocationError::WrongShard`];
    /// [`AllocationError::Backward`] for a `now` behind the shard's clock, which changes nothing. A session the shard had already ended itself is
    /// `UnknownAllocation`, and its record goes.
    pub fn release(
        &mut self,
        shard: &mut Shard,
        now: Time,
        allocation: AllocationId,
    ) -> Result<(), AllocationError> {
        self.record_on(shard.id(), &allocation)?;
        let out = shard.unhost(now, allocation);
        if out.is_ok() || out == Err(AllocationError::UnknownAllocation) {
            self.allocations.remove(&allocation);
        }
        out
    }

    /// Issues one token for `identity` in `allocation`, expiring at `expires_at` (Unix seconds),
    /// under R13's sliding window and the `max_identities` bound, through `shard`, its host. An
    /// allocation its shard no longer hosts (its session ended) is forgotten here.
    ///
    /// # Errors
    /// [`AllocationError::UnknownAllocation`], [`AllocationError::WrongShard`],
    /// [`AllocationError::IdentitiesExhausted`], [`AllocationError::IssueLimit`], and `issue_v2`'s
    /// as [`AllocationError::Issue`]. A refusal records nothing.
    #[allow(
        clippy::too_many_arguments,
        reason = "issue_v2's parameters plus the agent's own: grouping them would only rename them"
    )]
    pub fn issue<E: Entropy + ?Sized>(
        &mut self,
        shard: &Shard,
        allocation: AllocationId,
        identity: PlayerId,
        user_data: &[u8],
        expires_at: u32,
        unix: UnixMs,
        entropy: &mut E,
    ) -> Result<Box<ClientTokenEntryV2>, AllocationError> {
        self.record_on(shard.id(), &allocation)?;
        if !shard.hosts(allocation) {
            self.allocations.remove(&allocation);
            self.counts.reaped = self.counts.reaped.wrapping_add(1);
            return Err(AllocationError::UnknownAllocation);
        }
        let window_ms = self.window_ms;
        let issued = self
            .allocations
            .get_mut(&allocation)
            .ok_or(AllocationError::UnknownAllocation)?;
        let known = issued.identities.contains_key(&identity);
        if !known && issued.identities.len() >= usize_of(issued.max_identities) {
            return Err(AllocationError::IdentitiesExhausted);
        }
        let recent = issued.identities.get(&identity).map_or(0, |times| {
            times
                .iter()
                .filter(|t| within(**t, unix, window_ms))
                .count()
        });
        if recent >= TOKENS_PER_WINDOW {
            return Err(AllocationError::IssueLimit);
        }
        let entry = issue_v2(
            &mut self.issuer,
            &IssueParamsV2 {
                suite: Suite::NoExchange,
                addr_set: shard.addr_set(),
                allocation,
                player: identity,
                sim_id: &issued.sim_id,
                user_data,
                expires_at,
            },
            unix,
            entropy,
        )
        .map_err(AllocationError::Issue)?;
        let times = issued.identities.entry(identity).or_default();
        times.retain(|t| within(*t, unix, window_ms));
        times.push_back(unix);
        Ok(entry)
    }

    /// The registry records `allocation`'s session lost at `unix` (SPEC §4.7; in M2 the local agent is
    /// the registry). Its reservation is released once the maximum token lifetime has passed, unless a
    /// heartbeat restores it first.
    ///
    /// # Errors
    /// [`AllocationError::UnknownAllocation`], [`AllocationError::WrongShard`].
    pub fn record_lost(
        &mut self,
        shard: &Shard,
        allocation: AllocationId,
        unix: UnixMs,
    ) -> Result<(), AllocationError> {
        self.record_on(shard.id(), &allocation)?
            .lost_since
            .get_or_insert(unix);
        Ok(())
    }

    /// A heartbeat from the session's server: a session recorded lost is restored.
    ///
    /// # Errors
    /// [`AllocationError::UnknownAllocation`], [`AllocationError::WrongShard`].
    pub fn heartbeat(
        &mut self,
        shard: &Shard,
        allocation: AllocationId,
    ) -> Result<(), AllocationError> {
        self.record_on(shard.id(), &allocation)?.lost_since = None;
        Ok(())
    }

    /// Releases every allocation `shard` hosts that was recorded lost for the maximum token lifetime
    /// with no heartbeat since (SPEC §4.7's third case): its session ends and its reservations are
    /// released. Another shard's allocations are left alone. How many, counted `expired`.
    ///
    /// # Errors
    /// [`AllocationError::Backward`], its only refusal (a `now` behind the shard's clock), met at
    /// the first release, so nothing is released and the records stay for the next sweep.
    pub fn expire_lost(
        &mut self,
        shard: &mut Shard,
        now: Time,
        unix: UnixMs,
    ) -> Result<usize, AllocationError> {
        let ttl = self.max_ttl_ms;
        let on = shard.id();
        let expired: Vec<AllocationId> = self
            .allocations
            .iter()
            .filter(|(_, a)| {
                a.shard == on
                    && a.lost_since.is_some_and(|t| {
                        unix.as_millis()
                            .checked_sub(t.as_millis())
                            .is_some_and(|age| age >= u64::from(ttl))
                    })
            })
            .map(|(id, _)| *id)
            .collect();
        let mut n = 0_usize;
        for id in expired {
            match self.release(shard, now, id) {
                Ok(()) => {
                    n = n.wrapping_add(1);
                    self.counts.expired = self.counts.expired.wrapping_add(1);
                }
                // The shard had ended it itself: its record went with the refusal.
                Err(AllocationError::UnknownAllocation) => {
                    self.counts.reaped = self.counts.reaped.wrapping_add(1);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    /// Removes the record of every allocation of `shard` whose session the shard has ended itself
    /// (its join deadline, a fault, a panic, `session_cost`), so the agent keeps nothing outside a
    /// reservation (review SC6, PC7, CC6). How many, counted `reaped`.
    pub fn reap(&mut self, shard: &Shard) -> usize {
        let on = shard.id();
        let before = self.allocations.len();
        self.allocations
            .retain(|id, a| a.shard != on || shard.hosts(*id));
        let n = before.wrapping_sub(self.allocations.len());
        self.counts.reaped = self.counts.reaped.wrapping_add(n as u64);
        n
    }

    /// Removes every record of `shard`, whose core has stopped (review DG-1): no shard can reap,
    /// expire or release them any more, and the reservation that counted them was that shard's. A
    /// core that starts again has a new [`ShardId`]. How many, counted `retired`.
    pub fn retire_shard(&mut self, shard: ShardId) -> usize {
        let before = self.allocations.len();
        self.allocations.retain(|_, a| a.shard != shard);
        let n = before.wrapping_sub(self.allocations.len());
        self.counts.retired = self.counts.retired.wrapping_add(n as u64);
        n
    }

    /// Distinct identities issued to in `allocation` over its session.
    #[must_use]
    pub fn identities_issued(&self, allocation: &AllocationId) -> Option<usize> {
        self.allocations.get(allocation).map(|a| a.identities.len())
    }
}

/// One identity's issuance window's buffer: at most [`TOKENS_PER_WINDOW`] times, rounded to the
/// allocator's 16 B classes (C19's shard share).
pub(crate) const fn window_bytes() -> u64 {
    TOKENS_PER_WINDOW
        .wrapping_mul(size_of::<UnixMs>())
        .next_multiple_of(16) as u64
}

/// One allocation's entry in the agent's map, at a B-tree's worst fill.
pub(crate) fn issued_bytes() -> u64 {
    netcore_proto::conn::v2::map_share_bytes(size_of::<(AllocationId, Issued)>())
}

/// Whether an issue at `at` is inside the window ending at `now`: `now − at < window`. An issue
/// stamped after `now` (an earlier caller's later clock) counts.
fn within(at: UnixMs, now: UnixMs, window_ms: u64) -> bool {
    now.as_millis()
        .checked_sub(at.as_millis())
        .is_none_or(|age| age < window_ms)
}

/// A `u32` count as `usize`: every target this crate builds for has at least 32-bit `usize`.
const fn usize_of(n: u32) -> usize {
    n as usize
}
