//! One hosted session as the shard drives it (docs/m2/CONTRACTS.md C19 › The shard; C13), and the
//! link a session is handed. Crate-private: [`crate::session::SimHost`] builds these, and nothing
//! outside the crate can name or implement them.

use std::collections::BTreeMap;

use netcore_base::ErrorCode;
use netcore_lockstep::ServerError as LockstepError;
use netcore_lockstep::server::v2::{ServerV2 as LockstepServer, SessionEndReason as LockstepEnd};
use netcore_proto::conn::v2::ServerV2 as Endpoint;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{AllocationId, ModelClose, PlayerId, SharedMessage};
use netcore_proto::{ConnId, LinkStats, MessageLink, Time};
use netcore_replication::ServerError as ReplicationError;
use netcore_replication::server::v2::{ReplicationServerV2, SessionEndReason as ReplicationEnd};
use netcore_sim::{Authoritative, Simulation};

use core::num::NonZeroU64;

use crate::admission::{IdentityRecord, Refusal, ShardAdmission};
use crate::budget::state_copies_wu;
use crate::session::EndReason;

/// What a failed session call ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The peer's message was FATAL: that connection closes `protocol_violation` (`model`).
    Fatal,
    /// The model refused this peer's join, for this reason: that connection closes.
    Refused(JoinRefusal),
    /// The session is broken (the model's code): it ends `internal`.
    Session(u16),
}

/// Why a session's model refused a join (C19 › Signals: every refusal by reason). Each model's
/// non-terminal join errors, classified; the rest of either model's codes are `Other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinRefusal {
    /// The session's slots are all held (`SessionFull`).
    SessionFull,
    /// The peer is already in the session (`AlreadyJoined`).
    AlreadyJoined,
    /// Lockstep's identity table refused it: refused, live elsewhere, or at its cap.
    Identity,
    /// Replication has no player handle left (`HandlesExhausted`).
    HandlesExhausted,
    /// The Welcome could not be sent (`Link`).
    Link,
    /// Any other non-terminal model code.
    Other,
}

/// One session, as the shard drives it (C13 › Inbound; C15v2).
pub trait Hosted {
    fn join(
        &mut self,
        now: Time,
        peer: ConnId,
        identity: PlayerId,
        link: &mut SessionLink<'_>,
    ) -> Result<(), Failure>;
    fn leave(&mut self, now: Time, peer: ConnId) -> Result<(), Failure>;
    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<(), Failure>;
    fn update(&mut self, now: Time, link: &mut SessionLink<'_>) -> Result<(), Failure>;
    fn next_deadline(&self) -> Option<Time>;
    /// The model's polled session end.
    fn ended(&self) -> Option<EndReason>;
    /// The tick, for a diagnostic.
    fn tick(&self) -> Option<u64>;
    /// Whether `identity` holds a slot or handle, live or in grace.
    fn holds(&self, identity: &PlayerId) -> bool;
    /// Replication's handles left before `max_handle()`; `None` for lockstep.
    fn handles_left(&self) -> Option<u64>;
    /// Replication's handles issued over the session (a signal); `None` for lockstep.
    fn handles_issued(&self) -> Option<u64>;
    /// The identity records the model keeps beyond a connection, when it keeps a table the shard
    /// must evict from (C19 › Identity records); `None` for a model that reclaims its own.
    fn identity_records(&self) -> Option<usize>;
    /// Replication's baseline resets under its retained-versions limit (M2WP26); 0 for lockstep.
    fn retained_resets(&self) -> u64;
    /// Replication's snapshot ticks that ended above that limit with no client left to reset; 0 for
    /// lockstep.
    fn retained_over(&self) -> u64;
    /// Evicts `identity`'s record if it is evictable (not live or held, not refused, no backoff or
    /// count); whether it did.
    fn evict_identity(&mut self, identity: &PlayerId) -> bool;
    /// C15v2's commit records since the last call: (peer, input tick, commit tick).
    #[cfg(feature = "test-hooks")]
    fn drain_commit_records(&mut self) -> Vec<(ConnId, u32, u32)>;
}

/// A lockstep join's non-terminal error, as a refusal reason.
pub(crate) const fn lockstep_join_refusal(e: LockstepError) -> JoinRefusal {
    match e {
        LockstepError::SessionFull => JoinRefusal::SessionFull,
        LockstepError::AlreadyJoined => JoinRefusal::AlreadyJoined,
        LockstepError::IdentityRefused
        | LockstepError::IdentityLive
        | LockstepError::IdentityCap => JoinRefusal::Identity,
        LockstepError::Link(_) => JoinRefusal::Link,
        _ => JoinRefusal::Other,
    }
}

/// A replication join's non-terminal error, as a refusal reason.
pub(crate) const fn replication_join_refusal(e: ReplicationError) -> JoinRefusal {
    match e {
        ReplicationError::SessionFull => JoinRefusal::SessionFull,
        ReplicationError::AlreadyJoined => JoinRefusal::AlreadyJoined,
        ReplicationError::HandlesExhausted => JoinRefusal::HandlesExhausted,
        ReplicationError::Link(_) => JoinRefusal::Link,
        _ => JoinRefusal::Other,
    }
}

/// Sorts a received message's error: terminal (`fault` set, or anything but FATAL) ends the session;
/// FATAL is the peer's.
fn sort<E: ErrorCode + Copy>(e: E, terminal: bool) -> Failure {
    if terminal {
        Failure::Session(e.code())
    } else {
        Failure::Fatal
    }
}

pub struct Lockstep<S: Simulation>(pub(crate) LockstepServer<S, ConnId>);

const fn lockstep_time(e: LockstepError) -> bool {
    matches!(e, LockstepError::Backward | LockstepError::TimeOverflow)
}

impl<S: Simulation> Hosted for Lockstep<S> {
    fn join(
        &mut self,
        now: Time,
        peer: ConnId,
        identity: PlayerId,
        link: &mut SessionLink<'_>,
    ) -> Result<(), Failure> {
        self.0
            .join(now, peer, identity, link)
            .map(|_| ())
            .map_err(|e| {
                if self.0.fault().is_some() || lockstep_time(e) {
                    return Failure::Session(e.code());
                }
                Failure::Refused(lockstep_join_refusal(e))
            })
    }

    fn leave(&mut self, now: Time, peer: ConnId) -> Result<(), Failure> {
        match self.0.leave(now, peer) {
            // C13: what a driver sees for a peer the model closed itself.
            Ok(()) | Err(LockstepError::UnknownPeer) => Ok(()),
            Err(e) => Err(Failure::Session(e.code())),
        }
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<(), Failure> {
        self.0.receive(now, peer, msg).map_err(|e| {
            let terminal = self.0.fault().is_some() || !matches!(e, LockstepError::Fatal(_));
            sort(e, terminal)
        })
    }

    fn update(&mut self, now: Time, link: &mut SessionLink<'_>) -> Result<(), Failure> {
        self.0
            .update(now, link)
            .map_err(|e| Failure::Session(e.code()))
    }

    fn next_deadline(&self) -> Option<Time> {
        if self.0.fault().is_some() || self.0.session_end().is_some() {
            return None;
        }
        // A session's clock starts at its first `update` (C15 › Tick schedule): until then it has
        // no deadline of its own, so it is due at once.
        Some(self.0.next_deadline().unwrap_or(Time::ZERO))
    }

    fn ended(&self) -> Option<EndReason> {
        self.0.session_end().map(|e| match e.reason {
            LockstepEnd::SimFault => EndReason::SimFault,
            LockstepEnd::SessionCost => EndReason::SessionCost,
        })
    }

    fn tick(&self) -> Option<u64> {
        self.0.head().map(|t| u64::from(t.get()))
    }

    fn holds(&self, identity: &PlayerId) -> bool {
        self.0.identity(identity).is_some_and(|v| v.slot.is_some())
    }

    fn handles_left(&self) -> Option<u64> {
        None
    }

    fn handles_issued(&self) -> Option<u64> {
        None
    }

    fn identity_records(&self) -> Option<usize> {
        Some(self.0.identity_records())
    }

    fn retained_resets(&self) -> u64 {
        0
    }

    fn retained_over(&self) -> u64 {
        0
    }

    fn evict_identity(&mut self, identity: &PlayerId) -> bool {
        self.0.evict_identity(identity)
    }

    #[cfg(feature = "test-hooks")]
    fn drain_commit_records(&mut self) -> Vec<(ConnId, u32, u32)> {
        self.0
            .drain_commit_records()
            .into_iter()
            .map(|r| (r.peer, r.input_tick.get(), r.commit_tick.get()))
            .collect()
    }
}

pub struct Replication<G: Authoritative>(pub(crate) ReplicationServerV2<G, ConnId>);

const fn replication_time(e: ReplicationError) -> bool {
    matches!(
        e,
        ReplicationError::Backward | ReplicationError::TimeOverflow
    )
}

impl<G: Authoritative> Hosted for Replication<G> {
    fn join(
        &mut self,
        _now: Time,
        peer: ConnId,
        identity: PlayerId,
        link: &mut SessionLink<'_>,
    ) -> Result<(), Failure> {
        self.0.join(peer, identity, link).map(|_| ()).map_err(|e| {
            if self.0.fault().is_some() || replication_time(e) {
                return Failure::Session(e.code());
            }
            Failure::Refused(replication_join_refusal(e))
        })
    }

    fn leave(&mut self, _now: Time, peer: ConnId) -> Result<(), Failure> {
        match self.0.leave(peer) {
            Ok(()) | Err(ReplicationError::UnknownPeer) => Ok(()),
            Err(e) => Err(Failure::Session(e.code())),
        }
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<(), Failure> {
        self.0.receive(now, peer, msg).map_err(|e| {
            let terminal = self.0.fault().is_some() || !matches!(e, ReplicationError::Fatal(_));
            sort(e, terminal)
        })
    }

    fn update(&mut self, now: Time, link: &mut SessionLink<'_>) -> Result<(), Failure> {
        self.0
            .update(now, link)
            .map_err(|e| Failure::Session(e.code()))
    }

    fn next_deadline(&self) -> Option<Time> {
        self.0.next_deadline()
    }

    fn ended(&self) -> Option<EndReason> {
        self.0.session_end().map(|e| match e.reason {
            ReplicationEnd::SimFault => EndReason::SimFault,
            ReplicationEnd::SessionCost => EndReason::SessionCost,
        })
    }

    fn tick(&self) -> Option<u64> {
        self.0.tick().map(|t| u64::from(t.get()))
    }

    fn holds(&self, identity: &PlayerId) -> bool {
        self.0.identity_handle(identity).is_some()
    }

    fn handles_left(&self) -> Option<u64> {
        // The model issues no handle past `max_handle` (`HandlesExhausted`), so this is exact; at
        // the limit none is left, which is what 0 says, not a fallback.
        Some(u64::from(self.0.game().max_handle()).saturating_sub(self.0.handles_issued()))
    }

    fn handles_issued(&self) -> Option<u64> {
        Some(self.0.handles_issued())
    }

    /// Replication reclaims its own: a released player, and a fault window once it can no longer
    /// count (`fault_records`).
    fn identity_records(&self) -> Option<usize> {
        None
    }

    fn retained_resets(&self) -> u64 {
        self.0.session_stats().retained_resets
    }

    fn retained_over(&self) -> u64 {
        self.0.session_stats().retained_over
    }

    fn evict_identity(&mut self, _: &PlayerId) -> bool {
        false
    }

    #[cfg(feature = "test-hooks")]
    fn drain_commit_records(&mut self) -> Vec<(ConnId, u32, u32)> {
        Vec::new()
    }
}

// ------------------------------------------------------------------ the session's link

/// A connection the shard holds, and whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerOf {
    pub(crate) allocation: AllocationId,
    pub(crate) identity: PlayerId,
    /// Joined to its session: its `leave` is owed.
    pub(crate) joined: bool,
    /// Its per-tick meter (C19 › Cost ceilings).
    pub(crate) meter: ClientMeter,
}

/// One client's meter: work charged in the current tick of its session's rate (budgets.md §3.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientMeter {
    window: u64,
    spent: u64,
}

impl ClientMeter {
    /// What the current tick has charged.
    #[cfg(test)]
    pub(crate) const fn spent(&self) -> u64 {
        self.spent
    }

    /// Charges `wu` in the tick holding `now`, whose period is `tick_us`; whether the tick is now
    /// over `budget`. A charge past `u64` is past any budget.
    pub(crate) fn charge(&mut self, now: Time, tick_us: NonZeroU64, wu: u64, budget: u64) -> bool {
        // Division by a non-zero divisor: it cannot fail or overflow.
        let window = now.as_micros() / tick_us;
        if window != self.window {
            self.window = window;
            self.spent = 0;
        }
        match self.spent.checked_add(wu) {
            Some(s) => {
                self.spent = s;
                s > budget
            }
            None => true,
        }
    }
}

/// What a session's link charges a client's meter against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Costs {
    /// The per-client budget per tick (`budget::client_budget_wu`).
    pub(crate) budget_wu: u64,
    /// The session's tick period.
    pub(crate) tick_us: NonZeroU64,
}

/// The [`MessageLink`] a session is handed: the endpoint, narrowed to the session's own peers.
pub struct SessionLink<'a> {
    pub(crate) endpoint: &'a mut Endpoint<ShardAdmission>,
    pub(crate) allocation: AllocationId,
    pub(crate) peers: &'a mut BTreeMap<ConnId, PeerOf>,
    pub(crate) now: Time,
    /// Calls naming a peer of another session, refused (`cross_session`).
    pub(crate) crossed: u64,
    pub(crate) costs: Costs,
    /// Clients whose tick went over their budget: the shard closes them `client_cost` after the call.
    pub(crate) over: &'a mut Vec<ConnId>,
}

impl SessionLink<'_> {
    fn own(&mut self, peer: ConnId) -> Option<PlayerId> {
        match self.peers.get(&peer) {
            Some(p) if p.allocation == self.allocation => Some(p.identity),
            _ => {
                self.crossed = self.crossed.wrapping_add(1);
                None
            }
        }
    }

    /// Charges an accepted send's work to the peer's meter (C19 › Cost ceilings).
    fn charge(&mut self, peer: ConnId, wu: u64) {
        let (now, costs) = (self.now, self.costs);
        if let Some(p) = self.peers.get_mut(&peer)
            && p.meter.charge(now, costs.tick_us, wu, costs.budget_wu)
            && !self.over.contains(&peer)
        {
            self.over.push(peer);
        }
    }

    fn own_ref(&self, peer: ConnId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| p.allocation == self.allocation)
    }

    /// Applies a model's close to the identity's record: a `too_slow` close's count and backoff
    /// (undone if the close is refused, since it never happened), and a refusal (held whatever
    /// the close's outcome: the model has judged the identity).
    fn note_close(&mut self, identity: PlayerId, reason: ModelClose) -> Option<IdentityRecord> {
        let now = self.now;
        let record = self
            .endpoint
            .admission_mut()
            .registry
            .allocations
            .get_mut(&self.allocation)?
            .records
            .entry(identity)
            .or_default();
        let before = *record;
        match reason {
            ModelClose::TooSlow => record.note_too_slow(now),
            ModelClose::Nondeterminism => record.refused = Some(Refusal::Nondeterminism),
            ModelClose::SimCulprit => record.refused = Some(Refusal::SimCulprit),
            _ => {}
        }
        Some(before)
    }

    fn undo_close(&mut self, identity: PlayerId, before: IdentityRecord) {
        if let Some(record) = self
            .endpoint
            .admission_mut()
            .registry
            .allocations
            .get_mut(&self.allocation)
            .and_then(|a| a.records.get_mut(&identity))
        {
            record.too_slow_closes = before.too_slow_closes;
            record.backoff = before.backoff;
        }
    }
}

impl MessageLink for SessionLink<'_> {
    type Peer = ConnId;

    fn send(
        &mut self,
        peer: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        self.own(peer).ok_or(SendError::UnknownConnection)?;
        let sent = self.endpoint.send(peer, reliability, msg)?;
        // Its encode, one pass over its bytes; the seal is charged as each datagram goes.
        self.charge(peer, msg.len() as u64);
        Ok(sent)
    }

    fn stats(&self, peer: ConnId) -> Option<LinkStats> {
        if !self.own_ref(peer) {
            return None;
        }
        MessageLink::stats(&*self.endpoint, peer)
    }

    fn unreliable_queued(&self, peer: ConnId) -> bool {
        self.own_ref(peer) && self.endpoint.unreliable_queued(peer)
    }

    fn close(&mut self, peer: ConnId, reason: ModelClose) -> Result<(), SendError> {
        let identity = self.own(peer).ok_or(SendError::UnknownConnection)?;
        let before = self.note_close(identity, reason);
        let out = MessageLink::close(&mut *self.endpoint, peer, reason);
        if out.is_err()
            && let Some(before) = before
        {
            self.undo_close(identity, before);
        }
        out
    }

    fn send_shared(
        &mut self,
        peer: ConnId,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        self.own(peer).ok_or(SendError::UnknownConnection)?;
        let sent = self.endpoint.send_shared(peer, prefix, body)?;
        // A State's two copies (budgets.md §3.2): into the message and into the reliable queue.
        self.charge(peer, state_copies_wu(prefix.len().wrapping_add(body.len())));
        Ok(sent)
    }
}
