//! The v2 server endpoint, sealed profile (PROTOCOL v2 H.6–H.9, P.7; C7v2): the stateless challenge,
//! the used-token record, admission, supersede, key update, migration, the budgets and the typed
//! closes.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use super::super::{InactivityTimeout, Reliability, SendError, Sent, millis_to_micros};
use super::drops::{DropReasonV2, DropsV2};
use super::policy::{
    Admission, AdmitResponse, Bucket, BucketRate, ConnectionConfig, CookieMode,
    HierarchicalLimiter, INBOUND_MIN_CHARGE, LimiterCharge, LocalPolicyV2, open_work_units,
};
use super::sealed::{ConnScheduler, OpenDrop, SealedState};
use super::{
    CloseOrigin, CloseReasonV2, ConfigErrorV2, DispositionV2, RecvMetaV2, ServerClose, TransmitV2,
};
use crate::conn::ConnError;
use crate::keys::{
    BlobKeys, ChallengeDraw, CookieCheck, CookieKeys, EpochKeys, IntegrityCounter,
    KeyUpdateThreshold, ScheduleInput, agree, derive_attempt_secrets, derive_refuse_key,
    draw_refuse_random, packet_key, public_share, transcript_hash,
};
use crate::link::{AllocationId, PlayerId, SharedMessage};
use crate::reliable::v2::{
    ConfigV2, EndpointV2, PathFrame, PollErrorV2, PollLimits, ReceivedV2, RxCtx, RxOutcomeV2,
    SEALED_OVERHEAD_V2, StatsV2, WriteErrorV2,
};
use crate::reliable::{self, DeliveryKind, FlushConfig};
use crate::token::v2::{
    TokenErrorV2, TokenScratchV2, TokenV2Private, check_token_time, open_token_v2,
};
use crate::wire::MAX_DATAGRAM;
use crate::wire::v2::{
    Addr, AddrSet, BlobFields, BlobScratch, ChallengeFields, ChallengeResponse, Cid,
    CloseReason as WireClose, ConnectRequestV2, CookieReply, DecodedClose, ExhaustedWhich,
    MAX_BLOB, MIN_SEALED_SHORT, PATH_DATA_LEN, PacketTypeV2, Profile, RefuseFields, RefuseReason,
    Role, SHARE_LEN, SHORT_HEADER_LEN, ShortKind, Suite, WireError, decode_disconnect,
    encode_disconnect, open_blob, read_short_header, seal_blob,
};
use crate::{ConnId, Counter, Entropy, MonotonicGuard, SendBudget, Time, TimeError, UnixMs};

/// 3× budget (H.9): the challenge's size, `MAX_DATAGRAM`.
const PATH_FRAME_BYTES: u64 = 1200;
const PATH_MULTIPLIER: u64 = 3;
/// The smallest Data datagram: a sealed header and an empty reliability header.
const MIN_DATA_DATAGRAM: u64 = SEALED_OVERHEAD_V2 + 6;
const DISCONNECT_COPIES: u8 = 3;
/// A Disconnect datagram's largest size: 11 + 6 + 16.
const MAX_DISCONNECT_DATAGRAM: usize = 33;
/// Disconnect copies waiting to go, past which they are dropped and counted.
const DISCONNECT_BACKLOG: usize = 3 * 4096;
const IDENTITY_TOKEN_CAP: usize = 4;
const OUTSTANDING_CHALLENGES: usize = 8;
const HOUSEKEEPING_US: u64 = 1_000_000;

/// A server's configuration.
#[derive(Clone, Debug)]
pub struct ServerConfigV2 {
    /// The `protocolId`: wire version 2.
    pub protocol_id: u32,
    /// This listener's address set (C18: one per core).
    pub addr_set: AddrSet,
    /// `maxTtl`.
    pub max_ttl_ms: u32,
    /// S8's timeout.
    pub inactivity: InactivityTimeout,
    /// The flush interval.
    pub flush: FlushConfig,
    /// The local policy.
    pub policy: LocalPolicyV2,
    /// The CID's high 8 routing bits (handshake.md §2.6).
    pub core_index: u8,
    /// The key-update threshold: the protocol's unless a test hook sets one.
    pub key_update: KeyUpdateThreshold,
}

/// What a received datagram did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandledV2 {
    /// Its disposition.
    pub disposition: DispositionV2,
    /// A Challenge, CookieReply or Refuse sealed into `out`.
    pub reply: Option<TransmitV2>,
}

/// An event (C7v2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEventV2 {
    /// A connection exists. A superseded connection's `Closed` is queued first.
    Connected {
        /// The handle.
        conn: ConnId,
        /// The token's allocation.
        allocation: AllocationId,
        /// The token's identity.
        player: PlayerId,
        /// The token's userData.
        user_data: Vec<u8>,
    },
    /// A connection is gone.
    Closed {
        /// The handle.
        conn: ConnId,
        /// Why.
        reason: CloseReasonV2,
        /// Who decided.
        origin: CloseOrigin,
        /// Its counters as they stood when it closed: the last reading of a connection `stats` no
        /// longer answers for (M2-WP19: C19's breaker signals only grow). Local, never on the wire.
        stats: Box<StatsV2>,
    },
}

type TokenKey = (u32, [u8; 12]);
type IdentityKey = (AllocationId, PlayerId);

#[derive(Clone, Debug)]
struct TokenEntry {
    source: Addr,
    consumed: bool,
    challenges: u32,
    last_challenge: Time,
    expires_at: u32,
    identity: IdentityKey,
}

/// The bytes of the challenges sent to a path. Its `Debug` never prints them: they prove a path, and
/// are sealed on the wire (v1's review S1).
#[derive(Clone, Copy)]
struct Outstanding([Option<[u8; PATH_DATA_LEN]>; OUTSTANDING_CHALLENGES]);

impl core::fmt::Debug for Outstanding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Outstanding(..)")
    }
}

#[derive(Clone, Copy, Debug)]
struct Unvalidated {
    received: u64,
    sent: u64,
    largest: u64,
    challenge_sent: bool,
    outstanding: Outstanding,
    outstanding_next: usize,
    next_challenge: Option<Time>,
    started: Time,
    /// The owed deadline `path_budget` last counted: each counts once.
    counted_deadline: Option<Time>,
}

#[derive(Clone, Copy, Debug)]
struct TransferBucket {
    bucket: Bucket,
    rate: BucketRate,
}

#[derive(Debug)]
struct Conn {
    id: ConnId,
    identity: IdentityKey,
    state: SealedState,
    endpoint: EndpointV2<ConnScheduler>,
    verify: Bucket,
    verify_rate: BucketRate,
    inbound: Bucket,
    inbound_rate: BucketRate,
    has_transfer: bool,
    last_receive: Time,
    path: Addr,
    local: Option<Addr>,
    unvalidated: Option<Unvalidated>,
    last_validated: Addr,
    /// The local address the last validated path's newest packet arrived at.
    last_validated_local: Option<Addr>,
    last_validated_receive: Time,
}

#[derive(Clone, Copy, Debug)]
struct PendingDatagram {
    destination: Addr,
    source: Option<Addr>,
    len: usize,
    bytes: [u8; MAX_DISCONNECT_DATAGRAM],
}

enum VerifyCharge {
    None,
    Conn(u64),
    Pool(u64),
    Limiter(LimiterCharge),
}

/// A deliberate defect, for the positive controls (test only).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServerMutation {
    None,
    /// C-E21's refund: any authenticated datagram returns its charge.
    RefundEveryAuthenticated,
    /// No datagram ever returns its charge.
    NeverRefund,
    /// H.9's caps removed.
    NoPathCaps,
    /// A connection never marks its token consumed.
    NoConsumedFlag,
    /// No CID level before the source's prefixes.
    NoCidLevel,
    /// The inbound budget charged before the AEAD (the draft's defect).
    InboundBeforeOpen,
    /// A superseded connection's `Closed` queued after its successor's `Connected`.
    ClosedAfterConnected,
    /// H.7 step 11 skipped: a server answering a token for another address set (T6).
    NoAddressCheck,
    /// `poll_timeout` keeps a capped connection's endpoint deadline (finding G).
    CappedPathDeadline,
    /// Step 15 reads entries past retention by scanning the whole record, not the expiry index
    /// (review C-new-3's cost, before the index).
    FullScanDead,
}

/// The v2 server endpoint of one core-listener.
#[derive(Debug)]
pub struct ServerV2<AD> {
    protocol_id: u32,
    addr_set: AddrSet,
    max_ttl_ms: u32,
    inactivity_us: u64,
    flush: FlushConfig,
    policy: LocalPolicyV2,
    core_index: u8,
    key_update: KeyUpdateThreshold,
    admission: AD,
    clock: MonotonicGuard,
    token_time: UnixMs,
    epoch_keys: EpochKeys,
    cookie_keys: CookieKeys,
    blob_keys: BlobKeys,
    limiter: HierarchicalLimiter,
    handshake: Bucket,
    verify_pool: Bucket,
    request_window: Time,
    requests_in_window: u32,
    entries: BTreeMap<TokenKey, TokenEntry>,
    /// Every entry by its token's `expiresAt`, so finding the entries past retention visits only
    /// those whose token has expired (review C-new-3).
    expiry: BTreeSet<(u32, TokenKey)>,
    unconsumed: BTreeMap<IdentityKey, VecDeque<TokenKey>>,
    entries_by_allocation: BTreeMap<AllocationId, u32>,
    allocation_budgets: BTreeMap<AllocationId, (Bucket, BucketRate)>,
    transfers: BTreeMap<IdentityKey, TransferBucket>,
    conns: BTreeMap<u64, Box<Conn>>,
    by_cid: BTreeMap<Cid, u64>,
    by_identity: BTreeMap<IdentityKey, u64>,
    next_conn: u64,
    cursor: u64,
    delivering: Option<u64>,
    events: VecDeque<ServerEventV2>,
    pending: VecDeque<PendingDatagram>,
    drops: DropsV2,
    next_housekeeping: Time,
    #[cfg(any(test, feature = "test-hooks"))]
    integrity_preset: u64,
    #[cfg(test)]
    pub(super) mutation: ServerMutation,
    #[cfg(test)]
    raw_for_test: Vec<u8>,
    /// Entries [`ServerV2::dead_entries`] has visited (test only): review C-new-3's cost.
    #[cfg(test)]
    pub(super) retention_visits: core::cell::Cell<u64>,
}

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a | *x) == 0
}

fn lift_time(e: TimeError) -> ConnError {
    match e {
        TimeError::Backward => ConnError::Backward,
        TimeError::Overflow => ConnError::TimeOverflow,
    }
}

const fn ignore() -> HandledV2 {
    HandledV2 {
        disposition: DispositionV2::Ignore,
        reply: None,
    }
}

const fn handled(disposition: DispositionV2) -> HandledV2 {
    HandledV2 {
        disposition,
        reply: None,
    }
}

impl<AD: Admission> ServerV2<AD> {
    /// A server, started at `now`, drawing its first cookie and blob keys from `protocol` and its
    /// limiter key from `policy_entropy`.
    ///
    /// # Errors
    /// [`ConfigErrorV2`].
    pub fn new<E: Entropy + ?Sized, P: Entropy + ?Sized>(
        config: ServerConfigV2,
        epoch_keys: EpochKeys,
        admission: AD,
        protocol: &mut E,
        policy_entropy: &mut P,
        now: Time,
    ) -> Result<Self, ConfigErrorV2> {
        // Wire version 2 (P.1): the low 16 bits.
        if config.protocol_id & 0xFFFF != 2 {
            return Err(ConfigErrorV2::NotWireV2);
        }
        config.policy.check()?;
        let mut clock = MonotonicGuard::new();
        clock
            .advance(now)
            .map_err(|_| ConfigErrorV2::TimeOverflow)?;
        let policy = config.policy;
        let cookie_keys = CookieKeys::new(protocol, now).map_err(ConfigErrorV2::Entropy)?;
        let blob_keys = BlobKeys::new(protocol, now).map_err(ConfigErrorV2::Entropy)?;
        let next_housekeeping = now
            .checked_add_micros(HOUSEKEEPING_US)
            .map_err(|_| ConfigErrorV2::TimeOverflow)?;
        Ok(Self {
            protocol_id: config.protocol_id,
            addr_set: config.addr_set,
            max_ttl_ms: config.max_ttl_ms,
            inactivity_us: config.inactivity.as_micros(),
            flush: config.flush,
            policy,
            core_index: config.core_index,
            key_update: config.key_update,
            admission,
            clock,
            token_time: UnixMs::from_millis(0),
            epoch_keys,
            cookie_keys,
            blob_keys,
            limiter: HierarchicalLimiter::new(policy.limiter, policy_entropy)?,
            handshake: Bucket::full(policy.handshake),
            verify_pool: Bucket::full(policy.verify.pool),
            request_window: now,
            requests_in_window: 0,
            entries: BTreeMap::new(),
            expiry: BTreeSet::new(),
            unconsumed: BTreeMap::new(),
            entries_by_allocation: BTreeMap::new(),
            allocation_budgets: BTreeMap::new(),
            transfers: BTreeMap::new(),
            conns: BTreeMap::new(),
            by_cid: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            next_conn: 0,
            cursor: 0,
            delivering: None,
            events: VecDeque::new(),
            pending: VecDeque::new(),
            drops: DropsV2::default(),
            next_housekeeping,
            #[cfg(any(test, feature = "test-hooks"))]
            integrity_preset: 0,
            #[cfg(test)]
            mutation: ServerMutation::None,
            #[cfg(test)]
            raw_for_test: Vec::new(),
            #[cfg(test)]
            retention_visits: core::cell::Cell::new(0),
        })
    }

    // ---- reads ---------------------------------------------------------------------------

    /// The drop counters.
    #[must_use]
    pub const fn drops(&self) -> &DropsV2 {
        &self.drops
    }

    /// Token time (C4).
    #[must_use]
    pub const fn token_time(&self) -> UnixMs {
        self.token_time
    }

    /// The epoch keys: the backend delivers to them (M3), C19's agent in M2.
    pub const fn epoch_keys_mut(&mut self) -> &mut EpochKeys {
        &mut self.epoch_keys
    }

    /// The epoch keys.
    #[must_use]
    pub const fn epoch_keys(&self) -> &EpochKeys {
        &self.epoch_keys
    }

    /// The admission seam.
    #[must_use]
    pub const fn admission(&self) -> &AD {
        &self.admission
    }

    /// The admission seam, to change what it answers between calls (C19: the shard owns the
    /// state its admission reads, and is its one writer). The endpoint calls it only as `&AD`.
    #[must_use]
    pub const fn admission_mut(&mut self) -> &mut AD {
        &mut self.admission
    }

    /// The live connections.
    pub fn connections(&self) -> impl Iterator<Item = ConnId> + '_ {
        self.conns.values().map(|c| c.id)
    }

    /// A connection's counters.
    #[must_use]
    pub fn stats(&self, conn: ConnId) -> Option<StatsV2> {
        self.conns
            .get(&conn.get())
            .map(|c| c.endpoint.scheduler().stats_v2(c.endpoint.core()))
    }

    /// Whether an unreliable message to `conn` is queued unsent (C13's `unreliable_queued`).
    #[must_use]
    pub fn unreliable_queued(&self, conn: ConnId) -> bool {
        self.conns
            .get(&conn.get())
            .is_some_and(|c| c.endpoint.core().has_unreliable_queued())
    }

    /// Whether the connection's breaker floor holds (C6v2).
    #[must_use]
    pub fn on_floor(&self, conn: ConnId) -> bool {
        self.conns
            .get(&conn.get())
            .is_some_and(|c| c.endpoint.scheduler().on_floor())
    }

    /// The address a connection sends to now.
    #[must_use]
    pub fn path(&self, conn: ConnId) -> Option<Addr> {
        self.conns.get(&conn.get()).map(|c| c.path)
    }

    /// Whether the connection's current path is validated.
    #[must_use]
    pub fn path_validated(&self, conn: ConnId) -> Option<bool> {
        self.conns.get(&conn.get()).map(|c| c.unvalidated.is_none())
    }

    // ---- send ----------------------------------------------------------------------------

    /// Queues a message on a connection.
    ///
    /// # Errors
    /// [`SendError`]; `IdsExhausted` also closes the connection (`exhausted`, 2).
    pub fn send(
        &mut self,
        conn: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        let c = self
            .conns
            .get_mut(&conn.get())
            .ok_or(SendError::UnknownConnection)?;
        let result = match reliability {
            Reliability::Reliable => c.endpoint.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => c.endpoint.send_unreliable(msg).map(Sent::Unreliable),
        };
        self.send_outcome(conn, result)
    }

    fn send_outcome(
        &mut self,
        conn: ConnId,
        result: Result<Sent, reliable::SendError>,
    ) -> Result<Sent, SendError> {
        match result {
            Ok(s) => Ok(s),
            Err(reliable::SendError::TooLarge) => Err(SendError::TooLarge),
            Err(reliable::SendError::Backpressure) => Err(SendError::Backpressure),
            Err(reliable::SendError::IdsExhausted) => {
                self.close_conn(
                    conn.get(),
                    ServerClose::Exhausted(ExhaustedWhich::FragmentIds).wire(),
                    CloseOrigin::Local,
                    true,
                    None,
                );
                Err(SendError::IdsExhausted)
            }
        }
    }

    /// Queues `prefix ‖ body` as one reliable message (C13; budgets.md G2): chunked over the
    /// concatenation exactly as any message, so its chunks are byte-identical to an unshared send.
    /// The body is held, not copied, until its last fragment is released, beyond the ring's
    /// reservation: a stalled client pins one generation of it.
    ///
    /// # Errors
    /// As [`send`](Self::send).
    pub fn send_shared(
        &mut self,
        conn: ConnId,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let c = self
            .conns
            .get_mut(&conn.get())
            .ok_or(SendError::UnknownConnection)?;
        let result = c.endpoint.send_shared(prefix, body).map(Sent::Reliable);
        self.send_outcome(conn, result)
    }

    /// A connection's `too_slow` retry, from the admission seam.
    pub(super) fn too_slow_retry_after_ms(&self, conn: ConnId) -> Result<u32, SendError> {
        let c = self
            .conns
            .get(&conn.get())
            .ok_or(SendError::UnknownConnection)?;
        Ok(self
            .admission
            .too_slow_retry_after_ms(c.identity.0, c.identity.1))
    }

    /// Closes a connection with a reason this role may send (C7v2).
    ///
    /// # Errors
    /// [`SendError::UnknownConnection`].
    pub fn disconnect(&mut self, conn: ConnId, reason: ServerClose) -> Result<(), SendError> {
        if !self.conns.contains_key(&conn.get()) {
            return Err(SendError::UnknownConnection);
        }
        self.close_conn(conn.get(), reason.wire(), CloseOrigin::Local, true, None);
        Ok(())
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<ServerEventV2> {
        self.events.pop_front()
    }

    /// Whether a delivery is still to be polled. `handle_datagram` refuses until none is.
    #[must_use]
    pub const fn has_pending_delivery(&self) -> bool {
        self.delivering.is_some()
    }

    /// The next delivery. Drain it until `None` after each datagram.
    pub fn poll_delivery(&mut self) -> Option<(ConnId, DeliveryKind, &[u8])> {
        let id = self.delivering?;
        let Some(c) = self.conns.get_mut(&id) else {
            self.delivering = None;
            return None;
        };
        if !c.endpoint.core().has_pending_delivery() {
            // Ends the last loan, and leaves the state the next receive starts from.
            c.endpoint.poll_delivery();
            self.delivering = None;
            return None;
        }
        let conn = c.id;
        c.endpoint.poll_delivery().map(|(k, b)| (conn, k, b))
    }

    // ---- timers --------------------------------------------------------------------------

    /// When the endpoint next wants `handle_timeout` or `poll_transmit`.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Time> {
        let mut at = self.next_housekeeping;
        let last = self.clock.last().unwrap_or(Time::ZERO);
        for c in self.conns.values() {
            // A capped path sends nothing until its budget grows, a challenge goes, or its timer
            // fires, so its endpoint's deadline is no deadline: it would spin a sleeping driver.
            let capped = self
                .path_room(c)
                .is_some_and(|room| room < MIN_DATA_DATAGRAM);
            #[cfg(test)]
            let capped = capped && self.mutation != ServerMutation::CappedPathDeadline;
            if !capped && let Some(d) = c.endpoint.next_deadline() {
                at = at.min(d);
            }
            if let Some(p) = &c.unvalidated {
                let timeout = millis_to_micros(self.policy.path_validation_timeout_ms);
                if let Ok(d) = p.started.checked_add_micros(timeout) {
                    at = at.min(d);
                }
                if self.challenge_covered(p) {
                    at = at.min(p.next_challenge.unwrap_or(last));
                }
            }
            if let Ok(d) = c
                .last_receive
                .checked_add_micros(self.inactivity_us.saturating_add(1))
            {
                at = at.min(d);
            }
        }
        if !self.pending.is_empty()
            && let Some(last) = self.clock.last()
        {
            at = at.min(last);
        }
        Some(at)
    }

    /// Runs the endpoint's timers (M2-E1): each core rotates its cookie and blob keys and erases
    /// its ended epoch keys here, so a core that receives no datagram still does, and Unix time
    /// raises token time from here as from a datagram.
    ///
    /// # Errors
    /// [`ConnError::Backward`] or [`ConnError::TimeOverflow`]; nothing changes.
    pub fn handle_timeout<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
    ) -> Result<(), ConnError> {
        self.clock.check(now).map_err(lift_time)?;
        self.clock.advance(now).map_err(lift_time)?;
        self.token_time = self.token_time.max(unix);
        if !self.policy.is_reference() {
            // A refused rotation draw sends and changes nothing: the old key serves, and the draw
            // is tried again at the next call.
            if self.cookie_keys.rotate_if_due(now, protocol).is_err() {
                self.drops.bump(DropReasonV2::EntropyRefused);
            }
            if self.blob_keys.rotate_if_due(now, protocol).is_err() {
                self.drops.bump(DropReasonV2::EntropyRefused);
            }
        }
        self.epoch_keys.erase_expired(self.token_time);
        let mut next = 0u64;
        while let Some(id) = self.conns.range(next..).next().map(|(k, _)| *k) {
            next = id.wrapping_add(1);
            let Some(c) = self.conns.get_mut(&id) else {
                continue;
            };
            let idle = now.micros_since(c.last_receive).map_err(lift_time)?;
            if idle > self.inactivity_us {
                self.close_conn(
                    id,
                    ServerClose::Inactivity.wire(),
                    CloseOrigin::Local,
                    true,
                    None,
                );
                continue;
            }
            c.state.erase_expired(now);
            if let Some(p) = &c.unvalidated
                && now.micros_since(p.started).map_err(lift_time)?
                    >= millis_to_micros(self.policy.path_validation_timeout_ms)
            {
                c.path = c.last_validated;
                c.local = c.last_validated_local;
                c.unvalidated = None;
            }
        }
        if now >= self.next_housekeeping {
            self.prune_entries(now);
            self.reclaim_buckets(now);
            self.next_housekeeping = now.checked_add_micros(HOUSEKEEPING_US).map_err(lift_time)?;
        }
        Ok(())
    }

    /// M2-E15: a full bucket equals a new one, so dropping it is unobservable. A transfer bucket also
    /// needs its identity gone: a live connection without one would send unpaced.
    fn reclaim_buckets(&mut self, now: Time) {
        self.allocation_budgets
            .retain(|_, (bucket, rate)| !bucket.is_full(*rate, now));
        let live = &self.by_identity;
        self.transfers
            .retain(|identity, t| live.contains_key(identity) || !t.bucket.is_full(t.rate, now));
    }

    /// Whether `e` is past H.6's retention at `token_time`: at or past its `expiresAt`, and more than
    /// a blob lifetime since its last Challenge. Strict, so retention ends exactly where step 5 stops
    /// accepting a blob (`age > lifetime`): at the lifetime itself the entry still answers its
    /// response, however the freeing is scheduled (review IDX-1).
    fn past_retention(&self, e: &TokenEntry, now: Time, token_time: UnixMs) -> bool {
        let lifetime = millis_to_micros(self.policy.blob_lifetime_ms);
        token_time.as_millis() >= super::super::expiry_ms(e.expires_at)
            && now
                .micros_since(e.last_challenge)
                .is_ok_and(|d| d > lifetime)
    }

    /// Frees every entry past H.6's retention at the stored token time (housekeeping).
    fn prune_entries(&mut self, now: Time) {
        let dead = self.dead_entries(now, self.token_time);
        self.free_entries(&dead);
    }

    /// The entries past H.6's retention at `token_time`, which step 15 treats as absent (PROTOCOL
    /// v2 V13, M2-E37). Nothing is freed here: a refused draw changes nothing (H.5), so step 15
    /// frees them only once its datagram commits (review C-new-1).
    ///
    /// Only entries whose token has expired can be past retention, so the expiry index's prefix up
    /// to token time is all this visits (review C-new-3): a cap held by live entries costs nothing
    /// here. An expired entry still within a blob lifetime of its last Challenge is visited again
    /// until it is past retention, at most one blob lifetime later, since an expired token draws no
    /// more Challenges (H.7 step 4).
    fn dead_entries(&self, now: Time, token_time: UnixMs) -> Vec<TokenKey> {
        // `expiresAt` × 1000 ≤ token time, in whole seconds; a token time past every u32 second
        // has every entry expired, so the bound is the largest.
        let bound = u32::try_from(token_time.as_millis() / 1000).unwrap_or(u32::MAX);
        let past = |k: &TokenKey| {
            #[cfg(test)]
            self.retention_visits
                .set(self.retention_visits.get().wrapping_add(1));
            self.entries
                .get(k)
                .is_some_and(|e| self.past_retention(e, now, token_time))
        };
        #[cfg(test)]
        if self.mutation == ServerMutation::FullScanDead {
            return self.entries.keys().filter(|k| past(k)).copied().collect();
        }
        self.expiry
            .range(..=(bound, (u32::MAX, [u8::MAX; 12])))
            .map(|(_, k)| k)
            .filter(|k| past(k))
            .copied()
            .collect()
    }

    /// `identity`'s unconsumed entries past H.6's retention: at most [`IDENTITY_TOKEN_CAP`], so
    /// step 15 reads them on every new entry.
    fn dead_of_identity(
        &self,
        identity: &IdentityKey,
        now: Time,
        token_time: UnixMs,
    ) -> Vec<TokenKey> {
        self.unconsumed.get(identity).map_or_else(Vec::new, |list| {
            list.iter()
                .filter(|k| {
                    self.entries
                        .get(k)
                        .is_some_and(|e| self.past_retention(e, now, token_time))
                })
                .copied()
                .collect()
        })
    }

    /// Frees step 15's dead entries, on a path that commits the datagram.
    fn free_entries(&mut self, dead: &[TokenKey]) {
        for k in dead {
            self.remove_entry(*k);
        }
    }

    /// A step-15-or-later drop: the datagram commits, so its dead entries are freed.
    fn drop_freeing(&mut self, dead: &[TokenKey], reason: DropReasonV2) -> HandledV2 {
        self.free_entries(dead);
        self.drop_for(reason)
    }

    /// The entries step 15 counts toward the core-wide cap: every entry but the dead ones, which are
    /// a subset of them, so the difference never wraps.
    fn live_count(&self, dead: &[TokenKey]) -> u64 {
        self.entries.len().wrapping_sub(dead.len()) as u64
    }

    fn remove_entry(&mut self, key: TokenKey) {
        let Some(entry) = self.entries.remove(&key) else {
            return;
        };
        self.expiry.remove(&(entry.expires_at, key));
        let allocation = entry.identity.0;
        if let Some(count) = self.entries_by_allocation.get_mut(&allocation) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.entries_by_allocation.remove(&allocation);
            }
        }
        if let Some(list) = self.unconsumed.get_mut(&entry.identity) {
            list.retain(|k| *k != key);
            if list.is_empty() {
                self.unconsumed.remove(&entry.identity);
            }
        }
    }

    // ---- transmit ------------------------------------------------------------------------

    /// Writes at most one datagram into `out`, which must hold `MAX_DATAGRAM` bytes. Draws a path
    /// challenge's 8 bytes here, never in the receive that moved the path (H.5).
    ///
    /// # Errors
    /// [`ConnError::Backward`], [`ConnError::TimeOverflow`] or [`ConnError::BufferTooSmall`].
    pub fn poll_transmit<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<Option<TransmitV2>, ConnError> {
        self.clock.check(now).map_err(lift_time)?;
        if out.len() < MAX_DATAGRAM {
            return Err(ConnError::BufferTooSmall);
        }
        self.clock.advance(now).map_err(lift_time)?;
        loop {
            if let Some(t) = self.pop_pending(out) {
                return Ok(Some(t));
            }
            // Round robin, so one connection's backlog cannot hold back the others. The walk holds
            // no list: nothing on the packet path allocates (C12).
            let mut closed_one = false;
            let mut next = self.cursor;
            for _ in 0..self.conns.len() {
                let Some(id) = self
                    .conns
                    .range(next..)
                    .next()
                    .or_else(|| self.conns.iter().next())
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                next = id.wrapping_add(1);
                match self.transmit_one(id, now, budget, protocol, out)? {
                    Sent1::Datagram(t) => {
                        self.cursor = next;
                        return Ok(Some(t));
                    }
                    Sent1::Nothing => {}
                    Sent1::Closed => {
                        closed_one = true;
                        break;
                    }
                }
            }
            if !closed_one {
                return Ok(None);
            }
        }
    }

    fn pop_pending(&mut self, out: &mut [u8]) -> Option<TransmitV2> {
        let p = self.pending.pop_front()?;
        out.get_mut(..p.len)?.copy_from_slice(p.bytes.get(..p.len)?);
        Some(TransmitV2 {
            destination: p.destination,
            source: p.source,
            len: p.len,
            conn: None,
        })
    }

    /// What H.9 lets go to an unvalidated path now; `None` when the path is validated.
    fn path_room(&self, c: &Conn) -> Option<u64> {
        #[cfg(test)]
        if self.mutation == ServerMutation::NoPathCaps {
            return None;
        }
        let p = c.unvalidated.as_ref()?;
        let budget = p
            .received
            .saturating_mul(PATH_MULTIPLIER)
            .saturating_sub(p.sent);
        let claim = if p.challenge_sent {
            0
        } else {
            PATH_FRAME_BYTES
        };
        Some(budget.saturating_sub(claim).min(p.largest))
    }

    fn transmit_one<E: Entropy + ?Sized>(
        &mut self,
        id: u64,
        now: Time,
        budget: &mut SendBudget,
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<Sent1, ConnError> {
        let Some(c) = self.conns.get(&id) else {
            return Ok(Sent1::Nothing);
        };
        let room = self.path_room(c);
        let due_challenge = self.challenge_due(c, now)?;
        if due_challenge {
            return self.send_challenge(id, now, budget, protocol, out);
        }
        let mut limits = PollLimits::default();
        if let Some(room) = room {
            if room < MIN_DATA_DATAGRAM {
                // S13: not made, and counted, once per owed deadline, never per poll.
                let owed = c.endpoint.next_deadline().filter(|d| *d <= now);
                if owed.is_some() {
                    self.count_path_budget(id, owed);
                }
                return Ok(Sent1::Nothing);
            }
            limits.max_body = usize::try_from(room.saturating_sub(MIN_DATA_DATAGRAM)).ok();
        }
        let identity = c.identity;
        if c.has_transfer
            && let Some(t) = self.transfers.get_mut(&identity)
        {
            limits.allowance = Some(t.bucket.available(t.rate, now));
        }
        let Some(c) = self.conns.get_mut(&id) else {
            return Ok(Sent1::Nothing);
        };
        let before = c.endpoint.core().stats().fragment_bytes_sent;
        let owed = c.endpoint.next_deadline().filter(|d| *d <= now);
        let (head, body) = out
            .split_at_mut_checked(SHORT_HEADER_LEN)
            .ok_or(ConnError::BufferTooSmall)?;
        let _: &mut [u8] = head;
        let polled = c.endpoint.poll_packet(now, budget, limits, body);
        let held = c.endpoint.held_by_body_limit();
        let written = match polled {
            Ok(w) => w,
            Err(PollErrorV2::Backward) => return Err(ConnError::Backward),
            Err(PollErrorV2::TimeOverflow) => return Err(ConnError::TimeOverflow),
            Err(PollErrorV2::BufferTooSmall) => return Err(ConnError::BufferTooSmall),
            Err(e) => {
                self.close_on_poll(id, e);
                return Ok(Sent1::Closed);
            }
        };
        if held {
            // S13: once per owed deadline. A poll that owed nothing stands on the last one.
            self.count_path_budget(
                id,
                owed.or_else(|| self.path_budget_latch(id)).or(Some(now)),
            );
        }
        let Some(plain_len) = written else {
            return Ok(Sent1::Nothing);
        };
        let c = self.conns.get_mut(&id).ok_or(ConnError::BufferTooSmall)?;
        let core = c.endpoint.core();
        let spent = core.stats().fragment_bytes_sent.wrapping_sub(before);
        let counter = Counter::new(core.sent()).map_err(|_| ConnError::TimeOverflow)?;
        let ack_of = Counter::new(core.remote_counter()).ok();
        let sealed = c
            .state
            .seal(ShortKind::Data, counter, now, ack_of, out, plain_len);
        let len = match sealed {
            Ok(n) => n,
            Err(_) => {
                self.close_conn(
                    id,
                    ServerClose::Internal.wire(),
                    CloseOrigin::Local,
                    false,
                    None,
                );
                return Ok(Sent1::Closed);
            }
        };
        let (destination, source) = (c.path, c.local);
        if let Some(p) = &mut c.unvalidated {
            p.sent = p.sent.saturating_add(len as u64);
        }
        if spent > 0
            && let Some(t) = self.transfers.get_mut(&identity)
        {
            t.bucket.spend(spent);
        }
        Ok(Sent1::Datagram(TransmitV2 {
            destination,
            source,
            len,
            conn: Some(ConnId::new(id)),
        }))
    }

    fn close_on_poll(&mut self, id: u64, e: PollErrorV2) {
        let (reason, notify) = match e {
            PollErrorV2::Congestion => (ServerClose::Congestion, true),
            PollErrorV2::SendLimit => (
                ServerClose::Exhausted(ExhaustedWhich::Unacknowledged),
                false,
            ),
            PollErrorV2::CounterLimit => {
                (ServerClose::Exhausted(ExhaustedWhich::CounterLimit), false)
            }
            _ => (ServerClose::Internal, true),
        };
        self.close_conn(id, reason.wire(), CloseOrigin::Local, notify, None);
    }

    fn path_budget_latch(&self, id: u64) -> Option<Time> {
        self.conns.get(&id)?.unvalidated.as_ref()?.counted_deadline
    }

    /// S13: `path_budget` counts a datagram not made once per owed deadline, never per poll.
    fn count_path_budget(&mut self, id: u64, owed: Option<Time>) {
        let Some(p) = self.conns.get_mut(&id).and_then(|c| c.unvalidated.as_mut()) else {
            return;
        };
        if p.counted_deadline != owed {
            p.counted_deadline = owed;
            self.drops.bump(DropReasonV2::PathBudget);
        }
    }

    /// H.9: the challenge goes first once the budget covers it; a retry draws new bytes.
    fn challenge_due(&self, c: &Conn, now: Time) -> Result<bool, ConnError> {
        let Some(p) = &c.unvalidated else {
            return Ok(false);
        };
        Ok(self.challenge_covered(p) && p.next_challenge.is_none_or(|t| now >= t))
    }

    /// Whether the 3x budget covers a challenge.
    fn challenge_covered(&self, p: &Unvalidated) -> bool {
        p.received
            .saturating_mul(PATH_MULTIPLIER)
            .saturating_sub(p.sent)
            >= PATH_FRAME_BYTES
    }

    fn send_challenge<E: Entropy + ?Sized>(
        &mut self,
        id: u64,
        now: Time,
        budget: &mut SendBudget,
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<Sent1, ConnError> {
        if !budget.allows(PATH_FRAME_BYTES) {
            return Ok(Sent1::Nothing);
        }
        let mut data = [0u8; PATH_DATA_LEN];
        let retry = millis_to_micros(self.policy.path_retry_ms);
        if protocol.fill(&mut data).is_err() {
            // H.5: sends nothing; the path stays capped; tried again at the next opportunity, one
            // retry away, so a refusing source cannot spin a driver. The datagram that moved the
            // path has already been accepted, and stands.
            self.drops.bump(DropReasonV2::EntropyRefused);
            if let Some(p) = self.conns.get_mut(&id).and_then(|c| c.unvalidated.as_mut()) {
                p.next_challenge = now.checked_add_micros(retry).ok();
            }
            return Ok(Sent1::Nothing);
        }
        let c = self.conns.get_mut(&id).ok_or(ConnError::BufferTooSmall)?;
        let (_, body) = out
            .split_at_mut_checked(SHORT_HEADER_LEN)
            .ok_or(ConnError::BufferTooSmall)?;
        let (counter, plain_len) = match c.endpoint.write_path_challenge(now, data, body) {
            Ok(w) => w,
            Err(WriteErrorV2::BufferTooSmall) => return Err(ConnError::BufferTooSmall),
            Err(e) => {
                self.close_on_poll(id, e.into());
                return Ok(Sent1::Closed);
            }
        };
        let ack_of = Counter::new(c.endpoint.core().remote_counter()).ok();
        let Ok(len) = c
            .state
            .seal(ShortKind::Data, counter, now, ack_of, out, plain_len)
        else {
            self.close_conn(
                id,
                ServerClose::Internal.wire(),
                CloseOrigin::Local,
                false,
                None,
            );
            return Ok(Sent1::Closed);
        };
        let (destination, source) = (c.path, c.local);
        if let Some(p) = &mut c.unvalidated {
            p.sent = p.sent.saturating_add(len as u64);
            p.challenge_sent = true;
            p.next_challenge = now.checked_add_micros(retry).ok();
            if let Some(slot) = p.outstanding.0.get_mut(p.outstanding_next) {
                *slot = Some(data);
            }
            p.outstanding_next = p.outstanding_next.wrapping_add(1) % OUTSTANDING_CHALLENGES;
        }
        budget
            .charge(len as u64)
            .map_err(|_| ConnError::BufferTooSmall)?;
        Ok(Sent1::Datagram(TransmitV2 {
            destination,
            source,
            len,
            conn: Some(ConnId::new(id)),
        }))
    }

    // ---- closing -------------------------------------------------------------------------

    /// Ends a connection: seals its Disconnect copies, within H.9's caps, and drops its keys, so
    /// nothing later can seal under them. `superseded_by` queues nothing itself; a superseded
    /// connection's `Closed` is queued here, before its successor's `Connected`.
    fn close_conn(
        &mut self,
        id: u64,
        reason: WireClose,
        origin: CloseOrigin,
        notify: bool,
        now_override: Option<Time>,
    ) {
        let Some(mut c) = self.conns.remove(&id) else {
            return;
        };
        self.by_cid.remove(&c.state.cid());
        if self.by_identity.get(&c.identity) == Some(&id) {
            self.by_identity.remove(&c.identity);
        }
        if self.delivering == Some(id) {
            self.delivering = None;
        }
        if notify {
            let now = now_override
                .or_else(|| self.clock.last())
                .unwrap_or(Time::ZERO);
            self.seal_disconnects(&mut c, &reason, now);
        }
        let stats = Box::new(c.endpoint.scheduler().stats_v2(c.endpoint.core()));
        self.events.push_back(ServerEventV2::Closed {
            conn: c.id,
            reason: CloseReasonV2::Wire(reason),
            origin,
            stats,
        });
        // `c` drops here: every Key and Secret it holds wipes.
    }

    fn seal_disconnects(&mut self, c: &mut Conn, reason: &WireClose, now: Time) {
        let mut plain = [0u8; 6];
        let Ok(plain_len) = encode_disconnect(reason, &mut plain) else {
            self.drops.bump(DropReasonV2::Internal);
            return;
        };
        for _ in 0..DISCONNECT_COPIES {
            // S13: every send on an unvalidated path counts, a Disconnect included.
            let size = (plain_len as u64).saturating_add(MIN_SEALED_SHORT as u64);
            let room = self.path_room(c);
            if room.is_some_and(|r| r < size) {
                self.drops.bump(DropReasonV2::PathBudget);
                continue;
            }
            if self.pending.len() >= DISCONNECT_BACKLOG {
                self.drops.bump(DropReasonV2::DisconnectBacklog);
                continue;
            }
            // Exhausted sequences seal nothing.
            let Ok(counter) = c.endpoint.core_mut().take_counter() else {
                self.drops.bump(DropReasonV2::DisconnectExhausted);
                continue;
            };
            let mut bytes = [0u8; MAX_DISCONNECT_DATAGRAM];
            if let (Some(dst), Some(src)) = (
                bytes.get_mut(SHORT_HEADER_LEN..SHORT_HEADER_LEN.saturating_add(plain_len)),
                plain.get(..plain_len),
            ) {
                dst.copy_from_slice(src);
            }
            let Ok(len) = c.state.seal(
                ShortKind::Disconnect,
                counter,
                now,
                None,
                &mut bytes,
                plain_len,
            ) else {
                self.drops.bump(DropReasonV2::Internal);
                return;
            };
            if let Some(p) = &mut c.unvalidated {
                p.sent = p.sent.saturating_add(len as u64);
            }
            self.pending.push_back(PendingDatagram {
                destination: c.path,
                source: c.local,
                len,
                bytes,
            });
        }
    }

    // ---- receive -------------------------------------------------------------------------

    /// One received datagram, in `buf`, opened in place. Never fails on the bytes themselves.
    ///
    /// # Errors
    /// [`ConnError::Undrained`] while a delivery is pending, [`ConnError::Backward`],
    /// [`ConnError::Entropy`] for a refused draw, and [`ConnError::BufferTooSmall`] for an `out`
    /// under `MAX_DATAGRAM`. An `Err` processed no datagram: nothing changes, token time included.
    pub fn handle_datagram<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        meta: RecvMetaV2,
        buf: &mut [u8],
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<HandledV2, ConnError> {
        if self.has_pending_delivery() {
            return Err(ConnError::Undrained);
        }
        self.clock.check(now).map_err(lift_time)?;
        if out.len() < MAX_DATAGRAM {
            return Err(ConnError::BufferTooSmall);
        }
        let token_time = self.token_time.max(unix);
        // A refused draw counts the datagram as never received: the cookie trigger's count too.
        let window = (self.request_window, self.requests_in_window);
        let result = match self.process(now, token_time, meta, buf, protocol, out) {
            Ok(r) => r,
            Err(e) => {
                (self.request_window, self.requests_in_window) = window;
                return Err(e);
            }
        };
        self.clock.advance(now).map_err(lift_time)?;
        self.token_time = token_time;
        Ok(result)
    }

    fn drop_for(&mut self, reason: DropReasonV2) -> HandledV2 {
        self.drops.bump(reason);
        ignore()
    }

    fn process<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        token_time: UnixMs,
        meta: RecvMetaV2,
        buf: &mut [u8],
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<HandledV2, ConnError> {
        if buf.is_empty() || buf.len() > MAX_DATAGRAM {
            return Ok(self.drop_for(DropReasonV2::Size));
        }
        match PacketTypeV2::of_datagram(buf) {
            Some(PacketTypeV2::Data(_) | PacketTypeV2::Disconnect(_)) => {
                Ok(self.receive_short(now, meta, buf))
            }
            Some(PacketTypeV2::ConnectRequest) => {
                self.receive_request(now, token_time, meta, buf, protocol, out)
            }
            Some(PacketTypeV2::ChallengeResponse) => Ok(self.receive_response(now, meta, buf)),
            _ => Ok(self.drop_for(DropReasonV2::WrongType)),
        }
    }

    /// H.7 step 6: whether this request must carry a cookie.
    fn cookie_required(&mut self, now: Time) -> bool {
        match self.policy.cookie {
            CookieMode::Never => false,
            CookieMode::Always => true,
            CookieMode::AboveRequestsPerSecond(limit) => {
                if now
                    .micros_since(self.request_window)
                    .is_ok_and(|d| d >= 1_000_000)
                {
                    self.request_window = now;
                    self.requests_in_window = 0;
                }
                self.requests_in_window = self.requests_in_window.saturating_add(1);
                self.requests_in_window > limit
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "H.7's steps in their order, one list; split, the order would be harder to check"
    )]
    fn receive_request<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        token_time: UnixMs,
        meta: RecvMetaV2,
        buf: &[u8],
        protocol: &mut E,
        out: &mut [u8],
    ) -> Result<HandledV2, ConnError> {
        // Steps 1–3.
        let hs = Profile::Sealed.handshake_size();
        if buf.len() != hs {
            return Ok(self.drop_for(DropReasonV2::Size));
        }
        let wire_protocol = buf
            .get(1..5)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes);
        if wire_protocol != Some(self.protocol_id) {
            return Ok(self.drop_for(DropReasonV2::Protocol));
        }
        let Ok(request) = ConnectRequestV2::decode(buf, Profile::Sealed, self.protocol_id) else {
            return Ok(self.drop_for(DropReasonV2::Malformed));
        };
        // Step 4.
        let Ok(timely) = check_token_time(&request, token_time, self.max_ttl_ms) else {
            return Ok(self.drop_for(DropReasonV2::TokenTime));
        };
        // Step 5.
        if !self.epoch_keys.is_live(request.key_id(), token_time) {
            return Ok(self.drop_for(DropReasonV2::UnknownKey));
        }
        let source = meta.from;
        // Step 6, local: the cookie, charging nothing else.
        if self.cookie_required(now) {
            let cookie = *request.cookie();
            let verdict = if cookie.tag == 0 {
                CookieCheck::NoLivePeriod
            } else {
                self.cookie_keys
                    .check(self.protocol_id, cookie.tag, &cookie.mac, &source)
                    .unwrap_or(CookieCheck::BadMac)
            };
            if !matches!(verdict, CookieCheck::Valid) {
                if matches!(verdict, CookieCheck::BadMac) {
                    self.drops.bump(DropReasonV2::BadCookie);
                }
                if !self.policy.is_reference()
                    && self.limiter.take(&source, hs as u64, now).is_none()
                {
                    return Ok(self.drop_for(DropReasonV2::CookieBudget));
                }
                let Ok((tag, mac)) = self.cookie_keys.cookie_for(self.protocol_id, &source) else {
                    return Ok(self.drop_for(DropReasonV2::Internal));
                };
                let reply = CookieReply::new(self.protocol_id, *request.client_random(), tag, mac);
                let Ok(len) = reply.encode(out) else {
                    return Ok(self.drop_for(DropReasonV2::Internal));
                };
                return Ok(HandledV2 {
                    disposition: DispositionV2::Ignore,
                    reply: Some(TransmitV2 {
                        destination: source,
                        source: meta.local,
                        len,
                        conn: None,
                    }),
                });
            }
        }
        // Step 7, local: the pre-open budget. A drop below keeps it; a refused draw returns it.
        let reference = self.policy.is_reference();
        let open_charge = if reference {
            None
        } else {
            match self.limiter.take(&source, hs as u64, now) {
                Some(c) => Some(c),
                None => return Ok(self.drop_for(DropReasonV2::OpenBudget)),
            }
        };
        // Step 8: the used-token entry, before the AEAD.
        let entry_key: TokenKey = (request.key_id(), *request.nonce());
        let existing = self.entries.get(&entry_key).cloned();
        if let Some(e) = &existing {
            if e.consumed {
                return Ok(self.drop_for(DropReasonV2::TokenConsumed));
            }
            if e.source != source {
                return Ok(self.drop_for(DropReasonV2::TokenElsewhere));
            }
            let pacing = millis_to_micros(self.policy.challenge_pacing_ms);
            if now.micros_since(e.last_challenge).map_err(lift_time)? < pacing {
                return Ok(self.drop_for(DropReasonV2::ChallengePacing));
            }
            if e.challenges >= self.policy.challenge_cap {
                return Ok(self.drop_for(DropReasonV2::ChallengeCap));
            }
        }
        // Steps 9 and 10.
        let mut scratch = TokenScratchV2::new();
        let token = match open_token_v2(&self.epoch_keys, &timely, &mut scratch) {
            Ok(t) => t,
            Err(TokenErrorV2::AuthenticationFailed | TokenErrorV2::UnknownKey) => {
                return Ok(self.drop_for(DropReasonV2::TokenOpen));
            }
            Err(_) => return Ok(self.drop_for(DropReasonV2::TokenMalformed)),
        };
        // Step 11.
        let wrong_address = *token.addr_set() != self.addr_set;
        #[cfg(test)]
        let wrong_address = wrong_address && self.mutation != ServerMutation::NoAddressCheck;
        if wrong_address {
            return Ok(self.drop_for(DropReasonV2::WrongAddress));
        }
        // Step 12.
        let Some(suite) = token.suite() else {
            return Ok(self.drop_for(DropReasonV2::UnknownSuite));
        };
        let share_zero = is_all_zero(request.client_share());
        let share_agrees = match suite {
            Suite::NoExchange => share_zero,
            Suite::X25519 => !share_zero,
        };
        if !share_agrees {
            return Ok(self.drop_for(DropReasonV2::Malformed));
        }
        let identity: IdentityKey = (token.allocation(), token.player());
        // Steps 13 and 14: at_request, once. No entry is created or updated by these.
        let admit = self
            .admission
            .at_request(identity.0, token.sim_id(), identity.1);
        if admit.is_immediate()
            && let Some(reason) = admit.refusal()
        {
            return self.send_refuse(
                now,
                meta,
                &request,
                &token,
                reason,
                protocol,
                out,
                open_charge,
                None,
                None,
            );
        }
        // Step 15, local, in order. An entry past H.6's retention at this datagram's token time
        // neither counts toward a cap nor is chosen for eviction (PROTOCOL v2 V13, M2-E37). They are
        // `dead`, and freed only when the datagram commits: every `Ok` from here on, never a refused
        // draw (H.5; review C-new-1). The identity's own are read on every new entry, the whole
        // record's only when a cap binds.
        let mut evict = None;
        let mut dead: Vec<TokenKey> = Vec::new();
        let mut whole = false;
        if existing.is_none() {
            dead = self.dead_of_identity(&identity, now, token_time);
            let core_cap = u64::from(self.policy.core_token_cap);
            if self.live_count(&dead) >= core_cap {
                dead = self.dead_entries(now, token_time);
                whole = true;
            }
            if self.live_count(&dead) >= core_cap {
                return Ok(self.drop_freeing(&dead, DropReasonV2::CoreTokens));
            }
            if let Some(list) = self.unconsumed.get(&identity) {
                let mut live = list.iter().filter(|k| !dead.contains(k));
                if live.clone().count() >= IDENTITY_TOKEN_CAP {
                    evict = live.next().copied();
                }
            }
        }
        let Some(config) = self.admission.connection_config(identity.0) else {
            return Ok(self.drop_freeing(&dead, DropReasonV2::AdmissionFault));
        };
        if existing.is_none() {
            let cap = config.token_cap.unwrap_or(self.policy.allocation_token_cap);
            // The allocation's live entries, less the one `evict` makes room with. Every dead or
            // evicted entry is one of the allocation's, so neither difference wraps.
            let held = |server: &Self, dead: &[TokenKey]| {
                let gone = dead
                    .iter()
                    .filter(|k| {
                        server
                            .entries
                            .get(k)
                            .is_some_and(|e| e.identity.0 == identity.0)
                    })
                    .count();
                let held = server
                    .entries_by_allocation
                    .get(&identity.0)
                    .copied()
                    .unwrap_or(0);
                u64::from(held)
                    .wrapping_sub(gone as u64)
                    .wrapping_sub(u64::from(evict.is_some()))
            };
            if held(self, &dead) >= u64::from(cap) && !whole {
                dead = self.dead_entries(now, token_time);
            }
            if held(self, &dead) >= u64::from(cap) {
                return Ok(self.drop_freeing(&dead, DropReasonV2::AllocationTokens));
            }
        }
        let charges = if reference {
            None
        } else {
            let rate = config
                .handshake_budget
                .unwrap_or(self.policy.allocation_handshake);
            let slot = self
                .allocation_budgets
                .entry(identity.0)
                .or_insert((Bucket::full(rate), rate));
            if !slot.0.take(slot.1, now, 1) {
                return Ok(self.drop_freeing(&dead, DropReasonV2::AllocationBudget));
            }
            if !self.handshake.take(self.policy.handshake, now, 1) {
                return Ok(self.drop_freeing(&dead, DropReasonV2::HandshakeBudget));
            }
            Some(identity.0)
        };
        let record = EntryPlan {
            key: entry_key,
            exists: existing.is_some(),
            evict,
            dead,
            source,
            expires_at: request.expires_at(),
            identity,
        };
        // Step 16: policy, held until step 15 passed.
        if let Some(reason) = admit.refusal() {
            return self.send_refuse(
                now,
                meta,
                &request,
                &token,
                reason,
                protocol,
                out,
                open_charge,
                charges,
                Some(record),
            );
        }
        // A blob key at its seal limit, or past its period, rotates before the draw: a refused
        // rotation draw is a refused draw, before the datagram has consumed anything. The
        // reference policy has no period, but still rotates at the seal limit (PROTOCOL v2 H.3).
        let rotated = if reference {
            self.blob_keys.rotate_at_seal_limit(now, protocol)
        } else {
            self.blob_keys.rotate_if_due(now, protocol)
        };
        if rotated.is_err() {
            self.rollback(open_charge, charges);
            self.drops.bump(DropReasonV2::EntropyRefused);
            return Err(ConnError::Entropy(crate::EntropyError::Refused));
        }
        // Step 17: draw, then compute.
        let draw = match ChallengeDraw::draw(protocol) {
            Ok(d) => d,
            Err(e) => {
                self.rollback(open_charge, charges);
                self.drops.bump(DropReasonV2::EntropyRefused);
                return Err(ConnError::Entropy(e));
            }
        };
        let routing = u16::from(self.core_index) << 8;
        let cid = Cid::from_parts(routing, &draw.cid_random);
        let shared = agree(suite, &draw.ephemeral, request.client_share());
        let server_share = public_share(suite, &draw.ephemeral);
        let (Ok(dh), Ok(server_share)) = (shared, server_share) else {
            // A non-contributory share, and suite 1 until `x25519` lands (M2-E4): the draw is
            // consumed, and the entry recorded as if a Challenge had been sent (review X).
            self.record_entry(record, now);
            return Ok(self.drop_for(DropReasonV2::Share));
        };
        let transcript = transcript_hash(request.datagram());
        let schedule = ScheduleInput {
            protocol_id: self.protocol_id,
            profile: Profile::Sealed,
            addr_set: &self.addr_set,
            transcript: &transcript,
            client_random: request.client_random(),
            server_random: &draw.server_random,
            client_share: request.client_share(),
            server_share: &server_share,
        };
        let Ok(secrets) = derive_attempt_secrets(token.k_tok(), &dh, &schedule) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        let Ok(s2c_key) = packet_key(&secrets.s2c) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        let mut blob = [0u8; MAX_BLOB];
        let fields = BlobFields {
            cid,
            c2s_secret: &secrets.c2s,
            s2c_secret: &secrets.s2c,
            key_id: request.key_id(),
            nonce: request.nonce(),
            issued_at: now.as_micros(),
            source: &source,
            allocation: identity.0,
            player: identity.1,
            expires_at: request.expires_at(),
            user_data: token.user_data(),
        };
        let Ok(seal) = self.blob_keys.next_seal() else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        let Ok(blob_len) = seal_blob(
            &fields,
            self.protocol_id,
            seal.key,
            seal.tag,
            seal.counter,
            &mut blob,
        ) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        let challenge = ChallengeFields {
            protocol_id: self.protocol_id,
            cid,
            client_random: request.client_random(),
            cookie: *request.cookie(),
            server_random: &draw.server_random,
            server_share: &server_share,
            blob: blob.get(..blob_len).unwrap_or(&[]),
        };
        let Ok(len) = challenge.seal(&s2c_key, hs, out) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        // Step 18.
        self.record_entry(record, now);
        Ok(HandledV2 {
            disposition: DispositionV2::Accept,
            reply: Some(TransmitV2 {
                destination: source,
                source: meta.local,
                len,
                conn: None,
            }),
        })
    }

    fn rollback(&mut self, open: Option<LimiterCharge>, allocation: Option<AllocationId>) {
        if let Some(c) = open {
            self.limiter.refund(c);
        }
        if let Some(a) = allocation {
            if let Some(slot) = self.allocation_budgets.get_mut(&a) {
                let (b, r) = (&mut slot.0, slot.1);
                b.refund(r, 1);
            }
            let rate = self.policy.handshake;
            self.handshake.refund(rate, 1);
        }
    }

    fn record_entry(&mut self, plan: EntryPlan, now: Time) {
        self.free_entries(&plan.dead);
        if plan.exists {
            if let Some(e) = self.entries.get_mut(&plan.key) {
                e.challenges = e.challenges.saturating_add(1);
                e.last_challenge = now;
            }
            return;
        }
        if let Some(old) = plan.evict {
            self.remove_entry(old);
        }
        self.expiry.insert((plan.expires_at, plan.key));
        self.entries.insert(
            plan.key,
            TokenEntry {
                source: plan.source,
                consumed: false,
                challenges: 1,
                last_challenge: now,
                expires_at: plan.expires_at,
                identity: plan.identity,
            },
        );
        let count = self
            .entries_by_allocation
            .entry(plan.identity.0)
            .or_insert(0);
        *count = count.saturating_add(1);
        self.unconsumed
            .entry(plan.identity)
            .or_default()
            .push_back(plan.key);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one call site per refusal class; a struct would only rename them"
    )]
    fn send_refuse<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        meta: RecvMetaV2,
        request: &ConnectRequestV2<'_>,
        token: &TokenV2Private<'_>,
        reason: RefuseReason,
        protocol: &mut E,
        out: &mut [u8],
        open: Option<LimiterCharge>,
        charges: Option<AllocationId>,
        record: Option<EntryPlan>,
    ) -> Result<HandledV2, ConnError> {
        let server_random = match draw_refuse_random(protocol) {
            Ok(r) => r,
            Err(e) => {
                self.rollback(open, charges);
                self.drops.bump(DropReasonV2::EntropyRefused);
                return Err(ConnError::Entropy(e));
            }
        };
        if let Some(plan) = record {
            self.record_entry(plan, now);
        }
        let transcript = transcript_hash(request.datagram());
        let schedule = ScheduleInput {
            protocol_id: self.protocol_id,
            profile: Profile::Sealed,
            addr_set: &self.addr_set,
            transcript: &transcript,
            client_random: request.client_random(),
            server_random: &server_random,
            client_share: request.client_share(),
            server_share: &[0; SHARE_LEN],
        };
        let Ok(key) = derive_refuse_key(token.k_tok(), &schedule) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        let fields = RefuseFields {
            protocol_id: self.protocol_id,
            client_random: request.client_random(),
            cookie: *request.cookie(),
            server_random: &server_random,
        };
        let Ok(len) = fields.seal(&reason, &key, out) else {
            return Ok(self.drop_for(DropReasonV2::Internal));
        };
        Ok(HandledV2 {
            disposition: DispositionV2::Refuse,
            reply: Some(TransmitV2 {
                destination: meta.from,
                source: meta.local,
                len,
                conn: None,
            }),
        })
    }

    /// H.7 ChallengeResponse.
    #[allow(
        clippy::too_many_lines,
        reason = "H.7's steps in their order, one list; split, the order would be harder to check"
    )]
    fn receive_response(&mut self, now: Time, meta: RecvMetaV2, buf: &[u8]) -> HandledV2 {
        let response = match ChallengeResponse::decode(buf) {
            Ok(r) => r,
            Err(WireError::CounterTooLarge) => return self.drop_for(DropReasonV2::Counter),
            Err(_) => return self.drop_for(DropReasonV2::Malformed),
        };
        let source = meta.from;
        // Step 2, local: the CID bucket first, then the source's prefixes and the shared pool.
        let reference = self.policy.is_reference();
        let cid_level = {
            #[cfg(test)]
            {
                if self.mutation == ServerMutation::NoCidLevel {
                    None
                } else {
                    Some(response.cid())
                }
            }
            #[cfg(not(test))]
            {
                Some(response.cid())
            }
        };
        let charge = if reference {
            None
        } else {
            match self
                .limiter
                .take_response(&source, cid_level, buf.len() as u64, now)
            {
                Some(c) => Some(c),
                None => return self.drop_for(DropReasonV2::VerifyBudget),
            }
        };
        // Steps 3 and 4.
        let mut scratch = BlobScratch::new();
        let blob = match open_blob(
            &self.blob_keys,
            self.protocol_id,
            response.blob(),
            &mut scratch,
        ) {
            Ok(b) => b,
            Err(WireError::BlobOpen) => return self.drop_for(DropReasonV2::BlobOpen),
            Err(_) => return self.drop_for(DropReasonV2::BlobMalformed),
        };
        // Step 5.
        let lifetime = millis_to_micros(self.policy.blob_lifetime_ms);
        if now
            .as_micros()
            .checked_sub(blob.issued_at())
            .is_some_and(|age| age > lifetime)
        {
            return self.drop_for(DropReasonV2::BlobExpired);
        }
        // Step 6.
        if *blob.source() != source {
            return self.drop_for(DropReasonV2::AddressMismatch);
        }
        if blob.cid() != response.cid() {
            return self.drop_for(DropReasonV2::CidMismatch);
        }
        // Step 7.
        let entry_key: TokenKey = (blob.key_id(), *blob.nonce());
        let consumed = self.entries.get(&entry_key).is_none_or(|e| e.consumed);
        #[cfg(test)]
        let consumed = consumed
            && !(self.mutation == ServerMutation::NoConsumedFlag
                && self.entries.contains_key(&entry_key));
        if consumed {
            return self.drop_for(DropReasonV2::TokenConsumed);
        }
        // Step 8.
        let Ok(c2s_key) = packet_key(blob.c2s_secret()) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        if response.open(&c2s_key).is_err() {
            return self.drop_for(DropReasonV2::ResponseOpen);
        }
        // Step 9.
        let (allocation, player) = (blob.allocation(), blob.player());
        let verdict = self.admission.at_response(allocation, player);
        if verdict == AdmitResponse::RefusedSince {
            return self.drop_for(DropReasonV2::RefusedSince);
        }
        // Step 10.
        let cid = blob.cid();
        if self.by_cid.contains_key(&cid) {
            return self.drop_for(DropReasonV2::CidCollision);
        }
        // Step 11, counting a superseded connection as replaced.
        let identity: IdentityKey = (allocation, player);
        let old = self.by_identity.get(&identity).copied();
        // A connection to supersede is one of them, so this cannot go below zero.
        let live = (self.conns.len() as u64).wrapping_sub(u64::from(old.is_some()));
        if verdict == AdmitResponse::Capacity || live >= u64::from(self.policy.max_connections) {
            return self.drop_for(DropReasonV2::Capacity);
        }
        // Judged after every H.7 drop, and before anything moves.
        let Some(config) = self.admission.connection_config(allocation) else {
            return self.drop_for(DropReasonV2::AdmissionFault);
        };
        let Ok(reliable_config) = ConfigV2::per_model(Role::Server, config.max_server_to_client)
        else {
            return self.drop_for(DropReasonV2::AdmissionFault);
        };
        let counter = response.counter();
        let Ok(state) = SealedState::new(
            cid,
            blob.s2c_secret(),
            blob.c2s_secret(),
            counter,
            now,
            self.policy.previous_key_grace_ms,
            self.key_update,
            self.integrity_start(),
        ) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let endpoint = match ConnScheduler::endpoint(
            reliable_config,
            self.flush,
            Counter::ZERO,
            counter,
            now,
            self.policy.is_reference(),
        ) {
            Ok(e) => e,
            // C-E16: a refused reservation is capacity.
            Err(crate::reliable::v2::NewEndpointErrorV2::Reserve(_)) => {
                return self.drop_for(DropReasonV2::Capacity);
            }
            Err(crate::reliable::v2::NewEndpointErrorV2::Time(_)) => {
                return self.drop_for(DropReasonV2::Internal);
            }
        };
        // Step 12: H.6 step 5. Only here does the response return its charge (M2-E14): a drop at
        // steps 9-11 repeats freely, since nothing is committed, so it keeps paying for its opens.
        if let Some(c) = charge {
            self.limiter.refund(c);
        }
        #[cfg(test)]
        let closed_after = self.mutation == ServerMutation::ClosedAfterConnected;
        #[cfg(not(test))]
        let closed_after = false;
        if !closed_after && let Some(old) = old {
            self.close_conn(
                old,
                ServerClose::Superseded.wire(),
                CloseOrigin::Local,
                true,
                Some(now),
            );
        }
        if let Some(e) = self.entries.get_mut(&entry_key) {
            e.consumed = true;
        }
        if let Some(list) = self.unconsumed.get_mut(&identity) {
            list.retain(|k| *k != entry_key);
            if list.is_empty() {
                self.unconsumed.remove(&identity);
            }
        }
        if let Some(rate) = config.reliable_rate {
            let bucket = rate.bucket();
            self.transfers.entry(identity).or_insert(TransferBucket {
                bucket: Bucket::full(bucket),
                rate: bucket,
            });
        }
        self.next_conn = self.next_conn.wrapping_add(1);
        let id = self.next_conn;
        let conn = ConnId::new(id);
        let verify_rate = self.policy.verify_rate(config.tick_rate);
        let inbound_rate = self.policy.inbound_rate(config.tick_rate);
        self.conns.insert(
            id,
            Box::new(Conn {
                id: conn,
                identity,
                state,
                endpoint,
                verify: Bucket::full(verify_rate),
                verify_rate,
                inbound: Bucket::full(inbound_rate),
                inbound_rate,
                has_transfer: config.reliable_rate.is_some(),
                last_receive: now,
                path: source,
                local: meta.local,
                unvalidated: None,
                last_validated: source,
                last_validated_local: meta.local,
                last_validated_receive: now,
            }),
        );
        self.by_cid.insert(cid, id);
        self.by_identity.insert(identity, id);
        self.events.push_back(ServerEventV2::Connected {
            conn,
            allocation,
            player,
            user_data: blob.user_data().to_vec(),
        });
        if closed_after && let Some(old) = old {
            self.close_conn(
                old,
                ServerClose::Superseded.wire(),
                CloseOrigin::Local,
                true,
                Some(now),
            );
        }
        handled(DispositionV2::Accept)
    }

    fn integrity_start(&self) -> IntegrityCounter {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            IntegrityCounter::preset_for_test(self.integrity_preset)
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        {
            IntegrityCounter::new()
        }
    }

    /// Pins the cookie and blob keys (test only): C8v2's handshake traces pin each key, its tag and
    /// the blob key's starting `blobCounter` in their header, and the reference policy rotates
    /// neither periodically (the blob key still rotates at its seal limit). The keys `new` drew
    /// are dropped, and wiped by their drop.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn pin_keys_for_test(&mut self, cookie: CookieKeys, blob: BlobKeys) {
        self.cookie_keys = cookie;
        self.blob_keys = blob;
    }

    /// A new connection's failed-verification count (test only; handshake.md §7's hook).
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn preset_integrity_for_test(&mut self, failures: u64) {
        self.integrity_preset = failures;
    }

    /// The core of a connection, so S2's and the 2⁵³ closes are reachable (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn core_for_test(&mut self, conn: ConnId) -> Option<&mut crate::reliable::v2::CoreV2> {
        self.conns
            .get_mut(&conn.get())
            .map(|c| c.endpoint.core_mut())
    }

    /// Charges P.7 step 2.
    fn charge_verify(
        &mut self,
        id: u64,
        on_path: bool,
        source: &Addr,
        len: usize,
        now: Time,
    ) -> Option<VerifyCharge> {
        if self.policy.is_reference() {
            return Some(VerifyCharge::None);
        }
        if !on_path {
            return self
                .limiter
                .take(source, len as u64, now)
                .map(VerifyCharge::Limiter);
        }
        let wu = open_work_units(len);
        let c = self.conns.get_mut(&id)?;
        if c.verify.take(c.verify_rate, now, wu) {
            return Some(VerifyCharge::Conn(wu));
        }
        // Past the connection's bucket a charge falls back to the core's verify pool.
        let pool = self.policy.verify.pool;
        self.verify_pool
            .take(pool, now, wu)
            .then_some(VerifyCharge::Pool(wu))
    }

    fn refund_verify(&mut self, id: u64, charge: VerifyCharge) {
        match charge {
            VerifyCharge::None => {}
            VerifyCharge::Conn(wu) => {
                if let Some(c) = self.conns.get_mut(&id) {
                    let rate = c.verify_rate;
                    c.verify.refund(rate, wu);
                }
            }
            VerifyCharge::Pool(wu) => {
                let pool = self.policy.verify.pool;
                self.verify_pool.refund(pool, wu);
            }
            VerifyCharge::Limiter(c) => self.limiter.refund(c),
        }
    }

    /// P.7, after H.7's gate.
    #[allow(
        clippy::too_many_lines,
        reason = "P.7's steps in their order, one list; split, the order would be harder to check"
    )]
    fn receive_short(&mut self, now: Time, meta: RecvMetaV2, buf: &mut [u8]) -> HandledV2 {
        // The gate: a short header's CID must name a connection, before any AEAD.
        let cid_bytes = buf.get(1..9).and_then(|b| <[u8; 8]>::try_from(b).ok());
        let Some(cid_bytes) = cid_bytes else {
            return self.drop_for(DropReasonV2::Malformed);
        };
        let Some(id) = self.by_cid.get(&Cid(cid_bytes)).copied() else {
            return self.drop_for(DropReasonV2::UnknownCid);
        };
        // Step 1.
        let Ok(header) = read_short_header(buf, Profile::Sealed) else {
            return self.drop_for(DropReasonV2::Malformed);
        };
        let from = meta.from;
        let len = buf.len();
        let on_path = self.conns.get(&id).is_some_and(|c| c.path == from);
        // Step 2, local.
        let Some(charge) = self.charge_verify(id, on_path, &from, len, now) else {
            return self.drop_for(DropReasonV2::VerifyBudget);
        };
        #[cfg(test)]
        if self.mutation == ServerMutation::InboundBeforeOpen
            && let Some(c) = self.conns.get_mut(&id)
        {
            let rate = c.inbound_rate;
            c.inbound
                .take(rate, now, (len as u64).max(INBOUND_MIN_CHARGE));
        }
        // Steps 3–6.
        let Some(c) = self.conns.get_mut(&id) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let opened = match c.state.open(buf, &header, now) {
            Ok(o) => o,
            Err(drop) => {
                let reason = match drop {
                    OpenDrop::Counter => DropReasonV2::Counter,
                    OpenDrop::Replayed => DropReasonV2::Replayed,
                    OpenDrop::OldPhase => DropReasonV2::OldPhase,
                    OpenDrop::Phase => DropReasonV2::Phase,
                    OpenDrop::Forged | OpenDrop::IntegrityLimit => DropReasonV2::Forged,
                    OpenDrop::Internal => DropReasonV2::Internal,
                };
                self.drops.bump(reason);
                if drop == OpenDrop::IntegrityLimit {
                    self.close_conn(
                        id,
                        ServerClose::IntegrityLimit.wire(),
                        CloseOrigin::Local,
                        true,
                        Some(now),
                    );
                }
                return ignore();
            }
        };
        c.last_receive = now;
        c.endpoint.core_mut().note_ecn(meta.ecn);
        let validated_before = c.last_validated_receive;
        if from == c.last_validated {
            c.last_validated_receive = now;
        }
        if on_path && let Some(p) = &mut c.unvalidated {
            p.received = p.received.saturating_add(len as u64);
            p.largest = p.largest.max(len as u64);
        }
        if opened.violation {
            self.close_conn(
                id,
                ServerClose::KeyUpdateViolation.wire(),
                CloseOrigin::Local,
                true,
                Some(now),
            );
            return handled(DispositionV2::Fatal);
        }
        // Step 7, local: only a datagram that passes it returns its verify charge (C7v2).
        let passes = self.policy.is_reference() || {
            let rate = c.inbound_rate;
            let mutated = {
                #[cfg(test)]
                {
                    self.mutation == ServerMutation::InboundBeforeOpen
                }
                #[cfg(not(test))]
                {
                    false
                }
            };
            mutated
                || c.inbound
                    .take(rate, now, (len as u64).max(INBOUND_MIN_CHARGE))
        };
        #[cfg(test)]
        let refund = match self.mutation {
            ServerMutation::RefundEveryAuthenticated => true,
            ServerMutation::NeverRefund => false,
            _ => passes,
        };
        #[cfg(not(test))]
        let refund = passes;
        if refund {
            self.refund_verify(id, charge);
        }
        if !passes {
            self.drops.bump(DropReasonV2::PostAuthLimited);
            return handled(DispositionV2::IgnoreAfterAuth);
        }
        let Some(plain) = buf.get(opened.range.clone()) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        // Step 8.
        let kind_disconnect = matches!(header.packet_type(), Some(PacketTypeV2::Disconnect(_)));
        if kind_disconnect {
            let (reason, malformed) = decoded_close(decode_disconnect(plain, Role::Client));
            if malformed {
                self.drops.bump(DropReasonV2::CloseMalformed);
            }
            self.close_with(id, reason, CloseOrigin::Peer);
            return handled(DispositionV2::Accept);
        }
        // Steps 10–14.
        let Some(c) = self.conns.get_mut(&id) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let ctx = RxCtx {
            counter: opened.counter,
            newest: opened.newest,
            datagram_len: len,
        };
        let feedback_before = c.endpoint.core().stats().feedback_rate;
        let Ok(received) = c.endpoint.receive(plain, ctx, now) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        match received.outcome() {
            RxOutcomeV2::Stale => {
                self.drops.bump(DropReasonV2::Stale);
                return handled(DispositionV2::IgnoreAfterAuth);
            }
            RxOutcomeV2::Fatal(cause) => {
                self.close_conn(
                    id,
                    ServerClose::ProtocolViolation(cause).wire(),
                    CloseOrigin::Local,
                    true,
                    Some(now),
                );
                return handled(DispositionV2::Fatal);
            }
            RxOutcomeV2::Internal => {
                self.close_conn(
                    id,
                    ServerClose::Internal.wire(),
                    CloseOrigin::Local,
                    true,
                    Some(now),
                );
                return handled(DispositionV2::Fatal);
            }
            RxOutcomeV2::Accepted => {}
        }
        let feedback = c
            .endpoint
            .core()
            .stats()
            .feedback_rate
            .wrapping_sub(feedback_before);
        self.note_counts(&received, feedback);
        let Some(c) = self.conns.get_mut(&id) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        for seq in received.acknowledged() {
            if let Ok(counter) = Counter::new(seq) {
                c.state.on_ack(counter);
            }
        }
        // H.9's record of a path response.
        let mut unmatched = 0u64;
        let conn = &mut **c;
        for frame in conn.endpoint.core().path_frames() {
            let PathFrame::Response(data) = frame else {
                continue;
            };
            let matched = conn.unvalidated.as_ref().is_some_and(|p| {
                from == conn.path && p.outstanding.0.iter().flatten().any(|b| b == data)
            });
            if matched {
                conn.unvalidated = None;
                conn.last_validated = from;
                conn.last_validated_local = conn.local;
                conn.last_validated_receive = now;
            } else {
                unmatched = unmatched.wrapping_add(1);
            }
        }
        // Step 15: only an ACCEPTED newest packet moves the path.
        if opened.newest {
            // Replies follow the address the newest packet arrived at, on the path or off it.
            c.local = meta.local;
            if from == c.last_validated {
                c.last_validated_local = meta.local;
            }
        }
        if opened.newest && from != c.path {
            c.path = from;
            let recency = now
                .micros_since(validated_before)
                .is_ok_and(|d| d <= self.inactivity_us);
            c.unvalidated = if from == c.last_validated && recency {
                None
            } else {
                Some(Unvalidated {
                    received: len as u64,
                    sent: 0,
                    largest: len as u64,
                    challenge_sent: false,
                    outstanding: Outstanding([None; OUTSTANDING_CHALLENGES]),
                    outstanding_next: 0,
                    next_challenge: None,
                    started: now,
                    counted_deadline: None,
                })
            };
        }
        let deliveries = c.endpoint.core().has_pending_delivery();
        self.drops.add(DropReasonV2::PathUnmatched, unmatched);
        if deliveries {
            self.delivering = Some(id);
        }
        handled(DispositionV2::Accept)
    }

    fn note_counts(&mut self, r: &ReceivedV2, feedback: u64) {
        self.drops.add(
            DropReasonV2::ExtensionSkipped,
            u64::from(r.extensions_skipped),
        );
        if r.ecn_decreased {
            self.drops.bump(DropReasonV2::EcnDecrease);
        }
        self.drops.add(DropReasonV2::FeedbackRate, feedback);
    }

    fn close_with(&mut self, id: u64, reason: CloseReasonV2, origin: CloseOrigin) {
        let Some(c) = self.conns.remove(&id) else {
            return;
        };
        self.by_cid.remove(&c.state.cid());
        if self.by_identity.get(&c.identity) == Some(&id) {
            self.by_identity.remove(&c.identity);
        }
        if self.delivering == Some(id) {
            self.delivering = None;
        }
        let stats = Box::new(c.endpoint.scheduler().stats_v2(c.endpoint.core()));
        self.events.push_back(ServerEventV2::Closed {
            conn: c.id,
            reason,
            origin,
            stats,
        });
    }

    /// C7v2's canonical state (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn canonical_state(&self) -> CanonicalServerV2 {
        CanonicalServerV2 {
            token_time: self.token_time,
            tokens: self
                .entries
                .iter()
                .map(|(k, e)| CanonicalTokenV2 {
                    key_id: k.0,
                    nonce: k.1,
                    source: e.source,
                    consumed: e.consumed,
                    challenges: e.challenges,
                })
                .collect(),
            connections: self
                .conns
                .values()
                .map(|c| CanonicalConnV2 {
                    conn: c.id,
                    cid: c.state.cid(),
                    allocation: c.identity.0,
                    player: c.identity.1,
                    send_phase: c.state.send_phase(),
                    receive_phase: c.state.receive_phase(),
                    first_m: c.state.first_m().get(),
                    highest: c.state.highest(),
                    path: c.path,
                    validated: c.unvalidated.is_none(),
                    budget: c.unvalidated.as_ref().map(|p| (p.received, p.sent)),
                    holds_previous: c.state.holds_previous(),
                    failures: c.state.failures(),
                })
                .collect(),
        }
    }

    /// Seals `plain` at `counter` on a connection, whatever its state machine would do, for
    /// `take_raw_for_test` (test only): what a peer could send.
    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test only: a failed expectation is the test failing"
    )]
    pub(super) fn seal_raw_for_test(
        &mut self,
        conn: ConnId,
        now: Time,
        counter: u64,
        plain: &[u8],
    ) {
        self.seal_raw_phase_for_test(conn, now, 0, counter, plain);
    }

    /// As `seal_raw_for_test`, under phase `phase` (test only).
    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test only: a failed expectation is the test failing"
    )]
    pub(super) fn seal_raw_phase_for_test(
        &mut self,
        conn: ConnId,
        now: Time,
        phase: u64,
        counter: u64,
        plain: &[u8],
    ) {
        let c = self.conns.get_mut(&conn.get()).expect("a live connection");
        let mut out = alloc::vec![0u8; 1200];
        out[SHORT_HEADER_LEN..SHORT_HEADER_LEN + plain.len()].copy_from_slice(plain);
        let n = c.state.seal_at_phase_for_test(
            ShortKind::Data,
            phase,
            Counter::new(counter).unwrap(),
            now,
            &mut out,
            plain.len(),
        );
        out.truncate(n);
        self.raw_for_test = out;
    }

    /// What `seal_raw_for_test` sealed (test only).
    #[cfg(test)]
    pub(super) fn take_raw_for_test(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.raw_for_test)
    }

    /// The current cookie, to see a rotation (test only).
    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test only: a failed expectation is the test failing"
    )]
    pub(super) fn cookie_for_test(&self) -> [u8; 16] {
        let source = Addr::v4([1, 2, 3, 4], 5).unwrap();
        self.cookie_keys
            .cookie_for(self.protocol_id, &source)
            .unwrap()
            .1
    }

    /// Plants the per-key integrity count on a connection, the control of the across-keys test.
    #[cfg(test)]
    pub(super) fn plant_per_key_integrity(&mut self, conn: ConnId) {
        if let Some(c) = self.conns.get_mut(&conn.get()) {
            c.state.per_key_integrity = true;
        }
    }

    /// A CID bucket's whole tokens (test only).
    #[cfg(test)]
    pub(super) fn cid_tokens_for_test(&mut self, cid: Cid, now: Time) -> u64 {
        self.limiter.cid_tokens_for_test(cid, now)
    }

    /// The allocation budgets and transfer buckets held (test only).
    #[cfg(test)]
    pub(super) fn reclaim_counts_for_test(&self) -> (usize, usize) {
        (self.allocation_budgets.len(), self.transfers.len())
    }

    /// A transfer bucket's whole tokens (test only).
    #[cfg(test)]
    pub(super) fn transfer_tokens_for_test(
        &mut self,
        identity: (AllocationId, PlayerId),
        now: Time,
    ) -> Option<u64> {
        self.transfers
            .get_mut(&identity)
            .map(|t| t.bucket.available(t.rate, now))
    }

    /// Plants a mutation, the guards' controls (test only).
    #[cfg(test)]
    pub(super) fn set_mutation(&mut self, m: ServerMutation) {
        self.mutation = m;
    }

    /// A connection's verify bucket, in whole work units (test only).
    #[cfg(test)]
    pub(super) fn verify_tokens(&self, conn: ConnId) -> Option<u128> {
        self.conns
            .get(&conn.get())
            .map(|c| c.verify.tokens_for_test())
    }

    /// A connection's inbound bucket, in whole bytes (test only).
    #[cfg(test)]
    pub(super) fn inbound_tokens(&self, conn: ConnId) -> Option<u128> {
        self.conns
            .get(&conn.get())
            .map(|c| c.inbound.tokens_for_test())
    }
}

struct EntryPlan {
    key: TokenKey,
    exists: bool,
    evict: Option<TokenKey>,
    /// Step 15's entries past retention, freed with the record (the datagram commits).
    dead: Vec<TokenKey>,
    source: Addr,
    expires_at: u32,
    identity: IdentityKey,
}

enum Sent1 {
    Datagram(TransmitV2),
    Nothing,
    Closed,
}

/// A received Disconnect's reading: what `Closed` reports, and whether it was `close_malformed`.
pub(super) const fn decoded_close(d: DecodedClose) -> (CloseReasonV2, bool) {
    match d {
        DecodedClose::Reason(r) => (CloseReasonV2::Wire(r), false),
        DecodedClose::GenericViolation { cause } => {
            (CloseReasonV2::GenericViolation { cause }, false)
        }
        DecodedClose::GenericExhausted { which } => {
            (CloseReasonV2::GenericExhausted { which }, false)
        }
        DecodedClose::Unknown { code } => (CloseReasonV2::UnknownClose { code }, false),
        DecodedClose::Malformed { code } => (CloseReasonV2::CloseMalformed { code }, true),
    }
}

/// C7v2's canonical state (test only).
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalServerV2 {
    /// Token time.
    pub token_time: UnixMs,
    /// The used-token entries.
    pub tokens: Vec<CanonicalTokenV2>,
    /// The connections.
    pub connections: Vec<CanonicalConnV2>,
}

/// One used-token entry (test only).
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTokenV2 {
    /// `keyId`.
    pub key_id: u32,
    /// The nonce.
    pub nonce: [u8; 12],
    /// The bound source.
    pub source: Addr,
    /// Whether a connection consumed it.
    pub consumed: bool,
    /// Challenges sent.
    pub challenges: u32,
}

/// One connection (test only).
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalConnV2 {
    /// The handle.
    pub conn: ConnId,
    /// The CID.
    pub cid: Cid,
    /// Its allocation.
    pub allocation: AllocationId,
    /// Its identity.
    pub player: PlayerId,
    /// The send phase.
    pub send_phase: u64,
    /// The receive phase.
    pub receive_phase: u64,
    /// `first_m`.
    pub first_m: u64,
    /// H.
    pub highest: Option<u64>,
    /// Where it sends.
    pub path: Addr,
    /// Whether that path is validated.
    pub validated: bool,
    /// (received, sent) on an unvalidated path.
    pub budget: Option<(u64, u64)>,
    /// Whether a previous key is held.
    pub holds_previous: bool,
    /// Failed verifications.
    pub failures: u64,
}

/// A B-tree node's bytes besides its 11 entries: parent pointer, two `u16`s, padding.
const NODE_HEADER: usize = 24;
/// An internal node's 12 child pointers.
const NODE_EDGES: usize = 96;

/// One entry's share of a `BTreeMap` of `entry`-byte entries, past its roots (M2-E17): every other
/// leaf holds at least 5 of its 11 entries, and at most one internal node stands per 25 entries.
/// Pinned against gross allocation, over `n`, in `tests/conn_v2_reservation.rs`.
#[must_use]
pub const fn map_share_bytes(entry: usize) -> u64 {
    let node = entry.wrapping_mul(11).wrapping_add(NODE_HEADER);
    node.div_ceil(5)
        .wrapping_add(node.wrapping_add(NODE_EDGES).div_ceil(25)) as u64
}

/// A `BTreeMap`'s nodes outside [`map_share_bytes`]: its root leaf and root internal node, which hold
/// fewer entries than the share assumes.
#[must_use]
pub const fn map_root_bytes(entry: usize) -> u64 {
    let node = entry.wrapping_mul(11).wrapping_add(NODE_HEADER);
    node.wrapping_mul(2).wrapping_add(NODE_EDGES) as u64
}

/// The shard's one term for its endpoint's nine maps' roots (M2-E17; the expiry index, review
/// C-new-3): reserved once, not per connection or per allocation.
#[must_use]
pub const fn shard_map_bytes() -> u64 {
    map_root_bytes(size_of::<(TokenKey, TokenEntry)>())
        .wrapping_add(map_root_bytes(size_of::<(u32, TokenKey)>()))
        .wrapping_add(map_root_bytes(
            size_of::<(IdentityKey, VecDeque<TokenKey>)>(),
        ))
        .wrapping_add(map_root_bytes(size_of::<(AllocationId, u32)>()))
        .wrapping_add(map_root_bytes(size_of::<(
            AllocationId,
            (Bucket, BucketRate),
        )>()))
        .wrapping_add(map_root_bytes(size_of::<(IdentityKey, TransferBucket)>()))
        .wrapping_add(map_root_bytes(size_of::<(u64, Box<Conn>)>()))
        .wrapping_add(map_root_bytes(size_of::<(Cid, u64)>()))
        .wrapping_add(map_root_bytes(size_of::<(IdentityKey, u64)>()))
}

/// One connection's share of `conns`, `by_cid` and `by_identity`.
const CONN_MAP_BYTES: u64 = map_share_bytes(size_of::<(u64, Box<Conn>)>())
    .wrapping_add(map_share_bytes(size_of::<(Cid, u64)>()))
    .wrapping_add(map_share_bytes(size_of::<(IdentityKey, u64)>()));

/// One server connection's whole reservation, for C15v2's `reservation()` and C19's memory budget
/// (M2-E17): the reliable core's stores, the scheduler's, the breaker's, the boxed `Conn` itself and
/// its share of the endpoint's maps. A `send_shared` body a stalled client pins is on top of this: one
/// generation per connection, [`pinned_generation_bytes`], which a session's figure adds. Pinned against a counting allocator in
/// `tests/conn_v2_reservation.rs`.
///
/// # Errors
/// [`ConfigErrorV2::Reliable`] for a maximum the per-model `Config` refuses.
pub fn connection_reservation(config: &ConnectionConfig) -> Result<u64, ConfigErrorV2> {
    let reliable = ConfigV2::per_model(Role::Server, config.max_server_to_client)
        .map_err(ConfigErrorV2::Reliable)?;
    Ok(crate::reliable::v2::CoreV2::reservation(&reliable)
        .wrapping_add(crate::reliable::v2::FlushSchedulerV2::reservation(
            &reliable,
        ))
        .wrapping_add(crate::reliable::v2::Breaker::<
            crate::reliable::v2::FlushSchedulerV2,
        >::reservation(&reliable))
        .wrapping_add(size_of::<Conn>() as u64)
        .wrapping_add(CONN_MAP_BYTES))
}

/// The bytes a stalled client pins beyond its connection's reservation: one generation of a shared body,
/// if some chunk of `prefix || body` lies wholly in the body (C13, M2-E17). A body the ring holds
/// whole pins nothing. A distinct generation per connection is the worst case: each client stalls at
/// its own tick, and the caches hold only the newest two.
#[must_use]
pub const fn pinned_generation_bytes(prefix_len: usize, body_len: usize) -> u64 {
    let chunk = crate::reliable::v2::GUARANTEED_CHUNK_V2;
    let first_external = prefix_len.div_ceil(chunk).wrapping_mul(chunk);
    if first_external >= prefix_len.wrapping_add(body_len) {
        return 0;
    }
    // `Rc<[u8]>`: two counts, then the bytes, rounded up to their alignment.
    body_len.wrapping_add(16).next_multiple_of(8) as u64
}

/// One used-token entry's share of the core-wide record (H.6; C19's partition share, M2-E17): the
/// entry, its expiry index slot (review C-new-3), its identity's unconsumed list and their map nodes
/// at the B-tree's worst fill.
#[must_use]
pub const fn used_token_entry_bytes() -> u64 {
    let list = IDENTITY_TOKEN_CAP.wrapping_mul(size_of::<TokenKey>());
    map_share_bytes(size_of::<(TokenKey, TokenEntry)>())
        .wrapping_add(map_share_bytes(size_of::<(u32, TokenKey)>()))
        .wrapping_add(map_share_bytes(
            size_of::<(IdentityKey, VecDeque<TokenKey>)>(),
        ))
        .wrapping_add(list as u64)
}

/// One transfer bucket's bytes, with its map node at worst fill: reclaimed when full and idle (M2-E15).
#[must_use]
pub const fn transfer_bucket_bytes() -> u64 {
    map_share_bytes(size_of::<(IdentityKey, TransferBucket)>())
}

/// One allocation budget's bytes, with its map node at worst fill: reclaimed when full (M2-E15).
#[must_use]
pub const fn allocation_budget_bytes() -> u64 {
    map_share_bytes(size_of::<(AllocationId, (Bucket, BucketRate))>())
}
