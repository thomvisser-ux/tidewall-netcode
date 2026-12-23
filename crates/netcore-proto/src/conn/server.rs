//! The sans-IO server (CONTRACTS.md C7; PROTOCOL §Handshake, §Receive processing).
//!
//! # Receive path
//!
//! Rule 1 (size), then rule 2 (the state gate: a connected address takes Data and
//! Disconnect; any other address takes ConnectRequest, plus ChallengeResponse while it holds
//! live handshake state), then rule 3 (the sealed header) for sealed types, then the
//! per-type steps in PROTOCOL's order. The first failing check decides the disposition, and
//! no unauthenticated datagram changes connection or handshake state.
//!
//! **ConnectRequest** runs WP3's sequence: `ConnectRequest::decode`, the protocolId,
//! `check_token_time` against the server's token time (C7 owns token time and the order),
//! the step-4 limiter, then `open_token` in the server's own `TokenScratch`, borrowed field
//! by field beside the key and the public address. The opened token lives inside one block
//! and drops, wiping the scratch, before `handle_datagram` returns; the handshake state keeps
//! its own copies of the two keys, which wipe themselves on drop (C2).
//!
//! **Atomicity.** The `now` check, every derived deadline and the token time are computed
//! before anything changes. The one draw (step 11's 24 bytes, erratum C-E5) comes after
//! every check, and a refused draw rolls the step-4 charge back, so an `Err` processed no
//! datagram: it raises no token time and changes nothing (C7). Each policy bucket a path
//! charges is restored exactly when the datagram turns out to be authentic (the verify
//! budget's refund) or the call fails.
//!
//! # Transmit path
//!
//! Each `poll_transmit` writes one datagram: an owed Challenge (handshake states in address
//! order), else a closing connection's next Disconnect copy, else one connection's Data
//! packet, the connections served round-robin from a rotating cursor, each charged only its
//! own bytes by its scheduler. A `SendLimit` (S2), an `InvalidPlan`, a counter at 2⁵³ or a
//! seal refused there closes the connection instead (C7), with Disconnect when a counter
//! remains.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU64;
use core::ops::Bound;

use zeroize::Zeroize;

use super::addr::PolicyAddr;
use super::drops::{DropReason, Drops};
use super::error::{CloseReason, ConfigError, ConnError, SendError};
use super::policy::{
    HandshakeLimiter, LimiterKey, LimiterOutcome, LocalPolicy, TokenBucket, VerifyCharge,
    verify_refund, verify_take,
};
use super::{
    CHALLENGE_LEN, ConnScheduler, DEFAULT_FLUSH_INTERVAL_US, DEFAULT_MAX_C2S,
    DEFAULT_RELIABLE_QUEUE_BYTES, DEFAULT_UNRELIABLE_QUEUE_BYTES, DISCONNECT_COPIES,
    InactivityTimeout, RecvMeta, Reliability, Sent, Transmit, counter_start, expiry_ms,
    millis_to_micros, new_endpoint, reliable_config, transmit_headroom_us,
};
use crate::reliable::{
    self, Delivery, Endpoint, FlushConfig, MIN_SEND_HISTORY, NewEndpointError, PollError,
};
use crate::replay::Window;
use crate::token::{DEFAULT_MAX_TTL_MS, TokenScratch, check_token_time, open_token};
use crate::wire::{
    self, COUNTER_LIMIT, ConnectRequest, HEADER_LEN, Key, MAX_DATAGRAM, MAX_PLAINTEXT, NONCE_LEN,
    PacketType, SEALED_OVERHEAD, SealedType, WireError,
};
use crate::{ConnId, Disposition, Entropy, MonotonicGuard, SendBudget, Time, UnixMs};

/// The longest configured public address (PROTOCOL §Connect token).
const MAX_PUBLIC_ADDRESS: usize = 256;
/// The server's one protocol draw per handshake state: 8 bytes of counter start, then the
/// 16-byte challenge (C7, erratum C-E5).
const SERVER_DRAW: usize = 24;
/// An empty Disconnect's datagram length.
const DISCONNECT_DATAGRAM: u64 = 25;

/// A server's configuration (C7). Build it with [`ServerConfig::new`], then set the fields
/// to change from their defaults.
#[derive(Debug)]
#[non_exhaustive]
pub struct ServerConfig {
    /// The token key, shared with the issuer.
    pub token_key: Key,
    /// The configured public address: 1..=256 opaque bytes that a token's address must equal
    /// bytewise (ConnectRequest step 6).
    pub public_address: Vec<u8>,
    /// The protocolId.
    pub protocol_id: u32,
    /// The deployment's `maxTtl`, ms (30 000 unless configured).
    pub max_ttl_ms: u32,
    /// The client → server maximum the session declares (16 KiB unless declared, ≤ 1 MiB).
    pub max_c2s: u32,
    /// A cap on the reliable messages this server sends (S6 is an upper bound: at most
    /// PROTOCOL's server → client maximum, 1 MiB, the default). Clients always receive up to
    /// 1 MiB (RX3), so a lower cap only limits what this server submits.
    pub max_s2c: u32,
    /// C6's send history (≥ 256).
    pub send_history: u32,
    /// C6's reliable-queue bound, in bytes.
    pub reliable_queue_bytes: u32,
    /// C6's unreliable-queue bound, in bytes.
    pub unreliable_queue_bytes: u32,
    /// The scheduler's flush interval, µs.
    pub flush_interval_us: NonZeroU64,
    /// The inactivity timeout (S8: at least 5000 ms).
    pub inactivity: InactivityTimeout,
    /// The local policy.
    pub policy: LocalPolicy,
}

impl ServerConfig {
    /// A configuration with every other value at its default.
    #[must_use]
    pub fn new(token_key: Key, public_address: &[u8], protocol_id: u32) -> Self {
        Self {
            token_key,
            public_address: public_address.to_vec(),
            protocol_id,
            max_ttl_ms: DEFAULT_MAX_TTL_MS,
            max_c2s: DEFAULT_MAX_C2S,
            max_s2c: reliable::MAX_MESSAGE,
            send_history: MIN_SEND_HISTORY,
            reliable_queue_bytes: DEFAULT_RELIABLE_QUEUE_BYTES,
            unreliable_queue_bytes: DEFAULT_UNRELIABLE_QUEUE_BYTES,
            flush_interval_us: DEFAULT_FLUSH_INTERVAL_US,
            inactivity: InactivityTimeout::MIN,
            policy: LocalPolicy::default(),
        }
    }
}

/// A server event (C7), owned.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerEvent {
    /// ChallengeResponse step 6 created a connection. Queued in an earlier call than any
    /// delivery or `Closed` for it.
    Connected {
        /// Its handle.
        conn: ConnId,
        /// The token's clientId.
        client_id: u32,
        /// The token's userData (at most 256 bytes).
        user_data: Vec<u8>,
    },
    /// A connection closed.
    Closed {
        /// Its handle, unknown from now on.
        conn: ConnId,
        /// Why.
        reason: CloseReason,
    },
}

/// One handshake state (PROTOCOL §Handshake). Its `Debug` prints the challenge's and
/// userData's lengths, never their bytes (review S1); the keys print as `Key(..)`.
struct Handshake {
    nonce: [u8; NONCE_LEN],
    client_id: u32,
    user_data: Vec<u8>,
    c2s: Key,
    s2c: Key,
    challenge: [u8; CHALLENGE_LEN],
    /// The attempt's one counter sequence: its Challenges, then the connection's packets.
    counter: u64,
    /// The discard time (local); `None` under the reference policy.
    expires: Option<Time>,
    verify: TokenBucket,
    /// A ConnectRequest asked for a Challenge that `poll_transmit` has not yet sealed.
    challenge_owed: bool,
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("client_id", &self.client_id)
            .field("user_data_len", &self.user_data.len())
            .field("challenge_len", &self.challenge.len())
            .field("counter", &self.counter)
            .field("expires", &self.expires)
            .field("challenge_owed", &self.challenge_owed)
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// Whether the state still exists at `now` (it is discarded at its expiry).
    fn live(&self, now: Time) -> bool {
        self.expires.is_none_or(|e| now < e)
    }
}

/// One connection.
#[derive(Debug)]
struct Connection<A> {
    addr: A,
    client_id: u32,
    c2s: Key,
    s2c: Key,
    /// The next counter to seal; below 2⁵³ while sealing is possible.
    counter: u64,
    /// The connection's one replay window (never cloned into a second owner).
    window: Window,
    endpoint: Endpoint<ConnScheduler>,
    verify: TokenBucket,
    post_auth: TokenBucket,
    /// The inactivity deadline: the last authenticated packet plus the timeout.
    inactive_at: Time,
}

/// A closed connection's remaining Disconnect copies.
#[derive(Debug)]
struct Closing<A> {
    to: A,
    key: Key,
    counter: u64,
    copies: u8,
}

/// A used-token record entry: the token is bound to the source that first presented it
/// (PROTOCOL §Handshake). Only the canonical-state accessor reads the fields back; the
/// checks consult the record's keys, and step 7's address binding lives in the handshake
/// state.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(any(test, feature = "test-hooks")),
    allow(dead_code, reason = "read back only by the canonical-state accessor")
)]
struct Used<A> {
    source: A,
    expires_at: u32,
}

/// The times a call may need, computed before anything changes.
#[derive(Clone, Copy, Debug)]
struct Deadlines {
    inactive_at: Time,
    handshake_expires: Option<Time>,
}

/// One connection's turn at `poll_transmit`.
enum Turn<A> {
    /// It wrote a datagram.
    Sent(Transmit<A>),
    /// Nothing due.
    Idle,
    /// It closed.
    Closed,
}

/// The sans-IO server (C7). `A` is the address type.
#[derive(Debug)]
pub struct Server<A> {
    protocol_id: u32,
    token_key: Key,
    public_address: Box<[u8]>,
    max_ttl_ms: u32,
    reliable: reliable::Config,
    flush: FlushConfig,
    inactivity_us: u64,
    transmit_headroom_us: u64,
    policy: LocalPolicy,
    limiter: Option<HandshakeLimiter>,
    shared_verify: TokenBucket,
    /// The pool that alone pays for implausible counters (review S3).
    implausible_verify: TokenBucket,
    scratch: TokenScratch,
    clock: MonotonicGuard,
    /// The last committed `now` (the guard's, as a plain value).
    now: Time,
    token_time: UnixMs,
    connections_created: u64,
    conns: BTreeMap<ConnId, Connection<A>>,
    by_addr: BTreeMap<A, ConnId>,
    by_client: BTreeMap<u32, ConnId>,
    handshakes: BTreeMap<A, Handshake>,
    used: BTreeMap<[u8; NONCE_LEN], Used<A>>,
    used_by_expiry: BTreeSet<(u32, [u8; NONCE_LEN])>,
    closing: VecDeque<Closing<A>>,
    events: VecDeque<ServerEvent>,
    /// The connection the last datagram gave deliveries, if any. Only one can have any:
    /// `handle_datagram` refuses while one is pending. Whether it still has some is its
    /// endpoint's own answer, never a separate count.
    delivering: Option<ConnId>,
    cursor: Option<ConnId>,
    drops: Drops,
}

impl<A: Copy + Ord + PolicyAddr> Server<A> {
    /// A server at `now`. Under the production policy it draws the limiter's 16-byte key
    /// from `policy_entropy`, never from a protocol stream (C7); the reference policy draws
    /// nothing.
    ///
    /// # Errors
    /// [`ConfigError`]: a public address outside 1..=256 bytes, invalid C6 values, a limiter
    /// table too large, `now` too close to the end of time, or a refused policy draw.
    pub fn new<E: Entropy + ?Sized>(
        config: ServerConfig,
        policy_entropy: &mut E,
        now: Time,
    ) -> Result<Self, ConfigError> {
        if config.public_address.is_empty() || config.public_address.len() > MAX_PUBLIC_ADDRESS {
            return Err(ConfigError::PublicAddressLength);
        }
        let reliable = reliable_config(
            config.max_s2c,
            config.max_c2s,
            config.send_history,
            config.reliable_queue_bytes,
            config.unreliable_queue_bytes,
        )?;
        let transmit_headroom_us =
            transmit_headroom_us(config.flush_interval_us).ok_or(ConfigError::TimeOverflow)?;
        let policy = config.policy;
        let limiter = if policy.is_reference() {
            None
        } else {
            if policy.limiter.slots_log2 > super::MAX_LIMITER_SLOTS_LOG2 {
                return Err(ConfigError::LimiterSlots);
            }
            let key = LimiterKey::draw(policy_entropy).map_err(ConfigError::Entropy)?;
            Some(
                HandshakeLimiter::new(&policy.limiter, key, now)
                    .ok_or(ConfigError::LimiterSlots)?,
            )
        };
        let mut clock = MonotonicGuard::new();
        clock.advance(now).map_err(|_| ConfigError::TimeOverflow)?;
        Ok(Self {
            protocol_id: config.protocol_id,
            token_key: config.token_key,
            public_address: config.public_address.into_boxed_slice(),
            max_ttl_ms: config.max_ttl_ms,
            reliable,
            flush: FlushConfig::new(config.flush_interval_us),
            inactivity_us: config.inactivity.as_micros(),
            transmit_headroom_us,
            policy,
            limiter,
            shared_verify: TokenBucket::new(policy.verify.shared, now),
            implausible_verify: TokenBucket::new(policy.verify.implausible, now),
            scratch: TokenScratch::new(),
            clock,
            now,
            token_time: UnixMs::from_millis(0),
            connections_created: 0,
            conns: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            by_client: BTreeMap::new(),
            handshakes: BTreeMap::new(),
            used: BTreeMap::new(),
            used_by_expiry: BTreeSet::new(),
            closing: VecDeque::new(),
            events: VecDeque::new(),
            delivering: None,
            cursor: None,
            drops: Drops::default(),
        })
    }

    // ---- receive ------------------------------------------------------------------------

    /// Processes one received datagram (PROTOCOL §Receive processing) and returns its
    /// disposition. `buf` is the datagram; it may be decrypted in place.
    ///
    /// On `Ok`, `unix` has raised the token time before any check, whatever the
    /// disposition (PROTOCOL §Connect token › Validity).
    ///
    /// # Errors
    /// [`ConnError::Backward`] for a `now` below one already supplied,
    /// [`ConnError::TimeOverflow`] when `now` leaves no room for a deadline, and
    /// [`ConnError::Entropy`] when the step-11 draw is refused, and
    /// [`ConnError::Undrained`] while any connection's delivery is still pending (checked
    /// first, before the datagram is read: drain [`poll_delivery`](Self::poll_delivery)
    /// and resubmit the same bytes). An `Err` processed no datagram: nothing changes,
    /// token time included.
    pub fn handle_datagram<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        meta: RecvMeta<A>,
        buf: &mut [u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        if self.has_pending_delivery() {
            return Err(ConnError::Undrained);
        }
        let mut clock = self.clock;
        clock.advance(now)?;
        let token_time = self.token_time.max(unix);
        let deadlines = self.deadlines(now)?;
        let disposition = self.receive(now, token_time, deadlines, meta.from, buf, entropy)?;
        self.clock = clock;
        self.now = now;
        self.token_time = token_time;
        self.prune_used();
        Ok(disposition)
    }

    /// Every deadline a receive may set, so none can overflow after a change.
    fn deadlines(&self, now: Time) -> Result<Deadlines, ConnError> {
        // A new connection's scheduler needs `now + 100 ms`.
        now.checked_add_micros(reliable::S7_INTERVAL_US)?;
        let handshake_expires = if self.policy.is_reference() {
            None
        } else {
            Some(now.checked_add_micros(millis_to_micros(self.policy.handshake_lifetime_ms.get()))?)
        };
        Ok(Deadlines {
            inactive_at: now.checked_add_micros(self.inactivity_us)?,
            handshake_expires,
        })
    }

    /// Rules 1 and 2, then the per-type path.
    fn receive<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        token_time: UnixMs,
        deadlines: Deadlines,
        from: A,
        buf: &mut [u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        // Rule 1, before any limiter, replay check or AEAD.
        let Some(&type_byte) = buf.first() else {
            return Ok(self.ignore(DropReason::Size));
        };
        if buf.len() > MAX_DATAGRAM {
            return Ok(self.ignore(DropReason::Size));
        }
        // Rule 2.
        if let Some(&id) = self.by_addr.get(&from) {
            return self.receive_connected(id, type_byte, now, deadlines, buf);
        }
        match PacketType::from_byte(type_byte) {
            Some(PacketType::ConnectRequest) => {
                self.receive_connect_request(now, token_time, deadlines, from, buf, entropy)
            }
            Some(PacketType::ChallengeResponse)
                if self.handshakes.get(&from).is_some_and(|h| h.live(now)) =>
            {
                self.receive_challenge_response(now, deadlines, from, buf)
            }
            _ => Ok(self.ignore(DropReason::StateGate)),
        }
    }

    /// Counts a drop and returns IGNORE.
    fn ignore(&mut self, reason: DropReason) -> Disposition {
        self.drops.bump(reason);
        Disposition::Ignore
    }

    /// PROTOCOL ConnectRequest steps 1–11.
    fn receive_connect_request<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        token_time: UnixMs,
        deadlines: Deadlines,
        from: A,
        buf: &[u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        // Step 1.
        let Ok(request) = ConnectRequest::decode(buf) else {
            return Ok(self.ignore(DropReason::Malformed));
        };
        // Step 2, silently.
        if request.protocol_id() != self.protocol_id {
            return Ok(self.ignore(DropReason::WrongProtocol));
        }
        // Step 3, on the cleartext expiresAt against the (already raised) token time.
        let Ok(timely) = check_token_time(&request, token_time, self.max_ttl_ms) else {
            return Ok(self.ignore(DropReason::TokenTime));
        };
        // Step 4 (local).
        let charge = match &mut self.limiter {
            None => None,
            Some(limiter) => match limiter.take(from.key_bytes(), now)? {
                LimiterOutcome::Charged(c) => Some(c),
                LimiterOutcome::Spent => return Ok(self.ignore(DropReason::HandshakeBudget)),
                LimiterOutcome::Internal => return Ok(self.ignore(DropReason::Internal)),
            },
        };
        // Steps 5 and 6, in the server's scratch. The opened token lives only in this
        // block: it drops, wiping the scratch, before the call returns.
        let opened = open_token(
            &self.token_key,
            &timely,
            &self.public_address,
            &mut self.scratch,
        );
        let Ok(token) = opened else {
            self.drops.bump(DropReason::TokenRejected);
            return Ok(Disposition::Ignore);
        };
        let nonce = *request.nonce();
        let here = self.handshakes.get_mut(&from).filter(|h| h.live(now));
        // Step 7: this token's live handshake state at this address retransmits its
        // Challenge from that state, at its next counter.
        if let Some(h) = here
            && h.nonce == nonce
        {
            h.challenge_owed = true;
            return Ok(Disposition::Accept);
        }
        if self.used.contains_key(&nonce) {
            self.drops.bump(DropReason::UsedToken);
            return Ok(Disposition::Ignore);
        }
        // Step 8: no displacement.
        if self.handshakes.get(&from).is_some_and(|h| h.live(now)) {
            self.drops.bump(DropReason::Displacement);
            return Ok(Disposition::Ignore);
        }
        // Step 9.
        if self.by_client.contains_key(&token.client_id()) {
            self.drops.bump(DropReason::ClientIdInUse);
            return Ok(Disposition::Ignore);
        }
        // Step 10 (local): a free connection slot and room under the handshake-state cap.
        if !self.policy.is_reference() {
            let live = self.handshakes.values().filter(|h| h.live(now)).count();
            if !below(self.conns.len(), self.policy.max_connections.get())
                || !below(live, self.policy.max_handshakes.get())
            {
                self.drops.bump(DropReason::Capacity);
                return Ok(Disposition::Ignore);
            }
        }
        // Step 11: the one protocol draw (C7, erratum C-E5), after every check. A refusal
        // is an implementation fault: the step-4 charge is rolled back and nothing changes.
        let mut draw = [0u8; SERVER_DRAW];
        if let Err(e) = entropy.fill(&mut draw) {
            if let (Some(limiter), Some(c)) = (&mut self.limiter, charge) {
                limiter.rollback(c);
            }
            return Err(e.into());
        }
        let (start, challenge) = draw.split_at(8);
        let mut start_bytes = [0u8; 8];
        start_bytes.copy_from_slice(start);
        let mut challenge_bytes = [0u8; CHALLENGE_LEN];
        challenge_bytes.copy_from_slice(challenge);
        draw.zeroize();
        let state = Handshake {
            nonce,
            client_id: token.client_id(),
            user_data: token.user_data().to_vec(),
            c2s: token.c2s_key().clone(),
            s2c: token.s2c_key().clone(),
            challenge: challenge_bytes,
            counter: counter_start(start_bytes),
            expires: deadlines.handshake_expires,
            verify: TokenBucket::new(self.policy.verify.handshake, now),
            challenge_owed: true,
        };
        drop(token);
        // Discarded states (past their lifetime) go now, so the map holds at most the cap.
        self.handshakes.retain(|_, h| h.live(now));
        self.handshakes.insert(from, state);
        let expires_at = request.expires_at();
        self.used.insert(
            nonce,
            Used {
                source: from,
                expires_at,
            },
        );
        self.used_by_expiry.insert((expires_at, nonce));
        Ok(Disposition::Accept)
    }

    /// PROTOCOL ChallengeResponse steps 1–6 (the address holds live handshake state).
    fn receive_challenge_response(
        &mut self,
        now: Time,
        deadlines: Deadlines,
        from: A,
        buf: &mut [u8],
    ) -> Result<Disposition, ConnError> {
        // Rule 3.
        let Ok(header) = wire::read_sealed_header(buf) else {
            return Ok(self.ignore(DropReason::SealedHeader));
        };
        let Some(hs) = self.handshakes.get_mut(&from) else {
            return Ok(self.ignore(DropReason::Internal));
        };
        // Step 1 (local).
        let charge = if self.policy.is_reference() {
            None
        } else {
            match verify_take(&mut hs.verify, &mut self.shared_verify, now)? {
                Some(c) => Some(c),
                None => {
                    self.drops.bump(DropReason::VerifyBudget);
                    return Ok(Disposition::Ignore);
                }
            }
        };
        // Step 2.
        let Ok(range) = wire::open_packet_in_place(buf, self.protocol_id, &hs.c2s) else {
            self.drops.bump(DropReason::Forged);
            return Ok(Disposition::Ignore);
        };
        // Authentic: the verification cost nothing.
        if let Some(c) = charge {
            verify_refund(&mut hs.verify, &mut self.shared_verify, c);
        }
        // Step 3 (authenticated, so the comparison reveals nothing without the key).
        if buf.get(range) != Some(&hs.challenge[..]) {
            self.drops.bump(DropReason::ChallengeMismatch);
            return Ok(Disposition::Ignore);
        }
        // Step 4.
        if self.by_client.contains_key(&hs.client_id) {
            self.drops.bump(DropReason::ClientIdInUse);
            return Ok(Disposition::Ignore);
        }
        // Step 5 (local).
        if !self.policy.is_reference()
            && !below(self.conns.len(), self.policy.max_connections.get())
        {
            self.drops.bump(DropReason::Capacity);
            return Ok(Disposition::Ignore);
        }
        // Step 6. Everything fallible first.
        let Some(next_created) = self.connections_created.checked_add(1) else {
            self.drops.bump(DropReason::Capacity);
            return Ok(Disposition::Ignore);
        };
        // A refused reservation is a capacity refusal, before the handshake state is
        // consumed: the client's next ChallengeResponse can still succeed.
        let endpoint =
            match new_endpoint(self.reliable, self.flush, self.policy.is_reference(), now) {
                Ok(e) => e,
                Err(NewEndpointError::Reserve(_)) => {
                    self.drops.bump(DropReason::Capacity);
                    return Ok(Disposition::Ignore);
                }
                Err(NewEndpointError::Time(e)) => return Err(e.into()),
            };
        let mut window = Window::new();
        if !window.commit(header.counter()) {
            // A fresh window accepts every counter below 2⁵³, which rule 3 checked.
            self.drops.bump(DropReason::Internal);
            return Ok(Disposition::Ignore);
        }
        // Creating the connection consumes the handshake state; its counter passes on.
        let Some(hs) = self.handshakes.remove(&from) else {
            self.drops.bump(DropReason::Internal);
            return Ok(Disposition::Ignore);
        };
        let conn = ConnId::new(self.connections_created);
        self.connections_created = next_created;
        let Handshake {
            client_id,
            user_data,
            c2s,
            s2c,
            counter,
            ..
        } = hs;
        self.conns.insert(
            conn,
            Connection {
                addr: from,
                client_id,
                c2s,
                s2c,
                counter,
                window,
                endpoint,
                verify: TokenBucket::new(self.policy.verify.connection, now),
                post_auth: TokenBucket::new(self.policy.post_auth, now),
                inactive_at: deadlines.inactive_at,
            },
        );
        self.by_addr.insert(from, conn);
        self.by_client.insert(client_id, conn);
        self.events.push_back(ServerEvent::Connected {
            conn,
            client_id,
            user_data,
        });
        Ok(Disposition::Accept)
    }

    /// PROTOCOL Data and Disconnect steps 1–12, for a connected address.
    fn receive_connected(
        &mut self,
        id: ConnId,
        type_byte: u8,
        now: Time,
        deadlines: Deadlines,
        buf: &mut [u8],
    ) -> Result<Disposition, ConnError> {
        // Rule 2: a connected address takes Data and Disconnect only.
        let disconnect = match PacketType::from_byte(type_byte) {
            Some(PacketType::Data) => false,
            Some(PacketType::Disconnect) => true,
            _ => return Ok(self.ignore(DropReason::StateGate)),
        };
        // Rule 3.
        let Ok(header) = wire::read_sealed_header(buf) else {
            return Ok(self.ignore(DropReason::SealedHeader));
        };
        let reference = self.policy.is_reference();
        let Some(conn) = self.conns.get_mut(&id) else {
            return Ok(self.ignore(DropReason::Internal));
        };
        // Step 1 (local): a plausible counter is charged to the connection's bucket and
        // then the shared pool; an implausible one to the implausible-counter pool alone.
        let charge = if reference {
            None
        } else if plausible(&conn.window, header.counter()) {
            match verify_take(&mut conn.verify, &mut self.shared_verify, now)? {
                Some(c) => Some(StepOneCharge::Verify(c)),
                None => {
                    self.drops.bump(DropReason::VerifyBudget);
                    return Ok(Disposition::Ignore);
                }
            }
        } else {
            let before = self.implausible_verify;
            let mut trial = before;
            let paid = trial.take(now)?;
            self.implausible_verify = trial;
            if !paid {
                self.drops.bump(DropReason::ImplausibleCounter);
                return Ok(Disposition::Ignore);
            }
            Some(StepOneCharge::Implausible(before))
        };
        // Step 2. A refused counter keeps its verify charge: the check was work.
        if !conn.window.check(header.counter()) {
            self.drops.bump(DropReason::Replayed);
            return Ok(Disposition::Ignore);
        }
        // Step 3.
        let Ok(range) = wire::open_packet_in_place(buf, self.protocol_id, &conn.c2s) else {
            self.drops.bump(DropReason::Forged);
            return Ok(Disposition::Ignore);
        };
        // Step 5's limit, judged on a copy before anything commits.
        let mut post_auth = conn.post_auth;
        let within_limit = if reference {
            true
        } else {
            match post_auth.take(now) {
                Ok(allowed) => allowed,
                Err(e) => {
                    // Unreachable (the server's clock is at least the bucket's); restore
                    // the charge so the `Err` changes nothing.
                    if let Some(c) = charge {
                        c.refund(
                            &mut conn.verify,
                            &mut self.shared_verify,
                            &mut self.implausible_verify,
                        );
                    }
                    return Err(e.into());
                }
            }
        };
        if let Some(c) = charge {
            c.refund(
                &mut conn.verify,
                &mut self.shared_verify,
                &mut self.implausible_verify,
            );
        }
        // Step 4.
        if !conn.window.commit(header.counter()) {
            self.drops.bump(DropReason::Internal);
            return Ok(Disposition::Ignore);
        }
        conn.inactive_at = deadlines.inactive_at;
        conn.post_auth = post_auth;
        // Step 5.
        if !within_limit {
            self.drops.bump(DropReason::PostAuthLimited);
            return Ok(Disposition::IgnoreAfterAuth);
        }
        // Step 6.
        if disconnect {
            self.close(id, CloseReason::PeerDisconnect, false);
            return Ok(Disposition::Accept);
        }
        // Steps 8–12.
        let Some(plaintext) = buf.get(range) else {
            return Ok(self.ignore(DropReason::Internal));
        };
        // `handle_datagram` refused the datagram while any delivery was pending, so the
        // endpoint cannot refuse it now; if it did, the drop is counted, not hidden.
        let Ok(received) = conn.endpoint.receive(plaintext) else {
            return Ok(self.ignore(DropReason::Internal));
        };
        let disposition = received.disposition();
        match disposition {
            Disposition::Fatal => self.close(id, CloseReason::FatalReceive, true),
            _ => {
                if conn.endpoint.has_pending_delivery() {
                    self.delivering = Some(id);
                }
            }
        }
        Ok(disposition)
    }

    /// Discards used-token entries no check can consult: expiresAt × 1000 ≤ token time.
    fn prune_used(&mut self) {
        while let Some(&(expires_at, nonce)) = self.used_by_expiry.first() {
            if expiry_ms(expires_at) > self.token_time.as_millis() {
                break;
            }
            self.used_by_expiry.pop_first();
            self.used.remove(&nonce);
        }
    }

    /// Closes a connection: forgets it, queues its Disconnect copies when `notify` and a
    /// counter remains, and queues `Closed`.
    fn close(&mut self, id: ConnId, reason: CloseReason, notify: bool) {
        let Some(conn) = self.conns.remove(&id) else {
            return;
        };
        self.by_addr.remove(&conn.addr);
        self.by_client.remove(&conn.client_id);
        if notify && conn.counter < COUNTER_LIMIT {
            while !below(self.closing.len(), self.policy.max_connections.get()) {
                self.closing.pop_front();
                self.drops.bump(DropReason::DisconnectBacklog);
            }
            self.closing.push_back(Closing {
                to: conn.addr,
                key: conn.s2c,
                counter: conn.counter,
                copies: DISCONNECT_COPIES,
            });
        }
        self.events
            .push_back(ServerEvent::Closed { conn: id, reason });
    }

    // ---- transmit -----------------------------------------------------------------------

    /// Writes the next datagram due at `now` into `out` (at least `MAX_DATAGRAM` bytes) and
    /// returns it, or `Ok(None)` when nothing is due.
    ///
    /// # Errors
    /// [`ConnError::Backward`], [`ConnError::TimeOverflow`] (no room above `now` for the
    /// schedulers' deadlines) or [`ConnError::BufferTooSmall`]; nothing changes.
    pub fn poll_transmit(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<Transmit<A>>, ConnError> {
        let mut clock = self.clock;
        clock.advance(now)?;
        now.checked_add_micros(self.transmit_headroom_us)?;
        if out.len() < MAX_DATAGRAM {
            return Err(ConnError::BufferTooSmall);
        }
        self.clock = clock;
        self.now = now;
        if let Some(t) = self.next_challenge(now, budget, out) {
            return Ok(Some(t));
        }
        if let Some(t) = self.next_disconnect(budget, out) {
            return Ok(Some(t));
        }
        Ok(self.next_data(now, budget, out))
    }

    /// An owed Challenge, sealed from its handshake state at its next counter.
    fn next_challenge(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Option<Transmit<A>> {
        let len = datagram_len(CHALLENGE_LEN)?;
        for (addr, hs) in &mut self.handshakes {
            if !hs.challenge_owed || !hs.live(now) {
                continue;
            }
            let Some(next) = hs
                .counter
                .checked_add(1)
                .filter(|_| hs.counter < COUNTER_LIMIT)
            else {
                hs.challenge_owed = false;
                self.drops.bump(DropReason::ChallengeUnsealable);
                continue;
            };
            if !budget.allows(u64::try_from(len).ok()?) {
                return None;
            }
            out.get_mut(HEADER_LEN..HEADER_LEN + CHALLENGE_LEN)?
                .copy_from_slice(&hs.challenge);
            let Ok(written) = wire::seal_packet(
                SealedType::Challenge,
                self.protocol_id,
                hs.counter,
                &hs.s2c,
                out,
                CHALLENGE_LEN,
            ) else {
                hs.challenge_owed = false;
                self.drops.bump(DropReason::ChallengeUnsealable);
                continue;
            };
            budget.charge(u64::try_from(written).ok()?).ok()?;
            hs.counter = next;
            hs.challenge_owed = false;
            return Some(Transmit {
                destination: *addr,
                len: written,
                packet_type: PacketType::Challenge,
            });
        }
        None
    }

    /// A closed connection's next Disconnect copy.
    fn next_disconnect(&mut self, budget: &mut SendBudget, out: &mut [u8]) -> Option<Transmit<A>> {
        while let Some(c) = self.closing.front_mut() {
            let next = c
                .counter
                .checked_add(1)
                .filter(|_| c.counter < COUNTER_LIMIT);
            let (Some(next), Some(copies)) = (next, c.copies.checked_sub(1)) else {
                self.closing.pop_front();
                continue;
            };
            if !budget.allows(DISCONNECT_DATAGRAM) {
                return None;
            }
            let Ok(written) = wire::seal_packet(
                SealedType::Disconnect,
                self.protocol_id,
                c.counter,
                &c.key,
                out,
                0,
            ) else {
                self.closing.pop_front();
                self.drops.bump(DropReason::Internal);
                continue;
            };
            budget.charge(u64::try_from(written).ok()?).ok()?;
            c.counter = next;
            c.copies = copies;
            let to = c.to;
            if copies == 0 {
                self.closing.pop_front();
            }
            return Some(Transmit {
                destination: to,
                len: written,
                packet_type: PacketType::Disconnect,
            });
        }
        None
    }

    /// One Data packet, the connections served round-robin from the rotating cursor.
    fn next_data(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Option<Transmit<A>> {
        let turns = self.conns.len();
        let mut at = self.cursor;
        for _ in 0..turns {
            let id = self.after(at)?;
            at = Some(id);
            match self.turn(id, now, budget, out) {
                Turn::Sent(t) => {
                    self.cursor = Some(id);
                    return Some(t);
                }
                Turn::Idle => {}
                // A close that queued Disconnect copies sends the first one now.
                Turn::Closed => {
                    if let Some(t) = self.next_disconnect(budget, out) {
                        return Some(t);
                    }
                }
            }
        }
        None
    }

    /// The first connection after `at` in handle order, wrapping.
    fn after(&self, at: Option<ConnId>) -> Option<ConnId> {
        let next = match at {
            Some(a) => self
                .conns
                .range((Bound::Excluded(a), Bound::Unbounded))
                .next(),
            None => None,
        };
        next.or_else(|| self.conns.iter().next()).map(|(id, _)| *id)
    }

    /// One connection's turn: its scheduler's packet, sealed in place, or its close.
    fn turn(&mut self, id: ConnId, now: Time, budget: &mut SendBudget, out: &mut [u8]) -> Turn<A> {
        let pid = self.protocol_id;
        let Some(conn) = self.conns.get_mut(&id) else {
            return Turn::Idle;
        };
        // A sender closes rather than seal a counter ≥ 2⁵³; no Disconnect can be sealed.
        let Some(next) = conn
            .counter
            .checked_add(1)
            .filter(|_| conn.counter < COUNTER_LIMIT)
        else {
            self.close(id, CloseReason::CounterExhausted, false);
            return Turn::Closed;
        };
        let Some(body) = out.get_mut(HEADER_LEN..HEADER_LEN + MAX_PLAINTEXT) else {
            return Turn::Idle;
        };
        let polled = conn.endpoint.poll_packet(now, budget, body);
        let (reason, notify) = match polled {
            Ok(None) => return Turn::Idle,
            Ok(Some(len)) => {
                match wire::seal_packet(SealedType::Data, pid, conn.counter, &conn.s2c, out, len) {
                    Ok(written) => {
                        conn.counter = next;
                        return Turn::Sent(Transmit {
                            destination: conn.addr,
                            len: written,
                            packet_type: PacketType::Data,
                        });
                    }
                    Err(WireError::CounterTooLarge) => (CloseReason::CounterExhausted, false),
                    Err(_) => (CloseReason::Internal, true),
                }
            }
            Err(PollError::SendLimit) => (CloseReason::SendLimit, true),
            // A scheduler defect wrote nothing; the connection can make no progress.
            Err(PollError::InvalidPlan) => (CloseReason::Internal, true),
            // Unreachable after `poll_transmit`'s checks (the server's clock bounds every
            // scheduler's, the headroom covers its arithmetic, `out` holds 1200 bytes):
            // an invariant failure closes with its own reason instead of surfacing after
            // other connections changed.
            Err(PollError::Backward | PollError::TimeOverflow | PollError::BufferTooSmall) => {
                (CloseReason::Internal, true)
            }
        };
        self.close(id, reason, notify);
        Turn::Closed
    }

    // ---- timers -------------------------------------------------------------------------

    /// The earliest `now` at which `handle_timeout` or `poll_transmit` has work: every
    /// connection's scheduler deadline and inactivity deadline, every live handshake state's
    /// discard time, and the last `now` while a Challenge or a Disconnect copy is owed.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Time> {
        let owed = !self.closing.is_empty()
            || self
                .handshakes
                .values()
                .any(|h| h.challenge_owed && h.live(self.now));
        let mut t = owed.then_some(self.now);
        for c in self.conns.values() {
            t = earliest(t, Some(c.inactive_at));
            t = earliest(t, c.endpoint.next_deadline());
        }
        for h in self.handshakes.values() {
            t = earliest(t, h.expires);
        }
        t
    }

    /// Runs the timers due at `now`: inactivity closes (S8; no Disconnect) and handshake
    /// discards.
    ///
    /// # Errors
    /// [`ConnError::Backward`]; nothing changes.
    pub fn handle_timeout(&mut self, now: Time) -> Result<(), ConnError> {
        self.clock.advance(now)?;
        self.now = now;
        while let Some(id) = self
            .conns
            .iter()
            .find(|(_, c)| now >= c.inactive_at)
            .map(|(id, _)| *id)
        {
            self.close(id, CloseReason::Inactivity, false);
        }
        self.handshakes.retain(|_, h| h.live(now));
        Ok(())
    }

    // ---- application --------------------------------------------------------------------

    /// Queues a message on a connection (C7).
    ///
    /// # Errors
    /// [`SendError::UnknownConnection`] for a handle that never existed or has closed;
    /// C6's `TooLarge` and `Backpressure`; and `IdsExhausted` (S3), which also closes the
    /// connection.
    pub fn send(
        &mut self,
        conn: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        let c = self
            .conns
            .get_mut(&conn)
            .ok_or(SendError::UnknownConnection)?;
        let sent = match reliability {
            Reliability::Reliable => c.endpoint.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => c.endpoint.send_unreliable(msg).map(Sent::Unreliable),
        };
        match sent {
            Ok(s) => Ok(s),
            Err(reliable::SendError::IdsExhausted) => {
                self.close(conn, CloseReason::IdsExhausted, true);
                Err(SendError::IdsExhausted)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Closes a connection (close reason local `disconnect`), sending Disconnect.
    ///
    /// # Errors
    /// [`SendError::UnknownConnection`].
    pub fn disconnect(&mut self, conn: ConnId) -> Result<(), SendError> {
        if !self.conns.contains_key(&conn) {
            return Err(SendError::UnknownConnection);
        }
        self.close(conn, CloseReason::LocalDisconnect, true);
        Ok(())
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// The bytes a new connection's reliable core reserves under this server's
    /// configuration (test only).
    #[cfg(test)]
    pub(crate) fn reserved_bytes_per_connection_for_test(
        &self,
    ) -> Result<usize, reliable::ReserveError> {
        reliable::Core::new(self.reliable).map(|c| c.reserved_bytes().iter().map(|p| p.1).sum())
    }

    /// Makes connection `conn`'s next delivery meet an invariant fault (test only).
    #[cfg(test)]
    pub(crate) fn fault_next_delivery_for_test(&mut self, conn: ConnId) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.endpoint
                .core_mut_for_test()
                .fault_next_delivery_for_test();
        }
    }

    /// Whether any connection has a delivery still to be polled; `handle_datagram`
    /// refuses with [`ConnError::Undrained`] until none has.
    #[must_use]
    pub fn has_pending_delivery(&self) -> bool {
        self.delivering
            .and_then(|id| self.conns.get(&id))
            .is_some_and(|c| c.endpoint.has_pending_delivery())
    }

    /// The next delivery, borrowed until the next mutating call. Drain it after every
    /// `handle_datagram` (after `poll_event`); the next `handle_datagram` is refused until
    /// it is drained.
    ///
    /// A connection that closed, or whose endpoint meets an invariant fault, has nothing
    /// pending: the endpoint's own state, which `has_pending_delivery` reads, so a drain to
    /// `None` always leaves the next `handle_datagram` free to run.
    pub fn poll_delivery(&mut self) -> Option<(ConnId, Delivery<'_>)> {
        let id = self.delivering?;
        let conn = self.conns.get_mut(&id)?;
        conn.endpoint.poll_delivery().map(|d| (id, d))
    }

    // ---- observation --------------------------------------------------------------------

    /// The token time: the highest Unix time supplied by a call that returned `Ok`.
    #[must_use]
    pub const fn token_time(&self) -> UnixMs {
        self.token_time
    }

    /// The drop counters.
    #[must_use]
    pub const fn drops(&self) -> &Drops {
        &self.drops
    }

    /// The live connections, in handle order.
    pub fn connections(&self) -> impl Iterator<Item = ConnId> + '_ {
        self.conns.keys().copied()
    }

    /// A live connection's peer address.
    #[must_use]
    pub fn peer(&self, conn: ConnId) -> Option<A> {
        self.conns.get(&conn).map(|c| c.addr)
    }

    /// A live connection's clientId.
    #[must_use]
    pub fn client_id(&self, conn: ConnId) -> Option<u32> {
        self.conns.get(&conn).map(|c| c.client_id)
    }

    /// A live connection's reliable-endpoint counters.
    #[must_use]
    pub fn stats(&self, conn: ConnId) -> Option<reliable::Stats> {
        self.conns.get(&conn).map(|c| c.endpoint.stats())
    }

    /// Whether an unreliable message to `conn` is queued unsent (C13's `unreliable_queued`).
    #[must_use]
    pub fn unreliable_queued(&self, conn: ConnId) -> bool {
        self.conns
            .get(&conn)
            .is_some_and(|c| c.endpoint.core().has_unreliable_queued())
    }

    /// Handshake states live at the last `now`.
    #[must_use]
    pub fn handshake_count(&self) -> usize {
        self.handshakes
            .values()
            .filter(|h| h.live(self.now))
            .count()
    }

    /// C7's canonical state (test only, for the C9 trace engine): token time; for each of
    /// `addresses`, its phase, and when connected its clientId and window; and the used
    /// tokens a check can still consult (expiresAt × 1000 > token time), ascending by nonce.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn canonical_state(&self, addresses: &[A]) -> ServerCanonical<A> {
        let now = self.now;
        ServerCanonical {
            token_time: self.token_time,
            addresses: addresses
                .iter()
                .map(|a| {
                    if let Some(c) = self.by_addr.get(a).and_then(|id| self.conns.get(id)) {
                        AddressPhase::Connected {
                            client_id: c.client_id,
                            window: super::CanonicalWindow::of(&c.window),
                        }
                    } else if self.handshakes.get(a).is_some_and(|h| h.live(now)) {
                        AddressPhase::Handshake
                    } else {
                        AddressPhase::None
                    }
                })
                .collect(),
            used_tokens: self
                .used
                .iter()
                .filter(|(_, u)| expiry_ms(u.expires_at) > self.token_time.as_millis())
                .map(|(nonce, u)| UsedTokenEntry {
                    nonce: *nonce,
                    source: u.source,
                    expires_at: u.expires_at,
                })
                .collect(),
        }
    }

    /// Sets a connection's next send counter (unit tests: the 2⁵³ close).
    #[cfg(test)]
    pub(crate) fn set_send_counter(&mut self, conn: ConnId, counter: u64) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.counter = counter;
        }
    }

    /// Sets a handshake state's next send counter (unit tests: the unsealable Challenge).
    #[cfg(test)]
    pub(crate) fn set_handshake_counter(&mut self, from: A, counter: u64) {
        if let Some(h) = self.handshakes.get_mut(&from) {
            h.counter = counter;
        }
    }

    /// A connection's reliable core (unit tests).
    #[cfg(test)]
    pub(crate) fn core(&self, conn: ConnId) -> Option<&reliable::Core> {
        self.conns.get(&conn).map(|c| c.endpoint.core())
    }
}

/// An address's phase in C7's canonical state. Test only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressPhase {
    /// Neither handshake state nor a connection.
    None,
    /// Live handshake state.
    Handshake,
    /// A connection.
    Connected {
        /// Its clientId.
        client_id: u32,
        /// Its window's canonical part, `None` while nothing is committed.
        window: Option<super::CanonicalWindow>,
    },
}

/// A used-token entry in C7's canonical state. Test only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedTokenEntry<A> {
    /// The token's nonce (its identity).
    pub nonce: [u8; NONCE_LEN],
    /// The source address that first presented it.
    pub source: A,
    /// Its expiry, Unix seconds.
    pub expires_at: u32,
}

/// The server's canonical state (C7). Test only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerCanonical<A> {
    /// The token time.
    pub token_time: UnixMs,
    /// One phase per address asked for, in the order asked.
    pub addresses: Vec<AddressPhase>,
    /// The used tokens a check can still consult, ascending by nonce.
    pub used_tokens: Vec<UsedTokenEntry<A>>,
}

/// The largest plausible lead of a counter over the window's H (review S3).
const PLAUSIBLE_LEAD: u64 = 1 << 20;

/// Whether `counter` lies in the connection's plausible range [H − W, H + 2²⁰], H being the
/// window's highest committed counter (policy module docs). Both bounds use checked
/// arithmetic: below W the range starts at 0, and H + 2²⁰ cannot overflow (H < 2⁵³).
fn plausible(window: &Window, counter: u64) -> bool {
    let Some(h) = window.highest() else {
        // A connection's window always holds its ChallengeResponse's counter; with nothing
        // committed every counter is acceptable to it, so none is implausible.
        return true;
    };
    let above_floor = h.checked_sub(Window::W).is_none_or(|lo| counter >= lo);
    let below_ceiling = h.checked_add(PLAUSIBLE_LEAD).is_none_or(|hi| counter <= hi);
    above_floor && below_ceiling
}

/// Which pool paid Data step 1, for the refund when the datagram authenticates.
#[derive(Clone, Copy, Debug)]
enum StepOneCharge {
    /// The connection's bucket or the shared pool.
    Verify(VerifyCharge),
    /// The implausible-counter pool; its previous state.
    Implausible(TokenBucket),
}

impl StepOneCharge {
    /// Restores the state the charge replaced.
    fn refund(
        self,
        own: &mut TokenBucket,
        shared: &mut TokenBucket,
        implausible: &mut TokenBucket,
    ) {
        match self {
            Self::Verify(c) => verify_refund(own, shared, c),
            Self::Implausible(before) => *implausible = before,
        }
    }
}

/// Whether `count` is below `cap`.
fn below(count: usize, cap: u32) -> bool {
    u32::try_from(count).is_ok_and(|c| c < cap)
}

/// A sealed datagram's length for a plaintext of `len` bytes.
const fn datagram_len(len: usize) -> Option<usize> {
    len.checked_add(SEALED_OVERHEAD)
}

/// The earlier of two optional times.
fn earliest(a: Option<Time>, b: Option<Time>) -> Option<Time> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}
