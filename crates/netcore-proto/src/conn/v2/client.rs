//! The v2 client endpoint, sealed profile (PROTOCOL v2 H.6–H.9, P.7; C7v2). One `ClientV2` is one
//! attempt on one client-token entry: a client never reuses a sealed token, `client_random` or its
//! ephemeral secret (H.6). It has no verify or inbound budget: a client's budget would drop States
//! (P.7 step 7).

use alloc::boxed::Box;
use alloc::collections::VecDeque;

use super::super::{InactivityTimeout, Reliability, SendError, Sent, millis_to_micros};
use super::drops::{DropReasonV2, DropsV2};
use super::policy::ClientPolicyV2;
use super::sealed::{ConnScheduler, OpenDrop, SealedState};
use super::server::decoded_close;
use super::{
    ClientClose, ClientWhich, CloseOrigin, CloseReasonV2, ConfigErrorV2, DispositionV2, RecvMetaV2,
    TransmitV2,
};
use crate::conn::ConnError;
use crate::keys::{
    ClientDraw, IntegrityCounter, KeyUpdateThreshold, ScheduleInput, Transcript, agree,
    derive_attempt_secrets, derive_refuse_key, packet_key, public_share, transcript_hash,
};
use crate::link::SharedMessage;
use crate::reliable::v2::{
    ConfigV2, EndpointV2, PathFrame, PollErrorV2, PollLimits, RxCtx, RxOutcomeV2, StatsV2,
    WriteErrorV2,
};
use crate::reliable::{self, DeliveryKind, FlushConfig};
use crate::token::v2::ClientTokenEntryV2;
use crate::wire::MAX_DATAGRAM;
use crate::wire::v2::{
    Addr, Challenge, Cid, CloseReason as WireClose, ConnectRequestFields, CookieField, CookieReply,
    DecodedRefuse, MAX_BLOB, PATH_DATA_LEN, PacketTypeV2, Profile, RANDOM_LEN, Refuse, Role,
    SHARE_LEN, SHORT_HEADER_LEN, ShortKind, Suite, WireError, decode_disconnect,
    decode_refuse_plaintext, encode_disconnect, open_challenge_in_place, open_refuse_in_place,
    read_short_header, seal_challenge_response,
};
use crate::{Counter, Entropy, MonotonicGuard, SendBudget, Time, TimeError};

const RESEND_US: u64 = 100_000;
const MAX_COOKIES: usize = 4;
/// H.7: at most 2 Challenges per 100 ms resend interval reach the DH.
const CHALLENGES_PER_INTERVAL: u8 = 2;
const DISCONNECT_COPIES: u8 = 3;
const MAX_DISCONNECT_DATAGRAM: usize = 33;
/// Path responses owed and not yet sent. The server sends one challenge per packet, so more than
/// this is no honest server's.
const PENDING_RESPONSES: usize = 8;

/// A client's phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientPhaseV2 {
    /// `connect` has not run.
    Idle,
    /// Sending ConnectRequests.
    Requesting,
    /// Sending ChallengeResponses.
    Responding,
    /// Connected.
    Connected,
    /// Closed.
    Closed,
}

/// An event (C7v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientEventV2 {
    /// Data reached P.7 step 9.
    Connected,
    /// The connection or attempt is over.
    Closed {
        /// Why.
        reason: CloseReasonV2,
        /// Who decided.
        origin: CloseOrigin,
    },
}

/// A client's configuration.
#[derive(Clone, Copy, Debug)]
pub struct ClientConfigV2 {
    /// The token's `protocolId`.
    pub protocol_id: u32,
    /// The token's `expiresAt`.
    pub expires_at: u32,
    /// The server address this attempt uses, one of the entry's address set.
    pub server: Addr,
    /// The model's largest reliable message, server to client (C6v2).
    pub max_server_to_client: u32,
    /// S8's timeout.
    pub inactivity: InactivityTimeout,
    /// The flush interval.
    pub flush: FlushConfig,
    /// The local numbers.
    pub policy: ClientPolicyV2,
    /// The largest datagram the driver's path can send; under `HS` the attempt ends
    /// `path_too_small` (H.1).
    pub max_datagram: usize,
    /// The key-update threshold: the protocol's unless a test hook sets one.
    pub key_update: KeyUpdateThreshold,
}

/// The path responses owed. Its `Debug` never prints their bytes (v1's review S1).
struct PendingResponses(VecDeque<[u8; PATH_DATA_LEN]>);

impl core::fmt::Debug for PendingResponses {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PendingResponses({})", self.0.len())
    }
}

#[derive(Clone, Copy, Debug)]
struct HeldRequest {
    cookie: CookieField,
    transcript: Transcript,
}

#[derive(Debug)]
struct Attempt {
    client_random: [u8; RANDOM_LEN],
    ephemeral: crate::keys::EphemeralSecret,
    client_share: [u8; SHARE_LEN],
    /// Requests sent and still held, oldest first: one per cookie field.
    held: VecDeque<HeldRequest>,
    cookies: VecDeque<CookieField>,
    interval_start: Option<Time>,
    challenges_in_interval: u8,
    /// A CookieReply has already triggered this attempt's immediate send.
    cookie_send_used: bool,
}

#[derive(Debug)]
struct Live {
    cid: Cid,
    blob: Box<[u8]>,
    state: SealedState,
    endpoint: EndpointV2<ConnScheduler>,
    /// ChallengeResponse 0 has not gone: the first takes counter 0, later ones the next (H.5).
    response_sent: bool,
}

/// The v2 client endpoint.
#[derive(Debug)]
pub struct ClientV2 {
    cfg: ClientConfigV2,
    /// The token entry, with `K_tok`: gone, and wiped, when the attempt no longer needs it. It stays
    /// boxed, so moving a `ClientV2` cannot leave its key bytes behind.
    entry: Option<Box<ClientTokenEntryV2>>,
    phase: ClientPhaseV2,
    clock: MonotonicGuard,
    attempt: Option<Attempt>,
    live: Option<Live>,
    last_send: Option<Time>,
    last_authenticated: Time,
    pad_next: bool,
    response_owed: bool,
    pending_responses: PendingResponses,
    pending_close: VecDeque<([u8; MAX_DISCONNECT_DATAGRAM], usize)>,
    events: VecDeque<ClientEventV2>,
    drops: DropsV2,
    delivering: bool,
    integrity_preset: u64,
}

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a | *x) == 0
}

const fn lift_time(e: TimeError) -> ConnError {
    match e {
        TimeError::Backward => ConnError::Backward,
        TimeError::Overflow => ConnError::TimeOverflow,
    }
}

impl ClientV2 {
    /// A client for one token entry, at `now`.
    ///
    /// # Errors
    /// [`ConfigErrorV2`].
    pub fn new(
        cfg: ClientConfigV2,
        entry: Box<ClientTokenEntryV2>,
        now: Time,
    ) -> Result<Self, ConfigErrorV2> {
        if cfg.protocol_id & 0xFFFF != 2 {
            return Err(ConfigErrorV2::NotWireV2);
        }
        let port_ok = cfg.server.port() == entry.addr_set().port();
        let ip_ok = match cfg.server.ip() {
            core::net::IpAddr::V4(v4) => entry.addr_set().v4() == Some(v4.octets()),
            core::net::IpAddr::V6(v6) => entry.addr_set().v6() == Some(v6.octets()),
        };
        if !(port_ok && ip_ok) {
            return Err(ConfigErrorV2::AddressNotInSet);
        }
        if entry.suite() == Suite::X25519 && !crate::keys::SUITE_1_ENABLED {
            return Err(ConfigErrorV2::SuiteNotEnabled);
        }
        ConfigV2::per_model(Role::Client, cfg.max_server_to_client)
            .map_err(ConfigErrorV2::Reliable)?;
        let mut clock = MonotonicGuard::new();
        clock
            .advance(now)
            .map_err(|_| ConfigErrorV2::TimeOverflow)?;
        Ok(Self {
            cfg,
            entry: Some(entry),
            phase: ClientPhaseV2::Idle,
            clock,
            attempt: None,
            live: None,
            last_send: None,
            last_authenticated: now,
            pad_next: false,
            response_owed: false,
            pending_responses: PendingResponses(VecDeque::with_capacity(PENDING_RESPONSES)),
            pending_close: VecDeque::new(),
            events: VecDeque::new(),
            drops: DropsV2::default(),
            delivering: false,
            integrity_preset: 0,
        })
    }

    /// The phase.
    #[must_use]
    pub const fn phase(&self) -> ClientPhaseV2 {
        self.phase
    }

    /// The drop counters.
    #[must_use]
    pub const fn drops(&self) -> &DropsV2 {
        &self.drops
    }

    /// The counters, once connected.
    #[must_use]
    pub fn stats(&self) -> Option<StatsV2> {
        self.live
            .as_ref()
            .map(|l| l.endpoint.scheduler().stats_v2(l.endpoint.core()))
    }

    /// Whether an unreliable message is queued unsent (C13's `unreliable_queued`).
    #[must_use]
    pub fn unreliable_queued(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|l| l.endpoint.core().has_unreliable_queued())
    }

    /// Whether the connection's breaker floor holds (C6v2).
    #[must_use]
    pub fn on_floor(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|l| l.endpoint.scheduler().on_floor())
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<ClientEventV2> {
        self.events.pop_front()
    }

    /// The connection's key and window state (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn sealed_for_test(&self) -> Option<&SealedState> {
        self.live.as_ref().map(|l| &l.state)
    }

    /// The core, so S2's and the 2⁵³ closes are reachable (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn core_for_test(&mut self) -> Option<&mut crate::reliable::v2::CoreV2> {
        self.live.as_mut().map(|l| l.endpoint.core_mut())
    }

    /// Whether this attempt's `K_tok` copy is wiped, and its ephemeral secret gone (test only).
    #[cfg(test)]
    pub(super) fn attempt_secrets_wiped_for_test(&self) -> (bool, bool) {
        (self.entry.is_none(), self.attempt.is_none())
    }

    /// Whether the connection's keys are gone (test only).
    #[cfg(test)]
    pub(super) const fn keys_gone_for_test(&self) -> bool {
        self.live.is_none()
    }

    /// Seals `plain` as a Data packet at `counter`, under receive-visible phase `phase`, whatever
    /// the state machine would do: what a peer could send (test only).
    #[cfg(test)]
    pub(super) fn seal_raw_for_test(
        &mut self,
        now: Time,
        phase: u64,
        counter: u64,
        plain: &[u8],
    ) -> alloc::vec::Vec<u8> {
        self.raw(now, ShortKind::Data, phase, counter, plain)
    }

    /// Seals `plain` as a Disconnect (test only).
    #[cfg(test)]
    pub(super) fn seal_disconnect_raw_for_test(
        &mut self,
        now: Time,
        counter: u64,
        plain: &[u8],
    ) -> alloc::vec::Vec<u8> {
        self.raw(now, ShortKind::Disconnect, 0, counter, plain)
    }

    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test only: a failed expectation is the test failing"
    )]
    fn raw(
        &mut self,
        now: Time,
        kind: ShortKind,
        phase: u64,
        counter: u64,
        plain: &[u8],
    ) -> alloc::vec::Vec<u8> {
        let live = self.live.as_mut().expect("past the Challenge");
        let mut out = alloc::vec![0u8; 1200];
        out[SHORT_HEADER_LEN..SHORT_HEADER_LEN + plain.len()].copy_from_slice(plain);
        let n = live.state.seal_at_phase_for_test(
            kind,
            phase,
            Counter::new(counter).unwrap(),
            now,
            &mut out,
            plain.len(),
        );
        out.truncate(n);
        out
    }

    /// The new connection's failed-verification count (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn preset_integrity_for_test(&mut self, failures: u64) {
        self.integrity_preset = failures;
    }

    fn integrity_start(&self) -> IntegrityCounter {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            IntegrityCounter::preset_for_test(self.integrity_preset)
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        {
            let _: u64 = self.integrity_preset;
            IntegrityCounter::new()
        }
    }

    /// H.6 step 1: one 64-byte draw, under either suite.
    ///
    /// # Errors
    /// [`ConnError::Entropy`] for a refused draw, which changes nothing, and
    /// [`ConnError::Backward`].
    pub fn connect<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        protocol: &mut E,
    ) -> Result<(), ConnError> {
        self.clock.check(now).map_err(lift_time)?;
        if self.phase != ClientPhaseV2::Idle {
            return Ok(());
        }
        if self.cfg.max_datagram < Profile::Sealed.handshake_size() {
            self.clock.advance(now).map_err(lift_time)?;
            self.finish(CloseReasonV2::PathTooSmall, CloseOrigin::Local);
            return Ok(());
        }
        let draw = ClientDraw::draw(protocol).map_err(ConnError::Entropy)?;
        self.clock.advance(now).map_err(lift_time)?;
        let suite = self
            .entry
            .as_ref()
            .ok_or(ConnError::BufferTooSmall)?
            .suite();
        let client_share = match suite {
            Suite::NoExchange => [0; SHARE_LEN],
            // `new` refuses suite 1 until `x25519` lands (M2-E4), so this share always exists.
            Suite::X25519 => match public_share(Suite::X25519, &draw.ephemeral) {
                Ok(s) => s,
                Err(_) => {
                    self.drops.bump(DropReasonV2::Internal);
                    self.finish(CloseReasonV2::HandshakeTimeout, CloseOrigin::Local);
                    return Ok(());
                }
            },
        };
        self.attempt = Some(Attempt {
            client_random: draw.client_random,
            ephemeral: draw.ephemeral,
            client_share,
            held: VecDeque::with_capacity(MAX_COOKIES.saturating_add(1)),
            cookies: VecDeque::with_capacity(MAX_COOKIES.saturating_add(1)),
            interval_start: None,
            challenges_in_interval: 0,
            cookie_send_used: false,
        });
        self.phase = ClientPhaseV2::Requesting;
        self.last_authenticated = now;
        Ok(())
    }

    /// Queues a message.
    ///
    /// # Errors
    /// [`SendError`]; `IdsExhausted` also closes the connection.
    pub fn send(&mut self, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if self.phase != ClientPhaseV2::Connected {
            return Err(SendError::NotConnected);
        }
        let live = self.live.as_mut().ok_or(SendError::NotConnected)?;
        let result = match reliability {
            Reliability::Reliable => live.endpoint.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => live.endpoint.send_unreliable(msg).map(Sent::Unreliable),
        };
        self.send_outcome(result)
    }

    /// Queues `prefix ‖ body` as one reliable message (C13), its body held, not copied.
    ///
    /// # Errors
    /// As [`send`](Self::send).
    pub fn send_shared(&mut self, prefix: &[u8], body: &SharedMessage) -> Result<Sent, SendError> {
        if self.phase != ClientPhaseV2::Connected {
            return Err(SendError::NotConnected);
        }
        let live = self.live.as_mut().ok_or(SendError::NotConnected)?;
        let result = live.endpoint.send_shared(prefix, body).map(Sent::Reliable);
        self.send_outcome(result)
    }

    fn send_outcome(
        &mut self,
        result: Result<Sent, reliable::SendError>,
    ) -> Result<Sent, SendError> {
        match result {
            Ok(s) => Ok(s),
            Err(reliable::SendError::TooLarge) => Err(SendError::TooLarge),
            Err(reliable::SendError::Backpressure) => Err(SendError::Backpressure),
            Err(reliable::SendError::IdsExhausted) => {
                let now = self.clock.last().unwrap_or(Time::ZERO);
                self.close(ClientClose::Exhausted(ClientWhich::FragmentIds), true, now);
                Err(SendError::IdsExhausted)
            }
        }
    }

    /// Closes with a reason this role may send (C7v2).
    ///
    /// # Errors
    /// [`SendError::NotConnected`] once closed.
    pub fn disconnect(&mut self, reason: ClientClose) -> Result<(), SendError> {
        if self.phase == ClientPhaseV2::Closed {
            return Err(SendError::NotConnected);
        }
        let now = self.clock.last().unwrap_or(Time::ZERO);
        self.close(reason, true, now);
        Ok(())
    }

    /// The local address changed: the next packet is padded (H.9).
    pub const fn pad_next(&mut self) {
        self.pad_next = true;
    }

    /// When the endpoint next wants `handle_timeout` or `poll_transmit`.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Time> {
        if !self.pending_close.is_empty() {
            return self.clock.last();
        }
        match self.phase {
            ClientPhaseV2::Idle | ClientPhaseV2::Closed => None,
            ClientPhaseV2::Responding if self.response_owed => self.clock.last(),
            ClientPhaseV2::Requesting | ClientPhaseV2::Responding => {
                let resend = match self.last_send {
                    Some(t) => t.checked_add_micros(RESEND_US).ok()?,
                    None => self.clock.last()?,
                };
                let give_up = self
                    .last_authenticated
                    .checked_add_micros(
                        millis_to_micros(self.cfg.policy.handshake_timeout_ms).saturating_add(1),
                    )
                    .ok()?;
                Some(resend.min(give_up))
            }
            ClientPhaseV2::Connected if !self.pending_responses.0.is_empty() => self.clock.last(),
            ClientPhaseV2::Connected => {
                let live = self.live.as_ref()?;
                let idle = self
                    .last_authenticated
                    .checked_add_micros(self.cfg.inactivity.as_micros().saturating_add(1))
                    .ok()?;
                Some(live.endpoint.next_deadline().map_or(idle, |d| d.min(idle)))
            }
        }
    }

    /// Runs the timers.
    ///
    /// # Errors
    /// [`ConnError::Backward`]; nothing changes.
    pub fn handle_timeout(&mut self, now: Time) -> Result<(), ConnError> {
        self.clock.check(now).map_err(lift_time)?;
        self.clock.advance(now).map_err(lift_time)?;
        match self.phase {
            ClientPhaseV2::Requesting | ClientPhaseV2::Responding => {
                let idle = now
                    .micros_since(self.last_authenticated)
                    .map_err(lift_time)?;
                if idle > millis_to_micros(self.cfg.policy.handshake_timeout_ms) {
                    self.finish(CloseReasonV2::HandshakeTimeout, CloseOrigin::Local);
                }
            }
            ClientPhaseV2::Connected => {
                let idle = now
                    .micros_since(self.last_authenticated)
                    .map_err(lift_time)?;
                if idle > self.cfg.inactivity.as_micros() {
                    self.close(ClientClose::Inactivity, true, now);
                } else if let Some(l) = &mut self.live {
                    l.state.erase_expired(now);
                }
            }
            ClientPhaseV2::Idle | ClientPhaseV2::Closed => {}
        }
        Ok(())
    }

    // ---- transmit ------------------------------------------------------------------------

    /// Writes at most one datagram into `out`, which must hold `MAX_DATAGRAM` bytes.
    ///
    /// # Errors
    /// [`ConnError::Backward`], [`ConnError::TimeOverflow`] or [`ConnError::BufferTooSmall`].
    pub fn poll_transmit(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<TransmitV2>, ConnError> {
        self.clock.check(now).map_err(lift_time)?;
        if out.len() < MAX_DATAGRAM {
            return Err(ConnError::BufferTooSmall);
        }
        self.clock.advance(now).map_err(lift_time)?;
        let transmit = |len: usize, cfg: &ClientConfigV2| {
            Some(TransmitV2 {
                destination: cfg.server,
                source: None,
                len,
                conn: None,
            })
        };
        if let Some((bytes, len)) = self.pending_close.pop_front() {
            out.get_mut(..len)
                .ok_or(ConnError::BufferTooSmall)?
                .copy_from_slice(bytes.get(..len).ok_or(ConnError::BufferTooSmall)?);
            return Ok(transmit(len, &self.cfg));
        }
        match self.phase {
            ClientPhaseV2::Idle | ClientPhaseV2::Closed => Ok(None),
            ClientPhaseV2::Requesting => {
                let due = match self.last_send {
                    Some(t) => now >= t.checked_add_micros(RESEND_US).map_err(lift_time)?,
                    None => true,
                };
                if !due {
                    return Ok(None);
                }
                let len = self.write_request(out)?;
                self.last_send = Some(now);
                Ok(transmit(len, &self.cfg))
            }
            ClientPhaseV2::Responding => {
                let due = self.response_owed
                    || match self.last_send {
                        Some(t) => now >= t.checked_add_micros(RESEND_US).map_err(lift_time)?,
                        None => true,
                    };
                if !due {
                    return Ok(None);
                }
                let Some(len) = self.write_response(now, out)? else {
                    return Ok(None);
                };
                self.response_owed = false;
                self.last_send = Some(now);
                Ok(transmit(len, &self.cfg))
            }
            ClientPhaseV2::Connected => {
                let Some(len) = self.transmit_connected(now, budget, out)? else {
                    return Ok(None);
                };
                Ok(transmit(len, &self.cfg))
            }
        }
    }

    fn current_cookie(&self) -> CookieField {
        self.attempt
            .as_ref()
            .and_then(|a| a.cookies.back().copied())
            .unwrap_or(CookieField::NONE)
    }

    fn write_request(&mut self, out: &mut [u8]) -> Result<usize, ConnError> {
        let cookie = self.current_cookie();
        let a = self.attempt.as_mut().ok_or(ConnError::BufferTooSmall)?;
        let entry = self.entry.as_ref().ok_or(ConnError::BufferTooSmall)?;
        let fields = ConnectRequestFields {
            protocol_id: self.cfg.protocol_id,
            key_id: entry.key_id(),
            expires_at: self.cfg.expires_at,
            nonce: entry.nonce(),
            client_random: &a.client_random,
            client_share: &a.client_share,
            cookie,
            sealed_token: entry.sealed_token(),
        };
        let len = fields
            .encode(Profile::Sealed, out)
            .map_err(|_| ConnError::BufferTooSmall)?;
        if !a.held.iter().any(|h| h.cookie == cookie) {
            let written = out.get(..len).ok_or(ConnError::BufferTooSmall)?;
            a.held.push_back(HeldRequest {
                cookie,
                transcript: transcript_hash(written),
            });
        }
        Ok(len)
    }

    fn write_response(&mut self, now: Time, out: &mut [u8]) -> Result<Option<usize>, ConnError> {
        let protocol_id = self.cfg.protocol_id;
        let Some(live) = self.live.as_mut() else {
            return Ok(None);
        };
        let counter = if live.response_sent {
            match live.endpoint.core_mut().take_counter() {
                Ok(c) => c,
                Err(e) => {
                    self.close_on_write(e, now);
                    return Ok(None);
                }
            }
        } else {
            Counter::ZERO
        };
        let (_, key) = live
            .state
            .seal_response_key(counter, now)
            .map_err(|_| ConnError::TimeOverflow)?;
        let len = seal_challenge_response(protocol_id, live.cid, &live.blob, counter, key, out)
            .map_err(|_| ConnError::BufferTooSmall)?;
        live.response_sent = true;
        Ok(Some(len))
    }

    fn close_on_write(&mut self, e: WriteErrorV2, now: Time) {
        match e {
            WriteErrorV2::SendLimit => self.close(
                ClientClose::Exhausted(ClientWhich::Unacknowledged),
                false,
                now,
            ),
            WriteErrorV2::CounterLimit => self.close(
                ClientClose::Exhausted(ClientWhich::CounterLimit),
                false,
                now,
            ),
            WriteErrorV2::InvalidPlan | WriteErrorV2::BufferTooSmall => {
                self.close(ClientClose::Closed, true, now);
            }
        }
    }

    fn transmit_connected(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, ConnError> {
        let live = self.live.as_mut().ok_or(ConnError::BufferTooSmall)?;
        let (_, body) = out
            .split_at_mut_checked(SHORT_HEADER_LEN)
            .ok_or(ConnError::BufferTooSmall)?;
        // S12's answers first, and a padded first packet on a new path (H.9).
        let special = if let Some(data) = self.pending_responses.0.pop_front() {
            Some(live.endpoint.write_path_response(now, data, body))
        } else if self.pad_next {
            self.pad_next = false;
            Some(live.endpoint.write_padded_ping(now, body))
        } else {
            None
        };
        let (counter, plain_len) = match special {
            Some(Ok(w)) => w,
            Some(Err(e)) => {
                self.close_on_write(e, now);
                return Ok(None);
            }
            None => {
                let polled = live
                    .endpoint
                    .poll_packet(now, budget, PollLimits::default(), body);
                match polled {
                    Ok(Some(n)) => {
                        let counter = Counter::new(live.endpoint.core().sent())
                            .map_err(|_| ConnError::TimeOverflow)?;
                        (counter, n)
                    }
                    Ok(None) => return Ok(None),
                    Err(PollErrorV2::Backward) => return Err(ConnError::Backward),
                    Err(PollErrorV2::TimeOverflow) => return Err(ConnError::TimeOverflow),
                    Err(PollErrorV2::BufferTooSmall) => return Err(ConnError::BufferTooSmall),
                    Err(PollErrorV2::Congestion) => {
                        self.close(ClientClose::Congestion, true, now);
                        return Ok(None);
                    }
                    Err(PollErrorV2::SendLimit) => {
                        self.close_on_write(WriteErrorV2::SendLimit, now);
                        return Ok(None);
                    }
                    Err(PollErrorV2::CounterLimit) => {
                        self.close_on_write(WriteErrorV2::CounterLimit, now);
                        return Ok(None);
                    }
                    Err(PollErrorV2::InvalidPlan) => {
                        self.close_on_write(WriteErrorV2::InvalidPlan, now);
                        return Ok(None);
                    }
                }
            }
        };
        let ack_of = Counter::new(live.endpoint.core().remote_counter()).ok();
        let sealed = live
            .state
            .seal(ShortKind::Data, counter, now, ack_of, out, plain_len);
        match sealed {
            Ok(n) => Ok(Some(n)),
            Err(_) => {
                self.close(ClientClose::Closed, false, now);
                Ok(None)
            }
        }
    }

    // ---- close ---------------------------------------------------------------------------

    fn close(&mut self, reason: ClientClose, notify: bool, now: Time) {
        let wire = reason.wire();
        if notify && self.phase == ClientPhaseV2::Connected {
            self.seal_disconnects(&wire, now);
        }
        self.finish(CloseReasonV2::Wire(wire), CloseOrigin::Local);
    }

    fn seal_disconnects(&mut self, reason: &WireClose, now: Time) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        let mut plain = [0u8; 6];
        let Ok(plain_len) = encode_disconnect(reason, &mut plain) else {
            self.drops.bump(DropReasonV2::Internal);
            return;
        };
        for _ in 0..DISCONNECT_COPIES {
            let Ok(counter) = live.endpoint.core_mut().take_counter() else {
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
            let Ok(len) = live.state.seal(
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
            self.pending_close.push_back((bytes, len));
        }
    }

    /// Ends the attempt or connection: every key it holds drops here, and wipes.
    fn finish(&mut self, reason: CloseReasonV2, origin: CloseOrigin) {
        if self.phase == ClientPhaseV2::Closed {
            return;
        }
        self.phase = ClientPhaseV2::Closed;
        self.attempt = None;
        self.live = None;
        self.delivering = false;
        self.entry = None;
        self.events
            .push_back(ClientEventV2::Closed { reason, origin });
    }

    // ---- receive -------------------------------------------------------------------------

    /// Whether a delivery is still to be polled.
    #[must_use]
    pub const fn has_pending_delivery(&self) -> bool {
        self.delivering
    }

    /// The next delivery. Drain it until `None` after each datagram.
    pub fn poll_delivery(&mut self) -> Option<(DeliveryKind, &[u8])> {
        if !self.delivering {
            return None;
        }
        let Some(live) = self.live.as_mut() else {
            self.delivering = false;
            return None;
        };
        if !live.endpoint.core().has_pending_delivery() {
            live.endpoint.poll_delivery();
            self.delivering = false;
            return None;
        }
        live.endpoint.poll_delivery()
    }

    /// One received datagram, in `buf`, opened in place. Never fails on the bytes themselves.
    ///
    /// # Errors
    /// [`ConnError::Undrained`] while a delivery is pending, and [`ConnError::Backward`]; nothing
    /// changes.
    pub fn handle_datagram(
        &mut self,
        now: Time,
        meta: RecvMetaV2,
        buf: &mut [u8],
    ) -> Result<DispositionV2, ConnError> {
        if self.delivering {
            return Err(ConnError::Undrained);
        }
        self.clock.check(now).map_err(lift_time)?;
        let d = if buf.is_empty() || buf.len() > MAX_DATAGRAM {
            self.drop_for(DropReasonV2::Size)
        } else if meta.from != self.cfg.server {
            self.drop_for(DropReasonV2::WrongSource)
        } else {
            self.receive(now, meta, buf)
        };
        self.clock.advance(now).map_err(lift_time)?;
        Ok(d)
    }

    fn drop_for(&mut self, reason: DropReasonV2) -> DispositionV2 {
        self.drops.bump(reason);
        DispositionV2::Ignore
    }

    /// H.7's state gate at a client.
    fn receive(&mut self, now: Time, meta: RecvMetaV2, buf: &mut [u8]) -> DispositionV2 {
        let phase = self.phase;
        if matches!(phase, ClientPhaseV2::Idle | ClientPhaseV2::Closed) {
            return self.drop_for(DropReasonV2::State);
        }
        let kind = PacketTypeV2::of_datagram(buf);
        match kind {
            Some(PacketTypeV2::Data(_) | PacketTypeV2::Disconnect(_)) => {
                if phase == ClientPhaseV2::Requesting {
                    return self.drop_for(DropReasonV2::State);
                }
                self.receive_short(now, meta, buf)
            }
            Some(PacketTypeV2::CookieReply) if phase == ClientPhaseV2::Requesting => {
                self.receive_cookie_reply(buf)
            }
            Some(PacketTypeV2::Challenge) if phase == ClientPhaseV2::Requesting => {
                self.receive_challenge(now, buf)
            }
            Some(PacketTypeV2::Refuse) if phase == ClientPhaseV2::Requesting => {
                self.receive_refuse(buf)
            }
            Some(PacketTypeV2::CookieReply | PacketTypeV2::Challenge | PacketTypeV2::Refuse) => {
                self.drop_for(DropReasonV2::State)
            }
            _ => self.drop_for(DropReasonV2::WrongType),
        }
    }

    fn receive_cookie_reply(&mut self, buf: &[u8]) -> DispositionV2 {
        let Ok(reply) = CookieReply::decode(buf) else {
            return self.drop_for(DropReasonV2::Malformed);
        };

        let Some(a) = self.attempt.as_mut() else {
            return self.drop_for(DropReasonV2::State);
        };
        if *reply.client_random() != a.client_random {
            return self.drop_for(DropReasonV2::Echo);
        }
        let cookie = reply.cookie_field();
        a.cookies.push_back(cookie);
        if a.cookies.len() > MAX_COOKIES
            && let Some(old) = a.cookies.pop_front()
        {
            a.held.retain(|h| h.cookie != old);
        }
        // The next request carries it. Only the attempt's first reply sends it at once: a forger holding
        // `client_random` must not be able to turn each reply into a full request (V10).
        if !a.cookie_send_used {
            a.cookie_send_used = true;
            self.last_send = None;
        }
        DispositionV2::Accept
    }

    #[allow(
        clippy::too_many_lines,
        reason = "H.7's checks in their order, one list; split, the order would be harder to check"
    )]
    fn receive_challenge(&mut self, now: Time, buf: &mut [u8]) -> DispositionV2 {
        let (cid, cookie, server_random, server_share, blob) = match Challenge::decode(buf) {
            Ok(c) => {
                let mut blob = [0u8; MAX_BLOB];
                let n = c.blob().len();
                if let Some(dst) = blob.get_mut(..n) {
                    dst.copy_from_slice(c.blob());
                }
                let echoed = self
                    .attempt
                    .as_ref()
                    .is_some_and(|a| a.client_random == *c.client_random());
                if !echoed {
                    return self.drop_for(DropReasonV2::Echo);
                }
                (
                    c.cid(),
                    *c.cookie(),
                    *c.server_random(),
                    *c.server_share(),
                    (blob, n),
                )
            }
            Err(_) => return self.drop_for(DropReasonV2::Malformed),
        };
        let (Some(a), Some(entry)) = (self.attempt.as_mut(), self.entry.as_ref()) else {
            return self.drop_for(DropReasonV2::State);
        };
        let suite = entry.suite();
        let Some(held) = a.held.iter().find(|h| h.cookie == cookie).copied() else {
            return self.drop_for(DropReasonV2::Echo);
        };
        if suite == Suite::NoExchange && !is_all_zero(&server_share) {
            return self.drop_for(DropReasonV2::Malformed);
        }
        // Local: at most 2 Challenges per resend interval reach the DH.
        let fresh = a
            .interval_start
            .is_none_or(|t| now.micros_since(t).is_ok_and(|d| d >= RESEND_US));
        if fresh {
            a.interval_start = Some(now);
            a.challenges_in_interval = 0;
        }
        if a.challenges_in_interval >= CHALLENGES_PER_INTERVAL {
            return self.drop_for(DropReasonV2::ChallengeBudget);
        }
        a.challenges_in_interval = a.challenges_in_interval.wrapping_add(1);
        let Ok(dh) = agree(suite, &a.ephemeral, &server_share) else {
            return self.drop_for(DropReasonV2::Share);
        };
        let schedule = ScheduleInput {
            protocol_id: self.cfg.protocol_id,
            profile: Profile::Sealed,
            addr_set: entry.addr_set(),
            transcript: &held.transcript,
            client_random: &a.client_random,
            server_random: &server_random,
            client_share: &a.client_share,
            server_share: &server_share,
        };
        let Ok(secrets) = derive_attempt_secrets(entry.k_tok(), &dh, &schedule) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let Ok(s2c_key) = packet_key(&secrets.s2c) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        match open_challenge_in_place(buf, &s2c_key, Profile::Sealed.handshake_size()) {
            Ok(()) => {}
            // A forgery: the ephemeral stays, for the real Challenge.
            Err(WireError::AuthenticationFailed) => {
                return self.drop_for(DropReasonV2::ChallengeOpen);
            }
            Err(WireError::ChallengeSize | WireError::ChallengePlaintext) => {
                self.finish(CloseReasonV2::ChallengeMalformed, CloseOrigin::Local);
                return DispositionV2::Fatal;
            }
            Err(_) => return self.drop_for(DropReasonV2::Malformed),
        }
        // ACCEPT: H.6 step 4; the window commits counter 0. Only now, authenticated, does the
        // ephemeral go: a forged Challenge must not cost the attempt its secret.
        let Ok(config) = ConfigV2::per_model(Role::Client, self.cfg.max_server_to_client) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let Ok(state) = SealedState::new(
            cid,
            &secrets.c2s,
            &secrets.s2c,
            Counter::ZERO,
            now,
            self.cfg.policy.previous_key_grace_ms,
            self.cfg.key_update,
            self.integrity_start(),
        ) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let Ok(endpoint) = ConnScheduler::endpoint(
            config,
            self.cfg.flush,
            Counter::ZERO,
            Counter::ZERO,
            now,
            false,
        ) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let (bytes, n) = blob;
        self.live = Some(Live {
            cid,
            blob: bytes.get(..n).unwrap_or(&[]).into(),
            state,
            endpoint,
            response_sent: false,
        });
        self.attempt = None;
        self.entry = None;
        self.phase = ClientPhaseV2::Responding;
        self.last_authenticated = now;
        self.response_owed = true;
        DispositionV2::Accept
    }

    fn receive_refuse(&mut self, buf: &mut [u8]) -> DispositionV2 {
        let (cookie, server_random) = match Refuse::decode(buf) {
            Ok(r) => {
                let echoed = self
                    .attempt
                    .as_ref()
                    .is_some_and(|a| a.client_random == *r.client_random());
                if !echoed {
                    return self.drop_for(DropReasonV2::Echo);
                }
                (*r.cookie(), *r.server_random())
            }
            Err(_) => return self.drop_for(DropReasonV2::Malformed),
        };
        let (Some(a), Some(entry)) = (self.attempt.as_ref(), self.entry.as_ref()) else {
            return self.drop_for(DropReasonV2::State);
        };
        let Some(held) = a.held.iter().find(|h| h.cookie == cookie).copied() else {
            return self.drop_for(DropReasonV2::Echo);
        };
        let schedule = ScheduleInput {
            protocol_id: self.cfg.protocol_id,
            profile: Profile::Sealed,
            addr_set: entry.addr_set(),
            transcript: &held.transcript,
            client_random: &a.client_random,
            server_random: &server_random,
            client_share: &a.client_share,
            server_share: &[0; SHARE_LEN],
        };
        let Ok(key) = derive_refuse_key(entry.k_tok(), &schedule) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let range = match open_refuse_in_place(buf, &key) {
            Ok(r) => r,
            Err(_) => return self.drop_for(DropReasonV2::RefuseOpen),
        };
        let decoded = buf.get(range).map(decode_refuse_plaintext);
        match decoded {
            Some(Ok(reason)) => {
                self.finish(refused(reason), CloseOrigin::Peer);
                DispositionV2::Accept
            }
            _ => {
                self.finish(CloseReasonV2::RefuseMalformed, CloseOrigin::Local);
                DispositionV2::Fatal
            }
        }
    }

    /// P.7 at a client.
    fn receive_short(&mut self, now: Time, meta: RecvMetaV2, buf: &mut [u8]) -> DispositionV2 {
        let Some(live) = self.live.as_mut() else {
            return self.drop_for(DropReasonV2::State);
        };
        let Some(cid) = buf.get(1..9).and_then(|b| <[u8; 8]>::try_from(b).ok()) else {
            return self.drop_for(DropReasonV2::Malformed);
        };
        if Cid(cid) != live.cid {
            return self.drop_for(DropReasonV2::UnknownCid);
        }
        let Ok(header) = read_short_header(buf, Profile::Sealed) else {
            return self.drop_for(DropReasonV2::Malformed);
        };
        let len = buf.len();
        let opened = match live.state.open(buf, &header, now) {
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
                    self.close(ClientClose::IntegrityLimit, true, now);
                }
                return DispositionV2::Ignore;
            }
        };
        self.last_authenticated = now;
        live.endpoint.core_mut().note_ecn(meta.ecn);
        if opened.violation {
            self.close(ClientClose::KeyUpdateViolation, true, now);
            return DispositionV2::Fatal;
        }
        let Some(plain) = buf.get(opened.range.clone()) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        if matches!(header.packet_type(), Some(PacketTypeV2::Disconnect(_))) {
            let (reason, malformed) = decoded_close(decode_disconnect(plain, Role::Server));
            if malformed {
                self.drops.bump(DropReasonV2::CloseMalformed);
            }
            self.finish(reason, CloseOrigin::Peer);
            return DispositionV2::Accept;
        }
        // Step 9: Data on a responding client connects it, whatever the packet's final disposition.
        if self.phase == ClientPhaseV2::Responding {
            self.phase = ClientPhaseV2::Connected;
            self.events.push_back(ClientEventV2::Connected);
        }
        let ctx = RxCtx {
            counter: opened.counter,
            newest: opened.newest,
            datagram_len: len,
        };
        let Some(live) = self.live.as_mut() else {
            return self.drop_for(DropReasonV2::Internal);
        };
        let feedback_before = live.endpoint.core().stats().feedback_rate;
        let Ok(received) = live.endpoint.receive(plain, ctx, now) else {
            return self.drop_for(DropReasonV2::Internal);
        };
        match received.outcome() {
            RxOutcomeV2::Stale => {
                self.drops.bump(DropReasonV2::Stale);
                return DispositionV2::IgnoreAfterAuth;
            }
            RxOutcomeV2::Fatal(cause) => {
                self.close(ClientClose::ProtocolViolation(cause), true, now);
                return DispositionV2::Fatal;
            }
            RxOutcomeV2::Internal => {
                self.close(ClientClose::Closed, true, now);
                return DispositionV2::Fatal;
            }
            RxOutcomeV2::Accepted => {}
        }
        let feedback = live
            .endpoint
            .core()
            .stats()
            .feedback_rate
            .wrapping_sub(feedback_before);
        for seq in received.acknowledged() {
            if let Ok(c) = Counter::new(seq) {
                live.state.on_ack(c);
            }
        }
        let has_deliveries = live.endpoint.core().has_pending_delivery();
        let mut overflow = 0u64;
        for frame in live.endpoint.core().path_frames() {
            if let PathFrame::Challenge(data) = frame {
                if self.pending_responses.0.len() < PENDING_RESPONSES {
                    self.pending_responses.0.push_back(*data);
                } else {
                    overflow = overflow.wrapping_add(1);
                }
            }
        }
        self.drops.add(DropReasonV2::PathResponseOverflow, overflow);
        self.drops.add(
            DropReasonV2::ExtensionSkipped,
            u64::from(received.extensions_skipped),
        );
        if received.ecn_decreased {
            self.drops.bump(DropReasonV2::EcnDecrease);
        }
        self.drops.add(DropReasonV2::FeedbackRate, feedback);
        self.delivering = has_deliveries;
        DispositionV2::Accept
    }
}

const fn refused(reason: DecodedRefuse) -> CloseReasonV2 {
    CloseReasonV2::Refused(reason)
}
