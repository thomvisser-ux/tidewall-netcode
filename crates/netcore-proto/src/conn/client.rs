//! The sans-IO client (CONTRACTS.md C7; PROTOCOL §Handshake, §Receive processing).
//!
//! **Handshake.** *Requesting*: a ConnectRequest at once and every 100 ms. On an authentic
//! 16-byte Challenge the client draws its counter start (8 bytes, the only protocol draw of
//! an attempt, before its first sealed packet), becomes *responding*, and sends
//! ChallengeResponse at once and every 100 ms. The first Data packet that reaches Data step
//! 7 connects it, whatever that packet's final disposition. It abandons the attempt
//! (`HandshakeTimeout`) after the handshake timeout without an authenticated packet.
//!
//! **Receive.** Rule 1, then rule 2 (only the server's socket address; *requesting* takes
//! Challenge, *responding* and *connected* take Data and Disconnect), then rule 3, the
//! replay check, the AEAD and the commit. The client's local steps (Data steps 1 and 5) are
//! non-binding in M1, as in the TS reference (`ClientPolicy`).
//!
//! **Token.** The client consumes its `ClientToken` (move-only), so one token starts one
//! attempt; its keys wipe themselves when the client drops (C2, C4).
//!
//! **Closing.** A close sends three Disconnect copies when the client holds a counter
//! (responding or connected), except on a peer Disconnect, on inactivity, and at counter
//! exhaustion, where none can be sealed.

use alloc::collections::VecDeque;
use core::fmt;
use core::num::{NonZeroU32, NonZeroU64};

use super::drops::{DropReason, Drops};
use super::error::{CloseReason, ConfigError, ConnError, SendError};
use super::policy::ClientPolicy;
use super::{
    CHALLENGE_LEN, ConnScheduler, DEFAULT_FLUSH_INTERVAL_US, DEFAULT_MAX_C2S,
    DEFAULT_RELIABLE_QUEUE_BYTES, DEFAULT_UNRELIABLE_QUEUE_BYTES, DISCONNECT_COPIES,
    HANDSHAKE_RESEND_US, InactivityTimeout, RecvMeta, Reliability, Sent, Transmit, counter_start,
    millis_to_micros, new_endpoint, reliable_config, transmit_headroom_us,
};
use crate::reliable::{
    self, Delivery, Endpoint, FlushConfig, MIN_SEND_HISTORY, NewEndpointError, PollError,
};
use crate::replay::Window;
use crate::token::ClientToken;
use crate::wire::{
    self, COUNTER_LIMIT, HEADER_LEN, MAX_DATAGRAM, MAX_PLAINTEXT, PacketType, SEALED_OVERHEAD,
    SealedType, WireError,
};
use crate::{Disposition, Entropy, MonotonicGuard, SendBudget, Time};

/// The client's protocol draw: its counter start.
const CLIENT_DRAW: usize = 8;
/// The default handshake timeout, 5000 ms (PROTOCOL §Handshake).
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero literal is a build error, never a run-time panic"
)]
const DEFAULT_HANDSHAKE_TIMEOUT_MS: NonZeroU32 = match NonZeroU32::new(5000) {
    Some(v) => v,
    None => panic!("the handshake timeout is at least 1 ms"),
};

/// A client's configuration (C7). Build it with [`ClientConfig::new`], then set the fields
/// to change from their defaults.
#[derive(Debug)]
#[non_exhaustive]
pub struct ClientConfig<A> {
    /// The token this attempt consumes (C4).
    pub token: ClientToken,
    /// The server's socket address, supplied with the token: the client sends only to it
    /// and accepts datagrams only from it (PROTOCOL §Connect token).
    pub server: A,
    /// The protocolId; it must equal the token's.
    pub protocol_id: u32,
    /// The client → server maximum the session declares (16 KiB unless declared, ≤ 1 MiB).
    pub max_c2s: u32,
    /// C6's send history (≥ 256).
    pub send_history: u32,
    /// C6's reliable-queue bound, in bytes.
    pub reliable_queue_bytes: u32,
    /// C6's unreliable-queue bound, in bytes.
    pub unreliable_queue_bytes: u32,
    /// The scheduler's flush interval, µs.
    pub flush_interval_us: NonZeroU64,
    /// The inactivity timeout once connected (S8: at least 5000 ms).
    pub inactivity: InactivityTimeout,
    /// The handshake timeout (local, PROTOCOL §Handshake): 5000 ms unless configured.
    pub handshake_timeout_ms: NonZeroU32,
    /// The local policy.
    pub policy: ClientPolicy,
}

impl<A> ClientConfig<A> {
    /// A configuration for `token` and the server at `server`, every other value at its
    /// default (the protocolId is the token's).
    #[must_use]
    pub fn new(token: ClientToken, server: A) -> Self {
        Self {
            protocol_id: token.protocol_id(),
            token,
            server,
            max_c2s: DEFAULT_MAX_C2S,
            send_history: MIN_SEND_HISTORY,
            reliable_queue_bytes: DEFAULT_RELIABLE_QUEUE_BYTES,
            unreliable_queue_bytes: DEFAULT_UNRELIABLE_QUEUE_BYTES,
            flush_interval_us: DEFAULT_FLUSH_INTERVAL_US,
            inactivity: InactivityTimeout::MIN,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            policy: ClientPolicy::default(),
        }
    }
}

/// A client's phase (PROTOCOL §Handshake; C9's canonical phases).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientPhase {
    /// Sending ConnectRequest.
    Requesting,
    /// Sending ChallengeResponse.
    Responding,
    /// Connected.
    Connected,
    /// The attempt or the connection has ended.
    Closed,
}

/// A client event (C7), owned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientEvent {
    /// The client became connected (PROTOCOL §Handshake step 4).
    Connected,
    /// The attempt or the connection closed.
    Closed {
        /// Why.
        reason: CloseReason,
    },
}

/// The times a receive may set, computed before anything changes.
#[derive(Clone, Copy, Debug)]
struct Deadlines {
    handshake: Time,
    inactive: Time,
}

/// The sans-IO client (C7). `A` is the address type. Its `Debug` prints the challenge's
/// length, never its bytes, and the token redacted (review S1).
pub struct Client<A> {
    server: A,
    protocol_id: u32,
    token: ClientToken,
    phase: ClientPhase,
    clock: MonotonicGuard,
    /// The last committed `now` (the guard's, as a plain value).
    now: Time,
    /// The attempt's one replay window: the server's Challenge, Data and Disconnect packets
    /// share one sequence (PROTOCOL §Replay window).
    window: Window,
    endpoint: Endpoint<ConnScheduler>,
    /// The next counter to seal, drawn on the Challenge; `None` while requesting.
    counter: Option<u64>,
    challenge: [u8; CHALLENGE_LEN],
    /// When the next ConnectRequest or ChallengeResponse is due.
    next_send: Time,
    handshake_deadline: Time,
    inactive_at: Time,
    inactivity_us: u64,
    handshake_timeout_us: u64,
    transmit_headroom_us: u64,
    /// Disconnect copies still to send after a close.
    closing_copies: u8,
    events: VecDeque<ClientEvent>,
    drops: Drops,
}

impl<A: fmt::Debug> fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("server", &self.server)
            .field("protocol_id", &self.protocol_id)
            .field("token", &self.token)
            .field("phase", &self.phase)
            .field("counter", &self.counter)
            .field("challenge_len", &self.challenge.len())
            .field("next_send", &self.next_send)
            .field("handshake_deadline", &self.handshake_deadline)
            .field("inactive_at", &self.inactive_at)
            .field("closing_copies", &self.closing_copies)
            .field("drops", &self.drops)
            .finish_non_exhaustive()
    }
}

impl<A: Copy + Ord> Client<A> {
    /// A client at `now`, requesting: its first ConnectRequest is due at once.
    ///
    /// # Errors
    /// [`ConfigError`]: a protocolId other than the token's, invalid C6 values, or a `now`
    /// too close to the end of time.
    pub fn new(config: ClientConfig<A>, now: Time) -> Result<Self, ConfigError> {
        if config.protocol_id != config.token.protocol_id() {
            return Err(ConfigError::ProtocolMismatch);
        }
        let reliable = reliable_config(
            config.max_c2s,
            // PROTOCOL §Sizes fixes server → client at 2²⁰, and RX3 forbids a receive result
            // that depends on local configuration: the receive maximum is no setting.
            reliable::MAX_MESSAGE,
            config.send_history,
            config.reliable_queue_bytes,
            config.unreliable_queue_bytes,
        )?;
        let transmit_headroom_us =
            transmit_headroom_us(config.flush_interval_us).ok_or(ConfigError::TimeOverflow)?;
        let handshake_timeout_us = millis_to_micros(config.handshake_timeout_ms.get());
        let handshake_deadline = now
            .checked_add_micros(handshake_timeout_us)
            .map_err(|_| ConfigError::TimeOverflow)?;
        let endpoint = new_endpoint(
            reliable,
            FlushConfig::new(config.flush_interval_us),
            config.policy.is_reference(),
            now,
        )
        .map_err(|e| match e {
            NewEndpointError::Reserve(r) => ConfigError::Reserve(r),
            NewEndpointError::Time(_) => ConfigError::TimeOverflow,
        })?;
        let mut clock = MonotonicGuard::new();
        clock.advance(now).map_err(|_| ConfigError::TimeOverflow)?;
        Ok(Self {
            server: config.server,
            protocol_id: config.protocol_id,
            token: config.token,
            phase: ClientPhase::Requesting,
            clock,
            now,
            window: Window::new(),
            endpoint,
            counter: None,
            challenge: [0; CHALLENGE_LEN],
            next_send: now,
            handshake_deadline,
            inactive_at: handshake_deadline,
            inactivity_us: config.inactivity.as_micros(),
            handshake_timeout_us,
            transmit_headroom_us,
            closing_copies: 0,
            events: VecDeque::new(),
            drops: Drops::default(),
        })
    }

    // ---- receive ------------------------------------------------------------------------

    /// Processes one received datagram (PROTOCOL §Receive processing) and returns its
    /// disposition. `buf` may be decrypted in place.
    ///
    /// # Errors
    /// [`ConnError::Undrained`] while a delivery is still pending (checked first, before
    /// the datagram is read: drain [`poll_delivery`](Self::poll_delivery) and resubmit the
    /// same bytes), [`ConnError::Backward`], [`ConnError::TimeOverflow`], or
    /// [`ConnError::Entropy`] when the counter-start draw on a Challenge is refused;
    /// nothing changes.
    pub fn handle_datagram<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        meta: RecvMeta<A>,
        buf: &mut [u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        if self.endpoint.has_pending_delivery() {
            return Err(ConnError::Undrained);
        }
        let mut clock = self.clock;
        clock.advance(now)?;
        let deadlines = Deadlines {
            handshake: now.checked_add_micros(self.handshake_timeout_us)?,
            inactive: now.checked_add_micros(self.inactivity_us)?,
        };
        let disposition = self.receive(now, deadlines, meta.from, buf, entropy)?;
        self.clock = clock;
        self.now = now;
        Ok(disposition)
    }

    /// Counts a drop and returns IGNORE.
    fn ignore(&mut self, reason: DropReason) -> Disposition {
        self.drops.bump(reason);
        Disposition::Ignore
    }

    /// Rules 1–3, then the per-type steps.
    fn receive<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        deadlines: Deadlines,
        from: A,
        buf: &mut [u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        // Rule 1.
        let Some(&type_byte) = buf.first() else {
            return Ok(self.ignore(DropReason::Size));
        };
        if buf.len() > MAX_DATAGRAM {
            return Ok(self.ignore(DropReason::Size));
        }
        // Rule 2: only the server's socket address, then the state gate.
        if from != self.server {
            return Ok(self.ignore(DropReason::WrongSource));
        }
        let packet_type = PacketType::from_byte(type_byte);
        let valid = match self.phase {
            ClientPhase::Requesting => packet_type == Some(PacketType::Challenge),
            ClientPhase::Responding | ClientPhase::Connected => {
                matches!(packet_type, Some(PacketType::Data | PacketType::Disconnect))
            }
            ClientPhase::Closed => false,
        };
        if !valid {
            return Ok(self.ignore(DropReason::StateGate));
        }
        // Rule 3.
        let Ok(header) = wire::read_sealed_header(buf) else {
            return Ok(self.ignore(DropReason::SealedHeader));
        };
        // Steps 1–2 of either path: an acceptable counter, then the AEAD under s2cKey.
        if !self.window.check(header.counter()) {
            return Ok(self.ignore(DropReason::Replayed));
        }
        let Ok(range) = wire::open_packet_in_place(buf, self.protocol_id, self.token.s2c_key())
        else {
            return Ok(self.ignore(DropReason::Forged));
        };
        let Some(plaintext) = buf.get(range) else {
            return Ok(self.ignore(DropReason::Internal));
        };
        if packet_type == Some(PacketType::Challenge) {
            self.receive_challenge(now, deadlines, header.counter(), plaintext, entropy)
        } else {
            Ok(self.receive_data(
                deadlines,
                header.counter(),
                packet_type == Some(PacketType::Disconnect),
                plaintext,
            ))
        }
    }

    /// PROTOCOL Challenge steps 3–5 (requesting; steps 1–2 passed).
    fn receive_challenge<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        deadlines: Deadlines,
        counter: u64,
        plaintext: &[u8],
        entropy: &mut E,
    ) -> Result<Disposition, ConnError> {
        let Ok(challenge) = <[u8; CHALLENGE_LEN]>::try_from(plaintext) else {
            // Steps 3 and 4: commit and refresh, then FATAL: the attempt is abandoned.
            if !self.window.commit(counter) {
                return Ok(self.ignore(DropReason::Internal));
            }
            self.handshake_deadline = deadlines.handshake;
            self.close(CloseReason::FatalReceive, false);
            return Ok(Disposition::Fatal);
        };
        // Step 5's draw comes before step 3's commit, so a refused draw changes nothing.
        let mut draw = [0u8; CLIENT_DRAW];
        entropy.fill(&mut draw)?;
        // Step 3.
        if !self.window.commit(counter) {
            // Unreachable: the check passed and nothing ran in between.
            return Ok(self.ignore(DropReason::Internal));
        }
        self.handshake_deadline = deadlines.handshake;
        // Step 5: §Handshake step 3.
        self.counter = Some(counter_start(draw));
        self.challenge = challenge;
        self.phase = ClientPhase::Responding;
        self.next_send = now;
        Ok(Disposition::Accept)
    }

    /// PROTOCOL Data and Disconnect steps 4–12 (responding or connected; steps 2–3 passed).
    fn receive_data(
        &mut self,
        deadlines: Deadlines,
        counter: u64,
        disconnect: bool,
        plaintext: &[u8],
    ) -> Disposition {
        // Step 4.
        if !self.window.commit(counter) {
            return self.ignore(DropReason::Internal);
        }
        if self.phase == ClientPhase::Connected {
            self.inactive_at = deadlines.inactive;
        } else {
            self.handshake_deadline = deadlines.handshake;
        }
        // Step 5 (local) is non-binding on the client. Step 6.
        if disconnect {
            self.close(CloseReason::PeerDisconnect, false);
            return Disposition::Accept;
        }
        // Step 7: Data on a responding client connects it, whatever the final disposition.
        if self.phase == ClientPhase::Responding {
            self.phase = ClientPhase::Connected;
            self.inactive_at = deadlines.inactive;
            self.events.push_back(ClientEvent::Connected);
        }
        // Steps 8–12.
        // `handle_datagram` refused the datagram while a delivery was pending, so the
        // endpoint cannot refuse it now; if it did, the drop is counted, not hidden.
        let Ok(received) = self.endpoint.receive(plaintext) else {
            return self.ignore(DropReason::Internal);
        };
        let disposition = received.disposition();
        if disposition == Disposition::Fatal {
            self.close(CloseReason::FatalReceive, true);
        }
        disposition
    }

    /// Ends the attempt or the connection, with Disconnect copies when `notify` and a
    /// counter remains.
    fn close(&mut self, reason: CloseReason, notify: bool) {
        if self.phase == ClientPhase::Closed {
            return;
        }
        let sealable = self.counter.is_some_and(|c| c < COUNTER_LIMIT);
        self.closing_copies = if notify && sealable {
            DISCONNECT_COPIES
        } else {
            0
        };
        self.phase = ClientPhase::Closed;
        self.events.push_back(ClientEvent::Closed { reason });
    }

    // ---- transmit -----------------------------------------------------------------------

    /// Writes the next datagram due at `now` into `out` (at least `MAX_DATAGRAM` bytes) and
    /// returns it, or `Ok(None)` when nothing is due.
    ///
    /// # Errors
    /// [`ConnError::Backward`], [`ConnError::TimeOverflow`] or [`ConnError::BufferTooSmall`];
    /// nothing changes.
    pub fn poll_transmit(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<Transmit<A>>, ConnError> {
        let mut clock = self.clock;
        clock.advance(now)?;
        now.checked_add_micros(self.transmit_headroom_us)?;
        let resend_at = now.checked_add_micros(HANDSHAKE_RESEND_US)?;
        if out.len() < MAX_DATAGRAM {
            return Err(ConnError::BufferTooSmall);
        }
        self.clock = clock;
        self.now = now;
        Ok(match self.phase {
            ClientPhase::Closed => self.next_disconnect(budget, out),
            ClientPhase::Requesting => self.next_request(now, resend_at, budget, out),
            ClientPhase::Responding => self.next_response(now, resend_at, budget, out),
            ClientPhase::Connected => self.next_data(now, budget, out),
        })
    }

    /// A ConnectRequest, when one is due.
    fn next_request(
        &mut self,
        now: Time,
        resend_at: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Option<Transmit<A>> {
        if now < self.next_send {
            return None;
        }
        let request = self.token.connect_request();
        if !budget.allows(u64::try_from(request.encoded_len()).ok()?) {
            return None;
        }
        let written = request.encode(out).ok()?;
        budget.charge(u64::try_from(written).ok()?).ok()?;
        self.next_send = resend_at;
        Some(Transmit {
            destination: self.server,
            len: written,
            packet_type: PacketType::ConnectRequest,
        })
    }

    /// A ChallengeResponse, when one is due.
    fn next_response(
        &mut self,
        now: Time,
        resend_at: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Option<Transmit<A>> {
        if now < self.next_send {
            return None;
        }
        let Some((counter, next)) = self.next_counter() else {
            self.close(CloseReason::CounterExhausted, false);
            return None;
        };
        let len = CHALLENGE_LEN.checked_add(SEALED_OVERHEAD)?;
        if !budget.allows(u64::try_from(len).ok()?) {
            return None;
        }
        out.get_mut(HEADER_LEN..HEADER_LEN + CHALLENGE_LEN)?
            .copy_from_slice(&self.challenge);
        let written = wire::seal_packet(
            SealedType::ChallengeResponse,
            self.protocol_id,
            counter,
            self.token.c2s_key(),
            out,
            CHALLENGE_LEN,
        )
        .ok()?;
        budget.charge(u64::try_from(written).ok()?).ok()?;
        self.counter = Some(next);
        self.next_send = resend_at;
        Some(Transmit {
            destination: self.server,
            len: written,
            packet_type: PacketType::ChallengeResponse,
        })
    }

    /// A Data packet, when the scheduler has one.
    fn next_data(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Option<Transmit<A>> {
        let Some((counter, next)) = self.next_counter() else {
            self.close(CloseReason::CounterExhausted, false);
            return None;
        };
        let body = out.get_mut(HEADER_LEN..HEADER_LEN + MAX_PLAINTEXT)?;
        let (reason, notify) = match self.endpoint.poll_packet(now, budget, body) {
            Ok(None) => return None,
            Ok(Some(len)) => match wire::seal_packet(
                SealedType::Data,
                self.protocol_id,
                counter,
                self.token.c2s_key(),
                out,
                len,
            ) {
                Ok(written) => {
                    self.counter = Some(next);
                    return Some(Transmit {
                        destination: self.server,
                        len: written,
                        packet_type: PacketType::Data,
                    });
                }
                Err(WireError::CounterTooLarge) => (CloseReason::CounterExhausted, false),
                Err(_) => (CloseReason::Internal, true),
            },
            Err(PollError::SendLimit) => (CloseReason::SendLimit, true),
            Err(PollError::InvalidPlan) => (CloseReason::Internal, true),
            // Unreachable after `poll_transmit`'s checks; an invariant failure closes with
            // its own reason.
            Err(PollError::Backward | PollError::TimeOverflow | PollError::BufferTooSmall) => {
                (CloseReason::Internal, true)
            }
        };
        self.close(reason, notify);
        self.next_disconnect(budget, out)
    }

    /// The next Disconnect copy after a close.
    fn next_disconnect(&mut self, budget: &mut SendBudget, out: &mut [u8]) -> Option<Transmit<A>> {
        let copies = self.closing_copies.checked_sub(1)?;
        let Some((counter, next)) = self.next_counter() else {
            self.closing_copies = 0;
            return None;
        };
        if !budget.allows(u64::try_from(SEALED_OVERHEAD).ok()?) {
            return None;
        }
        let written = wire::seal_packet(
            SealedType::Disconnect,
            self.protocol_id,
            counter,
            self.token.c2s_key(),
            out,
            0,
        );
        let Ok(written) = written else {
            self.closing_copies = 0;
            self.drops.bump(DropReason::Internal);
            return None;
        };
        budget.charge(u64::try_from(written).ok()?).ok()?;
        self.counter = Some(next);
        self.closing_copies = copies;
        Some(Transmit {
            destination: self.server,
            len: written,
            packet_type: PacketType::Disconnect,
        })
    }

    /// The counter to seal next and its successor, or `None` when no counter below 2⁵³
    /// remains (or none was drawn).
    fn next_counter(&self) -> Option<(u64, u64)> {
        let c = self.counter.filter(|c| *c < COUNTER_LIMIT)?;
        Some((c, c.checked_add(1)?))
    }

    // ---- timers -------------------------------------------------------------------------

    /// The earliest `now` at which `handle_timeout` or `poll_transmit` has work.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Time> {
        match self.phase {
            ClientPhase::Closed => (self.closing_copies > 0).then_some(self.now),
            ClientPhase::Requesting | ClientPhase::Responding => {
                Some(self.next_send.min(self.handshake_deadline))
            }
            ClientPhase::Connected => Some(match self.endpoint.next_deadline() {
                Some(d) => d.min(self.inactive_at),
                None => self.inactive_at,
            }),
        }
    }

    /// Runs the timers due at `now`: the handshake timeout (the attempt is abandoned) and
    /// the inactivity timeout (S8).
    ///
    /// # Errors
    /// [`ConnError::Backward`]; nothing changes.
    pub fn handle_timeout(&mut self, now: Time) -> Result<(), ConnError> {
        self.clock.advance(now)?;
        self.now = now;
        match self.phase {
            ClientPhase::Requesting | ClientPhase::Responding if now >= self.handshake_deadline => {
                self.close(CloseReason::HandshakeTimeout, true);
            }
            ClientPhase::Connected if now >= self.inactive_at => {
                self.close(CloseReason::Inactivity, false);
            }
            _ => {}
        }
        Ok(())
    }

    // ---- application --------------------------------------------------------------------

    /// Queues a message (C7).
    ///
    /// # Errors
    /// [`SendError::NotConnected`] before the client is connected and after it closes; C6's
    /// `TooLarge` and `Backpressure`; and `IdsExhausted` (S3), which also closes.
    pub fn send(&mut self, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if self.phase != ClientPhase::Connected {
            return Err(SendError::NotConnected);
        }
        let sent = match reliability {
            Reliability::Reliable => self.endpoint.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => self.endpoint.send_unreliable(msg).map(Sent::Unreliable),
        };
        match sent {
            Ok(s) => Ok(s),
            Err(reliable::SendError::IdsExhausted) => {
                self.close(CloseReason::IdsExhausted, true);
                Err(SendError::IdsExhausted)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Ends the attempt or the connection (close reason local `disconnect`).
    ///
    /// # Errors
    /// [`SendError::NotConnected`] once closed.
    pub fn disconnect(&mut self) -> Result<(), SendError> {
        if self.phase == ClientPhase::Closed {
            return Err(SendError::NotConnected);
        }
        self.close(CloseReason::LocalDisconnect, true);
        Ok(())
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// The bytes its reliable endpoint's core reserved (test only).
    #[cfg(test)]
    pub(crate) fn reserved_bytes_for_test(&self) -> usize {
        self.endpoint.reserved_bytes_for_test()
    }

    /// Whether a delivery is still to be polled; `handle_datagram` refuses with
    /// [`ConnError::Undrained`] until none is.
    #[must_use]
    pub fn has_pending_delivery(&self) -> bool {
        self.endpoint.has_pending_delivery()
    }

    /// The next delivery, borrowed until the next mutating call. Drain it after every
    /// `handle_datagram`; the next `handle_datagram` is refused until it is drained.
    pub fn poll_delivery(&mut self) -> Option<Delivery<'_>> {
        self.endpoint.poll_delivery()
    }

    // ---- observation --------------------------------------------------------------------

    /// The phase.
    #[must_use]
    pub const fn phase(&self) -> ClientPhase {
        self.phase
    }

    /// The drop counters.
    #[must_use]
    pub const fn drops(&self) -> &Drops {
        &self.drops
    }

    /// The reliable endpoint's counters.
    #[must_use]
    pub fn stats(&self) -> reliable::Stats {
        self.endpoint.stats()
    }

    /// Whether an unreliable message is queued unsent (C13's `unreliable_queued`).
    #[must_use]
    pub fn unreliable_queued(&self) -> bool {
        self.endpoint.core().has_unreliable_queued()
    }

    /// C7's canonical state (test only): the phase and, unless closed, the window's
    /// canonical part.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn canonical_state(&self) -> (ClientPhase, Option<super::CanonicalWindow>) {
        match self.phase {
            ClientPhase::Closed => (ClientPhase::Closed, None),
            phase => (phase, super::CanonicalWindow::of(&self.window)),
        }
    }

    /// Sets the next send counter (unit tests: the 2⁵³ close).
    #[cfg(test)]
    pub(crate) fn set_send_counter(&mut self, counter: u64) {
        self.counter = Some(counter);
    }
}
