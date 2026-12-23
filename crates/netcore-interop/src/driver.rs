//! The Rust interop driver (CONTRACTS.md C10): the C10 transcript's client and server over
//! the sans-IO endpoints (C7), with the call log.
//!
//! Each role is a *core* ([`ClientCore`], [`ServerCore`]) that makes every endpoint call
//! itself and logs it: [`handle`](ClientCore::handle) for one received datagram, and
//! [`step`](ClientCore::step) for the timers, the application and the transmit pass. A core
//! never reads a clock or a socket. [`run_live`] drives a core over a non-blocking std
//! `UdpSocket` on IPv4 loopback; [`crate::replay`] drives the same core from a call log. So
//! the verdict, a pure function of the calls and their results, replays too.
//!
//! The application logic is the TS driver's (`ts/src/conformance/interop/driver.ts`), so the
//! two sides fail a run for the same reasons, under the same codes.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use netcore_proto::conn::{
    CanonicalAddr, Client, ClientConfig, ClientEvent, CloseReason, ConnError, DropReason, RecvMeta,
    Reliability, SendError, Server, ServerConfig, ServerEvent,
};
use netcore_proto::reliable::DeliveryKind;
use netcore_proto::token::ClientToken;
use netcore_proto::wire::{Key, MAX_DATAGRAM, PacketType};
use netcore_proto::{ConnId, Disposition, Entropy, SendBudget, Time, UnixMs};

use crate::calllog::Sink;
use crate::clock::{Clock, unix_now};
use crate::error::{Failure, InteropError};
use crate::json::Line;
use crate::rand::{Recording, fnv1a64};
use crate::transcript::{
    DEADLINE_US, MAX_CLIENT_TO_SERVER, PROTOCOL_ID, RELIABLE_QUEUE_BYTES, RELIABLE_SIZES,
    UNRELIABLE_COUNT, UNRELIABLE_INTERVAL_US, read_unreliable, reliable_message,
    unreliable_message,
};

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The role finished its part of the transcript; its counters.
    Pass(Vec<(String, u64)>),
    /// A C10 violation, with a detail.
    Fail {
        /// The code.
        code: Failure,
        /// What happened.
        detail: String,
    },
}

impl Outcome {
    /// Whether it passed.
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(self, Self::Pass(_))
    }

    /// The failure code, if any.
    #[must_use]
    pub const fn failure(&self) -> Option<Failure> {
        match self {
            Self::Pass(_) => None,
            Self::Fail { code, .. } => Some(*code),
        }
    }

    /// A summary counter of a pass.
    #[must_use]
    pub fn counter(&self, name: &str) -> Option<u64> {
        match self {
            Self::Pass(s) => s.iter().find(|(n, _)| *n == name).map(|(_, v)| *v),
            Self::Fail { .. } => None,
        }
    }

    fn line(&self, seq: u64, now: Time) -> String {
        let line = Line::new("call", "result")
            .u64("seq", seq)
            .u64("now_us", now.as_micros());
        match self {
            Self::Pass(summary) => summary
                .iter()
                .fold(line.str("result", "pass"), |l, (k, v)| l.u64(k, *v))
                .finish(),
            Self::Fail { code, detail } => line
                .str("result", "fail")
                .str("code", code.name())
                .str("detail", detail)
                .finish(),
        }
    }
}

/// A fault injected into the Rust server's application, to prove that a failing run
/// replays (the brief's injected failure).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Injection {
    /// The server flips the first byte of its echo of reliable message `index`.
    CorruptEcho(usize),
}

/// The configuration both Rust roles run (C10): the declared 1 MiB client → server maximum,
/// and a reliable queue above the transcript's total. Everything else is the endpoints'
/// default. It is logged in `start` and checked on replay.
fn config_line(line: Line) -> Line {
    line.u64("protocol_id", u64::from(PROTOCOL_ID))
        .u64("max_c2s", u64::from(MAX_CLIENT_TO_SERVER))
        .u64("reliable_queue_bytes", u64::from(RELIABLE_QUEUE_BYTES))
}

fn disposition_name(d: Disposition) -> &'static str {
    match d {
        Disposition::Ignore => "ignore",
        Disposition::IgnoreAfterAuth => "ignore_after_auth",
        Disposition::Accept => "accept",
        Disposition::Fatal => "fatal",
    }
}

fn reason_name(r: CloseReason) -> &'static str {
    match r {
        CloseReason::PeerDisconnect => "peer_disconnect",
        CloseReason::FatalReceive => "fatal_receive",
        CloseReason::Inactivity => "inactivity",
        CloseReason::HandshakeTimeout => "handshake_timeout",
        CloseReason::SendLimit => "send_limit",
        CloseReason::IdsExhausted => "ids_exhausted",
        CloseReason::CounterExhausted => "counter_exhausted",
        CloseReason::Internal => "internal",
        CloseReason::LocalDisconnect => "local_disconnect",
    }
}

fn send_error_name(e: SendError) -> &'static str {
    match e {
        SendError::TooLarge => "too_large",
        SendError::Backpressure => "backpressure",
        SendError::IdsExhausted => "ids_exhausted",
        SendError::UnknownConnection => "unknown_connection",
        SendError::NotConnected => "not_connected",
        SendError::WrongRole => "wrong_role",
    }
}

/// One datagram a step sent.
pub type Outgoing = (SocketAddr, Vec<u8>);

/// The log writer every core shares: numbers the lines.
#[derive(Debug)]
struct Log<S> {
    sink: S,
    seq: u64,
}

impl<S: Sink> Log<S> {
    fn call(&mut self, call: &str) -> Line {
        let line = Line::new("call", call).u64("seq", self.seq);
        self.seq = self.seq.wrapping_add(1);
        line
    }

    fn write(&mut self, line: Line) -> Result<(), InteropError> {
        self.sink.line(line.finish())
    }

    fn input_datagram(
        &mut self,
        now: Time,
        unix: Option<UnixMs>,
        from: SocketAddr,
        data: &[u8],
    ) -> Result<(), InteropError> {
        let line = self.call("handle_datagram").u64("now_us", now.as_micros());
        let line = match unix {
            Some(u) => line.u64("unix_ms", u.as_millis()),
            None => line,
        };
        let line = line
            .str("from", &from.to_string())
            .u64("len", data.len() as u64)
            .hex("hex", data)
            .str("fnv", &format!("{:016x}", fnv1a64(data)))
            .null("relay");
        self.write(line)
    }

    fn draws(&mut self, now: Time, draws: &[Vec<u8>]) -> Result<(), InteropError> {
        for d in draws {
            let line = self
                .call("entropy")
                .u64("now_us", now.as_micros())
                .u64("len", d.len() as u64)
                .hex("hex", d);
            self.write(line)?;
        }
        Ok(())
    }

    fn transmit(
        &mut self,
        now: Time,
        to: SocketAddr,
        packet_type: PacketType,
        data: &[u8],
    ) -> Result<(), InteropError> {
        let line = self
            .call("poll_transmit")
            .u64("now_us", now.as_micros())
            .str("to", &to.to_string())
            .u64("len", data.len() as u64)
            .u64("type", u64::from(packet_type.to_byte()))
            .str("fnv", &format!("{:016x}", fnv1a64(data)));
        self.write(line)
    }

    fn fault(
        &mut self,
        now: Time,
        what: &str,
        e: impl std::fmt::Display,
    ) -> Result<(), InteropError> {
        let line = self
            .call("fault")
            .u64("now_us", now.as_micros())
            .str("in", what)
            .str("error", &e.to_string());
        self.write(line)
    }
}

// ------------------------------------------------------------------------------- client

/// The client role's application: the C10 sequence (steps 2–4).
#[derive(Debug, Default)]
struct ClientApp {
    connected_at: Option<Time>,
    echoes_checked: usize,
    unreliable_sent: u32,
    unreliable_backpressure: u64,
    next_unreliable_at: Option<Time>,
    disconnected: bool,
    outcome: Option<Outcome>,
}

impl ClientApp {
    fn fail(&mut self, code: Failure, detail: String) {
        if self.outcome.is_none() {
            self.outcome = Some(Outcome::Fail { code, detail });
        }
    }
}

/// The client role over the sans-IO client.
#[derive(Debug)]
pub struct ClientCore<S> {
    client: Client<CanonicalAddr>,
    app: ClientApp,
    log: Log<S>,
    out: Box<[u8; MAX_DATAGRAM]>,
    ended: bool,
}

impl<S: Sink> ClientCore<S> {
    /// A client at `now` for `token` and the server (or relay) at `server`, logging `start`.
    ///
    /// # Errors
    /// [`InteropError::Config`] when the client refuses its configuration; a log error.
    pub fn new(
        token: ClientToken,
        local: SocketAddr,
        server: SocketAddr,
        now: Time,
        sink: S,
    ) -> Result<Self, InteropError> {
        let mut config = ClientConfig::new(token, CanonicalAddr::from(server));
        config.protocol_id = PROTOCOL_ID;
        config.max_c2s = MAX_CLIENT_TO_SERVER;
        config.reliable_queue_bytes = RELIABLE_QUEUE_BYTES;
        let client = Client::new(config, now)?;
        let mut log = Log { sink, seq: 0 };
        let line = log
            .call("start")
            .u64("now_us", now.as_micros())
            .str("role", "client")
            .str("address", &local.to_string())
            .str("server", &server.to_string());
        log.write(config_line(line))?;
        Ok(Self {
            client,
            app: ClientApp::default(),
            log,
            out: Box::new([0; MAX_DATAGRAM]),
            ended: false,
        })
    }

    /// The sink (a replay reads its cursor).
    pub const fn sink(&self) -> &S {
        &self.log.sink
    }

    /// The sink, mutably (a live run flushes it).
    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.log.sink
    }

    /// One received datagram.
    ///
    /// # Errors
    /// A log error only; an endpoint fault fails the run instead.
    pub fn handle<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        from: SocketAddr,
        data: &mut [u8],
        entropy: &mut E,
    ) -> Result<(), InteropError> {
        if self.ended {
            return Ok(());
        }
        self.log.input_datagram(now, None, from, data)?;
        let mut rec = Recording::new(entropy);
        let r = self.client.handle_datagram(
            now,
            RecvMeta::new(CanonicalAddr::from(from)),
            data,
            &mut rec,
        );
        let draws = rec.draws;
        self.log.draws(now, &draws)?;
        match r {
            Ok(d) => {
                let line = self
                    .log
                    .call("disposition")
                    .u64("now_us", now.as_micros())
                    .str("disposition", disposition_name(d));
                self.log.write(line)?;
            }
            Err(ConnError::Undrained) => {
                // C-E14: only a driver that skipped a drain sees this; it is never a C10
                // outcome. Log it, then stop the run as a harness defect.
                self.log
                    .fault(now, "handle_datagram", ConnError::Undrained)?;
                return Err(InteropError::Undrained);
            }
            Err(e) => {
                self.log.fault(now, "handle_datagram", e)?;
                self.app
                    .fail(Failure::EndpointFault, format!("handle_datagram: {e}"));
            }
        }
        self.drain(now)
    }

    /// Drains events, then deliveries (C7 › Order), into the application.
    fn drain(&mut self, now: Time) -> Result<(), InteropError> {
        while let Some(ev) = self.client.poll_event() {
            match ev {
                ClientEvent::Connected => {
                    let line = self
                        .log
                        .call("event")
                        .u64("now_us", now.as_micros())
                        .str("event", "connected");
                    self.log.write(line)?;
                    self.on_connected(now)?;
                }
                ClientEvent::Closed { reason } => {
                    let line = self
                        .log
                        .call("event")
                        .u64("now_us", now.as_micros())
                        .str("event", "closed")
                        .str("reason", reason_name(reason));
                    self.log.write(line)?;
                    if !self.app.disconnected {
                        self.app.fail(
                            Failure::ClosedEarly,
                            format!("closed: {}", reason_name(reason)),
                        );
                    }
                }
                _ => {}
            }
        }
        while let Some(d) = self.client.poll_delivery() {
            let reliable = d.kind() == DeliveryKind::Reliable;
            let bytes = d.bytes().to_vec();
            let line = self
                .log
                .call("deliver")
                .u64("now_us", now.as_micros())
                .bool("reliable", reliable)
                .u64("len", bytes.len() as u64)
                .str("fnv", &format!("{:016x}", fnv1a64(&bytes)));
            self.log.write(line)?;
            self.on_delivery(now, reliable, &bytes);
        }
        Ok(())
    }

    fn on_connected(&mut self, now: Time) -> Result<(), InteropError> {
        self.app.connected_at = Some(now);
        // C10 step 2: the four reliable messages, back to back, in order.
        for i in 0..RELIABLE_SIZES.len() {
            let Some(msg) = reliable_message(i) else {
                break;
            };
            let r = self.client.send(Reliability::Reliable, &msg);
            self.log_send(now, true, i as u64, msg.len(), r.err())?;
            if let Err(e) = r {
                self.app.fail(
                    Failure::SubmitRefused,
                    format!("reliable message {i}: {}", send_error_name(e)),
                );
                break;
            }
        }
        Ok(())
    }

    fn on_delivery(&mut self, now: Time, reliable: bool, bytes: &[u8]) {
        if !reliable {
            return self.app.fail(
                Failure::UnexpectedMessage,
                "an unreliable message from the server".into(),
            );
        }
        let i = self.app.echoes_checked;
        if reliable_message(i).as_deref() != Some(bytes) {
            return self.app.fail(
                Failure::EchoMismatch,
                format!("echo {i} of {} bytes", bytes.len()),
            );
        }
        self.app.echoes_checked = i.wrapping_add(1);
        if self.app.echoes_checked == RELIABLE_SIZES.len() {
            self.app.next_unreliable_at = Some(now);
        }
    }

    fn log_send(
        &mut self,
        now: Time,
        reliable: bool,
        index: u64,
        len: usize,
        err: Option<SendError>,
    ) -> Result<(), InteropError> {
        let line = self
            .log
            .call("send")
            .u64("now_us", now.as_micros())
            .bool("reliable", reliable)
            .u64("index", index)
            .u64("len", len as u64)
            .str("outcome", err.map_or("ok", send_error_name));
        self.log.write(line)
    }

    /// Timers, the application, and the transmit pass, at `now`. Returns the outcome once
    /// the role has ended (after its last datagrams are in `tx`).
    ///
    /// # Errors
    /// A log error only.
    pub fn step(
        &mut self,
        now: Time,
        tx: &mut Vec<Outgoing>,
    ) -> Result<Option<Outcome>, InteropError> {
        if self.ended {
            return Ok(None);
        }
        let line = self.log.call("step").u64("now_us", now.as_micros());
        self.log.write(line)?;
        if self.client.poll_timeout().is_some_and(|t| t <= now) {
            let line = self
                .log
                .call("handle_timeout")
                .u64("now_us", now.as_micros());
            self.log.write(line)?;
            if let Err(e) = self.client.handle_timeout(now) {
                self.log.fault(now, "handle_timeout", e)?;
                self.app
                    .fail(Failure::EndpointFault, format!("handle_timeout: {e}"));
            }
            self.drain(now)?;
        }
        if self.app.outcome.is_none() {
            self.application(now)?;
        }
        self.transmit(now, tx)?;
        self.drain(now)?;
        // The client ends at its Disconnect (a pass) or its first failure.
        match &self.app.outcome {
            Some(o) => {
                let o = o.clone();
                let line = o.line(self.log.seq, now);
                self.log.seq = self.log.seq.wrapping_add(1);
                self.log.sink.line(line)?;
                self.ended = true;
                Ok(Some(o))
            }
            None => Ok(None),
        }
    }

    fn application(&mut self, now: Time) -> Result<(), InteropError> {
        if let Some(c) = self.app.connected_at
            && now.micros_since(c).is_ok_and(|d| d > DEADLINE_US)
        {
            self.app.fail(
                Failure::Deadline,
                format!("the sequence did not finish within {DEADLINE_US} us of Connected"),
            );
            return Ok(());
        }
        // C10 step 3, once every echo is checked: at most one per 10 ms of this clock; a
        // Backpressure retried 10 ms later.
        if self.app.echoes_checked == RELIABLE_SIZES.len()
            && self.app.unreliable_sent < UNRELIABLE_COUNT
            && self.app.next_unreliable_at.is_some_and(|t| now >= t)
        {
            let i = self.app.unreliable_sent;
            let msg = unreliable_message(i);
            let r = self.client.send(Reliability::Unreliable, &msg);
            self.log_send(now, false, u64::from(i), msg.len(), r.err())?;
            match r {
                Ok(_) => self.app.unreliable_sent = i.wrapping_add(1),
                Err(SendError::Backpressure) => {
                    self.app.unreliable_backpressure =
                        self.app.unreliable_backpressure.wrapping_add(1);
                }
                Err(e) => self.app.fail(
                    Failure::SubmitRefused,
                    format!("unreliable message {i}: {}", send_error_name(e)),
                ),
            }
            self.app.next_unreliable_at = Some(
                now.checked_add_micros(UNRELIABLE_INTERVAL_US)
                    .map_err(|_| InteropError::Clock)?,
            );
        }
        // C10 step 4: the last one submitted and the unreliable queue empty (every submitted
        // message carried or dropped by the flush rule), then Disconnect.
        let core = self.client.stats().core;
        let unsent = u64::from(self.app.unreliable_sent)
            .wrapping_sub(core.unreliable_sent.wrapping_add(core.unreliable_dropped));
        if self.app.outcome.is_none() && self.app.unreliable_sent == UNRELIABLE_COUNT && unsent == 0
        {
            self.app.disconnected = true;
            let line = self.log.call("disconnect").u64("now_us", now.as_micros());
            self.log.write(line)?;
            if let Err(e) = self.client.disconnect() {
                self.app.fail(
                    Failure::ClosedEarly,
                    format!("disconnect: {}", send_error_name(e)),
                );
            } else {
                // Step 4 follows step 2's echoes, so the client is connected here.
                let connected = self.app.connected_at.ok_or(InteropError::Clock)?;
                let elapsed = now
                    .micros_since(connected)
                    .map_err(|_| InteropError::Clock)?;
                self.app.outcome = Some(Outcome::Pass(vec![
                    ("echoes_checked".into(), self.app.echoes_checked as u64),
                    (
                        "unreliable_sent".into(),
                        u64::from(self.app.unreliable_sent),
                    ),
                    (
                        "unreliable_backpressure".into(),
                        self.app.unreliable_backpressure,
                    ),
                    ("connected_to_disconnect_us".into(), elapsed),
                ]));
            }
        }
        Ok(())
    }

    fn transmit(&mut self, now: Time, tx: &mut Vec<Outgoing>) -> Result<(), InteropError> {
        loop {
            let mut budget = SendBudget::UNLIMITED;
            match self
                .client
                .poll_transmit(now, &mut budget, &mut self.out[..])
            {
                Ok(Some(t)) => {
                    let to: SocketAddr = t.destination.into();
                    let data = self.out.get(..t.len).ok_or(InteropError::Usage(
                        "poll_transmit reported more bytes than its buffer".into(),
                    ))?;
                    self.log.transmit(now, to, t.packet_type, data)?;
                    tx.push((to, data.to_vec()));
                }
                Ok(None) => return Ok(()),
                Err(e) => {
                    self.log.fault(now, "poll_transmit", e)?;
                    self.app
                        .fail(Failure::EndpointFault, format!("poll_transmit: {e}"));
                    return Ok(());
                }
            }
        }
    }

    /// When the core next has work if nothing arrives.
    #[must_use]
    pub fn next_wake(&self) -> Option<Time> {
        let deadline = self
            .app
            .connected_at
            .and_then(|c| c.checked_add_micros(DEADLINE_US.wrapping_add(1)).ok());
        [
            self.client.poll_timeout(),
            self.app.next_unreliable_at,
            deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

// ------------------------------------------------------------------------------- server

/// The server role's application: echo each reliable message (C10 step 2), check step 3's
/// unreliable messages, and pass on the client's Disconnect (step 4).
#[derive(Debug)]
struct ServerApp {
    conn: Option<ConnId>,
    reliable_delivered: usize,
    unreliable_seen: Vec<bool>,
    unreliable_received: u64,
    disconnect_throttled: u64,
    timeout_at: Time,
    inject: Option<Injection>,
    outcome: Option<Outcome>,
}

impl ServerApp {
    fn fail(&mut self, code: Failure, detail: String) {
        if self.outcome.is_none() {
            self.outcome = Some(Outcome::Fail { code, detail });
        }
    }
}

/// How long a Rust server waits for the client's Disconnect: C10's deadline plus a minute,
/// for a client that starts late (the TS driver's default).
pub const SERVER_TIMEOUT_US: u64 = DEADLINE_US + 60_000_000;

/// The server role over the sans-IO server.
#[derive(Debug)]
pub struct ServerCore<S> {
    server: Server<CanonicalAddr>,
    app: ServerApp,
    log: Log<S>,
    out: Box<[u8; MAX_DATAGRAM]>,
    ended: bool,
}

/// The Rust server's post-authentication rate limit (Data step 5) in an interop run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PostAuth {
    /// Sized far above the transcript, so it never binds. It is the one local step that can
    /// fail a conforming C10 run: it precedes step 6, so a throttled Disconnect is never
    /// observed. C10 sizes local configuration so that no local limit fails the transcript
    /// (its queue bounds); the interop server does the same, keeping every other production
    /// default (WP8-3).
    #[default]
    NonBinding,
    /// The production default (400/s, burst 200), for measurement.
    Production,
}

/// The server's options beyond the transcript's fixed configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerOptions {
    /// The post-authentication rate limit.
    pub post_auth: PostAuth,
    /// A fault to inject.
    pub inject: Option<Injection>,
}

/// The server's fixed configuration, from the token key and its public address.
fn server_config(token_key: Key, public_address: &[u8], post_auth: PostAuth) -> ServerConfig {
    let mut config = ServerConfig::new(token_key, public_address, PROTOCOL_ID);
    config.max_c2s = MAX_CLIENT_TO_SERVER;
    config.reliable_queue_bytes = RELIABLE_QUEUE_BYTES;
    if post_auth == PostAuth::NonBinding {
        config.policy.post_auth =
            netcore_proto::conn::BucketConfig::new(POST_AUTH_RATE, POST_AUTH_RATE);
    }
    config
}

/// The interop server's post-authentication bucket under [`PostAuth::NonBinding`]: far
/// above any rate a loopback transcript reaches, so Data step 5 never binds.
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero literal is a build error, never a run-time panic"
)]
const POST_AUTH_RATE: std::num::NonZeroU32 = match std::num::NonZeroU32::new(1_000_000) {
    Some(v) => v,
    None => panic!("the bucket rate is at least 1"),
};

impl<S: Sink> ServerCore<S> {
    /// A server at `now`, logging `start`. `policy_entropy` keys the handshake limiter; it is
    /// never logged (C-E13), and a replay may give any.
    ///
    /// # Errors
    /// [`InteropError::Config`]; a log error.
    pub fn new<E: Entropy + ?Sized>(
        token_key: Key,
        public_address: &[u8],
        local: SocketAddr,
        now: Time,
        policy_entropy: &mut E,
        options: ServerOptions,
        sink: S,
    ) -> Result<Self, InteropError> {
        let inject = options.inject;
        let server = Server::new(
            server_config(token_key, public_address, options.post_auth),
            policy_entropy,
            now,
        )?;
        let mut log = Log { sink, seq: 0 };
        let line = log
            .call("start")
            .u64("now_us", now.as_micros())
            .str("role", "server")
            .str("address", &local.to_string())
            .hex("public_address", public_address);
        let line = match inject {
            Some(Injection::CorruptEcho(i)) => line.u64("inject_corrupt_echo", i as u64),
            None => line,
        };
        let line = line.bool(
            "post_auth_production",
            options.post_auth == PostAuth::Production,
        );
        log.write(config_line(line))?;
        Ok(Self {
            server,
            app: ServerApp {
                conn: None,
                reliable_delivered: 0,
                unreliable_seen: vec![false; UNRELIABLE_COUNT as usize],
                unreliable_received: 0,
                disconnect_throttled: 0,
                timeout_at: now
                    .checked_add_micros(SERVER_TIMEOUT_US)
                    .map_err(|_| InteropError::Clock)?,
                inject,
                outcome: None,
            },
            log,
            out: Box::new([0; MAX_DATAGRAM]),
            ended: false,
        })
    }

    /// The sink.
    pub const fn sink(&self) -> &S {
        &self.log.sink
    }

    /// The sink, mutably.
    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.log.sink
    }

    /// One received datagram.
    ///
    /// # Errors
    /// A log error only.
    pub fn handle<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        from: SocketAddr,
        data: &mut [u8],
        entropy: &mut E,
    ) -> Result<(), InteropError> {
        if self.ended {
            return Ok(());
        }
        self.log.input_datagram(now, Some(unix), from, data)?;
        let is_disconnect = data.first() == Some(&PacketType::Disconnect.to_byte());
        let mut rec = Recording::new(entropy);
        let r = self.server.handle_datagram(
            now,
            unix,
            RecvMeta::new(CanonicalAddr::from(from)),
            data,
            &mut rec,
        );
        let draws = rec.draws;
        self.log.draws(now, &draws)?;
        match r {
            Ok(d) => {
                let line = self
                    .log
                    .call("disposition")
                    .u64("now_us", now.as_micros())
                    .str("disposition", disposition_name(d));
                self.log.write(line)?;
                // Only Data step 5 makes an authenticated Disconnect IGNORE-AFTER-AUTH.
                if is_disconnect && d == Disposition::IgnoreAfterAuth {
                    self.app.disconnect_throttled = self.app.disconnect_throttled.wrapping_add(1);
                }
            }
            Err(ConnError::Undrained) => {
                // C-E14: only a driver that skipped a drain sees this; it is never a C10
                // outcome. Log it, then stop the run as a harness defect.
                self.log
                    .fault(now, "handle_datagram", ConnError::Undrained)?;
                return Err(InteropError::Undrained);
            }
            Err(e) => {
                self.log.fault(now, "handle_datagram", e)?;
                self.app
                    .fail(Failure::EndpointFault, format!("handle_datagram: {e}"));
            }
        }
        self.drain(now)
    }

    fn drain(&mut self, now: Time) -> Result<(), InteropError> {
        while let Some(ev) = self.server.poll_event() {
            match ev {
                ServerEvent::Connected {
                    conn, client_id, ..
                } => {
                    let line = self
                        .log
                        .call("event")
                        .u64("now_us", now.as_micros())
                        .str("event", "connected")
                        .u64("conn", conn.get())
                        .u64("client_id", u64::from(client_id));
                    self.log.write(line)?;
                    match self.app.conn {
                        None => self.app.conn = Some(conn),
                        Some(first) => self.app.fail(
                            Failure::SecondConnection,
                            format!("connection {} after {}", conn.get(), first.get()),
                        ),
                    }
                }
                ServerEvent::Closed { conn, reason } => {
                    let line = self
                        .log
                        .call("event")
                        .u64("now_us", now.as_micros())
                        .str("event", "closed")
                        .u64("conn", conn.get())
                        .str("reason", reason_name(reason));
                    self.log.write(line)?;
                    self.on_closed(conn, reason);
                }
                _ => {}
            }
        }
        while let Some((conn, d)) = self.server.poll_delivery() {
            let reliable = d.kind() == DeliveryKind::Reliable;
            let bytes = d.bytes().to_vec();
            let line = self
                .log
                .call("deliver")
                .u64("now_us", now.as_micros())
                .u64("conn", conn.get())
                .bool("reliable", reliable)
                .u64("len", bytes.len() as u64)
                .str("fnv", &format!("{:016x}", fnv1a64(&bytes)));
            self.log.write(line)?;
            self.on_delivery(now, conn, reliable, bytes)?;
        }
        Ok(())
    }

    fn on_closed(&mut self, conn: ConnId, reason: CloseReason) {
        if self.app.conn != Some(conn) {
            return;
        }
        // The server observes the client's Disconnect (C10 step 4).
        if reason == CloseReason::PeerDisconnect
            && self.app.reliable_delivered == RELIABLE_SIZES.len()
        {
            if self.app.outcome.is_none() {
                self.app.outcome = Some(Outcome::Pass(vec![
                    ("reliable_echoed".into(), self.app.reliable_delivered as u64),
                    ("unreliable_received".into(), self.app.unreliable_received),
                    (
                        "post_auth_limited".into(),
                        self.server.drops().get(DropReason::PostAuthLimited),
                    ),
                    ("disconnect_throttled".into(), self.app.disconnect_throttled),
                    (
                        "token_rejected".into(),
                        self.server.drops().get(DropReason::TokenRejected),
                    ),
                    (
                        "size_dropped".into(),
                        self.server.drops().get(DropReason::Size),
                    ),
                    (
                        "implausible_counter".into(),
                        self.server.drops().get(DropReason::ImplausibleCounter),
                    ),
                ]));
            }
        } else if self.app.disconnect_throttled > 0 {
            self.app.fail(
                Failure::DisconnectThrottled,
                format!(
                    "{} Disconnect copies were IGNORE-AFTER-AUTH; closed: {}",
                    self.app.disconnect_throttled,
                    reason_name(reason)
                ),
            );
        } else {
            self.app.fail(
                Failure::ClosedEarly,
                format!("closed: {}", reason_name(reason)),
            );
        }
    }

    fn on_delivery(
        &mut self,
        now: Time,
        conn: ConnId,
        reliable: bool,
        mut bytes: Vec<u8>,
    ) -> Result<(), InteropError> {
        if self.app.conn != Some(conn) {
            self.app.fail(
                Failure::UnexpectedMessage,
                format!("a message on connection {}", conn.get()),
            );
            return Ok(());
        }
        if reliable {
            let i = self.app.reliable_delivered;
            if RELIABLE_SIZES.get(i) != Some(&bytes.len()) {
                self.app.fail(
                    Failure::UnexpectedMessage,
                    format!("reliable message {i} of {} bytes", bytes.len()),
                );
                return Ok(());
            }
            self.app.reliable_delivered = i.wrapping_add(1);
            if self.app.inject == Some(Injection::CorruptEcho(i))
                && let Some(b) = bytes.first_mut()
            {
                *b ^= 0xff;
            }
            // Echo it on the reliable channel as it is delivered (C10 step 2).
            let r = self.server.send(conn, Reliability::Reliable, &bytes);
            let line = self
                .log
                .call("send")
                .u64("now_us", now.as_micros())
                .bool("reliable", true)
                .u64("index", i as u64)
                .u64("len", bytes.len() as u64)
                .str("outcome", r.err().map_or("ok", send_error_name));
            self.log.write(line)?;
            if let Err(e) = r {
                self.app.fail(
                    Failure::SubmitRefused,
                    format!("echo {i}: {}", send_error_name(e)),
                );
            }
            return Ok(());
        }
        // The client sends step 3 only after checking every echo.
        if self.app.reliable_delivered < RELIABLE_SIZES.len() {
            self.app.fail(
                Failure::UnexpectedMessage,
                "an unreliable message before the four reliable ones".into(),
            );
            return Ok(());
        }
        match read_unreliable(&bytes) {
            Err(defect) => self
                .app
                .fail(Failure::UnreliableMalformed, format!("defect: {defect:?}")),
            Ok(index) => match self.app.unreliable_seen.get_mut(index as usize) {
                Some(seen) if *seen => self
                    .app
                    .fail(Failure::UnreliableDuplicate, format!("message {index}")),
                Some(seen) => {
                    *seen = true;
                    self.app.unreliable_received = self.app.unreliable_received.wrapping_add(1);
                }
                None => self
                    .app
                    .fail(Failure::UnreliableMalformed, format!("index {index}")),
            },
        }
        Ok(())
    }

    /// Timers and the transmit pass at `now`; the outcome once the role has ended.
    ///
    /// # Errors
    /// A log error only.
    pub fn step(
        &mut self,
        now: Time,
        tx: &mut Vec<Outgoing>,
    ) -> Result<Option<Outcome>, InteropError> {
        if self.ended {
            return Ok(None);
        }
        let line = self.log.call("step").u64("now_us", now.as_micros());
        self.log.write(line)?;
        if self.server.poll_timeout().is_some_and(|t| t <= now) {
            let line = self
                .log
                .call("handle_timeout")
                .u64("now_us", now.as_micros());
            self.log.write(line)?;
            if let Err(e) = self.server.handle_timeout(now) {
                self.log.fault(now, "handle_timeout", e)?;
                self.app
                    .fail(Failure::EndpointFault, format!("handle_timeout: {e}"));
            }
            self.drain(now)?;
        }
        if now > self.app.timeout_at {
            self.app.fail(
                Failure::Deadline,
                format!("no Disconnect within {SERVER_TIMEOUT_US} us"),
            );
        }
        loop {
            let mut budget = SendBudget::UNLIMITED;
            match self
                .server
                .poll_transmit(now, &mut budget, &mut self.out[..])
            {
                Ok(Some(t)) => {
                    let to: SocketAddr = t.destination.into();
                    let data = self.out.get(..t.len).ok_or(InteropError::Usage(
                        "poll_transmit reported more bytes than its buffer".into(),
                    ))?;
                    self.log.transmit(now, to, t.packet_type, data)?;
                    tx.push((to, data.to_vec()));
                }
                Ok(None) => break,
                Err(e) => {
                    self.log.fault(now, "poll_transmit", e)?;
                    self.app
                        .fail(Failure::EndpointFault, format!("poll_transmit: {e}"));
                    break;
                }
            }
        }
        self.drain(now)?;
        match &self.app.outcome {
            Some(o) => {
                let o = o.clone();
                let line = o.line(self.log.seq, now);
                self.log.seq = self.log.seq.wrapping_add(1);
                self.log.sink.line(line)?;
                self.ended = true;
                Ok(Some(o))
            }
            None => Ok(None),
        }
    }

    /// When the core next has work if nothing arrives.
    #[must_use]
    pub fn next_wake(&self) -> Option<Time> {
        [self.server.poll_timeout(), Some(self.app.timeout_at)]
            .into_iter()
            .flatten()
            .min()
    }
}

// ------------------------------------------------------------------------------- live loop

/// A role a live loop drives.
pub trait Role {
    /// One received datagram at `now` (and `unix`, which only a server reads).
    ///
    /// # Errors
    /// A log error.
    fn receive(
        &mut self,
        now: Time,
        unix: UnixMs,
        from: SocketAddr,
        data: &mut [u8],
        entropy: &mut dyn Entropy,
    ) -> Result<(), InteropError>;
    /// See [`ClientCore::step`].
    ///
    /// # Errors
    /// A log error.
    fn step(&mut self, now: Time, tx: &mut Vec<Outgoing>) -> Result<Option<Outcome>, InteropError>;
    /// See [`ClientCore::next_wake`].
    fn next_wake(&self) -> Option<Time>;
}

impl<S: Sink> Role for ClientCore<S> {
    fn receive(
        &mut self,
        now: Time,
        _unix: UnixMs,
        from: SocketAddr,
        data: &mut [u8],
        entropy: &mut dyn Entropy,
    ) -> Result<(), InteropError> {
        self.handle(now, from, data, entropy)
    }
    fn step(&mut self, now: Time, tx: &mut Vec<Outgoing>) -> Result<Option<Outcome>, InteropError> {
        Self::step(self, now, tx)
    }
    fn next_wake(&self) -> Option<Time> {
        Self::next_wake(self)
    }
}

impl<S: Sink> Role for ServerCore<S> {
    fn receive(
        &mut self,
        now: Time,
        unix: UnixMs,
        from: SocketAddr,
        data: &mut [u8],
        entropy: &mut dyn Entropy,
    ) -> Result<(), InteropError> {
        self.handle(now, unix, from, data, entropy)
    }
    fn step(&mut self, now: Time, tx: &mut Vec<Outgoing>) -> Result<Option<Outcome>, InteropError> {
        Self::step(self, now, tx)
    }
    fn next_wake(&self) -> Option<Time> {
        Self::next_wake(self)
    }
}

/// The longest a live loop sleeps between socket polls.
const POLL_US: u64 = 1_000;

/// What a live loop counted besides the endpoint's own calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoopCounters {
    /// Receives that returned `ConnectionReset` (Windows reports an ICMP port-unreachable
    /// for an earlier send this way); the loop carries on.
    pub resets: u64,
    /// Sends the socket refused for want of buffer (`WouldBlock`), and so dropped, as UDP
    /// may; the protocol recovers.
    pub send_dropped: u64,
}

/// Drives `role` over `socket` (made non-blocking here) until it ends, or until `stop` is
/// set (a failure: the harness gave up on it). It polls the socket
/// at least every millisecond, steps after each datagram and whenever the role's wake time
/// passes, and sends what each step returns.
///
/// # Errors
/// [`InteropError::Io`] for a socket failure; a log error.
pub fn run_live<R: Role + ?Sized>(
    socket: &UdpSocket,
    clock: &Clock,
    role: &mut R,
    entropy: &mut dyn Entropy,
    stop: &AtomicBool,
) -> Result<(Outcome, LoopCounters), InteropError> {
    socket
        .set_nonblocking(true)
        .map_err(|e| InteropError::io("make a socket non-blocking", &e))?;
    let mut counters = LoopCounters::default();
    let mut buf = vec![0u8; 65_536];
    let mut tx = Vec::new();
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok((
                Outcome::Fail {
                    code: Failure::Deadline,
                    detail: "stopped by the harness: its peer had ended long before".into(),
                },
                counters,
            ));
        }
        // One datagram, then a step: C6's driver polls after every delivery, so S7's
        // 16-packet clause is the endpoint's to keep, never lost to the driver's batching.
        let received = match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let now = clock.now()?;
                let unix = unix_now()?;
                let data = buf.get_mut(..n).ok_or(InteropError::Io {
                    what: "receive a datagram",
                    kind: std::io::ErrorKind::InvalidData,
                })?;
                role.receive(now, unix, from, data, entropy)?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                counters.resets = counters.resets.wrapping_add(1);
                continue;
            }
            Err(e) => return Err(InteropError::io("receive a datagram", &e)),
        };
        let now = clock.now()?;
        if received || role.next_wake().is_none_or(|w| w <= now) {
            tx.clear();
            let ended = role.step(now, &mut tx)?;
            for (to, data) in &tx {
                send(socket, *to, data, &mut counters)?;
            }
            if let Some(o) = ended {
                return Ok((o, counters));
            }
        }
        if !received {
            let now = clock.now()?;
            let wait = role
                .next_wake()
                .and_then(|w| w.micros_since(now).ok())
                .map_or(POLL_US, |us| us.min(POLL_US));
            if wait > 0 {
                std::thread::sleep(Duration::from_micros(wait));
            }
        }
    }
}

/// Sends one datagram on a non-blocking socket; a full buffer drops it (counted).
///
/// # Errors
/// [`InteropError::Io`] for any other failure than a full buffer or a reset.
pub fn send(
    socket: &UdpSocket,
    to: SocketAddr,
    data: &[u8],
    counters: &mut LoopCounters,
) -> Result<(), InteropError> {
    match socket.send_to(data, to) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            counters.send_dropped = counters.send_dropped.wrapping_add(1);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            counters.resets = counters.resets.wrapping_add(1);
            Ok(())
        }
        Err(e) => Err(InteropError::io("send a datagram", &e)),
    }
}
