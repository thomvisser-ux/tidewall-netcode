//! The one Rust trace engine (CONTRACTS.md C9 › Trace engine). Owned by WP10; the
//! signature below is pre-created by WP0 and frozen with the contracts.
//!
//! It runs every Rust trace: choice resolution, drain order and transmit retention,
//! choice 4's key and counter, the entropy streams, and canonical-state extraction, for
//! replay-op, receiver and connection traces. It takes a parsed trace and returns
//! structured results. The `0x0C`–`0x0E` fuzz targets call it from their binary payloads,
//! and the vector runner (WP9) from C8 JSON, so it is written once.
//!
//! Field names follow C8's JSON names, which are the authority.

use core::fmt;

use netcore_proto::base::ErrorCode;
use netcore_proto::conn::{
    self, AddressPhase as ProtoPhase, CanonicalWindow, Client, ClientConfig, ClientPhase,
    ClientPolicy, ConnError, LocalPolicy, PolicyAddr, RecvMeta, Server, ServerConfig, Transmit,
};
use netcore_proto::entropy::TestEntropy;
use netcore_proto::reliable::{
    self, Core, InitStateError, InitialState, PacketPlan, ReceiveError, WriteError,
};
use netcore_proto::replay::Window;
use netcore_proto::token::{ClientToken, ClientTokenParts, TokenFields, seal_token_fields};
use netcore_proto::types::PrefixKeyError;
use netcore_proto::wire::{self, Key, PacketType, test_hooks};
use netcore_proto::{Disposition, PrefixKey, SendBudget, Seq, Time, UnixMs};

/// One `replay` op (C8 `replay`; C9 `0x0C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayOp {
    /// `check(counter)`.
    Check(u64),
    /// `commit(counter)`.
    Commit(u64),
}

/// A receiver trace's optional initial state (C8 › Receiver traces).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitState {
    /// Local seqs sent.
    pub n: u64,
    /// Local seqs acknowledged, 1..=acked.
    pub acked: u64,
    /// Whether a remote seq has been accepted.
    pub has_remote: bool,
    /// The newest remote seq accepted.
    pub remote_seq: u16,
    /// The ack bits for the 32 remote seqs before `remote_seq`.
    pub bits: u32,
    /// The next reliable message id expected.
    pub next_expected: u64,
}

/// One receiver-trace event (C8 › Receiver traces; C9 `0x0D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiverEvent {
    /// The core writes `count` packets with empty plans.
    Tx {
        /// At least 1.
        count: u16,
    },
    /// The core receives this plaintext.
    Rx {
        /// The Data plaintext.
        plaintext: Vec<u8>,
    },
}

/// A receiver trace (C8 `receiver_trace`; C9 `0x0D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiverTrace {
    /// The receive direction's maximum message size.
    pub max_message: u32,
    /// The optional initial state.
    pub init: Option<InitState>,
    /// The events, in order.
    pub events: Vec<ReceiverEvent>,
}

/// A delivery's channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryKind {
    /// An unreliable message.
    Unreliable,
    /// A reliable message.
    Reliable,
}

/// What an IGNORE-AFTER-AUTH or ACCEPT rx event produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RxOutcome {
    /// Deliveries, in delivery order.
    pub deliveries: Vec<(DeliveryKind, Vec<u8>)>,
    /// Local seqs newly acknowledged among the 256 most recently sent, ascending.
    pub acknowledged: Vec<u64>,
    /// The ack the next packet would carry.
    pub ack: u16,
    /// The ack bits the next packet would carry.
    pub ack_bits: u32,
}

/// One receiver-trace result (C8 codes `tx_ok`, `tx_fatal`, `ignore_after_auth`,
/// `accept`, `fatal`). Results stop after the first FATAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiverResult {
    /// The tx event's packets were written.
    TxOk,
    /// The tx event hit the S2 limit.
    TxFatal,
    /// The rx event was IGNORE-AFTER-AUTH.
    IgnoreAfterAuth(RxOutcome),
    /// The rx event was ACCEPT.
    Accept(RxOutcome),
    /// The rx event was FATAL.
    Fatal,
}

/// Which of a token's keys choice 3 seals under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDir {
    /// The client → server key.
    C2s,
    /// The server → client key.
    S2c,
}

/// A connection trace's header token (C8 › Handshake traces; C9 `0x0E` header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceToken {
    /// The token's clientId.
    pub client_id: u32,
    /// Seconds since the Unix epoch.
    pub expires_at: u32,
    /// The token nonce.
    pub nonce: [u8; 12],
    /// The token's one address, 1..=256 bytes.
    pub address: Vec<u8>,
    /// The client → server key.
    pub c2s_key: [u8; 32],
    /// The server → client key.
    pub s2c_key: [u8; 32],
    /// At most 256 bytes.
    pub user_data: Vec<u8>,
    /// The client's protocol entropy stream.
    pub client_entropy: [u8; 8],
}

/// A connection-trace event's choice (C9 `0x0E` › Events).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// 0: the peers' latest handshake transmit.
    Deliver,
    /// 1: the peers' handshake transmit number (index mod their count).
    Replay {
        /// The transmit index.
        index: u16,
    },
    /// 2: that transmit with one byte XORed.
    Corrupt {
        /// The transmit index.
        index: u16,
        /// The byte offset, mod the datagram length.
        offset: u16,
        /// The XOR mask.
        xor: u8,
    },
    /// 3: a datagram the harness seals with the AEAD directly.
    Seal {
        /// The type byte, any value.
        ty: u8,
        /// Any u64 counter.
        counter: u64,
        /// The token whose key seals it, below the token count.
        token: u8,
        /// Which of its keys.
        key: KeyDir,
        /// The plaintext.
        plaintext: Vec<u8>,
    },
    /// 4: an empty Disconnect, sealed by the harness under the named token's key.
    Disconnect {
        /// The token, below the token count.
        token: u8,
    },
    /// 5: these bytes as they are.
    Raw {
        /// The datagram.
        bytes: Vec<u8>,
    },
}

/// One connection-trace event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnEvent {
    /// 0 for the server, 1 + j for client j.
    pub target: u8,
    /// The harness address the datagram arrives from, 0..=3.
    pub source: u8,
    /// The Unix time supplied with a server target; `None` for a client target.
    pub unix: Option<u64>,
    /// What the event delivers.
    pub choice: Choice,
}

/// A connection trace (C8 `handshake_trace`; C9 `0x0E`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnTrace {
    /// The server's maxTtl, in ms.
    pub max_ttl: u32,
    /// The server's configured public address, 1..=256 bytes.
    pub public_address: Vec<u8>,
    /// The client → server maximum, at most 2²⁰.
    pub max_c2s: u32,
    /// 1..=4 tokens; client j holds token j.
    pub tokens: Vec<TraceToken>,
    /// The server's protocol stream, 24 bytes per token.
    pub server_entropy: Vec<u8>,
    /// The events, in order.
    pub events: Vec<ConnEvent>,
}

/// A transmit the harness retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceTransmit {
    /// 0 for the server, 1 + j for client j.
    pub sender: u8,
    /// The destination harness address.
    pub destination: u8,
    /// The datagram.
    pub datagram: Vec<u8>,
}

/// A replay window's canonical part: H and the committed counters in (H − 256, H],
/// ascending. Absent while nothing is committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowState {
    /// The highest committed counter.
    pub h: u64,
    /// The committed counters in (H − 256, H], ascending, H included.
    pub committed: Vec<u64>,
}

/// A server address's phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressPhase {
    /// No state.
    None,
    /// Handshake state.
    Handshake,
    /// Connected.
    Connected {
        /// The connection's clientId.
        client_id: u32,
        /// Its replay window.
        window: Option<WindowState>,
    },
}

/// A live used-token entry (expiresAt × 1000 > token time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedToken {
    /// The token nonce.
    pub nonce: [u8; 12],
    /// The harness address it was used from.
    pub source: u8,
    /// Its expiresAt.
    pub expires_at: u32,
}

/// The server's canonical state (C7 › Canonical state).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerState {
    /// Token time; 0 before any.
    pub token_time: u64,
    /// Harness addresses 0–3, in order.
    pub addresses: [AddressPhase; 4],
    /// Live used-token entries, ascending by nonce.
    pub used_tokens: Vec<UsedToken>,
}

/// A client's canonical state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientState {
    /// Sent its ConnectRequest.
    Requesting(Option<WindowState>),
    /// Sent its ChallengeResponse.
    Responding(Option<WindowState>),
    /// Connected.
    Connected(Option<WindowState>),
    /// Closed; no window.
    Closed,
}

/// A connection-trace event's code (C8 `code`; C9 codes 2–7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnCode {
    /// 2.
    Ignore,
    /// 3.
    IgnoreAfterAuth,
    /// 4.
    Accept,
    /// 5. It does not end the trace.
    Fatal,
    /// 6: choices 0–2 with nothing to deliver; nothing changes.
    NoDatagram,
    /// 7: the server's draw was refused; nothing changes, token time included.
    EntropyRefused,
}

/// One connection-trace result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnResult {
    /// The event's code.
    pub code: ConnCode,
    /// The server's canonical state after the event.
    pub server: ServerState,
    /// Each client's canonical state, in token order.
    pub clients: Vec<ClientState>,
    /// The handshake transmits drained after the event.
    pub transmits: Vec<TraceTransmit>,
}

/// A connection trace's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnOutput {
    /// The transmits drained before the first event.
    pub initial: Vec<TraceTransmit>,
    /// One result per event.
    pub results: Vec<ConnResult>,
}

/// A trace the engine cannot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineError {
    /// The trace lies outside its domain (an invalid initial state, a target with no
    /// client, a token index past the token count): a trace reject in both harnesses.
    OutOfDomain,
    /// A Data transmit under the null scheduler, or another mis-wired harness: the run
    /// fails (C9 › Transmits).
    HarnessFailure,
}

impl ErrorCode for EngineError {
    fn code(&self) -> u16 {
        match self {
            Self::OutOfDomain => 0x2100,
            Self::HarnessFailure => 0x2101,
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfDomain => "trace outside its domain",
            Self::HarnessFailure => "harness failure",
        })
    }
}

impl std::error::Error for EngineError {}

// ------------------------------------------------------------------------------------
// Fixed by the targets (C9)

/// The protocolId the `0x0E` target fixes, and the one the `0x0A` decoder implements.
pub const PROTOCOL_ID: u32 = 0x4d50_0001;

/// The pinned test token key (C9): byte i is i. Test data, never a deployment key.
pub const PINNED_TOKEN_KEY: [u8; 32] = pinned_key();

const fn pinned_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    let mut i = 0u8;
    while i < 32 {
        k[i as usize] = i;
        i += 1;
    }
    k
}

/// The largest per-direction maximum (PROTOCOL §Sizes): C9's bound on `maxMessage` and
/// `maxC2S`.
pub const MAX_MESSAGE: u32 = reliable::MAX_MESSAGE;

/// Unwrapped seqs, Unix ms and the receiver trace's n stay below 2⁵³ (C9 Encoding rules).
pub const LIMIT_53: u64 = 1 << 53;

/// The `0x0D` target's send history (C9).
pub const RECEIVER_SEND_HISTORY: u32 = 256;

/// The unreliable-queue bound of every trace endpoint: room for one largest unreliable
/// message (its length plus 1, C-E4).
///
/// C9 fixes neither queue bound, and no trace submits a message (`0x0D` writes empty plans,
/// `0x0E` runs the null scheduler), so no compared result depends on them. Since C-E16 every
/// endpoint reserves and zeroes its queues at construction, so the conn defaults (2 MiB and
/// 64 KiB, about 3.5 MB per endpoint with the receive window) cost each fuzz execution
/// megabytes of page faults and zeroing. The trace endpoints take the smallest C-E15-valid
/// bounds instead: this one, and [`trace_reliable_queue`].
pub const TRACE_UNRELIABLE_QUEUE_BYTES: u32 = 1165;
const _: () = assert!(TRACE_UNRELIABLE_QUEUE_BYTES as usize == reliable::MAX_UNRELIABLE + 1);

/// The reliable-queue bound of a trace endpoint whose send maximum is `max_send`: C-E15's
/// floor, `max_send + 1` (see [`TRACE_UNRELIABLE_QUEUE_BYTES`] for why the floor).
///
/// # Errors
/// [`EngineError::HarnessFailure`] if the sum overflows, which no maximum C9's domain
/// admits (at most 2²⁰) reaches.
pub fn trace_reliable_queue(max_send: u32) -> Result<u32, EngineError> {
    max_send.checked_add(1).ok_or(EngineError::HarnessFailure)
}

/// A connection trace holds 1..=4 tokens (C9 `0x0E` header).
pub const MAX_TOKENS: usize = 4;

/// The server's protocol stream holds 24 bytes per header token (C7, C9).
pub const SERVER_ENTROPY_PER_TOKEN: usize = 24;

/// The harness addresses 0–3 (C9 `0x0E`).
pub const HARNESS_ADDRESSES: u8 = 4;

/// The largest token address, public address and userData (PROTOCOL §Connect token).
pub const MAX_TOKEN_FIELD: usize = 256;

/// The policy streams are C2's seeded test source: this seed, and a length longer than every
/// policy draw a trace makes (the reference policy draws none; the production limiter key
/// is 16 bytes).
const POLICY_SEED: u64 = 0x4e43_5f50_4f4c_4943;
const POLICY_STREAM_LEN: usize = 64;

/// More transmits than an endpoint can owe in one drain (one handshake transmit plus a
/// closing endpoint's Disconnect copies, C9): reaching it means the endpoint never stops
/// transmitting, a harness failure rather than an endless drain.
const MAX_DRAIN_PER_ENDPOINT: usize = 64;

// ------------------------------------------------------------------------------------
// 0x0C

/// Runs replay ops from an empty window: one bool per op (C9 `0x0C`).
///
/// A counter at or above 2⁵³ is unacceptable whatever the window holds; the window itself
/// judges that (C5), so the engine passes every u64 through.
#[must_use]
pub fn run_replay_ops(ops: &[ReplayOp]) -> Vec<bool> {
    let mut window = Window::new();
    ops.iter()
        .map(|op| match *op {
            ReplayOp::Check(c) => window.check(c),
            ReplayOp::Commit(c) => window.commit(c),
        })
        .collect()
}

// ------------------------------------------------------------------------------------
// 0x0D

/// Checks a receiver trace's domain (C9 `0x0D`): `maxMessage` ≤ 2²⁰, every tx count ≥ 1,
/// and the initial n plus every tx count below 2⁵³. The initial state's validity is the
/// core's own test-only constructor's to judge (C8).
fn check_receiver_domain(trace: &ReceiverTrace) -> Result<(), EngineError> {
    if trace.max_message > MAX_MESSAGE {
        return Err(EngineError::OutOfDomain);
    }
    let mut sends = trace.init.map_or(0, |i| i.n);
    if sends >= LIMIT_53 {
        return Err(EngineError::OutOfDomain);
    }
    for e in &trace.events {
        if let ReceiverEvent::Tx { count } = e {
            if *count == 0 {
                return Err(EngineError::OutOfDomain);
            }
            sends = sends
                .checked_add(u64::from(*count))
                .filter(|s| *s < LIMIT_53)
                .ok_or(EngineError::OutOfDomain)?;
        }
    }
    Ok(())
}

/// Runs a receiver trace on the C6 core (C9 `0x0D`).
///
/// A tx event has the core write `count` packets with empty plans through `write_packet`;
/// its FATAL is the core's `SendLimit` (S2). An rx event is `receive`, then the deliveries
/// drained in order and the ack state. Results stop after the first FATAL.
///
/// # Errors
/// [`EngineError::OutOfDomain`] for a trace outside C9's domain, an invalid initial state
/// included; [`EngineError::HarnessFailure`] when the core refuses the configuration or a
/// write for any reason other than S2, which no trace in the domain reaches.
pub fn run_receiver_trace(trace: &ReceiverTrace) -> Result<Vec<ReceiverResult>, EngineError> {
    check_receiver_domain(trace)?;
    let config = reliable::Config::new(reliable::ConfigParams {
        max_send: MAX_MESSAGE,
        max_receive: trace.max_message,
        send_history: RECEIVER_SEND_HISTORY,
        reliable_queue_bytes: trace_reliable_queue(MAX_MESSAGE)?,
        unreliable_queue_bytes: TRACE_UNRELIABLE_QUEUE_BYTES,
    })
    .map_err(|_| EngineError::HarnessFailure)?;
    let mut core = match trace.init {
        // A refused reservation is the harness's, not the trace's (C-E16).
        None => Core::new(config).map_err(|_| EngineError::HarnessFailure)?,
        Some(i) => Core::with_initial_state(
            config,
            InitialState {
                n: i.n,
                acked: i.acked,
                has_remote: i.has_remote,
                remote_seq: i.remote_seq,
                bits: i.bits,
                next_expected: i.next_expected,
            },
        )
        .map_err(|e| match e {
            InitStateError::Invalid => EngineError::OutOfDomain,
            InitStateError::Reserve(_) => EngineError::HarnessFailure,
        })?,
    };
    let plan = PacketPlan::new();
    let mut buf = [0u8; reliable::MAX_PLAINTEXT];
    let mut results = Vec::with_capacity(trace.events.len());
    for e in &trace.events {
        match e {
            ReceiverEvent::Tx { count } => {
                for _ in 0..*count {
                    match core.write_packet(&plan, &mut buf) {
                        Ok(_) => {}
                        Err(WriteError::SendLimit) => {
                            results.push(ReceiverResult::TxFatal);
                            return Ok(results);
                        }
                        Err(_) => return Err(EngineError::HarnessFailure),
                    }
                }
                results.push(ReceiverResult::TxOk);
            }
            ReceiverEvent::Rx { plaintext } => {
                // Every delivery was drained after the previous receive, so a refusal
                // (C-E14) means the engine itself is mis-wired.
                let received = core.receive(plaintext).map_err(|e| match e {
                    ReceiveError::Undrained => EngineError::HarnessFailure,
                })?;
                let disposition = received.disposition();
                if disposition == Disposition::Fatal {
                    results.push(ReceiverResult::Fatal);
                    return Ok(results);
                }
                let acknowledged = received.acknowledged().map(Seq::get).collect();
                // Drained after every non-FATAL receive, so a delivery the core queued on an
                // IGNORE-AFTER-AUTH would show in the compared output rather than vanish.
                let mut deliveries = Vec::new();
                while let Some(d) = core.poll_delivery() {
                    let kind = match d.kind() {
                        reliable::DeliveryKind::Reliable => DeliveryKind::Reliable,
                        reliable::DeliveryKind::Unreliable => DeliveryKind::Unreliable,
                    };
                    deliveries.push((kind, d.bytes().to_vec()));
                }
                let (ack, ack_bits) = core.ack_state();
                let outcome = RxOutcome {
                    deliveries,
                    acknowledged,
                    ack,
                    ack_bits,
                };
                results.push(match disposition {
                    Disposition::Accept => ReceiverResult::Accept(outcome),
                    Disposition::IgnoreAfterAuth => ReceiverResult::IgnoreAfterAuth(outcome),
                    // The core judges authenticated plaintexts only: IGNORE is not one of
                    // its outcomes, and FATAL returned above.
                    Disposition::Ignore | Disposition::Fatal => {
                        return Err(EngineError::HarnessFailure);
                    }
                });
            }
        }
    }
    Ok(results)
}

// ------------------------------------------------------------------------------------
// 0x0E

/// A harness address (C9 `0x0E`): a newtype over `u8` naming one of the four addresses
/// 0–3. Address 0 is the server's socket address, which every client's `Config` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HarnessAddr([u8; 1]);

impl HarnessAddr {
    /// The address `index`.
    #[must_use]
    pub const fn new(index: u8) -> Self {
        Self([index])
    }

    /// Its index.
    #[must_use]
    pub const fn index(self) -> u8 {
        self.0[0]
    }
}

impl PolicyAddr for HarnessAddr {
    fn key_bytes(&self) -> &[u8] {
        &self.0
    }

    fn prefix(&self, len: u8) -> Result<PrefixKey, PrefixKeyError> {
        // An IPv4-shaped key whose host byte is the index: each harness address is its own
        // /32, and coarser prefixes group them as a real IPv4 /24 would.
        PrefixKey::new(conn::FAMILY_V4, &[10, 0, 0, self.index()], len)
    }
}

/// The four harness addresses, in order.
const ADDRESSES: [HarnessAddr; 4] = [
    HarnessAddr::new(0),
    HarnessAddr::new(1),
    HarnessAddr::new(2),
    HarnessAddr::new(3),
];

/// Checks a connection trace's domain (C9 `0x0E`): every bound the header and the events
/// state, so both harnesses reject the same traces.
fn check_conn_domain(trace: &ConnTrace) -> Result<(), EngineError> {
    let ok = (1..=MAX_TOKEN_FIELD).contains(&trace.public_address.len())
        && trace.max_c2s <= MAX_MESSAGE
        && (1..=MAX_TOKENS).contains(&trace.tokens.len())
        && trace.tokens.iter().all(|k| {
            (1..=MAX_TOKEN_FIELD).contains(&k.address.len()) && k.user_data.len() <= MAX_TOKEN_FIELD
        })
        && trace
            .tokens
            .len()
            .checked_mul(SERVER_ENTROPY_PER_TOKEN)
            .is_some_and(|n| n == trace.server_entropy.len());
    if !ok {
        return Err(EngineError::OutOfDomain);
    }
    let token_count = trace.tokens.len();
    for e in &trace.events {
        let target_ok = usize::from(e.target) <= token_count;
        let source_ok = e.source < HARNESS_ADDRESSES;
        let unix_ok = match (e.target, e.unix) {
            (0, Some(u)) => u < LIMIT_53,
            (0, None) => false,
            (_, u) => u.is_none(),
        };
        let token_ok = match &e.choice {
            Choice::Seal { token, .. } | Choice::Disconnect { token } => {
                usize::from(*token) < token_count
            }
            Choice::Deliver
            | Choice::Replay { .. }
            | Choice::Corrupt { .. }
            | Choice::Raw { .. } => true,
        };
        if !(target_ok && source_ok && unix_ok && token_ok) {
            return Err(EngineError::OutOfDomain);
        }
    }
    Ok(())
}

/// Seals a datagram with the AEAD directly (C9 choices 3 and 4): any type byte, any u64
/// counter, under `key`.
fn seal_direct(
    type_byte: u8,
    counter: u64,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let end = wire::HEADER_LEN
        .checked_add(plaintext.len())
        .ok_or(EngineError::HarnessFailure)?;
    let len = end
        .checked_add(wire::TAG_LEN)
        .ok_or(EngineError::HarnessFailure)?;
    let mut out = vec![0u8; len];
    out.get_mut(wire::HEADER_LEN..end)
        .ok_or(EngineError::HarnessFailure)?
        .copy_from_slice(plaintext);
    let key = Key::from_array_ref(key);
    let n = test_hooks::seal_packet_unchecked(
        type_byte,
        PROTOCOL_ID,
        counter,
        &key,
        &mut out,
        plaintext.len(),
    )
    .map_err(|_| EngineError::HarnessFailure)?;
    out.truncate(n);
    Ok(out)
}

/// A replay window's canonical part, in the engine's form.
fn window_state(w: Option<CanonicalWindow>) -> Option<WindowState> {
    w.map(|w| WindowState {
        h: w.highest,
        committed: w.committed,
    })
}

/// One client and its protocol stream.
struct TraceClient {
    client: Client<HarnessAddr>,
    entropy: TestEntropy,
}

/// The endpoints of one connection trace, and each side's retained handshake transmits.
struct ConnHarness {
    server: Server<HarnessAddr>,
    server_entropy: TestEntropy,
    clients: Vec<TraceClient>,
    /// The server's handshake transmits, in drain order: client targets' peers.
    from_server: Vec<Vec<u8>>,
    /// Every client's handshake transmits, in drain order: the server's peers.
    from_clients: Vec<Vec<u8>>,
    buf: Vec<u8>,
}

impl ConnHarness {
    fn new(trace: &ConnTrace) -> Result<Self, EngineError> {
        let pinned = Key::from_bytes(PINNED_TOKEN_KEY);
        let mut config = ServerConfig::new(pinned, &trace.public_address, PROTOCOL_ID);
        config.max_ttl_ms = trace.max_ttl;
        config.max_c2s = trace.max_c2s;
        config.reliable_queue_bytes = trace_reliable_queue(config.max_s2c)?;
        config.unreliable_queue_bytes = TRACE_UNRELIABLE_QUEUE_BYTES;
        config.policy = LocalPolicy::reference();
        let mut policy = TestEntropy::from_seed(POLICY_SEED, POLICY_STREAM_LEN);
        let server = Server::new(config, &mut policy, Time::ZERO)
            .map_err(|_| EngineError::HarnessFailure)?;
        let mut clients = Vec::with_capacity(trace.tokens.len());
        for k in &trace.tokens {
            clients.push(TraceClient {
                client: Self::new_client(trace, k)?,
                entropy: TestEntropy::from_bytes(&k.client_entropy),
            });
        }
        Ok(Self {
            server,
            server_entropy: TestEntropy::from_bytes(&trace.server_entropy),
            clients,
            from_server: Vec::new(),
            from_clients: Vec::new(),
            buf: vec![0u8; wire::MAX_DATAGRAM],
        })
    }

    /// Seals the token under the pinned key with `seal_token_fields`, builds its
    /// `ClientToken`, and a client that holds it and names address 0 as the server.
    fn new_client(trace: &ConnTrace, k: &TraceToken) -> Result<Client<HarnessAddr>, EngineError> {
        let pinned = Key::from_bytes(PINNED_TOKEN_KEY);
        let c2s_key = Key::from_array_ref(&k.c2s_key);
        let s2c_key = Key::from_array_ref(&k.s2c_key);
        let mut sealed = [0u8; wire::SEALED_TOKEN_MAX];
        let n = seal_token_fields(
            &pinned,
            &k.nonce,
            PROTOCOL_ID,
            k.expires_at,
            &TokenFields {
                client_id: k.client_id,
                address: &k.address,
                c2s_key: &c2s_key,
                s2c_key: &s2c_key,
                user_data: &k.user_data,
            },
            &mut sealed,
        )
        .map_err(|_| EngineError::HarnessFailure)?;
        let token = ClientToken::new(ClientTokenParts {
            protocol_id: PROTOCOL_ID,
            client_id: k.client_id,
            expires_at: k.expires_at,
            nonce: k.nonce,
            sealed: sealed.get(..n).ok_or(EngineError::HarnessFailure)?,
            address: &k.address,
            c2s_key,
            s2c_key,
        })
        .map_err(|_| EngineError::HarnessFailure)?;
        let mut config = ClientConfig::new(token, HarnessAddr::new(0));
        config.max_c2s = trace.max_c2s;
        config.reliable_queue_bytes = trace_reliable_queue(trace.max_c2s)?;
        config.unreliable_queue_bytes = TRACE_UNRELIABLE_QUEUE_BYTES;
        config.policy = ClientPolicy::reference();
        Client::new(config, Time::ZERO).map_err(|_| EngineError::HarnessFailure)
    }

    /// Drains every endpoint's events, then its deliveries, server first (C7 › Order), so
    /// none is pending at the next call (C-E14). C9 compares neither: they are discarded.
    fn drain_deliveries(&mut self) -> Result<(), EngineError> {
        while self.server.poll_event().is_some() {}
        while self.server.poll_delivery().is_some() {}
        if self.server.has_pending_delivery() {
            return Err(EngineError::HarnessFailure);
        }
        for c in &mut self.clients {
            while c.client.poll_event().is_some() {}
            while c.client.poll_delivery().is_some() {}
            if c.client.has_pending_delivery() {
                return Err(EngineError::HarnessFailure);
            }
        }
        Ok(())
    }

    /// Drains `poll_transmit` on the server, then on each client in index order, each until
    /// `Ok(None)`. Handshake transmits are kept; Disconnect transmits are discarded; a Data
    /// transmit is a harness failure (C9 › Transmits).
    fn drain(&mut self) -> Result<Vec<TraceTransmit>, EngineError> {
        let mut out = Vec::new();
        let mut budget = SendBudget::UNLIMITED;
        Self::drain_one(&mut self.buf, &mut out, &mut self.from_server, 0, |buf| {
            self.server.poll_transmit(Time::ZERO, &mut budget, buf)
        })?;
        for (j, c) in self.clients.iter_mut().enumerate() {
            let sender = u8::try_from(j)
                .ok()
                .and_then(|j| j.checked_add(1))
                .ok_or(EngineError::HarnessFailure)?;
            Self::drain_one(
                &mut self.buf,
                &mut out,
                &mut self.from_clients,
                sender,
                |buf| c.client.poll_transmit(Time::ZERO, &mut budget, buf),
            )?;
        }
        Ok(out)
    }

    /// Drains one endpoint until `Ok(None)`, retaining its handshake transmits in `out` and
    /// in its peers' list.
    fn drain_one(
        buf: &mut [u8],
        out: &mut Vec<TraceTransmit>,
        retained: &mut Vec<Vec<u8>>,
        sender: u8,
        mut poll: impl FnMut(&mut [u8]) -> Result<Option<Transmit<HarnessAddr>>, ConnError>,
    ) -> Result<(), EngineError> {
        for _ in 0..MAX_DRAIN_PER_ENDPOINT {
            let Some(t) = poll(buf).map_err(|_| EngineError::HarnessFailure)? else {
                return Ok(());
            };
            let datagram = buf.get(..t.len).ok_or(EngineError::HarnessFailure)?;
            match t.packet_type {
                PacketType::ConnectRequest
                | PacketType::Challenge
                | PacketType::ChallengeResponse => {
                    retained.push(datagram.to_vec());
                    out.push(TraceTransmit {
                        sender,
                        destination: t.destination.index(),
                        datagram: datagram.to_vec(),
                    });
                }
                // Its copy count is local.
                PacketType::Disconnect => {}
                // The null scheduler is mis-wired.
                PacketType::Data => return Err(EngineError::HarnessFailure),
            }
        }
        Err(EngineError::HarnessFailure)
    }

    /// The datagram an event delivers, or `None` when choices 0–2 find no peer transmit.
    fn datagram(&self, trace: &ConnTrace, e: &ConnEvent) -> Result<Option<Vec<u8>>, EngineError> {
        let peers = if e.target == 0 {
            &self.from_clients
        } else {
            &self.from_server
        };
        let pick = |index: u16| -> Option<&Vec<u8>> {
            usize::from(index)
                .checked_rem(peers.len())
                .and_then(|i| peers.get(i))
        };
        Ok(match &e.choice {
            Choice::Deliver => peers.last().cloned(),
            Choice::Replay { index } => pick(*index).cloned(),
            Choice::Corrupt { index, offset, xor } => match pick(*index) {
                None => None,
                Some(d) => {
                    let mut d = d.clone();
                    let at = usize::from(*offset)
                        .checked_rem(d.len())
                        .ok_or(EngineError::HarnessFailure)?;
                    let b = d.get_mut(at).ok_or(EngineError::HarnessFailure)?;
                    *b ^= *xor;
                    Some(d)
                }
            },
            Choice::Seal {
                ty,
                counter,
                token,
                key,
                plaintext,
            } => {
                let k = trace
                    .tokens
                    .get(usize::from(*token))
                    .ok_or(EngineError::OutOfDomain)?;
                let key = match key {
                    KeyDir::C2s => &k.c2s_key,
                    KeyDir::S2c => &k.s2c_key,
                };
                Some(seal_direct(*ty, *counter, key, plaintext)?)
            }
            Choice::Disconnect { token } => {
                let k = trace
                    .tokens
                    .get(usize::from(*token))
                    .ok_or(EngineError::OutOfDomain)?;
                // The named token's key for the target's direction; never inferred from
                // server state (C9 › Choice 4).
                let (key, window) = if e.target == 0 {
                    let phase = self
                        .server
                        .canonical_state(&[HarnessAddr::new(e.source)])
                        .addresses
                        .into_iter()
                        .next()
                        .ok_or(EngineError::HarnessFailure)?;
                    let window = match phase {
                        ProtoPhase::Connected { window, .. } => window,
                        ProtoPhase::None | ProtoPhase::Handshake => None,
                    };
                    (&k.c2s_key, window)
                } else {
                    (
                        &k.s2c_key,
                        self.client(e.target)?.client.canonical_state().1,
                    )
                };
                // One above H, or 0 with no window; at H = 2⁵³ − 1 that is 2⁵³, which the
                // target ignores at rule 3.
                let counter = match window {
                    None => 0,
                    Some(w) => w
                        .highest
                        .checked_add(1)
                        .ok_or(EngineError::HarnessFailure)?,
                };
                Some(seal_direct(
                    PacketType::Disconnect.to_byte(),
                    counter,
                    key,
                    &[],
                )?)
            }
            Choice::Raw { bytes } => Some(bytes.clone()),
        })
    }

    /// Client `target − 1`.
    fn client(&self, target: u8) -> Result<&TraceClient, EngineError> {
        let j = usize::from(target.checked_sub(1).ok_or(EngineError::OutOfDomain)?);
        self.clients.get(j).ok_or(EngineError::OutOfDomain)
    }

    /// Delivers `datagram` to the event's target and returns its code.
    fn deliver(&mut self, e: &ConnEvent, mut datagram: Vec<u8>) -> Result<ConnCode, EngineError> {
        let meta = RecvMeta::new(HarnessAddr::new(e.source));
        let result = if e.target == 0 {
            let unix = e.unix.ok_or(EngineError::OutOfDomain)?;
            self.server.handle_datagram(
                Time::ZERO,
                UnixMs::from_millis(unix),
                meta,
                &mut datagram,
                &mut self.server_entropy,
            )
        } else {
            let j = usize::from(e.target.checked_sub(1).ok_or(EngineError::OutOfDomain)?);
            let c = self.clients.get_mut(j).ok_or(EngineError::OutOfDomain)?;
            c.client
                .handle_datagram(Time::ZERO, meta, &mut datagram, &mut c.entropy)
        };
        match result {
            Ok(Disposition::Ignore) => Ok(ConnCode::Ignore),
            Ok(Disposition::IgnoreAfterAuth) => Ok(ConnCode::IgnoreAfterAuth),
            Ok(Disposition::Accept) => Ok(ConnCode::Accept),
            Ok(Disposition::Fatal) => Ok(ConnCode::Fatal),
            // Exactly the C7 entropy error is a compared result (C9 code 7).
            Err(ConnError::Entropy(_)) => Ok(ConnCode::EntropyRefused),
            // Undrained (C-E14) cannot arise: the engine drains every endpoint after every
            // call, so it is a harness failure like the implementation faults.
            Err(
                ConnError::Backward
                | ConnError::TimeOverflow
                | ConnError::BufferTooSmall
                | ConnError::Undrained,
            ) => Err(EngineError::HarnessFailure),
        }
    }

    /// The server's and every client's canonical state (C7).
    fn state(&self) -> Result<(ServerState, Vec<ClientState>), EngineError> {
        let s = self.server.canonical_state(&ADDRESSES);
        let phases: Vec<AddressPhase> = s
            .addresses
            .into_iter()
            .map(|p| match p {
                ProtoPhase::None => AddressPhase::None,
                ProtoPhase::Handshake => AddressPhase::Handshake,
                ProtoPhase::Connected { client_id, window } => AddressPhase::Connected {
                    client_id,
                    window: window_state(window),
                },
            })
            .collect();
        let addresses: [AddressPhase; 4] =
            phases.try_into().map_err(|_| EngineError::HarnessFailure)?;
        let server = ServerState {
            token_time: s.token_time.as_millis(),
            addresses,
            used_tokens: s
                .used_tokens
                .into_iter()
                .map(|u| UsedToken {
                    nonce: u.nonce,
                    source: u.source.index(),
                    expires_at: u.expires_at,
                })
                .collect(),
        };
        let clients = self
            .clients
            .iter()
            .map(|c| {
                let (phase, window) = c.client.canonical_state();
                let window = window_state(window);
                match phase {
                    ClientPhase::Requesting => ClientState::Requesting(window),
                    ClientPhase::Responding => ClientState::Responding(window),
                    ClientPhase::Connected => ClientState::Connected(window),
                    ClientPhase::Closed => ClientState::Closed,
                }
            })
            .collect();
        Ok((server, clients))
    }
}

/// Runs a connection trace on one `Server` and one to four `Client`s under the C7
/// reference policy (C9 `0x0E`): a monotonic `now` of `Time(0)` throughout, an unlimited
/// `SendBudget`, the pinned token key, and harness addresses 0–3.
///
/// # Errors
/// [`EngineError::OutOfDomain`] for a trace outside its domain;
/// [`EngineError::HarnessFailure`] for a Data transmit under the null scheduler, an endless
/// drain, or an endpoint call failing other than by the C7 entropy error.
pub fn run_conn_trace(trace: &ConnTrace) -> Result<ConnOutput, EngineError> {
    check_conn_domain(trace)?;
    let mut h = ConnHarness::new(trace)?;
    let initial = h.drain()?;
    let mut results = Vec::with_capacity(trace.events.len());
    for e in &trace.events {
        let code = match h.datagram(trace, e)? {
            None => ConnCode::NoDatagram,
            Some(d) => h.deliver(e, d)?,
        };
        h.drain_deliveries()?;
        let transmits = h.drain()?;
        let (server, clients) = h.state()?;
        results.push(ConnResult {
            code,
            server,
            clients,
            transmits,
        });
    }
    Ok(ConnOutput { initial, results })
}
