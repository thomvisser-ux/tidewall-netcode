//! The sans-IO connection layer of wire v2, sealed profile (PROTOCOL v2 H.5–H.9, P.7; C7v2). Owned
//! by M2-WP14. Security-class. The transport-secured listener lands with M5's driver (C7v2).
//!
//! # Shape
//!
//! As v1's layer: every call that takes a `now` returns a `Result` whose `Err` is an implementation
//! fault and changes no state, and every protocol outcome is a [`DispositionV2`] or an event. Two
//! departures:
//! - A server answers a ConnectRequest within the call: Challenge, CookieReply and Refuse are sealed
//!   into the caller's buffer and returned, since the stateless challenge (H.6) keeps nothing that a
//!   later `poll_transmit` could seal them from.
//! - A closing connection seals its Disconnect copies at the close and drops its keys there. The
//!   copies wait as bytes, so no later loop can reach a closed connection's keys.

mod client;
mod drops;
mod policy;
mod sealed;
mod seam;
mod server;

#[cfg(test)]
mod tests;

use core::fmt;

use netcore_base::ErrorCode;

pub use self::client::{ClientConfigV2, ClientEventV2, ClientPhaseV2, ClientV2};
pub use self::drops::{DropReasonV2, DropsV2};
pub use self::policy::{
    Admission, Admit, AdmitResponse, BucketRate, CEILING_OPEN_WU, ClientPolicyV2, ConnectionConfig,
    CookieMode, INBOUND_BYTES_PER_TICK, INBOUND_DEPTH_FLOOR, LimiterConfigV2, LocalPolicyV2,
    ReliableRate, TickRate, VerifyConfigV2, open_work_units,
};
pub use self::sealed::{ConnScheduler, OpenDrop, Opened, SealedState};
#[cfg(any(test, feature = "test-hooks"))]
pub use self::server::{CanonicalConnV2, CanonicalServerV2, CanonicalTokenV2};
pub use self::server::{
    HandledV2, ServerConfigV2, ServerEventV2, ServerV2, allocation_budget_bytes,
    connection_reservation, map_root_bytes, map_share_bytes, pinned_generation_bytes,
    shard_map_bytes, transfer_bucket_bytes, used_token_entry_bytes,
};

use crate::reliable::v2::EcnCodepoint;
use crate::wire::v2::{Addr, CloseReason as WireClose, DecodedRefuse, ExhaustedWhich, FatalCause};

/// What a v2 datagram ended in (PROTOCOL v2 › Dispositions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DispositionV2 {
    /// IGNORE.
    Ignore,
    /// IGNORE-AFTER-AUTH.
    IgnoreAfterAuth,
    /// ACCEPT.
    Accept,
    /// FATAL.
    Fatal,
    /// REFUSE: a sealed Refuse went out.
    Refuse,
}

/// Receive metadata (C7v2): the source, the receiving socket's address and the ECN codepoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecvMetaV2 {
    /// Where the datagram came from, canonical (H.2). A source that has no canonical form is the
    /// driver's drop.
    pub from: Addr,
    /// The address it arrived at: a server replies from it (H.6).
    pub local: Option<Addr>,
    /// The ECN codepoint.
    pub ecn: EcnCodepoint,
}

impl RecvMetaV2 {
    /// Metadata for a datagram from `from`, Not-ECT.
    #[must_use]
    pub const fn new(from: Addr) -> Self {
        Self {
            from,
            local: None,
            ecn: EcnCodepoint::NotEct,
        }
    }

    /// With the receiving socket's address.
    #[must_use]
    pub const fn with_local(mut self, local: Addr) -> Self {
        self.local = Some(local);
        self
    }

    /// With an ECN codepoint.
    #[must_use]
    pub const fn with_ecn(mut self, ecn: EcnCodepoint) -> Self {
        self.ecn = ecn;
        self
    }
}

/// One datagram written at the start of the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransmitV2 {
    /// Where to send it.
    pub destination: Addr,
    /// The local address to send it from, when the endpoint names one (H.6).
    pub source: Option<Addr>,
    /// Its length: `out[..len]`.
    pub len: usize,
    /// The connection it was sealed for, when it is one's (C19 charges its seal to that client's
    /// meter, never to whoever holds its destination). On a server endpoint it is `None` for a
    /// handshake reply or a closed connection's Disconnect copy; on a client endpoint it is always
    /// `None`. Local, never on the wire.
    pub conn: Option<crate::ConnId>,
}

/// The `exhausted` sub-codes a client may send (C7v2): 3 and 4 are server-only, so a client cannot
/// represent them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientWhich {
    /// 0, `COUNTER_LIMIT`.
    CounterLimit,
    /// 1, unacknowledged (S2).
    Unacknowledged,
    /// 2, fragment ids (S3).
    FragmentIds,
}

/// What a server may send (C7v2): a reason its role may not send is unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerClose {
    /// `closed`.
    Closed,
    /// `inactivity`.
    Inactivity,
    /// `protocol_violation`.
    ProtocolViolation(FatalCause),
    /// `superseded`.
    Superseded,
    /// `integrity_limit`.
    IntegrityLimit,
    /// `key_update_violation`.
    KeyUpdateViolation,
    /// `exhausted`.
    Exhausted(ExhaustedWhich),
    /// `congestion`.
    Congestion,
    /// `too_slow`.
    TooSlow {
        /// The identity's backoff.
        retry_after_ms: u32,
    },
    /// `resync_timeout`.
    ResyncTimeout,
    /// `nondeterminism`.
    Nondeterminism,
    /// `sim_fault`.
    SimFault,
    /// `server_shutdown`.
    ServerShutdown,
    /// `application`.
    Application(u32),
    /// `sim_culprit`.
    SimCulprit,
    /// `internal`.
    Internal,
    /// `session_cost`.
    SessionCost,
    /// `client_cost`.
    ClientCost,
}

impl ServerClose {
    /// The reason on the wire.
    #[must_use]
    pub const fn wire(self) -> WireClose {
        match self {
            Self::Closed => WireClose::Closed,
            Self::Inactivity => WireClose::Inactivity,
            Self::ProtocolViolation(c) => WireClose::ProtocolViolation(c),
            Self::Superseded => WireClose::Superseded,
            Self::IntegrityLimit => WireClose::IntegrityLimit,
            Self::KeyUpdateViolation => WireClose::KeyUpdateViolation,
            Self::Exhausted(w) => WireClose::Exhausted(w),
            Self::Congestion => WireClose::Congestion,
            Self::TooSlow { retry_after_ms } => WireClose::TooSlow { retry_after_ms },
            Self::ResyncTimeout => WireClose::ResyncTimeout,
            Self::Nondeterminism => WireClose::Nondeterminism,
            Self::SimFault => WireClose::SimFault,
            Self::ServerShutdown => WireClose::ServerShutdown,
            Self::Application(a) => WireClose::Application(a),
            Self::SimCulprit => WireClose::SimCulprit,
            Self::Internal => WireClose::Internal,
            Self::SessionCost => WireClose::SessionCost,
            Self::ClientCost => WireClose::ClientCost,
        }
    }
}

/// What a client may send (C7v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientClose {
    /// `closed`.
    Closed,
    /// `inactivity`.
    Inactivity,
    /// `protocol_violation`.
    ProtocolViolation(FatalCause),
    /// `integrity_limit`.
    IntegrityLimit,
    /// `key_update_violation`.
    KeyUpdateViolation,
    /// `exhausted`.
    Exhausted(ClientWhich),
    /// `congestion`.
    Congestion,
    /// `incompatible`.
    Incompatible,
    /// `application`.
    Application(u32),
    /// `stalled`.
    Stalled,
}

impl ClientClose {
    /// The reason on the wire.
    #[must_use]
    pub const fn wire(self) -> WireClose {
        match self {
            Self::Closed => WireClose::Closed,
            Self::Inactivity => WireClose::Inactivity,
            Self::ProtocolViolation(c) => WireClose::ProtocolViolation(c),
            Self::IntegrityLimit => WireClose::IntegrityLimit,
            Self::KeyUpdateViolation => WireClose::KeyUpdateViolation,
            Self::Exhausted(ClientWhich::CounterLimit) => {
                WireClose::Exhausted(ExhaustedWhich::CounterLimit)
            }
            Self::Exhausted(ClientWhich::Unacknowledged) => {
                WireClose::Exhausted(ExhaustedWhich::Unacknowledged)
            }
            Self::Exhausted(ClientWhich::FragmentIds) => {
                WireClose::Exhausted(ExhaustedWhich::FragmentIds)
            }
            Self::Congestion => WireClose::Congestion,
            Self::Incompatible => WireClose::Incompatible,
            Self::Application(a) => WireClose::Application(a),
            Self::Stalled => WireClose::Stalled,
        }
    }
}

/// Why a connection or attempt closed, as `Closed` reports it (C7v2; FUSEC-C8-RUST): what the wire
/// can say, received or sent, and the local outcomes. Never an argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseReasonV2 {
    /// A known reason, sent or received.
    Wire(WireClose),
    /// A `protocol_violation` with a cause this build does not know.
    GenericViolation {
        /// The raw cause.
        cause: u32,
    },
    /// An `exhausted` with a sub-code this build does not know.
    GenericExhausted {
        /// The raw sub-code.
        which: u32,
    },
    /// A reason this build does not know.
    UnknownClose {
        /// The raw code.
        code: u32,
    },
    /// `close_malformed` (P.11): the connection closed anyway.
    CloseMalformed {
        /// The reason, when one decoded.
        code: Option<u32>,
    },
    /// A client's attempt saw nothing authenticated in time.
    HandshakeTimeout,
    /// The driver's path cannot carry `HS` bytes.
    PathTooSmall,
    /// The server refused.
    Refused(DecodedRefuse),
    /// An authenticated Refuse with a malformed plaintext.
    RefuseMalformed,
    /// An authenticated Challenge with a bad size or plaintext (M2-E12).
    ChallengeMalformed,
}

/// Whether a close came from the peer or from this end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseOrigin {
    /// The peer said so.
    Peer,
    /// This end decided.
    Local,
}

/// A refused `ServerV2::new` or `ClientV2::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigErrorV2 {
    /// The `protocolId`'s wire version is not 2.
    NotWireV2,
    /// The blob lifetime is outside 1..=10,000 ms (H.6).
    BlobLifetime,
    /// A limiter table beyond its bound.
    LimiterSlots,
    /// The verify bucket admits fewer than the inbound bucket's 20 datagrams, or refills nothing.
    VerifyDepth,
    /// The entropy source refused a key draw.
    Entropy(crate::EntropyError),
    /// The construction `now` leaves no room for the timers.
    TimeOverflow,
    /// The server address is not in the client-token entry's address set.
    AddressNotInSet,
    /// The reliable `Config` is outside its domain.
    Reliable(crate::reliable::ConfigError),
    /// A suite this build cannot run: suite 1 until M2-E4's flip.
    SuiteNotEnabled,
    /// Both limiter depths are under one request: no request could ever pass.
    LimiterDepth,
}

impl ErrorCode for ConfigErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::NotWireV2 => 0x1640,
            Self::BlobLifetime => 0x1641,
            Self::LimiterSlots => 0x1642,
            Self::VerifyDepth => 0x1643,
            Self::Entropy(_) => 0x1644,
            Self::TimeOverflow => 0x1645,
            Self::AddressNotInSet => 0x1646,
            Self::Reliable(_) => 0x1647,
            Self::SuiteNotEnabled => 0x1648,
            Self::LimiterDepth => 0x1649,
        }
    }
}

impl fmt::Display for ConfigErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotWireV2 => "the protocolId's wire version is not 2",
            Self::BlobLifetime => "the blob lifetime is outside 1..=10000 ms",
            Self::LimiterSlots => "a limiter table beyond its bound",
            Self::VerifyDepth => "the verify bucket admits fewer than the inbound bucket's 20",
            Self::Entropy(_) => "the entropy source refused a key draw",
            Self::TimeOverflow => "the construction time leaves no room for the timers",
            Self::AddressNotInSet => "the server address is not in the entry's address set",
            Self::Reliable(_) => "the reliable Config is outside its domain",
            Self::SuiteNotEnabled => "a suite this build cannot run",
            Self::LimiterDepth => "both limiter depths are under one request",
        })
    }
}

impl core::error::Error for ConfigErrorV2 {}
