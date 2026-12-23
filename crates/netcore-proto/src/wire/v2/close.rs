//! The Disconnect plaintext: close reasons and fatal causes (PROTOCOL v2 P.3, P.11).
//!
//! [`CloseReason`] is what can be sent: every value is one of P.11's codes 0–19 with valid fields.
//! [`DecodedClose`] is what can arrive, and it has no error: a Disconnect that authenticated closes
//! the connection whatever its plaintext says (P.11), so a malformed one is a value, not a refusal.

use netcore_base::codec::{Reader, Writer};

use super::Role;
use crate::wire::BufferTooSmall;

/// The largest plaintext [`encode_disconnect`] writes: a 1-byte reason and a 5-byte `varU`.
pub const MAX_DISCONNECT_PLAINTEXT: usize = 6;

/// A fatal cause, `protocol_violation`'s field (PROTOCOL v2 P.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FatalCause {
    /// 0, Data step 11.
    BodySize,
    /// 1, an unknown or reserved kind.
    Kind,
    /// 2.
    Truncated,
    /// 3.
    EmptyChunk,
    /// 4.
    AckUnsent,
    /// 5.
    FragmentWindow,
    /// 6, RX1.
    FragmentConflict,
    /// 7.
    MessageSize,
    /// 8, a model message the receiving side refuses.
    Model,
    /// 9, a known extension, malformed.
    Extension,
    /// 10.
    Padding,
    /// 11, a path frame malformed, misdirected, under-padded or on transport-secured.
    Path,
    /// 12, a non-canonical primitive in the reliability layer.
    NonCanonical,
}

impl FatalCause {
    /// The cause's code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::BodySize => 0,
            Self::Kind => 1,
            Self::Truncated => 2,
            Self::EmptyChunk => 3,
            Self::AckUnsent => 4,
            Self::FragmentWindow => 5,
            Self::FragmentConflict => 6,
            Self::MessageSize => 7,
            Self::Model => 8,
            Self::Extension => 9,
            Self::Padding => 10,
            Self::Path => 11,
            Self::NonCanonical => 12,
        }
    }

    /// The cause named by `code`, or `None` for an unknown code.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::BodySize),
            1 => Some(Self::Kind),
            2 => Some(Self::Truncated),
            3 => Some(Self::EmptyChunk),
            4 => Some(Self::AckUnsent),
            5 => Some(Self::FragmentWindow),
            6 => Some(Self::FragmentConflict),
            7 => Some(Self::MessageSize),
            8 => Some(Self::Model),
            9 => Some(Self::Extension),
            10 => Some(Self::Padding),
            11 => Some(Self::Path),
            12 => Some(Self::NonCanonical),
            _ => None,
        }
    }
}

/// `exhausted`'s sub-code (PROTOCOL v2 P.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExhaustedWhich {
    /// 0, `COUNTER_LIMIT`.
    CounterLimit,
    /// 1, unacknowledged (S2).
    Unacknowledged,
    /// 2, fragment ids (S3).
    FragmentIds,
    /// 3, the resync epoch (P.8).
    ResyncEpoch,
    /// 4, `tick_window` (P.8).
    TickWindow,
}

impl ExhaustedWhich {
    /// The sub-code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::CounterLimit => 0,
            Self::Unacknowledged => 1,
            Self::FragmentIds => 2,
            Self::ResyncEpoch => 3,
            Self::TickWindow => 4,
        }
    }

    /// The sub-code named by `code`, or `None` for an unknown one.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::CounterLimit),
            1 => Some(Self::Unacknowledged),
            2 => Some(Self::FragmentIds),
            3 => Some(Self::ResyncEpoch),
            4 => Some(Self::TickWindow),
            _ => None,
        }
    }
}

/// A close reason on the wire: P.11's codes 0–19 with their fields. C7v2's wider `CloseReason`,
/// with the local outcomes, and its per-role send enums are the connection layer's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// 0.
    Closed,
    /// 1.
    Inactivity,
    /// 2, with its cause.
    ProtocolViolation(FatalCause),
    /// 3, server only.
    Superseded,
    /// 4.
    IntegrityLimit,
    /// 5.
    KeyUpdateViolation,
    /// 6, with its sub-code.
    Exhausted(ExhaustedWhich),
    /// 7.
    Congestion,
    /// 8, server only.
    TooSlow {
        /// When the identity may retry.
        retry_after_ms: u32,
    },
    /// 9, server only.
    ResyncTimeout,
    /// 10, server only.
    Nondeterminism,
    /// 11, client only.
    Incompatible,
    /// 12, server only.
    SimFault,
    /// 13, server only.
    ServerShutdown,
    /// 14, with the title's own code.
    Application(u32),
    /// 15, server only.
    SimCulprit,
    /// 16, server only.
    Internal,
    /// 17, client only.
    Stalled,
    /// 18, server only.
    SessionCost,
    /// 19, server only.
    ClientCost,
}

impl CloseReason {
    /// The reason's code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Closed => 0,
            Self::Inactivity => 1,
            Self::ProtocolViolation(_) => 2,
            Self::Superseded => 3,
            Self::IntegrityLimit => 4,
            Self::KeyUpdateViolation => 5,
            Self::Exhausted(_) => 6,
            Self::Congestion => 7,
            Self::TooSlow { .. } => 8,
            Self::ResyncTimeout => 9,
            Self::Nondeterminism => 10,
            Self::Incompatible => 11,
            Self::SimFault => 12,
            Self::ServerShutdown => 13,
            Self::Application(_) => 14,
            Self::SimCulprit => 15,
            Self::Internal => 16,
            Self::Stalled => 17,
            Self::SessionCost => 18,
            Self::ClientCost => 19,
        }
    }

    /// Whether `role` may send this reason (P.11's "Sent by").
    #[must_use]
    pub const fn sent_by(self, role: Role) -> bool {
        match self {
            Self::Superseded
            | Self::TooSlow { .. }
            | Self::ResyncTimeout
            | Self::Nondeterminism
            | Self::SimFault
            | Self::ServerShutdown
            | Self::SimCulprit
            | Self::Internal
            | Self::SessionCost
            | Self::ClientCost => matches!(role, Role::Server),
            Self::Incompatible | Self::Stalled => matches!(role, Role::Client),
            Self::Closed
            | Self::Inactivity
            | Self::ProtocolViolation(_)
            | Self::IntegrityLimit
            | Self::KeyUpdateViolation
            | Self::Exhausted(_)
            | Self::Congestion
            | Self::Application(_) => true,
        }
    }
}

/// What an authenticated Disconnect's plaintext reads as (PROTOCOL v2 P.3, P.11). Every one of
/// them closes the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodedClose {
    /// A known reason with valid fields, from a role that may send it.
    Reason(CloseReason),
    /// `protocol_violation` with an unknown cause: a generic close of that reason.
    GenericViolation {
        /// The cause's code.
        cause: u32,
    },
    /// `exhausted` with an unknown sub-code: a generic close of that reason.
    GenericExhausted {
        /// The sub-code.
        which: u32,
    },
    /// A reason the receiver does not know: a generic close. The bytes after its `varU` are
    /// ignored.
    Unknown {
        /// The reason's code.
        code: u32,
    },
    /// `close_malformed(reason)`: an empty plaintext or an unreadable reason (`code` is `None`),
    /// a known reason whose fields are malformed, or a reason the sender's role never sends.
    Malformed {
        /// The reason's code, when one could be read.
        code: Option<u32>,
    },
}

/// Encodes a close reason as a Disconnect plaintext and returns its length.
///
/// # Errors
/// [`BufferTooSmall`] when `out` cannot hold it; [`MAX_DISCONNECT_PLAINTEXT`] always can.
pub fn encode_disconnect(reason: &CloseReason, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let mut w = Writer::new(out);
    w.write_var_u32(reason.code()).map_err(|_| BufferTooSmall)?;
    let field = match *reason {
        CloseReason::ProtocolViolation(cause) => Some(cause.code()),
        CloseReason::Exhausted(which) => Some(which.code()),
        CloseReason::TooSlow { retry_after_ms } => Some(retry_after_ms),
        CloseReason::Application(code) => Some(code),
        _ => None,
    };
    if let Some(field) = field {
        w.write_var_u32(field).map_err(|_| BufferTooSmall)?;
    }
    Ok(w.len())
}

/// Reads an authenticated Disconnect plaintext from a peer of role `sender` (PROTOCOL v2 P.3,
/// P.11). Total: see [`DecodedClose`].
#[must_use]
pub fn decode_disconnect(plaintext: &[u8], sender: Role) -> DecodedClose {
    let mut r = Reader::new(plaintext);
    let Ok(code) = r.read_var_u32() else {
        return DecodedClose::Malformed { code: None };
    };
    let malformed = DecodedClose::Malformed { code: Some(code) };
    let reason = match code {
        0 => CloseReason::Closed,
        1 => CloseReason::Inactivity,
        2 => {
            let Some(cause) = last_field(&mut r) else {
                return malformed;
            };
            match FatalCause::from_code(cause) {
                Some(cause) => CloseReason::ProtocolViolation(cause),
                None => return DecodedClose::GenericViolation { cause },
            }
        }
        3 => CloseReason::Superseded,
        4 => CloseReason::IntegrityLimit,
        5 => CloseReason::KeyUpdateViolation,
        6 => {
            let Some(which) = last_field(&mut r) else {
                return malformed;
            };
            match ExhaustedWhich::from_code(which) {
                Some(which) => CloseReason::Exhausted(which),
                None => return DecodedClose::GenericExhausted { which },
            }
        }
        7 => CloseReason::Congestion,
        8 => {
            let Some(retry_after_ms) = last_field(&mut r) else {
                return malformed;
            };
            CloseReason::TooSlow { retry_after_ms }
        }
        9 => CloseReason::ResyncTimeout,
        10 => CloseReason::Nondeterminism,
        11 => CloseReason::Incompatible,
        12 => CloseReason::SimFault,
        13 => CloseReason::ServerShutdown,
        14 => {
            let Some(title_code) = last_field(&mut r) else {
                return malformed;
            };
            CloseReason::Application(title_code)
        }
        15 => CloseReason::SimCulprit,
        16 => CloseReason::Internal,
        17 => CloseReason::Stalled,
        18 => CloseReason::SessionCost,
        19 => CloseReason::ClientCost,
        _ => return DecodedClose::Unknown { code },
    };
    if !r.is_empty() || !reason.sent_by(sender) {
        return malformed;
    }
    DecodedClose::Reason(reason)
}

/// Reads a reason's one `varU` field, which must end the plaintext; `None` otherwise.
fn last_field(r: &mut Reader<'_>) -> Option<u32> {
    let field = r.read_var_u32().ok()?;
    r.is_empty().then_some(field)
}
