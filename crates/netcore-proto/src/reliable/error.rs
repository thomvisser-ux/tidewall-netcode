//! Reliable-endpoint errors (CONTRACTS.md C6). Owned by WP5.
//!
//! Codes `0x1500..=0x15FF`. `PacketError` and `RxFatal` are receive-path outcomes rather
//! than call failures: every receive ends in a `Disposition`, and these name why a FATAL
//! (or a decode reject, C9 `0x0B`) happened.

use core::fmt;

use netcore_base::ErrorCode;
use netcore_base::codec::CodecError;

use crate::TimeError;

/// A refused submission (`send_unreliable`, `send_reliable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The message exceeds the direction's maximum.
    TooLarge,
    /// The bounded queue cannot hold the message.
    Backpressure,
    /// The message would need an id above 2³² − 1 (S3); the caller must close.
    IdsExhausted,
}

/// A `write_packet` failure. On every `Err` nothing is written and no state changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The next seq would be 2¹⁵ or more above `acked` (S2); the caller must close.
    SendLimit,
    /// The plan names a fragment outside S5's window, an unknown or released fragment id,
    /// or a ticket not queued, or it would exceed 1175 plaintext bytes.
    InvalidPlan,
    /// The caller's `out` cannot hold the packet.
    BufferTooSmall,
}

/// A `poll_packet` failure. Like every call that takes a `now`, an `Err` changes no state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollError {
    /// C2's backward `now`.
    Backward,
    /// The scheduler's checked `Time` arithmetic overflowed.
    TimeOverflow,
    /// Passed up from `write_packet`; the caller closes the connection.
    SendLimit,
    /// Passed up from `write_packet`; the caller closes the connection.
    InvalidPlan,
    /// The caller's `out` cannot hold the packet.
    BufferTooSmall,
}

/// An invalid C6 `Config`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A send history under 256.
    SendHistoryTooSmall,
    /// A per-direction maximum over the protocol's limit.
    MaximumTooLarge,
    /// A send history over 2¹⁵ packets. S2 keeps every unacknowledged seq within 2¹⁵ of
    /// `acked`, so a longer history only costs memory.
    SendHistoryTooLarge,
    /// A queue bound over `MAX_QUEUE_BYTES` (2³⁰). An endpoint reserves its queue bounds
    /// when it is created, so this keeps the reservation addressable on every target.
    QueueTooLarge,
    /// A reliable queue bound under the send maximum plus 1, the charge of the largest
    /// message: such a message would be refused as `Backpressure` forever.
    QueueBelowMaxMessage,
}

/// Why a Data plaintext fails PROTOCOL Data step 8 or step 10 (the C9 `0x0B` reject
/// classes). On the receive path each is FATAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    /// Fewer than the 8 bytes of the reliability header (step 8).
    ShortHeader,
    /// A body over 1167 bytes (step 8).
    BodyTooLarge,
    /// A message kind other than 0, 1 or 2 (step 10); the byte is kept for diagnostics.
    UnknownKind(u8),
    /// A truncated message, or a non-canonical or out-of-range varint (step 10).
    Codec(CodecError),
    /// A kind-1 (non-final) fragment with an empty chunk (step 10).
    EmptyNonFinal,
}

/// Why a receive ended FATAL (PROTOCOL Data steps 8, 10 and 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxFatal {
    /// Step 8 or step 10.
    Packet(PacketError),
    /// Step 11: the newest packet's ack names a packet never sent.
    AckOfUnsent,
    /// Step 11: a fragment id at or beyond nextExpected + 1024.
    IdBeyondWindow,
    /// Step 11, RX1: a fragment that differs from a stored or same-packet one.
    ConflictingDuplicate,
    /// Step 11: the message being assembled would exceed the direction's maximum.
    OverMaximum,
    /// The core found its own state inconsistent. No input reaches this; it exists so that
    /// an invariant failure closes the connection with a distinct reason instead of
    /// panicking or continuing on a wrong value.
    Internal,
}

/// A refused `receive`: a caller fault, not a receive outcome. Nothing was read and nothing
/// changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveError {
    /// A delivery from the last receive is still pending: drain `poll_delivery` until `None`,
    /// then resubmit the same plaintext.
    Undrained,
}

/// A refused reservation: the allocator could not reserve one of the stores an endpoint
/// reserves at construction (the send rings, the receive window, the ledger, reassembly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveError {
    /// The allocator refused the reservation; nothing was kept.
    Refused,
}

/// A refused `Endpoint::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewEndpointError {
    /// A store's reservation was refused.
    Reserve(ReserveError),
    /// `now + 100 ms` overflows.
    Time(TimeError),
}

/// An invalid test-only initial state (C8 receiver traces), a trace reject in both
/// harnesses. It exists only with `test-hooks` (or in this crate's tests), as its one
/// producer `Core::with_initial_state` does; its codes `0x1540..=0x1541` stay reserved
/// in every build.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitStateError {
    /// The state violates one of C8's validity conditions.
    Invalid,
    /// The core's reservation was refused.
    Reserve(ReserveError),
}

impl From<PacketError> for RxFatal {
    fn from(e: PacketError) -> Self {
        Self::Packet(e)
    }
}

impl From<TimeError> for PollError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

impl From<WriteError> for PollError {
    fn from(e: WriteError) -> Self {
        match e {
            WriteError::SendLimit => Self::SendLimit,
            WriteError::InvalidPlan => Self::InvalidPlan,
            WriteError::BufferTooSmall => Self::BufferTooSmall,
        }
    }
}

impl ErrorCode for SendError {
    fn code(&self) -> u16 {
        match self {
            Self::TooLarge => 0x1500,
            Self::Backpressure => 0x1501,
            Self::IdsExhausted => 0x1502,
        }
    }
}

impl ErrorCode for WriteError {
    fn code(&self) -> u16 {
        match self {
            Self::SendLimit => 0x1510,
            Self::InvalidPlan => 0x1511,
            Self::BufferTooSmall => 0x1512,
        }
    }
}

impl ErrorCode for PollError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x1520,
            Self::TimeOverflow => 0x1521,
            Self::SendLimit => 0x1522,
            Self::InvalidPlan => 0x1523,
            Self::BufferTooSmall => 0x1524,
        }
    }
}

impl ErrorCode for ConfigError {
    fn code(&self) -> u16 {
        match self {
            Self::SendHistoryTooSmall => 0x1530,
            Self::MaximumTooLarge => 0x1531,
            Self::SendHistoryTooLarge => 0x1532,
            Self::QueueTooLarge => 0x1533,
            Self::QueueBelowMaxMessage => 0x1534,
        }
    }
}

impl ErrorCode for PacketError {
    fn code(&self) -> u16 {
        match self {
            Self::ShortHeader => 0x1550,
            Self::BodyTooLarge => 0x1551,
            Self::UnknownKind(_) => 0x1552,
            Self::Codec(_) => 0x1553,
            Self::EmptyNonFinal => 0x1554,
        }
    }
}

impl ErrorCode for RxFatal {
    fn code(&self) -> u16 {
        match self {
            Self::Packet(e) => e.code(),
            Self::AckOfUnsent => 0x1560,
            Self::IdBeyondWindow => 0x1561,
            Self::ConflictingDuplicate => 0x1562,
            Self::OverMaximum => 0x1563,
            Self::Internal => 0x1564,
        }
    }
}

impl ErrorCode for ReceiveError {
    fn code(&self) -> u16 {
        match self {
            Self::Undrained => 0x1570,
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl ErrorCode for InitStateError {
    fn code(&self) -> u16 {
        match self {
            Self::Invalid => 0x1540,
            Self::Reserve(_) => 0x1541,
        }
    }
}

impl ErrorCode for ReserveError {
    fn code(&self) -> u16 {
        match self {
            Self::Refused => 0x1580,
        }
    }
}

impl ErrorCode for NewEndpointError {
    fn code(&self) -> u16 {
        match self {
            Self::Reserve(_) => 0x1581,
            Self::Time(_) => 0x1582,
        }
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "message over the direction's maximum",
            Self::Backpressure => "queue full",
            Self::IdsExhausted => "message ids exhausted (S3)",
        })
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SendLimit => "send limit reached (S2)",
            Self::InvalidPlan => "invalid packet plan",
            Self::BufferTooSmall => "buffer too small",
        })
    }
}

impl fmt::Display for PollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Backward => "monotonic time went backward",
            Self::TimeOverflow => "time arithmetic overflowed",
            Self::SendLimit => "send limit reached (S2)",
            Self::InvalidPlan => "invalid packet plan",
            Self::BufferTooSmall => "buffer too small",
        })
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SendHistoryTooSmall => "send history under 256",
            Self::MaximumTooLarge => "per-direction maximum over the protocol limit",
            Self::SendHistoryTooLarge => "send history over 2^15",
            Self::QueueTooLarge => "queue bound over 2^30 bytes",
            Self::QueueBelowMaxMessage => "reliable queue bound under the send maximum plus 1",
        })
    }
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHeader => f.write_str("plaintext shorter than the reliability header"),
            Self::BodyTooLarge => f.write_str("body over 1167 bytes"),
            Self::UnknownKind(k) => write!(f, "unknown message kind {k}"),
            Self::Codec(e) => write!(f, "malformed message: {e}"),
            Self::EmptyNonFinal => f.write_str("empty non-final fragment"),
        }
    }
}

impl fmt::Display for RxFatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(e) => fmt::Display::fmt(e, f),
            Self::AckOfUnsent => f.write_str("ack of a packet never sent"),
            Self::IdBeyondWindow => f.write_str("fragment id beyond the window"),
            Self::ConflictingDuplicate => f.write_str("conflicting duplicate fragment (RX1)"),
            Self::OverMaximum => f.write_str("message over the direction's maximum"),
            Self::Internal => f.write_str("internal invariant failure"),
        }
    }
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Undrained => "a delivery is still pending: drain poll_delivery first",
        })
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl fmt::Display for InitStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid initial state",
            Self::Reserve(_) => "the core's reservation was refused",
        })
    }
}

impl fmt::Display for ReserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refused => "the allocator refused an endpoint's reservation",
        })
    }
}

impl fmt::Display for NewEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserve(e) => fmt::Display::fmt(e, f),
            Self::Time(_) => f.write_str("time arithmetic overflowed"),
        }
    }
}

impl From<ReserveError> for NewEndpointError {
    fn from(e: ReserveError) -> Self {
        Self::Reserve(e)
    }
}

impl From<TimeError> for NewEndpointError {
    fn from(e: TimeError) -> Self {
        Self::Time(e)
    }
}

impl core::error::Error for SendError {}
impl core::error::Error for WriteError {}
impl core::error::Error for PollError {}
impl core::error::Error for ConfigError {}
#[cfg(any(test, feature = "test-hooks"))]
impl core::error::Error for InitStateError {}
impl core::error::Error for ReceiveError {}
impl core::error::Error for ReserveError {}
impl core::error::Error for NewEndpointError {}
impl core::error::Error for PacketError {}
impl core::error::Error for RxFatal {}
