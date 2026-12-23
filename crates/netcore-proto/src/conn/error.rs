//! Connection-layer errors and close reasons (CONTRACTS.md C7). Owned by WP6.

use core::fmt;

use netcore_base::ErrorCode;

use crate::{EntropyError, TimeError};

/// The one error of the calls that take a `now`. An `Err` changes no state. Every
/// protocol outcome is a `Disposition` or an event, never a `ConnError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnError {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed (C6's `TimeOverflow` included).
    TimeOverflow,
    /// The entropy source refused a draw.
    Entropy(EntropyError),
    /// The caller's `out` cannot hold the datagram.
    BufferTooSmall,
    /// `handle_datagram` while a delivery is still pending: drain `poll_delivery` until
    /// `None`, then resubmit the same datagram. Checked before anything is read.
    Undrained,
}

/// A refused `send` or `disconnect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// C6: the message exceeds the direction's maximum.
    TooLarge,
    /// C6: the bounded queue cannot hold the message.
    Backpressure,
    /// C6, S3: ids exhausted; the connection closes.
    IdsExhausted,
    /// Server: an id that never existed, or one that has closed.
    UnknownConnection,
    /// Client: not yet connected, or closed.
    NotConnected,
    /// `MessageLink::close` with a reason this end of the connection never sends.
    WrongRole,
}

/// A refused `Server::new` or `Client::new`: a configuration value outside its domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The server's configured public address is not 1..=256 bytes.
    PublicAddressLength,
    /// The C6 values (per-direction maxima, send history) are invalid.
    Reliable(crate::reliable::ConfigError),
    /// An inactivity timeout under S8's 5000 ms.
    InactivityTooShort,
    /// A limiter table larger than `MAX_LIMITER_SLOTS_LOG2` allows.
    LimiterSlots,
    /// The policy entropy refused the limiter key's draw.
    Entropy(EntropyError),
    /// The client's protocolId differs from its token's.
    ProtocolMismatch,
    /// The construction `now` leaves no room for the endpoint's timers.
    TimeOverflow,
    /// The allocator refused the reliable endpoint's reservation (C6 `ReserveError`).
    Reserve(crate::reliable::ReserveError),
}

/// Why a connection or attempt closed (C7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// The peer sent Disconnect.
    PeerDisconnect,
    /// A received packet was FATAL.
    FatalReceive,
    /// The inactivity timeout elapsed.
    Inactivity,
    /// The client abandoned its attempt (PROTOCOL §Handshake).
    HandshakeTimeout,
    /// The S2 send limit.
    SendLimit,
    /// The S3 message-id limit.
    IdsExhausted,
    /// The packet counter reached 2⁵³.
    CounterExhausted,
    /// A scheduler defect (`InvalidPlan`).
    Internal,
    /// The local `disconnect` call.
    LocalDisconnect,
}

impl From<TimeError> for ConnError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

impl From<EntropyError> for ConnError {
    fn from(e: EntropyError) -> Self {
        Self::Entropy(e)
    }
}

impl From<crate::reliable::SendError> for SendError {
    fn from(e: crate::reliable::SendError) -> Self {
        match e {
            crate::reliable::SendError::TooLarge => Self::TooLarge,
            crate::reliable::SendError::Backpressure => Self::Backpressure,
            crate::reliable::SendError::IdsExhausted => Self::IdsExhausted,
        }
    }
}

impl ErrorCode for ConnError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x1600,
            Self::TimeOverflow => 0x1601,
            Self::Entropy(_) => 0x1602,
            Self::BufferTooSmall => 0x1603,
            Self::Undrained => 0x1604,
        }
    }
}

impl ErrorCode for ConfigError {
    fn code(&self) -> u16 {
        match self {
            Self::PublicAddressLength => 0x1620,
            Self::Reliable(_) => 0x1621,
            Self::InactivityTooShort => 0x1622,
            Self::LimiterSlots => 0x1623,
            Self::Entropy(_) => 0x1624,
            Self::ProtocolMismatch => 0x1625,
            Self::TimeOverflow => 0x1626,
            Self::Reserve(_) => 0x1627,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicAddressLength => f.write_str("public address not 1..=256 bytes"),
            Self::Reliable(e) => write!(f, "connection config: {e}"),
            Self::InactivityTooShort => f.write_str("inactivity timeout under 5000 ms (S8)"),
            Self::LimiterSlots => f.write_str("handshake limiter table too large"),
            Self::Entropy(e) => write!(f, "connection config: {e}"),
            Self::ProtocolMismatch => f.write_str("protocolId differs from the token's"),
            Self::TimeOverflow => f.write_str("construction time leaves no room for timers"),
            Self::Reserve(e) => write!(f, "connection config: {e}"),
        }
    }
}

impl core::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Reliable(e) => Some(e),
            Self::Entropy(e) => Some(e),
            Self::Reserve(e) => Some(e),
            _ => None,
        }
    }
}

impl ErrorCode for SendError {
    fn code(&self) -> u16 {
        match self {
            Self::TooLarge => 0x1610,
            Self::Backpressure => 0x1611,
            Self::IdsExhausted => 0x1612,
            Self::UnknownConnection => 0x1613,
            Self::NotConnected => 0x1614,
            Self::WrongRole => 0x1615,
        }
    }
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Entropy(e) => write!(f, "connection: {e}"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::Undrained => {
                f.write_str("a delivery is still pending: drain poll_delivery first")
            }
        }
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "message over the direction's maximum",
            Self::Backpressure => "queue full",
            Self::IdsExhausted => "message ids exhausted (S3)",
            Self::UnknownConnection => "unknown connection",
            Self::NotConnected => "not connected",
            Self::WrongRole => "a close reason this role never sends",
        })
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PeerDisconnect => "peer disconnected",
            Self::FatalReceive => "fatal receive",
            Self::Inactivity => "inactivity timeout",
            Self::HandshakeTimeout => "handshake timeout",
            Self::SendLimit => "send limit (S2)",
            Self::IdsExhausted => "message ids exhausted (S3)",
            Self::CounterExhausted => "packet counter exhausted",
            Self::Internal => "internal scheduler defect",
            Self::LocalDisconnect => "local disconnect",
        })
    }
}

impl core::error::Error for ConnError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            _ => None,
        }
    }
}

impl core::error::Error for SendError {}
