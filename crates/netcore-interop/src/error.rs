//! The crate's two error kinds, with stable codes from netcore-interop's range
//! (`0x2200..=0x22FF`, `netcore_base::code`).
//!
//! - [`InteropError`]: the harness could not run or record a run (a socket, a file, a child
//!   process, a configuration the endpoints refused, a log that does not parse). It says
//!   nothing about C10.
//! - [`Failure`]: the run happened and broke C10, or a relay assertion (S1–S6) failed. Every
//!   predictable C10 violation is one of its codes.

use core::fmt;

use netcore_proto::base::ErrorCode;
use netcore_proto::conn::{ConfigError, ConnError};
use netcore_proto::token::{ClientTokenError, IssueError, TokenError};
use netcore_proto::wire::WireError;

/// The harness could not run, record or replay a run.
#[derive(Debug)]
#[non_exhaustive]
pub enum InteropError {
    /// A socket, file or process operation failed: what was being done, and the OS error kind.
    Io {
        /// What was being done.
        what: &'static str,
        /// The OS error kind.
        kind: std::io::ErrorKind,
    },
    /// An endpoint refused its configuration.
    Config(ConfigError),
    /// An endpoint call failed with an implementation fault (C7 `ConnError`).
    Conn(ConnError),
    /// Issuing a test token failed.
    Issue(IssueError),
    /// A token file does not hold a client token.
    Token(TokenError),
    /// A client token could not be assembled.
    ClientToken(ClientTokenError),
    /// A datagram could not be built.
    Wire(WireError),
    /// The system clock is before the Unix epoch, or beyond what the endpoints take.
    Clock,
    /// A call-log or result line does not parse.
    Log(LogError),
    /// A replay diverged from the call log: the line number and what differed.
    ReplayDiverged {
        /// The 1-based line of the log.
        line: usize,
        /// What the replay produced, against what the log holds.
        detail: String,
    },
    /// A child process (the TS endpoint) broke its interface: what it did.
    Child(String),
    /// A command-line or configuration value is invalid.
    Usage(String),
    /// A socket address is not IPv4 loopback (C10).
    NotLoopback,
    /// An endpoint refused a receive because a delivery from an earlier call was still
    /// pending (C-E14): the driver skipped a drain, a harness defect, never a C10 outcome.
    Undrained,
}

impl InteropError {
    /// An [`InteropError::Io`] from an [`std::io::Error`].
    #[must_use]
    pub fn io(what: &'static str, e: &std::io::Error) -> Self {
        Self::Io {
            what,
            kind: e.kind(),
        }
    }
}

impl ErrorCode for InteropError {
    fn code(&self) -> u16 {
        match self {
            Self::Io { .. } => 0x2200,
            Self::Config(_) => 0x2201,
            Self::Conn(_) => 0x2202,
            Self::Issue(_) => 0x2203,
            Self::Token(_) => 0x2204,
            Self::ClientToken(_) => 0x2205,
            Self::Wire(_) => 0x2206,
            Self::Clock => 0x2207,
            Self::Log(_) => 0x2208,
            Self::ReplayDiverged { .. } => 0x2209,
            Self::Child(_) => 0x220A,
            Self::Usage(_) => 0x220B,
            Self::NotLoopback => 0x220C,
            Self::Undrained => 0x220D,
        }
    }
}

impl fmt::Display for InteropError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { what, kind } => write!(f, "{what}: {kind}"),
            Self::Config(e) => write!(f, "endpoint configuration refused: {e}"),
            Self::Conn(e) => write!(f, "endpoint call failed: {e}"),
            Self::Issue(e) => write!(f, "token issue failed: {e}"),
            Self::Token(e) => write!(f, "not a client token: {e}"),
            Self::ClientToken(e) => write!(f, "client token: {e}"),
            Self::Wire(e) => write!(f, "datagram: {e}"),
            Self::Clock => f.write_str("the system clock is outside the endpoints' range"),
            Self::Log(e) => write!(f, "log line: {e}"),
            Self::ReplayDiverged { line, detail } => {
                write!(f, "replay diverged at log line {line}: {detail}")
            }
            Self::Child(d) => write!(f, "TS endpoint: {d}"),
            Self::Usage(d) => write!(f, "usage: {d}"),
            Self::NotLoopback => f.write_str("not an IPv4 loopback address (C10)"),
            Self::Undrained => f.write_str(
                "driver defect: a receive was refused as Undrained (C-E14); the driver must drain events and deliveries after every call",
            ),
        }
    }
}

impl std::error::Error for InteropError {}

impl From<ConfigError> for InteropError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

impl From<ConnError> for InteropError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

impl From<IssueError> for InteropError {
    fn from(e: IssueError) -> Self {
        Self::Issue(e)
    }
}

impl From<TokenError> for InteropError {
    fn from(e: TokenError) -> Self {
        Self::Token(e)
    }
}

impl From<ClientTokenError> for InteropError {
    fn from(e: ClientTokenError) -> Self {
        Self::ClientToken(e)
    }
}

impl From<WireError> for InteropError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

impl From<LogError> for InteropError {
    fn from(e: LogError) -> Self {
        Self::Log(e)
    }
}

/// A JSON line that does not parse, or lacks a field the reader needs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogError {
    /// The line ended inside a value.
    Truncated,
    /// A byte where the grammar allows none: its offset.
    Unexpected(usize),
    /// A string escape that is not JSON's, or a `\u` that is not a scalar value.
    BadEscape,
    /// A number that is not an integer where one is needed, or out of range.
    BadNumber,
    /// A key given twice in one object.
    DuplicateKey,
    /// The line is longer than the reader accepts, or holds too many keys.
    TooLong,
    /// A field the reader needs is missing or has another type: its name.
    Field(&'static str),
    /// A field's value is outside its domain: its name.
    Value(&'static str),
}

impl ErrorCode for LogError {
    fn code(&self) -> u16 {
        match self {
            Self::Truncated => 0x2240,
            Self::Unexpected(_) => 0x2241,
            Self::BadEscape => 0x2242,
            Self::BadNumber => 0x2243,
            Self::DuplicateKey => 0x2244,
            Self::TooLong => 0x2245,
            Self::Field(_) => 0x2246,
            Self::Value(_) => 0x2247,
        }
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated"),
            Self::Unexpected(at) => write!(f, "unexpected byte at offset {at}"),
            Self::BadEscape => f.write_str("bad string escape"),
            Self::BadNumber => f.write_str("bad number"),
            Self::DuplicateKey => f.write_str("duplicate key"),
            Self::TooLong => f.write_str("too long"),
            Self::Field(name) => write!(f, "field {name} missing or of another type"),
            Self::Value(name) => write!(f, "field {name} out of its domain"),
        }
    }
}

impl std::error::Error for LogError {}

/// A C10 violation, or a relay assertion that failed. The TS driver's codes
/// (`ts/src/conformance/interop/driver.ts`) come first, under the same names; the relay's
/// sender-obligation codes follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Failure {
    /// A reliable submission was refused (a `Backpressure` fails the run, C10), or an
    /// unreliable one with anything but `Backpressure`.
    SubmitRefused,
    /// An echo differs from what the client sent, or one beyond the four.
    EchoMismatch,
    /// A message the transcript never sends, or one out of its order.
    UnexpectedMessage,
    /// A step-3 message that is not intact.
    UnreliableMalformed,
    /// A step-3 message received twice.
    UnreliableDuplicate,
    /// The server saw a second connection; the transcript has one client.
    SecondConnection,
    /// The connection or attempt closed before the transcript ended.
    ClosedEarly,
    /// The C10 deadline (client) or the server's run timeout passed.
    Deadline,
    /// An endpoint call failed with an implementation fault.
    EndpointFault,
    /// The server's post-authentication rate limit made a Disconnect IGNORE-AFTER-AUTH
    /// (Data step 5 precedes step 6), so the server could not observe it.
    DisconnectThrottled,
    /// A negative case (a refused token, the oversized datagram) drew a reply, or its
    /// positive control drew none.
    NegativeCase,
    /// The relay could not open a sealed datagram with the test keys, or saw a type the
    /// direction never carries.
    Unauthentic,
    /// S1: seqs are not 1, 2, 3, … continuing the counter sequence.
    S1,
    /// S2: a seq 2¹⁵ or more above every acknowledgement the sender can have processed.
    S2,
    /// S3: fragment ids, final flags or empty chunks break S3, or the reassembled messages
    /// are not the transcript's.
    S3,
    /// S4: a retransmission that is not byte-identical.
    S4,
    /// S5: a fragment id 1024 or more above the lowest the sender can hold unacknowledged.
    S5,
    /// S6: a datagram over 1200 bytes, or a message over the direction's maximum.
    S6,
    /// A Data plaintext the relay cannot parse (PROTOCOL §Reliability layer).
    Malformed,
    /// The TS endpoint ended without a result line, or with one that does not parse.
    NoResult,
}

impl Failure {
    /// The code's name, as the TS driver spells its own.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubmitRefused => "submit_refused",
            Self::EchoMismatch => "echo_mismatch",
            Self::UnexpectedMessage => "unexpected_message",
            Self::UnreliableMalformed => "unreliable_malformed",
            Self::UnreliableDuplicate => "unreliable_duplicate",
            Self::SecondConnection => "second_connection",
            Self::ClosedEarly => "closed_early",
            Self::Deadline => "deadline",
            Self::EndpointFault => "endpoint_fault",
            Self::DisconnectThrottled => "disconnect_throttled",
            Self::NegativeCase => "negative_case",
            Self::Unauthentic => "unauthentic",
            Self::S1 => "s1",
            Self::S2 => "s2",
            Self::S3 => "s3",
            Self::S4 => "s4",
            Self::S5 => "s5",
            Self::S6 => "s6",
            Self::Malformed => "malformed",
            Self::NoResult => "no_result",
        }
    }

    /// The code with this name (the TS driver's result lines name theirs).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }

    /// Every code, in declaration order.
    pub const ALL: [Self; 20] = [
        Self::SubmitRefused,
        Self::EchoMismatch,
        Self::UnexpectedMessage,
        Self::UnreliableMalformed,
        Self::UnreliableDuplicate,
        Self::SecondConnection,
        Self::ClosedEarly,
        Self::Deadline,
        Self::EndpointFault,
        Self::DisconnectThrottled,
        Self::NegativeCase,
        Self::Unauthentic,
        Self::S1,
        Self::S2,
        Self::S3,
        Self::S4,
        Self::S5,
        Self::S6,
        Self::Malformed,
        Self::NoResult,
    ];
}

impl ErrorCode for Failure {
    fn code(&self) -> u16 {
        match self {
            Self::SubmitRefused => 0x2280,
            Self::EchoMismatch => 0x2281,
            Self::UnexpectedMessage => 0x2282,
            Self::UnreliableMalformed => 0x2283,
            Self::UnreliableDuplicate => 0x2284,
            Self::SecondConnection => 0x2285,
            Self::ClosedEarly => 0x2286,
            Self::Deadline => 0x2287,
            Self::EndpointFault => 0x2288,
            Self::DisconnectThrottled => 0x2289,
            Self::NegativeCase => 0x228A,
            Self::Unauthentic => 0x228B,
            Self::S1 => 0x228C,
            Self::S2 => 0x228D,
            Self::S3 => 0x228E,
            Self::S4 => 0x228F,
            Self::S5 => 0x2290,
            Self::S6 => 0x2291,
            Self::Malformed => 0x2292,
            Self::NoResult => 0x2293,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_names_round_trip_and_codes_are_distinct() {
        let mut codes = std::collections::BTreeSet::new();
        for f in Failure::ALL {
            assert_eq!(Failure::from_name(f.name()), Some(f));
            assert!(codes.insert(f.code()));
            assert!((0x2200..=0x22FF).contains(&f.code()));
        }
        assert_eq!(Failure::from_name("nope"), None);
    }
}
