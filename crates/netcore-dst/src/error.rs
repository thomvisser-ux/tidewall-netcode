//! The harness's error (docs/m2/CONTRACTS.md C16). Owned by M2-WP0; M2-WP4, M2-WP5 and
//! M2-WP20 add variants inside `0x2300..=0x23FF`, never renumbering one.

use core::fmt;

use netcore_base::ErrorCode;
use netcore_proto::conn::{ConfigError, ConnError};
use netcore_proto::token::IssueError;

/// A refused harness call (C16). Codes `0x2300..=0x23FF`. An `Err` changes no state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DstError {
    /// A node name that is empty or longer than [`crate::NodeName::MAX_LEN`] bytes.
    InvalidName,
    /// A node added under a name already in the network.
    DuplicateNode,
    /// A call named a node the network does not hold.
    UnknownNode,
    /// Link conditions outside their domain (a probability over 10⁶ ppm).
    InvalidConditions,
    /// An MTU of zero or over `MAX_DATAGRAM`'s 1200 bytes.
    InvalidMtu,
    /// A non-link stream's seed equals another stream's in this run (M2PREP-C3): refused
    /// rather than run correlated.
    StreamCollision,
    /// Virtual time overflowed.
    TimeOverflow,
    /// An endpoint returned a `ConnError`: an implementation fault the run reports.
    Endpoint(ConnError),
    /// The network already holds [`crate::network::MAX_NODES`] nodes (each takes one of the
    /// harness's synthetic IPv4 addresses).
    TooManyNodes,
    /// A model returned an error other than a FATAL verdict: the model's own
    /// `ErrorCode`, which the run reports (C13 › Failures).
    Model(u16),
    /// The run took [`crate::network::MAX_STEPS_PER_INSTANT`] steps without virtual time
    /// moving: an endpoint or a model keeps reporting work it never does. Refused rather
    /// than spin.
    Stalled,
    /// A meter counter overflowed `u64`.
    MeterOverflow,
    /// A client named a server node that is a client.
    NotAServer,
    /// An endpoint refused its configuration (C7).
    Config(ConfigError),
    /// The server's issuer refused a client's token (C4).
    Issue(IssueError),
    /// A measurement had nothing to measure (M2-WP5, C17): a client not started by the end of
    /// the warm-up, a measured window in which a client sent nothing, or an empty sample.
    /// Refused rather than recorded as a clean zero.
    Unmeasured,
    /// The bandwidth record's bookkeeping disagreed with itself (M2-WP5, C17): the drained
    /// trace against the meter's per-link windows (one observation point, so this catches
    /// drain and windowing defects), or a counter that went backwards.
    MeterMismatch,
    /// A reference session's configuration has no meaning or its models refuse it (M2-WP5,
    /// C17): a tick rate outside the models' domain, fewer entities than players, a run
    /// without kept trace entries.
    InvalidSession,
    /// A TS cross-check row that does not parse (M2-WP5, C17): a malformed line, no rows, or
    /// no Node version.
    TsRow,
    /// A model's own outbound message failed its own decoder (M2-WP5): a port defect, found
    /// while counting redundancy.
    SelfDecode,
    /// A record worker ended without a result (M2-WP5): its thread panicked and poisoned its
    /// slot, or stopped early.
    Poisoned,
    /// A TS cross-check row names no Rust run, an unknown direction, or other client-seconds
    /// than the Rust run (M2-WP5, C17).
    CrossCheckMismatch,
    /// A ballast sim whose declared state would exceed the State field's 2²⁰ bytes, or a
    /// size no ballast fits (M2-WP11, `crate::ballast`).
    InvalidBallast,
    /// A budget computation overflowed, or a quantity it divides by was zero (M2-WP11,
    /// `crate::budgets`). Refused rather than saturated.
    BudgetArithmetic,
    /// The AEAD cost record (`docs/m2/baselines/aead-cost-v1.csv`) is not of its form.
    AeadCostRecord,
}

impl ErrorCode for DstError {
    fn code(&self) -> u16 {
        match self {
            Self::InvalidName => 0x2300,
            Self::DuplicateNode => 0x2301,
            Self::UnknownNode => 0x2302,
            Self::InvalidConditions => 0x2303,
            Self::InvalidMtu => 0x2304,
            Self::StreamCollision => 0x2305,
            Self::TimeOverflow => 0x2306,
            Self::Endpoint(_) => 0x2307,
            Self::TooManyNodes => 0x2308,
            Self::Model(_) => 0x2309,
            Self::Stalled => 0x230A,
            Self::MeterOverflow => 0x230B,
            Self::NotAServer => 0x230C,
            Self::Config(_) => 0x230D,
            Self::Issue(_) => 0x230E,
            Self::Unmeasured => 0x230F,
            Self::MeterMismatch => 0x2310,
            Self::InvalidSession => 0x2311,
            Self::TsRow => 0x2312,
            Self::SelfDecode => 0x2313,
            Self::Poisoned => 0x2314,
            Self::CrossCheckMismatch => 0x2315,
            Self::InvalidBallast => 0x2316,
            Self::BudgetArithmetic => 0x2317,
            Self::AeadCostRecord => 0x2318,
        }
    }
}

impl fmt::Display for DstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("node name empty or too long"),
            Self::DuplicateNode => f.write_str("node name already in the network"),
            Self::UnknownNode => f.write_str("unknown node"),
            Self::InvalidConditions => f.write_str("link conditions outside their domain"),
            Self::InvalidMtu => f.write_str("MTU outside 1..=1200"),
            Self::StreamCollision => f.write_str("a stream seed collides with another"),
            Self::TimeOverflow => f.write_str("virtual time overflowed"),
            Self::Endpoint(e) => write!(f, "endpoint: {e}"),
            Self::TooManyNodes => f.write_str("the network holds the most nodes it can address"),
            Self::Model(code) => write!(f, "model error {code:#06x}"),
            Self::Stalled => f.write_str("the run stalled: no step moved virtual time"),
            Self::MeterOverflow => f.write_str("a meter counter overflowed"),
            Self::NotAServer => f.write_str("the named server node is a client"),
            Self::Config(e) => write!(f, "endpoint configuration: {e}"),
            Self::Issue(e) => write!(f, "token issue: {e}"),
            Self::Unmeasured => f.write_str("a measurement had nothing to measure"),
            Self::MeterMismatch => f.write_str("the record's bookkeeping disagreed with itself"),
            Self::InvalidSession => f.write_str("a reference session's configuration is refused"),
            Self::TsRow => f.write_str("a TS cross-check row does not parse"),
            Self::SelfDecode => f.write_str("a model's own message failed its own decoder"),
            Self::Poisoned => f.write_str("a record worker ended without a result"),
            Self::CrossCheckMismatch => f.write_str("a TS cross-check row matches no Rust run"),
            Self::InvalidBallast => f.write_str("a ballast size no State can carry"),
            Self::BudgetArithmetic => f.write_str("a budget computation overflowed"),
            Self::AeadCostRecord => f.write_str("the AEAD cost record is not of its form"),
        }
    }
}

impl std::error::Error for DstError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Endpoint(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Issue(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcore_proto::EntropyError;

    #[test]
    fn error_codes_are_distinct_and_in_range() {
        let all = [
            (DstError::InvalidName, 0x2300),
            (DstError::DuplicateNode, 0x2301),
            (DstError::UnknownNode, 0x2302),
            (DstError::InvalidConditions, 0x2303),
            (DstError::InvalidMtu, 0x2304),
            (DstError::StreamCollision, 0x2305),
            (DstError::TimeOverflow, 0x2306),
            (DstError::Endpoint(ConnError::Backward), 0x2307),
            (
                DstError::Endpoint(ConnError::Entropy(EntropyError::Refused)),
                0x2307,
            ),
            (DstError::TooManyNodes, 0x2308),
            (DstError::Model(0x3500), 0x2309),
            (DstError::Stalled, 0x230A),
            (DstError::MeterOverflow, 0x230B),
            (DstError::NotAServer, 0x230C),
            (DstError::Config(ConfigError::LimiterSlots), 0x230D),
            (DstError::Issue(IssueError::AddressLength), 0x230E),
            (DstError::Unmeasured, 0x230F),
            (DstError::MeterMismatch, 0x2310),
            (DstError::InvalidSession, 0x2311),
            (DstError::TsRow, 0x2312),
            (DstError::SelfDecode, 0x2313),
            (DstError::Poisoned, 0x2314),
            (DstError::CrossCheckMismatch, 0x2315),
            (DstError::InvalidBallast, 0x2316),
            (DstError::BudgetArithmetic, 0x2317),
            (DstError::AeadCostRecord, 0x2318),
        ];
        for (e, pin) in all {
            // No wildcard arm: a variant added and not pinned above fails to compile.
            match e {
                DstError::InvalidName
                | DstError::DuplicateNode
                | DstError::UnknownNode
                | DstError::InvalidConditions
                | DstError::InvalidMtu
                | DstError::StreamCollision
                | DstError::TimeOverflow
                | DstError::Endpoint(_)
                | DstError::TooManyNodes
                | DstError::Model(_)
                | DstError::Stalled
                | DstError::MeterOverflow
                | DstError::NotAServer
                | DstError::Config(_)
                | DstError::Issue(_)
                | DstError::Unmeasured
                | DstError::MeterMismatch
                | DstError::InvalidSession
                | DstError::TsRow
                | DstError::SelfDecode
                | DstError::Poisoned
                | DstError::CrossCheckMismatch
                | DstError::InvalidBallast
                | DstError::BudgetArithmetic
                | DstError::AeadCostRecord => {}
            }
            assert!((0x2300..=0x23FF).contains(&e.code()), "{e:?} out of range");
            assert_eq!(e.code(), pin, "{e:?} renumbered");
        }
        let mut codes: Vec<u16> = all.iter().map(|(_, c)| *c).collect();
        codes.dedup();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(codes.len(), 25);
        assert_eq!(sorted.len(), 25, "two variants share a code");
    }
}
