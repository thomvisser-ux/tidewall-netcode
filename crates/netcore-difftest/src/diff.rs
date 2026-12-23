//! The comparison (CONTRACTS.md C9; SPEC §4.10): both sides' verdict class and output,
//! byte for byte. A TS oracle_error is an oracle bug and fails the run, never a reject.

use core::fmt;

use netcore_proto::base::ErrorCode;

use crate::harness::{self, Answer, HarnessError};
use crate::oracle::{Oracle, OracleError};
use crate::target::{Class, Target, Verdict};

/// How the two sides differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Divergence {
    /// TS answered oracle_error: an exception other than `ProtocolError` (SPEC §4.10).
    OracleError {
        /// Its diagnostic, as ASCII.
        diagnostic: String,
    },
    /// The v2 harness's oracle has no target with this byte (ERRATA-REVIEW-P4): the two
    /// harnesses are at different versions. Reported apart from other oracle errors so that
    /// it cannot pass for an oracle bug in a target both sides serve.
    UnknownTarget {
        /// The target byte TS does not serve.
        byte: u8,
        /// Its diagnostic, as ASCII.
        diagnostic: String,
    },
    /// The verdict classes differ.
    Class {
        /// Rust's.
        rust: Class,
        /// TS's.
        ts: Class,
    },
    /// The classes agree and the outputs differ.
    Output {
        /// The first differing byte offset (the shorter length when one is a prefix).
        at: usize,
        /// Rust's output length.
        rust_len: usize,
        /// TS's output length.
        ts_len: usize,
    },
}

impl ErrorCode for Divergence {
    fn code(&self) -> u16 {
        match self {
            Self::OracleError { .. } => 0x2140,
            Self::Class { .. } => 0x2141,
            Self::Output { .. } => 0x2142,
            Self::UnknownTarget { .. } => 0x2143,
        }
    }
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OracleError { diagnostic } => write!(f, "TS oracle_error: {diagnostic}"),
            Self::UnknownTarget { byte, diagnostic } => write!(
                f,
                "TS serves no target 0x{byte:02X} (a harness version mismatch): {diagnostic}"
            ),
            Self::Class { rust, ts } => write!(f, "verdicts differ: rust {rust:?}, ts {ts:?}"),
            Self::Output {
                at,
                rust_len,
                ts_len,
            } => write!(
                f,
                "outputs differ at byte {at} (rust {rust_len} bytes, ts {ts_len} bytes)"
            ),
        }
    }
}

/// The prefix of the v2 oracle's diagnostic for an unknown target byte (the TS oracle's
/// `UNKNOWN_TARGET_DIAGNOSTIC`), followed by the byte in two upper-case hex digits and `:`.
pub const UNKNOWN_TARGET_DIAGNOSTIC: &str = "unknown target 0x";

/// Compares Rust's verdict with TS's, for a request to target byte `byte`.
///
/// # Errors
/// The [`Divergence`]. A TS oracle_error that names `byte` as unknown is
/// [`Divergence::UnknownTarget`]; any other is [`Divergence::OracleError`].
pub fn compare(byte: u8, rust: &Verdict, ts: &Verdict) -> Result<(), Divergence> {
    if ts.class == Class::OracleError {
        let diagnostic: String = ts
            .output
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() || *b == b' ' {
                    char::from(*b)
                } else {
                    '?'
                }
            })
            .collect();
        if diagnostic.starts_with(&format!("{UNKNOWN_TARGET_DIAGNOSTIC}{byte:02X}:")) {
            return Err(Divergence::UnknownTarget { byte, diagnostic });
        }
        return Err(Divergence::OracleError { diagnostic });
    }
    if rust.class != ts.class {
        return Err(Divergence::Class {
            rust: rust.class,
            ts: ts.class,
        });
    }
    if rust.output != ts.output {
        let at = rust
            .output
            .iter()
            .zip(&ts.output)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| rust.output.len().min(ts.output.len()));
        return Err(Divergence::Output {
            at,
            rust_len: rust.output.len(),
            ts_len: ts.output.len(),
        });
    }
    Ok(())
}

/// Why one differential step failed.
#[derive(Debug)]
pub enum StepError {
    /// The Rust side failed the run.
    Harness(HarnessError),
    /// The oracle failed the run.
    Oracle(OracleError),
}

impl ErrorCode for StepError {
    fn code(&self) -> u16 {
        match self {
            Self::Harness(e) => e.code(),
            Self::Oracle(e) => e.code(),
        }
    }
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Harness(e) => write!(f, "rust harness: {e}"),
            Self::Oracle(e) => write!(f, "oracle: {e}"),
        }
    }
}

impl std::error::Error for StepError {}

/// One request's two answers and their comparison.
#[derive(Clone, Debug)]
pub struct Step {
    /// The Rust side's answer.
    pub rust: Answer,
    /// TS's verdict.
    pub ts: Verdict,
    /// The comparison of Rust's compared verdict with TS's.
    pub result: Result<(), Divergence>,
}

/// Runs one request on both sides.
///
/// # Errors
/// [`StepError`]: the run fails.
pub fn step(oracle: &mut Oracle, target: Target, payload: &[u8]) -> Result<Step, StepError> {
    let rust = harness::answer(target, payload).map_err(StepError::Harness)?;
    let ts = oracle
        .query(target.byte(), payload)
        .map_err(StepError::Oracle)?;
    let result = compare(target.byte(), &rust.verdict, &ts);
    Ok(Step { rust, ts, result })
}

/// Lowercase hex of at most `max` bytes, with an ellipsis when cut.
#[must_use]
pub fn hex_prefix(bytes: &[u8], max: usize) -> String {
    let mut s: String = bytes.iter().take(max).map(|b| format!("{b:02x}")).collect();
    if bytes.len() > max {
        s.push('…');
    }
    s
}
