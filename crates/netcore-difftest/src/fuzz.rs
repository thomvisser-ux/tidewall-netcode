//! The fuzz targets' one entry point (CONTRACTS.md C9): each `fuzz/` target calls
//! [`check`] with its target and input, and turns an `Err` into a crash, which libFuzzer
//! records with its input.
//!
//! Every input runs on the Rust side (which must not panic and must answer only through
//! its typed errors), and then on one persistent TS oracle per fuzz worker, whose verdict
//! must equal Rust's byte for byte.
//!
//! [`ORACLE_ENV`] chooses the oracle: the path of `ts/src/conformance/oracle/main.ts`, or
//! `off` for a Rust-only run (panics and typed errors only, no comparison). Unset, every
//! input fails: a campaign that silently compared nothing would pass while proving
//! nothing.

use core::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use netcore_proto::base::ErrorCode;

use crate::diff::{self, Divergence, StepError, hex_prefix};
use crate::harness::{self, HarnessError};
use crate::oracle::{NODE_ENV, Oracle, OracleCommand};
use crate::target::{Harness, Target, Verdict};

/// The environment variable that chooses the oracle.
pub const ORACLE_ENV: &str = "NETCORE_ORACLE";

/// Why an input failed: libFuzzer records it as a crash.
#[derive(Debug)]
pub enum FuzzFailure {
    /// [`ORACLE_ENV`] is unset or the oracle could not start.
    Config(String),
    /// The Rust side failed the run.
    Harness(HarnessError),
    /// The oracle failed the run.
    Step(StepError),
    /// The two sides differ.
    Divergence {
        /// The target.
        target: Target,
        /// How.
        divergence: Divergence,
        /// Rust's compared verdict.
        rust: Verdict,
        /// TS's.
        ts: Verdict,
        /// Whether this build planted a canary for the input (a canary build).
        canary: bool,
    },
}

impl ErrorCode for FuzzFailure {
    fn code(&self) -> u16 {
        match self {
            Self::Config(_) => 0x2150,
            Self::Harness(e) => e.code(),
            Self::Step(e) => e.code(),
            Self::Divergence { divergence, .. } => divergence.code(),
        }
    }
}

impl fmt::Display for FuzzFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(s) => write!(f, "fuzz configuration: {s}"),
            Self::Harness(e) => write!(f, "rust harness failure: {e}"),
            Self::Step(e) => write!(f, "{e}"),
            Self::Divergence {
                target,
                divergence,
                rust,
                ts,
                canary,
            } => write!(
                f,
                "DIVERGENCE on {target}{}: {divergence}\n  rust: {:?} {}\n  ts:   {:?} {}",
                if *canary { " (planted canary)" } else { "" },
                rust.class,
                hex_prefix(&rust.output, 256),
                ts.class,
                hex_prefix(&ts.output, 256),
            ),
        }
    }
}

impl std::error::Error for FuzzFailure {}

enum Mode {
    Off,
    On(Oracle),
}

fn mode() -> &'static Mutex<Result<Mode, String>> {
    static MODE: OnceLock<Mutex<Result<Mode, String>>> = OnceLock::new();
    MODE.get_or_init(|| {
        Mutex::new(match std::env::var_os(ORACLE_ENV) {
            None => Err(format!(
                "set {ORACLE_ENV} to the path of ts/src/conformance/oracle/main.ts (Node from \
                 {NODE_ENV} or PATH), or to `off` for a Rust-only run"
            )),
            Some(v) if v == "off" => Ok(Mode::Off),
            Some(script) => {
                let cmd = OracleCommand {
                    node: std::env::var_os(NODE_ENV)
                        .unwrap_or_else(|| std::ffi::OsString::from("node")),
                    script: PathBuf::from(script),
                    harness: Harness::V2,
                };
                Oracle::spawn(&cmd).map(Mode::On).map_err(|e| e.to_string())
            }
        })
    })
}

/// Runs one fuzz input for `target`.
///
/// # Errors
/// [`FuzzFailure`]: the fuzz target crashes with it.
pub fn check(target: Target, data: &[u8]) -> Result<(), FuzzFailure> {
    let mut guard = mode()
        .lock()
        .map_err(|_| FuzzFailure::Config("the oracle lock is poisoned".into()))?;
    match &mut *guard {
        Err(e) => Err(FuzzFailure::Config(e.clone())),
        Ok(Mode::Off) => harness::answer(target, data)
            .map(|_| ())
            .map_err(FuzzFailure::Harness),
        Ok(Mode::On(oracle)) => {
            let step = diff::step(oracle, target, data).map_err(|e| match e {
                StepError::Harness(h) => FuzzFailure::Harness(h),
                other @ StepError::Oracle(_) => FuzzFailure::Step(other),
            })?;
            step.result.map_err(|divergence| FuzzFailure::Divergence {
                target,
                divergence,
                rust: step.rust.verdict,
                ts: step.ts,
                canary: step.rust.planted.is_some(),
            })
        }
    }
}
