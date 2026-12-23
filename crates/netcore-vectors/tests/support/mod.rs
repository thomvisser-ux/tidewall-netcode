//! The runner and the grader's file loading, shared by the test binaries
//! (CONTRACTS.md C8). They use the dev-dependencies (`serde_json`, `sha2`,
//! `netcore-difftest`), so they live in test code; the pure parts are the library's.
#![allow(
    dead_code,
    reason = "each test binary compiles this module and uses a different subset of it"
)]

pub mod arena;
pub mod categories;
pub mod gradeload;
pub mod json;
pub mod lockstep;
pub mod lockstep_v2_replay;
pub mod replication;
pub mod run;
pub mod traces;

use std::path::PathBuf;

/// Whether WP10's trace engine has landed (its functions no longer stub out). Flip in the
/// commit that merges WP10; `runner::trace_engine_flag_is_current` fails until then, and
/// tools/ci/vectors-mutants.sh reads it to add the trace mutants.
pub const TRACE_ENGINE_LANDED: bool = true;

/// Whether WP7's `vectors/v1` has landed. Flip in the commit that merges WP7;
/// `runner::vectors_flag_is_current` fails until then.
pub const VECTORS_V1_LANDED: bool = true;

/// This crate's directory, read when the test runs: cargo and nextest set
/// `CARGO_MANIFEST_DIR` for the test process. The compile-time value would name wherever the
/// binary was built, and cargo reuses a test binary across copies of the tree (the mutant
/// control's temp copy among them), so it could name a directory that no longer exists.
fn crate_dir() -> PathBuf {
    PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR")
            .expect("cargo and nextest set CARGO_MANIFEST_DIR for a test run"),
    )
}

/// The hand-written samples (until WP7's vectors land).
pub fn samples_dir() -> PathBuf {
    crate_dir().join("tests/samples")
}

/// The committed vectors, `vectors/v1` at the repo root.
pub fn vectors_dir() -> PathBuf {
    crate_dir().join("../../vectors/v1")
}

/// The committed v2 vectors, `vectors/v2` at the repo root.
pub fn vectors_v2_dir() -> PathBuf {
    crate_dir().join("../../vectors/v2")
}
