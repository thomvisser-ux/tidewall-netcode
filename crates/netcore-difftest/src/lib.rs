//! netcore-difftest: the differential oracle client, corpus replay, the canary build, and
//! the one Rust trace engine (CONTRACTS.md C9). Test only. Owned by WP10.
//!
//! - [`engine`] runs every Rust trace (`0x0C`–`0x0E`) from a parsed trace; the fuzz
//!   targets reach it through [`harness`] from binary payloads, and the vector runner
//!   (WP9) from C8 JSON.
//! - [`harness`] is the Rust side of every C9 target: payload in, [`Verdict`] out.
//! - [`oracle`] runs the TS oracle as one persistent Node process; [`diff`] compares the
//!   two sides byte for byte.
//! - [`canary`] holds the two planted divergences of the `netcore_canary` build.
//! - [`corpus`] reads and replays the committed corpus; [`seeds`] builds its seed inputs,
//!   and [`generate`] seeded structure-aware inputs from them.
//! - [`fuzz`] is the `fuzz/` targets' one entry point.

pub mod canary;
pub mod codec;
pub mod corpus;
pub mod diff;
pub mod engine;
pub mod fuzz;
pub mod generate;
pub mod harness;
mod harness_handshake_v2;
mod harness_key_phase_v2;
mod harness_model;
mod harness_trace_v2;
mod harness_v2;
pub mod oracle;
pub mod seeds;
pub mod target;
pub mod traces;

pub use target::{Class, Harness, Target, Verdict};

/// The repository root, from this crate's directory as cargo or nextest sets it at run time
/// (`CARGO_MANIFEST_DIR`); `None` outside a cargo run. A compile-time path would name
/// wherever the binary was built, which a reused binary may no longer match.
#[must_use]
pub fn repo_root_at_run_time() -> Option<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR")?);
    Some(dir.join("../.."))
}
