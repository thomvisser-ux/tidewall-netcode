//! netcore-replication: the replication model over the C13 seam: its wire messages
//! (Welcome, Input, Snapshot), the snapshot server and the client (SPEC §3; PROTOCOL
//! §Replication; docs/m2/CONTRACTS.md C15). `no_std` + `alloc`.
//!
//! This file and each module's root (its header, error enum and counters) are owned by
//! M2-WP0, the port baseline; the bodies by M2-WP3 for item 1 and M2-WP16 at stage 2.
//!
//! - [`wire`] holds every decoder: the server's of client Input, and the client's of server
//!   Welcome and Snapshot, decode-and-apply included. It is the only module that names
//!   `netcore_base::codec::Reader` (settings checklist `wire-only-decoding`).
//!   Security-class.
//! - [`server`] is the server-side input handling: acknowledged baselines, the byte budget,
//!   priority accumulators, interest and the input queue. Security-class.
//! - [`client`]: snapshot decode-and-apply through [`wire`], acknowledgements and input
//!   sending.

#![no_std]
// Untrusted input reaches this crate (every client's Input on the server, the server's
// snapshots on a client), so no reachable path may panic (coding preferences, SPEC §2).
// Each `allow` of these carries a justifying comment.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
// The determinism bans (SPEC §4.2; docs/settings-checklist.md item 43), forbidden, not
// denied: rustc itself then refuses any allow or expect of them below the root (E0453),
// however the attribute is spelled or built. disallowed_types and disallowed_methods
// enforce clippy.toml; float_arithmetic catches arithmetic on float literals, which names
// no float type.
#![forbid(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    clippy::float_arithmetic
)]

extern crate alloc;

mod clock;
mod history;

pub mod client;
pub mod lagcomp;
pub mod server;
pub mod wire;

#[cfg(test)]
mod testlink;
#[cfg(test)]
mod tests;

/// A client's interpolation delay is at most this many ticks (TS's render clamp), which SPEC
/// §4.5's view floor allows for.
const MAX_INTERPOLATION_TICKS: u32 = 30;

/// Counts `n` more, modulo 2⁶⁴ (a statistics counter, as netcore-proto's).
const fn bump(c: &mut u64, n: u64) {
    *c = c.wrapping_add(n);
}

/// A length as a `u64`: lossless, since a `usize` is at most 64 bits on every target this
/// crate builds for (64-bit hosts, wasm32, x86_64-unknown-none).
#[allow(
    clippy::as_conversions,
    reason = "usize to u64 is lossless on every supported target"
)]
const fn len64(n: usize) -> u64 {
    n as u64
}

pub use client::{ClientError, ClientStats};
pub use server::{PlayerStats, ServerError};
pub use wire::WireError;
