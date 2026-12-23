//! netcore-lockstep: the lockstep model over the C13 seam: its wire messages (State,
//! Inputs, Confirm), the authoritative-timeline server and the client (SPEC §3; PROTOCOL
//! §Lockstep; docs/m2/CONTRACTS.md C15). `no_std` + `alloc`.
//!
//! This file and each module's root (its header, error enum and counters) are owned by
//! M2-WP0, the port baseline; the bodies by M2-WP2 for item 1 and M2-WP15 at stage 2.
//!
//! - [`wire`] holds every decoder: the server's of client Inputs and the client's of server
//!   State and Confirm. It is the only module that names `netcore_base::codec::Reader`
//!   (settings checklist `wire-only-decoding`). Security-class.
//! - [`server`] is the server-side input handling: the commit rule, Confirm streaming, hash
//!   recording and comparison. Security-class.
//! - [`client`]: confirmed-state stepping, hash reports, acknowledgements, lead control and
//!   input redundancy.

#![no_std]
// Untrusted input reaches this crate (every client's Inputs on the server, the server's
// messages on a client), so no reachable path may panic (coding preferences, SPEC §2).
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

pub mod client;
mod fold;
pub mod server;
pub mod wire;

#[cfg(test)]
mod tests;

pub use client::{ClientError, ClientStats};
pub use server::{HashDrops, PlayerStats, ServerError};
pub use wire::WireError;
