//! netcore-async: the async log on `PROTOCOL.md` › Async log (format 1): its records, the
//! replica's chain checks and the server's append (SPEC §4.6; docs/m2/CONTRACTS.md C15 ›
//! Async). `no_std` + `alloc`.
//!
//! This file and each module's root (its header and error enum) are the stage 2 skeleton,
//! M2-WP9's; the bodies are M2-WP25's. `sha2` is the crate's one dependency past netcore-base
//! (docs/DEPENDENCIES.md).
//!
//! - [`wire`] holds every decoder of a record, the only module that names
//!   `netcore_base::codec::Reader` (settings checklist `wire-only-decoding`). Security-class.
//! - [`digest`]: the domain-tagged digests.
//! - [`chain`]: the replica: its checks, and its refusals of a decoded record.
//! - [`session`]: the server's append. Security-class.

#![no_std]
#![forbid(unsafe_code)]
// A record reaches this crate from a store or a peer, so no reachable path may panic
// (coding preferences, SPEC §2). Each `allow` of these carries a justifying comment.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
// The determinism bans (SPEC §4.2; docs/settings-checklist.md item 43), forbidden, as in
// the other model crates: a replica must reach the same state on every host.
#![forbid(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    clippy::float_arithmetic
)]

extern crate alloc;

pub mod chain;
pub mod digest;
pub mod session;
pub mod wire;

pub use netcore_base as base;
pub use wire::{AsyncGame, GameRefusal};

#[cfg(test)]
mod tests;
