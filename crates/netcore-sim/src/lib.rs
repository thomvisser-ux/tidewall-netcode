//! netcore-sim: the [`Simulation`] trait (lockstep) and the [`Authoritative`] trait
//! (replication), the codec laws their codecs obey, and the reference sims, `arena` and
//! `arena_replicated` (SPEC §3, §4.2; docs/m2/CONTRACTS.md C14). `no_std` + `alloc`.
//!
//! This file, [`simulation`], [`authoritative`] and [`wire`]'s module root are owned by
//! M2-WP0 (the port baseline). The sims and their codecs are M2-WP1's.
//!
//! **Decoding happens only in [`wire`]** (SPEC §6; docs/m2/PLAN.md §3.1): no module
//! outside `src/wire/` names `netcore_base::codec::Reader`, which the settings checklist
//! (`wire-only-decoding`) enforces. So every decoder of untrusted bytes sits under the
//! security-class path `src/wire/**`.

#![no_std]
// Untrusted input reaches this crate (a State's sim state, a client's inputs), so no
// reachable path may panic (coding preferences, SPEC §2). Each `allow` of these carries a
// justifying comment.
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

pub use netcore_base as base;

/// The kit: `netcore_sim::kit`, in `wire/` because it decodes (C14 › The kit).
pub use wire::kit;

pub mod arena;
pub mod arena_replicated;
pub mod authoritative;
pub mod meter;
pub mod simulation;
pub mod tictactoe;
pub mod wire;

#[cfg(test)]
mod tests;

pub use authoritative::{
    Authoritative, EntityId, EntityRef, FieldCount, GameFuelBand, InputContext, MAX_FIELDS,
    PlayerHandle, Schema,
};
pub use meter::Meter;
pub use simulation::{FuelBand, MAX_PLAYERS, PlayerCount, SimError, SimId, Simulation, Slot, Tick};
pub use wire::{Progress, SliceCursor, SliceError, StateCodec, WireError};
