//! netcore-proto: wire v1 packets and sealing, connect tokens, the replay window, the
//! reliable endpoint, and `conn`, the sans-IO client and server connection state machines
//! (SPEC §3, CONTRACTS.md C2–C7); [`link`], the model seam (docs/m2/CONTRACTS.md C13); and
//! wire v2's codecs, tokens and [`keys`] (docs/m2/CONTRACTS.md C3v2, C4v2).
//! `no_std` + `alloc`; re-exports netcore-base.
//!
//! This file, [`types`] and [`entropy`] are owned by WP0. Each other module is owned by
//! one work package (CONTRACTS.md §Work packages; for [`link`], docs/m2/CONTRACTS.md),
//! named in its header.

#![no_std]
// Untrusted input reaches this crate, so no reachable path may panic (coding preferences,
// SPEC §2). Each `allow` of these carries a justifying comment.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

extern crate alloc;

// The AEAD's Poly1305 backend is part of the build, not of the code: `.cargo/config.toml` passes
// `--cfg poly1305_backend="soft"` on x86 and x86_64 (docs/m2/design/budgets.md §3.1). Cargo loses
// that table silently in three ways, and the build still works, on the AVX2 backend, at about
// 1.1 µs more per packet: a `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` variable replaces it (WP13-3's
// `-C target-cpu` runs, `cargo fuzz`), a working directory outside this tree never reads it, and a
// downstream workspace never does. So the check reads what the crate selected, its state's size
// (soft 56 B, AVX2 576 B), which also catches a poly1305 release that renames the cfg, as it has
// before. Kani replaces the flags and its harnesses reach no AEAD, so it is exempt.
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(kani)))]
const _: () = assert!(
    core::mem::size_of::<poly1305::Poly1305>() <= 64,
    "Poly1305 is not the portable backend: pass --cfg poly1305_backend=\"soft\" (budgets.md 3.1)"
);

pub use netcore_base as base;

pub mod conn;
pub mod entropy;
pub mod keys;
pub mod link;
pub mod reliable;
pub mod replay;
pub mod token;
pub mod types;
pub mod wire;

pub use entropy::{Entropy, EntropyError};
pub use link::{LinkStats, MessageLink};
pub use types::{
    COUNTER_LIMIT, ConnId, Counter, CounterError, Disposition, MonotonicGuard, MsgId, PrefixKey,
    SendBudget, Seq, Time, TimeError, UnixMs, UnreliableTicket,
};
