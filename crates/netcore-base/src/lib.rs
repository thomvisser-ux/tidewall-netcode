//! netcore-base: the codec, the determinism kernels, FNV-1a and change-mask runs
//! (SPEC §3, CONTRACTS.md C1). `no_std`, no `alloc`, no dependencies.
//!
//! This file is owned by WP0. Each module below is owned by one work package
//! (CONTRACTS.md §Work packages), named in its header.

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

pub mod code;
pub mod codec;
pub mod fixed;
pub mod hash;
pub mod rng;
pub mod runs;

pub use code::ErrorCode;
