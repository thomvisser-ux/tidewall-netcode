//! The crate's unit tests: its code table, and the shard's mechanics over real C7v2 handshakes
//! against scripted sessions (`rig`), which can close, panic, end or fault on command.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests: a failed expectation is the test failing"
)]

mod admission;
mod agent;
mod churn;
mod codes;
mod containment;
mod cost;
mod cpu;
mod records;
mod rig;
#[cfg(feature = "runtime")]
mod runtime;
mod toy;
