//! netcore-server: a sans-IO shard that DST drives, its admission, the local allocation agent,
//! and the runtime glue (SPEC §4.7, §7 M2; docs/m2/CONTRACTS.md C19). The whole crate is a
//! security-class edge (docs/m2/PLAN.md §3.1).
//!
//! - [`shard`]: the sans-IO shard, one per core: the C7v2 endpoint, the sessions, the meters.
//! - [`admission`]: C7v2's `Admission`, answered from the shard's state.
//! - [`alloc_agent`]: the local allocation agent and M2's token issuer.
//! - [`session`]: the catalogue entries a shard hosts, and the session parameters.
//! - [`budget`], [`config`], [`signals`]; [`runtime`], the tokio glue, behind the `runtime`
//!   feature, which netcore-dst builds without.

#![forbid(unsafe_code)]
// Peer bytes reach this crate through its sessions, so no reachable path may panic (coding
// preferences, SPEC §2). Each `allow` of these carries a justifying comment.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

// C19 › Panic containment: a session's panic is caught at its call's unwind boundary. Under
// `panic = "abort"` there is no boundary, and one session's panic would end every session on the
// core, so the crate refuses to build that way.
#[cfg(not(panic = "unwind"))]
compile_error!(
    "netcore-server contains a session's panic by unwinding: build with panic = \"unwind\""
);

pub mod admission;
pub mod alloc_agent;
pub mod budget;
pub mod config;
mod hosted;
#[cfg(feature = "runtime")]
pub mod runtime;
pub mod session;
pub mod shard;
pub mod signals;

#[cfg(test)]
mod tests;
