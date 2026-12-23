//! netcore-dst: deterministic simulation testing over the C7 endpoints and the C13 seam
//! (SPEC §3, §4.10 DST; docs/m2/CONTRACTS.md C16). Test only (T2).
//!
//! v0 (M2-WP4) is what item 1's bandwidth record needs: a multi-node network on one
//! virtual clock, one random stream per directed link laid out exactly as TS's
//! `SimNetwork`, every other stream disjoint from them, a byte meter, and paired runs. The
//! full harness (per-node drift and steps, Unix offsets, process loss, per-link MTU, the
//! nonce audit, the R1-bound evaluator) is M2-WP20's.
//!
//! This file, [`error`] and [`stream`] are owned by M2-WP0 (the port baseline);
//! [`replication`] by M2-WP3; [`bandwidth`], [`cadence`] and [`lockstep`] (lifted from M2-WP2's
//! session test) by M2-WP5; [`ballast`] and [`budgets`] by M2-WP11; the other modules by M2-WP4.

pub mod ballast;
pub mod bandwidth;
pub mod budgets;
pub mod cadence;
pub mod clock;
pub mod error;
pub mod lockstep;
pub mod meter;
pub mod network;
pub mod node;
pub mod paired;
pub mod replication;
pub mod stream;

#[cfg(test)]
mod tests;

pub use error::DstError;
pub use meter::Meter;
pub use network::{Conditions, Network, NetworkConfig, StreamMode, TokenRequest, Trace};
pub use node::{
    ClientLink, ClientModel, NodeName, ServerLink, ServerModel, StreamEntropy, Verdict, model_error,
};
pub use paired::{PairedOutcome, Perturbation, run_paired};
pub use stream::{StreamKind, link_stream_seed, stream_seed};
