//! Paired runs (docs/m2/CONTRACTS.md C16 › Paired runs; SPEC §5 R2 projection). Owned by
//! M2-WP4 (v0: the paired driver and the projection record) and M2-WP20 (the scenarios,
//! the clock faults and the R1-bound evaluator).
//!
//! Two runs share the seed, the roster and the inputs, and differ in one declared
//! perturbation from t₁ (one client's conditions). Because every directed link draws from
//! its own stream, the perturbation shifts no other link's draws. Each run records, per fast
//! client, SPEC §5's R2 projection, and the two projections must be exactly equal.
//!
//! v0 runs the pair and returns both projections; the caller supplies the projection (the
//! R2 commit and input records arrive with M2-WP20).

use netcore_proto::Time;

use crate::network::{Conditions, Network};
use crate::node::{ClientModel, ServerModel};
use crate::{DstError, NodeName};

/// The one declared perturbation of a paired run: `node`'s conditions become `conditions`
/// once every piece of work due at or before `from` (t₁) has run, so only packets enqueued
/// after t₁ see them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Perturbation {
    /// The perturbed node (one client).
    pub node: NodeName,
    /// Its conditions from t₁.
    pub conditions: Conditions,
    /// t₁.
    pub from: Time,
}

/// Both runs' projections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedOutcome<R> {
    /// The unperturbed run's.
    pub base: R,
    /// The perturbed run's.
    pub perturbed: R,
}

impl<R: PartialEq> PairedOutcome<R> {
    /// Whether the two projections are exactly equal, as SPEC §5's R2 requires.
    #[must_use]
    pub fn equal(&self) -> bool {
        self.base == self.perturbed
    }
}

/// Runs the pair: `build` twice (same seed, roster and inputs), both to t₁, the perturbation
/// on the second, both to `until`, then `project` on each.
///
/// # Errors
/// `build`'s error, either run's fault, or [`DstError::UnknownNode`] for a perturbation
/// of a node the network does not hold.
pub fn run_paired<S, C, R>(
    build: impl Fn() -> Result<Network<S, C>, DstError>,
    perturbation: &Perturbation,
    until: Time,
    project: impl Fn(&Network<S, C>) -> R,
) -> Result<PairedOutcome<R>, DstError>
where
    S: ServerModel,
    C: ClientModel,
{
    let mut base = build()?;
    let mut perturbed = build()?;
    base.run_until(perturbation.from)?;
    perturbed.run_until(perturbation.from)?;
    perturbed.set_conditions(perturbation.node.as_str(), perturbation.conditions)?;
    base.run_until(until)?;
    perturbed.run_until(until)?;
    Ok(PairedOutcome {
        base: project(&base),
        perturbed: project(&perturbed),
    })
}
