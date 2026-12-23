//! The work-unit meter (docs/m2/CONTRACTS.md C14 › The meter; budgets.md §3; PLAN §6 K8).
//!
//! A work unit (wu) is one byte through a sequential pass: a deterministic count, the same
//! on every host, that no other session can inflate. A sim charges the bytes of state a call
//! reads and writes, and the caller sets the limit (for `step`, the session ceiling).

use crate::simulation::SimError;

/// Counts work units against a limit the caller sets.
///
/// The sum never saturates: a charge that would pass the limit, a sum past `u64` included,
/// is refused and leaves the count as it was, so [`Meter::charged`] always holds what the
/// call was allowed to spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meter {
    charged: u64,
    limit: u64,
}

impl Meter {
    /// A meter at zero with `limit` work units to spend.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self { charged: 0, limit }
    }

    /// Charges `wu` work units.
    ///
    /// # Errors
    /// [`SimError::OverCeiling`] when the sum would pass the limit or `u64`. A sim returns it
    /// from the call, atomically, as for a fault (C14 L6).
    pub const fn charge(&mut self, wu: u64) -> Result<(), SimError> {
        match self.charged.checked_add(wu) {
            Some(sum) if sum <= self.limit => {
                self.charged = sum;
                Ok(())
            }
            _ => Err(SimError::OverCeiling),
        }
    }

    /// The work units charged so far.
    #[must_use]
    pub const fn charged(&self) -> u64 {
        self.charged
    }

    /// The limit the caller set.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }
}
