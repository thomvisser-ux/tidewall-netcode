//! The fixed-step clock both replication endpoints run (TS `FixedStepClock(tickRate, 8)`;
//! docs/m2/CONTRACTS.md C15 › Tick schedule). Owned by M2-WP3.
//!
//! The first `advance` starts the clock and runs no tick. Each later one adds the elapsed
//! time and runs ⌊accumulated ÷ step⌋ ticks; more than 8 runs 8 and discards the rest. TS
//! accumulates binary64 milliseconds; this accumulator is exact, in µs × tickRate against a
//! step of 10⁶, so at a `now` within 1 µs of a tick boundary the two can differ by a tick.

use netcore_proto::{Time, TimeError};

use crate::wire::TickRate;

/// A step, in the accumulator's unit (µs × tickRate).
const STEP: u128 = 1_000_000;

/// The most ticks one `advance` runs (TS's catch-up cap).
const MAX_STEPS: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepClock {
    rate: TickRate,
    /// The last `now` advanced to; `None` before the clock starts.
    last: Option<Time>,
    /// Elapsed time not yet run as ticks, in µs × tickRate; always below [`STEP`].
    acc: u64,
}

impl StepClock {
    pub(crate) const fn new(rate: TickRate) -> Self {
        Self {
            rate,
            last: None,
            acc: 0,
        }
    }

    /// Whether the first `advance` has run.
    pub(crate) const fn started(&self) -> bool {
        self.last.is_some()
    }

    /// The ticks due at `now`, and the clock after running them, without changing `self`:
    /// the caller commits the clock only once its own call commits.
    ///
    /// # Errors
    /// [`TimeError::Backward`] for a `now` before the last one. The accumulator is a
    /// `u128` with at most 10⁶ + 2⁶⁴ × 1000 in it, so it cannot overflow; were it to, the
    /// result would be [`TimeError::Overflow`].
    pub(crate) fn advance(&self, now: Time) -> Result<(u32, Self), TimeError> {
        let Some(last) = self.last else {
            let started = Self {
                last: Some(now),
                ..*self
            };
            return Ok((0, started));
        };
        let elapsed = now.micros_since(last)?;
        let acc = u128::from(elapsed)
            .checked_mul(u128::from(self.rate.get()))
            .and_then(|a| a.checked_add(u128::from(self.acc)))
            .ok_or(TimeError::Overflow)?;
        let steps = acc.checked_div(STEP).ok_or(TimeError::Overflow)?;
        let (steps, rest) = match u32::try_from(steps) {
            Ok(s) if s <= MAX_STEPS => {
                let used = u128::from(s).checked_mul(STEP).ok_or(TimeError::Overflow)?;
                let rest = acc.checked_sub(used).ok_or(TimeError::Overflow)?;
                (s, u64::try_from(rest).map_err(|_| TimeError::Overflow)?)
            }
            // Past the cap, TS runs 8 ticks and discards the remainder.
            _ => (MAX_STEPS, 0),
        };
        let next = Self {
            rate: self.rate,
            last: Some(now),
            acc: rest,
        };
        Ok((steps, next))
    }

    /// When the next tick is due: the earliest `now` at which `advance` runs one. `None`
    /// before the clock starts (the next `advance`, whenever it comes, starts it), or when
    /// that instant is past the last representable `Time`.
    pub(crate) fn next_due(&self) -> Option<Time> {
        let last = self.last?;
        // acc < 10⁶, so the shortfall is in 1..=10⁶; ceil(shortfall ÷ rate) µs.
        let short = STEP.checked_sub(u128::from(self.acc))?;
        let rate = u128::from(self.rate.get());
        let wait = short.checked_add(rate.checked_sub(1)?)?.checked_div(rate)?;
        last.checked_add_micros(u64::try_from(wait).ok()?).ok()
    }
}
