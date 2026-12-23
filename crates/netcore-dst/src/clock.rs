//! Virtual clocks (docs/m2/CONTRACTS.md C16 › Clocks). Owned by M2-WP4 (v0) and M2-WP20.
//!
//! v0 runs every node on one virtual monotonic clock in C2's `Time` microseconds, and a
//! server Unix clock at a fixed offset from it. Per-node rate offsets, forward steps and
//! Unix offsets and backward steps (SPEC §4.10 DST) arrive with M2-WP20, drawn from each
//! node's `Clock` stream, which v0 already reserves.

use netcore_proto::{Time, UnixMs};

/// The Unix time, in milliseconds, at virtual time 0: 2023-11-14T22:13:20Z, a whole second,
/// so a token issued at virtual 0 expires on a whole second as in TS's harness.
pub const UNIX_EPOCH_MS: u64 = 1_700_000_000_000;

/// The run's one virtual clock (v0): monotonic `Time` from 0, moved only by the run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualClock {
    now: Time,
}

impl VirtualClock {
    /// A clock at virtual 0.
    #[must_use]
    pub const fn new() -> Self {
        Self { now: Time::ZERO }
    }

    /// The current virtual time.
    #[must_use]
    pub const fn now(&self) -> Time {
        self.now
    }

    /// Moves the clock to `to`; a `to` at or before now leaves it where it is, because the
    /// run steps the earliest pending work, which is never in the past.
    pub fn advance_to(&mut self, to: Time) {
        if to > self.now {
            self.now = to;
        }
    }

    /// The server's Unix time at the current virtual time: [`UNIX_EPOCH_MS`] plus the
    /// virtual milliseconds, rounded down.
    #[must_use]
    pub const fn unix(&self) -> UnixMs {
        unix_at(self.now)
    }
}

/// The server's Unix time at virtual time `t` (see [`VirtualClock::unix`]). Exact for every
/// `t`: (2⁶⁴ − 1) ÷ 1000 + [`UNIX_EPOCH_MS`] < 2⁵⁵.
#[must_use]
pub const fn unix_at(t: Time) -> UnixMs {
    UnixMs::from_millis(UNIX_EPOCH_MS + t.as_micros() / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_time_is_the_epoch_plus_virtual_milliseconds() {
        let mut c = VirtualClock::new();
        assert_eq!(c.unix(), UnixMs::from_millis(UNIX_EPOCH_MS));
        c.advance_to(Time::from_micros(1_999));
        assert_eq!(c.unix(), UnixMs::from_millis(UNIX_EPOCH_MS + 1));
        c.advance_to(Time::from_micros(5));
        assert_eq!(
            c.now(),
            Time::from_micros(1_999),
            "the clock never moves back"
        );
        assert_eq!(
            unix_at(Time::from_micros(u64::MAX)),
            UnixMs::from_millis(UNIX_EPOCH_MS + u64::MAX / 1000)
        );
    }
}
