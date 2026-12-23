//! Server-side lag compensation (TS `LagCompensation`; SPEC §4.5; docs/m2/CONTRACTS.md C15v2).
//! A game records its hit-relevant state per tick, and evaluates an input against the state at
//! the input's view. Owned by M2-WP16.
//!
//! TS clamps at the read (erratum candidate M2WP5-LAGCOMP-CLAMP). The port's stored view already
//! carries the bound: [`ReplicationServerV2`](crate::server::v2::ReplicationServerV2) clamps it
//! before the game sees it, and counts the clamp. So a view out of bounds here is a history built
//! with another bound than its server's, typed, and never clamped a second time, in silence. Use
//! [`LagCompensation::for_server`], and no view the server hands a game is out of bounds.
//!
//! A game applies inputs before it steps, so at its current tick the history is one tick behind: a
//! view at the top of the bound, a future claim's clamp included, reads the newest state.

use netcore_sim::Tick;

use crate::history::TickRing;
use crate::server::ServerError;
use crate::server::v2::ServerConfigV2;

/// The two states bracketing a view, and how far between them it lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rewound<'a, T> {
    /// The state at the view's tick.
    pub from: &'a T,
    /// The state one tick later, or `from` when the history has none.
    pub to: &'a T,
    /// The view's fraction of a tick, in 1/256.
    pub alpha_256: u8,
}

/// A history of a game's states for rewinding, by tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagCompensation<T> {
    history: TickRing<T>,
    max_rewind_ticks: u32,
}

impl<T> LagCompensation<T> {
    /// A history of `history_ticks` (a power of two, at most 2¹⁶), which must hold the whole
    /// rewind and the tick being evaluated.
    ///
    /// # Errors
    /// [`ServerError::Config`] otherwise.
    pub fn new(history_ticks: u32, max_rewind_ticks: u32) -> Result<Self, ServerError> {
        if max_rewind_ticks >= history_ticks {
            return Err(ServerError::Config);
        }
        Ok(Self {
            history: TickRing::new(history_ticks).ok_or(ServerError::Config)?,
            max_rewind_ticks,
        })
    }

    /// A history for `config`'s server: its `maxRewindTicks`, so every view the server hands a game
    /// is within this history's bound.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn for_server(history_ticks: u32, config: &ServerConfigV2) -> Result<Self, ServerError> {
        Self::new(history_ticks, config.max_rewind_ticks())
    }

    /// Records `tick`'s state.
    ///
    /// # Errors
    /// [`ServerError::HistoryOrder`] when the slot holds a later tick.
    pub fn record(&mut self, tick: Tick, state: T) -> Result<(), ServerError> {
        self.history
            .set(tick, state)
            .map_err(|_| ServerError::HistoryOrder)
    }

    /// The states around `view_256` for an input applied at `current`.
    ///
    /// # Errors
    /// [`ServerError::ViewOutOfBounds`] for a view after `current`, or more than
    /// `maxRewindTicks` before it. [`ServerError::NoHistory`] when the history does not hold the
    /// view's tick: at a session's first tick it holds nothing yet, or just after a game starts
    /// recording. It means "no rewind", so a game evaluates against its present state; it is never a
    /// reason to fail the call.
    pub fn resolve(&self, current: Tick, view_256: u64) -> Result<Rewound<'_, T>, ServerError> {
        let top = u64::from(current.get()).wrapping_mul(256);
        let oldest = u64::from(current.get()).checked_sub(u64::from(self.max_rewind_ticks));
        let bottom = oldest.unwrap_or(0).wrapping_mul(256);
        if view_256 > top || view_256 < bottom {
            return Err(ServerError::ViewOutOfBounds);
        }
        let lower = u32::try_from(view_256 >> 8).map_err(|_| ServerError::ViewOutOfBounds)?;
        let lower = Tick::new(lower).map_err(|_| ServerError::ViewOutOfBounds)?;
        let Some(from) = self.history.get(lower) else {
            // A game applies inputs before it steps, so the current tick is not recorded when its
            // inputs resolve: the top of the bound reads the newest state, continuous with a view
            // just under it. Tick 0 has none.
            let newest = (view_256 == top)
                .then(|| current.get().checked_sub(1))
                .flatten()
                .and_then(|t| Tick::new(t).ok())
                .and_then(|t| self.history.get(t))
                .ok_or(ServerError::NoHistory)?;
            return Ok(Rewound {
                from: newest,
                to: newest,
                alpha_256: 0,
            });
        };
        let to = lower
            .next()
            .ok()
            .and_then(|t| self.history.get(t))
            .unwrap_or(from);
        Ok(Rewound {
            from,
            to,
            alpha_256: u8::try_from(view_256 & 0xFF).map_err(|_| ServerError::ViewOutOfBounds)?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code: a panic is a test failure")]

    use super::LagCompensation;
    use crate::server::ServerError;
    use netcore_sim::Tick;

    fn t(n: u32) -> Tick {
        Tick::new(n).unwrap()
    }

    #[test]
    fn it_refuses_a_history_that_cannot_hold_the_rewind() {
        assert_eq!(
            LagCompensation::<u8>::new(8, 8).unwrap_err(),
            ServerError::Config
        );
        assert_eq!(
            LagCompensation::<u8>::new(7, 2).unwrap_err(),
            ServerError::Config
        );
        assert!(LagCompensation::<u8>::new(8, 7).is_ok());
    }

    /// From a non-zero start, and at each exact boundary.
    #[test]
    fn it_resolves_a_view_between_two_states_and_refuses_one_out_of_bounds() {
        let start = 1_000_000_u32;
        let mut l = LagCompensation::new(16, 4).unwrap();
        for k in 0..=8 {
            l.record(t(start + k), start + k).unwrap();
        }
        let now = t(start + 8);
        let at = |tick: u32, frac: u64| u64::from(start + tick) * 256 + frac;
        let r = l.resolve(now, at(5, 128)).unwrap();
        assert_eq!(
            (*r.from, *r.to, r.alpha_256),
            (start + 5, start + 6, 128),
            "halfway from 5 to 6"
        );
        // The bounds, exactly: 4 ticks back is allowed, one 256th more is not.
        assert_eq!(*l.resolve(now, at(4, 0)).unwrap().from, start + 4);
        assert_eq!(
            l.resolve(now, at(4, 0) - 1).unwrap_err(),
            ServerError::ViewOutOfBounds
        );
        // The newest state has no later one, so it stands for both.
        let r = l.resolve(now, at(8, 0)).unwrap();
        assert_eq!((*r.from, *r.to), (start + 8, start + 8));
        assert_eq!(
            l.resolve(now, at(8, 0) + 1).unwrap_err(),
            ServerError::ViewOutOfBounds
        );
    }

    /// A game applies inputs before it steps, so the current tick is not recorded when its inputs
    /// resolve. A view clamped to the top (a future claim) reads the newest state, as a view just
    /// under it does; TS the same.
    #[test]
    fn a_view_at_the_unrecorded_current_tick_reads_the_newest_state() {
        let start = 1_000_u32;
        let mut l = LagCompensation::new(16, 4).unwrap();
        for k in 0..=3 {
            l.record(t(start + k), start + k).unwrap();
        }
        let now = t(start + 4);
        let top = u64::from(start + 4) * 256;
        let r = l.resolve(now, top).unwrap();
        assert_eq!((*r.from, *r.to, r.alpha_256), (start + 3, start + 3, 0));
        let r = l.resolve(now, top - 1).unwrap();
        assert_eq!(
            (*r.from, *r.to, r.alpha_256),
            (start + 3, start + 3, 255),
            "continuous"
        );
        l.record(now, start + 4).unwrap();
        let r = l.resolve(now, top).unwrap();
        assert_eq!(*r.from, start + 4, "the control: recorded, it is read");
        // Below the top a tick the history lacks is a gap, even with a newer state to hand.
        let mut h = LagCompensation::new(16, 4).unwrap();
        h.record(t(start + 3), start + 3).unwrap();
        assert_eq!(
            h.resolve(t(start + 4), u64::from(start + 1) * 256)
                .unwrap_err(),
            ServerError::NoHistory
        );
        // A gap below the top is still a gap.
        let mut g = LagCompensation::new(16, 4).unwrap();
        g.record(t(start), start).unwrap();
        assert_eq!(
            g.resolve(t(start + 2), u64::from(start + 2) * 256)
                .unwrap_err(),
            ServerError::NoHistory
        );
    }

    #[test]
    fn near_tick_zero_the_bound_is_zero_and_a_gap_is_typed() {
        let mut l = LagCompensation::new(16, 4).unwrap();
        l.record(t(2), 'c').unwrap();
        assert_eq!(*l.resolve(t(2), 512).unwrap().from, 'c');
        assert_eq!(l.resolve(t(2), 0).unwrap_err(), ServerError::NoHistory);
    }
}
