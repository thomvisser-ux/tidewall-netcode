//! A driver cadence for any model (M2-WP5): [`Paced`] runs its model's `update` on a fixed
//! grid of virtual time, whatever deadline the model itself reports, so a session is driven
//! the way a game loop drives it: once per tick (PLAN §2.1 › Rates, "each driver flushes
//! once per tick"), or on the TS harness's 5 ms step.
//!
//! The grid is `first`, `first + period`, …; after an update at `now` the next deadline is
//! the first grid point after `now`. Everything else (`join`, `leave`, `receive`, a client's
//! `connected` and `closed`) passes straight through.

use core::num::NonZeroU64;

use netcore_base::rng::Xoshiro128ss;
use netcore_proto::conn::CloseReason;
use netcore_proto::{ConnId, Time};

use crate::DstError;
use crate::node::{ClientLink, ClientModel, ServerLink, ServerModel, Verdict};

/// A model driven on a fixed grid (module docs).
#[derive(Debug)]
pub struct Paced<M> {
    /// The model.
    pub model: M,
    first: Time,
    period: NonZeroU64,
    next: Time,
}

impl<M> Paced<M> {
    /// `model`, updated at `first` and then every `period` µs.
    #[must_use]
    pub const fn new(model: M, first: Time, period: NonZeroU64) -> Self {
        Self {
            model,
            first,
            period,
            next: first,
        }
    }

    /// The grid's period, µs.
    #[must_use]
    pub const fn period(&self) -> NonZeroU64 {
        self.period
    }

    /// The first grid point after `now`.
    fn advance(&mut self, now: Time) -> Result<(), DstError> {
        let p = self.period.get();
        let k = match now.as_micros().checked_sub(self.first.as_micros()) {
            // `p` is non-zero, so the division is defined.
            Some(since) => (since / p).checked_add(1).ok_or(DstError::TimeOverflow)?,
            None => 0,
        };
        self.next = k
            .checked_mul(p)
            .and_then(|d| self.first.checked_add_micros(d).ok())
            .ok_or(DstError::TimeOverflow)?;
        Ok(())
    }
}

impl<M: ServerModel> ServerModel for Paced<M> {
    fn join(
        &mut self,
        now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        self.model.join(now, peer, link)
    }

    fn leave(&mut self, peer: ConnId) -> Result<(), DstError> {
        self.model.leave(peer)
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError> {
        self.model.receive(now, peer, msg)
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ServerLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        self.model.update(now, link, driver)?;
        self.advance(now)
    }

    fn next_deadline(&self) -> Option<Time> {
        Some(self.next)
    }
}

impl<M: ClientModel> ClientModel for Paced<M> {
    fn connected(&mut self, now: Time) {
        self.model.connected(now);
    }

    fn closed(&mut self, reason: CloseReason) {
        self.model.closed(reason);
    }

    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError> {
        self.model.receive(now, msg)
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ClientLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        self.model.update(now, link, driver)?;
        self.advance(now)
    }

    fn next_deadline(&self) -> Option<Time> {
        Some(self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_deadline_is_the_first_grid_point_after_now() {
        let mut p = Paced::new((), Time::from_micros(5), NonZeroU64::new(10).unwrap());
        assert_eq!(p.next, Time::from_micros(5));
        for (now, next) in [(0, 5), (4, 5), (5, 15), (14, 15), (15, 25), (40, 45)] {
            p.advance(Time::from_micros(now)).unwrap();
            assert_eq!(p.next, Time::from_micros(next), "after {now}");
        }
        let mut q = Paced::new(
            (),
            Time::from_micros(u64::MAX - 1),
            NonZeroU64::new(10).unwrap(),
        );
        assert_eq!(
            q.advance(Time::from_micros(u64::MAX - 1)),
            Err(DstError::TimeOverflow)
        );
    }
}
