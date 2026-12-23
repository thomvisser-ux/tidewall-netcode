//! An endpoint: one core and the scheduler that drives it.

use core::num::NonZeroU64;

use super::Config;
use super::error::{NewEndpointError, PollError, ReceiveError, SendError};
use super::normative::{Core, CoreStats, Delivery, Received};
use super::scheduler::{FlushConfig, FlushScheduler, Scheduler, SchedulerStats};
use crate::{MsgId, SendBudget, Time, UnreliableTicket};

/// Both halves' counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// The core's.
    pub core: CoreStats,
    /// The scheduler's: RTO, RTT-sample count and timeout count among them.
    pub scheduler: SchedulerStats,
}

/// A reliable endpoint: the normative [`Core`] plus a [`Scheduler`].
#[derive(Debug)]
pub struct Endpoint<S = FlushScheduler> {
    core: Core,
    scheduler: S,
}

impl Endpoint<FlushScheduler> {
    /// A new connection's endpoint with the flush scheduler, created at `now`.
    ///
    /// # Errors
    /// [`NewEndpointError::Reserve`] when the core's reservation is refused, or
    /// [`NewEndpointError::Time`] when `now + 100 ms` overflows.
    pub fn new(
        config: Config,
        flush_interval_us: NonZeroU64,
        now: Time,
    ) -> Result<Self, NewEndpointError> {
        let core = Core::new(config)?;
        let scheduler = FlushScheduler::new(FlushConfig::new(flush_interval_us), &core, now)?;
        Ok(Self { core, scheduler })
    }
}

impl<S: Scheduler> Endpoint<S> {
    /// An endpoint from parts.
    #[must_use]
    pub const fn with_scheduler(core: Core, scheduler: S) -> Self {
        Self { core, scheduler }
    }

    /// The core.
    #[must_use]
    pub const fn core(&self) -> &Core {
        &self.core
    }

    /// The bytes the core reserves, in all (test only).
    #[cfg(test)]
    pub(crate) fn reserved_bytes_for_test(&self) -> usize {
        self.core.reserved_bytes().iter().map(|p| p.1).sum()
    }

    /// The core, mutably (test only).
    #[cfg(test)]
    pub(crate) const fn core_mut_for_test(&mut self) -> &mut Core {
        &mut self.core
    }

    /// The scheduler.
    #[must_use]
    pub const fn scheduler(&self) -> &S {
        &self.scheduler
    }

    /// [`Core::send_unreliable`].
    ///
    /// # Errors
    /// As [`Core::send_unreliable`].
    pub fn send_unreliable(&mut self, msg: &[u8]) -> Result<UnreliableTicket, SendError> {
        self.core.send_unreliable(msg)
    }

    /// [`Core::send_reliable`].
    ///
    /// # Errors
    /// As [`Core::send_reliable`].
    pub fn send_reliable(&mut self, msg: &[u8]) -> Result<MsgId, SendError> {
        self.core.send_reliable(msg)
    }

    /// [`Core::drop_unreliable_through`].
    ///
    /// # Errors
    /// As [`Core::drop_unreliable_through`].
    pub fn drop_unreliable_through(
        &mut self,
        ticket: UnreliableTicket,
    ) -> Result<u64, super::error::WriteError> {
        self.core.drop_unreliable_through(ticket)
    }

    /// [`Core::receive`], then tells the scheduler.
    ///
    /// # Errors
    /// As [`Core::receive`]; the scheduler is not told of a refused receive.
    pub fn receive(&mut self, plaintext: &[u8]) -> Result<Received, ReceiveError> {
        let received = self.core.receive(plaintext)?;
        self.scheduler.on_receive(&self.core, &received);
        Ok(received)
    }

    /// [`Core::has_pending_delivery`].
    #[must_use]
    pub fn has_pending_delivery(&self) -> bool {
        self.core.has_pending_delivery()
    }

    /// [`Core::poll_delivery`]. Drain it (until `None`) after each `receive`: the next
    /// `receive` is refused until it is drained.
    pub fn poll_delivery(&mut self) -> Option<Delivery<'_>> {
        self.core.poll_delivery()
    }

    /// [`Scheduler::poll_packet`].
    ///
    /// # Errors
    /// As [`Scheduler::poll_packet`]; an `Err` changes no state.
    pub fn poll_packet(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        self.scheduler.poll_packet(&mut self.core, now, budget, out)
    }

    /// [`Scheduler::next_deadline`].
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        self.scheduler.next_deadline(&self.core)
    }

    /// Both halves' counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        Stats {
            core: self.core.stats(),
            scheduler: self.scheduler.stats(),
        }
    }
}
