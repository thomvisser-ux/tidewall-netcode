//! A [`CoreV2`] driven by its scheduler: the reliability layer of one v2 connection.

use super::super::error::{ReceiveError, SendError};
use super::super::{DeliveryKind, FlushConfig, SchedulerStats};
use super::breaker::{Breaker, BreakerStats};
use super::core::{CoreStatsV2, CoreV2, PlanV2, ReceivedV2, RxCtx, RxOutcomeV2};
use super::scheduler::{FlushSchedulerV2, PollLimits, SchedulerV2};
use super::{ConfigV2, NewEndpointErrorV2, PollErrorV2, WriteErrorV2};
use crate::link::SharedMessage;
use crate::wire::v2::PATH_DATA_LEN;
use crate::{Counter, MsgId, SendBudget, Time, UnreliableTicket};

/// S11's and P.5's window: a feedback extension received more than once in 100 ms is counted.
const FEEDBACK_US: u64 = 100_000;

/// An endpoint's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatsV2 {
    /// The core's.
    pub core: CoreStatsV2,
    /// The scheduler's.
    pub scheduler: SchedulerStats,
    /// The breaker's.
    pub breaker: BreakerStats,
}

/// One v2 connection's reliability layer.
#[derive(Debug)]
pub struct EndpointV2<S = Breaker<FlushSchedulerV2>> {
    core: CoreV2,
    scheduler: S,
    last_ack_delay: Option<Time>,
    last_ecn: Option<Time>,
    plan: PlanV2,
}

impl EndpointV2 {
    /// The production endpoint: the flush scheduler, in its breaker.
    ///
    /// # Errors
    /// [`NewEndpointErrorV2`].
    pub fn new(
        config: ConfigV2,
        flush: FlushConfig,
        sent: Counter,
        remote: Counter,
        now: Time,
    ) -> Result<Self, NewEndpointErrorV2> {
        let core = CoreV2::new(config, sent, remote).map_err(NewEndpointErrorV2::Reserve)?;
        let inner = FlushSchedulerV2::new(flush, &core, now)?;
        let scheduler = Breaker::new(inner, &core, now);
        Ok(Self::with_scheduler(core, scheduler))
    }

    /// Whether the floor holds (C6v2): a pending State is paused, and resync's clocks suspended.
    #[must_use]
    pub const fn on_floor(&self) -> bool {
        self.scheduler.on_floor()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> StatsV2 {
        StatsV2 {
            core: self.core.stats(),
            scheduler: self.scheduler.stats(),
            breaker: self.scheduler.breaker_stats(),
        }
    }
}

impl<S: SchedulerV2> EndpointV2<S> {
    /// An endpoint from its parts.
    #[must_use]
    pub const fn with_scheduler(core: CoreV2, scheduler: S) -> Self {
        Self {
            core,
            scheduler,
            last_ack_delay: None,
            last_ecn: None,
            plan: PlanV2 {
                base: super::super::plan::PacketPlan::new(),
                ping: false,
                path_challenge: None,
                path_response: None,
                pad: false,
                ecn: None,
            },
        }
    }

    /// The core.
    #[must_use]
    pub const fn core(&self) -> &CoreV2 {
        &self.core
    }

    /// The core, for what the connection layer does between packets.
    pub const fn core_mut(&mut self) -> &mut CoreV2 {
        &mut self.core
    }

    /// The scheduler.
    #[must_use]
    pub const fn scheduler(&self) -> &S {
        &self.scheduler
    }

    /// The scheduler, for a test's deliberate defect.
    #[cfg(test)]
    pub(crate) const fn scheduler_mut(&mut self) -> &mut S {
        &mut self.scheduler
    }

    /// Queues a reliable message.
    ///
    /// # Errors
    /// [`SendError`].
    pub fn send_reliable(&mut self, msg: &[u8]) -> Result<MsgId, SendError> {
        self.core.send_reliable(msg)
    }

    /// Queues one reliable message, `prefix ‖ body`, whose body is held, not copied (C13).
    ///
    /// # Errors
    /// [`SendError`].
    pub fn send_shared(&mut self, prefix: &[u8], body: &SharedMessage) -> Result<MsgId, SendError> {
        self.core.send_shared(prefix, body)
    }

    /// Queues an unreliable message.
    ///
    /// # Errors
    /// [`SendError`].
    pub fn send_unreliable(&mut self, msg: &[u8]) -> Result<UnreliableTicket, SendError> {
        self.core.send_unreliable(msg)
    }

    /// Writes the next Data packet, if one is due.
    ///
    /// # Errors
    /// [`PollErrorV2`].
    pub fn poll_packet(
        &mut self,
        now: Time,
        budget: &mut SendBudget,
        limits: PollLimits,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2> {
        self.scheduler
            .poll_packet(&mut self.core, now, budget, limits, out)
    }

    /// When a poll can next write.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        self.scheduler.next_deadline(&self.core)
    }

    /// Whether the last poll held something back only because of `max_body` (S13).
    #[must_use]
    pub fn held_by_body_limit(&self) -> bool {
        self.scheduler.held_by_body_limit()
    }

    fn write_special(
        &mut self,
        now: Time,
        out: &mut [u8],
    ) -> Result<(Counter, usize), WriteErrorV2> {
        let written = self.core.write_packet(&self.plan, out);
        self.plan.reset();
        if written.is_ok() {
            self.scheduler.note_written(&self.core, now);
        }
        written
    }

    /// A padded path challenge, at the next counter (S12).
    ///
    /// # Errors
    /// [`WriteErrorV2`].
    pub fn write_path_challenge(
        &mut self,
        now: Time,
        data: [u8; PATH_DATA_LEN],
        out: &mut [u8],
    ) -> Result<(Counter, usize), WriteErrorV2> {
        self.plan.path_challenge = Some(data);
        self.plan.pad = true;
        self.write_special(now, out)
    }

    /// A padded path response, at the next counter (S12).
    ///
    /// # Errors
    /// [`WriteErrorV2`].
    pub fn write_path_response(
        &mut self,
        now: Time,
        data: [u8; PATH_DATA_LEN],
        out: &mut [u8],
    ) -> Result<(Counter, usize), WriteErrorV2> {
        self.plan.path_response = Some(data);
        self.plan.pad = true;
        self.write_special(now, out)
    }

    /// A padded ping: a client's first packet on a new path (H.9).
    ///
    /// # Errors
    /// [`WriteErrorV2`].
    pub fn write_padded_ping(
        &mut self,
        now: Time,
        out: &mut [u8],
    ) -> Result<(Counter, usize), WriteErrorV2> {
        self.plan.ping = true;
        self.plan.pad = true;
        self.write_special(now, out)
    }

    /// P.7 steps 10–14.
    ///
    /// # Errors
    /// [`ReceiveError::Undrained`]; nothing is read and nothing changes.
    pub fn receive(
        &mut self,
        plaintext: &[u8],
        ctx: RxCtx,
        now: Time,
    ) -> Result<ReceivedV2, ReceiveError> {
        let received = self.core.receive(plaintext, ctx)?;
        if received.outcome() == RxOutcomeV2::Accepted {
            // P.5: a feedback extension received more than once in 100 ms is applied and counted.
            if received.ack_delay.is_some() {
                if within_feedback(self.last_ack_delay, now) {
                    self.core.note_feedback_rate();
                }
                self.last_ack_delay = Some(now);
            }
            if received.ecn_applied {
                if within_feedback(self.last_ecn, now) {
                    self.core.note_feedback_rate();
                }
                self.last_ecn = Some(now);
            }
        }
        self.scheduler.on_receive(&self.core, now, &received);
        Ok(received)
    }

    /// The next delivery, borrowed until the next mutating call.
    pub fn poll_delivery(&mut self) -> Option<(DeliveryKind, &[u8])> {
        self.core.poll_delivery()
    }
}

fn within_feedback(last: Option<Time>, now: Time) -> bool {
    last.and_then(|l| now.micros_since(l).ok())
        .is_some_and(|d| d < FEEDBACK_US)
}
