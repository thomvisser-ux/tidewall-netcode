//! The scheduler seam and the flush scheduler (CONTRACTS.md C6 › Scheduler).
//!
//! A [`Scheduler`] decides which messages each packet carries and when; the
//! [`Core`] writes them. The seam is narrow: a scheduler reads the core's public queries,
//! hands it a [`PacketPlan`], and hears about each receive through
//! [`Scheduler::on_receive`]. Another scheduler (a congestion-controlled one in M6, the
//! circuit breaker in M2) plugs in by implementing the trait; nothing in the core changes.
//!
//! # The flush scheduler
//!
//! **Flushes.** Flush times lie on a grid `created + k × interval`. A flush starts at the
//! first `poll_packet` whose `now` reaches the next grid time: it drops, through
//! `drop_unreliable_through`, every unreliable message marked by the previous flush and
//! still unsent, then marks the highest ticket now queued (C6's flush rule). During the
//! flush instant (and, if the driver stopped early, until a poll finds nothing to send)
//! each poll writes one packet carrying queued unreliable messages, due retransmissions and
//! first transmissions. Between flushes a poll sends only when S7 requires it.
//!
//! **S7.** A keepalive is due 100 ms after the last send (at creation for the first, which
//! is the server's first Data packet within 100 ms). A received Data packet (ACCEPT or
//! IGNORE-AFTER-AUTH) makes an acknowledgement owed: it goes at the next flush (one empty
//! packet per flush at most, for receipts before the flush's first packet), and no
//! later than 100 ms after the `now` of the poll before the receipt, which is no later
//! than the receipt itself. The sixteenth received Data packet since the last send makes a
//! packet due at once. Any packet clears all three.
//!
//! **Empty packets.** An empty body is sent only when a keepalive is due (nothing sent in
//! the last 100 ms) or an acknowledgement is owed (a Data packet arrived since the last
//! send). In a half-open window of length L ≤ 100 ms, at most one empty packet can be a
//! keepalive or answer a receipt from before the window, and every other one answers a
//! distinct receipt inside it, which is C6's empty-packet rule.
//!
//! **RTT and RTO** (RFC 6298, in microseconds). The core reports the seqs a received
//! packet newly acknowledged; the newest of them with a recorded send time becomes the
//! pending sample, taken at the next poll as `now − sent`. Every packet carries a fresh
//! seq, so no sample is ambiguous (S9 (2)'s MUST, by construction). The first sample sets
//! SRTT = R and RTTVAR = R/2; later ones RTTVAR = ¾ RTTVAR + ¼ |SRTT − R| and
//! SRTT = ⅞ SRTT + ⅛ R. RTO = SRTT + max(1 ms, 4 RTTVAR), at least 200 ms and at most
//! 60 s. Samples come from every acknowledged packet, keepalives included, so while data
//! is exchanged they arrive several times per RTT (S9 (2)'s SHOULD).
//! - S9 (1): RTO starts at 1 s and only a sample lowers it, so with no sample no fragment
//!   is retransmitted sooner than 1 s after its first send.
//! - S9 (4): a *timeout* (below) doubles RTO (none above 60 s, and 60 s itself stays), and
//!   only a fresh sample clears the backoff, by recomputing RTO from SRTT and RTTVAR.
//!   Without a sample RTO never falls, and a fragment is resent no sooner than its last
//!   transmission plus the current RTO, so with no sample since a transmission the next
//!   one waits at least the RTO read after the call that made it (C6's lower bounds).
//! - Karn's rule, adapted: after a timeout, a sample counts only from a packet sent at or
//!   after it. The first acknowledgement through after an outage often names a packet sent
//!   before it, and `now − sent` then measures the outage, not the path: taking it would
//!   inflate RTO by the outage and delay the recovery it should speed.
//!
//! **Retransmission.** A sent, unreleased fragment is due once RTO has passed since its
//! last transmission. Loss is judged by that timer alone, never by how many packets were
//! sent later. The timeout collapse follows C6 (errata C-E3, C-E8):
//! - A due fragment is an isolated loss, retransmitted at the flush, lowest id first, only
//!   when a *fragment-carrying* packet sent after its last transmission has been
//!   acknowledged. Otherwise its retransmission is a *timeout*. Acknowledgements of packets
//!   that carried no fragment never count: a path that drops only large packets (a
//!   path-MTU black hole), or a peer that acknowledges only ack-only packets, must not make
//!   every loss look isolated.
//! - After a timeout the scheduler sends no fragment-carrying packet while one is in
//!   flight, and that packet, the probe, carries only the oldest due retransmission.
//!   With nothing due (a late acknowledgement of an earlier carrier released what a lost
//!   probe carried), the one packet allowed carries first transmissions instead, so its
//!   acknowledgement can still end the collapse (erratum C-E31).
//! - The collapse ends only when a fragment-carrying packet sent from the probe on is
//!   acknowledged. An RTT sample from any packet still updates RTO and clears the backoff,
//!   but never ends the collapse.
//!
//! An outage, or a path that passes only small packets, therefore costs one
//! fragment-carrying packet per RTO, not a window. (Acknowledgements only classify a loss
//! the RTO has already declared; they never declare one.)
//!
//! **In flight.** A packet that carries fragments is in flight until it is acknowledged or
//! declared lost, the current RTO plus a 100 ms grace after it was sent. At most 128
//! are in flight. That is independent of the core's send history: a packet older than the
//! history, whose acknowledgement RX2 lets the core skip, stays in flight until its loss
//! time.
//!
//! **Fairness.** When both are pending, fragment-carrying packets alternate between
//! retransmissions and first transmissions, so neither starves the other.
//!
//! **Determinism.** No entropy, no clock but the `now` it is given, and only ordered
//! iteration, so equal inputs give equal outputs.
//!
//! **Allocation.** Construction sizes every ring: the send-time ring (one entry per
//! send-history slot), the 1024-entry fragment ring and the 128-slot in-flight pool. Polls
//! and receives never allocate.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::error::PollError;
use super::normative::{Core, Received};
use super::packet::unreliable_wire_len;
use super::plan::PacketPlan;
use super::{FRAGMENT_WINDOW, MAX_BODY, SEALED_OVERHEAD};
use crate::{Disposition, MonotonicGuard, SendBudget, Time, TimeError, UnreliableTicket};

/// The initial RTO, before any sample (S9 (1); C6).
pub const INITIAL_RTO_US: u64 = 1_000_000;
/// The RTO ceiling (S9 (4): none below 60 s).
pub const MAX_RTO_US: u64 = 60_000_000;
/// The RTO floor once samples exist.
pub const MIN_RTO_US: u64 = 200_000;
/// The clock-granularity term of RFC 6298's RTO.
const GRANULARITY_US: u64 = 1_000;
/// S7's 100 ms.
pub const S7_INTERVAL_US: u64 = 100_000;
/// The grace after RTO before an unacknowledged packet is declared lost.
pub const LOSS_GRACE_US: u64 = 100_000;
/// The in-flight limit (C6: at most 128 packets).
pub const MAX_IN_FLIGHT: usize = 128;
/// S7: a packet goes out after at most this many received Data packets.
const S7_RECEIVED: u8 = 16;

/// A scheduler's counters (C6: its current RTO, its RTT-sample count and its timeout
/// count).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchedulerStats {
    /// The current RTO in microseconds; `None` for a scheduler with no timer.
    pub rto_us: Option<u64>,
    /// RTT samples taken since the connection began.
    pub rtt_samples: u64,
    /// Retransmission timeouts since the connection began.
    pub timeouts: u64,
    /// The smoothed RTT in microseconds, once a sample exists.
    pub srtt_us: Option<u64>,
    /// The RTT variation in microseconds (RFC 6298's RTTVAR), once a sample exists
    /// (docs/m2/CONTRACTS.md C13: additive, C6 requires only the three counters).
    pub rttvar_us: Option<u64>,
    /// Packets in flight as of the last poll.
    pub in_flight: usize,
}

/// The scheduler seam (C6). Implementation-defined: any scheduler that meets C6's
/// requirements may drive the core.
pub trait Scheduler {
    /// Chooses one packet's plan, has the core write it into `out`, and returns its length,
    /// or `Ok(None)` when nothing is due at `now`.
    ///
    /// # Errors
    /// [`PollError`]; an `Err` changes no state.
    fn poll_packet(
        &mut self,
        core: &mut Core,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError>;

    /// The earliest `now` at which `poll_packet` can return a packet if nothing is received
    /// or submitted before then, or `None` if never.
    fn next_deadline(&self, core: &Core) -> Option<Time>;

    /// Told of every receive, after the core processed it.
    fn on_receive(&mut self, core: &Core, received: &Received);

    /// The counters.
    fn stats(&self) -> SchedulerStats;
}

/// The flush scheduler's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlushConfig {
    interval_us: NonZeroU64,
}

impl FlushConfig {
    /// Flushes every `interval_us` microseconds.
    #[must_use]
    pub const fn new(interval_us: NonZeroU64) -> Self {
        Self { interval_us }
    }

    /// The flush interval in microseconds.
    #[must_use]
    pub const fn interval_us(&self) -> NonZeroU64 {
        self.interval_us
    }
}

/// A sent fragment's timing.
#[derive(Clone, Copy, Debug, Default)]
struct FragmentTiming {
    sent: bool,
    id: u32,
    last_tx: Time,
    /// The seq of the packet that last carried it.
    last_seq: u64,
}

/// A packet that carries fragments, while it is in flight.
#[derive(Clone, Copy, Debug, Default)]
struct InFlight {
    used: bool,
    seq: u64,
    sent_at: Time,
}

/// Which packets are still in flight at `now`: those sent after `now − (RTO + grace)`.
#[derive(Clone, Copy, Debug)]
struct LiveSince(Option<u64>);

impl LiveSince {
    fn at(now: Time, rto: u64) -> Result<Self, PollError> {
        let span = rto
            .checked_add(LOSS_GRACE_US)
            .ok_or(PollError::TimeOverflow)?;
        // Before `span` has elapsed since the epoch nothing can have been declared lost.
        Ok(Self(now.as_micros().checked_sub(span)))
    }

    fn live(self, p: &InFlight) -> bool {
        p.used && self.0.is_none_or(|cutoff| p.sent_at.as_micros() > cutoff)
    }
}

/// The scalar state, copied at the start of a poll and committed only on success.
#[derive(Clone, Copy, Debug)]
struct State {
    clock: MonotonicGuard,
    /// `last now + 100 ms`: the acknowledgement deadline for a receipt before the next poll.
    ack_by_if_received: Time,
    next_flush: Time,
    /// The `now` of the current flush instant.
    flush_at: Option<Time>,
    /// A flush the driver stopped before it was drained.
    flush_unfinished: bool,
    /// Whether the current flush has sent a packet (which carried the acknowledgement).
    flush_sent: bool,
    mark: Option<UnreliableTicket>,
    keepalive_at: Time,
    ack_deadline: Option<Time>,
    /// Data packets received since the last send, counted up to 16 ("16 or more").
    received: u8,
    /// The newest newly acknowledged seq with a send time, and that time.
    pending_sample: Option<(u64, Time)>,
    /// Karn's rule: after a timeout, only packets sent from this seq on give samples.
    sample_floor: u64,
    /// The newest seq of a fragment-carrying packet acknowledged so far (0 before any).
    /// Acknowledgements of packets that carried no fragment never move it (C-E8).
    newest_acked_fragments: u64,
    srtt: Option<u64>,
    rttvar: u64,
    rto: u64,
    samples: u64,
    timeouts: u64,
    /// While collapsed, the seq of the probe that began it: the collapse ends only when a
    /// fragment-carrying packet from that seq on is acknowledged (C-E8).
    collapse_from: Option<u64>,
    last_was_retransmission: bool,
    /// The lowest fragment id never sent.
    next_unsent: u64,
}

/// The production scheduler (module docs).
#[derive(Debug)]
pub struct FlushScheduler {
    interval: NonZeroU64,
    history: NonZeroU64,
    s: State,
    /// Send times by `seq mod history`, and whether the packet carried fragments.
    sent_at: Vec<SentRecord>,
    /// By `id mod 1024`.
    fragments: Vec<FragmentTiming>,
    in_flight: [InFlight; MAX_IN_FLIGHT],
    plan: PacketPlan,
    in_flight_at_last_poll: usize,
    /// A deliberate defect, for the positive controls of the scheduler tests.
    #[cfg(test)]
    pub(super) mutation: Mutation,
}

/// A deliberate scheduler defect (test only): each one must make a regression test fail.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mutation {
    /// The scheduler as shipped.
    None,
    /// No collapse: a timeout retransmits like an isolated loss.
    NoCollapse,
    /// Due retransmissions always go before first transmissions.
    RetransmissionsFirst,
    /// The pre-C-E8 behaviour: any acknowledgement classifies a loss as isolated, and any
    /// RTT sample ends the collapse.
    AnyAcknowledgement,
    /// The pre-fix collapse: with nothing due, no fragment-carrying packet at all.
    HoldWhenNothingDue,
}

/// One sent packet, for samples and for C-E8's fragment-carrying acknowledgements.
#[derive(Clone, Copy, Debug)]
struct SentRecord {
    seq: u64,
    at: Time,
    carried_fragments: bool,
}

/// What one poll decided to send.
struct Decision {
    timeout: bool,
    carried_retransmission: bool,
    newest_first_send: Option<u32>,
}

impl FlushScheduler {
    /// A scheduler for `core`, created at `now`: its first flush and its first keepalive
    /// are due at once.
    ///
    /// # Errors
    /// [`TimeError::Overflow`] when `now + 100 ms` overflows.
    pub fn new(config: FlushConfig, core: &Core, now: Time) -> Result<Self, TimeError> {
        let mut clock = MonotonicGuard::new();
        clock.advance(now)?;
        let len = core.config().send_history_len();
        Ok(Self {
            interval: config.interval_us,
            history: core.config().history_divisor(),
            s: State {
                clock,
                ack_by_if_received: now.checked_add_micros(S7_INTERVAL_US)?,
                next_flush: now,
                flush_at: None,
                flush_unfinished: false,
                flush_sent: false,
                mark: None,
                keepalive_at: now,
                ack_deadline: None,
                received: 0,
                pending_sample: None,
                sample_floor: 0,
                newest_acked_fragments: 0,
                srtt: None,
                rttvar: 0,
                rto: INITIAL_RTO_US,
                samples: 0,
                timeouts: 0,
                collapse_from: None,
                last_was_retransmission: false,
                next_unsent: core.lowest_unreleased(),
            },
            sent_at: alloc::vec![
                SentRecord {
                    seq: 0,
                    at: Time::ZERO,
                    carried_fragments: false,
                };
                len
            ],
            fragments: alloc::vec![FragmentTiming::default(); FRAGMENT_SLOTS],
            in_flight: [InFlight::default(); MAX_IN_FLIGHT],
            plan: PacketPlan::new(),
            in_flight_at_last_poll: 0,
            #[cfg(test)]
            mutation: Mutation::None,
        })
    }

    fn timing(&self, id: u32) -> Option<&FragmentTiming> {
        self.fragments
            .get(fragment_slot(id))
            .filter(|f| f.sent && f.id == id)
    }

    /// Whether a sent fragment is due for retransmission at `now` under `rto`.
    fn due(f: &FragmentTiming, rto: u64, now: Time) -> Result<bool, PollError> {
        Ok(f.last_tx.checked_add_micros(rto)? <= now)
    }

    /// Builds this poll's plan into `self.plan`.
    fn decide(
        &mut self,
        core: &Core,
        s: &State,
        now: Time,
        since: LiveSince,
        drop_through: Option<UnreliableTicket>,
    ) -> Result<Decision, PollError> {
        self.plan.clear();
        let mut decision = Decision {
            timeout: false,
            carried_retransmission: false,
            newest_first_send: None,
        };
        let mut room = MAX_BODY;
        // Unreliable messages first, oldest first, skipping those this flush drops.
        for queued in core.unreliable_queued() {
            let (ticket, len) = queued?;
            if drop_through.is_some_and(|d| ticket <= d) {
                continue;
            }
            let size = unreliable_wire_len(len).ok_or(PollError::InvalidPlan)?;
            let Some(left) = room.checked_sub(size) else {
                break;
            };
            self.plan.push_unreliable(ticket)?;
            room = left;
        }
        // Fragments.
        let live = self.in_flight.iter().filter(|p| since.live(p)).count();
        if live >= MAX_IN_FLIGHT {
            return Ok(decision);
        }
        let low = core.lowest_unreleased();
        let window_end = low
            .checked_add(FRAGMENT_WINDOW)
            .ok_or(PollError::InvalidPlan)?;
        let sent_end = s.next_unsent;
        // Is the path presumed dead: a due fragment, and no packet sent after its last
        // transmission acknowledged?
        let mut dead = false;
        let mut id = low;
        while id < sent_end {
            let id32 = u32::try_from(id).map_err(|_| PollError::InvalidPlan)?;
            if core.fragment(id32).is_some()
                && let Some(f) = self.timing(id32)
                && s.newest_acked_fragments <= f.last_seq
                && Self::due(f, s.rto, now)?
            {
                dead = true;
                break;
            }
            id = id.checked_add(1).ok_or(PollError::InvalidPlan)?;
        }
        let collapse = s.collapse_from.is_some() || dead;
        #[cfg(test)]
        let collapse = collapse && self.mutation != Mutation::NoCollapse;
        if collapse {
            // The collapse (C6, erratum C-E3): no fragment-carrying packet while one is in
            // flight, and the one sent carries the oldest due retransmission.
            if live > 0 {
                return Ok(decision);
            }
            if let Some((oldest, f)) = self.oldest_due(core, s, now, low, sent_end)? {
                let info = core.fragment(oldest).ok_or(PollError::InvalidPlan)?;
                if room.checked_sub(info.wire_len).is_some() {
                    decision.timeout = s.newest_acked_fragments <= f.last_seq;
                    decision.carried_retransmission = true;
                    self.plan.push_fragment(oldest)?;
                }
                return Ok(decision);
            }
            // Nothing is due: a late acknowledgement of an earlier carrier released what the
            // lost probe carried. Only a fragment-carrying packet's acknowledgement ends the
            // collapse, so the one packet allowed carries first transmissions (below, with
            // nothing due to retransmit); holding it back would hold the collapse forever.
            #[cfg(test)]
            if self.mutation == Mutation::HoldWhenNothingDue {
                return Ok(decision);
            }
        }
        let new_end = core.next_fragment_id().min(window_end);
        let new_available = sent_end < new_end;
        let retransmissions_first = !(s.last_was_retransmission && new_available);
        #[cfg(test)]
        let retransmissions_first =
            retransmissions_first || self.mutation == Mutation::RetransmissionsFirst;
        for pass in 0..2 {
            let retransmit = (pass == 0) == retransmissions_first;
            if retransmit {
                let mut id = low;
                while id < sent_end {
                    let id32 = u32::try_from(id).map_err(|_| PollError::InvalidPlan)?;
                    if let (Some(info), Some(f)) = (core.fragment(id32), self.timing(id32))
                        && Self::due(f, s.rto, now)?
                    {
                        let Some(left) = room.checked_sub(info.wire_len) else {
                            break;
                        };
                        self.plan.push_fragment(id32)?;
                        room = left;
                        decision.carried_retransmission = true;
                    }
                    id = id.checked_add(1).ok_or(PollError::InvalidPlan)?;
                }
            } else {
                let mut id = sent_end;
                while id < new_end {
                    let id32 = u32::try_from(id).map_err(|_| PollError::InvalidPlan)?;
                    let info = core.fragment(id32).ok_or(PollError::InvalidPlan)?;
                    let Some(left) = room.checked_sub(info.wire_len) else {
                        break;
                    };
                    self.plan.push_fragment(id32)?;
                    room = left;
                    decision.newest_first_send = Some(id32);
                    id = id.checked_add(1).ok_or(PollError::InvalidPlan)?;
                }
            }
            if self.plan.fragment_count() > 0 {
                // One kind per packet keeps the alternation exact.
                break;
            }
        }
        Ok(decision)
    }

    /// The lowest sent, unreleased fragment in `[low, end)` that is due at `now`.
    fn oldest_due(
        &self,
        core: &Core,
        s: &State,
        now: Time,
        low: u64,
        end: u64,
    ) -> Result<Option<(u32, FragmentTiming)>, PollError> {
        let mut id = low;
        while id < end {
            let id32 = u32::try_from(id).map_err(|_| PollError::InvalidPlan)?;
            if core.fragment(id32).is_some()
                && let Some(f) = self.timing(id32)
                && Self::due(f, s.rto, now)?
            {
                return Ok(Some((id32, *f)));
            }
            id = id.checked_add(1).ok_or(PollError::InvalidPlan)?;
        }
        Ok(None)
    }

    fn commit(
        &mut self,
        s: State,
        core: &mut Core,
        since: LiveSince,
        drop_through: Option<UnreliableTicket>,
    ) -> Result<(), PollError> {
        // The one fallible step first: an inconsistent unreliable queue (no input reaches
        // it) leaves the scheduler as it was, and the caller closes on `InvalidPlan`.
        if let Some(t) = drop_through {
            core.drop_unreliable_through(t)?;
        }
        self.s = s;
        // A loss declaration is final: a later, backed-off RTO never revives the packet.
        for p in &mut self.in_flight {
            if !since.live(p) {
                p.used = false;
            }
        }
        Ok(())
    }
}

/// The fragment-timing ring size: the fragment window.
const FRAGMENT_SLOTS: usize = 1024;

/// The ring slot of fragment `id`: below 1024, so the `as` conversion is exact.
const fn fragment_slot(id: u32) -> usize {
    (id & 0x3FF) as usize
}

/// The send-time ring slot of `seq`: `seq mod history`, below the history (at most 2¹⁵),
/// so the `as` conversion is exact.
fn history_slot(seq: u64, history: NonZeroU64) -> usize {
    (seq % history) as usize
}

/// RFC 6298's update for one sample `r` (module docs).
fn take_sample(s: &mut State, r: u64) -> Result<(), PollError> {
    let overflow = PollError::TimeOverflow;
    let (srtt, rttvar) = match s.srtt {
        None => (r, r / 2),
        Some(srtt) => {
            let rttvar = s
                .rttvar
                .checked_mul(3)
                .and_then(|x| x.checked_add(srtt.abs_diff(r)))
                .ok_or(overflow)?
                / 4;
            let srtt = srtt
                .checked_mul(7)
                .and_then(|x| x.checked_add(r))
                .ok_or(overflow)?
                / 8;
            (srtt, rttvar)
        }
    };
    let rto = srtt
        .checked_add(GRANULARITY_US.max(rttvar.checked_mul(4).ok_or(overflow)?))
        .ok_or(overflow)?;
    s.srtt = Some(srtt);
    s.rttvar = rttvar;
    s.rto = rto.clamp(MIN_RTO_US, MAX_RTO_US);
    s.samples = s.samples.checked_add(1).ok_or(overflow)?;
    // A sample clears the backoff (S9 (4)) but never the collapse (C-E8): a path that
    // delivers only small packets still gets one fragment-carrying packet per RTO.
    Ok(())
}

/// S9 (4)'s backoff: double, with no ceiling below 60 s; an RTO already at or above
/// 60 s stays.
fn backed_off(rto: u64) -> Result<u64, PollError> {
    if rto >= MAX_RTO_US {
        return Ok(rto);
    }
    Ok(rto
        .checked_mul(2)
        .ok_or(PollError::TimeOverflow)?
        .min(MAX_RTO_US))
}

impl Scheduler for FlushScheduler {
    fn poll_packet(
        &mut self,
        core: &mut Core,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        let mut s = self.s;
        s.clock.advance(now)?;
        s.ack_by_if_received = now.checked_add_micros(S7_INTERVAL_US)?;
        if let Some((_, sent)) = s.pending_sample.take() {
            take_sample(&mut s, now.micros_since(sent)?)?;
        }
        // Loss is judged once per poll, with the RTO as it stands before this poll sends.
        let since = LiveSince::at(now, s.rto)?;
        // A flush starts at the first poll that reaches the next grid time.
        let mut drop_through = None;
        if now >= s.next_flush {
            drop_through = s.mark;
            s.mark = core
                .highest_unreliable()?
                .filter(|h| s.mark.is_none_or(|m| *h > m));
            let behind = now.micros_since(s.next_flush)?;
            let steps = (behind / self.interval)
                .checked_add(1)
                .ok_or(PollError::TimeOverflow)?;
            let advance = steps
                .checked_mul(self.interval.get())
                .ok_or(PollError::TimeOverflow)?;
            s.next_flush = s.next_flush.checked_add_micros(advance)?;
            s.flush_at = Some(now);
            s.flush_unfinished = false;
            s.flush_sent = false;
        }
        let in_flush = s.flush_at == Some(now) || s.flush_unfinished;
        let s7_due = now >= s.keepalive_at
            || s.received >= S7_RECEIVED
            || s.ack_deadline.is_some_and(|t| now >= t);
        if !in_flush && !s7_due {
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        let decision = self.decide(core, &s, now, since, drop_through)?;
        // An owed acknowledgement rides the flush's first packet; receipts after it wait for
        // S7's own triggers or the next flush.
        let must_send = s7_due || (in_flush && !s.flush_sent && s.ack_deadline.is_some());
        if self.plan.is_empty() && !must_send {
            s.flush_unfinished = false;
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        let len = core.plan_len(&self.plan)?;
        let mut charged = *budget;
        let datagram = u64::try_from(len)
            .ok()
            .and_then(|l| l.checked_add(SEALED_OVERHEAD))
            .ok_or(PollError::InvalidPlan)?;
        if charged.charge(datagram).is_err() {
            // The caller's allowance binds: the flush resumes at a later poll.
            s.flush_unfinished = in_flush;
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        // Everything that can fail is computed before the write.
        if decision.timeout {
            s.rto = backed_off(s.rto)?;
            s.timeouts = s.timeouts.checked_add(1).ok_or(PollError::TimeOverflow)?;
            // This packet, the probe, is the first sent since the timeout.
            let probe = core.sent().checked_add(1).ok_or(PollError::SendLimit)?;
            s.collapse_from = Some(probe);
            s.sample_floor = probe;
        }
        let keepalive_at = now.checked_add_micros(S7_INTERVAL_US)?;
        let next_unsent = match decision.newest_first_send {
            Some(id) => u64::from(id).checked_add(1).ok_or(PollError::InvalidPlan)?,
            None => s.next_unsent,
        };
        let carries_fragments = self.plan.fragment_count() > 0;
        let pool_slot = if carries_fragments {
            Some(
                self.in_flight
                    .iter()
                    .position(|p| !since.live(p))
                    .ok_or(PollError::InvalidPlan)?,
            )
        } else {
            None
        };

        let (seq, written) = core.write_packet(&self.plan, out)?;

        // Commit.
        *budget = charged;
        s.keepalive_at = keepalive_at;
        s.ack_deadline = None;
        s.received = 0;
        s.next_unsent = next_unsent;
        s.flush_unfinished = in_flush;
        s.flush_sent |= in_flush;
        if carries_fragments {
            s.last_was_retransmission = decision.carried_retransmission;
        }
        self.commit(s, core, since, drop_through)?;
        if let Some(entry) = self.sent_at.get_mut(history_slot(seq.get(), self.history)) {
            *entry = SentRecord {
                seq: seq.get(),
                at: now,
                carried_fragments: carries_fragments,
            };
        }
        for id in self.plan.fragments() {
            if let Some(f) = self.fragments.get_mut(fragment_slot(id)) {
                *f = FragmentTiming {
                    sent: true,
                    id,
                    last_tx: now,
                    last_seq: seq.get(),
                };
            }
        }
        if let Some(p) = pool_slot.and_then(|i| self.in_flight.get_mut(i)) {
            *p = InFlight {
                used: true,
                seq: seq.get(),
                sent_at: now,
            };
        }
        self.in_flight_at_last_poll = self.in_flight.iter().filter(|p| since.live(p)).count();
        Ok(Some(written))
    }

    fn next_deadline(&self, core: &Core) -> Option<Time> {
        let s = &self.s;
        let mut d = s.keepalive_at;
        if let Some(t) = s.ack_deadline {
            d = d.min(t);
        }
        if let Some(last) = s.clock.last()
            && (s.received >= S7_RECEIVED || s.flush_unfinished)
        {
            d = d.min(last);
        }
        if s.ack_deadline.is_some() || core.has_unreliable_queued() || core.has_reliable_pending() {
            d = d.min(s.next_flush);
        }
        Some(d)
    }

    fn on_receive(&mut self, _core: &Core, received: &Received) {
        if matches!(
            received.disposition(),
            Disposition::Accept | Disposition::IgnoreAfterAuth
        ) {
            if self.s.received < S7_RECEIVED {
                self.s.received = self.s.received.wrapping_add(1);
            }
            if self.s.ack_deadline.is_none() {
                self.s.ack_deadline = Some(self.s.ack_by_if_received);
            }
        }
        for seq in received.acknowledged() {
            let seq = seq.get();
            for p in &mut self.in_flight {
                if p.used && p.seq == seq {
                    p.used = false;
                }
            }
            let Some(&record) = self
                .sent_at
                .get(history_slot(seq, self.history))
                .filter(|r| r.seq == seq)
            else {
                continue;
            };
            #[cfg(test)]
            let record = SentRecord {
                carried_fragments: record.carried_fragments
                    || self.mutation == Mutation::AnyAcknowledgement,
                ..record
            };
            if record.carried_fragments {
                self.s.newest_acked_fragments = self.s.newest_acked_fragments.max(seq);
                if self.s.collapse_from.is_some_and(|from| seq >= from) {
                    self.s.collapse_from = None;
                }
            }
            if seq >= self.s.sample_floor && self.s.pending_sample.is_none_or(|(p, _)| seq > p) {
                self.s.pending_sample = Some((seq, record.at));
            }
        }
    }

    fn stats(&self) -> SchedulerStats {
        SchedulerStats {
            rto_us: Some(self.s.rto),
            rtt_samples: self.s.samples,
            timeouts: self.s.timeouts,
            srtt_us: self.s.srtt,
            // RTTVAR is set by the same sample that sets SRTT (take_sample), so it exists
            // exactly when SRTT does.
            rttvar_us: self.s.srtt.map(|_| self.s.rttvar),
            in_flight: self.in_flight_at_last_poll,
        }
    }
}

/// The null scheduler (C6; test only): it never writes a Data packet, so the send count
/// stays 0. It exists for connection traces under the C7 reference policy, where it
/// suspends S7, and is never a production scheduler.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct NullScheduler;

#[cfg(any(test, feature = "test-hooks"))]
impl Scheduler for NullScheduler {
    fn poll_packet(
        &mut self,
        _core: &mut Core,
        _now: Time,
        _budget: &mut SendBudget,
        _out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        Ok(None)
    }

    fn next_deadline(&self, _core: &Core) -> Option<Time> {
        None
    }

    fn on_receive(&mut self, _core: &Core, _received: &Received) {}

    fn stats(&self) -> SchedulerStats {
        SchedulerStats::default()
    }
}
