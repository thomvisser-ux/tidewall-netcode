//! The v2 scheduler seam and the production scheduler (C6v2). The choices are v1's flush scheduler
//! (`reliable::scheduler`, whose module docs give the RTO and how it meets S9): loss, timeouts, the
//! collapse, the flush grid. What changes is S7 (P.6): only ack-eliciting packets make an
//! acknowledgement owed, an endpoint with nothing to send pings every 100 ms, and a received ping
//! alone never starts a flush acknowledgement, so two idle peers send 10 packets a second each way.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::super::queues::FragmentInfo;
use super::super::{
    FlushConfig, INITIAL_RTO_US, LOSS_GRACE_US, MAX_BODY, MAX_IN_FLIGHT, MAX_RTO_US, MIN_RTO_US,
    S7_INTERVAL_US, SchedulerStats, reserve_filled,
};
use super::core::{CoreV2, PlanV2, ReceivedV2, RxOutcomeV2};
use super::{NewEndpointErrorV2, PollErrorV2, SEALED_OVERHEAD_V2};
use crate::wire::v2::{ecn_size, unreliable_size};
use crate::{MonotonicGuard, SendBudget, Time, UnreliableTicket};

/// RFC 6298's clock granularity.
const GRANULARITY_US: u64 = 1_000;
/// S7: no later than after this many ack-eliciting packets.
const S7_RECEIVED: u8 = 16;
const FRAGMENT_SLOTS: usize = 1024;

/// What the connection layer and the breaker limit a poll by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollLimits {
    /// The largest body this poll may write (H.9's path caps).
    pub max_body: Option<usize>,
    /// The chunk bytes of reliable fragments this poll may send (C6v2's `ReliableAllowance`). A
    /// fragment held back by it is not a loss, and the timers run from its actual send.
    pub allowance: Option<u64>,
    /// The floor (M2-E8): no fragment has its first send; retransmissions continue.
    pub hold_first: bool,
    /// An off-cadence packet S7 forces on the floor (M2-E8): acknowledgements or a ping, and no
    /// flush starts.
    pub ack_only: bool,
    /// The floor's scheduled packet (C6v2: "its newest snapshot"): the newest unreliable messages
    /// that fit go, oldest of them first, and the ones before them are discarded and counted.
    pub newest_only: bool,
}

/// The seam (C6v2): a scheduler owns the clocks, and has the core write each packet.
pub trait SchedulerV2 {
    /// Chooses one packet's plan, has the core write it into `out`, and returns its length.
    ///
    /// # Errors
    /// [`PollErrorV2`]; an `Err` changes no state.
    fn poll_packet(
        &mut self,
        core: &mut CoreV2,
        now: Time,
        budget: &mut SendBudget,
        limits: PollLimits,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2>;

    /// The earliest `now` at which `poll_packet` can return a packet, absent receipts.
    fn next_deadline(&self, core: &CoreV2) -> Option<Time>;

    /// Told of every receive, after the core processed it.
    fn on_receive(&mut self, core: &CoreV2, now: Time, received: &ReceivedV2);

    /// A packet the connection layer wrote (a path frame, a padded ping).
    fn note_written(&mut self, core: &CoreV2, now: Time);

    /// When S7 next owes a packet, absent receipts.
    fn s7_deadline(&self) -> Option<Time>;

    /// Whether the last poll held something back only because of `max_body` (S13: counted).
    fn held_by_body_limit(&self) -> bool;

    /// The counters.
    fn stats(&self) -> SchedulerStats;

    /// The breaker's floor begins a hold (C6v2): its first floor packet is a due retransmission's
    /// turn. Each trip calls it, a re-trip within one interval's judging included.
    fn floor_entered(&mut self) {}
}

#[derive(Clone, Copy, Debug, Default)]
struct FragmentTiming {
    sent: bool,
    id: u32,
    last_tx: Time,
    last_seq: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct InFlight {
    used: bool,
    seq: u64,
    sent_at: Time,
}

#[derive(Clone, Copy, Debug)]
struct LiveSince(Option<u64>);

impl LiveSince {
    fn at(now: Time, rto: u64) -> Result<Self, PollErrorV2> {
        let span = rto
            .checked_add(LOSS_GRACE_US)
            .ok_or(PollErrorV2::TimeOverflow)?;
        Ok(Self(now.as_micros().checked_sub(span)))
    }

    fn live(self, p: &InFlight) -> bool {
        p.used && self.0.is_none_or(|cutoff| p.sent_at.as_micros() > cutoff)
    }
}

#[derive(Clone, Copy, Debug)]
struct State {
    clock: MonotonicGuard,
    next_flush: Time,
    flush_at: Option<Time>,
    flush_unfinished: bool,
    flush_sent: bool,
    mark: Option<UnreliableTicket>,
    /// When S7's ping is next due.
    keepalive_at: Time,
    /// `first ack-eliciting receipt + 100 ms`.
    ack_deadline: Option<Time>,
    /// Ack-eliciting packets received since the last send, up to 16.
    received: u8,
    /// A kind 0, 1 or 2 packet is unanswered: the next flush's first packet carries the ack.
    data_ack_owed: bool,
    /// The newest newly acknowledged ack-eliciting packet, and its round trip.
    pending_sample: Option<(u64, u64)>,
    sample_floor: u64,
    newest_acked_fragments: u64,
    srtt: Option<u64>,
    rttvar: u64,
    rto: u64,
    samples: u64,
    timeouts: u64,
    collapse_from: Option<u64>,
    last_was_retransmission: bool,
    /// On the floor: the next packet goes to a due retransmission, if one can go (C6v2). Each hold
    /// begins with it the retransmission's ([`SchedulerV2::floor_entered`]).
    floor_retransmission_turn: bool,
    next_unsent: u64,
    /// When the ECN counts were last sent (S11: at most one packet per 100 ms).
    next_ecn: Time,
}

#[derive(Clone, Copy, Debug)]
struct SentRecord {
    seq: u64,
    at: Time,
    carried_fragments: bool,
    ack_eliciting: bool,
}

struct Decision {
    timeout: bool,
    carried_retransmission: bool,
    newest_first_send: Option<u32>,
    held_by_body: bool,
    /// The floor's newest-only plan passed over the messages through this one.
    floor_discard_through: Option<UnreliableTicket>,
}

/// A deliberate defect, for the positive controls (test only).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mutation {
    None,
    /// A backoff that triples.
    BackoffThree,
    /// A received ping makes the next flush answer it.
    PingOwesFlushAck,
}

/// The production scheduler.
#[derive(Debug)]
pub struct FlushSchedulerV2 {
    interval: NonZeroU64,
    history: NonZeroU64,
    send_window: u64,
    s: State,
    sent_at: Vec<SentRecord>,
    fragments: Vec<FragmentTiming>,
    in_flight: [InFlight; MAX_IN_FLIGHT],
    plan: PlanV2,
    in_flight_at_last_poll: usize,
    held_by_body: bool,
    #[cfg(test)]
    pub(super) mutation: Mutation,
}

fn take_sample(s: &mut State, r: u64) -> Result<(), PollErrorV2> {
    let overflow = PollErrorV2::TimeOverflow;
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
    Ok(())
}

/// S9 (4)'s backoff: exactly 2 (X7), with no ceiling below 60 s.
fn backed_off(rto: u64, factor: u64) -> Result<u64, PollErrorV2> {
    if rto >= MAX_RTO_US {
        return Ok(rto);
    }
    Ok(rto
        .checked_mul(factor)
        .ok_or(PollErrorV2::TimeOverflow)?
        .min(MAX_RTO_US))
}

const fn fragment_slot(id: u32) -> usize {
    (id & 0x3FF) as usize
}

fn history_slot(seq: u64, history: NonZeroU64) -> usize {
    usize::try_from(seq % history).unwrap_or(usize::MAX)
}

/// The room a fragment takes from `room` and `allowance`, or `None` when it does not fit.
fn fits(info: FragmentInfo, room: usize, allowance: Option<u64>) -> Option<(usize, Option<u64>)> {
    let left = room.checked_sub(info.wire_len)?;
    let chunk = u64::try_from(info.len).ok()?;
    let a = match allowance {
        Some(a) => Some(a.checked_sub(chunk)?),
        None => None,
    };
    Some((left, a))
}

impl FlushSchedulerV2 {
    /// Test only: whether the next floor packet is the retransmission's turn.
    #[cfg(test)]
    pub(super) const fn floor_turn_for_test(&self) -> bool {
        self.s.floor_retransmission_turn
    }

    /// Test only: the turn as a hold could have ended on it.
    #[cfg(test)]
    pub(super) const fn set_floor_turn_for_test(&mut self, turn: bool) {
        self.s.floor_retransmission_turn = turn;
    }

    /// Test only: `n` packets in flight, sent at `at`, and the rest of the ring free.
    #[cfg(test)]
    pub(super) fn hold_in_flight_for_test(&mut self, n: usize, at: Time) {
        for (i, p) in self.in_flight.iter_mut().enumerate() {
            *p = InFlight {
                used: i < n,
                seq: u64::MAX.wrapping_sub(i as u64),
                sent_at: at,
            };
        }
    }

    /// A scheduler for `core`, created at `now`: its first flush and its first ping are due at
    /// once, which is H.6 step 5's first Data within 100 ms.
    ///
    /// # Errors
    /// [`NewEndpointErrorV2`]: a refused reservation, or the backward time a fresh guard never returns.
    pub fn new(config: FlushConfig, core: &CoreV2, now: Time) -> Result<Self, NewEndpointErrorV2> {
        let mut clock = MonotonicGuard::new();
        clock.advance(now).map_err(NewEndpointErrorV2::Time)?;
        let base = core.config().base();
        Ok(Self {
            interval: config.interval_us(),
            history: base.history_divisor(),
            send_window: core.config().send_window(),
            s: State {
                clock,
                next_flush: now,
                flush_at: None,
                flush_unfinished: false,
                flush_sent: false,
                mark: None,
                keepalive_at: now,
                ack_deadline: None,
                received: 0,
                data_ack_owed: false,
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
                floor_retransmission_turn: true,
                next_unsent: core.lowest_unreleased(),
                next_ecn: now,
            },
            sent_at: reserve_filled(
                base.send_history_len(),
                SentRecord {
                    seq: 0,
                    at: Time::ZERO,
                    carried_fragments: false,
                    ack_eliciting: false,
                },
            )
            .map_err(NewEndpointErrorV2::Reserve)?,
            fragments: reserve_filled(FRAGMENT_SLOTS, FragmentTiming::default())
                .map_err(NewEndpointErrorV2::Reserve)?,
            in_flight: [InFlight::default(); MAX_IN_FLIGHT],
            plan: PlanV2::default(),
            in_flight_at_last_poll: 0,
            held_by_body: false,
            #[cfg(test)]
            mutation: Mutation::None,
        })
    }

    /// The heap bytes a scheduler of `core_config` reserves.
    #[must_use]
    pub fn reservation(config: &super::ConfigV2) -> u64 {
        use core::mem::size_of;
        let history = config.base().send_history_len();
        (history.wrapping_mul(size_of::<SentRecord>()) as u64)
            .wrapping_add(FRAGMENT_SLOTS.wrapping_mul(size_of::<FragmentTiming>()) as u64)
    }

    fn timing(&self, id: u32) -> Option<&FragmentTiming> {
        self.fragments
            .get(fragment_slot(id))
            .filter(|f| f.sent && f.id == id)
    }

    fn due(f: &FragmentTiming, rto: u64, now: Time) -> Result<bool, PollErrorV2> {
        Ok(f.last_tx.checked_add_micros(rto)? <= now)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one caller; the poll's inputs, computed before anything commits"
    )]
    fn decide(
        &mut self,
        core: &CoreV2,
        s: &State,
        now: Time,
        since: LiveSince,
        drop_through: Option<UnreliableTicket>,
        mut room: usize,
        limits: PollLimits,
    ) -> Result<Decision, PollErrorV2> {
        let limited = limits.max_body.is_some_and(|m| m < MAX_BODY);
        let mut allowance = limits.allowance;
        let mut d = Decision {
            timeout: false,
            carried_retransmission: false,
            newest_first_send: None,
            held_by_body: false,
            floor_discard_through: None,
        };
        // C6v2, M2-E8: retransmissions continue at the floor's rate. Unreliable messages take a packet's
        // room first, and a floor packet is the only one with room, so a due retransmission that can go
        // takes every other floor packet; the unreliable messages wait for the next.
        let retransmission_turn = limits.newest_only
            && s.floor_retransmission_turn
            && self.retransmission_can_go(core, s, now, since, room, allowance)?;
        // On the floor only the newest that fit go: the eligible bytes past `room` are those of the
        // messages to pass over. No list: this path allocates nothing.
        let mut over = 0_usize;
        if limits.newest_only && !retransmission_turn {
            let mut total = 0_usize;
            for queued in core.unreliable_queued() {
                let (ticket, len) = queued?;
                if drop_through.is_none_or(|t| ticket > t) {
                    let size = unreliable_size(len).ok_or(PollErrorV2::InvalidPlan)?;
                    total = total.checked_add(size).ok_or(PollErrorV2::InvalidPlan)?;
                }
            }
            over = total.saturating_sub(room);
        }
        let mut passed_over = None;
        let mut newest = None;
        for queued in core.unreliable_queued() {
            if retransmission_turn {
                break;
            }
            let (ticket, len) = queued?;
            if drop_through.is_some_and(|t| ticket <= t) {
                continue;
            }
            newest = Some(ticket);
            let size = unreliable_size(len).ok_or(PollErrorV2::InvalidPlan)?;
            if over > 0 {
                over = over.saturating_sub(size);
                passed_over = Some(ticket);
                continue;
            }
            let Some(left) = room.checked_sub(size) else {
                d.held_by_body = limited;
                break;
            };
            self.plan.base.push_unreliable(ticket).map_err(map_plan)?;
            room = left;
        }
        // The newest alone did not fit a path's cap: it waits, and nothing is passed over for it.
        d.floor_discard_through = passed_over.filter(|p| Some(*p) != newest);
        d.held_by_body |= limited && passed_over.is_some() && passed_over == newest;
        let live = self.in_flight.iter().filter(|p| since.live(p)).count();
        if live >= MAX_IN_FLIGHT {
            return Ok(d);
        }
        let low = core.lowest_unreleased();
        let window_end = low
            .checked_add(self.send_window)
            .ok_or(PollErrorV2::InvalidPlan)?;
        let sent_end = s.next_unsent;
        let mut dead = false;
        let mut id = low;
        while id < sent_end {
            let id32 = u32::try_from(id).map_err(|_| PollErrorV2::InvalidPlan)?;
            if core.fragment(id32).is_some()
                && let Some(f) = self.timing(id32)
                && s.newest_acked_fragments <= f.last_seq
                && Self::due(f, s.rto, now)?
            {
                dead = true;
                break;
            }
            id = id.checked_add(1).ok_or(PollErrorV2::InvalidPlan)?;
        }
        if s.collapse_from.is_some() || dead {
            if live > 0 {
                return Ok(d);
            }
            if let Some((oldest, f)) = self.oldest_due(core, s, now, low, sent_end)? {
                let info = core.fragment(oldest).ok_or(PollErrorV2::InvalidPlan)?;
                match fits(info, room, allowance) {
                    Some(_) => {
                        d.timeout = s.newest_acked_fragments <= f.last_seq;
                        d.carried_retransmission = true;
                        self.plan.base.push_fragment(oldest).map_err(map_plan)?;
                    }
                    None => d.held_by_body = limited && room < info.wire_len,
                }
                return Ok(d);
            }
        }
        let new_end = core.next_fragment_id().min(window_end);
        let new_available = sent_end < new_end && !limits.hold_first;
        let retransmissions_first = !(s.last_was_retransmission && new_available);
        for pass in 0..2 {
            if (pass == 0) == retransmissions_first {
                let mut id = low;
                while id < sent_end {
                    let id32 = u32::try_from(id).map_err(|_| PollErrorV2::InvalidPlan)?;
                    if let (Some(info), Some(f)) = (core.fragment(id32), self.timing(id32))
                        && Self::due(f, s.rto, now)?
                    {
                        let Some((left, a)) = fits(info, room, allowance) else {
                            d.held_by_body |= limited && room < info.wire_len;
                            break;
                        };
                        self.plan.base.push_fragment(id32).map_err(map_plan)?;
                        room = left;
                        allowance = a;
                        d.carried_retransmission = true;
                    }
                    id = id.checked_add(1).ok_or(PollErrorV2::InvalidPlan)?;
                }
            } else if !limits.hold_first {
                let mut id = sent_end;
                while id < new_end {
                    let id32 = u32::try_from(id).map_err(|_| PollErrorV2::InvalidPlan)?;
                    let info = core.fragment(id32).ok_or(PollErrorV2::InvalidPlan)?;
                    let Some((left, a)) = fits(info, room, allowance) else {
                        d.held_by_body |= limited && room < info.wire_len;
                        break;
                    };
                    self.plan.base.push_fragment(id32).map_err(map_plan)?;
                    room = left;
                    allowance = a;
                    d.newest_first_send = Some(id32);
                    id = id.checked_add(1).ok_or(PollErrorV2::InvalidPlan)?;
                }
            }
            if self.plan.base.fragment_count() > 0 {
                break;
            }
        }
        Ok(d)
    }

    /// Whether this poll could send a due retransmission: the in-flight limit and the collapse let a
    /// fragment-carrying packet go, and the oldest due fragment fits the room and the allowance. If not,
    /// holding the unreliable messages back would buy nothing.
    fn retransmission_can_go(
        &self,
        core: &CoreV2,
        s: &State,
        now: Time,
        since: LiveSince,
        room: usize,
        allowance: Option<u64>,
    ) -> Result<bool, PollErrorV2> {
        let live = self.in_flight.iter().filter(|p| since.live(p)).count();
        if live >= MAX_IN_FLIGHT {
            return Ok(false);
        }
        let Some((oldest, _)) =
            self.oldest_due(core, s, now, core.lowest_unreleased(), s.next_unsent)?
        else {
            return Ok(false);
        };
        let mut dead = s.collapse_from.is_some();
        let mut id = core.lowest_unreleased();
        while !dead && id < s.next_unsent {
            let id32 = u32::try_from(id).map_err(|_| PollErrorV2::InvalidPlan)?;
            dead = core.fragment(id32).is_some()
                && self.timing(id32).is_some_and(|f| {
                    s.newest_acked_fragments <= f.last_seq
                        && Self::due(f, s.rto, now).unwrap_or(false)
                });
            id = id.checked_add(1).ok_or(PollErrorV2::InvalidPlan)?;
        }
        if dead && live > 0 {
            return Ok(false);
        }
        let info = core.fragment(oldest).ok_or(PollErrorV2::InvalidPlan)?;
        Ok(fits(info, room, allowance).is_some())
    }

    fn oldest_due(
        &self,
        core: &CoreV2,
        s: &State,
        now: Time,
        low: u64,
        end: u64,
    ) -> Result<Option<(u32, FragmentTiming)>, PollErrorV2> {
        let mut id = low;
        while id < end {
            let id32 = u32::try_from(id).map_err(|_| PollErrorV2::InvalidPlan)?;
            if core.fragment(id32).is_some()
                && let Some(f) = self.timing(id32)
                && Self::due(f, s.rto, now)?
            {
                return Ok(Some((id32, *f)));
            }
            id = id.checked_add(1).ok_or(PollErrorV2::InvalidPlan)?;
        }
        Ok(None)
    }

    fn commit(
        &mut self,
        s: State,
        core: &mut CoreV2,
        since: LiveSince,
        drop_through: Option<UnreliableTicket>,
    ) -> Result<(), PollErrorV2> {
        if let Some(t) = drop_through {
            core.drop_unreliable_through(t)?;
        }
        self.s = s;
        for p in &mut self.in_flight {
            if !since.live(p) {
                p.used = false;
            }
        }
        Ok(())
    }

    fn record_sent(&mut self, seq: u64, now: Time, carried_fragments: bool, ack_eliciting: bool) {
        if let Some(entry) = self.sent_at.get_mut(history_slot(seq, self.history)) {
            *entry = SentRecord {
                seq,
                at: now,
                carried_fragments,
                ack_eliciting,
            };
        }
    }
}

const fn map_plan(_: super::super::WriteError) -> PollErrorV2 {
    PollErrorV2::InvalidPlan
}

impl SchedulerV2 for FlushSchedulerV2 {
    fn floor_entered(&mut self) {
        self.s.floor_retransmission_turn = true;
    }

    fn poll_packet(
        &mut self,
        core: &mut CoreV2,
        now: Time,
        budget: &mut SendBudget,
        limits: PollLimits,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2> {
        let mut s = self.s;
        s.clock.advance(now)?;
        if let Some((_, r)) = s.pending_sample.take() {
            take_sample(&mut s, r)?;
        }
        let since = LiveSince::at(now, s.rto)?;
        let mut drop_through = None;
        if !limits.ack_only && now >= s.next_flush {
            drop_through = s.mark;
            let highest = core.highest_unreliable()?;
            // C6v2: on the floor the newest queued message is the next floor packet's, whatever this
            // one goes to: it never ages out, so a model that queues one Snapshot at a time loses none.
            if limits.newest_only
                && let (Some(t), Some(h)) = (drop_through, highest)
                && h <= t
            {
                drop_through = h.get().checked_sub(1).map(UnreliableTicket::new);
            }
            s.mark = highest.filter(|h| drop_through.is_none_or(|m| *h > m));
            let behind = now.micros_since(s.next_flush)?;
            let steps = (behind / self.interval)
                .checked_add(1)
                .ok_or(PollErrorV2::TimeOverflow)?;
            let advance = steps
                .checked_mul(self.interval.get())
                .ok_or(PollErrorV2::TimeOverflow)?;
            s.next_flush = s.next_flush.checked_add_micros(advance)?;
            s.flush_at = Some(now);
            s.flush_unfinished = false;
            s.flush_sent = false;
        }
        let in_flush = !limits.ack_only && (s.flush_at == Some(now) || s.flush_unfinished);
        let ping_due = now >= s.keepalive_at;
        let s7_due =
            ping_due || s.received >= S7_RECEIVED || s.ack_deadline.is_some_and(|t| now >= t);
        self.held_by_body = false;
        if !in_flush && !s7_due {
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        self.plan.reset();
        let mut room = limits.max_body.map_or(MAX_BODY, |m| m.min(MAX_BODY));
        // S11: ECN counts when they changed, at most one packet per 100 ms, when they fit.
        let ecn = (now >= s.next_ecn)
            .then(|| core.ecn_to_send())
            .flatten()
            .filter(|c| ecn_size(c) <= room);
        if let Some(c) = &ecn {
            room = room
                .checked_sub(ecn_size(c))
                .ok_or(PollErrorV2::InvalidPlan)?;
        }
        let decision = if limits.ack_only {
            Decision {
                timeout: false,
                carried_retransmission: false,
                newest_first_send: None,
                held_by_body: false,
                floor_discard_through: None,
            }
        } else {
            self.decide(core, &s, now, since, drop_through, room, limits)?
        };
        self.held_by_body = decision.held_by_body;
        let must_send = s7_due || (in_flush && !s.flush_sent && s.data_ack_owed);
        let has_data = !self.plan.base.is_empty();
        if !has_data && !must_send {
            s.flush_unfinished = false;
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        // S7, with no data: a ping when one is due, otherwise an acknowledgement alone.
        let ping = !has_data && ping_due && room >= 1;
        self.plan.ping = ping;
        self.plan.ecn = ecn;
        let ack_eliciting = has_data || ping;
        // The plan's length before the write: charged first, written only if it is covered.
        let mut charged = *budget;
        let datagram = u64::try_from(core.plan_len(&self.plan)?)
            .ok()
            .and_then(|l| l.checked_add(SEALED_OVERHEAD_V2))
            .ok_or(PollErrorV2::InvalidPlan)?;
        if charged.charge(datagram).is_err() {
            s.flush_unfinished = in_flush;
            self.commit(s, core, since, drop_through)?;
            return Ok(None);
        }
        if decision.timeout {
            let factor = {
                #[cfg(test)]
                {
                    if self.mutation == Mutation::BackoffThree {
                        3
                    } else {
                        2
                    }
                }
                #[cfg(not(test))]
                {
                    2
                }
            };
            s.rto = backed_off(s.rto, factor)?;
            s.timeouts = s.timeouts.checked_add(1).ok_or(PollErrorV2::TimeOverflow)?;
            let probe = core.sent().checked_add(1).ok_or(PollErrorV2::SendLimit)?;
            s.collapse_from = Some(probe);
            s.sample_floor = probe;
        }
        let keepalive_at = now.checked_add_micros(S7_INTERVAL_US)?;
        let next_ecn = now.checked_add_micros(S7_INTERVAL_US)?;
        let next_unsent = match decision.newest_first_send {
            Some(id) => u64::from(id)
                .checked_add(1)
                .ok_or(PollErrorV2::InvalidPlan)?,
            None => s.next_unsent,
        };
        let carries_fragments = self.plan.base.fragment_count() > 0;
        let pool_slot = if carries_fragments {
            Some(
                self.in_flight
                    .iter()
                    .position(|p| !since.live(p))
                    .ok_or(PollErrorV2::InvalidPlan)?,
            )
        } else {
            None
        };
        let (counter, written) = core.write_packet(&self.plan, out)?;
        // Commit.
        let seq = counter.get();
        *budget = charged;
        if ack_eliciting {
            s.keepalive_at = keepalive_at;
        }
        if ecn.is_some() {
            s.next_ecn = next_ecn;
        }
        s.ack_deadline = None;
        s.received = 0;
        s.data_ack_owed = false;
        s.next_unsent = next_unsent;
        s.flush_unfinished = in_flush && has_data;
        s.flush_sent |= in_flush;
        if carries_fragments {
            s.last_was_retransmission = decision.carried_retransmission;
        }
        if limits.newest_only {
            s.floor_retransmission_turn = !decision.carried_retransmission;
        }
        self.commit(s, core, since, drop_through)?;
        if let Some(t) = decision.floor_discard_through {
            core.discard_unreliable_on_floor(t)?;
        }
        self.record_sent(seq, now, carries_fragments, ack_eliciting);
        let plan = core::mem::take(&mut self.plan);
        for id in plan.base.fragments() {
            if let Some(f) = self.fragments.get_mut(fragment_slot(id)) {
                *f = FragmentTiming {
                    sent: true,
                    id,
                    last_tx: now,
                    last_seq: seq,
                };
            }
        }
        self.plan = plan;
        if let Some(p) = pool_slot.and_then(|i| self.in_flight.get_mut(i)) {
            *p = InFlight {
                used: true,
                seq,
                sent_at: now,
            };
        }
        self.in_flight_at_last_poll = self.in_flight.iter().filter(|p| since.live(p)).count();
        Ok(Some(written))
    }

    fn next_deadline(&self, core: &CoreV2) -> Option<Time> {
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
        if s.data_ack_owed || core.has_unreliable_queued() || core.has_reliable_pending() {
            d = d.min(s.next_flush);
        }
        Some(d)
    }

    fn on_receive(&mut self, _core: &CoreV2, now: Time, received: &ReceivedV2) {
        if received.outcome() != RxOutcomeV2::Accepted {
            return;
        }
        if received.ack_eliciting {
            if self.s.received < S7_RECEIVED {
                self.s.received = self.s.received.wrapping_add(1);
            }
            if self.s.ack_deadline.is_none() {
                // A deadline past the clock's range would mean a `now` near u64's top: no S7
                // deadline can be kept there, and the next poll reports it as `TimeOverflow`.
                self.s.ack_deadline = now.checked_add_micros(S7_INTERVAL_US).ok();
            }
            #[cfg(test)]
            let owes = received.carries_data
                || (self.mutation == Mutation::PingOwesFlushAck && received.ack_eliciting);
            #[cfg(not(test))]
            let owes = received.carries_data;
            if owes {
                self.s.data_ack_owed = true;
            }
        }
        for seq in received.acknowledged() {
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
            if record.carried_fragments {
                self.s.newest_acked_fragments = self.s.newest_acked_fragments.max(seq);
                if self.s.collapse_from.is_some_and(|from| seq >= from) {
                    self.s.collapse_from = None;
                }
            }
            // S9: samples come from acknowledgements of ack-eliciting packets.
            if record.ack_eliciting
                && seq >= self.s.sample_floor
                && self.s.pending_sample.is_none_or(|(p, _)| seq > p)
                && let Ok(r) = now.micros_since(record.at)
            {
                self.s.pending_sample = Some((seq, r));
            }
        }
        self.s.clock.advance(now).ok();
    }

    fn note_written(&mut self, core: &CoreV2, now: Time) {
        let seq = core.written().counter;
        self.record_sent(seq, now, false, true);
        if let Ok(at) = now.checked_add_micros(S7_INTERVAL_US) {
            self.s.keepalive_at = at;
        }
        self.s.ack_deadline = None;
        self.s.received = 0;
        self.s.data_ack_owed = false;
        self.s.clock.advance(now).ok();
    }

    fn s7_deadline(&self) -> Option<Time> {
        let s = &self.s;
        let mut d = s.keepalive_at;
        if let Some(t) = s.ack_deadline {
            d = d.min(t);
        }
        if s.received >= S7_RECEIVED
            && let Some(last) = s.clock.last()
        {
            d = d.min(last);
        }
        Some(d)
    }

    fn held_by_body_limit(&self) -> bool {
        self.held_by_body
    }

    fn stats(&self) -> SchedulerStats {
        SchedulerStats {
            rto_us: Some(self.s.rto),
            rtt_samples: self.s.samples,
            timeouts: self.s.timeouts,
            srtt_us: self.s.srtt,
            rttvar_us: self.s.srtt.map(|_| self.s.rttvar),
            in_flight: self.in_flight_at_last_poll,
        }
    }
}

/// The null scheduler (test only): it never writes a Data packet, so traces under the reference
/// policy see only what they drive by hand.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSchedulerV2;

#[cfg(any(test, feature = "test-hooks"))]
impl SchedulerV2 for NullSchedulerV2 {
    fn poll_packet(
        &mut self,
        _core: &mut CoreV2,
        _now: Time,
        _budget: &mut SendBudget,
        _limits: PollLimits,
        _out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2> {
        Ok(None)
    }

    fn next_deadline(&self, _core: &CoreV2) -> Option<Time> {
        None
    }

    fn on_receive(&mut self, _core: &CoreV2, _now: Time, _received: &ReceivedV2) {}

    fn note_written(&mut self, _core: &CoreV2, _now: Time) {}

    fn s7_deadline(&self) -> Option<Time> {
        None
    }

    fn held_by_body_limit(&self) -> bool {
        false
    }

    fn stats(&self) -> SchedulerStats {
        SchedulerStats::default()
    }
}
