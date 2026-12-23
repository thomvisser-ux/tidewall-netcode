//! The circuit breaker (C6v2's breaker rows; SPEC §4.8; resilience.md §1), in the scheduler seam.
//! It wraps a connection's scheduler at each endpoint and forwards every call unchanged until it
//! trips. It reads only that connection's own sends and acknowledgements.
//!
//! **Signal.** Each Data packet is recorded with its UDP payload bytes (plaintext + 27, M2-E9) and
//! its loss deadline: send + base RTO + 100 ms, the base RTO never backed off. A packet not newly
//! acknowledged by its deadline is lost; a delivered packet's chunk bytes of fragments that an
//! earlier, acknowledged packet already carried count as lost too. Packets are binned by send time
//! into 1 s intervals, and an interval closes once each of its packets has settled and every
//! earlier one has closed. The last 15 closed intervals slide across the floor (M2-E7): its
//! intervals count, exit clears nothing, and no trip is evaluated while the floor holds.
//!
//! **Memory.** Fixed at construction: a ring of send records over the send history, since the core
//! reports no acknowledgement older than that, so an evicted packet is settled as it leaves; a
//! fixed set of open intervals, since no deadline passes 60.1 s; and a 1,024-slot fragment table
//! over S5's largest window.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::super::{LOSS_GRACE_US, MAX_RTO_US, MIN_RTO_US, SchedulerStats};
use super::core::{CoreV2, ReceivedV2, RxOutcomeV2};
use super::scheduler::{PollLimits, SchedulerV2};
use super::{PollErrorV2, SEALED_OVERHEAD_V2};
use crate::{SendBudget, Time};

/// The interval (C6v2).
pub const INTERVAL_US: u64 = 1_000_000;
/// The trip window, in closed intervals.
pub const TRIP_WINDOW: usize = 15;
/// Bad intervals among the window that trip it.
pub const TRIP_BAD: usize = 10;
/// One floor packet per 100 ms.
pub const FLOOR_PACKET_US: u64 = 100_000;
/// The first floor hold.
pub const FLOOR_HOLD_US: u64 = 10_000_000;
/// A re-trip within this of the last exit doubles the hold.
const REPEAT_TRIP_US: u64 = 60_000_000;
/// The close after this long of continuous floor, and at a hold past it.
pub const FLOOR_CLOSE_US: u64 = 60_000_000;
/// Consecutive good closed intervals that exit the floor once the hold has passed.
pub const EXIT_GOOD_INTERVALS: u32 = 3;
/// The connection's third trip closes it.
pub const MAX_TRIPS: u32 = 3;
const INITIAL_BASE_RTO_US: u64 = 1_000_000;
/// The largest number of intervals that can stay open: no deadline passes 60.1 s after its send.
const OPEN_BINS: usize = 64;
const CARRIER_SLOTS: usize = 1024;

/// The breaker's counters (C6v2 › Counters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BreakerStats {
    /// Trips.
    pub trips: u32,
    /// Floor time, µs, up to the last poll.
    pub floor_time_us: u64,
    /// Floor exits.
    pub exits: u32,
    /// `congestion` closes.
    pub congestion_closes: u32,
    /// Whether the floor holds now.
    pub on_floor: bool,
    /// When it first tripped, since the connection's start, µs.
    pub first_trip_us: Option<u64>,
    /// The most bad intervals among any 15 closed ones, for margin reports.
    pub worst_bad_of_15: u32,
    /// The largest aggregate over 15 closed intervals, ppm, for margin reports.
    pub worst_aggregate_ppm: u32,
}

/// A deliberate defect (test only): each one must turn a row red.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BreakerMutation {
    None,
    /// No spurious-retransmission signal.
    NoSpurious,
    /// No aggregate rule.
    NoAggregate,
    /// Floor exit clears the window (the fix M2-E7 forbids).
    ExitClearsWindow,
    /// A forced send polls the full scheduler (the leak M2-E8 closed).
    ForcedSendPollsFully,
    /// First sends continue on the floor (the other leak M2-E8 closed).
    FloorFirstSends,
    /// The record's overhead is v1's 25.
    Overhead25,
}

#[derive(Clone, Copy, Debug)]
struct Record {
    used: bool,
    seq: u64,
    bin: u64,
    bytes: u64,
    deadline: Time,
    ack_at: Option<Time>,
    /// Chunk bytes this packet carried that an earlier acknowledged packet already had.
    spurious: u64,
}

const EMPTY_RECORD: Record = Record {
    used: false,
    seq: 0,
    bin: 0,
    bytes: 0,
    deadline: Time::ZERO,
    ack_at: None,
    spurious: 0,
};

#[derive(Clone, Copy, Debug)]
struct Bin {
    index: u64,
    sent: u64,
    lost: u64,
    /// The latest deadline of an unacknowledged packet already evicted from the ring.
    evicted_deadline: Option<Time>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Closed {
    sent: u64,
    lost: u64,
}

impl Closed {
    /// lost × 10⁶ ≥ 500,000 × sent; an empty interval is good.
    fn is_bad(self) -> bool {
        self.sent > 0 && at_least(self.lost, 2, self.sent, 1)
    }
}

/// `a × x ≥ b × y`, in u128: two u64s times small constants cannot overflow it.
fn at_least(a: u64, x: u128, b: u64, y: u128) -> bool {
    u128::from(a).checked_mul(x) >= u128::from(b).checked_mul(y)
}

#[derive(Clone, Copy, Debug)]
struct Carrier {
    used: bool,
    id: u32,
    bytes: u32,
    /// The lowest counter of an acknowledged packet carrying it.
    low: Option<u64>,
}

/// `Breaker<S>`, in the C6v2 seam.
#[derive(Debug)]
pub struct Breaker<S> {
    inner: S,
    origin: Time,
    last_now: Time,
    history: NonZeroU64,
    records: Vec<Record>,
    bins: VecDeque<Bin>,
    next_close: u64,
    window: [Closed; TRIP_WINDOW],
    window_len: usize,
    window_at: usize,
    carriers: Vec<Carrier>,
    on_floor: bool,
    floor_start: Time,
    hold_us: u64,
    last_exit: Option<Time>,
    good_run: u32,
    last_floor_send: Option<Time>,
    closed: bool,
    stats: BreakerStats,
    floor_time_us: u64,
    #[cfg(test)]
    pub(crate) mutation: BreakerMutation,
}

/// The base RTO (C6v2): SRTT + max(1 ms, 4 × RTTVAR), at least 200 ms and at most 60 s, or 1 s
/// before the first sample, never backed off. The bounds are the contract's.
fn base_rto_us(s: &SchedulerStats) -> Result<u64, PollErrorV2> {
    let Some(srtt) = s.srtt_us else {
        return Ok(INITIAL_BASE_RTO_US);
    };
    let var = s
        .rttvar_us
        .unwrap_or(0)
        .checked_mul(4)
        .ok_or(PollErrorV2::TimeOverflow)?;
    Ok(srtt
        .checked_add(var.max(1_000))
        .ok_or(PollErrorV2::TimeOverflow)?
        .clamp(MIN_RTO_US, MAX_RTO_US))
}

impl<S: SchedulerV2> Breaker<S> {
    /// A breaker around `inner`, for a connection whose core is `core`, started at `now`.
    #[must_use]
    pub fn new(inner: S, core: &CoreV2, now: Time) -> Self {
        let base = core.config().base();
        Self {
            inner,
            origin: now,
            last_now: now,
            history: base.history_divisor(),
            records: alloc::vec![EMPTY_RECORD; base.send_history_len()],
            bins: VecDeque::with_capacity(OPEN_BINS),
            next_close: 0,
            window: [Closed::default(); TRIP_WINDOW],
            window_len: 0,
            window_at: 0,
            carriers: alloc::vec![
                Carrier {
                    used: false,
                    id: 0,
                    bytes: 0,
                    low: None,
                };
                CARRIER_SLOTS
            ],
            on_floor: false,
            floor_start: now,
            hold_us: FLOOR_HOLD_US,
            last_exit: None,
            good_run: 0,
            last_floor_send: None,
            closed: false,
            stats: BreakerStats::default(),
            floor_time_us: 0,
            #[cfg(test)]
            mutation: BreakerMutation::None,
        }
    }

    /// The heap bytes a breaker of `config` reserves.
    #[must_use]
    pub fn reservation(config: &super::ConfigV2) -> u64 {
        use core::mem::size_of;
        let history = config.base().send_history_len();
        (history.wrapping_mul(size_of::<Record>()) as u64)
            .wrapping_add(OPEN_BINS.wrapping_mul(size_of::<Bin>()) as u64)
            .wrapping_add(CARRIER_SLOTS.wrapping_mul(size_of::<Carrier>()) as u64)
    }

    /// Whether the floor holds: the model pauses a pending State (C6v2).
    #[must_use]
    pub const fn on_floor(&self) -> bool {
        self.on_floor
    }

    /// The counters.
    #[must_use]
    pub fn breaker_stats(&self) -> BreakerStats {
        let mut s = self.stats;
        let running = if self.on_floor {
            self.last_now.micros_since(self.floor_start).unwrap_or(0)
        } else {
            0
        };
        s.floor_time_us = self.floor_time_us.wrapping_add(running);
        s.on_floor = self.on_floor;
        s
    }

    /// The wrapped scheduler.
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// The wrapped scheduler, for a deliberate defect (test only).
    #[cfg(test)]
    pub(super) const fn inner_mut_for_test(&mut self) -> &mut S {
        &mut self.inner
    }

    fn bin_of(&self, at: Time) -> u64 {
        at.micros_since(self.origin).unwrap_or(0) / INTERVAL_US
    }

    fn slot(&self, seq: u64) -> usize {
        usize::try_from(seq % self.history).unwrap_or(usize::MAX)
    }

    fn bin_mut(&mut self, index: u64) -> Option<&mut Bin> {
        self.bins.iter_mut().find(|b| b.index == index)
    }

    /// Settles `rec` into its interval: called as it leaves the ring, or when its interval closes.
    fn settle(&mut self, rec: Record) {
        let lost_all = rec.ack_at.is_none_or(|at| at > rec.deadline);
        let spurious = {
            #[cfg(test)]
            {
                if self.mutation == BreakerMutation::NoSpurious {
                    0
                } else {
                    rec.spurious
                }
            }
            #[cfg(not(test))]
            {
                rec.spurious
            }
        };
        if let Some(bin) = self.bin_mut(rec.bin) {
            if lost_all {
                bin.lost = bin.lost.wrapping_add(rec.bytes);
            } else {
                bin.lost = bin.lost.wrapping_add(spurious);
            }
            if rec.ack_at.is_none() {
                bin.evicted_deadline = Some(
                    bin.evicted_deadline
                        .map_or(rec.deadline, |d| d.max(rec.deadline)),
                );
            }
        }
    }

    fn record(&mut self, core: &CoreV2, now: Time) -> Result<(), PollErrorV2> {
        let w = core.written();
        let rto = base_rto_us(&self.inner.stats())?;
        let deadline = now
            .checked_add_micros(rto)?
            .checked_add_micros(LOSS_GRACE_US)?;
        let index = self.bin_of(now);
        let overhead = {
            #[cfg(test)]
            {
                if self.mutation == BreakerMutation::Overhead25 {
                    25
                } else {
                    SEALED_OVERHEAD_V2
                }
            }
            #[cfg(not(test))]
            {
                SEALED_OVERHEAD_V2
            }
        };
        let bytes = u64::try_from(w.plaintext_len)
            .ok()
            .and_then(|l| l.checked_add(overhead))
            .ok_or(PollErrorV2::InvalidPlan)?;
        if self.bin_mut(index).is_none() {
            if self.bins.len() >= self.bins.capacity() {
                return Err(PollErrorV2::InvalidPlan);
            }
            self.bins.push_back(Bin {
                index,
                sent: 0,
                lost: 0,
                evicted_deadline: None,
            });
        }
        if let Some(bin) = self.bin_mut(index) {
            bin.sent = bin.sent.wrapping_add(bytes);
        }
        let slot = self.slot(w.counter);
        if let Some(old) = self.records.get(slot).copied()
            && old.used
        {
            self.settle(old);
        }
        if let Some(entry) = self.records.get_mut(slot) {
            *entry = Record {
                used: true,
                seq: w.counter,
                bin: index,
                bytes,
                deadline,
                ack_at: None,
                spurious: 0,
            };
        }
        for id in core.ledger_fragments(w.counter) {
            let bytes = core
                .fragment(id)
                .and_then(|i| u32::try_from(i.len).ok())
                .unwrap_or(0);
            if let Some(c) = self.carrier_mut(id)
                && (!c.used || c.id != id)
            {
                *c = Carrier {
                    used: true,
                    id,
                    bytes,
                    low: None,
                };
            }
        }
        Ok(())
    }

    fn carrier_mut(&mut self, id: u32) -> Option<&mut Carrier> {
        self.carriers
            .get_mut(usize::try_from(id & 0x3FF).unwrap_or(usize::MAX))
    }

    fn note_acked(&mut self, core: &CoreV2, seq: u64, now: Time) {
        let slot = self.slot(seq);
        let Some(rec) = self
            .records
            .get_mut(slot)
            .filter(|r| r.used && r.seq == seq)
        else {
            return;
        };
        if rec.ack_at.is_some() {
            return;
        }
        rec.ack_at = Some(now);
        for id in core.ledger_fragments(seq) {
            let Some(c) = self
                .carrier_mut(id)
                .filter(|c| c.used && c.id == id)
                .copied()
            else {
                continue;
            };
            let bytes = u64::from(c.bytes);
            match c.low {
                None => {
                    if let Some(c) = self.carrier_mut(id) {
                        c.low = Some(seq);
                    }
                }
                Some(low) if low < seq => {
                    let s = self.slot(seq);
                    if let Some(r) = self.records.get_mut(s) {
                        r.spurious = r.spurious.wrapping_add(bytes);
                    }
                }
                Some(low) => {
                    // A later carrier was acknowledged first: it is the spurious one.
                    let s = self.slot(low);
                    if let Some(r) = self.records.get_mut(s).filter(|r| r.used && r.seq == low) {
                        r.spurious = r.spurious.wrapping_add(bytes);
                    }
                    if let Some(c) = self.carrier_mut(id) {
                        c.low = Some(seq);
                    }
                }
            }
        }
    }

    /// Whether every packet of interval `index` has settled at `now`.
    fn bin_settled(&self, index: u64, bin: &Bin, now: Time) -> bool {
        if bin.evicted_deadline.is_some_and(|d| now < d) {
            return false;
        }
        self.records
            .iter()
            .all(|r| !r.used || r.bin != index || r.ack_at.is_some() || now >= r.deadline)
    }

    /// Closes every interval that can close at `now`, oldest first, and applies the rule after
    /// each.
    fn judge(&mut self, now: Time) -> Result<(), PollErrorV2> {
        let elapsed = now.micros_since(self.origin)?;
        loop {
            let k = self.next_close;
            let ends = k
                .checked_add(1)
                .and_then(|n| n.checked_mul(INTERVAL_US))
                .ok_or(PollErrorV2::TimeOverflow)?;
            if elapsed < ends {
                break;
            }
            let bin = self.bins.iter().find(|b| b.index == k).copied();
            match bin {
                None => {
                    // A clock jump: nothing was sent, so empty intervals past a full window judge
                    // nothing, and walking them one by one would spin.
                    let first = self.bins.front().map_or(u64::MAX, |b| b.index);
                    let stop = first.min(elapsed / INTERVAL_US);
                    let empty = stop.checked_sub(k).ok_or(PollErrorV2::InvalidPlan)?;
                    if empty > TRIP_WINDOW as u64 {
                        for _ in 0..TRIP_WINDOW {
                            self.on_interval(Closed::default(), now)?;
                            if self.closed {
                                return Ok(());
                            }
                        }
                        self.next_close = stop;
                        continue;
                    }
                    self.next_close = k.checked_add(1).ok_or(PollErrorV2::TimeOverflow)?;
                    self.on_interval(Closed::default(), now)?;
                }
                Some(b) => {
                    if !self.bin_settled(k, &b, now) {
                        break;
                    }
                    let closed = self.tally(k);
                    self.next_close = k.checked_add(1).ok_or(PollErrorV2::TimeOverflow)?;
                    self.on_interval(closed, now)?;
                }
            }
            if self.closed {
                return Ok(());
            }
        }
        if self.on_floor && now.micros_since(self.floor_start)? >= FLOOR_CLOSE_US {
            self.close(now)?;
        }
        Ok(())
    }

    fn tally(&mut self, index: u64) -> Closed {
        for i in 0..self.records.len() {
            let Some(rec) = self.records.get(i).copied() else {
                continue;
            };
            if rec.used && rec.bin == index {
                self.settle(rec);
                if let Some(r) = self.records.get_mut(i) {
                    r.used = false;
                }
            }
        }
        let mut closed = Closed::default();
        if let Some(pos) = self.bins.iter().position(|b| b.index == index)
            && let Some(b) = self.bins.remove(pos)
        {
            closed = Closed {
                sent: b.sent,
                lost: b.lost,
            };
        }
        closed
    }

    fn on_interval(&mut self, c: Closed, now: Time) -> Result<(), PollErrorV2> {
        if let Some(slot) = self.window.get_mut(self.window_at) {
            *slot = c;
        }
        self.window_at = self.window_at.wrapping_add(1) % TRIP_WINDOW;
        if self.window_len < TRIP_WINDOW {
            self.window_len = self.window_len.wrapping_add(1);
        }
        let mut bad = 0usize;
        let mut sent = 0u64;
        let mut lost = 0u64;
        for w in self.window.iter().take(self.window_len) {
            if w.is_bad() {
                bad = bad.wrapping_add(1);
            }
            sent = sent.wrapping_add(w.sent);
            lost = lost.wrapping_add(w.lost);
        }
        let full = self.window_len == TRIP_WINDOW;
        let bad32 = u32::try_from(bad).unwrap_or(u32::MAX);
        self.stats.worst_bad_of_15 = self.stats.worst_bad_of_15.max(bad32);
        if full && sent > 0 {
            let ppm = u128::from(lost)
                .checked_mul(1_000_000)
                .and_then(|l| l.checked_div(u128::from(sent)))
                .and_then(|p| u32::try_from(p).ok());
            if let Some(ppm) = ppm {
                self.stats.worst_aggregate_ppm = self.stats.worst_aggregate_ppm.max(ppm);
            }
        }
        if self.on_floor {
            self.good_run = if c.is_bad() {
                0
            } else {
                self.good_run.wrapping_add(1)
            };
            if now.micros_since(self.floor_start)? >= self.hold_us
                && self.good_run >= EXIT_GOOD_INTERVALS
            {
                self.exit_floor(now)?;
            }
            return Ok(());
        }
        let aggregate = full && sent > 0 && at_least(lost, 10, sent, 7);
        #[cfg(test)]
        let aggregate = aggregate && self.mutation != BreakerMutation::NoAggregate;
        if bad >= TRIP_BAD || aggregate {
            self.trip(now)?;
        }
        Ok(())
    }

    fn trip(&mut self, now: Time) -> Result<(), PollErrorV2> {
        self.stats.trips = self.stats.trips.wrapping_add(1);
        if self.stats.first_trip_us.is_none() {
            self.stats.first_trip_us = Some(now.micros_since(self.origin)?);
        }
        let repeat = match self.last_exit {
            Some(at) => now.micros_since(at)? <= REPEAT_TRIP_US,
            None => false,
        };
        self.hold_us = if repeat {
            self.hold_us
                .checked_mul(2)
                .ok_or(PollErrorV2::TimeOverflow)?
        } else {
            FLOOR_HOLD_US
        };
        if self.stats.trips >= MAX_TRIPS || self.hold_us > FLOOR_CLOSE_US {
            return self.close(now);
        }
        self.on_floor = true;
        self.floor_start = now;
        self.good_run = 0;
        self.last_floor_send = None;
        self.inner.floor_entered();
        Ok(())
    }

    fn exit_floor(&mut self, now: Time) -> Result<(), PollErrorV2> {
        self.on_floor = false;
        self.stats.exits = self.stats.exits.wrapping_add(1);
        self.last_exit = Some(now);
        self.floor_time_us = self
            .floor_time_us
            .wrapping_add(now.micros_since(self.floor_start)?);
        // M2-E7: the last 15 closed intervals slide across the floor; exit clears nothing.
        #[cfg(test)]
        if self.mutation == BreakerMutation::ExitClearsWindow {
            self.window_len = 0;
            self.window_at = 0;
        }
        Ok(())
    }

    fn close(&mut self, now: Time) -> Result<(), PollErrorV2> {
        if self.on_floor {
            self.floor_time_us = self
                .floor_time_us
                .wrapping_add(now.micros_since(self.floor_start)?);
        }
        self.on_floor = false;
        self.closed = true;
        self.stats.congestion_closes = self.stats.congestion_closes.wrapping_add(1);
        Ok(())
    }
}

impl<S: SchedulerV2> SchedulerV2 for Breaker<S> {
    fn poll_packet(
        &mut self,
        core: &mut CoreV2,
        now: Time,
        budget: &mut SendBudget,
        limits: PollLimits,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2> {
        // Every refusal of a bad `now` comes first, and changes nothing here.
        if now < self.last_now {
            return Err(PollErrorV2::Backward);
        }
        if !self.closed {
            self.judge(now)?;
        }
        core.set_newest_wins(self.on_floor);
        if self.closed {
            return Err(PollErrorV2::Congestion);
        }
        self.last_now = now;
        if !self.on_floor {
            let packet = self.inner.poll_packet(core, now, budget, limits, out)?;
            if packet.is_some() {
                self.record(core, now)?;
            }
            return Ok(packet);
        }
        // The floor (M2-E8): one scheduled packet per 100 ms, its first sends held. An off-cadence
        // packet S7 forces carries only acknowledgements or a ping, and neither starts a flush nor
        // moves the cadence, or a peer's pings would starve the floor's data.
        let early = match self.last_floor_send {
            Some(at) => now < at.checked_add_micros(FLOOR_PACKET_US)?,
            None => false,
        };
        if early && !self.inner.s7_deadline().is_some_and(|d| now >= d) {
            return Ok(None);
        }
        let mut floor_limits = limits;
        if early {
            floor_limits.ack_only = true;
        } else {
            floor_limits.hold_first = true;
            floor_limits.newest_only = true;
        }
        #[cfg(test)]
        {
            if self.mutation == BreakerMutation::ForcedSendPollsFully {
                floor_limits.ack_only = false;
            }
            if self.mutation == BreakerMutation::FloorFirstSends {
                floor_limits.hold_first = false;
            }
        }
        let packet = self
            .inner
            .poll_packet(core, now, budget, floor_limits, out)?;
        if packet.is_some() {
            self.record(core, now)?;
            if !early {
                self.last_floor_send = Some(now);
            }
        }
        Ok(packet)
    }

    fn next_deadline(&self, core: &CoreV2) -> Option<Time> {
        let at = self.inner.next_deadline(core)?;
        if !self.on_floor {
            return Some(at);
        }
        let cadence = self
            .last_floor_send
            .and_then(|t| t.checked_add_micros(FLOOR_PACKET_US).ok())
            .map_or(at, |c| c.max(at));
        Some(
            self.inner
                .s7_deadline()
                .map_or(cadence, |s7| s7.min(cadence)),
        )
    }

    fn on_receive(&mut self, core: &CoreV2, now: Time, received: &ReceivedV2) {
        self.inner.on_receive(core, now, received);
        self.last_now = self.last_now.max(now);
        if received.outcome() != RxOutcomeV2::Accepted {
            return;
        }
        for seq in received.acknowledged() {
            self.note_acked(core, seq, now);
        }
    }

    fn note_written(&mut self, core: &CoreV2, now: Time) {
        self.inner.note_written(core, now);
        // A base RTO past `Time`'s range leaves this packet out of the signal; the next poll
        // reports the same overflow as its typed error.
        self.record(core, now).ok();
    }

    fn s7_deadline(&self) -> Option<Time> {
        self.inner.s7_deadline()
    }

    fn held_by_body_limit(&self) -> bool {
        self.inner.held_by_body_limit()
    }

    fn stats(&self) -> SchedulerStats {
        self.inner.stats()
    }
}
