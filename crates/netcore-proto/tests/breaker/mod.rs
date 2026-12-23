//! The circuit-breaker model of `docs/m2/design/resilience.md` §1 (M2-WP10), for the
//! threshold sweeps: a passive probe in the C6 scheduler seam, the breaker's loss signal
//! and trip rule evaluated over what the probe saw, and a small C6-level link for the
//! scenarios the exit 9 parameter file cannot express (C-E32's size-selective paths,
//! periodic traffic, blackouts at a time).
//!
//! - **Probe.** [`Probe`] wraps any scheduler and changes nothing it does. It logs every
//!   Data packet the endpoint sends (unwrapped seq, send time, UDP payload bytes: the
//!   plaintext plus the 25-byte sealed overhead, and the un-backed-off RTO at the send) and
//!   every seq a receive newly acknowledges, stamped at the next poll's `now`. Both
//!   drivers poll an endpoint at the instant of each delivery to it (C6 › Driver), so
//!   the stamp is the arrival time. Before the breaker trips, a breaker in the seam sends
//!   exactly what the plain scheduler sends, so a passive probe sees what it would see up
//!   to its trip: "no trip" and the trip time are exact, not estimates.
//! - **Spurious retransmissions** (review V1). A delivered packet's chunk bytes of fragments
//!   that an earlier, acknowledged packet already carried count as lost: the byte was sent
//!   twice and arrived twice. A peer that delivers large packets just inside the deadline
//!   but after the RTO draws such retransmissions, which would otherwise dilute the
//!   aggregate as delivered bytes. An honest lossy path draws none: a retransmission
//!   follows a loss, so no earlier carrier was acknowledged.
//! - **Signal** (resilience.md §1.2). A packet's loss deadline is its send time plus its
//!   base RTO plus C6's 100 ms grace; the base RTO is RFC 6298's SRTT + max(1 ms,
//!   4 × RTTVAR), floored at 200 ms, or the initial 1 s before any sample, never backed
//!   off. A packet not acknowledged by its deadline is lost, a late acknowledgement
//!   included: lost feedback counts as loss (SPEC §4.8). Packets are binned by send time
//!   into 1 s intervals; an interval's loss is its lost bytes over its sent bytes, and the
//!   interval closes once all of its packets have settled.
//! - **Trip** (resilience.md §1.3), either of: at least `N` of the last `W` closed
//!   intervals at or above the threshold `T`; or, once `W` intervals have closed, the
//!   aggregate loss over the last `W` (their lost bytes over their sent bytes) at or above
//!   `A`. The second rule catches a peer that times its losses to keep the first under `N`
//!   (review P1). The sweeps also report the longest consecutive run.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    dead_code,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::num::NonZeroU64;
use std::rc::Rc;

use netcore_proto::reliable::{
    Config, ConfigParams, Core, Endpoint, FlushConfig, FlushScheduler, INITIAL_RTO_US,
    LOSS_GRACE_US, MAX_PLAINTEXT, MAX_RTO_US, MIN_RTO_US, Message, PollError, Received,
    SEALED_OVERHEAD, Scheduler, SchedulerStats, parse_packet,
};
use netcore_proto::{SendBudget, Time};

/// One second, in microseconds.
pub const SECOND: u64 = 1_000_000;

// ---- the thresholds (resilience.md §1.3; C6v2 rows) ----------------------------------------

/// The measurement interval.
pub const INTERVAL_US: u64 = SECOND;
/// The loss threshold, ppm of an interval's sent bytes.
pub const THRESHOLD_PPM: u64 = 500_000;
/// Bad intervals that trip the breaker ...
pub const TRIP_INTERVALS: usize = 10;
/// ... among the last this many closed intervals.
pub const TRIP_WINDOW: usize = 15;
/// Or the aggregate loss over the last `TRIP_WINDOW` closed intervals, ppm of their sent
/// bytes.
pub const AGGREGATE_PPM: u64 = 700_000;
/// How long the floor may hold before the connection closes with `congestion`.
pub const CLOSE_AFTER_US: u64 = 60 * SECOND;

/// The threshold grid every sweep reports, ppm.
pub const T_GRID: [u64; 8] = [
    200_000, 300_000, 400_000, 500_000, 600_000, 700_000, 800_000, 900_000,
];

// ---- the probe -----------------------------------------------------------------------------

/// One Data packet an endpoint sent.
#[derive(Clone, Debug)]
pub struct Sent {
    pub seq: u64,
    pub at: u64,
    pub bytes: u64,
    pub base_rto: u64,
    /// Every fragment this packet carried: (id, chunk bytes).
    pub fragments: Vec<(u32, u64)>,
}

/// What one endpoint's probe saw.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub sends: Vec<Sent>,
    /// (seq, time) for every seq a receive newly acknowledged.
    pub acks: Vec<(u64, u64)>,
    /// When the endpoint stopped sending (its S2 close), if it did.
    pub stopped_at: Option<u64>,
}

/// The un-backed-off RTO the stats describe (resilience.md §1.2).
pub fn base_rto(s: &SchedulerStats) -> u64 {
    match (s.srtt_us, s.rttvar_us) {
        (Some(srtt), Some(var)) => (srtt + (4 * var).max(1_000)).clamp(MIN_RTO_US, MAX_RTO_US),
        _ => INITIAL_RTO_US,
    }
}

/// A passive probe around a scheduler: it delegates every call and logs what it sees.
pub struct Probe<S> {
    inner: S,
    log: Rc<RefCell<Log>>,
    pending: Vec<u64>,
}

impl<S> Probe<S> {
    pub fn new(inner: S, log: Rc<RefCell<Log>>) -> Self {
        Self {
            inner,
            log,
            pending: Vec::new(),
        }
    }
}

impl<S: Scheduler> Scheduler for Probe<S> {
    fn poll_packet(
        &mut self,
        core: &mut Core,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        let at = now.as_micros();
        {
            let mut log = self.log.borrow_mut();
            for seq in self.pending.drain(..) {
                log.acks.push((seq, at));
            }
        }
        let r = self.inner.poll_packet(core, now, budget, out);
        match r {
            Ok(Some(len)) => {
                let stats = self.inner.stats();
                let mut fragments = Vec::new();
                if let Ok((_, messages)) = parse_packet(&out[..len]) {
                    for m in messages.flatten() {
                        if let Message::Fragment { id, chunk, .. } = m {
                            fragments.push((id, chunk.len() as u64));
                        }
                    }
                }
                self.log.borrow_mut().sends.push(Sent {
                    seq: core.sent(),
                    at,
                    bytes: len as u64 + SEALED_OVERHEAD,
                    base_rto: base_rto(&stats),
                    fragments,
                });
            }
            Err(PollError::SendLimit) => {
                let mut log = self.log.borrow_mut();
                if log.stopped_at.is_none() {
                    log.stopped_at = Some(at);
                }
            }
            _ => {}
        }
        r
    }

    fn next_deadline(&self, core: &Core) -> Option<Time> {
        self.inner.next_deadline(core)
    }

    fn on_receive(&mut self, core: &Core, received: &Received) {
        self.inner.on_receive(core, received);
        self.pending
            .extend(received.acknowledged().map(netcore_proto::Seq::get));
    }

    fn stats(&self) -> SchedulerStats {
        self.inner.stats()
    }
}

/// A flush scheduler at `flush_us`, created at 0.
pub fn flush(core: &Core, flush_us: u64) -> FlushScheduler {
    FlushScheduler::new(
        FlushConfig::new(NonZeroU64::new(flush_us).unwrap()),
        core,
        Time::ZERO,
    )
    .unwrap()
}

// ---- the signal and the trip rule ----------------------------------------------------------

/// One closed measurement interval.
#[derive(Clone, Copy, Debug)]
pub struct Interval {
    pub index: u64,
    pub sent: u64,
    pub lost: u64,
    /// When the breaker can judge it: every packet settled, and every earlier interval closed.
    pub closed_at: u64,
}

impl Interval {
    pub fn loss_ppm(&self) -> u64 {
        self.lost * 1_000_000 / self.sent
    }
}

/// The intervals a log closes by `end` (a packet whose deadline is after `end` and which
/// has no acknowledgement by then is unsettled, and its interval and every later one stay
/// open). Intervals run from the first send to the endpoint's stop; one with no sends is
/// reported with `sent` 0 and never happens while S7 holds.
pub fn intervals(log: &Log, end: u64) -> Vec<Interval> {
    let mut acked: BTreeMap<u64, u64> = BTreeMap::new();
    for &(seq, at) in &log.acks {
        acked.entry(seq).or_insert(at);
    }
    // Fragment id → the seqs that carried it, in send order.
    let mut carriers: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut bins: BTreeMap<u64, (u64, u64, u64, bool)> = BTreeMap::new();
    for s in &log.sends {
        // Spurious: chunk bytes of fragments an earlier, acknowledged packet already carried.
        let mut spurious = 0;
        for &(id, len) in &s.fragments {
            let c = carriers.entry(id).or_default();
            if c.iter().any(|q| acked.contains_key(q)) {
                spurious += len;
            }
            c.push(s.seq);
        }
        let deadline = s.at + s.base_rto + LOSS_GRACE_US;
        let ack = acked.get(&s.seq).copied();
        let (lost, settled_at, settled) = match ack {
            Some(a) if a <= deadline => (false, a, true),
            _ => (true, deadline, deadline <= end),
        };
        let b = bins.entry(s.at / INTERVAL_US).or_insert((0, 0, 0, true));
        b.0 += s.bytes;
        if lost {
            b.1 += s.bytes;
        } else {
            b.1 += spurious;
        }
        b.2 = b.2.max(settled_at);
        b.3 &= settled;
    }
    let (Some(&first), Some(&last)) = (bins.keys().next(), bins.keys().next_back()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut closed = 0;
    for k in first..=last {
        let (sent, lost, settled_at, settled) = bins.get(&k).copied().unwrap_or((0, 0, 0, true));
        if !settled {
            break;
        }
        closed = closed.max(settled_at).max((k + 1) * INTERVAL_US);
        out.push(Interval {
            index: k,
            sent,
            lost,
            closed_at: closed,
        });
    }
    out
}

/// Whether an interval is bad at threshold `t_ppm` (an empty one is not).
pub fn bad(i: &Interval, t_ppm: u64) -> bool {
    i.sent > 0 && i.lost * 1_000_000 >= t_ppm * i.sent
}

/// The longest run of consecutive bad intervals at `t_ppm`.
pub fn longest_run(iv: &[Interval], t_ppm: u64) -> usize {
    let (mut best, mut run) = (0, 0);
    for i in iv {
        if bad(i, t_ppm) {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// The most bad intervals at `t_ppm` among any `w` consecutive closed intervals.
pub fn most_bad_in_window(iv: &[Interval], t_ppm: u64, w: usize) -> usize {
    let flags: Vec<bool> = iv.iter().map(|i| bad(i, t_ppm)).collect();
    let mut best = 0;
    let mut count = 0;
    for (j, &f) in flags.iter().enumerate() {
        count += usize::from(f);
        if j >= w {
            count -= usize::from(flags[j - w]);
        }
        best = best.max(count);
    }
    best
}

/// When the breaker at (`t_ppm`, `n` of `w`) first trips: the close of the interval that
/// brings the bad count among the last `w` to `n`.
pub fn trip_at_window(iv: &[Interval], t_ppm: u64, n: usize, w: usize) -> Option<u64> {
    let flags: Vec<bool> = iv.iter().map(|i| bad(i, t_ppm)).collect();
    let mut count = 0;
    for (j, &f) in flags.iter().enumerate() {
        count += usize::from(f);
        if j >= w {
            count -= usize::from(flags[j - w]);
        }
        if count >= n {
            return Some(iv[j].closed_at);
        }
    }
    None
}

/// The aggregate loss of the `w` intervals ending at `j`, ppm, once `w` have closed.
fn aggregate_at(iv: &[Interval], j: usize, w: usize) -> Option<u64> {
    let from = (j + 1).checked_sub(w)?;
    let (sent, lost) = iv[from..=j]
        .iter()
        .fold((0, 0), |a, i| (a.0 + i.sent, a.1 + i.lost));
    (sent > 0).then(|| lost * 1_000_000 / sent)
}

/// The largest aggregate loss over any `w` consecutive closed intervals, ppm.
pub fn max_aggregate(iv: &[Interval], w: usize) -> u64 {
    (0..iv.len())
        .filter_map(|j| aggregate_at(iv, j, w))
        .max()
        .unwrap_or(0)
}

/// The largest aggregate loss over the last up-to-`w` closed intervals at any point, ppm:
/// what the aggregate rule would see if it also judged a connection younger than `w`
/// intervals (it does not; reported so short runs, which end before `w` intervals close,
/// are still checked against it).
pub fn max_aggregate_partial(iv: &[Interval], w: usize) -> u64 {
    (0..iv.len())
        .filter_map(|j| aggregate_at(iv, j, w.min(j + 1)))
        .max()
        .unwrap_or(0)
}

/// When the breaker's combined rule first trips: the close of the interval at which either
/// `TRIP_INTERVALS` of the last `TRIP_WINDOW` are bad at `THRESHOLD_PPM`, or the aggregate
/// loss of the last `TRIP_WINDOW` reaches `AGGREGATE_PPM`.
pub fn trip_at_rule(iv: &[Interval]) -> Option<u64> {
    let flags: Vec<bool> = iv.iter().map(|i| bad(i, THRESHOLD_PPM)).collect();
    let mut count = 0;
    for (j, &f) in flags.iter().enumerate() {
        count += usize::from(f);
        if j >= TRIP_WINDOW {
            count -= usize::from(flags[j - TRIP_WINDOW]);
        }
        if count >= TRIP_INTERVALS
            || aggregate_at(iv, j, TRIP_WINDOW).is_some_and(|a| a >= AGGREGATE_PPM)
        {
            return Some(iv[j].closed_at);
        }
    }
    None
}

/// The smallest interval loss from the combined rule's trip on, ppm: how far a trip
/// scenario stays above the threshold once the breaker has tripped.
pub fn min_loss_after_trip(iv: &[Interval]) -> Option<u64> {
    let at = trip_at_rule(iv)?;
    iv.iter()
        .filter(|i| i.sent > 0 && i.closed_at >= at)
        .map(Interval::loss_ppm)
        .min()
}

/// The largest interval loss, ppm.
pub fn max_loss(iv: &[Interval]) -> u64 {
    iv.iter()
        .filter(|i| i.sent > 0)
        .map(Interval::loss_ppm)
        .max()
        .unwrap_or(0)
}

// ---- a C6-level link for the scenarios the parameter file cannot express --------------------

/// One direction's impairments: Bernoulli loss by datagram size (one draw per datagram,
/// compared against `small_ppm` or `large_ppm`), optionally only in the lossy part of a
/// duty cycle (an adaptive peer timing its losses, review P1).
#[derive(Clone, Copy, Debug, Default)]
pub struct Dir {
    pub small_ppm: u64,
    pub large_ppm: u64,
    /// A datagram is large when its UDP payload exceeds this.
    pub large_over: u64,
    pub duty: Option<Duty>,
}

/// A duty cycle: the loss applies to datagrams sent in [k × period, k × period + lossy);
/// the rest of each period is clean.
#[derive(Clone, Copy, Debug)]
pub struct Duty {
    pub period_us: u64,
    pub lossy_us: u64,
    /// The cycle's offset: the lossy part is [k × period − phase, …).
    pub phase_us: u64,
    /// Extra one-way delay for large datagrams delivered in the clean part (a peer delaying
    /// its acknowledgements to inside the deadline, review V1).
    pub late_us: u64,
}

impl Dir {
    pub const fn uniform(ppm: u64) -> Self {
        Self {
            small_ppm: ppm,
            large_ppm: ppm,
            large_over: u64::MAX,
            duty: None,
        }
    }
}

/// Periodic submissions on one endpoint.
#[derive(Clone, Copy, Debug)]
pub struct Periodic {
    pub every_us: u64,
    pub bytes: usize,
    pub reliable: bool,
}

/// A link scenario.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub rtt_us: u64,
    /// [endpoint 0, endpoint 1].
    pub flush_us: [u64; 2],
    /// Reliable messages each endpoint submits at the start.
    pub bulk: [Vec<usize>; 2],
    pub periodic: [Vec<Periodic>; 2],
    /// [0 → 1, 1 → 0].
    pub dir: [Dir; 2],
    /// Every datagram either way sent in [start, start + duration) is dropped.
    pub blackout: Option<(u64, u64)>,
    pub horizon_us: u64,
}

/// What a link run produced.
#[derive(Debug, Default)]
pub struct LinkOutcome {
    pub logs: [Log; 2],
    /// Datagram bytes each endpoint sent.
    pub egress: [u64; 2],
    pub end_us: u64,
    /// Submissions refused with `Backpressure` (periodic traffic only).
    pub refused: u64,
}

struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// The C6 `Config` the link uses: every maximum 1 MiB, the C6 parameter file's queues.
pub fn link_config() -> Config {
    Config::new(ConfigParams {
        max_send: 1 << 20,
        max_receive: 1 << 20,
        send_history: 256,
        reliable_queue_bytes: 4 << 20,
        unreliable_queue_bytes: 64 << 10,
    })
    .unwrap()
}

struct Link<'s> {
    sc: &'s Scenario,
    eps: Vec<Endpoint<Probe<FlushScheduler>>>,
    stopped: [bool; 2],
    streams: [Stream; 2],
    /// (arrival, order, datagram id)
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    /// (destination, plaintext)
    datagrams: Vec<Option<(usize, Vec<u8>)>>,
    order: u64,
    out: LinkOutcome,
}

impl Link<'_> {
    fn poll(&mut self, e: usize, now: u64) {
        let mut buf = [0u8; MAX_PLAINTEXT];
        loop {
            if self.stopped[e] {
                return;
            }
            match self.eps[e].poll_packet(
                Time::from_micros(now),
                &mut { SendBudget::UNLIMITED },
                &mut buf,
            ) {
                Ok(Some(len)) => self.transmit(e, now, &buf[..len]),
                Ok(None) => return,
                Err(PollError::SendLimit) => {
                    self.stopped[e] = true;
                    return;
                }
                Err(other) => panic!("{}: endpoint {e} poll at {now}: {other:?}", self.sc.name),
            }
        }
    }

    fn transmit(&mut self, e: usize, now: u64, plaintext: &[u8]) {
        let bytes = plaintext.len() as u64 + SEALED_OVERHEAD;
        self.out.egress[e] += bytes;
        let d = self.sc.dir[e];
        let lossy = d
            .duty
            .is_none_or(|duty| (now + duty.phase_us) % duty.period_us < duty.lossy_us);
        let late = d
            .duty
            .filter(|_| !lossy && bytes > d.large_over)
            .map_or(0, |duty| duty.late_us);
        let ppm = match (lossy, bytes > d.large_over) {
            (false, _) => 0,
            (true, true) => d.large_ppm,
            (true, false) => d.small_ppm,
        };
        let lost = self.streams[e].next() % 1_000_000 < ppm;
        let dark = self
            .sc
            .blackout
            .is_some_and(|(start, dur)| start <= now && now < start + dur);
        if lost || dark {
            return;
        }
        self.datagrams.push(Some((1 - e, plaintext.to_vec())));
        self.queue.push(Reverse((
            now + self.sc.rtt_us / 2 + late,
            self.order,
            self.datagrams.len() - 1,
        )));
        self.order += 1;
    }

    fn deliver(&mut self, now: u64, id: usize) {
        let (to, plaintext) = self.datagrams[id].take().unwrap();
        if self.stopped[to] {
            return;
        }
        if self.eps[to].receive(&plaintext).is_ok() {
            while self.eps[to].poll_delivery().is_some() {}
        }
        self.poll(to, now);
    }

    fn deadline(&self, e: usize) -> Option<u64> {
        if self.stopped[e] {
            return None;
        }
        self.eps[e].next_deadline().map(Time::as_micros)
    }
}

/// Runs a link scenario: C6's driver rule (each delivery at its arrival time, the
/// receiver polled until `Ok(None)` after it, each endpoint polled at its deadline), half
/// the RTT each way, one splitmix64 stream per direction and one draw per datagram. A
/// refused receive (a FATAL) is ignored: honest endpoints produce none.
pub fn run_link(sc: &Scenario, seed: u64) -> LinkOutcome {
    let logs = [
        Rc::new(RefCell::new(Log::default())),
        Rc::new(RefCell::new(Log::default())),
    ];
    let eps: Vec<Endpoint<Probe<FlushScheduler>>> = (0..2)
        .map(|e| {
            let core = Core::new(link_config()).unwrap();
            let s = flush(&core, sc.flush_us[e]);
            Endpoint::with_scheduler(core, Probe::new(s, Rc::clone(&logs[e])))
        })
        .collect();
    let mut link = Link {
        sc,
        eps,
        stopped: [false; 2],
        streams: [
            Stream(seed ^ 0xB4EA_0000_0000_0001),
            Stream(seed ^ 0xB4EA_0000_0000_0002),
        ],
        queue: BinaryHeap::new(),
        datagrams: Vec::new(),
        order: 0,
        out: LinkOutcome::default(),
    };
    for e in 0..2 {
        for (i, &len) in sc.bulk[e].iter().enumerate() {
            link.eps[e]
                .send_reliable(&vec![(i as u8) ^ (e as u8); len])
                .unwrap();
        }
    }
    // Periodic submissions: (next time, endpoint, index).
    let mut periodic: Vec<(u64, usize, usize)> = Vec::new();
    for e in 0..2 {
        for (i, p) in sc.periodic[e].iter().enumerate() {
            periodic.push((p.every_us, e, i));
        }
    }
    let mut now = 0u64;
    link.poll(0, now);
    link.poll(1, now);
    loop {
        let arrival = link.queue.peek().map(|Reverse((t, _, _))| *t);
        let deadlines = [link.deadline(0), link.deadline(1)];
        let next_periodic = periodic.iter().map(|p| p.0).min();
        let Some(t) = [arrival, deadlines[0], deadlines[1], next_periodic]
            .into_iter()
            .flatten()
            .min()
        else {
            break;
        };
        if t > sc.horizon_us || link.stopped.iter().all(|s| *s) {
            break;
        }
        assert!(t >= now, "virtual time went backward");
        now = t;
        while let Some(&Reverse((at, _, id))) = link.queue.peek() {
            if at != now {
                break;
            }
            link.queue.pop();
            link.deliver(now, id);
        }
        for p in &mut periodic {
            if p.0 == now {
                let spec = sc.periodic[p.1][p.2];
                let msg = vec![0x5A; spec.bytes];
                let r = if spec.reliable {
                    link.eps[p.1].send_reliable(&msg).map(|_| ())
                } else {
                    link.eps[p.1].send_unreliable(&msg).map(|_| ())
                };
                if r.is_err() {
                    link.out.refused += 1;
                }
                p.0 += spec.every_us;
            }
        }
        for e in 0..2 {
            if link.deadline(e).is_some_and(|d| d <= now) {
                link.poll(e, now);
            }
        }
    }
    link.out.end_us = now;
    link.out.logs = [logs[0].borrow().clone(), logs[1].borrow().clone()];
    link.out
}
