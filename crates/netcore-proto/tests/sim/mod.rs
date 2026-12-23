//! The exit 9 sans-IO sim (CONTRACTS.md C6 › Scenarios, Acceptance bounds, Driver, Trace
//! predicates, Determinism): a deterministic, virtual-time, seeded two-endpoint link.
//!
//! - **Parameters** come from `docs/m1/c6-scenarios.json`, every row and field.
//! - **Link.** Each datagram takes half the RTT; per direction, a seeded stream decides
//!   loss, reordering (an extra uniform delay) and duplication (a copy with its own extra
//!   delay), five draws per datagram whatever the outcome, so one decision never shifts
//!   another datagram's.
//! - **Blackouts** ((c), (e)) drop every datagram in either direction whose send time t
//!   has start ≤ t < start + duration, start being the send time of the first datagram that
//!   carries the row's start fragment. It is judged on the send time, applied at delivery,
//!   by which time the start is known.
//! - **Hold** ((g)): every packet carrying fragment 0 sent before the lift is dropped; the
//!   lift is 1 s after fragment 1023's first transmission.
//! - **Driver.** Deliveries in arrival order (ties in send order); after each, the
//!   receiving endpoint is polled until `Ok(None)`; then every endpoint whose
//!   `next_deadline` has come is polled until `Ok(None)`. A deadline that does not move
//!   past `now` after such a drain is a livelock and fails the run.
//! - **Predicates** are checked on the transmit trace and on the stats read after every
//!   `poll_packet`, and reported as violations.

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

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, VecDeque};
use std::num::NonZeroU64;

use netcore_proto::reliable::{
    Config, ConfigParams, Core, Endpoint, FlushConfig, FlushScheduler, MAX_PLAINTEXT, Message,
    PollError, SEALED_OVERHEAD, Scheduler, parse_packet, seq_diff,
};
use netcore_proto::{Disposition, SendBudget, Time};
use serde_json::Value;

/// One second, in microseconds.
pub const SECOND: u64 = 1_000_000;
const S7: u64 = 100_000;

/// One endpoint's row parameters.
#[derive(Clone, Debug)]
pub struct Side {
    pub config: Config,
    pub flush_us: u64,
}

/// One direction's impairments.
#[derive(Clone, Copy, Debug, Default)]
pub struct Impair {
    pub loss_ppm: u64,
    pub reorder_ppm: u64,
    pub reorder_us: (u64, u64),
    pub dup_ppm: u64,
    pub dup_us: (u64, u64),
}

/// A row's blackout.
#[derive(Clone, Copy, Debug)]
pub struct Blackout {
    pub duration_us: u64,
    pub start_fragment: u32,
}

/// One parameter-file row.
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    pub scenario: char,
    pub messages: Vec<usize>,
    pub sender: Side,
    pub receiver: Side,
    pub rtt_us: u64,
    pub horizon_us: u64,
    /// [sender → receiver, receiver → sender].
    pub impair: [Impair; 2],
    pub blackout: Option<Blackout>,
    pub seeds: Vec<u32>,
}

fn u(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key}: not an integer"))
}

fn config(v: &Value, sender: bool) -> Config {
    let (max_send, max_receive) = if sender {
        ("maxSenderToReceiver", "maxReceiverToSender")
    } else {
        ("maxReceiverToSender", "maxSenderToReceiver")
    };
    Config::new(ConfigParams {
        max_send: u(v, max_send) as u32,
        max_receive: u(v, max_receive) as u32,
        send_history: u(v, "sendHistory") as u32,
        reliable_queue_bytes: u(v, "reliableQueueBytes") as u32,
        unreliable_queue_bytes: u(v, "unreliableQueueBytes") as u32,
    })
    .expect("the parameter file's Config is valid")
}

fn impair(v: &Value) -> Impair {
    let range = |r: &Value| (r[0].as_u64().unwrap(), r[1].as_u64().unwrap());
    Impair {
        loss_ppm: u(v, "lossPpm"),
        reorder_ppm: u(&v["reorder"], "ppm"),
        reorder_us: range(&v["reorder"]["extraDelayUs"]),
        dup_ppm: u(&v["duplicate"], "ppm"),
        dup_us: range(&v["duplicate"]["extraDelayUs"]),
    }
}

/// Every row of the parameter file.
pub fn load_rows() -> Vec<Row> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/m1/c6-scenarios.json"
    );
    let text = std::fs::read_to_string(path).expect("read the C6 parameter file");
    let doc: Value = serde_json::from_str(&text).expect("parse the C6 parameter file");
    assert_eq!(doc["schema"].as_u64(), Some(1));
    doc["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let side = |key: &str, sender: bool| Side {
                config: config(&r[key]["config"], sender),
                flush_us: u(&r[key], "flushIntervalUs"),
            };
            Row {
                name: r["row"].as_str().unwrap().to_owned(),
                scenario: r["scenario"].as_str().unwrap().chars().next().unwrap(),
                messages: r["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m.as_u64().unwrap() as usize)
                    .collect(),
                sender: side("sender", true),
                receiver: side("receiver", false),
                rtt_us: u(r, "rttUs"),
                horizon_us: u(r, "horizonUs"),
                impair: [
                    impair(&r["impairments"]["senderToReceiver"]),
                    impair(&r["impairments"]["receiverToSender"]),
                ],
                blackout: r["blackout"].as_object().map(|b| Blackout {
                    duration_us: b["durationUs"].as_u64().unwrap(),
                    start_fragment: b["startFragment"].as_u64().unwrap() as u32,
                }),
                seeds: r["seeds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_u64().unwrap() as u32)
                    .collect(),
            }
        })
        .collect()
}

/// splitmix64: each direction's seeded stream.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn chance(&mut self, ppm: u64) -> bool {
        self.next() % 1_000_000 < ppm
    }

    fn uniform(&mut self, (lo, hi): (u64, u64)) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

/// How a run applies the row's impairments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Impairments, blackout and hold, from this seed.
    Impaired(u32),
    /// The T₀ run: the row's flush intervals and RTT with no loss, reordering,
    /// duplication, blackout or hold.
    Clean,
}

/// One transmitted datagram, for the determinism comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    pub at: u64,
    pub from: usize,
    pub plaintext: Vec<u8>,
}

/// A run's outcome.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Per message, the time from the start to its delivery.
    pub delivered: Vec<Option<u64>>,
    pub trace: Vec<Transmit>,
    /// Chunk bytes of every fragment transmission.
    pub fragment_bytes: u64,
    /// Per endpoint, (send time, datagram bytes).
    pub egress: [Vec<(u64, u64)>; 2],
    /// (g): the hold's length as applied, from the start until it lifts.
    pub hold_us: Option<u64>,
    /// (c), (e): the blackout's length as applied, from the start until it lifts
    /// (erratum C-E2).
    pub blackout_us: Option<u64>,
    /// Per endpoint, when its `poll_packet` returned `SendLimit`.
    pub send_limit_at: [Option<u64>; 2],
    /// The sender's highest RTO before its S2 close, or before the run ended.
    pub sender_max_rto: u64,
    /// When the run ended.
    pub end_us: u64,
    pub violations: Vec<String>,
}

struct InFlightDatagram {
    to: usize,
    sent_at: u64,
    /// The sender's unwrapped seq and its newest accepted remote seq at sealing.
    seq: u64,
    ack_unwrapped: u64,
    plaintext: Vec<u8>,
}

#[derive(Default)]
struct FragTrack {
    first_tx: Option<u64>,
    prev: Option<(u64, u64, u64)>, // (time, samples after that call, rto after that call)
}

struct EndpointTrack {
    sends: Vec<u64>,
    empties: Vec<u64>,
    receipts: Vec<u64>,
    since_send: u32,
    newest_accepted: Option<u64>,
    stats_rto: u64,
    stats_samples: u64,
    stats_timeouts: u64,
    stopped: bool,
    frags: std::collections::BTreeMap<u32, FragTrack>,
}

impl EndpointTrack {
    fn new(rto: u64) -> Self {
        Self {
            sends: Vec::new(),
            empties: Vec::new(),
            receipts: Vec::new(),
            since_send: 0,
            newest_accepted: None,
            stats_rto: rto,
            stats_samples: 0,
            stats_timeouts: 0,
            stopped: false,
            frags: std::collections::BTreeMap::new(),
        }
    }
}

/// Message `i`'s bytes.
///
/// The bytes vary with the offset (the pattern repeats only every 65,536 bytes) and with the
/// message, so a chunk swapped, repeated or dropped inside a message, or a message
/// delivered in another's place, never compares equal.
pub fn message(i: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|j| (i.wrapping_mul(131) ^ j.wrapping_mul(7) ^ (j >> 8)) as u8)
        .collect()
}

/// C-E8's collapse trace predicate, on the sender: after the timeout count rises, until a
/// fragment-carrying sender packet sent from that call on is acknowledged, at most one
/// fragment-carrying sender packet is in flight (neither acknowledged nor declared lost).
///
/// The sim cannot see the scheduler's own loss declarations, so it bounds them below: a
/// packet P is still in flight when another fragment-carrying packet goes out unless P was
/// acknowledged or at least B has passed since P was sent, where B is the smallest RTO the
/// stats reported from the call that sent P to the call that sends the new one (the RTO read
/// after a call that backed off counts at half, since that call may have used the RTO
/// before its doubling). C6 declares loss at RTO plus a grace, so a conforming scheduler
/// never sends inside B, and a burst of a window during a collapse always does.
#[derive(Default)]
struct CollapseCheck {
    /// Per sender `poll_packet` call: the RTO read after it, adjusted as above.
    rto_floor: Vec<u64>,
    /// The sender's fragment-carrying packets not known acknowledged: (seq, sent, call).
    unacked: VecDeque<(u64, u64, usize)>,
    /// Every fragment-carrying sender seq.
    fragment_seqs: BTreeSet<u64>,
    /// While a collapse lasts, the first seq sent from the call whose timeout began it.
    from: Option<u64>,
}

impl CollapseCheck {
    /// After each sender call: its RTO reading, whether the timeout count rose, and the seq
    /// the call sent (or would send next).
    fn on_call(&mut self, rto: u64, rose: bool, first_seq: u64) {
        self.rto_floor.push(if rose { rto / 2 } else { rto });
        if rose && self.from.is_none() {
            self.from = Some(first_seq);
        }
    }

    /// A fragment-carrying sender packet goes out at `now`; returns a violation, if any.
    fn on_fragment_packet(&mut self, seq: u64, now: u64) -> Option<String> {
        let call = self.rto_floor.len() - 1;
        self.fragment_seqs.insert(seq);
        self.unacked.retain(|&(_, at, _)| at + 60 * SECOND >= now);
        let mut violation = None;
        if self.from.is_some() {
            // Walk the unacknowledged packets newest first, widening the RTO minimum.
            let mut floor = self.rto_floor[call];
            let mut next = call;
            for &(p_seq, at, p_call) in self.unacked.iter().rev() {
                while next > p_call {
                    next -= 1;
                    floor = floor.min(self.rto_floor[next]);
                }
                if now < at + floor {
                    violation = Some(format!(
                        "collapse: fragment-carrying seq {seq} at {now} while seq {p_seq} \
                         (sent {at}, RTO floor {floor}) was in flight"
                    ));
                    break;
                }
            }
        }
        self.unacked.push_back((seq, now, call));
        violation
    }

    /// A sender seq was acknowledged.
    fn on_ack(&mut self, seq: u64) {
        self.unacked.retain(|&(s, _, _)| s != seq);
        if self.fragment_seqs.contains(&seq) && self.from.is_some_and(|f| seq >= f) {
            self.from = None;
        }
    }
}

struct Sim<'r, S: Scheduler> {
    row: &'r Row,
    mode: Mode,
    eps: [Endpoint<S>; 2],
    track: [EndpointTrack; 2],
    streams: [Stream; 2],
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    datagrams: Vec<Option<InFlightDatagram>>,
    order: u64,
    blackout_start: Option<u64>,
    hold_lift: Option<u64>,
    expected: Vec<Vec<u8>>,
    next_delivery: usize,
    /// When the last message was delivered.
    complete_at: Option<u64>,
    /// The driver's current time.
    now: u64,
    mutant: DeliveryMutant,
    out: Outcome,
    collapse: CollapseCheck,
}

/// Runs one row in one mode with the flush scheduler.
pub fn run(row: &Row, mode: Mode) -> Outcome {
    run_with(row, mode, flush_scheduler)
}

/// The production scheduler for one side of a row.
pub fn flush_scheduler(core: &Core, side: &Side) -> FlushScheduler {
    let flush = FlushConfig::new(NonZeroU64::new(side.flush_us).unwrap());
    FlushScheduler::new(flush, core, Time::ZERO).unwrap()
}

/// Runs one row in one mode with schedulers from `make` (the positive controls plug in
/// misbehaving ones here).
pub fn run_with<S: Scheduler>(row: &Row, mode: Mode, make: impl Fn(&Core, &Side) -> S) -> Outcome {
    run_mutant(row, mode, DeliveryMutant::None, make)
}

/// What the sim sees of each delivery: the core's output, or a mutant of it (the positive
/// controls for the exactly-once, intact, in-order check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryMutant {
    /// The core's deliveries as they are.
    None,
    /// The last byte of every delivered message flipped.
    FlipLast,
    /// Every message delivered twice.
    Twice,
    /// The first two 1,163-byte chunks of every message at least that long swapped, as a
    /// reassembly that put two fragments out of order would.
    SwapChunks,
}

/// [`run_with`], with the core's deliveries passed through `mutant`.
pub fn run_mutant<S: Scheduler>(
    row: &Row,
    mode: Mode,
    mutant: DeliveryMutant,
    make: impl Fn(&Core, &Side) -> S,
) -> Outcome {
    let endpoint = |side: &Side| {
        let core = Core::new(side.config).unwrap();
        let scheduler = make(&core, side);
        Endpoint::with_scheduler(core, scheduler)
    };
    let mut eps = [endpoint(&row.sender), endpoint(&row.receiver)];
    let rto0 = eps[0].stats().scheduler.rto_us.unwrap();
    let seed = match mode {
        Mode::Impaired(s) => u64::from(s),
        Mode::Clean => 0,
    };
    let mut out = Outcome {
        delivered: vec![None; row.messages.len()],
        ..Outcome::default()
    };
    let expected: Vec<Vec<u8>> = row
        .messages
        .iter()
        .enumerate()
        .map(|(i, &len)| message(i, len))
        .collect();
    for m in &expected {
        if let Err(e) = eps[0].send_reliable(m) {
            out.violations.push(format!("submission refused: {e:?}"));
            return out;
        }
    }
    let mut sim = Sim {
        row,
        mode,
        eps,
        track: [EndpointTrack::new(rto0), EndpointTrack::new(rto0)],
        streams: [
            Stream(seed ^ 0x5E4D_0000_0000_0001),
            Stream(seed ^ 0x2EC0_0000_0000_0002),
        ],
        queue: BinaryHeap::new(),
        datagrams: Vec::new(),
        order: 0,
        blackout_start: None,
        hold_lift: None,
        expected,
        next_delivery: 0,
        complete_at: None,
        now: 0,
        mutant,
        out,
        collapse: CollapseCheck::default(),
    };
    sim.drive();
    sim.finish()
}

impl<S: Scheduler> Sim<'_, S> {
    fn impaired(&self) -> bool {
        matches!(self.mode, Mode::Impaired(_))
    }

    /// (h) ends at the sender's S2 close. The others end once every message is delivered
    /// and the sender holds no unacknowledged fragment (at most 5 s later), so a duplicate
    /// delivered by a late retransmission is still seen and fails the run.
    fn done(&self) -> bool {
        if self.row.scenario == 'h' {
            return self.out.send_limit_at[0].is_some();
        }
        let Some(complete) = self.complete_at else {
            return false;
        };
        !self.eps[0].core().has_reliable_pending() || self.now >= complete + 5 * SECOND
    }

    fn drive(&mut self) {
        let mut now = 0u64;
        self.poll(0, now);
        self.poll(1, now);
        while !self.done() && self.out.violations.is_empty() {
            let next_arrival = self.queue.peek().map(|Reverse((t, _, _))| *t);
            let deadlines = [self.deadline(0), self.deadline(1)];
            let Some(t) = [next_arrival, deadlines[0], deadlines[1]]
                .into_iter()
                .flatten()
                .min()
            else {
                self.out.violations.push("no event pending".into());
                break;
            };
            if t > self.row.horizon_us {
                break;
            }
            assert!(t >= now, "virtual time went backward");
            now = t;
            self.now = now;
            while let Some(&Reverse((at, _, id))) = self.queue.peek() {
                if at != now {
                    break;
                }
                self.queue.pop();
                let d = self.datagrams[id].take().unwrap();
                self.deliver(now, d);
                if self.done() || !self.out.violations.is_empty() {
                    break;
                }
            }
            for e in 0..2 {
                if !self.done() && self.deadline(e).is_some_and(|d| d <= now) {
                    self.poll(e, now);
                }
            }
        }
        self.out.end_us = now;
    }

    fn deadline(&self, e: usize) -> Option<u64> {
        if self.track[e].stopped {
            return None;
        }
        self.eps[e].next_deadline().map(Time::as_micros)
    }

    fn deliver(&mut self, now: u64, d: InFlightDatagram) {
        if let (Some(start), Some(b)) = (self.blackout_start, self.row.blackout)
            && self.impaired()
            && start <= d.sent_at
            && d.sent_at < start + b.duration_us
        {
            return;
        }
        let to = d.to;
        if self.track[to].stopped {
            return;
        }
        // The diff16 invariant: every diff16 the receiver computes equals the difference of
        // the unwrapped values.
        let header = parse_packet(&d.plaintext).unwrap().0;
        let newest = match self.track[to].newest_accepted {
            None => true,
            Some(r) => {
                let wrapped = i64::from(seq_diff(header.seq, (r & 0xFFFF) as u16));
                let diff = d.seq as i64 - r as i64;
                if wrapped != diff {
                    self.out
                        .violations
                        .push(format!("diff16({}, {r}) = {wrapped}, not {diff}", d.seq));
                }
                diff > 0
            }
        };
        let n = self.eps[to].core().sent();
        let received = self.eps[to].receive(&d.plaintext).unwrap();
        let disp = received.disposition();
        if to == 0 {
            for s in received.acknowledged() {
                self.collapse.on_ack(s.get());
            }
        }
        if newest && disp == Disposition::Accept {
            let back = i64::from(seq_diff((n & 0xFFFF) as u16, header.ack));
            let unwrapped = n as i64 - d.ack_unwrapped as i64;
            if back != unwrapped {
                self.out
                    .violations
                    .push(format!("ack diff16 at n={n}: {back}, not {unwrapped}"));
            }
        }
        match disp {
            Disposition::Accept => {
                let t = &mut self.track[to];
                if t.newest_accepted.is_none_or(|r| d.seq > r) {
                    t.newest_accepted = Some(d.seq);
                }
            }
            Disposition::IgnoreAfterAuth => {}
            other => {
                self.out.violations.push(format!(
                    "endpoint {to} receive at {now}: {other:?} ({:?})",
                    received.outcome()
                ));
                return;
            }
        }
        // S7: a send after at most 16 received Data packets.
        let t = &mut self.track[to];
        t.receipts.push(now);
        t.since_send += 1;
        if t.since_send > 16 {
            self.out.violations.push(format!(
                "S7: endpoint {to} received 17 packets without sending at {now}"
            ));
        }
        // Exactly once, intact and in order: each delivery must be the next message
        // submitted, byte for byte; anything else, or anything more, fails the run.
        while let Some(del) = self.eps[to].poll_delivery() {
            let mut got = vec![del.bytes().to_vec()];
            match self.mutant {
                DeliveryMutant::None => {}
                DeliveryMutant::FlipLast => {
                    if let Some(b) = got[0].last_mut() {
                        *b ^= 1;
                    }
                }
                DeliveryMutant::Twice => got.push(got[0].clone()),
                DeliveryMutant::SwapChunks => {
                    const CHUNK: usize = 1163;
                    if got[0].len() >= 2 * CHUNK {
                        let (a, b) = got[0].split_at_mut(CHUNK);
                        a.swap_with_slice(&mut b[..CHUNK]);
                    }
                }
            }
            for bytes in got {
                let k = self.next_delivery;
                if to != 1 || k >= self.expected.len() || bytes != self.expected[k] {
                    self.out
                        .violations
                        .push(format!("unexpected delivery at endpoint {to} (#{k})"));
                    return;
                }
                self.out.delivered[k] = Some(now);
                self.next_delivery += 1;
                if self.next_delivery == self.expected.len() {
                    self.complete_at = Some(now);
                }
            }
        }
        self.poll(to, now);
    }

    fn poll(&mut self, e: usize, now: u64) {
        let mut buf = [0u8; MAX_PLAINTEXT];
        loop {
            if self.track[e].stopped {
                return;
            }
            let r = self.eps[e].poll_packet(
                Time::from_micros(now),
                &mut { SendBudget::UNLIMITED },
                &mut buf,
            );
            let rose = self.check_stats(e, now);
            if e == 0 {
                let sent = self.eps[0].core().sent();
                let first = if matches!(r, Ok(Some(_))) {
                    sent
                } else {
                    sent + 1
                };
                let rto = self.eps[0].stats().scheduler.rto_us.unwrap();
                self.collapse.on_call(rto, rose, first);
            }
            match r {
                Ok(Some(len)) => self.transmit(e, now, buf[..len].to_vec()),
                Ok(None) => break,
                Err(PollError::SendLimit) => {
                    self.track[e].stopped = true;
                    self.out.send_limit_at[e] = Some(now);
                    return;
                }
                Err(other) => {
                    self.out
                        .violations
                        .push(format!("endpoint {e} poll at {now}: {other:?}"));
                    self.track[e].stopped = true;
                    return;
                }
            }
        }
        if let Some(d) = self.deadline(e)
            && d <= now
        {
            self.out
                .violations
                .push(format!("livelock: endpoint {e} deadline {d} at {now}"));
        }
    }

    /// S9 (4)'s first lower bound, on the stats read after every call.
    fn check_stats(&mut self, e: usize, now: u64) -> bool {
        let s = self.eps[e].stats().scheduler;
        let rto = s.rto_us.unwrap();
        let t = &mut self.track[e];
        let rose = s.timeouts > t.stats_timeouts;
        if s.timeouts > t.stats_timeouts
            && s.rtt_samples == t.stats_samples
            && rto < (2 * t.stats_rto).min(60 * SECOND)
        {
            self.out.violations.push(format!(
                "S9(4): endpoint {e} timeout at {now} took RTO {} -> {rto}",
                t.stats_rto
            ));
        }
        t.stats_rto = rto;
        t.stats_samples = s.rtt_samples;
        t.stats_timeouts = s.timeouts;
        if e == 0 && self.out.send_limit_at[0].is_none() {
            self.out.sender_max_rto = self.out.sender_max_rto.max(rto);
        }
        rose
    }

    fn transmit(&mut self, e: usize, now: u64, plaintext: Vec<u8>) {
        let (header, messages) = parse_packet(&plaintext).unwrap();
        let seq = self.eps[e].core().sent();
        // S1 and S10, by inspection of what the core wrote.
        let t = &mut self.track[e];
        if u64::from(header.seq) != seq & 0xFFFF {
            self.out
                .violations
                .push(format!("S1: endpoint {e} seq {seq}"));
        }
        let ack_unwrapped = t.newest_accepted.unwrap_or(0);
        if u64::from(header.ack) != ack_unwrapped & 0xFFFF {
            self.out.violations.push(format!("S10: endpoint {e} ack"));
        }
        if plaintext.len() > MAX_PLAINTEXT {
            self.out.violations.push("S6: oversize datagram".into());
        }
        t.sends.push(now);
        t.since_send = 0;
        let stats = self.eps[e].stats().scheduler;
        let (samples, rto) = (stats.rtt_samples, stats.rto_us.unwrap());
        let mut empty = true;
        let mut carries_head = false;
        let mut first_1023 = false;
        let mut start_fragment = false;
        let mut fragment_count = 0usize;
        for m in messages {
            empty = false;
            let Message::Fragment { id, chunk, .. } = m.unwrap() else {
                continue;
            };
            fragment_count += 1;
            self.out.fragment_bytes += chunk.len() as u64;
            carries_head |= id == 0;
            start_fragment |= self.row.blackout.is_some_and(|b| b.start_fragment == id);
            let f = t.frags.entry(id).or_default();
            match f.first_tx {
                None => {
                    f.first_tx = Some(now);
                    first_1023 |= id == 1023;
                }
                Some(first) => {
                    // S9 (1).
                    if samples == 0 && now < first + SECOND {
                        self.out.violations.push(format!(
                            "S9(1): fragment {id} retransmitted at {now}, first sent {first}"
                        ));
                    }
                    // S9 (4)'s second lower bound.
                    if let Some((prev, prev_samples, prev_rto)) = f.prev
                        && prev_samples == samples
                        && now < prev + prev_rto
                    {
                        self.out.violations.push(format!(
                            "S9(4): fragment {id} resent at {now}, {prev} + RTO {prev_rto}"
                        ));
                    }
                }
            }
            f.prev = Some((now, samples, rto));
        }
        if empty {
            t.empties.push(now);
        }
        if e == 0
            && fragment_count > 0
            && let Some(v) = self.collapse.on_fragment_packet(seq, now)
        {
            self.out.violations.push(v);
        }
        self.out.egress[e].push((now, plaintext.len() as u64 + SEALED_OVERHEAD));
        self.out.trace.push(Transmit {
            at: now,
            from: e,
            plaintext: plaintext.clone(),
        });
        let impaired = self.impaired();
        if impaired && e == 0 {
            if start_fragment && self.blackout_start.is_none() {
                self.blackout_start = Some(now);
                self.out.blackout_us = self.row.blackout.map(|b| now + b.duration_us);
            }
            if self.row.scenario == 'g' && first_1023 && self.hold_lift.is_none() {
                self.hold_lift = Some(now + SECOND);
                self.out.hold_us = self.hold_lift;
            }
        }
        // The link: five draws per datagram from the direction's stream.
        let imp = self.row.impair[e];
        let s = &mut self.streams[e];
        let lost = s.chance(imp.loss_ppm);
        let reorder = s.chance(imp.reorder_ppm);
        let reorder_by = s.uniform(imp.reorder_us);
        let dup = s.chance(imp.dup_ppm);
        let dup_by = s.uniform(imp.dup_us);
        if !impaired {
            self.schedule(
                e,
                now,
                now + self.row.rtt_us / 2,
                seq,
                ack_unwrapped,
                plaintext,
            );
            return;
        }
        if self.row.scenario == 'g'
            && e == 0
            && carries_head
            && self.hold_lift.is_none_or(|lift| now < lift)
        {
            return;
        }
        if lost {
            return;
        }
        let arrival = now + self.row.rtt_us / 2 + if reorder { reorder_by } else { 0 };
        if dup {
            self.schedule(
                e,
                now,
                arrival + dup_by,
                seq,
                ack_unwrapped,
                plaintext.clone(),
            );
        }
        self.schedule(e, now, arrival, seq, ack_unwrapped, plaintext);
    }

    fn schedule(
        &mut self,
        from: usize,
        sent_at: u64,
        at: u64,
        seq: u64,
        ack_unwrapped: u64,
        plaintext: Vec<u8>,
    ) {
        let id = self.datagrams.len();
        self.datagrams.push(Some(InFlightDatagram {
            to: 1 - from,
            sent_at,
            seq,
            ack_unwrapped,
            plaintext,
        }));
        self.queue.push(Reverse((at, self.order, id)));
        self.order += 1;
    }

    fn finish(mut self) -> Outcome {
        let end = self.out.end_us;
        for e in 0..2 {
            let flush = if e == 0 {
                self.row.sender.flush_us
            } else {
                self.row.receiver.flush_us
            };
            let stop = self.out.send_limit_at[e].unwrap_or(end);
            let mut v = s7_and_empty_violations(&self.track[e], e, flush.min(S7), stop);
            self.out.violations.append(&mut v);
        }
        self.out
    }
}

/// S7's time clauses and the empty-packet rule over one endpoint's trace, up to `stop`.
fn s7_and_empty_violations(t: &EndpointTrack, e: usize, window: u64, stop: u64) -> Vec<String> {
    let mut v = Vec::new();
    // Clause 1: at least every 100 ms, from the start (the first Data packet within 100 ms
    // of creation) to the end.
    let mut last = 0u64;
    for &s in t.sends.iter().chain(std::iter::once(&stop)) {
        if s > last + S7 {
            v.push(format!("S7: endpoint {e} silent from {last} to {s}"));
        }
        last = last.max(s);
    }
    if t.sends.first().is_none_or(|&f| f > S7) {
        v.push(format!("S7: endpoint {e} first send late"));
    }
    // Clause 2: within 100 ms of each receipt.
    for &r in &t.receipts {
        if r + S7 > stop {
            continue;
        }
        let i = t.sends.partition_point(|&s| s < r);
        if t.sends.get(i).is_none_or(|&s| s > r + S7) {
            v.push(format!(
                "S7: endpoint {e} did not answer the receipt at {r}"
            ));
        }
    }
    if let Some(m) = empty_rule_violation(&t.empties, &t.receipts, window) {
        v.push(format!("empty-packet rule: endpoint {e} {m}"));
    }
    v
}

/// C6's empty-packet rule over every half-open window `[x, x + window)`: at most one empty
/// packet plus one per receipt inside it. The counts change only at events, so the
/// candidate windows are those starting at an empty packet, just after a receipt, or just
/// after an empty packet enters at the window's end. A start may lie before 0 (signed): a
/// window `[x + 1 − window, x + 1)` near the start of a run still ends at `x + 1`, and
/// clamping its start to 0 would also stretch its end and count receipts past it.
pub fn empty_rule_violation(empties: &[u64], receipts: &[u64], window: u64) -> Option<String> {
    let window = i128::from(window);
    let count = |xs: &[u64], from: i128| {
        let lo = xs.partition_point(|&a| i128::from(a) < from);
        let hi = xs.partition_point(|&a| i128::from(a) < from + window);
        hi - lo
    };
    let candidates = empties
        .iter()
        .map(|&x| i128::from(x))
        .chain(receipts.iter().map(|&r| i128::from(r) + 1))
        .chain(empties.iter().map(|&x| i128::from(x) + 1 - window));
    for x in candidates {
        let e = count(empties, x);
        let r = count(receipts, x);
        if e > 1 + r {
            return Some(format!(
                "sent {e} empty packets in [{x}, {}) with {r} receipts",
                x + window
            ));
        }
    }
    None
}

/// The busiest 1 s window of datagram bytes.
pub fn busiest_second(egress: &[(u64, u64)]) -> u64 {
    let mut best = 0;
    let mut sum = 0;
    let mut lo = 0;
    for &(t, b) in egress {
        sum += b;
        while egress[lo].0 + SECOND <= t {
            sum -= egress[lo].1;
            lo += 1;
        }
        best = best.max(sum);
    }
    best
}

/// C6's F for each message: Σ ⌈bytes ÷ 1159⌉ over it and every message before it.
pub fn f_values(messages: &[usize]) -> Vec<u64> {
    let mut f = 0;
    messages
        .iter()
        .map(|&m| {
            f += (m as u64).div_ceil(1159);
            f
        })
        .collect()
}

/// The largest chunk any fragment carries, so the fewest fragments a transfer can have.
const LARGEST_CHUNK: u64 = 1163;

impl Impair {
    fn none(&self) -> bool {
        self.loss_ppm == 0
            && self.reorder_ppm == 0
            && self.reorder_us == (0, 0)
            && self.dup_ppm == 0
            && self.dup_us == (0, 0)
    }
}

/// Every way `rows` departs from the Scenario definitions C6 fixes (erratum C-E8's
/// parameter-file check). Queue bounds and maxima are not checked here: a row that breaks
/// them fails loudly at `Config::new` or at submission.
pub fn definition_violations(rows: &[Row]) -> Vec<String> {
    let mut v = Vec::new();
    let mut bad = |row: &Row, what: &str| v.push(format!("row {}: {what}", row.name));
    let c10 = Impair {
        loss_ppm: 100_000,
        reorder_ppm: 100_000,
        reorder_us: (0, 50_000),
        dup_ppm: 20_000,
        dup_us: (0, 50_000),
    };
    let same = |a: &Impair, b: &Impair| {
        (a.loss_ppm, a.reorder_ppm, a.reorder_us, a.dup_ppm, a.dup_us)
            == (b.loss_ppm, b.reorder_ppm, b.reorder_us, b.dup_ppm, b.dup_us)
    };
    let mut a_flushes = BTreeSet::new();
    let mut b_flushes = BTreeSet::new();
    for row in rows {
        let total: u64 = row.messages.iter().map(|&m| m as u64).sum();
        let fragments = total.div_ceil(LARGEST_CHUNK);
        let clean = row.impair.iter().all(Impair::none) && row.blackout.is_none();
        match row.scenario {
            'a' => {
                if row.messages != [1 << 20] {
                    bad(row, "(a) sends one 1 MiB message");
                }
                if row.rtt_us != 500_000 {
                    bad(row, "(a) runs at 500 ms RTT");
                }
                if row
                    .impair
                    .iter()
                    .any(|i| i.loss_ppm != 100_000 || i.reorder_ppm != 0 || i.dup_ppm != 0)
                {
                    bad(row, "(a) is 10% loss each way and nothing else");
                }
                if row.blackout.is_some() {
                    bad(row, "(a) has no blackout");
                }
                if row.sender.flush_us != row.receiver.flush_us {
                    bad(row, "(a) flushes both endpoints alike");
                }
                a_flushes.insert(row.sender.flush_us);
            }
            'b' => {
                if row.sender.flush_us != 5_000 {
                    bad(row, "(b)'s sender flushes every 5 ms");
                }
                b_flushes.insert(row.receiver.flush_us);
                if !clean {
                    bad(row, "(b) has no impairment (its T0 is the run itself)");
                }
            }
            'c' | 'e' => match row.blackout {
                Some(b)
                    if b.duration_us == 3 * SECOND && u64::from(b.start_fragment) < fragments => {}
                _ => bad(row, "a 3 s blackout starting at a fragment of the transfer"),
            },
            'd' => {
                if row.rtt_us != 2_500_000 {
                    bad(row, "(d) runs at 2.5 s RTT");
                }
                if total < 4 * 256 * LARGEST_CHUNK {
                    bad(row, "(d)'s messages total at least 1,190,912 bytes");
                }
                if !clean {
                    bad(row, "(d) has no impairment (its T0 is the run itself)");
                }
            }
            'f' => {
                if row.sender.config.send_history() <= 256 {
                    bad(row, "(f)'s send history exceeds 256");
                }
                if !clean {
                    bad(row, "(f) has no impairment (its T0 is the run itself)");
                }
            }
            'g' => {
                if total <= 1024 * LARGEST_CHUNK {
                    bad(row, "(g)'s messages total more than 1,190,912 bytes");
                }
            }
            'h' => {
                if row.sender.flush_us != 100_000 || row.receiver.flush_us != 100_000 {
                    bad(row, "(h) flushes both endpoints every 100 ms");
                }
                if row.impair[0].loss_ppm != 1_000_000 || !row.impair[1].none() {
                    bad(
                        row,
                        "(h) black-holes sender to receiver and leaves the reverse clean",
                    );
                }
                if row.messages.len() != 1 || row.messages[0] > 1159 || row.blackout.is_some() {
                    bad(row, "(h) sends one single-fragment message");
                }
            }
            other => bad(row, &format!("unknown scenario {other}")),
        }
        if row.scenario == 'e'
            && (row.rtt_us != 500_000 || !row.impair.iter().all(|i| same(i, &c10)))
        {
            bad(row, "(e) takes C10's impairment values and 500 ms RTT");
        }
    }
    if a_flushes != BTreeSet::from([5_000, 33_000]) {
        v.push(format!(
            "(a) flushes every 5 ms and every 33 ms, not {a_flushes:?}"
        ));
    }
    if b_flushes != BTreeSet::from([33_000, 100_000]) {
        v.push(format!(
            "(b)'s receivers flush at 33 ms and 100 ms, not {b_flushes:?}"
        ));
    }
    v
}
