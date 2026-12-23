//! The lockstep client (C15 › Lockstep client): its configuration domains, the State and the
//! Confirm (confirmed-state stepping, held rows, the window), hash reports and their repeats,
//! the FATAL checks, the terminal fault, lead control (the clock, catch-up, the room cap, the
//! error gauge), input redundancy and the heartbeat.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use core::num::NonZeroU32;

use netcore_base::codec::Writer;
use netcore_base::hash::fnv1a32;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::{Arena, ArenaInput, ArenaState, Axis};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, SimError, Simulation, Slot, StateCodec, Tick};

use super::*;
use crate::wire::testsims::{RefusingState, SizedState, TestSim, Wide};
use crate::wire::{
    ConfirmBody, HashReport, INPUTS, InputStorage, Reason, StateHeader, TickRate, decode_inputs,
    encode_confirm, encode_state,
};

/// The client's link: records sends, reports `stats`, refuses on request.
#[derive(Debug, Default)]
struct Link {
    sent: Vec<Vec<u8>>,
    stats: Option<LinkStats>,
    refuse: bool,
}

impl MessageLink for Link {
    type Peer = ();

    fn send(&mut self, (): (), reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        assert_eq!(reliability, Reliability::Unreliable);
        if self.refuse {
            return Err(SendError::Backpressure);
        }
        self.sent.push(msg.to_vec());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        self.stats
    }

    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }

    fn close(
        &mut self,
        _peer: (),
        _reason: netcore_proto::link::ModelClose,
    ) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: (),
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        self.send(peer, Reliability::Reliable, &whole)
    }
}

/// A decoded Inputs: (acknowledgement, start tick, inputs, hash report).
type Sent4 = (Option<Tick>, u32, Vec<ArenaInput>, Option<HashReport>);

fn inputs(msg: &[u8]) -> Sent4 {
    let mut st = InputStorage::new(neutral());
    let m = decode_inputs(&ArenaInputCodec, msg, &mut st).unwrap();
    (m.confirmed, m.start_tick, m.inputs.to_vec(), m.hash)
}

fn pc(n: u8) -> PlayerCount {
    PlayerCount::new(n).unwrap()
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

fn at(us: u64) -> Time {
    Time::from_micros(us)
}

fn neutral() -> ArenaInput {
    Arena::new().neutral_input()
}

fn input(dx: Axis) -> ArenaInput {
    ArenaInput {
        dx,
        dy: Axis::Zero,
        boost: false,
    }
}

fn state_bytes(s: &ArenaState) -> Vec<u8> {
    let mut buf = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    ArenaStateCodec.encode(s, &mut w).unwrap();
    w.written().unwrap().to_vec()
}

/// A State at `t` for slot 0 of `players`, at 60 Hz with hash interval `interval`.
fn state_msg(players: u8, sim_players: u8, t: Option<u32>, interval: u32) -> (Vec<u8>, ArenaState) {
    let s = Arena::new().create(9, pc(sim_players)).unwrap();
    let h = StateHeader {
        reason: Reason::Start,
        slot: Slot::new(0).unwrap(),
        player_count: pc(players),
        tick_rate: TickRate::new(60).unwrap(),
        hash_interval: NonZeroU32::new(interval).unwrap(),
        tick: t.map(tick),
    };
    let mut buf = vec![0_u8; 4096];
    let mut w = Writer::new(&mut buf);
    encode_state(
        &ArenaInputCodec,
        &mut w,
        &h,
        &vec![neutral(); usize::from(players)],
        &state_bytes(&s),
    )
    .unwrap();
    (w.written().unwrap().to_vec(), s)
}

fn confirm_msg(
    highest: Option<u32>,
    head: Option<u32>,
    start: u32,
    rows: &[Vec<ArenaInput>],
) -> Vec<u8> {
    let mut body_buf = vec![0_u8; 1076];
    let mut body = ConfirmBody::new(&mut body_buf);
    let mut prev: Option<&[ArenaInput]> = None;
    for row in rows {
        assert!(body.push_row(&ArenaInputCodec, row, prev).unwrap());
        prev = Some(row);
    }
    let mut buf = vec![0_u8; 1167];
    let mut w = Writer::new(&mut buf);
    encode_confirm(&mut w, highest.map(tick), head.map(tick), start, &body).unwrap();
    w.written().unwrap().to_vec()
}

fn client() -> Client<Arena> {
    Client::new(Arena::new(), ClientConfig::new()).unwrap()
}

fn hash_of(s: &ArenaState) -> u32 {
    fnv1a32(&state_bytes(s))
}

#[test]
fn config_defaults_are_ts_and_setters_refuse_outside_the_domain() {
    let c = ClientConfig::new();
    assert_eq!(c.input_delay_ticks(), 1);
    assert_eq!(c.max_prediction_ticks(), None);
    assert_eq!(c.history_ticks(), 512);
    assert_eq!(c.hash_repeats().get(), 3);
    assert_eq!(c.input_heartbeat_us().get(), 50_000);
    assert_eq!(c.with_input_delay_ticks(65), Err(ClientError::Config));
    assert_eq!(c.with_input_delay_ticks(0).unwrap().input_delay_ticks(), 0);
    for p in [0, 257] {
        assert_eq!(
            c.with_max_prediction_ticks(p),
            Err(ClientError::Config),
            "{p}"
        );
    }
    assert_eq!(
        c.with_max_prediction_ticks(256)
            .unwrap()
            .max_prediction_ticks()
            .unwrap()
            .get(),
        256
    );
    for h in [0, 32, 100, 1 << 17] {
        assert_eq!(c.with_history_ticks(h), Err(ClientError::Config), "{h}");
    }
    let capped = c.with_max_prediction_ticks(200).unwrap();
    assert_eq!(
        capped.with_history_ticks(256),
        Err(ClientError::Config),
        "would leave the cap above half"
    );
    assert_eq!(c.with_hash_repeats(0), Err(ClientError::Config));
    assert_eq!(c.with_input_heartbeat_us(0), Err(ClientError::Config));
}

#[test]
fn before_the_state_nothing_runs_and_a_confirm_is_dropped_unread() {
    let mut c = client();
    let mut link = Link::default();
    c.update(at(0), &mut link, |_| neutral()).unwrap();
    assert!(link.sent.is_empty());
    // Even a malformed Confirm is dropped, not FATAL, as TS returns before reading it.
    c.receive(at(1), &[CONFIRM, 0xFF]).unwrap();
    assert_eq!(c.stats().confirms_before_state, 1);
    assert_eq!(c.confirmed_state(), Err(ClientError::NotStarted));
    assert_eq!(
        (c.slot(), c.confirmed_tick(), c.local_tick()),
        (None, None, None)
    );
}

#[test]
fn fatal_messages_change_nothing() {
    let mut c = client();
    let (good, _) = state_msg(2, 2, None, 30);
    let mut trailing = good.clone();
    trailing.push(0);
    for (msg, e) in [
        (vec![], WireError::Empty),
        (
            vec![INPUTS, 0, 0, 0, 0, 0],
            WireError::UnexpectedType(INPUTS),
        ),
        (vec![0x20], WireError::UnexpectedType(0x20)),
        (trailing, WireError::Codec(CodecError::TrailingBytes)),
    ] {
        assert_eq!(c.receive(at(0), &msg), Err(ClientError::Fatal(e)));
    }
    assert_eq!(c.slot(), None);
    c.receive(at(0), &good).unwrap();
    assert_eq!(c.slot().unwrap().get(), 0);
    // A Confirm beyond its head, once started.
    let bad = confirm_msg(None, Some(0), 0, &[vec![neutral(); 2], vec![neutral(); 2]]);
    assert_eq!(
        c.receive(at(0), &bad),
        Err(ClientError::Fatal(WireError::Codec(CodecError::OutOfRange)))
    );
    assert_eq!(c.confirmed_tick(), None);
    assert_eq!(
        c.receive(at(0), &[]),
        Err(ClientError::Fatal(WireError::Empty)),
        "not terminal"
    );
}

#[test]
fn confirms_step_the_confirmed_state_in_order_and_report_hashes() {
    let sim = Arena::new();
    let mut c = Client::new(
        Arena::new(),
        ClientConfig::new().with_hash_repeats(2).unwrap(),
    )
    .unwrap();
    let mut link = Link::default();
    let (msg, mut want) = state_msg(2, 2, None, 2);
    c.receive(at(0), &msg).unwrap();
    let rows: Vec<Vec<ArenaInput>> = (0..6)
        .map(|t| {
            vec![
                input(if t % 2 == 0 { Axis::Pos } else { Axis::Neg }),
                neutral(),
            ]
        })
        .collect();
    // Rows 3..=5 first: held, since 0..=2 have not arrived.
    c.receive(at(1), &confirm_msg(None, Some(5), 3, &rows[3..]))
        .unwrap();
    assert_eq!(c.confirmed_tick(), None);
    c.receive(at(2), &confirm_msg(None, Some(5), 0, &rows[..3]))
        .unwrap();
    assert_eq!(c.confirmed_tick(), Some(tick(5)));
    let mut hashes = Vec::new();
    for (t, row) in rows.iter().enumerate() {
        sim.step(&mut want, row, tick(t as u32), &mut Meter::new(u64::MAX))
            .unwrap();
        hashes.push(hash_of(&want));
    }
    assert_eq!(c.confirmed_state().unwrap(), &want);
    // The local timeline never trails the confirmed tick.
    assert_eq!(c.local_tick(), Some(tick(5)));
    // The newest hash tick, 4, goes out twice, then no more.
    for _ in 0..3 {
        c.update(
            at(100_000 * (link.sent.len() as u64 + 1)),
            &mut link,
            |_| neutral(),
        )
        .unwrap();
    }
    let reports: Vec<Option<HashReport>> = link.sent.iter().map(|m| inputs(m).3).collect();
    let r = Some(HashReport {
        tick: 4,
        hash: hashes[4],
    });
    assert_eq!(reports[..2], [r, r]);
    assert!(reports[2..].iter().all(Option::is_none));
    assert_eq!(c.stats().hash_reports, 2);
    // Every Inputs acknowledges the confirmed tick.
    assert!(link.sent.iter().all(|m| inputs(m).0 == Some(tick(5))));
}

#[test]
fn rows_outside_the_window_are_ignored() {
    let mut c = Client::new(
        Arena::new(),
        ClientConfig::new().with_history_ticks(64).unwrap(),
    )
    .unwrap();
    let (msg, _) = state_msg(1, 1, Some(10), 30);
    c.receive(at(0), &msg).unwrap();
    // (confirmed, confirmed + 32]: tick 43 is beyond, 10 is the confirmed tick itself.
    let row = vec![vec![neutral()]];
    c.receive(at(1), &confirm_msg(None, Some(43), 43, &row))
        .unwrap();
    c.receive(at(1), &confirm_msg(None, Some(43), 10, &row))
        .unwrap();
    let filled: Vec<Vec<ArenaInput>> = (11..43).map(|_| vec![neutral()]).collect();
    c.receive(at(2), &confirm_msg(None, Some(43), 11, &filled))
        .unwrap();
    assert_eq!(c.confirmed_tick(), Some(tick(42)), "43 was never held");
}

#[test]
fn a_state_of_another_player_count_faults_terminally_at_the_first_step() {
    let mut c = client();
    let mut link = Link::default();
    let (msg, _) = state_msg(1, 2, None, 30);
    c.receive(at(0), &msg).unwrap();
    let fault = Err(ClientError::Sim(SimError::InputCount));
    assert_eq!(
        c.receive(at(1), &confirm_msg(None, Some(0), 0, &[vec![neutral()]])),
        fault
    );
    assert_eq!(c.fault(), Some(ClientError::Sim(SimError::InputCount)));
    assert_eq!(c.receive(at(2), &[]), fault);
    assert_eq!(c.update(at(3), &mut link, |_| neutral()), fault);
}

#[test]
fn inputs_carry_every_unacknowledged_input_up_to_32() {
    let mut c = client();
    let mut link = Link::default();
    let (msg, _) = state_msg(1, 1, None, 30);
    c.receive(at(0), &msg).unwrap();
    // The first update starts the clock: no step, but the heartbeat sends an empty run.
    c.update(at(0), &mut link, |_| neutral()).unwrap();
    assert_eq!(inputs(&link.sent[0]), (None, 0, vec![], None));
    // 0.1 s at 60 Hz is 6 steps; with no head sample beyond the State's, lead control asks
    // for more and the clock speeds up by 25%: 7 steps (floor(100000 × 1.25 ÷ 16666.7)).
    let mut asked = Vec::new();
    c.update(at(100_000), &mut link, |t| {
        asked.push(t.get());
        input(if t.get() % 2 == 0 {
            Axis::Pos
        } else {
            Axis::Neg
        })
    })
    .unwrap();
    let steps = asked.len() as u32;
    assert_eq!(
        asked,
        (0..steps).collect::<Vec<_>>(),
        "sample gets the local tick"
    );
    let (ack, start, ins, _) = inputs(&link.sent[1]);
    assert_eq!((ack, start), (None, 0));
    // Tick 0 repeats the last own input (neutral); tick t + 1 holds the input sampled at t.
    let mut want = vec![neutral()];
    want.extend((0..steps).map(|t| input(if t % 2 == 0 { Axis::Pos } else { Axis::Neg })));
    assert_eq!(ins, want);
    // The server holds through tick 4: the next Inputs start at 5.
    c.receive(at(100_001), &confirm_msg(Some(4), None, 0, &[]))
        .unwrap();
    c.update(at(200_000), &mut link, |_| neutral()).unwrap();
    assert_eq!(inputs(link.sent.last().unwrap()).1, 5);
    // Unacknowledged for long: only the newest 32 go out.
    for k in 3..20 {
        c.update(at(100_000 * k), &mut link, |_| neutral()).unwrap();
    }
    let (_, start, ins, _) = inputs(link.sent.last().unwrap());
    assert_eq!(ins.len(), 32);
    let newest = c.local_tick().unwrap().get() + 1;
    assert_eq!(start, newest - 31);
}

#[test]
fn an_idle_client_sends_at_the_heartbeat() {
    let mut c = Client::new(
        Arena::new(),
        ClientConfig::new().with_max_prediction_ticks(1).unwrap(),
    )
    .unwrap();
    let mut link = Link::default();
    let (msg, _) = state_msg(1, 1, Some(0), 30);
    c.receive(at(0), &msg).unwrap();
    c.update(at(0), &mut link, |_| neutral()).unwrap();
    c.update(at(20_000), &mut link, |_| neutral()).unwrap(); // one step: the room
    let n = link.sent.len();
    // No room left (one tick ahead of the confirmed tick), so no step: only the heartbeat.
    c.update(at(69_999), &mut link, |_| neutral()).unwrap();
    assert_eq!(link.sent.len(), n);
    c.update(at(70_000), &mut link, |_| neutral()).unwrap();
    assert_eq!(link.sent.len(), n + 1);
    assert!(
        c.stats().held_ticks > 0,
        "the steps beyond the room were held"
    );
}

#[test]
fn lead_control_catches_up_past_8_ticks_of_error() {
    let mut c = client();
    let mut link = Link::default();
    let (msg, _) = state_msg(1, 1, None, 30);
    c.receive(at(0), &msg).unwrap();
    c.update(at(0), &mut link, |_| neutral()).unwrap();
    // A head 50 ticks on at once: error ≈ 50 + 1.5 − 0 ticks.
    c.receive(at(1), &confirm_msg(None, Some(50), 0, &[]))
        .unwrap();
    c.update(at(1), &mut link, |_| neutral()).unwrap();
    let s = c.stats();
    assert_eq!(s.catch_up_ticks, 30, "min(floor(error) − 2, 30)");
    assert_eq!(c.local_tick(), Some(tick(29)));
    // error = (now + offset + rtt + margin) ÷ step + 1 − delay − local, with offset =
    // 50 steps − now (sampled at this µs, so undecayed), margin 1.5 steps and local −1:
    // exactly 52.5 ticks.
    let error_sub: i128 = 52 * TICK_SUB + TICK_SUB / 2;
    assert_eq!(
        s.lead_error_256,
        i64::try_from((error_sub * 256).div_euclid(TICK_SUB)).unwrap()
    );
}

#[test]
fn lead_control_holds_more_than_8_ticks_ahead_and_reads_the_link_rtt() {
    let mut c = client();
    let mut link = Link {
        stats: Some(LinkStats::new(Some(100_000), Some(10_000))),
        ..Link::default()
    };
    // A State at tick 100 sampled now: the head is at 100 and so is the local tick.
    let (msg, _) = state_msg(1, 1, Some(100), 30);
    c.receive(at(0), &msg).unwrap();
    c.update(at(0), &mut link, |_| neutral()).unwrap();
    // rtt 100 ms = 6 ticks, margin max(20 ms, 8.3 ms) + 16.7 ms = 2.2 ticks: error 8.2 ticks.
    assert_eq!(c.stats().lead_error_256, (8 * 256) + 51);
    // A client led by a 500 ms RTT whose RTT then drops to 0: its local timeline is ~30
    // ticks ahead of the new target, so error < −8 and the clock's steps are held.
    let mut c = Client::new(
        Arena::new(),
        ClientConfig::new().with_max_prediction_ticks(256).unwrap(),
    )
    .unwrap();
    let mut link = Link {
        stats: Some(LinkStats::new(Some(500_000), Some(0))),
        ..Link::default()
    };
    let (msg, _) = state_msg(1, 1, Some(0), 30);
    c.receive(at(0), &msg).unwrap();
    let mut now = 0;
    for k in 0..120 {
        now = k * 16_667;
        let head = u32::try_from(now * 60 / 1_000_000).unwrap();
        c.receive(at(now), &confirm_msg(None, Some(head), 0, &[]))
            .unwrap();
        c.update(at(now), &mut link, |_| neutral()).unwrap();
    }
    assert_eq!(c.stats().held_ticks, 0);
    let ahead = c.local_tick().unwrap().get();
    assert!(ahead > 140, "led by the RTT: local tick {ahead}");
    link.stats = Some(LinkStats::new(Some(0), Some(0)));
    c.update(at(now + 16_667), &mut link, |_| neutral())
        .unwrap();
    assert!(c.stats().lead_error_256 < -8 * 256, "{:?}", c.stats());
    assert!(c.stats().held_ticks > 0);
    assert_eq!(c.local_tick().unwrap().get(), ahead, "held: no step");
}

#[test]
fn a_refused_inputs_is_counted_and_a_backward_now_refused() {
    let mut c = client();
    let mut link = Link {
        refuse: true,
        ..Link::default()
    };
    let (msg, _) = state_msg(1, 1, None, 30);
    c.receive(at(10), &msg).unwrap();
    c.update(at(10), &mut link, |_| neutral()).unwrap();
    assert_eq!(c.stats().unreliable_refused, 1);
    assert_eq!(
        c.update(at(9), &mut link, |_| neutral()),
        Err(ClientError::Backward)
    );
    assert_eq!(c.receive(at(9), &msg), Err(ClientError::Backward));
    assert_eq!(c.fault(), None, "a refused call is not a fault");
}

/// Review D (C1, P1): a State at `Tick::MAX`, which TS accepts (vector `tick-max`), and a
/// Confirm that steps to `Tick::MAX`, leave the client running: the confirmed state cannot
/// advance past `Tick::MAX`, which is not a fault.
#[test]
fn a_confirmed_tick_at_tick_max_is_not_a_fault() {
    let mut c = client();
    let (msg, _) = state_msg(1, 1, Some(Tick::MAX.get()), 30);
    assert_eq!(c.receive(at(1), &msg), Ok(()));
    assert_eq!(c.fault(), None);
    assert_eq!(c.confirmed_tick(), Some(Tick::MAX));

    let mut c = client();
    let (msg, _) = state_msg(1, 1, Some(Tick::MAX.get() - 1), 30);
    c.receive(at(1), &msg).unwrap();
    let max = Tick::MAX.get();
    assert_eq!(
        c.receive(
            at(2),
            &confirm_msg(None, Some(max), max, &[vec![neutral()]])
        ),
        Ok(())
    );
    assert_eq!(c.confirmed_tick(), Some(Tick::MAX));
    assert_eq!(c.fault(), None);
}

/// Review A (S1): a Resync State to a far tick moves the confirmed and local ticks but not the
/// newest input tick, so the next update's fill of skipped ticks ran from the old input tick to
/// the new one, unbounded (6.8 s near 2³²). The ring holds `history_ticks` keys, so only the
/// last `history_ticks` writes can survive: one update's fill writes at most the history, plus
/// the input delay for each later step.
#[test]
fn a_far_resync_fills_at_most_the_history_once() {
    let mut c = client();
    let mut link = Link::default();
    let history = u64::from(c.config().history_ticks());
    let delay = u64::from(c.config().input_delay_ticks());
    let (start, _) = state_msg(1, 1, Some(0), 30);
    c.receive(at(0), &start).unwrap();
    c.update(at(1), &mut link, |_| neutral()).unwrap();
    for far in [200_000_u32, Tick::MAX.get() - 10] {
        let (msg, _) = state_msg(1, 1, Some(far), 30);
        let mut resync = msg.clone();
        resync[1] = 1; // reason resync: the session's input timeline is kept
        c.receive(at(2), &resync).unwrap();
        let before = c.local_tick().unwrap().get();
        c.update(at(100_000), &mut link, |_| neutral()).unwrap();
        let steps = u64::from(c.local_tick().unwrap().get() - before);
        // The first step writes at most the ring's history; each later step only its delay.
        assert!(
            c.fill_writes <= history + steps * delay,
            "far {far}: {} fill writes",
            c.fill_writes
        );
        c = client();
        c.receive(at(0), &start).unwrap();
        c.update(at(1), &mut link, |_| neutral()).unwrap();
    }
}

/// Review B (S2): rows were held relative to the confirmed tick when they arrived, and a State
/// pruned only rows at or before its own tick, so States that go backward kept every row held
/// above them: the map grew without bound. Held rows now stay within (tick, tick + window] of
/// the State's tick, so at most half the history.
#[test]
fn descending_states_hold_at_most_the_window() {
    let mut c = client();
    let window = c.config().history_ticks() / 2;
    let mut now = 0;
    for k in 0..40_u32 {
        let base = (40 - k) * window * 2;
        now += 1;
        let (msg, _) = state_msg(1, 1, Some(base), 30);
        c.receive(at(now), &msg).unwrap();
        // Rows base + 2 ..= base + window, skipping base + 1, so none is applied.
        let mut s = base + 2;
        while s <= base + window {
            let n = 64.min(base + window - s + 1);
            now += 1;
            let rows: Vec<Vec<ArenaInput>> = (0..n).map(|_| vec![neutral()]).collect();
            c.receive(at(now), &confirm_msg(None, Some(base + window), s, &rows))
                .unwrap();
            s += n;
        }
        assert!(
            c.pending_confirm.len() <= window as usize,
            "round {k}: {} rows held",
            c.pending_confirm.len()
        );
    }
}

/// Review G (C3): the client's error paths that had no test.
#[test]
fn a_sim_whose_state_cannot_fit_a_state_is_refused() {
    let sim = TestSim {
        state: SizedState { len: (1 << 20) + 1 },
        ..TestSim::<ArenaInputCodec, SizedState>::default()
    };
    assert_eq!(
        Client::new(sim, ClientConfig::new()).err(),
        Some(ClientError::Config)
    );
}

#[test]
fn a_hash_whose_state_does_not_encode_faults_terminally() {
    let sim: TestSim<ArenaInputCodec, RefusingState> = TestSim::default();
    let mut c = Client::new(sim, ClientConfig::new()).unwrap();
    let (msg, _) = state_msg(1, 1, Some(0), 1);
    c.receive(at(0), &msg).unwrap();
    let r = c.receive(at(1), &confirm_msg(None, Some(1), 1, &[vec![neutral()]]));
    assert!(matches!(r, Err(ClientError::Encode(_))), "{r:?}");
    assert_eq!(c.fault(), r.err());
}

#[test]
fn an_inputs_over_one_unreliable_message_faults_terminally() {
    // 40 bytes per changing input: 32 of them are 1,280 bytes, over 1,164.
    let sim: TestSim<Wide, ArenaStateCodec> = TestSim::default();
    let mut c = Client::new(
        sim,
        ClientConfig::new().with_max_prediction_ticks(64).unwrap(),
    )
    .unwrap();
    let mut link = Link::default();
    // The State's row is read with the Wide codec: one 40-byte neutral input.
    let s = Arena::new().create(9, pc(1)).unwrap();
    let st = state_bytes(&s);
    let mut m = vec![STATE, 0, 0, 1, 60, 30, 1, 0b1, 0x05];
    m.extend_from_slice(&[0; 39]);
    m.push(u8::try_from(st.len()).unwrap());
    m.extend_from_slice(&st);
    c.receive(at(0), &m).unwrap();
    let mut now = 0;
    let mut r = Ok(());
    let mut k = 0_u32;
    while r.is_ok() && now < 2_000_000 {
        now += 20_000;
        r = c.update(at(now), &mut link, |_| {
            k += 1;
            input(if k.is_multiple_of(2) {
                Axis::Pos
            } else {
                Axis::Neg
            })
        });
    }
    assert!(
        matches!(
            r,
            Err(ClientError::Encode(WireError::Codec(
                CodecError::BufferTooSmall
            )))
        ),
        "{r:?}"
    );
    assert_eq!(c.fault(), r.err());
}
