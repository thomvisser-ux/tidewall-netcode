//! The v2 lockstep client (C15v2; P.8; resilience.md §3, §5): `incompatible` before stepping, the
//! epoch echo, prediction and rollback, faults in each state, the new-connection rule, the head
//! offset's re-seed, and whole sessions against the real server.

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
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, UnreliableTicket};
use netcore_sim::{Meter, PlayerCount, Simulation, Slot, StateCodec, Tick};

use super::*;
use crate::server::v2::tests::{FAULT, OTHER_SIM, Rec, SIM, Toy, ToyInputs, at, base, id, toy};
use crate::server::v2::{ServerConfigV2, ServerV2};
use crate::wire::v2::{StateHeaderV2, encode_state_v2};
use crate::wire::{ConfirmBody, encode_confirm};

/// The client's link: it records, with settable stats.
#[derive(Debug, Default)]
struct Link {
    sent: Vec<Vec<u8>>,
    closes: Vec<ModelClose>,
    stats: Option<LinkStats>,
    refuse: Option<SendError>,
}

impl MessageLink for Link {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if let Some(e) = self.refuse {
            return Err(e);
        }
        self.sent.push(msg.to_vec());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        self.stats
    }

    /// It records every message at the send: nothing waits.
    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }

    fn close(&mut self, (): (), reason: ModelClose) -> Result<(), SendError> {
        self.closes.push(reason);
        Ok(())
    }

    fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

const RATE: u32 = 100;
const TICK_US: u64 = 10_000;

fn state_msg(
    sim_id: SimId,
    reason: Reason,
    epoch: u32,
    tick: Option<u32>,
    players: u8,
    row: &[u8],
) -> Vec<u8> {
    let t = toy();
    let s = t.create(5, PlayerCount::new(players).unwrap()).unwrap();
    let mut body = vec![0_u8; 12];
    let mut w = Writer::new(&mut body);
    t.state_codec().encode(&s, &mut w).unwrap();
    let h = StateHeaderV2 {
        reason,
        epoch,
        sim_id,
        slot: Slot::new(0).unwrap(),
        player_count: PlayerCount::new(players).unwrap(),
        tick_rate: TickRate::new(RATE).unwrap(),
        hash_interval: NonZeroU32::new(10).unwrap(),
        tick: tick.map(|t| Tick::new(t).unwrap()),
    };
    let mut out = vec![0_u8; 256];
    let mut w2 = Writer::new(&mut out);
    encode_state_v2(&ToyInputs, &mut w2, &h, row, w.written().unwrap()).unwrap();
    w2.written().unwrap().to_vec()
}

fn confirm_msg(head: u32, start: u32, rows: &[&[u8]]) -> Vec<u8> {
    let mut body_buf = vec![0_u8; 1024];
    let mut body = ConfirmBody::new(&mut body_buf);
    let mut prev: Option<&[u8]> = None;
    for r in rows {
        body.push_row(&ToyInputs, r, prev).unwrap();
        prev = Some(r);
    }
    let mut out = vec![0_u8; 1100];
    let mut w = Writer::new(&mut out);
    encode_confirm(&mut w, None, Some(Tick::new(head).unwrap()), start, &body).unwrap();
    w.written().unwrap().to_vec()
}

fn client() -> ClientV2<Toy> {
    ClientV2::new(toy(), SIM, ClientConfig::new()).unwrap()
}

fn started(players: u8) -> (ClientV2<Toy>, Link) {
    let mut c = client();
    let mut l = Link::default();
    let row = vec![0_u8; usize::from(players)];
    c.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, None, players, &row),
        &mut l,
    )
    .unwrap();
    (c, l)
}

/// X4, finding O: a foreign `simId` closes `incompatible` with zero steps, whether or not its state
/// bytes decode under this sim's codec.
#[test]
fn a_foreign_sim_id_closes_incompatible_with_zero_steps() {
    let mut c = client();
    let mut l = Link::default();
    let mut m = state_msg(OTHER_SIM, Reason::Start, 0, Some(3), 1, &[0]);
    let n = m.len();
    // A state this sim's codec would refuse: its field shortened.
    m.truncate(n - 4);
    c.receive(at(1), &m, &mut l).unwrap();
    assert_eq!(l.closes, vec![ModelClose::Incompatible]);
    assert_eq!(c.closed(), Some(ModelClose::Incompatible));
    assert_eq!(c.stats().steps, 0);
    assert!(c.confirmed_state().is_err());
    assert_eq!(c.fault(), None);
    // Nothing runs after it: no step, no send, and each message is dropped and counted.
    c.update(at(2), &mut l, |_| 0).unwrap();
    c.receive(
        at(3),
        &state_msg(SIM, Reason::Start, 0, None, 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert_eq!(c.stats().dropped_after_close, 1);
    assert_eq!(c.stats().steps, 0);
    assert!(l.sent.is_empty());
    // The control: its own id runs.
    let mut c = client();
    let mut l = Link::default();
    c.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, None, 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert!(l.closes.is_empty());
    assert!(c.confirmed_state().is_ok());
}

#[test]
fn a_malformed_state_is_fatal_and_changes_nothing() {
    let mut c = client();
    let mut l = Link::default();
    assert_eq!(
        c.receive(at(1), &[], &mut l),
        Err(ClientError::Fatal(WireError::Empty))
    );
    assert_eq!(
        c.receive(at(1), &[0x11], &mut l),
        Err(ClientError::Fatal(WireError::UnexpectedType(0x11)))
    );
    let mut m = state_msg(SIM, Reason::Start, 0, None, 1, &[0]);
    m.pop();
    assert!(matches!(
        c.receive(at(1), &m, &mut l),
        Err(ClientError::Fatal(_))
    ));
    assert!(c.confirmed_state().is_err());
    assert_eq!(c.fault(), None);
}

#[test]
fn a_confirm_before_the_state_is_dropped_and_counted() {
    let mut c = client();
    let mut l = Link::default();
    c.receive(at(1), &confirm_msg(0, 0, &[&[0]]), &mut l)
        .unwrap();
    assert_eq!(c.stats().confirms_before_state, 1);
    assert_eq!(c.stats().steps, 0);
}

#[test]
fn inputs_echo_the_newest_states_epoch_and_16_bit_ticks() {
    let mut c = client();
    let mut l = Link::default();
    c.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, Some(70_000), 1, &[0]),
        &mut l,
    )
    .unwrap();
    c.update(at(2), &mut l, |_| 1).unwrap();
    let m = l.sent.last().unwrap().clone();
    let mut st = InputStorage::new(0_u8);
    let d = crate::wire::v2::decode_inputs_v2(&ToyInputs, &m, &mut st).unwrap();
    assert_eq!(d.epoch, 0);
    assert_eq!(d.confirmed_low, Some((70_000 % 65_536) as u16));
    c.receive(
        at(3),
        &state_msg(SIM, Reason::Resync, 7, Some(70_010), 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert_eq!(c.epoch(), Some(7));
    assert_eq!(c.stats().resyncs, 1);
    c.update(at(60_000), &mut l, |_| 1).unwrap();
    let m = l.sent.last().unwrap().clone();
    let d = crate::wire::v2::decode_inputs_v2(&ToyInputs, &m, &mut st).unwrap();
    assert_eq!(d.epoch, 7);
    assert_eq!(d.confirmed_low, Some((70_010 % 65_536) as u16));
}

#[test]
fn prediction_runs_ahead_and_only_a_differing_row_rolls_back() {
    let (mut c, mut l) = started(2);
    assert_eq!(c.stats().rollbacks, 1, "the State builds the branch");
    let mut now = 1;
    // Local ticks run ahead of the (empty) head under lead control.
    for _ in 0..4 {
        now += TICK_US;
        c.update(at(now), &mut l, |_| 0).unwrap();
    }
    let local = c.local_tick().unwrap().get();
    assert!(local >= 1, "{local}");
    assert!(c.predicted_state().is_some());
    assert_eq!(c.stats().local_tick, i64::from(local));
    assert_eq!(c.stats().prediction_depth, u64::from(local) + 1);
    // A row equal to what it used: no rollback.
    let before = c.stats().rollbacks;
    now += 1;
    c.receive(at(now), &confirm_msg(0, 0, &[&[0, 0]]), &mut l)
        .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), 0);
    assert_eq!(c.stats().rollbacks, before);
    // A remote's differing input: it rolls back, to the depth it had.
    now += 1;
    c.receive(at(now), &confirm_msg(1, 1, &[&[0, 9]]), &mut l)
        .unwrap();
    assert_eq!(c.stats().rollbacks, before + 1);
    assert_eq!(c.stats().max_rollback_depth, u64::from(local) - 1);
    // Prediction carries the remote's last confirmed input forward.
    assert_eq!(
        c.session.as_ref().unwrap().last_confirmed_inputs,
        vec![0, 9]
    );
}

#[test]
fn prediction_is_capped_by_max_prediction_ticks() {
    let cfg = ClientConfig::new().with_max_prediction_ticks(3).unwrap();
    let mut c = ClientV2::new(toy(), SIM, cfg).unwrap();
    let mut l = Link {
        stats: Some(LinkStats::new(Some(500_000), Some(0))),
        ..Link::default()
    };
    c.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, None, 1, &[0]),
        &mut l,
    )
    .unwrap();
    for k in 1..50 {
        c.update(at(1 + k * TICK_US), &mut l, |_| 0).unwrap();
    }
    assert_eq!(c.stats().prediction_depth, 3);
    assert!(c.stats().held_ticks > 0);
}

/// resilience.md §3: a fault in predicted state stays local, and the next confirmation rebuilds it.
#[test]
fn a_predicted_fault_stays_local_and_prediction_restarts_at_the_next_confirmation() {
    let (mut c, mut l) = started(1);
    let mut now = 1;
    for k in 0..8 {
        now += TICK_US;
        // This client's own input faults its prediction; the server would have published neutral.
        let input = if k < 3 { FAULT } else { 0 };
        c.update(at(now), &mut l, |_| input).unwrap();
    }
    assert!(c.stats().predicted_faults >= 1);
    assert!(c.predicted_state().is_none(), "the branch is discarded");
    assert_eq!(c.fault(), None);
    assert_eq!(c.confirmed_tick(), None, "the confirmed state is untouched");
    // The server published clean rows through the local tick: the branch comes back.
    let local = c.local_tick().unwrap().get();
    let rows: Vec<Vec<u8>> = (0..=local + 1).map(|_| vec![0_u8]).collect();
    let refs: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    now += 1;
    c.receive(at(now), &confirm_msg(local + 1, 0, &refs), &mut l)
        .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), local + 1);
    assert!(c.predicted_state().is_some(), "predicting again");
}

/// resilience.md §3: a confirmed fault is divergence: stop, report what cannot match, recover at a
/// State.
#[test]
fn a_confirmed_fault_reports_a_hash_that_cannot_match_until_a_state_comes() {
    let (mut c, mut l) = started(1);
    let mut now = 1;
    c.receive(at(now), &confirm_msg(1, 0, &[&[0], &[1]]), &mut l)
        .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), 1);
    now += 1;
    c.receive(at(now), &confirm_msg(2, 2, &[&[FAULT]]), &mut l)
        .unwrap();
    assert_eq!(c.stats().confirmed_faults, 1);
    assert_eq!(c.confirmed_tick().unwrap().get(), 1, "it stopped");
    assert_eq!(c.fault(), None, "not terminal");
    // It reports at the next hash tick, and keeps on past the repeats.
    let mut st = InputStorage::new(0_u8);
    for k in 0..6 {
        now += 50_000;
        c.update(at(now), &mut l, |_| 0).unwrap();
        let m = l.sent.last().unwrap().clone();
        let d = crate::wire::v2::decode_inputs_v2(&ToyInputs, &m, &mut st).unwrap();
        assert_eq!(d.hash.unwrap().low, 10, "repeat {k}");
        assert_eq!(d.confirmed_low, Some(1), "the ack stays");
    }
    // Further rows do nothing, and a State heals it.
    now += 1;
    c.receive(at(now), &confirm_msg(3, 3, &[&[0]]), &mut l)
        .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), 1);
    c.receive(
        at(now),
        &state_msg(SIM, Reason::Resync, 1, Some(9), 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), 9);
    assert!(c.pending_hash.is_none());
    c.receive(at(now), &confirm_msg(10, 10, &[&[0]]), &mut l)
        .unwrap();
    assert_eq!(c.confirmed_tick().unwrap().get(), 10);
    assert_eq!(c.stats().confirmed_faults, 1);
}

/// SPEC §7 M2 › Rejoin: the ledger goes; the reused client is silent until the new connection's
/// State, and then starts with nothing acknowledged. TS's `serverAckedInputTick` is per object.
#[test]
fn a_new_connection_discards_the_ledger_and_the_old_acknowledgement() {
    let mut c = client();
    let mut l = Link::default();
    c.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, Some(0), 1, &[0]),
        &mut l,
    )
    .unwrap();
    let mut msg = vec![0_u8; 64];
    let mut w = Writer::new(&mut msg);
    let mut b = vec![0_u8; 16];
    let body = ConfirmBody::new(&mut b);
    encode_confirm(&mut w, Tick::new(500).ok(), Tick::new(0).ok(), 0, &body).unwrap();
    let confirm = w.written().unwrap().to_vec();
    c.receive(at(2), &confirm, &mut l).unwrap();
    assert_eq!(c.server_acked.unwrap().get(), 500);
    c.on_new_connection();
    l.sent.clear();
    c.update(at(100_000), &mut l, |_| 1).unwrap();
    assert!(l.sent.is_empty(), "silent until the new State");
    // A Start resets it, whether or not the driver said so.
    c.receive(
        at(100_001),
        &state_msg(SIM, Reason::Start, 0, Some(40), 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert_eq!(c.server_acked, None);
    let mut c2 = client();
    c2.receive(
        at(1),
        &state_msg(SIM, Reason::Start, 0, Some(0), 1, &[0]),
        &mut l,
    )
    .unwrap();
    c2.receive(at(2), &confirm, &mut l).unwrap();
    c2.receive(
        at(3),
        &state_msg(SIM, Reason::Start, 0, Some(40), 1, &[0]),
        &mut l,
    )
    .unwrap();
    assert_eq!(c2.server_acked, None, "a reused client meeting a Start");
    assert_eq!(c2.epoch(), Some(0));
    // The new ledger's inputs start above the State's tick.
    let mut l2 = Link::default();
    c2.update(at(200_000), &mut l2, |_| 1).unwrap();
    c2.update(at(260_000), &mut l2, |_| 1).unwrap();
    let mut st = InputStorage::new(0_u8);
    let m = l2.sent.last().unwrap().clone();
    let d = crate::wire::v2::decode_inputs_v2(&ToyInputs, &m, &mut st).unwrap();
    assert!(!d.inputs.is_empty(), "its inputs were resent");
}

#[test]
fn a_refused_send_keeps_the_hashes_repeats() {
    let (mut c, mut l) = started(1);
    // Up to the hash tick (10).
    let rows: Vec<Vec<u8>> = (0..=10).map(|_| vec![0_u8]).collect();
    let refs: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    c.receive(at(2), &confirm_msg(10, 0, &refs), &mut l)
        .unwrap();
    assert_eq!(c.pending_hash.unwrap().sends_left, 3);
    l.refuse = Some(SendError::Backpressure);
    c.update(at(60_000), &mut l, |_| 0).unwrap();
    assert_eq!(c.stats().unreliable_refused, 1);
    assert_eq!(c.pending_hash.unwrap().sends_left, 3);
    assert_eq!(c.stats().hash_reports, 0);
    l.refuse = None;
    c.update(at(120_000), &mut l, |_| 0).unwrap();
    assert_eq!(c.pending_hash.unwrap().sends_left, 2);
    assert_eq!(c.stats().hash_reports, 1);
}

// -------------------------------------------------------------------- the head offset (resilience.md §5)

/// The lead error after a forward clock step, in ticks, for samples of the true head.
fn lead_error_after_step(reseed_client: bool) -> i64 {
    let step = 2_000_000_u64; // 2 s forward: 200 ticks at 100 Hz, below any inactivity timeout.
    let mut now = 1_u64;
    let mut head = 0_u32;
    let mut last = 0_i64;
    let conf = ClientConfig::new();
    let mut v2 = ClientV2::new(toy(), SIM, conf).unwrap();
    let mut v1 = crate::client::Client::new(toy(), conf).unwrap();
    let mut l = Link::default();
    let (start2, start1) = (state_msg(SIM, Reason::Start, 0, Some(0), 1, &[0]), {
        let t = toy();
        let s = t.create(5, PlayerCount::new(1).unwrap()).unwrap();
        let mut body = vec![0_u8; 12];
        let mut w = Writer::new(&mut body);
        t.state_codec().encode(&s, &mut w).unwrap();
        let h = crate::wire::StateHeader {
            reason: Reason::Start,
            slot: Slot::new(0).unwrap(),
            player_count: PlayerCount::new(1).unwrap(),
            tick_rate: TickRate::new(RATE).unwrap(),
            hash_interval: NonZeroU32::new(10).unwrap(),
            tick: Some(Tick::new(0).unwrap()),
        };
        let mut out = vec![0_u8; 128];
        let mut w2 = Writer::new(&mut out);
        crate::wire::encode_state(&ToyInputs, &mut w2, &h, &[0], w.written().unwrap()).unwrap();
        w2.written().unwrap().to_vec()
    });
    if reseed_client {
        v2.receive(at(now), &start2, &mut l).unwrap();
    } else {
        v1.receive(at(now), &start1).unwrap();
    }
    let stepped_at = 200;
    // C = 2 × max_prediction_ticks + tick_rate at 100 Hz: 2 × 100 + 100 = 300 ticks.
    for k in 0..(stepped_at + 300) {
        now += TICK_US;
        if k == stepped_at {
            now += step;
        }
        head += 1;
        let conf_msg = confirm_msg(head, head, &[&[0]]);
        if reseed_client {
            v2.receive(at(now), &conf_msg, &mut l).unwrap();
            v2.update(at(now), &mut l, |_| 0).unwrap();
            last = v2.stats().lead_error_256 / 256;
        } else {
            v1.receive(at(now), &conf_msg).unwrap();
            v1.update(at(now), &mut l, |_| 0).unwrap();
            last = v1.stats().lead_error_256 / 256;
        }
    }
    last
}

#[test]
fn a_forward_clock_step_converges_within_c_ticks_where_the_decaying_maximum_alone_does_not() {
    let reseeded = lead_error_after_step(true);
    assert!(
        (-8..=8).contains(&reseeded),
        "the re-seed brings it inside the dead band: {reseeded}"
    );
    // The positive control, v1's estimator: 2 s of step takes it 100 s to forget.
    let plain = lead_error_after_step(false);
    assert!(!(-8..=8).contains(&plain), "the control must fail: {plain}");
}

#[test]
fn the_re_seed_needs_three_consecutive_samples_each_beyond_its_margin() {
    let mut e = HeadEstimate::default();
    let mut reseeds = 0;
    let (now, rate) = (at(1_000), 100);
    e.sample(0, now, rate, 0, &mut reseeds).unwrap();
    let margin = 2 * TICK_SUB;
    // Two below, then one at the estimate: the run is broken.
    e.sample(-margin - 1, now, rate, 0, &mut reseeds).unwrap();
    e.sample(-margin - 1, now, rate, 0, &mut reseeds).unwrap();
    e.sample(0, now, rate, 0, &mut reseeds).unwrap();
    assert_eq!(reseeds, 0);
    // Exactly at the margin is not below it.
    for _ in 0..4 {
        e.sample(-margin, now, rate, 0, &mut reseeds).unwrap();
    }
    assert_eq!(reseeds, 0);
    assert_eq!(e.get().unwrap().value, 0);
    // Three past it re-seed to the highest of them.
    e.sample(-margin - 3, now, rate, 0, &mut reseeds).unwrap();
    e.sample(-margin - 1, now, rate, 0, &mut reseeds).unwrap();
    assert_eq!(reseeds, 0);
    e.sample(-margin - 2, now, rate, 0, &mut reseeds).unwrap();
    assert_eq!(reseeds, 1);
    assert_eq!(e.get().unwrap().value, -margin - 1);
    // 4 × RTTVAR widens the margin when it is the larger: 1 ms of variation at 100 Hz is 5,000,000
    // sub-ticks per ms... the margin here is 4 × 1 s worth of sub-ticks.
    let mut e = HeadEstimate::default();
    let mut reseeds = 0;
    let wide = us_sub(1_000_000, rate).unwrap() * 4;
    e.sample(0, now, rate, 1_000_000, &mut reseeds).unwrap();
    for _ in 0..3 {
        e.sample(-wide, now, rate, 1_000_000, &mut reseeds).unwrap();
    }
    assert_eq!(reseeds, 0);
    for _ in 0..3 {
        e.sample(-wide - 1, now, rate, 1_000_000, &mut reseeds)
            .unwrap();
    }
    assert_eq!(reseeds, 1);
}

// -------------------------------------------------------------------- a large state's hash

/// C15v2: clients fold the same way; the wire and the hash are unchanged.
#[test]
fn a_large_states_hash_folds_a_slice_a_stepped_tick_and_equals_the_whole_hash() {
    let sim = crate::server::v2::tests::toy_sized(80_000);
    let start = {
        let s = sim.create(5, PlayerCount::new(1).unwrap()).unwrap();
        let mut body = vec![0_u8; 80_000];
        let mut w = Writer::new(&mut body);
        sim.state_codec().encode(&s, &mut w).unwrap();
        let h = StateHeaderV2 {
            reason: Reason::Start,
            epoch: 0,
            sim_id: SIM,
            slot: Slot::new(0).unwrap(),
            player_count: PlayerCount::new(1).unwrap(),
            tick_rate: TickRate::new(RATE).unwrap(),
            hash_interval: NonZeroU32::new(10).unwrap(),
            tick: None,
        };
        let mut out = vec![0_u8; 80_200];
        let mut w2 = Writer::new(&mut out);
        encode_state_v2(&ToyInputs, &mut w2, &h, &[0], w.written().unwrap()).unwrap();
        w2.written().unwrap().to_vec()
    };
    let whole = |ticks: u32| {
        let t = crate::server::v2::tests::toy_sized(80_000);
        let mut s = t.create(5, PlayerCount::new(1).unwrap()).unwrap();
        for k in 0..=ticks {
            let mut m = Meter::new(1000);
            t.step(&mut s, &[0], Tick::new(k).unwrap(), &mut m).unwrap();
        }
        let mut b = vec![0_u8; 80_000];
        let mut w = Writer::new(&mut b);
        t.state_codec().encode(&s, &mut w).unwrap();
        netcore_base::hash::fnv1a32(w.written().unwrap())
    };
    let mut c = ClientV2::new(sim, SIM, ClientConfig::new()).unwrap();
    let mut l = Link::default();
    c.receive(at(1), &start, &mut l).unwrap();
    let rows = |from: u32, to: u32| -> Vec<Vec<u8>> { (from..=to).map(|_| vec![0_u8]).collect() };
    let send = |c: &mut ClientV2<Toy>, l: &mut Link, t: u64, from: u32, to: u32| {
        let r = rows(from, to);
        let refs: Vec<&[u8]> = r.iter().map(Vec::as_slice).collect();
        c.receive(at(t), &confirm_msg(to, from, &refs), l).unwrap();
    };
    // Through hash tick 10 in one Confirm: tick 0's fold slices on ticks 1 to 3 (80,000 B at
    // 27,173 B a stepped tick), so its report is owed before tick 10's clone.
    send(&mut c, &mut l, 2, 0, 10);
    assert_eq!(c.pending_hash.unwrap().tick.get(), 0);
    assert_eq!(c.pending_hash.unwrap().hash, whole(0));
    assert_eq!(c.fold.as_ref().unwrap().tick.get(), 10);
    assert_eq!(
        c.fold.as_ref().unwrap().len,
        0,
        "the clone's tick writes nothing"
    );
    let first = c.fold.as_ref().unwrap().generation;
    // An update steps no confirmed tick, so it folds nothing.
    c.update(at(3), &mut l, |_| 0).unwrap();
    assert_eq!(c.fold.as_ref().unwrap().len, 0);
    send(&mut c, &mut l, 4, 11, 12);
    assert_eq!(
        c.fold.as_ref().unwrap().len,
        2 * 27_173,
        "a slice a stepped tick"
    );
    send(&mut c, &mut l, 5, 13, 13);
    assert!(c.fold.is_none());
    assert_eq!(c.pending_hash.unwrap().tick.get(), 10);
    assert_eq!(
        c.pending_hash.unwrap().hash,
        whole(10),
        "equal to the whole hash"
    );
    assert_eq!(c.stats().largest_fold_slice, 27_173);
    send(&mut c, &mut l, 6, 14, 20);
    assert_eq!(c.fold.as_ref().unwrap().tick.get(), 20);
    assert_eq!(
        c.fold.as_ref().unwrap().generation,
        first + 1,
        "a new clone"
    );
    // A State drops the fold: it hashed a state the State replaces.
    let mut st = start.clone();
    st[1] = 1; // reason resync
    c.receive(at(8), &st, &mut l).unwrap();
    assert!(c.fold.is_none());
    assert!(c.pending_hash.is_none());
}

/// A client within its whole-state limit hashes at the hash tick, whatever its codec could slice: at
/// interval 1 or 2 no fold bound applies to it.
#[test]
fn a_whole_client_whose_codec_can_slice_takes_any_interval() {
    for n in [1, 2] {
        let sim = crate::server::v2::tests::toy_sized(1_000);
        let s = sim.create(5, PlayerCount::new(1).unwrap()).unwrap();
        let mut body = vec![0_u8; 1_000];
        let mut w = Writer::new(&mut body);
        sim.state_codec().encode(&s, &mut w).unwrap();
        let h = StateHeaderV2 {
            reason: Reason::Start,
            epoch: 0,
            sim_id: SIM,
            slot: Slot::new(0).unwrap(),
            player_count: PlayerCount::new(1).unwrap(),
            tick_rate: TickRate::new(RATE).unwrap(),
            hash_interval: NonZeroU32::new(n).unwrap(),
            tick: None,
        };
        let mut out = vec![0_u8; 1_200];
        let mut w2 = Writer::new(&mut out);
        encode_state_v2(&ToyInputs, &mut w2, &h, &[0], w.written().unwrap()).unwrap();
        let start = w2.written().unwrap().to_vec();
        // A slice of one byte: sliced, 1,000 calls; whole, none.
        let cfg = ClientConfig::new().with_slice_bytes(NonZeroU32::MIN);
        let mut c = ClientV2::new(sim, SIM, cfg).unwrap();
        assert!(!c.sliced);
        let mut l = Link::default();
        assert_eq!(c.receive(at(1), &start, &mut l), Ok(()), "interval {n}");
        let rows: Vec<Vec<u8>> = (0..=4).map(|_| vec![0_u8]).collect();
        let refs: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        assert_eq!(c.receive(at(2), &confirm_msg(4, 0, &refs), &mut l), Ok(()));
        assert!(c.pending_hash.is_some(), "a whole hash at once");
    }
}

/// The slice `on_state` chooses is the only thing that keeps a fold from meeting the next hash tick:
/// with it bypassed, that meeting is refused, typed, never finished in one call.
#[test]
fn a_clients_fold_slice_follows_the_interval_and_a_meeting_is_refused_typed() {
    let sim = crate::server::v2::tests::toy_sized(80_000);
    let s = sim.create(5, PlayerCount::new(1).unwrap()).unwrap();
    let mut body = vec![0_u8; 80_000];
    let mut w = Writer::new(&mut body);
    sim.state_codec().encode(&s, &mut w).unwrap();
    let h = StateHeaderV2 {
        reason: Reason::Start,
        epoch: 0,
        sim_id: SIM,
        slot: Slot::new(0).unwrap(),
        player_count: PlayerCount::new(1).unwrap(),
        tick_rate: TickRate::new(RATE).unwrap(),
        hash_interval: NonZeroU32::new(2).unwrap(),
        tick: None,
    };
    let at_interval = |n: u32| {
        let h = StateHeaderV2 {
            hash_interval: NonZeroU32::new(n).unwrap(),
            ..h
        };
        let mut out = vec![0_u8; 80_200];
        let mut w2 = Writer::new(&mut out);
        encode_state_v2(&ToyInputs, &mut w2, &h, &[0], w.written().unwrap()).unwrap();
        w2.written().unwrap().to_vec()
    };
    let fresh = || {
        ClientV2::new(
            crate::server::v2::tests::toy_sized(80_000),
            SIM,
            ClientConfig::new(),
        )
        .unwrap()
    };
    let nz = |n| NonZeroU32::new(n).unwrap();
    let c = fresh();
    // 80,000 B: the clone's tick, then 3 slices at the own 27,173 B; fewer ticks need larger slices.
    assert_eq!(
        c.fold_slice_for(nz(4)),
        Ok(nz(27_173)),
        "the own share fits"
    );
    assert_eq!(c.fold_slice_for(nz(3)), Ok(nz(40_000)), "two ticks");
    assert_eq!(c.fold_slice_for(nz(2)), Ok(nz(80_000)), "one tick");
    assert_eq!(
        c.fold_slice_for(nz(1)),
        Err(ClientError::SlicesExceedHashInterval),
        "no tick for a slice"
    );
    // L7's calls, not the nominal ones: at min 10 a call at m writes at least m − 9 B, so 1,001 B in
    // 10 ticks need m = 110 (⌈1001 ÷ 10⌉ alone would say 101).
    use netcore_sim::wire::arena::ArenaInputCodec;

    use crate::wire::testsims::{Defect, DefectiveStates, TestSim};
    let d = TestSim::<ArenaInputCodec, DefectiveStates> {
        state: DefectiveStates {
            len: 1001,
            mode: Defect::EmptyMore,
        },
        ..Default::default()
    };
    let cfg = ClientConfig::new()
        .with_whole_state_limit_bytes(100)
        .with_slice_bytes(nz(109));
    let dc = ClientV2::new(d, SIM, cfg).unwrap();
    assert_eq!(dc.fold_slice_for(nz(12)), Ok(nz(109)));
    assert_eq!(dc.fold_slice_for(nz(11)), Ok(nz(110)));
    // The State applies it: a raised slice folds in time, counted past the own share.
    let mut l = Link::default();
    let mut c = fresh();
    c.receive(at(1), &at_interval(2), &mut l).unwrap();
    assert_eq!(c.fold_slice, nz(80_000));
    let rows: Vec<Vec<u8>> = (0..=2).map(|_| vec![0_u8]).collect();
    let refs: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    c.receive(at(2), &confirm_msg(2, 0, &refs), &mut l).unwrap();
    assert_eq!(
        c.pending_hash.unwrap().tick.get(),
        0,
        "tick 0's fold ended in tick 1"
    );
    assert_eq!(c.stats().fold_slices_over_share, 1);
    // At its own share exactly, nothing counts: 27,173 B slices at interval 4.
    let mut c = fresh();
    c.receive(at(1), &at_interval(4), &mut l).unwrap();
    let rows4: Vec<Vec<u8>> = (0..=4).map(|_| vec![0_u8]).collect();
    let refs4: Vec<&[u8]> = rows4.iter().map(Vec::as_slice).collect();
    c.receive(at(2), &confirm_msg(4, 0, &refs4), &mut l)
        .unwrap();
    assert_eq!(c.stats().largest_fold_slice, 27_173);
    assert_eq!(
        c.stats().fold_slices_over_share,
        0,
        "at the share is not past it"
    );
    // Bypassed, the meeting at tick 2 is refused.
    let mut c = fresh();
    c.receive(at(1), &at_interval(2), &mut l).unwrap();
    c.fold_slice = nz(27_173);
    assert_eq!(
        c.receive(at(2), &confirm_msg(2, 0, &refs), &mut l),
        Err(ClientError::SlicesExceedHashInterval)
    );
}

// -------------------------------------------------------------------- whole sessions

/// Delivers the server's traffic to its clients, then theirs back, for `ticks` ticks.
struct Session {
    server: ServerV2<Toy, u32>,
    clients: Vec<ClientV2<Toy>>,
    links: Vec<Link>,
    now: u64,
}

impl Session {
    fn new(players: u8) -> Self {
        let c = ServerConfigV2::new(&toy(), SIM, base(players), 0, NonZeroU32::new(1).unwrap())
            .unwrap();
        let mut server = ServerV2::new(toy(), c).unwrap();
        let mut rec = Rec::default();
        server.update(at(1_000), &mut rec).unwrap();
        let mut s = Self {
            server,
            clients: (0..players).map(|_| client()).collect(),
            links: (0..players).map(|_| Link::default()).collect(),
            now: 1_000,
        };
        for k in 0..u32::from(players) {
            s.server.join(at(s.now), k, id(k as u8), &mut rec).unwrap();
            s.deliver(&mut rec);
            s.tick(&mut rec, 1);
        }
        s
    }

    fn deliver(&mut self, rec: &mut Rec) {
        for (peer, m) in rec.sent.drain(..) {
            let i = peer as usize;
            self.clients[i]
                .receive(at(self.now), &m, &mut self.links[i])
                .unwrap();
        }
    }

    fn tick(&mut self, rec: &mut Rec, ticks: u32) {
        for _ in 0..ticks {
            self.now += TICK_US;
            self.server.update(at(self.now), rec).unwrap();
            self.deliver(rec);
            for i in 0..self.clients.len() {
                let slot_input = (self.now / TICK_US % 5) as u8;
                self.clients[i]
                    .update(at(self.now), &mut self.links[i], |_| slot_input)
                    .unwrap();
                for m in core::mem::take(&mut self.links[i].sent) {
                    if self.server.slot(i as u32).is_some() {
                        self.server.receive(at(self.now), i as u32, &m).unwrap();
                    }
                }
            }
        }
    }
}

#[test]
fn a_session_converges_every_confirmed_state_on_the_servers_with_no_resync() {
    let mut s = Session::new(3);
    let mut rec = Rec::default();
    s.tick(&mut rec, 300);
    let head = s.server.head().unwrap().get();
    assert!(head > 290);
    for (i, c) in s.clients.iter().enumerate() {
        let st = s.server.player_stats(i as u32).unwrap();
        assert_eq!(st.hash_mismatches, 0, "client {i}");
        assert_eq!(st.resyncs, 0);
        assert!(c.confirmed_tick().unwrap().get() + 2 >= head);
        assert_eq!(c.stats().resyncs, 0);
        assert!(c.stats().hash_reports > 0, "the hash path ran");
        assert_eq!(st.hash_drops.resync_pending, 0);
    }
    // Inputs reached the rows: not all neutral.
    let row = s
        .server
        .committed_row(Tick::new(head - 5).unwrap())
        .unwrap();
    assert!(row.iter().any(|&i| i != 0));
}

/// R1 in one process: a client's nondeterminism is detected and repaired by exactly one State, and
/// its next hash ticks agree. A second drift inside the recurrence window closes it.
#[test]
fn a_drifting_client_gets_exactly_one_state_and_converges_and_a_recurrence_closes_it() {
    let mut s = Session::new(2);
    let mut rec = Rec::default();
    s.tick(&mut rec, 50);
    let at_tick = s.clients[0].confirmed_tick().unwrap().get() + 5;
    s.clients[0].sim.drift_at.set(Some(at_tick));
    s.tick(&mut rec, 40);
    let st = s.server.player_stats(0).unwrap();
    assert_eq!(st.resyncs, 1, "one State per divergence");
    assert_eq!(st.hash_mismatches, 1);
    assert_eq!(s.clients[0].stats().resyncs, 1);
    assert_eq!(s.server.epoch(0), Some(1));
    assert_eq!(s.clients[0].epoch(), Some(1));
    assert_eq!(
        s.server.player_stats(1).unwrap().resyncs,
        0,
        "the other is untouched"
    );
    // Converged: run past the recurrence window with no drift; the next hash ticks agree.
    s.tick(&mut rec, 60);
    let st = s.server.player_stats(0).unwrap();
    assert_eq!((st.resyncs, st.hash_mismatches), (1, 1));
    let head = s.server.head().unwrap();
    assert!(s.clients[0].confirmed_tick().unwrap().get() + 2 >= head.get());
    assert!(rec.closes.is_empty());
    // Now two drifts within 2 hash intervals of each other.
    let t = s.clients[0].confirmed_tick().unwrap().get() + 5;
    s.clients[0].sim.drift_at.set(Some(t));
    s.tick(&mut rec, 18);
    assert_eq!(s.server.player_stats(0).unwrap().resyncs, 2);
    let t = s.clients[0].confirmed_tick().unwrap().get() + 1;
    s.clients[0].sim.drift_at.set(Some(t));
    s.tick(&mut rec, 15);
    assert_eq!(rec.closes, vec![(0, ModelClose::Nondeterminism)]);
    assert!(s.server.player_stats(1).unwrap().hash_mismatches == 0);
}

// -------------------------------------------------------------------- review O

/// With no RTT sample the re-seed margin reads the configured RTTVAR, as lead control does.
#[test]
fn the_reseed_margin_uses_the_configured_rttvar_with_no_sample() {
    let run = |rttvar: u64| {
        let cfg = ClientConfig::new().with_initial_rtt_us(0, rttvar);
        let mut c = ClientV2::new(toy(), SIM, cfg).unwrap();
        let mut l = Link::default();
        c.receive(
            at(1),
            &state_msg(SIM, Reason::Start, 0, Some(0), 1, &[0]),
            &mut l,
        )
        .unwrap();
        // A forward step of 1 s, and samples at its new level: 100 ticks below the estimate.
        for k in 1..=6_u32 {
            c.receive(
                at(1_000_000 + u64::from(k)),
                &confirm_msg(k, k, &[&[0]]),
                &mut l,
            )
            .unwrap();
        }
        c.stats().head_reseeds
    };
    assert_eq!(run(0), 1, "the control: the margin is 2 ticks");
    assert_eq!(run(1_000_000), 0, "4 × 1 s of variation holds the estimate");
}

// -------------------------------------------------------------------- the fold's config

#[test]
fn a_client_above_the_whole_limit_needs_a_codec_that_slices_and_a_slice_it_takes() {
    use netcore_sim::wire::arena::ArenaInputCodec;

    use crate::wire::testsims::{Defect, DefectiveStates, SizedState, TestSim};
    let nz = |n| NonZeroU32::new(n).unwrap();
    let sized = |len| TestSim::<ArenaInputCodec, SizedState> {
        state: SizedState { len },
        ..Default::default()
    };
    let cfg = ClientConfig::new();
    assert!(matches!(
        ClientV2::new(sized(40_000), SIM, cfg),
        Err(ClientError::Config)
    ));
    assert!(
        ClientV2::new(sized(32_768), SIM, cfg).is_ok(),
        "at the limit: whole"
    );
    assert!(
        ClientV2::new(sized(40_000), SIM, cfg.with_whole_state_limit_bytes(40_000)).is_ok(),
        "the limit is the config's"
    );
    let bad = |len| TestSim::<ArenaInputCodec, DefectiveStates> {
        state: DefectiveStates {
            len,
            mode: Defect::EmptyMore,
        },
        ..Default::default()
    };
    assert!(matches!(
        ClientV2::new(bad(40_000), SIM, cfg.with_slice_bytes(nz(9))),
        Err(ClientError::Config)
    ));
    let at_min = ClientV2::new(bad(40_000), SIM, cfg.with_slice_bytes(nz(10)));
    assert_eq!(
        at_min.map(|c| (c.sliced, c.state_buf.len())).ok(),
        Some((true, 40_010))
    );
    assert!(matches!(
        ClientV2::new(
            bad(40_000),
            SIM,
            cfg.with_slice_bytes(nz(crate::wire::MAX_STATE_BYTES + 1))
        ),
        Err(ClientError::Config)
    ));
    let whole = ClientV2::new(sized(100), SIM, cfg).map(|c| (c.sliced, c.state_buf.len()));
    assert_eq!(whole.ok(), Some((false, 100)), "whole: no slice's room");
}

/// M2-E52: a resync State more than the window from the client's own tick is refused before a step,
/// so no State makes a client replay an unbounded gap.
#[test]
fn a_resync_state_far_from_the_client_is_fatal_before_a_step() {
    let window = 1_u32 << 14;
    for (from, to) in [
        (200_000, 5),
        (5, 200_000),
        (20_000, 20_000 - window - 1),
        (5, 5 + window + 1),
    ] {
        let mut c = client();
        let mut l = Link::default();
        let start = state_msg(SIM, Reason::Start, 0, Some(from), 1, &[0]);
        c.receive(at(1), &start, &mut l).unwrap();
        let resync = state_msg(SIM, Reason::Resync, 1, Some(to), 1, &[0]);
        assert_eq!(
            c.receive(at(2), &resync, &mut l),
            Err(ClientError::Fatal(WireError::StateTooFar)),
            "{from} to {to}"
        );
        assert_eq!(c.stats().steps, 0, "{from} to {to}");
        assert_eq!(c.stats().resyncs, 0, "{from} to {to}");
    }
    for to in [20_000 - window, 20_000 + window] {
        let mut c = client();
        let mut l = Link::default();
        let start = state_msg(SIM, Reason::Start, 0, Some(20_000), 1, &[0]);
        c.receive(at(1), &start, &mut l).unwrap();
        let resync = state_msg(SIM, Reason::Resync, 1, Some(to), 1, &[0]);
        c.receive(at(2), &resync, &mut l).unwrap();
        assert_eq!(c.stats().resyncs, 1);
        let anywhere = state_msg(SIM, Reason::Start, 0, Some(4_000_000), 1, &[0]);
        c.receive(at(3), &anywhere, &mut l).unwrap();
    }
}

/// M2-E53: a resync repairs the session it is in, so one with another player count is refused, and
/// a start State drops the rows held for the timeline it replaces.
#[test]
fn a_resync_state_with_other_session_parameters_is_fatal() {
    let (mut c, mut l) = started(2);
    let other = state_msg(SIM, Reason::Resync, 1, Some(5), 3, &[0, 0, 0]);
    assert_eq!(
        c.receive(at(2), &other, &mut l),
        Err(ClientError::Fatal(WireError::SessionChanged))
    );
    assert_eq!(c.stats().resyncs, 0);
    // A held row of two players, then a session of three that reaches it.
    c.receive(at(3), &confirm_msg(7, 7, &[&[1, 1]]), &mut l)
        .unwrap();
    assert_eq!(c.pending_confirm.len(), 1);
    let start = state_msg(SIM, Reason::Start, 0, Some(6), 3, &[0, 0, 0]);
    c.receive(at(4), &start, &mut l).unwrap();
    assert!(c.pending_confirm.is_empty());
    assert_eq!(c.fault(), None);
}

#[test]
fn a_v2_client_refuses_a_prediction_cap_that_could_meet_the_resync_window() {
    let window = 1_u32 << 14;
    for (cap, ok) in [(window - 64, true), (window - 63, false)] {
        let cfg = ClientConfig::new()
            .with_history_ticks(1 << 16)
            .unwrap()
            .with_max_prediction_ticks(cap)
            .unwrap();
        assert_eq!(ClientV2::new(toy(), SIM, cfg).is_ok(), ok, "{cap}");
    }
}
