//! The lockstep server (C15 › Lockstep server): its configuration domains, join and leave,
//! the tick schedule and its catch-up cap, the commit rule, the lead limit, the FATAL
//! checks, hash comparison and its drop reasons, Confirm streaming (the budget, the 64-row
//! cap, the heartbeat, the history bound), refused sends, and the terminal sim fault.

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

use netcore_base::codec::Writer;
use netcore_base::hash::fnv1a32;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::{Arena, ArenaInput, ArenaState, Axis};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, SimError, Simulation, StateCodec, Tick};

use super::*;
use crate::wire::testsims::{NoBoost, RefusingState, SizedState, TestSim};
use crate::wire::{
    CONFIRM, ConfirmStorage, HashReport, InputStorage, Reason, TickRate, decode_confirm,
    decode_state, encode_inputs,
};

/// A link that records every send and refuses on request.
#[derive(Debug, Default)]
pub(crate) struct Recorder {
    pub(crate) sent: Vec<(u32, Reliability, Vec<u8>)>,
    pub(crate) refuse: Option<SendError>,
}

impl MessageLink for Recorder {
    type Peer = u32;

    fn send(&mut self, peer: u32, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if let Some(e) = self.refuse {
            return Err(e);
        }
        self.sent.push((peer, reliability, msg.to_vec()));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _peer: u32) -> Option<LinkStats> {
        Some(LinkStats::default())
    }

    fn unreliable_queued(&self, _peer: u32) -> bool {
        false
    }

    fn close(
        &mut self,
        _peer: u32,
        _reason: netcore_proto::link::ModelClose,
    ) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        self.send(peer, Reliability::Reliable, &whole)
    }
}

impl Recorder {
    fn take(&mut self) -> Vec<(u32, Reliability, Vec<u8>)> {
        core::mem::take(&mut self.sent)
    }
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

fn rate(hz: u32) -> TickRate {
    TickRate::new(hz).unwrap()
}

fn input(dx: Axis, boost: bool) -> ArenaInput {
    ArenaInput {
        dx,
        dy: Axis::Zero,
        boost,
    }
}

fn neutral() -> ArenaInput {
    Arena::new().neutral_input()
}

/// 60 Hz: tick T is due ⌈(T + 1) × 10⁶ ÷ 60⌉ µs after the first update.
fn due60(t: u64) -> u64 {
    ((t + 1) * 1_000_000).div_ceil(60)
}

type ArenaServer = Server<Arena, u32>;

fn server(players: u8) -> ArenaServer {
    Server::new(Arena::new(), ServerConfig::new(pc(players), rate(60), 7)).unwrap()
}

fn inputs_msg(
    confirmed: Option<u32>,
    start: u32,
    ins: &[ArenaInput],
    hash: Option<HashReport>,
) -> Vec<u8> {
    let mut buf = vec![0_u8; 256];
    let mut w = Writer::new(&mut buf);
    encode_inputs(
        &ArenaInputCodec,
        &mut w,
        confirmed.map(tick),
        start,
        ins,
        hash,
    )
    .unwrap();
    w.written().unwrap().to_vec()
}

/// A Confirm's (highest input tick, head, start tick, rows).
type Rows = (Option<Tick>, Option<Tick>, u32, Vec<Vec<ArenaInput>>);

fn confirm(msg: &[u8], players: u8) -> Rows {
    let mut st = ConfirmStorage::new(neutral());
    let c = decode_confirm(&ArenaInputCodec, msg, pc(players), &mut st).unwrap();
    (
        c.highest_input_tick,
        c.head,
        c.start_tick,
        c.rows.iter().map(<[ArenaInput]>::to_vec).collect(),
    )
}

/// The Confirms of one update, by peer.
fn confirms(sent: &[(u32, Reliability, Vec<u8>)], peer: u32, players: u8) -> Vec<Rows> {
    sent.iter()
        .filter(|(p, r, m)| *p == peer && *r == Reliability::Unreliable && m[0] == CONFIRM)
        .map(|(_, _, m)| confirm(m, players))
        .collect()
}

fn hash_of(s: &ArenaState) -> u32 {
    let mut buf = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    ArenaStateCodec.encode(s, &mut w).unwrap();
    fnv1a32(w.written().unwrap())
}

#[test]
fn config_defaults_are_ts_and_setters_refuse_outside_the_domain() {
    let c = ServerConfig::new(pc(32), rate(60), 1);
    assert_eq!(c.hash_interval().get(), 30);
    assert_eq!(c.history_ticks(), 1024);
    assert_eq!(c.max_lead_ticks(), 120);
    assert_eq!(c.confirm_budget_bytes(), 1100);
    // TS: max(1, Math.round(tickRate / 2)), half up.
    for (hz, h) in [(1, 1), (2, 1), (3, 2), (61, 31), (1000, 500)] {
        assert_eq!(
            ServerConfig::new(pc(1), rate(hz), 0).hash_interval().get(),
            h
        );
    }
    let c = ServerConfig::new(pc(2), rate(60), 1);
    assert_eq!(c.with_hash_interval(0), Err(ServerError::Config));
    for h in [0, 3, 1000, 1 << 17] {
        assert_eq!(c.with_history_ticks(h), Err(ServerError::Config), "{h}");
    }
    for h in [1, 2, 64, 1 << 16] {
        assert_eq!(c.with_history_ticks(h).unwrap().history_ticks(), h);
    }
    assert_eq!(
        c.with_max_lead_ticks((1 << 16) + 1),
        Err(ServerError::Config)
    );
    assert_eq!(c.with_max_lead_ticks(0).unwrap().max_lead_ticks(), 0);
    // 24..=1167: the worst Confirm, a 21-byte header and budget − 24 bytes of rows, fits
    // one 1164-byte unreliable message.
    for b in [0, 23, 1168, u32::MAX] {
        assert_eq!(
            c.with_confirm_budget_bytes(b),
            Err(ServerError::Config),
            "{b}"
        );
    }
    for b in [24, 1167] {
        assert_eq!(
            c.with_confirm_budget_bytes(b)
                .unwrap()
                .confirm_budget_bytes(),
            b
        );
    }
}

#[test]
fn join_binds_the_lowest_free_slot_and_sends_the_start_state() {
    let mut s = server(3);
    let mut link = Recorder::default();
    assert_eq!(s.join(10, &mut link).unwrap().get(), 0);
    assert_eq!(s.join(11, &mut link).unwrap().get(), 1);
    assert_eq!(s.join(10, &mut link), Err(ServerError::AlreadyJoined));
    let sent = link.take();
    assert_eq!(sent.len(), 2);
    let (peer, rel, msg) = &sent[1];
    assert_eq!((*peer, *rel), (11, Reliability::Reliable));
    let mut st = InputStorage::new(neutral());
    let m = decode_state(&ArenaInputCodec, &ArenaStateCodec, msg, &mut st).unwrap();
    assert_eq!(m.header.reason, Reason::Start);
    assert_eq!(m.header.slot.get(), 1);
    assert_eq!(m.header.player_count.get(), 3);
    assert_eq!(m.header.tick_rate.get(), 60);
    assert_eq!(m.header.hash_interval.get(), 30);
    assert_eq!(m.header.tick, None);
    assert_eq!(m.last_inputs, &[neutral(); 3]);
    assert_eq!(&m.state, s.state());

    s.leave(10).unwrap();
    assert_eq!(s.leave(10), Err(ServerError::UnknownPeer));
    assert_eq!(s.join(12, &mut link).unwrap().get(), 0, "the freed slot");
    assert_eq!(s.join(13, &mut link).unwrap().get(), 2);
    assert_eq!(s.join(14, &mut link), Err(ServerError::SessionFull));
    assert_eq!(s.player_stats(14), None);
}

#[test]
fn a_join_whose_state_cannot_be_sent_changes_nothing() {
    let mut s = server(1);
    let mut link = Recorder {
        refuse: Some(SendError::Backpressure),
        ..Recorder::default()
    };
    assert_eq!(
        s.join(1, &mut link),
        Err(ServerError::Link(SendError::Backpressure))
    );
    assert_eq!(s.slot(1), None);
    link.refuse = None;
    assert_eq!(s.join(2, &mut link).unwrap().get(), 0);
}

#[test]
fn a_late_joiner_gets_the_state_and_row_at_the_head() {
    let mut s = server(2);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.receive(
        at(1),
        1,
        &inputs_msg(None, 0, &[input(Axis::Pos, true); 3], None),
    )
    .unwrap();
    s.update(at(due60(2)), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(2)));
    link.take();
    s.join(2, &mut link).unwrap();
    let sent = link.take();
    let mut st = InputStorage::new(neutral());
    let m = decode_state(&ArenaInputCodec, &ArenaStateCodec, &sent[0].2, &mut st).unwrap();
    assert_eq!(m.header.tick, Some(tick(2)));
    assert_eq!(m.last_inputs, &[input(Axis::Pos, true), neutral()]);
    assert_eq!(&m.state, s.state());
}

#[test]
fn the_tick_schedule_is_ts_rule_in_integer_microseconds() {
    let mut s = server(1);
    let mut link = Recorder::default();
    assert_eq!(
        s.next_deadline(),
        None,
        "the clock starts at the first update"
    );
    let t0 = 5_000;
    s.update(at(t0), &mut link).unwrap();
    assert_eq!(s.head(), None);
    assert_eq!(s.next_deadline(), Some(at(t0 + due60(0))));
    s.update(at(t0 + due60(0) - 1), &mut link).unwrap();
    assert_eq!(s.head(), None, "one µs before tick 0 is due");
    s.update(at(t0 + due60(0)), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(0)));
    s.update(at(t0 + due60(9)), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(9)), "every tick due commits");
    assert_eq!(s.next_deadline(), Some(at(t0 + due60(10))));
    // A backward now is refused and changes nothing.
    assert_eq!(s.update(at(t0), &mut link), Err(ServerError::Backward));
    assert_eq!(
        s.receive(at(t0), 9, &[]),
        Err(ServerError::Backward),
        "receive checks time first"
    );
    assert_eq!(s.head(), Some(tick(9)));
}

#[test]
fn after_a_stall_exactly_four_seconds_of_ticks_commit() {
    let mut s = server(1);
    let mut link = Recorder::default();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(9)), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(9)));
    // 30 s later: 1,800 ticks are due, 240 commit, and t₀ moves forward by the rest.
    let stall = due60(9) + 30_000_000;
    s.update(at(stall), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(249)));
    // TS: startTime += (target − head − maxCatchUp) × stepMs. The next tick is due one step
    // after the skipped ones.
    let due = (stall * 60) / 1_000_000; // ticks due at `stall` before the cap
    let skipped = due - 1 - 9 - 240;
    assert_eq!(
        s.next_deadline(),
        Some(at(((250 + 1 + skipped) * 1_000_000).div_ceil(60)))
    );
    s.update(s.next_deadline().unwrap(), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(250)));
}

#[test]
fn the_commit_rule() {
    let sim = Arena::new();
    let mut s = server(3);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap(); // slot 0
    s.join(2, &mut link).unwrap(); // slot 1; slot 2 stays empty
    s.update(at(0), &mut link).unwrap();
    let a = input(Axis::Pos, false);
    let b = input(Axis::Neg, true);
    let c = input(Axis::Neg, false);
    // Slot 0 sends ticks 0..=1 on time; slot 1 sends nothing.
    s.receive(at(1), 1, &inputs_msg(None, 0, &[a, b], None))
        .unwrap();
    s.update(at(due60(1)), &mut link).unwrap();
    // Slot 1's inputs for ticks 0 and 1 arrive late: merged into tick 2 (the arena keeps the
    // newer stick and ORs the boosts), each counted late.
    s.receive(at(due60(1) + 1), 2, &inputs_msg(None, 0, &[b, c], None))
        .unwrap();
    s.update(at(due60(3)), &mut link).unwrap();
    let st = s.player_stats(2).unwrap();
    assert_eq!(st.late_inputs, 2);
    assert_eq!(st.substituted_ticks, 2 + 1, "ticks 0, 1, then 3");
    assert_eq!(
        s.player_stats(1).unwrap().substituted_ticks,
        2,
        "ticks 2 and 3 repeat b"
    );

    let n = neutral();
    let merged = sim.merge_inputs(&b, &c);
    assert_eq!(merged, input(Axis::Neg, true));
    let want = [
        vec![a, n, n],
        vec![b, n, n],
        vec![b, merged, n],
        vec![b, merged, n],
    ];
    let mut state = sim.create(7, pc(3)).unwrap();
    for (t, row) in want.iter().enumerate() {
        sim.step(&mut state, row, tick(t as u32), &mut Meter::new(u64::MAX))
            .unwrap();
    }
    assert_eq!(s.state(), &state);
    // And the Confirm streams the same rows, from the start (no acknowledgement yet).
    let sent = link.take();
    let last = confirms(&sent, 2, 3).pop().unwrap();
    assert_eq!(last, (Some(tick(1)), Some(tick(3)), 0, want.to_vec()));
}

#[test]
fn inputs_beyond_the_lead_are_rejected_with_the_rest_of_their_message() {
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(1), rate(60), 7)
            .with_max_lead_ticks(5)
            .unwrap(),
    )
    .unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(0)), &mut link).unwrap(); // head 0: inputs up to tick 5 accepted
    let x = input(Axis::Pos, false);
    s.receive(at(due60(0)), 1, &inputs_msg(None, 3, &[x; 8], None))
        .unwrap();
    assert_eq!(
        s.player_stats(1).unwrap().rejected_inputs,
        5,
        "ticks 6..=10"
    );
    // Duplicates and old ticks are skipped, not rejected: the highest tick held is 5.
    s.receive(at(due60(0)), 1, &inputs_msg(None, 0, &[x; 6], None))
        .unwrap();
    assert_eq!(s.player_stats(1).unwrap().rejected_inputs, 5);
    // A startTick near 2³² is beyond any lead, never a wrap.
    s.receive(
        at(due60(0)),
        1,
        &inputs_msg(None, u32::MAX - 1, &[x; 4], None),
    )
    .unwrap();
    assert_eq!(s.player_stats(1).unwrap().rejected_inputs, 9);
}

#[test]
fn fatal_messages_change_nothing() {
    let mut s = server(1);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(2)), &mut link).unwrap();
    let before = s.player_stats(1).unwrap();
    let x = input(Axis::Pos, true);
    // An acknowledgement beyond the head, and an otherwise valid message.
    assert_eq!(
        s.receive(at(due60(2)), 1, &inputs_msg(Some(3), 3, &[x], None)),
        Err(ServerError::Fatal(WireError::AckBeyondHead))
    );
    for bad in [
        vec![],
        vec![0x10],
        vec![0x12, 0, 0, 0, 0],
        vec![0x11, 0, 0, 33],
    ] {
        assert!(matches!(
            s.receive(at(due60(2)), 1, &bad),
            Err(ServerError::Fatal(_))
        ));
    }
    assert_eq!(
        s.receive(at(due60(2)), 9, &inputs_msg(None, 0, &[], None)),
        Err(ServerError::UnknownPeer)
    );
    assert_eq!(s.player_stats(1).unwrap(), before);
    // Nothing joined the pending inputs: tick 3 repeats the neutral input.
    s.update(at(due60(3)), &mut link).unwrap();
    assert_eq!(s.player_stats(1).unwrap().substituted_ticks, 4);
    // At the head exactly, the acknowledgement is accepted.
    s.receive(at(due60(3)), 1, &inputs_msg(Some(3), 4, &[x], None))
        .unwrap();
}

#[test]
fn hash_reports_are_compared_once_per_tick_and_drops_are_counted_by_reason() {
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(1), rate(60), 7)
            .with_hash_interval(2)
            .unwrap(),
    )
    .unwrap();
    let sim = Arena::new();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let report = |t: u32, h: u32| Some(HashReport { tick: t, hash: h });
    // Before the client acknowledges its State (tick −1, so any tick ≥ 0 passes that check)
    // the head is −1: everything is in the future.
    s.receive(at(1), 1, &inputs_msg(None, 0, &[], report(0, 1)))
        .unwrap();
    assert_eq!(s.player_stats(1).unwrap().hash_drops.future, 1);
    s.update(at(due60(5)), &mut link).unwrap();
    let mut state = sim.create(7, pc(1)).unwrap();
    let mut hashes = Vec::new();
    for t in 0..=5 {
        sim.step(&mut state, &[neutral()], tick(t), &mut Meter::new(u64::MAX))
            .unwrap();
        hashes.push(hash_of(&state));
    }
    let r = |s: &mut ArenaServer, ack: Option<u32>, t: u32, h: u32| {
        let now = at(due60(u64::from(s.head().unwrap().get())));
        s.receive(now, 1, &inputs_msg(ack, 6, &[], report(t, h)))
            .unwrap();
        s.player_stats(1).unwrap()
    };
    let st = r(&mut s, Some(5), 4, hashes[4]);
    assert_eq!(
        (st.hash_mismatches, st.hash_drops.future),
        (0, 1),
        "a match"
    );
    let st = r(&mut s, Some(5), 3, 0);
    assert_eq!(st.hash_drops.not_a_hash_tick, 1);
    let st = r(&mut s, Some(5), 6, 0);
    assert_eq!(st.hash_drops.future, 2);
    for _ in 0..3 {
        r(&mut s, Some(5), 2, hashes[2] ^ 1);
    }
    let st = r(&mut s, Some(5), 4, hashes[4] ^ 1);
    assert_eq!(
        st.hash_mismatches, 2,
        "one per mismatching hash tick, however many repeats"
    );
    let st = r(&mut s, Some(5), 0, hashes[0]);
    assert_eq!(st.hash_mismatches, 2);
    // The ring holds 64 hash ticks: after 2 × 64 more ticks, tick 0's hash is gone.
    s.update(at(due60(5 + 128)), &mut link).unwrap();
    let st = r(&mut s, Some(133), 0, hashes[0]);
    assert_eq!(st.hash_drops.expired, 1);
    assert_eq!(st.hash_mismatches, 2);
}

#[test]
fn a_report_at_or_before_the_unacknowledged_state_is_dropped() {
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(2), rate(60), 7)
            .with_hash_interval(1)
            .unwrap(),
    )
    .unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(9)), &mut link).unwrap();
    s.join(2, &mut link).unwrap(); // its State is at tick 9
    let report = Some(HashReport { tick: 9, hash: 0 });
    s.receive(at(due60(9)), 2, &inputs_msg(None, 10, &[], report))
        .unwrap();
    assert_eq!(s.player_stats(2).unwrap().hash_drops.resync_pending, 1);
    // Once an update sees the acknowledgement, the report is compared (and mismatches).
    s.receive(at(due60(9)), 2, &inputs_msg(Some(9), 10, &[], None))
        .unwrap();
    s.update(at(due60(9) + 1), &mut link).unwrap();
    s.receive(at(due60(9) + 1), 2, &inputs_msg(Some(9), 10, &[], report))
        .unwrap();
    assert_eq!(s.player_stats(2).unwrap().hash_mismatches, 1);
}

#[test]
fn confirms_stream_from_the_acknowledgement_within_the_budget() {
    let mut s = server(2);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    link.take();
    s.update(at(due60(99)), &mut link).unwrap();
    let sent = link.take();
    let c = confirms(&sent, 1, 2);
    assert_eq!(c.len(), 1);
    let (highest, head, start, rows) = &c[0];
    assert_eq!((*highest, *head, *start), (None, Some(tick(99)), 0));
    assert_eq!(rows.len(), 64, "at most 64 rows");
    // After an acknowledgement, from ack + 1.
    s.receive(at(due60(99)), 1, &inputs_msg(Some(90), 100, &[], None))
        .unwrap();
    s.update(at(due60(100)), &mut link).unwrap();
    let c = confirms(&link.take(), 1, 2);
    assert_eq!((c[0].2, c[0].3.len()), (91, 10));

    // A budget of 24 + 3 bytes holds one full first row of two arena inputs and nothing more.
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(2), rate(60), 7)
            .with_confirm_budget_bytes(27)
            .unwrap(),
    )
    .unwrap();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    link.take();
    s.update(at(due60(5)), &mut link).unwrap();
    let c = confirms(&link.take(), 1, 2);
    assert_eq!(
        (c[0].2, c[0].3.len()),
        (0, 1),
        "the second row's mask byte does not fit"
    );
}

#[test]
fn an_unchanged_head_resends_its_confirm_only_after_50_ms() {
    let mut s = Server::new(Arena::new(), ServerConfig::new(pc(1), rate(10), 7)).unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    assert_eq!(
        confirms(&link.take(), 1, 1).len(),
        1,
        "the first update sends"
    );
    s.update(at(49_999), &mut link).unwrap();
    assert!(confirms(&link.take(), 1, 1).is_empty());
    assert_eq!(
        s.next_deadline(),
        Some(at(50_000)),
        "the heartbeat is sooner than tick 0"
    );
    s.update(at(50_000), &mut link).unwrap();
    assert_eq!(confirms(&link.take(), 1, 1).len(), 1);
    s.update(at(100_000), &mut link).unwrap(); // tick 0: a new head sends at once
    s.update(at(100_001), &mut link).unwrap();
    assert_eq!(confirms(&link.take(), 1, 1).len(), 1);
}

#[test]
fn a_player_behind_the_history_gets_no_confirm_and_is_counted() {
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(1), rate(60), 7)
            .with_history_ticks(4)
            .unwrap(),
    )
    .unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(3)), &mut link).unwrap(); // head 3: from 0 ≥ oldest 0
    assert_eq!(confirms(&link.take(), 1, 1).len(), 2);
    s.update(at(due60(4)), &mut link).unwrap(); // head 4: oldest 1 > from 0
    assert!(confirms(&link.take(), 1, 1).is_empty());
    assert_eq!(s.player_stats(1).unwrap().behind_history, 1);
    // The deadline stays ahead (the withheld Confirm counts as the tick's), so a driver
    // that runs at next_deadline never spins.
    assert!(s.next_deadline().unwrap() > at(due60(4)));
    s.receive(at(due60(4)), 1, &inputs_msg(Some(3), 4, &[], None))
        .unwrap();
    s.update(at(due60(5)), &mut link).unwrap();
    let c = confirms(&link.take(), 1, 1);
    assert_eq!((c[0].2, c[0].3.len()), (4, 2));
}

#[test]
fn a_refused_confirm_is_counted_and_the_tick_goes_on() {
    let mut s = server(1);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    link.refuse = Some(SendError::Backpressure);
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(1)), &mut link).unwrap();
    assert_eq!(s.head(), Some(tick(1)));
    assert_eq!(s.player_stats(1).unwrap().unreliable_refused, 2);
}

/// The arena, faulting at tick 3.
#[derive(Debug, Default)]
struct FaultAt3(Arena);

impl Simulation for FaultAt3 {
    type Input = ArenaInput;
    type State = ArenaState;
    type InputCodec = ArenaInputCodec;
    type StateCodec = ArenaStateCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        self.0.input_codec()
    }

    fn state_codec(&self) -> &ArenaStateCodec {
        self.0.state_codec()
    }

    fn neutral_input(&self) -> ArenaInput {
        self.0.neutral_input()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<ArenaState, SimError> {
        self.0.create(seed, players)
    }

    fn step(
        &self,
        state: &mut ArenaState,
        inputs: &[ArenaInput],
        t: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        if t.get() == 3 {
            return Err(SimError::Overflow);
        }
        self.0.step(state, inputs, t, meter)
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.0.max_step_wu(players)
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        self.0.sim_id()
    }
}

#[test]
fn a_sim_fault_is_terminal() {
    let mut s: Server<FaultAt3, u32> =
        Server::new(FaultAt3::default(), ServerConfig::new(pc(2), rate(60), 7)).unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let fault = Err(ServerError::Sim(SimError::Overflow));
    assert_eq!(s.update(at(due60(5)), &mut link), fault);
    assert_eq!(s.head(), Some(tick(2)));
    assert_eq!(s.fault(), Some(ServerError::Sim(SimError::Overflow)));
    assert_eq!(s.update(at(due60(6)), &mut link), fault);
    assert_eq!(s.join(2, &mut link).map(|_| ()), fault);
    assert_eq!(s.receive(at(due60(6)), 1, &[]), fault);
    assert_eq!(s.leave(1), fault);
}

/// Review C (S3): a player silent while the head advanced could then queue an entry per late
/// input, head − highest + lead of them, though the documented bound is its lead. Late inputs
/// now fold into one pending entry at receive, by the same left fold commit applies, carrying
/// their count, so pending ≤ lead + 1 and `late_inputs` is unchanged.
#[test]
fn a_silent_then_flooding_player_queues_at_most_its_lead() {
    let mut s = server(2);
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.update(at(due60(999)), &mut link).unwrap();
    let head = s.head().unwrap().get();
    // a boosts and b steers, so the committed row shows both halves of the arena's merge.
    let a = input(Axis::Zero, true);
    let b = input(Axis::Pos, false);
    let run: Vec<ArenaInput> = (0..32).map(|i| if i % 2 == 0 { a } else { b }).collect();
    let mut sent = 0_u64;
    // Late inputs for ticks 0..=head (the last, tick 999, is b), then a gap at head + 1 so its
    // commit holds the late fold alone, then the lead: ticks head + 2 ..= head + 120.
    let mut start = 0;
    while start + 31 <= head {
        s.receive(at(due60(999)), 1, &inputs_msg(None, start, &run, None))
            .unwrap();
        start += 32;
        sent += 32;
    }
    let rest: Vec<ArenaInput> = (start..=head)
        .map(|t| if t % 2 == 0 { a } else { b })
        .collect();
    s.receive(
        at(due60(999)),
        1,
        &inputs_msg(Some(head), start, &rest, None),
    )
    .unwrap();
    sent += rest.len() as u64;
    let mut start = head + 2;
    while start + 31 <= head + 120 {
        s.receive(
            at(due60(999)),
            1,
            &inputs_msg(Some(head), start, &run, None),
        )
        .unwrap();
        start += 32;
    }
    let pending = s.players[0].pending.len();
    assert!(pending <= 121, "{pending} pending entries, lead 120");
    link.take();
    s.update(at(due60(1000)), &mut link).unwrap();
    // Every input up to the head was late and is counted once.
    assert_eq!(s.player_stats(1).unwrap().late_inputs, u64::from(head) + 1);
    assert!(sent > u64::from(head));
    // Tick head + 1 commits the fold of every late input in tick order (review V1): the arena
    // keeps the newest stick (tick 999's, b's) and ORs the boosts (a's).
    let c = confirms(&link.take(), 1, 2);
    let (_, _, from, rows) = c.last().unwrap();
    assert_eq!((*from, rows.len()), (head + 1, 1));
    assert_eq!(rows[0][0], input(Axis::Pos, true));
}

/// Review E (P2): mismatches were deduplicated by a high-water mark, so a mismatching report for
/// an older hash tick that arrived after a newer one (unreliable, reordered) went uncounted.
/// C15 counts one per mismatching hash tick: a per-key ring of 64, the hash ring's size, is
/// exact, since a report older than it is dropped as `expired`.
#[test]
fn reordered_mismatching_hash_ticks_each_count_once() {
    let mut s = Server::new(
        Arena::new(),
        ServerConfig::new(pc(1), rate(60), 7)
            .with_hash_interval(1)
            .unwrap(),
    )
    .unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let now = at(due60(5));
    s.update(now, &mut link).unwrap();
    s.receive(now, 1, &inputs_msg(Some(5), 6, &[], None))
        .unwrap();
    s.update(now, &mut link).unwrap();
    for t in [4, 3, 4, 3, 2] {
        let r = Some(HashReport { tick: t, hash: 0 });
        s.receive(now, 1, &inputs_msg(Some(5), 6, &[], r)).unwrap();
    }
    assert_eq!(s.player_stats(1).unwrap().hash_mismatches, 3);
}

type RefusingArena = TestSim<ArenaInputCodec, RefusingState>;

/// Review F (C2): join's Encode errors were returned but not recorded as the terminal fault
/// C15 makes them; the join stays atomic (no slot is taken).
#[test]
fn a_join_whose_state_does_not_encode_faults_terminally() {
    let mut s: Server<RefusingArena, u32> = Server::new(
        RefusingArena::default(),
        ServerConfig::new(pc(2), rate(60), 7),
    )
    .unwrap();
    let mut link = Recorder::default();
    let r = s.join(1, &mut link);
    assert!(matches!(r, Err(ServerError::Encode(_))), "{r:?}");
    assert_eq!(s.fault(), r.err());
    assert_eq!(s.slot(1), None);
    assert!(link.sent.is_empty());
    assert_eq!(s.update(at(0), &mut link), Err(r.err().unwrap()));
}

/// Review G (C3): the server's error paths that had no test.
#[test]
fn a_sim_whose_state_cannot_fit_a_state_is_refused() {
    let sim = TestSim {
        state: SizedState { len: (1 << 20) + 1 },
        ..TestSim::<ArenaInputCodec, SizedState>::default()
    };
    let r = Server::<_, u32>::new(sim, ServerConfig::new(pc(1), rate(60), 1));
    assert_eq!(r.err(), Some(ServerError::Config));
}

#[test]
fn a_state_over_the_message_maximum_is_state_too_large_and_changes_nothing() {
    // A 2²⁰-byte state field fits its own cap, but not with the State's header.
    let sim = TestSim {
        state: SizedState { len: 1 << 20 },
        ..TestSim::<ArenaInputCodec, SizedState>::default()
    };
    let mut s = Server::<_, u32>::new(sim, ServerConfig::new(pc(1), rate(60), 1)).unwrap();
    let mut link = Recorder::default();
    assert_eq!(s.join(1, &mut link), Err(ServerError::StateTooLarge));
    assert_eq!((s.slot(1), s.fault()), (None, None));
    assert!(link.sent.is_empty());
}

#[test]
fn a_hash_tick_whose_state_does_not_encode_faults_terminally() {
    // The join's State encodes; the hash at tick 0 does not.
    let sim = TestSim {
        state: RefusingState {
            allow: core::cell::Cell::new(1),
        },
        ..RefusingArena::default()
    };
    let mut s = Server::<_, u32>::new(sim, ServerConfig::new(pc(1), rate(60), 1)).unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    let r = s.update(at(due60(0)), &mut link);
    assert!(matches!(r, Err(ServerError::Encode(_))), "{r:?}");
    assert_eq!(s.fault(), r.err());
}

#[test]
fn a_confirm_whose_row_does_not_encode_faults_terminally() {
    let mut s = Server::<TestSim<NoBoost, ArenaStateCodec>, u32>::new(
        TestSim::default(),
        ServerConfig::new(pc(1), rate(60), 1),
    )
    .unwrap();
    let mut link = Recorder::default();
    s.join(1, &mut link).unwrap();
    s.update(at(0), &mut link).unwrap();
    s.receive(
        at(1),
        1,
        &inputs_msg(None, 0, &[input(Axis::Pos, true)], None),
    )
    .unwrap();
    let r = s.update(at(due60(0)), &mut link);
    assert!(matches!(r, Err(ServerError::Encode(_))), "{r:?}");
    assert_eq!(s.fault(), r.err());
}

/// Review N: a late move folded into an idle tick survives the commit. The default merge keeps
/// the newer input, and a tictactoe tick with no move is an input too, so the move was lost,
/// against this server's "delayed, never lost".
mod tictactoe_merge {
    use netcore_sim::tictactoe::{Cell, Mark, TicTacToe, TicTacToeInput};
    use netcore_sim::wire::tictactoe::TicTacToeInputCodec;

    use super::*;

    fn msg(start: u32, ins: &[TicTacToeInput]) -> Vec<u8> {
        let mut buf = vec![0_u8; 256];
        let mut w = Writer::new(&mut buf);
        encode_inputs(&TicTacToeInputCodec, &mut w, None, start, ins, None).unwrap();
        w.written().unwrap().to_vec()
    }

    const MOVE: TicTacToeInput = TicTacToeInput {
        cell: Some(Cell::C4),
    };
    const IDLE: TicTacToeInput = TicTacToeInput { cell: None };

    fn after(batches: &[(u32, Vec<TicTacToeInput>)]) -> Mark {
        let mut s: Server<TicTacToe, u32> =
            Server::new(TicTacToe::new(), ServerConfig::new(pc(2), rate(60), 7)).unwrap();
        let mut link = Recorder::default();
        s.join(1, &mut link).unwrap();
        s.join(2, &mut link).unwrap();
        s.update(at(0), &mut link).unwrap();
        s.update(at(due60(1)), &mut link).unwrap();
        for (start, ins) in batches {
            s.receive(at(due60(1) + 1), 1, &msg(*start, ins)).unwrap();
        }
        s.update(at(due60(4)), &mut link).unwrap();
        s.state.board[4]
    }

    #[test]
    fn a_late_move_survives_an_idle_newer_input() {
        assert_eq!(after(&[(0, vec![MOVE])]), Mark::X, "the control");
        assert_eq!(after(&[(0, vec![MOVE, IDLE])]), Mark::X, "late, then idle");
        assert_eq!(
            after(&[(0, vec![MOVE]), (2, vec![IDLE])]),
            Mark::X,
            "late, then an on-time idle"
        );
    }
}
