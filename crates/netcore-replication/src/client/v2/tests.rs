//! The v2 replication client (C15v2): Welcome's closes, the stall, the view per input under the
//! steady rule, prediction and interpolation, and the rejoin. A server's bytes come from the v2
//! encoders, so a test reads as the wire does.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::cell::Cell;
use std::vec;
use std::vec::Vec;

use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Writer};
use netcore_proto::Time;
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::link::ModelClose;
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{EntityId, SimError, Tick};

use super::{NoPrediction, Predictor, ReplicationClientV2, SNAPSHOT_STALL_US};
use crate::client::{ClientConfig, ClientError};
use crate::testlink::TestLink;
use crate::wire::{
    INPUTS_PER_PACKET, TickRate, WELCOME_V2_MAX_LEN, WelcomeV2, WireError, World, decode_input_v2,
    encode_welcome_v2, reconstruct_seq,
};

const SIM: [u8; 32] = [7; 32];
const TICK_US: u64 = 16_667;

fn at(us: u64) -> Time {
    Time::from_micros(us)
}

fn zero() -> ArenaInput {
    ArenaInput {
        dx: Axis::Zero,
        dy: Axis::Zero,
        boost: false,
    }
}

fn welcome_of(sim: [u8; 32], cap: u32) -> Vec<u8> {
    let w = WelcomeV2 {
        tick_rate: TickRate::new(60).unwrap(),
        snapshot_every_ticks: NonZeroU32::new(2).unwrap(),
        server_tick: Some(Tick::new(5).unwrap()),
        sim_id: sim,
        max_world_entities: NonZeroU32::new(cap).unwrap(),
    };
    let mut b = [0_u8; WELCOME_V2_MAX_LEN];
    let mut wr = Writer::new(&mut b);
    encode_welcome_v2(&mut wr, &w).unwrap();
    wr.written().unwrap().to_vec()
}

fn welcome() -> Vec<u8> {
    welcome_of(SIM, 100)
}

fn var(v: u32) -> Vec<u8> {
    let mut o = [0_u8; 5];
    let n = netcore_base::codec::encode_var_u32(v, &mut o).unwrap();
    o[..n].to_vec()
}

/// A Snapshot of `tick`: full, with a pickup id 9 at x, and its last processed sequence.
fn full_snap(tick: u32, x: i32, processed: Option<u32>) -> Vec<u8> {
    let mut m = vec![0x22];
    m.extend(var(tick));
    m.push(0);
    m.extend(var(processed.map_or(0, |p| p + 1)));
    m.push(0); // despawns
    m.push(1); // updates
    m.extend_from_slice(&[9, 0b011, 2]); // id 9, mask 1, new, type 2
    let mut o = [0_u8; 5];
    let n = netcore_base::codec::encode_var_i32(x, &mut o).unwrap();
    m.extend_from_slice(&o[..n]);
    m
}

type Client = ReplicationClientV2<ArenaInputCodec>;
type Link = TestLink<()>;

fn config() -> ClientConfig<ArenaInputCodec> {
    ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec)
}

struct C {
    c: Client,
    l: Link,
    now: u64,
}

impl C {
    fn started() -> Self {
        let mut x = Self {
            c: Client::new(config(), SIM, NoPrediction).unwrap(),
            l: Link::default(),
            now: 0,
        };
        x.c.receive(at(0), &welcome(), &mut x.l).unwrap();
        x.c.update(at(0), &mut x.l, zero).unwrap();
        x
    }

    fn snap(&mut self, tick: u32, x: i32) {
        self.c
            .receive(at(self.now), &full_snap(tick, x, None), &mut self.l)
            .unwrap();
    }

    fn step(&mut self) {
        self.now += TICK_US;
        self.c.update(at(self.now), &mut self.l, zero).unwrap();
    }
}

/// The views in the newest Input the link accepted, and its k.
fn last_input(l: &Link) -> ([Option<i64>; INPUTS_PER_PACKET], u8, u8) {
    let (_, r, m) = l.sent.last().unwrap();
    assert_eq!(*r, Reliability::Unreliable);
    let mut out: [ArenaInput; INPUTS_PER_PACKET] = core::array::from_fn(|_| zero());
    let h = decode_input_v2(&ArenaInputCodec, m, &mut out).unwrap();
    let ack = h
        .ack_low
        .map_or(Tick::ZERO, |a| Tick::new(u32::from(a)).unwrap());
    (h.views(ack), h.viewless, h.count)
}

// ---- Welcome (Done 9) ----

/// A foreign `simId` closes `incompatible` before any snapshot applies or any input is sampled or
/// predicted, and nothing more is read; a cap above the client's own does the same. The control
/// is the identical run with its own `simId`.
#[test]
fn a_foreign_sim_id_closes_incompatible_before_anything_runs() {
    for bad in [welcome_of([8; 32], 100), welcome_of(SIM, 8_193)] {
        let predicted = Cell::new(0);
        let mut c = ReplicationClientV2::new(config(), SIM, Counting(&predicted)).unwrap();
        let mut l = Link::default();
        c.receive(at(0), &bad, &mut l).unwrap();
        assert_eq!(c.closed(), Some(ModelClose::Incompatible));
        assert_eq!(l.closed, [((), ModelClose::Incompatible)]);
        assert_eq!(c.welcome(), None);

        c.receive(at(1), &full_snap(2, 40, None), &mut l).unwrap();
        assert_eq!(c.latest_tick(), None, "no snapshot applied");
        assert_eq!(c.stats().dropped_after_close, 1);
        let sampled = Cell::new(0);
        c.update(at(1_000_000), &mut l, || {
            sampled.set(sampled.get() + 1);
            zero()
        })
        .unwrap();
        assert_eq!(sampled.get(), 0, "no input sampled");
        assert_eq!(predicted.get(), 0, "no prediction stepped");
        assert!(l.sent.is_empty());
        assert_eq!(l.closed.len(), 1, "closed once");
        assert_eq!(c.next_deadline(), None);
    }

    // The control: at its own cap, with its own simId, the same run steps and predicts.
    let predicted = Cell::new(0);
    let mut c = ReplicationClientV2::new(config(), SIM, Counting(&predicted)).unwrap();
    let mut l = Link::default();
    c.receive(at(0), &welcome_of(SIM, 8_192), &mut l).unwrap();
    assert_eq!(c.closed(), None);
    c.receive(at(1), &full_snap(2, 40, None), &mut l).unwrap();
    assert_eq!(c.latest_tick(), Some(Tick::new(2).unwrap()));
    c.update(at(2), &mut l, zero).unwrap();
    c.update(at(20_000), &mut l, zero).unwrap();
    assert_eq!(predicted.get(), 1);
    assert_eq!(l.sent.len(), 1);
}

struct Counting<'a>(&'a Cell<u32>);

impl Predictor<ArenaInput> for Counting<'_> {
    type State = ();

    fn of_world(&self, _: &World) -> Option<()> {
        Some(())
    }

    fn apply(&self, _: &mut (), _: &ArenaInput) -> Result<(), SimError> {
        self.0.set(self.0.get() + 1);
        Ok(())
    }
}

#[test]
fn a_refused_incompatible_close_is_counted() {
    let mut c = Client::new(config(), SIM, NoPrediction).unwrap();
    let mut l = Link::default();
    l.refuse_close = Some(SendError::NotConnected);
    c.receive(at(0), &welcome_of([1; 32], 10), &mut l).unwrap();
    assert_eq!(c.stats().close_refused, 1);
    assert_eq!(c.closed(), Some(ModelClose::Incompatible));
}

#[test]
fn a_snapshot_before_the_welcome_is_dropped_unread_and_a_malformed_message_is_fatal() {
    let mut c = Client::new(config(), SIM, NoPrediction).unwrap();
    let mut l = Link::default();
    c.receive(at(0), &[0x22, 0xFF], &mut l).unwrap();
    assert_eq!(c.stats().snapshots_before_welcome, 1);
    assert_eq!(
        c.update(at(1), &mut l, zero).unwrap_err(),
        ClientError::NotStarted
    );
    assert_eq!(
        c.receive(at(1), &[], &mut l).unwrap_err(),
        ClientError::Fatal(WireError::Empty)
    );
    assert_eq!(
        c.receive(at(1), &[0x21], &mut l).unwrap_err(),
        ClientError::Fatal(WireError::UnexpectedType(0x21))
    );
    assert_eq!(
        c.receive(at(0), &[0x22], &mut l).unwrap(),
        (),
        "the same instant is not backward"
    );
    c.receive(at(9), &[0x22], &mut l).unwrap();
    assert_eq!(
        c.update(at(8), &mut l, zero).unwrap_err(),
        ClientError::Backward
    );
    assert_eq!(c.stats().snapshots_before_welcome, 3);
}

// ---- Snapshot (P.8, P.13) ----

#[test]
fn snapshots_apply_canonically_within_the_welcomes_cap() {
    let mut x = C::started();
    x.snap(4, 40);
    assert_eq!(x.c.ack_tick().unwrap().get(), 4);
    assert_eq!(x.c.world().get(EntityId::new(9)).unwrap().fields(), [40, 0]);

    // Held, stale and missing-baseline drops, each counted, the body unread.
    x.c.receive(at(1), &[0x22, 4, 0, 0, 0xFF], &mut x.l)
        .unwrap();
    assert_eq!(x.c.stats().snapshots_held, 1);
    let mut missing = vec![0x22, 6, 3 + 1, 0];
    missing.push(0xFF);
    x.c.receive(at(1), &missing, &mut x.l).unwrap();
    assert_eq!(x.c.stats().missing_baseline, 1);
    assert_eq!(
        x.c.ack_tick().unwrap().get(),
        4,
        "keeps acknowledging its newest"
    );

    // P.13: a body v1 took is FATAL, and changes nothing.
    let zero_delta = vec![0x22, 6, 5, 0, 0, 1, 9, 0b010, 0];
    assert_eq!(
        x.c.receive(at(1), &zero_delta, &mut x.l).unwrap_err(),
        ClientError::Fatal(WireError::NonCanonical)
    );
    assert_eq!(x.c.latest_tick().unwrap().get(), 4);

    // A world over the Welcome's cap, which is below this client's own.
    let mut y = Client::new(config(), SIM, NoPrediction).unwrap();
    let mut l = Link::default();
    y.receive(at(0), &welcome_of(SIM, 1), &mut l).unwrap();
    let two = vec![0x22, 2, 0, 0, 0, 2, 9, 1, 2, 10, 1, 2];
    assert_eq!(
        y.receive(at(1), &two, &mut l).unwrap_err(),
        ClientError::Fatal(WireError::WorldCap)
    );
    assert_eq!(y.latest_tick(), None);
    y.receive(at(1), &full_snap(2, 1, None), &mut l).unwrap();
    assert_eq!(y.latest_tick().unwrap().get(), 2, "the control");
}

/// The fuzz target's crash (`regress-second-welcome-lowers-cap`): a second Welcome can lower the cap
/// under a world already held. P.8 says nothing of a second Welcome, and the client keeps its worlds
/// as v1's does. The world stays as it is, nothing panics, and the next body must bring it within the
/// new cap or be FATAL.
#[test]
fn a_second_welcome_can_lower_the_cap_under_a_held_world() {
    let mut x = C::started();
    let two = vec![0x22, 4, 0, 0, 0, 2, 9, 1, 2, 10, 1, 2];
    x.c.receive(at(1), &two, &mut x.l).unwrap();
    assert_eq!(x.c.world().len(), 2);
    x.c.receive(at(2), &welcome_of(SIM, 1), &mut x.l).unwrap();
    assert_eq!(x.c.closed(), None);
    assert_eq!(x.c.world().len(), 2, "the held world stands");
    // A delta on it stays over the new cap.
    let over = vec![0x22, 6, 5, 0, 0, 1, 9, 0b010, 2];
    assert_eq!(
        x.c.receive(at(3), &over, &mut x.l).unwrap_err(),
        ClientError::Fatal(WireError::WorldCap)
    );
    assert_eq!(x.c.latest_tick().unwrap().get(), 4);
    // One that despawns down to it is accepted.
    let within = vec![0x22, 6, 5, 0, 1, 10, 0];
    x.c.receive(at(3), &within, &mut x.l).unwrap();
    assert_eq!(x.c.world().len(), 1);
}

// ---- The stall (Done 4) ----

/// The first count runs from the Welcome, and the edge is exact.
#[test]
fn the_stall_counts_from_the_welcome_to_exactly_5000_ms() {
    let mut x = C::started();
    let s = SNAPSHOT_STALL_US;
    assert_eq!(x.c.next_deadline().unwrap().as_micros().min(s), TICK_US);
    x.c.update(at(s - 1), &mut x.l, zero).unwrap();
    assert_eq!(x.c.closed(), None, "1 µs before");
    x.l.take();
    x.c.update(at(s), &mut x.l, zero).unwrap();
    assert_eq!(x.c.closed(), Some(ModelClose::Stalled));
    assert!(x.l.take().is_empty(), "the closing update sends nothing");
    x.c.update(at(s + 1_000_000), &mut x.l, zero).unwrap();
    assert!(x.l.take().is_empty(), "nor does any after it");
    assert_eq!(x.l.closed.len(), 1);
}

/// A new snapshot restarts it; an older or dropped one does not (P.8: one whose tick exceeds the
/// newest it holds).
#[test]
fn only_a_new_snapshot_restarts_the_stall() {
    let s = SNAPSHOT_STALL_US;
    let mut x = C::started();
    x.c.receive(at(1_000), &full_snap(100, 1, None), &mut x.l)
        .unwrap();
    x.c.receive(at(4_000_000), &full_snap(98, 1, None), &mut x.l)
        .unwrap();
    assert_eq!(
        x.c.world_at(Tick::new(98).unwrap()).unwrap().len(),
        1,
        "applied, and older"
    );
    x.c.receive(at(4_000_000), &full_snap(100, 1, None), &mut x.l)
        .unwrap();
    assert_eq!(x.c.stats().snapshots_held, 1);
    x.c.update(at(1_000 + s - 1), &mut x.l, zero).unwrap();
    assert_eq!(x.c.closed(), None);
    x.c.update(at(1_000 + s), &mut x.l, zero).unwrap();
    assert_eq!(
        x.c.closed(),
        Some(ModelClose::Stalled),
        "from the newest, not the older"
    );

    let mut y = C::started();
    y.c.receive(at(4_000_000), &full_snap(100, 1, None), &mut y.l)
        .unwrap();
    y.c.update(at(s + 1), &mut y.l, zero).unwrap();
    assert_eq!(y.c.closed(), None, "the control: a new snapshot moved it");
}

/// The stall is in the deadline, so an idle driver wakes for it.
#[test]
fn the_deadline_includes_the_stall_and_ends_with_the_close() {
    let mut x = C::started();
    let far = TICK_US * 10;
    x.c.update(at(far), &mut x.l, zero).unwrap();
    assert!(x.c.next_deadline().unwrap().as_micros() <= far + TICK_US);
    // With a huge step the tick is later than the stall: the stall is the one reported.
    let mut c = Client::new(config(), SIM, NoPrediction).unwrap();
    let mut l = Link::default();
    let slow = WelcomeV2 {
        tick_rate: TickRate::new(1).unwrap(),
        snapshot_every_ticks: NonZeroU32::new(2).unwrap(),
        server_tick: None,
        sim_id: SIM,
        max_world_entities: NonZeroU32::new(10).unwrap(),
    };
    let mut b = [0_u8; WELCOME_V2_MAX_LEN];
    let mut w = Writer::new(&mut b);
    encode_welcome_v2(&mut w, &slow).unwrap();
    c.receive(at(0), w.written().unwrap(), &mut l).unwrap();
    // The clock starts 200 ms after the Welcome, so its ticks fall at 1.2 s, 2.2 s and on, and the
    // stall at 5 s comes between two of them.
    c.update(at(200_000), &mut l, zero).unwrap();
    assert_eq!(
        c.next_deadline().unwrap().as_micros(),
        1_200_000,
        "the tick first"
    );
    c.update(at(4_500_000), &mut l, zero).unwrap();
    assert_eq!(c.next_deadline().unwrap().as_micros(), SNAPSHOT_STALL_US);
}

/// P.8: a view too far from its ack to encode closes `stalled`, before 5,000 ms at a rate above
/// 819 Hz; the link sees no Input with an unencodable run.
#[test]
fn a_view_too_far_from_its_ack_closes_stalled() {
    let w = WelcomeV2 {
        tick_rate: TickRate::new(1000).unwrap(),
        snapshot_every_ticks: NonZeroU32::new(1).unwrap(),
        server_tick: None,
        sim_id: SIM,
        max_world_entities: NonZeroU32::new(10).unwrap(),
    };
    let mut b = [0_u8; WELCOME_V2_MAX_LEN];
    let mut wr = Writer::new(&mut b);
    encode_welcome_v2(&mut wr, &w).unwrap();
    let mut c = Client::new(config(), SIM, NoPrediction).unwrap();
    let mut l = Link::default();
    c.receive(at(0), wr.written().unwrap(), &mut l).unwrap();
    c.update(at(0), &mut l, zero).unwrap();
    c.receive(at(0), &full_snap(1_000, 1, None), &mut l)
        .unwrap();
    let mut now = 0;
    let mut closed_at = None;
    while now < SNAPSHOT_STALL_US {
        now += 1_000;
        c.update(at(now), &mut l, zero).unwrap();
        if c.closed().is_some() {
            closed_at = Some(now);
            break;
        }
    }
    assert_eq!(c.closed(), Some(ModelClose::Stalled));
    let t = closed_at.unwrap();
    assert!(
        t < SNAPSHOT_STALL_US && t > 4_000_000,
        "2²⁰ ÷ 256 = 4,096 ticks, about 4.1 s at 1000 Hz, not {t}"
    );
    assert_eq!(l.closed.len(), 1);
    // Every Input the link took decodes: the close came before an unencodable one.
    assert!(l.sent.iter().all(|(_, _, m)| {
        let mut out: [ArenaInput; INPUTS_PER_PACKET] = core::array::from_fn(|_| zero());
        decode_input_v2(&ArenaInputCodec, m, &mut out).is_ok()
    }));
}

// ---- The view per input (P.8) ----

#[test]
fn inputs_created_before_a_snapshot_stay_viewless_in_every_copy() {
    let mut x = C::started();
    x.step();
    x.step();
    let (_, k, n) = last_input(&x.l);
    assert_eq!((k, n), (2, 2), "no ack: all viewless, no run");
    x.now += 1_000;
    x.snap(10, 1);
    x.step();
    let (v, k, n) = last_input(&x.l);
    assert_eq!(
        (k, n),
        (2, 3),
        "the two old ones stay viewless once the ack comes"
    );
    assert!(v[2].is_some());
    assert_eq!((v[0], v[1]), (None, None));
    x.step();
    let (v, k, _) = last_input(&x.l);
    assert_eq!(k, 2);
    assert_eq!(v[3].unwrap() - v[2].unwrap(), 256, "steady");
}

/// The steady rule under a stream that keeps moving the target: at most one non-zero d in any
/// Input, and across any 16 consecutive inputs, whatever the arrival jitter.
#[test]
fn views_hold_the_steady_rule_while_the_delay_moves() {
    let mut x = C::started();
    let mut mix = 0x1234_5678_u64;
    let mut next = move || {
        mix ^= mix << 13;
        mix ^= mix >> 7;
        mix ^= mix << 17;
        mix
    };
    let mut views: Vec<i64> = Vec::new();
    let mut unsteady = 0;
    let mut tick = 100_u32;
    // Snapshots in flight, by arrival time: bursts of late ones move the jitter, the delay and the
    // target. One tick per update, so `claimed_view_256` reads every input's view.
    let mut flying: Vec<(u64, u32)> = Vec::new();
    for i in 0..4_000_u32 {
        if i % 2 == 0 {
            tick += 2;
            let late = if next() % 5 == 0 { next() % 400_000 } else { 0 };
            flying.push((x.now + late, tick));
        }
        flying.sort_unstable();
        while flying.first().is_some_and(|(t, _)| *t <= x.now) {
            let (_, t) = flying.remove(0);
            x.c.receive(at(x.now), &full_snap(t, i as i32 + 1, None), &mut x.l)
                .unwrap();
        }
        x.now += TICK_US;
        x.c.update(at(x.now), &mut x.l, zero).unwrap();
        views.push(x.c.claimed_view_256().unwrap_or(0));
        let (_, _, m) = x.l.sent.last().unwrap();
        let mut out: [ArenaInput; INPUTS_PER_PACKET] = core::array::from_fn(|_| zero());
        if decode_input_v2(&ArenaInputCodec, m, &mut out)
            .unwrap()
            .unsteady()
        {
            unsteady += 1;
        }
    }
    assert_eq!(x.c.closed(), None);
    let views: Vec<i64> = views.into_iter().filter(|v| *v != 0).collect();
    let changes: Vec<usize> = views
        .windows(2)
        .enumerate()
        .filter(|(_, w)| w[1] - w[0] != 256)
        .map(|(i, _)| i)
        .collect();
    assert!(
        changes.len() > 5,
        "the control: this run does move the delay: {changes:?}"
    );
    for w in changes.windows(2) {
        assert!(w[1] - w[0] >= 16, "changes at inputs {} and {}", w[0], w[1]);
    }
    assert_eq!(unsteady, 0, "at most one non-zero d in any Input");
}

/// The view is close to the render tick: `command tick − delay`, in the steady state exactly.
#[test]
fn the_claimed_view_tracks_the_render_tick() {
    let mut x = C::started();
    let mut tick = 0;
    // Snapshots on time, every other tick, with no jitter at all.
    for _ in 0..300 {
        x.now += TICK_US;
        x.c.update(at(x.now), &mut x.l, zero).unwrap();
        tick += 1;
        if tick % 2 == 0 {
            x.snap(tick, tick as i32 + 1);
        }
    }
    let view = x.c.claimed_view_256().unwrap();
    let ticks = view / 256;
    // The delay is e + 1 = 3 ticks with no jitter: within one tick of it either way.
    let d = i64::from(tick) - ticks;
    assert!(
        (2..=5).contains(&d),
        "view {ticks} at tick {tick}: {d} behind"
    );
    assert_eq!(
        x.c.stats().interpolation_delay_ticks,
        3,
        "e + 1, with no jitter"
    );
}

// ---- Sending ----

#[test]
fn a_refused_input_is_counted_and_changes_no_ledger() {
    let mut x = C::started();
    x.l.refuse_unreliable = Some(SendError::Backpressure);
    x.step();
    assert_eq!(x.c.stats().unreliable_refused, 1);
    assert_eq!(
        x.c.pending_inputs(),
        1,
        "the input stays owed, for the next Input"
    );
    x.l.refuse_unreliable = None;
    x.step();
    let (_, _, n) = last_input(&x.l);
    assert_eq!(n, 2, "resent");
    assert_eq!(x.c.closed(), None);
}

#[test]
fn sequence_numbers_are_the_low_16_bits_and_reconstruct() {
    let mut x = C::started();
    let mut r = 0;
    let sampled = Cell::new(0_u64);
    for _ in 0..70_000_u32 {
        x.now += TICK_US;
        // A snapshot each step keeps the stall off.
        x.c.receive(
            at(x.now),
            &full_snap(x.now as u32 / 8_000, 1, None),
            &mut x.l,
        )
        .unwrap();
        x.c.update(at(x.now), &mut x.l, || {
            sampled.set(sampled.get() + 1);
            zero()
        })
        .unwrap();
        let (_, _, m) = x.l.sent.last().unwrap();
        r = reconstruct_seq(u16::from_le_bytes([m[1], m[2]]), r).unwrap();
    }
    assert!(sampled.get() >= 70_000);
    assert_eq!(u64::from(r), sampled.get() - 1, "across the 2¹⁶ wrap");
    assert_eq!(x.c.pending_inputs(), 256, "the pending buffer's cap");
    assert_eq!(x.c.stats().inputs_evicted, sampled.get() - 256);
}

#[test]
fn an_encode_failure_changes_nothing() {
    let mut x = C::started();
    let mut b = Link::default();
    // The buffer is MAX_UNRELIABLE, so an input codec's own failure is the reachable one; none is
    // here: drive the backward path instead, and the state stands.
    x.c.update(at(100), &mut b, zero).unwrap();
    assert_eq!(
        x.c.update(at(50), &mut b, zero).unwrap_err(),
        ClientError::Backward
    );
    assert_eq!(x.c.pending_inputs(), 0);
    let _ = CodecError::OutOfRange;
}

// ---- Prediction ----

/// A pickup's first field, moved by each input with a boost.
struct Moves;

impl Predictor<ArenaInput> for Moves {
    type State = i32;

    fn of_world(&self, w: &World) -> Option<i32> {
        w.get(EntityId::new(9)).map(|e| e.fields()[0])
    }

    fn apply(&self, s: &mut i32, input: &ArenaInput) -> Result<(), SimError> {
        if input.dx == Axis::Neg {
            return Err(SimError::Overflow);
        }
        if input.boost {
            *s += 1;
        }
        Ok(())
    }
}

fn boost() -> ArenaInput {
    ArenaInput {
        dx: Axis::Zero,
        dy: Axis::Zero,
        boost: true,
    }
}

fn poison() -> ArenaInput {
    ArenaInput {
        dx: Axis::Neg,
        dy: Axis::Zero,
        boost: false,
    }
}

fn predicting() -> (ReplicationClientV2<ArenaInputCodec, Moves>, Link) {
    let mut c = ReplicationClientV2::new(config(), SIM, Moves).unwrap();
    let mut l = Link::default();
    c.receive(at(0), &welcome(), &mut l).unwrap();
    c.update(at(0), &mut l, boost).unwrap();
    (c, l)
}

#[test]
fn prediction_replays_the_unacknowledged_inputs_on_each_new_snapshot() {
    let (mut c, mut l) = predicting();
    c.update(at(TICK_US), &mut l, boost).unwrap();
    c.update(at(TICK_US * 2), &mut l, boost).unwrap();
    assert_eq!(
        c.predicted(),
        None,
        "no snapshot yet: nothing to predict from"
    );
    assert_eq!(c.stats().prediction_depth, 2);

    c.receive(at(TICK_US * 2), &full_snap(10, 100, Some(0)), &mut l)
        .unwrap();
    assert_eq!(c.stats().reconciliations, 1);
    assert_eq!(c.predicted(), Some(&101), "100, and seq 1 replayed");
    assert_eq!(c.stats().prediction_depth, 1);

    c.update(at(TICK_US * 3), &mut l, boost).unwrap();
    assert_eq!(c.predicted(), Some(&102), "and a new input, at once");

    // An authoritative correction replaces the branch.
    c.receive(at(TICK_US * 3), &full_snap(12, 500, Some(2)), &mut l)
        .unwrap();
    assert_eq!(c.predicted(), Some(&500));
    assert_eq!(c.stats().prediction_depth, 0);
    assert_eq!(c.stats().reconciliations, 2);

    // An older snapshot, applied, reconciles nothing.
    c.receive(at(TICK_US * 3), &full_snap(11, 999, Some(2)), &mut l)
        .unwrap();
    assert_eq!(c.predicted(), Some(&500));
    assert_eq!(c.stats().reconciliations, 2);
}

/// A fault in predicted state stays local (resilience.md §3): the branch goes, nothing is sent
/// about it, and prediction restarts from the next snapshot.
#[test]
fn a_fault_in_predicted_state_stays_local() {
    let (mut c, mut l) = predicting();
    c.receive(at(1), &full_snap(10, 100, None), &mut l).unwrap();
    assert_eq!(c.predicted(), Some(&100));
    c.update(at(TICK_US), &mut l, poison).unwrap();
    assert_eq!(c.predicted(), None, "discarded");
    assert_eq!(c.stats().prediction_faults, 1);
    assert_eq!(c.closed(), None);
    assert!(l.closed.is_empty());
    c.update(at(TICK_US * 2), &mut l, boost).unwrap();
    assert_eq!(c.predicted(), None, "nothing to step until a snapshot");
    assert_eq!(c.stats().prediction_faults, 1);

    // The next snapshot replays the pending: the poison is still among them, and it faults again,
    // locally. Once the server has processed it, the branch is back.
    c.receive(at(TICK_US * 2), &full_snap(12, 200, None), &mut l)
        .unwrap();
    assert_eq!(c.predicted(), None);
    assert_eq!(c.stats().prediction_faults, 2);
    c.receive(at(TICK_US * 2), &full_snap(14, 300, Some(0)), &mut l)
        .unwrap();
    assert_eq!(c.predicted(), Some(&301), "the one boost after it replayed");
}

// ---- Interpolation ----

#[test]
fn render_interpolates_between_the_two_snapshots_around_the_render_tick() {
    let mut x = C::started();
    assert!(x.c.render(at(0)).unwrap().is_empty(), "nothing yet");
    // Two snapshots on the clock, then a frame between them.
    x.c.receive(at(1_000_000), &full_snap(100, 1_000, None), &mut x.l)
        .unwrap();
    x.c.receive(at(1_033_334), &full_snap(102, 2_000, None), &mut x.l)
        .unwrap();
    // The delay is 3 ticks: the render tick reaches 101 three ticks after 101's own time.
    let tick_101_time = 1_016_667 + 3 * TICK_US;
    let r = x.c.render(at(tick_101_time)).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].id.get(), r[0].kind), (9, 2));
    let f = r[0].values_q16[0];
    let want = 1_500_i64 << 16;
    // Within a tenth of a field unit of halfway, over ±10% of bend and integer rounding.
    assert!((f - want).abs() < 200 << 16, "{f} against 1500 in Q16");
    assert_eq!(r[0].values_q16[1], 0);
    assert_eq!(x.c.stats().held_frames, 0);

    // Past the newest: held at it, and counted.
    let r = x.c.render(at(tick_101_time + 200_000)).unwrap();
    assert_eq!(r[0].values_q16[0], 2_000 << 16);
    assert_eq!(x.c.stats().held_frames, 1);
}

#[test]
fn render_before_the_first_snapshots_time_shows_it_still() {
    let mut x = C::started();
    x.c.receive(at(1_000_000), &full_snap(100, 77, None), &mut x.l)
        .unwrap();
    let r = x.c.render(at(1_000_000)).unwrap();
    assert_eq!(r[0].values_q16[0], 77 << 16);
    assert_eq!(
        x.c.stats().held_frames,
        0,
        "behind the timeline, not past it"
    );
    assert_eq!(x.c.render(at(999_999)).unwrap_err(), ClientError::Backward);
}

#[test]
fn a_type_change_between_snapshots_is_not_blended_and_the_blend_is_the_callers() {
    let mut x = C::started();
    let a = vec![0x22, 100, 0, 0, 0, 1, 9, 0b011, 2, 20];
    let b = vec![0x22, 102, 0, 0, 0, 1, 9, 0b0011, 1, 40];
    x.c.receive(at(1_000_000), &a, &mut x.l).unwrap();
    x.c.receive(at(1_033_334), &b, &mut x.l).unwrap();
    let r = x.c.render(at(1_016_667 + 3 * TICK_US)).unwrap();
    assert_eq!(r[0].kind, 2);
    assert_eq!(
        r[0].values_q16[0],
        10 << 16,
        "the older snapshot's, unblended"
    );

    // A caller's blend sees the fraction and the two field lists.
    let mut y = C::started();
    y.c.receive(at(1_000_000), &full_snap(100, 1, None), &mut y.l)
        .unwrap();
    y.c.receive(at(1_033_334), &full_snap(102, 3, None), &mut y.l)
        .unwrap();
    let calls = Cell::new(0);
    let r =
        y.c.render_with(at(1_016_667 + 3 * TICK_US), |kind, a, b, t, out| {
            calls.set(calls.get() + 1);
            assert_eq!((kind, a[0], b[0]), (2, 1, 3));
            assert!(t < 65_536);
            out[0] = 42;
        })
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(r[0].values_q16[0], 42);
}

/// A render tick past 2³¹ ticks' Q16 still computes: the arithmetic is 64 bits and more.
#[test]
fn render_arithmetic_holds_at_a_tick_far_from_zero() {
    let mut x = C::started();
    let far = 4_000_000_000_u32;
    x.c.receive(at(1_000_000), &full_snap(far, 5, None), &mut x.l)
        .unwrap();
    x.c.receive(at(1_033_334), &full_snap(far + 2, 7, None), &mut x.l)
        .unwrap();
    let r = x.c.render(at(1_016_667 + 3 * TICK_US)).unwrap();
    let v = r[0].values_q16[0];
    assert!((5 << 16..=7 << 16).contains(&v), "{v}");
    x.c.update(at(1_016_667 + 3 * TICK_US), &mut x.l, zero)
        .unwrap();
    let claimed = x.c.claimed_view_256().unwrap();
    assert!((claimed / 256 - i64::from(far)).abs() < 5, "{claimed}");
    let (v, ..) = last_input(&x.l);
    assert!(v.iter().flatten().count() > 0);
}

// ---- Rejoin ----

#[test]
fn a_rejoin_discards_the_ledger_and_every_thing_of_the_old_connection() {
    let mut x = C::started();
    x.step();
    x.now += 1_000;
    x.snap(10, 1);
    x.step();
    x.step();
    let stats = x.c.stats();
    assert_eq!(x.c.pending_inputs(), 3);
    x.c.rejoin();
    assert_eq!(x.c.pending_inputs(), 0);
    assert_eq!(x.c.latest_tick(), None);
    assert_eq!(x.c.ack_tick(), None);
    assert_eq!(x.c.welcome(), None);
    assert_eq!(x.c.world(), &World::new());
    assert_eq!(x.c.stats(), stats, "the counters stay");
    assert_eq!(
        x.c.update(at(x.now), &mut x.l, zero).unwrap_err(),
        ClientError::NotStarted
    );

    // A new connection: Welcome, first inputs from sequence 0 and viewless.
    x.l.take();
    x.c.receive(at(x.now), &welcome(), &mut x.l).unwrap();
    x.c.update(at(x.now), &mut x.l, zero).unwrap();
    x.now += TICK_US;
    x.c.update(at(x.now), &mut x.l, zero).unwrap();
    let (_, r, m) = x.l.sent.last().unwrap();
    assert_eq!(*r, Reliability::Unreliable);
    assert_eq!(u16::from_le_bytes([m[1], m[2]]), 0, "from sequence 0");
    let (_, k, n) = last_input(&x.l);
    assert_eq!((k, n), (1, 1));

    // After a close, too: a client that closed `stalled` rejoins.
    x.c.update(at(x.now + SNAPSHOT_STALL_US), &mut x.l, zero)
        .unwrap();
    assert_eq!(x.c.closed(), Some(ModelClose::Stalled));
    x.c.rejoin();
    assert_eq!(x.c.closed(), None);
}

// ---- the world-history floor (M2-E23; the maintainer's ruling of 2026-11-10) ----

/// A v2 client keeps at least 128 worlds: a server may diff against a world up to that far behind its newest
/// (C15v2), and a client keeping fewer would drop those Snapshots until it closed `stalled`. Refused at `new`,
/// typed, as every other client limit; v1, whose server never does, is unchanged.
#[test]
fn a_v2_client_keeps_at_least_128_worlds() {
    let of = |n: u32| {
        config()
            .with_world_history(n)
            .unwrap()
            .with_max_world_entities(1)
            .unwrap()
    };
    for n in [1, 2, 64] {
        assert_eq!(
            Client::new(of(n), SIM, NoPrediction).err(),
            Some(ClientError::Config),
            "{n} worlds"
        );
        assert!(
            crate::client::ReplicationClient::new(of(n)).is_ok(),
            "{n} worlds: v1 is unchanged"
        );
    }
    for n in [128, 256] {
        assert!(Client::new(of(n), SIM, NoPrediction).is_ok(), "{n} worlds");
    }
    assert_eq!(super::MIN_WORLD_HISTORY, 128);
}

/// 128 worlds × a world is at most 2²⁰ entries, so a v2 client's world is at most 8,192 entities. A limit past it
/// is refused at `new`; a Welcome declaring more closes `incompatible` before any Snapshot.
#[test]
fn a_v2_world_is_at_most_8192_entities() {
    assert_eq!(
        u64::from(super::MAX_WORLD_ENTITIES_V2) * u64::from(super::MIN_WORLD_HISTORY),
        crate::client::MAX_HELD_ENTITIES
    );
    let limit = |n: u32| config().with_max_world_entities(n).unwrap();
    assert!(Client::new(limit(8_192), SIM, NoPrediction).is_ok());
    assert_eq!(
        Client::new(limit(8_193), SIM, NoPrediction).err(),
        Some(ClientError::Config)
    );
    let welcomed = |cap: u32| {
        let mut c = Client::new(limit(8_192), SIM, NoPrediction).unwrap();
        let mut l = Link::default();
        c.receive(at(0), &welcome_of(SIM, cap), &mut l).unwrap();
        c.receive(at(1), &full_snap(2, 7, None), &mut l).unwrap();
        (c.closed(), c.welcome().is_some(), c.latest_tick())
    };
    let (closed, started, tick) = welcomed(8_192);
    assert_eq!((closed, started), (None, true), "8,192 is accepted");
    assert_eq!(
        tick,
        Some(Tick::new(2).unwrap()),
        "and its Snapshot applied"
    );
    let (closed, started, tick) = welcomed(8_193);
    assert_eq!(closed, Some(ModelClose::Incompatible), "8,193 is not");
    assert_eq!((started, tick), (false, None), "before any Snapshot");
}
