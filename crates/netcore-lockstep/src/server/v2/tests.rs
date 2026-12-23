//! The v2 lockstep server (C13, C15v2; resilience.md §3, §4; budgets.md §2, §3.3). Each rule is pinned
//! at its exact boundary, and from non-zero starts where the arithmetic has a base.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use core::cell::Cell;
use std::vec;
use std::vec::Vec;

use netcore_base::codec::Writer;
use netcore_base::hash::fnv1a32;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, StateCodec, Tick};

use super::*;
use crate::wire::TickRate;
pub(crate) use crate::wire::testsims::{ToyInputs, ToyState, ToyStates};
use crate::wire::v2::{HashReportV2, InputsV2, encode_inputs_v2};
use crate::wire::{ConfirmStorage, InputStorage, Reason};

pub(crate) const SIM: SimId = [7; 32];
pub(crate) const OTHER_SIM: SimId = [9; 32];
/// An input whose step faults alone.
pub(crate) const FAULT: u8 = 0xFF;
/// Two of these fault together.
pub(crate) const PAIR: u8 = 0xFE;
/// An input whose step overruns alone.
pub(crate) const OVER: u8 = 0xFD;
/// Two of these overrun together.
pub(crate) const OVER_PAIR: u8 = 0xFC;
const CEILING: u64 = 100;

/// The reference's toy (crates/netcore-dst/tests/sim_fault_response.rs), through the real trait.
#[derive(Debug)]
pub(crate) struct Toy {
    pub(crate) inputs: ToyInputs,
    pub(crate) states: ToyStates,
    /// Every step faults: a sim bug.
    pub(crate) broken: Cell<bool>,
    /// Every step overruns: a wrong declaration.
    pub(crate) overruns: Cell<bool>,
    /// A build whose state drifts at these ticks: the nondeterminism the hash catches.
    pub(crate) drift_at: Cell<Option<u32>>,
}

pub(crate) fn toy() -> Toy {
    toy_sized(12)
}

pub(crate) fn toy_sized(len: usize) -> Toy {
    Toy {
        inputs: ToyInputs,
        states: ToyStates { len },
        broken: Cell::new(false),
        overruns: Cell::new(false),
        drift_at: Cell::new(None),
    }
}

impl Simulation for Toy {
    type Input = u8;
    type State = ToyState;
    type InputCodec = ToyInputs;
    type StateCodec = ToyStates;

    fn input_codec(&self) -> &ToyInputs {
        &self.inputs
    }

    fn state_codec(&self) -> &ToyStates {
        &self.states
    }

    fn neutral_input(&self) -> u8 {
        0
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        netcore_sim::SimId::UNBOUND
    }

    fn create(&self, seed: u32, _: PlayerCount) -> Result<ToyState, SimError> {
        Ok(ToyState {
            acc: u64::from(seed),
            steps: 0,
        })
    }

    fn step(
        &self,
        s: &mut ToyState,
        row: &[u8],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        if self.broken.get()
            || row.contains(&FAULT)
            || row.iter().filter(|&&i| i == PAIR).count() >= 2
        {
            return Err(SimError::Overflow);
        }
        if self.overruns.get()
            || row.contains(&OVER)
            || row.iter().filter(|&&i| i == OVER_PAIR).count() >= 2
        {
            meter.charge(u64::MAX)?;
        }
        meter.charge(4)?;
        for &i in row {
            s.acc = s.acc.wrapping_mul(0x100_0000_01B3) ^ u64::from(i);
        }
        if self.drift_at.get() == Some(tick.get()) {
            s.acc ^= 1;
        }
        s.steps = s.steps.wrapping_add(1);
        Ok(())
    }

    fn max_step_wu(&self, _: PlayerCount) -> u64 {
        CEILING
    }
}

/// A link that records every call, and refuses on request.
#[derive(Debug, Default)]
pub(crate) struct Rec {
    pub(crate) sent: Vec<(u32, Vec<u8>)>,
    pub(crate) closes: Vec<(u32, ModelClose)>,
    pub(crate) refuse_state: Option<SendError>,
    /// Peers whose States the link refuses with backpressure, whatever `refuse_state` says.
    pub(crate) refuse_state_to: Vec<u32>,
    pub(crate) refuse_unreliable: Option<SendError>,
    pub(crate) refuse_close: Option<SendError>,
    pub(crate) stats: Option<LinkStats>,
    pub(crate) bodies: Vec<SharedMessage>,
}

impl MessageLink for Rec {
    type Peer = u32;

    fn send(&mut self, peer: u32, _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if let Some(e) = self.refuse_unreliable {
            return Err(e);
        }
        self.sent.push((peer, msg.to_vec()));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        self.stats
    }

    /// It records every message at the send: nothing waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, peer: u32, reason: ModelClose) -> Result<(), SendError> {
        if let Some(e) = self.refuse_close {
            return Err(e);
        }
        self.closes.push((peer, reason));
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        if let Some(e) = self.refuse_state {
            return Err(e);
        }
        if self.refuse_state_to.contains(&peer) {
            return Err(SendError::Backpressure);
        }
        let mut m = prefix.to_vec();
        m.extend_from_slice(body.bytes());
        self.sent.push((peer, m));
        self.bodies.push(body.clone());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

impl Rec {
    fn states(&self, peer: u32) -> Vec<(Reason, u32, Option<Tick>)> {
        self.sent
            .iter()
            .filter(|(p, m)| *p == peer && m.first() == Some(&crate::wire::STATE))
            .map(|(_, m)| {
                let mut storage = InputStorage::new(0_u8);
                let d = decode_state_v2_for_test(m, &mut storage);
                (d.0, d.1, d.2)
            })
            .collect()
    }

    fn confirms(&self, peer: u32) -> usize {
        self.sent
            .iter()
            .filter(|(p, m)| *p == peer && m.first() == Some(&crate::wire::CONFIRM))
            .count()
    }
}

fn decode_state_v2_for_test(
    m: &[u8],
    storage: &mut InputStorage<u8>,
) -> (Reason, u32, Option<Tick>) {
    let toy_len = m.len();
    // The state field's length is the toy's: any size decodes through its own codec.
    for len in [12, 40, 64, 4096] {
        let codec = ToyStates { len };
        if let Ok(d) = crate::wire::v2::decode_state_v2(&ToyInputs, &codec, m, storage) {
            return (d.header.reason, d.header.epoch, d.header.tick);
        }
    }
    panic!("not a toy State: {toy_len} bytes");
}

const RATE: u32 = 100;
const TICK_US: u64 = 10_000;
const HASH: u32 = 10;

pub(crate) fn id(n: u8) -> PlayerId {
    PlayerId([n; 32])
}

pub(crate) fn at(us: u64) -> Time {
    Time::from_micros(us)
}

pub(crate) fn base(players: u8) -> ServerConfig {
    ServerConfig::new(
        PlayerCount::new(players).unwrap(),
        TickRate::new(RATE).unwrap(),
        5,
    )
    .with_hash_interval(HASH)
    .unwrap()
    .with_history_ticks(64)
    .unwrap()
}

fn config(players: u8) -> ServerConfigV2 {
    ServerConfigV2::new(
        &toy(),
        SIM,
        base(players),
        5_000_000,
        NonZeroU32::new(1).unwrap(),
    )
    .unwrap()
}

type S = ServerV2<Toy, u32>;

fn server(players: u8) -> S {
    ServerV2::new(toy(), config(players)).unwrap()
}

/// A v2 Inputs at `epoch`.
pub(crate) fn inputs(
    start: u32,
    confirmed: Option<u32>,
    items: &[u8],
    epoch: u32,
    hash: Option<(u32, u32)>,
) -> Vec<u8> {
    let mut buf = vec![0_u8; 256];
    let mut w = Writer::new(&mut buf);
    encode_inputs_v2(
        &ToyInputs,
        &mut w,
        &InputsV2 {
            start_low: start as u16,
            confirmed_low: confirmed.map(|c| c as u16),
            inputs: items,
            epoch,
            hash: hash.map(|(t, h)| HashReportV2 {
                low: t as u16,
                hash: h,
            }),
        },
    )
    .unwrap();
    w.written().unwrap().to_vec()
}

/// Updates at every tick from `*now` through head `target`.
fn run_to(s: &mut S, link: &mut Rec, now: &mut u64, target: u32) {
    while s.head().is_none_or(|h| h.get() < target) {
        *now += TICK_US;
        s.update(at(*now), link).unwrap();
    }
}

fn state_hash(s: &S) -> u32 {
    let mut buf = vec![0_u8; s.sim.state_codec().max_len()];
    let mut w = Writer::new(&mut buf);
    s.sim.state_codec().encode(s.state(), &mut w).unwrap();
    fnv1a32(w.written().unwrap())
}

/// A session with `n` players joined, one per tick, and the clock started.
fn started(n: u8) -> (S, Rec, u64) {
    let mut s = server(n);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    for k in 0..n {
        s.join(at(now), u32::from(k), id(k), &mut link).unwrap();
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    (s, link, now)
}

/// Acknowledges the State `peer` holds, at its tick.
fn ack(s: &mut S, peer: u32, now: u64) {
    let p = s.player(peer).unwrap();
    let (e, t) = (p.epoch.unwrap(), p.state_tick);
    let msg = inputs(0, t.map(Tick::get), &[], e, None);
    s.receive(at(now), peer, &msg).unwrap();
}

// -------------------------------------------------------------------- configuration

#[test]
fn a_v2_session_refuses_a_window_above_two_to_the_fourteen() {
    let b = base(2).with_history_ticks(1 << 15).unwrap();
    let one = NonZeroU32::new(1).unwrap();
    assert_eq!(
        ServerConfigV2::new(&toy(), SIM, b, 0, one).unwrap_err(),
        ServerError::Config
    );
    let b = base(2).with_max_lead_ticks((1 << 14) + 1).unwrap();
    assert_eq!(
        ServerConfigV2::new(&toy(), SIM, b, 0, one).unwrap_err(),
        ServerError::Config
    );
    let b = base(2)
        .with_history_ticks(1 << 14)
        .unwrap()
        .with_max_lead_ticks(1 << 14)
        .unwrap();
    assert!(ServerConfigV2::new(&toy(), SIM, b, 0, one).is_ok());
}

#[test]
fn the_connection_config_carries_the_transfer_budget_with_a_chunk_at_least() {
    let one = NonZeroU32::new(1).unwrap();
    let rate = |depth| {
        ReliableRate::new(
            NonZeroU32::new(262_144).unwrap(),
            NonZeroU32::new(depth).unwrap(),
        )
    };
    let c = connection_config(&config(32)).unwrap();
    assert_eq!(c.reliable_rate, rate(2_622), "⌈262,144 ÷ 100⌉");
    // Finding N: at 1000 Hz one tick's share is 263 B, so the depth is one chunk.
    let b = ServerConfig::new(
        PlayerCount::new(2).unwrap(),
        TickRate::new(1000).unwrap(),
        1,
    );
    let c = ServerConfigV2::new(&toy(), SIM, b, 0, one).unwrap();
    assert_eq!(connection_config(&c).unwrap().reliable_rate, rate(1_159));
}

#[test]
fn a_sliced_session_that_cannot_fold_within_a_hash_interval_is_refused() {
    let one = NonZeroU32::new(1).unwrap();
    let big = toy_sized(40_000);
    // 40,000 ÷ 27,173 is 2 slices, and the clone's tick a third: an interval of 2 cannot hold them.
    let b = base(2).with_hash_interval(2).unwrap();
    let c = ServerConfigV2::new(&big, SIM, b, 0, one).unwrap();
    assert_eq!(c.validate(), Err(ServerError::SlicesExceedHashInterval));
    assert_eq!(
        ServerV2::<Toy, u32>::new(toy_sized(40_000), c).unwrap_err(),
        ServerError::SlicesExceedHashInterval
    );
    let b = base(2).with_hash_interval(3).unwrap();
    let ok = ServerConfigV2::new(&big, SIM, b, 0, one).unwrap();
    assert!(ok.sliced());
    assert_eq!(ok.validate(), Ok(()));
    // A State reads the last complete fold, so the history must reach back past it.
    let b = base(2)
        .with_hash_interval(32)
        .unwrap()
        .with_history_ticks(64)
        .unwrap();
    let c = ServerConfigV2::new(&big, SIM, b, 0, one).unwrap();
    assert_eq!(c.validate(), Err(ServerError::Config));
}

// -------------------------------------------------------------------- the identity binding (C13, T21)

#[test]
fn two_identities_get_two_slots_and_one_gets_its_slot_back() {
    let (mut s, mut link, mut now) = started(3);
    assert_eq!(s.slot(0).unwrap().get(), 0);
    assert_eq!(s.slot(1).unwrap().get(), 1);
    now += TICK_US;
    s.leave(at(now), 1).unwrap();
    // The held slot is not free: a new identity takes the next one.
    s.leave(at(now), 2).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let fresh = s.join(at(now), 10, id(50), &mut link);
    assert_eq!(fresh, Err(ServerError::SessionFull));
    // One identity on a new connection (a new address changes nothing the model sees).
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.join(at(now), 11, id(1), &mut link).unwrap().get(), 1);
    assert_eq!(s.identity(&id(1)).unwrap().slot.unwrap().get(), 1);
}

#[test]
fn a_superseded_connections_leave_precedes_the_new_join_and_its_pending_inputs_go() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    let head = s.head().unwrap().get();
    // Inputs far ahead on the old connection.
    s.receive(at(now), 0, &inputs(head + 1, None, &[9, 9, 9], 0, None))
        .unwrap();
    assert_eq!(
        s.join(at(now), 20, id(0), &mut link),
        Err(ServerError::IdentityLive),
        "C13: the leave comes first"
    );
    s.leave(at(now), 0).unwrap();
    assert_eq!(s.join(at(now), 20, id(0), &mut link).unwrap().get(), 0);
    run_to(&mut s, &mut link, &mut now, head + 3);
    for t in head + 1..=head + 3 {
        assert_eq!(
            s.committed_row(Tick::new(t).unwrap()).unwrap()[0],
            0,
            "the old connection's input for {t} must not commit"
        );
    }
    // The slot accepts inputs only for ticks after the head at the supersede.
    let e = s.epoch(20).unwrap();
    let head_now = s.head().unwrap().get();
    let joined_at = s.player(20).unwrap().join_tick.unwrap().get();
    s.receive(at(now), 20, &inputs(joined_at, None, &[3], e, None))
        .unwrap();
    assert_eq!(
        s.player(20).unwrap().highest,
        Some(Tick::new(joined_at).unwrap()),
        "an input at the supersede's head is ignored"
    );
    s.receive(at(now), 20, &inputs(head_now + 1, None, &[4], e, None))
        .unwrap();
    assert_eq!(s.player(20).unwrap().pending.len(), 1);
}

#[test]
fn a_detached_slot_commits_neutral_and_grace_ending_frees_it_at_its_exact_time() {
    let (mut s, mut link, mut now) = started(2);
    let e = s.epoch(1).unwrap();
    ack(&mut s, 1, now);
    let h = s.head().unwrap().get();
    s.receive(at(now), 1, &inputs(h + 1, None, &[7], e, None))
        .unwrap();
    run_to(&mut s, &mut link, &mut now, h + 1);
    assert_eq!(s.committed_row(Tick::new(h + 1).unwrap()).unwrap()[1], 7);
    s.leave(at(now), 1).unwrap();
    let left = now;
    run_to(&mut s, &mut link, &mut now, h + 2);
    assert_eq!(
        s.committed_row(Tick::new(h + 2).unwrap()).unwrap()[1],
        0,
        "a detached slot commits neutral, not the last input"
    );
    // One µs before the grace ends the slot is still held; at its end it is free.
    let end = left + 5_000_000;
    s.update(at(end - 1), &mut link).unwrap();
    assert_eq!(
        s.join(at(end - 1), 30, id(60), &mut link),
        Err(ServerError::SessionFull)
    );
    assert_eq!(s.join(at(end), 30, id(60), &mut link).unwrap().get(), 1);
    assert_eq!(s.session_stats().grace_expired, 1);
}

#[test]
fn a_refused_join_takes_nothing_and_is_atomic() {
    let mut s = server(2);
    let mut link = Rec {
        refuse_state: Some(SendError::Backpressure),
        ..Rec::default()
    };
    assert_eq!(
        s.join(at(1), 1, id(1), &mut link),
        Err(ServerError::Link(SendError::Backpressure))
    );
    assert_eq!(s.identity_records(), 0);
    assert!(s.slot(1).is_none());
    assert_eq!(s.slots[0], SlotState::Free);
    link.refuse_state = None;
    assert_eq!(s.join(at(1), 1, id(1), &mut link).unwrap().get(), 0);
    assert_eq!(s.epoch(1), Some(0));
}

#[test]
fn the_identity_table_is_capped_and_an_evictable_record_makes_room() {
    let c = config(2).with_max_identities(2).unwrap();
    assert_eq!(config(2).with_max_identities(1), Err(ServerError::Config));
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    for k in 0..2 {
        s.update(at(now), &mut link).unwrap();
        s.join(at(now), k, id(k as u8), &mut link).unwrap();
        now += TICK_US;
    }
    s.update(at(now), &mut link).unwrap();
    assert_eq!(
        s.join(at(now), 9, id(9), &mut link),
        Err(ServerError::IdentityCap)
    );
    assert!(!s.evict_identity(&id(0)), "it holds a slot");
    s.leave(at(now), 0).unwrap();
    assert!(!s.evict_identity(&id(0)), "it is in grace");
    now += 5_000_000;
    s.update(at(now), &mut link).unwrap();
    assert!(s.evict_identity(&id(0)));
    assert_eq!(s.identity_records(), 1);
    s.join(at(now), 9, id(9), &mut link).unwrap();
}

// -------------------------------------------------------------------- the epoch and the 16-bit ticks

#[test]
fn an_older_epochs_ack_and_hash_are_ignored_its_inputs_processed_and_a_newer_is_fatal() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 20);
    let h = state_hash(&s);
    let _ = h;
    // Force epoch 1 with a mismatch at hash tick 10.
    s.receive(at(now), 0, &inputs(0, Some(15), &[], 0, Some((10, 1))))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1));
    let head = s.head().unwrap().get();
    let before = s.player_stats(0).unwrap();
    // An older epoch whose confirmedLow would be FATAL in the current one, and whose hash
    // would mismatch: V7 skips both checks.
    s.receive(
        at(now),
        0,
        &inputs(head + 1, Some(head + 100), &[5], 0, Some((head + 100, 77))),
    )
    .unwrap();
    let after = s.player_stats(0).unwrap();
    assert_eq!(after.stale_epoch_acks, before.stale_epoch_acks + 1);
    assert_eq!(after.stale_epoch_hashes, before.stale_epoch_hashes + 1);
    assert_eq!(after.hash_mismatches, before.hash_mismatches);
    assert_eq!(s.player(0).unwrap().pending.len(), 1, "its input stands");
    assert_eq!(
        s.receive(at(now), 0, &inputs(head + 2, None, &[5], 2, None)),
        Err(ServerError::Fatal(WireError::EpochAboveNewest))
    );
    assert_eq!(
        s.receive(at(now), 0, &inputs(head + 2, Some(head + 1), &[], 1, None)),
        Err(ServerError::Fatal(WireError::AckBeyondHead))
    );
}

#[test]
fn before_a_state_is_accepted_any_inputs_is_above_its_epoch() {
    let (mut s, mut link, now) = started(2);
    let _ = &mut link;
    // A session whose turn is spent: the next join's State waits.
    let mut s2 = server(2);
    let mut l = Rec::default();
    s2.join(at(now), 0, id(0), &mut l).unwrap();
    s2.join(at(now), 1, id(1), &mut l).unwrap();
    assert_eq!(s2.epoch(1), None);
    assert_eq!(
        s2.receive(at(now), 1, &inputs(0, None, &[], 0, None)),
        Err(ServerError::Fatal(WireError::EpochAboveNewest))
    );
    assert!(s.epoch(1).is_some());
    s.leave(at(now), 1).unwrap();
}

#[test]
fn ticks_reconstruct_past_the_sixteen_bit_wrap_and_below_zero_is_fatal() {
    let (mut s, _, now) = started(1);
    // Near the start, a low of 0xF000 reconstructs below 0.
    assert_eq!(
        s.receive(at(now), 0, &inputs(0xF000, None, &[1], 0, None)),
        Err(ServerError::Fatal(WireError::TickBelowZero))
    );
    let mut s = server(1);
    let mut link = Rec::default();
    s.set_head_for_test(Tick::new(70_000).unwrap());
    s.update(at(1), &mut link).unwrap();
    s.join(at(1), 0, id(0), &mut link).unwrap();
    // 70,001 in its low 16 bits (4,465).
    s.receive(at(1), 0, &inputs(70_001, Some(70_000), &[8], 0, None))
        .unwrap();
    assert_eq!(s.player(0).unwrap().ack, Some(Tick::new(70_000).unwrap()));
    assert_eq!(
        s.player(0).unwrap().highest,
        Some(Tick::new(70_001).unwrap())
    );
    // An ack 2¹⁵ − 1 ahead reconstructs ahead, and is beyond the head.
    assert_eq!(
        s.receive(
            at(1),
            0,
            &inputs(70_002, Some(70_000 + 32_767), &[], 0, None)
        ),
        Err(ServerError::Fatal(WireError::AckBeyondHead))
    );
    // Exactly 2¹⁵ behind reconstructs behind.
    s.receive(
        at(1),
        0,
        &inputs(70_002, Some(70_000 - 32_768), &[], 0, None),
    )
    .unwrap();
    assert_eq!(
        s.player(0).unwrap().ack,
        Some(Tick::new(70_000).unwrap()),
        "a lower ack is ignored (SPEC §7 M2)"
    );
}

#[test]
fn the_lead_limit_rejects_from_a_non_zero_head_at_its_exact_boundary() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 30);
    let (h, lead) = (s.head().unwrap().get(), s.config.base.max_lead_ticks());
    s.receive(at(now), 0, &inputs(h + lead, None, &[1, 2], 0, None))
        .unwrap();
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.rejected_inputs, 1, "head + lead is in, the next is not");
    assert_eq!(
        s.player(0).unwrap().highest,
        Some(Tick::new(h + lead).unwrap())
    );
}

#[test]
fn a_late_input_folds_so_pending_stays_within_its_reservation() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 40);
    let h = s.head().unwrap().get();
    for k in 0..8 {
        s.receive(
            at(now),
            0,
            &inputs(h - 32 + k * 4, None, &[1, 2, 3, 4], 0, None),
        )
        .unwrap();
    }
    assert_eq!(s.player(0).unwrap().pending.len(), 1);
    assert!(s.player(0).unwrap().pending.capacity() >= pending_cap(&s.config).unwrap());
}

#[test]
fn the_tick_window_closes_at_exactly_past_two_to_the_fourteen_from_join_and_from_the_ack() {
    let mut s = server(2);
    let mut link = Rec::default();
    let start = 1_000_000_u32;
    s.set_head_for_test(Tick::new(start).unwrap());
    s.update(at(1), &mut link).unwrap();
    s.join(at(1), 0, id(0), &mut link).unwrap();
    link.closes.clear();
    // The head at exactly join + 2¹⁴ passes nothing.
    s.set_head_for_test(Tick::new(start + (1 << 14)).unwrap());
    s.state_turn = Some(s.head);
    s.update(at(2), &mut link).unwrap();
    assert!(link.closes.is_empty(), "at exactly 2¹⁴ it stays");
    s.set_head_for_test(Tick::new(start + (1 << 14) + 1).unwrap());
    s.state_turn = Some(s.head);
    s.update(at(3), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::TickWindow)]);
    assert!(s.player(0).is_none());
    // Its slot is held, like any other close.
    assert_eq!(
        s.identity(&id(0)).unwrap().slot.unwrap().get(),
        0,
        "exhausted holds the slot for the grace period"
    );

    // From an applied ack, the base is the ack.
    let mut s = server(1);
    let mut link = Rec::default();
    s.set_head_for_test(Tick::new(start).unwrap());
    s.update(at(1), &mut link).unwrap();
    s.join(at(1), 0, id(0), &mut link).unwrap();
    s.set_head_for_test(Tick::new(start + 100).unwrap());
    s.receive(
        at(1),
        0,
        &inputs(start + 101, Some(start + 100), &[], 0, None),
    )
    .unwrap();
    s.set_head_for_test(Tick::new(start + 100 + (1 << 14)).unwrap());
    s.state_turn = Some(s.head);
    s.update(at(2), &mut link).unwrap();
    assert!(link.closes.is_empty());
    s.set_head_for_test(Tick::new(start + 101 + (1 << 14)).unwrap());
    s.state_turn = Some(s.head);
    s.update(at(3), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::TickWindow)]);
}

#[test]
fn the_server_closes_exhausted_rather_than_send_epoch_two_to_the_thirty_one() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 15);
    s.set_epoch_for_test(0, EPOCH_LIMIT - 2);
    s.receive(
        at(now),
        0,
        &inputs(0, Some(12), &[], EPOCH_LIMIT - 2, Some((10, 1))),
    )
    .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(
        s.epoch(0),
        Some(EPOCH_LIMIT - 1),
        "the last epoch is below 2³¹"
    );
    assert!(link.closes.is_empty());
    // Acknowledge, then another mismatch asks for epoch 2³¹.
    let head = s.player(0).unwrap().state_tick.unwrap().get();
    s.receive(
        at(now),
        0,
        &inputs(0, Some(head), &[], EPOCH_LIMIT - 1, None),
    )
    .unwrap();
    run_to(&mut s, &mut link, &mut now, head + 100);
    s.receive(
        at(now),
        0,
        &inputs(
            0,
            Some(head + 90),
            &[],
            EPOCH_LIMIT - 1,
            Some((head + 90, 1)),
        ),
    )
    .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::ResyncEpochExhausted)]);
    assert!(s.player(0).is_none(), "and it is no longer served");
}

// -------------------------------------------------------------------- resync

/// Sends a mismatching report for hash tick `t` from `peer`, acknowledged through `t`.
fn fake_mismatch(s: &mut S, peer: u32, t: u32, now: u64) {
    let e = s.epoch(peer).unwrap();
    s.receive(at(now), peer, &inputs(0, Some(t), &[], e, Some((t, 0xBAD))))
        .unwrap();
}

#[test]
fn a_mismatch_triggers_exactly_one_state_however_its_repeats_arrive() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    link.sent.clear();
    for _ in 0..3 {
        fake_mismatch(&mut s, 0, 10, now);
    }
    assert!(link.sent.is_empty(), "receive never sends");
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let states = link.states(0);
    assert_eq!(states.len(), 1);
    let (reason, epoch, tick) = states[0];
    assert_eq!((reason, epoch), (Reason::Resync, 1));
    assert_eq!(tick, s.head());
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.hash_mismatches, 1);
    assert_eq!(st.resyncs, 1);
    assert_eq!(st.resyncs_behind_history, 0);
    // The repeats that were in flight at the old epoch are stale; nothing more comes.
    for _ in 0..3 {
        s.receive(at(now), 0, &inputs(0, Some(10), &[], 0, Some((10, 0xBAD))))
            .unwrap();
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(link.states(0).len(), 1, "one State per divergence");
    assert_eq!(s.player_stats(0).unwrap().stale_epoch_hashes, 3);
    assert_eq!(link.states(1).len(), 0, "the other client got no State");
}

#[test]
fn a_matching_report_changes_nothing() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 10);
    let good = state_hash(&s);
    s.receive(at(now), 0, &inputs(0, Some(10), &[], 0, Some((10, good))))
        .unwrap();
    assert_eq!(s.player_stats(0).unwrap().hash_mismatches, 0);
    assert_eq!(s.player(0).unwrap().want, None);
}

#[test]
fn a_report_is_held_until_the_servers_own_hash_exists_and_then_judged() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 12);
    // A report for hash tick 20, while the head is 12.
    fake_report(&mut s, 0, 20, 0xBAD, now);
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.held_reports, 1);
    assert_eq!(st.hash_drops.future, 0);
    assert_eq!(st.hash_mismatches, 0);
    run_to(&mut s, &mut link, &mut now, 20);
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.hash_mismatches, 1, "judged when the hash came");
    assert_eq!(st.held_reports, 0);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().resyncs, 1);
}

/// A report for `t`, with the ack left where it is.
fn fake_report(s: &mut S, peer: u32, t: u32, hash: u32, now: u64) {
    let e = s.epoch(peer).unwrap();
    s.receive(at(now), peer, &inputs(0, None, &[], e, Some((t, hash))))
        .unwrap();
}

#[test]
fn held_reports_are_capped_per_client_and_one_per_hash_tick() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 9);
    let cap = s.config.held_cap();
    assert_eq!(cap, 7, "⌈64 ÷ 10⌉");
    fake_report(&mut s, 0, 10, 1, now);
    fake_report(&mut s, 0, 10, 2, now);
    assert_eq!(s.player_stats(0).unwrap().held_reports, 1, "a duplicate");
    for k in 2..=cap + 3 {
        fake_report(&mut s, 0, k * 10, 1, now);
    }
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.held_reports, u64::from(cap));
    assert!(st.hash_drops.future > 0);
    assert_eq!(s.player(0).unwrap().held.len(), cap as usize);
    // Beyond what the history can reach is future at once.
    let mut s = server(1);
    let mut l = Rec::default();
    s.update(at(1), &mut l).unwrap();
    s.join(at(1), 0, id(0), &mut l).unwrap();
    fake_report(&mut s, 0, 70, 1, 1);
    let st = s.player_stats(0).unwrap();
    assert_eq!((st.held_reports, st.hash_drops.future), (0, 1));
}

#[test]
fn the_report_drop_reasons_are_each_counted() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_report(&mut s, 0, 15, 1, now);
    assert_eq!(s.player_stats(0).unwrap().hash_drops.not_a_hash_tick, 1);
    // At or before the State the client holds.
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    fake_report(&mut s, 0, 20, 1, now);
    assert_eq!(s.player_stats(0).unwrap().hash_drops.resync_pending, 1);
    // A hash tick older than the ring holds.
    let mut s = server(1);
    let mut l = Rec::default();
    let mut t = 1_000;
    s.update(at(t), &mut l).unwrap();
    s.join(at(t), 0, id(0), &mut l).unwrap();
    ack(&mut s, 0, t);
    for _ in 0..(640 + 20) {
        t += TICK_US;
        s.update(at(t), &mut l).unwrap();
        let h = s.head().map_or(0, Tick::get);
        s.receive(at(t), 0, &inputs(0, Some(h), &[], 0, None))
            .unwrap();
    }
    assert!(s.head().unwrap().get() > 640);
    fake_report(&mut s, 0, 10, 1, t);
    assert_eq!(s.player_stats(0).unwrap().hash_drops.expired, 1);
    // And hash-tick reports ahead of a State reach no judgement once a new State went out.
}

#[test]
fn a_mismatch_at_either_of_the_first_two_hash_ticks_after_a_resync_closes_nondeterminism() {
    for (offset, closes) in [(10, true), (20, true), (30, false)] {
        let (mut s, mut link, mut now) = started(1);
        ack(&mut s, 0, now);
        // A non-zero State tick, off the hash grid.
        run_to(&mut s, &mut link, &mut now, 34);
        fake_mismatch(&mut s, 0, 30, now);
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let t = s.player(0).unwrap().state_tick.unwrap().get();
        assert_eq!(t % HASH, 5, "the State's tick is off the grid");
        ack(&mut s, 0, now);
        let target = t / HASH * HASH + offset;
        run_to(&mut s, &mut link, &mut now, target);
        let e = s.epoch(0).unwrap();
        s.receive(
            at(now),
            0,
            &inputs(0, Some(target), &[], e, Some((target, 0xBAD))),
        )
        .unwrap();
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        if closes {
            assert_eq!(link.closes, vec![(0, ModelClose::Nondeterminism)]);
            assert_eq!(
                s.identity(&id(0)).unwrap().refused,
                Some(Refusal::Nondeterminism)
            );
            assert_eq!(s.identity(&id(0)).unwrap().slot, None, "no grace");
            assert_eq!(
                s.join(at(now), 5, id(0), &mut link),
                Err(ServerError::IdentityRefused)
            );
            assert_eq!(s.join(at(now), 5, id(9), &mut link).unwrap().get(), 0);
        } else {
            assert!(link.closes.is_empty(), "the third hash tick is outside it");
            assert_eq!(s.player_stats(0).unwrap().resyncs, 2);
        }
    }
}

#[test]
fn the_third_mismatch_resync_closes_and_a_rejoin_resets_no_count() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    let mut peer = 0;
    for round in 0..2 {
        let target = s.head().unwrap().get() / HASH * HASH + 50;
        run_to(&mut s, &mut link, &mut now, target);
        fake_mismatch(&mut s, peer, target, now);
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        assert_eq!(s.identity(&id(0)).unwrap().mismatch_resyncs, round + 1);
        assert!(link.closes.is_empty());
        // A rejoin in between: a new connection, the same record.
        s.leave(at(now), peer).unwrap();
        peer += 1;
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        s.join(at(now), peer, id(0), &mut link).unwrap();
        ack(&mut s, peer, now);
        assert_eq!(s.epoch(peer), Some(0), "the epoch is per connection");
    }
    let target = s.head().unwrap().get() / HASH * HASH + 50;
    run_to(&mut s, &mut link, &mut now, target);
    fake_mismatch(&mut s, peer, target, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.closes, vec![(peer, ModelClose::Nondeterminism)]);
}

/// Lets `peer` fall behind the history, and returns once its behind-history State has gone.
fn fall_behind(s: &mut S, link: &mut Rec, now: &mut u64, peer: u32) {
    let before = s.player_stats(peer).unwrap().resyncs_behind_history;
    for _ in 0..200 {
        *now += TICK_US;
        s.update(at(*now), link).unwrap();
        if s.player(peer)
            .is_none_or(|p| p.stats.resyncs_behind_history > before)
        {
            return;
        }
    }
    panic!("never behind");
}

#[test]
fn three_behind_history_resyncs_in_300_s_close_too_slow_and_a_rejoin_resets_none() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    fall_behind(&mut s, &mut link, &mut now, 0);
    assert_eq!(s.player_stats(0).unwrap().resyncs, 1);
    assert_eq!(s.player_stats(0).unwrap().resyncs_behind_history, 1);
    ack(&mut s, 0, now);
    fall_behind(&mut s, &mut link, &mut now, 0);
    ack(&mut s, 0, now);
    // A rejoin between them resets nothing.
    s.leave(at(now), 0).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 1, id(0), &mut link).unwrap();
    ack(&mut s, 1, now);
    assert!(link.closes.is_empty());
    for _ in 0..200 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        if !link.closes.is_empty() {
            break;
        }
    }
    assert_eq!(link.closes, vec![(1, ModelClose::TooSlow)]);
    let v = s.identity(&id(0)).unwrap();
    assert_eq!(v.too_slow_closes, 1);
    assert_eq!(v.refused, None, "too_slow refuses nobody");
    assert!(v.slot.is_some(), "and holds the slot like any other close");
}

#[test]
fn the_too_slow_window_is_exact_at_300_s_from_a_non_zero_start() {
    for (gap, closes) in [(299_999_999_u64, true), (300_000_000, false)] {
        let (mut s, mut link, mut now) = started(1);
        ack(&mut s, 0, now);
        fall_behind(&mut s, &mut link, &mut now, 0);
        let first = now;
        ack(&mut s, 0, now);
        fall_behind(&mut s, &mut link, &mut now, 0);
        ack(&mut s, 0, now);
        // The third resync's judgement falls `gap` after the first. The update before it may leave
        // the client just inside the history; keep it acknowledged until the moment comes.
        let mut t = now;
        while t + TICK_US < first + gap {
            t += TICK_US;
            s.update(at(t), &mut link).unwrap();
            let h = s.head().unwrap().get();
            let e = s.epoch(0).unwrap();
            s.receive(at(t), 0, &inputs(0, Some(h), &[], e, None))
                .unwrap();
        }
        // Now stale by a jump: the next check finds it behind, exactly `gap` after the first.
        let h = s.head().unwrap();
        s.set_head_for_test(Tick::new(h.get() + 100).unwrap());
        s.update(at(first + gap), &mut link).unwrap();
        if closes {
            assert_eq!(link.closes, vec![(0, ModelClose::TooSlow)], "gap {gap}");
        } else {
            assert!(link.closes.is_empty(), "gap {gap}");
            assert_eq!(s.player(0).unwrap().want, None);
            assert_eq!(s.player_stats(0).unwrap().resyncs_behind_history, 3);
        }
    }
}

#[test]
fn a_state_not_acknowledged_is_re_sent_at_3_s_at_its_own_tick_and_times_out_at_twice_the_bound() {
    let (s, mut link, _) = started(1);
    let bound = s.r1_bound_us(None).unwrap();
    let sent_at = s.player(0).unwrap().last_send_at.unwrap().as_micros();
    let armed = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
    assert_eq!(armed, sent_at + 2 * bound);
    // Stay inside the history: this needs a wide one, and a grace of 0.
    let c = ServerConfigV2::new(
        &toy(),
        SIM,
        base(1).with_history_ticks(1024).unwrap(),
        0,
        NonZeroU32::new(1).unwrap(),
    )
    .unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    s.update(at(sent_at), &mut link).unwrap();
    s.join(at(sent_at), 0, id(0), &mut link).unwrap();
    let t0 = s.player(0).unwrap().state_tick;
    link.sent.clear();
    let mut now = sent_at;
    while now < sent_at + 3_000_000 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(now, sent_at + 3_000_000);
    assert_eq!(link.states(0).len(), 0, "at exactly 3 s, not yet");
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let states = link.states(0);
    assert_eq!(states.len(), 1, "after 3 s it is re-sent");
    assert_eq!(states[0], (Reason::Resync, 1, t0), "at its own tick");
    let st = s.player_stats(0).unwrap();
    assert_eq!((st.state_retries, st.resyncs), (1, 0), "one divergence");
    // The deadline does not move for a retry.
    let d = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
    assert_eq!(d, sent_at + 2 * s.r1_bound_us(None).unwrap());
    assert!(link.closes.is_empty());
    s.update(at(d - 1), &mut link).unwrap();
    assert!(link.closes.is_empty(), "one µs before");
    s.update(at(d), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::ResyncTimeout)]);
    assert!(s.identity(&id(0)).unwrap().slot.is_none(), "grace 0 here");
}

#[test]
fn an_acknowledgement_ends_the_retry_and_the_deadline() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    assert!(s.player(0).unwrap().resync_deadline.is_none());
    assert!(!s.player(0).unwrap().state_pending);
    link.sent.clear();
    now += 4_000_000;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 0);
}

#[test]
fn the_r1_bound_takes_the_link_rtt_from_its_stats() {
    let s = server(1);
    let quiet = s.r1_bound_us(None).unwrap();
    let slow = s
        .r1_bound_us(Some(LinkStats::new(Some(520_000), Some(50_000))))
        .unwrap();
    assert!(slow >= quiet + 520_000);
    // SPEC §5: hash interval × tick, 2 × max(flush, tick), RTT with flush, bytes ÷ r(1−p), A = 15 × 1 s
    // for one chunk at 10% loss each way.
    let transfer =
        u64::from(s.config.state_msg_max().unwrap()) * 1_000_000 * 1000 / (262_144 * 900);
    assert_eq!(quiet, 100_000 + 20_000 + 5_000 + transfer + 15_000_000);
}

// -------------------------------------------------------------------- send refusals (C13, M2-E6)

#[test]
fn a_refused_state_changes_nothing_and_every_other_client_is_served() {
    for (e, count) in [
        (SendError::Backpressure, 0),
        (SendError::TooLarge, 1),
        (SendError::UnknownConnection, 2),
        (SendError::IdsExhausted, 3),
    ] {
        let (mut s, mut link, mut now) = started(2);
        ack(&mut s, 0, now);
        ack(&mut s, 1, now);
        run_to(&mut s, &mut link, &mut now, 25);
        fake_mismatch(&mut s, 0, 20, now);
        link.sent.clear();
        link.refuse_state = Some(e);
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        assert_eq!(s.epoch(0), Some(0), "{e:?}: no epoch moved");
        assert_eq!(s.player_stats(0).unwrap().resyncs, 0, "{e:?}");
        assert_eq!(
            s.identity(&id(0)).unwrap().mismatch_resyncs,
            0,
            "{e:?}: no count moved"
        );
        assert!(
            link.confirms(1) >= 1,
            "{e:?}: the other client's tick went on"
        );
        let st = s.player_stats(0).unwrap();
        let counters = [
            st.state_deferred,
            st.state_too_large,
            st.state_unknown_conn,
            st.state_ids_exhausted,
        ];
        for (i, c) in counters.iter().enumerate() {
            assert_eq!(*c, u64::from(i == count), "{e:?}: {counters:?}");
        }
        // Never per tick: 3 s later, exactly.
        let refused_at = now;
        link.refuse_state = None;
        link.sent.clear();
        while now + TICK_US < refused_at + 3_000_000 {
            now += TICK_US;
            s.update(at(now), &mut link).unwrap();
            let h = s.head().unwrap().get();
            s.receive(at(now), 0, &inputs(0, Some(h), &[], 0, None))
                .unwrap();
        }
        assert_eq!(link.states(0).len(), 0, "{e:?}: not before the retry");
        // Strictly past 3 s, as an accepted State's retry and TS's are.
        s.update(at(refused_at + 3_000_000), &mut link).unwrap();
        assert_eq!(link.states(0).len(), 0, "{e:?}: at exactly 3 s");
        s.update(at(refused_at + 3_000_001), &mut link).unwrap();
        assert_eq!(link.states(0).len(), 1, "{e:?}: past it");
        assert_eq!(s.epoch(0), Some(1));
    }
}

#[test]
fn a_refusal_a_server_link_never_gives_stays_typed_after_the_tick_finished() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    link.sent.clear();
    link.refuse_state = Some(SendError::NotConnected);
    now += TICK_US;
    assert_eq!(
        s.update(at(now), &mut link),
        Err(ServerError::Link(SendError::NotConnected))
    );
    assert!(link.confirms(1) >= 1, "the tick finished first");
    assert_eq!(s.fault(), None, "not terminal");
}

#[test]
fn a_refused_unreliable_send_is_counted_and_the_tick_goes_on() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    link.refuse_unreliable = Some(SendError::Backpressure);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().unreliable_refused, 1);
    assert_eq!(s.player_stats(1).unwrap().unreliable_refused, 1);
}

#[test]
fn a_close_on_a_connection_already_gone_is_counted() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 15);
    s.set_epoch_for_test(0, EPOCH_LIMIT - 1);
    s.receive(
        at(now),
        0,
        &inputs(0, Some(12), &[], EPOCH_LIMIT - 1, Some((10, 1))),
    )
    .unwrap();
    link.refuse_close = Some(SendError::UnknownConnection);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.session_stats().close_unknown_conn, 1);
    assert!(s.player(0).is_none());
}

// -------------------------------------------------------------------- the transfer rules

#[test]
fn one_state_per_session_per_tick_in_join_order() {
    let mut s = server(3);
    let mut link = Rec::default();
    let mut now = 1_000;
    for k in 0..3 {
        s.join(at(now), k, id(k as u8), &mut link).unwrap();
    }
    assert_eq!(link.sent.len(), 1, "the first goes at once");
    assert_eq!(s.player_stats(1).unwrap().state_deferred, 1);
    assert_eq!(s.player_stats(2).unwrap().state_deferred, 1);
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(1).len(), 0, "the same head tick");
    for (tick, expect) in [(0, 1), (1, 2)] {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let _ = tick;
        assert_eq!(link.states(expect).len(), 1, "peer {expect}");
    }
    assert_eq!(s.player_stats(1).unwrap().state_deferred, 1, "counted once");
    assert_eq!(s.epoch(1), Some(0));
    assert_eq!(link.states(1)[0].0, Reason::Start);
    // No Confirm reached a client before its State.
    let first_state = link
        .sent
        .iter()
        .position(|(p, m)| *p == 2 && m[0] == crate::wire::STATE)
        .unwrap();
    assert!(
        !link.sent[..first_state]
            .iter()
            .any(|(p, m)| *p == 2 && m[0] == crate::wire::CONFIRM)
    );
}

#[test]
fn at_most_four_commits_per_update_and_the_deadline_says_more_is_due() {
    let mut s = server(1);
    let mut link = Rec::default();
    s.update(at(1_000), &mut link).unwrap();
    assert_eq!(s.head(), None);
    let late = 1_000 + 20 * TICK_US;
    s.update(at(late), &mut link).unwrap();
    assert_eq!(s.head().unwrap().get(), 3);
    assert!(s.next_deadline().unwrap() <= at(late), "more is due");
    s.update(at(late), &mut link).unwrap();
    assert_eq!(s.head().unwrap().get(), 7);
    for _ in 0..3 {
        s.update(at(late), &mut link).unwrap();
    }
    assert_eq!(
        s.head().unwrap().get(),
        19,
        "20 ticks' time: tick 19 is due"
    );
    assert!(s.next_deadline().unwrap() > at(late));
    // TS's 4 s skip cap stays: a long stall skips rather than replays.
    let later = late + 100_000_000;
    s.update(at(later), &mut link).unwrap();
    assert_eq!(s.head().unwrap().get(), 23);
    // 100.2 s of ticks are due, 10,019 past the start: 10,000 past the head, of which 400 stay.
    assert_eq!(s.skipped, 9_600, "4 s of ticks stay, at 100 Hz");
    for _ in 0..99 {
        s.update(at(later), &mut link).unwrap();
    }
    assert_eq!(s.head().unwrap().get(), 19 + 400);
    assert!(s.next_deadline().unwrap() > at(later), "and no more");
}

// -------------------------------------------------------------------- the floor

#[test]
fn the_floor_pauses_a_state_suspends_both_clocks_and_batches_confirms() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    s.set_floor(at(now), 0, true).unwrap();
    link.sent.clear();
    for _ in 0..30 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(link.states(0).len(), 0, "a pending State is paused");
    assert_eq!(link.confirms(0), 3, "one per 100 ms over 300 ms");
    // Falling behind on the floor: neither counted nor resynced.
    for _ in 0..100 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.player_stats(0).unwrap().behind_history, 0);
    assert_eq!(s.player_stats(0).unwrap().resyncs_behind_history, 0);
    let on_floor = 130 * TICK_US;
    let d = s.resync_deadline(at(0), None).unwrap().as_micros();
    assert!(on_floor < d);
    s.set_floor(at(now), 0, false).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 1, "it goes when the floor ends");
}

#[test]
fn the_floors_time_moves_the_resync_deadline_by_exactly_itself() {
    let (mut s, mut link, _) = started(1);
    let d0 = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
    let t = d0 - 1_000_000;
    s.set_floor(at(t), 0, true).unwrap();
    // Past the old deadline, on the floor: nothing closes.
    s.update(at(d0 + 5), &mut link).unwrap();
    assert!(link.closes.is_empty());
    s.set_floor(at(d0 + 10), 0, false).unwrap();
    let d1 = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
    assert_eq!(d1, d0 + (d0 + 10 - t));
    s.update(at(d1 - 1), &mut link).unwrap();
    assert!(link.closes.is_empty());
    s.update(at(d1), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::ResyncTimeout)]);
}

// -------------------------------------------------------------------- the sim-fault response

/// One player per input queues it for tick `head + 1`; one update commits it.
fn commit_row(s: &mut S, link: &mut Rec, now: &mut u64, row: &[u8]) {
    let next = s.head().map_or(0, |h| h.get() + 1);
    for (p, &i) in row.iter().enumerate() {
        let peer = p as u32;
        if s.player(peer).is_none() {
            continue;
        }
        let e = s.epoch(peer).unwrap();
        s.receive(at(*now), peer, &inputs(next, None, &[i], e, None))
            .unwrap();
    }
    *now += TICK_US;
    s.update(at(*now), link).unwrap();
    if s.session_end().is_none() {
        assert_eq!(s.head().unwrap().get(), next);
    }
}

fn four_players() -> (S, Rec, u64) {
    let (mut s, mut link, mut now) = started(4);
    for p in 0..4 {
        ack(&mut s, p, now);
    }
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    (s, link, now)
}

#[test]
fn a_culprit_is_closed_refused_and_the_row_steps_without_it() {
    let (mut s, mut link, mut now) = four_players();
    let before = s.session_stats();
    link.sent.clear();
    commit_row(&mut s, &mut link, &mut now, &[1, FAULT, 3, 4]);
    let row = s.committed_row(s.head().unwrap()).unwrap().to_vec();
    assert_eq!(row, vec![1, 0, 3, 4], "the published row");
    assert_eq!(link.closes, vec![(1, ModelClose::SimCulprit)]);
    assert_eq!(
        s.identity(&id(1)).unwrap().refused,
        Some(Refusal::SimCulprit)
    );
    assert_eq!(s.identity(&id(1)).unwrap().slot, None, "no grace");
    assert_eq!(link.confirms(1), 0, "a closed client is never served");
    // It holds no count, only its refusal, and that is what keeps the record.
    assert!(!s.evict_identity(&id(1)), "a refusal holds for the session");
    assert!(link.confirms(0) > 0);
    assert_eq!(
        s.join(at(now), 9, id(1), &mut link),
        Err(ServerError::IdentityRefused)
    );
    let st = s.session_stats();
    assert_eq!(st.copies - before.copies, 1);
    // R, N, four trials (three clean), S.
    assert_eq!(st.steps - before.steps, 1 + 1 + 4 + 1);
    assert_eq!(st.restores - before.restores, 1 + 3);
    assert_eq!(st.fault_substitutions, 0);
}

#[test]
fn the_no_fault_path_copies_nothing() {
    let (mut s, mut link, mut now) = four_players();
    let before = s.session_stats();
    commit_row(&mut s, &mut link, &mut now, &[1, 2, 3, 4]);
    let st = s.session_stats();
    assert_eq!(st.steps - before.steps, 1);
    assert_eq!(st.copies, 0);
    assert!(s.fault_copy.is_none());
}

#[test]
fn every_slot_a_culprit_and_a_fault_costs_at_most_players_plus_four_steps() {
    for (row, culprits) in [
        ([FAULT, FAULT, FAULT, FAULT], 4),
        ([1, 2, PAIR, PAIR], 0),
        ([FAULT, PAIR, PAIR, 4], 1),
    ] {
        let (mut s, mut link, mut now) = four_players();
        let before = s.session_stats();
        commit_row(&mut s, &mut link, &mut now, &row);
        let st = s.session_stats();
        assert!(st.steps - before.steps <= 4 + 4, "{row:?}");
        assert_eq!(st.copies - before.copies, 1);
        assert!(st.restores - before.restores <= 4 + 1);
        assert_eq!(link.closes.len(), culprits, "{row:?}");
    }
}

#[test]
fn recurring_pair_faults_end_the_session_at_the_third_inside_60_s() {
    let (mut s, mut link, mut now) = four_players();
    let pair = [1, PAIR, PAIR, 4];
    let t0 = now;
    commit_row(&mut s, &mut link, &mut now, &pair);
    assert_eq!(s.committed_row(s.head().unwrap()).unwrap(), &[0, 0, 0, 0]);
    assert_eq!(s.session_stats().fault_substitutions, 1);
    assert!(link.closes.is_empty(), "a pair fault blames nobody");
    // Sticky inputs do not recur: the next row is neutral, not the pair again.
    for _ in 0..5 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.session_stats().fault_substitutions, 1);
    commit_row(&mut s, &mut link, &mut now, &pair);
    assert_eq!(s.session_stats().fault_substitutions, 2);
    // The first has left the window at exactly 60 s from its own time.
    let first_at = t0 + TICK_US;
    now = first_at + 60_000_000;
    let mut guard = 0;
    while s.next_deadline().unwrap() <= at(now) && guard < 100_000 {
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        for p in 0..4 {
            let e = s.epoch(p).unwrap();
            s.receive(at(now), p, &inputs(0, Some(h), &[], e, None))
                .unwrap();
        }
        guard += 1;
    }
    // Queue the pair at the next tick; its commit time is past the window for the first only.
    commit_row(&mut s, &mut link, &mut now, &pair);
    assert!(s.session_end().is_none(), "the first has left the window");
    assert_eq!(s.session_stats().fault_substitutions, 3);
    commit_row(&mut s, &mut link, &mut now, &pair);
    let end = s.session_end().unwrap();
    assert_eq!(end.reason, SessionEndReason::SimFault);
    assert_eq!(end.build, SIM);
    assert_eq!(end.declared_wu, CEILING);
    assert_eq!(s.session_stats().fault_substitutions, 4);
}

#[test]
fn a_fault_on_the_neutral_row_ends_the_session_and_later_calls_are_quiet() {
    let (mut s, mut link, mut now) = four_players();
    s.sim.broken.set(true);
    let before = s.session_stats();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let end = s.session_end().unwrap();
    assert_eq!(end.reason, SessionEndReason::SimFault);
    assert_eq!(end.error, SimError::Overflow);
    assert_eq!(s.session_stats().steps - before.steps, 2);
    // Every later call keeps the tick's shape: a message is dropped and counted.
    let head = s.head();
    s.receive(at(now), 0, &inputs(0, None, &[], 0, None))
        .unwrap();
    assert_eq!(s.session_stats().messages_dropped, 1);
    s.update(at(now + 1_000_000), &mut link).unwrap();
    assert_eq!(s.head(), head);
    assert_eq!(
        s.join(at(now + 1_000_000), 9, id(9), &mut link),
        Err(ServerError::SessionEnded)
    );
    s.leave(at(now + 1_000_000), 0).unwrap();
}

#[test]
fn an_overrun_is_attributed_by_the_same_procedure() {
    // A single culprit.
    let (mut s, mut link, mut now) = four_players();
    commit_row(&mut s, &mut link, &mut now, &[1, OVER, 3, 4]);
    assert_eq!(s.committed_row(s.head().unwrap()).unwrap(), &[1, 0, 3, 4]);
    assert_eq!(link.closes, vec![(1, ModelClose::SimCulprit)]);
    assert_eq!(s.session_stats().cost_substitutions, 0);
    // A pair: not attributed, and its count is its own.
    let (mut s, mut link, mut now) = four_players();
    for k in 1..=3 {
        commit_row(&mut s, &mut link, &mut now, &[OVER_PAIR, OVER_PAIR, 3, 4]);
        assert_eq!(s.session_stats().cost_substitutions, k);
        assert_eq!(s.session_stats().fault_substitutions, 0);
    }
    let end = s.session_end().unwrap();
    assert_eq!(end.reason, SessionEndReason::SessionCost);
    assert_eq!(end.error, SimError::OverCeiling);
    assert!(link.closes.is_empty());
    // The all-neutral row over the ceiling.
    let (mut s, mut link, mut now) = four_players();
    s.sim.overruns.set(true);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(
        s.session_end().unwrap().reason,
        SessionEndReason::SessionCost
    );
}

#[test]
fn fault_and_cost_substitutions_keep_separate_windows() {
    let (mut s, mut link, mut now) = four_players();
    for _ in 0..2 {
        commit_row(&mut s, &mut link, &mut now, &[PAIR, PAIR, 3, 4]);
        commit_row(&mut s, &mut link, &mut now, &[OVER_PAIR, OVER_PAIR, 3, 4]);
    }
    assert!(s.session_end().is_none());
    assert_eq!(s.session_stats().fault_substitutions, 2);
    assert_eq!(s.session_stats().cost_substitutions, 2);
}

/// A sim's refusal that is neither a fault nor an overrun is the sim's bug, typed and terminal.
#[test]
fn a_refused_step_is_terminal_and_typed() {
    #[derive(Debug)]
    struct Refuses(Toy);
    impl Simulation for Refuses {
        type Input = u8;
        type State = ToyState;
        type InputCodec = ToyInputs;
        type StateCodec = ToyStates;
        fn input_codec(&self) -> &ToyInputs {
            self.0.input_codec()
        }
        fn state_codec(&self) -> &ToyStates {
            self.0.state_codec()
        }
        fn neutral_input(&self) -> u8 {
            0
        }
        fn sim_id(&self) -> netcore_sim::SimId {
            netcore_sim::SimId::UNBOUND
        }
        fn create(&self, seed: u32, p: PlayerCount) -> Result<ToyState, SimError> {
            self.0.create(seed, p)
        }
        fn step(&self, _: &mut ToyState, _: &[u8], _: Tick, _: &mut Meter) -> Result<(), SimError> {
            Err(SimError::InputCount)
        }
        fn max_step_wu(&self, _: PlayerCount) -> u64 {
            CEILING
        }
    }
    let t = Refuses(toy());
    let c = ServerConfigV2::new(&t, SIM, base(1), 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: ServerV2<Refuses, u32> = ServerV2::new(t, c).unwrap();
    let mut link = Rec::default();
    s.update(at(1), &mut link).unwrap();
    assert_eq!(
        s.update(at(1 + TICK_US), &mut link),
        Err(ServerError::Sim(SimError::InputCount))
    );
    assert_eq!(s.fault(), Some(ServerError::Sim(SimError::InputCount)));
    assert_eq!(
        s.receive(at(1 + TICK_US), 0, &[]),
        Err(ServerError::Sim(SimError::InputCount))
    );
}

#[test]
fn the_tick_past_its_maximum_is_terminal_and_typed() {
    let mut s = server(1);
    let mut link = Rec::default();
    s.set_head_for_test(Tick::MAX);
    s.update(at(1), &mut link).unwrap();
    assert_eq!(s.head(), Some(Tick::MAX));
    // The schedule's arithmetic is against the head: run it past what the head already holds.
    let far = 1 + (u64::from(u32::MAX) + 10) * TICK_US;
    s.skipped = 0;
    assert_eq!(
        s.update(at(far), &mut link),
        Err(ServerError::Sim(SimError::TickOutOfRange))
    );
}

// -------------------------------------------------------------------- the receive path

#[test]
fn a_peer_with_no_slot_is_dropped_and_counted_not_an_error() {
    let mut s = server(1);
    s.receive(at(1), 9, &inputs(0, None, &[], 0, None)).unwrap();
    assert_eq!(s.session_stats().messages_dropped, 1);
    assert_eq!(s.receive(at(0), 9, &[]), Err(ServerError::Backward));
    assert_eq!(s.leave(at(2), 9), Err(ServerError::UnknownPeer));
}

#[test]
fn a_fatal_message_changes_nothing() {
    let (mut s, _, now) = started(1);
    let h0 = s.player(0).unwrap().highest;
    let a0 = s.player(0).unwrap().ack;
    for bad in [
        vec![],
        vec![0x12],
        vec![0x11],
        inputs(0, Some(50_000), &[1], 0, None),
        inputs(0, None, &[1], 1, None),
    ] {
        assert!(matches!(
            s.receive(at(now), 0, &bad),
            Err(ServerError::Fatal(_))
        ));
        assert_eq!(s.player(0).unwrap().highest, h0);
        assert_eq!(s.player(0).unwrap().ack, a0);
    }
}

// -------------------------------------------------------------------- the desync bundle

#[test]
fn a_bundle_holds_both_hashes_and_a_reference_to_the_shared_serialization() {
    let (mut s, mut link, mut now) = started(1);
    let held = s.player(0).unwrap().state_tick;
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    let server_hash = s.own_hash(20).unwrap();
    fake_mismatch(&mut s, 0, 20, now);
    let slot = s.slot(0).unwrap();
    let (who, b) = s.desync_bundle(slot).unwrap();
    assert_eq!(*who, id(0));
    assert_eq!(b.server_hash, server_hash);
    assert_eq!(b.client_hash, 0xBAD);
    assert_eq!(b.mismatch_tick.get(), 20);
    assert_eq!(b.base_tick, held);
    assert!(!b.hashes_only);
    // Rows since its base are read from the history, not copied.
    assert!(s.committed_row(Tick::new(20).unwrap()).is_some());
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    // A resync's State is newer: the bundle keeps what the client held.
    let (_, b) = s.desync_bundle(slot).unwrap();
    assert_eq!(b.state.as_ref().unwrap().0, held);
    assert_ne!(
        Some(&b.state.as_ref().unwrap().1),
        s.player(0).unwrap().state_body.as_ref()
    );
}

#[test]
fn a_slots_new_occupant_lets_go_of_the_old_bundles_generation() {
    let c = ServerConfigV2::new(&toy(), SIM, base(1), 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    let slot = s.slot(0).unwrap();
    s.leave(at(now), 0).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(s.desync_bundle(slot).unwrap().1.state.is_some());
    s.join(at(now), 1, id(1), &mut link).unwrap();
    let (who, b) = s.desync_bundle(slot).unwrap();
    assert_eq!((*who, b.state.is_none()), (id(0), true), "its hashes stay");
}

// -------------------------------------------------------------------- whole or sliced

fn sliced_server(players: u8, interval: u32, slice: u32) -> ServerV2<Toy, u32> {
    let t = toy_sized(4096);
    let b = base(players).with_hash_interval(interval).unwrap();
    let c = ServerConfigV2::new(&t, SIM, b, 0, NonZeroU32::new(1).unwrap())
        .unwrap()
        .with_whole_state_limit_bytes(100)
        .with_slice_bytes(NonZeroU32::new(slice).unwrap());
    ServerV2::new(t, c).unwrap()
}

#[test]
fn a_sliced_hash_folds_within_the_interval_and_equals_the_whole_hash() {
    let mut s = sliced_server(1, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    // Shadow the session with a whole run.
    let shadow = toy_sized(4096);
    let mut state = shadow.create(5, PlayerCount::new(1).unwrap()).unwrap();
    for t in 0..=24_u32 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let tick = Tick::new(t).unwrap();
        let mut m = Meter::new(CEILING);
        shadow.step(&mut state, &[0], tick, &mut m).unwrap();
        if t % 8 == 4 {
            // 4,096 B at 1,000 B a tick: five slices, on the ticks after the clone's.
            assert!(s.fold.is_some(), "at {t}");
        }
        if t % 8 == 5 {
            assert!(
                s.fold.is_none(),
                "the fold ended within its interval, at {t}"
            );
            let mut buf = vec![0_u8; 4096];
            let mut w = Writer::new(&mut buf);
            let at_hash = {
                // The hash at the last hash tick: a shadow replay.
                let mut st = shadow.create(5, PlayerCount::new(1).unwrap()).unwrap();
                for k in 0..=(t / 8 * 8) {
                    let mut m = Meter::new(CEILING);
                    shadow
                        .step(&mut st, &[0], Tick::new(k).unwrap(), &mut m)
                        .unwrap();
                }
                st
            };
            shadow.state_codec().encode(&at_hash, &mut w).unwrap();
            assert_eq!(
                s.own_hash(t / 8 * 8),
                Some(fnv1a32(w.written().unwrap())),
                "the sliced hash equals the whole one"
            );
        }
    }
    assert_eq!(s.session_stats().fold_overruns, 0);
}

#[test]
fn a_sliced_session_holds_a_report_through_the_fold_and_sends_the_last_complete_state() {
    let mut s = sliced_server(2, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let p = s.player(0).unwrap();
    let e = p.epoch.unwrap();
    s.receive(at(now), 0, &inputs(0, None, &[], e, None))
        .unwrap();
    while s.head().unwrap().get() < 10 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Tick 8's fold is running at tick 10: its hash does not exist yet, so a report for it holds.
    assert!(s.fold.is_some());
    assert_eq!(s.own_hash(8), None);
    s.receive(at(now), 0, &inputs(0, Some(8), &[], e, Some((8, 0xBAD))))
        .unwrap();
    let st = s.player_stats(0).unwrap();
    assert_eq!((st.held_reports, st.hash_mismatches), (1, 0));
    // A join now reads the last complete cache: tick 0's, whose rows the history holds.
    s.state_turn = None;
    s.join(at(now), 1, id(1), &mut link).unwrap();
    let states = link.states(1);
    assert_eq!(states[0].2.unwrap().get(), 0);
    while s.fold.is_some() {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    let st = s.player_stats(0).unwrap();
    assert_eq!((st.held_reports, st.hash_mismatches), (0, 1));
    // The resync's State carries the fold's tick, older than the head.
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let last = *link.states(0).last().unwrap();
    assert_eq!(last.2.unwrap().get(), 8);
    assert!(s.head().unwrap().get() > 8);
    // Its rows resume from there.
    let _ = s.config;
}

// -------------------------------------------------------------------- closed clients are not served

#[test]
fn no_later_loop_serves_a_connection_closed_during_update() {
    // Three closes in one update: a window, a timeout and a culprit, with two innocents beside.
    let (mut s, mut link, mut now) = four_players();
    link.sent.clear();
    commit_row(&mut s, &mut link, &mut now, &[FAULT, FAULT, 0, 0]);
    let served: Vec<u32> = link.sent.iter().map(|(p, _)| *p).collect();
    assert!(
        !served.contains(&0) && !served.contains(&1),
        "a culprit's close comes before the Confirms"
    );
    assert!(served.contains(&2) && served.contains(&3));
    // And it can no longer want a State.
    assert!(s.player(0).is_none());
    assert!(s.player(1).is_none());
}

#[test]
fn commit_records_name_each_input_when_asked_for() {
    let c = config(1).with_commit_records();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    s.receive(at(now), 0, &inputs(0, None, &[1, 2], 0, None))
        .unwrap();
    now += 2 * TICK_US;
    s.update(at(now), &mut link).unwrap();
    let r = s.drain_commit_records();
    assert_eq!(r.len(), 2);
    assert_eq!(r[1].input_tick.get(), 1);
    assert_eq!(r[1].commit_tick.get(), 1);
    assert!(s.drain_commit_records().is_empty());
    // Off by default.
    let mut s = server(1);
    s.update(at(1), &mut link).unwrap();
    s.join(at(1), 0, id(0), &mut link).unwrap();
    s.receive(at(1), 0, &inputs(0, None, &[1], 0, None))
        .unwrap();
    s.update(at(1 + TICK_US), &mut link).unwrap();
    assert!(s.drain_commit_records().is_empty());
}

#[test]
fn the_decoder_storage_types_are_exercised() {
    // ConfirmStorage is sized by the maxima for a client; the server's own Inputs storage holds 32.
    let _ = ConfirmStorage::new(0_u8);
    let mut st = InputStorage::new(0_u8);
    let m = inputs(0, None, &[1; 32], 0, None);
    assert!(crate::wire::v2::decode_inputs_v2(&ToyInputs, &m, &mut st).is_ok());
}

// -------------------------------------------------------------------- what the first mutation pass found

#[test]
fn a_second_update_at_the_same_head_queues_no_second_state() {
    let mut s = server(3);
    let mut link = Rec::default();
    let now = 1_000;
    s.update(at(now), &mut link).unwrap();
    for k in 0..3 {
        s.join(at(now), k, id(k as u8), &mut link).unwrap();
    }
    let t = now + TICK_US;
    s.update(at(t), &mut link).unwrap();
    assert_eq!(link.states(1).len(), 1);
    // More updates inside the tick: the head has not moved, so the turn is spent.
    s.update(at(t + 1), &mut link).unwrap();
    s.update(at(t + 2), &mut link).unwrap();
    assert_eq!(link.states(2).len(), 0, "one State per head tick");
    s.update(at(t + TICK_US), &mut link).unwrap();
    assert_eq!(link.states(2).len(), 1);
}

#[test]
fn a_pending_states_retry_never_sends_one_whose_tick_left_the_history() {
    let (mut s, mut link, _) = started(1);
    // Head well past the State's tick and the history (64 ticks), and past the retry time.
    let t0 = s.player(0).unwrap().state_tick;
    assert!(t0.is_none());
    let mut now = s.player(0).unwrap().last_send_at.unwrap().as_micros();
    link.sent.clear();
    for _ in 0..301 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert!(link.closes.is_empty());
    assert_eq!(
        link.states(0).len(),
        0,
        "a second generation would be two in flight"
    );
    assert_eq!(s.player_stats(0).unwrap().state_retries, 0);
}

/// Review C-contract-4 (M2-WP21): a player whose State is still pending is owed Confirms from the
/// tick after that State (C15 › Behind the history: its next needed tick), and once that tick has
/// left the history it gets none: no Confirm (each withheld one counted `behind_history`), no
/// second State and no behind-history resync, so one State is in flight (C15v2, SPEC §7 M2) and its
/// retry is dropped (M2-E21). No vector covered it before `lrs2-i`; this pins it in the port.
#[test]
fn behind_the_history_with_a_state_pending_sends_nothing() {
    let (mut s, mut link, _) = started(1);
    let p = s.player(0).unwrap();
    assert!(p.state_pending, "the start State, never acknowledged");
    let next_needed = p.state_tick.map_or(-1, |t| i64::from(t.get())) + 1;
    let mut now = p.last_send_at.unwrap().as_micros();
    let history = 64_i64;
    let (mut owed, mut behind) = (0_usize, 0_usize);
    let mut last_head = s.head().map(Tick::get);
    // Past the 64-tick history, short of the 3 s retry.
    for _ in 0..200 {
        now += TICK_US;
        link.sent.clear();
        s.update(at(now), &mut link).unwrap();
        let head = s.head().unwrap().get();
        let new_head = last_head != Some(head);
        last_head = Some(head);
        let sent = link.confirms(0);
        if next_needed < i64::from(head) - history + 1 {
            behind += usize::from(new_head);
            assert_eq!(
                sent, 0,
                "a Confirm at head {head}, behind with a State in flight"
            );
        } else {
            owed += sent;
            if new_head {
                assert_eq!(
                    sent, 1,
                    "no Confirm at new head {head}, the State's tick in history"
                );
            }
        }
        assert_eq!(link.states(0).len(), 0, "a second State at head {head}");
    }
    assert!(
        owed > 0 && behind > 0,
        "both halves ran: owed {owed}, behind {behind}"
    );
    assert!(link.closes.is_empty());
    let st = s.player_stats(0).unwrap();
    assert!(
        st.behind_history >= behind as u64,
        "each withheld Confirm counted"
    );
    assert_eq!(
        (st.resyncs, st.resyncs_behind_history, st.state_retries),
        (0, 0, 0)
    );
    assert!(
        s.player(0).unwrap().state_pending,
        "the start State is still the one in flight"
    );
}

#[test]
fn a_resync_state_drops_the_inputs_at_or_before_its_head() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    let h = s.head().unwrap().get();
    // One late (it folds), one ahead.
    s.receive(at(now), 0, &inputs(h - 3, None, &[1], 0, None))
        .unwrap();
    s.receive(at(now), 0, &inputs(h + 1, None, &[2], 0, None))
        .unwrap();
    assert_eq!(s.player(0).unwrap().pending.len(), 2);
    fake_mismatch(&mut s, 0, 20, now);
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1));
    let p = s.player(0).unwrap();
    assert_eq!(p.pending.len(), 1, "the late one went with the State (TS)");
    assert_eq!(p.pending[0].tick.get(), h + 1);
}

#[test]
fn a_sliced_state_older_than_the_ack_resends_its_rows_from_its_own_tick() {
    let mut s = sliced_server(1, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    while s.head().is_none_or(|h| h.get() < 14) {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Acknowledged to 14; tick 8's fold is done, so a bad report for it mismatches, and the State
    // reads that fold's cache, older than the ack.
    assert!(s.fold.is_none());
    s.receive(at(now), 0, &inputs(0, Some(14), &[], 0, Some((8, 0xBAD))))
        .unwrap();
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0)[0].2.unwrap().get(), 8);
    let m = &link
        .sent
        .iter()
        .find(|(_, m)| m[0] == crate::wire::CONFIRM)
        .unwrap()
        .1;
    let mut st = ConfirmStorage::new(0_u8);
    let c =
        crate::wire::v2::decode_confirm_v2(&ToyInputs, m, PlayerCount::new(1).unwrap(), &mut st)
            .unwrap();
    assert_eq!(
        c.start_tick, 9,
        "the client goes back to 8, and its old ack does not hold"
    );
}

#[test]
fn reports_held_from_before_a_state_die_with_it() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    // Held for hash tick 40, from the old epoch's state; then a resync; then tick 40.
    fake_report(&mut s, 0, 40, 0xBAD, now);
    assert_eq!(s.player_stats(0).unwrap().held_reports, 1);
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().held_reports, 0);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 45);
    assert!(link.closes.is_empty(), "it would have read as a recurrence");
    assert_eq!(s.player_stats(0).unwrap().hash_mismatches, 1);
}

#[test]
fn held_reports_hit_their_cap_while_a_fold_lags_the_head() {
    let mut s = sliced_server(1, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    while s.head().is_none_or(|h| h.get() < 9) {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Tick 8's fold runs, so the newest hash is tick 0's; the horizon holds nine hash ticks past it.
    assert!(s.fold.is_some());
    assert_eq!(s.config.held_cap(), 8);
    for k in 1..=9 {
        fake_report(&mut s, 0, k * 8, 1, now);
    }
    let st = s.player_stats(0).unwrap();
    assert_eq!((st.held_reports, st.hash_drops.future), (8, 1));
}

#[test]
fn a_hash_tick_that_meets_a_running_fold_records_nothing_and_counts_both_ways() {
    let mut s = sliced_server(1, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    // The configuration refuses this on construction: force a slice too small to end in time.
    s.config.slice_bytes = NonZeroU32::new(1).unwrap();
    while s.head().is_none_or(|h| h.get() < 2) {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Tick 0's fold is running, and will not end: a report for tick 8 is held past it.
    s.config.slice_bytes = NonZeroU32::new(1).unwrap();
    fake_report(&mut s, 0, 8, 1, now);
    while s.head().unwrap().get() < 8 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.session_stats().fold_overruns, 1);
    // The fold ends at last, on tick 0: tick 8's report outlived its chance.
    s.config.slice_bytes = NonZeroU32::new(4096).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(s.fold.is_none());
    let st = s.player_stats(0).unwrap();
    assert_eq!(
        st.held_reports, 1,
        "tick 8 stays held: it is newer than the fold's tick"
    );
    now += 8 * TICK_US;
    s.update(at(now), &mut link).unwrap();
    while s.head().unwrap().get() < 17 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Tick 16's fold ended: tick 8's report never met its hash, so it expired, and is counted.
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.held_reports, 0);
    assert!(st.hash_drops.expired >= 1);
}

#[test]
fn a_refused_records_identity_is_never_evicted() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    ack(&mut s, 0, now);
    let t = s.head().unwrap().get() / HASH * HASH + HASH;
    run_to(&mut s, &mut link, &mut now, t);
    fake_mismatch(&mut s, 0, t, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let v = s.identity(&id(0)).unwrap();
    assert_eq!(v.refused, Some(Refusal::Nondeterminism));
    assert_eq!(v.slot, None);
    assert!(!s.evict_identity(&id(0)), "a refusal holds for the session");
    assert!(s.identity(&id(0)).is_some());
}

#[test]
fn every_report_inside_the_history_is_compared_however_old() {
    let b = base(1)
        .with_history_ticks(1024)
        .unwrap()
        .with_hash_interval(2)
        .unwrap();
    let c = ServerConfigV2::new(&toy(), SIM, b, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    assert_eq!(s.config.hash_ring_len(), 512, "⌈1024 ÷ 2⌉");
    for _ in 0..900 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        s.receive(at(now), 0, &inputs(0, Some(h), &[], 0, None))
            .unwrap();
    }
    let h = s.head().unwrap().get();
    let old = (h - 1000.min(h)) / 2 * 2 + 2;
    fake_report(&mut s, 0, old, 0xBAD, now);
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.hash_drops.expired, 0, "tick {old} at head {h}");
    assert_eq!(st.hash_mismatches, 1);
}

#[test]
fn a_report_for_the_states_own_tick_is_dropped_at_its_exact_boundary() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 19);
    fake_mismatch(&mut s, 0, 10, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    // The update committed tick 20, a hash tick, and the State carries it.
    assert_eq!(s.player(0).unwrap().state_tick.unwrap().get(), 20);
    ack(&mut s, 0, now);
    let before = s.player_stats(0).unwrap();
    fake_report(&mut s, 0, 20, 0xBAD, now);
    let st = s.player_stats(0).unwrap();
    assert_eq!(
        st.hash_drops.resync_pending,
        before.hash_drops.resync_pending + 1
    );
    assert_eq!(st.hash_mismatches, before.hash_mismatches);
    assert!(s.player(0).unwrap().close_wanted.is_none());
}

#[test]
fn commit_records_keep_a_late_input_apart() {
    let c = config(1).with_commit_records();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    now += 4 * TICK_US;
    s.update(at(now), &mut link).unwrap();
    let h = s.head().unwrap().get();
    assert_eq!(h, 3);
    // Two late inputs, for ticks at or before the head.
    s.receive(at(now), 0, &inputs(2, None, &[1, 2], 0, None))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let r = s.drain_commit_records();
    let ticks: Vec<(u32, u32)> = r
        .iter()
        .map(|c| (c.input_tick.get(), c.commit_tick.get()))
        .collect();
    assert_eq!(ticks, vec![(2, 4), (3, 4)], "each input its own record");
}

// -------------------------------------------------------------------- review C

#[test]
fn a_leave_before_an_owed_refusal_releases_the_slot_at_once() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    ack(&mut s, 0, now);
    let t = s.head().unwrap().get() / HASH * HASH + HASH;
    run_to(&mut s, &mut link, &mut now, t);
    fake_mismatch(&mut s, 0, t, now);
    assert_eq!(
        s.identity(&id(0)).unwrap().refused,
        Some(Refusal::Nondeterminism)
    );
    // The connection closed before the next update applied the close.
    s.leave(at(now), 0).unwrap();
    assert_eq!(s.identity(&id(0)).unwrap().slot, None, "C13: no grace");
    assert_eq!(s.join(at(now), 7, id(7), &mut link).unwrap().get(), 0);
    assert_eq!(
        s.join(at(now), 8, id(0), &mut link),
        Err(ServerError::IdentityRefused)
    );
    // The control: a plain leave holds its slot.
    let (mut s, mut link, now) = started(1);
    s.leave(at(now), 0).unwrap();
    assert_eq!(
        s.join(at(now), 7, id(7), &mut link),
        Err(ServerError::SessionFull)
    );
}

// -------------------------------------------------------------------- review D

#[test]
fn validate_requires_a_confirm_budget_of_two_declared_rows() {
    let one = NonZeroU32::new(1).unwrap();
    let cfg = |budget: u32| {
        ServerConfigV2::new(
            &toy(),
            SIM,
            base(8).with_confirm_budget_bytes(budget).unwrap(),
            0,
            one,
        )
        .unwrap()
    };
    // 8 × 1 B and a 2 B mask, twice, over 24 B of slack.
    assert_eq!(cfg(43).validate(), Err(ServerError::Config));
    assert_eq!(cfg(44).validate(), Ok(()));
    assert_eq!(
        ServerV2::<Toy, u32>::new(toy(), cfg(43)).unwrap_err(),
        ServerError::Config
    );
    // At 32 players the mask is 5 B: 2 × 37 + 24.
    let at32 = |budget: u32| {
        ServerConfigV2::new(
            &toy(),
            SIM,
            base(32).with_confirm_budget_bytes(budget).unwrap(),
            0,
            one,
        )
        .unwrap()
    };
    assert_eq!(at32(97).validate(), Err(ServerError::Config));
    assert_eq!(at32(98).validate(), Ok(()));
    // The declaration scales it.
    let wide = ServerConfigV2::new(
        &toy(),
        SIM,
        base(8).with_confirm_budget_bytes(44).unwrap(),
        0,
        NonZeroU32::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(wide.validate(), Err(ServerError::Config));
}

#[test]
fn a_first_row_that_does_not_fit_is_counted() {
    use netcore_sim::wire::arena::ArenaStateCodec;
    // The declaration is wrong: 1 B, where this codec writes 40, so 8 inputs overflow 76 B of rows.
    let sim =
        crate::wire::testsims::TestSim::<crate::wire::testsims::Wide, ArenaStateCodec>::default();
    let b = base(8).with_confirm_budget_bytes(100).unwrap();
    let c = ServerConfigV2::new(&sim, SIM, b, 0, NonZeroU32::new(1).unwrap()).unwrap();
    assert_eq!(c.validate(), Ok(()));
    let mut s: ServerV2<_, u32> = ServerV2::new(sim, c).unwrap();
    let mut link = Rec::default();
    s.update(at(1_000), &mut link).unwrap();
    s.join(at(1_000), 0, id(0), &mut link).unwrap();
    let mut now = 1_000;
    for _ in 0..5 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert!(s.player_stats(0).unwrap().confirm_rows_unfit > 0);
}

// -------------------------------------------------------------------- review E

#[test]
fn a_grace_period_is_bounded_where_a_session_is_configured() {
    let one = NonZeroU32::new(1).unwrap();
    assert!(ServerConfigV2::new(&toy(), SIM, base(1), 1 << 53, one).is_ok());
    assert_eq!(
        ServerConfigV2::new(&toy(), SIM, base(1), (1 << 53) + 1, one).unwrap_err(),
        ServerError::Config
    );
    assert_eq!(
        ServerConfigV2::new(&toy(), SIM, base(1), u64::MAX, one).unwrap_err(),
        ServerError::Config
    );
}

// -------------------------------------------------------------------- review F

#[test]
fn inputs_an_accepted_state_drops_are_counted() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    let h = s.head().unwrap().get();
    s.receive(at(now), 0, &inputs(h - 2, None, &[1, 2], 0, None))
        .unwrap();
    s.receive(at(now), 0, &inputs(h + 1, None, &[3], 0, None))
        .unwrap();
    fake_mismatch(&mut s, 0, 20, now);
    let before = s.player_stats(0).unwrap();
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1));
    let st = s.player_stats(0).unwrap();
    assert_eq!(
        st.inputs_dropped_at_state, 2,
        "both late inputs, folded into one entry"
    );
    assert_eq!(st.late_inputs, before.late_inputs, "they were not merged");
}

#[test]
fn reports_an_accepted_state_clears_count_as_older_epochs_hashes() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_report(&mut s, 0, 40, 1, now);
    fake_report(&mut s, 0, 50, 1, now);
    fake_mismatch(&mut s, 0, 20, now);
    let before = s.player_stats(0).unwrap().stale_epoch_hashes;
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.held_reports, 0);
    assert_eq!(st.stale_epoch_hashes, before + 2);
}

#[test]
fn a_repeat_of_a_held_report_counts_only_when_its_hash_differs() {
    let (mut s, _, now) = started(1);
    ack(&mut s, 0, now);
    fake_report(&mut s, 0, 40, 1, now);
    fake_report(&mut s, 0, 40, 1, now);
    assert_eq!(
        s.player_stats(0).unwrap().held_report_conflicts,
        0,
        "honest repeats"
    );
    fake_report(&mut s, 0, 40, 2, now);
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.held_report_conflicts, 1);
    assert_eq!(st.held_reports, 1, "the first stands");
    assert_eq!(s.player(0).unwrap().held[0].hash, 1);
}

// -------------------------------------------------------------------- review G

/// The records keep every input apart, past `pending_cap` and outside `reservation()`, and a client can
/// drive that growth, so a shipped build must not be able to turn them on.
#[test]
fn commit_records_are_only_reachable_behind_the_test_hooks() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/server/v2.rs");
    let source = std::fs::read_to_string(path).unwrap();
    for call in [
        "pub const fn with_commit_records(",
        "pub fn drain_commit_records(",
    ] {
        let at = source.find(call).unwrap();
        let before = &source[..at];
        let attribute = before
            .rfind("#[cfg(any(test, feature = \"test-hooks\"))]")
            .unwrap();
        assert!(!before[attribute..].contains('}'), "{call}: its own cfg");
    }
}

// -------------------------------------------------------------------- review H

#[test]
fn a_behind_history_resync_does_not_arm_the_recurrence_rule() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    fall_behind(&mut s, &mut link, &mut now, 0);
    let e = s.epoch(0).unwrap();
    ack(&mut s, 0, now);
    let t = s.player(0).unwrap().state_tick.unwrap().get() / HASH * HASH + HASH;
    run_to(&mut s, &mut link, &mut now, t);
    // Its first mismatch, at the next hash tick after a State that no mismatch caused.
    s.receive(at(now), 0, &inputs(0, Some(t), &[], e, Some((t, 0xBAD))))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(
        link.closes.is_empty(),
        "SPEC §4.2: only mismatch resyncs count"
    );
    assert_eq!(s.identity(&id(0)).unwrap().mismatch_resyncs, 1);
    assert_eq!(s.identity(&id(0)).unwrap().refused, None);
    // The control: a recurrence after the mismatch's own State still closes.
    ack(&mut s, 0, now);
    let t = s.player(0).unwrap().state_tick.unwrap().get() / HASH * HASH + HASH;
    run_to(&mut s, &mut link, &mut now, t);
    let e = s.epoch(0).unwrap();
    s.receive(at(now), 0, &inputs(0, Some(t), &[], e, Some((t, 0xBAD))))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.closes, vec![(0, ModelClose::Nondeterminism)]);
}

// -------------------------------------------------------------------- review M

fn wide_session(players: u8) -> (S, Rec, u64) {
    let c = ServerConfigV2::new(
        &toy(),
        SIM,
        base(players).with_history_ticks(4096).unwrap(),
        0,
        NonZeroU32::new(1).unwrap(),
    )
    .unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    (s, link, now)
}

#[test]
fn the_floors_time_is_out_of_the_retry_clock() {
    let (mut s, mut link, t0) = wide_session(1);
    let mut now = t0 + 100_000;
    s.update(at(now), &mut link).unwrap();
    s.set_floor(at(now), 0, true).unwrap();
    let held = 10_000_000;
    now += held;
    s.update(at(now), &mut link).unwrap();
    s.set_floor(at(now), 0, false).unwrap();
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 0, "the first copy is still in flight");
    assert_eq!(s.player_stats(0).unwrap().state_retries, 0);
    // Exactly 3 s of unpaused time is not past it; the next tick is.
    s.update(at(t0 + held + 3_000_000), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 0);
    s.update(at(t0 + held + 3_000_001), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().state_retries, 1);
    // The control: with no floor it comes at 3 s.
    let (mut s, mut link, t0) = wide_session(1);
    s.update(at(t0 + 3_000_001), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().state_retries, 1);
}

#[test]
fn a_refused_retrys_wait_moves_with_the_floor_too() {
    let (mut s, mut link, t0) = wide_session(1);
    let mut now = t0 + 3_000_001;
    link.refuse_state = Some(SendError::Backpressure);
    s.update(at(now), &mut link).unwrap();
    let wait = s.player(0).unwrap().not_before.unwrap().as_micros();
    assert_eq!(wait, now + 3_000_000);
    link.refuse_state = None;
    now += 1_000_000;
    s.set_floor(at(now), 0, true).unwrap();
    now += 10_000_000;
    s.set_floor(at(now), 0, false).unwrap();
    assert_eq!(
        s.player(0).unwrap().not_before.unwrap().as_micros(),
        wait + 10_000_000
    );
    link.sent.clear();
    s.update(at(now + 1), &mut link).unwrap();
    assert_eq!(
        link.states(0).len(),
        0,
        "it does not go at the floor's exit"
    );
}

// -------------------------------------------------------------------- review L

#[test]
fn a_wanted_retry_whose_tick_leaves_the_history_is_dropped_never_sent_neutral() {
    let c = ServerConfigV2::new(
        &toy(),
        SIM,
        base(2).with_history_ticks(1024).unwrap(),
        5_000_000,
        NonZeroU32::new(1).unwrap(),
    )
    .unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    // Peer 0 commits 3 from here, so the row at peer 1's State is not neutral.
    let h = s.head().unwrap().get();
    s.receive(at(now), 0, &inputs(h + 1, Some(h), &[3], 0, None))
        .unwrap();
    while s.head().unwrap().get() < 101 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        s.receive(at(now), 0, &inputs(0, Some(h), &[], 0, None))
            .unwrap();
    }
    s.join(at(now), 1, id(1), &mut link).unwrap();
    let keep = |s: &mut S, now: u64| {
        let h = s.head().unwrap().get();
        s.receive(at(now), 0, &inputs(0, Some(h), &[], 0, None))
            .unwrap();
    };
    assert_eq!(
        s.committed_row(s.player(1).unwrap().state_tick.unwrap())
            .unwrap()[0],
        3
    );
    let state_tick = s.player(1).unwrap().state_tick;
    // The retry falls due at 3 s, and the link refuses it for 18 s, past the 10.24 s history.
    link.refuse_state = Some(SendError::Backpressure);
    for _ in 0..1_800 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        keep(&mut s, now);
    }
    assert!(s.player_stats(1).unwrap().state_deferred > 0);
    assert!(s.committed_row(state_tick.unwrap()).is_none());
    let p = s.player(1).unwrap();
    assert_eq!(p.want, None, "the want went with its row");
    assert_eq!(p.not_before, None);
    assert!(!p.waited);
    link.refuse_state = None;
    link.sent.clear();
    for _ in 0..10 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        keep(&mut s, now);
    }
    assert_eq!(
        link.states(1).len(),
        0,
        "no State goes with a neutral row in its place"
    );
    assert_eq!(s.player_stats(1).unwrap().state_retries, 0);
    // Once the client acknowledges, it gets a fresh State at the current tick, with its real row.
    let (e, t) = (s.epoch(1).unwrap(), state_tick.unwrap().get());
    s.receive(at(now), 1, &inputs(0, Some(t), &[], e, None))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let last = *link.states(1).last().unwrap();
    assert_eq!(last.0, Reason::Resync);
    assert_eq!(last.2, s.head());
    assert!(s.player(1).unwrap().resync_deadline.is_some());
}

#[test]
fn a_states_missing_row_is_a_typed_error_and_only_no_tick_is_neutral() {
    let (mut s, mut link, mut now) = started(1);
    run_to(&mut s, &mut link, &mut now, 70);
    let body = SharedMessage::new(&[0; 12]);
    let slot = s.slot(0).unwrap();
    let old = Tick::new(1).unwrap();
    assert!(s.committed_row(old).is_none());
    assert!(matches!(
        s.send_state(0, slot, Reason::Resync, 1, Some(old), &body, &mut link),
        Err(StateSendError::Own(ServerError::RowOutOfHistory))
    ));
    assert!(
        s.send_state(0, slot, Reason::Resync, 1, None, &body, &mut link)
            .is_ok()
    );
}

// -------------------------------------------------------------------- review N, O

#[test]
fn the_retry_waits_for_the_links_own_rtt_and_rto() {
    // srtt 4 s, rttvar 0: RTO_b 4 s, so past 8 s and the transfer, never at a flat 3 s.
    let (mut s, mut link, t0) = wide_session(1);
    link.stats = Some(LinkStats::new(Some(4_000_000), Some(0)));
    let due = s.retry_after_us(link.stats).unwrap();
    assert!(due > 8_000_000 && due < 8_100_000, "{due}");
    s.update(at(t0 + due), &mut link).unwrap();
    assert_eq!(
        s.player_stats(0).unwrap().state_retries,
        0,
        "at exactly its time"
    );
    s.update(at(t0 + due + 1), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().state_retries, 1);
    // A low-occupancy State under tail loss: a variance that grows RTO_b grows the wait.
    let s2 = server(1);
    let tail = s2
        .retry_after_us(Some(LinkStats::new(Some(1_000_000), Some(1_000_000))))
        .unwrap();
    assert!(tail > 6_000_000, "{tail}");
    // The floor: a clean link and a small State wait 3 s.
    let clean = s2
        .retry_after_us(Some(LinkStats::new(Some(20_000), Some(1_000))))
        .unwrap();
    assert_eq!(clean, 3_000_000);
    // No sample: srtt 0 and S9's initial RTO, so the floor too.
    assert_eq!(s2.retry_after_us(None).unwrap(), 3_000_000);
}

#[test]
fn a_big_state_with_no_sample_waits_for_its_transfer_at_the_configured_loss() {
    let big = toy_sized((1 << 20) - 100);
    let b = base(1)
        .with_hash_interval(64)
        .unwrap()
        .with_history_ticks(1024)
        .unwrap();
    let c = ServerConfigV2::new(&big, SIM, b, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let s: ServerV2<Toy, u32> = ServerV2::new(big, c).unwrap();
    // 2²⁰ B ÷ (262,144 B/s × 0.9) is 4.44 s, and S9's 1 s.
    let due = s.retry_after_us(None).unwrap();
    assert!(due > 5_400_000 && due < 5_500_000, "{due}");
}

#[test]
fn a_deadline_armed_with_no_rtt_sample_is_marked() {
    // The connection has no sample at a join: `stats` gives `Some` with neither field, or `None`.
    for stats in [None, Some(LinkStats::default())] {
        let mut s = server(1);
        let mut link = Rec {
            stats,
            ..Rec::default()
        };
        s.join(at(1), 0, id(0), &mut link).unwrap();
        assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 1);
        let p = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
        assert_eq!(p, 1 + 2 * s.r1_bound_us(None).unwrap());
    }
    // The control: with one, it is not, and its RTT is in the bound.
    let mut s = server(1);
    let sample = Some(LinkStats::new(Some(520_000), Some(10_000)));
    let mut link = Rec {
        stats: sample,
        ..Rec::default()
    };
    s.join(at(1), 0, id(0), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 0);
    let p = s.player(0).unwrap().resync_deadline.unwrap().as_micros();
    assert_eq!(p, 1 + 2 * s.r1_bound_us(sample).unwrap());
    assert!(s.r1_bound_us(sample).unwrap() > s.r1_bound_us(None).unwrap());
}

// -------------------------------------------------------------------- review A, B: the bundle's generation

/// Everything up to a mismatch at hash tick 20, its State sent: the State held at the mismatch's body.
fn resynced() -> (S, Rec, u64, SharedMessage) {
    let (mut s, mut link, mut now) = started(1);
    let before = s.player(0).unwrap().state_body.clone().unwrap();
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1));
    (s, link, now, before)
}

#[test]
fn a_bundle_keeps_the_state_from_before_its_mismatch_through_the_resync() {
    let (s, _, _, before) = resynced();
    let (_, b) = s.desync_bundle(s.slot(0).unwrap()).unwrap();
    let newest = s.player(0).unwrap().state_body.clone().unwrap();
    assert_ne!(newest, before, "the resync's State is a newer generation");
    let (tick, body) = b.state.as_ref().unwrap();
    assert_eq!(
        *tick, b.base_tick,
        "a State at or before the mismatch, for offline replay"
    );
    assert_eq!(*body, before);
    assert_eq!(b.mismatch_tick.get(), 20);
}

#[test]
fn a_rejoin_leaves_the_bundles_generation_where_it_is() {
    let (mut s, mut link, mut now, before) = resynced();
    let slot = s.slot(0).unwrap();
    s.leave(at(now), 0).unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 1, id(0), &mut link).unwrap();
    assert!(s.epoch(1).is_some(), "the join's direct path");
    let (_, b) = s.desync_bundle(slot).unwrap();
    assert_eq!(b.state.as_ref().unwrap().1, before);
}

#[test]
fn a_bundle_whose_rows_age_out_drops_its_body_and_counts_once() {
    let (mut s, mut link, mut now, _) = resynced();
    let slot = s.slot(0).unwrap();
    ack(&mut s, 0, now);
    // The bundle's base is before tick 0, so its first row is tick 0: the history holds 64 rows.
    while s.head().unwrap().get() < 63 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        s.receive(at(now), 0, &inputs(0, Some(h), &[], 1, None))
            .unwrap();
        let (_, b) = s.desync_bundle(slot).unwrap();
        assert!(
            !b.hashes_only && b.state.is_some(),
            "tick 0 is still held at head {h}"
        );
    }
    assert!(s.committed_row(Tick::ZERO).is_some());
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(s.committed_row(Tick::ZERO).is_none());
    let (_, b) = s.desync_bundle(slot).unwrap();
    assert!(b.hashes_only);
    assert!(b.state.is_none(), "it keeps the hashes only");
    assert_eq!((b.server_hash != 0, b.client_hash), (true, 0xBAD));
    assert_eq!(s.session_stats().bundles_hashes_only, 1);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.session_stats().bundles_hashes_only, 1, "once");
}

#[test]
fn a_bundle_born_past_the_history_holds_no_body() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    for _ in 0..80 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        s.receive(at(now), 0, &inputs(0, Some(h), &[], 0, None))
            .unwrap();
    }
    let h = s.head().unwrap().get() / HASH * HASH;
    fake_mismatch(&mut s, 0, h, now);
    let (_, b) = s.desync_bundle(s.slot(0).unwrap()).unwrap();
    assert!(b.hashes_only && b.state.is_none());
    assert_eq!(s.session_stats().bundles_hashes_only, 1);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.session_stats().bundles_hashes_only, 1);
}

#[test]
fn the_reservation_holds_one_bundle_body_per_slot() {
    let r = reservation::<Toy, u32>(&config(4)).unwrap();
    assert_eq!(r.bundle_bodies, 4 * rc_bytes(12));
    assert_eq!(r.bundle_bodies, r.pinned);
}

// -------------------------------------------------------------------- lens P: what no suite gated

#[test]
fn a_join_after_commits_carries_the_row_committed_at_its_state() {
    let (mut s, mut link, mut now) = started(2);
    let h = s.head().unwrap().get();
    s.leave(at(now), 1).unwrap();
    s.receive(at(now), 0, &inputs(h + 1, None, &[7], 0, None))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    now += 6_000_000;
    while s.next_deadline().unwrap() <= at(now) {
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.committed_row(s.head().unwrap()).unwrap()[0], 7);
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    link.sent.clear();
    s.join(at(now), 5, id(1), &mut link).unwrap();
    let (_, m) = &link.sent[0];
    let mut st = InputStorage::new(0_u8);
    let d =
        crate::wire::v2::decode_state_v2(&ToyInputs, &ToyStates { len: 12 }, m, &mut st).unwrap();
    assert_eq!(
        d.last_inputs,
        &[7, 0],
        "the row at the State's tick, never neutral"
    );
}

/// A sim whose merge keeps the older input, so a flipped fold shows.
#[derive(Debug)]
struct KeepsOlder(Toy);

impl Simulation for KeepsOlder {
    type Input = u8;
    type State = ToyState;
    type InputCodec = ToyInputs;
    type StateCodec = ToyStates;
    fn input_codec(&self) -> &ToyInputs {
        self.0.input_codec()
    }
    fn state_codec(&self) -> &ToyStates {
        self.0.state_codec()
    }
    fn neutral_input(&self) -> u8 {
        0
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        netcore_sim::SimId::UNBOUND
    }
    fn merge_inputs(&self, older: &u8, newer: &u8) -> u8 {
        older.wrapping_mul(16).wrapping_add(*newer)
    }
    fn create(&self, seed: u32, p: PlayerCount) -> Result<ToyState, SimError> {
        self.0.create(seed, p)
    }
    fn step(&self, s: &mut ToyState, r: &[u8], t: Tick, m: &mut Meter) -> Result<(), SimError> {
        self.0.step(s, r, t, m)
    }
    fn max_step_wu(&self, _: PlayerCount) -> u64 {
        CEILING
    }
}

#[test]
fn late_inputs_merge_older_first_at_both_sites() {
    let sim = KeepsOlder(toy());
    let c = ServerConfigV2::new(&sim, SIM, base(1), 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: ServerV2<KeepsOlder, u32> = ServerV2::new(sim, c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    now += 6 * TICK_US;
    s.update(at(now), &mut link).unwrap();
    let h = s.head().unwrap().get();
    // Two late inputs fold in `receive`; a third, on time, merges at the commit.
    s.receive(at(now), 0, &inputs(h - 1, None, &[1, 2, 3], 0, None))
        .unwrap();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    // (1, 2) folds to 18 in `receive`; (18, 3) at the commit is 18 × 16 + 3, mod 256.
    let want = 18_u8.wrapping_mul(16).wrapping_add(3);
    assert_eq!(s.committed_row(Tick::new(h + 1).unwrap()).unwrap()[0], want);
}

#[test]
fn the_confirm_heartbeat_fires_at_exactly_50_ms_with_the_head_unchanged() {
    // 10 Hz: a tick is 100 ms, so the head stands still long enough to see the heartbeat.
    let b = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(10).unwrap(), 1);
    let c = ServerConfigV2::new(&toy(), SIM, b, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    s.update(at(1_000), &mut link).unwrap();
    s.join(at(1_000), 0, id(0), &mut link).unwrap();
    s.update(at(1_000), &mut link).unwrap();
    let base_time = 1_000;
    assert_eq!(link.confirms(0), 1);
    s.update(at(base_time + 49_999), &mut link).unwrap();
    assert_eq!(link.confirms(0), 1);
    s.update(at(base_time + 50_000), &mut link).unwrap();
    assert_eq!(link.confirms(0), 2);
}

// -------------------------------------------------------------------- round 2: guards no test pinned

#[test]
fn a_wanted_retry_is_dropped_past_its_row_and_not_at_it() {
    let c = ServerConfigV2::new(
        &toy(),
        SIM,
        base(1).with_history_ticks(1024).unwrap(),
        5_000_000,
        NonZeroU32::new(1).unwrap(),
    )
    .unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    now += 10 * TICK_US;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    let t = s.player(0).unwrap().state_tick.unwrap().get();
    link.refuse_state = Some(SendError::Backpressure);
    while s.head().unwrap().get() < t + 1023 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    // Its tick is the oldest the history holds: the row is there, so the want stands.
    assert!(s.committed_row(Tick::new(t).unwrap()).is_some());
    assert_eq!(s.player(0).unwrap().want, Some(Cause::Retry));
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(s.committed_row(Tick::new(t).unwrap()).is_none());
    assert_eq!(s.player(0).unwrap().want, None, "one tick past it");
}

#[test]
fn a_deferred_start_past_the_history_is_not_dropped() {
    // Only a retry has a body to lose. A Start is the client's first State, whatever the tick.
    let c =
        ServerConfigV2::new(&toy(), SIM, base(2), 5_000_000, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 0, id(0), &mut link).unwrap();
    s.join(at(now), 1, id(1), &mut link).unwrap();
    assert_eq!(s.player(1).unwrap().want, Some(Cause::Start));
    link.refuse_state = Some(SendError::Backpressure);
    for _ in 0..100 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.player(1).unwrap().want, Some(Cause::Start));
    link.refuse_state = None;
    link.sent.clear();
    now += 3_000_000 + TICK_US;
    s.update(at(now), &mut link).unwrap();
    while s.next_deadline().unwrap() <= at(now) {
        s.update(at(now), &mut link).unwrap();
    }
    assert_eq!(s.epoch(1), Some(0));
    assert_eq!(link.states(1)[0].0, Reason::Start);
}

#[test]
fn a_mid_session_deadline_with_no_sample_is_marked_and_one_with_a_sample_is_not() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    assert_eq!(
        s.player_stats(0).unwrap().deadlines_without_rtt,
        1,
        "the join's"
    );
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 2);
    ack(&mut s, 0, now);
    // Past the recurrence window, and now the link has a sample.
    run_to(&mut s, &mut link, &mut now, 60);
    link.stats = Some(LinkStats::new(Some(20_000), Some(1_000)));
    fake_mismatch(&mut s, 0, 60, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(2));
    assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 2);
}

/// Half a sample is none: an RTT with no variation gives no RTO, and neither figure is used.
#[test]
fn a_link_with_srtt_and_no_rttvar_has_no_sample() {
    let half = Some(LinkStats::new(Some(520_000), None));
    let mut s = server(1);
    let mut link = Rec {
        stats: half,
        ..Rec::default()
    };
    s.join(at(1), 0, id(0), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 1);
    assert_eq!(s.r1_bound_us(half).unwrap(), s.r1_bound_us(None).unwrap());
    let half = Some(LinkStats::new(None, Some(520_000)));
    let mut s = server(1);
    let mut link = Rec {
        stats: half,
        ..Rec::default()
    };
    s.join(at(1), 0, id(0), &mut link).unwrap();
    assert_eq!(s.player_stats(0).unwrap().deadlines_without_rtt, 1);
}

#[test]
fn an_input_at_exactly_the_head_goes_with_a_state_and_one_past_it_stays() {
    let (mut s, mut link, mut now) = started(1);
    ack(&mut s, 0, now);
    run_to(&mut s, &mut link, &mut now, 25);
    let h = s.head().unwrap().get();
    s.receive(at(now), 0, &inputs(h, None, &[1, 2], 0, None))
        .unwrap();
    fake_mismatch(&mut s, 0, 20, now);
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1));
    let st = s.player_stats(0).unwrap();
    assert_eq!(st.inputs_dropped_at_state, 1, "tick {h}, at the head");
    let p = s.player(0).unwrap();
    assert_eq!(p.pending.len(), 1);
    assert_eq!(p.pending[0].tick.get(), h + 1, "past it");
}

#[test]
fn an_idle_confirm_with_nothing_due_is_no_unfit_row() {
    // 10 Hz: the heartbeat fires with the head unchanged and the client caught up.
    let b = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(10).unwrap(), 1);
    let c = ServerConfigV2::new(&toy(), SIM, b, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: S = ServerV2::new(toy(), c).unwrap();
    let mut link = Rec::default();
    s.update(at(1_000), &mut link).unwrap();
    s.update(at(201_000), &mut link).unwrap();
    s.join(at(201_000), 0, id(0), &mut link).unwrap();
    let h = s.head().unwrap().get();
    s.receive(at(201_000), 0, &inputs(0, Some(h), &[], 0, None))
        .unwrap();
    s.update(at(201_000), &mut link).unwrap();
    link.sent.clear();
    s.update(at(251_000), &mut link).unwrap();
    assert_eq!(link.confirms(0), 1, "an empty heartbeat went");
    assert_eq!(s.player_stats(0).unwrap().confirm_rows_unfit, 0);
}

// -------------------------------------------------------------------- round 2: join order

#[test]
fn a_join_defers_to_an_older_client_waiting_for_its_state() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    s.leave(at(now), 1).unwrap();
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    link.sent.clear();
    // The head's State has not gone: an older client wants it, and C15v2 says join order.
    assert_ne!(s.state_turn, Some(s.head()));
    s.join(at(now), 9, id(1), &mut link).unwrap();
    assert_eq!(s.epoch(9), None, "it waits");
    assert_eq!(s.player_stats(9).unwrap().state_deferred, 1);
    assert_eq!(link.states(9).len(), 0);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(0), Some(1), "the older client first");
    assert_eq!(s.epoch(9), None);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.epoch(9), Some(0));
}

#[test]
fn a_join_does_not_wait_for_a_client_that_cannot_send() {
    // On the floor, or waiting out a refusal: neither takes the turn, so neither holds the queue.
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    s.leave(at(now), 1).unwrap();
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    s.set_floor(at(now), 0, true).unwrap();
    s.join(at(now), 9, id(1), &mut link).unwrap();
    assert_eq!(s.epoch(9), Some(0), "the floor's");
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    s.leave(at(now), 1).unwrap();
    run_to(&mut s, &mut link, &mut now, 25);
    fake_mismatch(&mut s, 0, 20, now);
    link.refuse_state = Some(SendError::Backpressure);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    link.refuse_state = None;
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    s.join(at(now), 9, id(1), &mut link).unwrap();
    assert_eq!(s.epoch(9), Some(0), "the refusal's");
}

// -------------------------------------------------------------------- the fold's admission and encode

type Defective = crate::wire::testsims::TestSim<
    netcore_sim::wire::arena::ArenaInputCodec,
    crate::wire::testsims::DefectiveStates,
>;

fn defective(len: usize, mode: crate::wire::testsims::Defect) -> Defective {
    Defective {
        state: crate::wire::testsims::DefectiveStates { len, mode },
        ..Defective::default()
    }
}

fn nz32(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

/// `len` bytes, its codec's minimum slice 10 B, at `interval` and `slice`, above the whole limit.
fn fold_config(len: usize, interval: u32, slice: u32) -> ServerConfigV2 {
    let sim = defective(len, crate::wire::testsims::Defect::EmptyMore);
    let b = base(2)
        .with_hash_interval(interval)
        .unwrap()
        .with_history_ticks((interval * 2 + 1).max(1024))
        .unwrap();
    ServerConfigV2::new(&sim, SIM, b, 0, nz32(1))
        .unwrap()
        .with_whole_state_limit_bytes(100)
        .with_slice_bytes(nz32(slice))
}

#[test]
fn a_state_above_the_limit_that_cannot_slice_or_a_slice_below_the_minimum_is_refused_typed() {
    let sized = crate::wire::testsims::TestSim::<
        netcore_sim::wire::arena::ArenaInputCodec,
        crate::wire::testsims::SizedState,
    > {
        state: crate::wire::testsims::SizedState { len: 40_000 },
        ..Default::default()
    };
    let b = base(2).with_hash_interval(30).unwrap();
    let c = ServerConfigV2::new(&sized, SIM, b, 0, nz32(1)).unwrap();
    assert_eq!(c.validate(), Err(ServerError::StateNeedsSlicing));
    // The same codec within the limit never slices, so its minimum does not arise.
    assert_eq!(c.with_whole_state_limit_bytes(40_000).validate(), Ok(()));
    // Below the minimum, and at it: the bound judges that one.
    assert_eq!(
        fold_config(200, 201, 9).validate(),
        Err(ServerError::SliceTooSmall)
    );
    assert_eq!(fold_config(200, 201, 10).validate(), Ok(()));
    assert_eq!(
        fold_config(200, 200, 10).validate(),
        Err(ServerError::SlicesExceedHashInterval),
        "200 slices at a byte a call, and the clone's tick"
    );
    // L7's bound, not the nominal one: at m = 109, a call writes at least 100 B, so 1,090 B take 11
    // calls at worst (⌈1090 ÷ 109⌉ would say 10), and the clone's tick is a twelfth.
    assert_eq!(fold_config(1090, 12, 109).validate(), Ok(()));
    assert_eq!(
        fold_config(1090, 11, 109).validate(),
        Err(ServerError::SlicesExceedHashInterval)
    );
    assert_eq!(fold_config(1000, 11, 109).validate(), Ok(()));
    assert_eq!(
        fold_config(1000, 10, 109).validate(),
        Err(ServerError::SlicesExceedHashInterval)
    );
    // A slice over the State's maximum would only size the buffer.
    assert_eq!(
        fold_config(1000, 30, MAX_STATE_BYTES + 1).validate(),
        Err(ServerError::Config)
    );
    assert_eq!(fold_config(1000, 30, MAX_STATE_BYTES).validate(), Ok(()));
}

#[test]
fn both_ends_share_the_development_limit_and_slice() {
    use crate::client::ClientConfig;
    let at_limit = ServerConfigV2::new(&toy_sized(32_768), SIM, base(1), 0, nz32(1)).unwrap();
    assert!(!at_limit.sliced(), "at the limit: whole");
    let above = ServerConfigV2::new(&toy_sized(32_769), SIM, base(1), 0, nz32(1)).unwrap();
    assert!(above.sliced());
    assert_eq!(above.slice_bytes.get(), 27_173);
    let c = ClientConfig::new();
    assert_eq!(c.whole_state_limit_bytes(), 32_768);
    assert_eq!(c.slice_bytes().get(), 27_173);
}

#[test]
fn a_clones_tick_writes_nothing_and_each_clone_takes_a_new_generation() {
    let mut s = sliced_server(1, 8, 1000);
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    let mut seen = Vec::new();
    for _ in 0..40 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
        let Some(f) = s.fold.as_ref() else { continue };
        if f.tick == s.head.unwrap() {
            assert_eq!(f.len, 0, "the clone's tick is the fold's first");
            seen.push(f.generation);
        } else {
            let done = u64::from(s.head.unwrap().get() - f.tick.get());
            assert_eq!(f.len as u64, done * 1000, "a slice a tick after it");
        }
    }
    assert!(seen.len() >= 4);
    assert!(seen.windows(2).all(|g| g[1] == g[0] + 1), "{seen:?}");
    assert_eq!(s.session_stats().largest_fold_slice, 1000);
    // The buffer holds the declared maximum and a slice's room, and the reservation says so.
    assert_eq!(s.state_buf.len(), 4096 + 1000);
    assert_eq!(
        reservation::<Toy, u32>(&s.config).unwrap().caches,
        rc_bytes(4096) + 4096 + 1000
    );
    let w = ServerConfigV2::new(
        &toy_sized(4096),
        SIM,
        base(1).with_hash_interval(8).unwrap(),
        0,
        nz32(1),
    )
    .unwrap();
    assert!(!w.sliced());
    assert_eq!(
        reservation::<Toy, u32>(&w).unwrap().caches,
        rc_bytes(4096) + 4096,
        "whole: no slice's room"
    );
}

#[test]
fn a_codec_breaking_l7_in_a_fold_ends_the_server_typed() {
    let sim = defective(4096, crate::wire::testsims::Defect::EmptyMore);
    let b = base(1).with_hash_interval(8).unwrap();
    let c = ServerConfigV2::new(&sim, SIM, b, 0, nz32(1))
        .unwrap()
        .with_whole_state_limit_bytes(100)
        .with_slice_bytes(nz32(1000));
    let Ok(mut s) = ServerV2::<Defective, u32>::new(sim, c) else {
        panic!("admitted")
    };
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    let want = ServerError::Slice(netcore_sim::SliceError::Codec(CodecError::OutOfRange));
    let mut got = None;
    for _ in 0..20 {
        now += TICK_US;
        if let Err(e) = s.update(at(now), &mut link) {
            got = Some(e);
            break;
        }
    }
    assert_eq!(got, Some(want));
    // No commit runs at this `now`, so only the kept fault can answer.
    assert_eq!(s.update(at(now), &mut link), Err(want), "it stays ended");
}

// -------------------------------------------------------------------- liveness under refusals

/// At 10 Hz a lost turn is 100 ms: a State the link refuses hands the tick's turn to the next client
/// that can take it, so steady backpressure on others never holds a healthy resync or a join.
#[test]
fn at_10_hz_a_refused_state_hands_the_turn_to_the_next_client_in_the_same_tick() {
    const TEN_HZ_US: u64 = 100_000;
    let b = ServerConfig::new(PlayerCount::new(8).unwrap(), TickRate::new(10).unwrap(), 5)
        .with_hash_interval(HASH)
        .unwrap()
        .with_history_ticks(64)
        .unwrap();
    let c = ServerConfigV2::new(&toy(), SIM, b, 5_000_000, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s = ServerV2::<Toy, u32>::new(toy(), c).unwrap();
    let mut link = Rec::default();
    let mut now = 1_000;
    s.update(at(now), &mut link).unwrap();
    for k in 0..7 {
        s.join(at(now), k, id(k as u8), &mut link).unwrap();
        now += TEN_HZ_US;
        s.update(at(now), &mut link).unwrap();
    }
    for k in 0..7 {
        ack(&mut s, k, now);
    }
    while s.head().unwrap().get() < 25 {
        now += TEN_HZ_US;
        s.update(at(now), &mut link).unwrap();
        let h = s.head().unwrap().get();
        for k in 0..7 {
            s.receive(at(now), k, &inputs(0, Some(h), &[], 0, None))
                .unwrap();
        }
    }
    // Five clients under steady backpressure, and a sixth healthy one: all six mismatched.
    link.refuse_state_to = vec![0, 1, 2, 3, 4];
    for k in 0..6 {
        fake_mismatch(&mut s, k, 20, now);
    }
    link.sent.clear();
    now += TEN_HZ_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(
        link.states(5).len(),
        1,
        "the healthy one goes in the first tick"
    );
    for k in 0..5 {
        assert_eq!(
            s.player(k).unwrap().epoch,
            Some(0),
            "{k} refused, nothing moved"
        );
        assert_eq!(
            s.player_stats(k).unwrap().state_deferred,
            1,
            "{k}: counted once"
        );
    }
    // A join behind the refused ones goes in the next tick.
    s.join(at(now), 7, id(7), &mut link).unwrap();
    assert_eq!(link.states(7).len(), 0, "this tick's State has gone");
    now += TEN_HZ_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(
        link.states(7).len(),
        1,
        "the join is not held behind a refusal"
    );
    assert_eq!(link.states(7)[0].0, Reason::Start);
}

/// A client whose close is wanted this update never takes the State turn: `queue_state` runs before
/// `apply_closes`, so only `can_queue` keeps the State off a closing peer.
#[test]
fn a_client_closing_this_update_takes_no_state() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    link.refuse_state_to = vec![0];
    fake_mismatch(&mut s, 0, 20, now);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    let p = s.player(0).unwrap();
    let (deadline, retry) = (p.resync_deadline.unwrap(), p.not_before.unwrap());
    assert_eq!(p.want, Some(Cause::Mismatch), "refused, still wanted");
    // Past both its deadline and its retry time, with the link accepting again.
    link.refuse_state_to.clear();
    link.sent.clear();
    let past = deadline.max(retry).checked_add_micros(1).unwrap();
    s.update(past, &mut link).unwrap();
    assert_eq!(link.states(0), vec![], "no State to a closing peer");
    assert!(link.closes.contains(&(0, ModelClose::ResyncTimeout)));
}

/// A deferral is counted once per wanted State, however many ticks it waits, and a retry's never.
#[test]
fn a_deferred_state_is_counted_once_and_a_retry_is_not_counted() {
    let (mut s, mut link, mut now) = started(3);
    for k in 0..3 {
        ack(&mut s, k, now);
    }
    run_to(&mut s, &mut link, &mut now, 25);
    for k in 0..3 {
        fake_mismatch(&mut s, k, 20, now);
    }
    link.sent.clear();
    for _ in 0..3 {
        now += TICK_US;
        s.update(at(now), &mut link).unwrap();
    }
    for k in 0..3 {
        assert_eq!(link.states(k).len(), 1, "{k} served");
    }
    let deferred: Vec<u64> = (0..3)
        .map(|k| s.player_stats(k).unwrap().state_deferred)
        .collect();
    assert_eq!(deferred, vec![0, 1, 1], "two ticks' wait is one deferral");
    // A retry waiting behind another's State is no deferral.
    s.players[0].want = Some(Cause::Mismatch);
    s.players[1].want = Some(Cause::Retry);
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 1);
    assert_eq!(
        s.player_stats(1).unwrap().state_deferred,
        1,
        "the retry waited uncounted"
    );
    assert!(!s.players[1].waited);
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(s.player_stats(1).unwrap().state_retries, 1, "and went next");
}

/// The turn is spent only by a State the link accepts: an exhausted epoch hands it on, and an accepted
/// retry keeps it.
#[test]
fn only_an_accepted_state_spends_the_ticks_turn() {
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 0, now);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    s.players[0].epoch = Some(EPOCH_LIMIT - 1);
    s.players[0].want = Some(Cause::Mismatch);
    s.players[1].want = Some(Cause::Mismatch);
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert!(link.closes.contains(&(0, ModelClose::ResyncEpochExhausted)));
    assert_eq!(
        link.states(1).len(),
        1,
        "the exhausted one handed the turn on"
    );
    // A retry accepted first: the other waits for the next tick.
    let (mut s, mut link, mut now) = started(2);
    ack(&mut s, 1, now);
    run_to(&mut s, &mut link, &mut now, 25);
    s.players[0].want = Some(Cause::Retry);
    s.players[1].want = Some(Cause::Mismatch);
    link.sent.clear();
    now += TICK_US;
    s.update(at(now), &mut link).unwrap();
    assert_eq!(link.states(0).len(), 1, "the retry");
    assert_eq!(link.states(1).len(), 0, "one State a tick");
}
