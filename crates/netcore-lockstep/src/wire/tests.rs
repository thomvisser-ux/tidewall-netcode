//! The lockstep wire: round trips, every FATAL check of C15's table that a decoder makes,
//! and a seeded property run per decoder asserting that only its typed error escapes (a
//! panic fails the test), and that every accepted message re-encodes to one that decodes
//! to the same value (E9's leniency means the re-encoding may be shorter, never different).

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

use netcore_base::codec::{CodecError, Writer};
use netcore_base::runs::RunsError;
use netcore_sim::arena::{Arena, ArenaInput, ArenaState, Axis, bot_input};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, Simulation, Slot, StateCodec, Tick};

use super::*;

/// splitmix64: a seeded, dependency-free generator for the property runs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A byte biased toward the varint, bool and input-field edges.
    fn byte(&mut self) -> u8 {
        const EDGES: [u8; 14] = [
            0x00, 0x01, 0x02, 0x03, 0x0F, 0x10, 0x11, 0x12, 0x1F, 0x20, 0x7F, 0x80, 0x81, 0xFF,
        ];
        if self.below(2) == 0 {
            EDGES[self.below(EDGES.len() as u64) as usize]
        } else {
            self.next() as u8
        }
    }

    fn input(&mut self) -> ArenaInput {
        let axis = |v: u64| match v {
            0 => Axis::Neg,
            1 => Axis::Zero,
            _ => Axis::Pos,
        };
        ArenaInput {
            dx: axis(self.below(3)),
            dy: axis(self.below(3)),
            boost: self.below(2) == 0,
        }
    }

    /// Mutates `msg` in place: flip, insert, delete or truncate, a few times.
    fn mutate(&mut self, msg: &mut Vec<u8>) {
        for _ in 0..=self.below(3) {
            match self.below(5) {
                0 if !msg.is_empty() => {
                    let i = self.below(msg.len() as u64) as usize;
                    msg[i] = self.byte();
                }
                1 => {
                    let i = self.below(msg.len() as u64 + 1) as usize;
                    msg.insert(i, self.byte());
                }
                2 if !msg.is_empty() => {
                    let i = self.below(msg.len() as u64) as usize;
                    msg.remove(i);
                }
                3 => {
                    let n = self.below(msg.len() as u64 + 1) as usize;
                    msg.truncate(n);
                }
                _ if !msg.is_empty() => {
                    let i = self.below(msg.len() as u64) as usize;
                    msg[i] ^= 1 << self.below(8);
                }
                _ => msg.push(self.byte()),
            }
        }
    }
}

const SEED: u64 = 0x6c6f_636b_7374_0001;
const CASES: u64 = 50_000;

fn neutral() -> ArenaInput {
    Arena::new().neutral_input()
}

fn pc(n: u8) -> PlayerCount {
    PlayerCount::new(n).unwrap()
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

fn state_bytes(s: &ArenaState) -> Vec<u8> {
    let mut buf = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    ArenaStateCodec.encode(s, &mut w).unwrap();
    w.written().unwrap().to_vec()
}

fn header(players: u8, slot: u8, t: Option<u32>) -> StateHeader {
    StateHeader {
        reason: Reason::Start,
        slot: Slot::new(slot).unwrap(),
        player_count: pc(players),
        tick_rate: TickRate::new(60).unwrap(),
        hash_interval: NonZeroU32::new(30).unwrap(),
        tick: t.map(tick),
    }
}

fn state_msg(h: &StateHeader, last: &[ArenaInput], state: &[u8]) -> Vec<u8> {
    let mut buf = vec![0_u8; 4096];
    let mut w = Writer::new(&mut buf);
    encode_state(&ArenaInputCodec, &mut w, h, last, state).unwrap();
    w.written().unwrap().to_vec()
}

fn inputs_msg(
    confirmed: Option<u32>,
    start: u32,
    inputs: &[ArenaInput],
    hash: Option<HashReport>,
) -> Vec<u8> {
    let mut buf = vec![0_u8; 256];
    let mut w = Writer::new(&mut buf);
    encode_inputs(
        &ArenaInputCodec,
        &mut w,
        confirmed.map(tick),
        start,
        inputs,
        hash,
    )
    .unwrap();
    w.written().unwrap().to_vec()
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

type DecodedInputs = (Option<Tick>, u32, Vec<ArenaInput>, Option<HashReport>);

fn dec_inputs(msg: &[u8]) -> Result<DecodedInputs, WireError> {
    let mut st = InputStorage::new(neutral());
    decode_inputs(&ArenaInputCodec, msg, &mut st)
        .map(|m| (m.confirmed, m.start_tick, m.inputs.to_vec(), m.hash))
}

type DecodedState = (StateHeader, Vec<ArenaInput>, ArenaState);

fn dec_state(msg: &[u8]) -> Result<DecodedState, WireError> {
    let mut st = InputStorage::new(neutral());
    decode_state(&ArenaInputCodec, &ArenaStateCodec, msg, &mut st)
        .map(|m| (m.header, m.last_inputs.to_vec(), m.state))
}

type DecodedConfirm = (Option<Tick>, Option<Tick>, u32, Vec<Vec<ArenaInput>>);

fn dec_confirm(msg: &[u8], players: u8) -> Result<DecodedConfirm, WireError> {
    let mut st = ConfirmStorage::new(neutral());
    decode_confirm(&ArenaInputCodec, msg, pc(players), &mut st).map(|m| {
        assert_eq!(m.rows.len(), m.rows.iter().count());
        (
            m.highest_input_tick,
            m.head,
            m.start_tick,
            m.rows.iter().map(<[ArenaInput]>::to_vec).collect(),
        )
    })
}

fn bots(players: u8, t: u32) -> Vec<ArenaInput> {
    (0..players)
        .map(|p| bot_input(Slot::new(p).unwrap(), tick(t)))
        .collect()
}

#[test]
fn inputs_round_trip() {
    let ins = bots(1, 0)
        .into_iter()
        .chain(bots(1, 12))
        .chain(bots(1, 12))
        .collect::<Vec<_>>();
    let h = Some(HashReport {
        tick: 30,
        hash: 0xdead_beef,
    });
    for (confirmed, start, inputs, hash) in [
        (None, 0, vec![], None),
        (Some(0), 1, ins.clone(), h),
        (Some(Tick::MAX.get()), u32::MAX, ins.clone(), h),
        (None, 7, vec![neutral(); 32], None),
    ] {
        let msg = inputs_msg(confirmed, start, &inputs, hash);
        assert_eq!(
            dec_inputs(&msg).unwrap(),
            (confirmed.map(tick), start, inputs, hash)
        );
    }
}

#[test]
fn state_round_trip() {
    let sim = Arena::new();
    let s = sim.create(7, pc(3)).unwrap();
    for (h, last) in [
        (header(3, 2, None), vec![neutral(); 3]),
        (header(3, 0, Some(0)), bots(3, 5)),
        (header(3, 1, Some(Tick::MAX.get())), bots(3, 9)),
    ] {
        let msg = state_msg(&h, &last, &state_bytes(&s));
        assert_eq!(dec_state(&msg).unwrap(), (h, last, s.clone()));
    }
    let mut resync = header(3, 0, Some(9));
    resync.reason = Reason::Resync;
    let msg = state_msg(&resync, &bots(3, 1), &state_bytes(&s));
    assert_eq!(dec_state(&msg).unwrap().0.reason, Reason::Resync);
}

#[test]
fn confirm_round_trip() {
    for players in [1_u8, 2, 32] {
        let rows: Vec<Vec<ArenaInput>> = (0..20).map(|t| bots(players, t * 7)).collect();
        let msg = confirm_msg(Some(40), Some(30), 5, &rows);
        assert_eq!(
            dec_confirm(&msg, players).unwrap(),
            (Some(tick(40)), Some(tick(30)), 5, rows)
        );
    }
    // Empty, with no head: count 0 is accepted whatever its startTick (C15).
    let msg = confirm_msg(None, None, u32::MAX, &[]);
    assert_eq!(
        dec_confirm(&msg, 4).unwrap(),
        (None, None, u32::MAX, vec![])
    );
}

#[test]
fn every_decoder_refuses_empty_and_foreign_types() {
    for t in [
        0x00, 0x13, 0x1F, 0x20, 0x21, 0x22, 0x30, 0xFF, STATE, CONFIRM,
    ] {
        assert_eq!(dec_inputs(&[t]), Err(WireError::UnexpectedType(t)));
    }
    for t in [0x00, INPUTS, CONFIRM, 0x20, 0xFF] {
        assert_eq!(dec_state(&[t]), Err(WireError::UnexpectedType(t)));
    }
    for t in [0x00, INPUTS, STATE, 0x22, 0xFF] {
        assert_eq!(dec_confirm(&[t], 2), Err(WireError::UnexpectedType(t)));
    }
    assert_eq!(dec_inputs(&[]), Err(WireError::Empty));
    assert_eq!(dec_state(&[]), Err(WireError::Empty));
    assert_eq!(dec_confirm(&[], 1), Err(WireError::Empty));
}

#[test]
fn inputs_rejects() {
    let c = |e| Err(WireError::Codec(e));
    // count 33: over its maximum.
    assert_eq!(dec_inputs(&[INPUTS, 0, 0, 33]), c(CodecError::OverMaximum));
    // A run with a bit at or above the count, and one without bit 0.
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 1, 0b10, 0x05, 0]),
        Err(WireError::Runs(RunsError::MaskBitAboveCount))
    );
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 2, 0b10, 0x05, 0]),
        Err(WireError::Runs(RunsError::MissingFirstBit))
    );
    // An input outside the arena's domain.
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 1, 1, 0x03, 0]),
        Err(WireError::Runs(RunsError::Codec(CodecError::OutOfRange)))
    );
    // hasHash 2.
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 0, 0, 2]),
        c(CodecError::OutOfRange)
    );
    // A trailing byte, a truncated hash, a non-canonical startTick.
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 0, 0, 0, 0]),
        c(CodecError::TrailingBytes)
    );
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0, 0, 0, 1, 30, 1, 2, 3]),
        c(CodecError::Truncated)
    );
    assert_eq!(
        dec_inputs(&[INPUTS, 0, 0x80, 0x00, 0, 0, 0]),
        c(CodecError::NonCanonicalVarint)
    );
    // The E9 leniency: a set bit on an unchanged item is accepted.
    let lenient = dec_inputs(&[INPUTS, 0, 0, 2, 0b11, 0x05, 0x05, 0]).unwrap();
    assert_eq!(lenient.2.len(), 2);
    assert_eq!(lenient.2[0], lenient.2[1]);
}

#[test]
fn state_rejects() {
    let sim = Arena::new();
    let two = state_bytes(&sim.create(1, pc(2)).unwrap());
    let ok = state_msg(&header(2, 1, Some(4)), &bots(2, 0), &two);
    assert!(dec_state(&ok).is_ok());
    let oor = Err(WireError::Codec(CodecError::OutOfRange));
    let edit = |i: usize, v: u8| {
        let mut m = ok.clone();
        m[i] = v;
        dec_state(&m)
    };
    // Layout: [0] type, [1] reason, [2] slot, [3] playerCount, [4] tickRate (60, one byte),
    // [5] hashInterval, [6] tick+1, [7] the row's mask and [8..10] its inputs, [10] the field.
    assert_eq!(edit(1, 2), oor, "reason 2");
    assert_eq!(edit(2, 2), oor, "slot = playerCount");
    assert_eq!(edit(3, 0), oor, "playerCount 0");
    assert_eq!(edit(3, 33), oor, "playerCount 33");
    assert_eq!(edit(4, 0), oor, "tickRate 0");
    assert_eq!(edit(5, 0), oor, "hashInterval 0");
    // tickRate 1001, as two bytes.
    let mut m = ok.clone();
    m.splice(4..5, [0xE9, 0x07]);
    assert_eq!(dec_state(&m), oor);
    // A last-inputs row that is not full.
    let mut m = ok.clone();
    m[7] = 0b01;
    assert_eq!(
        dec_state(&m),
        Err(WireError::Runs(RunsError::FirstRowNotFull))
    );
    // One byte after the sim state, inside the field (the C15 TS conformance fix).
    let mut field = two.clone();
    field.push(0);
    let m = state_msg(&header(2, 1, Some(4)), &bots(2, 0), &field);
    assert_eq!(
        dec_state(&m),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    // One byte after the message.
    let mut m = ok.clone();
    m.push(0);
    assert_eq!(
        dec_state(&m),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    // A field the codec refuses (a truncated state).
    let m = state_msg(&header(2, 1, Some(4)), &bots(2, 0), &two[..20]);
    assert_eq!(
        dec_state(&m),
        Err(WireError::State(netcore_sim::WireError::Codec(
            CodecError::Truncated
        )))
    );
    // A field length over 2²⁰ is over its maximum before its bytes are looked for.
    let mut m = ok[..10].to_vec();
    m.extend_from_slice(&[0x81, 0x80, 0x40]);
    assert_eq!(
        dec_state(&m),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    // A field of exactly 2²⁰, truncated: Truncated, not OverMaximum.
    let mut m = ok[..10].to_vec();
    m.extend_from_slice(&[0x80, 0x80, 0x40]);
    assert_eq!(dec_state(&m), Err(WireError::Codec(CodecError::Truncated)));
}

#[test]
fn state_with_a_sim_state_of_another_player_count_decodes() {
    // The decoder cannot see this; the client's first confirmed step refuses it with
    // SimError::InputCount (C15 › Lockstep client; the TS fix in ts/examples/arena-lockstep.ts).
    let sim = Arena::new();
    let three = state_bytes(&sim.create(1, pc(3)).unwrap());
    let m = state_msg(&header(2, 0, None), &bots(2, 0), &three);
    let (h, _, s) = dec_state(&m).unwrap();
    assert_eq!(h.player_count.get(), 2);
    assert_eq!(s.players().len(), 3);
}

#[test]
fn confirm_rejects() {
    let rows: Vec<Vec<ArenaInput>> = (0..3).map(|t| bots(2, t * 12)).collect();
    let ok = confirm_msg(Some(9), Some(9), 7, &rows);
    assert!(dec_confirm(&ok, 2).is_ok());
    let c = |e| Err(WireError::Codec(e));
    // startTick + count − 1 > head, by one.
    assert_eq!(
        dec_confirm(&confirm_msg(Some(9), Some(8), 7, &rows), 2),
        c(CodecError::OutOfRange)
    );
    // A non-empty Confirm with no head.
    assert_eq!(
        dec_confirm(&confirm_msg(None, None, 0, &rows), 2),
        c(CodecError::OutOfRange)
    );
    // startTick + count − 1 past 2³² − 1: no wrap in TS, so beyond any head.
    assert_eq!(
        dec_confirm(
            &confirm_msg(None, Some(Tick::MAX.get()), u32::MAX, &rows),
            2
        ),
        c(CodecError::OutOfRange)
    );
    // At the head exactly.
    assert!(dec_confirm(&confirm_msg(None, Some(9), 7, &rows), 2).is_ok());
    // count 65.
    assert_eq!(
        dec_confirm(&[CONFIRM, 0, 0, 0, 65], 1),
        c(CodecError::OverMaximum)
    );
    // A first row that is not full, and a row bit at or above the player count.
    assert_eq!(
        dec_confirm(&[CONFIRM, 0, 1, 0, 1, 0b01, 0x05], 2),
        Err(WireError::Runs(RunsError::FirstRowNotFull))
    );
    assert_eq!(
        dec_confirm(&[CONFIRM, 0, 2, 0, 2, 0b11, 0x05, 0x05, 0b100], 2),
        Err(WireError::Runs(RunsError::MaskBitAboveCount))
    );
    // Rows decoded under another player count do not line up: rejected or different.
    assert_ne!(dec_confirm(&ok, 1).ok().map(|d| d.3), Some(rows.clone()));
    let mut m = ok.clone();
    m.push(0);
    assert_eq!(dec_confirm(&m, 2), c(CodecError::TrailingBytes));
}

#[test]
fn encoders_refuse_and_write_nothing() {
    let mut buf = vec![0_u8; 8];
    let mut w = Writer::new(&mut buf);
    w.write_u8(0xAA).unwrap();
    let r = encode_inputs(&ArenaInputCodec, &mut w, None, 0, &[neutral(); 33], None);
    assert_eq!(r, Err(WireError::Runs(RunsError::TooManyItems)));
    let r = encode_inputs(
        &ArenaInputCodec,
        &mut w,
        None,
        u32::MAX,
        &[neutral(); 8],
        None,
    );
    assert_eq!(r, Err(WireError::Codec(CodecError::BufferTooSmall)));
    let r = encode_state(
        &ArenaInputCodec,
        &mut w,
        &header(2, 0, None),
        &[neutral()],
        &[],
    );
    assert_eq!(r, Err(WireError::Codec(CodecError::OutOfRange)));
    let r = encode_state(
        &ArenaInputCodec,
        &mut w,
        &header(1, 0, None),
        &[neutral()],
        &[0; 9],
    );
    assert_eq!(r, Err(WireError::Codec(CodecError::BufferTooSmall)));
    assert_eq!(w.written().unwrap(), &[0xAA]);

    // A row that does not fit the budget is not written, and the body stays usable.
    let mut body_buf = vec![0_u8; 4];
    let mut body = ConfirmBody::new(&mut body_buf);
    let row = vec![neutral(); 2];
    assert!(body.push_row(&ArenaInputCodec, &row, None).unwrap());
    assert!(
        !body
            .push_row(&ArenaInputCodec, &bots(2, 12), Some(&row))
            .unwrap()
    );
    assert!(body.push_row(&ArenaInputCodec, &row, Some(&row)).unwrap());
    assert_eq!(body.count(), 2);
    let mut big = vec![0_u8; 4096];
    let mut body = ConfirmBody::new(&mut big);
    for _ in 0..64 {
        assert!(body.push_row(&ArenaInputCodec, &row, Some(&row)).unwrap());
    }
    assert_eq!(
        body.push_row(&ArenaInputCodec, &row, Some(&row)),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
}

/// A valid Inputs, State or Confirm to mutate.
fn seed_message(g: &mut SplitMix64, kind: u64) -> (Vec<u8>, u8) {
    let players = 1 + g.below(32) as u8;
    match kind {
        0 => {
            let n = g.below(33) as usize;
            let inputs: Vec<ArenaInput> = (0..n).map(|_| g.input()).collect();
            let hash = (g.below(2) == 0).then(|| HashReport {
                tick: g.next() as u32,
                hash: g.next() as u32,
            });
            let confirmed = (g.below(4) != 0).then(|| g.next() as u32 % Tick::MAX.get());
            (
                inputs_msg(confirmed, g.next() as u32, &inputs, hash),
                players,
            )
        }
        1 => {
            let sim = Arena::new();
            let s = sim.create(g.next() as u32, pc(players)).unwrap();
            let last: Vec<ArenaInput> = (0..players).map(|_| g.input()).collect();
            let slot = g.below(u64::from(players)) as u8;
            (
                state_msg(
                    &header(players, slot, Some(g.below(1000) as u32)),
                    &last,
                    &state_bytes(&s),
                ),
                players,
            )
        }
        _ => {
            let n = g.below(65) as usize;
            let rows: Vec<Vec<ArenaInput>> = (0..n)
                .map(|_| (0..players).map(|_| g.input()).collect())
                .collect();
            let start = g.below(1000) as u32;
            let head = start + n as u32 + g.below(3) as u32;
            let mut body_buf = vec![0_u8; 1 << 14];
            let mut body = ConfirmBody::new(&mut body_buf);
            let mut prev: Option<&[ArenaInput]> = None;
            for row in &rows {
                assert!(body.push_row(&ArenaInputCodec, row, prev).unwrap());
                prev = Some(row);
            }
            let mut buf = vec![0_u8; 1 << 15];
            let mut w = Writer::new(&mut buf);
            encode_confirm(&mut w, Some(tick(head)), Some(tick(head)), start, &body).unwrap();
            (w.written().unwrap().to_vec(), players)
        }
    }
}

/// Mutated valid messages of every kind, and random bytes behind every first byte, through
/// each decoder: only the typed error escapes, and an accepted message re-encodes to one
/// that decodes to the same value.
#[test]
fn property_only_the_typed_error_escapes() {
    let mut g = SplitMix64(SEED);
    let mut accepted = [0_u32; 3];
    let mut refused = [0_u32; 3];
    for case in 0..CASES {
        let (mut msg, players) = if g.below(8) == 0 {
            let n = g.below(64) as usize;
            ((0..n).map(|_| g.byte()).collect(), 1 + g.below(32) as u8)
        } else {
            seed_message(&mut g, case % 3)
        };
        if g.below(4) != 0 {
            g.mutate(&mut msg);
        }
        match dec_inputs(&msg) {
            Ok((confirmed, start, inputs, hash)) => {
                accepted[0] += 1;
                let again = inputs_msg(confirmed.map(Tick::get), start, &inputs, hash);
                assert_eq!(
                    dec_inputs(&again).unwrap(),
                    (confirmed, start, inputs, hash)
                );
                assert!(again.len() <= msg.len());
            }
            Err(_) => refused[0] += 1,
        }
        match dec_state(&msg) {
            Ok((h, last, s)) => {
                accepted[1] += 1;
                let again = state_msg(&h, &last, &state_bytes(&s));
                assert_eq!(dec_state(&again).unwrap(), (h, last, s));
                assert!(again.len() <= msg.len());
            }
            Err(_) => refused[1] += 1,
        }
        match dec_confirm(&msg, players) {
            Ok((highest, head, start, rows)) => {
                accepted[2] += 1;
                let mut body_buf = vec![0_u8; 1 << 14];
                let mut body = ConfirmBody::new(&mut body_buf);
                let mut prev: Option<&[ArenaInput]> = None;
                for row in &rows {
                    assert!(body.push_row(&ArenaInputCodec, row, prev).unwrap());
                    prev = Some(row);
                }
                let mut buf = vec![0_u8; 1 << 15];
                let mut w = Writer::new(&mut buf);
                encode_confirm(&mut w, highest, head, start, &body).unwrap();
                let again = w.written().unwrap();
                assert_eq!(
                    dec_confirm(again, players).unwrap(),
                    (highest, head, start, rows)
                );
                assert!(again.len() <= msg.len());
            }
            Err(_) => refused[2] += 1,
        }
    }
    // Every decoder both accepted and refused a substantial share, so the run exercised
    // both paths of each.
    for k in 0..3 {
        assert!(
            accepted[k] > 2_000 && refused[k] > 2_000,
            "decoder {k}: {accepted:?} {refused:?}"
        );
    }
}
