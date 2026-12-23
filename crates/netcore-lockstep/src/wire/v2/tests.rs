//! Wire v2's lockstep messages (P.8, P.13): each reject, the reconstruction's boundaries, and the
//! decoder properties: only the typed error escapes, and whatever is accepted re-encodes byte for
//! byte. A seeded splitmix64, as M1's property tests.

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

use netcore_sim::arena::{Arena, ArenaInput, Axis};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, Simulation};

use super::*;
use crate::wire::{ConfirmBody, encode_confirm};

fn input(n: u8) -> ArenaInput {
    let a = |v| match v % 3 {
        0 => Axis::Neg,
        1 => Axis::Zero,
        _ => Axis::Pos,
    };
    ArenaInput {
        dx: a(n),
        dy: a(n / 3),
        boost: n.is_multiple_of(2),
    }
}

fn header(players: u8) -> StateHeaderV2 {
    StateHeaderV2 {
        reason: Reason::Resync,
        epoch: 7,
        sim_id: [3; 32],
        slot: Slot::new(players - 1).unwrap(),
        player_count: PlayerCount::new(players).unwrap(),
        tick_rate: TickRate::new(60).unwrap(),
        hash_interval: NonZeroU32::new(30).unwrap(),
        tick: Some(Tick::new(70_000).unwrap()),
    }
}

fn encoded_state(players: u8, h: &StateHeaderV2) -> Vec<u8> {
    let arena = Arena::new();
    let s = arena.create(1, PlayerCount::new(players).unwrap()).unwrap();
    let mut body = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut body);
    ArenaStateCodec.encode(&s, &mut w).unwrap();
    let bytes = w.written().unwrap().to_vec();
    let row: Vec<ArenaInput> = (0..players).map(input).collect();
    let mut out = vec![0_u8; 2048];
    let mut w = Writer::new(&mut out);
    encode_state_v2(&ArenaInputCodec, &mut w, h, &row, &bytes).unwrap();
    w.written().unwrap().to_vec()
}

#[test]
fn a_state_round_trips_and_its_prefix_is_the_message_up_to_the_field() {
    let h = header(4);
    let m = encoded_state(4, &h);
    let mut st = InputStorage::new(input(0));
    let d = decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, &m, &mut st).unwrap();
    assert_eq!(d.header, h);
    assert_eq!(d.last_inputs.len(), 4);
    assert_eq!(state_sim_id(&m).unwrap(), [3; 32]);
    // The prefix and the body concatenate to the whole.
    let row: Vec<ArenaInput> = (0..4).map(input).collect();
    let mut p = vec![0_u8; 256];
    let mut w = Writer::new(&mut p);
    let arena = Arena::new();
    let s = arena.create(1, PlayerCount::new(4).unwrap()).unwrap();
    let mut body = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut bw = Writer::new(&mut body);
    ArenaStateCodec.encode(&s, &mut bw).unwrap();
    let b = bw.written().unwrap();
    encode_state_prefix_v2(
        &ArenaInputCodec,
        &mut w,
        &h,
        &row,
        u32::try_from(b.len()).unwrap(),
    )
    .unwrap();
    let mut whole = w.written().unwrap().to_vec();
    whole.extend_from_slice(b);
    assert_eq!(whole, m);
}

#[test]
fn a_state_refuses_an_epoch_at_two_to_the_thirty_one_and_its_encoder_too() {
    let mut h = header(1);
    h.epoch = EPOCH_LIMIT - 1;
    let m = encoded_state(1, &h);
    let mut st = InputStorage::new(input(0));
    assert_eq!(
        decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, &m, &mut st)
            .unwrap()
            .header
            .epoch,
        EPOCH_LIMIT - 1
    );
    // The epoch's varU, at 2³¹: 0x80 0x80 0x80 0x80 0x08.
    let mut bad = m.clone();
    bad[2..7].copy_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x08]);
    assert_eq!(
        decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, &bad, &mut st).unwrap_err(),
        OUT_OF_RANGE
    );
    assert_eq!(state_sim_id(&bad).unwrap_err(), OUT_OF_RANGE);
    h.epoch = EPOCH_LIMIT;
    let mut b = vec![0_u8; 64];
    let mut w = Writer::new(&mut b);
    assert_eq!(
        encode_state_prefix_v2(&ArenaInputCodec, &mut w, &h, &[input(0)], 0).unwrap_err(),
        OUT_OF_RANGE
    );
    assert_eq!(w.len(), 0);
}

#[test]
fn a_foreign_sims_id_reads_without_its_state_decoding() {
    let h = header(1);
    let mut m = encoded_state(1, &h);
    // Garbage where the state was.
    let n = m.len();
    m[n - 20..].fill(0xFF);
    let mut st = InputStorage::new(input(0));
    assert!(decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, &m, &mut st).is_err());
    assert_eq!(state_sim_id(&m).unwrap(), [3; 32]);
    assert_eq!(state_sim_id(&[]).unwrap_err(), WireError::Empty);
    assert_eq!(
        state_sim_id(&[0x11]).unwrap_err(),
        WireError::UnexpectedType(0x11)
    );
    assert_eq!(state_sim_id(&[0x10, 2]).unwrap_err(), OUT_OF_RANGE);
}

fn wide_inputs(n: usize) -> Vec<ArenaInput> {
    (0..n)
        .map(|i| input(u8::try_from(i % 9).unwrap()))
        .collect()
}

#[test]
fn inputs_round_trip_with_every_field() {
    let items = wide_inputs(32);
    let m = InputsV2 {
        start_low: 0xFFFE,
        confirmed_low: Some(1),
        inputs: &items,
        epoch: EPOCH_LIMIT - 1,
        hash: Some(HashReportV2 {
            low: 9,
            hash: 0xDEAD_BEEF,
        }),
    };
    let mut b = vec![0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(&ArenaInputCodec, &mut w, &m).unwrap();
    let enc = w.written().unwrap().to_vec();
    let mut st = InputStorage::new(input(0));
    let d = decode_inputs_v2(&ArenaInputCodec, &enc, &mut st).unwrap();
    assert_eq!(d.start_low, 0xFFFE);
    assert_eq!(d.confirmed_low, Some(1));
    assert_eq!(d.inputs, &items[..]);
    assert_eq!(d.epoch, EPOCH_LIMIT - 1);
    assert_eq!(d.hash, m.hash);
    // Neither option.
    let m = InputsV2 {
        start_low: 3,
        confirmed_low: None,
        inputs: &[],
        epoch: 0,
        hash: None,
    };
    let mut b = vec![0_u8; 16];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(&ArenaInputCodec, &mut w, &m).unwrap();
    assert_eq!(w.written().unwrap(), &[0x11, 0x00, 0x03, 0x00, 0x00, 0x00]);
}

#[test]
fn inputs_refuse_more_than_32_and_an_epoch_at_the_limit_on_encode() {
    let mut st = InputStorage::new(input(0));
    // count 33: varU (33 × 2).
    assert_eq!(
        decode_inputs_v2(&ArenaInputCodec, &[0x11, 66, 0, 0], &mut st).unwrap_err(),
        WireError::Codec(CodecError::OverMaximum)
    );
    let items = wide_inputs(33);
    let mut b = vec![0_u8; 256];
    let mut w = Writer::new(&mut b);
    let mut m = InputsV2 {
        start_low: 0,
        confirmed_low: None,
        inputs: &items,
        epoch: 0,
        hash: None,
    };
    assert_eq!(
        encode_inputs_v2(&ArenaInputCodec, &mut w, &m).unwrap_err(),
        WireError::Runs(RunsError::TooManyItems)
    );
    m.inputs = &[];
    m.epoch = EPOCH_LIMIT;
    assert_eq!(
        encode_inputs_v2(&ArenaInputCodec, &mut w, &m).unwrap_err(),
        OUT_OF_RANGE
    );
    assert_eq!(w.len(), 0, "nothing written");
}

#[test]
fn a_set_bit_on_an_unchanged_input_is_fatal() {
    let a = ArenaInputCodec::byte(&input(1));
    let mut st = InputStorage::new(input(0));
    // Two equal inputs, canonical: mask 0b01, one item.
    let ok = [0x11, 4, 0, 0, 0b01, a, 0];
    let d = decode_inputs_v2(&ArenaInputCodec, &ok, &mut st).unwrap();
    assert_eq!(d.inputs.len(), 2);
    // The same with bit 1 set and the item repeated: v1 accepts it, P.13 does not.
    let bad = [0x11, 4, 0, 0, 0b11, a, a, 0];
    assert_eq!(
        decode_inputs_v2(&ArenaInputCodec, &bad, &mut st).unwrap_err(),
        WireError::NonCanonicalMask
    );
}

#[test]
fn a_confirm_row_with_a_set_bit_on_an_unchanged_item_is_fatal() {
    let a = ArenaInputCodec::byte(&input(1));
    let two = PlayerCount::new(2).unwrap();
    let mut st = ConfirmStorage::new(input(0));
    // Two rows: the first full; the second's bit 0 set with an equal item.
    let ok = [0x12, 0, 3, 0, 2, 0b11, a, a, 0];
    assert_eq!(
        decode_confirm_v2(&ArenaInputCodec, &ok, two, &mut st)
            .unwrap()
            .rows
            .len(),
        2
    );
    let bad = [0x12, 0, 3, 0, 2, 0b11, a, a, 0b01, a];
    assert_eq!(
        decode_confirm_v2(&ArenaInputCodec, &bad, two, &mut st).unwrap_err(),
        WireError::NonCanonicalMask
    );
    // A row beyond the head stays v1's reject.
    let beyond = [0x12, 0, 1, 1, 1, 0b11, a, a];
    assert_eq!(
        decode_confirm_v2(&ArenaInputCodec, &beyond, two, &mut st).unwrap_err(),
        OUT_OF_RANGE
    );
    assert_eq!(
        decode_confirm_v2(&ArenaInputCodec, &[0x10], two, &mut st).unwrap_err(),
        WireError::UnexpectedType(0x10)
    );
}

#[test]
fn reconstruction_is_exact_at_the_half_window_from_any_head() {
    let t = |n| Some(Tick::new(n).unwrap());
    let low = |v: u64| u16::try_from(v % 65_536).unwrap();
    for head in [40_000_u32, 70_000, 1 << 20, u32::MAX - 1] {
        let h = u64::from(head);
        // T − 2¹⁵ is in, T + 2¹⁵ − 1 is in; T + 2¹⁵ wraps to T − 2¹⁵.
        assert_eq!(
            reconstruct_tick(low(h - 32_768), t(head)).unwrap(),
            i64::from(head) - 32_768,
        );
        assert_eq!(
            reconstruct_tick(low(h + 32_767), t(head)).unwrap(),
            i64::from(head) + 32_767,
        );
        assert_eq!(
            reconstruct_tick(low(h + 32_768), t(head)).unwrap(),
            i64::from(head) - 32_768,
        );
        assert_eq!(reconstruct_tick(low(h), t(head)).unwrap(), i64::from(head));
    }
    // Near 0 a value below 0 is FATAL.
    assert_eq!(reconstruct_tick(0, None).unwrap(), 0);
    assert_eq!(reconstruct_tick(32_766, None).unwrap(), 32_766);
    assert_eq!(
        reconstruct_tick(32_767, None).unwrap_err(),
        WireError::TickBelowZero,
        "T = −1: T + 2¹⁵ wraps to below 0"
    );
    assert_eq!(reconstruct_tick(32_767, t(0)).unwrap(), 32_767);
    assert_eq!(
        reconstruct_tick(32_768, t(0)).unwrap_err(),
        WireError::TickBelowZero
    );
}

/// splitmix64.
struct Rng(u64);

impl Rng {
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
}

/// Bytes drawn from a real message, mutated, or wholly random: inputs that reach deep paths.
fn draw(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    match rng.below(3) {
        0 => {
            let n = rng.below(80) as usize;
            (0..n).map(|_| rng.next() as u8).collect()
        }
        1 => {
            let mut m = seeds[rng.below(seeds.len() as u64) as usize].clone();
            for _ in 0..=rng.below(4) {
                if !m.is_empty() {
                    let i = rng.below(m.len() as u64) as usize;
                    m[i] = rng.next() as u8;
                }
            }
            m
        }
        _ => {
            let m = &seeds[rng.below(seeds.len() as u64) as usize];
            m[..rng.below(m.len() as u64 + 1) as usize].to_vec()
        }
    }
}

fn run_of_inputs(rng: &mut Rng) -> Vec<u8> {
    let items = wide_inputs(rng.below(33) as usize);
    let m = InputsV2 {
        start_low: rng.next() as u16,
        confirmed_low: (rng.below(2) == 0).then(|| rng.next() as u16),
        inputs: &items,
        epoch: rng.below(u64::from(EPOCH_LIMIT)) as u32,
        hash: (rng.below(2) == 0).then(|| HashReportV2 {
            low: rng.next() as u16,
            hash: rng.next() as u32,
        }),
    };
    let mut b = vec![0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(&ArenaInputCodec, &mut w, &m).unwrap();
    w.written().unwrap().to_vec()
}

#[test]
fn inputs_only_the_typed_error_escapes_and_accepted_re_encode_byte_for_byte() {
    let mut rng = Rng(0x15);
    let seeds: Vec<Vec<u8>> = (0..16).map(|_| run_of_inputs(&mut rng)).collect();
    let mut st = InputStorage::new(input(0));
    let (mut accepted, mut refused) = (0_u32, 0_u32);
    for _ in 0..100_000 {
        let m = draw(&mut rng, &seeds);
        match decode_inputs_v2(&ArenaInputCodec, &m, &mut st) {
            Ok(d) => {
                accepted += 1;
                let mut b = vec![0_u8; 512];
                let mut w = Writer::new(&mut b);
                encode_inputs_v2(&ArenaInputCodec, &mut w, &d).unwrap();
                assert_eq!(w.written().unwrap(), &m[..], "P.13");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 1_000 && refused > 1_000, "{accepted} {refused}");
}

#[test]
fn a_state_only_the_typed_error_escapes_and_accepted_re_encode_byte_for_byte() {
    let mut rng = Rng(0x16);
    let seeds: Vec<Vec<u8>> = (1..=8)
        .map(|n| {
            let mut h = header(n);
            h.epoch = rng.below(1 << 31) as u32;
            encoded_state(n, &h)
        })
        .collect();
    let mut st = InputStorage::new(input(0));
    let (mut accepted, mut refused) = (0_u32, 0_u32);
    for _ in 0..50_000 {
        let m = draw(&mut rng, &seeds);
        let d = decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, &m, &mut st);
        match d {
            Ok(d) => {
                accepted += 1;
                let mut body = vec![0_u8; ARENA_STATE_MAX_LEN];
                let mut bw = Writer::new(&mut body);
                ArenaStateCodec.encode(&d.state, &mut bw).unwrap();
                let mut b = vec![0_u8; 2048];
                let mut w = Writer::new(&mut b);
                encode_state_v2(
                    &ArenaInputCodec,
                    &mut w,
                    &d.header,
                    d.last_inputs,
                    bw.written().unwrap(),
                )
                .unwrap();
                assert_eq!(w.written().unwrap(), &m[..], "P.13");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 100 && refused > 1_000, "{accepted} {refused}");
}

#[test]
fn a_confirm_only_the_typed_error_escapes_and_accepted_re_encode_byte_for_byte() {
    let mut rng = Rng(0x17);
    let players = PlayerCount::new(3).unwrap();
    let mut seeds = Vec::new();
    for _ in 0..16 {
        let rows = rng.below(10) as usize;
        let mut body_buf = vec![0_u8; 1024];
        let mut body = ConfirmBody::new(&mut body_buf);
        let mut prev: Option<Vec<ArenaInput>> = None;
        for r in 0..rows {
            let row: Vec<ArenaInput> = (0..3).map(|p| input(((r / 2) * p) as u8)).collect();
            body.push_row(&ArenaInputCodec, &row, prev.as_deref())
                .unwrap();
            prev = Some(row);
        }
        let mut b = vec![0_u8; 1200];
        let mut w = Writer::new(&mut b);
        let start = rng.below(1000) as u32;
        let head = Tick::new(start + rows as u32 + rng.below(5) as u32).unwrap();
        encode_confirm(&mut w, Some(head), Some(head), start, &body).unwrap();
        seeds.push(w.written().unwrap().to_vec());
    }
    let mut st = ConfirmStorage::new(input(0));
    let (mut accepted, mut refused) = (0_u32, 0_u32);
    for _ in 0..50_000 {
        let m = draw(&mut rng, &seeds);
        match decode_confirm_v2(&ArenaInputCodec, &m, players, &mut st) {
            Ok(d) => {
                accepted += 1;
                let (h, hd, s) = (d.highest_input_tick, d.head, d.start_tick);
                let all: Vec<Vec<ArenaInput>> = d.rows.iter().map(<[ArenaInput]>::to_vec).collect();
                let mut body_buf = vec![0_u8; 2048];
                let mut body = ConfirmBody::new(&mut body_buf);
                let mut prev: Option<&[ArenaInput]> = None;
                for row in &all {
                    body.push_row(&ArenaInputCodec, row, prev).unwrap();
                    prev = Some(row);
                }
                let mut b = vec![0_u8; 2100];
                let mut w = Writer::new(&mut b);
                encode_confirm(&mut w, h, hd, s, &body).unwrap();
                assert_eq!(w.written().unwrap(), &m[..], "P.13");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 100 && refused > 1_000, "{accepted} {refused}");
}
