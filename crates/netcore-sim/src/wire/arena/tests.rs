//! The arena codecs: every input byte, the state layout, the C14 codec laws L1–L4, and a
//! seeded property run per codec asserting that only its typed error escapes (a panic
//! fails the test), that a refusal leaves the reader unchanged, and that every accepted
//! encoding is canonical.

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

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::fixed::Fx;
use netcore_base::rng::Xoshiro128ss;
use netcore_base::runs::ItemCodec;

use super::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use crate::arena::{Arena, ArenaInput, ArenaPlayer, ArenaState, Axis, bot_input};
use crate::{PlayerCount, Simulation, Slot, StateCodec, Tick, WireError};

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

    /// A byte biased toward the varint and input-field edges.
    fn byte(&mut self) -> u8 {
        const EDGES: [u8; 12] = [
            0x00, 0x01, 0x03, 0x0F, 0x10, 0x1F, 0x20, 0x7F, 0x80, 0x81, 0x8F, 0xFF,
        ];
        if self.below(2) == 0 {
            EDGES[self.below(EDGES.len() as u64) as usize]
        } else {
            self.next() as u8
        }
    }
}

const SEED: u64 = 0x6172_656E_6131_0001;
const CASES: u64 = 100_000;

fn enc_input(i: &ArenaInput) -> Vec<u8> {
    let mut buf = [0_u8; 1];
    let mut w = Writer::new(&mut buf);
    ArenaInputCodec.encode(i, &mut w).unwrap();
    w.written().unwrap().to_vec()
}

fn enc_state(s: &ArenaState) -> Vec<u8> {
    let mut buf = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    ArenaStateCodec.encode(s, &mut w).unwrap();
    w.written().unwrap().to_vec()
}

#[test]
fn every_input_byte_decodes_as_ts_does() {
    let mut accepted = 0;
    for b in 0..=255_u8 {
        let mut r = Reader::new(core::slice::from_ref(&b));
        let got = ArenaInputCodec.decode(&mut r);
        // TS: dx = (b & 3) − 1, dy = ((b >> 2) & 3) − 1, refused when either is 2 or any of
        // bits 5–7 is set.
        let dx = i32::from(b & 3) - 1;
        let dy = i32::from((b >> 2) & 3) - 1;
        if dx > 1 || dy > 1 || b >> 5 != 0 {
            assert_eq!(got, Err(CodecError::OutOfRange), "byte {b:#04x}");
            assert_eq!(r.position(), 0, "a refused byte moved the reader");
            continue;
        }
        accepted += 1;
        let i = got.unwrap();
        assert_eq!((i.dx.get(), i.dy.get(), i.boost), (dx, dy, b & 16 != 0));
        assert_eq!(r.position(), 1);
        // L3: canonical.
        assert_eq!(enc_input(&i), [b]);
    }
    assert_eq!(accepted, 18);
    let mut r = Reader::new(&[]);
    assert_eq!(ArenaInputCodec.decode(&mut r), Err(CodecError::Truncated));
}

#[test]
fn input_codec_laws_l1_and_l2() {
    let axes = [Axis::Neg, Axis::Zero, Axis::Pos];
    let mut all = Vec::new();
    for dx in axes {
        for dy in axes {
            for boost in [false, true] {
                all.push(ArenaInput { dx, dy, boost });
            }
        }
    }
    for a in &all {
        let bytes = enc_input(a);
        let mut r = Reader::new(&bytes);
        assert_eq!(ArenaInputCodec.decode(&mut r).as_ref(), Ok(a));
        assert!(r.is_empty());
        for b in &all {
            assert_eq!(a == b, bytes == enc_input(b));
            assert_eq!(ArenaInputCodec.equals(a, b), a == b);
        }
    }
    // L5's canonical half for the port: neutral and merged inputs encode canonically.
    let sim = Arena::new();
    let n = sim.neutral_input();
    assert_eq!(enc_input(&n), [0b0101]);
    for a in &all {
        for b in &all {
            let m = sim.merge_inputs(a, b);
            assert_eq!((m.dx, m.dy, m.boost), (b.dx, b.dy, a.boost || b.boost));
        }
    }
}

#[test]
fn the_input_encoder_backs_out_on_a_full_buffer() {
    let mut buf: [u8; 0] = [];
    let mut w = Writer::new(&mut buf);
    let r = ArenaInputCodec.encode(&ArenaInput::default(), &mut w);
    assert_eq!(r, Err(CodecError::BufferTooSmall));
    assert_eq!(w.len(), 0);
}

fn sample_state(seed: u32, players: u8, ticks: u32) -> ArenaState {
    let sim = Arena::new();
    let mut s = sim
        .create(seed, PlayerCount::new(players).unwrap())
        .unwrap();
    for t in 0..ticks {
        let tick = Tick::new(t).unwrap();
        let inputs: Vec<ArenaInput> = (0..players)
            .map(|p| bot_input(Slot::new(p).unwrap(), tick))
            .collect();
        sim.step(&mut s, &inputs, tick, &mut crate::Meter::new(u64::MAX))
            .unwrap();
    }
    s
}

#[test]
fn the_state_layout_is_ts_serialize() {
    let s = ArenaState::new(
        Xoshiro128ss {
            s: [1, 0x0203_0405, 0xFFFF_FFFF, 0x8000_0000],
        },
        Fx(-1),
        Fx(0x0001_0000),
        vec![ArenaPlayer {
            x: Fx(2),
            y: Fx(-2),
            vx: Fx(i32::MIN),
            vy: Fx(i32::MAX),
            score: 300,
        }],
    )
    .unwrap();
    let want: Vec<u8> = [
        &[
            1, 0, 0, 0, 5, 4, 3, 2, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0x80,
        ][..],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 1, 0],
        &[1],
        &[
            2, 0, 0, 0, 0xFE, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0x80, 0xFF, 0xFF, 0xFF, 0x7F,
        ],
        &[0xAC, 0x02],
    ]
    .concat();
    assert_eq!(enc_state(&s), want);
    let mut r = Reader::new(&want);
    assert_eq!(ArenaStateCodec.decode(&mut r), Ok(s));
    assert!(r.is_empty());
}

#[test]
fn the_declared_maximum_is_the_largest_encoding() {
    let max = ArenaPlayer {
        x: Fx(i32::MIN),
        y: Fx(i32::MIN),
        vx: Fx(i32::MIN),
        vy: Fx(i32::MIN),
        score: u32::MAX,
    };
    let s = ArenaState::new(Xoshiro128ss { s: [0; 4] }, Fx(0), Fx(0), vec![max; 32]).unwrap();
    assert_eq!(enc_state(&s).len(), ARENA_STATE_MAX_LEN);
    assert_eq!(ArenaStateCodec.max_len(), 697);
    assert_eq!(
        ArenaState::new(Xoshiro128ss { s: [0; 4] }, Fx(0), Fx(0), vec![max; 33]),
        Err(crate::SimError::PlayerCount)
    );
}

#[test]
fn state_rejects_name_their_class_and_leave_the_reader() {
    let good = enc_state(&sample_state(7, 2, 40));
    let cases: Vec<(Vec<u8>, WireError)> = vec![
        (
            good[..good.len() - 1].to_vec(),
            CodecError::Truncated.into(),
        ),
        (good[..10].to_vec(), CodecError::Truncated.into()),
        (Vec::new(), CodecError::Truncated.into()),
        // count 33
        (
            [&good[..24], &[33]].concat(),
            CodecError::OverMaximum.into(),
        ),
        // count 0x80 0x00, non-canonical
        (
            [&good[..24], &[0x80, 0x00]].concat(),
            CodecError::NonCanonicalVarint.into(),
        ),
        // a 6-byte score
        (
            [
                &good[..24],
                &[1],
                &[0; 16],
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
            ]
            .concat(),
            WireError::Codec(varint_error(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00])),
        ),
    ];
    for (bytes, want) in cases {
        let mut r = Reader::new(&bytes);
        assert_eq!(ArenaStateCodec.decode(&mut r), Err(want), "{bytes:02x?}");
        assert_eq!(r.position(), 0);
    }
    // Zero players decodes, as TS's varUMax(32) accepts it; trailing bytes are the caller's.
    let zero = [&good[..24], &[0], &[9, 9]].concat();
    let mut r = Reader::new(&zero);
    let s = ArenaStateCodec.decode(&mut r).unwrap();
    assert!(s.players().is_empty());
    assert_eq!(r.position(), 25);
}

fn varint_error(b: &[u8]) -> CodecError {
    netcore_base::codec::decode_var_u32(b).unwrap_err()
}

#[test]
fn state_codec_laws_l1_l2_over_sim_states() {
    let mut states = Vec::new();
    for (seed, players) in [(0, 1), (1, 2), (0xFFFF_FFFF, 8), (12_345, 32)] {
        for ticks in [0, 1, 50, 400] {
            states.push(sample_state(seed, players, ticks));
        }
    }
    for a in &states {
        let bytes = enc_state(a);
        assert!(bytes.len() <= ArenaStateCodec.max_len());
        let mut r = Reader::new(&bytes);
        assert_eq!(ArenaStateCodec.decode(&mut r).as_ref(), Ok(a));
        assert!(r.is_empty());
        for b in &states {
            assert_eq!(a == b, bytes == enc_state(b));
        }
    }
}

#[test]
fn the_state_encoder_backs_out_on_a_full_buffer() {
    let s = sample_state(3, 4, 10);
    let full = enc_state(&s);
    for cap in 0..full.len() {
        let mut buf = vec![0xAA_u8; cap];
        let mut w = Writer::new(&mut buf);
        w.write_u8(0x55).ok();
        let before = w.len();
        assert_eq!(
            ArenaStateCodec.encode(&s, &mut w),
            Err(CodecError::BufferTooSmall)
        );
        assert_eq!(w.len(), before, "a failed encode left bytes behind");
    }
}

/// Encodings of valid states, which the property run mutates.
fn state_pool(g: &mut SplitMix64) -> Vec<Vec<u8>> {
    (0..64)
        .map(|_| {
            let players = (g.below(32) + 1) as u8;
            enc_state(&sample_state(g.next() as u32, players, g.below(64) as u32))
        })
        .collect()
}

/// Bytes that are mostly one valid state, mutated: the edge the decoder must hold.
fn mutated_state(g: &mut SplitMix64, pool: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = pool[g.below(pool.len() as u64) as usize].clone();
    match g.below(5) {
        0 => bytes.truncate(g.below(bytes.len() as u64 + 1) as usize),
        1 => {
            for _ in 0..=g.below(4) {
                let at = g.below(bytes.len() as u64) as usize;
                bytes[at] = g.byte();
            }
        }
        2 => bytes[24] = g.byte(),
        3 => {
            for _ in 0..g.below(8) {
                bytes.push(g.byte());
            }
        }
        _ => {
            let at = g.below(bytes.len() as u64) as usize;
            bytes.insert(at, g.byte());
        }
    }
    bytes
}

/// A complete state of `n` players' records behind a count of `n`, which the decoder must
/// refuse as over the maximum when `n` is above 32: each record is a full one, so only the
/// cap stands between it and a read past `max_len()` (review D).
fn counted_state(g: &mut SplitMix64, n: u8) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..24).map(|_| g.byte()).collect();
    bytes.push(n);
    for _ in 0..n {
        bytes.extend((0..16).map(|_| g.byte()));
        // A five-byte score, the longest: 32 such records are exactly max_len().
        bytes.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
    }
    bytes
}

#[test]
fn a_count_of_33_full_records_is_over_the_maximum() {
    let mut g = SplitMix64(SEED ^ 2);
    let bytes = counted_state(&mut g, 33);
    assert!(bytes.len() > ARENA_STATE_MAX_LEN);
    let mut r = Reader::new(&bytes);
    assert_eq!(
        ArenaStateCodec.decode(&mut r),
        Err(CodecError::OverMaximum.into())
    );
    assert_eq!(r.position(), 0);
    let ok = counted_state(&mut g, 32);
    let mut r = Reader::new(&ok);
    assert_eq!(
        ArenaStateCodec.decode(&mut r).map(|s| s.players().len()),
        Ok(32)
    );
    assert_eq!(r.position(), ARENA_STATE_MAX_LEN);
}

#[test]
fn property_only_the_typed_error_escapes_the_state_decoder() {
    let mut g = SplitMix64(SEED);
    let pool = state_pool(&mut g);
    let (mut ok, mut err, mut over) = (0_u64, 0_u64, 0_u64);
    for case in 0..CASES {
        let bytes = match case % 4 {
            0 | 2 => mutated_state(&mut g, &pool),
            // Full records behind a count from 30 to 40, so a cap above 32 would let a decode
            // run past max_len, which the Ok arm asserts against (review D).
            1 => {
                let n = 30 + g.below(11) as u8;
                counted_state(&mut g, n)
            }
            _ => {
                let n = g.below(ARENA_STATE_MAX_LEN as u64 + 64) as usize;
                (0..n).map(|_| g.byte()).collect()
            }
        };
        let mut r = Reader::new(&bytes);
        match ArenaStateCodec.decode(&mut r) {
            Ok(s) => {
                ok += 1;
                let used = r.position();
                assert!(
                    used <= ArenaStateCodec.max_len(),
                    "read past max_len: {used}"
                );
                // L3: every accepted input is canonical.
                assert_eq!(enc_state(&s), bytes[..used], "non-canonical accept");
            }
            Err(e) => {
                err += 1;
                over += u64::from(e == WireError::Codec(CodecError::OverMaximum));
                assert_eq!(r.position(), 0, "a refusal moved the reader: {e:?}");
                assert!(matches!(e, WireError::Codec(_)), "{e:?}");
            }
        }
    }
    // Every arm ran: the run decoded something, refused something, and met the cap.
    assert!(ok > CASES / 20 && err > CASES / 20, "ok={ok} err={err}");
    assert!(over > CASES / 20, "over={over}");
}

#[test]
fn property_only_the_typed_error_escapes_the_input_decoder() {
    let mut g = SplitMix64(SEED ^ 1);
    let (mut ok, mut err) = (0_u64, 0_u64);
    for _ in 0..CASES {
        let n = g.below(4) as usize;
        let bytes: Vec<u8> = (0..n).map(|_| g.byte()).collect();
        let mut r = Reader::new(&bytes);
        match ArenaInputCodec.decode(&mut r) {
            Ok(i) => {
                ok += 1;
                assert_eq!(r.position(), 1);
                assert_eq!(enc_input(&i), bytes[..1]);
            }
            Err(e) => {
                err += 1;
                assert!(matches!(e, CodecError::Truncated | CodecError::OutOfRange));
                assert_eq!(r.position(), 0);
            }
        }
    }
    assert!(ok > CASES / 20 && err > CASES / 20, "ok={ok} err={err}");
}

/// The minimum is exactly the largest record, the header: L7's bound is only as good as it.
#[test]
fn the_minimum_slice_is_the_largest_record() {
    use core::num::NonZeroU32;

    use crate::wire::{Progress, SliceCursor, SliceError};

    let min = ArenaStateCodec.min_slice_bytes().unwrap();
    assert_eq!(min.get(), 25);
    assert_eq!(super::ARENA_HEADER_LEN, 25);
    let sim = Arena::new();
    let s = sim.create(3, PlayerCount::new(32).unwrap()).unwrap();
    let mut buf = [0_u8; 25];
    let mut cursor = SliceCursor::default();
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        ArenaStateCodec.encode_from(&s, 1, &mut cursor, &mut w, min),
        Ok(Progress::More)
    );
    assert_eq!(w.len(), 25, "a slice at the minimum holds the header");
    // The same generation with a state of fewer players: the cursor is past its records.
    let small = sim.create(3, PlayerCount::new(1).unwrap()).unwrap();
    let mut c = SliceCursor::default();
    let mut big = [0_u8; 256];
    let mut w = Writer::new(&mut big);
    let m = NonZeroU32::new(100).unwrap();
    assert_eq!(
        ArenaStateCodec.encode_from(&s, 1, &mut c, &mut w, m),
        Ok(Progress::More)
    );
    let mut w = Writer::new(&mut big);
    assert_eq!(
        ArenaStateCodec.encode_from(&small, 1, &mut c, &mut w, m),
        Err(SliceError::CursorMismatch)
    );
    assert_eq!(w.len(), 0);
}
