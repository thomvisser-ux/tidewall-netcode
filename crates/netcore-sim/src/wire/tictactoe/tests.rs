//! Tictactoe's codecs: every input byte, TS's state bytes, and the seeded property that only the
//! typed error escapes the decoders.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec::Vec;

use netcore_base::rng::Xoshiro128ss;

use super::*;

fn encode(s: &TicTacToeState) -> [u8; 11] {
    let mut out = [0; 11];
    let mut w = Writer::new(&mut out);
    TicTacToeStateCodec.encode(s, &mut w).unwrap();
    assert_eq!(w.len(), 11);
    out
}

#[test]
fn every_input_byte_is_a_cell_no_move_or_out_of_range() {
    for b in 0..=255_u8 {
        let bytes = [b];
        let mut r = Reader::new(&bytes);
        match TicTacToeInputCodec.decode(&mut r) {
            Ok(input) => {
                assert!(b <= NO_MOVE);
                assert_eq!(input.cell.is_none(), b == NO_MOVE);
                let mut out = [0; 1];
                let mut w = Writer::new(&mut out);
                TicTacToeInputCodec.encode(&input, &mut w).unwrap();
                assert_eq!(out, bytes);
            }
            Err(e) => {
                assert!(b > NO_MOVE);
                assert_eq!(e, CodecError::OutOfRange);
                assert_eq!(r.position(), 0);
            }
        }
    }
    let mut r = Reader::new(&[]);
    assert_eq!(
        TicTacToeInputCodec.decode(&mut r),
        Err(CodecError::Truncated)
    );
}

/// TS `serialize`: nine board bytes, the turn, `winner + 1`.
#[test]
fn the_state_bytes_are_ts_serialize() {
    assert_eq!(
        encode(&TicTacToeState::default()),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let mut s = TicTacToeState::default();
    s.board[0] = Mark::X;
    s.board[8] = Mark::O;
    s.turn = Turn::O;
    s.outcome = Outcome::Draw;
    assert_eq!(encode(&s), [1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 3]);
}

/// Each field's first out-of-domain byte is refused, which TS's `deserialize` accepts.
#[test]
fn an_out_of_domain_byte_is_refused_and_leaves_the_reader() {
    for (i, bad) in [(0, 3), (8, 3), (9, 2), (10, 4)] {
        let mut b = [0_u8; 11];
        b[i] = bad;
        let mut r = Reader::new(&b);
        assert_eq!(
            TicTacToeStateCodec.decode(&mut r),
            Err(WireError::Codec(CodecError::OutOfRange)),
            "byte {i}"
        );
        assert_eq!(r.position(), 0);
    }
    let mut r = Reader::new(&[0; 10]);
    assert_eq!(
        TicTacToeStateCodec.decode(&mut r),
        Err(WireError::Codec(CodecError::Truncated))
    );
    assert_eq!(r.position(), 0);
}

/// A seeded property: only the typed error escapes either decoder, a refusal leaves the reader,
/// and an accepted input re-encodes to itself (C14 L3, L4).
#[test]
fn property_only_the_typed_error_escapes() {
    let mut rng = Xoshiro128ss::seed(0x7AC7);
    let (mut acc, mut rej) = (0, 0);
    for _ in 0..50_000 {
        let len = (rng.next() % 16) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| match rng.next() % 3 {
                0 => (rng.next() % 3) as u8,
                1 => (rng.next() % 5) as u8,
                _ => rng.next() as u8,
            })
            .collect();
        let mut r = Reader::new(&bytes);
        match TicTacToeStateCodec.decode(&mut r) {
            Ok(s) => {
                acc += 1;
                assert_eq!(r.position(), 11);
                assert_eq!(encode(&s).as_slice(), &bytes[..11]);
            }
            Err(_) => {
                rej += 1;
                assert_eq!(r.position(), 0);
            }
        }
    }
    assert!(acc > 0 && rej > 0, "the control: both outcomes happen");
}
