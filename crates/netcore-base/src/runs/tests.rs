//! Tests for change-mask runs and rows: canonical encodings, the C8 `runs-` rejects (a)–(d)
//! and the accepted case (e), codec failures, atomicity, and a seeded property run
//! asserting that only `RunsError` escapes the decoders and that they agree with an
//! independent model of PROTOCOL §Lockstep's mask rules.

// Test code: a failing unwrap, an index or an overflow here is a test failure, which is
// the point; the crate's no-panic lints guard the shipped code above.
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

use super::*;
use crate::codec::{decode_var_u32, encode_var_i32, encode_var_u32};

const C: VarI32Codec = VarI32Codec;

fn enc_run(items: &[i32]) -> Vec<u8> {
    let mut buf = [0u8; 1 + 5 * 33];
    let mut w = Writer::new(&mut buf);
    encode_run(&C, &mut w, items).unwrap();
    w.written().unwrap().to_vec()
}

fn enc_row(row: &[i32], prev: Option<&[i32]>) -> Vec<u8> {
    let mut buf = [0u8; 1 + 5 * 33];
    let mut w = Writer::new(&mut buf);
    encode_row(&C, &mut w, row, prev).unwrap();
    w.written().unwrap().to_vec()
}

/// Decodes a run of `count` items: the items and the bytes consumed.
fn dec_run(bytes: &[u8], count: usize) -> Result<(Vec<i32>, usize), RunsError> {
    let mut out = vec![i32::MIN; count];
    let mut r = Reader::new(bytes);
    decode_run(&C, &mut r, &mut out).map(|()| (out, r.position()))
}

fn dec_row(
    bytes: &[u8],
    count: usize,
    prev: Option<&[i32]>,
) -> Result<(Vec<i32>, usize), RunsError> {
    let mut out = vec![i32::MIN; count];
    let mut r = Reader::new(bytes);
    decode_row(&C, &mut r, &mut out, prev).map(|()| (out, r.position()))
}

/// varU mask, then each varI item: bytes built by hand from the codec's free functions.
fn raw(mask: u32, items: &[i32]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 5];
    let n = encode_var_u32(mask, &mut b).unwrap();
    out.extend_from_slice(&b[..n]);
    for &v in items {
        let n = encode_var_i32(v, &mut b).unwrap();
        out.extend_from_slice(&b[..n]);
    }
    out
}

#[test]
fn canonical_encodings() {
    // A run: bit 0 always, then a bit per change. varI(5) = 10, varI(7) = 14.
    assert_eq!(enc_run(&[5, 5, 7]), [0x05, 0x0A, 0x0E]);
    assert_eq!(enc_run(&[]), [0x00]);
    assert_eq!(enc_run(&[0]), [0x01, 0x00]);
    assert_eq!(enc_run(&[-1; 32]), [0x01, 0x01]);
    // A first row has every bit set; a later row a bit per changed player.
    assert_eq!(enc_row(&[5, 5], None), [0x03, 0x0A, 0x0A]);
    assert_eq!(enc_row(&[5, 6], Some(&[5, 5])), [0x02, 0x0C]);
    assert_eq!(enc_row(&[], None), [0x00]);
    assert_eq!(enc_row(&[1; 32], None)[..5], [0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
}

#[test]
fn round_trips() {
    assert_eq!(dec_run(&[0x05, 0x0A, 0x0E], 3), Ok((vec![5, 5, 7], 3)));
    assert_eq!(dec_run(&[0x00], 0), Ok((vec![], 1)));
    assert_eq!(
        dec_row(&[0x02, 0x0C], 2, Some(&[5, 5])),
        Ok((vec![5, 6], 2))
    );
    assert_eq!(dec_row(&[0x00], 0, None), Ok((vec![], 1)));
    assert_eq!(
        dec_row(&[0x00, 0x99], 2, Some(&[3, 4])),
        Ok((vec![3, 4], 1))
    );
}

/// C8 `runs-a`: a mask bit at or above the count, in runs and rows.
#[test]
fn reject_a_bit_at_or_above_count() {
    assert_eq!(
        dec_run(&raw(0b1001, &[1, 2]), 3),
        Err(RunsError::MaskBitAboveCount)
    );
    assert_eq!(
        dec_run(&raw(0b111, &[1, 2, 3]), 2),
        Err(RunsError::MaskBitAboveCount)
    );
    assert_eq!(
        dec_run(&raw(1 << 31 | 1, &[1, 2]), 31),
        Err(RunsError::MaskBitAboveCount)
    );
    assert_eq!(
        dec_row(&raw(0b100, &[1]), 2, Some(&[0, 0])),
        Err(RunsError::MaskBitAboveCount)
    );
    assert_eq!(
        dec_row(&raw(0b111, &[1, 2, 3]), 2, None),
        Err(RunsError::MaskBitAboveCount)
    );
    assert_eq!(
        dec_row(&raw(1, &[1]), 0, None),
        Err(RunsError::MaskBitAboveCount)
    );
    // At 32 items every mask bit is below the count.
    let items: Vec<i32> = (0..32).collect();
    assert_eq!(
        dec_run(&raw(u32::MAX, &items), 32).map(|r| r.0),
        Ok(items.clone())
    );
    assert_eq!(
        dec_row(&raw(u32::MAX, &items), 32, None).map(|r| r.0),
        Ok(items)
    );
}

/// C8 `runs-b`: an empty run with a non-zero mask.
#[test]
fn reject_b_empty_run_with_mask() {
    assert_eq!(dec_run(&raw(1, &[1]), 0), Err(RunsError::EmptyRunWithMask));
    assert_eq!(
        dec_run(&raw(u32::MAX, &[]), 0),
        Err(RunsError::EmptyRunWithMask)
    );
}

/// C8 `runs-c`: a non-empty run without bit 0.
#[test]
fn reject_c_missing_first_bit() {
    assert_eq!(dec_run(&raw(0, &[]), 1), Err(RunsError::MissingFirstBit));
    assert_eq!(
        dec_run(&raw(0b10, &[7]), 2),
        Err(RunsError::MissingFirstBit)
    );
}

/// C8 `runs-d`: a first row whose mask is not full.
#[test]
fn reject_d_first_row_not_full() {
    assert_eq!(
        dec_row(&raw(0b011, &[1, 2]), 3, None),
        Err(RunsError::FirstRowNotFull)
    );
    assert_eq!(
        dec_row(&raw(0, &[]), 1, None),
        Err(RunsError::FirstRowNotFull)
    );
    // The same mask is fine against a previous row.
    assert_eq!(
        dec_row(&raw(0b011, &[1, 2]), 3, Some(&[9, 9, 9])),
        Ok((vec![1, 2, 9], 3))
    );
}

/// C8 `runs-e`: a set bit on an unchanged item is accepted, and a canonical re-encoding
/// clears it (PROTOCOL §Lockstep, E9).
#[test]
fn accept_e_set_bit_on_unchanged_item() {
    let bytes = raw(0b11, &[5, 5]);
    let (items, consumed) = dec_run(&bytes, 2).unwrap();
    assert_eq!((items.as_slice(), consumed), (&[5, 5][..], 3));
    assert_eq!(enc_run(&items), raw(0b01, &[5]));

    let prev = [1, 2];
    let bytes = raw(0b11, &[1, 3]);
    let (items, consumed) = dec_row(&bytes, 2, Some(&prev)).unwrap();
    assert_eq!((items.as_slice(), consumed), (&[1, 3][..], 3));
    assert_eq!(enc_row(&items, Some(&prev)), raw(0b10, &[3]));
}

#[test]
fn caller_errors() {
    let mut out = [0i32; 33];
    let mut r = Reader::new(&[0x00]);
    assert_eq!(
        decode_run(&C, &mut r, &mut out),
        Err(RunsError::TooManyItems)
    );
    assert_eq!(
        decode_row(&C, &mut r, &mut out, None),
        Err(RunsError::TooManyItems)
    );
    assert_eq!(r.position(), 0);
    let mut out = [0i32; 2];
    assert_eq!(
        decode_row(&C, &mut r, &mut out, Some(&[1])),
        Err(RunsError::PrevLengthMismatch)
    );
    assert_eq!(r.position(), 0);

    let mut buf = [0u8; 200];
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        encode_run(&C, &mut w, &[0; 33]),
        Err(RunsError::TooManyItems)
    );
    assert_eq!(
        encode_row(&C, &mut w, &[0; 33], None),
        Err(RunsError::TooManyItems)
    );
    assert_eq!(
        encode_row(&C, &mut w, &[0; 2], Some(&[0; 3])),
        Err(RunsError::PrevLengthMismatch)
    );
    assert!(w.is_empty());
}

#[test]
fn codec_errors_restore_the_reader() {
    // A truncated mask, a truncated item, a non-canonical mask.
    for (bytes, count, want) in [
        (&[0x80][..], 1, CodecError::Truncated),
        (&[0x01][..], 1, CodecError::Truncated),
        (&[0x03, 0x02][..], 2, CodecError::Truncated),
        (&[0x81, 0x00, 0x02][..], 1, CodecError::NonCanonicalVarint),
        (
            &[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F][..],
            1,
            CodecError::OutOfRange,
        ),
    ] {
        let mut out = vec![0; count];
        let mut r = Reader::new(bytes);
        assert_eq!(
            decode_run(&C, &mut r, &mut out),
            Err(RunsError::Codec(want)),
            "{bytes:?}"
        );
        assert_eq!(r.position(), 0);
        let mut r = Reader::new(bytes);
        assert_eq!(
            decode_row(&C, &mut r, &mut out, None),
            Err(RunsError::Codec(want))
        );
        assert_eq!(r.position(), 0);
    }
    // A reader part-way through its input is restored to that point, not to 0.
    let bytes = [0x07, 0x03, 0x02];
    let mut r = Reader::new(&bytes);
    r.read_u8().unwrap();
    let mut out = [0; 2];
    assert!(decode_run(&C, &mut r, &mut out).is_err());
    assert_eq!(r.position(), 1);
}

#[test]
fn a_short_writer_writes_nothing() {
    let items = [1, 300, 70_000];
    let full = enc_run(&items);
    for cap in 0..full.len() {
        let mut buf = vec![0xAA; cap];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            encode_run(&C, &mut w, &items),
            Err(RunsError::Codec(CodecError::BufferTooSmall))
        );
        assert!(w.is_empty());
        assert_eq!(
            encode_row(&C, &mut w, &items, None),
            Err(RunsError::Codec(CodecError::BufferTooSmall))
        );
        assert!(w.is_empty());
    }
    // A writer with earlier content keeps it.
    let mut buf = [0u8; 4];
    let mut w = Writer::new(&mut buf);
    w.write_u8(9).unwrap();
    assert!(encode_run(&C, &mut w, &items).is_err());
    assert_eq!(w.written().unwrap(), [9]);
}

#[test]
fn error_codes() {
    let all = [
        (RunsError::Codec(CodecError::Truncated), 0x0300),
        (RunsError::TooManyItems, 0x0301),
        (RunsError::MaskBitAboveCount, 0x0302),
        (RunsError::EmptyRunWithMask, 0x0303),
        (RunsError::MissingFirstBit, 0x0304),
        (RunsError::FirstRowNotFull, 0x0305),
        (RunsError::PrevLengthMismatch, 0x0306),
    ];
    for (e, code) in all {
        assert_eq!(e.code(), code);
    }
}

// ---- The seeded property run. ----

/// splitmix64: a seeded, dependency-free generator for the property runs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn item(&mut self) -> i32 {
        match self.below(3) {
            0 => self.below(4) as i32 - 2,
            1 => self.next_u64() as i32 >> self.below(32),
            _ => self.next_u64() as i32,
        }
    }

    /// A mask near the interesting shapes: low bits of the count, plus noise.
    fn mask(&mut self, count: usize) -> u32 {
        let low = if count >= 32 {
            u32::MAX
        } else {
            (1u32 << count) - 1
        };
        match self.below(4) {
            0 => low,
            1 => self.next_u64() as u32 & low,
            2 => (self.next_u64() as u32 & low) | 1,
            _ => self.next_u64() as u32,
        }
    }
}

/// PROTOCOL §Lockstep, written independently over a byte slice: `None` is a reject, and
/// `Some` the items and bytes consumed.
fn model(bytes: &[u8], count: usize, row: bool, prev: Option<&[i32]>) -> Option<(Vec<i32>, usize)> {
    let (mask, mut at) = decode_var_u32(bytes).ok()?;
    let mask = u64::from(mask);
    if mask >> count != 0 {
        return None;
    }
    if row {
        if prev.is_none() && mask != (1u64 << count) - 1 {
            return None;
        }
    } else if count > 0 && mask & 1 == 0 {
        return None;
    }
    let mut items = Vec::new();
    for i in 0..count {
        if mask >> i & 1 == 1 {
            let (z, n) = decode_var_u32(&bytes[at..]).ok()?;
            items.push(((z >> 1) as i32) ^ -((z & 1) as i32));
            at += n;
        } else if row {
            items.push(prev?[i]);
        } else {
            items.push(items[i - 1]);
        }
    }
    Some((items, at))
}

#[test]
fn property_only_runs_errors_escape_and_the_model_agrees() {
    let mut rng = SplitMix64(0x5750_0003);
    let (mut accepted, mut rejected) = (0u32, 0u32);
    for _ in 0..200_000 {
        let count = rng.below(34) as usize;
        let row = rng.below(2) == 0;
        let prev: Option<Vec<i32>> = if row && rng.below(2) == 0 {
            Some((0..count.min(32)).map(|_| rng.item()).collect())
        } else {
            None
        };
        // Bytes: a plausible encoding, a corrupted one, or noise.
        let mut bytes = match rng.below(3) {
            0 => {
                let n = rng.below(40) as usize;
                (0..n).map(|_| rng.next_u64() as u8).collect()
            }
            _ => {
                let items: Vec<i32> = (0..count.min(32)).map(|_| rng.item()).collect();
                raw(rng.mask(count), &items)
            }
        };
        if !bytes.is_empty() && rng.below(4) == 0 {
            let i = rng.below(bytes.len() as u64) as usize;
            bytes[i] ^= 1 << rng.below(8);
        }
        if !bytes.is_empty() && rng.below(6) == 0 {
            bytes.truncate(rng.below(bytes.len() as u64) as usize);
        }
        bytes.extend((0..rng.below(3)).map(|_| rng.next_u64() as u8));

        let mut out = vec![0x5A5A_5A5A; count];
        let mut r = Reader::new(&bytes);
        let result = if row {
            decode_row(&C, &mut r, &mut out, prev.as_deref())
        } else {
            decode_run(&C, &mut r, &mut out)
        };
        if count > MAX_ITEMS {
            assert_eq!(result, Err(RunsError::TooManyItems));
            assert_eq!(r.position(), 0);
            continue;
        }
        let want = model(&bytes, count, row, prev.as_deref());
        match result {
            Ok(()) => {
                accepted += 1;
                let (items, consumed) = want.expect("the model rejects what the decoder accepts");
                assert_eq!(out, items);
                assert_eq!(r.position(), consumed);
                // The canonical re-encoding decodes to the same items, and is no longer.
                let canon = if row {
                    enc_row(&out, prev.as_deref())
                } else {
                    enc_run(&out)
                };
                assert!(canon.len() <= consumed);
                let again = if row {
                    dec_row(&canon, count, prev.as_deref())
                } else {
                    dec_run(&canon, count)
                };
                assert_eq!(again, Ok((out.clone(), canon.len())));
            }
            Err(e) => {
                rejected += 1;
                assert!(
                    want.is_none(),
                    "the decoder rejects ({e}) what the model accepts"
                );
                assert_eq!(r.position(), 0);
                assert!((0x0300..=0x0306).contains(&e.code()));
            }
        }
    }
    // Both outcomes are well exercised, so neither assertion above held vacuously.
    assert!(accepted > 20_000, "accepted {accepted}");
    assert!(rejected > 20_000, "rejected {rejected}");
}
