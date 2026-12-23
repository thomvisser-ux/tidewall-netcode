//! Unit and property tests for the codec: every reject class and edge of PROTOCOL
//! §Primitive encodings, a round trip, an independent model of the varint rules, and a
//! seeded property run asserting that only `CodecError` escapes and that a failed read or
//! write changes nothing.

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

use std::vec::Vec;

use super::*;

/// The varint boundaries: each length's lowest and highest value.
const BOUNDARIES: [(u32, &[u8]); 10] = [
    (0, &[0x00]),
    (0x7F, &[0x7F]),
    (0x80, &[0x80, 0x01]),
    (0x3FFF, &[0xFF, 0x7F]),
    (0x4000, &[0x80, 0x80, 0x01]),
    (0x1F_FFFF, &[0xFF, 0xFF, 0x7F]),
    (0x20_0000, &[0x80, 0x80, 0x80, 0x01]),
    (0x0FFF_FFFF, &[0xFF, 0xFF, 0xFF, 0x7F]),
    (0x1000_0000, &[0x80, 0x80, 0x80, 0x80, 0x01]),
    (u32::MAX, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
];

fn enc(v: u32) -> Vec<u8> {
    let mut out = [0u8; VAR_U32_MAX_LEN];
    let n = encode_var_u32(v, &mut out).unwrap();
    out[..n].to_vec()
}

/// The varint rules as PROTOCOL states them, written independently of the decoder: LEB128
/// in u64, at most 5 bytes, a non-zero final byte when longer than one, a value ≤ 2³² − 1.
fn model_var_u32(input: &[u8]) -> Result<(u32, usize), CodecError> {
    let mut v: u64 = 0;
    for (i, &b) in input.iter().enumerate() {
        if i == 4 && b & 0x80 != 0 {
            return Err(CodecError::NonCanonicalVarint);
        }
        v |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            if i > 0 && b == 0 {
                return Err(CodecError::NonCanonicalVarint);
            }
            return u32::try_from(v)
                .map(|v| (v, i + 1))
                .map_err(|_| CodecError::OutOfRange);
        }
    }
    Err(CodecError::Truncated)
}

/// A port of the TS reference's `ByteReader.varU` (ts/src/core/bytes.ts), verdict and value
/// only, so the Rust decoder's accept/reject agrees with the oracle's.
fn ts_var_u(input: &[u8]) -> Option<(u32, usize)> {
    let mut result: u64 = 0;
    let mut scale: u64 = 1;
    for i in 0..5 {
        let b = *input.get(i)?;
        if i == 4 && b > 0x0F {
            return None;
        }
        result += u64::from(b & 0x7F) * scale;
        if b & 0x80 == 0 {
            if i > 0 && b == 0 {
                return None;
            }
            return Some((u32::try_from(result).unwrap(), i + 1));
        }
        scale *= 128;
    }
    None
}

fn check_against_models(input: &[u8]) {
    let got = decode_var_u32(input);
    assert_eq!(got, model_var_u32(input), "model, input {input:02x?}");
    assert_eq!(got.ok(), ts_var_u(input), "TS port, input {input:02x?}");
    if let Ok((v, n)) = got {
        assert_eq!(enc(v), input[..n], "accepted input is not encode(v)");
    }
}

// ---- varU ----

#[test]
fn var_u32_boundaries_encode_and_decode() {
    for (v, bytes) in BOUNDARIES {
        assert_eq!(enc(v), bytes, "encode {v:#x}");
        assert_eq!(var_u32_len(v), bytes.len());
        assert_eq!(decode_var_u32(bytes), Ok((v, bytes.len())), "decode {v:#x}");
    }
}

#[test]
fn var_u32_decode_ignores_bytes_after_the_value() {
    assert_eq!(decode_var_u32(&[0x05, 0xFF, 0xFF]), Ok((5, 1)));
    assert_eq!(
        decode_var_u32(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x80]),
        Ok((u32::MAX, 5))
    );
}

#[test]
fn var_u32_truncated_at_every_position() {
    assert_eq!(decode_var_u32(&[]), Err(CodecError::Truncated));
    for (v, bytes) in BOUNDARIES {
        for cut in 0..bytes.len() {
            assert_eq!(
                decode_var_u32(&bytes[..cut]),
                Err(CodecError::Truncated),
                "{v:#x} cut at {cut}"
            );
            let mut r = Reader::new(&bytes[..cut]);
            assert_eq!(r.read_var_u32(), Err(CodecError::Truncated));
            assert_eq!(r.position(), 0, "a failed read moved the reader");
        }
    }
}

#[test]
fn var_u32_non_canonical_forms() {
    let cases: [&[u8]; 8] = [
        &[0x80, 0x00],
        &[0x81, 0x00],
        &[0xFF, 0x80, 0x00],
        &[0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x80, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x00],
        // A 5th byte with its continuation bit: six bytes or more.
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
    ];
    for input in cases {
        assert_eq!(
            decode_var_u32(input),
            Err(CodecError::NonCanonicalVarint),
            "{input:02x?}"
        );
    }
    for fifth in 0x80..=0xFF_u8 {
        assert_eq!(
            decode_var_u32(&[0xFF, 0xFF, 0xFF, 0xFF, fifth]),
            Err(CodecError::NonCanonicalVarint),
            "5th byte {fifth:#x}"
        );
    }
}

#[test]
fn var_u32_out_of_range_5th_byte() {
    for fifth in 0x10..=0x7F_u8 {
        assert_eq!(
            decode_var_u32(&[0x80, 0x80, 0x80, 0x80, fifth]),
            Err(CodecError::OutOfRange),
            "5th byte {fifth:#x}"
        );
    }
    // 2³² exactly.
    assert_eq!(
        decode_var_u32(&[0x80, 0x80, 0x80, 0x80, 0x10]),
        Err(CodecError::OutOfRange)
    );
    // The highest accepted 5th byte.
    assert_eq!(
        decode_var_u32(&[0x80, 0x80, 0x80, 0x80, 0x0F]),
        Ok((0xF000_0000, 5))
    );
}

#[test]
fn var_u32_encode_buffer_too_small_writes_nothing() {
    for (v, bytes) in BOUNDARIES {
        for size in 0..bytes.len() {
            let mut out = [0xAAu8; VAR_U32_MAX_LEN];
            assert_eq!(
                encode_var_u32(v, &mut out[..size]),
                Err(CodecError::BufferTooSmall)
            );
            assert_eq!(out, [0xAA; VAR_U32_MAX_LEN], "a failed encode wrote");
        }
    }
}

#[test]
fn var_u32_round_trip_strided() {
    // Every boundary ±1, then a stride through the whole range.
    let mut values: Vec<u32> = Vec::new();
    for (v, _) in BOUNDARIES {
        values.extend([v.wrapping_sub(1), v, v.wrapping_add(1)]);
    }
    values.extend((0..=u32::MAX).step_by(65_521));
    for v in values {
        let bytes = enc(v);
        assert_eq!(bytes.len(), var_u32_len(v));
        assert_eq!(decode_var_u32(&bytes), Ok((v, bytes.len())), "{v:#x}");
    }
}

#[test]
fn var_u32_matches_models_on_every_input_up_to_two_bytes() {
    check_against_models(&[]);
    for a in 0..=255u8 {
        check_against_models(&[a]);
        for b in 0..=255u8 {
            check_against_models(&[a, b]);
        }
    }
}

#[test]
fn var_u32_matches_models_on_edge_alphabet_up_to_six_bytes() {
    // The bytes on either side of each rule: zero, the 5th-byte limit, the continuation bit.
    const ALPHABET: [u8; 10] = [0x00, 0x01, 0x0F, 0x10, 0x7F, 0x80, 0x81, 0x8F, 0x90, 0xFF];
    let mut input = Vec::with_capacity(6);
    fn walk(input: &mut Vec<u8>, depth: usize) {
        check_against_models(input);
        if depth == 0 {
            return;
        }
        for b in ALPHABET {
            input.push(b);
            walk(input, depth - 1);
            input.pop();
        }
    }
    walk(&mut input, 6);
}

// ---- zig-zag and varI ----

#[test]
fn zigzag_known_values() {
    let cases: [(i32, u32); 8] = [
        (0, 0),
        (-1, 1),
        (1, 2),
        (-2, 3),
        (2, 4),
        (i32::MAX, 0xFFFF_FFFE),
        (i32::MIN, 0xFFFF_FFFF),
        (-64, 127),
    ];
    for (v, z) in cases {
        assert_eq!(zigzag_encode(v), z, "{v}");
        assert_eq!(zigzag_decode(z), v, "{z:#x}");
    }
}

#[test]
fn zigzag_matches_the_arithmetic_definition() {
    let model = |v: i32| -> u32 {
        let v = i64::from(v);
        u32::try_from(if v >= 0 { 2 * v } else { -2 * v - 1 }).unwrap()
    };
    let mut v = i32::MIN;
    loop {
        assert_eq!(zigzag_encode(v), model(v), "{v}");
        assert_eq!(zigzag_decode(zigzag_encode(v)), v);
        match v.checked_add(65_519) {
            Some(n) => v = n,
            None => break,
        }
    }
    for v in [i32::MAX, i32::MAX - 1, i32::MIN + 1, -1, 0, 1] {
        assert_eq!(zigzag_encode(v), model(v), "{v}");
    }
}

#[test]
fn var_i32_round_trip_and_rejects() {
    for v in [0, -1, 1, -64, 63, 64, -65, i32::MAX, i32::MIN] {
        let mut out = [0u8; VAR_U32_MAX_LEN];
        let n = encode_var_i32(v, &mut out).unwrap();
        assert_eq!(decode_var_i32(&out[..n]), Ok((v, n)), "{v}");
        let mut r = Reader::new(&out[..n]);
        assert_eq!(r.read_var_i32(), Ok(v));
        assert_eq!(r.finish(), Ok(()));
    }
    assert_eq!(
        decode_var_i32(&[0x80, 0x00]),
        Err(CodecError::NonCanonicalVarint)
    );
    assert_eq!(decode_var_i32(&[0x80]), Err(CodecError::Truncated));
    assert_eq!(
        decode_var_i32(&[0xFF, 0xFF, 0xFF, 0xFF, 0x1F]),
        Err(CodecError::OutOfRange)
    );
    assert_eq!(
        encode_var_i32(i32::MIN, &mut [0u8; 4]),
        Err(CodecError::BufferTooSmall)
    );
}

// ---- fixed-width primitives ----

#[test]
fn fixed_width_reads_are_little_endian() {
    let input = [
        0x01, // u8
        0x02, 0x03, // u16
        0x04, 0x05, 0x06, 0x07, // u32
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, // u64
        0xFE, 0xFF, 0xFF, 0xFF, // i32 −2
    ];
    let mut r = Reader::new(&input);
    assert_eq!(r.read_u8(), Ok(0x01));
    assert_eq!(r.read_u16(), Ok(0x0302));
    assert_eq!(r.read_u32(), Ok(0x0706_0504));
    assert_eq!(r.read_u64(), Ok(0x0F0E_0D0C_0B0A_0908));
    assert_eq!(r.read_i32(), Ok(-2));
    assert_eq!(r.position(), input.len());
    assert!(r.is_empty());
    assert_eq!(r.finish(), Ok(()));
}

#[test]
fn u64_decodes_its_full_range() {
    // Counters must be < 2⁵³, but that is the wire layer's judgement, not the primitive's.
    for v in [0, (1u64 << 53) - 1, 1u64 << 53, u64::MAX] {
        let bytes = v.to_le_bytes();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.read_u64(), Ok(v));
        assert_eq!(r.finish(), Ok(()));
    }
}

#[test]
fn fixed_width_truncated_at_every_position() {
    let bytes = [0xAB_u8; 8];
    for cut in 0..8 {
        let input = &bytes[..cut];
        let mut r = Reader::new(input);
        if cut < 1 {
            assert_eq!(r.read_u8(), Err(CodecError::Truncated));
            assert_eq!(r.read_bool(), Err(CodecError::Truncated));
        }
        if cut < 2 {
            assert_eq!(r.read_u16(), Err(CodecError::Truncated));
        }
        if cut < 4 {
            assert_eq!(r.read_u32(), Err(CodecError::Truncated));
            assert_eq!(r.read_i32(), Err(CodecError::Truncated));
        }
        assert_eq!(r.read_u64(), Err(CodecError::Truncated));
        assert_eq!(r.read_array::<8>(), Err(CodecError::Truncated));
        assert_eq!(r.read_bytes(8), Err(CodecError::Truncated));
        assert_eq!(r.position(), 0, "a failed read moved the reader");
    }
}

#[test]
fn bool_accepts_only_zero_and_one() {
    assert_eq!(Reader::new(&[0]).read_bool(), Ok(false));
    assert_eq!(Reader::new(&[1]).read_bool(), Ok(true));
    for b in 2..=255u8 {
        let input = [b];
        let mut r = Reader::new(&input);
        assert_eq!(r.read_bool(), Err(CodecError::OutOfRange), "{b}");
        assert_eq!(r.position(), 0);
    }
}

#[test]
fn raw_bytes_and_arrays() {
    let input = [1u8, 2, 3, 4, 5];
    let mut r = Reader::new(&input);
    assert_eq!(r.read_array::<2>(), Ok([1, 2]));
    assert_eq!(r.read_bytes(0), Ok(&[][..]));
    assert_eq!(r.read_bytes(2), Ok(&[3, 4][..]));
    assert_eq!(r.peek_rest(), &[5]);
    assert_eq!(r.remaining(), 1);
    assert_eq!(r.read_bytes(usize::MAX), Err(CodecError::Truncated));
    assert_eq!(r.read_rest(), Ok(&[5][..]));
    assert_eq!(r.read_rest(), Ok(&[][..]));
    assert_eq!(r.position(), 5);
    assert_eq!(r.finish(), Ok(()));
}

#[test]
fn finish_rejects_trailing_bytes() {
    let input = [0x05, 0x00];
    let mut r = Reader::new(&input);
    assert_eq!(r.read_var_u32(), Ok(5));
    assert_eq!(r.clone().finish(), Err(CodecError::TrailingBytes));
    assert_eq!(r.read_u8(), Ok(0));
    assert_eq!(r.finish(), Ok(()));
    assert_eq!(Reader::new(&[]).finish(), Ok(()));
}

// ---- varBytes and maxima ----

#[test]
fn var_u32_max() {
    assert_eq!(Reader::new(&[0x0A]).read_var_u32_max(10), Ok(10));
    let input = [0x0B];
    let mut r = Reader::new(&input);
    assert_eq!(r.read_var_u32_max(10), Err(CodecError::OverMaximum));
    assert_eq!(r.position(), 0);
    assert_eq!(
        Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]).read_var_u32_max(u32::MAX),
        Ok(u32::MAX)
    );
    assert_eq!(
        Reader::new(&[0x80, 0x00]).read_var_u32_max(u32::MAX),
        Err(CodecError::NonCanonicalVarint)
    );
}

#[test]
fn var_bytes_edges() {
    // Exactly the maximum, and empty.
    assert_eq!(
        Reader::new(&[0x02, 7, 8]).read_var_bytes(2),
        Ok(&[7, 8][..])
    );
    assert_eq!(Reader::new(&[0x00]).read_var_bytes(0), Ok(&[][..]));
    // One over the maximum, judged before the missing bytes.
    let over = [0x03, 7, 8, 9];
    let mut r = Reader::new(&over);
    assert_eq!(r.read_var_bytes(2), Err(CodecError::OverMaximum));
    assert_eq!(r.position(), 0);
    assert_eq!(
        Reader::new(&[0x03]).read_var_bytes(2),
        Err(CodecError::OverMaximum)
    );
    assert_eq!(
        Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]).read_var_bytes(1024),
        Err(CodecError::OverMaximum)
    );
    // The body truncated at every position.
    let full = [0x04, 1, 2, 3, 4];
    for cut in 1..full.len() {
        let mut r = Reader::new(&full[..cut]);
        assert_eq!(r.read_var_bytes(4), Err(CodecError::Truncated), "cut {cut}");
        assert_eq!(r.position(), 0);
    }
    // A bad length prefix.
    assert_eq!(
        Reader::new(&[]).read_var_bytes(4),
        Err(CodecError::Truncated)
    );
    assert_eq!(
        Reader::new(&[0x81, 0x00]).read_var_bytes(u32::MAX),
        Err(CodecError::NonCanonicalVarint)
    );
    // A multi-byte length.
    let mut long = std::vec![0x80, 0x01];
    long.extend([0x5A; 128]);
    let mut r = Reader::new(&long);
    assert_eq!(r.read_var_bytes(128).map(<[u8]>::len), Ok(128));
    assert_eq!(r.finish(), Ok(()));
}

// ---- tick+1 ----

#[test]
fn tick_plus_one_edges() {
    let cases: [(&[u8], i64); 4] = [
        (&[0x00], -1),
        (&[0x01], 0),
        (&[0x80, 0x01], 127),
        (&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F], TICK_MAX),
    ];
    for (bytes, tick) in cases {
        let mut r = Reader::new(bytes);
        assert_eq!(r.read_tick_plus_one(), Ok(tick));
        assert_eq!(r.finish(), Ok(()));
        let mut out = [0u8; 8];
        let mut w = Writer::new(&mut out);
        w.write_tick_plus_one(tick).unwrap();
        assert_eq!(w.written().unwrap(), bytes);
    }
    assert_eq!(TICK_MIN, -1);
    assert_eq!(TICK_MAX, i64::from(u32::MAX) - 1);
    assert_eq!(
        Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x10]).read_tick_plus_one(),
        Err(CodecError::OutOfRange)
    );
    assert_eq!(
        Reader::new(&[0x80, 0x00]).read_tick_plus_one(),
        Err(CodecError::NonCanonicalVarint)
    );
    assert_eq!(
        Reader::new(&[0x80]).read_tick_plus_one(),
        Err(CodecError::Truncated)
    );
    let mut out = [0u8; 8];
    let mut w = Writer::new(&mut out);
    for tick in [-2, TICK_MAX + 1, i64::MAX, i64::MIN] {
        assert_eq!(
            w.write_tick_plus_one(tick),
            Err(CodecError::OutOfRange),
            "{tick}"
        );
        assert!(w.is_empty());
    }
}

// ---- writer ----

#[test]
fn writer_round_trip_of_every_primitive() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.write_u8(0xAB).unwrap();
    w.write_u16(0xBEEF).unwrap();
    w.write_u32(0xDEAD_BEEF).unwrap();
    w.write_u64(u64::MAX - 1).unwrap();
    w.write_i32(i32::MIN).unwrap();
    w.write_bool(true).unwrap();
    w.write_bool(false).unwrap();
    w.write_var_u32(300).unwrap();
    w.write_var_i32(-300).unwrap();
    w.write_var_bytes(b"hello", 5).unwrap();
    w.write_tick_plus_one(-1).unwrap();
    w.write_bytes(&[9, 9]).unwrap();
    let len = w.len();
    let written = w.into_written().unwrap();
    assert_eq!(written.len(), len);

    let mut r = Reader::new(written);
    assert_eq!(r.read_u8(), Ok(0xAB));
    assert_eq!(r.read_u16(), Ok(0xBEEF));
    assert_eq!(r.read_u32(), Ok(0xDEAD_BEEF));
    assert_eq!(r.read_u64(), Ok(u64::MAX - 1));
    assert_eq!(r.read_i32(), Ok(i32::MIN));
    assert_eq!(r.read_bool(), Ok(true));
    assert_eq!(r.read_bool(), Ok(false));
    assert_eq!(r.read_var_u32(), Ok(300));
    assert_eq!(r.read_var_i32(), Ok(-300));
    assert_eq!(r.read_var_bytes(5), Ok(&b"hello"[..]));
    assert_eq!(r.read_tick_plus_one(), Ok(-1));
    assert_eq!(r.read_array::<2>(), Ok([9, 9]));
    assert_eq!(r.finish(), Ok(()));
}

/// One writer op per index, with the bytes it needs.
fn writer_op(w: &mut Writer<'_>, op: usize) -> Result<(), CodecError> {
    match op {
        0 => w.write_u8(1),
        1 => w.write_u16(1),
        2 => w.write_u32(1),
        3 => w.write_u64(1),
        4 => w.write_i32(1),
        5 => w.write_bool(true),
        6 => w.write_var_u32(u32::MAX),
        7 => w.write_var_i32(i32::MIN),
        8 => w.write_tick_plus_one(TICK_MAX),
        9 => w.write_var_bytes(&[7; 6], 6),
        _ => w.write_bytes(&[0; 8]),
    }
}

const WRITER_OP_NEEDS: [usize; 11] = [1, 2, 4, 8, 4, 1, 5, 5, 5, 7, 8];

#[test]
fn writer_buffer_too_small_changes_nothing() {
    for (op, need) in WRITER_OP_NEEDS.into_iter().enumerate() {
        for size in 0..=need {
            // A prefix already written must survive the failed write untouched.
            let mut buf = [0xAAu8; 16];
            let mut w = Writer::new(&mut buf[..size + 1]);
            w.write_u8(0x11).unwrap();
            let result = writer_op(&mut w, op);
            if size < need {
                assert_eq!(
                    result,
                    Err(CodecError::BufferTooSmall),
                    "op {op} size {size}"
                );
                assert_eq!(w.len(), 1);
                assert_eq!(w.remaining().unwrap(), size);
                assert_eq!(buf[0], 0x11);
                assert!(
                    buf[1..].iter().all(|&b| b == 0xAA),
                    "op {op} wrote on failure"
                );
            } else {
                assert_eq!(result, Ok(()), "op {op} size {size}");
                assert_eq!(w.len(), 1 + need);
                assert_eq!(w.remaining().unwrap(), 0);
            }
        }
    }
}

#[test]
fn writer_var_bytes_is_all_or_nothing() {
    let mut buf = [0xAAu8; 5];
    let mut w = Writer::new(&mut buf);
    // The 1-byte length fits, the body does not.
    assert_eq!(
        w.write_var_bytes(&[1, 2, 3, 4, 5], 10),
        Err(CodecError::BufferTooSmall)
    );
    assert!(w.is_empty());
    assert_eq!(
        w.write_var_bytes(&[1, 2, 3], 2),
        Err(CodecError::OverMaximum)
    );
    assert!(w.is_empty());
    w.write_var_bytes(&[1, 2, 3, 4], 4).unwrap();
    assert_eq!(w.written().unwrap(), &[4, 1, 2, 3, 4]);
    assert_eq!(w.write_var_bytes(&[], 0), Err(CodecError::BufferTooSmall));
    assert_eq!(buf, [4, 1, 2, 3, 4]);

    let mut buf = [0u8; 1];
    let mut w = Writer::new(&mut buf);
    w.write_var_bytes(&[], 0).unwrap();
    assert_eq!(w.written().unwrap(), &[0]);
}

#[test]
fn writer_truncate() {
    let mut buf = [0u8; 8];
    let mut w = Writer::new(&mut buf);
    w.write_u32(0x0403_0201).unwrap();
    assert_eq!(w.truncate(5), Err(CodecError::OutOfRange));
    assert_eq!(w.len(), 4);
    w.truncate(2).unwrap();
    w.write_u8(9).unwrap();
    assert_eq!(w.written().unwrap(), &[1, 2, 9]);
    w.truncate(0).unwrap();
    assert!(w.is_empty());
}

// ---- error codes ----

#[test]
fn error_codes_are_stable_distinct_and_in_range() {
    let all = [
        (CodecError::BufferTooSmall, 0x0100),
        (CodecError::Truncated, 0x0101),
        (CodecError::NonCanonicalVarint, 0x0102),
        (CodecError::OutOfRange, 0x0103),
        (CodecError::OverMaximum, 0x0104),
        (CodecError::TrailingBytes, 0x0105),
    ];
    for (e, code) in all {
        assert_eq!(e.code(), code);
        assert!((0x0100..=0x01FF).contains(&e.code()));
        assert!(!std::format!("{e}").is_empty());
    }
}

// ---- property: only CodecError escapes, and failures change nothing ----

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

    /// A byte biased toward the varint rule edges.
    fn byte(&mut self) -> u8 {
        const EDGES: [u8; 10] = [0x00, 0x01, 0x0F, 0x10, 0x7F, 0x80, 0x81, 0x8F, 0xFE, 0xFF];
        if self.below(2) == 0 {
            EDGES[self.below(EDGES.len() as u64) as usize]
        } else {
            self.next() as u8
        }
    }
}

const PROPERTY_SEED: u64 = 0x6E65_7463_6F72_6531;
const PROPERTY_CASES: u64 = 200_000;

/// One reader op, chosen by `op`. Returns whether it succeeded, and checks that a failure
/// left the reader where it was and that every accepted varint is canonical.
fn reader_op(r: &mut Reader<'_>, op: u64, max: u32) -> bool {
    let before = r.position();
    let start = r.peek_rest();
    let result: Result<(), CodecError> = match op {
        0 => r.read_u8().map(drop),
        1 => r.read_u16().map(drop),
        2 => r.read_u32().map(drop),
        3 => r.read_u64().map(drop),
        4 => r.read_i32().map(drop),
        5 => r.read_bool().map(drop),
        6 => r.read_var_u32().map(|v| {
            let used = r.position() - before;
            assert_eq!(enc(v), start[..used], "accepted a non-canonical varU");
        }),
        7 => r.read_var_i32().map(|v| {
            let used = r.position() - before;
            assert_eq!(enc(zigzag_encode(v)), start[..used]);
        }),
        8 => r.read_var_bytes(max).map(|b| {
            assert!(b.len() <= max as usize);
        }),
        9 => r.read_tick_plus_one().map(|t| {
            assert!((TICK_MIN..=TICK_MAX).contains(&t));
        }),
        10 => r.read_var_u32_max(max).map(|v| assert!(v <= max)),
        11 => r.read_array::<3>().map(drop),
        _ => r.clone().finish(),
    };
    match result {
        Ok(()) => true,
        Err(e) => {
            assert!((0x0100..=0x01FF).contains(&e.code()));
            assert_eq!(r.position(), before, "failed op {op} moved the reader: {e}");
            false
        }
    }
}

#[test]
fn property_reader_only_codec_errors_escape() {
    let mut rng = SplitMix64(PROPERTY_SEED);
    let mut input = Vec::with_capacity(32);
    let mut accepted = 0u64;
    let mut rejected = 0u64;
    for _ in 0..PROPERTY_CASES {
        input.clear();
        let len = rng.below(25) as usize;
        for _ in 0..len {
            input.push(rng.byte());
        }
        check_against_models(&input[..input.len().min(VAR_U32_MAX_LEN + 1)]);
        let max = match rng.below(4) {
            0 => 0,
            1 => rng.below(8) as u32,
            2 => rng.below(64) as u32,
            _ => rng.next() as u32,
        };
        let mut r = Reader::new(&input);
        // Up to eight ops per input; a failure ends the read, as a decoder would.
        for _ in 0..8 {
            if reader_op(&mut r, rng.below(13), max) {
                accepted += 1;
            } else {
                rejected += 1;
                break;
            }
        }
        assert!(r.position() <= input.len());
    }
    // A run that never reached one side would prove nothing about it.
    assert!(accepted > PROPERTY_CASES / 4, "accepted {accepted}");
    assert!(rejected > PROPERTY_CASES / 4, "rejected {rejected}");
}

#[test]
fn property_writer_round_trips_or_changes_nothing() {
    let mut rng = SplitMix64(PROPERTY_SEED ^ 0xFFFF);
    let mut ok = 0u64;
    let mut full = 0u64;
    for _ in 0..PROPERTY_CASES / 4 {
        let size = rng.below(24) as usize;
        let mut buf = [0u8; 24];
        let mut w = Writer::new(&mut buf[..size]);
        let mut ops: Vec<(u64, u64)> = Vec::new();
        for _ in 0..6 {
            let op = rng.below(7);
            let v = rng.next();
            let len_before = w.len();
            let snapshot = w.written().unwrap().to_vec();
            let result = match op {
                0 => w.write_u8(v as u8),
                1 => w.write_u16(v as u16),
                2 => w.write_u32(v as u32),
                3 => w.write_u64(v),
                4 => w.write_var_u32(v as u32 >> (v % 32)),
                5 => w.write_var_i32(v as i32 >> (v % 32)),
                _ => w.write_var_bytes(&[0x5A; 7][..(v % 8) as usize], 7),
            };
            match result {
                Ok(()) => {
                    ok += 1;
                    ops.push((op, v));
                }
                Err(e) => {
                    full += 1;
                    assert_eq!(e, CodecError::BufferTooSmall);
                    assert_eq!(w.len(), len_before);
                    assert_eq!(w.written().unwrap(), snapshot);
                }
            }
            assert_eq!(w.written().unwrap().len(), w.len());
            assert_eq!(w.len() + w.remaining().unwrap(), size);
        }
        let written = w.into_written().unwrap();
        let mut r = Reader::new(written);
        for (op, v) in ops {
            match op {
                0 => assert_eq!(r.read_u8(), Ok(v as u8)),
                1 => assert_eq!(r.read_u16(), Ok(v as u16)),
                2 => assert_eq!(r.read_u32(), Ok(v as u32)),
                3 => assert_eq!(r.read_u64(), Ok(v)),
                4 => assert_eq!(r.read_var_u32(), Ok(v as u32 >> (v % 32))),
                5 => assert_eq!(r.read_var_i32(), Ok(v as i32 >> (v % 32))),
                _ => assert_eq!(r.read_var_bytes(7), Ok(&[0x5A; 7][..(v % 8) as usize])),
            }
        }
        assert_eq!(r.finish(), Ok(()));
    }
    assert!(ok > 0 && full > 0, "ok {ok}, full {full}");
}
