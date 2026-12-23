//! Kani harnesses for the varint codec (CONTRACTS.md C11: accept ⇔ the input equals
//! encode(v) for some u32, over a symbolic `[u8; 6]` plus a length; round trip; zig-zag).
//!
//! The two halves of the ⇔ are separate harnesses:
//! - only if: whatever the decoder accepts from any 0–6 byte input is exactly `encode(v)`
//!   for the value it returns, followed by bytes it did not read;
//! - if: every input that starts with `encode(v)`, with or without a following byte, is
//!   accepted as `v` with `encode(v)`'s length.
//!
//! Every assertion indexes through `get`, so a harness never proves a property of a panic.

use super::*;

/// Only if: an accepted input starts with the canonical encoding of the decoded value.
#[kani::proof]
#[kani::unwind(8)]
fn var_u32_accepts_only_canonical_encodings() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let input = buf.get(..len);
    assert!(input.is_some());
    let input = input.unwrap_or_default();
    let result = decode_var_u32(input);
    // Each outcome is reachable, so the implication below is not vacuous.
    kani::cover!(matches!(result, Ok((_, 5))));
    kani::cover!(matches!(result, Ok((_, 1))) && len == 6);
    kani::cover!(result == Err(CodecError::Truncated));
    kani::cover!(result == Err(CodecError::NonCanonicalVarint));
    kani::cover!(result == Err(CodecError::OutOfRange));
    if let Ok((v, n)) = result {
        let mut out = [0u8; VAR_U32_MAX_LEN];
        assert!(encode_var_u32(v, &mut out) == Ok(n));
        assert!(n == var_u32_len(v));
        assert!(out.get(..n).is_some());
        assert!(out.get(..n) == input.get(..n));
    }
}

/// If (and round trip): every input that starts with `encode(v)` decodes to `(v, len)`,
/// whatever byte follows.
#[kani::proof]
#[kani::unwind(8)]
fn var_u32_accepts_every_canonical_encoding() {
    let v: u32 = kani::any();
    let next: u8 = kani::any();
    let with_next: bool = kani::any();
    let mut buf = [0u8; VAR_U32_MAX_LEN + 1];
    let encoded = encode_var_u32(v, &mut buf);
    assert!(encoded.is_ok());
    let n = encoded.unwrap_or_default();
    assert!((1..=VAR_U32_MAX_LEN).contains(&n));
    assert!(n == var_u32_len(v));
    if let Some(slot) = buf.get_mut(n) {
        *slot = next;
    }
    let len = if with_next { n.wrapping_add(1) } else { n };
    let input = buf.get(..len);
    assert!(input.is_some());
    assert!(decode_var_u32(input.unwrap_or_default()) == Ok((v, n)));
}

/// The reject classes: `Truncated` exactly when the input is shorter than 5 bytes and every
/// byte carries the continuation bit, i.e. it is a proper prefix of some encoding.
#[kani::proof]
#[kani::unwind(8)]
fn var_u32_truncated_iff_proper_prefix() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let input = buf.get(..len).unwrap_or_default();
    let all_continue = input.iter().all(|b| b & 0x80 != 0);
    let truncated = decode_var_u32(input) == Err(CodecError::Truncated);
    assert!(truncated == (len < VAR_U32_MAX_LEN && all_continue));
}

/// Round trip through the `Writer` and `Reader`, which must agree with the free functions.
#[kani::proof]
#[kani::unwind(8)]
fn var_u32_reader_writer_round_trip() {
    let v: u32 = kani::any();
    let mut buf = [0u8; VAR_U32_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    assert!(w.write_var_u32(v).is_ok());
    assert!(w.len() == var_u32_len(v));
    let written = w.into_written();
    assert!(written.is_ok());
    let written = written.unwrap_or_default();
    let mut r = Reader::new(written);
    assert!(r.read_var_u32() == Ok(v));
    assert!(r.finish().is_ok());
}

/// The writer's length never passes its buffer: after any three writes or truncations,
/// successful or refused, into a buffer of 0–8 bytes, every view of the written prefix is
/// available, so the accessors' typed errors are unreachable for those sequences.
#[kani::proof]
#[kani::unwind(10)]
fn writer_length_stays_within_buffer() {
    let size: usize = kani::any();
    kani::assume(size <= 8);
    let mut buf = [0u8; 8];
    let mut w = Writer::new(buf.get_mut(..size).unwrap_or_default());
    for _ in 0..3 {
        let op: u8 = kani::any();
        let v: u32 = kani::any();
        let before = w.len();
        let result = match op % 5 {
            0 => w.write_u8(0),
            1 => w.write_u32(v),
            2 => w.write_var_u32(v),
            3 => w.write_var_bytes(&[0x5A; 3], 3),
            _ => w.truncate(v as usize),
        };
        if result.is_err() {
            assert!(w.len() == before);
        }
        assert!(w.len() <= w.capacity());
        assert!(w.remaining().is_ok());
        assert!(w.written().is_ok());
    }
    kani::cover!(w.len() == 8);
    assert!(w.into_written().is_ok());
}

/// Zig-zag is a bijection between i32 and u32, and matches PROTOCOL's arithmetic meaning:
/// 0, −1, 1, −2, 2, … map to 0, 1, 2, 3, 4, ….
#[kani::proof]
fn zigzag_bijection_and_definition() {
    let v: i32 = kani::any();
    let z = zigzag_encode(v);
    assert!(zigzag_decode(z) == v);
    let wide = i64::from(v);
    let expected = if wide >= 0 { 2 * wide } else { -2 * wide - 1 };
    assert!(i64::from(z) == expected);

    let n: u32 = kani::any();
    assert!(zigzag_encode(zigzag_decode(n)) == n);
}

/// `varI` round trip: every i32 survives encode then decode, with `varU`'s length.
#[kani::proof]
#[kani::unwind(8)]
fn var_i32_round_trip() {
    let v: i32 = kani::any();
    let mut buf = [0u8; VAR_U32_MAX_LEN];
    let encoded = encode_var_i32(v, &mut buf);
    assert!(encoded.is_ok());
    let n = encoded.unwrap_or_default();
    assert!(n == var_u32_len(zigzag_encode(v)));
    assert!(decode_var_i32(buf.get(..n).unwrap_or_default()) == Ok((v, n)));
}
