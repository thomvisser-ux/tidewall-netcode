//! Tests for FNV-1a 32-bit: the published FNV-1a vectors (C8 `fnv-a`), seeded hashes
//! cross-checked against the TS reference (`fnv-b`), and chaining.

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

use super::*;

/// The FNV-1a 32-bit test vectors published with the reference implementation (Noll's
/// test suite), which ts/src/core/hash.ts also reproduces.
#[test]
fn published_vectors() {
    let cases: [(&[u8], u32); 12] = [
        (b"", 0x811c_9dc5),
        (b"a", 0xe40c_292c),
        (b"b", 0xe70c_2de5),
        (b"c", 0xe60c_2c52),
        (b"d", 0xe10c_2473),
        (b"e", 0xe00c_22e0),
        (b"f", 0xe30c_2799),
        (b"fo", 0x6222_e842),
        (b"foo", 0xa9f3_7ed7),
        (b"foob", 0x3f50_76ef),
        (b"fooba", 0x39aa_a18a),
        (b"foobar", 0xbf9c_f968),
    ];
    for (data, want) in cases {
        assert_eq!(fnv1a32(data), want, "{data:?}");
    }
}

/// Seeded hashes, as ts/src/core/hash.ts computes them with an explicit seed.
#[test]
fn seeded_vectors() {
    assert_eq!(fnv1a32_seeded(0, b"foobar"), 0x7b2f_673d);
    assert_eq!(fnv1a32_seeded(0xdead_beef, b"foobar"), 0x2ab8_41f6);
    assert_eq!(fnv1a32_seeded(1, &[0, 255, 128]), 0xf486_d6cc);
    assert_eq!(fnv1a32_seeded(0x1234_5678, b""), 0x1234_5678);
    assert_eq!(
        fnv1a32_seeded(FNV_OFFSET_BASIS, b"foobar"),
        fnv1a32(b"foobar")
    );
}

/// The definition, written independently in u64 masked to 32 bits.
fn model(seed: u32, data: &[u8]) -> u32 {
    let mut h = u64::from(seed);
    for &b in data {
        h = ((h ^ u64::from(b)) * 0x0100_0193) & 0xFFFF_FFFF;
    }
    h as u32
}

#[test]
fn matches_the_model_and_chains() {
    let data: [u8; 256] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0x5A);
    for split in 0..=data.len() {
        let (a, b) = data.split_at(split);
        assert_eq!(fnv1a32_seeded(fnv1a32(a), b), fnv1a32(&data));
        assert_eq!(fnv1a32_seeded(split as u32, a), model(split as u32, a));
    }
}
