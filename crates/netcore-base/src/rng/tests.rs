//! Tests for xoshiro128** and splitmix32: the published reference output, the splitmix32
//! seeds of C8 `rng-a`, the `int` bounds of `rng-c` against an independent model and
//! against the TS reference, and the `ts_only` bounds the type refuses.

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
use crate::hash::fnv1a32_seeded;

fn nz(b: u32) -> NonZeroU32 {
    NonZeroU32::new(b).unwrap()
}

/// xoshiro128** 1.1 (the `s[1]` scrambler PROTOCOL specifies) from the state [1, 2, 3, 4]:
/// the reference implementation's (xoshiro128starstar.c) first ten outputs. The first three
/// are also derived by hand in the comment of `reference_model_matches`.
const REFERENCE: [u32; 10] = [
    11_520,
    0,
    5_927_040,
    70_819_200,
    2_031_721_883,
    1_637_235_492,
    1_287_239_034,
    3_734_860_849,
    3_729_100_597,
    4_258_142_804,
];

#[test]
fn reference_output() {
    let mut g = Xoshiro128ss { s: [1, 2, 3, 4] };
    for (i, &want) in REFERENCE.iter().enumerate() {
        assert_eq!(g.next(), want, "output {i}");
    }
}

/// The C reference transcribed literally, with u64 arithmetic masked to 32 bits, as an
/// independent model of `next()`.
fn model_next(s: &mut [u32; 4]) -> u32 {
    let m = |v: u64| (v & 0xFFFF_FFFF) as u32;
    let rotl = |x: u32, k: u32| m((u64::from(x) << k) | (u64::from(x) >> (32 - k)));
    let result = m(u64::from(rotl(m(u64::from(s[1]) * 5), 7)) * 9);
    let t = m(u64::from(s[1]) << 9);
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl(s[3], 11);
    result
}

/// By hand from [1, 2, 3, 4]: rotl(2·5, 7)·9 = 1280·9 = 11520; the state becomes
/// [7, 0, 1026, 12288], so the next is 0; then [12295, 1029, 1029, 25165824], and
/// rotl(1029·5, 7)·9 = 658560·9 = 5927040.
#[test]
fn reference_model_matches() {
    let mut s = [1, 2, 3, 4];
    assert_eq!(model_next(&mut s), 11_520);
    assert_eq!(s, [7, 0, 1026, 12_288]);
    assert_eq!(model_next(&mut s), 0);
    assert_eq!(s, [12_295, 1029, 1029, 25_165_824]);
    assert_eq!(model_next(&mut s), 5_927_040);

    let mut a = Xoshiro128ss::seed(0xDEAD_BEEF);
    let mut b = a.s;
    for _ in 0..100_000 {
        assert_eq!(a.next(), model_next(&mut b));
        assert_eq!(a.s, b);
    }
}

/// splitmix32 seeds 0, 1 and 0xFFFFFFFF (C8 `rng-a`): the states and first draws the TS
/// reference (ts/src/core/rng.ts) produces.
#[test]
fn splitmix_seeds() {
    let cases: [(u32, [u32; 4], [u32; 4]); 3] = [
        (
            0,
            [0x92ca_2f0e, 0x3cd6_e3f3, 0x1b14_7dcc, 0x4c08_1dbf],
            [0xe308_dc58, 0x4392_d0e4, 0x0331_8f97, 0xac59_3a63],
        ),
        (
            1,
            [0x96a0_f96b, 0x12bc_8390, 0x971e_9964, 0x79ad_c7e7],
            [0x9190_299e, 0xc101_7b27, 0xe3af_522f, 0x7d71_fb05],
        ),
        (
            0xFFFF_FFFF,
            [0x36de_b503, 0xfc2f_b9b6, 0x2994_c1b5, 0x6a06_e134],
            [0x31d2_8326, 0x7284_81f8, 0x8c70_d5d1, 0x7066_baf4],
        ),
    ];
    for (seed, state, draws) in cases {
        let mut g = Xoshiro128ss::seed(seed);
        assert_eq!(g.s, state, "seed {seed:#x}");
        for (i, &want) in draws.iter().enumerate() {
            assert_eq!(g.next(), want, "seed {seed:#x} draw {i}");
        }
    }
}

/// splitmix32 written independently from PROTOCOL's step definition, in u64 masked to 32.
fn model_seed(seed: u32) -> [u32; 4] {
    let m = |v: u64| v & 0xFFFF_FFFF;
    let mut x = u64::from(seed);
    let mut out = [0u32; 4];
    for o in &mut out {
        x = m(x + 0x9e37_79b9);
        let mut z = x;
        z = m((z ^ (z >> 16)) * 0x85eb_ca6b);
        z = m((z ^ (z >> 13)) * 0xc2b2_ae35);
        *o = (z ^ (z >> 16)) as u32;
    }
    out
}

#[test]
fn seed_matches_the_model_and_is_never_all_zero() {
    let mut x = 0x1234_5678u32;
    for i in 0..200_000u32 {
        // Every seed near the ends, then a spread.
        let seed = match i {
            0..=999 => i,
            1000..=1999 => u32::MAX - (i - 1000),
            _ => {
                x = x.wrapping_mul(0x9E37_79B9).wrapping_add(0x7F4A_7C15);
                x
            }
        };
        let s = Xoshiro128ss::seed(seed).s;
        assert_eq!(s, model_seed(seed), "seed {seed:#x}");
        assert_ne!(s, [0; 4], "seed {seed:#x}");
    }
}

/// `int` by PROTOCOL's definition, independently: limit as ⌊2³² / bound⌋ · bound in u128.
fn model_int(s: &mut [u32; 4], bound: u32) -> (u32, u32) {
    let limit = (1u128 << 32) / u128::from(bound) * u128::from(bound);
    let mut attempts = 0;
    loop {
        attempts += 1;
        let r = model_next(s);
        if u128::from(r) < limit {
            return (r % bound, attempts);
        }
    }
}

const BOUNDS: [u32; 6] = [1, 7, 1 << 16, 1 << 31, (1 << 31) + 1, u32::MAX];
const SEEDS: [u32; 3] = [0, 1, 0xFFFF_FFFF];

/// C8 `rng-c`: each bound for each seed over 2²⁰ draws, against the model (draw for draw,
/// state included) and against the TS reference, through an FNV-1a digest of the u32le
/// outputs and the final state, both computed with ts/src/core/rng.ts and hash.ts.
#[test]
fn int_bounds_match_the_model_and_the_ts_reference() {
    // (seed, bound) → (fnv1a32 of the 2²⁰ u32le outputs, the state after them).
    let ts: [(u32, u32, u32, [u32; 4]); 18] = [
        (
            0,
            1,
            0xce1c_9dc5,
            [0x8d86_96a9, 0x1541_5819, 0x92af_6f5b, 0x3bc2_8e34],
        ),
        (
            0,
            7,
            0xa1d4_de13,
            [0x8d86_96a9, 0x1541_5819, 0x92af_6f5b, 0x3bc2_8e34],
        ),
        (
            0,
            1 << 16,
            0x707b_b182,
            [0x8d86_96a9, 0x1541_5819, 0x92af_6f5b, 0x3bc2_8e34],
        ),
        (
            0,
            1 << 31,
            0x2193_05a3,
            [0x8d86_96a9, 0x1541_5819, 0x92af_6f5b, 0x3bc2_8e34],
        ),
        (
            0,
            (1 << 31) + 1,
            0x8462_38e9,
            [0x7c25_bd25, 0x9447_7d43, 0x2c17_7d40, 0x878b_cdb5],
        ),
        (
            0,
            u32::MAX,
            0xa944_f123,
            [0x8d86_96a9, 0x1541_5819, 0x92af_6f5b, 0x3bc2_8e34],
        ),
        (
            1,
            1,
            0xce1c_9dc5,
            [0x163d_e3a5, 0xb62a_d48a, 0xf2e8_ab39, 0x3e3c_0346],
        ),
        (
            1,
            7,
            0xc7df_1b31,
            [0x163d_e3a5, 0xb62a_d48a, 0xf2e8_ab39, 0x3e3c_0346],
        ),
        (
            1,
            1 << 16,
            0xc7ec_e05f,
            [0x163d_e3a5, 0xb62a_d48a, 0xf2e8_ab39, 0x3e3c_0346],
        ),
        (
            1,
            1 << 31,
            0x03e9_f163,
            [0x163d_e3a5, 0xb62a_d48a, 0xf2e8_ab39, 0x3e3c_0346],
        ),
        (
            1,
            (1 << 31) + 1,
            0xb894_e7ed,
            [0xcccc_e68a, 0x7993_ebfd, 0xdb42_005d, 0x9610_61a5],
        ),
        (
            1,
            u32::MAX,
            0x4e1d_e763,
            [0x163d_e3a5, 0xb62a_d48a, 0xf2e8_ab39, 0x3e3c_0346],
        ),
        (
            u32::MAX,
            1,
            0xce1c_9dc5,
            [0xdd28_6a0f, 0x0c03_93fa, 0x5faf_fe66, 0xc6d9_e898],
        ),
        (
            u32::MAX,
            7,
            0x3bf2_4744,
            [0xdd28_6a0f, 0x0c03_93fa, 0x5faf_fe66, 0xc6d9_e898],
        ),
        (
            u32::MAX,
            1 << 16,
            0xc834_56b5,
            [0xdd28_6a0f, 0x0c03_93fa, 0x5faf_fe66, 0xc6d9_e898],
        ),
        (
            u32::MAX,
            1 << 31,
            0x22fe_f78b,
            [0xdd28_6a0f, 0x0c03_93fa, 0x5faf_fe66, 0xc6d9_e898],
        ),
        (
            u32::MAX,
            (1 << 31) + 1,
            0x9972_6b6d,
            [0x9e1f_f325, 0x2b58_407c, 0xe81b_7fef, 0xc72c_e97c],
        ),
        (
            u32::MAX,
            u32::MAX,
            0x28c6_248b,
            [0xdd28_6a0f, 0x0c03_93fa, 0x5faf_fe66, 0xc6d9_e898],
        ),
    ];
    let mut checked = 0;
    for &seed in &SEEDS {
        for &bound in &BOUNDS {
            let mut g = Xoshiro128ss::seed(seed);
            let mut m = model_seed(seed);
            let mut h = crate::hash::FNV_OFFSET_BASIS;
            let mut attempts = 0u32;
            for _ in 0..(1 << 20) {
                let v = g.int(nz(bound));
                let (want, tries) = model_int(&mut m, bound);
                attempts += tries;
                assert_eq!(v, want, "seed {seed:#x} bound {bound}");
                assert!(v < bound);
                assert_eq!(g.s, m);
                h = fnv1a32_seeded(h, &v.to_le_bytes());
            }
            // A power-of-two bound has limit 2³² exactly, so nothing is rejected; a limit
            // computed mod 2³² would be 0 there and reject everything.
            if bound.is_power_of_two() {
                assert_eq!(attempts, 1 << 20, "bound {bound} rejected a draw");
            }
            if bound == (1 << 31) + 1 {
                assert!(
                    attempts > (1 << 20) + (1 << 18),
                    "bound {bound} rejected too few"
                );
            }
            let row = ts.iter().find(|r| r.0 == seed && r.1 == bound).unwrap();
            assert_eq!(h, row.2, "seed {seed:#x} bound {bound}: TS digest");
            assert_eq!(g.s, row.3, "seed {seed:#x} bound {bound}: TS state");
            checked += 1;
        }
    }
    assert_eq!(checked, 18);
}

/// C8 `rng-d`: the `ts_only` bounds no Rust value can hold.
#[test]
fn ts_only_bounds_are_unrepresentable() {
    assert!(NonZeroU32::new(0).is_none());
    assert!(u32::try_from(1u64 << 32).is_err());
    assert!(u32::try_from(-1i64).is_err());
}

#[test]
fn int_of_one_is_zero_and_draws_once() {
    let mut g = Xoshiro128ss::seed(42);
    let mut h = g;
    assert_eq!(g.int(nz(1)), 0);
    let _ = h.next();
    assert_eq!(g, h);
}
