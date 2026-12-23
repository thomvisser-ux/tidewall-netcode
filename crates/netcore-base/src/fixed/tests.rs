//! Tests for Q16.16 fixed point: PROTOCOL's edge rows, every tuple of the C8 special-value
//! set S for every op, and a seeded random sweep, each against a reference model written
//! independently in i128 from PROTOCOL's "Definition" column.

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

use super::*;

const FX_ONE: i32 = 1 << 16;

/// The C8 special-value set S, in its listed order.
const S: [i32; 15] = [
    i32::MIN,
    i32::MIN + 1,
    -FX_ONE - 1,
    -FX_ONE,
    -FX_ONE + 1,
    -2,
    -1,
    0,
    1,
    2,
    FX_ONE - 1,
    FX_ONE,
    FX_ONE + 1,
    i32::MAX - 1,
    i32::MAX,
];

// ---- The reference model: exact i128 arithmetic, then an explicit wrap32. ----

/// wrap32 by its definition: the representative of `v` mod 2³² in [INT_MIN, INT_MAX].
fn m_wrap32(v: i128) -> i32 {
    let m = v.rem_euclid(1 << 32);
    let r = if m >= 1 << 31 { m - (1 << 32) } else { m };
    i32::try_from(r).unwrap()
}

/// trunc(n / d): rounds toward zero, written through magnitudes.
fn m_trunc_div(n: i128, d: i128) -> i128 {
    let q = n.abs() / d.abs();
    if (n < 0) != (d < 0) { -q } else { q }
}

/// floor(√n) by bisection over [0, 2²⁴].
fn m_isqrt(n: i128) -> i128 {
    let (mut lo, mut hi) = (0i128, 1i128 << 24);
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        if mid * mid <= n {
            lo = mid
        } else {
            hi = mid - 1
        }
    }
    lo
}

fn m_add(a: i32, b: i32) -> i32 {
    m_wrap32(i128::from(a) + i128::from(b))
}
fn m_sub(a: i32, b: i32) -> i32 {
    m_wrap32(i128::from(a) - i128::from(b))
}
fn m_neg(a: i32) -> i32 {
    m_wrap32(-i128::from(a))
}
fn m_from_int(n: i32) -> i32 {
    m_wrap32(i128::from(n) * 65536)
}
fn m_to_int(a: i32) -> i32 {
    i32::try_from(i128::from(a).div_euclid(65536)).unwrap()
}
fn m_mul(a: i32, b: i32) -> i32 {
    m_wrap32(m_trunc_div(i128::from(a) * i128::from(b), 65536))
}
fn m_div(a: i32, b: i32) -> Result<i32, SimFault> {
    if b == 0 {
        return Err(SimFault::DivideByZero);
    }
    Ok(m_wrap32(m_trunc_div(i128::from(a) * 65536, i128::from(b))))
}
fn m_ratio(n: i32, d: i32) -> Result<i32, SimFault> {
    m_div(m_from_int(n), m_from_int(d))
}
fn m_sqrt(a: i32) -> Result<i32, SimFault> {
    if a < 0 {
        return Err(SimFault::NegativeSqrt);
    }
    Ok(i32::try_from(m_isqrt(i128::from(a) * 65536)).unwrap())
}
fn m_abs(a: i32) -> i32 {
    if a < 0 { m_wrap32(-i128::from(a)) } else { a }
}
fn m_clamp(a: i32, lo: i32, hi: i32) -> Result<i32, SimFault> {
    if lo > hi {
        return Err(SimFault::InvertedClamp);
    }
    Ok(if a < lo {
        lo
    } else if a > hi {
        hi
    } else {
        a
    })
}

fn raw(r: Result<Fx, SimFault>) -> Result<i32, SimFault> {
    r.map(|f| f.0)
}

/// Every op of the table on one tuple, against the model.
fn check_unary(a: i32) {
    let x = Fx(a);
    assert_eq!((-x).0, m_neg(a), "neg({a})");
    assert_eq!(Fx::from_int(a).0, m_from_int(a), "fromInt({a})");
    assert_eq!(x.to_int(), m_to_int(a), "toInt({a})");
    assert_eq!(raw(x.sqrt()), m_sqrt(a), "sqrt({a})");
    assert_eq!(x.abs().0, m_abs(a), "abs({a})");
}

fn check_binary(a: i32, b: i32) {
    let (x, y) = (Fx(a), Fx(b));
    assert_eq!((x + y).0, m_add(a, b), "add({a}, {b})");
    assert_eq!((x - y).0, m_sub(a, b), "sub({a}, {b})");
    assert_eq!(x.mul(y).0, m_mul(a, b), "mul({a}, {b})");
    assert_eq!(raw(x.div(y)), m_div(a, b), "div({a}, {b})");
    assert_eq!(raw(Fx::ratio(a, b)), m_ratio(a, b), "ratio({a}, {b})");
}

fn check_clamp(a: i32, lo: i32, hi: i32) {
    assert_eq!(
        raw(Fx(a).clamp(Fx(lo), Fx(hi))),
        m_clamp(a, lo, hi),
        "clamp({a}, {lo}, {hi})"
    );
}

// ---- The model itself, against hand-computed values, so it is not a copy of the code. ----

#[test]
fn model_known_answers() {
    assert_eq!(m_wrap32(1 << 31), i32::MIN);
    assert_eq!(m_wrap32(-(1 << 31) - 1), i32::MAX);
    assert_eq!(m_trunc_div(-7, 2), -3);
    assert_eq!(m_trunc_div(7, -2), -3);
    assert_eq!(m_isqrt(15), 3);
    assert_eq!(m_isqrt(16), 4);
    assert_eq!(m_isqrt(0), 0);
}

// ---- PROTOCOL's edge rows. ----

#[test]
fn edge_rows() {
    // neg and abs at INT_MIN wrap to themselves.
    assert_eq!(-Fx::MIN, Fx::MIN);
    assert_eq!(Fx::MIN.abs(), Fx::MIN);
    assert_eq!(Fx(-5).abs(), Fx(5));
    assert_eq!(Fx(i32::MIN + 1).abs(), Fx(i32::MAX));
    // add and sub wrap.
    assert_eq!(Fx::MAX + Fx(1), Fx::MIN);
    assert_eq!(Fx::MIN - Fx(1), Fx::MAX);
    // fromInt: inside [−32768, 32767] exact, outside it wraps.
    assert_eq!(Fx::from_int(32767), Fx(0x7FFF_0000));
    assert_eq!(Fx::from_int(32768), Fx(i32::MIN));
    assert_eq!(Fx::from_int(-32768), Fx(i32::MIN));
    assert_eq!(Fx::from_int(-32769), Fx(0x7FFF_0000));
    assert_eq!(Fx::from_int(65536), Fx(0));
    assert_eq!(Fx::from_int(1), Fx::ONE);
    // toInt is a floor: it rounds toward −∞, not toward zero.
    assert_eq!(Fx(-1).to_int(), -1);
    assert_eq!(Fx(-FX_ONE).to_int(), -1);
    assert_eq!(Fx(-FX_ONE - 1).to_int(), -2);
    assert_eq!(Fx(FX_ONE - 1).to_int(), 0);
    assert_eq!(Fx::MIN.to_int(), -32768);
    assert_eq!(Fx::MAX.to_int(), 32767);
    // mul truncates toward zero, and wraps.
    assert_eq!(Fx(-1).mul(Fx(1)), Fx(0));
    assert_eq!(Fx(1).mul(Fx(-1)), Fx(0));
    assert_eq!(Fx(-FX_ONE - 1).mul(Fx::HALF), Fx(-32768));
    assert_eq!(Fx::ONE.mul(Fx::ONE), Fx::ONE);
    assert_eq!(Fx::MIN.mul(Fx::MIN), Fx(0)); // 2⁶² / 2¹⁶ = 2⁴⁶, wrap32 = 0
    assert_eq!(Fx::from_int(-3).mul(Fx::HALF), Fx(-3 * FX_ONE / 2));
    // div truncates toward zero, faults on 0, and wraps.
    assert_eq!(Fx(1).div(Fx(0)), Err(SimFault::DivideByZero));
    assert_eq!(Fx(0).div(Fx(0)), Err(SimFault::DivideByZero));
    assert_eq!(Fx(-1).div(Fx::from_int(3)), Ok(Fx(0)));
    assert_eq!(
        Fx::from_int(-7).div(Fx::from_int(2)),
        Ok(Fx(-7 * FX_ONE / 2))
    );
    assert_eq!(Fx::MIN.div(Fx(-FX_ONE)), Ok(Fx::MIN)); // 2³¹ wraps
    assert_eq!(Fx::MIN.div(Fx(-1)), Ok(Fx(0))); // 2⁴⁷ wraps to 0
    // ratio: an exact constant, a fault when fromInt(d) is 0.
    assert_eq!(Fx::ratio(3, 2), Ok(Fx(3 * FX_ONE / 2)));
    assert_eq!(Fx::ratio(1, 0), Err(SimFault::DivideByZero));
    assert_eq!(Fx::ratio(1, 65536), Err(SimFault::DivideByZero));
    assert_eq!(Fx::ratio(1, -65536), Err(SimFault::DivideByZero));
    assert_eq!(Fx::ratio(1, 65537), Ok(Fx::ONE));
    // sqrt: sqrt(0) = 0, a < 0 faults, the result is a floor.
    assert_eq!(Fx(0).sqrt(), Ok(Fx(0)));
    assert_eq!(Fx(-1).sqrt(), Err(SimFault::NegativeSqrt));
    assert_eq!(Fx::MIN.sqrt(), Err(SimFault::NegativeSqrt));
    assert_eq!(Fx::from_int(4).sqrt(), Ok(Fx::from_int(2)));
    assert_eq!(Fx::ONE.sqrt(), Ok(Fx::ONE));
    assert_eq!(Fx(1).sqrt(), Ok(Fx(256)));
    assert_eq!(Fx(2).sqrt(), Ok(Fx(362))); // floor(√131072) = 362
    assert_eq!(Fx::MAX.sqrt(), Ok(Fx(11_863_283))); // floor(√(2⁴⁷ − 2¹⁶))
    // clamp: lo > hi faults, lo = hi is allowed, the bounds are inclusive.
    assert_eq!(Fx(0).clamp(Fx(1), Fx(0)), Err(SimFault::InvertedClamp));
    assert_eq!(Fx(5).clamp(Fx(2), Fx(2)), Ok(Fx(2)));
    assert_eq!(Fx(-5).clamp(Fx(-2), Fx(3)), Ok(Fx(-2)));
    assert_eq!(Fx(5).clamp(Fx(-2), Fx(3)), Ok(Fx(3)));
    assert_eq!(Fx(3).clamp(Fx(-2), Fx(3)), Ok(Fx(3)));
    assert_eq!(Fx(-2).clamp(Fx(-2), Fx(3)), Ok(Fx(-2)));
    // The fault depends only on lo and hi, never on a.
    assert_eq!(Fx(1).clamp(Fx(2), Fx(1)), Err(SimFault::InvertedClamp));
}

#[test]
fn fault_codes() {
    assert_eq!(SimFault::DivideByZero.code(), 0x0200);
    assert_eq!(SimFault::NegativeSqrt.code(), 0x0201);
    assert_eq!(SimFault::InvertedClamp.code(), 0x0202);
}

// ---- The C8 tuple sets: every tuple of S for every op. ----

#[test]
fn every_tuple_of_s() {
    let mut rows = 0usize;
    for &a in &S {
        check_unary(a);
        rows += 5;
        for &b in &S {
            check_binary(a, b);
            rows += 5;
            for &c in &S {
                check_clamp(a, b, c);
                rows += 1;
            }
        }
    }
    // C8 Kernels: 75 unary rows, 1,125 for add, sub, mul, div and ratio, 3,375 for clamp.
    assert_eq!(rows, 75 + 1_125 + 3_375);
}

#[test]
fn from_int_edges() {
    for n in [32767, 32768, -32768, -32769, 0, 1, -1, i32::MIN, i32::MAX] {
        assert_eq!(Fx::from_int(n).0, m_from_int(n), "fromInt({n})");
    }
}

// ---- A seeded random sweep. ----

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

    /// An i32 biased toward the interesting regions: S, small values, and full range.
    fn operand(&mut self) -> i32 {
        let pick = self.next_u64();
        let v = self.next_u64() as u32 as i32;
        match pick % 4 {
            0 => S[(pick >> 8) as usize % S.len()],
            1 => v >> 16,
            2 => v.wrapping_shl(16) | (v & 0xFF),
            _ => v,
        }
    }
}

#[test]
fn random_tuples_match_the_model() {
    let mut rng = SplitMix64(0x5750_0002);
    for _ in 0..200_000 {
        let (a, b, c) = (rng.operand(), rng.operand(), rng.operand());
        check_unary(a);
        check_binary(a, b);
        check_clamp(a, b, c);
    }
}

/// sqrt over every perfect square's neighbourhood near the top of the domain, where an
/// `f64` root would round.
#[test]
fn sqrt_is_an_exact_floor() {
    for r in [0i64, 1, 2, 255, 256, 65_535, 65_536, 11_863_283] {
        for a in [r * r / 65536 - 1, r * r / 65536, r * r / 65536 + 1] {
            if let Ok(a) = i32::try_from(a) {
                assert_eq!(raw(Fx(a).sqrt()), m_sqrt(a), "sqrt({a})");
            }
        }
    }
    for a in (i32::MAX - 100_000)..=i32::MAX {
        assert_eq!(raw(Fx(a).sqrt()), m_sqrt(a), "sqrt({a})");
    }
}

// ---- sqrt over its whole domain (it has no Kani harness; see fixed/proofs.rs). ----

/// The sqrt contract for one operand, checked through its defining inequality rather than
/// another square root: a < 0 faults with `NegativeSqrt`; otherwise the root r satisfies
/// 0 ≤ r < 2²⁴ and r² ≤ a · 2¹⁶ < (r + 1)².
fn check_sqrt_contract(a: i32) {
    match Fx(a).sqrt() {
        Err(e) => assert!(a < 0 && e == SimFault::NegativeSqrt, "sqrt({a}) = {e:?}"),
        Ok(Fx(r)) => {
            assert!(a >= 0, "sqrt({a}) = {r}, not a fault");
            assert!((0..1 << 24).contains(&r), "sqrt({a}) = {r} out of range");
            let n = u64::from(a.unsigned_abs()) << 16;
            let r = u64::from(r.unsigned_abs());
            assert!(
                r * r <= n && n < (r + 1) * (r + 1),
                "sqrt({a}) = {r} is not the floor"
            );
        }
    }
}

/// A seeded property run over sqrt's domain, in the normal suite.
#[test]
fn property_sqrt_contract() {
    let mut rng = SplitMix64(0x5750_0004);
    for _ in 0..1_000_000 {
        check_sqrt_contract(rng.operand());
    }
    for a in S {
        check_sqrt_contract(a);
    }
}

/// Every i32 (all 2³² operands: the 2³¹ non-negative ones and every fault), in u32 order
/// across threads. Run in release by tools/ci/fixed-sqrt-exhaustive.sh, with overflow
/// checks on, so any panic path in `sqrt` over its domain fails here.
#[test]
#[ignore = "exhaustive over 2^32 operands; run in release by tools/ci/fixed-sqrt-exhaustive.sh"]
fn sqrt_exhaustive() {
    const THREADS: u32 = 8;
    const SPAN: u32 = u32::MAX / THREADS + 1;
    std::thread::scope(|scope| {
        for t in 0..THREADS {
            scope.spawn(move || {
                let first = t * SPAN;
                let last = first.wrapping_add(SPAN - 1);
                for x in first..=last {
                    check_sqrt_contract(x.cast_signed());
                }
            });
        }
    });
}
