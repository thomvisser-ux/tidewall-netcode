//! Kani harnesses for Q16.16 fixed point (CONTRACTS.md C11: no panic for any operands).
//!
//! One harness per op, over fully symbolic int32 operands. Kani checks every panic site,
//! arithmetic overflow and out-of-range shift in the op's body, so each harness proving is
//! the no-panic property for that op. The faulting ops also assert that the fault occurs
//! exactly on PROTOCOL's domain boundary, and cover both outcomes, so neither assertion
//! holds vacuously.
//!
//! `sqrt` has no harness: CBMC did not finish `u64::isqrt` over a symbolic 47-bit operand
//! (8 h on one harness, then killed). Its no-panic property is instead checked over its
//! whole domain by `fixed::tests::sqrt_exhaustive` (every i32, in release, nightly through
//! `tools/ci/fixed-sqrt-exhaustive.sh`), plus a seeded property test in the normal suite.

use super::*;

#[kani::proof]
fn add_never_panics() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let r = Fx(a) + Fx(b);
    assert!(r.0 == a.wrapping_add(b));
}

#[kani::proof]
fn sub_never_panics() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let r = Fx(a) - Fx(b);
    assert!(r.0 == a.wrapping_sub(b));
}

#[kani::proof]
fn neg_never_panics() {
    let a: i32 = kani::any();
    let r = -Fx(a);
    assert!(r.0 == a.wrapping_neg());
}

#[kani::proof]
fn from_int_never_panics() {
    let n: i32 = kani::any();
    let r = Fx::from_int(n);
    // The low 16 bits are zero, and the high 16 are n's low 16.
    assert!(r.0 & 0xFFFF == 0);
    assert!(r.to_int() == i32::from(n as i16));
}

#[kani::proof]
fn to_int_never_panics() {
    let a: i32 = kani::any();
    let r = Fx(a).to_int();
    // A floor: r · 2¹⁶ ≤ a < (r + 1) · 2¹⁶, checked in i64.
    let lo = i64::from(r).wrapping_mul(65536);
    assert!(lo <= i64::from(a));
    assert!(i64::from(a) < lo.wrapping_add(65536));
}

#[kani::proof]
fn mul_never_panics() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let _ = Fx(a).mul(Fx(b));
}

#[kani::proof]
fn div_never_panics() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let r = Fx(a).div(Fx(b));
    kani::cover!(r.is_ok());
    kani::cover!(r.is_err());
    assert!(r.is_err() == (b == 0));
    assert!(r.is_ok() || r == Err(SimFault::DivideByZero));
}

#[kani::proof]
fn ratio_never_panics() {
    let n: i32 = kani::any();
    let d: i32 = kani::any();
    let r = Fx::ratio(n, d);
    kani::cover!(r.is_ok());
    kani::cover!(r.is_err() && d != 0);
    assert!(r.is_err() == (d & 0xFFFF == 0));
    assert!(r.is_ok() || r == Err(SimFault::DivideByZero));
}

#[kani::proof]
fn abs_never_panics() {
    let a: i32 = kani::any();
    let r = Fx(a).abs();
    assert!(r.0 == if a < 0 { a.wrapping_neg() } else { a });
}

#[kani::proof]
fn clamp_never_panics() {
    let a: i32 = kani::any();
    let lo: i32 = kani::any();
    let hi: i32 = kani::any();
    let r = Fx(a).clamp(Fx(lo), Fx(hi));
    kani::cover!(r.is_ok());
    kani::cover!(r.is_err());
    assert!(r.is_err() == (lo > hi));
    assert!(r.is_ok() || r == Err(SimFault::InvertedClamp));
    if let Ok(v) = r {
        assert!(lo <= v.0 && v.0 <= hi);
    }
}
