//! Q16.16 fixed point (CONTRACTS.md C1; PROTOCOL §Determinism specification).
//! Owned by WP2.
//!
//! [`Fx`] is an int32 read as a Q16.16 value. Every operation is the row of PROTOCOL's
//! op table of the same name, bit for bit:
//! - `+`, `-` and unary `-` wrap at int32 (`wrap32`), which is the defined arithmetic, not
//!   an error path; so do [`Fx::from_int`], [`Fx::mul`] and [`Fx::abs`];
//! - [`Fx::to_int`] is a floor (rounds toward −∞), [`Fx::mul`] and [`Fx::div`] truncate
//!   toward zero;
//! - [`Fx::div`], [`Fx::ratio`], [`Fx::sqrt`] and [`Fx::clamp`] have a domain, and an operand
//!   outside it is a [`SimFault`]: the operation produces no value.
//!
//! No operation can panic for any operands (proved by the Kani harnesses in
//! `fixed/proofs.rs`, CONTRACTS.md C11). The 64-bit intermediates are written with wrapping
//! operations whose operands are bounded so that they never wrap; each site states the
//! bound. The only narrowing casts are `wrap32` itself.

use core::fmt;
use core::ops::{Add, Neg, Sub};

use crate::ErrorCode;

/// A sim fault: an operand outside an operation's domain (PROTOCOL §Determinism
/// specification). The operation produces no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimFault {
    /// `div(a, 0)`, or `ratio(n, d)` with `fromInt(d) = 0`.
    DivideByZero,
    /// `sqrt(a)` with `a < 0`.
    NegativeSqrt,
    /// `clamp(a, lo, hi)` with `lo > hi`.
    InvertedClamp,
}

impl ErrorCode for SimFault {
    fn code(&self) -> u16 {
        match self {
            Self::DivideByZero => 0x0200,
            Self::NegativeSqrt => 0x0201,
            Self::InvertedClamp => 0x0202,
        }
    }
}

impl fmt::Display for SimFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DivideByZero => "sim fault: division by zero",
            Self::NegativeSqrt => "sim fault: square root of a negative value",
            Self::InvertedClamp => "sim fault: clamp with lo > hi",
        })
    }
}

impl core::error::Error for SimFault {}

/// The number of fractional bits.
pub const FX_SHIFT: u32 = 16;

/// `2¹⁶`, the scale, as an `i64` for the widened intermediates.
const SCALE: i64 = 1 << FX_SHIFT;

/// `wrap32`: two's-complement truncation to int32 (PROTOCOL §Determinism specification).
/// The `as` cast keeps the low 32 bits, which is exactly that definition.
const fn wrap32(v: i64) -> i32 {
    v as i32
}

/// A Q16.16 fixed-point value: an int32 holding `value × 2¹⁶`.
///
/// It derives no `Ord`, so `Ord::clamp`, which panics when `lo > hi`, is not reachable
/// through it; [`Fx::clamp`] is the faulting form PROTOCOL defines. Compare raw values
/// through `.0`, or use the derived `PartialOrd`, which is the int32 order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Hash)]
#[repr(transparent)]
pub struct Fx(pub i32);

impl Fx {
    /// Zero.
    pub const ZERO: Self = Self(0);
    /// One (`FX_ONE`, `2¹⁶`).
    pub const ONE: Self = Self(1 << FX_SHIFT);
    /// One half.
    pub const HALF: Self = Self(1 << (FX_SHIFT - 1));
    /// The lowest value, `INT_MIN`.
    pub const MIN: Self = Self(i32::MIN);
    /// The highest value, `INT_MAX`.
    pub const MAX: Self = Self(i32::MAX);

    /// `fromInt(n) = wrap32(n · 2¹⁶)`. Total; an `n` outside [−32768, 32767] wraps.
    #[must_use]
    pub const fn from_int(n: i32) -> Self {
        // A shift by 16 < 32: `wrapping_shl` masks nothing, and the bits shifted out are
        // exactly the ones wrap32 discards.
        Self(n.wrapping_shl(FX_SHIFT))
    }

    /// `toInt(a) = floor(a / 2¹⁶)`. Total; rounds toward −∞ (an arithmetic shift).
    #[must_use]
    pub const fn to_int(self) -> i32 {
        // A shift by 16 < 32, so `wrapping_shr` masks nothing; on an `i32` it is arithmetic.
        self.0.wrapping_shr(FX_SHIFT)
    }

    /// `mul(a, b) = wrap32(trunc(a · b / 2¹⁶))`. Total.
    #[must_use]
    pub const fn mul(self, rhs: Self) -> Self {
        // |a · b| ≤ 2⁶², inside i64, so the multiplication never wraps; dividing by the
        // positive constant 2¹⁶ neither wraps nor divides by zero, and `/` truncates.
        let product = (self.0 as i64).wrapping_mul(rhs.0 as i64);
        Self(wrap32(product.wrapping_div(SCALE)))
    }

    /// `div(a, b) = wrap32(trunc(a · 2¹⁶ / b))`.
    ///
    /// # Errors
    /// [`SimFault::DivideByZero`] when `b` is 0.
    pub const fn div(self, rhs: Self) -> Result<Self, SimFault> {
        // Truncation toward zero is the quotient of the magnitudes, signed. |a| ≤ 2³¹, so
        // |a| · 2¹⁶ ≤ 2⁴⁷ loses no bit to the shift. An unsigned `checked_div` fails exactly
        // when the divisor is 0, which is the fault; the quotient, at most 2⁴⁷, is exact as
        // an i64.
        let dividend = (self.0.unsigned_abs() as u64).wrapping_shl(FX_SHIFT);
        let Some(magnitude) = dividend.checked_div(rhs.0.unsigned_abs() as u64) else {
            return Err(SimFault::DivideByZero);
        };
        let quotient = magnitude as i64;
        let signed = if (self.0 < 0) == (rhs.0 < 0) {
            quotient
        } else {
            quotient.wrapping_neg()
        };
        Ok(Self(wrap32(signed)))
    }

    /// `ratio(n, d) = div(fromInt(n), fromInt(d))`, an exact constant such as 3/2.
    ///
    /// # Errors
    /// [`SimFault::DivideByZero`] when `fromInt(d)` is 0: `d` is a multiple of 65536,
    /// zero included.
    pub const fn ratio(n: i32, d: i32) -> Result<Self, SimFault> {
        Self::from_int(n).div(Self::from_int(d))
    }

    /// `sqrt(a) = floor(√(a · 2¹⁶))`; `sqrt(0) = 0`.
    ///
    /// # Errors
    /// [`SimFault::NegativeSqrt`] when `a < 0`.
    pub const fn sqrt(self) -> Result<Self, SimFault> {
        if self.0 < 0 {
            return Err(SimFault::NegativeSqrt);
        }
        // 0 ≤ a < 2³¹, so a · 2¹⁶ < 2⁴⁷ fits a u64 with no bit shifted out, and its root is
        // below 2²⁴, so wrap32 of it is the value itself.
        let widened = self.0.unsigned_abs() as u64;
        let root = widened.wrapping_shl(FX_SHIFT).isqrt();
        Ok(Self(wrap32(root as i64)))
    }

    /// `abs(a) = a < 0 ? wrap32(−a) : a`. Total; `abs(INT_MIN) = INT_MIN`.
    #[must_use]
    pub const fn abs(self) -> Self {
        Self(self.0.wrapping_abs())
    }

    /// `clamp(a, lo, hi) = a < lo ? lo : a > hi ? hi : a`.
    ///
    /// # Errors
    /// [`SimFault::InvertedClamp`] when `lo > hi`.
    pub const fn clamp(self, lo: Self, hi: Self) -> Result<Self, SimFault> {
        if lo.0 > hi.0 {
            return Err(SimFault::InvertedClamp);
        }
        Ok(if self.0 < lo.0 {
            lo
        } else if self.0 > hi.0 {
            hi
        } else {
            self
        })
    }
}

/// `add(a, b) = wrap32(a + b)`. Total.
impl Add for Fx {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0.wrapping_add(rhs.0))
    }
}

/// `sub(a, b) = wrap32(a − b)`. Total.
impl Sub for Fx {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(self.0.wrapping_sub(rhs.0))
    }
}

/// `neg(a) = wrap32(−a)`. Total; `neg(INT_MIN) = INT_MIN`.
impl Neg for Fx {
    type Output = Self;

    fn neg(self) -> Self {
        Self(self.0.wrapping_neg())
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
