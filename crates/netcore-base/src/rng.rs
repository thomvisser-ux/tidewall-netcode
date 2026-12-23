//! xoshiro128** seeded by splitmix32 (CONTRACTS.md C1; PROTOCOL §Determinism
//! specification). Owned by WP2. `int` takes a `NonZeroU32`, so its domain is enforced by
//! type and it has no error type.
//!
//! All arithmetic is mod 2³², written with explicit wrapping operations, except `int`'s
//! `limit`, which is computed exactly in u64. The state is public so a simulation can keep
//! it inside its own state, and serialize, hash and roll it back with it.

use core::num::{NonZeroU32, NonZeroU64};

/// The splitmix32 increment (PROTOCOL §Determinism specification).
const SPLITMIX_GAMMA: u32 = 0x9e37_79b9;

/// `2³²`, the bound of a u32 draw, as a u64.
const TWO_POW_32: u64 = 1 << 32;

/// One splitmix32 step: pre-increment `x`, then the finalizer.
const fn splitmix32_next(x: &mut u32) -> u32 {
    *x = x.wrapping_add(SPLITMIX_GAMMA);
    let mut z = *x;
    z = (z ^ (z >> 16)).wrapping_mul(0x85eb_ca6b);
    z = (z ^ (z >> 13)).wrapping_mul(0xc2b2_ae35);
    z ^ (z >> 16)
}

/// The xoshiro128** generator: four u32 words of state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Xoshiro128ss {
    /// The state words `[s₀, s₁, s₂, s₃]`.
    pub s: [u32; 4],
}

impl Xoshiro128ss {
    /// `seed(s)`: run splitmix32 from `x = s` four times and fill the state words in order.
    ///
    /// PROTOCOL's all-zero replacement (`[1, 0, 0, 0]`) is unreachable, because the
    /// splitmix32 finalizer is a bijection and the four pre-incremented inputs differ; the
    /// tests check it, and so this applies no replacement.
    #[must_use]
    pub const fn seed(seed: u32) -> Self {
        let mut x = seed;
        let s0 = splitmix32_next(&mut x);
        let s1 = splitmix32_next(&mut x);
        let s2 = splitmix32_next(&mut x);
        let s3 = splitmix32_next(&mut x);
        Self {
            s: [s0, s1, s2, s3],
        }
    }

    /// `next()`: a uniform u32, advancing the state.
    pub const fn next(&mut self) -> u32 {
        let [s0, s1, s2, s3] = &mut self.s;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = *s1 << 9;
        *s2 ^= *s0;
        *s3 ^= *s1;
        *s1 ^= *s2;
        *s0 ^= *s3;
        *s2 ^= t;
        *s3 = s3.rotate_left(11);
        result
    }

    /// `int(bound)`: a uniform integer in `[0, bound)`, by rejection.
    ///
    /// `limit = 2³² − (2³² mod bound)` is exact (2³² for a power-of-two bound, which rejects
    /// nothing); each attempt draws one `next()` and is accepted when it is below `limit`.
    /// A bound of 0 cannot be built, and 2³² does not fit (use [`Xoshiro128ss::next`]).
    pub fn int(&mut self, bound: NonZeroU32) -> u32 {
        // Both remainders are by a non-zero type, so neither can fail; 2³² mod bound <
        // bound ≤ 2³² − 1, so the subtraction never wraps.
        let limit = TWO_POW_32.wrapping_sub(TWO_POW_32 % NonZeroU64::from(bound));
        loop {
            let r = self.next();
            if u64::from(r) < limit {
                return r % bound;
            }
        }
    }
}

#[cfg(test)]
mod tests;
