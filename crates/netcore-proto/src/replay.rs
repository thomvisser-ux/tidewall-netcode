//! The replay window, W = 256 (CONTRACTS.md C5; PROTOCOL §Replay window), and its Kani
//! harnesses (C11). Owned by WP4. Security-class. `check` and `commit` return `bool`, so
//! the window has no error type (code range `0x1400..=0x14FF` stays reserved).
//!
//! **Predicate.** PROTOCOL §Replay window, verbatim:
//! `acceptable(c)` ⇔ c < 2⁵³ ∧ (nothing committed ∨ c + W > H) ∧ c has not been committed,
//! where H is the highest committed counter. [`Window::check`] evaluates it before the AEAD;
//! [`Window::commit`] re-evaluates it after the AEAD, and either records `c` (setting
//! H = max(H, c)) and returns `true`, or changes nothing and returns `false`, which drops
//! the packet as IGNORE.
//!
//! **Representation.** `highest` is H, or `None` while nothing is committed. Two 128-bit
//! storage words hold one bit per *age* a = H − c, for a in 0..=255: bit a of `newer` for
//! a < 128, and bit a − 128 of `older` for a ≥ 128. A set bit means counter H − a is
//! committed. Counters at or below H − W need no bit: the second clause rejects them all.
//!
//! **Representation invariant** ([`Window::invariant`], proved inductive by the Kani
//! harnesses in `replay/proofs.rs`):
//! - nothing committed (`highest` is `None`) ⇒ both words are zero;
//! - `highest` is `Some(H)` ⇒ H < 2⁵³, bit 0 of `newer` is set (H itself is committed), and
//!   no bit is set for an age a > H (a counter below zero).
//!
//! **Abstraction function.** A window satisfying the invariant stands for the pair
//! (H, S), where S = { H − a | bit a set } is the set of committed counters in (H − W, H].
//! The full history of committed counters may hold more, but only at or below H − W, where
//! the predicate's second clause already rejects; so the predicate evaluated on (H, S)
//! equals the predicate evaluated on the full history (P5's harness checks the step against
//! exactly this model, and P1's tracks the counters that fell out of the window).
//!
//! **Arithmetic.** No operation here can overflow or panic for any `u64` (P4): distances
//! are `abs_diff`, narrowing is `u8::try_from` with each outcome meaningful, and shifts are
//! `unbounded_*` or `rotate_left`, which are total. The window never allocates.

/// The window size W (PROTOCOL §Replay window).
pub const W: u64 = 256;

/// The first counter value that is never acceptable: 2⁵³ (PROTOCOL §Keys, nonces and
/// counters). Defined once, in [`crate::types`]; re-exported here so `replay::COUNTER_LIMIT`
/// names the same constant.
pub use crate::types::COUNTER_LIMIT;

/// A replay window over one connection's (or one client attempt's) received counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// H, the highest committed counter; `None` while nothing is committed.
    highest: Option<u64>,
    /// Bit a set ⇔ counter H − a is committed, for ages a in 0..128.
    newer: u128,
    /// Bit a set ⇔ counter H − 128 − a is committed, for ages 128 + a in 128..256.
    older: u128,
}

/// Where a counter falls relative to the window, judged before anything changes.
enum Verdict {
    /// Not acceptable: at or above 2⁵³, at or below H − W, or already committed.
    Reject,
    /// Acceptable, and nothing is committed yet.
    First,
    /// Acceptable, above H by the given distance (≥ 1).
    Advance(u64),
    /// Acceptable, inside (H − W, H] at the given age H − c (≥ 1), and not committed.
    Fill(u8),
}

impl Window {
    /// The window size, as an associated constant (C5).
    pub const W: u64 = W;

    /// An empty window: nothing committed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest: None,
            newer: 0,
            older: 0,
        }
    }

    /// `acceptable(counter)` (PROTOCOL §Replay window). Evaluate before the AEAD; it
    /// changes nothing.
    #[must_use]
    pub fn check(&self, counter: u64) -> bool {
        !matches!(self.verdict(counter), Verdict::Reject)
    }

    /// Re-evaluates `acceptable(counter)` and, when it holds, commits `counter` and returns
    /// `true`. Call only after the AEAD succeeds. `false` changes nothing and means drop the
    /// packet as IGNORE (a duplicate authenticated concurrently or in the same batch).
    #[must_use]
    pub fn commit(&mut self, counter: u64) -> bool {
        match self.verdict(counter) {
            Verdict::Reject => false,
            Verdict::First => {
                self.highest = Some(counter);
                self.newer = 1;
                self.older = 0;
                true
            }
            Verdict::Advance(distance) => {
                self.age_by(distance);
                self.newer |= 1;
                self.highest = Some(counter);
                true
            }
            Verdict::Fill(age) => {
                self.set_age(age);
                true
            }
        }
    }

    /// H, the highest committed counter, or `None` while nothing is committed (C7 and C9
    /// canonical state).
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// The committed counters in (H − 256, H], ascending, H included; empty while nothing
    /// is committed (C7 canonical state, C9 `0x0E`'s window). It copies the two storage
    /// words and H, and allocates nothing; `.count()` on a clone gives the length C9 writes
    /// before the items.
    #[must_use]
    pub fn committed(&self) -> Committed {
        Committed {
            // Start at the oldest age that names a counter: min(H, 255), exactly.
            cursor: self.highest.map(|h| match u8::try_from(h) {
                Ok(age) => (h, age),
                Err(_) => (h, u8::MAX),
            }),
            newer: self.newer,
            older: self.older,
        }
    }

    /// Judges `counter` against the predicate, and says how a commit would record it.
    fn verdict(&self, counter: u64) -> Verdict {
        if counter >= COUNTER_LIMIT {
            return Verdict::Reject;
        }
        let Some(h) = self.highest else {
            return Verdict::First;
        };
        let distance = counter.abs_diff(h);
        if counter > h {
            return Verdict::Advance(distance);
        }
        // counter ≤ h, so distance = H − counter. c + W > H ⇔ distance < W ⇔ it fits a u8;
        // a distance of W or more is the predicate's second clause failing.
        match u8::try_from(distance) {
            Ok(age) if self.age_set(age) => Verdict::Reject,
            Ok(age) => Verdict::Fill(age),
            Err(_) => Verdict::Reject,
        }
    }

    /// The storage word holding an age's bit, and the bit's position in it.
    fn word(&self, age: u8) -> (u128, u32) {
        let bit = u32::from(age & 0x7F);
        if age & 0x80 == 0 {
            (self.newer, bit)
        } else {
            (self.older, bit)
        }
    }

    /// Whether counter H − `age` is committed.
    fn age_set(&self, age: u8) -> bool {
        let (word, bit) = self.word(age);
        word.unbounded_shr(bit) & 1 == 1
    }

    /// Records counter H − `age` as committed.
    fn set_age(&mut self, age: u8) {
        let mask = 1u128.unbounded_shl(u32::from(age & 0x7F));
        if age & 0x80 == 0 {
            self.newer |= mask;
        } else {
            self.older |= mask;
        }
    }

    /// Moves every bit `distance` ages older, as H rises by `distance` (≥ 1). Bits whose
    /// age reaches W or more are dropped: those counters fall to H − W or below.
    fn age_by(&mut self, distance: u64) {
        let Ok(d) = u8::try_from(distance) else {
            // H rises by W or more: every committed counter falls out of the window.
            self.newer = 0;
            self.older = 0;
            return;
        };
        // r = d mod 128. For d < 128 a `newer` bit at p moves to age p + d, which spills
        // into `older` bit p + d − 128 when p + d ≥ 128; rotating by r puts exactly those
        // bits in the low r positions. For d ≥ 128 every `newer` bit lands in `older` at
        // p + r, and every `older` bit leaves the window.
        let r = u32::from(d & 0x7F);
        if d & 0x80 == 0 {
            let spill = self.newer.rotate_left(r) & !u128::MAX.unbounded_shl(r);
            self.older = self.older.unbounded_shl(r) | spill;
            self.newer = self.newer.unbounded_shl(r);
        } else {
            self.older = self.newer.unbounded_shl(r);
            self.newer = 0;
        }
    }

    /// The representation invariant (module docs). Test and proof code assert it; the
    /// shipped code maintains it by construction.
    #[cfg(any(test, kani))]
    fn invariant(&self) -> bool {
        match self.highest {
            None => self.newer == 0 && self.older == 0,
            Some(h) => {
                h < COUNTER_LIMIT
                    && self.newer & 1 == 1
                    && match u8::try_from(h) {
                        // H ≥ 256: every age 0..=255 names a counter ≥ 0.
                        Err(_) => true,
                        Ok(hb) => {
                            // Ages above H must be clear. Within H's own word those are the
                            // bits above position H mod 128; the two shifts keep it total.
                            let r = u32::from(hb & 0x7F);
                            let above = u128::MAX.unbounded_shl(r).unbounded_shl(1);
                            if hb & 0x80 == 0 {
                                self.newer & above == 0 && self.older == 0
                            } else {
                                self.older & above == 0
                            }
                        }
                    }
            }
        }
    }
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

/// The committed counters in (H − 256, H], ascending ([`Window::committed`]). Each step
/// is a bit scan, not a search, so it costs the same for any window.
#[derive(Clone, Debug)]
pub struct Committed {
    /// H, and the oldest age still to visit (≤ H, so H − age never underflows); every older
    /// age has been visited. `None`: nothing (more) to yield.
    cursor: Option<(u64, u8)>,
    /// A copy of the window's `newer` word.
    newer: u128,
    /// A copy of the window's `older` word.
    older: u128,
}

impl Iterator for Committed {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        let (h, max_age) = self.cursor?;
        // Keep the ages ≤ max_age: in max_age's own word, bits 0..=max_age mod 128.
        let keep = !u128::MAX
            .unbounded_shl(u32::from(max_age & 0x7F))
            .unbounded_shl(1);
        let (older, newer) = if max_age & 0x80 == 0 {
            (0, self.newer & keep)
        } else {
            (self.older & keep, self.newer)
        };
        // The oldest remaining committed age is the highest set bit, older word first.
        let age = match (older.checked_ilog2(), newer.checked_ilog2()) {
            (Some(bit), _) => 0x80 | low_seven(bit),
            (None, Some(bit)) => low_seven(bit),
            (None, None) => {
                self.cursor = None;
                return None;
            }
        };
        // Age 0 (H itself) is the last; otherwise resume one age younger.
        self.cursor = age.checked_sub(1).map(|next| (h, next));
        // age ≤ max_age ≤ H, so this is exactly H − age.
        Some(h.abs_diff(u64::from(age)))
    }
}

/// A bit position in a `u128` (0..=127), as a `u8`. The mask makes the narrowing lossless.
fn low_seven(bit: u32) -> u8 {
    (bit & 0x7F) as u8
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
