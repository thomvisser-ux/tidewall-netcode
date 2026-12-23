//! Kani harnesses for counter reconstruction (docs/m2/CONTRACTS.md C3v2; PROTOCOL v2 P.10). They
//! reach no AEAD: the build assert is off under Kani, and `reconstruct` is pure arithmetic.
//!
//! This is proof code: it is never built outside Kani, and Kani itself checks every arithmetic
//! operation here for overflow.

use super::*;
use crate::types::{COUNTER_LIMIT, Counter};

const PERIOD: u64 = 1 << 16;
const HALF: u64 = 1 << 15;

/// Any highest committed counter.
fn any_highest() -> Counter {
    let h: u64 = kani::any();
    kani::assume(h < COUNTER_LIMIT);
    match Counter::new(h) {
        Ok(c) => c,
        Err(_) => panic!("assumed below the limit"),
    }
}

/// Never panics; every result is below 2⁵³ and congruent to the wire value; and it lies in
/// (e − 2¹⁵, e + 2¹⁵], or above that only where the lower alias would be negative. A refusal
/// happens only when the window reaches 2⁵³.
#[kani::proof]
fn reconstruct_is_total_and_in_its_window() {
    let highest = any_highest();
    let low: u16 = kani::any();
    let e = highest.get() + 1;
    match reconstruct(low, highest) {
        Ok(c) => {
            let c = c.get();
            assert!(c < COUNTER_LIMIT);
            assert!(c % PERIOD == u64::from(low));
            assert!(c + HALF > e);
            assert!(c <= e + HALF || c < PERIOD);
            kani::cover!(c > e);
            kani::cover!(c < e);
            kani::cover!(c == e);
            kani::cover!(c > e + HALF);
            kani::cover!(c >= PERIOD && c + HALF == e + 1);
            kani::cover!(c == e + HALF);
        }
        Err(err) => {
            assert!(err == WireError::CounterTooLarge);
            assert!(e + HALF >= COUNTER_LIMIT);
            kani::cover!(true);
        }
    }
}

/// Uniqueness: any counter congruent to the wire value inside (e − 2¹⁵, e + 2¹⁵] is the result.
#[kani::proof]
fn reconstruct_returns_the_unique_counter_in_the_window() {
    let highest = any_highest();
    let e = highest.get() + 1;
    let candidate: u64 = kani::any();
    kani::assume(candidate < COUNTER_LIMIT);
    kani::assume(candidate + HALF > e);
    kani::assume(candidate <= e + HALF);
    let [b0, b1, ..] = candidate.to_le_bytes();
    let low = u16::from_le_bytes([b0, b1]);
    match reconstruct(low, highest) {
        Ok(c) => assert!(c.get() == candidate),
        Err(_) => panic!("a candidate below the limit is never refused"),
    }
    kani::cover!(candidate > e);
    kani::cover!(candidate < e);
}

/// Exactness under S2's bound (P.10): any counter a conforming sender seals, and the window would
/// accept, reconstructs to itself.
#[kani::proof]
fn reconstruct_is_exact_under_s2() {
    let highest = any_highest();
    let h = highest.get();
    let sent: u64 = kani::any();
    kani::assume(sent < COUNTER_LIMIT);
    kani::assume(sent < h + 1 + HALF); // S2.
    kani::assume(sent + 256 > h); // The replay predicate's second clause.
    let [b0, b1, ..] = sent.to_le_bytes();
    let low = u16::from_le_bytes([b0, b1]);
    match reconstruct(low, highest) {
        Ok(c) => assert!(c.get() == sent),
        Err(_) => panic!("a conforming counter is never refused"),
    }
    kani::cover!(sent > h);
    kani::cover!(sent < h);
    kani::cover!(sent == h);
    kani::cover!(h % PERIOD > PERIOD - 16 && sent > h);
}
