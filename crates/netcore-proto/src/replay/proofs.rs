//! Kani harnesses for the replay window (CONTRACTS.md C11; SPEC §4.10 P1–P5), at the
//! shipped W = 256.
//!
//! **Method.** P1–P3 and P5 are one-step inductive proofs. [`any_valid_window`] is *any*
//! state satisfying the representation invariant ([`Window::invariant`], module docs of
//! `replay`); each step harness applies one symbolic `check` or `commit` with a symbolic
//! counter, and asserts that the invariant still holds and that the result (and, for a
//! commit, the new state) matches the set model. With the base harness (`new()` satisfies
//! the invariant and maps to the empty set), induction covers every reachable window and
//! every interleaving of checks and commits.
//!
//! **Abstraction function** ([`alpha`]): a window maps to (H, S), S being the committed
//! counters in (H − W, H]; membership is read straight off the representation, written apart
//! from the shipped code. The model's predicate ([`acceptable`]) is PROTOCOL
//! §Replay window verbatim on (H, S). It equals the predicate on the full history of
//! committed counters, because every counter the history holds beyond S is ≤ H − W, which
//! the second clause rejects; P1's harness carries that history argument explicitly.
//!
//! **Cover checks.** Every step harness covers a non-empty committed set, H > W, a committed
//! counter other than H in the `newer` word, one in the `older` word, all of those at once
//! with the oldest slot (age 255) set, and both results. Each must be satisfiable
//! (`tools/ci/kani.sh` fails otherwise), so the invariant is shown to admit real windows.
//! The covers are written inline in each harness: the script counts them per call site.
//!
//! This is proof code: it is never built outside Kani, and Kani itself checks every
//! arithmetic operation here for overflow.

use super::*;

/// Any window that satisfies the representation invariant.
fn any_valid_window() -> Window {
    let window = Window {
        highest: kani::any(),
        newer: kani::any(),
        older: kani::any(),
    };
    kani::assume(window.invariant());
    window
}

/// The abstraction function, as membership: x ∈ S, the committed counters in (H − W, H].
fn alpha(window: &Window, x: u64) -> bool {
    match window.highest {
        None => false,
        Some(h) => {
            x <= h && h - x < W && {
                let age = h - x;
                let word = if age < 128 {
                    window.newer
                } else {
                    window.older
                };
                (word >> (age % 128)) & 1 == 1
            }
        }
    }
}

/// The abstraction's H.
fn alpha_h(window: &Window) -> Option<u64> {
    window.highest
}

/// PROTOCOL §Replay window: c < 2⁵³ ∧ (nothing committed ∨ c + W > H) ∧ c ∉ S.
fn acceptable(window: &Window, c: u64) -> bool {
    c < COUNTER_LIMIT
        && match alpha_h(window) {
            None => true,
            Some(h) => c + W > h,
        }
        && !alpha(window, c)
}

/// The model's H after committing an acceptable c: max(H, c).
fn h_after_commit(pre: &Window, c: u64) -> u64 {
    match alpha_h(pre) {
        None => c,
        Some(h) => {
            if c > h {
                c
            } else {
                h
            }
        }
    }
}

/// The model's S after committing an acceptable c: (S ∪ {c}) ∩ (H' − W, H'].
fn alpha_after_commit(pre: &Window, c: u64, x: u64) -> bool {
    let h2 = h_after_commit(pre, c);
    x <= h2 && x + W > h2 && (x == c || alpha(pre, x))
}

/// The counters the window must refuse because they were committed at some time: those in
/// S, and (once something is committed) every counter ≤ H − W, which over-approximates the
/// committed history that has left S.
fn used(window: &Window, x: u64) -> bool {
    alpha(window, x)
        || match alpha_h(window) {
            None => false,
            Some(h) => h >= W && x <= h - W,
        }
}

/// Base case: `new()` satisfies the invariant and maps to (no H, ∅).
#[kani::proof]
fn base_new_is_valid_and_empty() {
    let window = Window::new();
    let x: u64 = kani::any();
    assert!(window.invariant());
    assert!(alpha_h(&window).is_none());
    assert!(!alpha(&window, x));
    assert!(window.check(x) == acceptable(&window, x));
    assert!(window.check(x) == (x < COUNTER_LIMIT));
}

/// P1: no counter is accepted twice, under any interleaving of check and commit. A used
/// counter (in S, or ≤ H − W) is refused, and stays used after any step; a successful
/// commit makes its counter used.
#[kani::proof]
fn p1_no_counter_accepted_twice() {
    let pre = any_valid_window();
    let c: u64 = kani::any();
    let x: u64 = kani::any();
    let do_commit: bool = kani::any();
    let mut post = pre.clone();
    let result = if do_commit {
        post.commit(c)
    } else {
        post.check(c)
    };

    kani::cover!(pre.highest.is_some());
    kani::cover!(matches!(pre.highest, Some(h) if h > W));
    kani::cover!(pre.newer & !1 != 0);
    kani::cover!(pre.older != 0);
    kani::cover!(
        matches!(pre.highest, Some(h) if h > W) && pre.newer & !1 != 0 && pre.older >> 127 == 1
    );
    kani::cover!(result);
    kani::cover!(!result);
    kani::cover!(do_commit && alpha(&pre, c) && c != pre.highest.unwrap_or_default());
    kani::cover!(do_commit && used(&pre, c) && !alpha(&pre, c));

    assert!(post.invariant());
    assert!(result == acceptable(&pre, c));
    if used(&pre, c) {
        assert!(!result);
    }
    if used(&pre, x) || (do_commit && result && x == c) {
        assert!(used(&post, x));
    }
}

/// P2: no false reject inside the window. A counter below 2⁵³, inside (H − W, ∞) or with
/// nothing committed, and not committed, is accepted by check and by commit.
#[kani::proof]
fn p2_no_false_reject_inside_the_window() {
    let pre = any_valid_window();
    let c: u64 = kani::any();
    let x: u64 = kani::any();
    let do_commit: bool = kani::any();
    let mut post = pre.clone();
    let result = if do_commit {
        post.commit(c)
    } else {
        post.check(c)
    };
    let inside = c < COUNTER_LIMIT
        && match pre.highest {
            None => true,
            Some(h) => c + W > h,
        }
        && !alpha(&pre, c);

    kani::cover!(pre.highest.is_some());
    kani::cover!(matches!(pre.highest, Some(h) if h > W));
    kani::cover!(pre.newer & !1 != 0);
    kani::cover!(pre.older != 0);
    kani::cover!(
        matches!(pre.highest, Some(h) if h > W) && pre.newer & !1 != 0 && pre.older >> 127 == 1
    );
    kani::cover!(result);
    kani::cover!(!result);
    kani::cover!(inside && matches!(pre.highest, Some(h) if c < h && h - c >= 128));
    kani::cover!(inside && matches!(pre.highest, Some(h) if c > h));

    assert!(post.invariant());
    assert!(result == acceptable(&pre, c));
    if inside {
        assert!(result);
        if do_commit {
            assert!(alpha(&post, c));
        }
    }
    // The state a probe sees changes only through a successful commit.
    if !(do_commit && result) {
        assert!(alpha(&post, x) == alpha(&pre, x));
    }
}

/// P3: every c ≤ H − W is rejected, by check and by commit, and changes nothing.
#[kani::proof]
fn p3_rejects_at_or_below_h_minus_w() {
    let pre = any_valid_window();
    let c: u64 = kani::any();
    let do_commit: bool = kani::any();
    let mut post = pre.clone();
    let result = if do_commit {
        post.commit(c)
    } else {
        post.check(c)
    };
    let below = matches!(pre.highest, Some(h) if h >= W && c <= h - W);

    kani::cover!(pre.highest.is_some());
    kani::cover!(matches!(pre.highest, Some(h) if h > W));
    kani::cover!(pre.newer & !1 != 0);
    kani::cover!(pre.older != 0);
    kani::cover!(
        matches!(pre.highest, Some(h) if h > W) && pre.newer & !1 != 0 && pre.older >> 127 == 1
    );
    kani::cover!(result);
    kani::cover!(!result);
    kani::cover!(below && do_commit && matches!(pre.highest, Some(h) if c == h - W));

    assert!(post.invariant());
    assert!(result == acceptable(&pre, c));
    if below {
        assert!(!result);
        assert!(post == pre);
    }
}

/// P5: equivalence with the set model. The result is the predicate on (H, S); a check
/// changes nothing; a successful commit moves (H, S) to (max(H, c), (S ∪ {c}) ∩ window),
/// and a refused one changes nothing.
#[kani::proof]
fn p5_step_matches_the_set_model() {
    let pre = any_valid_window();
    let c: u64 = kani::any();
    let x: u64 = kani::any();
    let do_commit: bool = kani::any();
    let mut post = pre.clone();
    let result = if do_commit {
        post.commit(c)
    } else {
        post.check(c)
    };

    kani::cover!(pre.highest.is_some());
    kani::cover!(matches!(pre.highest, Some(h) if h > W));
    kani::cover!(pre.newer & !1 != 0);
    kani::cover!(pre.older != 0);
    kani::cover!(
        matches!(pre.highest, Some(h) if h > W) && pre.newer & !1 != 0 && pre.older >> 127 == 1
    );
    kani::cover!(result);
    kani::cover!(!result);
    // Advances that keep bits, across the word boundary and within it.
    kani::cover!(
        do_commit
            && result
            && pre.older != 0
            && matches!(pre.highest, Some(h) if c > h && c - h < 128)
    );
    kani::cover!(
        do_commit && result && matches!(pre.highest, Some(h) if c > h && c - h >= 128 && c - h < W)
    );
    kani::cover!(do_commit && result && alpha_after_commit(&pre, c, x) && x != c && x < c);

    assert!(post.invariant());
    assert!(result == acceptable(&pre, c));
    if do_commit && result {
        assert!(alpha_h(&post) == Some(h_after_commit(&pre, c)));
        assert!(alpha(&post, x) == alpha_after_commit(&pre, c, x));
    } else {
        assert!(post == pre);
    }
}

/// P4: no panic or overflow for any u64, from any representation at all (the invariant is
/// not assumed), through checks and commits. Kani checks every arithmetic operation and
/// panic path on the way.
#[kani::proof]
fn p4_no_panic_for_any_u64() {
    let mut window = Window {
        highest: kani::any(),
        newer: kani::any(),
        older: kani::any(),
    };
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let first = window.check(a);
    let committed_a = window.commit(a);
    let committed_b = window.commit(b);
    let second = window.check(b);
    kani::cover!(first && committed_a && committed_b);
    kani::cover!(!second);
    let _ = (first, committed_a, committed_b, second, window.highest());
}

/// The canonical-state view, by induction over its cursor. `committed()` starts at the
/// oldest age that names a counter, min(H, 255), or yields nothing while nothing is
/// committed; and from any cursor age m ≤ min(H, 255), one `next()` returns the least
/// member of S at or above H − m (one always exists: H itself) and moves the cursor one age
/// younger than it, ending after H. So the view lists exactly S, ascending. Each step is
/// loop-free; Kani checks it for panics and overflow (P4).
#[kani::proof]
fn committed_view_step() {
    let window = any_valid_window();
    let view = window.committed();
    assert!(view.newer == window.newer && view.older == window.older);
    let Some(h) = window.highest else {
        let mut view = view;
        assert!(view.cursor.is_none());
        assert!(view.next().is_none());
        return;
    };
    let top: u8 = if h >= 255 { 255 } else { h as u8 };
    assert!(view.cursor == Some((h, top)));

    let m: u8 = kani::any();
    kani::assume(m <= top);
    let start = h - u64::from(m);
    let mut cursor = Committed {
        cursor: Some((h, m)),
        newer: window.newer,
        older: window.older,
    };
    let got = cursor.next();
    let y: u64 = kani::any();

    kani::cover!(matches!(got, Some(r) if r > start && r < h && h - r >= 128));
    kani::cover!(matches!(got, Some(r) if r > start && h - r < 128 && m >= 128));
    kani::cover!(got == Some(h) && window.older != 0);

    // H itself (age 0) is always committed and every cursor reaches it, so a live cursor
    // always yields; only a spent cursor (`None`) ends the view.
    assert!(got.is_some());
    if let Some(r) = got {
        assert!(start <= r && r <= h);
        assert!(alpha(&window, r));
        if start <= y && y < r {
            assert!(!alpha(&window, y));
        }
        if r == h {
            assert!(cursor.cursor.is_none());
            assert!(cursor.next().is_none());
        } else {
            assert!(cursor.cursor == Some((h, (h - r - 1) as u8)));
        }
    }
}

/// X5e: the v2 path. A short-header packet's counter reaches the window through P.10's
/// reconstruction against the window's own H, whatever the 16 wire bits and the key phase: for any
/// valid window, the check on what `reconstruct` returns is the predicate on that value, and a
/// counter the window has committed never passes twice. The harnesses above cover the window
/// itself, which v2 keeps unchanged (W = 256).
#[kani::proof]
fn v2_reconstruct_then_window() {
    use crate::types::Counter;
    use crate::wire::v2::reconstruct;

    let mut window = any_valid_window();
    let Some(h) = window.highest else {
        // P.10: no short-header packet arrives with an empty window.
        kani::assume(false);
        return;
    };
    let Ok(highest) = Counter::new(h) else {
        kani::assume(false);
        return;
    };
    let low: u16 = kani::any();
    let Ok(c) = reconstruct(low, highest) else {
        return;
    };
    let c = c.get();
    let accepted = window.check(c);
    assert!(accepted == acceptable(&window, c));
    kani::cover!(accepted);
    kani::cover!(!accepted);
    kani::cover!(accepted && c > h);
    kani::cover!(accepted && c < h);
    if accepted {
        assert!(window.commit(c));
        assert!(!window.check(c));
    }
}
