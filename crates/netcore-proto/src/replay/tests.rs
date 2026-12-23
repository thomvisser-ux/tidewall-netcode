//! Unit and property tests for the replay window: the C8 `replay-` minimum cases, the
//! representation invariant's positive controls, the canonical-state view, and a seeded
//! differential run against a set model that keeps the full history of committed counters.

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

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::*;

/// The PROTOCOL §Replay window predicate over the full history of committed counters.
#[derive(Default)]
struct Model {
    committed: BTreeSet<u64>,
}

impl Model {
    fn highest(&self) -> Option<u64> {
        self.committed.last().copied()
    }

    fn acceptable(&self, c: u64) -> bool {
        c < COUNTER_LIMIT
            && self
                .highest()
                .is_none_or(|h| u128::from(c) + u128::from(W) > u128::from(h))
            && !self.committed.contains(&c)
    }

    fn commit(&mut self, c: u64) -> bool {
        if self.acceptable(c) {
            self.committed.insert(c);
            true
        } else {
            false
        }
    }

    /// The committed counters in (H − W, H], ascending.
    fn window(&self) -> Vec<u64> {
        match self.highest() {
            None => Vec::new(),
            Some(h) => self
                .committed
                .iter()
                .copied()
                .filter(|&c| c + W > h)
                .collect(),
        }
    }
}

/// Asserts that the window and the model agree on H, the windowed set, the invariant, and
/// `check` for every counter near H (and the counter-limit edges).
fn assert_agrees(window: &Window, model: &Model) {
    assert!(window.invariant(), "invariant broken: {window:?}");
    assert_eq!(window.highest(), model.highest());
    assert_eq!(window.committed().collect::<Vec<_>>(), model.window());
    let h = model.highest().unwrap_or(0);
    let probes = (h.saturating_sub(W + 2)..=h.saturating_add(W + 2)).chain([
        0,
        COUNTER_LIMIT - 1,
        COUNTER_LIMIT,
        COUNTER_LIMIT + 1,
        u64::MAX,
    ]);
    for c in probes {
        assert_eq!(
            window.check(c),
            model.acceptable(c),
            "check({c}) at H = {h}"
        );
    }
}

/// Commits `c` on both, asserting the same result.
fn commit_both(window: &mut Window, model: &mut Model, c: u64) -> bool {
    let before = window.clone();
    let got = window.commit(c);
    assert_eq!(got, model.commit(c), "commit({c})");
    if !got {
        assert_eq!(*window, before, "a refused commit changed the window");
    }
    got
}

/// A populated window: H = `h`, with every third counter from H − 254 up committed (ages
/// in both storage words), plus H. H − 255, the oldest slot, stays free.
fn populated(h: u64) -> (Window, Model) {
    let mut window = Window::new();
    let mut model = Model::default();
    for c in (h - (W - 2)..h).step_by(3) {
        assert!(commit_both(&mut window, &mut model, c));
    }
    assert!(commit_both(&mut window, &mut model, h));
    assert_agrees(&window, &model);
    (window, model)
}

/// WP4-2: one counter limit. `replay::COUNTER_LIMIT` is `wire::COUNTER_LIMIT`, and it is
/// 2⁵³ (PROTOCOL §Keys, nonces and counters).
#[test]
fn counter_limit_is_one_constant_at_two_to_the_53() {
    assert_eq!(COUNTER_LIMIT, crate::wire::COUNTER_LIMIT);
    assert_eq!(crate::replay::COUNTER_LIMIT, crate::wire::COUNTER_LIMIT);
    assert_eq!(crate::wire::COUNTER_LIMIT, 1 << 53);
}

#[test]
fn new_is_empty_and_accepts_any_first_counter_below_the_limit() {
    let window = Window::new();
    assert!(window.invariant());
    assert_eq!(window.highest(), None);
    assert_eq!(window.committed().count(), 0);
    assert_eq!(window, Window::default());
    for c in [0, 1, W, COUNTER_LIMIT / 2, COUNTER_LIMIT - 1] {
        assert!(window.check(c), "{c}");
    }
    for c in [COUNTER_LIMIT, COUNTER_LIMIT + 1, u64::MAX] {
        assert!(!window.check(c), "{c}");
        let mut w = window.clone();
        assert!(!w.commit(c));
        assert_eq!(w, window);
    }
    assert_eq!(Window::W, 256);
}

/// replay-a: counters 2⁵³ − 1, 2⁵³, H − 255, H − 256 and H + 1000.
#[test]
fn replay_a_edges() {
    let (mut window, mut model) = populated(10_000);
    let h = 10_000;
    // H − 255 and H − 256: the window's oldest slot (free in `populated`) and the first
    // counter below it.
    assert!(!model.committed.contains(&(h - 255)));
    assert!(window.check(h - 255));
    assert!(!window.check(h - 256));
    assert!(commit_both(&mut window, &mut model, h - 255));
    assert!(!commit_both(&mut window, &mut model, h - 255));
    assert!(!commit_both(&mut window, &mut model, h - 256));
    assert_agrees(&window, &model);
    // H + 1000 advances the window past every committed counter.
    assert!(commit_both(&mut window, &mut model, h + 1000));
    assert_eq!(window.committed().collect::<Vec<_>>(), [h + 1000]);
    assert_agrees(&window, &model);
    // 2⁵³ − 1 is acceptable and commits; 2⁵³ never is.
    assert!(!commit_both(&mut window, &mut model, COUNTER_LIMIT));
    assert!(commit_both(&mut window, &mut model, COUNTER_LIMIT - 1));
    assert!(!commit_both(&mut window, &mut model, COUNTER_LIMIT));
    assert_agrees(&window, &model);
    // At H = 2⁵³ − 1 the same window edges hold.
    let h = COUNTER_LIMIT - 1;
    assert!(window.check(h - 255));
    assert!(!window.check(h - 256));
    assert!(!window.check(h));
}

/// replay-b: advances of 1, 63, 64, 65, 255, 256 and 257 from a populated window.
#[test]
fn replay_b_advances() {
    for d in [1, 63, 64, 65, 127, 128, 129, 255, 256, 257] {
        let h = 5_000;
        let (mut window, mut model) = populated(h);
        assert!(commit_both(&mut window, &mut model, h + d), "advance {d}");
        assert_agrees(&window, &model);
        // The counters that stayed inside the window are still refused; those that fell
        // out are refused by the window clause; the gap the advance opened is acceptable.
        for c in (h + d).saturating_sub(W + 1)..=h + d {
            assert_eq!(window.check(c), model.acceptable(c), "advance {d}, c {c}");
        }
    }
}

/// replay-c: a refused commit (check, check, commit returns true, commit returns false).
#[test]
fn replay_c_refused_commit() {
    let (mut window, mut model) = populated(700);
    let c = 699;
    assert!(window.check(c));
    assert!(window.check(c));
    assert!(commit_both(&mut window, &mut model, c));
    assert!(!commit_both(&mut window, &mut model, c));
    assert!(!window.check(c));
    // The same on an empty window.
    let mut window = Window::new();
    assert!(window.check(0));
    assert!(window.check(0));
    assert!(window.commit(0));
    assert!(!window.commit(0));
}

#[test]
fn committed_lists_the_window_ascending_near_zero() {
    let mut window = Window::new();
    let mut model = Model::default();
    for c in [5, 0, 3, 200, 254, 255, 128, 127, 1] {
        assert!(commit_both(&mut window, &mut model, c));
        assert_agrees(&window, &model);
    }
    assert_eq!(
        window.committed().collect::<Vec<_>>(),
        [0, 1, 3, 5, 127, 128, 200, 254, 255]
    );
    // H = 256 drops counter 0 (256 − 256), keeps 1.
    assert!(commit_both(&mut window, &mut model, 256));
    assert_eq!(window.committed().next(), Some(1));
    assert!(!window.check(0));
    assert_agrees(&window, &model);
}

/// Positive controls: the invariant must refuse each broken representation, or the Kani
/// harnesses that assume it would range over states the window can never reach.
#[test]
fn invariant_refuses_broken_states() {
    let broken = [
        // Bits with nothing committed.
        Window {
            highest: None,
            newer: 1,
            older: 0,
        },
        Window {
            highest: None,
            newer: 0,
            older: 1 << 127,
        },
        // H itself not committed.
        Window {
            highest: Some(1000),
            newer: 0b10,
            older: 0,
        },
        // H at the counter limit.
        Window {
            highest: Some(COUNTER_LIMIT),
            newer: 1,
            older: 0,
        },
        // A bit for a negative counter, in each word, at each edge of H's word.
        Window {
            highest: Some(5),
            newer: 1 | 1 << 6,
            older: 0,
        },
        Window {
            highest: Some(126),
            newer: 1 | 1 << 127,
            older: 0,
        },
        Window {
            highest: Some(127),
            newer: 1,
            older: 1,
        },
        Window {
            highest: Some(130),
            newer: 1,
            older: 1 << 3,
        },
        Window {
            highest: Some(254),
            newer: 1,
            older: 1 << 127,
        },
    ];
    for w in &broken {
        assert!(!w.invariant(), "{w:?}");
    }
    let valid = [
        Window::new(),
        Window {
            highest: Some(0),
            newer: 1,
            older: 0,
        },
        Window {
            highest: Some(127),
            newer: u128::MAX,
            older: 0,
        },
        Window {
            highest: Some(130),
            newer: 1,
            older: 0b111,
        },
        Window {
            highest: Some(255),
            newer: u128::MAX,
            older: u128::MAX,
        },
        Window {
            highest: Some(COUNTER_LIMIT - 1),
            newer: 1,
            older: 1 << 127,
        },
    ];
    for w in &valid {
        assert!(w.invariant(), "{w:?}");
    }
}

/// splitmix64: a seeded, dependency-free generator for the property runs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A counter biased toward the window's edges relative to the current H.
    fn counter(&mut self, h: Option<u64>) -> u64 {
        let h = h.unwrap_or(0);
        match self.below(16) {
            0 => [
                0,
                1,
                COUNTER_LIMIT - 1,
                COUNTER_LIMIT,
                COUNTER_LIMIT + 1,
                u64::MAX,
            ][self.below(6) as usize],
            1 => self.next(),
            2 => self.below(COUNTER_LIMIT),
            3 => h.saturating_add(self.below(1 << 20)),
            // Near H: inside, at and around both window edges.
            _ => (h + 300).saturating_sub(self.below(600)),
        }
    }
}

const PROPERTY_SEED: u64 = 0x5245_504C_4159_0001;

/// The window agrees with the full-history set model on every op of long random
/// sequences of checks and commits, and keeps its invariant throughout.
#[test]
fn differential_against_the_set_model() {
    let mut rng = SplitMix64(PROPERTY_SEED);
    for run in 0..48 {
        let mut window = Window::new();
        let mut model = Model::default();
        // Some runs start near the counter limit, so the top of the range is exercised.
        if run % 4 == 3 {
            let start = COUNTER_LIMIT - 1 - rng.below(4096);
            assert!(commit_both(&mut window, &mut model, start));
        }
        for _ in 0..3000 {
            let c = rng.counter(model.highest());
            if rng.below(3) == 0 {
                assert_eq!(window.check(c), model.acceptable(c), "run {run} check({c})");
            } else {
                commit_both(&mut window, &mut model, c);
            }
            assert!(window.invariant());
            assert_eq!(window.highest(), model.highest());
        }
        assert_agrees(&window, &model);
        // P1 over the whole history: no counter ever committed is acceptable again.
        for &c in &model.committed {
            assert!(!window.check(c), "run {run}: {c} accepted twice");
        }
    }
}

/// A dense run: counters drawn only from a small range around H, so most ops land inside
/// the window and on committed slots, with frequent small advances across both words.
#[test]
fn differential_dense_window() {
    let mut rng = SplitMix64(PROPERTY_SEED ^ 0xD);
    for _ in 0..32 {
        let mut window = Window::new();
        let mut model = Model::default();
        for step in 0..4000 {
            let h = model.highest().unwrap_or(1000);
            let c = (h + 8).saturating_sub(rng.below(270));
            commit_both(&mut window, &mut model, c);
            if step % 97 == 0 {
                assert_agrees(&window, &model);
            }
        }
        assert_agrees(&window, &model);
    }
}
