//! The relay's per-datagram decisions (CONTRACTS.md C10 › Impaired leg): loss, extra delay
//! and duplication, each a pure function of (seed, direction, key, copy index), so the same
//! seed makes the same decisions whatever the OS scheduling. The blackout is the exception:
//! it is anchored to a fragment but lasts 3 s on the relay's clock ([`crate::relay`]).

use crate::rand::mix64;

/// A direction through the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    /// Client → server.
    C2s,
    /// Server → client.
    S2c,
}

impl Direction {
    /// Its log name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C2s => "c2s",
            Self::S2c => "s2c",
        }
    }

    /// The other direction.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::C2s => Self::S2c,
            Self::S2c => Self::C2s,
        }
    }

    const fn tag(self) -> u64 {
        match self {
            Self::C2s => 0,
            Self::S2c => 1,
        }
    }
}

/// What identifies a datagram for its decisions (C10): a Data datagram's unwrapped
/// reliability seq; any other datagram's type and its ordinal among that type in that
/// direction, so extra ConnectRequest resends shift no later Disconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecisionKey {
    /// A Data datagram's unwrapped seq.
    Seq(u64),
    /// Any other datagram: its type byte and its 0-based ordinal.
    Ordinal {
        /// Byte 0.
        type_byte: u8,
        /// Its index among that type in that direction.
        ordinal: u64,
    },
}

impl DecisionKey {
    /// Its log form: `seq:<n>` or `type<t>#<n>`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Seq(s) => format!("seq:{s}"),
            Self::Ordinal { type_byte, ordinal } => format!("type{type_byte}#{ordinal}"),
        }
    }
}

/// One direction's impairment (C10, frozen at WP0): times in µs, probabilities in parts
/// per million.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Impairment {
    /// One-way delay.
    pub delay_us: u64,
    /// Independent loss.
    pub loss_ppm: u64,
    /// The share of datagrams delayed further (bounded reordering).
    pub reorder_ppm: u64,
    /// Their further delay is uniform in [0, this].
    pub reorder_max_us: u64,
    /// The share duplicated.
    pub duplicate_ppm: u64,
    /// The copy's further delay is uniform in [0, this].
    pub duplicate_max_us: u64,
    /// The one blackout of both directions, anchored to a fragment of the client's 1 MiB
    /// message; 0 for none.
    pub blackout_us: u64,
}

impl Impairment {
    /// C10's profile: 250 ms one way, 10% loss, 10% delayed a further 0–50 ms, 2% duplicated
    /// with the copy a further 0–50 ms late, one 3 s blackout.
    pub const C10: Self = Self {
        delay_us: 250_000,
        loss_ppm: 100_000,
        reorder_ppm: 100_000,
        reorder_max_us: 50_000,
        duplicate_ppm: 20_000,
        duplicate_max_us: 50_000,
        blackout_us: 3_000_000,
    };

    /// The clean leg: forward at once, decide nothing.
    pub const NONE: Self = Self {
        delay_us: 0,
        loss_ppm: 0,
        reorder_ppm: 0,
        reorder_max_us: 0,
        duplicate_ppm: 0,
        duplicate_max_us: 0,
        blackout_us: 0,
    };
}

/// One copy's fate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyDecision {
    /// Dropped by the loss draw (never for a Disconnect, never for a duplicate).
    pub lost: bool,
    /// Its delay from the relay's receipt.
    pub delay_us: u64,
    /// Copy 0 only: whether a duplicate (copy 1) follows.
    pub duplicate: bool,
}

/// What each draw decides; part of the hash input, so draws are independent.
#[derive(Clone, Copy)]
enum Purpose {
    Loss = 1,
    Reorder = 2,
    ReorderDelay = 3,
    Duplicate = 4,
    DuplicateDelay = 5,
}

/// The draw for (seed, direction, key, copy, purpose): 64 well-mixed bits.
fn draw(seed: u64, dir: Direction, key: DecisionKey, copy: u8, purpose: Purpose) -> u64 {
    let (kind, value) = match key {
        DecisionKey::Seq(s) => (0, s),
        DecisionKey::Ordinal { type_byte, ordinal } => {
            (u64::from(type_byte).wrapping_add(1), ordinal)
        }
    };
    let tag = (dir.tag() << 56) | (kind << 40) | (u64::from(copy) << 32) | purpose as u64;
    mix64(mix64(seed ^ mix64(tag)) ^ value)
}

fn bernoulli(bits: u64, ppm: u64) -> bool {
    bits % 1_000_000 < ppm
}

fn uniform(bits: u64, max: u64) -> u64 {
    max.checked_add(1).map_or(bits, |n| bits % n)
}

/// The decision for one copy (0 the datagram, 1 its duplicate). A Disconnect is never lost
/// (C10: it is never acknowledged, so its loss would fail a conforming run); it is still
/// delayed, reordered and duplicated.
#[must_use]
pub fn decide(
    seed: u64,
    imp: &Impairment,
    dir: Direction,
    key: DecisionKey,
    copy: u8,
    is_disconnect: bool,
) -> CopyDecision {
    let reorder = if bernoulli(draw(seed, dir, key, 0, Purpose::Reorder), imp.reorder_ppm) {
        uniform(
            draw(seed, dir, key, 0, Purpose::ReorderDelay),
            imp.reorder_max_us,
        )
    } else {
        0
    };
    let original = imp.delay_us.wrapping_add(reorder);
    if copy == 0 {
        CopyDecision {
            lost: !is_disconnect && bernoulli(draw(seed, dir, key, 0, Purpose::Loss), imp.loss_ppm),
            delay_us: original,
            duplicate: bernoulli(
                draw(seed, dir, key, 0, Purpose::Duplicate),
                imp.duplicate_ppm,
            ),
        }
    } else {
        CopyDecision {
            lost: false,
            delay_us: original.wrapping_add(uniform(
                draw(seed, dir, key, copy, Purpose::DuplicateDelay),
                imp.duplicate_max_us,
            )),
            duplicate: false,
        }
    }
}

/// The fewest fragments a 1 MiB message can have: a chunk is at most 1163 bytes (C10).
pub const BLACKOUT_FRAGMENT_BOUND: u64 = 902;

/// k, the fragment of the client's 1 MiB message whose first datagram starts the blackout:
/// drawn from the seed, below 902.
#[must_use]
pub fn blackout_fragment(seed: u64) -> u64 {
    mix64(seed ^ 0x0b1a_c0a7_0000_0000) % BLACKOUT_FRAGMENT_BOUND
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_are_pure_and_rates_match_c10() {
        let imp = Impairment::C10;
        let (mut lost, mut dup, mut late) = (0u64, 0u64, 0u64);
        let n = 200_000u64;
        for s in 1..=n {
            let key = DecisionKey::Seq(s);
            let d = decide(7, &imp, Direction::C2s, key, 0, false);
            assert_eq!(d, decide(7, &imp, Direction::C2s, key, 0, false));
            assert!((250_000..=300_000).contains(&d.delay_us));
            lost += u64::from(d.lost);
            dup += u64::from(d.duplicate);
            late += u64::from(d.delay_us > 250_000);
            let c = decide(7, &imp, Direction::C2s, key, 1, false);
            assert!(!c.lost && c.delay_us >= d.delay_us && c.delay_us <= d.delay_us + 50_000);
        }
        // Within 5% of the rate, relative.
        assert!(lost.abs_diff(n / 10) < n / 200, "loss {lost}");
        assert!(dup.abs_diff(n / 50) < n / 1000, "dup {dup}");
        assert!(late.abs_diff(n / 10) < n / 200, "reorder {late}");
    }

    #[test]
    fn directions_keys_copies_and_seeds_draw_independently() {
        let mut seen = std::collections::BTreeSet::new();
        let mut n = 0;
        for v in 0..2000u64 {
            for (seed, dir, key, copy) in [
                (1, Direction::C2s, DecisionKey::Seq(v), 0),
                (1, Direction::S2c, DecisionKey::Seq(v), 0),
                (2, Direction::C2s, DecisionKey::Seq(v), 0),
                (1, Direction::C2s, DecisionKey::Seq(v), 1),
                (
                    1,
                    Direction::C2s,
                    DecisionKey::Ordinal {
                        type_byte: 3,
                        ordinal: v,
                    },
                    0,
                ),
                (
                    1,
                    Direction::C2s,
                    DecisionKey::Ordinal {
                        type_byte: 4,
                        ordinal: v,
                    },
                    0,
                ),
            ] {
                for purpose in [Purpose::Loss, Purpose::Duplicate] {
                    seen.insert(draw(seed, dir, key, copy, purpose));
                    n += 1;
                }
            }
        }
        assert_eq!(seen.len(), n, "two inputs drew the same 64 bits");
    }

    #[test]
    fn a_disconnect_is_never_lost_and_the_clean_leg_decides_nothing() {
        for s in 0..10_000 {
            let key = DecisionKey::Ordinal {
                type_byte: 4,
                ordinal: s,
            };
            assert!(!decide(3, &Impairment::C10, Direction::C2s, key, 0, true).lost);
            let d = decide(
                3,
                &Impairment::NONE,
                Direction::S2c,
                DecisionKey::Seq(s),
                0,
                false,
            );
            assert_eq!(
                d,
                CopyDecision {
                    lost: false,
                    delay_us: 0,
                    duplicate: false
                }
            );
        }
    }

    #[test]
    fn the_blackout_fragment_is_below_902_and_varies() {
        let ks: std::collections::BTreeSet<u64> = (0..200).map(blackout_fragment).collect();
        assert!(ks.iter().all(|k| *k < 902));
        assert!(ks.len() > 150);
    }
}
