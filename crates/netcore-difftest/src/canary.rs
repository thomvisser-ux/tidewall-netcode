//! The two planted divergences of the canary build (CONTRACTS.md C9 › Liveness).
//!
//! A build with `--cfg netcore_canary` plants them on the Rust side, so every campaign,
//! smoke run and corpus replay on that build must report them, which proves the comparison
//! is live. The planting rule is compiled into every build: the corpus test uses it to
//! prove, on each OS, that the comparator catches both canaries of every target.
//!
//! - **Verdict canary.** For a payload whose last byte is `0xA5`: for a trace payload that
//!   parses and has at least one event, the first event's code c becomes c XOR 1;
//!   otherwise accept and reject swap.
//! - **Output canary.** For a payload whose last byte is `0x5A`: the verdict and every event
//!   code are left alone, and the last output byte that is not an event code is XORed with
//!   `0x01`. A payload whose output has no such byte is left alone.
//!
//! `0x0C` counts as a trace target here (decided): each op is an event and its result
//! byte its code, so its verdict canary flips the first result and its output canary the
//! last.

use crate::target::{Class, Target, Verdict};
use crate::traces::Marks;

/// The last payload byte that plants the verdict canary.
pub const VERDICT_BYTE: u8 = 0xA5;
/// The last payload byte that plants the output canary.
pub const OUTPUT_BYTE: u8 = 0x5A;

/// Which canary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Canary {
    /// On the verdict, or the first event's code.
    Verdict,
    /// On the output bytes alone.
    Output,
}

/// A planted canary and the verdict it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planted {
    /// Which canary.
    pub canary: Canary,
    /// The verdict with the divergence planted.
    pub verdict: Verdict,
}

/// The canary a canary build plants for this request, given the honest verdict and where
/// its output's codes and fields lie; `None` when the payload plants none.
#[must_use]
pub fn plant(target: Target, payload: &[u8], honest: &Verdict, marks: Marks) -> Option<Planted> {
    match payload.last().copied() {
        Some(VERDICT_BYTE) => {
            let verdict = match (target.is_trace(), honest.class, marks.first_code) {
                (true, Class::Accept, Some(at)) => flip(honest, at)?,
                (_, Class::Accept, _) => Verdict::reject(),
                (_, Class::Reject, _) => Verdict {
                    class: Class::Accept,
                    output: honest.output.clone(),
                },
                // The Rust side never answers oracle_error.
                (_, Class::OracleError, _) => return None,
            };
            Some(Planted {
                canary: Canary::Verdict,
                verdict,
            })
        }
        Some(OUTPUT_BYTE) => {
            if honest.class != Class::Accept {
                return None;
            }
            Some(Planted {
                canary: Canary::Output,
                verdict: flip(honest, marks.last_field?)?,
            })
        }
        _ => None,
    }
}

/// `honest` with the output byte at `at` XORed with 1.
fn flip(honest: &Verdict, at: usize) -> Option<Verdict> {
    let mut v = honest.clone();
    let b = v.output.get_mut(at)?;
    *b ^= 0x01;
    Some(v)
}
