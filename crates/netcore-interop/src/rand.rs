//! Randomness for the harness: the endpoints' entropy sources, and the generator the relay's
//! decisions and the property tests use.
//!
//! **Test grade, on purpose.** The interop endpoints run on loopback with test keys that
//! protect nothing, and netcore-interop takes no dependency beyond netcore-proto (C10), so
//! the "OS-backed" source is a SplitMix64 stream seeded from the standard library's
//! per-process random hash keys. It supplies counter starts, challenges, test token keys and
//! the limiter key; none of them guards anything outside the run. Every protocol draw is
//! logged (C10), so a replay never needs the stream again.

use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use netcore_proto::{Entropy, EntropyError};

/// SplitMix64 (Steele, Lea, Flood 2014): a 64-bit counter through a bijective finalizer.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// A generator starting from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix64(self.state)
    }
}

/// SplitMix64's finalizer: a bijection on u64 with full avalanche.
#[must_use]
pub const fn mix64(x: u64) -> u64 {
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A fresh 64-bit seed from the standard library's per-process random hash keys, mixed with
/// a process-wide counter so two seeds drawn in one process differ.
#[must_use]
pub fn fresh_seed() -> u64 {
    static DRAWN: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(DRAWN.fetch_add(1, Ordering::Relaxed));
    h.write_u32(std::process::id());
    h.finish()
}

/// The endpoints' entropy in a live run (see the module docs). It never refuses.
#[derive(Debug)]
pub struct RunEntropy {
    rng: SplitMix64,
}

impl RunEntropy {
    /// A stream from a fresh seed.
    #[must_use]
    pub fn new() -> Self {
        Self::from_seed(fresh_seed())
    }

    /// A stream from `seed` (tests).
    #[must_use]
    pub const fn from_seed(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
        }
    }
}

impl Default for RunEntropy {
    fn default() -> Self {
        Self::new()
    }
}

impl Entropy for RunEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for chunk in out.chunks_mut(8) {
            let word = self.rng.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(word) {
                *dst = src;
            }
        }
        Ok(())
    }
}

/// Wraps a source and records every draw it grants, so the driver can log the protocol
/// draws an endpoint call made (C10 › Logs).
#[derive(Debug)]
pub struct Recording<'a, E: ?Sized> {
    inner: &'a mut E,
    /// The draws granted, in order.
    pub draws: Vec<Vec<u8>>,
}

impl<'a, E: Entropy + ?Sized> Recording<'a, E> {
    /// A recorder around `inner`.
    pub fn new(inner: &'a mut E) -> Self {
        Self {
            inner,
            draws: Vec::new(),
        }
    }
}

impl<E: Entropy + ?Sized> Entropy for Recording<'_, E> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.inner.fill(out)?;
        self.draws.push(out.to_vec());
        Ok(())
    }
}

/// Replays logged draws in order. A draw whose length differs from the next logged one, or
/// a draw past the end, is refused: the replay has diverged, and the driver reports it.
#[derive(Debug, Default)]
pub struct Replayed {
    draws: VecDeque<Vec<u8>>,
}

impl Replayed {
    /// Queues one logged draw.
    pub fn push(&mut self, draw: Vec<u8>) {
        self.draws.push_back(draw);
    }

    /// Draws queued and not yet taken.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.draws.len()
    }
}

impl Entropy for Replayed {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        match self.draws.front() {
            Some(next) if next.len() == out.len() => {
                out.copy_from_slice(next);
                self.draws.pop_front();
                Ok(())
            }
            _ => Err(EntropyError::Refused),
        }
    }
}

/// FNV-1a 64 over `bytes`: the datagram digest that joins this crate's endpoint logs with
/// the relay's. Not a security digest; the logs also carry every received datagram whole.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_matches_the_reference() {
        // The first outputs for seed 1234567, from the published reference implementation.
        let mut g = SplitMix64::new(1_234_567);
        assert_eq!(g.next_u64(), 6_457_827_717_110_365_317);
        assert_eq!(g.next_u64(), 3_203_168_211_198_807_973);
    }

    #[test]
    fn replayed_draws_refuse_a_mismatch_and_consume_nothing() {
        let mut r = Replayed::default();
        r.push(vec![1, 2, 3]);
        let mut four = [0u8; 4];
        assert_eq!(r.fill(&mut four), Err(EntropyError::Refused));
        assert_eq!(r.pending(), 1);
        let mut three = [0u8; 3];
        assert_eq!(r.fill(&mut three), Ok(()));
        assert_eq!(three, [1, 2, 3]);
        assert_eq!(r.fill(&mut three), Err(EntropyError::Refused));
    }

    #[test]
    fn recording_logs_each_draw() {
        let mut src = RunEntropy::from_seed(9);
        let mut rec = Recording::new(&mut src);
        let mut a = [0u8; 24];
        rec.fill(&mut a).expect("never refuses");
        assert_eq!(rec.draws, vec![a.to_vec()]);
    }

    #[test]
    fn fnv1a64_matches_the_reference() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
