//! Entropy (CONTRACTS.md C2). Owned by WP0.
//!
//! Drivers supply the OS-backed implementation. Each endpoint holds two instances: the
//! protocol stream, drawn only as C7 lists, and a policy instance for local-policy
//! secrets, so policy draws never shift the protocol stream.

use core::fmt;

use netcore_base::ErrorCode;

/// A source of random bytes. A failed draw consumes nothing.
pub trait Entropy {
    /// Fills `out` entirely.
    ///
    /// # Errors
    /// [`EntropyError`] when the source cannot supply `out.len()` bytes; nothing is
    /// consumed.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError>;
}

impl<E: Entropy + ?Sized> Entropy for &mut E {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        (**self).fill(out)
    }
}

/// An entropy failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyError {
    /// A finite stream holds fewer bytes than the draw (the C2 test source).
    Refused,
    /// The operating system's source failed.
    Unavailable,
}

impl ErrorCode for EntropyError {
    fn code(&self) -> u16 {
        match self {
            Self::Refused => 0x1100,
            Self::Unavailable => 0x1101,
        }
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refused => "entropy draw refused: stream exhausted",
            Self::Unavailable => "entropy source unavailable",
        })
    }
}

impl core::error::Error for EntropyError {}

#[cfg(any(test, feature = "test-hooks"))]
pub use test_source::TestEntropy;

#[cfg(any(test, feature = "test-hooks"))]
mod test_source {
    use alloc::vec::Vec;

    use super::{Entropy, EntropyError};

    /// C2's seeded test source (test only): a finite byte stream. A draw longer than what
    /// remains is refused and consumes nothing. It is separate from `Xoshiro128ss`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TestEntropy {
        /// The bytes not yet drawn; a draw removes them from the front.
        unread: Vec<u8>,
    }

    impl TestEntropy {
        /// A stream of exactly these bytes (C9 `0x0E` protocol streams).
        #[must_use]
        pub fn from_bytes(bytes: &[u8]) -> Self {
            Self {
                unread: bytes.to_vec(),
            }
        }

        /// A stream of `len` bytes expanded from `seed` by splitmix64 (C9 `0x0E` policy
        /// streams), each output written little-endian.
        #[must_use]
        pub fn from_seed(seed: u64, len: usize) -> Self {
            let mut stream = Vec::with_capacity(len);
            let mut x = seed;
            while stream.len() < len {
                x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                for b in z.to_le_bytes() {
                    if stream.len() < len {
                        stream.push(b);
                    }
                }
            }
            Self { unread: stream }
        }

        /// The bytes not yet drawn.
        #[must_use]
        pub fn remaining(&self) -> usize {
            self.unread.len()
        }
    }

    impl Entropy for TestEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
            let src = self.unread.get(..out.len()).ok_or(EntropyError::Refused)?;
            out.copy_from_slice(src);
            self.unread.drain(..out.len());
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn refused_draw_consumes_nothing() {
            let mut e = TestEntropy::from_bytes(&[1, 2, 3]);
            let mut two = [0u8; 2];
            assert_eq!(e.fill(&mut two), Ok(()));
            assert_eq!(two, [1, 2]);
            assert_eq!(e.fill(&mut two), Err(EntropyError::Refused));
            assert_eq!(e.remaining(), 1);
            let mut one = [0u8; 1];
            assert_eq!(e.fill(&mut one), Ok(()));
            assert_eq!(one, [3]);
        }

        #[test]
        fn seeded_stream_has_the_requested_length_and_is_deterministic() {
            let a = TestEntropy::from_seed(7, 13);
            assert_eq!(a.remaining(), 13);
            assert_eq!(a, TestEntropy::from_seed(7, 13));
            assert_ne!(a, TestEntropy::from_seed(8, 13));
        }
    }
}
