//! The async log's digests (`PROTOCOL.md` › Async log, AL.4): SHA-256 behind a length-prefixed
//! ASCII domain tag. No key and no MAC: the chain detects divergence and is not tamper evidence
//! (async-log.md A7). The digest is the full 32 bytes and is compared in the clear.

use sha2::{Digest, Sha256};

/// A SHA-256 digest.
pub type Hash32 = [u8; 32];

/// A digest domain. The three tags are distinct and length-prefixed, so a preimage in one domain
/// is never a preimage in another (AL.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// `netcore.async.state`.
    State,
    /// `netcore.async.genesis`.
    Genesis,
    /// `netcore.async.entry`.
    Entry,
}

impl Domain {
    /// The preimage's prefix: `u8 len(tag) ‖ tag`.
    const fn prefix(self) -> &'static [u8] {
        match self {
            Self::State => b"\x13netcore.async.state",
            Self::Genesis => b"\x15netcore.async.genesis",
            Self::Entry => b"\x13netcore.async.entry",
        }
    }
}

/// `digest(tag, m)`, with `m` the concatenation of `parts`.
#[must_use]
pub fn digest(domain: Domain, parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(domain.prefix());
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `stateDigest(S)`, over the state's serialized bytes.
#[must_use]
pub fn state_digest(serialized: &[u8]) -> Hash32 {
    digest(Domain::State, &[serialized])
}

/// `genesisHash`, over the whole Genesis record.
#[must_use]
pub fn genesis_hash(record: &[u8]) -> Hash32 {
    digest(Domain::Genesis, &[record])
}

/// `entryHash`, over the previous head and the entry's bytes up to and excluding its hash.
#[must_use]
pub fn entry_hash(prev: &Hash32, record_without_hash: &[u8]) -> Hash32 {
    digest(Domain::Entry, &[prev, record_without_hash])
}
