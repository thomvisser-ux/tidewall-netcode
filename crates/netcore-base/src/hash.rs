//! FNV-1a 32-bit (CONTRACTS.md C1; PROTOCOL §Determinism specification, state hash).
//! Owned by WP2. Total over its domain, so it has no error type.
//!
//! `h = seed`, then for each byte `h = (h ^ byte) · 0x01000193 mod 2³²`. The seed is the
//! standard offset basis unless one is supplied, so a hash can be continued over a further
//! chunk: `fnv1a32_seeded(fnv1a32(a), b) == fnv1a32(a ‖ b)`. Not a security primitive.

/// The FNV-1a 32-bit offset basis, the unseeded starting value.
pub const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// The FNV 32-bit prime.
pub const FNV_PRIME: u32 = 0x0100_0193;

/// FNV-1a 32-bit of `data`, from the standard offset basis.
#[must_use]
pub const fn fnv1a32(data: &[u8]) -> u32 {
    fnv1a32_seeded(FNV_OFFSET_BASIS, data)
}

/// FNV-1a 32-bit of `data`, starting from `seed` instead of the offset basis.
#[must_use]
pub const fn fnv1a32_seeded(seed: u32, data: &[u8]) -> u32 {
    let mut h = seed;
    let mut rest = data;
    while let [byte, tail @ ..] = rest {
        h = (h ^ *byte as u32).wrapping_mul(FNV_PRIME);
        rest = tail;
    }
    h
}

#[cfg(test)]
mod tests;
