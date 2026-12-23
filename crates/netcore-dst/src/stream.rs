//! The stream layout (docs/m2/CONTRACTS.md C16 › Streams). Owned by M2-WP0 (the port
//! baseline).
//!
//! Every random draw in a run comes from a named xoshiro128\*\* stream
//! (`netcore_base::rng::Xoshiro128ss`, seeded by its splitmix32 expansion) whose 32-bit seed
//! is FNV-1a 32 over an encoding of the run seed and the stream's identity:
//!
//! - **A directed link** src → dst, exactly as TS's `SimNetwork` (`linkStreamSeed`,
//!   `ts/src/net/simulated.ts`): `u32le(seed) ‖ u32le(len src) ‖ src ‖ u32le(len dst) ‖ dst`,
//!   the names as UTF-8. So the same seed gives the same link draws in both harnesses.
//! - **Every other stream** (M2PREP-C3): `u32le(seed) ‖ u32le(0xFFFF_FFFF) ‖ u8 kind ‖
//!   u32le(len node) ‖ node`. Bytes 4..8 of a link encoding are `len src`, at most
//!   [`NodeName::MAX_LEN`], so no non-link encoding equals a link encoding, and the kind
//!   byte keeps the kinds apart. Distinct encodings can still collide in 32 bits; the
//!   network refuses a non-link stream whose seed equals another stream's in the run
//!   ([`crate::DstError::StreamCollision`]), while two links that collide draw correlated
//!   sequences, as in TS.

use netcore_base::hash::fnv1a32;

use crate::NodeName;

/// A non-link stream's kind (C16 › Streams). The byte values are part of the layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StreamKind {
    /// The node's clock faults (drift and steps; drawn from M2-WP20 on, reserved now so
    /// adding them shifts no other stream).
    Clock = 0,
    /// The endpoint's protocol entropy (C2, C7 › Protocol entropy draws).
    ProtocolEntropy = 1,
    /// The endpoint's policy entropy (C7 › Policy entropy).
    PolicyEntropy = 2,
    /// The server node's token key and the token nonces it issues (M2PREP-P3).
    TokenKeys = 3,
    /// The node's driver: bot inputs and any other harness choice.
    Driver = 4,
}

/// The seed of directed link `src` → `dst`'s stream: TS's `linkStreamSeed(seed, src, dst)`.
#[must_use]
pub fn link_stream_seed(seed: u32, src: &NodeName, dst: &NodeName) -> u32 {
    let mut bytes = Vec::with_capacity(12 + 2 * NodeName::MAX_LEN);
    bytes.extend_from_slice(&seed.to_le_bytes());
    bytes.extend_from_slice(&src.len32().to_le_bytes());
    bytes.extend_from_slice(src.as_bytes());
    bytes.extend_from_slice(&dst.len32().to_le_bytes());
    bytes.extend_from_slice(dst.as_bytes());
    fnv1a32(&bytes)
}

/// The seed of `node`'s stream of kind `kind`.
#[must_use]
pub fn stream_seed(seed: u32, kind: StreamKind, node: &NodeName) -> u32 {
    let mut bytes = Vec::with_capacity(13 + NodeName::MAX_LEN);
    bytes.extend_from_slice(&seed.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.push(kind as u8);
    bytes.extend_from_slice(&node.len32().to_le_bytes());
    bytes.extend_from_slice(node.as_bytes());
    fnv1a32(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcore_base::rng::Xoshiro128ss;

    fn n(s: &str) -> NodeName {
        NodeName::new(s).unwrap()
    }

    /// Anchors computed by TS (`linkStreamSeed`, then `rngNext(rngSeed(seed))`) at
    /// main a64889e, so a change to either side's layout fails here.
    #[test]
    fn link_streams_match_ts() {
        for (seed, src, dst, want, first) in [
            (1, "server", "client-0", 0xf947_38e3_u32, 0x00f2_1d9d_u32),
            (1, "client-0", "server", 0x92a6_e0ab, 0x2801_b1e0),
            (7, "a", "bc", 0x8682_4213, 0xf23b_7cf1),
            (7, "ab", "c", 0x0857_0cb3, 0xde59_ff59),
        ] {
            let got = link_stream_seed(seed, &n(src), &n(dst));
            assert_eq!(got, want, "{seed} {src} -> {dst}");
            assert_eq!(
                Xoshiro128ss::seed(got).next(),
                first,
                "{seed} {src} -> {dst}"
            );
        }
    }

    #[test]
    fn non_link_streams_differ_from_links_and_from_each_other() {
        let names = ["server", "client-0", "client-1"];
        let mut seeds = Vec::new();
        for a in names {
            for b in names {
                if a != b {
                    seeds.push(link_stream_seed(1, &n(a), &n(b)));
                }
            }
            for kind in [
                StreamKind::Clock,
                StreamKind::ProtocolEntropy,
                StreamKind::PolicyEntropy,
                StreamKind::TokenKeys,
                StreamKind::Driver,
            ] {
                seeds.push(stream_seed(1, kind, &n(a)));
            }
        }
        let all = seeds.len();
        seeds.sort_unstable();
        seeds.dedup();
        assert_eq!(seeds.len(), all, "two streams share a seed");
    }

    #[test]
    fn names_are_bounded() {
        assert_eq!(NodeName::new(""), Err(crate::DstError::InvalidName));
        assert!(NodeName::new(&"x".repeat(NodeName::MAX_LEN)).is_ok());
        assert_eq!(
            NodeName::new(&"x".repeat(NodeName::MAX_LEN + 1)),
            Err(crate::DstError::InvalidName)
        );
    }
}
