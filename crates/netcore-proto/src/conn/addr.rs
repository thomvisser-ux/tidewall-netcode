//! Policy addresses (CONTRACTS.md C7 `PolicyAddr`; SPEC §4.4 canonical addresses, §4.5
//! source accounting).
//!
//! The connection layer is generic over its address type `A`. A server's local policy needs
//! two things from an address, and nothing else:
//! - [`PolicyAddr::key_bytes`], the bytes the handshake limiter hashes under its policy key.
//!   They name the *source host*, never a port: every port of one host shares one share, so
//!   a multi-port flood gains nothing (WP-T 8). An IPv6 source is its /64, because one
//!   subscriber can hold a whole /64 (SPEC §4.5).
//! - [`PolicyAddr::prefix`], the source-prefix key for prefix accounting. It returns
//!   `PrefixKey::new`'s typed error for a length beyond the family's finest unit, rather
//!   than a bare `PrefixKey` (C7 writes the bare type), because a length is caller input and
//!   no value would be honest for an impossible one (erratum candidate).
//!
//! [`CanonicalAddr`] is the production address type: a [`SocketAddr`] built canonically
//! (SPEC §4.4). An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) becomes IPv4, so a dual-stack
//! socket's view of an IPv4 peer is the same address, with the same key bytes and the same
//! prefixes, as a plain IPv4 socket's view (WP-T review S2: a limiter must not be dodged, nor
//! every IPv4 peer lumped into one IPv6 /64, by the family a socket reports). The IPv6 flow
//! label is zeroed, and the scope ID is kept for link-local addresses only.

use core::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::PrefixKey;
use crate::types::PrefixKeyError;

/// What a server's local policy needs from an address (C7). Both methods are pure, and equal
/// addresses give equal results.
pub trait PolicyAddr {
    /// The canonical bytes the handshake limiter hashes under its policy key: the source host
    /// (port excluded), tagged with its family.
    fn key_bytes(&self) -> &[u8];

    /// The source-prefix key of the first `len` bits of the host address.
    ///
    /// # Errors
    /// [`PrefixKeyError::LengthTooLong`] for a `len` finer than the family's finest
    /// accounting unit: the IPv4 host (32) or, for [`CanonicalAddr`], the IPv6 /64 (SPEC
    /// §4.5: an IPv6 prefix is never finer than /64).
    fn prefix(&self, len: u8) -> Result<PrefixKey, PrefixKeyError>;
}

/// The family tag of an IPv4 [`CanonicalAddr`] in [`PolicyAddr::key_bytes`] and
/// [`PrefixKey::family`].
pub const FAMILY_V4: u8 = 4;
/// The family tag of an IPv6 [`CanonicalAddr`].
pub const FAMILY_V6: u8 = 6;
/// The finest IPv6 accounting unit, the /64 (SPEC §4.5), in bytes.
const FINEST_V6_BYTES: usize = 8;
/// The longest key: the IPv6 tag and eight bytes of /64.
const KEY_LEN: usize = 9;

/// A socket address in SPEC §4.4's canonical form, the production [`PolicyAddr`].
///
/// Equality and order are those of the canonical [`SocketAddr`], so an IPv4-mapped IPv6
/// address and the IPv4 address it maps are one peer to the state gate as well as to the
/// policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalAddr {
    addr: SocketAddr,
    /// `key_bytes`, precomputed so it can be borrowed; a function of `addr`.
    key: [u8; KEY_LEN],
    key_len: u8,
}

impl CanonicalAddr {
    /// The canonical form of `addr` (SPEC §4.4). Total: every socket address has one.
    #[must_use]
    pub fn new(addr: SocketAddr) -> Self {
        let addr = canonical(addr);
        let mut key = [0u8; KEY_LEN];
        let key_len = match addr {
            SocketAddr::V4(v4) => {
                for (dst, src) in key
                    .iter_mut()
                    .zip(core::iter::once(FAMILY_V4).chain(v4.ip().octets()))
                {
                    *dst = src;
                }
                5
            }
            SocketAddr::V6(v6) => {
                for (dst, src) in key
                    .iter_mut()
                    .zip(core::iter::once(FAMILY_V6).chain(v6.ip().octets().into_iter().take(8)))
                {
                    *dst = src;
                }
                9
            }
        };
        Self { addr, key, key_len }
    }

    /// The canonical socket address.
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl From<SocketAddr> for CanonicalAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::new(addr)
    }
}

impl From<CanonicalAddr> for SocketAddr {
    fn from(addr: CanonicalAddr) -> Self {
        addr.addr
    }
}

impl PolicyAddr for CanonicalAddr {
    fn key_bytes(&self) -> &[u8] {
        let (key, _) = self.key.split_at(usize::from(self.key_len));
        key
    }

    fn prefix(&self, len: u8) -> Result<PrefixKey, PrefixKeyError> {
        match self.addr {
            SocketAddr::V4(v4) => PrefixKey::new(FAMILY_V4, &v4.ip().octets(), len),
            SocketAddr::V6(v6) => {
                let octets = v6.ip().octets();
                let (slash64, _) = octets.split_at(FINEST_V6_BYTES);
                PrefixKey::new(FAMILY_V6, slash64, len)
            }
        }
    }
}

/// SPEC §4.4's canonical form.
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, v6.port())),
            None => {
                let scope = if v6.ip().is_unicast_link_local() {
                    v6.scope_id()
                } else {
                    0
                };
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, scope))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "test code: a failed expectation is the test failing"
    )]

    use core::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4(a: [u8; 4], port: u16) -> CanonicalAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(a), port)).into()
    }

    fn v6(ip: Ipv6Addr, port: u16, flow: u32, scope: u32) -> CanonicalAddr {
        SocketAddr::V6(SocketAddrV6::new(ip, port, flow, scope)).into()
    }

    #[test]
    fn ipv4_mapped_canonicalizes_to_ipv4_byte_for_byte() {
        let plain = v4([203, 0, 113, 7], 4000);
        let mapped = v6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped(), 4000, 9, 3);
        assert_eq!(mapped, plain);
        assert_eq!(mapped.socket_addr(), plain.socket_addr());
        assert_eq!(mapped.key_bytes(), plain.key_bytes());
        assert_eq!(plain.key_bytes(), &[FAMILY_V4, 203, 0, 113, 7]);
        for len in 0..=32 {
            assert_eq!(mapped.prefix(len), plain.prefix(len));
        }
        // Two mapped IPv4 hosts are two sources, not one IPv6 /64 (WP-T review S2).
        let other = v6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped(), 4000, 0, 0);
        assert_ne!(other.key_bytes(), mapped.key_bytes());
        assert_eq!(other.key_bytes()[0], FAMILY_V4);
    }

    #[test]
    fn key_bytes_name_the_host_never_the_port() {
        assert_eq!(
            v4([1, 2, 3, 4], 1).key_bytes(),
            v4([1, 2, 3, 4], 2).key_bytes()
        );
        assert_ne!(v4([1, 2, 3, 4], 1), v4([1, 2, 3, 4], 2));
        assert_ne!(
            v4([1, 2, 3, 4], 1).key_bytes(),
            v4([1, 2, 3, 5], 1).key_bytes()
        );
    }

    #[test]
    fn ipv6_keys_by_its_64_and_zeroes_the_flow_label() {
        let a = v6("2001:db8:1:2:aaaa::1".parse().unwrap(), 9, 0, 0);
        let b = v6(
            "2001:db8:1:2:bbbb:cccc:dddd:eeee".parse().unwrap(),
            10,
            0,
            0,
        );
        let c = v6("2001:db8:1:3::1".parse().unwrap(), 9, 0, 0);
        assert_eq!(a.key_bytes(), b.key_bytes());
        assert_ne!(a.key_bytes(), c.key_bytes());
        assert_eq!(
            a.key_bytes(),
            &[FAMILY_V6, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]
        );
        let flowed = v6("2001:db8:1:2:aaaa::1".parse().unwrap(), 9, 0xABCDE, 0);
        assert_eq!(flowed, a);
    }

    #[test]
    fn scope_is_kept_for_link_local_only() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_ne!(v6(ll, 1, 0, 3), v6(ll, 1, 0, 4));
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(v6(global, 1, 0, 3), v6(global, 1, 0, 4));
        let SocketAddr::V6(s) = v6(global, 1, 7, 3).socket_addr() else {
            panic!("an IPv6 address stays IPv6")
        };
        assert_eq!((s.flowinfo(), s.scope_id()), (0, 0));
    }

    #[test]
    fn prefix_refuses_lengths_finer_than_the_family_unit() {
        let a = v4([10, 20, 30, 40], 1);
        assert_eq!(
            a.prefix(24).unwrap(),
            v4([10, 20, 30, 99], 7).prefix(24).unwrap()
        );
        assert_eq!(a.prefix(33), Err(PrefixKeyError::LengthTooLong));
        let b = v6("2001:db8:1:2::1".parse().unwrap(), 1, 0, 0);
        assert_eq!(b.prefix(64).unwrap().family(), FAMILY_V6);
        assert_eq!(b.prefix(65), Err(PrefixKeyError::LengthTooLong));
        assert_eq!(
            b.prefix(48).unwrap(),
            v6("2001:db8:1:ffff::9".parse().unwrap(), 2, 0, 0)
                .prefix(48)
                .unwrap()
        );
    }
}
