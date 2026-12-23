//! `addr` and `addrSet` (PROTOCOL v2 H.2). A value of either type satisfies H.2's rules, so a bad
//! one cannot reach the key schedule, the cookie or a blob.

use core::fmt;
use core::net::{IpAddr, Ipv6Addr, SocketAddr};

use netcore_base::ErrorCode;
use netcore_base::codec::{Reader, Writer};

use super::WireError;

/// The largest `addr`: family 7, a 16-byte address, a scope ID and a port.
pub const MAX_ADDR_LEN: usize = 23;
/// The largest `addrSet`: the count and one address of each family.
pub const MAX_ADDR_SET_LEN: usize = 27;

/// Family 4: a 4-byte IPv4 address.
const FAMILY_V4: u8 = 4;
/// Family 6: a 16-byte IPv6 address.
const FAMILY_V6: u8 = 6;
/// Family 7: a 16-byte link-local IPv6 address and a scope ID, sources only.
const FAMILY_LINK_LOCAL: u8 = 7;

/// An H.2 rule an address or address set broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    /// A family other than 4, 6 or (sources only) 7.
    Family,
    /// An address-set count outside 1..2.
    Count,
    /// A repeated or descending family in an address set.
    FamilyOrder,
    /// Unequal ports in an address set.
    UnequalPorts,
    /// Port 0.
    PortZero,
    /// The unspecified address.
    Unspecified,
    /// An address in the wrong family: family 6 holding an IPv4-mapped (`::ffff:0:0/96`) or
    /// link-local (`fe80::/10`) address, or family 7 holding one that is not link-local.
    NotCanonical,
}

impl ErrorCode for AddrError {
    fn code(&self) -> u16 {
        match self {
            Self::Family => 0x1240,
            Self::Count => 0x1241,
            Self::FamilyOrder => 0x1242,
            Self::UnequalPorts => 0x1243,
            Self::PortZero => 0x1244,
            Self::Unspecified => 0x1245,
            Self::NotCanonical => 0x1246,
        }
    }
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Family => "address family not allowed here",
            Self::Count => "address set count outside 1..2",
            Self::FamilyOrder => "address set family repeated or descending",
            Self::UnequalPorts => "address set ports unequal",
            Self::PortZero => "port 0",
            Self::Unspecified => "unspecified address",
            Self::NotCanonical => "address in the wrong family",
        })
    }
}

impl core::error::Error for AddrError {}

/// Whether `ip` is in `fe80::/10`.
const fn is_link_local(ip: &[u8; 16]) -> bool {
    let [b0, b1, ..] = *ip;
    b0 == 0xFE && b1 & 0xC0 == 0x80
}

/// Whether `ip` may be family 6: neither IPv4-mapped (`::ffff:0:0/96`) nor link-local (PROTOCOL v2
/// H.2, SPEC §4.4).
const fn is_canonical_v6(ip: &[u8; 16]) -> bool {
    let is_mapped = matches!(ip, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, ..]);
    !is_mapped && !is_link_local(ip)
}

/// An address's host part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Host {
    V4([u8; 4]),
    V6([u8; 16]),
    LinkLocal([u8; 16], u32),
}

/// An `addr` (PROTOCOL v2 H.2): a specified address and a non-zero port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Addr {
    host: Host,
    port: u16,
}

impl Addr {
    /// A family 4 address.
    ///
    /// # Errors
    /// [`AddrError::Unspecified`] or [`AddrError::PortZero`].
    pub fn v4(ip: [u8; 4], port: u16) -> Result<Self, AddrError> {
        Self::checked(Host::V4(ip), port)
    }

    /// A family 6 address.
    ///
    /// # Errors
    /// [`AddrError::Unspecified`], [`AddrError::NotCanonical`] for an IPv4-mapped or link-local
    /// address, or [`AddrError::PortZero`].
    pub fn v6(ip: [u8; 16], port: u16) -> Result<Self, AddrError> {
        Self::checked(Host::V6(ip), port)
    }

    /// A family 7 address: link-local, with its scope ID.
    ///
    /// # Errors
    /// [`AddrError::Unspecified`], [`AddrError::NotCanonical`] for an address that is not
    /// link-local, or [`AddrError::PortZero`].
    pub fn link_local(ip: [u8; 16], scope_id: u32, port: u16) -> Result<Self, AddrError> {
        Self::checked(Host::LinkLocal(ip, scope_id), port)
    }

    fn checked(host: Host, port: u16) -> Result<Self, AddrError> {
        let unspecified = match &host {
            Host::V4(ip) => *ip == [0; 4],
            Host::V6(ip) | Host::LinkLocal(ip, _) => *ip == [0; 16],
        };
        if unspecified {
            return Err(AddrError::Unspecified);
        }
        let canonical = match &host {
            Host::V4(_) => true,
            Host::V6(ip) => is_canonical_v6(ip),
            Host::LinkLocal(ip, _) => is_link_local(ip),
        };
        if !canonical {
            return Err(AddrError::NotCanonical);
        }
        if port == 0 {
            return Err(AddrError::PortZero);
        }
        Ok(Self { host, port })
    }

    /// The canonical `addr` of a socket address (SPEC §4.4; PROTOCOL v2 H.2): an IPv4-mapped
    /// address is family 4, the flow label is dropped, and the scope ID is kept only for a
    /// link-local address.
    ///
    /// # Errors
    /// [`AddrError::Unspecified`] or [`AddrError::PortZero`].
    pub fn from_socket(addr: SocketAddr) -> Result<Self, AddrError> {
        let port = addr.port();
        match addr {
            SocketAddr::V4(v4) => Self::v4(v4.ip().octets(), port),
            SocketAddr::V6(v6) => {
                let ip: &Ipv6Addr = v6.ip();
                match ip.to_ipv4_mapped() {
                    Some(mapped) => Self::v4(mapped.octets(), port),
                    None if ip.is_unicast_link_local() => {
                        Self::link_local(ip.octets(), v6.scope_id(), port)
                    }
                    None => Self::v6(ip.octets(), port),
                }
            }
        }
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The host as an IP address; a link-local scope ID is not part of it.
    #[must_use]
    pub fn ip(&self) -> IpAddr {
        match self.host {
            Host::V4(ip) => IpAddr::from(ip),
            Host::V6(ip) | Host::LinkLocal(ip, _) => IpAddr::from(ip),
        }
    }

    /// The scope ID of a family 7 address.
    #[must_use]
    pub const fn scope_id(&self) -> Option<u32> {
        match self.host {
            Host::LinkLocal(_, scope) => Some(scope),
            _ => None,
        }
    }

    /// Writes the `addr` encoding.
    ///
    /// # Errors
    /// [`WireError::BufferTooSmall`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), WireError> {
        match &self.host {
            Host::V4(ip) => {
                w.write_u8(FAMILY_V4)?;
                w.write_bytes(ip)?;
            }
            Host::V6(ip) => {
                w.write_u8(FAMILY_V6)?;
                w.write_bytes(ip)?;
            }
            Host::LinkLocal(ip, scope) => {
                w.write_u8(FAMILY_LINK_LOCAL)?;
                w.write_bytes(ip)?;
                w.write_u32(*scope)?;
            }
        }
        w.write_u16(self.port)?;
        Ok(())
    }

    /// Reads an `addr` of any family (sources: family 7 allowed).
    ///
    /// # Errors
    /// [`WireError::Codec`] when truncated, and [`WireError::Addr`] for H.2's rules.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let family = r.read_u8()?;
        let host = match family {
            FAMILY_V4 => Host::V4(r.read_array()?),
            FAMILY_V6 => Host::V6(r.read_array()?),
            FAMILY_LINK_LOCAL => {
                let ip = r.read_array()?;
                Host::LinkLocal(ip, r.read_u32()?)
            }
            _ => return Err(AddrError::Family.into()),
        };
        let port = r.read_u16()?;
        Ok(Self::checked(host, port)?)
    }

    /// Decodes a whole `addr`.
    ///
    /// # Errors
    /// As [`Addr::read`], and [`WireError::Codec`] for trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let addr = Self::read(&mut r)?;
        r.finish()?;
        Ok(addr)
    }

    /// The encoding, in a fixed buffer, and its length.
    ///
    /// # Errors
    /// None in practice: [`MAX_ADDR_LEN`] holds every family. The error stays typed.
    pub fn encoded(&self) -> Result<([u8; MAX_ADDR_LEN], usize), WireError> {
        let mut buf = [0u8; MAX_ADDR_LEN];
        let mut w = Writer::new(&mut buf);
        self.write(&mut w)?;
        let len = w.len();
        Ok((buf, len))
    }
}

/// An `addrSet` (PROTOCOL v2 H.2): one or two addresses, one of each of families 4 and 6, with
/// one non-zero port. It names exactly one core-listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddrSet {
    v4: Option<[u8; 4]>,
    v6: Option<[u8; 16]>,
    port: u16,
}

impl AddrSet {
    /// A set from its parts.
    ///
    /// # Errors
    /// [`AddrError::Count`] with neither address, [`AddrError::Unspecified`],
    /// [`AddrError::NotCanonical`] for an IPv4-mapped or link-local IPv6 address, or
    /// [`AddrError::PortZero`].
    pub fn new(v4: Option<[u8; 4]>, v6: Option<[u8; 16]>, port: u16) -> Result<Self, AddrError> {
        if v4.is_none() && v6.is_none() {
            return Err(AddrError::Count);
        }
        if v4 == Some([0; 4]) || v6 == Some([0; 16]) {
            return Err(AddrError::Unspecified);
        }
        if v6.as_ref().is_some_and(|ip| !is_canonical_v6(ip)) {
            return Err(AddrError::NotCanonical);
        }
        if port == 0 {
            return Err(AddrError::PortZero);
        }
        Ok(Self { v4, v6, port })
    }

    /// The IPv4 address.
    #[must_use]
    pub const fn v4(&self) -> Option<[u8; 4]> {
        self.v4
    }

    /// The IPv6 address.
    #[must_use]
    pub const fn v6(&self) -> Option<[u8; 16]> {
        self.v6
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Whether two sets share any address (PROTOCOL v2 H.2, P.12).
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.port == other.port
            && ((self.v4.is_some() && self.v4 == other.v4)
                || (self.v6.is_some() && self.v6 == other.v6))
    }

    /// Writes the `addrSet` encoding.
    ///
    /// # Errors
    /// [`WireError::BufferTooSmall`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), WireError> {
        let count: u8 = match (self.v4.is_some(), self.v6.is_some()) {
            (true, true) => 2,
            _ => 1,
        };
        w.write_u8(count)?;
        if let Some(ip) = &self.v4 {
            w.write_u8(FAMILY_V4)?;
            w.write_bytes(ip)?;
            w.write_u16(self.port)?;
        }
        if let Some(ip) = &self.v6 {
            w.write_u8(FAMILY_V6)?;
            w.write_bytes(ip)?;
            w.write_u16(self.port)?;
        }
        Ok(())
    }

    /// Reads an `addrSet`, judged by H.2.
    ///
    /// # Errors
    /// [`WireError::Codec`] when truncated, and [`WireError::Addr`] for H.2's rules, each address
    /// judged in order: a count outside 1..2 first, then per address the family (not 4 or 6),
    /// the family's order, an unspecified or non-canonical address and port 0, then the two ports' equality.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let count = r.read_u8()?;
        if count != 1 && count != 2 {
            return Err(AddrError::Count.into());
        }
        let (mut v4, mut v6, mut port) = (None, None, None);
        let mut last_family = 0u8;
        for _ in 0..count {
            let family = r.read_u8()?;
            if family != FAMILY_V4 && family != FAMILY_V6 {
                return Err(AddrError::Family.into());
            }
            if family <= last_family {
                return Err(AddrError::FamilyOrder.into());
            }
            last_family = family;
            if family == FAMILY_V4 {
                let ip: [u8; 4] = r.read_array()?;
                if ip == [0; 4] {
                    return Err(AddrError::Unspecified.into());
                }
                v4 = Some(ip);
            } else {
                let ip: [u8; 16] = r.read_array()?;
                if ip == [0; 16] {
                    return Err(AddrError::Unspecified.into());
                }
                if !is_canonical_v6(&ip) {
                    return Err(AddrError::NotCanonical.into());
                }
                v6 = Some(ip);
            }
            let this_port = r.read_u16()?;
            if this_port == 0 {
                return Err(AddrError::PortZero.into());
            }
            if port.is_some_and(|p| p != this_port) {
                return Err(AddrError::UnequalPorts.into());
            }
            port = Some(this_port);
        }
        let port = port.ok_or(AddrError::Count)?;
        Ok(Self { v4, v6, port })
    }

    /// Decodes a whole `addrSet`.
    ///
    /// # Errors
    /// As [`AddrSet::read`], and [`WireError::Codec`] for trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let set = Self::read(&mut r)?;
        r.finish()?;
        Ok(set)
    }

    /// The encoding, in a fixed buffer, and its length.
    ///
    /// # Errors
    /// None in practice: [`MAX_ADDR_SET_LEN`] holds every set. The error stays typed.
    pub fn encoded(&self) -> Result<([u8; MAX_ADDR_SET_LEN], usize), WireError> {
        let mut buf = [0u8; MAX_ADDR_SET_LEN];
        let mut w = Writer::new(&mut buf);
        self.write(&mut w)?;
        let len = w.len();
        Ok((buf, len))
    }
}

#[cfg(test)]
mod canonical_tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test code: a panic is a test failure"
    )]

    use super::*;

    /// The predicates against std's, on near-misses of each boundary: every byte of each base, each
    /// bit and all bits flipped, plus every value of the two bytes `fe80::/10` is judged on.
    #[test]
    fn canonical_predicates_match_std() {
        const BASES: [[u8; 16]; 4] = [
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 1],
            [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [
                0xFE, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1, 1, 1, 1, 1, 1, 1, 1,
            ],
            [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ];
        let (mut swept, mut mapped_seen, mut link_local_seen, mut other_seen) =
            (0u32, 0u32, 0u32, 0u32);
        let mut judge = |ip: [u8; 16]| {
            let std_ip = Ipv6Addr::from(ip);
            let (mapped, link_local) = (
                std_ip.to_ipv4_mapped().is_some(),
                std_ip.is_unicast_link_local(),
            );
            assert_eq!(is_link_local(&ip), link_local, "{std_ip}");
            assert_eq!(is_canonical_v6(&ip), !mapped && !link_local, "{std_ip}");
            swept += 1;
            mapped_seen += u32::from(mapped);
            link_local_seen += u32::from(link_local);
            other_seen += u32::from(!mapped && !link_local);
        };
        for base in BASES {
            judge(base);
            for i in 0..16 {
                for flip in [1u8, 2, 4, 8, 16, 32, 64, 128, 0xFF] {
                    let mut ip = base;
                    ip[i] ^= flip;
                    judge(ip);
                }
            }
        }
        for b0 in 0..=u8::MAX {
            for b1 in 0..=u8::MAX {
                let mut ip = BASES[1];
                ip[0] = b0;
                ip[1] = b1;
                judge(ip);
            }
        }
        assert!(swept > 65_536, "{swept}");
        assert!(mapped_seen > 30 && link_local_seen > 100 && other_seen > 100);
    }
}
