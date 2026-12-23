//! Wire v2's unit tests: byte 0, the address rules, the short header and its AEAD binding,
//! reconstruction against a brute-force model, each handshake packet with its rejects (positive
//! control beside each), the Disconnect table, the blob, and seeded property runs asserting that
//! only the typed error escapes each decoder and that what is accepted re-encodes byte for byte.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::vec;
use std::vec::Vec;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader};

use super::*;
use crate::keys::{BlobKeys, KeyError, Secret};
use crate::link::{AllocationId, PlayerId};
use crate::types::{COUNTER_LIMIT, Counter, Time};
use crate::wire::test_hooks::aead_seal_in_place;
use crate::wire::{Key, MAX_DATAGRAM, TAG_LEN};

const PID: u32 = 0x4d50_0002;
const LINK_LOCAL: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// splitmix64, the seeded generator M1's property tests use.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// `base` with a few bytes changed, truncated or extended, or noise.
    pub(crate) fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        match self.below(4) {
            0 => {
                for _ in 0..=self.below(4) {
                    if !v.is_empty() {
                        let i = self.below(v.len());
                        v[i] = self.next() as u8;
                    }
                }
            }
            1 => v.truncate(self.below(base.len() + 1)),
            2 => {
                let extra = 1 + self.below(8);
                v.extend(self.bytes(extra));
            }
            _ => {
                let len = self.below(1300);
                v = self.bytes(len);
            }
        }
        v
    }
}

fn key(fill: u8) -> Key {
    Key::from_bytes([fill; 32])
}

fn request_fields(sealed: &[u8; TOKEN_SEALED]) -> ConnectRequestFields<'_> {
    ConnectRequestFields {
        protocol_id: PID,
        key_id: 7,
        expires_at: 1_760_000_000,
        nonce: &[0xA0; 12],
        client_random: &[0xC1; 32],
        client_share: &[0; 32],
        cookie: CookieField::NONE,
        sealed_token: sealed,
    }
}

fn request_bytes(profile: Profile) -> Vec<u8> {
    let sealed = [0x5A; TOKEN_SEALED];
    let mut out = vec![0xFF; profile.handshake_size()];
    let n = request_fields(&sealed).encode(profile, &mut out).unwrap();
    assert_eq!(n, profile.handshake_size());
    out
}

fn challenge_fields(blob: &[u8]) -> ChallengeFields<'_> {
    ChallengeFields {
        protocol_id: PID,
        cid: Cid([1, 2, 3, 4, 5, 6, 7, 8]),
        client_random: &[0xC1; 32],
        cookie: CookieField::NONE,
        server_random: &[0xD1; 32],
        server_share: &[0; 32],
        blob,
    }
}

fn blob_source() -> Addr {
    Addr::v4([192, 0, 2, 7], 40_000).unwrap()
}

/// Encodes a blob plaintext for the given source and userData.
fn blob_plaintext(source: &Addr, user_data: &[u8]) -> Vec<u8> {
    let (c2s, s2c) = (Secret::from_bytes([3; 32]), Secret::from_bytes([4; 32]));
    let mut out = vec![0u8; MAX_BLOB_PLAINTEXT];
    let n = encode_blob_plaintext(
        &BlobFields {
            cid: Cid([9; 8]),
            c2s_secret: &c2s,
            s2c_secret: &s2c,
            key_id: 11,
            nonce: &[0xA0; 12],
            issued_at: 1234,
            source,
            allocation: AllocationId([5; 16]),
            player: PlayerId([6; 32]),
            expires_at: 99,
            user_data,
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

#[test]
fn constants_are_protocols() {
    assert_eq!(protocol_id(0x4d50), PID);
    assert_eq!(CR_MIN, CR_FIXED + TOKEN_SEALED);
    assert_eq!(TOKEN_PLAINTEXT, TOKEN_SEALED - TAG_LEN);
    assert_eq!(MAX_BLOB, MAX_BLOB_PLAINTEXT + BLOB_OVERHEAD);
    assert_eq!(CH_MAX, 126 + 2 + MAX_BLOB + TAG_LEN);
    assert_eq!(MAX_PLAINTEXT_UDP, MAX_DATAGRAM - SHORT_HEADER_LEN - TAG_LEN);
    assert_eq!(MAX_PLAINTEXT_WT, HS_WT - SHORT_HEADER_LEN);
    assert_eq!(MIN_SEALED_SHORT, SHORT_HEADER_LEN + TAG_LEN);
    assert_eq!(Profile::Sealed.to_byte(), 0);
    assert_eq!(Profile::TransportSecured.to_byte(), 1);
    assert_eq!(COUNTER_LIMIT, 1u64 << 53);
    // One COUNTER_LIMIT: the same item under every name.
    assert_eq!(crate::wire::COUNTER_LIMIT, crate::replay::COUNTER_LIMIT);
    assert_eq!(crate::wire::v1::COUNTER_LIMIT, COUNTER_LIMIT);
}

#[test]
fn wire_error_codes_are_pinned() {
    // Exhaustive: a variant added without a pin fails to compile.
    let pin = |e: WireError| match e {
        WireError::TooShort => 0x1210,
        WireError::TooLong => 0x1211,
        WireError::RequestSize => 0x1212,
        WireError::Protocol => 0x1213,
        WireError::WrongType => 0x1214,
        WireError::Codec(_) => 0x1215,
        WireError::NonZeroPadding => 0x1216,
        WireError::CookieWithoutTag => 0x1217,
        WireError::CookieTagZero => 0x1218,
        WireError::CounterTooLarge => 0x1219,
        WireError::BufferTooSmall => 0x121A,
        WireError::AuthenticationFailed => 0x121B,
        WireError::SealRefused => 0x121C,
        WireError::PlaintextTooLong => 0x121D,
        WireError::Addr(_) => 0x121E,
        WireError::ChallengeSize => 0x121F,
        WireError::ChallengePlaintext => 0x1220,
        WireError::RequestTooSmall => 0x1221,
        WireError::RefuseMalformed => 0x1222,
        WireError::BlobVersion => 0x1223,
        WireError::BlobOpen => 0x1224,
        WireError::Key(_) => 0x1225,
    };
    let all = [
        WireError::TooShort,
        WireError::TooLong,
        WireError::RequestSize,
        WireError::Protocol,
        WireError::WrongType,
        WireError::Codec(CodecError::Truncated),
        WireError::NonZeroPadding,
        WireError::CookieWithoutTag,
        WireError::CookieTagZero,
        WireError::CounterTooLarge,
        WireError::BufferTooSmall,
        WireError::AuthenticationFailed,
        WireError::SealRefused,
        WireError::PlaintextTooLong,
        WireError::Addr(AddrError::Family),
        WireError::ChallengeSize,
        WireError::ChallengePlaintext,
        WireError::RequestTooSmall,
        WireError::RefuseMalformed,
        WireError::BlobVersion,
        WireError::BlobOpen,
        WireError::Key(KeyError::Hkdf),
    ];
    let mut codes: Vec<u16> = all.iter().map(ErrorCode::code).collect();
    for (e, c) in all.iter().zip(&codes) {
        assert_eq!(pin(*e), *c);
        assert!((0x1210..=0x12FF).contains(c), "outside wire's range");
    }
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
    let pin = |e: AddrError| match e {
        AddrError::Family => 0x1240,
        AddrError::Count => 0x1241,
        AddrError::FamilyOrder => 0x1242,
        AddrError::UnequalPorts => 0x1243,
        AddrError::PortZero => 0x1244,
        AddrError::Unspecified => 0x1245,
        AddrError::NotCanonical => 0x1246,
    };
    for e in [
        AddrError::Family,
        AddrError::Count,
        AddrError::FamilyOrder,
        AddrError::UnequalPorts,
        AddrError::PortZero,
        AddrError::Unspecified,
        AddrError::NotCanonical,
    ] {
        assert_eq!(pin(e), e.code());
    }
}

#[test]
fn byte_zero_table() {
    let known: [(u8, PacketTypeV2); 9] = [
        (0x40, PacketTypeV2::Data(KeyPhaseBit::Zero)),
        (0x41, PacketTypeV2::Data(KeyPhaseBit::One)),
        (0x42, PacketTypeV2::Disconnect(KeyPhaseBit::Zero)),
        (0x43, PacketTypeV2::Disconnect(KeyPhaseBit::One)),
        (0x50, PacketTypeV2::ConnectRequest),
        (0x51, PacketTypeV2::CookieReply),
        (0x52, PacketTypeV2::Challenge),
        (0x53, PacketTypeV2::ChallengeResponse),
        (0x54, PacketTypeV2::Refuse),
    ];
    for byte in 0..=u8::MAX {
        let expected = known.iter().find(|(b, _)| *b == byte).map(|(_, t)| *t);
        assert_eq!(PacketTypeV2::from_byte(byte), expected, "byte {byte:#x}");
        if let Some(t) = expected {
            assert_eq!(t.to_byte(), byte);
        }
    }
    assert_eq!(PacketTypeV2::of_datagram(&[]), None);
    assert_eq!(
        PacketTypeV2::of_datagram(&[0x50, 1]),
        Some(PacketTypeV2::ConnectRequest)
    );
    assert_eq!(KeyPhaseBit::of_phase(0), KeyPhaseBit::Zero);
    assert_eq!(KeyPhaseBit::of_phase(7), KeyPhaseBit::One);
    assert_eq!(
        Cid::from_parts(0x0300, &[1, 2, 3, 4, 5, 6]).0,
        [3, 0, 1, 2, 3, 4, 5, 6]
    );
}

#[test]
fn addr_rules() {
    let v4 = Addr::v4([10, 0, 0, 1], 80).unwrap();
    assert_eq!(v4.encoded().unwrap().1, 7);
    let (bytes, len) = v4.encoded().unwrap();
    assert_eq!(&bytes[..len], &[4, 10, 0, 0, 1, 80, 0]);
    assert_eq!(Addr::decode(&bytes[..len]), Ok(v4));
    assert_eq!(Addr::v4([0; 4], 80), Err(AddrError::Unspecified));
    assert_eq!(Addr::v4([1; 4], 0), Err(AddrError::PortZero));
    assert_eq!(Addr::v6([0; 16], 80), Err(AddrError::Unspecified));
    let ll = Addr::link_local(LINK_LOCAL, 3, 80).unwrap();
    let (bytes, len) = ll.encoded().unwrap();
    assert_eq!(len, MAX_ADDR_LEN);
    assert_eq!(Addr::decode(&bytes[..len]), Ok(ll));
    assert_eq!(ll.scope_id(), Some(3));
    assert_eq!(
        Addr::decode(&[5, 1, 1, 1, 1, 80, 0]),
        Err(WireError::Addr(AddrError::Family))
    );
    assert_eq!(
        Addr::decode(&[4, 1, 1, 1, 1, 0, 0]),
        Err(WireError::Addr(AddrError::PortZero))
    );
    assert_eq!(
        Addr::decode(&[4, 0, 0, 0, 0, 80, 0]),
        Err(WireError::Addr(AddrError::Unspecified))
    );
    assert_eq!(
        Addr::decode(&[4, 1, 1, 1, 1, 80, 0, 0]),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
}

#[test]
fn addr_from_socket_is_canonical() {
    let mapped = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
        9,
        77,
        5,
    ));
    let plain = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9));
    assert_eq!(
        Addr::from_socket(mapped).unwrap(),
        Addr::from_socket(plain).unwrap()
    );
    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let with_flow = SocketAddr::V6(SocketAddrV6::new(global, 9, 77, 5));
    let without = SocketAddr::V6(SocketAddrV6::new(global, 9, 0, 0));
    assert_eq!(
        Addr::from_socket(with_flow).unwrap(),
        Addr::from_socket(without).unwrap(),
        "flow label and a global address's scope are not encoded"
    );
    let ll = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let a = Addr::from_socket(SocketAddr::V6(SocketAddrV6::new(ll, 9, 0, 5))).unwrap();
    let b = Addr::from_socket(SocketAddr::V6(SocketAddrV6::new(ll, 9, 0, 6))).unwrap();
    assert_eq!(a.scope_id(), Some(5));
    assert_ne!(a, b);
    assert_eq!(
        Addr::from_socket(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9))),
        Err(AddrError::Unspecified)
    );
}

#[test]
fn addr_set_rules() {
    let v6 = [0x20; 16];
    let both = AddrSet::new(Some([1, 2, 3, 4]), Some(v6), 443).unwrap();
    let (bytes, len) = both.encoded().unwrap();
    assert_eq!(len, MAX_ADDR_SET_LEN);
    assert_eq!(AddrSet::decode(&bytes[..len]), Ok(both));

    let good = |n: u8, a: &[(u8, &[u8], u16)]| {
        let mut v = vec![n];
        for (f, ip, p) in a {
            v.push(*f);
            v.extend_from_slice(ip);
            v.extend_from_slice(&p.to_le_bytes());
        }
        v
    };
    let ip4: &[u8] = &[1, 2, 3, 4];
    let ip6: &[u8] = &v6;
    assert!(AddrSet::decode(&good(1, &[(4, ip4, 443)])).is_ok());
    assert!(AddrSet::decode(&good(1, &[(6, ip6, 443)])).is_ok());
    assert!(AddrSet::decode(&good(2, &[(4, ip4, 443), (6, ip6, 443)])).is_ok());
    let reject = |bytes: Vec<u8>, e: AddrError| {
        assert_eq!(AddrSet::decode(&bytes), Err(WireError::Addr(e)));
    };
    reject(good(0, &[]), AddrError::Count);
    reject(good(3, &[(4, ip4, 443)]), AddrError::Count);
    reject(
        good(2, &[(6, ip6, 443), (4, ip4, 443)]),
        AddrError::FamilyOrder,
    );
    reject(
        good(2, &[(4, ip4, 443), (4, ip4, 443)]),
        AddrError::FamilyOrder,
    );
    reject(
        good(2, &[(4, ip4, 443), (6, ip6, 444)]),
        AddrError::UnequalPorts,
    );
    reject(good(1, &[(4, ip4, 0)]), AddrError::PortZero);
    reject(good(1, &[(4, &[0; 4], 443)]), AddrError::Unspecified);
    reject(good(1, &[(6, &[0; 16], 443)]), AddrError::Unspecified);
    // Family 7 is for sources, never a set; any other family is refused too.
    reject(good(1, &[(7, ip6, 443)]), AddrError::Family);
    reject(good(1, &[(5, ip4, 443)]), AddrError::Family);
    let mut trailing = good(1, &[(4, ip4, 443)]);
    trailing.push(0);
    assert_eq!(
        AddrSet::decode(&trailing),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    assert_eq!(AddrSet::new(None, None, 1), Err(AddrError::Count));
    assert_eq!(
        AddrSet::new(Some([0; 4]), None, 1),
        Err(AddrError::Unspecified)
    );
    assert_eq!(
        AddrSet::new(Some([1; 4]), None, 0),
        Err(AddrError::PortZero)
    );
}

#[test]
fn addr_set_overlap() {
    let a = AddrSet::new(Some([1; 4]), None, 1).unwrap();
    let same_ip_other_port = AddrSet::new(Some([1; 4]), None, 2).unwrap();
    let shares_v4 = AddrSet::new(Some([1; 4]), Some([2; 16]), 1).unwrap();
    let shares_v6 = AddrSet::new(None, Some([2; 16]), 1).unwrap();
    let disjoint = AddrSet::new(Some([3; 4]), None, 1).unwrap();
    assert!(a.overlaps(&shares_v4));
    assert!(shares_v4.overlaps(&shares_v6));
    assert!(
        !a.overlaps(&same_ip_other_port),
        "another port is another listener"
    );
    assert!(!a.overlaps(&disjoint));
    assert!(!a.overlaps(&shares_v6), "absent families never match");
}

#[test]
fn short_header_sizes() {
    let dgram = [0x40u8; 27];
    let h = read_short_header(&dgram, Profile::Sealed).unwrap();
    assert_eq!(h.byte0(), 0x40);
    assert_eq!(h.cid(), Cid([0x40; 8]));
    assert_eq!(h.counter_low(), 0x4040);
    assert_eq!(h.packet_type(), Some(PacketTypeV2::Data(KeyPhaseBit::Zero)));
    assert_eq!(
        read_short_header(&dgram[..26], Profile::Sealed),
        Err(WireError::TooShort)
    );
    assert!(read_short_header(&dgram[..11], Profile::TransportSecured).is_ok());
    assert_eq!(
        read_short_header(&dgram[..10], Profile::TransportSecured),
        Err(WireError::TooShort)
    );
    let big = vec![0x40u8; MAX_DATAGRAM + 1];
    assert_eq!(
        read_short_header(&big, Profile::Sealed),
        Err(WireError::TooLong)
    );
    assert!(read_short_header(&big[..MAX_DATAGRAM], Profile::Sealed).is_ok());
    assert_eq!(
        read_short_header(&big, Profile::TransportSecured),
        Err(WireError::TooLong)
    );
}

#[test]
fn short_seal_open_and_binding() {
    let k = key(0x77);
    let cid = Cid([1, 2, 3, 4, 5, 6, 7, 8]);
    let counter = Counter::new(0x1_0000_0005).unwrap();
    let plaintext = b"hello v2";
    let mut out = vec![0u8; 64];
    out[11..11 + plaintext.len()].copy_from_slice(plaintext);
    let n = seal_short(
        ShortKind::Data,
        KeyPhaseBit::One,
        cid,
        counter,
        &k,
        &mut out,
        plaintext.len(),
    )
    .unwrap();
    assert_eq!(n, 11 + plaintext.len() + 16);
    let sealed = out[..n].to_vec();
    assert_eq!(sealed[0], 0x41);
    assert_eq!(&sealed[1..9], cid.as_bytes());
    assert_eq!(
        &sealed[9..11],
        &[5, 0],
        "the low 16 bits only, little-endian"
    );

    let mut good = sealed.clone();
    let range = open_short_in_place(&mut good, counter, &k).unwrap();
    assert_eq!(&good[range], plaintext);

    // Every header byte is in the AAD, and every other byte is authenticated.
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            open_short_in_place(&mut bad, counter, &k),
            Err(WireError::AuthenticationFailed),
            "byte {i}"
        );
        let mut expected = sealed.clone();
        expected[i] ^= 0x01;
        assert_eq!(bad, expected, "a refusal leaves the datagram unchanged");
    }
    // The nonce takes the full counter: same low bits, other high bits, fails.
    let mut same_low = sealed.clone();
    assert_eq!(
        open_short_in_place(&mut same_low, Counter::new(5).unwrap(), &k),
        Err(WireError::AuthenticationFailed)
    );
    let mut other_key = sealed;
    assert_eq!(
        open_short_in_place(&mut other_key, counter, &key(0x78)),
        Err(WireError::AuthenticationFailed)
    );
}

#[test]
fn short_seal_limits() {
    let k = key(1);
    let cid = Cid([0; 8]);
    let mut out = vec![0xABu8; MAX_DATAGRAM + 8];
    let at = seal_short(
        ShortKind::Disconnect,
        KeyPhaseBit::Zero,
        cid,
        Counter::ZERO,
        &k,
        &mut out,
        MAX_PLAINTEXT_UDP,
    )
    .unwrap();
    assert_eq!(at, MAX_DATAGRAM);
    assert_eq!(out[0], 0x42);
    let mut out = vec![0xABu8; MAX_DATAGRAM + 8];
    let before = out.clone();
    assert_eq!(
        seal_short(
            ShortKind::Data,
            KeyPhaseBit::Zero,
            cid,
            Counter::ZERO,
            &k,
            &mut out,
            MAX_PLAINTEXT_UDP + 1
        ),
        Err(WireError::PlaintextTooLong)
    );
    assert_eq!(out, before);
    let mut small = [0u8; 26];
    assert_eq!(
        seal_short(
            ShortKind::Data,
            KeyPhaseBit::Zero,
            cid,
            Counter::ZERO,
            &k,
            &mut small,
            0
        ),
        Err(WireError::BufferTooSmall)
    );
    // Transport-secured: no tag, bit 0, the lower ceiling.
    let mut out = vec![0u8; HS_WT];
    let n = write_short_plain(
        ShortKind::Data,
        cid,
        Counter::new(0x1_0002).unwrap(),
        &mut out,
        MAX_PLAINTEXT_WT,
    )
    .unwrap();
    assert_eq!(n, HS_WT);
    assert_eq!(out[0], 0x40);
    assert_eq!(&out[9..11], &[2, 0]);
    assert_eq!(
        write_short_plain(
            ShortKind::Data,
            cid,
            Counter::ZERO,
            &mut out,
            MAX_PLAINTEXT_WT + 1
        ),
        Err(WireError::PlaintextTooLong)
    );
}

/// The model: among the non-negative values congruent to `low`, the candidates in
/// (e − 2¹⁵, e + 2¹⁵], or, if the lower alias of a value above that range does not exist, it.
fn reconstruct_model(low: u16, h: u64) -> u64 {
    let e = h + 1;
    let low = u64::from(low);
    let mut base = e & !0xFFFF;
    base = base.saturating_sub(0x1_0000);
    for c in [base + low, base + 0x1_0000 + low, base + 0x2_0000 + low] {
        if c + 0x8000 > e && c <= e + 0x8000 {
            return c;
        }
    }
    // Only near zero, where the lower alias would be negative.
    assert!(low > e + 0x8000 && e + 0x8000 < 0x1_0000, "h {h} low {low}");
    low
}

#[test]
fn reconstruct_matches_a_brute_force_model() {
    let hs = [
        0u64,
        1,
        0x7FFE,
        0x7FFF,
        0x8000,
        0x8001,
        0xFFFE,
        0xFFFF,
        0x1_0000,
        0x1_7FFF,
        0x1_8000,
        0x12_3456_789A,
    ];
    for h in hs {
        let highest = Counter::new(h).unwrap();
        for low in (0..=u16::MAX)
            .step_by(251)
            .chain([0, 0x7FFF, 0x8000, 0xFFFF])
        {
            let c = reconstruct(low, highest).unwrap();
            assert_eq!(c.get(), reconstruct_model(low, h), "h {h:#x} low {low:#x}");
            assert_eq!(c.low(), low);
        }
    }
    let mut rng = Rng(13);
    for _ in 0..20_000 {
        let h = rng.next() % COUNTER_LIMIT.saturating_sub(0x2_0000);
        let low = rng.next() as u16;
        let c = reconstruct(low, Counter::new(h).unwrap()).unwrap();
        assert_eq!(c.get(), reconstruct_model(low, h));
    }
}

#[test]
fn reconstruct_is_exact_under_s2() {
    // A conforming sender's counter is below H + 1 + 2¹⁵, and an acceptable one above H − W.
    let mut rng = Rng(14);
    for _ in 0..20_000 {
        let h = 300 + rng.next() % (COUNTER_LIMIT - 0x1_0000);
        let s = h - 255 + (rng.next() % (255 + 0x8000));
        assert!(s < h + 1 + 0x8000);
        let sent = Counter::new(s).unwrap();
        assert_eq!(reconstruct(sent.low(), Counter::new(h).unwrap()), Ok(sent));
    }
}

#[test]
fn reconstruct_boundaries() {
    let at = |low: u16, h: u64| reconstruct(low, Counter::new(h).unwrap()).map(Counter::get);
    // The 2¹⁵ boundary on both sides of e = 0x2_0000 (H = 0x1_FFFF).
    assert_eq!(at(0x8000, 0x1_FFFF), Ok(0x2_8000), "e + 2^15 is inside");
    assert_eq!(at(0x8001, 0x1_FFFF), Ok(0x1_8001), "e - 2^15 + 1 is inside");
    assert_eq!(at(0x8000, 0x2_0000), Ok(0x2_8000));
    // Each branch's exact edge: c + 2¹⁵ = e goes up, and c = e + 2¹⁵ stays, one past each flips.
    assert_eq!(at(0x0000, 0x1_7FFF), Ok(0x2_0000));
    assert_eq!(at(0x0001, 0x1_7FFF), Ok(0x1_0001));
    assert_eq!(at(0x8000, 0xFFFF), Ok(0x1_8000));
    assert_eq!(at(0x8001, 0xFFFF), Ok(0x8001));
    // A 2¹⁶ wrap.
    assert_eq!(at(0x0001, 0x1_FFFF), Ok(0x2_0001));
    assert_eq!(at(0xFFFF, 0x2_0000), Ok(0x1_FFFF));
    // The sequence's start: no negative alias, so the value stands.
    assert_eq!(at(0xFFFF, 0), Ok(0xFFFF));
    assert_eq!(at(0x8002, 0), Ok(0x8002));
    assert_eq!(at(0, 0), Ok(0));
    // COUNTER_LIMIT: the highest counter is reachable; what reconstructs at or past 2⁵³ is not.
    let top = COUNTER_LIMIT - 1;
    assert_eq!(at(0xFFFF, top - 1), Ok(top));
    assert_eq!(at(0xFFFF, top), Ok(top));
    assert_eq!(at(0, top), Err(WireError::CounterTooLarge), "2^53 itself");
    assert_eq!(at(0x7FFF, top), Err(WireError::CounterTooLarge));
    assert_eq!(at(0x8001, top), Ok(COUNTER_LIMIT - 0x7FFF));
}

#[test]
fn connect_request_round_trip_and_sizes() {
    for profile in [Profile::Sealed, Profile::TransportSecured] {
        let bytes = request_bytes(profile);
        let r = ConnectRequestV2::decode(&bytes, profile, PID).unwrap();
        assert_eq!(r.protocol_id(), PID);
        assert_eq!(r.key_id(), 7);
        assert_eq!(r.expires_at(), 1_760_000_000);
        assert_eq!(r.nonce(), &[0xA0; 12]);
        assert_eq!(r.client_random(), &[0xC1; 32]);
        assert_eq!(r.client_share(), &[0; 32]);
        assert_eq!(r.cookie(), &CookieField::NONE);
        assert_eq!(r.sealed_token(), &[0x5A; TOKEN_SEALED]);
        assert_eq!(r.datagram(), &bytes[..]);
        // T2: 1199 and 1201 bytes (1147 and 1149 on WebTransport) are ignored.
        let hs = profile.handshake_size();
        assert_eq!(
            ConnectRequestV2::decode(&bytes[..hs - 1], profile, PID),
            Err(WireError::RequestSize)
        );
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(
            ConnectRequestV2::decode(&long, profile, PID),
            Err(WireError::RequestSize)
        );
    }
    // Each profile's size is the other's wrong size.
    assert_eq!(
        ConnectRequestV2::decode(
            &request_bytes(Profile::Sealed),
            Profile::TransportSecured,
            PID
        ),
        Err(WireError::RequestSize)
    );
}

#[test]
fn connect_request_rejects() {
    let good = request_bytes(Profile::Sealed);
    let decode = |b: &[u8]| ConnectRequestV2::decode(b, Profile::Sealed, PID).map(|_| ());
    assert_eq!(decode(&good), Ok(()));
    // Padding: its first and last bytes.
    for i in [CR_MIN, good.len() - 1] {
        let mut b = good.clone();
        b[i] = 1;
        assert_eq!(decode(&b), Err(WireError::NonZeroPadding), "padding {i}");
    }
    // Cookie tag 0 with non-zero bytes; the control carries a tag.
    let mut b = good.clone();
    b[90] = 1;
    assert_eq!(decode(&b), Err(WireError::CookieWithoutTag));
    b[89] = 1;
    assert_eq!(decode(&b), Ok(()));
    let mut b = good.clone();
    b[89] = 200;
    assert_eq!(
        decode(&b),
        Ok(()),
        "a tag with zero MAC bytes still decodes"
    );
    // Step order: protocol before the decode's own rules; size before protocol.
    let mut b = good.clone();
    b[1] ^= 1;
    b[CR_MIN] = 1;
    assert_eq!(decode(&b), Err(WireError::Protocol));
    assert_eq!(decode(&b[..1199]), Err(WireError::RequestSize));
    let mut b = good;
    b[0] = 0x51;
    assert_eq!(decode(&b), Err(WireError::WrongType));
    // The encoder refuses what the decoder refuses.
    let sealed = [0u8; TOKEN_SEALED];
    let mut fields = request_fields(&sealed);
    fields.cookie = CookieField {
        tag: 0,
        mac: [1; 16],
    };
    let mut out = [0u8; MAX_DATAGRAM];
    assert_eq!(
        fields.encode(Profile::Sealed, &mut out),
        Err(WireError::CookieWithoutTag)
    );
    let mut small = [0u8; 1199];
    fields.cookie = CookieField::NONE;
    assert_eq!(
        fields.encode(Profile::Sealed, &mut small),
        Err(WireError::BufferTooSmall)
    );
}

#[test]
fn cookie_reply_round_trip_and_rejects() {
    let tag = core::num::NonZeroU8::new(9).unwrap();
    let reply = CookieReply::new(PID, [0xC1; 32], tag, [0xEE; 16]);
    let mut out = [0u8; 54];
    assert_eq!(reply.encode(&mut out), Ok(54));
    assert_eq!(CookieReply::decode(&out), Ok(reply));
    assert_eq!(reply.protocol_id(), PID);
    assert_eq!(reply.client_random(), &[0xC1; 32]);
    assert_eq!(
        reply.cookie_field(),
        CookieField {
            tag: 9,
            mac: [0xEE; 16]
        }
    );
    assert_eq!(
        CookieReply::decode(&out[..53]),
        Err(WireError::Codec(CodecError::Truncated))
    );
    let mut long = out.to_vec();
    long.push(0);
    assert_eq!(
        CookieReply::decode(&long),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    let mut zero = out;
    zero[37] = 0;
    assert_eq!(CookieReply::decode(&zero), Err(WireError::CookieTagZero));
    let mut other = out;
    other[0] = 0x50;
    assert_eq!(CookieReply::decode(&other), Err(WireError::WrongType));
    let mut small = [0u8; 53];
    assert_eq!(reply.encode(&mut small), Err(WireError::BufferTooSmall));
}

#[test]
fn challenge_seal_open_is_the_requests_size() {
    let k = key(0x31);
    for request_len in [MAX_DATAGRAM, HS_WT] {
        let blob = vec![0xB0; MAX_BLOB];
        let mut out = vec![0u8; MAX_DATAGRAM];
        let n = challenge_fields(&blob)
            .seal(&k, request_len, &mut out)
            .unwrap();
        assert_eq!(n, request_len, "exactly the request's size");
        let mut dgram = out[..n].to_vec();
        let c = Challenge::decode(&dgram).unwrap();
        assert_eq!(c.protocol_id(), PID);
        assert_eq!(c.cid(), Cid([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(c.client_random(), &[0xC1; 32]);
        assert_eq!(c.server_random(), &[0xD1; 32]);
        assert_eq!(c.server_share(), &[0; 32]);
        assert_eq!(c.cookie(), &CookieField::NONE);
        assert_eq!(c.blob(), &blob[..]);
        open_challenge_in_place(&mut dgram, &k, request_len).unwrap();
    }
}

#[test]
fn challenge_fits_at_its_maximum() {
    let k = key(0x31);
    let blob = vec![0xB0; MAX_BLOB];
    let mut out = vec![0u8; MAX_DATAGRAM];
    // CH_MAX is the smallest size that holds the largest blob: empty ciphertext.
    assert_eq!(
        challenge_fields(&blob).seal(&k, CH_MAX, &mut out),
        Ok(CH_MAX)
    );
    assert_eq!(
        challenge_fields(&blob).seal(&k, CH_MAX - 1, &mut out),
        Err(WireError::RequestTooSmall)
    );
    assert_eq!(
        challenge_fields(&blob).seal(&k, MAX_DATAGRAM + 1, &mut vec![0; MAX_DATAGRAM + 1]),
        Err(WireError::TooLong)
    );
    const { assert!(CH_MAX < HS_WT, "a Challenge always fits both request sizes") };
}

#[test]
fn challenge_blob_limits() {
    let k = key(0x31);
    let mut out = vec![0u8; MAX_DATAGRAM];
    assert_eq!(
        challenge_fields(&[]).seal(&k, MAX_DATAGRAM, &mut out),
        Err(WireError::Codec(CodecError::OutOfRange))
    );
    let over = vec![0u8; MAX_BLOB + 1];
    assert_eq!(
        challenge_fields(&over).seal(&k, MAX_DATAGRAM, &mut out),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    // On the wire: varBytes length 456 and length 0.
    let n = challenge_fields(&[1])
        .seal(&k, MAX_DATAGRAM, &mut out)
        .unwrap();
    assert_eq!(n, MAX_DATAGRAM);
    let mut b = out.clone();
    b[126] = 0; // The blob's length byte: 1 becomes 0.
    assert_eq!(
        Challenge::decode(&b),
        Err(WireError::Codec(CodecError::OutOfRange))
    );
    let mut b = out.clone();
    b[126] = 0xC8; // 456 as a varU: 0xC8 0x03.
    b[127] = 0x03;
    assert_eq!(
        Challenge::decode(&b),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    assert_eq!(
        Challenge::decode(&out[..126 + 2 + 15]),
        Err(WireError::Codec(CodecError::Truncated)),
        "no room for the tag"
    );
    assert_eq!(
        Challenge::decode(&vec![0x52; MAX_DATAGRAM + 1]),
        Err(WireError::TooLong)
    );
}

#[test]
fn challenge_fatal_only_after_authentication() {
    let k = key(0x31);
    let blob = [0xB0; 16];
    let mut out = vec![0u8; MAX_DATAGRAM];
    let n = challenge_fields(&blob).seal(&k, 700, &mut out).unwrap();
    let sealed = out[..n].to_vec();
    // The size is judged after the AEAD: an authentic one of another size is FATAL.
    let mut d = sealed.clone();
    assert_eq!(
        open_challenge_in_place(&mut d, &k, 1200),
        Err(WireError::ChallengeSize)
    );
    // A forgery of the wrong size is not FATAL: it never authenticated.
    let mut d = sealed.clone();
    assert_eq!(
        open_challenge_in_place(&mut d, &key(0x32), 1200),
        Err(WireError::AuthenticationFailed)
    );
    assert_eq!(d, sealed, "a refusal leaves the datagram unchanged");
    // Every byte is covered.
    for i in (0..sealed.len()).step_by(37) {
        let mut d = sealed.clone();
        d[i] ^= 1;
        if Challenge::decode(&d).is_ok() {
            assert_eq!(
                open_challenge_in_place(&mut d, &k, 700),
                Err(WireError::AuthenticationFailed),
                "byte {i}"
            );
        }
    }
    // An authenticated, non-zero plaintext is FATAL; the control above opened with zeros.
    let start = 126 + 1 + blob.len();
    let mut forged = sealed[..start].to_vec();
    let mut body = vec![0u8; 700 - start - TAG_LEN];
    body[3] = 1;
    let tag = aead_seal_in_place(&k, &[0; 12], &sealed[..start], &mut body).unwrap();
    forged.extend_from_slice(&body);
    forged.extend_from_slice(&tag);
    assert_eq!(
        open_challenge_in_place(&mut forged, &k, 700),
        Err(WireError::ChallengePlaintext)
    );
}

#[test]
fn challenge_response_round_trip_and_rejects() {
    let k = key(0x41);
    let blob = [0xB1; 40];
    let cid = Cid([8; 8]);
    let counter = Counter::new(3).unwrap();
    let mut out = [0u8; 200];
    let n = seal_challenge_response(PID, cid, &blob, counter, &k, &mut out).unwrap();
    assert_eq!(n, 1 + 4 + 8 + 1 + 40 + 8 + 16);
    let sealed = out[..n].to_vec();
    let r = ChallengeResponse::decode(&sealed).unwrap();
    assert_eq!(r.protocol_id(), PID);
    assert_eq!(r.cid(), cid);
    assert_eq!(r.blob(), &blob[..]);
    assert_eq!(r.counter(), counter);
    assert_eq!(r.open(&k), Ok(()));
    assert_eq!(r.open(&key(0x42)), Err(WireError::AuthenticationFailed));
    // Every byte before the tag is in the AAD, the counter included.
    for i in 0..sealed.len() {
        let mut d = sealed.clone();
        d[i] ^= 1;
        if let Ok(r) = ChallengeResponse::decode(&d) {
            assert_eq!(r.open(&k), Err(WireError::AuthenticationFailed), "byte {i}");
        }
    }
    let mut long = sealed.clone();
    long.push(0);
    assert_eq!(
        ChallengeResponse::decode(&long),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    assert_eq!(
        ChallengeResponse::decode(&sealed[..sealed.len() - 1]),
        Err(WireError::Codec(CodecError::Truncated))
    );
    // Counter at 2⁵³: the field sits 24 bytes before the end.
    let mut at_limit = sealed.clone();
    let at = at_limit.len() - 24;
    at_limit[at..at + 8].copy_from_slice(&COUNTER_LIMIT.to_le_bytes());
    assert_eq!(
        ChallengeResponse::decode(&at_limit),
        Err(WireError::CounterTooLarge)
    );
    at_limit[at..at + 8].copy_from_slice(&(COUNTER_LIMIT - 1).to_le_bytes());
    assert!(ChallengeResponse::decode(&at_limit).is_ok());
    // Malformed outranks the counter (H.7 step 1's order).
    let mut both = sealed.clone();
    both[at..at + 8].copy_from_slice(&COUNTER_LIMIT.to_le_bytes());
    both.push(0);
    assert_eq!(
        ChallengeResponse::decode(&both),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    assert_eq!(
        seal_challenge_response(PID, cid, &[], counter, &k, &mut out),
        Err(WireError::Codec(CodecError::OutOfRange))
    );
    assert_eq!(
        seal_challenge_response(PID, cid, &[0; 456], counter, &k, &mut [0u8; 1200]),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    let mut tight = vec![0u8; n - 1];
    assert_eq!(
        seal_challenge_response(PID, cid, &blob, counter, &k, &mut tight),
        Err(WireError::BufferTooSmall)
    );
}

#[test]
fn refuse_plaintext_grammar() {
    let dec = decode_refuse_plaintext;
    assert_eq!(
        dec(&[0]),
        Ok(DecodedRefuse::Known(RefuseReason::Incompatible))
    );
    assert_eq!(
        dec(&[1]),
        Ok(DecodedRefuse::Known(RefuseReason::AllocationUnknown))
    );
    assert_eq!(
        dec(&[2]),
        Ok(DecodedRefuse::Known(RefuseReason::IdentityRefused))
    );
    assert_eq!(
        dec(&[3, 0xAC, 0x02]),
        Ok(DecodedRefuse::Known(RefuseReason::RejoinBackoff {
            retry_after_ms: 300
        }))
    );
    assert_eq!(
        dec(&[4]),
        Ok(DecodedRefuse::Known(RefuseReason::SessionFull))
    );
    assert_eq!(
        dec(&[5]),
        Ok(DecodedRefuse::Known(RefuseReason::ServerFull))
    );
    // retryAfterMs is accepted only for reason 3.
    assert_eq!(
        dec(&[3]),
        Err(WireError::RefuseMalformed),
        "missing retryAfterMs"
    );
    for r in [0, 1, 2, 4, 5] {
        assert_eq!(
            dec(&[r, 1]),
            Err(WireError::RefuseMalformed),
            "extra after {r}"
        );
    }
    assert_eq!(dec(&[3, 1, 0]), Err(WireError::RefuseMalformed), "trailing");
    assert_eq!(
        dec(&[3, 0x80, 0x00]),
        Err(WireError::RefuseMalformed),
        "non-canonical"
    );
    assert_eq!(
        dec(&[0x80, 0x00]),
        Err(WireError::RefuseMalformed),
        "non-canonical reason"
    );
    assert_eq!(dec(&[]), Err(WireError::RefuseMalformed));
    // An unknown reason is a generic refusal, its tail ignored.
    assert_eq!(dec(&[6]), Ok(DecodedRefuse::Unknown { code: 6 }));
    assert_eq!(
        dec(&[6, 0xFF, 0xFF]),
        Ok(DecodedRefuse::Unknown { code: 6 })
    );
    // Round trip of every known reason.
    for reason in [
        RefuseReason::Incompatible,
        RefuseReason::AllocationUnknown,
        RefuseReason::IdentityRefused,
        RefuseReason::RejoinBackoff {
            retry_after_ms: u32::MAX,
        },
        RefuseReason::SessionFull,
        RefuseReason::ServerFull,
    ] {
        let mut out = [0u8; MAX_REFUSE_PLAINTEXT];
        let n = encode_refuse_plaintext(&reason, &mut out).unwrap();
        assert_eq!(dec(&out[..n]), Ok(DecodedRefuse::Known(reason)));
    }
}

#[test]
fn refuse_seal_open() {
    let k = key(0x51);
    let fields = RefuseFields {
        protocol_id: PID,
        client_random: &[0xC1; 32],
        cookie: CookieField {
            tag: 3,
            mac: [7; 16],
        },
        server_random: &[0xD2; 32],
    };
    let mut out = [0u8; 200];
    let reason = RefuseReason::RejoinBackoff {
        retry_after_ms: 5000,
    };
    let n = fields.seal(&reason, &k, &mut out).unwrap();
    assert_eq!(n, 86 + 3 + 16);
    assert!(n < CR_MIN, "smaller than any request (H.6)");
    let sealed = out[..n].to_vec();
    let r = Refuse::decode(&sealed).unwrap();
    assert_eq!(r.protocol_id(), PID);
    assert_eq!(r.client_random(), &[0xC1; 32]);
    assert_eq!(
        r.cookie(),
        &CookieField {
            tag: 3,
            mac: [7; 16]
        }
    );
    assert_eq!(r.server_random(), &[0xD2; 32]);
    let mut d = sealed.clone();
    let range = open_refuse_in_place(&mut d, &k).unwrap();
    assert_eq!(
        decode_refuse_plaintext(&d[range]),
        Ok(DecodedRefuse::Known(reason))
    );
    let mut d = sealed.clone();
    assert_eq!(
        open_refuse_in_place(&mut d, &key(0x52)),
        Err(WireError::AuthenticationFailed)
    );
    assert_eq!(d, sealed);
    for i in 0..sealed.len() {
        let mut d = sealed.clone();
        d[i] ^= 1;
        if Refuse::decode(&d).is_ok() {
            assert_eq!(
                open_refuse_in_place(&mut d, &k),
                Err(WireError::AuthenticationFailed),
                "byte {i}"
            );
        }
    }
    // Exactly a tag after the header decodes: an empty ciphertext is judged after it authenticates.
    assert_eq!(
        Refuse::decode(&sealed[..86 + 15]),
        Err(WireError::Codec(CodecError::Truncated))
    );
    assert!(Refuse::decode(&sealed[..86 + 16]).is_ok());
    assert!(Refuse::decode(&sealed[..86 + 17]).is_ok());
    assert_eq!(
        Refuse::decode(&vec![0x54; MAX_DATAGRAM + 1]),
        Err(WireError::TooLong)
    );
    let mut small = [0u8; 104];
    assert_eq!(
        fields.seal(&reason, &k, &mut small),
        Err(WireError::BufferTooSmall)
    );
}

/// Every known reason, with the role that may send it.
fn all_reasons() -> Vec<(u32, CloseReason, Option<Role>, Vec<u8>)> {
    let c = |code: u32, r: CloseReason, role: Option<Role>, tail: &[u8]| {
        let mut bytes = vec![u8::try_from(code).unwrap()];
        bytes.extend_from_slice(tail);
        (code, r, role, bytes)
    };
    vec![
        c(0, CloseReason::Closed, None, &[]),
        c(1, CloseReason::Inactivity, None, &[]),
        c(
            2,
            CloseReason::ProtocolViolation(FatalCause::Path),
            None,
            &[11],
        ),
        c(3, CloseReason::Superseded, Some(Role::Server), &[]),
        c(4, CloseReason::IntegrityLimit, None, &[]),
        c(5, CloseReason::KeyUpdateViolation, None, &[]),
        c(
            6,
            CloseReason::Exhausted(ExhaustedWhich::Unacknowledged),
            None,
            &[1],
        ),
        c(7, CloseReason::Congestion, None, &[]),
        c(
            8,
            CloseReason::TooSlow {
                retry_after_ms: 300,
            },
            Some(Role::Server),
            &[0xAC, 0x02],
        ),
        c(9, CloseReason::ResyncTimeout, Some(Role::Server), &[]),
        c(10, CloseReason::Nondeterminism, Some(Role::Server), &[]),
        c(11, CloseReason::Incompatible, Some(Role::Client), &[]),
        c(12, CloseReason::SimFault, Some(Role::Server), &[]),
        c(13, CloseReason::ServerShutdown, Some(Role::Server), &[]),
        c(14, CloseReason::Application(5), None, &[5]),
        c(15, CloseReason::SimCulprit, Some(Role::Server), &[]),
        c(16, CloseReason::Internal, Some(Role::Server), &[]),
        c(17, CloseReason::Stalled, Some(Role::Client), &[]),
        c(18, CloseReason::SessionCost, Some(Role::Server), &[]),
        c(19, CloseReason::ClientCost, Some(Role::Server), &[]),
    ]
}

#[test]
fn disconnect_table() {
    for (code, reason, only, bytes) in all_reasons() {
        assert_eq!(reason.code(), code);
        let mut out = [0u8; MAX_DISCONNECT_PLAINTEXT];
        let n = encode_disconnect(&reason, &mut out).unwrap();
        assert_eq!(&out[..n], &bytes[..], "encoding of {code}");
        for role in [Role::Client, Role::Server] {
            let allowed = only.is_none_or(|r| r == role);
            assert_eq!(reason.sent_by(role), allowed);
            let expected = if allowed {
                DecodedClose::Reason(reason)
            } else {
                DecodedClose::Malformed { code: Some(code) }
            };
            assert_eq!(
                decode_disconnect(&bytes, role),
                expected,
                "{code} from {role:?}"
            );
            // A known reason with one byte too many is malformed, from either role.
            let mut extra = bytes.clone();
            extra.push(0);
            assert_eq!(
                decode_disconnect(&extra, role),
                DecodedClose::Malformed { code: Some(code) },
                "{code} with a trailing byte"
            );
        }
    }
}

#[test]
fn disconnect_fields_and_unknowns() {
    let dec = |b: &[u8]| decode_disconnect(b, Role::Server);
    // Every fatal cause and sub-code.
    for code in 0..=12u32 {
        let cause = FatalCause::from_code(code).unwrap();
        assert_eq!(cause.code(), code);
        assert_eq!(
            dec(&[2, u8::try_from(code).unwrap()]),
            DecodedClose::Reason(CloseReason::ProtocolViolation(cause))
        );
    }
    for code in 0..=4u32 {
        let which = ExhaustedWhich::from_code(code).unwrap();
        assert_eq!(which.code(), code);
        assert_eq!(
            dec(&[6, u8::try_from(code).unwrap()]),
            DecodedClose::Reason(CloseReason::Exhausted(which))
        );
    }
    // An unknown sub-code is a generic close of its known reason.
    assert_eq!(dec(&[2, 13]), DecodedClose::GenericViolation { cause: 13 });
    assert_eq!(dec(&[6, 5]), DecodedClose::GenericExhausted { which: 5 });
    // A missing, trailing or non-canonical field is malformed.
    for code in [2u8, 6, 8, 14] {
        let m = DecodedClose::Malformed {
            code: Some(u32::from(code)),
        };
        assert_eq!(dec(&[code]), m, "missing field of {code}");
        assert_eq!(dec(&[code, 0, 0]), m, "trailing after {code}");
        assert_eq!(dec(&[code, 0x80, 0x00]), m, "non-canonical field of {code}");
    }
    // An unknown reason is a generic close, its tail ignored, malformed or not.
    assert_eq!(dec(&[20]), DecodedClose::Unknown { code: 20 });
    assert_eq!(
        dec(&[20, 0xFF, 0xFF, 0xFF]),
        DecodedClose::Unknown { code: 20 }
    );
    // An empty plaintext or an unreadable reason.
    assert_eq!(dec(&[]), DecodedClose::Malformed { code: None });
    assert_eq!(dec(&[0x80, 0x00]), DecodedClose::Malformed { code: None });
    assert_eq!(dec(&[0xFF]), DecodedClose::Malformed { code: None });
    let mut small = [0u8; 1];
    assert_eq!(
        encode_disconnect(&CloseReason::Application(1), &mut small),
        Err(crate::wire::BufferTooSmall)
    );
    let mut most = [0u8; MAX_DISCONNECT_PLAINTEXT];
    assert_eq!(
        encode_disconnect(&CloseReason::Application(u32::MAX), &mut most),
        Ok(MAX_DISCONNECT_PLAINTEXT)
    );
}

fn pinned_blob_keys() -> BlobKeys {
    BlobKeys::pinned(5, key(0x61), Time::ZERO, 0)
}

#[test]
fn blob_seal_open_round_trip_and_wipe() {
    let mut keys = pinned_blob_keys();
    let source = Addr::link_local(LINK_LOCAL, 9, 4000).unwrap();
    let user_data = [0xAB; MAX_USER_DATA];
    let (c2s, s2c) = (Secret::from_bytes([3; 32]), Secret::from_bytes([4; 32]));
    let fields = BlobFields {
        cid: Cid([9; 8]),
        c2s_secret: &c2s,
        s2c_secret: &s2c,
        key_id: 11,
        nonce: &[0xA0; 12],
        issued_at: 0x1234_5678_9ABC,
        source: &source,
        allocation: AllocationId([5; 16]),
        player: PlayerId([6; 32]),
        expires_at: 99,
        user_data: &user_data,
    };
    let seal = keys.next_seal().unwrap();
    assert_eq!((seal.tag, seal.counter), (5, 0));
    let mut blob = [0u8; MAX_BLOB];
    let n = seal_blob(&fields, PID, seal.key, seal.tag, seal.counter, &mut blob).unwrap();
    assert_eq!(
        n, MAX_BLOB,
        "family 7 and 256 bytes of userData are the maximum"
    );
    assert_eq!(blob[0], 5);
    assert_eq!(&blob[1..9], &0u64.to_le_bytes());

    let mut scratch = BlobScratch::new();
    {
        let o = open_blob(&keys, PID, &blob, &mut scratch).unwrap();
        assert_eq!(o.cid(), Cid([9; 8]));
        assert_eq!(o.c2s_secret().as_bytes(), &[3; 32]);
        assert_eq!(o.s2c_secret().as_bytes(), &[4; 32]);
        assert_eq!(o.key_id(), 11);
        assert_eq!(o.nonce(), &[0xA0; 12]);
        assert_eq!(o.issued_at(), 0x1234_5678_9ABC);
        assert_eq!(o.source(), &source);
        assert_eq!(o.allocation(), AllocationId([5; 16]));
        assert_eq!(o.player(), PlayerId([6; 32]));
        assert_eq!(o.expires_at(), 99);
        assert_eq!(o.user_data(), &user_data[..]);
    }
    assert!(
        scratch.is_wiped(),
        "the opened blob's drop wiped its region"
    );

    // protocolId and the key tag are in the AAD; the counter is the nonce; each refuses.
    let bad = |b: &[u8], pid: u32, keys: &BlobKeys| {
        let mut s = BlobScratch::new();
        let r = open_blob(keys, pid, b, &mut s).map(|_| ());
        assert!(s.is_wiped(), "a refusal leaves the scratch wiped");
        r
    };
    assert_eq!(bad(&blob, PID ^ 1, &keys), Err(WireError::BlobOpen));
    let mut other = blob;
    other[1] ^= 1;
    assert_eq!(bad(&other, PID, &keys), Err(WireError::BlobOpen));
    let mut other = blob;
    other[0] = 6;
    assert_eq!(
        bad(&other, PID, &keys),
        Err(WireError::BlobOpen),
        "no live key"
    );
    let mut other = blob;
    other[200] ^= 1;
    assert_eq!(bad(&other, PID, &keys), Err(WireError::BlobOpen));
    assert_eq!(bad(&blob[..24], PID, &keys), Err(WireError::BlobOpen));
    assert_eq!(bad(&[0u8; 456], PID, &keys), Err(WireError::BlobOpen));
    // The tag's right and the key's wrong.
    let other_keys = BlobKeys::pinned(5, key(0x62), Time::ZERO, 0);
    assert_eq!(bad(&blob, PID, &other_keys), Err(WireError::BlobOpen));
}

#[test]
fn blob_seal_nonce_follows_the_counter() {
    let mut keys = pinned_blob_keys();
    let source = blob_source();
    let (c2s, s2c) = (Secret::from_bytes([3; 32]), Secret::from_bytes([4; 32]));
    let fields = BlobFields {
        cid: Cid([9; 8]),
        c2s_secret: &c2s,
        s2c_secret: &s2c,
        key_id: 11,
        nonce: &[0xA0; 12],
        issued_at: 1,
        source: &source,
        allocation: AllocationId([5; 16]),
        player: PlayerId([6; 32]),
        expires_at: 99,
        user_data: &[],
    };
    let mut a = [0u8; MAX_BLOB];
    let s = keys.next_seal().unwrap();
    let n = seal_blob(&fields, PID, s.key, s.tag, s.counter, &mut a).unwrap();
    let mut b = [0u8; MAX_BLOB];
    let s = keys.next_seal().unwrap();
    assert_eq!(s.counter, 1);
    let m = seal_blob(&fields, PID, s.key, s.tag, s.counter, &mut b).unwrap();
    assert_eq!(n, m);
    assert_ne!(a[9..n], b[9..m], "another counter, another keystream");
    let mut scratch = BlobScratch::new();
    assert!(open_blob(&keys, PID, &b[..m], &mut scratch).is_ok());
}

#[test]
fn blob_seal_refusals() {
    let source = blob_source();
    let (c2s, s2c) = (Secret::from_bytes([3; 32]), Secret::from_bytes([4; 32]));
    let long = [0u8; 257];
    let mut fields = BlobFields {
        cid: Cid([9; 8]),
        c2s_secret: &c2s,
        s2c_secret: &s2c,
        key_id: 11,
        nonce: &[0xA0; 12],
        issued_at: 1,
        source: &source,
        allocation: AllocationId([5; 16]),
        player: PlayerId([6; 32]),
        expires_at: 99,
        user_data: &long,
    };
    let mut out = [0u8; MAX_BLOB];
    assert_eq!(
        seal_blob(&fields, PID, &key(1), 0, 0, &mut out),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    fields.user_data = &[];
    // A buffer that fits the plaintext but not the tag leaves no plaintext behind.
    let needed = seal_blob(&fields, PID, &key(1), 0, 0, &mut out).unwrap();
    let mut tight = vec![0u8; needed - 1];
    assert_eq!(
        seal_blob(&fields, PID, &key(1), 0, 0, &mut tight),
        Err(WireError::BufferTooSmall)
    );
    assert!(
        tight[9..].iter().all(|b| *b == 0),
        "the plaintext was wiped"
    );
}

#[test]
fn blob_plaintext_rejects() {
    let source = blob_source();
    let good = blob_plaintext(&source, b"hi");
    let run = |bytes: &[u8]| {
        let mut s = BlobScratch::new();
        let r = decode_blob_plaintext(bytes, &mut s).map(|_| ());
        assert!(s.is_wiped());
        r
    };
    assert_eq!(run(&good), Ok(()));
    let mut b = good.clone();
    b[0] = 2;
    assert_eq!(run(&b), Err(WireError::BlobVersion));
    let mut b = good.clone();
    b.push(0);
    assert_eq!(run(&b), Err(WireError::Codec(CodecError::TrailingBytes)));
    assert_eq!(
        run(&good[..good.len() - 1]),
        Err(WireError::Codec(CodecError::Truncated))
    );
    let mut b = good;
    b[97] = 5; // The source's family.
    assert_eq!(run(&b), Err(WireError::Addr(AddrError::Family)));
    assert_eq!(
        run(&[0u8; MAX_BLOB_PLAINTEXT + 1]),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    // userData over 256 on the wire: the length is the plaintext's last field.
    let mut over = blob_plaintext(&source, &[]);
    over.pop();
    over.extend_from_slice(&[0x81, 0x02]);
    assert_eq!(run(&over), Err(WireError::Codec(CodecError::OverMaximum)));
}

// --- Seeded properties: only the typed error escapes, and accepted input re-encodes exactly. ---

const PROPERTY_RUNS: u64 = 4_000;

#[test]
fn property_connect_request() {
    let base = request_bytes(Profile::Sealed);
    let wt = request_bytes(Profile::TransportSecured);
    let mut rng = Rng(1);
    let mut accepted = 0u32;
    for _ in 0..PROPERTY_RUNS {
        for (profile, base) in [(Profile::Sealed, &base), (Profile::TransportSecured, &wt)] {
            let input = rng.mutate(base);
            let Ok(r) = ConnectRequestV2::decode(&input, profile, PID) else {
                continue;
            };
            accepted += 1;
            let mut out = vec![0u8; profile.handshake_size()];
            let n = ConnectRequestFields {
                protocol_id: r.protocol_id(),
                key_id: r.key_id(),
                expires_at: r.expires_at(),
                nonce: r.nonce(),
                client_random: r.client_random(),
                client_share: r.client_share(),
                cookie: *r.cookie(),
                sealed_token: r.sealed_token(),
            }
            .encode(profile, &mut out)
            .unwrap();
            assert_eq!(&out[..n], &input[..]);
        }
    }
    assert!(
        accepted > 100,
        "the property must see accepted inputs: {accepted}"
    );
}

#[test]
fn property_cookie_reply() {
    let mut base = [0u8; 54];
    CookieReply::new(PID, [1; 32], core::num::NonZeroU8::MIN, [2; 16])
        .encode(&mut base)
        .unwrap();
    let mut rng = Rng(2);
    let mut accepted = 0u32;
    for _ in 0..PROPERTY_RUNS {
        let input = rng.mutate(&base);
        if let Ok(r) = CookieReply::decode(&input) {
            accepted += 1;
            let mut out = [0u8; 54];
            let n = r.encode(&mut out).unwrap();
            assert_eq!(&out[..n], &input[..]);
        }
    }
    assert!(accepted > 100);
}

#[test]
fn property_challenge_response_and_refuse_decoders() {
    let k = key(1);
    let mut chal = vec![0u8; MAX_DATAGRAM];
    let n = challenge_fields(&[1; 64])
        .seal(&k, MAX_DATAGRAM, &mut chal)
        .unwrap();
    chal.truncate(n);
    let mut resp = [0u8; 200];
    let m =
        seal_challenge_response(PID, Cid([1; 8]), &[1; 64], Counter::ZERO, &k, &mut resp).unwrap();
    let mut refuse = [0u8; 200];
    let f = RefuseFields {
        protocol_id: PID,
        client_random: &[1; 32],
        cookie: CookieField::NONE,
        server_random: &[2; 32],
    }
    .seal(&RefuseReason::ServerFull, &k, &mut refuse)
    .unwrap();
    let mut rng = Rng(3);
    let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
    for _ in 0..PROPERTY_RUNS {
        let mut input = rng.mutate(&chal);
        if Challenge::decode(&input).is_ok() {
            a += 1;
            // Open must also stay typed, on a mutated datagram.
            let _ = open_challenge_in_place(&mut input, &k, MAX_DATAGRAM);
        }
        let input = rng.mutate(&resp[..m]);
        if let Ok(r) = ChallengeResponse::decode(&input) {
            b += 1;
            let _ = r.open(&k);
        }
        let mut input = rng.mutate(&refuse[..f]);
        if Refuse::decode(&input).is_ok() {
            c += 1;
            if let Ok(range) = open_refuse_in_place(&mut input, &k) {
                let _ = decode_refuse_plaintext(&input[range]);
            }
        }
    }
    assert!(a > 100 && b > 100 && c > 100, "{a} {b} {c}");
}

#[test]
fn property_short_header_and_plaintexts() {
    let mut rng = Rng(4);
    let mut accepted = 0u32;
    for _ in 0..PROPERTY_RUNS {
        let input = rng.bytes(rng.0 as usize % 64);
        if let Ok(h) = read_short_header(&input, Profile::TransportSecured) {
            accepted += 1;
            assert_eq!(h.byte0(), input[0]);
        }
        let _ = read_short_header(&input, Profile::Sealed);
        // Refuse plaintexts: what is accepted as known re-encodes exactly.
        let short_len = rng.below(8);
        let short = rng.bytes(short_len);
        if let Ok(DecodedRefuse::Known(r)) = decode_refuse_plaintext(&short) {
            let mut out = [0u8; MAX_REFUSE_PLAINTEXT];
            let n = encode_refuse_plaintext(&r, &mut out).unwrap();
            assert_eq!(&out[..n], &short[..]);
        }
        // Disconnect is total; what reads as a reason re-encodes exactly.
        for role in [Role::Client, Role::Server] {
            if let DecodedClose::Reason(r) = decode_disconnect(&short, role) {
                let mut out = [0u8; MAX_DISCONNECT_PLAINTEXT];
                let n = encode_disconnect(&r, &mut out).unwrap();
                assert_eq!(&out[..n], &short[..]);
                assert!(r.sent_by(role));
            }
        }
    }
    assert!(accepted > 100);
}

#[test]
fn property_addr_and_blob() {
    let mut rng = Rng(5);
    let base_set = AddrSet::new(Some([1; 4]), Some([2; 16]), 9).unwrap();
    let (set_bytes, set_len) = base_set.encoded().unwrap();
    let source = Addr::v6([0x20; 16], 7).unwrap();
    let base_blob = blob_plaintext(&source, b"user data");
    let (mut sets, mut addrs, mut blobs) = (0u32, 0u32, 0u32);
    for _ in 0..PROPERTY_RUNS {
        let input = rng.mutate(&set_bytes[..set_len]);
        if let Ok(s) = AddrSet::decode(&input) {
            sets += 1;
            let (bytes, len) = s.encoded().unwrap();
            assert_eq!(&bytes[..len], &input[..]);
        }
        let (a, alen) = source.encoded().unwrap();
        let input = rng.mutate(&a[..alen]);
        if let Ok(parsed) = Addr::decode(&input) {
            addrs += 1;
            let (bytes, len) = parsed.encoded().unwrap();
            assert_eq!(&bytes[..len], &input[..]);
        }
        let input = rng.mutate(&base_blob);
        let mut scratch = BlobScratch::new();
        if let Ok(o) = decode_blob_plaintext(&input, &mut scratch) {
            blobs += 1;
            let mut out = vec![0u8; MAX_BLOB_PLAINTEXT];
            let n = encode_blob_plaintext(
                &BlobFields {
                    cid: o.cid(),
                    c2s_secret: o.c2s_secret(),
                    s2c_secret: o.s2c_secret(),
                    key_id: o.key_id(),
                    nonce: o.nonce(),
                    issued_at: o.issued_at(),
                    source: o.source(),
                    allocation: o.allocation(),
                    player: o.player(),
                    expires_at: o.expires_at(),
                    user_data: o.user_data(),
                },
                &mut out,
            )
            .unwrap();
            assert_eq!(&out[..n], &input[..]);
        } else {
            assert!(scratch.is_wiped());
        }
    }
    assert!(
        sets > 100 && addrs > 100 && blobs > 100,
        "{sets} {addrs} {blobs}"
    );
}

#[test]
fn decoders_read_nothing_past_their_caps() {
    // A reader-level check that the maximum-length varBytes prefix alone is refused early.
    let mut bytes = vec![0x53u8];
    bytes.extend_from_slice(&PID.to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
    assert_eq!(
        ChallengeResponse::decode(&bytes),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    let mut r = Reader::new(&[]);
    assert!(r.read_u8().is_err());
}

#[test]
fn address_families_are_canonical() {
    const MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 1];
    const GLOBAL: [u8; 16] = [0x20; 16];
    const LAST_OF_FE80_10: [u8; 16] = [
        0xFE, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1, 1, 1, 1, 1, 1, 1, 1,
    ];
    const JUST_PAST_FE80_10: [u8; 16] = [0xFE, 0xC0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
    const JUST_BEFORE_FE80_10: [u8; 16] = [0xFE, 0x7F, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
    const NOT_QUITE_MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFE, 192, 0, 2, 1];
    let bad = AddrError::NotCanonical;
    // Family 6: never a mapped or link-local address.
    assert_eq!(Addr::v6(MAPPED, 9), Err(bad));
    assert_eq!(Addr::v6(LINK_LOCAL, 9), Err(bad));
    assert_eq!(Addr::v6(LAST_OF_FE80_10, 9), Err(bad));
    assert!(Addr::v6(GLOBAL, 9).is_ok());
    assert!(Addr::v6(JUST_PAST_FE80_10, 9).is_ok());
    assert!(Addr::v6(JUST_BEFORE_FE80_10, 9).is_ok());
    assert!(Addr::v6(NOT_QUITE_MAPPED, 9).is_ok());
    // Family 7: only a link-local address.
    assert_eq!(Addr::link_local(GLOBAL, 1, 9), Err(bad));
    assert_eq!(Addr::link_local(MAPPED, 1, 9), Err(bad));
    assert_eq!(Addr::link_local(JUST_PAST_FE80_10, 1, 9), Err(bad));
    assert!(Addr::link_local(LINK_LOCAL, 1, 9).is_ok());
    assert!(Addr::link_local(LAST_OF_FE80_10, 1, 9).is_ok());
    // The decoder says the same, and the set, whose family 6 is the same rule.
    let wire6 = |ip: [u8; 16]| {
        let mut v = vec![6u8];
        v.extend_from_slice(&ip);
        v.extend_from_slice(&[9, 0]);
        v
    };
    assert_eq!(Addr::decode(&wire6(MAPPED)), Err(WireError::Addr(bad)));
    assert_eq!(Addr::decode(&wire6(LINK_LOCAL)), Err(WireError::Addr(bad)));
    assert!(Addr::decode(&wire6(GLOBAL)).is_ok());
    let mut wire7 = vec![7u8];
    wire7.extend_from_slice(&GLOBAL);
    wire7.extend_from_slice(&[1, 0, 0, 0, 9, 0]);
    assert_eq!(Addr::decode(&wire7), Err(WireError::Addr(bad)));
    let in_set = |ip| {
        let mut v = vec![1u8];
        v.extend_from_slice(&wire6(ip));
        v
    };
    assert_eq!(AddrSet::decode(&in_set(MAPPED)), Err(WireError::Addr(bad)));
    assert_eq!(
        AddrSet::decode(&in_set(LINK_LOCAL)),
        Err(WireError::Addr(bad))
    );
    assert!(AddrSet::decode(&in_set(GLOBAL)).is_ok());
    assert_eq!(AddrSet::new(None, Some(MAPPED), 9), Err(bad));
    assert_eq!(AddrSet::new(None, Some(LINK_LOCAL), 9), Err(bad));
    // from_socket routes each to its canonical family, so it never produces the error.
    let mapped = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(MAPPED), 9, 0, 0));
    assert_eq!(Addr::from_socket(mapped), Addr::v4([192, 0, 2, 1], 9));
    let ll = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(LINK_LOCAL), 9, 0, 3));
    assert_eq!(Addr::from_socket(ll), Addr::link_local(LINK_LOCAL, 3, 9));
    assert_eq!(bad.code(), 0x1246);
}

#[test]
fn an_authenticated_empty_refuse_is_refuse_malformed() {
    let k = key(0x51);
    let mut head = vec![0x54u8];
    head.extend_from_slice(&PID.to_le_bytes());
    head.extend_from_slice(&[0xC1; 32]);
    head.extend_from_slice(&[0; 17]);
    head.extend_from_slice(&[0xD2; 32]);
    let tag = aead_seal_in_place(&k, &[0; 12], &head, &mut []).unwrap();
    let mut d = head;
    d.extend_from_slice(&tag);
    let range = open_refuse_in_place(&mut d, &k).unwrap();
    assert!(range.is_empty());
    assert_eq!(
        decode_refuse_plaintext(&d[range]),
        Err(WireError::RefuseMalformed)
    );
    // A forgery of that shape is only `refuse_open`, so it cannot kill the attempt.
    let mut forged = d.clone();
    assert_eq!(
        open_refuse_in_place(&mut forged, &key(0x52)),
        Err(WireError::AuthenticationFailed)
    );
}

/// A genuine blob over an empty plaintext is 25 bytes: it authenticates, so it is `blob_malformed`,
/// not `blob_open` (W12-V8, TS's R3).
#[test]
fn open_blob_empty_plaintext_is_malformed() {
    let keys = pinned_blob_keys();
    let mut aad = std::vec::Vec::from(&b"\x0fnetcore v2 blob"[..]);
    aad.extend_from_slice(&PID.to_le_bytes());
    aad.push(5);
    let mut body = std::vec::Vec::new();
    let tag = aead_seal_in_place(&key(0x61), &[0; 12], &aad, &mut body).unwrap();
    let mut blob = vec![5u8];
    blob.extend_from_slice(&0u64.to_le_bytes());
    blob.extend_from_slice(&tag);
    assert_eq!(blob.len(), 25);
    let mut scratch = BlobScratch::new();
    let e = open_blob(&keys, PID, &blob, &mut scratch)
        .map(|_| ())
        .unwrap_err();
    assert_ne!(e, WireError::BlobOpen);
    assert!(scratch.is_wiped());
    let mut short = BlobScratch::new();
    assert_eq!(
        open_blob(&keys, PID, &blob[..24], &mut short)
            .map(|_| ())
            .unwrap_err(),
        WireError::BlobOpen
    );
}

/// `open_blob` parses attacker bytes before the AEAD (C3v2's common rule): any bytes end in its typed
/// error with the scratch wiped, a plaintext sealed under the live key decodes or is refused as
/// `blob_malformed`, and what opens re-seals byte for byte.
#[test]
fn property_open_blob() {
    let keys = pinned_blob_keys();
    let source = blob_source();
    let plain = blob_plaintext(&source, b"user data");
    let seal_raw = |plain: &[u8]| {
        let mut aad = std::vec::Vec::from(&b"\x0fnetcore v2 blob"[..]);
        aad.extend_from_slice(&PID.to_le_bytes());
        aad.push(5);
        let mut body = plain.to_vec();
        let tag = aead_seal_in_place(&key(0x61), &[0; 12], &aad, &mut body).unwrap();
        let mut blob = vec![5u8];
        blob.extend_from_slice(&0u64.to_le_bytes());
        blob.extend_from_slice(&body);
        blob.extend_from_slice(&tag);
        blob
    };
    let base = seal_raw(&plain);
    let mut rng = Rng(6);
    let (mut opened, mut malformed, mut refused) = (0u32, 0u32, 0u32);
    let check = |blob: &[u8], opened: &mut u32, malformed: &mut u32, refused: &mut u32| {
        let mut scratch = BlobScratch::new();
        match open_blob(&keys, PID, blob, &mut scratch) {
            Ok(o) => {
                *opened += 1;
                let mut out = vec![0u8; blob.len()];
                let n = seal_blob(
                    &BlobFields {
                        cid: o.cid(),
                        c2s_secret: o.c2s_secret(),
                        s2c_secret: o.s2c_secret(),
                        key_id: o.key_id(),
                        nonce: o.nonce(),
                        issued_at: o.issued_at(),
                        source: o.source(),
                        allocation: o.allocation(),
                        player: o.player(),
                        expires_at: o.expires_at(),
                        user_data: o.user_data(),
                    },
                    PID,
                    &key(0x61),
                    5,
                    0,
                    &mut out,
                )
                .unwrap();
                assert_eq!(&out[..n], blob);
            }
            Err(WireError::BlobOpen) => *refused += 1,
            Err(_) => *malformed += 1,
        }
        assert!(
            scratch.is_wiped(),
            "every outcome ends with the scratch wiped"
        );
    };
    for _ in 0..PROPERTY_RUNS {
        // Mutated on the wire: the AEAD refuses all but the unchanged.
        check(
            &rng.mutate(&base),
            &mut opened,
            &mut malformed,
            &mut refused,
        );
        // Mutated, then properly sealed: this is what reaches the decoder after the open.
        let mutated = rng.mutate(&plain);
        if mutated.len() <= MAX_BLOB_PLAINTEXT {
            check(
                &seal_raw(&mutated),
                &mut opened,
                &mut malformed,
                &mut refused,
            );
        }
    }
    assert!(
        opened > 100 && malformed > 100 && refused > 100,
        "{opened} {malformed} {refused}"
    );
}
