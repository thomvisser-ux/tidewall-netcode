//! The v2 token: seal and open with `keyId` in the AAD (T7), the constant sealed length (T28), the
//! decoder's rejects, the time check, wipes; the client token's typed errors; issuance.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]
#![allow(
    clippy::vec_box,
    clippy::type_complexity,
    reason = "the type pins spell out the exact boxed types they pin"
)]

extern crate std;

use std::boxed::Box;

use std::vec;

use netcore_base::ErrorCode;

use super::*;
use crate::wire::v2::{AddrError, ConnectRequestFields, CookieField, Profile};
use crate::wire::{MAX_DATAGRAM, v2::protocol_id};

const PID: u32 = 0x4d50_0002;
const KEY_ID: u32 = 42;
const EXPIRES: u32 = 1_760_000_000;
const NOW: UnixMs = UnixMs::from_millis(1_760_000_000_000 - 10_000);
const SIM: [u8; 32] = [0x51; 32];

/// splitmix64 over a finite budget of bytes (a draw past it is refused).
struct Stream(u64, usize);

impl Entropy for Stream {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.1 {
            return Err(EntropyError::Refused);
        }
        self.1 -= out.len();
        for b in out.iter_mut() {
            self.0 = self
                .0
                .wrapping_add(0x9E37_79B9_7F4A_7C15)
                .wrapping_mul(0xBF58_476D_1CE4_E5B9);
            *b = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

fn entropy() -> Stream {
    Stream(99, 1 << 20)
}

fn set() -> AddrSet {
    AddrSet::new(Some([192, 0, 2, 1]), Some([0x20; 16]), 443).unwrap()
}

fn epoch_key() -> Key {
    Key::from_bytes([0xE0; 32])
}

fn store() -> EpochKeys {
    let mut s = EpochKeys::new(30_000);
    s.deliver(
        KEY_ID,
        &epoch_key(),
        UnixMs::from_millis(u64::from(EXPIRES) * 1000),
    )
    .unwrap();
    s
}

fn sealed_with(suite: u8, user_data: &[u8], k_tok: &Secret) -> [u8; TOKEN_SEALED] {
    let addr_set = set();
    let mut out = [0u8; TOKEN_SEALED];
    seal_token_v2(
        &TokenFieldsV2 {
            suite,
            addr_set: &addr_set,
            k_tok,
            allocation: AllocationId([0xA1; 16]),
            player: PlayerId([0xB2; 32]),
            sim_id: &SIM,
            user_data,
        },
        &epoch_key(),
        KEY_ID,
        &[0x0C; 12],
        PID,
        EXPIRES,
        &mut out,
    )
    .unwrap();
    out
}

fn request<'a>(
    sealed: &'a [u8; TOKEN_SEALED],
    buf: &'a mut [u8],
    key_id: u32,
    expires_at: u32,
    nonce: &'a [u8; 12],
) -> ConnectRequestV2<'a> {
    let n = ConnectRequestFields {
        protocol_id: PID,
        key_id,
        expires_at,
        nonce,
        client_random: &[1; 32],
        client_share: &[0; 32],
        cookie: CookieField::NONE,
        sealed_token: sealed,
    }
    .encode(Profile::Sealed, buf)
    .unwrap();
    ConnectRequestV2::decode(&buf[..n], Profile::Sealed, PID).unwrap()
}

#[test]
fn error_codes_are_pinned() {
    let pin = |e: TokenErrorV2| match e {
        TokenErrorV2::Expired => 0x1390,
        TokenErrorV2::TooFarAhead => 0x1391,
        TokenErrorV2::UnknownKey => 0x1392,
        TokenErrorV2::AuthenticationFailed => 0x1393,
        TokenErrorV2::Codec(_) => 0x1394,
        TokenErrorV2::Addr(_) => 0x1395,
        TokenErrorV2::NonZeroPadding => 0x1396,
    };
    for e in [
        TokenErrorV2::Expired,
        TokenErrorV2::TooFarAhead,
        TokenErrorV2::UnknownKey,
        TokenErrorV2::AuthenticationFailed,
        TokenErrorV2::Codec(CodecError::Truncated),
        TokenErrorV2::Addr(AddrError::Count),
        TokenErrorV2::NonZeroPadding,
    ] {
        assert_eq!(e.code(), pin(e));
    }
    let pin = |e: ClientTokenErrorV2| match e {
        ClientTokenErrorV2::Protocol => 0x13A0,
        ClientTokenErrorV2::EntryCount => 0x13A1,
        ClientTokenErrorV2::Suite => 0x13A2,
        ClientTokenErrorV2::AddressOverlap => 0x13A3,
        ClientTokenErrorV2::DuplicateKey => 0x13A4,
        ClientTokenErrorV2::Trailing => 0x13A5,
        ClientTokenErrorV2::Codec(_) => 0x13A6,
        ClientTokenErrorV2::Addr(_) => 0x13A7,
        ClientTokenErrorV2::BufferTooSmall => 0x13A8,
    };
    for e in [
        ClientTokenErrorV2::Protocol,
        ClientTokenErrorV2::EntryCount,
        ClientTokenErrorV2::Suite,
        ClientTokenErrorV2::AddressOverlap,
        ClientTokenErrorV2::DuplicateKey,
        ClientTokenErrorV2::Trailing,
        ClientTokenErrorV2::Codec(CodecError::Truncated),
        ClientTokenErrorV2::Addr(AddrError::Count),
        ClientTokenErrorV2::BufferTooSmall,
    ] {
        assert_eq!(e.code(), pin(e));
    }
    let pin = |e: IssueErrorV2| match e {
        IssueErrorV2::Suite1NotEnabled => 0x13B0,
        IssueErrorV2::LifetimeTooLong => 0x13B1,
        IssueErrorV2::AlreadyExpired => 0x13B2,
        IssueErrorV2::AddressNotRegistered => 0x13B3,
        IssueErrorV2::AddressOverlap => 0x13B4,
        IssueErrorV2::UserDataTooLong => 0x13B5,
        IssueErrorV2::EpochLength => 0x13B6,
        IssueErrorV2::KeyIdExhausted => 0x13B7,
        IssueErrorV2::Entropy(_) => 0x13B8,
        IssueErrorV2::TimeOverflow => 0x13B9,
        IssueErrorV2::SealRefused => 0x13BA,
        IssueErrorV2::Key(_) => 0x13BB,
        IssueErrorV2::EpochTooShort => 0x13BC,
    };
    for e in [
        IssueErrorV2::Suite1NotEnabled,
        IssueErrorV2::LifetimeTooLong,
        IssueErrorV2::AlreadyExpired,
        IssueErrorV2::AddressNotRegistered,
        IssueErrorV2::AddressOverlap,
        IssueErrorV2::UserDataTooLong,
        IssueErrorV2::EpochLength,
        IssueErrorV2::KeyIdExhausted,
        IssueErrorV2::Entropy(EntropyError::Refused),
        IssueErrorV2::TimeOverflow,
        IssueErrorV2::SealRefused,
        IssueErrorV2::Key(KeyError::Hkdf),
        IssueErrorV2::EpochTooShort,
    ] {
        assert_eq!(e.code(), pin(e));
    }
}

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {
    assert!(core::mem::needs_drop::<T>());
}

#[test]
fn key_holding_types_wipe_on_drop() {
    assert_zeroize_on_drop::<TokenScratchV2>();
    assert_zeroize_on_drop::<ClientTokenEntryV2>();
    assert_zeroize_on_drop::<TokenV2Private<'_>>();
    assert!(core::mem::needs_drop::<EpochIssuer>());
    assert!(core::mem::needs_drop::<ClientTokenV2>());
    // A drop of the opened token, on real storage, is `open_round_trip_and_wipe` below.
}

#[test]
fn open_round_trip_and_wipe() {
    let k_tok = Secret::from_bytes([0x7A; 32]);
    let sealed = sealed_with(2, b"user", &k_tok);
    let mut buf = [0u8; MAX_DATAGRAM];
    let nonce = [0x0C; 12];
    let req = request(&sealed, &mut buf, KEY_ID, EXPIRES, &nonce);
    let timely = check_token_time(&req, NOW, 30_000).unwrap();
    let mut scratch = TokenScratchV2::new();
    {
        let t = open_token_v2(&store(), &timely, &mut scratch).unwrap();
        assert_eq!(t.suite_byte(), 2);
        assert_eq!(t.suite(), Some(Suite::NoExchange));
        assert_eq!(t.addr_set(), &set());
        assert_eq!(t.k_tok().as_bytes(), &[0x7A; 32]);
        assert_eq!(t.allocation(), AllocationId([0xA1; 16]));
        assert_eq!(t.player(), PlayerId([0xB2; 32]));
        assert_eq!(t.sim_id(), &SIM);
        assert_eq!(t.user_data(), b"user");
    }
    assert!(
        scratch.is_wiped(),
        "the opened token's drop wiped its region"
    );
}

#[test]
fn t7_each_aad_field_flipped_fails_open() {
    let k_tok = Secret::from_bytes([0x7A; 32]);
    let sealed = sealed_with(2, b"", &k_tok);
    let nonce = [0x0C; 12];
    let run = |key_id: u32, expires: u32, nonce: &[u8; 12], protocol: u32| {
        let mut buf = [0u8; MAX_DATAGRAM];
        let n = ConnectRequestFields {
            protocol_id: protocol,
            key_id,
            expires_at: expires,
            nonce,
            client_random: &[1; 32],
            client_share: &[0; 32],
            cookie: CookieField::NONE,
            sealed_token: &sealed,
        }
        .encode(Profile::Sealed, &mut buf)
        .unwrap();
        let req = ConnectRequestV2::decode(&buf[..n], Profile::Sealed, protocol).unwrap();
        let mut keys = EpochKeys::new(30_000);
        keys.deliver(
            key_id,
            &epoch_key(),
            UnixMs::from_millis(u64::from(EXPIRES) * 1000),
        )
        .unwrap();
        let timely = TimelyRequestV2::untimed(&req, NOW);
        let mut scratch = TokenScratchV2::new();
        let r = open_token_v2(&keys, &timely, &mut scratch).map(|_| ());
        assert!(scratch.is_wiped());
        r
    };
    assert_eq!(
        run(KEY_ID, EXPIRES, &nonce, PID),
        Ok(()),
        "the positive control"
    );
    let refused = Err(TokenErrorV2::AuthenticationFailed);
    assert_eq!(run(KEY_ID ^ 1, EXPIRES, &nonce, PID), refused, "keyId");
    assert_eq!(run(KEY_ID, EXPIRES ^ 1, &nonce, PID), refused, "expiresAt");
    assert_eq!(
        run(KEY_ID, EXPIRES, &nonce, PID ^ 0x1_0000),
        refused,
        "protocolId"
    );
    assert_eq!(run(KEY_ID, EXPIRES, &[0x0D; 12], PID), refused, "nonce");
    assert_eq!(protocol_id(0x4d50), PID);
}

#[test]
fn unknown_key_runs_no_aead_and_a_tampered_token_fails() {
    let k_tok = Secret::from_bytes([0x7A; 32]);
    let sealed = sealed_with(2, b"", &k_tok);
    let nonce = [0x0C; 12];
    let mut buf = [0u8; MAX_DATAGRAM];
    let req = request(&sealed, &mut buf, KEY_ID + 1, EXPIRES, &nonce);
    let mut scratch = TokenScratchV2::new();
    assert_eq!(
        open_token_v2(&store(), &TimelyRequestV2::untimed(&req, NOW), &mut scratch).map(|_| ()),
        Err(TokenErrorV2::UnknownKey)
    );
    // A key past its life is unknown, at the request's token time.
    let late = UnixMs::from_millis(u64::from(EXPIRES) * 1000 + 35_001);
    let mut buf = [0u8; MAX_DATAGRAM];
    let req = request(&sealed, &mut buf, KEY_ID, EXPIRES, &nonce);
    assert_eq!(
        open_token_v2(
            &store(),
            &TimelyRequestV2::untimed(&req, late),
            &mut scratch
        )
        .map(|_| ()),
        Err(TokenErrorV2::UnknownKey)
    );
    // Control at the last live millisecond.
    let last = UnixMs::from_millis(u64::from(EXPIRES) * 1000 + 35_000);
    assert!(
        open_token_v2(
            &store(),
            &TimelyRequestV2::untimed(&req, last),
            &mut scratch
        )
        .is_ok()
    );
    for i in [0, 100, 495, 496, 511] {
        let mut bad = sealed;
        bad[i] ^= 1;
        let mut buf = [0u8; MAX_DATAGRAM];
        let req = request(&bad, &mut buf, KEY_ID, EXPIRES, &nonce);
        let mut scratch = TokenScratchV2::new();
        assert_eq!(
            open_token_v2(&store(), &TimelyRequestV2::untimed(&req, NOW), &mut scratch).map(|_| ()),
            Err(TokenErrorV2::AuthenticationFailed),
            "byte {i}"
        );
        assert!(scratch.is_wiped());
    }
}

#[test]
fn t28_the_sealed_length_is_constant() {
    // The output is the type's fixed array; what must hold is that its size does not vary and that
    // the largest plaintext fits. 256 bytes of userData is the longest there is.
    let k_tok = Secret::from_bytes([1; 32]);
    for len in [0usize, 1, 255, 256] {
        let data = vec![0xCD; len];
        let sealed = sealed_with(2, &data, &k_tok);
        assert_eq!(sealed.len(), TOKEN_SEALED);
        let nonce = [0x0C; 12];
        let mut buf = [0u8; MAX_DATAGRAM];
        let req = request(&sealed, &mut buf, KEY_ID, EXPIRES, &nonce);
        let mut scratch = TokenScratchV2::new();
        let t =
            open_token_v2(&store(), &TimelyRequestV2::untimed(&req, NOW), &mut scratch).unwrap();
        assert_eq!(t.user_data(), &data[..]);
    }
    // P.12's sizes: 398 is the largest plaintext; 98 bytes stay free.
    let plain = 1 + 27 + 32 + 16 + 32 + 32 + 2 + 256;
    assert_eq!(plain, 398);
    assert_eq!(TOKEN_PLAINTEXT - plain, 98);
    let long = vec![0u8; 257];
    let addr_set = set();
    let mut out = [0u8; TOKEN_SEALED];
    assert_eq!(
        seal_token_v2(
            &TokenFieldsV2 {
                suite: 2,
                addr_set: &addr_set,
                k_tok: &k_tok,
                allocation: AllocationId([0; 16]),
                player: PlayerId([0; 32]),
                sim_id: &SIM,
                user_data: &long,
            },
            &epoch_key(),
            KEY_ID,
            &[0; 12],
            PID,
            EXPIRES,
            &mut out
        ),
        Err(IssueErrorV2::UserDataTooLong)
    );
}

#[test]
fn time_check_edges() {
    let k_tok = Secret::from_bytes([1; 32]);
    let sealed = sealed_with(2, b"", &k_tok);
    let nonce = [0x0C; 12];
    let mut buf = [0u8; MAX_DATAGRAM];
    let req = request(&sealed, &mut buf, KEY_ID, EXPIRES, &nonce);
    let expiry = u64::from(EXPIRES) * 1000;
    let at = |ms: u64| check_token_time(&req, UnixMs::from_millis(ms), 30_000).map(|_| ());
    assert_eq!(at(expiry - 1), Ok(()));
    assert_eq!(at(expiry), Err(TokenErrorV2::Expired));
    assert_eq!(at(expiry + 1), Err(TokenErrorV2::Expired));
    assert_eq!(
        at(expiry - 35_000),
        Ok(()),
        "exactly maxTtl + TOKEN_SKEW ahead"
    );
    assert_eq!(at(expiry - 35_001), Err(TokenErrorV2::TooFarAhead));
}

/// A plaintext from raw pieces.
fn plain(suite: u8, set_bytes: &[u8], user_len: &[u8], user: &[u8]) -> [u8; TOKEN_PLAINTEXT] {
    let mut p = [0u8; TOKEN_PLAINTEXT];
    let mut w = Writer::new(&mut p);
    w.write_u8(suite).unwrap();
    w.write_bytes(set_bytes).unwrap();
    w.write_bytes(&[0x7A; 32]).unwrap();
    w.write_bytes(&[0xA1; 16]).unwrap();
    w.write_bytes(&[0xB2; 32]).unwrap();
    w.write_bytes(&SIM).unwrap();
    w.write_bytes(user_len).unwrap();
    w.write_bytes(user).unwrap();
    p
}

const SET_BYTES: [u8; 8] = [1, 4, 192, 0, 2, 1, 0xBB, 0x01];

#[test]
fn plaintext_decoder_rejects() {
    let run = |p: &[u8]| {
        let mut s = TokenScratchV2::new();
        let r = decode_token_plaintext_v2(p, &mut s).map(|t| t.suite_byte());
        assert!(s.is_wiped());
        r
    };
    assert_eq!(run(&plain(2, &SET_BYTES, &[0], &[])), Ok(2));
    // Suite 0 and 3 decode: step 12 refuses them, not the decoder (P.12).
    assert_eq!(run(&plain(0, &SET_BYTES, &[0], &[])), Ok(0));
    assert_eq!(run(&plain(3, &SET_BYTES, &[0], &[])), Ok(3));
    assert_eq!(
        run(&plain(2, &[3, 4], &[0], &[])),
        Err(TokenErrorV2::Addr(AddrError::Count))
    );
    // A non-zero padding byte, first and last.
    let mut p = plain(2, &SET_BYTES, &[1], b"x");
    let end = 1 + SET_BYTES.len() + 32 + 16 + 32 + 32 + 2;
    assert_eq!(run(&p), Ok(2));
    p[end] = 1;
    assert_eq!(run(&p), Err(TokenErrorV2::NonZeroPadding));
    let mut p = plain(2, &SET_BYTES, &[1], b"x");
    p[TOKEN_PLAINTEXT - 1] = 1;
    assert_eq!(run(&p), Err(TokenErrorV2::NonZeroPadding));
    // userData over 256.
    assert_eq!(
        run(&plain(2, &SET_BYTES, &[0x81, 0x02], &[])),
        Err(TokenErrorV2::Codec(CodecError::OverMaximum))
    );
    assert_eq!(run(&plain(2, &SET_BYTES, &[0x80, 0x02], &[1; 256])), Ok(2));
    // A length past the plaintext.
    assert!(run(&plain(2, &SET_BYTES, &[0x80, 0x00], &[])).is_err());
    // Any other plaintext length.
    assert_eq!(
        run(&[0u8; 495]),
        Err(TokenErrorV2::Codec(CodecError::OutOfRange))
    );
}

#[test]
fn property_plaintext_only_the_typed_error_escapes() {
    let base = plain(2, &SET_BYTES, &[2], b"hi");
    let mut seed = 7u64;
    let mut next = move || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z ^ (z >> 27)
    };
    let mut accepted = 0u32;
    for _ in 0..4000 {
        let mut p = base;
        for _ in 0..=(next() % 3) {
            let i = (next() % 140) as usize;
            p[i] = next() as u8;
        }
        let mut s = TokenScratchV2::new();
        if let Ok(t) = decode_token_plaintext_v2(&p, &mut s) {
            accepted += 1;
            assert!(t.user_data().len() <= MAX_USER_DATA);
            // What is accepted re-encodes byte for byte.
            let fields = TokenFieldsV2 {
                suite: t.suite_byte(),
                addr_set: t.addr_set(),
                k_tok: t.k_tok(),
                allocation: t.allocation(),
                player: t.player(),
                sim_id: t.sim_id(),
                user_data: t.user_data(),
            };
            let mut again = TokenScratchV2::new();
            fields.encode_into(&mut again).unwrap();
            assert_eq!(again.buf.0, p);
        } else {
            assert!(s.is_wiped());
        }
    }
    assert!(accepted > 100, "{accepted}");
}

fn entry(last_ip: u8, k: u8) -> Box<ClientTokenEntryV2> {
    Box::new(ClientTokenEntryV2::new(
        AddrSet::new(Some([192, 0, 2, last_ip]), None, 443).unwrap(),
        Suite::NoExchange,
        u32::from(last_ip),
        [last_ip; 12],
        [last_ip; TOKEN_SEALED],
        Secret::from_bytes([k; 32]),
    ))
}

fn encoded(entries: std::vec::Vec<Box<ClientTokenEntryV2>>) -> std::vec::Vec<u8> {
    let token = ClientTokenV2::new(PID, EXPIRES, entries).unwrap();
    let mut out = vec![0u8; 4 + 4 + 1 + 4 * (27 + 1 + 4 + 12 + TOKEN_SEALED + 32)];
    let n = token.encode(&mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn client_token_round_trip_and_consumption() {
    let bytes = encoded(vec![entry(1, 1), entry(2, 2), entry(3, 3), entry(4, 4)]);
    let mut t = ClientTokenV2::decode(&bytes, PID).unwrap();
    assert_eq!(t.protocol_id(), PID);
    assert_eq!(t.expires_at(), EXPIRES);
    assert_eq!(t.remaining(), 4);
    let mut again = vec![0u8; bytes.len()];
    assert_eq!(t.encode(&mut again), Ok(bytes.len()));
    assert_eq!(again, bytes);
    // The backend's order; each entry only once.
    for k in 1..=4u8 {
        let e = t.take_next().unwrap();
        assert_eq!(e.k_tok().as_bytes(), &[k; 32]);
        assert_eq!(e.key_id(), u32::from(k));
        assert_eq!(e.nonce(), &[k; 12]);
        assert_eq!(e.sealed_token(), &[k; TOKEN_SEALED]);
        assert_eq!(e.suite(), Suite::NoExchange);
        assert_eq!(e.addr_set().v4(), Some([192, 0, 2, k]));
    }
    assert!(t.take_next().is_none());
    assert_eq!(t.remaining(), 0);
    let s = std::format!("{:?}", entry(1, 0xAB));
    assert!(!s.contains("171"), "K_tok is not printed: {s}");
}

#[test]
fn client_token_typed_errors() {
    let dec = |b: &[u8]| ClientTokenV2::decode(b, PID).map(|_| ()).unwrap_err();
    let one = encoded(vec![entry(1, 1)]);
    assert!(ClientTokenV2::decode(&one, PID).is_ok());
    // protocolId first, even over a bad count.
    let mut b = one.clone();
    b[0] ^= 1;
    b[8] = 0;
    assert_eq!(dec(&b), ClientTokenErrorV2::Protocol);
    // n = 0 and n = 5.
    let mut b = one.clone();
    b[8] = 0;
    assert_eq!(dec(&b), ClientTokenErrorV2::EntryCount);
    let mut b = one.clone();
    b[8] = 5;
    assert_eq!(dec(&b), ClientTokenErrorV2::EntryCount);
    // A bad suite: the byte after the entry's 8-byte address set.
    for suite in [0u8, 3] {
        let mut b = one.clone();
        b[9 + 8] = suite;
        assert_eq!(dec(&b), ClientTokenErrorV2::Suite);
    }
    // Overlapping address sets, and a stricter-than-equal overlap; duplicate K_tok; control.
    let same = encoded_unchecked(&[entry(1, 1), entry(1, 2)]);
    assert_eq!(dec(&same), ClientTokenErrorV2::AddressOverlap);
    let partial = {
        let a = entry(1, 1);
        let b = Box::new(ClientTokenEntryV2::new(
            AddrSet::new(Some([192, 0, 2, 1]), Some([0x20; 16]), 443).unwrap(),
            Suite::NoExchange,
            2,
            [2; 12],
            [2; TOKEN_SEALED],
            Secret::from_bytes([2; 32]),
        ));
        encoded_unchecked(&[a, b])
    };
    assert_eq!(dec(&partial), ClientTokenErrorV2::AddressOverlap);
    let dup = encoded_unchecked(&[entry(1, 7), entry(2, 7)]);
    assert_eq!(dec(&dup), ClientTokenErrorV2::DuplicateKey);
    assert!(ClientTokenV2::decode(&encoded_unchecked(&[entry(1, 7), entry(2, 8)]), PID).is_ok());
    // Overlap outranks a duplicate key, and both outrank trailing bytes (P.12's order).
    let mut both = encoded_unchecked(&[entry(1, 7), entry(1, 7)]);
    assert_eq!(dec(&both), ClientTokenErrorV2::AddressOverlap);
    both.push(0);
    assert_eq!(dec(&both), ClientTokenErrorV2::AddressOverlap);
    let mut trailing = one.clone();
    trailing.push(0);
    assert_eq!(dec(&trailing), ClientTokenErrorV2::Trailing);
    assert_eq!(
        dec(&one[..one.len() - 1]),
        ClientTokenErrorV2::Codec(CodecError::Truncated)
    );
    assert_eq!(dec(&[]), ClientTokenErrorV2::Codec(CodecError::Truncated));
    // A bad address set.
    let mut b = one.clone();
    b[9] = 3;
    assert_eq!(dec(&b), ClientTokenErrorV2::Addr(AddrError::Count));
    // The constructor judges the same rules.
    assert_eq!(
        ClientTokenV2::new(PID, EXPIRES, vec![])
            .map(|_| ())
            .unwrap_err(),
        ClientTokenErrorV2::EntryCount
    );
    assert_eq!(
        ClientTokenV2::new(
            PID,
            EXPIRES,
            vec![
                entry(1, 1),
                entry(2, 2),
                entry(3, 3),
                entry(4, 4),
                entry(5, 5)
            ]
        )
        .map(|_| ())
        .unwrap_err(),
        ClientTokenErrorV2::EntryCount
    );
    assert_eq!(
        ClientTokenV2::new(PID, EXPIRES, vec![entry(1, 1), entry(2, 1)])
            .map(|_| ())
            .unwrap_err(),
        ClientTokenErrorV2::DuplicateKey
    );
    let token = ClientTokenV2::new(PID, EXPIRES, vec![entry(1, 1)]).unwrap();
    let mut small = [0u8; 20];
    assert_eq!(
        token.encode(&mut small),
        Err(ClientTokenErrorV2::BufferTooSmall)
    );
}

/// Encodes entries with no judging, so the decoder can be shown what the constructor refuses.
fn encoded_unchecked(entries: &[Box<ClientTokenEntryV2>]) -> std::vec::Vec<u8> {
    let mut out = vec![0u8; 3000];
    let mut w = Writer::new(&mut out);
    w.write_u32(PID).unwrap();
    w.write_u32(EXPIRES).unwrap();
    w.write_u8(u8::try_from(entries.len()).unwrap()).unwrap();
    for e in entries {
        e.addr_set().write(&mut w).unwrap();
        w.write_u8(e.suite().to_byte()).unwrap();
        w.write_u32(e.key_id()).unwrap();
        w.write_bytes(e.nonce()).unwrap();
        w.write_bytes(e.sealed_token()).unwrap();
        w.write_bytes(e.k_tok().as_bytes()).unwrap();
    }
    let n = w.len();
    out.truncate(n);
    out
}

#[test]
fn property_client_token_only_the_typed_error_escapes() {
    let base = encoded(vec![entry(1, 1), entry(2, 2)]);
    let mut seed = 11u64;
    let mut next = move || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z ^ (z >> 27)
    };
    let mut accepted = 0u32;
    for _ in 0..4000 {
        let mut b = base.clone();
        match next() % 3 {
            0 => {
                let i = (next() as usize) % 40;
                b[i] = next() as u8;
            }
            1 => b.truncate((next() as usize) % base.len()),
            _ => {
                let i = (next() as usize) % base.len();
                b[i] ^= 1;
            }
        }
        if let Ok(t) = ClientTokenV2::decode(&b, PID) {
            accepted += 1;
            let mut out = vec![0u8; b.len()];
            assert_eq!(t.encode(&mut out), Ok(b.len()));
            assert_eq!(out, b);
        }
    }
    assert!(accepted > 100, "{accepted}");
}

fn issuer(e: &mut Stream) -> EpochIssuer {
    EpochIssuer::new(
        PID,
        30_000,
        MAX_EPOCH_SUITE2_MS,
        vec![set()],
        KEY_ID,
        NOW,
        e,
    )
    .unwrap()
}

fn params<'a>(addr_set: &'a AddrSet, suite: Suite, user_data: &'a [u8]) -> IssueParamsV2<'a> {
    IssueParamsV2 {
        suite,
        addr_set,
        allocation: AllocationId([0xA1; 16]),
        player: PlayerId([0xB2; 32]),
        sim_id: &SIM,
        user_data,
        expires_at: EXPIRES,
    }
}

#[test]
fn issue_opens_at_the_server() {
    let mut e = entropy();
    let mut issuer = issuer(&mut e);
    let addr_set = set();
    let issued = issue_v2(
        &mut issuer,
        &params(&addr_set, Suite::NoExchange, b"u"),
        NOW,
        &mut e,
    )
    .unwrap();
    assert_eq!(issued.key_id(), KEY_ID);
    assert_eq!(issued.suite(), Suite::NoExchange);
    assert_eq!(issuer.seals(), 1);
    let mut keys = EpochKeys::new(30_000);
    issuer.deliver_to(&mut keys).unwrap();
    assert_eq!(keys.len(), 2, "the current epoch and the one ahead");
    let mut buf = [0u8; MAX_DATAGRAM];
    let req = request(
        issued.sealed_token(),
        &mut buf,
        issued.key_id(),
        EXPIRES,
        issued.nonce(),
    );
    let timely = check_token_time(&req, NOW, 30_000).unwrap();
    let mut scratch = TokenScratchV2::new();
    let t = open_token_v2(&keys, &timely, &mut scratch).unwrap();
    assert_eq!(t.suite(), Some(Suite::NoExchange));
    assert_eq!(
        t.k_tok().as_bytes(),
        issued.k_tok().as_bytes(),
        "the client and server K_tok agree"
    );
    assert_eq!(t.sim_id(), &SIM, "X4: the token's simId");
    assert_eq!(t.user_data(), b"u");
    // Each token has its own K_tok and nonce.
    let other = issue_v2(
        &mut issuer,
        &params(&addr_set, Suite::NoExchange, b"u"),
        NOW,
        &mut e,
    )
    .unwrap();
    assert_ne!(other.k_tok().as_bytes(), issued.k_tok().as_bytes());
    assert_ne!(other.nonce(), issued.nonce());
}

#[test]
fn issue_refusals() {
    let mut e = entropy();
    let mut iss = issuer(&mut e);
    let addr_set = set();
    let ok = params(&addr_set, Suite::NoExchange, b"");
    assert!(issue_v2(&mut iss, &ok, NOW, &mut e).is_ok());
    // Suite 1, until the evidence is recorded (Done item 6).
    assert_eq!(
        issue_v2(
            &mut iss,
            &params(&addr_set, Suite::X25519, b""),
            NOW,
            &mut e
        )
        .map(|_| ()),
        Err(IssueErrorV2::Suite1NotEnabled)
    );
    // A set outside the registry; a registry that overlaps.
    let other = AddrSet::new(Some([198, 51, 100, 1]), None, 443).unwrap();
    assert_eq!(
        issue_v2(
            &mut iss,
            &params(&other, Suite::NoExchange, b""),
            NOW,
            &mut e
        )
        .map(|_| ()),
        Err(IssueErrorV2::AddressNotRegistered)
    );
    let overlapping = AddrSet::new(Some([192, 0, 2, 1]), None, 443).unwrap();
    assert_eq!(
        EpochIssuer::new(PID, 30_000, 6_000, vec![set(), overlapping], 1, NOW, &mut e).map(|_| ()),
        Err(IssueErrorV2::AddressOverlap)
    );
    // userData.
    let long = vec![0u8; 257];
    assert_eq!(
        issue_v2(
            &mut iss,
            &params(&addr_set, Suite::NoExchange, &long),
            NOW,
            &mut e
        )
        .map(|_| ()),
        Err(IssueErrorV2::UserDataTooLong)
    );
    // Lifetime: exactly maxTtl passes, one more does not; a token born expired is refused.
    let expiry = u64::from(EXPIRES) * 1000;
    let at = |ms: u64, iss: &mut EpochIssuer, e: &mut Stream| {
        issue_v2(iss, &ok, UnixMs::from_millis(ms), e).map(|_| ())
    };
    assert_eq!(at(expiry - 30_000, &mut iss, &mut e), Ok(()));
    assert_eq!(
        at(expiry - 30_001, &mut iss, &mut e),
        Err(IssueErrorV2::LifetimeTooLong)
    );
    assert_eq!(
        at(expiry, &mut iss, &mut e),
        Err(IssueErrorV2::AlreadyExpired)
    );
    assert_eq!(
        at(expiry + 1, &mut iss, &mut e),
        Err(IssueErrorV2::AlreadyExpired)
    );
    // Epoch lengths: suite 2's cap, since suite 1 is gated.
    for bad in [0, MAX_EPOCH_SUITE2_MS + 1] {
        assert_eq!(
            EpochIssuer::new(PID, 30_000, bad, vec![set()], 1, NOW, &mut e).map(|_| ()),
            Err(IssueErrorV2::EpochLength)
        );
    }
    assert!(
        EpochIssuer::new(
            PID,
            30_000,
            MAX_EPOCH_SUITE2_MS,
            vec![set()],
            1,
            NOW,
            &mut e
        )
        .is_ok()
    );
    assert_eq!(
        EpochIssuer::new(PID, 30_000, 6_000, vec![set()], u32::MAX, NOW, &mut e).map(|_| ()),
        Err(IssueErrorV2::KeyIdExhausted)
    );
    // A refused draw issues nothing and counts no seal.
    let seals = iss.seals();
    let mut empty = Stream(0, 0);
    assert_eq!(
        issue_v2(&mut iss, &ok, NOW, &mut empty).map(|_| ()),
        Err(IssueErrorV2::Entropy(EntropyError::Refused))
    );
    assert_eq!(iss.seals(), seals);
}

#[test]
fn issue_rotates_at_the_seal_limit_and_the_epochs_end() {
    let mut e = entropy();
    let mut iss = issuer(&mut e);
    let addr_set = set();
    let p = params(&addr_set, Suite::NoExchange, b"");
    let mut keys = EpochKeys::new(30_000);
    iss.deliver_to(&mut keys).unwrap();
    // The last seal under the key: 2²⁴ − 1 taken, one left.
    iss.preset_seals_for_test(EPOCH_SEAL_LIMIT - 1);
    let last = issue_v2(&mut iss, &p, NOW, &mut e).unwrap();
    assert_eq!(last.key_id(), KEY_ID);
    assert_eq!(iss.seals(), EPOCH_SEAL_LIMIT);
    // The next rotates; the key was delivered before its first use.
    let first = issue_v2(&mut iss, &p, NOW, &mut e).unwrap();
    assert_eq!(first.key_id(), KEY_ID + 1);
    assert_eq!(iss.seals(), 1);
    let mut buf = [0u8; MAX_DATAGRAM];
    let req = request(
        first.sealed_token(),
        &mut buf,
        first.key_id(),
        EXPIRES,
        first.nonce(),
    );
    let mut scratch = TokenScratchV2::new();
    assert!(open_token_v2(&keys, &TimelyRequestV2::untimed(&req, NOW), &mut scratch).is_ok());
    drop(scratch);
    // A later delivery shortens that epoch's end to its early start plus an epoch.
    iss.deliver_to(&mut keys).unwrap();
    assert_eq!(keys.len(), 3);
    let end = iss.epoch_end().as_millis();
    assert_eq!(end, NOW.as_millis() + MAX_EPOCH_SUITE2_MS);
    assert!(keys.is_live(KEY_ID + 1, UnixMs::from_millis(end + 35_000)));
    assert!(!keys.is_live(KEY_ID + 1, UnixMs::from_millis(end + 35_001)));

    // The epoch's end: the last millisecond keeps the key; at the end it rotates.
    let mut e = entropy();
    let start = UnixMs::from_millis(u64::from(EXPIRES) * 1000 - 20_000);
    let mut iss = EpochIssuer::new(PID, 30_000, 6_000, vec![set()], 1, start, &mut e).unwrap();
    let before = UnixMs::from_millis(start.as_millis() + 5_999);
    assert_eq!(issue_v2(&mut iss, &p, before, &mut e).unwrap().key_id(), 1);
    let at_end = UnixMs::from_millis(start.as_millis() + 6_000);
    assert_eq!(issue_v2(&mut iss, &p, at_end, &mut e).unwrap().key_id(), 2);
    assert_eq!(iss.key_id(), 2);
    assert_eq!(iss.epoch_end().as_millis(), at_end.as_millis() + 6_000);
    // A refused draw at a rotation changes nothing.
    let later = UnixMs::from_millis(at_end.as_millis() + 6_000);
    let mut empty = Stream(0, 0);
    assert_eq!(
        issue_v2(&mut iss, &p, later, &mut empty).map(|_| ()),
        Err(IssueErrorV2::Entropy(EntropyError::Refused))
    );
    assert_eq!(iss.key_id(), 2);
}

#[test]
fn deliver_conflict_is_typed() {
    let mut e = entropy();
    let iss = issuer(&mut e);
    let mut keys = EpochKeys::new(30_000);
    keys.deliver(KEY_ID, &Key::from_bytes([9; 32]), NOW)
        .unwrap();
    assert_eq!(
        iss.deliver_to(&mut keys),
        Err(IssueErrorV2::Key(KeyError::EpochKeyConflict))
    );
}

#[test]
fn the_epoch_cap_follows_the_suite_issued_not_the_flag() {
    assert_eq!(
        check_epoch_for_suite(Suite::NoExchange, MAX_EPOCH_SUITE2_MS),
        Ok(())
    );
    assert_eq!(
        check_epoch_for_suite(Suite::NoExchange, MAX_EPOCH_SUITE2_MS + 1),
        Err(IssueErrorV2::EpochLength)
    );
    assert_eq!(check_epoch_for_suite(Suite::X25519, MAX_EPOCH_MS), Ok(()));
    assert_eq!(
        check_epoch_for_suite(Suite::X25519, MAX_EPOCH_MS + 1),
        Err(IssueErrorV2::EpochLength)
    );
    // An issuer with a longer epoch, as a flipped flag would allow, refuses suite 2 at issue.
    let mut e = entropy();
    let mut iss = issuer(&mut e);
    iss.epoch_ms = MAX_EPOCH_SUITE2_MS + 1;
    let addr_set = set();
    assert_eq!(
        issue_v2(
            &mut iss,
            &params(&addr_set, Suite::NoExchange, b""),
            NOW,
            &mut e
        )
        .map(|_| ()),
        Err(IssueErrorV2::EpochLength)
    );
}

/// Ambiguous, so a compile error, for a type that is `Clone`: a second copy of an entry could start
/// a second attempt (C4). `compile_fail` doctests don't run under nextest.
trait AmbiguousIfClone<A> {
    const NOT_CLONE: () = ();
}
impl<T> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}
const _: () = <ClientTokenEntryV2 as AmbiguousIfClone<_>>::NOT_CLONE;

/// The entries stay boxed, so `Vec`'s moves touch only pointers, and `take_next` hands the box over
/// instead of leaving the key in a freed block. A `Vec<Entry>` or an unboxing `take_next` is the
/// regression: both left `K_tok` behind on the heap (measured by the review's scanning allocator).
#[test]
fn entries_stay_boxed() {
    let _: fn(&ClientTokenV2) -> &Vec<Box<ClientTokenEntryV2>> = |t| &t.entries;
    let _: fn(&mut ClientTokenV2) -> Option<Box<ClientTokenEntryV2>> = ClientTokenV2::take_next;
    let _: fn(u32, u32, Vec<Box<ClientTokenEntryV2>>) -> Result<ClientTokenV2, ClientTokenErrorV2> =
        ClientTokenV2::new;
    let _: fn(
        &mut EpochIssuer,
        &IssueParamsV2<'_>,
        UnixMs,
        &mut Stream,
    ) -> Result<Box<ClientTokenEntryV2>, IssueErrorV2> = issue_v2::<Stream>;
}

#[test]
fn an_idle_issuer_erases_its_key_at_the_epochs_end() {
    let mut e = entropy();
    let start = NOW;
    let epoch = 6_000u64;
    let mut iss = EpochIssuer::new(PID, 30_000, epoch, vec![set()], 1, start, &mut e).unwrap();
    let first = *iss.key.as_bytes();
    let drawn_ahead = *iss.next_key.as_bytes();
    let at = |ms: u64| UnixMs::from_millis(start.as_millis() + ms);
    // Before the end: nothing changes, and nothing is drawn.
    iss.rotate_if_due(at(epoch - 1), &mut Stream(0, 0)).unwrap();
    assert_eq!(iss.key_id(), 1);
    assert_eq!(iss.key.as_bytes(), &first);
    // A refused draw at the end changes nothing.
    assert_eq!(
        iss.rotate_if_due(at(epoch), &mut Stream(0, 0)),
        Err(IssueErrorV2::Entropy(EntropyError::Refused))
    );
    assert_eq!(iss.key_id(), 1);
    // At the end, with no issue at all: the key is gone, and the one drawn ahead takes over.
    iss.rotate_if_due(at(epoch), &mut e).unwrap();
    assert_eq!(iss.key_id(), 2);
    assert_eq!(iss.key.as_bytes(), &drawn_ahead);
    assert_ne!(iss.key.as_bytes(), &first);
    assert_ne!(iss.next_key.as_bytes(), &first);
    assert_eq!(iss.epoch_end(), at(2 * epoch));
}

#[test]
fn a_key_drawn_ahead_is_never_used_a_whole_epoch_late() {
    let mut e = entropy();
    let start = NOW;
    let epoch = 6_000u64;
    let at = |ms: u64| UnixMs::from_millis(start.as_millis() + ms);
    // A lag under one epoch still uses the key drawn ahead.
    let mut iss = EpochIssuer::new(PID, 30_000, epoch, vec![set()], 1, start, &mut e).unwrap();
    let drawn_ahead = *iss.next_key.as_bytes();
    iss.rotate_if_due(at(2 * epoch - 1), &mut e).unwrap();
    assert_eq!(iss.key_id(), 2);
    assert_eq!(iss.key.as_bytes(), &drawn_ahead);
    // A timer that was away a whole epoch discards both: fresh keys, and past the id it delivered.
    let mut iss = EpochIssuer::new(PID, 30_000, epoch, vec![set()], 1, start, &mut e).unwrap();
    let mut store = EpochKeys::new(30_000);
    iss.deliver_to(&mut store).unwrap();
    let (first, drawn_ahead) = (*iss.key.as_bytes(), *iss.next_key.as_bytes());
    // One key's worth of entropy is not enough, and a refusal changes nothing.
    assert_eq!(
        iss.rotate_if_due(at(2 * epoch), &mut Stream(1, 32)),
        Err(IssueErrorV2::Entropy(EntropyError::Refused))
    );
    assert_eq!(iss.key_id(), 1);
    assert_eq!(iss.key.as_bytes(), &first);
    iss.rotate_if_due(at(2 * epoch), &mut e).unwrap();
    assert_eq!(iss.key_id(), 3);
    assert_ne!(iss.key.as_bytes(), &first);
    assert_ne!(iss.key.as_bytes(), &drawn_ahead);
    assert_ne!(iss.next_key.as_bytes(), &drawn_ahead);
    assert_eq!(iss.epoch_end(), at(3 * epoch));
    // It delivers without conflict, since keyId 2 is simply never used.
    iss.deliver_to(&mut store).unwrap();
    assert!(store.get(3, at(2 * epoch)).is_some());
}

#[test]
fn rotation_refuses_when_the_epoch_numbers_run_out() {
    let mut e = entropy();
    let mut iss =
        EpochIssuer::new(PID, 30_000, 6_000, vec![set()], u32::MAX - 2, NOW, &mut e).unwrap();
    let late = UnixMs::from_millis(NOW.as_millis() + 12_000);
    assert_eq!(
        iss.rotate_if_due(late, &mut e),
        Err(IssueErrorV2::KeyIdExhausted)
    );
    assert_eq!(iss.key_id(), u32::MAX - 2);
}

#[test]
fn an_early_rotation_shortens_the_retired_keys_life_at_the_server() {
    let mut e = entropy();
    let start = UnixMs::from_millis(u64::from(EXPIRES) * 1000 - 20_000);
    let mut iss = EpochIssuer::new(
        PID,
        30_000,
        MAX_EPOCH_SUITE2_MS,
        vec![set()],
        KEY_ID,
        start,
        &mut e,
    )
    .unwrap();
    let mut store = EpochKeys::new(30_000);
    iss.deliver_to(&mut store).unwrap();
    let declared_last = start.as_millis() + MAX_EPOCH_SUITE2_MS + 35_000;
    assert!(store.is_live(KEY_ID, UnixMs::from_millis(declared_last)));
    assert_eq!(iss.retired, None);
    // The seal limit, 1 s into a 600 s epoch.
    let at = UnixMs::from_millis(start.as_millis() + 1_000);
    iss.preset_seals_for_test(EPOCH_SEAL_LIMIT);
    let addr_set = set();
    let issued = issue_v2(
        &mut iss,
        &params(&addr_set, Suite::NoExchange, b""),
        at,
        &mut e,
    )
    .unwrap();
    assert_eq!(issued.key_id(), KEY_ID + 1);
    assert_eq!(iss.retired, Some((KEY_ID, at)));
    iss.deliver_to(&mut store).unwrap();
    // The old key dies at its actual end + maxTtl + TOKEN_SKEW, C4v2's erase time.
    let last = at.as_millis() + 35_000;
    assert!(store.is_live(KEY_ID, UnixMs::from_millis(last)));
    assert!(!store.is_live(KEY_ID, UnixMs::from_millis(last + 1)));
    // Delivering again changes nothing: the call is idempotent.
    iss.deliver_to(&mut store).unwrap();
    assert!(store.is_live(KEY_ID, UnixMs::from_millis(last)));
    // A rotation at the epoch's end retires nothing: its end was already true.
    let mut iss = EpochIssuer::new(PID, 30_000, 6_000, vec![set()], 1, start, &mut e).unwrap();
    iss.rotate_if_due(UnixMs::from_millis(start.as_millis() + 6_000), &mut e)
        .unwrap();
    assert_eq!(iss.retired, None);
}

fn zod<T: ZeroizeOnDrop + ?Sized>(_: &T) {}

/// Done (5), for the token's composites: every field named, with no `..`, each secret one asserted
/// to wipe (see `keys::tests::every_secret_field_wipes`). The opened token's borrowed regions are
/// wiped by its own drop, which `open_round_trip_and_wipe` observes on real storage.
#[test]
fn every_secret_field_wipes() {
    fn entry(e: &ClientTokenEntryV2) {
        let ClientTokenEntryV2 {
            addr_set: _,
            suite: _,
            key_id: _,
            nonce: _,
            sealed_token: _,
            k_tok,
        } = e;
        zod(k_tok);
    }
    fn client_token(t: &ClientTokenV2) {
        let ClientTokenV2 {
            protocol_id: _,
            expires_at: _,
            entries,
        } = t;
        let boxed: &Vec<Box<ClientTokenEntryV2>> = entries;
        for e in boxed {
            entry(e);
        }
    }
    fn opened(t: &TokenV2Private<'_>) {
        let TokenV2Private {
            suite: _,
            addr_set: _,
            k_tok,
            allocation: _,
            player: _,
            sim_id: _,
            user_data,
            head,
            padding,
        } = t;
        zod(k_tok);
        let _: [&&mut [u8]; 3] = [user_data, head, padding];
    }
    fn issuer(i: &EpochIssuer) {
        let EpochIssuer {
            protocol_id: _,
            max_ttl_ms: _,
            epoch_ms: _,
            registry: _,
            key_id: _,
            key,
            next_key,
            end: _,
            seals: _,
            retired,
        } = i;
        zod(key);
        zod(next_key);
        // Not secret: an id and a time, never a key.
        let _: &Option<(u32, UnixMs)> = retired;
    }
    fn parsed(p: &ParsedToken) {
        let ParsedToken {
            suite: _,
            addr_set: _,
            k_tok,
            allocation: _,
            player: _,
            sim_id: _,
            user_data_start: _,
            user_data_len: _,
        } = p;
        zod(k_tok);
    }
    let _: fn(&ParsedToken) = parsed;
    let _: fn(&ClientTokenEntryV2) = entry;
    let _: fn(&ClientTokenV2) = client_token;
    let _: fn(&TokenV2Private<'_>) = opened;
    let _: fn(&EpochIssuer) = issuer;
}

/// The scratch wipes through `Wiped`, whose drop is observed on real storage: its own `Drop` would
/// have nothing observing it.
#[test]
fn the_scratch_wipes_through_the_observed_storage() {
    fn leaf(s: &TokenScratchV2) -> &crate::keys::Wiped<[u8; TOKEN_PLAINTEXT]> {
        &s.buf
    }
    let _: fn(&TokenScratchV2) -> &crate::keys::Wiped<[u8; TOKEN_PLAINTEXT]> = leaf;
}

/// Runs an issuer's timer alone, with no traffic, for 60 rotations: rotate, erase, deliver, as the
/// doc says. True if the server's store ever overflows.
fn timer_overflows_the_store(max_ttl_ms: u32, epoch_ms: u64) -> bool {
    let mut e = Stream(7, 1 << 16);
    let mut iss = issuer(&mut e);
    iss.max_ttl_ms = max_ttl_ms;
    iss.epoch_ms = epoch_ms;
    iss.end = UnixMs::from_millis(NOW.as_millis() + epoch_ms);
    let mut store = EpochKeys::new(max_ttl_ms);
    iss.deliver_to(&mut store).unwrap();
    for _ in 0..60 {
        let now = iss.epoch_end();
        iss.rotate_if_due(now, &mut e).unwrap();
        store.erase_expired(now);
        match iss.deliver_to(&mut store) {
            Ok(()) => {}
            Err(IssueErrorV2::Key(KeyError::EpochStoreFull)) => return true,
            Err(other) => panic!("{other}"),
        }
    }
    false
}

#[test]
fn an_epoch_too_short_for_the_store_is_refused_at_the_start() {
    let refused = |ttl: u32, epoch: u64| {
        let mut e = entropy();
        matches!(
            EpochIssuer::new(PID, ttl, epoch, vec![set()], 1, NOW, &mut e),
            Err(IssueErrorV2::EpochTooShort)
        )
    };
    // The case found: 5 s epochs under a 30 s maxTtl fill the store at 35 s with no traffic.
    assert!(refused(30_000, 5_000));
    assert!(timer_overflows_the_store(30_000, 5_000));
    // The default config passes, at both ends of what suite 2 may run.
    assert!(!refused(
        crate::token::DEFAULT_MAX_TTL_MS,
        MAX_EPOCH_SUITE2_MS
    ));
    assert!(!refused(crate::token::DEFAULT_MAX_TTL_MS, 60_000));
    // new() refuses exactly what the timer would overflow, both ways, exact divisions included:
    // a key is still live at its last millisecond, so 36 s over 6 s epochs holds 9 keys, not 8.
    let (mut swept, mut overflowed) = (0u32, 0u32);
    for ttl in [0u32, 1_000, 30_000, 31_000, 37_000] {
        for epoch in (500u64..=12_000).step_by(500).chain([5_833, 5_834, 7_001]) {
            let over = timer_overflows_the_store(ttl, epoch);
            assert_eq!(refused(ttl, epoch), over, "maxTtl {ttl}, epoch {epoch}");
            swept += 1;
            overflowed += u32::from(over);
        }
    }
    assert!(
        swept > 100 && overflowed > 10 && overflowed < swept,
        "{overflowed} of {swept}"
    );
}
