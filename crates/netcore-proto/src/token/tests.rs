//! Tests for connect tokens: known answers cross-checked against the TS reference, the
//! seal/open round trip, every C8 `token-` minimum case, the step-3 boundaries, the issuer
//! limits, key-memory wiping of the scratch, and seeded property runs asserting that only
//! `TokenError` escapes the decoders and that the scratch is left wiped.

// Test code: a failing unwrap, an index or an overflow here is a test failure, which is
// the point; the crate's no-panic lints guard the shipped code above.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use netcore_base::codec::{VAR_U32_MAX_LEN, encode_var_u32};

use super::*;

const PID: u32 = 0x4d50_0001;
const EXPIRES: u32 = 1_760_000_000;
const ADDR: &[u8] = b"127.0.0.1:40000";

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn seq(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(i as u8)).collect()
}

fn key_seq(start: u8) -> Key {
    Key::from_bytes(seq(start, KEY_LEN).try_into().unwrap())
}

/// The pinned test token key (C9): bytes 0x00..=0x1F.
fn pinned_key() -> Key {
    key_seq(0)
}

fn nonce_seq(start: u8) -> [u8; NONCE_LEN] {
    seq(start, NONCE_LEN).try_into().unwrap()
}

fn var(v: u32) -> Vec<u8> {
    let mut out = [0u8; VAR_U32_MAX_LEN];
    let n = encode_var_u32(v, &mut out).unwrap();
    out[..n].to_vec()
}

/// A token plaintext, written field by field: any address count, any addresses.
fn plaintext(client_id: u32, addresses: &[&[u8]], n: u32, user_data: &[u8]) -> Vec<u8> {
    let mut p = client_id.to_le_bytes().to_vec();
    p.extend(var(n));
    for a in addresses {
        p.extend(var(a.len() as u32));
        p.extend_from_slice(a);
    }
    p.extend(seq(0x40, 32));
    p.extend(seq(0x60, 32));
    p.extend(var(user_data.len() as u32));
    p.extend_from_slice(user_data);
    p
}

fn valid_plaintext(address: &[u8]) -> Vec<u8> {
    plaintext(7, &[address], 1, b"hi")
}

fn seal_plain(nonce: &[u8; NONCE_LEN], expires: u32, plain: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; plain.len() + TAG_LEN];
    let n = seal_token(&pinned_key(), nonce, PID, expires, plain, &mut out).unwrap();
    assert_eq!(n, out.len());
    out
}

fn wiped(scratch: &TokenScratch) -> bool {
    scratch.buf.iter().all(|&b| b == 0)
}

/// Opens `sealed` as the server would after step 3, with no time check.
fn open_untimed<'s>(
    sealed: &[u8],
    nonce: [u8; NONCE_LEN],
    expires: u32,
    expected: &[u8],
    scratch: &'s mut TokenScratch,
) -> Result<TokenPrivate<'s>, TokenError> {
    let request = ConnectRequest::new(PID, expires, nonce, sealed).unwrap();
    open_token(
        &pinned_key(),
        &TimelyRequest::untimed(&request),
        expected,
        scratch,
    )
}

fn assert_fields(t: &TokenPrivate<'_>, client_id: u32, address: &[u8], user_data: &[u8]) {
    assert_eq!(t.client_id(), client_id);
    assert_eq!(t.address(), address);
    assert_eq!(t.user_data(), user_data);
    assert_eq!(t.c2s_key().as_bytes()[..], seq(0x40, 32)[..]);
    assert_eq!(t.s2c_key().as_bytes()[..], seq(0x60, 32)[..]);
}

/// The TS reference's outputs (ts/src/security, Node 24.18, 2026-10-15) for clientId 7,
/// address "127.0.0.1:40000", c2s 0x40.., s2c 0x60.., userData "hi", nonce 0xA0..,
/// expiresAt 1760000000, under the pinned key.
const TS_PLAINTEXT: &str = "07000000010f3132372e302e302e313a3430303030404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f026869";
const TS_SEALED: &str = "0bab785f4ce9f39f9721c33accd4ccc1a96ee38f732a21e1f79c9ef7362a8a4627cc5bc4e199aed89598a0eb4a09211c11981766566c0ae344306e262b42cca2da970a205799e3825184a7ff7ac8d0047be5729d63befec977bf0a6e7f70e4be9623e995c7f73f1d";
const TS_CLIENT: &str = "0100504d070000000078e768a0a1a2a3a4a5a6a7a8a9aaab680bab785f4ce9f39f9721c33accd4ccc1a96ee38f732a21e1f79c9ef7362a8a4627cc5bc4e199aed89598a0eb4a09211c11981766566c0ae344306e262b42cca2da970a205799e3825184a7ff7ac8d0047be5729d63befec977bf0a6e7f70e4be9623e995c7f73f1d010f3132372e302e302e313a3430303030404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f";

#[test]
fn token_seal_matches_ts_reference() {
    assert_eq!(valid_plaintext(ADDR), hex(TS_PLAINTEXT));
    assert_eq!(
        seal_plain(&nonce_seq(0xA0), EXPIRES, &hex(TS_PLAINTEXT)),
        hex(TS_SEALED)
    );

    let (c2s, s2c) = (key_seq(0x40), key_seq(0x60));
    let fields = TokenFields {
        client_id: 7,
        address: ADDR,
        c2s_key: &c2s,
        s2c_key: &s2c,
        user_data: b"hi",
    };
    let mut out = vec![0u8; 200];
    let n = seal_token_fields(
        &pinned_key(),
        &nonce_seq(0xA0),
        PID,
        EXPIRES,
        &fields,
        &mut out,
    )
    .unwrap();
    assert_eq!(out[..n], hex(TS_SEALED)[..]);
}

#[test]
fn client_token_matches_ts_reference_and_round_trips() {
    let sealed = hex(TS_SEALED);
    let token = ClientToken::new(ClientTokenParts {
        protocol_id: PID,
        client_id: 7,
        expires_at: EXPIRES,
        nonce: nonce_seq(0xA0),
        sealed: &sealed,
        address: ADDR,
        c2s_key: key_seq(0x40),
        s2c_key: key_seq(0x60),
    })
    .unwrap();
    let mut out = vec![0u8; token.encoded_len()];
    assert_eq!(token.encode(&mut out), Ok(out.len()));
    assert_eq!(out, hex(TS_CLIENT));

    let decoded = ClientToken::decode(&out, PID).unwrap();
    assert_eq!(decoded.protocol_id(), PID);
    assert_eq!(decoded.client_id(), 7);
    assert_eq!(decoded.expires_at(), EXPIRES);
    assert_eq!(decoded.nonce(), &nonce_seq(0xA0));
    assert_eq!(decoded.sealed_token(), &sealed[..]);
    assert_eq!(decoded.address(), ADDR);
    assert_eq!(decoded.c2s_key().as_bytes()[..], seq(0x40, 32)[..]);
    assert_eq!(decoded.s2c_key().as_bytes()[..], seq(0x60, 32)[..]);

    // A short buffer is refused without writing.
    let mut short = vec![0xEEu8; out.len() - 1];
    assert_eq!(token.encode(&mut short), Err(BufferTooSmall));
    assert!(short.iter().all(|&b| b == 0xEE));
}

#[test]
fn open_round_trip_through_the_connect_request_and_wipe_on_drop() {
    let mut scratch = TokenScratch::new();
    let sealed = hex(TS_SEALED);
    {
        let t = open_untimed(&sealed, nonce_seq(0xA0), EXPIRES, ADDR, &mut scratch).unwrap();
        assert_fields(&t, 7, ADDR, b"hi");
    }
    assert!(wiped(&scratch), "the opened token's drop wiped the scratch");

    // The same through a client token's ConnectRequest, encoded and decoded, with step 3.
    let token = ClientToken::decode(&hex(TS_CLIENT), PID).unwrap();
    let mut datagram = vec![0u8; 1200];
    let len = token.connect_request().encode(&mut datagram).unwrap();
    let request = ConnectRequest::decode(&datagram[..len]).unwrap();
    let timely = check_token_time(
        &request,
        UnixMs::from_millis(u64::from(EXPIRES) * 1000 - 1000),
        DEFAULT_MAX_TTL_MS,
    )
    .unwrap();
    {
        let t = open_token(&pinned_key(), &timely, ADDR, &mut scratch).unwrap();
        assert_fields(&t, 7, ADDR, b"hi");
    }
    assert!(wiped(&scratch));
}

#[test]
fn decode_round_trip_and_wipe() {
    let mut scratch = TokenScratch::new();
    {
        let t = decode_token_plaintext(&hex(TS_PLAINTEXT), &mut scratch).unwrap();
        assert_fields(&t, 7, ADDR, b"hi");
    }
    assert!(wiped(&scratch));
    // Edge sizes: a 1-byte and a 256-byte address, empty and 256-byte userData.
    for (addr_len, ud_len) in [(1usize, 0usize), (256, 256), (1, 256), (256, 0)] {
        let addr = seq(1, addr_len);
        let ud = seq(9, ud_len);
        let p = plaintext(u32::MAX, &[&addr], 1, &ud);
        {
            let t = decode_token_plaintext(&p, &mut scratch).unwrap();
            assert_fields(&t, u32::MAX, &addr, &ud);
        }
        assert!(wiped(&scratch));
    }
}

/// C8 `token-a`: n = 0, 2 and 9, an empty address and a 257-byte address are rejected,
/// by decode and by open alike, and each leaves the scratch wiped.
#[test]
fn token_a_rejects() {
    let a: &[u8] = ADDR;
    let cases: Vec<(&str, Vec<u8>, TokenError)> = vec![
        ("n0", plaintext(7, &[], 0, b""), TokenError::AddressCount),
        (
            "n2",
            plaintext(7, &[a, a], 2, b""),
            TokenError::AddressCount,
        ),
        (
            "n9",
            plaintext(7, &[a; 9], 9, b""),
            TokenError::AddressCount,
        ),
        (
            "empty address",
            plaintext(7, &[b""], 1, b""),
            TokenError::Codec(CodecError::OutOfRange),
        ),
        (
            "257-byte address",
            plaintext(7, &[&[0x41; 257]], 1, b""),
            TokenError::Codec(CodecError::OverMaximum),
        ),
        (
            "257-byte userData",
            plaintext(7, &[a], 1, &[0; 257]),
            TokenError::Codec(CodecError::OverMaximum),
        ),
        (
            "non-canonical n",
            {
                let mut p = 7u32.to_le_bytes().to_vec();
                p.extend([0x81, 0x00]);
                p.extend(&valid_plaintext(a)[5..]);
                p
            },
            TokenError::Codec(CodecError::NonCanonicalVarint),
        ),
        (
            "trailing byte",
            {
                let mut p = valid_plaintext(a);
                p.push(0);
                p
            },
            TokenError::Codec(CodecError::TrailingBytes),
        ),
    ];
    let mut scratch = TokenScratch::new();
    for (name, p, expected) in cases {
        assert_eq!(
            decode_token_plaintext(&p, &mut scratch).map(|_| ()),
            Err(expected),
            "decode {name}"
        );
        assert!(wiped(&scratch), "decode {name} left the scratch dirty");
        // The open path reaches the same decode, from a token sealed under the pinned key
        // (padded to the ConnectRequest's 88-byte minimum where it is shorter).
        if p.len() + TAG_LEN >= SEALED_TOKEN_MIN {
            let sealed = seal_plain(&nonce_seq(3), EXPIRES, &p);
            assert_eq!(
                open_untimed(&sealed, nonce_seq(3), EXPIRES, a, &mut scratch).map(|_| ()),
                Err(expected),
                "open {name}"
            );
            assert!(wiped(&scratch), "open {name} left the scratch dirty");
        }
    }
    // Every truncation of a valid plaintext is Truncated.
    let p = valid_plaintext(a);
    for cut in 0..p.len() {
        assert_eq!(
            decode_token_plaintext(&p[..cut], &mut scratch).map(|_| ()),
            Err(TokenError::Codec(CodecError::Truncated)),
            "cut {cut}"
        );
        assert!(wiped(&scratch));
    }
    // A plaintext longer than the scratch is a decode failure.
    assert_eq!(
        decode_token_plaintext(&[0; SCRATCH_LEN + 1], &mut scratch).map(|_| ()),
        Err(TokenError::Codec(CodecError::OverMaximum))
    );
}

/// C8 `token-b`: a BOM-prefixed address and an invalid UTF-8 address are opaque bytes,
/// accepted and compared bytewise.
#[test]
fn token_b_opaque_addresses() {
    let bom: &[u8] = b"\xEF\xBB\xBF127.0.0.1:40000";
    let invalid: &[u8] = b"\xFF\xFE\xC0\x80\xED\xA0\x80";
    let mut scratch = TokenScratch::new();
    for (addr, near_misses) in [
        (
            bom,
            vec![&bom[3..], b"\xEF\xBB\xBF127.0.0.1:40001".as_slice()],
        ),
        (
            invalid,
            vec![
                "\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}".as_bytes(),
                &invalid[..6],
                b"\xFF\xFE\xC0\x80\xED\xA0\x80\x00".as_slice(),
            ],
        ),
    ] {
        let p = valid_plaintext(addr);
        {
            let t = decode_token_plaintext(&p, &mut scratch).unwrap();
            assert_eq!(t.address(), addr);
        }
        let sealed = seal_plain(&nonce_seq(5), EXPIRES, &p);
        {
            let t = open_untimed(&sealed, nonce_seq(5), EXPIRES, addr, &mut scratch).unwrap();
            assert_fields(&t, 7, addr, b"hi");
        }
        assert!(wiped(&scratch));
        for miss in near_misses {
            assert_eq!(
                open_untimed(&sealed, nonce_seq(5), EXPIRES, miss, &mut scratch).map(|_| ()),
                Err(TokenError::AddressMismatch)
            );
            assert!(wiped(&scratch), "a mismatch left the scratch dirty");
        }
    }
}

fn request(expires: u32) -> ConnectRequest<'static> {
    ConnectRequest::new(PID, expires, [0; NONCE_LEN], &[0; SEALED_TOKEN_MIN]).unwrap()
}

#[test]
fn step3_expiry_boundary() {
    let r = request(EXPIRES);
    let e = u64::from(EXPIRES) * 1000;
    let at = |t: u64| check_token_time(&r, UnixMs::from_millis(t), DEFAULT_MAX_TTL_MS);
    assert!(at(e - 1).is_ok());
    assert_eq!(at(e).map(|_| ()), Err(TokenError::Expired));
    assert_eq!(at(e + 1).map(|_| ()), Err(TokenError::Expired));
    assert_eq!(at(u64::MAX).map(|_| ()), Err(TokenError::Expired));
    // expiresAt 0 is expired at every token time, 0 included.
    let r0 = request(0);
    assert_eq!(
        check_token_time(&r0, UnixMs::from_millis(0), u32::MAX).map(|_| ()),
        Err(TokenError::Expired)
    );
}

#[test]
fn step3_upper_bound() {
    let r = request(EXPIRES);
    let e = u64::from(EXPIRES) * 1000;
    for max_ttl in [0u32, 1, DEFAULT_MAX_TTL_MS, 3_600_000] {
        let lowest = e - u64::from(max_ttl) - u64::from(TOKEN_SKEW_MS);
        let at = |t: u64| check_token_time(&r, UnixMs::from_millis(t), max_ttl).map(|_| ());
        assert_eq!(at(lowest), Ok(()), "maxTtl {max_ttl}");
        assert_eq!(
            at(lowest - 1),
            Err(TokenError::TooFarAhead),
            "maxTtl {max_ttl}"
        );
        assert_eq!(at(0), Err(TokenError::TooFarAhead));
    }
    // The largest expiry against the smallest token time, and the largest window.
    assert_eq!(
        check_token_time(&request(u32::MAX), UnixMs::from_millis(0), 0).map(|_| ()),
        Err(TokenError::TooFarAhead)
    );
    assert!(check_token_time(&request(u32::MAX), UnixMs::from_millis(0), u32::MAX).is_err());
    let window = u64::from(u32::MAX) + 5000;
    let t = u64::from(u32::MAX) * 1000 - window;
    assert!(check_token_time(&request(u32::MAX), UnixMs::from_millis(t), u32::MAX).is_ok());
    // The TimelyRequest carries the request it checked.
    let timely = check_token_time(&r, UnixMs::from_millis(e - 1), 0).unwrap();
    assert_eq!(timely.request(), &r);
}

#[test]
fn open_refuses_wrong_key_aad_nonce_and_tampering() {
    let sealed = hex(TS_SEALED);
    let nonce = nonce_seq(0xA0);
    let mut scratch = TokenScratch::new();
    let auth = Err(TokenError::AuthenticationFailed);

    let request = ConnectRequest::new(PID, EXPIRES, nonce, &sealed).unwrap();
    let timely = TimelyRequest::untimed(&request);
    assert_eq!(
        open_token(&key_seq(1), &timely, ADDR, &mut scratch).map(|_| ()),
        auth
    );
    assert!(wiped(&scratch));

    for (pid, expires, nonce) in [
        (PID ^ 1, EXPIRES, nonce),
        (PID, EXPIRES + 1, nonce),
        (PID, EXPIRES, nonce_seq(0xA1)),
    ] {
        let request = ConnectRequest::new(pid, expires, nonce, &sealed).unwrap();
        assert_eq!(
            open_token(
                &pinned_key(),
                &TimelyRequest::untimed(&request),
                ADDR,
                &mut scratch
            )
            .map(|_| ()),
            auth
        );
        assert!(wiped(&scratch));
    }

    for i in 0..sealed.len() {
        let mut t = sealed.clone();
        t[i] ^= 0x01;
        assert_eq!(
            open_untimed(&t, nonce, EXPIRES, ADDR, &mut scratch).map(|_| ()),
            auth,
            "byte {i}"
        );
        assert!(wiped(&scratch));
    }
}

#[test]
fn seal_token_limits() {
    let key = pinned_key();
    let nonce = nonce_seq(0);
    let mut out = vec![0u8; SEALED_TOKEN_MAX];
    assert_eq!(
        seal_token(&key, &nonce, PID, 1, &[0; SCRATCH_LEN], &mut out),
        Ok(SEALED_TOKEN_MAX)
    );
    let mut out = vec![0x5Au8; 2000];
    assert_eq!(
        seal_token(&key, &nonce, PID, 1, &[0; SCRATCH_LEN + 1], &mut out),
        Err(IssueError::SealedTooLarge)
    );
    assert!(out.iter().all(|&b| b == 0x5A));
    let mut out = vec![0x5Au8; 103];
    assert_eq!(
        seal_token(&key, &nonce, PID, 1, &[0; 88], &mut out),
        Err(IssueError::BufferTooSmall)
    );
    assert!(out.iter().all(|&b| b == 0x5A));

    // Field validation in seal_token_fields.
    let (c2s, s2c) = (key_seq(1), key_seq(2));
    let fields = |address: &'static [u8], user_data: &'static [u8]| TokenFields {
        client_id: 1,
        address,
        c2s_key: &c2s,
        s2c_key: &s2c,
        user_data,
    };
    let mut out = vec![0u8; 1024];
    for (address, user_data, expected) in [
        (&b""[..], &b""[..], IssueError::AddressLength),
        (&[0u8; 257][..], &b""[..], IssueError::AddressLength),
        (&b"a"[..], &[0u8; 257][..], IssueError::UserDataTooLong),
    ] {
        assert_eq!(
            seal_token_fields(&key, &nonce, PID, 1, &fields(address, user_data), &mut out),
            Err(expected)
        );
    }
    // The largest fields seal to 601 bytes, well under the 1024-byte limit.
    assert_eq!(
        seal_token_fields(
            &key,
            &nonce,
            PID,
            1,
            &fields(&[1; 256], &[2; 256]),
            &mut out
        ),
        Ok(601)
    );
}

/// A finite entropy source over the given bytes; a refused draw consumes nothing.
struct Finite(Vec<u8>);

impl Entropy for Finite {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.0.len() {
            return Err(EntropyError::Refused);
        }
        out.copy_from_slice(&self.0[..out.len()]);
        self.0.drain(..out.len());
        Ok(())
    }
}

fn params(address: &[u8]) -> IssueParams<'_> {
    IssueParams {
        protocol_id: PID,
        client_id: 42,
        expires_at: EXPIRES,
        address,
        user_data: b"user",
    }
}

#[test]
fn issued_token_opens_on_the_server() {
    let now = UnixMs::from_millis(u64::from(EXPIRES) * 1000 - DEFAULT_MAX_TTL_MS as u64);
    let mut e = Finite(seq(0x90, 76));
    let token = issue(
        &mut e,
        &pinned_key(),
        &params(ADDR),
        now,
        DEFAULT_MAX_TTL_MS,
    )
    .unwrap();
    assert_eq!(e.0.len(), 0);
    // Draw layout: bytes 0..12 the nonce, 12..44 c2s, 44..76 s2c.
    assert_eq!(token.nonce()[..], seq(0x90, 12)[..]);
    assert_eq!(token.c2s_key().as_bytes()[..], seq(0x9C, 32)[..]);
    assert_eq!(token.s2c_key().as_bytes()[..], seq(0xBC, 32)[..]);
    assert_eq!(token.address(), ADDR);

    // Through the wire, as a server would see it.
    let mut wire = vec![0u8; token.encoded_len()];
    token.encode(&mut wire).unwrap();
    let token = ClientToken::decode(&wire, PID).unwrap();
    let request = token.connect_request();
    let timely = check_token_time(&request, now, DEFAULT_MAX_TTL_MS).unwrap();
    let mut scratch = TokenScratch::new();
    {
        let t = open_token(&pinned_key(), &timely, ADDR, &mut scratch).unwrap();
        assert_eq!(t.client_id(), 42);
        assert_eq!(t.user_data(), b"user");
        assert_eq!(t.c2s_key().as_bytes(), token.c2s_key().as_bytes());
        assert_eq!(t.s2c_key().as_bytes(), token.s2c_key().as_bytes());
    }
    assert!(wiped(&scratch));
}

#[test]
fn issuer_limits() {
    let e_ms = u64::from(EXPIRES) * 1000;
    let max_ttl = DEFAULT_MAX_TTL_MS;
    let run = |p: &IssueParams<'_>, now: u64, max_ttl: u32| {
        let mut e = Finite(seq(0, 76));
        let r = issue(&mut e, &pinned_key(), p, UnixMs::from_millis(now), max_ttl).map(|_| ());
        (r, e.0.len())
    };
    // The lifetime may equal maxTtl, not exceed it; a refusal draws nothing.
    assert_eq!(
        run(&params(ADDR), e_ms - u64::from(max_ttl), max_ttl),
        (Ok(()), 0)
    );
    assert_eq!(
        run(&params(ADDR), e_ms - u64::from(max_ttl) - 1, max_ttl),
        (Err(IssueError::LifetimeTooLong), 76)
    );
    assert_eq!(
        run(&params(ADDR), e_ms - 1, 0),
        (Err(IssueError::LifetimeTooLong), 76)
    );
    assert_eq!(run(&params(ADDR), e_ms - 1, 1), (Ok(()), 0));
    assert_eq!(
        run(&params(ADDR), e_ms, max_ttl),
        (Err(IssueError::AlreadyExpired), 76)
    );
    assert_eq!(
        run(&params(ADDR), u64::MAX, max_ttl),
        (Err(IssueError::AlreadyExpired), 76)
    );
    let now = e_ms - 1000;
    assert_eq!(
        run(&params(b""), now, max_ttl),
        (Err(IssueError::AddressLength), 76)
    );
    assert_eq!(
        run(&params(&[0; 257]), now, max_ttl),
        (Err(IssueError::AddressLength), 76)
    );
    assert_eq!(run(&params(&[0; 256]), now, max_ttl), (Ok(()), 0));
    let mut p = params(ADDR);
    p.user_data = &[0; 257];
    assert_eq!(
        run(&p, now, max_ttl),
        (Err(IssueError::UserDataTooLong), 76)
    );

    // An entropy refusal is typed; the refused draw consumes nothing.
    for available in [0usize, 11, 12, 43, 44, 75] {
        let mut e = Finite(seq(0, available));
        assert_eq!(
            issue(
                &mut e,
                &pinned_key(),
                &params(ADDR),
                UnixMs::from_millis(now),
                max_ttl
            )
            .map(|_| ()),
            Err(IssueError::Entropy(EntropyError::Refused))
        );
        assert_eq!(e.0.len(), available, "a refused issue consumed entropy");
    }
}

/// C2: a refused draw consumes nothing, and `issue()` makes exactly one draw, so a source
/// one byte short of the 76-byte draw is refused and left untouched.
#[cfg(feature = "test-hooks")]
#[test]
fn issue_refused_by_a_75_byte_source_consumes_nothing() {
    use crate::entropy::TestEntropy;
    let now = UnixMs::from_millis(u64::from(EXPIRES) * 1000 - 1000);
    let mut e = TestEntropy::from_seed(7, 75);
    assert_eq!(
        issue(
            &mut e,
            &pinned_key(),
            &params(ADDR),
            now,
            DEFAULT_MAX_TTL_MS
        )
        .map(|_| ()),
        Err(IssueError::Entropy(EntropyError::Refused))
    );
    assert_eq!(e.remaining(), 75);
    // With 76 bytes the same call succeeds and drains the source exactly.
    let mut e = TestEntropy::from_bytes(&seq(0x90, 76));
    let token = issue(
        &mut e,
        &pinned_key(),
        &params(ADDR),
        now,
        DEFAULT_MAX_TTL_MS,
    )
    .unwrap();
    assert_eq!(e.remaining(), 0);
    assert_eq!(token.nonce()[..], seq(0x90, 12)[..]);
    assert_eq!(token.c2s_key().as_bytes()[..], seq(0x9C, 32)[..]);
    assert_eq!(token.s2c_key().as_bytes()[..], seq(0xBC, 32)[..]);
}

#[test]
fn client_token_rejects() {
    let good = hex(TS_CLIENT);
    let decode = |b: &[u8]| ClientToken::decode(b, PID).map(|_| ());
    // protocolId first: an unsupported one is refused whatever follows.
    let mut other = good.clone();
    other[0] ^= 1;
    assert_eq!(decode(&other), Err(TokenError::UnsupportedProtocol));
    assert_eq!(
        decode(&[0x02, 0x00, 0x50, 0x4d]),
        Err(TokenError::UnsupportedProtocol)
    );
    assert_eq!(
        ClientToken::decode(&good, PID + 1).map(|_| ()),
        Err(TokenError::UnsupportedProtocol)
    );

    // Rebuild the tail after the sealed token with other address lists.
    let sealed_end = 4 + 4 + 4 + 12 + 1 + 104;
    let head = &good[..sealed_end];
    let keys = &good[good.len() - 64..];
    let with = |n: u32, addresses: &[&[u8]]| {
        let mut b = head.to_vec();
        b.extend(var(n));
        for a in addresses {
            b.extend(var(a.len() as u32));
            b.extend_from_slice(a);
        }
        b.extend_from_slice(keys);
        b
    };
    assert_eq!(decode(&with(1, &[ADDR])), Ok(()));
    assert_eq!(decode(&with(0, &[])), Err(TokenError::AddressCount));
    assert_eq!(
        decode(&with(2, &[ADDR, ADDR])),
        Err(TokenError::AddressCount)
    );
    assert_eq!(decode(&with(9, &[ADDR; 9])), Err(TokenError::AddressCount));
    assert_eq!(
        decode(&with(1, &[b""])),
        Err(TokenError::Codec(CodecError::OutOfRange))
    );
    assert_eq!(
        decode(&with(1, &[&[0; 257]])),
        Err(TokenError::Codec(CodecError::OverMaximum))
    );
    // BOM-prefixed and invalid UTF-8 addresses are bytes like any other.
    assert_eq!(decode(&with(1, &[b"\xEF\xBB\xBFa"])), Ok(()));
    assert_eq!(decode(&with(1, &[b"\xFF\xC0"])), Ok(()));

    // Sealed-token bounds.
    let with_sealed = |len: usize| {
        let mut b = good[..24].to_vec();
        b.extend(var(len as u32));
        b.extend(vec![0u8; len]);
        b.extend_from_slice(&good[sealed_end..]);
        b
    };
    assert_eq!(decode(&with_sealed(88)), Ok(()));
    assert_eq!(decode(&with_sealed(1024)), Ok(()));
    assert_eq!(
        decode(&with_sealed(87)),
        Err(TokenError::Codec(CodecError::OutOfRange))
    );
    assert_eq!(
        decode(&with_sealed(1025)),
        Err(TokenError::Codec(CodecError::OverMaximum))
    );

    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        decode(&trailing),
        Err(TokenError::Codec(CodecError::TrailingBytes))
    );
    for cut in 4..good.len() {
        assert_eq!(
            decode(&good[..cut]),
            Err(TokenError::Codec(CodecError::Truncated)),
            "cut {cut}"
        );
    }

    // Construction checks the same bounds.
    let parts = |sealed: &'static [u8], address: &'static [u8]| ClientTokenParts {
        protocol_id: PID,
        client_id: 1,
        expires_at: 1,
        nonce: [0; NONCE_LEN],
        sealed,
        address,
        c2s_key: key_seq(1),
        s2c_key: key_seq(2),
    };
    assert_eq!(
        ClientToken::new(parts(&[0; 87], b"a")).map(|_| ()),
        Err(ClientTokenError::SealedTokenLength)
    );
    assert_eq!(
        ClientToken::new(parts(&[0; 1025], b"a")).map(|_| ()),
        Err(ClientTokenError::SealedTokenLength)
    );
    assert_eq!(
        ClientToken::new(parts(&[0; 88], b"")).map(|_| ()),
        Err(ClientTokenError::AddressLength)
    );
    assert_eq!(
        ClientToken::new(parts(&[0; 88], &[0; 257])).map(|_| ()),
        Err(ClientTokenError::AddressLength)
    );
    // Bounds are inclusive, and the sealed token is judged first.
    assert!(ClientToken::new(parts(&[0; 88], b"a")).is_ok());
    assert!(ClientToken::new(parts(&[0; 1024], &[0; 256])).is_ok());
    assert_eq!(
        ClientToken::new(parts(&[0; 87], b"")).map(|_| ()),
        Err(ClientTokenError::SealedTokenLength)
    );
}

/// `encoded_len` and `connect_request` are infallible by the type invariant; check them
/// against what `encode` writes at every length-prefix edge and at the bounds.
#[test]
fn client_token_infallible_accessors_match_the_encoding() {
    for (sealed_len, addr_len) in [(88usize, 1usize), (127, 127), (128, 128), (1024, 256)] {
        let sealed = seq(3, sealed_len);
        let addr = seq(5, addr_len);
        let token = ClientToken::new(ClientTokenParts {
            protocol_id: PID,
            client_id: 9,
            expires_at: 11,
            nonce: nonce_seq(1),
            sealed: &sealed,
            address: &addr,
            c2s_key: key_seq(1),
            s2c_key: key_seq(2),
        })
        .unwrap();
        let mut exact = vec![0u8; token.encoded_len()];
        assert_eq!(
            token.encode(&mut exact),
            Ok(exact.len()),
            "{sealed_len}/{addr_len}"
        );
        assert!(ClientToken::decode(&exact, PID).is_ok());
        assert!((180..=1373).contains(&exact.len()));
        match (sealed_len, addr_len) {
            (88, 1) => assert_eq!(exact.len(), 180),
            (1024, 256) => assert_eq!(exact.len(), 1373),
            _ => {}
        }
        let request = token.connect_request();
        assert_eq!(request.sealed_token(), &sealed[..]);
        assert_eq!(request.nonce(), &nonce_seq(1));
        assert_eq!((request.protocol_id(), request.expires_at()), (PID, 11));
        let mut out = vec![0u8; request.encoded_len()];
        assert_eq!(request.encode(&mut out), Ok(out.len()));
        assert_eq!(ConnectRequest::decode(&out), Ok(request));
    }
}

#[test]
fn debug_output_hides_keys() {
    let token = ClientToken::decode(&hex(TS_CLIENT), PID).unwrap();
    let s = std::format!("{token:?}");
    assert!(!s.contains("64"), "{s}"); // 0x40 = 64, the first c2s byte
    let mut scratch = TokenScratch::new();
    let t = decode_token_plaintext(&hex(TS_PLAINTEXT), &mut scratch).unwrap();
    let s = std::format!("{t:?}");
    assert!(s.contains("client_id: 7") && !s.contains("64"), "{s}");
    assert_eq!(
        std::format!("{:?}", TokenScratch::new()),
        "TokenScratch(..)"
    );
}

#[test]
fn error_codes_are_distinct_and_in_range() {
    let token = [
        TokenError::Expired,
        TokenError::TooFarAhead,
        TokenError::AuthenticationFailed,
        TokenError::Codec(CodecError::Truncated),
        TokenError::AddressCount,
        TokenError::AddressMismatch,
        TokenError::UnsupportedProtocol,
    ]
    .map(|e| e.code());
    let issue = [
        IssueError::SealedTooLarge,
        IssueError::LifetimeTooLong,
        IssueError::Entropy(EntropyError::Refused),
        IssueError::AddressLength,
        IssueError::UserDataTooLong,
        IssueError::AlreadyExpired,
        IssueError::BufferTooSmall,
        IssueError::SealRefused,
    ]
    .map(|e| e.code());
    let client = [
        ClientTokenError::SealedTokenLength,
        ClientTokenError::AddressLength,
    ]
    .map(|e| e.code());
    let all: Vec<u16> = token
        .iter()
        .chain(issue.iter())
        .chain(client.iter())
        .copied()
        .collect();
    for (i, a) in all.iter().enumerate() {
        assert!((0x1300..=0x13FF).contains(a));
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

/// splitmix64: a seeded, dependency-free generator for the property runs.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Mutates `base` into a nearby input: bit flips, truncation, extension, insertion, or
/// fresh noise.
fn mutate(rng: &mut SplitMix, base: &[u8], noise_max: u64) -> Vec<u8> {
    let mut d = base.to_vec();
    match rng.below(5) {
        0 => {
            for _ in 0..=rng.below(4) {
                if !d.is_empty() {
                    let i = rng.below(d.len() as u64) as usize;
                    d[i] ^= 1 << rng.below(8);
                }
            }
        }
        1 => d.truncate(rng.below(d.len() as u64 + 1) as usize),
        2 => {
            let n = rng.below(8) as usize;
            d.extend(rng.bytes(n));
        }
        3 => {
            let i = rng.below(d.len() as u64 + 1) as usize;
            let v = rng.next() as u8;
            d.insert(i, v);
        }
        _ => {
            let n = rng.below(noise_max) as usize;
            d = rng.bytes(n);
        }
    }
    d
}

/// A random valid plaintext: any clientId, address 1..=256, userData 0..=256.
fn random_plaintext(rng: &mut SplitMix) -> Vec<u8> {
    let addr_len = 1 + rng.below(256) as usize;
    let ud_len = rng.below(257) as usize;
    let addr = rng.bytes(addr_len);
    let ud = rng.bytes(ud_len);
    plaintext(rng.next() as u32, &[&addr], 1, &ud)
}

/// Re-encodes an accepted token's fields, for the canonical check.
fn reencode(t: &TokenPrivate<'_>) -> Vec<u8> {
    let mut p = t.client_id().to_le_bytes().to_vec();
    p.extend(var(1));
    p.extend(var(t.address().len() as u32));
    p.extend_from_slice(t.address());
    p.extend_from_slice(t.c2s_key().as_bytes());
    p.extend_from_slice(t.s2c_key().as_bytes());
    p.extend(var(t.user_data().len() as u32));
    p.extend_from_slice(t.user_data());
    p
}

#[test]
fn property_token_plaintext_only_typed_errors_escape() {
    let mut rng = SplitMix(0x70_4B_E1);
    let mut scratch = TokenScratch::new();
    let mut accepted = 0u32;
    for _ in 0..20_000 {
        let base = random_plaintext(&mut rng);
        let d = mutate(&mut rng, &base, 1100);
        match decode_token_plaintext(&d, &mut scratch) {
            Ok(t) => {
                accepted += 1;
                assert_eq!(reencode(&t), d, "an accepted plaintext is canonical");
            }
            Err(TokenError::Codec(_) | TokenError::AddressCount) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
        assert!(wiped(&scratch));
    }
    assert!(
        accepted > 1000,
        "the run reached acceptance {accepted} times"
    );
}

#[test]
fn property_token_open_only_typed_errors_escape() {
    let mut rng = SplitMix(0x09_09_09);
    let mut scratch = TokenScratch::new();
    let mut accepted = 0u32;
    for _ in 0..5_000 {
        let nonce: [u8; NONCE_LEN] = rng.bytes(NONCE_LEN).try_into().unwrap();
        let expires = rng.next() as u32;
        // A third of the runs seal a valid plaintext; a third seal a mutated one, so
        // decode failures behind a valid tag are reached; a third mutate the sealed bytes,
        // so the AEAD refuses.
        let plain = random_plaintext(&mut rng);
        let sealed = match rng.below(3) {
            0 => seal_plain(&nonce, expires, &plain),
            1 => {
                let p = mutate(&mut rng, &plain, 1000);
                let p = if p.len() > SCRATCH_LEN {
                    plain.clone()
                } else {
                    p
                };
                seal_plain(&nonce, expires, &p)
            }
            _ => {
                let s = seal_plain(&nonce, expires, &plain);
                mutate(&mut rng, &s, 1025)
            }
        };
        if !(SEALED_TOKEN_MIN..=SEALED_TOKEN_MAX).contains(&sealed.len()) {
            assert!(ConnectRequest::new(PID, expires, nonce, &sealed).is_err());
            continue;
        }
        let request = ConnectRequest::new(PID, expires, nonce, &sealed).unwrap();
        let addr: Vec<u8> = if rng.below(4) == 0 {
            let n = 1 + rng.below(4) as usize;
            rng.bytes(n)
        } else {
            plain_address(&plain).to_vec()
        };
        match open_token(
            &pinned_key(),
            &TimelyRequest::untimed(&request),
            &addr,
            &mut scratch,
        ) {
            Ok(t) => {
                accepted += 1;
                assert_eq!(t.address(), &addr[..]);
            }
            Err(
                TokenError::AuthenticationFailed
                | TokenError::Codec(_)
                | TokenError::AddressCount
                | TokenError::AddressMismatch,
            ) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
        assert!(wiped(&scratch));
    }
    assert!(
        accepted > 1000,
        "the run reached acceptance {accepted} times"
    );
}

/// The address of a plaintext built by [`plaintext`] with one address.
fn plain_address(p: &[u8]) -> &[u8] {
    let (len, used) = netcore_base::codec::decode_var_u32(&p[5..]).unwrap();
    &p[5 + used..5 + used + len as usize]
}

#[test]
fn property_client_token_only_typed_errors_escape() {
    let mut rng = SplitMix(0xC1_1E_47);
    let mut accepted = 0u32;
    for _ in 0..20_000 {
        let sealed_len = SEALED_TOKEN_MIN + rng.below(937) as usize;
        let addr_len = 1 + rng.below(256) as usize;
        let sealed = rng.bytes(sealed_len);
        let addr = rng.bytes(addr_len);
        let base = ClientToken::new(ClientTokenParts {
            protocol_id: PID,
            client_id: rng.next() as u32,
            expires_at: rng.next() as u32,
            nonce: rng.bytes(NONCE_LEN).try_into().unwrap(),
            sealed: &sealed,
            address: &addr,
            c2s_key: Key::from_bytes(rng.bytes(32).try_into().unwrap()),
            s2c_key: Key::from_bytes(rng.bytes(32).try_into().unwrap()),
        })
        .unwrap();
        let mut bytes = vec![0u8; base.encoded_len()];
        base.encode(&mut bytes).unwrap();
        let d = mutate(&mut rng, &bytes, 1500);
        match ClientToken::decode(&d, PID) {
            Ok(t) => {
                accepted += 1;
                let mut out = vec![0u8; d.len()];
                assert_eq!(t.encode(&mut out), Ok(d.len()));
                assert_eq!(out, d, "an accepted client token is canonical");
            }
            Err(
                TokenError::Codec(_) | TokenError::AddressCount | TokenError::UnsupportedProtocol,
            ) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert!(
        accepted > 1000,
        "the run reached acceptance {accepted} times"
    );
}

#[test]
fn property_step3_is_exactly_the_two_inequalities() {
    let mut rng = SplitMix(0x57E9_0003);
    for _ in 0..50_000 {
        let expires = rng.next() as u32;
        let max_ttl = rng.next() as u32 >> rng.below(32);
        let e = u128::from(expires) * 1000;
        // Token times near the two edges, and anywhere.
        let t: u64 = match rng.below(3) {
            0 => (e as u64).wrapping_sub(rng.below(3)),
            1 => (e as u64)
                .wrapping_sub(u64::from(max_ttl) + 5000)
                .wrapping_sub(rng.below(3)),
            _ => rng.next(),
        };
        let r = request(expires);
        let got = check_token_time(&r, UnixMs::from_millis(t), max_ttl).map(|_| ());
        let model = if u128::from(t) >= e {
            Err(TokenError::Expired)
        } else if e > u128::from(t) + u128::from(max_ttl) + 5000 {
            Err(TokenError::TooFarAhead)
        } else {
            Ok(())
        };
        assert_eq!(got, model, "expires {expires} t {t} maxTtl {max_ttl}");
    }
}

/// The test-hooks re-encoder (C9 `0x08`, SPEC §4.10) is the issuer's encoder: a plaintext it
/// writes decodes to the same fields and re-encodes to itself, at the address and userData
/// length edges, and it refuses the lengths `seal_token_fields` refuses.
#[test]
fn encode_token_plaintext_round_trips() {
    let (c2s, s2c) = (key_seq(0x11), key_seq(0x22));
    let long_address = [0xAB; MAX_ADDRESS_LEN];
    let long_user = [0xCD; MAX_USER_DATA_LEN];
    for (address, user_data) in [
        (&long_address[..1], &long_user[..0]),
        (&long_address[..], &long_user[..]),
        (&long_address[..127], &long_user[..128]),
    ] {
        let fields = TokenFields {
            client_id: 0xDEAD_BEEF,
            address,
            c2s_key: &c2s,
            s2c_key: &s2c,
            user_data,
        };
        let mut scratch = TokenScratch::new();
        let plaintext = encode_token_plaintext(&fields, &mut scratch)
            .unwrap()
            .to_vec();
        let mut decoded = TokenScratch::new();
        let t = decode_token_plaintext(&plaintext, &mut decoded).unwrap();
        assert_eq!(
            (t.client_id(), t.address(), t.user_data()),
            (0xDEAD_BEEF, address, user_data)
        );
        assert_eq!(t.c2s_key().as_bytes(), c2s.as_bytes());
        assert_eq!(t.s2c_key().as_bytes(), s2c.as_bytes());
        let again_fields = TokenFields {
            client_id: t.client_id(),
            address: t.address(),
            c2s_key: t.c2s_key(),
            s2c_key: t.s2c_key(),
            user_data: t.user_data(),
        };
        let mut again = TokenScratch::new();
        assert_eq!(
            encode_token_plaintext(&again_fields, &mut again).unwrap(),
            &plaintext[..]
        );
    }
    let mut scratch = TokenScratch::new();
    let bad = |address: &'static [u8], user_data: &'static [u8]| TokenFields {
        client_id: 1,
        address,
        c2s_key: &c2s,
        s2c_key: &s2c,
        user_data,
    };
    assert_eq!(
        encode_token_plaintext(&bad(&[], &[]), &mut scratch).err(),
        Some(IssueError::AddressLength)
    );
    assert_eq!(
        encode_token_plaintext(&bad(&[1; MAX_ADDRESS_LEN + 1], &[]), &mut scratch).err(),
        Some(IssueError::AddressLength)
    );
    assert_eq!(
        encode_token_plaintext(&bad(&[1], &[0; MAX_USER_DATA_LEN + 1]), &mut scratch).err(),
        Some(IssueError::UserDataTooLong)
    );
}
