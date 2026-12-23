//! M2-WP13's W-class v2 vectors (docs/m2/CONTRACTS.md C8v2's categories, prefixes and shape),
//! generated from PROTOCOL.md's v2 text by `wire_v2_vectors/generate.mjs` on node:crypto, with no
//! code shared with this crate. C8v2's `vectors/v2/` are M2-WP21's, from the TS reference, and
//! replace these as the conformance record; `x25519` waits for suite 1 (C4v2).
//!
//! Each category holds at least 16 cases (C8v2's floor), all under its prefix, and every reject
//! names the counted reason that the typed error must map to.

#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::fs;
use std::path::PathBuf;

use netcore_base::codec::CodecError;
use netcore_proto::Counter;
use netcore_proto::keys::{
    BlobKeys, CookieCheck, CookieKeys, DhSecret, EpochKeys, ScheduleInput, Secret, Transcript,
    derive_attempt_secrets, derive_refuse_key, next_secret, packet_key, transcript_hash,
};
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::token::v2::{
    ClientTokenErrorV2, ClientTokenV2, TimelyRequestV2, TokenErrorV2, TokenFieldsV2,
    TokenScratchV2, TokenV2Private, decode_token_plaintext_v2, open_token_v2, seal_token_v2,
};
use netcore_proto::types::{Time, UnixMs};
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    Addr, AddrError, AddrSet, BlobFields, BlobScratch, Challenge, ChallengeFields,
    ChallengeResponse, Cid, CloseReason, ConnectRequestV2, CookieField, CookieReply, DecodedClose,
    DecodedRefuse, ExhaustedWhich, FatalCause, Profile, Refuse, RefuseReason, Role, ShortKind,
    TOKEN_SEALED, WireError, decode_disconnect, decode_refuse_plaintext, encode_blob_plaintext,
    encode_disconnect, encode_refuse_plaintext, open_blob, open_challenge_in_place,
    open_refuse_in_place, open_short_in_place, read_short_header, reconstruct, seal_blob,
    seal_short,
};
use serde_json::Value;

const PID: u32 = 0x4d50_0002;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bytes(v: &Value, field: &str) -> Vec<u8> {
    unhex(
        v[field]
            .as_str()
            .unwrap_or_else(|| panic!("no {field} in {v}")),
    )
}

fn arr<const N: usize>(v: &Value, field: &str) -> [u8; N] {
    <[u8; N]>::try_from(bytes(v, field)).unwrap_or_else(|_| panic!("{field} is not {N} bytes"))
}

fn num(v: &Value, field: &str) -> u64 {
    v[field]
        .as_u64()
        .unwrap_or_else(|| panic!("no {field} in {v}"))
}

fn big(v: &Value, field: &str) -> u64 {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field} in {v}"))
        .parse()
        .unwrap()
}

fn profile(v: &Value) -> Profile {
    match num(v, "profile") {
        0 => Profile::Sealed,
        1 => Profile::TransportSecured,
        p => panic!("profile {p}"),
    }
}

fn key(v: &Value, field: &str) -> Key {
    Key::from_bytes(arr(v, field))
}

/// A category's records, with C8v2's floor and prefix checked, and the count returned so a run that
/// read nothing cannot pass.
fn load(category: &str, prefix: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/wire_v2_vectors")
        .join(format!("{category}.jsonl"));
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let records: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        records.len() >= 16,
        "{category}: {} cases, under C8v2's floor",
        records.len()
    );
    let mut names: Vec<&str> = records
        .iter()
        .map(|r| r["case"].as_str().unwrap())
        .collect();
    for name in &names {
        assert!(name.starts_with(prefix), "{category}: {name}");
    }
    names.sort_unstable();
    let total = names.len();
    names.dedup();
    assert_eq!(total, names.len(), "{category}: a repeated case name");
    records
}

fn is_reject(r: &Value) -> bool {
    r["out"] == "reject"
}

fn case(r: &Value) -> &str {
    r["case"].as_str().unwrap()
}

fn reason(r: &Value) -> &str {
    r["reason"]
        .as_str()
        .unwrap_or_else(|| panic!("{}: no reason", case(r)))
}

fn set_of(hex: &Value, field: &str) -> AddrSet {
    AddrSet::decode(&bytes(hex, field)).unwrap()
}

#[test]
fn keyschedule() {
    for r in load("keyschedule", "ks-") {
        let i = &r["in"];
        let o = &r["out"];
        let set = set_of(i, "addrSet");
        let th = transcript_hash(&bytes(i, "request"));
        assert_eq!(hexs(&th.0), o["th"].as_str().unwrap(), "{}", case(&r));
        let transcript = Transcript(th.0);
        let (cr, sr, cs, ss) = (
            arr::<32>(i, "client_random"),
            arr::<32>(i, "server_random"),
            arr::<32>(i, "client_share"),
            arr::<32>(i, "server_share"),
        );
        let input = ScheduleInput {
            protocol_id: u32::try_from(num(i, "protocolId")).unwrap(),
            profile: profile(i),
            addr_set: &set,
            transcript: &transcript,
            client_random: &cr,
            server_random: &sr,
            client_share: &cs,
            server_share: &ss,
        };
        let k_tok = Secret::from_bytes(arr(i, "K_tok"));
        let dh = DhSecret::from_bytes_for_test(arr(i, "DH"));
        let s = derive_attempt_secrets(&k_tok, &dh, &input).unwrap();
        assert_eq!(
            hexs(s.c2s.as_bytes()),
            o["c2s_0"].as_str().unwrap(),
            "{}",
            case(&r)
        );
        assert_eq!(
            hexs(s.s2c.as_bytes()),
            o["s2c_0"].as_str().unwrap(),
            "{}",
            case(&r)
        );
        let refuse = derive_refuse_key(&k_tok, &input).unwrap();
        assert_eq!(
            hexs(refuse.as_bytes()),
            o["refuse"].as_str().unwrap(),
            "{}",
            case(&r)
        );
        for (secret0, steps) in [(&s.c2s, "c2s_steps"), (&s.s2c, "s2c_steps")] {
            let mut secret = secret0.clone();
            for step in o[steps].as_array().unwrap() {
                assert_eq!(hexs(secret.as_bytes()), step["secret_n"].as_str().unwrap());
                let k = packet_key(&secret).unwrap();
                assert_eq!(hexs(k.as_bytes()), step["key_n"].as_str().unwrap());
                secret = next_secret(&secret).unwrap();
            }
        }
    }
}

#[test]
fn cookie() {
    for r in load("cookie", "ck-") {
        let i = &r["in"];
        let source = Addr::decode(&bytes(i, "source")).unwrap();
        let tag = u8::try_from(num(i, "cookieTag")).unwrap();
        let pid = u32::try_from(num(i, "protocolId")).unwrap();
        let keys = CookieKeys::pinned(
            core::num::NonZeroU8::new(tag).unwrap(),
            key(i, "key"),
            Time::ZERO,
        );
        let (got_tag, mac) = keys.cookie_for(pid, &source).unwrap();
        assert_eq!(got_tag.get(), tag);
        let expected: [u8; 16] = arr(&r["out"], "cookie");
        assert_eq!(mac, expected, "{}", case(&r));
        assert_eq!(
            keys.check(pid, tag, &expected, &source),
            Ok(CookieCheck::Valid)
        );
    }
}

#[test]
fn addr_set() {
    for r in load("addr_set", "as-") {
        let input = bytes(&r["in"], "bytes");
        let got = AddrSet::decode(&input);
        if is_reject(&r) {
            let want = match reason(&r) {
                "count" => WireError::Addr(AddrError::Count),
                "family_order" => WireError::Addr(AddrError::FamilyOrder),
                "unequal_ports" => WireError::Addr(AddrError::UnequalPorts),
                "port_zero" => WireError::Addr(AddrError::PortZero),
                "unspecified" => WireError::Addr(AddrError::Unspecified),
                "not_canonical" => WireError::Addr(AddrError::NotCanonical),
                "family" => WireError::Addr(AddrError::Family),
                "trailing" => WireError::Codec(CodecError::TrailingBytes),
                "truncated" => WireError::Codec(CodecError::Truncated),
                other => panic!("{other}"),
            };
            assert_eq!(got, Err(want), "{}", case(&r));
        } else {
            let set = got.unwrap_or_else(|e| panic!("{}: {e}", case(&r)));
            let o = &r["out"];
            assert_eq!(u64::from(set.port()), num(o, "port"));
            assert_eq!(set.v4().map(|ip| hexs(&ip)).as_deref(), o["v4"].as_str());
            assert_eq!(set.v6().map(|ip| hexs(&ip)).as_deref(), o["v6"].as_str());
            let (again, len) = set.encoded().unwrap();
            assert_eq!(&again[..len], &input[..], "{}", case(&r));
        }
    }
}

fn check_token_fields(t: &TokenV2Private<'_>, o: &Value, name: &str) {
    assert_eq!(u64::from(t.suite_byte()), num(o, "suite"), "{name}");
    let (set, len) = t.addr_set().encoded().unwrap();
    assert_eq!(hexs(&set[..len]), o["addrSet"].as_str().unwrap(), "{name}");
    assert_eq!(
        hexs(t.k_tok().as_bytes()),
        o["K_tok"].as_str().unwrap(),
        "{name}"
    );
    assert_eq!(
        hexs(&t.allocation().0),
        o["allocationId"].as_str().unwrap(),
        "{name}"
    );
    assert_eq!(
        hexs(&t.player().0),
        o["playerId"].as_str().unwrap(),
        "{name}"
    );
    assert_eq!(hexs(t.sim_id()), o["simId"].as_str().unwrap(), "{name}");
    assert_eq!(
        hexs(t.user_data()),
        o["userData"].as_str().unwrap(),
        "{name}"
    );
}

#[test]
fn token_v2() {
    let now = UnixMs::from_millis(1_759_999_990_000);
    for r in load("token_v2", "tk2-") {
        let i = &r["in"];
        let name = case(&r);
        match i["op"].as_str().unwrap() {
            "seal" => {
                let set = set_of(i, "addrSet");
                let k_tok = Secret::from_bytes(arr(i, "K_tok"));
                let sim: [u8; 32] = arr(i, "simId");
                let user = bytes(i, "userData");
                let mut out = [0u8; TOKEN_SEALED];
                seal_token_v2(
                    &TokenFieldsV2 {
                        suite: u8::try_from(num(i, "suite")).unwrap(),
                        addr_set: &set,
                        k_tok: &k_tok,
                        allocation: AllocationId(arr(i, "allocationId")),
                        player: PlayerId(arr(i, "playerId")),
                        sim_id: &sim,
                        user_data: &user,
                    },
                    &key(i, "epochKey"),
                    u32::try_from(num(i, "keyId")).unwrap(),
                    &arr(i, "nonce"),
                    u32::try_from(num(i, "protocolId")).unwrap(),
                    u32::try_from(num(i, "expiresAt")).unwrap(),
                    &mut out,
                )
                .unwrap();
                assert_eq!(
                    hexs(&out),
                    r["out"]["sealedToken"].as_str().unwrap(),
                    "{name}"
                );
                // And the plaintext decodes back to the same fields.
                let mut scratch = TokenScratchV2::new();
                let t = decode_token_plaintext_v2(&bytes(&r["out"], "plaintext"), &mut scratch)
                    .unwrap();
                check_token_fields(&t, i, name);
            }
            "open" => {
                let pid = u32::try_from(num(i, "protocolId")).unwrap();
                let key_id = u32::try_from(num(i, "keyId")).unwrap();
                let sealed: [u8; TOKEN_SEALED] = arr(i, "sealedToken");
                let nonce: [u8; 12] = arr(i, "nonce");
                let mut buf = [0u8; 1200];
                netcore_proto::wire::v2::ConnectRequestFields {
                    protocol_id: pid,
                    key_id,
                    expires_at: u32::try_from(num(i, "expiresAt")).unwrap(),
                    nonce: &nonce,
                    client_random: &[1; 32],
                    client_share: &[0; 32],
                    cookie: CookieField::NONE,
                    sealed_token: &sealed,
                }
                .encode(Profile::Sealed, &mut buf)
                .unwrap();
                let req = ConnectRequestV2::decode(&buf, Profile::Sealed, pid).unwrap();
                let mut store = EpochKeys::new(30_000);
                let delivered = i["deliveredKeyId"].as_u64().unwrap_or(42);
                store
                    .deliver(
                        u32::try_from(delivered).unwrap(),
                        &key(i, "epochKey"),
                        UnixMs::from_millis(1_760_000_000_000),
                    )
                    .unwrap();
                let timely = TimelyRequestV2::untimed(&req, now);
                let mut scratch = TokenScratchV2::new();
                let got = open_token_v2(&store, &timely, &mut scratch);
                if is_reject(&r) {
                    let want = match reason(&r) {
                        "token_open" => TokenErrorV2::AuthenticationFailed,
                        "unknown_key" => TokenErrorV2::UnknownKey,
                        other => panic!("{other}"),
                    };
                    assert_eq!(got.map(|_| ()).unwrap_err(), want, "{name}");
                } else {
                    check_token_fields(&got.unwrap(), &r["out"], name);
                }
            }
            "decode" => {
                let mut scratch = TokenScratchV2::new();
                let got = decode_token_plaintext_v2(&bytes(i, "bytes"), &mut scratch);
                if is_reject(&r) {
                    assert_eq!(reason(&r), "token_malformed");
                    assert!(got.is_err(), "{name}");
                } else {
                    check_token_fields(&got.unwrap(), &r["out"], name);
                }
            }
            other => panic!("{other}"),
        }
    }
}

#[test]
fn connect_request_v2() {
    for r in load("connect_request_v2", "cr2-") {
        let i = &r["in"];
        let input = bytes(i, "bytes");
        let got = ConnectRequestV2::decode(&input, profile(i), PID);
        if is_reject(&r) {
            let e = got.unwrap_err();
            match reason(&r) {
                "size" => assert_eq!(e, WireError::RequestSize, "{}", case(&r)),
                "protocol" => assert_eq!(e, WireError::Protocol, "{}", case(&r)),
                "malformed" => assert!(
                    matches!(e, WireError::NonZeroPadding | WireError::CookieWithoutTag),
                    "{}: {e}",
                    case(&r)
                ),
                other => panic!("{other}"),
            }
        } else {
            let c = got.unwrap_or_else(|e| panic!("{}: {e}", case(&r)));
            let o = &r["out"];
            assert_eq!(u64::from(c.protocol_id()), num(o, "protocolId"));
            assert_eq!(u64::from(c.key_id()), num(o, "keyId"));
            assert_eq!(u64::from(c.expires_at()), num(o, "expiresAt"));
            assert_eq!(hexs(c.nonce()), o["nonce"].as_str().unwrap());
            assert_eq!(
                hexs(c.client_random()),
                o["client_random"].as_str().unwrap()
            );
            assert_eq!(hexs(c.client_share()), o["client_share"].as_str().unwrap());
            assert_eq!(u64::from(c.cookie().tag), num(o, "cookieTag"));
            assert_eq!(hexs(&c.cookie().mac), o["cookie"].as_str().unwrap());
            assert_eq!(hexs(c.sealed_token()), o["sealedToken"].as_str().unwrap());
            // Encoding the fields gives the vector's bytes.
            let mut out = vec![0u8; input.len()];
            netcore_proto::wire::v2::ConnectRequestFields {
                protocol_id: c.protocol_id(),
                key_id: c.key_id(),
                expires_at: c.expires_at(),
                nonce: c.nonce(),
                client_random: c.client_random(),
                client_share: c.client_share(),
                cookie: *c.cookie(),
                sealed_token: c.sealed_token(),
            }
            .encode(profile(i), &mut out)
            .unwrap();
            assert_eq!(out, input, "{}", case(&r));
        }
    }
}

#[test]
fn cookie_reply() {
    for r in load("cookie_reply", "cy-") {
        let input = bytes(&r["in"], "bytes");
        let got = CookieReply::decode(&input);
        if is_reject(&r) {
            let e = got.unwrap_err();
            match reason(&r) {
                "malformed" => assert!(
                    matches!(e, WireError::Codec(_) | WireError::CookieTagZero),
                    "{}: {e}",
                    case(&r)
                ),
                "wrong_type" => assert_eq!(e, WireError::WrongType),
                "size" => assert_eq!(e, WireError::TooLong),
                other => panic!("{other}"),
            }
        } else {
            let c = got.unwrap_or_else(|e| panic!("{}: {e}", case(&r)));
            let o = &r["out"];
            assert_eq!(u64::from(c.protocol_id()), num(o, "protocolId"));
            assert_eq!(
                hexs(c.client_random()),
                o["client_random"].as_str().unwrap()
            );
            assert_eq!(u64::from(c.cookie_field().tag), num(o, "cookieTag"));
            assert_eq!(hexs(&c.cookie_field().mac), o["cookie"].as_str().unwrap());
            let mut out = [0u8; 54];
            assert_eq!(c.encode(&mut out), Ok(54));
            assert_eq!(&out[..], &input[..]);
        }
    }
}

#[test]
fn challenge() {
    for r in load("challenge", "ch-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        let k = key(i, "key");
        let request_size = usize::try_from(num(i, "requestSize")).unwrap();
        let decoded = Challenge::decode(&input);
        if is_reject(&r) {
            let want = reason(&r);
            match want {
                "size" => assert_eq!(decoded.unwrap_err(), WireError::TooLong, "{name}"),
                "malformed" => assert!(matches!(decoded, Err(WireError::Codec(_))), "{name}"),
                _ => {
                    decoded.unwrap_or_else(|e| panic!("{name}: {e}"));
                    let mut d = input.clone();
                    let e = open_challenge_in_place(&mut d, &k, request_size).unwrap_err();
                    let expect = match want {
                        "challenge_open" => WireError::AuthenticationFailed,
                        "challenge_size" => WireError::ChallengeSize,
                        "challenge_plaintext" => WireError::ChallengePlaintext,
                        other => panic!("{other}"),
                    };
                    assert_eq!(e, expect, "{name}");
                }
            }
        } else {
            let c = decoded.unwrap_or_else(|e| panic!("{name}: {e}"));
            let o = &r["out"];
            assert_eq!(u64::from(c.protocol_id()), num(o, "protocolId"));
            assert_eq!(hexs(c.cid().as_bytes()), o["CID"].as_str().unwrap());
            assert_eq!(
                hexs(c.client_random()),
                o["client_random"].as_str().unwrap()
            );
            assert_eq!(u64::from(c.cookie().tag), num(o, "cookieTag"));
            assert_eq!(hexs(&c.cookie().mac), o["cookie"].as_str().unwrap());
            assert_eq!(
                hexs(c.server_random()),
                o["server_random"].as_str().unwrap()
            );
            assert_eq!(hexs(c.server_share()), o["server_share"].as_str().unwrap());
            assert_eq!(hexs(c.blob()), o["blob"].as_str().unwrap());
            let mut d = input.clone();
            open_challenge_in_place(&mut d, &k, request_size)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            // Sealing the same fields gives the vector's bytes.
            let mut out = vec![0u8; request_size];
            let n = ChallengeFields {
                protocol_id: c.protocol_id(),
                cid: c.cid(),
                client_random: c.client_random(),
                cookie: *c.cookie(),
                server_random: c.server_random(),
                server_share: c.server_share(),
                blob: c.blob(),
            }
            .seal(&k, request_size, &mut out)
            .unwrap();
            assert_eq!(&out[..n], &input[..], "{name}");
        }
    }
}

#[test]
fn challenge_response() {
    for r in load("challenge_response", "cs-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        let k = key(i, "key");
        let got = ChallengeResponse::decode(&input);
        if is_reject(&r) {
            match reason(&r) {
                "size" => assert_eq!(got.unwrap_err(), WireError::TooLong, "{name}"),
                "malformed" => assert!(matches!(got, Err(WireError::Codec(_))), "{name}"),
                "counter" => assert_eq!(got.unwrap_err(), WireError::CounterTooLarge, "{name}"),
                "response_open" => {
                    assert_eq!(
                        got.unwrap().open(&k),
                        Err(WireError::AuthenticationFailed),
                        "{name}"
                    );
                }
                other => panic!("{other}"),
            }
        } else {
            let c = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            let o = &r["out"];
            assert_eq!(u64::from(c.protocol_id()), num(o, "protocolId"));
            assert_eq!(hexs(c.cid().as_bytes()), o["CID"].as_str().unwrap());
            assert_eq!(hexs(c.blob()), o["blob"].as_str().unwrap());
            assert_eq!(c.counter().get(), big(o, "counter"));
            assert_eq!(c.open(&k), Ok(()), "{name}");
            let mut out = vec![0u8; input.len()];
            let n = netcore_proto::wire::v2::seal_challenge_response(
                c.protocol_id(),
                c.cid(),
                c.blob(),
                c.counter(),
                &k,
                &mut out,
            )
            .unwrap();
            assert_eq!(&out[..n], &input[..], "{name}");
        }
    }
}

#[test]
fn refuse() {
    for r in load("refuse", "rf-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        let k = key(i, "key");
        let decoded = Refuse::decode(&input);
        if is_reject(&r) {
            let want = reason(&r);
            match want {
                "size" => assert_eq!(decoded.unwrap_err(), WireError::TooLong, "{name}"),
                "malformed" => assert!(matches!(decoded, Err(WireError::Codec(_))), "{name}"),
                "refuse_open" => {
                    decoded.unwrap();
                    let mut d = input.clone();
                    assert_eq!(
                        open_refuse_in_place(&mut d, &k),
                        Err(WireError::AuthenticationFailed),
                        "{name}"
                    );
                    assert_eq!(d, input, "{name}: a refusal changes nothing");
                }
                "refuse_malformed" => {
                    decoded.unwrap();
                    let mut d = input.clone();
                    let range = open_refuse_in_place(&mut d, &k).unwrap();
                    assert_eq!(
                        decode_refuse_plaintext(&d[range]),
                        Err(WireError::RefuseMalformed),
                        "{name}"
                    );
                }
                other => panic!("{other}"),
            }
        } else {
            let c = decoded.unwrap_or_else(|e| panic!("{name}: {e}"));
            let o = &r["out"];
            assert_eq!(u64::from(c.protocol_id()), num(o, "protocolId"));
            assert_eq!(
                hexs(c.client_random()),
                o["client_random"].as_str().unwrap()
            );
            assert_eq!(u64::from(c.cookie().tag), num(o, "cookieTag"));
            assert_eq!(hexs(&c.cookie().mac), o["cookie"].as_str().unwrap());
            assert_eq!(
                hexs(c.server_random()),
                o["server_random"].as_str().unwrap()
            );
            let mut d = input.clone();
            let range = open_refuse_in_place(&mut d, &k).unwrap();
            assert_eq!(
                hexs(&d[range.clone()]),
                o["plaintext"].as_str().unwrap(),
                "{name}"
            );
            check_refuse_reason(decode_refuse_plaintext(&d[range]).unwrap(), o, name);
        }
    }
}

fn check_refuse_reason(got: DecodedRefuse, o: &Value, name: &str) {
    let code = num(o, "reason");
    if o["unknown"].as_bool() == Some(true) {
        assert_eq!(
            got,
            DecodedRefuse::Unknown {
                code: u32::try_from(code).unwrap()
            },
            "{name}"
        );
        return;
    }
    let DecodedRefuse::Known(reason) = got else {
        panic!("{name}: read as unknown");
    };
    assert_eq!(u64::from(reason.code()), code, "{name}");
    if let RefuseReason::RejoinBackoff { retry_after_ms } = reason {
        assert_eq!(u64::from(retry_after_ms), num(o, "retryAfterMs"), "{name}");
    } else {
        assert!(o["retryAfterMs"].is_null(), "{name}");
    }
}

#[test]
fn refuse_plaintext() {
    for r in load("refuse_plaintext", "rfp-") {
        let input = bytes(&r["in"], "bytes");
        let got = decode_refuse_plaintext(&input);
        if is_reject(&r) {
            assert_eq!(got, Err(WireError::RefuseMalformed), "{}", case(&r));
        } else {
            let got = got.unwrap_or_else(|e| panic!("{}: {e}", case(&r)));
            check_refuse_reason(got, &r["out"], case(&r));
            if let DecodedRefuse::Known(reason) = got {
                let mut out = [0u8; 8];
                let n = encode_refuse_plaintext(&reason, &mut out).unwrap();
                assert_eq!(&out[..n], &input[..], "{}", case(&r));
            }
        }
    }
}

#[test]
fn blob() {
    for r in load("blob", "bl-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        let pid = u32::try_from(num(i, "protocolId")).unwrap();
        let tag = u8::try_from(num(i, "blobKeyTag")).unwrap();
        let keys = BlobKeys::pinned(tag, key(i, "key"), Time::ZERO, 0);
        let mut scratch = BlobScratch::new();
        let got = open_blob(&keys, pid, &input, &mut scratch);
        if is_reject(&r) {
            let e = got.map(|_| ()).unwrap_err();
            match reason(&r) {
                "blob_open" => assert_eq!(e, WireError::BlobOpen, "{name}"),
                "blob_malformed" => assert_ne!(e, WireError::BlobOpen, "{name}"),
                other => panic!("{other}"),
            }
            assert!(scratch.is_wiped(), "{name}");
        } else {
            let o = &r["out"];
            {
                let b = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(hexs(b.cid().as_bytes()), o["CID"].as_str().unwrap());
                assert_eq!(
                    hexs(b.c2s_secret().as_bytes()),
                    o["c2sSecret"].as_str().unwrap()
                );
                assert_eq!(
                    hexs(b.s2c_secret().as_bytes()),
                    o["s2cSecret"].as_str().unwrap()
                );
                assert_eq!(u64::from(b.key_id()), num(o, "keyId"));
                assert_eq!(hexs(b.nonce()), o["nonce"].as_str().unwrap());
                assert_eq!(b.issued_at(), big(o, "issuedAt"));
                let (src, len) = b.source().encoded().unwrap();
                assert_eq!(hexs(&src[..len]), o["source"].as_str().unwrap());
                assert_eq!(hexs(&b.allocation().0), o["allocationId"].as_str().unwrap());
                assert_eq!(hexs(&b.player().0), o["playerId"].as_str().unwrap());
                assert_eq!(u64::from(b.expires_at()), num(o, "expiresAt"));
                assert_eq!(hexs(b.user_data()), o["userData"].as_str().unwrap());
                // Sealing the same fields at the same counter gives the vector's bytes.
                let mut out = vec![0u8; input.len()];
                let fields = BlobFields {
                    cid: Cid(*b.cid().as_bytes()),
                    c2s_secret: b.c2s_secret(),
                    s2c_secret: b.s2c_secret(),
                    key_id: b.key_id(),
                    nonce: b.nonce(),
                    issued_at: b.issued_at(),
                    source: b.source(),
                    allocation: b.allocation(),
                    player: b.player(),
                    expires_at: b.expires_at(),
                    user_data: b.user_data(),
                };
                let n = seal_blob(
                    &fields,
                    pid,
                    &key(i, "key"),
                    tag,
                    big(o, "blobCounter"),
                    &mut out,
                )
                .unwrap();
                assert_eq!(&out[..n], &input[..], "{name}");
                let mut plain = vec![0u8; 430];
                let m = encode_blob_plaintext(&fields, &mut plain).unwrap();
                assert_eq!(
                    hexs(&plain[..m]),
                    i["plaintext"].as_str().unwrap(),
                    "{name}"
                );
            }
            assert!(scratch.is_wiped(), "{name}");
        }
    }
}

#[test]
fn client_token_v2() {
    for r in load("client_token_v2", "ct2-") {
        let input = bytes(&r["in"], "bytes");
        let name = case(&r);
        let got = ClientTokenV2::decode(&input, PID);
        if is_reject(&r) {
            let e = got.map(|_| ()).unwrap_err();
            let ok = match reason(&r) {
                "entry_count" => e == ClientTokenErrorV2::EntryCount,
                "protocol" => e == ClientTokenErrorV2::Protocol,
                "suite" => e == ClientTokenErrorV2::Suite,
                "address_overlap" => e == ClientTokenErrorV2::AddressOverlap,
                "duplicate_key" => e == ClientTokenErrorV2::DuplicateKey,
                "trailing" => e == ClientTokenErrorV2::Trailing,
                "truncated" => e == ClientTokenErrorV2::Codec(CodecError::Truncated),
                "addr" => matches!(e, ClientTokenErrorV2::Addr(_)),
                other => panic!("{other}"),
            };
            assert!(ok, "{name}: {e}");
        } else {
            let mut t = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            let o = &r["out"];
            assert_eq!(u64::from(t.protocol_id()), num(o, "protocolId"));
            assert_eq!(u64::from(t.expires_at()), num(o, "expiresAt"));
            let mut out = vec![0u8; input.len()];
            assert_eq!(t.encode(&mut out), Ok(input.len()));
            assert_eq!(out, input, "{name}");
            for entry in o["entries"].as_array().unwrap() {
                let e = t.take_next().unwrap();
                let (set, len) = e.addr_set().encoded().unwrap();
                assert_eq!(hexs(&set[..len]), entry["addrSet"].as_str().unwrap());
                assert_eq!(u64::from(e.suite().to_byte()), num(entry, "suite"));
                assert_eq!(u64::from(e.key_id()), num(entry, "keyId"));
                assert_eq!(hexs(e.nonce()), entry["nonce"].as_str().unwrap());
                assert_eq!(
                    hexs(e.sealed_token()),
                    entry["sealedToken"].as_str().unwrap()
                );
                assert_eq!(hexs(e.k_tok().as_bytes()), entry["K_tok"].as_str().unwrap());
            }
            assert!(t.take_next().is_none(), "{name}");
        }
    }
}

#[test]
fn short_header() {
    for r in load("short_header", "sh-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        match i["op"].as_str().unwrap() {
            "read" => {
                let got = read_short_header(&input, profile(i));
                if is_reject(&r) {
                    assert!(got.is_err(), "{name}");
                } else {
                    let h = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                    let o = &r["out"];
                    assert_eq!(u64::from(h.byte0()), num(o, "byte0"));
                    assert_eq!(hexs(h.cid().as_bytes()), o["CID"].as_str().unwrap());
                    assert_eq!(u64::from(h.counter_low()), num(o, "counterLow"));
                }
            }
            "open" => {
                let k = key(i, "key");
                let counter = Counter::new(big(i, "counter")).unwrap();
                let mut d = input.clone();
                let got = open_short_in_place(&mut d, counter, &k);
                if is_reject(&r) {
                    assert_eq!(reason(&r), "forged");
                    assert_eq!(got, Err(WireError::AuthenticationFailed), "{name}");
                    assert_eq!(d, input, "{name}: a refusal changes nothing");
                } else {
                    let range = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                    let o = &r["out"];
                    let h = read_short_header(&input, Profile::Sealed).unwrap();
                    assert_eq!(u64::from(h.byte0()), num(o, "byte0"));
                    assert_eq!(hexs(h.cid().as_bytes()), o["CID"].as_str().unwrap());
                    assert_eq!(u64::from(h.counter_low()), num(o, "counterLow"));
                    assert_eq!(
                        hexs(&d[range.clone()]),
                        o["plaintext"].as_str().unwrap(),
                        "{name}"
                    );
                    // Sealing the plaintext gives the vector's bytes.
                    let plain = d[range].to_vec();
                    let mut out = vec![0u8; input.len()];
                    out[11..11 + plain.len()].copy_from_slice(&plain);
                    use netcore_proto::wire::v2::{KeyPhaseBit, PacketTypeV2};
                    let (kind, bit) = match PacketTypeV2::from_byte(h.byte0()).unwrap() {
                        PacketTypeV2::Data(b) => (ShortKind::Data, b),
                        PacketTypeV2::Disconnect(b) => (ShortKind::Disconnect, b),
                        _ => panic!("{name}"),
                    };
                    let _: KeyPhaseBit = bit;
                    let n =
                        seal_short(kind, bit, h.cid(), counter, &k, &mut out, plain.len()).unwrap();
                    assert_eq!(&out[..n], &input[..], "{name}");
                }
            }
            other => panic!("{other}"),
        }
    }
}

#[test]
fn counter_reconstruct() {
    for r in load("counter_reconstruct", "rc-") {
        let i = &r["in"];
        let low = u16::try_from(num(i, "low")).unwrap();
        let highest = Counter::new(big(i, "highest")).unwrap();
        let got = reconstruct(low, highest);
        if is_reject(&r) {
            assert_eq!(reason(&r), "counter");
            assert_eq!(got, Err(WireError::CounterTooLarge), "{}", case(&r));
        } else {
            assert_eq!(
                got.map(Counter::get),
                Ok(big(&r["out"], "counter")),
                "{}",
                case(&r)
            );
        }
    }
}

#[test]
fn disconnect() {
    for r in load("disconnect", "dc-") {
        let i = &r["in"];
        let name = case(&r);
        let input = bytes(i, "bytes");
        let sender = match i["sender"].as_str().unwrap() {
            "client" => Role::Client,
            "server" => Role::Server,
            s => panic!("{s}"),
        };
        let got = decode_disconnect(&input, sender);
        let o = &r["out"];
        let code32 = |f: &str| u32::try_from(num(o, f)).unwrap();
        match o["close"].as_str().unwrap() {
            "reason" => {
                let DecodedClose::Reason(reason) = got else {
                    panic!("{name}: {got:?}");
                };
                assert_eq!(u64::from(reason.code()), num(o, "code"), "{name}");
                match reason {
                    CloseReason::ProtocolViolation(cause) => {
                        assert_eq!(cause, FatalCause::from_code(code32("cause")).unwrap());
                    }
                    CloseReason::Exhausted(which) => {
                        assert_eq!(which, ExhaustedWhich::from_code(code32("which")).unwrap());
                    }
                    CloseReason::TooSlow { retry_after_ms } => {
                        assert_eq!(retry_after_ms, code32("retryAfterMs"));
                    }
                    CloseReason::Application(code) => assert_eq!(code, code32("code2")),
                    _ => {}
                }
                // Encoding the reason gives the vector's bytes.
                let mut out = [0u8; 6];
                let n = encode_disconnect(&reason, &mut out).unwrap();
                assert_eq!(&out[..n], &input[..], "{name}");
            }
            "generic_violation" => {
                assert_eq!(
                    got,
                    DecodedClose::GenericViolation {
                        cause: code32("cause")
                    },
                    "{name}"
                );
            }
            "generic_exhausted" => {
                assert_eq!(
                    got,
                    DecodedClose::GenericExhausted {
                        which: code32("which")
                    },
                    "{name}"
                );
            }
            "unknown" => assert_eq!(
                got,
                DecodedClose::Unknown {
                    code: code32("code")
                },
                "{name}"
            ),
            "malformed" => {
                let code = o["code"].as_u64().map(|c| u32::try_from(c).unwrap());
                assert_eq!(got, DecodedClose::Malformed { code }, "{name}");
            }
            other => panic!("{other}"),
        }
    }
}
