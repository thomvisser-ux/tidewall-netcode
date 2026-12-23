//! The Rust side of the C9v2 decoder targets (CONTRACTS.md C9v2): each parses its payload
//! with C9's encoding rules, calls netcore-proto's own v2 decoder, and encodes the decoded
//! fields in PROTOCOL v2's grammar order. Every request builds fresh state, and a decoded
//! value that re-encodes must re-encode to its input (SPEC §4.10), or the run fails.
//!
//! The layouts (decided, M2-WP21; the payload's non-grammar fields lead, so the last
//! payload byte stays free for C9's canaries):
//!
//! | Byte | Target | Payload | Output |
//! |---|---|---|---|
//! | `0x0F` | `keyschedule` | K_tok, dh, client_random, server_random, client_share, server_share (32 bytes each), protocolId u32, profile u8, addrSet `bytes`, request `rest` (H.4, H.8) | th, c2s_0, s2c_0, then per direction (c2s, s2c) key_0..key_3 and secret_1..secret_3, then the Refuse key (32 bytes each) |
//! | `0x10` | `cookie` | key (32), protocolId u32, cookieTag u8 (1..=255), source `rest` (an H.2 `addr`, family 7 allowed) (H.3) | cookie (16) |
//! | `0x11` | `token_v2` | plaintext `bytes`, then `rest` not examined (P.12; H.7 step 10) | suite u8, addrSet (as `0x1A`'s output), K_tok (32), allocationId (16), playerId (32), simId (32), userData `bytes` |
//! | `0x12` | `connect_request_v2` | profile u8 (0 sealed, 1 transport-secured), datagram `bytes`, then `rest` not examined (H.3; H.7 steps 1–3, protocolId `0x4d500002`) | protocolId u32, keyId u32, expiresAt u32, nonce (12), client_random (32), client_share (32), cookieTag u8, cookie (16), sealedToken (512) |
//! | `0x13` | `cookie_reply` | bytes `rest` (H.3) | protocolId u32, client_random (32), cookieTag u8, cookie (16) |
//! | `0x14` | `challenge` | bytes `rest` (H.3, its cleartext) | protocolId u32, cid (8), client_random (32), cookieTag u8, cookie (16), server_random (32), server_share (32), blob `bytes`, sealed `bytes` (the ciphertext and tag) |
//! | `0x15` | `challenge_response` | bytes `rest` (H.3; H.7 step 1, the counter below 2⁵³ included) | protocolId u32, cid (8), blob `bytes`, counter u64, tag (16) |
//! | `0x16` | `refuse` | bytes `rest` (H.3, its cleartext) | protocolId u32, client_random (32), cookieTag u8, cookie (16), server_random (32), sealed `bytes` |
//! | `0x17` | `refuse_plaintext` | bytes `rest` (H.3) | reason u32, known bool, retryAfterMs opt u32 |
//! | `0x19` | `blob` | bytes `rest`: the blob plaintext (H.3; H.7 ChallengeResponse step 4) | version u8, cid (8), c2sSecret (32), s2cSecret (32), keyId u32, nonce (12), issuedAt u64, source `bytes` (its H.2 `addr` encoding), allocationId (16), playerId (32), expiresAt u32, userData `bytes` |
//! | `0x1A` | `addr_set` | bytes `rest` (H.2) | [family u8, address raw (4 or 16 bytes), port u16] |
//! | `0x1B` | `client_token_v2` | bytes `rest`; the decoder implements protocolId `0x4d500002` only (P.12) | protocolId u32, expiresAt u32, entries [addrSet (as `0x1A`'s output), suite u8, keyId u32, nonce (12 bytes), sealedToken (512 bytes), K_tok (32 bytes)] |
//! | `0x1C` | `short_header` | profile u8 (0 sealed, 1 transport-secured), bytes `rest` (P.3) | byte0 u8, cid 8 bytes raw, counterLow u16 |
//! | `0x1D` | `counter_reconstruct` | highest u64 (below 2⁵³), low u16 (P.10) | counter u64 |
//! | `0x1E` | `reliable_packet_v2` | receiver u8 (0 server, 1 client), profile u8, datagramBytes u16, plaintext `rest` (P.5; P.7 steps 11–12) | code u8: 0 parsed, then ack u16, ackBits u32, messages [kind u8 (0 unreliable, 1 fragment, 2 final, 4 ping, 5 path challenge, 6 path response), then a `bytes` (0), id u32 and `bytes` (1, 2) or 8 raw bytes (5, 6)], ecn opt (3 × u32), ackDelay opt u32, extensionsSkipped u32, ackEliciting bool, carriesData bool; or 1 FATAL, then its P.11 cause u8 |
//! | `0x1F` | `disconnect` | receiver u8 (0 server, 1 client), bytes `rest` (P.11) | see [`disconnect`] |

use core::num::NonZeroU8;

use netcore_proto::keys::{
    CookieKeys, DhSecret, ScheduleInput, Secret, derive_attempt_secrets, derive_refuse_key,
    next_secret, packet_key, transcript_hash,
};
use netcore_proto::token::v2::decode_token_plaintext_v2;
use netcore_proto::token::{ClientTokenV2, TokenScratchV2};
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    Addr, AddrSet, CloseReason, DecodedClose, DecodedRefuse, MAX_DISCONNECT_PLAINTEXT,
    MAX_REFUSE_PLAINTEXT, Profile, RefuseReason, Role, decode_disconnect, decode_refuse_plaintext,
    encode_disconnect, encode_refuse_plaintext, read_short_header, reconstruct,
};
use netcore_proto::wire::v2::{
    BlobScratch, BodyMessage, ParseCtx, decode_blob_plaintext, parse_reliable_v2,
};
use netcore_proto::wire::v2::{
    Challenge, ChallengeResponse, ConnectRequestV2, CookieReply, Refuse,
};
use netcore_proto::{Counter, Time};

use crate::codec::{OutputWriter, PayloadReader};
use crate::harness::{Accepted, Decided, HarnessError, round_trip};

/// One direction's `key_0..key_3` and `secret_1..secret_3` (H.4, H.8).
fn write_direction(out: &mut OutputWriter, secret0: &Secret) -> Result<(), HarnessError> {
    out.fixed(
        packet_key(secret0)
            .map_err(|_| HarnessError::Engine)?
            .as_bytes(),
    );
    let mut secrets = Vec::with_capacity(3);
    let mut s = secret0.clone();
    for _ in 0..3 {
        s = next_secret(&s).map_err(|_| HarnessError::Engine)?;
        out.fixed(packet_key(&s).map_err(|_| HarnessError::Engine)?.as_bytes());
        secrets.push(s.clone());
    }
    for s in &secrets {
        out.fixed(s.as_bytes());
    }
    Ok(())
}

/// `0x0F` keyschedule (H.4, H.8): the schedule over its inputs, the DH given, so suite 1's
/// schedule is reachable while suite 1 is gated. An address set that does not decode (H.2), or
/// another profile, is outside the domain.
pub(crate) fn keyschedule(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let fields = (|| -> Result<_, crate::codec::ParseError> {
        Ok((
            p.fixed::<32>()?,
            p.fixed::<32>()?,
            p.fixed::<32>()?,
            p.fixed::<32>()?,
            p.fixed::<32>()?,
            p.fixed::<32>()?,
            p.u32()?,
            p.enum_u8(2)?,
        ))
    })();
    let Ok((
        k_tok,
        dh,
        client_random,
        server_random,
        client_share,
        server_share,
        protocol_id,
        profile,
    )) = fields
    else {
        return Ok(Decided::Reject);
    };
    let Ok(set) = p.bytes() else {
        return Ok(Decided::Reject);
    };
    let Ok(addr_set) = AddrSet::decode(set) else {
        return Ok(Decided::Reject);
    };
    let request = p.rest();
    let th = transcript_hash(request);
    let input = ScheduleInput {
        protocol_id,
        profile: if profile == 0 {
            Profile::Sealed
        } else {
            Profile::TransportSecured
        },
        addr_set: &addr_set,
        transcript: &th,
        client_random: &client_random,
        server_random: &server_random,
        client_share: &client_share,
        server_share: &server_share,
    };
    let k_tok = Secret::from_bytes(k_tok);
    let secrets = derive_attempt_secrets(&k_tok, &DhSecret::from_bytes_for_test(dh), &input)
        .map_err(|_| HarnessError::Engine)?;
    let refuse = derive_refuse_key(&k_tok, &input).map_err(|_| HarnessError::Engine)?;
    let mut out = OutputWriter::new();
    out.fixed(&th.0);
    out.fixed(secrets.c2s.as_bytes());
    out.fixed(secrets.s2c.as_bytes());
    write_direction(&mut out, &secrets.c2s)?;
    write_direction(&mut out, &secrets.s2c)?;
    out.fixed(refuse.as_bytes());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x10` cookie (H.3): HMAC-SHA256 under the period's key over the label, protocolId, tag and
/// the source's `addr`, its first 16 bytes. Tag 0 names no period and is outside the domain.
pub(crate) fn cookie(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let (Ok(key), Ok(protocol_id), Ok(tag)) = (p.fixed::<32>(), p.u32(), p.u8()) else {
        return Ok(Decided::Reject);
    };
    let Some(tag) = NonZeroU8::new(tag) else {
        return Ok(Decided::Reject);
    };
    let Ok(source) = Addr::decode(p.rest()) else {
        return Ok(Decided::Reject);
    };
    let keys = CookieKeys::pinned(tag, Key::from_bytes(key), Time::from_micros(0));
    let (_, mac) = keys
        .cookie_for(protocol_id, &source)
        .map_err(|_| HarnessError::Engine)?;
    let mut out = OutputWriter::new();
    out.fixed(&mac);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x11` token_v2 (P.12; H.7 step 10): the 496-byte plaintext, counted, then a `rest` not
/// examined, since a plaintext ends in zero padding. The suite is read and not judged (step 12).
pub(crate) fn token_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let Ok(plaintext) = p.bytes() else {
        return Ok(Decided::Reject);
    };
    let mut scratch = TokenScratchV2::new();
    let Ok(t) = decode_token_plaintext_v2(plaintext, &mut scratch) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u8(t.suite_byte());
    write_addr_set(&mut out, t.addr_set())?;
    out.fixed(t.k_tok().as_bytes());
    out.fixed(&t.allocation().0);
    out.fixed(&t.player().0);
    out.fixed(t.sim_id());
    out.bytes(t.user_data())?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x19` blob (H.3; H.7 ChallengeResponse step 4): the blob plaintext, version 1, nothing after
/// userData.
pub(crate) fn blob(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut scratch = BlobScratch::new();
    let Ok(b) = decode_blob_plaintext(payload, &mut scratch) else {
        return Ok(Decided::Reject);
    };
    let (source, len) = b.source().encoded().map_err(|_| HarnessError::Encode)?;
    let mut out = OutputWriter::new();
    out.u8(1);
    out.fixed(b.cid().as_bytes());
    out.fixed(b.c2s_secret().as_bytes());
    out.fixed(b.s2c_secret().as_bytes());
    out.u32(b.key_id());
    out.fixed(b.nonce());
    out.u64(b.issued_at());
    out.bytes(source.get(..len).ok_or(HarnessError::Encode)?)?;
    out.fixed(&b.allocation().0);
    out.fixed(&b.player().0);
    out.u32(b.expires_at());
    out.bytes(b.user_data())?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x12` connect_request_v2 (H.3; H.7 ConnectRequest steps 1–3): exactly the profile's `HS`
/// bytes, protocolId `0x4d500002`, a zero cookie under tag 0, zero padding.
pub(crate) fn connect_request_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let profile = match p.enum_u8(2) {
        Ok(0) => Profile::Sealed,
        Ok(_) => Profile::TransportSecured,
        Err(e) => return Ok(e.into()),
    };
    // The datagram is counted, and the payload's rest is not examined: a request ends in zero
    // padding, so its last byte could plant no canary on an accepted request.
    let Ok(datagram) = p.bytes() else {
        return Ok(Decided::Reject);
    };
    let Ok(c) = ConnectRequestV2::decode(datagram, profile, PROTOCOL_ID_V2) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u32(c.protocol_id());
    out.u32(c.key_id());
    out.u32(c.expires_at());
    out.fixed(c.nonce());
    out.fixed(c.client_random());
    out.fixed(c.client_share());
    out.u8(c.cookie().tag);
    out.fixed(&c.cookie().mac);
    out.fixed(c.sealed_token());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x13` cookie_reply (H.3): a cookie tag of 0 names no period.
pub(crate) fn cookie_reply(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(c) = CookieReply::decode(payload) else {
        return Ok(Decided::Reject);
    };
    let f = c.cookie_field();
    let mut out = OutputWriter::new();
    out.u32(c.protocol_id());
    out.fixed(c.client_random());
    out.u8(f.tag);
    out.fixed(&f.mac);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// The bytes of `datagram` after its first `head` bytes: a sealed tail.
fn tail(datagram: &[u8], head: usize) -> Result<&[u8], HarnessError> {
    datagram.get(head..).ok_or(HarnessError::Encode)
}

/// The length of a blob's `varBytes` encoding: its `varU` length (1 or 2 bytes for at most
/// `MAX_BLOB`, 455) and the bytes.
fn var_bytes_len(len: usize) -> Result<usize, HarnessError> {
    len.checked_add(if len < 128 { 1 } else { 2 })
        .ok_or(HarnessError::Encode)
}

/// `0x14` challenge (H.3): the cleartext, the blob in 1..=455, at least a tag after it.
pub(crate) fn challenge(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(c) = Challenge::decode(payload) else {
        return Ok(Decided::Reject);
    };
    // type, protocolId, CID, client_random, cookie, server_random, server_share.
    let head = var_bytes_len(c.blob().len())?
        .checked_add(1 + 4 + 8 + 32 + 17 + 32 + 32)
        .ok_or(HarnessError::Encode)?;
    let mut out = OutputWriter::new();
    out.u32(c.protocol_id());
    out.fixed(c.cid().as_bytes());
    out.fixed(c.client_random());
    out.u8(c.cookie().tag);
    out.fixed(&c.cookie().mac);
    out.fixed(c.server_random());
    out.fixed(c.server_share());
    out.bytes(c.blob())?;
    out.bytes(tail(payload, head)?)?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x15` challenge_response (H.3; H.7 ChallengeResponse step 1): a counter at or above 2⁵³
/// is refused there, before the blob is opened.
pub(crate) fn challenge_response(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(c) = ChallengeResponse::decode(payload) else {
        return Ok(Decided::Reject);
    };
    let tag_at = payload.len().checked_sub(16).ok_or(HarnessError::Encode)?;
    let mut out = OutputWriter::new();
    out.u32(c.protocol_id());
    out.fixed(c.cid().as_bytes());
    out.bytes(c.blob())?;
    out.u64(c.counter().get());
    out.fixed(tail(payload, tag_at)?);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x16` refuse (H.3): the cleartext, at least a tag after it.
pub(crate) fn refuse(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(c) = Refuse::decode(payload) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u32(c.protocol_id());
    out.fixed(c.client_random());
    out.u8(c.cookie().tag);
    out.fixed(&c.cookie().mac);
    out.fixed(c.server_random());
    // type, protocolId, client_random, cookie, server_random.
    out.bytes(tail(payload, 1 + 4 + 32 + 17 + 32)?)?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x17` refuse_plaintext (H.3): a known reason with its fields and nothing after them, or
/// an unknown reason, whose tail is ignored.
pub(crate) fn refuse_plaintext(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(decoded) = decode_refuse_plaintext(payload) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    match decoded {
        DecodedRefuse::Known(reason) => {
            let mut again = [0u8; MAX_REFUSE_PLAINTEXT];
            let n = encode_refuse_plaintext(&reason, &mut again)
                .map_err(|_| HarnessError::RoundTrip)?;
            round_trip(
                again.get(..n).ok_or(HarnessError::RoundTrip)?,
                payload,
                payload.len(),
            )?;
            out.u32(reason.code());
            out.bool(true);
            match reason {
                RefuseReason::RejoinBackoff { retry_after_ms } => {
                    out.u8(1);
                    out.u32(retry_after_ms);
                }
                _ => out.u8(0),
            }
        }
        DecodedRefuse::Unknown { code } => {
            out.u32(code);
            out.bool(false);
            out.u8(0);
        }
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x1A` addr_set (H.2): the whole `addrSet`, nothing after it.
pub(crate) fn addr_set(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(set) = AddrSet::decode(payload) else {
        return Ok(Decided::Reject);
    };
    let (again, n) = set.encoded().map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        again.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        payload.len(),
    )?;
    let mut out = OutputWriter::new();
    write_addr_set(&mut out, &set)?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// The v2 protocolId the `0x1B` decoder implements (C8v2: `0x4d500002`).
const PROTOCOL_ID_V2: u32 = 0x4d50_0002;

/// An address set's fields: [family u8, address raw, port u16].
fn write_addr_set(out: &mut OutputWriter, set: &AddrSet) -> Result<(), HarnessError> {
    let count = usize::from(set.v4().is_some()) + usize::from(set.v6().is_some());
    out.count(count)?;
    if let Some(ip) = set.v4() {
        out.u8(4);
        out.fixed(&ip);
        out.u16(set.port());
    }
    if let Some(ip) = set.v6() {
        out.u8(6);
        out.fixed(&ip);
        out.u16(set.port());
    }
    Ok(())
}

/// `0x1B` client_token_v2 (P.12): `protocolId` first, then the count, the entries, the
/// pairwise rules and trailing bytes; which refusal a token with several faults reports is
/// not normative (M2-E5), so only the verdict is compared.
pub(crate) fn client_token_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(mut token) = ClientTokenV2::decode(payload, PROTOCOL_ID_V2) else {
        return Ok(Decided::Reject);
    };
    let mut again = vec![0u8; payload.len()];
    let n = token
        .encode(&mut again)
        .map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        again.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        payload.len(),
    )?;
    let mut out = OutputWriter::new();
    out.u32(token.protocol_id());
    out.u32(token.expires_at());
    out.count(token.remaining())?;
    while let Some(e) = token.take_next() {
        write_addr_set(&mut out, e.addr_set())?;
        out.u8(e.suite().to_byte());
        out.u32(e.key_id());
        out.fixed(e.nonce());
        out.fixed(e.sealed_token());
        out.fixed(e.k_tok().as_bytes());
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x1C` short_header (P.3, P.2's floor by profile): byte 0, the CID and `counterLow` as
/// they are; the state gate judges byte 0.
pub(crate) fn short_header(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let profile = match p.enum_u8(2) {
        Ok(0) => Profile::Sealed,
        Ok(_) => Profile::TransportSecured,
        Err(e) => return Ok(e.into()),
    };
    let Ok(h) = read_short_header(p.rest(), profile) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u8(h.byte0());
    out.fixed(h.cid().as_bytes());
    out.u16(h.counter_low());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x1D` counter_reconstruct (P.10): H is a committed counter, so below 2⁵³; a result at
/// or above 2⁵³ is the refusal that becomes IGNORE (`counter`).
pub(crate) fn counter_reconstruct(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let (Ok(highest), Ok(low)) = (p.u64_below_2p53(), p.u16()) else {
        return Ok(Decided::Reject);
    };
    if !p.is_empty() {
        return Ok(Decided::Reject);
    }
    // Below 2^53 by the parse, so a Counter holds it; a refusal would be a harness bug.
    let highest = Counter::new(highest).map_err(|_| HarnessError::Engine)?;
    let Ok(c) = reconstruct(low, highest) else {
        return Ok(Decided::Reject);
    };
    if c.low() != low {
        return Err(HarnessError::RoundTrip);
    }
    let mut out = OutputWriter::new();
    out.u64(c.get());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x1E` reliable_packet_v2 (P.5; P.7 steps 11 and 12): the parse of one authenticated
/// plaintext. A FATAL is an answer here, with its cause (P.11), not a refusal: the cause is
/// normative, so both sides compare it.
pub(crate) fn reliable_packet_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let (Ok(receiver), Ok(profile), Ok(datagram_len)) = (p.enum_u8(2), p.enum_u8(2), p.u16())
    else {
        return Ok(Decided::Reject);
    };
    let ctx = ParseCtx {
        datagram_len: usize::from(datagram_len),
        receiver: if receiver == 0 {
            Role::Server
        } else {
            Role::Client
        },
        profile: if profile == 0 {
            Profile::Sealed
        } else {
            Profile::TransportSecured
        },
    };
    let mut messages = Vec::new();
    let parsed = parse_reliable_v2(p.rest(), ctx, &mut |m| messages.push(m));
    let mut out = OutputWriter::new();
    let s = match parsed {
        Ok(s) => s,
        Err(cause) => {
            out.u8(1);
            out.u8(u8::try_from(cause.code()).map_err(|_| HarnessError::Encode)?);
            return Ok(Decided::Accept(Accepted::decoder(out.finish())));
        }
    };
    out.u8(0);
    out.u16(s.ack);
    out.u32(s.ack_bits);
    out.count(messages.len())?;
    for m in &messages {
        match *m {
            BodyMessage::Unreliable(b) => {
                out.u8(0);
                out.bytes(b)?;
            }
            BodyMessage::Fragment {
                id,
                chunk,
                is_final,
            } => {
                out.u8(if is_final { 2 } else { 1 });
                out.u32(id);
                out.bytes(chunk)?;
            }
            BodyMessage::Ping => out.u8(4),
            BodyMessage::PathChallenge(d) => {
                out.u8(5);
                out.fixed(&d);
            }
            BodyMessage::PathResponse(d) => {
                out.u8(6);
                out.fixed(&d);
            }
        }
    }
    match s.ecn {
        Some([a, b, c]) => {
            out.u8(1);
            out.u32(a);
            out.u32(b);
            out.u32(c);
        }
        None => out.u8(0),
    }
    match s.ack_delay {
        Some(d) => {
            out.u8(1);
            out.u32(u32::from(d));
        }
        None => out.u8(0),
    }
    out.u32(s.extensions_skipped);
    out.bool(s.ack_eliciting);
    out.bool(s.carries_data);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x1F` disconnect (P.11), as `receiver` reads it; it never refuses, since the packet
/// authenticated. Output: `class u8`, then
/// - 0, a known reason with valid fields: `code u32`, `field opt u32` (present for 2's
///   cause, 6's `which`, 8's `retryAfterMs` and 14's code);
/// - 1, a known reason with an unknown sub-code, a generic close of it: `code u32`;
/// - 2, an unknown reason, a generic close: `code u32`;
/// - 3, `close_malformed`: `code opt u32` (absent when no reason could be read).
pub(crate) fn disconnect(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    // The sender is the other role.
    let sender = match p.enum_u8(2) {
        Ok(0) => Role::Client,
        Ok(_) => Role::Server,
        Err(e) => return Ok(e.into()),
    };
    let plaintext = p.rest();
    let mut out = OutputWriter::new();
    match decode_disconnect(plaintext, sender) {
        DecodedClose::Reason(reason) => {
            let mut again = [0u8; MAX_DISCONNECT_PLAINTEXT];
            let n = encode_disconnect(&reason, &mut again).map_err(|_| HarnessError::RoundTrip)?;
            round_trip(
                again.get(..n).ok_or(HarnessError::RoundTrip)?,
                plaintext,
                plaintext.len(),
            )?;
            out.u8(0);
            out.u32(reason.code());
            let field = match reason {
                CloseReason::ProtocolViolation(cause) => Some(cause.code()),
                CloseReason::Exhausted(which) => Some(which.code()),
                CloseReason::TooSlow { retry_after_ms } => Some(retry_after_ms),
                CloseReason::Application(code) => Some(code),
                _ => None,
            };
            match field {
                Some(v) => {
                    out.u8(1);
                    out.u32(v);
                }
                None => out.u8(0),
            }
        }
        DecodedClose::GenericViolation { .. } => {
            out.u8(1);
            out.u32(2);
        }
        DecodedClose::GenericExhausted { .. } => {
            out.u8(1);
            out.u32(6);
        }
        DecodedClose::Unknown { code } => {
            out.u8(2);
            out.u32(code);
        }
        DecodedClose::Malformed { code } => {
            out.u8(3);
            match code {
                Some(c) => {
                    out.u8(1);
                    out.u32(c);
                }
                None => out.u8(0),
            }
        }
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}
