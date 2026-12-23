//! The seed corpus (CONTRACTS.md C9 › Liveness): hand-built inputs that reach every verdict
//! class and every per-event code each target can produce, plus, per target, one input for
//! each canary (a last byte of `0xA5`, and an accepted input whose last byte is `0x5A` and
//! whose output has a byte the output canary acts on). The `seed_corpus` binary writes them
//! under `fuzz/corpus/<target>/seed-<name>`; the corpus test checks they are all there.

use core::fmt;

use netcore_proto::base::ErrorCode;
use netcore_proto::token::{TokenFields, seal_token_fields};
use netcore_proto::wire::{ConnectRequest, Key, SEALED_TOKEN_MAX};

use crate::canary::{OUTPUT_BYTE, VERDICT_BYTE};
use crate::codec::OutputWriter;
use crate::engine::{
    Choice, ConnEvent, ConnTrace, InitState, KeyDir, PINNED_TOKEN_KEY, PROTOCOL_ID, ReceiverEvent,
    ReceiverTrace, ReplayOp, SERVER_ENTROPY_PER_TOKEN, TraceToken,
};
use crate::target::Target;
use crate::traces;

/// A seed that could not be built: a builder's own bug.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedError(&'static str);

impl ErrorCode for SeedError {
    fn code(&self) -> u16 {
        0x2170
    }
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a seed could not be built: {}", self.0)
    }
}

impl std::error::Error for SeedError {}

type R<T> = Result<T, SeedError>;

/// One seed input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    /// Its target.
    pub target: Target,
    /// Its name, unique within the target (the file is `seed-<name>`).
    pub name: String,
    /// The payload.
    pub data: Vec<u8>,
}

fn seed(target: Target, name: &str, data: Vec<u8>) -> Seed {
    Seed {
        target,
        name: name.to_owned(),
        data,
    }
}

/// `data` with `byte` appended: a trailing byte that a prefix decoder leaves unread.
fn with_last(mut data: Vec<u8>, byte: u8) -> Vec<u8> {
    data.push(byte);
    data
}

/// A varint, for building payloads.
fn var_u(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let [low, ..] = (v & 0x7F).to_le_bytes();
        v >>= 7;
        if v == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

fn len_u32(n: usize) -> R<u32> {
    u32::try_from(n).map_err(|_| SeedError("a length over u32"))
}

fn var_bytes(b: &[u8]) -> R<Vec<u8>> {
    let mut out = var_u(len_u32(b.len())?);
    out.extend_from_slice(b);
    Ok(out)
}

/// A token plaintext (PROTOCOL §Connect token) with these addresses.
fn token_plaintext(client_id: u32, addresses: &[&[u8]], user_data: &[u8]) -> R<Vec<u8>> {
    let mut out = client_id.to_le_bytes().to_vec();
    out.extend(var_u(len_u32(addresses.len())?));
    for a in addresses {
        out.extend(var_bytes(a)?);
    }
    out.extend_from_slice(&[0x11; 32]);
    out.extend_from_slice(&[0x22; 32]);
    out.extend(var_bytes(user_data)?);
    Ok(out)
}

/// A token sealed under the pinned key, as `0x0E`'s harness seals one.
fn sealed_token(nonce: &[u8; 12], expires_at: u32, client_id: u32, address: &[u8]) -> R<Vec<u8>> {
    let pinned = Key::from_bytes(PINNED_TOKEN_KEY);
    let c2s = Key::from_bytes([0x11; 32]);
    let s2c = Key::from_bytes([0x22; 32]);
    let mut out = vec![0u8; SEALED_TOKEN_MAX];
    let n = seal_token_fields(
        &pinned,
        nonce,
        PROTOCOL_ID,
        expires_at,
        &TokenFields {
            client_id,
            address,
            c2s_key: &c2s,
            s2c_key: &s2c,
            user_data: b"seed",
        },
        &mut out,
    )
    .map_err(|_| SeedError("seal_token_fields refused"))?;
    out.truncate(n);
    Ok(out)
}

/// A ConnectRequest datagram.
fn connect_request(nonce: [u8; 12], expires_at: u32, sealed: &[u8]) -> R<Vec<u8>> {
    let req = ConnectRequest::new(PROTOCOL_ID, expires_at, nonce, sealed)
        .map_err(|_| SeedError("ConnectRequest::new refused"))?;
    let mut out = vec![0u8; req.encoded_len()];
    let n = req
        .encode(&mut out)
        .map_err(|_| SeedError("ConnectRequest::encode refused"))?;
    out.truncate(n);
    Ok(out)
}

/// A Data plaintext: the reliability header, then raw message bytes.
fn data(seq: u16, ack: u16, ack_bits: u32, body: &[u8]) -> Vec<u8> {
    let mut out = seq.to_le_bytes().to_vec();
    out.extend_from_slice(&ack.to_le_bytes());
    out.extend_from_slice(&ack_bits.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// An unreliable message.
fn unreliable(b: &[u8]) -> R<Vec<u8>> {
    let mut out = vec![0u8];
    out.extend(var_bytes(b)?);
    Ok(out)
}

/// A reliable fragment.
fn fragment(id: u32, chunk: &[u8], is_final: bool) -> R<Vec<u8>> {
    let mut out = vec![if is_final { 2 } else { 1 }];
    out.extend(var_u(id));
    out.extend(var_bytes(chunk)?);
    Ok(out)
}

fn varint_seeds() -> Vec<Seed> {
    use Target::{Primitives, Rows, Runs, Vari, Varu};
    vec![
        // 0x01 varu
        seed(Varu, "one", vec![0x01]),
        seed(Varu, "max", vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        seed(Varu, "empty", vec![]),
        seed(Varu, "truncated", vec![0x80]),
        seed(Varu, "non-canonical", vec![0x80, 0x00]),
        seed(Varu, "out-of-range", vec![0xFF, 0xFF, 0xFF, 0xFF, 0x10]),
        seed(Varu, "canary-output", with_last(vec![0x2A], OUTPUT_BYTE)),
        seed(Varu, "canary-verdict", vec![VERDICT_BYTE]),
        // 0x02 vari
        seed(Vari, "minus-one", vec![0x01]),
        seed(Vari, "min", vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        seed(Vari, "truncated", vec![0xFF]),
        seed(Vari, "non-canonical", vec![0x81, 0x80, 0x00]),
        seed(Vari, "canary-output", with_last(vec![0x02], OUTPUT_BYTE)),
        seed(Vari, "canary-verdict", vec![0x80, VERDICT_BYTE]),
        // 0x03 primitives
        seed(Primitives, "u8", vec![0, 7]),
        seed(Primitives, "u16", vec![1, 1, 2]),
        seed(Primitives, "u32", vec![2, 1, 2, 3, 4]),
        seed(Primitives, "u64", vec![3, 1, 2, 3, 4, 5, 6, 7, 8]),
        seed(Primitives, "i32", vec![4, 0xFF, 0xFF, 0xFF, 0xFF]),
        seed(Primitives, "bool", vec![5, 1]),
        seed(Primitives, "bool-2", vec![5, 2]),
        seed(
            Primitives,
            "var-bytes",
            vec![6, 4, 0, 0, 0, 3, b'a', b'b', b'c'],
        ),
        seed(
            Primitives,
            "var-bytes-over-max",
            vec![6, 2, 0, 0, 0, 3, b'a', b'b', b'c'],
        ),
        seed(Primitives, "tick-minus-one", vec![7, 0]),
        seed(
            Primitives,
            "tick-max",
            vec![7, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
        ),
        seed(Primitives, "unknown-kind", vec![8, 0]),
        seed(Primitives, "u64-truncated", vec![3, 1, 2]),
        seed(
            Primitives,
            "canary-output",
            with_last(vec![0, 9], OUTPUT_BYTE),
        ),
        seed(Primitives, "canary-verdict", vec![2, VERDICT_BYTE]),
        // 0x04 runs: count u32, then the mask and items
        seed(Runs, "empty", vec![0, 0, 0, 0, 0]),
        seed(Runs, "three", vec![3, 0, 0, 0, 0b101, 2, 6]),
        seed(Runs, "bit-above-count", vec![2, 0, 0, 0, 0b101, 2, 6]),
        seed(Runs, "empty-with-mask", vec![0, 0, 0, 0, 1]),
        seed(Runs, "no-bit-0", vec![2, 0, 0, 0, 0b10, 2]),
        seed(Runs, "count-33", vec![33, 0, 0, 0, 1, 2]),
        seed(
            Runs,
            "canary-output",
            with_last(vec![1, 0, 0, 0, 1, 4], OUTPUT_BYTE),
        ),
        seed(Runs, "canary-verdict", vec![1, 0, 0, 0, 1, VERDICT_BYTE]),
        // 0x05 rows: count u32, prev opt [i32], then the mask and items
        seed(Rows, "first-full", vec![2, 0, 0, 0, 0, 0b11, 2, 4]),
        seed(
            Rows,
            "against-prev",
            vec![2, 0, 0, 0, 1, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0b10, 8],
        ),
        seed(
            Rows,
            "unchanged-bit-set",
            vec![1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0b1, 2],
        ),
        seed(Rows, "first-not-full", vec![2, 0, 0, 0, 0, 0b01, 2]),
        seed(
            Rows,
            "prev-length",
            vec![2, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0b01, 2],
        ),
        seed(
            Rows,
            "canary-output",
            with_last(vec![1, 0, 0, 0, 0, 0b1, 2], OUTPUT_BYTE),
        ),
        seed(Rows, "canary-verdict", vec![1, 0, 0, 0, 0, VERDICT_BYTE]),
    ]
}

fn packet_seeds() -> R<Vec<Seed>> {
    use Target::{ConnectRequest as Cr, ReliablePacketDecode as Rp, SealedHeader as Sh};
    let mut s = Vec::new();
    // 0x06 sealed_header
    let mut header = vec![3u8];
    header.extend_from_slice(&5u64.to_le_bytes());
    header.extend_from_slice(&[0x33; 16]);
    let mut reserved = header.clone();
    reserved.insert(0, 200);
    reserved.remove(1);
    let mut big = vec![1u8];
    big.extend_from_slice(&(1u64 << 53).to_le_bytes());
    big.extend_from_slice(&[0; 16]);
    s.extend([
        seed(Sh, "data-25", header.clone()),
        seed(Sh, "reserved-type", reserved),
        seed(Sh, "short", vec![3; 24]),
        seed(Sh, "long", vec![3; 1201]),
        seed(Sh, "counter-2p53", big),
        seed(Sh, "canary-output", with_last(header, OUTPUT_BYTE)),
        seed(Sh, "canary-verdict", with_last(vec![3; 30], VERDICT_BYTE)),
    ]);
    // 0x07 connect_request
    let nonce = [7u8; 12];
    let sealed = sealed_token(&nonce, 1_700_000_030, 9, b"pub:1")?;
    let cr = connect_request(nonce, 1_700_000_030, &sealed)?;
    let mut type_1 = cr.clone();
    type_1.insert(0, 1);
    type_1.remove(1);
    let mut token_87 = vec![0u8];
    token_87.extend_from_slice(&PROTOCOL_ID.to_le_bytes());
    token_87.extend_from_slice(&1u32.to_le_bytes());
    token_87.extend_from_slice(&nonce);
    token_87.extend(var_bytes(&[0; 87])?);
    let mut ends_5a = vec![0x01u8];
    ends_5a.extend_from_slice(&[OUTPUT_BYTE; 99]);
    s.extend([
        seed(Cr, "valid", cr.clone()),
        seed(Cr, "type-1", type_1),
        seed(Cr, "trailing", with_last(cr.clone(), 0)),
        seed(Cr, "token-87", token_87),
        seed(Cr, "canary-output", connect_request(nonce, 1, &ends_5a)?),
        seed(Cr, "canary-verdict", with_last(cr, VERDICT_BYTE)),
    ]);
    // 0x0B reliable_packet_decode
    let mut body = unreliable(b"hello")?;
    body.extend(fragment(0, b"frag", false)?);
    body.extend(fragment(1, b"", true)?);
    s.extend([
        seed(Rp, "mixed", data(1, 0, 0, &body)),
        seed(Rp, "header-only", data(9, 3, 7, &[])),
        seed(Rp, "short-header", vec![0; 7]),
        seed(Rp, "unknown-kind", data(1, 0, 0, &[3, 0])),
        seed(
            Rp,
            "empty-non-final",
            data(1, 0, 0, &fragment(0, b"", false)?),
        ),
        seed(Rp, "body-1168", data(1, 0, 0, &[0; 1168])),
        seed(Rp, "truncated-message", data(1, 0, 0, &[0, 5, 1])),
        seed(
            Rp,
            "canary-output",
            data(1, 0, 0, &unreliable(&[1, OUTPUT_BYTE])?),
        ),
        seed(
            Rp,
            "canary-verdict",
            data(1, 0, 0, &unreliable(&[VERDICT_BYTE])?),
        ),
    ]);
    Ok(s)
}

/// A client token (PROTOCOL §Connect token) for the pinned protocolId.
fn client_token(sealed: &[u8], address: &[u8], s2c: [u8; 32]) -> R<Vec<u8>> {
    let mut out = PROTOCOL_ID.to_le_bytes().to_vec();
    out.extend_from_slice(&9u32.to_le_bytes());
    out.extend_from_slice(&1_700_000_030u32.to_le_bytes());
    out.extend_from_slice(&[7u8; 12]);
    out.extend(var_bytes(sealed)?);
    out.extend(var_u(1));
    out.extend(var_bytes(address)?);
    out.extend_from_slice(&[0x11; 32]);
    out.extend_from_slice(&s2c);
    Ok(out)
}

/// A `0x09` payload: nonce, protocolId, expiresAt, expected_address `bytes`, sealed `rest`.
fn token_open_payload(
    nonce: &[u8; 12],
    expires_at: u32,
    expected: &[u8],
    sealed: &[u8],
) -> R<Vec<u8>> {
    let mut out = OutputWriter::new();
    out.fixed(nonce);
    out.u32(PROTOCOL_ID);
    out.u32(expires_at);
    out.bytes(expected)
        .map_err(|_| SeedError("an expected address over u32"))?;
    out.fixed(sealed);
    Ok(out.finish())
}

fn token_seeds() -> R<Vec<Seed>> {
    use Target::{ClientToken as Ct, TokenOpenRandom as Tor, TokenPlaintext as Tp};
    let good = token_plaintext(5, &[b"pub:1"], b"ud")?;
    let mut s = vec![
        // 0x08 token_plaintext
        seed(Tp, "valid", good.clone()),
        seed(Tp, "n-0", token_plaintext(5, &[], b"")?),
        seed(Tp, "n-2", token_plaintext(5, &[b"a", b"b"], b"")?),
        seed(Tp, "empty-address", token_plaintext(5, &[b""], b"")?),
        seed(Tp, "address-257", token_plaintext(5, &[&[1; 257]], b"")?),
        seed(
            Tp,
            "bom-address",
            token_plaintext(5, &[&[0xEF, 0xBB, 0xBF, b'a']], b"")?,
        ),
        seed(
            Tp,
            "invalid-utf8-address",
            token_plaintext(5, &[&[0xC3, 0x28]], b"")?,
        ),
        seed(Tp, "trailing", with_last(good, 0)),
        seed(
            Tp,
            "canary-output",
            token_plaintext(5, &[b"pub:1"], &[OUTPUT_BYTE])?,
        ),
        seed(
            Tp,
            "canary-verdict",
            token_plaintext(5, &[b"pub:1"], &[VERDICT_BYTE])?,
        ),
    ];
    // 0x09 token_open_random, under the pinned key
    let nonce = [9u8; 12];
    let sealed = sealed_token(&nonce, 1_700_000_030, 4, b"pub:1")?;
    s.extend([
        seed(
            Tor,
            "valid",
            token_open_payload(&nonce, 1_700_000_030, b"pub:1", &sealed)?,
        ),
        seed(
            Tor,
            "wrong-address",
            token_open_payload(&nonce, 1_700_000_030, b"pub:2", &sealed)?,
        ),
        seed(
            Tor,
            "wrong-expiry",
            token_open_payload(&nonce, 1_700_000_031, b"pub:1", &sealed)?,
        ),
        seed(
            Tor,
            "sealed-87",
            token_open_payload(&nonce, 1, b"pub:1", &[0; 87])?,
        ),
        seed(
            Tor,
            "canary-verdict",
            token_open_payload(&nonce, 1, b"pub:1", &with_last(vec![0; 99], VERDICT_BYTE))?,
        ),
    ]);
    s.push(token_open_output_canary()?);
    // 0x0A client_token
    let client = client_token(&sealed, b"pub:1", [0x22; 32])?;
    let mut other_protocol = client.clone();
    other_protocol.insert(0, 0x02);
    other_protocol.remove(1);
    let mut s2c_5a = [0x22; 32];
    s2c_5a[31] = OUTPUT_BYTE;
    s.extend([
        seed(Ct, "valid", client.clone()),
        seed(Ct, "other-protocol", other_protocol),
        seed(Ct, "trailing", with_last(client.clone(), 0)),
        seed(
            Ct,
            "canary-output",
            client_token(&sealed, b"pub:1", s2c_5a)?,
        ),
        seed(Ct, "canary-verdict", with_last(client, VERDICT_BYTE)),
    ]);
    Ok(s)
}

/// An accepted `0x09` input whose tag ends in 0x5A: the nonce space is searched in a fixed
/// order (each nonce has a 1/256 chance).
fn token_open_output_canary() -> R<Seed> {
    for i in 0..=u16::MAX {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&i.to_le_bytes());
        let sealed = sealed_token(&n, 1_700_000_030, 4, b"pub:1")?;
        if sealed.last() == Some(&OUTPUT_BYTE) {
            return Ok(seed(
                Target::TokenOpenRandom,
                "canary-output",
                token_open_payload(&n, 1_700_000_030, b"pub:1", &sealed)?,
            ));
        }
    }
    Err(SeedError("no nonce gives a tag ending in 0x5A"))
}

fn replay_seeds() -> Vec<Seed> {
    let t = Target::ReplayOps;
    let enc = traces::encode_replay_ops;
    vec![
        seed(t, "empty", vec![]),
        seed(
            t,
            "commit-check",
            enc(&[
                ReplayOp::Commit(5),
                ReplayOp::Check(5),
                ReplayOp::Check(6),
                ReplayOp::Commit(1005),
                ReplayOp::Check(749),
                ReplayOp::Check(750),
            ]),
        ),
        seed(
            t,
            "limit",
            enc(&[
                ReplayOp::Check((1 << 53) - 1),
                ReplayOp::Commit(1 << 53),
                ReplayOp::Commit(u64::MAX),
            ]),
        ),
        seed(
            t,
            "refused-commit",
            enc(&[
                ReplayOp::Check(9),
                ReplayOp::Check(9),
                ReplayOp::Commit(9),
                ReplayOp::Commit(9),
            ]),
        ),
        seed(t, "unknown-op", vec![2, 0, 0, 0, 0, 0, 0, 0, 0]),
        seed(t, "truncated", vec![0, 1, 2]),
        // The last byte is the counter's top byte: 0x5A… is ≥ 2⁵³, so false.
        seed(
            t,
            "canary-output",
            enc(&[ReplayOp::Commit(3), ReplayOp::Check(0x5A00_0000_0000_0000)]),
        ),
        seed(
            t,
            "canary-verdict",
            enc(&[ReplayOp::Check(0xA500_0000_0000_0000)]),
        ),
    ]
}

fn receiver_seeds() -> R<Vec<Seed>> {
    let t = Target::ReliableReceiverTrace;
    let enc = |init: Option<InitState>, events: Vec<ReceiverEvent>| {
        traces::encode_receiver_trace(&ReceiverTrace {
            max_message: 16 * 1024,
            init,
            events,
        })
        .map_err(|_| SeedError("a plaintext over u32"))
    };
    let rx = |p: Vec<u8>| ReceiverEvent::Rx { plaintext: p };
    let msg = data(1, 0, 0, &unreliable(b"u")?);
    let mut reliable = fragment(0, b"ab", false)?;
    reliable.extend(fragment(1, b"c", true)?);
    let init = InitState {
        n: 40,
        acked: 30,
        has_remote: true,
        remote_seq: 100,
        bits: 0xFFFF_FFFF,
        next_expected: 7,
    };
    Ok(vec![
        seed(
            t,
            "accept-duplicate",
            enc(None, vec![rx(msg.clone()), rx(msg)])?,
        ),
        seed(
            t,
            "tx-then-ack",
            enc(
                None,
                vec![
                    ReceiverEvent::Tx { count: 3 },
                    rx(data(1, 3, 0b11, &reliable)),
                ],
            )?,
        ),
        seed(
            t,
            "s2-limit",
            enc(
                None,
                vec![
                    ReceiverEvent::Tx { count: 32767 },
                    ReceiverEvent::Tx { count: 1 },
                ],
            )?,
        ),
        seed(
            t,
            "ack-never-sent",
            enc(None, vec![rx(data(1, 1, 0, &[]))])?,
        ),
        seed(
            t,
            "from-initial-state",
            enc(
                Some(init),
                vec![rx(data(101, 35, 0, &fragment(7, b"x", true)?))],
            )?,
        ),
        seed(
            t,
            "invalid-initial-state",
            enc(
                Some(InitState {
                    has_remote: false,
                    ..init
                }),
                vec![],
            )?,
        ),
        seed(t, "tx-0", enc(None, vec![ReceiverEvent::Tx { count: 0 }])?),
        seed(t, "unknown-tag", vec![0, 0, 1, 0, 0, 2]),
        seed(
            t,
            "canary-output",
            enc(None, vec![rx(data(1, 0, 0, &unreliable(&[OUTPUT_BYTE])?))])?,
        ),
        seed(
            t,
            "canary-verdict",
            enc(None, vec![rx(data(1, 0, 0, &unreliable(&[VERDICT_BYTE])?))])?,
        ),
    ])
}

const CONN_EXPIRES_AT: u32 = 1_700_000_030;
/// A token time 10 s before the seeds' tokens expire.
const CONN_UNIX: u64 = 1_700_000_020_000;

/// A header token of the connection-trace seeds.
fn trace_token(client_id: u32, nonce: u8, entropy: u8) -> TraceToken {
    TraceToken {
        client_id,
        expires_at: CONN_EXPIRES_AT,
        nonce: [nonce; 12],
        address: b"pub:1".to_vec(),
        c2s_key: [0x11; 32],
        s2c_key: [0x22; 32],
        user_data: b"ud".to_vec(),
        client_entropy: [entropy; 8],
    }
}

fn server_event(source: u8, choice: Choice) -> ConnEvent {
    ConnEvent {
        target: 0,
        source,
        unix: Some(CONN_UNIX),
        choice,
    }
}

fn client_event(target: u8, choice: Choice) -> ConnEvent {
    ConnEvent {
        target,
        source: 0,
        unix: None,
        choice,
    }
}

fn conn_trace(tokens: Vec<TraceToken>, events: Vec<ConnEvent>) -> ConnTrace {
    // At most 4 tokens: 96 bytes, each its own low index byte.
    let server_entropy = (0..SERVER_ENTROPY_PER_TOKEN * tokens.len())
        .map(|i| i.to_le_bytes()[0])
        .collect();
    ConnTrace {
        max_ttl: 30_000,
        public_address: b"pub:1".to_vec(),
        max_c2s: 16 * 1024,
        tokens,
        server_entropy,
        events,
    }
}

fn conn_seeds() -> R<Vec<Seed>> {
    let t = Target::ConnTrace;
    let enc = |tr: &ConnTrace| {
        traces::encode_conn_trace(tr).map_err(|_| SeedError("a byte string over u32"))
    };
    let seal_data = |counter: u64, plaintext: Vec<u8>| Choice::Seal {
        ty: 3,
        counter,
        token: 0,
        key: KeyDir::C2s,
        plaintext,
    };
    let handshake = vec![
        // Nothing from the server yet: no datagram (6).
        client_event(1, Choice::Deliver),
        // ConnectRequest, Challenge, ChallengeResponse: each ACCEPT (4).
        server_event(1, Choice::Deliver),
        client_event(1, Choice::Deliver),
        server_event(1, Choice::Deliver),
    ];
    let other_token = sealed_token(&[0xEE; 12], CONN_EXPIRES_AT, 77, b"pub:1")?;
    let mut full = handshake.clone();
    full.extend([
        // Data at fresh counters: ACCEPT (4), then the same seq again: IGNORE-AFTER-AUTH (3).
        server_event(
            1,
            seal_data((1 << 52) + 10, data(1, 0, 0, &unreliable(b"hi")?)),
        ),
        server_event(
            1,
            seal_data((1 << 52) + 11, data(1, 0, 0, &unreliable(b"hi")?)),
        ),
        // The Challenge again, at the connected client: the state gate IGNOREs it (2).
        client_event(1, Choice::Replay { index: 0 }),
        // A token the header does not hold: the server's draw is refused (7).
        server_event(
            2,
            Choice::Raw {
                bytes: connect_request([0xEE; 12], CONN_EXPIRES_AT, &other_token)?,
            },
        ),
        // An ack of a packet never sent, at n = 0: FATAL (5).
        server_event(1, seal_data((1 << 52) + 12, data(2, 1, 0, &[]))),
        // A Disconnect under the token's key at the closed address: IGNORE.
        server_event(1, Choice::Disconnect { token: 0 }),
        // A corrupted ConnectRequest: IGNORE.
        server_event(
            3,
            Choice::Corrupt {
                index: 0,
                offset: 30,
                xor: 0x40,
            },
        ),
    ]);
    let wrong_challenge = vec![
        server_event(1, Choice::Deliver),
        // An authentic Challenge of the wrong length at the requesting client: FATAL (5).
        client_event(
            1,
            Choice::Seal {
                ty: 1,
                counter: 3,
                token: 0,
                key: KeyDir::S2c,
                plaintext: vec![0; 7],
            },
        ),
        client_event(1, Choice::Disconnect { token: 0 }),
    ];
    let multi = vec![
        server_event(1, Choice::Replay { index: 0 }),
        // The second token's ConnectRequest from the address holding the first's handshake
        // state: no displacement, IGNORE.
        server_event(1, Choice::Replay { index: 1 }),
        server_event(2, Choice::Replay { index: 1 }),
        client_event(1, Choice::Replay { index: 0 }),
        client_event(2, Choice::Replay { index: 1 }),
        server_event(1, Choice::Deliver),
    ];
    let mut canary_output = handshake.clone();
    canary_output.push(server_event(
        2,
        Choice::Raw {
            bytes: vec![1, 2, OUTPUT_BYTE],
        },
    ));
    let mut canary_verdict = handshake;
    canary_verdict.push(server_event(
        3,
        Choice::Raw {
            bytes: vec![VERDICT_BYTE],
        },
    ));
    let one = || vec![trace_token(7, 1, 3)];
    let mut bad_source = conn_trace(one(), vec![]);
    bad_source.events.push(ConnEvent {
        target: 0,
        source: 4,
        unix: Some(CONN_UNIX),
        choice: Choice::Deliver,
    });
    let mut long_address = conn_trace(one(), vec![]);
    long_address.public_address = vec![1; 257];
    Ok(vec![
        seed(t, "full", enc(&conn_trace(one(), full))?),
        seed(
            t,
            "wrong-length-challenge",
            enc(&conn_trace(one(), wrong_challenge))?,
        ),
        seed(
            t,
            "two-tokens",
            enc(&conn_trace(
                vec![trace_token(7, 1, 3), trace_token(8, 2, 4)],
                multi,
            ))?,
        ),
        seed(t, "no-events", enc(&conn_trace(one(), vec![]))?),
        seed(t, "source-4", enc(&bad_source)?),
        seed(t, "public-address-257", enc(&long_address)?),
        seed(t, "truncated", vec![0x30, 0x75, 0, 0, 5, 0]),
        seed(t, "canary-output", enc(&conn_trace(one(), canary_output))?),
        seed(
            t,
            "canary-verdict",
            enc(&conn_trace(one(), canary_verdict))?,
        ),
    ])
}

// ------------------------------------------------------------------------------------
// C9v2 decoder targets (M2-WP21)

const SEED_CID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// A `counter_reconstruct` payload: highest u64, low u16.
fn rc(highest: u64, low: u16) -> Vec<u8> {
    let mut v = highest.to_le_bytes().to_vec();
    v.extend_from_slice(&low.to_le_bytes());
    v
}

/// A short-header payload: the profile, then byte 0, the CID, `counterLow` and `tail`.
fn short(profile: u8, byte0: u8, low: [u8; 2], tail: &[u8]) -> Vec<u8> {
    let mut v = vec![profile, byte0];
    v.extend_from_slice(&SEED_CID);
    v.extend_from_slice(&low);
    v.extend_from_slice(tail);
    v
}

/// A `client_token_v2` entry over a one-address set (192.0.2.`last`:7777).
fn ct2_entry(last: u8, suite: u8, key: u8) -> Vec<u8> {
    let mut v = vec![1, 4, 192, 0, 2, last, 0x61, 0x1E, suite];
    v.extend_from_slice(&9_u32.to_le_bytes());
    v.extend_from_slice(&[0x0C; 12]);
    v.extend_from_slice(&[0x5E; 512]);
    v.extend_from_slice(&[key; 32]);
    v
}

/// A client token: protocolId, expiresAt, the count byte and the entries.
fn ct2(protocol_id: u32, n: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v = protocol_id.to_le_bytes().to_vec();
    v.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
    v.push(n);
    for e in entries {
        v.extend_from_slice(e);
    }
    v
}

fn v2_seeds() -> Vec<Seed> {
    use Target::{
        AddrSet as As, ClientTokenV2 as Ct2, CounterReconstruct as Rc, Disconnect as Dc,
        RefusePlaintext as Rf, ShortHeader as Sh,
    };
    const PID2: u32 = 0x4d50_0002;
    let v4: [u8; 7] = [4, 192, 0, 2, 1, 0x61, 0x1E];
    let mut v6 = vec![6, 0x20, 0x01, 0x0D, 0xB8];
    v6.extend_from_slice(&[0; 11]);
    v6.extend_from_slice(&[1, 0x61, 0x1E]);
    let set = |parts: &[&[u8]]| {
        let mut v = vec![u8::try_from(parts.len()).unwrap_or(u8::MAX)];
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    };
    let half = 0x8000_u64;
    vec![
        // 0x17 refuse_plaintext (H.3)
        seed(Rf, "session-full", vec![0x04]),
        seed(Rf, "rejoin-backoff", vec![0x03, 0xAC, 0x02]),
        seed(Rf, "unknown-tail", vec![0x06, 0xFF, 0xFF]),
        seed(Rf, "empty", vec![]),
        seed(Rf, "no-retry", vec![0x03]),
        seed(Rf, "trailing", vec![0x00, 0x00]),
        seed(Rf, "non-canonical", vec![0x80, 0x00]),
        seed(Rf, "canary-output", vec![0x03, OUTPUT_BYTE]),
        seed(Rf, "canary-verdict", vec![0x07, VERDICT_BYTE]),
        // 0x1A addr_set (H.2)
        seed(As, "v4", set(&[&v4])),
        seed(As, "v4-v6", set(&[&v4, &v6])),
        seed(As, "v6", set(&[&v6])),
        seed(As, "count-0", vec![0]),
        seed(As, "descending", set(&[&v6, &v4])),
        seed(As, "port-0", set(&[&[4, 192, 0, 2, 1, 0, 0]])),
        seed(
            As,
            "family-7",
            set(&[&[
                7, 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0,
            ]]),
        ),
        seed(As, "trailing", with_last(set(&[&v4]), 0)),
        seed(
            As,
            "canary-output",
            set(&[&[4, 192, 0, 2, 1, 0x01, OUTPUT_BYTE]]),
        ),
        seed(
            As,
            "canary-verdict",
            set(&[&[4, 192, 0, 2, 1, 0x01, VERDICT_BYTE]]),
        ),
        // 0x1B client_token_v2 (P.12)
        seed(Ct2, "one", ct2(PID2, 1, &[ct2_entry(1, 2, 0x11)])),
        seed(
            Ct2,
            "two",
            ct2(PID2, 2, &[ct2_entry(1, 2, 0x11), ct2_entry(2, 1, 0x22)]),
        ),
        seed(
            Ct2,
            "v1-protocol",
            ct2(0x4d50_0001, 1, &[ct2_entry(1, 2, 0x11)]),
        ),
        seed(Ct2, "count-0", ct2(PID2, 0, &[])),
        seed(Ct2, "suite-3", ct2(PID2, 1, &[ct2_entry(1, 3, 0x11)])),
        seed(
            Ct2,
            "overlap",
            ct2(PID2, 2, &[ct2_entry(1, 2, 0x11), ct2_entry(1, 2, 0x22)]),
        ),
        seed(
            Ct2,
            "duplicate-key",
            ct2(PID2, 2, &[ct2_entry(1, 2, 0x11), ct2_entry(2, 2, 0x11)]),
        ),
        seed(
            Ct2,
            "trailing",
            with_last(ct2(PID2, 1, &[ct2_entry(1, 2, 0x11)]), 0),
        ),
        seed(
            Ct2,
            "canary-output",
            ct2(PID2, 1, &[ct2_entry(1, 2, OUTPUT_BYTE)]),
        ),
        seed(
            Ct2,
            "canary-verdict",
            ct2(PID2, 1, &[ct2_entry(1, 2, VERDICT_BYTE)]),
        ),
        // 0x1C short_header (P.3)
        seed(Sh, "sealed", short(0, 0x41, [0xEF, 0xBE], &[0xEE; 16])),
        seed(Sh, "transport", short(1, 0x42, [1, 0], &[])),
        seed(Sh, "byte0-raw", short(1, 0x07, [1, 0], &[])),
        seed(Sh, "sealed-short", short(0, 0x40, [1, 0], &[0xEE; 15])),
        seed(
            Sh,
            "transport-short",
            short(1, 0x40, [1, 0], &[])
                .get(..11)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        ),
        seed(Sh, "profile-2", short(2, 0x40, [1, 0], &[])),
        seed(Sh, "empty", vec![]),
        seed(
            Sh,
            "canary-output",
            short(1, 0x40, [0x01, OUTPUT_BYTE], &[]),
        ),
        seed(
            Sh,
            "canary-verdict",
            short(1, 0x40, [0x01, VERDICT_BYTE], &[]),
        ),
        // 0x1D counter_reconstruct (P.10)
        seed(Rc, "zero", rc(0, 1)),
        seed(Rc, "no-lower-alias", rc(0, 0xFFFF)),
        seed(Rc, "wrap-forward", rc(0x1_FFFE, 0)),
        seed(Rc, "wrap-back", rc(0x2_0005, 0xFFFE)),
        seed(Rc, "edge-half", rc(0x1_0000 + half, 0)),
        seed(Rc, "top", rc((1 << 53) - 2, 0xFFFF)),
        seed(Rc, "at-limit", rc((1 << 53) - 2, 0)),
        seed(Rc, "highest-2p53", rc(1 << 53, 0)),
        seed(Rc, "trailing", with_last(rc(1, 0), 0)),
        seed(
            Rc,
            "truncated",
            rc(1, 0).get(..9).map(<[u8]>::to_vec).unwrap_or_default(),
        ),
        seed(
            Rc,
            "canary-output",
            rc(0x2_0000, u16::from_le_bytes([0x01, OUTPUT_BYTE])),
        ),
        seed(
            Rc,
            "canary-verdict",
            rc(0x2_0000, u16::from_le_bytes([0x01, VERDICT_BYTE])),
        ),
        // 0x1F disconnect (P.11): receiver 0 server, 1 client
        seed(Dc, "closed", vec![0, 0x00]),
        seed(Dc, "violation", vec![0, 0x02, 0x0C]),
        seed(Dc, "exhausted", vec![0, 0x06, 0x04]),
        seed(Dc, "too-slow", vec![1, 0x08, 0xAC, 0x02]),
        seed(Dc, "application", vec![0, 0x0E, 0x05]),
        seed(Dc, "generic-cause", vec![0, 0x02, 0x0D]),
        seed(Dc, "generic-which", vec![0, 0x06, 0x05]),
        seed(Dc, "unknown-tail", vec![0, 0x14, 0xFF]),
        seed(Dc, "empty-plaintext", vec![0]),
        seed(Dc, "wrong-role", vec![0, 0x03]),
        seed(Dc, "client-only", vec![1, 0x0B]),
        seed(Dc, "trailing", vec![0, 0x00, 0x00]),
        seed(Dc, "non-canonical-field", vec![0, 0x02, 0x80, 0x00]),
        seed(Dc, "receiver-2", vec![2, 0x00]),
        seed(Dc, "empty", vec![]),
        seed(Dc, "canary-output", vec![0, OUTPUT_BYTE]),
        seed(Dc, "canary-verdict", vec![0, VERDICT_BYTE]),
    ]
}

/// A v2 ConnectRequest of exactly `hs` bytes (H.3), or of `hs` with `pad` as its last byte.
fn cr2(hs: usize, protocol_id: u32, cookie_tag: u8, cookie: u8, pad: u8) -> Vec<u8> {
    let mut v = vec![0x50];
    v.extend_from_slice(&protocol_id.to_le_bytes());
    v.extend_from_slice(&7_u32.to_le_bytes());
    v.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
    v.extend_from_slice(&[0x0C; 12]);
    v.extend_from_slice(&[0xC1; 32]);
    v.extend_from_slice(&[0xC5; 32]);
    v.push(cookie_tag);
    v.extend_from_slice(&[cookie; 16]);
    v.extend_from_slice(&[0x5E; 512]);
    v.resize(hs.saturating_sub(1), 0);
    v.push(pad);
    v
}

/// A cookie-bearing long header's common middle: client_random, cookieTag, cookie.
fn random_cookie(v: &mut Vec<u8>, tag: u8) {
    v.extend_from_slice(&[0xC1; 32]);
    v.push(tag);
    v.extend_from_slice(&[0xCC; 16]);
}

/// A v2 CookieReply (H.3).
fn cy(tag: u8) -> Vec<u8> {
    let mut v = vec![0x51];
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    random_cookie(&mut v, tag);
    v
}

/// A v2 Challenge's cleartext with a `blob`-byte blob, then `sealed` bytes.
fn ch(blob: usize, sealed: &[u8]) -> Vec<u8> {
    let mut v = vec![0x52];
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    random_cookie(&mut v, 1);
    v.extend_from_slice(&[0x5A; 32]);
    v.extend_from_slice(&[0x55; 32]);
    v.extend(var_u(u32::try_from(blob).unwrap_or(u32::MAX)));
    v.extend(core::iter::repeat_n(0xB1, blob));
    v.extend_from_slice(sealed);
    v
}

/// A v2 ChallengeResponse with a `blob`-byte blob, `counter` and `tag`.
fn cs(blob: usize, counter: u64, tag: &[u8]) -> Vec<u8> {
    let mut v = vec![0x53];
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    v.extend(var_u(u32::try_from(blob).unwrap_or(u32::MAX)));
    v.extend(core::iter::repeat_n(0xB1, blob));
    v.extend_from_slice(&counter.to_le_bytes());
    v.extend_from_slice(tag);
    v
}

/// A v2 Refuse's cleartext, then `sealed` bytes.
fn rf(sealed: &[u8]) -> Vec<u8> {
    let mut v = vec![0x54];
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    random_cookie(&mut v, 1);
    v.extend_from_slice(&[0x5A; 32]);
    v.extend_from_slice(sealed);
    v
}

/// A `connect_request_v2` payload: `profile`, the datagram counted, and one unexamined
/// trailer byte, which is free for the canaries (a request ends in zero padding).
fn profiled(profile: u8, data: Vec<u8>, trailer: u8) -> Vec<u8> {
    let mut v = vec![profile];
    v.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend(data);
    v.push(trailer);
    v
}

fn v2_handshake_seeds() -> Vec<Seed> {
    use Target::{
        Challenge as Ch, ChallengeResponse as Cs, ConnectRequestV2 as Cr, CookieReply as Cy,
        Refuse as Rf,
    };
    const PID2: u32 = 0x4d50_0002;
    let tag16 = [0x7A; 16];
    vec![
        // 0x12 connect_request_v2
        seed(Cr, "sealed", profiled(0, cr2(1200, PID2, 0, 0, 0), 0)),
        seed(Cr, "transport", profiled(1, cr2(1148, PID2, 3, 0xCC, 0), 0)),
        seed(Cr, "size-1199", profiled(0, cr2(1199, PID2, 0, 0, 0), 0)),
        seed(
            Cr,
            "wrong-profile-size",
            profiled(1, cr2(1200, PID2, 0, 0, 0), 0),
        ),
        seed(Cr, "padding", profiled(0, cr2(1200, PID2, 0, 0, 1), 0)),
        seed(Cr, "size-1201", profiled(0, cr2(1201, PID2, 0, 0, 0), 0)),
        seed(
            Cr,
            "cookie-without-tag",
            profiled(0, cr2(1200, PID2, 0, 0xCC, 0), 0),
        ),
        seed(
            Cr,
            "v1-protocol",
            profiled(0, cr2(1200, 0x4d50_0001, 0, 0, 0), 0),
        ),
        seed(Cr, "profile-2", profiled(2, cr2(1200, PID2, 0, 0, 0), 0)),
        seed(
            Cr,
            "canary-output",
            profiled(0, cr2(1200, PID2, 0, 0, 0), OUTPUT_BYTE),
        ),
        seed(
            Cr,
            "canary-verdict",
            profiled(0, cr2(1200, PID2, 0, 0, 0), VERDICT_BYTE),
        ),
        // 0x13 cookie_reply
        seed(Cy, "tag-1", cy(1)),
        seed(Cy, "tag-0", cy(0)),
        seed(Cy, "trailing", with_last(cy(1), 0)),
        seed(
            Cy,
            "truncated",
            cy(1).get(..53).map(<[u8]>::to_vec).unwrap_or_default(),
        ),
        seed(Cy, "canary-output", {
            let mut v = cy(1);
            v.pop();
            v.push(OUTPUT_BYTE);
            v
        }),
        seed(Cy, "canary-verdict", {
            let mut v = cy(1);
            v.pop();
            v.push(VERDICT_BYTE);
            v
        }),
        // 0x14 challenge
        seed(Ch, "blob-1", ch(1, &tag16)),
        seed(Ch, "blob-455", ch(455, &[0x7A; 40])),
        seed(Ch, "blob-456", ch(456, &tag16)),
        seed(Ch, "blob-0", ch(0, &tag16)),
        seed(Ch, "no-tag", ch(1, &[0x7A; 15])),
        seed(
            Ch,
            "canary-output",
            ch(
                4,
                &[
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    OUTPUT_BYTE,
                ],
            ),
        ),
        seed(
            Ch,
            "canary-verdict",
            ch(
                4,
                &[
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    VERDICT_BYTE,
                ],
            ),
        ),
        // 0x15 challenge_response
        seed(Cs, "blob-1", cs(1, 1, &tag16)),
        seed(Cs, "blob-455", cs(455, (1 << 53) - 1, &tag16)),
        seed(Cs, "counter-2p53", cs(1, 1 << 53, &tag16)),
        seed(Cs, "blob-456", cs(456, 1, &tag16)),
        seed(Cs, "trailing", with_last(cs(1, 1, &tag16), 0)),
        seed(Cs, "no-tag", cs(1, 1, &[0x7A; 15])),
        seed(
            Cs,
            "canary-output",
            cs(
                2,
                9,
                &[
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    OUTPUT_BYTE,
                ],
            ),
        ),
        seed(
            Cs,
            "canary-verdict",
            cs(
                2,
                9,
                &[
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    0x7A,
                    VERDICT_BYTE,
                ],
            ),
        ),
        // 0x16 refuse
        seed(Rf, "tag-only", rf(&tag16)),
        seed(Rf, "reason", rf(&[0x7A; 17])),
        seed(Rf, "no-tag", rf(&[0x7A; 15])),
        seed(Rf, "wrong-type", {
            let mut v = rf(&tag16);
            if let Some(b) = v.first_mut() {
                *b = 0x53;
            }
            v
        }),
        seed(
            Rf,
            "canary-output",
            rf(&[
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                OUTPUT_BYTE,
            ]),
        ),
        seed(
            Rf,
            "canary-verdict",
            rf(&[
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                0x7A,
                VERDICT_BYTE,
            ]),
        ),
    ]
}

/// A token plaintext of 496 bytes (P.12): suite, one address, K_tok, the ids, `user_data`, and
/// zero padding, whose byte at `pad_at` (if any) is 1.
fn tk2_plain(suite: u8, user_data: &[u8], pad_at: Option<usize>) -> Vec<u8> {
    let mut v = vec![suite, 1, 4, 192, 0, 2, 1, 0x61, 0x1E];
    v.extend_from_slice(&[0x90; 32]);
    v.extend_from_slice(&[0xA0; 16]);
    v.extend_from_slice(&[0xB0; 32]);
    v.extend_from_slice(&[0xC0; 32]);
    v.extend(var_u(u32::try_from(user_data.len()).unwrap_or(u32::MAX)));
    v.extend_from_slice(user_data);
    v.resize(496, 0);
    if let Some(b) = pad_at.and_then(|i| v.get_mut(i)) {
        *b = 1;
    }
    v
}

/// A `token_v2` payload: the plaintext counted, then one unexamined trailer byte.
fn tk2(plain: &[u8], trailer: u8) -> Vec<u8> {
    let mut v = u32::try_from(plain.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes()
        .to_vec();
    v.extend_from_slice(plain);
    v.push(trailer);
    v
}

/// A blob plaintext (H.3) with `source` (an H.2 `addr`) and `user_data`.
fn bl(version: u8, source: &[u8], user_data: &[u8]) -> Vec<u8> {
    let mut v = vec![version, 1, 2, 3, 4, 5, 6, 7, 8];
    v.extend_from_slice(&[0x10; 32]);
    v.extend_from_slice(&[0x50; 32]);
    v.extend_from_slice(&9_u32.to_le_bytes());
    v.extend_from_slice(&[0x20; 12]);
    v.extend_from_slice(&123_456_789_u64.to_le_bytes());
    v.extend_from_slice(source);
    v.extend_from_slice(&[0xA0; 16]);
    v.extend_from_slice(&[0xB0; 32]);
    v.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
    v.extend(var_u(u32::try_from(user_data.len()).unwrap_or(u32::MAX)));
    v.extend_from_slice(user_data);
    v
}

fn v2_secret_seeds() -> Vec<Seed> {
    use Target::{Blob as Bl, TokenV2 as Tk};
    let v4: [u8; 7] = [4, 192, 0, 2, 1, 0x9C, 0x40];
    let mut ll = vec![7, 0xFE, 0x80];
    ll.extend_from_slice(&[0; 13]);
    ll.extend_from_slice(&[1, 3, 0, 0, 0, 0x9C, 0x40]);
    vec![
        // 0x11 token_v2
        seed(Tk, "plain", tk2(&tk2_plain(2, b"abcde", None), 0)),
        seed(Tk, "suite-3", tk2(&tk2_plain(3, b"", None), 0)),
        seed(Tk, "user-data-256", tk2(&tk2_plain(1, &[7; 256], None), 0)),
        seed(Tk, "user-data-257", tk2(&tk2_plain(1, &[7; 257], None), 0)),
        seed(Tk, "padding", tk2(&tk2_plain(2, b"x", Some(495)), 0)),
        seed(
            Tk,
            "short",
            tk2(
                &tk2_plain(2, b"x", None)
                    .get(..495)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
                0,
            ),
        ),
        seed(
            Tk,
            "canary-output",
            tk2(&tk2_plain(2, b"abcde", None), OUTPUT_BYTE),
        ),
        seed(
            Tk,
            "canary-verdict",
            tk2(&tk2_plain(2, b"abcde", None), VERDICT_BYTE),
        ),
        // 0x19 blob
        seed(Bl, "v4", bl(1, &v4, b"uvw")),
        seed(Bl, "link-local", bl(1, &ll, &[9; 256])),
        seed(Bl, "version-2", bl(2, &v4, b"uvw")),
        seed(Bl, "unspecified", bl(1, &[4, 0, 0, 0, 0, 1, 0], b"uvw")),
        seed(Bl, "trailing", with_last(bl(1, &v4, b"uvw"), 0)),
        seed(Bl, "canary-output", bl(1, &v4, &[1, OUTPUT_BYTE])),
        seed(Bl, "canary-verdict", bl(1, &v4, &[1, VERDICT_BYTE])),
    ]
}

/// A `keyschedule` payload: the six 32-byte inputs (each its own fill), protocolId,
/// `profile`, the address set counted, and `request`.
fn ks(profile: u8, set: &[u8], dh: u8, request: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for b in [0x11, dh, 0x33, 0x44, dh, dh] {
        v.extend_from_slice(&[b; 32]);
    }
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    v.push(profile);
    v.extend_from_slice(&u32::try_from(set.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(set);
    v.extend_from_slice(request);
    v
}

/// A `cookie` payload: key, protocolId, `tag` and `source`.
fn ck(tag: u8, source: &[u8]) -> Vec<u8> {
    let mut v = vec![0x60; 32];
    v.extend_from_slice(&0x4d50_0002_u32.to_le_bytes());
    v.push(tag);
    v.extend_from_slice(source);
    v
}

fn v2_schedule_seeds() -> Vec<Seed> {
    use Target::{Cookie as Ck, Keyschedule as Ks};
    let v4set: [u8; 8] = [1, 4, 192, 0, 2, 1, 0x61, 0x1E];
    let mut both = vec![2, 4, 192, 0, 2, 1, 0x61, 0x1E, 6, 0x20, 0x01, 0x0D, 0xB8];
    both.extend_from_slice(&[0; 11]);
    both.extend_from_slice(&[1, 0x61, 0x1E]);
    let v4: [u8; 7] = [4, 192, 0, 2, 1, 0x9C, 0x40];
    let mut ll = vec![7, 0xFE, 0x80];
    ll.extend_from_slice(&[0; 13]);
    ll.extend_from_slice(&[1, 3, 0, 0, 0, 0x9C, 0x40]);
    vec![
        // 0x0F keyschedule
        seed(Ks, "suite-2", ks(0, &v4set, 0, &[0; 1200])),
        seed(Ks, "transport", ks(1, &both, 0x22, &[0; 1148])),
        seed(Ks, "empty-request", ks(0, &v4set, 0x22, &[])),
        seed(Ks, "profile-2", ks(2, &v4set, 0, &[0; 16])),
        seed(Ks, "bad-set", ks(0, &[0], 0, &[0; 16])),
        seed(
            Ks,
            "truncated",
            ks(0, &v4set, 0, &[])
                .get(..100)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        ),
        seed(Ks, "canary-output", ks(0, &v4set, 0, &[1, OUTPUT_BYTE])),
        seed(Ks, "canary-verdict", ks(0, &v4set, 0, &[1, VERDICT_BYTE])),
        // 0x10 cookie
        seed(Ck, "v4", ck(1, &v4)),
        seed(Ck, "link-local", ck(255, &ll)),
        seed(Ck, "tag-0", ck(0, &v4)),
        seed(Ck, "port-0", ck(1, &[4, 192, 0, 2, 1, 0, 0])),
        seed(Ck, "trailing", with_last(ck(1, &v4), 0)),
        seed(
            Ck,
            "canary-output",
            ck(1, &[4, 192, 0, 2, 1, 0x01, OUTPUT_BYTE]),
        ),
        seed(
            Ck,
            "canary-verdict",
            ck(1, &[4, 192, 0, 2, 1, 0x01, VERDICT_BYTE]),
        ),
    ]
}

/// A `reliable_packet_v2` payload: receiver, profile, the datagram's size and the plaintext
/// (the 6-byte reliability header, then `body`).
fn rp2(receiver: u8, profile: u8, datagram: u16, body: &[u8]) -> Vec<u8> {
    let mut v = vec![receiver, profile];
    v.extend_from_slice(&datagram.to_le_bytes());
    v.extend_from_slice(&[0x34, 0x12, 0x01, 0, 0, 0x80]);
    v.extend_from_slice(body);
    v
}

fn v2_reliable_seeds() -> Vec<Seed> {
    let t = Target::ReliablePacketV2;
    let mut challenge = vec![5, 1, 2, 3, 4, 5, 6, 7, 8, 3];
    challenge.resize(1173 - 6, 0);
    vec![
        seed(t, "ping", rp2(0, 0, 40, &[4])),
        seed(
            t,
            "messages",
            rp2(0, 0, 60, &[0, 2, 9, 9, 1, 3, 1, 0x61, 2, 4, 0]),
        ),
        seed(
            t,
            "extensions",
            rp2(
                0,
                0,
                60,
                &[0x40, 3, 5, 0, 1, 0x41, 1, 7, 0x42, 1, 9, 3, 0, 0],
            ),
        ),
        seed(t, "path-challenge", rp2(1, 0, 1200, &challenge)),
        seed(t, "path-wrong-way", rp2(0, 0, 1200, &challenge)),
        seed(t, "path-short", rp2(1, 0, 1199, &challenge)),
        seed(t, "ack-delay-12501", rp2(0, 0, 40, &[0x41, 2, 0xD5, 0x61])),
        seed(t, "reserved-kind", rp2(0, 0, 40, &[7])),
        seed(t, "padding", rp2(0, 0, 40, &[3, 0, 1])),
        seed(t, "header-only", rp2(0, 1, 20, &[])),
        seed(t, "receiver-2", rp2(2, 0, 40, &[4])),
        seed(t, "canary-output", rp2(0, 0, 40, &[0, 1, OUTPUT_BYTE])),
        seed(t, "canary-verdict", rp2(0, 0, 40, &[0, 1, VERDICT_BYTE])),
    ]
}

/// A model-message payload: `msg` counted, then one unexamined trailer byte.
fn counted(prefix: &[u8], msg: &[u8], trailer: u8) -> Vec<u8> {
    let mut v = prefix.to_vec();
    v.extend_from_slice(&u32::try_from(msg.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(msg);
    v.push(trailer);
    v
}

/// The TS-written lockstep v2 seeds (fuzz/seeds/lockstep_v2_*; vectors' generator), embedded.
const LS2_STATE: [&[u8]; 3] = [
    include_bytes!("../../../fuzz/seeds/lockstep_v2_state/ts-0"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_state/ts-1"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_state/ts-2"),
];
const LS2_INPUTS: [&[u8]; 3] = [
    include_bytes!("../../../fuzz/seeds/lockstep_v2_inputs/ts-0"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_inputs/ts-1"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_inputs/ts-2"),
];
const LS2_CONFIRM: [&[u8]; 3] = [
    include_bytes!("../../../fuzz/seeds/lockstep_v2_confirm/ts-0"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_confirm/ts-1"),
    include_bytes!("../../../fuzz/seeds/lockstep_v2_confirm/ts-2"),
];

fn v2_lockstep_seeds() -> Vec<Seed> {
    use Target::{LockstepConfirmV2 as Lc, LockstepInputsV2 as Li, LockstepStateV2 as Ls};
    let mut s = Vec::new();
    for (i, m) in LS2_STATE.iter().enumerate() {
        s.push(seed(Ls, &format!("ts-{i}"), counted(&[], m, 0)));
    }
    for (i, m) in LS2_INPUTS.iter().enumerate() {
        s.push(seed(Li, &format!("ts-{i}"), counted(&[], m, 0)));
    }
    // The fuzz seed's first byte b names 1 + b % 32 players (fuzz/fuzz_targets/lockstep_v2_confirm.rs).
    for (i, m) in LS2_CONFIRM.iter().enumerate() {
        if let Some((&b, msg)) = m.split_first() {
            s.push(seed(Lc, &format!("ts-{i}"), counted(&[1 + b % 32], msg, 0)));
        }
    }
    let state = LS2_STATE.first().copied().unwrap_or_default();
    let inputs = LS2_INPUTS.first().copied().unwrap_or_default();
    let (b, confirm) = LS2_CONFIRM
        .first()
        .and_then(|m| m.split_first())
        .map_or((0, &[][..]), |(&b, m)| (b, m));
    let players = [1 + b % 32];
    s.extend([
        seed(
            Ls,
            "truncated",
            counted(&[], state.get(..state.len() / 2).unwrap_or_default(), 0),
        ),
        seed(Ls, "wrong-type", counted(&[], &[0x7F, 0], 0)),
        seed(
            Li,
            "truncated",
            counted(&[], inputs.get(..2).unwrap_or_default(), 0),
        ),
        seed(Lc, "players-0", counted(&[0], confirm, 0)),
        seed(
            Lc,
            "trailing",
            counted(&players, &[confirm, &[0]].concat(), 0),
        ),
        seed(Ls, "canary-output", counted(&[], state, OUTPUT_BYTE)),
        seed(Ls, "canary-verdict", counted(&[], state, VERDICT_BYTE)),
        seed(Li, "canary-output", counted(&[], inputs, OUTPUT_BYTE)),
        seed(Li, "canary-verdict", counted(&[], inputs, VERDICT_BYTE)),
        seed(Lc, "canary-output", counted(&players, confirm, OUTPUT_BYTE)),
        seed(
            Lc,
            "canary-verdict",
            counted(&players, confirm, VERDICT_BYTE),
        ),
    ]);
    s
}

/// A v2 Welcome (P.8): `cap` as maxWorldEntities.
fn rw2(tick_rate: u8, server_tick_plus_one: u8, cap: &[u8]) -> Vec<u8> {
    let mut v = vec![0x20, tick_rate, 2, server_tick_plus_one];
    v.extend_from_slice(&[0x51; 32]);
    v.extend_from_slice(cap);
    v
}

/// A canonical v2 Input of `inputs` (wire bytes) with `views`, through netcore-replication's own
/// encoder; empty when it refuses.
fn ri2_msg(newest_seq: u32, inputs: &[u8], ack: Option<u32>, views: &[Option<i64>]) -> Vec<u8> {
    use netcore_replication::wire::{InputV2Fields, encode_input_v2};
    use netcore_sim::Tick;
    use netcore_sim::base::codec::{Reader, Writer};
    use netcore_sim::base::runs::ItemCodec;
    use netcore_sim::wire::arena::ArenaInputCodec;
    let items: Vec<_> = inputs
        .iter()
        .filter_map(|b| ArenaInputCodec.decode(&mut Reader::new(&[*b])).ok())
        .collect();
    let ack = ack.and_then(|a| Tick::new(a).ok());
    let mut buf = [0_u8; 256];
    let mut w = Writer::new(&mut buf);
    let fields = InputV2Fields {
        newest_seq,
        inputs: &items,
        ack,
        views,
    };
    if encode_input_v2(&ArenaInputCodec, &mut w, &fields).is_err() {
        return Vec::new();
    }
    w.written().map(<[u8]>::to_vec).unwrap_or_default()
}

/// A `replication_input_v2` payload: `ack`, the message counted, one unexamined trailer byte.
fn ri2(ack: u32, msg: &[u8], trailer: u8) -> Vec<u8> {
    let mut v = ack.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(msg.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(msg);
    v.push(trailer);
    v
}

fn v2_replication_seeds() -> Vec<Seed> {
    use Target::{ReplicationInputV2 as Ri, ReplicationWelcomeV2 as Rw};
    let base = 1000_i64 * 256;
    let steady = ri2_msg(
        41,
        &[5, 6, 5],
        Some(1000),
        &[Some(base - 512), Some(base - 256), Some(base)],
    );
    let viewless = ri2_msg(3, &[5, 6], Some(1000), &[None, Some(base)]);
    let unsteady = ri2_msg(
        9,
        &[5, 6, 4, 5],
        Some(1000),
        &[
            Some(base - 900),
            Some(base - 600),
            Some(base - 256),
            Some(base),
        ],
    );
    let no_ack = ri2_msg(2, &[5, 5], None, &[None, None]);
    vec![
        // 0x23 replication_welcome_v2
        seed(Rw, "plain", rw2(30, 1, &[0x88, 0x27])),
        seed(Rw, "cap-2p20", rw2(60, 9, &[0x80, 0x80, 0x40])),
        seed(Rw, "cap-0", rw2(30, 1, &[0])),
        seed(Rw, "cap-over", rw2(30, 1, &[0x81, 0x80, 0x40])),
        seed(Rw, "tick-rate-0", rw2(0, 1, &[1])),
        seed(Rw, "canary-output", rw2(30, 1, &[OUTPUT_BYTE])),
        seed(Rw, "canary-verdict", rw2(30, 1, &[0x80, VERDICT_BYTE])),
        // 0x24 replication_input_v2
        seed(Ri, "steady", ri2(1000, &steady, 0)),
        seed(Ri, "viewless", ri2(1000, &viewless, 0)),
        seed(Ri, "unsteady", ri2(1000, &unsteady, 0)),
        seed(Ri, "no-ack", ri2(1000, &no_ack, 0)),
        seed(
            Ri,
            "trailing",
            ri2(1000, &[steady.as_slice(), &[0]].concat(), 0),
        ),
        seed(
            Ri,
            "truncated",
            ri2(1000, steady.get(..4).unwrap_or_default(), 0),
        ),
        seed(Ri, "canary-output", ri2(1000, &steady, OUTPUT_BYTE)),
        seed(Ri, "canary-verdict", ri2(1000, &steady, VERDICT_BYTE)),
    ]
}

/// A v2 Snapshot (P.8): type, tick, baseline + 1, lastProcessedSeq + 1, then `body`.
fn rs2(tick: u8, baseline_plus_one: u8, seq_plus_one: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x22, tick, baseline_plus_one, seq_plus_one];
    v.extend_from_slice(body);
    v
}

/// A `replication_apply_v2` payload: maxWorld, one avatar (id 1, type 1, four fields), the
/// Snapshot counted, one unexamined trailer byte.
fn ra2(max_world: u32, msg: &[u8], trailer: u8) -> Vec<u8> {
    let mut v = max_world.to_le_bytes().to_vec();
    v.extend_from_slice(&1_u32.to_le_bytes());
    v.extend_from_slice(&1_u32.to_le_bytes());
    v.extend_from_slice(&1_u32.to_le_bytes());
    v.extend_from_slice(&4_u32.to_le_bytes());
    for f in [100_i32, -5, 0, 7] {
        v.extend_from_slice(&f.to_le_bytes());
    }
    v.extend_from_slice(&u32::try_from(msg.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(msg);
    v.push(trailer);
    v
}

fn v2_snapshot_seeds() -> Vec<Seed> {
    use Target::{ReplicationApplyV2 as Ra, ReplicationSnapshotV2 as Rs};
    // No despawns; entity 1 updated (mask 0b1, +3); entity 7 new, a pickup (+1, -1).
    let body = [0, 2, 1, 2, 6, 7, 7, 2, 2, 1];
    vec![
        // 0x25 replication_snapshot_v2
        seed(Rs, "full", rs2(5, 0, 0, &[])),
        seed(Rs, "delta", rs2(5, 5, 3, &body)),
        seed(Rs, "baseline-not-older", rs2(5, 6, 0, &[])),
        seed(
            Rs,
            "truncated",
            rs2(5, 0, 0, &[])
                .get(..2)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        ),
        seed(Rs, "wrong-type", vec![0x21, 5, 0, 0]),
        seed(Rs, "canary-output", rs2(5, 5, OUTPUT_BYTE, &[])),
        seed(Rs, "canary-verdict", rs2(5, 0, 0, &[VERDICT_BYTE])),
        // 0x26 replication_apply_v2
        seed(Ra, "delta", ra2(10, &rs2(5, 5, 3, &body), 0)),
        seed(Ra, "despawn", ra2(10, &rs2(5, 5, 3, &[1, 1, 0]), 0)),
        seed(Ra, "world-cap", ra2(1, &rs2(5, 5, 3, &body), 0)),
        seed(Ra, "despawn-absent", ra2(10, &rs2(5, 5, 3, &[1, 9, 0]), 0)),
        seed(Ra, "empty-update", ra2(10, &rs2(5, 5, 3, &[0, 1, 1, 0]), 0)),
        seed(
            Ra,
            "zero-delta",
            ra2(10, &rs2(5, 5, 3, &[0, 1, 1, 2, 0]), 0),
        ),
        seed(
            Ra,
            "canary-output",
            ra2(10, &rs2(5, 5, 3, &body), OUTPUT_BYTE),
        ),
        seed(
            Ra,
            "canary-verdict",
            ra2(10, &rs2(5, 5, 3, &body), VERDICT_BYTE),
        ),
    ]
}

/// A `receiver_trace_v2` header: receiver, maxMessage 4096, firstRemote 0.
fn rx2_header(receiver: u8) -> Vec<u8> {
    let mut v = vec![receiver];
    v.extend_from_slice(&4096_u32.to_le_bytes());
    v.extend_from_slice(&0_u64.to_le_bytes());
    v
}

/// An rx event: `counter`, newest, a 60-byte datagram, `ecn`, and the plaintext (ack 0, no bits,
/// then `body`).
fn rx2_rx(counter: u64, ecn: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![1];
    v.extend_from_slice(&counter.to_le_bytes());
    v.push(1);
    v.extend_from_slice(&60_u16.to_le_bytes());
    v.push(ecn);
    let plain = [&[0_u8, 0, 0, 0, 0, 0][..], body].concat();
    v.extend_from_slice(&u32::try_from(plain.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(&plain);
    v
}

/// A tx event of `n` packets.
fn rx2_tx(n: u16) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(&n.to_le_bytes());
    v
}

fn v2_receiver_trace_seeds() -> Vec<Seed> {
    let t = Target::ReceiverTraceV2;
    let trace = |receiver: u8, events: &[Vec<u8>]| [rx2_header(receiver), events.concat()].concat();
    vec![
        seed(t, "ping", trace(0, &[rx2_rx(1, 0, &[4])])),
        seed(
            t,
            "messages",
            trace(
                1,
                &[
                    rx2_rx(1, 2, &[0, 2, 7, 7]),
                    rx2_rx(2, 3, &[2, 0, 3, 1, 2, 3]),
                    rx2_tx(2),
                ],
            ),
        ),
        seed(
            t,
            "ecn-ack-delay",
            trace(0, &[rx2_rx(1, 1, &[0x40, 3, 1, 0, 0, 0x41, 1, 9, 4])]),
        ),
        seed(
            t,
            "stale",
            trace(0, &[rx2_rx(1, 0, &[4]), rx2_rx(1, 0, &[4])]),
        ),
        seed(
            t,
            "fatal-kind",
            trace(0, &[rx2_rx(1, 0, &[7]), rx2_rx(2, 0, &[4])]),
        ),
        seed(t, "s2-limit", trace(0, &[rx2_tx(32_768)])),
        seed(t, "tx-0", trace(0, &[rx2_tx(0)])),
        seed(t, "receiver-2", trace(2, &[])),
        seed(
            t,
            "canary-output",
            trace(0, &[rx2_rx(1, 0, &[0, 1, OUTPUT_BYTE])]),
        ),
        seed(
            t,
            "canary-verdict",
            trace(0, &[rx2_rx(1, 0, &[0, 1, VERDICT_BYTE])]),
        ),
    ]
}

// ------------------------------------------------------------------ 0x28 handshake_trace_v2

/// The server's address, `10.0.0.1:5000`, as H.2 writes it.
const HS2_SERVER: [u8; 7] = [4, 10, 0, 0, 1, 0x88, 0x13];
/// The trace's monotonic and Unix starts.
const HS2_START_MS: u64 = 7_000_000;
const HS2_UNIX_MS: u64 = 1_700_000_000_000;
const HS2_EPOCH_KEY: [u8; 32] = [0x11; 32];

fn hs2_addr(last: u8, port: u16) -> Vec<u8> {
    let mut v = vec![4, 10, 0, 0, last];
    v.extend_from_slice(&port.to_le_bytes());
    v
}

fn put_bytes(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(b);
}

/// A client token for the trace's server: suite 2, keyId 7, one entry.
fn hs2_token(nonce: u8, player: u8) -> R<Vec<u8>> {
    use netcore_proto::keys::Secret;
    use netcore_proto::link::{AllocationId, PlayerId};
    use netcore_proto::token::v2::{
        ClientTokenEntryV2, ClientTokenV2, TokenFieldsV2, seal_token_v2,
    };
    use netcore_proto::wire::v2::{AddrSet, Suite};
    let set = AddrSet::decode(&[[1].as_slice(), &HS2_SERVER].concat())
        .map_err(|_| SeedError("the trace's address set"))?;
    let expires_at = u32::try_from(HS2_UNIX_MS / 1000 + 20).map_err(|_| SeedError("expiry"))?;
    let k_tok = Secret::from_bytes([nonce; 32]);
    let sim_id = [0xc3; 32];
    let fields = TokenFieldsV2 {
        suite: 2,
        addr_set: &set,
        k_tok: &k_tok,
        allocation: AllocationId([0xa1; 16]),
        player: PlayerId([player; 32]),
        sim_id: &sim_id,
        user_data: &[1],
    };
    let mut sealed = [0u8; 512];
    seal_token_v2(
        &fields,
        &Key::from_bytes(HS2_EPOCH_KEY),
        7,
        &[nonce; 12],
        0x4d50_0002,
        expires_at,
        &mut sealed,
    )
    .map_err(|_| SeedError("a sealed v2 token"))?;
    let entry = ClientTokenEntryV2::new(set, Suite::NoExchange, 7, [nonce; 12], sealed, k_tok);
    let token = ClientTokenV2::new(0x4d50_0002, expires_at, vec![Box::new(entry)])
        .map_err(|_| SeedError("a client token"))?;
    let mut out = vec![0u8; 4096];
    let n = token
        .encode(&mut out)
        .map_err(|_| SeedError("a client token's bytes"))?;
    out.truncate(n);
    Ok(out)
}

/// A header: cookie mode, the admission's request verdict for player 0xb2, the server's entropy,
/// and the clients (each a token's nonce and player).
fn hs2_header(cookie: u8, request: u8, server_entropy: usize, clients: &[(u8, u8)]) -> R<Vec<u8>> {
    let mut v = HS2_START_MS.to_le_bytes().to_vec();
    v.extend_from_slice(&HS2_UNIX_MS.to_le_bytes());
    put_bytes(&mut v, &[[1].as_slice(), &HS2_SERVER].concat());
    v.push(3);
    v.extend_from_slice(&1_u32.to_le_bytes());
    v.extend_from_slice(&7_u32.to_le_bytes());
    v.extend_from_slice(&HS2_EPOCH_KEY);
    v.push(1);
    v.extend_from_slice(&[0x22; 32]);
    v.push(0);
    v.extend_from_slice(&[0x33; 32]);
    v.extend_from_slice(&0_u64.to_le_bytes());
    v.push(cookie);
    v.extend_from_slice(&0_u32.to_le_bytes());
    v.extend_from_slice(&u32::MAX.to_le_bytes());
    v.extend_from_slice(&u32::MAX.to_le_bytes());
    v.extend_from_slice(&1_u32.to_le_bytes());
    v.extend_from_slice(&[0xa1; 16]);
    v.extend_from_slice(&[0xb2; 32]);
    v.extend_from_slice(&[0xc3; 32]);
    v.push(request);
    v.extend_from_slice(&250_u32.to_le_bytes());
    v.push(0);
    let entropy: Vec<u8> = (0..server_entropy)
        .map(|i| u8::try_from(i % 251).unwrap_or(0).wrapping_add(1))
        .collect();
    put_bytes(&mut v, &entropy);
    v.extend_from_slice(&3_u32.to_le_bytes());
    put_bytes(&mut v, &HS2_SERVER);
    put_bytes(&mut v, &hs2_addr(2, 4000));
    put_bytes(&mut v, &hs2_addr(3, 4000));
    v.extend_from_slice(&u32::try_from(clients.len()).unwrap_or(0).to_le_bytes());
    for (nonce, player) in clients {
        put_bytes(&mut v, &hs2_token(*nonce, *player)?);
        v.extend_from_slice(&[0, 0, 1]);
        put_bytes(&mut v, &[*nonce; 64]);
    }
    Ok(v)
}

fn hs2_connect(c: u8) -> Vec<u8> {
    vec![0, c]
}

fn hs2_client_poll(c: u8) -> Vec<u8> {
    vec![1, c]
}

fn hs2_deliver(index: u16, to: u8, from: u8) -> Vec<u8> {
    let mut v = vec![3];
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&[to, from, 0]);
    v
}

fn hs2_inject(to: u8, from: u8, bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![4, to, from];
    put_bytes(&mut v, bytes);
    v
}

fn hs2_advance(ms: u32) -> Vec<u8> {
    let mut v = vec![5];
    v.extend_from_slice(&ms.to_le_bytes());
    v
}

fn v2_handshake_trace_seeds() -> R<Vec<Seed>> {
    let t = Target::HandshakeTraceV2;
    let one = |cookie, request, entropy| hs2_header(cookie, request, entropy, &[(5, 0xb2)]);
    let request = [hs2_connect(0), hs2_client_poll(0), hs2_deliver(0, 255, 1)].concat();
    Ok(vec![
        seed(
            t,
            "connect",
            [
                one(0, 0, 210)?,
                request.clone(),
                hs2_deliver(1, 0, 0),
                hs2_deliver(2, 255, 1),
                hs2_client_poll(0),
                hs2_advance(10),
                vec![2],
                hs2_client_poll(0),
            ]
            .concat(),
        ),
        seed(
            t,
            "cookie",
            [
                one(1, 0, 210)?,
                request.clone(),
                hs2_deliver(1, 0, 0),
                hs2_client_poll(0),
                hs2_deliver(2, 255, 1),
                hs2_deliver(3, 0, 0),
                hs2_deliver(4, 255, 1),
            ]
            .concat(),
        ),
        seed(
            t,
            "refuse",
            [one(0, 3, 64)?, request.clone(), hs2_deliver(1, 0, 0)].concat(),
        ),
        seed(
            t,
            "entropy-refused",
            [one(0, 0, 0)?, request.clone()].concat(),
        ),
        seed(
            t,
            "not-connected",
            [
                one(0, 0, 0)?,
                hs2_connect(0),
                hs2_connect(0),
                vec![8, 0],
                vec![8, 0],
            ]
            .concat(),
        ),
        seed(
            t,
            "replay-elsewhere",
            [one(0, 0, 210)?, request.clone(), hs2_deliver(0, 255, 2)].concat(),
        ),
        seed(
            t,
            "flip",
            [
                one(0, 0, 210)?,
                hs2_connect(0),
                hs2_client_poll(0),
                vec![3, 0, 0, 255, 1, 1, 30, 0, 0x40],
            ]
            .concat(),
        ),
        seed(
            t,
            "index-past-queue",
            [one(0, 0, 0)?, hs2_deliver(4, 255, 1)].concat(),
        ),
        seed(t, "cookie-tag-0", {
            let mut h = one(0, 0, 0)?;
            // The cookie pin's tag: after the starts, the set, the core index and one epoch key.
            if let Some(b) = h.get_mut(8 + 8 + 4 + 8 + 1 + 4 + 36) {
                *b = 0;
            }
            h
        }),
        seed(
            t,
            "canary-output",
            [one(0, 0, 0)?, hs2_inject(255, 1, &[OUTPUT_BYTE])].concat(),
        ),
        seed(
            t,
            "canary-verdict",
            [one(0, 0, 0)?, hs2_inject(255, 1, &[VERDICT_BYTE])].concat(),
        ),
    ])
}

// ------------------------------------------------------------------ 0x29 key_phase_trace_v2

/// A `key_phase_trace_v2` header: start, CID, both secrets, committed 0, sendFrom 1, grace 3000 ms,
/// the update threshold and the failure preset.
fn kp_header(update_packets: u64, failures: u64) -> Vec<u8> {
    let mut v = 9_000_000_u64.to_le_bytes().to_vec();
    v.extend_from_slice(&[0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37]);
    v.extend_from_slice(&[0x51; 32]);
    v.extend_from_slice(&[0x52; 32]);
    v.extend_from_slice(&0_u64.to_le_bytes());
    v.extend_from_slice(&1_u64.to_le_bytes());
    v.extend_from_slice(&3000_u32.to_le_bytes());
    v.extend_from_slice(&update_packets.to_le_bytes());
    v.extend_from_slice(&3_600_000_u64.to_le_bytes());
    v.extend_from_slice(&failures.to_le_bytes());
    v
}

/// An rx event: the peer's packet under `phase` at `counter`, a ping, and a flip.
fn kp_rx(phase: u32, counter: u64, flip: Option<(u16, u8)>, last: u8) -> Vec<u8> {
    let mut v = vec![1];
    v.extend_from_slice(&phase.to_le_bytes());
    v.extend_from_slice(&counter.to_le_bytes());
    v.push(0);
    put_bytes(&mut v, &[0, 0, 0, 0, 0, 0, last]);
    match flip {
        Some((offset, xor)) => {
            v.push(1);
            v.extend_from_slice(&offset.to_le_bytes());
            v.push(xor);
        }
        None => v.push(0),
    }
    v
}

/// A tx event: a Data ping acknowledging `ack_of`.
fn kp_tx(ack_of: Option<u64>) -> Vec<u8> {
    let mut v = vec![0, 0];
    match ack_of {
        Some(a) => {
            v.push(1);
            v.extend_from_slice(&a.to_le_bytes());
        }
        None => v.push(0),
    }
    put_bytes(&mut v, &[0, 0, 0, 0, 0, 0, 4]);
    v
}

/// An advance whose ms ends in `last`: a canary's last payload byte on an accepted trace.
fn kp_advance(last: u8) -> Vec<u8> {
    vec![3, 0, 0, 0, last]
}

fn v2_key_phase_trace_seeds() -> Vec<Seed> {
    let t = Target::KeyPhaseTraceV2;
    let base = || kp_header(1 << 30, 0);
    let mut ack = vec![2];
    ack.extend_from_slice(&1_u64.to_le_bytes());
    let advance = {
        let mut v = vec![3];
        v.extend_from_slice(&3000_u32.to_le_bytes());
        v
    };
    vec![
        seed(
            t,
            "update",
            [
                base(),
                kp_rx(0, 1, None, 4),
                kp_rx(1, 2, None, 4),
                kp_tx(Some(2)),
                kp_rx(2, 3, None, 4),
            ]
            .concat(),
        ),
        seed(
            t,
            "violation",
            [base(), kp_rx(1, 10, None, 4), kp_rx(2, 11, None, 4)].concat(),
        ),
        seed(
            t,
            "integrity",
            [
                kp_header(1 << 30, (1 << 36) - 1),
                kp_rx(0, 1, Some((20, 1)), 4),
            ]
            .concat(),
        ),
        seed(
            t,
            "previous-grace",
            [
                base(),
                kp_rx(0, 20, None, 4),
                kp_rx(1, 40, None, 4),
                advance,
                kp_rx(0, 30, None, 4),
            ]
            .concat(),
        ),
        seed(
            t,
            "sender",
            [
                kp_header(1, 0),
                kp_tx(None),
                kp_tx(None),
                ack,
                kp_tx(None),
                kp_tx(None),
            ]
            .concat(),
        ),
        seed(
            t,
            "forged-malformed",
            [
                base(),
                kp_rx(0, 5, Some((15, 0x80)), 4),
                kp_rx(0, 5, Some((0, 0x10)), 4),
            ]
            .concat(),
        ),
        seed(t, "threshold-0", kp_header(0, 0)),
        seed(
            t,
            "flip-past-end",
            [base(), kp_rx(0, 5, Some((500, 1)), 4)].concat(),
        ),
        seed(
            t,
            "canary-output",
            [base(), kp_rx(0, 1, None, 4), kp_advance(OUTPUT_BYTE)].concat(),
        ),
        seed(
            t,
            "canary-verdict",
            [base(), kp_rx(0, 1, None, 4), kp_advance(VERDICT_BYTE)].concat(),
        ),
    ]
}

// ------------------------------------------------------------------ 0x2A migration_trace_v2

/// A data event: client 0's Data packet at `counter` under the attempt Challenge 1 answered.
fn mg_data(from: u8, counter: u64, plain: &[u8]) -> Vec<u8> {
    let mut v = vec![9, 0, 1, 0, from];
    v.extend_from_slice(&counter.to_le_bytes());
    put_bytes(&mut v, plain);
    v
}

/// A plaintext: the reliability header, then frame `kind` (4 a ping; 5, 6 path frames with 8
/// bytes of data), zero-padded to `size`.
fn mg_plain(kind: u8, size: usize) -> Vec<u8> {
    let mut p = vec![0u8; size.max(7)];
    if let Some(b) = p.get_mut(6) {
        *b = kind;
    }
    if kind != 4
        && size > 15
        && let Some(b) = p.get_mut(15)
    {
        *b = 3;
    }
    p
}

fn v2_migration_trace_seeds() -> R<Vec<Seed>> {
    let t = Target::MigrationTraceV2;
    let connected = || -> R<Vec<u8>> {
        Ok([
            hs2_header(0, 0, 210, &[(5, 0xb2)])?,
            hs2_connect(0),
            hs2_client_poll(0),
            hs2_deliver(0, 255, 1),
            hs2_deliver(1, 0, 0),
            hs2_deliver(2, 255, 1),
        ]
        .concat())
    };
    Ok(vec![
        seed(
            t,
            "move",
            [connected()?, mg_data(2, 1, &mg_plain(4, 7)), vec![2]].concat(),
        ),
        seed(
            t,
            "padded-move",
            [connected()?, mg_data(2, 1, &mg_plain(4, 1173)), vec![2]].concat(),
        ),
        seed(
            t,
            "client-challenge",
            [connected()?, mg_data(1, 1, &mg_plain(5, 1173))].concat(),
        ),
        seed(
            t,
            "stale-replayed",
            [
                connected()?,
                mg_data(1, 40, &mg_plain(4, 7)),
                mg_data(1, 5, &mg_plain(4, 7)),
                mg_data(1, 40, &mg_plain(4, 7)),
            ]
            .concat(),
        ),
        seed(t, "no-challenge", {
            // Datagram 0 is the request: no Challenge to derive from, a reject.
            let mut d = mg_data(1, 1, &mg_plain(4, 7));
            if let Some(b) = d.get_mut(2) {
                *b = 0;
            }
            [connected()?, d].concat()
        }),
        seed(
            t,
            "canary-output",
            [connected()?, hs2_inject(255, 1, &[OUTPUT_BYTE])].concat(),
        ),
        seed(
            t,
            "canary-verdict",
            [connected()?, hs2_inject(255, 1, &[VERDICT_BYTE])].concat(),
        ),
    ])
}

/// Every seed, every target.
///
/// # Errors
/// [`SeedError`]: a builder's bug.
pub fn all() -> Result<Vec<Seed>, SeedError> {
    let mut s = varint_seeds();
    s.extend(packet_seeds()?);
    s.extend(token_seeds()?);
    s.extend(replay_seeds());
    s.extend(receiver_seeds()?);
    s.extend(conn_seeds()?);
    s.extend(v2_seeds());
    s.extend(v2_handshake_seeds());
    s.extend(v2_secret_seeds());
    s.extend(v2_schedule_seeds());
    s.extend(v2_reliable_seeds());
    s.extend(v2_lockstep_seeds());
    s.extend(v2_replication_seeds());
    s.extend(v2_snapshot_seeds());
    s.extend(v2_receiver_trace_seeds());
    s.extend(v2_handshake_trace_seeds()?);
    s.extend(v2_key_phase_trace_seeds());
    s.extend(v2_migration_trace_seeds()?);
    Ok(s)
}
