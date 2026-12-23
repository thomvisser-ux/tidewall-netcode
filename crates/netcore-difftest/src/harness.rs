//! The Rust side of every C9 target (CONTRACTS.md C9): each handler parses its binary
//! payload with the C9 encoding rules, calls netcore-proto's own decoder or the one trace
//! engine, and encodes the output layout C9 gives. Every request builds fresh state.
//!
//! Verdicts: accept with the output; reject with an empty output, for a payload that does
//! not parse into its target's fields, a decoder's typed refusal, or a trace outside its
//! domain. The Rust side never answers oracle_error: a harness failure (a mis-wired trace
//! harness, an output too long to encode) fails the run instead (C9 › Transmits).

use core::fmt;

use netcore_proto::base::ErrorCode;
use netcore_proto::base::codec::{
    CodecError, Reader, Writer, decode_var_i32, decode_var_u32, encode_var_i32, encode_var_u32,
};
use netcore_proto::base::runs::{MAX_ITEMS, VarI32Codec, decode_row, decode_run, encode_row};
use netcore_proto::reliable::{Message, encode_packet, parse_packet};
use netcore_proto::token::{
    ClientToken, TimelyRequest, TokenFields, TokenPrivate, TokenScratch, decode_token_plaintext,
    encode_token_plaintext, open_token,
};
use netcore_proto::wire::{
    ConnectRequest, Key, SEALED_TOKEN_MAX, SEALED_TOKEN_MIN, read_sealed_header,
};

use crate::canary::{self, Canary};
use crate::codec::{CountOverflow, OutputWriter, ParseError, PayloadReader};
use crate::engine::{self, EngineError, PINNED_TOKEN_KEY, PROTOCOL_ID, ReceiverResult};
use crate::target::{Class, Target, Verdict};
use crate::traces::{self, Marks};
use crate::{
    harness_handshake_v2, harness_key_phase_v2, harness_model, harness_trace_v2, harness_v2,
};

/// Why the Rust side could not answer: the run fails (C9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessError {
    /// The trace engine reported a harness failure.
    Engine,
    /// An output field too long for its u32 count.
    Encode,
    /// A decoded value did not re-encode to the bytes it was decoded from (SPEC §4.10:
    /// encode(decode(x)) = x[..consumed] for canonical encodings).
    RoundTrip,
}

impl ErrorCode for HarnessError {
    fn code(&self) -> u16 {
        match self {
            Self::Engine => 0x2120,
            Self::Encode => 0x2121,
            Self::RoundTrip => 0x2122,
        }
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Engine => "the trace engine reported a harness failure",
            Self::Encode => "an output field is too long for its count",
            Self::RoundTrip => "a decoded value does not re-encode to its input bytes",
        })
    }
}

impl std::error::Error for HarnessError {}

impl From<CountOverflow> for HarnessError {
    fn from(_: CountOverflow) -> Self {
        Self::Encode
    }
}

/// The Rust side's answer, with what the corpus checks and the canaries need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The verdict as compared: the canary's, when one was planted.
    pub verdict: Verdict,
    /// The verdict before any canary.
    pub honest: Verdict,
    /// Each event's code, for a trace target that accepted (`0x0C`: each result as 0 or 1).
    pub codes: Vec<u8>,
    /// The canary this build planted, if any (only a `netcore_canary` build plants one).
    pub planted: Option<Canary>,
}

/// An accepted trace output before any canary.
pub(crate) struct Accepted {
    output: Vec<u8>,
    marks: Marks,
    codes: Vec<u8>,
}

impl Accepted {
    /// A trace's output, its marks for the canaries and its per-event codes.
    pub(crate) const fn trace(output: Vec<u8>, marks: Marks, codes: Vec<u8>) -> Self {
        Self {
            output,
            marks,
            codes,
        }
    }

    pub(crate) fn decoder(output: Vec<u8>) -> Self {
        let last_field = output.len().checked_sub(1);
        Self {
            output,
            marks: Marks {
                first_code: None,
                last_field,
            },
            codes: Vec::new(),
        }
    }
}

/// What a handler decided: an accepted output, or a reject (a refusal or a parse failure).
pub(crate) enum Decided {
    Accept(Accepted),
    Reject,
}

impl From<ParseError> for Decided {
    fn from(_: ParseError) -> Self {
        Self::Reject
    }
}

/// Answers one request on the Rust side, planting this build's canary.
///
/// # Errors
/// [`HarnessError`]: the run fails.
pub fn answer(target: Target, payload: &[u8]) -> Result<Answer, HarnessError> {
    let decided = decide(target, payload)?;
    let (honest, marks, codes) = match decided {
        Decided::Accept(a) => (Verdict::accept(a.output), a.marks, a.codes),
        Decided::Reject => (Verdict::reject(), Marks::default(), Vec::new()),
    };
    let planted = if cfg!(netcore_canary) {
        canary::plant(target, payload, &honest, marks)
    } else {
        None
    };
    let verdict = planted
        .as_ref()
        .map_or_else(|| honest.clone(), |p| p.verdict.clone());
    Ok(Answer {
        verdict,
        honest,
        codes,
        planted: planted.map(|p| p.canary),
    })
}

/// The canary a canary build would plant for this request, and its verdict, whatever this
/// build is: the corpus test proves each target's comparison catches both on every OS.
///
/// # Errors
/// [`HarnessError`].
pub fn would_plant(
    target: Target,
    payload: &[u8],
) -> Result<Option<canary::Planted>, HarnessError> {
    match decide(target, payload)? {
        Decided::Accept(a) => Ok(canary::plant(
            target,
            payload,
            &Verdict::accept(a.output),
            a.marks,
        )),
        Decided::Reject => Ok(canary::plant(
            target,
            payload,
            &Verdict::reject(),
            Marks::default(),
        )),
    }
}

/// The class of the honest verdict (no canary).
///
/// # Errors
/// [`HarnessError`].
pub fn honest_class(target: Target, payload: &[u8]) -> Result<Class, HarnessError> {
    Ok(match decide(target, payload)? {
        Decided::Accept(_) => Class::Accept,
        Decided::Reject => Class::Reject,
    })
}

/// Answers an unknown target byte as the TS oracle does: reject with an empty output
/// (decided; errata candidate WP8-6).
#[must_use]
pub fn answer_unknown_target() -> Verdict {
    Verdict::reject()
}

fn decide(target: Target, payload: &[u8]) -> Result<Decided, HarnessError> {
    match target {
        Target::Varu => varu(payload),
        Target::Vari => vari(payload),
        Target::Primitives => primitives(payload),
        Target::Runs => runs(payload),
        Target::Rows => rows(payload),
        Target::SealedHeader => Ok(sealed_header(payload)),
        Target::ConnectRequest => connect_request(payload),
        Target::TokenPlaintext => token_plaintext(payload),
        Target::TokenOpenRandom => token_open_random(payload),
        Target::ClientToken => client_token(payload),
        Target::ReliablePacketDecode => reliable_packet(payload),
        Target::ReplayOps => Ok(replay_ops(payload)),
        Target::ReliableReceiverTrace => receiver_trace(payload),
        Target::ConnTrace => conn_trace(payload),
        Target::Keyschedule => harness_v2::keyschedule(payload),
        Target::Cookie => harness_v2::cookie(payload),
        Target::TokenV2 => harness_v2::token_v2(payload),
        Target::ConnectRequestV2 => harness_v2::connect_request_v2(payload),
        Target::CookieReply => harness_v2::cookie_reply(payload),
        Target::Challenge => harness_v2::challenge(payload),
        Target::ChallengeResponse => harness_v2::challenge_response(payload),
        Target::Refuse => harness_v2::refuse(payload),
        Target::RefusePlaintext => harness_v2::refuse_plaintext(payload),
        Target::Blob => harness_v2::blob(payload),
        Target::AddrSet => harness_v2::addr_set(payload),
        Target::ClientTokenV2 => harness_v2::client_token_v2(payload),
        Target::ShortHeader => harness_v2::short_header(payload),
        Target::CounterReconstruct => harness_v2::counter_reconstruct(payload),
        Target::ReliablePacketV2 => harness_v2::reliable_packet_v2(payload),
        Target::Disconnect => harness_v2::disconnect(payload),
        Target::LockstepStateV2 => harness_model::lockstep_state_v2(payload),
        Target::LockstepInputsV2 => harness_model::lockstep_inputs_v2(payload),
        Target::LockstepConfirmV2 => harness_model::lockstep_confirm_v2(payload),
        Target::ReplicationWelcomeV2 => harness_model::replication_welcome_v2(payload),
        Target::ReplicationInputV2 => harness_model::replication_input_v2(payload),
        Target::ReplicationSnapshotV2 => harness_model::replication_snapshot_v2(payload),
        Target::ReplicationApplyV2 => harness_model::replication_apply_v2(payload),
        Target::ReceiverTraceV2 => harness_trace_v2::receiver_trace_v2(payload),
        Target::HandshakeTraceV2 => harness_handshake_v2::handshake_trace_v2(payload),
        Target::KeyPhaseTraceV2 => harness_key_phase_v2::key_phase_trace_v2(payload),
        Target::MigrationTraceV2 => harness_handshake_v2::migration_trace_v2(payload),
    }
}

/// A count or length that came from a decoded input: it fits a u32 or the decoder was
/// wrong, which fails the run.
fn u32_of(n: usize) -> Result<u32, HarnessError> {
    u32::try_from(n).map_err(|_| HarnessError::Encode)
}

/// Checks `encode(decode(x)) = x[..consumed]`.
pub(crate) fn round_trip(
    encoded: &[u8],
    input: &[u8],
    consumed: usize,
) -> Result<(), HarnessError> {
    if input.get(..consumed) == Some(encoded) {
        Ok(())
    } else {
        Err(HarnessError::RoundTrip)
    }
}

// ------------------------------------------------------------------------------------
// decoders

/// `0x01` varu: a prefix decode of `rest`.
fn varu(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok((value, consumed)) = decode_var_u32(payload) else {
        return Ok(Decided::Reject);
    };
    let mut buf = [0u8; 5];
    let n = encode_var_u32(value, &mut buf).map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        buf.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        consumed,
    )?;
    let mut out = OutputWriter::new();
    out.u32(value);
    out.u32(u32_of(consumed)?);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x02` vari: a prefix decode of `rest`.
fn vari(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok((value, consumed)) = decode_var_i32(payload) else {
        return Ok(Decided::Reject);
    };
    let mut buf = [0u8; 5];
    let n = encode_var_i32(value, &mut buf).map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        buf.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        consumed,
    )?;
    let mut out = OutputWriter::new();
    out.i32(value);
    out.u32(u32_of(consumed)?);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// The primitive kinds of `0x03`.
const PRIMITIVE_KINDS: u8 = 8;
const KIND_VAR_BYTES: u8 = 6;

/// A decoded `0x03` value.
enum Primitive<'a> {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I32(i32),
    Bool(bool),
    VarBytes(&'a [u8]),
    Tick(i64),
}

fn read_primitive<'a>(kind: u8, max: u32, r: &mut Reader<'a>) -> Result<Primitive<'a>, CodecError> {
    Ok(match kind {
        0 => Primitive::U8(r.read_u8()?),
        1 => Primitive::U16(r.read_u16()?),
        2 => Primitive::U32(r.read_u32()?),
        3 => Primitive::U64(r.read_u64()?),
        4 => Primitive::I32(r.read_i32()?),
        5 => Primitive::Bool(r.read_bool()?),
        KIND_VAR_BYTES => Primitive::VarBytes(r.read_var_bytes(max)?),
        _ => Primitive::Tick(r.read_tick_plus_one()?),
    })
}

/// The largest canonical encoding of a fixed-width primitive or a varint.
const MAX_FIXED_PRIMITIVE: usize = 8;

/// `0x03` primitives: kind u8, max u32 (var_bytes only), bytes `rest`; a prefix decode.
fn primitives(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let head = (|| -> Result<(u8, u32), ParseError> {
        let kind = p.enum_u8(PRIMITIVE_KINDS)?;
        let max = if kind == KIND_VAR_BYTES { p.u32()? } else { 0 };
        Ok((kind, max))
    })();
    let Ok((kind, max)) = head else {
        return Ok(Decided::Reject);
    };
    let bytes = p.rest();
    let mut r = Reader::new(bytes);
    let Ok(value) = read_primitive(kind, max, &mut r) else {
        return Ok(Decided::Reject);
    };
    let consumed = r.position();
    let mut out = OutputWriter::new();
    let mut fixed = [0u8; MAX_FIXED_PRIMITIVE];
    let mut w = Writer::new(&mut fixed);
    let rt = |_: CodecError| HarnessError::RoundTrip;
    match value {
        Primitive::U8(v) => {
            out.u8(v);
            w.write_u8(v).map_err(rt)?;
        }
        Primitive::U16(v) => {
            out.u16(v);
            w.write_u16(v).map_err(rt)?;
        }
        Primitive::U32(v) => {
            out.u32(v);
            w.write_u32(v).map_err(rt)?;
        }
        Primitive::U64(v) => {
            out.u64(v);
            w.write_u64(v).map_err(rt)?;
        }
        Primitive::I32(v) => {
            out.i32(v);
            w.write_i32(v).map_err(rt)?;
        }
        Primitive::Bool(v) => {
            out.bool(v);
            w.write_bool(v).map_err(rt)?;
        }
        Primitive::Tick(v) => {
            out.i64(v);
            w.write_tick_plus_one(v).map_err(rt)?;
        }
        Primitive::VarBytes(v) => {
            out.bytes(v)?;
            // The varU length then the bytes: the input's prefix exactly when canonical.
            let mut again = vec![0u8; consumed];
            let mut vw = Writer::new(&mut again);
            vw.write_var_bytes(v, max).map_err(rt)?;
            round_trip(vw.written().map_err(rt)?, bytes, consumed)?;
        }
    }
    if !w.is_empty() {
        round_trip(w.written().map_err(rt)?, bytes, consumed)?;
    }
    out.u32(u32_of(consumed)?);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// The longest run or row encoding: a mask and 32 items, each a varint of at most 5 bytes.
const MAX_RUN_BYTES: usize = 5 * (1 + MAX_ITEMS);

/// A run or row's item count: 0..=32.
fn item_count(p: &mut PayloadReader<'_>) -> Result<usize, ParseError> {
    let count = usize::try_from(p.u32()?).map_err(|_| ParseError::OutOfDomain)?;
    if count > MAX_ITEMS {
        return Err(ParseError::OutOfDomain);
    }
    Ok(count)
}

fn items_output(items: &[i32], consumed: usize) -> Result<Decided, HarnessError> {
    let mut out = OutputWriter::new();
    out.count(items.len())?;
    for v in items {
        out.i32(*v);
    }
    out.u32(u32_of(consumed)?);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x04` runs: count u32 (0..=32), bytes `rest`; a prefix decode.
fn runs(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let count = match item_count(&mut p) {
        Ok(c) => c,
        Err(e) => return Ok(e.into()),
    };
    let bytes = p.rest();
    let mut r = Reader::new(bytes);
    let mut items = vec![0i32; count];
    if decode_run(&VarI32Codec, &mut r, &mut items).is_err() {
        return Ok(Decided::Reject);
    }
    let consumed = r.position();
    // Re-encoding is canonical; decoding it gives the same items.
    let mut buf = [0u8; MAX_RUN_BYTES];
    let mut w = Writer::new(&mut buf);
    netcore_proto::base::runs::encode_run(&VarI32Codec, &mut w, &items)
        .map_err(|_| HarnessError::RoundTrip)?;
    let mut again = vec![0i32; count];
    decode_run(
        &VarI32Codec,
        &mut Reader::new(w.written().map_err(|_| HarnessError::RoundTrip)?),
        &mut again,
    )
    .map_err(|_| HarnessError::RoundTrip)?;
    if again != items {
        return Err(HarnessError::RoundTrip);
    }
    items_output(&items, consumed)
}

/// A parsed `0x05` payload: the item count, the previous row, and the bytes.
type RowsHead<'a> = (usize, Option<Vec<i32>>, &'a [u8]);

/// `0x05` rows: count u32 (0..=32), prev opt [i32] (exactly count items), bytes `rest`.
fn rows(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let parsed = (|| -> Result<RowsHead<'_>, ParseError> {
        let count = item_count(&mut p)?;
        let prev = if p.present()? {
            let n = p.list_count(4)?;
            let mut prev = Vec::with_capacity(n);
            for _ in 0..n {
                prev.push(p.i32()?);
            }
            if n != count {
                return Err(ParseError::OutOfDomain);
            }
            Some(prev)
        } else {
            None
        };
        Ok((count, prev, p.rest()))
    })();
    let Ok((count, prev, bytes)) = parsed else {
        return Ok(Decided::Reject);
    };
    let mut r = Reader::new(bytes);
    let mut items = vec![0i32; count];
    if decode_row(&VarI32Codec, &mut r, &mut items, prev.as_deref()).is_err() {
        return Ok(Decided::Reject);
    }
    let consumed = r.position();
    let mut buf = [0u8; MAX_RUN_BYTES];
    let mut w = Writer::new(&mut buf);
    encode_row(&VarI32Codec, &mut w, &items, prev.as_deref())
        .map_err(|_| HarnessError::RoundTrip)?;
    let mut again = vec![0i32; count];
    decode_row(
        &VarI32Codec,
        &mut Reader::new(w.written().map_err(|_| HarnessError::RoundTrip)?),
        &mut again,
        prev.as_deref(),
    )
    .map_err(|_| HarnessError::RoundTrip)?;
    if again != items {
        return Err(HarnessError::RoundTrip);
    }
    items_output(&items, consumed)
}

/// `0x06` sealed_header: bytes `rest`.
fn sealed_header(payload: &[u8]) -> Decided {
    let Ok(h) = read_sealed_header(payload) else {
        return Decided::Reject;
    };
    let mut out = OutputWriter::new();
    out.u8(h.type_byte());
    out.u64(h.counter());
    Decided::Accept(Accepted::decoder(out.finish()))
}

/// `0x07` connect_request: bytes `rest`, the whole datagram including type byte 0.
fn connect_request(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(req) = ConnectRequest::decode(payload) else {
        return Ok(Decided::Reject);
    };
    let mut again = vec![0u8; req.encoded_len()];
    let n = req
        .encode(&mut again)
        .map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        again.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        payload.len(),
    )?;
    let mut out = OutputWriter::new();
    out.u32(req.protocol_id());
    out.u32(req.expires_at());
    out.fixed(req.nonce());
    out.bytes(req.sealed_token())?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// The token fields (`0x08`, `0x09`): clientId, addresses [bytes], c2sKey, s2cKey,
/// userData bytes.
fn token_output(t: &TokenPrivate<'_>) -> Result<Decided, HarnessError> {
    let mut out = OutputWriter::new();
    out.u32(t.client_id());
    out.count(1)?;
    out.bytes(t.address())?;
    out.fixed(t.c2s_key().as_bytes());
    out.fixed(t.s2c_key().as_bytes());
    out.bytes(t.user_data())?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x08` token_plaintext: bytes `rest`, through `decode_token_plaintext`. The decoder
/// takes the whole input (trailing bytes are refused), so `consumed` is its length; the
/// re-encoding is the issuer's own encoder.
fn token_plaintext(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut scratch = TokenScratch::new();
    let Ok(t) = decode_token_plaintext(payload, &mut scratch) else {
        return Ok(Decided::Reject);
    };
    let fields = TokenFields {
        client_id: t.client_id(),
        address: t.address(),
        c2s_key: t.c2s_key(),
        s2c_key: t.s2c_key(),
        user_data: t.user_data(),
    };
    let mut again = TokenScratch::new();
    let encoded =
        encode_token_plaintext(&fields, &mut again).map_err(|_| HarnessError::RoundTrip)?;
    round_trip(encoded, payload, payload.len())?;
    token_output(&t)
}

/// `0x09` token_open_random: nonce, protocolId u32, expiresAt u32, expected_address
/// `bytes`, sealed `rest` (88..=1024), opened under the pinned test key.
fn token_open_random(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let parsed = (|| -> Result<_, ParseError> {
        let nonce: [u8; 12] = p.fixed()?;
        let protocol_id = p.u32()?;
        let expires_at = p.u32()?;
        let expected = p.bytes()?;
        let sealed = p.rest();
        if !(SEALED_TOKEN_MIN..=SEALED_TOKEN_MAX).contains(&sealed.len()) {
            return Err(ParseError::OutOfDomain);
        }
        Ok((nonce, protocol_id, expires_at, expected, sealed))
    })();
    let Ok((nonce, protocol_id, expires_at, expected, sealed)) = parsed else {
        return Ok(Decided::Reject);
    };
    let Ok(request) = ConnectRequest::new(protocol_id, expires_at, nonce, sealed) else {
        return Ok(Decided::Reject);
    };
    let key = Key::from_bytes(PINNED_TOKEN_KEY);
    let mut scratch = TokenScratch::new();
    match open_token(
        &key,
        &TimelyRequest::untimed(&request),
        expected,
        &mut scratch,
    ) {
        Ok(t) => token_output(&t),
        Err(_) => Ok(Decided::Reject),
    }
}

/// `0x0A` client_token: bytes `rest`; the decoder implements protocolId 0x4d500001 only.
fn client_token(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(t) = ClientToken::decode(payload, PROTOCOL_ID) else {
        return Ok(Decided::Reject);
    };
    let mut again = vec![0u8; t.encoded_len()];
    let n = t.encode(&mut again).map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        again.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        payload.len(),
    )?;
    let mut out = OutputWriter::new();
    out.u32(t.protocol_id());
    out.u32(t.client_id());
    out.u32(t.expires_at());
    out.fixed(t.nonce());
    out.bytes(t.sealed_token())?;
    out.count(1)?;
    out.bytes(t.address())?;
    out.fixed(t.c2s_key().as_bytes());
    out.fixed(t.s2c_key().as_bytes());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x0B` reliable_packet_decode: Data steps 8 and 10 exactly as `receive` applies them.
fn reliable_packet(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok((header, messages)) = parse_packet(payload) else {
        return Ok(Decided::Reject);
    };
    let mut decoded = Vec::new();
    for m in messages {
        match m {
            Ok(m) => decoded.push(m),
            Err(_) => return Ok(Decided::Reject),
        }
    }
    // The packet is the whole plaintext, so `consumed` is its length. A re-encoding longer
    // than the input does not fit `again`, which is a mismatch too.
    let mut again = vec![0u8; payload.len()];
    let n = encode_packet(&header, &decoded, &mut again).map_err(|_| HarnessError::RoundTrip)?;
    round_trip(
        again.get(..n).ok_or(HarnessError::RoundTrip)?,
        payload,
        payload.len(),
    )?;
    let mut out = OutputWriter::new();
    out.u16(header.seq);
    out.u16(header.ack);
    out.u32(header.ack_bits);
    out.count(decoded.len())?;
    for m in decoded {
        match m {
            Message::Unreliable(bytes) => {
                out.u8(0);
                out.bytes(bytes)?;
            }
            Message::Fragment {
                id,
                chunk,
                is_final,
            } => {
                out.u8(if is_final { 2 } else { 1 });
                out.u32(id);
                out.bytes(chunk)?;
            }
        }
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

// ------------------------------------------------------------------------------------
// traces

fn engine_failure(e: EngineError) -> Result<Decided, HarnessError> {
    match e {
        EngineError::OutOfDomain => Ok(Decided::Reject),
        EngineError::HarnessFailure => Err(HarnessError::Engine),
    }
}

/// `0x0C` replay_ops.
fn replay_ops(payload: &[u8]) -> Decided {
    let Ok(ops) = traces::parse_replay_ops(payload) else {
        return Decided::Reject;
    };
    let results = engine::run_replay_ops(&ops);
    let (output, marks) = traces::encode_replay_results(&results);
    Decided::Accept(Accepted {
        output,
        marks,
        codes: results.iter().map(|b| u8::from(*b)).collect(),
    })
}

/// `0x0D` reliable_receiver_trace.
fn receiver_trace(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(trace) = traces::parse_receiver_trace(payload) else {
        return Ok(Decided::Reject);
    };
    let results = match engine::run_receiver_trace(&trace) {
        Ok(r) => r,
        Err(e) => return engine_failure(e),
    };
    let (output, marks) = traces::encode_receiver_results(&results)?;
    let codes = results
        .iter()
        .map(|r| match r {
            ReceiverResult::TxOk => 0,
            ReceiverResult::TxFatal => 1,
            ReceiverResult::IgnoreAfterAuth(_) => 3,
            ReceiverResult::Accept(_) => 4,
            ReceiverResult::Fatal => 5,
        })
        .collect();
    Ok(Decided::Accept(Accepted {
        output,
        marks,
        codes,
    }))
}

/// `0x0E` conn_trace.
fn conn_trace(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(trace) = traces::parse_conn_trace(payload) else {
        return Ok(Decided::Reject);
    };
    let output = match engine::run_conn_trace(&trace) {
        Ok(o) => o,
        Err(e) => return engine_failure(e),
    };
    let codes = output
        .results
        .iter()
        .map(|r| traces::conn_code_byte(r.code))
        .collect();
    let (bytes, marks) = traces::encode_conn_output(&output)?;
    Ok(Decided::Accept(Accepted {
        output: bytes,
        marks,
        codes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review C5: the re-encoding check rejects a re-encoding that differs from the input in
    /// any one byte, so a harness whose check were removed (or always passed) fails here.
    /// Each re-encoding is the real one: `encode_packet` of a parsed 0x0B packet and
    /// `encode_token_plaintext` of a decoded 0x08 plaintext.
    #[test]
    fn round_trip_refuses_a_one_byte_mutated_re_encoding() {
        let packet: &[u8] = &[1, 0, 2, 0, 3, 0, 0, 0, 0, 2, 0xC1, 0xC2, 2, 5, 1, 0xA1];
        let (header, messages) = parse_packet(packet).expect("a canonical packet");
        let decoded: Vec<Message<'_>> = messages.map(|m| m.expect("a canonical message")).collect();
        let mut packet_again = vec![0u8; packet.len()];
        let n = encode_packet(&header, &decoded, &mut packet_again).expect("fits");
        assert_eq!(n, packet.len());

        let mut token = vec![1, 2, 3, 4, 1, 1, 0x7F];
        token.extend([0x11; 32]);
        token.extend([0x22; 32]);
        token.extend([2, 0xE1, 0xE2]);
        let mut scratch = TokenScratch::new();
        let t = decode_token_plaintext(&token, &mut scratch).expect("a canonical token");
        let fields = TokenFields {
            client_id: t.client_id(),
            address: t.address(),
            c2s_key: t.c2s_key(),
            s2c_key: t.s2c_key(),
            user_data: t.user_data(),
        };
        let mut again = TokenScratch::new();
        let token_again = encode_token_plaintext(&fields, &mut again)
            .expect("encodes")
            .to_vec();

        for (input, encoded) in [(packet, &packet_again[..]), (&token[..], &token_again[..])] {
            assert_eq!(round_trip(encoded, input, input.len()), Ok(()));
            for i in 0..encoded.len() {
                let mut mutated = encoded.to_vec();
                mutated[i] ^= 0x01;
                assert_eq!(
                    round_trip(&mutated, input, input.len()),
                    Err(HarnessError::RoundTrip),
                    "byte {i}"
                );
            }
            // One byte short and one byte long are mismatches too.
            assert_eq!(
                round_trip(&encoded[..encoded.len() - 1], input, input.len()),
                Err(HarnessError::RoundTrip)
            );
            let mut longer = encoded.to_vec();
            longer.push(0);
            assert_eq!(
                round_trip(&longer, input, input.len()),
                Err(HarnessError::RoundTrip)
            );
        }
        // And through the handlers: both inputs accept, so their checks pass on canonical bytes.
        assert_eq!(
            honest_class(Target::ReliablePacketDecode, packet),
            Ok(Class::Accept)
        );
        assert_eq!(
            honest_class(Target::TokenPlaintext, &token),
            Ok(Class::Accept)
        );
    }
}
