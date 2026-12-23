//! Dispatch of the non-trace C8 categories to the Rust implementation (CONTRACTS.md C8
//! table). Each reads its record's `in` strictly and returns what Rust computes, in the C8
//! JSON form, so the runner compares it with the record's `out` by structure.

use core::num::NonZeroU32;

use netcore_proto::base::codec::{Reader, decode_var_i32, decode_var_u32};
use netcore_proto::base::fixed::{Fx, SimFault};
use netcore_proto::base::hash::{fnv1a32, fnv1a32_seeded};
use netcore_proto::base::rng::Xoshiro128ss;
use netcore_proto::base::runs::{MAX_ITEMS, VarI32Codec, decode_row, decode_run};
use netcore_proto::reliable::{Message, parse_packet, seq_diff};
use netcore_proto::token::{
    ClientToken, TimelyRequest, TokenPrivate, TokenScratch, decode_token_plaintext, open_token,
    seal_token,
};
use netcore_proto::wire::test_hooks::{aead_open_in_place, aead_seal_in_place};
use netcore_proto::wire::{
    ConnectRequest, HEADER_LEN, Key, PacketType, TAG_LEN, read_sealed_header, seal_packet,
};
use netcore_vectors::VectorError;
use netcore_vectors::c8::{self, FxOp, PROTOCOL_ID};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::json::{MAX_HEX_BYTES, Obj, R, array_v, dec, err, hex, int_v, item, obj, uint_v};

/// What Rust made of one record.
#[derive(Clone, Debug, PartialEq)]
pub enum Actual {
    /// An output, in the C8 JSON form.
    Out(Value),
    /// A decode failure or a refused operation.
    Reject,
    /// A sim fault.
    Fault,
    /// A `ts_only` row whose operand Rust's type refused, as C8 requires.
    TsOnlyRefused,
    /// The record parsed, but this branch cannot compute it yet; the reason says why.
    Deferred(&'static str),
}

/// Why `fx_digest` values are not compared here.
pub const DIGEST_ELSEWHERE: &str =
    "digest values are recomputed by the nightly digests check (tests/digests.rs, WP2)";

/// Dispatches a non-trace record. `None` for a category this module does not hold.
pub fn dispatch(category: &str, input: &Value, ts_only: bool) -> Option<R<Actual>> {
    let r = match category {
        "varint" => varint(input),
        "primitives" => primitives(input),
        "aead" => aead(input),
        "seq_diff" => seq_diff_rec(input),
        "sealed_header" => sealed_header(input),
        "seal_packet" => seal_packet_rec(input),
        "connect_request" => connect_request(input),
        "token" => token(input),
        "client_token" => client_token(input),
        "reliable_packet" => reliable_packet(input),
        "runs" => runs(input),
        "fx" => fx(input, ts_only),
        "fx_digest" => fx_digest(input),
        "rng" => rng(input, ts_only),
        "fnv" => fnv(input),
        other => {
            return super::arena::dispatch(other, input)
                .or_else(|| super::lockstep::dispatch(other, input))
                .or_else(|| super::replication::dispatch(other, input));
        }
    };
    Some(r)
}

/// A `ts_only` row is only legal in `fx` and `rng`.
pub fn takes_ts_only(category: &str) -> bool {
    matches!(category, "fx" | "rng")
}

fn varint(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let op = o.choice("op", &["var_u", "var_i"])?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let r = if op == 0 {
        decode_var_u32(&bytes).map(|(v, c)| (Value::from(v), c))
    } else {
        decode_var_i32(&bytes).map(|(v, c)| (Value::from(v), c))
    };
    Ok(match r {
        Ok((value, consumed)) => {
            Actual::Out(obj([("value", value), ("consumed", Value::from(consumed))]))
        }
        Err(_) => Actual::Reject,
    })
}

const PRIMITIVE_KINDS: [&str; 8] = [
    "u8",
    "u16",
    "u32",
    "u64",
    "i32",
    "bool",
    "var_bytes",
    "tick_plus_one",
];

fn primitives(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let kind = o.choice("kind", &PRIMITIVE_KINDS)?;
    // `max` belongs to var_bytes only; finish() refuses it on any other kind.
    let max = if kind == 6 {
        Some(o.uint::<u32>("max")?)
    } else {
        None
    };
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut r = Reader::new(&bytes);
    let value = match (kind, max) {
        (0, _) => r.read_u8().map(Value::from),
        (1, _) => r.read_u16().map(Value::from),
        (2, _) => r.read_u32().map(Value::from),
        (3, _) => r.read_u64().map(dec),
        (4, _) => r.read_i32().map(Value::from),
        (5, _) => r.read_bool().map(Value::from),
        (6, Some(max)) => r.read_var_bytes(max).map(hex),
        _ => r.read_tick_plus_one().map(Value::from),
    };
    Ok(match value {
        Ok(value) => Actual::Out(obj([
            ("value", value),
            ("consumed", Value::from(r.position())),
        ])),
        Err(_) => Actual::Reject,
    })
}

fn aead(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let op = o.choice("op", &["seal", "open"])?;
    let key = Key::from_bytes(o.hex_n::<32>("key")?);
    let nonce = o.hex_n::<12>("nonce")?;
    let aad = o.hex("aad", MAX_HEX_BYTES)?;
    let mut bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    if op == 0 {
        return Ok(match aead_seal_in_place(&key, &nonce, &aad, &mut bytes) {
            Ok(tag) => {
                bytes.extend_from_slice(&tag);
                Actual::Out(obj([("bytes", hex(&bytes))]))
            }
            Err(_) => Actual::Reject,
        });
    }
    // open: `bytes` is ciphertext ‖ tag; one shorter than a tag cannot authenticate.
    let Some(split) = bytes.len().checked_sub(TAG_LEN) else {
        return Ok(Actual::Reject);
    };
    let tag_bytes = bytes.split_off(split);
    let Ok(tag) = <[u8; TAG_LEN]>::try_from(tag_bytes.as_slice()) else {
        return Ok(Actual::Reject);
    };
    Ok(
        match aead_open_in_place(&key, &nonce, &aad, &mut bytes, &tag) {
            Ok(()) => Actual::Out(obj([("bytes", hex(&bytes))])),
            Err(_) => Actual::Reject,
        },
    )
}

fn seq_diff_rec(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let a = o.uint::<u16>("a")?;
    let b = o.uint::<u16>("b")?;
    o.finish()?;
    Ok(Actual::Out(obj([("d", Value::from(seq_diff(a, b)))])))
}

fn sealed_header(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    Ok(match read_sealed_header(&bytes) {
        Ok(h) => Actual::Out(obj([
            ("type", Value::from(h.type_byte())),
            ("counter", dec(h.counter())),
        ])),
        Err(_) => Actual::Reject,
    })
}

fn seal_packet_rec(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let ty_path = o.path_of("type");
    let ty = o.uint::<u8>("type")?;
    let Some(sealed_type) = PacketType::from_byte(ty).and_then(PacketType::sealed) else {
        return err(
            &ty_path,
            VectorError::OutOfRange,
            format!("type {ty} is not 1–4"),
        );
    };
    let protocol_id = o.uint::<u32>("protocolId")?;
    let counter = o.dec("counter")?;
    let key = Key::from_bytes(o.hex_n::<32>("key")?);
    let plaintext = o.hex("plaintext", MAX_HEX_BYTES)?;
    o.finish()?;
    let len = plaintext.len();
    let mut buf = vec![0u8; HEADER_LEN + len + TAG_LEN];
    if let Some(dst) = buf.get_mut(HEADER_LEN..HEADER_LEN + len) {
        dst.copy_from_slice(&plaintext);
    }
    Ok(
        match seal_packet(sealed_type, protocol_id, counter, &key, &mut buf, len) {
            Ok(n) => match buf.get(..n) {
                Some(d) => Actual::Out(obj([("datagram", hex(d))])),
                None => Actual::Reject,
            },
            Err(_) => Actual::Reject,
        },
    )
}

fn connect_request(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    Ok(match ConnectRequest::decode(&bytes) {
        Ok(cr) => Actual::Out(obj([
            ("protocolId", Value::from(cr.protocol_id())),
            ("expiresAt", Value::from(cr.expires_at())),
            ("nonce", hex(cr.nonce())),
            ("sealedToken", hex(cr.sealed_token())),
        ])),
        Err(_) => Actual::Reject,
    })
}

/// The C8 token fields of an opened or decoded token.
fn token_fields(t: &TokenPrivate<'_>) -> Value {
    obj([
        ("clientId", Value::from(t.client_id())),
        ("addresses", Value::Array(vec![hex(t.address())])),
        ("c2sKey", hex(t.c2s_key().as_bytes())),
        ("s2cKey", hex(t.s2c_key().as_bytes())),
        ("userData", hex(t.user_data())),
    ])
}

fn token(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let op = o.choice("op", &["decode", "seal", "open"])?;
    let mut scratch = TokenScratch::new();
    match op {
        0 => {
            let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
            o.finish()?;
            Ok(match decode_token_plaintext(&bytes, &mut scratch) {
                Ok(t) => Actual::Out(token_fields(&t)),
                Err(_) => Actual::Reject,
            })
        }
        1 => {
            let key = Key::from_bytes(o.hex_n::<32>("key")?);
            let nonce = o.hex_n::<12>("nonce")?;
            let protocol_id = o.uint::<u32>("protocolId")?;
            let expires_at = o.uint::<u32>("expiresAt")?;
            let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
            o.finish()?;
            let mut out = vec![0u8; bytes.len() + TAG_LEN];
            Ok(
                match seal_token(&key, &nonce, protocol_id, expires_at, &bytes, &mut out) {
                    Ok(n) => match out.get(..n) {
                        Some(s) => Actual::Out(obj([("sealed", hex(s))])),
                        None => Actual::Reject,
                    },
                    Err(_) => Actual::Reject,
                },
            )
        }
        _ => {
            let key = Key::from_bytes(o.hex_n::<32>("key")?);
            let nonce = o.hex_n::<12>("nonce")?;
            let protocol_id = o.uint::<u32>("protocolId")?;
            let expires_at = o.uint::<u32>("expiresAt")?;
            let expected = o.hex("expected_address", MAX_HEX_BYTES)?;
            let sealed = o.hex("sealed", MAX_HEX_BYTES)?;
            o.finish()?;
            // The request is built through C4's untimed constructor: no op takes a time.
            let Ok(request) = ConnectRequest::new(protocol_id, expires_at, nonce, &sealed) else {
                return Ok(Actual::Reject);
            };
            let timely = TimelyRequest::untimed(&request);
            Ok(match open_token(&key, &timely, &expected, &mut scratch) {
                Ok(t) => Actual::Out(token_fields(&t)),
                Err(_) => Actual::Reject,
            })
        }
    }
}

fn client_token(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    // The decoder implements protocolId 0x4d500001 only (C9 0x0A).
    Ok(match ClientToken::decode(&bytes, PROTOCOL_ID) {
        Ok(t) => Actual::Out(obj([
            ("protocolId", Value::from(t.protocol_id())),
            ("clientId", Value::from(t.client_id())),
            ("expiresAt", Value::from(t.expires_at())),
            ("nonce", hex(t.nonce())),
            ("sealed", hex(t.sealed_token())),
            ("addresses", Value::Array(vec![hex(t.address())])),
            ("c2sKey", hex(t.c2s_key().as_bytes())),
            ("s2cKey", hex(t.s2c_key().as_bytes())),
        ])),
        Err(_) => Actual::Reject,
    })
}

fn reliable_packet(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    // Data steps 8 and 10, exactly as `receive` runs them (C9 0x0B).
    let Ok((header, messages)) = parse_packet(&bytes) else {
        return Ok(Actual::Reject);
    };
    let mut out = Vec::new();
    for m in messages {
        let Ok(m) = m else {
            return Ok(Actual::Reject);
        };
        out.push(match m {
            Message::Unreliable(b) => obj([("kind", "unreliable".into()), ("bytes", hex(b))]),
            Message::Fragment {
                id,
                chunk,
                is_final,
            } => obj([
                ("kind", if is_final { "final" } else { "fragment" }.into()),
                ("id", Value::from(id)),
                ("bytes", hex(chunk)),
            ]),
        });
    }
    Ok(Actual::Out(obj([
        ("seq", Value::from(header.seq)),
        ("ack", Value::from(header.ack)),
        ("ackBits", Value::from(header.ack_bits)),
        ("messages", Value::Array(out)),
    ])))
}

/// `runs`, with the C9 test item codec (an i32 as `varI`). A count above 32, or a `prev`
/// not exactly `count` items long, is outside the C9 domain: a reject.
fn runs(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let kind = o.choice("kind", &["run", "row"])?;
    let count = o.uint::<u32>("count")?;
    // `prev` belongs to rows only; finish() refuses it on a run.
    let prev = match (kind == 1).then(|| o.opt("prev")).flatten() {
        None => None,
        Some((v, p)) => {
            let arr = array_v(v, &p)?;
            let items = arr
                .iter()
                .enumerate()
                .map(|(i, x)| int_v::<i32>(x, &item(&p, i)))
                .collect::<R<Vec<i32>>>()?;
            Some(items)
        }
    };
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let Ok(count) = usize::try_from(count) else {
        return Ok(Actual::Reject);
    };
    if count > MAX_ITEMS || prev.as_ref().is_some_and(|p| p.len() != count) {
        return Ok(Actual::Reject);
    }
    let mut items = vec![0i32; count];
    let mut r = Reader::new(&bytes);
    let decoded = if kind == 0 {
        decode_run(&VarI32Codec, &mut r, &mut items)
    } else {
        decode_row(&VarI32Codec, &mut r, &mut items, prev.as_deref())
    };
    Ok(match decoded {
        Ok(()) => Actual::Out(obj([
            (
                "items",
                Value::Array(items.into_iter().map(Value::from).collect()),
            ),
            ("consumed", Value::from(r.position())),
        ])),
        Err(_) => Actual::Reject,
    })
}

/// `fx`: operands per the op's arity; a `ts_only` row must hold an operand no i32 can.
fn fx(input: &Value, ts_only: bool) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let op_path = o.path_of("op");
    let names: Vec<&str> = FxOp::ALL.iter().map(|op| op.name()).collect();
    let i = o.choice("op", &names)?;
    let Some(&op) = FxOp::ALL.get(i) else {
        return err(&op_path, VectorError::UnknownEnum, "op");
    };
    let mut refused = false;
    let mut operands = [0i32; 3];
    for (slot, name) in operands.iter_mut().zip(["a", "b", "c"]).take(op.arity()) {
        let (v, p) = o.req(name)?;
        if ts_only {
            // C8 ts_only: the Rust type must refuse the operand.
            refused |= int_v::<i32>(v, &p).is_err();
        } else {
            *slot = int_v::<i32>(v, &p)?;
        }
    }
    o.finish()?;
    if ts_only {
        return ts_only_verdict(refused, "in", "every operand fits i32");
    }
    let [a, b, c] = operands;
    let r: Result<i32, SimFault> = match op {
        FxOp::Add => Ok((Fx(a) + Fx(b)).0),
        FxOp::Sub => Ok((Fx(a) - Fx(b)).0),
        FxOp::Neg => Ok((-Fx(a)).0),
        FxOp::FromInt => Ok(Fx::from_int(a).0),
        FxOp::ToInt => Ok(Fx(a).to_int()),
        FxOp::Mul => Ok(Fx(a).mul(Fx(b)).0),
        FxOp::Div => Fx(a).div(Fx(b)).map(|f| f.0),
        FxOp::Ratio => Fx::ratio(a, b).map(|f| f.0),
        FxOp::Sqrt => Fx(a).sqrt().map(|f| f.0),
        FxOp::Abs => Ok(Fx(a).abs().0),
        FxOp::Clamp => Fx(a).clamp(Fx(b), Fx(c)).map(|f| f.0),
    };
    Ok(match r {
        Ok(r) => Actual::Out(obj([("r", Value::from(r))])),
        Err(_) => Actual::Fault,
    })
}

/// `fx_digest`: the (op, domain) pair must be one of C8's nine; the value is the nightly
/// digests check's to compare.
fn fx_digest(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let ops: Vec<&str> = c8::DIGESTS.iter().map(|(op, _)| *op).collect();
    let op = o.choice("op", &ops)?;
    let domain_path = o.path_of("domain");
    let domain = o.choice("domain", &["exhaustive", "sampled"])?;
    o.finish()?;
    let want = c8::DIGESTS.get(op).map(|(_, d)| *d);
    let got = ["exhaustive", "sampled"].get(domain).copied();
    if want != got {
        return err(
            &domain_path,
            VectorError::OutOfRange,
            format!("C8 pairs this op with {want:?}"),
        );
    }
    Ok(Actual::Deferred(DIGEST_ELSEWHERE))
}

/// The most draws one `rng` record may ask for: rng-c draws 2²⁰, and the cap keeps a
/// hostile `n` from running the runner for hours.
const MAX_DRAWS: u32 = 1 << 24;

/// `rng`; a `ts_only` row must hold a seed no u32 can or a bound no `NonZeroU32` can.
fn rng(input: &Value, ts_only: bool) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let op = o.choice("op", &["seed", "next", "int"])?;
    let mut refused = false;
    // A seed, or (next and int only) a raw state: the reference-output anchor.
    let g = if op != 0 && o.has("state") {
        let (arr, p) = o.array("state")?;
        let words = arr
            .iter()
            .enumerate()
            .map(|(i, x)| uint_v::<u32>(x, &item(&p, i)))
            .collect::<R<Vec<u32>>>()?;
        let Ok(s) = <[u32; 4]>::try_from(words) else {
            return err(&p, VectorError::OutOfRange, "state is four u32");
        };
        Some(Xoshiro128ss { s })
    } else {
        let (v, p) = o.req("seed")?;
        if ts_only {
            let seed = uint_v::<u32>(v, &p).ok();
            refused |= seed.is_none();
            seed.map(Xoshiro128ss::seed)
        } else {
            Some(Xoshiro128ss::seed(uint_v::<u32>(v, &p)?))
        }
    };
    let mut bound = None;
    let mut n = 0u32;
    if op == 2 {
        let (v, p) = o.req("bound")?;
        bound = uint_v::<u32>(v, &p).ok().and_then(NonZeroU32::new);
        if ts_only {
            refused |= bound.is_none();
        } else if bound.is_none() {
            return err(&p, VectorError::OutOfRange, "bound is 1..=2^32-1");
        }
    }
    if op != 0 {
        let n_path = o.path_of("n");
        n = o.uint::<u32>("n")?;
        if n > MAX_DRAWS {
            return err(
                &n_path,
                VectorError::OverLimit,
                format!("over {MAX_DRAWS} draws"),
            );
        }
    }
    o.finish()?;
    if ts_only {
        return ts_only_verdict(refused, "in", "the seed fits u32 and the bound NonZeroU32");
    }
    let Some(mut g) = g else {
        return err("in.seed", VectorError::OutOfRange, "no generator");
    };
    if op == 0 {
        let state = g.s.iter().copied().map(Value::from).collect();
        return Ok(Actual::Out(obj([("state", Value::Array(state))])));
    }
    let mut draw = || match bound {
        Some(b) => g.int(b),
        None => g.next(),
    };
    // values when n ≤ 64, otherwise sha256 over the u32le outputs (C8 rng).
    if n <= 64 {
        let values = (0..n).map(|_| Value::from(draw())).collect();
        return Ok(Actual::Out(obj([("values", Value::Array(values))])));
    }
    let mut h = Sha256::new();
    for _ in 0..n {
        h.update(draw().to_le_bytes());
    }
    Ok(Actual::Out(obj([("sha256", hex(&h.finalize()))])))
}

fn fnv(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let seed = match o.opt("seed") {
        None => None,
        Some((v, p)) => Some(uint_v::<u32>(v, &p)?),
    };
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let h = match seed {
        None => fnv1a32(&bytes),
        Some(seed) => fnv1a32_seeded(seed, &bytes),
    };
    Ok(Actual::Out(obj([("h", Value::from(h))])))
}

fn ts_only_verdict(refused: bool, path: &str, why: &str) -> R<Actual> {
    if refused {
        Ok(Actual::TsOnlyRefused)
    } else {
        err(path, VectorError::TsOnlyConstructible, why)
    }
}
