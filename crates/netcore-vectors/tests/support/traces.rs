//! The trace categories (`replay`, `receiver_trace`, `handshake_trace`): C8 JSON in, the
//! C9 trace engine's parsed-trace types out, and the engine's results back to C8 JSON.
//!
//! The engine has one home, netcore-difftest (CONTRACTS.md C9 › Trace engine, owned by
//! WP10), reached through [`Engine`] so the runner's own reading and comparison can be
//! tested against a scripted engine before WP10's lands.
//!
//! A value outside a C9 field's stated domain (a `tx` count of 0, a fifth token, a source
//! above 3) is a trace reject, as C9 › Parsing makes it for the binary layouts; the JSON
//! reader judges it before the engine runs. A wrong type or width is a record error.

use netcore_difftest::engine::{
    self, AddressPhase, Choice, ClientState, ConnCode, ConnEvent, ConnOutput, ConnTrace,
    DeliveryKind, EngineError, InitState, KeyDir, ReceiverEvent, ReceiverResult, ReceiverTrace,
    ReplayOp, RxOutcome, TraceToken, TraceTransmit, WindowState,
};
use netcore_vectors::VectorError;
use serde_json::Value;

use super::categories::Actual;
use super::json::{MAX_HEX_BYTES, Obj, R, dec, err, hex, item, obj};

/// The receive direction's largest maximum (C9 `0x0D`, `0x0E`: ≤ 2²⁰).
const MAX_MESSAGE: u32 = 1 << 20;
/// Unwrapped seqs, Unix ms and the receiver trace's n stay below 2⁵³ (C9 Encoding rules).
const LIMIT_53: u64 = 1 << 53;

/// The trace engine, as the runner sees it.
pub trait Engine {
    /// C9 `0x0C`.
    fn replay(&self, ops: &[ReplayOp]) -> Vec<bool>;
    /// C9 `0x0D`.
    fn receiver(&self, trace: &ReceiverTrace) -> Result<Vec<ReceiverResult>, EngineError>;
    /// C9 `0x0E`.
    fn conn(&self, trace: &ConnTrace) -> Result<ConnOutput, EngineError>;
}

/// WP10's engine in netcore-difftest.
pub struct Wp10;

impl Engine for Wp10 {
    fn replay(&self, ops: &[ReplayOp]) -> Vec<bool> {
        engine::run_replay_ops(ops)
    }
    fn receiver(&self, trace: &ReceiverTrace) -> Result<Vec<ReceiverResult>, EngineError> {
        engine::run_receiver_trace(trace)
    }
    fn conn(&self, trace: &ConnTrace) -> Result<ConnOutput, EngineError> {
        engine::run_conn_trace(trace)
    }
}

/// Why trace records are not run when no engine is given.
pub const AWAITING_ENGINE: &str = "awaiting WP10's trace engine (C9) on this branch";

/// A parsed trace, ready for an engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// `replay`.
    Replay(Vec<ReplayOp>),
    /// `receiver_trace`.
    Receiver(ReceiverTrace),
    /// `handshake_trace`.
    Conn(ConnTrace),
    /// Outside a C9 domain: a trace reject.
    Reject,
}

/// Whether `category` is a trace category.
pub fn is_trace(category: &str) -> bool {
    matches!(category, "replay" | "receiver_trace" | "handshake_trace")
}

/// Reads a trace record's `in`.
pub fn parse(category: &str, input: &Value) -> R<Parsed> {
    match category {
        "replay" => parse_replay(input),
        "receiver_trace" => parse_receiver(input),
        _ => parse_conn(input),
    }
}

/// Runs a parsed trace on `engine` and encodes the result.
pub fn run(parsed: &Parsed, engine: &dyn Engine) -> R<Actual> {
    let engine_failure = |e: EngineError| -> R<Actual> {
        match e {
            EngineError::OutOfDomain => Ok(Actual::Reject),
            EngineError::HarnessFailure => err("out", VectorError::Engine, e.to_string()),
        }
    };
    match parsed {
        Parsed::Reject => Ok(Actual::Reject),
        Parsed::Replay(ops) => {
            let results = engine.replay(ops).into_iter().map(Value::from).collect();
            Ok(Actual::Out(obj([("results", Value::Array(results))])))
        }
        Parsed::Receiver(t) => match engine.receiver(t) {
            Ok(r) => Ok(Actual::Out(obj([(
                "results",
                Value::Array(r.iter().map(receiver_result).collect()),
            )]))),
            Err(e) => engine_failure(e),
        },
        Parsed::Conn(t) => match engine.conn(t) {
            Ok(out) => Ok(Actual::Out(conn_output(&out))),
            Err(e) => engine_failure(e),
        },
    }
}

fn parse_replay(input: &Value) -> R<Parsed> {
    let mut o = Obj::new(input, "in")?;
    let (arr, p) = o.array("ops")?;
    o.finish()?;
    let mut ops = Vec::with_capacity(arr.len());
    for (i, v) in arr.iter().enumerate() {
        let mut e = Obj::new(v, &item(&p, i))?;
        let op = e.choice("op", &["check", "commit"])?;
        let counter = e.dec("counter")?;
        e.finish()?;
        ops.push(if op == 0 {
            ReplayOp::Check(counter)
        } else {
            ReplayOp::Commit(counter)
        });
    }
    Ok(Parsed::Replay(ops))
}

fn parse_receiver(input: &Value) -> R<Parsed> {
    let mut o = Obj::new(input, "in")?;
    let max_message = o.uint::<u32>("maxMessage")?;
    let init = match o.opt("init") {
        None => None,
        Some((v, p)) => {
            let mut i = Obj::new(v, &p)?;
            let s = InitState {
                n: i.dec("n")?,
                acked: i.dec("acked")?,
                has_remote: i.boolean("hasRemote")?,
                remote_seq: i.uint::<u16>("remoteSeq")?,
                bits: i.uint::<u32>("bits")?,
                next_expected: i.dec("nextExpected")?,
            };
            i.finish()?;
            Some(s)
        }
    };
    let (arr, p) = o.array("events")?;
    o.finish()?;
    let mut events = Vec::with_capacity(arr.len());
    let mut domain_ok = max_message <= MAX_MESSAGE;
    // init n plus every tx count stays below 2⁵³ (C9 0x0D).
    let mut sends = Some(init.map_or(0, |s| s.n));
    for (i, v) in arr.iter().enumerate() {
        let mut e = Obj::new(v, &item(&p, i))?;
        let kind = e.choice("event", &["tx", "rx"])?;
        if kind == 0 {
            let count = e.uint::<u16>("count")?;
            domain_ok &= count >= 1;
            sends = sends.and_then(|n| n.checked_add(u64::from(count)));
            events.push(ReceiverEvent::Tx { count });
        } else {
            let plaintext = e.hex("plaintext", MAX_HEX_BYTES)?;
            events.push(ReceiverEvent::Rx { plaintext });
        }
        e.finish()?;
    }
    domain_ok &= sends.is_some_and(|n| n < LIMIT_53);
    if !domain_ok {
        return Ok(Parsed::Reject);
    }
    Ok(Parsed::Receiver(ReceiverTrace {
        max_message,
        init,
        events,
    }))
}

fn parse_conn(input: &Value) -> R<Parsed> {
    let mut o = Obj::new(input, "in")?;
    let max_ttl = o.uint::<u32>("maxTtl")?;
    let public_address = o.hex("publicAddress", MAX_HEX_BYTES)?;
    let max_c2s = o.uint::<u32>("maxC2S")?;
    let (tok_arr, tp) = o.array("tokens")?;
    let server_entropy = o.hex("serverEntropy", MAX_HEX_BYTES)?;
    let (ev_arr, ep) = o.array("events")?;
    o.finish()?;
    let mut domain_ok = (1..=256).contains(&public_address.len()) && max_c2s <= MAX_MESSAGE;
    let mut tokens = Vec::with_capacity(tok_arr.len());
    for (i, v) in tok_arr.iter().enumerate() {
        let mut t = Obj::new(v, &item(&tp, i))?;
        let token = TraceToken {
            client_id: t.uint::<u32>("clientId")?,
            expires_at: t.uint::<u32>("expiresAt")?,
            nonce: t.hex_n::<12>("nonce")?,
            address: t.hex("address", MAX_HEX_BYTES)?,
            c2s_key: t.hex_n::<32>("c2sKey")?,
            s2c_key: t.hex_n::<32>("s2cKey")?,
            user_data: t.hex("userData", MAX_HEX_BYTES)?,
            client_entropy: t.hex_n::<8>("clientEntropy")?,
        };
        t.finish()?;
        domain_ok &= (1..=256).contains(&token.address.len()) && token.user_data.len() <= 256;
        tokens.push(token);
    }
    let n_tokens = tokens.len();
    domain_ok &= (1..=4).contains(&n_tokens);
    domain_ok &= Some(server_entropy.len()) == n_tokens.checked_mul(24);
    let mut events = Vec::with_capacity(ev_arr.len());
    for (i, v) in ev_arr.iter().enumerate() {
        let path = item(&ep, i);
        let mut e = Obj::new(v, &path)?;
        let target = e.uint::<u8>("target")?;
        let source = e.uint::<u8>("source")?;
        domain_ok &= usize::from(target) <= n_tokens && source <= 3;
        // `unix` is a server target's field only (C8).
        let unix = if target == 0 {
            let u = e.dec("unix")?;
            domain_ok &= u < LIMIT_53;
            Some(u)
        } else {
            None
        };
        let names = ["deliver", "replay", "corrupt", "seal", "disconnect", "raw"];
        let choice = match e.choice("choice", &names)? {
            0 => Choice::Deliver,
            1 => Choice::Replay {
                index: e.uint::<u16>("index")?,
            },
            2 => Choice::Corrupt {
                index: e.uint::<u16>("index")?,
                offset: e.uint::<u16>("offset")?,
                xor: e.uint::<u8>("xor")?,
            },
            3 => {
                let ty = e.uint::<u8>("type")?;
                let counter = e.dec("counter")?;
                let token = e.uint::<u8>("token")?;
                let key = if e.choice("key", &["c2s", "s2c"])? == 0 {
                    KeyDir::C2s
                } else {
                    KeyDir::S2c
                };
                let plaintext = e.hex("plaintext", MAX_HEX_BYTES)?;
                domain_ok &= usize::from(token) < n_tokens;
                Choice::Seal {
                    ty,
                    counter,
                    token,
                    key,
                    plaintext,
                }
            }
            4 => {
                let token = e.uint::<u8>("token")?;
                domain_ok &= usize::from(token) < n_tokens;
                Choice::Disconnect { token }
            }
            _ => Choice::Raw {
                bytes: e.hex("bytes", MAX_HEX_BYTES)?,
            },
        };
        e.finish()?;
        events.push(ConnEvent {
            target,
            source,
            unix,
            choice,
        });
    }
    if !domain_ok {
        return Ok(Parsed::Reject);
    }
    Ok(Parsed::Conn(ConnTrace {
        max_ttl,
        public_address,
        max_c2s,
        tokens,
        server_entropy,
        events,
    }))
}

fn rx_outcome(code: &str, o: &RxOutcome) -> Value {
    let deliveries = o
        .deliveries
        .iter()
        .map(|(kind, bytes)| {
            let kind = match kind {
                DeliveryKind::Unreliable => "unreliable",
                DeliveryKind::Reliable => "reliable",
            };
            obj([("kind", kind.into()), ("bytes", hex(bytes))])
        })
        .collect();
    obj([
        ("code", code.into()),
        ("deliveries", Value::Array(deliveries)),
        (
            "acknowledged",
            Value::Array(o.acknowledged.iter().copied().map(dec).collect()),
        ),
        ("ack", Value::from(o.ack)),
        ("ackBits", Value::from(o.ack_bits)),
    ])
}

fn receiver_result(r: &ReceiverResult) -> Value {
    match r {
        ReceiverResult::TxOk => obj([("code", "tx_ok".into())]),
        ReceiverResult::TxFatal => obj([("code", "tx_fatal".into())]),
        ReceiverResult::IgnoreAfterAuth(o) => rx_outcome("ignore_after_auth", o),
        ReceiverResult::Accept(o) => rx_outcome("accept", o),
        ReceiverResult::Fatal => obj([("code", "fatal".into())]),
    }
}

fn window(w: &WindowState) -> Value {
    obj([
        ("H", dec(w.h)),
        (
            "committed",
            Value::Array(w.committed.iter().copied().map(dec).collect()),
        ),
    ])
}

/// An object from fields, leaving out the absent ones (C8: an absent window is left out).
fn obj_opt(fields: Vec<(&str, Option<Value>)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .filter_map(|(k, v)| Some((k.to_owned(), v?)))
            .collect(),
    )
}

fn transmit(t: &TraceTransmit) -> Value {
    obj([
        ("sender", Value::from(t.sender)),
        ("destination", Value::from(t.destination)),
        ("datagram", hex(&t.datagram)),
    ])
}

fn transmits(ts: &[TraceTransmit]) -> Value {
    Value::Array(ts.iter().map(transmit).collect())
}

fn conn_output(out: &ConnOutput) -> Value {
    let results = out
        .results
        .iter()
        .map(|r| {
            let code = match r.code {
                ConnCode::Ignore => "ignore",
                ConnCode::IgnoreAfterAuth => "ignore_after_auth",
                ConnCode::Accept => "accept",
                ConnCode::Fatal => "fatal",
                ConnCode::NoDatagram => "no_datagram",
                ConnCode::EntropyRefused => "entropy_refused",
            };
            let addresses = r
                .server
                .addresses
                .iter()
                .map(|a| match a {
                    AddressPhase::None => obj([("phase", "none".into())]),
                    AddressPhase::Handshake => obj([("phase", "handshake".into())]),
                    AddressPhase::Connected {
                        client_id,
                        window: w,
                    } => obj_opt(vec![
                        ("phase", Some("connected".into())),
                        ("clientId", Some(Value::from(*client_id))),
                        ("window", w.as_ref().map(window)),
                    ]),
                })
                .collect();
            let used = r
                .server
                .used_tokens
                .iter()
                .map(|u| {
                    obj([
                        ("nonce", hex(&u.nonce)),
                        ("source", Value::from(u.source)),
                        ("expiresAt", Value::from(u.expires_at)),
                    ])
                })
                .collect();
            let clients = r
                .clients
                .iter()
                .map(|c| {
                    let (phase, w) = match c {
                        ClientState::Requesting(w) => ("requesting", w.as_ref()),
                        ClientState::Responding(w) => ("responding", w.as_ref()),
                        ClientState::Connected(w) => ("connected", w.as_ref()),
                        ClientState::Closed => ("closed", None),
                    };
                    obj_opt(vec![
                        ("phase", Some(phase.into())),
                        ("window", w.map(window)),
                    ])
                })
                .collect();
            obj([
                ("code", code.into()),
                (
                    "server",
                    obj([
                        ("tokenTime", dec(r.server.token_time)),
                        ("addresses", Value::Array(addresses)),
                        ("usedTokens", Value::Array(used)),
                    ]),
                ),
                ("clients", Value::Array(clients)),
                ("transmits", transmits(&r.transmits)),
            ])
        })
        .collect();
    obj([
        ("initial", transmits(&out.initial)),
        ("results", Value::Array(results)),
    ])
}
