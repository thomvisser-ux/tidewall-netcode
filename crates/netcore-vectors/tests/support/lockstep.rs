//! Dispatch of the lockstep categories to netcore-lockstep (CONTRACTS.md C8, erratum C-E34;
//! M2-WP2): `lockstep_state`, `lockstep_inputs` and `lockstep_confirm` through the port's
//! decoders, and `lockstep_commit` through its server. Each reads its record's `in` strictly
//! and returns what the Rust port computes, in the C8 JSON form. The sim is the arena.

use netcore_lockstep::ServerError;
use netcore_lockstep::server::{Server, ServerConfig};
use netcore_lockstep::wire::{self, ConfirmStorage, InputStorage, Reason, TickRate};
use netcore_proto::base::codec::Writer;
use netcore_proto::base::hash::fnv1a32;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::{Arena, ArenaInput};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, Simulation, StateCodec, Tick};
use netcore_vectors::VectorError;
use serde_json::{Map, Value};

use super::categories::Actual;
use super::json::{MAX_ARRAY, MAX_HEX_BYTES, Obj, R, err, hex, item, obj};

/// Dispatches a lockstep record. `None` for a category this module does not hold.
pub fn dispatch(category: &str, input: &Value) -> Option<R<Actual>> {
    Some(match category {
        "lockstep_state" => state(input),
        "lockstep_inputs" => inputs(input),
        "lockstep_confirm" => confirm(input),
        "lockstep_commit" => commit(input),
        _ => return None,
    })
}

fn neutral() -> ArenaInput {
    Arena::new().neutral_input()
}

/// A decoded `tick+1` field as C8 writes it: the tick, −1 for none.
fn tick_v(t: Option<Tick>) -> Value {
    Value::from(t.map_or(-1, |t| i64::from(t.get())))
}

fn inputs_v(items: &[ArenaInput]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|i| Value::from(ArenaInputCodec::byte(i)))
            .collect(),
    )
}

fn encode_state(s: &<Arena as Simulation>::State) -> R<Vec<u8>> {
    let mut buf = [0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    match ArenaStateCodec
        .encode(s, &mut w)
        .and_then(|()| w.written().map(<[u8]>::to_vec))
    {
        Ok(b) => Ok(b),
        Err(e) => err("in", VectorError::Mismatch, format!("encode: {e}")),
    }
}

fn state(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut st = InputStorage::new(neutral());
    let Ok(m) = wire::decode_state(&ArenaInputCodec, &ArenaStateCodec, &bytes, &mut st) else {
        return Ok(Actual::Reject);
    };
    let h = m.header;
    Ok(Actual::Out(obj([
        (
            "reason",
            Value::from(match h.reason {
                Reason::Start => 0,
                Reason::Resync => 1,
            }),
        ),
        ("slot", Value::from(h.slot.get())),
        ("playerCount", Value::from(h.player_count.get())),
        ("tickRate", Value::from(h.tick_rate.get())),
        ("hashInterval", Value::from(h.hash_interval.get())),
        ("tick", tick_v(h.tick)),
        ("lastInputs", inputs_v(m.last_inputs)),
        ("state", hex(&encode_state(&m.state)?)),
    ])))
}

fn inputs(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut st = InputStorage::new(neutral());
    let Ok(m) = wire::decode_inputs(&ArenaInputCodec, &bytes, &mut st) else {
        return Ok(Actual::Reject);
    };
    let mut out = Map::new();
    out.insert("confirmedTick".into(), tick_v(m.confirmed));
    out.insert("startTick".into(), Value::from(m.start_tick));
    out.insert("inputs".into(), inputs_v(m.inputs));
    if let Some(h) = m.hash {
        out.insert("hashTick".into(), Value::from(h.tick));
        out.insert("hash".into(), Value::from(h.hash));
    }
    Ok(Actual::Out(Value::Object(out)))
}

fn confirm(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let p = o.path_of("playerCount");
    let n = o.uint::<u8>("playerCount")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let players = PlayerCount::new(n)
        .or_else(|_| err(&p, VectorError::OutOfRange, "playerCount is 1..=32"))?;
    let mut st = ConfirmStorage::new(neutral());
    let Ok(m) = wire::decode_confirm(&ArenaInputCodec, &bytes, players, &mut st) else {
        return Ok(Actual::Reject);
    };
    Ok(Actual::Out(obj([
        ("highestInputTick", tick_v(m.highest_input_tick)),
        ("head", tick_v(m.head)),
        ("startTick", Value::from(m.start_tick)),
        ("rows", Value::Array(m.rows.iter().map(inputs_v).collect())),
    ])))
}

/// The server's link in a commit trace: it accepts every send and records it.
#[derive(Default)]
struct Recorder {
    sent: Vec<(u32, Reliability, Vec<u8>)>,
}

impl MessageLink for Recorder {
    type Peer = u32;

    fn send(&mut self, peer: u32, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.sent.push((peer, reliability, msg.to_vec()));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _peer: u32) -> Option<LinkStats> {
        Some(LinkStats::default())
    }

    fn unreliable_queued(&self, _peer: u32) -> bool {
        false
    }

    fn close(
        &mut self,
        _peer: u32,
        _reason: netcore_proto::link::ModelClose,
    ) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        self.send(peer, Reliability::Reliable, &whole)
    }
}

/// The server's configuration from the record, every field explicit.
fn config(o: &mut Obj<'_>) -> R<ServerConfig> {
    let bad = |field: &str, e: ServerError| {
        err(
            field,
            VectorError::OutOfRange,
            format!("the port refuses it: {e}"),
        )
    };
    let pp = o.path_of("playerCount");
    let players = PlayerCount::new(o.uint::<u8>("playerCount")?)
        .or_else(|_| err(&pp, VectorError::OutOfRange, "playerCount is 1..=32"))?;
    let rp = o.path_of("tickRate");
    let rate = TickRate::new(o.uint::<u32>("tickRate")?).map_or_else(
        || err(&rp, VectorError::OutOfRange, "tickRate is 1..=1000"),
        Ok,
    )?;
    let seed = o.uint::<u32>("seed")?;
    let mut c = ServerConfig::new(players, rate, seed);
    for (name, set) in [
        (
            "hashInterval",
            ServerConfig::with_hash_interval as fn(ServerConfig, u32) -> _,
        ),
        ("historyTicks", ServerConfig::with_history_ticks),
        ("maxLeadTicks", ServerConfig::with_max_lead_ticks),
        ("maxMessageBytes", ServerConfig::with_confirm_budget_bytes),
    ] {
        let p = o.path_of(name);
        let v = o.uint::<u32>(name)?;
        c = match set(c, v) {
            Ok(c) => c,
            Err(e) => return bad(&p, e),
        };
    }
    Ok(c)
}

fn commit(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let cfg = config(&mut o)?;
    let (events, events_path) = o.array("events")?;
    o.finish()?;
    if events.len() > MAX_ARRAY {
        return err(&events_path, VectorError::OverLimit, "too many events");
    }
    let Ok(mut server) = Server::<Arena, u32>::new(Arena::new(), cfg) else {
        return err("in", VectorError::Mismatch, "Rust refused the session");
    };
    let mut link = Recorder::default();
    let mut joined: Vec<u32> = Vec::new();
    let mut results = Vec::new();
    // Receive takes a `now`: the last update's, so time never runs backward (C2).
    let mut now = Time::ZERO;
    for (i, e) in events.iter().enumerate() {
        let p = item(&events_path, i);
        let mut eo = Obj::new(e, &p)?;
        let kind = eo.choice("event", &["join", "leave", "receive", "update"])?;
        link.sent.clear();
        let refused = |what: &str, e: ServerError| {
            err(
                &p,
                VectorError::Mismatch,
                format!("Rust refused the {what}: {e}"),
            )
        };
        let result = match kind {
            0 => {
                let peer = eo.uint::<u32>("peer")?;
                eo.finish()?;
                match server.join(peer, &mut link) {
                    Ok(slot) => {
                        joined.push(peer);
                        obj([
                            ("code", Value::from("accept")),
                            ("slot", Value::from(slot.get())),
                            (
                                "sent",
                                Value::Array(link.sent.iter().map(|(_, _, m)| hex(m)).collect()),
                            ),
                        ])
                    }
                    Err(ServerError::SessionFull) => obj([("code", Value::from("full"))]),
                    Err(e) => return refused("join", e),
                }
            }
            1 => {
                let peer = eo.uint::<u32>("peer")?;
                eo.finish()?;
                if let Err(e) = server.leave(peer) {
                    return refused("leave", e);
                }
                joined.retain(|&q| q != peer);
                obj([("code", Value::from("accept"))])
            }
            2 => {
                let peer = eo.uint::<u32>("peer")?;
                let bytes = eo.hex("bytes", MAX_HEX_BYTES)?;
                eo.finish()?;
                let code = match server.receive(now, peer, &bytes) {
                    Ok(()) => "accept",
                    Err(ServerError::Fatal(_)) => "fatal",
                    Err(e) => return refused("receive", e),
                };
                obj([("code", Value::from(code))])
            }
            _ => {
                now = Time::from_micros(u64::from(eo.uint::<u32>("now")?));
                eo.finish()?;
                if let Err(e) = server.update(now, &mut link) {
                    return refused("update", e);
                }
                let sent: Vec<Value> = link
                    .sent
                    .iter()
                    .map(|(peer, _, m)| obj([("peer", Value::from(*peer)), ("bytes", hex(m))]))
                    .collect();
                obj([
                    ("code", Value::from("accept")),
                    ("head", tick_v(server.head())),
                    ("sent", Value::Array(sent)),
                ])
            }
        };
        results.push(result);
    }
    let mut stats = Vec::new();
    for peer in &joined {
        let Some(s) = server.player_stats(*peer) else {
            return err(
                "in",
                VectorError::Mismatch,
                format!("peer {peer} holds no slot"),
            );
        };
        stats.push(obj([
            ("peer", Value::from(*peer)),
            ("lateInputs", Value::from(s.late_inputs)),
            ("substitutedTicks", Value::from(s.substituted_ticks)),
            ("rejectedInputs", Value::from(s.rejected_inputs)),
        ]));
    }
    Ok(Actual::Out(obj([
        ("results", Value::Array(results)),
        ("stats", Value::Array(stats)),
        (
            "stateHash",
            Value::from(fnv1a32(&encode_state(server.state())?)),
        ),
    ])))
}
