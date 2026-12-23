//! Dispatch of the replication categories to netcore-replication (CONTRACTS.md C8, erratum
//! C-E35; M2-WP3): `replication_welcome`, `replication_input`, `replication_snapshot`,
//! `replication_apply` and `replication_server`. Each reads its record's `in` strictly and
//! returns what the Rust port computes, in the C8 JSON form.

use std::num::NonZeroU32;

use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::types::{MsgId, UnreliableTicket};
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::client::{ClientConfig, ReplicationClient};
use netcore_replication::server::{ReplicationServer, ServerConfig};
use netcore_replication::wire::{
    INPUTS_PER_PACKET, ServerMessage, World, decode_input, decode_server_message,
};
use netcore_replication::{ClientError, ClientStats, ServerError};
use netcore_sim::Tick;
use netcore_sim::arena::ArenaInput;
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_vectors::VectorError;
use serde_json::Value;

use super::categories::Actual;
use super::json::{MAX_ARRAY, MAX_HEX_BYTES, Obj, R, err, hex, hex_v, item, obj};

/// Dispatches a replication record. `None` for a category this module does not hold.
pub fn dispatch(category: &str, input: &Value) -> Option<R<Actual>> {
    Some(match category {
        "replication_welcome" => welcome(input),
        "replication_input" => input_rec(input),
        "replication_snapshot" => snapshot(input),
        "replication_apply" => apply(input),
        "replication_server" => server(input),
        _ => return None,
    })
}

fn welcome(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    Ok(match decode_server_message(&bytes) {
        Ok(ServerMessage::Welcome(w)) => Actual::Out(obj([
            ("tickRate", Value::from(w.tick_rate.get())),
            (
                "snapshotEveryTicks",
                Value::from(w.snapshot_every_ticks.get()),
            ),
        ])),
        Ok(ServerMessage::Snapshot(_)) => {
            return err(
                "in.bytes",
                VectorError::OutOfRange,
                "a Snapshot, not a Welcome",
            );
        }
        Err(_) => Actual::Reject,
    })
}

/// A `tick+1`-style tick as C8 writes it: −1 for none.
fn tick_json(t: Option<Tick>) -> Value {
    t.map_or(Value::from(-1), |t| Value::from(t.get()))
}

fn input_rec(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    let tp = o.path_of("serverTick");
    let server_tick = o.int::<i64>("serverTick")?;
    o.finish()?;
    let server_tick = match server_tick {
        -1 => None,
        t => Some(
            u32::try_from(t)
                .ok()
                .and_then(|t| Tick::new(t).ok())
                .map_or_else(|| err(&tp, VectorError::OutOfRange, "not a tick"), Ok)?,
        ),
    };
    let mut out = [ArenaInput::default(); INPUTS_PER_PACKET];
    Ok(
        match decode_input(&ArenaInputCodec, &bytes, server_tick, &mut out) {
            Ok(m) => {
                let mut seqs = Vec::new();
                let mut inputs = Vec::new();
                for (k, i) in (0..m.count).zip(out.iter()) {
                    let Some(s) = m.seq(k) else {
                        return err("in.bytes", VectorError::Mismatch, "a seq out of range");
                    };
                    seqs.push(Value::from(s));
                    inputs.push(Value::from(ArenaInputCodec::byte(i)));
                }
                Actual::Out(obj([
                    ("seqs", Value::Array(seqs)),
                    ("inputs", Value::Array(inputs)),
                    ("ackTick", tick_json(m.ack)),
                    ("viewTick256", Value::from(m.view_tick_256_at(server_tick))),
                ]))
            }
            Err(_) => Actual::Reject,
        },
    )
}

fn world_json(w: &World) -> Value {
    Value::Array(
        w.iter()
            .map(|(id, e)| {
                obj([
                    ("id", Value::from(id.get())),
                    ("kind", Value::from(e.kind())),
                    (
                        "fields",
                        Value::Array(e.fields().iter().copied().map(Value::from).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

fn client() -> ReplicationClient<ArenaInputCodec> {
    let schema = arena_schema().expect("the arena schema");
    ReplicationClient::new(ClientConfig::new(schema, ArenaInputCodec)).expect("a client")
}

/// One message to a client, and what it did: C8's outcome object, or `None` for FATAL.
fn deliver(c: &mut ReplicationClient<ArenaInputCodec>, msg: &[u8], path: &str) -> R<Option<Value>> {
    let started = c.welcome().is_some();
    let before: ClientStats = c.stats();
    match c.receive(Time::ZERO, msg) {
        Ok(()) => {}
        Err(ClientError::Fatal(_)) => return Ok(None),
        Err(e) => return err(path, VectorError::Mismatch, format!("Rust refused: {e}")),
    }
    let after = c.stats();
    // Exactly one drop or apply counter moves by one, and it names the outcome; a Welcome
    // moves none. Anything else is a mismatch, never a fall-through (review M2-WP3 G).
    let moved: Vec<&str> = [
        (
            "applied",
            after.snapshots_received,
            before.snapshots_received,
        ),
        ("held", after.snapshots_held, before.snapshots_held),
        ("stale", after.snapshots_stale, before.snapshots_stale),
        (
            "missing_baseline",
            after.missing_baseline,
            before.missing_baseline,
        ),
        (
            "before_welcome",
            after.snapshots_before_welcome,
            before.snapshots_before_welcome,
        ),
    ]
    .into_iter()
    .filter(|(_, a, b)| a != b)
    .map(|(name, a, b)| if a == b + 1 { name } else { "?" })
    .collect();
    let name = match (msg.first(), moved.as_slice()) {
        (Some(&0x20), []) => "welcome",
        (Some(&0x22), [one]) if *one != "?" => one,
        _ => {
            return err(
                path,
                VectorError::Mismatch,
                format!("the counters moved as {moved:?}, which names no outcome"),
            );
        }
    };
    if name == "before_welcome" && started {
        return err(
            path,
            VectorError::Mismatch,
            "dropped before a Welcome it had",
        );
    }
    Ok(Some(if name == "applied" {
        obj([
            ("outcome", Value::from(name)),
            ("latestTick", tick_json(c.latest_tick())),
            ("world", world_json(c.world())),
        ])
    } else {
        obj([("outcome", Value::from(name))])
    }))
}

fn snapshot(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut c = client();
    // The record's client has just received the TS defaults' Welcome.
    if deliver(&mut c, &[0x20, 60, 2, 0], "in")?.is_none() {
        return err("in", VectorError::Mismatch, "the Welcome was refused");
    }
    Ok(match deliver(&mut c, &bytes, "in.bytes")? {
        Some(v) => Actual::Out(v),
        None => Actual::Reject,
    })
}

fn apply(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let (messages, mp) = o.array("messages")?;
    o.finish()?;
    let mut c = client();
    let mut steps = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        let p = item(&mp, i);
        let bytes = hex_v(m, &p, MAX_HEX_BYTES)?;
        match deliver(&mut c, &bytes, &p)? {
            Some(v) => steps.push(v),
            None => {
                steps.push(obj([("outcome", Value::from("reject"))]));
                if i + 1 != messages.len() {
                    return err(
                        &p,
                        VectorError::OutOfRange,
                        "a FATAL message must be the last",
                    );
                }
            }
        }
    }
    Ok(Actual::Out(obj([("steps", Value::Array(steps))])))
}

/// A recording link: every send, accepted.
#[derive(Default)]
struct Record {
    sent: Vec<Value>,
    next: u64,
}

impl MessageLink for Record {
    type Peer = u32;

    fn send(&mut self, peer: u32, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        let reliable = reliability == Reliability::Reliable;
        self.sent.push(obj([
            ("client", Value::from(peer)),
            ("reliable", Value::from(reliable)),
            ("bytes", hex(msg)),
        ]));
        self.next += 1;
        Ok(if reliable {
            Sent::Reliable(MsgId::new(u32::try_from(self.next).unwrap_or(u32::MAX)))
        } else {
            Sent::Unreliable(UnreliableTicket::new(self.next))
        })
    }

    fn stats(&self, _peer: u32) -> Option<LinkStats> {
        None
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

fn config(v: &Value, path: &str) -> R<ServerConfig> {
    let mut o = Obj::new(v, path)?;
    let bad = |field: &str| {
        err(
            &format!("{path}.{field}"),
            VectorError::OutOfRange,
            "refused",
        )
    };
    let c = ServerConfig::new();
    let c = c
        .with_tick_rate(o.uint("tickRate")?)
        .or_else(|_| bad("tickRate"))?;
    let c = c
        .with_snapshot_every_ticks(o.uint("snapshotEveryTicks")?)
        .or_else(|_| bad("snapshotEveryTicks"))?;
    let c = c
        .with_max_snapshot_bytes(o.uint("maxSnapshotBytes")?)
        .or_else(|_| bad("maxSnapshotBytes"))?;
    let c = c
        .with_max_input_queue(o.uint("maxInputQueue")?)
        .or_else(|_| bad("maxInputQueue"))?;
    let c = c
        .with_history_ticks(o.uint("historyTicks")?)
        .or_else(|_| bad("historyTicks"))?;
    o.finish()?;
    Ok(c)
}

fn game(v: &Value, path: &str) -> R<ArenaGame> {
    let mut o = Obj::new(v, path)?;
    let pickups = o.uint::<u32>("pickups")?;
    let moving = o.boolean("moving")?;
    let radius = match o.opt("radius") {
        None => None,
        Some((v, p)) => Some(
            NonZeroU32::new(super::json::uint_v::<u32>(v, &p)?)
                .map_or_else(|| err(&p, VectorError::OutOfRange, "radius 0"), Ok)?,
        ),
    };
    o.finish()?;
    ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: moving,
        interest_radius_mm: radius,
    })
    .or_else(|_| {
        err(
            path,
            VectorError::OutOfRange,
            "pickups over the port's maximum",
        )
    })
}

fn server(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let (cv, cp) = o.req("config")?;
    let config = config(cv, &cp)?;
    let (gv, gp) = o.req("game")?;
    let game = game(gv, &gp)?;
    let (events, ep) = o.array("events")?;
    o.finish()?;
    let mut s: ReplicationServer<ArenaGame, u32> = ReplicationServer::new(game, config)
        .or_else(|e| err("in.config", VectorError::OutOfRange, format!("{e}")))?;
    let mut link = Record::default();
    let mut joined = Vec::new();
    // A delivery arrives at the time of the last update (TS's server takes no time there).
    let mut now = Time::ZERO;
    let mut out = Vec::new();
    let refused = |p: &str, e: ServerError| {
        err(
            p,
            VectorError::Mismatch,
            format!("Rust refused the event: {e}"),
        )
    };
    for (i, e) in events.iter().enumerate() {
        let p = item(&ep, i);
        let mut eo = Obj::new(e, &p)?;
        let kind = eo.choice("event", &["join", "leave", "receive", "update"])?;
        match kind {
            0..=2 => {
                let client = eo.uint::<u32>("client")?;
                match kind {
                    0 => {
                        eo.finish()?;
                        if let Err(e) = s.join(client, &mut link) {
                            return refused(&p, e);
                        }
                        joined.push(client);
                    }
                    1 => {
                        eo.finish()?;
                        if let Err(e) = s.leave(client) {
                            return refused(&p, e);
                        }
                    }
                    _ => {
                        let bytes = eo.hex("bytes", MAX_HEX_BYTES)?;
                        eo.finish()?;
                        match s.receive(now, client, &bytes) {
                            Ok(()) => {}
                            Err(ServerError::Fatal(_)) => {
                                out.push(obj([("fatal", Value::from(true))]));
                                continue;
                            }
                            Err(e) => return refused(&p, e),
                        }
                    }
                }
            }
            _ => {
                let now_ms = eo.uint::<u64>("nowMs")?;
                eo.finish()?;
                let Some(us) = now_ms.checked_mul(1000) else {
                    return err(&p, VectorError::OutOfRange, "nowMs past u64 µs");
                };
                now = Time::from_micros(us);
                if let Err(e) = s.update(now, &mut link) {
                    return refused(&p, e);
                }
            }
        }
        out.push(obj([(
            "sent",
            Value::Array(std::mem::take(&mut link.sent)),
        )]));
    }
    if out.len() > MAX_ARRAY {
        return err(&ep, VectorError::OverLimit, "too many events");
    }
    let stats: Vec<Value> = joined
        .iter()
        .filter_map(|&c| s.player_stats(c).map(|st| (c, st)))
        .map(|(c, st)| {
            obj([
                ("client", Value::from(c)),
                ("inputsRepeated", Value::from(st.inputs_repeated)),
                ("inputsEvicted", Value::from(st.inputs_evicted)),
                ("snapshotsSent", Value::from(st.snapshots_sent)),
                ("fullSnapshots", Value::from(st.full_snapshots)),
                ("entitiesDeferred", Value::from(st.entities_deferred)),
                ("bytesSent", Value::from(st.bytes_sent)),
                (
                    "largestSnapshotBytes",
                    Value::from(st.largest_snapshot_bytes),
                ),
            ])
        })
        .collect();
    Ok(Actual::Out(obj([
        ("events", Value::Array(out)),
        ("stats", Value::Array(stats)),
    ])))
}
