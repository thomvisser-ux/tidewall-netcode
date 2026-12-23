//! Dispatch of the arena categories to netcore-sim (CONTRACTS.md C8, erratum C-E33;
//! M2-WP1): `arena_input`, `arena_state`, `arena_hash` and `arena_world`. Each reads its
//! record's `in` strictly and returns what the Rust port computes, in the C8 JSON form.

use netcore_proto::base::codec::{Reader, Writer};
use netcore_proto::base::hash::fnv1a32;
use netcore_proto::base::runs::ItemCodec;
use netcore_sim::arena::{Arena, ArenaPlayer, ArenaState, bot_input};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{
    Authoritative, InputContext, Meter, PlayerCount, PlayerHandle, Simulation, Slot, StateCodec,
    Tick,
};
use netcore_vectors::VectorError;
use serde_json::Value;

use super::categories::Actual;
use super::json::{MAX_HEX_BYTES, Obj, R, err, hex, item, obj, uint_v};

/// The most ticks one `arena_hash` record may ask for: the longest record is 3,600, and the
/// cap keeps a hostile `ticks` from running the runner for hours.
const MAX_TICKS: u32 = 1 << 16;
/// The most events one `arena_world` record may hold.
const MAX_EVENTS: usize = 1 << 16;

/// Dispatches an arena record. `None` for a category this module does not hold.
pub fn dispatch(category: &str, input: &Value) -> Option<R<Actual>> {
    Some(match category {
        "arena_input" => arena_input(input),
        "arena_state" => arena_state(input),
        "arena_hash" => arena_hash(input),
        "arena_world" => arena_world(input),
        _ => return None,
    })
}

fn arena_input(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut r = Reader::new(&bytes);
    Ok(match ArenaInputCodec.decode(&mut r) {
        Ok(i) => Actual::Out(obj([
            ("dx", Value::from(i.dx.get())),
            ("dy", Value::from(i.dy.get())),
            ("boost", Value::from(i.boost)),
            ("consumed", Value::from(r.position())),
        ])),
        Err(_) => Actual::Reject,
    })
}

fn player_json(p: &ArenaPlayer) -> Value {
    obj([
        ("x", Value::from(p.x.0)),
        ("y", Value::from(p.y.0)),
        ("vx", Value::from(p.vx.0)),
        ("vy", Value::from(p.vy.0)),
        ("score", Value::from(p.score)),
    ])
}

fn arena_state(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let bytes = o.hex("bytes", MAX_HEX_BYTES)?;
    o.finish()?;
    let mut r = Reader::new(&bytes);
    Ok(match ArenaStateCodec.decode(&mut r) {
        Ok(s) => Actual::Out(obj([
            (
                "rng",
                Value::Array(s.rng.s.iter().copied().map(Value::from).collect()),
            ),
            ("coinX", Value::from(s.coin_x.0)),
            ("coinY", Value::from(s.coin_y.0)),
            (
                "players",
                Value::Array(s.players().iter().map(player_json).collect()),
            ),
            ("consumed", Value::from(r.position())),
        ])),
        Err(_) => Actual::Reject,
    })
}

fn encode(s: &ArenaState) -> R<Vec<u8>> {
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

fn arena_hash(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let sim = Arena::new();
    let start = if o.has("state") {
        let p = o.path_of("state");
        let bytes = o.hex("state", MAX_HEX_BYTES)?;
        let mut r = Reader::new(&bytes);
        let s = ArenaStateCodec.decode(&mut r).or_else(|e| {
            err(
                &p,
                VectorError::OutOfRange,
                format!("not an arena state: {e}"),
            )
        })?;
        if !r.is_empty() {
            return err(&p, VectorError::OutOfRange, "bytes after the state");
        }
        s
    } else {
        let seed = o.uint::<u32>("seed")?;
        let p = o.path_of("players");
        let n = o.uint::<u8>("players")?;
        let count = PlayerCount::new(n)
            .or_else(|_| err(&p, VectorError::OutOfRange, "players is 1..=32"))?;
        match sim.create(seed, count) {
            Ok(s) => s,
            Err(_) => return Ok(Actual::Fault),
        }
    };
    let tick0 = match o.opt("tick0") {
        None => 0,
        Some((v, p)) => uint_v::<u32>(v, &p)?,
    };
    let ticks_path = o.path_of("ticks");
    let ticks = o.uint::<u32>("ticks")?;
    if ticks > MAX_TICKS {
        return err(
            &ticks_path,
            VectorError::OverLimit,
            format!("over {MAX_TICKS} ticks"),
        );
    }
    o.finish()?;
    let mut s = start;
    let mut hashes = vec![Value::from(fnv1a32(&encode(&s)?))];
    for k in 0..ticks {
        let Some(t) = tick0.checked_add(k).and_then(|t| Tick::new(t).ok()) else {
            return err(&ticks_path, VectorError::OutOfRange, "a tick past 2^32 - 2");
        };
        let inputs = (0..s.players().len())
            .map(|p| {
                u8::try_from(p)
                    .ok()
                    .and_then(|p| Slot::new(p).ok())
                    .map(|slot| bot_input(slot, t))
            })
            .collect::<Option<Vec<_>>>();
        let Some(inputs) = inputs else {
            return err("in", VectorError::OutOfRange, "more players than slots");
        };
        if sim
            .step(&mut s, &inputs, t, &mut Meter::new(u64::MAX))
            .is_err()
        {
            return Ok(Actual::Fault);
        }
        hashes.push(Value::from(fnv1a32(&encode(&s)?)));
    }
    Ok(Actual::Out(obj([
        ("hashes", Value::Array(hashes)),
        ("state", hex(&encode(&s)?)),
    ])))
}

fn arena_world(input: &Value) -> R<Actual> {
    let mut o = Obj::new(input, "in")?;
    let pickups = o.uint::<u32>("pickups")?;
    let moving = o.boolean("moving")?;
    let (events, events_path) = o.array("events")?;
    o.finish()?;
    if events.len() > MAX_EVENTS {
        return err(&events_path, VectorError::OverLimit, "too many events");
    }
    let options = ArenaOptions {
        pickups,
        moving_pickups: moving,
        interest_radius_mm: None,
    };
    let Ok(mut g) = ArenaGame::new(options) else {
        return err(
            "in.pickups",
            VectorError::OutOfRange,
            "over the port's maximum",
        );
    };
    let mut worlds = Vec::new();
    for (i, e) in events.iter().enumerate() {
        let p = item(&events_path, i);
        let mut eo = Obj::new(e, &p)?;
        let kind = eo.choice("event", &["join", "leave", "input", "step"])?;
        let refused = |what: &str| {
            err(
                &p,
                VectorError::Mismatch,
                format!("Rust refused the {what}"),
            )
        };
        match kind {
            0..=2 => {
                let h = PlayerHandle::new(eo.uint::<u32>("player")?);
                let r = match kind {
                    0 => g.on_join(h),
                    1 => g.on_leave(h),
                    _ => {
                        let b = eo.uint::<u8>("input")?;
                        let Ok(input) = ArenaInputCodec::from_byte(b) else {
                            return err(&p, VectorError::OutOfRange, "not an arena input byte");
                        };
                        let ctx = InputContext {
                            tick: Tick::ZERO,
                            view_tick_256: 0,
                            repeated: false,
                        };
                        g.apply_input(h, &input, ctx, &mut Meter::new(u64::MAX))
                    }
                };
                eo.finish()?;
                if r.is_err() {
                    return refused("event");
                }
            }
            _ => {
                let tp = eo.path_of("tick");
                let t = eo.uint::<u32>("tick")?;
                eo.finish()?;
                let Ok(t) = Tick::new(t) else {
                    return err(&tp, VectorError::OutOfRange, "a tick past 2^32 - 2");
                };
                if g.step(t, &mut Meter::new(u64::MAX)).is_err() {
                    return refused("step");
                }
                let w: Vec<Value> = g
                    .entities()
                    .map(|(id, e)| {
                        obj([
                            ("id", Value::from(id.get())),
                            ("kind", Value::from(e.kind)),
                            (
                                "fields",
                                Value::Array(e.fields.iter().copied().map(Value::from).collect()),
                            ),
                        ])
                    })
                    .collect();
                worlds.push(Value::Array(w));
            }
        }
    }
    Ok(Actual::Out(obj([("worlds", Value::Array(worlds))])))
}
