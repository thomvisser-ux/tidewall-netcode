//! The Rust side of the C9v2 lockstep model-message targets (docs/m2/CONTRACTS.md C9v2;
//! PROTOCOL v2 P.8, P.13), over the arena reference sim (`netcore-sim`), whose input is one wire
//! byte. Each target decodes with netcore-lockstep's own v2 decoder, which re-encodes canonically
//! (P.13) before it accepts.
//!
//! Decided: each message is counted and followed by a `rest` the targets do not examine. A
//! canonical message's last byte is fixed by its encoding (an input, a mask, a state field), so
//! without the trailer no accepted input could plant C9's canaries.
//!
//! | Byte | Target | Payload | Output |
//! |---|---|---|---|
//! | `0x20` | `lockstep_state_v2` | the whole message as `bytes`, then `rest` not examined | reason u8, epoch u32, simId (32), slot u32, playerCount u32, tickRate u32, hashInterval u32, tick i64 (−1 for none), lastInputs `bytes` (one wire byte per input), state `bytes` (its canonical encoding) |
//! | `0x21` | `lockstep_inputs_v2` | the message as `bytes`, then `rest` not examined | startLow u16, confirmedLow opt u16, inputs `bytes`, epoch u32, hash opt (low u16, value u32) |
//! | `0x23` | `replication_welcome_v2` | bytes `rest` (P.8) | tickRate u32, snapshotEveryTicks u32, serverTick i64 (−1 for none), simId (32), maxWorldEntities u32 |
//! | `0x24` | `replication_input_v2` | ack u32 (the reconstructed ack the views are read against), the message as `bytes`, then `rest` not examined (P.8) | newestSeqLow u16, inputs `bytes`, ackLow opt u16, viewless u32, views [i64] (the newest inputs' views against ack, oldest first; none without an anchor) |
//! | `0x25` | `replication_snapshot_v2` | bytes `rest`: the whole Snapshot (P.8) | tick u32, baselineTick i64, lastProcessedSeq i64 (−1 for none) |
//! | `0x26` | `replication_apply_v2` | maxWorld u32, base [id u32, type u32, fields [i32]] (ascending ids, the arena schema's types and field counts), the Snapshot as `bytes`, then `rest` not examined (P.8, P.13) | as `0x25`, then the world [id u32, type u32, fields [i32]] in ascending id |
//! | `0x22` | `lockstep_confirm_v2` | playerCount u8 (1..=32), the message as `bytes`, then `rest` not examined | highestInputTick i64, head i64 (−1 for none), start u32, rows [`bytes`] |

use netcore_lockstep::wire::v2::{decode_confirm_v2, decode_inputs_v2, decode_state_v2};
use netcore_lockstep::wire::{ConfirmStorage, InputStorage, Reason};
use netcore_proto::base::codec::Writer;
use netcore_sim::arena::{Arena, ArenaInput};
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, Simulation, StateCodec, Tick};

use netcore_replication::wire::{
    Entity, INPUTS_PER_PACKET, ServerMessageV2, SnapshotHeader, World, decode_input_v2,
    decode_server_message_v2,
};
use netcore_sim::EntityId;
use netcore_sim::arena_replicated::arena_schema;

use crate::codec::{OutputWriter, PayloadReader};
use crate::harness::{Accepted, Decided, HarnessError};

fn neutral() -> ArenaInput {
    Arena::new().neutral_input()
}

/// Inputs as their wire bytes.
fn input_bytes(items: &[ArenaInput]) -> Vec<u8> {
    items.iter().map(ArenaInputCodec::byte).collect()
}

/// A tick, −1 for none.
fn tick(t: Option<Tick>) -> i64 {
    t.map_or(-1, |t| i64::from(t.get()))
}

/// `0x20` lockstep_state_v2 (P.8; a client's decoder).
pub(crate) fn lockstep_state_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(payload) = PayloadReader::new(payload).bytes() else {
        return Ok(Decided::Reject);
    };
    let mut storage = InputStorage::new(neutral());
    let Ok(m) = decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, payload, &mut storage) else {
        return Ok(Decided::Reject);
    };
    let h = m.header;
    let mut buf = [0_u8; ARENA_STATE_MAX_LEN];
    let mut w = Writer::new(&mut buf);
    ArenaStateCodec
        .encode(&m.state, &mut w)
        .map_err(|_| HarnessError::RoundTrip)?;
    let state = w.written().map_err(|_| HarnessError::RoundTrip)?;
    let mut out = OutputWriter::new();
    out.u8(match h.reason {
        Reason::Start => 0,
        Reason::Resync => 1,
    });
    out.u32(h.epoch);
    out.fixed(&h.sim_id);
    out.u32(u32::from(h.slot.get()));
    out.u32(u32::from(h.player_count.get()));
    out.u32(h.tick_rate.get());
    out.u32(h.hash_interval.get());
    out.i64(tick(h.tick));
    out.bytes(&input_bytes(m.last_inputs))?;
    out.bytes(state)?;
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x21` lockstep_inputs_v2 (P.8; the server's decoder of a client's Inputs).
pub(crate) fn lockstep_inputs_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(payload) = PayloadReader::new(payload).bytes() else {
        return Ok(Decided::Reject);
    };
    let mut storage = InputStorage::new(neutral());
    let Ok(m) = decode_inputs_v2(&ArenaInputCodec, payload, &mut storage) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u16(m.start_low);
    match m.confirmed_low {
        Some(c) => {
            out.u8(1);
            out.u16(c);
        }
        None => out.u8(0),
    }
    out.bytes(&input_bytes(m.inputs))?;
    out.u32(m.epoch);
    match m.hash {
        Some(h) => {
            out.u8(1);
            out.u16(h.low);
            out.u32(h.hash);
        }
        None => out.u8(0),
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x22` lockstep_confirm_v2 (P.8; a client's decoder, for a session of playerCount players).
pub(crate) fn lockstep_confirm_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let Ok(n) = p.u8() else {
        return Ok(Decided::Reject);
    };
    let Ok(players) = PlayerCount::new(n) else {
        return Ok(Decided::Reject);
    };
    let mut storage = ConfirmStorage::new(neutral());
    let Ok(msg) = p.bytes() else {
        return Ok(Decided::Reject);
    };
    let Ok(m) = decode_confirm_v2(&ArenaInputCodec, msg, players, &mut storage) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.i64(tick(m.highest_input_tick));
    out.i64(tick(m.head));
    out.u32(m.start_tick);
    let rows: Vec<&[ArenaInput]> = m.rows.iter().collect();
    out.count(rows.len())?;
    for row in rows {
        out.bytes(&input_bytes(row))?;
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x23` replication_welcome_v2 (P.8; a client's decoder).
pub(crate) fn replication_welcome_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(ServerMessageV2::Welcome(w)) = decode_server_message_v2(payload) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    out.u32(w.tick_rate.get());
    out.u32(w.snapshot_every_ticks.get());
    out.i64(tick(w.server_tick));
    out.fixed(&w.sim_id);
    out.u32(w.max_world_entities.get());
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x24` replication_input_v2 (P.8; the server's decoder), the views read against `ack`.
pub(crate) fn replication_input_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let (Ok(ack), Ok(msg)) = (p.u32(), p.bytes()) else {
        return Ok(Decided::Reject);
    };
    let Ok(ack) = Tick::new(ack) else {
        return Ok(Decided::Reject);
    };
    let mut items = [neutral(); INPUTS_PER_PACKET];
    let Ok(m) = decode_input_v2(&ArenaInputCodec, msg, &mut items) else {
        return Ok(Decided::Reject);
    };
    let inputs = items
        .get(..usize::from(m.count))
        .ok_or(HarnessError::Encode)?;
    let views: Vec<i64> = m.views(ack).into_iter().flatten().collect();
    let mut out = OutputWriter::new();
    out.u16(m.newest_seq_low);
    out.bytes(&input_bytes(inputs))?;
    match m.ack_low {
        Some(a) => {
            out.u8(1);
            out.u16(a);
        }
        None => out.u8(0),
    }
    out.u32(u32::from(m.viewless));
    out.count(views.len())?;
    for v in views {
        out.i64(v);
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

fn write_header(out: &mut OutputWriter, h: &SnapshotHeader) {
    out.u32(h.tick.get());
    out.i64(tick(h.baseline));
    out.i64(h.last_processed_seq.map_or(-1, i64::from));
}

/// `0x25` replication_snapshot_v2 (P.8): the Snapshot's header; its body is `0x26`'s.
pub(crate) fn replication_snapshot_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Ok(ServerMessageV2::Snapshot(s)) = decode_server_message_v2(payload) else {
        return Ok(Decided::Reject);
    };
    let Ok((h, _)) = s.header() else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    write_header(&mut out, &h);
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}

/// `0x26` replication_apply_v2 (P.8, P.13): a Snapshot decoded and applied to `base`, under the
/// arena schema and `maxWorld`. A base outside the domain (an id out of order, an unknown type,
/// another field count) is a reject, as any payload outside its target's domain is.
pub(crate) fn replication_apply_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let schema = arena_schema().map_err(|_| HarnessError::Engine)?;
    let mut p = PayloadReader::new(payload);
    let (Ok(max_world), Ok(n)) = (p.u32(), p.list_count(12)) else {
        return Ok(Decided::Reject);
    };
    let mut base = Vec::with_capacity(n);
    let mut last: Option<u32> = None;
    for _ in 0..n {
        let (Ok(id), Ok(kind), Ok(count)) = (p.u32(), p.u32(), p.list_count(4)) else {
            return Ok(Decided::Reject);
        };
        if last.is_some_and(|l| id <= l)
            || schema.field_count(kind).map(|c| usize::from(c.get())) != Some(count)
        {
            return Ok(Decided::Reject);
        }
        last = Some(id);
        let mut fields = Vec::with_capacity(count);
        for _ in 0..count {
            let Ok(f) = p.i32() else {
                return Ok(Decided::Reject);
            };
            fields.push(f);
        }
        let Ok(e) = Entity::new(kind, &fields) else {
            return Ok(Decided::Reject);
        };
        base.push((EntityId::new(id), e));
    }
    let Ok(msg) = p.bytes() else {
        return Ok(Decided::Reject);
    };
    let base: World = base.into_iter().collect();
    let Ok(ServerMessageV2::Snapshot(s)) = decode_server_message_v2(msg) else {
        return Ok(Decided::Reject);
    };
    let Ok((h, body)) = s.header() else {
        return Ok(Decided::Reject);
    };
    let Ok(world) = body.apply_v2(&base, &schema, max_world) else {
        return Ok(Decided::Reject);
    };
    let mut out = OutputWriter::new();
    write_header(&mut out, &h);
    out.count(world.len())?;
    for (id, e) in world.iter() {
        out.u32(id.get());
        out.u32(e.kind());
        out.count(e.fields().len())?;
        for f in e.fields() {
            out.i32(*f);
        }
    }
    Ok(Decided::Accept(Accepted::decoder(out.finish())))
}
