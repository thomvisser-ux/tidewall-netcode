//! The replication wire: each message's layout and every FATAL check in TS's order (C15),
//! encode/decode round trips, decode-and-apply against a baseline, and a seeded property
//! run per decoder of untrusted bytes (the server's Input decoder; the client's Welcome and
//! Snapshot decoders, apply included) asserting that only the typed `WireError` escapes (a
//! panic fails the test) and that the baseline is never changed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use core::num::NonZeroU32;

use netcore_base::codec::Reader;
use netcore_base::codec::{CodecError, Writer};
use netcore_base::runs::{ItemCodec, RunsError};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{EntityId, FieldCount, Schema, Tick};

use super::{
    Entity, INPUTS_PER_PACKET, InputMsg, MAX_ENTITIES_PER_SNAPSHOT, MAX_ENTITY_LEN, MAX_INPUT_SEQ,
    SNAPSHOT_HEADER_MAX_LEN, ServerMessage, SnapshotHeader, TickRate, WELCOME_MAX_LEN, Welcome,
    WireError, World, decode_input, decode_server_message, encode_despawn, encode_entity,
    encode_input, encode_snapshot, encode_welcome,
};

const SEED: u64 = 0x5245_504c_4943_4154; // "REPLICAT"
const CASES: u64 = 20_000;

/// splitmix64: a seeded, dependency-free generator for the property runs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn tick(t: u32) -> Tick {
    Tick::new(t).unwrap()
}

fn var_u(v: u32) -> Vec<u8> {
    let mut b = [0_u8; 5];
    let mut w = Writer::new(&mut b);
    w.write_var_u32(v).unwrap();
    w.written().unwrap().to_vec()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ------------------------------------------------------------------------ Welcome

fn welcome(rate: u32, every: u32, server_tick: Option<u32>) -> Welcome {
    Welcome {
        tick_rate: TickRate::new(rate).unwrap(),
        snapshot_every_ticks: NonZeroU32::new(every).unwrap(),
        server_tick: server_tick.map(tick),
    }
}

fn enc_welcome(w: &Welcome) -> Vec<u8> {
    let mut b = [0_u8; WELCOME_MAX_LEN];
    let mut wr = Writer::new(&mut b);
    encode_welcome(&mut wr, w).unwrap();
    wr.written().unwrap().to_vec()
}

#[test]
fn welcome_layout_and_round_trip() {
    let w = welcome(60, 2, None);
    assert_eq!(enc_welcome(&w), [0x20, 60, 2, 0]);
    let w = welcome(1000, 0xFFFF_FFFF, Some(MAX_INPUT_SEQ));
    let b = enc_welcome(&w);
    assert_eq!(b.len(), WELCOME_MAX_LEN);
    assert_eq!(
        decode_server_message(&b),
        Ok(ServerMessage::Welcome(w)),
        "the longest Welcome"
    );
    // A too-small writer writes nothing.
    let mut small = [0_u8; 4];
    let mut wr = Writer::new(&mut small);
    assert_eq!(encode_welcome(&mut wr, &w), Err(CodecError::BufferTooSmall));
    assert_eq!(wr.len(), 0);
}

#[test]
fn welcome_checks_in_ts_order() {
    fn d(b: &[u8]) -> Result<ServerMessage<'_>, WireError> {
        decode_server_message(b)
    }
    assert_eq!(d(&[]), Err(WireError::Empty));
    for t in [0x00, 0x10, 0x21, 0x23, 0x2F, 0x30, 0xFF] {
        assert_eq!(d(&[t, 60, 2, 0]), Err(WireError::UnexpectedType(t)));
    }
    let codec = |e| Err(WireError::Codec(e));
    assert_eq!(d(&[0x20, 60, 2]), codec(CodecError::Truncated));
    assert_eq!(
        d(&[0x20, 0x80, 0x00, 2, 0]),
        codec(CodecError::NonCanonicalVarint)
    );
    // expectEnd comes before the range checks, so trailing bytes win over a bad rate.
    assert_eq!(d(&[0x20, 0, 2, 0, 9]), codec(CodecError::TrailingBytes));
    assert_eq!(d(&[0x20, 0, 2, 0]), codec(CodecError::OutOfRange));
    let r1001 = cat(&[&[0x20], &var_u(1001), &[2, 0]]);
    assert_eq!(d(&r1001), codec(CodecError::OutOfRange));
    assert_eq!(d(&[0x20, 60, 0, 0]), codec(CodecError::OutOfRange));
    // serverTick+1 is any varU, read and kept.
    let top = cat(&[&[0x20, 1, 1], &var_u(u32::MAX)]);
    assert_eq!(
        d(&top),
        Ok(ServerMessage::Welcome(welcome(1, 1, Some(MAX_INPUT_SEQ))))
    );
}

// ------------------------------------------------------------------------ Input

fn axis(v: i8) -> Axis {
    match v {
        -1 => Axis::Neg,
        0 => Axis::Zero,
        _ => Axis::Pos,
    }
}

fn ai(dx: i8, dy: i8, boost: bool) -> ArenaInput {
    ArenaInput {
        dx: axis(dx),
        dy: axis(dy),
        boost,
    }
}

fn enc_input(newest: u32, inputs: &[ArenaInput], ack: Option<Tick>, view: u32) -> Vec<u8> {
    let mut b = [0_u8; 128];
    let mut w = Writer::new(&mut b);
    encode_input(&ArenaInputCodec, &mut w, newest, inputs, ack, view).unwrap();
    w.written().unwrap().to_vec()
}

fn dec_input(
    msg: &[u8],
    server_tick: Option<Tick>,
) -> Result<(InputMsg, Vec<ArenaInput>), WireError> {
    let mut out = [ArenaInput::default(); INPUTS_PER_PACKET];
    let m = decode_input(&ArenaInputCodec, msg, server_tick, &mut out)?;
    Ok((m, out[..usize::from(m.count)].to_vec()))
}

#[test]
fn input_layout_and_round_trip() {
    let inputs = [ai(1, 0, false), ai(1, 0, false), ai(-1, 1, true)];
    let b = enc_input(9, &inputs, Some(tick(4)), 0x1234);
    // type, newestSeq, count, run (mask 0b101, two items), ack + 1, view.
    assert_eq!(b, [0x21, 9, 3, 0b101, 0x06, 0x18, 5, 0xB4, 0x24]);
    let (m, got) = dec_input(&b, Some(tick(4))).unwrap();
    assert_eq!(got, inputs);
    assert_eq!(
        m,
        InputMsg {
            newest_seq: 9,
            count: 3,
            ack: Some(tick(4)),
            view_tick_256: 0x1234
        }
    );
    assert_eq!(
        (m.seq(0), m.seq(1), m.seq(2), m.seq(3)),
        (Some(7), Some(8), Some(9), None)
    );
    // The clamp: min(v, max(tick, 0) × 256).
    assert_eq!(m.view_tick_256_at(None), 0);
    assert_eq!(m.view_tick_256_at(Some(tick(0))), 0);
    assert_eq!(m.view_tick_256_at(Some(tick(18))), 18 * 256);
    assert_eq!(m.view_tick_256_at(Some(tick(19))), 0x1234);
    assert_eq!(m.view_tick_256_at(Some(Tick::MAX)), 0x1234);
    let big = InputMsg {
        view_tick_256: u32::MAX,
        ..m
    };
    assert_eq!(big.view_tick_256_at(Some(Tick::MAX)), u32::MAX);
    // Sixteen inputs, the most, at the largest sequence number.
    let sixteen = [ai(0, 1, false); 16];
    let b = enc_input(MAX_INPUT_SEQ, &sixteen, None, 0);
    let (m, got) = dec_input(&b, None).unwrap();
    assert_eq!((m.count, got.as_slice()), (16, &sixteen[..]));
    assert_eq!(m.seq(15), Some(MAX_INPUT_SEQ));
    // An empty Input, and count = newestSeq + 1.
    let (m, _) = dec_input(&enc_input(0, &[], None, 0), None).unwrap();
    assert_eq!(m.count, 0);
    let (m, _) = dec_input(&enc_input(0, &[ai(0, 0, true)], None, 0), None).unwrap();
    assert_eq!(m.seq(0), Some(0));
}

#[test]
fn input_encoder_refuses_what_the_decoder_refuses() {
    let mut b = [0_u8; 128];
    let mut w = Writer::new(&mut b);
    let c = &ArenaInputCodec;
    assert_eq!(
        encode_input(c, &mut w, 100, &[ai(0, 0, false); 17], None, 0),
        Err(CodecError::OverMaximum)
    );
    assert_eq!(
        encode_input(c, &mut w, MAX_INPUT_SEQ + 1, &[], None, 0),
        Err(CodecError::OverMaximum)
    );
    assert_eq!(
        encode_input(c, &mut w, 1, &[ai(0, 0, false); 3], None, 0),
        Err(CodecError::OutOfRange)
    );
    let mut tiny = [0_u8; 5];
    let mut w2 = Writer::new(&mut tiny);
    assert_eq!(
        encode_input(c, &mut w2, 5, &[ai(1, 1, true); 2], Some(tick(3)), 99),
        Err(CodecError::BufferTooSmall)
    );
    assert_eq!(w2.len(), 0, "a failed encode writes nothing");
    assert_eq!(w.len(), 0);
}

#[test]
fn input_checks_in_ts_order() {
    let d = |b: &[u8], t: Option<u32>| dec_input(b, t.map(tick)).map(|(m, _)| m);
    let codec = |e| Err(WireError::Codec(e));
    assert_eq!(d(&[], None), Err(WireError::Empty));
    for t in [0x00, 0x11, 0x20, 0x22, 0x30, 0xFF] {
        assert_eq!(
            d(&[t, 0, 0, 0, 0, 0], None),
            Err(WireError::UnexpectedType(t))
        );
    }
    // newestSeq over MAX_INPUT_SEQ, before anything else is read.
    assert_eq!(
        d(&cat(&[&[0x21], &var_u(u32::MAX)]), None),
        codec(CodecError::OverMaximum)
    );
    // count over 16.
    assert_eq!(d(&[0x21, 30, 17], None), codec(CodecError::OverMaximum));
    // count > newestSeq + 1, before the run is read.
    assert_eq!(d(&[0x21, 0, 2], None), codec(CodecError::OutOfRange));
    // A run that breaks a mask rule, or an input outside the arena's domain.
    assert_eq!(
        d(&[0x21, 1, 1, 0b10, 0, 0, 0], None),
        Err(WireError::Runs(RunsError::MaskBitAboveCount))
    );
    assert_eq!(
        d(&[0x21, 1, 1, 0, 0, 0], None),
        Err(WireError::Runs(RunsError::MissingFirstBit))
    );
    assert_eq!(
        d(&[0x21, 1, 1, 1, 0x20, 0, 0], None),
        Err(WireError::Runs(RunsError::Codec(CodecError::OutOfRange)))
    );
    // The ack, the view tick, then the end of the message.
    assert_eq!(d(&[0x21, 0, 0, 0, 1], None), codec(CodecError::Truncated));
    assert_eq!(
        d(&[0x21, 0, 0, 0, 0, 0, 7], Some(5)),
        codec(CodecError::TrailingBytes)
    );
    // expectEnd before the state check, so trailing bytes win over a future ack.
    assert_eq!(
        d(&[0x21, 0, 0, 0, 9, 0, 7], Some(5)),
        codec(CodecError::TrailingBytes)
    );
    // The ack against the server's tick: 7 ≤ 7 is fine, 8 is not; any ack before a tick.
    assert!(d(&[0x21, 0, 0, 0, 8, 0], Some(7)).is_ok());
    assert_eq!(
        d(&[0x21, 0, 0, 0, 9, 0], Some(7)),
        Err(WireError::AckBeyondTick)
    );
    assert_eq!(
        d(&[0x21, 0, 0, 0, 1, 0], None),
        Err(WireError::AckBeyondTick)
    );
    assert!(d(&[0x21, 0, 0, 0, 0, 0], None).is_ok());
}

// ------------------------------------------------------------------------ Snapshot

fn schema() -> Schema {
    arena_schema().unwrap()
}

fn entity(kind: u32, fields: &[i32]) -> Entity {
    Entity::new(kind, fields).unwrap()
}

/// A Snapshot from `base` to `next`: every entity of `base` missing from `next` despawned,
/// every entity of `next` that differs from `base` updated, in id order.
fn diff_snapshot(header: &SnapshotHeader, base: &World, next: &World) -> Vec<u8> {
    let mut despawns = vec![0_u8; 5 * (base.len() + 1)];
    let mut d = Writer::new(&mut despawns);
    let mut dn = 0;
    for (id, _) in base.iter() {
        if next.get(id).is_none() {
            encode_despawn(&mut d, id).unwrap();
            dn += 1;
        }
    }
    let mut updates = vec![0_u8; MAX_ENTITY_LEN * (next.len() + 1)];
    let mut u = Writer::new(&mut updates);
    let mut un = 0;
    for (id, e) in next.iter() {
        if base.get(id) != Some(e) {
            encode_entity(&mut u, id, base.get(id), e).unwrap();
            un += 1;
        }
    }
    let (d, u) = (d.written().unwrap(), u.written().unwrap());
    let mut out = vec![0_u8; SNAPSHOT_HEADER_MAX_LEN + d.len() + u.len()];
    let mut w = Writer::new(&mut out);
    encode_snapshot(&mut w, header, dn, d, un, u).unwrap();
    w.written().unwrap().to_vec()
}

fn apply(msg: &[u8], base: &World, schema: &Schema) -> Result<(SnapshotHeader, World), WireError> {
    let ServerMessage::Snapshot(s) = decode_server_message(msg)? else {
        panic!("not a Snapshot");
    };
    let (h, body) = s.header()?;
    Ok((h, body.apply(base, schema)?))
}

fn world(entities: &[(u32, Entity)]) -> World {
    entities
        .iter()
        .map(|(id, e)| (EntityId::new(*id), *e))
        .collect()
}

fn header(t: u32, baseline: Option<u32>, seq: Option<u32>) -> SnapshotHeader {
    SnapshotHeader {
        tick: tick(t),
        baseline: baseline.map(tick),
        last_processed_seq: seq,
    }
}

#[test]
fn entity_update_layout() {
    let mut b = [0_u8; MAX_ENTITY_LEN];
    let enc = |b: &mut [u8], id, base: Option<&Entity>, next: &Entity| {
        let mut w = Writer::new(b);
        encode_entity(&mut w, EntityId::new(id), base, next).unwrap();
        w.written().unwrap().to_vec()
    };
    // New: deltas against zeros; only non-zero fields set bits.
    let a = entity(1, &[50_000, 0, 7, 0]);
    assert_eq!(
        enc(&mut b, 3, None, &a),
        [3, 0b1011, 1, 0xA0, 0x8D, 0x06, 14]
    );
    // Changed: only the changed field, wrapping at int32.
    let a2 = entity(1, &[i32::MIN, 0, 7, 0]);
    let wrap = enc(&mut b, 3, Some(&a), &a2);
    assert_eq!(&wrap[..2], [3, 0b10]);
    // A type change is new.
    let p = entity(2, &[1, 1]);
    assert_eq!(enc(&mut b, 3, Some(&a), &p), [3, 0b111, 2, 2, 2]);
    // The longest update: a five-byte id, flags and type, and 31 five-byte deltas.
    let wide = Schema::new([(0xFFFF_FFFF, FieldCount::new(31).unwrap())]).unwrap();
    let fields = [i32::MIN; 31];
    let e = entity(0xFFFF_FFFF, &fields);
    let bytes = enc(&mut b, 0xFFFF_FFFF, None, &e);
    assert_eq!(bytes.len(), MAX_ENTITY_LEN);
    let mut out = vec![0_u8; 200];
    let mut w = Writer::new(&mut out);
    encode_snapshot(
        &mut w,
        &header(MAX_INPUT_SEQ, Some(MAX_INPUT_SEQ - 1), Some(MAX_INPUT_SEQ)),
        0,
        &[],
        1,
        &bytes,
    )
    .unwrap();
    let msg = w.written().unwrap().to_vec();
    let (_, got) = apply(&msg, &World::new(), &wide).unwrap();
    assert_eq!(got.get(EntityId::new(0xFFFF_FFFF)), Some(&e));
}

#[test]
fn snapshot_header_and_its_checks() {
    let full = diff_snapshot(&header(5, None, None), &World::new(), &World::new());
    assert_eq!(full, [0x22, 5, 0, 0, 0, 0]);
    let (h, w) = apply(&full, &World::new(), &schema()).unwrap();
    assert_eq!((h, w.len()), (header(5, None, None), 0));
    // The longest header.
    let top = header(MAX_INPUT_SEQ, Some(MAX_INPUT_SEQ - 1), Some(MAX_INPUT_SEQ));
    let mut b = [0_u8; SNAPSHOT_HEADER_MAX_LEN];
    let mut w = Writer::new(&mut b);
    encode_snapshot(
        &mut w,
        &top,
        MAX_ENTITIES_PER_SNAPSHOT,
        &[],
        MAX_ENTITIES_PER_SNAPSHOT,
        &[],
    )
    .unwrap();
    assert_eq!(w.len(), SNAPSHOT_HEADER_MAX_LEN);
    let ServerMessage::Snapshot(s) = decode_server_message(w.written().unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(s.header().unwrap().0, top);

    let codec = |e| Err(WireError::Codec(e));
    let h = |b: &[u8]| {
        let ServerMessage::Snapshot(s) = decode_server_message(b).unwrap() else {
            panic!()
        };
        s.header().map(|(h, _)| h)
    };
    // A tick of 2³² − 1 is over the maximum (TS varUMax).
    assert_eq!(
        h(&cat(&[&[0x22], &var_u(u32::MAX), &[0, 0]])),
        codec(CodecError::OverMaximum)
    );
    assert_eq!(h(&[0x22, 5, 0]), codec(CodecError::Truncated));
    // baselineTick ≥ tick.
    assert_eq!(h(&[0x22, 5, 6, 0]), codec(CodecError::OutOfRange));
    assert_eq!(h(&[0x22, 5, 7, 0]), codec(CodecError::OutOfRange));
    assert_eq!(h(&[0x22, 0, 1, 0]), codec(CodecError::OutOfRange));
    assert_eq!(h(&[0x22, 5, 5, 0]).unwrap().baseline, Some(tick(4)));
    // The header is read without the body: a broken body still gives a header.
    assert_eq!(h(&[0x22, 5, 0, 3, 0xFF]).unwrap(), header(5, None, Some(2)));
    // The encoder refuses what the decoder refuses.
    let mut b = [0_u8; 64];
    let mut w = Writer::new(&mut b);
    assert_eq!(
        encode_snapshot(&mut w, &header(5, Some(5), None), 0, &[], 0, &[]),
        Err(CodecError::OutOfRange)
    );
    assert_eq!(
        encode_snapshot(&mut w, &header(5, None, None), 4097, &[], 0, &[]),
        Err(CodecError::OverMaximum)
    );
    assert_eq!(
        encode_snapshot(&mut w, &header(5, None, Some(u32::MAX)), 0, &[], 0, &[]),
        Err(CodecError::OverMaximum)
    );
    assert_eq!(w.len(), 0);
}

#[test]
fn apply_checks_in_ts_order() {
    let s = schema();
    let base = world(&[
        (1, entity(1, &[10, 20, 1, 0])),
        (1_000_000, entity(2, &[5, 6])),
    ]);
    let body = |rest: &[u8]| cat(&[&[0x22, 9, 5, 0], rest]);
    let a = |rest: &[u8]| apply(&body(rest), &base, &s).map(|(_, w)| w);
    // Despawns: an unknown id is fine; then the update count.
    let w = a(&[2, 1, 77, 0]).unwrap();
    assert_eq!(w.len(), 1);
    assert!(w.get(EntityId::new(1)).is_none());
    // The counts' maxima, before their items.
    assert_eq!(
        a(&cat(&[&var_u(4097)])),
        Err(CodecError::OverMaximum.into())
    );
    assert_eq!(
        a(&cat(&[&[0], &var_u(4097)])),
        Err(CodecError::OverMaximum.into())
    );
    assert_eq!(a(&[0, 1]), Err(CodecError::Truncated.into()));
    // A new entity of a type the schema lacks.
    assert_eq!(a(&[0, 1, 5, 1, 9]), Err(WireError::UnknownEntityType));
    // A delta for an entity the baseline lacks, or one despawned earlier in the snapshot.
    assert_eq!(a(&[0, 1, 5, 0b10]), Err(WireError::UnknownEntity));
    assert_eq!(a(&[1, 1, 1, 1, 0b10, 2]), Err(WireError::UnknownEntity));
    // A mask bit at or above the field count: 4 fields, bit 4; a pickup's bit 2.
    assert_eq!(a(&[0, 1, 1, 0b10_0000, 2]), Err(WireError::FieldMask));
    let pickup = cat(&[&[0, 1], &var_u(1_000_000), &[0b1000]]);
    assert_eq!(a(&pickup), Err(WireError::FieldMask));
    let new_pickup = cat(&[&[0, 1], &var_u(1_000_001), &[0b1001, 2]]);
    assert_eq!(a(&new_pickup), Err(WireError::FieldMask));
    // The unknown type is checked before the mask (TS: the type, then the mask).
    assert_eq!(
        a(&[0, 1, 5, 0xFF, 0x01, 9]),
        Err(WireError::UnknownEntityType)
    );
    // Trailing bytes after the updates.
    assert_eq!(a(&[0, 0, 0]), Err(CodecError::TrailingBytes.into()));
    // Two updates of one entity apply in order; an id's type change makes it new.
    let w = a(&[0, 2, 1, 0b10, 2, 1, 0b10, 4]).unwrap();
    assert_eq!(w.get(EntityId::new(1)).unwrap().fields(), [13, 20, 1, 0]);
    let w = a(&[0, 1, 1, 0b11, 2, 14]).unwrap();
    assert_eq!(w.get(EntityId::new(1)), Some(&entity(2, &[7, 0])));
    // A set bit on an unchanged field is accepted (a zero delta).
    let w = a(&[0, 1, 1, 0b10, 0]).unwrap();
    assert_eq!(w, base);
    // Fields wrap at int32.
    let wrap = cat(&[&[0, 1, 1, 0b10], &var_u(0xFFFF_FFFE)]);
    let w = a(&wrap).unwrap();
    assert_eq!(
        w.get(EntityId::new(1)).unwrap().fields()[0],
        i32::MAX.wrapping_add(10)
    );
}

#[test]
fn snapshot_round_trips_against_a_baseline() {
    let mut g = SplitMix64(SEED ^ 7);
    let s = schema();
    for _ in 0..500 {
        let base = random_world(&mut g, 40);
        let next = random_world(&mut g, 40);
        let h = header(100, Some(99), Some(g.next() as u32 & 0xFFFF));
        let msg = diff_snapshot(&h, &base, &next);
        let (got_h, got) = apply(&msg, &base, &s).unwrap();
        assert_eq!(got_h, h);
        assert_eq!(got, next);
    }
}

fn random_world(g: &mut SplitMix64, max: u64) -> World {
    let mut m = BTreeMap::new();
    for _ in 0..g.below(max) {
        let id = g.below(48) as u32;
        let e = if g.below(2) == 0 {
            entity(1, &[small(g), small(g), small(g), small(g)])
        } else {
            entity(2, &[small(g), small(g)])
        };
        m.insert(EntityId::new(id), e);
    }
    m.into_iter().collect()
}

fn small(g: &mut SplitMix64) -> i32 {
    match g.below(4) {
        0 => 0,
        1 => g.next() as i32,
        _ => (g.below(5) as i32) - 2,
    }
}

// ------------------------------------------------------------------------ properties

/// Valid Inputs of every shape, to mutate.
fn input_pool(g: &mut SplitMix64) -> Vec<Vec<u8>> {
    (0..64)
        .map(|_| {
            let n = g.below(17) as usize;
            let inputs: Vec<ArenaInput> = (0..n)
                .map(|_| ai(g.below(3) as i8 - 1, g.below(3) as i8 - 1, g.below(2) == 0))
                .collect();
            let newest = n as u32 + g.below(1 << 20) as u32;
            let ack = (g.below(2) == 0).then(|| tick(g.below(40) as u32));
            enc_input(newest, &inputs, ack, g.next() as u32)
        })
        .collect()
}

fn mutate(g: &mut SplitMix64, mut bytes: Vec<u8>) -> Vec<u8> {
    match g.below(5) {
        0 => bytes.truncate(g.below(bytes.len() as u64 + 1) as usize),
        1 => {
            for _ in 0..=g.below(4) {
                if !bytes.is_empty() {
                    let at = g.below(bytes.len() as u64) as usize;
                    bytes[at] = g.byte();
                }
            }
        }
        2 => {
            let at = g.below(bytes.len() as u64 + 1) as usize;
            bytes.insert(at, g.byte());
        }
        3 => bytes.push(g.byte()),
        _ => {
            if !bytes.is_empty() {
                let at = g.below(bytes.len() as u64) as usize;
                bytes[at] ^= 1 << g.below(8);
            }
        }
    }
    bytes
}

#[test]
fn property_only_the_typed_error_escapes_the_input_decoder() {
    let mut g = SplitMix64(SEED);
    let pool = input_pool(&mut g);
    let mut seen: BTreeMap<&'static str, u64> = BTreeMap::new();
    for case in 0..CASES {
        let bytes = match case % 3 {
            0 => pool[g.below(pool.len() as u64) as usize].clone(),
            1 => {
                let pick = pool[g.below(pool.len() as u64) as usize].clone();
                mutate(&mut g, pick)
            }
            _ => {
                let n = g.below(48) as usize;
                let mut b: Vec<u8> = (0..n).map(|_| g.byte()).collect();
                if g.below(2) == 0 && !b.is_empty() {
                    b[0] = 0x21;
                }
                b
            }
        };
        let server_tick = (g.below(3) != 0).then(|| tick(g.below(64) as u32));
        let key = match dec_input(&bytes, server_tick) {
            Ok((m, inputs)) => {
                // Accepted: the fields are in their domains, and the decode is stable under
                // a canonical re-encoding (E9 leniency: the bytes themselves may differ).
                assert!(m.newest_seq <= MAX_INPUT_SEQ && usize::from(m.count) <= 16);
                assert!(u64::from(m.count) <= u64::from(m.newest_seq) + 1);
                assert!(m.ack.is_none_or(|a| server_tick.is_some_and(|t| a <= t)));
                let again = enc_input(m.newest_seq, &inputs, m.ack, m.view_tick_256);
                assert_eq!(dec_input(&again, server_tick).unwrap(), (m, inputs));
                "ok"
            }
            Err(WireError::Empty) => "empty",
            Err(WireError::UnexpectedType(_)) => "type",
            Err(WireError::Codec(_)) => "codec",
            Err(WireError::Runs(_)) => "runs",
            Err(WireError::AckBeyondTick) => "ack",
            Err(e) => panic!("the server's Input decoder returned {e:?}"),
        };
        *seen.entry(key).or_default() += 1;
    }
    for k in ["ok", "empty", "type", "codec", "runs", "ack"] {
        assert!(
            seen.get(k).copied().unwrap_or(0) > 0,
            "{k} never reached: {seen:?}"
        );
    }
    assert!(seen["ok"] > CASES / 10, "{seen:?}");
}

/// Valid server messages to mutate: Welcomes, and Snapshots against a few baselines.
fn server_pool(g: &mut SplitMix64, bases: &[World]) -> Vec<Vec<u8>> {
    let mut pool = Vec::new();
    for _ in 0..16 {
        let w = welcome(1 + g.below(1000) as u32, 1 + g.below(9) as u32, None);
        pool.push(enc_welcome(&w));
    }
    for _ in 0..96 {
        let b = g.below(bases.len() as u64 + 1) as usize;
        let next = random_world(g, 40);
        let (base, baseline) = match bases.get(b) {
            Some(w) => (w.clone(), Some(10)),
            None => (World::new(), None),
        };
        pool.push(diff_snapshot(&header(20, baseline, None), &base, &next));
    }
    pool
}

#[test]
fn property_only_the_typed_error_escapes_the_client_decoders() {
    let mut g = SplitMix64(SEED ^ 3);
    let s = schema();
    let bases: Vec<World> = (0..4).map(|_| random_world(&mut g, 40)).collect();
    let pool = server_pool(&mut g, &bases);
    let mut seen: BTreeMap<&'static str, u64> = BTreeMap::new();
    for case in 0..CASES {
        let bytes = match case % 3 {
            0 => pool[g.below(pool.len() as u64) as usize].clone(),
            1 => {
                let pick = pool[g.below(pool.len() as u64) as usize].clone();
                mutate(&mut g, pick)
            }
            _ => {
                let n = g.below(64) as usize;
                let mut b: Vec<u8> = (0..n).map(|_| g.byte()).collect();
                if !b.is_empty() {
                    b[0] = [0x20, 0x22, 0x22, g.byte()][g.below(4) as usize];
                }
                b
            }
        };
        let base = &bases[g.below(bases.len() as u64) as usize];
        let before = base.clone();
        let key = match decode_server_message(&bytes) {
            Ok(ServerMessage::Welcome(w)) => {
                // L3: an accepted Welcome is canonical.
                assert_eq!(enc_welcome(&w), bytes);
                "welcome"
            }
            Ok(ServerMessage::Snapshot(m)) => match m.header() {
                Ok((h, body)) => {
                    assert!(h.baseline.is_none_or(|b| b < h.tick));
                    match body.apply(base, &s) {
                        Ok(w) => {
                            assert!(w.len() <= base.len() + MAX_ENTITIES_PER_SNAPSHOT as usize);
                            "applied"
                        }
                        Err(WireError::Codec(_)) => "codec",
                        Err(WireError::UnknownEntityType) => "type?",
                        Err(WireError::UnknownEntity) => "entity?",
                        Err(WireError::FieldMask) => "mask",
                        Err(e) => panic!("apply returned {e:?}"),
                    }
                }
                Err(WireError::Codec(_)) => "codec",
                Err(e) => panic!("the Snapshot header returned {e:?}"),
            },
            Err(WireError::Empty) => "empty",
            Err(WireError::UnexpectedType(_)) => "type",
            Err(WireError::Codec(_)) => "codec",
            Err(e) => panic!("the client's decoder returned {e:?}"),
        };
        // Atomic: the baseline is never changed, whatever the outcome.
        assert_eq!(*base, before);
        *seen.entry(key).or_default() += 1;
    }
    for k in [
        "welcome", "applied", "codec", "type?", "entity?", "mask", "empty", "type",
    ] {
        assert!(
            seen.get(k).copied().unwrap_or(0) > 0,
            "{k} never reached: {seen:?}"
        );
    }
}

/// A codec whose every item is 100 bytes: 16 of them do not fit an Input (the client's
/// tests use it; it lives here because only `wire/` may name the `Reader`).
#[derive(Debug)]
pub(crate) struct Fat;

impl ItemCodec for Fat {
    type Item = u8;

    fn encode(&self, item: &u8, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_bytes(&[*item; 100])
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_bytes(100).map(|b| b[0])
    }

    fn equals(&self, a: &u8, b: &u8) -> bool {
        a == b
    }
}
