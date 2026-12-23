//! The v2 replication decoders (PROTOCOL v2 P.8, P.13): each reject with its accepted neighbour,
//! reconstruction at its edges, and the seeded properties C15v2 asks of every v2 decoder: only the
//! typed error escapes, and an accepted input re-encodes byte for byte (a Snapshot, up to update
//! and despawn order).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{EntityId, Tick};

use super::{
    Entity, INPUTS_PER_PACKET, InputV2, InputV2Fields, ServerMessageV2, TickRate,
    WELCOME_V2_MAX_LEN, WelcomeV2, WireError, World, decode_input_v2, decode_server_message_v2,
    encode_input_v2, encode_welcome_v2, reconstruct_ack, reconstruct_seq,
};

/// C1's splitmix64, as M1's property tests.
struct Mix(u64);

impl Mix {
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
}

fn t(n: u32) -> Tick {
    Tick::new(n).unwrap()
}

fn input(n: u8) -> ArenaInput {
    let x = [Axis::Zero, Axis::Pos, Axis::Neg];
    ArenaInput {
        dx: x[usize::from(n % 3)],
        dy: x[usize::from((n / 3) % 3)],
        boost: n.is_multiple_of(2),
    }
}

fn neutral() -> [ArenaInput; INPUTS_PER_PACKET] {
    core::array::from_fn(|_| input(0))
}

fn dec(m: &[u8]) -> Result<(InputV2, [ArenaInput; INPUTS_PER_PACKET]), WireError> {
    let mut out = neutral();
    decode_input_v2(&ArenaInputCodec, m, &mut out).map(|h| (h, out))
}

fn enc(newest: u32, inputs: &[ArenaInput], ack: Option<u32>, views: &[Option<i64>]) -> Vec<u8> {
    enc_err(newest, inputs, ack, views).unwrap()
}

fn enc_err(
    newest: u32,
    inputs: &[ArenaInput],
    ack: Option<u32>,
    views: &[Option<i64>],
) -> Result<Vec<u8>, WireError> {
    let mut b = [0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_input_v2(
        &ArenaInputCodec,
        &mut w,
        &InputV2Fields {
            newest_seq: newest,
            inputs,
            ack: ack.map(t),
            views,
        },
    )?;
    Ok(w.written().unwrap().to_vec())
}

fn distinct(n: usize) -> Vec<ArenaInput> {
    (0..n).map(|i| input(i as u8 + 1)).collect()
}

fn welcome() -> WelcomeV2 {
    WelcomeV2 {
        tick_rate: TickRate::new(60).unwrap(),
        snapshot_every_ticks: NonZeroU32::new(2).unwrap(),
        server_tick: Some(t(9)),
        sim_id: [3; 32],
        max_world_entities: NonZeroU32::new(500).unwrap(),
    }
}

fn welcome_bytes(w: &WelcomeV2) -> Vec<u8> {
    let mut b = [0_u8; WELCOME_V2_MAX_LEN];
    let mut wr = Writer::new(&mut b);
    encode_welcome_v2(&mut wr, w).unwrap();
    wr.written().unwrap().to_vec()
}

// ---- Welcome ----

#[test]
fn a_welcome_round_trips_and_every_field_is_judged() {
    let w = welcome();
    let m = welcome_bytes(&w);
    assert_eq!(
        decode_server_message_v2(&m).unwrap(),
        ServerMessageV2::Welcome(w)
    );
    let no_tick = WelcomeV2 {
        server_tick: None,
        ..w
    };
    assert_eq!(
        decode_server_message_v2(&welcome_bytes(&no_tick)).unwrap(),
        ServerMessageV2::Welcome(no_tick)
    );

    let fatal = |m: &[u8]| decode_server_message_v2(m).unwrap_err();
    let tail = |cap: &[u8]| {
        let mut b = vec![0x20, 60, 2, 10];
        b.extend_from_slice(&[3; 32]);
        b.extend_from_slice(cap);
        b
    };
    assert!(
        decode_server_message_v2(&tail(&[1])).is_ok(),
        "cap 1, the lowest"
    );
    assert!(
        decode_server_message_v2(&tail(&[0x80, 0x80, 0x40])).is_ok(),
        "cap 2²⁰, the highest"
    );
    assert_eq!(fatal(&tail(&[0])), WireError::Codec(CodecError::OutOfRange));
    assert_eq!(
        fatal(&tail(&[0x81, 0x80, 0x40])),
        WireError::Codec(CodecError::OutOfRange),
        "2²⁰ + 1"
    );
    assert_eq!(
        fatal(&[&tail(&[1])[..], &[0]].concat()),
        WireError::Codec(CodecError::TrailingBytes)
    );
    assert!(matches!(fatal(&m[..m.len() - 1]), WireError::Codec(_)));
    assert!(
        matches!(fatal(&m[..20]), WireError::Codec(_)),
        "a short simId"
    );
    assert_eq!(fatal(&[]), WireError::Empty);
    assert_eq!(fatal(&[0x21, 0, 0]), WireError::UnexpectedType(0x21));
    assert_eq!(fatal(&[0x10]), WireError::UnexpectedType(0x10));
    let mut zero_rate = m.clone();
    zero_rate[1] = 0;
    assert_eq!(fatal(&zero_rate), WireError::Codec(CodecError::OutOfRange));
    let mut zero_every = m;
    zero_every[2] = 0;
    assert_eq!(fatal(&zero_every), WireError::Codec(CodecError::OutOfRange));
    // A v1 Welcome is not a v2 one.
    assert!(matches!(fatal(&[0x20, 60, 2, 10]), WireError::Codec(_)));
}

#[test]
fn the_encoder_refuses_what_the_decoder_refuses() {
    let w = WelcomeV2 {
        max_world_entities: NonZeroU32::new((1 << 20) + 1).unwrap(),
        ..welcome()
    };
    let mut b = [0_u8; 64];
    let mut wr = Writer::new(&mut b);
    assert_eq!(
        encode_welcome_v2(&mut wr, &w).unwrap_err(),
        CodecError::OutOfRange
    );
    assert_eq!(wr.len(), 0);
}

// ---- Input ----

#[test]
fn an_input_with_a_steady_run_is_one_flags_byte_and_an_anchor() {
    let i = distinct(3);
    let views = [Some(1_000), Some(1_256), Some(1_512)];
    let m = enc(70_000, &i, Some(5), &views);
    // 0x21 | u16 low | count×2+1 | mask | 3 items | u16 ack | flags 0 | anchor.
    let (h, out) = dec(&m).unwrap();
    assert_eq!(h.newest_seq_low, (70_000_u32 & 0xFFFF) as u16);
    assert_eq!((h.count, h.ack_low, h.viewless), (3, Some(5), 0));
    assert_eq!(&out[..3], &i[..]);
    assert!(!h.unsteady());
    let v = h.views(t(5));
    assert_eq!(&v[..4], &[Some(1_000), Some(1_256), Some(1_512), None]);
    // 64-bit signed, from a tick past u32 × 256's reach.
    let v = h.views(t(Tick::MAX.get()));
    let anchor = 5 * 256 - 1_512_i64;
    assert_eq!(v[2], Some(i64::from(Tick::MAX.get()) * 256 - anchor));
}

#[test]
fn one_delay_change_is_steady_and_two_are_not() {
    let i = distinct(4);
    let one = [Some(0), Some(256), Some(700), Some(956)];
    let (h, _) = dec(&enc(9, &i, Some(9), &one)).unwrap();
    assert!(!h.unsteady());
    assert_eq!(&h.views(t(9))[..4], &one);
    let two = [Some(0), Some(300), Some(700), Some(956)];
    let (h, _) = dec(&enc(9, &i, Some(9), &two)).unwrap();
    assert!(h.unsteady());
    assert_eq!(&h.views(t(9))[..4], &two, "still decoded exactly");
}

#[test]
fn viewless_inputs_are_the_oldest_and_views_line_up_with_the_rest() {
    let i = distinct(5);
    let views = [None, None, Some(5_000), Some(5_256), Some(5_512)];
    let (h, _) = dec(&enc(20, &i, Some(9), &views)).unwrap();
    assert_eq!(h.viewless, 2);
    assert_eq!(
        &h.views(t(9))[..6],
        &[None, None, Some(5_000), Some(5_256), Some(5_512), None]
    );

    // k = n: no anchor at all.
    let (h, _) = dec(&enc(20, &i, Some(9), &[None; 5])).unwrap();
    assert_eq!(h.viewless, 5);
    assert!(h.views(t(9)).iter().all(Option::is_none));

    // hasAck = 0: no run, all viewless.
    let m = enc(20, &i, None, &[None; 5]);
    let (h, _) = dec(&m).unwrap();
    assert_eq!((h.ack_low, h.viewless), (None, 5));

    // An ack with no inputs: no run either.
    let m = enc(20, &[], Some(9), &[]);
    let (h, _) = dec(&m).unwrap();
    assert_eq!((h.count, h.ack_low), (0, Some(9)));
    assert_eq!(
        *m.last().unwrap(),
        9_u8.wrapping_mul(0),
        "the u16's high byte ends it"
    );

    // The encoder refuses what the grammar cannot say.
    let bad = |v: &[Option<i64>], ack| enc_err(20, &i[..v.len()], ack, v).unwrap_err();
    let range = WireError::Codec(CodecError::OutOfRange);
    assert_eq!(
        bad(&[Some(0), None], Some(9)),
        range,
        "a view before a viewless"
    );
    assert_eq!(bad(&[None, Some(0)], None), range, "a view with no ack");
    assert_eq!(
        enc_err(20, &i, Some(9), &[None]).unwrap_err(),
        range,
        "misaligned"
    );
}

/// P.8: magnitude below 2²⁰, anchor and d alike, exactly.
#[test]
fn view_terms_stop_at_2_to_the_20() {
    let i = distinct(2);
    let edge = (1_i64 << 20) - 1;
    let ack = 8_192_u32; // ack × 256 = 2²¹
    let a = i64::from(ack) * 256;
    assert!(enc_err(9, &i[..1], Some(ack), &[Some(a - edge)]).is_ok());
    assert_eq!(
        enc_err(9, &i[..1], Some(ack), &[Some(a - edge - 1)]).unwrap_err(),
        WireError::ViewRun
    );
    assert!(enc_err(9, &i[..1], Some(ack), &[Some(a + edge)]).is_ok());
    assert_eq!(
        enc_err(9, &i[..1], Some(ack), &[Some(a + edge + 1)]).unwrap_err(),
        WireError::ViewRun
    );
    let d_ok = [Some(a - 256 - edge), Some(a)];
    assert!(enc_err(9, &i, Some(ack), &d_ok).is_ok());
    let d_far = [Some(a - 256 - edge - 1), Some(a)];
    assert_eq!(
        enc_err(9, &i, Some(ack), &d_far).unwrap_err(),
        WireError::ViewRun
    );
    assert_eq!(
        enc_err(9, &i[..1], Some(ack), &[Some(i64::MIN)]).unwrap_err(),
        WireError::ViewRun,
        "never a wrap"
    );

    // The decoder's own side, on hand-built bytes.
    let base = enc(1, &[input(0)], Some(0), &[Some(0)]);
    let head = |flags: &[u8]| [&base[..base.len() - 2], flags].concat();
    assert_eq!(head(&[0, 0]), base, "the hand-built shape is the encoder's");
    assert!(dec(&head(&[0, 0])).is_ok());
    // zigzag(2²⁰ − 1) and zigzag(2²⁰).
    let near: u32 = ((1 << 20) - 1) * 2;
    let far: u32 = (1 << 20) * 2;
    let var = |v: u32| {
        let mut o = [0_u8; 5];
        let n = netcore_base::codec::encode_var_u32(v, &mut o).unwrap();
        o[..n].to_vec()
    };
    assert!(dec(&head(&[&[0_u8][..], &var(near)].concat())).is_ok());
    assert_eq!(
        dec(&head(&[&[0_u8][..], &var(far)].concat())).unwrap_err(),
        WireError::ViewRun
    );
}

/// A negative d past the range, as well as a positive one (review F); a negative anchor is pinned above.
#[test]
fn a_negative_d_stops_at_2_to_the_20_too() {
    let i = [input(0), input(1)];
    let good = enc(9, &i, Some(0), &[Some(-256), Some(0)]);
    let shape = |d: i32| {
        let mut o = [0_u8; 5];
        let n = netcore_base::codec::encode_var_i32(d, &mut o).unwrap();
        let mut m = good[..good.len() - 2].to_vec();
        m.extend_from_slice(&[2, 0]); // bit 0 set, anchor 0
        m.extend_from_slice(&o[..n]);
        m
    };
    let edge = -((1_i32 << 20) - 1);
    let (h, _) = dec(&shape(edge)).unwrap();
    assert_eq!(h.views(t(0))[0], Some(-256 - i64::from(edge)));
    assert_eq!(dec(&shape(edge - 1)).unwrap_err(), WireError::ViewRun);
}

/// P.8's and P.13's Input rejects, by hand: each mutates an accepted message's one field.
#[test]
fn every_input_reject_has_its_accepted_neighbour() {
    let i = distinct(3);
    let good = enc(9, &i, Some(4), &[None, Some(10), Some(300)]);
    assert!(dec(&good).is_ok());
    // 0x21 | u16 | head | run: mask + 3×1-byte items | ack u16 | flags | k | anchor | d.
    let flags_at = 1 + 2 + 1 + 1 + 3 + 2;

    // A k outside 1..=n (with the rest of the message shaped for what it would mean).
    let mut k0 = good.clone();
    k0[flags_at + 1] = 0;
    assert_eq!(dec(&k0).unwrap_err(), WireError::ViewRun);
    let mut k4 = good.clone();
    k4[flags_at + 1] = 4;
    assert_eq!(dec(&k4).unwrap_err(), WireError::ViewRun);

    // A mask bit at or above m − 1: m = 2 here, so bit 1 is the first refused.
    let mut high = good.clone();
    high[flags_at] = (0b10 << 1) | 1;
    assert_eq!(dec(&high).unwrap_err(), WireError::ViewRun);

    // A set d bit whose d is 0.
    let mut zero_d = good.clone();
    let last = zero_d.len() - 1;
    zero_d[flags_at] |= 0b1 << 1;
    zero_d[last] = 0;
    assert_ne!(dec(&good).unwrap().0.views(t(4))[1], None);
    let mut with_zero = zero_d;
    with_zero.push(0);
    assert_eq!(dec(&with_zero).unwrap_err(), WireError::NonCanonical);

    // A count over 16.
    let over = [&[0x21, 0, 0][..], &[17 * 2]].concat();
    assert_eq!(
        dec(&over).unwrap_err(),
        WireError::Codec(CodecError::OverMaximum)
    );

    // Trailing bytes, in each of the message's three shapes, and truncation.
    for m in [
        good.clone(),
        enc(9, &i, None, &[None, None, None]),
        enc(9, &[], Some(4), &[]),
    ] {
        let mut long = m.clone();
        long.push(0);
        assert_eq!(
            dec(&long).unwrap_err(),
            WireError::Codec(CodecError::TrailingBytes),
            "{m:02x?}"
        );
        for n in 1..m.len() {
            assert!(
                matches!(dec(&m[..n]), Err(WireError::Codec(_) | WireError::Runs(_))),
                "{n}"
            );
        }
    }
    assert_eq!(dec(&[]).unwrap_err(), WireError::Empty);
    assert_eq!(dec(&[0x20]).unwrap_err(), WireError::UnexpectedType(0x20));
    assert_eq!(dec(&[0x11]).unwrap_err(), WireError::UnexpectedType(0x11));
}

/// P.13's runs rule: a set bit on an item equal to its reference, where v1 decoded it.
#[test]
fn a_set_run_bit_on_an_equal_item_is_refused() {
    let same = [input(1), input(1)];
    let m = enc(5, &same, None, &[None, None]);
    assert_eq!(m[4], 0b01, "the encoder clears that bit");
    assert!(dec(&m).is_ok());
    // Bit 1 set, and the equal item written.
    let noisy = [&m[..4], &[0b11], &m[5..], &m[5..]].concat();
    assert_eq!(dec(&noisy).unwrap_err(), WireError::NonCanonical);
    // The control: bit 1 set on an item that differs.
    let other = enc(5, &[input(1), input(2)], None, &[None, None]);
    assert_eq!(other[4], 0b11);
    assert!(dec(&other).is_ok());
    // Non-canonical varints in the mask stay Codec's, not the leniency's.
    let over_long = [&m[..4], &[0x81, 0x00], &m[5..]].concat();
    assert!(matches!(
        dec(&over_long),
        Err(WireError::Codec(_) | WireError::Runs(_))
    ));
}

// ---- Reconstruction, from non-zero starts and at the exact edges ----

#[test]
fn newest_seq_reconstructs_within_its_window() {
    assert_eq!(reconstruct_seq(0, 0), Ok(0));
    assert_eq!(reconstruct_seq(32_767, 0), Ok(32_767), "the window's top");
    assert_eq!(
        reconstruct_seq(32_768, 0),
        Err(WireError::SeqRange),
        "congruent to −32,768: below 0"
    );
    // Across the wrap, both ways, around R = 100,000 (low 34,464).
    assert_eq!(reconstruct_seq(34_464, 100_000), Ok(100_000));
    assert_eq!(reconstruct_seq(34_463, 100_000), Ok(99_999));
    let top = 100_000 + 32_767;
    assert_eq!(reconstruct_seq((top & 0xFFFF) as u16, 100_000), Ok(top));
    let bottom = 100_000 - 32_768;
    assert_eq!(
        reconstruct_seq((bottom & 0xFFFF) as u16, 100_000),
        Ok(bottom)
    );
    // Just past the top of the window is the bottom's value.
    assert_eq!(
        reconstruct_seq(((top + 1) & 0xFFFF) as u16, 100_000),
        Ok(bottom)
    );
    // The domain's top.
    let max = 0xFFFF_FFFE_u32;
    assert_eq!(reconstruct_seq(0xFFFE, max - 3), Ok(max));
    assert_eq!(
        reconstruct_seq(0xFFFF, max),
        Err(WireError::SeqRange),
        "2³² − 1, one above"
    );
    assert_eq!(reconstruct_seq(0, max), Err(WireError::SeqRange), "2³²");
}

#[test]
fn the_ack_reconstructs_at_or_below_the_servers_tick() {
    let e = Err(WireError::AckBeyondTick);
    assert_eq!(reconstruct_ack(0, None), e, "no server tick yet");
    assert_eq!(reconstruct_ack(0, Some(t(0))), Ok(t(0)));
    assert_eq!(reconstruct_ack(1, Some(t(0))), e, "below 0");
    assert_eq!(reconstruct_ack(5, Some(t(5))), Ok(t(5)));
    assert_eq!(reconstruct_ack(6, Some(t(5))), e, "T + 1 would be −65,531");
    // Past the first wrap: the latest congruent value at or below T.
    assert_eq!(reconstruct_ack(6, Some(t(70_000))), Ok(t(65_542)));
    assert_eq!(reconstruct_ack(4_464, Some(t(70_000))), Ok(t(70_000)));
    assert_eq!(
        reconstruct_ack(4_465, Some(t(70_000))),
        Ok(t(4_465)),
        "a full 2¹⁶ back"
    );
    let top = Tick::MAX;
    assert_eq!(reconstruct_ack(0xFFFE, Some(top)), Ok(top));
    assert_eq!(
        reconstruct_ack(0xFFFF, Some(top)),
        Ok(t(top.get() - 65_535))
    );
}

// ---- Snapshot (P.13) ----

/// `tick+1`-encoded baseline; a snapshot of despawn ids and raw update bytes.
fn snap(tick: u8, baseline: Option<u8>, despawns: &[u8], updates: &[&[u8]]) -> Vec<u8> {
    let mut m = vec![
        0x22,
        tick,
        baseline.map_or(0, |b| b + 1),
        0,
        despawns.len() as u8,
    ];
    m.extend_from_slice(despawns);
    m.push(updates.len() as u8);
    for u in updates {
        m.extend_from_slice(u);
    }
    m
}

fn apply2(m: &[u8], base: &World, cap: u32) -> Result<World, WireError> {
    let ServerMessageV2::Snapshot(s) = decode_server_message_v2(m)? else {
        panic!("not a Snapshot");
    };
    let (_, body) = s.header()?;
    body.apply_v2(base, &arena_schema().unwrap(), cap)
}

/// An avatar (type 1, four fields) at 1, a pickup (type 2, two fields) at 2.
fn base() -> World {
    [
        (EntityId::new(1), Entity::new(1, &[1, 2, 3, 4]).unwrap()),
        (EntityId::new(2), Entity::new(2, &[5, 6]).unwrap()),
    ]
    .into_iter()
    .collect()
}

#[test]
fn a_canonical_snapshot_applies_and_each_p13_reject_is_refused() {
    let b = base();
    let nc = Err(WireError::NonCanonical);

    // The accepted shapes.
    let good = apply2(
        &snap(9, Some(3), &[2], &[&[1, 0b10, 4], &[7, 0b11, 2, 40]]),
        &b,
        10,
    )
    .unwrap();
    assert_eq!(
        good.get(EntityId::new(1)).unwrap().fields(),
        [1 + 2, 2, 3, 4]
    );
    assert!(good.get(EntityId::new(2)).is_none());
    assert_eq!(good.get(EntityId::new(7)).unwrap().fields(), [20, 0]);

    // A set field bit whose delta is 0.
    assert_eq!(apply2(&snap(9, Some(3), &[], &[&[1, 0b10, 0]]), &b, 10), nc);
    assert_eq!(
        apply2(&snap(9, Some(3), &[], &[&[7, 0b11, 2, 0]]), &b, 10),
        nc,
        "on a new one too"
    );
    // An update that is not new with an empty mask.
    assert_eq!(apply2(&snap(9, Some(3), &[], &[&[1, 0]]), &b, 10), nc);
    // `isNew` on an entity the reference world holds with the same type.
    assert_eq!(apply2(&snap(9, Some(3), &[], &[&[1, 1, 1]]), &b, 10), nc);
    // … and its control: a type change is what isNew is for.
    let changed = apply2(&snap(9, Some(3), &[], &[&[1, 0b11, 2, 40]]), &b, 10).unwrap();
    assert_eq!(changed.get(EntityId::new(1)).unwrap().kind(), 2);
    // An update id repeated within one snapshot.
    assert_eq!(
        apply2(
            &snap(9, Some(3), &[], &[&[1, 0b10, 4], &[1, 0b100, 4]]),
            &b,
            10
        ),
        nc
    );
    // An id both despawned and updated, whichever way it reads.
    assert_eq!(
        apply2(&snap(9, Some(3), &[2], &[&[2, 0b10, 4]]), &b, 10),
        nc
    );
    assert_eq!(
        apply2(&snap(9, Some(3), &[2], &[&[2, 1, 2]]), &b, 10),
        nc,
        "despawned and re-created"
    );
    // A despawn of an entity the reference world does not hold, or a second time.
    assert_eq!(apply2(&snap(9, Some(3), &[9], &[]), &b, 10), nc);
    assert_eq!(apply2(&snap(9, Some(3), &[2, 2], &[]), &b, 10), nc);

    // A world over the cap, exactly: new ones against what stays.
    let grow = snap(9, Some(3), &[], &[&[7, 1, 2]]);
    assert_eq!(apply2(&grow, &b, 2), Err(WireError::WorldCap));
    assert_eq!(apply2(&grow, &b, 3).unwrap().len(), 3);
    // A despawn makes the room.
    assert_eq!(
        apply2(&snap(9, Some(3), &[1], &[&[7, 1, 2]]), &b, 2)
            .unwrap()
            .len(),
        2
    );

    // v1's rejects stay.
    assert_eq!(
        apply2(&snap(9, Some(3), &[], &[&[9, 0b10, 4]]), &b, 10),
        Err(WireError::UnknownEntity)
    );
    assert_eq!(
        apply2(&snap(9, Some(3), &[], &[&[7, 1, 9]]), &b, 10),
        Err(WireError::UnknownEntityType)
    );
    assert_eq!(
        apply2(&snap(9, Some(3), &[], &[&[2, 0b1000, 4]]), &b, 10),
        Err(WireError::FieldMask),
        "bit 2 of a 2-field type"
    );
    let mut trailing = snap(9, Some(3), &[], &[]);
    trailing.push(0);
    assert_eq!(
        apply2(&trailing, &b, 10),
        Err(WireError::Codec(CodecError::TrailingBytes))
    );
    // Atomic: the base is untouched, whatever failed.
    assert_eq!(b, base());
}

// ---- The properties (C15v2 › Common) ----

/// Only the typed error escapes the Input decoder, for any bytes; an accepted Input re-encodes
/// byte for byte. Random messages rarely parse, so half the cases mutate a valid one.
#[test]
fn only_the_typed_error_escapes_input_and_what_is_accepted_is_canonical() {
    let mut mix = Mix(0xDEAD_BEEF_0016);
    let mut accepted = 0_u32;
    let mut rejected = 0_u32;
    for _ in 0..200_000 {
        let m = if mix.below(2) == 0 {
            let n = mix.below(40) as usize;
            let mut b: Vec<u8> = (0..n).map(|_| mix.next() as u8).collect();
            if let Some(f) = b.first_mut() {
                *f = 0x21;
            }
            b
        } else {
            let n = mix.below(17) as usize;
            let inputs: Vec<ArenaInput> = (0..n).map(|_| input(mix.below(18) as u8)).collect();
            let ack = (mix.below(4) != 0).then(|| mix.below(100_000) as u32);
            let k = if ack.is_some() {
                mix.below(n as u64 + 1) as usize
            } else {
                n
            };
            let mut view = i64::from(ack.unwrap_or(0)) * 256 - mix.below(1 << 16) as i64;
            let views: Vec<Option<i64>> = (0..n)
                .map(|j| {
                    if j < k {
                        None
                    } else {
                        view += 256;
                        if mix.below(5) == 0 {
                            view += mix.below(1_000) as i64;
                        }
                        Some(view)
                    }
                })
                .collect();
            let newest = n as u32 + mix.below(1 << 20) as u32;
            let Ok(mut b) = enc_err(newest, &inputs, ack, &views) else {
                continue;
            };
            if mix.below(2) == 0 && !b.is_empty() {
                let at = mix.below(b.len() as u64) as usize;
                b[at] = mix.next() as u8;
            }
            b
        };
        let mut out = neutral();
        match decode_input_v2(&ArenaInputCodec, &m, &mut out) {
            Err(e) => {
                assert!((0x3800..=0x38FF).contains(&e.code()), "{e:?}");
                rejected += 1;
            }
            Ok(h) => {
                accepted += 1;
                let n = usize::from(h.count);
                let ack = h.ack_low.map(|a| u32::from(a) + (1 << 20));
                let views = ack.map_or(vec![None; n], |a| h.views(t(a))[..n].to_vec());
                // The low bits are what travelled: a sequence with those low bits encodes them.
                let newest = u32::from(h.newest_seq_low) + (1 << 16);
                let again = enc(newest, &out[..n], ack, &views);
                assert_eq!(again, m, "{h:?}");
            }
        }
    }
    // A property that read nothing would agree with a working decoder.
    assert!(
        accepted > 10_000 && rejected > 10_000,
        "{accepted} / {rejected}"
    );
}

#[test]
fn only_the_typed_error_escapes_welcome_and_snapshot() {
    let mut mix = Mix(0x0016_F00D);
    let schema = arena_schema().unwrap();
    let b = base();
    let (mut applied, mut refused, mut welcomes) = (0_u32, 0_u32, 0_u32);
    for _ in 0..200_000 {
        // Mutated good ones, so the inner checks are reached.
        let mut m = match mix.below(3) {
            0 => welcome_bytes(&welcome()),
            1 => snap(9, Some(3), &[2], &[&[1, 0b10, 4], &[7, 0b11, 2, 40]]),
            _ => snap(9, None, &[], &[&[7, 1, 2], &[8, 0b11, 1, 2]]),
        };
        for _ in 0..mix.below(3) {
            let at = mix.below(m.len() as u64) as usize;
            m[at] = mix.next() as u8;
        }
        match decode_server_message_v2(&m) {
            Err(e) => assert!((0x3800..=0x38FF).contains(&e.code()), "{e:?}"),
            Ok(ServerMessageV2::Welcome(w)) => {
                welcomes += 1;
                assert_eq!(welcome_bytes(&w), m, "a Welcome re-encodes byte for byte");
            }
            Ok(ServerMessageV2::Snapshot(s)) => {
                let Ok((_, body)) = s.header() else {
                    refused += 1;
                    continue;
                };
                match body.apply_v2(&b, &schema, 16) {
                    Err(e) => {
                        assert!((0x3800..=0x38FF).contains(&e.code()), "{e:?}");
                        refused += 1;
                    }
                    Ok(w) => {
                        applied += 1;
                        assert!(w.len() <= 16);
                    }
                }
            }
        }
    }
    assert_eq!(b, base(), "the base is never changed");
    assert!(
        applied > 5_000 && refused > 5_000 && welcomes > 1_000,
        "{applied} {refused} {welcomes}"
    );
}
