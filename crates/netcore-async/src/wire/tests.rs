//! The decoders' refusals, and the seeded property that only their typed error escapes (common
//! Done; `PROTOCOL.md` AL.7). The byte-exact rows are `vectors/async/f1`, in netcore-vectors.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic here is a failed test, and it computes offsets into its own samples"
)]

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::digest::{Domain, digest, genesis_hash};

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seat(n: u8) -> Seat {
    Seat::new(n).expect("a seat")
}

fn fields(command: &[u8]) -> EntryFields<'_> {
    EntryFields {
        version: NonZeroU32::MIN,
        seat: seat(1),
        origin: Origin::Submitted,
        command: CommandBytes::new(command).expect("within its cap"),
        state: [3; 32],
    }
}

fn genesis_sample() -> Vec<u8> {
    encode_genesis(&Genesis {
        session_id: [1; 16],
        rule_id: b"ttt1",
        seat_count: SeatCount::new(2).expect("a count"),
        params: b"",
        initial_state: [2; 32],
    })
    .expect("a genesis")
}

fn entry_sample() -> Vec<u8> {
    encode_entry(&[9; 32], &fields(&[4])).0
}

fn snapshot_sample(version: u32, state: &[u8]) -> Vec<u8> {
    let record = entry_sample();
    encode_snapshot(&Snapshot {
        genesis_hash: [1; 32],
        version,
        head: [2; 32],
        head_entry: (version > 0).then_some(HeadEntry {
            prev: [3; 32],
            record: &record,
        }),
        state,
    })
    .expect("a snapshot")
}

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| *b != b' ').collect();
    s.chunks(2)
        .map(|p| {
            let t = core::str::from_utf8(p).expect("ascii");
            u8::from_str_radix(t, 16).expect("hex")
        })
        .collect()
}

#[test]
fn al8_the_worked_example_byte_for_byte() {
    assert_eq!(
        digest(Domain::State, &[]).to_vec(),
        hex("f99b2657da7c77a8e4e432dce5d4ea5198f2f60ec8cf3d238deb433edc5cdbee")
    );
    assert_eq!(
        digest(Domain::Genesis, &[]).to_vec(),
        hex("e2341d72e12b21c6fa3f044636baed9c02fe8d9778ac9f84b9017fa4bba9c640")
    );
    assert_eq!(
        digest(Domain::Entry, &[]).to_vec(),
        hex("75987e5ddbbbfc4c568cb967ce0691061314c557415c77b7e9e61e5675c3dff2")
    );
    let g = hex(
        "0100 000102030405060708090a0b0c0d0e0f 0474747431 02 00 5290026f2f1c73d59f87b5e2fc7d60d8252370de2f6be6388b425b01220b27ae",
    );
    let d = decode_genesis(&g).expect("the example");
    assert_eq!(encode_genesis(&d).expect("encodes"), g);
    let gh = genesis_hash(&g);
    assert_eq!(
        gh.to_vec(),
        hex("cae3967c57a41857286dcdac06ba3fa87513fbb898d478f892908bfea3c5e027")
    );
    let e = hex(
        "0101 01000000 00 00 0104 6c778b37f377b8f10fa5bf7f205e859de74afc4f00075c651756e86bf628e200 f2ba02c99bcecb914f97a009eddc1e6bcf057c12cb94541596daf07e30cb0530",
    );
    let d = decode_entry(&e).expect("the example");
    assert!(d.links(&gh));
    assert!(!d.links(&[0; 32]));
    let (again, hash) = encode_entry(&gh, &d.fields);
    assert_eq!(again, e);
    assert_eq!(hash, d.hash);
}

#[test]
fn each_refusal_of_each_decoder_in_al7s_order() {
    let g = genesis_sample();
    let e = entry_sample();
    let s = snapshot_sample(0, b"abc");
    let with = |b: &[u8], i: usize, v: u8| {
        let mut o = b.to_vec();
        o[i] = v;
        o
    };
    assert_eq!(decode_genesis(&[]), Err(WireError::Empty));
    assert_eq!(decode_entry(&[]), Err(WireError::Empty));
    assert_eq!(decode_snapshot(&[]), Err(WireError::Empty));
    assert_eq!(decode_genesis(&vec![0; 1143]), Err(WireError::TooLong));
    assert_eq!(decode_entry(&vec![0; 4171]), Err(WireError::TooLong));
    assert_eq!(
        decode_snapshot(&vec![0; SNAPSHOT_MAX_BYTES + 1]),
        Err(WireError::TooLong)
    );
    // At the maximum, the length passes and the format decides: an all-zero page never decodes.
    assert_eq!(
        decode_genesis(&vec![0; 1142]),
        Err(WireError::UnsupportedFormat(0))
    );
    assert_eq!(
        decode_entry(&vec![0; 4170]),
        Err(WireError::UnsupportedFormat(0))
    );
    assert_eq!(
        decode_snapshot(&vec![0; SNAPSHOT_MAX_BYTES]),
        Err(WireError::UnsupportedFormat(0))
    );
    assert_eq!(
        decode_genesis(&with(&g, 0, 2)),
        Err(WireError::UnsupportedFormat(2))
    );
    assert_eq!(
        decode_genesis(&with(&g, 1, 2)),
        Err(WireError::UnexpectedKind(2))
    );
    assert_eq!(
        decode_entry(&with(&e, 1, 2)),
        Err(WireError::UnexpectedKind(2))
    );
    assert_eq!(
        decode_snapshot(&with(&s, 1, 1)),
        Err(WireError::UnexpectedKind(1))
    );
    assert_eq!(
        decode_genesis(&g[..1]),
        Err(WireError::Codec(CodecError::Truncated))
    );
    assert_eq!(
        decode_genesis(&with(&g, 18, 0)),
        Err(WireError::EmptyRuleId)
    );
    assert_eq!(
        decode_genesis(&with(&g, 18, 65)),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    assert_eq!(
        decode_genesis(&with(&g, 23, 0)),
        Err(WireError::SeatCountOutOfRange)
    );
    assert_eq!(
        decode_genesis(&with(&g, 23, 65)),
        Err(WireError::SeatCountOutOfRange)
    );
    // A seat count no u8 holds is the same refusal, not a truncation.
    let mut wide = g[..23].to_vec();
    wide.extend_from_slice(&[0x80, 0x02]);
    wide.extend_from_slice(&g[24..]);
    assert_eq!(decode_genesis(&wide), Err(WireError::SeatCountOutOfRange));
    assert_eq!(
        decode_entry(&with(&e, 2, 0)).map(|d| d.fields.version.get()),
        Err(WireError::VersionZero)
    );
    assert_eq!(
        decode_entry(&with(&e, 6, 64)).map(|_| ()),
        Err(WireError::SeatOutOfRange)
    );
    let mut wide = e[..6].to_vec();
    wide.extend_from_slice(&[0x80, 0x02]);
    wide.extend_from_slice(&e[7..]);
    assert_eq!(
        decode_entry(&wide).map(|_| ()),
        Err(WireError::SeatOutOfRange)
    );
    assert_eq!(
        decode_entry(&with(&e, 7, 2)).map(|_| ()),
        Err(WireError::UnknownOrigin(2))
    );
    for (b, name) in [
        (g.clone(), "genesis"),
        (e.clone(), "entry"),
        (s.clone(), "snapshot"),
    ] {
        let mut t = b;
        t.push(0);
        let r = match name {
            "genesis" => decode_genesis(&t).map(|_| ()),
            "entry" => decode_entry(&t).map(|_| ()),
            _ => decode_snapshot(&t).map(|_| ()),
        };
        assert_eq!(
            r,
            Err(WireError::Codec(CodecError::TrailingBytes)),
            "{name}"
        );
    }
}

#[test]
fn a_value_no_u8_holds_does_not_truncate_to_a_legal_one() {
    // 257 as a u8 would be a seat count of 1, and 256 + 5 a seat of 5.
    let g = genesis_sample();
    let mut wide = g[..23].to_vec();
    wide.extend_from_slice(&[0x81, 0x02]);
    wide.extend_from_slice(&g[24..]);
    assert_eq!(decode_genesis(&wide), Err(WireError::SeatCountOutOfRange));
    let e = entry_sample();
    let mut wide = e[..6].to_vec();
    wide.extend_from_slice(&[0x85, 0x02]);
    wide.extend_from_slice(&e[7..]);
    assert_eq!(
        decode_entry(&wide).map(|_| ()),
        Err(WireError::SeatOutOfRange)
    );
}

#[test]
fn al7_the_first_failure_decides() {
    // Version 0 and then nothing: the version, not the truncation.
    let mut e = entry_sample();
    e.truncate(6);
    e[2..6].fill(0);
    assert_eq!(decode_entry(&e).map(|_| ()), Err(WireError::VersionZero));
    // A length over its cap and no body: the cap, not the truncation.
    let mut c = entry_sample();
    c.truncate(8);
    c.extend_from_slice(&[0x81, 0x20]);
    assert_eq!(
        decode_entry(&c).map(|_| ()),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    // The same at the cap: the truncation.
    let mut c = entry_sample();
    c.truncate(8);
    c.extend_from_slice(&[0x80, 0x20]);
    assert_eq!(
        decode_entry(&c).map(|_| ()),
        Err(WireError::Codec(CodecError::Truncated))
    );
}

#[test]
fn every_prefix_of_every_record_is_refused_typed() {
    let e = entry_sample();
    let g = genesis_sample();
    let s0 = snapshot_sample(0, b"abc");
    let s1 = snapshot_sample(7, b"abc");
    let mut read = 0;
    for n in 0..e.len() {
        assert!(decode_entry(&e[..n]).is_err(), "entry prefix {n}");
        read += 1;
    }
    for n in 0..g.len() {
        assert!(decode_genesis(&g[..n]).is_err(), "genesis prefix {n}");
        read += 1;
    }
    for s in [&s0, &s1] {
        for n in 0..s.len() {
            assert!(decode_snapshot(&s[..n]).is_err(), "snapshot prefix {n}");
            read += 1;
        }
    }
    assert!(read > 300);
}

#[test]
fn the_snapshot_record_round_trips_and_keeps_its_caps() {
    let max_state = vec![7_u8; 1 << 20];
    let big_command = vec![1_u8; 4096];
    let (record, _) = encode_entry(&[9; 32], &fields(&big_command));
    assert_eq!(record.len(), ENTRY_MAX_BYTES);
    let s = Snapshot {
        genesis_hash: [1; 32],
        version: 9,
        head: [2; 32],
        head_entry: Some(HeadEntry {
            prev: [3; 32],
            record: &record,
        }),
        state: &max_state,
    };
    let b = encode_snapshot(&s).expect("the largest snapshot");
    assert_eq!(b.len(), SNAPSHOT_MAX_BYTES, "the record maximum is exact");
    assert_eq!(decode_snapshot(&b), Ok(s));
    let over = vec![7_u8; (1 << 20) + 1];
    assert_eq!(
        encode_snapshot(&Snapshot { state: &over, ..s }),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    let long = vec![7_u8; 4171];
    assert_eq!(
        encode_snapshot(&Snapshot {
            head_entry: Some(HeadEntry {
                prev: [3; 32],
                record: &long,
            }),
            ..s
        }),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    // A head entry exactly when the version is past 0.
    assert_eq!(
        encode_snapshot(&Snapshot { version: 0, ..s }),
        Err(WireError::Codec(CodecError::OutOfRange))
    );
    assert_eq!(
        encode_snapshot(&Snapshot {
            head_entry: None,
            ..s
        }),
        Err(WireError::Codec(CodecError::OutOfRange))
    );
    assert_eq!(
        encode_genesis(&Genesis {
            session_id: [0; 16],
            rule_id: &[1; 65],
            seat_count: SeatCount::new(1).expect("a count"),
            params: b"",
            initial_state: [0; 32],
        }),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    assert_eq!(
        encode_genesis(&Genesis {
            session_id: [0; 16],
            rule_id: &[1; 64],
            seat_count: SeatCount::new(1).expect("a count"),
            params: &[0; 1025],
            initial_state: [0; 32],
        }),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    assert_eq!(
        encode_genesis(&Genesis {
            session_id: [0; 16],
            rule_id: b"",
            seat_count: SeatCount::new(1).expect("a count"),
            params: b"",
            initial_state: [0; 32],
        }),
        Err(WireError::EmptyRuleId)
    );
    assert_eq!(
        CommandBytes::new(&[0; 4097]),
        Err(WireError::Codec(CodecError::OverMaximum))
    );
    assert!(CommandBytes::new(&[0; 4096]).is_ok());
}

#[test]
fn the_newtypes_hold_only_legal_values() {
    assert_eq!(Seat::new(63).map(Seat::get), Some(63));
    assert_eq!(Seat::new(64), None);
    assert_eq!(SeatCount::new(0), None);
    assert_eq!(SeatCount::new(64).map(SeatCount::get), Some(64));
    assert_eq!(SeatCount::new(65), None);
    let two = SeatCount::new(2).expect("a count");
    assert!(two.holds(seat(1)));
    assert!(!two.holds(seat(2)));
    assert_eq!(Origin::Submitted.byte(), 0);
    assert_eq!(Origin::DeadlineDefault.byte(), 1);
}

/// Accepted records re-encode to themselves: the decoders' canonical form, and a live check on what
/// they accepted.
fn check_accepted(input: &[u8]) -> (u32, u32) {
    let mut accepted = 0;
    let mut refused = 0;
    match decode_genesis(input) {
        Ok(g) => {
            assert_eq!(encode_genesis(&g).expect("re-encodes"), input);
            accepted += 1;
        }
        Err(e) => {
            assert!((0x3C00..=0x3CFF).contains(&e.code()));
            refused += 1;
        }
    }
    match decode_entry(input) {
        Ok(d) => {
            let (again, _) = encode_entry(&[0; 32], &d.fields);
            assert_eq!(again[..again.len() - 32], input[..input.len() - 32]);
            accepted += 1;
        }
        Err(e) => {
            assert!((0x3C00..=0x3CFF).contains(&e.code()));
            refused += 1;
        }
    }
    match decode_snapshot(input) {
        Ok(s) => {
            assert_eq!(encode_snapshot(&s).expect("re-encodes"), input);
            accepted += 1;
        }
        Err(e) => {
            assert!((0x3C00..=0x3CFF).contains(&e.code()));
            refused += 1;
        }
    }
    (accepted, refused)
}

#[test]
fn property_only_the_typed_error_escapes() {
    let samples = [
        genesis_sample(),
        entry_sample(),
        snapshot_sample(0, b"abc"),
        snapshot_sample(7, b"abc"),
    ];
    let mut rng = 0x25_u64;
    let (mut accepted, mut refused) = (0_u32, 0_u32);
    for i in 0..40_000_u32 {
        let mut input;
        if i % 2 == 0 {
            let n = (splitmix(&mut rng) % 200) as usize;
            input = (0..n)
                .map(|_| splitmix(&mut rng) as u8)
                .collect::<Vec<u8>>();
            if n > 1 && i % 4 == 0 {
                input[0] = 1;
                input[1] = (splitmix(&mut rng) % 3) as u8;
            }
        } else {
            input = samples[(splitmix(&mut rng) % 4) as usize].clone();
            for _ in 0..=(splitmix(&mut rng) % 3) {
                let at = (splitmix(&mut rng) as usize) % input.len();
                input[at] = splitmix(&mut rng) as u8;
            }
        }
        let (a, r) = check_accepted(&input);
        accepted += a;
        refused += r;
    }
    // A property that accepted nothing, or refused nothing, read nothing.
    assert!(
        accepted > 1000 && refused > 1000,
        "accepted={accepted} refused={refused}"
    );
}
