//! M2-WP25: the async log's decoders and what stands behind them (netcore-async `wire`, `chain` and
//! `session`; docs/m2/CONTRACTS.md C15 › Async, Done (3)).
//!
//! The first byte picks the path; the rest is the input. Not differential: `vectors/async/f1` holds
//! the TS side. Each decoder returns only its typed error, and an accepted record re-encodes to its
//! own bytes. A replica or a session given hostile bytes returns `Ok` or a code in its range and,
//! when it refuses, changes nothing. A panic, or a broken property, is the crash libFuzzer records.

#![no_main]

#[path = "../../crates/netcore-async/tests/support/ttt.rs"]
mod ttt;

use libfuzzer_sys::fuzz_target;
use netcore_async::base::ErrorCode;
use netcore_async::chain::{Applied, Replica};
use netcore_async::session::{Session, SessionConfig, Submission, Submitted, Time};
use netcore_async::wire::{
    EntryFields, Seat, SeatCount, decode_entry, decode_genesis, decode_snapshot, encode_entry,
    encode_genesis, encode_snapshot,
};
use ttt::Ttt;

const SID: [u8; 16] = [7; 16];

fn in_range(code: u16, low: u16, high: u16) {
    if !(low..=high).contains(&code) {
        panic!("a code out of its range: {code:#06x}");
    }
}

/// A session of two seats at version 2, and a replica that has followed it.
fn pair() -> Option<(Session<Ttt>, Replica<Ttt>)> {
    let seats = SeatCount::new(2)?;
    let mut s = Session::new(Ttt, &SessionConfig::new(SID, seats), Time::from_micros(1)).ok()?;
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).ok()?;
    for (i, cell) in [4_u8, 0].into_iter().enumerate() {
        let version = u32::try_from(i).ok()?;
        let submission = Submission {
            expected_version: version,
            request_id: b"m",
            command: core::slice::from_ref(&cell),
        };
        let done = s
            .submit(
                Time::from_micros(2),
                Seat::new(u8::try_from(i).ok()?)?,
                submission,
            )
            .ok()?;
        r.apply(done.entry().record()).ok()?;
    }
    Some((s, r))
}

fuzz_target!(|data: &[u8]| {
    let Some((&path, msg)) = data.split_first() else {
        return;
    };
    let Some((mut session, mut replica)) = pair() else {
        panic!("the honest pair failed");
    };
    match path % 6 {
        // The Genesis decoder, and a replica started from it.
        0 => {
            match decode_genesis(msg) {
                Ok(g) => {
                    if encode_genesis(&g).ok().as_deref() != Some(msg) {
                        panic!("an accepted Genesis does not re-encode to itself");
                    }
                }
                Err(e) => in_range(e.code(), 0x3C00, 0x3CFF),
            }
            if let Err(e) = Replica::new(Ttt, msg, &SID) {
                in_range(e.code(), 0x3D00, 0x3DFF);
            }
        }
        // The Entry decoder, and a replica applying it.
        1 => {
            match decode_entry(msg) {
                Ok(e) => {
                    let (again, _) = encode_entry(&e.hash, &e.fields);
                    let (Some(a), Some(b)) = (
                        again.len().checked_sub(32).and_then(|n| again.get(..n)),
                        msg.len().checked_sub(32).and_then(|n| msg.get(..n)),
                    ) else {
                        panic!("an entry under its hash");
                    };
                    if a != b {
                        panic!("an accepted Entry does not re-encode to itself");
                    }
                }
                Err(e) => in_range(e.code(), 0x3C00, 0x3CFF),
            }
            let head = replica.head();
            let counters = replica.counters();
            match replica.apply(msg) {
                Ok(Applied::Applied) => {}
                Ok(_) => {
                    if replica.head() != head {
                        panic!("a skipped entry moved the head");
                    }
                }
                Err(e) => {
                    in_range(e.code(), 0x3D00, 0x3DFF);
                    if replica.head() != head || replica.counters() != counters {
                        panic!("a refused entry changed the replica");
                    }
                }
            }
        }
        // The Snapshot decoder, and a replica adopting it.
        2 => {
            match decode_snapshot(msg) {
                Ok(s) => {
                    if encode_snapshot(&s).ok().as_deref() != Some(msg) {
                        panic!("an accepted Snapshot does not re-encode to itself");
                    }
                }
                Err(e) => in_range(e.code(), 0x3C00, 0x3CFF),
            }
            let head = replica.head();
            let state = replica.state().ok().copied();
            match replica.reset(msg) {
                Ok(a) => {
                    if a.from != head || a.to != replica.head() {
                        panic!("an adoption misreported its heads");
                    }
                    if a.to.version < head.version {
                        panic!("a snapshot rolled the chain back");
                    }
                }
                Err(e) => {
                    in_range(e.code(), 0x3D00, 0x3DFF);
                    if replica.head() != head || replica.state().ok().copied() != state {
                        panic!("a refused snapshot changed the replica");
                    }
                }
            }
        }
        // The command decoder: through the server, then a replica of what it wrote.
        3 => {
            let Some(seat) = msg.first().and_then(|b| Seat::new(b % 3)) else {
                return;
            };
            let command = msg.get(1..).unwrap_or_default();
            let head = session.head();
            let state = *session.state();
            let submission = Submission {
                expected_version: head.version,
                request_id: b"fuzz",
                command,
            };
            match session.submit(Time::from_micros(3), seat, submission) {
                Ok(Submitted::Appended(e)) => {
                    if !matches!(replica.apply(e.record()), Ok(Applied::Applied)) {
                        panic!("a replica refused what the server appended");
                    }
                    if replica.head() != session.head() {
                        panic!("the replica and the server disagree");
                    }
                }
                Ok(Submitted::Duplicate(_)) => panic!("a fresh id answered as a retry"),
                Err(e) => {
                    in_range(e.code(), 0x3E00, 0x3EFF);
                    if session.head() != head || *session.state() != state {
                        panic!("a refused submit changed the session");
                    }
                }
            }
        }
        // A replica latched by a state mismatch the target crafts itself (mutation would not forge the
        // link), then a hostile snapshot: a refusal leaves it latched, and the session's own recovers it.
        5 => {
            let Ok(next) = session.submit(
                Time::from_micros(3),
                Seat::new(0).unwrap_or_else(|| panic!("seat 0")),
                Submission {
                    expected_version: 2,
                    request_id: b"next",
                    command: &[8],
                },
            ) else {
                panic!("the honest move failed");
            };
            let Ok(d) = decode_entry(next.entry().record()) else {
                panic!("the server's entry does not decode");
            };
            let head = replica.head();
            let (wrong, _) = encode_entry(
                &head.hash,
                &EntryFields {
                    state: [9; 32],
                    ..d.fields
                },
            );
            if replica.apply(&wrong).is_ok() || replica.is_usable() {
                panic!("the crafted entry did not latch the replica");
            }
            match replica.reset(msg) {
                Ok(a) => {
                    if !a.was_unusable || !replica.is_usable() {
                        panic!("an adoption misreported the latch");
                    }
                }
                Err(e) => {
                    in_range(e.code(), 0x3D00, 0x3DFF);
                    if replica.is_usable()
                        || replica.head() != head
                        || replica.counters().resets != 0
                    {
                        panic!("a refused snapshot changed a latched replica");
                    }
                    let Ok(honest) = session.snapshot() else {
                        panic!("no honest snapshot");
                    };
                    if !replica.reset(&honest).is_ok_and(|a| a.was_unusable) {
                        panic!("the honest snapshot did not recover the replica");
                    }
                }
            }
        }
        // A resume from hostile bytes, then the same session's own snapshot through a replica.
        _ => {
            let Some(seats) = SeatCount::new(2) else {
                return;
            };
            let cfg = SessionConfig::new(SID, seats);
            match Session::resume(Ttt, &cfg, msg, Time::from_micros(1)) {
                Ok(resumed) => {
                    let Ok(again) = resumed.snapshot() else {
                        panic!("a resumed session has no snapshot");
                    };
                    if again != msg {
                        panic!("a resumed session's snapshot is not the one it resumed from");
                    }
                }
                Err(e) => in_range(e.code(), 0x3E00, 0x3EFF),
            }
        }
    }
});
