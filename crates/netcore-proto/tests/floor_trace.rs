//! The floor's newest-only rule, Rust and TS on the same traces (C6v2; M2-WP16 review). The record is
//! `floor_trace/vectors.txt`, which `ts/test/v2/floor-trace.test.ts` writes and holds TS to: the same
//! submissions over the same lossy link until the breaker trips, then a clean one. It names each floor
//! packet by length and FNV-1a, and digests what comes before the trip and the client's packets after.
//!
//! Reliable traffic is out on purpose: what an S7 packet may carry is the scheduler's (C6, S7), and the
//! stacks differ there, so fragment traces part before the floor.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::num::NonZeroU64;

use netcore_proto::reliable::FlushConfig;
use netcore_proto::reliable::v2::{ConfigV2, EndpointV2, PollLimits, RxCtx};
use netcore_proto::wire::v2::Role;
use netcore_proto::{Counter, SendBudget, Time};

const OFFSET: u32 = 0x811c_9dc5;

/// As the TS test's: unreliable message bytes (9999: varied), the step in ms, the floor's body cap (0: none).
const TRACES: [(usize, u64, usize); 8] = [
    (100, 5, 0),
    (400, 5, 0),
    (1100, 5, 0),
    (9999, 5, 0),
    (1100, 16, 0),
    (9999, 16, 0),
    (1100, 5, 500),
    (9999, 5, 500),
];

fn fnv(h: u32, b: &[u8]) -> u32 {
    b.iter()
        .fold(h, |h, x| (h ^ u32::from(*x)).wrapping_mul(0x0100_0193))
}

fn endpoint(role: Role) -> EndpointV2 {
    EndpointV2::new(
        ConfigV2::per_model(role, 100_000).unwrap(),
        FlushConfig::new(NonZeroU64::new(16_000).unwrap()),
        Counter::ZERO,
        Counter::ZERO,
        Time::from_micros(0),
    )
    .unwrap()
}

fn trace(snap: usize, step: u64, cap: usize, one: bool, lines: &mut Vec<String>) {
    lines.push(format!("T {snap} {step} {cap}"));
    let mut s = endpoint(Role::Server);
    let mut c = endpoint(Role::Client);
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut out = vec![0_u8; 1300];
    let mut lfsr: u32 = 0xACE1;
    let mut floored = false;
    let (mut pre, mut pre_count, mut post, mut post_count) = (OFFSET, 0_u32, OFFSET, 0_u32);
    let (mut ms, mut k) = (0_u64, 0_u64);
    while ms < 24_000 {
        let now = Time::from_micros(ms * 1000);
        let lossy = !floored;
        if (if step == 5 { ms % 35 == 0 } else { k % 2 == 0 })
            && ms > 0
            && !(one && s.core().has_unreliable_queued())
        {
            lfsr = lfsr.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let size = if snap == 9999 {
                200 + (lfsr >> 16) as usize % 960
            } else {
                snap
            };
            s.send_unreliable(&vec![(k / 2 % 240) as u8 + 1; size])
                .unwrap();
        }
        if if step == 5 { ms % 50 == 0 } else { k % 3 == 0 } {
            c.send_unreliable(&[7; 40]).unwrap();
        }
        let limits = if cap > 0 && !lossy {
            PollLimits {
                max_body: Some(cap),
                ..PollLimits::default()
            }
        } else {
            PollLimits::default()
        };
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = s.poll_packet(now, &mut b, limits, &mut out).unwrap() {
            s_sent += 1;
            let lost = lossy && s_sent % 10 < 7;
            if lossy {
                pre = fnv(pre, &out[..n]);
                pre_count += 1;
            } else {
                lines.push(format!("S {ms} {n} {:08x}", fnv(OFFSET, &out[..n])));
            }
            if !lost {
                let cx = RxCtx {
                    counter: Counter::new(s_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                c.receive(&out[..n], cx, now).unwrap();
                while c.poll_delivery().is_some() {}
            }
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = c
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            c_sent += 1;
            let lost = lossy && c_sent % 10 < 7;
            if lossy {
                pre = fnv(pre, &out[..n]);
                pre_count += 1;
            } else {
                post = fnv(post, &out[..n]);
                post_count += 1;
            }
            if !lost {
                let cx = RxCtx {
                    counter: Counter::new(c_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                s.receive(&out[..n], cx, now).unwrap();
                while s.poll_delivery().is_some() {}
            }
        }
        // One at a time, the record ends with the floor: after it, what an S7 packet carries is the
        // scheduler's.
        if one && floored && !s.on_floor() {
            break;
        }
        if !floored && s.on_floor() {
            floored = true;
            lines.push(format!("FLOOR {ms} {pre_count} {pre:08x}"));
        }
        ms += step;
        k += 1;
    }
    let st = s.stats();
    lines.push(format!(
        "END {post_count} {post:08x} {} {}",
        st.core.floor_drops, st.core.unreliable_dropped
    ));
}

#[test]
fn the_floors_newest_only_packets_are_the_record_ts_is_held_to() {
    let want = include_str!("floor_trace/vectors.txt");
    let want: Vec<&str> = want.lines().collect();
    let mut got = Vec::new();
    for (snap, step, cap) in TRACES {
        trace(snap, step, cap, false, &mut got);
    }
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        assert_eq!(g, w, "line {} of the record", i + 1);
    }
    assert_eq!(got.len(), want.len());
    // The record is about the floor: each trace trips, and the floor drops in at least one.
    let count = |p: &str| want.iter().filter(|l| l.starts_with(p)).count();
    assert_eq!(count("FLOOR "), TRACES.len());
    assert!(count("S ") > TRACES.len() * 50);
    assert!(
        want.iter().filter(|l| l.starts_with("END ")).any(|l| l
            .split(' ')
            .nth(3)
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 50)
    );
}

/// The same traces with one message queued at a time, as a replication model sends (C15v2's wait):
/// `floor_trace/vectors-one.txt`, which TS writes. The floor then has nothing to pass over.
#[test]
fn one_message_at_a_time_the_floors_packets_are_the_record_ts_is_held_to() {
    let want: Vec<&str> = include_str!("floor_trace/vectors-one.txt")
        .lines()
        .collect();
    let mut got = Vec::new();
    for (snap, step, cap) in TRACES {
        trace(snap, step, cap, true, &mut got);
    }
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        assert_eq!(g, w, "line {} of the record", i + 1);
    }
    assert_eq!(got.len(), want.len());
    assert_eq!(
        want.iter().filter(|l| l.starts_with("FLOOR ")).count(),
        TRACES.len()
    );
    assert!(
        want.iter()
            .filter(|l| l.starts_with("END "))
            .all(|l| l.split(' ').nth(3) == Some("0")),
        "no floor drop"
    );
}
