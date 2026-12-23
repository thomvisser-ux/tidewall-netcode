//! The reliable endpoint allocates nothing in steady state (SPEC §4.11, CONTRACTS.md
//! C12's paths at the C6 level): after a warm-up of K = 2048 packets of single-fragment
//! traffic in both directions, sending (unreliable and single-fragment reliable),
//! `poll_packet`, receive-and-deliver and release on acknowledgement allocate nothing.
//!
//! This is the core-and-scheduler check; WP13's C12 test covers the same paths through the
//! connection layer. It is the only test in its binary, because dhat counts process-wide.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::num::NonZeroU64;

use netcore_proto::reliable::{
    Config, ConfigParams, DeliveryKind, Endpoint, MAX_MESSAGE, MAX_PLAINTEXT,
};
use netcore_proto::{Disposition, SendBudget, Time};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// C12's warm-up.
const K: u64 = 2048;
/// Datagrams in transit at once, in a fixed ring so the harness allocates nothing.
const LINK: usize = 256;

struct Link {
    bufs: Box<[[u8; MAX_PLAINTEXT]; LINK]>,
    lens: [usize; LINK],
    to: [usize; LINK],
    head: usize,
    len: usize,
}

impl Link {
    fn push(&mut self, to: usize, bytes: &[u8]) {
        assert!(self.len < LINK, "link ring full");
        let i = (self.head + self.len) % LINK;
        self.bufs[i][..bytes.len()].copy_from_slice(bytes);
        self.lens[i] = bytes.len();
        self.to[i] = to;
        self.len += 1;
    }
}

struct Pair {
    eps: [Endpoint; 2],
    link: Link,
    sent: [u64; 2],
    delivered: [[u64; 2]; 2],
    out: [u8; MAX_PLAINTEXT],
}

impl Pair {
    fn poll(&mut self, e: usize, now: Time) {
        while let Some(len) = self.eps[e]
            .poll_packet(now, &mut { SendBudget::UNLIMITED }, &mut self.out)
            .unwrap()
        {
            self.sent[e] += 1;
            let out = self.out;
            self.link.push(1 - e, &out[..len]);
        }
    }

    /// Delivers everything in transit, the receivers answering at once (a zero-delay link).
    fn drain(&mut self, now: Time) {
        while self.link.len > 0 {
            let i = self.link.head;
            self.link.head = (i + 1) % LINK;
            self.link.len -= 1;
            let to = self.link.to[i];
            let len = self.link.lens[i];
            let r = self.eps[to].receive(&self.link.bufs[i][..len]).unwrap();
            assert_eq!(r.disposition(), Disposition::Accept);
            while let Some(d) = self.eps[to].poll_delivery() {
                let k = usize::from(d.kind() == DeliveryKind::Unreliable);
                assert_eq!(d.bytes()[0], k as u8);
                self.delivered[to][k] += 1;
            }
            self.poll(to, now);
        }
    }

    /// One 10 ms step: each side submits one single-fragment reliable message and one
    /// unreliable message, then both flush.
    fn step(&mut self, t: u64) {
        let now = Time::from_micros(t * 10_000);
        let reliable = [0u8; 300];
        let unreliable = [1u8; 60];
        for e in 0..2 {
            self.eps[e].send_reliable(&reliable).unwrap();
            self.eps[e].send_unreliable(&unreliable).unwrap();
        }
        for e in 0..2 {
            self.poll(e, now);
        }
        self.drain(now);
    }
}

#[test]
fn steady_state_allocates_nothing() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let config = Config::new(ConfigParams {
        max_send: MAX_MESSAGE,
        max_receive: MAX_MESSAGE,
        send_history: 256,
        // At least the send maximum plus 1 (C6, review C5).
        reliable_queue_bytes: 2 << 20,
        unreliable_queue_bytes: 1 << 16,
    })
    .unwrap();
    let flush = NonZeroU64::new(10_000).unwrap();
    let mut pair = Pair {
        eps: [
            Endpoint::new(config, flush, Time::ZERO).unwrap(),
            Endpoint::new(config, flush, Time::ZERO).unwrap(),
        ],
        link: Link {
            bufs: Box::new([[0u8; MAX_PLAINTEXT]; LINK]),
            lens: [0; LINK],
            to: [0; LINK],
            head: 0,
            len: 0,
        },
        sent: [0; 2],
        delivered: [[0; 2]; 2],
        out: [0; MAX_PLAINTEXT],
    };
    let mut t = 0;
    while pair.sent[0] < K || pair.sent[1] < K {
        pair.step(t);
        t += 1;
    }
    let before = dhat::HeapStats::get();
    let sent_before = pair.sent;
    while pair.sent[0] < sent_before[0] + 4 * K || pair.sent[1] < sent_before[1] + 4 * K {
        pair.step(t);
        t += 1;
    }
    // The control: one deliberate allocation, which the count must see.
    drop(std::hint::black_box(Box::new(7u64)));
    let after = dhat::HeapStats::get();
    // The traffic really flowed both ways, reliable and unreliable.
    for e in 0..2 {
        assert!(pair.delivered[e][0] > 4 * K && pair.delivered[e][1] > 4 * K);
        assert_eq!(pair.eps[e].stats().core.unreliable_dropped, 0);
    }
    assert!(
        before.total_blocks > 0,
        "the warm-up allocated, so dhat is counting"
    );
    assert_eq!(
        after.total_blocks - before.total_blocks,
        1,
        "{} bytes allocated after the warm-up, the control's 8 included",
        after.total_bytes - before.total_bytes
    );
}
