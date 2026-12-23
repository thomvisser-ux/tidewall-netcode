//! The pacer (C18): the spread, per-destination order (whatever form the source takes), unchanged
//! bytes, the GSO batch shape, the retry of a batch not consumed, stale tickets, and its refusals. Pure, so identical on both OSes. The property
//! test uses a seeded splitmix64 (as M1's do), not proptest.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use std::collections::BTreeMap;

use netcore_proto::Time;
use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::{Addr, AddrSet};

use crate::pacer::{MAX_CAPACITY, MAX_INTERVAL_US, Pacer, PacerConfig, PacerError};
use crate::send::MAX_BATCH_BYTES;

fn dest(n: u8) -> Addr {
    Addr::from_socket(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)),
        5000,
    ))
    .unwrap()
}

/// The pair's bound set the pacers here serve: IPv4 only.
fn locals() -> AddrSet {
    AddrSet::new(Some([192, 0, 2, 200]), None, 4000).unwrap()
}

/// The IPv4 socket's own address: the only source a push may name.
fn local() -> Addr {
    Addr::v4([192, 0, 2, 200], 4000).unwrap()
}

fn pacer(interval_us: u64, capacity: usize) -> Pacer {
    Pacer::with_locals(
        PacerConfig {
            interval_us,
            capacity,
        },
        locals(),
    )
    .unwrap()
}

fn t(us: u64) -> Time {
    Time::from_micros(us)
}

fn gso(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

#[test]
fn refuses_a_bad_config() {
    for (interval_us, capacity) in [
        (0, 8),
        (MAX_INTERVAL_US + 1, 8),
        (1000, 0),
        (1000, MAX_CAPACITY + 1),
    ] {
        assert_eq!(
            Pacer::with_locals(
                PacerConfig {
                    interval_us,
                    capacity,
                },
                locals(),
            )
            .err(),
            Some(PacerError::Config)
        );
    }
}

#[test]
fn refuses_empty_too_large_full_and_backward_without_changing_state() {
    let mut p = pacer(16_000, 2);
    assert_eq!(p.push(None, dest(1), &[]), Err(PacerError::Empty));
    assert_eq!(
        p.push(None, dest(1), &[0; MAX_DATAGRAM + 1]),
        Err(PacerError::TooLarge)
    );
    p.push(None, dest(1), &[1]).unwrap();
    p.push(None, dest(1), &[2]).unwrap();
    assert_eq!(p.push(None, dest(1), &[3]), Err(PacerError::Full));
    assert_eq!(p.len(), 2);
    p.commit(t(100)).unwrap();
    assert_eq!(p.commit(t(99)), Err(PacerError::Backward));
    // The failed commit moved nothing: the first is still due at 100.
    assert_eq!(p.next_due(), Some(t(100)));
}

#[test]
fn spreads_each_destinations_flush_over_the_interval() {
    let mut p = pacer(16_000, 64);
    for i in 0..4u8 {
        p.push(None, dest(1), &[i]).unwrap();
    }
    p.push(None, dest(2), &[9]).unwrap();
    p.commit(t(1_000)).unwrap();
    let mut out = Vec::new();
    // Poll every microsecond step that matters; one segment at a time.
    for now in [1_000, 4_999, 5_000, 8_999, 9_000, 13_000, 20_000] {
        while let Some(b) = p.next_batch(t(now), gso(1)) {
            out.push((now, b.destination, b.contents.to_vec()));
            let ticket = b.ticket;
            p.consume(ticket).unwrap();
        }
    }
    // dest 1: 1000 + k × 16000 / 4; dest 2 alone, at once.
    assert_eq!(
        out,
        vec![
            (1_000, dest(1), vec![0]),
            (1_000, dest(2), vec![9]),
            (5_000, dest(1), vec![1]),
            (9_000, dest(1), vec![2]),
            (13_000, dest(1), vec![3]),
        ]
    );
    assert!(p.is_empty());
}

#[test]
fn a_late_datagram_goes_before_the_next_flush() {
    let mut p = pacer(16_000, 64);
    p.push(None, dest(1), &[1]).unwrap();
    p.push(None, dest(1), &[2]).unwrap();
    p.commit(t(0)).unwrap();
    // The next flush commits early, at 4000, before [2]'s 8000.
    p.push(None, dest(1), &[3]).unwrap();
    p.commit(t(4_000)).unwrap();
    let mut out = Vec::new();
    while let Some(b) = p.next_batch(t(4_000), gso(1)) {
        out.push(b.contents.to_vec());
        let ticket = b.ticket;
        p.consume(ticket).unwrap();
    }
    assert_eq!(out, [vec![1], vec![2], vec![3]]);
}

/// M2-WP19 fix round 4, RUN3-3: an earlier flush keeps its spread through a commit that adds
/// nothing (a turn with no egress) and through a flush at the same `now` as it (more of one turn's
/// egress): its later datagrams stay due at their spread times. Fix round 6, PAC5-2: an empty commit
/// opens no turn, so the next flush at the empty commit's `now` is the next turn's and makes them
/// late, as a flush at a later `now` does.
#[test]
fn a_flush_keeps_its_spread_through_an_empty_commit_and_one_at_the_same_now() {
    let mut p = pacer(16_000, 64);
    for i in 0..4u8 {
        p.push(None, dest(1), &[i]).unwrap();
    }
    p.commit(t(1_000)).unwrap();
    // [0] is due at once; [1] at 5000.
    let first = p.next_batch(t(1_000), gso(1)).unwrap();
    let ticket = first.ticket;
    p.consume(ticket).unwrap();
    assert_eq!(p.next_due(), Some(t(5_000)));
    // More of the 1000 turn's egress, to another destination: due at once, [1] still at 5000.
    p.push(None, dest(2), &[9]).unwrap();
    p.commit(t(1_000)).unwrap();
    assert_eq!(
        drain(&mut p, 1_000),
        [(dest(2), 9)],
        "a flush at the same now pulled the flush to now"
    );
    assert_eq!(p.next_due(), Some(t(5_000)));
    // A turn with no egress commits nothing.
    p.commit(t(2_000)).unwrap();
    assert_eq!(
        p.next_due(),
        Some(t(5_000)),
        "an empty commit pulled the flush to now"
    );
    // The 2000 turn's flush, after that empty commit, is the next turn's: [1] to [3] are late.
    p.push(None, dest(3), &[7]).unwrap();
    p.commit(t(2_000)).unwrap();
    assert_eq!(
        drain(&mut p, 2_000),
        [(dest(1), 1), (dest(1), 2), (dest(1), 3), (dest(3), 7)],
        "an empty commit made the next turn's flush more of its turn"
    );
    assert_eq!(p.next_due(), None);
}

/// Everything due at `now`, as (destination, first byte), in the order offered.
fn drain(p: &mut Pacer, now: u64) -> Vec<(Addr, u8)> {
    let mut sent = Vec::new();
    while let Some(b) = p.next_batch(t(now), gso(1)) {
        sent.push((b.destination, b.contents[0]));
        let ticket = b.ticket;
        p.consume(ticket).unwrap();
    }
    sent
}

/// M2-WP19 fix round 5, RUN4-1: more of one turn's egress for a destination whose earlier datagrams
/// are still spread into the future must not queue a datagram due now behind them, or `next_batch`
/// finds that queue's head not due and returns nothing while `next_due` says something is due: the
/// whole pacer stalls and the core spins. The new datagram is due no earlier than the queue's tail,
/// another destination's due datagram still goes, and dest 1 keeps push order. Fix round 6, PAC5-2:
/// after an empty commit the flush is the next turn's, so dest 1's earlier datagrams are late and
/// everything goes at once, in push order.
#[test]
fn more_of_a_turns_egress_never_stalls_the_pacer_behind_a_future_head() {
    for empty_first in [true, false] {
        let mut p = pacer(16_000, 64);
        for i in 0..4u8 {
            p.push(None, dest(1), &[i]).unwrap();
        }
        p.commit(t(1_000)).unwrap();
        let first = p.next_batch(t(1_000), gso(1)).unwrap();
        let ticket = first.ticket;
        p.consume(ticket).unwrap();
        let now = if empty_first {
            p.commit(t(2_000)).unwrap();
            2_000
        } else {
            1_000
        };
        p.push(None, dest(1), &[4]).unwrap();
        p.push(None, dest(2), &[9]).unwrap();
        p.commit(t(now)).unwrap();
        let sent = drain(&mut p, now);
        if empty_first {
            // The late rule: dest 1's earlier datagrams due now, ahead of this flush's.
            assert_eq!(
                sent,
                [
                    (dest(1), 1),
                    (dest(1), 2),
                    (dest(1), 3),
                    (dest(1), 4),
                    (dest(2), 9)
                ],
                "empty first"
            );
            assert_eq!(p.next_due(), None, "empty first");
            continue;
        }
        // Whatever is due goes: here dest 2's datagram.
        assert_eq!(sent, [(dest(2), 9)], "same turn");
        assert!(
            p.next_due().is_some_and(|d| d > t(now)),
            "same turn: due {:?} with nothing offered",
            p.next_due()
        );
        // And dest 1 keeps push order through the end of its spread.
        let mut order = Vec::new();
        while let Some(due) = p.next_due() {
            while let Some(b) = p.next_batch(due, gso(1)) {
                order.push(b.contents[0]);
                let ticket = b.ticket;
                p.consume(ticket).unwrap();
            }
        }
        assert_eq!(order, [1, 2, 3, 4], "same turn");
    }
}

/// M2-WP19 fix round 5, RUN4-1: over random pushes and commits, with repeated nows and shared
/// destinations, a due datagram is always offered: `next_due() <= now` implies `next_batch(now)`.
#[test]
fn property_whatever_is_due_is_offered() {
    for seed in 1..=64u64 {
        let mut rng = SplitMix(seed);
        let interval = 1 + rng.below(20_000);
        let mut p = pacer(interval, 64);
        let mut now = 1_000;
        for _ in 0..200 {
            // A new turn now and then; often more of the same turn.
            if rng.below(3) == 0 {
                now += rng.below(interval);
            }
            for _ in 0..rng.below(6) {
                let d = 1 + rng.below(3) as u8;
                match p.push(None, dest(d), &[d]) {
                    Ok(()) | Err(PacerError::Full) => {}
                    Err(e) => panic!("seed {seed}: {e:?}"),
                }
            }
            p.commit(t(now)).unwrap();
            for _ in 0..rng.below(4) {
                let Some(due) = p.next_due() else { break };
                if due > t(now) {
                    break;
                }
                let b = p.next_batch(t(now), gso(1 + rng.below(3) as usize));
                assert!(
                    b.is_some(),
                    "seed {seed}: due {due:?} at {now} and nothing offered"
                );
                let ticket = b.unwrap().ticket;
                p.consume(ticket).unwrap();
            }
        }
    }
}

#[test]
fn batches_due_datagrams_of_one_destination_in_the_gso_shape() {
    let mut p = pacer(1, 64);
    for len in [100usize, 100, 100, 40, 100] {
        p.push(None, dest(1), &vec![len as u8; len]).unwrap();
    }
    p.commit(t(0)).unwrap();
    // An interval of 1 us: all due by 1.
    let b = p.next_batch(t(1), gso(64)).unwrap();
    assert_eq!(b.count, 4, "a shorter datagram ends the batch, included");
    assert_eq!(b.segment_size, NonZeroUsize::new(100));
    assert_eq!(b.contents.len(), 340);
    let ticket = b.ticket;
    p.consume(ticket).unwrap();
    let b = p.next_batch(t(1), gso(64)).unwrap();
    assert_eq!((b.count, b.segment_size), (1, None));
    // A longer datagram after a shorter one also ends a batch, excluded.
    let mut p = pacer(1, 64);
    for len in [40usize, 100] {
        p.push(None, dest(1), &vec![1; len]).unwrap();
    }
    p.commit(t(0)).unwrap();
    assert_eq!(p.next_batch(t(1), gso(64)).unwrap().count, 1);
}

#[test]
fn a_batch_holds_within_the_segment_limit_and_the_byte_limit() {
    let mut p = pacer(1, 128);
    for _ in 0..100 {
        p.push(None, dest(1), &[1u8; MAX_DATAGRAM]).unwrap();
    }
    p.commit(t(0)).unwrap();
    assert_eq!(p.next_batch(t(1), gso(3)).unwrap().count, 3);
    let b = p.next_batch(t(1), gso(512)).unwrap();
    assert_eq!(b.count, MAX_BATCH_BYTES / MAX_DATAGRAM);
    assert!(b.contents.len() <= MAX_BATCH_BYTES);
}

#[test]
fn a_batch_not_consumed_is_offered_again() {
    let mut p = pacer(1_000, 8);
    p.push(None, dest(1), b"hello").unwrap();
    p.commit(t(0)).unwrap();
    let first = p.next_batch(t(0), gso(1)).unwrap().contents.to_vec();
    // WouldBlock: the runtime does not consume.
    let again = p.next_batch(t(0), gso(1)).unwrap();
    assert_eq!(again.contents, first.as_slice());
    let ticket = again.ticket;
    p.consume(ticket).unwrap();
    assert!(p.next_batch(t(0), gso(1)).is_none());
}

#[test]
fn nothing_uncommitted_is_offered() {
    let mut p = pacer(1_000, 8);
    p.push(None, dest(1), b"open").unwrap();
    assert!(p.next_batch(t(1_000_000), gso(8)).is_none());
    assert_eq!(p.next_due(), None);
}

/// Review P2: a push with no source and one naming the socket's address go to one queue, so a
/// destination's datagrams leave in push order. Before the fix they were two queues, each
/// spread on its own, and this left as 1, 3, 2.
#[test]
fn one_destination_keeps_push_order_whatever_form_its_source_takes() {
    let mut p = pacer(16_000, 64);
    p.push(None, dest(1), &[1]).unwrap();
    p.push(None, dest(1), &[2]).unwrap();
    p.push(Some(local()), dest(1), &[3]).unwrap();
    p.commit(t(0)).unwrap();
    let mut out = Vec::new();
    for now in [0, 16_000] {
        while let Some(b) = p.next_batch(t(now), gso(1)) {
            assert_eq!(b.source, local());
            out.push(b.contents.to_vec());
            let ticket = b.ticket;
            p.consume(ticket).unwrap();
        }
    }
    assert_eq!(out, [vec![1], vec![2], vec![3]]);
}

#[test]
fn a_source_that_is_not_the_familys_socket_is_refused() {
    let mut p = pacer(16_000, 8);
    let other_port = Addr::v4([192, 0, 2, 200], 4001).unwrap();
    let foreign = Addr::v4([192, 0, 2, 201], 4000).unwrap();
    let v6_dest = Addr::v6(
        [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
        5000,
    )
    .unwrap();
    assert_eq!(
        p.push(Some(other_port), dest(1), b"x"),
        Err(PacerError::Source)
    );
    assert_eq!(
        p.push(Some(foreign), dest(1), b"x"),
        Err(PacerError::Source)
    );
    // The set has no IPv6 socket: a family refusal, not a source one.
    assert_eq!(p.push(None, v6_dest, b"x"), Err(PacerError::Family));
    assert_eq!(
        p.push(Some(local()), v6_dest, b"x"),
        Err(PacerError::Family)
    );
    assert!(p.is_empty());
}

/// Review P3, S7, C5: two tickets for the same head (the batch offered again after a send that
/// would block): the second consume is refused and removes nothing, so the datagram behind it is
/// still sent. Before the fix it was dropped unsent.
#[test]
fn a_second_ticket_for_a_consumed_batch_is_refused_and_removes_nothing() {
    let mut p = pacer(1, 8);
    for b in [b"one", b"two"] {
        p.push(None, dest(1), b).unwrap();
    }
    p.commit(t(0)).unwrap();
    let first = p.next_batch(t(1), gso(1)).unwrap().ticket;
    let again = p.next_batch(t(1), gso(1)).unwrap().ticket;
    p.consume(again).unwrap();
    assert_eq!(p.consume(first), Err(PacerError::StaleTicket));
    assert_eq!(p.len(), 1);
    let b = p.next_batch(t(1), gso(1)).unwrap();
    assert_eq!(b.contents, b"two");
}

/// A ticket held across a newer `next_batch` that took more datagrams: once the newer one is
/// consumed, the older names a head that is gone, and is refused with the queue unchanged.
#[test]
fn a_stale_ticket_held_across_a_newer_batch_is_refused() {
    let mut p = pacer(1, 8);
    for _ in 0..4 {
        p.push(None, dest(1), &[5u8; 100]).unwrap();
    }
    p.commit(t(0)).unwrap();
    let old = p.next_batch(t(1), gso(1)).unwrap().ticket;
    let newer = p.next_batch(t(1), gso(2)).unwrap();
    assert_eq!(newer.count, 2);
    let ticket = newer.ticket;
    p.consume(ticket).unwrap();
    assert_eq!(p.consume(old), Err(PacerError::StaleTicket));
    assert_eq!(p.len(), 2);
    // An offer superseded by a re-offer of the same head is refused; the latest is taken, and
    // after it a ticket for a queue with nothing left is refused too.
    let last = p.next_batch(t(1), gso(2)).unwrap().ticket;
    let last_again = p.next_batch(t(1), gso(2)).unwrap().ticket;
    assert_eq!(p.consume(last), Err(PacerError::StaleTicket));
    assert_eq!(p.len(), 2);
    p.consume(last_again).unwrap();
    assert!(p.is_empty());
    p.push(None, dest(1), &[6u8; 10]).unwrap();
    p.commit(t(2)).unwrap();
    let gone = p.next_batch(t(2), gso(1)).unwrap().ticket;
    let taken = p.next_batch(t(2), gso(1)).unwrap().ticket;
    p.consume(taken).unwrap();
    assert!(p.is_empty());
    assert_eq!(p.consume(gone), Err(PacerError::StaleTicket));
}

/// Round 2, item 1: a ticket names its pacer. Two pacers fed alike have equal heads (push
/// numbers restart at each pacer), so before the fix one's ticket consumed on the other passed
/// the head check and popped datagrams it never offered, two of them uncommitted.
#[test]
fn a_ticket_from_another_pacer_is_refused() {
    let mut a = pacer(1, 8);
    let mut b = pacer(1, 8);
    for p in [&mut a, &mut b] {
        for n in 1..=3u8 {
            p.push(None, dest(1), &[n; 10]).unwrap();
        }
    }
    a.commit(t(0)).unwrap();
    b.commit(t(0)).unwrap();
    // Each pacer's first offer, of equal heads: the tickets differ only in the pacer they name.
    let from_a = a.next_batch(t(1), gso(3)).unwrap().ticket;
    let from_b = b.next_batch(t(1), gso(1)).unwrap().ticket;
    assert_eq!(b.consume(from_a), Err(PacerError::StaleTicket));
    assert_eq!(b.len(), 3);
    assert_eq!(a.len(), 3);
    b.consume(from_b).unwrap();
    assert_eq!(b.len(), 2);
}

/// Round 2, item 2: two live tickets for one head with different counts (a batch of two that
/// met `GsoDisabled`, then the re-offer of one). The older is refused once the newer is issued,
/// so consuming it after sending only the newer's datagram cannot pop the unsent second one.
/// Before the fix it popped both.
#[test]
fn an_older_ticket_for_a_re_offered_head_is_refused() {
    let mut p = pacer(1, 8);
    p.push(None, dest(1), &[1u8; 10]).unwrap();
    p.push(None, dest(1), &[2u8; 10]).unwrap();
    p.commit(t(0)).unwrap();
    let older = p.next_batch(t(1), gso(2)).unwrap();
    assert_eq!(older.count, 2);
    let older = older.ticket;
    let newer = p.next_batch(t(1), gso(1)).unwrap();
    assert_eq!(newer.count, 1);
    let newer = newer.ticket;
    // The caller sent only the newer batch's one datagram, then consumed the wrong ticket.
    assert_eq!(p.consume(older), Err(PacerError::StaleTicket));
    assert_eq!(p.len(), 2);
    p.consume(newer).unwrap();
    assert_eq!(p.next_batch(t(1), gso(2)).unwrap().contents, [2u8; 10]);
}

/// Round 2, item 4: the pacer takes its socket addresses from the pair, so every batch names the
/// pair's own socket and the pair sends it.
#[test]
fn a_pacer_made_for_a_pair_names_its_sockets() {
    let mut pair = super::support::start(&super::support::v4_only());
    let mut p = Pacer::new(
        PacerConfig {
            interval_us: 1,
            capacity: 4,
        },
        &pair,
    )
    .unwrap();
    let peer = super::support::Peer::new(false);
    let to = super::support::addr(peer.addr);
    p.push(None, to, b"via the pair").unwrap();
    p.commit(t(0)).unwrap();
    let b = p.next_batch(t(1), gso(1)).unwrap();
    assert_eq!(Some(b.source), pair.local(crate::socket::Family::V4));
    pair.send(&b.outgoing()).unwrap();
    let ticket = b.ticket;
    p.consume(ticket).unwrap();
    assert_eq!(peer.recv().unwrap().0, b"via the pair");
}

struct SplitMix(u64);

impl SplitMix {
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

/// Seeded: random flushes, mixed `None` and `Some(local)` sources, sizes, poll times and GSO
/// limits, with a send that sometimes would block. Per destination, what leaves is exactly what
/// was pushed, in push order, byte for byte, cut back out of each batch at its segment size;
/// every batch names the socket's address; nothing leaves before its flush, and once polled at a
/// flush's commit plus the interval, every datagram of that flush has left.
#[test]
fn property_order_bytes_and_the_interval_hold() {
    fn drain_into(
        p: &mut Pacer,
        at: u64,
        limit: NonZeroUsize,
        left: &mut BTreeMap<u8, Vec<Vec<u8>>>,
        block: &mut dyn FnMut() -> bool,
    ) {
        while let Some(b) = p.next_batch(t(at), limit) {
            assert!(b.count <= limit.get());
            assert_eq!(b.source, local());
            if block() {
                // Would block: not consumed, offered again next time.
                break;
            }
            let key = match b.destination.ip() {
                IpAddr::V4(ip) => ip.octets()[3],
                IpAddr::V6(_) => unreachable!(),
            };
            let segs: Vec<Vec<u8>> = match b.segment_size {
                None => vec![b.contents.to_vec()],
                Some(s) => b.contents.chunks(s.get()).map(<[u8]>::to_vec).collect(),
            };
            assert_eq!(segs.len(), b.count);
            left.entry(key).or_default().extend(segs);
            let ticket = b.ticket;
            p.consume(ticket).unwrap();
        }
    }
    for seed in 1..=64u64 {
        let mut rng = SplitMix(seed);
        let interval = 1 + rng.below(20_000);
        let mut p = pacer(interval, 256);
        let mut pushed: BTreeMap<u8, Vec<Vec<u8>>> = BTreeMap::new();
        let mut left: BTreeMap<u8, Vec<Vec<u8>>> = BTreeMap::new();
        let mut now = rng.below(1_000_000);
        let mut serial = 0u32;
        for _ in 0..40 {
            for _ in 0..rng.below(12) {
                let d = 1 + rng.below(4) as u8;
                let source = if rng.below(2) == 0 {
                    Some(local())
                } else {
                    None
                };
                let len = 1 + rng.below(MAX_DATAGRAM as u64) as usize;
                let len = if rng.below(2) == 0 { 100 } else { len };
                let mut bytes = vec![0u8; len];
                serial += 1;
                bytes[..4.min(len)].copy_from_slice(&serial.to_be_bytes()[..4.min(len)]);
                match p.push(source, dest(d), &bytes) {
                    Ok(()) => pushed.entry(d).or_default().push(bytes),
                    Err(PacerError::Full) => {}
                    Err(e) => panic!("seed {seed}: {e:?}"),
                }
            }
            let committed = now;
            p.commit(t(now)).unwrap();
            // Poll at random points through the interval, then at its end.
            let mut polls: Vec<u64> = (0..rng.below(5))
                .map(|_| committed + rng.below(interval))
                .collect();
            polls.sort_unstable();
            polls.push(committed + interval);
            for at in polls {
                let limit = gso(1 + rng.below(8) as usize);
                let mut block = || rng.below(5) == 0;
                drain_into(&mut p, at, limit, &mut left, &mut block);
            }
            // What a block deferred, drained at the end time; then the pacer is empty.
            drain_into(
                &mut p,
                committed + interval,
                gso(64),
                &mut left,
                &mut || false,
            );
            assert!(p.is_empty(), "seed {seed}: a flush outlived its interval");
            now = committed + interval + rng.below(interval);
        }
        assert_eq!(left, pushed, "seed {seed}");
    }
}
