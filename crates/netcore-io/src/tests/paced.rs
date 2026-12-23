//! The pair-owned pacer (M2-WP18's handoff to M2-WP19): a pacer exists only inside the
//! [`PacedPair`] of the pair it was made for, and its tickets are driven there: a send that would
//! block leaves the batch queued and the next call re-offers and consumes it; a GSO batch the
//! platform refuses goes again one datagram at a time; and the receive buffers are sized.

use core::num::NonZeroUsize;

use netcore_proto::Time;

use super::support::{Peer, addr, start, v4_only};
use crate::pacer::PacerConfig;
use crate::socket::Family;
use crate::{PacedPair, SendDue};

fn paced() -> PacedPair {
    PacedPair::new(
        start(&v4_only()),
        PacerConfig {
            interval_us: 1,
            capacity: 8,
        },
    )
    .unwrap()
}

fn t(us: u64) -> Time {
    Time::from_micros(us)
}

#[test]
fn due_batches_go_from_the_pairs_own_socket_spread_over_the_interval() {
    let mut p = PacedPair::new(
        start(&v4_only()),
        PacerConfig {
            interval_us: 1_000,
            capacity: 8,
        },
    )
    .unwrap();
    let peer = Peer::new(false);
    p.push(None, addr(peer.addr), b"first").unwrap();
    p.push(None, addr(peer.addr), b"second").unwrap();
    p.commit(t(0)).unwrap();
    // The flush is spread: the first is due at once, the second half an interval later.
    assert_eq!(p.send_due(t(0)).unwrap().sent, 1);
    assert_eq!(p.send_due(t(499)).unwrap(), SendDue::default());
    assert_eq!(p.next_due(), Some(t(500)));
    let d = p.send_due(t(500)).unwrap();
    assert_eq!((d.sent, d.refused, d.blocked), (1, 0, false));
    assert_eq!(peer.recv().unwrap().0, b"first");
    assert_eq!(peer.recv().unwrap().0, b"second");
    assert_eq!(p.queued(), 0);
    assert_eq!(p.pair().dest_counters().sent, 2);
}

#[test]
fn a_send_that_would_block_keeps_the_batch_and_the_next_call_sends_it_once() {
    let mut p = paced();
    let peer = Peer::new(false);
    p.push(None, addr(peer.addr), b"once").unwrap();
    p.commit(t(0)).unwrap();
    p.inject_send_errors([crate::DestError::WouldBlock]);
    let d = p.send_due(t(1)).unwrap();
    assert!(d.blocked);
    assert_eq!(d.sent, 0);
    // Not consumed: still queued, nothing on the wire.
    assert_eq!(p.queued(), 1);
    assert!(peer.recv().is_none());
    // The next call offers it again and consumes that offer's ticket, the latest.
    let d = p.send_due(t(2)).unwrap();
    assert_eq!((d.sent, d.blocked), (1, false));
    assert_eq!(peer.recv().unwrap().0, b"once");
    assert!(peer.recv().is_none());
    assert_eq!(p.queued(), 0);
}

#[test]
fn a_push_to_a_family_with_no_socket_is_refused_family() {
    let mut p = paced();
    // The IPv6 socket is absent: the pacer refuses the push, typed.
    let v6 = crate::tests::support::addr("[::1]:9".parse().unwrap());
    assert_eq!(
        p.push(None, v6, b"x"),
        Err(crate::pacer::PacerError::Family)
    );
    assert_eq!(p.queued(), 0);
}

/// Review SE7, CE11 (M2-WP19 fix round 1, I): a batch the pair refuses for good at send is removed
/// from the pacer and counted, once, and the call returns; the next batch still goes. The refusal is
/// the OS path's own: a multicast destination passes the pacer's push (source, family, size) and is
/// refused `InvalidDestination` by the send's destination check.
#[test]
fn a_batch_refused_for_good_at_send_is_removed_and_counted_once() {
    let mut p = paced();
    let peer = Peer::new(false);
    let group = crate::tests::support::addr("224.0.0.1:9".parse().unwrap());
    p.push(None, group, b"refused").unwrap();
    p.push(None, addr(peer.addr), b"after").unwrap();
    p.commit(t(0)).unwrap();
    // On a thread with a deadline (review IJKL-4): a send_due that kept re-offering the refused batch
    // would spin for ever, and the test fails here instead of hanging the suite.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let d = p.send_due(t(10));
        let _ = tx.send((d, p));
    });
    let (d, mut p) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("send_due did not return within 10 s: it spins on the refused batch");
    let d = d.unwrap();
    assert_eq!((d.sent, d.refused, d.blocked), (1, 1, false));
    assert_eq!(p.queued(), 0, "the refused batch stayed queued");
    assert_eq!(p.pair().dest_counters().invalid_destination, 1);
    assert_eq!(peer.recv().unwrap().0, b"after");
    // Nothing is offered again.
    assert_eq!(p.send_due(t(20)).unwrap(), SendDue::default());
}

/// Review SE7, CE11 (fix round 1, I): a single datagram refused as a GSO batch, which the platform
/// cannot do, is refused for good, counted, and removed rather than retried for ever.
#[test]
fn a_single_datagram_refused_as_a_gso_batch_is_refused_for_good() {
    let mut p = paced();
    let peer = Peer::new(false);
    p.push(None, addr(peer.addr), b"one").unwrap();
    p.commit(t(0)).unwrap();
    // The limit is already 1 on this pair (no GSO on loopback here, or on Windows) or becomes 1 at
    // the first refusal: either way the second refusal meets a limit of 1.
    p.inject_send_errors([crate::DestError::GsoDisabled, crate::DestError::GsoDisabled]);
    let d = p.send_due(t(1)).unwrap();
    assert_eq!(d.refused, 1, "{d:?}");
    assert_eq!(d.sent, 0);
    assert_eq!(p.queued(), 0);
    assert!(peer.recv().is_none());
}

/// The OS's cap on a buffer it is asked to size: Linux's `/proc/sys/net/core/{r,w}mem_max`, which
/// it doubles for its bookkeeping; none elsewhere.
fn os_cap(name: &str) -> Option<usize> {
    if cfg!(target_os = "linux") {
        let text = std::fs::read_to_string(format!("/proc/sys/net/core/{name}")).ok()?;
        text.trim().parse::<usize>().ok().map(|n| n * 2)
    } else {
        None
    }
}

/// Review CE11 (fix round 1, I): the receive buffers take the size asked, up to the OS's cap, on
/// both OSes. Linux's default (`rmem_default`, 212,992 B) already passes 64 KiB, so the check is that
/// the size moved and reached min(asked, cap), not that it passed 64 KiB.
#[test]
fn the_receive_buffers_are_sized_past_the_default() {
    let p = paced();
    let asked = 1 << 20;
    let before = p.pair().recv_buffer_bytes(Family::V4).unwrap().unwrap();
    p.pair()
        .size_recv_buffers(NonZeroUsize::new(asked).unwrap())
        .unwrap();
    let after = p.pair().recv_buffer_bytes(Family::V4).unwrap().unwrap();
    let want = os_cap("rmem_max").map_or(asked, |cap| cap.min(asked));
    assert!(after >= want, "{before} B, then {after} B; wanted {want} B");
    assert!(after > before, "{before} B, then {after} B: nothing took");
    assert!(after > 64 << 10);
    assert_eq!(p.pair().recv_buffer_bytes(Family::V6).unwrap(), None);
}

/// Fix round 1, C: the send buffers are sized as the receive buffers are (SPEC §4.7's driver
/// contract), and read back.
#[test]
fn the_send_buffers_are_sized_and_read_back() {
    let p = paced();
    let asked = 3 << 20;
    let before = p.pair().send_buffer_bytes(Family::V4).unwrap().unwrap();
    p.pair()
        .size_send_buffers(NonZeroUsize::new(asked).unwrap())
        .unwrap();
    let after = p.pair().send_buffer_bytes(Family::V4).unwrap().unwrap();
    let want = os_cap("wmem_max").map_or(asked, |cap| cap.min(asked));
    assert!(after >= want, "{before} B, then {after} B; wanted {want} B");
    assert!(after > before, "{before} B, then {after} B: nothing took");
    assert_eq!(p.pair().send_buffer_bytes(Family::V6).unwrap(), None);
}

/// A GSO batch the platform refuses (`GsoDisabled`, M2-E25) goes again at once, one datagram at a
/// time, through the pair's own pacer: none is lost, none sent twice. The namespace is send.rs's
/// IPsec route, where the kernel answers GSO with `EIO`.
#[cfg(target_os = "linux")]
#[test]
fn linux_a_refused_gso_batch_goes_again_one_by_one() {
    use core::net::{Ipv4Addr, SocketAddrV4};

    use netcore_proto::wire::v2::Addr;
    if !super::send::in_namespace(
        "tests::paced::linux_a_refused_gso_batch_goes_again_one_by_one",
        "ip link set lo up && ip link add name nca type veth peer name ncb \
         && ip addr add 10.9.0.1/24 dev nca && ip link set nca up && ip link set ncb up \
         && ip xfrm state add src 10.9.0.1 dst 10.9.0.3 proto esp spi 0x100 mode transport \
            aead 'rfc4106(gcm(aes))' 0x0011223344556677889900112233445566778899 128 \
         && ip xfrm policy add src 10.9.0.1 dst 10.9.0.3 proto udp dir out \
            tmpl src 10.9.0.1 dst 10.9.0.3 proto esp mode transport",
    ) {
        return;
    }
    let pair = start(&crate::socket::CoreAddrs {
        v4: Some(SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 1), 0)),
        v6: None,
    });
    assert!(pair.max_gso_segments(Family::V4).unwrap() > 1);
    let mut p = PacedPair::new(
        pair,
        PacerConfig {
            interval_us: 1,
            capacity: 8,
        },
    )
    .unwrap();
    let to = Addr::v4([10, 9, 0, 3], 9).unwrap();
    p.push(None, to, &[1u8; 100]).unwrap();
    p.push(None, to, &[2u8; 100]).unwrap();
    p.commit(t(0)).unwrap();
    let d = p.send_due(t(1)).unwrap();
    assert_eq!(
        (d.sent, d.refused, d.gso_retries, d.blocked),
        (2, 0, 1, false)
    );
    assert_eq!(p.queued(), 0);
    assert_eq!(p.pair().dest_counters().sent, 2);
    assert_eq!(p.pair().max_gso_segments(Family::V4), Some(1));
}
