//! Receive (C18): metadata, the ECN read, the drops, and the GRO duplicate test. Which cases each
//! OS can produce on real sockets:
//! - `oversize`, the ECN read of ECT(0) and ECT(1), and a zero-length datagram: both.
//! - CE: Linux. Windows refuses to send CE (10022, measured here as the spike did), so no CE can
//!   reach a Windows receiver from this host.
//! - GRO: Linux, where loopback coalesces a GSO burst. Windows loopback never coalesced (spike),
//!   so on Windows the split is tested through `deliver` with a coalesced buffer's metadata, as it
//!   is on Linux too.
//! - `connection_reset`: Windows. Linux reports nothing on an unconnected socket without
//!   `IP_RECVERR`, which the driver never enables; its test pins that nothing is counted.
//! - `source_invalid`: neither. Sending from port 0, the unspecified address, a multicast or the
//!   broadcast address needs a raw socket; the check is tested through `deliver`, which every
//!   real receive goes through.
//! - `recv_error`: neither has a reproducible case; its classification and its count are tested
//!   directly.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::io;

use netcore_proto::conn::v2::RecvMetaV2;
use netcore_proto::reliable::v2::EcnCodepoint;
use netcore_proto::wire::MAX_DATAGRAM;
use quinn_udp::RecvMeta;

use super::support::{Peer, V4_LOOP, addr, both, collect, poll_until, sock, start, v4_only};
use crate::os::{RecvFailure, classify_recv};
use crate::recv::{Ecn, RecvCounters, RecvDrop, deliver, on_failure};
use crate::send::OsCode;
use crate::socket::Family;

#[test]
fn delivers_each_datagram_with_its_source_local_address_and_not_ect() {
    let mut pair = start(&both());
    for family in [Family::V4, Family::V6] {
        let local = pair.local(family).unwrap();
        let peer = Peer::for_addr(&local);
        peer.send(sock(&local), b"hello", None, None).unwrap();
        let got = collect(&mut pair, 1);
        assert_eq!(got.len(), 1, "{family:?}");
        let (bytes, meta, _) = &got[0];
        assert_eq!(bytes.as_slice(), b"hello");
        assert_eq!(meta.from, addr(peer.addr));
        assert_eq!(meta.local, Some(local));
        assert_eq!(meta.ecn, EcnCodepoint::NotEct);
    }
    assert_eq!(pair.recv_counters().delivered, 2);
}

#[test]
fn reads_the_ecn_codepoint_of_each_receive() {
    let mut pair = start(&both());
    for family in [Family::V4, Family::V6] {
        let local = pair.local(family).unwrap();
        let peer = Peer::for_addr(&local);
        let mut cases = vec![
            (quinn_udp::EcnCodepoint::Ect0, EcnCodepoint::Ect0),
            (quinn_udp::EcnCodepoint::Ect1, EcnCodepoint::Ect1),
        ];
        if cfg!(target_os = "linux") {
            cases.push((quinn_udp::EcnCodepoint::Ce, EcnCodepoint::Ce));
        } else {
            // Windows refuses CE at the sender, so no CE reaches this receiver.
            let e = peer
                .send(sock(&local), b"ce", Some(quinn_udp::EcnCodepoint::Ce), None)
                .unwrap_err();
            #[cfg(windows)]
            assert_eq!(e.raw_os_error(), Some(10022));
            let _ = e;
        }
        for (sent, read) in cases {
            peer.send(sock(&local), b"ecn", Some(sent), None).unwrap();
            let got = collect(&mut pair, 1);
            assert_eq!(got.len(), 1, "{family:?} {sent:?}");
            assert_eq!(got[0].1.ecn, read, "{family:?} {sent:?}");
            assert_eq!(got[0].2, Ecn::Read(read), "{family:?} {sent:?}");
        }
    }
}

#[test]
fn a_zero_length_datagram_is_delivered_as_one_empty_receive() {
    let mut pair = start(&v4_only());
    let local = pair.local(Family::V4).unwrap();
    let peer = Peer::new(false);
    peer.send(sock(&local), &[], None, None).unwrap();
    let got = collect(&mut pair, 1);
    assert_eq!(got.len(), 1);
    assert!(got[0].0.is_empty());
}

#[test]
fn a_datagram_over_max_datagram_is_an_oversize_drop_even_the_largest() {
    let mut pair = start(&v4_only());
    let local = pair.local(Family::V4).unwrap();
    let peer = Peer::new(false);
    // MAX_DATAGRAM + 1, and IPv4's largest UDP payload: the 64 KiB buffer holds it, so Windows
    // never fails the receive with 10040 and Linux never truncates it; the protocol check drops it.
    // Each is received before the next is sent: Windows' default receive buffer (64 KiB) cannot
    // queue the largest and another behind it.
    for (n, len) in [(1, MAX_DATAGRAM + 1), (2, 65_507)] {
        peer.send(sock(&local), &vec![9u8; len], None, None)
            .unwrap();
        assert!(
            poll_until(&mut pair, |p| p.recv_counters().oversize == n),
            "{len}"
        );
    }
    peer.send(sock(&local), &[1u8; MAX_DATAGRAM], None, None)
        .unwrap();
    let got = collect(&mut pair, 1);
    assert_eq!(got.len(), 1, "{:?}", pair.recv_counters());
    assert_eq!(got[0].0.len(), MAX_DATAGRAM);
    let c = pair.recv_counters();
    assert_eq!(c.oversize, 2);
    assert_eq!(c.recv_error, 0);
    assert_eq!(c.delivered, 1);
}

/// The GRO duplicate test (C18), on a real receive: two identical datagrams sent as one GSO burst
/// arrive as one coalesced buffer and leave the driver as two receives.
#[cfg(target_os = "linux")]
#[test]
fn gro_identical_segments_are_two_receives() {
    let mut pair = start(&both());
    for family in [Family::V4, Family::V6] {
        let before = pair.recv_counters().coalesced;
        let local = pair.local(family).unwrap();
        let peer = Peer::for_addr(&local);
        peer.send(sock(&local), &[7u8; 200], None, Some(100))
            .unwrap();
        let got = collect(&mut pair, 2);
        assert_eq!(got.len(), 2, "{family:?}");
        assert!(got.iter().all(|(b, _, _)| b.as_slice() == [7u8; 100]));
        // The burst really was coalesced, so this exercised the split, not two plain receives.
        assert_eq!(pair.recv_counters().coalesced, before + 1, "{family:?}");
    }
}

/// The ECN of a coalesced receive (M2-WP18 fix round 1, review S2), measured: quinn-udp's 96 B
/// control buffer cuts the TOS or traffic-class message of a coalesced Linux receive, so ECT(0)
/// and CE bursts both came back with no codepoint. The driver reports each segment `Unknown` and
/// counts it, and hands the connection layer Not-ECT, which it counts nowhere; it never reports
/// them as read Not-ECT. If a quinn-udp release reads the codepoint, the first assertion below
/// fails and this is revisited.
#[cfg(target_os = "linux")]
#[test]
fn the_ecn_of_a_coalesced_receive_is_unknown_never_not_ect() {
    let mut pair = start(&both());
    for family in [Family::V4, Family::V6] {
        let local = pair.local(family).unwrap();
        let peer = Peer::for_addr(&local);
        for cp in [quinn_udp::EcnCodepoint::Ect0, quinn_udp::EcnCodepoint::Ce] {
            let (coalesced, unknown) = {
                let c = pair.recv_counters();
                (c.coalesced, c.ecn_unknown)
            };
            peer.send(sock(&local), &[7u8; 200], Some(cp), Some(100))
                .unwrap();
            let got = collect(&mut pair, 2);
            assert_eq!(got.len(), 2, "{family:?} {cp:?}");
            assert_eq!(
                pair.recv_counters().coalesced,
                coalesced + 1,
                "{family:?} {cp:?}"
            );
            for (_, meta, ecn) in &got {
                assert_eq!(*ecn, Ecn::Unknown, "{family:?} {cp:?}");
                assert_eq!(meta.ecn, EcnCodepoint::NotEct, "{family:?} {cp:?}");
            }
            assert_eq!(
                pair.recv_counters().ecn_unknown,
                unknown + 2,
                "{family:?} {cp:?}"
            );
        }
    }
}

#[test]
fn deliver_reports_a_coalesced_receive_without_a_codepoint_as_unknown() {
    let mut coalesced = meta(PEER, 200, 100);
    let (got, c) = run(&[1u8; 200], &coalesced);
    assert!(
        got.iter()
            .all(|g| g.2 == Ecn::Unknown && g.1.ecn == EcnCodepoint::NotEct)
    );
    assert_eq!(c.ecn_unknown, 2);
    // A codepoint that was read stands, coalesced or not.
    coalesced.ecn = Some(quinn_udp::EcnCodepoint::Ce);
    let (got, c) = run(&[1u8; 200], &coalesced);
    assert!(
        got.iter()
            .all(|g| g.2 == Ecn::Read(EcnCodepoint::Ce) && g.1.ecn == EcnCodepoint::Ce)
    );
    assert_eq!(c.ecn_unknown, 0);
    // A single datagram with none is Not-ECT, read.
    let (got, c) = run(&[1u8; 100], &meta(PEER, 100, 100));
    assert_eq!(got[0].2, Ecn::Read(EcnCodepoint::NotEct));
    assert_eq!(c.ecn_unknown, 0);
}

/// Windows loopback never coalesces (spike), so the same burst arrives as two plain receives;
/// the split itself is `deliver`'s test below.
#[cfg(windows)]
#[test]
fn windows_gso_burst_arrives_as_two_plain_receives() {
    let mut pair = start(&v4_only());
    let local = pair.local(Family::V4).unwrap();
    let peer = Peer::new(false);
    peer.send(sock(&local), &[7u8; 200], None, Some(100))
        .unwrap();
    let got = collect(&mut pair, 2);
    assert_eq!(got.len(), 2);
    assert_eq!(pair.recv_counters().coalesced, 0);
}

fn meta(from: SocketAddr, len: usize, stride: usize) -> RecvMeta {
    let mut m = RecvMeta::default();
    m.addr = from;
    m.len = len;
    m.stride = stride;
    m
}

fn run(buf: &[u8], m: &RecvMeta) -> (Vec<(Vec<u8>, RecvMetaV2, Ecn)>, RecvCounters) {
    let mut counters = RecvCounters::default();
    let mut got = Vec::new();
    let local = addr(SocketAddr::new(V4_LOOP.into(), 4000));
    deliver(buf, m, local, &mut counters, &mut |r| {
        got.push((r.bytes.to_vec(), r.meta, r.ecn));
    });
    (got, counters)
}

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 5000);

#[test]
fn deliver_splits_a_coalesced_buffer_and_keeps_identical_segments() {
    let mut buf = vec![7u8; 300];
    buf[200..].fill(8);
    let (got, c) = run(&buf, &meta(PEER, 300, 100));
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].0, vec![7u8; 100]);
    assert_eq!(got[1].0, vec![7u8; 100]);
    assert_eq!(got[2].0, vec![8u8; 100]);
    assert_eq!(c.coalesced, 1);
    assert_eq!(c.delivered, 3);
    // A short last segment, the cut GSO makes.
    let (got, _) = run(&buf[..250], &meta(PEER, 250, 100));
    assert_eq!(
        got.iter().map(|(b, _, _)| b.len()).collect::<Vec<_>>(),
        [100, 100, 50]
    );
}

#[test]
fn deliver_drops_each_oversize_segment_and_a_length_past_the_buffer() {
    let buf = vec![1u8; 3 * (MAX_DATAGRAM + 1)];
    let (got, c) = run(&buf, &meta(PEER, buf.len(), MAX_DATAGRAM + 1));
    assert!(got.is_empty());
    assert_eq!(c.get(RecvDrop::Oversize), 3);
    let (got, c) = run(&buf[..10], &meta(PEER, 11, 11));
    assert!(got.is_empty());
    assert_eq!(c.get(RecvDrop::Oversize), 1);
}

#[test]
fn deliver_drops_an_invalid_source_per_segment() {
    let sources = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5000),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5000),
        SocketAddr::new(IpAddr::V6("2001:db8::7".parse().unwrap()), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 5000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 5000),
        SocketAddr::new(IpAddr::V6("ff02::1".parse().unwrap()), 5000),
        // A mapped unspecified source is still unspecified.
        SocketAddr::new(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), 5000),
    ];
    for from in sources {
        let (got, c) = run(&[5u8; 200], &meta(from, 200, 100));
        assert!(got.is_empty(), "{from}");
        assert_eq!(c.get(RecvDrop::SourceInvalid), 2, "{from}");
        assert_eq!(c.delivered, 0);
    }
    // Its control: a valid source on the same bytes is delivered.
    let (got, c) = run(&[5u8; 200], &meta(PEER, 200, 100));
    assert_eq!(got.len(), 2);
    assert_eq!(c.get(RecvDrop::SourceInvalid), 0);
}

#[test]
fn deliver_canonicalises_a_mapped_source() {
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped()),
        5000,
    );
    let (got, _) = run(&[1u8; 10], &meta(mapped, 10, 10));
    assert_eq!(got[0].1.from, addr(PEER));
}

#[test]
fn classify_recv_maps_each_failure() {
    let would_block = io::Error::from(io::ErrorKind::WouldBlock);
    assert_eq!(classify_recv(&would_block), RecvFailure::WouldBlock);
    #[cfg(windows)]
    {
        let reset = io::Error::from_raw_os_error(10054);
        assert_eq!(classify_recv(&reset), RecvFailure::ConnectionReset);
        let size = io::Error::from_raw_os_error(10040);
        assert_eq!(classify_recv(&size), RecvFailure::MessageSize);
        let other = io::Error::from_raw_os_error(10052);
        assert_eq!(
            classify_recv(&other),
            RecvFailure::Other(Some(OsCode(10052)))
        );
    }
    #[cfg(unix)]
    {
        // 10054 means nothing on Linux, and a Linux code is never a reset.
        let econnrefused = io::Error::from_raw_os_error(111);
        assert_eq!(
            classify_recv(&econnrefused),
            RecvFailure::Other(Some(OsCode(111)))
        );
        let size = io::Error::from_raw_os_error(90);
        assert_eq!(classify_recv(&size), RecvFailure::MessageSize);
    }
    let uncoded = io::Error::other("no code");
    assert_eq!(classify_recv(&uncoded), RecvFailure::Other(None));
}

/// Each failure is counted under its reason, and only a counted-and-ignored one asks for another
/// poll: a socket that keeps failing cannot spin its caller.
#[test]
fn each_receive_failure_is_counted_under_its_reason() {
    let mut c = RecvCounters::default();
    assert!(!on_failure(&mut c, RecvFailure::WouldBlock));
    assert_eq!(c, RecvCounters::default());
    assert!(on_failure(&mut c, RecvFailure::ConnectionReset));
    assert!(on_failure(&mut c, RecvFailure::MessageSize));
    assert!(!on_failure(&mut c, RecvFailure::Other(Some(OsCode(10052)))));
    assert!(!on_failure(&mut c, RecvFailure::Other(None)));
    assert_eq!(c.get(RecvDrop::ConnectionReset), 1);
    assert_eq!(c.get(RecvDrop::Oversize), 1);
    assert_eq!(c.get(RecvDrop::RecvError), 2);
    assert_eq!(c.last_recv_error, None);
    assert_eq!(c.delivered, 0);
}

/// Windows: a send to a closed port comes back as `ConnectionReset` on the next receive, with no
/// source. It is counted, ignored, and the next datagram is delivered.
#[cfg(windows)]
#[test]
fn windows_connection_reset_is_counted_and_ignored() {
    use super::support::closed_port;
    use crate::send::Outgoing;
    let mut pair = start(&v4_only());
    let local = pair.local(Family::V4).unwrap();
    let dead = addr(closed_port(false));
    pair.send(&Outgoing {
        source: None,
        destination: dead,
        contents: b"anyone?",
        segment_size: None,
    })
    .unwrap();
    assert!(poll_until(&mut pair, |p| p
        .recv_counters()
        .connection_reset
        == 1));
    let peer = Peer::new(false);
    peer.send(sock(&local), b"after", None, None).unwrap();
    let got = collect(&mut pair, 1);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, b"after");
    assert_eq!(pair.recv_counters().recv_error, 0);
}

/// Linux: the same send produces nothing at the receiver (no `IP_RECVERR`), so there is no
/// `connection_reset` to count; pinned so a change in that is noticed.
#[cfg(target_os = "linux")]
#[test]
fn linux_has_no_connection_reset() {
    use super::support::closed_port;
    use crate::send::Outgoing;
    let mut pair = start(&v4_only());
    let dead = addr(closed_port(false));
    pair.send(&Outgoing {
        source: None,
        destination: dead,
        contents: b"anyone?",
        segment_size: None,
    })
    .unwrap();
    assert!(!poll_until(&mut pair, |p| p
        .recv_counters()
        .connection_reset
        > 0
        || p.recv_counters().recv_error > 0));
}
