//! Send (C18; handshake.md T32): the destination check, Not-ECT, replies from the receiving
//! socket, GSO batches, and each `DestError`. Which `DestError`s each OS produces on real sockets:
//! - `InvalidDestination`: both, from the driver's own check, and from the OS's family refusal
//!   (Linux 97, Windows 10047) when that check is bypassed.
//! - `MessageTooLarge`: both, from the driver's limits, and from the OS for a datagram over the
//!   family's UDP maximum (Linux 90, Windows 10040). Under DF on a path too small for the padded
//!   ConnectRequest (`path_too_small`): Linux, in a network namespace whose loopback MTU is 1200.
//!   Windows: unmeasured (C18's residual: changing an interface MTU needs an elevated `netsh`).
//! - `Unreachable`: Linux, in that namespace, which has no route off loopback. Windows: no
//!   unprivileged case reaches it from a loopback-bound socket; the classification is tested.
//! - `UnknownSource`: both.
//! - `WouldBlock`, `Other` and `Unclassified`: no reproducible case on either (a UDP send on
//!   loopback does not fill its buffer); the classification is tested per platform code.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::NonZeroUsize;
use std::io;

use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::Addr;

use super::support::{Peer, V4_LOOP, V6_LOOP, addr, both, collect, sock, start, v4_only};
use crate::os::classify_send;
use crate::send::{DestError, MAX_BATCH_BYTES, OsCode, Outgoing, transmit};
use crate::socket::{Family, SocketPair};

fn one<'a>(destination: Addr, contents: &'a [u8]) -> Outgoing<'a> {
    Outgoing {
        source: None,
        destination,
        contents,
        segment_size: None,
    }
}

#[test]
fn every_send_is_not_ect_and_a_reply_leaves_from_the_receiving_socket() {
    let mut pair = start(&both());
    for family in [Family::V4, Family::V6] {
        let local = pair.local(family).unwrap();
        let peer = Peer::for_addr(&local);
        peer.send(sock(&local), b"request", None, None).unwrap();
        let got = collect(&mut pair, 1);
        let meta = got[0].1;
        pair.send(&Outgoing {
            source: meta.local,
            destination: meta.from,
            contents: b"reply",
            segment_size: None,
        })
        .unwrap();
        let (bytes, raw) = peer.recv().expect("the reply");
        assert_eq!(bytes, b"reply");
        assert_eq!(
            addr(raw.addr),
            local,
            "{family:?}: replied from another address"
        );
        assert_eq!(raw.ecn, None, "{family:?}: not Not-ECT");
    }
    assert_eq!(pair.dest_counters().sent, 2);
}

#[test]
fn a_source_the_pair_does_not_hold_is_refused() {
    let mut pair = start(&both());
    let local = pair.local(Family::V4).unwrap();
    let peer = addr(Peer::new(false).addr);
    let other_port = Addr::from_socket(SocketAddr::new(V4_LOOP.into(), local.port() ^ 1)).unwrap();
    let foreign = Addr::from_socket(SocketAddr::new(
        Ipv4Addr::new(192, 0, 2, 1).into(),
        local.port(),
    ))
    .unwrap();
    for source in [other_port, foreign] {
        let out = Outgoing {
            source: Some(source),
            ..one(peer, b"x")
        };
        assert_eq!(pair.send(&out), Err(DestError::UnknownSource));
    }
    assert_eq!(pair.dest_counters().unknown_source, 2);
    assert_eq!(pair.dest_counters().sent, 0);
}

#[test]
fn sends_a_gso_batch_as_separate_datagrams() {
    let mut pair = start(&v4_only());
    let peer = Peer::new(false);
    let mut contents = vec![1u8; 100];
    contents.extend_from_slice(&[2u8; 100]);
    contents.extend_from_slice(&[3u8; 40]);
    pair.send(&Outgoing {
        source: None,
        destination: addr(peer.addr),
        contents: &contents,
        segment_size: NonZeroUsize::new(100),
    })
    .unwrap();
    // The peer's socket has GRO on Linux, so the three may arrive as one buffer: cut it at its
    // stride, as the driver does.
    let mut got = Vec::new();
    while got.len() < 3 {
        let (bytes, meta) = peer.recv().expect("a segment");
        got.extend(bytes.chunks(meta.stride.max(1)).map(<[u8]>::to_vec));
    }
    assert_eq!(got, [vec![1u8; 100], vec![2u8; 100], vec![3u8; 40]]);
    assert_eq!(pair.dest_counters().sent, 3);
}

/// Each destination kind the driver refuses, the limits it holds, and what each counts, for a
/// pair with both families, so each IPv6 case meets a real IPv6 socket.
fn refused_cases(pair: &SocketPair) -> Vec<(&'static str, Outgoing<'static>, DestError)> {
    let v4_local = pair.local(Family::V4).unwrap();
    let v6_local = pair.local(Family::V6).unwrap();
    let a = |ip: IpAddr| Addr::from_socket(SocketAddr::new(ip, 9)).unwrap();
    let v4_peer = a(IpAddr::V4(V4_LOOP));
    let v6_peer = a(IpAddr::V6(V6_LOOP));
    let link_local =
        Addr::link_local("fe80::1".parse::<Ipv6Addr>().unwrap().octets(), 0, 9).unwrap();
    static BIG: [u8; MAX_DATAGRAM + 1] = [0; MAX_DATAGRAM + 1];
    static BATCH: [u8; 6 * MAX_DATAGRAM] = [0; 6 * MAX_DATAGRAM];
    static HUGE: [u8; MAX_BATCH_BYTES + 1] = [0; MAX_BATCH_BYTES + 1];
    let from = |source: Addr, destination: Addr| Outgoing {
        source: Some(source),
        ..one(destination, b"x")
    };
    vec![
        (
            "family: an IPv4 source with an IPv6 destination",
            from(v4_local, v6_peer),
            DestError::InvalidDestination,
        ),
        (
            "family: an IPv6 source with an IPv4 destination",
            from(v6_local, v4_peer),
            DestError::InvalidDestination,
        ),
        (
            "IPv4 multicast",
            one(a(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))), b"x"),
            DestError::InvalidDestination,
        ),
        (
            "IPv4 limited broadcast",
            one(a(IpAddr::V4(Ipv4Addr::BROADCAST)), b"x"),
            DestError::InvalidDestination,
        ),
        (
            "IPv6 multicast",
            one(a(IpAddr::V6("ff02::1".parse().unwrap())), b"x"),
            DestError::InvalidDestination,
        ),
        (
            "link-local without a scope",
            one(link_local, b"x"),
            DestError::InvalidDestination,
        ),
        (
            "over MAX_DATAGRAM",
            one(v4_peer, &BIG),
            DestError::MessageTooLarge,
        ),
        (
            "a segment over MAX_DATAGRAM",
            Outgoing {
                segment_size: NonZeroUsize::new(MAX_DATAGRAM + 1),
                ..one(v4_peer, &BATCH)
            },
            DestError::MessageTooLarge,
        ),
        (
            "a batch over MAX_BATCH_BYTES",
            Outgoing {
                segment_size: NonZeroUsize::new(MAX_DATAGRAM),
                ..one(v6_peer, &HUGE)
            },
            DestError::MessageTooLarge,
        ),
    ]
}

/// T32: no refused destination reaches the kernel, so none trips Linux's permanent fallback.
/// `max_gso_segments()` is the observable (64 on Linux, falling to 1 when it trips), checked on
/// both sockets after each refused kind, and `a_tripped_fallback_is_counted` shows it does fall
/// when a bad destination does reach `try_send`. Windows has no fallback mode (512 throughout),
/// so there the test shows that each kind is refused and counted.
#[test]
fn refused_destinations_never_trip_the_fallback() {
    let mut pair = start(&both());
    let gso = [Family::V4, Family::V6].map(|f| pair.max_gso_segments(f).unwrap());
    assert!(
        gso.iter().all(|&g| g > 1),
        "GSO is off before any send: {gso:?}"
    );
    let unchanged = |pair: &SocketPair| {
        [Family::V4, Family::V6].map(|f| pair.max_gso_segments(f).unwrap()) == gso
    };
    let cases = refused_cases(&pair);
    let n = cases.len() as u64;
    for (name, out, want) in cases {
        assert_eq!(pair.send(&out), Err(want), "{name}");
        assert!(unchanged(&pair), "{name} tripped the fallback");
    }
    // A batch over the socket's own GSO limit, in segments under every byte limit.
    let max = gso[0];
    let over = vec![0u8; (max + 1) * 10];
    let peer = addr(Peer::new(false).addr);
    let out = Outgoing {
        segment_size: NonZeroUsize::new(10),
        ..one(peer, &over)
    };
    assert!((max + 1) * 10 <= MAX_BATCH_BYTES);
    assert_eq!(pair.send(&out), Err(DestError::MessageTooLarge));
    assert!(unchanged(&pair));
    let c = pair.dest_counters();
    assert_eq!(c.invalid_destination + c.message_too_large, n + 1);
    assert_eq!(c.fallbacks, 0);
    assert_eq!(c.sent, 0);
    // The sockets still send.
    pair.send(&one(peer, b"still fine")).unwrap();
    assert!(unchanged(&pair));
    // A family with no socket at all.
    let mut v4 = start(&v4_only());
    let v6_peer = Addr::from_socket(SocketAddr::new(V6_LOOP.into(), 9)).unwrap();
    assert_eq!(
        v4.send(&one(v6_peer, b"x")),
        Err(DestError::InvalidDestination)
    );
}

/// The OS's own refusals, reached by handing `transmit` what the driver's checks refuse: each is
/// typed, and neither trips the fallback (neither is `EINVAL`).
#[test]
fn the_os_refusals_are_typed_and_do_not_trip_the_fallback() {
    let pair = start(&v4_only());
    let bound = pair.v4.as_ref().unwrap();
    let gso = bound.state.max_gso_segments();
    let v6 = Addr::from_socket(SocketAddr::new(V6_LOOP.into(), 9)).unwrap();
    let sent = transmit(bound, sock(&v6), b"x", None);
    assert_eq!(sent.result, Err(DestError::InvalidDestination));
    assert!(!sent.fell);
    let peer = addr(Peer::new(false).addr);
    // One byte over IPv4's largest UDP payload.
    let sent = transmit(bound, sock(&peer), &vec![0u8; 65_508], None);
    assert_eq!(sent.result, Err(DestError::MessageTooLarge));
    assert!(!sent.fell);
    assert_eq!(bound.state.max_gso_segments(), gso);
}

#[test]
fn classify_send_maps_each_platform_code() {
    let kind = |k| classify_send(&io::Error::from(k));
    assert_eq!(kind(io::ErrorKind::WouldBlock), DestError::WouldBlock);
    let raw = |c| classify_send(&io::Error::from_raw_os_error(c));
    #[cfg(unix)]
    {
        assert_eq!(raw(11), DestError::WouldBlock);
        assert_eq!(raw(90), DestError::MessageTooLarge);
        assert_eq!(raw(97), DestError::InvalidDestination);
        for c in [101, 113, 111] {
            assert_eq!(raw(c), DestError::Unreachable, "{c}");
        }
        assert_eq!(raw(22), DestError::Other(OsCode(22)));
        assert_eq!(raw(13), DestError::Other(OsCode(13)));
        // A Windows code is nothing special here.
        assert_eq!(raw(10047), DestError::Other(OsCode(10047)));
    }
    #[cfg(windows)]
    {
        assert_eq!(raw(10035), DestError::WouldBlock);
        assert_eq!(raw(10040), DestError::MessageTooLarge);
        for c in [10047, 10014, 10049] {
            assert_eq!(raw(c), DestError::InvalidDestination, "{c}");
        }
        for c in [10051, 10065] {
            assert_eq!(raw(c), DestError::Unreachable, "{c}");
        }
        assert_eq!(raw(10054), DestError::Other(OsCode(10054)));
        assert_eq!(raw(10022), DestError::Other(OsCode(10022)));
        assert_eq!(raw(97), DestError::Other(OsCode(97)));
    }
    assert_eq!(
        classify_send(&io::Error::other("no code")),
        DestError::Unclassified
    );
}

/// Runs the named test again inside `unshare -rn`, after `setup` (shell, as the namespace's root),
/// and asserts it passed and that it was exactly one test, so a stale name cannot pass by
/// matching nothing. Returns true when already inside, so the caller runs its checks.
/// `unshare`, `ip` (with xfrm) or user namespaces missing fail the test loudly.
#[cfg(target_os = "linux")]
pub(crate) fn in_namespace(name: &str, setup: &str) -> bool {
    const INSIDE: &str = "NETCORE_IO_NETNS_INSIDE";
    if std::env::var_os(INSIDE).is_some() {
        return true;
    }
    let exe = std::env::current_exe().unwrap();
    let script = format!("{setup} && exec \"$0\" \"$1\" --exact --nocapture");
    let out = std::process::Command::new("unshare")
        .args(["-rn", "sh", "-c", &script])
        .arg(&exe)
        .arg(name)
        .env(INSIDE, "1")
        .output()
        .expect("unshare");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the namespace run failed: {}\n{stdout}\n{stderr}",
        out.status
    );
    // A name that matches no test exits 0 having run nothing: the run must be exactly one test.
    assert!(
        stdout.contains("test result: ok. 1 passed;"),
        "the namespace run did not run exactly the one test {name}:\n{stdout}\n{stderr}"
    );
    false
}

/// Review P5: a GSO batch that trips the fallback is not lost. In a namespace where the route to
/// the destination is an IPsec (xfrm) transform, the kernel refuses GSO with `EIO` (measured on
/// WSL2 6.18; a veth with TX checksum offload off did not, the kernel segments in software),
/// quinn-udp's retry keeps the segment size and fails again, and GSO falls to 1 for good. The driver returns `GsoDisabled`, retryable, so the
/// pacer offers the head again, now one datagram a batch, and both datagrams go. Before the fix
/// the same send was `Other(5)`, a final refusal, and a pacer caller consumed the whole batch.
/// The destination is a neighbour that does not exist: the send fails or succeeds at the socket,
/// before any neighbour lookup, and no delivery is needed.
#[cfg(target_os = "linux")]
#[test]
fn linux_a_gso_batch_that_trips_the_fallback_is_retried_one_by_one() {
    use crate::pacer::{Pacer, PacerConfig};
    use core::net::SocketAddrV4;
    use netcore_proto::Time;
    if !in_namespace(
        "tests::send::linux_a_gso_batch_that_trips_the_fallback_is_retried_one_by_one",
        "ip link set lo up && ip link add name nca type veth peer name ncb \
         && ip addr add 10.9.0.1/24 dev nca && ip link set nca up && ip link set ncb up \
         && ip xfrm state add src 10.9.0.1 dst 10.9.0.3 proto esp spi 0x100 mode transport \
            aead 'rfc4106(gcm(aes))' 0x0011223344556677889900112233445566778899 128 \
         && ip xfrm policy add src 10.9.0.1 dst 10.9.0.3 proto udp dir out \
            tmpl src 10.9.0.1 dst 10.9.0.3 proto esp mode transport",
    ) {
        return;
    }
    let mut pair = start(&crate::socket::CoreAddrs {
        v4: Some(SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 1), 0)),
        v6: None,
    });
    let gso = pair.max_gso_segments(Family::V4).unwrap();
    assert!(gso > 1);
    let to = Addr::v4([10, 9, 0, 3], 9).unwrap();
    let mut pacer = Pacer::new(
        PacerConfig {
            interval_us: 1,
            capacity: 8,
        },
        &pair,
    )
    .unwrap();
    pacer.push(None, to, &[1u8; 100]).unwrap();
    pacer.push(None, to, &[2u8; 100]).unwrap();
    pacer.commit(Time::from_micros(0)).unwrap();
    let now = Time::from_micros(1);
    let max =
        |pair: &SocketPair| NonZeroUsize::new(pair.max_gso_segments(Family::V4).unwrap()).unwrap();
    {
        let batch = pacer.next_batch(now, max(&pair)).unwrap();
        assert_eq!(batch.count, 2);
        assert_eq!(pair.send(&batch.outgoing()), Err(DestError::GsoDisabled));
        // Not consumed: the batch's ticket goes out of scope unused.
    }
    assert_eq!(pair.max_gso_segments(Family::V4), Some(1));
    let c = pair.dest_counters();
    assert_eq!((c.gso_disabled, c.fallbacks, c.other), (1, 1, 0));
    // The errno quinn-udp returned after its fallback retry is kept, not dropped: EIO.
    assert_eq!(c.last_gso_disabled, Some(OsCode(5)));
    // Not consumed: the head is offered again, one datagram at a time, and both go.
    let mut sent = 0;
    while let Some(b) = pacer.next_batch(now, max(&pair)) {
        assert_eq!(b.count, 1);
        pair.send(&b.outgoing()).unwrap();
        let ticket = b.ticket;
        pacer.consume(ticket).unwrap();
        sent += 1;
    }
    assert_eq!(sent, 2);
    assert_eq!(pair.dest_counters().sent, 2);
}

/// Linux, in a network namespace whose loopback MTU is 1200 and which has no other route:
/// - DF holds: a 1200-byte datagram does not fit (1200 + 28 B of headers) and is refused
///   `MessageTooLarge` (the client's `path_too_small`), not fragmented, and does not trip the
///   fallback;
/// - a destination with no route is `Unreachable`;
/// - a GSO batch whose segment exceeds the device MTU is the same `MessageTooLarge` (the kernel
///   answers `EMSGSIZE`, measured), so it does not trip the fallback either.
///
/// The test re-runs its own binary under `unshare -rn` with the MTU set; inside, the variable
/// below is set and the checks run. `unshare` and `ip` missing, or user namespaces refused, fail
/// the test: the WSL leg has them (the K9 spike ran there).
#[cfg(target_os = "linux")]
#[test]
fn linux_small_mtu_path_refusals_are_typed_and_do_not_trip_the_fallback() {
    if !in_namespace(
        "tests::send::linux_small_mtu_path_refusals_are_typed_and_do_not_trip_the_fallback",
        "ip link set lo mtu 1200 up",
    ) {
        return;
    }
    let mut pair = start(&v4_only());
    let gso = pair.max_gso_segments(Family::V4).unwrap();
    assert!(gso > 1);
    let peer = Peer::new(false);
    // DF: 1172 B is the most that fits a 1200 B MTU under IPv4's 28 B.
    pair.send(&one(addr(peer.addr), &[1u8; 1172])).unwrap();
    assert_eq!(peer.recv().expect("1172 B").0.len(), 1172);
    assert_eq!(
        pair.send(&one(addr(peer.addr), &[1u8; MAX_DATAGRAM])),
        Err(DestError::MessageTooLarge)
    );
    assert!(
        peer.recv().is_none(),
        "the oversized datagram was delivered: DF did not hold"
    );
    let unroutable =
        Addr::from_socket(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 9)).unwrap();
    assert_eq!(
        pair.send(&one(unroutable, b"x")),
        Err(DestError::Unreachable)
    );
    assert_eq!(pair.max_gso_segments(Family::V4), Some(gso));
    assert_eq!(pair.dest_counters().fallbacks, 0);
    // A GSO segment over the device MTU (1180 B + 28 B > 1200) is the same typed refusal, not an
    // EINVAL, so it does not trip the fallback either (measured: this kernel answers EMSGSIZE).
    let batch = [2u8; 2 * 1180];
    let r = pair.send(&Outgoing {
        segment_size: NonZeroUsize::new(1180),
        ..one(addr(peer.addr), &batch)
    });
    assert_eq!(r, Err(DestError::MessageTooLarge));
    assert_eq!(pair.max_gso_segments(Family::V4), Some(gso));
    assert_eq!(pair.dest_counters().fallbacks, 0);
}

/// The fallback is counted when it trips, and the check is what keeps it from tripping: a
/// destination with port 0, which an `Addr` cannot hold, handed past every check to the kernel is
/// an `EINVAL` on Linux, and the fallback trips (`max_gso_segments()` falls to 1) and is counted.
/// Windows sends it nowhere and returns Ok (the spike's measurement); it has no fallback mode, so
/// nothing falls and nothing is counted.
///
/// (A scope-less link-local destination, which the check also refuses, was measured on WSL2 6.18
/// from a `[::1]`-bound socket: the kernel took it. It stays refused: its send needs a scope on a
/// socket bound elsewhere, and the refusal costs nothing.)
#[test]
fn a_tripped_fallback_is_counted() {
    let mut pair = start(&v4_only());
    let gso = pair.max_gso_segments(Family::V4).unwrap();
    let port0 = SocketAddr::new(V4_LOOP.into(), 0);
    let r = pair.send_unchecked(Family::V4, port0, b"x", None);
    if cfg!(target_os = "linux") {
        assert_eq!(r, Err(DestError::Other(OsCode(22))));
        assert_eq!(pair.max_gso_segments(Family::V4), Some(1));
        assert_eq!(pair.dest_counters().fallbacks, 1);
    } else {
        assert_eq!(r, Ok(()));
        assert_eq!(pair.max_gso_segments(Family::V4), Some(gso));
        assert_eq!(pair.dest_counters().fallbacks, 0);
    }
}

/// Measured (M2-WP18 fix round 1, Windows 10 19045 and WSL2 6.18, loopback): a send after an
/// earlier send met a closed port succeeds, with no receive in between, five rounds over. On that
/// Windows build the port-unreachable was reported only on a receive (10054, `connection_reset`),
/// not observed on `WSASendMsg`, so no destination's send was charged with another's reset.
/// Microsoft's documentation still lists WSAECONNRESET for UDP sends; this pins what was seen. Linux reports it nowhere (no
/// `IP_RECVERR`). The reset is still queued on Windows: the receive after the sends counts it.
#[test]
fn a_send_after_a_port_unreachable_is_not_refused() {
    use super::support::{closed_port, poll_until};
    let mut pair = start(&v4_only());
    let peer = Peer::new(false);
    let dead = addr(closed_port(false));
    for round in 0..5 {
        assert_eq!(pair.send(&one(dead, b"anyone?")), Ok(()), "round {round}");
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(
            pair.send(&one(addr(peer.addr), b"live")),
            Ok(()),
            "round {round}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(pair.dest_counters().sent, 10);
    if cfg!(windows) {
        assert!(poll_until(&mut pair, |p| p
            .recv_counters()
            .connection_reset
            > 0));
    }
}
