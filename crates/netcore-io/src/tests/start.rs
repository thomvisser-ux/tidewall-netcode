//! Start refusals (C18): each typed, and a refused start leaves nothing open. Which refusals
//! each OS can produce:
//! - `WildcardBind`: both, from configuration, before any socket opens.
//! - `Bind`: both (a taken port, an address the host lacks).
//! - `Platform`: Windows, on a bound dual-stack socket (the spike's 10022), which the start path
//!   never makes, so that test hands one to the start path's own call. Linux accepts dual-stack
//!   sockets (the spike measured `new()` succeed), so on Linux it is reached through the start
//!   path's hook only.
//! - `MayFragment`: neither. quinn-udp hard-codes `false` on Windows, and Linux reports `true`
//!   only when the DF options are unsupported (ENOPROTOOPT), which no kernel here is. It is
//!   reached through the hook, on the real start path, on both.
//! - `Socket`: neither: it needs a host without IPv6 or a socket table that is full. No test.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use super::support::{V4_LOOP, V6_LOOP, both, start, v4_only, v6_only};
use crate::send::OsCode;
use crate::socket::{CoreAddrs, Family, OPENED, SocketPair, StartError, StartHooks};

/// `EADDRINUSE`.
#[cfg(unix)]
const ADDR_IN_USE: i32 = 98;
#[cfg(windows)]
const ADDR_IN_USE: i32 = 10048;
/// `EADDRNOTAVAIL`.
#[cfg(unix)]
const ADDR_NOT_AVAILABLE: i32 = 99;
#[cfg(windows)]
const ADDR_NOT_AVAILABLE: i32 = 10049;

/// Whether `at` can be bound now: the start that refused left nothing holding it.
fn free(at: SocketAddr) -> bool {
    std::net::UdpSocket::bind(at).is_ok()
}

#[test]
fn starts_each_family_bound_to_exactly_its_address() {
    for addrs in [v4_only(), v6_only(), both()] {
        let pair = start(&addrs);
        let set = pair.addr_set();
        assert_ne!(set.port(), 0);
        assert_eq!(set.v4(), addrs.v4.map(|a| a.ip().octets()));
        assert_eq!(set.v6(), addrs.v6.map(|a| a.ip().octets()));
        if let Some(local) = pair.local(Family::V4) {
            assert_eq!(local.ip(), IpAddr::V4(V4_LOOP));
            assert_eq!(local.port(), set.port());
        }
        if let Some(local) = pair.local(Family::V6) {
            assert_eq!(local.ip(), IpAddr::V6(V6_LOOP));
            assert_eq!(local.port(), set.port());
        }
        for family in [Family::V4, Family::V6] {
            let gso = pair.max_gso_segments(family);
            assert_eq!(gso.is_some(), pair.local(family).is_some());
        }
    }
}

#[test]
fn refuses_a_wildcard_or_an_address_outside_a_core_set() {
    let v4 = |ip: Ipv4Addr, port| Some(SocketAddrV4::new(ip, port));
    let v6 = |ip: Ipv6Addr, port, scope| Some(SocketAddrV6::new(ip, port, 0, scope));
    let mapped = Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    let cases = [
        ("no address", CoreAddrs { v4: None, v6: None }),
        (
            "IPv4 wildcard",
            CoreAddrs {
                v4: v4(Ipv4Addr::UNSPECIFIED, 0),
                v6: None,
            },
        ),
        (
            "IPv6 wildcard",
            CoreAddrs {
                v4: None,
                v6: v6(Ipv6Addr::UNSPECIFIED, 0, 0),
            },
        ),
        (
            "IPv4 wildcard beside a good IPv6",
            CoreAddrs {
                v4: v4(Ipv4Addr::UNSPECIFIED, 0),
                v6: v6(V6_LOOP, 0, 0),
            },
        ),
        (
            "IPv4-mapped in the IPv6 slot",
            CoreAddrs {
                v4: None,
                v6: v6(mapped, 0, 0),
            },
        ),
        (
            "link-local IPv6",
            CoreAddrs {
                v4: None,
                v6: v6(link_local, 0, 1),
            },
        ),
        (
            "unequal ports",
            CoreAddrs {
                v4: v4(V4_LOOP, 40_001),
                v6: v6(V6_LOOP, 40_002, 0),
            },
        ),
        (
            "IPv4 multicast",
            CoreAddrs {
                v4: v4(Ipv4Addr::new(224, 0, 0, 10), 0),
                v6: None,
            },
        ),
        (
            "IPv4 limited broadcast",
            CoreAddrs {
                v4: v4(Ipv4Addr::BROADCAST, 0),
                v6: None,
            },
        ),
        (
            "IPv6 multicast",
            CoreAddrs {
                v4: None,
                v6: v6("ff0e::10".parse().unwrap(), 0, 0),
            },
        ),
        (
            "IPv6 multicast beside a good IPv4",
            CoreAddrs {
                v4: v4(V4_LOOP, 0),
                v6: v6("ff02::1".parse().unwrap(), 0, 0),
            },
        ),
    ];
    for (name, addrs) in cases {
        let before = OPENED.with(core::cell::Cell::get);
        assert_eq!(
            SocketPair::start(&addrs).err(),
            Some(StartError::WildcardBind),
            "{name}"
        );
        // Refused from the configuration: no socket was created, so nothing was ever bound.
        assert_eq!(
            OPENED.with(core::cell::Cell::get),
            before,
            "{name}: opened a socket"
        );
    }
}

#[test]
fn refuses_a_taken_port_with_bind_and_closes_the_socket_it_opened() {
    // The IPv6 port is held; the IPv4 one is free, so the start binds IPv4 first and then fails.
    let holder = std::net::UdpSocket::bind((V6_LOOP, 0)).unwrap();
    let port = holder.local_addr().unwrap().port();
    let v4_at = SocketAddr::new(V4_LOOP.into(), port);
    assert!(
        free(v4_at),
        "the IPv4 side of port {port} is taken; rerun the test"
    );
    let addrs = CoreAddrs {
        v4: Some(SocketAddrV4::new(V4_LOOP, port)),
        v6: Some(SocketAddrV6::new(V6_LOOP, port, 0, 0)),
    };
    assert_eq!(
        SocketPair::start(&addrs).err(),
        Some(StartError::Bind(Some(OsCode(ADDR_IN_USE))))
    );
    assert!(free(v4_at), "the refused start left its IPv4 socket bound");
}

#[test]
fn refuses_an_address_this_host_lacks_with_bind() {
    // TEST-NET-1 (RFC 5737): no host holds it.
    let addrs = CoreAddrs {
        v4: Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0)),
        v6: None,
    };
    assert_eq!(
        SocketPair::start(&addrs).err(),
        Some(StartError::Bind(Some(OsCode(ADDR_NOT_AVAILABLE))))
    );
}

/// The refusals no OS here produces, on the real start path, each after the IPv4 socket is bound:
/// the start returns the typed refusal and leaves nothing bound.
#[test]
fn refuses_may_fragment_and_platform_on_the_start_path_and_closes_everything() {
    let hooked = [
        (
            StartHooks {
                may_fragment: Some(Family::V6),
                platform: None,
            },
            StartError::MayFragment,
        ),
        (
            StartHooks {
                may_fragment: Some(Family::V4),
                platform: None,
            },
            StartError::MayFragment,
        ),
        (
            StartHooks {
                may_fragment: None,
                platform: Some(Family::V6),
            },
            StartError::Platform(None),
        ),
    ];
    for (hooks, want) in hooked {
        let probe = std::net::UdpSocket::bind((V4_LOOP, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addrs = CoreAddrs {
            v4: Some(SocketAddrV4::new(V4_LOOP, port)),
            v6: Some(SocketAddrV6::new(V6_LOOP, port, 0, 0)),
        };
        match SocketPair::start_with(&addrs, hooks) {
            Err(e) => assert_eq!(e, want, "{hooks:?}"),
            Ok(_) => panic!("{hooks:?}: started"),
        }
        assert!(free(SocketAddr::new(V4_LOOP.into(), port)), "{hooks:?}");
        assert!(free(SocketAddr::new(V6_LOOP.into(), port)), "{hooks:?}");
    }
}

/// Windows: quinn-udp's `new()` refuses a bound dual-stack socket with 10022 (the spike's
/// measurement), and the start path's call types it. The start path itself never makes one.
#[cfg(windows)]
#[test]
fn windows_platform_refusal_of_a_dual_stack_socket_is_typed() {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    s.set_only_v6(false).unwrap();
    s.bind(&SocketAddr::new(V6_LOOP.into(), 0).into()).unwrap();
    assert_eq!(
        crate::socket::platform_state(&s).err(),
        Some(StartError::Platform(Some(OsCode(10022))))
    );
}

/// Linux accepts the same socket, so `Platform` has no real case there (the hook test covers the
/// start path); this pins that, so a kernel that starts refusing it is noticed.
#[cfg(target_os = "linux")]
#[test]
fn linux_accepts_a_dual_stack_socket_so_platform_is_hook_only() {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    s.set_only_v6(false).unwrap();
    s.bind(&SocketAddr::new(V6_LOOP.into(), 0).into()).unwrap();
    assert!(crate::socket::platform_state(&s).is_ok());
}
