//! Test support: pairs on loopback, a raw quinn-udp peer (the only way to send ECT, CE or a GSO
//! batch into the driver from outside it), and bounded polling. Loopback only; nothing leaves the
//! host.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::io::IoSliceMut;
use std::time::{Duration, Instant};

use netcore_proto::conn::v2::RecvMetaV2;
use netcore_proto::wire::v2::Addr;
use quinn_udp::{EcnCodepoint, RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};

use crate::recv::{Ecn, RecvBuffers};
use crate::socket::{CoreAddrs, SocketPair, StartError};

pub(crate) const V4_LOOP: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub(crate) const V6_LOOP: Ipv6Addr = Ipv6Addr::LOCALHOST;

/// How long a test waits for loopback traffic.
pub(crate) const WAIT: Duration = Duration::from_millis(2_000);

pub(crate) fn v4_only() -> CoreAddrs {
    CoreAddrs {
        v4: Some(SocketAddrV4::new(V4_LOOP, 0)),
        v6: None,
    }
}

pub(crate) fn v6_only() -> CoreAddrs {
    CoreAddrs {
        v4: None,
        v6: Some(SocketAddrV6::new(V6_LOOP, 0, 0, 0)),
    }
}

pub(crate) fn both() -> CoreAddrs {
    CoreAddrs {
        v4: Some(SocketAddrV4::new(V4_LOOP, 0)),
        v6: Some(SocketAddrV6::new(V6_LOOP, 0, 0, 0)),
    }
}

/// A started pair; with both families the IPv6 bind takes the port the OS gave IPv4, which another
/// process can hold, so that one case retries.
pub(crate) fn start(addrs: &CoreAddrs) -> SocketPair {
    let mut last = None;
    for _ in 0..20 {
        match SocketPair::start(addrs) {
            Ok(pair) => return pair,
            Err(e @ StartError::Bind(_)) if addrs.v4.is_some() && addrs.v6.is_some() => {
                last = Some(e);
            }
            Err(e) => panic!("start: {e:?}"),
        }
    }
    panic!("start: no free port pair in 20 tries: {last:?}");
}

pub(crate) fn addr(a: SocketAddr) -> Addr {
    Addr::from_socket(a).unwrap()
}

pub(crate) fn sock(a: &Addr) -> SocketAddr {
    crate::send::socket_addr(a)
}

/// A raw quinn-udp socket outside the driver.
pub(crate) struct Peer {
    pub(crate) socket: Socket,
    pub(crate) state: UdpSocketState,
    pub(crate) addr: SocketAddr,
}

impl Peer {
    pub(crate) fn new(v6: bool) -> Self {
        let (domain, at): (Domain, SocketAddr) = if v6 {
            (Domain::IPV6, SocketAddr::new(V6_LOOP.into(), 0))
        } else {
            (Domain::IPV4, SocketAddr::new(V4_LOOP.into(), 0))
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        if v6 {
            socket.set_only_v6(true).unwrap();
        }
        socket.bind(&at.into()).unwrap();
        let state = UdpSocketState::new(UdpSockRef::from(&socket)).unwrap();
        let addr = socket.local_addr().unwrap().as_socket().unwrap();
        Self {
            socket,
            state,
            addr,
        }
    }

    pub(crate) fn for_addr(a: &Addr) -> Self {
        Self::new(matches!(a.ip(), core::net::IpAddr::V6(_)))
    }

    pub(crate) fn send(
        &self,
        to: SocketAddr,
        bytes: &[u8],
        ecn: Option<EcnCodepoint>,
        segment: Option<usize>,
    ) -> std::io::Result<()> {
        let t = Transmit {
            destination: to,
            ecn,
            contents: bytes,
            segment_size: segment,
            src_ip: None,
        };
        self.state.try_send(UdpSockRef::from(&self.socket), &t)
    }

    /// The next datagram's bytes and quinn-udp metadata, or `None` by the deadline.
    pub(crate) fn recv(&self) -> Option<(Vec<u8>, RecvMeta)> {
        let end = Instant::now() + WAIT;
        let mut buf = vec![0u8; 65_536];
        loop {
            let mut meta = [RecvMeta::default()];
            let mut bufs = [IoSliceMut::new(&mut buf)];
            match self
                .state
                .recv(UdpSockRef::from(&self.socket), &mut bufs, &mut meta)
            {
                Ok(_) => return Some((buf[..meta[0].len].to_vec(), meta[0])),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() > end {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("peer recv: {e:?}"),
            }
        }
    }
}

/// Polls `pair` until `want` datagrams arrive or the deadline passes, then polls a little longer
/// to catch any extra one.
pub(crate) fn collect(pair: &mut SocketPair, want: usize) -> Vec<(Vec<u8>, RecvMetaV2, Ecn)> {
    let mut bufs = RecvBuffers::new();
    let mut got = Vec::new();
    let end = Instant::now() + WAIT;
    let mut settle = None;
    loop {
        let poll = pair.poll_recv(&mut bufs, &mut |r| {
            got.push((r.bytes.to_vec(), r.meta, r.ecn))
        });
        if poll.again {
            continue;
        }
        let now = Instant::now();
        if got.len() >= want && settle.is_none() {
            settle = Some(now + Duration::from_millis(50));
        }
        if settle.is_some_and(|s| now > s) || now > end {
            return got;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Polls until the pair's counters satisfy `done` or the deadline passes.
pub(crate) fn poll_until(pair: &mut SocketPair, done: impl Fn(&SocketPair) -> bool) -> bool {
    let mut bufs = RecvBuffers::new();
    let end = Instant::now() + WAIT;
    loop {
        pair.poll_recv(&mut bufs, &mut |_| {});
        if done(pair) {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A loopback port nobody is listening on: bound, read, closed.
pub(crate) fn closed_port(v6: bool) -> SocketAddr {
    let s = if v6 {
        std::net::UdpSocket::bind((V6_LOOP, 0)).unwrap()
    } else {
        std::net::UdpSocket::bind((V4_LOOP, 0)).unwrap()
    };
    s.local_addr().unwrap()
}
