//! The per-core socket pair (docs/m2/CONTRACTS.md C18; handshake.md §1.1).
//!
//! One IPv4 socket and one IPv6-only socket on the core's port, each bound to exactly its address
//! of the core's address set and never to a wildcard. quinn-udp's `new()` is refused on a bound
//! dual-stack socket on Windows (the K9 spike measured 10022), and two sockets keep IPv4-mapped
//! addresses off the hot path. A floating IP is why the bind is exact: a wildcard-bound socket
//! sends from the primary address, and the client drops the reply as `wrong_source`.
//!
//! A start either opens every socket it was asked for or returns a [`StartError`] with every
//! socket it opened already closed (each is dropped on the error path).

use core::fmt;
use core::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::num::NonZeroUsize;
use std::io;

use netcore_base::ErrorCode;
use netcore_proto::wire::v2::{Addr, AddrSet};
use quinn_udp::{UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};

use crate::recv::RecvCounters;
use crate::send::{DestCounters, OsCode};

/// A driver that refuses to start, with nothing opened (C18; codes `0x4000..=0x40FF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// A configuration that would bind a wildcard, or an address outside a core's set: no address
    /// at all, an unspecified address, an IPv4-mapped or link-local IPv6 address (each is outside
    /// the set's IPv6 family, PROTOCOL v2 H.2), a multicast or limited-broadcast address (no
    /// unicast endpoint), or two families on unequal ports (handshake.md `wildcard_bind`).
    WildcardBind,
    /// quinn-udp reports that the platform may fragment, so DF probe semantics cannot hold (SPEC
    /// §4.4).
    MayFragment,
    /// quinn-udp's `new()` refused the bound socket. `None`: it refused without an OS code (a
    /// Windows stack without `WSARecvMsg`).
    Platform(Option<OsCode>),
    /// The OS refused the bind (the address is not this host's, or the port is taken).
    Bind(Option<OsCode>),
    /// The OS refused to create the socket or to set it IPv6-only before the bind (a host without
    /// IPv6, say). Added by M2-WP18 inside the module's range.
    Socket(Option<OsCode>),
    /// The OS refused to size a socket's receive or send buffer (`SO_RCVBUF`, `SO_SNDBUF`), or to
    /// report its size. Added by M2-WP19 (fix round 1, C) inside the module's range: `Socket` is the
    /// socket's creation and IPv6-only option, not its buffers.
    Buffer(Option<OsCode>),
}

impl ErrorCode for StartError {
    fn code(&self) -> u16 {
        match self {
            Self::WildcardBind => 0x4000,
            Self::MayFragment => 0x4001,
            Self::Platform(_) => 0x4002,
            Self::Bind(_) => 0x4003,
            Self::Socket(_) => 0x4004,
            Self::Buffer(_) => 0x4005,
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WildcardBind => {
                f.write_str("a socket would bind a wildcard or an address outside the core's set")
            }
            Self::MayFragment => f.write_str("the platform may fragment"),
            Self::Platform(_) => f.write_str("the socket layer refused the socket"),
            Self::Bind(_) => f.write_str("the OS refused the bind"),
            Self::Socket(_) => f.write_str("the OS refused to create or configure the socket"),
            Self::Buffer(_) => f.write_str("the OS refused to size or report a socket buffer"),
        }
    }
}

impl core::error::Error for StartError {}

/// The OS code of a start failure, when it has one.
fn code_of(e: &io::Error) -> Option<OsCode> {
    e.raw_os_error().map(OsCode)
}

/// An address family: which socket of the pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// The IPv4 socket.
    V4,
    /// The IPv6-only socket.
    V6,
}

impl Family {
    /// The family of `addr`. A family 7 (link-local) address is IPv6.
    #[must_use]
    pub fn of(addr: &Addr) -> Self {
        match addr.ip() {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// What a core binds: its IPv4 and its IPv6 socket address, at least one. Port 0 on both lets the
/// OS pick the IPv4 port (or the IPv6 one, with no IPv4), which the other socket then binds too;
/// [`SocketPair::addr_set`] reports the set that was bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreAddrs {
    /// The IPv4 socket's address.
    pub v4: Option<SocketAddrV4>,
    /// The IPv6 socket's address. Its flow label is ignored; a scope ID is refused with the
    /// link-local address it belongs to.
    pub v6: Option<SocketAddrV6>,
}

impl CoreAddrs {
    /// Checks the configuration before any socket opens.
    ///
    /// # Errors
    /// [`StartError::WildcardBind`], for every case its documentation lists.
    fn check(&self) -> Result<u16, StartError> {
        // A group address is no unicast endpoint. Measured on WSL2 6.18 (M2-WP18 fix round 2, a
        // fresh namespace): Linux binds 224.0.0.10, 255.255.255.255 and ff0e::10, and a send from
        // each, with no source address given, succeeds from a unicast source routing picks
        // (127.0.0.1, ::1). So the core would advertise the group address and reply from another,
        // which a client drops as `wrong_source`. A subnet-directed broadcast (the last address of
        // a prefix) behaved the same, but cannot be told from the address alone without the
        // host's prefix length, so it is not refused here.
        let outside_v4 = |v4: SocketAddrV4| {
            let ip = v4.ip();
            ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
        };
        if self.v4.is_some_and(outside_v4) {
            return Err(StartError::WildcardBind);
        }
        let outside_v6 = |v6: SocketAddrV6| {
            let ip = v6.ip();
            ip.is_unspecified()
                || ip.to_ipv4_mapped().is_some()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        };
        if self.v6.is_some_and(outside_v6) {
            return Err(StartError::WildcardBind);
        }
        match (&self.v4, &self.v6) {
            (None, None) => Err(StartError::WildcardBind),
            (Some(v4), Some(v6)) if v4.port() != v6.port() => Err(StartError::WildcardBind),
            (Some(v4), _) => Ok(v4.port()),
            (None, Some(v6)) => Ok(v6.port()),
        }
    }
}

/// One bound socket and quinn-udp's state for it.
pub(crate) struct Bound {
    pub(crate) socket: Socket,
    pub(crate) state: UdpSocketState,
    /// The address it is bound to, canonical: every datagram it receives arrived here, and every
    /// datagram it sends leaves from here.
    pub(crate) local: Addr,
}

impl Bound {
    pub(crate) fn sock_ref(&self) -> UdpSockRef<'_> {
        UdpSockRef::from(&self.socket)
    }
}

/// What the start path does besides the real calls; tests set the fields to reach refusals a
/// supported OS never produces. [`SocketPair::start`] passes [`StartHooks::NONE`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StartHooks {
    /// Report `may_fragment` as true for the socket of this family.
    pub(crate) may_fragment: Option<Family>,
    /// Refuse quinn-udp's `new()` for the socket of this family, without an OS code.
    pub(crate) platform: Option<Family>,
}

impl StartHooks {
    pub(crate) const NONE: Self = Self {
        may_fragment: None,
        platform: None,
    };
}

/// A core's sockets (C18): one per configured family, each bound to exactly its address.
pub struct SocketPair {
    pub(crate) v4: Option<Bound>,
    pub(crate) v6: Option<Bound>,
    addr_set: AddrSet,
    pub(crate) recv: RecvCounters,
    pub(crate) dest: DestCounters,
}

impl fmt::Debug for SocketPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketPair")
            .field("addr_set", &self.addr_set)
            .field("recv", &self.recv)
            .field("dest", &self.dest)
            .finish_non_exhaustive()
    }
}

impl SocketPair {
    /// Opens and binds the core's sockets.
    ///
    /// # Errors
    /// A [`StartError`], with every socket this call opened closed again.
    pub fn start(addrs: &CoreAddrs) -> Result<Self, StartError> {
        Self::start_with(addrs, StartHooks::NONE)
    }

    pub(crate) fn start_with(addrs: &CoreAddrs, hooks: StartHooks) -> Result<Self, StartError> {
        let mut port = addrs.check()?;
        let v4 = match &addrs.v4 {
            Some(a) => {
                let bound = open(
                    Family::V4,
                    SocketAddr::V4(SocketAddrV4::new(*a.ip(), port)),
                    hooks,
                )?;
                port = bound.local.port();
                Some(bound)
            }
            None => None,
        };
        let v6 = match &addrs.v6 {
            Some(a) => {
                let bound = open(
                    Family::V6,
                    SocketAddr::V6(SocketAddrV6::new(*a.ip(), port, 0, 0)),
                    hooks,
                )?;
                Some(bound)
            }
            None => None,
        };
        let addr_set = set_of(v4.as_ref(), v6.as_ref())?;
        Ok(Self {
            v4,
            v6,
            addr_set,
            recv: RecvCounters::default(),
            dest: DestCounters::default(),
        })
    }

    /// The address set that was bound: what the core's listener and its tokens name.
    #[must_use]
    pub const fn addr_set(&self) -> AddrSet {
        self.addr_set
    }

    /// The address a family's socket is bound to.
    #[must_use]
    pub fn local(&self, family: Family) -> Option<Addr> {
        self.bound(family).map(|b| b.local)
    }

    /// quinn-udp's GSO segment limit for a family's socket: the observable of Linux's permanent
    /// fallback, which drops it to 1.
    #[must_use]
    pub fn max_gso_segments(&self, family: Family) -> Option<usize> {
        self.bound(family).map(|b| b.state.max_gso_segments())
    }

    /// The receive drops and deliveries so far.
    #[must_use]
    pub const fn recv_counters(&self) -> &RecvCounters {
        &self.recv
    }

    /// The send refusals, per kind, and the sends so far.
    #[must_use]
    pub const fn dest_counters(&self) -> &DestCounters {
        &self.dest
    }

    /// Sizes both sockets' receive buffers (`SO_RCVBUF`) to `bytes`, which the OS may cap or round
    /// (Linux to `rmem_max`, doubled for its bookkeeping): Windows' 64 KiB default drops a datagram
    /// queued behind a 65 KB one (M2-WP18's handoff). [`SocketPair::recv_buffer_bytes`] reads what
    /// took.
    ///
    /// # Errors
    /// [`StartError::Buffer`] with the OS's code; a socket already sized stays so.
    pub fn size_recv_buffers(&self, bytes: NonZeroUsize) -> Result<(), StartError> {
        for b in [self.v4.as_ref(), self.v6.as_ref()].into_iter().flatten() {
            b.socket
                .set_recv_buffer_size(bytes.get())
                .map_err(|e| StartError::Buffer(code_of(&e)))?;
        }
        Ok(())
    }

    /// A family's socket's receive buffer, as the OS reports it.
    ///
    /// # Errors
    /// [`StartError::Buffer`] with the OS's code.
    pub fn recv_buffer_bytes(&self, family: Family) -> Result<Option<usize>, StartError> {
        self.bound(family)
            .map(|b| {
                b.socket
                    .recv_buffer_size()
                    .map_err(|e| StartError::Buffer(code_of(&e)))
            })
            .transpose()
    }

    /// Sizes both sockets' send buffers (`SO_SNDBUF`) to `bytes`, which the OS may cap or round as
    /// it does the receive buffers (SPEC §4.7's driver contract: sized from the per-core client
    /// count, which the caller multiplies in). [`SocketPair::send_buffer_bytes`] reads what took.
    ///
    /// # Errors
    /// [`StartError::Buffer`] with the OS's code; a socket already sized stays so.
    pub fn size_send_buffers(&self, bytes: NonZeroUsize) -> Result<(), StartError> {
        for b in [self.v4.as_ref(), self.v6.as_ref()].into_iter().flatten() {
            b.socket
                .set_send_buffer_size(bytes.get())
                .map_err(|e| StartError::Buffer(code_of(&e)))?;
        }
        Ok(())
    }

    /// A family's socket's send buffer, as the OS reports it.
    ///
    /// # Errors
    /// [`StartError::Buffer`] with the OS's code.
    pub fn send_buffer_bytes(&self, family: Family) -> Result<Option<usize>, StartError> {
        self.bound(family)
            .map(|b| {
                b.socket
                    .send_buffer_size()
                    .map_err(|e| StartError::Buffer(code_of(&e)))
            })
            .transpose()
    }

    pub(crate) const fn bound(&self, family: Family) -> Option<&Bound> {
        match family {
            Family::V4 => self.v4.as_ref(),
            Family::V6 => self.v6.as_ref(),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Sockets this thread's starts have created: a refusal from configuration must create none.
    pub(crate) static OPENED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Opens, configures and binds one socket, then hands it to quinn-udp.
fn open(family: Family, at: SocketAddr, hooks: StartHooks) -> Result<Bound, StartError> {
    #[cfg(test)]
    OPENED.with(|n| n.set(n.get().wrapping_add(1)));
    let domain = match family {
        Family::V4 => Domain::IPV4,
        Family::V6 => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| StartError::Socket(code_of(&e)))?;
    if family == Family::V6 {
        // Before the bind: a bound dual-stack socket is what quinn-udp refuses on Windows, and
        // Linux's default (`bindv6only = 0`) would make one.
        socket
            .set_only_v6(true)
            .map_err(|e| StartError::Socket(code_of(&e)))?;
    }
    socket
        .bind(&at.into())
        .map_err(|e| StartError::Bind(code_of(&e)))?;
    if hooks.platform == Some(family) {
        return Err(StartError::Platform(None));
    }
    let state = platform_state(&socket)?;
    if state.may_fragment() || hooks.may_fragment == Some(family) {
        return Err(StartError::MayFragment);
    }
    let local = socket
        .local_addr()
        .map_err(|e| StartError::Socket(code_of(&e)))?
        .as_socket()
        .ok_or(StartError::Socket(None))?;
    // The bind was to a specified, non-mapped, non-link-local address, so the OS reports one with
    // a canonical form; a port of 0 here would mean the OS bound none.
    let local = Addr::from_socket(local).map_err(|_| StartError::WildcardBind)?;
    Ok(Bound {
        socket,
        state,
        local,
    })
}

/// quinn-udp's state for a bound socket: it sets DF, packet info, ECN reads and GRO, and makes the
/// socket non-blocking.
pub(crate) fn platform_state(socket: &Socket) -> Result<UdpSocketState, StartError> {
    UdpSocketState::new(UdpSockRef::from(socket)).map_err(|e| StartError::Platform(code_of(&e)))
}

/// The address set of the bound sockets.
fn set_of(v4: Option<&Bound>, v6: Option<&Bound>) -> Result<AddrSet, StartError> {
    let ip4 = |b: &Bound| match b.local.ip() {
        IpAddr::V4(ip) => Some(ip.octets()),
        IpAddr::V6(_) => None,
    };
    let ip6 = |b: &Bound| match b.local.ip() {
        IpAddr::V6(ip) => Some(ip.octets()),
        IpAddr::V4(_) => None,
    };
    let port = match (v4, v6) {
        (Some(a), Some(b)) if a.local.port() != b.local.port() => {
            return Err(StartError::WildcardBind);
        }
        (Some(a), _) => a.local.port(),
        (None, Some(b)) => b.local.port(),
        (None, None) => return Err(StartError::WildcardBind),
    };
    AddrSet::new(v4.and_then(ip4), v6.and_then(ip6), port).map_err(|_| StartError::WildcardBind)
}
