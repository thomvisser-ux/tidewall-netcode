//! The receive path (docs/m2/CONTRACTS.md C18; handshake.md §1.1).
//!
//! Every receive is checked before the core sees it, and a datagram that fails a check is
//! dropped and counted under an enumerated [`RecvDrop`], never returned as an error:
//! - a source with port 0 or an unspecified address is `source_invalid`, so a reply never goes to
//!   it; so is a multicast or limited-broadcast source, which a reply would reflect to a group
//!   (M2-WP18's addition, the same rule's reason);
//! - a segment over `MAX_DATAGRAM` is `oversize`. Linux truncates a datagram into a short buffer
//!   silently and Windows fails it with 10040, so the buffers are [`RECV_BUFFER_LEN`] bytes, above
//!   every UDP payload, and a datagram that fits a buffer but not the protocol is still refused;
//! - Windows' `ConnectionReset` (an earlier send met a closed port) is `connection_reset`,
//!   counted and ignored, never attributed to a peer: it carries no source;
//! - any other receive failure is `recv_error`, with its OS code kept, and ends that socket's
//!   turn of the poll.
//!
//! A GRO batch is split at its stride, and every segment is its own receive: two identical
//! datagrams are two receives, never one. Each receive yields a [`Received`]: its `RecvMetaV2`
//! (C7v2), with the canonical source, the receiving socket's address and the ECN codepoint read
//! from the packet, and [`Ecn`], which says when that codepoint could not be read (a coalesced
//! receive on Linux, where quinn-udp's control buffer cuts it): then it is counted nowhere, never
//! as Not-ECT.

use core::net::IpAddr;

use netcore_proto::conn::v2::RecvMetaV2;
use netcore_proto::reliable::v2::EcnCodepoint;
use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::Addr;
use quinn_udp::{BATCH_SIZE, RecvMeta};
use std::io::IoSliceMut;

use crate::os::{self, RecvFailure};
use crate::send::OsCode;
use crate::socket::{Bound, SocketPair};

/// The length of each receive buffer: 64 KiB, above IPv4's largest UDP payload (65,507 B) and
/// IPv6's (65,527 B), and above a GRO batch (the kernel caps one at 65,535 B).
pub const RECV_BUFFER_LEN: usize = 65_536;

// quinn-udp indexes the first buffer and the first metadata slot unconditionally on Windows, and
// the metadata by the buffer count on Linux. One buffer, at least, is what makes both total.
const _: () = assert!(BATCH_SIZE >= 1);

/// Why a received datagram was dropped (C18). Never an error: each is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecvDrop {
    /// `source_invalid`: a source with port 0, an unspecified address, or a multicast or
    /// limited-broadcast address.
    SourceInvalid,
    /// `oversize`: a segment over `MAX_DATAGRAM`, or one the OS reported larger than the buffer.
    Oversize,
    /// `connection_reset`: Windows' report of an earlier send to a closed port.
    ConnectionReset,
    /// `recv_error`: any other receive failure. Added by M2-WP18.
    RecvError,
}

/// Receive drops and deliveries, each modulo 2⁶⁴.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecvCounters {
    /// Datagrams handed to the caller.
    pub delivered: u64,
    /// [`RecvDrop::SourceInvalid`], per datagram (a GRO batch counts its segments).
    pub source_invalid: u64,
    /// [`RecvDrop::Oversize`], per segment.
    pub oversize: u64,
    /// [`RecvDrop::ConnectionReset`].
    pub connection_reset: u64,
    /// [`RecvDrop::RecvError`].
    pub recv_error: u64,
    /// The last [`RecvDrop::RecvError`]'s OS code.
    pub last_recv_error: Option<OsCode>,
    /// Receives that held more than one segment (GRO).
    pub coalesced: u64,
    /// Datagrams delivered with [`Ecn::Unknown`].
    pub ecn_unknown: u64,
}

impl RecvCounters {
    /// The count of one reason.
    #[must_use]
    pub const fn get(&self, reason: RecvDrop) -> u64 {
        match reason {
            RecvDrop::SourceInvalid => self.source_invalid,
            RecvDrop::Oversize => self.oversize,
            RecvDrop::ConnectionReset => self.connection_reset,
            RecvDrop::RecvError => self.recv_error,
        }
    }

    fn add(&mut self, reason: RecvDrop, n: u64) {
        let c = match reason {
            RecvDrop::SourceInvalid => &mut self.source_invalid,
            RecvDrop::Oversize => &mut self.oversize,
            RecvDrop::ConnectionReset => &mut self.connection_reset,
            RecvDrop::RecvError => &mut self.recv_error,
        };
        *c = c.wrapping_add(n);
    }
}

/// A poll's receive buffers: exactly `quinn_udp::BATCH_SIZE` buffers of [`RECV_BUFFER_LEN`]
/// bytes, and as many metadata slots. Arrays, so no slice quinn-udp indexes can be empty or short.
pub struct RecvBuffers {
    bufs: [Box<[u8; RECV_BUFFER_LEN]>; BATCH_SIZE],
    meta: [RecvMeta; BATCH_SIZE],
}

impl core::fmt::Debug for RecvBuffers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecvBuffers")
            .field("buffers", &BATCH_SIZE)
            .field("len", &RECV_BUFFER_LEN)
            .finish()
    }
}

impl Default for RecvBuffers {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvBuffers {
    /// Allocates the buffers, once: `BATCH_SIZE` × 64 KiB (2 MiB on Linux, 64 KiB on Windows).
    #[must_use]
    pub fn new() -> Self {
        Self {
            bufs: core::array::from_fn(|_| Box::new([0u8; RECV_BUFFER_LEN])),
            meta: [RecvMeta::default(); BATCH_SIZE],
        }
    }
}

/// What a source check says (handshake.md §1.1): the canonical source, or the drop.
pub(crate) fn source_of(meta: &RecvMeta) -> Result<Addr, RecvDrop> {
    // `from_socket` refuses port 0 and the unspecified address, and nothing else.
    let addr = Addr::from_socket(meta.addr).map_err(|_| RecvDrop::SourceInvalid)?;
    let reflects = match addr.ip() {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_multicast(),
    };
    if reflects {
        return Err(RecvDrop::SourceInvalid);
    }
    Ok(addr)
}

/// What the driver knows of a receive's ECN codepoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ecn {
    /// Read from the packet.
    Read(EcnCodepoint),
    /// Not readable: a GRO-coalesced receive whose codepoint quinn-udp reported absent. quinn-udp
    /// 0.6.3 receives into a 96-byte control buffer; a coalesced Linux receive's control messages
    /// (timestamp, `UDP_GRO`, packet info, then TOS or traffic class) need 112 B (IPv4) or 120 B
    /// (IPv6), and the kernel cuts the last, the codepoint (measured on WSL2 6.18: ECT(0) and CE
    /// bursts both read back absent). Absent there does not mean Not-ECT.
    Unknown,
}

/// The ECN codepoint of a receive of `segments` segments.
pub(crate) const fn ecn_of(meta: &RecvMeta, segments: u64) -> Ecn {
    match meta.ecn {
        None if segments > 1 => Ecn::Unknown,
        None => Ecn::Read(EcnCodepoint::NotEct),
        Some(quinn_udp::EcnCodepoint::Ect0) => Ecn::Read(EcnCodepoint::Ect0),
        Some(quinn_udp::EcnCodepoint::Ect1) => Ecn::Read(EcnCodepoint::Ect1),
        Some(quinn_udp::EcnCodepoint::Ce) => Ecn::Read(EcnCodepoint::Ce),
    }
}

/// One received datagram, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received<'a> {
    /// Its bytes: one segment, at most `MAX_DATAGRAM`.
    pub bytes: &'a [u8],
    /// Its metadata for the connection layer (C7v2). When [`Received::ecn`] is
    /// [`Ecn::Unknown`], `meta.ecn` is Not-ECT, which the connection layer counts nowhere
    /// (`note_ecn` counts ECT(0), ECT(1) and CE only): the datagram is uncounted, not counted
    /// as anything.
    pub meta: RecvMetaV2,
    /// What the driver knows of its ECN codepoint.
    pub ecn: Ecn,
}

/// Splits one receive into its segments, checks each, and hands each that passes to `sink`.
/// Returns how many were delivered. Pure: the GRO and drop tests drive it with synthetic metadata
/// on either OS.
pub(crate) fn deliver(
    buf: &[u8],
    meta: &RecvMeta,
    local: Addr,
    counters: &mut RecvCounters,
    sink: &mut dyn FnMut(Received<'_>),
) -> u64 {
    // A length past the buffer would be quinn-udp reporting a datagram it truncated; its bytes
    // are not all here, and it is over every protocol size.
    let Some(data) = buf.get(..meta.len) else {
        counters.add(RecvDrop::Oversize, 1);
        return 0;
    };
    // A zero stride is a zero-length datagram (`stride` is `len` without GRO); split nothing.
    let stride = match meta.stride {
        0 => data.len().max(1),
        s => s,
    };
    let segments = data.chunks(stride);
    let count = match data.len() {
        0 => 1,
        n => n.div_ceil(stride),
    };
    // A count of segments in at most 64 KiB; every supported target's usize fits a u64.
    let count = count as u64;
    if count > 1 {
        counters.coalesced = counters.coalesced.wrapping_add(1);
    }
    let from = match source_of(meta) {
        Ok(from) => from,
        Err(reason) => {
            counters.add(reason, count);
            return 0;
        }
    };
    let ecn = ecn_of(meta, count);
    let codepoint = match ecn {
        Ecn::Read(codepoint) => codepoint,
        // Counted nowhere by the connection layer; see `Received::meta`.
        Ecn::Unknown => EcnCodepoint::NotEct,
    };
    let out = RecvMetaV2::new(from).with_local(local).with_ecn(codepoint);
    let mut delivered = 0u64;
    let mut hand = |bytes: &[u8]| {
        sink(Received {
            bytes,
            meta: out,
            ecn,
        });
        delivered = delivered.wrapping_add(1);
    };
    if data.is_empty() {
        hand(data);
    }
    for segment in segments {
        if segment.len() > MAX_DATAGRAM {
            counters.add(RecvDrop::Oversize, 1);
            continue;
        }
        hand(segment);
    }
    counters.delivered = counters.delivered.wrapping_add(delivered);
    if ecn == Ecn::Unknown {
        counters.ecn_unknown = counters.ecn_unknown.wrapping_add(delivered);
    }
    delivered
}

/// What one [`SocketPair::poll_recv`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecvPoll {
    /// Datagrams handed to the sink.
    pub delivered: u64,
    /// Whether any socket received something, a datagram or a counted drop other than
    /// `recv_error`, so more may be queued: poll again. `false` when every socket would block or
    /// failed (`recv_error` ends a socket's turn, so a socket that keeps failing cannot spin the
    /// caller).
    pub again: bool,
}

impl SocketPair {
    /// Polls each socket once (IPv4 first), with one receive call each, and hands every datagram
    /// that passes the checks to `sink`, with its metadata.
    pub fn poll_recv(
        &mut self,
        bufs: &mut RecvBuffers,
        sink: &mut dyn FnMut(Received<'_>),
    ) -> RecvPoll {
        let mut poll = RecvPoll::default();
        for bound in [self.v4.as_ref(), self.v6.as_ref()].into_iter().flatten() {
            let (delivered, again) = recv_once(bound, bufs, &mut self.recv, sink);
            poll.delivered = poll.delivered.wrapping_add(delivered);
            poll.again |= again;
        }
        poll
    }
}

/// One receive call on one socket: what it delivered, and whether it received anything.
fn recv_once(
    bound: &Bound,
    bufs: &mut RecvBuffers,
    counters: &mut RecvCounters,
    sink: &mut dyn FnMut(Received<'_>),
) -> (u64, bool) {
    let RecvBuffers { bufs, meta } = bufs;
    let received = {
        let mut slices = bufs.each_mut().map(|b| IoSliceMut::new(b.as_mut_slice()));
        bound.state.recv(bound.sock_ref(), &mut slices, meta)
    };
    let n = match received {
        Ok(n) => n,
        Err(e) => return (0, on_failure(counters, os::classify_recv(&e))),
    };
    let mut delivered = 0u64;
    for (buf, m) in bufs.iter().zip(meta.iter()).take(n) {
        let d = deliver(buf.as_slice(), m, bound.local, counters, sink);
        delivered = delivered.wrapping_add(d);
    }
    (delivered, n > 0)
}

/// Counts a failed receive. Returns whether the socket may hold more: true after a drop that is
/// counted and ignored, false when it would block or failed (`recv_error` ends its turn).
pub(crate) fn on_failure(counters: &mut RecvCounters, failure: RecvFailure) -> bool {
    match failure {
        RecvFailure::WouldBlock => false,
        RecvFailure::ConnectionReset => {
            counters.add(RecvDrop::ConnectionReset, 1);
            true
        }
        RecvFailure::MessageSize => {
            counters.add(RecvDrop::Oversize, 1);
            true
        }
        RecvFailure::Other(code) => {
            counters.last_recv_error = code;
            counters.add(RecvDrop::RecvError, 1);
            false
        }
    }
}
