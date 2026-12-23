//! The send path (docs/m2/CONTRACTS.md C18; handshake.md §1.1, T32).
//!
//! Every destination is checked before `try_send`, because a peer chooses it: a server replies to
//! a datagram's source. On Linux one `EINVAL` or `EIO` from `sendmsg` puts the socket into
//! quinn-udp's fallback mode for good (IPv4 ECN and GSO off; the K9 spike measured it after a
//! send to port 0), so nothing a peer can choose may reach the kernel as an `EINVAL`:
//! - port 0 and the unspecified address cannot be written: the destination is an [`Addr`]
//!   (PROTOCOL v2 H.2), whose constructors refuse both;
//! - a family that does not match the socket, a multicast or limited-broadcast address, and a
//!   link-local address without a scope ID are refused here, [`DestError::InvalidDestination`];
//! - no source address is ever passed to quinn-udp: each socket is bound to exactly its address,
//!   so the source is the socket's own and cannot be one the host lacks;
//! - a GSO batch stays within `max_gso_segments()` and [`MAX_BATCH_BYTES`], and its segment
//!   within `MAX_DATAGRAM`.
//!
//! Every datagram is sent Not-ECT until M6 (SPEC §4.8): [`Outgoing`] has no codepoint field, so
//! no caller can send ECT or CE. The deprecated `send()`, which swallows every error but
//! `WouldBlock`, is never called. A refusal is never fatal to the socket; only `WouldBlock`, and
//! `GsoDisabled` (the same datagrams, one at a time), are worth retrying, at the next poll.

use core::fmt;
use core::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::num::NonZeroUsize;

use netcore_base::ErrorCode;
use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::Addr;

use crate::os;
use crate::socket::{Bound, Family, SocketPair};

/// An OS error code, as the platform reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OsCode(pub i32);

/// A send refused for one destination, never fatal to the socket (C18; codes `0x4100..=0x41FF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestError {
    /// The socket cannot take it now; retried at the next poll.
    WouldBlock,
    /// A datagram larger than the driver can send: over `MAX_DATAGRAM`, a batch over the
    /// socket's GSO limit or [`MAX_BATCH_BYTES`], or one the OS refused as too large for the
    /// path (Linux's `EMSGSIZE` under DF, Windows' 10040). A client that meets it with its padded
    /// ConnectRequest ends the attempt `path_too_small` (C7v2).
    MessageTooLarge,
    /// A family the socket does not match, a multicast or limited-broadcast address, or a
    /// link-local address without a scope ID (port 0 and the unspecified address cannot be
    /// written, [`Addr`]); also the OS's own family refusals.
    InvalidDestination,
    /// The OS reports the destination unreachable.
    Unreachable,
    /// Any other OS error.
    Other(OsCode),
    /// quinn-udp refused without an OS code. Added by M2-WP18: no supported platform's send path
    /// produces one, but the classification stays total.
    Unclassified,
    /// The source names no socket of this pair. Added by M2-WP18: a reply leaves from the socket
    /// that received the request, so a source this pair does not hold is refused, never sent from
    /// another socket.
    UnknownSource,
    /// A GSO batch failed with an error that turned GSO off for the socket's life
    /// (`max_gso_segments()` is now 1; quinn-udp trips this on any `EIO` or `EINVAL`). The likely
    /// cause is a route or device without the segmentation offload (an IPsec transform answers
    /// `EIO`, measured), but the error may also be the destination's. Nothing was sent: send the
    /// same datagrams again, one at a time; a destination fault then comes back as its own
    /// refusal on that retry (`Other`, say), which is final. The code kept in
    /// [`DestCounters::last_gso_disabled`] is the error quinn-udp returned after its one fallback
    /// retry, which may differ from the error that tripped the fallback. Retried like `WouldBlock`. Added by M2-WP18
    /// (review P5).
    GsoDisabled,
}

impl ErrorCode for DestError {
    fn code(&self) -> u16 {
        match self {
            Self::WouldBlock => 0x4100,
            Self::MessageTooLarge => 0x4101,
            Self::InvalidDestination => 0x4102,
            Self::Unreachable => 0x4103,
            Self::Other(_) => 0x4104,
            Self::Unclassified => 0x4105,
            Self::UnknownSource => 0x4106,
            Self::GsoDisabled => 0x4107,
        }
    }
}

impl fmt::Display for DestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WouldBlock => f.write_str("the socket would block"),
            Self::MessageTooLarge => f.write_str("datagram too large for this path"),
            Self::InvalidDestination => f.write_str("invalid destination"),
            Self::Unreachable => f.write_str("destination unreachable"),
            Self::Other(_) => f.write_str("other OS send error"),
            Self::Unclassified => f.write_str("send refused without an OS code"),
            Self::UnknownSource => f.write_str("no socket of this pair has that source address"),
            Self::GsoDisabled => {
                f.write_str("the batch turned GSO off; send it one datagram at a time")
            }
        }
    }
}

impl std::error::Error for DestError {}

/// The largest GSO batch, in bytes: under IPv4's largest UDP payload (65,507 B) and IPv6's
/// (65,535 B less 48 B of headers), so the kernel never sees a batch it must refuse.
pub const MAX_BATCH_BYTES: usize = 60_000;

/// One datagram, or one GSO batch of datagrams to one destination, to send.
///
/// No field names an ECN codepoint: every send is Not-ECT (SPEC §4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outgoing<'a> {
    /// The local address to send from: a reply names the address its request arrived on
    /// (`RecvMetaV2::local`), so it leaves from that socket. `None` takes the socket of the
    /// destination's family.
    pub source: Option<Addr>,
    /// Where to.
    pub destination: Addr,
    /// The bytes: one datagram, or, with a segment size, consecutive datagrams of that size
    /// (the last may be shorter).
    pub contents: &'a [u8],
    /// `None` for one datagram; the segment size of a GSO batch otherwise.
    pub segment_size: Option<NonZeroUsize>,
}

/// Send refusals per kind, and sends, each modulo 2⁶⁴ (C18: "each counted per kind").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DestCounters {
    /// Datagrams sent (a batch counts its segments).
    pub sent: u64,
    /// [`DestError::WouldBlock`].
    pub would_block: u64,
    /// [`DestError::MessageTooLarge`].
    pub message_too_large: u64,
    /// [`DestError::InvalidDestination`].
    pub invalid_destination: u64,
    /// [`DestError::Unreachable`].
    pub unreachable: u64,
    /// [`DestError::Other`].
    pub other: u64,
    /// [`DestError::Unclassified`].
    pub unclassified: u64,
    /// [`DestError::UnknownSource`].
    pub unknown_source: u64,
    /// [`DestError::GsoDisabled`].
    pub gso_disabled: u64,
    /// The OS code quinn-udp returned, after its fallback retry, for the last
    /// [`DestError::GsoDisabled`], which that variant does not carry.
    pub last_gso_disabled: Option<OsCode>,
    /// The last [`DestError::Other`] code.
    pub last_other: Option<OsCode>,
    /// Sends after which quinn-udp's `max_gso_segments()` fell: Linux's permanent fallback
    /// tripped (GSO and IPv4 ECN off for the socket's life). The checks above keep a peer from
    /// tripping it; a route without GSO support (an IPsec transform, a device without the
    /// offload) still can, with `EIO`. The count sees a fallback only while GSO is on: on a socket
    /// that starts without GSO (`max_gso_segments()` is 1: an old kernel, or `UDP_SEGMENT`
    /// refused) the fallback's other half, IPv4 ECN marks off, trips unseen. In M2 that changes no
    /// byte on the wire, since every send is Not-ECT; M6's ECN sending must reckon with it.
    pub fallbacks: u64,
}

impl DestCounters {
    fn count(&mut self, e: DestError) {
        let c = match e {
            DestError::WouldBlock => &mut self.would_block,
            DestError::MessageTooLarge => &mut self.message_too_large,
            DestError::InvalidDestination => &mut self.invalid_destination,
            DestError::Unreachable => &mut self.unreachable,
            DestError::Other(code) => {
                self.last_other = Some(code);
                &mut self.other
            }
            DestError::Unclassified => &mut self.unclassified,
            DestError::UnknownSource => &mut self.unknown_source,
            DestError::GsoDisabled => &mut self.gso_disabled,
        };
        *c = c.wrapping_add(1);
    }
}

/// Whether a peer-chosen destination is one no socket may send to (T32). Port 0 and the
/// unspecified address are already unrepresentable in an [`Addr`].
pub(crate) fn destination_refused(addr: &Addr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_multicast() || addr.scope_id() == Some(0),
    }
}

/// The socket address quinn-udp takes for an [`Addr`].
pub(crate) fn socket_addr(addr: &Addr) -> SocketAddr {
    match (addr.ip(), addr.scope_id()) {
        (IpAddr::V4(ip), _) => SocketAddr::V4(SocketAddrV4::new(ip, addr.port())),
        (IpAddr::V6(ip), Some(scope)) => {
            SocketAddr::V6(SocketAddrV6::new(ip, addr.port(), 0, scope))
        }
        // A global address: its sockaddr has no scope.
        (IpAddr::V6(ip), None) => SocketAddr::V6(SocketAddrV6::new(ip, addr.port(), 0, 0)),
    }
}

/// The number of segments in `len` bytes cut at `segment`, when that is within `max`.
fn segments_within(len: usize, segment: NonZeroUsize, max: usize) -> Option<usize> {
    // An empty batch is one empty datagram, as quinn-udp sends it.
    let n = len.div_ceil(segment.get()).max(1);
    (n <= max).then_some(n)
}

impl SocketPair {
    /// Sends one datagram or one GSO batch.
    ///
    /// # Errors
    /// A [`DestError`], counted under its kind; nothing was sent.
    pub fn send(&mut self, out: &Outgoing<'_>) -> Result<(), DestError> {
        match self.send_checked(out) {
            Ok(n) => {
                self.dest.sent = self.dest.sent.wrapping_add(n);
                Ok(())
            }
            Err(e) => {
                self.dest.count(e);
                Err(e)
            }
        }
    }

    fn send_checked(&mut self, out: &Outgoing<'_>) -> Result<u64, DestError> {
        let family = match &out.source {
            Some(source) => {
                let family = Family::of(source);
                match self.bound(family) {
                    Some(b) if b.local == *source => family,
                    _ => return Err(DestError::UnknownSource),
                }
            }
            None => Family::of(&out.destination),
        };
        if Family::of(&out.destination) != family || destination_refused(&out.destination) {
            return Err(DestError::InvalidDestination);
        }
        let bound = self.bound(family).ok_or(DestError::InvalidDestination)?;
        let segments = match out.segment_size {
            None if out.contents.len() <= MAX_DATAGRAM => 1,
            None => return Err(DestError::MessageTooLarge),
            Some(seg) => {
                if seg.get() > MAX_DATAGRAM || out.contents.len() > MAX_BATCH_BYTES {
                    return Err(DestError::MessageTooLarge);
                }
                segments_within(out.contents.len(), seg, bound.state.max_gso_segments())
                    .ok_or(DestError::MessageTooLarge)?
            }
        };
        self.send_unchecked(
            family,
            socket_addr(&out.destination),
            out.contents,
            out.segment_size,
        )?;
        // A usize count; every supported target's usize fits a u64.
        Ok(segments as u64)
    }

    /// The send after every check: the call into quinn-udp, and the fallback count. It takes a
    /// plain socket address, so tests can hand it what an [`Addr`] cannot hold (port 0) to show
    /// what the checks prevent.
    pub(crate) fn send_unchecked(
        &mut self,
        family: Family,
        destination: SocketAddr,
        contents: &[u8],
        segment_size: Option<NonZeroUsize>,
    ) -> Result<(), DestError> {
        let bound = self.bound(family).ok_or(DestError::InvalidDestination)?;
        let sent = transmit(bound, destination, contents, segment_size);
        if sent.fell {
            self.dest.fallbacks = self.dest.fallbacks.wrapping_add(1);
        }
        let batch = segment_size.is_some_and(|s| s.get() < contents.len());
        match sent.result {
            // The batch itself turned GSO off; its datagrams were not sent and may go one by one.
            Err(_) if sent.fell && batch => {
                self.dest.last_gso_disabled = sent.os;
                Err(DestError::GsoDisabled)
            }
            other => other,
        }
    }
}

/// What one call into quinn-udp did.
pub(crate) struct Transmitted {
    /// The outcome, classified.
    pub(crate) result: Result<(), DestError>,
    /// The OS code behind a failure, if it had one.
    pub(crate) os: Option<OsCode>,
    /// Whether `max_gso_segments()` fell across the call (the fallback tripped).
    pub(crate) fell: bool,
}

/// The one call into quinn-udp's send path, after every check.
pub(crate) fn transmit(
    bound: &Bound,
    destination: SocketAddr,
    contents: &[u8],
    segment_size: Option<NonZeroUsize>,
) -> Transmitted {
    let before = bound.state.max_gso_segments();
    let t = quinn_udp::Transmit {
        destination,
        // Not-ECT, always (SPEC §4.8).
        ecn: None,
        contents,
        segment_size: segment_size.map(NonZeroUsize::get),
        // Never: the socket is bound to exactly its address (handshake.md §1.1).
        src_ip: None,
    };
    let (result, os) = match bound.state.try_send(bound.sock_ref(), &t) {
        Ok(()) => (Ok(()), None),
        Err(e) => (Err(os::classify_send(&e)), e.raw_os_error().map(OsCode)),
    };
    Transmitted {
        result,
        os,
        fell: bound.state.max_gso_segments() < before,
    }
}
