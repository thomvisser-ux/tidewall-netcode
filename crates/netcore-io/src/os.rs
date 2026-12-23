//! OS error codes, classified per platform (C18; the K9 spike's error-surface table).
//!
//! quinn-udp returns a plain `io::Error`, most of kind `Uncategorized`, so the code is the only
//! reliable discriminator. Each code below is one the spike measured, or the same condition's
//! sibling on that platform; everything else is `Other` with its code.

use std::io;

use crate::send::{DestError, OsCode};

/// The receive-side outcome of a failed `recv`, before counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvFailure {
    /// Nothing queued.
    WouldBlock,
    /// Windows' 10054: an earlier send met a closed port. Not attributable to any peer.
    ConnectionReset,
    /// A datagram larger than the buffer (Windows' 10040). Unreachable with 64 KiB buffers.
    MessageSize,
    /// Anything else.
    Other(Option<OsCode>),
}

/// The platform's codes.
#[cfg(unix)]
mod codes {
    /// `EAFNOSUPPORT`: a destination of the other family (measured).
    pub(super) const FAMILY: &[i32] = &[97];
    /// `ENETUNREACH` (measured), `EHOSTUNREACH`, `ECONNREFUSED` (the spike's transport error).
    pub(super) const UNREACHABLE: &[i32] = &[101, 113, 111];
}

#[cfg(windows)]
mod codes {
    /// `WSAEAFNOSUPPORT`, and the two a v6-only socket answers for an IPv4 and a mapped
    /// destination: `WSAEFAULT` and `WSAEADDRNOTAVAIL` (all measured).
    pub(super) const FAMILY: &[i32] = &[10047, 10014, 10049];
    /// `WSAENETUNREACH`, `WSAEHOSTUNREACH`.
    pub(super) const UNREACHABLE: &[i32] = &[10051, 10065];
}

#[cfg(not(any(unix, windows)))]
mod codes {
    pub(super) const FAMILY: &[i32] = &[];
    pub(super) const UNREACHABLE: &[i32] = &[];
}

/// `WSAECONNRESET`: Windows reports an ICMP port unreachable on the next `recv`, with no source.
/// Not observed on a send on Windows 10 19045, loopback (M2-WP18 fix round 1): five sends to a
/// live peer, each after a send to a closed port with no receive between, all succeeded, and the
/// reset waited for the next receive (`tests::send::a_send_after_a_port_unreachable_is_not_refused`).
/// Microsoft's documentation still lists WSAECONNRESET for UDP sends, so another build or a
/// non-loopback route may report it there; a send-side 10054 has no measured case here and
/// stays `Other(10054)`, which would charge it to that send. Revisit on a Windows host that shows
/// it.
const WINDOWS_CONNRESET: i32 = 10054;

/// Classifies a failed `try_send`.
pub(crate) fn classify_send(e: &io::Error) -> DestError {
    if e.kind() == io::ErrorKind::WouldBlock {
        return DestError::WouldBlock;
    }
    if quinn_udp::is_msg_size_err(e) {
        return DestError::MessageTooLarge;
    }
    match e.raw_os_error() {
        Some(c) if codes::FAMILY.contains(&c) => DestError::InvalidDestination,
        Some(c) if codes::UNREACHABLE.contains(&c) => DestError::Unreachable,
        Some(c) => DestError::Other(OsCode(c)),
        None => DestError::Unclassified,
    }
}

/// Classifies a failed `recv`.
pub(crate) fn classify_recv(e: &io::Error) -> RecvFailure {
    if e.kind() == io::ErrorKind::WouldBlock {
        return RecvFailure::WouldBlock;
    }
    if cfg!(windows) && e.raw_os_error() == Some(WINDOWS_CONNRESET) {
        return RecvFailure::ConnectionReset;
    }
    if quinn_udp::is_msg_size_err(e) {
        return RecvFailure::MessageSize;
    }
    RecvFailure::Other(e.raw_os_error().map(OsCode))
}
