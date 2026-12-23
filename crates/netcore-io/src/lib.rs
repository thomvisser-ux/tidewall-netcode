//! netcore-io: the io driver (SPEC §4.4, §4.7; docs/m2/CONTRACTS.md C18). The whole crate is a
//! security-class edge (docs/m2/PLAN.md §3.1).
//!
//! # Shape
//!
//! A core owns one [`SocketPair`]: an IPv4 socket and an IPv6-only socket on the core's port, each
//! bound to exactly its address (handshake.md §1.1). The pair is polled, never pushes:
//! [`SocketPair::poll_recv`] hands each received datagram to the caller with its `RecvMetaV2`
//! (C7v2), and [`SocketPair::send`] sends one [`Outgoing`] from the socket it names. The
//! [`Pacer`] spreads a flush's datagrams per destination and batches what is due together. No
//! call reads a clock: the pacer takes `now`.
//!
//! # What the K9 spike found, and where each class is closed
//!
//! The spike (quinn-udp 0.6.3) measured quinn-udp on
//! Windows 10 and WSL2. Each hazard it found is closed here by construction, not caught after:
//! - **Reachable panics in quinn-udp.** An empty buffer or metadata slice panics on Windows, and
//!   Linux indexes the metadata by the buffer count. [`RecvBuffers`] holds exactly
//!   `quinn_udp::BATCH_SIZE` buffers of [`RECV_BUFFER_LEN`] bytes and as many metadata slots, as
//!   arrays, so neither slice can be empty or short (a const assert pins `BATCH_SIZE >= 1`).
//!   `new()`'s asserts compare compile-time constants of the platform's control-message sizes.
//!   Windows `recv` unwraps the source address it decodes; every socket here is an `AF_INET` or
//!   `AF_INET6` UDP socket, whose every datagram carries one.
//! - **Linux's permanent fallback.** One `EINVAL` or `EIO` send turns off IPv4 ECN and GSO for the
//!   socket's life. Every destination is checked before `try_send` ([`send`]), no source address is
//!   ever passed (each socket is bound to exactly its address), the deprecated `send()` is never
//!   called, and a GSO batch never exceeds `max_gso_segments()`. A fallback that trips anyway
//!   (a route without GSO support answers `EIO`) is counted while GSO is on
//!   ([`DestCounters::fallbacks`]), and the batch that tripped it is returned as
//!   [`DestError::GsoDisabled`], to be sent again one datagram at a time, not lost. On a socket
//!   that starts without GSO the counter cannot see it; in M2 that fallback changes nothing on the
//!   wire, since every send is Not-ECT.
//! - **Truncation.** Linux truncates a datagram into a short buffer silently, and Windows fails it
//!   with 10040. Buffers are 64 KiB, above every UDP payload, and any segment over `MAX_DATAGRAM`
//!   is an `oversize` drop.
//! - **Raw `io::Error`s.** None escapes. A start refusal is a [`StartError`], a send refusal a
//!   [`DestError`] (classified per platform from the spike's table), and a receive failure a
//!   counted [`RecvDrop`].

#![forbid(unsafe_code)]
// Peer bytes and peer addresses reach this crate, so no reachable path may panic (coding
// preferences, SPEC §2). Each `allow` of these carries a justifying comment.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod os;
pub mod paced;
pub mod pacer;
pub mod recv;
pub mod send;
pub mod socket;

pub use paced::{PacedPair, SendDue};
pub use pacer::{Batch, Pacer, PacerConfig, PacerError};
pub use recv::{Ecn, RECV_BUFFER_LEN, Received, RecvBuffers, RecvCounters, RecvDrop, RecvPoll};
pub use send::{DestCounters, DestError, MAX_BATCH_BYTES, OsCode, Outgoing};
pub use socket::{CoreAddrs, Family, SocketPair, StartError};

#[cfg(test)]
mod tests;
