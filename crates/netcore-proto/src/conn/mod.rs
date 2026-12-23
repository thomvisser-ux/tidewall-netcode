//! The sans-IO connection layer: `Client<A>` and `Server<A>`, the handshake, the
//! lifecycle and the v1 local policy (CONTRACTS.md C7; PROTOCOL §Handshake, §Connection
//! lifecycle, §Receive processing). Owned by WP6. Security-class.
//!
//! # Shape
//!
//! Every call that takes a `now` returns a `Result` whose `Err` is a [`ConnError`]
//! implementation fault and changes no state (C2): the call computes everything that can
//! fail first, and commits only once nothing can. Every protocol outcome is a
//! [`Disposition`](crate::Disposition) or an event, never an error.
//!
//! - `handle_datagram` runs PROTOCOL §Receive processing on one datagram, state gate first,
//!   and returns its disposition. It never writes a datagram: what a receive owes (a
//!   Challenge, a ChallengeResponse, a closing endpoint's Disconnect copies) is remembered
//!   and sealed by the next `poll_transmit`.
//! - `poll_transmit` writes at most one datagram into the caller's buffer, which must hold
//!   `MAX_DATAGRAM` bytes. A Data packet's plaintext is written by the connection's
//!   scheduler (C6 `poll_packet`, which also charges the [`SendBudget`](crate::SendBudget))
//!   at `out[9..]` and sealed there in place; no connection holds a queue of built datagrams.
//! - `handle_timeout` runs the endpoint's own timers; `poll_timeout` says when.
//! - Events are owned and polled (`poll_event`); deliveries are borrowed until the next
//!   mutating call (`poll_delivery`).
//!
//! # Drops
//!
//! Every datagram not accepted, and every owed transmit not made, is counted under a
//! [`DropReason`].

mod addr;
mod client;
mod drops;
mod error;
mod policy;
mod seam;
mod server;
pub mod v2;

#[cfg(test)]
mod tests;

use core::num::NonZeroU64;

pub use addr::{CanonicalAddr, FAMILY_V4, FAMILY_V6, PolicyAddr};
pub use client::{Client, ClientConfig, ClientEvent, ClientPhase};
pub use drops::{DropReason, Drops};
pub use error::{CloseReason, ConfigError, ConnError, SendError};
pub use policy::{
    BucketConfig, ClientPolicy, LimiterConfig, LocalPolicy, MAX_LIMITER_SLOTS_LOG2, VerifyConfig,
};
#[cfg(any(test, feature = "test-hooks"))]
pub use server::{AddressPhase, ServerCanonical, UsedTokenEntry};
pub use server::{Server, ServerConfig, ServerEvent};

#[cfg(any(test, feature = "test-hooks"))]
use crate::reliable::NullScheduler;
use crate::reliable::{
    self, Core, Endpoint, FlushConfig, FlushScheduler, NewEndpointError, PollError, Received,
    Scheduler, SchedulerStats,
};
use crate::wire::PacketType;
use crate::{MsgId, SendBudget, Time, UnreliableTicket};

/// The challenge's length (PROTOCOL §Packets).
pub const CHALLENGE_LEN: usize = 16;
/// Disconnect copies a closing endpoint sends (PROTOCOL §Connection lifecycle: SHOULD 3).
pub const DISCONNECT_COPIES: u8 = 3;
/// The handshake resend interval (PROTOCOL §Handshake: every 100 ms).
pub const HANDSHAKE_RESEND_US: u64 = 100_000;
/// The low 52 bits a counter start keeps (PROTOCOL: drawn from [0, 2⁵²)).
const COUNTER_START_MASK: u64 = (1 << 52) - 1;
/// The default flush interval: 5 ms (the TS reference's default).
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero literal is a build error, never a run-time panic"
)]
pub const DEFAULT_FLUSH_INTERVAL_US: NonZeroU64 = match NonZeroU64::new(5_000) {
    Some(v) => v,
    None => panic!("the flush interval is at least 1 us"),
};
/// The default client → server maximum (PROTOCOL §Sizes: 16 KiB unless declared).
pub const DEFAULT_MAX_C2S: u32 = 16 * 1024;
/// The default reliable-queue bound: 2 MiB. An endpoint reserves its whole bound when it is
/// created, so this is per-connection memory. 2 MiB keeps S5's 1024 × 1163-byte window full
/// at every C6 scenario's RTT, matches the bound every `c6-scenarios.json` row uses and
/// C10's floor of at least 2 MiB, and holds a message of the default send maximum (2²⁰ on
/// the server) with its charge.
pub const DEFAULT_RELIABLE_QUEUE_BYTES: u32 = 2 << 20;

// The default must keep the window full, hold the largest default message (its length plus
// the 1-byte charge; C6 refuses less) and meet C10's floor.
const _: () = assert!(
    DEFAULT_RELIABLE_QUEUE_BYTES as u64 >= reliable::FRAGMENT_WINDOW * reliable::MAX_CHUNK as u64
);
const _: () = assert!(DEFAULT_RELIABLE_QUEUE_BYTES > reliable::MAX_MESSAGE);
const _: () = assert!(DEFAULT_RELIABLE_QUEUE_BYTES >= 2 << 20);
/// The default unreliable-queue bound: 64 KiB (the TS reference's default).
pub const DEFAULT_UNRELIABLE_QUEUE_BYTES: u32 = 64 << 10;

/// Receive metadata (C7): the source address now; ECN and the local address later, without a
/// break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecvMeta<A> {
    /// Where the datagram came from.
    pub from: A,
}

impl<A> RecvMeta<A> {
    /// Metadata for a datagram from `from`.
    #[must_use]
    pub const fn new(from: A) -> Self {
        Self { from }
    }
}

/// One datagram `poll_transmit` wrote at the start of the caller's buffer (C7). It can gain
/// fields (ECN, segment size) without a break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transmit<A> {
    /// Where to send it.
    pub destination: A,
    /// Its length: `out[..len]`.
    pub len: usize,
    /// Its packet type (byte 0).
    pub packet_type: PacketType,
}

/// Which channel a message goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reliability {
    /// Reliable and ordered.
    Reliable,
    /// Unreliable; dropped at the flush after the one that offered it (C6).
    Unreliable,
}

/// What a `send` queued: a reliable message's id or an unreliable message's ticket (C7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sent {
    /// A reliable message's `MsgId` (its first fragment id).
    Reliable(MsgId),
    /// An unreliable message's ticket.
    Unreliable(UnreliableTicket),
}

/// An inactivity timeout: a type that cannot hold less than S8's 5000 ms (C7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InactivityTimeout {
    ms: u32,
}

impl InactivityTimeout {
    /// S8's floor, 5000 ms, and the default.
    pub const MIN: Self = Self { ms: 5000 };

    /// A timeout of `ms` milliseconds.
    ///
    /// # Errors
    /// [`ConfigError::InactivityTooShort`] under 5000 ms.
    pub const fn from_millis(ms: u32) -> Result<Self, ConfigError> {
        if ms < Self::MIN.ms {
            Err(ConfigError::InactivityTooShort)
        } else {
            Ok(Self { ms })
        }
    }

    /// The timeout in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u32 {
        self.ms
    }

    /// The timeout in microseconds.
    pub(crate) const fn as_micros(self) -> u64 {
        millis_to_micros(self.ms)
    }
}

impl Default for InactivityTimeout {
    fn default() -> Self {
        Self::MIN
    }
}

/// A u32 of milliseconds in microseconds: at most (2³² − 1) × 1000 < 2⁴², exact.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "u32::MAX × 1000 < 2^42: the product is exact"
)]
pub(crate) const fn millis_to_micros(ms: u32) -> u64 {
    ms as u64 * 1000
}

/// A token's `expiresAt` (Unix seconds) in Unix milliseconds: exact, below 2⁴².
pub(crate) const fn expiry_ms(expires_at: u32) -> u64 {
    millis_to_micros(expires_at)
}

/// A counter start from the first 8 bytes of a protocol draw: u64 little-endian, low 52 bits
/// kept (C7).
pub(crate) const fn counter_start(bytes: [u8; 8]) -> u64 {
    u64::from_le_bytes(bytes) & COUNTER_START_MASK
}

/// A replay window's canonical part (C7 canonical state; C9 `0x0E`): H and the committed
/// counters in (H − 256, H], ascending, H included. Test only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalWindow {
    /// H, the highest committed counter.
    pub highest: u64,
    /// The committed counters in (H − 256, H], ascending.
    pub committed: alloc::vec::Vec<u64>,
}

#[cfg(any(test, feature = "test-hooks"))]
impl CanonicalWindow {
    /// The canonical part of `window`, or `None` while nothing is committed.
    pub(crate) fn of(window: &crate::replay::Window) -> Option<Self> {
        window.highest().map(|highest| Self {
            highest,
            committed: window.committed().collect(),
        })
    }
}

/// The scheduler a connection runs: the flush scheduler, or the null scheduler under the
/// reference policy (C6, C7).
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "the small variant exists only under the test hooks; boxing would add an indirection to every production poll"
)]
pub(crate) enum ConnScheduler {
    /// Production.
    Flush(FlushScheduler),
    /// The reference policy's (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    Null(NullScheduler),
}

impl Scheduler for ConnScheduler {
    fn poll_packet(
        &mut self,
        core: &mut Core,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        match self {
            Self::Flush(s) => s.poll_packet(core, now, budget, out),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.poll_packet(core, now, budget, out),
        }
    }

    fn next_deadline(&self, core: &Core) -> Option<Time> {
        match self {
            Self::Flush(s) => s.next_deadline(core),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.next_deadline(core),
        }
    }

    fn on_receive(&mut self, core: &Core, received: &Received) {
        match self {
            Self::Flush(s) => s.on_receive(core, received),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.on_receive(core, received),
        }
    }

    fn stats(&self) -> SchedulerStats {
        match self {
            Self::Flush(s) => s.stats(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.stats(),
        }
    }
}

/// A new connection's reliable endpoint at `now`: the flush scheduler, or the null scheduler
/// under the reference policy.
///
/// # Errors
/// [`NewEndpointError::Reserve`] when the core's reservation is refused, or
/// [`NewEndpointError::Time`] when `now + 100 ms` overflows.
pub(crate) fn new_endpoint(
    config: reliable::Config,
    flush: FlushConfig,
    reference: bool,
    now: Time,
) -> Result<Endpoint<ConnScheduler>, NewEndpointError> {
    let core = Core::new(config)?;
    #[cfg(any(test, feature = "test-hooks"))]
    if reference {
        return Ok(Endpoint::with_scheduler(
            core,
            ConnScheduler::Null(NullScheduler),
        ));
    }
    // Without the test hooks no policy can be the reference one.
    #[cfg(not(any(test, feature = "test-hooks")))]
    let _: bool = reference;
    let scheduler = FlushScheduler::new(flush, &core, now)?;
    Ok(Endpoint::with_scheduler(
        core,
        ConnScheduler::Flush(scheduler),
    ))
}

/// The C6 configuration of one endpoint.
pub(crate) fn reliable_config(
    max_send: u32,
    max_receive: u32,
    send_history: u32,
    reliable_queue_bytes: u32,
    unreliable_queue_bytes: u32,
) -> Result<reliable::Config, ConfigError> {
    reliable::Config::new(reliable::ConfigParams {
        max_send,
        max_receive,
        send_history,
        reliable_queue_bytes,
        unreliable_queue_bytes,
    })
    .map_err(ConfigError::Reliable)
}

/// The headroom `poll_transmit` needs above `now` for every scheduler deadline: an RTO at
/// its ceiling plus the loss grace, an S7 interval, and a flush interval.
pub(crate) fn transmit_headroom_us(flush: NonZeroU64) -> Option<u64> {
    reliable::MAX_RTO_US
        .checked_add(reliable::LOSS_GRACE_US)?
        .checked_add(reliable::S7_INTERVAL_US)?
        .checked_add(flush.get())?
        .checked_add(flush.get())
}
