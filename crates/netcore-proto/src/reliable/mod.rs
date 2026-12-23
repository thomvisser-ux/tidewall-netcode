//! The reliable endpoint: the normative core and the implementation-defined scheduler
//! (CONTRACTS.md C6; PROTOCOL §Reliability layer). Owned by WP5. Security-class.
//!
//! # Split
//!
//! - [`Core`] is normative. It holds the sequence and ack state, the sent ledger, the
//!   fragment store (chunks fixed at submission) and reassembly, and runs the receive path
//!   (PROTOCOL Data steps 8–12). It writes every Data plaintext itself from a
//!   [`PacketPlan`], so S1–S6 and S10 hold whatever the scheduler asks. It takes no time
//!   and draws no entropy. Vectors (C9 `0x0D`) and the receiver fuzz target drive it
//!   directly.
//! - A [`Scheduler`] is implementation-defined: which messages each packet carries, when,
//!   the RTO, the in-flight limit. [`FlushScheduler`] is the production one; its module
//!   docs give the RTO estimator (RFC 6298) and how it meets S9 (1), (2) and (4). The
//!   test-only `NullScheduler` writes nothing (C6, C7 reference policy).
//! - [`Endpoint`] pairs the two, and tells the scheduler of every receive.
//!
//! The seam is the plan plus the core's read-only queries ([`Core::fragment`],
//! [`Core::unreliable_queued`], [`Core::lowest_unreleased`], …) and the acknowledged seqs a
//! receive returns, so another scheduler plugs in without touching the core.
//!
//! # Allocation
//!
//! Construction reserves every store the packet path uses, sized from [`Config`] and the
//! protocol's constants, and none of them ever grows, so nothing on the packet path
//! allocates, from the first packet on, whatever the loss, reordering or message sizes
//! (SPEC §4.11, §5; CONTRACTS.md C12). A connection's memory is therefore its
//! configuration:
//! - the send queues: a ring per queue of its byte bound plus at most 1/65 for record
//!   headers and one record for the wrap ([`queues`](self) docs), and a 1024-slot index of
//!   S5's window;
//! - the sent ledger and the scheduler's send-time ring, one entry per send-history slot,
//!   each ledger entry with a bitmap of the window ids its packet carried;
//! - the receive window: 1024 slots of the largest chunk (1163 bytes), because PROTOCOL
//!   buffers the whole window and a chunk's size does not depend on the configuration;
//! - reassembly, at the receive maximum, the largest message the over-maximum check admits;
//! - one receive's deliveries: an index of at most 1024 + 583 entries and one body's
//!   unreliable bytes; reliable messages are lent from the window slots or reassembly;
//! - the scheduler's 1024-entry fragment ring and the receive scratch (sized for the most
//!   messages a body can hold).
//!
//! A receive while a delivery is still pending is refused (`ReceiveError::Undrained`)
//! rather than buffered, so no path allocates. The large blocks (the send rings, the
//! receive window, the ledger, reassembly) are reserved with `try_reserve_exact`, so a
//! refused reservation is [`ReserveError`] and nothing is kept; the small fixed ones (at
//! most tens of kilobytes) abort on failure, as Rust's `alloc` does.

/// An empty vector with room for exactly `len` elements, or [`ReserveError`] (nothing
/// kept). A test build can force the refusal ([`refuse_reservations`]).
pub(crate) fn reserve_exact<T>(len: usize) -> Result<Vec<T>, ReserveError> {
    #[cfg(test)]
    if seam::REFUSE.with(core::cell::Cell::get) {
        return Err(ReserveError::Refused);
    }
    let mut v = Vec::new();
    v.try_reserve_exact(len)
        .map_err(|_| ReserveError::Refused)?;
    Ok(v)
}

/// [`reserve_exact`] of `len` zero bytes. The zeros are copied in blocks, a memcpy even in
/// a debug build, where a per-byte `resize` costs seconds for an endpoint's megabytes.
pub(crate) fn reserve_zeroed(len: usize) -> Result<Vec<u8>, ReserveError> {
    const BLOCK: usize = 4096;
    const ZEROS: [u8; BLOCK] = [0; BLOCK];
    let mut v = reserve_exact(len)?;
    for _ in 0..len / BLOCK {
        v.extend_from_slice(&ZEROS);
    }
    // The last partial block, under 4096 bytes.
    v.resize(len, 0);
    Ok(v)
}

/// [`reserve_exact`], filled with `len` copies of `value`.
pub(crate) fn reserve_filled<T: Clone>(len: usize, value: T) -> Result<Vec<T>, ReserveError> {
    let mut v = reserve_exact(len)?;
    v.resize(len, value);
    Ok(v)
}

/// Makes every later reservation on this thread refuse while `on` (test only):
/// `reserve_exact`, and through it `reserve_zeroed` and `reserve_filled`. The
/// allocator refuses nothing deterministically within the bounds `Config` admits.
#[cfg(test)]
pub(crate) fn refuse_reservations(on: bool) {
    seam::REFUSE.with(|r| r.set(on));
}

#[cfg(test)]
mod seam {
    extern crate std;
    std::thread_local! {
        pub(super) static REFUSE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }
}

mod endpoint;
mod error;
mod normative;
mod packet;
mod plan;
mod queues;
mod scheduler;
pub mod v2;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::num::NonZeroU64;

pub use endpoint::{Endpoint, Stats};
#[cfg(any(test, feature = "test-hooks"))]
pub use error::InitStateError;
pub use error::{
    ConfigError, NewEndpointError, PacketError, PollError, ReceiveError, ReserveError, RxFatal,
    SendError, WriteError,
};
#[cfg(any(test, feature = "test-hooks"))]
pub use normative::InitialState;
pub use normative::{
    Core, CoreStats, Delivery, DeliveryKind, MAX_ACKNOWLEDGED, Received, RxOutcome,
};
#[cfg(any(test, feature = "test-hooks"))]
pub use packet::encode_packet;
pub use packet::{Message, Messages, PacketHeader, parse_packet};
pub use plan::{MAX_PLAN_FRAGMENTS, MAX_PLAN_UNRELIABLE, PacketPlan};
pub use queues::FragmentInfo;
#[cfg(any(test, feature = "test-hooks"))]
pub use scheduler::NullScheduler;
pub use scheduler::{
    FlushConfig, FlushScheduler, INITIAL_RTO_US, LOSS_GRACE_US, MAX_IN_FLIGHT, MAX_RTO_US,
    MIN_RTO_US, S7_INTERVAL_US, Scheduler, SchedulerStats,
};

/// The reliability header: `u16 seq | u16 ack | u32 ackBits`.
pub const HEADER_LEN: usize = 8;
/// The largest Data plaintext (PROTOCOL §Sizes).
pub const MAX_PLAINTEXT: usize = 1175;
/// The largest Data body after the header (PROTOCOL §Sizes; Data step 8).
pub const MAX_BODY: usize = 1167;
/// A sealed packet's overhead (type, counter, tag), charged to the `SendBudget` with the
/// plaintext.
pub const SEALED_OVERHEAD: u64 = 25;
/// The fragment window (S5; Data step 11).
pub const FRAGMENT_WINDOW: u64 = 1024;
/// The largest chunk any fragment carries (fragment ids below 128).
pub const MAX_CHUNK: usize = 1163;
/// The largest chunk a body carries whatever the fragment id (C6's F).
pub const GUARANTEED_CHUNK: usize = 1159;
/// The body room for a fragment's id and chunk once its kind byte and a 2-byte length are
/// counted: a fragment `id` fills a body alone with a chunk of `CHUNK_ROOM − len(varU id)`.
const CHUNK_ROOM: usize = MAX_BODY - 3;
/// The largest unreliable payload: one body less its kind byte and a 2-byte length.
pub const MAX_UNRELIABLE: usize = MAX_BODY - 3;
/// The largest per-direction maximum (PROTOCOL §Sizes).
pub const MAX_MESSAGE: u32 = 1 << 20;
/// S2's limit: no seq 2¹⁵ or more above `acked`.
pub const S2_LIMIT: u64 = 1 << 15;
/// RX2's minimum send history.
pub const MIN_SEND_HISTORY: u32 = 256;
/// The longest useful send history: S2 keeps unacknowledged seqs within 2¹⁵ of `acked`.
pub const MAX_SEND_HISTORY: u32 = 1 << 15;

/// `diff16(a, b)`: `(a − b) mod 2¹⁶` read in [−32768, 32767]; a difference of exactly
/// 0x8000 is −32768, older (PROTOCOL §Sequence model).
#[must_use]
pub const fn seq_diff(a: u16, b: u16) -> i16 {
    i16::from_ne_bytes(a.wrapping_sub(b).to_ne_bytes())
}

pub use queues::MAX_QUEUE_BYTES;

/// The values a [`Config`] is built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigParams {
    /// The maximum reliable message this endpoint sends (its send direction's maximum).
    pub max_send: u32,
    /// The maximum reliable message this endpoint receives (its receive direction's).
    pub max_receive: u32,
    /// Sent packets remembered for acknowledgement (RX2: at least 256).
    pub send_history: u32,
    /// The reliable queue bound: each queued message costs its length plus 1.
    pub reliable_queue_bytes: u32,
    /// The unreliable queue bound: each queued message costs its length plus 1.
    pub unreliable_queue_bytes: u32,
}

/// A validated C6 configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    params: ConfigParams,
    history: NonZeroU64,
    reliable_ring: queues::RingSize,
    unreliable_ring: queues::RingSize,
}

impl Config {
    /// Validates `params`.
    ///
    /// # Errors
    /// [`ConfigError::MaximumTooLarge`] for a maximum over 1 MiB,
    /// [`ConfigError::SendHistoryTooSmall`] under 256,
    /// [`ConfigError::SendHistoryTooLarge`] over 2¹⁵, [`ConfigError::QueueTooLarge`] for
    /// a queue bound over [`MAX_QUEUE_BYTES`], or [`ConfigError::QueueBelowMaxMessage`] for
    /// a reliable queue bound under `max_send + 1`, which could never queue a message of the
    /// send maximum (the unreliable bound has no such floor: its messages are capped by the
    /// body, and a small bound is a deliberate choice).
    pub const fn new(params: ConfigParams) -> Result<Self, ConfigError> {
        if params.max_send > MAX_MESSAGE || params.max_receive > MAX_MESSAGE {
            return Err(ConfigError::MaximumTooLarge);
        }
        if params.send_history < MIN_SEND_HISTORY {
            return Err(ConfigError::SendHistoryTooSmall);
        }
        if params.send_history > MAX_SEND_HISTORY {
            return Err(ConfigError::SendHistoryTooLarge);
        }
        let Some(reliable_ring) =
            queues::RingSize::for_bound(params.reliable_queue_bytes, queues::MAX_RELIABLE_RECORD)
        else {
            return Err(ConfigError::QueueTooLarge);
        };
        let Some(unreliable_ring) = queues::RingSize::for_bound(
            params.unreliable_queue_bytes,
            queues::MAX_UNRELIABLE_RECORD,
        ) else {
            return Err(ConfigError::QueueTooLarge);
        };
        // Widening casts: u32 into u64 is exact; the sum is at most 2^20 + 1.
        if (params.reliable_queue_bytes as u64) < (params.max_send as u64) + 1 {
            return Err(ConfigError::QueueBelowMaxMessage);
        }
        match NonZeroU64::new(params.send_history as u64) {
            Some(history) => Ok(Self {
                params,
                history,
                reliable_ring,
                unreliable_ring,
            }),
            None => Err(ConfigError::SendHistoryTooSmall),
        }
    }

    /// The values it was built from.
    #[must_use]
    pub const fn params(&self) -> ConfigParams {
        self.params
    }

    /// The send direction's maximum.
    #[must_use]
    pub const fn max_send(&self) -> u32 {
        self.params.max_send
    }

    /// The receive direction's maximum.
    #[must_use]
    pub const fn max_receive(&self) -> u32 {
        self.params.max_receive
    }

    /// The send history.
    #[must_use]
    pub const fn send_history(&self) -> u32 {
        self.params.send_history
    }

    /// The reliable queue bound.
    #[must_use]
    pub const fn reliable_queue_bytes(&self) -> u32 {
        self.params.reliable_queue_bytes
    }

    /// The unreliable queue bound.
    #[must_use]
    pub const fn unreliable_queue_bytes(&self) -> u32 {
        self.params.unreliable_queue_bytes
    }

    /// The send history as a ring length (at most 2¹⁵, which every usize holds).
    pub(crate) const fn send_history_len(&self) -> usize {
        self.params.send_history as usize
    }

    /// The send history as a divisor.
    pub(crate) const fn history_divisor(&self) -> NonZeroU64 {
        self.history
    }

    /// The receive maximum as a buffer length (at most 1 MiB, which every usize holds).
    pub(crate) const fn max_receive_len(&self) -> usize {
        self.params.max_receive as usize
    }

    /// The reliable queue's ring.
    pub(crate) const fn reliable_ring(&self) -> queues::RingSize {
        self.reliable_ring
    }

    /// The unreliable queue's ring.
    pub(crate) const fn unreliable_ring(&self) -> queues::RingSize {
        self.unreliable_ring
    }
}
