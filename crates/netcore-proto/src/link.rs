//! The model seam: [`MessageLink`] and [`LinkStats`], through which the lockstep and
//! replication models send (docs/m2/CONTRACTS.md C13; the TS reference's `MessageLink` and
//! `LinkStats`). Owned by M2-WP0 (the port baseline; the design review may change it without
//! errata). Its implementations for [`conn::Server`](crate::conn::Server) and
//! [`conn::Client`](crate::conn::Client) land with M2-WP4, which first drives C7 endpoints
//! through it.
//!
//! The seam is outbound only. Inbound, a driver drains the endpoint's events, then its
//! deliveries (C7 › Events › Order), and hands each delivery to the model with the peer it
//! came from. It holds no decoder: model messages are decoded in each model crate's `wire/`.

use alloc::rc::Rc;

use crate::conn::{Reliability, SendError, Sent};

/// The identity of a player: the v2 token's per-allocation pseudonym (PROTOCOL v2 P.12;
/// docs/m2/CONTRACTS.md C13). A model never reads one from a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerId(pub [u8; 32]);

/// The allocation a v2 token names (PROTOCOL v2 P.12; docs/m2/CONTRACTS.md C13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllocationId(pub [u8; 16]);

/// An immutable reference-counted byte buffer (docs/m2/CONTRACTS.md C13; budgets.md G2): shard-local,
/// never sent across cores, and cloning it copies no bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SharedMessage(Rc<[u8]>);

impl core::fmt::Debug for SharedMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SharedMessage({} B)", self.0.len())
    }
}

impl SharedMessage {
    /// A shared buffer holding `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(Rc::from(bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Their length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// How many holders share the buffer (test only).
    #[cfg(test)]
    pub(crate) fn holders_for_test(&self) -> usize {
        Rc::strong_count(&self.0)
    }

    /// Whether it holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The PROTOCOL v2 P.11 reasons a model originates (C13). Each closes one peer; a session-ending
/// reason never travels here. A reason the role may not send is refused, typed (`WrongRole`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelClose {
    /// Server: `too_slow`. The endpoint fills `retryAfterMs` from `Admission` (C7v2, finding S).
    TooSlow,
    /// Server: `resync_timeout`.
    ResyncTimeout,
    /// Server: `nondeterminism`.
    Nondeterminism,
    /// Server: `sim_culprit`.
    SimCulprit,
    /// Server: `exhausted`, 3.
    ResyncEpochExhausted,
    /// Server: `exhausted`, 4.
    TickWindow,
    /// Client: `incompatible`.
    Incompatible,
    /// Client: `stalled`.
    Stalled,
}

impl ModelClose {
    /// Whether a server may send it; every other reason is a client's.
    #[must_use]
    pub const fn is_servers(self) -> bool {
        !matches!(self, Self::Incompatible | Self::Stalled)
    }
}

/// The link quality a model's timing control reads (the lockstep client's lead control),
/// supplied by the transport. Microseconds, as C2's `Time`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkStats {
    /// The smoothed RTT, once a sample exists.
    pub srtt_us: Option<u64>,
    /// The RTT variation, once a sample exists.
    pub rttvar_us: Option<u64>,
}

impl LinkStats {
    /// Stats with the given values.
    #[must_use]
    pub const fn new(srtt_us: Option<u64>, rttvar_us: Option<u64>) -> Self {
        Self { srtt_us, rttvar_us }
    }
}

/// The outbound half of a model's connections (C13).
///
/// Peers are named by [`MessageLink::Peer`]: over C7 a server's peer is its
/// [`ConnId`](crate::ConnId), the handle a server never reuses, and never a clientId, which
/// is unique only among live connections (C7). A client's link has one peer, `()`.
pub trait MessageLink {
    /// The peer handle.
    type Peer: Copy + Ord + core::fmt::Debug;

    /// Queues `msg` to `peer` on the given channel, as C7's `send`.
    ///
    /// # Errors
    /// C7's [`SendError`]: `TooLarge`, `Backpressure`, `IdsExhausted` (which closes the
    /// connection), `UnknownConnection` (server) or `NotConnected` (client).
    fn send(
        &mut self,
        peer: Self::Peer,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError>;

    /// `peer`'s link quality, or `None` for a peer the link does not hold.
    fn stats(&self, peer: Self::Peer) -> Option<LinkStats>;

    /// Whether an unreliable message to `peer` is still queued unsent (C13). A model that sends one
    /// message at a time on the unreliable channel, a Snapshot, waits while it is: the connection's
    /// floor (C6v2) sends one packet per 100 ms, and a second message would make it discard the first.
    /// Off the floor every poll drains the queue. `false` for a peer the link does not hold.
    fn unreliable_queued(&self, peer: Self::Peer) -> bool;

    /// Ends `peer`'s connection with a reason only a model knows (C13).
    ///
    /// # Errors
    /// [`SendError::WrongRole`] for a reason this end of the connection never sends, changing
    /// nothing; `UnknownConnection` (server) or `NotConnected` (client).
    fn close(&mut self, peer: Self::Peer, reason: ModelClose) -> Result<(), SendError>;

    /// Queues one reliable message, `prefix ‖ body`, whose body the connection does not copy (C13;
    /// v1's stores copy it, and v1 has no shared State to send).
    ///
    /// # Errors
    /// As [`send`](Self::send).
    fn send_shared(
        &mut self,
        peer: Self::Peer,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError>;
}
