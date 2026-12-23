//! C13's C7 implementations: [`MessageLink`] for [`Server`] (`Peer = ConnId`) and for
//! [`Client`] (`Peer = ()`) (docs/m2/CONTRACTS.md C13). Owned by M2-WP4. Security-class
//! (the `conn` path).
//!
//! `send` is C7's `send`, unchanged. `stats` reads the connection's scheduler: its smoothed
//! RTT and its RTT variation, both `None` until the first RTT sample.

use alloc::vec::Vec;

use super::{Client, PolicyAddr, Reliability, SendError, Sent, Server};
use crate::ConnId;
use crate::link::{LinkStats, MessageLink, ModelClose, SharedMessage};
use crate::reliable::SchedulerStats;

/// A scheduler's RTT state as the seam reports it.
const fn link_stats(s: SchedulerStats) -> LinkStats {
    LinkStats::new(s.srtt_us, s.rttvar_us)
}

impl<A: Copy + Ord + PolicyAddr> MessageLink for Server<A> {
    type Peer = ConnId;

    fn send(
        &mut self,
        peer: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        Server::send(self, peer, reliability, msg)
    }

    /// `None` for a handle that never existed or has closed, as C7's `send` refuses it.
    fn stats(&self, peer: ConnId) -> Option<LinkStats> {
        Server::stats(self, peer).map(|s| link_stats(s.scheduler))
    }

    fn unreliable_queued(&self, peer: ConnId) -> bool {
        Server::unreliable_queued(self, peer)
    }

    /// v1's Disconnect carries no reason, so a model's reason ends at this seam: the peer sees a
    /// plain disconnect. Only the role is judged.
    fn close(&mut self, peer: ConnId, reason: ModelClose) -> Result<(), SendError> {
        if !reason.is_servers() {
            return Err(SendError::WrongRole);
        }
        Server::disconnect(self, peer)
    }

    /// v1's stores copy: wire v1 has no shared State.
    fn send_shared(
        &mut self,
        peer: ConnId,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = Vec::with_capacity(prefix.len().saturating_add(body.len()));
        whole.extend_from_slice(prefix);
        whole.extend_from_slice(body.bytes());
        Server::send(self, peer, Reliability::Reliable, &whole)
    }
}

impl<A: Copy + Ord> MessageLink for Client<A> {
    type Peer = ();

    fn send(&mut self, (): (), reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        Client::send(self, reliability, msg)
    }

    /// Always `Some`: a client's link holds its one peer in every phase. Before the first
    /// RTT sample, and in a phase that takes none, both values are `None`.
    fn stats(&self, (): ()) -> Option<LinkStats> {
        Some(link_stats(Client::stats(self).scheduler))
    }

    fn unreliable_queued(&self, (): ()) -> bool {
        Client::unreliable_queued(self)
    }

    /// v1's Disconnect carries no reason, so a model's reason ends at this seam: the peer sees a
    /// plain disconnect. Only the role is judged.
    fn close(&mut self, (): (), reason: ModelClose) -> Result<(), SendError> {
        if reason.is_servers() {
            return Err(SendError::WrongRole);
        }
        Client::disconnect(self)
    }

    /// v1's stores copy: wire v1 has no shared State.
    fn send_shared(
        &mut self,
        (): (),
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = Vec::with_capacity(prefix.len().saturating_add(body.len()));
        whole.extend_from_slice(prefix);
        whole.extend_from_slice(body.bytes());
        Client::send(self, Reliability::Reliable, &whole)
    }
}
