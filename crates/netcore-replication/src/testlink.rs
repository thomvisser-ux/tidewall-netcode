//! A recording `MessageLink` for the unit tests (C13): every accepted send is kept, and
//! either channel can be made to refuse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use alloc::vec::Vec;

use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::types::{MsgId, UnreliableTicket};
use netcore_proto::{LinkStats, MessageLink};

#[derive(Debug)]
pub(crate) struct TestLink<P> {
    pub(crate) sent: Vec<(P, Reliability, Vec<u8>)>,
    /// Every close the model asked for.
    pub(crate) closed: Vec<(P, netcore_proto::link::ModelClose)>,
    pub(crate) refuse_reliable: Option<SendError>,
    pub(crate) refuse_unreliable: Option<SendError>,
    /// One peer's sends refused, whichever the channel: a congested client.
    pub(crate) refuse_peer: Option<(P, SendError)>,
    /// Every close refused.
    pub(crate) refuse_close: Option<SendError>,
    /// What `stats` returns for every peer.
    pub(crate) stats: Option<LinkStats>,
    /// Peers with an unreliable message queued unsent, as a connection on the floor holds one.
    pub(crate) queued: Vec<P>,
    next: u64,
}

impl<P> Default for TestLink<P> {
    fn default() -> Self {
        Self {
            sent: Vec::new(),
            closed: Vec::new(),
            refuse_reliable: None,
            refuse_unreliable: None,
            refuse_peer: None,
            refuse_close: None,
            stats: None,
            queued: Vec::new(),
            next: 0,
        }
    }
}

impl<P: Copy> TestLink<P> {
    /// Takes every message sent so far.
    pub(crate) fn take(&mut self) -> Vec<(P, Reliability, Vec<u8>)> {
        core::mem::take(&mut self.sent)
    }
}

impl<P: Copy + Ord + core::fmt::Debug> MessageLink for TestLink<P> {
    type Peer = P;

    fn send(&mut self, peer: P, reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        let refusal = match reliability {
            Reliability::Reliable => self.refuse_reliable,
            Reliability::Unreliable => self.refuse_unreliable,
        };
        if let Some(e) = refusal {
            return Err(e);
        }
        if let Some((p, e)) = self.refuse_peer
            && p == peer
        {
            return Err(e);
        }
        self.sent.push((peer, reliability, msg.to_vec()));
        self.next += 1;
        Ok(match reliability {
            Reliability::Reliable => Sent::Reliable(MsgId::new(self.next as u32)),
            Reliability::Unreliable => Sent::Unreliable(UnreliableTicket::new(self.next)),
        })
    }

    fn stats(&self, _peer: P) -> Option<LinkStats> {
        self.stats
    }

    fn unreliable_queued(&self, peer: P) -> bool {
        self.queued.contains(&peer)
    }

    fn close(&mut self, peer: P, reason: netcore_proto::link::ModelClose) -> Result<(), SendError> {
        if let Some(e) = self.refuse_close {
            return Err(e);
        }
        self.closed.push((peer, reason));
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: P,
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        self.send(peer, Reliability::Reliable, &whole)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcore_proto::link::ModelClose;

    #[test]
    fn a_close_is_recorded() {
        let mut link = TestLink::<u8>::default();
        MessageLink::close(&mut link, 3, ModelClose::TooSlow).unwrap();
        assert_eq!(link.closed, [(3, ModelClose::TooSlow)]);
    }
}
