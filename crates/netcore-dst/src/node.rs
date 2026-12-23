//! Simulated nodes (docs/m2/CONTRACTS.md C16 › Nodes). [`NodeName`] is owned by M2-WP0;
//! the node (a C7 endpoint, its driver and its model, on the network) by M2-WP4.

use std::collections::BTreeMap;

use netcore_base::ErrorCode;
use netcore_base::rng::Xoshiro128ss;
use netcore_proto::conn::{
    CanonicalAddr, Client, CloseReason, Reliability, SendError, Sent, Server,
};
use netcore_proto::{ConnId, Entropy, EntropyError, LinkStats, MessageLink, Time};

use crate::DstError;
use crate::meter::Meter;

/// A node's name: its address on the simulated network, and the identity its streams are
/// derived from (C16 › Streams). The same string TS's `SimNetwork` takes as a socket
/// address, as UTF-8, so a link's stream is the same in both harnesses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeName {
    name: String,
    /// The name's length in bytes, as the stream encodings carry it.
    len: u32,
}

impl NodeName {
    /// The longest name, in UTF-8 bytes. It bounds the stream encodings' length fields, and
    /// keeps every link encoding disjoint from every other stream's (C16 › Streams).
    pub const MAX_LEN: usize = 64;

    /// The node named `name`.
    ///
    /// # Errors
    /// [`DstError::InvalidName`] for an empty name or one over [`Self::MAX_LEN`] bytes.
    pub fn new(name: &str) -> Result<Self, DstError> {
        if name.is_empty() || name.len() > Self::MAX_LEN {
            return Err(DstError::InvalidName);
        }
        let len = u32::try_from(name.len()).map_err(|_| DstError::InvalidName)?;
        Ok(Self {
            name: name.to_owned(),
            len,
        })
    }

    /// The name's UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.name.as_bytes()
    }

    /// The name's length in UTF-8 bytes, `1..=64`.
    #[must_use]
    pub const fn len32(&self) -> u32 {
        self.len
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

/// One node's entropy stream (C16 › Entropy and keys): successive `next()` words of its
/// xoshiro128\*\* stream, little-endian. A fill of `n` bytes draws ⌈n ÷ 4⌉ words and
/// discards the unused bytes of the last, so every fill starts on a fresh word. It never
/// refuses a draw.
///
/// netcore-dst's own implementation of `netcore_proto::Entropy`, so it needs no
/// `test-hooks` (C16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEntropy {
    rng: Xoshiro128ss,
}

impl StreamEntropy {
    /// The stream seeded with `seed` (a [`crate::stream`] seed).
    #[must_use]
    pub const fn new(seed: u32) -> Self {
        Self {
            rng: Xoshiro128ss::seed(seed),
        }
    }
}

impl Entropy for StreamEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for chunk in out.chunks_mut(4) {
            let word = self.rng.next().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(word) {
                *dst = src;
            }
        }
        Ok(())
    }
}

/// What a model decided about one received message (C13 › Failures).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted (or dropped and counted by the model).
    Accepted,
    /// FATAL (PROTOCOL §Model messages): the driver closes the connection with C7's
    /// `disconnect`.
    Fatal,
}

/// A model's error other than a FATAL verdict, as the run reports it: its `ErrorCode`.
#[must_use]
pub fn model_error<E: ErrorCode>(e: &E) -> DstError {
    DstError::Model(e.code())
}

/// A server node's model (a lockstep or replication server, or a test model) as the driver
/// runs it (C13 › Inbound, C16 › Driver loop). Its peers are the server's `ConnId`s.
pub trait ServerModel {
    /// `ServerEvent::Connected`: the peer joined. [`Verdict::Fatal`] refuses it (a full
    /// session, say): the driver disconnects that peer, and the model never gets a `leave`
    /// for it, so a refusing model must keep no state for the peer.
    ///
    /// # Errors
    /// The model's error other than a refusal, as [`model_error`]; the run stops with it.
    fn join(
        &mut self,
        now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError>;

    /// `ServerEvent::Closed`: a peer whose join the model accepted left.
    ///
    /// # Errors
    /// The model's error (a game's `on_leave`, say); the run stops with it.
    fn leave(&mut self, peer: ConnId) -> Result<(), DstError>;

    /// One delivery from `peer`.
    ///
    /// # Errors
    /// The model's error other than FATAL, which is [`Verdict::Fatal`].
    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError>;

    /// The model's own work at its deadline; `driver` is the node's `Driver` stream.
    ///
    /// # Errors
    /// The model's error.
    fn update(
        &mut self,
        now: Time,
        link: &mut ServerLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError>;

    /// When `update` next has work.
    fn next_deadline(&self) -> Option<Time>;
}

/// A client node's model, as [`ServerModel`] with the client's one peer.
pub trait ClientModel {
    /// `ClientEvent::Connected`.
    fn connected(&mut self, _now: Time) {}

    /// `ClientEvent::Closed`.
    fn closed(&mut self, _reason: CloseReason) {}

    /// One delivery from the server.
    ///
    /// # Errors
    /// The model's error other than FATAL, which is [`Verdict::Fatal`].
    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError>;

    /// The model's own work at its deadline; `driver` is the node's `Driver` stream.
    ///
    /// # Errors
    /// The model's error.
    fn update(
        &mut self,
        now: Time,
        link: &mut ClientLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError>;

    /// When `update` next has work.
    fn next_deadline(&self) -> Option<Time>;
}

/// A server node's C13 link as its model sees it: the C7 server, with every submission
/// metered by kind at the seam (C16 › Meter).
#[derive(Debug)]
pub struct ServerLink<'a> {
    pub(crate) conn: &'a mut Server<CanonicalAddr>,
    /// The network's address book, naming each peer's node for the meter.
    pub(crate) nodes: &'a BTreeMap<CanonicalAddr, NodeName>,
    pub(crate) seam: Seam<'a>,
}

/// A client node's C13 link, as [`ServerLink`].
#[derive(Debug)]
pub struct ClientLink<'a> {
    pub(crate) conn: &'a mut Client<CanonicalAddr>,
    /// The client's server node, its one peer.
    pub(crate) server: &'a NodeName,
    pub(crate) seam: Seam<'a>,
}

/// The metering half of a link.
#[derive(Debug)]
pub(crate) struct Seam<'a> {
    pub(crate) meter: &'a mut Meter,
    pub(crate) node: &'a NodeName,
    pub(crate) now: Time,
    /// The first meter fault a submission met; the driver reports it after the model call,
    /// because `send` can return only C7's `SendError`.
    pub(crate) fault: Option<DstError>,
}

impl Seam<'_> {
    fn record<T>(
        &mut self,
        dst: Option<&NodeName>,
        reliability: Reliability,
        msg: &[u8],
        r: Result<T, SendError>,
    ) -> Result<T, SendError> {
        let m = self
            .meter
            .payload(self.node, dst, self.now, reliability, msg, r.is_ok());
        if let Err(e) = m {
            self.fault.get_or_insert(e);
        }
        r
    }
}

/// One server-side submission at the seam: names the destination node from the peer's
/// address BEFORE the send, because a send that fails with `IdsExhausted` closes the
/// connection (C7), after which the peer has no address; then sends, then meters the outcome
/// against that destination (review V3).
fn metered_send<C: ?Sized, T>(
    seam: &mut Seam<'_>,
    nodes: &BTreeMap<CanonicalAddr, NodeName>,
    conn: &mut C,
    address: impl FnOnce(&C) -> Option<CanonicalAddr>,
    send: impl FnOnce(&mut C) -> Result<T, SendError>,
    reliability: Reliability,
    msg: &[u8],
) -> Result<T, SendError> {
    let dst = address(conn).and_then(|a| nodes.get(&a));
    let r = send(conn);
    seam.record(dst, reliability, msg, r)
}

impl MessageLink for ServerLink<'_> {
    type Peer = ConnId;

    fn send(
        &mut self,
        peer: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        metered_send(
            &mut self.seam,
            self.nodes,
            &mut *self.conn,
            |c| c.peer(peer),
            |c| MessageLink::send(c, peer, reliability, msg),
            reliability,
            msg,
        )
    }

    fn stats(&self, peer: ConnId) -> Option<LinkStats> {
        MessageLink::stats(&*self.conn, peer)
    }

    fn unreliable_queued(&self, peer: ConnId) -> bool {
        MessageLink::unreliable_queued(&*self.conn, peer)
    }

    fn close(
        &mut self,
        peer: ConnId,
        reason: netcore_proto::link::ModelClose,
    ) -> Result<(), SendError> {
        MessageLink::close(&mut *self.conn, peer, reason)
    }

    fn send_shared(
        &mut self,
        peer: ConnId,
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        // Metered at the seam, as `send`: the bytes the peer would be charged.
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        metered_send(
            &mut self.seam,
            self.nodes,
            &mut *self.conn,
            |c| c.peer(peer),
            |c| MessageLink::send_shared(c, peer, prefix, body),
            Reliability::Reliable,
            &whole,
        )
    }
}

impl MessageLink for ClientLink<'_> {
    type Peer = ();

    fn send(&mut self, (): (), reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        let r = MessageLink::send(self.conn, (), reliability, msg);
        self.seam.record(Some(self.server), reliability, msg, r)
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        MessageLink::stats(&*self.conn, ())
    }

    fn unreliable_queued(&self, (): ()) -> bool {
        MessageLink::unreliable_queued(&*self.conn, ())
    }

    fn close(&mut self, (): (), reason: netcore_proto::link::ModelClose) -> Result<(), SendError> {
        MessageLink::close(self.conn, (), reason)
    }

    fn send_shared(
        &mut self,
        (): (),
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(body.bytes());
        let r = MessageLink::send_shared(self.conn, (), prefix, body);
        self.seam
            .record(Some(self.server), Reliability::Reliable, &whole, r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use crate::meter::{Count, PayloadKey};

    /// Review V3: a send that closes its connection (IdsExhausted, which no real run can
    /// reach: 2³² fragment ids) is still metered against the peer it was for, because the
    /// destination is named before the send.
    #[test]
    fn a_send_that_closes_its_connection_is_metered_against_its_peer() {
        let addr = CanonicalAddr::new(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 0, 0, 2),
            40_000,
        )));
        let (server, client) = (
            NodeName::new("server").unwrap(),
            NodeName::new("client-0").unwrap(),
        );
        let nodes = BTreeMap::from([(addr, client.clone())]);
        // The fake endpoint's connections: peer 7 at `addr`, until the send closes it.
        let mut conns: BTreeMap<u64, CanonicalAddr> = BTreeMap::from([(7, addr)]);
        let mut meter = Meter::new();
        let mut seam = Seam {
            meter: &mut meter,
            node: &server,
            now: Time::ZERO,
            fault: None,
        };
        let r: Result<Sent, SendError> = metered_send(
            &mut seam,
            &nodes,
            &mut conns,
            |c| c.get(&7).copied(),
            |c| {
                c.remove(&7);
                Err(SendError::IdsExhausted)
            },
            Reliability::Reliable,
            &[0x40, 1, 2],
        );
        assert_eq!(r, Err(SendError::IdsExhausted));
        assert!(conns.is_empty(), "the send closed the connection");
        let key = PayloadKey {
            kind: Some(0x40),
            reliable: true,
        };
        let record = &meter.payload_record()[&server];
        assert_eq!(
            record.get(&(0, Some(client), key)).map(|p| p.refused),
            Some(Count {
                datagrams: 1,
                bytes: 3
            }),
            "metered against no destination: {record:?}"
        );
    }

    #[test]
    fn stream_entropy_is_the_stream_words_little_endian_one_fill_per_word_boundary() {
        let mut rng = Xoshiro128ss::seed(9);
        let (w0, w1, w2) = (rng.next(), rng.next(), rng.next());
        let mut e = StreamEntropy::new(9);
        let mut six = [0u8; 6];
        e.fill(&mut six).unwrap();
        let mut four = [0u8; 4];
        e.fill(&mut four).unwrap();
        assert_eq!(six[..4], w0.to_le_bytes());
        assert_eq!(
            six[4..],
            w1.to_le_bytes()[..2],
            "the last word's tail is discarded"
        );
        assert_eq!(
            four,
            w2.to_le_bytes(),
            "the next fill starts on a fresh word"
        );
        e.fill(&mut []).unwrap();
        assert_eq!(e, {
            let mut f = StreamEntropy::new(9);
            f.fill(&mut [0; 12]).unwrap();
            f
        });
    }
}
