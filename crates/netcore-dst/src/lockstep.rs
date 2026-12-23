//! The lockstep model as DST nodes (C15 over C13 and C16), lifted from M2-WP2's session test
//! by M2-WP5 so the bandwidth record and later suites drive the same adapters: a
//! [`ServerModel`] around netcore-lockstep's server and a [`ClientModel`] around its client.
//!
//! - A FATAL message (C15 › FATAL checks) is [`Verdict::Fatal`]: the driver closes that
//!   connection, and each node counts its FATAL verdicts.
//! - A full session refuses that one peer ([`Verdict::Fatal`]); the server keeps nothing for
//!   it, since its `join` is atomic.
//! - Any other model error ends the run as `Model(code)`.
//!
//! The server's deadline is its own (the next tick or heartbeat). The client has no deadline
//! of its own (TS's client is stepped by its game loop), so a [`ClientNode`] reports none and
//! runs only when wrapped in a [`crate::cadence::Paced`] grid.
//!
//! Each client counts the inputs in every Inputs message the link accepted (the redundancy
//! depth, C17), through [`Counting`], which forwards every call unchanged.

use std::collections::BTreeMap;

use netcore_base::codec::Writer;
use netcore_base::hash::fnv1a32;
use netcore_base::rng::Xoshiro128ss;
use netcore_lockstep::client::Client;
use netcore_lockstep::server::Server;
use netcore_lockstep::wire::{INPUTS, InputStorage, decode_inputs};
use netcore_lockstep::{ClientError, ServerError};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::{ConnId, LinkStats, MessageLink, Time};
use netcore_sim::{Simulation, Slot, StateCodec, Tick};

use crate::DstError;
use crate::node::{ClientLink, ClientModel, ServerLink, ServerModel, Verdict, model_error};

/// A histogram: value → occurrences.
pub type Histogram = BTreeMap<u32, u64>;

/// Adds one occurrence of `v`.
///
/// # Errors
/// [`DstError::MeterOverflow`]; nothing changes.
pub fn bump(h: &mut Histogram, v: u32) -> Result<(), DstError> {
    let n = h.entry(v).or_insert(0);
    *n = n.checked_add(1).ok_or(DstError::MeterOverflow)?;
    Ok(())
}

/// The FNV-1a 32 hash of `state` under `sim`'s state codec (PROTOCOL §Determinism
/// specification › State hash).
///
/// # Errors
/// `Model(code)` of the codec's refusal.
pub fn state_hash<S: Simulation>(sim: &S, state: &S::State) -> Result<u32, DstError> {
    let codec = sim.state_codec();
    let mut buf = vec![0_u8; codec.max_len()];
    let mut w = Writer::new(&mut buf);
    codec.encode(state, &mut w).map_err(|e| model_error(&e))?;
    let bytes = w.written().map_err(|e| model_error(&e))?;
    Ok(fnv1a32(bytes))
}

/// A link that forwards every call to `inner`, and hands each message `send` accepted to
/// `seen`.
#[derive(Debug)]
pub struct Counting<'l, L, F> {
    inner: &'l mut L,
    seen: F,
}

impl<'l, L, F> Counting<'l, L, F> {
    /// `inner`, observed by `seen`.
    pub const fn new(inner: &'l mut L, seen: F) -> Self {
        Self { inner, seen }
    }
}

impl<L: MessageLink, F: FnMut(&[u8])> MessageLink for Counting<'_, L, F> {
    type Peer = L::Peer;

    fn send(
        &mut self,
        peer: L::Peer,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        let r = self.inner.send(peer, reliability, msg);
        if r.is_ok() {
            (self.seen)(msg);
        }
        r
    }

    fn stats(&self, peer: L::Peer) -> Option<LinkStats> {
        self.inner.stats(peer)
    }

    fn unreliable_queued(&self, peer: L::Peer) -> bool {
        self.inner.unreliable_queued(peer)
    }

    fn close(
        &mut self,
        peer: L::Peer,
        reason: netcore_proto::link::ModelClose,
    ) -> Result<(), SendError> {
        self.inner.close(peer, reason)
    }

    fn send_shared(
        &mut self,
        peer: L::Peer,
        prefix: &[u8],
        body: &netcore_proto::link::SharedMessage,
    ) -> Result<Sent, SendError> {
        let r = self.inner.send_shared(peer, prefix, body);
        if r.is_ok() {
            let mut whole = prefix.to_vec();
            whole.extend_from_slice(body.bytes());
            (self.seen)(&whole);
        }
        r
    }
}

/// A lockstep server node.
pub struct ServerNode<S: Simulation> {
    /// The server.
    pub server: Server<S, ConnId>,
    /// A second instance of the server's sim, for the state hash.
    sim: S,
    /// The authoritative state's hash at each head an update left, when recorded.
    pub hashes: Option<BTreeMap<u32, u32>>,
    /// FATAL verdicts.
    pub fatal: u64,
}

impl<S: Simulation> core::fmt::Debug for ServerNode<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerNode")
            .field("head", &self.server.head())
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}

impl<S: Simulation> ServerNode<S> {
    /// A node around `server` and a second instance of its sim; with `record_hashes`, it keeps the state's hash at every head
    /// an update leaves (for a convergence check).
    #[must_use]
    pub fn new(server: Server<S, ConnId>, sim: S, record_hashes: bool) -> Self {
        Self {
            server,
            sim,
            hashes: record_hashes.then(BTreeMap::new),
            fatal: 0,
        }
    }
}

impl<S: Simulation> ServerModel for ServerNode<S> {
    fn join(
        &mut self,
        _now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        match self.server.join(peer, link) {
            Ok(_) => Ok(Verdict::Accepted),
            Err(ServerError::SessionFull) => Ok(Verdict::Fatal),
            Err(e) => Err(model_error(&e)),
        }
    }

    fn leave(&mut self, peer: ConnId) -> Result<(), DstError> {
        self.server.leave(peer).map_err(|e| model_error(&e))
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError> {
        match self.server.receive(now, peer, msg) {
            Ok(()) => Ok(Verdict::Accepted),
            Err(ServerError::Fatal(_)) => {
                self.fatal = self.fatal.wrapping_add(1);
                Ok(Verdict::Fatal)
            }
            Err(e) => Err(model_error(&e)),
        }
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ServerLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        self.server.update(now, link).map_err(|e| model_error(&e))?;
        if let (Some(hashes), Some(h)) = (self.hashes.as_mut(), self.server.head()) {
            hashes.insert(h.get(), state_hash(&self.sim, self.server.state())?);
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        self.server.next_deadline()
    }
}

/// The input a client's bot plays: its slot and the local tick it samples for.
pub type Sampler<I> = Box<dyn FnMut(Slot, Tick) -> I>;

/// A lockstep client node. It has no deadline of its own (module docs).
pub struct ClientNode<S: Simulation> {
    /// The client.
    pub client: Client<S>,
    /// A second instance of the client's sim, for decoding and hashing.
    sim: S,
    sample: Sampler<S::Input>,
    /// (confirmed tick, hash of the confirmed state) after every update, when recorded.
    pub log: Option<Vec<(u32, u32)>>,
    /// Inputs per Inputs message the link accepted.
    pub redundancy: Histogram,
    /// FATAL verdicts.
    pub fatal: u64,
}

impl<S: Simulation> core::fmt::Debug for ClientNode<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientNode")
            .field("confirmed", &self.client.confirmed_tick())
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}

impl<S: Simulation> ClientNode<S> {
    /// A node around `client` and a second instance of its sim, whose inputs come from
    /// `sample`; with `record_log`, it keeps its confirmed tick and state hash after every
    /// update.
    pub fn new(
        client: Client<S>,
        sim: S,
        sample: impl FnMut(Slot, Tick) -> S::Input + 'static,
        record_log: bool,
    ) -> Self {
        Self {
            client,
            sim,
            sample: Box::new(sample),
            log: record_log.then(Vec::new),
            redundancy: Histogram::new(),
            fatal: 0,
        }
    }
}

/// The number of inputs in an Inputs message, or `None` for any other message.
fn inputs_in<S: Simulation>(sim: &S, msg: &[u8]) -> Option<u32> {
    if msg.first() != Some(&INPUTS) {
        return None;
    }
    let mut storage = InputStorage::new(sim.neutral_input());
    decode_inputs(sim.input_codec(), msg, &mut storage)
        .ok()
        .and_then(|m| u32::try_from(m.inputs.len()).ok())
}

impl<S: Simulation> ClientModel for ClientNode<S> {
    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError> {
        match self.client.receive(now, msg) {
            Ok(()) => Ok(Verdict::Accepted),
            Err(ClientError::Fatal(_)) => {
                self.fatal = self.fatal.wrapping_add(1);
                Ok(Verdict::Fatal)
            }
            Err(e) => Err(model_error(&e)),
        }
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ClientLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        // Before the State the client samples nothing (it only advances its clock), so the
        // neutral input below is never played.
        let slot = self.client.slot();
        let neutral = self.sim.neutral_input();
        let mut counts: Vec<u32> = Vec::new();
        let mut undecoded = false;
        {
            let sim = &self.sim;
            let sample = &mut self.sample;
            let mut link = Counting::new(link, |msg: &[u8]| {
                if msg.first() == Some(&INPUTS) {
                    match inputs_in(sim, msg) {
                        Some(n) => counts.push(n),
                        None => undecoded = true,
                    }
                }
            });
            self.client
                .update(now, &mut link, |t| match slot {
                    Some(s) => sample(s, t),
                    None => neutral.clone(),
                })
                .map_err(|e| model_error(&e))?;
        }
        if undecoded {
            // The client's own Inputs failed the server's decoder: a port defect.
            return Err(DstError::SelfDecode);
        }
        for n in counts {
            bump(&mut self.redundancy, n)?;
        }
        if let Some(log) = self.log.as_mut()
            && let (Some(t), Ok(s)) = (self.client.confirmed_tick(), self.client.confirmed_state())
        {
            let h = state_hash(&self.sim, s)?;
            log.push((t.get(), h));
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        None
    }
}
