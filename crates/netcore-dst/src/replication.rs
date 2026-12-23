//! The replication model as DST nodes (C15 over C13 and C16; review M2-WP3 K): a
//! [`ServerModel`] around netcore-replication's server and a [`ClientModel`] around its
//! client, with the join-refusal policy in one place, so the bandwidth record (M2-WP5) and
//! later suites drive the same adapters as M2-WP3's session test.
//!
//! - A FATAL message (C15 › FATAL checks) is [`Verdict::Fatal`]: the driver closes that
//!   connection, and each node counts its FATAL verdicts.
//! - A refused join ([`join_verdict`]) is [`Verdict::Fatal`] for that one peer, and the
//!   server keeps no state for it, since its `join` is atomic.
//! - Any other model error ends the run as `Model(code)`.
//!
//! Each node logs every delivery as (time, first byte, length), so a run's digest covers
//! what each model was handed. Each client also counts the inputs in every Input message the
//! link accepted (the redundancy depth, C17; M2-WP5).

use std::collections::BTreeMap;

use netcore_base::codec::Reader;
use netcore_base::rng::Xoshiro128ss;
use netcore_base::runs::ItemCodec;
use netcore_proto::{ConnId, Time};
use netcore_replication::client::ReplicationClient;
use netcore_replication::server::ReplicationServer;
use netcore_replication::wire::{Entity, INPUT, World};
use netcore_replication::{ClientError, ServerError};
use netcore_sim::{Authoritative, Tick};

use crate::DstError;
use crate::lockstep::{Counting, Histogram, bump};
use crate::node::{ClientLink, ClientModel, ServerLink, ServerModel, Verdict, model_error};

/// One delivery as a node logs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The virtual time, in µs.
    pub at_us: u64,
    /// The server's peer (0 on a client).
    pub peer: u64,
    /// The message's first byte, `None` for an empty message.
    pub kind: Option<u8>,
    /// Its length.
    pub len: usize,
}

impl Delivery {
    fn of(now: Time, peer: u64, msg: &[u8]) -> Self {
        Self {
            at_us: now.as_micros(),
            peer,
            kind: msg.first().copied(),
            len: msg.len(),
        }
    }
}

/// The join-refusal policy: `HandlesExhausted` (the game's handle ceiling) and `Link` (the
/// Welcome refused) refuse that one peer, and the server keeps nothing for it; any other
/// error ends the run.
///
/// # Errors
/// The model's error other than a refusal, as [`model_error`].
pub fn join_verdict(e: ServerError) -> Result<Verdict, DstError> {
    match e {
        ServerError::HandlesExhausted | ServerError::Link(_) => Ok(Verdict::Fatal),
        e => Err(model_error(&e)),
    }
}

/// A replication server node.
pub struct ServerNode<G: Authoritative> {
    /// The server.
    pub server: ReplicationServer<G, ConnId>,
    /// The game's world after each tick, by tick, when recorded.
    pub worlds: Option<BTreeMap<u32, World>>,
    /// Every delivery.
    pub log: Vec<Delivery>,
    /// FATAL verdicts.
    pub fatal: u64,
}

impl<G: Authoritative> core::fmt::Debug for ServerNode<G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerNode")
            .field("tick", &self.server.tick())
            .field("log", &self.log.len())
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}

impl<G: Authoritative> ServerNode<G> {
    /// A node around `server`; with `record_worlds`, it keeps the game's world after every
    /// tick (for a convergence check).
    #[must_use]
    pub fn new(server: ReplicationServer<G, ConnId>, record_worlds: bool) -> Self {
        Self {
            server,
            worlds: record_worlds.then(BTreeMap::new),
            log: Vec::new(),
            fatal: 0,
        }
    }
}

/// The game's entities as a [`World`].
///
/// # Errors
/// `Model(code)` of the `SimError` for an entity whose field count is outside `1..=31`.
pub fn game_world<G: Authoritative>(game: &G) -> Result<World, DstError> {
    game.entities()
        .map(|(id, e)| {
            Entity::new(e.kind, e.fields)
                .map(|e| (id, e))
                .map_err(|e| model_error(&e))
        })
        .collect()
}

impl<G: Authoritative> ServerModel for ServerNode<G> {
    fn join(
        &mut self,
        _now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        match self.server.join(peer, link) {
            Ok(_) => Ok(Verdict::Accepted),
            Err(e) => join_verdict(e),
        }
    }

    fn leave(&mut self, peer: ConnId) -> Result<(), DstError> {
        self.server.leave(peer).map_err(|e| model_error(&e))
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError> {
        self.log.push(Delivery::of(now, peer.get(), msg));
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
        let before = self.server.tick();
        self.server.update(now, link).map_err(|e| model_error(&e))?;
        // The driver runs the model at each deadline, so an update runs at most one tick
        // unless the driver stalled; the world recorded is the newest tick's.
        if let (Some(worlds), Some(t)) = (self.worlds.as_mut(), self.server.tick())
            && Some(t) != before
        {
            worlds.insert(t.get(), game_world(self.server.game())?);
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        self.server.next_deadline()
    }
}

/// A replication client node; `sample` gives the client's n-th input (n from 0).
pub struct ClientNode<C: ItemCodec> {
    /// The client.
    pub client: ReplicationClient<C>,
    sample: Box<dyn FnMut(u32) -> C::Item>,
    inputs: u32,
    /// Every delivery.
    pub log: Vec<Delivery>,
    /// Inputs per Input message the link accepted.
    pub redundancy: Histogram,
    /// FATAL verdicts.
    pub fatal: u64,
    /// The render delay in ticks when the node renders ([`ClientNode::rendering`]).
    render_delay_ticks: Option<u32>,
    /// When the newest snapshot tick arrived.
    latest_at: Option<(Tick, Time)>,
}

/// TS's interpolation delay with no jitter: `min(30, max(e, e + 2 × 0 + 1))` ticks for a
/// snapshot every `e` ticks (`ReplicationClient.render`); 3 at the reference sessions' 2.
#[must_use]
pub fn ts_render_delay_ticks(snapshot_every_ticks: u32) -> u32 {
    // min(30, e + 1) without an overflowing add.
    snapshot_every_ticks.min(29).wrapping_add(1)
}

/// The view tick a rendering client sends at `now`, in 1/256 ticks (M2-WP5 review F6): the
/// newest snapshot's tick, plus the time since it arrived at the session's tick rate, less
/// the render delay, as TS's `render` targets it (`(now + offset) ÷ step − delay`, with the
/// snapshot's arrival standing in for TS's clock offset). It is 0 while that is still
/// before tick 0: TS clamps a negative render tick to 0 (`Math.max(0, …)`).
///
/// # Errors
/// [`DstError::TimeOverflow`].
pub fn render_view_tick_256(
    latest: Tick,
    arrived: Time,
    now: Time,
    tick_rate_hz: u32,
    delay_ticks: u32,
) -> Result<u32, DstError> {
    let elapsed = now
        .as_micros()
        .checked_sub(arrived.as_micros())
        .ok_or(DstError::TimeOverflow)?;
    let since_256 = u128::from(elapsed)
        .checked_mul(u128::from(tick_rate_hz))
        .and_then(|v| v.checked_mul(256))
        .ok_or(DstError::TimeOverflow)?
        / 1_000_000;
    let at = (u128::from(latest.get()) << 8)
        .checked_add(since_256)
        .ok_or(DstError::TimeOverflow)?;
    let Some(v) = at.checked_sub(u128::from(delay_ticks) << 8) else {
        return Ok(0);
    };
    u32::try_from(v).map_err(|_| DstError::TimeOverflow)
}

/// The `count` of an Input message (its header: type, `newestSeq`, `count`), or `None` for
/// any other message or a header that does not parse. An observation of the client's own
/// bytes, not a decoder of untrusted input.
fn inputs_in(msg: &[u8]) -> Option<u32> {
    let (&kind, body) = msg.split_first()?;
    if kind != INPUT {
        return None;
    }
    let mut r = Reader::new(body);
    r.read_var_u32().ok()?;
    r.read_var_u32().ok()
}

impl<C: ItemCodec> ClientNode<C> {
    /// The node, rendering: before each update it sets the client's view tick to what a TS
    /// client rendering `delay_ticks` behind sends ([`render_view_tick_256`]), so its Inputs
    /// are a rendering client's size (M2-WP5 review F6). Without it the client sends 0.
    #[must_use]
    pub const fn rendering(mut self, delay_ticks: u32) -> Self {
        self.render_delay_ticks = Some(delay_ticks);
        self
    }
}

impl<C: ItemCodec> core::fmt::Debug for ClientNode<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientNode")
            .field("inputs", &self.inputs)
            .field("log", &self.log.len())
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}

impl<C: ItemCodec> ClientNode<C> {
    /// A node around `client`, whose inputs come from `sample`.
    pub fn new(client: ReplicationClient<C>, sample: impl FnMut(u32) -> C::Item + 'static) -> Self {
        Self {
            client,
            sample: Box::new(sample),
            inputs: 0,
            log: Vec::new(),
            redundancy: Histogram::new(),
            fatal: 0,
            render_delay_ticks: None,
            latest_at: None,
        }
    }
}

impl<C: ItemCodec> ClientModel for ClientNode<C> {
    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError> {
        self.log.push(Delivery::of(now, 0, msg));
        let before = self.client.latest_tick();
        match self.client.receive(now, msg) {
            Ok(()) => {
                if let Some(t) = self.client.latest_tick()
                    && Some(t) != before
                {
                    self.latest_at = Some((t, now));
                }
                Ok(Verdict::Accepted)
            }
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
        let Some(welcome) = self.client.welcome() else {
            return Ok(());
        };
        if let (Some(delay), Some((t, at))) = (self.render_delay_ticks, self.latest_at) {
            let v = render_view_tick_256(t, at, now, welcome.tick_rate.get(), delay)?;
            self.client.set_view_tick_256(v);
        }
        let (sample, inputs) = (&mut self.sample, &mut self.inputs);
        let mut counts: Vec<u32> = Vec::new();
        let mut undecoded = false;
        {
            let mut link = Counting::new(link, |msg: &[u8]| {
                if msg.first() == Some(&INPUT) {
                    match inputs_in(msg) {
                        Some(n) => counts.push(n),
                        None => undecoded = true,
                    }
                }
            });
            self.client
                .update(now, &mut link, || {
                    let n = *inputs;
                    *inputs = inputs.wrapping_add(1);
                    sample(n)
                })
                .map_err(|e| model_error(&e))?;
        }
        if undecoded {
            // The client's own Input did not parse: a port defect.
            return Err(DstError::SelfDecode);
        }
        for n in counts {
            bump(&mut self.redundancy, n)?;
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        self.client.next_deadline()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_render_tick_trails_the_newest_snapshot_by_the_delay() {
        assert_eq!(ts_render_delay_ticks(2), 3);
        assert_eq!(ts_render_delay_ticks(40), 30);
        let t = |n| Tick::new(n).unwrap();
        let us = Time::from_micros;
        // Tick 100 arrived at 1 s; 8,333 us later, at 60 Hz, is half a tick on: 100.5 − 3.
        assert_eq!(
            render_view_tick_256(t(100), us(1_000_000), us(1_008_333), 60, 3),
            Ok(97 * 256 + 127)
        );
        assert_eq!(
            render_view_tick_256(t(2), us(0), us(0), 60, 3),
            Ok(0),
            "before tick 0"
        );
        assert_eq!(
            render_view_tick_256(t(2), us(5), us(4), 60, 3),
            Err(DstError::TimeOverflow),
            "a backward clock"
        );
    }
}
