//! The replication client under wire v2 (docs/m2/CONTRACTS.md C15v2; PROTOCOL v2 P.8, P.13).
//! Security-class (docs/m2/PLAN.md §3.1): it applies what [`crate::wire`] returns from server
//! bytes. Owned by M2-WP16.
//!
//! Beside v1's client. What this one adds:
//! - **Welcome's checks:** a foreign `simId`, or a world cap above this client's own, closes
//!   `incompatible` before any snapshot is applied or any prediction stepped.
//! - **A view per sampled input,** fixed when the input is created, under P.8's steady rule:
//!   exactly 256 per input, but for one change in any 16.
//! - **The stall:** `stalled` after 5,000 ms with no new snapshot, or for a view too far from its
//!   ack to encode.
//! - **Prediction, interpolation** (TS's `render`), all in integers: this crate's determinism
//!   profile bans floats. Time is held in TS's clock's exact unit, µs × tick rate, in which a
//!   tick is 10⁶; the render tick is Q16, and a rendered field Q16.
//!
//! Once it has closed, nothing more is read, sampled or sent; each message then is counted.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use netcore_base::codec::Writer;
use netcore_base::runs::ItemCodec;
use netcore_proto::conn::Reliability;
use netcore_proto::link::ModelClose;
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{MessageLink, MonotonicGuard, Time};
use netcore_sim::{EntityId, SimError, Tick};

use super::{ClientConfig, ClientError, ClientStats, MAX_HELD_ENTITIES};
use crate::clock::StepClock;
use crate::history::TickRing;
use crate::wire::{
    INPUTS_PER_PACKET, InputV2Fields, MAX_INPUT_SEQ, SIM_ID_LEN, ServerMessageV2, SnapshotMsg,
    WelcomeV2, WireError, World, decode_server_message_v2, encode_input_v2,
};
use crate::{MAX_INTERPOLATION_TICKS, bump, len64};

/// The smallest world history of a v2 client, in ticks (M2-E23; the maintainer's ruling of 2026-11-10). A client
/// holds each world it applied until it applies a Snapshot whose tick is congruent to it modulo this. A server
/// builds on a world the client acknowledged while no Snapshot on that slot has been sent; a client holding worlds
/// for less would drop those Snapshots (`missing_baseline`) until it closed `stalled`.
pub const MIN_WORLD_HISTORY: u32 = 128;

/// The most entities a v2 client's world may hold: [`MAX_HELD_ENTITIES`] over [`MIN_WORLD_HISTORY`].
pub const MAX_WORLD_ENTITIES_V2: u32 = 8_192;

/// P.8's stall, in µs.
pub const SNAPSHOT_STALL_US: u64 = 5_000_000;
/// The steady rule: at most one change of the claimed view in any 16 consecutive inputs.
const VIEW_CHANGE_SPACING: u32 = 16;
/// TS's `TIMELINE_LENGTH`: the snapshots `render` picks from.
const TIMELINE_LENGTH: usize = 32;
/// One tick in the clock's unit, µs × tick rate.
const TICK_UNIT: i128 = 1_000_000;
/// One in Q16.
const Q16: i64 = 1 << 16;
/// As [`Q16`], for the clock's arithmetic.
const Q16_WIDE: i128 = 1 << 16;
/// TS's render clock snaps to its target past 10 ticks.
const SNAP_Q16: u64 = 10 << 16;
/// TS bends time by at most 10%: ⌊0.1 × 2¹⁶⌋.
const MAX_BEND_Q16: i64 = 6553;
/// As [`MAX_BEND_Q16`], below.
const MIN_BEND_Q16: i64 = -6553;

/// The client's model of its own entity: a game's prediction (TS's `PredictionModel`).
pub trait Predictor<I> {
    /// The predicted subset, such as the local avatar.
    type State;
    /// Extracts the predicted subset from an authoritative world, if it holds it.
    fn of_world(&self, world: &World) -> Option<Self::State>;
    /// Must mirror the server's `apply_input` and `step` for this subset.
    ///
    /// # Errors
    /// A sim fault: it stays local (resilience.md §3). The branch is discarded, and prediction
    /// restarts from the next snapshot.
    fn apply(&self, state: &mut Self::State, input: &I) -> Result<(), SimError>;
}

/// A client that predicts nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoPrediction;

impl<I> Predictor<I> for NoPrediction {
    type State = ();

    fn of_world(&self, _: &World) -> Option<()> {
        None
    }

    fn apply(&self, _: &mut (), _: &I) -> Result<(), SimError> {
        Ok(())
    }
}

/// One rendered entity: its fields interpolated, each in Q16.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedEntity {
    /// The entity.
    pub id: EntityId,
    /// Its type.
    pub kind: u32,
    /// Its fields × 2¹⁶.
    pub values_q16: Vec<i64>,
}

/// What the Welcome started.
#[derive(Clone, Copy, Debug)]
struct Started {
    welcome: WelcomeV2,
    clock: StepClock,
}

/// One unacknowledged input, with its view fixed in every copy (P.8).
#[derive(Clone, Debug)]
struct Pending<I> {
    seq: u32,
    input: I,
    view: Option<i64>,
}

/// The render clock's state (TS's `render`), with its gauges' sources.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RenderClock {
    /// TS's `serverOffset`: a decaying maximum of tick time less arrival time, in µs × rate.
    offset: Option<i128>,
    offset_at: Option<Time>,
    /// TS's `jitterTicks`, in 1/256 ticks.
    jitter_256: i64,
    /// The render tick, Q16; `None` before the first sample.
    render_q16: Option<i64>,
    render_at: Option<Time>,
}

/// The replication client under wire v2, generic over the game's input codec and its prediction.
#[derive(Debug)]
pub struct ReplicationClientV2<C: ItemCodec, M: Predictor<C::Item> = NoPrediction> {
    config: ClientConfig<C>,
    sim_id: [u8; SIM_ID_LEN],
    predictor: M,
    guard: MonotonicGuard,
    started: Option<Started>,
    closed: Option<ModelClose>,
    worlds: TickRing<World>,
    empty: World,
    latest_tick: Option<Tick>,
    ack_tick: Option<Tick>,
    /// When the newest snapshot was applied, or the Welcome before one (P.8's stall).
    last_new_at: Option<Time>,
    seq: Option<u32>,
    pending: VecDeque<Pending<C::Item>>,
    last_processed_seq: Option<u32>,
    /// The view of the newest input.
    claimed: Option<i64>,
    inputs_since_change: u32,
    timeline: VecDeque<Tick>,
    clock: RenderClock,
    predicted: Option<M::State>,
    stats: ClientStats,
    buf: Vec<u8>,
}

impl<C: ItemCodec, M: Predictor<C::Item>> ReplicationClientV2<C, M> {
    /// A client running the game `sim_id` under `config`, waiting for the Welcome.
    ///
    /// # Errors
    /// [`ClientError::Config`], as v1's `new`, and for a world history under [`MIN_WORLD_HISTORY`].
    pub fn new(
        config: ClientConfig<C>,
        sim_id: [u8; SIM_ID_LEN],
        predictor: M,
    ) -> Result<Self, ClientError> {
        if config.world_history() < MIN_WORLD_HISTORY {
            return Err(ClientError::Config);
        }
        let held = u64::from(config.world_history())
            .checked_mul(u64::from(config.max_world_entities().get()))
            .ok_or(ClientError::Config)?;
        if held > MAX_HELD_ENTITIES {
            return Err(ClientError::Config);
        }
        let worlds = TickRing::new(config.world_history()).ok_or(ClientError::Config)?;
        Ok(Self {
            config,
            sim_id,
            predictor,
            guard: MonotonicGuard::new(),
            started: None,
            closed: None,
            worlds,
            empty: World::new(),
            latest_tick: None,
            ack_tick: None,
            last_new_at: None,
            seq: None,
            pending: VecDeque::new(),
            last_processed_seq: None,
            claimed: None,
            inputs_since_change: VIEW_CHANGE_SPACING,
            timeline: VecDeque::new(),
            clock: RenderClock::default(),
            predicted: None,
            stats: ClientStats::default(),
            buf: vec![0; MAX_UNRELIABLE],
        })
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> ClientStats {
        self.stats
    }

    /// The Welcome, once accepted.
    #[must_use]
    pub fn welcome(&self) -> Option<WelcomeV2> {
        self.started.map(|s| s.welcome)
    }

    /// The reason this client closed the connection, if it has.
    #[must_use]
    pub const fn closed(&self) -> Option<ModelClose> {
        self.closed
    }

    /// The newest snapshot tick applied.
    #[must_use]
    pub const fn latest_tick(&self) -> Option<Tick> {
        self.latest_tick
    }

    /// The newest snapshot tick the client acknowledges.
    #[must_use]
    pub const fn ack_tick(&self) -> Option<Tick> {
        self.ack_tick
    }

    /// The newest input sequence number the server has reported applied.
    #[must_use]
    pub const fn last_processed_seq(&self) -> Option<u32> {
        self.last_processed_seq
    }

    /// Unacknowledged inputs held.
    #[must_use]
    pub fn pending_inputs(&self) -> usize {
        self.pending.len()
    }

    /// The newest world.
    #[must_use]
    pub fn world(&self) -> &World {
        self.latest_tick
            .and_then(|t| self.worlds.get(t))
            .unwrap_or(&self.empty)
    }

    /// The world at snapshot tick `tick`, if held.
    #[must_use]
    pub fn world_at(&self, tick: Tick) -> Option<&World> {
        self.worlds.get(tick)
    }

    /// The predicted state: the newest snapshot's, with every unacknowledged input replayed.
    #[must_use]
    pub const fn predicted(&self) -> Option<&M::State> {
        self.predicted.as_ref()
    }

    /// The view the newest input claims, in 1/256 ticks; `None` before one has a view.
    #[must_use]
    pub const fn claimed_view_256(&self) -> Option<i64> {
        self.claimed
    }

    /// When `update` next has work: the next tick or the stall, whichever is first. `None`
    /// before the Welcome and once closed.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        if self.closed.is_some() {
            return None;
        }
        let s = self.started?;
        if !s.clock.started() {
            return Some(self.guard.last().unwrap_or(Time::ZERO));
        }
        let stall = self
            .last_new_at
            .and_then(|t| t.checked_add_micros(SNAPSHOT_STALL_US).ok());
        s.clock.next_due().into_iter().chain(stall).min()
    }

    /// Prepares for a new connection, a rejoin or after a supersede (SPEC §7 M2 › Supersede):
    /// the unacknowledged-input ledger goes, and with it everything that belonged to the old
    /// connection. Inputs start again from sequence 0, viewless until a snapshot arrives; the
    /// counters stay.
    pub fn rejoin(&mut self) {
        self.started = None;
        self.closed = None;
        self.worlds.clear();
        self.latest_tick = None;
        self.ack_tick = None;
        self.last_new_at = None;
        self.seq = None;
        self.pending.clear();
        self.last_processed_seq = None;
        self.claimed = None;
        self.inputs_since_change = VIEW_CHANGE_SPACING;
        self.timeline.clear();
        self.clock = RenderClock::default();
        self.predicted = None;
    }

    fn close<L: MessageLink<Peer = ()>>(&mut self, link: &mut L, reason: ModelClose) {
        self.closed = Some(reason);
        if link.close((), reason).is_err() {
            bump(&mut self.stats.close_refused, 1);
        }
    }

    /// One delivery from the server, under P.8 and C15's pinned Snapshot order.
    ///
    /// # Errors
    /// [`ClientError::Backward`]; [`ClientError::Fatal`] for a message the client does not
    /// accept, after which the driver closes `protocol_violation` (`model`). Nothing changes on
    /// an error: the apply is atomic. A foreign `simId` or a cap above this client's own is
    /// `Ok`, having closed the connection `incompatible`.
    pub fn receive<L: MessageLink<Peer = ()>>(
        &mut self,
        now: Time,
        msg: &[u8],
        link: &mut L,
    ) -> Result<(), ClientError> {
        self.guard.check(now)?;
        if self.closed.is_some() {
            bump(&mut self.stats.dropped_after_close, 1);
            self.guard.advance(now)?;
            return Ok(());
        }
        match decode_server_message_v2(msg).map_err(ClientError::Fatal)? {
            ServerMessageV2::Welcome(welcome) => {
                if welcome.sim_id != self.sim_id
                    || welcome.max_world_entities > self.config.max_world_entities()
                {
                    self.close(link, ModelClose::Incompatible);
                } else {
                    self.started = Some(Started {
                        welcome,
                        clock: StepClock::new(welcome.tick_rate),
                    });
                    self.last_new_at = Some(now);
                }
            }
            ServerMessageV2::Snapshot(s) => match self.started {
                None => bump(&mut self.stats.snapshots_before_welcome, 1),
                Some(started) => self.on_snapshot(now, started.welcome, s)?,
            },
        }
        self.guard.advance(now)?;
        Ok(())
    }

    fn on_snapshot(
        &mut self,
        now: Time,
        welcome: WelcomeV2,
        s: SnapshotMsg<'_>,
    ) -> Result<(), ClientError> {
        let (h, body) = s.header().map_err(ClientError::Fatal)?;
        if self.worlds.get(h.tick).is_some() {
            bump(&mut self.stats.snapshots_held, 1);
            return Ok(());
        }
        let history = u64::from(self.config.world_history());
        if self
            .latest_tick
            .is_some_and(|l| u64::from(h.tick.get()).wrapping_add(history) <= u64::from(l.get()))
        {
            bump(&mut self.stats.snapshots_stale, 1);
            return Ok(());
        }
        let base = match h.baseline {
            None => &self.empty,
            Some(b) => {
                let Some(base) = self.worlds.get(b) else {
                    bump(&mut self.stats.missing_baseline, 1);
                    return Ok(());
                };
                base
            }
        };
        let world = body
            .apply_v2(base, self.config.schema(), welcome.max_world_entities.get())
            .map_err(ClientError::Fatal)?;
        let clock = sampled(&self.clock, h.tick, now, welcome)?;
        // Unreachable after the stale check above, as v1's; the drop is counted the same way.
        if self.worlds.set(h.tick, world).is_err() {
            bump(&mut self.stats.snapshots_stale, 1);
            return Ok(());
        }
        self.clock = clock;
        bump(&mut self.stats.snapshots_received, 1);
        if self.ack_tick.is_none_or(|a| h.tick > a) {
            self.ack_tick = Some(h.tick);
        }
        self.insert_timeline(h.tick);
        if self.latest_tick.is_some_and(|l| h.tick <= l) {
            return Ok(());
        }
        self.latest_tick = Some(h.tick);
        self.last_new_at = Some(now);
        if let Some(s) = h.last_processed_seq
            && self.last_processed_seq.is_none_or(|l| s > l)
        {
            self.last_processed_seq = Some(s);
        }
        if let Some(l) = self.last_processed_seq {
            self.pending.retain(|p| p.seq > l);
        }
        self.stats.prediction_depth = len64(self.pending.len());
        self.reconcile(h.tick);
        Ok(())
    }

    /// Replays the unacknowledged inputs on the newest world (TS's reconciliation).
    fn reconcile(&mut self, tick: Tick) {
        let reconciled = self
            .worlds
            .get(tick)
            .and_then(|w| self.predictor.of_world(w));
        self.predicted = reconciled.and_then(|mut state| {
            bump(&mut self.stats.reconciliations, 1);
            for p in &self.pending {
                if self.predictor.apply(&mut state, &p.input).is_err() {
                    bump(&mut self.stats.prediction_faults, 1);
                    return None;
                }
            }
            Some(state)
        });
    }

    fn insert_timeline(&mut self, tick: Tick) {
        let at = self
            .timeline
            .iter()
            .rposition(|t| *t <= tick)
            .map_or(0, |i| i.wrapping_add(1));
        self.timeline.insert(at, tick);
        if self.timeline.len() > TIMELINE_LENGTH {
            self.timeline.pop_front();
        }
    }

    /// Runs every tick due at `now`: samples one input per tick, each with its view, and sends
    /// one Input with the newest 16. A refused send is counted. Before anything else, a stall
    /// closes the connection `stalled`, and so does a view too far from its ack to encode; a
    /// closed client does nothing.
    ///
    /// The Input is built before anything commits, so an error changes nothing in the client;
    /// the inputs `sample` returned for that call are then discarded.
    ///
    /// # Errors
    /// [`ClientError::Backward`]; [`ClientError::NotStarted`] before the Welcome;
    /// [`ClientError::SeqExhausted`]; [`ClientError::Encode`]; [`ClientError::TimeOverflow`].
    pub fn update<L: MessageLink<Peer = ()>>(
        &mut self,
        now: Time,
        link: &mut L,
        mut sample: impl FnMut() -> C::Item,
    ) -> Result<(), ClientError> {
        self.guard.check(now)?;
        if self.closed.is_some() {
            self.guard.advance(now)?;
            return Ok(());
        }
        let started = self.started.ok_or(ClientError::NotStarted)?;
        if let Some(t) = self.last_new_at
            && now.micros_since(t)? >= SNAPSHOT_STALL_US
        {
            self.guard.advance(now)?;
            self.close(link, ModelClose::Stalled);
            return Ok(());
        }
        let (steps, tick_clock) = started.clock.advance(now)?;
        let clock = rendered(&self.clock, now, started.welcome)?;
        if steps == 0 {
            self.guard.advance(now)?;
            self.commit_clocks(tick_clock, clock, started.welcome);
            return Ok(());
        }
        let fresh: Vec<C::Item> = (0..steps).map(|_| sample()).collect();
        let newest = match self.seq {
            None => u64::from(steps).wrapping_sub(1),
            Some(s) => u64::from(s).wrapping_add(u64::from(steps)),
        };
        let newest = u32::try_from(newest)
            .ok()
            .filter(|&n| n <= MAX_INPUT_SEQ)
            .ok_or(ClientError::SeqExhausted)?;
        let first = newest
            .checked_add(1)
            .and_then(|n| n.checked_sub(steps))
            .ok_or(ClientError::SeqExhausted)?;

        // Each new input's view, under the steady rule. A client with no snapshot has none.
        let target = clock.render_q16.map(|r| r.div_euclid(Q16 / 256));
        let mut claimed = self.claimed;
        let mut since = self.inputs_since_change;
        let mut views: Vec<Option<i64>> = Vec::with_capacity(fresh.len());
        // A catch-up's inputs are one tick apart, and the newest is the one at the target (TS
        // gives them all one target, so the view of the last reads up to 7 ticks ahead).
        for behind in (0..steps).rev() {
            since = since.wrapping_add(1).min(VIEW_CHANGE_SPACING);
            claimed = target.map(|newest| {
                let actual = newest.wrapping_sub(i64::from(behind).wrapping_mul(256));
                let Some(prev) = claimed else {
                    return actual;
                };
                let next = prev.wrapping_add(256);
                if actual.abs_diff(next) >= 256 && since >= VIEW_CHANGE_SPACING {
                    since = 0;
                    actual
                } else {
                    next
                }
            });
            views.push(claimed);
        }

        // The newest inputs of the buffer as this call leaves it.
        let cap = u64::from(self.config.max_pending_inputs().get());
        let total = len64(self.pending.len()).wrapping_add(u64::from(steps));
        let n = len64(INPUTS_PER_PACKET).min(cap).min(total);
        let n = usize::try_from(n).map_err(|_| ClientError::Config)?;
        let mut recent: Vec<(C::Item, Option<i64>)> = self
            .pending
            .iter()
            .map(|p| (&p.input, p.view))
            .chain(fresh.iter().zip(views.iter().copied()))
            .rev()
            .take(n)
            .map(|(i, v)| (i.clone(), v))
            .collect();
        recent.reverse();
        let (inputs, recent_views): (Vec<C::Item>, Vec<Option<i64>>) = recent.into_iter().unzip();
        let mut w = Writer::new(&mut self.buf);
        let encoded = encode_input_v2(
            self.config.input_codec(),
            &mut w,
            &InputV2Fields {
                newest_seq: newest,
                inputs: &inputs,
                ack: self.ack_tick,
                views: &recent_views,
            },
        );
        match encoded {
            Ok(()) => {}
            Err(WireError::ViewRun) => {
                self.guard.advance(now)?;
                self.close(link, ModelClose::Stalled);
                return Ok(());
            }
            Err(WireError::Codec(e)) => return Err(ClientError::Encode(e)),
            Err(_) => {
                return Err(ClientError::Encode(
                    netcore_base::codec::CodecError::OutOfRange,
                ));
            }
        }
        let msg = w.written().map_err(ClientError::Encode)?;

        // Commit.
        self.guard.advance(now)?;
        if let Some(s) = self.started.as_mut() {
            s.clock = tick_clock;
        }
        self.clock = clock;
        self.stats.interpolation_delay_ticks = delay_gauge(&self.clock, started.welcome);
        self.claimed = claimed;
        self.inputs_since_change = since;
        for ((k, input), view) in (0_u32..).zip(fresh).zip(views) {
            if let Some(state) = self.predicted.as_mut()
                && self.predictor.apply(state, &input).is_err()
            {
                bump(&mut self.stats.prediction_faults, 1);
                self.predicted = None;
            }
            self.pending.push_back(Pending {
                seq: first.wrapping_add(k),
                input,
                view,
            });
            if len64(self.pending.len()) > cap {
                self.pending.pop_front();
                bump(&mut self.stats.inputs_evicted, 1);
            }
        }
        self.stats.prediction_depth = len64(self.pending.len());
        self.seq = Some(newest);
        if link.send((), Reliability::Unreliable, msg).is_err() {
            bump(&mut self.stats.unreliable_refused, 1);
        }
        Ok(())
    }

    fn commit_clocks(&mut self, tick_clock: StepClock, clock: RenderClock, welcome: WelcomeV2) {
        if let Some(s) = self.started.as_mut() {
            s.clock = tick_clock;
        }
        self.clock = clock;
        self.stats.interpolation_delay_ticks = delay_gauge(&self.clock, welcome);
    }

    /// The interpolated world at `now` (TS's `render`), each field linear between the two
    /// snapshots around the render tick. Empty before a snapshot and once closed.
    ///
    /// # Errors
    /// [`ClientError::Backward`]; [`ClientError::TimeOverflow`].
    pub fn render(&mut self, now: Time) -> Result<Vec<RenderedEntity>, ClientError> {
        self.render_with(now, |_, a, b, t, out| {
            for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
                let (x, y) = (i64::from(*x), i64::from(*y));
                // |y − x| < 2³² and t ≤ 2¹⁶, so nothing wraps.
                *o = x
                    .wrapping_mul(Q16)
                    .wrapping_add(y.wrapping_sub(x).wrapping_mul(i64::from(t)));
            }
        })
    }

    /// As [`Self::render`], with a per-type blend (an angle's wrap, say): `blend(kind, a, b,
    /// t_q16, out)` writes each field × 2¹⁶, `t_q16` in `0..65536`.
    ///
    /// # Errors
    /// As [`Self::render`].
    pub fn render_with(
        &mut self,
        now: Time,
        mut blend: impl FnMut(u32, &[i32], &[i32], u32, &mut [i64]),
    ) -> Result<Vec<RenderedEntity>, ClientError> {
        self.guard.check(now)?;
        let Some(started) = self.started.filter(|_| self.closed.is_none()) else {
            self.guard.advance(now)?;
            return Ok(Vec::new());
        };
        let clock = rendered(&self.clock, now, started.welcome)?;
        self.guard.advance(now)?;
        self.clock = clock;
        self.stats.interpolation_delay_ticks = delay_gauge(&self.clock, started.welcome);
        let Some(render) = clock.render_q16 else {
            return Ok(Vec::new());
        };
        // The timeline's newest snapshot at or before the render tick, the one after it, and
        // before the first, the first, held still.
        let held: Vec<Tick> = self
            .timeline
            .iter()
            .copied()
            .filter(|t| self.worlds.get(*t).is_some())
            .collect();
        let at_or_before = held
            .iter()
            .rposition(|t| i64::from(t.get()).wrapping_mul(Q16) <= render);
        let a = at_or_before.unwrap_or(0);
        let Some(&a_tick) = held.get(a) else {
            return Ok(Vec::new());
        };
        let b_tick = at_or_before
            .and_then(|i| held.get(i.wrapping_add(1)))
            .copied();
        if at_or_before.is_some() && b_tick.is_none() {
            bump(&mut self.stats.held_frames, 1);
        }
        let t_q16 = b_tick.map_or(0, |b| {
            let span = i64::from(b.get()).wrapping_sub(i64::from(a_tick.get()));
            let into = render.wrapping_sub(i64::from(a_tick.get()).wrapping_mul(Q16));
            u32::try_from(into.checked_div(span).unwrap_or(0)).unwrap_or(0)
        });
        let Some(wa) = self.worlds.get(a_tick) else {
            return Ok(Vec::new());
        };
        let wb = b_tick.and_then(|b| self.worlds.get(b));
        let mut out = Vec::with_capacity(wa.len());
        for (id, ea) in wa.iter() {
            let mut values = vec![0_i64; ea.fields().len()];
            match wb
                .and_then(|w| w.get(id))
                .filter(|eb| eb.kind() == ea.kind())
            {
                Some(eb) => blend(ea.kind(), ea.fields(), eb.fields(), t_q16, &mut values),
                None => {
                    for (o, x) in values.iter_mut().zip(ea.fields()) {
                        *o = i64::from(*x).wrapping_mul(Q16);
                    }
                }
            }
            out.push(RenderedEntity {
                id,
                kind: ea.kind(),
                values_q16: values,
            });
        }
        Ok(out)
    }
}

/// The delay the render clock runs behind its target, 1/256 ticks: TS's `min(30, max(e, e + 2 ×
/// jitter + 1))`.
fn delay_256(clock: &RenderClock, welcome: WelcomeV2) -> i64 {
    let every = i64::from(welcome.snapshot_every_ticks.get()).wrapping_mul(256);
    let wanted = every
        .wrapping_add(clock.jitter_256.wrapping_mul(2))
        .wrapping_add(256);
    wanted
        .max(every)
        .min(i64::from(MAX_INTERPOLATION_TICKS).wrapping_mul(256))
}

/// The delay as the gauge shows it: rounded up to whole ticks, of a delay TS reports as a
/// fraction. Between 0 and 30, so it always fits.
fn delay_gauge(clock: &RenderClock, welcome: WelcomeV2) -> u64 {
    delay_256(clock, welcome)
        .wrapping_add(255)
        .div_euclid(256)
        .unsigned_abs()
}

/// `now` in the clock's unit.
fn now_units(now: Time, welcome: WelcomeV2) -> i128 {
    // Below 2⁷⁴: a u64 of µs × at most 1000.
    i128::from(now.as_micros()).wrapping_mul(i128::from(welcome.tick_rate.get()))
}

/// TS's `DecayingMax(20)`: the offset falls 20 ms per second, 1/50 of elapsed time.
fn decayed(
    clock: &RenderClock,
    now: Time,
    welcome: WelcomeV2,
) -> Result<Option<i128>, ClientError> {
    let (Some(v), Some(at)) = (clock.offset, clock.offset_at) else {
        return Ok(None);
    };
    let elapsed = i128::from(now.micros_since(at)?);
    let fall = elapsed
        .wrapping_mul(i128::from(welcome.tick_rate.get()))
        .wrapping_div(50);
    Ok(Some(v.wrapping_sub(fall)))
}

/// The clock after a snapshot of `tick` arrives at `now`.
fn sampled(
    clock: &RenderClock,
    tick: Tick,
    now: Time,
    welcome: WelcomeV2,
) -> Result<RenderClock, ClientError> {
    let sample = i128::from(tick.get())
        .wrapping_mul(TICK_UNIT)
        .wrapping_sub(now_units(now, welcome));
    let offset = decayed(clock, now, welcome)?.map_or(sample, |c| c.max(sample));
    // ×256 of a value below 2⁷⁴, so nothing wraps; a lateness past an i64 is a clock this
    // client cannot use, reported as the overflow it is.
    let lateness = offset
        .wrapping_sub(sample)
        .wrapping_mul(256)
        .wrapping_div(TICK_UNIT);
    let lateness = i64::try_from(lateness).map_err(|_| ClientError::TimeOverflow)?;
    Ok(RenderClock {
        offset: Some(offset),
        offset_at: Some(now),
        jitter_256: clock
            .jitter_256
            .wrapping_mul(9)
            .wrapping_add(lateness)
            .wrapping_div(10),
        ..*clock
    })
}

/// The clock with its render tick advanced to `now`: it converges on its target by bending time
/// up to ±10%, and snaps past 10 ticks (TS's `render`).
fn rendered(
    clock: &RenderClock,
    now: Time,
    welcome: WelcomeV2,
) -> Result<RenderClock, ClientError> {
    let Some(offset) = decayed(clock, now, welcome)? else {
        return Ok(*clock);
    };
    let ticks_q16 = now_units(now, welcome)
        .wrapping_add(offset)
        .wrapping_mul(i128::from(Q16))
        .div_euclid(TICK_UNIT);
    let target = i64::try_from(ticks_q16)
        .map_err(|_| ClientError::TimeOverflow)?
        .wrapping_sub(delay_256(clock, welcome).wrapping_mul(256));
    let render = match (clock.render_q16, clock.render_at) {
        (Some(r), Some(at)) if target.abs_diff(r) <= SNAP_Q16 => {
            let elapsed_q16 = i128::from(now.micros_since(at)?)
                .wrapping_mul(i128::from(welcome.tick_rate.get()))
                .wrapping_mul(i128::from(Q16))
                .wrapping_div(TICK_UNIT);
            let bend = target
                .wrapping_sub(r)
                .wrapping_div(10)
                .clamp(MIN_BEND_Q16, MAX_BEND_Q16);
            let step = elapsed_q16.wrapping_add(
                elapsed_q16
                    .wrapping_mul(i128::from(bend))
                    .wrapping_div(Q16_WIDE),
            );
            i64::try_from(i128::from(r).wrapping_add(step))
                .map_err(|_| ClientError::TimeOverflow)?
        }
        _ => target,
    };
    Ok(RenderClock {
        render_q16: Some(render),
        render_at: Some(now),
        ..*clock
    })
}

#[cfg(test)]
mod tests;
