//! The lockstep client under wire v2 (docs/m2/CONTRACTS.md C15v2; PROTOCOL v2 P.8). Security-class
//! (docs/m2/PLAN.md §3.1). v1's [`super::Client`] stays as the port uses it.
//!
//! It holds two states, as TS's: `confirmed`, stepped only by server rows, and `predicted`, which runs
//! ahead to the local tick and rolls back when a confirmed row differs from the row it used.
//!
//! - **A foreign `simId`** closes `incompatible` before anything steps or even decodes (P.8).
//! - **A fault in predicted state** stays local: the branch is discarded, and prediction restarts
//!   from the next confirmation (resilience.md §3). Nothing is sent.
//! - **A fault in confirmed state** is divergence: the client stops stepping and reports a hash that
//!   cannot match until a State arrives, so the server resyncs it and the recurrence rule applies.
//! - **The head offset** re-seeds when 3 consecutive samples fall below it by more than
//!   max(4 × RTTVAR, 2 ticks) (resilience.md §5), so a forward clock step converges within C ticks.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use netcore_base::codec::Writer;
use netcore_base::hash::{FNV_OFFSET_BASIS, fnv1a32_seeded};
use netcore_base::runs::ItemCodec;
use netcore_proto::conn::Reliability;
use netcore_proto::link::ModelClose;
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{LinkStats, MessageLink, MonotonicGuard, Time};
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, Simulation, SliceError, Slot, StateCodec, Tick,
};

use super::{
    CATCH_UP_ERROR, CATCH_UP_MAX, ClientConfig, ClientError, HeadOffset, InputRing, PendingHash,
    SCALE_CLAMP, SCALE_ONE, StepClock, TICK_SUB, bump_by, count, offset_sample,
    sample as sample_max, signed, time_sub, to_tick, us_sub,
};
use crate::fold::{HashFold, fold_buf_len};
use crate::wire::v2::{
    HashReportV2, InputsV2, MAX_WINDOW_TICKS, SimId, decode_confirm_v2, decode_state_v2,
    encode_inputs_v2, state_sim_id,
};
use crate::wire::{
    CONFIRM, ConfirmStorage, InputStorage, MAX_INPUTS_PER_MESSAGE, Reason, STATE, TickRate,
    WireError,
};

/// The most a v2 client may lead its confirmed tick: M2-E52's window less one Confirm's rows.
const MAX_PREDICTION_TICKS_V2: u32 = MAX_WINDOW_TICKS - 64;

/// resilience.md §5: this many consecutive samples below the estimate re-seed it.
const RESEED_SAMPLES: u8 = 3;
/// resilience.md §5: at least this many ticks below it.
const RESEED_MIN_TICKS: i128 = 2;

/// The head offset with its re-seed (resilience.md §5).
#[derive(Clone, Copy, Debug, Default)]
struct HeadEstimate {
    offset: Option<HeadOffset>,
    below: u8,
    /// The lowest of the consecutive low samples: the value a re-seed takes.
    lowest: i128,
}

impl HeadEstimate {
    fn sample(
        &mut self,
        v: i128,
        now: Time,
        rate: u32,
        rttvar_us: u64,
        reseeds: &mut u64,
    ) -> Result<(), ClientError> {
        if let Some(o) = self.offset {
            let current = o.get(now, rate)?;
            let margin = us_sub(rttvar_us, rate)?
                .checked_mul(4)
                .ok_or(ClientError::TimeOverflow)?
                .max(RESEED_MIN_TICKS.wrapping_mul(TICK_SUB));
            let below = current.checked_sub(v).ok_or(ClientError::TimeOverflow)? > margin;
            if below {
                self.lowest = if self.below == 0 {
                    v
                } else {
                    self.lowest.max(v)
                };
                self.below = self.below.wrapping_add(1);
                if self.below >= RESEED_SAMPLES {
                    self.below = 0;
                    self.offset = Some(HeadOffset {
                        value: self.lowest,
                        rate,
                        at: now,
                    });
                    bump_by(reseeds, 1);
                    return Ok(());
                }
            } else {
                self.below = 0;
            }
        }
        sample_max(&mut self.offset, v, now, rate)
    }

    fn get(&self) -> Option<HeadOffset> {
        self.offset
    }
}

/// The session a State started.
struct SessionV2<S: Simulation> {
    slot: Slot,
    player_count: PlayerCount,
    tick_rate: TickRate,
    hash_interval: NonZeroU32,
    max_prediction: u32,
    clock: StepClock,
    local_tick: Option<Tick>,
    highest_input_tick: Option<Tick>,
    confirmed: S::State,
    confirmed_tick: Option<Tick>,
    /// `None` after a predicted fault, until the next confirmation rebuilds it.
    predicted: Option<S::State>,
    last_confirmed_inputs: Vec<S::Input>,
    local_inputs: InputRing<S::Input>,
    /// The row each predicted tick used.
    used_inputs: InputRing<Vec<S::Input>>,
    epoch: u32,
    /// A confirmed step faulted: the client has diverged, and stops stepping until a State.
    diverged: bool,
}

/// The client's v2 counters (C15v2): `ClientStats`' with what stage 2 adds. Polled; each only grows,
/// except the gauges marked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientStatsV2 {
    /// As v1's.
    pub catch_up_ticks: u64,
    /// As v1's.
    pub held_ticks: u64,
    /// A gauge, as v1's.
    pub lead_error_256: i64,
    /// As v1's.
    pub hash_reports: u64,
    /// As v1's.
    pub confirms_before_state: u64,
    /// As v1's.
    pub unreliable_refused: u64,
    /// Resync States applied.
    pub resyncs: u64,
    /// Rebuilds of the predicted state.
    pub rollbacks: u64,
    /// A gauge: the deepest rollback.
    pub max_rollback_depth: u64,
    /// A gauge: local tick − confirmed tick at the last update.
    pub prediction_depth: u64,
    /// A gauge: the local tick, −1 before the State.
    pub local_tick: i64,
    /// Predicted branches discarded by a fault (resilience.md §3).
    pub predicted_faults: u64,
    /// Confirmed steps that faulted: each is a divergence the server is told of.
    pub confirmed_faults: u64,
    /// Every step this client took, predicted or confirmed.
    pub steps: u64,
    /// Head-offset re-seeds (resilience.md §5).
    pub head_reseeds: u64,
    /// A gauge: the most encoded bytes one stepped confirmed tick's fold wrote: one slice at most.
    pub largest_fold_slice: u64,
    /// Fold slices that wrote more than this client's configured share, because the State's hash
    /// interval needed a larger slice to finish in time (C15v2 › Whole or sliced).
    pub fold_slices_over_share: u64,
    /// Messages after the client closed, dropped.
    pub dropped_after_close: u64,
}

/// The lockstep client under wire v2.
pub struct ClientV2<S: Simulation> {
    sim: S,
    config: ClientConfig,
    sim_id: SimId,
    guard: MonotonicGuard,
    fault: Option<ClientError>,
    closed: Option<ModelClose>,
    session: Option<SessionV2<S>>,
    server_acked: Option<Tick>,
    last_own: S::Input,
    head: HeadEstimate,
    pending_hash: Option<PendingHash>,
    fold: Option<HashFold<<S::StateCodec as StateCodec>::Cursor>>,
    /// The hash tick's clone a fold reads: `confirmed` steps on during it.
    fold_state: Option<S::State>,
    /// The newest clone's generation, bumped at each clone (C15v2).
    fold_generation: u64,
    /// The sim's state is above the whole-state limit: its hash folds (C15v2).
    sliced: bool,
    /// The slice this session's folds take: this client's share, or the larger one the State's hash
    /// interval needs to fold in time (C15v2 › Whole or sliced).
    fold_slice: NonZeroU32,
    last_input_send_at: Option<Time>,
    pending_confirm: BTreeMap<u32, Vec<S::Input>>,
    stats: ClientStatsV2,
    state_storage: InputStorage<S::Input>,
    confirm_storage: ConfirmStorage<S::Input>,
    inputs: Vec<S::Input>,
    state_buf: Vec<u8>,
    msg_buf: Vec<u8>,
}

impl<S: Simulation> fmt::Debug for ClientV2<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientV2")
            .field("slot", &self.slot())
            .field("confirmed_tick", &self.confirmed_tick())
            .field("closed", &self.closed)
            .field("fault", &self.fault)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<S: Simulation> ClientV2<S> {
    /// A client of `sim`, which runs `sim_id`, that has received no State.
    ///
    /// # Errors
    /// [`ClientError::Config`] when the sim's declared state does not fit a State; or, above the
    /// whole-state limit, when its codec cannot slice or `config`'s slice is below its minimum. A
    /// State whose hash interval leaves no tick for a slice is refused, and closed `incompatible`.
    pub fn new(sim: S, sim_id: SimId, config: ClientConfig) -> Result<Self, ClientError> {
        // M2-E52's refusal must never meet an honest State: the local tick leads by this much.
        if config
            .max_prediction_ticks()
            .is_some_and(|p| p.get() > MAX_PREDICTION_TICKS_V2)
        {
            return Err(ClientError::Config);
        }
        let max_state = u32::try_from(sim.state_codec().max_len())
            .ok()
            .filter(|n| *n <= crate::wire::MAX_STATE_BYTES)
            .ok_or(ClientError::Config)?;
        let slice = config.slice_bytes();
        let sliced = max_state > config.whole_state_limit_bytes();
        let buf_len = if sliced {
            let min = sim
                .state_codec()
                .min_slice_bytes()
                .ok_or(ClientError::Config)?;
            if slice < min || slice.get() > crate::wire::MAX_STATE_BYTES {
                return Err(ClientError::Config);
            }
            fold_buf_len(max_state, slice).ok_or(ClientError::Config)?
        } else {
            max_state
        };
        let buf_len = usize::try_from(buf_len).map_err(|_| ClientError::Config)?;
        let neutral = sim.neutral_input();
        Ok(Self {
            state_storage: InputStorage::new(neutral.clone()),
            confirm_storage: ConfirmStorage::new(neutral.clone()),
            inputs: Vec::new(),
            last_own: neutral,
            state_buf: vec![0; buf_len],
            msg_buf: vec![0; MAX_UNRELIABLE],
            sim,
            sim_id,
            config,
            guard: MonotonicGuard::new(),
            fault: None,
            closed: None,
            session: None,
            server_acked: None,
            head: HeadEstimate::default(),
            pending_hash: None,
            fold: None,
            fold_state: None,
            fold_generation: 0,
            sliced,
            fold_slice: slice,
            last_input_send_at: None,
            pending_confirm: BTreeMap::new(),
            stats: ClientStatsV2 {
                local_tick: -1,
                ..ClientStatsV2::default()
            },
        })
    }

    /// The newest confirmed tick.
    #[must_use]
    pub fn confirmed_tick(&self) -> Option<Tick> {
        self.session.as_ref().and_then(|s| s.confirmed_tick)
    }

    /// The local input timeline's tick.
    #[must_use]
    pub fn local_tick(&self) -> Option<Tick> {
        self.session.as_ref().and_then(|s| s.local_tick)
    }

    /// The slot the State assigned.
    #[must_use]
    pub fn slot(&self) -> Option<Slot> {
        self.session.as_ref().map(|s| s.slot)
    }

    /// The epoch this client echoes: that of the newest State it applied.
    #[must_use]
    pub fn epoch(&self) -> Option<u32> {
        self.session.as_ref().map(|s| s.epoch)
    }

    /// Whether a hash fold is running (C15v2 › Whole or sliced).
    #[must_use]
    pub const fn is_folding(&self) -> bool {
        self.fold.is_some()
    }

    /// The confirmed state.
    ///
    /// # Errors
    /// [`ClientError::NotStarted`] before the State.
    pub fn confirmed_state(&self) -> Result<&S::State, ClientError> {
        self.session
            .as_ref()
            .map(|s| &s.confirmed)
            .ok_or(ClientError::NotStarted)
    }

    /// The predicted state, for rendering; `None` before the State and while a fault's branch is
    /// discarded. Never feed it into anything authoritative.
    #[must_use]
    pub fn predicted_state(&self) -> Option<&S::State> {
        self.session.as_ref().and_then(|s| s.predicted.as_ref())
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> ClientStatsV2 {
        self.stats
    }

    /// The terminal fault, if one occurred.
    #[must_use]
    pub const fn fault(&self) -> Option<ClientError> {
        self.fault
    }

    /// The reason this client closed itself, if it did.
    #[must_use]
    pub const fn closed(&self) -> Option<ModelClose> {
        self.closed
    }

    /// The driver made a new connection for this client (a rejoin or a supersede): it discards its
    /// unacknowledged-input ledger (SPEC §7 M2 › Rejoin) and sends nothing until the new connection's
    /// State, whose epoch restarts at 0.
    pub fn on_new_connection(&mut self) {
        self.session = None;
        self.server_acked = None;
        self.pending_hash = None;
        self.fold = None;
        self.last_input_send_at = None;
        self.pending_confirm.clear();
    }

    /// One message from the server: a State or a Confirm. A foreign `simId` closes the connection
    /// through `link`, `incompatible`. Messages after a close, and a Confirm before the State, are
    /// dropped and counted.
    ///
    /// # Errors
    /// [`ClientError::Fatal`]: nothing changed, and the driver closes. [`ClientError::Backward`].
    /// Terminally, [`ClientError::Sim`] for a confirmed step's refusal that is neither a fault nor an
    /// overrun (a State whose state holds another player count), or [`ClientError::Encode`].
    pub fn receive(
        &mut self,
        now: Time,
        msg: &[u8],
        link: &mut impl MessageLink<Peer = ()>,
    ) -> Result<(), ClientError> {
        self.fault.map_or(Ok(()), Err)?;
        self.guard.check(now)?;
        if self.closed.is_some() {
            bump_by(&mut self.stats.dropped_after_close, 1);
            return Ok(());
        }
        match msg.first() {
            None => Err(ClientError::Fatal(WireError::Empty)),
            Some(&STATE) => {
                let id = state_sim_id(msg).map_err(ClientError::Fatal)?;
                if id != self.sim_id {
                    self.guard.advance(now)?;
                    self.closed = Some(ModelClose::Incompatible);
                    // A link that no longer holds the connection has already closed it.
                    if link.close((), ModelClose::Incompatible).is_err() {
                        bump_by(&mut self.stats.unreliable_refused, 1);
                    }
                    return Ok(());
                }
                let m = decode_state_v2(
                    self.sim.input_codec(),
                    self.sim.state_codec(),
                    msg,
                    &mut self.state_storage,
                )
                .map_err(ClientError::Fatal)?;
                let (header, state) = (m.header, m.state);
                let last: Vec<S::Input> = m.last_inputs.to_vec();
                // M2-E53: a resync repairs the session it is in.
                if header.reason != Reason::Start
                    && let Some(s) = self.session.as_ref()
                    && (header.slot != s.slot
                        || header.player_count != s.player_count
                        || header.tick_rate != s.tick_rate
                        || header.hash_interval != s.hash_interval)
                {
                    return Err(ClientError::Fatal(WireError::SessionChanged));
                }
                // M2-E52: the client replays the gap between this tick and its own, so an unbounded
                // one is a hang.
                if header.reason != Reason::Start
                    && let Some(s) = self.session.as_ref()
                    && signed(header.tick).abs_diff(signed(s.local_tick))
                        > u64::from(MAX_WINDOW_TICKS)
                {
                    return Err(ClientError::Fatal(WireError::StateTooFar));
                }
                self.guard.advance(now)?;
                let r = self.on_state(now, header, state, last, link);
                self.terminal(r, link)
            }
            Some(&CONFIRM) => {
                let Some(players) = self.session.as_ref().map(|s| s.player_count) else {
                    self.guard.advance(now)?;
                    bump_by(&mut self.stats.confirms_before_state, 1);
                    return Ok(());
                };
                let m = decode_confirm_v2(
                    self.sim.input_codec(),
                    msg,
                    players,
                    &mut self.confirm_storage,
                )
                .map_err(ClientError::Fatal)?;
                let (highest, head, start) = (m.highest_input_tick, m.head, m.start_tick);
                let rows: Vec<Vec<S::Input>> = m.rows.iter().map(<[S::Input]>::to_vec).collect();
                self.guard.advance(now)?;
                let r = self.on_confirm(now, highest, head, start, rows, link);
                self.terminal(r, link)
            }
            Some(&t) => Err(ClientError::Fatal(WireError::UnexpectedType(t))),
        }
    }

    /// A typed fault is kept, and one P.11 gives a client's reason for closes the link with it, as a
    /// foreign `simId` does: a session parameter this client cannot meet is `incompatible`.
    fn terminal<T>(
        &mut self,
        r: Result<T, ClientError>,
        link: &mut impl MessageLink<Peer = ()>,
    ) -> Result<T, ClientError> {
        if let Err(e) = r {
            self.fault = Some(e);
            if e == ClientError::SlicesExceedHashInterval && self.closed.is_none() {
                self.closed = Some(ModelClose::Incompatible);
                // A link that no longer holds the connection has already closed it.
                if link.close((), ModelClose::Incompatible).is_err() {
                    bump_by(&mut self.stats.unreliable_refused, 1);
                }
            }
        }
        r
    }

    /// The slice a fold takes under a State's `interval`: this client's share, or, when that cannot
    /// finish within the interval (the clone's tick, then one slice a stepped tick), the least slice
    /// that can under L7: an honest client keeps up with any State an honest server sends.
    ///
    /// # Errors
    /// [`ClientError::SlicesExceedHashInterval`] for an interval of 1, which leaves no tick for a
    /// slice; [`ClientError::Config`] for a codec that cannot slice.
    fn fold_slice_for(&self, interval: NonZeroU32) -> Result<NonZeroU32, ClientError> {
        let own = self.config.slice_bytes();
        if !self.sliced {
            return Ok(own);
        }
        let codec = self.sim.state_codec();
        let min = codec.min_slice_bytes().ok_or(ClientError::Config)?;
        let max = u32::try_from(codec.max_len()).map_err(|_| ClientError::Config)?;
        let ticks = interval
            .get()
            .checked_sub(1)
            .and_then(NonZeroU32::new)
            .ok_or(ClientError::SlicesExceedHashInterval)?;
        // L7: at m a call writes at least m − min + 1 bytes, so `ticks` calls hold the state once
        // m − min + 1 ≥ ⌈max ÷ ticks⌉.
        let need = max
            .div_ceil(ticks.get())
            .checked_add(min.get())
            .and_then(|n| n.checked_sub(1))
            .and_then(NonZeroU32::new)
            .ok_or(ClientError::Config)?;
        Ok(own.max(need))
    }

    /// The link's RTT and variation, or the configured ones until it holds a sample, as lead control
    /// reads them.
    fn rate_stats(&self, link: &impl MessageLink<Peer = ()>) -> (u64, u64) {
        match link.stats(()) {
            Some(LinkStats {
                srtt_us: Some(r),
                rttvar_us: Some(v),
                ..
            }) => (r, v),
            _ => (
                self.config.initial_rtt_us(),
                self.config.initial_rttvar_us(),
            ),
        }
    }

    fn on_state(
        &mut self,
        now: Time,
        h: crate::wire::v2::StateHeaderV2,
        state: S::State,
        last: Vec<S::Input>,
        link: &impl MessageLink<Peer = ()>,
    ) -> Result<(), ClientError> {
        self.fold_slice = self.fold_slice_for(h.hash_interval)?;
        let tick = h.tick;
        let restart = h.reason == Reason::Start || self.session.is_none();
        let session = match self.session.take() {
            Some(mut s) if !restart => {
                bump_by(&mut self.stats.resyncs, 1);
                s.confirmed = state;
                s.confirmed_tick = tick;
                s.epoch = h.epoch;
                s.diverged = false;
                s.last_confirmed_inputs = last;
                s
            }
            old => {
                let rate = h.tick_rate.get();
                let half = self.config.history_ticks() / 2;
                let max_prediction = match self.config.max_prediction_ticks() {
                    Some(p) => p.get(),
                    None => rate.min(half),
                };
                let (mut local_inputs, mut used_inputs) = match old {
                    Some(s) => (s.local_inputs, s.used_inputs),
                    None => (
                        InputRing::new(self.config.history_ticks(), &self.last_own)?,
                        InputRing::new(self.config.history_ticks(), &Vec::new())?,
                    ),
                };
                local_inputs.clear();
                used_inputs.clear();
                // A new timeline: the old connection's acknowledgements mean nothing here.
                self.server_acked = None;
                self.last_input_send_at = None;
                self.pending_confirm.clear();
                SessionV2 {
                    slot: h.slot,
                    player_count: h.player_count,
                    tick_rate: h.tick_rate,
                    hash_interval: h.hash_interval,
                    max_prediction,
                    clock: StepClock::default(),
                    local_tick: tick,
                    highest_input_tick: tick,
                    confirmed: state,
                    confirmed_tick: tick,
                    predicted: None,
                    last_confirmed_inputs: last,
                    local_inputs,
                    used_inputs,
                    epoch: h.epoch,
                    diverged: false,
                }
            }
        };
        let rate = session.tick_rate.get();
        self.session = Some(session);
        let t = signed(tick);
        let window = i64::from(self.config.history_ticks() / 2);
        let top = t.wrapping_add(window);
        self.pending_confirm
            .retain(|&k, _| i64::from(k) > t && i64::from(k) <= top);
        // A hash from before this State describes a state it replaced: reported in the new epoch, a
        // diverged client's would read as a recurrence and close it `nondeterminism`.
        self.pending_hash = None;
        // Whatever fold was running hashed a state this State replaces.
        self.fold = None;
        let (_, rttvar) = self.rate_stats(link);
        self.head.sample(
            offset_sample(tick, now, rate)?,
            now,
            rate,
            rttvar,
            &mut self.stats.head_reseeds,
        )?;
        self.rollback();
        self.apply_confirmed()
    }

    fn on_confirm(
        &mut self,
        now: Time,
        highest: Option<Tick>,
        head: Option<Tick>,
        start: u32,
        rows: Vec<Vec<S::Input>>,
        link: &impl MessageLink<Peer = ()>,
    ) -> Result<(), ClientError> {
        if signed(highest) > signed(self.server_acked) {
            self.server_acked = highest;
        }
        let Some(s) = self.session.as_ref() else {
            return Err(ClientError::NotStarted);
        };
        let rate = s.tick_rate.get();
        let confirmed = signed(s.confirmed_tick);
        let window = i64::from(self.config.history_ticks() / 2);
        let (_, rttvar) = self.rate_stats(link);
        self.head.sample(
            offset_sample(head, now, rate)?,
            now,
            rate,
            rttvar,
            &mut self.stats.head_reseeds,
        )?;
        for (i, row) in (0_i64..).zip(rows) {
            let t = i64::from(start).wrapping_add(i);
            if t > confirmed && t <= confirmed.wrapping_add(window) {
                let key =
                    u32::try_from(t).map_err(|_| ClientError::Sim(SimError::TickOutOfRange))?;
                self.pending_confirm.insert(key, row);
            }
        }
        self.apply_confirmed()
    }

    /// Steps the confirmed state through every held row that follows it, rolling back when one
    /// differs from what prediction used (TS `applyConfirmed`).
    fn apply_confirmed(&mut self) -> Result<(), ClientError> {
        let Some(s) = self.session.as_mut() else {
            return Err(ClientError::NotStarted);
        };
        let mut mispredicted = false;
        let mut stepped = false;
        while !s.diverged {
            let next = match s.confirmed_tick {
                None => Tick::ZERO,
                Some(t) => match t.next() {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            let Some(row) = self.pending_confirm.get(&next.get()) else {
                break;
            };
            let codec = self.sim.input_codec();
            if !mispredicted {
                let used = if i64::from(next.get()) <= signed(s.local_tick) {
                    s.used_inputs.get(next.get())
                } else {
                    None
                };
                mispredicted = used.is_none_or(|u| {
                    u.len() != row.len() || u.iter().zip(row).any(|(a, b)| !codec.equals(a, b))
                });
            }
            let mut meter = Meter::new(self.sim.max_step_wu(s.player_count));
            bump_by(&mut self.stats.steps, 1);
            match self.sim.step(&mut s.confirmed, row, next, &mut meter) {
                Ok(()) => {}
                Err(e) if e.is_fault() || matches!(e, SimError::OverCeiling) => {
                    // resilience.md §3: this client has diverged. C14 L6 leaves the state at the
                    // last good tick, whose hash reported at this hash tick cannot match but by a
                    // 2⁻³² collision, and then the ack stuck here falls behind the history.
                    bump_by(&mut self.stats.confirmed_faults, 1);
                    s.diverged = true;
                    let interval = u64::from(s.hash_interval.get());
                    let at = u64::from(next.get())
                        .div_ceil(interval)
                        .wrapping_mul(interval);
                    let at = u32::try_from(at)
                        .ok()
                        .and_then(|t| Tick::new(t).ok())
                        .ok_or(ClientError::Sim(SimError::TickOutOfRange))?;
                    // One-shot, sliced or not: a confirmed fault reports once, and this client is
                    // then waiting on a State, with no step left to keep a share for.
                    let mut w = Writer::new(&mut self.state_buf);
                    self.sim
                        .state_codec()
                        .encode(&s.confirmed, &mut w)
                        .map_err(|e| ClientError::Encode(e.into()))?;
                    let bytes = w.written().map_err(|e| ClientError::Encode(e.into()))?;
                    self.fold = None;
                    self.pending_hash = Some(PendingHash {
                        tick: at,
                        hash: fnv1a32_seeded(FNV_OFFSET_BASIS, bytes),
                        sends_left: self.config.hash_repeats().get(),
                    });
                    break;
                }
                Err(e) => return Err(ClientError::Sim(e)),
            }
            let row = self
                .pending_confirm
                .remove(&next.get())
                .ok_or(ClientError::NotStarted)?;
            s.confirmed_tick = Some(next);
            s.last_confirmed_inputs = row;
            stepped = true;
            if next.get() % s.hash_interval == 0 {
                if self.sliced {
                    // `on_state` chose a slice the interval holds, one a stepped tick, so a fold still
                    // running here is a broken bound, never waited out.
                    if self.fold.is_some() {
                        return Err(ClientError::SlicesExceedHashInterval);
                    }
                    self.fold_generation = self
                        .fold_generation
                        .checked_add(1)
                        .ok_or(ClientError::Slice(SliceError::CursorMismatch))?;
                    // The old clone goes first, so a clone never costs two.
                    self.fold_state = None;
                    self.fold_state = Some(s.confirmed.clone());
                    self.fold = Some(HashFold::new(next, self.fold_generation));
                } else {
                    let mut w = Writer::new(&mut self.state_buf);
                    self.sim
                        .state_codec()
                        .encode(&s.confirmed, &mut w)
                        .map_err(|e| ClientError::Encode(e.into()))?;
                    let bytes = w.written().map_err(|e| ClientError::Encode(e.into()))?;
                    self.pending_hash = Some(PendingHash {
                        tick: next,
                        hash: fnv1a32_seeded(FNV_OFFSET_BASIS, bytes),
                        sends_left: self.config.hash_repeats().get(),
                    });
                }
            } else if let Some(f) = self.fold.as_mut() {
                // One slice a stepped tick, as the server's one a committed tick: a burst of confirmed
                // ticks folds no faster than its ticks step.
                let clone = self.fold_state.as_ref().ok_or(ClientError::NotStarted)?;
                let (progress, wrote) = f
                    .step(
                        self.sim.state_codec(),
                        clone,
                        &mut self.state_buf,
                        self.fold_slice,
                    )
                    .map_err(ClientError::Slice)?;
                self.stats.largest_fold_slice = self.stats.largest_fold_slice.max(wrote);
                if wrote > u64::from(self.config.slice_bytes().get()) {
                    bump_by(&mut self.stats.fold_slices_over_share, 1);
                }
                if progress == Progress::Done {
                    let (tick, hash) = (f.tick, f.hash);
                    self.fold = None;
                    self.pending_hash = Some(PendingHash {
                        tick,
                        hash,
                        sends_left: self.config.hash_repeats().get(),
                    });
                }
            }
        }
        if stepped && mispredicted {
            self.rollback();
        }
        Ok(())
    }

    /// Rebuilds the predicted state from the confirmed one (TS `rollback`). A fault discards it.
    fn rollback(&mut self) {
        let Some(s) = self.session.as_mut() else {
            return;
        };
        let depth = signed(s.local_tick).wrapping_sub(signed(s.confirmed_tick));
        if signed(s.local_tick) < signed(s.confirmed_tick) {
            s.local_tick = s.confirmed_tick;
        }
        s.predicted = Some(s.confirmed.clone());
        bump_by(&mut self.stats.rollbacks, 1);
        if let Ok(d) = u64::try_from(depth)
            && d > self.stats.max_rollback_depth
        {
            self.stats.max_rollback_depth = d;
        }
        let mut t = signed(s.confirmed_tick).wrapping_add(1);
        while t <= signed(s.local_tick) {
            let Ok(tick) = to_tick(t) else {
                break;
            };
            Self::step_predicted(&self.sim, s, &self.last_own, tick, &mut self.stats);
            t = t.wrapping_add(1);
        }
    }

    /// Steps the predicted state to `t`, recording the row it used. A fault stays local.
    fn step_predicted(
        sim: &S,
        s: &mut SessionV2<S>,
        last_own: &S::Input,
        t: Tick,
        stats: &mut ClientStatsV2,
    ) {
        let neutral = sim.neutral_input();
        let row: Vec<S::Input> = (0..usize::from(s.player_count.get()))
            .map(|p| {
                if p == usize::from(s.slot.get()) {
                    s.local_inputs.get(t.get()).unwrap_or(last_own).clone()
                } else {
                    s.last_confirmed_inputs.get(p).unwrap_or(&neutral).clone()
                }
            })
            .collect();
        let Some(predicted) = s.predicted.as_mut() else {
            return;
        };
        let mut meter = Meter::new(sim.max_step_wu(s.player_count));
        bump_by(&mut stats.steps, 1);
        match sim.step(predicted, &row, t, &mut meter) {
            Ok(()) => {
                // A missed write only makes the next confirmation roll back.
                let _ = s.used_inputs.set(t.get(), row);
            }
            Err(_) => {
                bump_by(&mut stats.predicted_faults, 1);
                s.predicted = None;
            }
        }
    }

    /// Runs lead control, advances the local timeline by the steps due, and sends Inputs when a
    /// tick advanced or the heartbeat is due. Before the State, or after a close, it does nothing.
    ///
    /// # Errors
    /// [`ClientError::Backward`] or [`ClientError::TimeOverflow`], changing nothing; terminally,
    /// [`ClientError::Sim`] past [`Tick::MAX`], or [`ClientError::Encode`].
    pub fn update(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = ()>,
        sample: impl FnMut(Tick) -> S::Input,
    ) -> Result<(), ClientError> {
        self.fault.map_or(Ok(()), Err)?;
        self.guard.check(now)?;
        if self.session.is_none() || self.closed.is_some() {
            self.guard.advance(now)?;
            return Ok(());
        }
        let (rtt, rttvar) = match link.stats(()) {
            Some(LinkStats {
                srtt_us: Some(r),
                rttvar_us: Some(v),
                ..
            }) => (r, v),
            _ => (
                self.config.initial_rtt_us(),
                self.config.initial_rttvar_us(),
            ),
        };
        let error = self.lead_error(now, rtt, rttvar)?;
        self.guard.advance(now)?;
        let r = self.advance(now, error, link, sample);
        self.terminal(r, link)
    }

    /// target − local tick in sub-ticks, as v1's.
    fn lead_error(&self, now: Time, rtt_us: u64, rttvar_us: u64) -> Result<i128, ClientError> {
        let Some(s) = self.session.as_ref() else {
            return Err(ClientError::NotStarted);
        };
        let Some(offset) = self.head.get() else {
            return Ok(0);
        };
        let rate = s.tick_rate.get();
        let off = offset.get(now, rate)?;
        let overflow = ClientError::TimeOverflow;
        let margin = us_sub(rttvar_us, rate)?
            .checked_mul(2)
            .ok_or(overflow)?
            .max(TICK_SUB / 2)
            .checked_add(TICK_SUB)
            .ok_or(overflow)?;
        let delay = TICK_SUB
            .checked_mul(i128::from(self.config.input_delay_ticks()))
            .ok_or(overflow)?;
        let target = time_sub(now, rate)?
            .checked_add(off)
            .and_then(|v| v.checked_add(us_sub(rtt_us, rate).ok()?))
            .and_then(|v| v.checked_add(margin))
            .and_then(|v| v.checked_add(TICK_SUB))
            .and_then(|v| v.checked_sub(delay))
            .ok_or(overflow)?;
        let local = i128::from(signed(s.local_tick))
            .checked_mul(TICK_SUB)
            .ok_or(overflow)?;
        target.checked_sub(local).ok_or(overflow)
    }

    fn advance(
        &mut self,
        now: Time,
        error: i128,
        link: &mut impl MessageLink<Peer = ()>,
        mut sample: impl FnMut(Tick) -> S::Input,
    ) -> Result<(), ClientError> {
        let Some(s) = self.session.as_mut() else {
            return Err(ClientError::NotStarted);
        };
        let rate = s.tick_rate.get();
        let scale = SCALE_ONE
            .wrapping_add(error.clamp(-SCALE_CLAMP, SCALE_CLAMP))
            .cast_unsigned();
        let mut steps = i128::from(s.clock.advance(now, rate, scale)?);
        if error > CATCH_UP_ERROR.wrapping_mul(TICK_SUB) {
            let extra = error.div_euclid(TICK_SUB).wrapping_sub(2).min(CATCH_UP_MAX);
            steps = steps.wrapping_add(extra);
            bump_by(&mut self.stats.catch_up_ticks, count(extra)?);
        } else if error < CATCH_UP_ERROR.wrapping_neg().wrapping_mul(TICK_SUB) {
            bump_by(&mut self.stats.held_ticks, count(steps)?);
            steps = 0;
        }
        let ahead = signed(s.local_tick).wrapping_sub(signed(s.confirmed_tick));
        let room = i128::from(i64::from(s.max_prediction).wrapping_sub(ahead).max(0));
        if steps > room {
            bump_by(&mut self.stats.held_ticks, count(steps.wrapping_sub(room))?);
            steps = room;
        }
        let delay = i64::from(self.config.input_delay_ticks());
        let window = i64::from(self.config.history_ticks());
        for _ in 0..steps {
            let t = signed(s.local_tick).wrapping_add(1);
            let through = t.wrapping_add(delay).wrapping_sub(1);
            let mut f = signed(s.highest_input_tick)
                .wrapping_add(1)
                .max(through.wrapping_sub(window).wrapping_add(1))
                .max(0);
            while f <= through {
                s.local_inputs
                    .set(to_tick(f)?.get(), self.last_own.clone())
                    .ok_or(ClientError::Config)?;
                f = f.wrapping_add(1);
            }
            if through > signed(s.highest_input_tick) {
                s.highest_input_tick = Some(to_tick(through)?);
            }
            let local = to_tick(t)?;
            let input = sample(local);
            let key = to_tick(t.wrapping_add(delay))?;
            s.local_inputs
                .set(key.get(), input.clone())
                .ok_or(ClientError::Config)?;
            if i64::from(key.get()) > signed(s.highest_input_tick) {
                s.highest_input_tick = Some(key);
            }
            self.last_own = input;
            Self::step_predicted(&self.sim, s, &self.last_own, local, &mut self.stats);
            s.local_tick = Some(local);
        }
        self.stats.lead_error_256 = i64::try_from(
            error
                .checked_mul(256)
                .ok_or(ClientError::TimeOverflow)?
                .div_euclid(TICK_SUB),
        )
        .map_err(|_| ClientError::TimeOverflow)?;
        self.stats.local_tick = signed(s.local_tick);
        self.stats.prediction_depth = u64::try_from(
            signed(s.local_tick)
                .wrapping_sub(signed(s.confirmed_tick))
                .max(0),
        )
        .map_err(|_| ClientError::TimeOverflow)?;
        let heartbeat = match self.last_input_send_at {
            None => true,
            Some(at) => now.micros_since(at)? >= self.config.input_heartbeat_us().get(),
        };
        if steps > 0 || heartbeat {
            self.send_inputs(link)?;
            self.last_input_send_at = Some(now);
        }
        Ok(())
    }

    /// Sends every unacknowledged input, at most the newest 32, with the epoch echo, the
    /// acknowledgement and the pending hash (P.8). A refused send leaves the hash's repeats unspent.
    fn send_inputs(&mut self, link: &mut impl MessageLink<Peer = ()>) -> Result<(), ClientError> {
        let Some(s) = self.session.as_ref() else {
            return Err(ClientError::NotStarted);
        };
        let newest = signed(s.highest_input_tick);
        let start = signed(self.server_acked)
            .wrapping_add(1)
            .max(
                newest
                    .wrapping_sub(i64::from(MAX_INPUTS_PER_MESSAGE))
                    .wrapping_add(1),
            )
            .max(0);
        self.inputs.clear();
        let mut t = start;
        while t <= newest {
            let input = match s.local_inputs.get(to_tick(t)?.get()) {
                Some(i) => i,
                None => &self.last_own,
            };
            self.inputs.push(input.clone());
            t = t.wrapping_add(1);
        }
        let low = |t: i64| t.rem_euclid(1 << 16).cast_unsigned() as u16;
        let hash = self.pending_hash.map(|p| HashReportV2 {
            low: low(i64::from(p.tick.get())),
            hash: p.hash,
        });
        let m = InputsV2 {
            start_low: low(start),
            confirmed_low: s.confirmed_tick.map(|c| low(i64::from(c.get()))),
            inputs: &self.inputs,
            epoch: s.epoch,
            hash,
        };
        let mut w = Writer::new(&mut self.msg_buf);
        encode_inputs_v2(self.sim.input_codec(), &mut w, &m).map_err(ClientError::Encode)?;
        let msg = w.written().map_err(|e| ClientError::Encode(e.into()))?;
        if link.send((), Reliability::Unreliable, msg).is_err() {
            bump_by(&mut self.stats.unreliable_refused, 1);
            return Ok(());
        }
        let diverged = s.diverged;
        if let Some(mut p) = self.pending_hash {
            bump_by(&mut self.stats.hash_reports, 1);
            p.sends_left = p.sends_left.wrapping_sub(1);
            // A diverged client keeps saying so until its State comes.
            self.pending_hash = if p.sends_left > 0 {
                Some(p)
            } else if diverged {
                Some(PendingHash { sends_left: 1, ..p })
            } else {
                None
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
