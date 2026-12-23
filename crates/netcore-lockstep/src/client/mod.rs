//! The lockstep client (docs/m2/CONTRACTS.md C15 › Lockstep client). [`ClientError`] and
//! [`ClientStats`] are owned by M2-WP0; the client by M2-WP2 (item 1: confirmed-state
//! stepping, hash reports, acknowledgements, lead control, input redundancy) and M2-WP15
//! (prediction and rollback, resync).
//!
//! It decodes the server's State and Confirm only through [`crate::wire`], whose decoders
//! of server bytes are security-class.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_base::hash::fnv1a32;
use netcore_proto::conn::Reliability;
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{LinkStats, MessageLink, MonotonicGuard, Time, TimeError};
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, SliceError, Slot, StateCodec, Tick};

use crate::wire::{
    self, CONFIRM, ConfirmStorage, HashReport, InputStorage, MAX_INPUTS_PER_MESSAGE, Reason, STATE,
    TickRate, WireError,
};

pub mod v2;

/// The lead control's unit, a sub-tick: 1 tick is `TICK_SUB` sub-ticks, and 1 µs at rate R
/// is exactly `50 × R` of them. TS's decaying maximum loses 20 ms per second, which is
/// exactly R sub-ticks per µs, so every quantity the control combines is an exact integer.
const TICK_SUB: i128 = 50_000_000;
/// TS's `timeScale` is `1 + clamp(error × 0.05, −0.25, 0.25)`, with the error in ticks; in
/// sub-ticks, `error × 0.05` is `error_sub ÷ 10⁹`, so the scale is kept as `SCALE_ONE +
/// clamp(error_sub, ±SCALE_CLAMP)` over `SCALE_ONE`.
const SCALE_ONE: i128 = 1_000_000_000;
/// See [`SCALE_ONE`].
const SCALE_CLAMP: i128 = 250_000_000;
/// The fixed-step clock's catch-up cap (TS's `FixedStepClock(tickRate, 4)`).
const CLOCK_MAX_STEPS: u128 = 4;
/// Catch-up beyond 8 ticks of error adds at most 30 ticks, holding back below −8 (TS).
const CATCH_UP_ERROR: i128 = 8;
/// See [`CATCH_UP_ERROR`].
const CATCH_UP_MAX: i128 = 30;
/// TS's `HASH_REPEATS`. The `None` arm is never taken: the match runs at compile time on a
/// non-zero literal.
const HASH_REPEATS: NonZeroU8 = match NonZeroU8::new(3) {
    Some(n) => n,
    None => NonZeroU8::MIN,
};
/// TS's `INPUT_HEARTBEAT_MS`, 50 ms. As [`HASH_REPEATS`], the `None` arm is never taken.
const INPUT_HEARTBEAT_US: NonZeroU64 = match NonZeroU64::new(50_000) {
    Some(n) => n,
    None => NonZeroU64::MIN,
};
/// The largest input delay the configuration accepts.
const MAX_INPUT_DELAY: u32 = 64;
/// The history's domain (TS's `HISTORY` is 512).
const MIN_HISTORY: u32 = 64;
/// See [`MIN_HISTORY`].
const MAX_HISTORY: u32 = 1 << 16;

/// A lockstep client's configuration (C15 › Lockstep client), with TS's defaults. It cannot
/// hold a value outside its domain: each setter refuses one with [`ClientError::Config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    input_delay_ticks: u32,
    max_prediction_ticks: Option<NonZeroU32>,
    history_ticks: u32,
    hash_repeats: NonZeroU8,
    input_heartbeat_us: NonZeroU64,
    initial_rtt_us: u64,
    initial_rttvar_us: u64,
    whole_state_limit_bytes: u32,
    slice_bytes: NonZeroU32,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientConfig {
    /// TS's defaults: an input delay of 1 tick, the prediction cap min(history ÷ 2,
    /// tickRate), a history of 512 ticks, 3 hash repeats, an Inputs heartbeat of 50 ms, and an
    /// RTT and variation of 0 until the link holds a sample.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            input_delay_ticks: 1,
            max_prediction_ticks: None,
            history_ticks: 512,
            hash_repeats: HASH_REPEATS,
            input_heartbeat_us: INPUT_HEARTBEAT_US,
            initial_rtt_us: 0,
            initial_rttvar_us: 0,
            whole_state_limit_bytes: crate::wire::WHOLE_STATE_LIMIT_BYTES,
            slice_bytes: crate::wire::SLICE_BYTES,
        }
    }

    /// Ticks between sampling an input and its tick, at most 64.
    ///
    /// # Errors
    /// [`ClientError::Config`] above 64.
    pub const fn with_input_delay_ticks(mut self, ticks: u32) -> Result<Self, ClientError> {
        if ticks > MAX_INPUT_DELAY {
            return Err(ClientError::Config);
        }
        self.input_delay_ticks = ticks;
        Ok(self)
    }

    /// The most local ticks ahead of the confirmed tick (TS `maxPredictionTicks`; held for
    /// M2-WP15's prediction, and the bound on how far lead control runs ahead): 1 to half the
    /// history. TS clamps a larger value to half its history; the port refuses it.
    ///
    /// # Errors
    /// [`ClientError::Config`] for 0 or more than half the history.
    pub const fn with_max_prediction_ticks(mut self, ticks: u32) -> Result<Self, ClientError> {
        match NonZeroU32::new(ticks) {
            Some(t) if ticks <= self.history_ticks / 2 => {
                self.max_prediction_ticks = Some(t);
                Ok(self)
            }
            _ => Err(ClientError::Config),
        }
    }

    /// Local inputs kept, and the window of Confirm rows held ahead of the confirmed tick (half
    /// of it): a power of two in 64..=65536.
    ///
    /// # Errors
    /// [`ClientError::Config`] otherwise, or when it would leave a configured prediction cap
    /// above half of it.
    pub const fn with_history_ticks(mut self, ticks: u32) -> Result<Self, ClientError> {
        if !ticks.is_power_of_two() || ticks < MIN_HISTORY || ticks > MAX_HISTORY {
            return Err(ClientError::Config);
        }
        if let Some(p) = self.max_prediction_ticks
            && p.get() > ticks / 2
        {
            return Err(ClientError::Config);
        }
        self.history_ticks = ticks;
        Ok(self)
    }

    /// How many Inputs carry each hash report, at least 1.
    ///
    /// # Errors
    /// [`ClientError::Config`] for 0.
    pub const fn with_hash_repeats(mut self, repeats: u8) -> Result<Self, ClientError> {
        match NonZeroU8::new(repeats) {
            Some(r) => {
                self.hash_repeats = r;
                Ok(self)
            }
            None => Err(ClientError::Config),
        }
    }

    /// The longest gap between Inputs messages, in µs, at least 1.
    ///
    /// # Errors
    /// [`ClientError::Config`] for 0.
    pub const fn with_input_heartbeat_us(mut self, us: u64) -> Result<Self, ClientError> {
        match NonZeroU64::new(us) {
            Some(h) => {
                self.input_heartbeat_us = h;
                Ok(self)
            }
            None => Err(ClientError::Config),
        }
    }

    /// The RTT and its variation lead control uses until the link holds a sample.
    #[must_use]
    pub const fn with_initial_rtt_us(mut self, rtt_us: u64, rttvar_us: u64) -> Self {
        self.initial_rtt_us = rtt_us;
        self.initial_rttvar_us = rttvar_us;
        self
    }

    /// The input delay.
    #[must_use]
    pub const fn input_delay_ticks(&self) -> u32 {
        self.input_delay_ticks
    }

    /// The whole-state limit of a v2 client (C15v2), above which it folds its hash in slices; its
    /// default the server's. v1 does not read it.
    #[must_use]
    pub const fn with_whole_state_limit_bytes(mut self, bytes: u32) -> Self {
        self.whole_state_limit_bytes = bytes;
        self
    }

    /// The whole-state limit.
    #[must_use]
    pub const fn whole_state_limit_bytes(&self) -> u32 {
        self.whole_state_limit_bytes
    }

    /// The most encoded bytes one slice of a v2 client's hash fold writes (C15v2); its default the
    /// server's. `ClientV2::new` judges it against the sim's codec. v1 does not read it.
    #[must_use]
    pub const fn with_slice_bytes(mut self, bytes: NonZeroU32) -> Self {
        self.slice_bytes = bytes;
        self
    }

    /// The slice size.
    #[must_use]
    pub const fn slice_bytes(&self) -> NonZeroU32 {
        self.slice_bytes
    }

    /// The RTT lead control uses until the link holds a sample.
    #[must_use]
    pub const fn initial_rtt_us(&self) -> u64 {
        self.initial_rtt_us
    }

    /// The RTT variation lead control uses until the link holds a sample.
    #[must_use]
    pub const fn initial_rttvar_us(&self) -> u64 {
        self.initial_rttvar_us
    }

    /// The configured prediction cap; `None` is TS's default, min(history ÷ 2, tickRate).
    #[must_use]
    pub const fn max_prediction_ticks(&self) -> Option<NonZeroU32> {
        self.max_prediction_ticks
    }

    /// The history.
    #[must_use]
    pub const fn history_ticks(&self) -> u32 {
        self.history_ticks
    }

    /// The hash repeats.
    #[must_use]
    pub const fn hash_repeats(&self) -> NonZeroU8 {
        self.hash_repeats
    }

    /// The Inputs heartbeat.
    #[must_use]
    pub const fn input_heartbeat_us(&self) -> NonZeroU64 {
        self.input_heartbeat_us
    }
}

/// TS's `DecayingMax(20)` over the head's clock offset, in sub-ticks at the rate it was
/// sampled at. A State that changes the tick rate rescales it, rounding toward −∞ (TS keeps
/// milliseconds, which no rate change touches).
#[derive(Clone, Copy, Debug)]
struct HeadOffset {
    value: i128,
    rate: u32,
    at: Time,
}

impl HeadOffset {
    /// The value at `now`, at `rate`: decayed by 20 ms per second, which is `rate` sub-ticks
    /// per µs.
    fn get(self, now: Time, rate: u32) -> Result<i128, ClientError> {
        let v = if self.rate == rate {
            self.value
        } else {
            self.value
                .checked_mul(i128::from(rate))
                .and_then(|v| v.checked_div_euclid(i128::from(self.rate)))
                .ok_or(ClientError::TimeOverflow)?
        };
        let dt = i128::from(now.micros_since(self.at)?);
        dt.checked_mul(i128::from(rate))
            .and_then(|d| v.checked_sub(d))
            .ok_or(ClientError::TimeOverflow)
    }
}

/// Samples `v` (sub-ticks) into the decaying maximum at `now`.
fn sample(
    offset: &mut Option<HeadOffset>,
    v: i128,
    now: Time,
    rate: u32,
) -> Result<(), ClientError> {
    let value = match *offset {
        Some(o) => o.get(now, rate)?.max(v),
        None => v,
    };
    *offset = Some(HeadOffset {
        value,
        rate,
        at: now,
    });
    Ok(())
}

/// `tick × TICK_SUB − now × 50 × rate`: TS's sample `tick × 1000 ÷ tickRate − now`, in
/// sub-ticks.
fn offset_sample(tick: Option<Tick>, now: Time, rate: u32) -> Result<i128, ClientError> {
    let now_sub = time_sub(now, rate)?;
    i128::from(signed(tick))
        .checked_mul(TICK_SUB)
        .and_then(|t| t.checked_sub(now_sub))
        .ok_or(ClientError::TimeOverflow)
}

/// `now` in sub-ticks at `rate`.
fn time_sub(now: Time, rate: u32) -> Result<i128, ClientError> {
    i128::from(now.as_micros())
        .checked_mul(i128::from(rate))
        .and_then(|v| v.checked_mul(50))
        .ok_or(ClientError::TimeOverflow)
}

/// µs in sub-ticks at `rate`.
fn us_sub(us: u64, rate: u32) -> Result<i128, ClientError> {
    i128::from(us)
        .checked_mul(i128::from(rate))
        .and_then(|v| v.checked_mul(50))
        .ok_or(ClientError::TimeOverflow)
}

/// TS's `FixedStepClock`, exact: the accumulator is in sub-ticks × 10⁹ (the scale's unit),
/// so a step is `TICK_SUB × SCALE_ONE`.
#[derive(Clone, Copy, Debug, Default)]
struct StepClock {
    last: Option<Time>,
    acc: u128,
}

impl StepClock {
    /// The steps due at `now` with time scaled by `scale ÷ SCALE_ONE` since the last call; the
    /// first call starts the clock and runs none. More than 4 run 4 and discard the rest.
    fn advance(&mut self, now: Time, rate: u32, scale: u128) -> Result<u32, ClientError> {
        let Some(last) = self.last else {
            self.last = Some(now);
            return Ok(0);
        };
        let dt = now.micros_since(last)?;
        let step = TICK_SUB.wrapping_mul(SCALE_ONE).cast_unsigned();
        let add = u128::from(dt)
            .checked_mul(u128::from(rate))
            .and_then(|v| v.checked_mul(50))
            .and_then(|v| v.checked_mul(scale))
            .ok_or(ClientError::TimeOverflow)?;
        let acc = self.acc.checked_add(add).ok_or(ClientError::TimeOverflow)?;
        let steps = acc.checked_div(step).ok_or(ClientError::TimeOverflow)?;
        self.last = Some(now);
        if steps > CLOCK_MAX_STEPS {
            self.acc = 0;
            return Ok(4);
        }
        self.acc = acc.wrapping_sub(steps.wrapping_mul(step));
        // steps ≤ 4 here.
        u32::try_from(steps).map_err(|_| ClientError::TimeOverflow)
    }
}

/// The local inputs, a ring keyed by tick (TS's `TickBuffer`).
#[derive(Clone, Debug)]
struct InputRing<I> {
    keys: Vec<Option<u32>>,
    items: Vec<I>,
    mask: u32,
}

impl<I: Clone> InputRing<I> {
    fn new(capacity: u32, fill: &I) -> Result<Self, ClientError> {
        let n = usize::try_from(capacity).map_err(|_| ClientError::Config)?;
        Ok(Self {
            keys: vec![None; n],
            items: vec![fill.clone(); n],
            mask: capacity.checked_sub(1).ok_or(ClientError::Config)?,
        })
    }

    fn index(&self, key: u32) -> Option<usize> {
        usize::try_from(key & self.mask).ok()
    }

    fn get(&self, key: u32) -> Option<&I> {
        let i = self.index(key)?;
        if *self.keys.get(i)? == Some(key) {
            self.items.get(i)
        } else {
            None
        }
    }

    fn set(&mut self, key: u32, v: I) -> Option<()> {
        let i = self.index(key)?;
        *self.items.get_mut(i)? = v;
        *self.keys.get_mut(i)? = Some(key);
        Some(())
    }

    fn clear(&mut self) {
        self.keys.fill(None);
    }
}

/// The session the State started.
struct Session<S: Simulation> {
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
    local_inputs: InputRing<S::Input>,
}

/// A hash report waiting to go out `sends_left` more times.
#[derive(Clone, Copy, Debug)]
struct PendingHash {
    tick: Tick,
    hash: u32,
    sends_left: u8,
}

/// A tick as TS's number, −1 for none.
fn signed(t: Option<Tick>) -> i64 {
    t.map_or(-1, |t| i64::from(t.get()))
}

/// The tick `t` (≥ 0), or the typed error past [`Tick::MAX`].
fn to_tick(t: i64) -> Result<Tick, ClientError> {
    u32::try_from(t)
        .ok()
        .and_then(|t| Tick::new(t).ok())
        .ok_or(ClientError::Sim(SimError::TickOutOfRange))
}

/// A non-negative tick count as a counter increment.
fn count(v: i128) -> Result<u64, ClientError> {
    u64::try_from(v).map_err(|_| ClientError::TimeOverflow)
}

/// Counts more, modulo 2⁶⁴ (a statistics counter).
const fn bump_by(c: &mut u64, by: u64) {
    *c = c.wrapping_add(by);
}

/// The lockstep client for item 1 (C15 › Lockstep client): it steps confirmed state only (no
/// prediction until M2-WP15), reports a hash every hash interval, acknowledges its confirmed
/// tick, runs its local input timeline ahead of the server's head by lead control, and sends
/// every unacknowledged input, up to 32 per Inputs message.
pub struct Client<S: Simulation> {
    sim: S,
    config: ClientConfig,
    guard: MonotonicGuard,
    fault: Option<ClientError>,
    session: Option<Session<S>>,
    /// The newest input tick the server reports holding (TS `serverAckedInputTick`).
    server_acked: Option<Tick>,
    last_own: S::Input,
    head_offset: Option<HeadOffset>,
    pending_hash: Option<PendingHash>,
    last_input_send_at: Option<Time>,
    /// Confirmed rows ahead of the confirmed tick, waiting for their predecessors.
    pending_confirm: BTreeMap<u32, Vec<S::Input>>,
    stats: ClientStats,
    /// Local-input ring writes the last `update` made filling skipped ticks: lead control's
    /// work bound (review A), read by tests and the `test-hooks` probe.
    fill_writes: u64,
    state_storage: InputStorage<S::Input>,
    confirm_storage: ConfirmStorage<S::Input>,
    inputs: Vec<S::Input>,
    state_buf: Vec<u8>,
    msg_buf: Vec<u8>,
}

impl<S: Simulation> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("slot", &self.slot())
            .field("confirmed_tick", &self.confirmed_tick())
            .field("local_tick", &self.local_tick())
            .field("fault", &self.fault)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<S: Simulation> Client<S> {
    /// A client that has received no State.
    ///
    /// # Errors
    /// [`ClientError::Config`] when the sim's declared state size does not fit a State
    /// ([`wire::MAX_STATE_BYTES`]).
    pub fn new(sim: S, config: ClientConfig) -> Result<Self, ClientError> {
        let max_state = sim.state_codec().max_len();
        if u32::try_from(max_state).map_or(true, |n| n > wire::MAX_STATE_BYTES) {
            return Err(ClientError::Config);
        }
        let neutral = sim.neutral_input();
        Ok(Self {
            state_storage: InputStorage::new(neutral.clone()),
            confirm_storage: ConfirmStorage::new(neutral.clone()),
            inputs: Vec::new(),
            last_own: neutral,
            state_buf: vec![0; max_state],
            msg_buf: vec![0; MAX_UNRELIABLE],
            sim,
            config,
            guard: MonotonicGuard::new(),
            fault: None,
            session: None,
            server_acked: None,
            head_offset: None,
            pending_hash: None,
            last_input_send_at: None,
            pending_confirm: BTreeMap::new(),
            stats: ClientStats::default(),
            fill_writes: 0,
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// The newest confirmed tick, `None` before the State or while it is at −1.
    #[must_use]
    pub fn confirmed_tick(&self) -> Option<Tick> {
        self.session.as_ref().and_then(|s| s.confirmed_tick)
    }

    /// The local input timeline's tick (TS `localTick`), `None` before the State.
    #[must_use]
    pub fn local_tick(&self) -> Option<Tick> {
        self.session.as_ref().and_then(|s| s.local_tick)
    }

    /// The slot the State assigned, `None` before it.
    #[must_use]
    pub fn slot(&self) -> Option<Slot> {
        self.session.as_ref().map(|s| s.slot)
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

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> ClientStats {
        self.stats
    }

    /// The terminal fault, if one occurred.
    #[must_use]
    pub const fn fault(&self) -> Option<ClientError> {
        self.fault
    }

    /// The client's work bounds, for tests and fuzzing (`test-hooks`; review H).
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn probe(&self) -> ClientProbe {
        ClientProbe {
            held_rows: self.pending_confirm.len(),
            fill_writes: self.fill_writes,
        }
    }

    fn check_fault(&self) -> Result<(), ClientError> {
        self.fault.map_or(Ok(()), Err)
    }

    /// Records a terminal fault from a call that may have changed state.
    fn terminal<T>(&mut self, r: Result<T, ClientError>) -> Result<T, ClientError> {
        if let Err(e) = r {
            self.fault = Some(e);
        }
        r
    }

    /// One message from the server: a State (which starts the session, or, while started, a
    /// resync, which replaces the confirmed state as TS does) or a Confirm, whose rows step
    /// the confirmed state. A Confirm before the State is dropped unread and counted.
    ///
    /// # Errors
    /// [`ClientError::Fatal`] for a message the client does not accept: nothing changed, and
    /// the caller closes. [`ClientError::Backward`]. Terminally, [`ClientError::Sim`] when
    /// stepping the confirmed state fails, as it does with [`SimError::InputCount`] for a
    /// State whose sim state holds a player count other than its `playerCount`.
    pub fn receive(&mut self, now: Time, msg: &[u8]) -> Result<(), ClientError> {
        self.check_fault()?;
        self.guard.check(now)?;
        match msg.first() {
            None => Err(ClientError::Fatal(WireError::Empty)),
            Some(&STATE) => {
                let m = wire::decode_state(
                    self.sim.input_codec(),
                    self.sim.state_codec(),
                    msg,
                    &mut self.state_storage,
                )
                .map_err(ClientError::Fatal)?;
                // The row of last inputs feeds only prediction, which the port does not run.
                let (header, state) = (m.header, m.state);
                self.guard.advance(now)?;
                let r = self.on_state(now, header, state);
                self.terminal(r)
            }
            Some(&CONFIRM) => {
                let Some(players) = self.session.as_ref().map(|s| s.player_count) else {
                    self.guard.advance(now)?;
                    bump_by(&mut self.stats.confirms_before_state, 1);
                    return Ok(());
                };
                let m = wire::decode_confirm(
                    self.sim.input_codec(),
                    msg,
                    players,
                    &mut self.confirm_storage,
                )
                .map_err(ClientError::Fatal)?;
                let (highest, head, start) = (m.highest_input_tick, m.head, m.start_tick);
                let rows: Vec<Vec<S::Input>> = m.rows.iter().map(<[S::Input]>::to_vec).collect();
                self.guard.advance(now)?;
                let r = self.on_confirm(now, highest, head, start, rows);
                self.terminal(r)
            }
            Some(&t) => Err(ClientError::Fatal(WireError::UnexpectedType(t))),
        }
    }

    fn on_state(
        &mut self,
        now: Time,
        h: wire::StateHeader,
        state: S::State,
    ) -> Result<(), ClientError> {
        let tick = h.tick;
        let restart = h.reason == Reason::Start || self.session.is_none();
        let session = match self.session.take() {
            Some(mut s) if !restart => {
                s.confirmed = state;
                s.confirmed_tick = tick;
                s
            }
            old => {
                let rate = h.tick_rate.get();
                let half = self.config.history_ticks / 2;
                let max_prediction = match self.config.max_prediction_ticks {
                    Some(p) => p.get(),
                    None => rate.min(half),
                };
                let mut local_inputs = match old {
                    Some(s) => s.local_inputs,
                    None => InputRing::new(self.config.history_ticks, &self.last_own)?,
                };
                local_inputs.clear();
                Session {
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
                    local_inputs,
                }
            }
        };
        let rate = session.tick_rate.get();
        self.session = Some(session);
        let t = signed(tick);
        // Keep only rows inside the new window (t, t + history ÷ 2], the window Confirm rows
        // are admitted to: a State that moves back would otherwise keep every row above it
        // (review B). TS keeps the rows above t, an unbounded map under hostile States; this
        // is a local memory limit that no honest server sequence reaches (C15).
        let window = i64::from(self.config.history_ticks / 2);
        let top = t.wrapping_add(window);
        self.pending_confirm
            .retain(|&k, _| i64::from(k) > t && i64::from(k) <= top);
        if self
            .pending_hash
            .is_some_and(|p| i64::from(p.tick.get()) <= t)
        {
            self.pending_hash = None;
        }
        sample(
            &mut self.head_offset,
            offset_sample(tick, now, rate)?,
            now,
            rate,
        )?;
        self.apply_confirmed()
    }

    fn on_confirm(
        &mut self,
        now: Time,
        highest: Option<Tick>,
        head: Option<Tick>,
        start: u32,
        rows: Vec<Vec<S::Input>>,
    ) -> Result<(), ClientError> {
        if signed(highest) > signed(self.server_acked) {
            self.server_acked = highest;
        }
        let Some(s) = self.session.as_ref() else {
            return Err(ClientError::NotStarted);
        };
        let rate = s.tick_rate.get();
        let confirmed = signed(s.confirmed_tick);
        let window = i64::from(self.config.history_ticks / 2);
        sample(
            &mut self.head_offset,
            offset_sample(head, now, rate)?,
            now,
            rate,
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

    /// Steps the confirmed state through every held row that follows it (TS
    /// `applyConfirmed`), recording a hash report at each hash tick.
    fn apply_confirmed(&mut self) -> Result<(), ClientError> {
        let Some(s) = self.session.as_mut() else {
            return Err(ClientError::NotStarted);
        };
        loop {
            // Nothing follows Tick::MAX: the confirmed state stops there, which is not a fault
            // (TS accepts a State at 2³² − 2 and steps nothing; review D).
            let next = match s.confirmed_tick {
                None => Tick::ZERO,
                Some(t) => match t.next() {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            let Some(row) = self.pending_confirm.remove(&next.get()) else {
                break;
            };
            let mut meter = Meter::new(self.sim.max_step_wu(s.player_count));
            self.sim
                .step(&mut s.confirmed, &row, next, &mut meter)
                .map_err(ClientError::Sim)?;
            s.confirmed_tick = Some(next);
            if next.get() % s.hash_interval == 0 {
                let len = {
                    let mut w = Writer::new(&mut self.state_buf);
                    self.sim
                        .state_codec()
                        .encode(&s.confirmed, &mut w)
                        .map_err(|e| ClientError::Encode(e.into()))?;
                    w.len()
                };
                let bytes =
                    self.state_buf
                        .get(..len)
                        .ok_or(ClientError::Encode(WireError::Codec(
                            CodecError::OutOfRange,
                        )))?;
                self.pending_hash = Some(PendingHash {
                    tick: next,
                    hash: fnv1a32(bytes),
                    sends_left: self.config.hash_repeats.get(),
                });
            }
        }
        // TS's rollback after a mispredicted row: the local timeline never trails the
        // confirmed tick.
        if signed(s.local_tick) < signed(s.confirmed_tick) {
            s.local_tick = s.confirmed_tick;
        }
        Ok(())
    }

    /// Runs lead control, advances the local input timeline by the steps due, sampling one
    /// input per new tick (`sample` gets the local tick it is for, TS's `localTick + 1`), and
    /// sends Inputs when a tick advanced or the heartbeat is due. Before the State it does
    /// nothing.
    ///
    /// # Errors
    /// [`ClientError::Backward`] or [`ClientError::TimeOverflow`], changing nothing; and,
    /// terminally, [`ClientError::Sim`] past [`Tick::MAX`], or [`ClientError::Encode`] when
    /// an Inputs message does not fit one unreliable message or its codec refuses.
    pub fn update(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = ()>,
        sample: impl FnMut(Tick) -> S::Input,
    ) -> Result<(), ClientError> {
        self.check_fault()?;
        self.guard.check(now)?;
        if self.session.is_none() {
            self.guard.advance(now)?;
            return Ok(());
        }
        let (rtt, rttvar) = match link.stats(()) {
            Some(LinkStats {
                srtt_us: Some(r),
                rttvar_us: Some(v),
                ..
            }) => (r, v),
            _ => (self.config.initial_rtt_us, self.config.initial_rttvar_us),
        };
        let error = self.lead_error(now, rtt, rttvar)?;
        self.guard.advance(now)?;
        let r = self.advance(now, error, link, sample);
        self.terminal(r)
    }

    /// target − local tick in sub-ticks (TS `update`'s `error`), or 0 before any offset sample.
    fn lead_error(&self, now: Time, rtt_us: u64, rttvar_us: u64) -> Result<i128, ClientError> {
        let Some(s) = self.session.as_ref() else {
            return Err(ClientError::NotStarted);
        };
        let Some(offset) = self.head_offset else {
            return Ok(0);
        };
        let rate = s.tick_rate.get();
        let off = offset.get(now, rate)?;
        let overflow = ClientError::TimeOverflow;
        // margin = max(2 × rttvar, step ÷ 2) + step.
        let margin = us_sub(rttvar_us, rate)?
            .checked_mul(2)
            .ok_or(overflow)?
            .max(TICK_SUB / 2)
            .checked_add(TICK_SUB)
            .ok_or(overflow)?;
        // target = (now + offset + rtt + margin) ÷ step + 1 − inputDelay, in sub-ticks.
        let delay = TICK_SUB
            .checked_mul(i128::from(self.config.input_delay_ticks))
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
            // error > 8 ticks, so floor(error) − 2 ≥ 6.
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
        let delay = i64::from(self.config.input_delay_ticks);
        self.fill_writes = 0;
        for _ in 0..steps {
            let t = signed(s.local_tick).wrapping_add(1);
            // TS fillInputsThrough(t + delay − 1): ticks skipped by catch-up or joins repeat
            // the last input, and that same value is what gets sent.
            let through = t.wrapping_add(delay).wrapping_sub(1);
            // The ring holds the newest `history_ticks` keys, so a fill write older than that
            // would be overwritten later in this same loop: start the fill there, and the ring
            // ends identical (review A: a far Resync made this loop unbounded).
            let window = i64::from(self.config.history_ticks);
            let mut f = signed(s.highest_input_tick)
                .wrapping_add(1)
                .max(through.wrapping_sub(window).wrapping_add(1))
                .max(0);
            while f <= through {
                s.local_inputs
                    .set(to_tick(f)?.get(), self.last_own.clone())
                    .ok_or(ClientError::Config)?;
                bump_by(&mut self.fill_writes, 1);
                f = f.wrapping_add(1);
            }
            if through > signed(s.highest_input_tick) {
                s.highest_input_tick = Some(to_tick(through)?);
            }
            let input = sample(to_tick(t)?);
            let key = to_tick(t.wrapping_add(delay))?;
            s.local_inputs
                .set(key.get(), input.clone())
                .ok_or(ClientError::Config)?;
            if i64::from(key.get()) > signed(s.highest_input_tick) {
                s.highest_input_tick = Some(key);
            }
            self.last_own = input;
            s.local_tick = Some(to_tick(t)?);
        }
        // floor(error × 256 ÷ TICK_SUB), toward −∞.
        self.stats.lead_error_256 = i64::try_from(
            error
                .checked_mul(256)
                .ok_or(ClientError::TimeOverflow)?
                .div_euclid(TICK_SUB),
        )
        .map_err(|_| ClientError::TimeOverflow)?;
        let heartbeat = match self.last_input_send_at {
            None => true,
            Some(at) => now.micros_since(at)? >= self.config.input_heartbeat_us.get(),
        };
        if steps > 0 || heartbeat {
            self.send_inputs(link)?;
            self.last_input_send_at = Some(now);
        }
        Ok(())
    }

    /// Sends every unacknowledged input, at most the newest 32, the acknowledgement and the
    /// pending hash report (TS `sendInputs`).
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
            let key = to_tick(t)?.get();
            // TS `localInputs.get(t) ?? lastOwnInput`: a tick the ring no longer holds (one
            // before a later State restarted the timeline) repeats the last input.
            let input = match s.local_inputs.get(key) {
                Some(i) => i,
                None => &self.last_own,
            };
            self.inputs.push(input.clone());
            t = t.wrapping_add(1);
        }
        let hash = self.pending_hash.map(|p| HashReport {
            tick: p.tick.get(),
            hash: p.hash,
        });
        let start = u32::try_from(start).map_err(|_| ClientError::Sim(SimError::TickOutOfRange))?;
        let mut w = Writer::new(&mut self.msg_buf);
        wire::encode_inputs(
            self.sim.input_codec(),
            &mut w,
            s.confirmed_tick,
            start,
            &self.inputs,
            hash,
        )
        .map_err(ClientError::Encode)?;
        let msg = w.written().map_err(|e| ClientError::Encode(e.into()))?;
        if link.send((), Reliability::Unreliable, msg).is_err() {
            bump_by(&mut self.stats.unreliable_refused, 1);
        }
        if let Some(p) = self.pending_hash.as_mut() {
            bump_by(&mut self.stats.hash_reports, 1);
            p.sends_left = p.sends_left.wrapping_sub(1);
            if p.sends_left == 0 {
                self.pending_hash = None;
            }
        }
        Ok(())
    }
}

/// What [`Client::probe`] reports (`test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientProbe {
    /// Confirm rows held ahead of the confirmed tick: at most `history_ticks ÷ 2`.
    pub held_rows: usize,
    /// Local-input ring writes the last `update` made filling skipped ticks.
    pub fill_writes: u64,
}

/// The client's counters (C15 › Per-client counters). Polled. Prediction's counters
/// (`localTick`, `predictionDepth`, rollbacks) and `resyncs` arrive with M2-WP15.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientStats {
    /// Local ticks added by catch-up beyond the clock's own steps (TS `catchUpTicks`).
    pub catch_up_ticks: u64,
    /// Local ticks the client held back because it ran ahead of its lead target, or had no
    /// room left (TS `heldTicks`).
    pub held_ticks: u64,
    /// The lead error at the last update, target − local tick, in 1/256 ticks, rounded
    /// toward −∞ (TS `leadErrorTicks`, a fractional tick; a gauge, not a counter).
    pub lead_error_256: i64,
    /// Hash reports sent.
    pub hash_reports: u64,
    /// Confirms received before the session's State, dropped unread (C15 › Dropped).
    pub confirms_before_state: u64,
    /// Unreliable sends (Inputs) the link refused.
    pub unreliable_refused: u64,
}

/// A refused lockstep client call (C15). Codes `0x3600..=0x36FF`. A failure found before
/// anything commits changes no state (C2). A `Sim` error from stepping confirmed state faults
/// the client terminally: every later call returns it (the response is M2-WP10's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed.
    TimeOverflow,
    /// A configuration value outside its domain.
    Config,
    /// The server's message is FATAL (PROTOCOL §Model messages): the client closes.
    Fatal(WireError),
    /// Stepping confirmed state faulted; the response is M2-WP10's (C14 › Faults).
    Sim(SimError),
    /// A call that needs the session's State before it arrived.
    NotStarted,
    /// The client's own Inputs could not be encoded: it does not fit one unreliable message
    /// (1164 bytes), or the sim's codecs refused an input or the confirmed state, which a sim
    /// whose codecs meet C14's laws never does.
    Encode(WireError),
    /// v2: a fold's `encode_from` was refused or broke L7, which a sim whose codec meets C14's laws
    /// never does.
    Slice(SliceError),
    /// v2: a State whose hash interval cannot hold this client's fold: the clone's tick and L7's
    /// slices at this client's slice, one a stepped tick (C15v2 › Whole or sliced).
    SlicesExceedHashInterval,
}

impl From<TimeError> for ClientError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

impl ErrorCode for ClientError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x3600,
            Self::TimeOverflow => 0x3601,
            Self::Config => 0x3602,
            Self::Fatal(_) => 0x3603,
            Self::Sim(_) => 0x3604,
            Self::NotStarted => 0x3605,
            Self::Encode(_) => 0x3606,
            Self::Slice(_) => 0x3607,
            Self::SlicesExceedHashInterval => 0x3608,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Config => f.write_str("lockstep client config outside its domain"),
            Self::Fatal(e) => write!(f, "fatal server message: {e}"),
            Self::Sim(e) => write!(f, "lockstep client: {e}"),
            Self::NotStarted => f.write_str("no State received yet"),
            Self::Encode(e) => write!(f, "lockstep client encode: {e}"),
            Self::Slice(e) => write!(f, "lockstep client fold: {e}"),
            Self::SlicesExceedHashInterval => {
                f.write_str("the fold exceeds the State's hash interval")
            }
        }
    }
}

impl core::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fatal(e) => Some(e),
            Self::Sim(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Slice(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
