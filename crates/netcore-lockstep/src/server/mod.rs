//! The authoritative-timeline lockstep server (PROTOCOL §Lockstep server commit rule;
//! docs/m2/CONTRACTS.md C15 › Lockstep server). Security-class (docs/m2/PLAN.md §3.1): it
//! handles every client's input. [`ServerError`] and [`PlayerStats`] are owned by M2-WP0;
//! the server by M2-WP2 (item 1: the commit rule, Confirm streaming, hash recording and
//! comparison with a mismatch counted only) and M2-WP15 (resync, rejoin, supersede).
//!
//! The server commits tick T on its own clock whether or not every player has spoken, and
//! steps the sim headlessly to record its hash. It names peers by the C13 link's handle
//! (`ConnId` over C7), and receives each client message already split from the transport by
//! the driver; it decodes only through [`crate::wire`].

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_base::hash::fnv1a32;
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::reliable::{MAX_MESSAGE, MAX_UNRELIABLE};
use netcore_proto::{MessageLink, MonotonicGuard, Time, TimeError};
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, SliceError, Slot, StateCodec, Tick};

use crate::wire::{
    self, ConfirmBody, InputStorage, MAX_CONFIRM_TICKS, MAX_STATE_BYTES, Reason, StateHeader,
    TickRate, WireError,
};

pub mod v2;

/// The server keeps 64 hashes, as TS's `TickBuffer(64)` (C15 › Hashes).
const HASH_RING: usize = 64;
/// A hash key's ring index is its low six bits.
const HASH_MASK: u32 = 63;
/// TS's `CONFIRM_HEARTBEAT_MS`: with the head unchanged, a player's Confirm is resent at most
/// every 50 ms.
const CONFIRM_HEARTBEAT_US: u64 = 50_000;
/// A Confirm's header is at most this long: the type byte, three `varU` of at most 5 bytes,
/// and a count of at most 64, one byte. `confirm_budget_bytes − 24` bounds the rows (TS's
/// `maxMessageBytes − 24`).
const CONFIRM_HEADER_MAX: u32 = 21;
/// TS's slack between `maxMessageBytes` and the rows' budget.
const CONFIRM_SLACK: u32 = 24;
/// The largest history and lead the configuration accepts, a memory bound: the history
/// holds `history_ticks × player_count` inputs, and a player holds at most lead + 1 pending
/// entries: one per tick in (head, head + lead], and one for the late inputs folded together.
const MAX_HISTORY_TICKS: u32 = 1 << 16;
/// See [`MAX_HISTORY_TICKS`].
const MAX_LEAD_TICKS: u32 = 1 << 16;
/// TS's catch-up cap: after a stall, at most `4 × tickRate` ticks commit in one update.
const CATCH_UP_SECONDS: u32 = 4;
const MICROS_PER_SECOND: u64 = 1_000_000;

/// A lockstep server's configuration (C15 › Lockstep server), with TS's defaults. It cannot
/// hold a value outside its domain: each setter refuses one with [`ServerError::Config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    player_count: PlayerCount,
    seed: u32,
    tick_rate: TickRate,
    hash_interval: NonZeroU32,
    history_ticks: u32,
    max_lead_ticks: u32,
    confirm_budget_bytes: u32,
}

impl ServerConfig {
    /// A session of `player_count` players at `tick_rate`, its sim created from `seed`, with
    /// TS's defaults: a hash every ⌈tickRate ÷ 2⌉ ticks (TS rounds half up), a history of
    /// 1024 ticks, a maximum lead of 2 × tickRate ticks and a Confirm budget of 1100 bytes.
    #[must_use]
    pub const fn new(player_count: PlayerCount, tick_rate: TickRate, seed: u32) -> Self {
        let rate = tick_rate.get();
        // rate ≤ 1000, so neither sum overflows; ⌈rate ÷ 2⌉ ≥ 1 for rate ≥ 1.
        let half = rate.div_ceil(2);
        let hash_interval = match NonZeroU32::new(half) {
            Some(h) => h,
            None => NonZeroU32::MIN,
        };
        Self {
            player_count,
            seed,
            tick_rate,
            hash_interval,
            history_ticks: 1024,
            max_lead_ticks: rate.wrapping_mul(2),
            confirm_budget_bytes: 1100,
        }
    }

    /// Ticks between hash records and reports, at least 1.
    ///
    /// # Errors
    /// [`ServerError::Config`] for 0.
    pub const fn with_hash_interval(mut self, ticks: u32) -> Result<Self, ServerError> {
        match NonZeroU32::new(ticks) {
            Some(t) => {
                self.hash_interval = t;
                Ok(self)
            }
            None => Err(ServerError::Config),
        }
    }

    /// Committed rows kept for players catching up: a power of two, at most 2¹⁶.
    ///
    /// # Errors
    /// [`ServerError::Config`] otherwise.
    pub const fn with_history_ticks(mut self, ticks: u32) -> Result<Self, ServerError> {
        if !ticks.is_power_of_two() || ticks > MAX_HISTORY_TICKS {
            return Err(ServerError::Config);
        }
        self.history_ticks = ticks;
        Ok(self)
    }

    /// Inputs further than this ahead of the head are rejected (PROTOCOL §Lockstep); at most
    /// 2¹⁶.
    ///
    /// # Errors
    /// [`ServerError::Config`] above 2¹⁶.
    pub const fn with_max_lead_ticks(mut self, ticks: u32) -> Result<Self, ServerError> {
        if ticks > MAX_LEAD_TICKS {
            return Err(ServerError::Config);
        }
        self.max_lead_ticks = ticks;
        Ok(self)
    }

    /// TS's `maxMessageBytes`: each Confirm's rows fill at most `bytes − 24`. At least 24,
    /// and small enough that the worst-case Confirm (a 21-byte header plus the rows) fits one
    /// unreliable message, 1164 bytes (C6's `MAX_UNRELIABLE`), so a Confirm never meets
    /// `TooLarge`: at most 1167.
    ///
    /// # Errors
    /// [`ServerError::Config`] outside 24..=1167.
    pub const fn with_confirm_budget_bytes(mut self, bytes: u32) -> Result<Self, ServerError> {
        if bytes < CONFIRM_SLACK || !confirm_fits(bytes) {
            return Err(ServerError::Config);
        }
        self.confirm_budget_bytes = bytes;
        Ok(self)
    }

    /// The player count.
    #[must_use]
    pub const fn player_count(&self) -> PlayerCount {
        self.player_count
    }

    /// The sim's seed.
    #[must_use]
    pub const fn seed(&self) -> u32 {
        self.seed
    }

    /// The tick rate.
    #[must_use]
    pub const fn tick_rate(&self) -> TickRate {
        self.tick_rate
    }

    /// The hash interval.
    #[must_use]
    pub const fn hash_interval(&self) -> NonZeroU32 {
        self.hash_interval
    }

    /// The history, in ticks.
    #[must_use]
    pub const fn history_ticks(&self) -> u32 {
        self.history_ticks
    }

    /// The maximum lead, in ticks.
    #[must_use]
    pub const fn max_lead_ticks(&self) -> u32 {
        self.max_lead_ticks
    }

    /// The Confirm budget, in bytes.
    #[must_use]
    pub const fn confirm_budget_bytes(&self) -> u32 {
        self.confirm_budget_bytes
    }
}

/// Whether a Confirm budget of `bytes` (≥ 24) keeps every Confirm within one unreliable
/// message.
const fn confirm_fits(bytes: u32) -> bool {
    match bytes.checked_sub(CONFIRM_SLACK) {
        Some(rows) => match rows.checked_add(CONFIRM_HEADER_MAX) {
            // A u32 widens exactly into usize on every supported target (32 or 64 bits).
            Some(worst) => worst as usize <= MAX_UNRELIABLE,
            None => false,
        },
        None => false,
    }
}

/// The committed rows, a ring of `history_ticks` rows (TS's `TickBuffer`).
#[derive(Clone, Debug)]
struct History<I> {
    ticks: Vec<Option<Tick>>,
    rows: Vec<I>,
    players: usize,
    mask: usize,
}

impl<I: Clone> History<I> {
    fn new(capacity: u32, players: PlayerCount, fill: &I) -> Result<Self, ServerError> {
        let cap = usize::try_from(capacity).map_err(|_| ServerError::Config)?;
        let players = usize::from(players.get());
        let items = cap.checked_mul(players).ok_or(ServerError::Config)?;
        Ok(Self {
            ticks: vec![None; cap],
            rows: vec![fill.clone(); items],
            players,
            // A power of two, at least 1 (ServerConfig), so the mask is its predecessor.
            mask: cap.checked_sub(1).ok_or(ServerError::Config)?,
        })
    }

    fn range(&self, t: Tick) -> Option<(usize, core::ops::Range<usize>)> {
        let i = usize::try_from(t.get()).ok()? & self.mask;
        let start = i.checked_mul(self.players)?;
        Some((i, start..start.checked_add(self.players)?))
    }

    fn get(&self, t: Tick) -> Option<&[I]> {
        let (i, r) = self.range(t)?;
        if *self.ticks.get(i)? != Some(t) {
            return None;
        }
        self.rows.get(r)
    }

    /// Records `row` as tick `t`'s.
    fn set(&mut self, t: Tick, row: &[I]) -> Option<()> {
        let (i, r) = self.range(t)?;
        self.rows.get_mut(r)?.clone_from_slice(row);
        *self.ticks.get_mut(i)? = Some(t);
        Some(())
    }
}

/// A ring of 64 entries, the hash ring's size, indexed by a hash key's low six bits: every key
/// has its slot by construction, so no lookup can miss (verify V3).
#[derive(Clone, Copy, Debug)]
struct KeyRing<T>([T; HASH_RING]);

impl<T: Copy> KeyRing<T> {
    const fn new(fill: T) -> Self {
        Self([fill; HASH_RING])
    }

    #[allow(
        clippy::indexing_slicing,
        reason = "key & 63 is below 64, the array's length, for every key: the index is in bounds"
    )]
    const fn slot(&self, key: u32) -> &T {
        &self.0[(key & HASH_MASK) as usize]
    }

    #[allow(
        clippy::indexing_slicing,
        reason = "key & 63 is below 64, the array's length, for every key: the index is in bounds"
    )]
    const fn slot_mut(&mut self, key: u32) -> &mut T {
        &mut self.0[(key & HASH_MASK) as usize]
    }
}

/// One pending input, or late inputs folded into one (review C).
#[derive(Clone, Debug)]
struct Pending<I> {
    /// The newest tick folded in.
    tick: Tick,
    input: I,
    /// How many received inputs it stands for.
    inputs: u64,
}

/// One joined player.
#[derive(Clone, Debug)]
struct Player<P, I> {
    peer: P,
    slot: Slot,
    /// Received inputs not yet committed, strictly increasing by tick.
    pending: VecDeque<Pending<I>>,
    /// The newest input tick received (or the head at join).
    highest: Option<Tick>,
    last_committed: I,
    /// The client's acknowledgement: its confirmed tick.
    ack: Option<Tick>,
    /// The tick of the last State sent, and whether the client has yet to acknowledge it.
    resync_tick: Option<Tick>,
    resync_pending: bool,
    last_confirm_at: Option<Time>,
    last_confirm_head: Option<Tick>,
    /// The hash keys counted as mismatches, in a ring of 64 indexed as the hash ring is, so
    /// each mismatching hash tick counts once however its reports are repeated or reordered
    /// (review E). A key the hash ring no longer holds is `expired` before it gets here.
    mismatched: KeyRing<Option<u32>>,
    stats: PlayerStats,
}

/// A tick as TS's number, −1 for none.
fn signed(t: Option<Tick>) -> i64 {
    t.map_or(-1, |t| i64::from(t.get()))
}

/// Counts one more, modulo 2⁶⁴ (a statistics counter).
const fn bump(c: &mut u64) {
    *c = c.wrapping_add(1);
}

/// The authoritative-timeline lockstep server (C15 › Lockstep server), generic over the
/// sim and the link's peer handle `P` (C13).
#[derive(Debug)]
pub struct Server<S: Simulation, P> {
    sim: S,
    config: ServerConfig,
    state: S::State,
    head: Option<Tick>,
    /// The first update's time, t₀; `None` until then.
    start: Option<Time>,
    /// Ticks the catch-up cap skipped: TS moves its start time forward by as many steps.
    skipped: u64,
    guard: MonotonicGuard,
    /// The terminal fault, once one occurred; every later call returns it.
    fault: Option<ServerError>,
    /// Which peer holds each slot.
    slots: Vec<Option<P>>,
    /// The joined players, in join order (TS's `Map` insertion order).
    players: Vec<Player<P, S::Input>>,
    history: History<S::Input>,
    /// `(hash key, hash)`, keyed `tick ÷ hash_interval`, a ring of 64.
    hashes: KeyRing<Option<(u32, u32)>>,
    neutral: S::Input,
    row: Vec<S::Input>,
    inputs: InputStorage<S::Input>,
    state_buf: Vec<u8>,
    msg_buf: Vec<u8>,
    body_buf: Vec<u8>,
}

impl<S: Simulation, P: Copy + Ord + fmt::Debug> Server<S, P> {
    /// A server for `config`, its state the sim's `create(seed, player_count)`.
    ///
    /// # Errors
    /// [`ServerError::Sim`] when `create` fails; [`ServerError::Config`] when the sim's
    /// declared state size exceeds [`MAX_STATE_BYTES`], which no State could carry.
    pub fn new(sim: S, config: ServerConfig) -> Result<Self, ServerError> {
        let state = sim
            .create(config.seed, config.player_count)
            .map_err(ServerError::Sim)?;
        let max_state = sim.state_codec().max_len();
        if u32::try_from(max_state).map_or(true, |n| n > MAX_STATE_BYTES) {
            return Err(ServerError::Config);
        }
        let neutral = sim.neutral_input();
        let players = usize::from(config.player_count.get());
        let budget = config
            .confirm_budget_bytes
            .checked_sub(CONFIRM_SLACK)
            .and_then(|b| usize::try_from(b).ok())
            .ok_or(ServerError::Config)?;
        let msg_len = usize::try_from(MAX_MESSAGE).map_err(|_| ServerError::Config)?;
        Ok(Self {
            history: History::new(config.history_ticks, config.player_count, &neutral)?,
            hashes: KeyRing::new(None),
            row: vec![neutral.clone(); players],
            inputs: InputStorage::new(neutral.clone()),
            slots: vec![None; players],
            players: Vec::new(),
            neutral,
            state_buf: vec![0; max_state],
            msg_buf: vec![0; msg_len],
            body_buf: vec![0; budget],
            sim,
            config,
            state,
            head: None,
            start: None,
            skipped: 0,
            guard: MonotonicGuard::new(),
            fault: None,
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The committed head, `None` before the first commit.
    #[must_use]
    pub const fn head(&self) -> Option<Tick> {
        self.head
    }

    /// The authoritative state at the head (TS's `authoritativeState`).
    #[must_use]
    pub const fn state(&self) -> &S::State {
        &self.state
    }

    /// The terminal fault, if one occurred.
    #[must_use]
    pub const fn fault(&self) -> Option<ServerError> {
        self.fault
    }

    /// `peer`'s counters, or `None` for a peer that holds no slot.
    #[must_use]
    pub fn player_stats(&self, peer: P) -> Option<PlayerStats> {
        self.players
            .iter()
            .find(|p| p.peer == peer)
            .map(|p| p.stats)
    }

    /// `peer`'s slot, or `None` for a peer that holds none.
    #[must_use]
    pub fn slot(&self, peer: P) -> Option<Slot> {
        self.players.iter().find(|p| p.peer == peer).map(|p| p.slot)
    }

    fn check_fault(&self) -> Result<(), ServerError> {
        self.fault.map_or(Ok(()), Err)
    }

    /// Binds `peer` to the lowest free slot (TS's `slots.indexOf(undefined)`) and sends it
    /// the State, reason start: the state at the head and the row committed there (neutral
    /// inputs before the first commit). Atomic: on any error no slot is taken and nothing is
    /// sent.
    ///
    /// # Errors
    /// [`ServerError::AlreadyJoined`], [`ServerError::SessionFull`],
    /// [`ServerError::StateTooLarge`] for a State over the server → client maximum (2²⁰),
    /// [`ServerError::Link`] when the link refuses the reliable send, or the terminal fault.
    /// [`ServerError::Encode`], when the sim's codecs refuse the state or the row, is also
    /// recorded as the terminal fault, like `Sim` (C15).
    pub fn join(
        &mut self,
        peer: P,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<Slot, ServerError> {
        self.check_fault()?;
        let r = self.join_inner(peer, link);
        if let Err(e @ ServerError::Encode(_)) = r {
            self.fault = Some(e);
        }
        r
    }

    /// [`Server::join`] after the fault check, before an `Encode` error is recorded.
    fn join_inner(
        &mut self,
        peer: P,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<Slot, ServerError> {
        if self.players.iter().any(|p| p.peer == peer) {
            return Err(ServerError::AlreadyJoined);
        }
        let free = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(ServerError::SessionFull)?;
        let slot = u8::try_from(free)
            .ok()
            .and_then(|n| Slot::new(n).ok())
            .ok_or(ServerError::SessionFull)?;
        let header = StateHeader {
            reason: Reason::Start,
            slot,
            player_count: self.config.player_count,
            tick_rate: self.config.tick_rate,
            hash_interval: self.config.hash_interval,
            tick: self.head,
        };
        let state_len = {
            let mut w = Writer::new(&mut self.state_buf);
            self.sim
                .state_codec()
                .encode(&self.state, &mut w)
                .map_err(|e| ServerError::Encode(e.into()))?;
            w.len()
        };
        let state_bytes =
            self.state_buf
                .get(..state_len)
                .ok_or(ServerError::Encode(WireError::Codec(
                    CodecError::OutOfRange,
                )))?;
        let last = match self.head.and_then(|h| self.history.get(h)) {
            Some(row) => row,
            None => {
                self.row.fill(self.neutral.clone());
                &self.row
            }
        };
        let mut w = Writer::new(&mut self.msg_buf);
        match wire::encode_state(self.sim.input_codec(), &mut w, &header, last, state_bytes) {
            Ok(()) => {}
            Err(WireError::Codec(CodecError::BufferTooSmall | CodecError::OverMaximum)) => {
                return Err(ServerError::StateTooLarge);
            }
            Err(e) => return Err(ServerError::Encode(e)),
        }
        let msg = w.written().map_err(|e| ServerError::Encode(e.into()))?;
        link.send(peer, Reliability::Reliable, msg)
            .map_err(ServerError::Link)?;
        let fill = self.slots.get_mut(free).ok_or(ServerError::SessionFull)?;
        *fill = Some(peer);
        self.players.push(Player {
            peer,
            slot,
            pending: VecDeque::new(),
            highest: self.head,
            last_committed: self.neutral.clone(),
            ack: None,
            resync_tick: self.head,
            resync_pending: true,
            last_confirm_at: None,
            last_confirm_head: None,
            mismatched: KeyRing::new(None),
            stats: PlayerStats::default(),
        });
        Ok(slot)
    }

    /// Releases `peer`'s slot; the slot commits neutral input from the next tick (PROTOCOL
    /// §Lockstep commit rule, step 4).
    ///
    /// # Errors
    /// [`ServerError::UnknownPeer`], or the terminal fault.
    pub fn leave(&mut self, peer: P) -> Result<(), ServerError> {
        self.check_fault()?;
        let i = self
            .players
            .iter()
            .position(|p| p.peer == peer)
            .ok_or(ServerError::UnknownPeer)?;
        let p = self.players.remove(i);
        if let Some(s) = self.slots.get_mut(usize::from(p.slot.get())) {
            *s = None;
        }
        Ok(())
    }

    /// One message from `peer`: an Inputs, whose inputs join the pending inputs (those beyond
    /// `head + max_lead_ticks` are rejected and counted), whose acknowledgement is recorded,
    /// and whose hash report is compared or dropped and counted (C15 › Hashes).
    ///
    /// # Errors
    /// [`ServerError::Fatal`] for a message the server does not accept, including
    /// [`WireError::AckBeyondHead`]: the driver closes the connection, and nothing changed.
    /// [`ServerError::Backward`], [`ServerError::UnknownPeer`], or the terminal fault.
    pub fn receive(&mut self, now: Time, peer: P, msg: &[u8]) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        let i = self
            .players
            .iter()
            .position(|p| p.peer == peer)
            .ok_or(ServerError::UnknownPeer)?;
        let m = wire::decode_inputs(self.sim.input_codec(), msg, &mut self.inputs)
            .map_err(ServerError::Fatal)?;
        let head = signed(self.head);
        if signed(m.confirmed) > head {
            return Err(ServerError::Fatal(WireError::AckBeyondHead));
        }
        self.guard.advance(now)?;
        let interval = self.config.hash_interval;
        // head ≥ −1 and the lead ≤ 2¹⁶: no overflow in i64.
        let limit = head.wrapping_add(i64::from(self.config.max_lead_ticks));
        let Some(p) = self.players.get_mut(i) else {
            return Err(ServerError::UnknownPeer);
        };
        // Not max(): TS records the acknowledgement as sent (a resync moves it back).
        p.ack = m.confirmed;
        let mut rejected = 0_u64;
        for (k, input) in (0_u64..).zip(m.inputs.iter()) {
            // start_tick + k < 2³² + 32: no overflow in i64.
            let t = i64::from(m.start_tick).wrapping_add(k.cast_signed());
            if t <= signed(p.highest) {
                continue;
            }
            // Past 2³² − 2 is beyond any head + lead a session reaches, and no Tick holds it.
            let tick = u32::try_from(t).ok().and_then(|t| Tick::new(t).ok());
            match tick {
                Some(tick) if t <= limit => {
                    // A late input (at or before the head) folds into the back entry, which is
                    // late too: every entry at or before the head is drained at each commit,
                    // and `highest` only rises, so a late input finds only late entries before
                    // it. The fold is commit's own left fold, so the committed input and
                    // `late_inputs` are as before, and pending stays within the lead + 1
                    // (review C).
                    match p.pending.back_mut() {
                        Some(back) if t <= head => {
                            back.input = self.sim.merge_inputs(&back.input, input);
                            back.tick = tick;
                            back.inputs = back.inputs.wrapping_add(1);
                        }
                        _ => p.pending.push_back(Pending {
                            tick,
                            input: input.clone(),
                            inputs: 1,
                        }),
                    }
                    p.highest = Some(tick);
                }
                _ => {
                    // The count is at most 32, and k below it.
                    rejected = (m.inputs.len() as u64).wrapping_sub(k);
                    break;
                }
            }
        }
        p.stats.rejected_inputs = p.stats.rejected_inputs.wrapping_add(rejected);
        if let Some(h) = m.hash {
            let drops = &mut p.stats.hash_drops;
            if i64::from(h.tick) > head {
                bump(&mut drops.future);
            } else if h.tick % interval != 0 {
                bump(&mut drops.not_a_hash_tick);
            } else if p.resync_pending && i64::from(h.tick) <= signed(p.resync_tick) {
                bump(&mut drops.resync_pending);
            } else {
                let key = h.tick / interval;
                match hash_get(&self.hashes, key) {
                    None => bump(&mut drops.expired),
                    Some(expected) if expected != h.hash => {
                        let seen = p.mismatched.slot_mut(key);
                        if *seen != Some(key) {
                            *seen = Some(key);
                            bump(&mut p.stats.hash_mismatches);
                        }
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    /// When `update` next has work: the next tick's commit time, or a player's 50 ms Confirm
    /// heartbeat if that is sooner. `None` before the first update, which starts the clock
    /// (any time will do), or when the next deadline is past `Time`'s range.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        let start = self.start?;
        let next = signed(self.head).wrapping_add(2).cast_unsigned();
        let ticks = next.checked_add(self.skipped)?;
        let rate = u64::from(self.config.tick_rate.get());
        // A TickRate is at least 1, so div_ceil's divisor is never 0.
        let us = ticks.checked_mul(MICROS_PER_SECOND)?.div_ceil(rate);
        let mut at = start.checked_add_micros(us).ok()?;
        for p in &self.players {
            if let Some(last) = p.last_confirm_at
                && let Ok(beat) = last.checked_add_micros(CONFIRM_HEARTBEAT_US)
            {
                at = at.min(beat);
            }
        }
        Some(at)
    }

    /// Commits every tick due at `now` (C15 › Tick schedule: tick T is due at t₀ +
    /// ⌈(T + 1) × 10⁶ ÷ tickRate⌉ µs, t₀ being the first update), steps the sim, records the
    /// hash, and streams each player its Confirm, in join order.
    ///
    /// # Errors
    /// [`ServerError::Backward`] or [`ServerError::TimeOverflow`], changing nothing; and,
    /// terminally, [`ServerError::Sim`] when the sim faults or the tick passes
    /// [`Tick::MAX`], or [`ServerError::Encode`] when its codecs refuse.
    pub fn update(
        &mut self,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<(), ServerError> {
        self.check_fault()?;
        self.guard.check(now)?;
        let start = self.start.unwrap_or(now);
        let elapsed = now.micros_since(start)?;
        let rate = self.config.tick_rate.get();
        // elapsed < 2⁶⁴ and rate ≤ 1000: the product fits u128, and the quotient fits u64.
        let due = u128::from(elapsed)
            .wrapping_mul(u128::from(rate))
            .checked_div(u128::from(MICROS_PER_SECOND))
            .and_then(|d| u64::try_from(d).ok())
            .ok_or(ServerError::TimeOverflow)?;
        let head = i128::from(signed(self.head));
        let mut target = i128::from(due)
            .wrapping_sub(1)
            .wrapping_sub(i128::from(self.skipped));
        let cap = i128::from(CATCH_UP_SECONDS.wrapping_mul(rate));
        let mut skipped = self.skipped;
        if target.wrapping_sub(head) > cap {
            let excess = target.wrapping_sub(head).wrapping_sub(cap);
            skipped = u64::try_from(i128::from(skipped).wrapping_add(excess))
                .map_err(|_| ServerError::TimeOverflow)?;
            target = head.wrapping_add(cap);
        }
        self.guard.advance(now)?;
        self.start = Some(start);
        self.skipped = skipped;
        while i128::from(signed(self.head)) < target {
            if let Err(e) = self.commit() {
                self.fault = Some(e);
                return Err(e);
            }
        }
        for i in 0..self.players.len() {
            if let Err(e) = self.send_confirm(i, now, link) {
                self.fault = Some(e);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Commits the tick after the head (PROTOCOL §Lockstep, commit rule).
    fn commit(&mut self) -> Result<(), ServerError> {
        let tick = match self.head {
            None => Tick::ZERO,
            Some(h) => h.next().map_err(ServerError::Sim)?,
        };
        self.row.fill(self.neutral.clone());
        for p in &mut self.players {
            let take = p.pending.iter().take_while(|e| e.tick <= tick).count();
            if take == 0 {
                bump(&mut p.stats.substituted_ticks);
            } else {
                let mut merged: Option<S::Input> = None;
                for Pending {
                    tick: t,
                    input,
                    inputs,
                } in p.pending.drain(..take)
                {
                    if t < tick {
                        p.stats.late_inputs = p.stats.late_inputs.wrapping_add(inputs);
                    }
                    merged = Some(match merged {
                        None => input,
                        Some(older) => self.sim.merge_inputs(&older, &input),
                    });
                }
                if let Some(m) = merged {
                    p.last_committed = m;
                }
            }
            if let Some(slot) = self.row.get_mut(usize::from(p.slot.get())) {
                slot.clone_from(&p.last_committed);
            }
        }
        self.history
            .set(tick, &self.row)
            .ok_or(ServerError::Encode(WireError::Codec(
                CodecError::OutOfRange,
            )))?;
        let mut meter = Meter::new(self.sim.max_step_wu(self.config.player_count));
        self.sim
            .step(&mut self.state, &self.row, tick, &mut meter)
            .map_err(ServerError::Sim)?;
        self.head = Some(tick);
        let interval = self.config.hash_interval;
        if tick.get() % interval == 0 {
            let len = {
                let mut w = Writer::new(&mut self.state_buf);
                self.sim
                    .state_codec()
                    .encode(&self.state, &mut w)
                    .map_err(|e| ServerError::Encode(e.into()))?;
                w.len()
            };
            let bytes = self
                .state_buf
                .get(..len)
                .ok_or(ServerError::Encode(WireError::Codec(
                    CodecError::OutOfRange,
                )))?;
            let key = tick.get() / interval;
            *self.hashes.slot_mut(key) = Some((key, fnv1a32(bytes)));
        }
        Ok(())
    }

    /// Sends player `i` its Confirm: every committed row from its next needed tick, up to 64
    /// and the byte budget (TS `sendConfirm`).
    fn send_confirm(
        &mut self,
        i: usize,
        now: Time,
        link: &mut impl MessageLink<Peer = P>,
    ) -> Result<(), ServerError> {
        let head = self.head;
        let history = i64::from(self.config.history_ticks);
        let Some(p) = self.players.get_mut(i) else {
            return Ok(());
        };
        if p.resync_pending && signed(p.ack) >= signed(p.resync_tick) {
            p.resync_pending = false;
        }
        if let Some(at) = p.last_confirm_at
            && p.last_confirm_head == head
            && now.micros_since(at)? < CONFIRM_HEARTBEAT_US
        {
            return Ok(());
        }
        p.last_confirm_at = Some(now);
        p.last_confirm_head = head;
        let oldest = signed(head).wrapping_sub(history).wrapping_add(1);
        let after_state = if p.resync_pending {
            signed(p.resync_tick).wrapping_add(1)
        } else {
            0
        };
        let from = signed(p.ack).wrapping_add(1).max(after_state);
        if from < oldest {
            // TS resyncs this player here; the port counts, and M2-WP15 resyncs.
            bump(&mut p.stats.behind_history);
            return Ok(());
        }
        let highest = p.highest;
        let start = u32::try_from(from)
            .map_err(|_| ServerError::Encode(WireError::Codec(CodecError::OutOfRange)))?;
        let mut body = ConfirmBody::new(&mut self.body_buf);
        let mut prev: Option<&[S::Input]> = None;
        let mut t = from;
        while t <= signed(head) && body.count() < MAX_CONFIRM_TICKS {
            // from ≥ oldest, so the history holds every row from it to the head.
            let row = u32::try_from(t)
                .ok()
                .and_then(|t| Tick::new(t).ok())
                .and_then(|t| self.history.get(t))
                .ok_or(ServerError::Encode(WireError::Codec(
                    CodecError::OutOfRange,
                )))?;
            if !body
                .push_row(self.sim.input_codec(), row, prev)
                .map_err(ServerError::Encode)?
            {
                break;
            }
            prev = Some(row);
            t = t.wrapping_add(1);
        }
        let mut w = Writer::new(&mut self.msg_buf);
        wire::encode_confirm(&mut w, highest, head, start, &body).map_err(ServerError::Encode)?;
        let msg = w.written().map_err(|e| ServerError::Encode(e.into()))?;
        let refused = link.send(p.peer, Reliability::Unreliable, msg).is_err();
        if refused {
            bump(&mut p.stats.unreliable_refused);
        }
        Ok(())
    }
}

/// The hash recorded under `key`, if the ring still holds it.
fn hash_get(ring: &KeyRing<Option<(u32, u32)>>, key: u32) -> Option<u32> {
    match *ring.slot(key) {
        Some((k, h)) if k == key => Some(h),
        _ => None,
    }
}

/// One player's counters (C15 › Per-client counters). Polled; each only grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlayerStats {
    /// Inputs that arrived after their tick committed and were merged into a later one.
    pub late_inputs: u64,
    /// Ticks committed with the player's previous input because none had arrived.
    pub substituted_ticks: u64,
    /// Inputs for ticks beyond `head + maxLeadTicks`, rejected (PROTOCOL §Lockstep).
    pub rejected_inputs: u64,
    /// Hash ticks whose report differed from the server's hash: one per mismatching hash
    /// tick, however many of the client's repeats carry it (C15 › Hashes; item 1 counts only,
    /// the resync response is M2-WP15's).
    pub hash_mismatches: u64,
    /// Hash reports dropped, by reason (C15 › Hashes).
    pub hash_drops: HashDrops,
    /// Ticks on which the player's acknowledgement had fallen behind the input history, so no
    /// Confirm could reach it (TS resyncs here; the port counts, and M2-WP15 resyncs).
    pub behind_history: u64,
    /// Unreliable sends (Confirm) the link refused; the tick went on without them.
    pub unreliable_refused: u64,
}

/// Hash reports the server dropped without comparing, by reason (C15 › Hashes). TS drops
/// the same reports, uncounted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashDrops {
    /// For a tick beyond the server's head.
    pub future: u64,
    /// For a tick at or before the State the player has not yet acknowledged.
    pub resync_pending: u64,
    /// For a tick that is not a multiple of the hash interval.
    pub not_a_hash_tick: u64,
    /// For a hash tick older than the server's 64-entry hash ring holds.
    pub expired: u64,
}

/// A refused lockstep server call (C15). Codes `0x3500..=0x35FF`.
///
/// - A failure found before anything commits (a backward `now`, a bad config, an unknown or
///   already joined peer, a FATAL message) changes no state.
/// - `join` is atomic on every error: no slot is taken and nothing is sent.
/// - A `Sim` error from `update`, and an `Encode` error from `join` or `update`, fault the
///   session terminally: the server keeps the error and every later call returns it. The
///   long-term sim-fault response is M2-WP10's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerError {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed.
    TimeOverflow,
    /// A configuration value outside its domain.
    Config,
    /// `join` when every slot is taken.
    SessionFull,
    /// `join` for a peer that already holds a slot.
    AlreadyJoined,
    /// A call named a peer that holds no slot.
    UnknownPeer,
    /// The peer's message is FATAL (PROTOCOL §Model messages): the driver closes that
    /// connection.
    Fatal(WireError),
    /// The server's own step failed; the session response is M2-WP10's (C14 › Faults).
    Sim(SimError),
    /// A State message would exceed the server → client maximum (S6).
    StateTooLarge,
    /// The link refused a reliable send (State).
    Link(SendError),
    /// The server's own message could not be encoded: the sim's codecs refused its state or
    /// an input, which a sim whose codecs meet C14's laws never does.
    Encode(WireError),
    /// v2: `join` for an identity refused for the session (C13). C19 refuses its tokens, so this
    /// is the model's own guard.
    IdentityRefused,
    /// v2: `join` for an identity with a live connection: C13 orders the supersede's `leave` first.
    IdentityLive,
    /// v2: `join` of a new identity past `max_identities` (C19 stops issuing there).
    IdentityCap,
    /// v2: `join` after the session ended (C15v2).
    SessionEnded,
    /// v2: a State's tick whose row has left the history: no neutral row stands in for it.
    RowOutOfHistory,
    /// v2: a state above the whole-state limit whose codec cannot slice (C19 `StateNeedsSlicing`).
    StateNeedsSlicing,
    /// v2: a slice below the codec's `min_slice_bytes()` (C19 `SliceTooSmall`).
    SliceTooSmall,
    /// v2: the clone's tick and L7's slices do not fit one hash interval (C19
    /// `SlicesExceedHashInterval`).
    SlicesExceedHashInterval,
    /// v2: a fold's `encode_from` was refused or broke L7, which a sim whose codec meets C14's laws
    /// never does. Terminal, as [`Self::Encode`].
    Slice(SliceError),
}

impl From<TimeError> for ServerError {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

impl ErrorCode for ServerError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x3500,
            Self::TimeOverflow => 0x3501,
            Self::Config => 0x3502,
            Self::SessionFull => 0x3503,
            Self::AlreadyJoined => 0x3504,
            Self::UnknownPeer => 0x3505,
            Self::Fatal(_) => 0x3506,
            Self::Sim(_) => 0x3507,
            Self::StateTooLarge => 0x3508,
            Self::Link(_) => 0x3509,
            Self::Encode(_) => 0x350A,
            Self::IdentityRefused => 0x350B,
            Self::IdentityLive => 0x350C,
            Self::IdentityCap => 0x350D,
            Self::SessionEnded => 0x350E,
            Self::RowOutOfHistory => 0x350F,
            Self::StateNeedsSlicing => 0x3510,
            Self::SliceTooSmall => 0x3511,
            Self::SlicesExceedHashInterval => 0x3512,
            Self::Slice(_) => 0x3513,
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Config => f.write_str("lockstep server config outside its domain"),
            Self::SessionFull => f.write_str("every slot is taken"),
            Self::AlreadyJoined => f.write_str("peer already holds a slot"),
            Self::UnknownPeer => f.write_str("peer holds no slot"),
            Self::Fatal(e) => write!(f, "fatal client message: {e}"),
            Self::Sim(e) => write!(f, "lockstep server: {e}"),
            Self::StateTooLarge => f.write_str("State over the server-to-client maximum"),
            Self::Link(e) => write!(f, "lockstep server send: {e}"),
            Self::Encode(e) => write!(f, "lockstep server encode: {e}"),
            Self::IdentityRefused => f.write_str("identity refused for the session"),
            Self::IdentityLive => f.write_str("identity already has a live connection"),
            Self::IdentityCap => f.write_str("past the session's identity records"),
            Self::SessionEnded => f.write_str("the session has ended"),
            Self::RowOutOfHistory => f.write_str("a State's row has left the history"),
            Self::StateNeedsSlicing => {
                f.write_str("state above the whole-state limit cannot slice")
            }
            Self::SliceTooSmall => f.write_str("slice below the codec's minimum"),
            Self::SlicesExceedHashInterval => f.write_str("the fold exceeds the hash interval"),
            Self::Slice(e) => write!(f, "lockstep server fold: {e}"),
        }
    }
}

impl core::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fatal(e) => Some(e),
            Self::Sim(e) => Some(e),
            Self::Link(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Slice(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
