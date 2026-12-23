//! The replication client (docs/m2/CONTRACTS.md C15 › Replication client). [`ClientError`]
//! and [`ClientStats`] are owned by M2-WP0; the client by M2-WP3 (item 1: snapshot
//! decode-and-apply, acknowledgements, input sending) and M2-WP16 (prediction,
//! interpolation).
//!
//! It decodes and applies the server's Welcome and Snapshot only through [`crate::wire`],
//! whose decoders of server bytes are security-class.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_base::runs::ItemCodec;
use netcore_proto::conn::Reliability;
use netcore_proto::reliable::MAX_UNRELIABLE;
use netcore_proto::{MessageLink, MonotonicGuard, Time, TimeError};
use netcore_sim::{Schema, Tick};

use crate::clock::StepClock;
use crate::history::TickRing;
use crate::wire::{
    INPUTS_PER_PACKET, MAX_INPUT_SEQ, ServerMessage, SnapshotMsg, Welcome, WireError, World,
    decode_server_message, encode_input,
};
use crate::{bump, len64};

/// The client's counters (C15 › Per-client counters). Polled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientStats {
    /// Snapshots received and applied.
    pub snapshots_received: u64,
    /// Snapshots dropped because the client does not hold their baseline (PROTOCOL
    /// §Replication); the client keeps acknowledging its newest.
    pub missing_baseline: u64,
    /// Snapshots dropped because the client already holds a world for their tick.
    pub snapshots_held: u64,
    /// Snapshots received before the Welcome, dropped unread (C15 › Dropped).
    pub snapshots_before_welcome: u64,
    /// Unreliable sends (Input) the link refused.
    pub unreliable_refused: u64,
    /// Unacknowledged inputs a full pending buffer evicted, oldest first (M2PREP-C4; TS
    /// `inputsEvicted`).
    pub inputs_evicted: u64,
    /// Snapshots dropped because they are `world_history` or more ticks older than the
    /// newest: their ring slot is the newest world's (review M2-WP3 A; TS `snapshotsStale`).
    pub snapshots_stale: u64,
    /// v2: reconciliations, TS's `reconciliations`: the newest snapshot held the predicted
    /// subset and the unacknowledged inputs were replayed on it.
    pub reconciliations: u64,
    /// v2: rendered frames with nothing newer to interpolate towards, TS's `heldFrames`.
    pub held_frames: u64,
    /// v2: unacknowledged inputs replayed on the newest snapshot (a gauge), TS's
    /// `predictionDepth`.
    pub prediction_depth: u64,
    /// v2: the interpolation delay, rounded up to whole ticks (a gauge), TS's
    /// `interpolationDelayTicks`.
    pub interpolation_delay_ticks: u64,
    /// v2: faults in predicted state, each discarding the branch (resilience.md §3).
    pub prediction_faults: u64,
    /// v2: messages after this client closed, dropped unread.
    pub dropped_after_close: u64,
    /// v2: model closes the link refused: the connection was already gone.
    pub close_refused: u64,
}

/// A refused replication client call (C15). Codes `0x3A00..=0x3AFF`. An `Err` changes no
/// state (C2): a Snapshot's apply is atomic.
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
    /// A call that needs the Welcome before it arrived.
    NotStarted,
    /// A Snapshot would grow the world past the client's declared `max_world_entities`, a
    /// local limit of the port (a TS difference; the reference sessions never reach it).
    /// A protocol-level cap is a v2 item, M2-WP8's.
    WorldTooLarge,
    /// An Input did not fit the largest unreliable message, or the game's input codec
    /// refused to write an input (M2-WP3). Nothing changed.
    Encode(CodecError),
    /// The next input's sequence number would pass `MAX_INPUT_SEQ`, the largest an Input
    /// carries (M2-WP3): after 2³² − 1 ticks the session cannot take more input.
    SeqExhausted,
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
            Self::Backward => 0x3A00,
            Self::TimeOverflow => 0x3A01,
            Self::Config => 0x3A02,
            Self::Fatal(_) => 0x3A03,
            Self::NotStarted => 0x3A04,
            Self::WorldTooLarge => 0x3A05,
            Self::Encode(_) => 0x3A06,
            Self::SeqExhausted => 0x3A07,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backward => f.write_str("monotonic time went backward"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::Config => f.write_str("replication client config outside its domain"),
            Self::Fatal(e) => write!(f, "fatal server message: {e}"),
            Self::NotStarted => f.write_str("no Welcome received yet"),
            Self::WorldTooLarge => f.write_str("snapshot would exceed max_world_entities"),
            Self::Encode(e) => write!(f, "replication client encode: {e}"),
            Self::SeqExhausted => f.write_str("input sequence numbers exhausted"),
        }
    }
}

impl core::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fatal(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

/// The most entity entries the client's held worlds may total, `world_history ×
/// max_world_entities` (review M2-WP3 B): 2²⁰, about 30 MB of map nodes.
pub const MAX_HELD_ENTITIES: u64 = 1 << 20;

/// The replication client's configuration (C15 › Replication client): the session's schema
/// and input codec, and three local limits with TS's values. Each setter refuses a value
/// outside its domain with [`ClientError::Config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig<C> {
    schema: Schema,
    input_codec: C,
    world_history: u32,
    max_pending_inputs: NonZeroU32,
    max_world_entities: NonZeroU32,
}

impl<C> ClientConfig<C> {
    /// The session's `schema` and `input_codec`, with a world history of 128 ticks (TS
    /// `WORLD_HISTORY`), 256 pending inputs (TS `MAX_PENDING_INPUTS`) and a world of at
    /// most 8,192 entities (the reference sessions hold at most 2,000), so the worlds held
    /// fill [`MAX_HELD_ENTITIES`] exactly.
    #[allow(
        clippy::unwrap_used,
        reason = "consts: a None would fail the build, never a run"
    )]
    pub const fn new(schema: Schema, input_codec: C) -> Self {
        Self {
            schema,
            input_codec,
            world_history: 128,
            max_pending_inputs: const { NonZeroU32::new(256).unwrap() },
            max_world_entities: const { NonZeroU32::new(8192).unwrap() },
        }
    }

    /// The worlds kept, by tick: a power of two, at most 2¹⁶. A v2 client keeps at least
    /// [`v2::MIN_WORLD_HISTORY`], which [`v2::ReplicationClientV2::new`] refuses less than (M2-E23).
    ///
    /// # Errors
    /// [`ClientError::Config`] otherwise.
    pub fn with_world_history(self, n: u32) -> Result<Self, ClientError> {
        if TickRing::<()>::new(n).is_none() {
            return Err(ClientError::Config);
        }
        Ok(Self {
            world_history: n,
            ..self
        })
    }

    /// The unacknowledged inputs kept, `n ≥ 1`; a full buffer evicts the oldest
    /// (`inputs_evicted`, M2PREP-C4).
    ///
    /// # Errors
    /// [`ClientError::Config`] for 0.
    pub fn with_max_pending_inputs(self, n: u32) -> Result<Self, ClientError> {
        let max_pending_inputs = NonZeroU32::new(n).ok_or(ClientError::Config)?;
        Ok(Self {
            max_pending_inputs,
            ..self
        })
    }

    /// The most entities a world may hold, `n ≥ 1`: a Snapshot that would grow the world
    /// past it is refused with [`ClientError::WorldTooLarge`].
    ///
    /// # Errors
    /// [`ClientError::Config`] for 0.
    pub fn with_max_world_entities(self, n: u32) -> Result<Self, ClientError> {
        let max_world_entities = NonZeroU32::new(n).ok_or(ClientError::Config)?;
        Ok(Self {
            max_world_entities,
            ..self
        })
    }

    /// The schema.
    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The input codec.
    #[must_use]
    pub const fn input_codec(&self) -> &C {
        &self.input_codec
    }

    /// The worlds kept, by tick.
    #[must_use]
    pub const fn world_history(&self) -> u32 {
        self.world_history
    }

    /// The unacknowledged inputs kept.
    #[must_use]
    pub const fn max_pending_inputs(&self) -> NonZeroU32 {
        self.max_pending_inputs
    }

    /// The most entities a world may hold.
    #[must_use]
    pub const fn max_world_entities(&self) -> NonZeroU32 {
        self.max_world_entities
    }
}

/// What the Welcome started.
#[derive(Clone, Copy, Debug)]
struct Started {
    welcome: Welcome,
    clock: StepClock,
}

/// The replication client (C15 › Replication client; TS `ReplicationClient`), item 1:
/// snapshot decode-and-apply, acknowledgements and input sending. Prediction and
/// interpolation are M2-WP16's.
#[derive(Debug)]
pub struct ReplicationClient<C: ItemCodec> {
    config: ClientConfig<C>,
    guard: MonotonicGuard,
    started: Option<Started>,
    worlds: TickRing<World>,
    empty: World,
    latest_tick: Option<Tick>,
    ack_tick: Option<Tick>,
    /// The view tick the next Input carries, ⌊renderTick × 256⌋ (0 until the caller sets one).
    view_tick_256: u32,
    /// The last input's sequence number, `None` before the first.
    seq: Option<u32>,
    /// Unacknowledged inputs, oldest first, at most `max_pending_inputs`.
    pending: VecDeque<(u32, C::Item)>,
    last_processed_seq: Option<u32>,
    stats: ClientStats,
    /// The Input message under construction.
    buf: Vec<u8>,
}

impl<C: ItemCodec> ReplicationClient<C> {
    /// A client under `config`, waiting for the Welcome.
    ///
    /// # Errors
    /// [`ClientError::Config`] for a world history the setter would have refused, or when
    /// `world_history × max_world_entities` exceeds [`MAX_HELD_ENTITIES`]: every held world
    /// is its own map, so that product bounds what a server's snapshots can make the client
    /// hold (review M2-WP3 B). Checked here, so the setters' order does not matter.
    pub fn new(config: ClientConfig<C>) -> Result<Self, ClientError> {
        let held = u64::from(config.world_history)
            .checked_mul(u64::from(config.max_world_entities.get()))
            .ok_or(ClientError::Config)?;
        if held > MAX_HELD_ENTITIES {
            return Err(ClientError::Config);
        }
        let worlds = TickRing::new(config.world_history).ok_or(ClientError::Config)?;
        Ok(Self {
            config,
            guard: MonotonicGuard::new(),
            started: None,
            worlds,
            empty: World::new(),
            latest_tick: None,
            ack_tick: None,
            view_tick_256: 0,
            seq: None,
            pending: VecDeque::new(),
            last_processed_seq: None,
            stats: ClientStats::default(),
            buf: vec![0; MAX_UNRELIABLE],
        })
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> ClientStats {
        self.stats
    }

    /// The Welcome, once received.
    #[must_use]
    pub fn welcome(&self) -> Option<Welcome> {
        self.started.map(|s| s.welcome)
    }

    /// The newest snapshot tick applied, `None` before the first.
    #[must_use]
    pub const fn latest_tick(&self) -> Option<Tick> {
        self.latest_tick
    }

    /// The newest snapshot tick the client acknowledges, `None` before the first.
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

    /// The newest world (TS `latestWorld`): the one at [`Self::latest_tick`], or the empty
    /// world before the first snapshot or once the history no longer holds it.
    #[must_use]
    pub fn world(&self) -> &World {
        self.latest_tick
            .and_then(|t| self.worlds.get(t))
            .unwrap_or(&self.empty)
    }

    /// The world at snapshot tick `tick`, if the history holds it.
    #[must_use]
    pub fn world_at(&self, tick: Tick) -> Option<&World> {
        self.worlds.get(tick)
    }

    /// When `update` next has work: `None` before the Welcome; the latest `now` seen until
    /// the first `update` starts the clock; then the next tick's due time (`None` past the
    /// last representable `Time`).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        let s = self.started?;
        if !s.clock.started() {
            return Some(self.guard.last().unwrap_or(Time::ZERO));
        }
        s.clock.next_due()
    }

    /// One delivery from the server (TS `receive`): a Welcome starts the session (a later
    /// one restarts the clock, as TS's does); a Snapshot is decoded and applied in C15's
    /// pinned order. A Snapshot before the Welcome is dropped unread
    /// (`snapshots_before_welcome`); one for a tick the client holds is dropped
    /// (`snapshots_held`); one a `world_history` or more behind the newest, whose ring slot
    /// is the newest world's, is dropped before its baseline is looked up
    /// (`snapshots_stale`, review M2-WP3 A); one whose baseline the client does not hold is
    /// dropped (`missing_baseline`), and the client keeps acknowledging its newest. A
    /// dropped Snapshot's body is never read.
    ///
    /// # Errors
    /// [`ClientError::Backward`]; [`ClientError::Fatal`] for a message the client does not
    /// accept (C15 › FATAL checks), after which the client closes;
    /// [`ClientError::WorldTooLarge`]. Nothing changes on an error: the apply is atomic.
    pub fn receive(&mut self, now: Time, msg: &[u8]) -> Result<(), ClientError> {
        self.guard.check(now)?;
        match decode_server_message(msg).map_err(ClientError::Fatal)? {
            ServerMessage::Welcome(welcome) => {
                self.started = Some(Started {
                    welcome,
                    clock: StepClock::new(welcome.tick_rate),
                });
            }
            ServerMessage::Snapshot(s) => {
                if self.started.is_none() {
                    bump(&mut self.stats.snapshots_before_welcome, 1);
                } else {
                    self.on_snapshot(s)?;
                }
            }
        }
        self.guard.advance(now)?;
        Ok(())
    }

    fn on_snapshot(&mut self, s: SnapshotMsg<'_>) -> Result<(), ClientError> {
        let (h, body) = s.header().map_err(ClientError::Fatal)?;
        if self.worlds.get(h.tick).is_some() {
            bump(&mut self.stats.snapshots_held, 1);
            return Ok(());
        }
        // Its slot would be the newest world's: storing it would evict that world (review
        // M2-WP3 A, TS `snapshotsStale`). Checked before the baseline is looked up.
        let history = u64::from(self.config.world_history);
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
            .apply(base, &self.config.schema)
            .map_err(ClientError::Fatal)?;
        if len64(world.len()) > u64::from(self.config.max_world_entities.get()) {
            return Err(ClientError::WorldTooLarge);
        }
        // Unreachable after the stale check above (a newer tick in the slot is at least a
        // history later than this one); were it reached, the drop is counted the same way.
        if self.worlds.set(h.tick, world).is_err() {
            bump(&mut self.stats.snapshots_stale, 1);
            return Ok(());
        }
        bump(&mut self.stats.snapshots_received, 1);
        if self.ack_tick.is_none_or(|a| h.tick > a) {
            self.ack_tick = Some(h.tick);
        }
        if self.latest_tick.is_some_and(|l| h.tick <= l) {
            return Ok(());
        }
        self.latest_tick = Some(h.tick);
        if let Some(s) = h.last_processed_seq
            && self.last_processed_seq.is_none_or(|l| s > l)
        {
            self.last_processed_seq = Some(s);
        }
        if let Some(l) = self.last_processed_seq {
            self.pending.retain(|(seq, _)| *seq > l);
        }
        Ok(())
    }

    /// Sets the view tick every later Input carries, until the next call: the caller's
    /// render tick as ⌊renderTick × 256⌋, as TS's `render` leaves it for `update` (M2-WP5
    /// review F6: a driver that renders, so the Input is the size a rendering client's is).
    /// A render tick whose ⌊× 256⌋ does not fit a `u32` is the caller's typed error, as
    /// netcore-dst's `render_view_tick_256` returns `TimeOverflow`; the v1 wire's `varU` width
    /// is v1's, and v2's per-input view tick is FUSEC-V5's, fixed by M2-WP8. The server clamps
    /// the value to its own tick (C15 › View tick).
    pub const fn set_view_tick_256(&mut self, v: u32) {
        self.view_tick_256 = v;
    }

    /// The view tick the next Input carries.
    #[must_use]
    pub const fn view_tick_256(&self) -> u32 {
        self.view_tick_256
    }

    /// Runs every tick due at `now` (TS `update`): samples one input per tick, keeps it
    /// until a snapshot reports it applied, and sends one Input carrying the newest 16, the
    /// acknowledgement and the view tick last set by [`Self::set_view_tick_256`], 0 until one
    /// is (the port renders nothing itself; interpolation is M2-WP16's). A refused send is
    /// counted (`unreliable_refused`).
    ///
    /// The Input is built before anything commits, so an error changes nothing in the
    /// client; the inputs `sample` returned for that call are then discarded.
    ///
    /// # Errors
    /// [`ClientError::Backward`]; [`ClientError::NotStarted`] before the Welcome;
    /// [`ClientError::SeqExhausted`] once an input's sequence number would pass
    /// `MAX_INPUT_SEQ`; [`ClientError::Encode`] for an Input that does not fit the largest
    /// unreliable message, or that the game's codec refuses.
    pub fn update<L: MessageLink<Peer = ()>>(
        &mut self,
        now: Time,
        link: &mut L,
        mut sample: impl FnMut() -> C::Item,
    ) -> Result<(), ClientError> {
        self.guard.check(now)?;
        let started = self.started.ok_or(ClientError::NotStarted)?;
        let (steps, clock) = started.clock.advance(now)?;
        if steps == 0 {
            self.guard.advance(now)?;
            self.set_clock(clock);
            return Ok(());
        }
        // The new inputs, and the sequence number of the newest.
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

        // The newest inputs of the buffer as this call leaves it (the old ones and the new,
        // less the oldest past the limit): at most 16, the limit, or all of them.
        let cap = u64::from(self.config.max_pending_inputs.get());
        let total = len64(self.pending.len()).wrapping_add(u64::from(steps));
        let n = len64(INPUTS_PER_PACKET).min(cap).min(total);
        let n = usize::try_from(n).map_err(|_| ClientError::Config)?;
        let mut recent: Vec<C::Item> = self
            .pending
            .iter()
            .map(|(_, i)| i)
            .chain(fresh.iter())
            .rev()
            .take(n)
            .cloned()
            .collect();
        recent.reverse();
        let mut w = Writer::new(&mut self.buf);
        encode_input(
            &self.config.input_codec,
            &mut w,
            newest,
            &recent,
            self.ack_tick,
            self.view_tick_256,
        )
        .map_err(ClientError::Encode)?;
        let msg = w.written().map_err(ClientError::Encode)?;

        // Commit.
        self.guard.advance(now)?;
        if let Some(s) = self.started.as_mut() {
            s.clock = clock;
        }
        for (k, input) in (0_u32..).zip(fresh) {
            self.pending.push_back((first.wrapping_add(k), input));
            if len64(self.pending.len()) > cap {
                self.pending.pop_front();
                bump(&mut self.stats.inputs_evicted, 1);
            }
        }
        self.seq = Some(newest);
        if link.send((), Reliability::Unreliable, msg).is_err() {
            bump(&mut self.stats.unreliable_refused, 1);
        }
        Ok(())
    }

    fn set_clock(&mut self, clock: StepClock) {
        if let Some(s) = self.started.as_mut() {
            s.clock = clock;
        }
    }
}

pub mod v2;

#[cfg(test)]
mod tests;
