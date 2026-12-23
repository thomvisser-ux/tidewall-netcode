//! Lockstep wire messages (PROTOCOL §Lockstep; docs/m2/CONTRACTS.md C15 › Lockstep wire).
//! Security-class (docs/m2/PLAN.md §3.1). The constants and [`WireError`] are owned by
//! M2-WP0; the encoders and decoders by M2-WP2.
//!
//! The decoders are split by direction, so a message in the wrong direction has no decode
//! path: the server decodes only Inputs, a client only State and Confirm. Each reads through
//! the bounded `Reader`, caps every count by the constants below, writes decoded inputs and
//! rows into caller-owned storage, and returns only [`WireError`]. A message the receiving
//! side does not accept is FATAL (PROTOCOL §Model messages): the caller closes that
//! connection.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::{self, ItemCodec, RunsError};
use netcore_sim::{MAX_PLAYERS, PlayerCount, Slot, StateCodec, Tick};

pub mod v2;

/// State (reliable, server → client).
pub const STATE: u8 = 0x10;
/// Inputs (unreliable, client → server).
pub const INPUTS: u8 = 0x11;
/// Confirm (unreliable, server → client).
pub const CONFIRM: u8 = 0x12;

/// State reason 0: the session start.
pub const REASON_START: u8 = 0;
/// State reason 1: a resync (stage 2, M2-WP15; the item 1 port sends only `start`).
pub const REASON_RESYNC: u8 = 1;

/// The most inputs one Inputs message carries (PROTOCOL: `count(≤32)`).
pub const MAX_INPUTS_PER_MESSAGE: u32 = 32;
/// The most ticks one Confirm message carries (PROTOCOL: `count(≤64)`).
pub const MAX_CONFIRM_TICKS: u32 = 64;
/// The largest State `tickRate` (PROTOCOL: `tickRate(1..1000)`).
pub const MAX_TICK_RATE: u32 = 1000;
/// The longest State `state` field (TS `MAX_STATE_BYTES`, 2²⁰). The whole State is bounded by
/// the server → client maximum, the same 2²⁰ (PROTOCOL §Sizes), so this cap never binds a
/// State that can travel.
pub const MAX_STATE_BYTES: u32 = 1 << 20;

/// C15v2's development default for the whole-state limit (M2-WP11 B sets it on the §9.1 host): a
/// larger state serializes and hashes in slices, at either end.
pub const WHOLE_STATE_LIMIT_BYTES: u32 = 32_768;
/// The development PC's per-tick share in encoded bytes: 54,347 wu (budgets.md §3.4) at 2 wu per
/// byte, the encode's pass and the hash's. M2-WP11 B replaces it. The `None` arm is never taken: the
/// match runs at compile time on a non-zero literal.
pub const SLICE_BYTES: NonZeroU32 = match NonZeroU32::new(27_173) {
    Some(n) => n,
    None => NonZeroU32::MIN,
};

/// [`MAX_INPUTS_PER_MESSAGE`], and a row's most items, as a length.
const RUN_ITEMS: usize = 32;
/// The most items a Confirm's rows hold: 64 rows of at most 32 inputs.
const CONFIRM_ITEMS: usize = 64 * 32;

/// A State's reason (PROTOCOL §Lockstep).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// 0: the session start.
    Start,
    /// 1: a resync. The port's server never sends one (M2-WP15); its client accepts one, as
    /// TS does.
    Resync,
}

impl Reason {
    /// The wire byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Start => REASON_START,
            Self::Resync => REASON_RESYNC,
        }
    }
}

/// A State `tickRate`, `1..=1000` Hz ([`MAX_TICK_RATE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TickRate(NonZeroU32);

impl TickRate {
    /// A rate of `hz`, or `None` outside `1..=1000`.
    #[must_use]
    pub const fn new(hz: u32) -> Option<Self> {
        match NonZeroU32::new(hz) {
            Some(nz) if hz <= MAX_TICK_RATE => Some(Self(nz)),
            _ => None,
        }
    }

    /// The rate in Hz.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// Caller-owned storage for one decoded inputs run or row: exactly 32 items, so it holds
/// every run and row the wire allows (C15 › Decoders), and a decoder never allocates.
#[derive(Clone, Debug)]
pub struct InputStorage<I> {
    items: Vec<I>,
}

impl<I: Clone> InputStorage<I> {
    /// Storage of 32 copies of `fill` (any input: a decode overwrites every item it returns).
    #[must_use]
    pub fn new(fill: I) -> Self {
        Self {
            items: vec![fill; RUN_ITEMS],
        }
    }
}

/// Caller-owned storage for a decoded Confirm's rows: exactly 64 rows of 32 items.
#[derive(Clone, Debug)]
pub struct ConfirmStorage<I> {
    items: Vec<I>,
}

impl<I: Clone> ConfirmStorage<I> {
    /// Storage of 2,048 copies of `fill`.
    #[must_use]
    pub fn new(fill: I) -> Self {
        Self {
            items: vec![fill; CONFIRM_ITEMS],
        }
    }
}

/// An Inputs message's hash report: the client's FNV-1a 32 of its confirmed state at `tick`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashReport {
    /// `hashTick`, raw: TS accepts any `varU` here (C15 › Ticks on the wire).
    pub tick: u32,
    /// The hash.
    pub hash: u32,
}

/// A decoded Inputs (client → server).
#[derive(Debug, PartialEq, Eq)]
pub struct Inputs<'s, I> {
    /// The acknowledgement, `confirmedTick + 1` on the wire: the client's confirmed tick, or
    /// `None` before its first.
    pub confirmed: Option<Tick>,
    /// `startTick`, raw (C15 › Ticks on the wire): input `i` is for tick `start_tick + i`.
    pub start_tick: u32,
    /// The inputs, at most 32.
    pub inputs: &'s [I],
    /// The hash report, if the message carries one.
    pub hash: Option<HashReport>,
}

/// A State's header: everything but its last inputs and its sim state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateHeader {
    /// Why the state was sent.
    pub reason: Reason,
    /// The receiving client's slot, below `player_count`.
    pub slot: Slot,
    /// The session's player count.
    pub player_count: PlayerCount,
    /// The session's tick rate.
    pub tick_rate: TickRate,
    /// Ticks between hash reports, at least 1.
    pub hash_interval: NonZeroU32,
    /// The tick the state is at, `None` before the first commit (`tick+1` = 0).
    pub tick: Option<Tick>,
}

/// A decoded State (server → client).
#[derive(Debug, PartialEq, Eq)]
pub struct State<'s, S, I> {
    /// The header.
    pub header: StateHeader,
    /// The row committed at `header.tick`, one input per slot.
    pub last_inputs: &'s [I],
    /// The sim state.
    pub state: S,
}

/// A decoded Confirm's rows, one input per player each, in tick order.
#[derive(Debug, PartialEq, Eq)]
pub struct Rows<'s, I> {
    items: &'s [I],
    player_count: PlayerCount,
    count: usize,
}

impl<'s, I> Rows<'s, I> {
    /// The number of rows.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the Confirm carries no rows.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The rows, in order. Each holds `player_count` inputs.
    pub fn iter(&self) -> core::slice::ChunksExact<'s, I> {
        // A PlayerCount is at least 1, so chunks_exact's precondition holds by type.
        self.items
            .chunks_exact(usize::from(self.player_count.get()))
    }
}

/// A decoded Confirm (server → client).
#[derive(Debug, PartialEq, Eq)]
pub struct Confirm<'s, I> {
    /// `highestReceivedInputTick + 1` on the wire: the newest input tick the server holds
    /// from this client.
    pub highest_input_tick: Option<Tick>,
    /// `headTick + 1` on the wire: the server's committed head.
    pub head: Option<Tick>,
    /// `startTick`, raw (C15 › Ticks on the wire): row `i` is tick `start_tick + i`.
    pub start_tick: u32,
    /// The committed rows.
    pub rows: Rows<'s, I>,
}

/// Splits a message into its type byte, which must be `want`, and a reader over its body.
fn split_type(msg: &[u8], want: u8) -> Result<Reader<'_>, WireError> {
    let Some((&t, body)) = msg.split_first() else {
        return Err(WireError::Empty);
    };
    if t != want {
        return Err(WireError::UnexpectedType(t));
    }
    Ok(Reader::new(body))
}

const OUT_OF_RANGE: WireError = WireError::Codec(CodecError::OutOfRange);

/// Reads a `tick+1` field that holds a tick.
fn read_tick(r: &mut Reader<'_>) -> Result<Option<Tick>, WireError> {
    match r.read_var_u32()?.checked_sub(1) {
        None => Ok(None),
        // v − 1 ≤ 2³² − 2 = Tick::MAX, so this never refuses.
        Some(t) => Tick::new(t).map(Some).map_err(|_| OUT_OF_RANGE),
    }
}

/// Writes a `tick+1` field that holds a tick.
fn write_tick(w: &mut Writer<'_>, t: Option<Tick>) -> Result<(), WireError> {
    let v = match t {
        None => 0,
        // A tick is at most 2³² − 2, so its successor fits.
        Some(t) => t.get().checked_add(1).ok_or(OUT_OF_RANGE)?,
    };
    Ok(w.write_var_u32(v)?)
}

/// The first `n` items of `items`, or a typed refusal for a count the storage cannot hold
/// (unreachable: every count is capped before it gets here, and the storage types hold the
/// maxima).
fn prefix<I>(items: &mut [I], n: usize) -> Result<&mut [I], WireError> {
    items
        .get_mut(..n)
        .ok_or(WireError::Runs(RunsError::TooManyItems))
}

/// A wire count as a length.
fn len(count: u32) -> Result<usize, WireError> {
    usize::try_from(count).map_err(|_| WireError::Codec(CodecError::OverMaximum))
}

/// Decodes an Inputs (the server's only decoder, C15 › Decoders), in TS's read order
/// (`messages.ts` `decodeInputs`). Checking the acknowledgement against the head is the
/// server's, which holds the head.
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but [`INPUTS`];
/// [`WireError::Codec`] (a count over 32 is `OverMaximum`, bytes after the message
/// `TrailingBytes`); or [`WireError::Runs`] for a run that breaks a mask rule or holds an
/// input the sim's codec refuses.
pub fn decode_inputs<'s, C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    storage: &'s mut InputStorage<C::Item>,
) -> Result<Inputs<'s, C::Item>, WireError> {
    let mut r = split_type(msg, INPUTS)?;
    let confirmed = read_tick(&mut r)?;
    let start_tick = r.read_var_u32()?;
    let count = r.read_var_u32_max(MAX_INPUTS_PER_MESSAGE)?;
    let out = prefix(&mut storage.items, len(count)?)?;
    runs::decode_run(codec, &mut r, out)?;
    let hash = if r.read_bool()? {
        let tick = r.read_var_u32()?;
        let hash = r.read_u32()?;
        Some(HashReport { tick, hash })
    } else {
        None
    };
    r.finish()?;
    Ok(Inputs {
        confirmed,
        start_tick,
        inputs: out,
        hash,
    })
}

/// Decodes a State (a client's decoder), in TS's read order (`messages.ts` `decodeState`):
/// the header with its domain checks, the last inputs as a first row, then the `state` field,
/// which the sim's state codec must consume whole.
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but [`STATE`];
/// [`WireError::Codec`]: `OutOfRange` for a reason other than 0 or 1, a player count outside
/// 1..=32, a slot at or above it, a tick rate outside 1..=1000 or a hash interval of 0;
/// `OverMaximum` for a field over [`MAX_STATE_BYTES`]; `TrailingBytes` for bytes after the
/// state, in the field or after it; [`WireError::Runs`] for the row; or
/// [`WireError::State`] when the sim's codec refuses the state.
pub fn decode_state<'s, C: ItemCodec, SC: StateCodec>(
    input_codec: &C,
    state_codec: &SC,
    msg: &[u8],
    storage: &'s mut InputStorage<C::Item>,
) -> Result<State<'s, SC::State, C::Item>, WireError> {
    let mut r = split_type(msg, STATE)?;
    let reason = match r.read_u8()? {
        REASON_START => Reason::Start,
        REASON_RESYNC => Reason::Resync,
        _ => return Err(OUT_OF_RANGE),
    };
    let slot = r.read_var_u32()?;
    let count = r.read_var_u32()?;
    if count < 1 || count > u32::from(MAX_PLAYERS) || slot >= count {
        return Err(OUT_OF_RANGE);
    }
    let player_count = u8::try_from(count)
        .ok()
        .and_then(|n| PlayerCount::new(n).ok())
        .ok_or(OUT_OF_RANGE)?;
    let slot = u8::try_from(slot)
        .ok()
        .and_then(|n| Slot::new(n).ok())
        .ok_or(OUT_OF_RANGE)?;
    let rate = r.read_var_u32()?;
    let interval = r.read_var_u32()?;
    let (Some(tick_rate), Some(hash_interval)) = (TickRate::new(rate), NonZeroU32::new(interval))
    else {
        return Err(OUT_OF_RANGE);
    };
    let tick = read_tick(&mut r)?;
    let out = prefix(&mut storage.items, usize::from(player_count.get()))?;
    runs::decode_row(input_codec, &mut r, out, None)?;
    let field = r.read_var_bytes(MAX_STATE_BYTES)?;
    let mut sr = Reader::new(field);
    let state = state_codec.decode(&mut sr)?;
    sr.finish()?;
    r.finish()?;
    Ok(State {
        header: StateHeader {
            reason,
            slot,
            player_count,
            tick_rate,
            hash_interval,
            tick,
        },
        last_inputs: out,
        state,
    })
}

/// Decodes a Confirm (a client's decoder) for a session of `player_count` players, in TS's
/// read order (`messages.ts` `decodeConfirm`). A client drops a Confirm that arrives before
/// the session's State unread (C15 › Dropped), so this runs only once the count is known.
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but [`CONFIRM`];
/// [`WireError::Codec`]: `OverMaximum` for a count over 64, `TrailingBytes` for bytes after
/// the message, and `OutOfRange` for a non-empty Confirm whose last row is beyond its head
/// (`startTick + count − 1 > head`); or [`WireError::Runs`] for a row.
pub fn decode_confirm<'s, C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    player_count: PlayerCount,
    storage: &'s mut ConfirmStorage<C::Item>,
) -> Result<Confirm<'s, C::Item>, WireError> {
    let too_many = WireError::Runs(RunsError::TooManyItems);
    let mut r = split_type(msg, CONFIRM)?;
    let highest_input_tick = read_tick(&mut r)?;
    let head = read_tick(&mut r)?;
    let start_tick = r.read_var_u32()?;
    let count = r.read_var_u32_max(MAX_CONFIRM_TICKS)?;
    let pc = usize::from(player_count.get());
    let total = len(count)?.checked_mul(pc).ok_or(too_many)?;
    let out = prefix(&mut storage.items, total)?;
    let mut done = 0_usize;
    while done < total {
        let (before, rest) = out.split_at_mut(done);
        let cur = prefix(rest, pc)?;
        let prev: Option<&[C::Item]> = match done.checked_sub(pc) {
            None => None,
            Some(p) => Some(before.get(p..).ok_or(too_many)?),
        };
        runs::decode_row(codec, &mut r, cur, prev)?;
        done = done.checked_add(pc).ok_or(too_many)?;
    }
    r.finish()?;
    if count > 0 {
        // In u64, so `startTick + count − 1` cannot wrap: TS compares exact numbers.
        let last = u64::from(start_tick)
            .checked_add(u64::from(count))
            .and_then(|v| v.checked_sub(1))
            .ok_or(OUT_OF_RANGE)?;
        if head.is_none_or(|h| last > u64::from(h.get())) {
            return Err(OUT_OF_RANGE);
        }
    }
    Ok(Confirm {
        highest_input_tick,
        head,
        start_tick,
        rows: Rows {
            items: &*out,
            player_count,
            count: len(count)?,
        },
    })
}

/// An encoder's runs failure: a writer or item-codec failure is the encoder's own
/// [`WireError::Codec`] (C15 › Encoders: `BufferTooSmall` when the writer cannot hold the
/// message), anything else a [`WireError::Runs`].
fn encode_err(e: RunsError) -> WireError {
    match e {
        RunsError::Codec(c) => WireError::Codec(c),
        e => WireError::Runs(e),
    }
}

/// Runs `body` against `w`, backing it out to its earlier length when `body` fails.
fn atomic(
    w: &mut Writer<'_>,
    body: impl FnOnce(&mut Writer<'_>) -> Result<(), WireError>,
) -> Result<(), WireError> {
    let start = w.len();
    let result = body(w);
    if result.is_err() {
        // Backing out to a length already written cannot fail; were it to, that failure is
        // reported in place of the body's, never dropped.
        w.truncate(start)?;
    }
    result
}

/// Writes a State: the header, `last_inputs` as a first row, and `state`, the sim state's
/// encoding, as the `state` field.
///
/// # Errors
/// [`WireError::Codec`]: `BufferTooSmall` when `w` cannot hold the message, `OutOfRange`
/// when `last_inputs` is not one input per player, `OverMaximum` for a `state` over
/// [`MAX_STATE_BYTES`], or the input codec's refusal. Nothing is written then.
pub fn encode_state<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    header: &StateHeader,
    last_inputs: &[C::Item],
    state: &[u8],
) -> Result<(), WireError> {
    if last_inputs.len() != usize::from(header.player_count.get()) {
        return Err(OUT_OF_RANGE);
    }
    atomic(w, |w| {
        w.write_u8(STATE)?;
        w.write_u8(header.reason.byte())?;
        w.write_var_u32(u32::from(header.slot.get()))?;
        w.write_var_u32(u32::from(header.player_count.get()))?;
        w.write_var_u32(header.tick_rate.get())?;
        w.write_var_u32(header.hash_interval.get())?;
        write_tick(w, header.tick)?;
        runs::encode_row(codec, w, last_inputs, None).map_err(encode_err)?;
        w.write_var_bytes(state, MAX_STATE_BYTES)?;
        Ok(())
    })
}

/// Writes an Inputs: the acknowledgement `confirmed`, the run of `inputs` from `start_tick`,
/// and the hash report, if any.
///
/// # Errors
/// [`WireError::Codec`]: `BufferTooSmall` when `w` cannot hold the message, or the input
/// codec's refusal; [`WireError::Runs`] `TooManyItems` for more than 32 inputs. Nothing is
/// written then.
pub fn encode_inputs<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    confirmed: Option<Tick>,
    start_tick: u32,
    inputs: &[C::Item],
    hash: Option<HashReport>,
) -> Result<(), WireError> {
    let count = u32::try_from(inputs.len())
        .ok()
        .filter(|&n| n <= MAX_INPUTS_PER_MESSAGE)
        .ok_or(WireError::Runs(RunsError::TooManyItems))?;
    atomic(w, |w| {
        w.write_u8(INPUTS)?;
        write_tick(w, confirmed)?;
        w.write_var_u32(start_tick)?;
        w.write_var_u32(count)?;
        runs::encode_run(codec, w, inputs).map_err(encode_err)?;
        w.write_bool(hash.is_some())?;
        if let Some(h) = hash {
            w.write_var_u32(h.tick)?;
            w.write_u32(h.hash)?;
        }
        Ok(())
    })
}

/// A Confirm's rows as they are encoded, each delta-masked against the one before, into a
/// caller's buffer whose length is the rows' byte budget (C15 › Lockstep server,
/// `confirm_budget_bytes − 24`): a row that does not fit is not written, as TS truncates it.
#[derive(Debug)]
pub struct ConfirmBody<'b> {
    w: Writer<'b>,
    count: u32,
}

impl<'b> ConfirmBody<'b> {
    /// An empty body over `buf`, whose length is the budget.
    #[must_use]
    pub const fn new(buf: &'b mut [u8]) -> Self {
        Self {
            w: Writer::new(buf),
            count: 0,
        }
    }

    /// The rows written.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Appends `row`, masked against `prev` (`None` for the first row, which is then full).
    /// Returns `false`, writing nothing, when the row does not fit the budget.
    ///
    /// # Errors
    /// [`WireError::Codec`] `OverMaximum` past 64 rows, or [`WireError::Runs`] for a row the
    /// codec refuses or a `prev` of another length. Nothing is written then.
    pub fn push_row<C: ItemCodec>(
        &mut self,
        codec: &C,
        row: &[C::Item],
        prev: Option<&[C::Item]>,
    ) -> Result<bool, WireError> {
        if self.count >= MAX_CONFIRM_TICKS {
            return Err(WireError::Codec(CodecError::OverMaximum));
        }
        match runs::encode_row(codec, &mut self.w, row, prev) {
            Ok(()) => {
                self.count = self
                    .count
                    .checked_add(1)
                    .ok_or(WireError::Codec(CodecError::OverMaximum))?;
                Ok(true)
            }
            Err(RunsError::Codec(CodecError::BufferTooSmall)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Writes a Confirm: the newest input tick the server holds from the client, the head, the
/// first row's tick and `body`'s rows.
///
/// # Errors
/// [`WireError::Codec`] `BufferTooSmall` when `w` cannot hold the message; nothing is written
/// then.
pub fn encode_confirm(
    w: &mut Writer<'_>,
    highest_input_tick: Option<Tick>,
    head: Option<Tick>,
    start_tick: u32,
    body: &ConfirmBody<'_>,
) -> Result<(), WireError> {
    let rows = body.w.written()?;
    atomic(w, |w| {
        w.write_u8(CONFIRM)?;
        write_tick(w, highest_input_tick)?;
        write_tick(w, head)?;
        w.write_var_u32(start_tick)?;
        w.write_var_u32(body.count)?;
        w.write_bytes(rows)?;
        Ok(())
    })
}

/// A refused lockstep message (C15). Codes `0x3400..=0x34FF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A primitive failed to decode (C8's reject classes), a count over its maximum
    /// included.
    Codec(CodecError),
    /// An empty transport message.
    Empty,
    /// A first byte the receiving side does not accept: another model's, an unassigned
    /// one, or a message in the wrong direction.
    UnexpectedType(u8),
    /// An inputs run or a Confirm row broke a PROTOCOL §Lockstep mask rule.
    Runs(RunsError),
    /// A State's `state` field failed the sim's state codec.
    State(netcore_sim::WireError),
    /// Inputs acknowledge a tick beyond the server's committed head (TS `server.ts`: "ack
    /// beyond committed head"). State-dependent, so the server checks it after decoding.
    AckBeyondHead,
    /// v2: a set mask bit on an item equal to its reference (PROTOCOL v2 P.8, P.13).
    NonCanonicalMask,
    /// v2: a 16-bit tick that reconstructs below 0 (PROTOCOL v2 P.8).
    TickBelowZero,
    /// v2: Inputs echoing an epoch above the newest State's for the connection (PROTOCOL v2 P.8).
    EpochAboveNewest,
    /// v2: a resync State further from the client's tick than the window (PROTOCOL v2 P.8).
    StateTooFar,
    /// v2: a resync State whose session parameters are not the session's (PROTOCOL v2 P.8).
    SessionChanged,
}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<RunsError> for WireError {
    fn from(e: RunsError) -> Self {
        Self::Runs(e)
    }
}

impl From<netcore_sim::WireError> for WireError {
    fn from(e: netcore_sim::WireError) -> Self {
        Self::State(e)
    }
}

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::Codec(_) => 0x3400,
            Self::Empty => 0x3401,
            Self::UnexpectedType(_) => 0x3402,
            Self::Runs(_) => 0x3403,
            Self::State(_) => 0x3404,
            Self::AckBeyondHead => 0x3405,
            Self::NonCanonicalMask => 0x3406,
            Self::TickBelowZero => 0x3407,
            Self::EpochAboveNewest => 0x3408,
            Self::StateTooFar => 0x3409,
            Self::SessionChanged => 0x340A,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "lockstep message: {e}"),
            Self::Empty => f.write_str("empty lockstep message"),
            Self::UnexpectedType(t) => write!(f, "unexpected lockstep message type {t:#04x}"),
            Self::Runs(e) => write!(f, "lockstep message: {e}"),
            Self::State(e) => write!(f, "lockstep State: {e}"),
            Self::AckBeyondHead => f.write_str("Inputs acknowledge a tick beyond the head"),
            Self::NonCanonicalMask => f.write_str("a set mask bit on an unchanged item"),
            Self::TickBelowZero => f.write_str("a 16-bit tick reconstructs below 0"),
            Self::EpochAboveNewest => f.write_str("an epoch above the newest State's"),
            Self::SessionChanged => f.write_str("a resync State with other session parameters"),
            Self::StateTooFar => {
                f.write_str("a resync State beyond the window from this client's tick")
            }
        }
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Runs(e) => Some(e),
            Self::State(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
// Test sims with substituted codecs (review G). Their codecs decode, so they live here.
#[cfg(test)]
pub(crate) mod testsims;
