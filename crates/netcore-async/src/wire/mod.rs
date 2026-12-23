//! The async log's records and their decoders (`PROTOCOL.md` › Async log; docs/m2/CONTRACTS.md
//! C15 › Async). Security-class (docs/m2/PLAN.md §3.1). [`WireError`] is the stage 2
//! skeleton's; the records are M2-WP25's.
//!
//! Each decoder takes one slice holding exactly one record, and returns only [`WireError`]. The
//! game's codecs read here too ([`AsyncGame`]), so nothing outside this module names the reader.

use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader};

use crate::digest::{Hash32, entry_hash};

/// A record the decoders refuse (AL.7; codes `0x3C00..=0x3CFF`, async-log.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A primitive failure, a `varBytes` length over its cap included.
    Codec(CodecError),
    /// An empty slice.
    Empty,
    /// A slice over the kind's record maximum.
    TooLong,
    /// A format other than 1.
    UnsupportedFormat(u8),
    /// A kind other than the one asked for, the reserved ones included.
    UnexpectedKind(u8),
    /// A genesis `ruleId` of length 0.
    EmptyRuleId,
    /// A `seatCount` of 0, or over 64.
    SeatCountOutOfRange,
    /// An entry `version` of 0.
    VersionZero,
    /// A `seat` over 63.
    SeatOutOfRange,
    /// An `origin` over 1.
    UnknownOrigin(u8),
}

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::Codec(_) => 0x3C00,
            Self::Empty => 0x3C01,
            Self::TooLong => 0x3C02,
            Self::UnsupportedFormat(_) => 0x3C03,
            Self::UnexpectedKind(_) => 0x3C04,
            Self::EmptyRuleId => 0x3C05,
            Self::SeatCountOutOfRange => 0x3C06,
            Self::VersionZero => 0x3C07,
            Self::SeatOutOfRange => 0x3C08,
            Self::UnknownOrigin(_) => 0x3C09,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(_) => f.write_str("async-log record: a primitive failed"),
            Self::Empty => f.write_str("async-log record: empty"),
            Self::TooLong => f.write_str("async-log record: over its maximum"),
            Self::UnsupportedFormat(_) => f.write_str("async-log record: unsupported format"),
            Self::UnexpectedKind(_) => f.write_str("async-log record: unexpected kind"),
            Self::EmptyRuleId => f.write_str("async-log genesis: empty ruleId"),
            Self::SeatCountOutOfRange => f.write_str("async-log genesis: seatCount out of range"),
            Self::VersionZero => f.write_str("async-log entry: version 0"),
            Self::SeatOutOfRange => f.write_str("async-log entry: seat out of range"),
            Self::UnknownOrigin(_) => f.write_str("async-log entry: unknown origin"),
        }
    }
}

impl core::error::Error for WireError {}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

#[cfg(test)]
mod tests;

/// The format this crate implements (AL.5). Format 0 is never assigned, so an all-zero buffer never
/// decodes.
pub const FORMAT: u8 = 1;
/// Kind 0: Genesis.
pub const KIND_GENESIS: u8 = 0;
/// Kind 1: Entry.
pub const KIND_ENTRY: u8 = 1;
/// Kind 2: the snapshot record (async-log.md §4.3).
pub const KIND_SNAPSHOT: u8 = 2;

/// The longest `ruleId`.
pub const MAX_RULE_ID_BYTES: u32 = 64;
/// The most seats in a session.
pub const MAX_SEAT_COUNT: u8 = 64;
/// The highest seat a record can name; the chain cap is `seatCount` − 1.
pub const MAX_SEAT: u8 = 63;
/// The longest `params`.
pub const MAX_PARAMS_BYTES: u32 = 1024;
/// The longest `command`.
pub const MAX_COMMAND_BYTES: u32 = 4096;
/// The most state bytes a snapshot record carries: the server → client maximum (PROTOCOL §Sizes).
pub const MAX_SNAPSHOT_STATE_BYTES: u32 = 1 << 20;
/// The longest Genesis record: 1+1+16+(1+64)+1+(2+1024)+32.
pub const GENESIS_MAX_BYTES: usize = 1142;
/// The longest Entry record: 1+1+4+1+1+(2+4096)+32+32.
pub const ENTRY_MAX_BYTES: usize = 4170;
/// [`ENTRY_MAX_BYTES`], as a `varBytes` cap.
const ENTRY_MAX_BYTES_U32: u32 = 4170;
/// The longest Snapshot record: 2+32+4+32+32+(2+4170)+(3+2²⁰).
pub const SNAPSHOT_MAX_BYTES: usize = 1_052_853;

/// A seat, `0..=63` (A9: an entry names a seat, never a player identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seat(u8);

impl Seat {
    /// A seat, or `None` over [`MAX_SEAT`].
    #[must_use]
    pub const fn new(seat: u8) -> Option<Self> {
        if seat <= MAX_SEAT {
            Some(Self(seat))
        } else {
            None
        }
    }

    /// Its value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A session's seat count, `1..=64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatCount(u8);

impl SeatCount {
    /// A seat count, or `None` outside `1..=64`.
    #[must_use]
    pub const fn new(count: u8) -> Option<Self> {
        if count >= 1 && count <= MAX_SEAT_COUNT {
            Some(Self(count))
        } else {
            None
        }
    }

    /// Its value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Whether `seat` is in a session of this many seats.
    #[must_use]
    pub const fn holds(self, seat: Seat) -> bool {
        seat.0 < self.0
    }
}

/// Who produced an entry (A10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// 0: submitted by the seat's authenticated player.
    Submitted,
    /// 1: the server's deadline default for that seat.
    DeadlineDefault,
}

impl Origin {
    /// The record's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Submitted => 0,
            Self::DeadlineDefault => 1,
        }
    }
}

/// A command's encoding, within its cap: an entry built from one cannot be over-long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandBytes<'a> {
    bytes: &'a [u8],
    len: u32,
}

impl<'a> CommandBytes<'a> {
    /// Refuses more than [`MAX_COMMAND_BYTES`] with `Codec(OverMaximum)`.
    ///
    /// # Errors
    /// [`WireError::Codec`].
    pub fn new(bytes: &'a [u8]) -> Result<Self, WireError> {
        match u32::try_from(bytes.len()) {
            Ok(len) if len <= MAX_COMMAND_BYTES => Ok(Self { bytes, len }),
            _ => Err(WireError::Codec(CodecError::OverMaximum)),
        }
    }

    /// The bytes.
    #[must_use]
    pub const fn as_slice(self) -> &'a [u8] {
        self.bytes
    }
}

/// A Genesis record's fields (AL.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Genesis<'a> {
    /// The session, opaque.
    pub session_id: [u8; 16],
    /// The game's rules and codecs, opaque, 1..64 bytes.
    pub rule_id: &'a [u8],
    /// The seats in the session.
    pub seat_count: SeatCount,
    /// The game's encoded params, 0..1024 bytes.
    pub params: &'a [u8],
    /// The digest of the initial state.
    pub initial_state: Hash32,
}

/// An Entry record's fields, without its hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryFields<'a> {
    /// Its position in the chain.
    pub version: NonZeroU32,
    /// The seat it applies to.
    pub seat: Seat,
    /// Who produced it.
    pub origin: Origin,
    /// The game's command encoding.
    pub command: CommandBytes<'a>,
    /// The digest of the state after applying.
    pub state: Hash32,
}

/// A decoded Entry record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The fields the hash covers, with format and kind.
    pub fields: EntryFields<'a>,
    /// The `hash` field.
    pub hash: Hash32,
    /// The record's bytes up to and excluding its hash.
    body: &'a [u8],
}

impl Entry<'_> {
    /// `entryHash` over the head hash `prev`.
    #[must_use]
    pub fn entry_hash(&self, prev: &Hash32) -> Hash32 {
        entry_hash(prev, self.body)
    }

    /// Whether this entry links over the head hash `prev` (AL.4's chain rule).
    #[must_use]
    pub fn links(&self, prev: &Hash32) -> bool {
        self.entry_hash(prev) == self.hash
    }
}

/// What a snapshot past version 0 carries of its chain: the head entry's record and the head before
/// it, so that the entry's `state` can be shown to be what the head commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadEntry<'a> {
    /// The head before the head entry.
    pub prev: Hash32,
    /// The head entry's record, undecoded: decoding it is the chain check's first step.
    pub record: &'a [u8],
}

/// A Snapshot record's fields (kind 2):
///
/// ```text
/// Snapshot  u8 format(1) | u8 kind(2) | 32B genesisHash | u32 version | 32B head
///             | (version > 0: 32B prev | varBytes headEntry(..4170))
///             | varBytes state(0..2^20)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot<'a> {
    /// The session's genesis hash.
    pub genesis_hash: Hash32,
    /// The head's version. 0 is the genesis.
    pub version: u32,
    /// The head's hash.
    pub head: Hash32,
    /// Present exactly when `version` > 0.
    pub head_entry: Option<HeadEntry<'a>>,
    /// The state's bytes, through the game's state codec.
    pub state: &'a [u8],
}

/// Appends a `varU`. Each group is masked to seven bits, so the low byte is the whole group.
fn push_var_u32(out: &mut Vec<u8>, v: u32) {
    let mut rest = v;
    loop {
        let [group, ..] = (rest & 0x7F).to_le_bytes();
        rest >>= 7;
        if rest == 0 {
            out.push(group);
            return;
        }
        out.push(group | 0x80);
    }
}

/// Appends a `varBytes` whose length is at most `max`, or refuses with `Codec(OverMaximum)`.
fn push_var_bytes(out: &mut Vec<u8>, bytes: &[u8], max: u32) -> Result<(), WireError> {
    let len = u32::try_from(bytes.len()).map_err(|_| CodecError::OverMaximum)?;
    if len > max {
        return Err(CodecError::OverMaximum.into());
    }
    push_var_u32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

/// The Genesis record.
///
/// # Errors
/// [`WireError::EmptyRuleId`], or `Codec(OverMaximum)` for a `ruleId` or `params` over its cap.
pub fn encode_genesis(g: &Genesis<'_>) -> Result<Vec<u8>, WireError> {
    if g.rule_id.is_empty() {
        return Err(WireError::EmptyRuleId);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[FORMAT, KIND_GENESIS]);
    out.extend_from_slice(&g.session_id);
    push_var_bytes(&mut out, g.rule_id, MAX_RULE_ID_BYTES)?;
    push_var_u32(&mut out, u32::from(g.seat_count.get()));
    push_var_bytes(&mut out, g.params, MAX_PARAMS_BYTES)?;
    out.extend_from_slice(&g.initial_state);
    Ok(out)
}

/// The Entry record and its hash, computed over the head hash `prev`. Its types hold only legal
/// values, so this cannot refuse: an append that reached here cannot half-happen.
#[must_use]
pub fn encode_entry(prev: &Hash32, e: &EntryFields<'_>) -> (Vec<u8>, Hash32) {
    let mut out = Vec::new();
    out.extend_from_slice(&[FORMAT, KIND_ENTRY]);
    out.extend_from_slice(&e.version.get().to_le_bytes());
    push_var_u32(&mut out, u32::from(e.seat.get()));
    out.push(e.origin.byte());
    push_var_u32(&mut out, e.command.len);
    out.extend_from_slice(e.command.bytes);
    out.extend_from_slice(&e.state);
    let hash = entry_hash(prev, &out);
    out.extend_from_slice(&hash);
    (out, hash)
}

/// The Snapshot record.
///
/// # Errors
/// `Codec(OverMaximum)` for a state or head entry over its cap, and `Codec(OutOfRange)` when
/// `head_entry` is not present exactly when `version` > 0.
pub fn encode_snapshot(s: &Snapshot<'_>) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    out.extend_from_slice(&[FORMAT, KIND_SNAPSHOT]);
    out.extend_from_slice(&s.genesis_hash);
    out.extend_from_slice(&s.version.to_le_bytes());
    out.extend_from_slice(&s.head);
    match (s.version, s.head_entry) {
        (0, None) => {}
        (1.., Some(h)) => {
            out.extend_from_slice(&h.prev);
            push_var_bytes(&mut out, h.record, ENTRY_MAX_BYTES_U32)?;
        }
        _ => return Err(CodecError::OutOfRange.into()),
    }
    push_var_bytes(&mut out, s.state, MAX_SNAPSHOT_STATE_BYTES)?;
    Ok(out)
}

/// AL.7 steps 1 to 4: a reader positioned after format and kind.
fn open(bytes: &[u8], max: usize, kind: u8) -> Result<Reader<'_>, WireError> {
    let Some(&format) = bytes.first() else {
        return Err(WireError::Empty);
    };
    if bytes.len() > max {
        return Err(WireError::TooLong);
    }
    if format != FORMAT {
        return Err(WireError::UnsupportedFormat(format));
    }
    let mut r = Reader::new(bytes);
    r.read_u8()?;
    let got = r.read_u8()?;
    if got != kind {
        return Err(WireError::UnexpectedKind(got));
    }
    Ok(r)
}

/// Decodes one Genesis record, exactly (AL.7).
///
/// # Errors
/// [`WireError`], the first failure in AL.7's order.
pub fn decode_genesis(bytes: &[u8]) -> Result<Genesis<'_>, WireError> {
    let mut r = open(bytes, GENESIS_MAX_BYTES, KIND_GENESIS)?;
    let session_id = r.read_array::<16>()?;
    let rule_id = r.read_var_bytes(MAX_RULE_ID_BYTES)?;
    if rule_id.is_empty() {
        return Err(WireError::EmptyRuleId);
    }
    let seat_count = u8::try_from(r.read_var_u32()?)
        .ok()
        .and_then(SeatCount::new)
        .ok_or(WireError::SeatCountOutOfRange)?;
    let params = r.read_var_bytes(MAX_PARAMS_BYTES)?;
    let initial_state = r.read_array::<32>()?;
    r.finish()?;
    Ok(Genesis {
        session_id,
        rule_id,
        seat_count,
        params,
        initial_state,
    })
}

/// Decodes one Entry record, exactly (AL.7). That it links is a chain verdict, not a decode one.
///
/// # Errors
/// [`WireError`], the first failure in AL.7's order.
pub fn decode_entry(bytes: &[u8]) -> Result<Entry<'_>, WireError> {
    let mut r = open(bytes, ENTRY_MAX_BYTES, KIND_ENTRY)?;
    let version = NonZeroU32::new(r.read_u32()?).ok_or(WireError::VersionZero)?;
    let seat = u8::try_from(r.read_var_u32()?)
        .ok()
        .and_then(Seat::new)
        .ok_or(WireError::SeatOutOfRange)?;
    let origin = match r.read_u8()? {
        0 => Origin::Submitted,
        1 => Origin::DeadlineDefault,
        other => return Err(WireError::UnknownOrigin(other)),
    };
    let command = CommandBytes::new(r.read_var_bytes(MAX_COMMAND_BYTES)?)?;
    let state = r.read_array::<32>()?;
    let body = bytes.get(..r.position()).ok_or(CodecError::Truncated)?;
    let hash = r.read_array::<32>()?;
    r.finish()?;
    Ok(Entry {
        fields: EntryFields {
            version,
            seat,
            origin,
            command,
            state,
        },
        hash,
        body,
    })
}

/// Decodes one Snapshot record, exactly (AL.7's rules). Its head entry stays undecoded, its state
/// opaque: checking them is the chain's (async-log.md §4.3).
///
/// # Errors
/// [`WireError`], the first failure in AL.7's order.
pub fn decode_snapshot(bytes: &[u8]) -> Result<Snapshot<'_>, WireError> {
    let mut r = open(bytes, SNAPSHOT_MAX_BYTES, KIND_SNAPSHOT)?;
    let genesis_hash = r.read_array::<32>()?;
    let version = r.read_u32()?;
    let head = r.read_array::<32>()?;
    let head_entry = if version == 0 {
        None
    } else {
        Some(HeadEntry {
            prev: r.read_array::<32>()?,
            record: r.read_var_bytes(ENTRY_MAX_BYTES_U32)?,
        })
    };
    let state = r.read_var_bytes(MAX_SNAPSHOT_STATE_BYTES)?;
    r.finish()?;
    Ok(Snapshot {
        genesis_hash,
        version,
        head,
        head_entry,
        state,
    })
}

/// A game's refusal: its own code, opaque here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameRefusal(pub u16);

/// The game an async session plays (docs/m2/CONTRACTS.md C15 › Async). Every codec reads from a
/// [`Reader`] over the whole field, and this crate refuses any byte a codec leaves unread.
pub trait AsyncGame {
    /// The session's parameters, decoded.
    type Params;
    /// The game's state.
    type State;
    /// A decoded command.
    type Command;

    /// Identifies the rules and the codecs; the genesis commits to it.
    fn rule_id(&self) -> &[u8];
    /// The params codec.
    ///
    /// # Errors
    /// A malformed encoding.
    fn decode_params(&self, r: &mut Reader<'_>) -> Result<Self::Params, CodecError>;
    /// The initial state.
    ///
    /// # Errors
    /// Params the game refuses.
    fn initial(&self, params: &Self::Params) -> Result<Self::State, GameRefusal>;
    /// The command codec's decoder.
    ///
    /// # Errors
    /// A malformed encoding.
    fn decode_command(&self, r: &mut Reader<'_>) -> Result<Self::Command, CodecError>;
    /// The command codec's encoder, for a deadline default.
    ///
    /// # Errors
    /// A command it cannot encode.
    fn encode_command(&self, command: &Self::Command, out: &mut Vec<u8>)
    -> Result<(), GameRefusal>;
    /// Whether the command is legal now.
    ///
    /// # Errors
    /// The game's reason it is not.
    fn validate(
        &self,
        state: &Self::State,
        seat: Seat,
        command: &Self::Command,
    ) -> Result<(), GameRefusal>;
    /// Applies a validated command.
    fn apply(&self, state: &mut Self::State, seat: Seat, command: &Self::Command);
    /// The state codec's encoder: the bytes [`crate::digest::state_digest`] digests.
    fn serialize_state(&self, state: &Self::State, out: &mut Vec<u8>);
    /// The state codec's decoder.
    ///
    /// # Errors
    /// A malformed encoding.
    fn decode_state(&self, r: &mut Reader<'_>) -> Result<Self::State, CodecError>;
    /// The default for whoever is holding things up when the turn deadline passes.
    fn on_deadline(&self, _state: &Self::State) -> Option<(Seat, Self::Command)> {
        None
    }
}

/// Runs a game codec over a whole field: a byte left unread is `TrailingBytes`.
fn whole<'a, T>(
    bytes: &'a [u8],
    decode: impl FnOnce(&mut Reader<'a>) -> Result<T, CodecError>,
) -> Result<T, CodecError> {
    let mut r = Reader::new(bytes);
    let value = decode(&mut r)?;
    r.finish()?;
    Ok(value)
}

/// The game's params, every byte consumed.
pub(crate) fn game_params<G: AsyncGame>(game: &G, bytes: &[u8]) -> Result<G::Params, CodecError> {
    whole(bytes, |r| game.decode_params(r))
}

/// The game's command, every byte consumed.
pub(crate) fn game_command<G: AsyncGame>(game: &G, bytes: &[u8]) -> Result<G::Command, CodecError> {
    whole(bytes, |r| game.decode_command(r))
}

/// The game's state, every byte consumed (M2WP0-K-ASYNC).
pub(crate) fn game_state<G: AsyncGame>(game: &G, bytes: &[u8]) -> Result<G::State, CodecError> {
    whole(bytes, |r| game.decode_state(r))
}
