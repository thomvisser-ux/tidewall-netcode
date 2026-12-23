//! Replication wire messages and snapshot decode-and-apply (PROTOCOL §Replication;
//! docs/m2/CONTRACTS.md C15 › Replication wire). Security-class (docs/m2/PLAN.md §3.1).
//! The constants and [`WireError`] are owned by M2-WP0; the encoders, decoders and the
//! apply by M2-WP3.
//!
//! The decoders are split by direction, so a message in the wrong direction has no decode
//! path: the server decodes only Input, a client only Welcome and Snapshot. Each reads
//! through the bounded `Reader`, caps every count by the constants below and the game's
//! schema, and returns only [`WireError`]. Applying a Snapshot to its baseline is atomic:
//! on any `Err` the client's world is unchanged.

use core::fmt;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Writer};
use netcore_base::runs::RunsError;
use netcore_sim::Tick;

mod input;
mod snapshot;
mod v2;
mod welcome;

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod v2_tests;

pub use input::{INPUTS_PER_PACKET, InputMsg, decode_input, encode_input};
pub use snapshot::{
    Entity, MAX_ENTITY_LEN, SNAPSHOT_HEADER_MAX_LEN, SnapshotBody, SnapshotHeader, SnapshotMsg,
    World, encode_despawn, encode_entity, encode_snapshot,
};
pub use v2::{
    InputV2, InputV2Fields, MAX_WORLD_ENTITIES, SIM_ID_LEN, ServerMessageV2, VIEW_RANGE,
    WELCOME_V2_MAX_LEN, WelcomeV2, decode_input_v2, decode_server_message_v2, encode_input_v2,
    encode_welcome_v2, reconstruct_ack, reconstruct_seq,
};
pub use welcome::{
    MAX_TICK_RATE, ServerMessage, TickRate, WELCOME_MAX_LEN, Welcome, decode_server_message,
    encode_welcome,
};

/// Welcome (reliable, server → client).
pub const WELCOME: u8 = 0x20;
/// Input (unreliable, client → server).
pub const INPUT: u8 = 0x21;
/// Snapshot (unreliable, server → client).
pub const SNAPSHOT: u8 = 0x22;

/// The most inputs one Input message carries (PROTOCOL: `count(≤16)`).
pub const MAX_INPUTS_PER_PACKET: u32 = 16;
/// The most despawns, and separately the most updates, one Snapshot carries (the TS
/// reference's `MAX_ENTITIES_PER_SNAPSHOT`).
pub const MAX_ENTITIES_PER_SNAPSHOT: u32 = 4096;
/// The largest Input `newestSeq` and Snapshot tick, `2³² − 2`: the top of PROTOCOL's
/// `tick+1` domain, so the `+ 1` each side writes back stays a `u32`.
pub const MAX_INPUT_SEQ: u32 = 0xFFFF_FFFE;

/// A refused replication message (C15). Codes `0x3800..=0x38FF`.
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
    /// An Input's inputs run broke a PROTOCOL §Lockstep mask rule.
    Runs(RunsError),
    /// A new entity, or a type change, names a type the game's schema does not have.
    UnknownEntityType,
    /// A field mask has a bit at or above the entity type's field count.
    FieldMask,
    /// An Input acknowledges a snapshot tick beyond the server's tick (TS: "ack for future
    /// snapshot"). State-dependent, so the server checks it after decoding.
    AckBeyondTick,
    /// A Snapshot update deltas an entity its baseline does not hold (TS: "delta for unknown
    /// entity"). State-dependent, so the apply checks it.
    UnknownEntity,
    /// A v2 `newestSeq` reconstructs below 0 or above `MAX_INPUT_SEQ` (P.8).
    SeqRange,
    /// A v2 view run breaks P.8: a k outside `1..=n`, a mask bit at or above m − 1, or an
    /// anchor or d of magnitude 2²⁰ or more.
    ViewRun,
    /// A v2 message its canonical encoder would not write (P.13).
    NonCanonical,
    /// A v2 Snapshot would make the world exceed `maxWorldEntities` (P.8).
    WorldCap,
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

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::Codec(_) => 0x3800,
            Self::Empty => 0x3801,
            Self::UnexpectedType(_) => 0x3802,
            Self::Runs(_) => 0x3803,
            Self::UnknownEntityType => 0x3804,
            Self::FieldMask => 0x3805,
            Self::AckBeyondTick => 0x3806,
            Self::UnknownEntity => 0x3807,
            Self::SeqRange => 0x3808,
            Self::ViewRun => 0x3809,
            Self::NonCanonical => 0x380A,
            Self::WorldCap => 0x380B,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "replication message: {e}"),
            Self::Empty => f.write_str("empty replication message"),
            Self::UnexpectedType(t) => {
                write!(f, "unexpected replication message type {t:#04x}")
            }
            Self::Runs(e) => write!(f, "replication Input: {e}"),
            Self::UnknownEntityType => f.write_str("entity type not in the schema"),
            Self::FieldMask => f.write_str("field mask bit at or above the field count"),
            Self::AckBeyondTick => f.write_str("Input acknowledges a tick beyond the server's"),
            Self::UnknownEntity => f.write_str("delta for an entity the baseline does not hold"),
            Self::SeqRange => f.write_str("Input newestSeq outside its domain"),
            Self::ViewRun => f.write_str("Input view run outside P.8's rules"),
            Self::NonCanonical => f.write_str("a message its canonical encoder would not write"),
            Self::WorldCap => f.write_str("Snapshot would exceed maxWorldEntities"),
        }
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Runs(e) => Some(e),
            _ => None,
        }
    }
}

/// Runs `body` against the writer, backing out to its earlier length when `body` fails, so
/// a failed encode writes nothing.
fn atomic(
    w: &mut Writer<'_>,
    body: impl FnOnce(&mut Writer<'_>) -> Result<(), CodecError>,
) -> Result<(), CodecError> {
    let start = w.len();
    let result = body(w);
    if result.is_err() {
        // Backing out to a length already written cannot fail; were it to, that failure is
        // reported in place of the body's, never dropped.
        w.truncate(start)?;
    }
    result
}

/// A `tick+1` field's tick (`Reader::read_tick_plus_one`, −1 to 2³² − 2) as C14's
/// `Option<Tick>`.
fn tick_from_wire(t: i64) -> Result<Option<Tick>, CodecError> {
    if t < 0 {
        return Ok(None);
    }
    let t = u32::try_from(t).map_err(|_| CodecError::OutOfRange)?;
    Tick::new(t).map(Some).map_err(|_| CodecError::OutOfRange)
}

/// `Option<Tick>` as a `tick+1` field's tick, −1 for `None`.
fn tick_to_wire(t: Option<Tick>) -> i64 {
    t.map_or(-1, |t| i64::from(t.get()))
}
