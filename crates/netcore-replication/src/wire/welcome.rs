//! Welcome (PROTOCOL §Replication: `0x20 varU tickRate | varU snapshotEveryTicks |
//! serverTick+1`), and the client's split of a server message by its first byte. Owned by
//! M2-WP3.

use core::num::{NonZeroU16, NonZeroU32};

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_sim::Tick;

use super::snapshot::SnapshotMsg;
use super::{SNAPSHOT, WELCOME, WireError, atomic, tick_from_wire, tick_to_wire};

/// The highest tick rate, in Hz (PROTOCOL: Welcome `tickRate(1..1000)`; TS `client.ts:115`).
pub const MAX_TICK_RATE: u16 = 1000;

/// The longest Welcome: its type byte, a `tickRate` of at most 1000 (2 bytes), and two
/// `varU`s of at most 5 bytes.
pub const WELCOME_MAX_LEN: usize = 13;

/// A session's tick rate in Hz, `1..=1000`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TickRate(NonZeroU16);

impl TickRate {
    /// TS's default and the reference sessions' rate, 60 Hz.
    #[allow(
        clippy::unwrap_used,
        reason = "a const: a None would fail the build, never a run"
    )]
    pub const DEFAULT: Self = Self(NonZeroU16::new(60).unwrap());

    /// The rate of `hz` Hz.
    ///
    /// # Errors
    /// [`CodecError::OutOfRange`] outside `1..=1000`.
    pub fn new(hz: u32) -> Result<Self, CodecError> {
        u16::try_from(hz)
            .ok()
            .filter(|&h| h <= MAX_TICK_RATE)
            .and_then(NonZeroU16::new)
            .map(Self)
            .ok_or(CodecError::OutOfRange)
    }

    /// The rate in Hz.
    #[must_use]
    pub fn get(self) -> u32 {
        u32::from(self.0.get())
    }
}

/// A decoded Welcome: the session's rates and the server's tick when it was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Welcome {
    /// The server's tick rate.
    pub tick_rate: TickRate,
    /// A snapshot every this many ticks.
    pub snapshot_every_ticks: NonZeroU32,
    /// The server's tick at the join, `None` before its first tick. The TS client reads it
    /// and discards it; so does the port.
    pub server_tick: Option<Tick>,
}

/// Writes a Welcome.
///
/// # Errors
/// [`CodecError::BufferTooSmall`]; nothing is written then.
pub fn encode_welcome(w: &mut Writer<'_>, welcome: &Welcome) -> Result<(), CodecError> {
    atomic(w, |w| {
        w.write_u8(WELCOME)?;
        w.write_var_u32(welcome.tick_rate.get())?;
        w.write_var_u32(welcome.snapshot_every_ticks.get())?;
        w.write_tick_plus_one(tick_to_wire(welcome.server_tick))
    })
}

/// A server message as a client splits it (PROTOCOL §Model messages): a whole Welcome, or a
/// Snapshot whose header and body are read only once the client's state calls for them
/// (C15 › Dropped: a Snapshot before the Welcome is dropped unread).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerMessage<'a> {
    /// A Welcome, decoded.
    Welcome(Welcome),
    /// A Snapshot, its type byte read and nothing else.
    Snapshot(SnapshotMsg<'a>),
}

/// Splits a server message by its first byte, decoding a Welcome whole (TS
/// `ReplicationClient.receive`, in its read order: the three fields, the end of the
/// message, then the ranges).
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but Welcome's and
/// Snapshot's (another model's, Input, which only a server accepts, or an unassigned one);
/// for a Welcome, [`WireError::Codec`]: a truncated or non-canonical field,
/// `TrailingBytes`, then `OutOfRange` for a `tickRate` outside `1..=1000` or a
/// `snapshotEveryTicks` of 0.
pub fn decode_server_message(msg: &[u8]) -> Result<ServerMessage<'_>, WireError> {
    let (&kind, rest) = msg.split_first().ok_or(WireError::Empty)?;
    match kind {
        WELCOME => decode_welcome_body(rest).map(ServerMessage::Welcome),
        SNAPSHOT => Ok(ServerMessage::Snapshot(SnapshotMsg::new(rest))),
        other => Err(WireError::UnexpectedType(other)),
    }
}

fn decode_welcome_body(body: &[u8]) -> Result<Welcome, WireError> {
    let mut r = Reader::new(body);
    let tick_rate = r.read_var_u32()?;
    let every = r.read_var_u32()?;
    let server_tick = tick_from_wire(r.read_tick_plus_one()?)?;
    r.finish()?;
    let tick_rate = TickRate::new(tick_rate)?;
    let snapshot_every_ticks = NonZeroU32::new(every).ok_or(CodecError::OutOfRange)?;
    Ok(Welcome {
        tick_rate,
        snapshot_every_ticks,
        server_tick,
    })
}
