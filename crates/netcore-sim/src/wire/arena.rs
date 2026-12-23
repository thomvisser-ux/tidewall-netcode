//! The arena's input and state codecs (TS `arenaInputCodec`, `arenaSim.serialize` and
//! `deserialize`; docs/m2/CONTRACTS.md C14). Security-class: a client's inputs reach the
//! lockstep and replication servers through [`ArenaInputCodec`], and a State's sim state
//! reaches a lockstep client through [`ArenaStateCodec`].
//!
//! Both read only through the bounded [`Reader`], read exactly TS's fields in TS's order,
//! and leave the reader (or writer) unchanged on failure.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, VAR_U32_MAX_LEN, Writer, var_u32_len};
use netcore_base::fixed::Fx;
use netcore_base::rng::Xoshiro128ss;
use netcore_base::runs::ItemCodec;

use super::{Progress, SliceCursor, SliceError, StateCodec, WireError, write_records};
use crate::MAX_PLAYERS;
use crate::arena::{ArenaInput, ArenaPlayer, ArenaState, Axis};

/// The input byte's boost bit.
const BOOST_BIT: u8 = 1 << 4;

/// The arena input codec: one byte, `(dx + 1) | (dy + 1) << 2 | boost << 4`. A byte with
/// an axis field of 3, or any of bits 5–7 set, is [`CodecError::OutOfRange`] (TS
/// `arena-lockstep.ts:49`). Every accepted byte is canonical: it re-encodes to itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaInputCodec;

impl ArenaInputCodec {
    /// The input's byte.
    #[must_use]
    pub const fn byte(input: &ArenaInput) -> u8 {
        let boost = if input.boost { BOOST_BIT } else { 0 };
        input.dx.bits() | (input.dy.bits() << 2) | boost
    }

    /// The input a byte holds.
    ///
    /// # Errors
    /// [`CodecError::OutOfRange`] for a byte that holds none.
    pub const fn from_byte(b: u8) -> Result<ArenaInput, CodecError> {
        if b >> 5 != 0 {
            return Err(CodecError::OutOfRange);
        }
        let (Some(dx), Some(dy)) = (Axis::from_bits(b & 3), Axis::from_bits((b >> 2) & 3)) else {
            return Err(CodecError::OutOfRange);
        };
        Ok(ArenaInput {
            dx,
            dy,
            boost: b & BOOST_BIT != 0,
        })
    }
}

impl ItemCodec for ArenaInputCodec {
    type Item = ArenaInput;

    fn encode(&self, item: &ArenaInput, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(Self::byte(item))
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaInput, CodecError> {
        // Judged before the reader moves, so a refused byte leaves it unchanged.
        let b = *r.peek_rest().first().ok_or(CodecError::Truncated)?;
        let input = Self::from_byte(b)?;
        r.read_u8()?;
        Ok(input)
    }

    fn equals(&self, a: &ArenaInput, b: &ArenaInput) -> bool {
        a == b
    }
}

/// The encoded size of one player at most: four `i32`s and a `varU` score.
const PLAYER_MAX_LEN: usize = 16 + VAR_U32_MAX_LEN;

/// The encoded size of a state at most: the RNG's four `u32`s, the coin's two `i32`s, a
/// one-byte `varU` count (at most 32), and 32 players. 697 bytes.
pub const ARENA_STATE_MAX_LEN: usize = 16 + 8 + 1 + PLAYER_MAX_LEN * MAX_PLAYERS as usize;

/// The arena state codec: `u32 × 4` RNG words, `i32` coin x and y, `varU` player count
/// (at most 32; TS `varUMax(32)`), then per player `i32` x, y, vx and vy and a `varU`
/// score, all little-endian (TS `arenaSim.serialize`).
///
/// The encoding is self-delimiting and its count is capped before any player is read, so
/// a decode never reads past [`ARENA_STATE_MAX_LEN`] bytes, which is how this codec meets
/// C14's L4: it has no length to refuse up front. Bytes after the state are the caller's
/// (a State message's field check, C15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaStateCodec;

/// The state's header record, at most 25 bytes: the RNG, the coin and the player count.
fn write_header(s: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
    for word in s.rng.s {
        w.write_u32(word)?;
    }
    w.write_i32(s.coin_x.0)?;
    w.write_i32(s.coin_y.0)?;
    let count = u32::try_from(s.players().len()).map_err(|_| CodecError::OutOfRange)?;
    w.write_var_u32(count)
}

/// One player's record, at most 21 bytes.
fn write_player(p: &ArenaPlayer, w: &mut Writer<'_>) -> Result<(), CodecError> {
    w.write_i32(p.x.0)?;
    w.write_i32(p.y.0)?;
    w.write_i32(p.vx.0)?;
    w.write_i32(p.vy.0)?;
    w.write_var_u32(p.score)
}

fn write_state(s: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
    write_header(s, w)?;
    for p in s.players() {
        write_player(p, w)?;
    }
    Ok(())
}

/// The arena header's size: 16 + 8 + a one-byte count, for a count of at most 32.
pub const ARENA_HEADER_LEN: usize = 25;
/// The largest record of an arena state, its header; so the arena's minimum slice.
pub const ARENA_MIN_SLICE: NonZeroU32 = NonZeroU32::MIN.saturating_add(24);

/// The encoded length of the arena's record `record` (the header is record 0).
///
/// # Errors
/// [`CodecError::OutOfRange`] for a record past the state's players.
pub fn arena_record_len(s: &ArenaState, record: u32) -> Result<usize, CodecError> {
    match record.checked_sub(1) {
        None => Ok(ARENA_HEADER_LEN),
        Some(i) => {
            let i = usize::try_from(i).map_err(|_| CodecError::OutOfRange)?;
            let p = s.players().get(i).ok_or(CodecError::OutOfRange)?;
            // 16 + at most 5.
            Ok(16_usize.wrapping_add(var_u32_len(p.score)))
        }
    }
}

/// Writes the arena's record `record`, for a codec embedding the arena state (the ballast).
///
/// # Errors
/// The writer's, or [`CodecError::OutOfRange`] for a record past the state's players.
pub fn write_arena_record(
    s: &ArenaState,
    record: u32,
    w: &mut Writer<'_>,
) -> Result<(), CodecError> {
    match record.checked_sub(1) {
        None => write_header(s, w),
        Some(i) => {
            let i = usize::try_from(i).map_err(|_| CodecError::OutOfRange)?;
            write_player(s.players().get(i).ok_or(CodecError::OutOfRange)?, w)
        }
    }
}

/// How many records an arena state has: its header and one per player.
///
/// # Errors
/// [`CodecError::OutOfRange`] past `u32`, which a state of at most 32 players never reaches.
pub fn arena_record_count(s: &ArenaState) -> Result<u32, CodecError> {
    u32::try_from(s.players().len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(CodecError::OutOfRange)
}

/// The next record of an arena state's resumable encode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaCursor {
    next: u32,
}

fn read_state(r: &mut Reader<'_>) -> Result<ArenaState, WireError> {
    let rng = Xoshiro128ss {
        s: [r.read_u32()?, r.read_u32()?, r.read_u32()?, r.read_u32()?],
    };
    let coin_x = Fx(r.read_i32()?);
    let coin_y = Fx(r.read_i32()?);
    let count = r.read_var_u32_max(u32::from(MAX_PLAYERS))?;
    let mut players = Vec::new();
    for _ in 0..count {
        players.push(ArenaPlayer {
            x: Fx(r.read_i32()?),
            y: Fx(r.read_i32()?),
            vx: Fx(r.read_i32()?),
            vy: Fx(r.read_i32()?),
            score: r.read_var_u32()?,
        });
    }
    // The count is at most 32, so the state is always constructible.
    ArenaState::new(rng, coin_x, coin_y, players).map_err(|_| WireError::Inconsistent)
}

impl StateCodec for ArenaStateCodec {
    type State = ArenaState;
    type Cursor = ArenaCursor;

    fn max_len(&self) -> usize {
        ARENA_STATE_MAX_LEN
    }

    fn encode(&self, state: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        let start = w.len();
        let r = write_state(state, w);
        if r.is_err() {
            w.truncate(start)?;
        }
        r
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaState, WireError> {
        let mut t = r.clone();
        let s = read_state(&mut t)?;
        *r = t;
        Ok(s)
    }

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        Some(ARENA_MIN_SLICE)
    }

    fn encode_from(
        &self,
        state: &ArenaState,
        generation: u64,
        cursor: &mut SliceCursor<ArenaCursor>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        cursor.slice(
            self.min_slice_bytes(),
            generation,
            out,
            max_bytes,
            |c, w, room| {
                write_records(
                    &mut c.next,
                    arena_record_count(state).map_err(SliceError::Codec)?,
                    room,
                    w,
                    |i| arena_record_len(state, i),
                    |i, w| write_arena_record(state, i, w),
                )
            },
        )
    }
}

#[cfg(test)]
mod tests;
