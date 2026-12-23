//! The sims' codecs: the [`StateCodec`] trait, and (M2-WP1) the arena's input and state
//! codecs (docs/m2/CONTRACTS.md C14). Security-class (docs/m2/PLAN.md §3.1): a State's
//! sim state and a client's inputs are untrusted bytes, and this module is where this crate
//! decodes them. The trait and [`WireError`] are owned by M2-WP0; the codecs by M2-WP1.
//!
//! Every decoder reads only through the bounded [`Reader`], caps every length and count,
//! and returns only its typed error: [`CodecError`] for an input codec
//! (`netcore_base::runs::ItemCodec`), [`WireError`] for a state codec.

use core::fmt;
use core::num::NonZeroU32;

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer};

pub mod arena;
pub mod kit;
pub mod tictactoe;

/// Writes and reads a whole simulation state (C14), under the codec laws: `a == b` ⇔
/// `encode(a) == encode(b)`; `decode(encode(s)) == s`; and every accepted input is
/// canonical, so `encode(decode(x)) == x[..consumed]`. Its resumable encode obeys L7 (C14 ›
/// The resumable state encode).
pub trait StateCodec {
    /// The state type.
    type State;
    /// What a resumable encode remembers between slices.
    type Cursor: Default;

    /// The declared maximum encoding length in bytes (SPEC §4.2's declared state size), as
    /// a function of the sim's parameters. `decode` refuses a longer input before reading
    /// it.
    fn max_len(&self) -> usize;

    /// Writes `state`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`] when `w` cannot hold it; the writer is then unchanged.
    fn encode(&self, state: &Self::State, w: &mut Writer<'_>) -> Result<(), CodecError>;

    /// Reads one state, consuming exactly its encoding.
    ///
    /// # Errors
    /// A [`WireError`]; the reader is then unchanged.
    fn decode(&self, r: &mut Reader<'_>) -> Result<Self::State, WireError>;

    /// The smallest slice [`StateCodec::encode_from`] takes, or `None` when this codec cannot
    /// slice: admission then holds it to the whole-state limit (C19 `state_needs_slicing`).
    fn min_slice_bytes(&self) -> Option<NonZeroU32>;

    /// Writes the next slice of `state`, at most `max_bytes` bytes, resuming from `cursor`.
    ///
    /// Under L7 a call that returns [`Progress::More`] writes more than `max_bytes −
    /// min_slice_bytes()` bytes, the call that writes the last byte returns
    /// [`Progress::Done`], and the slices concatenate to [`StateCodec::encode`]'s output.
    ///
    /// # Errors
    /// A [`SliceError`]. A refused call writes nothing and leaves the cursor unchanged.
    fn encode_from(
        &self,
        state: &Self::State,
        generation: u64,
        cursor: &mut SliceCursor<Self::Cursor>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError>;
}

/// Whether a resumable encode has written the encoding's last byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Bytes remain: call again with the same cursor.
    More,
    /// The last byte is written.
    Done,
}

/// A resumable encode's place: the sim's own cursor `C`, the bytes written so far and the
/// generation it started on (C14). A fresh cursor adopts the first accepted call's generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SliceCursor<C> {
    sim: C,
    written: u64,
    generation: Option<u64>,
    finished: bool,
}

impl<C> SliceCursor<C> {
    /// The bytes written so far.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// The generation this cursor started on, once a call has been accepted.
    #[must_use]
    pub const fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Whether a call has returned [`Progress::Done`].
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }
}

impl<C: Clone> SliceCursor<C> {
    /// One slice: refuses a finished cursor, one of another generation, a `max_bytes` below
    /// `min`, a codec that cannot slice and a writer with no room for `max_bytes`, each before
    /// touching anything; then runs `body` over a copy of the sim's cursor and commits that
    /// copy and the count only if it succeeds. On its failure the writer goes back too, so a
    /// refused call writes nothing and leaves the cursor unchanged.
    ///
    /// # Errors
    /// [`SliceError`], as [`StateCodec::encode_from`].
    pub fn slice<F>(
        &mut self,
        min: Option<NonZeroU32>,
        generation: u64,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
        body: F,
    ) -> Result<Progress, SliceError>
    where
        F: FnOnce(&mut C, &mut Writer<'_>, usize) -> Result<Progress, SliceError>,
    {
        if self.finished {
            return Err(SliceError::Finished);
        }
        if self.generation.is_some_and(|g| g != generation) {
            return Err(SliceError::CursorMismatch);
        }
        let Some(min) = min else {
            return Err(SliceError::SliceTooSmall);
        };
        if max_bytes < min {
            return Err(SliceError::SliceTooSmall);
        }
        let room = usize::try_from(max_bytes.get())
            .map_err(|_| SliceError::Codec(CodecError::OutOfRange))?;
        let free = out.remaining().map_err(SliceError::Codec)?;
        if free < room {
            return Err(SliceError::Codec(CodecError::BufferTooSmall));
        }
        let start = out.len();
        let mut sim = self.sim.clone();
        let progress = match body(&mut sim, out, room) {
            Ok(p) => p,
            Err(e) => {
                out.truncate(start).map_err(SliceError::Codec)?;
                return Err(e);
            }
        };
        // Nothing below moves the cursor until the count is known. A body that shrank the writer
        // is a defective codec, and its count is refused rather than wrapped.
        let n = out
            .len()
            .checked_sub(start)
            .ok_or(SliceError::Codec(CodecError::OutOfRange))? as u64;
        let Some(written) = self.written.checked_add(n) else {
            out.truncate(start).map_err(SliceError::Codec)?;
            return Err(SliceError::Codec(CodecError::OutOfRange));
        };
        self.sim = sim;
        self.written = written;
        self.generation = Some(generation);
        self.finished = progress == Progress::Done;
        Ok(progress)
    }
}

/// Writes whole records greedily into one slice of at most `room` bytes, starting at the
/// record `*next`: the shape of every slicing codec here (C14: "a greedy codec, which fills
/// each slice up to its last whole record, meets the corrected law"). `total` is the record
/// count; `len_of` gives a record's encoded length, and `write` writes it.
///
/// It stops at the first record that does not fit, which is at most `min_slice_bytes` long
/// when that is the largest record, so the slice is short by less than the minimum; and it
/// returns [`Progress::Done`] in the call that writes the last record.
///
/// # Errors
/// [`SliceError::CursorMismatch`] for a cursor past the state's records (a state other than
/// the one the cursor started on), [`SliceError::SliceTooSmall`] for a first record over
/// `room` (a codec that understated its minimum), and the writer's error.
pub fn write_records<L, W>(
    next: &mut u32,
    total: u32,
    room: usize,
    out: &mut Writer<'_>,
    len_of: L,
    mut write: W,
) -> Result<Progress, SliceError>
where
    L: Fn(u32) -> Result<usize, CodecError>,
    W: FnMut(u32, &mut Writer<'_>) -> Result<(), CodecError>,
{
    if *next >= total {
        return Err(SliceError::CursorMismatch);
    }
    let mut left = room;
    let mut wrote = false;
    while *next < total {
        let len = len_of(*next).map_err(SliceError::Codec)?;
        let Some(after) = left.checked_sub(len) else {
            if wrote {
                return Ok(Progress::More);
            }
            return Err(SliceError::SliceTooSmall);
        };
        write(*next, out).map_err(SliceError::Codec)?;
        left = after;
        wrote = true;
        // *next < total ≤ u32::MAX, so this does not wrap.
        *next = next.wrapping_add(1);
    }
    Ok(Progress::Done)
}

/// A refused state decode (C14). Codes `0x3000..=0x30FF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A primitive failed to decode (truncated, non-canonical varint, out of range, over a
    /// maximum, trailing bytes: C8's reject classes).
    Codec(CodecError),
    /// The encoding is longer than the codec's declared maximum.
    StateTooLarge,
    /// The fields decode but break a state invariant the sim declares (for example a
    /// player count other than the session's).
    Inconsistent,
}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::Codec(_) => 0x3000,
            Self::StateTooLarge => 0x3001,
            Self::Inconsistent => 0x3002,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "sim state: {e}"),
            Self::StateTooLarge => f.write_str("sim state over its declared maximum"),
            Self::Inconsistent => f.write_str("sim state breaks a declared invariant"),
        }
    }
}

/// A refused [`StateCodec::encode_from`] (C14). Codes `0x3200..=0x32FF`. A refused call
/// writes nothing and leaves the cursor unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceError {
    /// A `max_bytes` below `min_slice_bytes()`, or a codec that cannot slice.
    SliceTooSmall,
    /// A cursor used with a state of another generation, rather than splice two states.
    CursorMismatch,
    /// A call after the cursor returned [`Progress::Done`].
    Finished,
    /// A primitive failed: `out` has no room for `max_bytes`, or the encoding itself refused.
    Codec(CodecError),
}

impl ErrorCode for SliceError {
    fn code(&self) -> u16 {
        match self {
            Self::SliceTooSmall => 0x3200,
            Self::CursorMismatch => 0x3201,
            Self::Finished => 0x3202,
            Self::Codec(_) => 0x3203,
        }
    }
}

impl fmt::Display for SliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SliceTooSmall => f.write_str("slice below the codec's minimum"),
            Self::CursorMismatch => f.write_str("cursor used with another state"),
            Self::Finished => f.write_str("slice after the encoding finished"),
            Self::Codec(e) => write!(f, "slice: {e}"),
        }
    }
}

impl core::error::Error for SliceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}
