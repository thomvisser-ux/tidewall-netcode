//! Tictactoe's input and state codecs (TS `ticTacToe.command`, `serialize` and `deserialize`;
//! docs/m2/CONTRACTS.md C14). Security-class: a client's inputs and a State's sim state are
//! untrusted bytes.
//!
//! Both read only through the bounded [`Reader`] and leave the reader (or writer) unchanged
//! on failure. They are stricter than TS's: TS's `deserialize` takes any byte in any field, and
//! would then re-encode something else, which C14's L3 forbids.

use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::ItemCodec;

use super::{Progress, SliceCursor, SliceError, StateCodec, WireError, write_records};
use crate::tictactoe::{
    Cell, Mark, NO_MOVE, Outcome, STATE_LEN, TicTacToeInput, TicTacToeState, Turn,
};

/// The input codec: one byte, TS's cell 0 to 8, or [`NO_MOVE`] for no move. A larger byte is
/// [`CodecError::OutOfRange`], as TS's `bad cell` is. Every accepted byte re-encodes to itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TicTacToeInputCodec;

impl ItemCodec for TicTacToeInputCodec {
    type Item = TicTacToeInput;

    fn encode(&self, item: &TicTacToeInput, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(item.cell.map_or(NO_MOVE, Cell::get))
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<TicTacToeInput, CodecError> {
        // Judged before the reader moves, so a refused byte leaves it unchanged.
        let b = *r.peek_rest().first().ok_or(CodecError::Truncated)?;
        let cell = if b == NO_MOVE {
            None
        } else {
            Some(Cell::new(b).ok_or(CodecError::OutOfRange)?)
        };
        r.read_u8()?;
        Ok(TicTacToeInput { cell })
    }

    fn equals(&self, a: &TicTacToeInput, b: &TicTacToeInput) -> bool {
        a == b
    }
}

/// The encoded size of a state, always: 9 cells, the turn, and `winner + 1`.
pub const TICTACTOE_STATE_LEN: usize = STATE_LEN as usize;

/// The state codec: each of TS's `serialize` bytes in order, every byte a record, so a slice
/// can stop anywhere and the minimum slice is one byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TicTacToeStateCodec;

/// The state's `i`th byte.
fn state_byte(s: &TicTacToeState, i: u32) -> Result<u8, CodecError> {
    let cells = u32::from(STATE_LEN).wrapping_sub(2);
    match i.checked_sub(cells) {
        None => {
            let i = usize::try_from(i).map_err(|_| CodecError::OutOfRange)?;
            s.board
                .get(i)
                .map(|m| m.byte())
                .ok_or(CodecError::OutOfRange)
        }
        Some(0) => Ok(s.turn.byte()),
        Some(1) => Ok(s.outcome.byte()),
        Some(_) => Err(CodecError::OutOfRange),
    }
}

fn read_state(r: &mut Reader<'_>) -> Result<TicTacToeState, WireError> {
    let mut board = [Mark::Empty; 9];
    for m in &mut board {
        *m = Mark::from_byte(r.read_u8()?).ok_or(CodecError::OutOfRange)?;
    }
    let turn = Turn::from_byte(r.read_u8()?).ok_or(CodecError::OutOfRange)?;
    let outcome = Outcome::from_byte(r.read_u8()?).ok_or(CodecError::OutOfRange)?;
    Ok(TicTacToeState {
        board,
        turn,
        outcome,
    })
}

/// The next byte of a state's resumable encode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TicTacToeCursor {
    next: u32,
}

impl StateCodec for TicTacToeStateCodec {
    type State = TicTacToeState;
    type Cursor = TicTacToeCursor;

    fn max_len(&self) -> usize {
        TICTACTOE_STATE_LEN
    }

    fn encode(&self, state: &TicTacToeState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        let start = w.len();
        for i in 0..u32::from(STATE_LEN) {
            let r = state_byte(state, i).and_then(|b| w.write_u8(b));
            if let Err(e) = r {
                w.truncate(start)?;
                return Err(e);
            }
        }
        Ok(())
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<TicTacToeState, WireError> {
        let mut t = r.clone();
        let s = read_state(&mut t)?;
        *r = t;
        Ok(s)
    }

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        Some(NonZeroU32::MIN)
    }

    fn encode_from(
        &self,
        state: &TicTacToeState,
        generation: u64,
        cursor: &mut SliceCursor<TicTacToeCursor>,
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
                    u32::from(STATE_LEN),
                    room,
                    w,
                    |_| Ok(1),
                    |i, w| w.write_u8(state_byte(state, i)?),
                )
            },
        )
    }
}

#[cfg(test)]
mod tests;
