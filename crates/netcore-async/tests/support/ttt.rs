//! Tic-tac-toe as an [`AsyncGame`], the real game of the chain vectors (TS's
//! `ts/examples/tictactoe.ts`; the state bytes are the same). Shared by this crate's tests, the
//! vector runner and the fuzz target, each by a `#[path]` module.

use netcore_async::base::codec::{CodecError, Reader};
use netcore_async::wire::{AsyncGame, GameRefusal, Seat};

const LINES: [[usize; 3]; 8] = [
    [0, 1, 2],
    [3, 4, 5],
    [6, 7, 8],
    [0, 3, 6],
    [1, 4, 7],
    [2, 5, 8],
    [0, 4, 8],
    [2, 4, 6],
];

/// The game.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ttt;

/// The position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TttState {
    /// 0 free, else the seat + 1.
    pub board: [u8; 9],
    /// The seat on turn.
    pub turn: u8,
    /// 0 in progress, 1 or 2 a winner's seat + 1, 3 a draw.
    pub winner: u8,
}

impl AsyncGame for Ttt {
    type Params = ();
    type State = TttState;
    type Command = u8;

    fn rule_id(&self) -> &[u8] {
        b"ttt1"
    }

    fn decode_params(&self, _r: &mut Reader<'_>) -> Result<(), CodecError> {
        Ok(())
    }

    fn initial(&self, (): &()) -> Result<TttState, GameRefusal> {
        Ok(TttState {
            board: [0; 9],
            turn: 0,
            winner: 0,
        })
    }

    fn decode_command(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        let cell = r.read_u8()?;
        if cell > 8 {
            return Err(CodecError::OutOfRange);
        }
        Ok(cell)
    }

    fn encode_command(&self, command: &u8, out: &mut Vec<u8>) -> Result<(), GameRefusal> {
        out.push(*command);
        Ok(())
    }

    fn validate(&self, s: &TttState, seat: Seat, cell: &u8) -> Result<(), GameRefusal> {
        if s.winner != 0 {
            return Err(GameRefusal(1));
        }
        if seat.get() != s.turn {
            return Err(GameRefusal(2));
        }
        if s.board[usize::from(*cell)] != 0 {
            return Err(GameRefusal(3));
        }
        Ok(())
    }

    fn apply(&self, s: &mut TttState, seat: Seat, cell: &u8) {
        let mark = seat.get() + 1;
        s.board[usize::from(*cell)] = mark;
        if LINES.iter().any(|l| l.iter().all(|&c| s.board[c] == mark)) {
            s.winner = mark;
        }
        if s.winner == 0 && s.board.iter().all(|&v| v != 0) {
            s.winner = 3;
        }
        s.turn = 1 - s.turn;
    }

    fn serialize_state(&self, s: &TttState, out: &mut Vec<u8>) {
        out.extend_from_slice(&s.board);
        out.push(s.turn);
        out.push(s.winner);
    }

    fn decode_state(&self, r: &mut Reader<'_>) -> Result<TttState, CodecError> {
        let board = r.read_array::<9>()?;
        if board.iter().any(|&v| v > 2) {
            return Err(CodecError::OutOfRange);
        }
        let turn = r.read_u8()?;
        if turn > 1 {
            return Err(CodecError::OutOfRange);
        }
        let winner = r.read_u8()?;
        if winner > 3 {
            return Err(CodecError::OutOfRange);
        }
        Ok(TttState {
            board,
            turn,
            winner,
        })
    }

    fn on_deadline(&self, s: &TttState) -> Option<(Seat, u8)> {
        if s.winner != 0 {
            return None;
        }
        let cell = s.board.iter().position(|&v| v == 0)?;
        Some((Seat::new(s.turn)?, u8::try_from(cell).ok()?))
    }
}
