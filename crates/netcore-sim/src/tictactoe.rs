//! The tictactoe reference sim, ported from `ts/examples/tictactoe.ts` (docs/m2/CONTRACTS.md
//! C14: "the second reference sim (TS's)"). Player 0 is X, player 1 is O.
//!
//! TS's game is an `AsyncGame`, a turn-based command log; this is the same game as a lockstep
//! [`Simulation`]. Each tick carries one [`TicTacToeInput`] per player, in slot order, and each
//! one that names a cell is a command: TS's `validate` decides it, and TS's `apply` runs it,
//! so a refused command changes nothing, as `validate` refusing it does in TS. Three consequences,
//! all decided:
//! - an input may name no cell, which TS's `Move` cannot; the lockstep commit rule needs that
//!   neutral input for an empty slot. The codec gives it the byte [`NO_MOVE`], outside TS's
//!   cells, and a move keeps TS's byte;
//! - a late move merges over an idle tick (`merge_inputs`), which TS's log has no need of;
//! - the state's bytes and its FNV-1a hash are TS's `serialize`, byte for byte, which the hash
//!   vectors pin.
//!
//! The state's domain is enforced by type: [`Mark`], [`Turn`] and [`Outcome`] cannot hold
//! a value TS's `deserialize` would have to be trusted about. TS's `deserialize` takes any byte
//! there; [`crate::wire::tictactoe`] refuses one outside the domain, which C14's L3 needs.

use crate::meter::Meter;
use crate::simulation::{FuelBand, PlayerCount, SimError, SimId, Simulation, Tick};
use crate::wire::tictactoe::{TicTacToeInputCodec, TicTacToeStateCodec};

/// The number of cells.
pub const CELLS: u8 = 9;
/// The players a game holds.
pub const PLAYERS: u8 = 2;
/// The state's encoded size: 9 cells, the turn and the outcome.
pub const STATE_LEN: u8 = 11;
/// The input byte that names no cell.
pub const NO_MOVE: u8 = CELLS;

/// The work units of one input: the 11 bytes of state it reads, whether or not it moves, by
/// C14's rule (one wu is one byte through a sequential pass).
pub const INPUT_WU: u64 = 11;

/// The step's fuel per declared wu under wasm (budgets.md H5). Measured under wasmi 2.0.0 and Rust
/// 1.99: 2.2 for a tick with no move, up to about 37 for one with a winning check. The charge is
/// flat, so the band is wide by nature; it adds about half each way.
const FUEL_BAND: FuelBand = FuelBand {
    min_fuel_per_wu: 1,
    max_fuel_per_wu: 64,
};

/// The lines that win (TS `LINES`).
const LINES: [[Cell; 3]; 8] = [
    [Cell::C0, Cell::C1, Cell::C2],
    [Cell::C3, Cell::C4, Cell::C5],
    [Cell::C6, Cell::C7, Cell::C8],
    [Cell::C0, Cell::C3, Cell::C6],
    [Cell::C1, Cell::C4, Cell::C7],
    [Cell::C2, Cell::C5, Cell::C8],
    [Cell::C0, Cell::C4, Cell::C8],
    [Cell::C2, Cell::C4, Cell::C6],
];

/// One of the nine cells, so an index into the board cannot be out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs, reason = "the variant names are the cell numbers")]
pub enum Cell {
    C0,
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
    C7,
    C8,
}

impl Cell {
    /// Every cell, in board order.
    pub const ALL: [Self; 9] = [
        Self::C0,
        Self::C1,
        Self::C2,
        Self::C3,
        Self::C4,
        Self::C5,
        Self::C6,
        Self::C7,
        Self::C8,
    ];

    /// The cell's number, 0 to 8: TS's `Move.cell`.
    #[must_use]
    pub const fn get(self) -> u8 {
        match self {
            Self::C0 => 0,
            Self::C1 => 1,
            Self::C2 => 2,
            Self::C3 => 3,
            Self::C4 => 4,
            Self::C5 => 5,
            Self::C6 => 6,
            Self::C7 => 7,
            Self::C8 => 8,
        }
    }

    /// Cell `n`, or `None` from 9 up.
    #[must_use]
    pub const fn new(n: u8) -> Option<Self> {
        match n {
            0 => Some(Self::C0),
            1 => Some(Self::C1),
            2 => Some(Self::C2),
            3 => Some(Self::C3),
            4 => Some(Self::C4),
            5 => Some(Self::C5),
            6 => Some(Self::C6),
            7 => Some(Self::C7),
            8 => Some(Self::C8),
            _ => None,
        }
    }
}

/// What a cell holds (TS's board values: 0 empty, `player + 1` taken).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Mark {
    /// 0: nobody's.
    #[default]
    Empty,
    /// 1: player 0's.
    X,
    /// 2: player 1's.
    O,
}

impl Mark {
    /// The mark's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::X => 1,
            Self::O => 2,
        }
    }

    /// The mark a byte holds, or `None` from 3 up.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Empty),
            1 => Some(Self::X),
            2 => Some(Self::O),
            _ => None,
        }
    }
}

/// Whose turn it is (TS's `turn`, 0 or 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Turn {
    /// Player 0, X.
    #[default]
    X,
    /// Player 1, O.
    O,
}

impl Turn {
    /// The turn's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::X => 0,
            Self::O => 1,
        }
    }

    /// The turn a byte holds, or `None` from 2 up.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::X),
            1 => Some(Self::O),
            _ => None,
        }
    }

    const fn mark(self) -> Mark {
        match self {
            Self::X => Mark::X,
            Self::O => Mark::O,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::X => Self::O,
            Self::O => Self::X,
        }
    }

    const fn won(self) -> Outcome {
        match self {
            Self::X => Outcome::WonX,
            Self::O => Outcome::WonO,
        }
    }
}

/// How the game stands (TS's `winner`: −1 in progress, 0 or 1 won, 2 drawn). Its byte is TS's
/// `winner + 1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// −1.
    #[default]
    InProgress,
    /// 0: player 0 won.
    WonX,
    /// 1: player 1 won.
    WonO,
    /// 2.
    Draw,
}

impl Outcome {
    /// The outcome's byte, TS's `winner + 1`.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::InProgress => 0,
            Self::WonX => 1,
            Self::WonO => 2,
            Self::Draw => 3,
        }
    }

    /// The outcome a byte holds, or `None` from 4 up.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::InProgress),
            1 => Some(Self::WonX),
            2 => Some(Self::WonO),
            3 => Some(Self::Draw),
            _ => None,
        }
    }
}

/// The whole state (TS `TicTacToeState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TicTacToeState {
    /// The board, in cell order.
    pub board: [Mark; 9],
    /// Whose turn it is.
    pub turn: Turn,
    /// How the game stands.
    pub outcome: Outcome,
}

/// One player's input for one tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TicTacToeInput {
    /// The cell the player moves on (TS's `Move.cell`), or `None` for no move this tick.
    pub cell: Option<Cell>,
}

/// The tictactoe sim. It has no parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TicTacToe {
    input: TicTacToeInputCodec,
    state: TicTacToeStateCodec,
    sim_id: Option<SimId>,
}

impl TicTacToe {
    /// The game.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            input: TicTacToeInputCodec,
            state: TicTacToeStateCodec,
            sim_id: None,
        }
    }

    /// The game bound to the manifest digest a build tool computed (SPEC §4.12).
    #[must_use]
    pub const fn with_sim_id(id: SimId) -> Self {
        Self {
            input: TicTacToeInputCodec,
            state: TicTacToeStateCodec,
            sim_id: Some(id),
        }
    }
}

/// The mark in `cell`.
const fn at(board: &[Mark; 9], cell: Cell) -> Mark {
    let [c0, c1, c2, c3, c4, c5, c6, c7, c8] = *board;
    match cell {
        Cell::C0 => c0,
        Cell::C1 => c1,
        Cell::C2 => c2,
        Cell::C3 => c3,
        Cell::C4 => c4,
        Cell::C5 => c5,
        Cell::C6 => c6,
        Cell::C7 => c7,
        Cell::C8 => c8,
    }
}

/// TS `validate` then `apply`: a move by the player to move, on an empty cell of a game in
/// progress, takes the cell and passes the turn; any other command changes nothing.
fn play(s: &mut TicTacToeState, player: Turn, cell: Cell) {
    if s.outcome != Outcome::InProgress || player != s.turn || at(&s.board, cell) != Mark::Empty {
        return;
    }
    let mark = player.mark();
    for (m, c) in s.board.iter_mut().zip(Cell::ALL) {
        if c == cell {
            *m = mark;
        }
    }
    if LINES
        .iter()
        .any(|line| line.iter().all(|c| at(&s.board, *c) == mark))
    {
        s.outcome = player.won();
    }
    if s.outcome == Outcome::InProgress && s.board.iter().all(|m| *m != Mark::Empty) {
        s.outcome = Outcome::Draw;
    }
    s.turn = s.turn.other();
}

impl Simulation for TicTacToe {
    type Input = TicTacToeInput;
    type State = TicTacToeState;
    type InputCodec = TicTacToeInputCodec;
    type StateCodec = TicTacToeStateCodec;

    fn input_codec(&self) -> &TicTacToeInputCodec {
        &self.input
    }

    fn state_codec(&self) -> &TicTacToeStateCodec {
        &self.state
    }

    fn neutral_input(&self) -> TicTacToeInput {
        TicTacToeInput::default()
    }

    /// The newer move, and otherwise the older one, so a late move is delayed and not lost to an
    /// idle tick. It sees no state, so it cannot save `[valid, occupied]`: the newer move still
    /// wins and is refused at the step.
    fn merge_inputs(&self, older: &TicTacToeInput, newer: &TicTacToeInput) -> TicTacToeInput {
        TicTacToeInput {
            cell: newer.cell.or(older.cell),
        }
    }

    /// TS `initial`. The game has no randomness, so `seed` changes nothing.
    ///
    /// # Errors
    /// [`SimError::Param`] for any count but 2.
    fn create(&self, seed: u32, players: PlayerCount) -> Result<TicTacToeState, SimError> {
        let _ = seed;
        if players.get() != PLAYERS {
            return Err(SimError::Param);
        }
        Ok(TicTacToeState::default())
    }

    /// Each input in slot order; a state of this sim always has two players. Atomic: the
    /// charge comes before any write, and past it nothing can fail (C14 L6).
    fn step(
        &self,
        s: &mut TicTacToeState,
        inputs: &[TicTacToeInput],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let _ = tick;
        let [zero, one] = inputs else {
            return Err(SimError::InputCount);
        };
        meter.charge(INPUT_WU.wrapping_mul(u64::from(PLAYERS)))?;
        if let Some(cell) = zero.cell {
            play(s, Turn::X, cell);
        }
        if let Some(cell) = one.cell {
            play(s, Turn::O, cell);
        }
        Ok(())
    }

    /// 11 wu per input, 22 in all, for the only count a game holds; any other count creates
    /// and steps nothing, so its declaration is 0.
    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        if players.get() == PLAYERS {
            INPUT_WU.wrapping_mul(u64::from(PLAYERS))
        } else {
            0
        }
    }

    /// [`SimId::UNBOUND`] unless built by [`TicTacToe::with_sim_id`].
    fn sim_id(&self) -> SimId {
        match self.sim_id {
            Some(id) => id,
            None => SimId::UNBOUND,
        }
    }

    fn fuel_per_wu_band(&self) -> Option<FuelBand> {
        Some(FUEL_BAND)
    }
}

#[cfg(test)]
mod tests;
