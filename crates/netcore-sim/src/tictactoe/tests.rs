//! The tictactoe sim's rules, against TS's `validate` and `apply`, and its declarations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use std::vec::Vec;

use super::*;

const TWO: PlayerCount = match PlayerCount::new(2) {
    Ok(p) => p,
    Err(_) => panic!("2 is a player count"),
};

fn mv(cell: u8) -> TicTacToeInput {
    TicTacToeInput {
        cell: Cell::new(cell),
    }
}

fn none() -> TicTacToeInput {
    TicTacToeInput { cell: None }
}

/// Plays alternating moves, one per tick, X first.
fn play_all(cells: &[u8]) -> TicTacToeState {
    let sim = TicTacToe::new();
    let mut s = sim.create(0, TWO).unwrap();
    for (i, c) in cells.iter().enumerate() {
        let row = if i % 2 == 0 {
            [mv(*c), none()]
        } else {
            [none(), mv(*c)]
        };
        sim.step(&mut s, &row, Tick::ZERO, &mut Meter::new(u64::MAX))
            .unwrap();
    }
    s
}

#[test]
fn only_two_players_make_a_game() {
    let sim = TicTacToe::new();
    assert_eq!(
        sim.create(0, PlayerCount::new(3).unwrap()),
        Err(SimError::Param)
    );
    let s = sim.create(99, TWO).unwrap();
    assert_eq!(s, TicTacToeState::default());
    let mut s = s;
    assert_eq!(
        sim.step(&mut s, &[none()], Tick::ZERO, &mut Meter::new(u64::MAX)),
        Err(SimError::InputCount)
    );
}

#[test]
fn every_line_wins_for_either_player() {
    for line in LINES {
        let [a, b, c] = line.map(Cell::get);
        let free: Vec<u8> = (0..9).filter(|i| ![a, b, c].contains(i)).collect();
        // X takes the line; O plays two cells off it.
        assert_eq!(
            play_all(&[a, free[0], b, free[1], c]).outcome,
            Outcome::WonX,
            "{line:?}"
        );
        // O takes the line; X's three opening cells off it must not be a line of their own, so
        // some choice of them leaves O the winner.
        let mut o_won = false;
        for x0 in &free {
            for x1 in &free {
                for x2 in &free {
                    if x0 != x1
                        && x1 != x2
                        && x0 != x2
                        && play_all(&[*x0, a, *x1, b, *x2, c]).outcome == Outcome::WonO
                    {
                        o_won = true;
                    }
                }
            }
        }
        assert!(o_won, "{line:?}");
    }
}

#[test]
fn a_full_board_with_no_line_is_a_draw() {
    let s = play_all(&[0, 1, 2, 4, 3, 5, 7, 6, 8]);
    assert_eq!(s.outcome, Outcome::Draw);
    assert_eq!(s.turn, Turn::O, "TS flips the turn on the last move too");
}

/// TS's `validate`: game over, not your turn, cell occupied. Each is a no-op here.
#[test]
fn refused_commands_change_nothing() {
    let sim = TicTacToe::new();
    let mut s = play_all(&[4]);
    let before = s;
    // O's turn: X's move is refused, and O's on an occupied cell.
    sim.step(
        &mut s,
        &[mv(0), mv(4)],
        Tick::ZERO,
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(s, before);
    let mut won = play_all(&[0, 3, 1, 4, 2]);
    assert_eq!(won.outcome, Outcome::WonX);
    let before = won;
    sim.step(
        &mut won,
        &[none(), mv(8)],
        Tick::ZERO,
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(won, before);
}

/// Slot order: both players can move in one tick, X first, as two commands in TS's log.
#[test]
fn a_tick_applies_inputs_in_slot_order() {
    let sim = TicTacToe::new();
    let mut s = sim.create(0, TWO).unwrap();
    sim.step(
        &mut s,
        &[mv(0), mv(1)],
        Tick::ZERO,
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    assert_eq!(s.board[0], Mark::X);
    assert_eq!(s.board[1], Mark::O);
    assert_eq!(s.turn, Turn::X);
}

/// The charge is the declaration, whatever the inputs, and the limit stops it before a write.
#[test]
fn the_charge_is_declared_and_atomic() {
    let sim = TicTacToe::new();
    assert_eq!(sim.max_step_wu(TWO), 22);
    assert_eq!(sim.max_step_wu(PlayerCount::new(3).unwrap()), 0);
    let mut s = sim.create(0, TWO).unwrap();
    let mut m = Meter::new(21);
    assert_eq!(
        sim.step(&mut s, &[mv(0), none()], Tick::ZERO, &mut m),
        Err(SimError::OverCeiling)
    );
    assert_eq!(s, TicTacToeState::default());
    let mut m = Meter::new(22);
    sim.step(&mut s, &[mv(0), none()], Tick::ZERO, &mut m)
        .unwrap();
    assert_eq!(m.charged(), 22);
    assert_eq!(s.board[0], Mark::X);
}

/// Review N: the merge keeps a move over a later idle tick, keeps the newer of two moves, and
/// stays one byte (L5). It cannot save `[valid, occupied]`: it sees no state, so the newer wins.
#[test]
fn the_merge_keeps_a_move_over_an_idle_input() {
    let sim = TicTacToe::new();
    assert_eq!(sim.merge_inputs(&mv(4), &none()), mv(4));
    assert_eq!(sim.merge_inputs(&none(), &mv(4)), mv(4));
    assert_eq!(sim.merge_inputs(&mv(4), &mv(5)), mv(5));
    assert_eq!(sim.merge_inputs(&none(), &none()), none());
}
