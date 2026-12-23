//! M2-WP17: tictactoe's state codec and its step on any state that decodes (netcore-sim
//! `wire::tictactoe`, docs/m2/CONTRACTS.md C14): L2–L4, L7, charged ≤ declared, L6 at the ceiling.
//! The input's bytes follow the state's, so a fuzzed row reaches the step.

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_sim::base::codec::{Reader, Writer};
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::tictactoe::{TicTacToe, TicTacToeInput};
use netcore_sim::wire::tictactoe::{TICTACTOE_STATE_LEN, TicTacToeInputCodec, TicTacToeStateCodec};
use netcore_sim::wire::{Progress, SliceCursor, StateCodec};
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, Tick};

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let Ok(state) = TicTacToeStateCodec.decode(&mut r) else {
        if r.position() != 0 {
            panic!("a refused state moved the reader");
        }
        return;
    };
    let used = r.position();
    if used > TicTacToeStateCodec.max_len() {
        panic!("read {used} bytes, past the declared maximum");
    }
    let mut buf = [0_u8; TICTACTOE_STATE_LEN];
    let mut w = Writer::new(&mut buf);
    if TicTacToeStateCodec.encode(&state, &mut w).is_err() {
        panic!("an accepted state does not re-encode");
    }
    if w.written().ok() != data.get(..used) {
        panic!("an accepted state is not canonical");
    }
    let whole = w.written().unwrap_or_default().to_vec();
    // L7: m = the minimum plus the last byte, so every small slice size is reached.
    let Some(min) = TicTacToeStateCodec.min_slice_bytes() else {
        panic!("tictactoe slices");
    };
    let extra = u32::from(data.last().copied().unwrap_or(0));
    let Some(m) = NonZeroU32::new(min.get() + extra) else {
        panic!("the minimum is not zero");
    };
    let mut cursor = SliceCursor::default();
    let mut out = Vec::new();
    let mut slice = vec![0_u8; m.get() as usize];
    loop {
        let mut w = Writer::new(&mut slice);
        let Ok(p) = TicTacToeStateCodec.encode_from(&state, 1, &mut cursor, &mut w, m) else {
            panic!("a slice of an accepted state was refused");
        };
        out.extend_from_slice(w.written().unwrap_or_default());
        if p == Progress::Done {
            break;
        }
    }
    if out != whole {
        panic!("the slices are not the encoding");
    }
    let mut row = [TicTacToeInput::default(); 2];
    for slot in &mut row {
        if let Ok(input) = TicTacToeInputCodec.decode(&mut r) {
            *slot = input;
        }
    }
    let sim = TicTacToe::new();
    let Ok(players) = PlayerCount::new(2) else {
        panic!("2 is a player count");
    };
    let declared = sim.max_step_wu(players);
    let mut s = state;
    let mut meter = Meter::new(u64::MAX);
    if sim.step(&mut s, &row, Tick::ZERO, &mut meter).is_err() {
        panic!("tictactoe has no fault");
    }
    if meter.charged() > declared {
        panic!("charged past the declaration");
    }
    let mut under = state;
    let mut low = Meter::new(meter.charged().wrapping_sub(1));
    if sim.step(&mut under, &row, Tick::ZERO, &mut low) != Err(SimError::OverCeiling)
        || under != state
    {
        panic!("L6 broken at the ceiling");
    }
});
