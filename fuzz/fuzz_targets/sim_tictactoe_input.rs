//! M2-WP17: tictactoe's input codec (netcore-sim `wire::tictactoe`, docs/m2/CONTRACTS.md C14).
//!
//! Not differential: the input decodes only to `Ok` or the typed `CodecError`, a refusal leaves
//! the reader where it was, and an accepted input is canonical (C14 L2 and L3). A panic, or a
//! broken law, is the crash libFuzzer records.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_sim::base::codec::{Reader, Writer};
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::wire::tictactoe::TicTacToeInputCodec;

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    match TicTacToeInputCodec.decode(&mut r) {
        Ok(input) => {
            let mut buf = [0_u8; 8];
            let mut w = Writer::new(&mut buf);
            if TicTacToeInputCodec.encode(&input, &mut w).is_err() {
                panic!("an accepted input does not re-encode");
            }
            if w.written().ok() != data.get(..r.position()) {
                panic!("an accepted input is not canonical");
            }
        }
        Err(_) => {
            if r.position() != 0 {
                panic!("a refused input moved the reader");
            }
        }
    }
});
