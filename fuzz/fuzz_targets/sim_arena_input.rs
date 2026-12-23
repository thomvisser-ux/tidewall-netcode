//! M2-WP1: the arena input codec (netcore-sim `wire::arena`, docs/m2/CONTRACTS.md C14).
//!
//! Not differential (the C9 targets are): the input decodes only to `Ok` or the typed
//! `CodecError`, a refusal leaves the reader where it was, and an accepted input is canonical
//! (C14 L2 and L3). A panic, or a broken law, is the crash libFuzzer records. The TS side of
//! the codec is vectored instead (`vectors/v1/arena_input.jsonl`, every byte).

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_sim::base::codec::{Reader, Writer};
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::wire::arena::ArenaInputCodec;

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    match ArenaInputCodec.decode(&mut r) {
        Ok(input) => {
            let used = r.position();
            let mut buf = [0_u8; 1];
            let mut w = Writer::new(&mut buf);
            if ArenaInputCodec.encode(&input, &mut w).is_err() {
                panic!("an accepted input does not re-encode");
            }
            if w.written().ok() != data.get(..used) {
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
