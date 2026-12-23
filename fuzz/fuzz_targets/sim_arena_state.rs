//! M2-WP1: the arena state codec (netcore-sim `wire::arena`, docs/m2/CONTRACTS.md C14), the
//! decoder a lockstep client runs over a State's `state` field.
//!
//! Not differential (the C9 targets are): the input decodes only to `Ok` or the typed
//! `WireError`, a refusal leaves the reader where it was, a decode never reads past the
//! codec's declared maximum, and an accepted state is canonical and round-trips (C14 L2–L4).
//! An accepted state is then sliced (L7: its slices equal `encode`), and stepped once with a row
//! decoded from the bytes after it, neutral where they run out: `Ok` or a typed `SimError`, L6 on
//! a fault and at the ceiling, and charged ≤ declared. A panic, or a broken law, is the crash
//! libFuzzer records. The TS side
//! is vectored instead (`vectors/v1/arena_state.jsonl`, `arena_hash.jsonl`).

#![no_main]

use core::num::NonZeroU32;
use libfuzzer_sys::fuzz_target;

use netcore_sim::base::codec::{Reader, Writer};
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::wire::{Progress, SliceCursor, StateCodec};
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, Tick};

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    match ArenaStateCodec.decode(&mut r) {
        Ok(state) => {
            let used = r.position();
            if used > ArenaStateCodec.max_len() {
                panic!("read {used} bytes, past the declared maximum");
            }
            let mut buf = [0_u8; ARENA_STATE_MAX_LEN];
            let mut w = Writer::new(&mut buf);
            if ArenaStateCodec.encode(&state, &mut w).is_err() {
                panic!("an accepted state does not re-encode");
            }
            if w.written().ok() != data.get(..used) {
                panic!("an accepted state is not canonical");
            }
            let whole = w.written().unwrap_or_default().to_vec();
            // L7: m = the minimum plus the last byte, so every small slice size is reached.
            let Some(min) = ArenaStateCodec.min_slice_bytes() else {
                panic!("the arena slices");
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
                let Ok(p) = ArenaStateCodec.encode_from(&state, 1, &mut cursor, &mut w, m) else {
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
            let sim = netcore_sim::arena::Arena::new();
            let mut s = state.clone();
            // A row from the bytes after the state, neutral where they run out or are refused.
            let inputs: Vec<_> = (0..s.players().len())
                .map(|_| {
                    ArenaInputCodec
                        .decode(&mut r)
                        .unwrap_or_else(|_| sim.neutral_input())
                })
                .collect();
            // Ok, or a typed SimError (an Overflow from a hostile position or score): either
            // is fine; only a panic is not.
            let mut meter = Meter::new(u64::MAX);
            let outcome = sim.step(&mut s, &inputs, Tick::ZERO, &mut meter);
            // C14 L6: a fault leaves the state exactly as it was.
            if outcome.is_err() && s != state {
                panic!("a faulted step changed the state");
            }
            // C14 › The meter: charged ≤ declared on any state that decodes (zero players has
            // no PlayerCount, and charges the header only).
            if let Ok(players) = PlayerCount::new(u8::try_from(inputs.len()).unwrap_or(0))
                && meter.charged() > sim.max_step_wu(players)
            {
                panic!("charged past the declaration");
            }
            // L6 at the ceiling: a charge is at least 24, so nothing wraps.
            let mut under = state.clone();
            let mut low = Meter::new(meter.charged() - 1);
            if sim.step(&mut under, &inputs, Tick::ZERO, &mut low) != Err(SimError::OverCeiling)
                || under != state
            {
                panic!("L6 broken at the ceiling");
            }
        }
        Err(_) => {
            if r.position() != 0 {
                panic!("a refused state moved the reader");
            }
        }
    }
});
