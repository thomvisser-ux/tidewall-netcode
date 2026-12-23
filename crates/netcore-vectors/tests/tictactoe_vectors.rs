//! Tictactoe's per-tick hashes against the TS reference (docs/m2/CONTRACTS.md C14; M2-WP17
//! Done (6)). `tests/tictactoe/generate.mjs` runs `ts/examples/tictactoe.ts`; this replays each
//! command log through the Rust [`TicTacToe`], one command per tick, in its player's slot.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use std::path::PathBuf;
use std::process::Command;

use netcore_sim::base::codec::{Reader, Writer};
use netcore_sim::base::hash::fnv1a32;
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::tictactoe::{TicTacToe, TicTacToeInput};
use netcore_sim::{Meter, PlayerCount, Simulation, StateCodec, Tick};
use serde_json::Value;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/tictactoe")
}

fn records() -> Vec<Value> {
    let text = std::fs::read_to_string(dir().join("tictactoe_hash.jsonl")).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn state_bytes(sim: &TicTacToe, s: &<TicTacToe as Simulation>::State) -> Vec<u8> {
    let mut buf = vec![0_u8; sim.state_codec().max_len()];
    let mut w = Writer::new(&mut buf);
    sim.state_codec().encode(s, &mut w).unwrap();
    let n = w.len();
    buf.truncate(n);
    buf
}

#[test]
fn every_tick_hashes_as_ts_does() {
    let all = records();
    assert!(all.len() >= 42, "read {} records", all.len());
    let sim = TicTacToe::new();
    let players = PlayerCount::new(2).unwrap();
    let mut ticks = 0_u32;
    for rec in &all {
        let name = rec["name"].as_str().unwrap();
        let moves = rec["moves"].as_array().unwrap();
        let hashes = rec["hashes"].as_array().unwrap();
        assert_eq!(moves.len(), hashes.len(), "{name}");
        let mut s = sim.create(0, players).unwrap();
        for (i, (mv, want)) in moves.iter().zip(hashes).enumerate() {
            let player = mv[0].as_u64().unwrap() as usize;
            let cell = u8::try_from(mv[1].as_u64().unwrap()).unwrap();
            // The cell through the codec, so a TS Move's byte is what the sim reads.
            let bytes = [cell];
            let input = sim
                .input_codec()
                .decode(&mut Reader::new(&bytes))
                .unwrap_or_else(|e| panic!("{name}: cell {cell}: {e}"));
            let mut row = [TicTacToeInput::default(); 2];
            row[player] = input;
            let t = Tick::new(u32::try_from(i).unwrap()).unwrap();
            sim.step(&mut s, &row, t, &mut Meter::new(sim.max_step_wu(players)))
                .unwrap();
            assert_eq!(
                u64::from(fnv1a32(&state_bytes(&sim, &s))),
                want.as_u64().unwrap(),
                "{name}, tick {i}"
            );
            ticks += 1;
        }
        let hex: String = state_bytes(&sim, &s)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, rec["state"].as_str().unwrap(), "{name}");
    }
    assert!(ticks >= 300, "compared {ticks} ticks");
}

/// The vectors are TS's today, not when they were last written: the generator reruns the
/// reference and refuses a stale file. Without node, this fails rather than passes unread.
#[test]
fn the_vectors_are_current_against_the_ts_reference() {
    let out = Command::new("node")
        .arg(dir().join("generate.mjs"))
        .arg("--check")
        .output()
        .expect("node, which the TS gate needs anyway");
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK records="));
}
