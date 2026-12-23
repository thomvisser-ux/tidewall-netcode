//! The `simId` build tool (SPEC §4.12; docs/m2/CONTRACTS.md C14 › The kit): prints each reference
//! lockstep sim's digest, one `name hex` line each, for a build to hand to `with_sim_id`.
//!
//!   cargo run -p netcore-dst --example simid --locked
//!   cargo run -p netcore-dst --example simid --locked -- --write    refreshes the pin

#![allow(
    clippy::print_stdout,
    reason = "a command-line tool: its output is the product"
)]

#[path = "../tools/simid.rs"]
mod simid;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut text = String::new();
    for name in ["arena", "tictactoe"] {
        match simid::manifest(&root, "netcore-sim", name, &cargo) {
            Ok(m) => {
                text.push_str(&format!("{name} {}\n", simid::to_hex(&simid::digest(&m))));
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
    }
    print!("{text}");
    if std::env::args().any(|a| a == "--write") {
        let pin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/simid.pin");
        if let Err(e) = std::fs::write(&pin, &text) {
            eprintln!("{}: {e}", pin.display());
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
