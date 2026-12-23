//! C9 target 0x0D `reliable_receiver_trace` (CONTRACTS.md C9). Owned by WP10.
//!
//! Each input runs on the Rust side and on the TS oracle (`NETCORE_ORACLE`), and any
//! divergence, harness failure or panic is a crash: see `netcore_difftest::fuzz`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_difftest::Target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = netcore_difftest::fuzz::check(Target::ReliableReceiverTrace, data) {
        // libFuzzer records a panic as a crash, with its input: the report channel.
        panic!("{e}");
    }
});
