//! C9v2 target 0x25 `replication_snapshot_v2` (docs/m2/CONTRACTS.md C9v2; PROTOCOL v2 P.8, P.13). Owned by M2-WP21.
//!
//! Each input runs on the Rust side and on the TS oracle's v2 harness (`NETCORE_ORACLE`),
//! and any divergence, harness failure or panic is a crash: see `netcore_difftest::fuzz`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_difftest::Target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = netcore_difftest::fuzz::check(Target::ReplicationSnapshotV2, data) {
        // libFuzzer records a panic as a crash, with its input: the report channel.
        panic!("{e}");
    }
});
