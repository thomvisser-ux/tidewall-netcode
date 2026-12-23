//! M2-WP13's fuzz target for the client token decoder (docs/m2/CONTRACTS.md C3v2). Only the typed
//! error escapes, and what is accepted re-encodes. Not differential: C9v2's differential targets
//! are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::token::v2::ClientTokenV2;

const PID: u32 = 0x4d50_0002;

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    if let Ok(t) = ClientTokenV2::decode(data, PID) {
        accepted = true;
        let mut out = vec![0u8; data.len()];
        let n = t
            .encode(&mut out)
            .expect("an accepted client token re-encodes");
        assert_eq!(&out[..n], data);
    }
    v2_common::report(accepted);
});
