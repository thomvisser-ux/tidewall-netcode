//! M2-WP13's fuzz target for the CookieReply decoder (docs/m2/CONTRACTS.md C3v2). Only the typed
//! error escapes, and what is accepted re-encodes. Not differential: C9v2's differential targets
//! are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::CookieReply;

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    if let Ok(r) = CookieReply::decode(data) {
        accepted = true;
        let mut out = [0u8; 54];
        let n = r.encode(&mut out).expect("an accepted reply re-encodes");
        assert_eq!(&out[..n], data);
    }
    v2_common::report(accepted);
});
