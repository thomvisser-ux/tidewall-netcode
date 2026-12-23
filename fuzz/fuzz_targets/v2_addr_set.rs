//! M2-WP13's fuzz target for the `addr` and `addrSet` decoders (docs/m2/CONTRACTS.md C3v2). Only
//! the typed error escapes, and what is accepted re-encodes. Not differential: C9v2's
//! differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::{Addr, AddrSet};

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    if let Ok(set) = AddrSet::decode(data) {
        accepted = true;
        let (bytes, len) = set.encoded().expect("a set encodes");
        assert_eq!(&bytes[..len], data);
    }
    if let Ok(addr) = Addr::decode(data) {
        accepted = true;
        let (bytes, len) = addr.encoded().expect("an address encodes");
        assert_eq!(&bytes[..len], data);
    }
    v2_common::report(accepted);
});
