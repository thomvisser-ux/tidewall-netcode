//! M2-WP13's fuzz target for the Disconnect plaintext (docs/m2/CONTRACTS.md C3v2). The decoder is
//! total, and what reads as a reason re-encodes, from a role that may send it. Not differential:
//! C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::{DecodedClose, Role, decode_disconnect, encode_disconnect};

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    for role in [Role::Client, Role::Server] {
        if let DecodedClose::Reason(reason) = decode_disconnect(data, role) {
            accepted = true;
            assert!(reason.sent_by(role));
            let mut out = [0u8; 6];
            let n = encode_disconnect(&reason, &mut out).expect("a reason re-encodes");
            assert_eq!(&out[..n], data);
        }
    }
    v2_common::report(accepted);
});
