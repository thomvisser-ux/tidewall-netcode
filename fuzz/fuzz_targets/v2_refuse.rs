//! M2-WP13's fuzz target for the Refuse decoder, open and plaintext grammar (docs/m2/CONTRACTS.md
//! C3v2). Only the typed error escapes, and a refused open changes nothing. The grammar also runs
//! on the raw input, since a mutated datagram never authenticates, and a known reason re-encodes.
//! "Accepted" means it authenticates under the fixed key (the seeds). Not differential: C9v2's
//! differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    DecodedRefuse, Refuse, decode_refuse_plaintext, encode_refuse_plaintext, open_refuse_in_place,
};

fn check_grammar(plaintext: &[u8]) {
    if let Ok(DecodedRefuse::Known(reason)) = decode_refuse_plaintext(plaintext) {
        let mut out = [0u8; 8];
        let n = encode_refuse_plaintext(&reason, &mut out).expect("a known reason re-encodes");
        assert_eq!(&out[..n], plaintext);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    if Refuse::decode(data).is_ok() {
        let mut d = data.to_vec();
        match open_refuse_in_place(&mut d, &Key::from_bytes([1; 32])) {
            Ok(range) => {
                accepted = true;
                check_grammar(&d[range]);
            }
            Err(_) => assert_eq!(&d[..], data, "a refused open changes nothing"),
        }
    }
    check_grammar(data);
    v2_common::report(accepted);
});
