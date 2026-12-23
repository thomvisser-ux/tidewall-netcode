//! M2-WP13's fuzz target for the blob plaintext decoder (docs/m2/CONTRACTS.md C3v2). Only the
//! typed error escapes, what is accepted re-encodes, and every outcome leaves the scratch wiped.
//! Not differential: C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::{
    BlobFields, BlobScratch, decode_blob_plaintext, encode_blob_plaintext,
};

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    let mut scratch = BlobScratch::new();
    if let Ok(o) = decode_blob_plaintext(data, &mut scratch) {
        accepted = true;
        let mut out = vec![0u8; data.len()];
        let n = encode_blob_plaintext(
            &BlobFields {
                cid: o.cid(),
                c2s_secret: o.c2s_secret(),
                s2c_secret: o.s2c_secret(),
                key_id: o.key_id(),
                nonce: o.nonce(),
                issued_at: o.issued_at(),
                source: o.source(),
                allocation: o.allocation(),
                player: o.player(),
                expires_at: o.expires_at(),
                user_data: o.user_data(),
            },
            &mut out,
        )
        .expect("an accepted blob plaintext re-encodes");
        assert_eq!(&out[..n], data);
    }
    assert!(scratch.is_wiped(), "every outcome leaves the scratch wiped");
    v2_common::report(accepted);
});
