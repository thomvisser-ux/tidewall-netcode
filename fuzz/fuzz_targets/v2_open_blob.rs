//! M2-WP13's fuzz target for `open_blob`, which parses attacker bytes before the AEAD
//! (docs/m2/CONTRACTS.md C3v2). Only the typed error escapes, what opens under the fixed key (the
//! seeds) re-seals byte for byte, and every outcome leaves the scratch wiped. Not differential:
//! C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::keys::BlobKeys;
use netcore_proto::types::Time;
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{BlobFields, BlobScratch, open_blob, seal_blob};

const PID: u32 = 0x4d50_0002;
const TAG: u8 = 5;

fuzz_target!(|data: &[u8]| {
    let keys = BlobKeys::pinned(TAG, Key::from_bytes([1; 32]), Time::ZERO, 0);
    let mut accepted = false;
    let mut scratch = BlobScratch::new();
    if let Ok(o) = open_blob(&keys, PID, data, &mut scratch) {
        accepted = true;
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&data[1..9]);
        let mut out = vec![0u8; data.len()];
        let n = seal_blob(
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
            PID,
            &Key::from_bytes([1; 32]),
            TAG,
            u64::from_le_bytes(counter),
            &mut out,
        )
        .expect("an opened blob re-seals");
        assert_eq!(&out[..n], data);
    }
    assert!(scratch.is_wiped(), "every outcome leaves the scratch wiped");
    v2_common::report(accepted);
});
