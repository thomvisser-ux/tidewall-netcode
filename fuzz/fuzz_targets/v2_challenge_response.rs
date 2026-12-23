//! M2-WP13's fuzz target for the ChallengeResponse decoder and open (docs/m2/CONTRACTS.md C3v2).
//! Only the typed error escapes, and the caps hold. Its tag cannot be recomputed without the key,
//! so only what authenticates under the fixed key (the seeds) re-seals; "accepted" means that.
//! Not differential: C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{ChallengeResponse, MAX_BLOB, seal_challenge_response};

fuzz_target!(|data: &[u8]| {
    let key = Key::from_bytes([1; 32]);
    let mut accepted = false;
    if let Ok(r) = ChallengeResponse::decode(data) {
        assert!(r.counter().get() < netcore_proto::COUNTER_LIMIT);
        assert!(!r.blob().is_empty() && r.blob().len() <= MAX_BLOB);
        if r.open(&key).is_ok() {
            accepted = true;
            let mut out = vec![0u8; data.len()];
            let n = seal_challenge_response(
                r.protocol_id(),
                r.cid(),
                r.blob(),
                r.counter(),
                &key,
                &mut out,
            )
            .expect("an authenticated response re-seals");
            assert_eq!(&out[..n], data);
        }
    }
    v2_common::report(accepted);
});
