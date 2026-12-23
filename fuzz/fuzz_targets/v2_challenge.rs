//! M2-WP13's fuzz target for the Challenge decoder and open (docs/m2/CONTRACTS.md C3v2). Only the
//! typed error escapes, and a refused open changes nothing. Its tag cannot be recomputed without
//! the key, so only what authenticates under the fixed key (the seeds) re-seals; "accepted" means
//! that. Not differential: C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{Challenge, ChallengeFields, open_challenge_in_place};

fuzz_target!(|data: &[u8]| {
    let key = Key::from_bytes([1; 32]);
    let mut accepted = false;
    if let Ok(c) = Challenge::decode(data) {
        let mut d = data.to_vec();
        match open_challenge_in_place(&mut d, &key, data.len()) {
            Ok(()) => {
                accepted = true;
                let mut out = vec![0u8; data.len()];
                let n = ChallengeFields {
                    protocol_id: c.protocol_id(),
                    cid: c.cid(),
                    client_random: c.client_random(),
                    cookie: *c.cookie(),
                    server_random: c.server_random(),
                    server_share: c.server_share(),
                    blob: c.blob(),
                }
                .seal(&key, data.len(), &mut out)
                .expect("an authenticated challenge re-seals");
                assert_eq!(&out[..n], data);
            }
            Err(netcore_proto::wire::v2::WireError::AuthenticationFailed) => {
                assert_eq!(&d[..], data, "a refused open changes nothing");
            }
            Err(_) => {}
        }
    }
    v2_common::report(accepted);
});
