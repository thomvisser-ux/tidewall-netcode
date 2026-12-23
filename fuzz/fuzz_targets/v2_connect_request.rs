//! M2-WP13's fuzz target for the ConnectRequest decoder (docs/m2/CONTRACTS.md C3v2). It decodes
//! the raw input, so the size gate stays fuzzed, and the input padded or truncated to each `HS`,
//! so the rest is reached. Only the typed error escapes, and what is accepted re-encodes. Not
//! differential: C9v2's differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::{ConnectRequestFields, ConnectRequestV2, Profile};

const PID: u32 = 0x4d50_0002;

fn check(input: &[u8], profile: Profile) -> bool {
    let Ok(r) = ConnectRequestV2::decode(input, profile, PID) else {
        return false;
    };
    let mut out = vec![0u8; input.len()];
    let n = ConnectRequestFields {
        protocol_id: r.protocol_id(),
        key_id: r.key_id(),
        expires_at: r.expires_at(),
        nonce: r.nonce(),
        client_random: r.client_random(),
        client_share: r.client_share(),
        cookie: *r.cookie(),
        sealed_token: r.sealed_token(),
    }
    .encode(profile, &mut out)
    .expect("an accepted request re-encodes");
    assert_eq!(&out[..n], input);
    true
}

fuzz_target!(|data: &[u8]| {
    let mut accepted = false;
    for profile in [Profile::Sealed, Profile::TransportSecured] {
        accepted |= check(data, profile);
        accepted |= check(&v2_common::sized(data, profile.handshake_size()), profile);
    }
    v2_common::report(accepted);
});
