//! M2-WP14's fuzz target for the reliability plaintext (docs/m2/CONTRACTS.md C6v2, M2-E3). The first
//! byte chooses the context; the rest is the plaintext. Only the typed error escapes, and what an
//! accepted plaintext hands out stays inside it. Not differential: C9v2's differential targets are
//! M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::wire::v2::{BodyMessage, ParseCtx, Profile, Role, parse_reliable_v2};

fuzz_target!(|data: &[u8]| {
    let Some((&choice, plain)) = data.split_first() else {
        v2_common::report(false);
        return;
    };
    let ctx = ParseCtx {
        datagram_len: if choice & 1 == 0 { 1200 } else { 1199 },
        receiver: if choice & 2 == 0 {
            Role::Server
        } else {
            Role::Client
        },
        profile: if choice & 4 == 0 {
            Profile::Sealed
        } else {
            Profile::TransportSecured
        },
    };
    let mut carried = 0usize;
    let parsed = parse_reliable_v2(plain, ctx, &mut |m| {
        carried += match m {
            BodyMessage::Unreliable(b) => b.len(),
            BodyMessage::Fragment { chunk, .. } => chunk.len(),
            BodyMessage::Ping | BodyMessage::PathChallenge(_) | BodyMessage::PathResponse(_) => 0,
        };
    });
    if parsed.is_ok() {
        assert!(carried <= plain.len());
    }
    v2_common::report(parsed.is_ok());
});
