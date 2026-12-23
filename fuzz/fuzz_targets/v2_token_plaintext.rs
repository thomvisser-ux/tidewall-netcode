//! M2-WP13's fuzz target for the v2 token plaintext decoder (docs/m2/CONTRACTS.md C3v2). It
//! decodes the raw input, so the size gate stays fuzzed, and the input padded or truncated to 496
//! bytes, so the rest is reached. Only the typed error escapes, what is accepted re-encodes, and
//! every outcome leaves the scratch wiped. Not differential: C9v2's differential targets are
//! M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::token::v2::{
    TokenFieldsV2, TokenScratchV2, decode_token_plaintext_v2, encode_token_plaintext_v2,
};
use netcore_proto::wire::v2::TOKEN_PLAINTEXT;

fn check(input: &[u8]) -> bool {
    let mut scratch = TokenScratchV2::new();
    let accepted = match decode_token_plaintext_v2(input, &mut scratch) {
        Ok(t) => {
            assert!(t.user_data().len() <= 256);
            let mut again = TokenScratchV2::new();
            let encoded = encode_token_plaintext_v2(
                &TokenFieldsV2 {
                    suite: t.suite_byte(),
                    addr_set: t.addr_set(),
                    k_tok: t.k_tok(),
                    allocation: t.allocation(),
                    player: t.player(),
                    sim_id: t.sim_id(),
                    user_data: t.user_data(),
                },
                &mut again,
            )
            .expect("an accepted plaintext re-encodes");
            assert_eq!(encoded, input);
            true
        }
        Err(_) => false,
    };
    assert!(scratch.is_wiped(), "every outcome leaves the scratch wiped");
    accepted
}

fuzz_target!(|data: &[u8]| {
    let raw = check(data);
    let padded = check(&v2_common::sized(data, TOKEN_PLAINTEXT));
    v2_common::report(raw || padded);
});
