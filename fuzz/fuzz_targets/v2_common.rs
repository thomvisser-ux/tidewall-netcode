//! What the v2_* targets share. Under `NETCORE_FUZZ_REQUIRE_ACCEPT`, a run whose input the target did
//! not accept panics: `tools/ci/fuzz-smoke.sh` replays each committed seed that way, so a seed that
//! stops being accepted fails the smoke rather than silently cutting the target's reach.

use std::sync::OnceLock;

static REQUIRE_ACCEPT: OnceLock<bool> = OnceLock::new();

/// Reports whether this input took the target's accepted path.
pub fn report(accepted: bool) {
    let require =
        *REQUIRE_ACCEPT.get_or_init(|| std::env::var_os("NETCORE_FUZZ_REQUIRE_ACCEPT").is_some());
    assert!(
        !require || accepted,
        "NETCORE_FUZZ_REQUIRE_ACCEPT: input not accepted"
    );
}

/// `data`, truncated or zero-padded to exactly `size`, so a target behind an exact-size gate gets
/// past it as well as fuzzing the gate on the raw input.
#[allow(dead_code, reason = "each target compiles this module; only the exact-size ones call it")]
pub fn sized(data: &[u8], size: usize) -> Vec<u8> {
    let mut sized = data.to_vec();
    sized.resize(size, 0);
    sized
}
