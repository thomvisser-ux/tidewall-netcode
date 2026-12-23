//! The C10 transcript's fixed content (CONTRACTS.md C10 › Sequence), byte for byte the TS
//! driver's (`ts/src/conformance/interop/transcript.ts`), so either side's server echoes
//! and either side's client checks the same messages.

/// The test harness protocolId (PROTOCOL §Versioning).
pub const PROTOCOL_ID: u32 = 0x4d50_0001;
/// The session's declared client → server maximum, 1 MiB (C10). Server → client is
/// PROTOCOL's 1 MiB anyway.
pub const MAX_CLIENT_TO_SERVER: u32 = 1 << 20;
/// Step 2: reliable messages of 1 B, 5,000 B, 64 KiB and 1 MiB, back to back, in order.
pub const RELIABLE_SIZES: [usize; 4] = [1, 5000, 64 * 1024, 1 << 20];
/// Step 3: 1,000 unreliable messages of 100 bytes.
pub const UNRELIABLE_COUNT: u32 = 1000;
/// Step 3's message length.
pub const UNRELIABLE_BYTES: usize = 100;
/// Step 3: at most one submission per 10 ms; a `Backpressure` is retried 10 ms later.
pub const UNRELIABLE_INTERVAL_US: u64 = 10_000;
/// C10 › Deadline: 3 × 44 s + the 3 s blackout, counted from the client's `Connected`.
pub const DEADLINE_US: u64 = 135_000_000;
/// The reliable-queue bound both endpoints configure, explicitly rather than by default:
/// C10's 2 MiB floor, above the transcript's total (1,119,113 bytes plus 1 per message, the
/// most either side can have queued), so no reliable submission back-pressures. C-E16
/// reserves it at construction, so it is not set higher than C10 asks.
pub const RELIABLE_QUEUE_BYTES: u32 = 2 << 20;

const _: () = assert!(RELIABLE_QUEUE_BYTES >= 2 << 20);

/// Reliable message `index` of step 2: a position-dependent pattern, so an echo that
/// reorders, drops or duplicates a chunk fails the byte-for-byte check. `None` past the four.
#[must_use]
pub fn reliable_message(index: usize) -> Option<Vec<u8>> {
    let size = *RELIABLE_SIZES.get(index)?;
    let index = u64::try_from(index).ok()?;
    Some(
        (0..size)
            .map(|j| {
                let j = j as u64;
                // (j·131 + ⌊j/256⌋·7 + index·29 + 1) mod 256, the TS pattern; j < 2²⁰.
                let v = j
                    .wrapping_mul(131)
                    .wrapping_add((j >> 8).wrapping_mul(7))
                    .wrapping_add(index.wrapping_mul(29))
                    .wrapping_add(1);
                v.to_le_bytes()[0]
            })
            .collect(),
    )
}

/// Unreliable message `i` of step 3: u32le i, then 96 bytes each equal to i mod 256.
#[must_use]
pub fn unreliable_message(i: u32) -> [u8; UNRELIABLE_BYTES] {
    let mut out = [i.to_le_bytes()[0]; UNRELIABLE_BYTES];
    for (dst, src) in out.iter_mut().zip(i.to_le_bytes()) {
        *dst = src;
    }
    out
}

/// Why a received unreliable message is not one of step 3's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreliableDefect {
    /// Not 100 bytes.
    Length,
    /// An index of 1,000 or more.
    Index,
    /// A filler byte other than the index mod 256.
    Filler,
}

/// The index of a received step-3 message, or why it is not intact.
///
/// # Errors
/// The [`UnreliableDefect`].
pub fn read_unreliable(payload: &[u8]) -> Result<u32, UnreliableDefect> {
    let (head, filler) = payload
        .split_first_chunk::<4>()
        .filter(|_| payload.len() == UNRELIABLE_BYTES)
        .ok_or(UnreliableDefect::Length)?;
    let index = u32::from_le_bytes(*head);
    if index >= UNRELIABLE_COUNT {
        return Err(UnreliableDefect::Index);
    }
    let fill = index.to_le_bytes()[0];
    if filler.iter().any(|b| *b != fill) {
        return Err(UnreliableDefect::Filler);
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_match_the_ts_pattern() {
        // ts: reliableMessage(1)[0..4] and reliableMessage(3)[300] by the TS formula.
        let m1 = reliable_message(1).expect("exists");
        assert_eq!(m1.len(), 5000);
        assert_eq!(&m1[..4], &[30, 161, 36, 167]);
        let m3 = reliable_message(3).expect("exists");
        assert_eq!(m3.len(), 1 << 20);
        assert_eq!(m3[300], ((300 * 131 + 7 + 3 * 29 + 1) & 0xff) as u8);
        assert_eq!(reliable_message(4), None);
    }

    #[test]
    fn unreliable_messages_round_trip_and_defects_are_typed() {
        for i in [0, 1, 255, 256, 999] {
            assert_eq!(read_unreliable(&unreliable_message(i)), Ok(i));
        }
        let mut m = unreliable_message(7);
        m[50] = 8;
        assert_eq!(read_unreliable(&m), Err(UnreliableDefect::Filler));
        assert_eq!(read_unreliable(&m[..99]), Err(UnreliableDefect::Length));
        assert_eq!(
            read_unreliable(&unreliable_message(1000)),
            Err(UnreliableDefect::Index)
        );
    }
}
