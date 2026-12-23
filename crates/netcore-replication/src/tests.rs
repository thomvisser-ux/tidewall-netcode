//! The crate's error-code tables (docs/m2/CONTRACTS.md C15; `netcore_base::code`): every
//! code pinned, inside its module's range, and distinct.

#![allow(
    clippy::indexing_slicing,
    reason = "test code: a failed expectation is the test failing"
)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use netcore_base::ErrorCode;
use netcore_base::codec::CodecError as C;
use netcore_base::runs::RunsError as R;
use netcore_proto::conn::SendError;
use netcore_sim::SimError;

use crate::{ClientError, ServerError, WireError};

/// One enum's pinned table, `Vec<(error, variant name, code)>`: a unit variant gives one row,
/// a tuple variant one row per payload its iterable yields. The same tokens also build a
/// `match` with no wildcard arm, so a variant added to the enum and not pinned here is a
/// build error (E0004), never a silently shorter table.
macro_rules! pinned {
    ($ty:ident { $($variant:ident $(($payloads:expr))? => $code:literal),+ $(,)? }) => {{
        let mut rows: Vec<($ty, &'static str, u16)> = Vec::new();
        $( pinned!(@push rows, $ty, $variant, $code $(, $payloads)?); )+
        for (e, _, _) in &rows {
            match e {
                $( $ty::$variant { .. } => {} )+
            }
        }
        rows
    }};
    (@push $rows:ident, $ty:ident, $variant:ident, $code:literal) => {
        $rows.push(($ty::$variant, stringify!($variant), $code));
    };
    (@push $rows:ident, $ty:ident, $variant:ident, $code:literal, $payloads:expr) => {
        for p in $payloads {
            $rows.push(($ty::$variant(p), stringify!($variant), $code));
        }
    };
}

/// Checks one enum's rows against its range; returns its distinct (variant, code) pairs.
fn check<E: ErrorCode + core::fmt::Debug>(
    ty: &'static str,
    range: core::ops::RangeInclusive<u16>,
    rows: Vec<(E, &'static str, u16)>,
) -> Vec<(String, u16)> {
    let mut own: Vec<(String, u16)> = Vec::new();
    for (e, variant, pin) in rows {
        let code = e.code();
        assert!(
            range.contains(&code),
            "{e:?} = {code:#06x} outside {range:#06x?}"
        );
        assert_eq!(code, pin, "{e:?} renumbered");
        let key = format!("{ty}::{variant}");
        if !own.iter().any(|(k, _)| *k == key) {
            own.push((key, pin));
        }
    }
    own
}

const CODEC: [C; 6] = [
    C::BufferTooSmall,
    C::Truncated,
    C::NonCanonicalVarint,
    C::OutOfRange,
    C::OverMaximum,
    C::TrailingBytes,
];

const RUNS: [R; 7] = [
    R::Codec(C::Truncated),
    R::TooManyItems,
    R::MaskBitAboveCount,
    R::EmptyRunWithMask,
    R::MissingFirstBit,
    R::FirstRowNotFull,
    R::PrevLengthMismatch,
];

const SEND: [SendError; 5] = [
    SendError::TooLarge,
    SendError::Backpressure,
    SendError::IdsExhausted,
    SendError::UnknownConnection,
    SendError::NotConnected,
];

const SIM: [SimError; 2] = [SimError::InputCount, SimError::TickOutOfRange];

fn wire_rows() -> Vec<(WireError, &'static str, u16)> {
    pinned!(WireError {
        Codec(CODEC) => 0x3800,
        Empty => 0x3801,
        UnexpectedType([0x00, 0x10, 0x21, 0x2F, 0xFF]) => 0x3802,
        Runs(RUNS) => 0x3803,
        SeqRange => 0x3808,
        ViewRun => 0x3809,
        NonCanonical => 0x380A,
        WorldCap => 0x380B,
        UnknownEntityType => 0x3804,
        FieldMask => 0x3805,
        AckBeyondTick => 0x3806,
        UnknownEntity => 0x3807,
    })
}

#[test]
fn error_codes_are_distinct_and_in_range() {
    let fatal: Vec<WireError> = wire_rows().into_iter().map(|(e, _, _)| e).collect();
    let mut own = check("WireError", 0x3800..=0x38FF, wire_rows());
    own.extend(check(
        "ServerError",
        0x3900..=0x39FF,
        pinned!(ServerError {
            Backward => 0x3900,
            TimeOverflow => 0x3901,
            Config => 0x3902,
            AlreadyJoined => 0x3903,
            UnknownPeer => 0x3904,
            Fatal(fatal.iter().copied()) => 0x3905,
            Sim(SIM) => 0x3906,
            Link(SEND) => 0x3907,
            HandlesExhausted => 0x3908,
            SchemaMismatch => 0x3909,
            Encode(CODEC) => 0x390A,
            ScoreOverflow => 0x390B,
            DuplicateEntity => 0x390C,
            HistoryOrder => 0x390D,
            SessionFull => 0x390E,
            SessionEnded => 0x390F,
            IdentityLive => 0x3910,
            ViewOutOfBounds => 0x3911,
            NoHistory => 0x3912,
            GameWorldTooLarge => 0x3913,
            GameStateUndeclared => 0x3914,
            GameStateDisagrees => 0x3915,
        }),
    ));
    own.extend(check(
        "ClientError",
        0x3A00..=0x3AFF,
        pinned!(ClientError {
            Backward => 0x3A00,
            TimeOverflow => 0x3A01,
            Config => 0x3A02,
            Fatal(fatal.iter().copied()) => 0x3A03,
            NotStarted => 0x3A04,
            WorldTooLarge => 0x3A05,
            Encode(CODEC) => 0x3A06,
            SeqExhausted => 0x3A07,
        }),
    ));
    for (i, (ka, a)) in own.iter().enumerate() {
        for (kb, b) in &own[i + 1..] {
            assert_ne!(a, b, "{ka} and {kb} share {a:#06x}");
        }
    }
    assert_eq!(own.len(), 42);
}
