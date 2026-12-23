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
const SLICE: [netcore_sim::SliceError; 4] = [
    netcore_sim::SliceError::SliceTooSmall,
    netcore_sim::SliceError::CursorMismatch,
    netcore_sim::SliceError::Finished,
    netcore_sim::SliceError::Codec(C::OutOfRange),
];

fn wire_rows() -> Vec<(WireError, &'static str, u16)> {
    pinned!(WireError {
        Codec(CODEC) => 0x3400,
        Empty => 0x3401,
        UnexpectedType([0x00, 0x13, 0x1F, 0x20, 0xFF]) => 0x3402,
        Runs(RUNS) => 0x3403,
        State([
            netcore_sim::WireError::Codec(C::Truncated),
            netcore_sim::WireError::StateTooLarge,
            netcore_sim::WireError::Inconsistent,
        ]) => 0x3404,
        AckBeyondHead => 0x3405,
        NonCanonicalMask => 0x3406,
        TickBelowZero => 0x3407,
        EpochAboveNewest => 0x3408,
        StateTooFar => 0x3409,
        SessionChanged => 0x340A,
    })
}

#[test]
fn error_codes_are_distinct_and_in_range() {
    let fatal: Vec<WireError> = wire_rows().into_iter().map(|(e, _, _)| e).collect();
    let mut own = check("WireError", 0x3400..=0x34FF, wire_rows());
    own.extend(check(
        "ServerError",
        0x3500..=0x35FF,
        pinned!(ServerError {
            Backward => 0x3500,
            TimeOverflow => 0x3501,
            Config => 0x3502,
            SessionFull => 0x3503,
            AlreadyJoined => 0x3504,
            UnknownPeer => 0x3505,
            Fatal(fatal.iter().copied()) => 0x3506,
            Sim(SIM) => 0x3507,
            StateTooLarge => 0x3508,
            Link(SEND) => 0x3509,
            Encode(fatal.iter().copied()) => 0x350A,
            IdentityRefused => 0x350B,
            IdentityLive => 0x350C,
            IdentityCap => 0x350D,
            SessionEnded => 0x350E,
            RowOutOfHistory => 0x350F,
            StateNeedsSlicing => 0x3510,
            SliceTooSmall => 0x3511,
            SlicesExceedHashInterval => 0x3512,
            Slice(SLICE) => 0x3513,
        }),
    ));
    own.extend(check(
        "ClientError",
        0x3600..=0x36FF,
        pinned!(ClientError {
            Backward => 0x3600,
            TimeOverflow => 0x3601,
            Config => 0x3602,
            Fatal(fatal.iter().copied()) => 0x3603,
            Sim(SIM) => 0x3604,
            NotStarted => 0x3605,
            Encode(fatal.iter().copied()) => 0x3606,
            Slice(SLICE) => 0x3607,
            SlicesExceedHashInterval => 0x3608,
        }),
    ));
    for (i, (ka, a)) in own.iter().enumerate() {
        for (kb, b) in &own[i + 1..] {
            assert_ne!(a, b, "{ka} and {kb} share {a:#06x}");
        }
    }
    assert_eq!(own.len(), 40);
}
