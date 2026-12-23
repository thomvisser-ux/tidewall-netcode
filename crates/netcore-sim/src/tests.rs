//! The crate's error-code tables (docs/m2/CONTRACTS.md C14; `netcore_base::code`): every
//! code pinned, inside its module's range, and distinct.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failed expectation is the test failing"
)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use netcore_base::ErrorCode;
use netcore_base::codec::CodecError as C;
use netcore_base::fixed::SimFault;

use crate::{SimError, WireError};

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

#[test]
fn error_codes_are_distinct_and_in_range() {
    let faults = [
        SimFault::DivideByZero,
        SimFault::NegativeSqrt,
        SimFault::InvertedClamp,
    ];
    let mut own = check(
        "WireError",
        0x3000..=0x30FF,
        pinned!(WireError {
            Codec(CODEC) => 0x3000,
            StateTooLarge => 0x3001,
            Inconsistent => 0x3002,
        }),
    );
    own.extend(check(
        "SimError",
        0x3100..=0x31FF,
        pinned!(SimError {
            Fault(faults) => 0x3100,
            InputCount => 0x3101,
            PlayerCount => 0x3102,
            Slot => 0x3103,
            TickOutOfRange => 0x3104,
            Param => 0x3105,
            UnknownPlayer => 0x3106,
            FieldCount => 0x3107,
            DuplicateEntityType => 0x3108,
            Overflow => 0x3109,
            DuplicatePlayer => 0x310A,
            HandleOutOfRange => 0x310B,
            MalformedEntity => 0x310C,
            OverCeiling => 0x310D,
        }),
    ));
    for (i, (ka, a)) in own.iter().enumerate() {
        for (kb, b) in &own[i + 1..] {
            assert_ne!(a, b, "{ka} and {kb} share {a:#06x}");
        }
    }
    assert_eq!(own.len(), 17);
}

#[test]
fn tick_player_count_and_slot_refuse_out_of_domain_values() {
    use crate::{PlayerCount, Slot, Tick};
    assert_eq!(Tick::new(u32::MAX), Err(SimError::TickOutOfRange));
    assert_eq!(Tick::MAX.next(), Err(SimError::TickOutOfRange));
    assert_eq!(Tick::new(0xFFFF_FFFE).map(Tick::get), Ok(0xFFFF_FFFE));
    assert_eq!(Tick::ZERO.next().map(Tick::get), Ok(1));
    assert_eq!(PlayerCount::new(0), Err(SimError::PlayerCount));
    assert_eq!(PlayerCount::new(33), Err(SimError::PlayerCount));
    assert_eq!(PlayerCount::new(32).map(PlayerCount::get), Ok(32));
    assert_eq!(PlayerCount::new(1).map(PlayerCount::get), Ok(1));
    assert_eq!(Slot::new(32), Err(SimError::Slot));
    assert_eq!(Slot::new(31).map(Slot::get), Ok(31));
}

#[test]
fn field_counts_and_schemas_refuse_out_of_domain_values() {
    use crate::{FieldCount, Schema};
    assert_eq!(FieldCount::new(0), Err(SimError::FieldCount));
    assert_eq!(FieldCount::new(32), Err(SimError::FieldCount));
    assert_eq!(FieldCount::new(31).map(FieldCount::get), Ok(31));
    let four = FieldCount::new(4).unwrap_or_else(|e| panic!("{e}"));
    let two = FieldCount::new(2).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        Schema::new([(1, four), (1, two)]),
        Err(SimError::DuplicateEntityType)
    );
    let s = Schema::new([(1, four), (2, two)]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.field_count(1), Some(four));
    assert_eq!(s.field_count(3), None);
}

#[test]
fn faults_are_fault_and_overflow_only() {
    // Review J: Overflow is a sim fault too, so the sim-fault response (M2-WP10) must not
    // read it as a refused call.
    let faults = [
        SimError::Fault(SimFault::DivideByZero),
        SimError::Fault(SimFault::NegativeSqrt),
        SimError::Fault(SimFault::InvertedClamp),
        SimError::Overflow,
    ];
    for e in faults {
        assert!(e.is_fault(), "{e:?}");
    }
    for e in [
        SimError::InputCount,
        SimError::PlayerCount,
        SimError::Slot,
        SimError::TickOutOfRange,
        SimError::Param,
        SimError::UnknownPlayer,
        SimError::FieldCount,
        SimError::DuplicateEntityType,
        SimError::DuplicatePlayer,
        SimError::HandleOutOfRange,
        SimError::MalformedEntity,
        SimError::OverCeiling,
    ] {
        assert!(!e.is_fault(), "{e:?}");
    }
}

/// C14 › The meter: a charge at the limit passes, one past it is refused and counts nothing,
/// and a sum past `u64` is the same refusal, never a saturation or a wrap.
#[test]
fn the_meter_refuses_past_its_limit_and_past_u64() {
    let mut m = crate::Meter::new(10);
    assert_eq!(m.limit(), 10);
    assert_eq!(m.charge(4), Ok(()));
    assert_eq!(m.charge(6), Ok(()));
    assert_eq!(m.charged(), 10);
    assert_eq!(m.charge(1), Err(SimError::OverCeiling));
    assert_eq!(m.charged(), 10, "a refused charge counts nothing");
    assert_eq!(m.charge(0), Ok(()));

    let mut m = crate::Meter::new(u64::MAX);
    assert_eq!(m.charge(u64::MAX), Ok(()));
    assert_eq!(m.charge(1), Err(SimError::OverCeiling));
    assert_eq!(m.charged(), u64::MAX);

    let mut m = crate::Meter::new(u64::MAX);
    assert_eq!(m.charge(2), Ok(()));
    assert_eq!(m.charge(u64::MAX), Err(SimError::OverCeiling));
    assert_eq!(m.charged(), 2);
}

/// `OverCeiling` is not a fault: it routes to the cost attribution, not the fault response.
#[test]
fn over_ceiling_is_not_a_fault_and_has_its_code() {
    assert!(!SimError::OverCeiling.is_fault());
    assert_eq!(SimError::OverCeiling.code(), 0x310D);
}
