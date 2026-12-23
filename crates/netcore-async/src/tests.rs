//! The crate's code table, pinned (docs/m2/CONTRACTS.md › Error codes): every code in its
//! range and distinct, and a variant added without a pin fails to compile, since each match
//! below has no wildcard.

use alloc::vec::Vec;

use netcore_base::ErrorCode;
use netcore_base::codec::CodecError;

use crate::chain::ChainError;
use crate::session::SessionError;
use crate::wire::{GameRefusal, WireError};

fn wire_pin(e: &WireError) -> u16 {
    match e {
        WireError::Codec(_) => 0x3C00,
        WireError::Empty => 0x3C01,
        WireError::TooLong => 0x3C02,
        WireError::UnsupportedFormat(_) => 0x3C03,
        WireError::UnexpectedKind(_) => 0x3C04,
        WireError::EmptyRuleId => 0x3C05,
        WireError::SeatCountOutOfRange => 0x3C06,
        WireError::VersionZero => 0x3C07,
        WireError::SeatOutOfRange => 0x3C08,
        WireError::UnknownOrigin(_) => 0x3C09,
    }
}

fn chain_pin(e: &ChainError) -> u16 {
    match e {
        ChainError::SessionMismatch => 0x3D00,
        ChainError::RuleMismatch => 0x3D01,
        ChainError::ParamsRejected => 0x3D02,
        ChainError::GenesisStateMismatch => 0x3D03,
        ChainError::Gap => 0x3D04,
        ChainError::HashMismatch => 0x3D05,
        ChainError::SeatNotInSession => 0x3D06,
        ChainError::CommandUndecodable => 0x3D07,
        ChainError::CommandRejected => 0x3D08,
        ChainError::StateMismatch => 0x3D09,
        ChainError::Wire(_) => 0x3D0A,
        ChainError::Unusable => 0x3D0B,
        ChainError::SnapshotSessionMismatch => 0x3D0C,
        ChainError::SnapshotBehindHead => 0x3D0D,
        ChainError::SnapshotHeadMismatch => 0x3D0E,
        ChainError::SnapshotStateUndecodable => 0x3D0F,
        ChainError::SnapshotStateMismatch => 0x3D10,
    }
}

fn session_pin(e: &SessionError) -> u16 {
    match e {
        SessionError::ChainExhausted => 0x3E00,
        SessionError::CommandTooLarge => 0x3E01,
        SessionError::Conflict { .. } => 0x3E02,
        SessionError::Invalid(_) => 0x3E03,
        SessionError::CommandUndecodable => 0x3E04,
        SessionError::SeatNotInSession => 0x3E05,
        SessionError::RequestIdInvalid => 0x3E06,
        SessionError::RequestIdReused => 0x3E07,
        SessionError::TimeBackward => 0x3E08,
        SessionError::TimeOverflow => 0x3E09,
        SessionError::VersionAhead { .. } => 0x3E0A,
        SessionError::EntriesPruned => 0x3E0B,
        SessionError::LimitInvalid => 0x3E0C,
        SessionError::SnapshotTooLarge => 0x3E0D,
        SessionError::ParamsRejected => 0x3E0E,
        SessionError::GenesisInvalid(_) => 0x3E0F,
        SessionError::ResumeRefused(_) => 0x3E10,
    }
}

#[test]
fn error_codes_are_pinned_distinct_and_in_range() {
    let mut codes = Vec::new();
    for e in [
        WireError::Codec(CodecError::Truncated),
        WireError::Empty,
        WireError::TooLong,
        WireError::UnsupportedFormat(0),
        WireError::UnexpectedKind(0),
        WireError::EmptyRuleId,
        WireError::SeatCountOutOfRange,
        WireError::VersionZero,
        WireError::SeatOutOfRange,
        WireError::UnknownOrigin(2),
    ] {
        assert_eq!(e.code(), wire_pin(&e));
        assert!((0x3C00..=0x3CFF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        ChainError::SessionMismatch,
        ChainError::RuleMismatch,
        ChainError::ParamsRejected,
        ChainError::GenesisStateMismatch,
        ChainError::Gap,
        ChainError::HashMismatch,
        ChainError::SeatNotInSession,
        ChainError::CommandUndecodable,
        ChainError::CommandRejected,
        ChainError::StateMismatch,
        ChainError::Wire(WireError::Empty),
        ChainError::Unusable,
        ChainError::SnapshotSessionMismatch,
        ChainError::SnapshotBehindHead,
        ChainError::SnapshotHeadMismatch,
        ChainError::SnapshotStateUndecodable,
        ChainError::SnapshotStateMismatch,
    ] {
        assert_eq!(e.code(), chain_pin(&e));
        assert!((0x3D00..=0x3DFF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        SessionError::ChainExhausted,
        SessionError::CommandTooLarge,
        SessionError::Conflict { head: 0 },
        SessionError::Invalid(GameRefusal(0)),
        SessionError::CommandUndecodable,
        SessionError::SeatNotInSession,
        SessionError::RequestIdInvalid,
        SessionError::RequestIdReused,
        SessionError::TimeBackward,
        SessionError::TimeOverflow,
        SessionError::VersionAhead { head: 0 },
        SessionError::EntriesPruned,
        SessionError::LimitInvalid,
        SessionError::SnapshotTooLarge,
        SessionError::ParamsRejected,
        SessionError::GenesisInvalid(WireError::Empty),
        SessionError::ResumeRefused(ChainError::Gap),
    ] {
        assert_eq!(e.code(), session_pin(&e));
        assert!((0x3E00..=0x3EFF).contains(&e.code()));
        codes.push(e.code());
    }
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n);
    assert_eq!(n, 44);
}
