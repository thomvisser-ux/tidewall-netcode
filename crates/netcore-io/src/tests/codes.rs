//! The crate's code table, pinned (docs/m2/CONTRACTS.md › Error codes): every code in its
//! module's range and distinct, and a variant added without a pin fails to compile, since each
//! match below has no wildcard.

use netcore_base::ErrorCode;

use crate::pacer::PacerError;
use crate::send::{DestError, OsCode};
use crate::socket::StartError;

fn start_pin(e: &StartError) -> u16 {
    match e {
        StartError::WildcardBind => 0x4000,
        StartError::MayFragment => 0x4001,
        StartError::Platform(_) => 0x4002,
        StartError::Bind(_) => 0x4003,
        StartError::Socket(_) => 0x4004,
        StartError::Buffer(_) => 0x4005,
    }
}

fn dest_pin(e: &DestError) -> u16 {
    match e {
        DestError::WouldBlock => 0x4100,
        DestError::MessageTooLarge => 0x4101,
        DestError::InvalidDestination => 0x4102,
        DestError::Unreachable => 0x4103,
        DestError::Other(_) => 0x4104,
        DestError::Unclassified => 0x4105,
        DestError::UnknownSource => 0x4106,
        DestError::GsoDisabled => 0x4107,
    }
}

fn pacer_pin(e: &PacerError) -> u16 {
    match e {
        PacerError::Config => 0x4200,
        PacerError::Full => 0x4201,
        PacerError::TooLarge => 0x4202,
        PacerError::Empty => 0x4203,
        PacerError::Backward => 0x4204,
        PacerError::Overflow => 0x4205,
        PacerError::StaleTicket => 0x4206,
        PacerError::Source => 0x4207,
        PacerError::Family => 0x4208,
    }
}

#[test]
fn error_codes_are_pinned_distinct_and_in_range() {
    let mut codes = Vec::new();
    for e in [
        StartError::WildcardBind,
        StartError::MayFragment,
        StartError::Platform(None),
        StartError::Bind(Some(OsCode(1))),
        StartError::Socket(None),
        StartError::Buffer(None),
    ] {
        assert_eq!(e.code(), start_pin(&e));
        assert!((0x4000..=0x40FF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        DestError::WouldBlock,
        DestError::MessageTooLarge,
        DestError::InvalidDestination,
        DestError::Unreachable,
        DestError::Other(OsCode(0)),
        DestError::Unclassified,
        DestError::UnknownSource,
        DestError::GsoDisabled,
    ] {
        assert_eq!(e.code(), dest_pin(&e));
        assert!((0x4100..=0x41FF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        PacerError::Config,
        PacerError::Full,
        PacerError::TooLarge,
        PacerError::Empty,
        PacerError::Backward,
        PacerError::Overflow,
        PacerError::StaleTicket,
        PacerError::Source,
        PacerError::Family,
    ] {
        assert_eq!(e.code(), pacer_pin(&e));
        assert!((0x4200..=0x42FF).contains(&e.code()));
        codes.push(e.code());
    }
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n);
    assert_eq!(n, 23);
}
