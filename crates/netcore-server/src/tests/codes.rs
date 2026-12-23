//! The crate's code table, pinned (docs/m2/CONTRACTS.md › Error codes): every code in its
//! range and distinct, and a variant added without a pin fails to compile, since each match
//! below has no wildcard. Behind `runtime`: `ConfigError`'s `Listener` and `Pacer`, `RuntimeError`'s
//! five variants (`0x4705` retired) and `CommandError`'s three.

use netcore_base::ErrorCode;
use netcore_proto::conn::ConnError;
use netcore_proto::conn::v2::ConfigErrorV2;
use netcore_proto::token::v2::IssueErrorV2;

use crate::alloc_agent::AllocationError;
use crate::budget::CostInputError;
use crate::config::ConfigError;
use crate::shard::ShardError;

fn shard_pin(e: &ShardError) -> u16 {
    match e {
        ShardError::Backward => 0x4400,
        ShardError::TimeOverflow => 0x4401,
        ShardError::Endpoint(_) => 0x4402,
        ShardError::KeyDelivery => 0x4403,
    }
}

fn budget_pin(e: &CostInputError) -> u16 {
    match e {
        CostInputError::Players => 0x4480,
        CostInputError::TickRate => 0x4481,
        CostInputError::Work => 0x4482,
        CostInputError::Bytes => 0x4483,
    }
}

fn allocation_pin(e: &AllocationError) -> u16 {
    match e {
        AllocationError::OverBudget => 0x4500,
        AllocationError::OverCoreBudget => 0x4501,
        AllocationError::StateNeedsSlicing => 0x4502,
        AllocationError::SliceTooSmall => 0x4503,
        AllocationError::SlicesExceedHashInterval => 0x4504,
        AllocationError::UnknownSim => 0x4505,
        AllocationError::Config => 0x4506,
        AllocationError::UnboundSimId => 0x4507,
        AllocationError::UnknownAllocation => 0x4508,
        AllocationError::AllocationExists => 0x4509,
        AllocationError::IssueLimit => 0x450A,
        AllocationError::IdentitiesExhausted => 0x450B,
        AllocationError::Issue(_) => 0x450C,
        AllocationError::Entropy => 0x450D,
        AllocationError::WrongShard => 0x450E,
        AllocationError::SimPanicked => 0x450F,
        AllocationError::Backward => 0x4510,
    }
}

fn config_pin(e: &ConfigError) -> u16 {
    match e {
        ConfigError::MemoryBudget => 0x4600,
        ConfigError::CoreBudget => 0x4601,
        ConfigError::OutOfDomain => 0x4602,
        ConfigError::Endpoint(_) => 0x4603,
        ConfigError::Catalogue => 0x4604,
        #[cfg(feature = "runtime")]
        ConfigError::Listener(_) => 0x4605,
        #[cfg(feature = "runtime")]
        ConfigError::Pacer(_) => 0x4606,
        #[cfg(feature = "runtime")]
        ConfigError::AgentPoisoned => 0x4607,
    }
}

#[cfg(feature = "runtime")]
fn runtime_pin(e: &crate::runtime::RuntimeError) -> u16 {
    use crate::runtime::RuntimeError;
    match e {
        RuntimeError::Shard(_) => 0x4700,
        RuntimeError::Pacer(_) => 0x4701,
        RuntimeError::Clock => 0x4702,
        RuntimeError::Runtime => 0x4703,
        RuntimeError::AgentPoisoned => 0x4704,
        RuntimeError::Stopped => 0x4706,
    }
}

#[cfg(feature = "runtime")]
fn command_pin(e: &crate::runtime::CommandError) -> u16 {
    use crate::runtime::CommandError;
    match e {
        CommandError::Full => 0x4710,
        CommandError::CoreGone => 0x4711,
        CommandError::Agent(_) => 0x4712,
    }
}

#[test]
fn error_codes_are_pinned_distinct_and_in_range() {
    let mut codes = Vec::new();
    for e in [
        ShardError::Backward,
        ShardError::TimeOverflow,
        ShardError::Endpoint(ConnError::Backward),
        ShardError::KeyDelivery,
    ] {
        assert_eq!(e.code(), shard_pin(&e));
        assert!((0x4400..=0x447F).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        CostInputError::Players,
        CostInputError::TickRate,
        CostInputError::Work,
        CostInputError::Bytes,
    ] {
        assert_eq!(e.code(), budget_pin(&e));
        assert!((0x4480..=0x44FF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        AllocationError::OverBudget,
        AllocationError::OverCoreBudget,
        AllocationError::StateNeedsSlicing,
        AllocationError::SliceTooSmall,
        AllocationError::SlicesExceedHashInterval,
        AllocationError::UnknownSim,
        AllocationError::Config,
        AllocationError::UnboundSimId,
        AllocationError::UnknownAllocation,
        AllocationError::AllocationExists,
        AllocationError::IssueLimit,
        AllocationError::IdentitiesExhausted,
        AllocationError::Issue(IssueErrorV2::EpochLength),
        AllocationError::Entropy,
        AllocationError::WrongShard,
        AllocationError::SimPanicked,
        AllocationError::Backward,
    ] {
        assert_eq!(e.code(), allocation_pin(&e));
        assert!((0x4500..=0x45FF).contains(&e.code()));
        codes.push(e.code());
    }
    for e in [
        ConfigError::MemoryBudget,
        ConfigError::CoreBudget,
        ConfigError::OutOfDomain,
        ConfigError::Endpoint(ConfigErrorV2::NotWireV2),
        ConfigError::Catalogue,
    ] {
        assert_eq!(e.code(), config_pin(&e));
        assert!((0x4600..=0x46FF).contains(&e.code()));
        codes.push(e.code());
    }
    #[cfg(feature = "runtime")]
    {
        use crate::runtime::RuntimeError;
        for e in [
            ConfigError::Listener(netcore_io::StartError::Buffer(None)),
            ConfigError::Pacer(netcore_io::PacerError::Config),
            ConfigError::AgentPoisoned,
        ] {
            assert_eq!(e.code(), config_pin(&e));
            assert!((0x4600..=0x46FF).contains(&e.code()));
            codes.push(e.code());
        }
        for e in [
            RuntimeError::Shard(ShardError::Backward),
            RuntimeError::Pacer(netcore_io::PacerError::Backward),
            RuntimeError::Clock,
            RuntimeError::Runtime,
            RuntimeError::AgentPoisoned,
            RuntimeError::Stopped,
        ] {
            assert_eq!(e.code(), runtime_pin(&e));
            assert!((0x4700..=0x47FF).contains(&e.code()));
            codes.push(e.code());
        }
        // 0x4705, RuntimeError::Agent before fix round 1, is retired: never reused.
        assert!(!codes.contains(&0x4705));
        use crate::runtime::CommandError;
        for e in [
            CommandError::Full,
            CommandError::CoreGone,
            CommandError::Agent(AllocationError::Entropy),
        ] {
            assert_eq!(e.code(), command_pin(&e));
            assert!((0x4710..=0x471F).contains(&e.code()));
            codes.push(e.code());
        }
    }
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n);
    assert_eq!(n, if cfg!(feature = "runtime") { 42 } else { 30 });
}

/// Review CC15 (fix round 1, F): each cost-input bound refuses with its own coded variant.
#[test]
fn each_cost_input_bound_refuses_by_name() {
    use crate::budget::SessionCostInput;
    use core::num::NonZeroU32;
    let n = |v| NonZeroU32::new(v).unwrap();
    let ok = SessionCostInput::lockstep(n(2), n(60), 1, 1, 1, 1);
    assert!(ok.is_ok());
    for (players, rate, step, bytes, want) in [
        ((1 << 16) + 1, 60, 1, 1, CostInputError::Players),
        (2, 1_001, 1, 1, CostInputError::TickRate),
        (2, 60, (1 << 40) + 1, 1, CostInputError::Work),
        (2, 60, 1, (1 << 30) + 1, CostInputError::Bytes),
    ] {
        assert_eq!(
            SessionCostInput::lockstep(n(players), n(rate), step, bytes, 1, 1).err(),
            Some(want)
        );
        assert_eq!(
            SessionCostInput::replication(n(players), n(rate), step, bytes, 1).err(),
            Some(want)
        );
    }
}
