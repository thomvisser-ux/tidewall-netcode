//! The server's configuration (docs/m2/CONTRACTS.md C19). [`ConfigError`] is the stage 2
//! skeleton's, grown here; `Listener(StartError)` arrives with the `runtime` feature that brings
//! netcore-io.

use core::fmt;
use core::num::{NonZeroU32, NonZeroU64};

use netcore_base::ErrorCode;
use netcore_proto::conn::v2::{ConfigErrorV2, ServerConfigV2};

/// The development default of `shard_memory_bytes` (resilience.md §2.4): 512 MiB.
pub const DEVELOPMENT_SHARD_MEMORY_BYTES: u64 = 512 << 20;

/// One shard's configuration (C19).
#[derive(Clone, Debug)]
pub struct ShardConfig {
    /// The core's listener: its address set, `protocolId`, `maxTtl`, timeouts and local policy
    /// (C7v2). Its `policy.max_connections` is the shard's connection capacity (`server_full`).
    pub listener: ServerConfigV2,
    /// The shard's memory budget, required (resilience.md §2.4; development default
    /// [`DEVELOPMENT_SHARD_MEMORY_BYTES`]).
    pub shard_memory_bytes: NonZeroU64,
    /// The most sessions the shard hosts at once, for the startup check (WP13-S1).
    pub max_sessions: NonZeroU32,
    /// The per-tick share a sliced fold may spend, in work units (budgets.md §3.4), required: the
    /// slice the shard passes `encode_from` is derived from it ([`crate::budget::slice_bytes`]).
    /// Until M2-WP11 B calibrates it, tests pass
    /// [`crate::budget::DEVELOPMENT_FOLD_SHARE_WU`], marked uncalibrated.
    pub fold_share_wu: NonZeroU64,
    /// The core's CPU budget, work units per second (C19 › CPU admission): required, no default; 0
    /// refuses the start. Until M2-WP11 B calibrates it, tests pass
    /// [`UNCALIBRATED_CORE_BUDGET_WU_PER_S`], marked uncalibrated.
    pub core_budget_wu_per_s: u64,
    /// The sizing margin, percent of the budget left unreserved: at least 25 (C19), below 100.
    pub sizing_margin_pct: u8,
    /// An allocation no player has joined by this long after it is hosted is released (SPEC §4.7).
    pub join_deadline_us: NonZeroU64,
}

/// The development PC's informative conversion, 10⁹ ÷ 0.92 wu/s (C19): an explicit value for tests and
/// dry runs, never a measurement.
pub const UNCALIBRATED_CORE_BUDGET_WU_PER_S: u64 = 1_086_956_521;

/// The least sizing margin C19 allows, percent.
pub const MIN_SIZING_MARGIN_PCT: u8 = 25;

/// A configuration the server refuses to start with (C19; codes `0x4600..=0x46FF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The endpoint's map roots plus max sessions × the largest reservation exceed
    /// `shard_memory_bytes`.
    MemoryBudget,
    /// `core_budget_wu_per_s` absent or zero, or a sizing margin below 25%.
    CoreBudget,
    /// A value outside its domain.
    OutOfDomain,
    /// The endpoint refused its configuration (C7v2).
    Endpoint(ConfigErrorV2),
    /// A catalogue entry's sim is unbound (M2-E20), or its declared largest session cannot be
    /// sized.
    Catalogue,
    /// The core's sockets refused to start (C18).
    #[cfg(feature = "runtime")]
    Listener(netcore_io::StartError),
    /// The core's pacer refused its configuration (C18).
    #[cfg(feature = "runtime")]
    Pacer(netcore_io::PacerError),
    /// The shared agent's lock was poisoned when the core was built (review CE-5, FH-1): a panic
    /// in the agent's own code under the lock, as `RuntimeError::AgentPoisoned`.
    #[cfg(feature = "runtime")]
    AgentPoisoned,
}

impl ErrorCode for ConfigError {
    fn code(&self) -> u16 {
        match self {
            Self::MemoryBudget => 0x4600,
            Self::CoreBudget => 0x4601,
            Self::OutOfDomain => 0x4602,
            Self::Endpoint(_) => 0x4603,
            Self::Catalogue => 0x4604,
            #[cfg(feature = "runtime")]
            Self::Listener(_) => 0x4605,
            #[cfg(feature = "runtime")]
            Self::Pacer(_) => 0x4606,
            #[cfg(feature = "runtime")]
            Self::AgentPoisoned => 0x4607,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemoryBudget => {
                f.write_str("the memory budget cannot hold the configured sessions")
            }
            Self::CoreBudget => {
                f.write_str("the core budget is absent, zero, or its margin is below 25%")
            }
            Self::OutOfDomain => f.write_str("a configuration value is outside its domain"),
            Self::Endpoint(_) => f.write_str("the endpoint refused its configuration"),
            Self::Catalogue => f.write_str("a catalogue entry's largest session cannot be sized"),
            #[cfg(feature = "runtime")]
            Self::Listener(_) => f.write_str("the core's sockets refused to start"),
            #[cfg(feature = "runtime")]
            Self::Pacer(_) => f.write_str("the core's pacer refused its configuration"),
            #[cfg(feature = "runtime")]
            Self::AgentPoisoned => f.write_str("the allocation agent's lock was poisoned"),
        }
    }
}

impl std::error::Error for ConfigError {}
