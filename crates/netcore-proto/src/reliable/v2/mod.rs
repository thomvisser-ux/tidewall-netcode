//! The reliability layer of wire v2 (PROTOCOL v2 P.5–P.7, P.9; docs/m2/CONTRACTS.md C6v2). Owned
//! by M2-WP14. Security-class.
//!
//! The split is C6's: [`CoreV2`] is normative and takes no time, a [`SchedulerV2`] owns the clocks,
//! and [`EndpointV2`] joins them. [`Breaker`] wraps a scheduler in that seam. v1's core and
//! scheduler stay as they are; this module reuses v1's send stores, which never look at a header.
//!
//! The sealed profile is the one M2 builds (C7v2); the transport-secured profile's decode rules are
//! in `wire::v2`, and [`ConfigV2`] has no way to ask for its send side until M5 lands the driver.

mod breaker;
mod core;
mod endpoint;
mod scheduler;

#[cfg(test)]
mod tests;

use ::core::fmt;

use netcore_base::ErrorCode;

pub use self::breaker::{
    Breaker, BreakerStats, EXIT_GOOD_INTERVALS, FLOOR_CLOSE_US, FLOOR_HOLD_US, FLOOR_PACKET_US,
    INTERVAL_US, MAX_TRIPS, TRIP_BAD, TRIP_WINDOW,
};
pub use self::core::{
    CoreStatsV2, CoreV2, EcnCodepoint, PathFrame, PlanV2, ReceivedV2, RxCtx, RxOutcomeV2,
    WrittenInfo,
};
pub use self::endpoint::{EndpointV2, StatsV2};
#[cfg(any(test, feature = "test-hooks"))]
pub use self::scheduler::NullSchedulerV2;
pub use self::scheduler::{FlushSchedulerV2, PollLimits, SchedulerV2};

use super::{Config, ConfigError, ConfigParams, MIN_SEND_HISTORY, ReserveError};
use crate::TimeError;
use crate::wire::v2::Role;

/// The guaranteed chunk on UDP (C6v2): the UDP body ceiling less kind, a 5-byte id and a 2-byte
/// length. Every fragment is this size but a message's final one.
pub const GUARANTEED_CHUNK_V2: usize = 1159;
/// The UDP overhead of a sealed Data packet (P.2): plaintext + 27.
pub const SEALED_OVERHEAD_V2: u64 = 27;
/// The unreliable queue of the per-model `Config` (C6v2): 2 × 1,165 B.
pub const PER_MODEL_UNRELIABLE_QUEUE: u32 = 2 * 1165;
/// The client → server maximum of the per-model `Config` (C6v2).
pub const PER_MODEL_C2S_MAX: u32 = 1159;

/// A receive-window guarantee G (P.9): the only two values the protocol has, so a depth too small
/// to deliver a message, or one of no meaning, cannot be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guarantee {
    /// `G_c2s`, 16 fragments.
    ClientToServer,
    /// `G_s2c`, 1,024 fragments.
    ServerToClient,
}

impl Guarantee {
    /// G.
    #[must_use]
    pub const fn fragments(self) -> u64 {
        match self {
            Self::ClientToServer => 16,
            Self::ServerToClient => 1024,
        }
    }

    /// G as a slot count. Both values fit every usize.
    #[must_use]
    pub const fn slots(self) -> usize {
        match self {
            Self::ClientToServer => 16,
            Self::ServerToClient => 1024,
        }
    }

    /// The guarantee this role receives under.
    #[must_use]
    pub const fn receiving(role: Role) -> Self {
        match role {
            Role::Server => Self::ClientToServer,
            Role::Client => Self::ServerToClient,
        }
    }

    /// The guarantee this role sends under (S5: the peer's, for the direction).
    #[must_use]
    pub const fn sending(role: Role) -> Self {
        match role {
            Role::Server => Self::ServerToClient,
            Role::Client => Self::ClientToServer,
        }
    }
}

/// One v2 endpoint's configuration: C6's bounds and the role, which fixes S5's window and G.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigV2 {
    base: Config,
    role: Role,
}

impl ConfigV2 {
    /// A configuration from C6's bounds, for `role`.
    ///
    /// # Errors
    /// [`ConfigError`] as [`Config::new`].
    pub const fn new(params: ConfigParams, role: Role) -> Result<Self, ConfigError> {
        match Config::new(params) {
            Ok(base) => Ok(Self { base, role }),
            Err(e) => Err(e),
        }
    }

    /// The per-model `Config` (C6v2; resilience.md §2.3): the server → client maximum is the
    /// model's largest reliable message, the reliable queue that maximum + 1, the unreliable queue
    /// 2 × 1,165 B, the client → server maximum 1,159 B, the send history 256.
    ///
    /// # Errors
    /// [`ConfigError::MaximumTooLarge`] over 2²⁰, and [`ConfigError`] as [`Config::new`].
    pub const fn per_model(role: Role, max_server_to_client: u32) -> Result<Self, ConfigError> {
        if max_server_to_client > super::MAX_MESSAGE {
            return Err(ConfigError::MaximumTooLarge);
        }
        let (max_send, max_receive) = match role {
            Role::Server => (max_server_to_client, PER_MODEL_C2S_MAX),
            Role::Client => (PER_MODEL_C2S_MAX, max_server_to_client),
        };
        // The sum is at most 2²⁰ + 1, checked above.
        let Some(reliable_queue_bytes) = max_send.checked_add(1) else {
            return Err(ConfigError::QueueTooLarge);
        };
        Self::new(
            ConfigParams {
                max_send,
                max_receive,
                send_history: MIN_SEND_HISTORY,
                reliable_queue_bytes,
                unreliable_queue_bytes: PER_MODEL_UNRELIABLE_QUEUE,
            },
            role,
        )
    }

    /// C6's bounds.
    #[must_use]
    pub const fn base(&self) -> &Config {
        &self.base
    }

    /// Which end of the connection this is.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// S5's window for this end's sends.
    #[must_use]
    pub const fn send_window(&self) -> u64 {
        Guarantee::sending(self.role).fragments()
    }

    /// G for this end's receives.
    #[must_use]
    pub const fn receive_guarantee(&self) -> Guarantee {
        Guarantee::receiving(self.role)
    }
}

/// A refused write. Nothing was written and no state changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteErrorV2 {
    /// The next counter breaks S2 (`exhausted`, 1).
    SendLimit,
    /// The next counter would reach 2⁵³ (`exhausted`, 0).
    CounterLimit,
    /// A scheduler defect; the connection layer closes `internal`.
    InvalidPlan,
    /// The caller's buffer cannot hold the plaintext.
    BufferTooSmall,
}

/// A refused poll. An `Err` changes no scheduler state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollErrorV2 {
    /// C2's backward `now`.
    Backward,
    /// `Time` arithmetic overflowed.
    TimeOverflow,
    /// As [`WriteErrorV2::SendLimit`].
    SendLimit,
    /// As [`WriteErrorV2::CounterLimit`].
    CounterLimit,
    /// As [`WriteErrorV2::InvalidPlan`].
    InvalidPlan,
    /// As [`WriteErrorV2::BufferTooSmall`].
    BufferTooSmall,
    /// The breaker closed the connection (P.11, 7).
    Congestion,
}

impl From<WriteErrorV2> for PollErrorV2 {
    fn from(e: WriteErrorV2) -> Self {
        match e {
            WriteErrorV2::SendLimit => Self::SendLimit,
            WriteErrorV2::CounterLimit => Self::CounterLimit,
            WriteErrorV2::InvalidPlan => Self::InvalidPlan,
            WriteErrorV2::BufferTooSmall => Self::BufferTooSmall,
        }
    }
}

impl From<TimeError> for PollErrorV2 {
    fn from(e: TimeError) -> Self {
        match e {
            TimeError::Backward => Self::Backward,
            TimeError::Overflow => Self::TimeOverflow,
        }
    }
}

/// A refused endpoint construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewEndpointErrorV2 {
    /// The allocator refused a reservation.
    Reserve(ReserveError),
    /// The start time leaves no room for the first timers.
    Time(TimeError),
}

impl ErrorCode for WriteErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::SendLimit => 0x15A0,
            Self::CounterLimit => 0x15A1,
            Self::InvalidPlan => 0x15A2,
            Self::BufferTooSmall => 0x15A3,
        }
    }
}

impl ErrorCode for PollErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x15A8,
            Self::TimeOverflow => 0x15A9,
            Self::SendLimit => 0x15AA,
            Self::CounterLimit => 0x15AB,
            Self::InvalidPlan => 0x15AC,
            Self::BufferTooSmall => 0x15AD,
            Self::Congestion => 0x15AE,
        }
    }
}

impl ErrorCode for NewEndpointErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::Reserve(_) => 0x15B0,
            Self::Time(_) => 0x15B1,
        }
    }
}

impl fmt::Display for WriteErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SendLimit => "the next counter is 2^15 above the newest acknowledged",
            Self::CounterLimit => "the next counter would be 2^53",
            Self::InvalidPlan => "the plan names something the core cannot write",
            Self::BufferTooSmall => "the buffer cannot hold the plaintext",
        })
    }
}

impl fmt::Display for PollErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Backward => "now is before an earlier now",
            Self::TimeOverflow => "time arithmetic overflowed",
            Self::SendLimit => "the next counter is 2^15 above the newest acknowledged",
            Self::CounterLimit => "the next counter would be 2^53",
            Self::InvalidPlan => "the plan names something the core cannot write",
            Self::BufferTooSmall => "the buffer cannot hold the plaintext",
            Self::Congestion => "the circuit breaker closed the connection",
        })
    }
}

impl fmt::Display for NewEndpointErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reserve(_) => "the allocator refused the reservation",
            Self::Time(_) => "the start time leaves no room for the first timers",
        })
    }
}

impl ::core::error::Error for WriteErrorV2 {}
impl ::core::error::Error for PollErrorV2 {}
impl ::core::error::Error for NewEndpointErrorV2 {}
