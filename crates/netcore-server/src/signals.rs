//! The polled per-core signals (SPEC §5 production signals; docs/m2/CONTRACTS.md C19 › Signals).
//! Every count only grows; the gauges say so. The endpoint's own drops and refusals are
//! `Shard::endpoint_drops`, beside these.

/// Joins a session's model refused, by its reason (`crate::hosted::JoinRefusal`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinRefusals {
    /// Every slot held.
    pub session_full: u64,
    /// The peer already in the session.
    pub already_joined: u64,
    /// Lockstep's identity table refused it.
    pub identity: u64,
    /// Replication had no handle left.
    pub handles_exhausted: u64,
    /// The Welcome could not be sent.
    pub link: u64,
    /// Any other non-terminal model code.
    pub other: u64,
}

/// Why a session ended, by count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionEnds {
    /// The model's `SessionEnd`, `sim_fault`.
    pub sim_fault: u64,
    /// The model's `SessionEnd`, `session_cost`.
    pub session_cost: u64,
    /// A contained panic: `internal` (C19 › Panic containment).
    pub panicked: u64,
    /// A terminal model fault: `internal`.
    pub faulted: u64,
    /// Released by the allocation agent.
    pub released: u64,
    /// Released at its join deadline, no player having joined (SPEC §4.7).
    pub join_deadline: u64,
}

/// The breakers' counters, every connection's on the core (C6v2 › Counters): the closed ones' as
/// they last read, and the live ones' now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BreakerSignals {
    /// Trips.
    pub trips: u64,
    /// Floor time, µs.
    pub floor_time_us: u64,
    /// Floor exits.
    pub exits: u64,
    /// Unreliable messages dropped while the floor held.
    pub floor_drops: u64,
    /// `congestion` closes.
    pub congestion_closes: u64,
}

/// Commit lateness (SPEC §5; C19 › CPU admission: sessions bursting together run late, and this
/// shows it). Measured on the shard's clock against each started session's own deadline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LatenessSignals {
    /// Session updates run.
    pub updates: u64,
    /// Those run a whole tick or more after their deadline.
    pub late_ticks: u64,
    /// The latest an update ran after its deadline, µs.
    pub max_us: u64,
}

/// One core's signals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signals {
    /// A gauge: sessions hosted.
    pub sessions: u64,
    /// A gauge: bytes reserved, every session's reservation and token share.
    pub reserved_bytes: u64,
    /// A gauge: the memory budget left, after the endpoint's map roots.
    pub memory_headroom_bytes: u64,
    /// A gauge: the CPU reserved, every session's on-time cost × its tick rate, wu/s.
    pub cpu_reserved_wu_per_s: u64,
    /// A gauge: the CPU left to reserve, the budget less the margin less what is reserved, wu/s.
    pub cpu_headroom_wu_per_s: u64,
    /// Session ends, by reason.
    pub session_ends: SessionEnds,
    /// Allocations refused because the sim panicked while the session was sized or built
    /// (`AllocationError::SimPanicked`; fix round 1, F).
    pub allocations_panicked: u64,
    /// Ended sessions whose `Drop` (the sim's or the game's) panicked, contained (fix round 2, FH-3):
    /// the session had already ended and was counted by its reason.
    pub drop_panicked: u64,
    /// Connections closed `protocol_violation` (`model`) for a FATAL message.
    pub fatal_closes: u64,
    /// Joins a session's model refused, by reason: the connection closed.
    pub join_refused: JoinRefusals,
    /// A connection for an allocation the shard no longer hosts: closed.
    pub connected_unknown: u64,
    /// Deliveries for a connection whose session is gone: dropped.
    pub delivery_orphaned: u64,
    /// A session's call naming another session's connection: refused (R2).
    pub cross_session: u64,
    /// Clients closed `client_cost`: a tick over their budget (budgets.md §3.2).
    pub client_cost: u64,
    /// Ticks over the cost ceiling (SPEC §5): each `client_cost` close and each `session_cost` end.
    pub ticks_over_ceiling: u64,
    /// Replication baseline resets under the retained-versions limit (M2WP26-RESERVATION-LAG), every
    /// session's, ended ones' included.
    pub retained_resets: u64,
    /// Replication snapshot ticks that ended above the retained-versions limit with no client left to
    /// reset (M2-WP19 fix round 1): the reservation did not hold. Every session's, ended ones' included.
    pub retained_over: u64,
    /// Identity records evicted to keep a session's table at its cap (C19 › Identity records).
    pub identity_evicted: u64,
    /// Supersedes, every identity's (handshake.md T22); per identity in its record.
    pub supersedes: u64,
    /// `disconnect`s the endpoint refused because the connection had already gone.
    pub disconnect_gone: u64,
    /// Diagnostics the bounded queue had no room for.
    pub diagnostics_dropped: u64,
    /// The breakers' counters.
    pub breaker: BreakerSignals,
    /// Commit lateness.
    pub lateness: LatenessSignals,
    /// Admission's decisions, by reason.
    pub admission: crate::admission::Decisions,
}
