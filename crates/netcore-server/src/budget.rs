//! The cost model C19's admission and meters read (docs/m2/CONTRACTS.md C19 › CPU admission, Cost
//! ceilings, Lockstep state admission; budgets.md §3–§4), in work units.
//!
//! The rules are budgets.md §3.1's, which `netcore-dst`'s `budgets` module derives and records
//! (`docs/m2/baselines/budgets-v1.txt`): a pass over a byte (encode, decode, FNV-1a) is 1 wu, a copy
//! is 1 wu per 16 B, an AEAD seal or open is 505 wu per datagram plus 5 wu per 4 B of real
//! plaintext. netcore-dst depends on this crate, not the reverse, so the rules are restated here and
//! a test there pins [`on_time_cost_wu`] and [`client_budget_wu`] to the record's five rows.
//!
//! Every input is bounded by [`SessionCostInput::lockstep`] and [`SessionCostInput::replication`],
//! so no sum or product below can pass `u64`: the cost is a total function of a valid input.

use core::fmt;
use core::num::{NonZeroU32, NonZeroU64};

use netcore_base::ErrorCode;

/// Bytes per work unit for a copy (budgets.md §3.1).
pub const COPY_BYTES_PER_WU: u64 = 16;
/// Work units per byte of a pass: encode, decode or FNV-1a (budgets.md §3.1).
pub const PASS_WU_PER_BYTE: u64 = 1;
/// An AEAD seal or open, per datagram (budgets.md §3.1).
pub const AEAD_WU_PER_DATAGRAM: u64 = 505;
/// An AEAD seal or open, per 4 bytes of real plaintext, rounded up per datagram.
pub const AEAD_WU_PER_4_BYTES: u64 = 5;
/// The v2 plaintext ceiling on UDP (wire-v2.md B.2): a padded path challenge seals this much.
pub const PLAINTEXT_CEILING: u64 = 1_173;
/// The reliability header at the front of every v2 plaintext (wire-v2.md B.5).
pub const RELIABILITY_HEADER: u64 = 6;
/// The feedback extensions at their widest (wire-v2.md §8.1).
pub const FEEDBACK_EXTENSIONS: u64 = 21;
/// An unreliable message's framing at a Confirm's or Snapshot's worst width.
pub const UNRELIABLE_FRAMING: u64 = 3;
/// A reliable chunk's framing at its widest.
pub const RELIABLE_FRAMING: u64 = 8;
/// C6v2's guaranteed chunk on UDP.
pub const GUARANTEED_CHUNK: u64 = 1_159;
/// The state-transfer budget (budgets.md §2), bytes per second per identity.
pub const TRANSFER_BYTES_PER_S: u64 = 262_144;
/// The inbound budget's refill per tick (C7v2).
pub const INBOUND_BYTES_PER_TICK: u64 = 256;
/// The least an authenticated datagram is charged against its bucket.
pub const DATAGRAM_CHARGE_FLOOR: u64 = 128;
/// What a sealed short-header datagram adds to its plaintext.
pub const SEALED_OVERHEAD: u64 = 27;
/// arena_replicated's avatar input, applied per client per snapshot tick (budgets.md §3.3).
pub const APPLY_INPUT_WU: u64 = 16;
/// States a lockstep session queues per tick at most (budgets.md §3.3).
pub const STATES_QUEUED_PER_TICK: u64 = 1;

/// The development PC's per-tick share for a sliced fold, informative and uncalibrated: 25% of the
/// 0.2 ms tick at 0.92 ns per wu (budgets.md §3.4). M2-WP11 B sets the §9.1 host's.
pub const DEVELOPMENT_FOLD_SHARE_WU: u64 = 54_347;

/// The most players, work units and bytes a cost input may declare: wider than any session the
/// models build, and small enough that no cost below can pass `u64`.
const MAX_PLAYERS: u32 = 1 << 16;
const MAX_WU: u64 = 1 << 40;
const MAX_BYTES: u64 = 1 << 30;
const MAX_TICK_RATE: u32 = 1_000;

/// One datagram sealed or opened, by the length of its real plaintext. `plaintext` ≤ 2³⁰.
const fn aead_wu(plaintext: u64) -> u64 {
    AEAD_WU_PER_DATAGRAM.wrapping_add(plaintext.wrapping_mul(AEAD_WU_PER_4_BYTES).div_ceil(4))
}

/// A copy's charge.
const fn copy_wu(bytes: u64) -> u64 {
    bytes.div_ceil(COPY_BYTES_PER_WU)
}

/// The datagram carrying an unreliable message at its worst.
const fn unreliable_plaintext(message: u64) -> u64 {
    RELIABILITY_HEADER
        .wrapping_add(FEEDBACK_EXTENSIONS)
        .wrapping_add(UNRELIABLE_FRAMING)
        .wrapping_add(message)
}

/// A padded path challenge sealed (S12).
const fn challenge_wu() -> u64 {
    aead_wu(PLAINTEXT_CEILING)
}

/// One client's inbound with only its refill spent: the floor's datagrams opened and parsed.
const fn inbound_no_burst_wu() -> u64 {
    let charged = INBOUND_BYTES_PER_TICK;
    let datagrams = charged / DATAGRAM_CHARGE_FLOOR;
    let others = datagrams.wrapping_sub(1);
    let floor_plaintext = DATAGRAM_CHARGE_FLOOR.wrapping_sub(SEALED_OVERHEAD);
    let last = charged
        .wrapping_sub(others.wrapping_mul(DATAGRAM_CHARGE_FLOOR))
        .wrapping_sub(SEALED_OVERHEAD);
    charged
        .wrapping_add(others.wrapping_mul(aead_wu(floor_plaintext)))
        .wrapping_add(aead_wu(last))
}

/// Sealing `transfer` bytes of one State in a tick: full guaranteed chunks, then the remainder.
const fn transfer_seal_wu(transfer: u64) -> u64 {
    if transfer == 0 {
        return 0;
    }
    let framing = RELIABILITY_HEADER.wrapping_add(RELIABLE_FRAMING);
    let full = transfer.div_ceil(GUARANTEED_CHUNK).wrapping_sub(1);
    let last = transfer.wrapping_sub(full.wrapping_mul(GUARANTEED_CHUNK));
    full.wrapping_mul(aead_wu(framing.wrapping_add(GUARANTEED_CHUNK)))
        .wrapping_add(aead_wu(framing.wrapping_add(last)))
}

/// What the cost model needs of a session (C19 › CPU admission), each value bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionCostInput {
    kind: Kind,
    players: u32,
    tick_rate_hz: u32,
    step_wu: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Lockstep {
        state_max_len: u64,
        state_msg_max: u64,
        confirm_msg_max: u64,
    },
    Replication {
        world_field_bytes: u64,
        snapshot_msg_max: u64,
    },
}

/// A cost input outside its bounds (codes `0x4480..=0x44FF`, `netcore_server::budget`; review
/// CC15, fix round 1, F: it had no code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostInputError {
    /// More than 2¹⁶ players.
    Players,
    /// A tick rate above 1,000 Hz.
    TickRate,
    /// A declared step above 2⁴⁰ wu.
    Work,
    /// A byte figure above 2³⁰.
    Bytes,
}

impl ErrorCode for CostInputError {
    fn code(&self) -> u16 {
        match self {
            Self::Players => 0x4480,
            Self::TickRate => 0x4481,
            Self::Work => 0x4482,
            Self::Bytes => 0x4483,
        }
    }
}

impl fmt::Display for CostInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Players => "more than 2^16 players",
            Self::TickRate => "a tick rate above 1,000 Hz",
            Self::Work => "a declared step above 2^40 wu",
            Self::Bytes => "a byte figure above 2^30",
        })
    }
}

impl std::error::Error for CostInputError {}

const fn bytes_ok(n: u64) -> bool {
    n <= MAX_BYTES
}

/// The bounds both models share.
const fn common(
    players: NonZeroU32,
    tick_rate_hz: NonZeroU32,
    step_wu: u64,
) -> Result<(), CostInputError> {
    if players.get() > MAX_PLAYERS {
        Err(CostInputError::Players)
    } else if tick_rate_hz.get() > MAX_TICK_RATE {
        Err(CostInputError::TickRate)
    } else if step_wu > MAX_WU {
        Err(CostInputError::Work)
    } else {
        Ok(())
    }
}

impl SessionCostInput {
    /// A lockstep session: its players, tick rate, declared worst step, declared state length, its
    /// largest State message and its largest Confirm message.
    ///
    /// # Errors
    /// [`CostInputError`] past 2¹⁶ players, 1,000 Hz, 2⁴⁰ wu or 2³⁰ bytes, by which.
    pub const fn lockstep(
        players: NonZeroU32,
        tick_rate_hz: NonZeroU32,
        step_wu: u64,
        state_max_len: u64,
        state_msg_max: u64,
        confirm_msg_max: u64,
    ) -> Result<Self, CostInputError> {
        if let Err(e) = common(players, tick_rate_hz, step_wu) {
            return Err(e);
        }
        if !bytes_ok(state_max_len) || !bytes_ok(state_msg_max) || !bytes_ok(confirm_msg_max) {
            return Err(CostInputError::Bytes);
        }
        Ok(Self {
            kind: Kind::Lockstep {
                state_max_len,
                state_msg_max,
                confirm_msg_max,
            },
            players: players.get(),
            tick_rate_hz: tick_rate_hz.get(),
            step_wu,
        })
    }

    /// A replication session: its players, tick rate, declared worst step, the world's field bytes
    /// and its largest Snapshot message.
    ///
    /// # Errors
    /// [`CostInputError`] past the same bounds.
    pub const fn replication(
        players: NonZeroU32,
        tick_rate_hz: NonZeroU32,
        step_wu: u64,
        world_field_bytes: u64,
        snapshot_msg_max: u64,
    ) -> Result<Self, CostInputError> {
        if let Err(e) = common(players, tick_rate_hz, step_wu) {
            return Err(e);
        }
        if !bytes_ok(world_field_bytes) || !bytes_ok(snapshot_msg_max) {
            return Err(CostInputError::Bytes);
        }
        Ok(Self {
            kind: Kind::Replication {
                world_field_bytes,
                snapshot_msg_max,
            },
            players: players.get(),
            tick_rate_hz: tick_rate_hz.get(),
            step_wu,
        })
    }

    /// The tick rate.
    #[must_use]
    pub const fn tick_rate_hz(&self) -> u32 {
        self.tick_rate_hz
    }

    /// One client's steady outbound per tick, without the challenge (budgets.md §3.3).
    const fn client_out(&self) -> u64 {
        match self.kind {
            Kind::Lockstep {
                state_msg_max,
                confirm_msg_max,
                ..
            } => {
                let per_tick = TRANSFER_BYTES_PER_S.div_ceil(self.tick_rate_hz as u64);
                let transfer = if per_tick < state_msg_max {
                    per_tick
                } else {
                    state_msg_max
                };
                confirm_msg_max
                    .wrapping_mul(PASS_WU_PER_BYTE)
                    .wrapping_add(aead_wu(unreliable_plaintext(confirm_msg_max)))
                    .wrapping_add(transfer_seal_wu(transfer))
            }
            Kind::Replication {
                world_field_bytes,
                snapshot_msg_max,
            } => APPLY_INPUT_WU
                .wrapping_add(world_field_bytes.wrapping_mul(2))
                .wrapping_add(snapshot_msg_max)
                .wrapping_add(aead_wu(unreliable_plaintext(snapshot_msg_max))),
        }
    }

    /// Lockstep: one client's extra in the tick its State is queued, two copies; 0 for replication.
    const fn state_queued(&self) -> u64 {
        match self.kind {
            Kind::Lockstep { state_msg_max, .. } => copy_wu(state_msg_max).wrapping_mul(2),
            Kind::Replication { .. } => 0,
        }
    }

    /// The session's own work in the tick: the step and the hash tick (lockstep) or the world record
    /// (replication).
    const fn session_wu(&self) -> u64 {
        match self.kind {
            Kind::Lockstep { state_max_len, .. } => self
                .step_wu
                .wrapping_add(state_max_len.wrapping_mul(PASS_WU_PER_BYTE.wrapping_mul(2))),
            Kind::Replication {
                world_field_bytes, ..
            } => self.step_wu.wrapping_add(copy_wu(world_field_bytes)),
        }
    }
}

/// The on-time tick's cost (budgets.md §3.3; C19 › CPU admission): one commit or snapshot tick, no
/// client past its refill, steady outbound, and (lockstep) one State queued.
#[must_use]
pub const fn on_time_cost_wu(input: &SessionCostInput) -> u64 {
    let per_client = inbound_no_burst_wu().wrapping_add(input.client_out());
    input
        .session_wu()
        .wrapping_add((input.players as u64).wrapping_mul(per_client))
        .wrapping_add(STATES_QUEUED_PER_TICK.wrapping_mul(input.state_queued()))
}

/// A session's CPU reservation (C19): the on-time cost × its tick rate, SPEC §4.7's literal tick
/// rate for replication too.
#[must_use]
pub const fn reservation_wu_per_s(input: &SessionCostInput) -> u64 {
    on_time_cost_wu(input).wrapping_mul(input.tick_rate_hz as u64)
}

/// The per-client closing budget per tick (budgets.md §3.2): steady outbound, its State's two
/// copies (lockstep), one padded path challenge. Inbound is its bucket's.
#[must_use]
pub const fn client_budget_wu(input: &SessionCostInput) -> u64 {
    input
        .client_out()
        .wrapping_add(input.state_queued())
        .wrapping_add(challenge_wu())
}

/// One datagram's seal, as the client meter charges it: its sealed length less the overhead is
/// its plaintext. Every datagram a connection sends is a sealed short-header one, longer than its
/// overhead, so the subtraction never reaches 0 for one the meter sees.
#[must_use]
pub const fn seal_wu(datagram_len: usize) -> u64 {
    aead_wu((datagram_len as u64).saturating_sub(SEALED_OVERHEAD))
}

/// A State's two copies (budgets.md §3.2), as the client meter charges a queued State.
#[must_use]
pub const fn state_copies_wu(message_len: usize) -> u64 {
    copy_wu(message_len as u64).wrapping_mul(2)
}

/// The slice the shard passes a sliced fold's `encode_from` (C19 › Lockstep state admission): the
/// per-tick share less the slice's own hash and copy charges, in bytes. A slice of m bytes costs m
/// to encode, m to hash and ⌈m ÷ 16⌉ to copy into the State cache; this is the largest m whose
/// total is within the share. `None` for a share no byte fits, or one past a State's length field.
#[must_use]
pub const fn slice_bytes(share_wu: NonZeroU64) -> Option<NonZeroU32> {
    let share = share_wu.get();
    // 2m + ⌈m ÷ 16⌉ ≤ share ⇔ m ≤ 16 × share ÷ 33 (rounding the ceiling up keeps it within).
    let Some(scaled) = share.checked_mul(COPY_BYTES_PER_WU) else {
        return None;
    };
    // 2 × 16 + 1 = 33.
    let mut m = scaled / 33;
    while m > 0 && m.wrapping_mul(2).wrapping_add(copy_wu(m)) > share {
        m = m.wrapping_sub(1);
    }
    if m > u32::MAX as u64 {
        return None;
    }
    NonZeroU32::new(m as u32)
}
