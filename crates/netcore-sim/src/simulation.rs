//! The lockstep [`Simulation`] trait and the shared model types: [`Tick`], [`PlayerCount`]
//! and [`Slot`] (docs/m2/CONTRACTS.md C14; SPEC §4.2). Owned by M2-WP0 (the port
//! baseline; the design review may change it without errata).
//!
//! A simulation is a pure function of its state, its inputs and the tick (PROTOCOL
//! §Determinism specification). Its inputs are written and read by a
//! [`netcore_base::runs::ItemCodec`], so the lockstep runs and rows (PROTOCOL §Lockstep)
//! carry them directly, and its state by a [`crate::StateCodec`]. Both codecs obey the C14
//! codec laws.
//!
//! `step` charges a work-unit [`Meter`] (C14 › The meter), and a sim declares its worst-case
//! step as a function of its parameters ([`Simulation::max_step_wu`]).

use core::fmt;
use core::num::NonZeroU8;

use netcore_base::ErrorCode;
use netcore_base::fixed::SimFault;
use netcore_base::runs::ItemCodec;

use crate::meter::Meter;
use crate::wire::StateCodec;

/// The most players a lockstep session or a row holds (PROTOCOL §Lockstep: playerCount is
/// 1..=32; a row is one change mask of 32 bits).
pub const MAX_PLAYERS: u8 = 32;

/// A simulation tick, `0..=2³² − 2`: PROTOCOL's `tick+1` fields carry −1 ("nothing yet")
/// as 0, so the largest tick is one below `u32::MAX`. "Nothing yet" is `Option::<Tick>::None`,
/// never a sentinel value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tick(u32);

impl Tick {
    /// The first tick.
    pub const ZERO: Self = Self(0);
    /// The largest tick, `2³² − 2`.
    pub const MAX: Self = Self(0xFFFF_FFFE);

    /// The tick `t`.
    ///
    /// # Errors
    /// [`SimError::TickOutOfRange`] for `u32::MAX`, which `tick+1` cannot carry.
    pub const fn new(t: u32) -> Result<Self, SimError> {
        if t > Self::MAX.0 {
            Err(SimError::TickOutOfRange)
        } else {
            Ok(Self(t))
        }
    }

    /// The tick's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The tick after this one.
    ///
    /// # Errors
    /// [`SimError::TickOutOfRange`] after [`Tick::MAX`]: a session that long ends with a
    /// typed error, never a wrapped tick.
    pub const fn next(self) -> Result<Self, SimError> {
        match self.0.checked_add(1) {
            Some(t) => Self::new(t),
            None => Err(SimError::TickOutOfRange),
        }
    }
}

/// A lockstep session's player count, `1..=32` ([`MAX_PLAYERS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerCount(NonZeroU8);

impl PlayerCount {
    /// A count of `n` players.
    ///
    /// # Errors
    /// [`SimError::PlayerCount`] outside `1..=32`.
    pub const fn new(n: u8) -> Result<Self, SimError> {
        match NonZeroU8::new(n) {
            Some(nz) if n <= MAX_PLAYERS => Ok(Self(nz)),
            _ => Err(SimError::PlayerCount),
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

/// A lockstep player slot, `0..32`: a bit position in a row's change mask. Which identity a
/// slot belongs to is C13's slot-by-identity binding (a draft owned by M2-WP7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(u8);

impl Slot {
    /// Slot `n`.
    ///
    /// # Errors
    /// [`SimError::Slot`] for `n ≥ 32`.
    pub const fn new(n: u8) -> Result<Self, SimError> {
        if n < MAX_PLAYERS {
            Ok(Self(n))
        } else {
            Err(SimError::Slot)
        }
    }

    /// The slot's number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The digest that binds a session to its sim (SPEC §4.12; C14 › The kit): for lockstep, of a
/// canonical manifest a build tool computes outside this crate's digested tree, so the sim is
/// handed it as a value; for replication, of the entity schema and the input codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimId(pub [u8; 32]);

impl SimId {
    /// What a lockstep sim constructed without a manifest digest reports: a test or tool build,
    /// which never names a released sim. Admission refuses it (M2-WP19's); it is a distinct value,
    /// never a default for a digest that failed.
    pub const UNBOUND: Self = Self([0; 32]);

    /// Whether a build tool bound this id.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        *self != Self::UNBOUND
    }

    /// The digest's bytes, as a token and State carry them.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The fuel per declared work unit a sim's step costs under wasm (C14 › The kit; budgets.md H5).
/// A measure from outside the sim: the kit's wasm leg fails when a step leaves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuelBand {
    /// The least fuel per declared work unit.
    pub min_fuel_per_wu: u32,
    /// The most fuel per declared work unit.
    pub max_fuel_per_wu: u32,
}

/// A deterministic lockstep simulation (C14; SPEC §4.2's determinism profile).
///
/// Implementations follow PROTOCOL §Determinism specification: Q16.16 fixed point, the
/// xoshiro128\*\* RNG, explicit (checked or wrapping) integer arithmetic, no floats, no
/// clock types and no hash-ordered collections (the bans M2-WP1 makes mechanical).
pub trait Simulation {
    /// One player's input for one tick.
    type Input: Clone + Eq;
    /// The whole simulation state, RNG state included.
    type State: Clone + Eq;
    /// Writes and reads one input, under the C14 codec laws.
    type InputCodec: ItemCodec<Item = Self::Input>;
    /// Writes and reads the whole state, under the C14 codec laws.
    type StateCodec: StateCodec<State = Self::State>;

    /// The input codec.
    fn input_codec(&self) -> &Self::InputCodec;

    /// The state codec.
    fn state_codec(&self) -> &Self::StateCodec;

    /// The input committed for an empty slot (PROTOCOL §Lockstep commit rule, step 4).
    fn neutral_input(&self) -> Self::Input;

    /// Folds a late input into the next uncommitted tick's (PROTOCOL §Lockstep commit rule,
    /// step 2). The default keeps the newer input, as the TS reference does.
    fn merge_inputs(&self, older: &Self::Input, newer: &Self::Input) -> Self::Input {
        let _ = older;
        newer.clone()
    }

    /// The initial state for `players` players from `seed`.
    ///
    /// # Errors
    /// A sim fault ([`SimError::Fault`] or [`SimError::Overflow`]; see
    /// [`SimError::is_fault`]), or [`SimError::Param`] for a parameter outside the sim's
    /// declared domain.
    fn create(&self, seed: u32, players: PlayerCount) -> Result<Self::State, SimError>;

    /// Steps `state` by one tick with one input per player, in slot order.
    ///
    /// # Errors
    /// [`SimError::InputCount`] when `inputs.len()` is not the state's player count; a sim
    /// fault (SPEC §4.2), [`SimError::Fault`] or [`SimError::Overflow`]: every error for which
    /// [`SimError::is_fault`] holds; and [`SimError::OverCeiling`] when the charge passes the
    /// meter's limit. On any of them `state` is exactly as before the call (C14 L6).
    fn step(
        &self,
        state: &mut Self::State,
        inputs: &[Self::Input],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError>;

    /// The most work units one `step` of a `players`-player state charges (C14 › The meter).
    /// Admission reserves from it (SPEC §4.7), and it is the session ceiling.
    fn max_step_wu(&self, players: PlayerCount) -> u64;

    /// The most bytes a state holds in memory. A sim whose in-memory state can exceed its
    /// encoding declares the larger size; the default is [`StateCodec::max_len`].
    fn max_state_mem_bytes(&self) -> u64 {
        // usize is at most 64 bits on every target this crate builds for.
        self.state_codec().max_len() as u64
    }

    /// The digest this sim's sessions bind (SPEC §4.12).
    fn sim_id(&self) -> SimId;

    /// The band of fuel per declared work unit this sim's step stays in under wasm, or `None`
    /// for a sim that declares none: every reference sim declares one, and the kit's wasm leg
    /// refuses a `None`.
    fn fuel_per_wu_band(&self) -> Option<FuelBand> {
        None
    }
}

/// A refused simulation call (C14). Codes `0x3100..=0x31FF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimError {
    /// A sim fault: an operand outside an operation's domain (PROTOCOL §Determinism).
    Fault(SimFault),
    /// `step` was given a number of inputs other than the state's player count.
    InputCount,
    /// A player count outside `1..=32`.
    PlayerCount,
    /// A slot at or above 32.
    Slot,
    /// A tick past `2³² − 2`.
    TickOutOfRange,
    /// A sim parameter outside the sim's declared domain.
    Param,
    /// An `Authoritative` call named a player the game does not hold.
    UnknownPlayer,
    /// An entity type's field count outside `1..=31`.
    FieldCount,
    /// A schema that names one entity type twice.
    DuplicateEntityType,
    /// A sim fault the TS reference raises and C1's [`SimFault`] has no variant for: an
    /// intermediate left the operand domain the reference checks (an int32 position before
    /// its clamp, a u32 score past `2³² − 1`). Like [`SimError::Fault`], it depends only on
    /// the state and the inputs, so it occurs identically on every peer.
    Overflow,
    /// An `Authoritative::on_join` for a player the game already holds, or whose entity id
    /// another of the game's entities holds.
    DuplicatePlayer,
    /// An `Authoritative::on_join` for a handle above the game's `max_handle()`.
    HandleOutOfRange,
    /// An entity handed to the game lacks the fields its type has (for the arena, x and y).
    MalformedEntity,
    /// A charge would pass the [`Meter`]'s limit (C14 › The meter). It is not a fault: the
    /// server routes it to the cost attribution, not to the sim-fault response.
    OverCeiling,
}

impl SimError {
    /// Whether this is a sim fault (SPEC §4.2): [`SimError::Fault`] or
    /// [`SimError::Overflow`], which depend only on the state and the inputs and so occur
    /// identically on every peer. Every other variant is a refused call. The sim-fault
    /// response (M2-WP10) keys on this, not on the `Fault` variant alone.
    #[must_use]
    pub const fn is_fault(&self) -> bool {
        matches!(self, Self::Fault(_) | Self::Overflow)
    }
}

impl From<SimFault> for SimError {
    fn from(e: SimFault) -> Self {
        Self::Fault(e)
    }
}

impl ErrorCode for SimError {
    fn code(&self) -> u16 {
        match self {
            Self::Fault(_) => 0x3100,
            Self::InputCount => 0x3101,
            Self::PlayerCount => 0x3102,
            Self::Slot => 0x3103,
            Self::TickOutOfRange => 0x3104,
            Self::Param => 0x3105,
            Self::UnknownPlayer => 0x3106,
            Self::FieldCount => 0x3107,
            Self::DuplicateEntityType => 0x3108,
            Self::Overflow => 0x3109,
            Self::DuplicatePlayer => 0x310A,
            Self::HandleOutOfRange => 0x310B,
            Self::MalformedEntity => 0x310C,
            Self::OverCeiling => 0x310D,
        }
    }
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fault(e) => write!(f, "simulation: {e}"),
            Self::InputCount => f.write_str("input count differs from the player count"),
            Self::PlayerCount => f.write_str("player count outside 1..=32"),
            Self::Slot => f.write_str("slot at or above 32"),
            Self::TickOutOfRange => f.write_str("tick past 2^32 - 2"),
            Self::Param => f.write_str("sim parameter outside its declared domain"),
            Self::UnknownPlayer => f.write_str("unknown player"),
            Self::FieldCount => f.write_str("field count outside 1..=31"),
            Self::DuplicateEntityType => f.write_str("schema names an entity type twice"),
            Self::Overflow => f.write_str("sim fault: an intermediate left its operand domain"),
            Self::DuplicatePlayer => f.write_str("player or entity id already held"),
            Self::HandleOutOfRange => f.write_str("player handle above the game's ceiling"),
            Self::MalformedEntity => f.write_str("entity lacks its type's fields"),
            Self::OverCeiling => f.write_str("charge past the meter's limit"),
        }
    }
}

impl core::error::Error for SimError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fault(e) => Some(e),
            _ => None,
        }
    }
}
