//! The replication [`Authoritative`] trait: a game only the server steps, whose entities
//! the replication server snapshots (docs/m2/CONTRACTS.md C14; the TS reference's
//! `AuthoritativeGame`). Owned by M2-WP0 (the port baseline).
//!
//! It lives here, not in netcore-replication, so `arena_replicated` can implement it
//! without this crate depending on the transport (see the manifest's note on the simId).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::num::NonZeroU8;

use crate::meter::Meter;
use crate::simulation::{FuelBand, SimError, SimId, Tick};
use netcore_base::runs::ItemCodec;

/// The most fields an entity type has (PROTOCOL §Replication: a field mask is `varU`, and
/// `fieldMask × 2 + isNew` must fit a `u32`, so at most 31 bits).
pub const MAX_FIELDS: u8 = 31;

/// An entity type's field count, `1..=31` ([`MAX_FIELDS`]), as the TS reference's
/// `validateSchema` requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldCount(NonZeroU8);

impl FieldCount {
    /// A count of `n` fields.
    ///
    /// # Errors
    /// [`SimError::FieldCount`] outside `1..=31`.
    pub const fn new(n: u8) -> Result<Self, SimError> {
        match NonZeroU8::new(n) {
            Some(nz) if n <= MAX_FIELDS => Ok(Self(nz)),
            _ => Err(SimError::FieldCount),
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

/// A replication schema: each entity type's field count. The server and every client of a
/// session hold the same one; a decoder refuses a type it does not have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schema {
    types: BTreeMap<u32, FieldCount>,
}

impl Schema {
    /// The schema of `types`, each an (entity type, field count) pair.
    ///
    /// # Errors
    /// [`SimError::DuplicateEntityType`] when a type appears twice.
    pub fn new(types: impl IntoIterator<Item = (u32, FieldCount)>) -> Result<Self, SimError> {
        let mut map = BTreeMap::new();
        for (kind, count) in types {
            if map.insert(kind, count).is_some() {
                return Err(SimError::DuplicateEntityType);
            }
        }
        Ok(Self { types: map })
    }

    /// Type `kind`'s field count, or `None` for a type the schema does not have.
    #[must_use]
    pub fn field_count(&self, kind: u32) -> Option<FieldCount> {
        self.types.get(&kind).copied()
    }
}

/// A player in a replication session: assigned by the replication server at join, never
/// reused within the session. It is not a clientId (unique only among live connections,
/// C7) and not a `ConnId` (a transport handle). Which identity it belongs to is C13's
/// slot-by-identity binding, a draft owned by M2-WP7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerHandle(u32);

impl PlayerHandle {
    /// The handle numbered `n`.
    #[must_use]
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    /// The handle's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// An entity's id, as a Snapshot carries it (`varU id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId(u32);

impl EntityId {
    /// The id `n`.
    #[must_use]
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    /// The id's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A borrowed view of one entity: its type and its fields, which wrap at int32
/// (PROTOCOL §Replication).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityRef<'a> {
    /// The entity type, a key of the game's schema.
    pub kind: u32,
    /// Exactly the schema's field count for `kind`; the replication server refuses an
    /// entity that has another (C15 `SchemaMismatch`).
    pub fields: &'a [i32],
}

/// What the server knew when it applied an input (lag compensation reads `view_tick_256`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputContext {
    /// The tick the input is applied at.
    pub tick: Tick,
    /// The input's view in 1/256-tick units, as the server clamps it: v1's per-message
    /// `floor(viewTick × 256)`, or PROTOCOL v2 P.8's per-input view with a viewless input given
    /// its floor. A `u64`: (2³² − 2) × 256 does not fit a `u32` (C14; wire-v2.md R5).
    pub view_tick_256: u64,
    /// The input is a repeat of the previous one: no fresh input arrived.
    pub repeated: bool,
}

/// A game's two fuel bands: its calls differ in shape, so they differ in fuel per wu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameFuelBand {
    /// [`Authoritative::step`]'s band.
    pub step: FuelBand,
    /// [`Authoritative::apply_input`]'s band.
    pub apply_input: FuelBand,
}

/// What a replication `simId` digests (SPEC §4.12): a domain label, the schema's canonical
/// encoding and the input codec's declared id, each length-delimited so no two inputs share bytes.
///
/// # Errors
/// [`SimError::Param`] for an id or a schema too long for its `u32` length.
pub fn replication_sim_id_preimage(
    schema: &Schema,
    input_codec_id: &str,
) -> Result<Vec<u8>, SimError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"netcore-replication-simid-v1");
    let count = u32::try_from(schema.types.len()).map_err(|_| SimError::Param)?;
    out.extend_from_slice(&count.to_le_bytes());
    for (kind, fields) in &schema.types {
        out.extend_from_slice(&kind.to_le_bytes());
        out.push(fields.get());
    }
    let id = u32::try_from(input_codec_id.len()).map_err(|_| SimError::Param)?;
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(input_codec_id.as_bytes());
    Ok(out)
}

/// An authoritative replicated game (C14).
pub trait Authoritative {
    /// One player's input for one tick.
    type Input: Clone + Eq;
    /// Writes and reads one input, under the C14 codec laws.
    type InputCodec: ItemCodec<Item = Self::Input>;

    /// The input codec.
    fn input_codec(&self) -> &Self::InputCodec;

    /// The input repeated for a player with no input yet.
    fn neutral_input(&self) -> Self::Input;

    /// The game's schema. A decoder refuses a type it does not have.
    fn schema(&self) -> &Schema;

    /// A player joined.
    ///
    /// # Errors
    /// A [`SimError`] for a player the game cannot add.
    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError>;

    /// A player left.
    ///
    /// # Errors
    /// [`SimError::UnknownPlayer`] for a player the game does not hold.
    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError>;

    /// Applies one input of `player`'s.
    ///
    /// # Errors
    /// [`SimError::UnknownPlayer`]; a sim fault: [`SimError::Fault`] or
    /// [`SimError::Overflow`] ([`SimError::is_fault`]); or [`SimError::OverCeiling`] when the
    /// charge passes the meter's limit. On any of them the game is exactly as before the call
    /// (C14 L6).
    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &Self::Input,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError>;

    /// Steps the world by one tick.
    ///
    /// # Errors
    /// A sim fault, [`SimError::Fault`] or [`SimError::Overflow`] ([`SimError::is_fault`]),
    /// or [`SimError::OverCeiling`] when the charge passes the meter's limit. On any of them
    /// the game is exactly as before the call (C14 L6).
    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError>;

    /// The most work units one [`Authoritative::step`] charges (C14 › The meter).
    fn max_step_wu(&self) -> u64;

    /// The most work units one [`Authoritative::apply_input`] charges (C14 › The meter).
    fn max_apply_input_wu(&self) -> u64;

    /// The most bytes the game holds in memory with `slots` players, its allocations counted by
    /// capacity, and through the move of a growth, when the old block and the new are both held:
    /// what admission reserves as the game's state (C15v2 `reservation`, C19). Required,
    /// with no default, because a 0 would be a silent gap in the reservation. `slots` is a `u32`:
    /// a replication session is not bound by lockstep's `PlayerCount`.
    fn max_state_mem_bytes(&self, slots: u32) -> u64;

    /// The digest of the game's canonical schema encoding and its input codec's declared id
    /// (SPEC §4.12; C14 › The kit): SHA-256 of [`replication_sim_id_preimage`], which this crate,
    /// holding no SHA-256, is handed as a constant. A test in netcore-dst recomputes it.
    fn sim_id(&self) -> SimId;

    /// The input codec's declared id: a name that changes when its bytes do.
    fn input_codec_id(&self) -> &'static str;

    /// The bands of fuel per declared work unit this game's calls stay in under wasm, or `None`
    /// for a game that declares none; the kit's wasm leg refuses a `None` from a reference game.
    fn fuel_per_wu_band(&self) -> Option<GameFuelBand> {
        None
    }

    /// Every entity, in a deterministic order the game defines (`arena_replicated` keeps the
    /// TS reference's: avatars, then pickups, each in creation order).
    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)>;

    /// The highest player handle the game accepts: its entity ids for players end there. The
    /// replication server hands out handles counting up and never reuses one (C15), so it
    /// must stop at this ceiling with its own `HandlesExhausted` (M2-WP3) rather than let
    /// `on_join` refuse every later player. The default is `u32::MAX`.
    fn max_handle(&self) -> u32 {
        u32::MAX
    }

    /// The entity's priority for `player`'s snapshots; 0 means not visible (interest). An
    /// integer, never a float (C15 › Replication server). The default is `Ok(1)`.
    ///
    /// # Errors
    /// [`SimError::MalformedEntity`] for an entity the game cannot rank (one lacking its
    /// type's fields), never a substituted priority.
    fn priority(
        &self,
        player: PlayerHandle,
        id: EntityId,
        entity: EntityRef<'_>,
    ) -> Result<u32, SimError> {
        let _ = (player, id, entity);
        Ok(1)
    }
}
