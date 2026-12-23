//! The replication arena reference game, ported from `ts/examples/arena-replicated.ts`
//! (docs/m2/PLAN.md §2.1; CONTRACTS.md C14). Owned by M2-WP1.
//!
//! One avatar per player (x, y, owner, score) plus optional pickups (x, y), with positions
//! in millimetres. It implements [`crate::Authoritative`]. Its input codec is the lockstep
//! arena's, in [`crate::wire`]. Its world is vectored against TS (the `arena_world`
//! category of `vectors/v1`, CONTRACTS.md erratum C-E33).
//!
//! Its priorities are integers (C14): 1000 for the player's own avatar, otherwise 1, and
//! under an interest radius `r` an entity at Chebyshev distance `d ≤ r` gets
//! `1 + ⌊10 (r − d) ÷ r⌋`, which TS computes as the fraction `1 + 10 (r − d) ÷ r`. The
//! binding reference sessions use no radius (PLAN §2.1 › Interest), so their snapshots
//! match TS exactly; the radius case is informative.

use alloc::vec::Vec;
use core::mem::size_of;
use core::num::{NonZeroU32, NonZeroU64};

use crate::arena::{ArenaInput, Axis};
use crate::authoritative::{
    Authoritative, EntityId, EntityRef, FieldCount, GameFuelBand, InputContext, PlayerHandle,
    Schema,
};
use crate::meter::Meter;
use crate::simulation::{FuelBand, SimError, SimId, Tick};
use crate::wire::arena::ArenaInputCodec;

/// The avatar entity type: fields x, y, owner and score.
pub const AVATAR: u32 = 1;
/// The pickup entity type: fields x and y.
pub const PICKUP: u32 = 2;
/// The arena's side in millimetres.
pub const ARENA_MM: i32 = 100_000;
/// An avatar's speed per input, in millimetres (doubled by boost).
pub const SPEED_MM: i32 = 60;
/// The first pickup's entity id; pickup `i` is `PICKUP_ID_BASE + i`.
pub const PICKUP_ID_BASE: u32 = 1_000_000;
/// The most pickups a game holds: a bound of the port's memory, far above the reference
/// sessions' 1,936 (R64). It is not a world bound: a world at this many pickups exceeds the
/// replication client's default 8,192-entity limit (C15 `max_world_entities`, which with
/// the world history must stay within the client's `MAX_HELD_ENTITIES`), so a session
/// sizes its pickups and players, and the client its limit, to fit.
pub const MAX_PICKUPS: u32 = 1 << 16;
/// The own-avatar priority.
pub const OWN_PRIORITY: u32 = 1000;

/// A boosted avatar's speed per input, `2 × SPEED_MM`.
pub const BOOST_SPEED_MM: i32 = 120;
/// The work units of one moving pickup per step: the 8 bytes of it a step writes (C14 › The
/// meter).
pub const MOVING_PICKUP_WU: u64 = 8;
/// The work units of one input applied: an avatar's x and y, read and written.
pub const APPLY_INPUT_WU: u64 = 16;
/// One avatar in memory: its handle and four fields.
const AVATAR_ENTRY_BYTES: usize = size_of::<(PlayerHandle, [i32; 4])>();
/// One pickup in memory: its id and two fields.
const PICKUP_ENTRY_BYTES: usize = size_of::<(EntityId, [i32; 2])>();
/// A bound on the schema's heap: a `BTreeMap` of two small entries is one node, under this.
const SCHEMA_HEAP_BYTES: u64 = 256;

/// The input codec's declared id: the arena's byte.
pub const INPUT_CODEC_ID: &str = "netcore.arena.input.v1";
/// The game's `simId`: SHA-256 of `replication_sim_id_preimage` of [`arena_schema`] and
/// [`INPUT_CODEC_ID`], recomputed by `crates/netcore-dst/tests/simid.rs`.
pub const ARENA_GAME_SIM_ID: SimId = SimId([
    0x72, 0xE2, 0x6F, 0x9B, 0xFC, 0x1E, 0xA7, 0x97, 0x14, 0x00, 0x5B, 0xCC, 0xF4, 0x10, 0xA4, 0x53,
    0xD8, 0xD0, 0x65, 0xDB, 0xDF, 0x95, 0x4A, 0x03, 0x2F, 0x67, 0x9B, 0xA7, 0xAB, 0x67, 0x3D, 0x38,
]);
/// The calls' fuel per declared wu under wasm (budgets.md H5). Measured under wasmi 2.0.0 and Rust
/// 1.99: a step 4.5; `apply_input` 17 up to 48 at 32 avatars and 80 at 64, because it finds
/// its avatar by a linear search while C14's charge is a flat 16 wu. So its band is set for R64, and
/// the band's top is what a session past R64 would break.
const FUEL_BAND: GameFuelBand = GameFuelBand {
    step: FuelBand {
        min_fuel_per_wu: 3,
        max_fuel_per_wu: 8,
    },
    apply_input: FuelBand {
        min_fuel_per_wu: 8,
        max_fuel_per_wu: 128,
    },
};
/// TS `ARENA_MM` as the modulus of the pickup coordinates.
const ARENA_MM_U64: u64 = 100_000;

/// [`ArenaGame`]'s options (TS `ArenaGameOptions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaOptions {
    /// How many pickups the world holds, at most [`MAX_PICKUPS`].
    pub pickups: u32,
    /// Whether the pickups move every tick.
    pub moving_pickups: bool,
    /// The Chebyshev distance beyond which an entity is not replicated to a player. TS
    /// accepts 0, and then gives an entity at distance 0 a NaN priority; the port's radius is
    /// non-zero by type.
    pub interest_radius_mm: Option<NonZeroU32>,
}

/// The replication arena game (TS `ArenaGame`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArenaGame {
    options: ArenaOptions,
    schema: Schema,
    input: ArenaInputCodec,
    /// In join order, as TS's `Map` insertion order: a leave removes, a rejoin appends.
    avatars: Vec<(PlayerHandle, [i32; 4])>,
    /// In id order, which is creation order.
    pickups: Vec<(EntityId, [i32; 2])>,
}

/// The arena's schema: an avatar has 4 fields, a pickup 2.
///
/// # Errors
/// None reachable: both counts are in `1..=31` and the types differ.
pub fn arena_schema() -> Result<Schema, SimError> {
    Schema::new([(AVATAR, FieldCount::new(4)?), (PICKUP, FieldCount::new(2)?)])
}

/// TS `moveAvatar` on an avatar's (x, y): one input's move, clamped to the arena. Shared
/// by the server and a client's prediction. The TS sum is an exact number, which the clamp
/// brings back into the arena; so is this one, for any int32 coordinate.
#[must_use]
pub fn move_avatar(pos: [i32; 2], input: &ArenaInput) -> [i32; 2] {
    let speed = if input.boost {
        BOOST_SPEED_MM
    } else {
        SPEED_MM
    };
    let step = |v: i32, d: Axis| -> i32 {
        // |d × speed| ≤ 120, so the product does not wrap.
        let delta = d.get().wrapping_mul(speed);
        match v.checked_add(delta) {
            Some(sum) => sum.clamp(0, ARENA_MM),
            // The exact sum left int32, so it is past the clamp bound delta points to.
            None if delta > 0 => ARENA_MM,
            None => 0,
        }
    };
    let [x, y] = pos;
    [step(x, input.dx), step(y, input.dy)]
}

/// A pickup coordinate, `(i × a + t × b) mod 100000`, exactly as TS's number arithmetic. It cannot
/// fail: `i`, `t` < 2³² and `a`, `b` < 2¹⁷, so each product is below 2⁴⁹ and the sum below 2⁵⁰,
/// and the remainder is below 100,000, so nothing wraps and the cast keeps it.
fn pickup_coord(i: u32, a: u32, t: u32, b: u32) -> i32 {
    let ia = u64::from(i).wrapping_mul(u64::from(a));
    let tb = u64::from(t).wrapping_mul(u64::from(b));
    ia.wrapping_add(tb).wrapping_rem(ARENA_MM_U64) as i32
}

impl ArenaGame {
    /// A game with `options`, its pickups placed (TS's constructor).
    ///
    /// # Errors
    /// [`SimError::Param`] for more than [`MAX_PICKUPS`] pickups.
    pub fn new(options: ArenaOptions) -> Result<Self, SimError> {
        if options.pickups > MAX_PICKUPS {
            return Err(SimError::Param);
        }
        // Exactly the option's count: `max_state_mem_bytes` declares it, by capacity.
        let cap = usize::try_from(options.pickups).map_err(|_| SimError::Param)?;
        let mut pickups = Vec::with_capacity(cap);
        for i in 0..options.pickups {
            let id = PICKUP_ID_BASE.checked_add(i).ok_or(SimError::Param)?;
            let pos = [pickup_coord(i, 7919, 0, 0), pickup_coord(i, 104_729, 0, 0)];
            pickups.push((EntityId::new(id), pos));
        }
        Ok(Self {
            options,
            schema: arena_schema()?,
            input: ArenaInputCodec,
            avatars: Vec::new(),
            pickups,
        })
    }

    /// The game's options.
    #[must_use]
    pub const fn options(&self) -> ArenaOptions {
        self.options
    }

    /// The allocations' capacities (avatars, pickups), for the kit's measure from outside.
    #[must_use]
    pub const fn capacities(&self) -> (usize, usize) {
        (self.avatars.capacity(), self.pickups.capacity())
    }

    /// The bytes one avatar and one pickup hold.
    #[must_use]
    pub const fn entry_sizes() -> (usize, usize) {
        (AVATAR_ENTRY_BYTES, PICKUP_ENTRY_BYTES)
    }

    /// `player`'s avatar fields (x, y, owner, score), if the game holds the player.
    #[must_use]
    pub fn avatar(&self, player: PlayerHandle) -> Option<&[i32; 4]> {
        self.avatars
            .iter()
            .find(|(h, _)| *h == player)
            .map(|(_, f)| f)
    }

    fn avatar_index(&self, player: PlayerHandle) -> Result<usize, SimError> {
        self.avatars
            .iter()
            .position(|(h, _)| *h == player)
            .ok_or(SimError::UnknownPlayer)
    }
}

impl Authoritative for ArenaGame {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        &self.input
    }

    fn neutral_input(&self) -> ArenaInput {
        ArenaInput::default()
    }

    fn schema(&self) -> &Schema {
        &self.schema
    }

    /// TS `onJoin`: an avatar at the centre, owned by the player, with score 0. The owner
    /// field is the handle (TS's `Int32Array.of(clientId)`; below `max_handle` it never wraps).
    ///
    /// TS overwrites the fields of a client it already holds; the port refuses it with
    /// [`SimError::DuplicatePlayer`]. A handle above [`Authoritative::max_handle`], which
    /// every pickup id is, is [`SimError::HandleOutOfRange`]. Under the
    /// replication server, handles are unique, and they stay below the pickup ids only
    /// because the server stops at `max_handle` (M2-WP3's `HandlesExhausted`); TS has no
    /// such stop, and after 999,999 joins gives an avatar a pickup's entity id.
    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        if player.get() > self.max_handle() {
            return Err(SimError::HandleOutOfRange);
        }
        if self.avatar(player).is_some() {
            return Err(SimError::DuplicatePlayer);
        }
        let centre = ARENA_MM / 2;
        let owner = player.get().cast_signed();
        self.avatars.push((player, [centre, centre, owner, 0]));
        Ok(())
    }

    /// Below the first pickup id, so an avatar's entity id is never a pickup's.
    fn max_handle(&self) -> u32 {
        PICKUP_ID_BASE.wrapping_sub(1)
    }

    /// TS `onLeave`; the port refuses a player it does not hold, which TS ignores.
    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        let i = self.avatar_index(player)?;
        self.avatars.remove(i);
        Ok(())
    }

    /// TS `applyInput`: [`move_avatar`]. The port refuses a player it does not hold, which TS
    /// ignores.
    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let _ = ctx;
        let i = self.avatar_index(player)?;
        let (_, fields) = self.avatars.get_mut(i).ok_or(SimError::UnknownPlayer)?;
        meter.charge(APPLY_INPUT_WU)?;
        let [x, y, ..] = fields;
        [*x, *y] = move_avatar([*x, *y], input);
        Ok(())
    }

    /// TS `step`: with moving pickups, pickup `i` goes to
    /// `((i × 7919 + t × 37) mod 100000, (i × 104729 + t × 11) mod 100000)`.
    ///
    /// Atomic on every error (C14 L6): the charge comes before any write, and past it nothing
    /// can fail. A pickup's id is `PICKUP_ID_BASE + i` by construction, so the subtraction does
    /// not wrap, and [`pickup_coord`] is infallible.
    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        if !self.options.moving_pickups {
            return Ok(());
        }
        meter.charge(self.max_step_wu())?;
        let t = tick.get();
        for (id, pos) in &mut self.pickups {
            let i = id.get().wrapping_sub(PICKUP_ID_BASE);
            *pos = [
                pickup_coord(i, 7919, t, 37),
                pickup_coord(i, 104_729, t, 11),
            ];
        }
        Ok(())
    }

    /// 8 per moving pickup, and nothing when the pickups do not move.
    fn max_step_wu(&self) -> u64 {
        if self.options.moving_pickups {
            // pickups ≤ 2¹⁶ by the constructor, so the product is far below u64::MAX.
            MOVING_PICKUP_WU.wrapping_mul(u64::from(self.options.pickups))
        } else {
            0
        }
    }

    fn max_apply_input_wu(&self) -> u64 {
        APPLY_INPUT_WU
    }

    /// The struct, the schema, the pickups (allocated exactly), and the avatars at three times
    /// `slots`, at least 4. A `Vec` grows by doubling from whatever capacity it has, and a clone (the
    /// fault path's copy) resets capacity to the length, so the last push before `slots` can reach
    /// 2 × (slots − 1), above the next power of two; and that growth may hold the old block and the
    /// new one together, 3 × (slots − 1), so declared never falls under measured.
    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        let avatars = u64::from(slots).wrapping_mul(3).max(4);
        // Every factor is below 2³³ and the sizes below 2⁸, so nothing here wraps.
        (size_of::<Self>() as u64)
            .wrapping_add(SCHEMA_HEAP_BYTES)
            .wrapping_add(avatars.wrapping_mul(AVATAR_ENTRY_BYTES as u64))
            .wrapping_add(u64::from(self.options.pickups).wrapping_mul(PICKUP_ENTRY_BYTES as u64))
    }

    fn sim_id(&self) -> SimId {
        ARENA_GAME_SIM_ID
    }

    fn input_codec_id(&self) -> &'static str {
        INPUT_CODEC_ID
    }

    fn fuel_per_wu_band(&self) -> Option<GameFuelBand> {
        Some(FUEL_BAND)
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        let avatars = self.avatars.iter().map(|(h, f)| {
            let e = EntityRef {
                kind: AVATAR,
                fields: f.as_slice(),
            };
            (EntityId::new(h.get()), e)
        });
        let pickups = self.pickups.iter().map(|(id, f)| {
            let e = EntityRef {
                kind: PICKUP,
                fields: f.as_slice(),
            };
            (*id, e)
        });
        avatars.chain(pickups)
    }

    /// TS `priority`, in integers (see the module documentation).
    fn priority(
        &self,
        player: PlayerHandle,
        id: EntityId,
        entity: EntityRef<'_>,
    ) -> Result<u32, SimError> {
        if id.get() == player.get() {
            return Ok(OWN_PRIORITY);
        }
        let (Some(radius), Some(me)) = (self.options.interest_radius_mm, self.avatar(player))
        else {
            return Ok(1);
        };
        // Every entity this game returns has at least x and y, but `EntityRef`'s fields are
        // public, so one without them is refused, typed, rather than ranked.
        let [ex, ey, ..] = entity.fields else {
            return Err(SimError::MalformedEntity);
        };
        let [mx, my, ..] = me;
        // Differences of int32s are exact in i64, and their magnitudes fit a u64.
        let dx = i64::from(*ex).wrapping_sub(i64::from(*mx)).unsigned_abs();
        let dy = i64::from(*ey).wrapping_sub(i64::from(*my)).unsigned_abs();
        let d = dx.max(dy);
        let r = u64::from(radius.get());
        // Beyond the radius: not visible.
        let Some(inside) = r.checked_sub(d) else {
            return Ok(0);
        };
        // inside ≤ r < 2³², so 10 × inside < 2³⁶ does not wrap, and the divisor is non-zero
        // by type. The quotient is at most 10, so neither error below is reached; each is
        // typed rather than a substituted priority.
        let share = inside.wrapping_mul(10) / NonZeroU64::from(radius);
        let share = u32::try_from(share).map_err(|_| SimError::Overflow)?;
        share.checked_add(1).ok_or(SimError::Overflow)
    }
}

#[cfg(test)]
mod tests;
