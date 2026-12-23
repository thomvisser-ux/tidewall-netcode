//! The lockstep arena reference sim, ported from `ts/examples/arena-lockstep.ts` with its
//! `botInput` (docs/m2/PLAN.md §2.1; CONTRACTS.md C14). Owned by M2-WP1.
//!
//! Players accelerate around a bounded arena and race for a coin that respawns at
//! RNG-chosen positions. Its input and state codecs live in [`crate::wire`], the only place
//! this crate decodes. Its per-tick FNV-1a hashes are vectored against TS (the
//! `arena_hash` category of `vectors/v1`, CONTRACTS.md erratum C-E33), so the sim follows
//! the TS reference bit for bit, faults included:
//! - the TS sums `fxMul(v, DRAG) + dx × accel` and `x + vx` are JavaScript number sums,
//!   exact, then checked to be int32 by `fxClamp`. Here they are `i64` sums, and one outside
//!   int32 is [`SimError::Overflow`], where TS raises its int32 `SimFault`. Only a decoded
//!   state reaches it: `create` and `step` keep every position in `[0, 100]`;
//! - the TS `score++` is a number; here a score past `u32::MAX` is [`SimError::Overflow`],
//!   as TS's own fault is (the TS conformance fix in CONTRACTS.md C14);
//! - `create`'s TS spawn column `(10 + i × 80 ÷ max(1, n − 1)) | 0` is a binary64 division,
//!   which is exact here: the operands are below 2⁸, so the floor of the correctly rounded
//!   quotient is the integer quotient, which this port computes.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use netcore_base::fixed::Fx;
use netcore_base::rng::Xoshiro128ss;

use crate::MAX_PLAYERS;
use crate::meter::Meter;
use crate::simulation::{FuelBand, PlayerCount, SimError, SimId, Simulation, Slot, Tick};
use crate::wire::arena::{ArenaInputCodec, ArenaStateCodec};

/// The arena's side, 100 (`ARENA`).
pub const ARENA: Fx = Fx::from_int(100);
/// The acceleration per tick, 1/4 (`ACCEL`).
pub const ACCEL: Fx = Fx(0x4000);
/// The boosted acceleration per tick, 1/2 (`BOOST_ACCEL`).
pub const BOOST_ACCEL: Fx = Fx(0x8000);
/// The velocity kept per tick, 9/10 truncated: `fxRatio(9, 10)` = 58982 (`DRAG`).
pub const DRAG: Fx = Fx(58_982);
/// The speed limit on each axis, 3 (`MAX_SPEED`).
pub const MAX_SPEED: Fx = Fx::from_int(3);
/// The pickup half-width on each axis, 3 (`PICKUP_RADIUS`).
pub const PICKUP_RADIUS: Fx = Fx::from_int(3);
/// The coin's coordinate bound: `rngInt(rng, 100)`.
const COIN_BOUND: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

/// The work units of the arena's RNG and coin: the 24 bytes of them a step reads and writes
/// (C14 › The meter).
const STEP_BASE_WU: u64 = 24;
/// The work units of one player: the 20 bytes of it a step reads and writes.
const STEP_PLAYER_WU: u64 = 20;

/// The work units an arena step of `players` players charges (C14 › The meter): 24 + 20 per
/// player, 664 at 32.
#[must_use]
pub const fn step_wu(players: u8) -> u64 {
    // players ≤ 255, so 20 × players + 24 is far below u64::MAX.
    STEP_BASE_WU.wrapping_add(STEP_PLAYER_WU.wrapping_mul(players as u64))
}

/// The arena step's fuel per declared wu under wasm (budgets.md H5). Measured under wasmi 2.0.0 and
/// Rust 1.99: 13.1 to 13.4 at 32 players, 12.3 to 13.5 at 2; the band adds about half each way.
const ARENA_FUEL_BAND: FuelBand = FuelBand {
    min_fuel_per_wu: 8,
    max_fuel_per_wu: 24,
};

/// One axis of an [`ArenaInput`]: −1, 0 or 1, the only values the TS input holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Axis {
    /// −1.
    Neg,
    /// 0.
    #[default]
    Zero,
    /// 1.
    Pos,
}

impl Axis {
    /// The axis as −1, 0 or 1.
    #[must_use]
    pub const fn get(self) -> i32 {
        match self {
            Self::Neg => -1,
            Self::Zero => 0,
            Self::Pos => 1,
        }
    }

    /// The axis as its wire field, `value + 1` (0, 1 or 2).
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Neg => 0,
            Self::Zero => 1,
            Self::Pos => 2,
        }
    }

    /// The axis whose wire field is `bits`, or `None` for 3 and above.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            0 => Some(Self::Neg),
            1 => Some(Self::Zero),
            2 => Some(Self::Pos),
            _ => None,
        }
    }

    /// The axis of `v`'s sign class in TS's `phase % 3 − 1`: 0 → −1, 1 → 0, 2 → 1.
    const fn from_phase(v: u64) -> Self {
        match v {
            0 => Self::Neg,
            1 => Self::Zero,
            _ => Self::Pos,
        }
    }
}

/// One player's input for one tick (TS `ArenaInput`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArenaInput {
    /// The horizontal stick.
    pub dx: Axis,
    /// The vertical stick.
    pub dy: Axis,
    /// The boost button.
    pub boost: bool,
}

/// One player (TS `ArenaPlayer`): Q16.16 position and velocity, and a score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArenaPlayer {
    /// The horizontal position.
    pub x: Fx,
    /// The vertical position.
    pub y: Fx,
    /// The horizontal velocity.
    pub vx: Fx,
    /// The vertical velocity.
    pub vy: Fx,
    /// Coins picked up.
    pub score: u32,
}

/// The whole arena state (TS `ArenaState`), RNG included. It holds at most
/// [`MAX_PLAYERS`](crate::MAX_PLAYERS) players, which its constructors enforce.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArenaState {
    /// The sim's own RNG.
    pub rng: Xoshiro128ss,
    /// The coin's horizontal position.
    pub coin_x: Fx,
    /// The coin's vertical position.
    pub coin_y: Fx,
    players: Vec<ArenaPlayer>,
}

impl ArenaState {
    /// A state from its parts.
    ///
    /// # Errors
    /// [`SimError::PlayerCount`] for more than 32 players. Zero players is a state the TS
    /// reference decodes, so it is one here too.
    pub fn new(
        rng: Xoshiro128ss,
        coin_x: Fx,
        coin_y: Fx,
        players: Vec<ArenaPlayer>,
    ) -> Result<Self, SimError> {
        if players.len() > usize::from(crate::MAX_PLAYERS) {
            return Err(SimError::PlayerCount);
        }
        Ok(Self {
            rng,
            coin_x,
            coin_y,
            players,
        })
    }

    /// The players, in slot order.
    #[must_use]
    pub fn players(&self) -> &[ArenaPlayer] {
        &self.players
    }

    /// The players, mutably; their number is fixed.
    pub fn players_mut(&mut self) -> &mut [ArenaPlayer] {
        &mut self.players
    }
}

/// The lockstep arena sim (TS `arenaSim`). It has no parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Arena {
    input: ArenaInputCodec,
    state: ArenaStateCodec,
    sim_id: Option<SimId>,
}

impl Arena {
    /// The arena.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            input: ArenaInputCodec,
            state: ArenaStateCodec,
            sim_id: None,
        }
    }

    /// The arena bound to the manifest digest a build tool computed (SPEC §4.12).
    #[must_use]
    pub const fn with_sim_id(id: SimId) -> Self {
        Self {
            input: ArenaInputCodec,
            state: ArenaStateCodec,
            sim_id: Some(id),
        }
    }
}

/// TS `placeCoin`: two draws of `rngInt(rng, 100)`, x first.
fn place_coin(rng: &mut Xoshiro128ss, coin_x: &mut Fx, coin_y: &mut Fx) -> Result<(), SimError> {
    *coin_x = coin(rng.int(COIN_BOUND))?;
    *coin_y = coin(rng.int(COIN_BOUND))?;
    Ok(())
}

/// `fxFromInt` of a coin draw, which is below 100.
fn coin(draw: u32) -> Result<Fx, SimError> {
    i32::try_from(draw)
        .map(Fx::from_int)
        .map_err(|_| SimError::Overflow)
}

/// TS `fxClamp(sum, lo, hi)` of an exact JavaScript sum: a sum outside int32 is the TS
/// int32 operand fault, here [`SimError::Overflow`].
fn clamp_sum(sum: i64, lo: Fx, hi: Fx) -> Result<Fx, SimError> {
    let v = i32::try_from(sum).map_err(|_| SimError::Overflow)?;
    Ok(Fx(v).clamp(lo, hi)?)
}

/// TS `fxMul(v, DRAG) + d × accel`, exactly, in `i64`.
fn drag_plus(v: Fx, d: Axis, accel: Fx) -> Result<i64, SimError> {
    let push = i64::from(d.get())
        .checked_mul(i64::from(accel.0))
        .ok_or(SimError::Overflow)?;
    i64::from(v.mul(DRAG).0)
        .checked_add(push)
        .ok_or(SimError::Overflow)
}

/// `|a − b|` of two int32s, exactly (TS `Math.abs(p.x - s.coinX)`).
fn distance(a: Fx, b: Fx) -> Result<i64, SimError> {
    i64::from(a.0)
        .checked_sub(i64::from(b.0))
        .map(i64::unsigned_abs)
        .and_then(|d| i64::try_from(d).ok())
        .ok_or(SimError::Overflow)
}

impl Simulation for Arena {
    type Input = ArenaInput;
    type State = ArenaState;
    type InputCodec = ArenaInputCodec;
    type StateCodec = ArenaStateCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        &self.input
    }

    fn state_codec(&self) -> &ArenaStateCodec {
        &self.state
    }

    fn neutral_input(&self) -> ArenaInput {
        ArenaInput::default()
    }

    /// TS `mergeInputs`: the newer stick, and either boost.
    fn merge_inputs(&self, older: &ArenaInput, newer: &ArenaInput) -> ArenaInput {
        ArenaInput {
            dx: newer.dx,
            dy: newer.dy,
            boost: older.boost || newer.boost,
        }
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<ArenaState, SimError> {
        let n = u32::from(players.get());
        // TS divides by max(1, n − 1); n ≥ 1, so the subtraction never wraps, and the max
        // makes the divisor non-zero.
        let span = NonZeroU32::new(n.wrapping_sub(1).max(1)).ok_or(SimError::PlayerCount)?;
        let mut list = Vec::with_capacity(usize::from(players.get()));
        for i in 0..n {
            // i < 32: i × 80 < 2ⁱ², nothing wraps, and the divisor is non-zero by type.
            let column = 10_u32.wrapping_add(i.wrapping_mul(80) / span);
            let x = i32::try_from(column).map_err(|_| SimError::Overflow)?;
            list.push(ArenaPlayer {
                x: Fx::from_int(x),
                y: Fx::from_int(50),
                ..ArenaPlayer::default()
            });
        }
        let mut s = ArenaState::new(Xoshiro128ss::seed(seed), Fx::ZERO, Fx::ZERO, list)?;
        place_coin(&mut s.rng, &mut s.coin_x, &mut s.coin_y)?;
        Ok(s)
    }

    /// The arena's step. Everything is computed into locals and written back only after the
    /// last operation that can fail, so `s` is unchanged on any error (C14 L6).
    fn step(
        &self,
        s: &mut ArenaState,
        inputs: &[ArenaInput],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let _ = tick;
        if inputs.len() != s.players.len() {
            return Err(SimError::InputCount);
        }
        let count = u8::try_from(s.players.len()).map_err(|_| SimError::PlayerCount)?;
        meter.charge(step_wu(count))?;
        let mut scratch = [ArenaPlayer::default(); MAX_PLAYERS as usize];
        let next = scratch
            .get_mut(..s.players.len())
            .ok_or(SimError::PlayerCount)?;
        let lo = -MAX_SPEED;
        for ((n, p), input) in next.iter_mut().zip(&s.players).zip(inputs) {
            let accel = if input.boost { BOOST_ACCEL } else { ACCEL };
            let vx = clamp_sum(drag_plus(p.vx, input.dx, accel)?, lo, MAX_SPEED)?;
            let vy = clamp_sum(drag_plus(p.vy, input.dy, accel)?, lo, MAX_SPEED)?;
            let x = i64::from(p.x.0).checked_add(i64::from(vx.0));
            let y = i64::from(p.y.0).checked_add(i64::from(vy.0));
            *n = ArenaPlayer {
                x: clamp_sum(x.ok_or(SimError::Overflow)?, Fx::ZERO, ARENA)?,
                y: clamp_sum(y.ok_or(SimError::Overflow)?, Fx::ZERO, ARENA)?,
                vx,
                vy,
                score: p.score,
            };
        }
        // Pickups resolve in slot order, so simultaneous arrivals are deterministic.
        let radius = i64::from(PICKUP_RADIUS.0);
        let mut rng = s.rng;
        let (mut coin_x, mut coin_y) = (s.coin_x, s.coin_y);
        for p in next.iter_mut() {
            if distance(p.x, coin_x)? < radius && distance(p.y, coin_y)? < radius {
                p.score = p.score.checked_add(1).ok_or(SimError::Overflow)?;
                place_coin(&mut rng, &mut coin_x, &mut coin_y)?;
            }
        }
        // Ambient randomness each tick, so any divergence snowballs visibly.
        rng.next();
        for (p, n) in s.players.iter_mut().zip(next.iter()) {
            *p = *n;
        }
        s.rng = rng;
        s.coin_x = coin_x;
        s.coin_y = coin_y;
        Ok(())
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        step_wu(players.get())
    }

    /// [`SimId::UNBOUND`] unless built by [`Arena::with_sim_id`].
    fn sim_id(&self) -> SimId {
        match self.sim_id {
            Some(id) => id,
            None => SimId::UNBOUND,
        }
    }

    fn fuel_per_wu_band(&self) -> Option<FuelBand> {
        Some(ARENA_FUEL_BAND)
    }
}

/// TS `botInput(player, tick)`: the deterministic bot of the tests, the demo and the
/// reference sessions. It visits all nine stick positions and boosts 3 ticks in 30.
#[must_use]
pub fn bot_input(player: Slot, tick: Tick) -> ArenaInput {
    let p = u64::from(player.get());
    let t = u64::from(tick.get());
    // t < 2³², 7p < 2⁸ and t + p < 2³³: nothing wraps, and every divisor is a non-zero
    // constant. TS's `Math.floor(x / 12)` of a non-negative integer below 2⁵³ is exact.
    let phase = t
        .wrapping_add(p.wrapping_mul(7))
        .wrapping_div(12)
        .wrapping_rem(9);
    ArenaInput {
        dx: Axis::from_phase(phase.wrapping_rem(3)),
        dy: Axis::from_phase(phase.wrapping_div(3).wrapping_rem(3)),
        boost: t.wrapping_add(p).wrapping_rem(30) < 3,
    }
}

#[cfg(test)]
mod tests;
