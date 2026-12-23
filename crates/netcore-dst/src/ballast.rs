//! The arena `ballast` sim (docs/m2/PLAN.md §6 K6; M2-WP11 A, `docs/m2/design/budgets.md`
//! §1): the lockstep arena plus a configurable number of inert *props*, so a lockstep
//! session can carry a state of any size up to the largest whose whole State message fits
//! C6's 2²⁰-byte message. It exists to measure what a large state costs (its State message,
//! its serialization and hash, its transfer), which the 697-byte arena cannot show.
//!
//! - **The state** is the arena's state, then `props` props. A prop has an arena player's
//!   shape and encoding: four little-endian `i32` (x, y, vx, vy) and a `varU` tag, at most
//!   21 bytes. So its codec is "real" in the sense K6 asks: a per-field encoding like the
//!   arena's, never a bulk byte copy.
//! - **The encoding** is the arena state's, then a `varU` prop count, which must equal the
//!   sim's declared `props` (capped before any prop is read: `Inconsistent` otherwise), then
//!   the props. [`BallastStateCodec::max_len`] is exact for a state whose scores and tags
//!   are at their widest; [`Ballast::create_widest`] builds one.
//! - **The step** is the arena's, then a window of at most [`MOVED_PER_TICK`] props moved by
//!   their velocity (wrapping, so a step never faults on a prop). The ballast models a large,
//!   mostly static world (terrain, inventories): its state transfer is K6's subject, and its
//!   step cost stays the arena's plus a bounded window, which [`Ballast::declared_step_wu`]
//!   declares in C14 work units (budgets.md §3).
//!
//! It lives in this test-only crate, not in netcore-sim: it is a measurement sim, never
//! shipped, and M2-WP15 and M2-WP20 drive it through DST (the sliced-resync case).

use core::mem::size_of;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, VAR_U32_MAX_LEN, Writer, var_u32_len};
use netcore_base::fixed::Fx;
use netcore_base::rng::Xoshiro128ss;
use netcore_lockstep::wire::MAX_STATE_BYTES;
use netcore_sim::arena::{Arena, ArenaPlayer, ArenaState};
use netcore_sim::wire::arena::{
    ARENA_MIN_SLICE, ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec, arena_record_count,
    arena_record_len, write_arena_record,
};
use netcore_sim::wire::write_records;
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, SimId, Simulation, SliceCursor, SliceError, StateCodec,
    Tick, WireError,
};

use crate::DstError;

/// A prop's encoded size at most: four `i32` and a `varU` tag.
pub const PROP_MAX_LEN: usize = 16 + VAR_U32_MAX_LEN;

/// Props moved per step at most: a window the size of the arena's 32 players.
pub const MOVED_PER_TICK: u32 = 32;

/// The work units one moved prop charges: the 20 bytes of state it reads and writes
/// (budgets.md §3, the C14 meter's step rule).
pub const PROP_STEP_WU: u64 = 20;

/// The arena step's work units for `players`: its RNG and coin (24 bytes) and 20 bytes per
/// player (budgets.md §3).
#[must_use]
pub const fn arena_step_wu(players: u8) -> u64 {
    netcore_sim::arena::step_wu(players)
}

/// One inert prop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prop {
    /// The horizontal position.
    pub x: i32,
    /// The vertical position.
    pub y: i32,
    /// The horizontal velocity.
    pub vx: i32,
    /// The vertical velocity.
    pub vy: i32,
    /// A tag (a kind, an owner): carried, never stepped.
    pub tag: u32,
}

/// The ballast state: the arena's, then the props.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallastState {
    /// The arena.
    pub arena: ArenaState,
    /// The props, exactly the sim's declared count.
    pub props: Vec<Prop>,
}

/// The ballast state codec: the arena state's, a `varU` prop count equal to the declared
/// one, then each prop's four `i32` and `varU` tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BallastStateCodec {
    props: u32,
    /// The declared maximum, computed once by the constructor, which refuses a ballast
    /// whose maximum does not fit.
    max_len: usize,
}

/// The largest state the codec could declare: every byte the State field may hold
/// ([`MAX_STATE_BYTES`]). A ballast whose declared maximum exceeds it is refused.
const MAX_LEN_BOUND: usize = MAX_STATE_BYTES as usize;

/// The declared maximum for `props`, or `None` past `usize` (never on a 32- or 64-bit
/// target at the bound the constructor enforces).
fn max_len_for(props: u32) -> Option<usize> {
    let n = usize::try_from(props).ok()?;
    ARENA_STATE_MAX_LEN
        .checked_add(var_u32_len(props))?
        .checked_add(n.checked_mul(PROP_MAX_LEN)?)
}

fn write_prop(p: &Prop, w: &mut Writer<'_>) -> Result<(), CodecError> {
    w.write_i32(p.x)?;
    w.write_i32(p.y)?;
    w.write_i32(p.vx)?;
    w.write_i32(p.vy)?;
    w.write_var_u32(p.tag)
}

impl BallastStateCodec {
    fn write(&self, s: &BallastState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        if u32::try_from(s.props.len()).ok() != Some(self.props) {
            return Err(CodecError::OutOfRange);
        }
        ArenaStateCodec.encode(&s.arena, w)?;
        w.write_var_u32(self.props)?;
        for p in &s.props {
            write_prop(p, w)?;
        }
        Ok(())
    }

    fn read(&self, r: &mut Reader<'_>) -> Result<BallastState, WireError> {
        let arena = ArenaStateCodec.decode(r)?;
        // Capped before any prop is read, so a decode never reads past `max_len`.
        let count = r.read_var_u32_max(self.props)?;
        if count != self.props {
            return Err(WireError::Inconsistent);
        }
        // Exactly the declared count (equal to `count`, checked above), so the decoded state
        // is no larger in memory than `max_len` declares: pushing would double past it.
        let cap = usize::try_from(count).map_err(|_| CodecError::OutOfRange)?;
        let mut props = Vec::with_capacity(cap);
        for _ in 0..count {
            props.push(Prop {
                x: r.read_i32()?,
                y: r.read_i32()?,
                vx: r.read_i32()?,
                vy: r.read_i32()?,
                tag: r.read_var_u32()?,
            });
        }
        Ok(BallastState { arena, props })
    }
}

/// The next record of a ballast state's resumable encode: the arena's records, then the prop
/// count, then one per prop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BallastCursor {
    next: u32,
}

impl StateCodec for BallastStateCodec {
    type State = BallastState;
    type Cursor = BallastCursor;

    fn max_len(&self) -> usize {
        self.max_len
    }

    fn encode(&self, state: &BallastState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        let start = w.len();
        let r = self.write(state, w);
        if r.is_err() {
            w.truncate(start)?;
        }
        r
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<BallastState, WireError> {
        let mut t = r.clone();
        let s = self.read(&mut t)?;
        *r = t;
        Ok(s)
    }

    /// The arena header (25 B) is the largest record: a prop is at most 21 B and the count 5.
    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        Some(ARENA_MIN_SLICE)
    }

    fn encode_from(
        &self,
        state: &BallastState,
        generation: u64,
        cursor: &mut SliceCursor<BallastCursor>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        if u32::try_from(state.props.len()).ok() != Some(self.props) {
            return Err(SliceError::Codec(CodecError::OutOfRange));
        }
        let arena = arena_record_count(&state.arena).map_err(SliceError::Codec)?;
        let total = arena
            .checked_add(1)
            .and_then(|n| n.checked_add(self.props))
            .ok_or(SliceError::Codec(CodecError::OutOfRange))?;
        let prop = |record: u32| -> Result<&Prop, CodecError> {
            let i = record.checked_sub(arena).and_then(|i| i.checked_sub(1));
            let i = i.ok_or(CodecError::OutOfRange)?;
            let i = usize::try_from(i).map_err(|_| CodecError::OutOfRange)?;
            state.props.get(i).ok_or(CodecError::OutOfRange)
        };
        cursor.slice(
            self.min_slice_bytes(),
            generation,
            out,
            max_bytes,
            |c, w, room| {
                write_records(
                    &mut c.next,
                    total,
                    room,
                    w,
                    |i| {
                        if i < arena {
                            arena_record_len(&state.arena, i)
                        } else if i == arena {
                            Ok(var_u32_len(self.props))
                        } else {
                            Ok(16 + var_u32_len(prop(i)?.tag))
                        }
                    },
                    |i, w| {
                        if i < arena {
                            write_arena_record(&state.arena, i, w)
                        } else if i == arena {
                            w.write_var_u32(self.props)
                        } else {
                            write_prop(prop(i)?, w)
                        }
                    },
                )
            },
        )
    }
}

/// The first prop a step moves: `tick × moved mod n`, in `u64`, so the result does not depend
/// on the target's `usize` (SPEC 4.2: `usize` only as a checked index conversion). `None` for no
/// props: a step with no window.
fn window_start(tick: Tick, moved: u32, n: usize) -> Result<Option<usize>, SimError> {
    let n = u64::try_from(n).map_err(|_| SimError::Overflow)?;
    let product = u64::from(tick.get())
        .checked_mul(u64::from(moved))
        .ok_or(SimError::Overflow)?;
    product
        .checked_rem(n)
        .map(|first| usize::try_from(first).map_err(|_| SimError::Overflow))
        .transpose()
}

/// The ballast sim: the arena plus `props` inert props.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ballast {
    arena: Arena,
    input: ArenaInputCodec,
    state: BallastStateCodec,
}

impl Ballast {
    /// A ballast of `props` props.
    ///
    /// # Errors
    /// [`DstError::InvalidBallast`] when the declared state would exceed the State field's
    /// [`MAX_STATE_BYTES`].
    pub fn new(props: u32) -> Result<Self, DstError> {
        match max_len_for(props) {
            Some(max_len) if max_len <= MAX_LEN_BOUND => Ok(Self {
                arena: Arena::new(),
                input: ArenaInputCodec,
                state: BallastStateCodec { props, max_len },
            }),
            _ => Err(DstError::InvalidBallast),
        }
    }

    /// The ballast with the most props whose declared state is at most `bytes`.
    ///
    /// # Errors
    /// [`DstError::InvalidBallast`] when even zero props exceed `bytes`, or `bytes` exceeds
    /// [`MAX_STATE_BYTES`].
    pub fn for_max_len(bytes: usize) -> Result<Self, DstError> {
        if bytes > MAX_LEN_BOUND {
            return Err(DstError::InvalidBallast);
        }
        let room = bytes
            .checked_sub(ARENA_STATE_MAX_LEN)
            .ok_or(DstError::InvalidBallast)?;
        // An upper estimate (the count's own varU ignored), then down until it fits.
        let mut props = u32::try_from(room / PROP_MAX_LEN).map_err(|_| DstError::InvalidBallast)?;
        loop {
            match max_len_for(props) {
                Some(n) if n <= bytes => return Self::new(props),
                _ => props = props.checked_sub(1).ok_or(DstError::InvalidBallast)?,
            }
        }
    }

    /// The number of props.
    #[must_use]
    pub const fn props(&self) -> u32 {
        self.state.props
    }

    /// The step's declared worst-case cost in work units for `players` (budgets.md §3): the
    /// arena's, plus [`PROP_STEP_WU`] per moved prop.
    #[must_use]
    pub fn declared_step_wu(&self, players: PlayerCount) -> u64 {
        let moved = u64::from(self.state.props.min(MOVED_PER_TICK));
        // moved ≤ 32 and the arena's term ≤ 5,124: far from overflow.
        arena_step_wu(players.get()) + moved * PROP_STEP_WU
    }

    /// A state whose encoding is exactly [`BallastStateCodec::max_len`] bytes: the arena's
    /// state from `seed` with every score at `u32::MAX`, and every tag at the widest `varU`.
    /// The worst state K6 measures.
    ///
    /// # Errors
    /// The arena's `create` refusal.
    pub fn create_widest(&self, seed: u32) -> Result<BallastState, SimError> {
        let players = PlayerCount::new(netcore_sim::MAX_PLAYERS)?;
        let mut s = self.create(seed, players)?;
        for p in s.arena.players_mut() {
            p.score = u32::MAX;
        }
        for (i, p) in (0_u32..).zip(s.props.iter_mut()) {
            p.tag = u32::MAX - i % 1024;
        }
        Ok(s)
    }
}

impl Simulation for Ballast {
    type Input = <Arena as Simulation>::Input;
    type State = BallastState;
    type InputCodec = ArenaInputCodec;
    type StateCodec = BallastStateCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        &self.input
    }

    fn state_codec(&self) -> &BallastStateCodec {
        &self.state
    }

    fn neutral_input(&self) -> Self::Input {
        self.arena.neutral_input()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<BallastState, SimError> {
        let arena = self.arena.create(seed, players)?;
        let mut rng = Xoshiro128ss::seed(seed ^ 0xBA11_A570);
        let cap = usize::try_from(self.state.props).map_err(|_| SimError::Overflow)?;
        let mut props = Vec::with_capacity(cap);
        for i in 0..self.state.props {
            let w = rng.next();
            props.push(Prop {
                x: Fx::from_int(i32::try_from(w % 100).map_err(|_| SimError::Overflow)?).0,
                y: Fx::from_int(i32::try_from((w >> 8) % 100).map_err(|_| SimError::Overflow)?).0,
                vx: i32::try_from(w >> 24).map_err(|_| SimError::Overflow)? - 128,
                vy: i32::try_from((w >> 16) & 0xFF).map_err(|_| SimError::Overflow)? - 128,
                tag: i,
            });
        }
        Ok(BallastState { arena, props })
    }

    fn step(
        &self,
        state: &mut BallastState,
        inputs: &[Self::Input],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let moved = usize::try_from(self.state.props.min(MOVED_PER_TICK))
            .map_err(|_| SimError::Overflow)?;
        let n = state.props.len();
        // Everything that can fail runs before the arena's step, which is atomic itself and is
        // the first write, so the whole step is atomic on any error (C14 L6).
        let first = window_start(tick, self.state.props.min(MOVED_PER_TICK), n)?;
        meter.charge(u64::from(self.state.props.min(MOVED_PER_TICK)) * PROP_STEP_WU)?;
        self.arena.step(&mut state.arena, inputs, tick, meter)?;
        let Some(first) = first else {
            return Ok(());
        };
        for j in 0..moved {
            if let Some(p) = state.props.get_mut((first + j) % n) {
                p.x = p.x.wrapping_add(p.vx);
                p.y = p.y.wrapping_add(p.vy);
            }
        }
        Ok(())
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.declared_step_wu(players)
    }

    /// A measurement sim names no released build.
    fn sim_id(&self) -> SimId {
        SimId::UNBOUND
    }

    /// The state's struct, 32 players and the props: above `max_len` under 14 props or so,
    /// where the encoding's 21 B per prop has not yet paid for the struct and the players'
    /// 20 B each; below it from there on, K6's sizes included.
    fn max_state_mem_bytes(&self) -> u64 {
        let head = size_of::<BallastState>() as u64;
        let players = u64::from(netcore_sim::MAX_PLAYERS) * size_of::<ArenaPlayer>() as u64;
        let props = u64::from(self.state.props) * size_of::<Prop>() as u64;
        head + players + props
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcore_base::rng::Xoshiro128ss;

    fn encode(sim: &Ballast, s: &BallastState) -> Vec<u8> {
        let mut buf = vec![0_u8; sim.state_codec().max_len()];
        let mut w = Writer::new(&mut buf);
        sim.state_codec().encode(s, &mut w).unwrap();
        w.written().unwrap().to_vec()
    }

    #[test]
    fn the_widest_state_encodes_to_exactly_max_len_and_round_trips() {
        for props in [0, 1, 127, 128, 3000] {
            let sim = Ballast::new(props).unwrap();
            let s = sim.create_widest(7).unwrap();
            let bytes = encode(&sim, &s);
            assert_eq!(bytes.len(), sim.state_codec().max_len(), "props {props}");
            let mut r = Reader::new(&bytes);
            assert_eq!(sim.state_codec().decode(&mut r).unwrap(), s);
            assert!(r.is_empty());
        }
    }

    /// Review H: a ballast with no props steps clean; the window moves ahead of the arena's step
    /// without turning `n == 0` into a fault.
    #[test]
    fn a_ballast_with_no_props_steps_clean() {
        let sim = Ballast::new(0).unwrap();
        let players = PlayerCount::new(2).unwrap();
        let mut s = sim.create(1, players).unwrap();
        let inputs = vec![sim.neutral_input(); 2];
        sim.step(&mut s, &inputs, Tick::ZERO, &mut Meter::new(u64::MAX))
            .unwrap();
    }

    /// The window's start is computed in `u64`, so it is the same on a 32-bit target, where a
    /// `usize` product would wrap from tick 2²⁷ at 32 moved props.
    #[test]
    fn the_window_start_is_exact_at_the_largest_tick() {
        let t = Tick::MAX;
        let want = (u64::from(t.get()) * 32 % 49_894) as usize;
        assert_eq!(window_start(t, 32, 49_894), Ok(Some(want)));
        assert_eq!(window_start(Tick::ZERO, 32, 7), Ok(Some(0)));
        // Review H: no props is a clean step with no window, never a fault.
        assert_eq!(window_start(t, 32, 0), Ok(None));
    }

    #[test]
    fn for_max_len_picks_the_most_props_that_fit() {
        for bytes in [697 + 1, 697 + 22, 64 << 10, 1 << 20] {
            let sim = Ballast::for_max_len(bytes).unwrap();
            assert!(sim.state_codec().max_len() <= bytes);
            let next = Ballast::new(sim.props() + 1);
            assert!(
                next.map_or(true, |n| n.state_codec().max_len() > bytes),
                "{bytes}"
            );
        }
        assert_eq!(
            Ballast::for_max_len(696).unwrap_err(),
            DstError::InvalidBallast
        );
        assert_eq!(
            Ballast::for_max_len((1 << 20) + 1).unwrap_err(),
            DstError::InvalidBallast
        );
        assert_eq!(
            Ballast::new(u32::MAX).unwrap_err(),
            DstError::InvalidBallast
        );
    }

    #[test]
    fn a_count_other_than_the_declared_one_is_inconsistent() {
        let small = Ballast::new(2).unwrap();
        let big = Ballast::new(3).unwrap();
        let bytes = encode(
            &small,
            &small.create(1, PlayerCount::new(2).unwrap()).unwrap(),
        );
        let mut r = Reader::new(&bytes);
        assert_eq!(
            big.state_codec().decode(&mut r).unwrap_err(),
            WireError::Inconsistent
        );
        assert_eq!(
            r.position(),
            0,
            "a failed decode leaves the reader unchanged"
        );
        let mut r = Reader::new(&bytes);
        assert!(matches!(
            Ballast::new(1).unwrap().state_codec().decode(&mut r),
            Err(WireError::Codec(CodecError::OverMaximum))
        ));
    }

    #[test]
    fn stepping_is_deterministic_and_moves_a_bounded_window() {
        let sim = Ballast::new(100).unwrap();
        let players = PlayerCount::new(4).unwrap();
        let mut a = sim.create(3, players).unwrap();
        let mut b = a.clone();
        let inputs = vec![sim.neutral_input(); 4];
        for t in 0..10 {
            let before = a.props.clone();
            let tk = Tick::new(t).unwrap();
            sim.step(&mut a, &inputs, tk, &mut Meter::new(u64::MAX))
                .unwrap();
            sim.step(&mut b, &inputs, tk, &mut Meter::new(u64::MAX))
                .unwrap();
            let changed = before.iter().zip(&a.props).filter(|(x, y)| x != y).count();
            assert!(changed <= MOVED_PER_TICK as usize, "tick {t}: {changed}");
        }
        assert_eq!(a, b);
        assert_eq!(sim.declared_step_wu(players), 24 + 80 + 32 * 20);
    }

    /// Only the codec's typed error escapes a decode of arbitrary bytes, and an accepted
    /// input is canonical (C14 L3, L4): seeded, as M1's property tests (no proptest).
    #[test]
    fn arbitrary_bytes_meet_only_the_typed_error() {
        let sim = Ballast::new(5).unwrap();
        let good = encode(&sim, &sim.create_widest(9).unwrap());
        let mut rng = Xoshiro128ss::seed(0x5EED);
        let mut accepted = 0;
        for case in 0..20_000_u32 {
            let mut bytes = if case % 2 == 0 {
                good.clone()
            } else {
                let len = (rng.next() as usize) % (good.len() + 8);
                (0..len).map(|_| rng.next() as u8).collect()
            };
            if case % 2 == 0 {
                let flips = 1 + rng.next() % 4;
                for _ in 0..flips {
                    let i = (rng.next() as usize) % bytes.len();
                    bytes[i] ^= 1 << (rng.next() % 8);
                }
                if rng.next().is_multiple_of(4) {
                    bytes.truncate((rng.next() as usize) % bytes.len());
                }
            }
            let mut r = Reader::new(&bytes);
            if let Ok(s) = sim.state_codec().decode(&mut r) {
                accepted += 1;
                let consumed = r.position();
                assert!(consumed <= sim.state_codec().max_len());
                assert_eq!(encode(&sim, &s), bytes[..consumed], "case {case}");
            }
        }
        assert!(accepted > 0, "the control: some mutated inputs decode");
    }
}
