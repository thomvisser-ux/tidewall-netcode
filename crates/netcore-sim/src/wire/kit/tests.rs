//! The kit's suites, and its positive controls: for every law a defective sim that the kit is
//! seen to refuse, each differing from the honest control sim by the one defect. A control that
//! agrees with a working kit would read nothing (CLAUDE.md › Sweeps), so each names the exact
//! law it must break.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

extern crate std;

use core::cell::Cell;
use std::vec::Vec;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::ItemCodec;

use super::sims::{ArenaFuzz, ArenaGameFuzz, TicTacToeFuzz};
use super::*;
use crate::arena::Arena;
use crate::arena_replicated::{ArenaGame, ArenaOptions};
use crate::authoritative::{EntityId, EntityRef, FieldCount, Schema};
use crate::simulation::PlayerCount;
use crate::tictactoe::TicTacToe;
use crate::wire::{WireError, write_records};

const CONFIG: KitConfig = KitConfig {
    seed: 0x4B17,
    cases: 3_000,
    shadow_ticks: 2_000,
};

fn pc(n: u8) -> PlayerCount {
    PlayerCount::new(n).unwrap()
}

// ---- the reference sims ----

#[test]
fn arena_passes_the_kit_at_every_session_size_tested() {
    for n in [1, 2, 17, 32] {
        let fuzz = ArenaFuzz {
            sim: Arena::new(),
            players: pc(n),
        };
        let r = check_lockstep(&fuzz, CONFIG).unwrap();
        assert_eq!(r.cases, CONFIG.cases);
        assert!(r.faulted_steps > 0, "{n}: L6 saw no fault: {r:?}");
        assert!(r.over_ceiling_steps > 0, "{n}: L6 saw no ceiling: {r:?}");
        assert!(r.accepted_mutants > 0, "{n}: L3 saw no mutant: {r:?}");
        assert!(
            r.refused_mutants > 0 || n == 1,
            "{n}: L4 refused none: {r:?}"
        );
        assert!(r.slices_run > 0);
        assert_eq!(r.max_charged, Arena::new().max_step_wu(pc(n)));
    }
}

#[test]
fn tictactoe_passes_the_kit() {
    let fuzz = TicTacToeFuzz {
        sim: TicTacToe::new(),
        players: pc(2),
    };
    let r = check_lockstep(&fuzz, CONFIG).unwrap();
    assert!(r.over_ceiling_steps > 0, "{r:?}");
    assert!(r.accepted_mutants > 0 && r.refused_mutants > 0, "{r:?}");
    assert!(r.slices_run > 0);
    assert_eq!(r.max_charged, 22);
    assert_eq!(r.faulted_steps, 0, "tictactoe has no fault");
}

#[test]
fn arena_replicated_passes_the_kit_moving_and_still() {
    for moving_pickups in [true, false] {
        // 33 slots: the avatars' capacity overshoots its count there, so the capacity is what
        // the declaration has to hold.
        let fuzz = ArenaGameFuzz {
            options: ArenaOptions {
                pickups: 468,
                moving_pickups,
                interest_radius_mm: None,
            },
            slots: 33,
        };
        let r = check_authoritative(&fuzz, CONFIG).unwrap();
        assert_eq!(r.cases, CONFIG.cases);
        assert_eq!(r.peak_players, 33, "the fuzz reached its slots: {r:?}");
        assert!(r.over_ceiling_steps > 0, "{r:?}");
        assert_eq!(r.max_charged, if moving_pickups { 3_744 } else { 16 });
    }
}

/// The declaration holds by capacity at every count, with churn, which only growth can see.
#[test]
fn arena_replicated_declares_its_memory_by_capacity() {
    let options = ArenaOptions {
        pickups: 1_936,
        moving_pickups: true,
        interest_radius_mm: None,
    };
    for slots in [1_u32, 4, 5, 33, 64, 65] {
        let fuzz = ArenaGameFuzz { options, slots };
        let mut g = fuzz.game().unwrap();
        for h in 1..=slots {
            g.on_join(PlayerHandle::new(h)).unwrap();
            assert!(
                fuzz.state_mem_bytes(&g) <= g.max_state_mem_bytes(slots),
                "{slots} slots, {h} joined"
            );
        }
        let (avatars, pickups) = g.capacities();
        assert!(avatars >= slots as usize);
        assert_eq!(pickups, 1_936, "allocated exactly");
        g.on_leave(PlayerHandle::new(1)).unwrap();
        g.on_join(PlayerHandle::new(slots + 1)).unwrap();
        assert!(fuzz.state_mem_bytes(&g) <= g.max_state_mem_bytes(slots));
    }
    // The declaration is a real figure at R64, not an unreachable ceiling.
    let g = ArenaGameFuzz { options, slots: 64 }.game().unwrap();
    assert!(g.max_state_mem_bytes(64) < 32 * 1024);
    assert!(g.max_state_mem_bytes(64) > g.max_state_mem_bytes(32));
}

/// The bound has to hold through the path a power of two misses: a clone sets capacity to the
/// length, and the next push doubles that. 9 players cloned, a tenth joining, reach 18, past 16.
#[test]
fn a_clone_then_a_join_stays_within_the_declared_memory() {
    let fuzz = ArenaGameFuzz {
        options: ArenaOptions {
            pickups: 0,
            moving_pickups: false,
            interest_radius_mm: None,
        },
        slots: 16,
    };
    let mut g = fuzz.game().unwrap();
    for h in 1..=9 {
        g.on_join(PlayerHandle::new(h)).unwrap();
    }
    let mut copy = g.clone();
    assert_eq!(copy.capacities().0, 9, "a clone is exact");
    copy.on_join(PlayerHandle::new(10)).unwrap();
    assert_eq!(copy.capacities().0, 18, "and the next push doubles it");
    let (avatar, _) = ArenaGame::entry_sizes();
    assert!(
        fuzz.state_mem_bytes(&copy) >= (18 * avatar) as u64,
        "the measure reads the capacity"
    );
    assert!(fuzz.state_mem_bytes(&copy) <= copy.max_state_mem_bytes(16));

    // At 64 slots the overshoot is past any allowance: 63 cloned and one join reach 126.
    let fuzz = ArenaGameFuzz { slots: 64, ..fuzz };
    let mut g = fuzz.game().unwrap();
    for h in 1..=63 {
        g.on_join(PlayerHandle::new(h)).unwrap();
    }
    let mut copy = g.clone();
    copy.on_join(PlayerHandle::new(64)).unwrap();
    assert_eq!(copy.capacities().0, 126);
    assert!(fuzz.state_mem_bytes(&copy) <= copy.max_state_mem_bytes(64));
}

/// The most bytes a run of joins holds at once, with the old block counted while a growth moves:
/// the worst any allocator can do, since a realloc may hold both. `clone_at` clones the game after
/// that many joins, as the fault path does, which resets capacity to the length. A safe measure of
/// what a counting allocator sees, because a global allocator needs `unsafe`, which item 3 forbids.
fn peak_through_joins(fuzz: &ArenaGameFuzz, slots: u32, clone_at: u32) -> u64 {
    let (avatar, _) = ArenaGame::entry_sizes();
    let mut g = fuzz.game().unwrap();
    let mut peak = fuzz.state_mem_bytes(&g);
    for h in 1..=slots {
        if h - 1 == clone_at {
            g = g.clone();
        }
        let before = g.capacities().0;
        g.on_join(PlayerHandle::new(h)).unwrap();
        let held = fuzz.state_mem_bytes(&g);
        let moved = if g.capacities().0 == before {
            0
        } else {
            before
        };
        peak = peak.max(held + (moved * avatar) as u64);
    }
    peak
}

/// Round 2: declared never falls under measured, the move included. Every slot count to 128 and
/// every clone point: 3 x slots, because a growth holds the old block and the doubled one.
#[test]
fn the_declared_memory_holds_through_a_growth_that_moves() {
    for pickups in [0_u32, 1_936] {
        for slots in 0..=128_u32 {
            let fuzz = ArenaGameFuzz {
                options: ArenaOptions {
                    pickups,
                    moving_pickups: true,
                    interest_radius_mm: None,
                },
                slots,
            };
            let declared = fuzz.game().unwrap().max_state_mem_bytes(slots);
            for clone_at in 0..=slots {
                let peak = peak_through_joins(&fuzz, slots, clone_at);
                assert!(
                    peak <= declared,
                    "{pickups} pickups, {slots} slots, clone at {clone_at}: {peak} over {declared}"
                );
            }
        }
    }
}

/// Round 2: the formula exactly, so the floor, the struct's head and the schema's allowance cannot
/// be deleted green. Slots 0 and 1 are under the floor; 2 is its edge's other side.
#[test]
fn the_declared_memory_is_exactly_its_formula() {
    let head = core::mem::size_of::<ArenaGame>() as u64;
    let (avatar, pickup) = ArenaGame::entry_sizes();
    let (avatar, pickup) = (avatar as u64, pickup as u64);
    for (pickups, slots, avatars) in [
        (0_u32, 0_u32, 4_u64),
        (0, 1, 4),
        (0, 2, 6),
        (3, 1, 4),
        (1_936, 64, 192),
    ] {
        let g = ArenaGame::new(ArenaOptions {
            pickups,
            moving_pickups: false,
            interest_radius_mm: None,
        })
        .unwrap();
        assert_eq!(
            g.max_state_mem_bytes(slots),
            head + 256 + avatars * avatar + u64::from(pickups) * pickup,
            "{pickups} pickups, {slots} slots"
        );
    }
    assert_eq!((avatar, pickup), (20, 12), "an entry's size moved");
}

// ---- the honest control sim, and its defects ----

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Defect {
    #[default]
    None,
    /// L1: `equals` says two different inputs are equal.
    InputEqualsLies,
    /// L1: state `Eq` ignores the last byte, which the encoding carries.
    StateEqLoose,
    /// L2: decode changes a byte.
    DecodeWrong,
    /// L2: an input decode returns another value.
    InputDecodeWrong,
    /// L3: decode accepts a byte encode would write otherwise.
    NonCanonical,
    /// L3: the input decoder accepts a padded varint.
    InputNonCanonical,
    /// L4: a refused decode moves the reader.
    RefusalMovesReader,
    /// L4: a decode reads past `max_len`.
    ReadsPastMax,
    /// L5: a merge outside the input's domain.
    MergeNotCanonical,
    /// L5: a merge longer than either operand.
    MergeAmplifies,
    /// L6: writes before it faults.
    PartialOnFault,
    /// L6: writes before it charges.
    PartialOnCeiling,
    /// L7: one byte per call.
    OneBytePerCall,
    /// L7: `More` on the last byte, then an empty `Done`.
    MoreOnLast,
    /// L7: writes more than `max_bytes`.
    OverSlice,
    /// L7: a slice skips a byte.
    SkipsAByte,
    /// L7: ignores the generation.
    IgnoresGeneration,
    /// L7: accepts a call after `Done`.
    NoFinished,
    /// L7: declares a minimum and takes less.
    AcceptsBelowMin,
    /// L7: a refused call adopts the generation.
    RefusalAdopts,
    /// The shadow: a stepped state does not survive its codec.
    StepLeavesDomain,
    /// The shadow: a stepped state round-trips, and its hash moves between two encodings.
    HashMoves,
    /// The step reads a hidden counter.
    NonDeterministicStep,
    /// The charge reads a hidden counter.
    NonDeterministicCharge,
    /// Charges one over the declaration.
    OverDeclared,
    /// Ignores the meter's refusal.
    IgnoresLimit,
    /// An encoding past `max_len`.
    OverMaxLen,
    /// A state bigger in memory than declared.
    OverMem,
    /// A step returns a refusal the fuzz does not provoke.
    RefusesHonestStep,
}

const LEN: usize = 16;

#[derive(Clone, Copy, Debug)]
struct CtlState {
    bytes: [u8; LEN],
    loose: bool,
}

impl PartialEq for CtlState {
    fn eq(&self, o: &Self) -> bool {
        if self.loose {
            self.bytes[..LEN - 1] == o.bytes[..LEN - 1]
        } else {
            self.bytes == o.bytes
        }
    }
}
impl Eq for CtlState {}

#[derive(Debug, Default)]
struct CtlInputCodec(Defect);

impl ItemCodec for CtlInputCodec {
    type Item = u32;

    fn encode(&self, item: &u32, w: &mut Writer<'_>) -> Result<(), CodecError> {
        if *item >= 1 << 28 {
            return Err(CodecError::OutOfRange);
        }
        w.write_var_u32(*item)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u32, CodecError> {
        if self.0 == Defect::InputNonCanonical && r.peek_rest().starts_with(&[0x80, 0x00]) {
            r.read_u8()?;
            r.read_u8()?;
            return Ok(0);
        }
        let mut t = r.clone();
        let v = t.read_var_u32()?;
        if v >= 1 << 28 {
            return Err(CodecError::OutOfRange);
        }
        *r = t;
        Ok(if self.0 == Defect::InputDecodeWrong {
            v ^ 1
        } else {
            v
        })
    }

    fn equals(&self, a: &u32, b: &u32) -> bool {
        self.0 == Defect::InputEqualsLies || a == b
    }
}

#[derive(Debug, Default)]
struct CtlStateCodec(Defect, Cell<u8>);

/// The byte only [`Defect::HashMoves`]'s step writes, which arms its encoding.
const HASH_MOVES_MARK: u8 = 127;

#[derive(Clone, Copy, Debug, Default)]
struct CtlCursor {
    next: u32,
    done_once: bool,
}

const CTL_MIN: NonZeroU32 = NonZeroU32::MIN.saturating_add(3);

impl StateCodec for CtlStateCodec {
    type State = CtlState;
    type Cursor = CtlCursor;

    fn max_len(&self) -> usize {
        if self.0 == Defect::OverMaxLen {
            LEN - 1
        } else {
            LEN
        }
    }

    fn encode(&self, s: &CtlState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        let start = w.len();
        let mut bytes = s.bytes;
        if self.0 == Defect::HashMoves && bytes[5] == HASH_MOVES_MARK {
            self.1.set(self.1.get() ^ 1);
            bytes[LEN - 1] = self.1.get();
        }
        let r = w.write_bytes(&bytes);
        if r.is_err() {
            w.truncate(start)?;
        }
        r
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<CtlState, WireError> {
        let start = r.clone();
        let mut bytes = [0_u8; LEN];
        for b in &mut bytes {
            match r.read_u8() {
                Ok(v) => *b = v,
                Err(e) => {
                    if self.0 != Defect::RefusalMovesReader {
                        *r = start;
                    }
                    return Err(e.into());
                }
            }
        }
        let top_set = bytes.iter().any(|b| *b >= 128);
        match self.0 {
            Defect::NonCanonical => bytes.iter_mut().for_each(|b| *b &= 0x7F),
            Defect::StepLeavesDomain => bytes.iter_mut().for_each(|b| *b &= 0x7F),
            _ if top_set => {
                *r = start;
                return Err(WireError::Codec(CodecError::OutOfRange));
            }
            _ => {}
        }
        if self.0 == Defect::DecodeWrong {
            bytes[3] ^= 1;
        }
        if self.0 == Defect::ReadsPastMax {
            let _ = r.read_u8();
        }
        Ok(CtlState {
            bytes,
            loose: matches!(self.0, Defect::StateEqLoose | Defect::HashMoves),
        })
    }

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        Some(CTL_MIN)
    }

    fn encode_from(
        &self,
        s: &CtlState,
        generation: u64,
        cursor: &mut SliceCursor<CtlCursor>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        let min = match self.0 {
            Defect::AcceptsBelowMin => Some(NonZeroU32::MIN),
            _ => self.min_slice_bytes(),
        };
        let generation = if self.0 == Defect::IgnoresGeneration {
            cursor.generation().unwrap_or(generation)
        } else {
            generation
        };
        if self.0 == Defect::NoFinished && cursor.is_finished() {
            return Ok(Progress::Done);
        }
        if self.0 == Defect::RefusalAdopts && max_bytes < CTL_MIN {
            // Adopts the generation by a real slice of nothing, then refuses.
            let _ = cursor.slice(min, generation, out, CTL_MIN, |_, _, _| Ok(Progress::More));
            return Err(SliceError::SliceTooSmall);
        }
        let defect = self.0;
        cursor.slice(min, generation, out, max_bytes, |c, w, room| match defect {
            Defect::OneBytePerCall => {
                let i = c.next as usize;
                w.write_u8(s.bytes[i]).map_err(SliceError::Codec)?;
                c.next += 1;
                Ok(if c.next as usize == LEN {
                    Progress::Done
                } else {
                    Progress::More
                })
            }
            Defect::MoreOnLast => {
                if c.next as usize == LEN {
                    return Ok(Progress::Done);
                }
                let progress = write_records(
                    &mut c.next,
                    LEN as u32,
                    room,
                    w,
                    |_| Ok(1),
                    |i, w| w.write_u8(s.bytes[i as usize]),
                );
                progress.map(|_| Progress::More)
            }
            Defect::OverSlice => {
                let n = (LEN - c.next as usize).min(room + 1);
                let i = c.next as usize;
                w.write_bytes(&s.bytes[i..i + n])
                    .map_err(SliceError::Codec)?;
                c.next += n as u32;
                Ok(if c.next as usize == LEN {
                    Progress::Done
                } else {
                    Progress::More
                })
            }
            Defect::SkipsAByte => {
                if c.next == 0 && !c.done_once {
                    c.next = 1;
                    c.done_once = true;
                }
                write_records(
                    &mut c.next,
                    LEN as u32,
                    room,
                    w,
                    |_| Ok(1),
                    |i, w| w.write_u8(s.bytes[i as usize]),
                )
            }
            _ => write_records(
                &mut c.next,
                LEN as u32,
                room,
                w,
                |_| Ok(1),
                |i, w| w.write_u8(s.bytes[i as usize]),
            ),
        })
    }
}

#[derive(Debug, Default)]
struct Ctl {
    defect: Defect,
    input: CtlInputCodec,
    state: CtlStateCodec,
    hidden: Cell<u32>,
}

impl Ctl {
    fn new(defect: Defect) -> Self {
        Self {
            defect,
            input: CtlInputCodec(defect),
            state: CtlStateCodec(defect, Cell::new(0)),
            hidden: Cell::new(0),
        }
    }
}

const CTL_WU: u64 = 40;
const FAULT_BYTE: u8 = 13;

impl Simulation for Ctl {
    type Input = u32;
    type State = CtlState;
    type InputCodec = CtlInputCodec;
    type StateCodec = CtlStateCodec;

    fn input_codec(&self) -> &CtlInputCodec {
        &self.input
    }

    fn state_codec(&self) -> &CtlStateCodec {
        &self.state
    }

    fn neutral_input(&self) -> u32 {
        0
    }

    fn merge_inputs(&self, older: &u32, newer: &u32) -> u32 {
        match self.defect {
            Defect::MergeNotCanonical => u32::MAX,
            Defect::MergeAmplifies => ((*older).max(*newer).max(1) << 7) & 0x0FFF_FFFF,
            _ => *newer,
        }
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<CtlState, SimError> {
        let _ = (seed, players);
        Ok(CtlState {
            bytes: [0; LEN],
            loose: matches!(self.defect, Defect::StateEqLoose | Defect::HashMoves),
        })
    }

    fn step(
        &self,
        s: &mut CtlState,
        inputs: &[u32],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let _ = tick;
        if self.defect == Defect::RefusesHonestStep {
            return Err(SimError::Param);
        }
        if self.defect == Defect::PartialOnCeiling {
            s.bytes[1] = (s.bytes[1] + 1) & 0x7F;
        }
        let mut charge = CTL_WU;
        match self.defect {
            Defect::OverDeclared => charge += 1,
            Defect::NonDeterministicCharge => {
                self.hidden.set(self.hidden.get() + 1);
                charge -= u64::from(self.hidden.get() % 2);
            }
            _ => {}
        }
        if self.defect == Defect::IgnoresLimit {
            let _ = meter.charge(charge);
        } else {
            meter.charge(charge)?;
        }
        if s.bytes[0] == FAULT_BYTE {
            if self.defect == Defect::PartialOnFault {
                s.bytes[1] = (s.bytes[1] + 1) & 0x7F;
            }
            return Err(SimError::Overflow);
        }
        let add = inputs.iter().fold(0_u32, |a, i| a.wrapping_add(*i)) as u8;
        for b in &mut s.bytes[1..] {
            *b = b.wrapping_add(add) & 0x7F;
        }
        if self.defect == Defect::NonDeterministicStep {
            self.hidden.set(self.hidden.get() + 1);
            s.bytes[2] = (self.hidden.get() % 100) as u8;
        }
        if self.defect == Defect::StepLeavesDomain {
            s.bytes[4] = 200;
        }
        if self.defect == Defect::HashMoves {
            s.bytes[5] = HASH_MOVES_MARK;
        }
        Ok(())
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        let _ = players;
        CTL_WU
    }

    fn max_state_mem_bytes(&self) -> u64 {
        LEN as u64
    }

    fn sim_id(&self) -> crate::SimId {
        crate::SimId::UNBOUND
    }
}

struct CtlFuzz(Ctl);

impl LockstepFuzz for CtlFuzz {
    type Sim = Ctl;

    fn sim(&self) -> &Ctl {
        &self.0
    }

    fn players(&self) -> PlayerCount {
        pc(3)
    }

    fn state(&self, rng: &mut KitRng) -> Result<CtlState, SimError> {
        let mut bytes = [0_u8; LEN];
        for b in &mut bytes {
            *b = (rng.word() % u32::from(HASH_MOVES_MARK)) as u8;
        }
        if rng.one_in(nz(5)) {
            bytes[0] = FAULT_BYTE;
        }
        Ok(CtlState {
            bytes,
            loose: matches!(self.0.defect, Defect::StateEqLoose | Defect::HashMoves),
        })
    }

    fn input(&self, rng: &mut KitRng) -> u32 {
        match rng.below(nz(3)) {
            0 => rng.below(nz(128)),
            1 => rng.below(nz(1 << 14)),
            _ => rng.below(nz(1 << 28)),
        }
    }

    fn state_mem_bytes(&self, _: &CtlState) -> u64 {
        if self.0.defect == Defect::OverMem {
            LEN as u64 + 1
        } else {
            LEN as u64
        }
    }
}

const SHORT: KitConfig = KitConfig {
    seed: 0xC0DE,
    cases: 400,
    shadow_ticks: 50,
};

fn broken(defect: Defect) -> Law {
    match check_lockstep(&CtlFuzz(Ctl::new(defect)), SHORT) {
        Ok(r) => panic!("{defect:?}: the kit passed it: {r:?}"),
        Err(e) => e.law,
    }
}

#[test]
fn the_honest_control_passes_so_each_defect_below_is_the_cause() {
    let r = check_lockstep(&CtlFuzz(Ctl::new(Defect::None)), SHORT).unwrap();
    assert!(r.faulted_steps > 0 && r.over_ceiling_steps > 0 && r.slices_run > 0);
}

#[test]
fn l1_controls() {
    assert_eq!(broken(Defect::InputEqualsLies), Law::L1);
    assert_eq!(broken(Defect::StateEqLoose), Law::L1);
}

#[test]
fn l2_controls() {
    assert_eq!(broken(Defect::DecodeWrong), Law::L2);
    // An input decoder that returns another value re-encodes to other bytes: L3 sees it first.
    assert_eq!(broken(Defect::InputDecodeWrong), Law::L3);
}

#[test]
fn l3_controls() {
    assert_eq!(broken(Defect::NonCanonical), Law::L3);
    assert_eq!(broken(Defect::InputNonCanonical), Law::L3);
}

#[test]
fn l4_controls() {
    assert_eq!(broken(Defect::RefusalMovesReader), Law::L4);
    assert_eq!(broken(Defect::ReadsPastMax), Law::L4);
}

#[test]
fn l5_controls() {
    assert_eq!(broken(Defect::MergeNotCanonical), Law::L5Canonical);
    assert_eq!(broken(Defect::MergeAmplifies), Law::L5Amplifies);
}

#[test]
fn l6_controls() {
    assert_eq!(broken(Defect::PartialOnFault), Law::L6);
    assert_eq!(broken(Defect::PartialOnCeiling), Law::L6);
}

/// C14 names these two: a 1-byte-per-call codec and a codec that returns `More` on its last.
#[test]
fn l7_named_controls() {
    assert_eq!(broken(Defect::OneBytePerCall), Law::L7ShortMore);
    assert_eq!(broken(Defect::MoreOnLast), Law::L7MoreOnLast);
}

#[test]
fn l7_other_controls() {
    assert_eq!(broken(Defect::OverSlice), Law::L7OverSlice);
    assert_eq!(broken(Defect::SkipsAByte), Law::L7Concat);
    assert_eq!(broken(Defect::IgnoresGeneration), Law::L7Refusal);
    assert_eq!(broken(Defect::NoFinished), Law::L7Refusal);
    assert_eq!(broken(Defect::AcceptsBelowMin), Law::L7Refusal);
    assert_eq!(broken(Defect::RefusalAdopts), Law::L7Refusal);
}

#[test]
fn shadow_control() {
    assert_eq!(broken(Defect::StepLeavesDomain), Law::Shadow);
    assert_eq!(broken(Defect::HashMoves), Law::Shadow);
}

#[test]
fn meter_controls() {
    assert_eq!(broken(Defect::NonDeterministicStep), Law::Deterministic);
    assert_eq!(
        broken(Defect::NonDeterministicCharge),
        Law::MeterDeterministic
    );
    assert_eq!(broken(Defect::OverDeclared), Law::ChargedOverDeclared);
    assert_eq!(broken(Defect::IgnoresLimit), Law::MeterLimit);
}

#[test]
fn declaration_controls() {
    assert_eq!(broken(Defect::OverMaxLen), Law::MaxLen);
    assert_eq!(broken(Defect::OverMem), Law::StateMem);
    assert_eq!(broken(Defect::RefusesHonestStep), Law::UnexpectedError);
}

/// A run that read nothing refuses to report clean.
#[test]
fn a_run_of_no_cases_is_no_coverage() {
    let none = KitConfig {
        seed: 1,
        cases: 0,
        shadow_ticks: 0,
    };
    assert_eq!(
        check_lockstep(&CtlFuzz(Ctl::new(Defect::None)), none)
            .unwrap_err()
            .law,
        Law::NoCoverage
    );
}

// ---- a control game, for the authoritative checks ----

#[derive(Clone, Debug, PartialEq, Eq)]
struct CtlGame {
    defect: GameDefect,
    schema: Schema,
    input: Ignored,
    fields: [i32; 2],
    players: Vec<PlayerHandle>,
    counter: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ignored;

impl ItemCodec for Ignored {
    type Item = u8;

    fn encode(&self, item: &u8, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(*item)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn equals(&self, a: &u8, b: &u8) -> bool {
        a == b
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GameDefect {
    None,
    PartialApply,
    PartialStep,
    OverApply,
    OverStep,
    IgnoresLimit,
    /// Declares its struct and not its players.
    OverMem,
}

impl Authoritative for CtlGame {
    type Input = u8;
    type InputCodec = Ignored;

    fn input_codec(&self) -> &Ignored {
        &self.input
    }

    fn neutral_input(&self) -> u8 {
        0
    }

    fn schema(&self) -> &Schema {
        &self.schema
    }

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.players.push(player);
        Ok(())
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.players.retain(|p| *p != player);
        Ok(())
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &u8,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let _ = (player, ctx);
        if self.defect == GameDefect::PartialApply {
            self.fields[0] = self.fields[0].wrapping_add(1);
        }
        let charge = if self.defect == GameDefect::OverApply {
            5
        } else {
            4
        };
        if self.defect == GameDefect::IgnoresLimit {
            let _ = meter.charge(charge);
        } else {
            meter.charge(charge)?;
        }
        self.fields[1] = self.fields[1].wrapping_add(i32::from(*input));
        Ok(())
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        let _ = tick;
        if self.defect == GameDefect::PartialStep {
            self.fields[0] = self.fields[0].wrapping_add(1);
        }
        let charge = if self.defect == GameDefect::OverStep {
            9
        } else {
            8
        };
        meter.charge(charge)?;
        self.counter = self.counter.wrapping_add(1);
        Ok(())
    }

    fn max_step_wu(&self) -> u64 {
        8
    }

    fn max_apply_input_wu(&self) -> u64 {
        4
    }

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        let head = core::mem::size_of::<Self>() as u64;
        if self.defect == GameDefect::OverMem {
            return head;
        }
        head + (u64::from(slots) * 2).max(4) * 4
    }

    fn sim_id(&self) -> crate::SimId {
        crate::SimId::UNBOUND
    }

    fn input_codec_id(&self) -> &'static str {
        "control"
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        core::iter::once((
            EntityId::new(1),
            EntityRef {
                kind: 1,
                fields: &self.fields,
            },
        ))
    }
}

struct GameFuzz(GameDefect);

impl AuthoritativeFuzz for GameFuzz {
    type Game = CtlGame;

    fn game(&self) -> Result<CtlGame, SimError> {
        Ok(CtlGame {
            defect: self.0,
            schema: Schema::new([(1, FieldCount::new(2)?)])?,
            input: Ignored,
            fields: [0, 0],
            players: Vec::new(),
            counter: 0,
        })
    }

    fn input(&self, rng: &mut KitRng) -> u8 {
        rng.word() as u8
    }

    fn slots(&self) -> u32 {
        16
    }

    fn state_mem_bytes(&self, game: &CtlGame) -> u64 {
        (core::mem::size_of::<CtlGame>() + game.players.capacity() * 4) as u64
    }
}

fn game_broken(d: GameDefect) -> Law {
    match check_authoritative(&GameFuzz(d), SHORT) {
        Ok(r) => panic!("{d:?}: the kit passed it: {r:?}"),
        Err(e) => e.law,
    }
}

#[test]
fn authoritative_controls() {
    check_authoritative(&GameFuzz(GameDefect::None), SHORT).unwrap();
    assert_eq!(game_broken(GameDefect::PartialApply), Law::L6);
    assert_eq!(game_broken(GameDefect::PartialStep), Law::L6);
    assert_eq!(game_broken(GameDefect::OverApply), Law::ChargedOverDeclared);
    assert_eq!(game_broken(GameDefect::OverStep), Law::ChargedOverDeclared);
    assert_eq!(game_broken(GameDefect::IgnoresLimit), Law::MeterLimit);
    assert_eq!(game_broken(GameDefect::OverMem), Law::StateMem);
}

/// C14 › `SliceError`'s codes and the kit's, pinned; a variant added unpinned is a build error.
#[test]
fn the_kit_and_slice_codes_are_in_range_and_distinct() {
    use netcore_base::ErrorCode;
    let laws = [
        Law::L1,
        Law::L2,
        Law::L3,
        Law::L4,
        Law::L5Canonical,
        Law::L5Amplifies,
        Law::L6,
        Law::L7OverSlice,
        Law::L7ShortMore,
        Law::L7MoreOnLast,
        Law::L7Concat,
        Law::L7Refusal,
        Law::Shadow,
        Law::Deterministic,
        Law::MeterDeterministic,
        Law::ChargedOverDeclared,
        Law::MeterLimit,
        Law::MaxLen,
        Law::StateMem,
        Law::UnexpectedError,
        Law::NoCoverage,
    ];
    let codes: Vec<u16> = laws
        .iter()
        .map(|law| KitViolation { law: *law, case: 0 }.code())
        .collect();
    let expect: Vec<u16> = (0x3300..=0x3314).collect();
    assert_eq!(codes, expect);
    assert_eq!(SliceError::SliceTooSmall.code(), 0x3200);
    assert_eq!(SliceError::CursorMismatch.code(), 0x3201);
    assert_eq!(SliceError::Finished.code(), 0x3202);
    assert_eq!(SliceError::Codec(CodecError::OutOfRange).code(), 0x3203);
}

// ---- the slice helpers' guards, direct ----

/// A body that fails after writing takes its bytes back, and the cursor stays where it was.
#[test]
fn a_body_that_fails_writes_nothing_and_moves_nothing() {
    let mut buf = [0_u8; 8];
    let mut w = Writer::new(&mut buf);
    let mut cursor = SliceCursor::<u32>::default();
    let r = cursor.slice(Some(NonZeroU32::MIN), 5, &mut w, nz(8), |c, w, _| {
        *c = 9;
        w.write_u8(1).map_err(SliceError::Codec)?;
        Err(SliceError::CursorMismatch)
    });
    assert_eq!(r, Err(SliceError::CursorMismatch));
    assert_eq!(w.len(), 0, "the writer went back");
    assert_eq!(
        cursor,
        SliceCursor::<u32>::default(),
        "the cursor did not move"
    );
}

/// A record over the room is the typed refusal, not an empty `More`.
#[test]
fn a_first_record_over_the_room_is_refused() {
    let mut buf = [0_u8; 8];
    let mut w = Writer::new(&mut buf);
    let mut next = 0;
    let r = write_records(&mut next, 2, 3, &mut w, |_| Ok(5), |_, w| w.write_u8(1));
    assert_eq!(r, Err(SliceError::SliceTooSmall));
    assert_eq!((w.len(), next), (0, 0));
}

/// A cursor past the state's records means another state: refused, never an empty `Done`.
#[test]
fn a_cursor_past_the_records_is_a_mismatch() {
    let mut buf = [0_u8; 8];
    let mut w = Writer::new(&mut buf);
    let mut next = 2;
    let r = write_records(&mut next, 2, 8, &mut w, |_| Ok(1), |_, w| w.write_u8(1));
    assert_eq!(r, Err(SliceError::CursorMismatch));
    assert_eq!(w.len(), 0);
}

/// Review H: a body that shrinks the writer below its start is refused, never `Ok` with a wrapped
/// count. Only a defective codec does it, so the writer's lost bytes are not recoverable; the
/// cursor still stays where it was.
#[test]
fn a_body_that_shrinks_the_writer_is_refused() {
    let mut buf = [0_u8; 8];
    let mut w = Writer::new(&mut buf);
    w.write_u8(1).unwrap();
    let mut cursor = SliceCursor::<u32>::default();
    let r = cursor.slice(Some(NonZeroU32::MIN), 5, &mut w, nz(4), |_, w, _| {
        w.truncate(0).map_err(SliceError::Codec)?;
        Ok(Progress::More)
    });
    assert_eq!(r, Err(SliceError::Codec(CodecError::OutOfRange)));
    assert_eq!(cursor, SliceCursor::<u32>::default());
}

/// Review H: a count past `u64` writes nothing, as every other refusal.
#[test]
fn a_written_count_past_u64_writes_nothing() {
    let mut buf = [0_u8; 8];
    let mut w = Writer::new(&mut buf);
    let mut cursor = SliceCursor::<u32> {
        written: u64::MAX,
        ..SliceCursor::default()
    };
    let r = cursor.slice(Some(NonZeroU32::MIN), 5, &mut w, nz(4), |_, w, _| {
        w.write_u8(1).map_err(SliceError::Codec)?;
        Ok(Progress::More)
    });
    assert_eq!(r, Err(SliceError::Codec(CodecError::OutOfRange)));
    assert_eq!(w.len(), 0, "the writer went back");
}
