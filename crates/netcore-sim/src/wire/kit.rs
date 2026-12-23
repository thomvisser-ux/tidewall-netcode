//! The determinism kit (docs/m2/CONTRACTS.md C14 › The kit; SPEC §4.2, §4.12; X4): T0, and
//! usable from any crate that holds a sim, so the ballast in netcore-dst runs the same checks.
//!
//! It checks, over a seeded fuzz of states and inputs:
//! - **L1–L5**, the codec laws, for the input codec and the state codec. L5's "never amplifies"
//!   is stated here: a merged input's encoding is no longer than the longer of its two
//!   operands', so folding late inputs cannot grow a row;
//! - **L6**: on any fault or `OverCeiling` the state is exactly as before the call, and any
//!   other error is one the fuzz never provokes;
//! - **L7**: the resumable encode, over random slice sizes;
//! - **the round-trip shadow**: each stepped state is encoded, decoded and compared, and its
//!   hash recomputed;
//! - **the meter's laws**: a charge depends only on the state and the inputs, is at most the
//!   declaration, and the limit binds;
//! - **every declaration**: `max_len`, `max_step_wu`, `max_apply_input_wu`,
//!   `max_state_mem_bytes`.
//!
//! The charge is self-reported, so this catches a declaration that disagrees with the sim's
//! own charging, not a sim that under-charges. The independent check (fuel under wasmi,
//! budgets.md H5) is netcore-dst's.
//!
//! Each check returns [`KitViolation`] naming the law and the case; a failure is a value, so
//! the kit's own controls can require one.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroU32, NonZeroUsize};

use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::hash::fnv1a32;
use netcore_base::rng::Xoshiro128ss;
use netcore_base::runs::ItemCodec;

use crate::authoritative::{Authoritative, InputContext, PlayerHandle};
use crate::meter::Meter;
use crate::simulation::{PlayerCount, SimError, Simulation, Tick};
use crate::wire::{Progress, SliceCursor, SliceError, StateCodec};

/// What the kit checks; each variant is a law or a declaration of C14.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Law {
    /// L1: `a == b` ⇔ equal encodings, and `equals` agrees with `Eq`.
    L1,
    /// L2: decode ∘ encode is the identity, consuming exactly the encoding.
    L2,
    /// L3: every accepted input is canonical.
    L3,
    /// L4: a decode stays within `max_len`, and a refused one leaves the reader unchanged.
    L4,
    /// L5: `neutral_input` and `merge_inputs` results satisfy L1–L3.
    L5Canonical,
    /// L5: `merge_inputs` never amplifies.
    L5Amplifies,
    /// L6: a fault or `OverCeiling` left the state changed.
    L6,
    /// L7: a call wrote more than `max_bytes`.
    L7OverSlice,
    /// L7: a call returning `More` wrote `max_bytes − min_slice_bytes()` bytes or fewer.
    L7ShortMore,
    /// L7: the call that wrote the last byte returned `More`.
    L7MoreOnLast,
    /// L7: the slices do not concatenate to `encode`'s output.
    L7Concat,
    /// L7: a refusal the contract names did not happen, or a refused call changed something.
    L7Refusal,
    /// The shadow: a stepped state did not survive encode and decode, or its hash moved.
    Shadow,
    /// The step is not a function of its state, inputs and tick.
    Deterministic,
    /// A charge differed for the same state and inputs.
    MeterDeterministic,
    /// A charge passed the declaration.
    ChargedOverDeclared,
    /// A charge at or under the limit was refused, or one over it was not.
    MeterLimit,
    /// An encoding passed `max_len`.
    MaxLen,
    /// A state's in-memory size passed `max_state_mem_bytes`.
    StateMem,
    /// A call returned an error the fuzz does not provoke.
    UnexpectedError,
    /// The fuzz exercised nothing: the instrument read no case, so it may not report clean.
    NoCoverage,
}

/// A law the kit saw broken, and the seeded case that broke it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KitViolation {
    /// The broken law.
    pub law: Law,
    /// The fuzz case, for replay with the same seed.
    pub case: u32,
}

impl ErrorCode for KitViolation {
    fn code(&self) -> u16 {
        match self.law {
            Law::L1 => 0x3300,
            Law::L2 => 0x3301,
            Law::L3 => 0x3302,
            Law::L4 => 0x3303,
            Law::L5Canonical => 0x3304,
            Law::L5Amplifies => 0x3305,
            Law::L6 => 0x3306,
            Law::L7OverSlice => 0x3307,
            Law::L7ShortMore => 0x3308,
            Law::L7MoreOnLast => 0x3309,
            Law::L7Concat => 0x330A,
            Law::L7Refusal => 0x330B,
            Law::Shadow => 0x330C,
            Law::Deterministic => 0x330D,
            Law::MeterDeterministic => 0x330E,
            Law::ChargedOverDeclared => 0x330F,
            Law::MeterLimit => 0x3310,
            Law::MaxLen => 0x3311,
            Law::StateMem => 0x3312,
            Law::UnexpectedError => 0x3313,
            Law::NoCoverage => 0x3314,
        }
    }
}

impl fmt::Display for KitViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kit: {:?} broken at case {}", self.law, self.case)
    }
}

impl core::error::Error for KitViolation {}

/// The fuzz's own seeded generator: a thin use of C1's RNG, so a run replays from its seed.
#[derive(Clone, Copy, Debug)]
pub struct KitRng(Xoshiro128ss);

impl KitRng {
    /// A generator from `seed`.
    #[must_use]
    pub fn new(seed: u32) -> Self {
        Self(Xoshiro128ss::seed(seed))
    }

    /// The next word.
    pub fn word(&mut self) -> u32 {
        self.0.next()
    }

    /// A value in `0..n`.
    pub fn below(&mut self, n: NonZeroU32) -> u32 {
        self.0.int(n)
    }

    /// A boolean with chance 1 in `n`.
    pub fn one_in(&mut self, n: NonZeroU32) -> bool {
        self.below(n) == 0
    }

    /// An index into a collection of `len` elements, or `None` on a target whose `usize` is
    /// narrower than a word.
    pub fn index(&mut self, len: NonZeroUsize) -> Option<usize> {
        let word = usize::try_from(self.word()).ok()?;
        word.checked_rem(len.get())
    }
}

/// A non-zero literal; every call here passes one of at least 1.
const fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::MIN.saturating_add(n.wrapping_sub(1))
}

/// How a lockstep sim is fuzzed: its parameters, and how to draw its states and inputs. A
/// state drawn here may be one no honest run reaches: a decoded state is untrusted (C14).
pub trait LockstepFuzz {
    /// The sim under test.
    type Sim: Simulation;

    /// The sim.
    fn sim(&self) -> &Self::Sim;

    /// The players of a session (its inputs per step).
    fn players(&self) -> PlayerCount;

    /// A state, for `self.players()`. A faulting one is welcome: L6 needs them.
    ///
    /// # Errors
    /// The sim's refusal to build it, which fails the run as [`Law::UnexpectedError`].
    fn state(&self, rng: &mut KitRng) -> Result<<Self::Sim as Simulation>::State, SimError>;

    /// An input.
    fn input(&self, rng: &mut KitRng) -> <Self::Sim as Simulation>::Input;

    /// The state's size in memory, for the `max_state_mem_bytes` declaration: a measure from
    /// outside the sim, which declares the bound and is not asked to report the size.
    fn state_mem_bytes(&self, state: &<Self::Sim as Simulation>::State) -> u64;
}

/// How an authoritative game is fuzzed.
pub trait AuthoritativeFuzz {
    /// The game under test.
    type Game: Authoritative + Clone + Eq;

    /// A game with no players, ready to take joins.
    ///
    /// # Errors
    /// The game's refusal of its parameters, which fails the run as [`Law::UnexpectedError`].
    fn game(&self) -> Result<Self::Game, SimError>;

    /// An input.
    fn input(&self, rng: &mut KitRng) -> <Self::Game as Authoritative>::Input;

    /// The most players the fuzz holds at once, for the `max_state_mem_bytes` declaration.
    fn slots(&self) -> u32;

    /// The game's size in memory, by capacity: a measure from outside the game, which declares
    /// the bound and is not asked to report the size.
    fn state_mem_bytes(&self, game: &Self::Game) -> u64;
}

/// A kit run's size and seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KitConfig {
    /// The seed.
    pub seed: u32,
    /// Fuzz cases.
    pub cases: u32,
    /// Ticks in the honest run the shadow also walks.
    pub shadow_ticks: u32,
}

/// What a run exercised: the denominators a verdict must state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KitReport {
    /// Fuzz cases run.
    pub cases: u32,
    /// Steps that succeeded.
    pub clean_steps: u32,
    /// Steps that faulted, and so tested L6 against a fault.
    pub faulted_steps: u32,
    /// Steps stopped by a limit, and so tested L6 against `OverCeiling`.
    pub over_ceiling_steps: u32,
    /// Mutated encodings a decoder accepted, and so tested L3.
    pub accepted_mutants: u32,
    /// Mutated encodings a decoder refused.
    pub refused_mutants: u32,
    /// Resumable encodes run to `Done`.
    pub slices_run: u32,
    /// The largest charge seen.
    pub max_charged: u64,
    /// The most players a game held at once.
    pub peak_players: u32,
}

fn v<T>(law: Law, case: u32) -> Result<T, KitViolation> {
    Err(KitViolation { law, case })
}

fn usize_u64(n: usize, case: u32) -> Result<u64, KitViolation> {
    u64::try_from(n).map_err(|_| KitViolation {
        law: Law::MaxLen,
        case,
    })
}

/// `n + 1`, for counters that a run of `u32` cases cannot pass.
const fn bump(n: &mut u32) {
    *n = n.wrapping_add(1);
}

/// An item's encoding.
fn encode_item<C: ItemCodec>(c: &C, item: &C::Item) -> Result<Vec<u8>, CodecError> {
    let mut buf = vec![0_u8; 256];
    let mut w = Writer::new(&mut buf);
    c.encode(item, &mut w)?;
    Ok(w.written()?.to_vec())
}

/// Checks L1–L3 for one input, and its agreement with `other` for L1.
fn input_laws<C>(c: &C, a: &C::Item, b: &C::Item, law: Law, case: u32) -> Result<(), KitViolation>
where
    C: ItemCodec,
    C::Item: Eq,
{
    let bad = |l: Law| KitViolation {
        law: if matches!(law, Law::L5Canonical) {
            law
        } else {
            l
        },
        case,
    };
    let ea = encode_item(c, a).map_err(|_| bad(Law::L2))?;
    let eb = encode_item(c, b).map_err(|_| bad(Law::L2))?;
    if (a == b) != (ea == eb) || c.equals(a, b) != (a == b) {
        return Err(bad(Law::L1));
    }
    let mut r = Reader::new(&ea);
    let back = c.decode(&mut r).map_err(|_| bad(Law::L2))?;
    if back != *a || !r.is_empty() {
        return Err(bad(Law::L2));
    }
    let again = encode_item(c, &back).map_err(|_| bad(Law::L3))?;
    if again != ea {
        return Err(bad(Law::L3));
    }
    Ok(())
}

/// Every byte value, and random short strings, through the input decoder: L3 and L4.
fn input_decoder_laws<C>(c: &C, rng: &mut KitRng, cases: u32) -> Result<(), KitViolation>
where
    C: ItemCodec,
    C::Item: Eq,
{
    let mut accepted = 0_u32;
    for case in 0..cases.wrapping_add(256) {
        let bytes: Vec<u8> = match u8::try_from(case) {
            Ok(b) => vec![b],
            Err(_) => {
                let len = rng.below(nz(9));
                // Half from the bytes a varint's edges are made of: uniform bytes rarely spell a
                // padded or overlong encoding.
                let edges = [0x00, 0x01, 0x7F, 0x80, 0xFF];
                (0..len)
                    .map(|_| {
                        let word = rng.word().to_le_bytes();
                        if word[1] & 1 == 0 {
                            word[0]
                        } else {
                            edges
                                .iter()
                                .cycle()
                                .nth(usize::from(word[2]))
                                .map_or(word[0], |b| *b)
                        }
                    })
                    .collect()
            }
        };
        let mut r = Reader::new(&bytes);
        match c.decode(&mut r) {
            Ok(item) => {
                bump(&mut accepted);
                let used = r.position();
                let again =
                    encode_item(c, &item).map_err(|_| KitViolation { law: Law::L3, case })?;
                if bytes.get(..used) != Some(again.as_slice()) {
                    return v(Law::L3, case);
                }
            }
            Err(_) => {
                if r.position() != 0 {
                    return v(Law::L4, case);
                }
            }
        }
    }
    if accepted == 0 {
        return v(Law::NoCoverage, 0);
    }
    Ok(())
}

fn encode_state<C: StateCodec>(c: &C, s: &C::State, case: u32) -> Result<Vec<u8>, KitViolation> {
    let mut buf = vec![0_u8; c.max_len()];
    let mut w = Writer::new(&mut buf);
    // An encoding past max_len cannot fit this buffer, and that is the declaration broken.
    c.encode(s, &mut w).map_err(|_| KitViolation {
        law: Law::MaxLen,
        case,
    })?;
    let out = w.written().map_err(|_| KitViolation {
        law: Law::MaxLen,
        case,
    })?;
    Ok(out.to_vec())
}

/// L1–L4 for one state and one mutated copy of its encoding.
fn state_laws<C>(
    c: &C,
    s: &C::State,
    rng: &mut KitRng,
    report: &mut KitReport,
    case: u32,
) -> Result<(), KitViolation>
where
    C: StateCodec,
    C::State: Eq,
{
    let bytes = encode_state(c, s, case)?;
    let mut r = Reader::new(&bytes);
    let Ok(back) = c.decode(&mut r) else {
        return v(Law::L2, case);
    };
    if back != *s || !r.is_empty() {
        return v(Law::L2, case);
    }
    if encode_state(c, &back, case)? != bytes {
        return v(Law::L1, case);
    }
    // A mutant: flips, a truncation or an extension.
    let mut m = bytes.clone();
    if let Some(len) = NonZeroUsize::new(m.len()) {
        for _ in 0..=rng.below(nz(3)) {
            let bit = 1_u8.wrapping_shl(rng.below(nz(8)));
            if let Some(b) = rng.index(len).and_then(|i| m.get_mut(i)) {
                *b ^= bit;
            }
        }
        if rng.one_in(nz(4)) {
            if let Some(i) = rng.index(len) {
                m.truncate(i);
            }
        } else if rng.one_in(nz(4)) {
            m.push(rng.word().to_le_bytes()[0]);
        }
    }
    let mut r = Reader::new(&m);
    match c.decode(&mut r) {
        Ok(ms) => {
            bump(&mut report.accepted_mutants);
            let used = r.position();
            if used > c.max_len() {
                return v(Law::L4, case);
            }
            let re = encode_state(c, &ms, case)?;
            if m.get(..used) != Some(re.as_slice()) {
                return v(Law::L3, case);
            }
            // L1 both ways: a different encoding is a different state, and the reverse.
            if (ms == *s) != (re == bytes) {
                return v(Law::L1, case);
            }
        }
        Err(_) => {
            bump(&mut report.refused_mutants);
            if r.position() != 0 {
                return v(Law::L4, case);
            }
        }
    }
    // L4's length half, from the other side: more bytes than max_len never read past it.
    let mut long = bytes;
    // max_len is a buffer this process just allocated, so adding 16 cannot pass usize.
    long.resize(c.max_len().wrapping_add(16), 0);
    let mut r = Reader::new(&long);
    if c.decode(&mut r).is_ok() && r.position() > c.max_len() {
        return v(Law::L4, case);
    }
    Ok(())
}

/// L7 for one state and one `max_bytes`.
fn slice_once<C: StateCodec>(
    c: &C,
    s: &C::State,
    whole: &[u8],
    min: NonZeroU32,
    m: NonZeroU32,
    generation: u64,
    case: u32,
) -> Result<(), KitViolation> {
    let room = usize::try_from(m.get()).map_err(|_| KitViolation {
        law: Law::L7OverSlice,
        case,
    })?;
    let min64 = u64::from(min.get());
    let m64 = u64::from(m.get());
    // L7's bound on calls, ⌈max_len ÷ (m − min + 1)⌉, follows from what this loop checks: every
    // `More` writes more than m − min, and `More` on the last byte is refused. So the loop ends.
    let mut cursor = SliceCursor::<C::Cursor>::default();
    let mut out: Vec<u8> = Vec::new();
    // Past `room`, so a codec that overwrites its slice is seen doing it. room < 2³² on every
    // target that allocated it, and 64 more cannot pass usize.
    let mut buf = vec![0_u8; room.wrapping_add(64)];
    loop {
        let mut w = Writer::new(&mut buf);
        let Ok(progress) = c.encode_from(s, generation, &mut cursor, &mut w, m) else {
            return v(Law::L7Refusal, case);
        };
        let wrote = w.written().map_err(|_| KitViolation {
            law: Law::L7OverSlice,
            case,
        })?;
        if wrote.len() > room {
            return v(Law::L7OverSlice, case);
        }
        out.extend_from_slice(wrote);
        match progress {
            Progress::More => {
                if out.len() >= whole.len() {
                    return v(Law::L7MoreOnLast, case);
                }
                if usize_u64(wrote.len(), case)? <= m64.wrapping_sub(min64) {
                    return v(Law::L7ShortMore, case);
                }
            }
            Progress::Done => break,
        }
    }
    if out != whole {
        return v(Law::L7Concat, case);
    }
    if cursor.written() != usize_u64(whole.len(), case)? || !cursor.is_finished() {
        return v(Law::L7Refusal, case);
    }
    // After Done: `Finished`, writing nothing, the cursor unchanged.
    let mut w = Writer::new(&mut buf);
    if c.encode_from(s, generation, &mut cursor, &mut w, m) != Err(SliceError::Finished)
        || !w.is_empty()
    {
        return v(Law::L7Refusal, case);
    }
    Ok(())
}

/// L7's refusals: a slice below the minimum, a cursor of another generation, a writer with no
/// room, each writing nothing and leaving the cursor as it was. A fresh cursor refused does not
/// adopt the refused call's generation.
fn slice_refusals<C: StateCodec>(
    c: &C,
    s: &C::State,
    min: NonZeroU32,
    case: u32,
) -> Result<(), KitViolation> {
    let room = usize::try_from(min.get()).map_err(|_| KitViolation {
        law: Law::L7Refusal,
        case,
    })?;
    let mut buf = vec![0_u8; room];
    if let Some(below) = NonZeroU32::new(min.get().wrapping_sub(1)) {
        let mut cursor = SliceCursor::<C::Cursor>::default();
        let mut w = Writer::new(&mut buf);
        if c.encode_from(s, 7, &mut cursor, &mut w, below) != Err(SliceError::SliceTooSmall)
            || !w.is_empty()
            || cursor.generation().is_some()
            || cursor.written() != 0
        {
            return v(Law::L7Refusal, case);
        }
    }
    // A full writer: the typed refusal, not a short slice.
    let mut empty = [0_u8; 0];
    let mut cursor = SliceCursor::<C::Cursor>::default();
    let mut w = Writer::new(&mut empty);
    if !matches!(
        c.encode_from(s, 7, &mut cursor, &mut w, min),
        Err(SliceError::Codec(_))
    ) || cursor.generation().is_some()
    {
        return v(Law::L7Refusal, case);
    }
    // A writer one byte short of `max_bytes`: refused whole, not a slice that fits by luck.
    let mut short = vec![0_u8; room];
    let mut cursor = SliceCursor::<C::Cursor>::default();
    let mut w = Writer::new(&mut short);
    let over = min.checked_add(1).ok_or(KitViolation {
        law: Law::L7Refusal,
        case,
    })?;
    if !matches!(
        c.encode_from(s, 7, &mut cursor, &mut w, over),
        Err(SliceError::Codec(CodecError::BufferTooSmall))
    ) || !w.is_empty()
        || cursor.generation().is_some()
    {
        return v(Law::L7Refusal, case);
    }
    // Another generation, on a cursor that has started.
    let mut cursor = SliceCursor::<C::Cursor>::default();
    let mut w = Writer::new(&mut buf);
    if c.encode_from(s, 7, &mut cursor, &mut w, min).is_err() {
        return v(Law::L7Refusal, case);
    }
    if cursor.is_finished() {
        return Ok(());
    }
    let written = cursor.written();
    let mut w = Writer::new(&mut buf);
    if c.encode_from(s, 8, &mut cursor, &mut w, min) != Err(SliceError::CursorMismatch)
        || !w.is_empty()
        || cursor.written() != written
    {
        return v(Law::L7Refusal, case);
    }
    Ok(())
}

/// L7 over random slice sizes, at the minimum, and over the whole encoding.
fn slice_laws<C: StateCodec>(
    c: &C,
    s: &C::State,
    rng: &mut KitRng,
    report: &mut KitReport,
    case: u32,
) -> Result<(), KitViolation> {
    let Some(min) = c.min_slice_bytes() else {
        // A codec that cannot slice says so, and refuses, typed.
        let mut buf = [0_u8; 64];
        let mut cursor = SliceCursor::<C::Cursor>::default();
        let mut w = Writer::new(&mut buf);
        return if c.encode_from(s, 0, &mut cursor, &mut w, NonZeroU32::MIN)
            == Err(SliceError::SliceTooSmall)
        {
            Ok(())
        } else {
            v(Law::L7Refusal, case)
        };
    };
    let whole = encode_state(c, s, case)?;
    let span = u32::try_from(c.max_len())
        .ok()
        .and_then(|l| l.checked_add(8))
        .and_then(NonZeroU32::new)
        .ok_or(KitViolation {
            law: Law::MaxLen,
            case,
        })?;
    let extra = rng.below(span);
    let random = min.checked_add(extra).ok_or(KitViolation {
        law: Law::L7OverSlice,
        case,
    })?;
    let near = min.checked_add(rng.below(nz(32))).ok_or(KitViolation {
        law: Law::L7OverSlice,
        case,
    })?;
    let generation = u64::from(rng.word());
    for m in [min, near, random] {
        slice_once(c, s, &whole, min, m, generation, case)?;
        bump(&mut report.slices_run);
    }
    slice_refusals(c, s, min, case)
}

/// Checks a `step`'s outcome at both ends: the charge against the declaration, its
/// determinism, the limit at the charge and just under it, and L6 on every error.
fn step_laws<S: Simulation>(
    sim: &S,
    s: &S::State,
    inputs: &[S::Input],
    tick: Tick,
    players: PlayerCount,
    report: &mut KitReport,
    case: u32,
) -> Result<Option<S::State>, KitViolation> {
    let declared = sim.max_step_wu(players);
    let mut a = s.clone();
    let mut ma = Meter::new(u64::MAX);
    let ra = sim.step(&mut a, inputs, tick, &mut ma);
    let mut b = s.clone();
    let mut mb = Meter::new(u64::MAX);
    let rb = sim.step(&mut b, inputs, tick, &mut mb);
    if ra != rb || a != b {
        return v(Law::Deterministic, case);
    }
    if ma.charged() != mb.charged() {
        return v(Law::MeterDeterministic, case);
    }
    if ma.charged() > declared {
        return v(Law::ChargedOverDeclared, case);
    }
    report.max_charged = report.max_charged.max(ma.charged());
    if let Err(e) = ra {
        if !e.is_fault() {
            return v(Law::UnexpectedError, case);
        }
        if a != *s {
            return v(Law::L6, case);
        }
        bump(&mut report.faulted_steps);
        return Ok(None);
    }
    bump(&mut report.clean_steps);
    // At exactly its charge the step runs and reaches the same state.
    let mut c = s.clone();
    let mut mc = Meter::new(ma.charged());
    if sim.step(&mut c, inputs, tick, &mut mc).is_err() || c != a {
        return v(Law::MeterLimit, case);
    }
    // Just under: OverCeiling, and the state exactly as before.
    if let Some(under) = ma.charged().checked_sub(1) {
        let mut d = s.clone();
        let mut md = Meter::new(under);
        if sim.step(&mut d, inputs, tick, &mut md) != Err(SimError::OverCeiling) {
            return v(Law::MeterLimit, case);
        }
        if d != *s {
            return v(Law::L6, case);
        }
        bump(&mut report.over_ceiling_steps);
    }
    Ok(Some(a))
}

/// The shadow: `s` encoded, decoded and compared, and its hash recomputed from the decoded
/// copy. Returns the hash.
fn shadow<C>(c: &C, s: &C::State, case: u32) -> Result<u32, KitViolation>
where
    C: StateCodec,
    C::State: Eq,
{
    let bytes = encode_state(c, s, case)?;
    let hash = fnv1a32(&bytes);
    let mut r = Reader::new(&bytes);
    let Ok(back) = c.decode(&mut r) else {
        return v(Law::Shadow, case);
    };
    if back != *s || !r.is_empty() {
        return v(Law::Shadow, case);
    }
    if fnv1a32(&encode_state(c, &back, case)?) != hash {
        return v(Law::Shadow, case);
    }
    Ok(hash)
}

fn fuzz_tick(rng: &mut KitRng) -> Result<Tick, SimError> {
    Tick::new(rng.word().min(Tick::MAX.get()))
}

/// Every kit law for one lockstep sim. Fails on the first broken law; on success the report
/// holds the denominators, and a run that faulted nothing or sliced nothing is still clean
/// only if the sim cannot fault, which the caller asserts from the report.
///
/// # Errors
/// The [`KitViolation`] that names the law and the case.
pub fn check_lockstep<F: LockstepFuzz>(
    fuzz: &F,
    config: KitConfig,
) -> Result<KitReport, KitViolation> {
    let sim = fuzz.sim();
    let players = fuzz.players();
    let mut report = KitReport::default();
    let mut rng = KitRng::new(config.seed);
    let codec = sim.state_codec();
    let inputs_codec = sim.input_codec();
    input_decoder_laws(inputs_codec, &mut rng, config.cases)?;
    let neutral = sim.neutral_input();
    input_laws(inputs_codec, &neutral, &neutral, Law::L5Canonical, 0)?;
    let mut prev_state: Option<<F::Sim as Simulation>::State> = None;
    for case in 0..config.cases {
        bump(&mut report.cases);
        let s = fuzz.state(&mut rng).map_err(|_| KitViolation {
            law: Law::UnexpectedError,
            case,
        })?;
        if fuzz.state_mem_bytes(&s) > sim.max_state_mem_bytes() {
            return v(Law::StateMem, case);
        }
        state_laws(codec, &s, &mut rng, &mut report, case)?;
        // L1 between unrelated states, both ways.
        if let Some(p) = &prev_state
            && (*p == s) != (encode_state(codec, p, case)? == encode_state(codec, &s, case)?)
        {
            return v(Law::L1, case);
        }
        slice_laws(codec, &s, &mut rng, &mut report, case)?;
        let n = usize::from(players.get());
        let inputs: Vec<_> = (0..n).map(|_| fuzz.input(&mut rng)).collect();
        for pair in inputs.windows(2) {
            let [a, b] = pair else { continue };
            input_laws(inputs_codec, a, b, Law::L1, case)?;
            let merged = sim.merge_inputs(a, b);
            input_laws(inputs_codec, &merged, a, Law::L5Canonical, case)?;
            let (Ok(em), Ok(ea), Ok(eb)) = (
                encode_item(inputs_codec, &merged),
                encode_item(inputs_codec, a),
                encode_item(inputs_codec, b),
            ) else {
                return v(Law::L5Canonical, case);
            };
            if em.len() > ea.len().max(eb.len()) {
                return v(Law::L5Amplifies, case);
            }
        }
        let tick = fuzz_tick(&mut rng).map_err(|_| KitViolation {
            law: Law::UnexpectedError,
            case,
        })?;
        if let Some(next) = step_laws(sim, &s, &inputs, tick, players, &mut report, case)? {
            shadow(codec, &next, case)?;
            if fuzz.state_mem_bytes(&next) > sim.max_state_mem_bytes() {
                return v(Law::StateMem, case);
            }
        }
        prev_state = Some(s);
    }
    // An honest run from `create`: the shadow at every tick.
    let mut s = sim.create(config.seed, players).map_err(|_| KitViolation {
        law: Law::UnexpectedError,
        case: 0,
    })?;
    let n = usize::from(players.get());
    let mut tick = Tick::ZERO;
    for t in 0..config.shadow_ticks {
        let inputs: Vec<_> = (0..n).map(|_| fuzz.input(&mut rng)).collect();
        let Some(next) = step_laws(sim, &s, &inputs, tick, players, &mut report, t)? else {
            return v(Law::UnexpectedError, t);
        };
        s = next;
        shadow(codec, &s, t)?;
        tick = tick.next().map_err(|_| KitViolation {
            law: Law::UnexpectedError,
            case: t,
        })?;
    }
    if report.cases == 0 || report.clean_steps == 0 {
        return v(Law::NoCoverage, 0);
    }
    Ok(report)
}

fn ctx(tick: Tick, repeated: bool) -> InputContext {
    InputContext {
        tick,
        view_tick_256: 0,
        repeated,
    }
}

/// `apply_input`'s or `step`'s laws, given the call as a closure over a game and a meter.
fn call_laws<G, F>(
    game: &mut G,
    declared: u64,
    report: &mut KitReport,
    case: u32,
    mut call: F,
) -> Result<(), KitViolation>
where
    G: Clone + Eq,
    F: FnMut(&mut G, &mut Meter) -> Result<(), SimError>,
{
    let before = game.clone();
    let mut a = before.clone();
    let mut ma = Meter::new(u64::MAX);
    let ra = call(&mut a, &mut ma);
    let mut b = before.clone();
    let mut mb = Meter::new(u64::MAX);
    let rb = call(&mut b, &mut mb);
    if ra != rb || a != b {
        return v(Law::Deterministic, case);
    }
    if ma.charged() != mb.charged() {
        return v(Law::MeterDeterministic, case);
    }
    if ma.charged() > declared {
        return v(Law::ChargedOverDeclared, case);
    }
    report.max_charged = report.max_charged.max(ma.charged());
    if let Err(e) = ra {
        if !e.is_fault() {
            return v(Law::UnexpectedError, case);
        }
        if a != before {
            return v(Law::L6, case);
        }
        bump(&mut report.faulted_steps);
        return Ok(());
    }
    bump(&mut report.clean_steps);
    if let Some(under) = ma.charged().checked_sub(1) {
        let mut d = before.clone();
        let mut md = Meter::new(under);
        if call(&mut d, &mut md) != Err(SimError::OverCeiling) {
            return v(Law::MeterLimit, case);
        }
        if d != before {
            return v(Law::L6, case);
        }
        bump(&mut report.over_ceiling_steps);
    }
    let mut c = before;
    let mut mc = Meter::new(ma.charged());
    if call(&mut c, &mut mc).is_err() || c != a {
        return v(Law::MeterLimit, case);
    }
    *game = a;
    Ok(())
}

/// A digest of a game's world, for the twin comparison and the wasm32 leg: each entity's id,
/// kind and fields, little-endian, through FNV-1a.
#[must_use]
pub fn world_hash<G: Authoritative>(game: &G) -> u32 {
    let mut bytes: Vec<u8> = Vec::new();
    for (id, e) in game.entities() {
        bytes.extend_from_slice(&id.get().to_le_bytes());
        bytes.extend_from_slice(&e.kind.to_le_bytes());
        for f in e.fields {
            bytes.extend_from_slice(&f.to_le_bytes());
        }
    }
    fnv1a32(&bytes)
}

/// Every kit law for one authoritative game: L1–L3 and L5 for its input codec, L6 and the
/// meter's laws for `apply_input` and `step`, over a fuzz of joins, leaves, inputs and ticks.
/// A game has no state codec, so L4's state half and L7 do not apply; its shadow is a twin fed
/// the same calls, whose world must match at every tick.
///
/// # Errors
/// The [`KitViolation`] that names the law and the case.
pub fn check_authoritative<F: AuthoritativeFuzz>(
    fuzz: &F,
    config: KitConfig,
) -> Result<KitReport, KitViolation> {
    let mut report = KitReport::default();
    let mut rng = KitRng::new(config.seed);
    let refused = |_| KitViolation {
        law: Law::UnexpectedError,
        case: 0,
    };
    let mut game = fuzz.game().map_err(refused)?;
    let mut twin = game.clone();
    let codec_game = game.clone();
    let codec = codec_game.input_codec();
    input_decoder_laws(codec, &mut rng, config.cases)?;
    let neutral = codec_game.neutral_input();
    input_laws(codec, &neutral, &neutral, Law::L5Canonical, 0)?;
    let mut joined: Vec<PlayerHandle> = Vec::new();
    let mut next_handle = 1_u32;
    let mut tick = Tick::ZERO;
    let slots = fuzz.slots();
    let step_declared = game.max_step_wu();
    let apply_declared = game.max_apply_input_wu();
    for case in 0..config.cases {
        bump(&mut report.cases);
        let (a, b) = (fuzz.input(&mut rng), fuzz.input(&mut rng));
        input_laws(codec, &a, &b, Law::L1, case)?;
        match rng.below(nz(8)) {
            0 | 1 if u32::try_from(joined.len()).is_ok_and(|n| n < slots) => {
                let h = PlayerHandle::new(next_handle);
                next_handle = next_handle.wrapping_add(1);
                let (ga, tb) = (game.on_join(h), twin.on_join(h));
                if ga.is_err() || tb.is_err() {
                    return v(Law::UnexpectedError, case);
                }
                joined.push(h);
                let held = u32::try_from(joined.len()).map_err(|_| KitViolation {
                    law: Law::UnexpectedError,
                    case,
                })?;
                report.peak_players = report.peak_players.max(held);
            }
            2 if joined.len() > 4 => {
                let Some(len) = NonZeroUsize::new(joined.len()) else {
                    return v(Law::NoCoverage, case);
                };
                let Some(i) = rng.index(len) else {
                    return v(Law::NoCoverage, case);
                };
                let h = joined.remove(i);
                if game.on_leave(h).is_err() || twin.on_leave(h).is_err() {
                    return v(Law::UnexpectedError, case);
                }
            }
            3..=5 => {
                let Some(len) = NonZeroUsize::new(joined.len()) else {
                    continue;
                };
                let Some(h) = rng.index(len).and_then(|i| joined.get(i).copied()) else {
                    return v(Law::UnexpectedError, case);
                };
                let context = ctx(tick, rng.one_in(nz(4)));
                call_laws(&mut game, apply_declared, &mut report, case, |g, m| {
                    g.apply_input(h, &a, context, m)
                })?;
                // A fault leaves both unchanged; the comparison below sees any difference.
                let _ = twin.apply_input(h, &a, context, &mut Meter::new(u64::MAX));
            }
            _ => {
                call_laws(&mut game, step_declared, &mut report, case, |g, m| {
                    g.step(tick, m)
                })?;
                let _ = twin.step(tick, &mut Meter::new(u64::MAX));
                tick = tick.next().map_err(|_| KitViolation {
                    law: Law::UnexpectedError,
                    case,
                })?;
            }
        }
        if world_hash(&game) != world_hash(&twin) || game != twin {
            return v(Law::Shadow, case);
        }
        if fuzz.state_mem_bytes(&game) > game.max_state_mem_bytes(slots) {
            return v(Law::StateMem, case);
        }
    }
    if report.cases == 0 || report.clean_steps == 0 {
        return v(Law::NoCoverage, 0);
    }
    Ok(report)
}

/// The arena's fuzz, the tictactoe's and the replicated game's.
pub mod sims {
    use alloc::vec::Vec;

    use netcore_base::fixed::Fx;
    use netcore_base::rng::Xoshiro128ss;

    use super::{AuthoritativeFuzz, KitRng, LockstepFuzz, nz};
    use crate::arena::{Arena, ArenaInput, ArenaPlayer, ArenaState, Axis};
    use crate::arena_replicated::{ArenaGame, ArenaOptions};
    use crate::simulation::{PlayerCount, SimError};
    use crate::tictactoe::{Cell, Mark, Outcome, TicTacToe, TicTacToeInput, TicTacToeState, Turn};

    /// An arena input from its byte's three fields.
    #[must_use]
    pub fn arena_input(rng: &mut KitRng) -> ArenaInput {
        let axis = |n: u32| match n {
            0 => Axis::Neg,
            1 => Axis::Zero,
            _ => Axis::Pos,
        };
        ArenaInput {
            dx: axis(rng.below(nz(3))),
            dy: axis(rng.below(nz(3))),
            boost: rng.one_in(nz(2)),
        }
    }

    /// An `i32` that is often in an honest range and sometimes at an edge, where faults live.
    fn wild(rng: &mut KitRng) -> i32 {
        match rng.below(nz(6)) {
            0 => i32::MAX,
            1 => i32::MIN,
            2 => rng.word().cast_signed(),
            _ => Fx::from_int(rng.below(nz(100)).cast_signed()).0,
        }
    }

    /// An arena state of `n` players, hostile in about a third of its fields.
    ///
    /// # Errors
    /// [`SimError::PlayerCount`] above 32.
    pub fn arena_state(rng: &mut KitRng, n: u8) -> Result<ArenaState, SimError> {
        let players: Vec<ArenaPlayer> = (0..n)
            .map(|_| ArenaPlayer {
                x: Fx(wild(rng)),
                y: Fx(wild(rng)),
                vx: Fx(wild(rng)),
                vy: Fx(wild(rng)),
                score: match rng.below(nz(4)) {
                    0 => u32::MAX,
                    1 => rng.word(),
                    _ => rng.below(nz(1000)),
                },
            })
            .collect();
        let rng_state = Xoshiro128ss {
            s: [rng.word(), rng.word(), rng.word(), rng.word()],
        };
        ArenaState::new(rng_state, Fx(wild(rng)), Fx(wild(rng)), players)
    }

    /// The lockstep arena's fuzz at `players`.
    #[derive(Clone, Copy, Debug)]
    pub struct ArenaFuzz {
        /// The sim.
        pub sim: Arena,
        /// The session's players.
        pub players: PlayerCount,
    }

    impl LockstepFuzz for ArenaFuzz {
        type Sim = Arena;

        fn sim(&self) -> &Arena {
            &self.sim
        }

        fn players(&self) -> PlayerCount {
            self.players
        }

        fn state(&self, rng: &mut KitRng) -> Result<ArenaState, SimError> {
            arena_state(rng, self.players.get())
        }

        fn input(&self, rng: &mut KitRng) -> ArenaInput {
            arena_input(rng)
        }

        fn state_mem_bytes(&self, state: &ArenaState) -> u64 {
            let head = core::mem::size_of::<ArenaState>();
            let each = core::mem::size_of::<ArenaPlayer>();
            // At most 32 players of a few dozen bytes: nothing wraps.
            head.wrapping_add(each.wrapping_mul(state.players().len())) as u64
        }
    }

    /// Tictactoe's fuzz: every field over its whole domain, so finished and impossible boards
    /// are in it (a decoded state is untrusted).
    #[derive(Clone, Copy, Debug)]
    pub struct TicTacToeFuzz {
        /// The sim.
        pub sim: TicTacToe,
        /// The game's two players.
        pub players: PlayerCount,
    }

    impl LockstepFuzz for TicTacToeFuzz {
        type Sim = TicTacToe;

        fn sim(&self) -> &TicTacToe {
            &self.sim
        }

        fn players(&self) -> PlayerCount {
            self.players
        }

        fn state(&self, rng: &mut KitRng) -> Result<TicTacToeState, SimError> {
            let mut s = TicTacToeState::default();
            for m in &mut s.board {
                *m = match rng.below(nz(3)) {
                    0 => Mark::Empty,
                    1 => Mark::X,
                    _ => Mark::O,
                };
            }
            s.turn = if rng.one_in(nz(2)) { Turn::X } else { Turn::O };
            s.outcome = match rng.below(nz(6)) {
                0 => Outcome::WonX,
                1 => Outcome::WonO,
                2 => Outcome::Draw,
                _ => Outcome::InProgress,
            };
            Ok(s)
        }

        fn input(&self, rng: &mut KitRng) -> TicTacToeInput {
            TicTacToeInput {
                cell: u8::try_from(rng.below(nz(10))).ok().and_then(Cell::new),
            }
        }

        fn state_mem_bytes(&self, state: &TicTacToeState) -> u64 {
            let _ = state;
            core::mem::size_of::<TicTacToeState>() as u64
        }
    }

    /// The replicated arena's fuzz.
    #[derive(Clone, Copy, Debug)]
    pub struct ArenaGameFuzz {
        /// The game's options.
        pub options: ArenaOptions,
        /// The most players it holds at once.
        pub slots: u32,
    }

    impl AuthoritativeFuzz for ArenaGameFuzz {
        type Game = ArenaGame;

        fn game(&self) -> Result<ArenaGame, SimError> {
            ArenaGame::new(self.options)
        }

        fn input(&self, rng: &mut KitRng) -> ArenaInput {
            arena_input(rng)
        }

        fn slots(&self) -> u32 {
            self.slots
        }

        fn state_mem_bytes(&self, game: &ArenaGame) -> u64 {
            let (avatars, pickups) = game.capacities();
            let (avatar, pickup) = ArenaGame::entry_sizes();
            // A game's capacities are small next to usize: nothing here wraps.
            core::mem::size_of::<ArenaGame>()
                .wrapping_add(avatars.wrapping_mul(avatar))
                .wrapping_add(pickups.wrapping_mul(pickup)) as u64
        }
    }
}

#[cfg(test)]
mod tests;
