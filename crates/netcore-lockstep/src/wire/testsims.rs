//! Test sims for the error paths (review G): the arena with a substituted input or state codec.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use core::cell::Cell;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::ItemCodec;
use netcore_sim::arena::{Arena, ArenaInput, ArenaState};
use netcore_sim::wire::arena::{ArenaInputCodec, ArenaStateCodec};
use netcore_sim::wire::write_records;
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, SimId, Simulation, SliceCursor, SliceError, StateCodec,
    Tick,
};

/// The arena with input codec `I` and state codec `S`.
#[derive(Debug, Default)]
pub(crate) struct TestSim<I, S> {
    pub(crate) arena: Arena,
    pub(crate) input: I,
    pub(crate) state: S,
}

impl<I: ItemCodec<Item = ArenaInput>, S: StateCodec<State = ArenaState>> Simulation
    for TestSim<I, S>
{
    type Input = ArenaInput;
    type State = ArenaState;
    type InputCodec = I;
    type StateCodec = S;

    fn input_codec(&self) -> &I {
        &self.input
    }

    fn state_codec(&self) -> &S {
        &self.state
    }

    fn neutral_input(&self) -> ArenaInput {
        self.arena.neutral_input()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<ArenaState, SimError> {
        self.arena.create(seed, players)
    }

    fn step(
        &self,
        s: &mut ArenaState,
        inputs: &[ArenaInput],
        t: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        self.arena.step(s, inputs, t, meter)
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.arena.max_step_wu(players)
    }

    fn sim_id(&self) -> SimId {
        self.arena.sim_id()
    }
}

/// The arena's state codec, refusing every encode after the first `allow`.
#[derive(Debug, Default)]
pub(crate) struct RefusingState {
    pub(crate) allow: Cell<u32>,
}

impl StateCodec for RefusingState {
    type State = ArenaState;
    type Cursor = ();

    fn max_len(&self) -> usize {
        ArenaStateCodec.max_len()
    }

    fn encode(&self, s: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        match self.allow.get() {
            0 => Err(CodecError::OutOfRange),
            n => {
                self.allow.set(n - 1);
                ArenaStateCodec.encode(s, w)
            }
        }
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaState, netcore_sim::WireError> {
        ArenaStateCodec.decode(r)
    }
    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        None
    }

    fn encode_from(
        &self,
        _: &ArenaState,
        _: u64,
        _: &mut SliceCursor<()>,
        _: &mut Writer<'_>,
        _: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        Err(SliceError::SliceTooSmall)
    }
}

/// A state codec declaring `len` bytes and encoding exactly that many zeros (decode is the
/// arena's: these sims only send).
#[derive(Debug, Default)]
pub(crate) struct SizedState {
    pub(crate) len: usize,
}

impl StateCodec for SizedState {
    type State = ArenaState;
    type Cursor = ();

    fn max_len(&self) -> usize {
        self.len
    }

    fn encode(&self, _: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        for _ in 0..self.len {
            w.write_u8(0)?;
        }
        Ok(())
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaState, netcore_sim::WireError> {
        ArenaStateCodec.decode(r)
    }
    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        None
    }

    fn encode_from(
        &self,
        _: &ArenaState,
        _: u64,
        _: &mut SliceCursor<()>,
        _: &mut Writer<'_>,
        _: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        Err(SliceError::SliceTooSmall)
    }
}

/// The arena's input codec, refusing to encode a boosted input.
#[derive(Debug, Default)]
pub(crate) struct NoBoost;

impl ItemCodec for NoBoost {
    type Item = ArenaInput;

    fn encode(&self, i: &ArenaInput, w: &mut Writer<'_>) -> Result<(), CodecError> {
        if i.boost {
            return Err(CodecError::OutOfRange);
        }
        ArenaInputCodec.encode(i, w)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaInput, CodecError> {
        ArenaInputCodec.decode(r)
    }

    fn equals(&self, a: &ArenaInput, b: &ArenaInput) -> bool {
        ArenaInputCodec.equals(a, b)
    }
}

/// The arena's input byte followed by 39 zero bytes: 32 changing inputs overflow one
/// unreliable message.
#[derive(Debug, Default)]
pub(crate) struct Wide;

impl ItemCodec for Wide {
    type Item = ArenaInput;

    fn encode(&self, i: &ArenaInput, w: &mut Writer<'_>) -> Result<(), CodecError> {
        ArenaInputCodec.encode(i, w)?;
        w.write_bytes(&[0; 39])
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaInput, CodecError> {
        let i = ArenaInputCodec.decode(r)?;
        r.read_bytes(39)?;
        Ok(i)
    }

    fn equals(&self, a: &ArenaInput, b: &ArenaInput) -> bool {
        ArenaInputCodec.equals(a, b)
    }
}

// The v2 server's and client's toy sim (server/v2/tests.rs): its codecs decode, so they live here.

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ToyInputs;

impl ItemCodec for ToyInputs {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ToyState {
    pub(crate) acc: u64,
    pub(crate) steps: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ToyStates {
    pub(crate) len: usize,
}

impl StateCodec for ToyStates {
    type State = ToyState;
    type Cursor = u32;

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        Some(NonZeroU32::MIN)
    }

    /// A byte a record, so any slice of at least one byte is greedy.
    fn encode_from(
        &self,
        state: &ToyState,
        generation: u64,
        cursor: &mut SliceCursor<u32>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        let byte = |i: u32| -> u8 {
            match i {
                0..=7 => state.acc.to_le_bytes()[i as usize],
                8..=11 => state.steps.to_le_bytes()[i as usize - 8],
                _ => ((state.acc >> (i % 8)) & 0xFF) as u8,
            }
        };
        let total =
            u32::try_from(self.len).map_err(|_| SliceError::Codec(CodecError::OutOfRange))?;
        cursor.slice(
            self.min_slice_bytes(),
            generation,
            out,
            max_bytes,
            |next, w, room| {
                write_records(next, total, room, w, |_| Ok(1), |i, w| w.write_u8(byte(i)))
            },
        )
    }

    fn max_len(&self) -> usize {
        self.len
    }

    fn encode(&self, s: &ToyState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        if w.remaining()? < self.len {
            return Err(CodecError::BufferTooSmall);
        }
        w.write_u64(s.acc)?;
        w.write_u32(s.steps)?;
        for i in 12..self.len {
            w.write_u8(((s.acc >> (i % 8)) & 0xFF) as u8)?;
        }
        Ok(())
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ToyState, netcore_sim::WireError> {
        let acc = r.read_u64()?;
        let steps = r.read_u32()?;
        for _ in 12..self.len {
            r.read_u8()?;
        }
        Ok(ToyState { acc, steps })
    }
}

/// How [`DefectiveStates`] breaks L7 (C14) or its declared maximum.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Defect {
    /// Writes nothing and says `More`.
    #[default]
    EmptyMore,
    /// Writes nothing and says `Done`.
    EmptyDone,
    /// Writes this many bytes and says `More`.
    ShortMore(u32),
    /// Writes past `max_len`.
    OverMax,
    /// Writes a byte and says `Done`, refusing any other generation.
    Generation(u64),
}

/// A state codec whose resumable encode breaks its laws, its minimum slice 10 B.
#[derive(Debug, Default)]
pub(crate) struct DefectiveStates {
    pub(crate) len: usize,
    pub(crate) mode: Defect,
}

impl StateCodec for DefectiveStates {
    type State = ArenaState;
    type Cursor = u32;

    fn max_len(&self) -> usize {
        self.len
    }

    fn encode(&self, _: &ArenaState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        for _ in 0..self.len {
            w.write_u8(0)?;
        }
        Ok(())
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaState, netcore_sim::WireError> {
        ArenaStateCodec.decode(r)
    }

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        NonZeroU32::new(10)
    }

    fn encode_from(
        &self,
        _: &ArenaState,
        generation: u64,
        cursor: &mut SliceCursor<u32>,
        out: &mut Writer<'_>,
        max_bytes: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        let (wrote, progress) = match self.mode {
            Defect::EmptyMore => (0, Progress::More),
            Defect::EmptyDone => (0, Progress::Done),
            Defect::ShortMore(n) => (n, Progress::More),
            Defect::OverMax => (self.len as u32 + 1, Progress::Done),
            Defect::Generation(g) if g != generation => return Err(SliceError::CursorMismatch),
            Defect::Generation(_) => (1, Progress::Done),
        };
        cursor.slice(
            self.min_slice_bytes(),
            generation,
            out,
            max_bytes,
            |_, w, _| {
                for _ in 0..wrote {
                    w.write_u8(0).map_err(SliceError::Codec)?;
                }
                Ok(progress)
            },
        )
    }
}
