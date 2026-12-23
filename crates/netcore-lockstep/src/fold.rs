//! One hash fold, slice by slice (C15v2 › Whole or sliced): the server's over its hash-tick clone, a
//! client's over its own. Each step encodes one slice with `encode_from` and folds FNV-1a over
//! exactly those bytes, so the per-tick share covers the encode and the hash together.

use core::fmt;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Writer};
use netcore_base::hash::{FNV_OFFSET_BASIS, fnv1a32_seeded};
use netcore_sim::{Progress, SliceCursor, SliceError, StateCodec, Tick};

/// A fold in progress. The encoding's length is known only at [`Progress::Done`].
pub(crate) struct HashFold<C> {
    pub(crate) tick: Tick,
    /// The clone this fold reads: bumped at each clone, so a cursor can never resume on another.
    pub(crate) generation: u64,
    cursor: SliceCursor<C>,
    /// The bytes encoded so far, at the head of the fold's buffer.
    pub(crate) len: usize,
    pub(crate) hash: u32,
}

// By hand: a `StateCodec::Cursor` need not be `Debug`.
impl<C> fmt::Debug for HashFold<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashFold")
            .field("tick", &self.tick)
            .field("generation", &self.generation)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl<C: Default> HashFold<C> {
    pub(crate) fn new(tick: Tick, generation: u64) -> Self {
        Self {
            tick,
            generation,
            cursor: SliceCursor::default(),
            len: 0,
            hash: FNV_OFFSET_BASIS,
        }
    }

    /// One slice of at most `slice` bytes of `state`, appended to `buf` and folded; the progress and
    /// the bytes it wrote. It holds L7 at run time, so a loop over it ends: a codec that writes
    /// nothing, falls short of L7's floor or passes its declared maximum is refused, not waited for.
    ///
    /// # Errors
    /// The codec's [`SliceError`], or `Codec` for a slice breaking L7 or the declared maximum.
    pub(crate) fn step<K>(
        &mut self,
        codec: &K,
        state: &K::State,
        buf: &mut [u8],
        slice: NonZeroU32,
    ) -> Result<(Progress, u64), SliceError>
    where
        K: StateCodec<Cursor = C>,
    {
        let bad = SliceError::Codec(CodecError::OutOfRange);
        let room = buf.get_mut(self.len..).ok_or(bad)?;
        // A client raising its slice for a State's interval folds into a buffer sized for its own: the
        // slice is clipped to the room left. That room holds the rest of the encoding and one own slice
        // more, so a clipped call can still write all that remains, and L7 holds at the clipped size.
        let free = u32::try_from(room.len()).map_or(slice.get(), |r| r.min(slice.get()));
        let slice = NonZeroU32::new(free).ok_or(SliceError::Codec(CodecError::BufferTooSmall))?;
        let mut w = Writer::new(room);
        let progress =
            codec.encode_from(state, self.generation, &mut self.cursor, &mut w, slice)?;
        let n = w.len();
        let end = self.len.checked_add(n).ok_or(bad)?;
        if end > codec.max_len() {
            return Err(SliceError::Codec(CodecError::BufferTooSmall));
        }
        let min = codec.min_slice_bytes().ok_or(SliceError::SliceTooSmall)?;
        let floor = u64::from(
            slice
                .get()
                .checked_sub(min.get())
                .ok_or(SliceError::SliceTooSmall)?,
        );
        let wrote = u64::try_from(n).map_err(|_| bad)?;
        if wrote == 0 || (progress == Progress::More && wrote <= floor) {
            return Err(bad);
        }
        let bytes = buf.get(self.len..end).ok_or(bad)?;
        self.hash = fnv1a32_seeded(self.hash, bytes);
        self.len = end;
        Ok((progress, wrote))
    }
}

/// A fold's buffer: `encode_from` refuses a writer with less than the slice free, so a fold's last
/// slice needs a whole slice's room past the declared maximum.
pub(crate) fn fold_buf_len(max_len: u32, slice: NonZeroU32) -> Option<u32> {
    max_len.checked_add(slice.get())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]
mod tests {
    use alloc::vec;

    use netcore_sim::Simulation;

    use netcore_base::hash::fnv1a32;

    use super::*;
    use crate::wire::testsims::{Defect, DefectiveStates, ToyState, ToyStates};

    fn tick(t: u32) -> Tick {
        Tick::new(t).unwrap()
    }

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    #[test]
    fn slices_concatenate_to_the_encoding_and_hash_as_it_does() {
        let codec = ToyStates { len: 1000 };
        let state = ToyState { acc: 7, steps: 3 };
        let mut whole = vec![0_u8; 1000];
        let mut w = Writer::new(&mut whole);
        codec.encode(&state, &mut w).unwrap();
        let want = fnv1a32(w.written().unwrap());
        let mut buf = vec![0_u8; fold_buf_len(1000, nz(300)).unwrap() as usize];
        let mut f = HashFold::new(tick(8), 1);
        let mut calls = 0;
        loop {
            let (p, n) = f.step(&codec, &state, &mut buf, nz(300)).unwrap();
            assert!(n <= 300);
            calls += 1;
            if p == Progress::Done {
                break;
            }
            assert_eq!(f.len as u64 % 300, 0, "only the last call ends the length");
        }
        assert_eq!(calls, 4);
        assert_eq!(f.len, 1000, "the length is known at Done");
        assert_eq!(f.hash, want);
        assert_eq!(&buf[..1000], &whole[..1000]);
    }

    #[test]
    fn a_slice_past_the_buffers_room_is_clipped_to_it_and_no_room_is_refused() {
        let codec = ToyStates { len: 1000 };
        let state = ToyState { acc: 7, steps: 3 };
        // At the bare maximum the last call is clipped to the 100 B left, and the fold ends.
        let mut buf = vec![0_u8; 1000];
        let mut f = HashFold::new(tick(8), 1);
        let mut wrote = vec![];
        loop {
            let (p, n) = f.step(&codec, &state, &mut buf, nz(300)).unwrap();
            wrote.push(n);
            if p == Progress::Done {
                break;
            }
        }
        assert_eq!(wrote, vec![300, 300, 300, 100]);
        // A buffer with no room left refuses, typed.
        let mut buf = vec![0_u8; 600];
        let mut f = HashFold::new(tick(8), 1);
        for _ in 0..2 {
            f.step(&codec, &state, &mut buf, nz(300)).unwrap();
        }
        assert_eq!(
            f.step(&codec, &state, &mut buf, nz(300)),
            Err(SliceError::Codec(CodecError::BufferTooSmall))
        );
    }

    #[test]
    fn the_codec_reads_the_folds_generation() {
        let state = netcore_sim::arena::Arena::default()
            .create(1, netcore_sim::PlayerCount::new(2).unwrap())
            .unwrap();
        let codec = DefectiveStates {
            len: 200,
            mode: Defect::Generation(7),
        };
        let mut buf = vec![0_u8; 3000];
        let mut f = HashFold::new(tick(8), 7);
        assert_eq!(
            f.step(&codec, &state, &mut buf, nz(300)),
            Ok((Progress::Done, 1))
        );
        let mut f = HashFold::new(tick(8), 6);
        assert_eq!(
            f.step(&codec, &state, &mut buf, nz(300)),
            Err(SliceError::CursorMismatch)
        );
    }

    #[test]
    fn a_codec_breaking_l7_or_its_maximum_is_refused_not_waited_for() {
        let state = netcore_sim::arena::Arena::default()
            .create(1, netcore_sim::PlayerCount::new(2).unwrap())
            .unwrap();
        let cases = [
            (Defect::EmptyMore, SliceError::Codec(CodecError::OutOfRange)),
            (Defect::EmptyDone, SliceError::Codec(CodecError::OutOfRange)),
            // At m = 300 and min = 10, a `More` must write more than 290.
            (
                Defect::ShortMore(290),
                SliceError::Codec(CodecError::OutOfRange),
            ),
            (
                Defect::OverMax,
                SliceError::Codec(CodecError::BufferTooSmall),
            ),
        ];
        for (mode, want) in cases {
            let len = if matches!(mode, Defect::OverMax) {
                200
            } else {
                2000
            };
            let codec = DefectiveStates { len, mode };
            let mut buf = vec![0_u8; 3000];
            let mut f = HashFold::new(tick(8), 1);
            assert_eq!(
                f.step(&codec, &state, &mut buf, nz(300)),
                Err(want),
                "{mode:?}"
            );
        }
        // The floor is exclusive: one byte above it is L7's own shortest `More`.
        let codec = DefectiveStates {
            len: 2000,
            mode: Defect::ShortMore(291),
        };
        let mut buf = vec![0_u8; 3000];
        let mut f = HashFold::<u32>::new(tick(8), 1);
        assert_eq!(
            f.step(&codec, &state, &mut buf, nz(300)),
            Ok((Progress::More, 291))
        );
        assert_eq!(f.len, 291);
        // A refused slice leaves the fold where it was.
        let codec = DefectiveStates {
            len: 2000,
            mode: Defect::EmptyMore,
        };
        let before = (f.len, f.hash);
        assert!(f.step(&codec, &state, &mut buf, nz(300)).is_err());
        assert_eq!((f.len, f.hash), before);
    }
}
