//! The send-side stores: the reliable fragment store (chunks fixed at submission, S3/S4)
//! and the unreliable queue (named by ticket, C6).
//!
//! **Representation.** Each store keeps its messages in a [`ByteRing`]: one buffer,
//! reserved when the endpoint is created and never resized, holding *records*. A record is
//! a 1- or 2-byte header (the body's length and one flag) followed by the body. A reliable
//! message is one record per fragment, the flag marking the final one; an unreliable message
//! is one record, the flag marking it carried. Records leave from the front only, so the
//! ring is a FIFO; a record released out of order (a selective acknowledgement, an
//! unreliable message carried before an older one) is marked and leaves once everything
//! before it has. Per-message state lives in the records, so a queue's memory is its byte
//! bound, whatever the number of messages in it.
//!
//! **Bounds** (C6, erratum C-E4): each queued message is charged its payload length plus
//! one byte against its queue's `Config` bound, so the number of queued messages, empty
//! ones included, is bounded too. The charge covers every message still in the ring, so it
//! is the queue's real occupancy, released-but-not-yet-popped records included; a
//! fragmented message's charge leaves with its final fragment.
//!
//! **Why the ring never grows.** A record never straddles the end of the buffer: a record
//! starts at the next wrap whenever less than the largest record's room is left, a rule the
//! writer and every reader apply alike. A record costs at most 1/65 more than its message's
//! charge (a 2-byte header only for a body of 64 bytes or more, and a fragmented message's
//! non-final chunks hold at least 1159 bytes each), so the live span holds at most
//! `bound + ⌈bound / 65⌉` record bytes plus one gap shorter than the largest record, which
//! is exactly what [`RingSize::for_bound`] reserves. Submission checks the span anyway and
//! refuses with `Backpressure`, so the invariant is enforced, not assumed.
//!
//! **Lookups.** The reliable store indexes the fragments in S5's window — the only ids a
//! plan may name — in a ring of 1024 slots; a fragment beyond it is indexed, from a cursor
//! over the records, when the window reaches it. The unreliable queue finds a ticket by
//! walking its records from the front, which costs O(queued) per lookup, as `has_queued`
//! and `highest` already did.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use core::fmt;
use core::num::NonZeroU64;
use core::ops::Range;

use super::error::{ReserveError, SendError};
use super::plan::MAX_PLAN_UNRELIABLE;
use super::{CHUNK_ROOM, FRAGMENT_WINDOW, MAX_CHUNK, MAX_UNRELIABLE};
use crate::link::SharedMessage;
use crate::{MsgId, UnreliableTicket};

/// The largest queue bound (`Config` refuses a larger one). Every byte of a bound is
/// reserved when an endpoint is created, so the bound is a per-connection memory budget;
/// this cap keeps the reservation within the address space of every supported target, a
/// 32-bit `isize` included.
pub const MAX_QUEUE_BYTES: u32 = 1 << 30;

/// A record body below this length takes a 1-byte header, else a 2-byte one.
const SHORT_BODY: usize = 64;
/// The largest body a 2-byte header describes: 6 bits in byte 0, 8 in byte 1.
const MAX_BODY_LEN: usize = (1 << 14) - 1;
/// The worst-case header surplus over a message's charge is one byte per this many bytes
/// of charge (a 64-byte body charged 65 with a 2-byte header).
const SURPLUS_DIVISOR: u32 = 65;
/// The largest reliable record: a 2-byte header and the largest chunk.
pub(crate) const MAX_RELIABLE_RECORD: usize = MAX_CHUNK + 2;
/// The largest unreliable record: a 2-byte header and the largest payload.
pub(crate) const MAX_UNRELIABLE_RECORD: usize = MAX_UNRELIABLE + 2;
/// The fragment window as a slot count.
const WINDOW_SLOTS: usize = 1024;

/// An internal inconsistency in a store: no input reaches it. The receive path reports it
/// as [`RxFatal::Internal`](super::RxFatal::Internal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inconsistent;

/// The size of a [`ByteRing`] for a queue bound, fixed by `Config`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingSize {
    len: usize,
    modulus: NonZeroU64,
    max_record: u64,
}

impl RingSize {
    /// The ring a queue bounded by `bound` charged bytes needs: the bound, the worst-case
    /// header surplus `⌈bound / 65⌉`, and one record's room for the gap at a wrap. `None`
    /// over [`MAX_QUEUE_BYTES`].
    pub(crate) const fn for_bound(bound: u32, max_record: usize) -> Option<Self> {
        if bound > MAX_QUEUE_BYTES {
            return None;
        }
        // Widening casts: u32 and usize (at most 64 bits on every supported target) into
        // u64 are exact.
        let surplus = bound.div_ceil(SURPLUS_DIVISOR) as u64;
        let Some(total) = (bound as u64).checked_add(surplus) else {
            return None;
        };
        let Some(total) = total.checked_add(max_record as u64) else {
            return None;
        };
        let Some(modulus) = NonZeroU64::new(total) else {
            return None;
        };
        // total ≤ 2³⁰ + 2³⁰/65 + 1 + 1166 < 2³¹, which every supported usize holds, so the
        // narrowing cast is exact.
        Some(Self {
            len: total as usize,
            modulus,
            max_record: max_record as u64,
        })
    }
}

/// A record's header as read back.
#[derive(Clone, Copy, Debug)]
struct Record {
    /// Logical offset of the record's first byte (after any wrap gap).
    start: u64,
    /// Logical offset of its body.
    body: u64,
    len: usize,
    flag: bool,
    /// Logical offset one past its body.
    end: u64,
}

/// The header of a `len`-byte body: bit 0 the flag, bit 1 set for a 2-byte header, the
/// low 6 bits of the length in bits 2–7 and the rest in byte 1. `None` over 16383 bytes.
fn header(len: usize, flag: bool) -> Option<([u8; 2], usize)> {
    if len > MAX_BODY_LEN {
        return None;
    }
    let low = u8::try_from(len & 0x3F).ok()?;
    let flag = u8::from(flag);
    if len < SHORT_BODY {
        Some(([low.wrapping_shl(2) | flag, 0], 1))
    } else {
        let high = u8::try_from(len >> 6).ok()?;
        Some(([low.wrapping_shl(2) | 2 | flag, high], 2))
    }
}

/// A byte FIFO over one fixed buffer, addressed by logical offsets that only grow: logical
/// offset `o` lives at `buf[o mod len]`. Bytes in `[tail, head)` are live.
pub(crate) struct ByteRing {
    buf: Box<[u8]>,
    /// `buf.len()`, as the logical-to-physical divisor.
    modulus: NonZeroU64,
    /// The largest record: a record never starts with less room than this before the end.
    max_record: u64,
    /// Logical offset of the oldest live byte.
    tail: u64,
    /// Logical offset one past the newest record.
    head: u64,
}

impl fmt::Debug for ByteRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The bytes are the payloads; the shape is what a reader needs.
        f.debug_struct("ByteRing")
            .field("len", &self.buf.len())
            .field("tail", &self.tail)
            .field("head", &self.head)
            .finish()
    }
}

impl ByteRing {
    /// A zeroed ring of `size`, or [`ReserveError`].
    fn new(size: RingSize) -> Result<Self, ReserveError> {
        Ok(Self {
            buf: super::reserve_zeroed(size.len)?.into_boxed_slice(),
            modulus: size.modulus,
            max_record: size.max_record,
            tail: 0,
            head: 0,
        })
    }

    /// The bytes reserved.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Where a record placed or found at logical `at` starts: `at` itself, or the next wrap
    /// when less than the largest record's room is left before the end of the buffer.
    fn record_start(&self, at: u64) -> Option<u64> {
        let left = self.modulus.get().checked_sub(at % self.modulus)?;
        if left >= self.max_record {
            Some(at)
        } else {
            at.checked_add(left)
        }
    }

    /// The physical range of `len` bytes at logical `off`; `None` if they would straddle
    /// the end of the buffer.
    fn range(&self, off: u64, len: usize) -> Option<Range<usize>> {
        let from = usize::try_from(off % self.modulus).ok()?;
        let to = from.checked_add(len)?;
        (to <= self.buf.len()).then_some(from..to)
    }

    fn get(&self, off: u64, len: usize) -> Option<&[u8]> {
        self.buf.get(self.range(off, len)?)
    }

    /// Whether a span ending at `end` fits the buffer.
    fn fits(&self, end: u64) -> bool {
        end.checked_sub(self.tail)
            .is_some_and(|span| span <= self.modulus.get())
    }

    /// Where a record with a `len`-byte body would go at `at`: its start, and its end.
    fn place(&self, at: u64, len: usize) -> Option<(u64, u64)> {
        let start = self.record_start(at)?;
        let hlen = if len < SHORT_BODY { 1u64 } else { 2 };
        let end = start
            .checked_add(hlen)?
            .checked_add(u64::try_from(len).ok()?)?;
        Some((start, end))
    }

    /// Writes a record at `start` (from [`place`](Self::place)) without moving `head`, and
    /// returns its body's logical offset. Bytes outside `[tail, head)` are free, so a write
    /// that is never committed changes nothing.
    fn write(&mut self, start: u64, flag: bool, body: &[u8]) -> Option<u64> {
        let (hdr, hlen) = header(body.len(), flag)?;
        let total = hlen.checked_add(body.len())?;
        let range = self.range(start, total)?;
        let dst = self.buf.get_mut(range)?;
        let (h, b) = dst.split_at_mut_checked(hlen)?;
        h.copy_from_slice(hdr.get(..hlen)?);
        b.copy_from_slice(body);
        start.checked_add(u64::try_from(hlen).ok()?)
    }

    /// The record placed at `at` (before applying the wrap rule).
    fn read(&self, at: u64) -> Option<Record> {
        let start = self.record_start(at)?;
        let b0 = *self.get(start, 1)?.first()?;
        let flag = b0 & 1 == 1;
        let low = usize::from(b0 >> 2);
        let (len, hlen) = if b0 & 2 == 0 {
            (low, 1u64)
        } else {
            let b1 = *self.get(start.checked_add(1)?, 1)?.first()?;
            (low | usize::from(b1).checked_shl(6)?, 2)
        };
        let body = start.checked_add(hlen)?;
        let end = body.checked_add(u64::try_from(len).ok()?)?;
        Some(Record {
            start,
            body,
            len,
            flag,
            end,
        })
    }

    /// The physical position of logical offset `at`.
    fn pos(&self, at: u64) -> Option<Pos> {
        let p = usize::try_from(at % self.modulus).ok()?;
        (p < self.buf.len()).then_some(Pos(p))
    }

    /// Sets the flag bit of the record header at `at`. The buffer is a boxed slice that
    /// never changes length, and a queue applies only the `Take` it just prepared from its
    /// own ring.
    #[allow(
        clippy::indexing_slicing,
        reason = "a Pos is only made by `pos`, below this ring's length, which never changes"
    )]
    fn set_flag_at(&mut self, at: Pos) {
        self.buf[at.0] |= 1;
    }
}

/// A physical position in a [`ByteRing`]'s buffer, below its length: only
/// [`ByteRing::pos`] makes one, so writing at it cannot fail.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pos(usize);

/// One fragment in S5's window.
#[derive(Clone, Copy, Debug, Default)]
struct WindowSlot {
    /// Logical offset of its chunk in the ring.
    off: u64,
    len: u16,
    is_final: bool,
    released: bool,
    /// The chunk is a slice of a shared body: `off` names an empty record, and no ring byte holds it.
    external: bool,
}

/// The shared messages one connection's store may hold at once: a second of a 60 Hz model's States.
/// Past it `send_shared` is `Backpressure`, as past the queue bound (V2-5). Reserved with the store.
pub(crate) const SHARED_ENTRY_CAP: usize = 64;

/// One shared message the store holds until its last fragment is released (C13): the prefix and any
/// chunk that spans it lie in the ring, and every chunk wholly in the body is a slice of `body`.
/// So a stalled client pins this generation of the body beyond the ring's reservation.
#[derive(Clone, Debug)]
struct SharedEntry {
    first: u64,
    last: u64,
    prefix_len: usize,
    body: SharedMessage,
}

/// What a scheduler may know about a pending fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentInfo {
    /// The chunk length.
    pub len: usize,
    /// Whether it is its message's final fragment.
    pub is_final: bool,
    /// Its encoded size in a body (kind, id, length and chunk).
    pub wire_len: usize,
}

/// The window slot of fragment `id`: `id mod 1024`, which every usize holds.
fn window_slot(id: u64) -> Option<usize> {
    usize::try_from(id & 0x3FF).ok()
}

/// The reliable fragment store.
#[derive(Debug)]
pub(crate) struct ReliableStore {
    ring: ByteRing,
    /// Fragment `id` at `id mod 1024`, for every id in `[front, indexed)`.
    window: Box<[WindowSlot]>,
    /// The id of the oldest fragment held, which is unreleased; `next_id` when none is.
    front: u64,
    /// One past the newest fragment indexed: `min(next_id, front + 1024)`.
    indexed: u64,
    /// Where the record of fragment `indexed` is found (the end of the one before it).
    cursor: u64,
    /// The next id to assign, in [0, 2³²]; 2³² once every id is used (S3).
    next_id: u64,
    /// The queue's occupancy in charged bytes.
    charged: u64,
    /// The chunk bytes of the front message already popped: its charge leaves with its
    /// final fragment.
    popped: u64,
    /// Wire v2 fragments every message at one chunk size (C6v2), whatever the id's width. `None`
    /// is v1's rule, the largest chunk that fills a body at this id.
    fixed_chunk: Option<usize>,
    /// The shared messages held, oldest first.
    shared: VecDeque<SharedEntry>,
}

impl RingSize {
    /// The ring's reserved bytes.
    pub(crate) const fn bytes(&self) -> usize {
        self.len
    }
}

impl ReliableStore {
    /// The window index's reserved bytes.
    pub(crate) const fn window_bytes() -> usize {
        WINDOW_SLOTS.wrapping_mul(size_of::<WindowSlot>())
    }

    /// An empty store whose ring is `size`, or [`ReserveError`].
    pub(crate) fn new(size: RingSize) -> Result<Self, ReserveError> {
        Ok(Self {
            ring: ByteRing::new(size)?,
            window: vec![WindowSlot::default(); WINDOW_SLOTS].into_boxed_slice(),
            front: 0,
            indexed: 0,
            cursor: 0,
            next_id: 0,
            charged: 0,
            popped: 0,
            fixed_chunk: None,
            shared: VecDeque::new(),
        })
    }

    /// Fragments every later message at `chunk` bytes (wire v2, C6v2).
    pub(crate) const fn set_fixed_chunk(&mut self, chunk: usize) {
        self.fixed_chunk = Some(chunk);
    }

    /// Reserves the shared entries, which only wire v2 holds (V2-5).
    ///
    /// # Errors
    /// [`ReserveError`] when the allocator refuses.
    pub(crate) fn reserve_shared(&mut self) -> Result<(), ReserveError> {
        self.shared
            .try_reserve_exact(SHARED_ENTRY_CAP)
            .map_err(|_| ReserveError::Refused)
    }

    /// The shared entries' reserved bytes.
    pub(crate) const fn shared_bytes() -> usize {
        SHARED_ENTRY_CAP.wrapping_mul(size_of::<SharedEntry>())
    }

    /// The id of the oldest fragment held, which is unreleased, or `next_id` when none is.
    /// This is S5's "lowest unacknowledged id".
    pub(crate) const fn lowest_unreleased(&self) -> u64 {
        self.front
    }

    /// One past the newest id assigned.
    pub(crate) const fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Whether any fragment is held.
    pub(crate) const fn is_empty(&self) -> bool {
        self.front == self.next_id
    }

    /// The bytes it reserves: the ring and the window index.
    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.ring
            .capacity()
            .wrapping_add(self.window.len().wrapping_mul(size_of::<WindowSlot>()))
            .wrapping_add(
                self.shared
                    .capacity()
                    .wrapping_mul(size_of::<SharedEntry>()),
            )
    }

    /// The window slot of `id` if it is held and indexed.
    fn slot(&self, id: u32) -> Option<&WindowSlot> {
        let id = u64::from(id);
        if id < self.front || id >= self.indexed {
            return None;
        }
        self.window.get(window_slot(id)?)
    }

    /// The fragment `id`, if it is queued, unreleased and within S5's window (below
    /// `lowest_unreleased() + 1024`).
    pub(crate) fn info(&self, id: u32) -> Option<FragmentInfo> {
        let s = self.slot(id).filter(|s| !s.released)?;
        let len = usize::from(s.len);
        Some(FragmentInfo {
            len,
            is_final: s.is_final,
            wire_len: super::packet::fragment_wire_len(id, len)?,
        })
    }

    /// The chunk of an unreleased fragment within the window.
    pub(crate) fn chunk(&self, id: u32) -> Option<&[u8]> {
        let s = self.slot(id).filter(|s| !s.released)?;
        if s.external {
            let (entry, at, len) = self.external(u64::from(id))?;
            return entry.body.bytes().get(at..at.checked_add(len)?);
        }
        self.ring.get(s.off, usize::from(s.len))
    }

    /// Fragment `id`, if it lies wholly in a shared body: its entry, offset in the body, and length.
    fn external(&self, id: u64) -> Option<(&SharedEntry, usize, usize)> {
        let e = self.shared.iter().find(|e| e.first <= id && id <= e.last)?;
        let chunk = self.fixed_chunk?;
        let index = usize::try_from(id.checked_sub(e.first)?).ok()?;
        let at = index.checked_mul(chunk)?;
        let total = e.prefix_len.checked_add(e.body.len())?;
        let in_body = at.checked_sub(e.prefix_len)?;
        let left = total.checked_sub(at).filter(|l| *l > 0)?;
        Some((e, in_body, left.min(chunk)))
    }

    /// The window slot for fragment `id`, whose record `r` is.
    fn slot_for(&self, id: u64, r: &Record) -> Option<WindowSlot> {
        let (len, external) = match self.external(id) {
            Some((_, _, len)) => (len, true),
            None => (r.len, false),
        };
        Some(WindowSlot {
            off: r.body,
            len: u16::try_from(len).ok()?,
            is_final: r.flag,
            released: false,
            external,
        })
    }

    /// The ring bytes the queued records occupy (test only).
    #[cfg(test)]
    pub(crate) fn ring_span_for_test(&self) -> u64 {
        self.ring.head.wrapping_sub(self.ring.tail)
    }

    /// Moves the next id of an empty store, for the S3 limit tests.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn set_next_id_for_test(&mut self, next_id: u64) {
        self.next_id = next_id;
        self.front = next_id;
        self.indexed = next_id;
    }

    /// Releases fragment `id` (its packet was acknowledged, RX2). Releasing an unknown or
    /// already released id does nothing: a fragment may ride in several acknowledged
    /// packets. Only a sent fragment is released, and only an indexed one can be sent.
    ///
    /// # Errors
    /// [`Inconsistent`], which no input reaches.
    pub(crate) fn release(&mut self, id: u32) -> Result<(), Inconsistent> {
        let id = u64::from(id);
        if id < self.front || id >= self.indexed {
            return Ok(());
        }
        let slot = window_slot(id).ok_or(Inconsistent)?;
        self.window.get_mut(slot).ok_or(Inconsistent)?.released = true;
        while self.front < self.indexed {
            let slot = window_slot(self.front).ok_or(Inconsistent)?;
            let s = *self.window.get(slot).ok_or(Inconsistent)?;
            if !s.released {
                break;
            }
            let len = u64::from(s.len);
            let in_ring = if s.external { 0 } else { len };
            self.ring.tail = s.off.checked_add(in_ring).ok_or(Inconsistent)?;
            self.popped = self.popped.checked_add(len).ok_or(Inconsistent)?;
            if s.is_final {
                let charge = self.popped.checked_add(1).ok_or(Inconsistent)?;
                self.charged = self.charged.checked_sub(charge).ok_or(Inconsistent)?;
                self.popped = 0;
            }
            self.front = self.front.checked_add(1).ok_or(Inconsistent)?;
            while self.shared.front().is_some_and(|e| e.last < self.front) {
                self.shared.pop_front();
            }
        }
        self.advance_index()
    }

    /// Indexes the fragments the window now reaches, reading their records from the cursor.
    fn advance_index(&mut self) -> Result<(), Inconsistent> {
        let end = self
            .front
            .checked_add(FRAGMENT_WINDOW)
            .ok_or(Inconsistent)?
            .min(self.next_id);
        while self.indexed < end {
            let r = self.ring.read(self.cursor).ok_or(Inconsistent)?;
            let slot = window_slot(self.indexed).ok_or(Inconsistent)?;
            let filled = self.slot_for(self.indexed, &r).ok_or(Inconsistent)?;
            *self.window.get_mut(slot).ok_or(Inconsistent)? = filled;
            self.cursor = r.end;
            self.indexed = self.indexed.checked_add(1).ok_or(Inconsistent)?;
        }
        Ok(())
    }

    /// Queues a reliable message (S3: the next consecutive ids, chunks fixed now). Its
    /// `MsgId` is its first fragment's id (C6, erratum C-E4). Atomic.
    pub(crate) fn submit(&mut self, msg: &[u8], max: u32, bound: u32) -> Result<MsgId, SendError> {
        let len = u32::try_from(msg.len()).map_err(|_| SendError::TooLarge)?;
        if len > max {
            return Err(SendError::TooLarge);
        }
        let first = u32::try_from(self.next_id).map_err(|_| SendError::IdsExhausted)?;
        let charge = u64::from(len)
            .checked_add(1)
            .ok_or(SendError::Backpressure)?;
        let after = self
            .charged
            .checked_add(charge)
            .ok_or(SendError::Backpressure)?;
        if after > u64::from(bound) {
            return Err(SendError::Backpressure);
        }
        // Lay the records out, then check the span before writing any byte.
        let (next_id, end) = self.lay_out(first, msg, false)?;
        if !self.ring.fits(end) {
            return Err(SendError::Backpressure);
        }
        // Write them, indexing those inside the window; nothing is committed until all are.
        let (written, end_written) = self.lay_out(first, msg, true)?;
        if (written, end_written) != (next_id, end) {
            return Err(SendError::Backpressure);
        }
        self.index_and_commit(first, next_id, end, after)
    }

    /// Queues one reliable message, `prefix ‖ body`, chunked over the concatenation as any message
    /// (wire v2's fixed chunk), and charged prefix + body + 1. The body is held, not copied (C13).
    /// Atomic.
    pub(crate) fn submit_shared(
        &mut self,
        prefix: &[u8],
        body: &SharedMessage,
        max: u32,
        bound: u32,
    ) -> Result<MsgId, SendError> {
        let total = prefix
            .len()
            .checked_add(body.len())
            .ok_or(SendError::TooLarge)?;
        let len = u32::try_from(total).map_err(|_| SendError::TooLarge)?;
        if len > max {
            return Err(SendError::TooLarge);
        }
        let first = u32::try_from(self.next_id).map_err(|_| SendError::IdsExhausted)?;
        let charge = u64::from(len)
            .checked_add(1)
            .ok_or(SendError::Backpressure)?;
        let after = self
            .charged
            .checked_add(charge)
            .ok_or(SendError::Backpressure)?;
        if after > u64::from(bound) {
            return Err(SendError::Backpressure);
        }
        let (next_id, end) = self.lay_out_shared(first, prefix, body.bytes(), false)?;
        if !self.ring.fits(end) {
            return Err(SendError::Backpressure);
        }
        let written = self.lay_out_shared(first, prefix, body.bytes(), true)?;
        if written != (next_id, end) {
            return Err(SendError::Backpressure);
        }
        let last = next_id.checked_sub(1).ok_or(SendError::Backpressure)?;
        // Only a chunk wholly in the body needs the body held (C13, V2-4).
        let room = self.fixed_chunk.ok_or(SendError::TooLarge)?;
        let first_external = prefix
            .len()
            .div_ceil(room)
            .checked_mul(room)
            .ok_or(SendError::TooLarge)?;
        let held = first_external < total;
        if held && self.shared.len() >= SHARED_ENTRY_CAP {
            return Err(SendError::Backpressure);
        }
        if held {
            self.shared.push_back(SharedEntry {
                first: u64::from(first),
                last,
                prefix_len: prefix.len(),
                body: body.clone(),
            });
        }
        let committed = self.index_and_commit(first, next_id, end, after);
        if held && committed.is_err() {
            self.shared.pop_back();
        }
        committed
    }

    /// Lays out the records of `prefix ‖ body`: a chunk wholly in the body is an empty record, every
    /// other chunk lies in the ring.
    fn lay_out_shared(
        &mut self,
        first: u32,
        prefix: &[u8],
        body: &[u8],
        write: bool,
    ) -> Result<(u64, u64), SendError> {
        let room = self.fixed_chunk.ok_or(SendError::TooLarge)?;
        let total = prefix
            .len()
            .checked_add(body.len())
            .ok_or(SendError::TooLarge)?;
        let mut id = u64::from(first);
        let mut at = self.ring.head;
        let mut from = 0usize;
        loop {
            u32::try_from(id).map_err(|_| SendError::IdsExhausted)?;
            let to = from
                .checked_add(room)
                .ok_or(SendError::TooLarge)?
                .min(total);
            let is_final = to == total;
            let external = total > 0 && from >= prefix.len();
            let in_ring = if external {
                0
            } else {
                to.checked_sub(from).ok_or(SendError::TooLarge)?
            };
            let (start, end) = self
                .ring
                .place(at, in_ring)
                .ok_or(SendError::Backpressure)?;
            if write {
                let mut chunk = [0u8; MAX_CHUNK];
                let held = chunk.get_mut(..in_ring).ok_or(SendError::TooLarge)?;
                for (i, dst) in held.iter_mut().enumerate() {
                    let c = from.checked_add(i).ok_or(SendError::TooLarge)?;
                    *dst = match c.checked_sub(prefix.len()) {
                        None => prefix.get(c).copied(),
                        Some(b) => body.get(b).copied(),
                    }
                    .ok_or(SendError::TooLarge)?;
                }
                self.ring
                    .write(start, is_final, held)
                    .ok_or(SendError::Backpressure)?;
            }
            at = end;
            id = id.checked_add(1).ok_or(SendError::IdsExhausted)?;
            if is_final {
                return Ok((id, at));
            }
            from = to;
        }
    }

    /// Indexes the records just written, those inside the window, and commits them.
    fn index_and_commit(
        &mut self,
        first: u32,
        next_id: u64,
        end: u64,
        after: u64,
    ) -> Result<MsgId, SendError> {
        let window_end = self
            .front
            .checked_add(FRAGMENT_WINDOW)
            .ok_or(SendError::Backpressure)?;
        let (indexed, cursor) = if self.indexed == self.next_id {
            // Every earlier fragment is indexed: index this message's up to the window's end.
            let mut at = self.ring.head;
            let mut id = self.next_id;
            while id < next_id && id < window_end {
                let r = self.ring.read(at).ok_or(SendError::Backpressure)?;
                let slot = window_slot(id).ok_or(SendError::Backpressure)?;
                let filled = self.slot_for(id, &r).ok_or(SendError::Backpressure)?;
                *self.window.get_mut(slot).ok_or(SendError::Backpressure)? = filled;
                at = r.end;
                id = id.checked_add(1).ok_or(SendError::Backpressure)?;
            }
            (id, at)
        } else {
            (self.indexed, self.cursor)
        };
        // Commit.
        self.ring.head = end;
        self.indexed = indexed;
        self.cursor = cursor;
        self.next_id = next_id;
        self.charged = after;
        Ok(MsgId::new(first))
    }

    /// Lays out the fragment records of `msg` from the ring's head, writing them if
    /// `write`, and returns the next id after them and where the last record ends.
    fn lay_out(&mut self, first: u32, msg: &[u8], write: bool) -> Result<(u64, u64), SendError> {
        let mut id = u64::from(first);
        let mut at = self.ring.head;
        let mut rest = msg;
        loop {
            // S3: an id above 2³² − 1 is never assigned.
            let id32 = u32::try_from(id).map_err(|_| SendError::IdsExhausted)?;
            // The largest chunk that fills a body alone at this id (1159..=1163 bytes), so
            // a full fragment never needs a second packet.
            let room = match self.fixed_chunk {
                Some(chunk) => chunk,
                None => CHUNK_ROOM
                    .checked_sub(netcore_base::codec::var_u32_len(id32))
                    .ok_or(SendError::TooLarge)?,
            };
            let (chunk, tail) = rest
                .split_at_checked(room.min(rest.len()))
                .ok_or(SendError::TooLarge)?;
            let is_final = tail.is_empty();
            let (start, end) = self
                .ring
                .place(at, chunk.len())
                .ok_or(SendError::Backpressure)?;
            if write {
                self.ring
                    .write(start, is_final, chunk)
                    .ok_or(SendError::Backpressure)?;
            }
            at = end;
            id = id.checked_add(1).ok_or(SendError::IdsExhausted)?;
            if is_final {
                return Ok((id, at));
            }
            rest = tail;
        }
    }
}

/// One unreliable record as a reader sees it.
#[derive(Clone, Copy, Debug)]
struct Queued {
    ticket: u64,
    record: Record,
}

/// The records of the unreliable queue, oldest first. A record that cannot be read ends the
/// walk with [`Inconsistent`], never silently.
struct Records<'a> {
    ring: &'a ByteRing,
    at: u64,
    ticket: u64,
    end: u64,
}

impl Iterator for Records<'_> {
    type Item = Result<Queued, Inconsistent>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ticket >= self.end {
            return None;
        }
        let next = self
            .ring
            .read(self.at)
            .and_then(|record| Some((record, self.ticket.checked_add(1)?)));
        let Some((record, ticket)) = next else {
            self.ticket = self.end;
            return Some(Err(Inconsistent));
        };
        let q = Queued {
            ticket: self.ticket,
            record,
        };
        self.at = record.end;
        self.ticket = ticket;
        Some(Ok(q))
    }
}

/// What carrying a plan's tickets changes, computed while validating the plan so that the
/// commit cannot fail: the header bytes to flag, and the front after the carried records
/// and those before them leave.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Take {
    flags: [Pos; MAX_PLAN_UNRELIABLE],
    count: usize,
    front: u64,
    tail: u64,
    charged: u64,
    queued: u64,
}

/// The unreliable queue (C6): tickets in submission order, never reused.
#[derive(Debug)]
pub(crate) struct UnreliableQueue {
    ring: ByteRing,
    /// The ticket of the oldest record in the ring (carried or not).
    front: u64,
    next_ticket: u64,
    /// The queue's occupancy in charged bytes.
    charged: u64,
    /// The records not yet carried.
    queued: u64,
}

impl UnreliableQueue {
    /// An empty queue whose ring is `size`, or [`ReserveError`].
    pub(crate) fn new(size: RingSize) -> Result<Self, ReserveError> {
        Ok(Self {
            ring: ByteRing::new(size)?,
            front: 0,
            next_ticket: 0,
            charged: 0,
            queued: 0,
        })
    }

    /// The bytes it reserves.
    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.ring.capacity()
    }

    /// Breaks the occupancy invariant, for the inconsistency tests.
    #[cfg(test)]
    pub(crate) fn zero_charge_for_test(&mut self) {
        self.charged = 0;
    }

    fn records(&self) -> Records<'_> {
        Records {
            ring: &self.ring,
            at: self.ring.tail,
            ticket: self.front,
            end: self.next_ticket,
        }
    }

    /// The record of a queued (not carried) ticket, `None` if it is not queued.
    fn queued(&self, ticket: UnreliableTicket) -> Result<Option<Record>, Inconsistent> {
        let t = ticket.get();
        if t < self.front || t >= self.next_ticket {
            return Ok(None);
        }
        for q in self.records() {
            let q = q?;
            if q.ticket == t {
                return Ok((!q.record.flag).then_some(q.record));
            }
        }
        // Every ticket in [front, next_ticket) has a record.
        Err(Inconsistent)
    }

    /// The payload of a queued message, `None` if it is not queued.
    pub(crate) fn payload(&self, ticket: UnreliableTicket) -> Result<Option<&[u8]>, Inconsistent> {
        match self.queued(ticket)? {
            None => Ok(None),
            Some(r) => self.ring.get(r.body, r.len).map(Some).ok_or(Inconsistent),
        }
    }

    /// The payload length of a queued message, `None` if it is not queued.
    pub(crate) fn len_of(&self, ticket: UnreliableTicket) -> Result<Option<usize>, Inconsistent> {
        Ok(self.queued(ticket)?.map(|r| r.len))
    }

    /// The queued messages, oldest first.
    pub(crate) fn iter(
        &self,
    ) -> impl Iterator<Item = Result<(UnreliableTicket, usize), Inconsistent>> + '_ {
        self.records().filter_map(|q| match q {
            Ok(q) if q.record.flag => None,
            Ok(q) => Some(Ok((UnreliableTicket::new(q.ticket), q.record.len))),
            Err(e) => Some(Err(e)),
        })
    }

    /// The highest ticket queued, if any.
    pub(crate) fn highest(&self) -> Result<Option<UnreliableTicket>, Inconsistent> {
        let mut highest = None;
        for q in self.iter() {
            highest = Some(q?.0);
        }
        Ok(highest)
    }

    /// Whether any message is queued.
    pub(crate) const fn has_queued(&self) -> bool {
        self.queued > 0
    }

    /// Takes the front record off the ring and returns whether it was still queued.
    fn pop_front(&mut self) -> Result<bool, Inconsistent> {
        let q = self.records().next().ok_or(Inconsistent)??;
        let charge = u64::try_from(q.record.len)
            .ok()
            .and_then(|l| l.checked_add(1))
            .ok_or(Inconsistent)?;
        let charged = self.charged.checked_sub(charge).ok_or(Inconsistent)?;
        let front = self.front.checked_add(1).ok_or(Inconsistent)?;
        let queued = if q.record.flag {
            self.queued
        } else {
            self.queued.checked_sub(1).ok_or(Inconsistent)?
        };
        self.charged = charged;
        self.front = front;
        self.queued = queued;
        self.ring.tail = q.record.end;
        Ok(!q.record.flag)
    }

    /// Pops carried records off the front.
    fn pop_gone(&mut self) -> Result<(), Inconsistent> {
        while let Some(q) = self.records().next() {
            if !q?.record.flag {
                break;
            }
            self.pop_front()?;
        }
        Ok(())
    }

    /// What carrying `tickets` (distinct, each queued) changes. Reads only.
    pub(crate) fn prepare_take(
        &self,
        tickets: impl ExactSizeIterator<Item = UnreliableTicket>,
    ) -> Result<Take, Inconsistent> {
        let count = tickets.len();
        let mut sorted = [0u64; MAX_PLAN_UNRELIABLE];
        for (slot, t) in sorted.iter_mut().zip(tickets) {
            *slot = t.get();
        }
        let wanted = sorted.get_mut(..count).ok_or(Inconsistent)?;
        wanted.sort_unstable();
        let mut take = Take {
            flags: [Pos(0); MAX_PLAN_UNRELIABLE],
            count,
            front: self.front,
            tail: self.ring.tail,
            charged: self.charged,
            queued: self
                .queued
                .checked_sub(u64::try_from(count).map_err(|_| Inconsistent)?)
                .ok_or(Inconsistent)?,
        };
        let mut found = 0usize;
        let mut popping = true;
        for q in self.records() {
            if !popping && found == count {
                break;
            }
            let q = q?;
            let carried_now = wanted.get(found) == Some(&q.ticket);
            if carried_now {
                if q.record.flag {
                    return Err(Inconsistent);
                }
                *take.flags.get_mut(found).ok_or(Inconsistent)? =
                    self.ring.pos(q.record.start).ok_or(Inconsistent)?;
                found = found.checked_add(1).ok_or(Inconsistent)?;
            }
            if popping && (q.record.flag || carried_now) {
                let charge = u64::try_from(q.record.len)
                    .ok()
                    .and_then(|l| l.checked_add(1))
                    .ok_or(Inconsistent)?;
                take.charged = take.charged.checked_sub(charge).ok_or(Inconsistent)?;
                take.front = q.ticket.checked_add(1).ok_or(Inconsistent)?;
                take.tail = q.record.end;
            } else {
                popping = false;
            }
        }
        if found != count {
            return Err(Inconsistent);
        }
        Ok(take)
    }

    /// Carries the tickets a [`Take`] was prepared for, which must be the last change since.
    pub(crate) fn apply_take(&mut self, take: &Take) {
        for p in take.flags.iter().take(take.count) {
            self.ring.set_flag_at(*p);
        }
        self.front = take.front;
        self.ring.tail = take.tail;
        self.charged = take.charged;
        self.queued = take.queued;
    }

    /// Drops every queued message whose ticket is at most `ticket`, returning how many were
    /// still unsent.
    ///
    /// # Errors
    /// [`Inconsistent`], which no input reaches; records before the failure are dropped.
    pub(crate) fn drop_through(&mut self, ticket: UnreliableTicket) -> Result<u64, Inconsistent> {
        let mut dropped: u64 = 0;
        while self.front < self.next_ticket && self.front <= ticket.get() {
            if self.pop_front()? {
                // At most one per queued record, so the count cannot approach u64::MAX.
                dropped = dropped.wrapping_add(1);
            }
        }
        self.pop_gone()?;
        Ok(dropped)
    }

    /// Queues an unreliable message. Atomic.
    pub(crate) fn submit(&mut self, msg: &[u8], bound: u32) -> Result<UnreliableTicket, SendError> {
        if msg.len() > MAX_UNRELIABLE {
            return Err(SendError::TooLarge);
        }
        let len = u32::try_from(msg.len()).map_err(|_| SendError::TooLarge)?;
        let charge = u64::from(len)
            .checked_add(1)
            .ok_or(SendError::Backpressure)?;
        let after = self
            .charged
            .checked_add(charge)
            .ok_or(SendError::Backpressure)?;
        if after > u64::from(bound) {
            return Err(SendError::Backpressure);
        }
        let ticket = self.next_ticket;
        let next_ticket = ticket.checked_add(1).ok_or(SendError::Backpressure)?;
        let queued = self.queued.checked_add(1).ok_or(SendError::Backpressure)?;
        let (start, end) = self
            .ring
            .place(self.ring.head, msg.len())
            .ok_or(SendError::Backpressure)?;
        if !self.ring.fits(end) {
            return Err(SendError::Backpressure);
        }
        self.ring
            .write(start, false, msg)
            .ok_or(SendError::Backpressure)?;
        self.ring.head = end;
        self.charged = after;
        self.next_ticket = next_ticket;
        self.queued = queued;
        Ok(UnreliableTicket::new(ticket))
    }
}
