//! The pacer (docs/m2/CONTRACTS.md C18): a flush's datagrams, spread per destination within the
//! flush interval, and batched for GSO where several to one destination are due together.
//!
//! # Rules
//!
//! - **Spread.** A flush is the datagrams pushed since the last [`Pacer::commit`]. At
//!   `commit(now)`, the `k`-th of a destination's `n` datagrams in that flush is due at
//!   `now + k × interval / n` (integer microseconds), so the first goes at once and the last
//!   before the next flush.
//! - **Order.** A destination's datagrams leave in push order. There is one queue per
//!   destination: its socket is the one of the destination's family, so a push whose source is
//!   `None` and one that names that socket's address share it (any other source is refused,
//!   [`PacerError::Source`]; a destination of a family the pair has no socket for,
//!   [`PacerError::Family`]), and each batch names the socket's address as its source. The
//!   socket addresses come from the [`SocketPair`] the pacer is made for, so they cannot
//!   disagree with it. A datagram
//!   still queued when the next flush commits is late, and becomes due at that `now`, so it still
//!   leaves before every datagram of the later flush. A commit with nothing pushed since the last
//!   is no flush and changes no due time, and opens no turn (M2-WP19 fix round 6, PAC5-2): the next
//!   flush is judged against the last flush, not the last commit. A flush at the same `now` as the
//!   last flush (more of one turn's egress, fix round 4, RUN3-3) spreads what it adds without making
//!   the earlier datagrams late, so an earlier flush keeps its spread. Such a flush's datagram is due
//!   no earlier than the latest already queued for its destination, so each queue's due times stay
//!   in push order and a due head is never stuck behind a later one (fix round 5, RUN4-1).
//! - **Bytes.** Neither the spread nor a batch changes a datagram: a batch is consecutive due
//!   datagrams of one destination, all of the first's length but the last, which may be shorter,
//!   the cut GSO makes.
//! - **Retry.** [`Pacer::next_batch`] offers the batch at the head with a [`Ticket`];
//!   [`Pacer::consume`] removes it. A send that is retried (`WouldBlock`, or `GsoDisabled`, at one
//!   datagram a batch) consumes nothing, so the head is offered again at the next poll, with a
//!   new ticket. A ticket is move-only and names its pacer and its offer: only the latest offer
//!   of a queue can be consumed, once, on the pacer that made it. Any other ticket (from another
//!   pacer, superseded by a newer offer of the same head, or for a queue consumed since) is
//!   refused, [`PacerError::StaleTicket`], and removes nothing.
//!
//! The pacer is sans-IO: it reads no clock, and `now` must not go backward across commits.

use alloc_types::{BTreeMap, BinaryHeap, Reverse, VecDeque};
use core::fmt;
use core::net::IpAddr;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};

use netcore_base::ErrorCode;
use netcore_proto::Time;
use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::{Addr, AddrSet};

use crate::send::{MAX_BATCH_BYTES, Outgoing};
use crate::socket::SocketPair;

mod alloc_types {
    pub(super) use std::cmp::Reverse;
    pub(super) use std::collections::{BTreeMap, BinaryHeap, VecDeque};
}

/// The longest flush interval: one second. Longer would not be a flush.
pub const MAX_INTERVAL_US: u64 = 1_000_000;
/// The most datagrams a pacer holds.
pub const MAX_CAPACITY: usize = 1 << 20;

/// A pacer refusal (codes `0x4200..=0x42FF`, M2-WP18's range inside netcore-io's block).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacerError {
    /// An interval of 0 or over [`MAX_INTERVAL_US`], or a capacity of 0 or over [`MAX_CAPACITY`].
    Config,
    /// Every slot holds a queued datagram.
    Full,
    /// A datagram over `MAX_DATAGRAM`.
    TooLarge,
    /// An empty datagram: the protocol sends none.
    Empty,
    /// A `now` before the last commit's.
    Backward,
    /// A due time past `u64::MAX` microseconds.
    Overflow,
    /// A ticket that is not this pacer's latest offer of its queue: it came from another pacer,
    /// a newer offer superseded it, or it was consumed already. Nothing was removed.
    StaleTicket,
    /// A source that is not the address of the socket for the destination's family. Nothing was
    /// queued.
    Source,
    /// A destination of a family the pair has no socket for. Nothing was queued.
    Family,
}

impl ErrorCode for PacerError {
    fn code(&self) -> u16 {
        match self {
            Self::Config => 0x4200,
            Self::Full => 0x4201,
            Self::TooLarge => 0x4202,
            Self::Empty => 0x4203,
            Self::Backward => 0x4204,
            Self::Overflow => 0x4205,
            Self::StaleTicket => 0x4206,
            Self::Source => 0x4207,
            Self::Family => 0x4208,
        }
    }
}

impl fmt::Display for PacerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "pacer interval or capacity out of range",
            Self::Full => "pacer full",
            Self::TooLarge => "datagram over MAX_DATAGRAM",
            Self::Empty => "empty datagram",
            Self::Backward => "now before the last commit",
            Self::Overflow => "due time overflows",
            Self::StaleTicket => "ticket is not this pacer's latest offer of its queue",
            Self::Source => "source is not the destination family's socket address",
            Self::Family => "no socket for the destination's family",
        })
    }
}

impl core::error::Error for PacerError {}

/// A pacer's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacerConfig {
    /// The flush interval, in microseconds: the span a flush's datagrams are spread over.
    pub interval_us: u64,
    /// The most datagrams queued at once.
    pub capacity: usize,
}

/// Pacer instance numbers, so a ticket names its pacer.
static PACERS: AtomicU64 = AtomicU64::new(0);

/// A queue's key: the destination. Its socket follows from its family, so the destination alone
/// names the (socket, destination) pair. Ordered, so the pacer's map has no hash order.
type Key = (IpAddr, u16, Option<u32>);

fn key_of(destination: &Addr) -> Key {
    (destination.ip(), destination.port(), destination.scope_id())
}

/// One queued datagram.
#[derive(Clone, Copy, Debug)]
struct Slot {
    key: Key,
    len: usize,
    /// The due time; `None` until its flush commits.
    due: Option<Time>,
    /// The push sequence number of the datagram in this slot: a heap entry naming another is
    /// stale.
    seq: u64,
    live: bool,
}

/// A destination's datagrams, in push order.
#[derive(Debug)]
struct Queue {
    /// The address of the socket of the destination's family.
    source: Addr,
    destination: Addr,
    slots: VecDeque<usize>,
    /// The latest offer made of this queue's head, the only one [`Pacer::consume`] takes; `None`
    /// before the first.
    offer: Option<u64>,
}

/// What [`Pacer::consume`] removes: the batch [`Pacer::next_batch`] offered. Move-only, so one
/// ticket is consumed once. It names its pacer and its offer, and only a queue's latest offer is
/// consumed: an offer is superseded by the next offer of the same queue (a re-offer after a send
/// that would block, at the same or another count) and spent by its consume.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    pacer: u64,
    key: Key,
    count: usize,
    offer: u64,
}

/// One batch due now: datagrams to one destination, ready to send as one [`Outgoing`].
/// Move-only, as its [`Ticket`] is.
#[derive(Debug, PartialEq, Eq)]
pub struct Batch<'a> {
    /// The socket it leaves from: the address of the socket of the destination's family.
    pub source: Addr,
    /// Where to.
    pub destination: Addr,
    /// The datagrams, back to back.
    pub contents: &'a [u8],
    /// `None` for one datagram; their common length otherwise.
    pub segment_size: Option<NonZeroUsize>,
    /// How many datagrams.
    pub count: usize,
    /// What to hand [`Pacer::consume`] once the batch is sent or refused.
    pub ticket: Ticket,
}

impl Batch<'_> {
    /// The batch as a send.
    #[must_use]
    pub const fn outgoing(&self) -> Outgoing<'_> {
        Outgoing {
            source: Some(self.source),
            destination: self.destination,
            contents: self.contents,
            segment_size: self.segment_size,
        }
    }
}

/// The pacer (C18).
#[derive(Debug)]
pub struct Pacer {
    /// This pacer's instance number.
    id: u64,
    interval_us: u64,
    locals: AddrSet,
    /// The last offer number issued.
    offers: u64,
    data: Vec<[u8; MAX_DATAGRAM]>,
    slots: Vec<Slot>,
    free: Vec<usize>,
    queues: BTreeMap<Key, Queue>,
    /// Slots pushed since the last commit, in push order.
    open: Vec<(Key, usize)>,
    /// Every scheduled slot by (due, seq); entries whose slot moved on are skipped.
    heap: BinaryHeap<Reverse<(Time, u64, usize)>>,
    seq: u64,
    last_commit: Option<Time>,
    /// The `now` of the last commit that had something pushed: a later commit at that `now` is more
    /// of the same turn. An empty commit never sets it (M2-WP19 fix round 6, PAC5-2).
    flushed_at: Option<Time>,
    scratch: Vec<u8>,
}

impl Pacer {
    /// A pacer with every slot allocated, for `pair`. Crate-private: a pacer exists only inside the
    /// [`crate::PacedPair`] of the pair it was made for, so it cannot be used with another.
    ///
    /// # Errors
    /// [`PacerError::Config`].
    pub(crate) fn new(config: PacerConfig, pair: &SocketPair) -> Result<Self, PacerError> {
        Self::with_locals(config, pair.addr_set())
    }

    /// [`Pacer::new`] for a pair's address set; tests drive the pacer without sockets.
    pub(crate) fn with_locals(config: PacerConfig, locals: AddrSet) -> Result<Self, PacerError> {
        if config.interval_us == 0
            || config.interval_us > MAX_INTERVAL_US
            || config.capacity == 0
            || config.capacity > MAX_CAPACITY
        {
            return Err(PacerError::Config);
        }
        let empty = Slot {
            key: (IpAddr::from([0u8; 4]), 0, None),
            len: 0,
            due: None,
            seq: 0,
            live: false,
        };
        Ok(Self {
            // Wraps after 2^64 pacers; a ticket outliving that many is not a case.
            id: PACERS.fetch_add(1, Ordering::Relaxed),
            interval_us: config.interval_us,
            locals,
            offers: 0,
            data: vec![[0u8; MAX_DATAGRAM]; config.capacity],
            slots: vec![empty; config.capacity],
            free: (0..config.capacity).rev().collect(),
            queues: BTreeMap::new(),
            open: Vec::with_capacity(config.capacity),
            heap: BinaryHeap::with_capacity(config.capacity),
            seq: 0,
            last_commit: None,
            flushed_at: None,
            scratch: Vec::with_capacity(MAX_BATCH_BYTES),
        })
    }

    /// Datagrams queued, committed or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len().wrapping_sub(self.free.len())
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.free.len() == self.slots.len()
    }

    /// Queues a datagram into the open flush. `source` is `None` or the address of the socket for
    /// the destination's family; both join the destination's one queue.
    ///
    /// # Errors
    /// [`PacerError::Empty`], [`PacerError::TooLarge`], [`PacerError::Source`] or
    /// [`PacerError::Full`]; nothing queued.
    pub fn push(
        &mut self,
        source: Option<Addr>,
        destination: Addr,
        datagram: &[u8],
    ) -> Result<(), PacerError> {
        if datagram.is_empty() {
            return Err(PacerError::Empty);
        }
        if datagram.len() > MAX_DATAGRAM {
            return Err(PacerError::TooLarge);
        }
        let local = self.local_for(&destination)?;
        if source.is_some_and(|s| s != local) {
            return Err(PacerError::Source);
        }
        let Some(&index) = self.free.last() else {
            return Err(PacerError::Full);
        };
        let (Some(bytes), Some(slot)) = (self.data.get_mut(index), self.slots.get_mut(index))
        else {
            return Err(PacerError::Full);
        };
        let Some(dst) = bytes.get_mut(..datagram.len()) else {
            return Err(PacerError::TooLarge);
        };
        dst.copy_from_slice(datagram);
        self.free.pop();
        self.seq = self.seq.wrapping_add(1);
        let key = key_of(&destination);
        *slot = Slot {
            key,
            len: datagram.len(),
            due: None,
            seq: self.seq,
            live: true,
        };
        let queue = self.queues.entry(key).or_insert_with(|| Queue {
            source: local,
            destination,
            slots: VecDeque::new(),
            offer: None,
        });
        queue.slots.push_back(index);
        self.open.push((key, index));
        Ok(())
    }

    /// Closes the open flush at `now` and spreads it over the interval.
    ///
    /// # Errors
    /// [`PacerError::Backward`] for a `now` before the last commit's, or
    /// [`PacerError::Overflow`]; nothing changes.
    pub fn commit(&mut self, now: Time) -> Result<(), PacerError> {
        if self.last_commit.is_some_and(|t| now < t) {
            return Err(PacerError::Backward);
        }
        // Nothing pushed: no flush, and no earlier datagram made late (M2-WP19 fix round 4, RUN3-3).
        if self.open.is_empty() {
            self.last_commit = Some(now);
            return Ok(());
        }
        // More of the same `now`'s egress, after a flush at that `now`: its datagrams spread, the
        // earlier flush's left as they are. An empty commit opens no turn (fix round 6, PAC5-2).
        let same_turn = self.flushed_at == Some(now);
        // Every due time first, so an overflow changes nothing. Per key: (its count n in this
        // flush, the next k).
        let mut per_key: BTreeMap<Key, (usize, usize)> = BTreeMap::new();
        for (key, _) in &self.open {
            let e = per_key.entry(*key).or_insert((0, 0));
            e.0 = e.0.wrapping_add(1);
        }
        // Each queue's due times stay non-decreasing in push order (M2-WP19 fix round 5, RUN4-1):
        // `next_batch` serves a queue from its head, so a new datagram due before an earlier one still
        // queued would stall the pacer. Without the late pass, an earlier datagram can be due after
        // `now`, so a new one is due no earlier than the latest already queued for its key.
        let mut floor: BTreeMap<Key, Time> = BTreeMap::new();
        if same_turn {
            for key in per_key.keys() {
                let latest = self.queues.get(key).and_then(|q| {
                    q.slots
                        .iter()
                        .filter_map(|i| self.slots.get(*i).and_then(|slot| slot.due))
                        .max()
                });
                if let Some(t) = latest {
                    floor.insert(*key, t);
                }
            }
        }
        let mut dues = Vec::with_capacity(self.open.len());
        for (key, _) in &self.open {
            let Some((n, k)) = per_key.get_mut(key) else {
                return Err(PacerError::Overflow);
            };
            let due = spread(now, self.interval_us, *k, *n)?;
            dues.push(floor.get(key).map_or(due, |f| due.max(*f)));
            *k = k.wrapping_add(1);
        }
        // A datagram of an earlier flush still queued is late: due now, ahead of this flush's.
        if !same_turn {
            for slot in &mut self.slots {
                if let (true, Some(due)) = (slot.live, slot.due) {
                    slot.due = Some(due.min(now));
                }
            }
        }
        for ((_, index), due) in self.open.drain(..).zip(dues) {
            if let Some(slot) = self.slots.get_mut(index) {
                slot.due = Some(due);
            }
        }
        self.heap.clear();
        for (index, slot) in self.slots.iter().enumerate() {
            if let (true, Some(due)) = (slot.live, slot.due) {
                self.heap.push(Reverse((due, slot.seq, index)));
            }
        }
        self.last_commit = Some(now);
        self.flushed_at = Some(now);
        Ok(())
    }

    /// The earliest due time of a committed datagram, if any.
    pub fn next_due(&mut self) -> Option<Time> {
        self.top().map(|(due, _)| due)
    }

    /// The batch at the head of the earliest-due destination, if it is due at `now`: as many of
    /// its due datagrams as `max_segments` (the socket's `max_gso_segments()`) and
    /// [`MAX_BATCH_BYTES`] allow. Nothing is removed until [`Pacer::consume`].
    pub fn next_batch(&mut self, now: Time, max_segments: NonZeroUsize) -> Option<Batch<'_>> {
        let (due, index) = self.top()?;
        if due > now {
            return None;
        }
        let key = self.slots.get(index)?.key;
        self.offers = self.offers.wrapping_add(1);
        let offer = self.offers;
        let queue = self.queues.get_mut(&key)?;
        queue.offer = Some(offer);
        let queue = &*queue;
        self.scratch.clear();
        let mut count = 0usize;
        let mut segment = 0usize;
        for &i in &queue.slots {
            let (Some(slot), Some(bytes)) = (self.slots.get(i), self.data.get(i)) else {
                break;
            };
            let ready = slot.live && slot.due.is_some_and(|d| d <= now);
            let fits = count < max_segments.get()
                && matches!(self.scratch.len().checked_add(slot.len), Some(t) if t <= MAX_BATCH_BYTES);
            // Every segment but the last has the first's length; a shorter one ends the batch.
            let shape = count == 0 || slot.len <= segment;
            if !(ready && fits && shape) {
                break;
            }
            let Some(src) = bytes.get(..slot.len) else {
                break;
            };
            self.scratch.extend_from_slice(src);
            count = count.wrapping_add(1);
            if count == 1 {
                segment = slot.len;
            } else if slot.len < segment {
                break;
            }
        }
        if count == 0 {
            return None;
        }
        Some(Batch {
            source: queue.source,
            destination: queue.destination,
            contents: &self.scratch,
            segment_size: if count > 1 {
                NonZeroUsize::new(segment)
            } else {
                None
            },
            count,
            ticket: Ticket {
                pacer: self.id,
                key,
                count,
                offer,
            },
        })
    }

    /// Removes the batch `ticket` names: sent, or refused for good.
    ///
    /// # Errors
    /// [`PacerError::StaleTicket`] when the ticket is not this pacer's latest offer of its
    /// queue; nothing is removed.
    pub fn consume(&mut self, ticket: Ticket) -> Result<(), PacerError> {
        if ticket.pacer != self.id {
            return Err(PacerError::StaleTicket);
        }
        let Some(queue) = self.queues.get_mut(&ticket.key) else {
            return Err(PacerError::StaleTicket);
        };
        // Only the queue's latest offer: an earlier one may name another count, and a consumed one
        // a head that is gone. The latest is unspent, so nothing has left the queue since it was
        // made (only `consume` removes, from the head), and every datagram it counted is still
        // there and committed (a commit never uncommits).
        // Offer numbers are unique within the pacer, so once this one is consumed (the ticket is
        // moved in) no other ticket can name it: it needs no clearing.
        if queue.offer != Some(ticket.offer) {
            return Err(PacerError::StaleTicket);
        }
        for _ in 0..ticket.count {
            let Some(index) = queue.slots.pop_front() else {
                break;
            };
            if let Some(slot) = self.slots.get_mut(index) {
                slot.live = false;
                slot.due = None;
            }
            self.free.push(index);
        }
        if queue.slots.is_empty() {
            self.queues.remove(&ticket.key);
        }
        Ok(())
    }

    /// The address of the socket for `destination`'s family.
    fn local_for(&self, destination: &Addr) -> Result<Addr, PacerError> {
        let port = self.locals.port();
        let local = match destination.ip() {
            IpAddr::V4(_) => self.locals.v4().map(|ip| Addr::v4(ip, port)),
            IpAddr::V6(_) => self.locals.v6().map(|ip| Addr::v6(ip, port)),
        };
        match local {
            Some(Ok(local)) => Ok(local),
            // No socket of that family.
            None => Err(PacerError::Family),
            // Never, for a valid set: its address has no `Addr` form.
            Some(Err(_)) => Err(PacerError::Family),
        }
    }

    /// The earliest live heap entry, dropping stale ones.
    fn top(&mut self) -> Option<(Time, usize)> {
        while let Some(&Reverse((due, seq, index))) = self.heap.peek() {
            let current = self
                .slots
                .get(index)
                .is_some_and(|s| s.live && s.seq == seq && s.due == Some(due));
            if current {
                return Some((due, index));
            }
            self.heap.pop();
        }
        None
    }
}

/// `now + k × interval / n`, checked.
fn spread(now: Time, interval_us: u64, k: usize, n: usize) -> Result<Time, PacerError> {
    let k = u64::try_from(k).map_err(|_| PacerError::Overflow)?;
    let n = u64::try_from(n).map_err(|_| PacerError::Overflow)?;
    let offset = interval_us
        .checked_mul(k)
        .and_then(|x| x.checked_div(n))
        .ok_or(PacerError::Overflow)?;
    now.checked_add_micros(offset)
        .map_err(|_| PacerError::Overflow)
}
