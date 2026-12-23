//! The normative core (CONTRACTS.md C6; PROTOCOL §Reliability layer).
//!
//! It owns everything whose behaviour PROTOCOL fixes: the sequence and ack state, the sent
//! ledger, the fragment store, reassembly and the receive path. It takes no time and draws
//! no entropy. A scheduler drives its send side through [`PacketPlan`]s; vectors and the
//! receiver fuzz target drive it directly.
//!
//! **Receive** runs PROTOCOL Data steps 8–12 in order. Steps 8–11 only read: the body is
//! decoded into fixed-capacity scratch, then every step-11 check runs against the state as
//! it was before the packet. Only an ACCEPT reaches step 12, which commits. So every result
//! other than ACCEPT changes nothing but the stats counters (the PROTOCOL table's "local
//! drop counters excepted"). The one exception is [`RxFatal::Internal`], an invariant
//! failure no input reaches, which may stop part-way through step 12; it is FATAL, so the
//! connection is discarded with it. A receive while a delivery is still pending is refused
//! with [`ReceiveError::Undrained`] before anything is read, and changes nothing at all:
//! the caller drains and resubmits the same plaintext. Before step 8 a receive settles the
//! delivery stores (`settle`), which moves bytes between reserved stores without changing
//! what the endpoint delivers or how it answers.
//!
//! **Delivery** lends from where a receive leaves the bytes. Every window fragment of an
//! accepted packet is stored in its slot, so a message whose fragments all arrived since
//! the last receive is lent from its slot (one fragment) or copied into `assembly` when
//! polled (several); a message begun in an earlier receive completes in `assembly`. The
//! fragments of a message still incomplete stay held in their slots until the deliveries
//! are drained, then join `assembly`. The slots a delivery lends are not written again
//! before the next receive, which runs only once every delivery is drained.
//!
//! **Write** validates the whole plan, then writes and commits. S1 (consecutive seqs), S2
//! (refused at 2¹⁵ above `acked`), S3/S4 (chunks fixed at submission), S5 (the window), S6
//! (1175 plaintext bytes) and S10 (the receive state at the moment of writing) hold by
//! construction.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use core::ops::Range;

use netcore_base::codec::Writer;

use super::error::{ReceiveError, ReserveError, RxFatal, SendError, WriteError};
use super::packet::{
    Message, PacketHeader, parse_packet, unreliable_wire_len, write_header, write_message,
};
use super::plan::{MAX_PLAN_FRAGMENTS, MAX_PLAN_UNRELIABLE, PacketPlan};
use super::queues::{FragmentInfo, ReliableStore, UnreliableQueue};
use super::{Config, HEADER_LEN, MAX_BODY, MAX_CHUNK, MAX_PLAINTEXT, S2_LIMIT, seq_diff};
use crate::{Disposition, MsgId, Seq, UnreliableTicket};

/// The fragment window as a slot count.
const WINDOW_SLOTS: usize = 1024;
/// The window's chunk bytes: one largest chunk per slot. Out-of-order fragments must be
/// buffered for the whole window (PROTOCOL Data step 11; C8's receiver traces assume it),
/// and a chunk may be 1163 bytes whatever the configuration, so this is the bound.
const WINDOW_BYTES: usize = WINDOW_SLOTS * MAX_CHUNK;
/// The 64-bit words of a ledger entry's fragment bitmap: one bit per window id.
const ID_WORDS: usize = WINDOW_SLOTS / 64;
/// The most deliveries one receive makes: a reliable message per fragment that becomes
/// contiguous (at most the window), and the unreliable messages of one body.
const READY_CAP: usize = WINDOW_SLOTS + MAX_PLAN_UNRELIABLE;
/// The most seqs one packet's acknowledgement names: `a` and its 32 ack bits.
pub const MAX_ACKNOWLEDGED: usize = 33;

/// Widens a fragment id and adds one. Exact for every `u32`: the sum is at most 2³², far
/// below `u64::MAX` (clippy's overflow lint proves it from the types).
fn id_successor(id: u32) -> u64 {
    u64::from(id) + 1
}

/// One sent packet in the ledger.
#[derive(Clone, Copy, Debug, Default)]
struct LedgerEntry {
    /// The unwrapped seq; 0 for an empty slot (0 is never a seq).
    seq: u64,
    acked: bool,
    /// S5's base when it was written: every fragment it carried is in `[base, base + 1024)`.
    base: u64,
    /// Bit `i` set: it carried fragment `base + i`.
    ids: [u64; ID_WORDS],
}

/// A window slot's header; its chunk is at `slot × 1163` in the window's bytes.
#[derive(Clone, Copy, Debug, Default)]
struct RxSlot {
    /// Stored and not yet contiguous. A slot whose fragment has become contiguous keeps
    /// its id, length and bytes until the next receive, for the deliveries that lend them.
    present: bool,
    id: u32,
    is_final: bool,
    len: u16,
}

/// The receive window: slot headers, fragment `id` at `id mod 1024`, and their chunks,
/// `WINDOW_BYTES` reserved.
struct RxWindow {
    slots: Vec<RxSlot>,
    bytes: Box<[u8]>,
}

impl core::fmt::Debug for RxWindow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Each slot with the bytes its header covers: the state, without the 1.2 MB of
        // reserved room around it.
        f.debug_list()
            .entries(self.slots.iter().enumerate().map(|(i, s)| {
                let bytes = slot_range(i, usize::from(s.len)).and_then(|r| self.bytes.get(r));
                (s, bytes)
            }))
            .finish()
    }
}

/// A delivery made by the last receive and not yet polled. Its bytes stay where the receive
/// left them until it is polled: no receive runs while one is pending.
#[derive(Clone, Copy, Debug)]
enum Ready {
    /// A reliable message begun in an earlier receive, completed in `assembly`.
    Assembled,
    /// A reliable message whose fragments `first..=last` are all in their window slots.
    Slots { first: u32, last: u32 },
    /// An unreliable message at `from` in `unreliable_bytes`.
    Unreliable { from: u16, len: u16 },
}

/// The delivery lent by the last `poll_delivery`, until the next mutating call.
#[derive(Debug, Default)]
enum Lent {
    #[default]
    None,
    /// In `assembly`, which the end of the loan clears.
    Assembly,
    /// A single-fragment message, at `start` in the window's bytes.
    Slot { start: usize, len: usize },
    /// At `from` in `unreliable_bytes`.
    Unreliable { from: usize, len: usize },
}

/// The window bytes of slot `slot` holding a `len`-byte chunk.
fn slot_range(slot: usize, len: usize) -> Option<Range<usize>> {
    let start = slot.checked_mul(MAX_CHUNK)?;
    if len > MAX_CHUNK {
        return None;
    }
    Some(start..start.checked_add(len)?)
}

/// A fragment of the packet being received, in the window.
#[derive(Clone, Debug)]
struct ScratchFragment {
    id: u32,
    is_final: bool,
    range: Range<usize>,
}

/// A delivery's channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryKind {
    /// A reliable message, complete and in order.
    Reliable,
    /// An unreliable message.
    Unreliable,
}

/// A delivered message, borrowed until the next mutating call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery<'a> {
    kind: DeliveryKind,
    bytes: &'a [u8],
}

impl<'a> Delivery<'a> {
    /// The channel it arrived on.
    #[must_use]
    pub const fn kind(&self) -> DeliveryKind {
        self.kind
    }

    /// The message.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Why a receive ended as it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome {
    /// ACCEPT (step 12).
    Accepted,
    /// IGNORE-AFTER-AUTH: the seq was received already (step 9).
    Duplicate,
    /// IGNORE-AFTER-AUTH: the seq is older than the 33 the ack state tracks (step 9).
    Stale,
    /// FATAL, with its reason.
    Fatal(RxFatal),
}

impl RxOutcome {
    /// The PROTOCOL disposition.
    #[must_use]
    pub const fn disposition(self) -> Disposition {
        match self {
            Self::Accepted => Disposition::Accept,
            Self::Duplicate | Self::Stale => Disposition::IgnoreAfterAuth,
            Self::Fatal(_) => Disposition::Fatal,
        }
    }
}

/// The result of [`Core::receive`]: the disposition and the newly acknowledged seqs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    outcome: RxOutcome,
    acknowledged: [Seq; MAX_ACKNOWLEDGED],
    acknowledged_len: usize,
}

impl Received {
    const fn new(outcome: RxOutcome) -> Self {
        Self {
            outcome,
            acknowledged: [Seq::new(0); MAX_ACKNOWLEDGED],
            acknowledged_len: 0,
        }
    }

    /// The disposition (PROTOCOL §Receive processing).
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        self.outcome.disposition()
    }

    /// The disposition with its reason.
    #[must_use]
    pub const fn outcome(&self) -> RxOutcome {
        self.outcome
    }

    /// The local seqs this packet newly acknowledged among the send history (RX2),
    /// ascending. Empty unless the packet was accepted and the newest received.
    pub fn acknowledged(&self) -> impl ExactSizeIterator<Item = Seq> + Clone + '_ {
        self.acknowledged
            .iter()
            .copied()
            .take(self.acknowledged_len)
    }
}

/// The core's counters. Each counts modulo 2⁶⁴.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreStats {
    /// Data packets written (n).
    pub packets_sent: u64,
    /// Plaintext bytes written.
    pub bytes_sent: u64,
    /// Chunk bytes of every fragment written, first sends and retransmissions.
    pub fragment_bytes_sent: u64,
    /// Fragments written, first sends and retransmissions.
    pub fragments_sent: u64,
    /// Unreliable messages carried by a packet.
    pub unreliable_sent: u64,
    /// Unreliable messages dropped unsent through `drop_unreliable_through`.
    pub unreliable_dropped: u64,
    /// Data plaintexts accepted.
    pub packets_accepted: u64,
    /// IGNORE-AFTER-AUTH: duplicate seqs.
    pub packets_duplicate: u64,
    /// IGNORE-AFTER-AUTH: stale seqs.
    pub packets_stale: u64,
    /// FATAL receives.
    pub packets_fatal: u64,
    /// Reliable messages delivered.
    pub reliable_delivered: u64,
    /// Unreliable messages delivered.
    pub unreliable_delivered: u64,
}

/// A receiver trace's initial state (CONTRACTS.md C8 › Receiver traces). Test only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialState {
    /// Local seqs sent.
    pub n: u64,
    /// Local seqs 1..=acked are acknowledged; (acked, n] are not and carried no fragments.
    pub acked: u64,
    /// Whether a remote seq has been accepted.
    pub has_remote: bool,
    /// The newest remote seq accepted.
    pub remote_seq: u16,
    /// The ack bits for the 32 seqs before `remote_seq`.
    pub bits: u32,
    /// The next reliable fragment id expected, in [0, 2³²].
    pub next_expected: u64,
}

/// The normative core of one reliable endpoint.
#[derive(Debug)]
pub struct Core {
    config: Config,
    history: NonZeroU64,
    // Send state (PROTOCOL §Sequence model).
    n: u64,
    acked: u64,
    ledger: Vec<LedgerEntry>,
    pub(super) reliable: ReliableStore,
    unreliable: UnreliableQueue,
    // Receive state.
    has_remote: bool,
    remote_seq: u16,
    bits: u32,
    /// In [0, 2³²].
    next_expected: u64,
    /// The receive window's stored fragments.
    rx: RxWindow,
    /// The message being assembled: its fragments `[held_from, next_expected)` are still in
    /// their slots (they join `assembly` at the start of the next receive), and the bytes
    /// before them are in `assembly`. Between receives `assembly` may instead hold the
    /// message lent or ready as `Ready::Assembled`, or a lent multi-fragment copy.
    held_from: u64,
    /// Reserved at the receive maximum, the largest message (step 11's over-maximum check).
    assembly: Vec<u8>,
    /// The last receive's deliveries, in delivery order.
    ready: VecDeque<Ready>,
    lent: Lent,
    /// The last receive's unreliable payloads.
    unreliable_bytes: Vec<u8>,
    /// `poll_delivery` found the state inconsistent: the next receive is FATAL.
    fault: bool,
    /// Makes the next lend fail as an invariant fault would (test only).
    #[cfg(test)]
    lend_fault: bool,
    scratch_fragments: Vec<ScratchFragment>,
    scratch_unreliable: Vec<Range<usize>>,
    stats: CoreStats,
}

/// Counts one more, modulo 2⁶⁴ (a statistics counter).
const fn bump(c: &mut u64) {
    *c = c.wrapping_add(1);
}

/// Adds to a statistics counter, modulo 2⁶⁴. The `as` widening is exact: usize is at most
/// 64 bits on every supported target.
const fn bump_by(c: &mut u64, by: usize) {
    *c = c.wrapping_add(by as u64);
}

impl Core {
    /// A core for a new connection: nothing sent or received.
    ///
    /// # Errors
    /// [`ReserveError::Refused`] when the allocator refuses one of the large reservations
    /// (the send rings, the receive window, the ledger, reassembly); nothing is kept.
    pub fn new(config: Config) -> Result<Self, ReserveError> {
        let history = config.history_divisor();
        let assembly = super::reserve_exact(config.max_receive_len())?;
        Ok(Self {
            config,
            history,
            n: 0,
            acked: 0,
            ledger: super::reserve_filled(config.send_history_len(), LedgerEntry::default())?,
            reliable: ReliableStore::new(config.reliable_ring())?,
            unreliable: UnreliableQueue::new(config.unreliable_ring())?,
            has_remote: false,
            remote_seq: 0,
            bits: 0,
            next_expected: 0,
            rx: RxWindow {
                slots: alloc::vec![RxSlot::default(); WINDOW_SLOTS],
                bytes: super::reserve_zeroed(WINDOW_BYTES)?.into_boxed_slice(),
            },
            held_from: 0,
            assembly,
            ready: VecDeque::with_capacity(READY_CAP),
            lent: Lent::None,
            unreliable_bytes: Vec::with_capacity(MAX_BODY),
            fault: false,
            #[cfg(test)]
            lend_fault: false,
            scratch_fragments: Vec::with_capacity(MAX_PLAN_FRAGMENTS),
            scratch_unreliable: Vec::with_capacity(MAX_PLAN_UNRELIABLE),
            stats: CoreStats::default(),
        })
    }

    /// A core in a receiver trace's initial state (C8), or
    /// [`InitStateError::Invalid`](super::InitStateError::Invalid) when the state is not
    /// one S1–S6 can reach. Test only.
    ///
    /// # Errors
    /// [`InitStateError::Invalid`](super::InitStateError::Invalid).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn with_initial_state(
        config: Config,
        init: InitialState,
    ) -> Result<Self, super::InitStateError> {
        use super::InitStateError::Invalid;
        let valid = init.acked <= init.n
            && init.n < (1 << 52)
            && init.n.checked_sub(init.acked).ok_or(Invalid)? < S2_LIMIT
            && init.next_expected <= (1 << 32)
            && (init.has_remote || (init.remote_seq == 0 && init.bits == 0))
            && (init.has_remote || (init.acked == 0 && init.next_expected == 0));
        if !valid {
            return Err(Invalid);
        }
        let mut core = Self::new(config).map_err(super::InitStateError::Reserve)?;
        core.n = init.n;
        core.acked = init.acked;
        core.has_remote = init.has_remote;
        core.remote_seq = init.remote_seq;
        core.bits = init.bits;
        core.next_expected = init.next_expected;
        core.held_from = init.next_expected;
        // Seqs in (n − history, n] are in the ledger: acknowledged up to `acked`, and none
        // carried a fragment.
        let span = u64::try_from(core.ledger.len())
            .ok()
            .and_then(|l| l.checked_sub(1))
            .ok_or(Invalid)?;
        // The oldest seq still in the history; seqs start at 1.
        let oldest = match init.n.checked_sub(span) {
            Some(o) if o >= 1 => o,
            _ => 1,
        };
        for seq in oldest..=init.n {
            let slot = usize::try_from(seq % core.history).map_err(|_| Invalid)?;
            let entry = core.ledger.get_mut(slot).ok_or(Invalid)?;
            *entry = LedgerEntry {
                seq,
                acked: seq <= init.acked,
                base: 0,
                ids: [0; ID_WORDS],
            };
        }
        Ok(core)
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Packets sent so far, n; also the newest unwrapped seq.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.n
    }

    /// The newest of its own seqs the peer has acknowledged (0 before any).
    #[must_use]
    pub const fn acked(&self) -> u64 {
        self.acked
    }

    /// Whether the next `write_packet` would hit S2's limit.
    #[must_use]
    pub fn at_send_limit(&self) -> bool {
        self.next_seq().is_none()
    }

    /// The seq the next packet would carry, or `None` when S2 forbids it.
    fn next_seq(&self) -> Option<u64> {
        let seq = self.n.checked_add(1)?;
        (seq.checked_sub(self.acked)? < S2_LIMIT).then_some(seq)
    }

    /// The ack and ack bits the next packet would carry, without writing one (C9 `0x0D`).
    /// Test only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn ack_state(&self) -> (u16, u32) {
        (self.remote_seq, self.bits)
    }

    /// The next fragment id expected, in [0, 2³²]. Test only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn next_expected(&self) -> u64 {
        self.next_expected
    }

    /// Every reserved store as (address, capacity): none may change after construction.
    /// Test only.
    #[cfg(test)]
    pub(super) fn reservations(&self) -> [(usize, usize); 10] {
        fn of<T>(v: &[T], cap: usize) -> (usize, usize) {
            (v.as_ptr() as usize, cap)
        }
        [
            of(&self.ledger, self.ledger.capacity()),
            of(&self.rx.slots, self.rx.slots.capacity()),
            of(&self.rx.bytes, self.rx.bytes.len()),
            of(&self.assembly, self.assembly.capacity()),
            (0, self.ready.capacity()),
            of(&self.unreliable_bytes, self.unreliable_bytes.capacity()),
            of(&self.scratch_fragments, self.scratch_fragments.capacity()),
            of(&self.scratch_unreliable, self.scratch_unreliable.capacity()),
            (0, self.reliable.reserved_bytes()),
            (0, self.unreliable.reserved_bytes()),
        ]
    }

    /// Makes the next `poll_delivery` meet an invariant fault (test only).
    #[cfg(test)]
    pub(crate) const fn fault_next_delivery_for_test(&mut self) {
        self.lend_fault = true;
    }

    /// Breaks the unreliable queue's occupancy invariant (test only).
    #[cfg(test)]
    pub(super) fn break_unreliable_for_test(&mut self) {
        self.unreliable.zero_charge_for_test();
    }

    /// The bytes the core reserves at construction, by store. Test only.
    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> [(&'static str, usize); 9] {
        use core::mem::size_of;
        [
            (
                "reliable send ring + window index",
                self.reliable.reserved_bytes(),
            ),
            ("unreliable send ring", self.unreliable.reserved_bytes()),
            (
                "ledger",
                self.ledger
                    .capacity()
                    .wrapping_mul(size_of::<LedgerEntry>()),
            ),
            (
                "receive slot headers",
                self.rx.slots.capacity().wrapping_mul(size_of::<RxSlot>()),
            ),
            ("receive window bytes", self.rx.bytes.len()),
            ("assembly", self.assembly.capacity()),
            (
                "ready queue",
                self.ready.capacity().wrapping_mul(size_of::<Ready>()),
            ),
            ("unreliable receive bytes", self.unreliable_bytes.capacity()),
            (
                "receive scratch",
                self.scratch_fragments
                    .capacity()
                    .wrapping_mul(size_of::<ScratchFragment>())
                    .wrapping_add(
                        self.scratch_unreliable
                            .capacity()
                            .wrapping_mul(size_of::<Range<usize>>()),
                    ),
            ),
        ]
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> CoreStats {
        self.stats
    }

    // ---- submission -------------------------------------------------------------------

    /// Queues an unreliable message and returns its ticket.
    ///
    /// # Errors
    /// [`SendError::TooLarge`] over 1164 bytes (one body), or [`SendError::Backpressure`]
    /// when the unreliable queue bound cannot take it. Nothing changes.
    pub fn send_unreliable(&mut self, msg: &[u8]) -> Result<UnreliableTicket, SendError> {
        self.unreliable
            .submit(msg, self.config.unreliable_queue_bytes())
    }

    /// Drops every queued unreliable message whose ticket is at most `ticket`, counting
    /// each one in stats, and returns how many it dropped.
    ///
    /// # Errors
    /// [`WriteError::InvalidPlan`] when the queue finds its own state inconsistent, which no
    /// input reaches; the caller closes the connection, as for any `InvalidPlan`.
    pub fn drop_unreliable_through(&mut self, ticket: UnreliableTicket) -> Result<u64, WriteError> {
        let dropped = self
            .unreliable
            .drop_through(ticket)
            .map_err(|_| WriteError::InvalidPlan)?;
        self.stats.unreliable_dropped = self.stats.unreliable_dropped.wrapping_add(dropped);
        Ok(dropped)
    }

    /// Queues a reliable message and returns its id, the id of its first fragment.
    ///
    /// # Errors
    /// [`SendError::TooLarge`] over the send direction's maximum,
    /// [`SendError::Backpressure`] when the reliable queue bound cannot take it, or
    /// [`SendError::IdsExhausted`] when it would need a fragment id above 2³² − 1 (S3; the
    /// caller must close). Nothing changes.
    pub fn send_reliable(&mut self, msg: &[u8]) -> Result<MsgId, SendError> {
        self.reliable.submit(
            msg,
            self.config.max_send(),
            self.config.reliable_queue_bytes(),
        )
    }

    // ---- what a scheduler may read -----------------------------------------------------

    /// S5's base: the lowest unreleased fragment id, or the next id when none is held.
    #[must_use]
    pub fn lowest_unreleased(&self) -> u64 {
        self.reliable.lowest_unreleased()
    }

    /// One past the newest fragment id queued.
    #[must_use]
    pub const fn next_fragment_id(&self) -> u64 {
        self.reliable.next_id()
    }

    /// Whether any reliable fragment is held (unsent or unacknowledged).
    #[must_use]
    pub fn has_reliable_pending(&self) -> bool {
        !self.reliable.is_empty()
    }

    /// A fragment that is queued, unreleased and within S5's window (below
    /// [`lowest_unreleased`](Self::lowest_unreleased) + 1024, the only ids a plan may
    /// name), or `None`.
    #[must_use]
    pub fn fragment(&self, id: u32) -> Option<FragmentInfo> {
        self.reliable.info(id)
    }

    /// The queued unreliable messages, oldest first, with their payload lengths. An item is
    /// [`WriteError::InvalidPlan`] when the queue finds its own state inconsistent, which no
    /// input reaches, and ends the walk.
    pub fn unreliable_queued(
        &self,
    ) -> impl Iterator<Item = Result<(UnreliableTicket, usize), WriteError>> + '_ {
        self.unreliable
            .iter()
            .map(|q| q.map_err(|_| WriteError::InvalidPlan))
    }

    /// The highest unreliable ticket queued.
    ///
    /// # Errors
    /// [`WriteError::InvalidPlan`] when the queue finds its own state inconsistent, which no
    /// input reaches.
    pub fn highest_unreliable(&self) -> Result<Option<UnreliableTicket>, WriteError> {
        self.unreliable
            .highest()
            .map_err(|_| WriteError::InvalidPlan)
    }

    /// Whether any unreliable message is queued.
    #[must_use]
    pub fn has_unreliable_queued(&self) -> bool {
        self.unreliable.has_queued()
    }

    /// The plaintext length `write_packet` would produce for `plan`, validating it as
    /// `write_packet` does except for the S2 limit and the buffer.
    ///
    /// # Errors
    /// [`WriteError::InvalidPlan`].
    pub fn plan_len(&self, plan: &PacketPlan) -> Result<usize, WriteError> {
        let mut size = HEADER_LEN;
        let window_end = self
            .reliable
            .lowest_unreleased()
            .checked_add(super::FRAGMENT_WINDOW)
            .ok_or(WriteError::InvalidPlan)?;
        for (i, id) in plan.fragments().enumerate() {
            if plan.fragments().take(i).any(|x| x == id) || u64::from(id) >= window_end {
                return Err(WriteError::InvalidPlan);
            }
            let info = self.reliable.info(id).ok_or(WriteError::InvalidPlan)?;
            size = size
                .checked_add(info.wire_len)
                .ok_or(WriteError::InvalidPlan)?;
        }
        for (i, t) in plan.unreliable().enumerate() {
            if plan.unreliable().take(i).any(|x| x == t) {
                return Err(WriteError::InvalidPlan);
            }
            let len = self
                .unreliable
                .len_of(t)
                .map_err(|_| WriteError::InvalidPlan)?
                .ok_or(WriteError::InvalidPlan)?;
            size = size
                .checked_add(unreliable_wire_len(len).ok_or(WriteError::InvalidPlan)?)
                .ok_or(WriteError::InvalidPlan)?;
        }
        if size > MAX_PLAINTEXT {
            return Err(WriteError::InvalidPlan);
        }
        Ok(size)
    }

    // ---- write -------------------------------------------------------------------------

    /// Writes the Data plaintext for `plan` into `out` and returns its seq and length.
    ///
    /// # Errors
    /// [`WriteError::SendLimit`] (S2: the caller must close), [`WriteError::InvalidPlan`] or
    /// [`WriteError::BufferTooSmall`]. On every `Err` no state changes, and on every `Err`
    /// that input can cause nothing is written to `out`.
    pub fn write_packet(
        &mut self,
        plan: &PacketPlan,
        out: &mut [u8],
    ) -> Result<(Seq, usize), WriteError> {
        let seq = self.next_seq().ok_or(WriteError::SendLimit)?;
        let len = self.plan_len(plan)?;
        if len > out.len() {
            return Err(WriteError::BufferTooSmall);
        }
        // Everything the commit needs, computed first: the fragments as a bitmap over S5's
        // window (which `plan_len` has checked holds every one of them), their chunk bytes,
        // and what carrying the tickets changes in the unreliable queue.
        let base = self.reliable.lowest_unreleased();
        let mut ids = [0u64; ID_WORDS];
        let mut fragment_bytes: usize = 0;
        for id in plan.fragments() {
            let d = u64::from(id)
                .checked_sub(base)
                .filter(|d| *d < super::FRAGMENT_WINDOW)
                .ok_or(WriteError::InvalidPlan)?;
            let word = usize::try_from(d / 64).map_err(|_| WriteError::InvalidPlan)?;
            let bit = u32::try_from(d % 64).map_err(|_| WriteError::InvalidPlan)?;
            *ids.get_mut(word).ok_or(WriteError::InvalidPlan)? |= 1u64.wrapping_shl(bit);
            let info = self.reliable.info(id).ok_or(WriteError::InvalidPlan)?;
            fragment_bytes = fragment_bytes.wrapping_add(info.len);
        }
        let take = self
            .unreliable
            .prepare_take(plan.unreliable())
            .map_err(|_| WriteError::InvalidPlan)?;
        // The ledger slot this seq takes.
        let slot = usize::try_from(seq % self.history).map_err(|_| WriteError::InvalidPlan)?;
        let entry = self.ledger.get_mut(slot).ok_or(WriteError::InvalidPlan)?;

        encode(
            &self.reliable,
            &self.unreliable,
            (self.remote_seq, self.bits),
            plan,
            seq,
            out,
        )?;

        // Commit: nothing below can fail.
        *entry = LedgerEntry {
            seq,
            acked: false,
            base,
            ids,
        };
        self.unreliable.apply_take(&take);
        self.n = seq;
        bump(&mut self.stats.packets_sent);
        bump_by(&mut self.stats.bytes_sent, len);
        bump_by(&mut self.stats.fragment_bytes_sent, fragment_bytes);
        bump_by(&mut self.stats.fragments_sent, plan.fragment_count());
        bump_by(&mut self.stats.unreliable_sent, plan.unreliable().len());
        Ok((Seq::new(seq), len))
    }

    // ---- receive -----------------------------------------------------------------------

    /// Whether a delivery the last receive made is still to be polled. `receive` refuses
    /// to run until none is.
    #[must_use]
    pub fn has_pending_delivery(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Processes one authenticated Data plaintext: PROTOCOL Data steps 8–12. Atomic: any
    /// result other than ACCEPT changes nothing but the stats counters. It takes no time;
    /// a scheduler samples RTT from the acknowledged seqs with its own clock.
    ///
    /// # Errors
    /// [`ReceiveError::Undrained`] while a delivery is pending
    /// ([`has_pending_delivery`](Self::has_pending_delivery)): nothing is read and nothing
    /// changes, so the caller drains `poll_delivery` and resubmits the same plaintext.
    pub fn receive(&mut self, plaintext: &[u8]) -> Result<Received, ReceiveError> {
        if self.has_pending_delivery() {
            return Err(ReceiveError::Undrained);
        }
        let settled = if self.fault {
            Err(RxOutcome::Fatal(RxFatal::Internal))
        } else {
            self.settle().map_err(RxOutcome::Fatal)
        };
        let result = match settled.and_then(|()| self.validate(plaintext)) {
            Ok(v) => match self.commit(plaintext, &v) {
                Ok(()) => {
                    let mut r = Received::new(RxOutcome::Accepted);
                    r.acknowledged = v.acknowledged;
                    r.acknowledged_len = v.acknowledged_len;
                    r
                }
                Err(f) => Received::new(RxOutcome::Fatal(f)),
            },
            Err(outcome) => Received::new(outcome),
        };
        let counter = match result.outcome {
            RxOutcome::Accepted => &mut self.stats.packets_accepted,
            RxOutcome::Duplicate => &mut self.stats.packets_duplicate,
            RxOutcome::Stale => &mut self.stats.packets_stale,
            RxOutcome::Fatal(_) => &mut self.stats.packets_fatal,
        };
        bump(counter);
        Ok(result)
    }

    /// Steps 8–11, reading only. On success, everything step 12 needs.
    fn validate(&mut self, plaintext: &[u8]) -> Result<Validated, RxOutcome> {
        let fatal = |f: RxFatal| RxOutcome::Fatal(f);
        // Step 8.
        let (header, mut messages) =
            parse_packet(plaintext).map_err(|e| fatal(RxFatal::Packet(e)))?;
        // Step 9 (§Sequence model).
        let d = if self.has_remote {
            let d = seq_diff(header.seq, self.remote_seq);
            if d == 0 {
                return Err(RxOutcome::Duplicate);
            }
            if d < -32 {
                return Err(RxOutcome::Stale);
            }
            if d < 0 {
                let bit = u32::from(d.unsigned_abs())
                    .checked_sub(1)
                    .ok_or(fatal(RxFatal::Internal))?;
                if (self.bits >> bit) & 1 == 1 {
                    return Err(RxOutcome::Duplicate);
                }
            }
            d
        } else {
            0
        };
        let newest = !self.has_remote || d > 0;
        // Step 10: decode the whole body before judging any of it.
        self.scratch_fragments.clear();
        self.scratch_unreliable.clear();
        let mut beyond_window = false;
        let window_end = self
            .next_expected
            .checked_add(super::FRAGMENT_WINDOW)
            .ok_or(fatal(RxFatal::Internal))?;
        while let Some(m) = messages.next_raw() {
            let m = m.map_err(|e| fatal(RxFatal::Packet(e)))?;
            match m.fragment {
                None => self.scratch_unreliable.push(m.range),
                Some((id, is_final)) => {
                    let id64 = u64::from(id);
                    if id64 < self.next_expected {
                        // A retransmission of a delivered fragment: skipped, never compared.
                    } else if id64 >= window_end {
                        beyond_window = true;
                    } else {
                        self.scratch_fragments.push(ScratchFragment {
                            id,
                            is_final,
                            range: m.range,
                        });
                    }
                }
            }
        }
        // Step 11, against the state before this packet.
        let mut v = Validated::new(self.acked);
        if newest {
            self.validate_acks(header.ack, header.ack_bits, &mut v)?;
        }
        if beyond_window {
            return Err(fatal(RxFatal::IdBeyondWindow));
        }
        // RX1: equal ids are adjacent once sorted; compare each with its neighbour and
        // with the stored copy. Wire position breaks ties, so the order is the stable one;
        // the unstable sort is the one that never allocates.
        self.scratch_fragments
            .sort_unstable_by_key(|f| (f.id, f.range.start));
        let mut prev: Option<&ScratchFragment> = None;
        for f in &self.scratch_fragments {
            let bytes = plaintext
                .get(f.range.clone())
                .ok_or(fatal(RxFatal::Internal))?;
            if let Some(p) = prev.filter(|p| p.id == f.id) {
                let pb = plaintext
                    .get(p.range.clone())
                    .ok_or(fatal(RxFatal::Internal))?;
                if p.is_final != f.is_final || pb != bytes {
                    return Err(fatal(RxFatal::ConflictingDuplicate));
                }
            }
            let slot = self
                .rx
                .slots
                .get(slot_index(f.id))
                .ok_or(fatal(RxFatal::Internal))?;
            if slot.present {
                if slot.id != f.id {
                    return Err(fatal(RxFatal::Internal));
                }
                let stored = slot_range(slot_index(f.id), usize::from(slot.len))
                    .and_then(|r| self.rx.bytes.get(r))
                    .ok_or(fatal(RxFatal::Internal))?;
                if slot.is_final != f.is_final || stored != bytes {
                    return Err(fatal(RxFatal::ConflictingDuplicate));
                }
            }
            prev = Some(f);
        }
        // The over-maximum check: walk what would become contiguous.
        let max = u64::from(self.config.max_receive());
        let mut assembling =
            u64::try_from(self.assembly.len()).map_err(|_| fatal(RxFatal::Internal))?;
        let mut next = self.next_expected;
        while let Ok(id) = u32::try_from(next) {
            let found = match self.scratch_fragments.binary_search_by_key(&id, |f| f.id) {
                Ok(i) => self
                    .scratch_fragments
                    .get(i)
                    .map(|f| (f.range.len(), f.is_final)),
                Err(_) => self
                    .rx
                    .slots
                    .get(slot_index(id))
                    .filter(|s| s.present && s.id == id)
                    .map(|s| (usize::from(s.len), s.is_final)),
            };
            let Some((len, is_final)) = found else {
                break;
            };
            assembling = assembling
                .checked_add(u64::try_from(len).map_err(|_| fatal(RxFatal::Internal))?)
                .ok_or(fatal(RxFatal::Internal))?;
            if assembling > max {
                return Err(fatal(RxFatal::OverMaximum));
            }
            if is_final {
                assembling = 0;
            }
            next = id_successor(id);
        }
        // The new receive state (§Sequence model).
        (v.has_remote, v.remote_seq, v.bits) = if !self.has_remote {
            (true, header.seq, 0)
        } else if d > 0 {
            let d = u32::from(d.unsigned_abs());
            let shifted = if d < 32 { self.bits.wrapping_shl(d) } else { 0 };
            let mark = if d <= 32 {
                1u32.wrapping_shl(d.checked_sub(1).ok_or(fatal(RxFatal::Internal))?)
            } else {
                0
            };
            (true, header.seq, shifted | mark)
        } else {
            let bit = u32::from(d.unsigned_abs())
                .checked_sub(1)
                .ok_or(fatal(RxFatal::Internal))?;
            (true, self.remote_seq, self.bits | 1u32.wrapping_shl(bit))
        };
        Ok(v)
    }

    /// Step 11's ack check and RX2's lookups for the newest packet (§Sequence model).
    fn validate_acks(&self, ack: u16, ack_bits: u32, v: &mut Validated) -> Result<(), RxOutcome> {
        let internal = RxOutcome::Fatal(RxFatal::Internal);
        let back = seq_diff(Seq::new(self.n).wire(), ack);
        if back < 0 {
            return Err(RxOutcome::Fatal(RxFatal::AckOfUnsent));
        }
        // a = n − back; a value below 1 names nothing.
        let Some(a) = self
            .n
            .checked_sub(u64::from(back.unsigned_abs()))
            .filter(|a| *a >= 1)
        else {
            return Ok(());
        };
        v.acked = v.acked.max(a);
        // Ascending: bit i names a − 1 − i, so bits 31 … 0 give a − 32 … a − 1, then a.
        let named = (0..32u32)
            .rev()
            .filter(|i| (ack_bits >> i) & 1 == 1)
            .filter_map(|i| a.checked_sub(1)?.checked_sub(u64::from(i)))
            .chain(core::iter::once(a));
        for s in named {
            if s < 1 {
                continue;
            }
            // RX2 covers the send history: seqs in (n − history, n].
            let age = self.n.checked_sub(s).ok_or(internal)?;
            if age >= self.history.get() {
                continue;
            }
            let slot = usize::try_from(s % self.history).map_err(|_| internal)?;
            let entry = self.ledger.get(slot).ok_or(internal)?;
            if entry.seq != s || entry.acked {
                continue;
            }
            let rec = v.newly.get_mut(v.acknowledged_len).ok_or(internal)?;
            *rec = NewlyAcked { slot };
            let out = v.acknowledged.get_mut(v.acknowledged_len).ok_or(internal)?;
            *out = Seq::new(s);
            v.acknowledged_len = v.acknowledged_len.checked_add(1).ok_or(internal)?;
        }
        Ok(())
    }

    /// Step 12.
    fn commit(&mut self, plaintext: &[u8], v: &Validated) -> Result<(), RxFatal> {
        // RX2: mark and release.
        for rec in v.newly.iter().take(v.acknowledged_len) {
            let entry = self.ledger.get_mut(rec.slot).ok_or(RxFatal::Internal)?;
            entry.acked = true;
            let (base, ids) = (entry.base, entry.ids);
            for (w, word) in (0u64..).zip(ids) {
                let mut rest = word;
                while rest != 0 {
                    let bit = u64::from(rest.trailing_zeros());
                    rest &= rest.wrapping_sub(1);
                    let id = w
                        .checked_mul(64)
                        .and_then(|x| x.checked_add(bit))
                        .and_then(|x| base.checked_add(x))
                        .and_then(|x| u32::try_from(x).ok())
                        .ok_or(RxFatal::Internal)?;
                    self.reliable.release(id).map_err(|_| RxFatal::Internal)?;
                }
            }
        }
        self.acked = v.acked;
        self.has_remote = v.has_remote;
        self.remote_seq = v.remote_seq;
        self.bits = v.bits;
        // Store this packet's window fragments in their slots. RX1 has shown a slot already
        // holding the id identical, so a present slot is left as it is. Every slot not
        // present is free: `settle` has moved out whatever an earlier receive left there.
        for f in &self.scratch_fragments {
            let slot_ix = slot_index(f.id);
            let slot = self.rx.slots.get_mut(slot_ix).ok_or(RxFatal::Internal)?;
            if slot.present {
                continue;
            }
            let bytes = plaintext.get(f.range.clone()).ok_or(RxFatal::Internal)?;
            let len = u16::try_from(bytes.len()).map_err(|_| RxFatal::Internal)?;
            slot_range(slot_ix, bytes.len())
                .and_then(|r| self.rx.bytes.get_mut(r))
                .ok_or(RxFatal::Internal)?
                .copy_from_slice(bytes);
            *slot = RxSlot {
                present: true,
                id: f.id,
                is_final: f.is_final,
                len,
            };
        }
        // Deliver what becomes contiguous, in id order. A message completes in place, in
        // its slots, unless it began in an earlier receive: then it completes in
        // `assembly`. The fragments of an incomplete message stay held in their slots.
        let mut first = self.next_expected;
        let mut carried = !self.assembly.is_empty();
        while let Ok(id) = u32::try_from(self.next_expected) {
            let Some(slot) = self
                .rx
                .slots
                .get_mut(slot_index(id))
                .filter(|s| s.present && s.id == id)
            else {
                break;
            };
            slot.present = false;
            let is_final = slot.is_final;
            self.next_expected = id_successor(id);
            if !is_final {
                continue;
            }
            if self.ready.len() >= READY_CAP {
                return Err(RxFatal::Internal);
            }
            if carried {
                self.append_slots(first, id)?;
                self.ready.push_back(Ready::Assembled);
                carried = false;
            } else {
                let first = u32::try_from(first).map_err(|_| RxFatal::Internal)?;
                self.ready.push_back(Ready::Slots { first, last: id });
            }
            bump(&mut self.stats.reliable_delivered);
            first = self.next_expected;
        }
        self.held_from = first;
        // Then the unreliable messages, in wire order.
        self.unreliable_bytes.clear();
        for range in &self.scratch_unreliable {
            let bytes = plaintext.get(range.clone()).ok_or(RxFatal::Internal)?;
            let spare = self
                .unreliable_bytes
                .capacity()
                .checked_sub(self.unreliable_bytes.len())
                .ok_or(RxFatal::Internal)?;
            if spare < bytes.len() || self.ready.len() >= READY_CAP {
                return Err(RxFatal::Internal);
            }
            let from = u16::try_from(self.unreliable_bytes.len()).map_err(|_| RxFatal::Internal)?;
            let len = u16::try_from(bytes.len()).map_err(|_| RxFatal::Internal)?;
            self.unreliable_bytes.extend_from_slice(bytes);
            self.ready.push_back(Ready::Unreliable { from, len });
            bump(&mut self.stats.unreliable_delivered);
        }
        Ok(())
    }

    /// Appends the chunks of fragments `from..=through`, which are in their slots, to
    /// `assembly`, within its reservation.
    fn append_slots(&mut self, from: u64, through: u32) -> Result<(), RxFatal> {
        let mut id = from;
        while id <= u64::from(through) {
            let id32 = u32::try_from(id).map_err(|_| RxFatal::Internal)?;
            let slot_ix = slot_index(id32);
            let slot = self
                .rx
                .slots
                .get(slot_ix)
                .filter(|s| s.id == id32)
                .ok_or(RxFatal::Internal)?;
            let bytes = slot_range(slot_ix, usize::from(slot.len))
                .and_then(|r| self.rx.bytes.get(r))
                .ok_or(RxFatal::Internal)?;
            let spare = self
                .assembly
                .capacity()
                .checked_sub(self.assembly.len())
                .ok_or(RxFatal::Internal)?;
            if spare < bytes.len() {
                return Err(RxFatal::Internal);
            }
            self.assembly.extend_from_slice(bytes);
            id = id_successor(id32);
        }
        Ok(())
    }

    /// Readies the receive state for a packet, before step 8, once every delivery is
    /// polled: it ends the last delivery's loan and appends the held fragments of the
    /// message being assembled to `assembly`, freeing their slots. Neither changes what the
    /// endpoint delivers or how it answers.
    fn settle(&mut self) -> Result<(), RxFatal> {
        self.end_loan();
        self.absorb_held()
    }

    /// Appends the held fragments of the message being assembled to `assembly`. Only when
    /// no delivery is ready or lent, so `assembly` holds nothing else.
    fn absorb_held(&mut self) -> Result<(), RxFatal> {
        if self.held_from < self.next_expected {
            let through = self
                .next_expected
                .checked_sub(1)
                .and_then(|t| u32::try_from(t).ok())
                .ok_or(RxFatal::Internal)?;
            self.append_slots(self.held_from, through)?;
            self.held_from = self.next_expected;
        }
        Ok(())
    }

    /// Ends the last delivery's loan.
    fn end_loan(&mut self) {
        if let Lent::Assembly = core::mem::take(&mut self.lent) {
            self.assembly.clear();
        }
    }

    /// Lends a ready delivery: in place, except a multi-fragment message from the slots,
    /// which is copied into `assembly` (free once every earlier delivery is polled).
    fn lend(&mut self, r: Ready) -> Option<Lent> {
        #[cfg(test)]
        if core::mem::take(&mut self.lend_fault) {
            return None;
        }
        let lent = match r {
            Ready::Assembled => Lent::Assembly,
            Ready::Slots { first, last } if first == last => {
                let slot_ix = slot_index(first);
                let slot = self.rx.slots.get(slot_ix).filter(|s| s.id == first)?;
                let range = slot_range(slot_ix, usize::from(slot.len))?;
                Lent::Slot {
                    start: range.start,
                    len: range.len(),
                }
            }
            Ready::Slots { first, last } => {
                if !self.assembly.is_empty() {
                    return None;
                }
                self.append_slots(u64::from(first), last).ok()?;
                Lent::Assembly
            }
            Ready::Unreliable { from, len } => Lent::Unreliable {
                from: usize::from(from),
                len: usize::from(len),
            },
        };
        Some(lent)
    }

    /// The lent delivery's bytes.
    fn lent_bytes(&self) -> Option<(DeliveryKind, &[u8])> {
        match &self.lent {
            Lent::None => None,
            Lent::Assembly => Some((DeliveryKind::Reliable, self.assembly.as_slice())),
            Lent::Slot { start, len } => Some((
                DeliveryKind::Reliable,
                self.rx.bytes.get(*start..start.checked_add(*len)?)?,
            )),
            Lent::Unreliable { from, len } => Some((
                DeliveryKind::Unreliable,
                self.unreliable_bytes.get(*from..from.checked_add(*len)?)?,
            )),
        }
    }

    /// The next delivery, in delivery order, borrowed until the next mutating call.
    ///
    /// The caller drains deliveries (calls this until `None`) after each `receive`; the
    /// next `receive` is refused with [`ReceiveError::Undrained`] until it has. One
    /// receive's deliveries live in stores reserved at construction, so delivery never
    /// allocates.
    pub fn poll_delivery(&mut self) -> Option<Delivery<'_>> {
        self.end_loan();
        let Some(r) = self.ready.pop_front() else {
            // Drained: the held fragments join `assembly` now, so a caller that drains
            // leaves the state the next receive starts from.
            if self.absorb_held().is_err() {
                self.fault = true;
            }
            return None;
        };
        match self.lend(r) {
            Some(lent) => self.lent = lent,
            None => {
                // An invariant failure no input reaches: stop delivering, and let the next
                // receive end the connection FATAL with `RxFatal::Internal`.
                self.fault = true;
                self.ready.clear();
                return None;
            }
        }
        if self.lent_bytes().is_none() {
            self.fault = true;
            self.ready.clear();
            return None;
        }
        self.lent_bytes()
            .map(|(kind, bytes)| Delivery { kind, bytes })
    }
}

/// Encodes a validated plan: the header from `ack` (`remoteSeq`, ack bits), then the
/// chunks and payloads from the stores. Every failure here is one validation already
/// excluded; it writes only `out`.
fn encode(
    reliable: &ReliableStore,
    unreliable: &UnreliableQueue,
    ack: (u16, u32),
    plan: &PacketPlan,
    seq: u64,
    out: &mut [u8],
) -> Result<(), WriteError> {
    let e = |_| WriteError::InvalidPlan;
    let mut w = Writer::new(out);
    let header = PacketHeader {
        seq: Seq::new(seq).wire(),
        ack: ack.0,
        ack_bits: ack.1,
    };
    write_header(&mut w, &header).map_err(e)?;
    // Unreliable messages first, in plan order, then fragments, in plan order: the TS
    // reference's layout (vector `rx-ts-sender`; CONTRACTS C8).
    for t in plan.unreliable() {
        let payload = unreliable
            .payload(t)
            .map_err(|_| WriteError::InvalidPlan)?
            .ok_or(WriteError::InvalidPlan)?;
        write_message(&mut w, &Message::Unreliable(payload)).map_err(e)?;
    }
    for id in plan.fragments() {
        let info = reliable.info(id).ok_or(WriteError::InvalidPlan)?;
        let chunk = reliable.chunk(id).ok_or(WriteError::InvalidPlan)?;
        let message = Message::Fragment {
            id,
            chunk,
            is_final: info.is_final,
        };
        write_message(&mut w, &message).map_err(e)?;
    }
    Ok(())
}

/// The ring slot of fragment `id`: `id mod 1024`, a value below 1024, which every usize
/// holds, so the `as` conversion is exact.
const fn slot_index(id: u32) -> usize {
    (id & 0x3FF) as usize
}

/// A newly acknowledged ledger entry.
#[derive(Clone, Copy, Debug)]
struct NewlyAcked {
    slot: usize,
}

/// What step 12 commits.
#[derive(Clone, Copy, Debug)]
struct Validated {
    acked: u64,
    newly: [NewlyAcked; MAX_ACKNOWLEDGED],
    acknowledged: [Seq; MAX_ACKNOWLEDGED],
    acknowledged_len: usize,
    has_remote: bool,
    remote_seq: u16,
    bits: u32,
}

impl Validated {
    /// Nothing acknowledged yet; `acked` as it stands.
    const fn new(acked: u64) -> Self {
        Self {
            acked,
            newly: [NewlyAcked { slot: 0 }; MAX_ACKNOWLEDGED],
            acknowledged: [Seq::new(0); MAX_ACKNOWLEDGED],
            acknowledged_len: 0,
            has_remote: false,
            remote_seq: 0,
            bits: 0,
        }
    }
}
