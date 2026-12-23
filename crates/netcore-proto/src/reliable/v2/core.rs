//! The normative core of wire v2 (PROTOCOL v2 P.5–P.7; C6v2). It takes no time and draws no
//! entropy. A Data packet's seq is its counter, so the core owns the direction's one counter
//! sequence, of any packet type.
//!
//! **Receive** runs P.7 steps 10–14: step 10 reads only the counter, steps 11–13 only read, and
//! step 14 commits, so a FATAL or an IGNORE-AFTER-AUTH changes nothing but the stats counters.
//! Delivery lends from where the receive left the bytes, as v1's core does: nothing allocates on
//! the packet path, and a receive while a delivery is pending is refused before anything is read.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use core::ops::Range;

use netcore_base::codec::Writer;

use super::super::error::{ReceiveError, ReserveError, SendError};
use super::super::plan::{MAX_PLAN_FRAGMENTS, MAX_PLAN_UNRELIABLE, PacketPlan};
use super::super::queues::{FragmentInfo, ReliableStore, UnreliableQueue};
use super::super::{
    DeliveryKind, MAX_ACKNOWLEDGED, MAX_CHUNK, S2_LIMIT, reserve_exact, reserve_filled,
    reserve_zeroed, seq_diff,
};
use super::{ConfigV2, GUARANTEED_CHUNK_V2, Guarantee, WriteErrorV2};
use crate::link::SharedMessage;
use crate::wire::v2::{
    BodyMessage, BodySummary, FatalCause, MAX_PLAINTEXT_UDP, PATH_DATA_LEN, ParseCtx, Profile,
    RELIABILITY_HEADER_LEN, ecn_size, parse_reliable_v2, unreliable_size, write_ecn,
    write_fragment, write_padding, write_path_frame, write_ping, write_reliable_header,
    write_unreliable,
};
use crate::{COUNTER_LIMIT, Counter, MsgId, UnreliableTicket};

/// The bitmap words of a ledger entry: one bit per id of S5's largest window.
const ID_WORDS: usize = 1024 / 64;
/// The most path frames one body holds: 1,167 ÷ 9.
const MAX_PATH_FRAMES: usize = 129;
/// ECN counts sent and not yet acknowledged that are remembered: one per 100 ms by S11, so an ack
/// older than 1.6 s finds nothing, and the counts are sent again (S11 allows that: a count still
/// differs from what was last acknowledged).
const ECN_SENT_SLOTS: usize = 16;

fn id_successor(id: u32) -> u64 {
    u64::from(id).wrapping_add(1)
}

#[derive(Clone, Copy, Debug, Default)]
struct LedgerEntry {
    /// The counter; 0 for an empty slot (a Data packet's counter is never 0: H.5).
    seq: u64,
    acked: bool,
    base: u64,
    ids: [u64; ID_WORDS],
}

#[derive(Clone, Copy, Debug, Default)]
struct RxSlot {
    present: bool,
    id: u32,
    is_final: bool,
    len: u16,
}

#[derive(Clone, Copy, Debug)]
enum Ready {
    Assembled,
    Slots { first: u32, last: u32 },
    Unreliable { from: u16, len: u16 },
}

#[derive(Debug, Default)]
enum Lent {
    #[default]
    None,
    Assembly,
    Slot {
        start: usize,
        len: usize,
    },
    Unreliable {
        from: usize,
        len: usize,
    },
}

fn slot_range(slot: usize, len: usize) -> Option<Range<usize>> {
    let start = slot.checked_mul(MAX_CHUNK)?;
    if len > MAX_CHUNK {
        return None;
    }
    Some(start..start.checked_add(len)?)
}

#[derive(Clone, Debug)]
struct ScratchFragment {
    id: u32,
    is_final: bool,
    range: Range<usize>,
}

/// A path frame a receive left for the connection layer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PathFrame {
    /// A path challenge, at a client: S12 owes a padded response.
    Challenge([u8; PATH_DATA_LEN]),
    /// A path response, at a server: H.9 records it.
    Response([u8; PATH_DATA_LEN]),
}

impl core::fmt::Debug for PathFrame {
    /// Never its bytes (v1's review S1).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Challenge(_) => "PathFrame::Challenge(..)",
            Self::Response(_) => "PathFrame::Response(..)",
        })
    }
}

/// How a receive ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcomeV2 {
    /// ACCEPT (P.7 step 14).
    Accepted,
    /// IGNORE-AFTER-AUTH `stale` (P.7 step 10): nothing parsed.
    Stale,
    /// FATAL, with its cause.
    Fatal(FatalCause),
    /// An invariant failed; no input reaches it. The connection closes `internal`.
    Internal,
}

/// What P.7 steps 10–14 need from the connection layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxCtx {
    /// The reconstructed counter (P.4).
    pub counter: Counter,
    /// c > `H_before` (P.4).
    pub newest: bool,
    /// The whole datagram's size.
    pub datagram_len: usize,
}

/// The result of [`CoreV2::receive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedV2 {
    outcome: RxOutcomeV2,
    acknowledged: [u64; MAX_ACKNOWLEDGED],
    acknowledged_len: usize,
    /// A message of kind 0, 1, 2, 4, 5 or 6.
    pub ack_eliciting: bool,
    /// A message of kind 0, 1 or 2.
    pub carries_data: bool,
    /// The ack_delay of the newest packet.
    pub ack_delay: Option<u16>,
    /// ECN counts were applied.
    pub ecn_applied: bool,
    /// ECN counts decreased, and were not applied (`ecn_decrease`).
    pub ecn_decreased: bool,
    /// Unknown extensions skipped (`extension_skipped`).
    pub extensions_skipped: u32,
}

impl ReceivedV2 {
    const fn new(outcome: RxOutcomeV2) -> Self {
        Self {
            outcome,
            acknowledged: [0; MAX_ACKNOWLEDGED],
            acknowledged_len: 0,
            ack_eliciting: false,
            carries_data: false,
            ack_delay: None,
            ecn_applied: false,
            ecn_decreased: false,
            extensions_skipped: 0,
        }
    }

    /// How it ended.
    #[must_use]
    pub const fn outcome(&self) -> RxOutcomeV2 {
        self.outcome
    }

    /// The Data packets newly acknowledged among the send history, ascending.
    pub fn acknowledged(&self) -> impl ExactSizeIterator<Item = u64> + Clone + '_ {
        self.acknowledged
            .iter()
            .copied()
            .take(self.acknowledged_len)
    }
}

/// One packet's plan: C6's plan plus what v2 adds.
#[derive(Clone, Default)]
pub struct PlanV2 {
    /// The fragments and tickets.
    pub base: PacketPlan,
    /// Kind 4.
    pub ping: bool,
    /// Kind 5: a padded path challenge, server only.
    pub path_challenge: Option<[u8; PATH_DATA_LEN]>,
    /// Kind 6: a padded path response, client only.
    pub path_response: Option<[u8; PATH_DATA_LEN]>,
    /// Pads the plaintext to the ceiling, so the datagram is `MAX_DATAGRAM`.
    pub pad: bool,
    /// The ECN counts extension.
    pub ecn: Option<[u32; 3]>,
}

impl core::fmt::Debug for PlanV2 {
    /// Never a path frame's bytes (v1's review S1).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlanV2")
            .field("base", &self.base)
            .field("ping", &self.ping)
            .field("pad", &self.pad)
            .field("ecn", &self.ecn)
            .finish_non_exhaustive()
    }
}

impl PlanV2 {
    fn clear(&mut self) {
        self.base.clear();
        self.ping = false;
        self.path_challenge = None;
        self.path_response = None;
        self.pad = false;
        self.ecn = None;
    }

    /// Empties the plan.
    pub fn reset(&mut self) {
        self.clear();
    }
}

/// What the last write carried, for the breaker's signal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WrittenInfo {
    /// Its counter.
    pub counter: u64,
    /// Its plaintext bytes.
    pub plaintext_len: usize,
    /// A message of kind 0, 1, 2, 4, 5 or 6.
    pub ack_eliciting: bool,
}

/// The core's counters. Each counts modulo 2⁶⁴.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreStatsV2 {
    /// Data packets written.
    pub packets_sent: u64,
    /// Plaintext bytes written.
    pub bytes_sent: u64,
    /// Chunk bytes of every fragment written, first sends and retransmissions.
    pub fragment_bytes_sent: u64,
    /// Data plaintexts accepted.
    pub packets_accepted: u64,
    /// IGNORE-AFTER-AUTH `stale`.
    pub packets_stale: u64,
    /// FATAL receives.
    pub packets_fatal: u64,
    /// Reliable messages delivered.
    pub reliable_delivered: u64,
    /// Unreliable messages delivered.
    pub unreliable_delivered: u64,
    /// Unreliable messages dropped unsent through `drop_unreliable_through`, having aged out.
    pub unreliable_dropped: u64,
    /// Unreliable messages dropped while the floor held: the newest-wins queue's, and those a floor
    /// packet passed over for a newer one.
    pub floor_drops: u64,
    /// `extension_skipped`.
    pub extension_skipped: u64,
    /// `ecn_decrease`.
    pub ecn_decrease: u64,
    /// `feedback_rate`, counted by the endpoint.
    pub feedback_rate: u64,
}

/// The normative core of one v2 endpoint.
#[derive(Debug)]
pub struct CoreV2 {
    config: ConfigV2,
    history: NonZeroU64,
    n: u64,
    acked: u64,
    ledger: Vec<LedgerEntry>,
    reliable: ReliableStore,
    unreliable: UnreliableQueue,
    newest_wins: bool,
    remote_seq: u16,
    remote_counter: u64,
    bits: u32,
    next_expected: u64,
    guarantee: Guarantee,
    slot_mask: u32,
    rx_slots: Vec<RxSlot>,
    rx_bytes: Box<[u8]>,
    held_from: u64,
    assembly: Vec<u8>,
    ready: VecDeque<Ready>,
    lent: Lent,
    unreliable_bytes: Vec<u8>,
    fault: bool,
    scratch_fragments: Vec<ScratchFragment>,
    scratch_unreliable: Vec<Range<usize>>,
    path_frames: Vec<PathFrame>,
    peer_ecn: [u64; 3],
    peer_ecn_wire: [u32; 3],
    ecn_received: [u32; 3],
    ecn_acked: [u32; 3],
    ecn_sent: [(u64, [u32; 3]); ECN_SENT_SLOTS],
    ecn_sent_next: usize,
    written: WrittenInfo,
    stats: CoreStatsV2,
}

struct Validated {
    d: i16,
    acked: u64,
    acknowledged: [u64; MAX_ACKNOWLEDGED],
    slots: [usize; MAX_ACKNOWLEDGED],
    acknowledged_len: usize,
    ecn_next: Option<[u32; 3]>,
    ecn_decreased: bool,
    summary: BodySummary,
}

impl CoreV2 {
    /// A core for a new connection: `sent` the newest counter this endpoint has sealed (P.5: 0 at
    /// both ends once the handshake's own packet has gone), `remote` the handshake counter it
    /// committed.
    ///
    /// # Errors
    /// [`ReserveError::Refused`] when the allocator refuses a large reservation.
    pub fn new(config: ConfigV2, sent: Counter, remote: Counter) -> Result<Self, ReserveError> {
        let base = config.base();
        let history = base.history_divisor();
        let guarantee = config.receive_guarantee();
        let slots = guarantee.slots();
        let mut reliable = ReliableStore::new(base.reliable_ring())?;
        reliable.set_fixed_chunk(GUARANTEED_CHUNK_V2);
        reliable.reserve_shared()?;
        // G is a power of two, so `id & (G − 1)` is `id mod G`.
        let slot_mask = match guarantee {
            Guarantee::ClientToServer => 15,
            Guarantee::ServerToClient => 1023,
        };
        let rx_bytes = reserve_zeroed(slots.wrapping_mul(MAX_CHUNK))?.into_boxed_slice();
        let mut ready = VecDeque::new();
        ready
            .try_reserve_exact(slots.wrapping_add(MAX_PLAN_UNRELIABLE))
            .map_err(|_| ReserveError::Refused)?;
        Ok(Self {
            config,
            history,
            n: sent.get(),
            acked: 0,
            ledger: reserve_filled(base.send_history_len(), LedgerEntry::default())?,
            reliable,
            unreliable: UnreliableQueue::new(base.unreliable_ring())?,
            newest_wins: false,
            remote_seq: remote.low(),
            remote_counter: remote.get(),
            bits: 0,
            next_expected: 0,
            guarantee,
            slot_mask,
            rx_slots: reserve_filled(slots, RxSlot::default())?,
            rx_bytes,
            held_from: 0,
            assembly: reserve_exact(base.max_receive_len())?,
            ready,
            lent: Lent::None,
            unreliable_bytes: Vec::with_capacity(super::super::MAX_BODY),
            fault: false,
            scratch_fragments: Vec::with_capacity(MAX_PLAN_FRAGMENTS),
            scratch_unreliable: Vec::with_capacity(MAX_PLAN_UNRELIABLE),
            path_frames: Vec::with_capacity(MAX_PATH_FRAMES),
            peer_ecn: [0; 3],
            peer_ecn_wire: [0; 3],
            ecn_received: [0; 3],
            ecn_acked: [0; 3],
            ecn_sent: [(0, [0; 3]); ECN_SENT_SLOTS],
            ecn_sent_next: 0,
            written: WrittenInfo::default(),
            stats: CoreStatsV2::default(),
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ConfigV2 {
        &self.config
    }

    /// The newest counter sealed in this direction, of any type.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.n
    }

    /// The newest of its own counters the peer has acknowledged.
    #[must_use]
    pub const fn acked(&self) -> u64 {
        self.acked
    }

    /// The newest counter accepted from the peer (P.5's `remoteSeq`, unwrapped).
    #[must_use]
    pub const fn remote_counter(&self) -> u64 {
        self.remote_counter
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> CoreStatsV2 {
        self.stats
    }

    /// What the last write carried.
    #[must_use]
    pub const fn written(&self) -> WrittenInfo {
        self.written
    }

    /// The path frames of the last accepted packet.
    #[must_use]
    pub fn path_frames(&self) -> &[PathFrame] {
        &self.path_frames
    }

    /// While the breaker's floor holds the unreliable queue is newest-wins (C6v2).
    pub const fn set_newest_wins(&mut self, on: bool) {
        self.newest_wins = on;
    }

    /// Whether the queue is newest-wins.
    #[must_use]
    pub const fn newest_wins(&self) -> bool {
        self.newest_wins
    }

    /// Counts one more `feedback_rate`.
    pub(super) const fn note_feedback_rate(&mut self) {
        self.stats.feedback_rate = self.stats.feedback_rate.wrapping_add(1);
    }

    /// The bytes a core of `config` reserves at construction, summed, from the same sizes the
    /// constructor reserves: resilience.md §2.1's table, with the path-frame scratch.
    #[must_use]
    pub fn reservation(config: &ConfigV2) -> u64 {
        use core::mem::size_of;
        let base = config.base();
        let slots = config.receive_guarantee().slots();
        let parts = [
            base.reliable_ring().bytes(),
            ReliableStore::window_bytes(),
            ReliableStore::shared_bytes(),
            base.unreliable_ring().bytes(),
            base.send_history_len()
                .wrapping_mul(size_of::<LedgerEntry>()),
            slots.wrapping_mul(size_of::<RxSlot>()),
            slots.wrapping_mul(MAX_CHUNK),
            base.max_receive_len(),
            slots
                .wrapping_add(MAX_PLAN_UNRELIABLE)
                .wrapping_mul(size_of::<Ready>()),
            super::super::MAX_BODY,
            MAX_PLAN_FRAGMENTS.wrapping_mul(size_of::<ScratchFragment>()),
            MAX_PLAN_UNRELIABLE.wrapping_mul(size_of::<Range<usize>>()),
            MAX_PATH_FRAMES.wrapping_mul(size_of::<PathFrame>()),
        ];
        parts.iter().fold(0u64, |a, p| a.wrapping_add(*p as u64))
    }

    /// The bytes the core reserves at construction, by store (resilience.md §2.1's table).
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
                self.rx_slots.capacity().wrapping_mul(size_of::<RxSlot>()),
            ),
            ("receive window bytes", self.rx_bytes.len()),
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
                    )
                    .wrapping_add(
                        self.path_frames
                            .capacity()
                            .wrapping_mul(size_of::<PathFrame>()),
                    ),
            ),
        ]
    }

    // ---- counters ------------------------------------------------------------------------

    fn next_counter(&self) -> Result<u64, WriteErrorV2> {
        let counter = self.n.checked_add(1).ok_or(WriteErrorV2::CounterLimit)?;
        if counter >= COUNTER_LIMIT {
            return Err(WriteErrorV2::CounterLimit);
        }
        if counter
            .checked_sub(self.acked)
            .ok_or(WriteErrorV2::SendLimit)?
            >= S2_LIMIT
        {
            return Err(WriteErrorV2::SendLimit);
        }
        Ok(counter)
    }

    /// The next counter, for a packet that is not a Data packet (a ChallengeResponse, a
    /// Disconnect): it spends one, and nothing else changes.
    ///
    /// # Errors
    /// [`WriteErrorV2::CounterLimit`] or [`WriteErrorV2::SendLimit`]; nothing changes.
    pub fn take_counter(&mut self) -> Result<Counter, WriteErrorV2> {
        let counter = self.next_counter()?;
        let typed = Counter::new(counter).map_err(|_| WriteErrorV2::CounterLimit)?;
        self.n = counter;
        Ok(typed)
    }

    /// Sets the newest sealed counter and the newest acknowledged one, so S2's and the 2⁵³ closes
    /// are reachable in a test.
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn preset_counters_for_test(&mut self, sent: u64, acked: u64) {
        self.n = sent;
        self.acked = acked;
    }

    // ---- ECN -----------------------------------------------------------------------------

    /// Counts a committed packet's codepoint, once per counter (P.5, P.7 step 6). `0` is Not-ECT,
    /// `1` ECT(1), `2` ECT(0), `3` CE.
    pub const fn note_ecn(&mut self, ecn: EcnCodepoint) {
        match ecn {
            EcnCodepoint::NotEct => {}
            EcnCodepoint::Ect0 => self.ecn_received[0] = self.ecn_received[0].wrapping_add(1),
            EcnCodepoint::Ect1 => self.ecn_received[1] = self.ecn_received[1].wrapping_add(1),
            EcnCodepoint::Ce => self.ecn_received[2] = self.ecn_received[2].wrapping_add(1),
        }
    }

    /// The counts to send, when a count has changed since those last acknowledged (S11).
    #[must_use]
    pub fn ecn_to_send(&self) -> Option<[u32; 3]> {
        (self.ecn_received != self.ecn_acked).then_some(self.ecn_received)
    }

    /// The counts of received packets, each mod 2³².
    #[must_use]
    pub const fn ecn_received(&self) -> [u32; 3] {
        self.ecn_received
    }

    /// The peer's ECN counts as last applied, as they arrived on the wire (each mod 2³²; P.5).
    /// Test only: C9v2 `0x27` compares them, since a bool would hide a count divergence.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn peer_ecn_wire(&self) -> [u32; 3] {
        self.peer_ecn_wire
    }

    // ---- submission ----------------------------------------------------------------------

    /// Queues an unreliable message. While the floor holds a full queue drops its oldest instead
    /// of refusing (C6v2), and counts each one.
    ///
    /// # Errors
    /// [`SendError::TooLarge`] over 1,164 bytes, or [`SendError::Backpressure`]. Nothing changes.
    pub fn send_unreliable(&mut self, msg: &[u8]) -> Result<UnreliableTicket, SendError> {
        let bound = self.config.base().unreliable_queue_bytes();
        loop {
            match self.unreliable.submit(msg, bound) {
                Err(SendError::Backpressure) if self.newest_wins => {
                    let Some(Ok((oldest, _))) = self.unreliable.iter().next() else {
                        return Err(SendError::Backpressure);
                    };
                    self.unreliable
                        .drop_through(oldest)
                        .map_err(|_| SendError::Backpressure)?;
                    self.stats.floor_drops = self.stats.floor_drops.wrapping_add(1);
                }
                other => return other,
            }
        }
    }

    /// Queues a reliable message and returns its id.
    ///
    /// # Errors
    /// [`SendError::TooLarge`], [`SendError::Backpressure`] or [`SendError::IdsExhausted`] (S3; the
    /// caller closes). Nothing changes.
    pub fn send_reliable(&mut self, msg: &[u8]) -> Result<MsgId, SendError> {
        let base = self.config.base();
        self.reliable
            .submit(msg, base.max_send(), base.reliable_queue_bytes())
    }

    /// The reliable ring's occupied bytes (test only).
    #[cfg(test)]
    pub(crate) fn ring_span_for_test(&self) -> u64 {
        self.reliable.ring_span_for_test()
    }

    /// Queues one reliable message, `prefix ‖ body`, whose body is held, not copied (C13).
    ///
    /// # Errors
    /// As [`send_reliable`](Self::send_reliable). Nothing changes.
    pub fn send_shared(&mut self, prefix: &[u8], body: &SharedMessage) -> Result<MsgId, SendError> {
        let base = self.config.base();
        self.reliable
            .submit_shared(prefix, body, base.max_send(), base.reliable_queue_bytes())
    }

    /// Sets the next fragment id, so S3's limit is reachable in a test.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn preset_next_fragment_id_for_test(&mut self, id: u64) {
        self.reliable.set_next_id_for_test(id);
    }

    /// Drops every queued unreliable message up to `ticket`.
    ///
    /// # Errors
    /// [`WriteErrorV2::InvalidPlan`] when the queue finds itself inconsistent; no input reaches it.
    pub fn drop_unreliable_through(
        &mut self,
        ticket: UnreliableTicket,
    ) -> Result<u64, WriteErrorV2> {
        let dropped = self
            .unreliable
            .drop_through(ticket)
            .map_err(|_| WriteErrorV2::InvalidPlan)?;
        self.stats.unreliable_dropped = self.stats.unreliable_dropped.wrapping_add(dropped);
        Ok(dropped)
    }

    /// As [`Self::drop_unreliable_through`], for the messages a floor packet passed over for newer
    /// ones (C6v2): counted as the floor's, not as aged out.
    ///
    /// # Errors
    /// As [`Self::drop_unreliable_through`].
    pub fn discard_unreliable_on_floor(
        &mut self,
        ticket: UnreliableTicket,
    ) -> Result<u64, WriteErrorV2> {
        let dropped = self
            .unreliable
            .drop_through(ticket)
            .map_err(|_| WriteErrorV2::InvalidPlan)?;
        self.stats.floor_drops = self.stats.floor_drops.wrapping_add(dropped);
        Ok(dropped)
    }

    // ---- what a scheduler reads ----------------------------------------------------------

    /// S5's base.
    #[must_use]
    pub const fn lowest_unreleased(&self) -> u64 {
        self.reliable.lowest_unreleased()
    }

    /// One past the newest id queued.
    #[must_use]
    pub const fn next_fragment_id(&self) -> u64 {
        self.reliable.next_id()
    }

    /// Whether any reliable fragment is held.
    #[must_use]
    pub fn has_reliable_pending(&self) -> bool {
        !self.reliable.is_empty()
    }

    /// A fragment that is queued and unreleased.
    #[must_use]
    pub fn fragment(&self, id: u32) -> Option<FragmentInfo> {
        self.reliable.info(id)
    }

    /// The queued unreliable messages, oldest first.
    pub fn unreliable_queued(
        &self,
    ) -> impl Iterator<Item = Result<(UnreliableTicket, usize), WriteErrorV2>> + '_ {
        self.unreliable
            .iter()
            .map(|q| q.map_err(|_| WriteErrorV2::InvalidPlan))
    }

    /// The highest ticket queued.
    ///
    /// # Errors
    /// [`WriteErrorV2::InvalidPlan`]; no input reaches it.
    pub fn highest_unreliable(&self) -> Result<Option<UnreliableTicket>, WriteErrorV2> {
        self.unreliable
            .highest()
            .map_err(|_| WriteErrorV2::InvalidPlan)
    }

    /// Whether any unreliable message is queued.
    #[must_use]
    pub fn has_unreliable_queued(&self) -> bool {
        self.unreliable.has_queued()
    }

    /// The fragment ids the Data packet at `seq` carried, while it is in the send history.
    pub fn ledger_fragments(&self, seq: u64) -> impl Iterator<Item = u32> + '_ {
        let entry = usize::try_from(seq % self.history)
            .ok()
            .and_then(|slot| self.ledger.get(slot))
            .filter(|e| e.seq == seq && seq != 0);
        entry.into_iter().flat_map(|e| {
            let base = e.base;
            (0u64..).zip(e.ids).flat_map(move |(w, word)| {
                (0u64..64).filter_map(move |b| {
                    if (word >> b) & 1 == 0 {
                        return None;
                    }
                    let id = base.checked_add(w.checked_mul(64)?.checked_add(b)?)?;
                    u32::try_from(id).ok()
                })
            })
        })
    }

    // ---- write ---------------------------------------------------------------------------

    /// The plaintext length `write_packet` would produce for `plan`.
    ///
    /// # Errors
    /// [`WriteErrorV2::InvalidPlan`].
    pub fn plan_len(&self, plan: &PlanV2) -> Result<usize, WriteErrorV2> {
        let bad = WriteErrorV2::InvalidPlan;
        let mut size = RELIABILITY_HEADER_LEN;
        if let Some(ecn) = &plan.ecn {
            size = size.checked_add(ecn_size(ecn)).ok_or(bad)?;
        }
        let window_end = self
            .reliable
            .lowest_unreleased()
            .checked_add(self.config.send_window())
            .ok_or(bad)?;
        for (i, id) in plan.base.fragments().enumerate() {
            if plan.base.fragments().take(i).any(|x| x == id) || u64::from(id) >= window_end {
                return Err(bad);
            }
            let info = self.reliable.info(id).ok_or(bad)?;
            size = size.checked_add(info.wire_len).ok_or(bad)?;
        }
        for (i, t) in plan.base.unreliable().enumerate() {
            if plan.base.unreliable().take(i).any(|x| x == t) {
                return Err(bad);
            }
            let len = self.unreliable.len_of(t).map_err(|_| bad)?.ok_or(bad)?;
            size = size
                .checked_add(unreliable_size(len).ok_or(bad)?)
                .ok_or(bad)?;
        }
        if plan.ping {
            size = size.checked_add(1).ok_or(bad)?;
        }
        for frame in [plan.path_challenge, plan.path_response] {
            if frame.is_some() {
                size = size.checked_add(PATH_DATA_LEN + 1).ok_or(bad)?;
            }
        }
        if size > MAX_PLAINTEXT_UDP {
            return Err(bad);
        }
        Ok(if plan.pad { MAX_PLAINTEXT_UDP } else { size })
    }

    /// Writes the Data plaintext for `plan` into `out`, and returns its counter and length.
    ///
    /// # Errors
    /// [`WriteErrorV2`]; on every `Err` no state changes.
    pub fn write_packet(
        &mut self,
        plan: &PlanV2,
        out: &mut [u8],
    ) -> Result<(Counter, usize), WriteErrorV2> {
        let bad = WriteErrorV2::InvalidPlan;
        let seq = self.next_counter()?;
        let counter = Counter::new(seq).map_err(|_| WriteErrorV2::CounterLimit)?;
        let len = self.plan_len(plan)?;
        let (buf, _) = out
            .split_at_mut_checked(len)
            .ok_or(WriteErrorV2::BufferTooSmall)?;
        let base = self.reliable.lowest_unreleased();
        let mut ids = [0u64; ID_WORDS];
        let mut fragment_bytes = 0usize;
        for id in plan.base.fragments() {
            let d = u64::from(id)
                .checked_sub(base)
                .filter(|d| *d < 1024)
                .ok_or(bad)?;
            let word = usize::try_from(d / 64).map_err(|_| bad)?;
            *ids.get_mut(word).ok_or(bad)? |=
                1u64.wrapping_shl(u32::try_from(d % 64).map_err(|_| bad)?);
            fragment_bytes = fragment_bytes.wrapping_add(self.reliable.info(id).ok_or(bad)?.len);
        }
        let take = self
            .unreliable
            .prepare_take(plan.base.unreliable())
            .map_err(|_| bad)?;
        let slot = usize::try_from(seq % self.history).map_err(|_| bad)?;
        if slot >= self.ledger.len() {
            return Err(bad);
        }
        let ack_eliciting = !plan.base.is_empty()
            || plan.ping
            || plan.path_challenge.is_some()
            || plan.path_response.is_some();
        self.encode(plan, buf, len).map_err(|()| bad)?;
        // Commit: nothing below fails.
        if let Some(entry) = self.ledger.get_mut(slot) {
            *entry = LedgerEntry {
                seq,
                acked: false,
                base,
                ids,
            };
        }
        self.unreliable.apply_take(&take);
        self.n = seq;
        if let Some(ecn) = plan.ecn
            && let Some(e) = self.ecn_sent.get_mut(self.ecn_sent_next)
        {
            *e = (seq, ecn);
            self.ecn_sent_next = self.ecn_sent_next.wrapping_add(1) % ECN_SENT_SLOTS;
        }
        self.stats.packets_sent = self.stats.packets_sent.wrapping_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.wrapping_add(len as u64);
        self.stats.fragment_bytes_sent = self
            .stats
            .fragment_bytes_sent
            .wrapping_add(fragment_bytes as u64);
        self.written = WrittenInfo {
            counter: seq,
            plaintext_len: len,
            ack_eliciting,
        };
        Ok((counter, len))
    }

    fn encode(&self, plan: &PlanV2, buf: &mut [u8], len: usize) -> Result<(), ()> {
        let mut w = Writer::new(buf);
        write_reliable_header(&mut w, self.remote_seq, self.bits).map_err(|_| ())?;
        if let Some(ecn) = &plan.ecn {
            write_ecn(&mut w, ecn).map_err(|_| ())?;
        }
        for t in plan.base.unreliable() {
            let payload = self.unreliable.payload(t).map_err(|_| ())?.ok_or(())?;
            write_unreliable(&mut w, payload).map_err(|_| ())?;
        }
        for id in plan.base.fragments() {
            let info = self.reliable.info(id).ok_or(())?;
            let chunk = self.reliable.chunk(id).ok_or(())?;
            write_fragment(&mut w, id, chunk, info.is_final).map_err(|_| ())?;
        }
        if plan.ping {
            write_ping(&mut w).map_err(|_| ())?;
        }
        if let Some(data) = &plan.path_challenge {
            write_path_frame(&mut w, false, data).map_err(|_| ())?;
        }
        if let Some(data) = &plan.path_response {
            write_path_frame(&mut w, true, data).map_err(|_| ())?;
        }
        if plan.pad {
            let room = len.checked_sub(w.len()).ok_or(())?;
            write_padding(&mut w, room).map_err(|_| ())?;
        }
        Ok(())
    }

    // ---- receive -------------------------------------------------------------------------

    /// Whether a delivery is still to be polled.
    #[must_use]
    pub fn has_pending_delivery(&self) -> bool {
        !self.ready.is_empty()
    }

    /// P.7 steps 10–14 for one authenticated Data plaintext.
    ///
    /// # Errors
    /// [`ReceiveError::Undrained`] while a delivery is pending; nothing is read and nothing changes.
    pub fn receive(&mut self, plaintext: &[u8], ctx: RxCtx) -> Result<ReceivedV2, ReceiveError> {
        if self.has_pending_delivery() {
            return Err(ReceiveError::Undrained);
        }
        self.path_frames.clear();
        if self.fault || self.settle().is_err() {
            bump(&mut self.stats.packets_fatal);
            return Ok(ReceivedV2::new(RxOutcomeV2::Internal));
        }
        let v = match self.validate(plaintext, ctx) {
            Ok(v) => v,
            Err(outcome) => {
                match outcome {
                    RxOutcomeV2::Stale => bump(&mut self.stats.packets_stale),
                    _ => bump(&mut self.stats.packets_fatal),
                }
                self.path_frames.clear();
                return Ok(ReceivedV2::new(outcome));
            }
        };
        if self.commit(plaintext, ctx, &v).is_err() {
            bump(&mut self.stats.packets_fatal);
            return Ok(ReceivedV2::new(RxOutcomeV2::Internal));
        }
        bump(&mut self.stats.packets_accepted);
        Ok(ReceivedV2 {
            outcome: RxOutcomeV2::Accepted,
            acknowledged: v.acknowledged,
            acknowledged_len: v.acknowledged_len,
            ack_eliciting: v.summary.ack_eliciting,
            carries_data: v.summary.carries_data,
            ack_delay: if ctx.newest {
                v.summary.ack_delay
            } else {
                None
            },
            ecn_applied: v.ecn_next.is_some(),
            ecn_decreased: v.ecn_decreased,
            extensions_skipped: v.summary.extensions_skipped,
        })
    }

    fn range_of(plaintext: &[u8], bytes: &[u8]) -> Option<Range<usize>> {
        let base = plaintext.as_ptr() as usize;
        let start = (bytes.as_ptr() as usize).checked_sub(base)?;
        Some(start..start.checked_add(bytes.len())?)
    }

    fn validate(&mut self, plaintext: &[u8], ctx: RxCtx) -> Result<Validated, RxOutcomeV2> {
        let fatal = RxOutcomeV2::Fatal;
        let internal = RxOutcomeV2::Internal;
        // Step 10, on the counter's low 16 bits; nothing is parsed.
        let d = seq_diff(ctx.counter.low(), self.remote_seq);
        if d == 0 || d < -32 {
            return Err(RxOutcomeV2::Stale);
        }
        if d < 0 {
            let bit = u32::from(d.unsigned_abs()).checked_sub(1).ok_or(internal)?;
            if (self.bits >> bit) & 1 == 1 {
                return Err(RxOutcomeV2::Stale);
            }
        }
        // Steps 11 and 12: decode the whole body before judging any of it.
        self.scratch_fragments.clear();
        self.scratch_unreliable.clear();
        let parse = ParseCtx {
            datagram_len: ctx.datagram_len,
            receiver: self.config.role(),
            profile: Profile::Sealed,
        };
        let window_end = self
            .next_expected
            .checked_add(self.guarantee.fragments())
            .ok_or(internal)?;
        let next_expected = self.next_expected;
        // The wire offset of the first fragment at or past the window: which of two FATALs a
        // packet reports is its first in wire order (P.7: the first failing check decides).
        let mut beyond: Option<usize> = None;
        let mut overflow = false;
        let (fragments, unreliable, path) = (
            &mut self.scratch_fragments,
            &mut self.scratch_unreliable,
            &mut self.path_frames,
        );
        let summary = parse_reliable_v2(plaintext, parse, &mut |m| match m {
            BodyMessage::Unreliable(bytes) => match Self::range_of(plaintext, bytes) {
                Some(range) if unreliable.len() < unreliable.capacity() => unreliable.push(range),
                _ => overflow = true,
            },
            BodyMessage::Fragment {
                id,
                chunk,
                is_final,
            } => {
                let id64 = u64::from(id);
                if id64 < next_expected {
                    // A retransmission of a delivered fragment: skipped, never compared.
                } else {
                    match Self::range_of(plaintext, chunk) {
                        Some(range) if id64 >= window_end => {
                            beyond = Some(beyond.map_or(range.start, |b| b.min(range.start)));
                        }
                        Some(range) if fragments.len() < fragments.capacity() => {
                            fragments.push(ScratchFragment {
                                id,
                                is_final,
                                range,
                            });
                        }
                        _ => overflow = true,
                    }
                }
            }
            BodyMessage::Ping => {}
            BodyMessage::PathChallenge(data) => {
                if path.len() < path.capacity() {
                    path.push(PathFrame::Challenge(data));
                } else {
                    overflow = true;
                }
            }
            BodyMessage::PathResponse(data) => {
                if path.len() < path.capacity() {
                    path.push(PathFrame::Response(data));
                } else {
                    overflow = true;
                }
            }
        })
        .map_err(fatal)?;
        if overflow {
            return Err(internal);
        }
        // Step 13, against the state before this packet.
        let mut v = Validated {
            d,
            acked: self.acked,
            acknowledged: [0; MAX_ACKNOWLEDGED],
            slots: [0; MAX_ACKNOWLEDGED],
            acknowledged_len: 0,
            ecn_next: None,
            ecn_decreased: false,
            summary,
        };
        if ctx.newest {
            self.validate_acks(summary.ack, summary.ack_bits, &mut v)?;
            if let Some(wire) = summary.ecn {
                self.validate_ecn(wire, &mut v)?;
            }
        }
        // RX1 and the window: the first in wire order decides between them.
        self.scratch_fragments
            .sort_unstable_by_key(|f| (f.id, f.range.start));
        let mut conflict: Option<usize> = None;
        let mut prev: Option<&ScratchFragment> = None;
        for f in &self.scratch_fragments {
            let bytes = plaintext.get(f.range.clone()).ok_or(internal)?;
            if let Some(p) = prev.filter(|p| p.id == f.id) {
                let pb = plaintext.get(p.range.clone()).ok_or(internal)?;
                if p.is_final != f.is_final || pb != bytes {
                    conflict = Some(conflict.map_or(f.range.start, |c| c.min(f.range.start)));
                }
            }
            let slot_ix = self.slot_index(f.id);
            let slot = self.rx_slots.get(slot_ix).ok_or(internal)?;
            if slot.present {
                if slot.id != f.id {
                    return Err(internal);
                }
                let stored = slot_range(slot_ix, usize::from(slot.len))
                    .and_then(|r| self.rx_bytes.get(r))
                    .ok_or(internal)?;
                if slot.is_final != f.is_final || stored != bytes {
                    conflict = Some(conflict.map_or(f.range.start, |c| c.min(f.range.start)));
                }
            }
            prev = Some(f);
        }
        match (beyond, conflict) {
            (Some(b), Some(c)) if c < b => return Err(fatal(FatalCause::FragmentConflict)),
            (Some(_), _) => return Err(fatal(FatalCause::FragmentWindow)),
            (None, Some(_)) => return Err(fatal(FatalCause::FragmentConflict)),
            (None, None) => {}
        }
        // The over-maximum check: walk what would become contiguous.
        let max = u64::from(self.config.base().max_receive());
        let mut assembling = u64::try_from(self.assembly.len()).map_err(|_| internal)?;
        let mut next = self.next_expected;
        while let Ok(id) = u32::try_from(next) {
            let found = match self.scratch_fragments.binary_search_by_key(&id, |f| f.id) {
                Ok(i) => self
                    .scratch_fragments
                    .get(i)
                    .map(|f| (f.range.len(), f.is_final)),
                Err(_) => self
                    .rx_slots
                    .get(self.slot_index(id))
                    .filter(|s| s.present && s.id == id)
                    .map(|s| (usize::from(s.len), s.is_final)),
            };
            let Some((len, is_final)) = found else {
                break;
            };
            assembling = assembling
                .checked_add(u64::try_from(len).map_err(|_| internal)?)
                .ok_or(internal)?;
            if assembling > max {
                return Err(fatal(FatalCause::MessageSize));
            }
            if is_final {
                assembling = 0;
            }
            next = id_successor(id);
        }
        Ok(v)
    }

    fn validate_ecn(&self, wire: [u32; 3], v: &mut Validated) -> Result<(), RxOutcomeV2> {
        let internal = RxOutcomeV2::Internal;
        let mut total = 0u64;
        for ((new, old), applied) in wire.iter().zip(self.peer_ecn_wire).zip(self.peer_ecn) {
            let inc = new.wrapping_sub(old);
            if inc > 1 << 31 {
                v.ecn_decreased = true;
                return Ok(());
            }
            total = total
                .checked_add(applied)
                .and_then(|t| t.checked_add(u64::from(inc)))
                .ok_or(internal)?;
        }
        if total > self.n.checked_add(1).ok_or(internal)? {
            return Err(RxOutcomeV2::Fatal(FatalCause::Extension));
        }
        v.ecn_next = Some(wire);
        Ok(())
    }

    fn validate_acks(&self, ack: u16, bits: u32, v: &mut Validated) -> Result<(), RxOutcomeV2> {
        let internal = RxOutcomeV2::Internal;
        let back = seq_diff(Counter::new(self.n).map_err(|_| internal)?.low(), ack);
        if back < 0 {
            return Err(RxOutcomeV2::Fatal(FatalCause::AckUnsent));
        }
        // a = n − back; a value below 0 names nothing.
        let Some(a) = self.n.checked_sub(u64::from(back.unsigned_abs())) else {
            return Ok(());
        };
        v.acked = v.acked.max(a);
        let named = (0..32u32)
            .rev()
            .filter(|i| (bits >> i) & 1 == 1)
            .filter_map(|i| a.checked_sub(1)?.checked_sub(u64::from(i)))
            .chain(core::iter::once(a));
        for s in named {
            // Counter 0 is the handshake's own packet: it releases nothing there (P.5).
            if s == 0 {
                continue;
            }
            let age = self.n.checked_sub(s).ok_or(internal)?;
            if age >= self.history.get() {
                continue;
            }
            let slot = usize::try_from(s % self.history).map_err(|_| internal)?;
            let entry = self.ledger.get(slot).ok_or(internal)?;
            if entry.seq != s || entry.acked {
                continue;
            }
            *v.slots.get_mut(v.acknowledged_len).ok_or(internal)? = slot;
            *v.acknowledged.get_mut(v.acknowledged_len).ok_or(internal)? = s;
            v.acknowledged_len = v.acknowledged_len.checked_add(1).ok_or(internal)?;
        }
        Ok(())
    }

    /// Step 14.
    fn commit(&mut self, plaintext: &[u8], ctx: RxCtx, v: &Validated) -> Result<(), ()> {
        for slot in v.slots.iter().take(v.acknowledged_len) {
            let entry = self.ledger.get_mut(*slot).ok_or(())?;
            entry.acked = true;
            let (seq, base, ids) = (entry.seq, entry.base, entry.ids);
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
                        .ok_or(())?;
                    self.reliable.release(id).map_err(|_| ())?;
                }
            }
            // The counts that packet carried are the peer's to have seen (S11).
            if let Some((_, counts)) = self.ecn_sent.iter().find(|(s, _)| *s == seq && seq != 0) {
                self.ecn_acked = *counts;
            }
        }
        self.acked = v.acked;
        if let Some(wire) = v.ecn_next {
            for i in 0..3 {
                let inc = wire
                    .get(i)
                    .zip(self.peer_ecn_wire.get(i))
                    .map(|(n, o)| n.wrapping_sub(*o))
                    .ok_or(())?;
                let applied = self.peer_ecn.get_mut(i).ok_or(())?;
                *applied = applied.wrapping_add(u64::from(inc));
            }
            self.peer_ecn_wire = wire;
        }
        if v.ecn_decreased {
            bump(&mut self.stats.ecn_decrease);
        }
        self.stats.extension_skipped = self
            .stats
            .extension_skipped
            .wrapping_add(u64::from(v.summary.extensions_skipped));
        // The sequence state, v1's rules over accepted packets.
        let d = v.d;
        if d > 0 {
            let up = u32::from(d.unsigned_abs());
            let shifted = if up < 32 {
                self.bits.wrapping_shl(up)
            } else {
                0
            };
            let mark = if up <= 32 {
                1u32.wrapping_shl(up.wrapping_sub(1))
            } else {
                0
            };
            self.bits = shifted | mark;
            self.remote_seq = ctx.counter.low();
            self.remote_counter = ctx.counter.get();
        } else {
            let bit = u32::from(d.unsigned_abs()).wrapping_sub(1);
            self.bits |= 1u32.wrapping_shl(bit);
        }
        // Store this packet's window fragments; RX1 showed a present slot identical.
        for f in &self.scratch_fragments {
            let slot_ix = usize::try_from(f.id & self.slot_mask).map_err(|_| ())?;
            let slot = self.rx_slots.get_mut(slot_ix).ok_or(())?;
            if slot.present {
                continue;
            }
            let bytes = plaintext.get(f.range.clone()).ok_or(())?;
            let len = u16::try_from(bytes.len()).map_err(|_| ())?;
            slot_range(slot_ix, bytes.len())
                .and_then(|r| self.rx_bytes.get_mut(r))
                .ok_or(())?
                .copy_from_slice(bytes);
            *slot = RxSlot {
                present: true,
                id: f.id,
                is_final: f.is_final,
                len,
            };
        }
        // Deliver what becomes contiguous, as v1's core.
        let mut first = self.next_expected;
        let mut carried = !self.assembly.is_empty();
        let ready_cap = self.ready.capacity();
        while let Ok(id) = u32::try_from(self.next_expected) {
            let slot_ix = usize::try_from(id & self.slot_mask).map_err(|_| ())?;
            let Some(slot) = self
                .rx_slots
                .get_mut(slot_ix)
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
            if self.ready.len() >= ready_cap {
                return Err(());
            }
            if carried {
                self.append_slots(first, id)?;
                self.ready.push_back(Ready::Assembled);
                carried = false;
            } else {
                let first = u32::try_from(first).map_err(|_| ())?;
                self.ready.push_back(Ready::Slots { first, last: id });
            }
            bump(&mut self.stats.reliable_delivered);
            first = self.next_expected;
        }
        self.held_from = first;
        self.unreliable_bytes.clear();
        for range in &self.scratch_unreliable {
            let bytes = plaintext.get(range.clone()).ok_or(())?;
            let spare = self
                .unreliable_bytes
                .capacity()
                .checked_sub(self.unreliable_bytes.len())
                .ok_or(())?;
            if spare < bytes.len() || self.ready.len() >= ready_cap {
                return Err(());
            }
            let from = u16::try_from(self.unreliable_bytes.len()).map_err(|_| ())?;
            let len = u16::try_from(bytes.len()).map_err(|_| ())?;
            self.unreliable_bytes.extend_from_slice(bytes);
            self.ready.push_back(Ready::Unreliable { from, len });
            bump(&mut self.stats.unreliable_delivered);
        }
        Ok(())
    }

    fn slot_index(&self, id: u32) -> usize {
        // Below G, which every usize holds; the fallback is an index no slot has.
        usize::try_from(id & self.slot_mask).unwrap_or(usize::MAX)
    }

    fn append_slots(&mut self, from: u64, through: u32) -> Result<(), ()> {
        let mut id = from;
        while id <= u64::from(through) {
            let id32 = u32::try_from(id).map_err(|_| ())?;
            let slot_ix = self.slot_index(id32);
            let slot = self
                .rx_slots
                .get(slot_ix)
                .filter(|s| s.id == id32)
                .ok_or(())?;
            let bytes = slot_range(slot_ix, usize::from(slot.len))
                .and_then(|r| self.rx_bytes.get(r))
                .ok_or(())?;
            let spare = self
                .assembly
                .capacity()
                .checked_sub(self.assembly.len())
                .ok_or(())?;
            if spare < bytes.len() {
                return Err(());
            }
            self.assembly.extend_from_slice(bytes);
            id = id_successor(id32);
        }
        Ok(())
    }

    fn settle(&mut self) -> Result<(), ()> {
        self.end_loan();
        self.absorb_held()
    }

    fn absorb_held(&mut self) -> Result<(), ()> {
        if self.held_from < self.next_expected {
            let through = self
                .next_expected
                .checked_sub(1)
                .and_then(|t| u32::try_from(t).ok())
                .ok_or(())?;
            self.append_slots(self.held_from, through)?;
            self.held_from = self.next_expected;
        }
        Ok(())
    }

    fn end_loan(&mut self) {
        if let Lent::Assembly = core::mem::take(&mut self.lent) {
            self.assembly.clear();
        }
    }

    fn lend(&mut self, r: Ready) -> Option<Lent> {
        Some(match r {
            Ready::Assembled => Lent::Assembly,
            Ready::Slots { first, last } if first == last => {
                let slot_ix = self.slot_index(first);
                let slot = self.rx_slots.get(slot_ix).filter(|s| s.id == first)?;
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
        })
    }

    fn lent_bytes(&self) -> Option<(DeliveryKind, &[u8])> {
        match &self.lent {
            Lent::None => None,
            Lent::Assembly => Some((DeliveryKind::Reliable, self.assembly.as_slice())),
            Lent::Slot { start, len } => Some((
                DeliveryKind::Reliable,
                self.rx_bytes.get(*start..start.checked_add(*len)?)?,
            )),
            Lent::Unreliable { from, len } => Some((
                DeliveryKind::Unreliable,
                self.unreliable_bytes.get(*from..from.checked_add(*len)?)?,
            )),
        }
    }

    /// The next delivery, borrowed until the next mutating call. Drain it after each receive.
    pub fn poll_delivery(&mut self) -> Option<(DeliveryKind, &[u8])> {
        self.end_loan();
        let Some(r) = self.ready.pop_front() else {
            if self.absorb_held().is_err() {
                self.fault = true;
            }
            return None;
        };
        match self.lend(r) {
            Some(lent) => self.lent = lent,
            None => {
                // An invariant failure no input reaches: the next receive ends FATAL `internal`.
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
    }

    /// The ack state the next packet carries. Test only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn ack_state(&self) -> (u16, u32) {
        (self.remote_seq, self.bits)
    }

    /// The next fragment id expected. Test only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn next_expected(&self) -> u64 {
        self.next_expected
    }
}

const fn bump(c: &mut u64) {
    *c = c.wrapping_add(1);
}

/// A datagram's ECN codepoint (`RecvMeta`, C7v2, C18).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EcnCodepoint {
    /// Not-ECT.
    #[default]
    NotEct,
    /// ECT(1).
    Ect1,
    /// ECT(0).
    Ect0,
    /// CE.
    Ce,
}
