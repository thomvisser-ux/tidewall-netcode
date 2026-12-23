//! The relay's sender checks (CONTRACTS.md C10 › Impaired leg): it asserts S1–S6 on every
//! Data plaintext it opens, and only logs S7–S9, which the virtual-time acceptance tests
//! assert, so CI timing noise can't make the gate flaky.
//!
//! **Soundness.** The relay sees every datagram a sender put on the wire (save what the OS
//! dropped before the relay read it) and every acknowledgement it forwarded back. A sender
//! can only have processed acknowledgements the relay forwarded, so the relay's view of what
//! the sender has acknowledged is a superset of the sender's own. Each assertion is phrased
//! against that superset, so it never flags a conforming sender:
//! - S2: a seq 2¹⁵ or more above the highest forwarded acknowledgement breaks S2 whatever
//!   the sender processed.
//! - S5: a fragment id 1024 or more above the lowest id the relay has seen *no*
//!   acknowledgement for breaks S5, since the sender's lowest unacknowledged id is no higher.
//!
//! S1 is checked against the counter, which advances by one per sealed packet: every Data
//! packet's counter minus its seq is one constant, at least the direction's last handshake
//! counter, so seqs run 1, 2, 3, … right after the handshake even when the OS dropped one.

use std::collections::BTreeMap;

use netcore_proto::base::codec::{CodecError, Reader};
use netcore_proto::reliable::{MAX_BODY, MAX_MESSAGE, seq_diff};

use crate::decide::Direction;
use crate::error::Failure;
use crate::json::Line;
use crate::transcript::{RELIABLE_SIZES, reliable_message};

/// The largest fragment id the relay tracks. The transcript needs about 1,000 per
/// direction; a conforming sender with tiny chunks could need more, so the bound is far
/// above that, and an id beyond it is reported as S3 (the messages cannot be the
/// transcript's).
const MAX_TRACKED_ID: u32 = 1 << 21;
/// Violations kept with their detail (all are counted).
const MAX_KEPT: usize = 32;
/// S2's limit.
const S2_LIMIT: u64 = 1 << 15;
/// S5's window.
const S5_WINDOW: u64 = 1024;

/// A message in a Data plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    /// Kind 0.
    Unreliable(&'a [u8]),
    /// Kind 1 (non-final) or 2 (final).
    Fragment {
        /// The fragment id.
        id: u32,
        /// Kind 2.
        last: bool,
        /// The chunk.
        chunk: &'a [u8],
    },
}

/// A Data plaintext (PROTOCOL §Reliability layer), parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataView<'a> {
    /// The seq's low 16 bits.
    pub seq: u16,
    /// The ack.
    pub ack: u16,
    /// The ack bits.
    pub ack_bits: u32,
    /// Its messages, in wire order.
    pub items: Vec<Item<'a>>,
}

/// Why a Data plaintext does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The codec refused it (truncation, a non-canonical varint, an over-long field).
    Codec(CodecError),
    /// A body over 1167 bytes.
    BodyTooLong,
    /// A kind other than 0, 1 or 2.
    Kind(u8),
}

impl From<CodecError> for ParseError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

/// Parses a Data plaintext.
///
/// # Errors
/// A [`ParseError`]; the plaintext is the sender's, decrypted, so a parse failure is a
/// sender defect the relay reports.
pub fn parse_data(plain: &[u8]) -> Result<DataView<'_>, ParseError> {
    let mut r = Reader::new(plain);
    let seq = r.read_u16()?;
    let ack = r.read_u16()?;
    let ack_bits = r.read_u32()?;
    if r.remaining() > MAX_BODY {
        return Err(ParseError::BodyTooLong);
    }
    let max = u32::try_from(MAX_BODY).map_err(|_| ParseError::BodyTooLong)?;
    let mut items = Vec::new();
    while !r.is_empty() {
        let kind = r.read_u8()?;
        items.push(match kind {
            0 => Item::Unreliable(r.read_var_bytes(max)?),
            1 | 2 => {
                let id = r.read_var_u32()?;
                let chunk = r.read_var_bytes(max)?;
                Item::Fragment {
                    id,
                    last: kind == 2,
                    chunk,
                }
            }
            k => return Err(ParseError::Kind(k)),
        });
    }
    Ok(DataView {
        seq,
        ack,
        ack_bits,
        items,
    })
}

/// A fragment as first seen.
#[derive(Debug)]
struct Frag {
    last: bool,
    chunk: Box<[u8]>,
    /// When the relay last saw it sent, µs.
    last_tx_us: u64,
}

/// Timing observations for S7–S9, logged only.
#[derive(Clone, Copy, Debug, Default)]
pub struct Observed {
    /// S7: the longest gap between this sender's consecutive sealed packets while
    /// connected, µs.
    pub max_send_gap_us: u64,
    /// S7: gaps over 100 ms.
    pub send_gaps_over_100ms: u64,
    /// S7: the most Data packets forwarded to this endpoint between two of its sends.
    pub max_unanswered_data: u64,
    /// S9: retransmissions seen.
    pub retransmissions: u64,
    /// S9(1): the shortest interval between a fragment's transmissions before any
    /// acknowledgement had been forwarded to the sender, µs.
    pub min_rtx_interval_before_ack_us: Option<u64>,
    /// S9: the shortest interval between a fragment's transmissions, µs.
    pub min_rtx_interval_us: Option<u64>,
}

/// One sender's state, as the relay sees it.
#[derive(Debug)]
pub struct DirCheck {
    dir: Direction,
    /// The highest unwrapped seq seen, for unwrapping and for mapping acks.
    last_seq: Option<u64>,
    /// counter − seq, constant under S1.
    offset: Option<u64>,
    /// The highest handshake counter seen (Challenge or ChallengeResponse).
    hs_counter_max: Option<u64>,
    frags: Vec<Option<Frag>>,
    acked: Vec<bool>,
    /// The lowest id with no acknowledgement forwarded.
    low_unacked: u64,
    /// The ids each seq carried.
    seq_ids: BTreeMap<u64, Vec<u32>>,
    /// The highest acknowledgement of this sender's seqs the relay has forwarded.
    max_ack: u64,
    any_ack: bool,
    /// For the blackout anchor: all ids below this have been seen.
    contiguous: u64,
    finals: std::collections::BTreeSet<u32>,
    last_send_us: Option<u64>,
    data_to_peer_since_send: u64,
    /// Every Data counter seen.
    data_counters: std::collections::BTreeSet<u64>,
    /// Data packets seen.
    pub data_packets: u64,
    /// Timing observations.
    pub observed: Observed,
}

/// What a received Data packet told the relay.
#[derive(Clone, Debug, Default)]
pub struct DataFacts {
    /// Its unwrapped seq (the decision key).
    pub seq: u64,
    /// The fragment ids it carried.
    pub ids: Vec<u32>,
    /// Its ack and ack bits, applied to the other sender when it is forwarded.
    pub ack: (u16, u32),
}

impl DirCheck {
    /// A fresh direction.
    #[must_use]
    pub fn new(dir: Direction) -> Self {
        Self {
            dir,
            last_seq: None,
            offset: None,
            hs_counter_max: None,
            frags: Vec::new(),
            acked: Vec::new(),
            low_unacked: 0,
            seq_ids: BTreeMap::new(),
            max_ack: 0,
            any_ack: false,
            contiguous: 0,
            finals: std::collections::BTreeSet::new(),
            last_send_us: None,
            data_to_peer_since_send: 0,
            data_counters: std::collections::BTreeSet::new(),
            data_packets: 0,
            observed: Observed::default(),
        }
    }

    /// A handshake packet's counter (Challenge, ChallengeResponse).
    pub fn on_handshake(&mut self, counter: u64) {
        self.hs_counter_max = Some(self.hs_counter_max.map_or(counter, |m| m.max(counter)));
    }

    /// Any sealed packet from this sender at `t_us`: S7's send-gap observation.
    pub fn on_sealed(&mut self, t_us: u64) {
        if self.data_packets > 0
            && let Some(gap) = self.last_send_us.and_then(|prev| t_us.checked_sub(prev))
        {
            self.observed.max_send_gap_us = self.observed.max_send_gap_us.max(gap);
            if gap > 100_000 {
                self.observed.send_gaps_over_100ms =
                    self.observed.send_gaps_over_100ms.wrapping_add(1);
            }
        }
        self.last_send_us = Some(t_us);
        self.data_to_peer_since_send = 0;
    }

    /// A Data packet forwarded *to* this endpoint: S7's 16-packet observation.
    pub fn on_data_to_me(&mut self) {
        self.data_to_peer_since_send = self.data_to_peer_since_send.wrapping_add(1);
        self.observed.max_unanswered_data = self
            .observed
            .max_unanswered_data
            .max(self.data_to_peer_since_send);
    }

    /// The id the blackout anchors to, once the start of the fourth message is known: the
    /// third final fragment, with every id below it seen.
    #[must_use]
    pub fn fourth_message_start(&self) -> Option<u64> {
        let third_final = u64::from(*self.finals.iter().nth(2)?);
        (self.contiguous > third_final).then(|| third_final.wrapping_add(1))
    }

    /// Whether fragment `id` has been seen.
    #[must_use]
    pub fn seen(&self, id: u64) -> bool {
        usize::try_from(id)
            .ok()
            .and_then(|i| self.frags.get(i))
            .is_some_and(Option::is_some)
    }

    /// A Data packet from this sender at `t_us`, sealed at `counter`, plaintext `plain`.
    /// Returns its facts, or the violations it showed.
    pub fn on_data(
        &mut self,
        t_us: u64,
        counter: u64,
        plain: &[u8],
        violations: &mut Violations,
    ) -> Option<DataFacts> {
        let view = match parse_data(plain) {
            Ok(v) => v,
            Err(e) => {
                violations.add(
                    Failure::Malformed,
                    self.dir,
                    format!("Data plaintext: {e:?}"),
                );
                return None;
            }
        };
        self.data_packets = self.data_packets.wrapping_add(1);
        // S1: unwrap by the offset once known; the first Data packet fixes it.
        let seq = match self.offset {
            None => {
                let seq = u64::from(view.seq);
                let Some(offset) = counter.checked_sub(seq) else {
                    violations.add(
                        Failure::S1,
                        self.dir,
                        format!("seq {seq} above counter {counter}"),
                    );
                    return None;
                };
                if seq == 0 {
                    violations.add(Failure::S1, self.dir, "a Data packet with seq 0".into());
                }
                if let Some(hs) = self.hs_counter_max
                    && offset < hs
                {
                    violations.add(
                        Failure::S1,
                        self.dir,
                        format!("first Data seq {seq} at counter {counter}: the handshake reached counter {hs}"),
                    );
                }
                self.offset = Some(offset);
                seq
            }
            Some(offset) => {
                let Some(seq) = counter.checked_sub(offset).filter(|s| *s >= 1) else {
                    violations.add(
                        Failure::S1,
                        self.dir,
                        format!("counter {counter} below the Data sequence"),
                    );
                    return None;
                };
                if seq.to_le_bytes()[..2] != view.seq.to_le_bytes() {
                    violations.add(
                        Failure::S1,
                        self.dir,
                        format!(
                            "seq {} at counter {counter}, expected seq {seq} (low 16 bits)",
                            view.seq
                        ),
                    );
                }
                seq
            }
        };
        // Every Data packet takes a fresh seq; a repeat means a repeated counter, the
        // (key, nonce) reuse PROTOCOL's invariant forbids.
        if !self.data_counters.insert(counter) {
            violations.add(
                Failure::S1,
                self.dir,
                format!("counter {counter} (seq {seq}) sealed twice"),
            );
        }
        self.last_seq = Some(self.last_seq.map_or(seq, |l| l.max(seq)));
        // S2: never 2^15 or more above every acknowledgement the sender can have processed.
        if seq >= self.max_ack.wrapping_add(S2_LIMIT) {
            violations.add(
                Failure::S2,
                self.dir,
                format!(
                    "seq {seq} with the highest forwarded acknowledgement {}",
                    self.max_ack
                ),
            );
        }
        let mut ids = Vec::new();
        for item in &view.items {
            let Item::Fragment { id, last, chunk } = *item else {
                continue;
            };
            ids.push(id);
            self.on_fragment(t_us, id, last, chunk, violations);
        }
        if !ids.is_empty() {
            self.seq_ids.insert(seq, ids.clone());
        }
        Some(DataFacts {
            seq,
            ids,
            ack: (view.ack, view.ack_bits),
        })
    }

    fn on_fragment(
        &mut self,
        t_us: u64,
        id: u32,
        last: bool,
        chunk: &[u8],
        violations: &mut Violations,
    ) {
        // S3: only a final chunk may be empty.
        if !last && chunk.is_empty() {
            violations.add(
                Failure::S3,
                self.dir,
                format!("fragment {id}: an empty non-final chunk"),
            );
        }
        // S5: below the lowest id the sender can hold unacknowledged, plus 1024.
        if u64::from(id) >= self.low_unacked.wrapping_add(S5_WINDOW) {
            violations.add(
                Failure::S5,
                self.dir,
                format!(
                    "fragment {id} with no acknowledgement forwarded for {}",
                    self.low_unacked
                ),
            );
        }
        if id >= MAX_TRACKED_ID {
            violations.add(
                Failure::S3,
                self.dir,
                format!("fragment id {id}: beyond the transcript"),
            );
            return;
        }
        let Ok(at) = usize::try_from(id) else {
            return;
        };
        if self.frags.len() <= at {
            self.frags.resize_with(at.wrapping_add(1), || None);
            self.acked.resize(at.wrapping_add(1), false);
        }
        let Some(slot) = self.frags.get_mut(at) else {
            return;
        };
        match slot {
            Some(f) => {
                // S4: every retransmission is byte-identical.
                if f.last != last || *f.chunk != *chunk {
                    violations.add(
                        Failure::S4,
                        self.dir,
                        format!("fragment {id} changed on retransmission"),
                    );
                }
                self.observed.retransmissions = self.observed.retransmissions.wrapping_add(1);
                if let Some(interval) = t_us.checked_sub(f.last_tx_us) {
                    self.observed.min_rtx_interval_us = Some(
                        self.observed
                            .min_rtx_interval_us
                            .map_or(interval, |m| m.min(interval)),
                    );
                }
                if let Some(interval) = t_us.checked_sub(f.last_tx_us)
                    && !self.any_ack
                {
                    self.observed.min_rtx_interval_before_ack_us = Some(
                        self.observed
                            .min_rtx_interval_before_ack_us
                            .map_or(interval, |m| m.min(interval)),
                    );
                }
                f.last_tx_us = t_us;
            }
            None => {
                *slot = Some(Frag {
                    last,
                    chunk: chunk.into(),
                    last_tx_us: t_us,
                });
                if last {
                    self.finals.insert(id);
                }
                while self.seen(self.contiguous) {
                    self.contiguous = self.contiguous.wrapping_add(1);
                }
            }
        }
    }

    /// An acknowledgement of this sender's seqs, carried by a Data packet the relay has just
    /// forwarded to it.
    pub fn on_ack_forwarded(&mut self, ack: u16, ack_bits: u32) {
        let Some(n) = self.last_seq else {
            return;
        };
        // Unwrap against the highest seq seen: the ack names a seq at most n.
        let low = n.to_le_bytes();
        let n16 = u16::from_le_bytes([low[0], low[1]]);
        let Ok(back) = u64::try_from(seq_diff(n16, ack)) else {
            return; // names a seq never sent; the receiver's FATAL, not the relay's to judge
        };
        let Some(a) = n.checked_sub(back).filter(|a| *a >= 1) else {
            return;
        };
        self.any_ack = true;
        self.max_ack = self.max_ack.max(a);
        let mut seqs = vec![a];
        for i in 0..32u64 {
            if ack_bits & (1 << i) != 0
                && let Some(s) = a.checked_sub(i.wrapping_add(1)).filter(|s| *s >= 1)
            {
                seqs.push(s);
            }
        }
        for s in seqs {
            if let Some(ids) = self.seq_ids.remove(&s) {
                for id in ids {
                    if let Some(f) = usize::try_from(id).ok().and_then(|i| self.acked.get_mut(i)) {
                        *f = true;
                    }
                }
            }
        }
        while usize::try_from(self.low_unacked)
            .ok()
            .and_then(|i| self.acked.get(i))
            .is_some_and(|a| *a)
        {
            self.low_unacked = self.low_unacked.wrapping_add(1);
        }
    }

    /// S3 and S6 over the whole run: the fragments seen, in id order and split at final
    /// flags, are the transcript's four messages, in order. With `complete`, all four must
    /// be there (both endpoints passed, so every fragment crossed the relay).
    pub fn check_messages(&self, complete: bool, violations: &mut Violations) {
        let mut messages = 0usize;
        let mut current: Vec<u8> = Vec::new();
        let mut missing = None;
        for (id, slot) in self.frags.iter().enumerate() {
            let Some(f) = slot else {
                missing = Some(id);
                break;
            };
            current.extend_from_slice(&f.chunk);
            if current.len() > MAX_MESSAGE as usize {
                violations.add(
                    Failure::S6,
                    self.dir,
                    format!("message {messages} over 1 MiB"),
                );
                return;
            }
            if f.last {
                if reliable_message(messages).as_deref() != Some(current.as_slice()) {
                    violations.add(
                        Failure::S3,
                        self.dir,
                        format!("message {messages} ({} bytes, ending at fragment {id}) is not the transcript's", current.len()),
                    );
                    return;
                }
                messages = messages.wrapping_add(1);
                current.clear();
            }
        }
        if complete && (messages != RELIABLE_SIZES.len() || !current.is_empty()) {
            violations.add(
                Failure::S3,
                self.dir,
                format!(
                    "{messages} complete messages; first unseen fragment {missing:?}; {} trailing bytes",
                    current.len()
                ),
            );
        }
    }

    /// The summary line fields.
    pub fn summary(&self, line: Line) -> Line {
        let d = self.dir.name();
        let o = &self.observed;
        let line = line
            .u64(&format!("{d}_data_packets"), self.data_packets)
            .u64(
                &format!("{d}_fragments_seen"),
                self.frags.iter().filter(|f| f.is_some()).count() as u64,
            )
            .u64(&format!("{d}_retransmissions"), o.retransmissions)
            .u64(&format!("{d}_s7_max_send_gap_us"), o.max_send_gap_us)
            .u64(
                &format!("{d}_s7_send_gaps_over_100ms"),
                o.send_gaps_over_100ms,
            )
            .u64(
                &format!("{d}_s7_max_unanswered_data"),
                o.max_unanswered_data,
            );
        let line = match o.min_rtx_interval_before_ack_us {
            Some(v) => line.u64(&format!("{d}_s9_min_rtx_interval_before_ack_us"), v),
            None => line.null(&format!("{d}_s9_min_rtx_interval_before_ack_us")),
        };
        match o.min_rtx_interval_us {
            Some(v) => line.u64(&format!("{d}_s9_min_rtx_interval_us"), v),
            None => line.null(&format!("{d}_s9_min_rtx_interval_us")),
        }
    }
}

/// The violations a run found.
#[derive(Debug, Default)]
pub struct Violations {
    /// The first few, with detail.
    pub kept: Vec<(Failure, Direction, String)>,
    /// Every one.
    pub count: u64,
}

impl Violations {
    /// Records one.
    pub fn add(&mut self, code: Failure, dir: Direction, detail: String) {
        self.count = self.count.wrapping_add(1);
        if self.kept.len() < MAX_KEPT {
            self.kept.push((code, dir, detail));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::SplitMix64;

    fn data(seq: u16, ack: u16, bits: u32, items: &[(u8, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ack.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
        for (kind, id, bytes) in items {
            out.push(*kind);
            let mut v = [0u8; 5];
            if *kind != 0 {
                let n = netcore_proto::base::codec::encode_var_u32(*id, &mut v).expect("fits");
                out.extend_from_slice(&v[..n]);
            }
            let n = netcore_proto::base::codec::encode_var_u32(bytes.len() as u32, &mut v)
                .expect("fits");
            out.extend_from_slice(&v[..n]);
            out.extend_from_slice(bytes);
        }
        out
    }

    #[test]
    fn parses_every_kind_and_refuses_the_rest() {
        let p = data(1, 0, 0, &[(0, 0, b"u"), (1, 0, b"ab"), (2, 1, b"")]);
        let v = parse_data(&p).expect("parses");
        assert_eq!(v.seq, 1);
        assert_eq!(
            v.items,
            vec![
                Item::Unreliable(b"u"),
                Item::Fragment {
                    id: 0,
                    last: false,
                    chunk: b"ab"
                },
                Item::Fragment {
                    id: 1,
                    last: true,
                    chunk: b""
                },
            ]
        );
        let mut bad = data(1, 0, 0, &[]);
        bad.push(3);
        assert_eq!(parse_data(&bad), Err(ParseError::Kind(3)));
        assert!(matches!(parse_data(&[1, 2, 3]), Err(ParseError::Codec(_))));
        let long = vec![0u8; 8 + MAX_BODY + 1];
        assert_eq!(parse_data(&long), Err(ParseError::BodyTooLong));
    }

    /// Seeded property test: random and mutated plaintexts parse or fail with the typed
    /// error; nothing panics.
    #[test]
    fn only_the_typed_error_escapes() {
        let base = data(
            5,
            3,
            7,
            &[(1, 900, &[9; 40]), (0, 0, &[1; 10]), (2, 901, b"x")],
        );
        let mut rng = SplitMix64::new(0x5eed_0002);
        for _ in 0..50_000 {
            let mut p = base.clone();
            for _ in 0..rng.next_u64() % 6 {
                let at = (rng.next_u64() % p.len() as u64) as usize;
                match rng.next_u64() % 3 {
                    0 => p[at] = rng.next_u64() as u8,
                    1 => {
                        p.truncate(at);
                        if p.is_empty() {
                            break;
                        }
                    }
                    _ => p.insert(at, rng.next_u64() as u8),
                }
            }
            let _ = parse_data(&p);
        }
    }

    type Items<'a> = &'a [(u8, u32, &'a [u8])];

    fn checker_with_data(seqs: &[(u64, u16, Items<'_>)]) -> (DirCheck, Violations) {
        let mut c = DirCheck::new(Direction::C2s);
        let mut v = Violations::default();
        c.on_handshake(99);
        for (counter, seq, items) in seqs {
            c.on_data(0, *counter, &data(*seq, 0, 0, items), &mut v);
        }
        (c, v)
    }

    #[test]
    fn s1_holds_across_an_os_drop_and_fails_on_a_skip() {
        // Counter 100 is seq 1; seq 2 (counter 101) never reached the relay.
        let (_, v) = checker_with_data(&[(100, 1, &[]), (102, 3, &[]), (103, 4, &[])]);
        assert_eq!(v.count, 0, "{:?}", v.kept);
        let (_, v) = checker_with_data(&[(100, 1, &[]), (101, 3, &[])]);
        assert!(v.kept.iter().any(|(f, _, _)| *f == Failure::S1));
        // The first Data packet's seq must continue the handshake's counter.
        let (_, v) = checker_with_data(&[(100, 0, &[])]);
        assert!(v.kept.iter().any(|(f, _, _)| *f == Failure::S1));
    }

    #[test]
    fn s4_and_s3_catch_a_changed_or_empty_chunk() {
        let (_, v) = checker_with_data(&[(100, 1, &[(1, 0, b"ab")]), (101, 2, &[(1, 0, b"ac")])]);
        assert!(v.kept.iter().any(|(f, _, _)| *f == Failure::S4));
        let (_, v) = checker_with_data(&[(100, 1, &[(1, 0, b"")])]);
        assert!(v.kept.iter().any(|(f, _, _)| *f == Failure::S3));
    }

    #[test]
    fn s5_counts_from_the_lowest_unacknowledged_and_moves_with_forwarded_acks() {
        let mut c = DirCheck::new(Direction::C2s);
        let mut v = Violations::default();
        c.on_data(0, 1, &data(1, 0, 0, &[(1, 0, b"a")]), &mut v);
        c.on_data(0, 2, &data(2, 0, 0, &[(1, 1023, b"a")]), &mut v);
        assert_eq!(v.count, 0);
        c.on_data(0, 3, &data(3, 0, 0, &[(1, 1024, b"a")]), &mut v);
        assert_eq!(v.kept.first().map(|k| k.0), Some(Failure::S5));
        // Forwarding an ack of seq 1 releases fragment 0, so 1024 becomes legal.
        let mut v = Violations::default();
        c.on_ack_forwarded(1, 0);
        c.on_data(0, 4, &data(4, 0, 0, &[(1, 1024, b"a")]), &mut v);
        assert_eq!(v.count, 0, "{:?}", v.kept);
    }

    #[test]
    fn s2_fires_only_beyond_every_forwarded_ack() {
        let mut c = DirCheck::new(Direction::S2c);
        let mut v = Violations::default();
        c.on_data(0, 10, &data(1, 0, 0, &[]), &mut v);
        let far = (1u64 << 15) + 1;
        c.on_data(0, 9 + far, &data(far as u16, 0, 0, &[]), &mut v);
        assert_eq!(v.kept.first().map(|k| k.0), Some(Failure::S2));
    }

    #[test]
    fn messages_must_be_the_transcripts() {
        let mut c = DirCheck::new(Direction::C2s);
        let mut v = Violations::default();
        let m0 = reliable_message(0).expect("exists");
        c.on_data(0, 1, &data(1, 0, 0, &[(2, 0, &m0)]), &mut v);
        c.check_messages(false, &mut v);
        assert_eq!(v.count, 0);
        c.check_messages(true, &mut v);
        assert_eq!(v.kept.first().map(|k| k.0), Some(Failure::S3));
        let mut c = DirCheck::new(Direction::C2s);
        let mut v = Violations::default();
        c.on_data(0, 1, &data(1, 0, 0, &[(2, 0, &[0xee])]), &mut v);
        c.check_messages(false, &mut v);
        assert_eq!(v.kept.first().map(|k| k.0), Some(Failure::S3));
    }
}
