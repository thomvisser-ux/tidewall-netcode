//! Unit tests for the reliable endpoint: the C8 `rx-` minimum cases (a)–(p) through
//! `receive`/`write_packet` and the initial-state constructor, the write path, the queues,
//! the scheduler's contract rules, and seeded property tests of the decoders.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a failed expectation is the test failing"
)]

extern crate std;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::*;
use crate::{Disposition, MsgId, SendBudget, Seq, Time, UnreliableTicket};

// ---- helpers ------------------------------------------------------------------------------

fn config(max_receive: u32) -> Config {
    Config::new(ConfigParams {
        max_send: MAX_MESSAGE,
        max_receive,
        send_history: 256,
        reliable_queue_bytes: 4 << 20,
        unreliable_queue_bytes: 1 << 16,
    })
    .unwrap()
}

enum M<'a> {
    U(&'a [u8]),
    F(u32, &'a [u8]),
    L(u32, &'a [u8]),
}

fn var(v: u32, out: &mut Vec<u8>) {
    let mut b = [0u8; 5];
    let n = netcore_base::codec::encode_var_u32(v, &mut b).unwrap();
    out.extend_from_slice(&b[..n]);
}

fn pkt(seq: u16, ack: u16, bits: u32, msgs: &[M<'_>]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&ack.to_le_bytes());
    p.extend_from_slice(&bits.to_le_bytes());
    for m in msgs {
        match m {
            M::U(b) => {
                p.push(0);
                var(b.len() as u32, &mut p);
                p.extend_from_slice(b);
            }
            M::F(id, b) | M::L(id, b) => {
                p.push(if matches!(m, M::F(..)) { 1 } else { 2 });
                var(*id, &mut p);
                var(b.len() as u32, &mut p);
                p.extend_from_slice(b);
            }
        }
    }
    p
}

#[derive(Debug, PartialEq, Eq)]
struct Rx {
    d: Disposition,
    deliveries: Vec<(DeliveryKind, Vec<u8>)>,
    acknowledged: Vec<u64>,
    ack: (u16, u32),
}

fn rx(core: &mut Core, pt: &[u8]) -> Rx {
    let r = core.receive(pt).unwrap();
    let acknowledged = r.acknowledged().map(Seq::get).collect();
    let mut deliveries = Vec::new();
    while let Some(d) = core.poll_delivery() {
        deliveries.push((d.kind(), d.bytes().to_vec()));
    }
    Rx {
        d: r.disposition(),
        deliveries,
        acknowledged,
        ack: core.ack_state(),
    }
}

fn tx(core: &mut Core, count: u32) -> Result<(), WriteError> {
    let plan = PacketPlan::new();
    let mut out = [0u8; MAX_PLAINTEXT];
    for _ in 0..count {
        core.write_packet(&plan, &mut out)?;
    }
    Ok(())
}

fn init(n: u64, acked: u64, remote: Option<(u16, u32)>, next_expected: u64) -> InitialState {
    InitialState {
        n,
        acked,
        has_remote: remote.is_some(),
        remote_seq: remote.map_or(0, |r| r.0),
        bits: remote.map_or(0, |r| r.1),
        next_expected,
    }
}

const REL: DeliveryKind = DeliveryKind::Reliable;
const UNR: DeliveryKind = DeliveryKind::Unreliable;
const ACCEPT: Disposition = Disposition::Accept;
const IAA: Disposition = Disposition::IgnoreAfterAuth;
const FATAL: Disposition = Disposition::Fatal;

// ---- seq_diff and Config ------------------------------------------------------------------

#[test]
fn seq_diff_reads_0x8000_as_older() {
    assert_eq!(seq_diff(0, 0x8000), -32768);
    assert_eq!(seq_diff(0x8000, 0), -32768);
    assert_eq!(seq_diff(1, 0), 1);
    assert_eq!(seq_diff(0, 1), -1);
    assert_eq!(seq_diff(0, 0xFFFF), 1);
    assert_eq!(seq_diff(0x7FFF, 0), 32767);
    // Every pair agrees with the unwrapped difference when it lies in [−32768, 32767].
    for a in (0..=u16::MAX).step_by(251) {
        for d in [-32768i32, -33, -32, -1, 0, 1, 32, 33, 32767] {
            let b = (i32::from(a) - d).rem_euclid(65536) as u16;
            assert_eq!(i32::from(seq_diff(a, b)), d);
        }
    }
}

#[test]
fn config_validates_history_and_maxima() {
    let p = config(1 << 20).params();
    assert_eq!(
        Config::new(ConfigParams {
            send_history: 255,
            ..p
        }),
        Err(ConfigError::SendHistoryTooSmall)
    );
    assert_eq!(
        Config::new(ConfigParams {
            send_history: (1 << 15) + 1,
            ..p
        }),
        Err(ConfigError::SendHistoryTooLarge)
    );
    assert_eq!(
        Config::new(ConfigParams {
            max_send: (1 << 20) + 1,
            ..p
        }),
        Err(ConfigError::MaximumTooLarge)
    );
    assert_eq!(
        Config::new(ConfigParams {
            max_receive: (1 << 20) + 1,
            ..p
        }),
        Err(ConfigError::MaximumTooLarge)
    );
    assert!(
        Config::new(ConfigParams {
            send_history: 1 << 15,
            ..p
        })
        .is_ok()
    );
}

// ---- C8 rx- minimum cases -------------------------------------------------------------------

#[test]
fn rx_a_diff_32_bitfield_edge() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[])).ack, (1, 0));
    // d = 32: the old remoteSeq lands on bit 31.
    assert_eq!(rx(&mut c, &pkt(33, 0, 0, &[])).ack, (33, 0x8000_0000));
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[])).d, IAA);
    // d = 1 shifts bit 31 out.
    assert_eq!(rx(&mut c, &pkt(34, 0, 0, &[])).ack, (34, 1));
    // d = 33 clears every bit.
    let mut c = Core::new(config(1 << 20)).unwrap();
    rx(&mut c, &pkt(1, 0, 0, &[]));
    assert_eq!(rx(&mut c, &pkt(34, 0, 0, &[])).ack, (34, 0));
}

#[test]
fn rx_b_diff_minus_32_clear_then_set() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    rx(&mut c, &pkt(33, 0, 0, &[]));
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::U(b"x")]));
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries, vec![(UNR, b"x".to_vec())]);
    assert_eq!(r.ack, (33, 0x8000_0000));
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::U(b"x")]));
    assert_eq!(r.d, IAA);
    assert!(r.deliveries.is_empty());
}

#[test]
fn rx_c_diff_minus_33_is_stale() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    rx(&mut c, &pkt(34, 0, 0, &[]));
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::U(b"x")]));
    assert_eq!(r.d, IAA);
    assert_eq!(c.stats().packets_stale, 1);
    // A stale packet is not parsed: a malformed body still ends IGNORE-AFTER-AUTH.
    let mut bad = pkt(1, 0, 0, &[]);
    bad.push(9);
    assert_eq!(rx(&mut c, &bad).d, IAA);
}

#[test]
fn rx_d_identical_and_differing_duplicates() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(1, b"one")])).d, ACCEPT);
    // Identical, stored: ACCEPT.
    assert_eq!(rx(&mut c, &pkt(2, 0, 0, &[M::L(1, b"one")])).d, ACCEPT);
    // Identical within one packet: ACCEPT.
    assert_eq!(
        rx(&mut c, &pkt(3, 0, 0, &[M::L(2, b"two"), M::L(2, b"two")])).d,
        ACCEPT
    );
    // Differing from the stored copy: chunk, then final flag.
    let mut c2 = Core::new(config(1 << 20)).unwrap();
    rx(&mut c2, &pkt(1, 0, 0, &[M::L(1, b"one")]));
    assert_eq!(rx(&mut c2, &pkt(2, 0, 0, &[M::L(1, b"onE")])).d, FATAL);
    let mut c3 = Core::new(config(1 << 20)).unwrap();
    rx(&mut c3, &pkt(1, 0, 0, &[M::L(1, b"one")]));
    assert_eq!(rx(&mut c3, &pkt(2, 0, 0, &[M::F(1, b"one")])).d, FATAL);
    // Differing within one packet.
    let mut c4 = Core::new(config(1 << 20)).unwrap();
    assert_eq!(
        rx(&mut c4, &pkt(1, 0, 0, &[M::L(5, b"a"), M::L(5, b"b")])).d,
        FATAL
    );
    // The FATAL changed nothing.
    assert_eq!(c4.ack_state(), (0, 0));
    assert_eq!(rx(&mut c4, &pkt(1, 0, 0, &[M::L(0, b"z")])).d, ACCEPT);
}

#[test]
fn rx_e_ack_of_a_never_sent_packet() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 1, 0, &[])).d, FATAL);
    assert_eq!(c.ack_state(), (0, 0));
    tx(&mut c, 3).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 4, 0, &[])).d, FATAL);
    let r = rx(&mut c, &pkt(1, 3, 0b11, &[]));
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.acknowledged, vec![1, 2, 3]);
    assert_eq!(c.acked(), 3);
}

#[test]
fn rx_f_id_at_or_beyond_the_window() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(1024, b"x")])).d, FATAL);
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(1023, b"x")])).d, ACCEPT);
    // From an initial state, the window moves with nextExpected.
    let mut c = Core::with_initial_state(config(1 << 20), init(0, 0, Some((0, 0)), 5000)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(6024, b"x")])).d, FATAL);
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(6023, b"x")])).d, ACCEPT);
}

#[test]
fn rx_g_empty_exact_maximum_and_maximum_plus_one() {
    let mut c = Core::new(config(2000)).unwrap();
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::L(0, b"")]));
    assert_eq!(r.deliveries, vec![(REL, Vec::new())]);
    let a = [7u8; 1000];
    assert_eq!(rx(&mut c, &pkt(2, 0, 0, &[M::F(1, &a)])).d, ACCEPT);
    let r = rx(&mut c, &pkt(3, 0, 0, &[M::L(2, &a)]));
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries, vec![(REL, vec![7u8; 2000])]);
    let b = [8u8; 1001];
    assert_eq!(rx(&mut c, &pkt(4, 0, 0, &[M::F(3, &a)])).d, ACCEPT);
    assert_eq!(rx(&mut c, &pkt(5, 0, 0, &[M::L(4, &b)])).d, FATAL);
}

#[test]
fn rx_h_acks_inside_and_outside_the_newest_256() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    tx(&mut c, 300).unwrap();
    // a = 10, outside (44, 300]: acked advances, nothing is reported.
    let r = rx(&mut c, &pkt(1, 10, u32::MAX, &[]));
    assert_eq!(r.d, ACCEPT);
    assert!(r.acknowledged.is_empty());
    assert_eq!(c.acked(), 10);
    // a = 300 with every bit: 268..=300.
    let r = rx(&mut c, &pkt(2, 300, u32::MAX, &[]));
    assert_eq!(r.acknowledged, (268..=300).collect::<Vec<_>>());
    // Straddling the edge: a = 60 names 28..=60; only 45..=60 are in the history.
    let mut c = Core::new(config(1 << 20)).unwrap();
    tx(&mut c, 300).unwrap();
    let r = rx(&mut c, &pkt(1, 60, u32::MAX, &[]));
    assert_eq!(r.acknowledged, (45..=60).collect::<Vec<_>>());
    // Already acknowledged seqs are not reported again.
    let r = rx(&mut c, &pkt(2, 61, u32::MAX, &[]));
    assert_eq!(r.acknowledged, vec![61]);
}

#[test]
fn rx_i_wrap_locally_and_remotely() {
    // Locally: tx bursts below the S2 limit, each acknowledged by an rx naming the newest
    // seq, past 65,536 sends.
    let mut c = Core::new(config(1 << 20)).unwrap();
    let mut remote: u16 = 0;
    let mut n: u64 = 0;
    while n < 70_000 {
        tx(&mut c, 30_000).unwrap();
        n += 30_000;
        remote = remote.wrapping_add(1);
        let r = rx(&mut c, &pkt(remote, (n & 0xFFFF) as u16, 1, &[]));
        assert_eq!(r.d, ACCEPT);
        assert_eq!(r.acknowledged, vec![n - 1, n]);
        assert_eq!(c.acked(), n);
    }
    // Remotely: seqs crossing 0xFFFF → 0 in steps below 2¹⁵.
    let mut c = Core::new(config(1 << 20)).unwrap();
    let mut s: u16 = 1;
    for _ in 0..6 {
        let r = rx(&mut c, &pkt(s, 0, 0, &[M::U(&s.to_le_bytes())]));
        assert_eq!(r.d, ACCEPT);
        assert_eq!(r.ack, (s, 0));
        s = s.wrapping_add(30_000);
    }
    // Just across the wrap: 0xFFFF then 0, and 0xFFFF again is a duplicate.
    let mut c =
        Core::with_initial_state(config(1 << 20), init(0, 0, Some((0xFFFE, 0)), 0)).unwrap();
    assert_eq!(rx(&mut c, &pkt(0, 0, 0, &[])).ack, (0, 0b10));
    assert_eq!(rx(&mut c, &pkt(0xFFFF, 0, 0, &[])).ack, (0, 0b11));
    assert_eq!(rx(&mut c, &pkt(0xFFFF, 0, 0, &[])).d, IAA);
}

#[test]
fn rx_j_send_limit() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    tx(&mut c, 32_767).unwrap();
    assert!(c.at_send_limit());
    assert_eq!(tx(&mut c, 1), Err(WriteError::SendLimit));
    assert_eq!(c.sent(), 32_767);
    // One-way loss: rx events whose ack does not advance leave the limit in place.
    let mut c = Core::new(config(1 << 20)).unwrap();
    for i in 0..4u16 {
        tx(&mut c, 8000).unwrap();
        assert_eq!(rx(&mut c, &pkt(i + 1, 0, 0, &[])).d, ACCEPT);
    }
    tx(&mut c, 767).unwrap();
    assert_eq!(tx(&mut c, 1), Err(WriteError::SendLimit));
    // An acknowledgement moves it.
    assert_eq!(rx(&mut c, &pkt(9, 1, 0, &[])).d, ACCEPT);
    assert_eq!(tx(&mut c, 1), Ok(()));
    assert_eq!(tx(&mut c, 1), Err(WriteError::SendLimit));
}

#[test]
fn rx_k_over_maximum_fires_before_the_final_fragment() {
    let mut c = Core::new(config(2000)).unwrap();
    let a = [1u8; 1000];
    let b = [2u8; 1001];
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::F(0, &a)])).d, ACCEPT);
    assert_eq!(rx(&mut c, &pkt(2, 0, 0, &[M::F(1, &b)])).d, FATAL);
    // Also when the over-maximum run becomes contiguous through a stored fragment.
    let mut c = Core::new(config(2000)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::F(1, &b)])).d, ACCEPT);
    assert_eq!(rx(&mut c, &pkt(2, 0, 0, &[M::F(0, &a)])).d, FATAL);
}

#[test]
fn rx_l_reordered_packet_acks_are_not_processed() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    tx(&mut c, 2).unwrap();
    assert_eq!(rx(&mut c, &pkt(5, 0, 0, &[])).d, ACCEPT);
    // Older than the newest: its ack (even of a never-sent packet) is not processed.
    let r = rx(&mut c, &pkt(3, 999, u32::MAX, &[M::U(b"late")]));
    assert_eq!(r.d, ACCEPT);
    assert!(r.acknowledged.is_empty());
    assert_eq!(r.deliveries, vec![(UNR, b"late".to_vec())]);
    let r = rx(&mut c, &pkt(4, 2, 1, &[]));
    assert!(r.acknowledged.is_empty());
    assert_eq!(c.acked(), 0);
    assert_eq!(r.ack, (5, 0b11));
}

#[test]
fn rx_m_body_limit_at_step_8() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    // 1175 bytes: one unreliable message of 1164 bytes (kind, 2-byte length).
    let ok = pkt(1, 0, 0, &[M::U(&[3u8; 1164])]);
    assert_eq!(ok.len(), 1175);
    assert_eq!(rx(&mut c, &ok).d, ACCEPT);
    let big = pkt(2, 0, 0, &[M::U(&[3u8; 1165])]);
    assert_eq!(big.len(), 1176);
    assert_eq!(rx(&mut c, &big).d, FATAL);
    // Step 8 runs before step 9: even a duplicate seq is FATAL at 1176 bytes.
    let dup = pkt(1, 0, 0, &[M::U(&[3u8; 1165])]);
    assert_eq!(rx(&mut c, &dup).d, FATAL);
    assert_eq!(rx(&mut c, &[0u8; 7]).d, FATAL);
}

#[test]
fn rx_n_repeats_below_and_at_next_expected() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    rx(&mut c, &pkt(1, 0, 0, &[M::L(0, b"first")]));
    // Below nextExpected: never compared, even within one packet.
    let r = rx(
        &mut c,
        &pkt(2, 0, 0, &[M::L(0, b"x"), M::L(0, b"y"), M::U(b"u")]),
    );
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries, vec![(UNR, b"u".to_vec())]);
    // At nextExpected, a differing repeat whose first copy would complete a message: FATAL,
    // judged before anything changes.
    let mut c = Core::new(config(1 << 20)).unwrap();
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::L(0, b"a"), M::L(0, b"b")]));
    assert_eq!(r.d, FATAL);
    assert!(r.deliveries.is_empty());
    assert_eq!(c.next_expected(), 0);
}

#[test]
fn rx_o_ack_65535_at_n_5_names_nothing() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    tx(&mut c, 5).unwrap();
    let r = rx(&mut c, &pkt(1, 65535, u32::MAX, &[]));
    assert_eq!(r.d, ACCEPT);
    assert!(r.acknowledged.is_empty());
    assert_eq!(c.acked(), 0);
    // At n = 0 too (hs-(g)'s twin), and ack = 0 names nothing.
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 65535, u32::MAX, &[])).d, ACCEPT);
    assert_eq!(rx(&mut c, &pkt(2, 0, u32::MAX, &[])).d, ACCEPT);
    assert_eq!(c.acked(), 0);
}

#[test]
fn rx_p_next_expected_at_the_u32_edge() {
    let top = u64::from(u32::MAX);
    let mut c = Core::with_initial_state(config(1 << 20), init(0, 0, Some((0, 0)), top)).unwrap();
    // Id 0 is a retransmission of a delivered fragment; the top id completes a message.
    let r = rx(
        &mut c,
        &pkt(1, 0, 0, &[M::L(0, b"old"), M::L(u32::MAX, b"top")]),
    );
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries, vec![(REL, b"top".to_vec())]);
    assert_eq!(c.next_expected(), 1 << 32);
    // Once nextExpected is 2³², every id is below it.
    let r = rx(
        &mut c,
        &pkt(2, 0, 0, &[M::L(u32::MAX, b"diff"), M::F(7, b"x")]),
    );
    assert_eq!(r.d, ACCEPT);
    assert!(r.deliveries.is_empty());
    let mut c =
        Core::with_initial_state(config(1 << 20), init(0, 0, Some((0, 0)), 1 << 32)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::L(u32::MAX, b"x")])).d, ACCEPT);
    assert_eq!(c.next_expected(), 1 << 32);
}

#[test]
fn initial_state_validity() {
    let ok = |s| Core::with_initial_state(config(1 << 20), s).is_ok();
    assert!(ok(init(0, 0, None, 0)));
    assert!(ok(init(10, 3, Some((4, 7)), 2)));
    assert!(!ok(init(3, 4, Some((0, 0)), 0)), "acked > n");
    assert!(!ok(init(1 << 52, 1 << 52, Some((0, 0)), 0)), "n ≥ 2^52");
    assert!(ok(init((1 << 52) - 1, (1 << 52) - 1, Some((0, 0)), 0)));
    assert!(!ok(init(1 << 15, 0, None, 0)), "n − acked = 2^15");
    assert!(ok(init((1 << 15) - 1, 0, None, 0)));
    assert!(
        !ok(init(0, 0, Some((0, 0)), (1 << 32) + 1)),
        "nextExpected > 2^32"
    );
    assert!(
        !ok(init(0, 0, None, 0).with_remote(5, 0)),
        "remoteSeq without hasRemote"
    );
    assert!(
        !ok(init(0, 0, None, 0).with_remote(0, 1)),
        "bits without hasRemote"
    );
    assert!(!ok(init(5, 1, None, 0)), "acked without hasRemote");
    assert!(!ok(init(0, 0, None, 1)), "nextExpected without hasRemote");
}

impl InitialState {
    fn with_remote(mut self, remote_seq: u16, bits: u32) -> Self {
        self.remote_seq = remote_seq;
        self.bits = bits;
        self
    }
}

#[test]
fn initial_state_ledger_acks_only_unacknowledged_seqs() {
    let mut c =
        Core::with_initial_state(config(1 << 20), init(1000, 990, Some((1, 0)), 0)).unwrap();
    let r = rx(&mut c, &pkt(2, (1000 & 0xFFFF) as u16, u32::MAX, &[]));
    assert_eq!(r.acknowledged, (991..=1000).collect::<Vec<_>>());
    assert_eq!(c.acked(), 1000);
    // The next send continues at n + 1.
    let mut out = [0u8; MAX_PLAINTEXT];
    let (seq, _) = c.write_packet(&PacketPlan::new(), &mut out).unwrap();
    assert_eq!(seq, Seq::new(1001));
}

// ---- delivery order and reassembly ----------------------------------------------------------

#[test]
fn delivery_order_is_completed_reliable_in_id_order_then_unreliable_in_wire_order() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    rx(&mut c, &pkt(1, 0, 0, &[M::L(2, b"c")]));
    let r = rx(
        &mut c,
        &pkt(
            2,
            0,
            0,
            &[M::U(b"u1"), M::L(1, b"b"), M::U(b"u2"), M::L(0, b"a")],
        ),
    );
    assert_eq!(
        r.deliveries,
        vec![
            (REL, b"a".to_vec()),
            (REL, b"b".to_vec()),
            (REL, b"c".to_vec()),
            (UNR, b"u1".to_vec()),
            (UNR, b"u2".to_vec()),
        ]
    );
}

#[test]
fn empty_non_final_chunk_unknown_kind_and_truncation_are_fatal() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::F(0, b"")])).d, FATAL);
    let mut p = pkt(1, 0, 0, &[]);
    p.push(3);
    assert_eq!(rx(&mut c, &p).d, FATAL);
    let mut p = pkt(1, 0, 0, &[]);
    p.extend_from_slice(&[0, 5, 1, 2]);
    assert_eq!(rx(&mut c, &p).d, FATAL);
    // A non-canonical varint id.
    let mut p = pkt(1, 0, 0, &[]);
    p.extend_from_slice(&[2, 0x80, 0x00, 0]);
    assert_eq!(rx(&mut c, &p).d, FATAL);
    // None of them changed anything.
    assert_eq!(c.ack_state(), (0, 0));
    assert_eq!(c.stats().packets_fatal, 4);
}

// ---- send side ------------------------------------------------------------------------------

fn sender() -> Core {
    Core::new(config(1 << 20)).unwrap()
}

#[test]
fn chunks_fill_a_body_and_ids_are_consecutive() {
    let mut c = sender();
    assert_eq!(c.send_reliable(&[1u8; 1163 * 2 + 5]), Ok(MsgId::new(0)));
    assert_eq!(c.send_reliable(b""), Ok(MsgId::new(3)));
    assert_eq!(
        c.fragment(0).map(|f| (f.len, f.is_final, f.wire_len)),
        Some((1163, false, 1167))
    );
    assert_eq!(c.fragment(2).map(|f| (f.len, f.is_final)), Some((5, true)));
    assert_eq!(c.fragment(3).map(|f| (f.len, f.is_final)), Some((0, true)));
    assert_eq!(c.next_fragment_id(), 4);
    // Ids from 128 take a 2-byte varint, so their chunks are 1162 bytes.
    let mut c = sender();
    for _ in 0..128 {
        c.send_reliable(b"").unwrap();
    }
    c.send_reliable(&[0u8; 3000]).unwrap();
    assert_eq!(
        c.fragment(128).map(|f| (f.len, f.wire_len)),
        Some((1162, 1167))
    );
}

#[test]
fn queue_bounds_charge_length_plus_one() {
    let p = config(1 << 20).params();
    let mut c = Core::new(
        Config::new(ConfigParams {
            max_send: 9,
            reliable_queue_bytes: 10,
            unreliable_queue_bytes: 4,
            ..p
        })
        .unwrap(),
    )
    .unwrap();
    assert!(c.send_reliable(&[0u8; 9]).is_ok());
    assert_eq!(c.send_reliable(b""), Err(SendError::Backpressure));
    assert_eq!(c.send_unreliable(b"ab"), Ok(UnreliableTicket::new(0)));
    assert_eq!(c.send_unreliable(b""), Ok(UnreliableTicket::new(1)));
    assert_eq!(c.send_unreliable(b""), Err(SendError::Backpressure));
    assert_eq!(c.send_unreliable(&[0u8; 1165]), Err(SendError::TooLarge));
    // Too large for the direction's maximum.
    let mut c = Core::new(Config::new(ConfigParams { max_send: 4, ..p }).unwrap()).unwrap();
    assert_eq!(c.send_reliable(&[0u8; 5]), Err(SendError::TooLarge));
    assert!(c.send_reliable(&[0u8; 4]).is_ok());
}

#[test]
fn ids_exhausted_at_the_s3_limit() {
    let mut c = sender();
    c.reliable.set_next_id_for_test(u64::from(u32::MAX));
    // Needs ids 2³² − 1 and 2³²: refused, nothing queued.
    assert_eq!(c.send_reliable(&[0u8; 2000]), Err(SendError::IdsExhausted));
    assert_eq!(c.next_fragment_id(), u64::from(u32::MAX));
    assert!(!c.has_reliable_pending());
    assert_eq!(c.send_reliable(&[0u8; 10]), Ok(MsgId::new(u32::MAX)));
    assert_eq!(c.send_reliable(b""), Err(SendError::IdsExhausted));
}

fn write(c: &mut Core, frags: &[u32], tickets: &[u64]) -> Result<(Seq, Vec<u8>), WriteError> {
    let mut plan = PacketPlan::new();
    for f in frags {
        plan.push_fragment(*f)?;
    }
    for t in tickets {
        plan.push_unreliable(UnreliableTicket::new(*t))?;
    }
    let mut out = [0u8; MAX_PLAINTEXT];
    let (seq, len) = c.write_packet(&plan, &mut out)?;
    Ok((seq, out[..len].to_vec()))
}

#[test]
fn write_packet_carries_header_chunks_and_unreliable() {
    let mut c = sender();
    rx(&mut c, &pkt(7, 0, 0, &[]));
    c.send_reliable(b"hello").unwrap();
    c.send_unreliable(b"u").unwrap();
    let (seq, bytes) = write(&mut c, &[0], &[0]).unwrap();
    assert_eq!(seq, Seq::new(1));
    // Unreliable first, then fragments (review ORD).
    assert_eq!(bytes, pkt(1, 7, 0, &[M::U(b"u"), M::L(0, b"hello")]));
    // The ticket is gone; the fragment stays until acknowledged, and a retransmission is
    // byte-identical (S4).
    assert_eq!(write(&mut c, &[], &[0]), Err(WriteError::InvalidPlan));
    let (_, again) = write(&mut c, &[0], &[]).unwrap();
    assert_eq!(again, pkt(2, 7, 0, &[M::L(0, b"hello")]));
    // An acknowledgement of seq 1 releases it.
    let r = rx(&mut c, &pkt(8, 1, 0, &[]));
    assert_eq!(r.acknowledged, vec![1]);
    assert_eq!(c.fragment(0), None);
    assert_eq!(write(&mut c, &[0], &[]), Err(WriteError::InvalidPlan));
}

#[test]
fn write_packet_refuses_invalid_plans_atomically() {
    let mut c = sender();
    for _ in 0..1100 {
        c.send_reliable(b"x").unwrap();
    }
    c.send_unreliable(&[0u8; 1164]).unwrap();
    let before = c.stats();
    let cases: [(&[u32], &[u64]); 6] = [
        (&[1024], &[]),              // outside S5's window
        (&[5000], &[]),              // unknown
        (&[3, 3], &[]),              // repeated
        (&[], &[9]),                 // ticket not queued
        (&[], &[0, 0]),              // repeated ticket
        (&[0, 1, 2, 3, 4, 5], &[0]), // over 1175 bytes
    ];
    for (f, t) in cases {
        assert_eq!(
            write(&mut c, f, t),
            Err(WriteError::InvalidPlan),
            "{f:?} {t:?}"
        );
    }
    let mut plan = PacketPlan::new();
    plan.push_fragment(0).unwrap();
    let mut small = [0xAAu8; 10];
    assert_eq!(
        c.write_packet(&plan, &mut small),
        Err(WriteError::BufferTooSmall)
    );
    assert_eq!(small, [0xAA; 10], "nothing written");
    assert_eq!(c.stats(), before);
    assert_eq!(c.sent(), 0);
    assert!(write(&mut c, &[1023], &[]).is_ok());
    assert!(write(&mut c, &[], &[0]).is_ok());
}

#[test]
fn the_window_follows_the_lowest_unreleased_id() {
    let mut c = sender();
    for _ in 0..2000 {
        c.send_reliable(b"x").unwrap();
    }
    write(&mut c, &[1], &[]).unwrap(); // seq 1
    write(&mut c, &[0], &[]).unwrap(); // seq 2
    assert_eq!(write(&mut c, &[1024], &[]), Err(WriteError::InvalidPlan));
    // Releasing 1 alone leaves the base at 0.
    rx(&mut c, &pkt(1, 1, 0, &[]));
    assert_eq!(c.lowest_unreleased(), 0);
    rx(&mut c, &pkt(2, 2, 0, &[]));
    assert_eq!(c.lowest_unreleased(), 2);
    assert!(write(&mut c, &[1025], &[]).is_ok());
}

#[test]
fn drop_unreliable_through_counts_unsent_only() {
    let mut c = sender();
    for _ in 0..4 {
        c.send_unreliable(b"m").unwrap();
    }
    write(&mut c, &[], &[1]).unwrap();
    assert_eq!(c.drop_unreliable_through(UnreliableTicket::new(2)), Ok(2));
    assert_eq!(c.stats().unreliable_dropped, 2);
    assert_eq!(
        c.unreliable_queued()
            .map(|q| q.unwrap().0.get())
            .collect::<Vec<_>>(),
        vec![3]
    );
    // Tickets are never reused.
    assert_eq!(c.send_unreliable(b"n"), Ok(UnreliableTicket::new(4)));
}

#[test]
fn a_fragment_rides_until_one_carrying_packet_is_acknowledged() {
    let mut c = sender();
    c.send_reliable(b"a").unwrap();
    write(&mut c, &[0], &[]).unwrap(); // seq 1, lost
    write(&mut c, &[0], &[]).unwrap(); // seq 2
    assert_eq!(rx(&mut c, &pkt(1, 2, 0, &[])).acknowledged, vec![2]);
    assert!(!c.has_reliable_pending());
}

// ---- end to end through two cores -----------------------------------------------------------

#[test]
fn a_large_message_crosses_between_two_cores() {
    let mut a = sender();
    let mut b = sender();
    let msg: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    a.send_reliable(&msg).unwrap();
    let mut got = Vec::new();
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut id = 0u32;
    while a.has_reliable_pending() {
        let mut plan = PacketPlan::new();
        if a.fragment(id).is_some() {
            plan.push_fragment(id).unwrap();
            id += 1;
        }
        let (_, len) = a.write_packet(&plan, &mut out).unwrap();
        assert_eq!(b.receive(&out[..len]).unwrap().disposition(), ACCEPT);
        while let Some(d) = b.poll_delivery() {
            got.push(d.bytes().to_vec());
        }
        let (_, len) = b.write_packet(&PacketPlan::new(), &mut out).unwrap();
        assert_eq!(a.receive(&out[..len]).unwrap().disposition(), ACCEPT);
    }
    assert_eq!(got, vec![msg]);
}

// ---- scheduler contract ---------------------------------------------------------------------

fn endpoint(interval_ms: u64) -> Endpoint {
    Endpoint::new(
        config(1 << 20),
        NonZeroU64::new(interval_ms * 1000).unwrap(),
        Time::ZERO,
    )
    .unwrap()
}

fn poll(e: &mut Endpoint, now_ms: u64) -> Vec<Vec<u8>> {
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut sent = Vec::new();
    while let Some(len) = e
        .poll_packet(
            Time::from_micros(now_ms * 1000),
            &mut { SendBudget::UNLIMITED },
            &mut out,
        )
        .unwrap()
    {
        sent.push(out[..len].to_vec());
    }
    sent
}

#[test]
fn flush_rule_offers_each_unreliable_message_to_one_whole_flush() {
    let mut e = endpoint(10);
    // The first flush (t = 0) sends the keepalive; nothing is queued, nothing marked.
    assert_eq!(poll(&mut e, 0).len(), 1);
    e.send_unreliable(b"m0").unwrap();
    // Before the next flush nothing is due.
    assert!(poll(&mut e, 5).is_empty());
    // The flush at 10 ms marks m0 and sends it.
    let sent = poll(&mut e, 10);
    assert_eq!(sent, vec![pkt(2, 0, 0, &[M::U(b"m0")])]);
    // A message queued after a flush that stopped early (a binding budget) is marked by the
    // flush that starts while it waits, and dropped at the next.
    e.send_unreliable(b"m1").unwrap();
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut tight = SendBudget::bytes(10);
    assert_eq!(
        e.poll_packet(Time::from_micros(20_000), &mut tight, &mut out),
        Ok(None)
    );
    assert_eq!(tight.remaining(), Some(10));
    let mut tight = SendBudget::bytes(10);
    assert_eq!(
        e.poll_packet(Time::from_micros(30_000), &mut tight, &mut out),
        Ok(None)
    );
    assert_eq!(e.stats().core.unreliable_dropped, 1);
}

#[test]
fn backward_now_is_an_error_and_changes_nothing() {
    let mut e = endpoint(10);
    poll(&mut e, 50);
    let deadline = e.next_deadline();
    let stats = e.stats();
    let mut out = [0u8; MAX_PLAINTEXT];
    assert_eq!(
        e.poll_packet(
            Time::from_micros(49_999),
            &mut { SendBudget::UNLIMITED },
            &mut out
        ),
        Err(PollError::Backward)
    );
    assert_eq!(e.next_deadline(), deadline);
    assert_eq!(e.stats(), stats);
}

#[test]
fn buffer_too_small_changes_nothing() {
    let mut e = endpoint(10);
    e.send_reliable(&[5u8; 3000]).unwrap();
    let mut small = [0u8; 100];
    assert_eq!(
        e.poll_packet(Time::ZERO, &mut { SendBudget::UNLIMITED }, &mut small),
        Err(PollError::BufferTooSmall)
    );
    assert_eq!(e.stats().core.packets_sent, 0);
    assert_eq!(e.next_deadline(), Some(Time::ZERO));
    let sent = poll(&mut e, 0);
    assert_eq!(sent.len(), 3);
}

#[test]
fn keepalives_every_100ms_and_initial_rto_is_one_second() {
    let mut e = endpoint(33);
    assert_eq!(e.stats().scheduler.rto_us, Some(1_000_000));
    assert_eq!(poll(&mut e, 0).len(), 1);
    assert_eq!(e.next_deadline(), Some(Time::from_micros(100_000)));
    assert!(poll(&mut e, 99).is_empty());
    assert_eq!(poll(&mut e, 100).len(), 1);
}

#[test]
fn sixteen_received_packets_force_a_send() {
    let mut e = endpoint(100);
    poll(&mut e, 0);
    for i in 1..=16u16 {
        e.receive(&pkt(i, 0, 0, &[])).unwrap();
        let sent = poll(&mut e, 1);
        assert_eq!(sent.len(), usize::from(i == 16), "after {i}");
    }
}

#[test]
fn null_scheduler_never_writes() {
    let mut e = Endpoint::with_scheduler(Core::new(config(1 << 20)).unwrap(), NullScheduler);
    e.send_reliable(b"x").unwrap();
    let mut out = [0u8; MAX_PLAINTEXT];
    assert_eq!(
        e.poll_packet(Time::ZERO, &mut { SendBudget::UNLIMITED }, &mut out),
        Ok(None)
    );
    assert_eq!(e.next_deadline(), None);
    assert_eq!(e.core().sent(), 0);
    // An ack of 1 at n = 0 names a packet never sent (hs-(g)).
    assert_eq!(e.receive(&pkt(1, 1, 0, &[])).unwrap().disposition(), FATAL);
    assert_eq!(e.receive(&pkt(1, 0, 0, &[])).unwrap().disposition(), ACCEPT);
}

// ---- C-E8 scheduler regression tests, each with a mutated scheduler as its control --------

use super::scheduler::Mutation;

fn mutated(interval_ms: u64, mutation: Mutation) -> Endpoint {
    let core = Core::new(config(1 << 20)).unwrap();
    let interval = NonZeroU64::new(interval_ms * 1000).unwrap();
    let mut s = FlushScheduler::new(FlushConfig::new(interval), &core, Time::ZERO).unwrap();
    s.mutation = mutation;
    Endpoint::with_scheduler(core, s)
}

/// A packet's seq and fragment ids.
fn fragments_of(p: &[u8]) -> (u16, Vec<u32>) {
    let (h, msgs) = parse_packet(p).unwrap();
    let ids = msgs
        .filter_map(|m| match m.unwrap() {
            Message::Fragment { id, .. } => Some(id),
            Message::Unreliable(_) => None,
        })
        .collect();
    (h.seq, ids)
}

type Probe = (u64, u16, Vec<u32>);

/// Polls every 10 ms over `[from, to]` ms, collecting fragment-carrying packets and the seq
/// of the newest ack-only one.
fn watch(e: &mut Endpoint, from: u64, to: u64, probes: &mut Vec<Probe>, empty: &mut Option<u16>) {
    for t in (from..=to).step_by(10) {
        for p in poll(e, t) {
            let (seq, ids) = fragments_of(&p);
            if ids.is_empty() {
                *empty = Some(seq);
            } else {
                probes.push((t, seq, ids));
            }
        }
    }
}

/// One probe at a time, each the oldest due id alone.
fn one_probe_at_a_time(probes: &[Probe]) -> Result<(), String> {
    let summary: Vec<_> = probes.iter().map(|p| (p.0, p.2.clone())).collect();
    if probes.is_empty() {
        return Err("no probe".into());
    }
    for (t, _, ids) in probes {
        if ids != &[0] {
            return Err(format!(
                "at {t} ms {ids:?}, not the oldest due id alone: {summary:?}"
            ));
        }
    }
    for w in probes.windows(2) {
        if w[1].0 < w[0].0 + MIN_RTO_US / 1000 {
            return Err(format!(
                "a second probe while one was in flight: {summary:?}"
            ));
        }
    }
    Ok(())
}

/// C-E8 test 1: a window in flight, the RTO passes with no acknowledgement: exactly one
/// fragment-carrying packet, carrying the oldest due id, until it is acknowledged; an
/// acknowledgement of an ack-only packet does not end the collapse.
fn collapse(mutation: Mutation) -> Result<(), String> {
    let mut e = mutated(10, mutation);
    e.send_reliable(&[7u8; 20_000]).unwrap();
    let window = poll(&mut e, 0)
        .iter()
        .filter(|p| !fragments_of(p).1.is_empty())
        .count();
    if window < 10 {
        return Err(format!("only {window} packets in the first window"));
    }
    let mut probes = Vec::new();
    let mut empty = None;
    watch(&mut e, 10, 8000, &mut probes, &mut empty);
    one_probe_at_a_time(&probes)?;
    let timeouts = e.stats().scheduler.timeouts;
    if timeouts != probes.len() as u64 {
        return Err(format!("{timeouts} timeouts, {} probes", probes.len()));
    }
    // The peer acknowledges an ack-only packet: RTO may fall, the collapse stays.
    let empty_seq = empty.ok_or("no keepalive")?;
    e.receive(&pkt(1, empty_seq, 0, &[])).unwrap();
    let before = probes.len();
    watch(&mut e, 8010, 12_000, &mut probes, &mut empty);
    one_probe_at_a_time(&probes[before.saturating_sub(1)..])?;
    // The probe's acknowledgement ends it.
    let (t, seq, _) = probes.last().cloned().ok_or("no probe")?;
    e.receive(&pkt(2, seq, 0, &[])).unwrap();
    let after = poll(&mut e, t.max(12_000) + 10)
        .iter()
        .filter(|p| !fragments_of(p).1.is_empty())
        .count();
    if after < 2 {
        return Err(format!(
            "the collapse did not end on the probe's acknowledgement: {after}"
        ));
    }
    Ok(())
}

#[test]
fn c_e8_timeout_collapse() {
    assert_eq!(collapse(Mutation::None), Ok(()));
}

#[test]
fn c_e8_timeout_collapse_control() {
    assert!(collapse(Mutation::NoCollapse).is_err());
    assert!(collapse(Mutation::AnyAcknowledgement).is_err());
}

/// C-E8 test 2: retransmissions kept due while a new message is submitted: its first
/// transmissions still go out, alternating with the retransmissions.
fn no_starvation(mutation: Mutation) -> Result<(), String> {
    let mut e = mutated(10, mutation);
    e.send_reliable(&[1u8; 11_000]).unwrap();
    let sent: Vec<_> = poll(&mut e, 0).iter().map(|p| fragments_of(p)).collect();
    let (last_seq, last_ids) = sent
        .iter()
        .rev()
        .find(|s| !s.1.is_empty())
        .cloned()
        .ok_or("nothing sent")?;
    let first_new = last_ids.iter().max().ok_or("no id")? + 1;
    // Only the newest packet is acknowledged: the path is alive, and the rest fall due at
    // the RTO as isolated losses.
    e.receive(&pkt(1, last_seq, 0, &[])).unwrap();
    poll(&mut e, 100);
    let due_at = (e.stats().scheduler.rto_us.ok_or("no rto")? / 1000).div_ceil(10) * 10;
    e.send_reliable(&[2u8; 11_000]).unwrap();
    let kinds: Vec<bool> = poll(&mut e, due_at)
        .iter()
        .map(|p| fragments_of(p).1)
        .filter(|ids| !ids.is_empty())
        .map(|ids| ids.iter().all(|&id| id < first_new))
        .collect();
    if !(kinds.iter().any(|&r| r) && kinds.iter().any(|&r| !r)) {
        return Err(format!("not both kinds: {kinds:?}"));
    }
    // While first transmissions are still waiting, never two retransmissions in a row.
    let new_total = kinds.iter().filter(|&&r| !r).count();
    let mut new_seen = 0;
    for w in kinds.windows(2) {
        if !w[0] {
            new_seen += 1;
        }
        if new_seen < new_total && w[0] && w[1] {
            return Err(format!("first transmissions waited: {kinds:?}"));
        }
    }
    Ok(())
}

#[test]
fn c_e8_no_starvation() {
    assert_eq!(no_starvation(Mutation::None), Ok(()));
}

#[test]
fn c_e8_no_starvation_control() {
    assert!(no_starvation(Mutation::RetransmissionsFirst).is_err());
}

/// One sender's fragment-carrying sends over a black-hole run.
#[derive(Debug, Default)]
struct BlackHole {
    /// (time, fragments carried, timeouts after the call).
    sends: Vec<(u64, usize, u64)>,
    bytes: u64,
    peer_bytes: u64,
}

impl BlackHole {
    /// After the first timeout, at most one fragment-carrying packet in flight: each one
    /// carries a single fragment and follows the previous by at least the RTO floor (none
    /// is ever acknowledged, so none leaves flight sooner).
    fn check(&self) -> Result<(), String> {
        // Independently of the timeout count: one window, then at most one packet per RTO
        // floor over the 120 s run.
        let limit = MAX_IN_FLIGHT as u64 + 120 * 1_000_000 / MIN_RTO_US;
        if self.sends.len() as u64 > limit {
            return Err(format!(
                "{} fragment-carrying packets, over {limit}",
                self.sends.len()
            ));
        }
        let first = self
            .sends
            .iter()
            .position(|s| s.2 > 0)
            .ok_or("no timeout")?;
        let after = &self.sends[first..];
        if after.len() < 20 {
            return Err(format!("only {} probes", after.len()));
        }
        for (i, w) in after.windows(2).enumerate() {
            if w[1].1 != 1 || w[1].0 < w[0].0 + MIN_RTO_US {
                return Err(format!("probe {i}: {:?} after {:?}", w[1], w[0]));
            }
        }
        Ok(())
    }
}

/// What the far end of a black-hole run does: take one of a's plaintexts, or (with
/// `None`) offer its next packet for a.
type Peer<'a> = dyn FnMut(Time, Option<&[u8]>) -> Option<Vec<u8>> + 'a;

/// Drives `a` against `peer` for `secs` virtual seconds over a zero-delay link: `pass`
/// decides which of a's plaintexts reach the peer, and every peer packet reaches a.
fn black_hole_run(
    a: &mut Endpoint,
    peer: &mut Peer<'_>,
    pass: &dyn Fn(&[u8]) -> bool,
    secs: u64,
) -> BlackHole {
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut b = BlackHole::default();
    let mut now = 0u64;
    while now < secs * 1_000_000 {
        let t = Time::from_micros(now);
        while let Some(len) = a
            .poll_packet(t, &mut { SendBudget::UNLIMITED }, &mut out)
            .unwrap()
        {
            b.bytes += len as u64 + SEALED_OVERHEAD;
            let carried = fragments_of(&out[..len]).1.len();
            if carried > 0 {
                b.sends.push((now, carried, a.stats().scheduler.timeouts));
            }
            if pass(&out[..len]) {
                peer(t, Some(&out[..len]));
            }
        }
        while let Some(reply) = peer(t, None) {
            b.peer_bytes += reply.len() as u64 + SEALED_OVERHEAD;
            a.receive(&reply).unwrap();
        }
        // Step to a's next deadline, and at least every 10 ms so the peer runs too.
        let next = a
            .next_deadline()
            .unwrap()
            .as_micros()
            .min((now / 10_000 + 1) * 10_000);
        now = next.max(now + 1);
    }
    b
}

/// C-E8 test 3: a size-selective black hole between honest endpoints. Every
/// fragment-carrying packet from a is dropped, ack-only ones pass, and b → a is clean.
fn size_selective_black_hole(mutation: Mutation) -> BlackHole {
    let mut a = mutated(33, mutation);
    a.send_reliable(&[1u8; 200_000]).unwrap();
    let mut b = endpoint(33);
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut peer = |t: Time, input: Option<&[u8]>| -> Option<Vec<u8>> {
        if let Some(p) = input {
            assert_eq!(b.receive(p).unwrap().disposition(), ACCEPT);
            return None;
        }
        b.poll_packet(t, &mut { SendBudget::UNLIMITED }, &mut out)
            .unwrap()
            .map(|len| out[..len].to_vec())
    };
    black_hole_run(&mut a, &mut peer, &|p| p.len() <= 200, 120)
}

#[test]
fn c_e8_size_selective_black_hole() {
    let run = size_selective_black_hole(Mutation::None);
    assert_eq!(run.check(), Ok(()));
    // At most one 1,200-byte probe per RTO floor, plus 100 ms keepalives.
    assert!(run.bytes < 800_000, "{} bytes", run.bytes);
}

#[test]
fn c_e8_size_selective_black_hole_control() {
    assert!(
        size_selective_black_hole(Mutation::NoCollapse)
            .check()
            .is_err()
    );
    assert!(
        size_selective_black_hole(Mutation::AnyAcknowledgement)
            .check()
            .is_err()
    );
}

/// S1's hostile peer: it acknowledges only a's newest ack-only packet, one tiny packet per
/// 100 ms, and never a fragment-carrying one.
fn hostile_ack_only_peer(mutation: Mutation) -> BlackHole {
    let mut a = mutated(33, mutation);
    a.send_reliable(&[1u8; 200_000]).unwrap();
    let mut newest_empty: Option<u16> = None;
    let mut seq: u16 = 0;
    let mut next_at = 0u64;
    let mut peer = |t: Time, input: Option<&[u8]>| -> Option<Vec<u8>> {
        if let Some(p) = input {
            if p.len() == HEADER_LEN {
                newest_empty = Some(parse_packet(p).unwrap().0.seq);
            }
            return None;
        }
        if t.as_micros() < next_at {
            return None;
        }
        next_at = t.as_micros() + 100_000;
        seq = seq.wrapping_add(1);
        Some(pkt(seq, newest_empty.unwrap_or(0), 0, &[]))
    };
    black_hole_run(&mut a, &mut peer, &|_| true, 120)
}

#[test]
fn s1_hostile_peer_acking_only_empty_packets() {
    let run = hostile_ack_only_peer(Mutation::None);
    assert_eq!(run.check(), Ok(()));
    assert!(run.bytes < 800_000, "{} bytes", run.bytes);
}

#[test]
fn s1_hostile_peer_control() {
    assert!(
        hostile_ack_only_peer(Mutation::AnyAcknowledgement)
            .check()
            .is_err()
    );
}

/// The interop wedge (C10 impaired, seeds 1 and 2): a timeout's probe is lost, and a late
/// acknowledgement of the fragment's ORIGINAL carrier then releases it. Nothing is due any
/// more, so no probe can end the collapse; new data must still go out, one fragment-carrying
/// packet at a time, and its acknowledgement must end the collapse.
fn released_under_collapse(mutation: Mutation) -> Result<(), String> {
    let mut e = mutated(10, mutation);
    e.send_reliable(&[3u8; 100]).unwrap();
    let (s0, ids) = poll(&mut e, 0)
        .iter()
        .map(|p| fragments_of(p))
        .find(|f| !f.1.is_empty())
        .ok_or("no first send")?;
    if ids != [0] {
        return Err(format!("first send {ids:?}"));
    }
    let mut probes = Vec::new();
    let mut empty = None;
    watch(&mut e, 10, 1500, &mut probes, &mut empty);
    if probes.len() != 1 || probes[0].2 != [0] || e.stats().scheduler.timeouts != 1 {
        return Err(format!("expected one timeout probe of [0]: {probes:?}"));
    }
    // The probe is lost; the original carrier's acknowledgement arrives late.
    let r = e.receive(&pkt(1, s0, 0, &[])).unwrap();
    if r.disposition() != ACCEPT || e.core().lowest_unreleased() != 1 {
        return Err("fragment 0 not released".into());
    }
    e.send_reliable(&[4u8; 5000]).unwrap();
    probes.clear();
    // RTO is 2 s after the backoff: the lost probe, sent at 1.1 s, leaves flight at about
    // 3.2 s (RTO plus the 100 ms grace).
    watch(&mut e, 1510, 4000, &mut probes, &mut empty);
    let Some((t, seq, ids)) = probes.first().cloned() else {
        return Err(format!(
            "wedged: no fragment-carrying packet by 4 s, {} sent",
            e.core().sent()
        ));
    };
    if probes.len() != 1 || ids.iter().any(|&id| id < 1) {
        return Err(format!(
            "not one new-data probe while collapsed: {probes:?}"
        ));
    }
    // A first transmission is not a retransmission: the send backs nothing off.
    let st = e.stats().scheduler;
    if st.timeouts != 1 || st.rto_us != Some(2_000_000) {
        return Err(format!(
            "the new-data send counted as a timeout: {} timeouts, RTO {:?}",
            st.timeouts, st.rto_us
        ));
    }
    // Its acknowledgement ends the collapse: the rest of the message goes out at once.
    e.receive(&pkt(2, seq, 0, &[])).unwrap();
    let after = poll(&mut e, 4010)
        .iter()
        .filter(|p| !fragments_of(p).1.is_empty())
        .count();
    if after < 2 {
        return Err(format!("collapse did not end at {t} ms: {after} packets"));
    }
    Ok(())
}

#[test]
fn collapse_survives_release_by_late_ack() {
    assert_eq!(released_under_collapse(Mutation::None), Ok(()));
}

#[test]
fn collapse_survives_release_by_late_ack_control() {
    let r = released_under_collapse(Mutation::HoldWhenNothingDue);
    assert!(
        r.as_ref().is_err_and(|e| e.starts_with("wedged")),
        "control: {r:?}"
    );
}

#[test]
#[ignore = "measurement: prints the black-hole numbers"]
fn black_hole_numbers() {
    for (name, run) in [
        ("size-selective", size_selective_black_hole(Mutation::None)),
        (
            "size-selective, pre-C-E8",
            size_selective_black_hole(Mutation::AnyAcknowledgement),
        ),
        ("hostile", hostile_ack_only_peer(Mutation::None)),
        (
            "hostile, pre-C-E8",
            hostile_ack_only_peer(Mutation::AnyAcknowledgement),
        ),
    ] {
        std::eprintln!(
            "{name}: sender {} B, {} fragment-carrying packets, peer {} B over 120 s",
            run.bytes,
            run.sends.len(),
            run.peer_bytes
        );
    }
}

/// Review finding S2 asked that a window of one-byte fragments not pin 1024 × 1163 bytes
/// grown on demand. Since the C12 fix the window is reserved at construction instead, so
/// no peer makes it grow at all: filling it with out-of-order fragments changes no
/// reservation, and the gap's fill delivers all of them in order.
#[test]
fn s2_a_full_window_changes_no_reservation() {
    const BYTE_VALUES: [u8; 256] = {
        let mut t = [0u8; 256];
        let mut i = 0;
        while i < 256 {
            t[i] = i as u8;
            i += 1;
        }
        t
    };
    let mut c = Core::new(config(16)).unwrap();
    let reserved = c.reservations();
    let mut seq = 1u16;
    let mut id = 1u32;
    while id < 1024 {
        let mut msgs = Vec::new();
        let mut size = HEADER_LEN;
        while id < 1024 && size + 5 <= MAX_PLAINTEXT {
            msgs.push(id);
            size += 5;
            id += 1;
        }
        let body: Vec<M<'_>> = msgs
            .iter()
            .map(|&i| M::L(i, &BYTE_VALUES[(i % 256) as usize..][..1]))
            .collect();
        assert_eq!(rx(&mut c, &pkt(seq, 0, 0, &body)).d, ACCEPT);
        seq += 1;
    }
    assert_eq!(c.reservations(), reserved);
    let r = rx(&mut c, &pkt(seq, 0, 0, &[M::L(0, &[0])]));
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries.len(), 1024);
    for (i, (kind, bytes)) in r.deliveries.iter().enumerate() {
        assert_eq!((*kind, bytes.as_slice()), (REL, &[i as u8][..]));
    }
    assert_eq!(c.reservations(), reserved);
    assert!(!c.has_pending_delivery());
}

// ---- seeded property tests ------------------------------------------------------------------

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// A plausible-looking body: real messages, then a random mutation.
fn structured(r: &mut SplitMix, ne: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&(r.next() as u16).to_le_bytes());
    p.extend_from_slice(&(r.below(4) as u16).to_le_bytes());
    p.extend_from_slice(&(r.next() as u32).to_le_bytes());
    for _ in 0..r.below(6) {
        let len = r.below(40) as usize;
        let payload = r.bytes(len);
        match r.below(4) {
            0 => {
                p.push(0);
                var(len as u32, &mut p);
            }
            k => {
                p.push(if k == 3 { 1 } else { 2 });
                var(
                    ne.wrapping_add(r.below(1100) as u32).wrapping_sub(30),
                    &mut p,
                );
                var(len as u32, &mut p);
            }
        }
        p.extend_from_slice(&payload);
    }
    if r.below(3) == 0 && !p.is_empty() {
        let at = r.below(p.len() as u64) as usize;
        p[at] ^= 1 << r.below(8);
    }
    if r.below(5) == 0 {
        p.truncate(r.below(p.len() as u64 + 1) as usize);
    }
    p
}

#[test]
fn receive_returns_only_dispositions_for_arbitrary_bytes() {
    let mut r = SplitMix(0x5EED_0001);
    for round in 0..400 {
        let mut c = Core::new(config(4000)).unwrap();
        tx(&mut c, r.below(5) as u32).unwrap();
        for _ in 0..60 {
            let pt = if r.below(2) == 0 {
                let len = r.below(1300) as usize;
                r.bytes(len)
            } else {
                structured(&mut r, u32::try_from(c.next_expected()).unwrap_or(0))
            };
            let before = (c.ack_state(), c.acked(), c.next_expected());
            let got = c.receive(&pt).unwrap();
            if got.disposition() != ACCEPT {
                // Atomic: nothing but the counters changed.
                assert_eq!(
                    (c.ack_state(), c.acked(), c.next_expected()),
                    before,
                    "{round}"
                );
            }
            assert!(
                !matches!(got.outcome(), RxOutcome::Fatal(RxFatal::Internal)),
                "{round}"
            );
            while let Some(d) = c.poll_delivery() {
                assert!(d.bytes().len() <= 4000);
            }
            if got.disposition() == FATAL {
                break;
            }
        }
    }
}

/// The core's whole state as `Debug` shows it, less the stats and the scratch (which a
/// non-ACCEPT may change: local drop counters, and the decode buffers).
fn snapshot(c: &Core) -> String {
    let s = format!("{c:?}");
    let cut = s.find("scratch_fragments:").unwrap();
    s[..cut].into()
}

fn push_fragment(p: &mut Vec<u8>, id: u32, fin: bool, b: &[u8]) {
    p.push(if fin { 2 } else { 1 });
    var(id, p);
    var(b.len() as u32, p);
    p.extend_from_slice(b);
}

/// Review finding S4: any result other than ACCEPT leaves the whole state unchanged, under
/// a generator biased to in-window conflicting duplicates and over-maximum walks.
#[test]
fn s4_atomic_full_state_under_adversarial_fragments() {
    let mut r = SplitMix(0xADD5_0001);
    let mut accepts = 0u64;
    let mut accepts_changing = 0u64;
    let mut fatals = [0u64; 5];
    for round in 0..3000 {
        let max_receive = [8u32, 64, 3000, 1 << 20][r.below(4) as usize];
        // Small send queues: this test receives, and 3000 cores each reserve them.
        let p = config(max_receive).params();
        let mut c = Core::new(
            Config::new(ConfigParams {
                max_send: 1000,
                reliable_queue_bytes: 4096,
                unreliable_queue_bytes: 1024,
                ..p
            })
            .unwrap(),
        )
        .unwrap();
        tx(&mut c, r.below(4) as u32).unwrap();
        let mut seq: u16 = r.next() as u16;
        for _ in 0..80 {
            let ne = c.next_expected();
            let mut p = Vec::new();
            let s = if r.below(8) == 0 {
                seq.wrapping_sub(r.below(40) as u16)
            } else {
                seq
            };
            p.extend_from_slice(&s.to_le_bytes());
            let ack = if r.below(4) == 0 { r.next() as u16 } else { 0 };
            p.extend_from_slice(&ack.to_le_bytes());
            p.extend_from_slice(&(r.next() as u32).to_le_bytes());
            let mut last: Option<(u32, bool, Vec<u8>)> = None;
            for _ in 0..1 + r.below(12) {
                if r.below(6) == 0 {
                    p.push(0);
                    let l = r.below(5) as usize;
                    var(l as u32, &mut p);
                    let payload = r.bytes(l);
                    p.extend_from_slice(&payload);
                    continue;
                }
                // A repeat of the previous fragment, a third of the time conflicting.
                if r.below(4) == 0
                    && let Some((id, fin, b)) = last.clone()
                {
                    let (mut b, mut fin) = (b, fin);
                    if r.below(3) == 0 {
                        if r.below(2) == 0 && !b.is_empty() {
                            b[0] ^= 1;
                        } else {
                            fin = !fin;
                            if !fin && b.is_empty() {
                                b.push(1);
                            }
                        }
                    }
                    push_fragment(&mut p, id, fin, &b);
                    continue;
                }
                let near = |r: &mut SplitMix, lo: u64, span: u64| {
                    (lo + r.below(span)).min(u64::from(u32::MAX)) as u32
                };
                let id = match r.below(6) {
                    0 => ne.saturating_sub(r.below(4)) as u32,
                    1 => near(&mut r, ne + 1023, 3),
                    _ => near(&mut r, ne, 40),
                };
                let fin = r.below(3) == 0;
                let l = if fin { r.below(20) } else { 1 + r.below(20) } as usize;
                let b: Vec<u8> = (0..l).map(|i| (id as usize + i) as u8).collect();
                push_fragment(&mut p, id, fin, &b);
                last = Some((id, fin, b));
            }
            p.truncate(MAX_PLAINTEXT);
            if r.below(16) == 0 {
                // A body cut mid-message: a step-10 decode FATAL.
                let len = HEADER_LEN + r.below((p.len() - HEADER_LEN + 1) as u64) as usize;
                p.truncate(len);
            }
            while c.poll_delivery().is_some() {}
            let before = snapshot(&c);
            let got = c.receive(&p).unwrap();
            match got.outcome() {
                RxOutcome::Accepted => {
                    accepts += 1;
                    accepts_changing += u64::from(snapshot(&c) != before);
                    seq = seq.wrapping_add(1 + r.below(3) as u16);
                }
                o => {
                    assert_eq!(snapshot(&c), before, "round {round}: {o:?} changed state");
                    if let RxOutcome::Fatal(f) = o {
                        let i = match f {
                            RxFatal::Packet(_) => 0,
                            RxFatal::AckOfUnsent => 1,
                            RxFatal::IdBeyondWindow => 2,
                            RxFatal::ConflictingDuplicate => 3,
                            RxFatal::OverMaximum => 4,
                            RxFatal::Internal => {
                                unreachable!("round {round}: an internal failure")
                            }
                        };
                        fatals[i] += 1;
                        break;
                    }
                    seq = seq.wrapping_add(1);
                }
            }
        }
    }
    // The generator reached every FATAL class, and the snapshot sees what ACCEPT changes.
    assert!(accepts > 1000, "{accepts}");
    assert_eq!(
        accepts_changing, accepts,
        "an ACCEPT left the snapshot unchanged"
    );
    assert!(fatals.iter().all(|&n| n > 0), "{fatals:?}");
}

#[test]
fn parse_packet_yields_only_typed_errors() {
    let mut r = SplitMix(0x5EED_0002);
    for _ in 0..20_000 {
        let len = r.below(1200) as usize;
        let pt = if r.below(2) == 0 {
            r.bytes(len)
        } else {
            structured(&mut r, 0)
        };
        match parse_packet(&pt) {
            Err(e) => assert!(pt.len() < HEADER_LEN || pt.len() > MAX_PLAINTEXT, "{e:?}"),
            Ok((_, msgs)) => {
                let mut failed = false;
                for m in msgs {
                    assert!(!failed, "nothing after an error");
                    match m {
                        Err(_) => failed = true,
                        Ok(Message::Fragment {
                            chunk, is_final, ..
                        }) => {
                            assert!(is_final || !chunk.is_empty());
                        }
                        Ok(Message::Unreliable(_)) => {}
                    }
                }
            }
        }
    }
}

#[test]
fn write_then_parse_round_trips() {
    let mut r = SplitMix(0x5EED_0003);
    for _ in 0..200 {
        let mut c = sender();
        let mut msgs = Vec::new();
        for _ in 0..r.below(5) {
            let len = r.below(3000) as usize;
            let m = r.bytes(len);
            c.send_reliable(&m).unwrap();
            msgs.push(m);
        }
        let mut b = sender();
        let mut out = [0u8; MAX_PLAINTEXT];
        let mut id = 0u32;
        let mut got = Vec::new();
        while u64::from(id) < c.next_fragment_id() {
            let mut plan = PacketPlan::new();
            let mut size = HEADER_LEN;
            while let Some(f) = c.fragment(id) {
                if size + f.wire_len > MAX_PLAINTEXT {
                    break;
                }
                size += f.wire_len;
                plan.push_fragment(id).unwrap();
                id += 1;
            }
            let (_, len) = c.write_packet(&plan, &mut out).unwrap();
            assert_eq!(len, size);
            assert_eq!(b.receive(&out[..len]).unwrap().disposition(), ACCEPT);
            while let Some(d) = b.poll_delivery() {
                got.push(d.bytes().to_vec());
            }
        }
        assert_eq!(got, msgs);
    }
}

// ---- reserved send stores (C12 under variable sizes; WP13 defect) ---------------------------

/// The deterministic bytes of message `index` from `side`, `len` long.
fn content(side: u8, index: u64, len: usize) -> Vec<u8> {
    let mut r = SplitMix(index.wrapping_mul(0x100).wrapping_add(u64::from(side)));
    r.bytes(len)
}

/// The send rings wrap many times over, with every size from empty to many fragments, and
/// refuse exactly where the C6 charge (length + 1, held until a message's last fragment is
/// released) says, whatever the release order.
#[test]
fn send_rings_wrap_and_refuse_exactly_at_the_charge_bound() {
    let p = config(1 << 20).params();
    for (seed, bound) in [(1u64, 3000u32), (2, 7000), (3, 70_000)] {
        let mut a = Core::new(
            Config::new(ConfigParams {
                max_send: bound - 1,
                reliable_queue_bytes: bound,
                unreliable_queue_bytes: bound / 2,
                ..p
            })
            .unwrap(),
        )
        .unwrap();
        let mut b = Core::new(config(1 << 20)).unwrap();
        let reserved = a.reservations();
        let mut r = SplitMix(seed);
        // Reliable messages queued: (first id, fragment count, charge, index, len).
        let mut msgs: alloc::collections::VecDeque<(u64, u64, u64, u64, usize)> =
            alloc::collections::VecDeque::new();
        let mut index = 0u64;
        let mut delivered = 0u64;
        let mut out = [0u8; MAX_PLAINTEXT];
        let mut back = [0u8; MAX_PLAINTEXT];
        // Unreliable model: (ticket, len, gone).
        let mut uq: alloc::collections::VecDeque<(u64, usize, bool)> =
            alloc::collections::VecDeque::new();
        let mut next_ticket = 0u64;
        for _ in 0..3000 {
            // Submit.
            let len = match r.below(6) {
                0 => 0,
                1..=3 => r.below(200) as usize,
                _ => r.below(3 * u64::from(bound) / 2) as usize,
            };
            let low = a.lowest_unreleased();
            let occupied: u64 = msgs.iter().filter(|m| m.0 + m.1 > low).map(|m| m.2).sum();
            let msg = content(0, index, len);
            let res = a.send_reliable(&msg);
            if len as u64 >= u64::from(bound) {
                assert_eq!(res, Err(SendError::TooLarge), "seed {seed}");
            } else if occupied + len as u64 + 1 > u64::from(bound) {
                assert_eq!(res, Err(SendError::Backpressure), "seed {seed}");
            } else {
                let first = res.unwrap().get();
                let frags = a.next_fragment_id() - u64::from(first);
                msgs.push_back((u64::from(first), frags, len as u64 + 1, index, len));
                index += 1;
            }
            let ulen = 8 + r.below(1157) as usize;
            let uocc: u64 = uq.iter().map(|e| e.1 as u64 + 1).sum();
            let mut umsg = content(1, next_ticket, ulen);
            umsg[..8].copy_from_slice(&next_ticket.to_le_bytes());
            let ures = a.send_unreliable(&umsg);
            if uocc + ulen as u64 + 1 > u64::from(bound / 2) {
                assert_eq!(ures, Err(SendError::Backpressure), "seed {seed}");
            } else {
                assert_eq!(ures, Ok(UnreliableTicket::new(next_ticket)));
                uq.push_back((next_ticket, ulen, false));
                next_ticket += 1;
            }
            // Send a packet of random in-window fragments and queued tickets.
            let mut plan = PacketPlan::new();
            let mut size = HEADER_LEN;
            let low = a.lowest_unreleased();
            for id in low..a.next_fragment_id().min(low + 1024) {
                let id = id as u32;
                if r.below(3) != 0 {
                    continue;
                }
                if let Some(f) = a.fragment(id)
                    && size + f.wire_len <= MAX_PLAINTEXT
                {
                    size += f.wire_len;
                    plan.push_fragment(id).unwrap();
                }
            }
            for (t, len) in a
                .unreliable_queued()
                .map(Result::unwrap)
                .collect::<Vec<_>>()
            {
                if r.below(2) == 0 {
                    let w = 1 + if len < 128 { 1 } else { 2 } + len;
                    if size + w <= MAX_PLAINTEXT {
                        size += w;
                        plan.push_unreliable(t).unwrap();
                    }
                }
            }
            let (_, n) = a.write_packet(&plan, &mut out).unwrap();
            for t in plan.unreliable() {
                let e = uq.iter_mut().find(|e| e.0 == t.get()).unwrap();
                e.2 = true;
            }
            while uq.front().is_some_and(|e| e.2) {
                uq.pop_front();
            }
            if r.below(4) == 0 {
                let through = r.below(next_ticket + 1);
                if through > 0 {
                    a.drop_unreliable_through(UnreliableTicket::new(through - 1))
                        .unwrap();
                    while uq.front().is_some_and(|e| e.0 < through || e.2) {
                        uq.pop_front();
                    }
                }
            }
            // The peer receives it (or not) and acknowledges.
            if r.below(5) != 0 {
                assert_eq!(b.receive(&out[..n]).unwrap().disposition(), ACCEPT);
                while let Some(d) = b.poll_delivery() {
                    if d.kind() == DeliveryKind::Unreliable {
                        let b = d.bytes();
                        let t = u64::from_le_bytes(b[..8].try_into().unwrap());
                        let mut want = content(1, t, b.len());
                        want[..8].copy_from_slice(&t.to_le_bytes());
                        assert_eq!(b, want.as_slice(), "seed {seed}");
                        continue;
                    }
                    let m = *msgs.iter().find(|m| m.3 == delivered).unwrap();
                    assert_eq!(d.bytes(), content(0, m.3, m.4), "seed {seed}");
                    delivered += 1;
                }
                let (_, n) = b.write_packet(&PacketPlan::new(), &mut back).unwrap();
                if r.below(4) != 0 {
                    assert_eq!(a.receive(&back[..n]).unwrap().disposition(), ACCEPT);
                }
            }
            let low = a.lowest_unreleased();
            while msgs.front().is_some_and(|m| m.0 + m.1 <= low) {
                msgs.pop_front();
            }
            assert_eq!(a.reservations(), reserved, "seed {seed}");
        }
        assert!(
            index > 100 && delivered > 50,
            "seed {seed}: {index} {delivered}"
        );
    }
}

#[test]
fn queue_bounds_over_the_reservation_limit_are_refused() {
    let p = config(1 << 20).params();
    for (reliable, unreliable) in [(MAX_QUEUE_BYTES + 1, 0), (0, MAX_QUEUE_BYTES + 1)] {
        assert_eq!(
            Config::new(ConfigParams {
                reliable_queue_bytes: reliable,
                unreliable_queue_bytes: unreliable,
                ..p
            }),
            Err(ConfigError::QueueTooLarge)
        );
    }
    assert!(
        Config::new(ConfigParams {
            max_send: 0,
            reliable_queue_bytes: 1,
            unreliable_queue_bytes: 0,
            ..p
        })
        .is_ok()
    );
}

/// Review C5: a reliable queue bound under `max_send + 1` could never queue a message of
/// the send maximum, so `Config` refuses it; exactly `max_send + 1` is accepted and queues
/// it (the control). A small unreliable bound is not refused.
#[test]
fn c5_a_reliable_queue_below_the_largest_message_is_refused() {
    let p = config(1 << 20).params();
    for max_send in [0u32, 9, 1159, 1 << 20] {
        let with = |reliable_queue_bytes| {
            Config::new(ConfigParams {
                max_send,
                reliable_queue_bytes,
                unreliable_queue_bytes: 0,
                ..p
            })
        };
        if max_send > 0 {
            assert_eq!(with(max_send), Err(ConfigError::QueueBelowMaxMessage));
        }
        let cfg = with(max_send + 1).unwrap();
        let mut c = Core::new(cfg).unwrap();
        assert!(
            c.send_reliable(&vec![0u8; max_send as usize]).is_ok(),
            "{max_send}"
        );
    }
}

/// A fragment queued beyond S5's window is not yet visible to a scheduler; it becomes so
/// when the window reaches it.
#[test]
fn fragments_beyond_the_window_appear_as_it_advances() {
    let mut c = sender();
    for _ in 0..1100 {
        c.send_reliable(b"x").unwrap();
    }
    assert!(c.fragment(1023).is_some());
    assert_eq!(c.fragment(1024), None);
    write(&mut c, &[0, 1, 2], &[]).unwrap(); // seq 1
    rx(&mut c, &pkt(1, 1, 0, &[]));
    assert_eq!(c.lowest_unreleased(), 3);
    assert_eq!(c.fragment(1026).map(|f| f.len), Some(1));
    assert_eq!(c.fragment(1027), None);
}

// ---- reserved receive stores (C12 under loss; WP13 defect) ----------------------------------

fn lossy_config() -> Config {
    Config::new(ConfigParams {
        max_send: 40_000,
        max_receive: 40_000,
        send_history: 256,
        reliable_queue_bytes: 96 << 10,
        unreliable_queue_bytes: 6 << 10,
    })
    .unwrap()
}

/// One side of the lossy run: what it submitted and what it has received.
struct Side {
    ep: Endpoint,
    reserved: [(usize, usize); 10],
    /// Reliable messages submitted and not yet delivered to the peer: (index, len).
    expected: alloc::collections::VecDeque<(u64, usize)>,
    next_reliable: u64,
    next_unreliable: u64,
    delivered: u64,
}

/// A seeded run over a lossy, duplicating, reordering link with message sizes from empty to
/// many fragments, both ways: every reserved store keeps its address and capacity after
/// every call, reliable messages arrive once, in order and intact, and unreliable ones
/// intact.
fn lossy_run(seed: u64) -> [u64; 2] {
    let mut r = SplitMix(seed);
    let flush = NonZeroU64::new(10_000).unwrap();
    let mut sides: Vec<Side> = (0..2)
        .map(|_| {
            let ep = Endpoint::new(lossy_config(), flush, Time::ZERO).unwrap();
            Side {
                reserved: ep.core().reservations(),
                ep,
                expected: alloc::collections::VecDeque::new(),
                next_reliable: 0,
                next_unreliable: 0,
                delivered: 0,
            }
        })
        .collect();
    // In transit: (due ms, order, to, plaintext).
    let mut link: Vec<(u64, u64, usize, Vec<u8>)> = Vec::new();
    let mut order = 0u64;
    let mut out = [0u8; MAX_PLAINTEXT];
    let end_ms = 40_000u64;
    let quiet_after = 4_000u64;
    for now in 0..end_ms {
        let t = Time::from_micros(now * 1000);
        let lossy = now < quiet_after;
        for (s, side) in sides.iter_mut().enumerate() {
            let s8 = s as u8;
            if lossy && r.below(4) == 0 {
                let len = match r.below(10) {
                    0 => 0,
                    1..=6 => r.below(1200) as usize,
                    7 | 8 => r.below(5000) as usize,
                    _ => r.below(40_001) as usize,
                };
                let msg = content(s8, side.next_reliable, len);
                let res = side.ep.send_reliable(&msg);
                assert!(
                    matches!(res, Ok(_) | Err(SendError::Backpressure)),
                    "{res:?}"
                );
                if res.is_ok() {
                    side.expected.push_back((side.next_reliable, len));
                    side.next_reliable += 1;
                }
            }
            if lossy && r.below(3) == 0 {
                let len = 9 + r.below(1156) as usize;
                let mut msg = content(s8 | 0x80, side.next_unreliable, len);
                msg[..8].copy_from_slice(&side.next_unreliable.to_le_bytes());
                msg[8] = s8;
                let res = side.ep.send_unreliable(&msg);
                assert!(
                    matches!(res, Ok(_) | Err(SendError::Backpressure)),
                    "{res:?}"
                );
                if res.is_ok() {
                    side.next_unreliable += 1;
                }
            }
            assert_eq!(side.ep.core().reservations(), side.reserved, "seed {seed}");
            while let Some(len) = side
                .ep
                .poll_packet(t, &mut { SendBudget::UNLIMITED }, &mut out)
                .unwrap()
            {
                if lossy && r.below(100) < 5 {
                    continue;
                }
                let mut due = now + 5;
                if lossy && r.below(100) < 10 {
                    due += r.below(40);
                }
                link.push((due, order, 1 - s, out[..len].to_vec()));
                order += 1;
                if lossy && r.below(100) < 3 {
                    link.push((due + r.below(30), order, 1 - s, out[..len].to_vec()));
                    order += 1;
                }
            }
            assert_eq!(side.ep.core().reservations(), side.reserved, "seed {seed}");
        }
        // Deliver what is due, in (due, order) order.
        link.sort_by_key(|(due, o, _, _)| (*due, *o));
        let due_count = link.iter().take_while(|(due, ..)| *due <= now).count();
        for (_, _, to, bytes) in link.drain(..due_count) {
            let from = (1 - to) as u8;
            let (left, right) = sides.split_at_mut(1);
            let (receiver, sender) = if to == 0 {
                (&mut left[0], &mut right[0])
            } else {
                (&mut right[0], &mut left[0])
            };
            let d = receiver.ep.receive(&bytes).unwrap().disposition();
            assert_ne!(d, FATAL, "seed {seed}");
            while let Some(del) = receiver.ep.poll_delivery() {
                match del.kind() {
                    DeliveryKind::Reliable => {
                        let (index, len) = sender.expected.pop_front().unwrap();
                        assert_eq!(del.bytes(), content(from, index, len), "seed {seed}");
                        receiver.delivered += 1;
                    }
                    DeliveryKind::Unreliable => {
                        let b = del.bytes();
                        let index = u64::from_le_bytes(b[..8].try_into().unwrap());
                        assert_eq!(b[8], from);
                        let mut want = content(from | 0x80, index, b.len());
                        want[..8].copy_from_slice(&index.to_le_bytes());
                        want[8] = from;
                        assert_eq!(b, want.as_slice(), "seed {seed}");
                    }
                }
            }
            assert_eq!(receiver.ep.core().reservations(), receiver.reserved);
        }
    }
    for side in &sides {
        assert!(side.expected.is_empty(), "seed {seed}: everything arrives");
        assert_eq!(side.ep.core().reservations(), side.reserved);
    }
    [sides[0].delivered, sides[1].delivered]
}

#[test]
fn reserved_stores_never_reallocate_under_loss() {
    for seed in 1..=6 {
        let delivered = lossy_run(0xC12_0000 + seed);
        assert!(
            delivered.iter().all(|&d| d > 200),
            "seed {seed}: {delivered:?}"
        );
    }
}

/// Review S2: a receive while a delivery is pending is refused with `Undrained` and changes
/// nothing at all; once the caller drains, the same plaintext gives what a caller that
/// always drained got.
#[test]
fn s2_an_undrained_receive_is_refused_and_changes_nothing() {
    let big: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let (a, b) = big.split_at(1163);
    let (b, tail) = b.split_at(1163);
    let packets = [
        pkt(1, 0, 0, &[M::L(0, b"one"), M::U(b"u1"), M::U(b"u1b")]),
        pkt(2, 0, 0, &[M::F(1, a)]),
        pkt(3, 0, 0, &[M::L(3, tail), M::L(5, b"five")]),
        pkt(4, 0, 0, &[M::F(2, b)]),
        pkt(5, 0, 0, &[M::L(4, b"four"), M::U(b"u2")]),
        pkt(6, 0, 0, &[M::L(6, b"six")]),
    ];
    let mut full = Core::new(config(1 << 20)).unwrap();
    let mut want = Vec::new();
    let mut want_deliveries = Vec::new();
    for p in &packets {
        let r = rx(&mut full, p);
        want.push(r.d);
        want_deliveries.extend(r.deliveries);
    }
    let mut c = Core::new(config(1 << 20)).unwrap();
    let reserved = c.reservations();
    let mut got = Vec::new();
    let mut dispositions = Vec::new();
    let mut refused = 0;
    for p in &packets {
        // Leave the rest of the last receive's deliveries unpolled, then try the next one.
        if let Some(d) = c.poll_delivery() {
            got.push((d.kind(), d.bytes().to_vec()));
        }
        if c.has_pending_delivery() {
            let before = snapshot(&c);
            let stats = c.stats();
            assert_eq!(c.receive(p), Err(ReceiveError::Undrained));
            assert_eq!(snapshot(&c), before, "an Undrained refusal changes nothing");
            assert_eq!(c.stats(), stats);
            refused += 1;
        }
        while let Some(d) = c.poll_delivery() {
            got.push((d.kind(), d.bytes().to_vec()));
        }
        dispositions.push(c.receive(p).unwrap().disposition());
    }
    while let Some(d) = c.poll_delivery() {
        got.push((d.kind(), d.bytes().to_vec()));
    }
    assert_eq!(
        refused, 2,
        "the control: two receives met a pending delivery"
    );
    assert_eq!(dispositions, want);
    assert_eq!(got, want_deliveries);
    assert_eq!(
        got,
        vec![
            (REL, b"one".to_vec()),
            (UNR, b"u1".to_vec()),
            (UNR, b"u1b".to_vec()),
            (REL, big.clone()),
            (REL, b"four".to_vec()),
            (REL, b"five".to_vec()),
            (UNR, b"u2".to_vec()),
            (REL, b"six".to_vec()),
        ]
    );
    assert_eq!(c.reservations(), reserved);
}

/// Review S3 (the S lens's differential test, adapted to S2's refusal): two receivers take
/// the same stream of plausible packets, from empty to multi-fragment messages and
/// duplicates; one drains after every receive, the other polls a random number and, when a
/// receive is refused as `Undrained`, drains and resubmits the same bytes. Every refusal
/// changes nothing, every disposition matches, and both deliver the same messages, the
/// stream's own, in order.
#[test]
fn review_s_consistent_stream_partial_drain() {
    let mut total_rel = 0usize;
    let mut refusals = 0usize;
    for seed in 0..24u64 {
        let mut r = SplitMix(0xC0FFEE ^ seed.wrapping_mul(7919));
        let maxr = [1200u32, 4000, 40_000][(seed % 3) as usize];
        // The true stream: fragments (bytes, final), and its messages.
        let mut frags: Vec<(Vec<u8>, bool)> = Vec::new();
        let mut msgs: Vec<Vec<u8>> = Vec::new();
        while frags.len() < 6000 {
            let mlen = match r.below(5) {
                0 => 0,
                1 | 2 => r.below(30) as usize,
                3 => r.below(300) as usize,
                _ => r.below(u64::from(maxr) + 1) as usize,
            };
            let m = r.bytes(mlen);
            let mut rest = &m[..];
            loop {
                let cap = if r.below(8) == 0 { 1163 } else { 50 };
                let cl = (1 + r.below(cap) as usize).min(rest.len());
                let (c, t) = rest.split_at(cl);
                frags.push((c.to_vec(), t.is_empty()));
                rest = t;
                if t.is_empty() {
                    break;
                }
            }
            msgs.push(m);
        }
        let mut full = Core::new(config(maxr)).unwrap();
        let mut part = Core::new(config(maxr)).unwrap();
        let reserved = part.reservations();
        let mut got_full: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut got_part: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut seq: u16 = 1;
        for step in 0..1500 {
            let ne = full.next_expected();
            let mut p = Vec::new();
            p.extend_from_slice(&seq.to_le_bytes());
            seq = seq.wrapping_add(if r.below(10) == 0 {
                0u16.wrapping_sub(2)
            } else {
                1
            });
            p.extend_from_slice(&0u16.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes());
            let mut room = MAX_BODY;
            for _ in 0..r.below(40) {
                let id = if r.below(10) == 0 {
                    ne.saturating_sub(r.below(50))
                } else if r.below(2) == 0 {
                    ne + r.below(8)
                } else {
                    ne + r.below(1024)
                };
                let Some((c, fin)) = frags.get(id as usize) else {
                    continue;
                };
                let mut m = Vec::new();
                push_fragment(&mut m, id as u32, *fin, c);
                if m.len() > room {
                    continue;
                }
                room -= m.len();
                p.extend_from_slice(&m);
            }
            for _ in 0..r.below(4) {
                let ul = r.below(20) as usize;
                if ul + 2 > room {
                    break;
                }
                room -= ul + 2;
                p.push(0);
                var(ul as u32, &mut p);
                p.extend_from_slice(&r.bytes(ul));
            }
            let a = full.receive(&p).unwrap();
            assert!(
                a.disposition() != FATAL,
                "seed {seed} step {step} {:?}",
                a.outcome()
            );
            while let Some(d) = full.poll_delivery() {
                got_full.push((d.kind() == DeliveryKind::Reliable, d.bytes().to_vec()));
            }
            let b = loop {
                // The full state is compared on every 8th refusal (it is costly to print);
                // the counters and the receive state on every one.
                let full_check = refusals.is_multiple_of(8);
                let before = part.has_pending_delivery().then(|| {
                    (
                        full_check.then(|| snapshot(&part)),
                        part.stats(),
                        part.next_expected(),
                        part.ack_state(),
                    )
                });
                match part.receive(&p) {
                    Ok(b) => break b,
                    Err(ReceiveError::Undrained) => {
                        refusals += 1;
                        let after = (
                            full_check.then(|| snapshot(&part)),
                            part.stats(),
                            part.next_expected(),
                            part.ack_state(),
                        );
                        assert_eq!(Some(after), before, "seed {seed} step {step}");
                        while let Some(d) = part.poll_delivery() {
                            got_part.push((d.kind() == DeliveryKind::Reliable, d.bytes().to_vec()));
                        }
                    }
                }
            };
            assert_eq!(a.outcome(), b.outcome(), "seed {seed} step {step}");
            if r.below(3) != 0 {
                for _ in 0..r.below(6) {
                    match part.poll_delivery() {
                        Some(d) => {
                            got_part.push((d.kind() == DeliveryKind::Reliable, d.bytes().to_vec()))
                        }
                        None => break,
                    }
                }
            }
        }
        while let Some(d) = part.poll_delivery() {
            got_part.push((d.kind() == DeliveryKind::Reliable, d.bytes().to_vec()));
        }
        assert_eq!(got_full, got_part, "seed {seed}");
        assert_eq!(part.reservations(), reserved, "seed {seed}");
        let rel: Vec<&Vec<u8>> = got_full.iter().filter(|x| x.0).map(|x| &x.1).collect();
        assert!(rel.len() <= msgs.len());
        for (i, m) in rel.iter().enumerate() {
            assert_eq!(*m, &msgs[i], "seed {seed} msg {i}");
        }
        total_rel += rel.len();
    }
    assert!(total_rel > 4000 && refusals > 400, "{total_rel} {refusals}");
}

/// A message assembled across receives, with others completing in place around it, in
/// both arrival orders, and a message whose last fragment arrives first.
#[test]
fn messages_complete_across_receives_in_place_and_in_assembly() {
    let mut c = Core::new(config(1 << 20)).unwrap();
    let reserved = c.reservations();
    let m: Vec<u8> = (0..2500u32).map(|i| (i % 253) as u8).collect();
    let (f0, rest) = m.split_at(1163);
    let (f1, f2) = rest.split_at(1163);
    // 0..=2 is one message; 3 a single; 4..=5 a two-fragment message.
    let r = rx(&mut c, &pkt(1, 0, 0, &[M::F(0, f0)]));
    assert!(r.deliveries.is_empty());
    let r = rx(
        &mut c,
        &pkt(2, 0, 0, &[M::L(5, b"five"), M::L(3, b"three")]),
    );
    assert!(r.deliveries.is_empty());
    let r = rx(&mut c, &pkt(3, 0, 0, &[M::F(1, f1)]));
    assert!(r.deliveries.is_empty());
    let r = rx(&mut c, &pkt(4, 0, 0, &[M::F(4, b"four+"), M::L(2, f2)]));
    assert_eq!(
        r.deliveries,
        vec![
            (REL, m.clone()),
            (REL, b"three".to_vec()),
            (REL, b"four+five".to_vec())
        ]
    );
    assert_eq!(c.next_expected(), 6);
    // A message held across receives while nothing completes, then completed by a packet
    // that also carries the next message whole.
    assert!(
        rx(&mut c, &pkt(5, 0, 0, &[M::F(6, b"a")]))
            .deliveries
            .is_empty()
    );
    assert!(
        rx(&mut c, &pkt(6, 0, 0, &[M::F(7, b"b")]))
            .deliveries
            .is_empty()
    );
    let r = rx(&mut c, &pkt(7, 0, 0, &[M::L(8, b"c"), M::L(9, b"d")]));
    assert_eq!(
        r.deliveries,
        vec![(REL, b"abc".to_vec()), (REL, b"d".to_vec())]
    );
    assert_eq!(c.reservations(), reserved);
    assert!(!c.has_pending_delivery());
}

/// The over-maximum check still counts a message held in its slots between receives.
#[test]
fn a_held_message_counts_towards_the_maximum() {
    let mut c = Core::new(config(10)).unwrap();
    assert_eq!(rx(&mut c, &pkt(1, 0, 0, &[M::F(0, b"12345")])).d, ACCEPT);
    assert_eq!(rx(&mut c, &pkt(2, 0, 0, &[M::F(1, b"6789")])).d, ACCEPT);
    // 9 bytes held; one more is the maximum, two are over it.
    let before = c.next_expected();
    assert_eq!(rx(&mut c, &pkt(3, 0, 0, &[M::F(2, b"ab")])).d, FATAL);
    assert_eq!(c.next_expected(), before);
    let r = rx(&mut c, &pkt(4, 0, 0, &[M::L(2, b"a")]));
    assert_eq!(r.d, ACCEPT);
    assert_eq!(r.deliveries, vec![(REL, b"123456789a".to_vec())]);
}

/// The memory a connection reserves at the conn layer's default configuration (C7
/// defaults: 2 MiB reliable and 64 KiB unreliable queue bounds, a 256-packet send
/// history; a server receives 16 KiB and sends 1 MiB messages, a client the reverse).
#[test]
fn reserved_memory_at_the_default_config() {
    let mut totals = Vec::new();
    for (role, max_send, max_receive) in [
        ("server connection", MAX_MESSAGE, 16 * 1024),
        ("client", 16 * 1024, MAX_MESSAGE),
    ] {
        let c = Core::new(
            Config::new(ConfigParams {
                max_send,
                max_receive,
                send_history: MIN_SEND_HISTORY,
                reliable_queue_bytes: 2 << 20,
                unreliable_queue_bytes: 64 << 10,
            })
            .unwrap(),
        )
        .unwrap();
        let parts = c.reserved_bytes();
        let total: usize = parts.iter().map(|p| p.1).sum();
        std::eprintln!("{role}: {total} bytes reserved by the core");
        for (name, bytes) in parts {
            std::eprintln!("  {name:<36} {bytes:>9}");
        }
        totals.push(total);
        // The send rings are the bounds plus the 1/65 header surplus plus one record.
        assert_eq!(
            parts[0].1,
            (2 << 20) + (2usize << 20).div_ceil(65) + 1165 + 1024 * 16
        );
        assert_eq!(parts[1].1, (64 << 10) + (64usize << 10).div_ceil(65) + 1166);
        assert_eq!(parts[4].1, 1024 * MAX_CHUNK);
        assert_eq!(parts[5].1, max_receive as usize);
    }
    assert!(totals.iter().all(|t| *t < 5 << 20));
}

// ---- inconsistent unreliable queue (review P2) ------------------------------------------------

/// An unreliable queue whose state is inconsistent (no input reaches this) is reported as
/// `InvalidPlan` when a packet would carry from it, and the write changes nothing; before
/// the P2 fix `take` dropped the failure and the write succeeded.
#[test]
fn p2_an_inconsistent_take_is_invalid_plan_and_changes_nothing() {
    let mut c = sender();
    c.send_unreliable(b"m0").unwrap();
    c.send_unreliable(b"m1").unwrap();
    c.break_unreliable_for_test();
    let before = c.stats();
    assert_eq!(write(&mut c, &[], &[0]), Err(WriteError::InvalidPlan));
    assert_eq!(c.stats(), before);
    assert_eq!(c.sent(), 0);
    assert_eq!(
        c.unreliable_queued()
            .map(|q| q.unwrap().0.get())
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
}

/// The same for a drop: before the fix `pop_gone` and the drop loop stopped silently.
#[test]
fn p2_an_inconsistent_drop_is_invalid_plan() {
    let mut c = sender();
    c.send_unreliable(b"m0").unwrap();
    c.break_unreliable_for_test();
    assert_eq!(
        c.drop_unreliable_through(UnreliableTicket::new(0)),
        Err(WriteError::InvalidPlan)
    );
    assert_eq!(c.stats().unreliable_dropped, 0);
    // And through a scheduler, whose flush drops what the last one marked.
    let mut e = endpoint(10);
    assert_eq!(poll(&mut e, 0).len(), 1);
    e.send_unreliable(b"m").unwrap();
    let mut out = [0u8; MAX_PLAINTEXT];
    let mut budget = SendBudget::bytes(10);
    assert_eq!(
        e.poll_packet(Time::from_micros(10_000), &mut budget, &mut out),
        Ok(None)
    );
    e.core_mut_for_test().break_unreliable_for_test();
    let r = e.poll_packet(
        Time::from_micros(20_000),
        &mut { SendBudget::UNLIMITED },
        &mut out,
    );
    assert_eq!(r, Err(PollError::InvalidPlan));
}

// ---- refused reservations (review S1) ---------------------------------------------------------

/// A refused reservation is a typed error, never an abort: from the core, the endpoint and
/// the test-only initial-state constructor; and the control, the same calls succeed once
/// the allocator agrees.
#[test]
fn s1_a_refused_reservation_is_a_typed_error() {
    refuse_reservations(true);
    let core = Core::new(config(1 << 20)).map(|_| ());
    let ep = Endpoint::new(
        config(1 << 20),
        NonZeroU64::new(10_000).unwrap(),
        Time::ZERO,
    )
    .map(|_| ());
    let init = Core::with_initial_state(config(1 << 20), init(0, 0, None, 0)).map(|_| ());
    refuse_reservations(false);
    assert_eq!(core, Err(ReserveError::Refused));
    assert_eq!(ep, Err(NewEndpointError::Reserve(ReserveError::Refused)));
    assert_eq!(init, Err(InitStateError::Reserve(ReserveError::Refused)));
    assert!(Core::new(config(1 << 20)).is_ok());
    assert!(
        Endpoint::new(
            config(1 << 20),
            NonZeroU64::new(10_000).unwrap(),
            Time::ZERO
        )
        .is_ok()
    );
}

// ---- the test-hooks re-encoder (C9 0x0B, SPEC §4.10) ----------------------------------------

/// `encode_packet` re-encodes a parsed plaintext to itself, whatever its message order; a
/// written packet parses and re-encodes to the bytes `write_packet` produced (one encoder).
#[test]
fn encode_packet_round_trips_parsed_plaintexts() {
    let mut r = SplitMix(0x5EED_00E1);
    for _ in 0..500 {
        let mut w_buf = [0u8; MAX_PLAINTEXT];
        let mut w = netcore_base::codec::Writer::new(&mut w_buf);
        w.write_u16(r.below(1 << 16) as u16).unwrap();
        w.write_u16(r.below(1 << 16) as u16).unwrap();
        w.write_u32(r.below(1 << 32) as u32).unwrap();
        let mut room = MAX_BODY;
        for _ in 0..r.below(6) {
            let len = r.below(40) as usize;
            let bytes = r.bytes(len);
            let kind = r.below(3) as u8;
            let id = r.below(1 << 32) as u32;
            let need = 1 + 5 + 5 + len;
            if need > room {
                break;
            }
            room -= need;
            w.write_u8(kind).unwrap();
            if kind != 0 {
                w.write_var_u32(id).unwrap();
            }
            let body: &[u8] = if kind == 1 && bytes.is_empty() {
                &[7]
            } else {
                &bytes
            };
            w.write_var_bytes(body, u32::MAX).unwrap();
        }
        let input = w.written().unwrap().to_vec();
        let (header, messages) = parse_packet(&input).unwrap();
        let messages: Vec<Message<'_>> = messages.map(Result::unwrap).collect();
        let mut again = vec![0u8; input.len()];
        let n = encode_packet(&header, &messages, &mut again).unwrap();
        assert_eq!(&again[..n], &input[..]);
        if n > HEADER_LEN {
            assert_eq!(
                encode_packet(&header, &messages, &mut again[..n - 1]),
                Err(netcore_base::codec::CodecError::BufferTooSmall)
            );
        }
    }
    // A written packet: unreliable then fragments, as write_packet lays them out.
    let mut c = sender();
    c.send_reliable(&[1, 2, 3]).unwrap();
    let t = c.send_unreliable(&[9, 9]).unwrap();
    let mut plan = PacketPlan::new();
    plan.push_fragment(0).unwrap();
    plan.push_unreliable(t).unwrap();
    let mut out = [0u8; MAX_PLAINTEXT];
    let (_, len) = c.write_packet(&plan, &mut out).unwrap();
    let (header, messages) = parse_packet(&out[..len]).unwrap();
    let messages: Vec<Message<'_>> = messages.map(Result::unwrap).collect();
    let mut again = [0u8; MAX_PLAINTEXT];
    let n = encode_packet(&header, &messages, &mut again).unwrap();
    assert_eq!(&again[..n], &out[..len]);
}

/// Review ORD: a packet's plan is written unreliable messages first, in plan order, then
/// fragments, in plan order (the TS reference's layout, vector `rx-ts-sender` and C8's text).
/// The exact bytes of a mixed plan, against an independent expectation.
#[test]
fn write_packet_writes_unreliable_then_fragments_in_plan_order() {
    let mut c = sender();
    c.send_reliable(&[0xA1]).unwrap(); // fragment 0, final
    c.send_reliable(&[0xB1, 0xB2]).unwrap(); // fragment 1, final
    let t0 = c.send_unreliable(&[0xC1]).unwrap();
    let t1 = c.send_unreliable(&[0xD1, 0xD2, 0xD3]).unwrap();
    let mut plan = PacketPlan::new();
    plan.push_fragment(1).unwrap();
    plan.push_unreliable(t1).unwrap();
    plan.push_fragment(0).unwrap();
    plan.push_unreliable(t0).unwrap();
    let mut out = [0u8; MAX_PLAINTEXT];
    let (seq, len) = c.write_packet(&plan, &mut out).unwrap();
    assert_eq!(seq.wire(), 1);
    let expected: &[u8] = &[
        1, 0, 0, 0, 0, 0, 0, 0, // seq 1, ack 0, ack bits 0
        0, 3, 0xD1, 0xD2, 0xD3, // unreliable t1
        0, 1, 0xC1, // unreliable t0
        2, 1, 2, 0xB1, 0xB2, // final fragment 1
        2, 0, 1, 0xA1, // final fragment 0
    ];
    assert_eq!(&out[..len], expected);
}

// ---- write_packet against an independent encoder (review P1) -------------------------------

/// Seeded edge cases: write_packet's bytes equal an independent encoding of the plan (`pkt`,
/// unreliable messages first, then fragments, as review ORD fixed the layout), at fragment-id
/// bases near every varint boundary and the top of u32, with chunks at the 1159..1164 edges,
/// unreliable payloads at the varint and body edges, and plans grown until `plan_len` refuses;
/// nothing is written past `len`. Both a full 1175-byte plaintext and a header-only one occur.
#[test]
fn write_packet_matches_an_independent_encoder() {
    let mut r = SplitMix(0xA11C_E5ED);
    let bases: [u64; 7] = [
        0,
        100,
        16_000,
        (1 << 21) - 5,
        (1 << 28) - 3,
        (1u64 << 32) - 3000,
        (1u64 << 32) - 40,
    ];
    let mut hit_max = 0usize;
    let mut hit_header_only = 0usize;
    let mut total = 0usize;
    let mut refused_over = 0usize;
    for iter in 0..3000u64 {
        let n = r.below(1 << 40);
        let init = InitialState {
            n,
            acked: n,
            has_remote: true,
            remote_seq: r.below(1 << 16) as u16,
            bits: r.below(1 << 32) as u32,
            next_expected: 0,
        };
        let mut c = Core::with_initial_state(config(1 << 20), init).unwrap();
        let base = bases[(iter % 7) as usize];
        c.reliable.set_next_id_for_test(base);
        // reliable messages
        let lens = [0usize, 1, 1159, 1162, 1163, 1164, 2326, 2327];
        let mut frags: Vec<(u32, Vec<u8>, bool)> = Vec::new();
        for _ in 0..r.below(4) {
            let len = if r.below(2) == 0 {
                lens[r.below(8) as usize]
            } else {
                r.below(3000) as usize
            };
            let msg = r.bytes(len);
            let Ok(first) = c.send_reliable(&msg) else {
                continue;
            };
            let mut id = first.get();
            let mut off = 0usize;
            loop {
                let info = c.fragment(id).unwrap();
                frags.push((id, msg[off..off + info.len].to_vec(), info.is_final));
                off += info.len;
                if info.is_final {
                    break;
                }
                id += 1;
            }
            assert_eq!(off, msg.len());
        }
        let ulens = [0usize, 1, 127, 128, 1163, 1164];
        let mut tickets: Vec<(UnreliableTicket, Vec<u8>)> = Vec::new();
        for _ in 0..r.below(6) {
            let len = if r.below(2) == 0 {
                ulens[r.below(6) as usize]
            } else {
                r.below(300) as usize
            };
            let p = r.bytes(len);
            if let Ok(t) = c.send_unreliable(&p) {
                tickets.push((t, p));
            }
        }
        for _ in 0..3 {
            // candidate order
            let mut fi: Vec<usize> = (0..frags.len()).collect();
            let mut ti: Vec<usize> = (0..tickets.len()).collect();
            for i in (1..fi.len()).rev() {
                fi.swap(i, r.below(i as u64 + 1) as usize);
            }
            for i in (1..ti.len()).rev() {
                ti.swap(i, r.below(i as u64 + 1) as usize);
            }
            let mut chosen_f: Vec<usize> = Vec::new();
            let mut chosen_t: Vec<usize> = Vec::new();
            let build = |cf: &[usize], ct: &[usize]| {
                let mut p = PacketPlan::new();
                for &i in cf {
                    p.push_fragment(frags[i].0).ok()?;
                }
                for &i in ct {
                    p.push_unreliable(tickets[i].0).ok()?;
                }
                Some(p)
            };
            for &i in &fi {
                if r.below(4) == 0 {
                    continue;
                }
                chosen_f.push(i);
                let ok = build(&chosen_f, &chosen_t)
                    .map(|p| c.plan_len(&p).is_ok())
                    .unwrap_or(false);
                if !ok {
                    chosen_f.pop();
                    refused_over += 1;
                }
            }
            for &i in &ti {
                if r.below(4) == 0 {
                    continue;
                }
                chosen_t.push(i);
                let ok = build(&chosen_f, &chosen_t)
                    .map(|p| c.plan_len(&p).is_ok())
                    .unwrap_or(false);
                if !ok {
                    chosen_t.pop();
                    refused_over += 1;
                }
            }
            let plan = build(&chosen_f, &chosen_t).unwrap();
            let mut out = [0xEEu8; MAX_PLAINTEXT + 16];
            let (seq, len) = c.write_packet(&plan, &mut out).unwrap();
            let mut msgs: Vec<M<'_>> = Vec::new();
            for &i in &chosen_t {
                msgs.push(M::U(&tickets[i].1));
            }
            for &i in &chosen_f {
                let (id, ref b, fin) = frags[i];
                msgs.push(if fin { M::L(id, b) } else { M::F(id, b) });
            }
            let expected = pkt(seq.wire(), init.remote_seq, init.bits, &msgs);
            assert_eq!(&out[..len], &expected[..], "iter {iter}");
            assert!(out[len..].iter().all(|&b| b == 0xEE), "wrote past len");
            total += 1;
            if len == MAX_PLAINTEXT {
                hit_max += 1;
            }
            if len == HEADER_LEN {
                hit_header_only += 1;
            }
            // consumed tickets leave the pool
            let mut ct = chosen_t.clone();
            ct.sort_unstable();
            ct.reverse();
            for i in ct {
                tickets.remove(i);
            }
        }
    }
    assert!(
        total > 0 && refused_over > 0,
        "total {total}, refused {refused_over}"
    );
    assert!(
        hit_max > 0 && hit_header_only > 0,
        "max {hit_max}, header-only {hit_header_only}"
    );
}

// ---- error codes (C2: 0x1500..=0x15FF; WP0 retro review C1) --------------------------------

/// What a pinned row says of its variant's code.
#[derive(Clone, Copy, Debug)]
enum Pin {
    /// The variant's own code, frozen at this literal.
    Code(u16),
    /// The variant passes its payload's code up unchanged.
    Delegated,
}

/// One enum's pinned table, `Vec<(error, variant name, Pin)>`: a unit variant gives one row,
/// a tuple variant one row per payload its iterable yields. The same tokens also build a
/// `match` with no wildcard arm, so a variant added to the enum and not pinned here is a
/// build error (E0004), never a silently shorter table.
macro_rules! pinned {
    ($ty:ident { $($variant:ident $(($payloads:expr))? => $pin:tt),+ $(,)? }) => {{
        let mut rows: Vec<($ty, &'static str, Pin)> = Vec::new();
        $( pinned!(@push rows, $ty, $variant, pinned!(@pin $pin) $(, $payloads)?); )+
        for (e, _, _) in &rows {
            match e {
                $( $ty::$variant { .. } => {} )+
            }
        }
        rows
    }};
    (@pin delegated) => { Pin::Delegated };
    (@pin $code:literal) => { Pin::Code($code) };
    (@push $rows:ident, $ty:ident, $variant:ident, $pin:expr) => {
        $rows.push(($ty::$variant, stringify!($variant), $pin));
    };
    (@push $rows:ident, $ty:ident, $variant:ident, $pin:expr, $payloads:expr) => {
        for p in $payloads {
            $rows.push(($ty::$variant(p), stringify!($variant), $pin));
        }
    };
}

/// A checked row: the type and variant it pins, its `Debug`, the code `.code()` returned.
struct CodeRow {
    key: (&'static str, &'static str),
    name: String,
    code: u16,
    pin: Pin,
}

fn code_rows<E: netcore_base::ErrorCode + core::fmt::Debug>(
    ty: &'static str,
    rows: Vec<(E, &'static str, Pin)>,
) -> Vec<CodeRow> {
    rows.into_iter()
        .map(|(e, variant, pin)| CodeRow {
            key: (ty, variant),
            name: format!("{e:?}"),
            code: e.code(),
            pin,
        })
        .collect()
}

/// Asserts every row's code is inside `range` and, for a variant with its own code, equal to
/// its pinned literal; that those variants' codes are pairwise distinct; and returns how
/// many such variants there are.
fn check_code_rows(range: core::ops::RangeInclusive<u16>, rows: &[CodeRow]) -> usize {
    let mut own: Vec<((&'static str, &'static str), u16)> = Vec::new();
    for r in rows {
        assert!(
            range.contains(&r.code),
            "{} = {:#06x} out of range",
            r.name,
            r.code
        );
        if let Pin::Code(c) = r.pin {
            assert_eq!(r.code, c, "{} renumbered", r.name);
            if !own.iter().any(|(k, _)| *k == r.key) {
                own.push((r.key, c));
            }
        }
    }
    for (i, (ka, a)) in own.iter().enumerate() {
        for (kb, b) in &own[i + 1..] {
            assert_ne!(a, b, "{ka:?} and {kb:?} share {a:#06x}");
        }
    }
    own.len()
}

#[test]
fn error_codes_are_distinct_and_in_range() {
    use netcore_base::ErrorCode;
    use netcore_base::codec::CodecError as C;

    use crate::TimeError;

    let packet = pinned!(PacketError {
        ShortHeader => 0x1550,
        BodyTooLarge => 0x1551,
        UnknownKind([3, 0xFF]) => 0x1552,
        Codec([
            C::BufferTooSmall,
            C::Truncated,
            C::NonCanonicalVarint,
            C::OutOfRange,
            C::OverMaximum,
            C::TrailingBytes,
        ]) => 0x1553,
        EmptyNonFinal => 0x1554,
    });
    let rx_fatal = pinned!(RxFatal {
        Packet(packet.iter().map(|(e, _, _)| *e)) => delegated,
        AckOfUnsent => 0x1560,
        IdBeyondWindow => 0x1561,
        ConflictingDuplicate => 0x1562,
        OverMaximum => 0x1563,
        Internal => 0x1564,
    });
    let mut delegated = 0;
    for (e, _, _) in &rx_fatal {
        if let RxFatal::Packet(p) = e {
            assert_eq!(e.code(), p.code(), "{e:?} passes its payload's code up");
            delegated += 1;
        }
    }
    assert_eq!(
        delegated,
        packet.len(),
        "every PacketError row reaches RxFatal"
    );

    let mut rows = code_rows(
        "SendError",
        pinned!(SendError {
            TooLarge => 0x1500,
            Backpressure => 0x1501,
            IdsExhausted => 0x1502,
        }),
    );
    rows.extend(code_rows(
        "WriteError",
        pinned!(WriteError {
            SendLimit => 0x1510,
            InvalidPlan => 0x1511,
            BufferTooSmall => 0x1512,
        }),
    ));
    rows.extend(code_rows(
        "PollError",
        pinned!(PollError {
            Backward => 0x1520,
            TimeOverflow => 0x1521,
            SendLimit => 0x1522,
            InvalidPlan => 0x1523,
            BufferTooSmall => 0x1524,
        }),
    ));
    rows.extend(code_rows(
        "ConfigError",
        pinned!(ConfigError {
            SendHistoryTooSmall => 0x1530,
            MaximumTooLarge => 0x1531,
            SendHistoryTooLarge => 0x1532,
            QueueTooLarge => 0x1533,
            QueueBelowMaxMessage => 0x1534,
        }),
    ));
    rows.extend(code_rows(
        "InitStateError",
        pinned!(InitStateError {
            Invalid => 0x1540,
            Reserve([ReserveError::Refused]) => 0x1541,
        }),
    ));
    rows.extend(code_rows("PacketError", packet));
    rows.extend(code_rows("RxFatal", rx_fatal));
    rows.extend(code_rows(
        "ReceiveError",
        pinned!(ReceiveError {
            Undrained => 0x1570,
        }),
    ));
    rows.extend(code_rows(
        "ReserveError",
        pinned!(ReserveError {
            Refused => 0x1580,
        }),
    ));
    rows.extend(code_rows(
        "NewEndpointError",
        pinned!(NewEndpointError {
            Reserve([ReserveError::Refused]) => 0x1581,
            Time([TimeError::Backward, TimeError::Overflow]) => 0x1582,
        }),
    ));
    assert_eq!(check_code_rows(0x1500..=0x15FF, &rows), 32);
}
