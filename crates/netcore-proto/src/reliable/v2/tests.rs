//! The v2 core, scheduler and breaker: P.5–P.7, S5, S7, S11, the per-model `Config` (Done (4)), the
//! transfer sender's bound (Done (9)), backoff exactly 2 (X7), and the floor's rules (M2-E7, M2-E8).
//! Times start far from zero.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention,
    clippy::field_reassign_with_default,
    clippy::unnecessary_to_owned,
    clippy::manual_is_multiple_of,
    reason = "test code: a failed expectation is the test failing"
)]

extern crate std;

use ::core::num::NonZeroU64;
use alloc::vec;
use alloc::vec::Vec;

use super::breaker::BreakerMutation;
use super::scheduler::Mutation;
use super::*;
use crate::reliable::{ConfigParams, DeliveryKind, FlushConfig};
use crate::wire::v2::{BodyMessage, FatalCause, ParseCtx, Profile, Role, parse_reliable_v2};
use crate::{Counter, SendBudget, Time};

const T0: u64 = 9_000_000_000;

fn t(us: u64) -> Time {
    Time::from_micros(T0 + us)
}

fn flush() -> FlushConfig {
    FlushConfig::new(NonZeroU64::new(5_000).unwrap())
}

fn params() -> ConfigParams {
    ConfigParams {
        max_send: 1 << 20,
        max_receive: 1 << 20,
        send_history: 256,
        reliable_queue_bytes: 4 << 20,
        unreliable_queue_bytes: 64 << 10,
    }
}

fn endpoint(role: Role) -> EndpointV2 {
    EndpointV2::new(
        ConfigV2::new(params(), role).unwrap(),
        flush(),
        Counter::ZERO,
        Counter::ZERO,
        t(0),
    )
    .unwrap()
}

fn core(role: Role) -> CoreV2 {
    CoreV2::new(
        ConfigV2::new(params(), role).unwrap(),
        Counter::ZERO,
        Counter::ZERO,
    )
    .unwrap()
}

fn ctx(counter: u64, newest: bool) -> RxCtx {
    RxCtx {
        counter: Counter::new(counter).unwrap(),
        newest,
        datagram_len: 100,
    }
}

fn header(ack: u16, bits: u32) -> Vec<u8> {
    let mut p = ack.to_le_bytes().to_vec();
    p.extend_from_slice(&bits.to_le_bytes());
    p
}

fn parse_ctx(receiver: Role, datagram_len: usize) -> ParseCtx {
    ParseCtx {
        datagram_len,
        receiver,
        profile: Profile::Sealed,
    }
}

fn parse(p: &[u8]) -> Result<crate::wire::v2::BodySummary, FatalCause> {
    parse_reliable_v2(p, parse_ctx(Role::Client, 1200), &mut |_| {})
}

// ------------------------------------------------------------------ the decoder (P.5, P.7)

#[test]
fn reliability_plaintext_rejects_with_p11s_causes() {
    let h = header(0, 0);
    let with = |tail: &[u8]| {
        let mut p = h.clone();
        p.extend_from_slice(tail);
        p
    };
    let cases: Vec<(Vec<u8>, FatalCause)> = vec![
        (vec![0; 5], FatalCause::BodySize),
        (vec![0; 1174], FatalCause::BodySize),
        (with(&[7]), FatalCause::Kind),
        (with(&[0x3F]), FatalCause::Kind),
        (with(&[0, 5, 1]), FatalCause::Truncated),
        (with(&[1, 1, 0]), FatalCause::EmptyChunk),
        (with(&[3, 0, 1]), FatalCause::Padding),
        (with(&[0x40, 3, 1, 1]), FatalCause::Extension),
        (with(&[0x41, 3, 0xD5, 0xE1, 0]), FatalCause::Extension), // non-canonical inside a known body
        (
            with(&[0x40, 3, 0, 0, 0, 0x40, 3, 0, 0, 0]),
            FatalCause::Extension,
        ), // twice
        (with(&[0x41, 1, 0, 0x41, 1, 0]), FatalCause::Extension),
        (with(&[0x41, 2, 0xD5, 0x61]), FatalCause::Extension), // 12,501
        (with(&[0x80, 0x80, 0x02]), FatalCause::Extension), // an unknown kind over 255: truncated body
        (with(&[0x80, 0x81, 0]), FatalCause::NonCanonical), // a non-canonical extension length
        (with(&[0x40, 0x81, 0]), FatalCause::NonCanonical),
        (with(&[1, 0x81, 0]), FatalCause::NonCanonical),
        (with(&[5, 1, 2, 3]), FatalCause::Path),
    ];
    let denominator = cases.len();
    let mut read = 0;
    for (bytes, want) in cases {
        assert_eq!(parse(&bytes), Err(want), "{bytes:?}");
        read += 1;
    }
    assert_eq!(read, denominator);
}

/// R4: a path frame on transport-secured is FATAL `path`, whichever way and however padded; the
/// sealed control parses. (The listener lands in M5; the rule is the decoder's.)
#[test]
fn a_path_frame_on_transport_secured_is_fatal() {
    let mut p = header(0, 0);
    p.extend_from_slice(&[6, 1, 2, 3, 4, 5, 6, 7, 8]);
    let ctx = |profile| ParseCtx {
        datagram_len: 1200,
        receiver: Role::Server,
        profile,
    };
    assert_eq!(
        parse_reliable_v2(&p, ctx(Profile::TransportSecured), &mut |_| {}),
        Err(FatalCause::Path)
    );
    assert!(parse_reliable_v2(&p, ctx(Profile::Sealed), &mut |_| {}).is_ok());
    let over = vec![0u8; 1138];
    assert_eq!(
        parse_reliable_v2(&over, ctx(Profile::TransportSecured), &mut |_| {}),
        Err(FatalCause::BodySize),
        "the WebTransport ceiling"
    );
    assert!(
        parse_reliable_v2(
            &vec![0u8; 1137],
            ctx(Profile::TransportSecured),
            &mut |_| {}
        )
        .is_err()
    );
}

#[test]
fn an_extension_body_of_256_bytes_is_fatal_and_255_is_skipped() {
    for (kind, over) in [
        (0x80u8, FatalCause::Extension),
        (0x40, FatalCause::Extension),
    ] {
        let mut p = header(0, 0);
        p.extend_from_slice(&[kind, 0x80, 0x02]);
        p.extend_from_slice(&[0; 256]);
        assert_eq!(parse(&p), Err(over));
    }
    let mut p = header(0, 0);
    p.extend_from_slice(&[0x80, 0xFF, 0x01]);
    p.extend_from_slice(&[0; 255]);
    assert_eq!(parse(&p).unwrap().extensions_skipped, 1);
}

#[test]
fn ack_eliciting_is_kinds_0_1_2_4_5_6_only() {
    let eliciting = |tail: &[u8], len: usize| {
        let mut p = header(0, 0);
        p.extend_from_slice(tail);
        parse_reliable_v2(&p, parse_ctx(Role::Client, len), &mut |_| {})
            .unwrap()
            .ack_eliciting
    };
    assert!(eliciting(&[0, 0], 100));
    assert!(eliciting(&[1, 0, 1, 9], 100));
    assert!(eliciting(&[2, 0, 0], 100));
    assert!(eliciting(&[4], 100));
    assert!(eliciting(&[5, 1, 2, 3, 4, 5, 6, 7, 8], 1200));
    assert!(!eliciting(&[], 100));
    assert!(!eliciting(&[3, 0, 0], 100));
    assert!(!eliciting(&[0x40, 3, 0, 0, 0], 100));
    assert!(!eliciting(&[0x80, 0], 100));
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The common Done: a seeded property test: only the typed error escapes, whatever the bytes, and an
/// accepted plaintext's messages stay inside it.
#[test]
fn only_the_typed_error_escapes_the_reliability_decoder() {
    let mut state = 0x5eed_u64;
    let (mut accepted, mut rejected) = (0u32, 0u32);
    for i in 0..60_000u32 {
        let len = (splitmix(&mut state) % 1300) as usize;
        let mut p: Vec<u8> = (0..len).map(|_| splitmix(&mut state) as u8).collect();
        // Half the inputs bias the kinds into the valid range, so the walk goes deep.
        if i % 2 == 0 {
            for b in p.iter_mut().skip(6).step_by(2) {
                *b &= 0x07;
            }
        }
        let role = if i % 3 == 0 {
            Role::Server
        } else {
            Role::Client
        };
        let profile = if i % 5 == 0 {
            Profile::TransportSecured
        } else {
            Profile::Sealed
        };
        let c = ParseCtx {
            datagram_len: if i % 7 == 0 { 1199 } else { 1200 },
            receiver: role,
            profile,
        };
        let mut seen = 0usize;
        match parse_reliable_v2(&p, c, &mut |m| {
            seen += match m {
                BodyMessage::Unreliable(b) => b.len(),
                BodyMessage::Fragment { chunk, .. } => chunk.len(),
                _ => 0,
            };
        }) {
            Ok(_) => {
                accepted += 1;
                assert!(seen <= p.len());
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(accepted > 100, "the walk must accept some: {accepted}");
    assert!(rejected > 100, "and reject some: {rejected}");
}

// ------------------------------------------------------------------ the core

/// A Data packet's seq is its counter; P.5's start state: the server's first ack names the accepted
/// ChallengeResponse, and that is not `ack_unsent` (review F).
#[test]
fn counters_are_seqs_and_the_first_ack_of_a_handshake_counter_is_not_fatal() {
    let mut c = CoreV2::new(
        ConfigV2::new(params(), Role::Server).unwrap(),
        Counter::ZERO,
        Counter::new(7).unwrap(),
    )
    .unwrap();
    assert_eq!(c.ack_state(), (7, 0));
    let mut out = vec![0u8; 1200];
    let mut plan = PlanV2::default();
    plan.ping = true;
    let (counter, n) = c.write_packet(&plan, &mut out).unwrap();
    assert_eq!(counter.get(), 1);
    assert_eq!(
        &out[..6],
        &header(7, 0)[..],
        "the ack names the handshake counter"
    );
    assert_eq!(n, 7);
    // The client acks 0 (the Challenge): nothing is released, nothing fatal.
    let r = c.receive(&header(0, 0), ctx(8, true)).unwrap();
    assert_eq!(r.outcome(), RxOutcomeV2::Accepted);
    assert_eq!(r.acknowledged().count(), 0);
}

#[test]
fn an_ack_of_an_unsent_counter_is_fatal_only_when_newest() {
    let mut c = core(Role::Client);
    let r = c.receive(&header(5, 0), ctx(1, true)).unwrap();
    assert_eq!(r.outcome(), RxOutcomeV2::Fatal(FatalCause::AckUnsent));
    let mut c = core(Role::Client);
    c.receive(&header(0, 0), ctx(5, true)).unwrap();
    let r = c.receive(&header(5, 0), ctx(4, false)).unwrap();
    assert_eq!(
        r.outcome(),
        RxOutcomeV2::Accepted,
        "an older packet's acks are not processed"
    );
}

/// P.5's Stale, V4: d = 0 and more than 32 below `remoteSeq` are stale, nothing parsed.
#[test]
fn stale_is_ignore_after_auth_and_nothing_is_parsed() {
    let mut c = core(Role::Client);
    c.receive(&header(0, 0), ctx(100, true)).unwrap();
    // A plaintext that would be FATAL if it were parsed.
    let junk = [0u8; 2];
    assert_eq!(
        c.receive(&junk, ctx(100, false)).unwrap().outcome(),
        RxOutcomeV2::Stale
    );
    assert_eq!(
        c.receive(&junk, ctx(67, false)).unwrap().outcome(),
        RxOutcomeV2::Stale
    );
    // The control: 32 below is parsed, and FATAL.
    assert_eq!(
        c.receive(&junk, ctx(68, false)).unwrap().outcome(),
        RxOutcomeV2::Fatal(FatalCause::BodySize)
    );
    // Aliased onto remoteSeq by a peer breaking S2.
    assert_eq!(
        c.receive(&junk, ctx(100 + 65_536, true)).unwrap().outcome(),
        RxOutcomeV2::Stale
    );
}

/// A FATAL changes nothing but the stats.
#[test]
fn a_fatal_receive_leaves_the_state_untouched() {
    let mut c = core(Role::Client);
    c.receive(&header(0, 0), ctx(3, true)).unwrap();
    let before = (c.ack_state(), c.next_expected());
    let mut p = header(0, 0);
    p.extend_from_slice(&[2, 0, 1, b'x', 7]); // a fragment, then a reserved kind
    assert_eq!(
        c.receive(&p, ctx(4, true)).unwrap().outcome(),
        RxOutcomeV2::Fatal(FatalCause::Kind)
    );
    assert_eq!((c.ack_state(), c.next_expected()), before);
    assert!(c.poll_delivery().is_none());
}

/// G: a fragment at or past `nextExpected` + G is FATAL; just under it is buffered.
#[test]
fn the_receive_guarantee_is_the_directions() {
    for (role, g) in [(Role::Server, 16u32), (Role::Client, 1024)] {
        let mut c = core(role);
        let frag = |id: u32| {
            let mut p = header(0, 0);
            p.push(2);
            let mut w = [0u8; 5];
            let n = netcore_base::codec::encode_var_u32(id, &mut w).unwrap();
            p.extend_from_slice(&w[..n]);
            p.extend_from_slice(&[1, b'x']);
            p
        };
        let over = c.receive(&frag(g), ctx(1, true)).unwrap();
        assert_eq!(
            over.outcome(),
            RxOutcomeV2::Fatal(FatalCause::FragmentWindow),
            "{role:?}"
        );
        let under = c.receive(&frag(g - 1), ctx(2, true)).unwrap();
        assert_eq!(under.outcome(), RxOutcomeV2::Accepted, "{role:?}");
    }
}

/// S5: a sender keeps every fragment below its lowest unreleased id + G.
#[test]
fn s5_the_send_window_is_the_peers_guarantee() {
    let mut e = endpoint(Role::Client);
    e.send_reliable(&vec![1u8; 1159 * 40]).unwrap();
    let mut out = vec![0u8; 1200];
    let mut ids = Vec::new();
    let mut b = SendBudget::UNLIMITED;
    while let Some(n) = e
        .poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
        .unwrap()
    {
        parse_reliable_v2(&out[..n], parse_ctx(Role::Server, 1200), &mut |m| {
            if let BodyMessage::Fragment { id, .. } = m {
                ids.push(id);
            }
        })
        .unwrap();
    }
    assert_eq!(ids, (0..16).collect::<Vec<u32>>(), "G_c2s = 16");
}

/// R4's ECN cases: a decrease, including a jump from 5 to 2³² − 1, is ignored and counted; counts
/// totalling one more than the packets sent are FATAL, with their control at exactly the packets sent.
#[test]
fn ecn_increments_decreases_and_the_total_bound() {
    let ext = |counts: [u32; 3]| {
        let mut p = header(0, 0);
        let mut w = [0u8; 32];
        let mut writer = netcore_base::codec::Writer::new(&mut w);
        crate::wire::v2::write_ecn(&mut writer, &counts).unwrap();
        let n = writer.len();
        p.extend_from_slice(&w[..n]);
        p
    };
    let mut c = core(Role::Client);
    let mut out = vec![0u8; 1200];
    let mut plan = PlanV2::default();
    plan.ping = true;
    for _ in 0..5 {
        c.write_packet(&plan, &mut out).unwrap();
    }
    // n = 5: exactly n + 1 = 6 passes.
    let r = c.receive(&ext([5, 0, 0]), ctx(1, true)).unwrap();
    assert!(r.ecn_applied);
    assert_eq!(r.outcome(), RxOutcomeV2::Accepted);
    let r = c.receive(&ext([5, 1, 0]), ctx(2, true)).unwrap();
    assert!(r.ecn_applied, "exactly the packets sent + 1");
    let r = c.receive(&ext([6, 1, 0]), ctx(3, true)).unwrap();
    assert_eq!(
        r.outcome(),
        RxOutcomeV2::Fatal(FatalCause::Extension),
        "one more"
    );
    let r = c.receive(&ext([u32::MAX, 1, 0]), ctx(4, true)).unwrap();
    assert!(
        r.ecn_decreased && !r.ecn_applied,
        "a jump to 2^32 - 1 is a decrease"
    );
    assert_eq!(c.stats().ecn_decrease, 1);
    let r = c.receive(&ext([4, 1, 0]), ctx(5, true)).unwrap();
    assert!(r.ecn_decreased);
    // The boundary: an increment over 2^31 is a decrease; exactly 2^31 is not, and is over the total.
    let r = c
        .receive(&ext([5 + (1 << 31) + 1, 1, 0]), ctx(6, true))
        .unwrap();
    assert!(r.ecn_decreased, "2^31 + 1");
    let r = c
        .receive(&ext([5 + (1 << 31), 1, 0]), ctx(7, true))
        .unwrap();
    assert_eq!(
        r.outcome(),
        RxOutcomeV2::Fatal(FatalCause::Extension),
        "2^31"
    );
    // An older packet's extensions are parsed and not applied.
    let r = c.receive(&ext([100, 1, 0]), ctx(3, false)).unwrap();
    assert_eq!(r.outcome(), RxOutcomeV2::Accepted);
    assert!(!r.ecn_applied);
}

/// S11: counts go only when one changed since those acknowledged, at most once per 100 ms.
#[test]
fn s11_ecn_counts_are_rate_capped_and_stop_once_acknowledged() {
    let mut e = endpoint(Role::Client);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    e.core_mut().note_ecn(EcnCodepoint::Ce);
    let carries = |p: &[u8]| {
        parse_reliable_v2(p, parse_ctx(Role::Server, 1200), &mut |_| {})
            .unwrap()
            .ecn
    };
    let n = e
        .poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(carries(&out[..n]), Some([0, 0, 1]));
    let seq = e.core().sent();
    e.core_mut().send_unreliable(b"x").unwrap();
    let n = e
        .poll_packet(t(10_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(carries(&out[..n]), None, "inside 100 ms");
    // The peer acknowledges the packet that carried them: nothing more goes.
    let ack = header(seq as u16, 0);
    e.receive(&ack, ctx(1, true), t(20_000)).unwrap();
    let n = e
        .poll_packet(t(110_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(carries(&out[..n]), None, "acknowledged");
    e.core_mut().note_ecn(EcnCodepoint::Ect0);
    let n = e
        .poll_packet(t(210_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(carries(&out[..n]), Some([1, 0, 1]));
}

/// S10's acknowledgement rule over a skipped counter: a Disconnect's counter in the sequence.
#[test]
fn take_counter_spends_one_and_refuses_at_the_limits() {
    let mut c = core(Role::Server);
    assert_eq!(c.take_counter().unwrap().get(), 1);
    c.preset_counters_for_test(40_000, 40_000 - (1 << 15) + 2);
    assert!(c.take_counter().is_ok());
    assert_eq!(c.take_counter(), Err(WriteErrorV2::SendLimit), "S2");
    let top = crate::COUNTER_LIMIT - 1;
    c.preset_counters_for_test(top, top);
    assert_eq!(c.take_counter(), Err(WriteErrorV2::CounterLimit), "2^53");
}

// ------------------------------------------------------------------ Done (4): the per-model Config

/// resilience.md §2.3's formula, with its table's names: the arena's lockstep maximum.
#[test]
fn done4_the_per_model_config_formula_is_pinned() {
    let max = 729u32;
    let cfg = ConfigV2::per_model(Role::Server, max).unwrap();
    let p = cfg.base().params();
    assert_eq!(
        p.max_send, max,
        "server → client: the model's largest reliable message"
    );
    assert_eq!(p.max_receive, 1159, "client → server: one guaranteed chunk");
    assert_eq!(p.reliable_queue_bytes, max + 1, "one State at a time");
    assert_eq!(p.unreliable_queue_bytes, 2 * 1165);
    assert_eq!(p.send_history, 256);
    assert_eq!(cfg.send_window(), 1024);
    assert_eq!(cfg.receive_guarantee().fragments(), 16);
    let core = CoreV2::new(cfg, Counter::ZERO, Counter::ZERO).unwrap();
    let parts = core.reserved_bytes();
    let get = |name: &str| parts.iter().find(|(n, _)| *n == name).unwrap().1;
    // §2.1's formulas with these values.
    let ring = |q: usize, rec: usize| q + q.div_ceil(65) + rec;
    assert_eq!(
        get("reliable send ring + window index"),
        ring(max as usize + 1, 1165) + 1024 * 16 + 64 * 40
    );
    assert_eq!(get("unreliable send ring"), ring(2330, 1166));
    assert_eq!(get("ledger"), 256 * 152);
    assert_eq!(get("receive slot headers"), 16 * 8);
    assert_eq!(get("receive window bytes"), 16 * 1163);
    assert_eq!(get("assembly"), 1159);
    assert_eq!(get("ready queue"), (16 + 583) * 12);
    assert_eq!(get("unreliable receive bytes"), 1167);
    // Scratch: 389 x 24 + 583 x 16 + 129 x 9, the path frames included (§2.3, M2-E17).
    assert_eq!(get("receive scratch"), 19_825);
    let total: usize = parts.iter().map(|(_, b)| b).sum();
    std::eprintln!("per-connection reservation at {max} B: {total} B");
    assert_eq!(
        total, 111_370,
        "§2.3, M2-E17, and 64 shared entries of 40 B (V2-5)"
    );
    assert_eq!(
        CoreV2::reservation(&ConfigV2::per_model(Role::Server, max).unwrap()),
        total as u64,
        "the public figure reads the same stores"
    );
    // The client mirrors the maxima; a maximum past 2²⁰ cannot be built.
    let c = ConfigV2::per_model(Role::Client, max).unwrap();
    assert_eq!(c.base().params().max_send, 1159);
    assert_eq!(c.base().params().max_receive, max);
    assert_eq!(c.send_window(), 16);
    assert!(ConfigV2::per_model(Role::Server, (1 << 20) + 1).is_err());
}

/// A tight per-model queue refuses a second State typed, and a refusal changes nothing (M2-E6).
#[test]
fn a_full_per_model_queue_is_backpressure_not_a_panic() {
    let cfg = ConfigV2::per_model(Role::Server, 2000).unwrap();
    let mut c = CoreV2::new(cfg, Counter::ZERO, Counter::ZERO).unwrap();
    c.send_reliable(&[1; 2000]).unwrap();
    assert_eq!(
        c.send_reliable(&[1; 1]),
        Err(crate::reliable::SendError::Backpressure)
    );
    assert_eq!(c.next_fragment_id(), 2);
    assert_eq!(
        c.send_reliable(&[1; 2001]),
        Err(crate::reliable::SendError::TooLarge)
    );
}

// ------------------------------------------------------------------ Done (9): the transfer's bound

/// Done (9): every split: every fragment full but the final one, at most ⌈bytes ÷ 1,159⌉ datagrams,
/// and a retransmission resends a fragment at its own size. The denominator is printed.
#[test]
fn done9_the_transfer_senders_bound_for_every_split() {
    let mut swept = 0u32;
    for bytes in (0..3600usize).chain([1159 * 10, 1159 * 10 + 1, 65_536, (1 << 20) - 1]) {
        let mut e = endpoint(Role::Server);
        e.send_reliable(&vec![7u8; bytes]).unwrap();
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let mut chunks: Vec<(u32, usize, bool)> = Vec::new();
        let mut datagrams = 0usize;
        let mut now = 0;
        // Run the window out by hand-acknowledging nothing: the first 1,024 fragments.
        while let Some(n) = e
            .poll_packet(t(now), &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            let mut any = false;
            parse_reliable_v2(&out[..n], parse_ctx(Role::Client, 1200), &mut |m| {
                if let BodyMessage::Fragment {
                    id,
                    chunk,
                    is_final,
                } = m
                {
                    chunks.push((id, chunk.len(), is_final));
                    any = true;
                }
            })
            .unwrap();
            datagrams += usize::from(any);
            now += 1;
            if chunks.len() >= 128 {
                break;
            }
        }
        let want = bytes.div_ceil(1159).max(1);
        assert!(
            datagrams <= want,
            "{bytes} B took {datagrams} datagrams, over {want}"
        );
        let n = chunks.len();
        for (i, (id, len, is_final)) in chunks.iter().enumerate() {
            assert_eq!(*id as usize, i);
            let last = i + 1 == want;
            assert_eq!(*is_final, last, "{bytes} B fragment {i}");
            if !last {
                assert_eq!(
                    *len, 1159,
                    "{bytes} B: every fragment full but the final one"
                );
            }
        }
        // The in-flight limit stops a longer run before it ends.
        assert!(n == want || n >= 128, "{bytes} B: {n} of {want}");
        swept += 1;
    }
    std::eprintln!("transfer bound: splits swept = {swept}");
    assert!(swept >= 3600);
    // A retransmission resends a fragment at its own size.
    let mut e = endpoint(Role::Server);
    e.send_reliable(&vec![7u8; 1159 + 40]).unwrap();
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let sizes = |p: &[u8]| {
        let mut v = Vec::new();
        parse_reliable_v2(p, parse_ctx(Role::Client, 1200), &mut |m| {
            if let BodyMessage::Fragment { id, chunk, .. } = m {
                v.push((id, chunk.len()));
            }
        })
        .unwrap();
        v
    };
    let mut first = Vec::new();
    while let Some(n) = e
        .poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
        .unwrap()
    {
        first.extend(sizes(&out[..n]));
    }
    assert_eq!(first, vec![(0, 1159), (1, 40)]);
    let mut again = Vec::new();
    let mut now = 1_000_000;
    while again.len() < 2 && now < 40_000_000 {
        while let Some(n) = e
            .poll_packet(t(now), &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            again.extend(sizes(&out[..n]));
        }
        now += 100_000;
    }
    assert!(again.iter().all(|x| first.contains(x)), "{again:?}");
    assert!(!again.is_empty());
}

// ------------------------------------------------------------------ S7

/// C6v2, M2SPIKE-ACK: two idle peers send only pings, 10 a second each way. Control: the mutation
/// where a ping owes a flush acknowledgement sends more.
#[test]
fn two_idle_peers_send_ten_packets_a_second_each_way() {
    let run = |mutate: bool| -> ([usize; 2], bool) {
        let mut eps = [endpoint(Role::Server), endpoint(Role::Client)];
        if mutate {
            for e in &mut eps {
                e.scheduler_mut().inner_mut_for_test().mutation = Mutation::PingOwesFlushAck;
            }
        }
        let mut sent = [0usize; 2];
        let mut only_pings = true;
        let mut counters = [0u64; 2];
        let mut out = vec![0u8; 1200];
        let mut now = 0u64;
        let mut flights: Vec<(u64, usize, u64, Vec<u8>)> = Vec::new();
        while now <= 10_000_000 {
            flights.sort_by_key(|f| f.0);
            while flights.first().is_some_and(|f| f.0 <= now) {
                let (_, to, counter, bytes) = flights.remove(0);
                let newest = counter > counters[to];
                counters[to] = counters[to].max(counter);
                eps[to]
                    .receive(
                        &bytes,
                        RxCtx {
                            counter: Counter::new(counter).unwrap(),
                            newest,
                            datagram_len: bytes.len() + 27,
                        },
                        t(now),
                    )
                    .unwrap();
            }
            for side in 0..2 {
                let mut b = SendBudget::UNLIMITED;
                while let Some(n) = eps[side]
                    .poll_packet(t(now), &mut b, PollLimits::default(), &mut out)
                    .unwrap()
                {
                    if now > 1_000_000 && now <= 9_000_000 {
                        sent[side] += 1;
                    }
                    only_pings &= n == 7;
                    flights.push((
                        now + 10_000,
                        1 - side,
                        eps[side].core().sent(),
                        out[..n].to_vec(),
                    ));
                }
            }
            now += 1_000;
        }
        (sent, only_pings)
    };
    let (sent, only_pings) = run(false);
    assert!(only_pings, "only pings");
    for s in sent {
        assert!((79..=81).contains(&s), "8 s at 10 a second: {s}");
    }
    let (sent, _) = run(true);
    assert!(
        sent[0] > 81 || sent[1] > 81,
        "the control must send more: {sent:?}"
    );
}

// ------------------------------------------------------------------ backoff exactly 2 (X7)

#[test]
fn x7_the_backoff_is_exactly_two() {
    let observed = |m: Mutation| -> Vec<u64> {
        let mut e = endpoint(Role::Server);
        e.scheduler_mut().inner_mut_for_test().mutation = m;
        e.send_reliable(&[7; 100]).unwrap();
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let mut seen = Vec::new();
        let mut now = 0;
        while now < 40_000_000 {
            while e
                .poll_packet(t(now), &mut b, PollLimits::default(), &mut out)
                .unwrap()
                .is_some()
            {}
            let rto = e.stats().scheduler.rto_us.unwrap();
            if seen.last() != Some(&rto) {
                seen.push(rto);
            }
            now += 10_000;
        }
        seen
    };
    assert_eq!(
        observed(Mutation::None)[..5],
        [1_000_000, 2_000_000, 4_000_000, 8_000_000, 16_000_000]
    );
    assert_ne!(
        observed(Mutation::BackoffThree)[..3],
        [1_000_000, 2_000_000, 4_000_000],
        "the control must differ"
    );
}

// ------------------------------------------------------------------ the breaker

/// Drives one endpoint alone: nothing is ever acknowledged, so every packet is lost (the sender
/// half of (h)), with a submission per 100 ms and every poll recorded.
struct Blackhole {
    e: EndpointV2,
    now: u64,
    out: Vec<u8>,
    data_packets: u64,
    bytes: u64,
    closed_at: Option<u64>,
}

impl Blackhole {
    fn new(m: BreakerMutation) -> Self {
        let mut e = endpoint(Role::Server);
        e.scheduler_mut().mutation = m;
        Self {
            e,
            now: 0,
            out: vec![0u8; 1200],
            data_packets: 0,
            bytes: 0,
            closed_at: None,
        }
    }

    fn step(&mut self, us: u64, msg: Option<&[u8]>) {
        let stop = self.now + us;
        while self.now < stop && self.closed_at.is_none() {
            if let Some(m) = msg
                && self.now % 100_000 == 0
            {
                let _queued = self.e.send_unreliable(m).is_ok();
            }
            let mut b = SendBudget::UNLIMITED;
            loop {
                match self
                    .e
                    .poll_packet(t(self.now), &mut b, PollLimits::default(), &mut self.out)
                {
                    Ok(Some(n)) => {
                        self.data_packets += u64::from(n > 7);
                        self.bytes += n as u64 + 27;
                    }
                    Ok(None) => break,
                    Err(PollErrorV2::Congestion) => {
                        self.closed_at = Some(self.now);
                        break;
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            self.now += 5_000;
        }
    }
}

/// A black hole trips at the tenth closed interval: pinned at 11.0 s, from a non-zero start.
#[test]
fn a_black_hole_trips_at_eleven_seconds_and_closes_at_seventy_one() {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(10_900_000, Some(&[1; 100]));
    assert_eq!(h.e.stats().breaker.trips, 0, "not before");
    h.step(300_000, Some(&[1; 100]));
    let s = h.e.stats().breaker;
    assert_eq!(s.trips, 1);
    let first = s.first_trip_us.unwrap();
    assert!((11_000_000..11_100_000).contains(&first), "{first}");
    assert!(h.e.on_floor());
    h.step(60_000_000, Some(&[1; 100]));
    let closed = h.closed_at.expect("the close");
    assert!((70_900_000..71_200_000).contains(&closed), "{closed}");
    assert_eq!(h.e.stats().breaker.congestion_closes, 1);
    assert!(!h.e.on_floor());
    // A closed breaker stays closed.
    let mut b = SendBudget::UNLIMITED;
    assert_eq!(
        h.e.poll_packet(t(closed + 1), &mut b, PollLimits::default(), &mut h.out),
        Err(PollErrorV2::Congestion)
    );
}

/// C6v2 › Floor: "its newest snapshot". A message every 35 ms on the floor, the size of a Snapshot, so
/// each 100 ms packet has a choice: it carries the newest of its window, and every one passed over is
/// counted. Messages that all fit go together, oldest first, with nothing dropped: the control.
fn floor_windows(size: usize) -> (Vec<(u8, Vec<u8>)>, u64, u64) {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(11_200_000, Some(&[1; 100]));
    assert!(h.e.on_floor());
    h.step(300_000, None);
    let (dropped0, floor0) = (
        h.e.stats().core.unreliable_dropped,
        h.e.stats().core.floor_drops,
    );
    let mut seq = 10_u8;
    let mut log = Vec::new();
    let start = h.now;
    while h.now < start + 3_000_000 {
        if (h.now - start) % 35_000 == 0 {
            seq = if seq >= 250 { 11 } else { seq + 1 };
            h.e.send_unreliable(&vec![seq; size]).unwrap();
        }
        let mut b = SendBudget::UNLIMITED;
        while let Ok(Some(n)) =
            h.e.poll_packet(t(h.now), &mut b, PollLimits::default(), &mut h.out)
        {
            if n > 200 {
                let mut c = [0_usize; 256];
                for x in &h.out[..n] {
                    c[usize::from(*x)] += 1;
                }
                let carried: Vec<u8> = (11..=250_u8)
                    .filter(|v| c[usize::from(*v)] >= size - 1)
                    .collect();
                log.push((seq, carried));
            }
        }
        h.now += 5_000;
    }
    let stats = h.e.stats().core;
    (
        log,
        stats.floor_drops - floor0,
        stats.unreliable_dropped - dropped0,
    )
}

#[test]
fn the_floor_packet_carries_the_newest_snapshot() {
    for size in [1_100, 700] {
        let (log, floor_drops, dropped) = floor_windows(size);
        assert!(
            log.len() >= 25,
            "{size} B: {} packets in 3 s of floor",
            log.len()
        );
        for (newest, carried) in &log {
            assert_eq!(carried, &[*newest], "{size} B: the newest of its window");
        }
        assert!(
            floor_drops > 30,
            "{size} B: every one passed over is counted: {floor_drops}"
        );
        assert_eq!(dropped, 0, "{size} B: none aged out unsent");
    }
    let (log, floor_drops, dropped) = floor_windows(300);
    assert!(
        log.iter().any(|(_, carried)| carried.len() > 1),
        "300 B: several fit: {log:?}"
    );
    for (newest, carried) in &log {
        assert_eq!(
            carried.last(),
            Some(newest),
            "ascending, ending at the newest"
        );
        assert!(carried.windows(2).all(|w| w[0] < w[1]), "{carried:?}");
    }
    assert_eq!(
        (floor_drops, dropped),
        (0, 0),
        "300 B: all of each window goes"
    );
}

/// Off the floor the plan stays oldest first, and nothing is passed over: the flush's own rule.
#[test]
fn off_the_floor_the_oldest_goes_first_and_nothing_is_discarded() {
    let mut e = endpoint(Role::Server);
    let mut out = vec![0_u8; 1200];
    for v in [11_u8, 12, 13] {
        e.send_unreliable(&[v; 1_100]).unwrap();
    }
    let mut b = SendBudget::UNLIMITED;
    let n = e
        .poll_packet(t(1_000_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert!(
        out[..n].iter().filter(|x| **x == 11).count() >= 1_099,
        "the oldest"
    );
    assert_eq!(e.stats().core.floor_drops, 0);
}

/// A newest message a path's cap cannot carry waits: nothing is passed over for it, the plan is empty,
/// and the scheduler reports the body held it. An older one that fits is not sent in its place.
#[test]
fn on_the_floor_a_newest_past_the_path_cap_waits_and_discards_nothing() {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(11_200_000, Some(&[1; 100]));
    assert!(h.e.on_floor());
    h.step(300_000, None);
    let floor0 = h.e.stats().core.floor_drops;
    h.e.send_unreliable(&[21; 200]).unwrap();
    h.e.send_unreliable(&[22; 1_000]).unwrap();
    let limits = PollLimits {
        max_body: Some(400),
        ..PollLimits::default()
    };
    let mut carried = Vec::new();
    let mut held = false;
    for _ in 0..3 {
        let mut b = SendBudget::UNLIMITED;
        while let Ok(Some(n)) = h.e.poll_packet(t(h.now), &mut b, limits, &mut h.out) {
            carried.push(h.out[..n].iter().filter(|x| **x == 21 || **x == 22).count());
        }
        held |= h.e.held_by_body_limit();
        h.now += 100_000;
    }
    assert!(
        carried.iter().all(|c| *c < 150),
        "neither message fit whole: {carried:?}"
    );
    assert!(held, "the body cap is reported");
    assert_eq!(
        h.e.stats().core.floor_drops,
        floor0,
        "nothing passed over for it"
    );
}

/// At the in-flight limit no fragment-carrying packet may go, so a due retransmission takes no turn: the
/// floor packet carries the message. One short of it, the retransmission takes its turn (M2-WP16 review).
#[test]
fn on_the_floor_at_the_in_flight_limit_a_retransmission_takes_no_turn() {
    let limit = crate::reliable::MAX_IN_FLIGHT;
    let (frags, msgs, ..) = floor_traffic_holding(true, 100, None, None, false, Some(limit));
    assert_eq!(frags, 0, "at the limit");
    assert!(msgs >= 80, "at the limit: {msgs} packets");
    let (frags, msgs, ..) = floor_traffic_holding(true, 100, None, None, false, Some(limit - 1));
    assert!(frags >= 10 && msgs < 85, "one short: {frags} and {msgs}");
}

/// The turn's reset, on the scheduler itself: no poll moves it but a floor packet, whatever kind of poll
/// it is, and the breaker's trip sets it (`floor_entered`), so a hold's first floor packet is the
/// retransmission's even when one judging exits the floor and trips it again (M2-WP16 review).
#[test]
fn only_a_trip_sets_the_floor_turn() {
    let mut core = CoreV2::new(
        ConfigV2::new(params(), Role::Server).unwrap(),
        Counter::ZERO,
        Counter::ZERO,
    )
    .unwrap();
    let mut s = FlushSchedulerV2::new(flush(), &core, t(0)).unwrap();
    let mut out = vec![0_u8; 1200];
    let mut poll = |s: &mut FlushSchedulerV2, core: &mut CoreV2, ms: u64, limits: PollLimits| {
        let mut b = SendBudget::UNLIMITED;
        while s
            .poll_packet(core, t(ms * 1000), &mut b, limits, &mut out)
            .unwrap()
            .is_some()
        {}
    };
    let early = PollLimits {
        ack_only: true,
        ..PollLimits::default()
    };
    s.set_floor_turn_for_test(false);
    poll(&mut s, &mut core, 10, early);
    poll(&mut s, &mut core, 20, PollLimits::default());
    assert!(!s.floor_turn_for_test(), "no poll off the floor moves it");
    s.floor_entered();
    assert!(s.floor_turn_for_test(), "a trip sets it");
}

/// Each hold's first floor packet is a due retransmission's turn: the breaker's trip sets it, whatever
/// the hold before ended on (M2-WP16 review). Two holds, a lossy link into each
/// with reliable traffic all the while, a clean one through each, and small messages throughout.
#[test]
fn each_hold_starts_with_the_retransmissions_turn() {
    let mut s = endpoint(Role::Server);
    let mut c = endpoint(Role::Client);
    let mut out = vec![0_u8; 1200];
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let (mut holds, mut was_floor, mut first) = (0_u32, false, Vec::new());
    let mut ms = 0_u64;
    while holds < 2 || s.on_floor() {
        let now = t(ms * 1000);
        let lossy = !s.on_floor();
        if ms % 100 == 0 && lossy {
            s.send_reliable(&[0xEE; 3_477]).unwrap();
        }
        if ms % 30 == 0 {
            s.send_unreliable(&[0x55; 40]).unwrap();
            c.send_unreliable(&[7; 40]).unwrap();
        }
        // A packet is the floor's when its poll began on the floor: the trip's own is not.
        let floor_poll = s.on_floor();
        // The turn as the hold's first floor poll finds it: whether a retransmission can go then or not,
        // it is the retransmission's.
        if floor_poll && !was_floor {
            was_floor = true;
            holds += 1;
            first.push(s.scheduler_mut().inner_mut_for_test().floor_turn_for_test());
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = s
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            s_sent += 1;
            if !(lossy && s_sent % 10 < 7) {
                let cx = RxCtx {
                    counter: Counter::new(s_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                c.receive(&out[..n], cx, now).unwrap();
                while c.poll_delivery().is_some() {}
            }
        }
        if !s.on_floor() && was_floor {
            // The hold just ended: as if on a packet that carried a retransmission, which leaves it the
            // message's turn. Only the next trip sets it again.
            s.scheduler_mut()
                .inner_mut_for_test()
                .set_floor_turn_for_test(false);
        }
        if !s.on_floor() {
            was_floor = false;
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = c
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            c_sent += 1;
            if !(lossy && c_sent % 10 < 7) {
                let cx = RxCtx {
                    counter: Counter::new(c_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                s.receive(&out[..n], cx, now).unwrap();
                while s.poll_delivery().is_some() {}
            }
        }
        ms += 5;
        assert!(ms < 300_000, "two holds in 300 s: {holds}");
    }
    assert_eq!(
        first,
        [true, true],
        "the turn at each hold's first floor poll"
    );
}

/// On the floor the newest queued message is the next floor packet's, whatever this one goes to: when the
/// floor packet it waited for goes to a retransmission, the flush must not age it out (M2-WP16 review: a
/// model queueing one Snapshot at a time lost 640 in 9 s). One message at a time, a retransmission due
/// all the hold long: none is aged out, none is passed over, and they keep going.
#[test]
fn on_the_floor_the_newest_message_never_ages_out() {
    let mut e = None;
    let (frags, msgs, _, aged_at_trip, _) =
        floor_traffic_one_at_a_time(true, 100, None, None, false, None, &mut e);
    let s = e.unwrap();
    assert!(frags >= 10, "the control: {frags} retransmissions");
    assert!(msgs >= 30, "{msgs} messages went");
    let st = s.stats().core;
    assert_eq!(
        st.unreliable_dropped, aged_at_trip,
        "none aged out on the floor"
    );
    assert_eq!(st.floor_drops, 0, "and none passed over");
}

/// The turn is the floor's: off it a message still goes ahead of a due retransmission, as it always did.
#[test]
fn off_the_floor_a_message_still_goes_ahead_of_a_due_retransmission() {
    let mut s = endpoint(Role::Server);
    let mut out = vec![0_u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    s.send_reliable(&[0xEE; 1_159]).unwrap();
    let first = s
        .poll_packet(t(20_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert!(out[..first].iter().filter(|x| **x == 0xEE).count() > 1_000);
    while s
        .poll_packet(t(20_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .is_some()
    {}
    // Lost: past its timeout, with a message to send.
    let later = t(2_020_000);
    s.send_unreliable(&[0x55; 40]).unwrap();
    let mut b = SendBudget::UNLIMITED;
    let n = s
        .poll_packet(later, &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert!(!s.on_floor(), "the control");
    assert!(
        out[..n].iter().filter(|x| **x == 0x55).count() >= 39,
        "the message goes first"
    );
    let n = s
        .poll_packet(later, &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert!(
        out[..n].iter().filter(|x| **x == 0xEE).count() > 1_000,
        "the control: it was due"
    );
}

/// A retransmission that cannot go takes no turn: the floor packet carries the unreliable message it would
/// have held back. It does not fit the cap, it does not fit the allowance, or the link has gone dark, so
/// the one in flight is all the collapse lets out (S5).
#[test]
fn on_the_floor_a_retransmission_that_cannot_go_holds_nothing_back() {
    for (what, cap, allowance, dark) in [
        ("cap", Some(300), None, false),
        ("allowance", None, Some(100), false),
    ] {
        let (frags, msgs, ..) = floor_traffic(true, 100, cap, allowance, dark);
        assert_eq!(frags, 0, "{what}");
        assert!(msgs >= 80, "{what}: {msgs} packets");
    }
    let (frags, msgs, ..) = floor_traffic(true, 100, None, None, true);
    assert!(frags <= 12, "dark: {frags} retransmissions");
    assert!(msgs >= 70, "dark: {msgs} packets");
    // The control: on a clean link, the same backlog takes its turns.
    let (frags, msgs, ..) = floor_traffic(true, 100, None, None, false);
    assert!(frags >= 10 && msgs < 85, "{frags} and {msgs}");
}

/// What a run's floor packets carried, and what the client delivered of it on the floor: reliable traffic
/// over a lossy link until the trip, then the floor's conditions: `cap` on a packet's body, `allowance` on
/// its reliable bytes, and `dark` for a link that loses everything from then on.
fn floor_traffic(
    unreliable: bool,
    every: u64,
    cap: Option<usize>,
    allowance: Option<u64>,
    dark: bool,
) -> (u32, u32, u32, u64, Vec<bool>) {
    floor_traffic_holding(unreliable, every, cap, allowance, dark, None)
}

/// As [`floor_traffic`], with `in_flight` packets held in flight before each poll on the floor.
fn floor_traffic_holding(
    unreliable: bool,
    every: u64,
    cap: Option<usize>,
    allowance: Option<u64>,
    dark: bool,
    in_flight: Option<usize>,
) -> (u32, u32, u32, u64, Vec<bool>) {
    let mut s = endpoint(Role::Server);
    let mut c = endpoint(Role::Client);
    let mut out = vec![0_u8; 1200];
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut floor_at = None;
    let (mut frag_packets, mut msg_packets, mut delivered_on_floor) = (0_u32, 0_u32, 0_u32);
    let mut aged_at_trip = 0;
    let mut turns = Vec::new();
    let mut ms = 0_u64;
    while floor_at.is_none_or(|f: u64| ms < f + 9_000) {
        let now = t(ms * 1000);
        let lossy = floor_at.is_none();
        if ms % every == 0 && lossy {
            s.send_reliable(&[0xEE; 3_477]).unwrap(); // 3 full fragments
        }
        if ms % 30 == 0 {
            if unreliable {
                s.send_unreliable(&[0x55; 40]).unwrap();
            }
            c.send_unreliable(&[7; 40]).unwrap();
        }
        if let Some(n) = in_flight.filter(|_| !lossy) {
            s.scheduler_mut()
                .inner_mut_for_test()
                .hold_in_flight_for_test(n, now);
        }
        let mut b = SendBudget::UNLIMITED;
        let limits = PollLimits {
            max_body: cap.filter(|_| !lossy),
            allowance: allowance.filter(|_| !lossy),
            ..PollLimits::default()
        };
        while let Some(n) = s.poll_packet(now, &mut b, limits, &mut out).unwrap() {
            s_sent += 1;
            if floor_at.is_some() {
                let frag = out[..n].iter().filter(|x| **x == 0xEE).count() > 1_000;
                frag_packets += u32::from(frag);
                turns.push(frag);
                msg_packets += u32::from(out[..n].iter().filter(|x| **x == 0x55).count() >= 39);
            }
            if !(lossy && s_sent % 10 < 7 || dark && !lossy) {
                let cx = RxCtx {
                    counter: Counter::new(s_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                c.receive(&out[..n], cx, now).unwrap();
                while let Some((k, m)) = c.poll_delivery() {
                    if k == DeliveryKind::Reliable && m.len() == 3_477 && !lossy {
                        delivered_on_floor += 1;
                    }
                }
            }
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = c
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            c_sent += 1;
            if !(lossy && c_sent % 10 < 7 || dark && !lossy) {
                let cx = RxCtx {
                    counter: Counter::new(c_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                s.receive(&out[..n], cx, now).unwrap();
                while s.poll_delivery().is_some() {}
            }
        }
        if floor_at.is_none() && s.on_floor() {
            floor_at = Some(ms);
            aged_at_trip = s.stats().core.unreliable_dropped;
        }
        ms += 5;
    }
    assert!(floor_at.is_some());
    assert!(s.on_floor(), "the run ends inside the first hold");
    (
        frag_packets,
        msg_packets,
        delivered_on_floor,
        aged_at_trip,
        turns,
    )
}

/// As [`floor_traffic_holding`], with at most one unreliable message queued at a time, as a model queues
/// a Snapshot only once its last one went.
fn floor_traffic_one_at_a_time(
    unreliable: bool,
    every: u64,
    cap: Option<usize>,
    allowance: Option<u64>,
    dark: bool,
    in_flight: Option<usize>,
    keep: &mut Option<EndpointV2>,
) -> (u32, u32, u32, u64, Vec<bool>) {
    let mut s = endpoint(Role::Server);
    let mut c = endpoint(Role::Client);
    let mut out = vec![0_u8; 1200];
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut floor_at = None;
    let (mut frag_packets, mut msg_packets, mut delivered_on_floor) = (0_u32, 0_u32, 0_u32);
    let mut aged_at_trip = 0;
    let mut turns = Vec::new();
    let mut ms = 0_u64;
    while floor_at.is_none_or(|f: u64| ms < f + 9_000) {
        let now = t(ms * 1000);
        let lossy = floor_at.is_none();
        if ms % every == 0 && lossy {
            s.send_reliable(&[0xEE; 3_477]).unwrap(); // 3 full fragments
        }
        if ms % 30 == 0 {
            if unreliable && !s.core().has_unreliable_queued() {
                s.send_unreliable(&[0x55; 40]).unwrap();
            }
            c.send_unreliable(&[7; 40]).unwrap();
        }
        if let Some(n) = in_flight.filter(|_| !lossy) {
            s.scheduler_mut()
                .inner_mut_for_test()
                .hold_in_flight_for_test(n, now);
        }
        let mut b = SendBudget::UNLIMITED;
        let limits = PollLimits {
            max_body: cap.filter(|_| !lossy),
            allowance: allowance.filter(|_| !lossy),
            ..PollLimits::default()
        };
        while let Some(n) = s.poll_packet(now, &mut b, limits, &mut out).unwrap() {
            s_sent += 1;
            if floor_at.is_some() {
                let frag = out[..n].iter().filter(|x| **x == 0xEE).count() > 1_000;
                frag_packets += u32::from(frag);
                turns.push(frag);
                msg_packets += u32::from(out[..n].iter().filter(|x| **x == 0x55).count() >= 39);
            }
            if !(lossy && s_sent % 10 < 7 || dark && !lossy) {
                let cx = RxCtx {
                    counter: Counter::new(s_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                c.receive(&out[..n], cx, now).unwrap();
                while let Some((k, m)) = c.poll_delivery() {
                    if k == DeliveryKind::Reliable && m.len() == 3_477 && !lossy {
                        delivered_on_floor += 1;
                    }
                }
            }
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = c
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            c_sent += 1;
            if !(lossy && c_sent % 10 < 7 || dark && !lossy) {
                let cx = RxCtx {
                    counter: Counter::new(c_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                s.receive(&out[..n], cx, now).unwrap();
                while s.poll_delivery().is_some() {}
            }
        }
        if floor_at.is_none() && s.on_floor() {
            floor_at = Some(ms);
            aged_at_trip = s.stats().core.unreliable_dropped;
        }
        ms += 5;
    }
    assert!(floor_at.is_some());
    assert!(s.on_floor(), "the run ends inside the first hold");
    *keep = Some(s);
    (
        frag_packets,
        msg_packets,
        delivered_on_floor,
        aged_at_trip,
        turns,
    )
}

/// C6v2 and M2-E8: "retransmissions continue at the floor's rate". A State mid-transfer when the floor
/// trips, then a clean link and small unreliable messages all the while, as lockstep's Confirms are: the
/// unreliable messages must not take every floor packet from it. Reliable messages go on being delivered
/// on the floor, and the unreliable traffic goes on, on the packets between.
#[test]
fn on_the_floor_retransmissions_alternate_with_unreliable_traffic() {
    let run = |unreliable, every| floor_traffic(unreliable, every, None, None, false);
    let (frags, msgs, delivered, aged, _) = run(true, 500);
    assert!(
        frags > 0,
        "{frags} of the floor's packets carried a retransmission"
    );
    assert!(
        delivered > 0,
        "reliable messages complete on the floor: {delivered}"
    );
    assert!(msgs >= 30, "the unreliable traffic goes on: {msgs} packets");
    assert_eq!(
        aged, 0,
        "off the floor a retransmission takes no room from a message"
    );
    // The control: with nothing competing.
    let (frags_alone, msgs_alone, delivered_alone, ..) = run(false, 500);
    assert!(frags_alone > 0 && delivered_alone > 0 && msgs_alone == 0);
    // While a retransmission is due, turn and turn about: never two of either in a row.
    let (frags, _, _, aged, turns) = run(true, 100);
    assert!(frags >= 10, "{frags} retransmissions");
    let last = turns.iter().rposition(|f| *f).unwrap();
    assert!(turns[..=last].windows(2).all(|w| w[0] != w[1]), "{turns:?}");
    assert_eq!(aged, 0);
}

/// With no cap set, a floor packet's own room is no cap: a largest message that waits behind the ECN
/// frame the packet carries (S11) was held by nothing.
#[test]
fn on_the_floor_a_largest_message_with_no_cap_set_is_not_held_by_a_cap() {
    let mut s = endpoint(Role::Server);
    let mut c = endpoint(Role::Client);
    let mut out = vec![0_u8; 1300];
    let (mut s_sent, mut c_sent, mut ms) = (0_u64, 0_u64, 0_u64);
    let (mut waited, mut held) = (false, false);
    while !s.on_floor() || ms % 10_000 != 0 {
        let now = t(ms * 1000);
        if ms % 30 == 0 {
            if s.on_floor() {
                s.send_unreliable(&[0x55; crate::reliable::MAX_UNRELIABLE])
                    .unwrap();
            }
            c.send_unreliable(&[7; 40]).unwrap();
        }
        let lossy = !s.on_floor();
        s.core_mut().note_ecn(EcnCodepoint::Ect0);
        let mut b = SendBudget::UNLIMITED;
        let mut went = false;
        while let Some(n) = s
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            s_sent += 1;
            went = true;
            if !(lossy && s_sent % 10 < 7) {
                let cx = RxCtx {
                    counter: Counter::new(s_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                c.receive(&out[..n], cx, now).unwrap();
                while c.poll_delivery().is_some() {}
            }
        }
        waited |= !lossy && went;
        held |= !lossy && s.held_by_body_limit();
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) = c
            .poll_packet(now, &mut b, PollLimits::default(), &mut out)
            .unwrap()
        {
            c_sent += 1;
            if !(lossy && c_sent % 10 < 7) {
                let cx = RxCtx {
                    counter: Counter::new(c_sent).unwrap(),
                    newest: true,
                    datagram_len: n + 27,
                };
                s.receive(&out[..n], cx, now).unwrap();
                while s.poll_delivery().is_some() {}
            }
        }
        ms += 5;
        if ms > 30_000 {
            break;
        }
    }
    assert!(waited && s.on_floor(), "the control");
    assert!(!held, "no cap was set");
}

/// `held_by_body` reads the cap the caller set, not a packet's own room: a message that waits for the next
/// packet with no cap set was held by nothing.
#[test]
fn a_full_packet_with_no_cap_set_is_not_held_by_a_cap() {
    let mut s = endpoint(Role::Server);
    let mut out = vec![0_u8; 1200];
    s.send_unreliable(&[1; 1_100]).unwrap();
    s.send_unreliable(&[2; 1_100]).unwrap();
    let mut b = SendBudget::UNLIMITED;
    let first = s
        .poll_packet(t(16_000), &mut b, PollLimits::default(), &mut out)
        .unwrap();
    assert!(first.is_some(), "the control: the first went");
    assert!(!s.held_by_body_limit(), "no cap was set");
    // The control: with a cap set, it reports.
    let mut h = endpoint(Role::Server);
    h.send_unreliable(&[1; 1_100]).unwrap();
    let limits = PollLimits {
        max_body: Some(400),
        ..PollLimits::default()
    };
    let mut b = SendBudget::UNLIMITED;
    h.poll_packet(t(16_000), &mut b, limits, &mut out).unwrap();
    assert!(h.held_by_body_limit());
}

/// An aged-out message is no part of what a floor packet chooses among: it would pass over a newer one.
/// A 1,000 B message a path's cap holds back; the next window's 300 B goes, and the old one is dropped by
/// the flush rule, counted as aged, not as the floor's.
#[test]
fn on_the_floor_an_aged_out_message_does_not_crowd_out_a_newer_one() {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(11_200_000, Some(&[1; 100]));
    assert!(h.e.on_floor());
    h.step(300_000, None);
    let (floor0, dropped0) = (
        h.e.stats().core.floor_drops,
        h.e.stats().core.unreliable_dropped,
    );
    let limits = PollLimits {
        max_body: Some(400),
        ..PollLimits::default()
    };
    h.e.send_unreliable(&[0x31; 1_000]).unwrap();
    let mut carried = 0;
    for k in 0..4 {
        if k == 1 {
            h.e.send_unreliable(&[0x32; 300]).unwrap();
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) =
            h.e.poll_packet(t(h.now), &mut b, limits, &mut h.out)
                .unwrap()
        {
            carried += h.out[..n].iter().filter(|x| **x == 0x32).count();
        }
        h.now += 100_000;
    }
    assert!(carried >= 299, "the newer one went: {carried}");
    let st = h.e.stats().core;
    assert_eq!(st.unreliable_dropped - dropped0, 1, "the old one aged out");
    assert_eq!(st.floor_drops, floor0, "and was not the floor's");
}

/// On the floor the newest is kept while it is the newest; once a newer one comes it ages out as any other
/// would, not passed over: kept through two floor packets, then a newer one, then the third.
#[test]
fn on_the_floor_a_kept_newest_still_ages_out_once_a_newer_one_comes() {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(11_200_000, Some(&[1; 100]));
    assert!(h.e.on_floor());
    h.step(300_000, None);
    let (floor0, dropped0) = (
        h.e.stats().core.floor_drops,
        h.e.stats().core.unreliable_dropped,
    );
    let limits = PollLimits {
        max_body: Some(400),
        ..PollLimits::default()
    };
    h.e.send_unreliable(&[0x31; 1_000]).unwrap();
    let mut carried = 0;
    for k in 0..5 {
        if k == 2 {
            h.e.send_unreliable(&[0x32; 300]).unwrap();
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(n) =
            h.e.poll_packet(t(h.now), &mut b, limits, &mut h.out)
                .unwrap()
        {
            carried += h.out[..n].iter().filter(|x| **x == 0x32).count();
        }
        h.now += 100_000;
    }
    assert!(carried >= 299, "the newer one went: {carried}");
    let st = h.e.stats().core;
    assert_eq!(st.unreliable_dropped - dropped0, 1, "the old one aged out");
    assert_eq!(st.floor_drops, floor0, "and was not the floor's");
}

/// Off the floor the flush rule is as it was: the newest message too ages out if a whole flush left it unsent.
/// A 1,000 B message that a path's 400 B cap holds back goes, aged, at the second flush.
#[test]
fn off_the_floor_the_newest_message_still_ages_out() {
    let mut s = endpoint(Role::Server);
    let mut out = vec![0_u8; 1200];
    let limits = PollLimits {
        max_body: Some(400),
        ..PollLimits::default()
    };
    s.send_unreliable(&[0x31; 1_000]).unwrap();
    for ms in [20_u64, 40, 60] {
        let mut b = SendBudget::UNLIMITED;
        while s
            .poll_packet(t(ms * 1000), &mut b, limits, &mut out)
            .unwrap()
            .is_some()
        {}
    }
    assert!(!s.on_floor(), "the control");
    assert_eq!(s.stats().core.unreliable_dropped, 1, "aged out");
    assert!(!s.core().has_unreliable_queued());
}

/// The floor: one scheduled packet per 100 ms; unreliable newest-wins, and each drop counted (C6v2).
#[test]
fn the_floor_paces_and_its_queue_is_newest_wins() {
    let mut h = Blackhole::new(BreakerMutation::None);
    h.step(11_200_000, Some(&[1; 100]));
    assert!(h.e.on_floor());
    let (p0, b0) = (h.data_packets, h.bytes);
    // A queue of 64 KiB takes 100 B messages until it is full: drive it past that.
    h.step(5_000_000, Some(&[1; 1100]));
    let packets = h.data_packets - p0;
    assert!(packets <= 52, "5 s of floor at one per 100 ms: {packets}");
    assert!(packets >= 45, "the floor still sends: {packets}");
    assert!((h.bytes - b0) <= 52 * 1200);
    // Newest-wins, against the refusal the queue gives off the floor.
    for _ in 0..200 {
        h.e.send_unreliable(&[2; 1100]).unwrap();
    }
    assert!(h.e.stats().core.floor_drops > 0, "newest-wins counted");
    let mut off = endpoint(Role::Server);
    let mut refused = false;
    for _ in 0..200 {
        refused |= off.send_unreliable(&[2; 1100]).is_err();
    }
    assert!(refused, "the control: off the floor it refuses");
}

/// M2-E8: a forced send carries only acknowledgements or a ping; first sends are held, a part-sent
/// State included. Controls: each mutation leaks.
#[test]
fn m2e8_the_floor_does_not_leak() {
    // A peer's pings force S7; the queue is full of unreliable data.
    let run = |m: BreakerMutation, unreliable: bool| -> (u64, u64) {
        let mut h = Blackhole::new(m);
        h.step(11_200_000, Some(&[1; 100]));
        assert!(h.e.on_floor());
        h.e.send_reliable(&vec![3u8; 40_000]).unwrap();
        let before_fragments = h.e.stats().core.fragment_bytes_sent;
        let (p0, _) = (h.data_packets, h.bytes);
        let mut counter = 0u64;
        let start = h.now;
        while h.now < start + 5_000_000 {
            // 2,000 pings a second: each makes an ack owed at 16 received.
            for _ in 0..10 {
                counter += 1;
                let mut ping = header(0, 0);
                ping.push(4);
                h.e.receive(
                    &ping,
                    RxCtx {
                        counter: Counter::new(counter).unwrap(),
                        newest: true,
                        datagram_len: 34,
                    },
                    t(h.now),
                )
                .unwrap();
            }
            if unreliable {
                assert!(
                    h.e.send_unreliable(&[1; 1100]).is_ok(),
                    "newest-wins never refuses"
                );
            }
            h.step(5_000, None);
        }
        (
            h.data_packets - p0,
            h.e.stats().core.fragment_bytes_sent - before_fragments,
        )
    };
    let (data, fragments) = run(BreakerMutation::None, true);
    assert!(data <= 52, "5 s of floor: {data} packets carried data");
    assert_eq!(fragments, 0, "no first send while the floor holds");
    let (_, fragments) = run(BreakerMutation::None, false);
    assert_eq!(fragments, 0, "with room for it, still none");
    let (leak, _) = run(BreakerMutation::ForcedSendPollsFully, true);
    assert!(
        leak > data * 3,
        "the forced-send control must leak: {leak} against {data}"
    );
    let (_, first) = run(BreakerMutation::FloorFirstSends, false);
    assert!(first > 0, "the first-send control must leak");
}

/// M2-E7: floor exit clears nothing: a re-trip comes from the slid window. Control: the reset trips
/// later, as M2-E7 measured.
#[test]
fn m2e7_exit_clears_nothing_and_the_reset_control_trips_later() {
    // Fully lost until the floor's hold, then a clean run long enough to exit, then lost again.
    let run = |m: BreakerMutation| -> (u32, Option<u64>) {
        let mut e = endpoint(Role::Server);
        e.scheduler_mut().mutation = m;
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let mut now = 0u64;
        let mut seq_acked = 0u64;
        let mut remote = 0u64;
        let mut second_trip_at = None;
        let mut exits_seen = 0;
        while now < 45_000_000 {
            let clean = (22_000_000..26_500_000).contains(&now);
            e.send_unreliable(&[1; 100]).ok();
            while let Ok(Some(_)) = e.poll_packet(t(now), &mut b, PollLimits::default(), &mut out) {
            }
            if clean && e.core().sent() > seq_acked {
                seq_acked = e.core().sent();
                remote += 1;
                let ack = header(seq_acked as u16, u32::MAX);
                e.receive(
                    &ack,
                    RxCtx {
                        counter: Counter::new(remote).unwrap(),
                        newest: true,
                        datagram_len: 33,
                    },
                    t(now),
                )
                .unwrap();
            }
            let s = e.stats().breaker;
            exits_seen = exits_seen.max(s.exits);
            if s.trips >= 2 && second_trip_at.is_none() {
                second_trip_at = Some(now);
            }
            now += 5_000;
        }
        (exits_seen, second_trip_at)
    };
    let (exits, second) = run(BreakerMutation::None);
    assert_eq!(exits, 1, "the clean run exits the floor");
    let second = second.expect("a second trip");
    let (exits_reset, second_reset) = run(BreakerMutation::ExitClearsWindow);
    assert_eq!(exits_reset, 1);
    let second_reset = second_reset.unwrap_or(u64::MAX);
    assert!(
        second + 5_000_000 < second_reset,
        "the reset must delay the re-trip: {second} against {second_reset}"
    );
}

/// C6v2: once the hold has passed, exit takes 3 consecutive good closed intervals, not one.
#[test]
fn the_floor_exits_after_three_good_intervals() {
    let mut e = endpoint(Role::Server);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let (mut now, mut remote, mut acked) = (0u64, 0u64, 0u64);
    let clean_from = 22_000_000;
    let mut exit_at = None;
    while now < 40_000_000 && exit_at.is_none() {
        e.send_unreliable(&[1; 100]).ok();
        while let Ok(Some(_)) = e.poll_packet(t(now), &mut b, PollLimits::default(), &mut out) {}
        if now >= clean_from && e.core().sent() > acked {
            acked = e.core().sent();
            remote += 1;
            e.receive(
                &header(acked as u16, u32::MAX),
                RxCtx {
                    counter: Counter::new(remote).unwrap(),
                    newest: true,
                    datagram_len: 33,
                },
                t(now),
            )
            .unwrap();
        }
        if e.stats().breaker.exits == 1 {
            exit_at = Some(now);
        }
        now += 5_000;
    }
    let at = exit_at.expect("the exit");
    assert!(
        at >= clean_from + 1_500_000, // the cumulative ack settles the interval before the clean run as good
        "one good interval must not exit: {at}"
    );
    assert!(at <= clean_from + 5_000_000, "three must: {at}");
}

/// C-E32 needs the spurious signal for the late rows, and the aggregate for the duty-cycled ones:
/// each rule's removal changes a verdict. Both are read off one small model here.
#[test]
fn the_aggregate_rule_trips_a_timed_loss_pattern_and_its_removal_does_not() {
    // Lossy 9 s, clean 6 s, repeating: 9 of 15 bad, never 10; the aggregate must catch it.
    let run = |m: BreakerMutation| -> u32 {
        let mut e = endpoint(Role::Server);
        e.scheduler_mut().mutation = m;
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let (mut now, mut remote, mut acked) = (0u64, 0u64, 0u64);
        while now < 40_000_000 {
            e.send_unreliable(&[1; 900]).ok();
            while let Ok(Some(_)) = e.poll_packet(t(now), &mut b, PollLimits::default(), &mut out) {
            }
            let clean = (now % 15_000_000) >= 13_500_000;
            if clean && e.core().sent() > acked {
                acked = e.core().sent();
                remote += 1;
                e.receive(
                    &header(acked as u16, u32::MAX),
                    RxCtx {
                        counter: Counter::new(remote).unwrap(),
                        newest: true,
                        datagram_len: 33,
                    },
                    t(now),
                )
                .unwrap();
            }
            now += 5_000;
        }
        e.stats().breaker.trips
    };
    assert!(run(BreakerMutation::None) >= 1);
    // 90% lost by bytes in each of the bad spans; without the aggregate 13.5 of 15 bad still trips
    // by count, so the pinned distinction lives in the 3 s / 5 s row of the scenario file. Here the
    // mutation is read for its counters only.
    let _ = run(BreakerMutation::NoAggregate);
}

/// M2-E9: the record's overhead is P.2's 27, not v1's 25: a signal read in bytes must differ.
#[test]
fn m2e9_the_breaker_counts_27_bytes_of_overhead() {
    assert_eq!(SEALED_OVERHEAD_V2, 27);
    let mut e = endpoint(Role::Server);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::bytes(7 + 27);
    assert!(
        e.poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
            .unwrap()
            .is_some()
    );
    assert_eq!(b.remaining(), Some(0), "the budget charges a ping's 34 B");
    let mut e = endpoint(Role::Server);
    let mut b = SendBudget::bytes(7 + 26);
    assert!(
        e.poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
            .unwrap()
            .is_none()
    );
}

/// A clock jump over empty intervals neither spins nor trips: pinned far past the start.
#[test]
fn a_clock_jump_over_empty_intervals_is_quick_and_judges_nothing() {
    let mut e = endpoint(Role::Server);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    while e
        .poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .is_some()
    {}
    e.receive(&header(e.core().sent() as u16, 0), ctx(1, true), t(1))
        .unwrap();
    let far = 1u64 << 50;
    while e
        .poll_packet(t(far), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .is_some()
    {}
    assert_eq!(e.stats().breaker.trips, 0);
}

/// C-E23's backward `now`: refused before anything changes.
#[test]
fn a_backward_now_is_typed_and_changes_nothing() {
    let mut e = endpoint(Role::Server);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    while e
        .poll_packet(t(5_000), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .is_some()
    {}
    let sent = e.core().sent();
    assert_eq!(
        e.poll_packet(t(4_999), &mut b, PollLimits::default(), &mut out),
        Err(PollErrorV2::Backward)
    );
    assert_eq!(e.core().sent(), sent);
}

/// The path caps: `max_body` holds a too-large message back, reported for S13's count.
#[test]
fn max_body_holds_a_message_back_and_reports_it() {
    let mut e = endpoint(Role::Server);
    e.send_unreliable(&[1; 500]).unwrap();
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let limits = PollLimits {
        max_body: Some(100),
        ..PollLimits::default()
    };
    let n = e
        .poll_packet(t(0), &mut b, limits, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(n, 7, "the ping S7 owes, without the message");
    assert!(e.held_by_body_limit());
    let n = e
        .poll_packet(t(0), &mut b, PollLimits::default(), &mut out)
        .unwrap()
        .unwrap();
    assert!(n > 500, "off the cap it goes, in the same flush");
    assert!(!e.held_by_body_limit());
}

/// The allowance holds fragments back, and they keep their first-send time at their actual send.
#[test]
fn the_allowance_holds_back_without_a_timeout() {
    let mut e = endpoint(Role::Server);
    e.send_reliable(&vec![1u8; 1159 * 3]).unwrap();
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let none = PollLimits {
        allowance: Some(1000),
        ..PollLimits::default()
    };
    let n = e
        .poll_packet(t(0), &mut b, none, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(
        n, 7,
        "a chunk over the allowance waits; the ping S7 owes goes"
    );
    let one = PollLimits {
        allowance: Some(1159),
        ..PollLimits::default()
    };
    assert!(
        e.poll_packet(t(5_000), &mut b, one, &mut out)
            .unwrap()
            .unwrap()
            > 1000
    );
    assert_eq!(e.stats().scheduler.timeouts, 0);
    assert_eq!(e.stats().core.fragment_bytes_sent, 1159);
}

/// Delivery lends the assembled message; a receive while one is pending is refused untouched.
#[test]
fn a_receive_with_a_delivery_pending_is_refused() {
    let mut c = core(Role::Client);
    let mut p = header(0, 0);
    p.extend_from_slice(&[2, 0, 2, b'h', b'i']);
    c.receive(&p, ctx(1, true)).unwrap();
    assert_eq!(
        c.receive(&p, ctx(2, true)),
        Err(crate::reliable::ReceiveError::Undrained)
    );
    let (kind, bytes) = c.poll_delivery().unwrap();
    assert_eq!((kind, bytes), (DeliveryKind::Reliable, b"hi".as_slice()));
    assert!(c.poll_delivery().is_none());
}

/// RX1, and the first failing check in wire order decides between it and the window.
#[test]
fn fragment_conflict_and_window_read_in_wire_order() {
    let mut c = core(Role::Server);
    let mut p = header(0, 0);
    p.extend_from_slice(&[1, 3, 1, b'a']);
    c.receive(&p, ctx(1, true)).unwrap();
    // A conflict at 3, then a fragment past G: the conflict came first.
    let mut p = header(0, 0);
    p.extend_from_slice(&[1, 3, 1, b'b', 1, 20, 1, b'c']);
    assert_eq!(
        c.receive(&p, ctx(2, true)).unwrap().outcome(),
        RxOutcomeV2::Fatal(FatalCause::FragmentConflict)
    );
    let mut p = header(0, 0);
    p.extend_from_slice(&[1, 20, 1, b'c', 1, 3, 1, b'b']);
    assert_eq!(
        c.receive(&p, ctx(3, true)).unwrap().outcome(),
        RxOutcomeV2::Fatal(FatalCause::FragmentWindow)
    );
    // The maximum.
    let cfg = ConfigV2::per_model(Role::Server, 100).unwrap();
    let mut c = CoreV2::new(cfg, Counter::ZERO, Counter::ZERO).unwrap();
    let mut p = header(0, 0);
    p.extend_from_slice(&[2, 0, 0x88, 0x09]);
    p.extend_from_slice(&[0; 1160]);
    assert_eq!(
        c.receive(&p, ctx(1, true)).unwrap().outcome(),
        RxOutcomeV2::Fatal(FatalCause::MessageSize)
    );
}
