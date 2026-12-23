//! Seeded property tests of the Rust side (coding preferences › Verification): only typed
//! answers escape any target, the trace layouts round-trip, the engine is deterministic,
//! and every bound C9 states is a trace reject.

use netcore_difftest::canary::{self, Canary, OUTPUT_BYTE, VERDICT_BYTE};
use netcore_difftest::codec::{ParseError, PayloadReader};
use netcore_difftest::engine::{
    self, Choice, ConnEvent, ConnTrace, EngineError, InitState, KeyDir, ReceiverEvent,
    ReceiverTrace, TraceToken,
};
use netcore_difftest::generate::{self, Rng};
use netcore_difftest::traces::{self, Marks};
use netcore_difftest::{Class, Target, Verdict, harness, seeds};

const ITERATIONS: u64 = 3000;

#[test]
fn every_target_answers_only_accept_or_reject() {
    let seeds = seeds::all().expect("seeds build");
    for target in Target::ALL {
        let mut rng = Rng::new(0x5EED ^ u64::from(target.byte()));
        for i in 0..ITERATIONS {
            let data = if i % 4 == 0 {
                let n = rng.index(300);
                rng.bytes(n)
            } else {
                generate::input(&mut rng, target, &seeds)
            };
            let a = harness::answer(target, &data)
                .unwrap_or_else(|e| panic!("{target} input {data:02x?}: {e}"));
            match a.verdict.class {
                Class::Accept => {}
                Class::Reject => assert!(a.verdict.output.is_empty()),
                Class::OracleError => panic!("{target}: the Rust side answered oracle_error"),
            }
            assert!(a.planted.is_none(), "a normal build plants no canary");
        }
    }
}

#[test]
fn the_payload_reader_returns_only_its_typed_errors() {
    let mut rng = Rng::new(7);
    for _ in 0..20_000 {
        let n = rng.index(40);
        let data = rng.bytes(n);
        let mut p = PayloadReader::new(&data);
        loop {
            let r: Result<(), ParseError> = match rng.below(9) {
                0 => p.u8().map(drop),
                1 => p.u16().map(drop),
                2 => p.u64_below_2p53().map(drop),
                3 => p.bool().map(drop),
                4 => p.enum_u8(3).map(drop),
                5 => p.bytes().map(drop),
                6 => p.list_count(4).map(drop),
                7 => p.present().map(drop),
                _ => p.fixed::<12>().map(drop),
            };
            if r.is_err() || p.is_empty() {
                break;
            }
        }
    }
}

#[test]
fn trace_payloads_round_trip() {
    let seeds = seeds::all().expect("seeds build");
    let mut rng = Rng::new(11);
    let mut parsed = [0u32; 3];
    for _ in 0..ITERATIONS {
        let d = generate::input(&mut rng, Target::ReliableReceiverTrace, &seeds);
        if let Ok(t) = traces::parse_receiver_trace(&d) {
            parsed[0] += 1;
            assert_eq!(traces::encode_receiver_trace(&t).expect("encodes"), d);
        }
        let d = generate::input(&mut rng, Target::ConnTrace, &seeds);
        if let Ok(t) = traces::parse_conn_trace(&d) {
            parsed[1] += 1;
            assert_eq!(traces::encode_conn_trace(&t).expect("encodes"), d);
        }
        let d = generate::input(&mut rng, Target::ReplayOps, &seeds);
        if let Ok(ops) = traces::parse_replay_ops(&d) {
            parsed[2] += 1;
            assert_eq!(traces::encode_replay_ops(&ops), d);
        }
    }
    // The generators reach the parsers' accept side most of the time.
    assert!(
        parsed.iter().all(|n| u64::from(*n) > ITERATIONS / 2),
        "{parsed:?}"
    );
}

#[test]
fn the_engine_is_deterministic() {
    let seeds = seeds::all().expect("seeds build");
    let mut rng = Rng::new(13);
    for _ in 0..500 {
        let d = generate::input(&mut rng, Target::ConnTrace, &seeds);
        if let Ok(t) = traces::parse_conn_trace(&d) {
            assert_eq!(engine::run_conn_trace(&t), engine::run_conn_trace(&t));
        }
        let d = generate::input(&mut rng, Target::ReliableReceiverTrace, &seeds);
        if let Ok(t) = traces::parse_receiver_trace(&d) {
            assert_eq!(
                engine::run_receiver_trace(&t),
                engine::run_receiver_trace(&t)
            );
        }
    }
}

fn receiver(init: Option<InitState>, events: Vec<ReceiverEvent>) -> ReceiverTrace {
    ReceiverTrace {
        max_message: 1024,
        init,
        events,
    }
}

const INIT: InitState = InitState {
    n: 10,
    acked: 5,
    has_remote: true,
    remote_seq: 3,
    bits: 1,
    next_expected: 2,
};

#[test]
fn receiver_trace_domain() {
    let out = |t: &ReceiverTrace| engine::run_receiver_trace(t).map(|_| ());
    assert_eq!(out(&receiver(Some(INIT), vec![])), Ok(()));
    let mut over = receiver(None, vec![]);
    over.max_message = (1 << 20) + 1;
    assert_eq!(out(&over), Err(EngineError::OutOfDomain));
    over.max_message = 1 << 20;
    assert_eq!(out(&over), Ok(()));
    assert_eq!(
        out(&receiver(None, vec![ReceiverEvent::Tx { count: 0 }])),
        Err(EngineError::OutOfDomain)
    );
    let invalid = [
        InitState { acked: 11, ..INIT },
        InitState { n: 1 << 52, ..INIT },
        InitState {
            n: 40_000,
            acked: 40_000 - (1 << 15),
            ..INIT
        },
        InitState {
            next_expected: (1 << 32) + 1,
            ..INIT
        },
        InitState {
            has_remote: false,
            ..INIT
        },
        InitState {
            has_remote: false,
            remote_seq: 0,
            bits: 0,
            acked: 0,
            next_expected: 1,
            ..INIT
        },
    ];
    for init in invalid {
        assert_eq!(
            out(&receiver(Some(init), vec![])),
            Err(EngineError::OutOfDomain),
            "{init:?}"
        );
    }
    // n plus every tx count must stay below 2⁵³ (C9): judged before anything runs.
    let near = InitState {
        n: (1 << 52) - 1,
        acked: (1 << 52) - 1,
        ..INIT
    };
    assert_eq!(out(&receiver(Some(near), vec![])), Ok(()));
}

#[test]
fn receiver_trace_stops_at_the_first_fatal() {
    let r = engine::run_receiver_trace(&receiver(
        None,
        vec![
            ReceiverEvent::Tx { count: 32767 },
            ReceiverEvent::Tx { count: 1 },
            ReceiverEvent::Tx { count: 1 },
        ],
    ))
    .expect("runs");
    assert_eq!(r.len(), 2);
    assert_eq!(r.last(), Some(&engine::ReceiverResult::TxFatal));
}

fn token() -> TraceToken {
    TraceToken {
        client_id: 1,
        expires_at: 1_700_000_030,
        nonce: [1; 12],
        address: b"a".to_vec(),
        c2s_key: [2; 32],
        s2c_key: [3; 32],
        user_data: vec![],
        client_entropy: [4; 8],
    }
}

fn conn(tokens: usize, events: Vec<ConnEvent>) -> ConnTrace {
    ConnTrace {
        max_ttl: 30_000,
        public_address: b"a".to_vec(),
        max_c2s: 1 << 20,
        tokens: vec![token(); tokens],
        server_entropy: vec![0; 24 * tokens],
        events,
    }
}

fn event(target: u8, source: u8, unix: Option<u64>, choice: Choice) -> ConnEvent {
    ConnEvent {
        target,
        source,
        unix,
        choice,
    }
}

#[test]
fn conn_trace_domain() {
    let out = |t: &ConnTrace| engine::run_conn_trace(t).map(|_| ());
    assert_eq!(out(&conn(4, vec![])), Ok(()));
    let mut cases: Vec<ConnTrace> = Vec::new();
    cases.push(conn(0, vec![]));
    cases.push(conn(5, vec![]));
    let mut t = conn(1, vec![]);
    t.public_address = vec![];
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.public_address = vec![0; 257];
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.max_c2s = (1 << 20) + 1;
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.tokens[0].address = vec![];
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.tokens[0].address = vec![0; 257];
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.tokens[0].user_data = vec![0; 257];
    cases.push(t);
    let mut t = conn(1, vec![]);
    t.server_entropy = vec![0; 23];
    cases.push(t);
    cases.push(conn(1, vec![event(2, 0, None, Choice::Deliver)]));
    cases.push(conn(1, vec![event(0, 4, Some(0), Choice::Deliver)]));
    cases.push(conn(1, vec![event(0, 1, None, Choice::Deliver)]));
    cases.push(conn(1, vec![event(1, 0, Some(0), Choice::Deliver)]));
    cases.push(conn(1, vec![event(0, 1, Some(1 << 53), Choice::Deliver)]));
    cases.push(conn(
        1,
        vec![event(0, 1, Some(0), Choice::Disconnect { token: 1 })],
    ));
    cases.push(conn(
        2,
        vec![event(
            1,
            0,
            None,
            Choice::Seal {
                ty: 3,
                counter: 0,
                token: 2,
                key: KeyDir::C2s,
                plaintext: vec![],
            },
        )],
    ));
    for (i, t) in cases.iter().enumerate() {
        assert_eq!(out(t), Err(EngineError::OutOfDomain), "case {i}");
    }
    // The edges themselves are inside the domain.
    let mut t = conn(1, vec![event(0, 3, Some((1 << 53) - 1), Choice::Deliver)]);
    t.public_address = vec![0; 256];
    t.tokens[0].address = vec![0; 256];
    t.tokens[0].user_data = vec![0; 256];
    assert_eq!(out(&t), Ok(()));
}

#[test]
fn each_client_yields_its_connect_request_before_the_first_event() {
    let o = engine::run_conn_trace(&conn(3, vec![])).expect("runs");
    let senders: Vec<(u8, u8, u8)> = o
        .initial
        .iter()
        .map(|t| (t.sender, t.destination, t.datagram[0]))
        .collect();
    assert_eq!(senders, vec![(1, 0, 0), (2, 0, 0), (3, 0, 0)]);
    assert!(o.results.is_empty());
}

#[test]
fn choices_with_no_peer_transmit_deliver_nothing() {
    let o = engine::run_conn_trace(&conn(
        1,
        vec![
            event(1, 0, None, Choice::Deliver),
            event(1, 0, None, Choice::Replay { index: 9 }),
            event(
                1,
                0,
                None,
                Choice::Corrupt {
                    index: 0,
                    offset: 0,
                    xor: 1,
                },
            ),
        ],
    ))
    .expect("runs");
    assert!(
        o.results
            .iter()
            .all(|r| r.code == engine::ConnCode::NoDatagram)
    );
}

fn verdict(output: &[u8]) -> Verdict {
    Verdict::accept(output.to_vec())
}

#[test]
fn canary_planting_rules() {
    let marks = Marks {
        first_code: Some(1),
        last_field: Some(3),
    };
    let honest = verdict(&[9, 4, 7, 8]);
    // No canary byte: nothing planted.
    assert_eq!(canary::plant(Target::ConnTrace, &[0], &honest, marks), None);
    assert_eq!(canary::plant(Target::Varu, &[], &honest, marks), None);
    // Verdict canary, trace with an event: the first code XOR 1, verdict kept.
    let p = canary::plant(Target::ConnTrace, &[VERDICT_BYTE], &honest, marks).expect("planted");
    assert_eq!(
        (p.canary, p.verdict.clone()),
        (Canary::Verdict, verdict(&[9, 5, 7, 8]))
    );
    // A decoder, or a trace with no event: accept and reject swap.
    let p =
        canary::plant(Target::Varu, &[VERDICT_BYTE], &honest, Marks::default()).expect("planted");
    assert_eq!(p.verdict, Verdict::reject());
    let p =
        canary::plant(Target::Varu, &[VERDICT_BYTE], &Verdict::reject(), marks).expect("planted");
    assert_eq!(p.verdict.class, Class::Accept);
    // Output canary: the last non-code byte XOR 1, verdict and codes kept.
    let p = canary::plant(Target::ConnTrace, &[OUTPUT_BYTE], &honest, marks).expect("planted");
    assert_eq!(
        (p.canary, p.verdict),
        (Canary::Output, verdict(&[9, 4, 7, 9]))
    );
    // A reject, or an output with no such byte, is left alone.
    assert_eq!(
        canary::plant(Target::Varu, &[OUTPUT_BYTE], &Verdict::reject(), marks),
        None
    );
    assert_eq!(
        canary::plant(
            Target::ReliableReceiverTrace,
            &[OUTPUT_BYTE],
            &honest,
            Marks {
                first_code: Some(0),
                last_field: None,
            }
        ),
        None
    );
}

#[test]
fn unknown_target_bytes_reject() {
    assert_eq!(harness::answer_unknown_target(), Verdict::reject());
    // 0x0F is keyschedule's now (C9v2); 0x18 is reserved for x25519, which has no target while
    // suite 1 is gated.
    for b in [0x00, 0x18, 0xFF] {
        assert_eq!(Target::from_byte(b), None);
    }
    for t in Target::ALL {
        assert_eq!(Target::from_byte(t.byte()), Some(t));
        assert_eq!(Target::from_name(t.name()), Some(t));
    }
}

/// The trace endpoints take C-E15's smallest valid queue bounds (WP10-T1): a full handshake
/// reaches the server's connection, whose endpoint reserves at ChallengeResponse step 6, at
/// every client → server maximum edge, so no bound the engine picks is refused.
#[test]
fn trace_endpoints_take_the_smallest_valid_queue_bounds() {
    use netcore_proto::reliable::{self, ConfigError, ConfigParams};
    let unix = Some(1_700_000_000_000);
    for max_c2s in [0, 1, 16 * 1024, 1 << 20] {
        let mut t = conn(
            1,
            vec![
                event(0, 1, unix, Choice::Deliver),
                event(1, 0, None, Choice::Deliver),
                event(0, 1, unix, Choice::Deliver),
            ],
        );
        t.max_c2s = max_c2s;
        let o = engine::run_conn_trace(&t).expect("runs");
        let codes: Vec<_> = o.results.iter().map(|r| r.code).collect();
        assert_eq!(
            codes,
            vec![engine::ConnCode::Accept; 3],
            "max_c2s {max_c2s}"
        );
        let last = o.results.last().expect("three results");
        assert!(
            matches!(
                last.server.addresses[1],
                engine::AddressPhase::Connected { client_id: 1, .. }
            ),
            "max_c2s {max_c2s}: the server connection was built"
        );
    }
    // The bound is the floor: one byte less is C-E15's refusal (the control).
    let params = |reliable_queue_bytes| ConfigParams {
        max_send: engine::MAX_MESSAGE,
        max_receive: engine::MAX_MESSAGE,
        send_history: engine::RECEIVER_SEND_HISTORY,
        reliable_queue_bytes,
        unreliable_queue_bytes: engine::TRACE_UNRELIABLE_QUEUE_BYTES,
    };
    let floor = engine::trace_reliable_queue(engine::MAX_MESSAGE).expect("no overflow");
    assert_eq!(floor, engine::MAX_MESSAGE + 1);
    assert!(reliable::Config::new(params(floor)).is_ok());
    assert_eq!(
        reliable::Config::new(params(floor - 1)).err(),
        Some(ConfigError::QueueBelowMaxMessage)
    );
    assert_eq!(
        engine::trace_reliable_queue(u32::MAX),
        Err(EngineError::HarnessFailure)
    );
}
