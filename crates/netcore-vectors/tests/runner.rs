//! The C8 vector runner over the hand-written samples and, once WP7 lands them, the
//! committed `vectors/v1` (CONTRACTS.md C8; SPEC M1 exit 1).
//!
//! Two flags record what has landed on this branch. Each has a guard test that fails when
//! the flag is stale, so landing the engine or the vectors cannot leave a category
//! silently unrun: flip the flag in the commit that merges the change, as the guard's
//! message says.

mod support;

use std::panic;

use netcore_difftest::engine::{
    ConnOutput, ConnTrace, DeliveryKind, EngineError, ReceiverResult, ReceiverTrace, ReplayOp,
    RxOutcome,
};
use netcore_proto::replay::Window;
use netcore_vectors::VectorError;
use support::run::{Report, Traces, run_dir, run_jsonl};
use support::traces::{Engine, Wp10};
use support::{TRACE_ENGINE_LANDED, VECTORS_V1_LANDED};

fn traces() -> Traces<'static> {
    if TRACE_ENGINE_LANDED {
        Traces::Run(&Wp10)
    } else {
        Traces::Defer
    }
}

fn assert_clean(what: &str, report: &Report) {
    assert!(
        report.findings.is_empty(),
        "{what}: {} finding(s)\n{}",
        report.findings.len(),
        report.render()
    );
}

#[test]
fn trace_engine_flag_is_current() {
    // The stub's `todo!()` panics; WP10's engine returns. Silence the expected panic.
    let hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let landed = panic::catch_unwind(|| netcore_difftest::engine::run_replay_ops(&[])).is_ok();
    panic::set_hook(hook);
    assert_eq!(
        landed,
        TRACE_ENGINE_LANDED,
        "WP10's trace engine has {}landed: set TRACE_ENGINE_LANDED = {landed} in tests/support/mod.rs",
        if landed { "" } else { "not " }
    );
}

#[test]
fn vectors_flag_is_current() {
    let present = support::vectors_dir().join("manifest.json").is_file();
    assert_eq!(
        present,
        VECTORS_V1_LANDED,
        "vectors/v1/manifest.json is {}present: set VECTORS_V1_LANDED = {present} in tests/support/mod.rs",
        if present { "" } else { "not " }
    );
}

#[test]
fn samples_pass() {
    let report = run_dir(&support::samples_dir(), traces());
    println!("{}", report.render());
    assert_clean("samples", &report);
    // Every category with a Rust implementation on this branch was really compared, so a
    // dispatcher that silently stopped comparing cannot pass.
    for cat in [
        "varint",
        "primitives",
        "aead",
        "seq_diff",
        "sealed_header",
        "seal_packet",
        "connect_request",
        "token",
        "client_token",
        "reliable_packet",
        "runs",
        "fx",
        "rng",
        "fnv",
        "arena_input",
        "arena_state",
        "arena_hash",
        "arena_world",
        "lockstep_state",
        "lockstep_inputs",
        "lockstep_confirm",
        "lockstep_commit",
        "replication_welcome",
        "replication_input",
        "replication_snapshot",
        "replication_apply",
        "replication_server",
    ] {
        assert!(
            report.checked.get(cat).is_some_and(|n| *n > 0),
            "{cat} compared nothing\n{}",
            report.render()
        );
    }
    if TRACE_ENGINE_LANDED {
        assert!(
            report
                .deferred
                .keys()
                .all(|c| !support::traces::is_trace(c))
        );
    }
}

#[test]
fn vectors_v1_pass() {
    if !VECTORS_V1_LANDED {
        // `vectors_flag_is_current` holds this branch to the flag.
        return;
    }
    let report = run_dir(&support::vectors_dir(), traces());
    println!("{}", report.render());
    assert_clean("vectors/v1", &report);
}

/// Runs one category's JSONL text on `engine` (or deferring traces).
fn run_text(cat: &str, text: &str, traces: Traces<'_>) -> Report {
    let mut report = Report::default();
    let n = run_jsonl(cat, text.as_bytes(), traces, &mut report);
    assert!(n.is_some(), "{}", report.render());
    report
}

fn only_finding(report: &Report) -> &netcore_vectors::Finding {
    assert_eq!(report.findings.len(), 1, "{}", report.render());
    &report.findings[0]
}

#[test]
fn a_wrong_output_is_located_by_category_case_and_field() {
    let r = run_text(
        "varint",
        "{\"case\":\"v\",\"in\":{\"op\":\"var_u\",\"bytes\":\"8001\"},\"out\":{\"value\":129,\"consumed\":2}}\n",
        Traces::Defer,
    );
    let f = only_finding(&r);
    assert_eq!(
        (
            f.category.as_str(),
            f.case.as_str(),
            f.field.as_str(),
            f.error
        ),
        ("varint", "v", "out.value", VectorError::Mismatch)
    );
}

#[test]
fn a_reject_compares_only_the_verdict() {
    // The record expects an output where Rust rejects, and the reverse.
    let r = run_text(
        "varint",
        concat!(
            "{\"case\":\"a\",\"in\":{\"op\":\"var_u\",\"bytes\":\"80\"},\"out\":{\"value\":0,\"consumed\":1}}\n",
            "{\"case\":\"b\",\"in\":{\"op\":\"var_u\",\"bytes\":\"00\"},\"out\":\"reject\"}\n",
            "{\"case\":\"c\",\"in\":{\"op\":\"var_u\",\"bytes\":\"80\"},\"out\":\"reject\"}\n",
        ),
        Traces::Defer,
    );
    assert_eq!(r.findings.len(), 2, "{}", r.render());
    assert!(
        r.findings
            .iter()
            .all(|f| f.error == VectorError::Mismatch && f.field == "out")
    );
    assert_eq!(r.checked.get("varint"), Some(&1));
}

#[test]
fn strict_reading_refuses_unknown_and_misplaced_fields() {
    let cases = [
        // `max` belongs to var_bytes only.
        (
            "primitives",
            "{\"case\":\"x\",\"in\":{\"kind\":\"u8\",\"max\":1,\"bytes\":\"00\"},\"out\":\"reject\"}",
            VectorError::UnknownField,
            "in.max",
        ),
        (
            "varint",
            "{\"case\":\"x\",\"in\":{\"op\":\"var_u\",\"bytes\":\"0A\"},\"out\":\"reject\"}",
            VectorError::BadHex,
            "in.bytes",
        ),
        (
            "varint",
            "{\"case\":\"x\",\"in\":{\"op\":\"var_w\",\"bytes\":\"00\"},\"out\":\"reject\"}",
            VectorError::UnknownEnum,
            "in.op",
        ),
        (
            "seq_diff",
            "{\"case\":\"x\",\"in\":{\"a\":65536,\"b\":0},\"out\":{\"d\":0}}",
            VectorError::OutOfRange,
            "in.a",
        ),
        (
            "seq_diff",
            "{\"case\":\"x\",\"in\":{\"a\":1.0,\"b\":0},\"out\":{\"d\":1}}",
            VectorError::WrongType,
            "in.a",
        ),
        (
            "sealed_header",
            "{\"case\":\"x\",\"in\":{},\"out\":\"reject\"}",
            VectorError::MissingField,
            "in.bytes",
        ),
        (
            "seal_packet",
            "{\"case\":\"x\",\"in\":{\"type\":3,\"protocolId\":1,\"counter\":\"01\",\"key\":\"\",\"plaintext\":\"\"},\"out\":\"reject\"}",
            VectorError::BadDecimal,
            "in.counter",
        ),
        (
            "seal_packet",
            "{\"case\":\"x\",\"in\":{\"type\":0,\"protocolId\":1,\"counter\":\"1\",\"key\":\"\",\"plaintext\":\"\"},\"out\":\"reject\"}",
            VectorError::OutOfRange,
            "in.type",
        ),
        (
            "varint",
            "{\"case\":\"x\",\"in\":{\"op\":\"var_u\",\"bytes\":\"00\"},\"out\":\"reject\",\"extra\":1}",
            VectorError::UnknownField,
            "extra",
        ),
        (
            "varint",
            "{\"case\":\"x\",\"in\":{\"op\":\"var_u\",\"bytes\":\"00\"},\"out\":5}",
            VectorError::WrongType,
            "out",
        ),
        (
            "varint",
            "{\"case\":\"x\",\"in\":{\"op\":\"var_u\",\"bytes\":\"00\"},\"out\":\"reject\",\"ts_only\":true}",
            VectorError::TsOnlyConstructible,
            "ts_only",
        ),
        (
            "fx",
            "{\"case\":\"x\",\"in\":{\"op\":\"add\",\"a\":1,\"b\":2},\"out\":\"fault\",\"ts_only\":true}",
            VectorError::TsOnlyConstructible,
            "in",
        ),
        (
            "fx",
            "{\"case\":\"x\",\"in\":{\"op\":\"neg\",\"a\":1,\"b\":2},\"out\":{\"r\":-1}}",
            VectorError::UnknownField,
            "in.b",
        ),
        (
            "rng",
            "{\"case\":\"x\",\"in\":{\"op\":\"int\",\"seed\":1,\"bound\":0,\"n\":1},\"out\":{\"values\":[0]}}",
            VectorError::OutOfRange,
            "in.bound",
        ),
        (
            "fx_digest",
            "{\"case\":\"x\",\"in\":{\"op\":\"neg\",\"domain\":\"sampled\"},\"out\":{\"sha256\":\"00\"}}",
            VectorError::BadHex,
            "out.sha256",
        ),
        (
            "fx_digest",
            "{\"case\":\"x\",\"in\":{\"op\":\"neg\",\"domain\":\"sampled\"},\"out\":{\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}}",
            VectorError::OutOfRange,
            "in.domain",
        ),
        (
            "receiver_trace",
            "{\"case\":\"x\",\"in\":{\"maxMessage\":1,\"events\":[{\"event\":\"tx\",\"plaintext\":\"\"}]},\"out\":\"reject\"}",
            VectorError::MissingField,
            "in.events[0].count",
        ),
        (
            "handshake_trace",
            "{\"case\":\"x\",\"in\":{\"maxTtl\":1,\"publicAddress\":\"00\",\"maxC2S\":1,\"tokens\":[],\"serverEntropy\":\"\",\"events\":[{\"target\":1,\"source\":0,\"unix\":\"0\",\"choice\":\"deliver\"}]},\"out\":\"reject\"}",
            VectorError::UnknownField,
            "in.events[0].unix",
        ),
    ];
    for (cat, line, error, field) in cases {
        let r = run_text(cat, &format!("{line}\n"), Traces::Defer);
        let f = only_finding(&r);
        assert_eq!((f.error, f.field.as_str()), (error, field), "{line}");
        assert_eq!(f.case, "x");
    }
}

#[test]
fn file_level_failures_are_typed() {
    let one = "{\"case\":\"a\",\"in\":{\"a\":1,\"b\":0},\"out\":{\"d\":1}}";
    for (text, error) in [
        (format!("{one}\r\n"), VectorError::BadLineEnding),
        (one.to_owned(), VectorError::BadLineEnding),
        (format!("{one}\n\n{one}\n"), VectorError::BadLineEnding),
        (format!("{one}\n{one}\n"), VectorError::DuplicateCase),
        ("{not json}\n".to_owned(), VectorError::Json),
        ("[1]\n".to_owned(), VectorError::NotObject),
    ] {
        let mut report = Report::default();
        run_jsonl("seq_diff", text.as_bytes(), Traces::Defer, &mut report);
        assert!(
            report.findings.iter().any(|f| f.error == error),
            "{text:?}: {}",
            report.render()
        );
    }
}

/// Copies the samples into a temp dir, applies `edit` to it, and runs it.
fn run_edited(tag: &str, edit: impl FnOnce(&std::path::Path)) -> Report {
    let dir = std::env::temp_dir().join(format!("netcore-vectors-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for e in std::fs::read_dir(support::samples_dir()).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
    edit(&dir);
    let report = run_dir(&dir, Traces::Defer);
    let _ = std::fs::remove_dir_all(&dir);
    report
}

#[test]
fn a_changed_file_fails_its_digest_and_count() {
    let report = run_edited("digest", |dir| {
        let p = dir.join("seq_diff.jsonl");
        let mut text = std::fs::read_to_string(&p).unwrap();
        text.push_str("{\"case\":\"extra\",\"in\":{\"a\":2,\"b\":0},\"out\":{\"d\":2}}\n");
        std::fs::write(&p, text).unwrap();
    });
    let errors: Vec<VectorError> = report.findings.iter().map(|f| f.error).collect();
    assert_eq!(
        errors,
        vec![VectorError::DigestMismatch, VectorError::CountMismatch],
        "{}",
        report.render()
    );
}

#[test]
fn the_manifest_is_held_to_the_c8_table() {
    let report = run_edited("manifest", |dir| {
        let p = dir.join("manifest.json");
        let text = std::fs::read_to_string(&p).unwrap();
        let text = text.replacen("\"min_count\": 64", "\"min_count\": 1", 1);
        let text = text.replacen("\"protocolId\": 1297088513", "\"protocolId\": 1", 1);
        std::fs::write(&p, text).unwrap();
    });
    let fields: Vec<(&str, VectorError)> = report
        .findings
        .iter()
        .map(|f| (f.field.as_str(), f.error))
        .collect();
    assert_eq!(
        fields,
        vec![
            ("protocolId", VectorError::ManifestDisagrees),
            ("min_count", VectorError::ManifestDisagrees)
        ],
        "{}",
        report.render()
    );
}

#[test]
fn a_missing_manifest_is_a_finding_not_a_panic() {
    let report = run_dir(&support::samples_dir().join("absent"), Traces::Defer);
    assert_eq!(only_finding(&report).error, VectorError::Io);
}

/// A scripted engine: replay ops run on the C5 window itself; receiver and connection
/// traces return fixed results. It tests the runner's reading, encoding and comparison of
/// the trace categories before WP10's engine lands; it is not a second engine.
struct Scripted {
    receiver: Result<Vec<ReceiverResult>, EngineError>,
}

impl Engine for Scripted {
    fn replay(&self, ops: &[ReplayOp]) -> Vec<bool> {
        let mut w = Window::new();
        ops.iter()
            .map(|op| match *op {
                ReplayOp::Check(c) => w.check(c),
                ReplayOp::Commit(c) => w.commit(c),
            })
            .collect()
    }
    fn receiver(&self, _: &ReceiverTrace) -> Result<Vec<ReceiverResult>, EngineError> {
        self.receiver.clone()
    }
    fn conn(&self, _: &ConnTrace) -> Result<ConnOutput, EngineError> {
        Err(EngineError::HarnessFailure)
    }
}

#[test]
fn trace_records_compare_through_an_engine() {
    let accept = |ack: u16, bits: u32, dl: Vec<(DeliveryKind, Vec<u8>)>| {
        ReceiverResult::Accept(RxOutcome {
            deliveries: dl,
            acknowledged: vec![],
            ack,
            ack_bits: bits,
        })
    };
    let engine = Scripted {
        receiver: Ok(vec![accept(
            1,
            0,
            vec![(DeliveryKind::Unreliable, b"hi".to_vec())],
        )]),
    };
    let line = "{\"case\":\"rx\",\"in\":{\"maxMessage\":1024,\"events\":[{\"event\":\"rx\",\"plaintext\":\"010000000000000000026869\"}]},\"out\":{\"results\":[{\"code\":\"accept\",\"deliveries\":[{\"kind\":\"unreliable\",\"bytes\":\"6869\"}],\"acknowledged\":[],\"ack\":1,\"ackBits\":0}]}}\n";
    let r = run_text("receiver_trace", line, Traces::Run(&engine));
    assert!(r.findings.is_empty(), "{}", r.render());
    assert_eq!(r.checked.get("receiver_trace"), Some(&1));

    // A differing delivery is located inside the results.
    let engine = Scripted {
        receiver: Ok(vec![accept(
            1,
            0,
            vec![(DeliveryKind::Reliable, b"hi".to_vec())],
        )]),
    };
    let r = run_text("receiver_trace", line, Traces::Run(&engine));
    assert_eq!(only_finding(&r).field, "out.results[0].deliveries[0].kind");

    // The engine's out-of-domain verdict is a reject; a harness failure is a finding.
    let reject = "{\"case\":\"rx\",\"in\":{\"maxMessage\":1,\"events\":[]},\"out\":\"reject\"}\n";
    let engine = Scripted {
        receiver: Err(EngineError::OutOfDomain),
    };
    assert!(
        run_text("receiver_trace", reject, Traces::Run(&engine))
            .findings
            .is_empty()
    );
    let engine = Scripted {
        receiver: Err(EngineError::HarnessFailure),
    };
    assert_eq!(
        only_finding(&run_text("receiver_trace", reject, Traces::Run(&engine))).error,
        VectorError::Engine
    );
}

#[test]
fn replay_samples_hold_on_the_c5_window() {
    // The replay samples' expected results, checked against the C5 window through the
    // scripted engine, so the samples are known-good before WP10's engine runs them.
    let engine = Scripted {
        receiver: Err(EngineError::HarnessFailure),
    };
    let text = std::fs::read_to_string(support::samples_dir().join("replay.jsonl")).unwrap();
    let r = run_text("replay", &text, Traces::Run(&engine));
    assert!(r.findings.is_empty(), "{}", r.render());
    assert_eq!(r.checked.get("replay"), Some(&2));
}

#[test]
fn trace_domain_rejects_need_no_engine() {
    // Outside a C9 domain is a reject decided while reading, before any engine runs.
    let engine = Scripted {
        receiver: Err(EngineError::HarnessFailure),
    };
    for (cat, file) in [
        ("handshake_trace", "handshake_trace.jsonl"),
        ("receiver_trace", "receiver_trace.jsonl"),
    ] {
        let text = std::fs::read_to_string(support::samples_dir().join(file)).unwrap();
        let rejects: String = text
            .lines()
            .filter(|l| l.contains("\"out\":\"reject\"") && !l.contains("rx-invalid-init"))
            .map(|l| format!("{l}\n"))
            .collect();
        let r = run_text(cat, &rejects, Traces::Run(&engine));
        assert!(r.findings.is_empty(), "{}", r.render());
        assert!(r.checked.get(cat).is_some_and(|n| *n >= 1));
    }
}

/// Review I (C5): C-E34 makes a commit trace's `now` a u32; the runner read it as a u64, so a
/// value past 2³² − 1 passed unread as out of its domain.
#[test]
fn a_commit_trace_now_past_u32_is_refused() {
    let record = |now: u64| {
        serde_json::json!({
            "playerCount": 1, "tickRate": 60, "seed": 1, "hashInterval": 30,
            "historyTicks": 1024, "maxLeadTicks": 120, "maxMessageBytes": 1100,
            "events": [{ "event": "update", "now": now }]
        })
    };
    let ok = support::categories::dispatch("lockstep_commit", &record(u64::from(u32::MAX)), false);
    assert!(matches!(ok, Some(Ok(_))), "{ok:?}");
    let r = support::categories::dispatch("lockstep_commit", &record(1 << 32), false);
    match r {
        Some(Err(e)) => {
            assert_eq!(e.error, VectorError::OutOfRange);
            assert_eq!(e.field, "in.events[0].now");
        }
        other => panic!("now = 2^32 was read: {other:?}"),
    }
}
