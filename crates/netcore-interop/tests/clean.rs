//! The clean interop leg (CONTRACTS.md C10; SPEC M1 exit 2), on every push through
//! `ci.yml` › rust: each C10 pair over real UDP on IPv4 loopback, through the relay with no
//! impairment (so S1–S6 are asserted), with the negative cases. And the replay proof: a
//! failing run replays through the sans-IO endpoints from its call log.
//!
//! The TS pairs start node (`ts/src/conformance/interop/main.ts`); the job installs Node.

use std::path::{Path, PathBuf};

use netcore_interop::Failure;
use netcore_interop::InteropError;
use netcore_interop::driver::{Injection, Outcome, ServerOptions};
use netcore_interop::replay::{replay_client, replay_server};
use netcore_interop::run::{Impl, Leg, Pair, RunOptions, RunReport, remove_run_dir, run, run_dir};

fn base() -> PathBuf {
    std::env::temp_dir().join("netcore-interop-tests")
}

fn run_clean(pair: Pair, server: ServerOptions) -> RunReport {
    let dir = run_dir(&base(), pair, Leg::Clean);
    run(&RunOptions {
        pair,
        leg: Leg::Clean,
        dir,
        server,
    })
    .expect("the harness runs")
}

fn assert_passed(report: &RunReport) {
    assert!(
        report.passed(),
        "{}\n{:#?}\nlogs: {}",
        report.line(),
        report.failures(),
        report.dir.display()
    );
    assert!(report.relay.clean());
    assert!(report.negative.passed(), "{:?}", report.negative);
    assert_eq!(report.relay.blackout, None);
    // Every negative case reached the server and was judged (the control proves the
    // replies were observable at all).
    assert_eq!(report.negative.cases.len(), 5);
}

/// The Rust server judged the negative cases by the checks they target: three refused
/// tokens (steps 5–6) and one oversized datagram (rule 1).
fn assert_rust_server_refusals(report: &RunReport) {
    assert_eq!(
        report.server.counter("token_rejected"),
        Some(3),
        "{:?}",
        report.server
    );
    assert_eq!(
        report.server.counter("size_dropped"),
        Some(1),
        "{:?}",
        report.server
    );
    // C-E12's implausible-counter pool never binds for a conforming transcript.
    assert_eq!(
        report.server.counter("implausible_counter"),
        Some(0),
        "{:?}",
        report.server
    );
}

#[test]
fn rust_client_rust_server_clean_and_its_logs_replay() {
    let pair = Pair {
        client: Impl::Rust,
        server: Impl::Rust,
    };
    let report = run_clean(pair, ServerOptions::default());
    assert_passed(&report);
    assert_rust_server_refusals(&report);
    let dir = &report.dir;
    // A passing run replays line for line, to the same verdict.
    let client =
        replay_client(&dir.join("client.jsonl"), &dir.join("client.token")).expect("replays");
    assert_eq!(client, report.client);
    let server = replay_server(&dir.join("server.jsonl"), &dir.join("token.key")).expect("replays");
    assert_eq!(server, report.server);
    // Positive control: a log whose disposition was edited does not replay.
    let edited = dir.join("client-edited.jsonl");
    edit_first(
        &dir.join("client.jsonl"),
        &edited,
        "\"disposition\":\"accept\"",
        "\"disposition\":\"ignore\"",
    );
    match replay_client(&edited, &dir.join("client.token")) {
        Err(InteropError::ReplayDiverged { .. }) => {}
        other => panic!("an edited log replayed: {other:?}"),
    }
    remove_run_dir(dir).expect("removes");
}

#[test]
fn ts_client_rust_server_clean() {
    let report = run_clean(
        Pair {
            client: Impl::Ts,
            server: Impl::Rust,
        },
        ServerOptions::default(),
    );
    assert_passed(&report);
    assert_rust_server_refusals(&report);
    remove_run_dir(&report.dir).expect("removes");
}

#[test]
fn rust_client_ts_server_clean() {
    let report = run_clean(
        Pair {
            client: Impl::Rust,
            server: Impl::Ts,
        },
        ServerOptions::default(),
    );
    assert_passed(&report);
    remove_run_dir(&report.dir).expect("removes");
}

/// The brief's injected failure: the Rust server corrupts its echo of message 1, the
/// client fails the run with `echo_mismatch`, and both call logs replay through fresh
/// sans-IO endpoints to the very same outcomes, line for line.
#[test]
fn an_injected_failure_replays_from_the_call_log() {
    let report = run_clean(
        Pair {
            client: Impl::Rust,
            server: Impl::Rust,
        },
        ServerOptions {
            inject: Some(Injection::CorruptEcho(1)),
            ..ServerOptions::default()
        },
    );
    assert_eq!(
        report.client.failure(),
        Some(Failure::EchoMismatch),
        "{:?}",
        report.client
    );
    assert!(!report.passed());
    let dir = &report.dir;
    let client =
        replay_client(&dir.join("client.jsonl"), &dir.join("client.token")).expect("replays");
    assert_eq!(client, report.client);
    let Outcome::Fail { detail, .. } = &client else {
        panic!("the replay passed");
    };
    assert!(detail.starts_with("echo 1 "), "{detail}");
    let server = replay_server(&dir.join("server.jsonl"), &dir.join("token.key")).expect("replays");
    assert_eq!(server, report.server);
    remove_run_dir(dir).expect("removes");
}

/// Copies `from` to `to` with the first `find` replaced.
fn edit_first(from: &Path, to: &Path, find: &str, replace: &str) {
    let text = std::fs::read_to_string(from).expect("reads");
    assert!(text.contains(find), "nothing to edit");
    std::fs::write(to, text.replacen(find, replace, 1)).expect("writes");
}
