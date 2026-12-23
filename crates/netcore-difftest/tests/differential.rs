//! An in-gate differential run (SPEC §4.10): seeded, structure-aware inputs for every
//! target, answered by the Rust side and the TS oracle, must agree byte for byte. The
//! attended campaign and the nightly smoke run cargo-fuzz on Linux; this runs everywhere,
//! on every push. Needs Node, as tests/corpus.rs does.

use netcore_difftest::diff::{self, Divergence, hex_prefix};
use netcore_difftest::generate::{self, Rng};
use netcore_difftest::oracle::{Oracle, OracleCommand};
use netcore_difftest::{Class, Harness, Target, Verdict, harness, repo_root_at_run_time, seeds};

const PER_TARGET: u64 = 400;

fn oracle_of(harness: Harness) -> Oracle {
    let repo = repo_root_at_run_time().expect("cargo and nextest set CARGO_MANIFEST_DIR");
    Oracle::spawn(&OracleCommand::in_repo(&repo, harness)).expect("the TS oracle starts (Node 24+)")
}

fn oracle() -> Oracle {
    oracle_of(Harness::V2)
}

#[test]
fn generated_inputs_agree_with_ts() {
    let seeds = seeds::all().expect("seeds build");
    let mut oracle = oracle();
    let mut failures = Vec::new();
    for target in Target::ALL {
        let mut rng = Rng::new(0xD1FF ^ u64::from(target.byte()));
        for i in 0..PER_TARGET {
            let data = generate::input(&mut rng, target, &seeds);
            let step = diff::step(&mut oracle, target, &data)
                .unwrap_or_else(|e| panic!("{target} #{i}: {e}"));
            if let Err(d) = step.result {
                failures.push(format!("{target} #{i}: {d}: {}", hex_prefix(&data, 128)));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The v1 harness keeps C-E23: an unknown target byte is a compared reject.
#[test]
fn unknown_target_bytes_reject_on_both_sides_in_the_v1_harness() {
    let mut oracle = oracle_of(Harness::V1);
    for byte in [0x00, 0x0F, 0x7F, 0xFF] {
        let ts = oracle.query(byte, &[1, 2, 3]).expect("answers");
        assert_eq!(
            ts,
            harness::answer_unknown_target(),
            "target byte {byte:#04x}"
        );
    }
}

/// The v2 harness answers an unknown target byte oracle_error (ERRATA-REVIEW-P4), and the
/// comparison reports it as the byte TS does not serve, never as a verdict: Rust's reject
/// for the same byte would otherwise agree with it. The positive control is the v1 harness
/// above, whose oracle answers the same bytes with the reject both sides share.
#[test]
fn an_unknown_target_byte_is_a_harness_fault_in_the_v2_harness() {
    let mut oracle = oracle_of(Harness::V2);
    let known: Vec<u8> = Target::ALL.iter().map(|t| t.byte()).collect();
    let unknown: Vec<u8> = (0..=u8::MAX).filter(|b| !known.contains(b)).collect();
    assert!(
        unknown.contains(&0x00) && unknown.contains(&0xFF),
        "{unknown:?}"
    );
    for byte in unknown {
        let ts = oracle.query(byte, &[1, 2, 3]).expect("answers");
        assert_eq!(ts.class, Class::OracleError, "target byte {byte:#04x}");
        match diff::compare(byte, &harness::answer_unknown_target(), &ts) {
            Err(Divergence::UnknownTarget { byte: b, .. }) => assert_eq!(b, byte),
            other => panic!("target byte {byte:#04x}: {other:?}"),
        }
    }
    // Every byte Rust serves, TS's v2 harness serves too: none is unknown to it.
    for target in Target::ALL {
        let step = diff::step(&mut oracle, target, &[]).expect("answers");
        assert_ne!(step.ts.class, Class::OracleError, "{target}");
    }
}

/// Another oracle_error stays an oracle error: only one naming the requested byte is an
/// unknown target, so a diagnostic about another byte cannot hide an oracle bug.
#[test]
fn only_an_oracle_error_naming_the_requested_byte_is_an_unknown_target() {
    let ts = |text: &str| Verdict {
        class: Class::OracleError,
        output: text.as_bytes().to_vec(),
    };
    let rust = Verdict::reject();
    assert!(matches!(
        diff::compare(0x2A, &rust, &ts("unknown target 0x2A: x")),
        Err(Divergence::UnknownTarget { byte: 0x2A, .. })
    ));
    for other in [
        "unknown target 0x2B: x",
        "unknown target 0x2a: x",
        "RangeError: x",
        "",
    ] {
        assert!(
            matches!(
                diff::compare(0x2A, &rust, &ts(other)),
                Err(Divergence::OracleError { .. })
            ),
            "{other:?}"
        );
    }
}

#[test]
fn empty_payloads_agree() {
    let mut oracle = oracle();
    for target in Target::ALL {
        let step = diff::step(&mut oracle, target, &[]).expect("answers");
        assert_eq!(step.result, Ok(()), "{target}");
        assert_ne!(step.ts.class, Class::OracleError);
    }
    // And the oracle's answers are independent of earlier requests (C9: fresh state).
    let a = oracle.query(Target::ReplayOps.byte(), &[1, 5, 0, 0, 0, 0, 0, 0, 0]);
    let b = oracle.query(Target::ReplayOps.byte(), &[1, 5, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(a.expect("answers"), b.expect("answers"));
    assert_eq!(
        harness::answer(Target::ReplayOps, &[1, 5, 0, 0, 0, 0, 0, 0, 0])
            .expect("answers")
            .verdict,
        Verdict::accept(vec![1])
    );
}
