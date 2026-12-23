//! The committed corpus, replayed differentially against the TS oracle on every push and
//! both OSes (SPEC M1 exit 3; CONTRACTS.md C9 › Liveness): no divergence, every verdict
//! class and code each target can produce, every seed present, and both canaries of every
//! target caught by the comparison.
//!
//! These tests need Node (24 or later) on the PATH, or `NETCORE_NODE`; the CI rust job
//! installs it. They fail, never skip, without it: a skipped replay is not a replay.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use netcore_difftest::canary::Canary;
use netcore_difftest::corpus::{self, Input};
use netcore_difftest::diff::compare;
use netcore_difftest::harness;
use netcore_difftest::oracle::{Oracle, OracleCommand};
use netcore_difftest::{Harness, Target, repo_root_at_run_time, seeds};

fn repo() -> PathBuf {
    repo_root_at_run_time().expect("cargo and nextest set CARGO_MANIFEST_DIR for a test run")
}

fn oracle() -> Oracle {
    Oracle::spawn(&OracleCommand::in_repo(&repo(), Harness::V2))
        .expect("the TS oracle starts (Node 24+)")
}

fn committed() -> Vec<Input> {
    corpus::load_root(&corpus::root(&repo())).expect("fuzz/corpus reads")
}

#[test]
fn committed_corpus_replays_with_no_divergence_and_full_coverage() {
    let inputs = committed();
    let reports = corpus::replay(&mut oracle(), &inputs)
        .unwrap_or_else(|(path, e)| panic!("{}: {e}", path.display()));
    let mut failures = Vec::new();
    for target in Target::ALL {
        let Some(r) = reports.get(&target) else {
            failures.push(format!("{target}: no corpus"));
            continue;
        };
        for f in &r.real {
            failures.push(format!("{target}: {}: {}", f.path.display(), f.divergence));
        }
        let missing = r.unreached(target);
        if !missing.is_empty() {
            failures.push(format!("{target}: unreached {}", missing.join(", ")));
        }
        // A normal build plants nothing.
        assert!(r.caught.is_empty() && r.missed.is_empty(), "{target}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(inputs.len() >= seeds::all().expect("seeds build").len());
}

#[test]
fn every_seed_is_committed() {
    let root = corpus::root(&repo());
    let mut missing = Vec::new();
    for s in seeds::all().expect("seeds build") {
        let path = root.join(s.target.name()).join(format!("seed-{}", s.name));
        match std::fs::read(&path) {
            Ok(data) if data == s.data => {}
            Ok(_) => missing.push(format!("{} differs", path.display())),
            Err(e) => missing.push(format!("{}: {e}", path.display())),
        }
    }
    assert!(
        missing.is_empty(),
        "run seed_corpus fuzz/corpus:\n{}",
        missing.join("\n")
    );
}

/// The canary build's two planted divergences, applied here to this build's answers: the
/// comparison against TS must catch each one, for every target, on every OS. The canary
/// build itself runs in the fuzz smoke (tools/ci/fuzz-smoke.sh).
#[test]
fn both_canaries_of_every_target_are_caught() {
    let mut oracle = oracle();
    let mut caught: BTreeMap<Target, BTreeSet<Canary>> = BTreeMap::new();
    let mut missed = Vec::new();
    for input in committed() {
        let Some(planted) =
            harness::would_plant(input.target, &input.data).expect("the Rust side answers")
        else {
            continue;
        };
        let ts = oracle
            .query(input.target.byte(), &input.data)
            .expect("the oracle answers");
        if compare(input.target.byte(), &planted.verdict, &ts).is_err() {
            caught
                .entry(input.target)
                .or_default()
                .insert(planted.canary);
        } else {
            missed.push(format!("{}: {:?}", input.path.display(), planted.canary));
        }
    }
    assert!(
        missed.is_empty(),
        "canaries not caught:\n{}",
        missed.join("\n")
    );
    for target in Target::ALL {
        let got = caught.get(&target).cloned().unwrap_or_default();
        assert_eq!(
            got,
            BTreeSet::from([Canary::Verdict, Canary::Output]),
            "{target}: the corpus must hold an input for each canary"
        );
    }
}

/// A comparator that checked only verdicts would pass the output canary: prove the output
/// canary keeps the verdict and changes bytes only.
#[test]
fn the_output_canary_changes_bytes_only() {
    for input in committed() {
        let Some(p) = harness::would_plant(input.target, &input.data).expect("answers") else {
            continue;
        };
        let honest = harness::answer(input.target, &input.data).expect("answers");
        if p.canary == Canary::Output {
            assert_eq!(
                p.verdict.class,
                honest.honest.class,
                "{}",
                input.path.display()
            );
            assert_eq!(p.verdict.output.len(), honest.honest.output.len());
            assert_ne!(p.verdict.output, honest.honest.output);
        }
    }
}
