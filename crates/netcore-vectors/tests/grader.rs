//! The SPEC M1 exit 1 grader over `vectors/v1` (CONTRACTS.md C8 › Categories, Case names):
//! every category's file exists, holds at least its C8 `min_count`, and holds every
//! lettered minimum case by name; the kernel tuples, edge rows and digests by content. It
//! grades against the C8 table in `netcore_vectors::c8`, never the generator's manifest,
//! and fails listing every gap.
//!
//! Run it alone with `cargo test -p netcore-vectors --test grader -- --nocapture`.

mod support;

use netcore_vectors::VectorError;
use netcore_vectors::grade::grade;
use support::VECTORS_V1_LANDED;
use support::gradeload::load;

fn grade_dir(dir: &std::path::Path) -> Vec<netcore_vectors::Finding> {
    let (files, mut findings) = load(dir);
    findings.extend(grade(&files));
    findings
}

#[test]
fn vectors_v1_meet_exit_1() {
    if !VECTORS_V1_LANDED {
        // runner::vectors_flag_is_current holds this branch to the flag.
        return;
    }
    let findings = grade_dir(&support::vectors_dir());
    let listing: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert!(
        findings.is_empty(),
        "exit 1 not met: {} gap(s)\n{}",
        findings.len(),
        listing.join("\n")
    );
}

/// The negative control: the hand-written samples are far from complete, so grading them
/// must fail, and must name what is missing.
#[test]
fn the_samples_fail_the_grade_listing_what_is_missing() {
    let findings = grade_dir(&support::samples_dir());
    let has = |cat: &str, case: &str, error: VectorError| {
        findings
            .iter()
            .any(|f| f.category == cat && f.case == case && f.error == error)
    };
    // Every category has a sample file, and each is below its min_count.
    assert!(
        !findings
            .iter()
            .any(|f| f.error == VectorError::MissingCategoryFile),
        "{findings:#?}"
    );
    assert!(has("varint", "", VectorError::BelowMinCount));
    assert!(has("runs", "", VectorError::BelowMinCount));
    assert!(!has("runs", "runs-e", VectorError::MissingCase));
    // Lettered cases the samples lack, and ones they hold.
    assert!(has("receiver_trace", "rx-a", VectorError::MissingCase));
    assert!(has("handshake_trace", "hs-o", VectorError::MissingCase));
    assert!(!has("receiver_trace", "rx-b", VectorError::MissingCase));
    assert!(!has("seal_packet", "seal-a", VectorError::MissingCase));
    assert!(!has("token", "token-a", VectorError::MissingCase));
    // Kernel tuples and digest pairs by content.
    assert!(findings.iter().any(|f| f.category == "fx"
        && f.field == "clamp"
        && f.error == VectorError::MissingContent));
    assert!(
        findings
            .iter()
            .any(|f| f.category == "fx_digest" && f.field == "sqrt")
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.category == "fx_digest" && f.field == "neg")
    );
    // Every finding names its category; none is a read failure of a well-formed file.
    assert!(
        findings
            .iter()
            .all(|f| !f.category.is_empty() && f.error != VectorError::Json)
    );
}

#[test]
fn an_unreadable_line_is_a_finding() {
    let dir = std::env::temp_dir().join(format!("netcore-vectors-grade-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("seq_diff.jsonl"), "{\"case\":\"a\"}\nnot json\n").unwrap();
    let (files, findings) = load(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(files.get("seq_diff").map(Vec::len), Some(1));
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        (findings[0].case.as_str(), findings[0].error),
        ("line 2", VectorError::Json)
    );
}

// ------------------------------------------------------------------ vectors/async/f1 (C8v2)

mod async_f1 {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use netcore_vectors::async_f1::{self, CATEGORIES, CHAIN_KINDS};
    use netcore_vectors::grade::GradeRecord;
    use netcore_vectors::{Finding, VectorError};

    use super::support::gradeload::load_named;

    fn tree() -> PathBuf {
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"))
            .join("../..")
            .join(async_f1::DIR)
    }

    fn names() -> Vec<&'static str> {
        CATEGORIES.iter().map(|c| c.name).collect()
    }

    fn load(dir: &Path) -> (BTreeMap<String, Vec<GradeRecord>>, Vec<Finding>) {
        load_named(dir, &names())
    }

    fn committed() -> BTreeMap<String, Vec<GradeRecord>> {
        let (files, findings) = load(&tree());
        assert!(findings.is_empty(), "{findings:#?}");
        files
    }

    fn has(f: &[Finding], cat: &str, case: &str, field: &str, error: VectorError) -> bool {
        f.iter()
            .any(|x| x.category == cat && x.case == case && x.field == field && x.error == error)
    }

    /// M2-WP21 Done (1): the committed tree meets C8v2's table.
    #[test]
    fn vectors_async_f1_meet_c8v2() {
        let files = committed();
        assert_eq!(files.len(), CATEGORIES.len(), "every category was read");
        let findings = async_f1::grade(&files);
        let listing: Vec<String> = findings.iter().map(ToString::to_string).collect();
        assert!(findings.is_empty(), "{}", listing.join("\n"));
    }

    /// Positive control: an empty directory, which a loader that read nothing would
    /// also produce, fails every category.
    #[test]
    fn an_empty_tree_fails_every_category() {
        let dir = std::env::temp_dir().join(format!("netcore-async-grade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (files, read) = load(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read.is_empty() && files.is_empty(), "{read:?}");
        let findings = async_f1::grade(&files);
        assert_eq!(findings.len(), CATEGORIES.len(), "{findings:#?}");
        assert!(
            findings
                .iter()
                .all(|f| f.error == VectorError::MissingCategoryFile)
        );
    }

    /// Positive control: a removed vector is a missing case, by name, whether it was bare
    /// or every one of its named sub-cases.
    #[test]
    fn a_removed_vector_is_a_missing_case() {
        for (cat, base) in [
            ("async_genesis", "gen-r7"),
            ("async_genesis", "gen-r3"),
            ("async_entry", "ent-f"),
            ("async_link", "lnk-r1"),
            ("async_digest", "dig-d"),
        ] {
            let mut files = committed();
            let rows = files.get_mut(cat).expect("the category is committed");
            let before = rows.len();
            rows.retain(|r| !async_f1::is_case(&r.case, base));
            assert!(
                rows.len() < before,
                "{cat} {base}: the control removed nothing"
            );
            let findings = async_f1::grade(&files);
            assert!(
                has(&findings, cat, base, "case", VectorError::MissingCase),
                "{cat} {base}: {findings:#?}"
            );
        }
    }

    /// Positive control: a category below its `min_count`, with every minimum case kept.
    #[test]
    fn a_category_below_min_count_fails() {
        for c in &CATEGORIES {
            let mut files = committed();
            let rows = files.get_mut(c.name).expect("the category is committed");
            let keep = usize::try_from(c.min_count)
                .expect("fits")
                .saturating_sub(1);
            // Keep the minimum cases first, so only the count can fail.
            rows.sort_by_key(|r| !c.minimum.iter().any(|b| async_f1::is_case(&r.case, b)));
            rows.truncate(keep);
            let findings = async_f1::grade(&files);
            assert!(
                has(&findings, c.name, "", "", VectorError::BelowMinCount),
                "{}: {findings:#?}",
                c.name
            );
        }
    }

    /// Positive control: each divergence kind of the chain, removed with every row that
    /// reaches it, is missing content; a `ts_only` row does not count.
    #[test]
    fn every_chain_divergence_kind_is_load_bearing() {
        for kind in CHAIN_KINDS {
            let mut files = committed();
            let rows = files.get_mut("async_chain").expect("committed");
            let before = rows.len();
            rows.retain(|r| !r.kinds.iter().any(|k| k == kind));
            assert!(rows.len() < before, "no committed chain row reaches {kind}");
            let findings = async_f1::grade(&files);
            assert!(
                has(
                    &findings,
                    "async_chain",
                    "",
                    kind,
                    VectorError::MissingContent
                ),
                "{kind}: {findings:#?}"
            );
        }
        let mut files = committed();
        for r in files.get_mut("async_chain").expect("committed") {
            r.ts_only = true;
        }
        let findings = async_f1::grade(&files);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.error == VectorError::MissingContent)
                .count(),
            CHAIN_KINDS.len()
        );
    }

    /// A duplicated case name is a finding, as in C8.
    #[test]
    fn a_duplicate_case_is_a_finding() {
        let mut files = committed();
        let rows = files.get_mut("async_entry").expect("committed");
        let first = rows[0].clone();
        rows.push(first);
        let findings = async_f1::grade(&files);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "async_entry" && f.error == VectorError::DuplicateCase)
        );
    }
}
