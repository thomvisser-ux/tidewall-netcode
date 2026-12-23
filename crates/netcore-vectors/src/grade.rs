//! The exit 1 grader (SPEC M1 exit 1; CONTRACTS.md C8 › Categories, Case names).
//!
//! It checks parsed records against the C8 table in [`crate::c8`], never against the
//! generator's manifest: each category's file exists, holds at least its `min_count`
//! records, and holds every lettered minimum case under its exact name; the kernel tuple
//! sets, the `fromInt` edge rows and the digest pairs are graded by content. It reports
//! every gap it finds, not only the first.
//!
//! Reading the files is the caller's (the JSON reader is a dev-dependency); a line the
//! caller cannot parse is the caller's finding, and a record it parses becomes a
//! [`GradeRecord`].

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::c8::{self, CATEGORIES, FROM_INT_EDGES, FxOp, Lettered, S};
use crate::{Finding, VectorError};

/// What the grader reads from one record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GradeRecord {
    /// The record's `case`.
    pub case: String,
    /// Whether it carries `"ts_only": true`.
    pub ts_only: bool,
    /// `in.op`, when it is a string.
    pub op: Option<String>,
    /// `in.domain`, when it is a string (`fx_digest`).
    pub domain: Option<String>,
    /// `in.a`, `in.b` and `in.c`, each when it is an i32 number.
    pub operands: [Option<i32>; 3],
    /// The refusal and skip kinds the record reaches, by variant name (the text before any
    /// `(`): its `note`, and each `out.results` entry that is a string or a `refused`
    /// object. The async tree's content grade reads them (`crate::async_f1`).
    pub kinds: Vec<String>,
}

/// Grades `files`, keyed by category name; a category with no entry has no file. Returns
/// every finding, in C8 table order; an empty result is a pass.
#[must_use]
pub fn grade(files: &BTreeMap<String, Vec<GradeRecord>>) -> Vec<Finding> {
    let mut out = Vec::new();
    for cat in &CATEGORIES {
        let Some(records) = files.get(cat.name) else {
            out.push(Finding::new(
                cat.name,
                "",
                "",
                VectorError::MissingCategoryFile,
                format!("vectors/v1/{} is absent", cat.file_name()),
            ));
            continue;
        };
        let count = records.len();
        // usize → u64 is lossless on every target Rust supports.
        if (count as u64) < u64::from(cat.min_count) {
            out.push(Finding::new(
                cat.name,
                "",
                "",
                VectorError::BelowMinCount,
                format!("{count} records, C8 min_count {}", cat.min_count),
            ));
        }
        let mut seen = BTreeSet::new();
        for r in records {
            if !seen.insert(r.case.as_str()) {
                out.push(Finding::new(
                    cat.name,
                    r.case.as_str(),
                    "case",
                    VectorError::DuplicateCase,
                    "case names are unique within a file (C8 Records)",
                ));
            }
        }
        if let Some(l) = cat.lettered {
            grade_letters(cat.name, &l, &seen, &mut out);
        }
        match cat.name {
            "fx" => grade_kernels(records, &mut out),
            "fx_digest" => grade_digests(records, &mut out),
            _ => {}
        }
    }
    out
}

/// The numbered suffix of `name` after `base-`, when it is a canonical positive decimal.
fn numbered_suffix(name: &str, base: &str) -> Option<u64> {
    let rest = name.strip_prefix(base)?.strip_prefix('-')?;
    if rest.is_empty() || rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// Each lettered case is present bare (`rx-a`) or numbered from 1 with no gap
/// (`rx-b-1`, `rx-b-2`), never both (C8 Case names).
pub(crate) fn grade_letters(
    cat: &str,
    l: &Lettered,
    names: &BTreeSet<&str>,
    out: &mut Vec<Finding>,
) {
    for base in l.names() {
        let bare = names.contains(base.as_str());
        let numbers: BTreeSet<u64> = names
            .iter()
            .filter_map(|n| numbered_suffix(n, &base))
            .collect();
        if !bare && numbers.is_empty() {
            out.push(Finding::new(
                cat,
                base.as_str(),
                "case",
                VectorError::MissingCase,
                format!("no record named {base} or {base}-1"),
            ));
            continue;
        }
        if bare && !numbers.is_empty() {
            out.push(Finding::new(
                cat,
                base.as_str(),
                "case",
                VectorError::CaseNumbering,
                format!("{base} is both bare and numbered"),
            ));
        }
        // Numbered from 1 with no gap: the set {1..=k} has k members and maximum k.
        if let Some(&max) = numbers.last() {
            let contiguous = numbers.first() == Some(&1)
                && u64::try_from(numbers.len()).is_ok_and(|len| len == max);
            if !contiguous {
                out.push(Finding::new(
                    cat,
                    base.as_str(),
                    "case",
                    VectorError::CaseNumbering,
                    format!("{base}-N must run 1..=N without a gap; found {numbers:?}"),
                ));
            }
        }
    }
}

/// An `fx` row's key for the content check: the op and its operands (unused ones 0).
type FxKey = (FxOp, i32, i32, i32);

fn fx_key(r: &GradeRecord) -> Option<FxKey> {
    let op = FxOp::from_name(r.op.as_deref()?)?;
    let [a, b, c] = r.operands;
    match op.arity() {
        1 => Some((op, a?, 0, 0)),
        2 => Some((op, a?, b?, 0)),
        _ => Some((op, a?, b?, c?)),
    }
}

/// Every tuple of S for every op, the `fromInt` edge rows, and at least one `ts_only` row
/// (C8 Kernels).
fn grade_kernels(records: &[GradeRecord], out: &mut Vec<Finding>) {
    let have: HashSet<FxKey> = records
        .iter()
        .filter(|r| !r.ts_only)
        .filter_map(fx_key)
        .collect();
    for op in FxOp::ALL {
        let mut missing = 0usize;
        let mut first = None;
        let mut want = |key: FxKey| {
            if !have.contains(&key) {
                missing = missing.wrapping_add(1);
                first.get_or_insert(key);
            }
        };
        for &a in &S {
            if op.arity() == 1 {
                want((op, a, 0, 0));
                continue;
            }
            for &b in &S {
                if op.arity() == 2 {
                    want((op, a, b, 0));
                    continue;
                }
                for &c in &S {
                    want((op, a, b, c));
                }
            }
        }
        if let Some((_, a, b, c)) = first {
            out.push(Finding::new(
                "fx",
                "",
                op.name(),
                VectorError::MissingContent,
                format!(
                    "{missing} tuple(s) of S missing for {}; first: a={a} b={b} c={c} (operands past the op's arity are shown as 0)",
                    op.name()
                ),
            ));
        }
    }
    for x in FROM_INT_EDGES {
        if !have.contains(&(FxOp::FromInt, x, 0, 0)) {
            out.push(Finding::new(
                "fx",
                "",
                "from_int",
                VectorError::MissingContent,
                format!("no fromInt edge row at {x}"),
            ));
        }
    }
    if !records.iter().any(|r| r.ts_only) {
        out.push(Finding::new(
            "fx",
            "",
            "ts_only",
            VectorError::MissingContent,
            "no ts_only row for a non-int32 operand",
        ));
    }
}

/// The nine (op, domain) digest pairs (C8 `fx_digest`).
fn grade_digests(records: &[GradeRecord], out: &mut Vec<Finding>) {
    let have: HashSet<(&str, &str)> = records
        .iter()
        .filter_map(|r| Some((r.op.as_deref()?, r.domain.as_deref()?)))
        .collect();
    for (op, domain) in c8::DIGESTS {
        if !have.contains(&(op, domain)) {
            out.push(Finding::new(
                "fx_digest",
                "",
                op,
                VectorError::MissingContent,
                format!("no digest record for op {op}, domain {domain}"),
            ));
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]
mod tests {
    use super::*;

    fn named(case: &str) -> GradeRecord {
        GradeRecord {
            case: case.to_owned(),
            ..GradeRecord::default()
        }
    }

    fn fx(op: FxOp, a: i32, b: i32, c: i32) -> GradeRecord {
        let mut operands = [Some(a), Some(b), Some(c)];
        for slot in operands.iter_mut().skip(op.arity()) {
            *slot = None;
        }
        GradeRecord {
            case: format!("fx-{}-{a}-{b}-{c}", op.name()),
            op: Some(op.name().to_owned()),
            operands,
            ..GradeRecord::default()
        }
    }

    /// A complete set: every category at its min_count with every lettered case and all
    /// content. The positive control for every test below that removes one piece.
    fn complete() -> BTreeMap<String, Vec<GradeRecord>> {
        let mut files = BTreeMap::new();
        for cat in &CATEGORIES {
            let mut recs: Vec<GradeRecord> = Vec::new();
            match cat.name {
                "fx" => {
                    for op in FxOp::ALL {
                        for &a in &S {
                            for &b in &S {
                                for &c in &S {
                                    recs.push(fx(op, a, b, c));
                                    if op.arity() < 3 {
                                        break;
                                    }
                                }
                                if op.arity() < 2 {
                                    break;
                                }
                            }
                        }
                    }
                    for x in FROM_INT_EDGES {
                        recs.push(fx(FxOp::FromInt, x, 0, 0));
                    }
                    recs.push(GradeRecord {
                        ts_only: true,
                        ..named("fx-ts-only")
                    });
                }
                "fx_digest" => {
                    for (op, domain) in c8::DIGESTS {
                        recs.push(GradeRecord {
                            op: Some(op.to_owned()),
                            domain: Some(domain.to_owned()),
                            ..named(&format!("digest-{op}"))
                        });
                    }
                }
                _ => {}
            }
            if let Some(l) = cat.lettered {
                for (i, n) in l.names().into_iter().enumerate() {
                    // Alternate bare and numbered names, so both forms are exercised.
                    if i % 2 == 0 {
                        recs.push(named(&n));
                    } else {
                        recs.push(named(&format!("{n}-1")));
                        recs.push(named(&format!("{n}-2")));
                    }
                }
            }
            let mut i = 0;
            while recs.len() < cat.min_count as usize {
                recs.push(named(&format!("filler-{i}")));
                i += 1;
            }
            files.insert(cat.name.to_owned(), recs);
        }
        files
    }

    fn errors(f: &[Finding]) -> Vec<(String, VectorError)> {
        f.iter().map(|f| (f.category.clone(), f.error)).collect()
    }

    #[test]
    fn a_complete_set_passes() {
        assert_eq!(grade(&complete()), Vec::new());
    }

    #[test]
    fn an_empty_tree_reports_every_category_missing() {
        let f = grade(&BTreeMap::new());
        assert_eq!(f.len(), CATEGORIES.len());
        assert!(
            f.iter()
                .all(|f| f.error == VectorError::MissingCategoryFile)
        );
    }

    #[test]
    fn below_min_count_fails() {
        let mut files = complete();
        let seq = files.get_mut("seq_diff").unwrap();
        seq.pop();
        assert_eq!(
            errors(&grade(&files)),
            vec![("seq_diff".to_owned(), VectorError::BelowMinCount)]
        );
    }

    #[test]
    fn a_missing_lettered_case_fails_by_name() {
        let mut files = complete();
        let rx = files.get_mut("receiver_trace").unwrap();
        rx.retain(|r| r.case != "rx-g");
        rx.push(named("rx-g-extra"));
        let f = grade(&files);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].error, VectorError::MissingCase);
        assert_eq!(f[0].case, "rx-g");
    }

    #[test]
    fn a_case_name_with_the_wrong_spelling_does_not_count() {
        let mut files = complete();
        let hs = files.get_mut("handshake_trace").unwrap();
        hs.retain(|r| r.case != "hs-a");
        hs.push(named("HS-a"));
        hs.push(named("hs-a-01"));
        hs.push(named("hs-a-0"));
        let f = grade(&files);
        assert_eq!(
            errors(&f),
            vec![("handshake_trace".to_owned(), VectorError::MissingCase)]
        );
    }

    #[test]
    fn numbering_gaps_and_mixed_forms_fail() {
        let mut files = complete();
        let rx = files.get_mut("receiver_trace").unwrap();
        // rx-b is numbered 1, 2 in the complete set: add 4, leaving a gap at 3.
        rx.push(named("rx-b-4"));
        // rx-a is bare: add a numbered one too.
        rx.push(named("rx-a-1"));
        let f = grade(&files);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|f| f.error == VectorError::CaseNumbering));
    }

    #[test]
    fn duplicate_case_names_fail() {
        let mut files = complete();
        let v = files.get_mut("varint").unwrap();
        v.push(named("filler-0"));
        assert_eq!(
            errors(&grade(&files)),
            vec![("varint".to_owned(), VectorError::DuplicateCase)]
        );
    }

    #[test]
    fn a_missing_kernel_tuple_fails_by_content() {
        let mut files = complete();
        let fxs = files.get_mut("fx").unwrap();
        let gone = fx(FxOp::Clamp, S[3], S[7], S[1]).case;
        fxs.retain(|r| r.case != gone);
        // Pad back to min_count so only the content check can fail.
        fxs.push(named("pad"));
        let f = grade(&files);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].error, VectorError::MissingContent);
        assert_eq!(f[0].field, "clamp");
    }

    #[test]
    fn a_ts_only_row_does_not_stand_in_for_a_kernel_tuple() {
        let mut files = complete();
        let fxs = files.get_mut("fx").unwrap();
        for r in fxs
            .iter_mut()
            .filter(|r| r.op.as_deref() == Some("neg") && r.operands[0] == Some(0))
        {
            r.ts_only = true;
        }
        let f = grade(&files);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].field, "neg");
    }

    #[test]
    fn missing_edges_ts_only_and_digests_fail() {
        let mut files = complete();
        let fxs = files.get_mut("fx").unwrap();
        fxs.retain(|r| !(r.case == fx(FxOp::FromInt, 32768, 0, 0).case || r.ts_only));
        fxs.push(named("pad-1"));
        fxs.push(named("pad-2"));
        let d = files.get_mut("fx_digest").unwrap();
        for r in d.iter_mut().filter(|r| r.op.as_deref() == Some("sqrt")) {
            r.domain = Some("sampled".to_owned());
        }
        let f = grade(&files);
        let fields: Vec<&str> = f.iter().map(|f| f.field.as_str()).collect();
        assert_eq!(fields, vec!["from_int", "ts_only", "sqrt"], "{f:?}");
        assert!(f.iter().all(|f| f.error == VectorError::MissingContent));
    }
}
