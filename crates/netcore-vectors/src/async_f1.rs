//! The grader's table for `vectors/async/f1` (CONTRACTS.md C8v2 › Files; async-log.md §6,
//! §4.1, §4.3; erratum M2-E19), and the grader over it.
//!
//! The async log's tree is keyed by its format (1), not a `protocolId`, and its categories
//! are async-log.md §6's plus the three M2-E19 adds. Each category's file exists, holds at
//! least its `min_count` records (the larger of 16 and its minimum cases, C8v2), and holds
//! every minimum case §6 lists, under its name: bare (`gen-a`), or split into named
//! sub-cases (`gen-r3-0`, `gen-r3-2`), the tree's spelling. `async_chain` is also graded by
//! content (X5g, M2-WP25 (2)): its refusals and skips reach every divergence kind of §4.1
//! and §4.3. The grader reads this table, never the generator's manifest (C8's rule).

use std::collections::{BTreeMap, BTreeSet};

use crate::c8::Class;
use crate::grade::GradeRecord;
use crate::{Finding, VectorError};

/// The tree's format byte (async-log.md §6), where C8's manifest names a `protocolId`.
pub const FORMAT: u8 = 1;

/// The tree's directory, from the repository root.
pub const DIR: &str = "vectors/async/f1";

/// One row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsyncCategory {
    /// The category name; its file is `<name>.jsonl`.
    pub name: &'static str,
    /// Its class.
    pub class: Class,
    /// The fewest records its file may hold.
    pub min_count: u32,
    /// Its minimum cases by name (async-log.md §6).
    pub minimum: &'static [&'static str],
    /// The refusal and skip kinds its records must reach between them (by variant name).
    pub kinds: &'static [&'static str],
}

impl AsyncCategory {
    /// The category's file name.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.jsonl", self.name)
    }
}

/// C8v2's floor on every category's `min_count`.
pub const MIN_COUNT_FLOOR: u32 = 16;

/// The larger of [`MIN_COUNT_FLOOR`] and `minimum`'s length (C8v2).
const fn floor(minimum: &[&str]) -> u32 {
    // A table's minimum list is a handful of names: the cast cannot truncate.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the longest minimum list is 20 names"
    )]
    let n = minimum.len() as u32;
    if n > MIN_COUNT_FLOOR {
        n
    } else {
        MIN_COUNT_FLOOR
    }
}

const DIGEST: &[&str] = &["dig-a", "dig-b", "dig-c", "dig-d", "dig-e", "dig-f"];
const GENESIS: &[&str] = &[
    "gen-a", "gen-b", "gen-c", "gen-d", "gen-e", "gen-r1", "gen-r2", "gen-r3", "gen-r4", "gen-r5",
    "gen-r6", "gen-r7", "gen-r8", "gen-r9", "gen-r10", "gen-r11", "gen-r12",
];
const ENTRY: &[&str] = &[
    "ent-a", "ent-b", "ent-c", "ent-d", "ent-e", "ent-f", "ent-g", "ent-h", "ent-i", "ent-r1",
    "ent-r2", "ent-r3", "ent-r4", "ent-r5", "ent-r6", "ent-r7", "ent-r8", "ent-r9", "ent-r10",
    "ent-r11",
];
const LINK: &[&str] = &[
    "lnk-a", "lnk-b", "lnk-c", "lnk-d", "lnk-r1", "lnk-r2", "lnk-r3", "lnk-r4", "lnk-r5", "lnk-r6",
    "lnk-r7",
];

/// Every divergence kind of the chain (async-log.md §4.1's genesis checks, its two counted
/// skips and steps 2.2–2.6, §4.1's `Unusable`, and §4.3's snapshot checks, `Wire` included).
pub const CHAIN_KINDS: &[&str] = &[
    "SessionMismatch",
    "RuleMismatch",
    "ParamsRejected",
    "GenesisStateMismatch",
    "DuplicateHead",
    "Stale",
    "Gap",
    "HashMismatch",
    "SeatNotInSession",
    "CommandUndecodable",
    "CommandRejected",
    "StateMismatch",
    "Unusable",
    "Wire",
    "SnapshotSessionMismatch",
    "SnapshotBehindHead",
    "SnapshotHeadMismatch",
    "SnapshotStateUndecodable",
    "SnapshotStateMismatch",
];

const fn cat(
    name: &'static str,
    class: Class,
    minimum: &'static [&'static str],
    kinds: &'static [&'static str],
) -> AsyncCategory {
    AsyncCategory {
        name,
        class,
        min_count: floor(minimum),
        minimum,
        kinds,
    }
}

/// Every category, in async-log.md §6's order, then M2-E19's three.
pub const CATEGORIES: [AsyncCategory; 7] = [
    cat("async_digest", Class::W, DIGEST, &[]),
    cat("async_genesis", Class::W, GENESIS, &[]),
    cat("async_entry", Class::W, ENTRY, &[]),
    cat("async_link", Class::S, LINK, &[]),
    cat("async_snapshot", Class::W, &[], &[]),
    cat("async_chain", Class::S, &[], CHAIN_KINDS),
    cat("async_session", Class::S, &[], &[]),
];

/// Whether `name` is the minimum case `base`: bare, or a named sub-case `base-<suffix>`.
#[must_use]
pub fn is_case(name: &str, base: &str) -> bool {
    name.strip_prefix(base).is_some_and(|rest| {
        rest.is_empty() || rest.strip_prefix('-').is_some_and(|s| !s.is_empty())
    })
}

/// Grades `files`, keyed by category name; a category with no entry has no file. Returns
/// every finding, in table order; an empty result is a pass.
#[must_use]
pub fn grade(files: &BTreeMap<String, Vec<GradeRecord>>) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in &CATEGORIES {
        let Some(records) = files.get(c.name) else {
            out.push(Finding::new(
                c.name,
                "",
                "",
                VectorError::MissingCategoryFile,
                format!("{DIR}/{} is absent", c.file_name()),
            ));
            continue;
        };
        // usize → u64 is lossless on every target Rust supports.
        if (records.len() as u64) < u64::from(c.min_count) {
            out.push(Finding::new(
                c.name,
                "",
                "",
                VectorError::BelowMinCount,
                format!("{} records, C8v2 min_count {}", records.len(), c.min_count),
            ));
        }
        let mut seen = BTreeSet::new();
        for r in records {
            if !seen.insert(r.case.as_str()) {
                out.push(Finding::new(
                    c.name,
                    r.case.as_str(),
                    "case",
                    VectorError::DuplicateCase,
                    "case names are unique within a file (C8 Records)",
                ));
            }
        }
        for base in c.minimum {
            if !seen.iter().any(|n| is_case(n, base)) {
                out.push(Finding::new(
                    c.name,
                    *base,
                    "case",
                    VectorError::MissingCase,
                    format!("no record named {base} or {base}-<sub-case> (async-log.md §6)"),
                ));
            }
        }
        let reached: BTreeSet<&str> = records
            .iter()
            .filter(|r| !r.ts_only)
            .flat_map(|r| r.kinds.iter().map(String::as_str))
            .collect();
        for kind in c.kinds {
            if !reached.contains(kind) {
                out.push(Finding::new(
                    c.name,
                    "",
                    *kind,
                    VectorError::MissingContent,
                    format!("no row that both languages run reaches {kind} (X5g)"),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_count_is_the_larger_of_16_and_the_minimum_cases() {
        let by = |n: &str| CATEGORIES.iter().find(|c| c.name == n).map(|c| c.min_count);
        assert_eq!(by("async_digest"), Some(16));
        assert_eq!(by("async_genesis"), Some(17));
        assert_eq!(by("async_entry"), Some(20));
        assert_eq!(by("async_link"), Some(16));
        assert_eq!(by("async_chain"), Some(16));
    }

    #[test]
    fn a_case_is_bare_or_a_named_sub_case() {
        assert!(is_case("gen-r3", "gen-r3"));
        assert!(is_case("gen-r3-255", "gen-r3"));
        assert!(!is_case("gen-r30", "gen-r3"));
        assert!(!is_case("gen-r3-", "gen-r3"));
        assert!(!is_case("gen-r", "gen-r3"));
    }
}
