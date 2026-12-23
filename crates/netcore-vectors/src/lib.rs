//! netcore-vectors: the conformance-vector loader and runner, and the exit 1 grader
//! (CONTRACTS.md C8; SPEC §4.10.1). Test only. Owned by WP9.
//!
//! The crate's dependencies are fixed (CONTRACTS.md crate graph): its only normal
//! dependency is netcore-proto, and the C8 JSON reader (`serde_json`), the manifest digests
//! (`sha2`) and the trace engine (`netcore-difftest`) are dev-dependencies. So the parts
//! that need none of them live here, and the runner itself lives in the test code
//! (`tests/support`), which may use them:
//! - [`VectorError`], the one typed error of the runner and the grader, with stable codes
//!   in netcore-vectors' range (`netcore_base::code`, `0x2000..=0x20FF`), and [`Finding`],
//!   which carries one with its category, case and field;
//! - [`c8`], the C8 table encoded in code: categories, classes, `min_count`s, the lettered
//!   minimum cases, the kernel special-value set and the digest pairs;
//! - [`grade`], the exit 1 grader over parsed records. It reads the C8 table, never the
//!   generator's manifest.

// The runner reads untrusted files, so the same no-panic profile as base and proto.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::fmt;

use netcore_proto::base::ErrorCode;

pub mod async_f1;
pub mod c8;
pub mod c8v2;
pub mod grade;

/// Why a vector file, record or grade failed. Every predictable failure of the runner and
/// the grader is one of these; none of them panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VectorError {
    /// A file could not be read.
    Io,
    /// A line, or the manifest, is not valid JSON.
    Json,
    /// A record, the manifest or a nested value is not a JSON object where one is
    /// required.
    NotObject,
    /// A required field is absent.
    MissingField,
    /// A field the record's op does not take, or no C8 field at all, is present.
    UnknownField,
    /// A field holds the wrong JSON type (a string for a number, a float for an integer).
    WrongType,
    /// A number lies outside its field's width or domain.
    OutOfRange,
    /// A byte field is not lowercase hex of even length, or has the wrong length.
    BadHex,
    /// A u64 field is not a canonical decimal string.
    BadDecimal,
    /// An enum or result-code name C8 does not list.
    UnknownEnum,
    /// A file, line, string, array or count exceeds the runner's cap.
    OverLimit,
    /// Two records in one file share a `case` name.
    DuplicateCase,
    /// A category C8 does not list.
    UnknownCategory,
    /// A file's SHA-256 differs from its manifest entry.
    DigestMismatch,
    /// A file's record count differs from its manifest entry.
    CountMismatch,
    /// A carriage return or an empty line in a JSONL file.
    BadLineEnding,
    /// The Rust implementation's result differs from the record's `out`.
    Mismatch,
    /// A `ts_only` row whose operands a Rust type can hold, or one in a category that has
    /// no `ts_only` rows.
    TsOnlyConstructible,
    /// The manifest disagrees with the C8 table (class, `min_count`, file name or
    /// protocolId).
    ManifestDisagrees,
    /// The grader: a C8 category's file is absent.
    MissingCategoryFile,
    /// The grader: a category holds fewer records than its C8 `min_count`.
    BelowMinCount,
    /// The grader: a lettered minimum case has no record under its name.
    MissingCase,
    /// The grader: a case is both bare and numbered, or its numbering has a gap.
    CaseNumbering,
    /// The grader: a kernel tuple, an edge row, a `ts_only` row or a digest pair is
    /// absent.
    MissingContent,
    /// The trace engine reported a harness failure (C9 › Transmits).
    Engine,
}

impl ErrorCode for VectorError {
    fn code(&self) -> u16 {
        match self {
            Self::Io => 0x2000,
            Self::Json => 0x2001,
            Self::NotObject => 0x2002,
            Self::MissingField => 0x2003,
            Self::UnknownField => 0x2004,
            Self::WrongType => 0x2005,
            Self::OutOfRange => 0x2006,
            Self::BadHex => 0x2007,
            Self::BadDecimal => 0x2008,
            Self::UnknownEnum => 0x2009,
            Self::OverLimit => 0x200A,
            Self::DuplicateCase => 0x200B,
            Self::UnknownCategory => 0x200C,
            Self::DigestMismatch => 0x200D,
            Self::CountMismatch => 0x200E,
            Self::BadLineEnding => 0x200F,
            Self::Mismatch => 0x2010,
            Self::TsOnlyConstructible => 0x2011,
            Self::ManifestDisagrees => 0x2012,
            Self::MissingCategoryFile => 0x2013,
            Self::BelowMinCount => 0x2014,
            Self::MissingCase => 0x2015,
            Self::CaseNumbering => 0x2016,
            Self::MissingContent => 0x2017,
            Self::Engine => 0x2018,
        }
    }
}

impl VectorError {
    /// A short name, for reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Json => "json",
            Self::NotObject => "not an object",
            Self::MissingField => "missing field",
            Self::UnknownField => "unknown field",
            Self::WrongType => "wrong type",
            Self::OutOfRange => "out of range",
            Self::BadHex => "bad hex",
            Self::BadDecimal => "bad decimal",
            Self::UnknownEnum => "unknown enum value",
            Self::OverLimit => "over limit",
            Self::DuplicateCase => "duplicate case",
            Self::UnknownCategory => "unknown category",
            Self::DigestMismatch => "digest mismatch",
            Self::CountMismatch => "count mismatch",
            Self::BadLineEnding => "bad line ending",
            Self::Mismatch => "mismatch",
            Self::TsOnlyConstructible => "ts_only row constructible",
            Self::ManifestDisagrees => "manifest disagrees with C8",
            Self::MissingCategoryFile => "missing category file",
            Self::BelowMinCount => "below min_count",
            Self::MissingCase => "missing case",
            Self::CaseNumbering => "case numbering",
            Self::MissingContent => "missing content",
            Self::Engine => "trace engine failure",
        }
    }
}

impl fmt::Display for VectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for VectorError {}

/// One failure, located: the category, the case (empty for a file-level failure) and the
/// field (a JSON path such as `out.results[3].ack`, or empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The C8 category, or the file it concerns.
    pub category: String,
    /// The record's `case`, or `line N` before the case is known, or empty.
    pub case: String,
    /// The field's JSON path, or empty.
    pub field: String,
    /// What failed.
    pub error: VectorError,
    /// Free text: the expected and actual values, or the cause.
    pub detail: String,
}

impl Finding {
    /// A finding with every location given.
    #[must_use]
    pub fn new(
        category: impl Into<String>,
        case: impl Into<String>,
        field: impl Into<String>,
        error: VectorError,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            category: category.into(),
            case: case.into(),
            field: field.into(),
            error,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Finding {
    /// One line, greppable: `vector finding [0x2010 mismatch] category=… case=… field=…:
    /// detail`. The mutant control (tools/ci/vectors-mutants.sh) keys on the code.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "vector finding [{:#06x} {}] category={} case={} field={}: {}",
            self.error.code(),
            self.error,
            self.category,
            self.case,
            self.field,
            self.detail
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_in_range() {
        let all = [
            VectorError::Io,
            VectorError::Json,
            VectorError::NotObject,
            VectorError::MissingField,
            VectorError::UnknownField,
            VectorError::WrongType,
            VectorError::OutOfRange,
            VectorError::BadHex,
            VectorError::BadDecimal,
            VectorError::UnknownEnum,
            VectorError::OverLimit,
            VectorError::DuplicateCase,
            VectorError::UnknownCategory,
            VectorError::DigestMismatch,
            VectorError::CountMismatch,
            VectorError::BadLineEnding,
            VectorError::Mismatch,
            VectorError::TsOnlyConstructible,
            VectorError::ManifestDisagrees,
            VectorError::MissingCategoryFile,
            VectorError::BelowMinCount,
            VectorError::MissingCase,
            VectorError::CaseNumbering,
            VectorError::MissingContent,
            VectorError::Engine,
        ];
        let mut codes: Vec<u16> = all.iter().map(ErrorCode::code).collect();
        assert!(codes.iter().all(|c| (0x2000..=0x20FF).contains(c)));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
    }

    #[test]
    fn finding_line_carries_code_and_location() {
        let f = Finding::new(
            "varint",
            "v-1",
            "out.value",
            VectorError::Mismatch,
            "5 vs 6",
        );
        assert_eq!(
            f.to_string(),
            "vector finding [0x2010 mismatch] category=varint case=v-1 field=out.value: 5 vs 6"
        );
    }
}
