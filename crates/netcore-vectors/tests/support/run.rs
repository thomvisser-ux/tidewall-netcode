//! The vector runner (CONTRACTS.md C8): loads `manifest.json` and each `<category>.jsonl`,
//! verifies the SHA-256s and counts, dispatches every record to the Rust implementation,
//! and compares its result with the record's `out`.
//!
//! - A reject compares only the verdict; a sim fault compares as `"fault"`.
//! - A `ts_only` row asserts that the Rust type refuses its operand; its `out` is TS's.
//! - Every failure is a [`Finding`] naming category, case and field. Nothing here panics on
//!   a malformed file: the files are untrusted input, read under the caps below.
//!
//! **Manifest form** (decided by WP9; C8 names the contents, not the layout):
//! `{"schema": 1, "protocolId": <u32>, "provenance": {…}, "categories": {"<name>":
//! {"file", "class", "count", "min_count", "sha256"}}}`. The provenance object is opaque
//! here (the drift comparison excludes it).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use netcore_vectors::c8::{self, Class, PROTOCOL_ID};
use netcore_vectors::{Finding, VectorError};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::categories::{self, Actual};
use super::json::{self, FieldErr, Obj, R, diff};
use super::traces::{self, AWAITING_ENGINE, Engine};

/// The largest file the runner reads (the `fx` file is the biggest C8 category, well
/// under this).
pub const MAX_FILE: u64 = 256 << 20;
/// The largest JSONL line.
pub const MAX_LINE: usize = 16 << 20;
/// The most records one file may hold.
pub const MAX_RECORDS: usize = 1 << 20;
/// The longest `case` name.
pub const MAX_CASE: usize = 256;
/// The largest manifest.
pub const MAX_MANIFEST: u64 = 1 << 20;

/// How the runner treats the trace categories.
#[derive(Clone, Copy)]
pub enum Traces<'e> {
    /// Run them on this engine.
    Run(&'e dyn Engine),
    /// Read them strictly, then defer them: the engine has not landed.
    Defer,
}

/// What a run found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Every failure.
    pub findings: Vec<Finding>,
    /// Records compared and passed, per category.
    pub checked: BTreeMap<String, u64>,
    /// Records read but not computed here, per category, with the reason.
    pub deferred: BTreeMap<String, (u64, &'static str)>,
}

impl Report {
    /// One line per finding, then the tallies.
    pub fn render(&self) -> String {
        let mut s = String::new();
        for f in &self.findings {
            s.push_str(&f.to_string());
            s.push('\n');
        }
        for (c, n) in &self.checked {
            s.push_str(&format!("checked  {c}: {n}\n"));
        }
        for (c, (n, why)) in &self.deferred {
            s.push_str(&format!("deferred {c}: {n} ({why})\n"));
        }
        s
    }

    fn find(&mut self, cat: &str, case: &str, e: FieldErr) {
        self.findings
            .push(Finding::new(cat, case, e.field, e.error, e.detail));
    }

    fn file_finding(&mut self, cat: &str, error: VectorError, detail: impl Into<String>) {
        self.findings.push(Finding::new(cat, "", "", error, detail));
    }
}

/// Reads a file of at most `cap` bytes.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, (VectorError, String)> {
    let file =
        File::open(path).map_err(|e| (VectorError::Io, format!("{}: {e}", path.display())))?;
    let mut buf = Vec::new();
    // Read one byte past the cap, so an over-cap file is seen without reading all of it.
    let Some(limit) = cap.checked_add(1) else {
        return Err((VectorError::OverLimit, "cap too large".to_owned()));
    };
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| (VectorError::Io, format!("{}: {e}", path.display())))?;
    // usize → u64 is lossless on every target Rust supports.
    if buf.len() as u64 > cap {
        return Err((
            VectorError::OverLimit,
            format!("{} exceeds {cap} bytes", path.display()),
        ));
    }
    Ok(buf)
}

/// One manifest entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The category.
    pub name: String,
    /// Its file, relative to the manifest.
    pub file: String,
    /// Its class.
    pub class: Class,
    /// Its record count.
    pub count: u64,
    /// Its `min_count`, as the generator wrote it.
    pub min_count: u32,
    /// The file's SHA-256.
    pub sha256: [u8; 32],
}

/// A parsed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The vectors' protocolId.
    pub protocol_id: u32,
    /// The categories, in the manifest's order.
    pub entries: Vec<Entry>,
}

/// Parses `manifest.json`.
pub fn parse_manifest(bytes: &[u8]) -> R<Manifest> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| FieldErr {
        field: String::new(),
        error: VectorError::Json,
        detail: e.to_string(),
    })?;
    let mut o = Obj::new(&v, "")?;
    let schema_path = o.path_of("schema");
    if o.uint::<u32>("schema")? != 1 {
        return json::err(
            &schema_path,
            VectorError::OutOfRange,
            "schema version 1 only",
        );
    }
    let protocol_id = o.uint::<u32>("protocolId")?;
    let (prov, prov_path) = o.req("provenance")?;
    Obj::new(prov, &prov_path)?;
    let (cats, cats_path) = o.req("categories")?;
    o.finish()?;
    let Value::Object(map) = cats else {
        return json::err(&cats_path, VectorError::NotObject, "expected an object");
    };
    let mut entries = Vec::with_capacity(map.len());
    for (name, e) in map {
        let mut eo = Obj::new(e, &format!("{cats_path}.{name}"))?;
        let file = match eo.req("file")? {
            (Value::String(s), _) => s.clone(),
            (_, p) => return json::err(&p, VectorError::WrongType, "expected a string"),
        };
        let class_path = eo.path_of("class");
        let class = match eo.req("class")? {
            (Value::String(s), _) => Class::from_name(s),
            _ => None,
        };
        let Some(class) = class else {
            return json::err(&class_path, VectorError::UnknownEnum, "W, S or B");
        };
        let count = eo.uint::<u64>("count")?;
        let min_count = eo.uint::<u32>("min_count")?;
        let sha256 = eo.hex_n::<32>("sha256")?;
        eo.finish()?;
        entries.push(Entry {
            name: name.clone(),
            file,
            class,
            count,
            min_count,
            sha256,
        });
    }
    Ok(Manifest {
        protocol_id,
        entries,
    })
}

/// Runs every category `dir/manifest.json` lists.
pub fn run_dir(dir: &Path, traces: Traces<'_>) -> Report {
    let mut report = Report::default();
    let bytes = match read_capped(&dir.join("manifest.json"), MAX_MANIFEST) {
        Ok(b) => b,
        Err((e, d)) => {
            report.file_finding("manifest.json", e, d);
            return report;
        }
    };
    let manifest = match parse_manifest(&bytes) {
        Ok(m) => m,
        Err(e) => {
            report.find("manifest.json", "", e);
            return report;
        }
    };
    if manifest.protocol_id != PROTOCOL_ID {
        report.findings.push(Finding::new(
            "manifest.json",
            "",
            "protocolId",
            VectorError::ManifestDisagrees,
            format!("{} is not {PROTOCOL_ID}", manifest.protocol_id),
        ));
    }
    for entry in &manifest.entries {
        run_entry(dir, entry, traces, &mut report);
    }
    report
}

fn run_entry(dir: &Path, entry: &Entry, traces: Traces<'_>, report: &mut Report) {
    let cat = entry.name.as_str();
    let Some(row) = c8::category(cat) else {
        report.file_finding(cat, VectorError::UnknownCategory, "not in the C8 table");
        return;
    };
    let disagree = |field: &str, detail: String| {
        Finding::new(cat, "", field, VectorError::ManifestDisagrees, detail)
    };
    if entry.file != row.file_name() {
        report.findings.push(disagree(
            "file",
            format!("{} is not {}", entry.file, row.file_name()),
        ));
        return;
    }
    if entry.class != row.class {
        report.findings.push(disagree(
            "class",
            format!("{} is not C8's {}", entry.class.name(), row.class.name()),
        ));
    }
    if entry.min_count != row.min_count {
        report.findings.push(disagree(
            "min_count",
            format!("{} is not C8's {}", entry.min_count, row.min_count),
        ));
    }
    let bytes = match read_capped(&dir.join(&entry.file), MAX_FILE) {
        Ok(b) => b,
        Err((e, d)) => {
            report.file_finding(cat, e, d);
            return;
        }
    };
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != entry.sha256 {
        report.file_finding(
            cat,
            VectorError::DigestMismatch,
            format!(
                "the file's SHA-256 is {}, not the manifest's",
                json::hex_str(&digest)
            ),
        );
    }
    let records = run_jsonl(cat, &bytes, traces, report);
    if records != Some(entry.count) {
        report.file_finding(
            cat,
            VectorError::CountMismatch,
            format!("manifest count {}, file holds {records:?}", entry.count),
        );
    }
}

/// Splits a JSONL file into its lines: UTF-8, LF only, every line non-empty and
/// newline-terminated. `None` (with findings) when the file cannot be split.
pub fn lines<'a>(cat: &str, bytes: &'a [u8], report: &mut Report) -> Option<Vec<&'a str>> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        report.file_finding(cat, VectorError::Json, "not UTF-8");
        return None;
    };
    if text.contains('\r') {
        report.file_finding(cat, VectorError::BadLineEnding, "carriage return (CRLF?)");
        return None;
    }
    if text.is_empty() {
        return Some(Vec::new());
    }
    let Some(body) = text.strip_suffix('\n') else {
        report.file_finding(cat, VectorError::BadLineEnding, "no final newline");
        return None;
    };
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() > MAX_RECORDS {
        report.file_finding(
            cat,
            VectorError::OverLimit,
            format!("{} records over the cap of {MAX_RECORDS}", lines.len()),
        );
        return None;
    }
    Some(lines)
}

/// Runs every record of one category's file; returns the record count, or `None` when the
/// file could not be split into records.
pub fn run_jsonl(cat: &str, bytes: &[u8], traces: Traces<'_>, report: &mut Report) -> Option<u64> {
    let lines = lines(cat, bytes, report)?;
    let mut seen = BTreeSet::new();
    for (i, line) in lines.iter().enumerate() {
        run_line(cat, i.wrapping_add(1), line, traces, &mut seen, report);
    }
    u64::try_from(lines.len()).ok()
}

/// A record's expected result.
enum Expected<'a> {
    Reject,
    Fault,
    Out(&'a Value),
}

fn run_line(
    cat: &str,
    line_no: usize,
    line: &str,
    traces: Traces<'_>,
    seen: &mut BTreeSet<String>,
    report: &mut Report,
) {
    let at = format!("line {line_no}");
    if line.is_empty() {
        report.findings.push(Finding::new(
            cat,
            at,
            "",
            VectorError::BadLineEnding,
            "empty line",
        ));
        return;
    }
    if line.len() > MAX_LINE {
        report.findings.push(Finding::new(
            cat,
            at,
            "",
            VectorError::OverLimit,
            format!("{} bytes over the cap of {MAX_LINE}", line.len()),
        ));
        return;
    }
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            report
                .findings
                .push(Finding::new(cat, at, "", VectorError::Json, e.to_string()));
            return;
        }
    };
    let (case, parts) = match read_record(&v) {
        Ok(x) => x,
        Err((case, e)) => {
            report.find(cat, case.as_deref().unwrap_or(&at), e);
            return;
        }
    };
    if !seen.insert(case.clone()) {
        report.findings.push(Finding::new(
            cat,
            case,
            "case",
            VectorError::DuplicateCase,
            "case names are unique within a file",
        ));
        return;
    }
    let (input, expected, ts_only) = parts;
    match evaluate(cat, input, &expected, ts_only, traces) {
        Ok(Outcome::Passed) => {
            *report.checked.entry(cat.to_owned()).or_insert(0) += 1;
        }
        Ok(Outcome::Deferred(why)) => {
            let e = report.deferred.entry(cat.to_owned()).or_insert((0, why));
            e.0 += 1;
        }
        Err(e) => report.find(cat, &case, e),
    }
}

type RecordParts<'a> = (&'a Value, Expected<'a>, bool);

/// Reads the record envelope: `case`, `in`, `out`, and the optional `note` and `ts_only`.
fn read_record(v: &Value) -> Result<(String, RecordParts<'_>), (Option<String>, FieldErr)> {
    let mut o = Obj::new(v, "").map_err(|e| (None, e))?;
    let case = match o.req("case").map_err(|e| (None, e))? {
        (Value::String(s), _) if s.is_empty() => {
            return Err((None, field_err("case", VectorError::OutOfRange, "empty")));
        }
        (Value::String(s), _) if s.len() > MAX_CASE => {
            return Err((
                None,
                field_err("case", VectorError::OverLimit, "case name too long"),
            ));
        }
        (Value::String(s), _) => s.clone(),
        _ => {
            return Err((
                None,
                field_err("case", VectorError::WrongType, "expected a string"),
            ));
        }
    };
    let named = |e: FieldErr| (Some(case.clone()), e);
    let (input, _) = o.req("in").map_err(named)?;
    let expected = match o.req("out").map_err(named)? {
        (Value::String(s), _) if s == "reject" => Expected::Reject,
        (Value::String(s), _) if s == "fault" => Expected::Fault,
        (out @ Value::Object(_), _) => Expected::Out(out),
        _ => {
            return Err(named(field_err(
                "out",
                VectorError::WrongType,
                "an object, \"reject\" or \"fault\"",
            )));
        }
    };
    if let Some((note, p)) = o.opt("note")
        && !note.is_string()
    {
        return Err(named(field_err(
            &p,
            VectorError::WrongType,
            "expected a string",
        )));
    }
    let ts_only = match o.opt("ts_only") {
        None => false,
        Some((t, p)) => json::bool_v(t, &p).map_err(named)?,
    };
    o.finish().map_err(named)?;
    Ok((case, (input, expected, ts_only)))
}

fn field_err(field: &str, error: VectorError, detail: &str) -> FieldErr {
    FieldErr {
        field: field.to_owned(),
        error,
        detail: detail.to_owned(),
    }
}

enum Outcome {
    Passed,
    Deferred(&'static str),
}

fn verdict(a: &Actual) -> &'static str {
    match a {
        Actual::Out(_) => "an output",
        Actual::Reject => "\"reject\"",
        Actual::Fault => "\"fault\"",
        Actual::TsOnlyRefused => "a ts_only refusal",
        Actual::Deferred(_) => "nothing (deferred)",
    }
}

fn evaluate(
    cat: &str,
    input: &Value,
    expected: &Expected<'_>,
    ts_only: bool,
    traces: Traces<'_>,
) -> R<Outcome> {
    if ts_only && !categories::takes_ts_only(cat) {
        return json::err(
            "ts_only",
            VectorError::TsOnlyConstructible,
            "this category has no ts_only rows",
        );
    }
    if cat == "fx_digest" {
        check_digest_out(expected)?;
    }
    let actual = if traces::is_trace(cat) {
        let parsed = traces::parse(cat, input)?;
        match traces {
            Traces::Run(engine) => traces::run(&parsed, engine)?,
            Traces::Defer => Actual::Deferred(AWAITING_ENGINE),
        }
    } else {
        match categories::dispatch(cat, input, ts_only) {
            Some(r) => r?,
            None => return json::err("", VectorError::UnknownCategory, "no dispatcher"),
        }
    };
    match (&actual, expected) {
        (Actual::Deferred(why), _) => Ok(Outcome::Deferred(why)),
        // C8 ts_only: the type refused construction; TS's `out` is not Rust's to compute.
        (Actual::TsOnlyRefused, _) => Ok(Outcome::Passed),
        (Actual::Reject, Expected::Reject) | (Actual::Fault, Expected::Fault) => {
            Ok(Outcome::Passed)
        }
        (Actual::Out(a), Expected::Out(e)) => match diff(e, a, "out") {
            None => Ok(Outcome::Passed),
            Some((field, detail)) => json::err(&field, VectorError::Mismatch, detail),
        },
        (a, e) => {
            let want = match e {
                Expected::Reject => "\"reject\"",
                Expected::Fault => "\"fault\"",
                Expected::Out(_) => "an output",
            };
            json::err(
                "out",
                VectorError::Mismatch,
                format!("expected {want}, Rust gave {}", verdict(a)),
            )
        }
    }
}

/// `fx_digest`'s value is compared by the nightly digests check, so here only its shape:
/// `{"sha256": <32 bytes of hex>}`.
fn check_digest_out(expected: &Expected<'_>) -> R<()> {
    let Expected::Out(v) = expected else {
        return json::err(
            "out",
            VectorError::WrongType,
            "a digest record has an output",
        );
    };
    let mut o = Obj::new(v, "out")?;
    o.hex_n::<32>("sha256")?;
    o.finish()?;
    Ok(())
}
