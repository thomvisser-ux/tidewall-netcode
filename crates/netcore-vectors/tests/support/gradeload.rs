//! Loads `<category>.jsonl` for the graders: `vectors/v1` (exit 1) and `vectors/async/f1`
//! (C8v2). It reads the files a table names, never the manifest, and extracts only what the
//! graders check: the case name, the `ts_only` flag, `in.op`, `in.domain`, `in.a`, `in.b`,
//! `in.c`, and the kinds the record reaches.

use std::collections::BTreeMap;
use std::path::Path;

use netcore_vectors::c8::CATEGORIES;
use netcore_vectors::grade::GradeRecord;
use netcore_vectors::{Finding, VectorError};
use serde_json::Value;

use super::run::{MAX_FILE, MAX_LINE, Report, lines, read_capped};

/// The grader's view of `dir`, and the findings of reading it. A category whose file is
/// absent has no entry, which the grader reports.
pub fn load(dir: &Path) -> (BTreeMap<String, Vec<GradeRecord>>, Vec<Finding>) {
    let names: Vec<&str> = CATEGORIES.iter().map(|c| c.name).collect();
    load_named(dir, &names)
}

/// [`load`] for the categories `names`.
pub fn load_named(
    dir: &Path,
    names: &[&str],
) -> (BTreeMap<String, Vec<GradeRecord>>, Vec<Finding>) {
    let mut files = BTreeMap::new();
    let mut report = Report::default();
    for name in names {
        let path = dir.join(format!("{name}.jsonl"));
        if !path.is_file() {
            continue;
        }
        let bytes = match read_capped(&path, MAX_FILE) {
            Ok(b) => b,
            Err((e, d)) => {
                report.findings.push(Finding::new(*name, "", "", e, d));
                continue;
            }
        };
        let Some(lines) = lines(name, &bytes, &mut report) else {
            continue;
        };
        let mut records = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            match grade_record(line) {
                Ok(r) => records.push(r),
                Err(detail) => report.findings.push(Finding::new(
                    *name,
                    format!("line {}", i.wrapping_add(1)),
                    "",
                    VectorError::Json,
                    detail,
                )),
            }
        }
        files.insert((*name).to_owned(), records);
    }
    (files, report.findings)
}

fn grade_record(line: &str) -> Result<GradeRecord, String> {
    if line.len() > MAX_LINE {
        return Err(format!("line over {MAX_LINE} bytes"));
    }
    let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let case = v
        .get("case")
        .and_then(Value::as_str)
        .ok_or("no string `case`")?
        .to_owned();
    let input = v.get("in");
    let text = |k: &str| {
        input
            .and_then(|i| i.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let int = |k: &str| {
        input
            .and_then(|i| i.get(k))
            .and_then(Value::as_i64)
            .and_then(|x| i32::try_from(x).ok())
    };
    Ok(GradeRecord {
        case,
        ts_only: v.get("ts_only").and_then(Value::as_bool) == Some(true),
        op: text("op"),
        domain: text("domain"),
        operands: [int("a"), int("b"), int("c")],
        kinds: kinds(&v),
    })
}

/// A variant name: the text before any `(`, as `Wire(Codec(Truncated))` is `Wire`.
fn variant(s: &str) -> String {
    s.split('(').next().unwrap_or(s).to_owned()
}

/// The kinds a record reaches: its `note`, and each `out.results` entry that is a string
/// (`Applied`, `Stale`) or an object with a string `refused`.
fn kinds(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .get("note")
        .and_then(Value::as_str)
        .map(variant)
        .into_iter()
        .collect();
    let results = v
        .get("out")
        .and_then(|o| o.get("results"))
        .and_then(Value::as_array);
    for r in results.into_iter().flatten() {
        if let Some(s) = r
            .as_str()
            .or_else(|| r.get("refused").and_then(Value::as_str))
        {
            out.push(variant(s));
        }
    }
    out
}
