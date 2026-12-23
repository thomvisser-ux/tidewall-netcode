//! The seeded property test for the runner's reading of untrusted vector files
//! (coding preferences › Verification; CONTRACTS.md C8): whatever the bytes, the runner
//! and the manifest reader end in a result or a typed finding, never a panic.
//!
//! Inputs are mutations of the hand-written samples, at the byte level (flips, cuts,
//! splices, CRs) and at the JSON level (any value swapped for another of any type, width or
//! shape), so most of them reach deep into each category's reader rather than failing at
//! the JSON parse. The generator is splitmix64 with a fixed seed; a failure prints the
//! iteration, so it replays.

mod support;

use netcore_difftest::engine::{
    ConnOutput, ConnTrace, EngineError, ReceiverResult, ReceiverTrace, ReplayOp,
};
use serde_json::{Value, json};
use support::run::{Report, Traces, parse_manifest, run_jsonl};
use support::traces::Engine;

/// splitmix64 (Steele, Lea and Flood), the test generator the M1 rules name.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// An engine that answers every trace with empty results, so the encoders run too.
struct Empty;

impl Engine for Empty {
    fn replay(&self, ops: &[ReplayOp]) -> Vec<bool> {
        vec![false; ops.len()]
    }
    fn receiver(&self, _: &ReceiverTrace) -> Result<Vec<ReceiverResult>, EngineError> {
        Ok(vec![ReceiverResult::TxOk])
    }
    fn conn(&self, _: &ConnTrace) -> Result<ConnOutput, EngineError> {
        Ok(ConnOutput {
            initial: vec![],
            results: vec![],
        })
    }
}

/// Values of every JSON type and of every width boundary the readers judge.
fn palette(rng: &mut SplitMix64) -> Value {
    let choices = [
        json!(null),
        json!(true),
        json!(0),
        json!(-1),
        json!(1.5),
        json!(255),
        json!(256),
        json!(65535),
        json!(65536),
        json!(4294967295u64),
        json!(4294967296u64),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(""),
        json!("0"),
        json!("00"),
        json!("ff"),
        json!("FF"),
        json!("abc"),
        json!("9007199254740992"),
        json!("18446744073709551616"),
        json!("reject"),
        json!("fault"),
        json!("tx"),
        json!("rx"),
        json!("deliver"),
        json!("seal"),
        json!("var_bytes"),
        json!([]),
        json!([1, 2, 3]),
        json!([{}]),
        json!({}),
        json!({"op": "check", "counter": "1"}),
        json!({"event": "tx", "count": 1}),
    ];
    choices[rng.below(choices.len())].clone()
}

/// Counts the nodes of `v`.
fn nodes(v: &Value) -> usize {
    1 + match v {
        Value::Array(a) => a.iter().map(nodes).sum(),
        Value::Object(o) => o.values().map(nodes).sum(),
        _ => 0,
    }
}

/// Replaces node `target` (pre-order) with `with`, or drops it from its parent when
/// `with` is `None`. Returns whether it was found.
fn replace(v: &mut Value, target: &mut usize, with: &mut Option<Option<Value>>) -> bool {
    if *target == 0 {
        if let Some(Some(w)) = with.take() {
            *v = w;
        }
        return true;
    }
    *target -= 1;
    match v {
        Value::Array(a) => {
            for i in 0..a.len() {
                if *target == 0 && matches!(with, Some(None)) {
                    a.remove(i);
                    return true;
                }
                if replace(&mut a[i], target, with) {
                    return true;
                }
            }
            false
        }
        Value::Object(o) => {
            let keys: Vec<String> = o.keys().cloned().collect();
            for k in keys {
                if *target == 0 && matches!(with, Some(None)) {
                    o.remove(&k);
                    return true;
                }
                if replace(o.get_mut(&k).unwrap(), target, with) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn mutate_json(line: &str, rng: &mut SplitMix64) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(line) else {
        return line.to_owned();
    };
    for _ in 0..=rng.below(3) {
        let mut target = rng.below(nodes(&v));
        let mut with = Some(if rng.below(4) == 0 {
            None
        } else {
            Some(palette(rng))
        });
        replace(&mut v, &mut target, &mut with);
    }
    v.to_string()
}

fn mutate_bytes(text: &[u8], donor: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut b = text.to_vec();
    match rng.below(5) {
        0 if !b.is_empty() => {
            let i = rng.below(b.len());
            b[i] ^= 1 << rng.below(8);
        }
        1 => b.truncate(rng.below(b.len() + 1)),
        2 => {
            let at = rng.below(b.len() + 1);
            let from = rng.below(donor.len() + 1);
            let to = from + rng.below(donor.len() - from + 1);
            b.splice(at..at, donor[from..to].iter().copied());
        }
        3 => {
            let at = rng.below(b.len() + 1);
            b.insert(at, [b'\r', b'\n', b'"', b'{', 0xff][rng.below(5)]);
        }
        _ => {
            let at = rng.below(b.len() + 1);
            b.insert(at, u8::try_from(rng.below(256)).unwrap());
        }
    }
    b
}

fn samples() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(support::samples_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "jsonl") {
            let cat = p.file_stem().unwrap().to_string_lossy().into_owned();
            out.push((cat, std::fs::read_to_string(&p).unwrap()));
        }
    }
    out.sort();
    out
}

#[test]
fn malformed_records_end_in_typed_findings() {
    let files = samples();
    assert!(files.len() >= 15, "the samples are the seed corpus");
    let all: String = files.iter().map(|(_, t)| t.as_str()).collect();
    let mut rng = SplitMix64(0x6e65_7463_6f72_6539);
    let mut findings = 0usize;
    for iteration in 0..6000 {
        let (cat, text) = &files[rng.below(files.len())];
        let lines: Vec<&str> = text.lines().collect();
        let line = lines[rng.below(lines.len())];
        let input: Vec<u8> = if iteration % 2 == 0 {
            format!("{}\n", mutate_json(line, &mut rng)).into_bytes()
        } else {
            mutate_bytes(text.as_bytes(), all.as_bytes(), &mut rng)
        };
        let traces = if rng.below(2) == 0 {
            Traces::Defer
        } else {
            Traces::Run(&Empty)
        };
        let mut report = Report::default();
        // A panic here fails the test with the iteration in the backtrace's frame; the
        // seed is fixed, so it replays.
        run_jsonl(cat, &input, traces, &mut report);
        findings += report.findings.len();
        for f in &report.findings {
            assert!(!f.category.is_empty(), "iteration {iteration}: {f}");
        }
    }
    // The mutations must actually reach the error paths.
    assert!(
        findings > 1000,
        "only {findings} findings: the mutator is too gentle"
    );
}

#[test]
fn malformed_manifests_end_in_typed_errors() {
    let manifest = std::fs::read(support::samples_dir().join("manifest.json")).unwrap();
    let text = String::from_utf8(manifest.clone()).unwrap();
    assert!(parse_manifest(&manifest).is_ok());
    let mut rng = SplitMix64(0x6d61_6e69_6665_7374);
    let mut errors = 0usize;
    for _ in 0..3000 {
        let bytes = if rng.below(2) == 0 {
            mutate_json(&text, &mut rng).into_bytes()
        } else {
            mutate_bytes(&manifest, &manifest, &mut rng)
        };
        if parse_manifest(&bytes).is_err() {
            errors += 1;
        }
    }
    assert!(
        errors > 1000,
        "only {errors} errors: the mutator is too gentle"
    );
}
