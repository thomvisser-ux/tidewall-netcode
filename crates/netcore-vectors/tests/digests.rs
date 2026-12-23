//! The Rust recomputation of the exhaustive and sampled kernel digests (CONTRACTS.md C8
//! `fx_digest`). Owned by WP2; pre-created by WP0 here, the one crate with `sha2`.
//!
//! Record format (C8 Digests): `0x00 ‖ i32le result` for a value, `0x01 ‖ 00000000` for a
//! sim fault.
//! - Unary ops `neg`, `abs`, `from_int`, `to_int` and `sqrt` (domain `exhaustive`): one
//!   record per x = 0..2³² − 1 in order, each x read as i32.
//! - Binary ops `mul`, `div`, `ratio` and `clamp` (domain `sampled`): one record per tuple of
//!   the special-value set S, in S's listed order with the first operand varying slowest,
//!   then 2²⁴ sampled tuples. Each op starts a fresh `Xoshiro128ss::seed(0x4d500001)`, and
//!   each sampled tuple draws its operands in order (a, b, then c for clamp), each one
//!   `next()` read as i32.
//!
//! The full digests are expensive, so their tests are `#[ignore]`d and run by the nightly
//! digests check, in release:
//! `cargo test --release -p netcore-vectors --test digests -- --ignored --nocapture`.
//! When `vectors/v1/fx_digest.jsonl` exists, each compares against its record there;
//! until then, it prints the digest it computed. The fast tests below pin the record
//! format, the enumeration order and the sampling on small ranges.

use std::fmt::Write as _;
use std::path::PathBuf;

// netcore-base is reached through netcore-proto's re-export, the crate's one dependency.
use netcore_proto::base::fixed::{Fx, SimFault};
use netcore_proto::base::rng::Xoshiro128ss;
use sha2::{Digest, Sha256};

const FX_ONE: i32 = 1 << 16;

/// The C8 special-value set S, in its listed order.
const S: [i32; 15] = [
    i32::MIN,
    i32::MIN + 1,
    -FX_ONE - 1,
    -FX_ONE,
    -FX_ONE + 1,
    -2,
    -1,
    0,
    1,
    2,
    FX_ONE - 1,
    FX_ONE,
    FX_ONE + 1,
    i32::MAX - 1,
    i32::MAX,
];

/// The sampled tuples per binary op.
const SAMPLES: u32 = 1 << 24;

/// The sampling generator's seed (the test harness protocolId).
const SAMPLE_SEED: u32 = 0x4d50_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unary {
    Neg,
    Abs,
    FromInt,
    ToInt,
    Sqrt,
}

impl Unary {
    const ALL: [Self; 5] = [Self::Neg, Self::Abs, Self::FromInt, Self::ToInt, Self::Sqrt];

    fn name(self) -> &'static str {
        match self {
            Self::Neg => "neg",
            Self::Abs => "abs",
            Self::FromInt => "from_int",
            Self::ToInt => "to_int",
            Self::Sqrt => "sqrt",
        }
    }

    fn apply(self, x: i32) -> Result<i32, SimFault> {
        match self {
            Self::Neg => Ok((-Fx(x)).0),
            Self::Abs => Ok(Fx(x).abs().0),
            Self::FromInt => Ok(Fx::from_int(x).0),
            Self::ToInt => Ok(Fx(x).to_int()),
            Self::Sqrt => Fx(x).sqrt().map(|r| r.0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Binary {
    Mul,
    Div,
    Ratio,
    Clamp,
}

impl Binary {
    const ALL: [Self; 4] = [Self::Mul, Self::Div, Self::Ratio, Self::Clamp];

    fn name(self) -> &'static str {
        match self {
            Self::Mul => "mul",
            Self::Div => "div",
            Self::Ratio => "ratio",
            Self::Clamp => "clamp",
        }
    }

    /// The operand count: 3 for clamp, 2 otherwise.
    fn arity(self) -> usize {
        if self == Self::Clamp { 3 } else { 2 }
    }

    /// The op on `ops[..arity]`.
    fn apply(self, ops: [i32; 3]) -> Result<i32, SimFault> {
        let [a, b, c] = ops;
        match self {
            Self::Mul => Ok(Fx(a).mul(Fx(b)).0),
            Self::Div => Fx(a).div(Fx(b)).map(|r| r.0),
            Self::Ratio => Fx::ratio(a, b).map(|r| r.0),
            Self::Clamp => Fx(a).clamp(Fx(b), Fx(c)).map(|r| r.0),
        }
    }
}

/// The 5-byte record of one result.
fn record(r: Result<i32, SimFault>) -> [u8; 5] {
    match r {
        Ok(v) => {
            let [b0, b1, b2, b3] = v.to_le_bytes();
            [0x00, b0, b1, b2, b3]
        }
        Err(_) => [0x01, 0, 0, 0, 0],
    }
}

/// SHA-256 over a stream of records, buffered so the hasher sees large updates.
struct RecordHasher {
    hasher: Sha256,
    buf: Vec<u8>,
}

impl RecordHasher {
    /// Records per hasher update.
    const CHUNK: usize = 1 << 16;

    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            buf: Vec::with_capacity(5 * Self::CHUNK),
        }
    }

    fn push(&mut self, r: Result<i32, SimFault>) {
        self.buf.extend_from_slice(&record(r));
        if self.buf.len() >= 5 * Self::CHUNK {
            self.hasher.update(&self.buf);
            self.buf.clear();
        }
    }

    fn finish(mut self) -> String {
        self.hasher.update(&self.buf);
        hex(&self.hasher.finalize())
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

/// The records of a unary op over `xs` (u32 values, each read as i32), in order.
fn unary_digest(op: Unary, xs: impl Iterator<Item = u32>) -> String {
    let mut h = RecordHasher::new();
    for x in xs {
        h.push(op.apply(x.cast_signed()));
    }
    h.finish()
}

/// Every tuple of S for an op, in S's order with the first operand varying slowest.
fn s_tuples(arity: usize) -> Vec<[i32; 3]> {
    let mut out = Vec::new();
    for &a in &S {
        for &b in &S {
            if arity == 2 {
                out.push([a, b, 0]);
            } else {
                for &c in &S {
                    out.push([a, b, c]);
                }
            }
        }
    }
    out
}

/// The first `samples` sampled tuples of an op, from a fresh generator.
fn sampled_tuples(arity: usize, samples: u32) -> impl Iterator<Item = [i32; 3]> {
    let mut g = Xoshiro128ss::seed(SAMPLE_SEED);
    (0..samples).map(move |_| {
        let mut t = [0i32; 3];
        for slot in t.iter_mut().take(arity) {
            *slot = g.next().cast_signed();
        }
        t
    })
}

/// The records of a binary op: every tuple of S, then `samples` sampled tuples.
fn binary_digest(op: Binary, samples: u32) -> String {
    let mut h = RecordHasher::new();
    for t in s_tuples(op.arity()) {
        h.push(op.apply(t));
    }
    for t in sampled_tuples(op.arity(), samples) {
        h.push(op.apply(t));
    }
    h.finish()
}

// ---- The vectors file, once WP7 generates it. ----

fn vectors_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1/fx_digest.jsonl")
}

/// The committed digest for `(op, domain)`, or `None` while the file does not exist. A
/// file that exists but lacks the record, or holds it twice, fails.
fn committed_digest(op: &str, domain: &str) -> Option<String> {
    let path = vectors_file();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => panic!("reading {}: {e}", path.display()),
    };
    let mut found = Vec::new();
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("{}:{}: {e}", path.display(), i + 1));
        let input = &v["in"];
        if input["op"] == op && input["domain"] == domain {
            let sha = v["out"]["sha256"]
                .as_str()
                .unwrap_or_else(|| panic!("{}:{}: no out.sha256", path.display(), i + 1));
            found.push(sha.to_owned());
        }
    }
    match found.as_slice() {
        [one] => Some(one.clone()),
        _ => panic!(
            "{} holds {} records for {op}/{domain}",
            path.display(),
            found.len()
        ),
    }
}

fn check(op: &str, domain: &str, computed: &str, started: std::time::Instant) {
    let secs = started.elapsed().as_secs_f64();
    match committed_digest(op, domain) {
        Some(want) => {
            assert_eq!(computed, want, "fx_digest {op}/{domain}");
            println!("fx_digest {op} {domain} {computed} matches ({secs:.1}s)");
        }
        None => println!(
            "fx_digest {op} {domain} {computed} computed; no vectors/v1/fx_digest.jsonl to \
             compare against ({secs:.1}s)"
        ),
    }
}

fn run_unary(op: Unary) {
    let started = std::time::Instant::now();
    let d = unary_digest(op, 0..=u32::MAX);
    check(op.name(), "exhaustive", &d, started);
}

fn run_binary(op: Binary) {
    let started = std::time::Instant::now();
    let d = binary_digest(op, SAMPLES);
    check(op.name(), "sampled", &d, started);
}

#[test]
#[ignore = "exhaustive over 2^32 inputs; run in release by the nightly digests check"]
fn fx_digest_neg() {
    run_unary(Unary::Neg);
}

#[test]
#[ignore = "exhaustive over 2^32 inputs; run in release by the nightly digests check"]
fn fx_digest_abs() {
    run_unary(Unary::Abs);
}

#[test]
#[ignore = "exhaustive over 2^32 inputs; run in release by the nightly digests check"]
fn fx_digest_from_int() {
    run_unary(Unary::FromInt);
}

#[test]
#[ignore = "exhaustive over 2^32 inputs; run in release by the nightly digests check"]
fn fx_digest_to_int() {
    run_unary(Unary::ToInt);
}

#[test]
#[ignore = "exhaustive over 2^32 inputs; run in release by the nightly digests check"]
fn fx_digest_sqrt() {
    run_unary(Unary::Sqrt);
}

#[test]
#[ignore = "2^24 sampled tuples; run in release by the nightly digests check"]
fn fx_digest_mul() {
    run_binary(Binary::Mul);
}

#[test]
#[ignore = "2^24 sampled tuples; run in release by the nightly digests check"]
fn fx_digest_div() {
    run_binary(Binary::Div);
}

#[test]
#[ignore = "2^24 sampled tuples; run in release by the nightly digests check"]
fn fx_digest_ratio() {
    run_binary(Binary::Ratio);
}

#[test]
#[ignore = "2^24 sampled tuples; run in release by the nightly digests check"]
fn fx_digest_clamp() {
    run_binary(Binary::Clamp);
}

// ---- Fast tests of the format, the order and the sampling. ----

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[test]
fn record_format() {
    assert_eq!(record(Ok(0)), [0, 0, 0, 0, 0]);
    assert_eq!(record(Ok(-1)), [0, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(record(Ok(0x0102_0304)), [0, 4, 3, 2, 1]);
    assert_eq!(record(Err(SimFault::NegativeSqrt)), [1, 0, 0, 0, 0]);
    assert_eq!(record(Err(SimFault::DivideByZero)), [1, 0, 0, 0, 0]);
    assert_eq!(record(Err(SimFault::InvertedClamp)), [1, 0, 0, 0, 0]);
}

/// The digest of a small range, against the same records written out by hand and hashed in
/// one call: the buffering and the u32-then-i32 order agree with the definition.
#[test]
fn unary_digest_matches_hand_built_records() {
    // neg over 0..4: 0, −1, −2, −3.
    let mut want = Vec::new();
    for v in [0i32, -1, -2, -3] {
        want.push(0u8);
        want.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(unary_digest(Unary::Neg, 0..4), sha256_hex(&want));

    // sqrt across the sign boundary in u32 order: x = 2³¹ − 2, 2³¹ − 1, then 2³¹ (INT_MIN,
    // a fault) and 2³¹ + 1.
    let xs = (1u32 << 31) - 2..(1u32 << 31) + 2;
    let mut want = Vec::new();
    for x in xs.clone() {
        let r = Fx(x.cast_signed()).sqrt();
        match r {
            Ok(v) => {
                want.push(0);
                want.extend_from_slice(&v.0.to_le_bytes());
            }
            Err(_) => want.extend_from_slice(&[1, 0, 0, 0, 0]),
        }
    }
    assert_eq!(want[5], 0, "x = 2^31 - 1 is a value");
    assert_eq!(want[10], 1, "x = 2^31 is INT_MIN, a fault");
    assert_eq!(unary_digest(Unary::Sqrt, xs), sha256_hex(&want));
}

/// A range longer than one buffered chunk hashes as the concatenated records do.
#[test]
fn buffering_spans_chunks() {
    let n = (RecordHasher::CHUNK as u32) * 2 + 7;
    let mut want = Vec::new();
    for op in Unary::ALL {
        want.clear();
        for x in 0..n {
            want.extend_from_slice(&record(op.apply(x.wrapping_mul(0x9E37_79B9).cast_signed())));
        }
        let got = unary_digest(op, (0..n).map(|x| x.wrapping_mul(0x9E37_79B9)));
        assert_eq!(got, sha256_hex(&want), "{}", op.name());
    }
}

#[test]
fn s_tuple_order() {
    let pairs = s_tuples(2);
    assert_eq!(pairs.len(), 225);
    assert_eq!(pairs[0], [i32::MIN, i32::MIN, 0]);
    assert_eq!(pairs[1], [i32::MIN, i32::MIN + 1, 0]);
    assert_eq!(pairs[15], [i32::MIN + 1, i32::MIN, 0]);
    let triples = s_tuples(3);
    assert_eq!(triples.len(), 3375);
    assert_eq!(triples[1], [i32::MIN, i32::MIN, i32::MIN + 1]);
    assert_eq!(triples[15], [i32::MIN, i32::MIN + 1, i32::MIN]);
    assert_eq!(triples[225], [i32::MIN + 1, i32::MIN, i32::MIN]);
}

/// Sampled tuples draw a, b (and c) in order from one fresh generator per op.
#[test]
fn sampling_draws_in_order() {
    let mut g = Xoshiro128ss::seed(0x4d50_0001);
    let draws: Vec<i32> = (0..9).map(|_| g.next().cast_signed()).collect();
    let pairs: Vec<_> = sampled_tuples(2, 3).collect();
    assert_eq!(
        pairs,
        [
            [draws[0], draws[1], 0],
            [draws[2], draws[3], 0],
            [draws[4], draws[5], 0]
        ]
    );
    let triples: Vec<_> = sampled_tuples(3, 3).collect();
    assert_eq!(
        triples,
        [
            [draws[0], draws[1], draws[2]],
            [draws[3], draws[4], draws[5]],
            [draws[6], draws[7], draws[8]]
        ]
    );
}

/// The binary digest on a few samples is the S tuples' records then the samples', against
/// a hand-built stream.
#[test]
fn binary_digest_matches_hand_built_records() {
    for op in Binary::ALL {
        let mut want = Vec::new();
        for t in s_tuples(op.arity())
            .into_iter()
            .chain(sampled_tuples(op.arity(), 1000))
        {
            want.extend_from_slice(&record(op.apply(t)));
        }
        assert_eq!(binary_digest(op, 1000), sha256_hex(&want), "{}", op.name());
    }
}

/// The fault rows appear where they must in the S tuples.
#[test]
fn faults_in_s_tuples() {
    let faults = |op: Binary| {
        s_tuples(op.arity())
            .into_iter()
            .filter(|&t| op.apply(t).is_err())
            .count()
    };
    assert_eq!(faults(Binary::Mul), 0);
    assert_eq!(faults(Binary::Div), 15); // b = 0
    // ratio faults when fromInt(d) = 0: d ∈ {INT_MIN, −FX_ONE, 0, FX_ONE}.
    assert_eq!(faults(Binary::Ratio), 60);
    // clamp faults when lo > hi: 105 of the 225 (lo, hi) pairs, for each of 15 a.
    assert_eq!(faults(Binary::Clamp), 15 * 105);
}
