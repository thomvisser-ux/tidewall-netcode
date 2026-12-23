//! The Rust side of `vectors/async/f1` (docs/m2/design/async-log.md §6; M2-WP25): every row of every
//! category against netcore-async, on the real game. A reject compares its variant, the note the row
//! carries, which is stricter than C8's verdict: TS and Rust share these names. M2-WP21's grader
//! grades the tree against C8v2's table; this runner proves each row, with a positive control that it
//! can fail.

#[path = "../../netcore-async/tests/support/ttt.rs"]
mod ttt;

use std::fs;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use netcore_async::chain::{Applied, ChainError, Head, Replica, link_check};
use netcore_async::digest::{Domain, digest, genesis_hash, state_digest};
use netcore_async::session::{Session, SessionConfig, SessionError, Submission, Submitted, Time};
use netcore_async::wire::{
    CommandBytes, EntryFields, Genesis, Origin, Seat, SeatCount, decode_entry, decode_genesis,
    decode_snapshot, encode_entry, encode_genesis,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ttt::{Ttt, TttState};

const CATEGORIES: [&str; 7] = [
    "async_digest",
    "async_genesis",
    "async_entry",
    "async_link",
    "async_snapshot",
    "async_chain",
    "async_session",
];

fn dir() -> PathBuf {
    PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"))
        .join("../../vectors/async/f1")
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    assert_eq!(s.len() % 2, 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn arr32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().expect("32 bytes")
}

fn arr16(v: &Value) -> [u8; 16] {
    unhex(v).try_into().expect("16 bytes")
}

fn hx(b: &[u8]) -> Value {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").expect("a String takes it");
    }
    Value::String(s)
}

fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not an integer: {v}"))
}

/// A Debug value's variant name: `Conflict { head: 1 }` and `Applied` start with theirs.
fn variant(e: &impl std::fmt::Debug) -> String {
    format!("{e:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// A refusal as a row names it. `Codec`, `Wire` and `ResumeRefused` carry what they wrap, in Debug's
/// shape, without the byte a variant like `UnexpectedKind(2)` holds; anything else is its variant.
fn note_of(e: &impl std::fmt::Debug) -> String {
    let debug = format!("{e:?}");
    let name = variant(e);
    if !matches!(name.as_str(), "Codec" | "Wire" | "ResumeRefused") {
        return name;
    }
    // Drop every "(digits)".
    let mut out = String::new();
    let mut rest = debug.as_str();
    while let Some(open) = rest.find('(') {
        let (head, tail) = rest.split_at(open);
        out.push_str(head);
        let inner = &tail[1..];
        let digits = inner.chars().take_while(char::is_ascii_digit).count();
        if digits > 0 && inner[digits..].starts_with(')') {
            rest = &inner[digits + 1..];
        } else {
            out.push('(');
            rest = inner;
        }
    }
    out.push_str(rest);
    out
}

fn count(n: u64) -> SeatCount {
    SeatCount::new(u8::try_from(n).expect("small")).expect("a count")
}

fn seat(n: u64) -> Seat {
    Seat::new(u8::try_from(n).expect("small")).expect("a seat")
}

/// What a row produced: an `out` object, or a refusal to compare with its note.
enum Got {
    Out(Value),
    Refused(String),
}

fn digest_row(input: &Value) -> Got {
    let domain = match input["tag"].as_str() {
        Some("state") => Domain::State,
        Some("genesis") => Domain::Genesis,
        Some("entry") => Domain::Entry,
        other => panic!("a tag: {other:?}"),
    };
    Got::Out(json!({ "digest": hx(&digest(domain, &[&unhex(&input["bytes"])])) }))
}

fn genesis_row(input: &Value) -> Got {
    match input["op"].as_str() {
        Some("decode") => {
            let b = unhex(&input["bytes"]);
            match decode_genesis(&b) {
                Ok(g) => Got::Out(json!({
                    "sessionId": hx(&g.session_id),
                    "ruleId": hx(g.rule_id),
                    "seatCount": g.seat_count.get(),
                    "params": hx(g.params),
                    "initialState": hx(&g.initial_state),
                    "genesisHash": hx(&genesis_hash(&b)),
                })),
                Err(e) => Got::Refused(note_of(&e)),
            }
        }
        Some("encode") => {
            let rule_id = unhex(&input["ruleId"]);
            let params = unhex(&input["params"]);
            let b = encode_genesis(&Genesis {
                session_id: arr16(&input["sessionId"]),
                rule_id: &rule_id,
                seat_count: count(int(&input["seatCount"])),
                params: &params,
                initial_state: arr32(&input["initialState"]),
            })
            .expect("an encode row encodes");
            Got::Out(json!({ "bytes": hx(&b) }))
        }
        other => panic!("an op: {other:?}"),
    }
}

fn origin(n: u64) -> Origin {
    match n {
        0 => Origin::Submitted,
        1 => Origin::DeadlineDefault,
        _ => panic!("an origin: {n}"),
    }
}

fn entry_row(input: &Value) -> Got {
    match input["op"].as_str() {
        Some("decode") => {
            let b = unhex(&input["bytes"]);
            let prev = arr32(&input["prev"]);
            match decode_entry(&b) {
                Ok(e) => Got::Out(json!({
                    "version": e.fields.version.get(),
                    "seat": e.fields.seat.get(),
                    "origin": e.fields.origin.byte(),
                    "command": hx(e.fields.command.as_slice()),
                    "state": hx(&e.fields.state),
                    "hash": hx(&e.hash),
                    "entryHash": hx(&e.entry_hash(&prev)),
                    "linked": e.links(&prev),
                })),
                Err(e) => Got::Refused(note_of(&e)),
            }
        }
        Some("encode") => {
            let command = unhex(&input["command"]);
            let (b, _) = encode_entry(
                &arr32(&input["prev"]),
                &EntryFields {
                    version: NonZeroU32::new(u32::try_from(int(&input["version"])).expect("a u32"))
                        .expect("past 0"),
                    seat: seat(int(&input["seat"])),
                    origin: origin(int(&input["origin"])),
                    command: CommandBytes::new(&command).expect("within its cap"),
                    state: arr32(&input["state"]),
                },
            );
            Got::Out(json!({ "bytes": hx(&b) }))
        }
        other => panic!("an op: {other:?}"),
    }
}

fn link_row(input: &Value, ts_only: bool) -> Got {
    match input["op"].as_str() {
        Some("walk") => {
            let start = &input["start"];
            let (mut head, seats) = if let Some(g) = start.get("genesis") {
                let b = unhex(g);
                let d = decode_genesis(&b).expect("a start's genesis decodes");
                (
                    Head {
                        version: 0,
                        hash: genesis_hash(&b),
                    },
                    d.seat_count,
                )
            } else {
                (
                    Head {
                        version: u32::try_from(int(&start["version"])).expect("a u32"),
                        hash: arr32(&start["hash"]),
                    },
                    count(int(&start["seatCount"])),
                )
            };
            let mut verdicts = Vec::new();
            for rec in input["entries"].as_array().expect("entries") {
                let b = unhex(rec);
                let e = match decode_entry(&b) {
                    Ok(e) => e,
                    Err(e) => return Got::Refused(note_of(&ChainError::Wire(e))),
                };
                match link_check(&head, seats, &e) {
                    Ok(Applied::Applied) => {
                        head = Head {
                            version: e.fields.version.get(),
                            hash: e.hash,
                        };
                        verdicts.push(json!("Applied"));
                    }
                    Ok(other) => verdicts.push(json!(variant(&other))),
                    Err(err) => return Got::Refused(note_of(&err)),
                }
            }
            Got::Out(
                json!({ "verdicts": verdicts, "version": head.version, "hash": hx(&head.hash) }),
            )
        }
        Some("append") => {
            let cfg =
                SessionConfig::new(arr16(&input["sessionId"]), count(int(&input["seatCount"])));
            let mut s =
                Session::resume(Ttt, &cfg, &unhex(&input["snapshot"]), Time::from_micros(0))
                    .expect("it resumes");
            let command = unhex(&input["command"]);
            let r = s.submit(
                Time::from_micros(0),
                seat(int(&input["seat"])),
                Submission {
                    expected_version: u32::try_from(int(&input["expectedVersion"])).expect("a u32"),
                    request_id: input["requestId"].as_str().expect("an id").as_bytes(),
                    command: &command,
                },
            );
            match r {
                Ok(_) => Got::Out(json!({ "appended": true })),
                Err(e) => Got::Refused(note_of(&e)),
            }
        }
        Some("head") => {
            // A version no u32 holds, TS's refusal: here the type itself is the refusal.
            assert!(ts_only, "a head row is ts_only");
            let seats = input["seatCount"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok());
            if !seats.is_some_and(|n| SeatCount::new(n).is_some()) {
                return Got::Refused("SeatCountOutOfRange".to_owned());
            }
            let holds = input["version"]
                .as_u64()
                .is_some_and(|v| u32::try_from(v).is_ok());
            assert!(!holds, "a u32 holds {}", input["version"]);
            Got::Refused("VersionOutOfRange".to_owned())
        }
        other => panic!("an op: {other:?}"),
    }
}

fn snapshot_row(input: &Value) -> Got {
    let b = unhex(&input["bytes"]);
    match decode_snapshot(&b) {
        Ok(s) => {
            let mut out = Map::new();
            out.insert("genesisHash".to_owned(), hx(&s.genesis_hash));
            out.insert("version".to_owned(), json!(s.version));
            out.insert("head".to_owned(), hx(&s.head));
            if let Some(h) = s.head_entry {
                out.insert("prev".to_owned(), hx(&h.prev));
                out.insert("headEntry".to_owned(), hx(h.record));
            }
            // The largest row carries the state's digest, not its 2 MB of hex.
            if input.get("digestState") == Some(&Value::Bool(true)) {
                out.insert("stateDigest".to_owned(), hx(&state_digest(s.state)));
            } else {
                out.insert("state".to_owned(), hx(s.state));
            }
            Got::Out(Value::Object(out))
        }
        Err(e) => Got::Refused(note_of(&e)),
    }
}

fn state_hex(s: &TttState) -> Value {
    let mut out = s.board.to_vec();
    out.push(s.turn);
    out.push(s.winner);
    hx(&out)
}

fn chain_row(input: &Value) -> Got {
    let session = arr16(&input["session"]);
    let genesis = unhex(&input["genesis"]);
    let mut r = match Replica::new(Ttt, &genesis, &session) {
        Ok(r) => r,
        Err(e) => return Got::Refused(note_of(&e)),
    };
    let mut results = Vec::new();
    for op in input["ops"].as_array().expect("ops") {
        let bytes = unhex(&op["bytes"]);
        match op["op"].as_str() {
            Some("apply") => results.push(match r.apply(&bytes) {
                Ok(a) => json!(variant(&a)),
                Err(e) => json!({ "refused": note_of(&e) }),
            }),
            Some("reset") => results.push(match r.reset(&bytes) {
                Ok(a) => json!({
                    "adoptedFrom": a.from.version,
                    "adoptedTo": a.to.version,
                    "unverified": a.unverified_entries,
                    "wasUnusable": a.was_unusable,
                }),
                Err(e) => json!({ "refused": note_of(&e) }),
            }),
            other => panic!("an op: {other:?}"),
        }
    }
    let c = r.counters();
    let mut out = Map::new();
    out.insert("results".to_owned(), Value::Array(results));
    out.insert("version".to_owned(), json!(r.head().version));
    out.insert("hash".to_owned(), hx(&r.head().hash));
    out.insert("usable".to_owned(), json!(r.is_usable()));
    if let Ok(s) = r.state() {
        out.insert("state".to_owned(), state_hex(s));
    }
    out.insert(
        "counters".to_owned(),
        json!({ "applied": c.applied, "duplicateHead": c.duplicate_head, "stale": c.stale, "resets": c.resets }),
    );
    Got::Out(Value::Object(out))
}

/// TS's milliseconds as this crate's microseconds.
fn ms(v: &Value) -> Time {
    Time::from_micros(int(v).checked_mul(1000).expect("a vector's time fits"))
}

fn session_row(input: &Value) -> Got {
    let params = input.get("params").map(unhex).unwrap_or_default();
    let cfg = SessionConfig {
        params: &params,
        turn_timeout_micros: input
            .get("timeout")
            .map(|v| NonZeroU64::new(int(v) * 1000).expect("a timeout")),
        max_remembered_per_seat: input.get("remembered").map_or(
            SessionConfig::new([0; 16], count(1)).max_remembered_per_seat,
            |v| NonZeroUsize::new(usize::try_from(int(v)).expect("small")).expect("a cap"),
        ),
        max_retained_entries: input.get("retained").map_or(
            SessionConfig::new([0; 16], count(1)).max_retained_entries,
            |v| NonZeroUsize::new(usize::try_from(int(v)).expect("small")).expect("a cap"),
        ),
        ..SessionConfig::new(core::array::from_fn(|i| i as u8), count(2))
    };
    let start = ms(&input["start"]);
    let made = match input.get("resume") {
        Some(snap) => Session::resume(Ttt, &cfg, &unhex(snap), start),
        None => Session::new(Ttt, &cfg, start),
    };
    let mut s = match made {
        Ok(s) => s,
        Err(e) => return Got::Refused(note_of(&e)),
    };
    let refused = |e: &SessionError| match e {
        SessionError::Conflict { head } => json!({ "refused": "Conflict", "head": head }),
        other => json!({ "refused": note_of(other) }),
    };
    let mut results = Vec::new();
    for ev in input["events"].as_array().expect("events") {
        results.push(match ev["event"].as_str() {
            Some("submit") => {
                let command = unhex(&ev["command"]);
                let r = s.submit(
                    ms(&ev["now"]),
                    seat(int(&ev["seat"])),
                    Submission {
                        expected_version: u32::try_from(int(&ev["expectedVersion"]))
                            .expect("a u32"),
                        request_id: ev["requestId"].as_str().expect("an id").as_bytes(),
                        command: &command,
                    },
                );
                match r {
                    Ok(Submitted::Appended(e)) => json!({ "appended": hx(e.record()) }),
                    Ok(Submitted::Duplicate(e)) => json!({ "duplicate": hx(e.record()) }),
                    Err(e) => refused(&e),
                }
            }
            Some("update") => match s.update(ms(&ev["now"])) {
                Ok(None) => json!("idle"),
                Ok(Some(e)) => json!({ "default": hx(e.record()) }),
                Err(e) => refused(&e),
            },
            Some("entries") => {
                let r = s.entries_since(
                    u32::try_from(int(&ev["version"])).expect("a u32"),
                    u32::try_from(int(&ev["limit"])).expect("a u32"),
                );
                match r {
                    Ok(es) => {
                        json!({ "entries": es.iter().map(|e| hx(e.record())).collect::<Vec<_>>() })
                    }
                    Err(e) => refused(&e),
                }
            }
            Some("snapshot") => json!({ "snapshot": hx(&s.snapshot().expect("a snapshot")) }),
            other => panic!("an event: {other:?}"),
        });
    }
    let c = s.counters();
    Got::Out(json!({
        "results": results,
        "genesis": hx(s.genesis_record()),
        "version": s.head().version,
        "hash": hx(&s.head().hash),
        "state": state_hex(s.state()),
        "counters": {
            "appended": c.appended,
            "duplicates": c.duplicates,
            "deadlineDefaults": c.deadline_defaults,
            "deadlineNoAction": c.deadline_no_action,
            "deadlineRefused": c.deadline_refused,
            "requestsEvicted": c.requests_evicted,
        },
    }))
}

fn run_row(category: &str, input: &Value, ts_only: bool) -> Got {
    match category {
        "async_digest" => digest_row(input),
        "async_genesis" => genesis_row(input),
        "async_entry" => entry_row(input),
        "async_link" => link_row(input, ts_only),
        "async_snapshot" => snapshot_row(input),
        "async_chain" => chain_row(input),
        "async_session" => session_row(input),
        other => panic!("a category: {other}"),
    }
}

fn check_row(category: &str, record: &Value) -> Result<(), String> {
    let case = record["case"].as_str().ok_or("no case")?;
    let ts_only = record.get("ts_only") == Some(&Value::Bool(true));
    let got = run_row(category, &record["in"], ts_only);
    match (&record["out"], got) {
        (Value::String(s), Got::Refused(name)) if s == "reject" => {
            let expected = record["note"].as_str().ok_or("a reject with no note")?;
            if name == expected {
                Ok(())
            } else {
                Err(format!(
                    "{category}/{case}: refused {name}, the row says {expected}"
                ))
            }
        }
        (out, Got::Out(actual)) => {
            if *out == actual {
                Ok(())
            } else {
                Err(format!(
                    "{category}/{case}: out differs\n  row:  {out}\n  rust: {actual}"
                ))
            }
        }
        (out, Got::Refused(name)) => Err(format!(
            "{category}/{case}: refused {name}, the row says {out}"
        )),
    }
}

fn rows(category: &str) -> Vec<Value> {
    let text = fs::read_to_string(dir().join(format!("{category}.jsonl"))).expect("the file");
    text.lines()
        .map(|l| serde_json::from_str(l).expect("a JSON row"))
        .collect()
}

#[test]
fn every_row_of_every_category_passes_and_the_manifest_holds() {
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(dir().join("manifest.json")).expect("the manifest"),
    )
    .expect("JSON");
    assert_eq!(
        manifest["format"],
        json!(1),
        "the tree is keyed by its format"
    );
    let cats = manifest["categories"].as_object().expect("categories");
    assert_eq!(cats.len(), CATEGORIES.len());
    let mut findings = Vec::new();
    let mut read = 0_usize;
    for category in CATEGORIES {
        let entry = &cats[category];
        let bytes = fs::read(dir().join(format!("{category}.jsonl"))).expect("the file");
        let got: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            entry["sha256"].as_str(),
            Some(got.as_str()),
            "{category}: digest"
        );
        let records = rows(category);
        assert_eq!(
            records.len() as u64,
            int(&entry["count"]),
            "{category}: count"
        );
        assert!(
            records.len() as u64 >= int(&entry["min_count"]),
            "{category}: min_count"
        );
        for r in &records {
            read += 1;
            if let Err(f) = check_row(category, r) {
                findings.push(f);
            }
        }
    }
    assert!(
        findings.is_empty(),
        "{} of {read}:\n{}",
        findings.len(),
        findings.join("\n")
    );
    // A run that read nothing agrees with a working implementation.
    assert!(read > 200, "read {read} rows");
}

/// §6: the same 32 bytes under all three tags give three distinct digests.
#[test]
fn domain_separation_the_three_tags_disagree() {
    let digests: Vec<Value> = rows("async_digest")
        .iter()
        .filter(|r| r["case"].as_str().is_some_and(|c| c.starts_with("dig-d-")))
        .map(|r| r["out"]["digest"].clone())
        .collect();
    assert_eq!(digests.len(), 3);
    assert_ne!(digests[0], digests[1]);
    assert_ne!(digests[1], digests[2]);
    assert_ne!(digests[0], digests[2]);
}

/// Each divergence kind the replica and session can report has a row, seen to report it: the row's
/// own result names it, so a kind with no row fails here, not only in the grader.
#[test]
fn every_divergence_kind_has_a_vector_seen_to_diverge() {
    let mut seen = std::collections::BTreeSet::new();
    fn collect(v: &Value, seen: &mut std::collections::BTreeSet<String>) {
        match v {
            Value::Object(o) => {
                if let Some(Value::String(s)) = o.get("refused") {
                    seen.insert(s.split('(').next().unwrap_or(s).to_owned());
                }
                o.values().for_each(|x| collect(x, seen));
            }
            Value::Array(a) => a.iter().for_each(|x| collect(x, seen)),
            _ => {}
        }
    }
    for category in ["async_chain", "async_session", "async_link"] {
        for r in rows(category) {
            collect(&r["out"], &mut seen);
            if r["out"] == json!("reject") {
                let note = r["note"].as_str().expect("a note");
                seen.insert(note.split('(').next().unwrap_or(note).to_owned());
            }
        }
    }
    for kind in [
        // §4.1 and §4.3.
        "SessionMismatch",
        "RuleMismatch",
        "ParamsRejected",
        "GenesisStateMismatch",
        "Gap",
        "HashMismatch",
        "SeatNotInSession",
        "CommandUndecodable",
        "CommandRejected",
        "StateMismatch",
        "Wire",
        "Unusable",
        "SnapshotSessionMismatch",
        "SnapshotBehindHead",
        "SnapshotHeadMismatch",
        "SnapshotStateUndecodable",
        "SnapshotStateMismatch",
        // The session.
        "ChainExhausted",
        "CommandTooLarge",
        "Conflict",
        "Invalid",
        "RequestIdInvalid",
        "RequestIdReused",
        "TimeBackward",
        "VersionAhead",
        "EntriesPruned",
        "LimitInvalid",
        "ResumeRefused",
    ] {
        assert!(seen.contains(kind), "no vector shows {kind}; saw {seen:?}");
    }
}

/// The positive control: the runner must fail a row that is wrong, in each way a row can be.
#[test]
fn control_a_tampered_row_fails() {
    let mut failed = 0;
    let mut tried = 0;
    for category in CATEGORIES {
        for r in rows(category).into_iter().take(40) {
            tried += 1;
            let mut bad = r.clone();
            if r["out"] == json!("reject") {
                bad["note"] = json!("NotTheVariant");
            } else {
                bad["out"]["__planted"] = json!(1);
            }
            if check_row(category, &bad).is_err() {
                failed += 1;
            }
        }
    }
    assert!(tried > 100);
    assert_eq!(failed, tried, "a planted difference passed");
}
