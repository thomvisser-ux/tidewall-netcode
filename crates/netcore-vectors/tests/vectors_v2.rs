//! `vectors/v2` (docs/m2/CONTRACTS.md C8v2): the grader over C8v2's table, its positive
//! controls, and the runner, which passes every record of every generated category through
//! the Rust side of its C9v2 target (netcore-difftest's harness, which calls netcore-proto's
//! own v2 decoders) and compares the output with the record's `out`, byte for byte in C9's
//! encoding, or the reject with the reject.

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use netcore_difftest::codec::OutputWriter;
use netcore_difftest::{Class, Target, harness};
use netcore_lockstep::wire::InputStorage;
use netcore_lockstep::wire::v2::{decode_inputs_v2, reconstruct_tick};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::token::v2::{decode_token_plaintext_v2, seal_token_v2};
use netcore_proto::token::{TokenFieldsV2, TokenScratchV2};
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{BlobFields, BlobScratch, decode_blob_plaintext, seal_blob};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_replication::ClientError;
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{NoPrediction, ReplicationClientV2};
use netcore_replication::wire::{
    INPUTS_PER_PACKET, decode_input_v2 as decode_input_v2_rep, reconstruct_ack, reconstruct_seq,
};
use netcore_sim::arena::Arena;
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Simulation, Tick};
use netcore_vectors::c8v2::{self, CATEGORIES, Minima, PROTOCOL_ID};
use netcore_vectors::grade::GradeRecord;
use netcore_vectors::{Finding, VectorError};
use serde_json::Value;
use support::gradeload::load_named;

fn tree() -> PathBuf {
    PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"))
        .join("../..")
        .join(c8v2::DIR)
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

fn generated() -> Vec<&'static c8v2::Category> {
    CATEGORIES
        .iter()
        .filter(|c| matches!(c.minima, Minima::Lettered { .. }))
        .collect()
}

fn has(f: &[Finding], cat: &str, case: &str, error: VectorError) -> bool {
    f.iter()
        .any(|x| x.category == cat && x.case == case && x.error == error)
}

// ------------------------------------------------------------------ the grader

/// M2-WP21 Done (1), as far as it is generated: every generated category meets C8v2's table,
/// and the only findings are the categories still pending, each reported missing.
#[test]
fn vectors_v2_meet_c8v2_for_every_generated_category() {
    let files = committed();
    let findings = c8v2::grade(&files);
    let pending: Vec<&str> = CATEGORIES
        .iter()
        .filter(|c| c.minima == Minima::Pending)
        .map(|c| c.name)
        .collect();
    let unexpected: Vec<String> = findings
        .iter()
        .filter(|f| {
            !(f.error == VectorError::MissingCategoryFile && pending.contains(&f.category.as_str()))
        })
        .map(ToString::to_string)
        .collect();
    assert!(unexpected.is_empty(), "{}", unexpected.join("\n"));
    assert_eq!(findings.len(), pending.len(), "each pending category once");
    eprintln!(
        "vectors_v2: {} categories generated and graded, {} pending: {}",
        generated().len(),
        pending.len(),
        pending.join(", ")
    );
}

/// A pending category has no committed file, and every committed file is a graded category:
/// a file cannot be added without its minima in the table.
#[test]
fn the_committed_files_are_exactly_the_generated_categories() {
    let mut on_disk: Vec<String> = std::fs::read_dir(tree())
        .expect("vectors/v2 reads")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut want: Vec<String> = generated().iter().map(|c| c.file_name()).collect();
    want.push("manifest.json".to_owned());
    want.sort();
    assert_eq!(on_disk, want);
}

/// The manifest names C8v2's protocolId, and its classes and min_counts are the table's.
#[test]
fn the_manifest_agrees_with_the_table() {
    let text = std::fs::read_to_string(tree().join("manifest.json")).expect("manifest");
    let m: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(m["protocolId"].as_u64(), Some(u64::from(PROTOCOL_ID)));
    let cats = m["categories"].as_object().expect("categories");
    assert_eq!(cats.len(), generated().len());
    for c in generated() {
        let Minima::Lettered { min_count, .. } = c.minima else {
            unreachable!("generated() keeps lettered rows only")
        };
        let e = &cats[c.name];
        assert_eq!(e["class"].as_str(), Some(c.class.name()), "{}", c.name);
        assert_eq!(
            e["min_count"].as_u64(),
            Some(u64::from(min_count)),
            "{}",
            c.name
        );
    }
}

/// Positive control: an empty tree fails every graded category, as a loader that read
/// nothing would.
#[test]
fn an_empty_tree_fails_every_graded_category() {
    let findings = c8v2::grade(&BTreeMap::new());
    let graded = CATEGORIES
        .iter()
        .filter(|c| c.minima != Minima::Gated)
        .count();
    assert_eq!(findings.len(), graded, "{findings:#?}");
    assert!(
        findings
            .iter()
            .all(|f| f.error == VectorError::MissingCategoryFile)
    );
}

/// Positive control: a removed vector is a missing case, by name, bare or numbered.
#[test]
fn a_removed_vector_is_a_missing_case() {
    for (cat, base) in [
        ("disconnect", "dc-d"),
        ("disconnect", "dc-a"),
        ("addr_set", "as-n"),
        ("client_token_v2", "ct2-g"),
        ("counter_reconstruct", "rc-f"),
        ("short_header", "sh-h"),
        ("refuse_plaintext", "rfp-c"),
    ] {
        let mut files = committed();
        let rows = files.get_mut(cat).expect("committed");
        let before = rows.len();
        rows.retain(|r| r.case != base && !r.case.starts_with(&format!("{base}-")));
        assert!(
            rows.len() < before,
            "{cat} {base}: the control removed nothing"
        );
        let findings = c8v2::grade(&files);
        assert!(
            has(&findings, cat, base, VectorError::MissingCase),
            "{cat} {base}: {findings:#?}"
        );
    }
}

/// Positive control: each generated category one record below its min_count.
#[test]
fn a_category_below_min_count_fails() {
    for c in generated() {
        let mut files = committed();
        let rows = files.get_mut(c.name).expect("committed");
        let Some(last) = rows.pop() else {
            panic!("{} is empty", c.name)
        };
        let findings = c8v2::grade(&files);
        assert!(
            has(&findings, c.name, "", VectorError::BelowMinCount),
            "{} without {}: {findings:#?}",
            c.name,
            last.case
        );
    }
}

/// A duplicated case name is a finding.
#[test]
fn a_duplicate_case_is_a_finding() {
    let mut files = committed();
    let rows = files.get_mut("short_header").expect("committed");
    let first = rows[0].clone();
    rows.push(first);
    let findings = c8v2::grade(&files);
    assert!(
        findings
            .iter()
            .any(|f| f.category == "short_header" && f.error == VectorError::DuplicateCase)
    );
}

// ------------------------------------------------------------------ the runner

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    assert_eq!(s.len() % 2, 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().unwrap_or_else(|| panic!("not a u32: {v}"))).expect("u32")
}

fn u64_of(v: &Value) -> u64 {
    v.as_str()
        .unwrap_or_else(|| panic!("a u64 is a decimal string: {v}"))
        .parse()
        .expect("u64")
}

/// A P.11 fatal cause's code by its name.
fn cause_code(name: &str) -> usize {
    const CAUSES: [&str; 13] = [
        "body_size",
        "kind",
        "truncated",
        "empty_chunk",
        "ack_unsent",
        "fragment_window",
        "fragment_conflict",
        "message_size",
        "model",
        "extension",
        "padding",
        "path",
        "noncanonical",
    ];
    CAUSES
        .iter()
        .position(|c| *c == name)
        .unwrap_or_else(|| panic!("cause {name}"))
}

/// A JSON list of byte values.
fn byte_list(v: &Value) -> Vec<u8> {
    v.as_array()
        .expect("a list")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("a byte")).expect("u8"))
        .collect()
}

fn opt_u32(out: &mut OutputWriter, v: Option<&Value>) {
    match v {
        Some(x) => {
            out.u8(1);
            out.u32(u32_of(x));
        }
        None => out.u8(0),
    }
}

fn addr_set(out: &mut OutputWriter, v: &Value) {
    let addrs = v.as_array().expect("addrSet");
    out.count(addrs.len()).expect("count");
    for a in addrs {
        out.u8(u8::try_from(a["family"].as_u64().expect("family")).expect("u8"));
        out.fixed(&unhex(&a["address"]));
        out.u16(u16::try_from(a["port"].as_u64().expect("port")).expect("u16"));
    }
}

/// The C9v2 payload and expected accepted output of one record.
/// The drop reasons `0x28` reports, by code (erratum wording P): `DropReasonV2::ALL`'s first 55.
const HS2_DROPS: [&str; 55] = [
    "size",
    "protocol",
    "malformed",
    "token_time",
    "admission_fault",
    "unknown_key",
    "cookie_budget",
    "bad_cookie",
    "open_budget",
    "token_consumed",
    "token_elsewhere",
    "challenge_pacing",
    "challenge_cap",
    "token_open",
    "token_malformed",
    "wrong_address",
    "unknown_suite",
    "core_tokens",
    "allocation_tokens",
    "allocation_budget",
    "handshake_budget",
    "share",
    "counter",
    "verify_budget",
    "blob_open",
    "blob_malformed",
    "blob_expired",
    "address_mismatch",
    "cid_mismatch",
    "response_open",
    "refused_since",
    "capacity",
    "cid_collision",
    "wrong_type",
    "unknown_cid",
    "state",
    "old_phase",
    "phase",
    "replayed",
    "forged",
    "internal",
    "post_auth_limited",
    "stale",
    "path_unmatched",
    "path_budget",
    "extension_skipped",
    "ecn_decrease",
    "feedback_rate",
    "close_malformed",
    "wrong_source",
    "echo",
    "challenge_budget",
    "challenge_open",
    "refuse_open",
    "entropy_refused",
];

fn index_of(names: &[&str], v: &Value) -> u8 {
    let name = v.as_str().expect("a name");
    u8::try_from(
        names
            .iter()
            .position(|n| *n == name)
            .unwrap_or_else(|| panic!("{name}")),
    )
    .expect("u8")
}

fn u8_of(v: &Value) -> u8 {
    u8::try_from(v.as_u64().expect("u8")).expect("u8")
}

fn endpoint(v: &Value) -> u8 {
    if v.as_str() == Some("server") {
        255
    } else {
        u8_of(v)
    }
}

fn put_bytes(v: &mut Vec<u8>, b: &[u8]) {
    v.extend(u32::try_from(b.len()).expect("u32").to_le_bytes());
    v.extend(b);
}

fn pin(v: &mut Vec<u8>, p: &Value, blob: bool) {
    v.push(u8_of(&p["tag"]));
    v.extend(unhex(&p["key"]));
    if blob {
        v.extend(u64_of(&p["counter"]).to_le_bytes());
    }
}

const HS2_REQUESTS: [&str; 7] = [
    "admit",
    "incompatible",
    "allocation_unknown",
    "identity_refused",
    "rejoin_backoff",
    "session_full",
    "server_full",
];
const HS2_RESPONSES: [&str; 3] = ["admit", "refused_since", "capacity"];

/// `handshake_trace_v2`'s payload (C9v2 `0x28`, erratum wording P) from a record's `in`.
fn hs2_payload(input: &Value) -> Vec<u8> {
    let mut v = u64_of(&input["startMs"]).to_le_bytes().to_vec();
    v.extend(u64_of(&input["unixMs"]).to_le_bytes());
    put_bytes(&mut v, &unhex(&input["addrSet"]));
    v.push(u8_of(&input["coreIndex"]));
    let keys = input["epochKeys"].as_array().expect("epochKeys");
    v.extend(u32::try_from(keys.len()).expect("u32").to_le_bytes());
    for k in keys {
        v.extend(u32_of(&k["keyId"]).to_le_bytes());
        v.extend(unhex(&k["key"]));
    }
    pin(&mut v, &input["cookieKey"], false);
    pin(&mut v, &input["blobKey"], true);
    let policy = &input["policy"];
    v.push(u8::from(policy["cookie"] == "always"));
    for k in ["challengePacingMs", "challengeCap", "maxConnections"] {
        v.extend(u32_of(&policy[k]).to_le_bytes());
    }
    let rows = input["admission"].as_array().expect("admission");
    v.extend(u32::try_from(rows.len()).expect("u32").to_le_bytes());
    for r in rows {
        for k in ["allocation", "player", "simId"] {
            v.extend(unhex(&r[k]));
        }
        v.push(index_of(&HS2_REQUESTS, &r["request"]));
        v.extend(u32_of(&r["retryAfterMs"]).to_le_bytes());
        v.push(index_of(&HS2_RESPONSES, &r["response"]));
    }
    put_bytes(&mut v, &unhex(&input["serverEntropy"]));
    let addresses = input["addresses"].as_array().expect("addresses");
    v.extend(u32::try_from(addresses.len()).expect("u32").to_le_bytes());
    for a in addresses {
        put_bytes(&mut v, &unhex(a));
    }
    let clients = input["clients"].as_array().expect("clients");
    v.extend(u32::try_from(clients.len()).expect("u32").to_le_bytes());
    for c in clients {
        put_bytes(&mut v, &unhex(&c["token"]));
        for k in ["entry", "server", "source"] {
            v.push(u8_of(&c[k]));
        }
        put_bytes(&mut v, &unhex(&c["entropy"]));
    }
    for e in input["events"].as_array().expect("events") {
        match e["op"].as_str().expect("op") {
            "connect" => v.extend([0, u8_of(&e["client"])]),
            "client_poll" => v.extend([1, u8_of(&e["client"])]),
            "server_poll" => v.push(2),
            "deliver" => {
                v.push(3);
                v.extend(
                    u16::try_from(e["index"].as_u64().expect("index"))
                        .expect("u16")
                        .to_le_bytes(),
                );
                v.push(endpoint(&e["to"]));
                v.push(u8_of(&e["from"]));
                match e.get("flip") {
                    Some(f) => {
                        v.push(1);
                        v.extend(
                            u16::try_from(f["offset"].as_u64().expect("offset"))
                                .expect("u16")
                                .to_le_bytes(),
                        );
                        v.push(u8_of(&f["xor"]));
                    }
                    None => v.push(0),
                }
            }
            "inject" => {
                v.push(4);
                v.push(endpoint(&e["to"]));
                v.push(u8_of(&e["from"]));
                put_bytes(&mut v, &unhex(&e["bytes"]));
            }
            "advance" => {
                v.push(5);
                v.extend(u32_of(&e["ms"]).to_le_bytes());
            }
            "restart" => {
                v.push(6);
                pin(&mut v, &e["cookieKey"], false);
                pin(&mut v, &e["blobKey"], true);
            }
            "admission" => {
                v.push(7);
                v.push(u8_of(&e["row"]));
                v.push(index_of(&HS2_REQUESTS, &e["request"]));
                v.extend(u32_of(&e["retryAfterMs"]).to_le_bytes());
                v.push(index_of(&HS2_RESPONSES, &e["response"]));
            }
            "disconnect" => v.extend([8, u8_of(&e["client"])]),
            "data" => {
                v.extend([9, u8_of(&e["client"])]);
                v.extend(
                    u16::try_from(e["challenge"].as_u64().expect("challenge"))
                        .expect("u16")
                        .to_le_bytes(),
                );
                v.push(u8_of(&e["from"]));
                v.extend(u64_of(&e["counter"]).to_le_bytes());
                put_bytes(&mut v, &unhex(&e["plaintext"]));
            }
            other => panic!("op {other}"),
        }
    }
    v
}

fn hs2_close(w: &mut OutputWriter, c: &Value) {
    const CLASSES: [&str; 9] = [
        "reason",
        "generic",
        "unknown",
        "close_malformed",
        "handshake_timeout",
        "path_too_small",
        "refused",
        "refuse_malformed",
        "challenge_malformed",
    ];
    let class = index_of(&CLASSES, &c["class"]);
    w.u8(class);
    match class {
        0 => {
            w.u32(u32_of(&c["code"]));
            opt_u32(w, c.get("field"));
        }
        1 | 2 => w.u32(u32_of(&c["code"])),
        3 => opt_u32(w, c.get("code")),
        6 => {
            w.u32(u32_of(&c["code"]));
            w.bool(c["known"].as_bool().expect("known"));
            opt_u32(w, c.get("field"));
        }
        _ => {}
    }
    w.u8(u8::from(c["origin"] == "local"));
}

/// `handshake_trace_v2`'s expected output from a record's `out.results`.
fn hs2_output(w: &mut OutputWriter, out: &Value) {
    const CODES: [(&str, u8); 8] = [
        ("ok", 0),
        ("ignore", 2),
        ("ignore_after_auth", 3),
        ("accept", 4),
        ("fatal", 5),
        ("entropy_refused", 7),
        ("refuse", 8),
        ("not_connected", 9),
    ];
    const PHASES: [&str; 5] = ["idle", "requesting", "responding", "connected", "closed"];
    for r in out["results"].as_array().expect("results") {
        let code = r["code"].as_str().expect("code");
        w.u8(CODES
            .iter()
            .find(|(n, _)| *n == code)
            .unwrap_or_else(|| panic!("code {code}"))
            .1);
        let drops = r["drops"].as_array().expect("drops");
        w.count(drops.len()).expect("count");
        for d in drops {
            w.u8(endpoint(&d["endpoint"]));
            w.u8(index_of(&HS2_DROPS, &d["reason"]));
            w.u32(u32_of(&d["count"]));
        }
        let events = r["events"].as_array().expect("events");
        w.count(events.len()).expect("count");
        for e in events {
            let at = endpoint(&e["endpoint"]);
            w.u8(at);
            let connected = e["kind"] == "connected";
            w.u8(u8::from(!connected));
            if at == 255 {
                w.u32(u32_of(&e["conn"]));
            }
            if connected {
                if at == 255 {
                    w.fixed(&unhex(&e["allocation"]));
                    w.fixed(&unhex(&e["player"]));
                    w.bytes(&unhex(&e["userData"])).expect("count");
                }
            } else {
                hs2_close(w, &e["close"]);
            }
        }
        let transmits = r["transmits"].as_array().expect("transmits");
        w.count(transmits.len()).expect("count");
        for t in transmits {
            w.u8(endpoint(&t["sender"]));
            w.bytes(&unhex(&t["to"])).expect("count");
            w.bytes(&unhex(&t["bytes"])).expect("count");
        }
        let server = &r["server"];
        w.u64(u64_of(&server["tokenTime"]));
        let tokens = server["tokens"].as_array().expect("tokens");
        w.count(tokens.len()).expect("count");
        for k in tokens {
            w.u32(u32_of(&k["keyId"]));
            w.fixed(&unhex(&k["nonce"]));
            w.bytes(&unhex(&k["source"])).expect("count");
            w.bool(k["consumed"].as_bool().expect("consumed"));
            w.u32(u32_of(&k["challenges"]));
        }
        let conns = server["connections"].as_array().expect("connections");
        w.count(conns.len()).expect("count");
        for c in conns {
            for k in ["cid", "allocation", "player"] {
                w.fixed(&unhex(&c[k]));
            }
            for k in ["sendPhase", "receivePhase", "firstM"] {
                w.u64(u64_of(&c[k]));
            }
            w.bytes(&unhex(&c["path"])).expect("count");
            w.bool(c["validated"].as_bool().expect("validated"));
            match c.get("budget") {
                Some(b) => {
                    w.u8(1);
                    w.u64(u64_of(&b["received"]));
                    w.u64(u64_of(&b["sent"]));
                }
                None => w.u8(0),
            }
        }
        let clients = r["clients"].as_array().expect("clients");
        w.count(clients.len()).expect("count");
        for p in clients {
            w.u8(index_of(&PHASES, p));
        }
    }
}

fn kp_kind(v: &Value) -> u8 {
    match v.as_str() {
        Some("data") => 0,
        Some("disconnect") => 1,
        other => panic!("kind {other:?}"),
    }
}

/// `key_phase_trace_v2`'s payload (C9v2 `0x29`, erratum wording Q) from a record's `in`.
fn kp_payload(input: &Value) -> Vec<u8> {
    let mut v = u64_of(&input["startMs"]).to_le_bytes().to_vec();
    for k in ["cid", "sendSecret", "receiveSecret"] {
        v.extend(unhex(&input[k]));
    }
    v.extend(u64_of(&input["committed"]).to_le_bytes());
    v.extend(u64_of(&input["sendFrom"]).to_le_bytes());
    v.extend(u32_of(&input["graceMs"]).to_le_bytes());
    for k in ["updatePackets", "updateMs", "failures"] {
        v.extend(u64_of(&input[k]).to_le_bytes());
    }
    for e in input["events"].as_array().expect("events") {
        match e["op"].as_str().expect("op") {
            "tx" => {
                v.extend([0, kp_kind(&e["kind"])]);
                match e.get("ackOf") {
                    Some(a) => {
                        v.push(1);
                        v.extend(u64_of(a).to_le_bytes());
                    }
                    None => v.push(0),
                }
                put_bytes(&mut v, &unhex(&e["plaintext"]));
            }
            "rx" => {
                v.push(1);
                v.extend(u32_of(&e["phase"]).to_le_bytes());
                v.extend(u64_of(&e["counter"]).to_le_bytes());
                v.push(kp_kind(&e["kind"]));
                put_bytes(&mut v, &unhex(&e["plaintext"]));
                match e.get("flip") {
                    Some(f) => {
                        v.push(1);
                        v.extend(
                            u16::try_from(f["offset"].as_u64().expect("offset"))
                                .expect("u16")
                                .to_le_bytes(),
                        );
                        v.push(u8_of(&f["xor"]));
                    }
                    None => v.push(0),
                }
            }
            "ack" => {
                v.push(2);
                v.extend(u64_of(&e["counter"]).to_le_bytes());
            }
            "advance" => {
                v.push(3);
                v.extend(u32_of(&e["ms"]).to_le_bytes());
            }
            other => panic!("op {other}"),
        }
    }
    v
}

/// `key_phase_trace_v2`'s expected output from a record's `out.results`.
fn kp_output(w: &mut OutputWriter, out: &Value) {
    const CODES: [(&str, u8); 5] = [
        ("ok", 0),
        ("ignore", 2),
        ("accept", 4),
        ("key_update_violation", 6),
        ("integrity_limit", 7),
    ];
    for r in out["results"].as_array().expect("results") {
        let code = r["code"].as_str().expect("code");
        w.u8(CODES
            .iter()
            .find(|(n, _)| *n == code)
            .unwrap_or_else(|| panic!("code {code}"))
            .1);
        if let Some(d) = r.get("datagram") {
            w.u8(u8_of(&r["bit"]));
            w.bytes(&unhex(d)).expect("count");
        }
        if let Some(reason) = r.get("reason") {
            w.u8(index_of(&HS2_DROPS, reason));
        }
        if code == "accept" {
            w.u64(u64_of(&r["counter"]));
            w.bool(r["newest"].as_bool().expect("newest"));
            w.bytes(&unhex(&r["plaintext"])).expect("count");
        }
        if let Some(s) = r.get("state") {
            for k in ["sendPhase", "receivePhase", "firstM", "highest", "failures"] {
                w.u64(u64_of(&s[k]));
            }
        }
    }
}

fn case(cat: &str, input: &Value, out: &Value) -> (Target, Vec<u8>, Option<Vec<u8>>) {
    let mut w = OutputWriter::new();
    let (target, payload) = match cat {
        "keyschedule" => {
            let mut v = Vec::new();
            for k in [
                "K_tok",
                "dh",
                "client_random",
                "server_random",
                "client_share",
                "server_share",
            ] {
                v.extend(unhex(&input[k]));
            }
            v.extend(u32_of(&input["protocolId"]).to_le_bytes());
            v.push(match input["profile"].as_str() {
                Some("sealed") => 0,
                Some("transport_secured") => 1,
                other => panic!("profile {other:?}"),
            });
            let set = unhex(&input["addrSet"]);
            v.extend(u32::try_from(set.len()).expect("u32").to_le_bytes());
            v.extend(set);
            v.extend(unhex(&input["request"]));
            (Target::Keyschedule, v)
        }
        "cookie" => {
            let mut v = unhex(&input["key"]);
            v.extend(u32_of(&input["protocolId"]).to_le_bytes());
            v.push(u8::try_from(input["cookieTag"].as_u64().expect("tag")).expect("u8"));
            v.extend(unhex(&input["source"]));
            (Target::Cookie, v)
        }
        "token_v2" => {
            let plain = unhex(&input["bytes"]);
            let mut v = u32::try_from(plain.len())
                .expect("u32")
                .to_le_bytes()
                .to_vec();
            v.extend(plain);
            (Target::TokenV2, v)
        }
        "blob" => (Target::Blob, unhex(&input["bytes"])),
        "connect_request_v2" => {
            let p = match input["profile"].as_str() {
                Some("sealed") => 0,
                Some("transport_secured") => 1,
                other => panic!("profile {other:?}"),
            };
            let datagram = unhex(&input["bytes"]);
            let mut v = vec![p];
            v.extend(u32::try_from(datagram.len()).expect("u32").to_le_bytes());
            v.extend(datagram);
            (Target::ConnectRequestV2, v)
        }
        "cookie_reply" => (Target::CookieReply, unhex(&input["bytes"])),
        "challenge" => (Target::Challenge, unhex(&input["bytes"])),
        "challenge_response" => (Target::ChallengeResponse, unhex(&input["bytes"])),
        "refuse" => (Target::Refuse, unhex(&input["bytes"])),
        "refuse_plaintext" => (Target::RefusePlaintext, unhex(&input["bytes"])),
        "addr_set" => (Target::AddrSet, unhex(&input["bytes"])),
        "client_token_v2" => (Target::ClientTokenV2, unhex(&input["bytes"])),
        "short_header" => {
            let p = match input["profile"].as_str() {
                Some("sealed") => 0,
                Some("transport_secured") => 1,
                other => panic!("profile {other:?}"),
            };
            let mut v = vec![p];
            v.extend(unhex(&input["bytes"]));
            (Target::ShortHeader, v)
        }
        "counter_reconstruct" => {
            let mut v = u64_of(&input["highest"]).to_le_bytes().to_vec();
            v.extend(
                u16::try_from(input["low"].as_u64().expect("low"))
                    .expect("u16")
                    .to_le_bytes(),
            );
            (Target::CounterReconstruct, v)
        }
        "receiver_trace_v2" => {
            let mut v = vec![match input["receiver"].as_str() {
                Some("server") => 0,
                Some("client") => 1,
                other => panic!("receiver {other:?}"),
            }];
            v.extend(u32_of(&input["maxMessage"]).to_le_bytes());
            v.extend(u64_of(&input["firstRemote"]).to_le_bytes());
            for e in input["events"].as_array().expect("events") {
                if let Some(n) = e.get("tx") {
                    v.push(0);
                    v.extend(
                        u16::try_from(n.as_u64().expect("count"))
                            .expect("u16")
                            .to_le_bytes(),
                    );
                    continue;
                }
                v.push(1);
                v.extend(u64_of(&e["counter"]).to_le_bytes());
                v.push(u8::from(e["newest"].as_bool().expect("newest")));
                v.extend(
                    u16::try_from(e["datagramBytes"].as_u64().expect("size"))
                        .expect("u16")
                        .to_le_bytes(),
                );
                v.push(u8::try_from(e["ecn"].as_u64().expect("ecn")).expect("u8"));
                let plain = unhex(&e["plaintext"]);
                v.extend(u32::try_from(plain.len()).expect("u32").to_le_bytes());
                v.extend(plain);
            }
            (Target::ReceiverTraceV2, v)
        }
        "replication_welcome_v2" => (Target::ReplicationWelcomeV2, unhex(&input["bytes"])),
        "replication_snapshot_v2" => (Target::ReplicationSnapshotV2, unhex(&input["bytes"])),
        "replication_apply_v2" => {
            let mut v = u32_of(&input["maxWorld"]).to_le_bytes().to_vec();
            let base = input["base"].as_array().expect("base");
            v.extend(u32::try_from(base.len()).expect("u32").to_le_bytes());
            for e in base {
                v.extend(u32_of(&e["id"]).to_le_bytes());
                v.extend(u32_of(&e["type"]).to_le_bytes());
                let fields = e["fields"].as_array().expect("fields");
                v.extend(u32::try_from(fields.len()).expect("u32").to_le_bytes());
                for f in fields {
                    v.extend(
                        i32::try_from(f.as_i64().expect("i32"))
                            .expect("i32")
                            .to_le_bytes(),
                    );
                }
            }
            let msg = unhex(&input["bytes"]);
            v.extend(u32::try_from(msg.len()).expect("u32").to_le_bytes());
            v.extend(msg);
            (Target::ReplicationApplyV2, v)
        }
        "lockstep_state_v2" => {
            let msg = unhex(&input["bytes"]);
            let mut v = u32::try_from(msg.len())
                .expect("u32")
                .to_le_bytes()
                .to_vec();
            v.extend(msg);
            (Target::LockstepStateV2, v)
        }
        "lockstep_inputs_v2" => {
            let msg = unhex(&input["bytes"]);
            let mut v = u32::try_from(msg.len())
                .expect("u32")
                .to_le_bytes()
                .to_vec();
            v.extend(msg);
            (Target::LockstepInputsV2, v)
        }
        "lockstep_confirm_v2" => {
            let msg = unhex(&input["bytes"]);
            let mut v = vec![u8::try_from(input["playerCount"].as_u64().expect("n")).expect("u8")];
            v.extend(u32::try_from(msg.len()).expect("u32").to_le_bytes());
            v.extend(msg);
            (Target::LockstepConfirmV2, v)
        }
        "reliable_packet_v2" => {
            let mut v = vec![
                match input["receiver"].as_str() {
                    Some("server") => 0,
                    Some("client") => 1,
                    other => panic!("receiver {other:?}"),
                },
                match input["profile"].as_str() {
                    Some("sealed") => 0,
                    Some("transport_secured") => 1,
                    other => panic!("profile {other:?}"),
                },
            ];
            v.extend(
                u16::try_from(input["datagramBytes"].as_u64().expect("size"))
                    .expect("u16")
                    .to_le_bytes(),
            );
            v.extend(unhex(&input["bytes"]));
            (Target::ReliablePacketV2, v)
        }
        "disconnect" => {
            let r = match input["receiver"].as_str() {
                Some("server") => 0,
                Some("client") => 1,
                other => panic!("receiver {other:?}"),
            };
            let mut v = vec![r];
            v.extend(unhex(&input["bytes"]));
            (Target::Disconnect, v)
        }
        "handshake_trace_v2" => (Target::HandshakeTraceV2, hs2_payload(input)),
        "key_phase_trace_v2" => (Target::KeyPhaseTraceV2, kp_payload(input)),
        "migration_trace_v2" => (Target::MigrationTraceV2, hs2_payload(input)),
        other => panic!("no runner for {other}"),
    };
    if out.as_str() == Some("reject") {
        return (target, payload, None);
    }
    match cat {
        "keyschedule" => {
            for k in ["th", "c2s_0", "s2c_0"] {
                w.fixed(&unhex(&out[k]));
            }
            for d in ["c2s", "s2c"] {
                for k in out[format!("{d}_keys")].as_array().expect("keys") {
                    w.fixed(&unhex(k));
                }
                for k in out[format!("{d}_secrets")].as_array().expect("secrets") {
                    w.fixed(&unhex(k));
                }
            }
            w.fixed(&unhex(&out["refuse"]));
        }
        "cookie" => w.fixed(&unhex(&out["cookie"])),
        "token_v2" => {
            w.u8(u8::try_from(out["suite"].as_u64().expect("suite")).expect("u8"));
            addr_set(&mut w, &out["addrSet"]);
            for k in ["K_tok", "allocationId", "playerId", "simId"] {
                w.fixed(&unhex(&out[k]));
            }
            w.bytes(&unhex(&out["userData"])).expect("count");
        }
        "blob" => {
            w.u8(u8::try_from(out["version"].as_u64().expect("version")).expect("u8"));
            for k in ["cid", "c2sSecret", "s2cSecret"] {
                w.fixed(&unhex(&out[k]));
            }
            w.u32(u32_of(&out["keyId"]));
            w.fixed(&unhex(&out["nonce"]));
            w.u64(u64_of(&out["issuedAt"]));
            w.bytes(&unhex(&out["source"])).expect("count");
            w.fixed(&unhex(&out["allocationId"]));
            w.fixed(&unhex(&out["playerId"]));
            w.u32(u32_of(&out["expiresAt"]));
            w.bytes(&unhex(&out["userData"])).expect("count");
        }
        "connect_request_v2" => {
            w.u32(u32_of(&out["protocolId"]));
            w.u32(u32_of(&out["keyId"]));
            w.u32(u32_of(&out["expiresAt"]));
            for k in ["nonce", "client_random", "client_share"] {
                w.fixed(&unhex(&out[k]));
            }
            w.u8(u8::try_from(out["cookieTag"].as_u64().expect("tag")).expect("u8"));
            w.fixed(&unhex(&out["cookie"]));
            w.fixed(&unhex(&out["sealedToken"]));
        }
        "cookie_reply" => {
            w.u32(u32_of(&out["protocolId"]));
            w.fixed(&unhex(&out["client_random"]));
            w.u8(u8::try_from(out["cookieTag"].as_u64().expect("tag")).expect("u8"));
            w.fixed(&unhex(&out["cookie"]));
        }
        "challenge" => {
            w.u32(u32_of(&out["protocolId"]));
            w.fixed(&unhex(&out["cid"]));
            w.fixed(&unhex(&out["client_random"]));
            w.u8(u8::try_from(out["cookieTag"].as_u64().expect("tag")).expect("u8"));
            for k in ["cookie", "server_random", "server_share"] {
                w.fixed(&unhex(&out[k]));
            }
            w.bytes(&unhex(&out["blob"])).expect("count");
            w.bytes(&unhex(&out["sealed"])).expect("count");
        }
        "challenge_response" => {
            w.u32(u32_of(&out["protocolId"]));
            w.fixed(&unhex(&out["cid"]));
            w.bytes(&unhex(&out["blob"])).expect("count");
            w.u64(u64_of(&out["counter"]));
            w.fixed(&unhex(&out["tag"]));
        }
        "refuse" => {
            w.u32(u32_of(&out["protocolId"]));
            w.fixed(&unhex(&out["client_random"]));
            w.u8(u8::try_from(out["cookieTag"].as_u64().expect("tag")).expect("u8"));
            w.fixed(&unhex(&out["cookie"]));
            w.fixed(&unhex(&out["server_random"]));
            w.bytes(&unhex(&out["sealed"])).expect("count");
        }
        "refuse_plaintext" => {
            w.u32(u32_of(&out["reason"]));
            w.bool(out["known"].as_bool().expect("known"));
            opt_u32(&mut w, out.get("retryAfterMs"));
        }
        "addr_set" => addr_set(&mut w, &out["addrSet"]),
        "client_token_v2" => {
            w.u32(u32_of(&out["protocolId"]));
            w.u32(u32_of(&out["expiresAt"]));
            let entries = out["entries"].as_array().expect("entries");
            w.count(entries.len()).expect("count");
            for e in entries {
                addr_set(&mut w, &e["addrSet"]);
                w.u8(u8::try_from(e["suite"].as_u64().expect("suite")).expect("u8"));
                w.u32(u32_of(&e["keyId"]));
                w.fixed(&unhex(&e["nonce"]));
                w.fixed(&unhex(&e["sealedToken"]));
                w.fixed(&unhex(&e["K_tok"]));
            }
        }
        "short_header" => {
            w.u8(u8::try_from(out["byte0"].as_u64().expect("byte0")).expect("u8"));
            w.fixed(&unhex(&out["cid"]));
            w.u16(u16::try_from(out["counterLow"].as_u64().expect("low")).expect("u16"));
        }
        "counter_reconstruct" => w.u64(u64_of(&out["counter"])),
        "replication_snapshot_v2" | "replication_apply_v2" => {
            w.u32(u32_of(&out["tick"]));
            w.i64(out["baselineTick"].as_i64().expect("tick"));
            w.i64(out["lastProcessedSeq"].as_i64().expect("seq"));
            if cat == "replication_apply_v2" {
                let world = out["world"].as_array().expect("world");
                w.count(world.len()).expect("count");
                for e in world {
                    w.u32(u32_of(&e["id"]));
                    w.u32(u32_of(&e["type"]));
                    let fields = e["fields"].as_array().expect("fields");
                    w.count(fields.len()).expect("count");
                    for f in fields {
                        w.i32(i32::try_from(f.as_i64().expect("i32")).expect("i32"));
                    }
                }
            }
        }
        "handshake_trace_v2" | "migration_trace_v2" => hs2_output(&mut w, out),
        "key_phase_trace_v2" => kp_output(&mut w, out),
        "receiver_trace_v2" => {
            for r in out["results"].as_array().expect("results") {
                match r["code"].as_str() {
                    Some("tx") => w.u8(0),
                    Some("tx_fatal") => w.u8(1),
                    Some("stale") => w.u8(3),
                    Some("fatal") => {
                        w.u8(5);
                        let name = r["cause"].as_str().expect("cause");
                        w.u8(u8::try_from(cause_code(name)).expect("u8"));
                    }
                    Some("accept") => {
                        w.u8(4);
                        let ds = r["deliveries"].as_array().expect("deliveries");
                        w.count(ds.len()).expect("count");
                        for d in ds {
                            w.u8(u8::from(d["reliable"].as_bool().expect("bool")));
                            w.bytes(&unhex(&d["bytes"])).expect("count");
                        }
                        let acked = r["acknowledged"].as_array().expect("acknowledged");
                        w.count(acked.len()).expect("count");
                        for a in acked {
                            w.u64(u64_of(a));
                        }
                        w.bool(r["ackEliciting"].as_bool().expect("bool"));
                        w.bool(r["carriesData"].as_bool().expect("bool"));
                        opt_u32(&mut w, r.get("ackDelay"));
                        match r.get("ecnApplied") {
                            Some(e) => {
                                w.u8(1);
                                for c in e.as_array().expect("counts") {
                                    w.u32(u32_of(c));
                                }
                            }
                            None => w.u8(0),
                        }
                        w.bool(r["ecnDecreased"].as_bool().expect("bool"));
                        w.u32(u32_of(&r["extensionsSkipped"]));
                        let frames = r["pathFrames"].as_array().expect("frames");
                        w.count(frames.len()).expect("count");
                        for f in frames {
                            w.u8(if f["kind"].as_str() == Some("challenge") {
                                5
                            } else {
                                6
                            });
                            w.fixed(&unhex(&f["data"]));
                        }
                        w.u16(u16::try_from(r["ack"].as_u64().expect("ack")).expect("u16"));
                        w.u32(u32_of(&r["ackBits"]));
                    }
                    other => panic!("code {other:?}"),
                }
            }
        }
        "replication_welcome_v2" => {
            w.u32(u32_of(&out["tickRate"]));
            w.u32(u32_of(&out["snapshotEveryTicks"]));
            w.i64(out["serverTick"].as_i64().expect("tick"));
            w.fixed(&unhex(&out["simId"]));
            w.u32(u32_of(&out["maxWorldEntities"]));
        }
        "lockstep_state_v2" => {
            w.u8(u8::try_from(out["reason"].as_u64().expect("reason")).expect("u8"));
            w.u32(u32_of(&out["epoch"]));
            w.fixed(&unhex(&out["simId"]));
            for k in ["slot", "playerCount", "tickRate", "hashInterval"] {
                w.u32(u32_of(&out[k]));
            }
            w.i64(out["tick"].as_i64().expect("tick"));
            w.bytes(&byte_list(&out["lastInputs"])).expect("count");
            w.bytes(&unhex(&out["state"])).expect("count");
        }
        "lockstep_inputs_v2" => {
            w.u16(u16::try_from(out["startLow"].as_u64().expect("low")).expect("u16"));
            match out.get("confirmedLow") {
                Some(c) => {
                    w.u8(1);
                    w.u16(u16::try_from(c.as_u64().expect("low")).expect("u16"));
                }
                None => w.u8(0),
            }
            w.bytes(&byte_list(&out["inputs"])).expect("count");
            w.u32(u32_of(&out["epoch"]));
            match out.get("hashLow") {
                Some(l) => {
                    w.u8(1);
                    w.u16(u16::try_from(l.as_u64().expect("low")).expect("u16"));
                    w.u32(u32_of(&out["hash"]));
                }
                None => w.u8(0),
            }
        }
        "lockstep_confirm_v2" => {
            w.i64(out["highestInputTick"].as_i64().expect("tick"));
            w.i64(out["head"].as_i64().expect("tick"));
            w.u32(u32_of(&out["start"]));
            let rows = out["rows"].as_array().expect("rows");
            w.count(rows.len()).expect("count");
            for row in rows {
                w.bytes(&byte_list(row)).expect("count");
            }
        }
        "reliable_packet_v2" => {
            if let Some(cause) = out.get("fatal") {
                let code = cause_code(cause.as_str().expect("cause"));
                w.u8(1);
                w.u8(u8::try_from(code).expect("u8"));
            } else {
                w.u8(0);
                w.u16(u16::try_from(out["ack"].as_u64().expect("ack")).expect("u16"));
                w.u32(u32_of(&out["ackBits"]));
                let ms = out["messages"].as_array().expect("messages");
                w.count(ms.len()).expect("count");
                for m in ms {
                    match m["kind"].as_str() {
                        Some("unreliable") => {
                            w.u8(0);
                            w.bytes(&unhex(&m["bytes"])).expect("count");
                        }
                        Some(k @ ("fragment" | "final")) => {
                            w.u8(if k == "final" { 2 } else { 1 });
                            w.u32(u32_of(&m["id"]));
                            w.bytes(&unhex(&m["bytes"])).expect("count");
                        }
                        Some("ping") => w.u8(4),
                        Some("path_challenge") => {
                            w.u8(5);
                            w.fixed(&unhex(&m["data"]));
                        }
                        Some("path_response") => {
                            w.u8(6);
                            w.fixed(&unhex(&m["data"]));
                        }
                        other => panic!("kind {other:?}"),
                    }
                }
                match out.get("ecn") {
                    Some(e) => {
                        w.u8(1);
                        for x in e.as_array().expect("ecn") {
                            w.u32(u32_of(x));
                        }
                    }
                    None => w.u8(0),
                }
                opt_u32(&mut w, out.get("ackDelay"));
                w.u32(u32_of(&out["extensionsSkipped"]));
                w.bool(out["ackEliciting"].as_bool().expect("bool"));
                w.bool(out["carriesData"].as_bool().expect("bool"));
            }
        }
        "disconnect" => match out["class"].as_str() {
            Some("reason") => {
                w.u8(0);
                w.u32(u32_of(&out["code"]));
                opt_u32(&mut w, out.get("field"));
            }
            Some("generic_subcode") => {
                w.u8(1);
                w.u32(u32_of(&out["code"]));
            }
            Some("unknown") => {
                w.u8(2);
                w.u32(u32_of(&out["code"]));
            }
            Some("malformed") => {
                w.u8(3);
                opt_u32(&mut w, out.get("code"));
            }
            other => panic!("class {other:?}"),
        },
        _ => unreachable!("matched above"),
    }
    (target, payload, Some(w.finish()))
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    unhex(v).try_into().expect("a fixed-length field")
}

/// A `seal` or `open` row of `token_v2` or `blob`, on the Rust side: the row's plaintext,
/// decoded by netcore-proto and sealed by it under the row's key and AAD fields. A seal row
/// passes when that is its output; an open row is accepted exactly when it reseals to the
/// row's sealed bytes, and its output is then that plaintext.
fn sealed_case(cat: &str, input: &Value, out: &Value) -> Option<String> {
    let op = input["op"].as_str().expect("op");
    let plain = unhex(&input["plaintext"]);
    let resealed = match cat {
        "token_v2" => {
            let mut scratch = TokenScratchV2::new();
            let t = decode_token_plaintext_v2(&plain, &mut scratch).expect("a sealable plaintext");
            let fields = TokenFieldsV2 {
                suite: t.suite_byte(),
                addr_set: t.addr_set(),
                k_tok: t.k_tok(),
                allocation: t.allocation(),
                player: t.player(),
                sim_id: t.sim_id(),
                user_data: t.user_data(),
            };
            let mut sealed = [0u8; 512];
            seal_token_v2(
                &fields,
                &Key::from_bytes(arr(&input["epochKey"])),
                u32_of(&input["keyId"]),
                &arr(&input["nonce"]),
                u32_of(&input["protocolId"]),
                u32_of(&input["expiresAt"]),
                &mut sealed,
            )
            .expect("seals");
            sealed.to_vec()
        }
        "blob" => {
            let (tag, counter) = if op == "seal" {
                (
                    u8::try_from(input["blobKeyTag"].as_u64().expect("tag")).expect("u8"),
                    u64_of(&input["blobCounter"]),
                )
            } else {
                let b = unhex(&input["blob"]);
                (
                    b[0],
                    u64::from_le_bytes(b[1..9].try_into().expect("8 bytes")),
                )
            };
            let mut scratch = BlobScratch::new();
            let o = decode_blob_plaintext(&plain, &mut scratch).expect("a sealable plaintext");
            let fields = BlobFields {
                cid: o.cid(),
                c2s_secret: o.c2s_secret(),
                s2c_secret: o.s2c_secret(),
                key_id: o.key_id(),
                nonce: o.nonce(),
                issued_at: o.issued_at(),
                source: o.source(),
                allocation: o.allocation(),
                player: o.player(),
                expires_at: o.expires_at(),
                user_data: o.user_data(),
            };
            let mut blob = [0u8; 512];
            let n = seal_blob(
                &fields,
                u32_of(&input["protocolId"]),
                &Key::from_bytes(arr(&input["blobKey"])),
                tag,
                counter,
                &mut blob,
            )
            .expect("seals");
            blob[..n].to_vec()
        }
        _ => unreachable!("only token_v2 and blob seal"),
    };
    let ok = match (op, cat) {
        ("seal", "token_v2") => out["sealedToken"] == Value::String(hex(&resealed)),
        ("seal", "blob") => out["blob"] == Value::String(hex(&resealed)),
        ("open", _) => {
            let field = if cat == "token_v2" {
                "sealedToken"
            } else {
                "blob"
            };
            let opens = unhex(&input[field]) == resealed;
            match out.as_str() {
                Some("reject") => !opens,
                _ => opens && out["plaintext"] == input["plaintext"],
            }
        }
        _ => panic!("op {op}"),
    };
    (!ok).then(|| format!("{cat} {op}: the Rust reseal disagrees with the vector"))
}

/// A `lockstep_inputs_v2` row with the server's head: netcore-lockstep's own decoder, then its
/// `reconstruct_tick` for each 16-bit field against the head; a reconstruction below 0 rejects.
fn inputs_with_head(input: &Value, out: &Value) -> Option<String> {
    let head = Tick::new(u32_of(&input["head"])).expect("a head below 2^32 - 1");
    let mut storage = InputStorage::new(Arena::new().neutral_input());
    let bytes = unhex(&input["bytes"]);
    let got = decode_inputs_v2(&ArenaInputCodec, &bytes, &mut storage)
        .ok()
        .and_then(|m| {
            let start = reconstruct_tick(m.start_low, Some(head)).ok()?;
            let confirmed = match m.confirmed_low {
                Some(c) => Some(reconstruct_tick(c, Some(head)).ok()?),
                None => None,
            };
            let hash_tick = match m.hash {
                Some(h) => Some(reconstruct_tick(h.low, Some(head)).ok()?),
                None => None,
            };
            Some((
                start,
                confirmed,
                hash_tick,
                m.inputs
                    .iter()
                    .map(ArenaInputCodec::byte)
                    .collect::<Vec<u8>>(),
            ))
        });
    let ok = match (got, out.as_str()) {
        (None, Some("reject")) => true,
        (Some((start, confirmed, hash_tick, inputs)), None) => {
            out["start"].as_i64() == Some(start)
                && confirmed.map(Value::from) == out.get("confirmed").cloned()
                && hash_tick.map(Value::from) == out.get("hashTick").cloned()
                && Value::from(inputs) == out["inputs"]
        }
        _ => false,
    };
    (!ok).then(|| "the Rust decode and reconstruction disagree with the vector".to_owned())
}

/// A `replication_input_v2` row, on netcore-replication's own decode_input_v2; with the server's
/// tick and highest sequence, also its reconstruct_seq, reconstruct_ack and views, a
/// reconstruction outside its range rejecting.
fn replication_input_with_server(input: &Value, out: &Value) -> Option<String> {
    let server = input.get("serverTick").is_some();
    let server_tick = input
        .get("serverTick")
        .and_then(|t| Tick::new(u32_of(t)).ok());
    let highest = input.get("highestSeq").map_or(0, u32_of);
    let mut items = [Arena::new().neutral_input(); INPUTS_PER_PACKET];
    let bytes = unhex(&input["bytes"]);
    let got = decode_input_v2_rep(&ArenaInputCodec, &bytes, &mut items)
        .ok()
        .and_then(|m| {
            let seq = if server {
                Some(reconstruct_seq(m.newest_seq_low, highest).ok()?)
            } else {
                None
            };
            let inputs: Vec<u8> = items
                .get(..usize::from(m.count))?
                .iter()
                .map(ArenaInputCodec::byte)
                .collect();
            let ack = match m.ack_low {
                Some(low) if server => Some(reconstruct_ack(low, server_tick).ok()?),
                _ => None,
            };
            let views: Option<Vec<i64>> = ack.map(|a| m.views(a).into_iter().flatten().collect());
            Some((
                seq,
                inputs,
                ack,
                views,
                m.viewless,
                m.newest_seq_low,
                m.ack_low,
            ))
        });
    let ok = match (got, out.as_str()) {
        (None, Some("reject")) => true,
        (Some((seq, inputs, ack, views, viewless, low, ack_low)), None) => {
            out.get("newestSeq").and_then(Value::as_u64) == seq.map(u64::from)
                && out["newestSeqLow"].as_u64() == Some(u64::from(low))
                && out.get("ackLow").and_then(Value::as_u64) == ack_low.map(u64::from)
                && Value::from(inputs) == out["inputs"]
                && ack.map(|a| u64::from(a.get())) == out.get("ack").and_then(Value::as_u64)
                && views.map(Value::from) == out.get("views").cloned()
                && out["viewless"].as_u64() == Some(u64::from(viewless))
        }
        _ => false,
    };
    (!ok).then(|| "the Rust decode and reconstructions disagree with the vector".to_owned())
}

/// A link that records the client's close, for the decode-and-apply trace.
#[derive(Default)]
struct CloseLink {
    closed: bool,
}

impl MessageLink for CloseLink {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }

    fn close(&mut self, (): (), _: ModelClose) -> Result<(), SendError> {
        self.closed = true;
        Ok(())
    }

    fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

/// A `replication_apply_trace_v2` row (C8v2 `rat2-`): the messages, in order, to
/// netcore-replication's own v2 client of the arena, under the row's `simId` and per-world
/// `limit`; each outcome is named by the one counter that moved, as the generator names TS's.
fn apply_trace(input: &Value, out: &Value) -> Option<String> {
    let Ok(sim_id) = <[u8; 32]>::try_from(unhex(&input["simId"])) else {
        return Some("in.simId is not 32 bytes".to_owned());
    };
    let Some(limit) = input["limit"].as_u64().and_then(|l| u32::try_from(l).ok()) else {
        return Some("in.limit is not a u32".to_owned());
    };
    let config = ClientConfig::new(arena_schema().expect("the arena schema"), ArenaInputCodec)
        .with_max_world_entities(limit);
    let Ok(config) = config else {
        return Some(format!("in.limit {limit} is refused"));
    };
    let mut c = ReplicationClientV2::new(config, sim_id, NoPrediction).expect("a client");
    let mut link = CloseLink::default();
    let messages = input["messages"].as_array().expect("in.messages");
    let want = out["steps"].as_array().expect("out.steps");
    if messages.len() != want.len() {
        return Some(format!(
            "{} steps for {} messages",
            want.len(),
            messages.len()
        ));
    }
    for (i, (m, w)) in messages.iter().zip(want).enumerate() {
        let msg = unhex(m);
        let closed = link.closed;
        let started = c.welcome().is_some();
        let before = c.stats();
        let got = match c.receive(Time::ZERO, &msg, &mut link) {
            Err(ClientError::Fatal(_)) => serde_json::json!({ "outcome": "reject" }),
            Err(e) => return Some(format!("message {i}: the Rust client refused: {e}")),
            Ok(()) => {
                let after = c.stats();
                let moved = |a: u64, b: u64| a == b.wrapping_add(1);
                let name = if closed {
                    moved(after.dropped_after_close, before.dropped_after_close)
                        .then_some("after_close")
                } else if link.closed {
                    Some("incompatible")
                } else if msg.first() == Some(&0x20) {
                    Some("welcome")
                } else if !started {
                    moved(
                        after.snapshots_before_welcome,
                        before.snapshots_before_welcome,
                    )
                    .then_some("before_welcome")
                } else if moved(after.snapshots_received, before.snapshots_received) {
                    Some("applied")
                } else if moved(after.missing_baseline, before.missing_baseline) {
                    Some("missing_baseline")
                } else if moved(after.snapshots_stale, before.snapshots_stale) {
                    Some("stale")
                } else if moved(after.snapshots_held, before.snapshots_held) {
                    Some("held")
                } else {
                    None
                };
                match name {
                    None => return Some(format!("message {i}: no counter names its outcome")),
                    Some("applied") => serde_json::json!({
                        "outcome": "applied",
                        "latestTick": c.latest_tick().map_or(-1, |t| i64::from(t.get())),
                        "world": c.world().iter().map(|(id, e)| serde_json::json!({
                            "id": id.get(),
                            "type": e.kind(),
                            "fields": e.fields(),
                        })).collect::<Vec<_>>(),
                    }),
                    Some(n) => serde_json::json!({ "outcome": n }),
                }
            }
        };
        if &got != w {
            return Some(format!("message {i}: rust {got}, vector {w}"));
        }
    }
    None
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Runs one category's file; returns the mismatches.
fn run(cat: &str, text: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for line in text.lines() {
        let r: Value = serde_json::from_str(line).expect("JSON");
        let name = r["case"].as_str().expect("case");
        if cat == "replication_apply_trace_v2" {
            if let Some(e) = apply_trace(&r["in"], &r["out"]) {
                bad.push(format!("{name}: {e}"));
            }
            continue;
        }
        if matches!(cat, "lockstep_commit_v2" | "lockstep_resync_v2") {
            // The Rust server replays the session; it panics, naming the case, at a difference.
            support::lockstep_v2_replay::replay_record(&r);
            continue;
        }
        if cat == "replication_input_v2" {
            if let Some(e) = replication_input_with_server(&r["in"], &r["out"]) {
                bad.push(format!("{name}: {e}"));
            }
            continue;
        }
        if cat == "lockstep_inputs_v2" && r["in"].get("head").is_some() {
            if let Some(e) = inputs_with_head(&r["in"], &r["out"]) {
                bad.push(format!("{name}: {e}"));
            }
            continue;
        }
        if matches!(r["in"]["op"].as_str(), Some("seal" | "open")) {
            if let Some(e) = sealed_case(cat, &r["in"], &r["out"]) {
                bad.push(format!("{name}: {e}"));
            }
            continue;
        }
        let (target, payload, want) = case(cat, &r["in"], &r["out"]);
        let got = harness::answer(target, &payload).expect("the Rust side answers");
        let ok = match &want {
            None => got.verdict.class == Class::Reject,
            Some(bytes) => got.verdict.class == Class::Accept && &got.verdict.output == bytes,
        };
        if !ok {
            bad.push(format!(
                "{cat} {name}: rust {:?} {:02x?}, vector {:02x?}",
                got.verdict.class, got.verdict.output, want
            ));
        }
    }
    bad
}

/// Every record of every generated category passes on the Rust side.
#[test]
fn vectors_v2_pass() {
    let mut bad = Vec::new();
    let mut n = 0;
    for c in generated() {
        let text = std::fs::read_to_string(tree().join(c.file_name())).expect("file");
        n += text.lines().count();
        bad.extend(run(c.name, &text));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(n > 0);
    eprintln!("vectors_v2: {n} records pass");
}

/// Positive control: the runner fails a vector with a planted divergence, in its output and
/// in its verdict.
/// Positive control for the decode-and-apply trace: every row fails with its last step's
/// outcome changed, and every row with an applied step fails with that step's tick moved.
#[test]
fn the_apply_trace_rows_catch_a_planted_divergence() {
    let text =
        std::fs::read_to_string(tree().join("replication_apply_trace_v2.jsonl")).expect("file");
    let mut rows = 0;
    for line in text.lines() {
        let r: Value = serde_json::from_str(line).expect("JSON");
        let n = r["out"]["steps"].as_array().expect("steps").len();
        let mut last = r.clone();
        let o = &mut last["out"]["steps"][n - 1]["outcome"];
        *o = Value::from(if o.as_str() == Some("held") {
            "stale"
        } else {
            "held"
        });
        assert!(
            apply_trace(&last["in"], &last["out"]).is_some(),
            "{}: a changed last outcome passed",
            r["case"]
        );
        let applied = r["out"]["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .position(|s| s["outcome"] == "applied");
        if let Some(k) = applied {
            let mut tick = r.clone();
            let t = &mut tick["out"]["steps"][k]["latestTick"];
            *t = Value::from(t.as_i64().expect("tick") + 1);
            assert!(
                apply_trace(&tick["in"], &tick["out"]).is_some(),
                "{}: a moved tick passed",
                r["case"]
            );
        }
        rows += 1;
    }
    assert!(rows >= 17, "{rows} rows");
}

#[test]
fn the_runner_catches_a_planted_divergence() {
    let text = std::fs::read_to_string(tree().join("counter_reconstruct.jsonl")).expect("file");
    let first = text.lines().next().expect("a record");
    let mut r: Value = serde_json::from_str(first).expect("JSON");
    r["out"]["counter"] = Value::String("12345".into());
    assert_eq!(
        run(
            "counter_reconstruct",
            &serde_json::to_string(&r).expect("JSON")
        )
        .len(),
        1
    );
    r["out"] = Value::String("reject".into());
    assert_eq!(
        run(
            "counter_reconstruct",
            &serde_json::to_string(&r).expect("JSON")
        )
        .len(),
        1
    );
    // And in a sealed row: a flipped sealed byte, and an open row whose verdict is flipped.
    let text = std::fs::read_to_string(tree().join("token_v2.jsonl")).expect("file");
    for line in text.lines() {
        let mut r: Value = serde_json::from_str(line).expect("JSON");
        match r["in"]["op"].as_str() {
            Some("seal") => {
                let mut s = r["out"]["sealedToken"].as_str().expect("hex").to_owned();
                s.replace_range(0..2, if &s[0..2] == "00" { "01" } else { "00" });
                r["out"]["sealedToken"] = Value::String(s);
            }
            Some("open") => {
                r["out"] = if r["out"].as_str() == Some("reject") {
                    serde_json::json!({ "plaintext": r["in"]["plaintext"].clone() })
                } else {
                    Value::String("reject".into())
                };
            }
            _ => continue,
        }
        assert_eq!(
            run("token_v2", &serde_json::to_string(&r).expect("JSON")).len(),
            1,
            "{}",
            r["case"]
        );
    }
}

/// Positive control for the rows the runner checks off the C9v2 target: a lockstep Inputs row
/// with the server's head, its reconstructed tick moved, and a reject row made an accept.
#[test]
fn the_head_rows_catch_a_planted_divergence() {
    let text = std::fs::read_to_string(tree().join("lockstep_inputs_v2.jsonl")).expect("file");
    let mut seen = 0;
    for line in text.lines() {
        let mut r: Value = serde_json::from_str(line).expect("JSON");
        if r["in"].get("head").is_none() {
            continue;
        }
        seen += 1;
        if r["out"].as_str() == Some("reject") {
            r["out"] = serde_json::json!({ "start": 0, "inputs": [] });
        } else {
            let start = r["out"]["start"].as_i64().expect("start");
            r["out"]["start"] = Value::from(start + 1);
        }
        assert_eq!(
            run(
                "lockstep_inputs_v2",
                &serde_json::to_string(&r).expect("JSON")
            )
            .len(),
            1,
            "{}",
            r["case"]
        );
    }
    assert!(seen >= 8, "{seen} head rows");
}

/// Positive control for the replication Input rows the runner checks on netcore-replication
/// directly: a reconstruction or a view moved, and a reject made an accept.
#[test]
fn the_server_rows_catch_a_planted_divergence() {
    let text = std::fs::read_to_string(tree().join("replication_input_v2.jsonl")).expect("file");
    let mut seen = 0;
    for line in text.lines() {
        let mut r: Value = serde_json::from_str(line).expect("JSON");
        if r["in"].get("serverTick").is_none() {
            continue;
        }
        seen += 1;
        if r["out"].as_str() == Some("reject") {
            r["out"] = serde_json::json!({ "newestSeqLow": 0, "inputs": [], "viewless": 0 });
        } else {
            let seq = r["out"]["newestSeq"].as_u64().expect("newestSeq");
            r["out"]["newestSeq"] = Value::from(seq + 1);
        }
        assert_eq!(
            run(
                "replication_input_v2",
                &serde_json::to_string(&r).expect("JSON")
            )
            .len(),
            1,
            "{}",
            r["case"]
        );
    }
    assert!(seen >= 16, "{seen} server rows");
}

/// Positive control for the trace rows: each `receiver_trace_v2` row with its last result's code
/// changed, or with a result dropped, fails.
#[test]
fn the_trace_rows_catch_a_planted_divergence() {
    let text = std::fs::read_to_string(tree().join("receiver_trace_v2.jsonl")).expect("file");
    let mut seen = 0;
    for line in text.lines() {
        let r: Value = serde_json::from_str(line).expect("JSON");
        seen += 1;
        let mut changed = r.clone();
        let results = changed["out"]["results"].as_array_mut().expect("results");
        let last = results.last_mut().expect("a result");
        last["code"] = Value::String(
            if last["code"] == "stale" {
                "tx"
            } else {
                "stale"
            }
            .into(),
        );
        if last["code"] == "stale"
            && let Some(o) = last.as_object_mut()
        {
            o.retain(|k, _| k == "code");
        }
        let mut dropped = r.clone();
        dropped["out"]["results"]
            .as_array_mut()
            .expect("results")
            .pop();
        for planted in [changed, dropped] {
            assert_eq!(
                run(
                    "receiver_trace_v2",
                    &serde_json::to_string(&planted).expect("JSON")
                )
                .len(),
                1,
                "{}",
                r["case"]
            );
        }
    }
    assert!(seen >= 32, "{seen} rows");
}

/// Positive control for the handshake rows: each `handshake_trace_v2` row with its last result's
/// code changed, a transmitted byte changed, or its last result dropped, fails.
#[test]
fn the_handshake_rows_catch_a_planted_divergence() {
    planted_trace_rows("handshake_trace_v2", 62, 60);
}

/// The same positive control for the migration rows (`0x28`'s layout and engine).
#[test]
fn the_migration_rows_catch_a_planted_divergence() {
    planted_trace_rows("migration_trace_v2", 16, 16);
}

fn planted_trace_rows(cat: &str, rows: usize, with_transmits: usize) {
    let text = std::fs::read_to_string(tree().join(format!("{cat}.jsonl"))).expect("file");
    let mut seen = 0;
    let mut transmits = 0;
    for line in text.lines() {
        let r: Value = serde_json::from_str(line).expect("JSON");
        seen += 1;
        let mut changed = r.clone();
        let last = changed["out"]["results"]
            .as_array_mut()
            .expect("results")
            .last_mut()
            .expect("a result");
        last["code"] = Value::String(if last["code"] == "ok" { "ignore" } else { "ok" }.into());
        let mut dropped = r.clone();
        dropped["out"]["results"]
            .as_array_mut()
            .expect("results")
            .pop();
        let mut planted = vec![changed, dropped];
        let mut flipped = r.clone();
        if let Some(t) = flipped["out"]["results"]
            .as_array_mut()
            .expect("results")
            .iter_mut()
            .find_map(|x| x["transmits"].as_array_mut().and_then(|t| t.first_mut()))
        {
            let mut b = unhex(&t["bytes"]);
            b[0] ^= 1;
            t["bytes"] = Value::String(hex(&b));
            planted.push(flipped);
            transmits += 1;
        }
        for p in planted {
            assert_eq!(
                run(cat, &serde_json::to_string(&p).expect("JSON")).len(),
                1,
                "{}",
                r["case"]
            );
        }
    }
    assert!(seen >= rows, "{seen} rows");
    assert!(
        transmits >= with_transmits,
        "{transmits} rows with a transmit"
    );
}

/// Positive control for the key-phase rows: each `key_phase_trace_v2` row with its last result's
/// code changed, or its last result dropped, fails.
#[test]
fn the_key_phase_rows_catch_a_planted_divergence() {
    let text = std::fs::read_to_string(tree().join("key_phase_trace_v2.jsonl")).expect("file");
    let mut seen = 0;
    for line in text.lines() {
        let r: Value = serde_json::from_str(line).expect("JSON");
        seen += 1;
        let mut changed = r.clone();
        let last = changed["out"]["results"]
            .as_array_mut()
            .expect("results")
            .last_mut()
            .expect("a result");
        last["code"] = Value::String(
            // Never to "accept", whose fields a non-accept result lacks.
            if last["code"] == "ignore" {
                "ok"
            } else {
                "ignore"
            }
            .into(),
        );
        let mut dropped = r.clone();
        dropped["out"]["results"]
            .as_array_mut()
            .expect("results")
            .pop();
        for p in [changed, dropped] {
            assert_eq!(
                run(
                    "key_phase_trace_v2",
                    &serde_json::to_string(&p).expect("JSON")
                )
                .len(),
                1,
                "{}",
                r["case"]
            );
        }
    }
    assert!(seen >= 30, "{seen} rows");
}
