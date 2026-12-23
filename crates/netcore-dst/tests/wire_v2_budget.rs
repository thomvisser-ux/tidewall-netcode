//! Wire v2's byte budget (docs/m2/PLAN.md M2-WP8; `docs/m2/design/wire-v2.md` §8).
//!
//! The exit criterion of M2-WP8 is "v2 bytes × packet rate ≤ the target for every binding
//! session, computed here; M2-WP20 asserts it". This test is the "computed here" half:
//! - it reads the bandwidth record (`docs/m2/baselines/bandwidth-v1.json`, C17) and the
//!   draft's per-field sizes (wire-v2.md §8.1, a marked table);
//! - it checks the per-field table's premises against the record (the v1 layers, the tick
//!   and view-tick widths over the measured range, the message kinds);
//! - it regenerates §8.2's budget table and §8.3's sensitivity table and requires the
//!   draft to carry them verbatim, so neither can drift from the record or the field sizes;
//! - it requires every binding session's v2 bound within its target, PLAN's allowance
//!   (the 10% before rounding) not exceeded, and every committed-worst margin ≥ 0;
//! - positive controls: K1's naive v2 and an oversized CID must fail the budget, and a
//!   changed field size must change the generated table.

use std::collections::{BTreeMap, BTreeSet};

mod support;
use support::json::{Jv, parse, read};

const DOC: &str = "docs/m2/design/wire-v2.md";
const RECORD: &str = "docs/m2/baselines/bandwidth-v1.json";

/// The record's model-message kinds, by the scope names the field table uses.
const KINDS: [(&str, &str); 4] = [
    ("0x11 lockstep Inputs", "L.Inputs"),
    ("0x12 lockstep Confirm", "L.Confirm"),
    ("0x21 replication Input", "R.Input"),
    ("0x22 replication Snapshot", "R.Snapshot"),
];

/// The stressors §8.3 adds to `base`, in its column order; "committed worst" is all of
/// these at once. `alt_seq16` (the rejected alternative) is shown, never asserted.
const STRESSORS: [&str; 5] = ["uptime", "view", "ack_delay", "ecn", "epoch"];
const ALTERNATIVE: &str = "alt_seq16";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Count {
    Packet,
    Message,
    PerSecond(i128),
}

#[derive(Clone, Debug)]
struct Field {
    id: String,
    scope: String,
    scenario: String,
    v1: i128,
    v2: i128,
    count: Count,
}

/// The text between `<!-- wire-v2-budget:{name} -->` and its closing marker.
fn block<'a>(doc: &'a str, name: &str) -> &'a str {
    let open = format!("<!-- wire-v2-budget:{name} -->\n");
    let close = format!("<!-- /wire-v2-budget:{name} -->");
    let start = doc
        .find(&open)
        .unwrap_or_else(|| panic!("{DOC} lacks the {name} marker"))
        + open.len();
    let len = doc[start..]
        .find(&close)
        .unwrap_or_else(|| panic!("{DOC} lacks the {name} closing marker"));
    &doc[start..start + len]
}

/// A markdown table's body rows (after the header and the separator), cell by cell.
fn rows(table: &str) -> Vec<Vec<String>> {
    let lines: Vec<&str> = table.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() > 2,
        "a table with a header, a separator and rows"
    );
    lines[2..]
        .iter()
        .map(|l| {
            let l = l.trim();
            assert!(l.starts_with('|') && l.ends_with('|'), "a table row: {l}");
            l[1..l.len() - 1]
                .split('|')
                .map(|c| c.trim().to_owned())
                .collect()
        })
        .collect()
}

fn int(s: &str) -> i128 {
    s.parse().unwrap_or_else(|_| panic!("not an integer: {s}"))
}

fn fields(doc: &str) -> Vec<Field> {
    let scopes: BTreeSet<&str> = KINDS.iter().map(|(_, s)| *s).chain(["packet"]).collect();
    let scenarios: BTreeSet<&str> = STRESSORS
        .iter()
        .copied()
        .chain(["base", ALTERNATIVE])
        .collect();
    let out: Vec<Field> = rows(block(doc, "fields"))
        .into_iter()
        .map(|r| {
            assert_eq!(r.len(), 7, "a field row has seven cells: {r:?}");
            let count = match r[6].as_str() {
                "per packet" => Count::Packet,
                "per message" => Count::Message,
                other => Count::PerSecond(int(other.strip_suffix(" per second").unwrap_or_else(
                    || panic!("a count is per packet, per message or N per second: {other}"),
                ))),
            };
            assert!(scopes.contains(r[2].as_str()), "unknown scope {}", r[2]);
            assert!(
                scenarios.contains(r[3].as_str()),
                "unknown scenario {}",
                r[3]
            );
            assert!(
                r[2] != "packet" || count != Count::Message,
                "a packet-scope field is not per message: {}",
                r[0]
            );
            Field {
                id: r[0].clone(),
                scope: r[2].clone(),
                scenario: r[3].clone(),
                v1: int(&r[4]),
                v2: int(&r[5]),
                count,
            }
        })
        .collect();
    let ids: BTreeSet<&str> = out.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids.len(), out.len(), "field ids are unique");
    out
}

fn field<'a>(fs: &'a [Field], id: &str) -> &'a Field {
    fs.iter()
        .find(|f| f.id == id)
        .unwrap_or_else(|| panic!("no field {id}"))
}

fn constants(doc: &str) -> BTreeMap<String, i128> {
    rows(block(doc, "constants"))
        .into_iter()
        .map(|r| {
            assert_eq!(r.len(), 2, "a constant row: {r:?}");
            (r[0].clone(), int(&r[1]))
        })
        .collect()
}

/// One session and direction, as the budget sees it.
#[derive(Clone, Debug)]
struct Dir {
    session: String,
    dir: &'static str,
    /// The packet rate (the binding runs' p50 packets per window).
    rate: i128,
    /// The most packets any binding window held.
    max_packets: i128,
    /// The largest per-client p99 1-second window over C1 and C2, IPv6, B/s.
    p99: i128,
    /// The field-table scopes of the messages this direction carries.
    kinds: BTreeSet<String>,
    target_bps: i128,
    /// PLAN's allowance (millibytes per packet) for a binding session; `None` for one
    /// held to another session's target.
    allowance_mb: Option<i128>,
    /// The session whose target applies.
    target_of: String,
}

fn session<'a>(record: &'a Jv, id: &str) -> &'a Jv {
    record
        .get("sessions")
        .arr()
        .iter()
        .find(|s| s.get("session").get("id").str() == id)
        .unwrap_or_else(|| panic!("the record has no session {id}"))
}

fn binding_runs(s: &Jv) -> Vec<&Jv> {
    let runs: Vec<&Jv> = s
        .get("runs")
        .arr()
        .iter()
        .filter(|r| matches!(r.get("condition").str(), "C1" | "C2"))
        .collect();
    assert_eq!(runs.len(), 16, "C1 and C2, 8 seeds each");
    runs
}

fn scope_of(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .unwrap_or_else(|| panic!("the record has message kind {kind}, which §8.1 does not map"))
        .1
}

fn dir_of(record: &Jv, id: &str, target_of: &str, dir: &'static str) -> Dir {
    let runs = binding_runs(session(record, id));
    let p99 = runs
        .iter()
        .map(|r| {
            r.get(dir)
                .get("ipv6_bytes_per_window")
                .get("client_p99_max")
                .int()
        })
        .max()
        .unwrap();
    let max_packets = runs
        .iter()
        .map(|r| r.get(dir).get("packets_per_window").get("max").int())
        .max()
        .unwrap();
    let rates: BTreeSet<i128> = runs
        .iter()
        .map(|r| r.get(dir).get("packets_per_window").get("p50").int())
        .collect();
    assert_eq!(
        rates.len(),
        1,
        "{id} {dir}: one packet rate over the binding runs"
    );
    let mut kinds = BTreeSet::new();
    for r in &runs {
        if let Jv::Obj(m) = r.get(dir).get("model_payload_by_kind") {
            for (k, _) in m {
                kinds.insert(scope_of(k).to_owned());
            }
        }
    }
    let t = session(record, target_of).get("target").get(dir);
    Dir {
        session: id.to_owned(),
        dir,
        rate: *rates.first().unwrap(),
        max_packets,
        p99,
        kinds,
        target_bps: t.get("target_kbit_per_s").int() * 125,
        allowance_mb: (id == target_of).then(|| t.get("allowance_per_packet_millibytes").int()),
        target_of: target_of.to_owned(),
    }
}

/// The binding sessions (from the record's flags) and `L32-u2` against L32's target.
fn directions(record: &Jv) -> Vec<Dir> {
    let binding: Vec<String> = record
        .get("sessions")
        .arr()
        .iter()
        .map(|s| s.get("session"))
        .filter(|s| s.get("binding").bool())
        .map(|s| s.get("id").str().to_owned())
        .collect();
    assert_eq!(binding, ["L32", "R32", "R64"]);
    let mut out = Vec::new();
    for (id, target_of) in [
        ("L32", "L32"),
        ("R32", "R32"),
        ("R64", "R64"),
        ("L32-u2", "L32"),
    ] {
        for dir in ["up", "down"] {
            out.push(dir_of(record, id, target_of, dir));
        }
    }
    out
}

/// Growth in one direction under `scenarios`: (bytes per packet, bytes per second).
fn growth(fs: &[Field], d: &Dir, scenarios: &[&str]) -> (i128, i128) {
    let (mut per_packet, mut per_second) = (0, 0);
    for f in fs {
        if !scenarios.contains(&f.scenario.as_str()) {
            continue;
        }
        if f.scope != "packet" && !d.kinds.contains(&f.scope) {
            continue;
        }
        let delta = f.v2 - f.v1;
        match f.count {
            // At most one message of a kind per packet (checked against the record), so a
            // per-message growth is bounded by counting it in every packet.
            Count::Packet | Count::Message => per_packet += delta,
            Count::PerSecond(n) => per_second += delta * n,
        }
    }
    (per_packet, per_second)
}

/// The v2 bound on the p99 window, B/s.
fn v2_bps(fs: &[Field], d: &Dir, scenarios: &[&str]) -> i128 {
    let (pp, ps) = growth(fs, d, scenarios);
    d.p99 + pp * d.max_packets + ps
}

/// The growth per packet in millibytes, a per-second growth spread over the packet rate
/// and rounded up.
fn growth_mb(fs: &[Field], d: &Dir, scenarios: &[&str]) -> i128 {
    let (pp, ps) = growth(fs, d, scenarios);
    pp * 1000 + (ps * 1000).div_euclid(d.rate) + i128::from((ps * 1000).rem_euclid(d.rate) != 0)
}

/// The margin in millibytes per packet: PLAN's allowance less the growth for a binding
/// session; the target margin over the packet rate for one held to another's target.
fn margin_mb(fs: &[Field], d: &Dir, scenarios: &[&str]) -> i128 {
    match d.allowance_mb {
        Some(a) => a - growth_mb(fs, d, scenarios),
        None => ((d.target_bps - v2_bps(fs, d, scenarios)) * 1000).div_euclid(d.rate),
    }
}

/// Millibytes as bytes to two decimals, rounded half away from zero.
fn b2(mb: i128) -> String {
    let h = (mb.abs() + 5) / 10;
    let sign = if mb < 0 { "−" } else { "" };
    format!("{sign}{}.{:02}", h / 100, h % 100)
}

/// An integer with thousands separators.
fn n(v: i128) -> String {
    let s = v.abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if v < 0 { format!("−{out}") } else { out }
}

fn budget_table(fs: &[Field], ds: &[Dir]) -> String {
    let mut t = String::from(
        "| Session | Dir | Packets/s | Max packets/window | v1 p99 (B/s) | Δ (B/packet) | v2 (B/packet) | v2 (B/s) | Target (B/s) | Margin (B/s) | Margin (B/packet) | Allowance (B/packet) | Allowance − Δ (B/packet) |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for d in ds {
        let v2 = v2_bps(fs, d, &["base"]);
        let target = if d.target_of == d.session {
            n(d.target_bps)
        } else {
            format!("{} ({})", n(d.target_bps), d.target_of)
        };
        let (allowance, after) = match d.allowance_mb {
            Some(a) => (b2(a), b2(margin_mb(fs, d, &["base"]))),
            None => ("—".to_owned(), "—".to_owned()),
        };
        t.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            d.session,
            d.dir,
            d.rate,
            d.max_packets,
            n(d.p99),
            b2(growth_mb(fs, d, &["base"])),
            b2((v2 * 1000).div_euclid(d.rate)),
            n(v2),
            target,
            n(d.target_bps - v2),
            b2(((d.target_bps - v2) * 1000).div_euclid(d.rate)),
            allowance,
            after,
        ));
    }
    t
}

/// `base` plus every stressor: the committed worst case.
fn worst_case() -> Vec<&'static str> {
    let mut worst = vec!["base"];
    worst.extend(STRESSORS);
    worst
}

/// The scenario sets of §8.3's columns, in order.
fn columns() -> Vec<Vec<&'static str>> {
    let mut cols = vec![vec!["base"]];
    for s in STRESSORS {
        cols.push(vec!["base", s]);
    }
    let mut worst = vec!["base"];
    worst.extend(STRESSORS);
    cols.push(worst);
    cols.push(vec!["base", ALTERNATIVE]);
    cols
}

fn sensitivity_table(fs: &[Field], ds: &[Dir]) -> String {
    let mut t = String::from(
        "| Session | Dir | Basis | base | +uptime | +view | +ack_delay | +ecn | +epoch | committed worst | committed worst, target margin | alt: u16 seq kept |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for d in ds {
        let basis = match d.allowance_mb {
            Some(_) => "allowance".to_owned(),
            None => format!("target ({})", d.target_of),
        };
        let mut cells: Vec<String> = columns().iter().map(|c| b2(margin_mb(fs, d, c))).collect();
        // After "committed worst": the same stressors against the target itself.
        let worst = worst_case();
        let target_margin = ((d.target_bps - v2_bps(fs, d, &worst)) * 1000).div_euclid(d.rate);
        cells.insert(cells.len() - 1, b2(target_margin));
        t.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            d.session,
            d.dir,
            basis,
            cells.join(" | ")
        ));
    }
    t
}

/// Every way the budget fails: the exit criterion (v2 bytes × packet rate ≤ target),
/// PLAN's allowance, and the committed worst case.
fn violations(fs: &[Field], ds: &[Dir]) -> Vec<String> {
    let mut worst = vec!["base"];
    worst.extend(STRESSORS);
    let mut out = Vec::new();
    for d in ds {
        let v2 = v2_bps(fs, d, &["base"]);
        if v2 > d.target_bps {
            out.push(format!(
                "{} {}: v2 {v2} B/s over the target {}",
                d.session, d.dir, d.target_bps
            ));
        }
        if d.allowance_mb.is_some() && margin_mb(fs, d, &["base"]) < 0 {
            out.push(format!("{} {}: over PLAN's allowance", d.session, d.dir));
        }
        if margin_mb(fs, d, &worst) < 0 {
            out.push(format!("{} {}: committed worst below 0", d.session, d.dir));
        }
        if v2_bps(fs, d, &worst) > d.target_bps {
            out.push(format!(
                "{} {}: committed worst over the target",
                d.session, d.dir
            ));
        }
    }
    out
}

fn inputs() -> (String, Jv, Vec<Field>, Vec<Dir>) {
    let doc = read(DOC);
    let record = parse(&read(RECORD));
    assert_eq!(record.get("schema").str(), "netcore-m2-bandwidth/1");
    let fs = fields(&doc);
    let ds = directions(&record);
    (doc, record, fs, ds)
}

/// The byte length of a `varU`.
fn var_len(v: i128) -> i128 {
    match v {
        0..128 => 1,
        128..16_384 => 2,
        16_384..2_097_152 => 3,
        2_097_152..268_435_456 => 4,
        _ => 5,
    }
}

#[test]
fn the_budget_tables_are_what_the_record_and_the_field_sizes_give() {
    let (doc, _, fs, ds) = inputs();
    let budget = budget_table(&fs, &ds);
    assert_eq!(
        block(&doc, "table"),
        budget,
        "wire-v2.md §8.2 differs from the generated table; it should read:\n{budget}"
    );
    let sensitivity = sensitivity_table(&fs, &ds);
    assert_eq!(
        block(&doc, "sensitivity"),
        sensitivity,
        "wire-v2.md §8.3 differs from the generated table; it should read:\n{sensitivity}"
    );
}

#[test]
fn v2_bytes_times_packet_rate_are_within_every_binding_target() {
    let (doc, _, fs, ds) = inputs();
    assert_eq!(violations(&fs, &ds), Vec::<String>::new());
    // The prose carries the binding numbers the tables give.
    let mut worst = vec!["base"];
    worst.extend(STRESSORS);
    let l32_up = ds
        .iter()
        .find(|d| d.session == "L32" && d.dir == "up")
        .unwrap();
    let smallest = ds.iter().map(|d| margin_mb(&fs, d, &worst)).min().unwrap();
    for s in [
        format!(
            "**{} B per packet on L32 upstream**",
            b2(margin_mb(&fs, l32_up, &["base"]))
        ),
        format!("**{} B per packet**", b2(smallest)),
    ] {
        assert!(doc.contains(&s), "wire-v2.md lacks \"{s}\"");
    }
}

#[test]
fn the_field_tables_premises_hold_in_the_record() {
    let (_, record, fs, _) = inputs();
    let v1 = |id: &str| field(&fs, id).v1;
    let ip = v1("ip");
    let sealed = v1("hdr.byte0") + v1("hdr.cid") + v1("hdr.counter") + v1("hdr.tag");
    let reliability = v1("rel.seq") + v1("rel.ack") + v1("rel.ackbits");
    assert_eq!((ip, sealed, reliability), (48, 25, 8));
    for id in ["L32", "R32", "R64", "L32-u2"] {
        let s = session(&record, id);
        for r in binding_runs(s) {
            for dir in ["up", "down"] {
                let d = r.get(dir);
                let all = d.get("datagrams").get("all").int();
                let data = all - d.get("datagrams").get("not_data").int();
                let l = d.get("bytes_by_layer");
                assert_eq!(l.get("ip_udp_ipv6").int(), ip * all, "{id} {dir}");
                assert_eq!(l.get("sealed").int(), sealed * all, "{id} {dir}");
                assert_eq!(
                    l.get("reliability_header").int(),
                    reliability * data,
                    "{id} {dir}"
                );
                if let Jv::Obj(m) = d.get("model_payload_by_kind") {
                    for (k, v) in m {
                        scope_of(k);
                        // At most one message of a kind per packet, over the run.
                        assert!(v.get("messages").int() <= all, "{id} {dir} {k}");
                    }
                }
            }
        }
        if s.get("session").get("model").str() == "lockstep" {
            let spec = s.get("session");
            let per_second = spec.get("tick_rate_hz").int() / spec.get("hash_interval_ticks").int();
            assert_eq!(
                field(&fs, "l.hashtick").count,
                Count::PerSecond(per_second),
                "hashes per second"
            );
        }
    }
    // `base` is the record's measured range: every tick and sequence field 2 bytes, and
    // v1's view tick 3 bytes (a render delay of 3 ticks plus a snapshot up to 2 old).
    let m = record.get("method");
    let tick_us = m.get("driver").get("tick_us").int();
    let first = m.get("warmup_us").int() / tick_us;
    let last = (m.get("warmup_us").int() + m.get("duration_us").int()) / tick_us + 1;
    for t in [first, last + 1] {
        assert_eq!(var_len(t), 2, "tick {t}");
    }
    for v in [first - 5, last] {
        assert_eq!(var_len(v * 256), field(&fs, "r.view").v1, "view tick {v}");
    }
    // v1's `ackSnapshotTick+1` and `count` over the same range; v2's `u16` ack is 2 bytes
    // at any tick, and `count × 2 + hasAck` ≤ 33 is one byte.
    assert_eq!(var_len(last + 1), field(&fs, "r.ack").v1);
    assert_eq!(field(&fs, "r.ack").v2, 2);
    assert_eq!(
        (var_len(16), var_len(16 * 2 + 1)),
        (field(&fs, "r.count").v1, field(&fs, "r.count").v2)
    );
    // The 16-bit upstream fields: v1's width over the record's range, v2's always 2 (W20,
    // W22).
    for id in ["l.confirmed", "l.start", "l.hashtick", "r.seq"] {
        let f = field(&fs, id);
        assert_eq!((f.v1, f.v2), (var_len(last + 1), 2), "{id}");
    }
    assert_eq!(
        (var_len(32), var_len(32 * 2 + 1)),
        (field(&fs, "l.count").v1, field(&fs, "l.count").v2)
    );
    // The stressors are at each field's maximum width: no length premise.
    let max = var_len(u32::MAX.into());
    for (id, fields_in) in [("uptime.l.confirm", 3), ("uptime.r.snapshot", 3)] {
        let f = field(&fs, id);
        assert_eq!((f.v1, f.v2), (2 * fields_in, max * fields_in), "{id}");
    }
    assert_eq!(
        field(&fs, "epoch.max").v2,
        max,
        "epoch × 2 + hasHash ≤ 2³² − 1"
    );
    assert_eq!(
        field(&fs, "ecn").v2,
        1 + 1 + 3 * max,
        "kind, length, three counts"
    );
    // The view run at the cap: a 15-bit mask, an anchor and a delta below 2²⁰ (zigzag
    // below 2²¹).
    assert_eq!(
        field(&fs, "view.change").v2,
        var_len(((1 << 15) - 1) * 2) + 2 * var_len((1 << 21) - 1)
    );
}

/// The stressor rows §8.3 adds to `base`, pinned (V8): deleting one, or weakening its size or
/// rate, must fail here even though the generated tables would follow it. The rates are S11's
/// caps (one packet per 100 ms each) and the hash interval's 2 per second.
const STRESSOR_ROWS: [(&str, &str, &str, i128, i128, Count); 8] = [
    ("l.hashtick", "L.Inputs", "base", 2, 2, Count::PerSecond(2)),
    (
        "uptime.l.confirm",
        "L.Confirm",
        "uptime",
        6,
        15,
        Count::Message,
    ),
    (
        "uptime.r.snapshot",
        "R.Snapshot",
        "uptime",
        6,
        15,
        Count::Message,
    ),
    ("view.change", "R.Input", "view", 3, 9, Count::Message),
    (
        "ackdelay",
        "packet",
        "ack_delay",
        0,
        4,
        Count::PerSecond(10),
    ),
    ("ecn", "packet", "ecn", 0, 17, Count::PerSecond(10)),
    ("epoch.max", "L.Inputs", "epoch", 1, 5, Count::Message),
    ("alt.seq", "packet", "alt_seq16", 0, 2, Count::Packet),
];

#[test]
fn the_stressor_rows_are_the_pinned_ones() {
    let (_, _, fs, _) = inputs();
    let mut seen = BTreeSet::new();
    for (id, scope, scenario, v1, v2, count) in STRESSOR_ROWS {
        let f = field(&fs, id);
        assert_eq!(
            (f.scope.as_str(), f.scenario.as_str(), f.v1, f.v2, f.count),
            (scope, scenario, v1, v2, count),
            "{id}"
        );
        seen.insert(id);
    }
    let others: Vec<&str> = fs
        .iter()
        .filter(|f| f.scenario != "base" && !seen.contains(f.id.as_str()))
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(others, Vec::<&str>::new(), "a stressor row not pinned here");
    for s in STRESSORS {
        assert!(
            STRESSOR_ROWS.iter().any(|r| r.2 == s),
            "stressor {s} has no pinned row"
        );
    }
    // S11's rate cap is the one the rows use (PROTOCOL.md's P.6, since the freeze).
    assert!(read("docs/PROTOCOL.md").contains(
        "MUST NOT send the ECN counts extension, or the ack_delay extension, in more than one packet per 100 ms each"
    ));
}

#[test]
fn the_constants_add_up_from_the_field_sizes() {
    let (doc, _, fs, _) = inputs();
    let c = constants(&doc);
    let k = |name: &str| *c.get(name).unwrap_or_else(|| panic!("no constant {name}"));
    let v1 = |id: &str| field(&fs, id).v1;
    let v2 = |id: &str| field(&fs, id).v2;
    assert_eq!(
        k("SHORT_HEADER"),
        v2("hdr.byte0") + v2("hdr.cid") + v2("hdr.counter")
    );
    assert_eq!(k("TAG"), v2("hdr.tag"));
    assert_eq!(
        k("RELIABILITY_HEADER"),
        v2("rel.seq") + v2("rel.ack") + v2("rel.ackbits")
    );
    assert_eq!(
        k("PLAINTEXT_UDP"),
        k("MAX_DATAGRAM") - k("SHORT_HEADER") - k("TAG")
    );
    assert_eq!(k("BODY_UDP"), k("PLAINTEXT_UDP") - k("RELIABILITY_HEADER"));
    assert_eq!(k("PLAINTEXT_WT"), k("HS_WT") - k("SHORT_HEADER"));
    assert_eq!(k("BODY_WT"), k("PLAINTEXT_WT") - k("RELIABILITY_HEADER"));
    // v1's body ceiling (PROTOCOL §Sizes: 1167), so C6's chunk sizes stay.
    let v1_body = k("MAX_DATAGRAM")
        - (v1("hdr.byte0") + v1("hdr.counter") + v1("hdr.tag"))
        - (v1("rel.seq") + v1("rel.ack") + v1("rel.ackbits"));
    assert_eq!((v1_body, k("BODY_UDP")), (1167, 1167));
    // The steady-state header costs exactly v1's.
    let header = |f: &dyn Fn(&str) -> i128| {
        [
            "hdr.byte0",
            "hdr.cid",
            "hdr.counter",
            "hdr.tag",
            "rel.seq",
            "rel.ack",
            "rel.ackbits",
        ]
        .iter()
        .map(|id| f(id))
        .sum::<i128>()
    };
    assert_eq!(header(&v1), header(&v2));
}

/// Positive controls: the budget check refuses K1's naive v2 (the CID added, nothing paid
/// for, the epoch a separate byte) and an oversized CID; and the table check sees a
/// changed field size.
#[test]
fn the_budget_checks_fail_when_they_should() {
    let (doc, _, fs, ds) = inputs();
    let set = |fs: &[Field], id: &str, v2: i128| -> Vec<Field> {
        let mut out = fs.to_vec();
        out.iter_mut().find(|f| f.id == id).unwrap().v2 = v2;
        out
    };
    let naive = set(&set(&set(&fs, "hdr.counter", 8), "rel.seq", 2), "l.hash", 2);
    let v = violations(&naive, &ds);
    assert!(
        v.iter().any(|s| s == "L32 up: committed worst below 0"),
        "K1's naive v2 must fail the committed worst case: {v:?}"
    );
    // A 16-byte CID keeps L32 up within its target and allowance but not within the
    // committed worst case; §8.4 states the two margins, which are generated here (V7).
    let big_cid = set(&fs, "hdr.cid", 16);
    let v = violations(&big_cid, &ds);
    assert!(
        v.iter().any(|s| s == "L32 up: committed worst below 0"),
        "a 16-byte CID must fail L32's upstream committed worst case: {v:?}"
    );
    assert!(
        !v.iter()
            .any(|s| s.starts_with("L32 up: v2 ") || s == "L32 up: over PLAN's allowance"),
        "the 16-byte control is meant to fail only the committed worst: {v:?}"
    );
    let l32_up = ds
        .iter()
        .find(|d| d.session == "L32" && d.dir == "up")
        .unwrap();
    let target =
        ((l32_up.target_bps - v2_bps(&big_cid, l32_up, &["base"])) * 1000).div_euclid(l32_up.rate);
    let line = format!(
        "a 16-byte CID alone keeps L32 upstream within its target and allowance, {} and {} B per packet",
        b2(target),
        b2(margin_mb(&big_cid, l32_up, &["base"]))
    );
    assert!(doc.contains(&line), "§8.4 lacks \"{line}\"");
    let drifted = set(&fs, "hdr.counter", 3);
    assert_ne!(block(&doc, "table"), budget_table(&drifted, &ds));
    assert_ne!(block(&doc, "sensitivity"), sensitivity_table(&drifted, &ds));
}

/// Review L: the v2 part's sizes (the short header in P.3, the reliability header in P.5, the
/// ceilings and offsets in P.9) are the ones §8.1's field table and constants use, so the
/// budget cannot be computed against a header `docs/PROTOCOL.md` no longer specifies. The
/// M2 contracts freeze moved Part B there; §8's
/// tables stay in wire-v2.md.
#[test]
fn part_b_carries_the_field_tables_sizes() {
    let (doc, _, fs, _) = inputs();
    let c = constants(&doc);
    let k = |name: &str| *c.get(name).unwrap_or_else(|| panic!("no constant {name}"));
    let v2 = |id: &str| field(&fs, id).v2;
    let protocol = read("docs/PROTOCOL.md");
    let part_b = {
        let from = protocol
            .find("\n## Wire v2\n")
            .expect("PROTOCOL.md's Wire v2")
            + 1;
        let to = protocol
            .find("\n## Async log (format 1)\n")
            .expect("PROTOCOL.md's Async log");
        &protocol[from..to]
    };
    let b9 = &part_b[part_b.find("#### P.9 Constants").expect("P.9")..];
    let row = |name: &str| -> Vec<i128> {
        let line = b9
            .lines()
            .find(|l| l.starts_with(&format!("| {name} |")))
            .unwrap_or_else(|| panic!("P.9 has no row {name}"));
        let cell = line.splitn(3, '|').nth(2).unwrap();
        let mut out = Vec::new();
        let mut cur = String::new();
        for ch in cell.chars() {
            if ch.is_ascii_digit() {
                cur.push(ch);
            } else if ch != ',' && !cur.is_empty() {
                out.push(int(&cur));
                cur.clear();
            }
        }
        out
    };
    let header = v2("hdr.byte0") + v2("hdr.cid") + v2("hdr.counter");
    assert_eq!(header, k("SHORT_HEADER"));
    // "11 bytes; CID at offset 1, `counterLow` at offset 9"
    assert_eq!(
        row("Short header"),
        [header, v2("hdr.byte0"), v2("hdr.byte0") + v2("hdr.cid")]
    );
    assert_eq!(row("Counter on the wire")[..1], [v2("hdr.counter") * 8]);
    assert_eq!(
        row("Plaintext ceiling"),
        [k("PLAINTEXT_UDP"), k("PLAINTEXT_WT")]
    );
    assert_eq!(row("Body ceiling"), [k("BODY_UDP"), k("BODY_WT")]);
    let rel = row("Reliability header");
    assert_eq!(
        rel,
        [16, 32, v2("rel.ack") + v2("rel.ackbits") + v2("rel.seq")],
        "u16 ack, u32 ackBits, and the total"
    );
    assert_eq!(rel[2], k("RELIABILITY_HEADER"));
    // P.3's and P.5's grammars spell the same fields.
    for line in [
        "Data         u8 (0x40 | phase) | 8B CID | u16 counterLow |",
        "u16 ack | u32 ackBits | message*",
    ] {
        assert!(
            part_b.contains(line),
            "PROTOCOL.md's Wire v2 lacks `{line}`"
        );
    }
    assert_eq!((v2("hdr.cid"), v2("hdr.counter"), v2("rel.seq")), (8, 2, 0));
    // Every grammar's width for each truncated field (P.2, P.3 and P.8), V8: `u<bits> name`.
    for (name, id, at_least) in [
        ("counterLow", "hdr.counter", 3),
        ("ackLow", "r.ack", 1),
        ("newestSeqLow", "r.seq", 1),
        ("startLow", "l.start", 1),
        ("confirmedLow", "l.confirmed", 1),
        ("hashLow", "l.hashtick", 1),
    ] {
        let widths = widths_of(part_b, name);
        assert!(
            widths.len() >= at_least,
            "{name}: {} grammar mentions, expected at least {at_least}",
            widths.len()
        );
        for w in widths {
            assert_eq!(w, v2(id), "{name}'s width in a grammar against §8.1's {id}");
        }
    }
    // P.5's ack_delay range sets §8.1's ack_delay size: kind, length, `varU` of the maximum.
    let range = part_b
        .lines()
        .find(|l| l.contains("0x41 ack_delay"))
        .and_then(|l| l.split('≤').nth(1))
        .map(|r| int(&r.chars().filter(char::is_ascii_digit).collect::<String>()))
        .expect("P.5's ack_delay range");
    assert_eq!(
        field(&fs, "ackdelay").v2,
        1 + 1 + var_len(range),
        "ack_delay ≤ {range}"
    );
}

/// Every `u<bits> name` in the document, as bytes.
fn widths_of(doc: &str, name: &str) -> Vec<i128> {
    let needle = format!(" {name}");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = doc[from..].find(&needle) {
        let at = from + i;
        let head = &doc[..at];
        let digits: String = head
            .chars()
            .rev()
            .take_while(char::is_ascii_digit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if !digits.is_empty() && head[..head.len() - digits.len()].ends_with('u') {
            out.push(int(&digits) / 8);
        }
        from = at + needle.len();
    }
    out
}

/// Review L: the budget counts a per-message growth in every packet of the busiest window,
/// which bounds a window only if no window holds more messages of a kind than the busiest
/// window holds datagrams. The record keeps run totals only, so this runs short sessions
/// of each model and cadence (the property is per client) and checks it per window.
#[test]
fn no_window_holds_more_messages_of_a_kind_than_the_busiest_holds_packets() {
    use netcore_dst::bandwidth::{
        C1, C2, ClientCadence, Method, ModelSpec, SessionSpec, reference_sessions, window_maxima,
    };
    let method = Method {
        warmup_s: 2,
        duration_s: 3,
        seeds: vec![1],
        conditions: vec![C1, C2],
    };
    let mut sessions: Vec<SessionSpec> = reference_sessions()
        .into_iter()
        .filter(|s| s.id == "L2" || s.id == "R8x100")
        .collect();
    sessions.push(SessionSpec {
        id: "L2-u2",
        binding: false,
        model: ModelSpec::Lockstep {
            players: 2,
            cadence: ClientCadence::Two,
        },
    });
    let mut checked = 0;
    for s in &sessions {
        for cond in [C1, C2] {
            let (up, down) = window_maxima(s, cond, 1, &method).unwrap();
            for (dir, m) in [("up", &up), ("down", &down)] {
                assert_eq!(
                    density_violations(m),
                    Vec::<String>::new(),
                    "{} {dir}",
                    s.id
                );
                checked += m.messages.len();
            }
        }
    }
    // L2, L2-u2 and R8×100, two conditions, one kind each way.
    assert_eq!(checked, 12, "the sweep read every kind");
}

/// What the per-window check refuses: a window with more messages of a kind than the busiest
/// window's datagrams (the premise §8.2 needs), and, so that a meter that reads nothing cannot
/// pass, a kind seen in fewer than a quarter of the busiest window's datagrams (every kind of
/// the reference sessions rides at least every other packet) or no datagrams at all.
fn density_violations(m: &netcore_dst::bandwidth::WindowMaxima) -> Vec<String> {
    let mut out = Vec::new();
    if m.datagrams == 0 {
        out.push("no datagrams measured".to_owned());
    }
    for (kind, n) in &m.messages {
        if *n > m.datagrams {
            out.push(format!(
                "{n} messages of kind {kind:#x} in a window, against at most {} datagrams",
                m.datagrams
            ));
        }
        if *n * 4 < m.datagrams {
            out.push(format!(
                "kind {kind:#x}: at most {n} messages in a window, under a quarter of {} datagrams",
                m.datagrams
            ));
        }
    }
    out
}

/// V8: the per-window check's own positive controls, on synthetic windows.
#[test]
fn the_per_window_check_refuses_a_window_with_two_messages_in_one_packet() {
    use netcore_dst::bandwidth::WindowMaxima;
    let window = |datagrams: u64, n: u64| WindowMaxima {
        datagrams,
        messages: [(0x11, n)].into_iter().collect(),
    };
    assert_eq!(density_violations(&window(60, 60)), Vec::<String>::new());
    assert_eq!(density_violations(&window(60, 30)), Vec::<String>::new());
    assert_eq!(
        density_violations(&window(1, 2)).len(),
        1,
        "2 of a kind in 1 packet"
    );
    assert_eq!(density_violations(&window(60, 61)).len(), 1, "61 in 60");
    assert_eq!(
        density_violations(&window(60, 1)).len(),
        1,
        "a meter that reads 1"
    );
    assert_eq!(density_violations(&window(0, 0)).len(), 1, "no datagrams");
}
