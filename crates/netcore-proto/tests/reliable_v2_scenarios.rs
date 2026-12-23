//! Exit 9 under v2 on the Rust side (docs/m2/CONTRACTS.md C6v2; PLAN X5b, M2-WP14 Done (3)): every
//! row of `docs/m2/c6v2-scenarios.json` on all its seeds, the breaker in each endpoint's seam. The
//! M1 rows come from `docs/m1/c6-scenarios.json`, with C6's driver and bounds; the link rows are
//! the file's. The default run takes a reduced set; `full_matrix` (ignored; run it in release with
//! `--ignored --nocapture`, as `tools/ci/exit9.sh` does) takes everything and prints one line per
//! row, with the numbers the report needs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    reason = "test harness: a failed expectation is the test failing"
)]

mod sim;

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::num::NonZeroU64;

use netcore_proto::reliable::v2::{
    BreakerStats, ConfigV2, EndpointV2, PollErrorV2, PollLimits, RxCtx, RxOutcomeV2,
    SEALED_OVERHEAD_V2,
};
use netcore_proto::reliable::{ConfigParams, FlushConfig};
use netcore_proto::replay::Window;
use netcore_proto::wire::v2::{BodyMessage, ParseCtx, Profile, Role, parse_reliable_v2};
use netcore_proto::{Counter, SendBudget, Time};
use serde_json::Value;
use sim::{Row, SECOND, busiest_second, f_values, load_rows, message};

const S7: u64 = 100_000;

fn flush(us: u64) -> FlushConfig {
    FlushConfig::new(NonZeroU64::new(us).unwrap())
}

fn endpoint(params: ConfigParams, role: Role, flush_us: u64) -> EndpointV2 {
    EndpointV2::new(
        ConfigV2::new(params, role).unwrap(),
        flush(flush_us),
        Counter::ZERO,
        Counter::ZERO,
        Time::ZERO,
    )
    .unwrap()
}

struct Stream(u64);

impl Stream {
    fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn chance(&mut self, ppm: u64) -> bool {
        self.draw() % 1_000_000 < ppm
    }

    fn uniform(&mut self, (lo, hi): (u64, u64)) -> u64 {
        let v = self.draw();
        if hi > lo { lo + v % (hi - lo + 1) } else { lo }
    }
}

struct Flight {
    to: usize,
    counter: u64,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Track {
    sends: Vec<u64>,
    eliciting: Vec<u64>,
    receipts: Vec<u64>,
    calls: Vec<bool>, // true: an ack-eliciting receipt; false: a send
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    SendLimit(u64),
    Congestion(u64),
}

struct M1Run {
    delivered: Vec<Option<u64>>,
    chunk_bytes: u64,
    egress: Vec<(u64, u64)>,
    lift_us: u64,
    closed: [Option<Closed>; 2],
    max_sender_rto: u64,
    breaker: [BreakerStats; 2],
    violations: Vec<String>,
    trace: u64,
}

fn parse_frags(p: &[u8], receiver: Role) -> (Vec<(u32, usize)>, bool) {
    let ctx = ParseCtx {
        datagram_len: 1200,
        receiver,
        profile: Profile::Sealed,
    };
    let mut frags = Vec::new();
    let s = parse_reliable_v2(p, ctx, &mut |m| {
        if let BodyMessage::Fragment { id, chunk, .. } = m {
            frags.push((id, chunk.len()));
        }
    })
    .expect("a sent packet parses");
    (frags, s.ack_eliciting)
}

fn m1_params(row: &Row, sender: bool) -> ConfigParams {
    let side = if sender { &row.sender } else { &row.receiver };
    side.config.params()
}

#[allow(clippy::too_many_lines, reason = "one driver, in C6's order; a test")]
fn run_m1(row: &Row, seed: Option<u32>) -> M1Run {
    let mut eps = [
        endpoint(m1_params(row, true), Role::Server, row.sender.flush_us),
        endpoint(m1_params(row, false), Role::Client, row.receiver.flush_us),
    ];
    let mut violations = Vec::new();
    let payloads: Vec<Vec<u8>> = row
        .messages
        .iter()
        .enumerate()
        .map(|(i, &m)| message(i, m))
        .collect();
    for (i, p) in payloads.iter().enumerate() {
        if let Err(e) = eps[0].send_reliable(p) {
            violations.push(format!("submission of message {i} refused: {e:?}"));
        }
    }
    let impaired = seed.is_some();
    let seed64 = u64::from(seed.unwrap_or(0));
    let mut streams = [Stream(seed64), Stream(seed64 ^ 0x9e37_79b9)];
    let one_way = row.rtt_us / 2;
    let mut windows = [Window::new(), Window::new()];
    assert!(windows[0].commit(0) && windows[1].commit(0));
    let mut tracks = [Track::default(), Track::default()];
    let mut closed = [None, None];
    let mut queue: BinaryHeap<Reverse<(u64, u64, usize)>> = BinaryHeap::new();
    let mut flights: Vec<Option<Flight>> = Vec::new();
    let mut order = 0u64;
    let mut delivered = vec![None; row.messages.len()];
    let mut delivered_count = 0usize;
    let mut chunk_bytes = 0u64;
    let mut egress = Vec::new();
    let mut blackout_start: Option<u64> = None;
    let mut t1023: Option<u64> = None;
    let mut max_sender_rto = 0u64;
    let mut trace = 0xcbf2_9ce4_8422_2325u64;
    let mut buf = vec![0u8; 1200];
    let mut now = 0u64;
    let is_h = row.scenario == 'h';
    let horizon = row.horizon_us;
    let mut drained = [true, true];
    for guard in 0u64.. {
        assert!(guard < 200_000_000, "{}: the sim did not settle", row.name);
        for side in 0..2 {
            if !drained[side] || closed[side].is_some() {
                continue;
            }
            drained[side] = false;
            loop {
                let mut budget = SendBudget::UNLIMITED;
                let t = Time::from_micros(now);
                let polled = eps[side].poll_packet(t, &mut budget, PollLimits::default(), &mut buf);
                if side == 0 {
                    max_sender_rto =
                        max_sender_rto.max(eps[0].stats().scheduler.rto_us.unwrap_or(0));
                }
                let n = match polled {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(PollErrorV2::SendLimit) => {
                        closed[side] = Some(Closed::SendLimit(now));
                        break;
                    }
                    Err(PollErrorV2::Congestion) => {
                        closed[side] = Some(Closed::Congestion(now));
                        break;
                    }
                    Err(e) => panic!("{}: poll: {e:?}", row.name),
                };
                let counter = eps[side].core().sent();
                let p = &buf[..n];
                let (frags, eliciting) = parse_frags(
                    p,
                    if side == 0 {
                        Role::Client
                    } else {
                        Role::Server
                    },
                );
                tracks[side].sends.push(now);
                if eliciting {
                    tracks[side].eliciting.push(now);
                }
                tracks[side].calls.push(false);
                for b in p {
                    trace = (trace ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
                }
                trace = (trace ^ now ^ counter).wrapping_mul(0x0100_0000_01b3);
                if side == 0 {
                    egress.push((now, n as u64 + SEALED_OVERHEAD_V2));
                    for &(id, len) in &frags {
                        chunk_bytes += len as u64;
                        if id == 1023 && t1023.is_none() {
                            t1023 = Some(now);
                        }
                        if impaired
                            && let Some(b) = &row.blackout
                            && blackout_start.is_none()
                            && id == b.start_fragment
                        {
                            blackout_start = Some(now);
                        }
                    }
                }
                let to = 1 - side;
                let mut enqueue = |at: u64, bytes: Vec<u8>, q: &mut BinaryHeap<_>| {
                    flights.push(Some(Flight { to, counter, bytes }));
                    q.push(Reverse((at, order, flights.len() - 1)));
                    order += 1;
                };
                if !impaired {
                    enqueue(now + one_way, p.to_vec(), &mut queue);
                    continue;
                }
                let im = &row.impair[side];
                let s = &mut streams[side];
                let lost = s.chance(im.loss_ppm);
                let reorder_hit = s.chance(im.reorder_ppm);
                let reorder = s.uniform(im.reorder_us);
                let dup_hit = s.chance(im.dup_ppm);
                let dup = s.uniform(im.dup_us);
                let dark = blackout_start.is_some_and(|st| {
                    let d = row.blackout.as_ref().unwrap().duration_us;
                    now >= st && now < st + d
                });
                let held = row.scenario == 'g'
                    && side == 0
                    && frags.iter().any(|f| f.0 == 0)
                    && t1023.is_none_or(|t| now < t + SECOND);
                if lost || dark || held {
                    continue;
                }
                enqueue(
                    now + one_way + if reorder_hit { reorder } else { 0 },
                    p.to_vec(),
                    &mut queue,
                );
                if dup_hit {
                    enqueue(now + one_way + dup, p.to_vec(), &mut queue);
                }
            }
        }
        if !is_h && delivered_count >= delivered.len() {
            break;
        }
        if is_h && closed[0].is_some() && closed[1].is_some() {
            break;
        }
        // The next instant: an arrival, or an endpoint's deadline.
        let mut next = u64::MAX;
        if let Some(Reverse((at, _, _))) = queue.peek() {
            next = *at;
        }
        for side in 0..2 {
            if closed[side].is_none()
                && let Some(d) = eps[side].next_deadline()
            {
                next = next.min(d.as_micros().max(now));
            }
        }
        if next == u64::MAX || next > horizon {
            break;
        }
        // A deadline that does not move past `now` after a drain is a livelock.
        if next == now && !queue.peek().is_some_and(|Reverse((at, _, _))| *at <= now) {
            next = now + 1;
        }
        now = next;
        // One delivery at a time: C6's driver polls the receiver until `None` after each.
        'one: {
            let Some(Reverse((at, _, i))) = queue.peek().copied() else {
                break 'one;
            };
            if at > now {
                break 'one;
            }
            queue.pop();
            let f = flights[i].take().unwrap();
            let side = f.to;
            drained[side] = true;
            if closed[side].is_some() {
                break 'one;
            }
            if !windows[side].check(f.counter) {
                break 'one;
            }
            let before = windows[side].highest().unwrap();
            assert!(windows[side].commit(f.counter));
            let ctx = RxCtx {
                counter: Counter::new(f.counter).unwrap(),
                newest: f.counter > before,
                datagram_len: f.bytes.len() + SEALED_OVERHEAD_V2 as usize,
            };
            let r = eps[side]
                .receive(&f.bytes, ctx, Time::from_micros(now))
                .unwrap();
            match r.outcome() {
                RxOutcomeV2::Accepted => {}
                RxOutcomeV2::Stale => break 'one,
                other => {
                    violations.push(format!("receive at {side}, {now}: {other:?}"));
                    break 'one;
                }
            }
            if r.ack_eliciting {
                tracks[side].receipts.push(now);
                tracks[side].calls.push(true);
            }
            while let Some((kind, bytes)) = eps[side].poll_delivery() {
                if side == 1 && kind == netcore_proto::reliable::DeliveryKind::Reliable {
                    let i = delivered_count;
                    delivered_count += 1;
                    if i >= delivered.len() {
                        violations.push(format!("an extra delivery at {now}"));
                    } else {
                        if bytes != payloads[i].as_slice() {
                            violations.push(format!("message {i} with different bytes"));
                        }
                        delivered[i] = Some(now);
                    }
                }
            }
        }
        for (side, d) in drained.iter_mut().enumerate() {
            if eps[side]
                .next_deadline()
                .is_some_and(|t| t.as_micros() <= now)
            {
                *d = true;
            }
        }
    }
    let end = now;
    // S7 under v2.
    for side in 0..2 {
        let until = match closed[side] {
            Some(Closed::SendLimit(t) | Closed::Congestion(t)) => t,
            None => end,
        };
        let t = &tracks[side];
        let mut prev = 0;
        for &e in &t.eliciting {
            if e > prev + S7 + 1 {
                violations.push(format!("S7: {side} sent nothing ack-eliciting {prev}..{e}"));
                break;
            }
            prev = e;
        }
        let mut j = 0;
        for &r in &t.receipts {
            if r + S7 > until {
                break;
            }
            while j < t.sends.len() && t.sends[j] < r {
                j += 1;
            }
            if j >= t.sends.len() || t.sends[j] > r + S7 + 1 {
                violations.push(format!("S7: {side} did not answer the receipt at {r}"));
                break;
            }
        }
        let mut run = 0;
        for &rx in &t.calls {
            run = if rx { run + 1 } else { 0 };
            if run > 16 {
                violations.push(format!("S7: {side} received 17 without sending"));
                break;
            }
        }
    }
    let mut lift_us = 0;
    if let (true, Some(b), Some(st)) = (impaired, &row.blackout, blackout_start) {
        lift_us = st + b.duration_us;
    }
    if impaired && row.scenario == 'g' {
        lift_us = t1023.map_or(0, |t| t + SECOND);
    }
    M1Run {
        delivered,
        chunk_bytes,
        egress,
        lift_us,
        closed,
        max_sender_rto,
        breaker: [eps[0].stats().breaker, eps[1].stats().breaker],
        violations,
        trace,
    }
}

/// One M1 row's verdict over `seeds`: its failures, and the numbers the report prints.
struct M1Verdict {
    failures: Vec<String>,
    worst_bad: u32,
    earliest_close: Option<u64>,
}

fn judge_m1(row: &Row, seeds: &[u32]) -> M1Verdict {
    let mut v = M1Verdict {
        failures: Vec::new(),
        worst_bad: 0,
        earliest_close: None,
    };
    let (close_floor, rto_predicate) = exit9_expectations();
    let t0 = (row.scenario != 'h').then(|| run_m1(row, None));
    if let Some(t) = &t0 {
        v.failures
            .extend(t.violations.iter().map(|f| format!("T0: {f}")));
    }
    for &seed in seeds {
        let tag = format!("{} seed {seed}", row.name);
        let o = run_m1(row, Some(seed));
        let again = run_m1(row, Some(seed));
        if o.trace != again.trace {
            v.failures.push(format!("{tag}: two runs differ"));
        }
        v.failures
            .extend(o.violations.iter().map(|f| format!("{tag}: {f}")));
        v.worst_bad = v
            .worst_bad
            .max(o.breaker[0].worst_bad_of_15)
            .max(o.breaker[1].worst_bad_of_15);
        if row.scenario == 'h' {
            let close = o
                .closed
                .iter()
                .filter_map(|c| match c {
                    Some(Closed::Congestion(t)) => Some(*t),
                    _ => None,
                })
                .min();
            if o.breaker[0].trips == 0 {
                v.failures
                    .push(format!("{tag}: (h) the sender did not trip"));
            }
            match close {
                None => v.failures.push(format!("{tag}: (h) no congestion close")),
                Some(t) if t < close_floor => {
                    v.failures
                        .push(format!("{tag}: (h) close at {t} us under {close_floor} us"));
                }
                Some(t) => {
                    v.earliest_close = Some(v.earliest_close.map_or(t, |e: u64| e.min(t)));
                }
            }
            if o.max_sender_rto < rto_predicate {
                v.failures
                    .push(format!("{tag}: (h) RTO peaked at {} us", o.max_sender_rto));
            }
            continue;
        }
        for side in 0..2 {
            if o.breaker[side].trips > 0 {
                v.failures.push(format!(
                    "{tag}: no-trip row: {side} tripped at {:?}",
                    o.breaker[side].first_trip_us
                ));
            }
            if let Some(c) = o.closed[side] {
                v.failures.push(format!("{tag}: {side} closed: {c:?}"));
            }
        }
        let t0 = t0.as_ref().unwrap();
        let relative = matches!(row.scenario, 'a' | 'c' | 'e' | 'g');
        let f = f_values(&row.messages);
        for (i, (&got, &base)) in o.delivered.iter().zip(&t0.delivered).enumerate() {
            let (Some(got), Some(base)) = (got, base) else {
                v.failures.push(format!("{tag}: message {i} undelivered"));
                continue;
            };
            let ceiling = (f[i].div_ceil(64) + 2) * row.rtt_us + SECOND;
            if base > ceiling {
                v.failures
                    .push(format!("{tag}: message {i} T0 {base} > {ceiling}"));
            }
            let bound = 2 * base + o.lift_us + row.rtt_us + 4 * SECOND;
            if relative && got > bound {
                v.failures
                    .push(format!("{tag}: message {i} at {got} > {bound}"));
            }
        }
        let submitted: u64 = row.messages.iter().map(|&m| m as u64).sum();
        if 2 * o.chunk_bytes > 3 * submitted {
            v.failures.push(format!(
                "{tag}: {} chunk bytes over 1.5 x {submitted}",
                o.chunk_bytes
            ));
        }
        if relative {
            let (got, base) = (busiest_second(&o.egress), busiest_second(&t0.egress));
            if got > 2 * base {
                v.failures
                    .push(format!("{tag}: egress {got} over 2 x {base}"));
            }
        }
    }
    v
}

// ------------------------------------------------------------------ the link rows

#[derive(Clone, Debug)]
struct Duty {
    period: u64,
    lossy: u64,
    phase: u64,
    late: u64,
}

#[derive(Clone, Debug)]
struct Dir {
    small: u64,
    large: u64,
    large_over: Option<u64>,
    duty: Option<Duty>,
}

#[derive(Clone, Debug)]
struct Periodic {
    every: u64,
    bytes: usize,
    reliable: bool,
    count: Option<u64>,
}

#[derive(Clone, Debug)]
struct LinkRow {
    name: String,
    rtt: u64,
    flush: [u64; 2],
    bulk: [Vec<usize>; 2],
    periodic: [Vec<Periodic>; 2],
    dir: [Dir; 2],
    blackout: Option<(u64, u64)>,
    horizon: u64,
    seeds: Vec<u64>,
    expect: [String; 2],
    ep0_trips: Option<u32>,
    ep0_close_by: Option<u64>,
}

fn load_file() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/m2/c6v2-scenarios.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A misspelled field would read as absent, a clean wrong answer: every key must be known.
fn known_keys(expect: &Value, known: &[&str]) {
    for key in expect.as_object().unwrap().keys() {
        assert!(
            known.contains(&key.as_str()),
            "an unknown expect key: {key}"
        );
    }
}

/// The exit 9 rows' expectations, read from the file: (a)-(g) no trip; (h)'s floors.
fn exit9_expectations() -> (u64, u64) {
    let file = load_file();
    let rows = file["rows"].as_array().unwrap();
    let keys = ["sender", "receiver", "closeFloorUs", "rtoPredicateUs"];
    let row = |name: &str| -> &Value {
        let r = rows.iter().find(|r| r["row"] == name).unwrap();
        known_keys(&r["expect"], &keys);
        &r["expect"]
    };
    let a_g = row("exit9-a-g");
    assert_eq!(
        (&a_g["sender"], &a_g["receiver"]),
        (&Value::from("no_trip"), &Value::from("no_trip"))
    );
    let h = row("exit9-h");
    assert_eq!(h["sender"], "trip");
    assert_eq!(h["receiver"], "any");
    (
        h["closeFloorUs"].as_u64().unwrap(),
        h["rtoPredicateUs"].as_u64().unwrap(),
    )
}

/// Everything the file may say, judged before anything reads it: a misspelled key or a wrong type
/// would read as absent, and an unknown driver would be filtered out, each a clean wrong answer.
fn validate_file(file: &Value) -> Result<(), String> {
    let keys = |v: &Value, known: &[&str], at: &str| -> Result<(), String> {
        let object = v.as_object().ok_or(format!("{at} is not an object"))?;
        match object.keys().find(|k| !known.contains(&k.as_str())) {
            Some(k) => Err(format!("{at}: an unknown key: {k}")),
            None => Ok(()),
        }
    };
    let uint_or_absent = |v: &Value, at: &str| -> Result<(), String> {
        if v.is_null() || v.is_u64() {
            Ok(())
        } else {
            Err(format!("{at} is not an integer: {v}"))
        }
    };
    let rows = file["rows"].as_array().ok_or("no rows")?;
    for r in rows {
        let name = r["row"].as_str().ok_or("a row with no name")?;
        match r["driver"].as_str() {
            Some("exit9") => keys(r, &["row", "driver", "m1Rows", "expect", "note"], name)?,
            Some("link") => {
                keys(
                    r,
                    &[
                        "row",
                        "driver",
                        "m1Rows",
                        "expect",
                        "rttUs",
                        "flushUs",
                        "bulk",
                        "periodic",
                        "dir",
                        "blackout",
                        "horizonUs",
                        "seeds",
                        "note",
                    ],
                    name,
                )?;
                let expect = &r["expect"];
                keys(expect, &["ep0", "ep1", "ep0Trips", "ep0CloseByUs"], name)?;
                uint_or_absent(&expect["ep0Trips"], "ep0Trips")?;
                uint_or_absent(&expect["ep0CloseByUs"], "ep0CloseByUs")?;
                for e in ["ep0", "ep1"] {
                    match expect[e].as_str() {
                        Some("trip" | "no_trip" | "any") => {}
                        _ => return Err(format!("{name}: {e} expects {}", expect[e])),
                    }
                }
                if !r["blackout"].is_null() {
                    keys(&r["blackout"], &["startUs", "durationUs"], "blackout")?;
                }
                for d in r["dir"].as_array().ok_or("dir")? {
                    keys(
                        d,
                        &["smallPpm", "largePpm", "largeOverBytes", "duty"],
                        "dir",
                    )?;
                    uint_or_absent(&d["largeOverBytes"], "largeOverBytes")?;
                    if !d["duty"].is_null() {
                        keys(
                            &d["duty"],
                            &["periodUs", "lossyUs", "phaseUs", "lateUs"],
                            "duty",
                        )?;
                    }
                }
                for side in r["periodic"].as_array().ok_or("periodic")? {
                    for p in side.as_array().ok_or("periodic")? {
                        keys(p, &["everyUs", "bytes", "reliable", "count"], "periodic")?;
                        uint_or_absent(&p["count"], "count")?;
                    }
                }
            }
            _ => return Err(format!("{name}: a driver no runner reads: {}", r["driver"])),
        }
    }
    Ok(())
}

/// V3-3: each bad row is refused, and the file itself is not.
#[test]
fn the_file_is_judged_before_it_is_read() {
    let file = load_file();
    validate_file(&file).unwrap();
    let link = file["rows"]
        .as_array()
        .unwrap()
        .iter()
        .position(|r| r["driver"] == "link")
        .unwrap();
    type Plant = fn(&mut Value);
    let plants: [(&str, Plant); 6] = [
        ("ep0Trips", |r| r["expect"]["ep0Trips"] = Value::from("2")),
        ("an unknown key: blackOut", |r| {
            let v = r.as_object_mut().unwrap().remove("blackout").unwrap();
            r["blackOut"] = v;
        }),
        ("an unknown key: largeOverByte", |r| {
            let d = r["dir"][0].as_object_mut().unwrap();
            let v = d.remove("largeOverBytes").unwrap_or(Value::Null);
            d.insert("largeOverByte".to_owned(), v);
        }),
        ("an unknown key: Duty", |r| {
            let d = r["dir"][0].as_object_mut().unwrap();
            let v = d.remove("duty").unwrap_or(Value::Null);
            d.insert("Duty".to_owned(), v);
        }),
        ("a driver no runner reads", |r| {
            r["driver"] = Value::from("lnk")
        }),
        ("expects \"nonsense\"", |r| {
            r["expect"]["ep0"] = Value::from("nonsense")
        }),
    ];
    for (why, plant) in plants {
        let mut bad = file.clone();
        plant(&mut bad["rows"][link]);
        let refusal = validate_file(&bad).expect_err(why);
        assert!(refusal.contains(why), "{why}: {refusal}");
    }
}

fn link_rows() -> Vec<LinkRow> {
    let file = load_file();
    if let Err(why) = validate_file(&file) {
        panic!("docs/m2/c6v2-scenarios.json: {why}");
    }
    let u = |v: &Value| v.as_u64().unwrap();
    let dir = |d: &Value| Dir {
        small: u(&d["smallPpm"]),
        large: u(&d["largePpm"]),
        large_over: d["largeOverBytes"].as_u64(),
        duty: d["duty"].is_object().then(|| Duty {
            period: u(&d["duty"]["periodUs"]),
            lossy: u(&d["duty"]["lossyUs"]),
            phase: u(&d["duty"]["phaseUs"]),
            late: u(&d["duty"]["lateUs"]),
        }),
    };
    let periodic = |p: &Value| -> Vec<Periodic> {
        p.as_array()
            .unwrap()
            .iter()
            .map(|e| Periodic {
                every: u(&e["everyUs"]),
                bytes: u(&e["bytes"]) as usize,
                reliable: e["reliable"].as_bool().unwrap(),
                count: e["count"].as_u64(),
            })
            .collect()
    };
    let sizes = |p: &Value| -> Vec<usize> {
        p.as_array()
            .unwrap()
            .iter()
            .map(|b| u(b) as usize)
            .collect()
    };
    file["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["driver"] == "link")
        .map(|r| LinkRow {
            name: r["row"].as_str().unwrap().to_owned(),
            rtt: u(&r["rttUs"]),
            flush: [u(&r["flushUs"][0]), u(&r["flushUs"][1])],
            bulk: [sizes(&r["bulk"][0]), sizes(&r["bulk"][1])],
            periodic: [periodic(&r["periodic"][0]), periodic(&r["periodic"][1])],
            dir: [dir(&r["dir"][0]), dir(&r["dir"][1])],
            blackout: r["blackout"].is_object().then(|| {
                (
                    u(&r["blackout"]["startUs"]),
                    u(&r["blackout"]["durationUs"]),
                )
            }),
            horizon: u(&r["horizonUs"]),
            seeds: r["seeds"].as_array().unwrap().iter().map(u).collect(),
            expect: [
                r["expect"]["ep0"].as_str().unwrap().to_owned(),
                r["expect"]["ep1"].as_str().unwrap().to_owned(),
            ],
            ep0_trips: r["expect"]["ep0Trips"].as_u64().map(|n| n as u32),
            ep0_close_by: r["expect"]["ep0CloseByUs"].as_u64(),
        })
        .collect()
}

struct LinkOutcome {
    breaker: [BreakerStats; 2],
    closed: [Option<u64>; 2],
    fatal: Vec<String>,
}

#[allow(
    clippy::too_many_lines,
    reason = "one driver, in the file's order; a test"
)]
fn run_link(row: &LinkRow, seed: u64) -> LinkOutcome {
    let params = ConfigParams {
        max_send: 1 << 20,
        max_receive: 1 << 20,
        send_history: 256,
        reliable_queue_bytes: 4 << 20,
        unreliable_queue_bytes: 64 << 10,
    };
    let mut eps = [
        endpoint(params, Role::Server, row.flush[0]),
        endpoint(params, Role::Client, row.flush[1]),
    ];
    let mut streams = [
        Stream(seed ^ 0xB4EA_0000_0000_0001),
        Stream(seed ^ 0xB4EA_0000_0000_0002),
    ];
    let mut closed = [None, None];
    let mut newest = [0u64; 2];
    let mut fatal = Vec::new();
    let mut queue: BinaryHeap<Reverse<(u64, u64, usize)>> = BinaryHeap::new();
    let mut flights: Vec<Option<Flight>> = Vec::new();
    let mut order = 0u64;
    let mut buf = vec![0u8; 1200];
    for e in 0..2 {
        for (i, &len) in row.bulk[e].iter().enumerate() {
            // A refusal is counted by no one here: the row's own queue bound.
            let _queued = eps[e].send_reliable(&vec![(i ^ e) as u8; len]).is_ok();
        }
    }
    let mut periodic: Vec<(u64, usize, Periodic, u64)> = Vec::new();
    for e in 0..2 {
        for p in &row.periodic[e] {
            periodic.push((p.every, e, p.clone(), p.count.unwrap_or(u64::MAX)));
        }
    }
    let mut now = 0u64;
    let mut poll_due = [true, true];
    for guard in 0u64.. {
        assert!(guard < 300_000_000, "{}: the link did not settle", row.name);
        for e in 0..2 {
            if !poll_due[e] {
                continue;
            }
            poll_due[e] = false;
            while closed[e].is_none() {
                let mut budget = SendBudget::UNLIMITED;
                let polled = eps[e].poll_packet(
                    Time::from_micros(now),
                    &mut budget,
                    PollLimits::default(),
                    &mut buf,
                );
                let n = match polled {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(PollErrorV2::SendLimit | PollErrorV2::Congestion) => {
                        closed[e] = Some(now);
                        break;
                    }
                    Err(err) => panic!("{}: poll: {err:?}", row.name),
                };
                let bytes = n as u64 + SEALED_OVERHEAD_V2;
                let d = &row.dir[e];
                let lossy = d
                    .duty
                    .as_ref()
                    .is_none_or(|y| (now + y.phase) % y.period < y.lossy);
                let large = d.large_over.is_some_and(|o| bytes > o);
                let late = match &d.duty {
                    Some(y) if !lossy && large => y.late,
                    _ => 0,
                };
                let ppm = if !lossy {
                    0
                } else if large {
                    d.large
                } else {
                    d.small
                };
                let lost = streams[e].chance(ppm);
                let dark = row.blackout.is_some_and(|(s, l)| s <= now && now < s + l);
                if lost || dark {
                    continue;
                }
                flights.push(Some(Flight {
                    to: 1 - e,
                    counter: eps[e].core().sent(),
                    bytes: buf[..n].to_vec(),
                }));
                queue.push(Reverse((
                    now + row.rtt / 2 + late,
                    order,
                    flights.len() - 1,
                )));
                order += 1;
            }
        }
        let mut next = queue.peek().map_or(u64::MAX, |Reverse((at, _, _))| *at);
        for e in 0..2 {
            if closed[e].is_none()
                && let Some(d) = eps[e].next_deadline()
            {
                next = next.min(d.as_micros().max(now));
            }
        }
        for p in &periodic {
            if p.3 > 0 {
                next = next.min(p.0);
            }
        }
        if next == u64::MAX || next > row.horizon || (closed[0].is_some() && closed[1].is_some()) {
            break;
        }
        if next == now && !queue.peek().is_some_and(|Reverse((at, _, _))| *at <= now) {
            next = now + 1;
        }
        now = next;
        'one: {
            let Some(Reverse((at, _, i))) = queue.peek().copied() else {
                break 'one;
            };
            if at > now {
                break 'one;
            }
            queue.pop();
            let f = flights[i].take().unwrap();
            let e = f.to;
            poll_due[e] = true;
            if closed[e].is_some() {
                break 'one;
            }
            let is_newest = f.counter > newest[e];
            if is_newest {
                newest[e] = f.counter;
            }
            let ctx = RxCtx {
                counter: Counter::new(f.counter).unwrap(),
                newest: is_newest,
                datagram_len: f.bytes.len() + SEALED_OVERHEAD_V2 as usize,
            };
            let r = eps[e]
                .receive(&f.bytes, ctx, Time::from_micros(now))
                .unwrap();
            if let RxOutcomeV2::Fatal(c) = r.outcome() {
                fatal.push(format!("{e} at {now}: {c:?}"));
            }
            while eps[e].poll_delivery().is_some() {}
        }
        for p in &mut periodic {
            if p.3 > 0 && p.0 <= now {
                if closed[p.1].is_none() {
                    let msg = vec![0x5a; p.2.bytes];
                    let sent = if p.2.reliable {
                        eps[p.1].send_reliable(&msg).map(|_| ())
                    } else {
                        eps[p.1].send_unreliable(&msg).map(|_| ())
                    };
                    let _refused = sent.is_err(); // never fatal (the file's notes)
                    poll_due[p.1] = true;
                }
                p.0 += p.2.every;
                p.3 -= 1;
            }
        }
        for e in 0..2 {
            if eps[e].next_deadline().is_some_and(|t| t.as_micros() <= now) {
                poll_due[e] = true;
            }
        }
    }
    LinkOutcome {
        breaker: [eps[0].stats().breaker, eps[1].stats().breaker],
        closed,
        fatal,
    }
}

struct LinkVerdict {
    failures: Vec<String>,
    worst_bad: u32,
    worst_aggregate_ppm: u32,
    earliest_trip: Option<u64>,
}

fn judge_link(row: &LinkRow, seeds: &[u64]) -> LinkVerdict {
    let mut v = LinkVerdict {
        failures: Vec::new(),
        worst_bad: 0,
        worst_aggregate_ppm: 0,
        earliest_trip: None,
    };
    for &seed in seeds {
        let tag = format!("{} seed {seed}", row.name);
        let o = run_link(row, seed);
        v.failures
            .extend(o.fatal.iter().map(|f| format!("{tag}: FATAL {f}")));
        for e in 0..2 {
            let b = o.breaker[e];
            v.worst_bad = v.worst_bad.max(b.worst_bad_of_15);
            v.worst_aggregate_ppm = v.worst_aggregate_ppm.max(b.worst_aggregate_ppm);
            match row.expect[e].as_str() {
                "trip" => {
                    if b.trips == 0 {
                        v.failures.push(format!(
                            "{tag}: ep{e} did not trip (bad {}, aggregate {})",
                            b.worst_bad_of_15, b.worst_aggregate_ppm
                        ));
                    }
                }
                "no_trip" => {
                    if b.trips > 0 {
                        v.failures.push(format!(
                            "{tag}: ep{e} tripped at {:?} (bad {}, aggregate {})",
                            b.first_trip_us, b.worst_bad_of_15, b.worst_aggregate_ppm
                        ));
                    }
                }
                "any" => {}
                other => v.failures.push(format!("{tag}: ep{e} expects {other:?}")),
            }
        }
        if let Some(t) = o.breaker[0].first_trip_us {
            v.earliest_trip = Some(v.earliest_trip.map_or(t, |e: u64| e.min(t)));
        }
        if let Some(n) = row.ep0_trips
            && o.breaker[0].trips != n
        {
            v.failures.push(format!(
                "{tag}: ep0 tripped {} times, not {n}",
                o.breaker[0].trips
            ));
        }
        if let Some(by) = row.ep0_close_by
            && o.closed[0].is_none_or(|t| t > by)
        {
            v.failures.push(format!(
                "{tag}: ep0 closed at {:?}, not by {by}",
                o.closed[0]
            ));
        }
    }
    v
}

fn m1_rows() -> Vec<Row> {
    load_rows()
}

#[test]
fn the_file_names_every_row_this_runner_reads() {
    let file = load_file();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.iter().filter(|r| r["driver"] == "exit9").count(), 2);
    let links = link_rows();
    assert!(links.len() >= 25, "{} link rows", links.len());
    assert!(links.iter().all(|r| !r.seeds.is_empty()));
}

#[test]
fn m1_clean_row_no_trip() {
    let rows = m1_rows();
    let row = rows.iter().find(|r| r.name == "b-33ms").unwrap();
    let v = judge_m1(row, &row.seeds[..2]);
    assert!(v.failures.is_empty(), "{}", v.failures.join("\n"));
}

#[test]
fn exit9_h_trips_and_closes_no_earlier_than_63_s() {
    let rows = m1_rows();
    let row = rows.iter().find(|r| r.name == "h").unwrap();
    let v = judge_m1(row, &row.seeds[..1]);
    assert!(v.failures.is_empty(), "{}", v.failures.join("\n"));
    let close = v.earliest_close.unwrap();
    assert!(close >= exit9_expectations().0, "{close}");
}

#[test]
fn c_e32_case_1_trips_and_a_no_trip_row_does_not() {
    let rows = link_rows();
    let trip = rows
        .iter()
        .find(|r| r.expect[0] == "trip" && r.ep0_trips.is_none())
        .unwrap();
    let v = judge_link(trip, &trip.seeds[..1]);
    assert!(v.failures.is_empty(), "{}", v.failures.join("\n"));
    let no = rows.iter().find(|r| r.expect[0] == "no_trip").unwrap();
    let v = judge_link(no, &no.seeds[..1]);
    assert!(v.failures.is_empty(), "{}", v.failures.join("\n"));
}

/// The every-push set: each link row, the re-trip rows among them, on its first seed.
#[test]
fn every_link_row_on_its_first_seed() {
    let rows = link_rows();
    let mut failed = Vec::new();
    for row in &rows {
        failed.extend(judge_link(row, &row.seeds[..1]).failures);
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(rows.len() >= 25, "swept {}", rows.len());
}

#[test]
#[ignore = "the full matrix; tools/ci/exit9.sh runs it in release"]
fn full_matrix() {
    let mut failed = 0usize;
    let rows = m1_rows();
    for row in &rows {
        let v = judge_m1(row, &row.seeds);
        let verdict = if v.failures.is_empty() {
            "pass"
        } else {
            "FAIL"
        };
        println!(
            "| {} | {verdict} | seeds {} | bad {} | close {:?} |",
            row.name,
            row.seeds.len(),
            v.worst_bad,
            v.earliest_close
        );
        for f in v.failures.iter().take(4) {
            println!("    {f}");
        }
        failed += usize::from(!v.failures.is_empty());
    }
    let links = link_rows();
    for row in &links {
        let v = judge_link(row, &row.seeds);
        let verdict = if v.failures.is_empty() {
            "pass"
        } else {
            "FAIL"
        };
        println!(
            "| {} | {verdict} | seeds {} | bad {} | aggregate {} ppm | trip {:?} |",
            row.name,
            row.seeds.len(),
            v.worst_bad,
            v.worst_aggregate_ppm,
            v.earliest_trip
        );
        for f in v.failures.iter().take(4) {
            println!("    {f}");
        }
        failed += usize::from(!v.failures.is_empty());
    }
    println!("rows {} + {}, failed {failed}", rows.len(), links.len());
    assert_eq!(failed, 0);
}
