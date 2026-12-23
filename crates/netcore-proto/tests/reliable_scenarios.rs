//! SPEC M1 exit 9 on the Rust endpoint: CONTRACTS.md C6's scenarios (a)–(h), from every
//! row of `docs/m1/c6-scenarios.json`, against every acceptance bound, the trace
//! predicates, the diff16 invariant and the determinism rule.
//!
//! The default run takes every seed of every row except (h), which takes 4 for time.
//! `full_matrix` (ignored by default; run it in release with `--ignored --nocapture`) takes
//! all 32 seeds of every row and prints the results table.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

mod sim;

use sim::{Mode, Outcome, Row, SECOND, busiest_second, f_values, load_rows, run};

/// One row's results over the seeds run.
#[derive(Debug, Default)]
struct Report {
    failures: Vec<String>,
    /// The slowest last-message delivery, and the tightest delivery bound it met.
    max_delivery_us: u64,
    bound_us: u64,
    /// The largest fragment-bytes ratio, in thousandths.
    max_bytes_milli: u64,
    /// (h): the latest sender S2 close.
    max_close_us: u64,
}

fn row(name: &str) -> Row {
    load_rows()
        .into_iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("row {name} missing from the parameter file"))
}

fn check(row: &Row, seeds: &[u32]) -> Report {
    let mut rep = Report::default();
    let relative = matches!(row.scenario, 'a' | 'c' | 'e' | 'g');
    let clean = relative.then(|| run(row, Mode::Clean));
    if let Some(c) = &clean {
        for v in &c.violations {
            rep.failures.push(format!("{} T0 run: {v}", row.name));
        }
    }
    for &seed in seeds {
        let tag = format!("{} seed {seed}", row.name);
        let o = run(row, Mode::Impaired(seed));
        let again = run(row, Mode::Impaired(seed));
        if o.trace != again.trace {
            rep.failures
                .push(format!("{tag}: transmit traces differ between two runs"));
        }
        for v in &o.violations {
            rep.failures.push(format!("{tag}: {v}"));
        }
        if row.scenario == 'h' {
            check_h(row, &o, &tag, &mut rep);
        } else {
            let t0 = clean.as_ref().unwrap_or(&o);
            check_bounds(row, &o, t0, &tag, &mut rep);
        }
    }
    rep
}

fn check_h(row: &Row, o: &Outcome, tag: &str, rep: &mut Report) {
    match o.send_limit_at[0] {
        Some(t) if t <= row.horizon_us => rep.max_close_us = rep.max_close_us.max(t),
        _ => rep
            .failures
            .push(format!("{tag}: no sender S2 close by the horizon")),
    }
    if o.sender_max_rto < 60 * SECOND {
        rep.failures.push(format!(
            "{tag}: sender RTO peaked at {} us before its S2 close",
            o.sender_max_rto
        ));
    }
    if o.delivered.iter().any(Option::is_some) {
        rep.failures
            .push(format!("{tag}: the black-holed message was delivered"));
    }
}

fn check_bounds(row: &Row, o: &Outcome, t0: &Outcome, tag: &str, rep: &mut Report) {
    let f = f_values(&row.messages);
    // C-E2: a blackout or hold counts from the scenario's start until it lifts, as the
    // sim applied it in this run.
    let applied = match row.scenario {
        'c' | 'e' => Some(o.blackout_us),
        'g' => Some(o.hold_us),
        _ => None,
    };
    let outage = match applied {
        None => 0,
        Some(Some(us)) => us,
        Some(None) => {
            rep.failures
                .push(format!("{tag}: the blackout or hold never started"));
            0
        }
    };
    let relative = matches!(row.scenario, 'a' | 'c' | 'e' | 'g');
    for (i, (&got, &base)) in o.delivered.iter().zip(&t0.delivered).enumerate() {
        let (Some(got), Some(base)) = (got, base) else {
            rep.failures
                .push(format!("{tag}: message {i} undelivered at the horizon"));
            continue;
        };
        let ceiling = (f[i].div_ceil(64) + 2) * row.rtt_us + SECOND;
        if base > ceiling {
            rep.failures.push(format!(
                "{tag}: message {i} T0 {base} us over the clean-path ceiling {ceiling} us"
            ));
        }
        // C-E9: 2 x T0 + the outage + one RTT (the collapse probe's round trip) + 4 s.
        let bound = if relative {
            2 * base + outage + row.rtt_us + 4 * SECOND
        } else {
            ceiling
        };
        if relative && got > bound {
            rep.failures.push(format!(
                "{tag}: message {i} delivered at {got} us, over 2 x T0 + outage + RTT + 4 s = {bound} us"
            ));
        }
        if i + 1 == o.delivered.len() && got >= rep.max_delivery_us {
            rep.max_delivery_us = got;
            rep.bound_us = bound;
        }
    }
    let submitted: u64 = row.messages.iter().map(|&m| m as u64).sum();
    if 2 * o.fragment_bytes > 3 * submitted {
        rep.failures.push(format!(
            "{tag}: {} fragment bytes sent, over 1.5 x {submitted}",
            o.fragment_bytes
        ));
    }
    rep.max_bytes_milli = rep.max_bytes_milli.max(o.fragment_bytes * 1000 / submitted);
    // C-E2: the per-client egress bound is the sender's.
    if relative {
        let got = busiest_second(&o.egress[0]);
        let base = busiest_second(&t0.egress[0]);
        if got > 2 * base {
            rep.failures.push(format!(
                "{tag}: the sender sent {got} B in one second, over 2 x {base} B"
            ));
        }
    }
}

fn assert_row(name: &str, seeds: usize) {
    let r = row(name);
    assert_eq!(r.seeds.len(), 32, "{name}: 32 seeds");
    let rep = check(&r, &r.seeds[..seeds]);
    assert!(rep.failures.is_empty(), "{}", rep.failures.join("\n"));
}

/// Every seed.
const ALL: usize = 32;
/// (h) simulates about 3,300 s per seed: four seeds keep the debug run short; the full
/// matrix runs all 32.
const H_SEEDS: usize = 4;

#[test]
fn a_5ms() {
    assert_row("a-5ms", ALL);
}

#[test]
fn a_33ms() {
    assert_row("a-33ms", ALL);
}

#[test]
fn b_33ms() {
    assert_row("b-33ms", ALL);
}

#[test]
fn b_100ms() {
    assert_row("b-100ms", ALL);
}

#[test]
fn c() {
    assert_row("c", ALL);
}

#[test]
fn d() {
    assert_row("d", ALL);
}

#[test]
fn e() {
    assert_row("e", ALL);
}

#[test]
fn f() {
    assert_row("f", ALL);
}

#[test]
fn g() {
    assert_row("g", ALL);
}

#[test]
fn h() {
    assert_row("h", H_SEEDS);
}

#[test]
fn every_row_has_a_test() {
    let names: Vec<String> = load_rows().into_iter().map(|r| r.name).collect();
    assert_eq!(
        names,
        [
            "a-5ms", "a-33ms", "b-33ms", "b-100ms", "c", "d", "e", "f", "g", "h"
        ]
    );
}

/// Every row on all 32 seeds, twice each. Prints the results table.
#[test]
#[ignore = "the full exit 9 matrix; run in release with --ignored"]
fn full_matrix() {
    let mut failures = Vec::new();
    eprintln!("| row | result | slowest delivery / close | bound | max bytes ratio |");
    eprintln!("|---|---|---|---|---|");
    for r in load_rows() {
        let start = std::time::Instant::now();
        let rep = check(&r, &r.seeds);
        let result = if rep.failures.is_empty() {
            "pass"
        } else {
            "FAIL"
        };
        if r.scenario == 'h' {
            eprintln!(
                "| {} | {result} | S2 close by {:.1} s | horizon {:.0} s | n/a | ({:.1?})",
                r.name,
                rep.max_close_us as f64 / 1e6,
                r.horizon_us as f64 / 1e6,
                start.elapsed()
            );
        } else {
            eprintln!(
                "| {} | {result} | {:.3} s | {:.3} s | {:.3} | ({:.1?})",
                r.name,
                rep.max_delivery_us as f64 / 1e6,
                rep.bound_us as f64 / 1e6,
                rep.max_bytes_milli as f64 / 1000.0,
                start.elapsed()
            );
        }
        failures.extend(rep.failures);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "measurement"]
fn failure_rate() {
    let name = std::env::var("ROW").unwrap_or_else(|_| "e".into());
    let n: u32 = std::env::var("SEEDS").map_or(500, |s| s.parse().unwrap());
    let r = row(&name);
    let seeds: Vec<u32> = (0..n)
        .map(|i| i.wrapping_mul(2_654_435_761).wrapping_add(17))
        .collect();
    let mut failing = 0;
    let mut kinds = std::collections::BTreeMap::<String, u32>::new();
    for s in &seeds {
        let rep = check(&r, &[*s]);
        if !rep.failures.is_empty() {
            failing += 1;
        }
        for f in rep.failures {
            let key = f
                .split(": ")
                .nth(1)
                .unwrap_or("")
                .split(" delivered")
                .next()
                .unwrap_or("")
                .to_owned();
            *kinds.entry(key).or_default() += 1;
        }
    }
    eprintln!("{name}: {failing}/{n} seeds fail; {kinds:?}");
}

/// Positive controls for the bound checks: an outcome that breaks each bound must fail.
#[test]
fn the_bound_checks_fire() {
    let r = row("a-5ms");
    let t0 = run(&r, Mode::Clean);
    let fails = |mutate: &dyn Fn(&mut Outcome)| {
        let mut o = run(&r, Mode::Clean);
        mutate(&mut o);
        let mut rep = Report::default();
        check_bounds(&r, &o, &t0, "control", &mut rep);
        rep.failures
    };
    assert!(
        fails(&|_| {}).is_empty(),
        "the clean run against itself passes"
    );
    let late = 2 * t0.delivered[0].unwrap() + r.rtt_us + 4 * SECOND + 1;
    assert!(!fails(&|o| o.delivered[0] = Some(late)).is_empty());
    assert!(!fails(&|o| o.delivered[0] = None).is_empty());
    assert!(!fails(&|o| o.fragment_bytes = 3 * 1_048_576 / 2 + 1).is_empty());
    assert!(!fails(&|o| o.egress[0].push((o.end_us, 10_000_000))).is_empty());
    // The clean-path ceiling judges T0 itself.
    let mut slow = run(&r, Mode::Clean);
    slow.delivered[0] = Some(10 * SECOND);
    let mut rep = Report::default();
    check_bounds(&r, &slow, &slow, "control", &mut rep);
    assert!(rep.failures.iter().any(|f| f.contains("ceiling")));
}

/// The determinism comparison is not vacuous: different seeds give different traces.
#[test]
fn different_seeds_give_different_traces() {
    let r = row("e");
    let a = run(&r, Mode::Impaired(r.seeds[0]));
    let b = run(&r, Mode::Impaired(r.seeds[1]));
    assert!(!a.trace.is_empty());
    assert_ne!(a.trace, b.trace);
}

/// Erratum C-E8: every row meets the Scenario definitions C6 fixes.
#[test]
fn the_parameter_file_meets_c6_definitions() {
    assert_eq!(
        sim::definition_violations(&load_rows()),
        Vec::<String>::new()
    );
}

/// A change to one row.
type RowMutation = Box<dyn Fn(&mut Row)>;

/// The parameter-file check's positive control: each mutated row must be reported.
#[test]
fn the_parameter_file_check_fires() {
    let rows = load_rows();
    let find = |rows: &[Row], name: &str| rows.iter().position(|r| r.name == name).unwrap();
    let mutations: Vec<(&str, RowMutation)> = vec![
        ("a-33ms", Box::new(|r: &mut Row| r.sender.flush_us = 20_000)),
        ("a-5ms", Box::new(|r: &mut Row| r.impair[1].dup_ppm = 1)),
        (
            "b-100ms",
            Box::new(|r: &mut Row| r.receiver.flush_us = 50_000),
        ),
        ("b-33ms", Box::new(|r: &mut Row| r.impair[0].loss_ppm = 1)),
        ("c", Box::new(|r: &mut Row| r.blackout = None)),
        ("d", Box::new(|r: &mut Row| r.rtt_us = 2_000_000)),
        ("d", Box::new(|r: &mut Row| r.messages = vec![1 << 20])),
        (
            "e",
            Box::new(|r: &mut Row| r.impair[1].reorder_us = (0, 60_000)),
        ),
        (
            "e",
            Box::new(|r: &mut Row| r.blackout.as_mut().unwrap().duration_us = 2 * SECOND),
        ),
        (
            "f",
            Box::new(|r: &mut Row| {
                r.sender.config =
                    netcore_proto::reliable::Config::new(netcore_proto::reliable::ConfigParams {
                        send_history: 256,
                        ..r.sender.config.params()
                    })
                    .unwrap();
            }),
        ),
        ("g", Box::new(|r: &mut Row| r.messages = vec![1 << 20])),
        ("h", Box::new(|r: &mut Row| r.impair[1].loss_ppm = 1)),
        ("h", Box::new(|r: &mut Row| r.receiver.flush_us = 33_000)),
    ];
    for (name, mutate) in mutations {
        let mut rows = rows.clone();
        let i = find(&rows, name);
        mutate(&mut rows[i]);
        assert!(
            !sim::definition_violations(&rows).is_empty(),
            "a mutated {name} row passed"
        );
    }
}

/// Positive controls for C6's "exactly once, intact and in order": a core whose deliveries
/// have their last byte flipped, come twice, or have two chunks swapped inside a message,
/// fails every row that delivers (all but (h), whose message is never delivered by design).
#[test]
fn a_corrupt_or_repeated_delivery_fails_every_row() {
    for r in load_rows().iter().filter(|r| r.scenario != 'h') {
        for mutant in [
            sim::DeliveryMutant::FlipLast,
            sim::DeliveryMutant::Twice,
            sim::DeliveryMutant::SwapChunks,
        ] {
            let o = sim::run_mutant(r, Mode::Impaired(r.seeds[0]), mutant, sim::flush_scheduler);
            assert!(
                o.violations
                    .iter()
                    .any(|v| v.contains("unexpected delivery")),
                "{} with {mutant:?} passed",
                r.name
            );
        }
    }
}
