//! The circuit-breaker threshold sweeps (`docs/m2/design/resilience.md` §1, M2-WP10;
//! SPEC §4.8; PLAN M2-WP10 › Verification: thresholds justified by DST sweeps, with margin).
//!
//! The breaker model and its probe are in `breaker/mod.rs`. Two drivers feed it:
//! - the exit 9 sim (`sim/mod.rs`), unchanged, on every row of `docs/m1/c6-scenarios.json`
//!   with the probe in the scheduler seam: (a)–(g) must not trip, (h) must, and its
//!   `congestion` close must come no earlier than 63 s after the first send (SPEC §7 M2
//!   exit; PLAN X5b);
//! - a C6-level link (`breaker::run_link`) for C-E32's two cases and the duty-cycled
//!   attacks on them (an adaptive peer timing its losses, review P1), which must trip; for
//!   exit 2's impaired leg in C10's profile, which must not; for the boundary sweeps
//!   (sustained loss, blackout length at four phases, large-packet loss); and for the
//!   adversary's best response: the most amplification any duty-cycled pattern on a grid
//!   gets without tripping.
//!
//! The default run (`breaker_short`) takes two seeds per row and scenario and asserts the
//! verdicts and the margins. `breaker_sweep_full` (ignored; release, `--ignored
//! --nocapture`, or `tools/ci/breaker-sweep.sh`) takes every seed and prints the record
//! committed as `docs/m2/baselines/breaker-sweep-v1.txt`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test harness: a failed expectation is the test failing"
)]

mod breaker;
mod sim;

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;

use breaker::{
    AGGREGATE_PPM, CLOSE_AFTER_US, Dir, Duty, INTERVAL_US, Log, Periodic, Probe, SECOND, Scenario,
    T_GRID, THRESHOLD_PPM, TRIP_INTERVALS, TRIP_WINDOW, intervals, longest_run, max_aggregate,
    max_aggregate_partial, max_loss, min_loss_after_trip, most_bad_in_window, run_link,
    trip_at_rule,
};
use sim::{Mode, Row, load_rows, run_with};

/// SPEC §7 M2: the breaker's (h) close comes no earlier than 63 s after the first send.
const H_CLOSE_FLOOR_US: u64 = 63 * SECOND;
/// The 60 Hz tick.
const TICK_US: u64 = 16_667;
/// The margins the design claims (resilience.md §1.4), asserted: every no-trip scenario has
/// at most half the trip count of bad intervals in any window and an aggregate loss at most
/// `AGGREGATE_NO_TRIP_CEILING_PPM` (5 points under the trip), and every fixed must-trip
/// duty-cycled attack an aggregate loss at least `AGGREGATE_ATTACK_FLOOR_PPM` (10 points
/// over it). The ceiling was 60%; the spurious-retransmission signal (review V1) puts the
/// worst no-trip row at 63%, and the maintainer accepted that 7-point margin as a risk
/// decision on 2026-10-29 (resilience.md §1.4), so the ceiling is 65%.
const AGGREGATE_NO_TRIP_CEILING_PPM: u64 = 650_000;
const AGGREGATE_ATTACK_FLOOR_PPM: u64 = 800_000;

/// One endpoint's result in one run.
#[derive(Clone, Debug)]
struct EndpointResult {
    /// Longest bad run per `T_GRID` entry, in intervals.
    runs: Vec<usize>,
    /// Most bad intervals among any `TRIP_WINDOW` consecutive ones, per `T_GRID` entry.
    window: Vec<usize>,
    /// The largest aggregate loss over `TRIP_WINDOW` closed intervals, ppm.
    aggregate: u64,
    /// The same over up to `TRIP_WINDOW`, from the first interval on (short runs).
    aggregate_partial: u64,
    /// When the combined rule trips.
    trip: Option<u64>,
    max_loss: u64,
    /// From the first trip on, the smallest interval loss.
    min_after_trip: Option<u64>,
}

fn evaluate(log: &Log, end: u64) -> EndpointResult {
    let iv = intervals(log, end);
    EndpointResult {
        runs: T_GRID.iter().map(|&t| longest_run(&iv, t)).collect(),
        window: T_GRID
            .iter()
            .map(|&t| most_bad_in_window(&iv, t, TRIP_WINDOW))
            .collect(),
        aggregate: max_aggregate(&iv, TRIP_WINDOW),
        aggregate_partial: max_aggregate_partial(&iv, TRIP_WINDOW),
        trip: trip_at_rule(&iv),
        max_loss: max_loss(&iv),
        min_after_trip: min_loss_after_trip(&iv),
    }
}

/// Runs one exit 9 row on one seed with the probe in both endpoints' scheduler seams.
fn exit9(row: &Row, seed: u32) -> ([EndpointResult; 2], u64) {
    let logs: RefCell<Vec<Rc<RefCell<Log>>>> = RefCell::new(Vec::new());
    let out = run_with(row, Mode::Impaired(seed), |core, side| {
        let log = Rc::new(RefCell::new(Log::default()));
        logs.borrow_mut().push(Rc::clone(&log));
        Probe::new(sim::flush_scheduler(core, side), log)
    });
    assert!(
        out.violations.is_empty(),
        "{} seed {seed}: the probe changed the run: {:?}",
        row.name,
        out.violations
    );
    let logs = logs.into_inner();
    assert_eq!(logs.len(), 2, "one probe per endpoint, sender first");
    let r = [
        evaluate(&logs[0].borrow(), out.end_us),
        evaluate(&logs[1].borrow(), out.end_us),
    ];
    (r, out.end_us)
}

// ---- the link scenarios ----------------------------------------------------------------------

fn unreliable(every_us: u64, bytes: usize) -> Periodic {
    Periodic {
        every_us,
        bytes,
        reliable: false,
    }
}

/// C-E32 (docs/m1/CONTRACTS.md erratum C-E32): endpoint 0 submits
/// a 40 B and a 1,163 B reliable message every 100 ms, RTT 100 ms, both endpoints flushing
/// at 60 Hz, over a path that loses `large_ppm` of the datagrams over 200 B and none of the
/// rest. The 40 B messages go out in fragment-carrying packets of their own (the next
/// fragment does not fit beside them), which the path delivers and the peer acknowledges,
/// so every large loss is classified isolated and retransmitted at full window: C-E32's
/// mechanism. At 10⁶ it is case 1, a size-selective black hole that still delivers small
/// fragment-carrying packets; at 990,000 case 2, an honest peer losing 99% of large packets.
/// With `duty`, the loss applies only in the lossy part of each period: a peer (or a
/// hostile client withholding acknowledgements) that times its losses (review P1).
fn c_e32(large_ppm: u64, duty: Option<Duty>, horizon_us: u64) -> Scenario {
    let dir = Dir {
        small_ppm: 0,
        large_ppm,
        large_over: 200,
        duty,
    };
    let reliable = |bytes| Periodic {
        every_us: 100_000,
        bytes,
        reliable: true,
    };
    let shape = duty.map_or(String::new(), |d| {
        let late = if d.late_us > 0 {
            format!(" late {} ms", d.late_us / 1_000)
        } else {
            String::new()
        };
        format!(" duty {}/{} s{late}", ms_s(d.lossy_us), ms_s(d.period_us))
    });
    Scenario {
        name: format!("c-e32 large-loss {}%{shape}", large_ppm / 10_000),
        rtt_us: 100_000,
        flush_us: [TICK_US, TICK_US],
        bulk: [vec![], vec![]],
        periodic: [vec![reliable(40), reliable(1_163)], vec![]],
        dir: [dir, dir],
        blackout: None,
        horizon_us,
    }
}

fn duty(lossy_s10: u64, period_s10: u64) -> Option<Duty> {
    Some(Duty {
        period_us: period_s10 * SECOND / 10,
        lossy_us: lossy_s10 * SECOND / 10,
        phase_us: 0,
        late_us: 0,
    })
}

/// Microseconds as seconds, with as many decimals as they need (up to 3).
fn ms_s(us: u64) -> String {
    let ms = us / 1_000;
    match (ms % 1_000, ms % 100, ms % 10) {
        (0, _, _) => format!("{}", ms / 1_000),
        (_, 0, _) => format!("{}.{}", ms / 1_000, (ms % 1_000) / 100),
        (_, _, 0) => format!("{}.{:02}", ms / 1_000, (ms % 1_000) / 10),
        _ => format!("{}.{:03}", ms / 1_000, ms % 1_000),
    }
}

/// A duty cycle in ms, with large packets in the clean part delivered `late_ms` late.
fn duty_ms(lossy_ms: u64, period_ms: u64, late_ms: u64) -> Option<Duty> {
    Some(Duty {
        period_us: period_ms * 1_000,
        lossy_us: lossy_ms * 1_000,
        phase_us: 0,
        late_us: late_ms * 1_000,
    })
}

/// A count of tenths, printed with one decimal ("12.5"), or whole when it is whole.
fn tenths(v: u64) -> String {
    if v.is_multiple_of(10) {
        format!("{}", v / 10)
    } else {
        format!("{}.{}", v / 10, v % 10)
    }
}

/// Exit 2's impaired leg in C10's profile, as far as the loss signal sees it: the
/// transcript's reliable messages both ways (the echo), 1,000 unreliable 100 B messages one
/// per 10 ms, 250 ms one-way, 10% loss each way and one 3 s blackout of both directions,
/// here from 4 s (inside the 1 MiB transfer). C10's reordering (≤ 50 ms) and duplication
/// move arrivals by far less than a loss deadline and only add deliveries, so they are
/// left out; (e) carries them on the exit 9 sim.
fn exit2_impaired() -> Scenario {
    let msgs = vec![1, 5_000, 65_536, 1 << 20];
    Scenario {
        name: "exit2 impaired (C10 profile)".into(),
        rtt_us: 500_000,
        flush_us: [10_000, 10_000],
        bulk: [msgs.clone(), msgs],
        periodic: [vec![unreliable(10_000, 100)], vec![]],
        dir: [Dir::uniform(100_000), Dir::uniform(100_000)],
        blackout: Some((4 * SECOND, 3 * SECOND)),
        horizon_us: 60 * SECOND,
    }
}

/// Exit 9 (c) or (e) on the link, run to 60 s so the aggregate rule's 15-interval window
/// closes (the exit 9 sim ends a row once its transfer is delivered, before 15 intervals
/// have closed). (c): 1 MiB, 300 ms RTT, 10 ms flushes, no loss, a 3 s blackout of both
/// directions. (e): C10's 500 ms RTT and 10% loss each way, (e)'s four messages, 10 ms
/// flushes, a 3 s blackout. The blackout starts at `start_ms` (the sim anchors it to a
/// fragment, which a time sweep covers).
fn exit9_extended(scenario: char, start_ms: u64) -> Scenario {
    let (rtt_us, loss, bulk) = match scenario {
        'c' => (300_000, 0, vec![1 << 20]),
        _ => (500_000, 100_000, vec![1, 5_000, 65_536, 1 << 20]),
    };
    Scenario {
        name: format!("exit9 ({scenario}) to 60 s, blackout at {start_ms} ms"),
        rtt_us,
        flush_us: [10_000, 10_000],
        bulk: [bulk, vec![]],
        periodic: [vec![], vec![]],
        dir: [Dir::uniform(loss), Dir::uniform(loss)],
        blackout: Some((start_ms * 1_000, 3 * SECOND)),
        horizon_us: 60 * SECOND,
    }
}

/// Game-shaped traffic at 60 Hz (server → client 300 B, client → server 60 B, both
/// unreliable, every tick), a 64 KiB reliable State at the start, RTT `rtt_us`, uniform
/// loss `loss_ppm` each way, and an optional blackout.
fn game(name: String, rtt_us: u64, loss_ppm: u64, blackout: Option<(u64, u64)>) -> Scenario {
    Scenario {
        name,
        rtt_us,
        flush_us: [TICK_US, TICK_US],
        bulk: [vec![64 << 10], vec![]],
        periodic: [
            vec![unreliable(TICK_US, 300)],
            vec![unreliable(TICK_US, 60)],
        ],
        dir: [Dir::uniform(loss_ppm), Dir::uniform(loss_ppm)],
        blackout,
        horizon_us: 60 * SECOND,
    }
}

fn link(sc: &Scenario, seed: u64) -> ([EndpointResult; 2], [u64; 2]) {
    let out = run_link(sc, seed);
    (
        [
            evaluate(&out.logs[0], out.end_us),
            evaluate(&out.logs[1], out.end_us),
        ],
        out.egress,
    )
}

/// Endpoint 0's bytes over `base`, in tenths (one decimal place, review C4).
fn ratio10(bytes: u64, base: u64) -> u64 {
    bytes * 10 / base.max(1)
}

// ---- reporting -------------------------------------------------------------------------------

/// Per scenario and endpoint, over its seeds.
#[derive(Default)]
struct Summary {
    seeds: usize,
    runs_max: Vec<usize>,
    runs_min: Vec<usize>,
    window_max: Vec<usize>,
    window_min: Vec<usize>,
    aggregate_max: u64,
    aggregate_min: u64,
    partial_max: u64,
    trips: usize,
    trip_min: Option<u64>,
    trip_max: Option<u64>,
    max_loss: u64,
    min_after_trip: Option<u64>,
}

impl Summary {
    fn add(&mut self, r: &EndpointResult) {
        if self.seeds == 0 {
            self.runs_max = r.runs.clone();
            self.runs_min = r.runs.clone();
            self.window_max = r.window.clone();
            self.window_min = r.window.clone();
        } else {
            for (i, v) in r.runs.iter().enumerate() {
                self.runs_max[i] = self.runs_max[i].max(*v);
                self.runs_min[i] = self.runs_min[i].min(*v);
            }
            for (i, v) in r.window.iter().enumerate() {
                self.window_max[i] = self.window_max[i].max(*v);
                self.window_min[i] = self.window_min[i].min(*v);
            }
        }
        self.seeds += 1;
        self.aggregate_max = self.aggregate_max.max(r.aggregate);
        self.aggregate_min = if self.seeds == 1 {
            r.aggregate
        } else {
            self.aggregate_min.min(r.aggregate)
        };
        self.partial_max = self.partial_max.max(r.aggregate_partial);
        if let Some(t) = r.trip {
            self.trips += 1;
            self.trip_min = Some(self.trip_min.map_or(t, |m| m.min(t)));
            self.trip_max = Some(self.trip_max.map_or(t, |m| m.max(t)));
        }
        self.max_loss = self.max_loss.max(r.max_loss);
        if let Some(m) = r.min_after_trip {
            self.min_after_trip = Some(self.min_after_trip.map_or(m, |x| x.min(m)));
        }
    }

    fn line(&self, name: &str, endpoint: usize) -> String {
        let ms = |v: Option<u64>| v.map_or("-".to_owned(), |t| tenths(t / 100_000));
        let span = |lo: &[usize], hi: &[usize]| {
            lo.iter()
                .zip(hi)
                .map(|(a, b)| {
                    if a == b {
                        format!("{a}")
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        format!(
            "{name:<34} ep{endpoint} seeds {:>2} | bad-of-{TRIP_WINDOW}@T {} | runs@T {} | agg{TRIP_WINDOW} <= {:>3}% (partial {:>3}%) | trips {:>2} at {}..{} s | max loss {:>3}% | after trip >= {}",
            self.seeds,
            span(&self.window_min, &self.window_max),
            span(&self.runs_min, &self.runs_max),
            self.aggregate_max / 10_000,
            self.partial_max / 10_000,
            self.trips,
            ms(self.trip_min),
            ms(self.trip_max),
            self.max_loss / 10_000,
            self.min_after_trip
                .map_or("-".to_owned(), |m| format!("{}%", m / 10_000)),
        )
    }
}

/// What the sweep found, and every verdict that failed.
#[derive(Default)]
struct Sweep {
    report: String,
    failures: Vec<String>,
    /// Over every no-trip scenario: the most bad intervals in any trip window at the chosen
    /// threshold, and the largest aggregate loss over a trip window.
    no_trip_window: usize,
    no_trip_aggregate: u64,
    /// Over every must-trip duty-cycled attack: the smallest of each one's largest aggregate.
    attack_aggregate: Option<u64>,
}

impl Sweep {
    fn header(&mut self, title: &str) {
        let _ = writeln!(self.report, "\n## {title}");
    }

    /// Records one scenario's summaries; `expect_trip` per endpoint: `Some(true)` must trip
    /// on every seed, `Some(false)` must never, `None` is a measurement only.
    fn record(&mut self, name: &str, sums: &[Summary; 2], expect_trip: [Option<bool>; 2]) {
        let chosen = T_GRID.iter().position(|&t| t == THRESHOLD_PPM).unwrap();
        for e in 0..2 {
            let s = &sums[e];
            let _ = writeln!(self.report, "{}", s.line(name, e));
            match expect_trip[e] {
                Some(true) if s.trips != s.seeds => self.failures.push(format!(
                    "{name} ep{e}: tripped on {} of {} seeds, must on every one",
                    s.trips, s.seeds
                )),
                Some(false) => {
                    if s.trips != 0 {
                        self.failures
                            .push(format!("{name} ep{e}: tripped on {} seeds", s.trips));
                    }
                    self.no_trip_window = self.no_trip_window.max(s.window_max[chosen]);
                    self.no_trip_aggregate = self.no_trip_aggregate.max(s.aggregate_max);
                }
                _ => {}
            }
        }
    }

    /// The margin failures, if any.
    fn margins(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.no_trip_window * 2 > TRIP_INTERVALS {
            v.push(format!(
                "{} bad intervals in a window against a trip at {TRIP_INTERVALS}",
                self.no_trip_window
            ));
        }
        if self.no_trip_aggregate > AGGREGATE_NO_TRIP_CEILING_PPM {
            v.push(format!(
                "no-trip aggregate loss {} ppm over the {AGGREGATE_NO_TRIP_CEILING_PPM} ceiling",
                self.no_trip_aggregate
            ));
        }
        if self
            .attack_aggregate
            .is_some_and(|a| a < AGGREGATE_ATTACK_FLOOR_PPM)
        {
            v.push(format!(
                "attack aggregate loss {:?} ppm under the {AGGREGATE_ATTACK_FLOOR_PPM} floor",
                self.attack_aggregate
            ));
        }
        v
    }

    fn summary(&self) -> String {
        format!(
            "over every no-trip scenario: at most {} bad intervals in any {TRIP_WINDOW} (trip at {TRIP_INTERVALS}), \
             aggregate loss at most {}% (trip at {}%); every duty-cycled attack reaches an aggregate of at least {}%",
            self.no_trip_window,
            self.no_trip_aggregate / 10_000,
            AGGREGATE_PPM / 10_000,
            self.attack_aggregate.map_or(0, |a| a / 10_000),
        )
    }
}

fn exit9_rows(sw: &mut Sweep, seeds_per_row: Option<usize>) {
    sw.header("exit 9 rows (docs/m1/c6-scenarios.json), probe in the seam of the exit 9 sim");
    for row in load_rows() {
        let seeds: Vec<u32> = match seeds_per_row {
            Some(n) => row.seeds.iter().copied().take(n).collect(),
            None => row.seeds.clone(),
        };
        let mut sums = [Summary::default(), Summary::default()];
        let mut h_close_min: Option<u64> = None;
        for &seed in &seeds {
            let (r, _) = exit9(&row, seed);
            for e in 0..2 {
                sums[e].add(&r[e]);
            }
            if row.scenario == 'h' {
                // Both endpoints may trip; the earliest close is the one X5b bounds.
                for res in &r {
                    if let Some(t) = res.trip {
                        let close = t + CLOSE_AFTER_US;
                        h_close_min = Some(h_close_min.map_or(close, |m| m.min(close)));
                    }
                }
            }
        }
        let expect = if row.scenario == 'h' {
            // The sender's direction is black-holed: its breaker must trip. The receiver
            // hears nothing, so its feedback is lost too: its trip is expected, not required.
            [Some(true), None]
        } else {
            [Some(false), Some(false)]
        };
        sw.record(&row.name, &sums, expect);
        if row.scenario == 'h' {
            match h_close_min {
                Some(c) if c >= H_CLOSE_FLOOR_US => {
                    let _ = writeln!(
                        sw.report,
                        "(h): earliest congestion close {} s after the first send (floor 63 s; margin {} s)",
                        tenths(c / 100_000),
                        tenths((c - H_CLOSE_FLOOR_US) / 100_000)
                    );
                }
                other => sw.failures.push(format!(
                    "(h): earliest congestion close {other:?}, below 63 s"
                )),
            }
        }
    }
}

/// The lossless twin of a scenario: its own lossless bytes are the amplification base.
fn clean_of(sc: &Scenario) -> Scenario {
    Scenario {
        dir: [Dir::uniform(0), Dir::uniform(0)],
        blackout: None,
        ..sc.clone()
    }
}

fn link_case(
    sw: &mut Sweep,
    sc: &Scenario,
    seeds: &[u64],
    expect: [Option<bool>; 2],
    amplification: bool,
) -> u64 {
    let mut sums = [Summary::default(), Summary::default()];
    let mut amp: Vec<u64> = Vec::new();
    let mut over_clean: Vec<u64> = Vec::new();
    let clean = clean_of(sc);
    for &seed in seeds {
        let (r, egress) = link(sc, seed);
        for e in 0..2 {
            sums[e].add(&r[e]);
        }
        amp.push(ratio10(egress[0], egress[1]));
        if amplification {
            let (_, clean_egress) = link(&clean, seed);
            over_clean.push(ratio10(egress[0], clean_egress[0]));
        }
    }
    sw.record(&sc.name, &sums, expect);
    let ep0_aggregate_min = sums[0].aggregate_min;
    if amplification {
        let (lo, hi) = (amp.iter().min().unwrap(), amp.iter().max().unwrap());
        let (clo, chi) = (
            over_clean.iter().min().unwrap(),
            over_clean.iter().max().unwrap(),
        );
        let _ = writeln!(
            sw.report,
            "{:<38}     without a breaker, over {} s ep0 sent {}..{}x ep1's bytes, {}..{}x its own on a lossless path",
            "",
            sc.horizon_us / SECOND,
            tenths(*lo),
            tenths(*hi),
            tenths(*clo),
            tenths(*chi),
        );
    }
    ep0_aggregate_min
}

fn link_cases(sw: &mut Sweep, seeds: &[u64]) {
    let h = 120 * SECOND;
    sw.header("C-E32's two cases (must trip)");
    link_case(
        sw,
        &c_e32(1_000_000, None, h),
        seeds,
        [Some(true), None],
        true,
    );
    link_case(
        sw,
        &c_e32(990_000, None, h),
        seeds,
        [Some(true), None],
        true,
    );
    sw.header("duty-cycled C-E32: a peer timing its losses (review P1; must trip)");
    for (q, d) in [
        (1_000_000, duty(90, 150)),
        (990_000, duty(90, 150)),
        (1_000_000, duty(30, 50)),
    ] {
        let a = link_case(sw, &c_e32(q, d, h), seeds, [Some(true), None], true);
        sw.attack_aggregate = Some(sw.attack_aggregate.map_or(a, |m| m.min(a)));
    }
    sw.header(
        "duty-cycled C-E32 with late delivery in the clean part (review V1; must trip, by the spurious-retransmission bytes)",
    );
    for (l, p, late) in [
        (2_500, 5_000, 170),
        (2_350, 5_000, 150),
        (2_250, 5_000, 180),
    ] {
        link_case(
            sw,
            &c_e32(1_000_000, duty_ms(l, p, late), h),
            seeds,
            [Some(true), None],
            true,
        );
    }
    sw.header(
        "exit 9 (c) and (e), extended past the 15-interval window on the link (must not trip)",
    );
    for start_ms in [500, 1_000, 2_000, 4_000] {
        link_case(
            sw,
            &exit9_extended('c', start_ms),
            seeds,
            [Some(false), Some(false)],
            false,
        );
        link_case(
            sw,
            &exit9_extended('e', start_ms),
            seeds,
            [Some(false), Some(false)],
            false,
        );
    }
    sw.header("exit 2, impaired leg (C10's profile; must not trip)");
    link_case(
        sw,
        &exit2_impaired(),
        seeds,
        [Some(false), Some(false)],
        false,
    );
}

fn boundary_sweeps(sw: &mut Sweep, seeds: &[u64]) {
    sw.header("sustained uniform loss, game traffic at 60 Hz, RTT 100 ms (the loss boundary)");
    for p in [
        100_000, 200_000, 300_000, 400_000, 500_000, 600_000, 700_000,
    ] {
        let sc = game(format!("loss {}% each way", p / 10_000), 100_000, p, None);
        link_case(sw, &sc, seeds, [None, None], false);
    }
    sw.header(
        "one blackout from 10 s + phase, game traffic, RTT 500 ms, 10% loss (the outage boundary)",
    );
    for d10 in [30, 50, 70, 80, 85, 90, 100, 120] {
        for phase_ms in [0, 300, 500, 800] {
            let sc = game(
                format!("blackout {} s +{phase_ms} ms", tenths(d10)),
                500_000,
                100_000,
                Some((10 * SECOND + phase_ms * 1_000, d10 * SECOND / 10)),
            );
            link_case(sw, &sc, seeds, [None, None], false);
        }
    }
    sw.header("large-packet loss on C-E32's path shape (the size-selective boundary)");
    for q in [300_000, 500_000, 600_000, 700_000, 800_000, 900_000] {
        link_case(sw, &c_e32(q, None, 120 * SECOND), seeds, [None, None], true);
    }
}

/// The adversary's best response (review P1, V1): duty-cycled patterns over a grid of
/// periods (3–30 s, finer around 5 and 15 s), lossy shares in 5% steps, large-packet loss
/// of 90% or 100% (and 100% of every datagram), and large packets in the clean part
/// delivered 0–230 ms late (up to past the deadline at this RTT); and constant large-packet
/// loss of 30–70%. Each runs 300 s on `seeds`; a pattern counts as non-tripping when it
/// trips on no seed. The most amplifying non-tripping patterns are then rerun on
/// `confirm` seeds, and the bound is the most amplification (endpoint 0's bytes over its
/// own on a lossless path, worst seed) of a pattern that trips on none of them.
fn best_response(sw: &mut Sweep, seeds: &[u64], confirm: &[u64]) {
    let h = 300 * SECOND;
    sw.header(
        "best response: the most amplification a pattern gets without tripping (C-E32 shape, 300 s)",
    );
    let clean = clean_of(&c_e32(0, None, h));
    let base = |sd: &[u64]| -> Vec<u64> {
        sd.iter()
            .map(|&seed| run_link(&clean, seed).egress[0])
            .collect()
    };
    let (base_s, base_c) = (base(seeds), base(confirm));
    let mut all: Vec<Scenario> = Vec::new();
    for q in [300_000, 400_000, 500_000, 600_000, 700_000] {
        all.push(c_e32(q, None, h));
    }
    for period_ms in [
        3_000, 4_000, 5_000, 6_000, 7_500, 10_000, 12_500, 15_000, 17_500, 20_000, 30_000,
    ] {
        for pct in (1..20).map(|k| k * 5) {
            let lossy_ms = period_ms * pct / 100;
            for late_ms in [0, 100, 150, 170, 190, 230] {
                for q in [900_000, 1_000_000] {
                    all.push(c_e32(q, duty_ms(lossy_ms, period_ms, late_ms), h));
                }
            }
            // Every datagram lost in the lossy part: a client withholding every
            // acknowledgement.
            let mut sc = c_e32(1_000_000, duty_ms(lossy_ms, period_ms, 0), h);
            sc.dir[0].small_ppm = 1_000_000;
            sc.dir[1].small_ppm = 1_000_000;
            sc.name = sc.name.replace("large-loss", "all-loss");
            all.push(sc);
        }
    }
    // (amplification, over the peer) on `sd`, or None if any seed trips.
    let measure = |sc: &Scenario, sd: &[u64], base: &[u64]| -> Option<(u64, u64)> {
        let (mut amp, mut peer) = (0, 0);
        for (k, &seed) in sd.iter().enumerate() {
            let out = run_link(sc, seed);
            if trip_at_rule(&intervals(&out.logs[0], out.end_us)).is_some() {
                return None;
            }
            amp = amp.max(ratio10(out.egress[0], base[k]));
            peer = peer.max(ratio10(out.egress[0], out.egress[1]));
        }
        Some((amp, peer))
    };
    let mut survivors: Vec<(u64, u64, usize)> = Vec::new();
    for (i, sc) in all.iter().enumerate() {
        if let Some((amp, peer)) = measure(sc, seeds, &base_s) {
            survivors.push((amp, peer, i));
        }
    }
    survivors.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
    let _ = writeln!(
        sw.report,
        "patterns {} on {} seeds: {} trip on some seed, {} on none. The 12 most amplifying, rerun on {} seeds:",
        all.len(),
        seeds.len(),
        all.len() - survivors.len(),
        survivors.len(),
        confirm.len()
    );
    let mut bound: Option<(u64, String)> = None;
    for &(amp, peer, i) in survivors.iter().take(12) {
        let sc = &all[i];
        let verdict = match measure(sc, confirm, &base_c) {
            Some((camp, cpeer)) => {
                if bound.as_ref().is_none_or(|b| camp > b.0) {
                    bound = Some((camp, sc.name.clone()));
                }
                format!(
                    "never trips: {}x its own lossless bytes, {}x the peer's",
                    tenths(camp),
                    tenths(cpeer)
                )
            }
            None => "trips on some seed".to_owned(),
        };
        let _ = writeln!(
            sw.report,
            "{:<48} {}x / {}x on {} seeds; on {}: {verdict}",
            sc.name,
            tenths(amp),
            tenths(peer),
            seeds.len(),
            confirm.len()
        );
    }
    let _ = writeln!(
        sw.report,
        "best-response bound: {}x its own lossless bytes over 300 s ({})",
        tenths(bound.as_ref().map_or(0, |b| b.0)),
        bound.as_ref().map_or("none", |b| b.1.as_str())
    );
}

fn preamble() -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Breaker sweep (M2-WP10; docs/m2/design/resilience.md §1)\n\
         interval {} s; trip at {} intervals with loss >= {}% among the last {}, or at an aggregate loss >= {}% over the last {}; \
         close after {} s of floor or at the third trip\n\
         bad-of-{}@T: the most bad intervals among any {} consecutive ones, at T = {} %, min-max over seeds\n\
         runs@T: the longest run of consecutive bad intervals, at the same T\n\
         agg{}: the largest aggregate loss over {} consecutive intervals, over seeds; partial: over up to that many from the first\n\
         trips: seeds on which the combined rule trips, and the trip times",
        INTERVAL_US / SECOND,
        TRIP_INTERVALS,
        THRESHOLD_PPM / 10_000,
        TRIP_WINDOW,
        AGGREGATE_PPM / 10_000,
        TRIP_WINDOW,
        CLOSE_AFTER_US / SECOND,
        TRIP_WINDOW,
        TRIP_WINDOW,
        T_GRID
            .iter()
            .map(|t| (t / 10_000).to_string())
            .collect::<Vec<_>>()
            .join("/"),
        TRIP_WINDOW,
        TRIP_WINDOW,
    );
    s
}

/// The normal-suite run: two seeds per row and scenario, every verdict and margin asserted.
#[test]
fn breaker_short() {
    let mut sw = Sweep {
        report: preamble(),
        ..Sweep::default()
    };
    exit9_rows(&mut sw, Some(2));
    link_cases(&mut sw, &[1, 2]);
    eprintln!("{}\n{}", sw.report, sw.summary());
    assert!(sw.failures.is_empty(), "{:#?}", sw.failures);
    let m = sw.margins();
    assert!(m.is_empty(), "{m:#?}");
}

/// The full sweep: every seed of every exit 9 row, 32 seeds per link scenario, the boundary
/// sweeps at 8 seeds and the best-response search at 4. Its output is
/// `docs/m2/baselines/breaker-sweep-v1.txt`.
#[test]
#[ignore = "the full sweep: run in release with --ignored --nocapture (tools/ci/breaker-sweep.sh)"]
fn breaker_sweep_full() {
    let mut sw = Sweep {
        report: preamble(),
        ..Sweep::default()
    };
    exit9_rows(&mut sw, None);
    let seeds: Vec<u64> = (1..=32).collect();
    link_cases(&mut sw, &seeds);
    boundary_sweeps(&mut sw, &seeds[..8]);
    best_response(&mut sw, &seeds[..4], &seeds);
    let margins = sw.margins();
    let _ = writeln!(
        sw.report,
        "\n{}\nverdict: {}",
        sw.summary(),
        if sw.failures.is_empty() && margins.is_empty() {
            "PASS"
        } else {
            "FAIL"
        }
    );
    println!("{}", sw.report);
    assert!(sw.failures.is_empty(), "{:#?}", sw.failures);
    assert!(margins.is_empty(), "{margins:#?}");
}
