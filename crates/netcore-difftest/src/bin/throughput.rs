//! WP10-T1's profile (docs/m2/CONTRACTS.md C9v2 › Fuzz targets; M2-WP21 Done (7)): where a
//! differential execution's time goes, per target. For the same seeded, structure-aware
//! inputs the fuzz targets see, it times the Rust side alone (`harness::answer`), the TS
//! oracle's round trip alone (`Oracle::query`: framing, the pipe and TS's work), and the pipe
//! floor (a 1-byte `varu` request, whose TS work is nil), so the TS work is the round trip
//! less the floor.
//!
//! ```text
//! throughput [--iterations N] [--seed S] [--target NAME]... [--per-seed]
//! ```
//!
//! Prints one tab-separated row per target: name, inputs, Rust µs per input (the mean, and
//! the fastest input's, which bounds a fixed per-execution setup cost), the TS round trip
//! µs per input (the mean, and the fastest), the TS work µs per input (the mean round trip
//! less the floor), and the differential executions per second the means imply. With
//! `--per-seed` it times each committed seed of the chosen targets instead, `--iterations`
//! times each: name, length, verdict class, Rust µs and TS round-trip µs, so a trace's fixed
//! setup (its smallest accepted seed) separates from its per-event cost. Build it with `--release`: a debug build measures the debug
//! build. The last line is the verdict.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use netcore_difftest::generate::{self, Rng};
use netcore_difftest::oracle::{Oracle, OracleCommand};
use netcore_difftest::{Harness, Target, harness, repo_root_at_run_time, seeds};

struct Args {
    iterations: u32,
    seed: u64,
    targets: Vec<Target>,
    per_seed: bool,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        iterations: 2000,
        seed: 0x7417,
        targets: Vec::new(),
        per_seed: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--iterations" => {
                a.iterations = value()?
                    .parse()
                    .map_err(|_| "--iterations takes a positive integer".to_owned())?;
                if a.iterations == 0 {
                    return Err("--iterations takes a positive integer".into());
                }
            }
            "--seed" => {
                a.seed = value()?
                    .parse()
                    .map_err(|_| "--seed takes a u64".to_owned())?;
            }
            "--per-seed" => a.per_seed = true,
            "--target" => {
                let name = value()?;
                a.targets
                    .push(Target::from_name(&name).ok_or(format!("no target {name}"))?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if a.targets.is_empty() {
        a.targets = Target::ALL.to_vec();
    }
    Ok(a)
}

fn micros(d: Duration, n: u32) -> f64 {
    d.as_secs_f64() * 1e6 / f64::from(n)
}

fn per_seed(a: &Args, oracle: &mut Oracle, seeds: &[seeds::Seed]) -> Result<(), String> {
    println!("target\tseed\tbytes\tclass\trust_us\tts_round_trip_us");
    for s in seeds.iter().filter(|s| a.targets.contains(&s.target)) {
        let class = harness::honest_class(s.target, &s.data).map_err(|e| e.to_string())?;
        let t = Instant::now();
        for _ in 0..a.iterations {
            harness::answer(s.target, &s.data).map_err(|e| e.to_string())?;
        }
        let rust = micros(t.elapsed(), a.iterations);
        let t = Instant::now();
        for _ in 0..a.iterations {
            oracle
                .query(s.target.byte(), &s.data)
                .map_err(|e| e.to_string())?;
        }
        let ts = micros(t.elapsed(), a.iterations);
        println!(
            "{}\t{}\t{}\t{class:?}\t{rust:.2}\t{ts:.2}",
            s.target.name(),
            s.name,
            s.data.len()
        );
    }
    Ok(())
}

fn run(a: &Args) -> Result<(), String> {
    let root =
        repo_root_at_run_time().ok_or("run it under cargo, which sets CARGO_MANIFEST_DIR")?;
    let mut oracle =
        Oracle::spawn(&OracleCommand::in_repo(&root, Harness::V2)).map_err(|e| e.to_string())?;
    let seeds = seeds::all().map_err(|e| e.to_string())?;
    // The pipe floor, after a warm-up so Node's JIT has settled.
    let floor_n = a.iterations.max(1000);
    for _ in 0..floor_n {
        oracle
            .query(Target::Varu.byte(), &[1])
            .map_err(|e| e.to_string())?;
    }
    let t = Instant::now();
    for _ in 0..floor_n {
        oracle
            .query(Target::Varu.byte(), &[1])
            .map_err(|e| e.to_string())?;
    }
    let floor = micros(t.elapsed(), floor_n);
    println!("throughput: pipe floor {floor:.2} us per request ({floor_n} requests)");
    if a.per_seed {
        return per_seed(a, &mut oracle, &seeds);
    }
    println!(
        "target\tinputs\trust_us\trust_min_us\tts_round_trip_us\tts_min_us\tts_work_us\tdiff_execs_per_s"
    );
    for &target in &a.targets {
        let mut rng = Rng::new(a.seed ^ u64::from(target.byte()));
        let inputs: Vec<Vec<u8>> = (0..a.iterations)
            .map(|_| generate::input(&mut rng, target, &seeds))
            .collect();
        // Warm both sides on the same inputs first.
        for d in &inputs {
            harness::answer(target, d).map_err(|e| format!("{target}: {e}"))?;
            oracle.query(target.byte(), d).map_err(|e| e.to_string())?;
        }
        let mut rust_min = Duration::MAX;
        let t = Instant::now();
        for d in &inputs {
            let one = Instant::now();
            harness::answer(target, d).map_err(|e| format!("{target}: {e}"))?;
            rust_min = rust_min.min(one.elapsed());
        }
        let rust = micros(t.elapsed(), a.iterations);
        let mut ts_min = Duration::MAX;
        let t = Instant::now();
        for d in &inputs {
            let one = Instant::now();
            oracle.query(target.byte(), d).map_err(|e| e.to_string())?;
            ts_min = ts_min.min(one.elapsed());
        }
        let ts = micros(t.elapsed(), a.iterations);
        let per_s = 1e6 / (rust + ts);
        println!(
            "{}\t{}\t{rust:.2}\t{:.2}\t{ts:.2}\t{:.2}\t{:.2}\t{per_s:.0}",
            target.name(),
            a.iterations,
            micros(rust_min, 1),
            micros(ts_min, 1),
            ts - floor
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let a = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("throughput: {e}");
            println!("throughput: USAGE");
            return ExitCode::from(2);
        }
    };
    match run(&a) {
        Ok(()) => {
            println!("throughput: OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("throughput: {e}");
            println!("throughput: FAIL");
            ExitCode::from(1)
        }
    }
}
