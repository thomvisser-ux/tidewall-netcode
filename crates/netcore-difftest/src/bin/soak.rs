//! A portable differential soak (CONTRACTS.md C9): seeded, structure-aware inputs for each
//! target, run on the Rust side and the TS oracle, on any OS (cargo-fuzz runs on Linux
//! only). Every divergence or harness failure is written to `--out` as a replayable input.
//!
//! ```text
//! soak [--oracle MAIN_TS] [--seed S] [--iterations N] [--target NAME] [--out DIR]
//! ```
//!
//! Exit status: 0 no divergence, 1 a divergence, 2 a usage failure, 3 a side failed the
//! run. The last line is the verdict.

use std::path::PathBuf;
use std::process::ExitCode;

use netcore_difftest::diff::{self, hex_prefix};
use netcore_difftest::fuzz::ORACLE_ENV;
use netcore_difftest::generate::{self, Rng};
use netcore_difftest::oracle::{NODE_ENV, Oracle, OracleCommand};
use netcore_difftest::{Harness, Target, repo_root_at_run_time, seeds};

struct Args {
    oracle: Option<PathBuf>,
    seed: u64,
    iterations: u64,
    target: Option<Target>,
    out: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        oracle: None,
        seed: 1,
        iterations: 1000,
        target: None,
        out: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--oracle" => a.oracle = Some(PathBuf::from(value()?)),
            "--seed" => a.seed = value()?.parse().map_err(|e| format!("--seed: {e}"))?,
            "--iterations" => {
                a.iterations = value()?.parse().map_err(|e| format!("--iterations: {e}"))?;
            }
            "--target" => {
                let v = value()?;
                a.target = Some(Target::from_name(&v).ok_or(format!("no C9 target is named {v}"))?);
            }
            "--out" => a.out = Some(PathBuf::from(value()?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(a)
}

fn command(explicit: Option<PathBuf>) -> Result<OracleCommand, String> {
    let node = std::env::var_os(NODE_ENV).unwrap_or_else(|| "node".into());
    match (explicit, std::env::var_os(ORACLE_ENV)) {
        (Some(script), _) => Ok(OracleCommand {
            node,
            script,
            harness: Harness::V2,
        }),
        (None, Some(script)) => Ok(OracleCommand {
            node,
            script: PathBuf::from(script),
            harness: Harness::V2,
        }),
        (None, None) => repo_root_at_run_time()
            .map(|r| OracleCommand::in_repo(&r, Harness::V2))
            .ok_or_else(|| {
                "no oracle: pass --oracle, set NETCORE_ORACLE, or run under cargo".into()
            }),
    }
}

fn main() -> ExitCode {
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("soak: {e}");
            println!("soak: FAIL usage");
            return ExitCode::from(2);
        }
    };
    let (cmd, seeds) = match (command(a.oracle.clone()), seeds::all()) {
        (Ok(c), Ok(s)) => (c, s),
        (Err(e), _) => {
            eprintln!("soak: {e}");
            println!("soak: FAIL usage");
            return ExitCode::from(2);
        }
        (_, Err(e)) => {
            eprintln!("soak: {e}");
            println!("soak: FAIL seeds");
            return ExitCode::from(3);
        }
    };
    let mut oracle = match Oracle::spawn(&cmd) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("soak: {e}");
            println!("soak: FAIL oracle");
            return ExitCode::from(3);
        }
    };
    let targets: Vec<Target> = a.target.map_or_else(|| Target::ALL.to_vec(), |t| vec![t]);
    let mut divergences = 0u64;
    let mut total = 0u64;
    for target in targets {
        let mut rng = Rng::new(a.seed ^ (u64::from(target.byte()) << 56));
        let (mut accepts, mut rejects, mut found) = (0u64, 0u64, 0u64);
        let mut codes = [0u64; 8];
        for i in 0..a.iterations {
            let data = generate::input(&mut rng, target, &seeds);
            let step = match diff::step(&mut oracle, target, &data) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("soak: {target} iteration {i}: {e}");
                    eprintln!("  input: {}", hex_prefix(&data, 4096));
                    save(&a, target, i, &data);
                    println!("soak: FAIL run");
                    return ExitCode::from(3);
                }
            };
            for c in &step.rust.codes {
                if let Some(n) = codes.get_mut(usize::from(*c)) {
                    *n += 1;
                }
            }
            match step.rust.honest.class {
                netcore_difftest::Class::Accept => accepts += 1,
                _ => rejects += 1,
            }
            if let Err(d) = step.result {
                found += 1;
                if found <= 3 {
                    eprintln!("soak: {target} iteration {i}: {d}");
                    eprintln!("  input: {}", hex_prefix(&data, 512));
                    eprintln!(
                        "  rust: {:?} {}",
                        step.rust.verdict.class,
                        hex_prefix(&step.rust.verdict.output, 256)
                    );
                    eprintln!(
                        "  ts:   {:?} {}",
                        step.ts.class,
                        hex_prefix(&step.ts.output, 256)
                    );
                }
                save(&a, target, i, &data);
            }
        }
        total += a.iterations;
        divergences += found;
        println!(
            "{:<24} iterations={} accept={accepts} reject={rejects} divergences={found}{}",
            target.name(),
            a.iterations,
            if target.is_trace() {
                format!(" event-codes={codes:?}")
            } else {
                String::new()
            }
        );
    }
    let pass = divergences == 0;
    println!(
        "soak: {} iterations={total} divergences={divergences} seed={}",
        if pass { "PASS" } else { "FAIL" },
        a.seed
    );
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn save(a: &Args, target: Target, i: u64, data: &[u8]) {
    if let Some(dir) = &a.out {
        let dir = dir.join(target.name());
        let path = dir.join(format!("soak-{}-{i}", a.seed));
        if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, data)) {
            eprintln!("soak: could not save {}: {e}", path.display());
        }
    }
}
