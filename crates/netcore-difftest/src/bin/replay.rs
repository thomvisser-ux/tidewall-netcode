//! The corpus replay binary (CONTRACTS.md C9 › Rust side): replays corpus inputs, or one
//! failing input, on the Rust side and the TS oracle, and reports every divergence.
//!
//! ```text
//! replay [--oracle MAIN_TS] [--require-coverage] [--expect-canaries] PATH...
//! replay [--oracle MAIN_TS] --target NAME FILE...
//! ```
//!
//! A PATH is the corpus root (`fuzz/corpus`, one directory per target) or one target's
//! directory. `--target` replays single files (a crash artifact) as that target's inputs.
//! The oracle is `--oracle`, else `$NETCORE_ORACLE`, else the repository's own when run
//! under cargo (`CARGO_MANIFEST_DIR`); Node is `$NETCORE_NODE` or `node`.
//!
//! `--require-coverage` fails unless every replayed target reached every verdict class and
//! code it can produce. `--expect-canaries` is for a `netcore_canary` build: it fails
//! unless every replayed target's two canaries were planted and reported, and no other
//! divergence occurred.
//!
//! Exit status: 0 pass, 1 a divergence, a missed canary or missing coverage, 2 a usage or
//! I/O failure, 3 a side failed the run. The last line is the verdict.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use netcore_difftest::canary::Canary;
use netcore_difftest::corpus::{self, Input, TargetReport};
use netcore_difftest::diff::hex_prefix;
use netcore_difftest::fuzz::ORACLE_ENV;
use netcore_difftest::oracle::{NODE_ENV, Oracle, OracleCommand};
use netcore_difftest::{Harness, Target, repo_root_at_run_time};

struct Args {
    oracle: Option<PathBuf>,
    require_coverage: bool,
    expect_canaries: bool,
    target: Option<Target>,
    paths: Vec<PathBuf>,
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("replay: {msg}");
    eprintln!(
        "usage: replay [--oracle MAIN_TS] [--require-coverage] [--expect-canaries] PATH...\n       replay [--oracle MAIN_TS] --target NAME FILE..."
    );
    println!("replay: FAIL usage");
    ExitCode::from(2)
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        oracle: None,
        require_coverage: false,
        expect_canaries: false,
        target: None,
        paths: Vec::new(),
    };
    let mut it = std::env::args_os().skip(1);
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--oracle") => {
                a.oracle = Some(PathBuf::from(it.next().ok_or("--oracle needs a path")?));
            }
            Some("--require-coverage") => a.require_coverage = true,
            Some("--expect-canaries") => a.expect_canaries = true,
            Some("--target") => {
                let name = it.next().ok_or("--target needs a name")?;
                let name = name.to_str().ok_or("--target: not UTF-8")?;
                a.target = Some(
                    Target::from_name(name)
                        .ok_or_else(|| format!("no C9 target is named {name}"))?,
                );
            }
            Some(s) if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => a.paths.push(PathBuf::from(arg)),
        }
    }
    if a.paths.is_empty() {
        return Err("no PATH given".into());
    }
    if a.expect_canaries && !cfg!(netcore_canary) {
        return Err("--expect-canaries needs a build with --cfg netcore_canary".into());
    }
    Ok(a)
}

fn oracle_command(explicit: Option<PathBuf>) -> Result<OracleCommand, String> {
    let node = std::env::var_os(NODE_ENV).unwrap_or_else(|| "node".into());
    if let Some(script) = explicit {
        return Ok(OracleCommand {
            node,
            script,
            harness: Harness::V2,
        });
    }
    if let Some(script) = std::env::var_os(ORACLE_ENV) {
        return Ok(OracleCommand {
            node,
            script: PathBuf::from(script),
            harness: Harness::V2,
        });
    }
    let root = repo_root_at_run_time()
        .ok_or("no oracle: pass --oracle, set NETCORE_ORACLE, or run under cargo")?;
    Ok(OracleCommand::in_repo(&root, Harness::V2))
}

fn load(a: &Args) -> Result<Vec<Input>, String> {
    let mut inputs = Vec::new();
    for path in &a.paths {
        if let Some(target) = a.target {
            let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            inputs.push(Input {
                target,
                path: path.clone(),
                data,
            });
            continue;
        }
        let named = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(Target::from_name);
        let loaded = match named {
            Some(t) => corpus::load_target_dir(t, path),
            None => corpus::load_root(path),
        };
        inputs.extend(loaded.map_err(|e| e.to_string())?);
    }
    Ok(inputs)
}

fn report(a: &Args, reports: &BTreeMap<Target, TargetReport>) -> bool {
    let mut pass = true;
    for (target, r) in reports {
        let codes: Vec<String> = r.codes.iter().map(u8::to_string).collect();
        println!(
            "{:<24} inputs={:<5} classes={:?} codes=[{}] divergences={} canaries={:?}",
            target.name(),
            r.inputs,
            r.classes,
            codes.join(","),
            r.real.len(),
            r.caught,
        );
        for f in &r.real {
            pass = false;
            println!("  DIVERGENCE {}: {}", f.path.display(), f.divergence);
        }
        for (path, c) in &r.missed {
            pass = false;
            println!("  CANARY NOT REPORTED ({c:?}): {}", path.display());
        }
        if a.require_coverage {
            let missing = r.unreached(*target);
            if !missing.is_empty() {
                pass = false;
                println!("  UNREACHED: {}", missing.join(", "));
            }
        }
        if a.expect_canaries {
            for c in [Canary::Verdict, Canary::Output] {
                if !r.caught.contains(&c) {
                    pass = false;
                    println!("  CANARY {c:?} never planted and reported");
                }
            }
        }
    }
    pass
}

fn main() -> ExitCode {
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let cmd = match oracle_command(a.oracle.clone()) {
        Ok(c) => c,
        Err(e) => return usage(&e),
    };
    let inputs = match load(&a) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("replay: {e}");
            println!("replay: FAIL io");
            return ExitCode::from(2);
        }
    };
    let mut oracle = match Oracle::spawn(&cmd) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("replay: {e}");
            println!("replay: FAIL oracle");
            return ExitCode::from(3);
        }
    };
    let reports = match corpus::replay(&mut oracle, &inputs) {
        Ok(r) => r,
        Err((path, e)) => {
            eprintln!("replay: {}: {e}", path.display());
            if let Ok(data) = std::fs::read(&path) {
                eprintln!("  input: {}", hex_prefix(&data, 512));
            }
            println!("replay: FAIL run");
            return ExitCode::from(3);
        }
    };
    let pass = report(&a, &reports);
    let build = if cfg!(netcore_canary) {
        "canary"
    } else {
        "normal"
    };
    println!(
        "replay: {} inputs={} targets={} build={build}",
        if pass { "PASS" } else { "FAIL" },
        inputs.len(),
        reports.len()
    );
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
