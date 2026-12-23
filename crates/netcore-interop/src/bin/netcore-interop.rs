//! The interop matrix and the replay tool (CONTRACTS.md C10; SPEC M1 exit 2).
//!
//! ```text
//! netcore-interop matrix --leg clean|impaired [--pairs rust-rust,ts-rust,rust-ts]
//!                        [--seeds 1,2] [--out DIR] [--keep] [--post-auth production]
//! netcore-interop replay --role client --log <client.jsonl> --token-file <client.token>
//! netcore-interop replay --role server --log <server.jsonl> --key-file <token.key>
//! ```
//!
//! `matrix` prints one line per run and ends with a verdict line, `interop-<leg>: PASS (n
//! runs)` or `FAIL`; it exits 0 only on PASS. A failed run keeps its directory (call logs,
//! the relay log and the test-key files a replay needs) and prints its path; a passed run's
//! directory is removed unless `--keep`. `replay` prints the replayed outcome; it exits 0
//! when the log replayed line for line.

use std::path::PathBuf;
use std::process::ExitCode;

use netcore_interop::InteropError;
use netcore_interop::driver::{Outcome, PostAuth, ServerOptions};
use netcore_interop::replay::{replay_client, replay_server};
use netcore_interop::run::{Leg, Pair, RunOptions, remove_run_dir, run, run_dir};

fn usage(msg: &str) -> InteropError {
    InteropError::Usage(msg.to_owned())
}

struct Args(Vec<String>);

impl Args {
    fn take(&mut self, flag: &str) -> Result<Option<String>, InteropError> {
        let Some(i) = self.0.iter().position(|a| a == flag) else {
            return Ok(None);
        };
        self.0.remove(i);
        if i >= self.0.len() {
            return Err(usage(&format!("{flag} needs a value")));
        }
        Ok(Some(self.0.remove(i)))
    }

    fn switch(&mut self, flag: &str) -> bool {
        match self.0.iter().position(|a| a == flag) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }

    fn done(&self) -> Result<(), InteropError> {
        match self.0.first() {
            Some(a) => Err(usage(&format!("unknown argument {a}"))),
            None => Ok(()),
        }
    }
}

fn matrix(mut args: Args) -> Result<bool, InteropError> {
    let leg = args
        .take("--leg")?
        .ok_or_else(|| usage("--leg clean|impaired is required"))?;
    let pairs = args
        .take("--pairs")?
        .unwrap_or_else(|| "rust-rust,ts-rust,rust-ts".into());
    let seeds = args.take("--seeds")?.unwrap_or_else(|| "1".into());
    let out = args.take("--out")?.map_or_else(
        || std::env::temp_dir().join("netcore-interop"),
        PathBuf::from,
    );
    let keep = args.switch("--keep");
    let post_auth = match args.take("--post-auth")?.as_deref() {
        None | Some("non-binding") => PostAuth::NonBinding,
        Some("production") => PostAuth::Production,
        Some(other) => return Err(usage(&format!("--post-auth {other}"))),
    };
    args.done()?;
    let pairs: Vec<Pair> = pairs
        .split(',')
        .map(|p| Pair::from_name(p).ok_or_else(|| usage(&format!("unknown pair {p}"))))
        .collect::<Result<_, _>>()?;
    let legs: Vec<Leg> = match leg.as_str() {
        "clean" => vec![Leg::Clean],
        "impaired" => seeds
            .split(',')
            .map(|s| {
                s.parse()
                    .map(|seed| Leg::Impaired { seed })
                    .map_err(|_| usage(&format!("seed {s}")))
            })
            .collect::<Result<_, _>>()?,
        other => return Err(usage(&format!("--leg {other}"))),
    };
    let mut runs = 0u32;
    let mut failed = 0u32;
    for leg in &legs {
        for pair in &pairs {
            let dir = run_dir(&out, *pair, *leg);
            let report = run(&RunOptions {
                pair: *pair,
                leg: *leg,
                dir: dir.clone(),
                server: ServerOptions {
                    post_auth,
                    inject: None,
                },
            })?;
            runs = runs.wrapping_add(1);
            println!("{}", report.line());
            if report.passed() {
                if !keep {
                    remove_run_dir(&dir)?;
                }
            } else {
                failed = failed.wrapping_add(1);
                for (code, detail) in report.failures() {
                    println!("  {code}: {detail}");
                }
                println!(
                    "  logs, and the test keys a replay needs: {}",
                    dir.display()
                );
            }
        }
    }
    let verdict = failed == 0 && runs > 0;
    println!(
        "interop-{leg}: {} ({runs} runs, {failed} failed)",
        if verdict { "PASS" } else { "FAIL" }
    );
    Ok(verdict)
}

fn replay(mut args: Args) -> Result<bool, InteropError> {
    let role = args
        .take("--role")?
        .ok_or_else(|| usage("--role client|server"))?;
    let log = PathBuf::from(
        args.take("--log")?
            .ok_or_else(|| usage("--log is required"))?,
    );
    let outcome = match role.as_str() {
        "client" => {
            let token = args
                .take("--token-file")?
                .ok_or_else(|| usage("--token-file"))?;
            args.done()?;
            replay_client(&log, &PathBuf::from(token))?
        }
        "server" => {
            let key = args
                .take("--key-file")?
                .ok_or_else(|| usage("--key-file"))?;
            args.done()?;
            replay_server(&log, &PathBuf::from(key))?
        }
        other => return Err(usage(&format!("--role {other}"))),
    };
    match outcome {
        Outcome::Pass(_) => println!("replayed line for line: pass"),
        Outcome::Fail { code, detail } => println!("replayed line for line: fail {code}: {detail}"),
    }
    Ok(true)
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    let r = if argv.is_empty() {
        Err(usage("matrix | replay"))
    } else {
        let cmd = argv.remove(0);
        match cmd.as_str() {
            "matrix" => matrix(Args(argv)),
            "replay" => replay(Args(argv)),
            other => Err(usage(&format!("unknown command {other}"))),
        }
    };
    match r {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("netcore-interop: {e}");
            ExitCode::from(2)
        }
    }
}
