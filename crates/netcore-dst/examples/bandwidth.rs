//! Writes the bandwidth record (docs/m2/CONTRACTS.md C17, `netcore-m2-bandwidth/1`):
//! every reference session, condition and seed of PLAN §2.1, under DST v0. Run by
//! `tools/ci/bandwidth.sh`, which builds it in release and supplies the provenance.
//!
//! ```text
//! bandwidth --out <file> --commit <sha> --rustc <version> --os <os>
//!           [--ts <tsv>] [--jobs N] [--sessions L32,R32] [--seeds 1,2] [--warmup S]
//!           [--duration S]
//! ```
//!
//! `--ts` reads the TS cross-check's rows (`ts/test/bandwidth/cross-check.ts`); without it
//! the record says the cross-check was not run. `--jobs` runs that many runs at once (the
//! record is the same for any value). The other options narrow the record for a
//! quick look; the committed record uses none of them. Progress goes to stderr.

use std::num::NonZeroUsize;
use std::process::ExitCode;
use std::time::Instant;

use netcore_dst::bandwidth::{Method, Provenance, TsInput, reference_sessions, take_record};

#[derive(Debug, Default)]
struct Args {
    out: Option<String>,
    commit: Option<String>,
    rustc: Option<String>,
    os: Option<String>,
    ts: Option<String>,
    sessions: Option<Vec<String>>,
    seeds: Option<Vec<u32>>,
    warmup: Option<u32>,
    duration: Option<u32>,
    jobs: Option<u32>,
}

fn parse() -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let num = |v: String| {
            v.parse::<u32>()
                .map_err(|_| format!("{flag}: not a u32: {v}"))
        };
        match flag.as_str() {
            "--out" => a.out = Some(value()?),
            "--commit" => a.commit = Some(value()?),
            "--rustc" => a.rustc = Some(value()?),
            "--os" => a.os = Some(value()?),
            "--ts" => a.ts = Some(value()?),
            "--sessions" => a.sessions = Some(value()?.split(',').map(str::to_owned).collect()),
            "--seeds" => {
                a.seeds = Some(
                    value()?
                        .split(',')
                        .map(|s| num(s.to_owned()))
                        .collect::<Result<_, _>>()?,
                );
            }
            "--warmup" => a.warmup = Some(num(value()?)?),
            "--duration" => a.duration = Some(num(value()?)?),
            "--jobs" => a.jobs = Some(num(value()?)?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bandwidth: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let a = parse()?;
    let need = |v: Option<String>, name: &str| v.ok_or_else(|| format!("--{name} is required"));
    let out = need(a.out, "out")?;
    let provenance = Provenance {
        commit: need(a.commit, "commit")?,
        rustc: need(a.rustc, "rustc")?,
        os: need(a.os, "os")?,
    };
    let mut method = Method::plan();
    if let Some(s) = a.seeds {
        method.seeds = s;
    }
    if let Some(w) = a.warmup {
        method.warmup_s = w;
    }
    if let Some(d) = a.duration {
        method.duration_s = d;
    }
    let mut sessions = reference_sessions();
    if let Some(keep) = &a.sessions {
        for k in keep {
            if !sessions.iter().any(|s| s.id == k) {
                return Err(format!("unknown session {k}"));
            }
        }
        sessions.retain(|s| keep.iter().any(|k| k == s.id));
    }
    let ts = match &a.ts {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Some(TsInput::parse(&text).map_err(|e| format!("{path}: {e}"))?)
        }
        None => None,
    };
    let t0 = Instant::now();
    let jobs = NonZeroUsize::new(usize::try_from(a.jobs.unwrap_or(1)).map_err(|e| e.to_string())?)
        .ok_or("--jobs must be at least 1")?;
    let record = take_record(
        &sessions,
        &method,
        provenance,
        ts,
        jobs,
        |spec, c, seed, took| {
            eprintln!(
                "bandwidth: {} {} seed {seed}: {:.1} s (total {:.0} s)",
                spec.id,
                c.id,
                took.as_secs_f64(),
                t0.elapsed().as_secs_f64()
            );
        },
    )
    .map_err(|e| {
        format!(
            "run failed: {e} ({:#06x})",
            netcore_base::ErrorCode::code(&e)
        )
    })?;
    let json = record.to_json().map_err(|e| format!("record: {e}"))?;
    std::fs::write(&out, json).map_err(|e| format!("{out}: {e}"))?;
    eprintln!(
        "bandwidth: wrote {out} in {:.0} s",
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}
