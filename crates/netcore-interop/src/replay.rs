//! Replays a Rust driver's call log through the sans-IO endpoints (CONTRACTS.md C10 ›
//! Logs: a failing run replays from the call log, not from the relay log alone).
//!
//! The replay rebuilds the role's core from the log's `start` line and the run's key file
//! or token file (the log never holds keys), then feeds it the log's inputs — each `step`
//! at its `now`, each `handle_datagram` with its bytes, the protocol entropy draws that
//! followed it — and requires the core to write the log again, line for line
//! ([`VerifySink`]). Dispositions, transmits, events, deliveries and the verdict therefore
//! all reproduce, or the replay names the first line that differs.

use std::net::SocketAddr;
use std::path::Path;

use netcore_proto::{Time, UnixMs};

use crate::calllog::{VerifySink, read_lines};
use crate::driver::{ClientCore, Injection, Outcome, PostAuth, ServerCore, ServerOptions};
use crate::error::{InteropError, LogError};
use crate::json::{self, Object, from_hex};
use crate::rand::{Replayed, RunEntropy};
use crate::run::{read_key, read_token};
use crate::transcript::{MAX_CLIENT_TO_SERVER, PROTOCOL_ID, RELIABLE_QUEUE_BYTES};

fn addr(obj: &Object, key: &'static str) -> Result<SocketAddr, InteropError> {
    obj.str(key)?
        .parse()
        .map_err(|_| InteropError::Log(LogError::Value(key)))
}

fn time(obj: &Object) -> Result<Time, InteropError> {
    Ok(Time::from_micros(obj.u64("now_us")?))
}

/// The `start` line, checked against the fixed configuration this build runs.
fn start(lines: &[String]) -> Result<Object, InteropError> {
    let first = lines.first().ok_or(InteropError::ReplayDiverged {
        line: 1,
        detail: "an empty log".into(),
    })?;
    let obj = json::parse(first)?;
    if obj.str("call")? != "start" {
        return Err(InteropError::ReplayDiverged {
            line: 1,
            detail: "no start line".into(),
        });
    }
    for (key, want) in [
        ("protocol_id", u64::from(PROTOCOL_ID)),
        ("max_c2s", u64::from(MAX_CLIENT_TO_SERVER)),
        ("reliable_queue_bytes", u64::from(RELIABLE_QUEUE_BYTES)),
    ] {
        if obj.u64(key)? != want {
            return Err(InteropError::ReplayDiverged {
                line: 1,
                detail: format!("{key} differs from this build's"),
            });
        }
    }
    Ok(obj)
}

/// Queues the entropy lines that follow the next input.
fn prefetch(sink: &VerifySink) -> Result<Replayed, InteropError> {
    let mut draws = Replayed::default();
    for line in sink.following() {
        let obj = json::parse(line)?;
        if obj.str("call")? != "entropy" {
            break;
        }
        draws.push(from_hex(obj.str("hex")?, "hex")?);
    }
    Ok(draws)
}

/// The step every replay loop shares: the next input line, or the end.
enum Next {
    Step(Time),
    Datagram {
        now: Time,
        unix: Option<UnixMs>,
        from: SocketAddr,
        bytes: Vec<u8>,
    },
}

fn next_input(sink: &VerifySink) -> Result<Next, InteropError> {
    let (number, line) = sink.peek().ok_or(InteropError::ReplayDiverged {
        line: 0,
        detail: "the log ends without a result line".into(),
    })?;
    let obj = json::parse(line)?;
    match obj.str("call")? {
        "step" => Ok(Next::Step(time(&obj)?)),
        "handle_datagram" => Ok(Next::Datagram {
            now: time(&obj)?,
            unix: match obj.get("unix_ms") {
                Some(_) => Some(UnixMs::from_millis(obj.u64("unix_ms")?)),
                None => None,
            },
            from: addr(&obj, "from")?,
            bytes: from_hex(obj.str("hex")?, "hex")?,
        }),
        other => Err(InteropError::ReplayDiverged {
            line: number,
            detail: format!("the log has a {other} line the replay did not produce"),
        }),
    }
}

/// Fails when an input produced no line: the core had already ended, so the replay would
/// make no progress.
fn advanced(sink: &VerifySink, before: Option<usize>) -> Result<(), InteropError> {
    match (before, sink.peek().map(|(n, _)| n)) {
        (Some(b), Some(a)) if a == b => Err(InteropError::ReplayDiverged {
            line: b,
            detail: "an input after the role had ended".into(),
        }),
        _ => Ok(()),
    }
}

fn finish(sink: &VerifySink, outcome: Outcome) -> Result<Outcome, InteropError> {
    match sink.peek() {
        None => Ok(outcome),
        Some((line, _)) => Err(InteropError::ReplayDiverged {
            line,
            detail: "the log goes on after the replay's result".into(),
        }),
    }
}

/// Replays a Rust client's call log, with the run's token file.
///
/// # Errors
/// [`InteropError::ReplayDiverged`] at the first line that differs; a log or file error.
pub fn replay_client(log: &Path, token_file: &Path) -> Result<Outcome, InteropError> {
    let lines = read_lines(log)?;
    let start = start(&lines)?;
    let token = read_token(token_file)?;
    let mut core = ClientCore::new(
        token,
        addr(&start, "address")?,
        addr(&start, "server")?,
        time(&start)?,
        VerifySink::new(lines),
    )?;
    let mut tx = Vec::new();
    loop {
        let before = core.sink().peek().map(|(n, _)| n);
        match next_input(core.sink())? {
            Next::Step(now) => {
                if let Some(outcome) = core.step(now, &mut tx)? {
                    return finish(core.sink(), outcome);
                }
            }
            Next::Datagram {
                now,
                from,
                mut bytes,
                ..
            } => {
                let mut draws = prefetch(core.sink())?;
                core.handle(now, from, &mut bytes, &mut draws)?;
            }
        }
        advanced(core.sink(), before)?;
    }
}

/// Replays a Rust server's call log, with the run's key file. The handshake limiter's key
/// is never logged (C-E13); one server serves one client here, so the limiter never binds
/// and any key replays the same.
///
/// # Errors
/// [`InteropError::ReplayDiverged`] at the first line that differs; a log or file error.
pub fn replay_server(log: &Path, key_file: &Path) -> Result<Outcome, InteropError> {
    let lines = read_lines(log)?;
    let start = start(&lines)?;
    let key = read_key(key_file)?;
    let options = ServerOptions {
        post_auth: if start.bool("post_auth_production")? {
            PostAuth::Production
        } else {
            PostAuth::NonBinding
        },
        inject: match start.get("inject_corrupt_echo") {
            Some(_) => Some(Injection::CorruptEcho(
                usize::try_from(start.u64("inject_corrupt_echo")?)
                    .map_err(|_| InteropError::Log(LogError::Value("inject_corrupt_echo")))?,
            )),
            None => None,
        },
    };
    let public = from_hex(start.str("public_address")?, "public_address")?;
    let mut policy = RunEntropy::from_seed(0);
    let mut core = ServerCore::new(
        key,
        &public,
        addr(&start, "address")?,
        time(&start)?,
        &mut policy,
        options,
        VerifySink::new(lines),
    )?;
    let mut tx = Vec::new();
    loop {
        let before = core.sink().peek().map(|(n, _)| n);
        match next_input(core.sink())? {
            Next::Step(now) => {
                if let Some(outcome) = core.step(now, &mut tx)? {
                    return finish(core.sink(), outcome);
                }
            }
            Next::Datagram {
                now,
                unix,
                from,
                mut bytes,
            } => {
                let unix = unix.ok_or(InteropError::Log(LogError::Field("unix_ms")))?;
                let mut draws = prefetch(core.sink())?;
                core.handle(now, unix, from, &mut bytes, &mut draws)?;
            }
        }
        advanced(core.sink(), before)?;
    }
}
