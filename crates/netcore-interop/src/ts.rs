//! The TS endpoint as a child process: `node ts/src/conformance/interop/main.ts` (WP8),
//! driven and never edited here. Its stdout carries JSON lines only: the server's
//! `{"listening":"<address>"}`, then each role's `{"result":…}`. Exit codes: 0 pass, 1 the
//! run failed, 2 a usage error.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::driver::Outcome;
use crate::error::{Failure, InteropError};
use crate::json::{self, Value};

/// The repository's `ts/` directory, found from this crate's directory as cargo reports it
/// when the binary runs (a compile-time path can name a copy of the tree that no longer
/// exists), falling back to the path it was built from.
///
/// # Errors
/// [`InteropError::Usage`] when neither holds the TS entry point.
pub fn ts_dir() -> Result<PathBuf, InteropError> {
    let runtime = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from);
    let candidates = runtime
        .into_iter()
        .chain(std::iter::once(PathBuf::from(env!("CARGO_MANIFEST_DIR"))));
    for crate_dir in candidates {
        let ts = crate_dir.join("../../ts");
        if ts.join("src/conformance/interop/main.ts").is_file() {
            return Ok(ts);
        }
    }
    Err(InteropError::Usage(
        "the TS interop entry point (ts/src/conformance/interop/main.ts) was not found".into(),
    ))
}

/// The node executable: `NETCORE_INTEROP_NODE`, else `node` on the PATH.
#[must_use]
pub fn node() -> OsString {
    std::env::var_os("NETCORE_INTEROP_NODE").unwrap_or_else(|| OsString::from("node"))
}

/// A running TS endpoint.
#[derive(Debug)]
pub struct TsProcess {
    child: Child,
    lines: Receiver<String>,
    stderr: Option<JoinHandle<String>>,
}

fn spawn(args: &[&std::ffi::OsStr]) -> Result<TsProcess, InteropError> {
    let dir = ts_dir()?;
    let mut child = Command::new(node())
        .current_dir(&dir)
        .arg("src/conformance/interop/main.ts")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| InteropError::io("start node (the TS endpoint)", &e))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| InteropError::Child("no stdout pipe".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| InteropError::Child("no stderr pipe".into()))?;
    let (tx, lines) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = std::thread::spawn(move || {
        let mut s = String::new();
        // A read error ends the capture; what was read is kept for the diagnostic.
        let _ = stderr.read_to_string(&mut s);
        s
    });
    Ok(TsProcess {
        child,
        lines,
        stderr: Some(stderr),
    })
}

/// Starts a TS server on 127.0.0.1 (any port) and waits for its listening line.
///
/// # Errors
/// [`InteropError`] when node cannot start or never reports its address.
pub fn spawn_server(
    key_file: &Path,
    public_address_hex: &str,
    log: &Path,
) -> Result<(TsProcess, SocketAddr), InteropError> {
    let mut p = spawn(&[
        "server".as_ref(),
        "--bind".as_ref(),
        "127.0.0.1:0".as_ref(),
        "--key-file".as_ref(),
        key_file.as_os_str(),
        "--public-address".as_ref(),
        public_address_hex.as_ref(),
        "--log".as_ref(),
        log.as_os_str(),
    ])?;
    match p.lines.recv_timeout(Duration::from_secs(60)) {
        Ok(line) => {
            let obj = json::parse(&line)?;
            let addr: SocketAddr = obj
                .str("listening")?
                .parse()
                .map_err(|_| InteropError::Child(format!("listening on {line}")))?;
            Ok((p, addr))
        }
        Err(_) => {
            let detail = p.kill_and_stderr();
            Err(InteropError::Child(format!(
                "the TS server never reported its address: {detail}"
            )))
        }
    }
}

/// Starts a TS client of the server (or relay) at `server`.
///
/// # Errors
/// [`InteropError`] when node cannot start.
pub fn spawn_client(
    server: SocketAddr,
    token_file: &Path,
    log: &Path,
) -> Result<TsProcess, InteropError> {
    let server = server.to_string();
    spawn(&[
        "client".as_ref(),
        "--bind".as_ref(),
        "127.0.0.1".as_ref(),
        "--server".as_ref(),
        server.as_ref(),
        "--token-file".as_ref(),
        token_file.as_os_str(),
        "--log".as_ref(),
        log.as_os_str(),
    ])
}

impl Drop for TsProcess {
    /// A TS endpoint never outlives the harness's handle on it: a run that ends early
    /// (an error, a panic) kills it rather than leave it running until its own timeout.
    fn drop(&mut self) {
        // Killing an exited child fails harmlessly; the wait reaps it either way.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl TsProcess {
    fn kill_and_stderr(&mut self) -> String {
        // The child may have exited already; either way it is reaped below.
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stderr
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    }

    /// Waits for the result line and the exit, up to `timeout`; a child still running then
    /// is killed and fails the run as [`Failure::Deadline`].
    ///
    /// # Errors
    /// [`InteropError::Child`] for a usage exit (2) or a crash with no result line.
    pub fn wait(mut self, timeout: Duration) -> Result<Outcome, InteropError> {
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or(InteropError::Clock)?;
        let mut result = None;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self
                .lines
                .recv_timeout(left.min(Duration::from_millis(200)))
            {
                Ok(line) => {
                    if let Ok(obj) = json::parse(&line)
                        && obj.get("result").is_some()
                    {
                        result = Some(obj);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if Instant::now() >= until {
                let detail = self.kill_and_stderr();
                return Ok(Outcome::Fail {
                    code: Failure::Deadline,
                    detail: format!(
                        "the TS endpoint was still running after {timeout:?}; killed. {detail}"
                    ),
                });
            }
        }
        let status = self
            .child
            .wait()
            .map_err(|e| InteropError::io("wait for node", &e))?;
        let stderr = self
            .stderr
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if status.code() == Some(2) {
            return Err(InteropError::Child(format!(
                "usage error: {}",
                stderr.trim()
            )));
        }
        let Some(obj) = result else {
            return Ok(Outcome::Fail {
                code: Failure::NoResult,
                detail: format!("exit {status}; stderr: {}", stderr.trim()),
            });
        };
        Ok(outcome_of(&obj, status.code()))
    }
}

/// A TS result line as an [`Outcome`].
fn outcome_of(obj: &json::Object, code: Option<i32>) -> Outcome {
    match (obj.str("result"), code) {
        (Ok("pass"), Some(0)) => {
            let mut counters = Vec::new();
            for key in [
                "echoesChecked",
                "unreliableSent",
                "unreliableBackpressure",
                "reliableEchoed",
                "unreliableReceived",
                "postAuthLimited",
            ] {
                if let Some(Value::Num(n)) = obj.get(key)
                    && let Ok(v) = n.parse::<u64>()
                {
                    counters.push((key.to_owned(), v));
                }
            }
            Outcome::Pass(counters)
        }
        (Ok("fail"), _) => {
            let name = obj.str("code").unwrap_or("");
            Outcome::Fail {
                code: Failure::from_name(name).unwrap_or(Failure::NoResult),
                detail: format!("{name}: {}", obj.str("detail").unwrap_or("")),
            }
        }
        _ => Outcome::Fail {
            code: Failure::NoResult,
            detail: format!(
                "a result line that is neither a pass with exit 0 nor a fail (exit {code:?})"
            ),
        },
    }
}
