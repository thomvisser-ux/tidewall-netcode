//! The TS oracle client (CONTRACTS.md C9 › Oracle): one persistent Node process, framed
//! over its stdin and stdout. Request `u32le n | u8 target | payload[n − 1]`; response
//! `u32le n | u8 verdict | output[n − 1]`.

use core::fmt;
use std::ffi::OsString;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use netcore_proto::base::ErrorCode;

use crate::target::{Class, Harness, Verdict};

/// The longest response the client reads: far above any output a target's domain can
/// produce, so a hostile or broken length cannot make it allocate without bound.
pub const MAX_RESPONSE: u32 = 64 << 20;

/// The environment variable naming the Node binary (`node` on the `PATH` unless set).
pub const NODE_ENV: &str = "NETCORE_NODE";

/// An oracle failure. Every one fails the run.
#[derive(Debug)]
pub enum OracleError {
    /// The process could not be started.
    Spawn(std::io::Error),
    /// Writing a request or reading a response failed, or the process exited.
    Io(std::io::Error),
    /// A request longer than a u32 frame length.
    RequestTooLarge,
    /// A response frame with n = 0, which has no verdict byte.
    EmptyResponse,
    /// A response frame over [`MAX_RESPONSE`].
    ResponseTooLarge(u32),
    /// A verdict byte other than 0, 1 or 2.
    UnknownVerdict(u8),
}

impl ErrorCode for OracleError {
    fn code(&self) -> u16 {
        match self {
            Self::Spawn(_) => 0x2130,
            Self::Io(_) => 0x2131,
            Self::RequestTooLarge => 0x2132,
            Self::EmptyResponse => 0x2133,
            Self::ResponseTooLarge(_) => 0x2134,
            Self::UnknownVerdict(_) => 0x2135,
        }
    }
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "the oracle process could not start: {e}"),
            Self::Io(e) => write!(f, "oracle I/O failed (did it exit?): {e}"),
            Self::RequestTooLarge => f.write_str("a request too long for a u32 frame"),
            Self::EmptyResponse => f.write_str("a response frame with n = 0"),
            Self::ResponseTooLarge(n) => write!(f, "a response frame of {n} bytes"),
            Self::UnknownVerdict(v) => write!(f, "an unknown verdict byte 0x{v:02X}"),
        }
    }
}

impl std::error::Error for OracleError {}

/// How to start the oracle: a Node binary and the oracle's entry script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleCommand {
    /// The Node binary.
    pub node: OsString,
    /// `ts/src/conformance/oracle/main.ts`.
    pub script: PathBuf,
    /// The harness it serves.
    pub harness: Harness,
}

impl OracleCommand {
    /// The oracle of the repository at `repo_root`, run by [`NODE_ENV`] or `node`, serving
    /// `harness`.
    #[must_use]
    pub fn in_repo(repo_root: &Path, harness: Harness) -> Self {
        Self {
            node: std::env::var_os(NODE_ENV).unwrap_or_else(|| OsString::from("node")),
            script: repo_root.join("ts/src/conformance/oracle/main.ts"),
            harness,
        }
    }
}

/// A running oracle process.
pub struct Oracle {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
}

impl fmt::Debug for Oracle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oracle")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl Oracle {
    /// Starts the oracle. Its stderr is inherited, so its diagnostics reach the log.
    ///
    /// # Errors
    /// [`OracleError::Spawn`].
    pub fn spawn(cmd: &OracleCommand) -> Result<Self, OracleError> {
        let mut child = Command::new(&cmd.node)
            .arg(&cmd.script)
            .args(cmd.harness.args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(OracleError::Spawn)?;
        let missing = || OracleError::Spawn(std::io::Error::other("a pipe was not opened"));
        let stdin = child.stdin.take().ok_or_else(missing)?;
        let stdout = child.stdout.take().ok_or_else(missing)?;
        Ok(Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
        })
    }

    /// Sends one request and reads its response.
    ///
    /// # Errors
    /// [`OracleError`]; the oracle is then unusable.
    pub fn query(&mut self, target: u8, payload: &[u8]) -> Result<Verdict, OracleError> {
        let n = payload
            .len()
            .checked_add(1)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(OracleError::RequestTooLarge)?;
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| OracleError::Io(std::io::Error::other("stdin closed")))?;
        stdin
            .write_all(&n.to_le_bytes())
            .and_then(|()| stdin.write_all(&[target]))
            .and_then(|()| stdin.write_all(payload))
            .and_then(|()| stdin.flush())
            .map_err(OracleError::Io)?;
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).map_err(OracleError::Io)?;
        let n = u32::from_le_bytes(len);
        if n == 0 {
            return Err(OracleError::EmptyResponse);
        }
        if n > MAX_RESPONSE {
            return Err(OracleError::ResponseTooLarge(n));
        }
        let n = usize::try_from(n).map_err(|_| OracleError::ResponseTooLarge(n))?;
        let mut frame = vec![0u8; n];
        self.stdout
            .read_exact(&mut frame)
            .map_err(OracleError::Io)?;
        let (verdict, output) = frame.split_first().ok_or(OracleError::EmptyResponse)?;
        let class = Class::from_byte(*verdict).ok_or(OracleError::UnknownVerdict(*verdict))?;
        Ok(Verdict {
            class,
            output: output.to_vec(),
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        // Closing stdin ends the oracle (it exits 0 on a frame boundary); wait for it so no
        // process outlives the run. A failure here has nobody left to report to.
        drop(self.stdin.take());
        if self.child.wait().is_err() {
            let _ = self.child.kill();
        }
    }
}
