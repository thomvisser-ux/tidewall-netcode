//! The Rust drivers' call log (CONTRACTS.md C10 › Logs): every endpoint call in order, with
//! its inputs, as JSON lines, so a failing run replays through the sans-IO endpoints.
//!
//! A live driver writes the log through [`FileSink`]. A replay re-executes the same driver
//! core over the log's inputs and checks, through [`VerifySink`], that it writes the very
//! same lines: the outputs (dispositions, transmits, events, deliveries, the result) then
//! reproduce, and so does the verdict.
//!
//! **Lines** (`call`, then `seq`, a per-log counter):
//! - inputs: `start` (role, addresses, the fixed configuration, the first `now_us`);
//!   `step` (`now_us`: the driver's timers, application and transmit pass);
//!   `handle_datagram` (`now_us`, `unix_ms` on the server, `from`, `len`, `hex`: the whole
//!   datagram, sealed as received, and `relay`: null, because nothing on a datagram names the
//!   relay decision that delivered it — `fnv` joins it to the relay log);
//! - outputs: `entropy` (a protocol draw, `hex`: counter starts and challenges, never keys),
//!   `disposition`, `handle_timeout`, `poll_transmit` (`to`, `len`, `type`, `fnv`), `send`
//!   (an application submission: `reliable`, `index`, `len`, `outcome`), `disconnect`,
//!   `event`, `deliver`, `fault`, and `result`, the last line.
//!
//! No line carries a token key, a traffic key or a token plaintext: datagrams are sealed,
//! and the keys stay in the temp files the run was given (C10).

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::error::InteropError;

/// Where a driver core writes its log lines.
pub trait Sink {
    /// Takes one line (no newline).
    ///
    /// # Errors
    /// [`InteropError`] when the line cannot be written, or (replay) differs from the log.
    fn line(&mut self, line: String) -> Result<(), InteropError>;
}

/// A log file, buffered.
#[derive(Debug)]
pub struct FileSink {
    out: BufWriter<File>,
}

impl FileSink {
    /// Creates (truncates) the file at `path`.
    ///
    /// # Errors
    /// [`InteropError::Io`].
    pub fn create(path: &Path) -> Result<Self, InteropError> {
        let file = File::create(path).map_err(|e| InteropError::io("create a call log", &e))?;
        Ok(Self {
            out: BufWriter::new(file),
        })
    }

    /// Flushes the buffer.
    ///
    /// # Errors
    /// [`InteropError::Io`].
    pub fn flush(&mut self) -> Result<(), InteropError> {
        self.out
            .flush()
            .map_err(|e| InteropError::io("flush a call log", &e))
    }
}

impl Sink for FileSink {
    fn line(&mut self, line: String) -> Result<(), InteropError> {
        self.out
            .write_all(line.as_bytes())
            .and_then(|()| self.out.write_all(b"\n"))
            .map_err(|e| InteropError::io("write a call log", &e))
    }
}

/// A replay's sink: each line the re-execution writes must equal the log's next line.
#[derive(Debug)]
pub struct VerifySink {
    lines: Vec<String>,
    at: usize,
}

impl VerifySink {
    /// A sink over a log's lines.
    #[must_use]
    pub const fn new(lines: Vec<String>) -> Self {
        Self { lines, at: 0 }
    }

    /// The next line not yet matched, with its 1-based number.
    #[must_use]
    pub fn peek(&self) -> Option<(usize, &str)> {
        self.lines
            .get(self.at)
            .map(|l| (self.at.wrapping_add(1), l.as_str()))
    }

    /// The lines after the next one, for prefetching its logged entropy draws.
    #[must_use]
    pub fn following(&self) -> &[String] {
        self.lines.get(self.at.wrapping_add(1)..).unwrap_or(&[])
    }

    /// Whether every line has been matched.
    #[must_use]
    pub fn done(&self) -> bool {
        self.at >= self.lines.len()
    }
}

impl Sink for VerifySink {
    fn line(&mut self, line: String) -> Result<(), InteropError> {
        let number = self.at.wrapping_add(1);
        match self.lines.get(self.at) {
            Some(want) if *want == line => {
                self.at = number;
                Ok(())
            }
            Some(want) => Err(InteropError::ReplayDiverged {
                line: number,
                detail: format!("produced {line} where the log has {want}"),
            }),
            None => Err(InteropError::ReplayDiverged {
                line: number,
                detail: format!("produced {line} past the log's end"),
            }),
        }
    }
}

/// Reads a log file's lines.
///
/// # Errors
/// [`InteropError::Io`].
pub fn read_lines(path: &Path) -> Result<Vec<String>, InteropError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| InteropError::io("read a call log", &e))?;
    Ok(text.lines().map(str::to_owned).collect())
}
