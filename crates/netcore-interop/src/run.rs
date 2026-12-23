//! One interop run (CONTRACTS.md C10): a pair of implementations, on the clean or the
//! impaired leg, with the negative cases, the relay, and the verdict.
//!
//! **Sequence.** The test token key goes into a temp file, which the server reads (C10:
//! test keys travel through a temp file and are never printed). The server starts; the
//! negative cases run against it; the client token is issued into a second temp file, which
//! the relay reads for the traffic keys and the client for its token; the relay starts
//! between them; the client runs the transcript. The run passes when both endpoints pass,
//! the relay found no S1–S6 violation, and the negative cases drew exactly the replies
//! and dispositions they should.
//!
//! The clean leg runs through the same relay with no impairment, so S1–S6 are asserted on
//! it too (decided).

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use netcore_proto::token::ClientToken;
use netcore_proto::wire::{KEY_LEN, Key};

use crate::calllog::{FileSink, read_lines};
use crate::clock::Clock;
use crate::decide::Impairment;
use crate::driver::{ClientCore, LoopCounters, Outcome, ServerCore, ServerOptions, run_live};
use crate::error::{Failure, InteropError};
use crate::json;
use crate::negative::{self, NegativeReport};
use crate::rand::RunEntropy;
use crate::relay::{RelayConfig, RelayHandle, RelayReport};
use crate::transcript::{DEADLINE_US, PROTOCOL_ID};
use crate::ts::{self, TsProcess};

/// The server's configured public address (opaque bytes, PROTOCOL §Connect token).
pub const PUBLIC_ADDRESS: &[u8] = b"netcore-interop:server";
/// The transcript client's clientId.
pub const CLIENT_ID: u32 = 7;

/// An implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impl {
    /// netcore-proto, driven in this process.
    Rust,
    /// The TS reference, as a node child process.
    Ts,
}

impl Impl {
    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Ts => "ts",
        }
    }
}

/// A client and a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// The client's implementation.
    pub client: Impl,
    /// The server's.
    pub server: Impl,
}

impl Pair {
    /// C10's pairs: TS↔Rust in both directions, and Rust↔Rust.
    pub const C10: [Self; 3] = [
        Self {
            client: Impl::Rust,
            server: Impl::Rust,
        },
        Self {
            client: Impl::Ts,
            server: Impl::Rust,
        },
        Self {
            client: Impl::Rust,
            server: Impl::Ts,
        },
    ];

    /// `<client>-<server>`.
    #[must_use]
    pub fn name(self) -> String {
        format!("{}-{}", self.client.name(), self.server.name())
    }

    /// The pair named `<client>-<server>`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::C10
            .into_iter()
            .chain([Self {
                client: Impl::Ts,
                server: Impl::Ts,
            }])
            .find(|p| p.name() == name)
    }
}

/// The link conditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    /// No impairment.
    Clean,
    /// C10's impairment, seeded.
    Impaired {
        /// The relay's seed.
        seed: u64,
    },
}

impl Leg {
    /// Its name.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Clean => "clean".into(),
            Self::Impaired { seed } => format!("impaired(seed {seed})"),
        }
    }
}

/// One run's options.
#[derive(Clone, Debug)]
pub struct RunOptions {
    /// The pair.
    pub pair: Pair,
    /// The leg.
    pub leg: Leg,
    /// The run's directory: key and token files, call logs, the relay log.
    pub dir: PathBuf,
    /// The Rust server's options (ignored for a TS server).
    pub server: ServerOptions,
}

/// One run's result.
#[derive(Debug)]
pub struct RunReport {
    /// The options it ran with.
    pub pair: Pair,
    /// The leg.
    pub leg: Leg,
    /// The client's outcome.
    pub client: Outcome,
    /// The server's outcome.
    pub server: Outcome,
    /// The negative cases.
    pub negative: NegativeReport,
    /// Problems the negative cases' log check found.
    pub negative_problems: Vec<String>,
    /// The relay's report.
    pub relay: RelayReport,
    /// From the client's `Connected` to its Disconnect, when it got that far, µs.
    pub connected_to_disconnect_us: Option<u64>,
    /// The whole run's wall time.
    pub wall: Duration,
    /// The run's directory.
    pub dir: PathBuf,
}

impl RunReport {
    /// Every C10 failure the run showed: the endpoints', the relay's, the negative cases'.
    #[must_use]
    pub fn failures(&self) -> Vec<(Failure, String)> {
        let mut out = Vec::new();
        for (who, o) in [("client", &self.client), ("server", &self.server)] {
            if let Outcome::Fail { code, detail } = o {
                out.push((*code, format!("{who}: {detail}")));
            }
        }
        for (code, dir, detail) in &self.relay.violations {
            out.push((*code, format!("relay {}: {detail}", dir.name())));
        }
        if self.relay.violation_count > self.relay.violations.len() as u64
            && let Some((code, _, _)) = self.relay.violations.first()
        {
            out.push((
                *code,
                format!(
                    "relay: {} violations in all, the first kept above",
                    self.relay.violation_count
                ),
            ));
        }
        for p in &self.negative_problems {
            out.push((Failure::NegativeCase, p.clone()));
        }
        if let Some(us) = self.connected_to_disconnect_us
            && us > DEADLINE_US
        {
            out.push((
                Failure::Deadline,
                format!("Connected to Disconnect took {us} us"),
            ));
        }
        out
    }

    /// Whether it passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// One line for a matrix report.
    #[must_use]
    pub fn line(&self) -> String {
        let c = self.relay.counts;
        let blackout = self.relay.blackout.map_or_else(
            || "none".to_owned(),
            |b| format!("{}..{} us (fragment {})", b.start_us, b.end_us, b.fragment),
        );
        format!(
            "{} {} {}: wall {:.1} s, connected->disconnect {}, relay {} received / {} forwarded / {} lost / {} blacked out / {} duplicated, blackout {}, implausible-range copies c2s/s2c {}/{}, deadline 135 s",
            if self.passed() { "PASS" } else { "FAIL" },
            self.pair.name(),
            self.leg.name(),
            self.wall.as_secs_f64(),
            self.connected_to_disconnect_us.map_or_else(
                || "n/a".to_owned(),
                |us| format!("{:.1} s", us as f64 / 1e6)
            ),
            c.received,
            c.forwarded,
            c.lost,
            c.blacked_out,
            c.duplicated,
            blackout,
            c.implausible_forwarded[0],
            c.implausible_forwarded[1],
        )
    }
}

/// A server or client in flight.
enum Running {
    Rust(JoinHandle<Result<(Outcome, LoopCounters), InteropError>>),
    Ts(TsProcess),
}

/// Writes a file only this user can read where the OS allows (it holds test keys).
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), InteropError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(path)
        .map_err(|e| InteropError::io("create a test key file", &e))?;
    std::io::Write::write_all(&mut f, bytes)
        .map_err(|e| InteropError::io("write a test key file", &e))
}

/// Reads the token key file.
///
/// # Errors
/// [`InteropError`] when it cannot be read or is not 32 bytes.
pub fn read_key(path: &Path) -> Result<Key, InteropError> {
    let bytes = fs::read(path).map_err(|e| InteropError::io("read the key file", &e))?;
    let arr: &[u8; KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| InteropError::Usage("the key file does not hold 32 bytes".into()))?;
    Ok(Key::from_array_ref(arr))
}

/// Reads the client token file.
///
/// # Errors
/// [`InteropError`] when it cannot be read or decoded.
pub fn read_token(path: &Path) -> Result<ClientToken, InteropError> {
    let bytes = fs::read(path).map_err(|e| InteropError::io("read the token file", &e))?;
    Ok(ClientToken::decode(&bytes, PROTOCOL_ID)?)
}

fn start_rust_server(
    key_file: PathBuf,
    log: PathBuf,
    options: ServerOptions,
    stop: Arc<AtomicBool>,
) -> Result<(Running, SocketAddr), InteropError> {
    let socket =
        UdpSocket::bind("127.0.0.1:0").map_err(|e| InteropError::io("bind the Rust server", &e))?;
    let addr = socket
        .local_addr()
        .map_err(|e| InteropError::io("read the Rust server's address", &e))?;
    let handle = std::thread::Builder::new()
        .name("rust-server".into())
        .spawn(move || {
            let clock = Clock::start();
            let key = read_key(&key_file)?;
            let mut policy = RunEntropy::new();
            let mut core = ServerCore::new(
                key,
                PUBLIC_ADDRESS,
                addr,
                clock.now()?,
                &mut policy,
                options,
                FileSink::create(&log)?,
            )?;
            let mut entropy = RunEntropy::new();
            let r = run_live(&socket, &clock, &mut core, &mut entropy, &stop);
            core.sink_mut().flush()?;
            r
        })
        .map_err(|e| InteropError::io("start the Rust server thread", &e))?;
    Ok((Running::Rust(handle), addr))
}

fn start_rust_client(
    token_file: PathBuf,
    server: SocketAddr,
    log: PathBuf,
    stop: Arc<AtomicBool>,
) -> Result<Running, InteropError> {
    let socket =
        UdpSocket::bind("127.0.0.1:0").map_err(|e| InteropError::io("bind the Rust client", &e))?;
    let local = socket
        .local_addr()
        .map_err(|e| InteropError::io("read the Rust client's address", &e))?;
    let handle = std::thread::Builder::new()
        .name("rust-client".into())
        .spawn(move || {
            let clock = Clock::start();
            let token = read_token(&token_file)?;
            let mut core =
                ClientCore::new(token, local, server, clock.now()?, FileSink::create(&log)?)?;
            let mut entropy = RunEntropy::new();
            let r = run_live(&socket, &clock, &mut core, &mut entropy, &stop);
            core.sink_mut().flush()?;
            r
        })
        .map_err(|e| InteropError::io("start the Rust client thread", &e))?;
    Ok(Running::Rust(handle))
}

/// How long the harness waits for a client: the deadline plus a minute.
const CLIENT_WAIT: Duration = Duration::from_micros(DEADLINE_US + 60_000_000);
/// How long it waits for the server after the client ended: its inactivity timeout (5 s)
/// closes it if no Disconnect came, so this is generous.
const SERVER_WAIT: Duration = Duration::from_secs(30);

fn wait(running: Running, timeout: Duration, stop: &AtomicBool) -> Result<Outcome, InteropError> {
    match running {
        Running::Ts(p) => p.wait(timeout),
        Running::Rust(h) => {
            let until = Instant::now()
                .checked_add(timeout)
                .ok_or(InteropError::Clock)?;
            while !h.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            // Past the wait, the loop is told to stop and returns a Deadline failure.
            stop.store(true, Ordering::Release);
            let (outcome, _) = h
                .join()
                .map_err(|_| InteropError::Child("a Rust endpoint thread panicked".into()))??;
            Ok(outcome)
        }
    }
}

/// Runs one pair on one leg.
///
/// # Errors
/// [`InteropError`] when the harness itself cannot run (a socket, a file, node); a C10
/// failure is in the report instead.
pub fn run(options: &RunOptions) -> Result<RunReport, InteropError> {
    let started = Instant::now();
    let dir = &options.dir;
    fs::create_dir_all(dir).map_err(|e| InteropError::io("create the run directory", &e))?;
    let key_file = dir.join("token.key");
    let token_file = dir.join("client.token");
    let server_log = dir.join("server.jsonl");
    let client_log = dir.join("client.jsonl");
    let relay_log = dir.join("relay.jsonl");
    let mut entropy = RunEntropy::new();

    // The token key, through a temp file only (C10).
    let key =
        Key::generate(&mut entropy).map_err(|e| InteropError::Usage(format!("entropy: {e}")))?;
    write_secret(&key_file, key.as_bytes())?;

    let server_stop = Arc::new(AtomicBool::new(false));
    let (server, server_addr) = match options.pair.server {
        Impl::Rust => start_rust_server(
            key_file.clone(),
            server_log.clone(),
            options.server,
            Arc::clone(&server_stop),
        )?,
        Impl::Ts => {
            let (p, addr) =
                ts::spawn_server(&key_file, &json::to_hex(PUBLIC_ADDRESS), &server_log)?;
            (Running::Ts(p), addr)
        }
    };

    let negative = negative::run(server_addr, &key, PUBLIC_ADDRESS, &mut entropy)?;

    // The client token, through a temp file; the relay reads the traffic keys from it.
    let token = negative::issue_token(&mut entropy, &key, PUBLIC_ADDRESS, CLIENT_ID)?;
    drop(key);
    let mut encoded = vec![0u8; token.encoded_len()];
    let n = token
        .encode(&mut encoded)
        .map_err(|e| InteropError::Wire(e.into()))?;
    encoded.truncate(n);
    write_secret(&token_file, &encoded)?;
    drop(token);
    encoded.fill(0);
    let relay_token = read_token(&token_file)?;
    let (seed, impairment) = match options.leg {
        Leg::Clean => (0, Impairment::NONE),
        Leg::Impaired { seed } => (seed, Impairment::C10),
    };
    let relay = RelayHandle::spawn(RelayConfig {
        seed,
        impairment,
        server: server_addr,
        c2s_key: relay_token.c2s_key().clone(),
        s2c_key: relay_token.s2c_key().clone(),
        log: relay_log,
    })?;
    drop(relay_token);

    let client_stop = Arc::new(AtomicBool::new(false));
    let client = match options.pair.client {
        Impl::Rust => start_rust_client(
            token_file.clone(),
            relay.client_facing(),
            client_log.clone(),
            Arc::clone(&client_stop),
        )?,
        Impl::Ts => Running::Ts(ts::spawn_client(
            relay.client_facing(),
            &token_file,
            &client_log,
        )?),
    };
    let client = wait(client, CLIENT_WAIT, &client_stop)?;
    let server = wait(server, SERVER_WAIT, &server_stop)?;
    let relay = relay.finish(client.passed() && server.passed())?;
    let negative_problems = negative::check_server_log(&server_log, &negative)?;
    let connected_to_disconnect_us = match options.pair.client {
        Impl::Rust => client.counter("connected_to_disconnect_us"),
        Impl::Ts => ts_connected_to_disconnect(&client_log)?,
    };
    Ok(RunReport {
        pair: options.pair,
        leg: options.leg,
        client,
        server,
        negative,
        negative_problems,
        relay,
        connected_to_disconnect_us,
        wall: started.elapsed(),
        dir: dir.clone(),
    })
}

/// The TS client's Connected → Disconnect time, from its call log (`now` is ms).
fn ts_connected_to_disconnect(log: &Path) -> Result<Option<u64>, InteropError> {
    let mut connected = None;
    for line in read_lines(log)? {
        let obj = json::parse(&line)?;
        let now = || -> Option<f64> {
            match obj.get("now") {
                Some(json::Value::Num(n)) => n.parse().ok(),
                _ => None,
            }
        };
        match (obj.str("call"), obj.str("event")) {
            (Ok("event"), Ok("connected")) => connected = now(),
            (Ok("disconnect"), _) => {
                return Ok(connected.zip(now()).map(|(c, d)| ((d - c) * 1000.0) as u64));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Removes a passed run's directory (its logs and test-key files).
///
/// # Errors
/// [`InteropError::Io`].
pub fn remove_run_dir(dir: &Path) -> Result<(), InteropError> {
    fs::remove_dir_all(dir).map_err(|e| InteropError::io("remove a run directory", &e))
}

/// A fresh run directory under `base`.
#[must_use]
pub fn run_dir(base: &Path, pair: Pair, leg: Leg) -> PathBuf {
    let tag = match leg {
        Leg::Clean => "clean".to_owned(),
        Leg::Impaired { seed } => format!("impaired-{seed}"),
    };
    base.join(format!(
        "{}-{tag}-{:016x}",
        pair.name(),
        crate::rand::fresh_seed()
    ))
}
