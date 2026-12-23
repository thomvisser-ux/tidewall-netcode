//! CONTRACTS.md C12's timing harness (SPEC §5, M1 exit 6): per-iteration wall-clock times for
//! SPEC §5's per-packet workload, and for seal and open alone, with the machine record.
//!
//! Run it in release, pinned to one core, through `tools/ci/timing.sh`; it refuses a debug
//! build. Each iteration takes one `Instant` pair around exactly the measured call and records
//! the difference in a histogram of 1 ns buckets up to 1 ms (anything longer is counted, with
//! the maximum). p50, p99 and p99.9 are nearest-rank; the mean is over the exact sum.
//!
//! Workloads (each after an untimed warm-up of the same work):
//! - `decode_server`, SPEC §5's "decrypt + decode": `Server::handle_datagram` on a 1200-byte
//!   sealed Data packet carrying one unreliable message from a connected client (state gate,
//!   header, replay check, AEAD open, the reliability layer), then draining `poll_delivery`.
//!   No model decode.
//! - `decode_client`: the same on the client, for a packet from the server.
//! - `seal`: `wire::seal_packet` of a 1175-byte plaintext into a 1200-byte datagram.
//! - `open`: `wire::open_packet_in_place` of a 1200-byte datagram.
//! - `timer`: an empty timed region, the floor every other row includes.
//!
//! The decode packets are real: a client and a server handshake, then each sends the other
//! unreliable messages that it never delivers, and the captured datagrams are fed to the
//! receiver afterwards in order. Before each timed call the datagram is copied into one work
//! buffer (untimed), as a receive path finds it in a just-filled buffer.
//!
//! Output: a table on stderr and the C12 baseline record (commit, rustc, CPU, OS, power
//! plan, core pinning, and per workload p50, p99, the mean and the iteration count) as JSON,
//! on stdout or into `--out <path>`. The machine record is read after the runs, so it shows
//! a pinning the launcher applied after the process started. A missed SPEC §5 budget is
//! recorded, not an error: in M1 it is tracked, not gated.

use std::fmt::{self, Write as _};
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Instant;

use netcore_proto::conn::{
    BucketConfig, CanonicalAddr, Client, ClientConfig, ClientPhase, ConfigError, ConnError,
    RecvMeta, Reliability, SendError, Server, ServerConfig,
};
use netcore_proto::token::{IssueError, IssueParams, issue};
use netcore_proto::wire::{
    Key, MAX_DATAGRAM, MAX_PLAINTEXT, PacketType, SealedType, WireError, open_packet_in_place,
    seal_packet,
};
use netcore_proto::{Disposition, Entropy, EntropyError, SendBudget, Time, UnixMs};

/// Decode iterations: untimed, then timed. Their sum stays below S2's 2¹⁵ sends, because the
/// sender never hears an acknowledgement while the packets are captured.
const DECODE_WARM: usize = 2_000;
const DECODE_TIMED: usize = 25_000;
/// Seal and open iterations: untimed, then timed.
const WIRE_WARM: usize = 10_000;
const WIRE_TIMED: usize = 100_000;
/// Distinct sealed datagrams the open workload cycles through.
const OPEN_POOL: usize = 1024;
/// Histogram range: 1 ns buckets below this.
const HIST_NS: usize = 1_000_000;
/// SPEC §5: decrypt + decode, p99 ≤ 2 µs on the reference host (tracked, not gated).
const DECODE_BUDGET_P99_NS: u64 = 2_000;
/// The unreliable payload that fills a 1200-byte datagram: 1175 plaintext bytes less the
/// 8-byte reliability header, the kind byte and a 2-byte varint length.
const PAYLOAD: usize = MAX_PLAINTEXT - 8 - 1 - 2;
/// Messages queued per flush while capturing: under the 64 KiB unreliable-queue default.
const PER_FLUSH: usize = 50;
const FLUSH_US: u64 = 5_000;
const PID: u32 = 0x4d50_0c12;
const PUBLIC: &[u8] = b"timing.test:40000";
const UNIX0_MS: u64 = 1_700_000_000_000;

/// Why a run stopped. Every predictable failure is one of these; none is retried.
#[derive(Debug)]
enum Failure {
    /// The binary was built without optimisations.
    DebugBuild,
    /// The arguments are not `[--out <path>]`.
    Usage,
    /// The record could not be written.
    Write(std::io::Error),
    Config(ConfigError),
    Issue(IssueError),
    Conn(ConnError),
    Send(SendError),
    Wire(WireError),
    /// The handshake did not complete within its iteration bound.
    Handshake,
    /// Capturing produced a Data datagram of another size than 1200 bytes.
    DatagramSize(usize),
    /// Capturing stalled before it had every packet it needs.
    CaptureStalled {
        have: usize,
    },
    /// A captured packet was not accepted when replayed.
    NotAccepted {
        workload: &'static str,
        index: usize,
        disposition: Disposition,
    },
    /// A replayed packet did not deliver exactly one unreliable message.
    Deliveries {
        workload: &'static str,
        index: usize,
        count: usize,
    },
    /// A virtual time or an iteration counter overflowed.
    Overflow,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DebugBuild => write!(f, "refusing a debug build: run with --release"),
            Self::Usage => write!(f, "usage: c12_timing [--out <path>]"),
            Self::Write(e) => write!(f, "writing the record: {e}"),
            Self::Config(e) => write!(f, "endpoint configuration: {e:?}"),
            Self::Issue(e) => write!(f, "token issue: {e:?}"),
            Self::Conn(e) => write!(f, "connection call: {e:?}"),
            Self::Send(e) => write!(f, "send: {e:?}"),
            Self::Wire(e) => write!(f, "wire: {e:?}"),
            Self::Handshake => write!(f, "the handshake did not complete"),
            Self::DatagramSize(n) => write!(f, "a captured Data datagram is {n} bytes, not 1200"),
            Self::CaptureStalled { have } => write!(f, "capture stalled at {have} packets"),
            Self::NotAccepted {
                workload,
                index,
                disposition,
            } => write!(f, "{workload}: packet {index} was {disposition:?}"),
            Self::Deliveries {
                workload,
                index,
                count,
            } => write!(f, "{workload}: packet {index} delivered {count} messages"),
            Self::Overflow => write!(f, "virtual time or a counter overflowed"),
        }
    }
}

impl From<ConfigError> for Failure {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}
impl From<IssueError> for Failure {
    fn from(e: IssueError) -> Self {
        Self::Issue(e)
    }
}
impl From<ConnError> for Failure {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}
impl From<SendError> for Failure {
    fn from(e: SendError) -> Self {
        Self::Send(e)
    }
}
impl From<WireError> for Failure {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

/// splitmix64, as an endless entropy stream for the endpoints and the token.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Entropy for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            *b = self.next().to_le_bytes()[0];
        }
        Ok(())
    }
}

/// Per-iteration times in 1 ns buckets, with the exact sum for the mean.
struct Histogram {
    counts: Vec<u32>,
    over: u64,
    n: u64,
    sum_ns: u128,
    max_ns: u128,
}

impl Histogram {
    fn new() -> Self {
        Self {
            counts: vec![0; HIST_NS],
            over: 0,
            n: 0,
            sum_ns: 0,
            max_ns: 0,
        }
    }

    fn record(&mut self, ns: u128) {
        self.n += 1;
        self.sum_ns += ns;
        self.max_ns = self.max_ns.max(ns);
        match usize::try_from(ns)
            .ok()
            .and_then(|i| self.counts.get_mut(i))
        {
            Some(c) => *c += 1,
            None => self.over += 1,
        }
    }

    /// The nearest-rank `per_mille`/1000 quantile, or `None` when it lies beyond the range.
    fn quantile(&self, per_mille: u64) -> Option<u64> {
        let rank = (self.n * per_mille).div_ceil(1000).max(1);
        let mut seen = 0u64;
        for (ns, c) in self.counts.iter().enumerate() {
            seen += u64::from(*c);
            if seen >= rank {
                return u64::try_from(ns).ok();
            }
        }
        None
    }

    fn mean_ns(&self) -> f64 {
        if self.n == 0 {
            return 0.0;
        }
        // Exact enough for a report: the sum stays far below 2⁵³ ns.
        self.sum_ns as f64 / self.n as f64
    }
}

/// Times exactly `f`, one `Instant` pair, into `hist`.
fn timed<R>(hist: &mut Histogram, f: impl FnOnce() -> R) -> R {
    let t0 = Instant::now();
    let r = f();
    let t1 = Instant::now();
    hist.record(t1.duration_since(t0).as_nanos());
    r
}

struct Row {
    name: &'static str,
    hist: Histogram,
    /// SPEC §5's p99 budget, where it sets one.
    budget_p99_ns: Option<u64>,
}

fn addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> CanonicalAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)).into()
}

/// A connected pair, and the Data packets each side sent the other without delivery.
struct Captured {
    server: Server<CanonicalAddr>,
    client: Client<CanonicalAddr>,
    server_addr: CanonicalAddr,
    client_addr: CanonicalAddr,
    /// The datagrams client → server, and server → client.
    c2s: Vec<[u8; MAX_DATAGRAM]>,
    s2c: Vec<[u8; MAX_DATAGRAM]>,
    /// The last `now` either endpoint saw. Replay uses it for every packet: an endpoint
    /// refuses a `now` below one it has seen (C2), and the capture took under 5 s, so no
    /// inactivity deadline has passed.
    end: Time,
}

/// An unlimited per-call egress allowance (C7; the only value M1 uses).
fn budget() -> SendBudget {
    SendBudget::UNLIMITED
}

fn unix_at(now: Time) -> UnixMs {
    UnixMs::from_millis(UNIX0_MS + now.as_micros() / 1000)
}

fn capture(need: usize) -> Result<Captured, Failure> {
    let mut rng = Rng(0x7131_0c12);
    let key = Key::from_bytes([0x5A; 32]);
    let mut scfg = ServerConfig::new(Key::from_bytes([0x5A; 32]), PUBLIC, PID);
    // The timed server is the production one, except that its post-authentication rate
    // limit must not bind: the workload is one accepted packet, not a throttled one.
    scfg.policy.post_auth = BucketConfig::new(NonZeroU32::MAX, NonZeroU32::MAX);
    let mut server = Server::new(scfg, &mut Rng(rng.next()), Time::ZERO)?;
    let params = IssueParams {
        protocol_id: PID,
        client_id: 7,
        expires_at: u32::try_from(UNIX0_MS / 1000 + 30).map_err(|_| Failure::Overflow)?,
        address: PUBLIC,
        user_data: b"c12",
    };
    let token = issue(
        &mut Rng(rng.next()),
        &key,
        &params,
        UnixMs::from_millis(UNIX0_MS),
        30_000,
    )?;
    let server_addr = addr(192, 0, 2, 1, 40000);
    let client_addr = addr(198, 51, 100, 7, 5000);
    let mut client = Client::new(ClientConfig::new(token, server_addr), Time::ZERO)?;
    let mut server_entropy = Rng(rng.next());
    let mut client_entropy = Rng(rng.next());
    let mut out = [0u8; MAX_DATAGRAM];
    let mut now = Time::ZERO;

    // The handshake, every datagram delivered at once.
    let mut quiet = false;
    for _ in 0..64 {
        let mut moved = false;
        while let Some(t) = client.poll_transmit(now, &mut budget(), &mut out)? {
            moved = true;
            let buf = out.get_mut(..t.len).ok_or(Failure::DatagramSize(t.len))?;
            server.handle_datagram(
                now,
                unix_at(now),
                RecvMeta::new(client_addr),
                buf,
                &mut server_entropy,
            )?;
        }
        while let Some(t) = server.poll_transmit(now, &mut budget(), &mut out)? {
            moved = true;
            let buf = out.get_mut(..t.len).ok_or(Failure::DatagramSize(t.len))?;
            client.handle_datagram(now, RecvMeta::new(server_addr), buf, &mut client_entropy)?;
        }
        while server.poll_event().is_some() {}
        while client.poll_event().is_some() {}
        if client.phase() == ClientPhase::Connected && !moved {
            quiet = true;
            break;
        }
        now = now
            .checked_add_micros(1_000)
            .map_err(|_| Failure::Overflow)?;
    }
    let conn = server.connections().next().ok_or(Failure::Handshake)?;
    if !quiet {
        return Err(Failure::Handshake);
    }

    // Capture: each side sends the other full-size unreliable messages, never delivered.
    let payload = [0xA5u8; PAYLOAD];
    let mut c2s = Vec::with_capacity(need);
    let mut s2c = Vec::with_capacity(need);
    while c2s.len() < need || s2c.len() < need {
        now = now
            .checked_add_micros(FLUSH_US)
            .map_err(|_| Failure::Overflow)?;
        let before = (c2s.len(), s2c.len());
        for _ in 0..PER_FLUSH {
            client.send(Reliability::Unreliable, &payload)?;
            server.send(conn, Reliability::Unreliable, &payload)?;
        }
        while let Some(t) = client.poll_transmit(now, &mut budget(), &mut out)? {
            if t.packet_type == PacketType::Data && c2s.len() < need {
                if t.len != MAX_DATAGRAM {
                    return Err(Failure::DatagramSize(t.len));
                }
                c2s.push(out);
            }
        }
        while let Some(t) = server.poll_transmit(now, &mut budget(), &mut out)? {
            if t.packet_type == PacketType::Data && s2c.len() < need {
                if t.len != MAX_DATAGRAM {
                    return Err(Failure::DatagramSize(t.len));
                }
                s2c.push(out);
            }
        }
        if (c2s.len(), s2c.len()) == before {
            return Err(Failure::CaptureStalled {
                have: c2s.len().min(s2c.len()),
            });
        }
    }
    Ok(Captured {
        server,
        client,
        server_addr,
        client_addr,
        c2s,
        s2c,
        end: now,
    })
}

/// Replays each direction's captured packets into its receiver, in order, timing all but the
/// first `DECODE_WARM`.
fn decode_rows(cap: Captured) -> Result<[Row; 2], Failure> {
    let Captured {
        mut server,
        mut client,
        server_addr,
        client_addr,
        c2s,
        s2c,
        end,
    } = cap;
    let mut work = [0u8; MAX_DATAGRAM];
    let mut entropy = Rng(1);

    let mut hist = Histogram::new();
    let mut warmup = Histogram::new();
    for (i, packet) in c2s.iter().enumerate() {
        work.copy_from_slice(&packet[..]);
        let h = if i < DECODE_WARM {
            &mut warmup
        } else {
            &mut hist
        };
        let (d, count) = timed(h, || {
            let d = server.handle_datagram(
                end,
                unix_at(end),
                RecvMeta::new(client_addr),
                &mut work,
                &mut entropy,
            );
            let mut count = 0usize;
            while let Some((_, delivery)) = server.poll_delivery() {
                black_box(delivery.bytes());
                count += 1;
            }
            (d, count)
        });
        check("decode_server", i, d?, count)?;
    }
    let server_row = Row {
        name: "decode_server",
        hist,
        budget_p99_ns: Some(DECODE_BUDGET_P99_NS),
    };

    let mut hist = Histogram::new();
    for (i, packet) in s2c.iter().enumerate() {
        work.copy_from_slice(&packet[..]);
        let h = if i < DECODE_WARM {
            &mut warmup
        } else {
            &mut hist
        };
        let (d, count) = timed(h, || {
            let d =
                client.handle_datagram(end, RecvMeta::new(server_addr), &mut work, &mut entropy);
            let mut count = 0usize;
            while let Some(delivery) = client.poll_delivery() {
                black_box(delivery.bytes());
                count += 1;
            }
            (d, count)
        });
        check("decode_client", i, d?, count)?;
    }
    let client_row = Row {
        name: "decode_client",
        hist,
        budget_p99_ns: Some(DECODE_BUDGET_P99_NS),
    };
    black_box(warmup.n);
    Ok([server_row, client_row])
}

fn check(
    workload: &'static str,
    index: usize,
    disposition: Disposition,
    count: usize,
) -> Result<(), Failure> {
    if disposition != Disposition::Accept {
        return Err(Failure::NotAccepted {
            workload,
            index,
            disposition,
        });
    }
    if count != 1 {
        return Err(Failure::Deliveries {
            workload,
            index,
            count,
        });
    }
    Ok(())
}

fn wire_rows() -> Result<[Row; 2], Failure> {
    let key = Key::from_bytes([0x33; 32]);
    let mut buf = [0x5Cu8; MAX_DATAGRAM];
    let mut seal = Histogram::new();
    let mut warmup = Histogram::new();
    for i in 0..WIRE_WARM + WIRE_TIMED {
        let counter = u64::try_from(i).map_err(|_| Failure::Overflow)?;
        let h = if i < WIRE_WARM {
            &mut warmup
        } else {
            &mut seal
        };
        let len = timed(h, || {
            seal_packet(
                SealedType::Data,
                PID,
                counter,
                &key,
                &mut buf,
                MAX_PLAINTEXT,
            )
        })?;
        if len != MAX_DATAGRAM {
            return Err(Failure::DatagramSize(len));
        }
    }

    let mut pool = Vec::with_capacity(OPEN_POOL);
    for i in 0..OPEN_POOL {
        let mut p = [0u8; MAX_DATAGRAM];
        let counter = u64::try_from(i).map_err(|_| Failure::Overflow)?;
        seal_packet(SealedType::Data, PID, counter, &key, &mut p, MAX_PLAINTEXT)?;
        pool.push(p);
    }
    let mut open = Histogram::new();
    let mut work = [0u8; MAX_DATAGRAM];
    for i in 0..WIRE_WARM + WIRE_TIMED {
        work.copy_from_slice(&pool[i % OPEN_POOL][..]);
        let h = if i < WIRE_WARM {
            &mut warmup
        } else {
            &mut open
        };
        let range = timed(h, || open_packet_in_place(&mut work, PID, &key))?;
        black_box(&work[range]);
    }
    black_box(warmup.n);
    Ok([
        Row {
            name: "seal",
            hist: seal,
            budget_p99_ns: None,
        },
        Row {
            name: "open",
            hist: open,
            budget_p99_ns: None,
        },
    ])
}

fn timer_row() -> Row {
    let mut hist = Histogram::new();
    for _ in 0..WIRE_TIMED {
        timed(&mut hist, || ());
    }
    Row {
        name: "timer",
        hist,
        budget_p99_ns: None,
    }
}

/// A command's trimmed stdout, or why there is none.
fn run(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        Ok(o) => format!("unavailable: {program} exited {}", o.status),
        Err(e) => format!("unavailable: {program}: {e}"),
    }
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn field<'a>(text: &'a str, key: &str, sep: char) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.trim_start().strip_prefix(sep))
        .map(|v| v.trim().trim_matches('"'))
}

/// The C12 machine record: (name, value) pairs.
fn machine() -> Vec<(&'static str, String)> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let git = |args: &[&str]| {
        let mut all = vec!["-C", manifest];
        all.extend_from_slice(args);
        run("git", &all)
    };
    let dirty = git(&["status", "--porcelain"]);
    let mut m = vec![
        ("commit", git(&["rev-parse", "HEAD"])),
        (
            "tree",
            if dirty.is_empty() {
                "clean".to_owned()
            } else {
                format!("modified: {}", dirty.replace('\n', "; "))
            },
        ),
        ("rustc", {
            // rustup resolves the toolchain from rust-toolchain.toml in the working directory.
            match Command::new("rustc")
                .arg("-vV")
                .current_dir(Path::new(manifest))
                .output()
            {
                Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| l.starts_with("rustc ") || l.starts_with("host:"))
                    .collect::<Vec<_>>()
                    .join("; "),
                Ok(o) => format!("unavailable: rustc exited {}", o.status),
                Err(e) => format!("unavailable: rustc: {e}"),
            }
        }),
        ("profile", "release".to_owned()),
        (
            "available_parallelism",
            std::thread::available_parallelism()
                .map_or_else(|e| format!("unavailable: {e}"), |n| n.to_string()),
        ),
    ];
    let pid = std::process::id().to_string();
    if cfg!(windows) {
        let ps = |cmd: &str| {
            run(
                "powershell",
                &["-NoProfile", "-NonInteractive", "-Command", cmd],
            )
        };
        m.push(("cpu", ps("(Get-CimInstance Win32_Processor).Name")));
        m.push((
            "os",
            ps("$o = Get-CimInstance Win32_OperatingSystem; $o.Caption + ' ' + $o.Version"),
        ));
        m.push(("power_plan", run("powercfg", &["/getactivescheme"])));
        m.push((
            "core_pinning",
            ps(&format!(
                "$p = Get-Process -Id {pid}; 'affinity mask 0x' + ([int64]$p.ProcessorAffinity).ToString('X') + ', priority ' + $p.PriorityClass"
            )),
        ));
    } else {
        let cpuinfo = read("/proc/cpuinfo").unwrap_or_default();
        m.push((
            "cpu",
            field(&cpuinfo, "model name", ':')
                .map_or_else(|| "unavailable: /proc/cpuinfo".to_owned(), str::to_owned),
        ));
        let release = read("/etc/os-release").unwrap_or_default();
        let version = read("/proc/version").unwrap_or_default();
        let wsl = if version.to_lowercase().contains("microsoft") {
            " (WSL2 guest)"
        } else {
            ""
        };
        m.push((
            "os",
            format!(
                "{}, kernel {}{wsl}",
                field(&release, "PRETTY_NAME", '=').unwrap_or("unknown distribution"),
                run("uname", &["-r"])
            ),
        ));
        m.push((
            "power_plan",
            read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").map_or_else(
                || format!("unavailable: no cpufreq governor{wsl}; the host's plan applies"),
                |g| format!("governor {}", g.trim()),
            ),
        ));
        let status = read("/proc/self/status").unwrap_or_default();
        m.push((
            "core_pinning",
            format!(
                "cpus allowed {}, nice {}",
                field(&status, "Cpus_allowed_list", ':').unwrap_or("unavailable"),
                run("ps", &["-o", "ni=", "-p", &pid])
            ),
        ));
    }
    // What the build selected, not free text: the AEAD's cost depends on it (budgets.md §3.1).
    m.push((
        "poly1305_backend",
        if cfg!(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(poly1305_backend = "soft")
        )) {
            "autodetect".into()
        } else {
            "soft".into()
        },
    ));
    // What the pinned CPU's SMT sibling was doing, which tools/ci/timing.sh requires.
    if let Ok(sibling) = std::env::var("NETCORE_TIMING_SIBLING") {
        m.push(("smt_sibling", sibling));
    }
    if let Ok(note) = std::env::var("NETCORE_TIMING_NOTE") {
        m.push(("note", note));
    }
    m
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

fn main() -> ExitCode {
    match measure() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("c12_timing: {e}");
            ExitCode::FAILURE
        }
    }
}

fn measure() -> Result<(), Failure> {
    if cfg!(debug_assertions) {
        return Err(Failure::DebugBuild);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = match args.as_slice() {
        [] => None,
        [flag, path] if flag == "--out" => Some(path.clone()),
        _ => return Err(Failure::Usage),
    };
    let captured = capture(DECODE_WARM + DECODE_TIMED)?;
    let [decode_server, decode_client] = decode_rows(captured)?;
    let [seal, open] = wire_rows()?;
    let rows = [decode_server, decode_client, seal, open, timer_row()];
    // After the runs, so the record shows the pinning a launcher applied after start.
    let machine = machine();

    eprintln!(
        "{:<14} {:>9} {:>8} {:>8} {:>8} {:>9} {:>9} {:>6}  budget",
        "workload", "iters", "p50 ns", "p99 ns", "p99.9 ns", "mean ns", "max ns", ">1ms"
    );
    let mut json = String::from("{\n  \"schema\": \"netcore-c12-timing/1\",\n  \"machine\": {");
    for (i, (k, v)) in machine.iter().enumerate() {
        let sep = if i == 0 { "" } else { "," };
        let _ = write!(json, "{sep}\n    {}: {}", json_str(k), json_str(v));
        eprintln!("{k}: {v}");
    }
    json.push_str("\n  },\n  \"workloads\": [");
    for (i, r) in rows.iter().enumerate() {
        let (p50, p99, p999) = (
            r.hist.quantile(500),
            r.hist.quantile(990),
            r.hist.quantile(999),
        );
        let verdict = match (r.budget_p99_ns, p99) {
            (None, _) => "none".to_owned(),
            (Some(b), Some(p)) if p <= b => format!("p99 <= {b} ns: met"),
            (Some(b), _) => format!("p99 <= {b} ns: MISSED"),
        };
        eprintln!(
            "{:<14} {:>9} {:>8} {:>8} {:>8} {:>9.1} {:>9} {:>6}  {verdict}",
            r.name,
            r.hist.n,
            json_opt(p50),
            json_opt(p99),
            json_opt(p999),
            r.hist.mean_ns(),
            r.hist.max_ns,
            r.hist.over,
        );
        let sep = if i == 0 { "" } else { "," };
        let _ = write!(
            json,
            "{sep}\n    {{\"name\": {}, \"iterations\": {}, \"p50_ns\": {}, \"p99_ns\": {}, \"p999_ns\": {}, \"mean_ns\": {:.1}, \"max_ns\": {}, \"over_1ms\": {}, \"budget_p99_ns\": {}, \"budget\": {}}}",
            json_str(r.name),
            r.hist.n,
            json_opt(p50),
            json_opt(p99),
            json_opt(p999),
            r.hist.mean_ns(),
            r.hist.max_ns,
            r.hist.over,
            json_opt(r.budget_p99_ns),
            json_str(&verdict),
        );
    }
    json.push_str("\n  ]\n}\n");
    match out {
        Some(path) => std::fs::write(path, json).map_err(Failure::Write),
        None => {
            print!("{json}");
            Ok(())
        }
    }
}
