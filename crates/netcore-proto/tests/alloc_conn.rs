//! CONTRACTS.md C12's allocation assertion (SPEC §5 first row, M1 exit 6): through the C7
//! connection layer, the packet path allocates nothing in steady state.
//!
//! A sans-IO client and server handshake over a fixed-capacity virtual link and then
//! exchange single-fragment traffic both ways: each side submits one reliable and one
//! unreliable message every 10 ms. After a warm-up of K = 2048 Data packets sent by each
//! side (C12), every call on the packet path is bracketed by a read of dhat's process-wide
//! block count and charged to its path, for 4 × K more packets per side (K / 4 in a debug
//! build, below):
//! - seal, open and header decode, called directly (`wire`) as well as inside the calls
//!   below;
//! - receive-and-deliver: `handle_datagram` (header decode, replay check, open, the
//!   reliability layer and release on acknowledgement) and `poll_delivery`, both sides;
//! - the send path: `send` (reliable single-fragment and unreliable), and `poll_transmit`
//!   (the scheduler's `poll_packet`, then the seal in place), both sides;
//! - the endpoint's own calls: `poll_event`, `handle_timeout` and `poll_timeout`.
//!
//! Every path must be exercised and charged zero blocks (a `realloc` counts as one), and the
//! window's total must equal the sum over paths, so the harness itself allocates nothing
//! and no allocation escapes attribution. The reliable queues are bounded at 64 KiB, far
//! below the window's submitted bytes, so a send that succeeds throughout proves that
//! acknowledgements release fragments.
//!
//! The positive control reruns the same scenario with one deliberate allocation inside the
//! bracketed `poll_delivery` regions, and the same verdict must refuse it.
//!
//! The clean run uses a clean link and fixed message sizes. Two more apply the same verdict
//! to a lossy, reordering link and to variable message sizes: SPEC §4.11's steady state
//! excludes neither, and they are the regression tests for the reliable endpoint's stores
//! that grew after K (WP13's finding), which are now reserved at construction.
//!
//! dhat counts process-wide and allows one profiler at a time, so each test holds
//! [`PROFILER`] while its profiler runs (nextest gives each test its own process anyway).
//!
//! **Debug builds measure less.** Process-wide counting also charges another thread's
//! allocation, and libtest's own "has been running for over 60 seconds" warning is one,
//! made on its main thread. dhat cannot count one thread only, and libtest has no
//! per-test switch for the warning (only `--test-threads=1` or its env var, which every
//! lane would have to remember). So a debug build, the every-push lane's, keeps every test
//! far from 60 s by construction: the warm-up stays K = 2048 exactly, but the measured
//! window is K / 4 packets per side and `variable_sizes` runs one seed, one whose pre-fix
//! growth shows within that window; every path and profile is still exercised. The release
//! build keeps the 4 × K window and runs `variable_sizes` over seeds 1–16 plus 102, and the
//! nightly alloc-release lane runs it on both OSes. The direct `wire` calls run only in the
//! window, since the warm-up measures nothing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Mutex;

use netcore_proto::conn::{
    CanonicalAddr, Client, ClientConfig, ClientEvent, ClientPhase, RecvMeta, Reliability, Server,
    ServerConfig, ServerEvent,
};
use netcore_proto::reliable::DeliveryKind;
use netcore_proto::token::{IssueParams, issue};
use netcore_proto::wire::{
    self, Key, MAX_DATAGRAM, MAX_PLAINTEXT, SealedType, open_packet_in_place, read_sealed_header,
    seal_packet,
};
use netcore_proto::{ConnId, Disposition, Entropy, EntropyError, SendBudget, Time, UnixMs};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// One dhat profiler at a time in this process.
static PROFILER: Mutex<()> = Mutex::new(());

/// C12's warm-up, in Data packets sent by each side.
const K: u64 = 2048;
/// The measured window, in Data packets sent by each side after the warm-up: 4 × K in
/// release, K / 4 in a debug build (module docs).
const MEASURED: u64 = if cfg!(debug_assertions) { K / 4 } else { 4 * K };
const PID: u32 = 0x4d50_0c12;
const PUBLIC: &[u8] = b"alloc.test:40000";
/// The Unix time at virtual time zero, on a whole second.
const UNIX0: u64 = 1_700_000_000_000;
const MS: u64 = 1000;
/// Datagrams in transit at once, in fixed storage so the link allocates nothing.
const LINK: usize = 512;
/// The reliable-queue bound on both sides: far below the window's submitted bytes.
const RELIABLE_QUEUE: u32 = 64 << 10;
/// The largest message any profile submits: 1159 bytes, C6's guaranteed chunk, so every
/// message is a single fragment at any id.
const MAX_MSG: usize = 1159;

/// splitmix64: the link's decisions, the message sizes, and an endless entropy stream.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in [0, n).
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    /// True with probability ppm / 10⁶.
    fn chance(&mut self, ppm: u64) -> bool {
        self.below(1_000_000) < ppm
    }
}

impl Entropy for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            *b = self.next() as u8;
        }
        Ok(())
    }
}

/// The traffic and link a run uses.
#[derive(Clone, Copy, Debug)]
struct Profile {
    seed: u64,
    /// One-way delay, and the extra delay of a reordered datagram or a duplicate (uniform
    /// below `jitter_ms`).
    delay_ms: u64,
    jitter_ms: u64,
    loss_ppm: u64,
    dup_ppm: u64,
    reorder_ppm: u64,
    /// Message sizes: fixed (reliable 300, unreliable 60 bytes) or uniform in
    /// [6, `max_msg`].
    variable_sizes: bool,
    /// The largest variable size, at most `MAX_MSG`.
    max_msg: usize,
    /// Reliable messages each side submits every 10 ms.
    reliable_per_tick: u32,
    /// The reliable-queue bound on both sides (`None`: the conn layer's default).
    queue: Option<u32>,
    /// The positive control: allocate inside every bracketed `poll_delivery`.
    control: bool,
}

const CLEAN: Profile = Profile {
    seed: 0xC12,
    delay_ms: 10,
    jitter_ms: 0,
    loss_ppm: 0,
    dup_ppm: 0,
    reorder_ppm: 0,
    variable_sizes: false,
    max_msg: 1000,
    reliable_per_tick: 1,
    queue: Some(RELIABLE_QUEUE),
    control: false,
};

/// The paths C12 names, as the harness brackets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    WireSeal,
    WireOpen,
    WireHeader,
    ServerSendReliable,
    ServerSendUnreliable,
    ClientSendReliable,
    ClientSendUnreliable,
    ServerPollTransmit,
    ClientPollTransmit,
    ServerHandleDatagram,
    ClientHandleDatagram,
    ServerPollDelivery,
    ClientPollDelivery,
    ServerPollEvent,
    ClientPollEvent,
    ServerTimers,
    ClientTimers,
}

impl Path {
    const ALL: [Self; 17] = [
        Self::WireSeal,
        Self::WireOpen,
        Self::WireHeader,
        Self::ServerSendReliable,
        Self::ServerSendUnreliable,
        Self::ClientSendReliable,
        Self::ClientSendUnreliable,
        Self::ServerPollTransmit,
        Self::ClientPollTransmit,
        Self::ServerHandleDatagram,
        Self::ClientHandleDatagram,
        Self::ServerPollDelivery,
        Self::ClientPollDelivery,
        Self::ServerPollEvent,
        Self::ClientPollEvent,
        Self::ServerTimers,
        Self::ClientTimers,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::WireSeal => "wire::seal_packet",
            Self::WireOpen => "wire::open_packet_in_place",
            Self::WireHeader => "wire::read_sealed_header",
            Self::ServerSendReliable => "Server::send(Reliable)",
            Self::ServerSendUnreliable => "Server::send(Unreliable)",
            Self::ClientSendReliable => "Client::send(Reliable)",
            Self::ClientSendUnreliable => "Client::send(Unreliable)",
            Self::ServerPollTransmit => "Server::poll_transmit",
            Self::ClientPollTransmit => "Client::poll_transmit",
            Self::ServerHandleDatagram => "Server::handle_datagram",
            Self::ClientHandleDatagram => "Client::handle_datagram",
            Self::ServerPollDelivery => "Server::poll_delivery",
            Self::ClientPollDelivery => "Client::poll_delivery",
            Self::ServerPollEvent => "Server::poll_event",
            Self::ClientPollEvent => "Client::poll_event",
            Self::ServerTimers => "Server::handle_timeout+poll_timeout",
            Self::ClientTimers => "Client::handle_timeout+poll_timeout",
        }
    }
}

/// Blocks charged per path while the window is open.
struct Ledger {
    open: bool,
    calls: [u64; Path::ALL.len()],
    blocks: [u64; Path::ALL.len()],
}

impl Ledger {
    fn mark(&self) -> u64 {
        if self.open {
            dhat::HeapStats::get().total_blocks
        } else {
            0
        }
    }

    fn charge(&mut self, path: Path, mark: u64) {
        if self.open {
            let now = dhat::HeapStats::get().total_blocks;
            self.calls[path as usize] += 1;
            self.blocks[path as usize] += now - mark;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

/// A fixed-capacity virtual link: datagrams with delivery times, delivered in (time,
/// submission) order.
struct Link {
    bufs: Box<[[u8; MAX_DATAGRAM]]>,
    len: [usize; LINK],
    to: [Side; LINK],
    at: [u64; LINK],
    order: [u64; LINK],
    live: [bool; LINK],
    seq: u64,
}

impl Link {
    fn new() -> Self {
        Self {
            bufs: vec![[0u8; MAX_DATAGRAM]; LINK].into_boxed_slice(),
            len: [0; LINK],
            to: [Side::Client; LINK],
            at: [0; LINK],
            order: [0; LINK],
            live: [false; LINK],
            seq: 0,
        }
    }

    fn push(&mut self, to: Side, at: u64, bytes: &[u8]) {
        let i = self.live.iter().position(|l| !l).expect("link full");
        self.bufs[i][..bytes.len()].copy_from_slice(bytes);
        self.len[i] = bytes.len();
        self.to[i] = to;
        self.at[i] = at;
        self.order[i] = self.seq;
        self.live[i] = true;
        self.seq += 1;
    }

    /// The next datagram due by `now`, taken off the link.
    fn take_due(&mut self, now: u64) -> Option<usize> {
        let mut best: Option<usize> = None;
        for i in 0..LINK {
            if self.live[i]
                && self.at[i] <= now
                && best.is_none_or(|b| (self.at[i], self.order[i]) < (self.at[b], self.order[b]))
            {
                best = Some(i);
            }
        }
        if let Some(i) = best {
            self.live[i] = false;
        }
        best
    }
}

/// What a run measured.
struct Report {
    profile: Profile,
    calls: [u64; Path::ALL.len()],
    blocks: [u64; Path::ALL.len()],
    /// Blocks allocated in the window outside every bracketed call (the harness's own).
    unattributed: u64,
    /// Data packets each side sent in the window: [client, server].
    sent: [u64; 2],
    /// Messages delivered in the window: [side][reliable, unreliable], side as in `sent`.
    delivered: [[u64; 2]; 2],
    /// Datagrams the server dropped in the window, by any reason.
    server_drops: u64,
    /// Datagrams the client dropped in the window.
    client_drops: u64,
    /// The most reliable messages either side had submitted and its peer not yet delivered,
    /// in the window: single-fragment messages, so fragments held.
    max_backlog: u32,
}

impl Report {
    /// C12's verdict: every path exercised, none allocating, nothing unattributed.
    fn verdict(&self) -> Result<(), String> {
        let mut faults = String::new();
        for p in Path::ALL {
            let i = p as usize;
            if self.calls[i] == 0 {
                let _ = writeln!(faults, "{}: never called in the window", p.name());
            }
            if self.blocks[i] != 0 {
                let _ = writeln!(
                    faults,
                    "{}: {} blocks in {} calls",
                    p.name(),
                    self.blocks[i],
                    self.calls[i]
                );
            }
        }
        if self.unattributed != 0 {
            let _ = writeln!(
                faults,
                "{} blocks outside every bracketed call",
                self.unattributed
            );
        }
        if faults.is_empty() {
            Ok(())
        } else {
            Err(faults)
        }
    }

    fn table(&self) -> String {
        let mut s = format!(
            "C12 allocation ledger, {:?}\nwindow: client sent {} and server sent {} Data packets; delivered client {:?} server {:?} [reliable, unreliable]; reliable backlog up to {} messages\n",
            self.profile,
            self.sent[0],
            self.sent[1],
            self.delivered[0],
            self.delivered[1],
            self.max_backlog
        );
        for p in Path::ALL {
            let _ = writeln!(
                s,
                "  {:<38} calls {:>8}  blocks {}",
                p.name(),
                self.calls[p as usize],
                self.blocks[p as usize]
            );
        }
        let _ = writeln!(s, "  {:<38} blocks {}", "(unattributed)", self.unattributed);
        s
    }
}

struct Harness {
    profile: Profile,
    now: u64,
    server: Server<CanonicalAddr>,
    client: Client<CanonicalAddr>,
    server_entropy: Rng,
    client_entropy: Rng,
    client_addr: CanonicalAddr,
    server_addr: CanonicalAddr,
    conn: Option<ConnId>,
    connected: bool,
    link: Link,
    rng: Rng,
    out: [u8; MAX_DATAGRAM],
    msg: [u8; MAX_MSG],
    ledger: Ledger,
    /// Reliable messages submitted and delivered, for the in-order check: [client, server].
    reliable_sent: [u32; 2],
    reliable_next: [u32; 2],
    delivered: [[u64; 2]; 2],
    max_backlog: u32,
    wire_key: Key,
    wire_buf: [u8; MAX_DATAGRAM],
    wire_counter: u64,
}

fn addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> CanonicalAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)).into()
}

impl Harness {
    fn new(profile: Profile) -> Self {
        let mut rng = Rng(profile.seed);
        let token_key = Key::from_bytes([0x5A; 32]);
        let mut cfg = ServerConfig::new(Key::from_bytes([0x5A; 32]), PUBLIC, PID);
        if let Some(q) = profile.queue {
            cfg.reliable_queue_bytes = q;
            // C6 (review C5): a reliable queue holds at least one message of the send
            // maximum.
            cfg.max_s2c = q - 1;
        }
        let server = Server::new(cfg, &mut Rng(rng.next()), Time::ZERO).unwrap();
        let params = IssueParams {
            protocol_id: PID,
            client_id: 7,
            expires_at: u32::try_from(UNIX0 / 1000 + 30).unwrap(),
            address: PUBLIC,
            user_data: b"c12",
        };
        let token = issue(
            &mut Rng(rng.next()),
            &token_key,
            &params,
            UnixMs::from_millis(UNIX0),
            30_000,
        )
        .unwrap();
        let server_addr = addr(192, 0, 2, 1, 40000);
        let mut ccfg = ClientConfig::new(token, server_addr);
        if let Some(q) = profile.queue {
            ccfg.reliable_queue_bytes = q;
        }
        let client = Client::new(ccfg, Time::ZERO).unwrap();
        Self {
            profile,
            now: 0,
            server,
            client,
            server_entropy: Rng(rng.next()),
            client_entropy: Rng(rng.next()),
            client_addr: addr(198, 51, 100, 7, 5000),
            server_addr,
            conn: None,
            connected: false,
            link: Link::new(),
            rng,
            out: [0; MAX_DATAGRAM],
            msg: [0; MAX_MSG],
            ledger: Ledger {
                open: false,
                calls: [0; Path::ALL.len()],
                blocks: [0; Path::ALL.len()],
            },
            reliable_sent: [0; 2],
            reliable_next: [0; 2],
            delivered: [[0; 2]; 2],
            max_backlog: 0,
            wire_key: Key::from_bytes([0x33; 32]),
            wire_buf: [0; MAX_DATAGRAM],
            wire_counter: 0,
        }
    }

    fn time(&self) -> Time {
        Time::from_micros(self.now)
    }

    /// Puts `self.out[..len]` on the link towards `to`, through the profile's faults.
    fn transmit(&mut self, to: Side, len: usize) {
        let p = self.profile;
        if self.rng.chance(p.loss_ppm) {
            return;
        }
        let mut at = self.now + p.delay_ms * MS;
        if self.rng.chance(p.reorder_ppm) {
            at += self.rng.below(p.jitter_ms * MS);
        }
        if self.rng.chance(p.dup_ppm) {
            let copy_at = at + self.rng.below(p.jitter_ms * MS);
            self.link.push(to, copy_at, &self.out[..len]);
        }
        self.link.push(to, at, &self.out[..len]);
    }

    /// Checks one delivery's bytes: byte 0 is the sender (0 client, 1 server), byte 1 the
    /// kind, and a reliable message carries its submission index in bytes 2..6, which must
    /// arrive in order.
    fn check_delivery(
        reliable_next: &mut u32,
        delivered: &mut [u64; 2],
        from: u8,
        kind: DeliveryKind,
        bytes: &[u8],
    ) {
        assert_eq!(bytes[0], from);
        match kind {
            DeliveryKind::Reliable => {
                assert_eq!(bytes[1], 0);
                let n = u32::from_le_bytes(bytes[2..6].try_into().unwrap());
                assert_eq!(n, *reliable_next, "reliable messages arrive once, in order");
                *reliable_next += 1;
                delivered[0] += 1;
            }
            DeliveryKind::Unreliable => {
                assert_eq!(bytes[1], 1);
                delivered[1] += 1;
            }
        }
    }

    fn deliver(&mut self) {
        let now = self.time();
        while let Some(i) = self.link.take_due(self.now) {
            let len = self.link.len[i];
            let buf = &mut self.link.bufs[i][..len];
            match self.link.to[i] {
                Side::Server => {
                    let m = self.ledger.mark();
                    let r = self.server.handle_datagram(
                        now,
                        UnixMs::from_millis(UNIX0 + self.now / MS),
                        RecvMeta::new(self.client_addr),
                        buf,
                        &mut self.server_entropy,
                    );
                    self.ledger.charge(Path::ServerHandleDatagram, m);
                    let d = r.unwrap();
                    assert_ne!(d, Disposition::Fatal);
                    loop {
                        let m = self.ledger.mark();
                        let e = self.server.poll_event();
                        self.ledger.charge(Path::ServerPollEvent, m);
                        match e {
                            None => break,
                            Some(ServerEvent::Connected {
                                conn, client_id, ..
                            }) => {
                                assert_eq!(client_id, 7);
                                assert!(self.conn.replace(conn).is_none());
                            }
                            Some(e) => panic!("server event {e:?}"),
                        }
                    }
                    loop {
                        let m = self.ledger.mark();
                        let d = self.server.poll_delivery();
                        if self.profile.control
                            && let Some((_, d)) = &d
                        {
                            drop(std::hint::black_box(d.bytes().to_vec()));
                        }
                        self.ledger.charge(Path::ServerPollDelivery, m);
                        let Some((conn, d)) = d else { break };
                        assert_eq!(Some(conn), self.conn);
                        let delivered = &mut self.delivered[1];
                        Self::check_delivery(
                            &mut self.reliable_next[0],
                            delivered,
                            0,
                            d.kind(),
                            d.bytes(),
                        );
                    }
                }
                Side::Client => {
                    let m = self.ledger.mark();
                    let r = self.client.handle_datagram(
                        now,
                        RecvMeta::new(self.server_addr),
                        buf,
                        &mut self.client_entropy,
                    );
                    self.ledger.charge(Path::ClientHandleDatagram, m);
                    let d = r.unwrap();
                    assert_ne!(d, Disposition::Fatal);
                    loop {
                        let m = self.ledger.mark();
                        let e = self.client.poll_event();
                        self.ledger.charge(Path::ClientPollEvent, m);
                        match e {
                            None => break,
                            Some(ClientEvent::Connected) => self.connected = true,
                            Some(e) => panic!("client event {e:?}"),
                        }
                    }
                    loop {
                        let m = self.ledger.mark();
                        let d = self.client.poll_delivery();
                        if self.profile.control
                            && let Some(d) = &d
                        {
                            drop(std::hint::black_box(d.bytes().to_vec()));
                        }
                        self.ledger.charge(Path::ClientPollDelivery, m);
                        let Some(d) = d else { break };
                        let delivered = &mut self.delivered[0];
                        Self::check_delivery(
                            &mut self.reliable_next[1],
                            delivered,
                            1,
                            d.kind(),
                            d.bytes(),
                        );
                    }
                }
            }
        }
    }

    fn timers_and_transmits(&mut self) {
        let now = self.time();
        let m = self.ledger.mark();
        self.server.handle_timeout(now).unwrap();
        let _ = std::hint::black_box(self.server.poll_timeout());
        self.ledger.charge(Path::ServerTimers, m);
        let m = self.ledger.mark();
        self.client.handle_timeout(now).unwrap();
        let _ = std::hint::black_box(self.client.poll_timeout());
        self.ledger.charge(Path::ClientTimers, m);
        loop {
            let m = self.ledger.mark();
            let mut budget = SendBudget::UNLIMITED;
            let t = self.server.poll_transmit(now, &mut budget, &mut self.out);
            self.ledger.charge(Path::ServerPollTransmit, m);
            let Some(t) = t.unwrap() else { break };
            assert_eq!(t.destination, self.client_addr);
            self.transmit(Side::Client, t.len);
        }
        loop {
            let m = self.ledger.mark();
            let mut budget = SendBudget::UNLIMITED;
            let t = self.client.poll_transmit(now, &mut budget, &mut self.out);
            self.ledger.charge(Path::ClientPollTransmit, m);
            let Some(t) = t.unwrap() else { break };
            assert_eq!(t.destination, self.server_addr);
            self.transmit(Side::Server, t.len);
        }
    }

    /// A message from `from` (0 client, 1 server) in `self.msg`, returning its length.
    fn compose(&mut self, from: u8, reliable: bool) -> usize {
        let len = if self.profile.variable_sizes {
            6 + self.rng.below((self.profile.max_msg - 5) as u64) as usize
        } else if reliable {
            300
        } else {
            60
        };
        self.msg[0] = from;
        self.msg[1] = u8::from(!reliable);
        if reliable {
            let n = self.reliable_sent[usize::from(from)];
            self.msg[2..6].copy_from_slice(&n.to_le_bytes());
            self.reliable_sent[usize::from(from)] += 1;
        }
        len
    }

    /// Each side submits the profile's reliable messages and one unreliable message, and the
    /// wire functions run once each on a full-size packet.
    fn submit(&mut self) {
        let conn = self.conn.unwrap();
        for _ in 0..self.profile.reliable_per_tick {
            let len = self.compose(0, true);
            let m = self.ledger.mark();
            let r = self.client.send(Reliability::Reliable, &self.msg[..len]);
            self.ledger.charge(Path::ClientSendReliable, m);
            r.unwrap();
        }
        let len = self.compose(0, false);
        let m = self.ledger.mark();
        let r = self.client.send(Reliability::Unreliable, &self.msg[..len]);
        self.ledger.charge(Path::ClientSendUnreliable, m);
        r.unwrap();
        for _ in 0..self.profile.reliable_per_tick {
            let len = self.compose(1, true);
            let m = self.ledger.mark();
            let r = self
                .server
                .send(conn, Reliability::Reliable, &self.msg[..len]);
            self.ledger.charge(Path::ServerSendReliable, m);
            r.unwrap();
        }
        if self.ledger.open {
            for side in 0..2 {
                let backlog = self.reliable_sent[side] - self.reliable_next[1 - side];
                self.max_backlog = self.max_backlog.max(backlog);
            }
        }
        let len = self.compose(1, false);
        let m = self.ledger.mark();
        let r = self
            .server
            .send(conn, Reliability::Unreliable, &self.msg[..len]);
        self.ledger.charge(Path::ServerSendUnreliable, m);
        r.unwrap();

        // The direct wire calls are measured in the window only; in the warm-up they would
        // cost debug time and prove nothing.
        if !self.ledger.open {
            return;
        }
        let counter = self.wire_counter;
        self.wire_counter += 1;
        let m = self.ledger.mark();
        let sealed = seal_packet(
            SealedType::Data,
            PID,
            counter,
            &self.wire_key,
            &mut self.wire_buf,
            MAX_PLAINTEXT,
        );
        self.ledger.charge(Path::WireSeal, m);
        let sealed = sealed.unwrap();
        assert_eq!(sealed, MAX_DATAGRAM);
        let m = self.ledger.mark();
        let header = read_sealed_header(&self.wire_buf[..sealed]);
        self.ledger.charge(Path::WireHeader, m);
        assert_eq!(header.unwrap().counter(), counter);
        let m = self.ledger.mark();
        let opened = open_packet_in_place(&mut self.wire_buf[..sealed], PID, &self.wire_key);
        self.ledger.charge(Path::WireOpen, m);
        assert_eq!(
            opened.unwrap(),
            wire::HEADER_LEN..MAX_DATAGRAM - wire::TAG_LEN
        );
    }

    /// One millisecond of virtual time; both sides submit on every tenth.
    fn tick(&mut self) {
        if self.connected && self.conn.is_some() && self.now.is_multiple_of(10 * MS) {
            self.submit();
        }
        self.deliver();
        self.timers_and_transmits();
        self.now += MS;
    }

    fn sent(&self) -> [u64; 2] {
        let conn = self.conn.unwrap();
        [
            self.client.stats().core.packets_sent,
            self.server.stats(conn).unwrap().core.packets_sent,
        ]
    }

    fn drops(&self) -> [u64; 2] {
        [self.client.drops().total(), self.server.drops().total()]
    }
}

/// Runs `profile`: handshake, warm-up of K Data packets per side, then the measured window.
fn run(profile: Profile) -> Report {
    let mut h = Harness::new(profile);
    while !(h.connected && h.conn.is_some()) {
        assert!(h.now < 5_000 * MS, "the handshake completes");
        h.tick();
    }
    assert_eq!(h.client.phase(), ClientPhase::Connected);
    while h.sent().iter().any(|&s| s < K) {
        h.tick();
    }
    let sent0 = h.sent();
    let drops0 = h.drops();
    let delivered0 = h.delivered;
    h.ledger.open = true;
    let start = dhat::HeapStats::get().total_blocks;
    while h.sent().iter().zip(sent0).any(|(&s, s0)| s < s0 + MEASURED) {
        h.tick();
    }
    let total = dhat::HeapStats::get().total_blocks - start;
    h.ledger.open = false;
    let sent1 = h.sent();
    let drops1 = h.drops();
    let attributed: u64 = h.ledger.blocks.iter().sum();
    let mut delivered = h.delivered;
    for side in 0..2 {
        for kind in 0..2 {
            delivered[side][kind] -= delivered0[side][kind];
        }
    }
    Report {
        profile,
        calls: h.ledger.calls,
        blocks: h.ledger.blocks,
        unattributed: total - attributed,
        sent: [sent1[0] - sent0[0], sent1[1] - sent0[1]],
        delivered,
        client_drops: drops1[0] - drops0[0],
        server_drops: drops1[1] - drops0[1],
        max_backlog: h.max_backlog,
    }
}

fn profiled<R>(f: impl FnOnce() -> R) -> R {
    let _lock = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _profiler = dhat::Profiler::builder().testing().build();
    f()
}

/// The traffic really flowed: both ways, both kinds, roughly one message of each per 10 ms.
fn assert_traffic(r: &Report) {
    for side in 0..2 {
        assert!(
            r.delivered[side][0] > MEASURED / 4 && r.delivered[side][1] > MEASURED / 4,
            "{}",
            r.table()
        );
    }
}

#[test]
fn clean_path_steady_state_allocates_nothing() {
    let r = profiled(|| run(CLEAN));
    eprintln!("{}", r.table());
    assert_traffic(&r);
    assert_eq!(
        (r.client_drops, r.server_drops),
        (0, 0),
        "a clean link drops nothing"
    );
    if let Err(faults) = r.verdict() {
        panic!(
            "C12: allocations after the warm-up:\n{faults}\n{}",
            r.table()
        );
    }
}

/// The positive control: one allocation inside each bracketed `poll_delivery` that returns
/// a message, and the same verdict must refuse it, on both sides.
#[test]
fn control_an_allocating_path_fails_the_verdict() {
    let r = profiled(|| {
        run(Profile {
            control: true,
            ..CLEAN
        })
    });
    assert_traffic(&r);
    let faults = r
        .verdict()
        .expect_err("the verdict refuses an allocating path");
    assert!(faults.contains("Server::poll_delivery"), "{faults}");
    assert!(faults.contains("Client::poll_delivery"), "{faults}");
    let delivered = r.delivered[0][0] + r.delivered[0][1];
    assert!(
        r.blocks[Path::ClientPollDelivery as usize] >= delivered,
        "{}",
        r.table()
    );
}

/// The same verdict over a lossy, duplicating, reordering link (2% loss, 1% duplication, 5%
/// reordered by up to 30 ms, each way) with message sizes uniform in [6, 1000] bytes. It
/// failed before the fix, in `handle_datagram` and `poll_delivery` on both sides: the
/// reliable receiver's window slots each allocated on their first out-of-order use and
/// regrew for a larger chunk, and the delivery-buffer pool, its buffers and the ready queue
/// grew when a gap fill released a larger burst, or a larger message, than any before it;
/// `send` also grew the send FIFOs, as in the next test. Each was bounded high-water growth,
/// but K packets of warm-up do not reach the high-water marks under random loss.
#[test]
fn impaired_link_steady_state_allocates_nothing() {
    let r = profiled(|| {
        run(Profile {
            jitter_ms: 30,
            loss_ppm: 20_000,
            dup_ppm: 10_000,
            reorder_ppm: 50_000,
            variable_sizes: true,
            ..CLEAN
        })
    });
    eprintln!("{}", r.table());
    assert_traffic(&r);
    if let Err(faults) = r.verdict() {
        panic!(
            "C12: allocations after the warm-up:
{faults}
{}",
            r.table()
        );
    }
}

/// The same verdict on a clean link with message sizes uniform in [6, 1000] bytes, over
/// seeds 1 to 16 and 102 in release and seed 102 alone in a debug build. It failed before
/// the fix: a send FIFO grew when a message did not fit its spare capacity after compaction
/// (`ByteFifo::push`, reached from `send`), first at seed 11 over the release window; of
/// seeds 1 to 120, only 102 shows it within the debug build's K / 4 window, so that is the
/// debug build's regression seed (module docs).
#[test]
fn variable_sizes_steady_state_allocates_nothing() {
    let seeds: &[u64] = if cfg!(debug_assertions) {
        &[102]
    } else {
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 102]
    };
    for &seed in seeds {
        let r = profiled(|| {
            run(Profile {
                seed,
                variable_sizes: true,
                ..CLEAN
            })
        });
        assert_traffic(&r);
        if let Err(faults) = r.verdict() {
            panic!(
                "C12, seed {seed}: allocations after the warm-up:
{faults}
{}",
                r.table()
            );
        }
    }
}

/// The impaired link with a reliable backlog beyond S5's 1024-fragment window: each side
/// submits 100 tiny reliable messages (6 to 12 bytes) every 10 ms at the conn layer's default
/// configuration, so the sender's index advances over fragments queued beyond the window
/// (review C4). The backlog must exceed the window, or the profile proves nothing. Seed 1:
/// before the fix it fails within the debug build's window too (the default seed's growth
/// shows only in the release window).
#[test]
fn backlog_beyond_the_window_allocates_nothing() {
    let r = profiled(|| {
        run(Profile {
            seed: 1,
            jitter_ms: 30,
            loss_ppm: 20_000,
            dup_ppm: 10_000,
            reorder_ppm: 50_000,
            variable_sizes: true,
            max_msg: 12,
            reliable_per_tick: 100,
            queue: None,
            ..CLEAN
        })
    });
    eprintln!("{}", r.table());
    assert_traffic(&r);
    assert!(r.max_backlog > 1024, "{}", r.table());
    if let Err(faults) = r.verdict() {
        panic!(
            "C12: allocations after the warm-up:\n{faults}\n{}",
            r.table()
        );
    }
}

/// The impaired link with single-fragment messages of every size up to 1159 bytes, C6's
/// guaranteed chunk (review C4): the largest chunks the receive window's slots hold, at the
/// conn layer's default configuration.
#[test]
fn full_single_fragment_sizes_allocate_nothing() {
    let r = profiled(|| {
        run(Profile {
            jitter_ms: 30,
            loss_ppm: 20_000,
            dup_ppm: 10_000,
            reorder_ppm: 50_000,
            variable_sizes: true,
            max_msg: MAX_MSG,
            queue: None,
            ..CLEAN
        })
    });
    eprintln!("{}", r.table());
    assert_traffic(&r);
    if let Err(faults) = r.verdict() {
        panic!(
            "C12: allocations after the warm-up:\n{faults}\n{}",
            r.table()
        );
    }
}
