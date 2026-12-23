//! A seeded, virtual-time network for the connection-layer integration tests: one sans-IO
//! `Server` and any number of `Client`s, driven through the public API only, with
//! per-datagram loss, duplication, reordering and delay drawn from a splitmix64 stream.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness shared by several test binaries; a failed expectation is the test failing"
)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use netcore_proto::conn::{
    CanonicalAddr, Client, ClientConfig, ClientEvent, ClientPhase, ConnError, LocalPolicy,
    RecvMeta, Server, ServerConfig, ServerEvent,
};
use netcore_proto::reliable::DeliveryKind;
use netcore_proto::token::{ClientToken, IssueParams, issue};
use netcore_proto::wire::Key;
use netcore_proto::{ConnId, Disposition, Entropy, EntropyError, SendBudget, Time, UnixMs};

pub const PID: u32 = 0x4d50_0001;
pub const PUBLIC: &[u8] = b"game.test:40000";
/// The Unix time at virtual time zero, on a whole second.
pub const UNIX0: u64 = 1_700_000_000_000;
pub const MS: u64 = 1000;

/// splitmix64.
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in [0, n).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// True with probability ppm / 10⁶.
    pub fn chance(&mut self, ppm: u64) -> bool {
        self.below(1_000_000) < ppm
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// A finite entropy stream (C2): a draw longer than what remains is refused whole.
pub struct Stream(pub Vec<u8>);

impl Stream {
    pub fn seeded(seed: u64, len: usize) -> Self {
        let mut r = Rng(seed);
        Self(r.bytes(len))
    }
}

impl Entropy for Stream {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.0.len() {
            return Err(EntropyError::Refused);
        }
        out.copy_from_slice(&self.0[..out.len()]);
        self.0.drain(..out.len());
        Ok(())
    }
}

pub fn addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> CanonicalAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)).into()
}

pub fn server_addr() -> CanonicalAddr {
    addr(192, 0, 2, 1, 40000)
}

pub fn token_key() -> Key {
    Key::from_bytes([0x5A; 32])
}

/// A token for `client_id` issued at `unix_ms` for 30 s.
pub fn token(client_id: u32, unix_ms: u64, seed: u64) -> ClientToken {
    let params = IssueParams {
        protocol_id: PID,
        client_id,
        expires_at: u32::try_from(unix_ms / 1000 + 30).unwrap(),
        address: PUBLIC,
        user_data: &client_id.to_le_bytes(),
    };
    issue(
        &mut Stream::seeded(seed, 76),
        &token_key(),
        &params,
        UnixMs::from_millis(unix_ms - unix_ms % 1000),
        30_000,
    )
    .unwrap()
}

/// Per-direction impairments.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    pub delay_us: u64,
    pub loss_ppm: u64,
    pub dup_ppm: u64,
    pub reorder_ppm: u64,
    /// The extra delay of a reordered datagram or a duplicate copy, uniform below this.
    pub jitter_us: u64,
}

/// A datagram in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flight {
    pub from: CanonicalAddr,
    pub to: CanonicalAddr,
    pub bytes: Vec<u8>,
}

pub struct Peer {
    pub addr: CanonicalAddr,
    pub client: Client<CanonicalAddr>,
    pub entropy: Stream,
    pub events: Vec<ClientEvent>,
    pub rx: Vec<(DeliveryKind, Vec<u8>)>,
}

/// The network.
pub struct Sim {
    pub now: Time,
    pub server: Server<CanonicalAddr>,
    pub server_entropy: Stream,
    pub peers: Vec<Peer>,
    pub server_events: Vec<ServerEvent>,
    /// Every server delivery, drained after each call (events first, as C7 orders them).
    pub server_rx: Vec<(ConnId, DeliveryKind, Vec<u8>)>,
    pub faults: Faults,
    pub rng: Rng,
    queue: BTreeMap<(u64, u64), Flight>,
    seq: u64,
    /// Every delivery, in order: (time, from, to, bytes). Two runs of one seed must match.
    pub transcript: Vec<(u64, CanonicalAddr, CanonicalAddr, Vec<u8>)>,
    /// Datagrams for addresses no endpoint holds (an attacker's), discarded.
    pub undeliverable: u64,
    /// Every non-`Ok` result an endpoint returned.
    pub errors: Vec<ConnError>,
    pub dispositions: BTreeMap<String, u64>,
}

impl Sim {
    pub fn new(seed: u64, policy: LocalPolicy, faults: Faults) -> Self {
        let mut cfg = ServerConfig::new(token_key(), PUBLIC, PID);
        cfg.policy = policy;
        let server = Server::new(cfg, &mut Stream::seeded(seed ^ 0xA5, 64), Time::ZERO).unwrap();
        Self {
            now: Time::ZERO,
            server,
            server_entropy: Stream::seeded(seed ^ 0x5A, 24 * 4096),
            peers: Vec::new(),
            server_events: Vec::new(),
            server_rx: Vec::new(),
            faults,
            rng: Rng(seed),
            queue: BTreeMap::new(),
            seq: 0,
            transcript: Vec::new(),
            undeliverable: 0,
            errors: Vec::new(),
            dispositions: BTreeMap::new(),
        }
    }

    pub fn unix(&self) -> u64 {
        UNIX0 + self.now.as_micros() / MS
    }

    /// A client at `addr` holding `token`, created now.
    pub fn add_client(&mut self, addr: CanonicalAddr, token: ClientToken) -> usize {
        self.add_client_with(addr, ClientConfig::new(token, server_addr()))
    }

    pub fn add_client_with(
        &mut self,
        addr: CanonicalAddr,
        cfg: ClientConfig<CanonicalAddr>,
    ) -> usize {
        let seed = self.rng.next();
        self.peers.push(Peer {
            addr,
            client: Client::new(cfg, self.now).unwrap(),
            entropy: Stream::seeded(seed, 8),
            events: Vec::new(),
            rx: Vec::new(),
        });
        self.peers.len() - 1
    }

    /// Sends a datagram through the impaired network.
    pub fn send(&mut self, from: CanonicalAddr, to: CanonicalAddr, bytes: Vec<u8>) {
        let f = self.faults;
        if self.rng.chance(f.loss_ppm) {
            return;
        }
        let mut at = self.now.as_micros() + f.delay_us;
        if self.rng.chance(f.reorder_ppm) {
            at += self.rng.below(f.jitter_us);
        }
        if self.rng.chance(f.dup_ppm) {
            let copy_at = at + self.rng.below(f.jitter_us);
            self.enqueue(
                copy_at,
                Flight {
                    from,
                    to,
                    bytes: bytes.clone(),
                },
            );
        }
        self.enqueue(at, Flight { from, to, bytes });
    }

    /// Sends a datagram that arrives now (an attacker's injection, unimpaired).
    pub fn inject(&mut self, from: CanonicalAddr, to: CanonicalAddr, bytes: Vec<u8>) {
        let at = self.now.as_micros();
        self.enqueue(at, Flight { from, to, bytes });
    }

    fn enqueue(&mut self, at: u64, flight: Flight) {
        self.seq += 1;
        self.queue.insert((at, self.seq), flight);
    }

    fn note(&mut self, r: Result<Disposition, ConnError>) {
        match r {
            Ok(d) => *self.dispositions.entry(format!("{d:?}")).or_default() += 1,
            Err(e) => self.errors.push(e),
        }
    }

    /// Hands `bytes` to the server now, from `from`, outside the network (an attacker's
    /// flood: not queued, not in the transcript). Every result is recorded.
    pub fn hit_server(&mut self, from: CanonicalAddr, bytes: &mut [u8]) {
        let r = self.server.handle_datagram(
            self.now,
            UnixMs::from_millis(self.unix()),
            RecvMeta::new(from),
            bytes,
            &mut self.server_entropy,
        );
        self.note(r);
    }

    /// Delivers every datagram due by now.
    fn deliver(&mut self) {
        while let Some((&(at, seq), _)) = self.queue.first_key_value() {
            if at > self.now.as_micros() {
                break;
            }
            let f = self.queue.remove(&(at, seq)).unwrap();
            self.transcript.push((at, f.from, f.to, f.bytes.clone()));
            let mut buf = f.bytes;
            if f.to == server_addr() {
                let r = self.server.handle_datagram(
                    self.now,
                    UnixMs::from_millis(self.unix()),
                    RecvMeta::new(f.from),
                    &mut buf,
                    &mut self.server_entropy,
                );
                self.note(r);
                self.collect_events();
                while let Some((c, d)) = self.server.poll_delivery() {
                    self.server_rx.push((c, d.kind(), d.bytes().to_vec()));
                }
            } else if let Some(p) = self.peers.iter_mut().find(|p| p.addr == f.to) {
                let r = p.client.handle_datagram(
                    self.now,
                    RecvMeta::new(f.from),
                    &mut buf,
                    &mut p.entropy,
                );
                while let Some(e) = p.client.poll_event() {
                    p.events.push(e);
                }
                while let Some(d) = p.client.poll_delivery() {
                    p.rx.push((d.kind(), d.bytes().to_vec()));
                }
                self.note(r);
            } else {
                self.undeliverable += 1;
            }
        }
    }

    /// Runs timers and drains every endpoint's transmits into the network.
    fn transmit(&mut self) {
        self.server.handle_timeout(self.now).unwrap();
        for p in &mut self.peers {
            p.client.handle_timeout(self.now).unwrap();
        }
        let mut out = [0u8; 1200];
        loop {
            let mut budget = SendBudget::UNLIMITED;
            let Some(t) = self
                .server
                .poll_transmit(self.now, &mut budget, &mut out)
                .unwrap()
            else {
                break;
            };
            let bytes = out[..t.len].to_vec();
            self.send(server_addr(), t.destination, bytes);
        }
        for i in 0..self.peers.len() {
            loop {
                let mut budget = SendBudget::UNLIMITED;
                let p = &mut self.peers[i];
                let Some(t) = p
                    .client
                    .poll_transmit(self.now, &mut budget, &mut out)
                    .unwrap()
                else {
                    break;
                };
                let (from, bytes) = (p.addr, out[..t.len].to_vec());
                self.send(from, t.destination, bytes);
            }
        }
    }

    fn collect_events(&mut self) {
        while let Some(e) = self.server.poll_event() {
            self.server_events.push(e);
        }
        for p in &mut self.peers {
            while let Some(e) = p.client.poll_event() {
                p.events.push(e);
            }
        }
    }

    /// One millisecond: deliveries, timers, transmits.
    pub fn tick(&mut self) {
        self.deliver();
        self.collect_events();
        self.transmit();
        self.collect_events();
        self.now = Time::from_micros(self.now.as_micros() + MS);
    }

    pub fn run_ms(&mut self, ms: u64) {
        for _ in 0..ms {
            self.tick();
        }
    }

    pub fn phase(&self, i: usize) -> ClientPhase {
        self.peers[i].client.phase()
    }
}
