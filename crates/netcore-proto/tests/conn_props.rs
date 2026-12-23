//! Seeded property tests (splitmix64): `handle_datagram`, on arbitrary bytes and on
//! mutations of real datagrams, in every connection state of both endpoints, only ever
//! returns a typed result, never panics, and never lets an unauthenticated datagram change
//! connection or handshake state. After the junk, the endpoints still complete their
//! handshake and exchange data (the session stays alive).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

mod conn_support;

use conn_support::{PID, PUBLIC, Rng, Stream, UNIX0, addr, server_addr, token, token_key};
use netcore_proto::conn::{
    CanonicalAddr, Client, ClientConfig, ClientPhase, LocalPolicy, RecvMeta, Reliability, Server,
    ServerConfig,
};
use netcore_proto::wire::{Key, SealedType, seal_packet};
use netcore_proto::{SendBudget, Time, UnixMs};

/// How far the pair has progressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The client is requesting; the server has seen nothing.
    Requesting,
    /// The server holds handshake state; the client is still requesting.
    ServerHandshake,
    /// The client is responding; the server holds handshake state.
    Responding,
    /// Both are connected.
    Connected,
    /// The client has closed; the server's connection has closed too.
    Closed,
}

const STAGES: [Stage; 5] = [
    Stage::Requesting,
    Stage::ServerHandshake,
    Stage::Responding,
    Stage::Connected,
    Stage::Closed,
];

struct Pair {
    server: Server<CanonicalAddr>,
    client: Client<CanonicalAddr>,
    client_addr: CanonicalAddr,
    s_entropy: Stream,
    c_entropy: Stream,
    now: Time,
    /// Every real datagram either side sent, for mutation.
    captured: Vec<Vec<u8>>,
    /// Held server transmits (the Challenge, while staging).
    held: Vec<Vec<u8>>,
    reference: bool,
    /// The token's server → client key, to seal the server's first Data under the
    /// reference policy, whose null scheduler sends none.
    s2c: Key,
    /// The Challenge's counter.
    challenge_counter: u64,
}

impl Pair {
    fn new(seed: u64, policy: LocalPolicy) -> Self {
        let reference = policy.is_reference();
        let mut cfg = ServerConfig::new(token_key(), PUBLIC, PID);
        cfg.policy = policy;
        let t = token(9, UNIX0, seed);
        let s2c = t.s2c_key().clone();
        Self {
            server: Server::new(cfg, &mut Stream::seeded(seed, 16), Time::ZERO).unwrap(),
            client: Client::new(ClientConfig::new(t, server_addr()), Time::ZERO).unwrap(),
            client_addr: addr(198, 51, 100, 9, 777),
            s_entropy: Stream::seeded(seed ^ 1, 24 * 8),
            c_entropy: Stream::seeded(seed ^ 2, 8),
            now: Time::ZERO,
            captured: Vec::new(),
            held: Vec::new(),
            reference,
            s2c,
            challenge_counter: 0,
        }
    }

    fn unix(&self) -> UnixMs {
        UnixMs::from_millis(UNIX0 + self.now.as_micros() / 1000)
    }

    fn deliver_to_server(&mut self, from: CanonicalAddr, d: &[u8]) {
        let mut buf = d.to_vec();
        let unix = self.unix();
        let r = self.server.handle_datagram(
            self.now,
            unix,
            RecvMeta::new(from),
            &mut buf,
            &mut self.s_entropy,
        );
        assert!(r.is_ok(), "server: {r:?} for {d:02x?}");
        while self.server.poll_delivery().is_some() {}
    }

    fn deliver_to_client(&mut self, from: CanonicalAddr, d: &[u8]) {
        let mut buf = d.to_vec();
        let r = self.client.handle_datagram(
            self.now,
            RecvMeta::new(from),
            &mut buf,
            &mut self.c_entropy,
        );
        assert!(r.is_ok(), "client: {r:?} for {d:02x?}");
        while self.client.poll_delivery().is_some() {}
    }

    fn drain_client(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 1200];
        while let Some(t) = self
            .client
            .poll_transmit(self.now, &mut SendBudget::bytes(u64::MAX), &mut buf)
            .unwrap()
        {
            out.push(buf[..t.len].to_vec());
        }
        self.captured.extend(out.iter().cloned());
        out
    }

    fn drain_server(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 1200];
        while let Some(t) = self
            .server
            .poll_transmit(self.now, &mut SendBudget::bytes(u64::MAX), &mut buf)
            .unwrap()
        {
            assert_eq!(t.destination, self.client_addr);
            out.push(buf[..t.len].to_vec());
        }
        self.captured.extend(out.iter().cloned());
        out
    }

    fn c2s(&mut self) {
        let addr = self.client_addr;
        for d in self.drain_client() {
            self.deliver_to_server(addr, &d);
        }
    }

    fn s2c(&mut self) {
        let mut ds = std::mem::take(&mut self.held);
        ds.extend(self.drain_server());
        for d in ds {
            self.deliver_to_client(server_addr(), &d);
        }
    }

    fn advance(&mut self, us: u64) {
        self.now = Time::from_micros(self.now.as_micros() + us);
        self.server.handle_timeout(self.now).unwrap();
        self.client.handle_timeout(self.now).unwrap();
    }

    fn stage_to(&mut self, stage: Stage) {
        if stage == Stage::Requesting {
            // The ConnectRequest goes out (and is captured) but is never delivered.
            self.drain_client();
            return;
        }
        self.c2s();
        self.held = self.drain_server();
        self.challenge_counter = u64::from_le_bytes(self.held[0][1..9].try_into().unwrap());
        if stage == Stage::ServerHandshake {
            return;
        }
        self.s2c();
        if stage == Stage::Responding {
            return;
        }
        self.c2s();
        self.s2c();
        self.advance(1000);
        self.c2s();
        self.s2c();
        if self.reference {
            // The server's first Data, sealed by hand at its connection's first counter. Its
            // seq is 0, so the client's acknowledgement (ack 0) names nothing the server,
            // whose null scheduler has sent nothing (n = 0), could not have sent.
            let mut d = vec![0u8; 9 + 8 + 16];
            let n = seal_packet(
                SealedType::Data,
                PID,
                self.challenge_counter + 1,
                &self.s2c,
                &mut d,
                8,
            )
            .unwrap();
            d.truncate(n);
            self.deliver_to_client(server_addr(), &d);
        }
        assert_eq!(self.client.phase(), ClientPhase::Connected);
        if stage == Stage::Connected {
            return;
        }
        self.client.disconnect().unwrap();
        self.c2s();
        assert_eq!(self.client.phase(), ClientPhase::Closed);
        assert_eq!(self.server.connections().count(), 0);
    }

    /// What no unauthenticated datagram may change.
    fn fingerprint(&self) -> (ClientPhase, usize, usize) {
        (
            self.client.phase(),
            self.server.connections().count(),
            self.server.handshake_count(),
        )
    }
}

/// A random datagram: mostly well-sized, sometimes empty or oversized, with byte 0 biased
/// toward the five packet types and the counter toward valid values.
fn arbitrary(r: &mut Rng) -> Vec<u8> {
    let len = match r.below(10) {
        0 => r.below(25) as usize,
        1 => 1190 + r.below(20) as usize,
        _ => 25 + r.below(200) as usize,
    };
    let mut d = r.bytes(len);
    if let Some(b) = d.first_mut()
        && r.below(4) != 0
    {
        *b = r.below(6) as u8;
    }
    if d.len() > 8 && r.below(2) == 0 {
        d[8] = 0;
        d[7] &= 0x1f;
    }
    d
}

/// A real datagram, changed: one byte flipped, truncated, or extended.
fn mutate(r: &mut Rng, real: &[u8]) -> Vec<u8> {
    let mut d = real.to_vec();
    match r.below(3) {
        0 => {
            let i = r.below(d.len() as u64) as usize;
            d[i] ^= 1 + r.below(255) as u8;
        }
        1 => d.truncate(r.below(d.len() as u64) as usize),
        _ => {
            let n = 1 + r.below(16) as usize;
            d.extend(r.bytes(n));
        }
    }
    d
}

fn run(seed: u64, stage: Stage, policy: LocalPolicy) {
    let reference = policy.is_reference();
    let mut p = Pair::new(seed, policy);
    p.stage_to(stage);
    let before = p.fingerprint();
    let stranger = addr(203, 0, 113, 200, 5);
    let mut r = Rng(seed.wrapping_mul(31).wrapping_add(stage as u64));
    for _ in 0..400 {
        let d = if p.captured.is_empty() || r.below(2) == 0 {
            arbitrary(&mut r)
        } else {
            let i = r.below(p.captured.len() as u64) as usize;
            let real = p.captured[i].clone();
            mutate(&mut r, &real)
        };
        let client_addr = p.client_addr;
        p.deliver_to_server(client_addr, &d);
        p.deliver_to_server(stranger, &d);
        p.deliver_to_client(server_addr(), &d);
        p.deliver_to_client(stranger, &d);
        assert_eq!(
            p.fingerprint(),
            before,
            "seed {seed} {stage:?}: {d:02x?} changed state"
        );
    }
    // Junk sent nothing that answers it.
    assert!(p.drain_server().iter().all(|d| d[0] != 1) || stage != Stage::Requesting);
    // The session is still alive: the pair completes and exchanges data.
    if stage == Stage::Closed {
        return;
    }
    for _ in 0..8 {
        p.c2s();
        p.s2c();
        p.advance(50_000);
    }
    assert_eq!(p.server.connections().count(), 1, "seed {seed} {stage:?}");
    if reference {
        // The reference policy's null scheduler sends no Data, so a handshake completed
        // after the junk leaves the client responding (nothing reaches Data step 7); one
        // staged before it was connected by the hand-sealed Data.
        assert!(
            matches!(
                p.client.phase(),
                ClientPhase::Responding | ClientPhase::Connected
            ),
            "seed {seed} {stage:?}"
        );
        return;
    }
    assert_eq!(
        p.client.phase(),
        ClientPhase::Connected,
        "seed {seed} {stage:?}"
    );
    p.client
        .send(Reliability::Reliable, b"after the junk")
        .unwrap();
    let mut got = false;
    for _ in 0..10 {
        p.advance(5_000);
        let addr = p.client_addr;
        for d in p.drain_client() {
            let mut buf = d.clone();
            let unix = p.unix();
            p.server
                .handle_datagram(p.now, unix, RecvMeta::new(addr), &mut buf, &mut p.s_entropy)
                .unwrap();
            while let Some((_, m)) = p.server.poll_delivery() {
                got |= m.bytes() == b"after the junk";
            }
        }
        p.s2c();
    }
    assert!(got, "seed {seed} {stage:?}: the message never arrived");
}

#[test]
fn arbitrary_and_mutated_datagrams_in_every_state_production_policy() {
    for seed in 0..16 {
        for stage in STAGES {
            run(seed, stage, LocalPolicy::default());
        }
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn arbitrary_and_mutated_datagrams_in_every_state_reference_policy() {
    for seed in 100..116 {
        for stage in STAGES {
            run(seed, stage, LocalPolicy::reference());
        }
    }
}
