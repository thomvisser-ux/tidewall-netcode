//! DST v0's own tests (docs/m2/PLAN.md M2-WP4 Done): a byte-identical replay, the
//! shared-stream control that must diverge, and the disjointness of the clock and fault
//! streams from the link streams (M2PREP-C3), over two test models that exercise the C13
//! seam both ways.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use netcore_base::rng::Xoshiro128ss;
use netcore_proto::conn::{ClientPhase, CloseReason, Reliability, SendError};
use netcore_proto::{ConnId, LinkStats, MessageLink, Time};

use crate::meter::Count;
use crate::network::{
    Conditions, Network, NetworkConfig, StreamMode, TokenRequest, TraceEntry, fnv1a64,
};
use crate::node::{ClientLink, ClientModel, ServerLink, ServerModel, Verdict, model_error};
use crate::paired::{Perturbation, run_paired};
use crate::stream::{StreamKind, link_stream_seed, stream_seed};
use crate::{DstError, NodeName};

/// 60 Hz, rounded to the µs.
const TICK_US: u64 = 16_667;
/// A message kind the test server treats as FATAL.
const POISON: u8 = 0xFF;

fn tick() -> NonZeroU64 {
    NonZeroU64::new(TICK_US).unwrap()
}

fn after(t: Time, us: u64) -> Time {
    t.checked_add_micros(us).unwrap()
}

/// Sends every peer an unreliable 37-byte message per tick (32 bytes from the driver
/// stream) and a reliable one every 30 ticks; logs what it receives.
#[derive(Debug, Default)]
struct TickServer {
    peers: BTreeSet<ConnId>,
    next: Option<Time>,
    tick: u32,
    log: Vec<(u64, u64, Vec<u8>)>,
    left: Vec<u64>,
    /// Per join, in join order: the size of one more reliable 0x30 message to that peer.
    join_sizes: Vec<usize>,
    joined: usize,
    /// The most peers it holds; a join beyond it is refused (a full lockstep session).
    capacity: Option<usize>,
    refused: Vec<u64>,
    /// Make `leave` fail, as a game's `on_leave` can.
    fail_leave: bool,
    /// What `stats` through the link returned for each peer at the last tick.
    link_stats: BTreeMap<u64, Option<LinkStats>>,
}

impl ServerModel for TickServer {
    fn join(
        &mut self,
        _now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        if self.capacity.is_some_and(|c| self.peers.len() >= c) {
            // A full session (lockstep's SessionFull) refuses this one peer.
            self.refused.push(peer.get());
            return Ok(Verdict::Fatal);
        }
        self.peers.insert(peer);
        let mut hello = vec![0x20];
        hello.extend_from_slice(&peer.get().to_le_bytes());
        link.send(peer, Reliability::Reliable, &hello)
            .map_err(|e| model_error(&e))?;
        if let Some(&n) = self.join_sizes.get(self.joined) {
            link.send(peer, Reliability::Reliable, &vec![0x30; n])
                .map_err(|e| model_error(&e))?;
        }
        self.joined += 1;
        Ok(Verdict::Accepted)
    }

    fn leave(&mut self, peer: ConnId) -> Result<(), DstError> {
        if !self.peers.remove(&peer) {
            // The driver gives a leave only for an accepted join.
            return Err(DstError::Model(0x3502));
        }
        if self.fail_leave {
            return Err(DstError::Model(0x3100));
        }
        self.left.push(peer.get());
        Ok(())
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError> {
        if msg.first() == Some(&POISON) {
            return Ok(Verdict::Fatal);
        }
        self.log.push((now.as_micros(), peer.get(), msg.to_vec()));
        Ok(Verdict::Accepted)
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ServerLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        let Some(mut next) = self.next else {
            self.next = Some(after(now, TICK_US));
            return Ok(());
        };
        while now >= next {
            self.tick += 1;
            for &peer in &self.peers {
                self.link_stats.insert(peer.get(), link.stats(peer));
                let mut m = vec![0x22];
                m.extend_from_slice(&self.tick.to_le_bytes());
                for _ in 0..8 {
                    m.extend_from_slice(&driver.next().to_le_bytes());
                }
                // A refused unreliable send is the model's to count; the test model drops it.
                let _ = link.send(peer, Reliability::Unreliable, &m);
                if self.tick.is_multiple_of(30) {
                    let mut r = vec![0x23];
                    r.extend_from_slice(&self.tick.to_le_bytes());
                    link.send(peer, Reliability::Reliable, &r)
                        .map_err(|e| model_error(&e))?;
                }
            }
            next = after(next, TICK_US);
        }
        self.next = Some(next);
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        Some(self.next.unwrap_or(Time::ZERO))
    }
}

/// Sends one unreliable input per tick once connected (a sequence number and a driver
/// byte), and, when `poison_at` is reached, one message the server finds FATAL.
#[derive(Debug, Default)]
struct TickClient {
    connected: bool,
    next: Option<Time>,
    seq: u32,
    poison_at: Option<u32>,
    /// At this input, one reliable message over the 16 KiB client → server maximum, which
    /// `send` refuses.
    oversize_at: Option<u32>,
    log: Vec<(u64, Vec<u8>)>,
    closed: Option<CloseReason>,
    /// What `stats` through the link returned at the last tick.
    link_stats: Option<LinkStats>,
}

impl ClientModel for TickClient {
    fn connected(&mut self, _now: Time) {
        self.connected = true;
    }

    fn closed(&mut self, reason: CloseReason) {
        self.connected = false;
        self.closed = Some(reason);
    }

    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError> {
        self.log.push((now.as_micros(), msg.to_vec()));
        Ok(Verdict::Accepted)
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ClientLink<'_>,
        driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        let mut next = self.next.unwrap_or(now);
        while now >= next {
            if self.connected {
                self.seq += 1;
                let mut m = vec![0x21];
                m.extend_from_slice(&self.seq.to_le_bytes());
                m.push(driver.next().to_le_bytes()[0]);
                let _ = link.send((), Reliability::Unreliable, &m);
                if self.poison_at == Some(self.seq) {
                    link.send((), Reliability::Reliable, &[POISON])
                        .map_err(|e| model_error(&e))?;
                }
                if self.oversize_at == Some(self.seq) {
                    let refused = link.send((), Reliability::Reliable, &vec![0x31; 16 * 1024 + 1]);
                    assert_eq!(refused, Err(SendError::TooLarge));
                }
                self.link_stats = link.stats(());
            }
            next = after(next, TICK_US);
        }
        self.next = Some(next);
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        Some(self.next.unwrap_or(Time::ZERO))
    }
}

type Net = Network<TickServer, TickClient>;

/// 10 ms latency, 5 ms jitter, 2% loss and 1% duplication per node, so RTT 40 ms and
/// every draw kind decides something.
fn lossy() -> Conditions {
    Conditions::new(10_000, 5_000, 20_000, 10_000).unwrap()
}

fn build(seed: u32, streams: StreamMode, clients: u32) -> Result<Net, DstError> {
    let config = NetworkConfig::new(seed)
        .with_streams(streams)
        .with_trace_entries(true);
    let mut net = Network::new(config);
    net.add_server("server", lossy(), TickServer::default(), |c| {
        c.flush_interval_us = tick();
    })?;
    for i in 0..clients {
        net.add_client(
            &format!("client-{i}"),
            lossy(),
            TokenRequest::new("server", i + 1),
            TickClient::default(),
            |c| c.flush_interval_us = tick(),
        )?;
    }
    Ok(net)
}

fn name(s: &str) -> NodeName {
    NodeName::new(s).unwrap()
}

/// Everything a run produced, as one digest: the trace, the meter, and both models' logs.
fn run_digest(net: &Net) -> u64 {
    let t = net.trace();
    let mut h = fnv1a64(t.digest(), &t.datagrams().to_le_bytes());
    h = fnv1a64(h, &t.bytes().to_le_bytes());
    h = fnv1a64(h, &net.meter().encode());
    for n in net.nodes() {
        if let Some(s) = net.server_model(n) {
            for (at, peer, m) in &s.log {
                h = fnv1a64(h, &at.to_le_bytes());
                h = fnv1a64(h, &peer.to_le_bytes());
                h = fnv1a64(h, m);
            }
        }
        if let Some(c) = net.client_model(n) {
            for (at, m) in &c.log {
                h = fnv1a64(h, &at.to_le_bytes());
                h = fnv1a64(h, m);
            }
        }
    }
    h
}

/// The replay pin (C16 › Determinism: "on both OSes"): this digest is checked on Windows
/// and in the WSL leg. A deliberate change to netcore-proto's bytes or timing, or to this
/// harness, moves it; update it in the same commit and say why.
const REPLAY_DIGEST: u64 = 0x3ea9_10ed_981b_7f85;

#[test]
fn one_seed_replays_byte_identically() {
    let until = Time::from_micros(3_000_000);
    let mut a = build(1, StreamMode::PerLink, 4).unwrap();
    let mut b = build(1, StreamMode::PerLink, 4).unwrap();
    a.run_until(until).unwrap();
    b.run_until(until).unwrap();

    // The run did something every draw kind decides.
    for i in 0..4 {
        let c = name(&format!("client-{i}"));
        assert_eq!(
            a.client(&c).unwrap().phase(),
            ClientPhase::Connected,
            "{c:?}"
        );
        assert!(
            a.client_model(&c).unwrap().log.len() > 100,
            "{c:?} received little"
        );
    }
    let mut lost = 0;
    let mut duplicated = 0;
    for windows in a.meter().links().values() {
        for w in windows.values() {
            lost += w.lost.datagrams;
            duplicated += w.duplicated.datagrams;
        }
    }
    assert!(
        lost > 0 && duplicated > 0,
        "lost {lost}, duplicated {duplicated}"
    );

    assert_eq!(a.trace().entries(), b.trace().entries());
    assert_eq!(a.meter(), b.meter());
    assert_eq!(a.meter().encode(), b.meter().encode());
    assert_eq!(run_digest(&a), run_digest(&b));
    eprintln!(
        "replay: trace {:#018x}, {} datagrams, {} bytes; run digest {:#018x}",
        a.trace().digest(),
        a.trace().datagrams(),
        a.trace().bytes(),
        run_digest(&a)
    );
    assert_eq!(run_digest(&a), REPLAY_DIGEST, "the replay pin moved");
}

/// A control for the replay: the digest sees the seed, so an equal digest is evidence.
#[test]
fn another_seed_diverges() {
    let until = Time::from_micros(1_000_000);
    let mut a = build(1, StreamMode::PerLink, 2).unwrap();
    let mut b = build(2, StreamMode::PerLink, 2).unwrap();
    a.run_until(until).unwrap();
    b.run_until(until).unwrap();
    assert_ne!(run_digest(&a), run_digest(&b));
    // Even the first datagram, client-0's ConnectRequest, differs: its token's nonce and
    // sealed part come from the server's TokenKeys stream (M2PREP-P3).
    let first = |n: &Net| {
        n.trace()
            .entries()
            .unwrap()
            .iter()
            .find(|e| e.src == name("client-0"))
            .unwrap()
            .bytes
            .clone()
    };
    assert_ne!(first(&a), first(&b));
}

/// The per-fast-client projection: every datagram on a link that touches the client.
fn fast_client_links(net: &Net) -> BTreeMap<NodeName, Vec<TraceEntry>> {
    let mut out = BTreeMap::new();
    for i in 0..3 {
        let c = name(&format!("client-{i}"));
        let entries = net
            .trace()
            .entries()
            .unwrap()
            .iter()
            .filter(|e| e.src == c || e.dst.as_ref() == Some(&c))
            .cloned()
            .collect::<Vec<_>>();
        out.insert(c, entries);
    }
    out
}

fn paired(streams: StreamMode) -> crate::PairedOutcome<BTreeMap<NodeName, Vec<TraceEntry>>> {
    let perturbation = Perturbation {
        node: name("client-3"),
        conditions: Conditions::new(60_000, 30_000, 300_000, 50_000).unwrap(),
        from: Time::from_micros(1_000_000),
    };
    run_paired(
        || build(5, streams, 4),
        &perturbation,
        Time::from_micros(3_000_000),
        fast_client_links,
    )
    .unwrap()
}

/// Per-link streams: degrading one client from t₁ changes nothing on any other client's
/// links, byte for byte and µs for µs.
#[test]
fn a_perturbed_client_shifts_no_other_link() {
    let out = paired(StreamMode::PerLink);
    for (c, entries) in &out.base {
        assert!(entries.len() > 200, "{c:?} carried little");
    }
    assert!(out.equal(), "a fast client's links changed");
}

/// The shared-stream control (TS's `streams: 'shared'`) must diverge, or the test above
/// proves nothing.
#[test]
fn the_shared_stream_control_diverges() {
    let out = paired(StreamMode::Shared);
    assert!(!out.equal(), "the shared control did not diverge");
}

// ---- disjointness (M2PREP-C3) --------------------------------------------------------

/// A planted collision found by search: at seed 1, link `node-285` → `node-1422` has the
/// seed of `node-5398`'s `Clock` stream (0xc4bc1869).
const PLANTED: (u32, &str, &str, &str) = (1, "node-285", "node-1422", "node-5398");

#[test]
fn the_planted_collision_is_real() {
    let (seed, a, b, c) = PLANTED;
    assert_eq!(link_stream_seed(seed, &name(a), &name(b)), 0xc4bc_1869);
    assert_eq!(stream_seed(seed, StreamKind::Clock, &name(c)), 0xc4bc_1869);
}

fn servers(seed: u32, names: &[&str]) -> (Net, Vec<Result<(), DstError>>) {
    let mut net = Network::new(NetworkConfig::new(seed));
    let r = names
        .iter()
        .map(|n| net.add_server(n, Conditions::PERFECT, TickServer::default(), |_| {}))
        .collect();
    (net, r)
}

#[test]
fn a_clock_stream_that_equals_a_link_stream_is_refused_in_either_order() {
    let (seed, a, b, c) = PLANTED;
    // The clock stream's node arrives last.
    let (net, r) = servers(seed, &[a, b, c]);
    assert_eq!(r, vec![Ok(()), Ok(()), Err(DstError::StreamCollision)]);
    assert_eq!(net.nodes().count(), 2, "a refused add changes nothing");
    // The link's second node arrives last.
    let (net, r) = servers(seed, &[c, a, b]);
    assert_eq!(r, vec![Ok(()), Ok(()), Err(DstError::StreamCollision)]);
    assert_eq!(net.nodes().count(), 2);
    // Control: the same three names at another seed collide nowhere.
    let (_, r) = servers(seed + 1, &[a, b, c]);
    assert!(r.iter().all(Result::is_ok));
}

/// splitmix64, the test generator (M1's).
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// An independent oracle: the encodings, rebuilt here from C16's text, never coincide, and
/// whether any non-link seed of the roster equals another stream's seed.
fn oracle_collides(seed: u32, roster: &[NodeName]) -> bool {
    let link = |a: &NodeName, b: &NodeName| {
        let mut e = seed.to_le_bytes().to_vec();
        e.extend_from_slice(&(a.as_bytes().len() as u32).to_le_bytes());
        e.extend_from_slice(a.as_bytes());
        e.extend_from_slice(&(b.as_bytes().len() as u32).to_le_bytes());
        e.extend_from_slice(b.as_bytes());
        e
    };
    let non_link = |k: u8, a: &NodeName| {
        let mut e = seed.to_le_bytes().to_vec();
        e.extend_from_slice(&u32::MAX.to_le_bytes());
        e.push(k);
        e.extend_from_slice(&(a.as_bytes().len() as u32).to_le_bytes());
        e.extend_from_slice(a.as_bytes());
        e
    };
    let mut links = Vec::new();
    for a in roster {
        for b in roster {
            if a != b {
                links.push(link(a, b));
            }
        }
    }
    let mut others = Vec::new();
    for a in roster {
        for k in 0..5 {
            others.push(non_link(k, a));
        }
    }
    // Structural disjointness: bytes 4..8 are a name length (1..=64) in a link encoding
    // and 0xFFFFFFFF in every other, so no encoding of one class equals one of the other.
    for l in &links {
        assert!((1..=64).contains(&u32::from_le_bytes(l[4..8].try_into().unwrap())));
        assert!(!others.contains(l));
    }
    let digest = |e: &Vec<u8>| netcore_base::hash::fnv1a32(e);
    let link_seeds: BTreeSet<u32> = links.iter().map(digest).collect();
    let mut seen = BTreeSet::new();
    others
        .iter()
        .map(digest)
        .any(|s| link_seeds.contains(&s) || !seen.insert(s))
}

/// Over seeded rosters of random names (1..=64 bytes, multi-byte UTF-8 included), the
/// network admits a roster exactly when the oracle finds no non-link collision, so a clock
/// or fault stream never shares a seed with a link stream in a run.
#[test]
fn clock_and_fault_streams_never_share_a_link_streams_seed() {
    let alphabet: Vec<char> = "abcxyz-019:é€".chars().collect();
    let mut g = Gen(0x5EED_D157);
    let mut admitted = 0;
    for case in 0..300 {
        let seed = g.next() as u32;
        let size = 2 + g.below(10) as usize;
        let mut roster: Vec<NodeName> = Vec::new();
        while roster.len() < size {
            let len = 1 + g.below(20) as usize;
            let s: String = (0..len)
                .map(|_| alphabet[g.below(alphabet.len() as u64) as usize])
                .collect();
            let Ok(n) = NodeName::new(&s) else { continue };
            if !roster.contains(&n) {
                roster.push(n);
            }
        }
        let names: Vec<&str> = roster.iter().map(NodeName::as_str).collect();
        let (_, r) = servers(seed, &names);
        let refused = r.contains(&Err(DstError::StreamCollision));
        assert_eq!(refused, oracle_collides(seed, &roster), "case {case}");
        admitted += usize::from(!refused);
    }
    // The planted roster, through the same oracle: the positive control.
    let (seed, a, b, c) = PLANTED;
    assert!(oracle_collides(seed, &[name(a), name(b), name(c)]));
    assert!(
        admitted > 250,
        "the generator found collisions everywhere: {admitted}"
    );
}

/// The reference rosters (a server and 64 clients, as R64), as both harnesses name them,
/// under seeds 1..=8: no stream collides at all, link streams included, so a bandwidth
/// record's links are uncorrelated.
#[test]
fn the_reference_rosters_collide_nowhere() {
    // The Rust harness's names, and the TS harness's socket addresses (examples/harness.ts:
    // SERVER_ADDRESS and `client${i}:5000`), whose streams the TS harness derives the same
    // way (review G).
    let rust: Vec<String> = std::iter::once("server".to_owned())
        .chain((0..64).map(|i| format!("client-{i}")))
        .collect();
    let ts: Vec<String> = std::iter::once("server:40000".to_owned())
        .chain((0..64).map(|i| format!("client{i}:5000")))
        .collect();
    for roster in [rust, ts] {
        let names: Vec<&str> = roster.iter().map(String::as_str).collect();
        for seed in 1..=8 {
            let (net, r) = servers(seed, &names);
            assert!(r.iter().all(Result::is_ok), "{} seed {seed}", names[0]);
            assert_eq!(net.link_collisions(), 0, "{} seed {seed}", names[0]);
        }
    }
}

/// Non-link anchors, the same values TS's harness pins (ts/test/dst-replay.test.ts), so the
/// two harnesses derive one key and entropy layout.
#[test]
fn non_link_streams_match_the_ts_harness_anchors() {
    for (seed, kind, node, want) in [
        (1, StreamKind::Clock, "server", 0xc0fa_5361_u32),
        (1, StreamKind::TokenKeys, "server", 0x1a97_9f04),
        (1, StreamKind::ProtocolEntropy, "client-0", 0x066a_c279),
        (7, StreamKind::Driver, "client0:5000", 0x02b6_336e),
        (1, StreamKind::TokenKeys, "server:40000", 0x82ed_6a44),
        (1, StreamKind::ProtocolEntropy, "server:40000", 0x14fe_e96a),
        (1, StreamKind::PolicyEntropy, "server:40000", 0x8644_d1f3),
        (1, StreamKind::ProtocolEntropy, "client0:5000", 0x8024_68eb),
    ] {
        assert_eq!(
            stream_seed(seed, kind, &name(node)),
            want,
            "{kind:?} {node}"
        );
    }
}

// ---- the driver and the meter --------------------------------------------------------

#[test]
fn a_fatal_message_closes_its_connection_and_the_model_sees_the_leave() {
    // client-1 poisons its fifth input; client-0 never does.
    let mut poisoned = Network::new(NetworkConfig::new(3));
    poisoned
        .add_server("server", Conditions::PERFECT, TickServer::default(), |_| {})
        .unwrap();
    for (i, poison) in [(0, None), (1, Some(5))] {
        let model = TickClient {
            poison_at: poison,
            ..TickClient::default()
        };
        poisoned
            .add_client(
                &format!("client-{i}"),
                Conditions::PERFECT,
                TokenRequest::new("server", i + 1),
                model,
                |_| {},
            )
            .unwrap();
    }
    poisoned.run_until(Time::from_micros(1_000_000)).unwrap();
    let s = poisoned.server_model(&name("server")).unwrap();
    assert_eq!(s.left.len(), 1, "exactly one leave");
    assert_eq!(s.peers.len(), 1);
    let c1 = poisoned.client_model(&name("client-1")).unwrap();
    assert_eq!(c1.closed, Some(CloseReason::PeerDisconnect));
    let c0 = poisoned.client(&name("client-0")).unwrap();
    assert_eq!(c0.phase(), ClientPhase::Connected);
}

#[test]
fn oversize_unknown_and_undeliverable_drops_are_metered_by_cause() {
    // An MTU below a ConnectRequest: every one is oversize and draws nothing.
    let config = NetworkConfig::new(4).with_mtu(100).unwrap();
    let mut net: Net = Network::new(config);
    net.add_server("server", Conditions::PERFECT, TickServer::default(), |_| {})
        .unwrap();
    net.add_client(
        "client-0",
        Conditions::PERFECT,
        TokenRequest::new("server", 1),
        TickClient::default(),
        |_| {},
    )
    .unwrap();
    net.run_until(Time::from_micros(250_000)).unwrap();
    let link = &net.meter().links()[&(name("client-0"), Some(name("server")))];
    let total = |f: fn(&crate::meter::LinkWindow) -> Count| {
        link.values().map(f).fold(0, |a, c| a + c.datagrams)
    };
    assert!(total(|w| w.sent) >= 3, "the handshake resends every 100 ms");
    assert_eq!(total(|w| w.sent), total(|w| w.oversize));
    assert_eq!(total(|w| w.delivered), 0);

    // A closed destination: what arrives is undeliverable.
    let mut net = build(4, StreamMode::PerLink, 1).unwrap();
    net.close_node("server").unwrap();
    net.run_until(Time::from_micros(250_000)).unwrap();
    let link = &net.meter().links()[&(name("client-0"), Some(name("server")))];
    let undeliverable: u64 = link.values().map(|w| w.undeliverable.datagrams).sum();
    let lost: u64 = link.values().map(|w| w.lost.datagrams).sum();
    let sent: u64 = link.values().map(|w| w.sent.datagrams).sum();
    let in_flight = sent - undeliverable - lost;
    assert!(undeliverable > 0);
    assert!(
        in_flight <= 2,
        "only the last resends may still be in flight"
    );

    assert_eq!(NetworkConfig::new(1).with_mtu(0), Err(DstError::InvalidMtu));
    assert_eq!(
        NetworkConfig::new(1).with_mtu(1201),
        Err(DstError::InvalidMtu)
    );
    assert_eq!(
        Conditions::new(0, 0, 1_000_001, 0),
        Err(DstError::InvalidConditions)
    );
    assert!(Conditions::new(0, 0, 1_000_000, 1_000_000).is_ok());
}

#[test]
fn building_refuses_bad_names_duplicates_and_clients_of_clients() {
    let mut net = build(6, StreamMode::PerLink, 1).unwrap();
    let c = || TickClient::default();
    assert_eq!(
        net.add_client(
            "",
            Conditions::PERFECT,
            TokenRequest::new("server", 9),
            c(),
            |_| {}
        ),
        Err(DstError::InvalidName)
    );
    assert_eq!(
        net.add_client(
            "client-0",
            Conditions::PERFECT,
            TokenRequest::new("server", 9),
            c(),
            |_| {}
        ),
        Err(DstError::DuplicateNode)
    );
    assert_eq!(
        net.add_client(
            "x",
            Conditions::PERFECT,
            TokenRequest::new("nobody", 9),
            c(),
            |_| {}
        ),
        Err(DstError::UnknownNode)
    );
    assert_eq!(
        net.add_client(
            "x",
            Conditions::PERFECT,
            TokenRequest::new("client-0", 9),
            c(),
            |_| {}
        ),
        Err(DstError::NotAServer)
    );
    assert!(matches!(
        net.add_client(
            "x",
            Conditions::PERFECT,
            TokenRequest {
                server: "server",
                client_id: 9,
                user_data: &[0; 257]
            },
            c(),
            |_| {}
        ),
        Err(DstError::Issue(_))
    ));
    assert!(matches!(
        net.add_server("s2", Conditions::PERFECT, TickServer::default(), |cfg| {
            cfg.public_address.clear();
        }),
        Err(DstError::Config(_))
    ));
    assert_eq!(
        net.set_conditions("nobody", Conditions::PERFECT),
        Err(DstError::UnknownNode)
    );
    // A refused client issues nothing: the next token is the one an untouched run issues.
    let mut fresh = build(6, StreamMode::PerLink, 1).unwrap();
    for n in [&mut net, &mut fresh] {
        n.add_client(
            "late",
            Conditions::PERFECT,
            TokenRequest::new("server", 9),
            c(),
            |_| {},
        )
        .unwrap();
        n.run_until(Time::from_micros(50_000)).unwrap();
    }
    assert_eq!(net.trace().entries(), fresh.trace().entries());
}

/// A model that always has work now and never does it.
#[derive(Debug, Default)]
struct Stuck;

impl ClientModel for Stuck {
    fn receive(&mut self, _now: Time, _msg: &[u8]) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }

    fn update(
        &mut self,
        _now: Time,
        _link: &mut ClientLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        Some(Time::ZERO)
    }
}

#[test]
fn a_model_that_never_lets_time_move_is_refused_as_stalled() {
    let mut net: Network<TickServer, Stuck> = Network::new(NetworkConfig::new(1));
    net.add_server("server", Conditions::PERFECT, TickServer::default(), |_| {})
        .unwrap();
    net.add_client(
        "client-0",
        Conditions::PERFECT,
        TokenRequest::new("server", 1),
        Stuck,
        |_| {},
    )
    .unwrap();
    assert_eq!(net.run_until(Time::from_micros(1)), Err(DstError::Stalled));
    assert_eq!(net.step(), Err(DstError::Stalled), "the fault is terminal");
    assert_eq!(net.fault(), Some(DstError::Stalled));
}

#[test]
fn the_seam_meters_payload_by_kind_and_reports_link_stats() {
    let mut net = build(8, StreamMode::PerLink, 1).unwrap();
    net.run_until(Time::from_micros(2_000_000)).unwrap();
    let server = net.meter().payload_record()[&name("server")].clone();
    let kinds: BTreeSet<(Option<u8>, bool)> = server
        .keys()
        .map(|(_, _, k)| (k.kind, k.reliable))
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([(Some(0x20), true), (Some(0x22), false), (Some(0x23), true)])
    );
    let unreliable: u64 = server
        .iter()
        .filter(|((_, _, k), _)| k.kind == Some(0x22))
        .map(|(_, p)| p.accepted.bytes)
        .sum();
    let messages: u64 = server
        .iter()
        .filter(|((_, _, k), _)| k.kind == Some(0x22))
        .map(|(_, p)| p.accepted.datagrams)
        .sum();
    assert_eq!(unreliable, messages * 37);
    // The server's link sees the client's RTT through the seam.
    let s = net.server(&name("server")).unwrap();
    let conn = s.connections().next().unwrap();
    let stats = MessageLink::stats(s, conn).unwrap();
    assert!(stats.srtt_us.is_some() && stats.rttvar_us.is_some());
}

/// Review B: the seam's payload is per destination, so two clients' messages of one kind
/// are told apart (C16 › Meter; C17 reports payload per client and direction).
#[test]
fn seam_payload_is_metered_per_destination() {
    let mut net: Net = Network::new(NetworkConfig::new(11));
    let server = TickServer {
        join_sizes: vec![900, 100],
        ..TickServer::default()
    };
    net.add_server("server", Conditions::PERFECT, server, |_| {})
        .unwrap();
    for i in 0..2 {
        net.add_client(
            &format!("client-{i}"),
            Conditions::PERFECT,
            TokenRequest::new("server", i + 1),
            TickClient::default(),
            |_| {},
        )
        .unwrap();
    }
    net.run_until(Time::from_micros(500_000)).unwrap();
    let key = crate::meter::PayloadKey {
        kind: Some(0x30),
        reliable: true,
    };
    let record = &net.meter().payload_record()[&name("server")];
    for (client, bytes) in [("client-0", 900), ("client-1", 100)] {
        assert_eq!(
            record[&(0, Some(name(client)), key)].accepted,
            Count {
                datagrams: 1,
                bytes
            },
            "{client}"
        );
    }
    // A client's submissions are for its server.
    let c0 = &net.meter().payload_record()[&name("client-0")];
    assert!(
        c0.keys()
            .all(|(_, dst, _)| dst.as_ref() == Some(&name("server")))
    );
    assert!(!c0.is_empty());
}

/// Review C: a model that refuses a join closes that one peer, and the run goes on; the
/// refused peer never gets a `leave`.
#[test]
fn a_refused_join_closes_only_that_peer() {
    let mut net: Net = Network::new(NetworkConfig::new(12));
    let server = TickServer {
        capacity: Some(2),
        ..TickServer::default()
    };
    net.add_server("server", Conditions::PERFECT, server, |_| {})
        .unwrap();
    for i in 0..3 {
        net.add_client(
            &format!("client-{i}"),
            Conditions::PERFECT,
            TokenRequest::new("server", i + 1),
            TickClient::default(),
            |_| {},
        )
        .unwrap();
    }
    assert_eq!(net.run_until(Time::from_micros(1_000_000)), Ok(()));
    let s = net.server_model(&name("server")).unwrap();
    assert_eq!(s.peers.len(), 2);
    assert_eq!(s.refused.len(), 1);
    assert!(s.left.is_empty(), "a refused join gets no leave");
    let closed: Vec<_> = (0..3)
        .filter(|i| {
            net.client(&name(&format!("client-{i}"))).unwrap().phase() == ClientPhase::Closed
        })
        .collect();
    assert_eq!(closed.len(), 1);
}

/// Review C: `leave` is fallible, and its error ends the run like any model error.
#[test]
fn a_failing_leave_ends_the_run_with_the_model_error() {
    let mut net: Net = Network::new(NetworkConfig::new(13));
    let server = TickServer {
        fail_leave: true,
        ..TickServer::default()
    };
    net.add_server("server", Conditions::PERFECT, server, |_| {})
        .unwrap();
    let model = TickClient {
        poison_at: Some(3),
        ..TickClient::default()
    };
    net.add_client(
        "client-0",
        Conditions::PERFECT,
        TokenRequest::new("server", 1),
        model,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        net.run_until(Time::from_micros(1_000_000)),
        Err(DstError::Model(0x3100))
    );
}

/// Review I: the seam's wiring, end to end. A model's `stats` through its link is the
/// endpoint's; a refused send is metered as refused; and a planted link-link seed collision
/// is counted.
#[test]
fn the_seam_reports_stats_and_refusals_and_link_collisions_are_counted() {
    let mut net: Net = Network::new(NetworkConfig::new(14));
    net.add_server("server", lossy(), TickServer::default(), |_| {})
        .unwrap();
    let model = TickClient {
        oversize_at: Some(5),
        ..TickClient::default()
    };
    net.add_client(
        "client-0",
        lossy(),
        TokenRequest::new("server", 1),
        model,
        |_| {},
    )
    .unwrap();
    net.run_until(Time::from_micros(2_000_000)).unwrap();

    let server = net.server(&name("server")).unwrap();
    let conn = server.connections().next().unwrap();
    let seen = net.server_model(&name("server")).unwrap().link_stats[&conn.get()];
    assert!(
        seen.is_some_and(|s| s.srtt_us.is_some() && s.rttvar_us.is_some()),
        "{seen:?}"
    );
    let seen = net.client_model(&name("client-0")).unwrap().link_stats;
    assert!(
        seen.is_some_and(|s| s.srtt_us.is_some() && s.rttvar_us.is_some()),
        "{seen:?}"
    );

    let key = crate::meter::PayloadKey {
        kind: Some(0x31),
        reliable: true,
    };
    let record = &net.meter().payload_record()[&name("client-0")];
    let refused: Vec<_> = record
        .iter()
        .filter(|((_, _, k), _)| *k == key)
        .map(|((_, dst, _), p)| (dst.clone(), p.accepted, p.refused))
        .collect();
    assert_eq!(
        refused,
        vec![(
            Some(name("server")),
            Count::default(),
            Count {
                datagrams: 1,
                bytes: 16 * 1024 + 1
            }
        )]
    );

    // Found by search: at seed 1, links n125 -> n8 and n389 -> n222 share 0x4edc1770.
    assert_eq!(
        link_stream_seed(1, &name("n125"), &name("n8")),
        link_stream_seed(1, &name("n389"), &name("n222"))
    );
    let (net, r) = servers(1, &["n125", "n8", "n389", "n222"]);
    assert!(
        r.iter().all(Result::is_ok),
        "a link-link collision is counted, not refused"
    );
    assert_eq!(net.link_collisions(), 1);
    let (net, _) = servers(1, &["n125", "n8", "n389"]);
    assert_eq!(
        net.link_collisions(),
        0,
        "control: one side of the pair alone"
    );
}

/// A server model that never has work: a node that only receives.
#[derive(Debug, Default)]
struct Idle;

impl ServerModel for Idle {
    fn join(
        &mut self,
        _now: Time,
        _peer: ConnId,
        _link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }

    fn leave(&mut self, _peer: ConnId) -> Result<(), DstError> {
        Ok(())
    }

    fn receive(&mut self, _now: Time, _peer: ConnId, _msg: &[u8]) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }

    fn update(
        &mut self,
        _now: Time,
        _link: &mut ServerLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        None
    }
}

/// Review H: deliveries at one µs to different nodes go in node-name order, not TS's
/// enqueue order (C16 › Driver loop states the difference); to one node, in enqueue order.
#[test]
fn a_same_microsecond_tie_delivers_by_node_name_then_enqueue_order() {
    let mut net: Network<Idle, TickClient> = Network::new(NetworkConfig::new(15));
    for n in ["src", "aa", "zz"] {
        net.add_server(n, Conditions::PERFECT, Idle, |_| {})
            .unwrap();
    }
    let (src, aa, zz) = (name("src"), name("aa"), name("zz"));
    // zz is enqueued first, then aa twice; zero latency and jitter put all three at 0 µs.
    for (dst, byte) in [(&zz, 1u8), (&aa, 2), (&aa, 3)] {
        assert_eq!(net.inject(&src, dst, &[byte; 30]), Ok(vec![Time::ZERO]));
    }
    let drops =
        |n: &Network<Idle, TickClient>, who: &NodeName| n.server(who).unwrap().drops().clone();
    let mut order = Vec::new();
    for _ in 0..3 {
        let (a0, z0) = (drops(&net, &aa), drops(&net, &zz));
        assert_eq!(net.step(), Ok(Some(Time::ZERO)));
        let (a1, z1) = (drops(&net, &aa), drops(&net, &zz));
        order.push(match (a0 != a1, z0 != z1) {
            (true, false) => "aa",
            (false, true) => "zz",
            other => panic!("one step, one delivery: {other:?}"),
        });
    }
    assert_eq!(
        order,
        ["aa", "aa", "zz"],
        "TS's enqueue order would be zz, aa, aa"
    );
    assert_eq!(net.step(), Ok(None));
}

/// Review G: TS's per-packet decisions, computed by TS SimNetwork (ts/test/dst-vector.ts) and
/// committed, decided the same here: loss and duplication exactly, each copy's delay within
/// the integer jitter's flooring (C16: under 2 µs per hop).
#[test]
fn per_packet_decisions_match_the_ts_vector() {
    const VECTOR: &str = include_str!("../data/per-packet.tsv");
    // ts/test/dst-vector.ts's VECTOR_NODES and VECTOR_SEED.
    let nodes = [
        (
            "server:40000",
            Conditions::new(10_000, 7_000, 200_000, 150_000).unwrap(),
        ),
        (
            "client0:5000",
            Conditions::new(15_000, 3_000, 100_000, 50_000).unwrap(),
        ),
        (
            "client1:5000",
            Conditions::new(5_000, 11_000, 300_000, 250_000).unwrap(),
        ),
    ];
    let mut net: Network<Idle, TickClient> = Network::new(NetworkConfig::new(3));
    for (n, c) in nodes {
        net.add_server(n, c, Idle, |_| {}).unwrap();
    }
    let (mut rows, mut lost, mut doubled) = (0, 0, 0);
    for line in VECTOR.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        let [i, src, dst, len, at_ms, fate] = f[..] else {
            panic!("bad row {line:?}");
        };
        let at_us = at_ms.parse::<u64>().unwrap() * 1000;
        net.run_until(Time::from_micros(at_us)).unwrap();
        let arrivals = net
            .inject(&name(src), &name(dst), &vec![0; len.parse().unwrap()])
            .unwrap();
        let mut got: Vec<u64> = arrivals.iter().map(|t| t.as_micros() - at_us).collect();
        got.sort_unstable();
        if fate == "lost" {
            assert!(
                got.is_empty(),
                "packet {i}: TS lost it, Rust delivered {got:?}"
            );
            lost += 1;
            continue;
        }
        let want: Vec<f64> = fate.split(',').map(|x| x.parse().unwrap()).collect();
        assert_eq!(
            got.len(),
            want.len(),
            "packet {i}: copies, TS {want:?}, Rust {got:?}"
        );
        for (g, w) in got.iter().zip(&want) {
            let gap = w - *g as f64;
            assert!(
                (0.0..2.0).contains(&gap),
                "packet {i}: TS {w} us, Rust {g} us"
            );
        }
        doubled += usize::from(want.len() == 2);
        rows += 1;
    }
    assert!(
        rows > 100 && lost > 50 && doubled > 30,
        "{rows} {lost} {doubled}"
    );
}
