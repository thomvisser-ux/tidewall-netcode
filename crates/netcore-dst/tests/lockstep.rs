//! The lockstep port under DST v0 (docs/m2/PLAN.md M2-WP2; C15 over C16): an adapter from
//! netcore-lockstep's server and client to DST's `ServerModel` and `ClientModel`, and an
//! arena session of two and of eight players over lossy, jittery, duplicating links that
//! replays byte-identically, converges (every client's confirmed state hashes to the
//! server's at the same tick) and never mismatches a hash report.
//!
//! The adapters (`netcore_dst::lockstep`, lifted from this file by M2-WP5) are driven on TS's
//! harness cadence, a 5 ms grid (`runLockstep`'s `stepMs`, through `netcore_dst::cadence`),
//! and the bots play TS's `botInput(slot, localTick + 1)`.

use std::num::NonZeroU64;

use netcore_dst::cadence::Paced;
use netcore_dst::lockstep::{ClientNode, ServerNode};
use netcore_dst::network::fnv1a64;
use netcore_dst::{Conditions, Network, NetworkConfig, NodeName, StreamMode, TokenRequest};
use netcore_lockstep::client::{Client, ClientConfig};
use netcore_lockstep::server::{Server, ServerConfig};
use netcore_lockstep::wire::TickRate;
use netcore_proto::{ConnId, Time};
use netcore_sim::PlayerCount;
use netcore_sim::arena::{Arena, bot_input};

/// TS's harness step, 5 ms.
const GRID_US: u64 = 5_000;
/// 60 Hz, rounded to the µs: the scheduler's flush interval, so the packet rate is the tick
/// rate (C16 › Driver loop).
const TICK_US: u64 = 16_667;

fn grid() -> NonZeroU64 {
    NonZeroU64::new(GRID_US).unwrap()
}

type Net = Network<Paced<ServerNode<Arena>>, Paced<ClientNode<Arena>>>;

/// 20 ms one way (RTT ≥ 40 ms), 4 ms of jitter, 2% loss and 0.5% duplication per node.
fn lossy() -> Conditions {
    Conditions::new(20_000, 4_000, 20_000, 5_000).unwrap()
}

fn build(seed: u32, players: u8) -> Net {
    let tick = NonZeroU64::new(TICK_US).unwrap();
    let config = NetworkConfig::new(seed)
        .with_streams(StreamMode::PerLink)
        .with_trace_entries(false);
    let mut net = Network::new(config);
    let session = ServerConfig::new(
        PlayerCount::new(players).unwrap(),
        TickRate::new(60).unwrap(),
        seed,
    );
    let model = Paced::new(
        ServerNode::new(
            Server::new(Arena::new(), session).unwrap(),
            Arena::new(),
            true,
        ),
        Time::from_micros(GRID_US),
        grid(),
    );
    net.add_server("server", lossy(), model, |c| c.flush_interval_us = tick)
        .unwrap();
    for i in 0..u32::from(players) {
        let client = Client::new(Arena::new(), ClientConfig::new()).unwrap();
        let model = Paced::new(
            ClientNode::new(client, Arena::new(), bot_input, true),
            Time::from_micros(GRID_US),
            grid(),
        );
        net.add_client(
            &format!("client-{i}"),
            lossy(),
            TokenRequest::new("server", i + 1),
            model,
            |c| c.flush_interval_us = tick,
        )
        .unwrap();
    }
    net
}

fn name(s: &str) -> NodeName {
    NodeName::new(s).unwrap()
}

/// The trace, the meter, and every model's record, as one digest.
fn run_digest(net: &Net) -> u64 {
    let t = net.trace();
    let mut h = fnv1a64(t.digest(), &t.datagrams().to_le_bytes());
    h = fnv1a64(h, &net.meter().encode());
    for n in net.nodes() {
        if let Some(s) = net.server_model(n) {
            for (t, x) in s.model.hashes.as_ref().unwrap() {
                h = fnv1a64(h, &t.to_le_bytes());
                h = fnv1a64(h, &x.to_le_bytes());
            }
        }
        if let Some(c) = net.client_model(n) {
            for (t, x) in c.model.log.as_ref().unwrap() {
                h = fnv1a64(h, &t.to_le_bytes());
                h = fnv1a64(h, &x.to_le_bytes());
            }
            let s = c.model.client.stats();
            for v in [
                s.catch_up_ticks,
                s.held_ticks,
                s.hash_reports,
                s.unreliable_refused,
            ] {
                h = fnv1a64(h, &v.to_le_bytes());
            }
        }
    }
    h
}

/// Runs `players` for `secs` and checks convergence; returns the run's digest.
fn session(seed: u32, players: u8, secs: u64) -> (Net, u64) {
    let mut net = build(seed, players);
    net.run_until(Time::from_micros(secs * 1_000_000)).unwrap();
    let server = &net.server_model(&name("server")).unwrap().model;
    let head = server.server.head().unwrap().get();
    // 60 Hz from the first update at 5 ms: about 60 × secs ticks.
    assert!(
        u64::from(head) + 3 >= 60 * secs - 1,
        "the server stalled at {head}"
    );
    assert_eq!(server.fatal, 0);
    let mut compared = 0;
    let mut lost = 0;
    for w in net.meter().links().values() {
        for x in w.values() {
            lost += x.lost.datagrams;
        }
    }
    assert!(
        lost > 0,
        "the links lost nothing: the run proves less than it claims"
    );
    for i in 0..players {
        let c = &net
            .client_model(&name(&format!("client-{i}")))
            .unwrap()
            .model;
        let confirmed = c.client.confirmed_tick().unwrap().get();
        assert!(
            head - confirmed < 30,
            "client {i} is {} ticks behind",
            head - confirmed
        );
        for (t, h) in c.log.as_ref().unwrap() {
            if let Some(want) = server.hashes.as_ref().unwrap().get(t) {
                assert_eq!(h, want, "client {i} diverged at tick {t}");
                compared += 1;
            }
        }
        assert!(c.client.stats().hash_reports > 0);
    }
    // Every client's hash reports matched the server's: no mismatch on any player, and none
    // fell behind the history.
    let conns: Vec<ConnId> = net.server(&name("server")).unwrap().connections().collect();
    assert_eq!(conns.len(), usize::from(players));
    for p in conns {
        let s = server.server.player_stats(p).unwrap();
        assert_eq!(s.hash_mismatches, 0);
        assert_eq!(s.behind_history, 0);
    }
    // Each client was compared at many ticks.
    assert!(
        compared > 100 * u32::from(players),
        "only {compared} comparisons"
    );
    let digest = run_digest(&net);
    (net, digest)
}

/// The replay pin (C16 › Determinism, "on both OSes"): checked on Windows and in the WSL
/// leg. A deliberate change to netcore-proto's or netcore-lockstep's bytes or timing, or to
/// this harness, moves it; update it in the same commit and say why.
const L2_DIGEST: u64 = 0xa60c_4eb5_3899_1460;

#[test]
fn an_l2_arena_session_replays_byte_identically_and_converges() {
    let (a, da) = session(1, 2, 6);
    let (b, db) = session(1, 2, 6);
    assert_eq!(a.trace().digest(), b.trace().digest());
    assert_eq!(a.meter().encode(), b.meter().encode());
    assert_eq!(da, db);
    eprintln!(
        "lockstep L2: trace {:#018x}, {} datagrams; run digest {da:#018x}",
        a.trace().digest(),
        a.trace().datagrams()
    );
    assert_eq!(da, L2_DIGEST, "the replay pin moved");
}

#[test]
fn an_l8_arena_session_converges_and_another_seed_diverges() {
    let (_, d1) = session(3, 8, 4);
    let (_, d2) = session(4, 8, 4);
    assert_ne!(
        d1, d2,
        "the digest sees the seed, so an equal digest is evidence"
    );
}
