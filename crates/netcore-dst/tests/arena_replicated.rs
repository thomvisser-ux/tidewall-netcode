//! An `arena_replicated` session under DST v0 (docs/m2/PLAN.md M2-WP3; C15 over C13 and
//! C16): the replication server and clients wired to the network through
//! `netcore_dst::replication`'s `ServerNode` and `ClientNode`, over real C7 endpoints with
//! loss, duplication and jitter.
//!
//! - One seed replays byte for byte: the transmit trace, the meter and every model's log,
//!   and a pinned digest of them, checked on Windows and in the WSL leg.
//! - Another seed diverges (the control).
//! - Every client ends holding exactly the server's world at its newest snapshot tick.

use std::num::NonZeroU64;

use netcore_dst::network::fnv1a64;
use netcore_dst::replication::{ClientNode, ServerNode};
use netcore_dst::{Conditions, Network, NetworkConfig, NodeName, StreamMode, TokenRequest};
use netcore_proto::Time;
use netcore_replication::client::{ClientConfig, ReplicationClient};
use netcore_replication::server::{ReplicationServer, ServerConfig};
use netcore_sim::arena::bot_input;
use netcore_sim::arena_replicated::{AVATAR, ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, Slot, Tick};

/// 60 Hz, rounded up to the µs: the drivers flush once per tick (C16 › Driver loop).
const TICK_US: u64 = 16_667;
const CLIENTS: u32 = 4;

type Net = Network<ServerNode<ArenaGame>, ClientNode<ArenaInputCodec>>;

/// 10 ms latency, 5 ms jitter, 2% loss and 1% duplication per node: RTT 40 ms, and every
/// per-packet draw decides something.
fn lossy() -> Conditions {
    Conditions::new(10_000, 5_000, 20_000, 10_000).unwrap()
}

fn build(seed: u32) -> Net {
    let tick = NonZeroU64::new(TICK_US).unwrap();
    let mut net = Network::new(
        NetworkConfig::new(seed)
            .with_streams(StreamMode::PerLink)
            .with_trace_entries(true),
    );
    let game = ArenaGame::new(ArenaOptions {
        pickups: 40,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let server = ServerNode::new(
        ReplicationServer::new(game, ServerConfig::new()).unwrap(),
        true,
    );
    net.add_server("server", lossy(), server, |c| c.flush_interval_us = tick)
        .unwrap();
    for i in 0..CLIENTS {
        let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
        let slot = Slot::new(u8::try_from(i).unwrap()).unwrap();
        let client = ClientNode::new(ReplicationClient::new(config).unwrap(), move |n| {
            bot_input(slot, Tick::new(n).unwrap())
        });
        net.add_client(
            &format!("client-{i}"),
            lossy(),
            TokenRequest::new("server", i + 1),
            client,
            |c| c.flush_interval_us = tick,
        )
        .unwrap();
    }
    net
}

fn name(s: &str) -> NodeName {
    NodeName::new(s).unwrap()
}

/// The trace, the meter and every model's log, as one digest.
fn run_digest(net: &Net) -> u64 {
    let t = net.trace();
    let mut h = fnv1a64(t.digest(), &t.datagrams().to_le_bytes());
    h = fnv1a64(h, &t.bytes().to_le_bytes());
    h = fnv1a64(h, &net.meter().encode());
    for n in net.nodes() {
        if let Some(s) = net.server_model(n) {
            for d in &s.log {
                h = fnv1a64(h, &d.at_us.to_le_bytes());
                h = fnv1a64(h, &d.peer.to_le_bytes());
                // The digest predates `kind` being an Option: an empty message (none arrive) hashes as 0.
                h = fnv1a64(h, &[d.kind.unwrap_or(0)]);
                h = fnv1a64(h, &d.len.to_le_bytes());
            }
        }
        if let Some(c) = net.client_model(n) {
            for d in &c.log {
                h = fnv1a64(h, &d.at_us.to_le_bytes());
                // The digest predates `kind` being an Option: an empty message (none arrive) hashes as 0.
                h = fnv1a64(h, &[d.kind.unwrap_or(0)]);
                h = fnv1a64(h, &d.len.to_le_bytes());
            }
            let w = c.client.world();
            for (id, e) in w.iter() {
                h = fnv1a64(h, &id.get().to_le_bytes());
                for f in e.fields() {
                    h = fnv1a64(h, &f.to_le_bytes());
                }
            }
        }
    }
    h
}

/// The replay pin (C16 › Determinism): checked on Windows and in the WSL leg. A deliberate
/// change to the replication bytes, netcore-proto's bytes or timing, or this harness moves
/// it; update it in the same commit and say why.
const REPLAY_DIGEST: u64 = 0xb9d8_c7a6_c1a9_2c74;

const RUN_US: u64 = 5_000_000;

#[test]
fn one_seed_replays_byte_identically_and_every_client_converges() {
    let until = Time::from_micros(RUN_US);
    let mut a = build(1);
    let mut b = build(1);
    a.run_until(until).unwrap();
    b.run_until(until).unwrap();

    let server = a.server_model(&name("server")).unwrap();
    assert_eq!(server.fatal, 0);
    let last = server.server.tick().unwrap().get();
    assert!(last > 280, "the server ran {last} ticks in 5 s");
    let mut lost = 0;
    for windows in a.meter().links().values() {
        for w in windows.values() {
            lost += w.lost.datagrams;
        }
    }
    assert!(lost > 0, "the run lost nothing");
    for i in 0..CLIENTS {
        let c = a.client_model(&name(&format!("client-{i}"))).unwrap();
        assert_eq!(c.fatal, 0);
        let t = c.client.latest_tick().expect("a snapshot arrived");
        assert!(
            last - t.get() < 30,
            "client-{i} is at {t:?}, the server at {last}"
        );
        let worlds = server.worlds.as_ref().unwrap();
        assert_eq!(c.client.world(), &worlds[&t.get()], "client-{i} at {t:?}");
        let stats = c.client.stats();
        assert!(stats.snapshots_received > 100, "client-{i}: {stats:?}");
        assert_eq!(stats.missing_baseline, 0, "client-{i}: {stats:?}");
    }
    let avatars = server
        .server
        .game()
        .entities()
        .filter(|(_, e)| e.kind == AVATAR)
        .count();
    assert_eq!(avatars, CLIENTS as usize, "every client has an avatar");

    assert_eq!(a.trace().entries(), b.trace().entries());
    assert_eq!(a.meter().encode(), b.meter().encode());
    assert_eq!(run_digest(&a), run_digest(&b));
    eprintln!(
        "arena_replicated replay: trace {:#018x}, {} datagrams, {} bytes; run digest {:#018x}",
        a.trace().digest(),
        a.trace().datagrams(),
        a.trace().bytes(),
        run_digest(&a)
    );
    assert_eq!(run_digest(&a), REPLAY_DIGEST, "the replay pin moved");
}

/// The control: the digest sees the seed, so an equal digest above is evidence.
#[test]
fn another_seed_diverges() {
    let until = Time::from_micros(1_000_000);
    let mut a = build(1);
    let mut b = build(2);
    a.run_until(until).unwrap();
    b.run_until(until).unwrap();
    assert_ne!(run_digest(&a), run_digest(&b));
}
