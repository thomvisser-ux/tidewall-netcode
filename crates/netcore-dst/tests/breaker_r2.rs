//! The circuit breaker on the SPEC §5 R1/R2 degraded client, under DST v0
//! (`docs/m2/design/resilience.md` §1.4, M2-WP10; PLAN X5b's "no trip on the degraded
//! client").
//!
//! A lockstep (arena) and a replication (arena_replicated) session run at 60 Hz with every
//! client on a clean 20 ms link; at t₁ one client degrades to SPEC §5's R2 profile, 250 ms
//! one way and 10% loss each way, for the rest of the run. The breaker's signal is read
//! per 1 s window from the meter on that client's two directed links, as the fraction of
//! the window's sent bytes the network lost.
//!
//! **What this measures and what it bounds.** The breaker judges loss from its own
//! acknowledgements (resilience.md §1.2): a packet whose acknowledgement is lost, or comes
//! after its deadline, counts as lost too. The connection layer does not expose the
//! scheduler seam, so this test reads the network's own record, which is a lower bound on
//! the breaker's signal. The gap is the acknowledgement path. A packet's deadline is its
//! send time + SRTT + 4 × RTTVAR + 100 ms; at the profile's RTT of about 520 ms (500 ms plus
//! a flush) and with no jitter, RTTVAR settles small, so the peer sends only about 6 to 9
//! packets between the packet's arrival and its deadline, each carrying its seq in its ack
//! or ack bits. Its feedback is lost only when all of them are: 0.1⁶ to 0.1⁹ at 10%, so
//! 10⁻⁶ to 10⁻⁹ of the packets, far below the 50% threshold. The C6-level sweep (`crates/netcore-proto/tests/breaker_sweep.rs`),
//! which does see the seam, puts game traffic at 10% loss each way at 27% worst-window
//! loss, against these runs' figure. The margin (§1.4) is taken against the larger.
//!
//! **Positive control.** The same session with the client at 80% loss each way, past the
//! sweep's loss boundary, must trip on both links: an evaluator that read nothing, or the
//! wrong link, would report the clean "no trip" the real runs report.
//!
//! The default run is one seed of an 8-player lockstep and an 8-player, 100-entity
//! replication session. `breaker_r2_full` (ignored; release, `--ignored --nocapture`) runs
//! the §5 reference sizes, L32 and R32, on 8 seeds each, one session at a time; its output
//! is part of `docs/m2/baselines/breaker-sweep-v1.txt`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::num::{NonZeroU32, NonZeroU64};

use netcore_dst::cadence::Paced;
use netcore_dst::meter::LinkRecord;
use netcore_dst::{
    ClientModel, Conditions, Network, NetworkConfig, NodeName, ServerModel, StreamMode,
    TokenRequest, lockstep, replication,
};
use netcore_lockstep::client::{Client, ClientConfig as LockstepClientConfig};
use netcore_lockstep::server::{Server, ServerConfig as LockstepServerConfig};
use netcore_lockstep::wire::TickRate;
use netcore_proto::Time;
use netcore_replication::client::{ClientConfig as ReplicationClientConfig, ReplicationClient};
use netcore_replication::server::{ReplicationServer, ServerConfig as ReplicationServerConfig};
use netcore_sim::arena::{Arena, bot_input};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{PlayerCount, Slot, Tick};

/// One second, µs.
const SECOND: u64 = 1_000_000;
/// The tick, every driver's and endpoint's interval (PLAN §2.1).
const TICK_US: u64 = 16_667;

// The breaker's thresholds (resilience.md §1.3; C6v2 rows). The same values as
// `crates/netcore-proto/tests/breaker/mod.rs`, which a crate boundary keeps from sharing.
const THRESHOLD_PPM: u64 = 500_000;
const TRIP_INTERVALS: usize = 10;
const TRIP_WINDOW: usize = 15;
const AGGREGATE_PPM: u64 = 700_000;
/// resilience.md §1.4's no-trip ceiling on the aggregate: 5 points under the trip (65%,
/// the maintainer's risk ruling of 2026-10-29; it was 60%).
const AGGREGATE_NO_TRIP_CEILING_PPM: u64 = 650_000;
const T_GRID: [u64; 8] = [
    200_000, 300_000, 400_000, 500_000, 600_000, 700_000, 800_000, 900_000,
];

/// SPEC §5's R2 degraded profile.
fn degraded(loss_ppm: u32) -> Conditions {
    Conditions::new(250_000, 0, loss_ppm, 0).unwrap()
}

/// Every other client's link: 20 ms one way, clean.
fn clean() -> Conditions {
    Conditions::new(20_000, 0, 0, 0).unwrap()
}

fn tick() -> NonZeroU64 {
    NonZeroU64::new(TICK_US).unwrap()
}

/// A client's model grid: every tick, at a fixed per-client phase before its flush.
fn client_first(i: u32) -> Time {
    Time::from_micros(TICK_US - 1 - (u64::from(i) * 7_919) % TICK_US)
}

/// A session under test: lockstep or replication, sized.
#[derive(Clone, Copy, Debug)]
enum Session {
    Lockstep { players: u8 },
    Replication { players: u32, entities: u32 },
}

impl Session {
    fn name(self) -> String {
        match self {
            Self::Lockstep { players } => format!("L{players}"),
            Self::Replication { players, entities } => format!("R{players}x{entities}"),
        }
    }
}

/// Builds the network, runs it to `t1`, degrades `client-0` to `loss_ppm`, runs to `end`,
/// and returns the two directed links' records (down, up).
fn run_session(
    s: Session,
    seed: u32,
    t1: u64,
    end: u64,
    loss_ppm: u32,
) -> (LinkRecord, LinkRecord) {
    match s {
        Session::Lockstep { players } => {
            let config = LockstepServerConfig::new(
                PlayerCount::new(players).unwrap(),
                TickRate::new(60).unwrap(),
                seed,
            )
            .with_hash_interval(30)
            .and_then(|c| c.with_history_ticks(1024))
            .and_then(|c| c.with_max_lead_ticks(120))
            .unwrap();
            let server = Server::new(Arena::new(), config).unwrap();
            let mut net = Network::new(network_config(seed));
            net.add_server(
                "server",
                Conditions::PERFECT,
                Paced::new(
                    lockstep::ServerNode::new(server, Arena::new(), false),
                    Time::from_micros(TICK_US),
                    tick(),
                ),
                |c| c.flush_interval_us = tick(),
            )
            .unwrap();
            for i in 0..u32::from(players) {
                let client = Client::new(Arena::new(), LockstepClientConfig::new()).unwrap();
                let node = lockstep::ClientNode::new(client, Arena::new(), bot_input, false);
                net.add_client(
                    &format!("client-{i}"),
                    clean(),
                    TokenRequest::new("server", i + 1),
                    Paced::new(node, client_first(i), tick()),
                    |c| c.flush_interval_us = tick(),
                )
                .unwrap();
            }
            degrade_and_finish(net, t1, end, loss_ppm)
        }
        Session::Replication { players, entities } => {
            let game = ArenaGame::new(ArenaOptions {
                pickups: entities - players,
                moving_pickups: true,
                interest_radius_mm: None::<NonZeroU32>,
            })
            .unwrap();
            let config = ReplicationServerConfig::new()
                .with_tick_rate(60)
                .and_then(|c| c.with_snapshot_every_ticks(2))
                .and_then(|c| c.with_max_snapshot_bytes(1100))
                .and_then(|c| c.with_max_input_queue(8))
                .unwrap();
            let server = ReplicationServer::new(game, config).unwrap();
            let mut net = Network::new(network_config(seed));
            net.add_server(
                "server",
                Conditions::PERFECT,
                Paced::new(
                    replication::ServerNode::new(server, false),
                    Time::from_micros(TICK_US),
                    tick(),
                ),
                |c| c.flush_interval_us = tick(),
            )
            .unwrap();
            let schema = arena_schema().unwrap();
            for i in 0..players {
                let config = ReplicationClientConfig::new(schema.clone(), ArenaInputCodec);
                let slot = Slot::new(u8::try_from(i % 30).unwrap()).unwrap();
                let node = replication::ClientNode::new(
                    ReplicationClient::new(config).unwrap(),
                    move |n| bot_input(slot, Tick::new(n).unwrap()),
                );
                net.add_client(
                    &format!("client-{i}"),
                    clean(),
                    TokenRequest::new("server", i + 1),
                    Paced::new(node, client_first(i), tick()),
                    |c| c.flush_interval_us = tick(),
                )
                .unwrap();
            }
            degrade_and_finish(net, t1, end, loss_ppm)
        }
    }
}

fn network_config(seed: u32) -> NetworkConfig {
    NetworkConfig::new(seed)
        .with_streams(StreamMode::PerLink)
        .with_trace_entries(false)
}

fn degrade_and_finish<S: ServerModel, C: ClientModel>(
    mut net: Network<S, C>,
    t1: u64,
    end: u64,
    loss_ppm: u32,
) -> (LinkRecord, LinkRecord) {
    net.run_until(Time::from_micros(t1)).unwrap();
    net.set_conditions("client-0", degraded(loss_ppm)).unwrap();
    net.run_until(Time::from_micros(end)).unwrap();
    assert!(net.fault().is_none(), "the run faulted: {:?}", net.fault());
    let server = NodeName::new("server").unwrap();
    let client = NodeName::new("client-0").unwrap();
    let links = net.meter().links();
    let down = links
        .get(&(server.clone(), Some(client.clone())))
        .cloned()
        .unwrap();
    let up = links.get(&(client, Some(server))).cloned().unwrap();
    // Control: a clean client's links lost nothing.
    let clean = links
        .get(&(
            NodeName::new("client-1").unwrap(),
            Some(NodeName::new("server").unwrap()),
        ))
        .unwrap();
    assert!(clean.values().all(|w| w.lost.datagrams == 0));
    (down, up)
}

/// Per window from `t1` on (whole windows only, up to `end`): (sent bytes, lost bytes).
fn windows(rec: &LinkRecord, t1: u64, end: u64) -> Vec<(u64, u64)> {
    (t1 / SECOND..end / SECOND)
        .map(|k| {
            let w = rec.get(&k).copied().unwrap_or_default();
            (w.sent.bytes, w.lost.bytes)
        })
        .collect()
}

fn bad(w: (u64, u64), t_ppm: u64) -> bool {
    w.0 > 0 && w.1 * 1_000_000 >= t_ppm * w.0
}

fn longest_run(ws: &[(u64, u64)], t_ppm: u64) -> usize {
    let (mut best, mut run) = (0, 0);
    for &w in ws {
        if bad(w, t_ppm) {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// The most bad windows at `t_ppm` among any `TRIP_WINDOW` consecutive ones: the breaker
/// trips when this reaches `TRIP_INTERVALS`.
fn most_bad(ws: &[(u64, u64)], t_ppm: u64) -> usize {
    let mut best = 0;
    for j in 0..ws.len() {
        let from = (j + 1).saturating_sub(TRIP_WINDOW);
        let n = ws[from..=j].iter().filter(|&&w| bad(w, t_ppm)).count();
        best = best.max(n);
    }
    best
}

/// The largest aggregate loss over `TRIP_WINDOW` consecutive windows, ppm (the aggregate
/// rule judges only once that many have closed).
fn max_aggregate(ws: &[(u64, u64)]) -> u64 {
    ws.windows(TRIP_WINDOW)
        .map(|w| {
            let (sent, lost) = w.iter().fold((0, 0), |a, x| (a.0 + x.0, a.1 + x.1));
            lost * 1_000_000 / sent.max(1)
        })
        .max()
        .unwrap_or(0)
}

/// What one direction showed: its most bad windows in a trip window at the chosen
/// threshold, and its largest aggregate.
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    bad: usize,
    aggregate: u64,
}

impl Seen {
    const fn trips(self) -> bool {
        self.bad >= TRIP_INTERVALS || self.aggregate >= AGGREGATE_PPM
    }

    fn max(self, o: Self) -> Self {
        Self {
            bad: self.bad.max(o.bad),
            aggregate: self.aggregate.max(o.aggregate),
        }
    }
}

/// One direction's verdict line and what it showed.
fn report(label: &str, ws: &[(u64, u64)]) -> (String, Seen) {
    assert!(ws.iter().all(|w| w.0 > 0), "{label}: a window sent nothing");
    let runs: Vec<String> = T_GRID
        .iter()
        .map(|&t| longest_run(ws, t).to_string())
        .collect();
    let window: Vec<String> = T_GRID
        .iter()
        .map(|&t| most_bad(ws, t).to_string())
        .collect();
    let max = ws.iter().map(|w| w.1 * 1_000_000 / w.0).max().unwrap();
    let total: (u64, u64) = ws.iter().fold((0, 0), |a, w| (a.0 + w.0, a.1 + w.1));
    let seen = Seen {
        bad: most_bad(ws, THRESHOLD_PPM),
        aggregate: max_aggregate(ws),
    };
    (
        format!(
            "{label:<30} windows {:>3} | bad-of-{TRIP_WINDOW}@T {} | runs@T {} | agg{TRIP_WINDOW} <= {:>2}% | worst window {:>2}% | overall {:>2}% | {}",
            ws.len(),
            window.join(" "),
            runs.join(" "),
            seen.aggregate / 10_000,
            max / 10_000,
            total.1 * 100 / total.0,
            if seen.trips() { "TRIP" } else { "no trip" }
        ),
        seen,
    )
}

/// Runs one session at one seed; returns the report lines and what both directions showed.
fn degraded_run(s: Session, seed: u32, t1: u64, end: u64, loss_ppm: u32) -> (Vec<String>, Seen) {
    let (down, up) = run_session(s, seed, t1, end, loss_ppm);
    let tag = format!("{} seed {seed} {}%", s.name(), loss_ppm / 10_000);
    let (l1, r1) = report(&format!("{tag} down"), &windows(&down, t1, end));
    let (l2, r2) = report(&format!("{tag} up"), &windows(&up, t1, end));
    (vec![l1, l2], r1.max(r2))
}

fn check(sessions: &[Session], seeds: &[u32], t1: u64, end: u64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut worst = Seen::default();
    for &s in sessions {
        for &seed in seeds {
            let (l, r) = degraded_run(s, seed, t1, end, 100_000);
            lines.extend(l);
            worst = worst.max(r);
        }
        // The positive control, once per session.
        let (l, r) = degraded_run(s, seeds[0], t1, end, 800_000);
        lines.extend(l);
        assert!(
            r.trips(),
            "{}: the 80% control did not trip; the evaluator reads nothing",
            s.name()
        );
    }
    lines.push(format!(
        "on the degraded client: at most {} bad windows in any {TRIP_WINDOW} (trip at {TRIP_INTERVALS}), aggregate loss at most {}% (trip at {}%)",
        worst.bad,
        worst.aggregate / 10_000,
        AGGREGATE_PPM / 10_000
    ));
    assert!(
        worst.bad * 2 <= TRIP_INTERVALS && worst.aggregate <= AGGREGATE_NO_TRIP_CEILING_PPM,
        "the degraded client comes within the margin: {worst:?}"
    );
    lines
}

#[test]
fn breaker_r2_short() {
    let lines = check(
        &[
            Session::Lockstep { players: 8 },
            Session::Replication {
                players: 8,
                entities: 100,
            },
        ],
        &[1],
        2 * SECOND,
        24 * SECOND,
    );
    eprintln!("{}", lines.join("\n"));
}

#[test]
#[ignore = "the §5 reference sizes: run in release with --ignored --nocapture (tools/ci/breaker-sweep.sh)"]
fn breaker_r2_full() {
    let lines = check(
        &[
            Session::Lockstep { players: 32 },
            Session::Replication {
                players: 32,
                entities: 500,
            },
        ],
        &(1..=8).collect::<Vec<_>>(),
        10 * SECOND,
        70 * SECOND,
    );
    println!("## the §5 R1/R2 degraded client under DST v0 (meter-read; resilience.md §1.4)");
    println!("{}", lines.join("\n"));
}
