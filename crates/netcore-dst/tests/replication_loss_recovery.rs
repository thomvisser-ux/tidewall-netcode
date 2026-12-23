//! Replication under heavy loss (C15v2 › Replication; M2-WP26, from M2-E22's "known, a follow-up").
//! Two weaknesses M2-WP16's floor diagnosis found, neither the floor's:
//!
//! - **A locked rotation.** Scores cleared when the link took a Snapshot, so a lost write waited a whole
//!   rotation; under a binding budget the groups settled into a fixed cycle, and a group whose turns kept
//!   landing on lost Snapshots stayed frozen. Measured as WP16's frozen time-sum: the pickups the client
//!   holds unchanged for over 3 s, or never saw, sampled each second from the loss's start and summed.
//! - **A truncated world.** An ack more than the server's history old gave no baseline, so the next
//!   Snapshot was full from the empty world, capped by bytes, and the client's world became what one
//!   Snapshot carries. Measured on each Snapshot the client applies that was built on no baseline or one a
//!   history or more old: the entities it took from the client's world (that the server still has), and
//!   how long the world took to hold again what it held before it.
//!
//! The link and the loss are WP16's parity harness's (`replication_floor_parity.rs`): a real v2 endpoint
//! pair, 7 in 10 lost until the breaker trips, then the server's packets lost with the cell's probability
//! from a realisation drawn from the seed and the poll step both, so no two steps of a seed replay one
//! loss pattern (`floored`); and the same without a breaker, losing that from the start after a clean
//! second (`plain`). The client's packets are lost too, with the same probability from a realisation of
//! their own (review round 1, F2: WP16's harness lost only the server's, so no ack was ever late, skipped
//! or lost, and an ack arriving after its Snapshot's record had left the ring was never seen).
//!
//! The suite's own run (`tools/check.sh`) is the regression for the truncation: at 80% loss over
//! independent realisations, no stale-ack Snapshot takes an entity from the client's world, and no Snapshot
//! is built on a world the client does not hold. The frozen
//! sum is a statistic, judged only over the reference lane's 120 runs a cell. The reference lane's run
//! (`tools/ci/replication-reference.sh`; release) prints one row per run and holds, per cell over 120
//! runs, the truncation bar on every run and the frozen bar against the record of the server before
//! M2-WP26 (`loss_recovery_before.tsv`, beside this file): the sum at most 1.10 × the record's, and the
//! paired per-run difference not 2 standard errors or more above 0. `LOSS_ROWS` (tenths), `LOSS_SIZES`,
//! `LOSS_STEPS`, `LOSS_SEEDS` and `LOSS_MODES` narrow it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use netcore_dst::replication::game_world;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::reliable::v2::{
    ConfigV2, CoreV2, EndpointV2, FlushSchedulerV2, PollLimits, RxCtx, SchedulerV2,
};
use netcore_proto::reliable::{DeliveryKind, FlushConfig};
use netcore_proto::wire::v2::Role;
use netcore_proto::{Counter, LinkStats, MessageLink, SendBudget, Time};
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{NoPrediction, ReplicationClientV2};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{
    ServerMessageV2, WELCOME_V2_MAX_LEN, World, decode_server_message_v2,
};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, PICKUP_ID_BASE, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, EntityId};

const SIM: [u8; 32] = [3; 32];
const RUN_AFTER_TRIP_US: u64 = 9_000_000;
/// The plain mode's clean start, before its loss begins.
const PLAIN_CLEAN_US: u64 = 1_000_000;
const FROZEN_US: u64 = 3_000_000;

/// A link over a real endpoint, with or without the breaker.
struct Wrap<'a, P, S> {
    e: &'a mut EndpointV2<S>,
    _peer: core::marker::PhantomData<P>,
}

impl<P: Copy + Ord + core::fmt::Debug, S: SchedulerV2> MessageLink for Wrap<'_, P, S> {
    type Peer = P;

    fn send(&mut self, _: P, r: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        let sent = match r {
            Reliability::Reliable => self.e.send_reliable(msg).map(Sent::Reliable),
            Reliability::Unreliable => self.e.send_unreliable(msg).map(Sent::Unreliable),
        };
        sent.map_err(|_| SendError::Backpressure)
    }

    fn stats(&self, _: P) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: P) -> bool {
        self.e.core().has_unreliable_queued()
    }

    fn close(&mut self, _: P, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: P, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Err(SendError::WrongRole)
    }
}

fn wrap<P, S>(e: &mut EndpointV2<S>) -> Wrap<'_, P, S> {
    Wrap {
        e,
        _peer: core::marker::PhantomData,
    }
}

/// When the cell's loss starts: the breaker's trip, or, without one, after the clean start.
trait Start {
    fn started(&self, us: u64) -> bool;
}

impl Start for EndpointV2 {
    fn started(&self, _: u64) -> bool {
        self.on_floor()
    }
}

impl Start for EndpointV2<FlushSchedulerV2> {
    fn started(&self, us: u64) -> bool {
        us >= PLAIN_CLEAN_US
    }
}

fn flush() -> FlushConfig {
    FlushConfig::new(NonZeroU64::new(16_667).unwrap())
}

fn floored(role: Role) -> EndpointV2 {
    let config = ConfigV2::per_model(role, WELCOME_V2_MAX_LEN as u32).unwrap();
    EndpointV2::new(
        config,
        flush(),
        Counter::ZERO,
        Counter::ZERO,
        Time::from_micros(1),
    )
    .unwrap()
}

fn plain(role: Role) -> EndpointV2<FlushSchedulerV2> {
    let config = ConfigV2::per_model(role, WELCOME_V2_MAX_LEN as u32).unwrap();
    let core = CoreV2::new(config, Counter::ZERO, Counter::ZERO).unwrap();
    let s = FlushSchedulerV2::new(flush(), &core, Time::from_micros(1)).unwrap();
    EndpointV2::with_scheduler(core, s)
}

/// The loss once started: each packet kept with probability `ppm` per million, from `seed` (xorshift),
/// as WP16's. The first 64 draws are kept as bits: the realisation's fingerprint.
struct Keep {
    ppm: u64,
    state: u64,
    drawn: u32,
    bits: u64,
}

impl Keep {
    fn new(ppm: u64, seed: u64) -> Self {
        Self {
            ppm,
            state: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            drawn: 0,
            bits: 0,
        }
    }

    fn keeps(&mut self) -> bool {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        let kept = x % 1_000_000 < self.ppm;
        if self.drawn < 64 {
            self.bits |= u64::from(kept) << self.drawn;
            self.drawn += 1;
        }
        kept
    }
}

/// One way of the link: before the start, 7 in 10 lost on a floored link and nothing on a plain one;
/// after it, what `keep` lets through (if given).
fn transfer<S: SchedulerV2>(
    from: &mut EndpointV2<S>,
    to: &mut EndpointV2<S>,
    now: Time,
    sent: &mut u64,
    before: Option<bool>,
    mut keep: Option<&mut Keep>,
    mut each: impl FnMut(DeliveryKind, &[u8]),
) {
    let mut out = vec![0_u8; 1_200];
    let mut b = SendBudget::UNLIMITED;
    while let Some(n) = from
        .poll_packet(now, &mut b, PollLimits::default(), &mut out)
        .unwrap()
    {
        *sent += 1;
        match before {
            Some(true) if *sent % 10 < 7 => continue,
            Some(_) => {}
            None => {
                if let Some(k) = keep.as_deref_mut()
                    && !k.keeps()
                {
                    continue;
                }
            }
        }
        let ctx = RxCtx {
            counter: Counter::new(*sent).unwrap(),
            newest: true,
            datagram_len: n + 27,
        };
        to.receive(&out[..n], ctx, now).unwrap();
        while let Some((kind, m)) = to.poll_delivery() {
            each(kind, m);
        }
    }
}

/// One run's measures, all from the loss's start to the end.
#[derive(Clone, Debug, Default)]
struct Outcome {
    /// Snapshots the client applied.
    snapshots: u64,
    /// Frozen pickups (unchanged for over 3 s, or never seen) summed over the per-second samples.
    frozen: u64,
    /// Snapshots applied that were built on no baseline or one a history or more old.
    stale: u64,
    /// The most entities one of those took that the world it was built on held (for a full Snapshot, the
    /// client's newest world), the server still having them; and their sum. A delta on a baseline the
    /// client holds takes nothing but despawns.
    stale_taken_max: u64,
    stale_taken_sum: u64,
    /// After one that took some, how long until the client's world held them all again: the longest, and
    /// the sum, in µs (a world still short at the end counts to the end).
    converge_longest_us: u64,
    converge_total_us: u64,
    /// Informative: entities missing from the client's world (held once, the server's still) after each
    /// Snapshot it applied, whatever the cause: the most, and their sum over `snapshots`. A Snapshot built
    /// on a baseline older than one the client applied before it (acks lag the snapshot interval) reverts
    /// what that one added, so this is not the truncation's alone.
    missing_max: u64,
    missing_sum: u64,
    /// The newest Snapshot's age at each application, in ticks: the worst.
    worst_age: u32,
    /// Snapshots dropped for a baseline the client did not hold: the server must build on none (G2).
    missing_baseline: u64,
    /// The first 64 keep-or-lose draws once the loss started: the run's realisation.
    stream: u64,
}

/// The server's history (`ServerConfig`'s default): a baseline this old or older is stale.
const HISTORY_TICKS: u32 = 64;

/// What the client held once, still has on the server, and does not hold now.
fn missing(held_once: &BTreeSet<u32>, all: &World, world: &World) -> u64 {
    held_once
        .iter()
        .filter(|id| all.get(EntityId::new(**id)).is_some())
        .filter(|id| world.get(EntityId::new(**id)).is_none())
        .count() as u64
}

/// For a Snapshot built on no baseline or a stale one, the world it is built on as the client holds it
/// (for a full one, the client's newest), as ids; `None` for any other, or one the client cannot apply.
fn stale_base(msg: &[u8], client: &ReplicationClientV2<ArenaInputCodec>) -> Option<BTreeSet<u32>> {
    let ServerMessageV2::Snapshot(s) = decode_server_message_v2(msg).unwrap() else {
        return None;
    };
    let h = s.header().unwrap().0;
    let world = match h.baseline {
        None => client.world(),
        Some(b) if h.tick.get() - b.get() >= HISTORY_TICKS => client.world_at(b)?,
        Some(_) => return None,
    };
    Some(world.iter().map(|(id, _)| id.get()).collect())
}

/// What of `ids` the server still has and `world` does not hold.
fn lacking(ids: &BTreeSet<u32>, all: &World, world: &World) -> u64 {
    ids.iter()
        .filter(|id| all.get(EntityId::new(**id)).is_some())
        .filter(|id| world.get(EntityId::new(**id)).is_none())
        .count() as u64
}

/// One run.
fn run<S: SchedulerV2>(
    make: fn(Role) -> EndpointV2<S>,
    pickups: u32,
    step_us: u64,
    keep_ppm: u64,
    seed: u64,
    floor: bool,
) -> Outcome
where
    EndpointV2<S>: Start,
{
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let n = pickups + 2;
    let config = ServerConfigV2::new(
        ServerConfig::new(),
        SIM,
        n,
        2,
        n,
        game.max_state_mem_bytes(2),
    )
    .unwrap();
    let mut server = ReplicationServerV2::<ArenaGame, u32>::new(game, config).unwrap();
    let mut client = ReplicationClientV2::new(
        ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec),
        SIM,
        NoPrediction,
    )
    .unwrap();
    let mut se = make(Role::Server);
    let mut ce = make(Role::Client);
    server
        .join(1, PlayerId([1; 32]), &mut wrap::<u32, S>(&mut se))
        .unwrap();
    let input = || ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: false,
    };
    let mut keep = Keep::new(keep_ppm, seed);
    // The uplink's realisation: its own, from the same (seed, step).
    let mut keep_up = Keep::new(keep_ppm, seed ^ 0x005E_ED0F_1A7E_u64);
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut changed_at: BTreeMap<u32, (Vec<i32>, u64)> = BTreeMap::new();
    let mut since: Option<u64> = None;
    let mut held_once: BTreeSet<u32> = BTreeSet::new();
    // After a stale Snapshot took something: since when, and what it took.
    let mut short: Option<(u64, BTreeSet<u32>)> = None;
    let mut o = Outcome::default();
    let mut us = 1_u64;
    while since.is_none_or(|s| us <= s + RUN_AFTER_TRIP_US) {
        assert!(us < 40_000_000, "the loss starts");
        let now = Time::from_micros(us);
        let before = since.is_none().then_some(floor);
        server.update(now, &mut wrap::<u32, S>(&mut se)).unwrap();
        if client.welcome().is_some() {
            client
                .update(now, &mut wrap::<(), S>(&mut ce), input)
                .unwrap();
        }
        let mut inbox: Vec<Vec<u8>> = Vec::new();
        transfer(
            &mut se,
            &mut ce,
            now,
            &mut s_sent,
            before,
            Some(&mut keep),
            |_, m| inbox.push(m.to_vec()),
        );
        for m in inbox {
            let newest = client.latest_tick();
            let all = game_world(server.game()).unwrap();
            let base = stale_base(&m, &client);
            client
                .receive(now, &m, &mut wrap::<(), S>(&mut ce))
                .unwrap();
            if client.latest_tick() == newest {
                continue;
            }
            let world = client.world();
            let now_missing = missing(&held_once, &all, world);
            held_once.retain(|id| all.get(EntityId::new(*id)).is_some());
            held_once.extend(world.iter().map(|(id, _)| id.get()));
            if since.is_some() {
                o.snapshots += 1;
                if let (Some(t), Some(c)) = (server.tick(), client.latest_tick()) {
                    o.worst_age = o.worst_age.max(t.get() - c.get());
                }
                o.missing_max = o.missing_max.max(now_missing);
                o.missing_sum += now_missing;
                if let Some(base) = base {
                    o.stale += 1;
                    let taken = lacking(&base, &all, world);
                    o.stale_taken_max = o.stale_taken_max.max(taken);
                    o.stale_taken_sum += taken;
                    if taken > 0 && short.is_none() {
                        short = Some((us, base));
                    }
                }
                if let Some((from, ids)) = &short
                    && lacking(ids, &all, world) == 0
                {
                    o.converge_longest_us = o.converge_longest_us.max(us - from);
                    o.converge_total_us += us - *from;
                    short = None;
                }
            }
            for (id, e) in world.iter() {
                let fields = e.fields().to_vec();
                if changed_at
                    .get(&id.get())
                    .is_none_or(|(old, _)| *old != fields)
                {
                    changed_at.insert(id.get(), (fields, us));
                }
            }
        }
        let mut inbox: Vec<Vec<u8>> = Vec::new();
        let before_c = since.is_none().then_some(floor);
        transfer(
            &mut ce,
            &mut se,
            now,
            &mut c_sent,
            before_c,
            Some(&mut keep_up),
            |_, m| {
                inbox.push(m.to_vec());
            },
        );
        for m in inbox {
            server.receive(now, 1, &m).unwrap();
        }
        if since.is_none() && se.started(us) {
            since = Some(us);
        }
        // A sample at each whole second after the start, the last at the end.
        if let Some(s) = since
            && us > s
            && (us - s) / 1_000_000 != (us - s).saturating_sub(step_us) / 1_000_000
        {
            o.frozen += frozen_now(&server, &changed_at, us);
        }
        us += step_us;
    }
    if let Some((from, _)) = short {
        o.converge_longest_us = o.converge_longest_us.max(us - from);
        o.converge_total_us += us - from;
    }
    o.stream = keep.bits;
    o.missing_baseline = client.stats().missing_baseline;
    o
}

/// Pickups the client holds unchanged for over 3 s, or never saw (WP16's measure). The avatars are not
/// counted: under this driver's constant input they reach the arena's edge and stop changing.
fn frozen_now(
    server: &ReplicationServerV2<ArenaGame, u32>,
    changed_at: &BTreeMap<u32, (Vec<i32>, u64)>,
    us: u64,
) -> u64 {
    game_world(server.game())
        .unwrap()
        .iter()
        .filter(|(id, _)| id.get() >= PICKUP_ID_BASE)
        .filter(|(id, _)| {
            changed_at
                .get(&id.get())
                .is_none_or(|(_, at)| us.saturating_sub(*at) > FROZEN_US)
        })
        .count() as u64
}

/// One run's loss realisation, drawn from its seed and its poll step both (WP16's rule).
const fn realisation(seed: u64, step_us: u64) -> u64 {
    seed.wrapping_mul(1_000_003).wrapping_add(step_us)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Floored,
    Plain,
}

fn one(mode: Mode, tenths: u64, pickups: u32, step: u64, seed: u64) -> Outcome {
    let r = realisation(seed, step);
    let kept = (10 - tenths) * 100_000;
    match mode {
        Mode::Floored => run(floored, pickups, step, kept, r, true),
        Mode::Plain => run(plain, pickups, step, kept, r, false),
    }
}

fn list(var: &str, all: &[u64]) -> Vec<u64> {
    std::env::var(var).map_or(all.to_vec(), |v| {
        v.split(',').map(|x| x.parse().unwrap()).collect()
    })
}

/// The suite's runs: 80% loss, 300 pickups, the floored link (one packet per 100 ms, where stale acks
/// come), each (step, seed) its own realisation.
const SUITE: [(u64, u64); 4] = [(16_667, 1), (33_333, 1), (16_000, 5), (20_000, 3)];

/// The regression, small enough for `tools/check.sh`.
#[test]
fn under_heavy_loss_a_stale_ack_takes_nothing_from_the_world() {
    let mut streams = BTreeSet::new();
    let (mut frozen, mut stale) = (0, 0);
    let mut taken = Vec::new();
    for (step, seed) in SUITE {
        let o = one(Mode::Floored, 8, 300, step, seed);
        assert!(o.snapshots > 0);
        assert!(
            streams.insert(o.stream),
            "{step}/{seed} replays a realisation"
        );
        frozen += o.frozen;
        stale += o.stale;
        if o.stale_taken_max > 0 || o.missing_baseline > 0 {
            taken.push(format!("{step}µs/{seed}: {o:?}"));
        }
    }
    assert!(
        stale > 0,
        "the control: stale acks came, so it was measured"
    );
    assert!(
        taken.is_empty(),
        "a stale ack's Snapshot took entities: {taken:#?}"
    );
    // The frozen sum is a statistic: four runs are too few to judge it (these four give 480 before M2-WP26
    // and 529 after, while the 120 runs of the same cell fall from 19,682 to 14,696). The reference lane's
    // bar judges it; this prints it.
    eprintln!("suite: frozen {frozen} over {} runs", SUITE.len());
}

/// The record of the server before M2-WP26: per run, its frozen sum.
fn before_record() -> BTreeMap<(Mode, u64, u32, u64, u64), u64> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("loss_recovery_before.tsv");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut record = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "{line}");
        let mode = match f[0] {
            "Floored" => Mode::Floored,
            "Plain" => Mode::Plain,
            m => panic!("mode {m}"),
        };
        let key = (
            mode,
            f[1].parse().unwrap(),
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
            f[4].parse().unwrap(),
        );
        assert!(record.insert(key, f[5].parse().unwrap()).is_none());
    }
    record
}

/// WP16's paired rule: the mean difference is not 2 standard errors or more above 0. In integers: with
/// S = Σd, Q = Σd², n runs, mean < 2·se is S²(n − 1) < 4(nQ − S²).
fn paired_ok(diffs: &[i64]) -> bool {
    let n = i128::try_from(diffs.len()).unwrap();
    let s: i128 = diffs.iter().map(|d| i128::from(*d)).sum();
    let q: i128 = diffs.iter().map(|d| i128::from(*d) * i128::from(*d)).sum();
    s <= 0 || s * s * (n - 1) < 4 * (n * q - s * s)
}

/// One thread's share of the bar: a link, a loss rate in tenths, a size and a poll step.
type Job = (Mode, u64, u32, u64);

#[test]
#[ignore = "release, long: tools/ci/replication-reference.sh"]
fn loss_recovery_bar_over_every_cell() {
    let steps = list(
        "LOSS_STEPS",
        &[
            1_000, 5_000, 10_000, 16_000, 16_667, 20_000, 25_000, 33_333, 40_000, 50_000,
        ],
    );
    let seeds = list("LOSS_SEEDS", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let rows = list("LOSS_ROWS", &[3, 6, 8, 9]);
    let sizes = list("LOSS_SIZES", &[300, 501, 1_936]);
    let modes: Vec<Mode> = std::env::var("LOSS_MODES")
        .unwrap_or_else(|_| "floored,plain".to_string())
        .split(',')
        .map(|m| match m {
            "floored" => Mode::Floored,
            "plain" => Mode::Plain,
            _ => panic!("LOSS_MODES: floored, plain"),
        })
        .collect();
    let mut jobs = Vec::new();
    for &mode in &modes {
        for &t in &rows {
            for &p in &sizes {
                for &step in &steps {
                    jobs.push((mode, t, u32::try_from(p).unwrap(), step));
                }
            }
        }
    }
    // A cell's step to a thread: each builds its own sessions, so nothing is shared.
    let results: Vec<(Job, Vec<(u64, Outcome)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|&(mode, t, p, step)| {
                let seeds = &seeds;
                scope.spawn(move || {
                    let runs = seeds
                        .iter()
                        .map(|&seed| (seed, one(mode, t, p, step, seed)))
                        .collect::<Vec<_>>();
                    ((mode, t, p, step), runs)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    println!(
        "LOSSROW mode tenths pickups step seed snapshots frozen stale stale_taken_max stale_taken_sum converge_longest_us converge_total_us missing_max missing_sum worst_age"
    );
    let mut failed = Vec::new();
    for ((mode, t, p, step), runs) in &results {
        for (seed, o) in runs {
            println!(
                "LOSSROW {mode:?} {t} {p} {step} {seed} {} {} {} {} {} {} {} {} {} {}",
                o.snapshots,
                o.frozen,
                o.stale,
                o.stale_taken_max,
                o.stale_taken_sum,
                o.converge_longest_us,
                o.converge_total_us,
                o.missing_max,
                o.missing_sum,
                o.worst_age
            );
            if o.stale_taken_max > 0 {
                failed.push(format!(
                    "{mode:?} {t}0% {p} {step}µs/{seed}: a stale ack took {}",
                    o.stale_taken_max
                ));
            }
            if o.missing_baseline > 0 {
                failed.push(format!(
                    "{mode:?} {t}0% {p} {step}µs/{seed}: {} Snapshots on a world the client did not hold",
                    o.missing_baseline
                ));
            }
        }
    }
    // Read only now, so a run without the record still prints its rows (how the record is made).
    let record = before_record();
    let mut cells: BTreeMap<(Mode, u64, u32), Vec<(u64, i64)>> = BTreeMap::new();
    for ((mode, t, p, step), runs) in &results {
        for (seed, o) in runs {
            let before = record
                .get(&(*mode, *t, *p, *step, *seed))
                .unwrap_or_else(|| panic!("no record for {mode:?} {t} {p} {step} {seed}"));
            cells
                .entry((*mode, *t, *p))
                .or_default()
                .push((*before, i64::try_from(o.frozen).unwrap()));
        }
    }
    for ((mode, t, p), runs) in &cells {
        let before: u64 = runs.iter().map(|r| r.0).sum();
        let after: u64 = runs.iter().map(|r| u64::try_from(r.1).unwrap()).sum();
        let diffs: Vec<i64> = runs
            .iter()
            .map(|r| r.1 - i64::try_from(r.0).unwrap())
            .collect();
        let ok = after * 10 <= before * 11 && paired_ok(&diffs);
        println!(
            "LOSSCELL {mode:?} {t}0% {p}: runs {}; frozen before {before}, after {after}; mean difference {:.2}; {}",
            runs.len(),
            diffs.iter().sum::<i64>() as f64 / runs.len() as f64,
            if ok { "ok" } else { "FAIL" }
        );
        if !ok {
            failed.push(format!(
                "{mode:?} {t}0% {p}: frozen {after} against {before}"
            ));
        }
    }
    // No two steps of a seed replay one realisation, in any cell.
    for &mode in &modes {
        for &t in &rows {
            for &p in &sizes {
                for &seed in &seeds {
                    let streams: BTreeSet<u64> = results
                        .iter()
                        .filter(|((m, tt, pp, _), _)| *m == mode && *tt == t && u64::from(*pp) == p)
                        .flat_map(|(_, runs)| runs.iter().filter(|(s, _)| *s == seed))
                        .map(|(_, o)| o.stream)
                        .collect();
                    assert_eq!(streams.len(), steps.len(), "{mode:?} {t}0% {p} seed {seed}");
                }
            }
        }
    }
    assert!(
        failed.is_empty(),
        "the loss-recovery bar fails: {failed:#?}"
    );
}
