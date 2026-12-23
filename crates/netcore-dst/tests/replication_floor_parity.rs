//! The floor against the same link without it, at an equal delivered rate (C15v2; C6v2 › Floor; the
//! M2-WP16 review's parity measure). A floored client gets one packet per 100 ms, so its lag is bounded
//! by that cadence, and at a given loss it receives a sixth of what an unfloored one would: the fair
//! comparison is at an equal rate of Snapshots and acks delivered.
//!
//! For each loss rate, world size, poll step and seed, a pair:
//! - the floored run: 7 in 10 lost until the breaker trips, then that loss from the server, drawn from a
//!   realisation of its own, derived from the seed and the step;
//! - the same driver without the breaker, losing nothing from the floored run's trip, to count the
//!   Snapshots it would deliver;
//! - and again, losing each server packet with the probability that delivers the floored run's Snapshots,
//!   corrected from fresh draws until the two deliver Snapshots and acks within 5%. A pair that does not
//!   get there is unmatched: it still counts, and each cell lists it.
//!
//! The measure: pickups the client holds unchanged for over 3 s or never saw, sampled each second from
//! the trip to the end (9 s) and summed. The avatars are excluded on both sides: under the constant input
//! they stop at the arena's edge and stop changing, which is no Snapshot's doing.
//!
//! The bar, per loss rate and size over 10 steps × 12 seeds (120 pairs): the floor's sum is at most the
//! other's × 1.10; the paired per-run difference (floor − without it) is not 2 standard errors or more
//! above 0; and each floored run's newest Snapshot is at most 8 ticks old. There is no reliable traffic
//! here, so no retransmission takes a floor packet; with one, the bound is 16 ticks
//! (`replication_floor.rs`). No two steps of a seed may replay one floored loss realisation: the floor's
//! cadence makes the steps alike, so a shared one was counted ten times.
//!
//! Release only, and long: `tools/ci/replication-reference.sh` runs it, a cell's step to a thread.
//! `PARITY_ROWS` (loss rates in tenths), `PARITY_SIZES`, `PARITY_STEPS` and `PARITY_SEEDS` narrow it. The
//! suite's own small run checks the realisations and the lag bound.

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
use netcore_replication::wire::WELCOME_V2_MAX_LEN;
use netcore_sim::Authoritative;
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, PICKUP_ID_BASE, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;

const SIM: [u8; 32] = [3; 32];
/// The cadence's bound: a floor packet's period, 6 ticks at 60 Hz, and 2 for the snapshot interval.
const LAG_BOUND_TICKS: u32 = 8;
const RUN_AFTER_TRIP_US: u64 = 9_000_000;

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

/// Whether the floor holds at `us`: the breaker's own, or for the endpoint without one, the instant the
/// floored run tripped.
trait Floor {
    fn floor_at(&self, us: u64, trip: Option<u64>) -> bool;
}

impl Floor for EndpointV2 {
    fn floor_at(&self, _: u64, _: Option<u64>) -> bool {
        self.on_floor()
    }
}

impl Floor for EndpointV2<FlushSchedulerV2> {
    fn floor_at(&self, us: u64, trip: Option<u64>) -> bool {
        trip.is_some_and(|t| us >= t)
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

fn unfloored(role: Role) -> EndpointV2<FlushSchedulerV2> {
    let config = ConfigV2::per_model(role, WELCOME_V2_MAX_LEN as u32).unwrap();
    let core = CoreV2::new(config, Counter::ZERO, Counter::ZERO).unwrap();
    let s = FlushSchedulerV2::new(flush(), &core, Time::from_micros(1)).unwrap();
    EndpointV2::with_scheduler(core, s)
}

/// The loss after the trip: each packet kept with probability `ppm` per million, from `seed` (xorshift).
/// The first 64 draws are kept as bits: the realisation's fingerprint.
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

/// One way of the link: 7 in 10 lost before the trip, then what `keep` lets through (if given).
fn transfer<S: SchedulerV2>(
    from: &mut EndpointV2<S>,
    to: &mut EndpointV2<S>,
    now: Time,
    sent: &mut u64,
    lossy: bool,
    mut keep: Option<&mut Keep>,
    mut each: impl FnMut(DeliveryKind, &[u8]),
) -> u64 {
    let mut out = vec![0_u8; 1_200];
    let mut packets = 0;
    let mut b = SendBudget::UNLIMITED;
    while let Some(n) = from
        .poll_packet(now, &mut b, PollLimits::default(), &mut out)
        .unwrap()
    {
        packets += 1;
        *sent += 1;
        if lossy && *sent % 10 < 7 {
            continue;
        }
        if !lossy
            && let Some(k) = keep.as_deref_mut()
            && !k.keeps()
        {
            continue;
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
    packets
}

struct Outcome {
    trip: u64,
    /// Snapshots the client applied after the trip.
    snapshots: u64,
    /// Inputs that acknowledged a newer tick, received by the server after the trip.
    acks: u64,
    /// Frozen pickups summed over the per-second samples from the trip to the end.
    frozen: u64,
    worst_age: u32,
    /// The first 64 keep-or-lose draws after the trip, one bit each: the run's loss realisation.
    stream: u64,
}

/// One run: the floored endpoint finds its own trip; the other is given it.
fn run<S: SchedulerV2>(
    make: fn(Role) -> EndpointV2<S>,
    pickups: u32,
    step_us: u64,
    keep_ppm: u64,
    seed: u64,
    trip: Option<u64>,
) -> Outcome
where
    EndpointV2<S>: Floor,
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
    let (mut s_sent, mut c_sent) = (0_u64, 0_u64);
    let mut changed_at: BTreeMap<u32, (Vec<i32>, u64)> = BTreeMap::new();
    let (mut since, mut snapshots, mut worst_age) = (None, 0_u64, 0_u32);
    let (mut acks, mut last_ack, mut frozen) = (0_u64, None, 0_u64);
    let mut us = 1_u64;
    while since.is_none_or(|s| us <= s + RUN_AFTER_TRIP_US) {
        assert!(us < 40_000_000, "the floor trips");
        let now = Time::from_micros(us);
        let lossy = since.is_none();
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
            lossy,
            Some(&mut keep),
            |_, m| {
                inbox.push(m.to_vec());
            },
        );
        for m in inbox {
            let newest = client.latest_tick();
            client
                .receive(now, &m, &mut wrap::<(), S>(&mut ce))
                .unwrap();
            if client.latest_tick() == newest {
                continue;
            }
            if let (Some(_), Some(t), Some(c)) = (since, server.tick(), client.latest_tick()) {
                worst_age = worst_age.max(t.get() - c.get());
                snapshots += 1;
            }
            for (id, e) in client.world().iter() {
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
        transfer(&mut ce, &mut se, now, &mut c_sent, lossy, None, |_, m| {
            inbox.push(m.to_vec());
        });
        for m in inbox {
            server.receive(now, 1, &m).unwrap();
            // The client acknowledges its newest tick in every Input.
            let ack = client.latest_tick();
            if since.is_some() && ack != last_ack {
                acks += 1;
            }
            last_ack = ack;
        }
        if since.is_none() && se.floor_at(us, trip) {
            since = Some(us);
        }
        // A sample at each whole second after the trip, the last at the end.
        if let Some(s) = since
            && us > s
            && (us - s) / 1_000_000 != (us - s).saturating_sub(step_us) / 1_000_000
        {
            frozen += frozen_now(&server, &changed_at, us);
        }
        us += step_us;
    }
    Outcome {
        trip: since.unwrap(),
        snapshots,
        acks,
        frozen,
        worst_age,
        stream: keep.bits,
    }
}

/// Pickups the client holds unchanged for over 3 s, or never saw. The avatars are not counted, on either
/// side: under this driver's constant input they reach the arena's edge and stop changing, so they are
/// "frozen" with nothing owed (a constant of the measure, not of replication).
fn frozen_now(
    server: &ReplicationServerV2<ArenaGame, u32>,
    changed_at: &BTreeMap<u32, (Vec<i32>, u64)>,
    us: u64,
) -> u64 {
    let n = game_world(server.game())
        .unwrap()
        .iter()
        .filter(|(id, _)| id.get() >= PICKUP_ID_BASE)
        .filter(|(id, _)| {
            changed_at
                .get(&id.get())
                .is_none_or(|(_, at)| us.saturating_sub(*at) > 3_000_000)
        })
        .count();
    n as u64
}

/// One run's loss realisation, drawn from its seed and its poll step both: a seed shared across steps
/// would replay one realisation at every step the floor's cadence makes alike, and count it ten times.
const fn realisation(seed: u64, step_us: u64) -> u64 {
    seed.wrapping_mul(1_000_003).wrapping_add(step_us)
}

/// A floored run and its matched run without the floor.
struct Pair {
    step: u64,
    seed: u64,
    on: Outcome,
    off: Outcome,
    matched: bool,
}

fn pair(tenths: u64, pickups: u32, step: u64, seed: u64) -> Pair {
    let r = realisation(seed, step);
    let kept = (10 - tenths) * 100_000;
    let on = run(floored, pickups, step, kept, r, None);
    let clean = run(unfloored, pickups, step, 1_000_000, r, Some(on.trip));
    // The chance that delivers the floored run's Snapshots, corrected until the two are within 5% (or one),
    // from fresh draws each time; a run that does not get there is unmatched, and still counts.
    let close = |a: u64, b: u64| a.abs_diff(b) <= (a / 20).max(1);
    let mut ppm = (on.snapshots * 1_000_000 / clean.snapshots.max(1)).min(1_000_000);
    let mut off = run(unfloored, pickups, step, ppm, r + 1_000, Some(on.trip));
    for k in 0..8 {
        if close(on.snapshots, off.snapshots) {
            break;
        }
        ppm = (ppm * on.snapshots / off.snapshots.max(1)).clamp(1, 1_000_000);
        off = run(unfloored, pickups, step, ppm, r + 2_000 + k, Some(on.trip));
    }
    let matched = close(on.snapshots, off.snapshots) && close(on.acks, off.acks);
    Pair {
        step,
        seed,
        on,
        off,
        matched,
    }
}

/// The bar's paired half: the mean per-run difference (floor − without it) is not 2 standard errors or
/// more above 0. In integers: with S = Σd, Q = Σd², n runs, mean < 2·se is S²(n − 1) < 4(nQ − S²).
fn paired_ok(diffs: &[i64]) -> bool {
    let n = i128::try_from(diffs.len()).unwrap();
    let s: i128 = diffs.iter().map(|d| i128::from(*d)).sum();
    let q: i128 = diffs.iter().map(|d| i128::from(*d) * i128::from(*d)).sum();
    s <= 0 || s * s * (n - 1) < 4 * (n * q - s * s)
}

fn list(var: &str, all: &[u64]) -> Vec<u64> {
    std::env::var(var).map_or(all.to_vec(), |v| {
        v.split(',').map(|x| x.parse().unwrap()).collect()
    })
}

#[test]
#[ignore = "release, long: tools/ci/replication-reference.sh"]
fn the_floor_is_no_worse_than_the_same_link_without_it_at_an_equal_delivered_rate() {
    let steps = list(
        "PARITY_STEPS",
        &[
            1_000, 5_000, 10_000, 16_000, 16_667, 20_000, 25_000, 33_333, 40_000, 50_000,
        ],
    );
    let seeds = list("PARITY_SEEDS", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let rows = list("PARITY_ROWS", &[3, 6, 8, 9]);
    let sizes = list("PARITY_SIZES", &[300, 501, 1_936]);
    let cells: Vec<(u64, u32)> = rows
        .iter()
        .flat_map(|t| sizes.iter().map(move |p| (*t, u32::try_from(*p).unwrap())))
        .collect();
    // A cell's step to a thread: each builds its own sessions, so nothing is shared.
    let mut results: Vec<((u64, u32), Vec<Pair>)> =
        cells.iter().map(|c| (*c, Vec::new())).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = cells
            .iter()
            .enumerate()
            .flat_map(|(i, &(tenths, pickups))| {
                steps.iter().map(move |&step| (i, tenths, pickups, step))
            })
            .map(|(i, tenths, pickups, step)| {
                let seeds = &seeds;
                scope.spawn(move || {
                    let pairs: Vec<Pair> = seeds
                        .iter()
                        .map(|&seed| pair(tenths, pickups, step, seed))
                        .collect();
                    (i, pairs)
                })
            })
            .collect();
        for h in handles {
            let (i, pairs) = h.join().unwrap();
            results[i].1.extend(pairs);
        }
    });
    let mut failed = Vec::new();
    for ((tenths, pickups), pairs) in &results {
        // The phase-locked shape is gone: no two steps of a seed replay one floored loss realisation.
        for &seed in &seeds {
            let streams: BTreeSet<u64> = pairs
                .iter()
                .filter(|p| p.seed == seed)
                .map(|p| p.on.stream)
                .collect();
            assert_eq!(
                streams.len(),
                steps.len(),
                "{tenths}0% {pickups}, seed {seed}: two steps replay one floored loss realisation"
            );
        }
        let on: u64 = pairs.iter().map(|p| p.on.frozen).sum();
        let off: u64 = pairs.iter().map(|p| p.off.frozen).sum();
        let diffs: Vec<i64> = pairs
            .iter()
            .map(|p| i64::try_from(p.on.frozen).unwrap() - i64::try_from(p.off.frozen).unwrap())
            .collect();
        let worst = pairs.iter().map(|p| p.on.worst_age).max().unwrap_or(0);
        let unmatched: Vec<String> = pairs
            .iter()
            .filter(|p| !p.matched)
            .map(|p| format!("{}µs/{}", p.step, p.seed))
            .collect();
        let sum_ok = on * 10 <= off * 11;
        let paired = paired_ok(&diffs);
        let lag_ok = worst <= LAG_BOUND_TICKS;
        println!(
            "PARITY {tenths}0% {pickups}: runs {}; frozen (integrated) floor {on}, without it {off}; mean difference {:.2}; Snapshots {}/{}; acks {}/{}; worst age {worst}; unmatched {} [{}]; {}",
            pairs.len(),
            diffs.iter().sum::<i64>() as f64 / pairs.len() as f64,
            pairs.iter().map(|p| p.on.snapshots).sum::<u64>(),
            pairs.iter().map(|p| p.off.snapshots).sum::<u64>(),
            pairs.iter().map(|p| p.on.acks).sum::<u64>(),
            pairs.iter().map(|p| p.off.acks).sum::<u64>(),
            unmatched.len(),
            unmatched.join(" "),
            if sum_ok && paired && lag_ok {
                "ok"
            } else {
                "FAIL"
            }
        );
        if !(sum_ok && paired && lag_ok) {
            failed.push(format!(
                "{tenths}0% {pickups}: sum {sum_ok}, paired {paired}, lag {lag_ok}"
            ));
        }
    }
    assert!(failed.is_empty(), "the floor's bar fails: {failed:?}");
}

/// The suite's own run of the harness, small enough for `tools/check.sh`: per-step realisations, and the
/// floor's lag bound. The bar's statistics need the reference lane's 120 runs a cell.
#[test]
fn each_step_draws_its_own_realisation_and_the_floor_lag_is_bounded() {
    let pairs: Vec<Pair> = [16_667, 33_333]
        .iter()
        .map(|&step| pair(6, 300, step, 1))
        .collect();
    assert_ne!(pairs[0].on.stream, pairs[1].on.stream);
    for p in &pairs {
        assert!(p.on.snapshots > 0 && p.off.snapshots > 0);
        assert!(
            p.on.worst_age <= LAG_BOUND_TICKS,
            "a Snapshot {} ticks old",
            p.on.worst_age
        );
    }
}
