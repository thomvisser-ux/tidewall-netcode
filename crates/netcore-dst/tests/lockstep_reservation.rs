//! C15v2's `reservation()` against a counting allocator, at the reference sizes (arena, ballast-64k,
//! ballast-k6) with a pinned generation per client, and across small populations, so what C19 sums
//! at admission cannot fall under what a session allocates. The connections' and the transfer
//! buckets' figures are netcore-proto's, pinned in its `conn_v2_reservation.rs`; this pins the rest.
//! One test, in its own binary: dhat counts process-wide.
//!
//! So the pin can fail for each part: the states are near their widest, the fault comes last so its copy
//! and its restore coincide with every pinned generation, the slack is held to what is measured, and
//! a part smaller than that slack is checked on its own, against what one state or body really costs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a test: a failed expectation is the test failing"
)]

use std::cell::Cell;

use netcore_dst::ballast::Ballast;
use netcore_dst::budgets::{config_v2_with_history, k6_ballast, l32_config_v2};
use netcore_lockstep::server::ServerError;
use netcore_lockstep::server::v2::{Reservation, ServerConfigV2, ServerV2, reservation};
use netcore_lockstep::wire::v2::{HashReportV2, InputsV2, encode_inputs_v2};
use netcore_proto::conn::v2::{allocation_budget_bytes, transfer_bucket_bytes};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::Arena;
use netcore_sim::base::codec::Writer;
use netcore_sim::{Meter, PlayerCount, SimError, Simulation, StateCodec, Tick};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A state at its near-widest: scores short of `u32::MAX`, so a coin cannot fault them.
trait Widen: Simulation {
    fn widen(s: &mut Self::State);
}

impl Widen for Arena {
    fn widen(s: &mut Self::State) {
        for p in s.players_mut() {
            p.score = 0xFFFF_0000;
        }
    }
}

impl Widen for Ballast {
    fn widen(s: &mut Self::State) {
        for p in s.arena.players_mut() {
            p.score = 0xFFFF_0000;
        }
        for (i, p) in (0_u32..).zip(s.props.iter_mut()) {
            p.tag = u32::MAX - i % 1024;
        }
    }
}

/// A sim whose next step faults once, on demand, so the fault path's copy is reached at any size.
#[derive(Debug)]
struct Flaky<S> {
    inner: S,
    fault_once: Cell<bool>,
}

impl<S: Widen> Simulation for Flaky<S> {
    type Input = S::Input;
    type State = S::State;
    type InputCodec = S::InputCodec;
    type StateCodec = S::StateCodec;

    fn input_codec(&self) -> &S::InputCodec {
        self.inner.input_codec()
    }

    fn state_codec(&self) -> &S::StateCodec {
        self.inner.state_codec()
    }

    fn neutral_input(&self) -> S::Input {
        self.inner.neutral_input()
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        self.inner.sim_id()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<S::State, SimError> {
        let mut state = self.inner.create(seed, players)?;
        S::widen(&mut state);
        Ok(state)
    }

    fn step(
        &self,
        state: &mut S::State,
        inputs: &[S::Input],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        if self.fault_once.replace(false) {
            return Err(SimError::Overflow);
        }
        self.inner.step(state, inputs, tick, meter)
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.inner.max_step_wu(players)
    }

    fn max_state_mem_bytes(&self) -> u64 {
        self.inner.max_state_mem_bytes()
    }
}

/// The connections' stand-in: it keeps the newest body each client was sent, as a stalled client's
/// connection does, and allocates nothing of its own after its construction.
struct Stalled {
    bodies: Vec<Option<SharedMessage>>,
    /// A connection is its slot's: a rejoin's body replaces the closed connection's.
    slots: u32,
}

impl MessageLink for Stalled {
    type Peer = u32;

    fn send(&mut self, _: u32, _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    /// It keeps only the newest shared body (a State); an unreliable message is dropped at the send, so none waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        _: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        self.bodies[(peer % self.slots) as usize] = Some(body.clone());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

/// What the model itself allocates: the total less what C7v2's endpoint holds (M2-E15, M2-E17).
fn model_declared(r: &Reservation, config_identities: u64) -> u64 {
    r.total().unwrap()
        - r.connections
        - config_identities * transfer_bucket_bytes()
        - allocation_budget_bytes()
}

fn curr() -> u64 {
    dhat::HeapStats::get().curr_bytes as u64
}

fn total() -> u64 {
    dhat::HeapStats::get().total_bytes
}

fn peak() -> u64 {
    dhat::HeapStats::get().max_bytes as u64
}

const TICK_US: u64 = 16_667;

struct Measured {
    /// Everything allocated setting the session up, frees ignored.
    gross_setup: u64,
    /// The peak above the baseline, after the worst the session reaches.
    peak: u64,
    /// What one state's clone allocates.
    state_heap: u64,
    /// One serialization's length, and what its shared buffer allocates.
    encoded: u64,
    body_heap: u64,
    /// The last fault's rise over what was live before it, 0 if it set no new peak.
    fault_rise: u64,
}

fn id(n: u32) -> PlayerId {
    let mut b = [0; 32];
    b[..4].copy_from_slice(&n.to_le_bytes());
    PlayerId(b)
}

/// One session at `players`, driven to its worst: every slot live, every identity record made, the
/// pending queues at their caps, the held reports' queues allocated, the fault copy and the fold's clone taken, and a
/// distinct generation pinned per client.
fn drive<S: Widen>(sim: S, config: ServerConfigV2, players: u32, prove: bool) -> Measured
where
    S::Input: Copy,
{
    let mut link = Stalled {
        bodies: vec![None; players as usize],
        slots: players,
    };
    let neutral = sim.neutral_input();
    let flaky = Flaky {
        inner: sim,
        fault_once: Cell::new(false),
    };
    let mut msg = vec![0_u8; 1024];
    let batch = vec![neutral; 32];
    let lead = config.base().max_lead_ticks();
    let (base, gross_base) = (curr(), total());
    let mut server: ServerV2<Flaky<S>, u32> = ServerV2::new(flaky, config).unwrap();
    // What one state and one body cost, freed again before anything else lives.
    let before = curr();
    let one = server.state().clone();
    let state_heap = curr() - before;
    drop(one);
    let mut body = vec![0_u8; server.sim().state_codec().max_len()];
    let encoded = {
        let mut w = Writer::new(&mut body);
        server
            .sim()
            .state_codec()
            .encode(server.state(), &mut w)
            .unwrap();
        w.len()
    };
    let before = curr();
    let shared = SharedMessage::new(&body[..encoded]);
    let body_heap = curr() - before;
    drop(shared);
    drop(body);
    let mut now = 1_000;
    server.update(Time::from_micros(now), &mut link).unwrap();
    let step = |now: &mut u64, s: &mut ServerV2<Flaky<S>, u32>, link: &mut Stalled| {
        *now += TICK_US;
        s.update(Time::from_micros(*now), link).unwrap();
    };
    for k in 0..players {
        server
            .join(Time::from_micros(now), k, id(k), &mut link)
            .unwrap();
        step(&mut now, &mut server, &mut link);
    }
    // The identity table is allocated whole at construction, so its cap is already in the figure;
    // a join refused `SessionFull` must not make a record.
    assert_eq!(
        server.join(Time::from_micros(now), 1_000, id(1_000), &mut link),
        Err(ServerError::SessionFull)
    );
    let gross_setup = total() - gross_base;
    let ack_all =
        |s: &mut ServerV2<Flaky<S>, u32>, msg: &mut [u8], now: u64, hash: Option<(u32, u32)>| {
            let head = s.head().map_or(0, Tick::get);
            for k in 0..players {
                let Some(e) = s.epoch(k) else { continue };
                let mut w = Writer::new(msg);
                encode_inputs_v2(
                    s_codec(s),
                    &mut w,
                    &InputsV2 {
                        start_low: 0,
                        confirmed_low: Some(head as u16),
                        inputs: &[],
                        epoch: e,
                        hash: hash.map(|(t, h)| HashReportV2 {
                            low: t as u16,
                            hash: h,
                        }),
                    },
                )
                .unwrap();
                s.receive(Time::from_micros(now), k, w.written().unwrap())
                    .unwrap();
            }
        };
    ack_all(&mut server, &mut msg, now, None);
    // A fold's clone, and the first hash ticks.
    for _ in 0..70 {
        step(&mut now, &mut server, &mut link);
        ack_all(&mut server, &mut msg, now, None);
    }
    // A distinct generation per client: each client mismatches on its own hash tick, far enough
    // apart for each to get a State from a new cache.
    // Round one gives each client a State of its own; round two's bundle keeps that one, whose tick is
    // past any shared start, while the client gets another. The wait passes the recurrence window.
    for _round in 0..2 {
        for _ in 0..100 {
            step(&mut now, &mut server, &mut link);
            ack_all(&mut server, &mut msg, now, None);
        }
        for k in 0..players {
            let mut t = server.head().unwrap().get() / 30 * 30;
            if t == 0 {
                t = 30;
            }
            // A bad hash for one client only.
            let e = server.epoch(k).unwrap();
            let mut w = Writer::new(&mut msg);
            encode_inputs_v2(
                s_codec(&server),
                &mut w,
                &InputsV2 {
                    start_low: 0,
                    confirmed_low: Some(t as u16),
                    inputs: &[],
                    epoch: e,
                    hash: Some(HashReportV2 {
                        low: t as u16,
                        hash: 0xBAD,
                    }),
                },
            )
            .unwrap();
            server
                .receive(Time::from_micros(now), k, w.written().unwrap())
                .unwrap();
            for _ in 0..31 {
                step(&mut now, &mut server, &mut link);
                let head = server.head().unwrap().get();
                for j in 0..players {
                    if j == k {
                        continue;
                    }
                    let Some(e) = server.epoch(j) else { continue };
                    let mut w = Writer::new(&mut msg);
                    encode_inputs_v2(
                        s_codec(&server),
                        &mut w,
                        &InputsV2 {
                            start_low: 0,
                            confirmed_low: Some(head as u16),
                            inputs: &[],
                            epoch: e,
                            hash: None,
                        },
                    )
                    .unwrap();
                    server
                        .receive(Time::from_micros(now), j, w.written().unwrap())
                        .unwrap();
                }
            }
        }
    }
    // The reconnect leg: each client leaves and rejoins, on the join's direct path, with a new
    // generation. Its bundle keeps the one from before its mismatch, so a slot holds two (SPEC §5).
    let mut peers = vec![0; players as usize];
    for k in 0..players {
        peers[k as usize] = k;
    }
    for k in 0..players {
        server.leave(Time::from_micros(now), k).unwrap();
        peers[k as usize] = k + players;
        for _ in 0..31 {
            step(&mut now, &mut server, &mut link);
            let head = server.head().unwrap().get();
            for j in 0..players {
                let peer = peers[j as usize];
                let Some(e) = server.epoch(peer) else {
                    continue;
                };
                let mut w = Writer::new(&mut msg);
                encode_inputs_v2(
                    s_codec(&server),
                    &mut w,
                    &InputsV2 {
                        start_low: 0,
                        confirmed_low: Some(head as u16),
                        inputs: &[],
                        epoch: e,
                        hash: None,
                    },
                )
                .unwrap();
                server
                    .receive(Time::from_micros(now), peer, w.written().unwrap())
                    .unwrap();
            }
        }
        server
            .join(Time::from_micros(now), k + players, id(k), &mut link)
            .unwrap();
        assert!(
            server.epoch(k + players).is_some(),
            "the join's direct path"
        );
    }
    // Two generations per slot, at every population: the bundle's and the newest State's. At L32's own
    // history the oldest bases have aged out by now, which is the point of aging them.
    if prove {
        for k in 0..players {
            let slot = server.slot(k + players).unwrap();
            let (_, b) = server.desync_bundle(slot).unwrap();
            let kept = &b.state.as_ref().expect("the bundle's body").1;
            assert_ne!(
                Some(kept),
                link.bodies[k as usize].as_ref(),
                "two generations at slot {k}"
            );
        }
    }
    // Pending at its cap.
    let head = server.head().unwrap().get();
    for &k in &peers {
        let e = server.epoch(k).unwrap();
        let mut start = head + 1;
        while start + 32 <= head + lead {
            let mut w = Writer::new(&mut msg);
            encode_inputs_v2(
                s_codec(&server),
                &mut w,
                &InputsV2 {
                    start_low: start as u16,
                    confirmed_low: None,
                    inputs: &batch,
                    epoch: e,
                    hash: None,
                },
            )
            .unwrap();
            server
                .receive(Time::from_micros(now), k, w.written().unwrap())
                .unwrap();
            start += 32;
        }
    }
    // Held reports at their cap.
    let interval = server.config().base().hash_interval().get();
    let held = server.config().base().history_ticks().div_ceil(interval);
    let head = server.head().unwrap().get();
    for &k in &peers {
        let e = server.epoch(k).unwrap();
        for n in 1..=held {
            let mut w = Writer::new(&mut msg);
            encode_inputs_v2(
                s_codec(&server),
                &mut w,
                &InputsV2 {
                    start_low: 0,
                    confirmed_low: None,
                    inputs: &[],
                    epoch: e,
                    hash: Some(HashReportV2 {
                        low: ((head / interval + n) * interval) as u16,
                        hash: 1,
                    }),
                },
            )
            .unwrap();
            server
                .receive(Time::from_micros(now), k, w.written().unwrap())
                .unwrap();
        }
    }
    // The fault comes last, off a hash tick, so its copy and its restore's transient are the top.
    while (server.head().unwrap().get() + 1).is_multiple_of(interval) {
        step(&mut now, &mut server, &mut link);
    }
    let (peak_before, live) = (peak(), curr());
    server_sim_fault(&server);
    let restores = server.session_stats().restores;
    step(&mut now, &mut server, &mut link);
    assert!(
        server.session_stats().restores > restores,
        "the fault path ran"
    );
    let top = peak();
    let m = Measured {
        gross_setup,
        peak: top - base,
        state_heap,
        encoded: encoded as u64,
        body_heap,
        fault_rise: if top > peak_before { top - live } else { 0 },
    };
    drop(server);
    m
}

fn s_codec<S: Widen>(s: &ServerV2<Flaky<S>, u32>) -> &S::InputCodec {
    s.sim().input_codec()
}

fn server_sim_fault<S: Widen>(s: &ServerV2<Flaky<S>, u32>) {
    s.sim().fault_once.set(true);
}

/// One session's figures.
struct Run {
    name: &'static str,
    players: u32,
    prove: bool,
    declared: u64,
    parts: Reservation,
    go: Box<dyn FnOnce() -> Measured>,
}

fn run<S: Widen + 'static>(
    name: &'static str,
    sim: S,
    config: ServerConfigV2,
    players: u32,
    prove: bool,
) -> Run
where
    S::Input: Copy,
{
    let r = reservation::<Flaky<S>, u32>(&config).unwrap();
    Run {
        name,
        players,
        prove,
        declared: model_declared(&r, 16 * u64::from(players)),
        parts: r,
        go: Box::new(move || drive(sim, config, players, prove)),
    }
}

/// Long enough that a bundle's base and a client's two later States are all alive at once, whatever
/// the population: 3,200 ticks, where L32's own 1,024 lets the oldest age out.
const PROVING_HISTORY: u32 = 4096;

#[test]
fn reservation_covers_a_session_at_the_reference_sizes_and_every_small_population() {
    let mut runs = Vec::new();
    for players in [1_u8, 2, 3, 4, 5, 8, 13, 16, 24, 31, 32] {
        let sim = Arena::new();
        let c = config_v2_with_history(&sim, players, PROVING_HISTORY).unwrap();
        runs.push(run("arena", sim, c, u32::from(players), true));
    }
    for players in [1_u8, 2, 8, 32] {
        let sim = Ballast::for_max_len(64 << 10).unwrap();
        let c = config_v2_with_history(&sim, players, PROVING_HISTORY).unwrap();
        runs.push(run("ballast-64k", sim, c, u32::from(players), true));
    }
    let (k6, _) = k6_ballast().unwrap();
    let c = config_v2_with_history(&k6, 32, PROVING_HISTORY).unwrap();
    runs.push(run("ballast-k6", k6, c, 32, true));
    // The record's own rows, at L32's history.
    let sim = Arena::new();
    let c = l32_config_v2(&sim, 32).unwrap();
    runs.push(run("L32 arena", sim, c, 32, false));
    let sim = Ballast::for_max_len(64 << 10).unwrap();
    let c = l32_config_v2(&sim, 32).unwrap();
    runs.push(run("L32 ballast-64k", sim, c, 32, false));
    let (k6, _) = k6_ballast().unwrap();
    let c = l32_config_v2(&k6, 32).unwrap();
    runs.push(run("L32 ballast-k6", k6, c, 32, false));
    // dhat's peak is the process's, so the runs go in ascending declared size: a reading left by an
    // earlier run is under its declaration, so under this one's, and can only make this stricter.
    runs.sort_by_key(|r| r.declared);
    // After the searches above, which allocate more than a small session holds.
    let _profiler = dhat::Profiler::builder().testing().build();
    for r in runs {
        let (name, players, prove, declared, p) = (r.name, r.players, r.prove, r.declared, r.parts);
        let (pinned, bodies) = (p.pinned, p.bundle_bodies);
        let m = (r.go)();
        println!(
            "{name} at {players}: declared {declared} B, peak {} B, slack {} B, gross at setup {} B; pinned {pinned} B, bundles {bodies} B",
            m.peak,
            declared.saturating_sub(m.peak),
            m.gross_setup
        );
        assert!(
            m.peak <= declared,
            "{name} at {players}: peak {} > {declared}",
            m.peak
        );
        assert!(
            m.gross_setup <= declared,
            "{name} at {players}: gross {} > {declared}",
            m.gross_setup
        );
        // The parts smaller than the slack, each against what it holds. A clone only where it folds.
        assert!(p.state >= m.state_heap, "{name}: the state");
        assert!(p.fault_copy >= m.state_heap, "{name}: the fault's copy");
        assert!(
            p.restore_transient >= m.state_heap,
            "{name}: the restore's transient"
        );
        if p.clone > 0 || name.contains("ballast") {
            assert!(p.clone >= m.state_heap, "{name}: the hash tick's clone");
        }
        assert!(
            p.caches >= m.encoded + m.body_heap,
            "{name}: a cache and its build buffer"
        );
        assert!(
            p.pinned >= u64::from(players) * m.body_heap,
            "{name}: the pins"
        );
        assert!(
            p.bundle_bodies >= u64::from(players) * m.body_heap,
            "{name}: the bundles' bodies"
        );
        if prove && players == 32 {
            // The fault set the session's peak, with its copy and its restore's transient at once.
            assert!(
                m.fault_rise >= 2 * m.state_heap,
                "{name}: {} under two states",
                m.fault_rise
            );
            assert!(
                m.fault_rise <= p.fault_copy + p.restore_transient,
                "{name}: {} over the two parts",
                m.fault_rise
            );
            assert!(
                declared - m.peak <= declared / 50,
                "{name}: not a padded figure: {} of {declared}",
                m.peak
            );
        }
        // The positive control: a figure without the bundles' generations is under what ran.
        if prove && players == 32 && name != "arena" {
            assert!(
                declared - bodies < m.peak,
                "the control must fail: without the bundles {} ≥ {}",
                declared - bodies,
                m.peak
            );
        }
    }
}
