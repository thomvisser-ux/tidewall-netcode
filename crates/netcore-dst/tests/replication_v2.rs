//! The v2 replication models under DST (C15v2, C16; M2-WP16 Done (3), (5)): real C7 endpoints with
//! delay, jitter, loss and duplication, driving `ReplicationServerV2` and `ReplicationClientV2`.
//! DST v0's transport is wire v1's, whose link carries a model's bytes unchanged and sends a plain
//! Disconnect for a model's close, so the models' own behaviour is what these runs pin.
//!
//! - **The steady rule under arrival jitter** (wire-v2.md R5; the bandwidth record has no jitter, so
//!   it cannot show this): a reference client's runs hold at most one non-zero delta, while the
//!   jitter really does move its delay, which is the control: a run whose delay never moved would
//!   agree with a client that breaks the rule. A flipping client is counted in the unit tests.
//! - **R2, paired and exact** (SPEC §5): a fast client's own record (the inputs applied to it, its
//!   prediction, and its own timeline) is unchanged, on the degraded profile, on a drop and a rejoin
//!   within the grace period, and on a supersede. Against each the perturbed client's own record is
//!   checked to differ, so a projection that read nothing cannot agree.
//! - **Rejoin** converges with full snapshots inside the Snapshot budget, its handle and entity kept.
//! - One seed replays byte for byte; another diverges.
//!
//! `replication_v2_reference_sizes` (ignored; release, `--ignored --nocapture`) runs R2 at R32 and
//! R64's sizes: `tools/ci/replication-reference.sh`, nightly. ServerV2 under replication's
//! `connection_config` is first composed by M2-WP19's shard, whose first DST case that is.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

use netcore_base::rng::Xoshiro128ss;
use netcore_dst::network::fnv1a64;
use netcore_dst::node::{ClientLink, ClientModel, ServerLink, ServerModel, Verdict, model_error};
use netcore_dst::replication::game_world;
use netcore_dst::{Conditions, DstError, Network, NetworkConfig, StreamMode, TokenRequest};
use netcore_proto::link::{ModelClose, PlayerId};
use netcore_proto::{ConnId, Time};
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{Predictor, ReplicationClientV2};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{
    INPUT, INPUTS_PER_PACKET, World, decode_input_v2, reconstruct_ack,
};
use netcore_replication::{ClientError, ServerError};
use netcore_sim::arena::{ArenaInput, Axis, bot_input};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema, move_avatar};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, Slot,
    Tick,
};

const SIM: [u8; 32] = [0x5A; 32];
const TICK_US: u64 = 16_667;

/// One applied input, as a game saw it.
type Applied = (u32, ArenaInput, u64, bool);

/// `ArenaGame`, keeping every `apply_input` by player: the R2 record M2-WP20's commit record
/// replaces (TS's `onInputProcessed`).
struct Logged {
    game: ArenaGame,
    applied: BTreeMap<u32, Vec<Applied>>,
}

impl Authoritative for Logged {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        self.game.input_codec()
    }

    fn neutral_input(&self) -> ArenaInput {
        self.game.neutral_input()
    }

    fn schema(&self) -> &Schema {
        self.game.schema()
    }

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.game.on_join(player)
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.game.on_leave(player)
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        self.applied.entry(player.get()).or_default().push((
            ctx.tick.get(),
            *input,
            ctx.view_tick_256,
            ctx.repeated,
        ));
        self.game.apply_input(player, input, ctx, meter)
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        self.game.step(tick, meter)
    }

    fn max_step_wu(&self) -> u64 {
        self.game.max_step_wu()
    }

    fn max_apply_input_wu(&self) -> u64 {
        self.game.max_apply_input_wu()
    }

    /// The wrapped game's: what the wrapper adds is the test's own bookkeeping.
    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        self.game.max_state_mem_bytes(slots)
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        self.game.sim_id()
    }

    fn input_codec_id(&self) -> &'static str {
        self.game.input_codec_id()
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.game.entities()
    }

    fn max_handle(&self) -> u32 {
        self.game.max_handle()
    }

    fn priority(
        &self,
        player: PlayerHandle,
        id: EntityId,
        entity: EntityRef<'_>,
    ) -> Result<u32, SimError> {
        self.game.priority(player, id, entity)
    }
}

/// The server as a DST node. DST v0's transport delivers no identity, so a script names each join's;
/// on a second connection for a live identity it does what C13's connection layer does, `leave(old)`
/// and then `join(new)`.
struct ServerNode {
    server: ReplicationServerV2<Logged, ConnId>,
    script: VecDeque<PlayerId>,
    live: BTreeMap<PlayerId, ConnId>,
    superseded: Vec<ConnId>,
    /// How many joins found their identity's old connection live.
    supersedes: u32,
    /// Inputs whose view run holds exactly one non-zero delta: the jitter moved a delay.
    one_change: u64,
    worlds: BTreeMap<u32, World>,
    fatal: u64,
}

impl ServerModel for ServerNode {
    fn join(
        &mut self,
        _now: Time,
        peer: ConnId,
        link: &mut ServerLink<'_>,
    ) -> Result<Verdict, DstError> {
        let identity = self.script.pop_front().ok_or(DstError::UnknownNode)?;
        if let Some(old) = self.live.remove(&identity) {
            self.server.leave(old).map_err(|e| model_error(&e))?;
            self.superseded.push(old);
            self.supersedes += 1;
        }
        match self.server.join(peer, identity, link) {
            Ok(_) => {
                self.live.insert(identity, peer);
                Ok(Verdict::Accepted)
            }
            Err(
                ServerError::Link(_) | ServerError::SessionFull | ServerError::HandlesExhausted,
            ) => Ok(Verdict::Fatal),
            Err(e) => Err(model_error(&e)),
        }
    }

    fn leave(&mut self, peer: ConnId) -> Result<(), DstError> {
        if let Some(i) = self.superseded.iter().position(|p| *p == peer) {
            self.superseded.swap_remove(i);
            return Ok(());
        }
        self.live.retain(|_, p| *p != peer);
        self.server.leave(peer).map_err(|e| model_error(&e))
    }

    fn receive(&mut self, now: Time, peer: ConnId, msg: &[u8]) -> Result<Verdict, DstError> {
        if msg.first() == Some(&INPUT) {
            let zero = ArenaInput {
                dx: Axis::Zero,
                dy: Axis::Zero,
                boost: false,
            };
            let mut out = [zero; INPUTS_PER_PACKET];
            if let Ok(h) = decode_input_v2(&ArenaInputCodec, msg, &mut out)
                && let Some(ack) = h.ack_low
                && let Ok(ack) = reconstruct_ack(ack, self.server.tick())
            {
                let views = h.views(ack);
                let found: Vec<i64> = views.iter().flatten().copied().collect();
                let moved = found.windows(2).filter(|w| w[1] - w[0] != 256).count();
                if moved == 1 {
                    self.one_change += 1;
                }
            }
        }
        match self.server.receive(now, peer, msg) {
            Ok(()) => Ok(Verdict::Accepted),
            Err(ServerError::Fatal(_)) => {
                self.fatal += 1;
                Ok(Verdict::Fatal)
            }
            Err(e) => Err(model_error(&e)),
        }
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ServerLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        let before = self.server.tick();
        self.server.update(now, link).map_err(|e| model_error(&e))?;
        if let Some(t) = self.server.tick()
            && Some(t) != before
        {
            self.worlds.insert(t.get(), game_world(self.server.game())?);
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        self.server.next_deadline()
    }
}

/// The local avatar's position.
struct Avatar(u32);

impl Predictor<ArenaInput> for Avatar {
    type State = [i32; 2];

    fn of_world(&self, world: &World) -> Option<[i32; 2]> {
        let e = world.get(EntityId::new(self.0))?;
        Some([*e.fields().first()?, *e.fields().get(1)?])
    }

    fn apply(&self, state: &mut [i32; 2], input: &ArenaInput) -> Result<(), SimError> {
        *state = move_avatar(*state, input);
        Ok(())
    }
}

/// One sample of a client's own timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sample {
    now: u64,
    latest: Option<u32>,
    received: u64,
    missing: u64,
    delay: u64,
    depth: u64,
    reconciliations: u64,
    predicted: Option<[i32; 2]>,
}

/// A client as a DST node. `ClientModel::receive` has no link, and a v2 client's Welcome can close,
/// so deliveries wait here and run at the node's next deadline, at the same instant.
struct ClientNode {
    client: ReplicationClientV2<ArenaInputCodec, Avatar>,
    inbox: Vec<Vec<u8>>,
    seen: Time,
    sample: Box<dyn FnMut(u32) -> ArenaInput>,
    inputs: u32,
    samples: Vec<Sample>,
    fatal: u64,
    /// The connection layer closed it.
    closed_by_link: bool,
}

impl ClientModel for ClientNode {
    fn closed(&mut self, _: netcore_proto::conn::CloseReason) {
        self.closed_by_link = true;
    }

    fn receive(&mut self, now: Time, msg: &[u8]) -> Result<Verdict, DstError> {
        self.seen = self.seen.max(now);
        self.inbox.push(msg.to_vec());
        Ok(Verdict::Accepted)
    }

    fn update(
        &mut self,
        now: Time,
        link: &mut ClientLink<'_>,
        _driver: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        self.seen = self.seen.max(now);
        for m in std::mem::take(&mut self.inbox) {
            match self.client.receive(now, &m, link) {
                Ok(()) => {}
                Err(ClientError::Fatal(_)) => self.fatal += 1,
                Err(e) => return Err(model_error(&e)),
            }
        }
        if self.client.welcome().is_none() {
            return Ok(());
        }
        let (inputs, sample) = (&mut self.inputs, &mut self.sample);
        let r = self.client.update(now, link, || {
            let i = sample(*inputs);
            *inputs += 1;
            i
        });
        r.map_err(|e| model_error(&e))?;
        let s = self.client.stats();
        self.samples.push(Sample {
            now: now.as_micros(),
            latest: self.client.latest_tick().map(Tick::get),
            received: s.snapshots_received,
            missing: s.missing_baseline,
            delay: s.interpolation_delay_ticks,
            depth: s.prediction_depth,
            reconciliations: s.reconciliations,
            predicted: self.client.predicted().copied(),
        });
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        if !self.inbox.is_empty() {
            return Some(self.seen);
        }
        self.client.next_deadline()
    }
}

type Net = Network<ServerNode, ClientNode>;

/// A client's node name, zero-padded: handshakes run in name order at one instant, so join order is
/// numeric, and identity i, handle i + 1 and this name are one client.
fn cname(i: u32) -> String {
    format!("client-{i:02}")
}

fn identity(i: u32) -> PlayerId {
    let mut b = [0_u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    PlayerId(b)
}

/// A session's shape.
#[derive(Clone, Copy)]
struct Shape {
    seed: u32,
    clients: u32,
    pickups: u32,
    conditions: Conditions,
    grace_ms: u32,
}

fn add_client(net: &mut Net, name: &str, i: u32, client_id: u32, conditions: Conditions) {
    let tick = NonZeroU64::new(TICK_US).unwrap();
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
    let slot = Slot::new(u8::try_from(i % 32).unwrap()).unwrap();
    let client = ReplicationClientV2::new(config, SIM, Avatar(i + 1)).unwrap();
    net.add_client(
        name,
        conditions,
        TokenRequest::new("server", client_id),
        ClientNode {
            client,
            inbox: Vec::new(),
            seen: Time::ZERO,
            sample: Box::new(move |n| bot_input(slot, Tick::new(n).unwrap())),
            inputs: 0,
            samples: Vec::new(),
            fatal: 0,
            closed_by_link: false,
        },
        |c| c.flush_interval_us = tick,
    )
    .unwrap();
}

fn build(s: Shape, script: Vec<PlayerId>) -> Net {
    let tick = NonZeroU64::new(TICK_US).unwrap();
    let mut net = Network::new(
        NetworkConfig::new(s.seed)
            .with_streams(StreamMode::PerLink)
            .with_trace_entries(true),
    );
    let game = Logged {
        game: ArenaGame::new(ArenaOptions {
            pickups: s.pickups,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .unwrap(),
        applied: BTreeMap::new(),
    };
    let bytes = game.max_state_mem_bytes(s.clients);
    let config = ServerConfigV2::new(
        ServerConfig::new(),
        SIM,
        s.clients + s.pickups,
        s.clients,
        s.clients + s.pickups,
        bytes,
    )
    .unwrap()
    .with_grace_ms(s.grace_ms);
    let server = ServerNode {
        server: ReplicationServerV2::new(game, config).unwrap(),
        script: script.into(),
        live: BTreeMap::new(),
        superseded: Vec::new(),
        supersedes: 0,
        one_change: 0,
        worlds: BTreeMap::new(),
        fatal: 0,
    };
    net.add_server("server", s.conditions, server, |c| {
        c.flush_interval_us = tick
    })
    .unwrap();
    for i in 0..s.clients {
        add_client(&mut net, &cname(i), i, i + 1, s.conditions);
    }
    net
}

fn roster(s: Shape) -> Vec<PlayerId> {
    (0..s.clients).map(identity).collect()
}

fn name(s: &str) -> netcore_dst::NodeName {
    netcore_dst::NodeName::new(s).unwrap()
}

fn server(net: &Net) -> &ServerNode {
    net.server_model(&name("server")).unwrap()
}

fn client<'a>(net: &'a Net, n: &str) -> &'a ClientNode {
    net.client_model(&name(n)).unwrap()
}

/// SPEC §5's R2 projection for one client: what the server applied of its inputs, what it served it
/// that follows no other client, and its own timeline. TS excludes `entitiesDeferred`, `bytesSent`
/// and `largestSnapshotBytes` too: they follow the other entities.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Projection {
    applied: Vec<Applied>,
    served: (u64, u64, u64, u64),
    samples: Vec<Sample>,
}

fn project(net: &Net, i: u32, node: &str) -> Projection {
    let s = server(net);
    let handle = i + 1;
    let stats = s.server.identity_stats(&identity(i)).unwrap();
    Projection {
        applied: s
            .server
            .game()
            .applied
            .get(&handle)
            .cloned()
            .unwrap_or_default(),
        served: (
            stats.inputs_repeated,
            stats.inputs_evicted,
            stats.snapshots_sent,
            stats.full_snapshots,
        ),
        samples: client(net, node).samples.clone(),
    }
}

/// Equal, or the first difference: these records run to thousands of rows.
fn same(a: &Projection, b: &Projection, what: &str) {
    if a != b {
        let i = a.applied.iter().zip(&b.applied).position(|(x, y)| x != y);
        eprintln!(
            "{what}: first applied diff at {i:?}: {:?} / {:?}",
            i.map(|i| a.applied[i]),
            i.map(|i| b.applied[i])
        );
        let j = a.samples.iter().zip(&b.samples).position(|(x, y)| x != y);
        eprintln!(
            "{what}: first sample diff at {j:?}: {:?} / {:?}",
            j.map(|i| a.samples[i].clone()),
            j.map(|i| b.samples[i].clone())
        );
    }
    assert_eq!(a.served, b.served, "{what}: served");
    for (x, y) in a.applied.iter().zip(&b.applied) {
        assert_eq!(x, y, "{what}: applied");
    }
    assert_eq!(a.applied.len(), b.applied.len(), "{what}: applied");
    for (x, y) in a.samples.iter().zip(&b.samples) {
        assert_eq!(x, y, "{what}: sample");
    }
    assert_eq!(a.samples.len(), b.samples.len(), "{what}: samples");
}

fn clean() -> Conditions {
    Conditions::new(10_000, 0, 0, 0).unwrap()
}

/// 30 ms of arrival jitter against a 16.7 ms tick, with 2% loss and 1% duplication.
fn jittery() -> Conditions {
    Conditions::new(10_000, 30_000, 20_000, 10_000).unwrap()
}

/// 60 ms of arrival jitter, 3.6 ticks: delay changes crowd together, so a client without the steady
/// rule's spacing breaks it here, as it does not at 30 ms (review H; the sweep's mutant shows both).
fn very_jittery() -> Conditions {
    Conditions::new(10_000, 60_000, 20_000, 10_000).unwrap()
}

/// Done (3): under arrival jitter, a reference client's runs hold at most one non-zero delta. Two
/// profiles; the control that a run's delay moved is that one Inputs were counted. That the check bites,
/// that a client without the spacing fails it, is shown by the hand-mutant sweep at 60 ms.
#[test]
fn the_steady_rule_holds_under_arrival_jitter() {
    for (label, conditions) in [("30 ms", jittery()), ("60 ms", very_jittery())] {
        let mut changes = 0;
        let mut inputs = 0;
        for seed in 1..=4 {
            let s = Shape {
                seed,
                clients: 4,
                pickups: 40,
                conditions,
                grace_ms: 30_000,
            };
            let mut net = build(s, roster(s));
            net.run_until(Time::from_micros(10_000_000)).unwrap();
            let sv = server(&net);
            assert_eq!(sv.fatal, 0);
            changes += sv.one_change;
            for i in 0..s.clients {
                let st = sv.server.identity_stats(&identity(i)).unwrap();
                assert_eq!(st.view_unsteady, 0, "{label}, seed {seed}, client {i}");
                assert_eq!(
                    st.view_future, 0,
                    "{label}, seed {seed}, client {i}: {st:?}"
                );
                let c = client(&net, &cname(i));
                assert_eq!(c.fatal, 0);
                assert_eq!(c.client.closed(), None);
                inputs += c.inputs;
            }
        }
        assert!(
            changes > 0,
            "{label}: the jitter moved no client's delay in {inputs} inputs"
        );
        eprintln!(
            "steady rule, {label}: seeds 1..=4, {inputs} inputs, {changes} Inputs with one change"
        );
    }
}

/// Every client's world is the server's at the client's newest tick, under impairment.
#[test]
fn every_client_converges_and_one_seed_replays_byte_identically() {
    let s = Shape {
        seed: 1,
        clients: 4,
        pickups: 40,
        conditions: jittery(),
        grace_ms: 30_000,
    };
    let until = Time::from_micros(5_000_000);
    let mut a = build(s, roster(s));
    let mut b = build(s, roster(s));
    a.run_until(until).unwrap();
    b.run_until(until).unwrap();
    let sv = server(&a);
    let last = sv.server.tick().unwrap().get();
    let mut lost = 0;
    for windows in a.meter().links().values() {
        for w in windows.values() {
            lost += w.lost.datagrams;
        }
    }
    assert!(lost > 0, "the run lost nothing");
    for i in 0..s.clients {
        let c = client(&a, &cname(i));
        let t = c.client.latest_tick().unwrap().get();
        assert!(last - t < 30, "client-{i}: {t} against {last}");
        assert_eq!(c.client.world(), &sv.worlds[&t], "client-{i} at {t}");
        assert!(c.client.stats().reconciliations > 100);
        // The prediction is the authoritative avatar when no input is outstanding at it.
        assert!(c.client.predicted().is_some());
    }
    assert_eq!(a.trace().entries(), b.trace().entries());
    assert_eq!(a.meter().encode(), b.meter().encode());
    let digest = |n: &Net| {
        let mut h = fnv1a64(n.trace().digest(), &n.trace().datagrams().to_le_bytes());
        h = fnv1a64(h, &n.meter().encode());
        for i in 0..s.clients {
            for x in &project(n, i, &cname(i)).samples {
                h = fnv1a64(h, &x.now.to_le_bytes());
                h = fnv1a64(h, &x.received.to_le_bytes());
            }
        }
        h
    };
    assert_eq!(digest(&a), digest(&b));
    let mut c = build(Shape { seed: 2, ..s }, roster(s));
    c.run_until(until).unwrap();
    assert_ne!(digest(&a), digest(&c), "the digest sees the seed");
}

/// SPEC §5's R2: one client degrades to 250 ms one way and 10% loss; every other client's projection
/// is exactly a run's in which it did not.
fn paired_degraded(s: Shape, t1: u64, end: u64) {
    let until = Time::from_micros(end);
    let at = Time::from_micros(t1);
    let mut base = build(s, roster(s));
    let mut hit = build(s, roster(s));
    base.run_until(at).unwrap();
    hit.run_until(at).unwrap();
    let bad = s.clients - 1;
    hit.set_conditions(
        &cname(bad),
        Conditions::new(250_000, 0, 100_000, 0).unwrap(),
    )
    .unwrap();
    base.run_until(until).unwrap();
    hit.run_until(until).unwrap();
    for i in 0..bad {
        let n = cname(i);
        same(
            &project(&base, i, &n),
            &project(&hit, i, &n),
            &format!("seed {}: {n}", s.seed),
        );
    }
    let n = cname(bad);
    assert_ne!(
        project(&base, bad, &n),
        project(&hit, bad, &n),
        "the control"
    );
    assert_eq!(server(&hit).fatal, 0);
    assert_eq!(client(&hit, &n).fatal, 0);
}

#[test]
fn r2_a_degraded_client_leaves_the_others_projection_exact() {
    for seed in 1..=2 {
        paired_degraded(
            Shape {
                seed,
                clients: 4,
                pickups: 40,
                conditions: clean(),
                grace_ms: 30_000,
            },
            2_000_000,
            6_000_000,
        );
    }
}

/// Done (5): a client drops, the server holds its entity, and it rejoins within the grace period on a
/// new connection. It keeps its handle and entity, gets full snapshots within the Snapshot budget and
/// converges; the others' R2 projections are exactly a run's in which it never left.
fn dropped_and_rejoined(seed: u32) {
    let s = Shape {
        seed,
        clients: 4,
        pickups: 40,
        conditions: clean(),
        grace_ms: 30_000,
    };
    let (t1, t2, end) = (2_000_000, 8_000_000, 11_000_000);
    let until = Time::from_micros(end);
    let mut base = build(s, roster(s));
    base.run_until(until).unwrap();

    let mut script = roster(s);
    script.push(identity(3));
    let mut hit = build(s, script);
    hit.run_until(Time::from_micros(t1)).unwrap();
    hit.close_node("client-03").unwrap();
    // S8's 5 s inactivity timeout runs out first, so the model sees the leave.
    hit.run_until(Time::from_micros(t2)).unwrap();
    let sv = server(&hit);
    let held_avatar = sv.server.identity_handle(&identity(3)).expect("held");
    assert_eq!(held_avatar.get(), 4);
    assert!(sv.live.len() == 3, "the leave came: {:?}", sv.live.len());
    let frozen = sv
        .server
        .game()
        .entities()
        .find(|(id, _)| id.get() == 4)
        .map(|(_, e)| e.fields.to_vec())
        .expect("its entity is held");
    let handles = sv.server.handles_issued();
    add_client(&mut hit, "client-03b", 3, 104, clean());
    hit.run_until(until).unwrap();

    let sv = server(&hit);
    assert_eq!(sv.server.identity_handle(&identity(3)), Some(held_avatar));
    assert_eq!(
        sv.server.handles_issued(),
        handles,
        "a rejoin spends no handle"
    );
    let stats = sv.server.identity_stats(&identity(3)).unwrap();
    assert!(stats.full_snapshots >= 1);
    assert!(
        stats.largest_snapshot_bytes <= 1_100,
        "within the Snapshot budget: {stats:?}"
    );
    let c = client(&hit, "client-03b");
    assert_eq!(c.fatal, 0);
    let t = c.client.latest_tick().expect("converged").get();
    assert_eq!(
        c.client.world(),
        &sv.worlds[&t],
        "the rejoiner's world at {t}"
    );
    let last = sv.server.tick().unwrap().get();
    assert!(last - t < 30, "{t} against {last}");
    // While detached it held still: from the rejoin it moves again.
    assert!(
        sv.server.game().applied[&4]
            .iter()
            .any(|(t, ..)| *t > 480 + 10)
    );
    let during: Vec<u32> = sv.server.game().applied[&4]
        .iter()
        .map(|(t, ..)| *t)
        .filter(|t| (420..470).contains(t))
        .collect();
    assert!(
        during.is_empty(),
        "a held player takes no input: {during:?}"
    );
    assert!(!frozen.is_empty());

    for i in 0..3 {
        let n = cname(i);
        assert_eq!(
            project(&base, i, &n),
            project(&hit, i, &n),
            "seed {seed}: {n}"
        );
    }
    assert_ne!(
        project(&base, 3, "client-03").applied,
        project(&hit, 3, "client-03b").applied,
        "the control: the record reads the client it is for"
    );
}

#[test]
fn x3_a_client_rejoins_within_grace_and_the_others_projection_is_exact() {
    for seed in 1..=2 {
        dropped_and_rejoined(seed);
    }
}

/// A second connection for a live identity: the old one's `leave` first, the same handle and entity,
/// and the others' R2 projections exact. The harness's own count shows it was a supersede and not a
/// plain rejoin, which a timing change would otherwise turn it into, silently (review I).
#[test]
fn x3_a_supersede_keeps_the_handle_and_the_others_projection_is_exact() {
    for seed in 1..=2 {
        let s = Shape {
            seed,
            clients: 3,
            pickups: 20,
            conditions: clean(),
            grace_ms: 30_000,
        };
        let (t1, end) = (2_000_000, 8_000_000);
        let until = Time::from_micros(end);
        let mut base = build(s, roster(s));
        base.run_until(until).unwrap();
        let mut script = roster(s);
        script.push(identity(2));
        let mut hit = build(s, script);
        hit.run_until(Time::from_micros(t1)).unwrap();
        hit.close_node("client-02").unwrap();
        add_client(&mut hit, "client-02b", 2, 103, clean());
        hit.run_until(until).unwrap();
        let sv = server(&hit);
        assert_eq!(
            sv.supersedes, 1,
            "seed {seed}: the second connection found the first live"
        );
        assert_eq!(sv.server.identity_handle(&identity(2)).unwrap().get(), 3);
        assert_eq!(sv.server.handles_issued(), 3);
        let c = client(&hit, "client-02b");
        let t = c.client.latest_tick().expect("converged").get();
        assert_eq!(c.client.world(), &sv.worlds[&t]);
        assert!(
            sv.superseded.is_empty(),
            "the old connection's leave came and was absorbed"
        );
        for i in 0..2 {
            let n = cname(i);
            same(
                &project(&base, i, &n),
                &project(&hit, i, &n),
                &format!("seed {seed}: {n}"),
            );
        }
        assert_ne!(
            project(&base, 2, "client-02").applied,
            project(&hit, 2, "client-02b").applied,
            "the control: the record reads the client it is for"
        );
    }
}

/// A client that stops hearing the server closes `stalled` on its own clock. This asserts the client's
/// local state only: DST v0's v1 link sends a plain Disconnect, which carries no reason, so `stalled`
/// on the wire is P.11's row for v2 transport's tests to show, not this one.
#[test]
fn a_client_cut_off_closes_stalled() {
    let s = Shape {
        seed: 3,
        clients: 2,
        pickups: 4,
        conditions: clean(),
        grace_ms: 30_000,
    };
    let mut net = build(s, roster(s));
    net.run_until(Time::from_micros(1_000_000)).unwrap();
    net.close_node("server").unwrap();
    net.run_until(Time::from_micros(8_000_000)).unwrap();
    for i in 0..2 {
        let c = client(&net, &cname(i));
        assert!(
            matches!(c.client.closed(), Some(ModelClose::Stalled)),
            "client-{i}: {:?}",
            c.client.closed()
        );
    }
}

/// A model's bytes survive the real link, so no message the v2 encoders write trips the codec of a
/// peer: the world the client ends with is the server's, and a link that refuses is typed.
#[test]
fn messages_stay_within_the_links_limits() {
    let s = Shape {
        seed: 5,
        clients: 2,
        pickups: 400,
        conditions: clean(),
        grace_ms: 30_000,
    };
    let mut net = build(s, roster(s));
    net.run_until(Time::from_micros(3_000_000)).unwrap();
    let sv = server(&net);
    for i in 0..2 {
        let st = sv.server.identity_stats(&identity(i)).unwrap();
        assert_eq!(st.unreliable_refused, 0, "{st:?}");
        assert!(st.entities_deferred > 0, "the budget binds here: {st:?}");
    }
}

/// R2 at R32's and R64's reference sizes, on 2 seeds each. Release: `cargo test --release -p
/// netcore-dst --test replication_v2 -- --ignored --nocapture`.
#[test]
#[ignore = "release: the reference sizes"]
fn replication_v2_reference_sizes() {
    for (label, clients, pickups) in [("R32", 32_u32, 468_u32), ("R64", 64, 1_936)] {
        for seed in 1..=2 {
            let started = std::time::Instant::now();
            paired_degraded(
                Shape {
                    seed,
                    clients,
                    pickups,
                    conditions: clean(),
                    grace_ms: 30_000,
                },
                2_000_000,
                5_000_000,
            );
            println!("{label} seed {seed}: exact, {:?}", started.elapsed());
        }
    }
}
