//! A DST harness for C19's shard (test only): one `netcore_server::shard::Shard` and its allocation
//! agent on a virtual clock, real C7v2 clients running lockstep v2 clients, and one random stream per
//! directed link, so changing one link's conditions shifts no other link's draws (C16 › Streams).
//!
//! The clock steps 1 ms at a time; each step delivers what is due, runs the agent's and the shard's
//! timers, drains the shard's egress, then runs every client. Each client keeps its R2 record (SPEC
//! §5): the send time of every datagram it sends and the server's receive time of it, the server's
//! send time of every datagram to it and its receive time, the commit tick of each of its inputs,
//! and its timeline (local and confirmed ticks) whenever it moves.
#![allow(dead_code)] // Each test crate uses part of it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::rc::Rc;

use netcore_base::rng::Xoshiro128ss;
use netcore_dst::node::StreamEntropy;
use netcore_lockstep::client::ClientConfig;
use netcore_lockstep::client::v2::ClientV2 as LsClient;
use netcore_lockstep::server::ServerConfig as LsBase;
use netcore_lockstep::wire::TickRate;
use netcore_proto::conn::InactivityTimeout;
use netcore_proto::conn::v2::{
    ClientConfigV2, ClientEventV2, ClientPolicyV2, ClientV2 as ConnClient, CloseReasonV2,
    CookieMode, LocalPolicyV2, RecvMetaV2, ServerConfigV2 as ListenerConfig,
};
use netcore_proto::keys::KeyUpdateThreshold;
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::{EpochIssuer, MAX_EPOCH_SUITE2_MS};
use netcore_proto::wire::v2::{Addr, AddrSet};
use netcore_proto::{SendBudget, Time, UnixMs};
use netcore_replication::client::ClientConfig as RepClientConfig;
use netcore_replication::client::v2::{Predictor, ReplicationClientV2};
use netcore_replication::server::ServerConfig as RepBase;
use netcore_replication::wire::World;
use netcore_server::alloc_agent::{AllocAgent, AllocationRequest};
use netcore_server::config::ShardConfig;
use netcore_server::session::{
    LockstepHost, LockstepParams, ReplicationHost, ReplicationParams, SessionParams,
};
use netcore_server::shard::{Hosting, Shard};
use netcore_sim::arena::{Arena, ArenaInput, bot_input};
use netcore_sim::arena_replicated::{
    ARENA_GAME_SIM_ID, ArenaGame, ArenaOptions, arena_schema, move_avatar,
};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, Tick,
};
use netcore_sim::{PlayerCount, SimId, Slot};

pub const PID: u32 = 0x4d50_0002;
pub const UNIX0: u64 = 1_700_000_000_000;
pub const T0: u64 = 7_000_000_000;
pub const MAX_TTL_MS: u32 = 30_000;
pub const SIM_A: SimId = SimId([0xA1; 32]);
pub const SIM_B: SimId = SimId([0xB2; 32]);
pub const STEP_US: u64 = 1_000;

pub fn at(us: u64) -> Time {
    Time::from_micros(us)
}

pub fn unix(us: u64) -> UnixMs {
    UnixMs::from_millis(UNIX0 + us / 1000)
}

pub fn identity(n: u32) -> PlayerId {
    let mut b = [0; 32];
    b[..4].copy_from_slice(&n.to_le_bytes());
    b[31] = 0x1D;
    PlayerId(b)
}

/// What a fast client's R2 projection compares (SPEC §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rec {
    /// The client sent a datagram of this length.
    Sent(u64, usize),
    /// The server received one of the client's.
    ServerGot(u64, usize),
    /// The server sent one to the client.
    ServerSent(u64, usize),
    /// The client received one.
    Got(u64, usize),
    /// One of its inputs committed: (input tick, commit tick).
    Commit(u32, u32),
    /// Its timeline moved: (local tick, confirmed tick).
    Timeline(u64, Option<u32>, Option<u32>),
}

/// One directed link: its own stream, a fixed one-way latency, a loss rate.
#[derive(Clone, Debug)]
pub struct Link {
    rng: Xoshiro128ss,
    pub latency_us: u64,
    pub loss_permille: u32,
}

impl Link {
    fn new(seed: u32, latency_us: u64) -> Self {
        Self {
            rng: Xoshiro128ss::seed(seed),
            latency_us,
            loss_permille: 0,
        }
    }

    /// Whether this datagram is lost: one draw per datagram, whatever the rate.
    fn lost(&mut self) -> bool {
        self.rng.next() % 1000 < self.loss_permille
    }
}

/// A replication client's prediction: its avatar's position (the replication DST test's).
pub struct Avatar(pub u32);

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

/// A client's model.
pub enum Model {
    Lockstep(Box<LsClient<Arena>>),
    Replication {
        client: Box<ReplicationClientV2<ArenaInputCodec, Avatar>>,
        slot: Slot,
        inputs: u32,
    },
}

impl Model {
    /// (local or latest tick, confirmed tick or prediction depth) for the timeline record.
    fn timeline(&self) -> (Option<u32>, Option<u32>) {
        match self {
            Self::Lockstep(m) => (
                m.local_tick().map(|x| x.get()),
                m.confirmed_tick().map(|x| x.get()),
            ),
            Self::Replication { client, .. } => (
                client.latest_tick().map(|x| x.get()),
                u32::try_from(client.stats().prediction_depth).ok(),
            ),
        }
    }

    fn started(&self) -> bool {
        match self {
            Self::Lockstep(m) => m.confirmed_tick().is_some(),
            Self::Replication { client, .. } => client.latest_tick().is_some(),
        }
    }
}

/// Every input a replication game applied, in order: (handle, tick).
pub type AppliedLog = Rc<RefCell<Vec<(u32, u32)>>>;

/// The replication arena, logging every applied input: a session's processing record (SPEC §5 R2:
/// the tick at which each input is processed).
#[derive(Clone, Debug)]
pub struct Logged {
    pub game: ArenaGame,
    pub log: AppliedLog,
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
        self.log.borrow_mut().push((player.get(), ctx.tick.get()));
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

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        self.game.max_state_mem_bytes(slots)
    }

    fn sim_id(&self) -> SimId {
        self.game.sim_id()
    }

    fn input_codec_id(&self) -> &'static str {
        self.game.input_codec_id()
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.game.entities()
    }
}

/// A replication arena session's parameters: `players`, `pickups` moving pickups.
pub fn replication_params(players: u32, pickups: u32) -> SessionParams {
    SessionParams::Replication(ReplicationParams {
        base: RepBase::new(),
        max_world_entities: players + pickups,
        max_players: players,
        max_game_entities: players + pickups,
        grace_ms: 10_000,
        max_identities: None,
        identity_records: None,
    })
}

/// The replication arena's catalogue entry and its log.
pub fn replication_entry(players: u32, pickups: u32) -> (Hosting, AppliedLog) {
    let log = AppliedLog::default();
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    (
        Hosting {
            host: Box::new(ReplicationHost::new(Logged {
                game,
                log: Rc::clone(&log),
            })),
            largest: replication_params(players, pickups),
        },
        log,
    )
}

pub struct Client {
    pub addr: Addr,
    pub conn: ConnClient,
    pub model: Model,
    pub allocation: AllocationId,
    pub identity: PlayerId,
    pub up: Link,
    pub down: Link,
    pub record: Vec<Rec>,
    pub closed: Option<CloseReasonV2>,
    last_timeline: (Option<u32>, Option<u32>),
}

/// A datagram in flight.
struct Flight {
    /// `None`: to the server; else to that client.
    to: Option<usize>,
    from: Addr,
    bytes: Vec<u8>,
}

pub struct Net {
    pub now: u64,
    pub shard: Shard,
    pub agent: AllocAgent,
    pub clients: Vec<Client>,
    pub server_addr: Addr,
    /// A shared egress allowance per step, in datagrams: the planted coupling of a control.
    pub coupled: Option<u32>,
    entropy: StreamEntropy,
    agent_entropy: StreamEntropy,
    flight: BTreeMap<(u64, u64), Flight>,
    seq: u64,
    seed: u32,
}

pub fn listener() -> ListenerConfig {
    let mut policy = LocalPolicyV2::default();
    policy.cookie = CookieMode::Never;
    ListenerConfig {
        protocol_id: PID,
        addr_set: AddrSet::new(Some([10, 0, 0, 1]), None, 4000).unwrap(),
        max_ttl_ms: MAX_TTL_MS,
        inactivity: InactivityTimeout::MIN,
        flush: FlushConfig::new(NonZeroU64::new(5_000).unwrap()),
        policy,
        core_index: 0,
        key_update: KeyUpdateThreshold::PROTOCOL,
    }
}

/// A lockstep arena session of `players` at 60 Hz.
pub fn arena_params(players: u8, seed: u32) -> SessionParams {
    SessionParams::Lockstep(LockstepParams {
        base: LsBase::new(
            PlayerCount::new(players).unwrap(),
            TickRate::new(60).unwrap(),
            seed,
        ),
        grace_us: 10_000_000,
        input_max_bytes: NonZeroU32::new(1).unwrap(),
        max_identities: None,
        identity_records: None,
    })
}

pub fn arena_catalogue() -> Vec<Hosting> {
    vec![
        Hosting {
            host: Box::new(LockstepHost::new(Arena::with_sim_id(SIM_A)).with_commit_records()),
            largest: arena_params(8, 1),
        },
        Hosting {
            host: Box::new(LockstepHost::new(Arena::with_sim_id(SIM_B)).with_commit_records()),
            largest: arena_params(8, 1),
        },
    ]
}

impl Net {
    pub fn new(seed: u32, catalogue: Vec<Hosting>, config: ShardConfig) -> Self {
        let now = T0;
        let mut agent_entropy = StreamEntropy::new(seed.wrapping_mul(7).wrapping_add(1));
        let set = config.listener.addr_set;
        let issuer = EpochIssuer::new(
            PID,
            MAX_TTL_MS,
            MAX_EPOCH_SUITE2_MS,
            vec![set],
            1,
            unix(now),
            &mut agent_entropy,
        )
        .unwrap();
        let agent = AllocAgent::new(issuer).unwrap();
        let mut entropy = StreamEntropy::new(seed.wrapping_mul(7).wrapping_add(2));
        let mut policy_entropy = StreamEntropy::new(seed.wrapping_mul(7).wrapping_add(3));
        let shard = Shard::new(
            config,
            catalogue,
            &agent,
            &mut entropy,
            &mut policy_entropy,
            at(now),
        )
        .unwrap();
        Self {
            now,
            shard,
            agent,
            clients: Vec::new(),
            server_addr: Addr::v4([10, 0, 0, 1], 4000).unwrap(),
            coupled: None,
            entropy,
            agent_entropy,
            flight: BTreeMap::new(),
            seq: 0,
            seed,
        }
    }

    pub fn shard_config(memory: u64) -> ShardConfig {
        ShardConfig {
            listener: listener(),
            shard_memory_bytes: NonZeroU64::new(memory).unwrap(),
            max_sessions: NonZeroU32::new(4).unwrap(),
            fold_share_wu: NonZeroU64::new(netcore_server::budget::DEVELOPMENT_FOLD_SHARE_WU)
                .unwrap(),
            core_budget_wu_per_s: netcore_server::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
            sizing_margin_pct: 25,
            join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
        }
    }

    pub fn allocate(&mut self, sim_id: SimId, params: SessionParams) -> AllocationId {
        self.try_allocate(sim_id, params).unwrap()
    }

    pub fn try_allocate(
        &mut self,
        sim_id: SimId,
        params: SessionParams,
    ) -> Result<AllocationId, netcore_server::alloc_agent::AllocationError> {
        self.agent.allocate(
            &mut self.shard,
            at(self.now),
            &AllocationRequest { sim_id, params },
            &mut self.agent_entropy,
        )
    }

    /// A client for `identity` in `allocation`, its links seeded from its index (C16: one stream per
    /// directed link), connecting now with a token for `sim` (`None`: the allocation's).
    pub fn add_client(&mut self, allocation: AllocationId, who: PlayerId, sim: SimId) -> usize {
        let model = Model::Lockstep(Box::new(
            LsClient::new(Arena::with_sim_id(sim), sim.0, ClientConfig::new()).unwrap(),
        ));
        self.add_client_with(allocation, who, model, 1 << 20)
    }

    /// A replication client for `who`, predicting the avatar of entity `avatar`, in slot `slot`'s
    /// bot inputs.
    pub fn add_replication_client(
        &mut self,
        allocation: AllocationId,
        who: PlayerId,
        avatar: u32,
        slot: u8,
    ) -> usize {
        let config = RepClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
        let client = ReplicationClientV2::new(config, ARENA_GAME_SIM_ID.0, Avatar(avatar)).unwrap();
        let model = Model::Replication {
            client: Box::new(client),
            slot: Slot::new(slot).unwrap(),
            inputs: 0,
        };
        self.add_client_with(allocation, who, model, 1 << 16)
    }

    fn add_client_with(
        &mut self,
        allocation: AllocationId,
        who: PlayerId,
        model: Model,
        max_server_to_client: u32,
    ) -> usize {
        let i = self.clients.len();
        let t = at(self.now);
        let exp = u32::try_from(unix(self.now).as_millis() / 1000 + 20).unwrap();
        let entry = self
            .agent
            .issue(
                &self.shard,
                allocation,
                who,
                b"",
                exp,
                unix(self.now),
                &mut self.agent_entropy,
            )
            .unwrap();
        let mut conn = ConnClient::new(
            ClientConfigV2 {
                protocol_id: PID,
                expires_at: exp,
                server: self.server_addr,
                max_server_to_client,
                inactivity: InactivityTimeout::MIN,
                flush: FlushConfig::new(NonZeroU64::new(5_000).unwrap()),
                policy: ClientPolicyV2::default(),
                max_datagram: 1200,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            entry,
            t,
        )
        .unwrap();
        let mut ce = StreamEntropy::new(self.seed.wrapping_mul(1000).wrapping_add(i as u32 + 100));
        conn.connect(t, &mut ce).unwrap();
        let index = u32::try_from(i).unwrap();
        let link_seed = self.seed.wrapping_mul(1_000_003);
        self.clients.push(Client {
            addr: Addr::v4([192, 168, 1, u8::try_from(i + 2).unwrap()], 5000).unwrap(),
            conn,
            model,
            allocation,
            identity: who,
            up: Link::new(link_seed.wrapping_add(2 * index + 1), 20_000),
            down: Link::new(link_seed.wrapping_add(2 * index + 2), 20_000),
            record: Vec::new(),
            closed: None,
            last_timeline: (None, None),
        });
        i
    }

    fn send(&mut self, deliver_at: u64, to: Option<usize>, from: Addr, bytes: Vec<u8>) {
        self.seq += 1;
        self.flight
            .insert((deliver_at, self.seq), Flight { to, from, bytes });
    }

    /// Runs to `until` (µs), a step at a time.
    pub fn run_until(&mut self, until: u64) {
        while self.now < until {
            self.step();
        }
    }

    /// Moves the clock by `us` with nothing run: the next step drives the shard that late.
    pub fn jump(&mut self, us: u64) {
        self.now += us;
    }

    pub fn step(&mut self) {
        self.now += STEP_US;
        let now = self.now;
        let t = at(now);
        let u = unix(now);
        let mut reply = vec![0_u8; 1500];
        let mut buf = vec![0_u8; 1500];
        // Deliveries due.
        while let Some((&key, _)) = self.flight.iter().next() {
            if key.0 > now {
                break;
            }
            let f = self.flight.remove(&key).unwrap();
            let mut bytes = f.bytes;
            match f.to {
                None => {
                    if let Some(i) = self.clients.iter().position(|c| c.addr == f.from) {
                        self.clients[i]
                            .record
                            .push(Rec::ServerGot(now, bytes.len()));
                    }
                    let h = self
                        .shard
                        .handle_datagram(
                            t,
                            u,
                            RecvMetaV2::new(f.from),
                            &mut bytes,
                            &mut self.entropy,
                            &mut reply,
                        )
                        .unwrap();
                    if let Some(r) = h.reply {
                        let i = self.clients.iter().position(|c| c.addr == r.destination);
                        if let Some(i) = i {
                            self.send_to_client(i, reply[..r.len].to_vec());
                        }
                    }
                }
                Some(i) => {
                    if self.clients[i].closed.is_some() {
                        continue;
                    }
                    self.clients[i].record.push(Rec::Got(now, bytes.len()));
                    let sa = self.server_addr;
                    self.clients[i]
                        .conn
                        .handle_datagram(t, RecvMetaV2::new(sa), &mut bytes)
                        .unwrap();
                    self.client_deliveries(i);
                }
            }
        }
        // The shard's timers.
        if self.shard.poll_timeout().is_some_and(|d| d <= t) {
            self.shard.handle_timeout(t, u, &mut self.entropy).unwrap();
        }
        // The agent's timer, the shipped composition (M2-E1's rotation and key delivery, lost
        // allocations' release, ended sessions' records; fix round 1, D and E).
        self.agent
            .on_timer(&mut self.shard, t, u, &mut self.agent_entropy)
            .unwrap();
        self.drain_commits();
        // The shard's egress.
        let mut budget = SendBudget::UNLIMITED;
        let mut polls = 0_u32;
        while self.coupled.is_none_or(|k| polls < k)
            && let Some(tx) = self
                .shard
                .poll_transmit(t, &mut budget, &mut self.entropy, &mut buf)
                .unwrap()
        {
            polls += 1;
            if let Some(i) = self.clients.iter().position(|c| c.addr == tx.destination) {
                self.send_to_client(i, buf[..tx.len].to_vec());
            }
        }
        // The clients.
        for i in 0..self.clients.len() {
            self.run_client(i, t);
        }
    }

    fn send_to_client(&mut self, i: usize, bytes: Vec<u8>) {
        let now = self.now;
        self.clients[i]
            .record
            .push(Rec::ServerSent(now, bytes.len()));
        if self.clients[i].down.lost() {
            return;
        }
        let at = now + self.clients[i].down.latency_us;
        let from = self.server_addr;
        self.send(at, Some(i), from, bytes);
    }

    fn client_deliveries(&mut self, i: usize) {
        let t = at(self.now);
        let c = &mut self.clients[i];
        while let Some((_, msg)) = c.conn.poll_delivery() {
            let msg = msg.to_vec();
            match &mut c.model {
                Model::Lockstep(m) => m.receive(t, &msg, &mut c.conn).unwrap(),
                Model::Replication { client, .. } => client.receive(t, &msg, &mut c.conn).unwrap(),
            }
        }
        while let Some(e) = c.conn.poll_event() {
            if let ClientEventV2::Closed { reason, .. } = e {
                c.closed = Some(reason);
            }
        }
    }

    fn run_client(&mut self, i: usize, t: Time) {
        if self.clients[i].closed.is_some() {
            return;
        }
        let now = self.now;
        {
            let c = &mut self.clients[i];
            c.conn.handle_timeout(t).unwrap();
            match &mut c.model {
                Model::Lockstep(m) => {
                    let slot = m.slot().unwrap_or(Slot::new(0).unwrap());
                    m.update(t, &mut c.conn, |tick| bot_input(slot, tick))
                        .unwrap();
                }
                Model::Replication {
                    client,
                    slot,
                    inputs,
                } => {
                    if client.welcome().is_some() {
                        let slot = *slot;
                        client
                            .update(t, &mut c.conn, || {
                                let x = bot_input(slot, Tick::new(*inputs).unwrap());
                                *inputs += 1;
                                x
                            })
                            .unwrap();
                    }
                }
            }
            let timeline = c.model.timeline();
            if timeline != c.last_timeline {
                c.last_timeline = timeline;
                c.record.push(Rec::Timeline(now, timeline.0, timeline.1));
            }
        }
        let mut buf = vec![0_u8; 1500];
        loop {
            let mut b = SendBudget::UNLIMITED;
            let Some(tx) = self.clients[i]
                .conn
                .poll_transmit(t, &mut b, &mut buf)
                .unwrap()
            else {
                break;
            };
            let c = &mut self.clients[i];
            c.record.push(Rec::Sent(now, tx.len));
            if c.up.lost() {
                continue;
            }
            let deliver = now + c.up.latency_us;
            let from = c.addr;
            self.send(deliver, None, from, buf[..tx.len].to_vec());
        }
        let c = &mut self.clients[i];
        while let Some(e) = c.conn.poll_event() {
            if let ClientEventV2::Closed { reason, .. } = e {
                c.closed = Some(reason);
            }
        }
    }

    fn drain_commits(&mut self) {
        let allocations: Vec<AllocationId> = {
            let mut v: Vec<_> = self.clients.iter().map(|c| c.allocation).collect();
            v.sort_unstable_by_key(|a| a.0);
            v.dedup();
            v
        };
        for a in allocations {
            for (conn, input, commit) in self.shard.drain_commit_records(a) {
                let Some((_, who)) = self.shard.peer(conn) else {
                    continue;
                };
                if let Some(c) = self
                    .clients
                    .iter_mut()
                    .find(|c| c.allocation == a && c.identity == who)
                {
                    c.record.push(Rec::Commit(input, commit));
                }
            }
        }
    }

    /// Sets both of client `i`'s links' conditions (its streams are its own, so no other link's draws
    /// move).
    pub fn degrade(&mut self, i: usize, latency_us: u64, loss_permille: u32) {
        let c = &mut self.clients[i];
        for l in [&mut c.up, &mut c.down] {
            l.latency_us = latency_us;
            l.loss_permille = loss_permille;
        }
    }

    pub fn connected(&self, i: usize) -> bool {
        self.clients[i].closed.is_none() && self.clients[i].model.started()
    }
}

/// An unused input, so the arena's input type is named here for tests that build their own.
pub fn neutral() -> ArenaInput {
    ArenaInput::default()
}
