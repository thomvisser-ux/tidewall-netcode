//! A shard over real C7v2 handshakes, hosting scripted sessions: each does what its script says at
//! its next `update` (close a peer with a model reason, panic, end, fault, send to any connection),
//! so the shard's own mechanics are tested without a model's rules in the way.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::{NonZeroU32, NonZeroU64};
use std::rc::Rc;

use netcore_lockstep::server::ServerConfig as LsBase;
use netcore_lockstep::wire::TickRate as LsRate;
use netcore_proto::conn::v2::{
    ClientConfigV2, ClientEventV2, ClientPolicyV2, ClientV2 as ConnClient, CloseReasonV2,
    ConnectionConfig, CookieMode, LocalPolicyV2, RecvMetaV2, ServerConfigV2 as ListenerConfig,
    TickRate,
};
use netcore_proto::conn::{InactivityTimeout, Reliability, SendError};
use netcore_proto::keys::KeyUpdateThreshold;
use netcore_proto::link::{AllocationId, ModelClose, PlayerId};
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::{
    ClientTokenEntryV2, EpochIssuer, IssueParamsV2, MAX_EPOCH_SUITE2_MS, issue_v2,
};
use netcore_proto::wire::v2::{Addr, AddrSet, DecodedRefuse, RefuseReason, Suite};
use netcore_proto::{ConnId, Entropy, EntropyError, MessageLink, SendBudget, Time, UnixMs};
use netcore_sim::{PlayerCount, SimId};

use crate::alloc_agent::{AllocAgent, AllocationError, AllocationRequest};
use crate::budget::{DEVELOPMENT_FOLD_SHARE_WU, SessionCostInput};
use crate::config::{ConfigError, ShardConfig};
use crate::hosted::{Failure, Hosted, JoinRefusal, SessionLink};
use crate::session::{EndReason, LockstepParams, Model, SessionParams, SimHost, Sizing, Terms};
use crate::shard::{Hosting, Shard};

pub const PID: u32 = 0x4d50_0002;
pub const UNIX0: u64 = 1_700_000_000_000;
pub const T0: u64 = 7_000_000_000;
pub const MAX_TTL_MS: u32 = 30_000;
pub const SIM: SimId = SimId([0x51; 32]);
pub const OTHER: SimId = SimId([0x52; 32]);
pub const SECOND: u64 = 1_000_000;

/// SplitMix64, as M1's seeded generators.
#[derive(Clone, Debug)]
pub struct Mix(pub u64);

impl Entropy for Mix {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

pub fn id(n: u32) -> PlayerId {
    let mut b = [0; 32];
    b[..4].copy_from_slice(&n.to_le_bytes());
    PlayerId(b)
}

pub fn unix(us: u64) -> UnixMs {
    UnixMs::from_millis(UNIX0 + us / 1000)
}

/// What a script does at the session's next `update`.
#[derive(Clone, Copy, Debug)]
pub enum Cmd {
    /// Closes the identity's live connection with a model reason.
    Close(PlayerId, ModelClose),
    /// Panics.
    Panic,
    /// Ends the session, as a model's `SessionEnd`.
    End(EndReason),
    /// A terminal fault.
    Fault,
    /// Sends one unreliable message to any connection, recording the outcome.
    SendTo(ConnId),
    /// Releases a held slot (its grace ended).
    Release(PlayerId),
    /// Gives the identity's model record a count: it is no longer evictable.
    Count(PlayerId),
    /// Sends `count` reliable messages of `len` bytes to the identity's connection.
    Flood(PlayerId, usize, u32),
}

/// One scripted session's state, shared with its test.
#[derive(Debug, Default)]
pub struct Script {
    pub capacity: u32,
    pub live: Vec<(ConnId, PlayerId)>,
    pub held: Vec<PlayerId>,
    pub commands: VecDeque<Cmd>,
    pub updates: u64,
    pub received: u64,
    pub fatal_next: bool,
    pub panic_on_join: bool,
    /// The session's reads for admission (`holds`, `handles_left`) panic, as a game's
    /// `max_handle()` could (review SC9, CC7).
    pub panic_on_read: bool,
    /// The session's `Drop` panics, as a sim's asserting an invariant could (review FH-3).
    pub panic_on_drop: bool,
    /// The next join is refused for this reason.
    pub refuse_join: Option<JoinRefusal>,
    /// Reliable messages of this many bytes, this many, sent to each joining peer.
    pub join_flood: Option<(usize, u32)>,
    /// The model's identity table, as lockstep's: (identity, holds a count or refusal).
    pub records: Vec<(PlayerId, bool)>,
    /// The model's baseline resets, as replication's counts them.
    pub retained_resets: u64,
    /// The model's ticks over its retained-versions limit, as replication's counts them.
    pub retained_over: u64,
    pub sends: Vec<Result<(), SendError>>,
    pub closes: Vec<Result<(), SendError>>,
    pub ended: Option<EndReason>,
}

pub type Scripts = Rc<RefCell<Vec<Script>>>;

struct Scripted {
    index: usize,
    scripts: Scripts,
}

impl Scripted {
    fn with<T>(&self, f: impl FnOnce(&mut Script) -> T) -> T {
        f(&mut self.scripts.borrow_mut()[self.index])
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        let panic = self.with(|s| s.panic_on_drop);
        assert!(!panic, "a scripted Drop panic");
    }
}

impl Hosted for Scripted {
    fn join(
        &mut self,
        _: Time,
        peer: ConnId,
        identity: PlayerId,
        link: &mut SessionLink<'_>,
    ) -> Result<(), Failure> {
        if let Some((len, count)) = self.with(|s| s.join_flood) {
            let msg = vec![0x5A_u8; len];
            for _ in 0..count {
                let out = link.send(peer, Reliability::Reliable, &msg).map(|_| ());
                self.with(|s| s.sends.push(out));
            }
        }
        self.with(|s| {
            assert!(!s.panic_on_join, "a scripted join panic");
            if let Some(why) = s.refuse_join.take() {
                return Err(Failure::Refused(why));
            }
            let holds = s.held.contains(&identity) || s.live.iter().any(|(_, i)| *i == identity);
            if !holds && (s.live.len() + s.held.len()) as u32 >= s.capacity {
                return Err(Failure::Refused(JoinRefusal::SessionFull));
            }
            s.held.retain(|i| *i != identity);
            s.live.push((peer, identity));
            if !s.records.iter().any(|(i, _)| *i == identity) {
                s.records.push((identity, false));
            }
            Ok(())
        })
    }

    fn leave(&mut self, _: Time, peer: ConnId) -> Result<(), Failure> {
        self.with(|s| {
            if let Some(k) = s.live.iter().position(|(c, _)| *c == peer) {
                let (_, who) = s.live.remove(k);
                if !s.live.iter().any(|(_, i)| *i == who) {
                    s.held.push(who);
                }
            }
            Ok(())
        })
    }

    fn receive(&mut self, _: Time, _: ConnId, _: &[u8]) -> Result<(), Failure> {
        self.with(|s| {
            s.received += 1;
            if s.fatal_next {
                s.fatal_next = false;
                return Err(Failure::Fatal);
            }
            Ok(())
        })
    }

    fn update(&mut self, _: Time, link: &mut SessionLink<'_>) -> Result<(), Failure> {
        let commands: Vec<Cmd> = self.with(|s| {
            s.updates += 1;
            s.commands.drain(..).collect()
        });
        for c in commands {
            match c {
                Cmd::Close(who, reason) => {
                    let conn =
                        self.with(|s| s.live.iter().find(|(_, i)| *i == who).map(|(c, _)| *c));
                    let out =
                        conn.map_or(Err(SendError::UnknownConnection), |c| link.close(c, reason));
                    self.with(|s| s.closes.push(out));
                }
                Cmd::Panic => panic!("a scripted session panic"),
                Cmd::End(r) => self.with(|s| s.ended = Some(r)),
                Cmd::Fault => return Err(Failure::Session(0x7777)),
                Cmd::SendTo(conn) => {
                    let out = link.send(conn, Reliability::Unreliable, b"x").map(|_| ());
                    self.with(|s| s.sends.push(out));
                }
                Cmd::Release(who) => self.with(|s| s.held.retain(|i| *i != who)),
                Cmd::Count(who) => self.with(|s| {
                    for r in &mut s.records {
                        if r.0 == who {
                            r.1 = true;
                        }
                    }
                }),
                Cmd::Flood(who, len, count) => {
                    let conn =
                        self.with(|s| s.live.iter().find(|(_, i)| *i == who).map(|(c, _)| *c));
                    let msg = vec![0x5A_u8; len];
                    for _ in 0..count {
                        let out = conn.map_or(Err(SendError::UnknownConnection), |c| {
                            link.send(c, Reliability::Reliable, &msg).map(|_| ())
                        });
                        self.with(|s| s.sends.push(out));
                    }
                }
            }
        }
        Ok(())
    }

    fn next_deadline(&self) -> Option<Time> {
        if self.with(|s| s.ended.is_some()) {
            return None;
        }
        Some(Time::ZERO)
    }

    fn ended(&self) -> Option<EndReason> {
        self.with(|s| s.ended)
    }

    fn tick(&self) -> Option<u64> {
        Some(self.with(|s| s.updates))
    }

    fn holds(&self, identity: &PlayerId) -> bool {
        self.with(|s| {
            assert!(!s.panic_on_read, "a scripted read panic");
            s.held.contains(identity) || s.live.iter().any(|(_, i)| i == identity)
        })
    }

    fn handles_left(&self) -> Option<u64> {
        self.with(|s| assert!(!s.panic_on_read, "a scripted read panic"));
        None
    }

    fn handles_issued(&self) -> Option<u64> {
        None
    }

    fn identity_records(&self) -> Option<usize> {
        Some(self.with(|s| s.records.len()))
    }

    fn retained_resets(&self) -> u64 {
        self.with(|s| s.retained_resets)
    }

    fn retained_over(&self) -> u64 {
        self.with(|s| s.retained_over)
    }

    fn evict_identity(&mut self, identity: &PlayerId) -> bool {
        self.with(|s| {
            let holds = s.held.contains(identity) || s.live.iter().any(|(_, i)| i == identity);
            match s
                .records
                .iter()
                .position(|(i, kept)| i == identity && !kept)
            {
                Some(k) if !holds => {
                    s.records.remove(k);
                    true
                }
                _ => false,
            }
        })
    }

    #[cfg(feature = "test-hooks")]
    fn drain_commit_records(&mut self) -> Vec<(ConnId, u32, u32)> {
        Vec::new()
    }
}

/// A catalogue entry of scripted sessions, each reserving `bytes`.
pub struct ScriptHost {
    pub sim: SimId,
    pub bytes: u64,
    pub scripts: Scripts,
}

pub fn conn_config() -> ConnectionConfig {
    ConnectionConfig {
        max_server_to_client: 4096,
        tick_rate: TickRate::new(60).unwrap(),
        reliable_rate: None,
        token_cap: None,
        handshake_budget: None,
    }
}

impl SimHost for ScriptHost {
    fn sim_id(&self) -> SimId {
        self.sim
    }

    fn model(&self) -> Model {
        Model::Lockstep
    }

    fn size(&self, params: &SessionParams, _: &Terms) -> Result<Sizing, AllocationError> {
        let SessionParams::Lockstep(p) = params else {
            return Err(AllocationError::Config);
        };
        let capacity = u32::from(p.base.player_count().get());
        let mut connection = conn_config();
        connection.token_cap = Some(4 * capacity + 8);
        Ok(Sizing {
            model: Model::Lockstep,
            capacity,
            max_identities: 16 * capacity,
            identity_records: 8 * capacity,
            reservation_bytes: self.bytes,
            token_share_bytes: 0,
            shard_share_bytes: 0,
            connection,
            cost: SessionCostInput::lockstep(
                NonZeroU32::new(capacity).ok_or(AllocationError::Config)?,
                NonZeroU32::new(60).unwrap(),
                100,
                64,
                128,
                64,
            )
            .unwrap(),
        })
    }

    fn build(
        &self,
        params: &SessionParams,
        terms: &Terms,
    ) -> Result<Box<dyn Hosted>, AllocationError> {
        let capacity = self.size(params, terms)?.capacity;
        let mut v = self.scripts.borrow_mut();
        v.push(Script {
            capacity,
            ..Script::default()
        });
        Ok(Box::new(Scripted {
            index: v.len() - 1,
            scripts: Rc::clone(&self.scripts),
        }))
    }
}

/// Where a [`PanicHost`] panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanicAt {
    /// Sizing the session (the sim's declarations: `max_step_wu`, `max_len()`, ...).
    Size,
    /// Building it (the sim's `clone`, `neutral_input`, the model's constructor).
    Build,
    /// Reading its `simId` (review AG2-2), whatever the session.
    SimId,
    /// Its own `Drop` (review AG2-2), not while already unwinding.
    Drop,
    /// Its own `Drop`, unwinding or not, as a real sim's would (review DOC3-4).
    DropAlways,
}

/// A catalogue entry whose sim panics at `at` for a session of `players` players, and is a
/// scripted host otherwise (review SC9, CE5).
pub struct PanicHost {
    pub inner: ScriptHost,
    pub players: u8,
    pub at: PanicAt,
}

impl PanicHost {
    fn arm(&self, params: &SessionParams, at: PanicAt) {
        if let SessionParams::Lockstep(p) = params
            && p.base.player_count().get() == self.players
        {
            assert_ne!(self.at, at, "a scripted sim panic");
        }
    }
}

impl Drop for PanicHost {
    fn drop(&mut self) {
        // Not while already unwinding, which would abort.
        if !std::thread::panicking() {
            assert_ne!(self.at, PanicAt::Drop, "a scripted sim Drop panic");
        }
        assert_ne!(
            self.at,
            PanicAt::DropAlways,
            "a scripted sim Drop panic, unwinding or not"
        );
    }
}

impl SimHost for PanicHost {
    fn sim_id(&self) -> SimId {
        assert_ne!(self.at, PanicAt::SimId, "a scripted simId panic");
        self.inner.sim
    }

    fn model(&self) -> Model {
        Model::Lockstep
    }

    fn size(&self, params: &SessionParams, terms: &Terms) -> Result<Sizing, AllocationError> {
        self.arm(params, PanicAt::Size);
        self.inner.size(params, terms)
    }

    fn build(
        &self,
        params: &SessionParams,
        terms: &Terms,
    ) -> Result<Box<dyn Hosted>, AllocationError> {
        self.arm(params, PanicAt::Build);
        self.inner.build(params, terms)
    }
}

pub fn params(players: u8) -> SessionParams {
    SessionParams::Lockstep(LockstepParams {
        base: LsBase::new(
            PlayerCount::new(players).unwrap(),
            LsRate::new(60).unwrap(),
            1,
        ),
        grace_us: 10 * SECOND,
        input_max_bytes: NonZeroU32::new(1).unwrap(),
        max_identities: None,
        identity_records: None,
    })
}

pub fn listener(max_connections: u32) -> ListenerConfig {
    let mut policy = LocalPolicyV2::default();
    policy.cookie = CookieMode::Never;
    policy.max_connections = max_connections;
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

/// One client attempt.
pub struct Peer {
    pub conn: ConnClient,
    pub addr: Addr,
    pub closed: Option<CloseReasonV2>,
    /// Messages delivered to it.
    pub delivered: u32,
}

/// What an attempt came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The shard holds a connection for the identity.
    Connected,
    /// A Refuse with this reason.
    Refused(RefuseReason),
    /// Neither: dropped, or still going.
    Pending,
}

pub struct Rig {
    pub now: u64,
    pub shard: Shard,
    pub agent: AllocAgent,
    pub scripts: Scripts,
    pub e: Mix,
    pub ae: Mix,
    pub server: Addr,
    next_host: u8,
    /// Whether `advance` runs the agent's timer and key delivery (M2-E1's control turns it off).
    pub agent_timer: bool,
}

impl Rig {
    pub fn new(max_connections: u32) -> Self {
        Self::build(max_connections, 512 << 20, 4, 1 << 20).unwrap()
    }

    pub fn build(
        max_connections: u32,
        memory: u64,
        max_sessions: u32,
        bytes: u64,
    ) -> Result<Self, ConfigError> {
        Self::with_extra(max_connections, memory, max_sessions, bytes, Vec::new())
    }

    /// As [`Rig::build`], with more catalogue entries after the two scripted ones.
    pub fn with_extra(
        max_connections: u32,
        memory: u64,
        max_sessions: u32,
        bytes: u64,
        extra: Vec<Hosting>,
    ) -> Result<Self, ConfigError> {
        Self::with_cpu(
            max_connections,
            memory,
            max_sessions,
            bytes,
            extra,
            (crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S, 25),
        )
    }

    /// As [`Rig::with_extra`], with the core budget and the sizing margin.
    pub fn with_cpu(
        max_connections: u32,
        memory: u64,
        max_sessions: u32,
        bytes: u64,
        extra: Vec<Hosting>,
        cpu: (u64, u8),
    ) -> Result<Self, ConfigError> {
        Self::with_issuer_ttl(
            max_connections,
            memory,
            max_sessions,
            bytes,
            extra,
            cpu,
            MAX_TTL_MS,
        )
    }

    /// As [`Rig::with_cpu`], the agent's issuer signing under `issuer_ttl_ms` (the listener's is
    /// [`MAX_TTL_MS`]).
    pub fn with_issuer_ttl(
        max_connections: u32,
        memory: u64,
        max_sessions: u32,
        bytes: u64,
        extra: Vec<Hosting>,
        cpu: (u64, u8),
        issuer_ttl_ms: u32,
    ) -> Result<Self, ConfigError> {
        Self::with_listener(
            listener(max_connections),
            memory,
            max_sessions,
            bytes,
            extra,
            cpu,
            issuer_ttl_ms,
        )
    }

    /// A rig of 64 connections whose listener keeps a used token's entry for `ms` after its last
    /// Challenge (H.6's blob lifetime, at most 10 s).
    pub fn with_blob_lifetime(ms: u32) -> Self {
        let mut l = listener(64);
        l.policy.blob_lifetime_ms = ms;
        Self::with_listener(
            l,
            512 << 20,
            4,
            1 << 20,
            Vec::new(),
            (crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S, 25),
            MAX_TTL_MS,
        )
        .unwrap()
    }

    /// As [`Rig::with_issuer_ttl`], with the listener given.
    pub fn with_listener(
        listener: ListenerConfig,
        memory: u64,
        max_sessions: u32,
        bytes: u64,
        extra: Vec<Hosting>,
        cpu: (u64, u8),
        issuer_ttl_ms: u32,
    ) -> Result<Self, ConfigError> {
        let mut ae = Mix(11);
        let set = listener.addr_set;
        let issuer = EpochIssuer::new(
            PID,
            issuer_ttl_ms,
            MAX_EPOCH_SUITE2_MS,
            vec![set],
            1,
            unix(T0),
            &mut ae,
        )
        .unwrap();
        let agent = AllocAgent::new(issuer).unwrap();
        let scripts: Scripts = Rc::default();
        let mut catalogue = vec![
            Hosting {
                host: Box::new(ScriptHost {
                    sim: SIM,
                    bytes,
                    scripts: Rc::clone(&scripts),
                }),
                largest: params(2),
            },
            Hosting {
                host: Box::new(ScriptHost {
                    sim: OTHER,
                    bytes,
                    scripts: Rc::clone(&scripts),
                }),
                largest: params(2),
            },
        ];
        catalogue.extend(extra);
        let mut e = Mix(22);
        let shard = Shard::new(
            ShardConfig {
                listener,
                shard_memory_bytes: NonZeroU64::new(memory).unwrap(),
                max_sessions: NonZeroU32::new(max_sessions).unwrap(),
                fold_share_wu: NonZeroU64::new(DEVELOPMENT_FOLD_SHARE_WU).unwrap(),
                core_budget_wu_per_s: cpu.0,
                sizing_margin_pct: cpu.1,
                join_deadline_us: NonZeroU64::new(60 * SECOND).unwrap(),
            },
            catalogue,
            &agent,
            &mut e,
            &mut Mix(33),
            Time::from_micros(T0),
        )?;
        Ok(Self {
            now: T0,
            shard,
            agent,
            scripts,
            e,
            ae,
            server: Addr::v4([10, 0, 0, 1], 4000).unwrap(),
            next_host: 1,
            agent_timer: true,
        })
    }

    pub fn t(&self) -> Time {
        Time::from_micros(self.now)
    }

    /// A second core's shard beside the rig's, started now with the rig's catalogue and listener,
    /// sharing the rig's agent (one agent serves every core, review SE3, PE1).
    pub fn other_shard(&mut self) -> Shard {
        let catalogue = [SIM, OTHER]
            .into_iter()
            .map(|sim| Hosting {
                host: Box::new(ScriptHost {
                    sim,
                    bytes: 1 << 20,
                    scripts: Rc::clone(&self.scripts),
                }),
                largest: params(2),
            })
            .collect();
        Shard::new(
            ShardConfig {
                listener: listener(64),
                shard_memory_bytes: NonZeroU64::new(512 << 20).unwrap(),
                max_sessions: NonZeroU32::new(4).unwrap(),
                fold_share_wu: NonZeroU64::new(DEVELOPMENT_FOLD_SHARE_WU).unwrap(),
                core_budget_wu_per_s: crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
                sizing_margin_pct: 25,
                join_deadline_us: NonZeroU64::new(60 * SECOND).unwrap(),
            },
            catalogue,
            &self.agent,
            &mut Mix(44),
            &mut Mix(55),
            self.t(),
        )
        .unwrap()
    }

    /// Allocates on `shard` through the rig's agent.
    pub fn allocate_on(
        &mut self,
        shard: &mut Shard,
        sim: SimId,
        players: u8,
    ) -> Result<AllocationId, AllocationError> {
        let now = self.t();
        self.agent.allocate(
            shard,
            now,
            &AllocationRequest {
                sim_id: sim,
                params: params(players),
            },
            &mut self.ae,
        )
    }

    pub fn allocate(&mut self, sim: SimId, players: u8) -> Result<AllocationId, AllocationError> {
        let now = self.t();
        self.agent.allocate(
            &mut self.shard,
            now,
            &AllocationRequest {
                sim_id: sim,
                params: params(players),
            },
            &mut self.ae,
        )
    }

    pub fn allocate_params(
        &mut self,
        sim: SimId,
        params: SessionParams,
    ) -> Result<AllocationId, AllocationError> {
        let now = self.t();
        self.agent.allocate(
            &mut self.shard,
            now,
            &AllocationRequest {
                sim_id: sim,
                params,
            },
            &mut self.ae,
        )
    }

    pub fn script<T>(&self, session: usize, f: impl FnOnce(&mut Script) -> T) -> T {
        f(&mut self.scripts.borrow_mut()[session])
    }

    /// Moves the clock by `us` and runs the timers: the agent's (M2-E1) and the shard's, which
    /// runs every scripted session's `update`.
    pub fn advance(&mut self, us: u64) {
        self.timers(us);
        self.flush();
    }

    /// As [`Rig::advance`], with the egress to `p` delivered to it.
    pub fn advance_with(&mut self, us: u64, p: &mut Peer) {
        self.timers(us);
        p.conn.handle_timeout(self.t()).unwrap();
        self.round(p);
        self.flush();
    }

    fn timers(&mut self, us: u64) {
        self.now += us;
        let (t, u) = (self.t(), unix(self.now));
        self.shard.handle_timeout(t, u, &mut self.e).unwrap();
        // The agent's timer, the shipped composition every driver runs (review CC10): rotation,
        // key delivery, lost allocations' release and ended sessions' records.
        if self.agent_timer {
            self.agent
                .on_timer(&mut self.shard, t, u, &mut self.ae)
                .unwrap();
        }
    }

    /// Drains the shard's egress, dropping it: the scripted sessions send nothing a test reads.
    pub fn flush(&mut self) {
        let mut buf = vec![0_u8; 1500];
        let t = self.t();
        let mut b = SendBudget::UNLIMITED;
        while self
            .shard
            .poll_transmit(t, &mut b, &mut self.e, &mut buf)
            .unwrap()
            .is_some()
        {}
    }

    /// A client attempt with a token for `sim` (the allocation's own unless a test says otherwise),
    /// issued straight from the agent's issuer: R13's limit is the agent's own test's.
    pub fn attempt(&mut self, allocation: AllocationId, who: PlayerId, sim: SimId) -> Peer {
        let exp = u32::try_from(unix(self.now).as_millis() / 1000 + 20).unwrap();
        let set = *self.shard.addr_set();
        let entry = issue_v2(
            self.agent.issuer_mut(),
            &IssueParamsV2 {
                suite: Suite::NoExchange,
                addr_set: &set,
                allocation,
                player: who,
                sim_id: &sim.0,
                user_data: b"",
                expires_at: exp,
            },
            unix(self.now),
            &mut self.ae,
        )
        .unwrap();
        self.attempt_with(entry, exp)
    }

    /// A client attempt on a token entry the test made.
    pub fn attempt_with(&mut self, entry: Box<ClientTokenEntryV2>, exp: u32) -> Peer {
        let t = self.t();
        let mut conn = ConnClient::new(
            ClientConfigV2 {
                protocol_id: PID,
                expires_at: exp,
                server: self.server,
                max_server_to_client: 4096,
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
        conn.connect(t, &mut Mix(u64::from(self.next_host) + 1000))
            .unwrap();
        self.next_host = self.next_host.wrapping_add(1);
        Peer {
            conn,
            addr: Addr::v4([192, 168, 7, self.next_host], 5000).unwrap(),
            closed: None,
            delivered: 0,
        }
    }

    /// One round: the client's datagrams to the shard, and the shard's replies and egress to it.
    /// Whether anything moved.
    pub fn round(&mut self, p: &mut Peer) -> bool {
        let t = self.t();
        let u = unix(self.now);
        let mut buf = vec![0_u8; 1500];
        let mut reply = vec![0_u8; 1500];
        let mut moved = false;
        let mut b = SendBudget::UNLIMITED;
        while let Some(tx) = p.conn.poll_transmit(t, &mut b, &mut buf).unwrap() {
            moved = true;
            let h = self
                .shard
                .handle_datagram(
                    t,
                    u,
                    RecvMetaV2::new(p.addr),
                    &mut buf[..tx.len],
                    &mut self.e,
                    &mut reply,
                )
                .unwrap();
            if let Some(r) = h.reply {
                self.deliver(p, &mut reply[..r.len]);
            }
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(tx) = self
            .shard
            .poll_transmit(t, &mut b, &mut self.e, &mut buf)
            .unwrap()
        {
            if tx.destination == p.addr {
                moved = true;
                self.deliver(p, &mut buf[..tx.len]);
            }
        }
        moved
    }

    fn deliver(&self, p: &mut Peer, bytes: &mut [u8]) {
        if p.closed.is_some() {
            return;
        }
        p.conn
            .handle_datagram(self.t(), RecvMetaV2::new(self.server), bytes)
            .unwrap();
        while p.conn.poll_delivery().is_some() {
            p.delivered += 1;
        }
        while let Some(e) = p.conn.poll_event() {
            if let ClientEventV2::Closed { reason, .. } = e {
                p.closed = Some(reason);
            }
        }
    }

    /// Runs the attempt to its outcome.
    pub fn exchange(&mut self, p: &mut Peer, allocation: AllocationId, who: PlayerId) -> Outcome {
        for _ in 0..16 {
            if !self.round(p) {
                break;
            }
        }
        match p.closed {
            Some(CloseReasonV2::Refused(DecodedRefuse::Known(r))) => Outcome::Refused(r),
            _ if self.conn_of(allocation, who).is_some() => Outcome::Connected,
            _ => Outcome::Pending,
        }
    }

    pub fn connect(&mut self, allocation: AllocationId, who: PlayerId) -> Outcome {
        let mut p = self.attempt(allocation, who, SIM);
        self.exchange(&mut p, allocation, who)
    }

    pub fn connect_sim(&mut self, allocation: AllocationId, who: PlayerId, sim: SimId) -> Outcome {
        let mut p = self.attempt(allocation, who, sim);
        self.exchange(&mut p, allocation, who)
    }

    /// The identity's newest live connection in the allocation.
    pub fn conn_of(&self, allocation: AllocationId, who: PlayerId) -> Option<ConnId> {
        self.shard
            .connections_of(allocation)
            .filter(|c| self.shard.peer(*c).is_some_and(|(_, i)| i == who))
            .max()
    }
}
