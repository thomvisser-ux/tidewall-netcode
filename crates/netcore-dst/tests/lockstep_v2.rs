//! M2-WP15's acceptance over the real pieces (docs/m2/CONTRACTS.md, its Done items):
//! - (2): `sim_fault_response.rs`'s reference against the real server, and a real client: the server
//!   equals the client after each commit, culprit searches included, and the same for an overrun;
//! - (4): at 1000 Hz a ballast State over real C7v2 connections transfers at the budget and the join
//!   completes with no `resync_timeout` (finding N), and the transfer bucket outlives a supersede;
//! - (5): a ballast state folds within one hash interval and equals the whole hash;
//! - (7): M2WP5-LEAD, commit lateness at the cycle's timing and at mid-tick.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::collections::VecDeque;
use std::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::hash::fnv1a32;
use netcore_base::runs::ItemCodec;
use netcore_dst::ballast::{Ballast, BallastState};
use netcore_dst::budgets::k6_ballast;
use netcore_dst::node::StreamEntropy;
use netcore_lockstep::client::v2::ClientV2 as Client;
use netcore_lockstep::client::{ClientConfig, ClientError};
use netcore_lockstep::server::ServerConfig;
use netcore_lockstep::server::v2::{
    ServerConfigV2, ServerV2 as Server, SessionEndReason, connection_config,
};
use netcore_lockstep::wire::TickRate;
use netcore_lockstep::wire::v2::{InputsV2, encode_inputs_v2};
use netcore_proto::conn::v2::{
    Admission, Admit, AdmitResponse, ClientConfigV2, ClientPolicyV2, ClientV2 as ConnClient,
    ConnectionConfig, CookieMode, LocalPolicyV2, RecvMetaV2, ServerConfigV2 as ConnConfig,
    ServerEventV2, ServerV2 as ConnServer,
};
use netcore_proto::conn::{InactivityTimeout, Reliability, SendError, Sent};
use netcore_proto::keys::{EpochKeys, KeyUpdateThreshold};
use netcore_proto::link::{AllocationId, ModelClose, PlayerId, SharedMessage};
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::{EpochIssuer, IssueParamsV2, MAX_EPOCH_SUITE2_MS, issue_v2};
use netcore_proto::wire::v2::{Addr, AddrSet, Suite};
use netcore_proto::{ConnId, LinkStats, MessageLink, SendBudget, Time, UnixMs, UnreliableTicket};
use netcore_sim::arena::ArenaInput;
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, Simulation, SliceCursor, SliceError, StateCodec, Tick,
};

const SIM: [u8; 32] = [7; 32];
const NEUTRAL: u8 = 0;
const FAULT: u8 = 0xFF;
const PAIR: u8 = 0xFE;
const OVER: u8 = 0xFD;
const OVER_PAIR: u8 = 0xFC;
const SECOND: u64 = 1_000_000;

// ------------------------------------------------------------------ the reference's toy, as a real sim

#[derive(Clone, Copy, Debug, Default)]
struct Bytes;

impl ItemCodec for Bytes {
    type Item = u8;

    fn encode(&self, item: &u8, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(*item)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn equals(&self, a: &u8, b: &u8) -> bool {
        a == b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ToyState {
    tick: u32,
    acc: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct ToyStates;

impl StateCodec for ToyStates {
    type State = ToyState;
    type Cursor = ();

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        None
    }

    fn encode_from(
        &self,
        _: &ToyState,
        _: u64,
        _: &mut SliceCursor<()>,
        _: &mut Writer<'_>,
        _: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        Err(SliceError::SliceTooSmall)
    }

    fn max_len(&self) -> usize {
        12
    }

    fn encode(&self, s: &ToyState, w: &mut Writer<'_>) -> Result<(), CodecError> {
        if w.remaining()? < 12 {
            return Err(CodecError::BufferTooSmall);
        }
        w.write_u32(s.tick)?;
        w.write_u64(s.acc)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ToyState, netcore_sim::WireError> {
        Ok(ToyState {
            tick: r.read_u32()?,
            acc: r.read_u64()?,
        })
    }
}

/// resilience.md §3's toy: 0xFF faults alone, two 0xFE fault together; 0xFD overruns alone, two 0xFC
/// overrun together. Atomic on both.
#[derive(Clone, Copy, Debug, Default)]
struct Toy {
    broken: bool,
}

impl Simulation for Toy {
    type Input = u8;
    type State = ToyState;
    type InputCodec = Bytes;
    type StateCodec = ToyStates;

    fn input_codec(&self) -> &Bytes {
        &Bytes
    }

    fn state_codec(&self) -> &ToyStates {
        &ToyStates
    }

    fn neutral_input(&self) -> u8 {
        NEUTRAL
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        netcore_sim::SimId::UNBOUND
    }

    fn create(&self, _: u32, _: PlayerCount) -> Result<ToyState, SimError> {
        Ok(ToyState { tick: 0, acc: 7 })
    }

    fn step(
        &self,
        s: &mut ToyState,
        row: &[u8],
        _: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        if self.broken || row.contains(&FAULT) || row.iter().filter(|&&i| i == PAIR).count() >= 2 {
            return Err(SimError::Overflow);
        }
        if row.contains(&OVER) || row.iter().filter(|&&i| i == OVER_PAIR).count() >= 2 {
            meter.charge(u64::MAX)?;
        }
        meter.charge(4)?;
        for &i in row {
            s.acc = s.acc.wrapping_mul(0x100_0000_01B3) ^ u64::from(i);
        }
        s.tick = s.tick.wrapping_add(1);
        Ok(())
    }

    fn max_step_wu(&self, _: PlayerCount) -> u64 {
        100
    }
}

/// Queues what the model sends, per peer, in order.
#[derive(Debug, Default)]
struct Pipe {
    to: Vec<(u32, Vec<u8>)>,
    closes: Vec<(u32, ModelClose)>,
}

impl MessageLink for Pipe {
    type Peer = u32;

    fn send(&mut self, peer: u32, _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.to.push((peer, msg.to_vec()));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    /// It hands every message to the test at the send (`to` is the wire, which the test drains): nothing waits on this side.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, peer: u32, reason: ModelClose) -> Result<(), SendError> {
        self.closes.push((peer, reason));
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut m = prefix.to_vec();
        m.extend_from_slice(body.bytes());
        self.to.push((peer, m));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

/// A client's sink: its Inputs are dropped, since the observer's only job is to step what is published.
#[derive(Debug, Default)]
struct Sink;

impl MessageLink for Sink {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        None
    }

    /// It drops every message at the send: nothing waits.
    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }

    fn close(&mut self, (): (), _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

fn id(n: u32) -> PlayerId {
    let mut b = [0; 32];
    b[..4].copy_from_slice(&n.to_le_bytes());
    PlayerId(b)
}

fn at(us: u64) -> Time {
    Time::from_micros(us)
}

const RATE: u32 = 100;
const TICK_US: u64 = 10_000;

fn inputs_msg(codec: &impl ItemCodec<Item = u8>, start: u32, items: &[u8], epoch: u32) -> Vec<u8> {
    let mut b = vec![0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(
        codec,
        &mut w,
        &InputsV2 {
            start_low: start as u16,
            confirmed_low: None,
            inputs: items,
            epoch,
            hash: None,
        },
    )
    .unwrap();
    w.written().unwrap().to_vec()
}

/// Four players whose inputs the test writes, and an observer in the last slot: a real client that
/// steps only what the server publishes.
struct Bench {
    server: Server<Toy, u32>,
    observer: Client<Toy>,
    pipe: Pipe,
    now: u64,
}

const OBSERVER: u32 = 4;

impl Bench {
    fn new(sim: Toy) -> Self {
        let base = ServerConfig::new(
            PlayerCount::new(5).unwrap(),
            TickRate::new(RATE).unwrap(),
            1,
        )
        .with_hash_interval(10)
        .unwrap();
        let c = ServerConfigV2::new(&sim, SIM, base, 0, NonZeroU32::new(1).unwrap()).unwrap();
        let mut b = Self {
            server: Server::new(sim, c).unwrap(),
            observer: Client::new(sim, SIM, ClientConfig::new()).unwrap(),
            pipe: Pipe::default(),
            now: 1_000,
        };
        b.server.update(at(b.now), &mut b.pipe).unwrap();
        for k in 0..5 {
            b.server.join(at(b.now), k, id(k), &mut b.pipe).unwrap();
            b.pump();
            // The clock does not start stepping until now; one tick per join for the State's turn.
            b.now += TICK_US;
            b.server.update(at(b.now), &mut b.pipe).unwrap();
            b.pump();
        }
        b
    }

    fn pump(&mut self) {
        for (peer, m) in self.pipe.to.drain(..) {
            if peer == OBSERVER {
                self.observer.receive(at(self.now), &m, &mut Sink).unwrap();
            }
        }
    }

    /// Queues `row` for the next tick and commits it, then checks the server equals the observer.
    fn commit(&mut self, row: &[u8; 4]) -> Option<Vec<u8>> {
        let next = self.server.head().unwrap().get() + 1;
        for (p, &i) in row.iter().enumerate() {
            let peer = p as u32;
            if let Some(e) = self.server.epoch(peer) {
                let m = inputs_msg(&Bytes, next, &[i], e);
                self.server.receive(at(self.now), peer, &m).unwrap();
            }
        }
        self.now += TICK_US;
        self.server.update(at(self.now), &mut self.pipe).unwrap();
        self.pump();
        if self.server.session_end().is_some() {
            return None;
        }
        let head = self.server.head().unwrap();
        assert_eq!(head.get(), next);
        assert_eq!(self.observer.confirmed_tick(), Some(head));
        assert_eq!(
            self.observer.confirmed_state().unwrap(),
            self.server.state(),
            "the server equals the client after the commit of {row:?}"
        );
        Some(self.server.committed_row(head).unwrap().to_vec())
    }
}

#[test]
fn the_reference_holds_against_the_real_server_for_a_fault() {
    let mut b = Bench::new(Toy::default());
    assert_eq!(b.commit(&[1, 2, 3, 4]).unwrap(), vec![1, 2, 3, 4, 0]);
    // Slot 1 alone faults.
    assert_eq!(b.commit(&[1, FAULT, 3, 4]).unwrap(), vec![1, 0, 3, 4, 0]);
    assert_eq!(b.pipe.closes, vec![(1, ModelClose::SimCulprit)]);
    // Clean again, with the closed slot neutral.
    assert_eq!(b.commit(&[5, 6, 7, 8]).unwrap(), vec![5, 0, 7, 8, 0]);
    // Two culprits at once.
    assert_eq!(
        b.commit(&[FAULT, 2, FAULT, 4]).unwrap(),
        vec![0, 0, 0, 4, 0]
    );
    assert_eq!(
        b.pipe.closes,
        vec![
            (1, ModelClose::SimCulprit),
            (0, ModelClose::SimCulprit),
            (2, ModelClose::SimCulprit)
        ]
    );
    assert_eq!(b.commit(&[9, 9, 9, 9]).unwrap(), vec![0, 0, 0, 9, 0]);
    assert_eq!(b.server.session_stats().fault_substitutions, 0);
    assert_eq!(
        b.observer.stats().confirmed_faults,
        0,
        "a published row steps cleanly"
    );
    assert_eq!(b.observer.stats().resyncs, 0);
}

#[test]
fn the_reference_holds_against_the_real_server_for_an_overrun() {
    let mut b = Bench::new(Toy::default());
    assert_eq!(b.commit(&[1, OVER, 3, 4]).unwrap(), vec![1, 0, 3, 4, 0]);
    assert_eq!(b.pipe.closes, vec![(1, ModelClose::SimCulprit)]);
    assert_eq!(b.commit(&[OVER, 2, OVER, 4]).unwrap(), vec![0, 0, 0, 4, 0]);
    assert_eq!(b.pipe.closes.len(), 3);
    assert_eq!(b.server.session_stats().cost_substitutions, 0);
    assert_eq!(b.server.session_end(), None);
}

#[test]
fn a_pair_blames_nobody_stays_in_step_and_the_third_inside_60_s_ends_the_session() {
    for (row, reason) in [
        ([1, PAIR, PAIR, 4], SessionEndReason::SimFault),
        ([1, OVER_PAIR, OVER_PAIR, 4], SessionEndReason::SessionCost),
    ] {
        let mut b = Bench::new(Toy::default());
        for _ in 0..2 {
            assert_eq!(b.commit(&row).unwrap(), vec![0, 0, 0, 0, 0]);
        }
        assert!(b.pipe.closes.is_empty(), "a pair blames nobody");
        assert_eq!(b.commit(&row), None);
        let end = b.server.session_end().unwrap();
        assert_eq!(end.reason, reason);
        assert_eq!(end.build, SIM);
        assert_eq!(end.declared_wu, 100);
    }
}

#[test]
fn a_culprit_beside_a_pair_is_still_closed() {
    let mut b = Bench::new(Toy::default());
    assert_eq!(
        b.commit(&[FAULT, PAIR, PAIR, 4]).unwrap(),
        vec![0, 0, 0, 0, 0]
    );
    assert_eq!(b.pipe.closes, vec![(0, ModelClose::SimCulprit)]);
    assert_eq!(b.server.session_stats().fault_substitutions, 1);
}

#[test]
fn a_fault_on_the_neutral_row_ends_the_session_with_two_steps() {
    let broken = Toy { broken: true };
    // A session whose sim is broken from the first commit.
    let base = ServerConfig::new(
        PlayerCount::new(1).unwrap(),
        TickRate::new(RATE).unwrap(),
        1,
    );
    let c = ServerConfigV2::new(&broken, SIM, base, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: Server<Toy, u32> = Server::new(broken, c).unwrap();
    let mut pipe = Pipe::default();
    s.update(at(1), &mut pipe).unwrap();
    s.update(at(1 + TICK_US), &mut pipe).unwrap();
    assert_eq!(s.session_end().unwrap().reason, SessionEndReason::SimFault);
    assert_eq!(s.session_stats().steps, 2);
}

// ------------------------------------------------------------------ real connections

struct Open(ConnectionConfig);

impl Admission for Open {
    fn at_request(&self, _: AllocationId, _: &[u8; 32], _: PlayerId) -> Admit {
        Admit::Admit
    }

    fn at_response(&self, _: AllocationId, _: PlayerId) -> AdmitResponse {
        AdmitResponse::Admit
    }

    fn connection_config(&self, _: AllocationId) -> Option<ConnectionConfig> {
        Some(self.0)
    }

    fn too_slow_retry_after_ms(&self, _: AllocationId, _: PlayerId) -> u32 {
        0
    }
}

const PID: u32 = 0x4d50_0002;
const UNIX0: u64 = 1_700_000_000_000;

fn unix(t: Time) -> UnixMs {
    UnixMs::from_millis(UNIX0 + t.as_micros() / 1000)
}

/// One client over a real connection, and what has reached it.
struct Node {
    conn: ConnClient,
    addr: Addr,
    player: PlayerId,
    model: Client<Ballast>,
    /// State bytes delivered, a count of the reliable deliveries.
    first_state_at: Option<u64>,
    closed: bool,
    bytes_in: u64,
    /// Datagrams full of a State's chunks.
    chunks: u64,
}

/// A ballast session on a real `conn::v2` server with zero-delay in-memory paths.
struct Real {
    server: ConnServer<Open>,
    model: Server<Ballast, ConnId>,
    issuer: EpochIssuer,
    set: AddrSet,
    server_addr: Addr,
    entropy: StreamEntropy,
    nodes: Vec<Node>,
    by_conn: Vec<(ConnId, usize)>,
    now: u64,
    tick_us: u64,

    max_s2c: u32,
    sim: Ballast,
    seed: u32,
}

impl Real {
    fn new(rate: u32, hash_interval: u32, players: u8) -> Self {
        let sim = Ballast::for_max_len(64 << 10).unwrap();
        let base = ServerConfig::new(
            PlayerCount::new(players).unwrap(),
            TickRate::new(rate).unwrap(),
            1,
        )
        .with_hash_interval(hash_interval)
        .unwrap();
        let config =
            ServerConfigV2::new(&sim, SIM, base, SECOND, NonZeroU32::new(1).unwrap()).unwrap();
        let model = Server::new(sim, config).unwrap();
        let cfg = connection_config(&config).unwrap();
        let flush = FlushConfig::new(std::num::NonZeroU64::new(1_000).unwrap());
        let set = AddrSet::new(Some([10, 0, 0, 1]), None, 4000).unwrap();
        let now = 7_000_000_000_u64;
        let t = at(now);
        let mut e = StreamEntropy::new(1);
        let mut pe = StreamEntropy::new(2);
        let issuer = EpochIssuer::new(
            PID,
            30_000,
            MAX_EPOCH_SUITE2_MS,
            vec![set],
            1,
            unix(t),
            &mut e,
        )
        .unwrap();
        let mut keys = EpochKeys::new(30_000);
        issuer.deliver_to(&mut keys).unwrap();
        let mut policy = LocalPolicyV2::default();
        policy.cookie = CookieMode::Never;
        let server = ConnServer::new(
            ConnConfig {
                protocol_id: PID,
                addr_set: set,
                max_ttl_ms: 30_000,
                inactivity: InactivityTimeout::MIN,
                flush,
                policy,
                core_index: 0,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            keys,
            Open(cfg),
            &mut e,
            &mut pe,
            t,
        )
        .unwrap();
        Self {
            server,
            model,
            issuer,
            set,
            server_addr: Addr::v4([10, 0, 0, 1], 4000).unwrap(),
            entropy: e,
            nodes: Vec::new(),
            by_conn: Vec::new(),
            now,
            tick_us: SECOND / u64::from(rate),
            max_s2c: cfg.max_server_to_client,

            sim,
            seed: 100,
        }
    }

    /// This session's State, as it is on the wire: a ballast's tags encode below their widest.
    fn real_state_bytes(&self) -> u64 {
        let state = self.sim.create(1, PlayerCount::new(2).unwrap()).unwrap();
        let mut buf = vec![0_u8; self.sim.state_codec().max_len()];
        let mut w = Writer::new(&mut buf);
        self.sim.state_codec().encode(&state, &mut w).unwrap();
        w.written().unwrap().len() as u64
    }

    fn connect(&mut self, player: PlayerId, addr_host: u8) -> usize {
        let t = at(self.now);
        let exp = (unix(t).as_millis() / 1000 + 20) as u32;
        let entry = issue_v2(
            &mut self.issuer,
            &IssueParamsV2 {
                suite: Suite::NoExchange,
                addr_set: &self.set,
                allocation: AllocationId([1; 16]),
                player,
                sim_id: &SIM,
                user_data: b"",
                expires_at: exp,
            },
            unix(t),
            &mut self.entropy,
        )
        .unwrap();
        let mut conn = ConnClient::new(
            ClientConfigV2 {
                protocol_id: PID,
                expires_at: exp,
                server: self.server_addr,
                max_server_to_client: self.max_s2c,
                inactivity: InactivityTimeout::MIN,
                flush: FlushConfig::new(std::num::NonZeroU64::new(1_000).unwrap()),
                policy: ClientPolicyV2::default(),
                max_datagram: 1200,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            entry,
            t,
        )
        .unwrap();
        self.seed += 1;
        let mut ce = StreamEntropy::new(self.seed);
        conn.connect(t, &mut ce).unwrap();
        self.nodes.push(Node {
            conn,
            addr: Addr::v4([192, 168, addr_host, 7], 5000).unwrap(),
            player,
            model: Client::new(self.sim, SIM, ClientConfig::new()).unwrap(),
            first_state_at: None,
            closed: false,
            bytes_in: 0,
            chunks: 0,
        });
        self.nodes.len() - 1
    }

    /// Runs one tick: server first, every datagram delivered at once, both ways, to quiescence.
    fn tick(&mut self) {
        self.now += self.tick_us;
        let t = at(self.now);
        let u = unix(t);
        let mut buf = vec![0_u8; 1500];
        let mut reply = vec![0_u8; 1500];
        self.server.handle_timeout(t, u, &mut self.entropy).unwrap();
        self.drain_events(t);
        for i in 0..self.nodes.len() {
            if !self.nodes[i].closed {
                self.nodes[i].conn.handle_timeout(t).unwrap();
            }
        }
        self.model.update(t, &mut self.server).unwrap();
        for _ in 0..64 {
            let mut moved = false;
            // Client to server.
            for i in 0..self.nodes.len() {
                if self.nodes[i].closed {
                    continue;
                }
                let mut b = SendBudget::UNLIMITED;
                while let Some(tx) = self.nodes[i]
                    .conn
                    .poll_transmit(t, &mut b, &mut buf)
                    .unwrap()
                {
                    moved = true;
                    let addr = self.nodes[i].addr;
                    let h = self
                        .server
                        .handle_datagram(
                            t,
                            u,
                            RecvMetaV2::new(addr),
                            &mut buf[..tx.len],
                            &mut self.entropy,
                            &mut reply,
                        )
                        .unwrap();
                    if let Some(r) = h.reply {
                        let mut d = reply[..r.len].to_vec();
                        let sa = self.server_addr;
                        self.nodes[i]
                            .conn
                            .handle_datagram(t, RecvMetaV2::new(sa), &mut d)
                            .unwrap();
                        self.node_deliveries(i);
                    }
                    self.drain_events(t);
                    self.server_deliveries(t);
                }
            }
            // Server to clients.
            let mut b = SendBudget::UNLIMITED;
            while let Some(tx) = self
                .server
                .poll_transmit(t, &mut b, &mut self.entropy, &mut buf)
                .unwrap()
            {
                moved = true;
                if let Some(i) = self
                    .nodes
                    .iter()
                    .position(|n| n.addr == tx.destination && !n.closed)
                {
                    self.nodes[i].bytes_in += tx.len as u64;
                    self.nodes[i].chunks += u64::from(tx.len >= 1_000);
                    let sa = self.server_addr;
                    self.nodes[i]
                        .conn
                        .handle_datagram(t, RecvMetaV2::new(sa), &mut buf[..tx.len])
                        .unwrap();
                    self.node_deliveries(i);
                }
            }
            if !moved {
                break;
            }
        }
        for i in 0..self.nodes.len() {
            if self.nodes[i].closed {
                continue;
            }
            let node = &mut self.nodes[i];
            let (m, c) = (&mut node.model, &mut node.conn);
            m.update(t, c, |_| ArenaInput::default()).unwrap();
        }
    }

    fn node_deliveries(&mut self, i: usize) {
        let now = self.now;
        let node = &mut self.nodes[i];
        while let Some((_, msg)) = node.conn.poll_delivery() {
            let msg = msg.to_vec();
            if msg.first() == Some(&netcore_lockstep::wire::STATE) && node.first_state_at.is_none()
            {
                node.first_state_at = Some(now);
            }
            let (m, c) = (&mut node.model, &mut node.conn);
            m.receive(at(now), &msg, c).unwrap();
        }
    }

    fn server_deliveries(&mut self, t: Time) {
        while let Some((conn, _, msg)) = self.server.poll_delivery() {
            let msg = msg.to_vec();
            self.model.receive(t, conn, &msg).unwrap();
        }
    }

    fn drain_events(&mut self, t: Time) {
        while let Some(e) = self.server.poll_event() {
            match e {
                ServerEventV2::Connected { conn, player, .. } => {
                    let i = self
                        .nodes
                        .iter()
                        .rposition(|n| n.player == player && !n.closed)
                        .unwrap();
                    self.by_conn.push((conn, i));
                    self.model.join(t, conn, player, &mut self.server).unwrap();
                }
                ServerEventV2::Closed { conn, .. } => {
                    // `UnknownPeer` is what a driver sees for a peer the model closed itself.
                    let _ = self.model.leave(t, conn);
                    if let Some(&(_, i)) = self.by_conn.iter().find(|(c, _)| *c == conn) {
                        self.nodes[i].closed = true;
                    }
                }
                #[allow(
                    unreachable_patterns,
                    reason = "the enum is non-exhaustive across crates"
                )]
                _ => {}
            }
        }
    }
}

/// Finding N: at 1000 Hz one tick's share is 263 B, below a chunk. The bucket's depth is a chunk, so
/// a ballast State still moves, at the budget, and the join completes with no `resync_timeout`.
#[test]
fn at_1000_hz_a_ballast_state_transfers_at_the_budget_and_the_join_completes() {
    let mut r = Real::new(1000, 200, 2);
    let n = r.connect(id(1), 1);
    let start = r.now;
    for _ in 0..1_500 {
        r.tick();
        if r.nodes[n].first_state_at.is_some() {
            break;
        }
    }
    let got = r.nodes[n].first_state_at.expect("the join completed");
    let took = got - start;
    let bytes = r.real_state_bytes();
    let budget_us = bytes * SECOND / 262_144;
    assert!(
        took + 10_000 >= budget_us,
        "faster than the budget: {took} µs against {budget_us} µs for {bytes} B"
    );
    assert!(
        took <= budget_us + 200_000,
        "the budget binds, not the tick: {took} µs against {budget_us} µs"
    );
    // The client runs on it, and neither end has closed.
    assert!(!r.nodes[n].closed);
    for _ in 0..300 {
        r.tick();
    }
    assert!(!r.nodes[n].closed, "no resync_timeout");
    let conn = r.by_conn[0].0;
    let st = r.model.player_stats(conn).unwrap();
    assert_eq!(st.hash_mismatches, 0);
    assert_eq!(st.resyncs, 0);
    let (c, s) = (
        r.nodes[n].model.confirmed_tick().unwrap(),
        r.model.head().unwrap(),
    );
    assert!(s.get() - c.get() < 100, "{} behind {}", c.get(), s.get());
}

/// The positive control for the budget's binding: a bucket's worth of bytes is all that goes in a
/// tick. And the bucket is the identity's: a supersede mid-transfer starts on an empty one, where a
/// fresh identity starts on a full one (budgets.md §2, C15v2).
#[test]
fn the_transfer_bucket_outlives_a_supersede() {
    let mut r = Real::new(100, 50, 4);
    let a = r.connect(id(1), 1);
    while r.nodes[a].bytes_in < 4_000 {
        r.tick();
    }
    assert!(r.nodes[a].first_state_at.is_none(), "mid-transfer");
    // The same identity from a new address, and at the same instant a fresh identity.
    let b = r.connect(id(1), 2);
    let c = r.connect(id(2), 3);
    let t0 = r.now;
    let mut b_at = None;
    let mut c_at = None;
    for _ in 0..200 {
        r.tick();
        if b_at.is_none() && r.nodes[b].first_state_at.is_some() {
            b_at = Some(r.now - t0);
        }
        if c_at.is_none() && r.nodes[c].first_state_at.is_some() {
            c_at = Some(r.now - t0);
        }
    }
    assert!(r.nodes[a].closed, "superseded");
    let (b_at, c_at) = (
        b_at.expect("the superseder converged"),
        c_at.expect("the fresh one"),
    );
    let budget_us = r.real_state_bytes() * SECOND / 262_144;
    // Neither beats the budget, so two connections of one identity never drew 2r.
    assert!(
        b_at + 40_000 >= budget_us,
        "{b_at} µs against {budget_us} µs"
    );
    assert!(
        c_at + 40_000 >= budget_us,
        "{c_at} µs against {budget_us} µs"
    );
    assert_eq!(
        r.model.identity(&id(1)).unwrap().slot.unwrap().get(),
        0,
        "the superseder kept the slot"
    );
    assert_eq!(r.model.identity(&id(2)).unwrap().slot.unwrap().get(), 1);
}

/// Chunks a burst of 8 connections draws in 40 ticks at 1000 Hz, where one tick's share is 263 B and the
/// depth 1,159 B: of one identity, or of 8.
fn burst_chunks(same_identity: bool) -> u64 {
    let mut r = Real::new(1000, 200, 8);
    for k in 0..8_u8 {
        let who = if same_identity { 1 } else { u32::from(k) + 1 };
        r.connect(id(who), k + 1);
        // Handshake, and the State's turn.
        for _ in 0..5 {
            r.tick();
        }
    }
    r.nodes.iter().map(|n| n.chunks).sum()
}

/// Churning connections of one identity draws from one bucket: a rejoin or supersede gets no fresh
/// depth (budgets.md §2). The control is 8 identities, each with its own.
#[test]
fn a_supersede_churn_draws_from_one_bucket() {
    let one = burst_chunks(true);
    let eight = burst_chunks(false);
    println!("chunks in the burst: one identity {one}, eight {eight}");
    // 40 ticks at 263 B a tick and a 1,159 B depth: 10,520 + 1,159 B, 10 chunks.
    assert!(one <= 11, "{one}");
    assert!(
        eight > one + 3,
        "the control must fail: {eight} against {one}"
    );
}

// ------------------------------------------------------------------ whole or sliced, on the ballast

fn whole_hash(sim: &Ballast, s: &BallastState) -> u32 {
    let mut buf = vec![0_u8; sim.state_codec().max_len()];
    let mut w = Writer::new(&mut buf);
    sim.state_codec().encode(s, &mut w).unwrap();
    fnv1a32(w.written().unwrap())
}

/// A session at L32's rates whose client reports the whole hash: every report matches the fold.
fn fold_matches_whole(sim: Ballast, interval: u32, slice: u32, ticks: u32) {
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(interval)
        .unwrap();
    let c = ServerConfigV2::new(&sim, SIM, base, 0, NonZeroU32::new(1).unwrap())
        .unwrap()
        .with_slice_bytes(NonZeroU32::new(slice).unwrap());
    assert!(c.sliced());
    let shadow = sim;
    let mut state = shadow.create(1, PlayerCount::new(1).unwrap()).unwrap();
    let mut s: Server<Ballast, u32> = Server::new(sim, c).unwrap();
    let mut pipe = Pipe::default();
    let tick_us = SECOND / 60 + 1;
    let mut now = 1_000;
    s.update(at(now), &mut pipe).unwrap();
    s.join(at(now), 0, id(0), &mut pipe).unwrap();
    let neutral = shadow.neutral_input();
    let codec = shadow.input_codec();
    let mut b = vec![0_u8; 64];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(
        codec,
        &mut w,
        &InputsV2 {
            start_low: 0,
            confirmed_low: None,
            inputs: &[],
            epoch: 0,
            hash: None,
        },
    )
    .unwrap();
    let ack = w.written().unwrap().to_vec();
    s.receive(at(now), 0, &ack).unwrap();
    let mut folds = 0;
    let mut pending: VecDeque<(u32, u32)> = VecDeque::new();
    for t in 0..ticks {
        now += tick_us;
        s.update(at(now), &mut pipe).unwrap();
        assert_eq!(s.head().unwrap().get(), t);
        let mut meter = Meter::new(u64::MAX);
        shadow
            .step(&mut state, &[neutral], Tick::new(t).unwrap(), &mut meter)
            .unwrap();
        if t % interval == 0 {
            pending.push_back((t, whole_hash(&shadow, &state)));
            folds += 1;
        }
        // Held from the hash tick on: judged the moment the fold ends, and never a mismatch.
        while let Some((rt, rh)) = pending.pop_front() {
            let mut b = vec![0_u8; 64];
            let mut w = Writer::new(&mut b);
            encode_inputs_v2(
                codec,
                &mut w,
                &InputsV2 {
                    start_low: 0,
                    confirmed_low: Some(t as u16),
                    inputs: &[],
                    epoch: 0,
                    hash: Some(netcore_lockstep::wire::v2::HashReportV2 {
                        low: rt as u16,
                        hash: rh,
                    }),
                },
            )
            .unwrap();
            s.receive(at(now), 0, w.written().unwrap()).unwrap();
        }
    }
    let st = s.player_stats(0).unwrap();
    assert!(folds >= 2, "{folds}");
    assert_eq!(
        st.hash_mismatches, 0,
        "the sliced hash equals the whole one"
    );
    assert_eq!(
        st.hash_drops.expired, 0,
        "every fold ended before the next hash tick"
    );
    assert_eq!(s.session_stats().fold_overruns, 0);
    // The per-tick share holds the encode as well as the hash: no tick writes the whole state.
    let largest = s.session_stats().largest_fold_slice;
    assert!(largest > 0, "a fold ran");
    assert!(
        largest <= u64::from(slice),
        "{largest} B in a tick, at {slice} a tick"
    );
    // The control: a wrong report for a tick the fold has finished does mismatch.
    let mut b = vec![0_u8; 64];
    let mut w = Writer::new(&mut b);
    let last = (ticks - 1) / interval * interval;
    encode_inputs_v2(
        codec,
        &mut w,
        &InputsV2 {
            start_low: 0,
            confirmed_low: None,
            inputs: &[],
            epoch: 0,
            hash: Some(netcore_lockstep::wire::v2::HashReportV2 {
                low: last as u16,
                hash: 0xBAD,
            }),
        },
    )
    .unwrap();
    s.receive(at(now), 0, w.written().unwrap()).unwrap();
    for _ in 0..interval {
        now += tick_us;
        s.update(at(now), &mut pipe).unwrap();
    }
    assert_eq!(s.player_stats(0).unwrap().hash_mismatches, 1, "the control");
}

#[test]
fn a_ballast_state_folds_within_one_hash_interval_and_equals_the_whole_hash() {
    // At L32's interval, the share the development PC would give (27,173 B a tick): 3 slices.
    fold_matches_whole(Ballast::for_max_len(64 << 10).unwrap(), 30, 27_173, 95);
    // ballast-k6 is refused at 30 at that share (L7's slices and the clone's tick).
    let (k6, _) = k6_ballast().unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(30)
        .unwrap();
    let c = ServerConfigV2::new(&k6, SIM, base, 0, NonZeroU32::new(1).unwrap()).unwrap();
    assert_eq!(
        c.validate(),
        Err(netcore_lockstep::server::ServerError::SlicesExceedHashInterval)
    );
    assert_eq!(
        c.with_slice_bytes(NonZeroU32::MIN).validate(),
        Err(netcore_lockstep::server::ServerError::SliceTooSmall),
        "a byte is below ballast's minimum"
    );
    fold_matches_whole(k6, 40, 27_173, 120);
}

// ------------------------------------------------------------------ M2WP5-LEAD

/// Clients at a fixed offset in the tick, over a one-way delay of `delay_ticks`, against the server
/// on its grid: the share of committed inputs that arrived late, and of ticks with none.
fn lateness(step_offset_us: u64, delay_ticks: u64, seconds: u64) -> (f64, u64, u64, u64) {
    const R: u64 = 60;
    let tick = SECOND / R;
    let sim = Toy::default();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1);
    let c = ServerConfigV2::new(&sim, SIM, base, 0, NonZeroU32::new(1).unwrap()).unwrap();
    let mut s: Server<Toy, u32> = Server::new(sim, c).unwrap();
    let mut client = Client::new(sim, SIM, ClientConfig::new()).unwrap();
    let mut pipe = Pipe::default();
    let mut up: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut down: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let delay = delay_ticks * tick;
    let t0 = 1_000_000;
    s.update(at(t0), &mut pipe).unwrap();
    s.join(at(t0), 0, id(0), &mut pipe).unwrap();
    /// The client's link, with its RTT known.
    struct Up<'a> {
        out: &'a mut Vec<Vec<u8>>,
        rtt: u64,
    }
    impl MessageLink for Up<'_> {
        type Peer = ();
        fn send(&mut self, (): (), _: Reliability, m: &[u8]) -> Result<Sent, SendError> {
            self.out.push(m.to_vec());
            Ok(Sent::Unreliable(UnreliableTicket::new(0)))
        }
        fn stats(&self, (): ()) -> Option<LinkStats> {
            Some(LinkStats::new(Some(self.rtt), Some(1_000)))
        }
        /// It hands every Input to the test at the send: nothing waits on this side.
        fn unreliable_queued(&self, (): ()) -> bool {
            false
        }
        fn close(&mut self, (): (), _: ModelClose) -> Result<(), SendError> {
            Ok(())
        }
        fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
            Ok(Sent::Unreliable(UnreliableTicket::new(0)))
        }
    }
    let total = seconds * R;
    let mut inputs_sent = 0_u64;
    let mut client_now = t0;
    for k in 0..total {
        // The server's tick, on its grid.
        let srv_at = t0 + k * tick;
        while up.front().is_some_and(|(a, _)| *a <= srv_at) {
            let (_, m) = up.pop_front().unwrap();
            s.receive(at(srv_at), 0, &m).unwrap();
        }
        s.update(at(srv_at), &mut pipe).unwrap();
        for (_, m) in pipe.to.drain(..) {
            down.push_back((srv_at + delay, m));
        }
        // The client's step, at its own offset in the same tick. Each message is read at its own
        // arrival, so the head-offset samples carry where in the tick it steps.
        let cli_at = srv_at + step_offset_us;
        let mut out = Vec::new();
        let mut l = Up {
            out: &mut out,
            rtt: 2 * delay,
        };
        while down.front().is_some_and(|(a, _)| *a <= cli_at) {
            let (a, m) = down.pop_front().unwrap();
            client_now = client_now.max(a);
            client.receive(at(client_now), &m, &mut l).unwrap();
        }
        client_now = cli_at;
        client.update(at(cli_at), &mut l, |_| 1).unwrap();
        inputs_sent += out.len() as u64;
        for m in out {
            up.push_back((cli_at + delay, m));
        }
    }
    let st = s.player_stats(0).unwrap();
    let frac = st.late_inputs as f64 / total as f64;
    (frac, st.late_inputs, st.substituted_ticks, inputs_sent)
}

/// M2WP5-LEAD (C15v2 › Lead control's cycle): the record of commit lateness at the cycle's timing and
/// at mid-tick, at L32's rate. Lead control's margin holds the client ahead by more than the half tick
/// the cycle costs, so the cycle adds no lateness. This asserts it; a change that makes the cycle late
/// fails here.
#[test]
fn the_lead_cycle_adds_no_commit_lateness() {
    let tick = SECOND / 60;
    for delay_ticks in [1, 3, 9] {
        let near_flush = lateness(tick - 1, delay_ticks, 60);
        let mid_tick = lateness(tick / 2, delay_ticks, 60);
        println!(
            "delay {delay_ticks} ticks: at the cycle's timing late {} subst {} sends {}; mid-tick late {} subst {} sends {}",
            near_flush.1, near_flush.2, near_flush.3, mid_tick.1, mid_tick.2, mid_tick.3
        );
        // The control: the cycle is really there at the one timing and gone at the other (bandwidth.md
        // §5, finding 1: Inputs on every other tick).
        assert!(
            near_flush.3 * 3 < mid_tick.3 * 2,
            "the control must fail: {} against {} sends",
            near_flush.3,
            mid_tick.3
        );
        // Whatever is late is the join's warm-up, the same at both timings.
        assert!(near_flush.1 <= mid_tick.1 + 1, "the cycle added lateness");
        assert!(
            near_flush.2 <= mid_tick.2 + 1,
            "the cycle added substitutions"
        );
    }
}

// ------------------------------------------------------------------ a fold across a resync, both ends

/// A client's link that queues its Inputs, and records its closes.
#[derive(Default)]
struct Outbox(Vec<Vec<u8>>, Vec<ModelClose>);

impl MessageLink for Outbox {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, m: &[u8]) -> Result<Sent, SendError> {
        self.0.push(m.to_vec());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        None
    }

    /// It hands every Input to the test at the send: nothing waits on this side.
    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }

    fn close(&mut self, (): (), reason: ModelClose) -> Result<(), SendError> {
        self.1.push(reason);
        Ok(())
    }

    fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

/// A real client joining past tick 0, folding its own hash while `confirmed` steps on: its reports match
/// the server's folds, through a resync that lands inside a client's fold, with no tick over the slice.
fn fold_across_a_resync(sim: Ballast, interval: u32, slice: u32) {
    let one = NonZeroU32::new(1).unwrap();
    let share = NonZeroU32::new(slice).unwrap();
    let base = ServerConfig::new(PlayerCount::new(2).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(interval)
        .unwrap();
    let c = ServerConfigV2::new(&sim, SIM, base, 0, one)
        .unwrap()
        .with_slice_bytes(share);
    let mut server: Server<Ballast, u32> = Server::new(sim, c).unwrap();
    let cc = ClientConfig::new().with_slice_bytes(share);
    let mut client = Client::new(sim, SIM, cc).unwrap();
    let mut pipe = Pipe::default();
    let mut out = Outbox::default();
    let tick_us = SECOND / 60 + 1;
    let mut now = 1_000;
    server.update(at(now), &mut pipe).unwrap();
    // Past tick 0, and past a hash tick: the client's first hash is a non-zero tick's.
    for _ in 0..u64::from(interval) + 3 {
        now += tick_us;
        server.update(at(now), &mut pipe).unwrap();
    }
    server.join(at(now), 0, id(0), &mut pipe).unwrap();
    let joined = server.head().unwrap().get();
    let mut resync_in_a_fold = false;
    let mut faked = false;
    let total = u64::from(interval) * 6;
    for _ in 0..total {
        now += tick_us;
        server.update(at(now), &mut pipe).unwrap();
        for (_, m) in pipe.to.drain(..) {
            let was_folding = client.is_folding();
            let epoch = client.epoch();
            client.receive(at(now), &m, &mut out).unwrap();
            if client.epoch() != epoch && epoch.is_some() {
                resync_in_a_fold |= was_folding;
                assert!(
                    !client.is_folding(),
                    "the fold hashed a state this one replaces"
                );
            }
        }
        client
            .update(at(now), &mut out, |_| ArenaInput::default())
            .unwrap();
        for m in out.0.drain(..) {
            server.receive(at(now), 0, &m).unwrap();
        }
        // Once the client is folding its first hash, a bad report: the State lands inside the fold.
        if !faked && client.is_folding() {
            faked = true;
            let e = client.epoch().unwrap();
            let t = server.head().unwrap().get() / interval * interval;
            let mut b = vec![0_u8; 64];
            let mut w = Writer::new(&mut b);
            encode_inputs_v2(
                sim.input_codec(),
                &mut w,
                &InputsV2 {
                    start_low: 0,
                    confirmed_low: None,
                    inputs: &[],
                    epoch: e,
                    hash: Some(netcore_lockstep::wire::v2::HashReportV2 {
                        low: t as u16,
                        hash: 0xBAD,
                    }),
                },
            )
            .unwrap();
            server.receive(at(now), 0, w.written().unwrap()).unwrap();
        }
    }
    assert!(joined > 0);
    assert!(faked, "a fold ran on the client");
    let st = server.player_stats(0).unwrap();
    assert_eq!(
        pipe.closes,
        vec![],
        "no recurrence: every real report matches"
    );
    assert!(resync_in_a_fold, "the State landed inside a client's fold");
    assert_eq!(st.resyncs, 1);
    assert_eq!(
        st.hash_mismatches, 1,
        "the fake alone: each fold equals the whole hash"
    );
    assert!(client.stats().hash_reports > 0, "the fold reported");
    assert!(st.hash_drops.expired == 0);
    let c = client.stats().largest_fold_slice;
    assert!(
        c > 0 && c <= u64::from(slice),
        "{c} B in an update, at {slice}"
    );
    let v = server.session_stats().largest_fold_slice;
    assert!(
        v > 0 && v <= u64::from(slice),
        "{v} B in a tick, at {slice}"
    );
    assert_eq!(server.session_stats().fold_overruns, 0);
}

#[test]
fn a_fold_restarted_by_a_resync_stays_within_its_slice_and_equals_the_whole_hash() {
    fold_across_a_resync(Ballast::for_max_len(64 << 10).unwrap(), 30, 27_173);
    let (k6, _) = k6_ballast().unwrap();
    fold_across_a_resync(k6, 40, 27_173);
}

// ------------------------------------------------------------------ a client's fold through a burst

/// A real client whose inbound is held for `hold` ticks, then delivered at once: the burst steps many
/// confirmed ticks in one `receive`, across hash ticks, and each stepped tick still folds at most one
/// slice. Every report matches the server's fold.
fn fold_through_a_burst(sim: Ballast, interval: u32, slice: u32, hold: u64) {
    let one = NonZeroU32::new(1).unwrap();
    let share = NonZeroU32::new(slice).unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(interval)
        .unwrap();
    let c = ServerConfigV2::new(&sim, SIM, base, 0, one)
        .unwrap()
        .with_slice_bytes(share);
    let mut server: Server<Ballast, u32> = Server::new(sim, c).unwrap();
    let mut client = Client::new(sim, SIM, ClientConfig::new().with_slice_bytes(share)).unwrap();
    let mut pipe = Pipe::default();
    let mut out = Outbox::default();
    let tick_us = SECOND / 60 + 1;
    let mut now = 1_000;
    server.update(at(now), &mut pipe).unwrap();
    server.join(at(now), 0, id(0), &mut pipe).unwrap();
    let mut held: Vec<Vec<u8>> = Vec::new();
    let from = u64::from(interval) * 2;
    let total = u64::from(interval) * 8 + hold;
    let mut largest_burst = 0_u64;
    for k in 0..total {
        now += tick_us;
        server.update(at(now), &mut pipe).unwrap();
        let fresh: Vec<Vec<u8>> = pipe.to.drain(..).map(|(_, m)| m).collect();
        if (from..from + hold).contains(&k) {
            held.extend(fresh);
        } else {
            let burst = !held.is_empty();
            let before = client.confirmed_tick().map_or(0, Tick::get);
            for m in held.drain(..).chain(fresh) {
                client.receive(at(now), &m, &mut out).unwrap();
            }
            if burst {
                let after = client.confirmed_tick().map_or(0, Tick::get);
                largest_burst = largest_burst.max(u64::from(after - before));
            }
        }
        client
            .update(at(now), &mut out, |_| ArenaInput::default())
            .unwrap();
        for m in out.0.drain(..) {
            server.receive(at(now), 0, &m).unwrap();
        }
    }
    assert!(
        largest_burst > u64::from(interval),
        "the burst stepped past a hash tick: {largest_burst}"
    );
    let st = server.player_stats(0).unwrap();
    assert_eq!(pipe.closes, vec![]);
    assert_eq!(st.hash_mismatches, 0, "each fold equals the whole hash");
    assert!(
        client.stats().hash_reports > 3,
        "{}",
        client.stats().hash_reports
    );
    let c = client.stats().largest_fold_slice;
    assert!(
        c > 0 && c <= u64::from(slice),
        "{c} B in a stepped tick, at {slice}"
    );
}

#[test]
fn a_burst_of_confirms_folds_at_most_a_slice_a_stepped_tick() {
    let (k6, _) = k6_ballast().unwrap();
    fold_through_a_burst(k6, 40, 27_173, 90);
    fold_through_a_burst(Ballast::for_max_len(64 << 10).unwrap(), 30, 27_173, 70);
}

#[test]
fn a_client_slice_far_below_the_servers_takes_the_state() {
    let (k6, _) = k6_ballast().unwrap();
    let one = NonZeroU32::new(1).unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(40)
        .unwrap();
    let c = ServerConfigV2::new(&k6, SIM, base, 0, one).unwrap();
    let mut server: Server<Ballast, u32> = Server::new(k6, c).unwrap();
    let mut pipe = Pipe::default();
    server.update(at(1_000), &mut pipe).unwrap();
    server.join(at(1_000), 0, id(0), &mut pipe).unwrap();
    let (_, state) = pipe.to.remove(0);
    let mut out = Outbox::default();
    // The server's share fits 40 ticks; a client slice of a tenth of it does not, so that client
    // folds at the slice the interval needs: it takes the State, and closes nothing.
    let small = NonZeroU32::new(2_717).unwrap();
    let mut far_below = Client::new(k6, SIM, ClientConfig::new().with_slice_bytes(small)).unwrap();
    assert_eq!(far_below.receive(at(2_000), &state, &mut out), Ok(()));
    assert_eq!(out.1, vec![]);
    let mut same = Client::new(k6, SIM, ClientConfig::new()).unwrap();
    assert_eq!(
        same.receive(at(2_000), &state, &mut out),
        Ok(()),
        "the server's share fits"
    );
}

// ------------------------------------------------------------------ an honest server's State, any client

/// A default client in a session an honest server's configuration admits: it keeps up, folding at the
/// slice the State's interval needs when its own share is too small, and counts each such slice.
fn default_client_keeps_up(
    sim: Ballast,
    c: ServerConfigV2,
    ticks: u64,
) -> netcore_lockstep::client::v2::ClientStatsV2 {
    let mut server: Server<Ballast, u32> = Server::new(sim, c).unwrap();
    let mut client = Client::new(sim, SIM, ClientConfig::new()).unwrap();
    let mut pipe = Pipe::default();
    let mut out = Outbox::default();
    let tick_us = SECOND / 60 + 1;
    let mut now = 1_000;
    server.update(at(now), &mut pipe).unwrap();
    server.join(at(now), 0, id(0), &mut pipe).unwrap();
    for _ in 0..ticks {
        now += tick_us;
        server.update(at(now), &mut pipe).unwrap();
        for (_, m) in pipe.to.drain(..) {
            client.receive(at(now), &m, &mut out).unwrap();
        }
        client
            .update(at(now), &mut out, |_| ArenaInput::default())
            .unwrap();
        for m in out.0.drain(..) {
            server.receive(at(now), 0, &m).unwrap();
        }
    }
    let st = server.player_stats(0).unwrap();
    assert_eq!(pipe.closes, vec![]);
    assert_eq!(out.1, vec![]);
    assert_eq!(st.hash_mismatches, 0, "each fold equals the server's hash");
    assert!(
        client.stats().hash_reports > 2,
        "{}",
        client.stats().hash_reports
    );
    client.stats()
}

#[test]
fn a_default_client_keeps_up_with_any_state_an_honest_server_sends() {
    let one = NonZeroU32::new(1).unwrap();
    // A faster host's share: 54,346 B a tick folds ballast-k6 at interval 21, the client's 27,173 B
    // does not.
    let (k6, _) = k6_ballast().unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(21)
        .unwrap();
    let c = ServerConfigV2::new(&k6, SIM, base, 0, one)
        .unwrap()
        .with_slice_bytes(NonZeroU32::new(54_346).unwrap());
    assert_eq!(c.validate(), Ok(()));
    let st = default_client_keeps_up(k6, c, 21 * 5);
    assert!(st.fold_slices_over_share > 0, "past its own share, counted");
    assert!(
        st.largest_fold_slice > 27_173 && st.largest_fold_slice <= 54_346,
        "{}",
        st.largest_fold_slice
    );
    // A raised whole-state limit: the server hashes ballast-64k whole at interval 2, and the client,
    // above its own limit, folds it in the one tick after its clone.
    let s64 = Ballast::for_max_len(64 << 10).unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(2)
        .unwrap();
    let c = ServerConfigV2::new(&s64, SIM, base, 0, one)
        .unwrap()
        .with_whole_state_limit_bytes(1 << 20);
    assert!(!c.sliced());
    let st = default_client_keeps_up(s64, c, 2 * 10);
    assert!(st.fold_slices_over_share > 0);
}

#[test]
fn a_state_no_slice_can_fold_in_time_closes_the_client_incompatible() {
    // Interval 1 leaves no tick after the clone's: no slice can fold it.
    let s64 = Ballast::for_max_len(64 << 10).unwrap();
    let base = ServerConfig::new(PlayerCount::new(1).unwrap(), TickRate::new(60).unwrap(), 1)
        .with_hash_interval(1)
        .unwrap();
    let c = ServerConfigV2::new(&s64, SIM, base, 0, NonZeroU32::new(1).unwrap())
        .unwrap()
        .with_whole_state_limit_bytes(1 << 20);
    let mut server: Server<Ballast, u32> = Server::new(s64, c).unwrap();
    let mut pipe = Pipe::default();
    server.update(at(1_000), &mut pipe).unwrap();
    server.join(at(1_000), 0, id(0), &mut pipe).unwrap();
    let (_, state) = pipe.to.remove(0);
    let mut out = Outbox::default();
    let mut client = Client::new(s64, SIM, ClientConfig::new()).unwrap();
    assert_eq!(
        client.receive(at(2_000), &state, &mut out),
        Err(ClientError::SlicesExceedHashInterval)
    );
    assert_eq!(
        out.1,
        vec![ModelClose::Incompatible],
        "closed with its reason, never silently"
    );
    assert_eq!(client.closed(), Some(ModelClose::Incompatible));
    // A client whose own limit holds the state hashes it whole: interval 1 is no question for it.
    let whole = ClientConfig::new().with_whole_state_limit_bytes(1 << 20);
    let mut ok = Client::new(s64, SIM, whole).unwrap();
    assert_eq!(
        ok.receive(at(2_000), &state, &mut Outbox::default()),
        Ok(())
    );
}
