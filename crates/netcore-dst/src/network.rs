//! The simulated network (docs/m2/CONTRACTS.md C16 › Network). Owned by M2-WP4.
//!
//! Directed links between named nodes, with per-node conditions applied to both directions
//! (latency, jitter, loss and duplication, all integers: microseconds and parts per
//! million), one stream per directed link ([`crate::stream`]), and the per-packet draw order
//! of TS's `SimNetwork`: src loss; dst loss (only when src did not drop it); duplication; then src
//! jitter and dst jitter for each copy. An oversize datagram, or one to or from an unknown
//! node, draws nothing. Delivery is by arrival time; datagrams arriving at one µs go to
//! the lowest destination node name first, and to one node in enqueue order. TS's
//! `SimNetwork` delivers every arrival at one time in enqueue order, whatever the node, so
//! the two differ at an exact tie (C16 › Driver loop).
//!
//! # Nodes and the driver loop
//!
//! Each node runs one C7 endpoint (a [`Server`] or a [`Client`] over [`CanonicalAddr`]), its
//! model ([`ServerModel`] or [`ClientModel`]) through the C13 seam, and its streams: the
//! endpoint's protocol entropy, a server's policy entropy and token keys, and the model's
//! driver stream, each seeded from the run seed (M2PREP-P3). A node's address is a
//! synthetic IPv4 `10.0.0.0/8` host, one per node, so the server's per-host policy sees
//! each node as its own host.
//!
//! [`Network::step`] runs the earliest of: the next delivery, each open node's endpoint
//! `poll_timeout`, and each open node's model `next_deadline`; ties break by node name,
//! then in that order. After the step the node drains its endpoint's events, then its
//! deliveries, into its model (a FATAL verdict disconnects the peer), and transmits until
//! `poll_transmit` is `None`.
//!
//! # Faults
//!
//! A configuration call that returns `Err` changes nothing. A step that returns `Err`
//! (an endpoint's `ConnError`, a model's error, an overflow, a stall) ends the run: the
//! network keeps the error and every later step returns it.

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::collections::{BTreeMap, BTreeSet};

use netcore_base::rng::Xoshiro128ss;
use netcore_proto::conn::{
    CanonicalAddr, Client, ClientConfig, ClientEvent, ConfigError, ConnError, RecvMeta, SendError,
    Server, ServerConfig, ServerEvent,
};
use netcore_proto::token::{IssueParams, issue};
use netcore_proto::wire::{Key, MAX_DATAGRAM};
use netcore_proto::{ConnId, SendBudget, Time};

use crate::clock::{VirtualClock, unix_at};
use crate::meter::{Destination, DropCause, Meter};
use crate::node::{ClientLink, ClientModel, Seam, ServerLink, ServerModel, StreamEntropy, Verdict};
use crate::stream::{StreamKind, link_stream_seed, stream_seed};
use crate::{DstError, NodeName};

/// The most nodes one network holds: one synthetic address each, `10.0.0.1` upward.
pub const MAX_NODES: usize = 1 << 16;
/// The most steps a run takes at one virtual instant before it refuses with
/// [`DstError::Stalled`].
pub const MAX_STEPS_PER_INSTANT: u64 = 1_000_000;
/// The protocolId every node uses unless a server's configuration changes it (the TS
/// harness's `PROTOCOL_ID`).
pub const PROTOCOL_ID: u32 = 0x4d50_0001;
/// Every node's port.
pub const NODE_PORT: u16 = 40_000;
/// The stream kinds every node holds (C16 › Streams), in their byte order.
pub const STREAM_KINDS: [StreamKind; 5] = [
    StreamKind::Clock,
    StreamKind::ProtocolEntropy,
    StreamKind::PolicyEntropy,
    StreamKind::TokenKeys,
    StreamKind::Driver,
];

/// One million: probabilities are parts per million.
const PPM: u32 = 1_000_000;

/// A node's link conditions, applied to both directions (C16 › Conditions; TS's
/// `LinkConditions` in integers).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Conditions {
    latency_us: u64,
    jitter_us: u64,
    loss_ppm: u32,
    duplicate_ppm: u32,
}

impl Conditions {
    /// No latency, jitter, loss or duplication.
    pub const PERFECT: Self = Self {
        latency_us: 0,
        jitter_us: 0,
        loss_ppm: 0,
        duplicate_ppm: 0,
    };

    /// Conditions with these values.
    ///
    /// # Errors
    /// [`DstError::InvalidConditions`] for a probability over 10⁶ ppm.
    pub const fn new(
        latency_us: u64,
        jitter_us: u64,
        loss_ppm: u32,
        duplicate_ppm: u32,
    ) -> Result<Self, DstError> {
        if loss_ppm > PPM || duplicate_ppm > PPM {
            return Err(DstError::InvalidConditions);
        }
        Ok(Self {
            latency_us,
            jitter_us,
            loss_ppm,
            duplicate_ppm,
        })
    }

    /// The one-way latency each packet entering or leaving the node gets, µs.
    #[must_use]
    pub const fn latency_us(&self) -> u64 {
        self.latency_us
    }

    /// The jitter bound: each packet gets a further ⌊d × jitter ÷ 2³²⌋ µs.
    #[must_use]
    pub const fn jitter_us(&self) -> u64 {
        self.jitter_us
    }

    /// The loss probability per direction, ppm.
    #[must_use]
    pub const fn loss_ppm(&self) -> u32 {
        self.loss_ppm
    }

    /// The duplication probability, ppm.
    #[must_use]
    pub const fn duplicate_ppm(&self) -> u32 {
        self.duplicate_ppm
    }
}

/// Which stream a packet's draws come from (C16 › Streams).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum StreamMode {
    /// One stream per directed link (the default).
    #[default]
    PerLink,
    /// One stream, `Xoshiro128ss::seed(seed)`, that every link draws from in enqueue order:
    /// TS's `streams: 'shared'`, kept only as the control that must diverge.
    Shared,
}

/// A network's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    seed: u32,
    mtu: usize,
    streams: StreamMode,
    record_trace: bool,
}

impl NetworkConfig {
    /// The run seed, an MTU of 1200, per-link streams, and the trace kept as a digest only.
    #[must_use]
    pub const fn new(seed: u32) -> Self {
        Self {
            seed,
            mtu: MAX_DATAGRAM,
            streams: StreamMode::PerLink,
            record_trace: false,
        }
    }

    /// The same configuration with this MTU.
    ///
    /// # Errors
    /// [`DstError::InvalidMtu`] outside 1..=1200.
    pub const fn with_mtu(self, mtu: usize) -> Result<Self, DstError> {
        if mtu == 0 || mtu > MAX_DATAGRAM {
            return Err(DstError::InvalidMtu);
        }
        Ok(Self { mtu, ..self })
    }

    /// The same configuration with this stream mode.
    #[must_use]
    pub const fn with_streams(self, streams: StreamMode) -> Self {
        Self { streams, ..self }
    }

    /// The same configuration, keeping every trace entry ([`Trace::entries`]) or not.
    #[must_use]
    pub const fn with_trace_entries(self, record: bool) -> Self {
        Self {
            record_trace: record,
            ..self
        }
    }

    /// The run seed.
    #[must_use]
    pub const fn seed(&self) -> u32 {
        self.seed
    }

    /// The MTU.
    #[must_use]
    pub const fn mtu(&self) -> usize {
        self.mtu
    }

    /// The stream mode.
    #[must_use]
    pub const fn streams(&self) -> StreamMode {
        self.streams
    }
}

/// One datagram an endpoint wrote, at the time it wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    /// The send time.
    pub at: Time,
    /// The sending node.
    pub src: NodeName,
    /// The destination node, or `None` for an address no node holds.
    pub dst: Destination,
    /// The datagram.
    pub bytes: Vec<u8>,
}

/// The transmit trace: every datagram every endpoint wrote, in order, as an FNV-1a 64
/// digest (an observation, not a MAC) and, when configured, in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    digest: u64,
    datagrams: u64,
    bytes: u64,
    entries: Option<Vec<TraceEntry>>,
}

/// FNV-1a 64's offset basis and prime.
const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64 of `data`, continued from `h`.
#[must_use]
pub fn fnv1a64(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV64_PRIME);
    }
    h
}

impl Trace {
    const fn new(record: bool) -> Self {
        Self {
            digest: FNV64_OFFSET,
            datagrams: 0,
            bytes: 0,
            entries: if record { Some(Vec::new()) } else { None },
        }
    }

    fn record(
        &mut self,
        at: Time,
        src: &NodeName,
        dst: Option<&NodeName>,
        bytes: &[u8],
    ) -> Result<(), DstError> {
        let datagrams = self
            .datagrams
            .checked_add(1)
            .ok_or(DstError::MeterOverflow)?;
        let total = u64::try_from(bytes.len())
            .ok()
            .and_then(|n| self.bytes.checked_add(n))
            .ok_or(DstError::MeterOverflow)?;
        let mut h = fnv1a64(self.digest, &at.as_micros().to_le_bytes());
        h = fnv1a64(h, &src.len32().to_le_bytes());
        h = fnv1a64(h, src.as_bytes());
        match dst {
            Some(d) => {
                h = fnv1a64(h, &[1]);
                h = fnv1a64(h, &d.len32().to_le_bytes());
                h = fnv1a64(h, d.as_bytes());
            }
            None => h = fnv1a64(h, &[0]),
        }
        // A datagram is at most 1200 bytes, so its length fits u32.
        let len = u32::try_from(bytes.len()).map_err(|_| DstError::MeterOverflow)?;
        h = fnv1a64(h, &len.to_le_bytes());
        h = fnv1a64(h, bytes);
        self.digest = h;
        self.datagrams = datagrams;
        self.bytes = total;
        if let Some(e) = &mut self.entries {
            e.push(TraceEntry {
                at,
                src: src.clone(),
                dst: dst.cloned(),
                bytes: bytes.to_vec(),
            });
        }
        Ok(())
    }

    /// The digest of every datagram so far: FNV-1a 64 over, per datagram, `u64le(at µs) ‖
    /// u32le(len src) ‖ src ‖ (1 ‖ u32le(len dst) ‖ dst, or 0) ‖ u32le(len) ‖ bytes`.
    #[must_use]
    pub const fn digest(&self) -> u64 {
        self.digest
    }

    /// Datagrams so far.
    #[must_use]
    pub const fn datagrams(&self) -> u64 {
        self.datagrams
    }

    /// Bytes so far.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Every entry, when the configuration keeps them.
    #[must_use]
    pub fn entries(&self) -> Option<&[TraceEntry]> {
        self.entries.as_deref()
    }

    /// Takes the entries kept so far, leaving none kept (M2-WP5: a long run's observer
    /// drains them as it goes). The digest and counts cover every datagram still. `None`
    /// when the configuration keeps no entries.
    pub fn take_entries(&mut self) -> Option<Vec<TraceEntry>> {
        self.entries.as_mut().map(core::mem::take)
    }
}

/// Which server issues a new client's token, and for whom (C4's `IssueParams`, less what
/// the server supplies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRequest<'a> {
    /// The issuing server node.
    pub server: &'a str,
    /// The token's clientId.
    pub client_id: u32,
    /// The token's userData, at most 256 bytes.
    pub user_data: &'a [u8],
}

impl<'a> TokenRequest<'a> {
    /// A token from `server` for `client_id`, with no userData.
    #[must_use]
    pub const fn new(server: &'a str, client_id: u32) -> Self {
        Self {
            server,
            client_id,
            user_data: &[],
        }
    }
}

/// A server node's endpoint, model and server-only streams.
#[derive(Debug)]
struct ServerNode<S> {
    conn: Server<CanonicalAddr>,
    model: S,
    /// The token key, kept to issue client tokens (the issuer is the server's backend).
    token_key: Key,
    /// The `TokenKeys` stream: the token key, then every issued token's nonce and keys.
    tokens: StreamEntropy,
    /// The `PolicyEntropy` stream; the server drew its limiter key from it at creation.
    #[allow(
        dead_code,
        reason = "held so the stream's position is part of the node's state"
    )]
    policy: StreamEntropy,
    public_address: Vec<u8>,
    protocol_id: u32,
    max_ttl_ms: u32,
    /// Peers whose join the model refused: their `Closed` gives no `leave`.
    refused: BTreeSet<ConnId>,
}

/// A client node's endpoint and model.
#[derive(Debug)]
struct ClientNode<C> {
    conn: Client<CanonicalAddr>,
    model: C,
    /// The server node its token names.
    server: NodeName,
}

#[derive(Debug)]
enum Role<S, C> {
    Server(Box<ServerNode<S>>),
    Client(Box<ClientNode<C>>),
}

#[derive(Debug)]
struct Node<S, C> {
    addr: CanonicalAddr,
    conditions: Conditions,
    open: bool,
    /// The endpoint's `ProtocolEntropy` stream.
    protocol: StreamEntropy,
    /// The model's `Driver` stream.
    driver: Xoshiro128ss,
    role: Role<S, C>,
}

impl<S: ServerModel, C: ClientModel> Node<S, C> {
    fn poll_timeout(&self) -> Option<Time> {
        match &self.role {
            Role::Server(s) => s.conn.poll_timeout(),
            Role::Client(c) => c.conn.poll_timeout(),
        }
    }

    fn model_deadline(&self) -> Option<Time> {
        match &self.role {
            Role::Server(s) => s.model.next_deadline(),
            Role::Client(c) => c.model.next_deadline(),
        }
    }
}

/// A datagram in flight.
#[derive(Clone, Debug)]
struct Pending {
    from: NodeName,
    to: NodeName,
    data: Vec<u8>,
}

/// What a step runs, in tie order (C16 › Driver loop). A delivery carries its queue key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Work {
    Delivery(Time, u64),
    Timeout,
    Model,
}

/// The stream seeds a run holds (M2PREP-C3).
#[derive(Clone, Debug, Default)]
struct Seeds {
    non_link: BTreeSet<u32>,
    /// Link seed → how many directed links hold it.
    links: BTreeMap<u32, u64>,
}

/// The simulated network: nodes, links, the queue, the clock, the meter and the trace.
/// `S` and `C` are the server and client models.
#[derive(Debug)]
pub struct Network<S, C> {
    config: NetworkConfig,
    clock: VirtualClock,
    nodes: BTreeMap<NodeName, Node<S, C>>,
    by_addr: BTreeMap<CanonicalAddr, NodeName>,
    links: BTreeMap<(NodeName, NodeName), Xoshiro128ss>,
    shared: Xoshiro128ss,
    seeds: Seeds,
    link_collisions: u64,
    queue: BTreeMap<(Time, u64), Pending>,
    order: u64,
    meter: Meter,
    trace: Trace,
    steps_at_instant: u64,
    fault: Option<DstError>,
}

impl<S: ServerModel, C: ClientModel> Network<S, C> {
    /// An empty network at virtual 0.
    #[must_use]
    pub fn new(config: NetworkConfig) -> Self {
        Self {
            config,
            clock: VirtualClock::new(),
            nodes: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            links: BTreeMap::new(),
            shared: Xoshiro128ss::seed(config.seed),
            seeds: Seeds::default(),
            link_collisions: 0,
            queue: BTreeMap::new(),
            order: 0,
            meter: Meter::new(),
            trace: Trace::new(config.record_trace),
            steps_at_instant: 0,
            fault: None,
        }
    }

    // ---- building ---------------------------------------------------------------------

    /// Checks a new node's name and streams, and returns its name, address and the link
    /// collisions it adds. Changes nothing.
    fn admit(&self, name: &str) -> Result<(NodeName, CanonicalAddr, u64), DstError> {
        let name = NodeName::new(name)?;
        if self.nodes.contains_key(&name) {
            return Err(DstError::DuplicateNode);
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(DstError::TooManyNodes);
        }
        let index = u32::try_from(self.nodes.len())
            .ok()
            .and_then(|i| i.checked_add(0x0A00_0001))
            .ok_or(DstError::TooManyNodes)?;
        let addr = CanonicalAddr::new(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(index),
            NODE_PORT,
        )));
        let seed = self.config.seed;
        let mut non_link = BTreeSet::new();
        for kind in STREAM_KINDS {
            let s = stream_seed(seed, kind, &name);
            if !non_link.insert(s)
                || self.seeds.non_link.contains(&s)
                || self.seeds.links.contains_key(&s)
            {
                return Err(DstError::StreamCollision);
            }
        }
        let mut new_links: BTreeMap<u32, u64> = BTreeMap::new();
        for other in self.nodes.keys() {
            for s in [
                link_stream_seed(seed, &name, other),
                link_stream_seed(seed, other, &name),
            ] {
                if non_link.contains(&s) || self.seeds.non_link.contains(&s) {
                    return Err(DstError::StreamCollision);
                }
                let n = new_links.entry(s).or_insert(0);
                *n = n.checked_add(1).ok_or(DstError::MeterOverflow)?;
            }
        }
        let mut collisions = 0u64;
        for (s, n) in &new_links {
            let before = self.seeds.links.get(s).copied().unwrap_or(0);
            // Each link whose seed another link already holds is one more collision.
            // Every entry counts at least one link.
            let extra = if before > 0 { *n } else { *n - 1 };
            collisions = collisions
                .checked_add(extra)
                .ok_or(DstError::MeterOverflow)?;
        }
        Ok((name, addr, collisions))
    }

    /// Commits a node [`Self::admit`] passed.
    fn commit(&mut self, name: NodeName, node: Node<S, C>, collisions: u64) {
        let seed = self.config.seed;
        for kind in STREAM_KINDS {
            self.seeds.non_link.insert(stream_seed(seed, kind, &name));
        }
        for other in self.nodes.keys() {
            for s in [
                link_stream_seed(seed, &name, other),
                link_stream_seed(seed, other, &name),
            ] {
                // At most 2 × MAX_NODES² < 2³³ directed links: no count overflows.
                *self.seeds.links.entry(s).or_insert(0) += 1;
            }
        }
        // Below the number of directed links (above).
        self.link_collisions += collisions;
        self.by_addr.insert(node.addr, name.clone());
        self.nodes.insert(name, node);
    }

    /// Adds a server node named `name` running `model`. Its token key is drawn from its
    /// `TokenKeys` stream and its limiter key from its `PolicyEntropy` stream. The
    /// configuration starts as `ServerConfig::new(key, name, PROTOCOL_ID)`, and `configure`
    /// may change any field before the server is built (the flush interval to the tick
    /// interval, C16 › Driver loop).
    ///
    /// # Errors
    /// [`DstError::InvalidName`], [`DstError::DuplicateNode`], [`DstError::TooManyNodes`],
    /// [`DstError::StreamCollision`], or the server's [`DstError::Config`]; nothing changes.
    pub fn add_server(
        &mut self,
        name: &str,
        conditions: Conditions,
        model: S,
        configure: impl FnOnce(&mut ServerConfig),
    ) -> Result<(), DstError> {
        let (name, addr, collisions) = self.admit(name)?;
        let seed = self.config.seed;
        let mut tokens = StreamEntropy::new(stream_seed(seed, StreamKind::TokenKeys, &name));
        let mut policy = StreamEntropy::new(stream_seed(seed, StreamKind::PolicyEntropy, &name));
        let key =
            Key::generate(&mut tokens).map_err(|e| DstError::Config(ConfigError::Entropy(e)))?;
        let mut config = ServerConfig::new(key, name.as_bytes(), PROTOCOL_ID);
        configure(&mut config);
        let token_key = config.token_key.clone();
        let public_address = config.public_address.clone();
        let (protocol_id, max_ttl_ms) = (config.protocol_id, config.max_ttl_ms);
        let conn = Server::new(config, &mut policy, self.clock.now()).map_err(DstError::Config)?;
        let node = Node {
            addr,
            conditions,
            open: true,
            protocol: StreamEntropy::new(stream_seed(seed, StreamKind::ProtocolEntropy, &name)),
            driver: Xoshiro128ss::seed(stream_seed(seed, StreamKind::Driver, &name)),
            role: Role::Server(Box::new(ServerNode {
                conn,
                model,
                token_key,
                tokens,
                policy,
                public_address,
                protocol_id,
                max_ttl_ms,
                refused: BTreeSet::new(),
            })),
        };
        self.commit(name, node, collisions);
        Ok(())
    }

    /// Adds a client node named `name` running `model`, with a token for `token.client_id`
    /// and `token.user_data` issued now by the server node `token.server` (its nonce and
    /// keys drawn from the server's `TokenKeys` stream), for the server's `max_ttl`. The
    /// configuration starts as `ClientConfig::new(token, server's address)`, and
    /// `configure` may change it.
    ///
    /// # Errors
    /// As [`Self::add_server`], and [`DstError::UnknownNode`] or [`DstError::NotAServer`]
    /// for the server, [`DstError::Issue`] for a refused token, and
    /// [`DstError::TimeOverflow`] when the expiry does not fit a `u32`; nothing changes,
    /// the server's token stream included.
    pub fn add_client(
        &mut self,
        name: &str,
        conditions: Conditions,
        token: TokenRequest<'_>,
        model: C,
        configure: impl FnOnce(&mut ClientConfig<CanonicalAddr>),
    ) -> Result<(), DstError> {
        let (name, addr, collisions) = self.admit(name)?;
        let TokenRequest {
            server,
            client_id,
            user_data,
        } = token;
        let server = NodeName::new(server)?;
        let unix = unix_at(self.clock.now());
        let now = self.clock.now();
        let seed = self.config.seed;
        let s = self.nodes.get(&server).ok_or(DstError::UnknownNode)?;
        let server_addr = s.addr;
        let Role::Server(sn) = &s.role else {
            return Err(DstError::NotAServer);
        };
        let expires_at = u32::try_from(
            (unix.as_millis() / 1000)
                .checked_add(u64::from(sn.max_ttl_ms / 1000))
                .ok_or(DstError::TimeOverflow)?,
        )
        .map_err(|_| DstError::TimeOverflow)?;
        let mut tokens = sn.tokens.clone();
        let token = issue(
            &mut tokens,
            &sn.token_key,
            &IssueParams {
                protocol_id: sn.protocol_id,
                client_id,
                expires_at,
                address: &sn.public_address,
                user_data,
            },
            unix,
            sn.max_ttl_ms,
        )
        .map_err(DstError::Issue)?;
        let mut config = ClientConfig::new(token, server_addr);
        configure(&mut config);
        let conn = Client::new(config, now).map_err(DstError::Config)?;
        if let Some(Role::Server(sn)) = self.nodes.get_mut(&server).map(|n| &mut n.role) {
            sn.tokens = tokens;
        }
        let node = Node {
            addr,
            conditions,
            open: true,
            protocol: StreamEntropy::new(stream_seed(seed, StreamKind::ProtocolEntropy, &name)),
            driver: Xoshiro128ss::seed(stream_seed(seed, StreamKind::Driver, &name)),
            role: Role::Client(Box::new(ClientNode {
                conn,
                model,
                server,
            })),
        };
        self.commit(name, node, collisions);
        Ok(())
    }

    /// Sets `name`'s conditions; packets enqueued from now on use them.
    ///
    /// # Errors
    /// [`DstError::InvalidName`] or [`DstError::UnknownNode`]; nothing changes.
    pub fn set_conditions(&mut self, name: &str, conditions: Conditions) -> Result<(), DstError> {
        let name = NodeName::new(name)?;
        self.nodes
            .get_mut(&name)
            .ok_or(DstError::UnknownNode)?
            .conditions = conditions;
        Ok(())
    }

    /// Closes `name`, as TS's `socket.close()`: its endpoint and model are no longer run,
    /// and every datagram that arrives for it is dropped as undeliverable.
    ///
    /// # Errors
    /// [`DstError::InvalidName`] or [`DstError::UnknownNode`]; nothing changes.
    pub fn close_node(&mut self, name: &str) -> Result<(), DstError> {
        let name = NodeName::new(name)?;
        self.nodes.get_mut(&name).ok_or(DstError::UnknownNode)?.open = false;
        Ok(())
    }

    // ---- running ----------------------------------------------------------------------

    /// The earliest work, and for a delivery its queue key.
    fn next_work(&self) -> Option<(Time, &NodeName, Work)> {
        let now = self.clock.now();
        let mut best: Option<(Time, &NodeName, Work)> = None;
        fn offer<'a>(
            best: &mut Option<(Time, &'a NodeName, Work)>,
            cand: (Time, &'a NodeName, Work),
        ) {
            if best.is_none_or(|b| cand < b) {
                *best = Some(cand);
            }
        }
        if let Some((&(at, _), _)) = self.queue.first_key_value() {
            // Among deliveries at the earliest time, the lowest node name first, and within
            // one node, enqueue order (the map's order).
            let mut pick: Option<(&NodeName, (Time, u64))> = None;
            for (key, p) in self.queue.range((at, 0)..=(at, u64::MAX)) {
                if pick.is_none_or(|(n, _)| p.to < *n) {
                    pick = Some((&p.to, *key));
                }
            }
            if let Some((to, (t, order))) = pick {
                offer(&mut best, (t.max(now), to, Work::Delivery(t, order)));
            }
        }
        for (name, node) in &self.nodes {
            if !node.open {
                continue;
            }
            if let Some(t) = node.poll_timeout() {
                offer(&mut best, (t.max(now), name, Work::Timeout));
            }
            if let Some(t) = node.model_deadline() {
                offer(&mut best, (t.max(now), name, Work::Model));
            }
        }
        best
    }

    /// Runs the earliest work at or before `bound` (any, for `None`) and returns its time,
    /// or `None` when there is none.
    fn step_within(&mut self, bound: Option<Time>) -> Result<Option<Time>, DstError> {
        if let Some(e) = self.fault {
            return Err(e);
        }
        let Some((at, name, work)) = self.next_work() else {
            return Ok(None);
        };
        if bound.is_some_and(|b| at > b) {
            return Ok(None);
        }
        let name = name.clone();
        let r = self.run_step(at, &name, work);
        if let Err(e) = r {
            self.fault = Some(e);
        }
        r.map(|()| Some(at))
    }

    fn run_step(&mut self, at: Time, name: &NodeName, work: Work) -> Result<(), DstError> {
        if at == self.clock.now() {
            self.steps_at_instant = self
                .steps_at_instant
                .checked_add(1)
                .ok_or(DstError::Stalled)?;
            if self.steps_at_instant > MAX_STEPS_PER_INSTANT {
                return Err(DstError::Stalled);
            }
        } else {
            self.steps_at_instant = 0;
        }
        self.clock.advance_to(at);
        match work {
            Work::Delivery(t, order) => {
                if !self.deliver((t, order))? {
                    return Ok(());
                }
            }
            Work::Timeout => self.timeout(name)?,
            Work::Model => self.update_model(name)?,
        }
        self.drain(name)?;
        self.transmit(name)
    }

    /// Runs the earliest pending work and returns its time, or `None` when nothing is
    /// pending.
    ///
    /// # Errors
    /// The run's fault (module docs); the run is then over.
    pub fn step(&mut self) -> Result<Option<Time>, DstError> {
        self.step_within(None)
    }

    /// Runs every piece of work due at or before `t`, then moves the clock to `t`.
    ///
    /// # Errors
    /// As [`Self::step`].
    pub fn run_until(&mut self, t: Time) -> Result<(), DstError> {
        while self.step_within(Some(t))?.is_some() {}
        self.clock.advance_to(t);
        Ok(())
    }

    /// Hands one queued datagram to its destination's endpoint, or drops it as
    /// undeliverable at a closed node. Returns whether an endpoint took it.
    fn deliver(&mut self, key: (Time, u64)) -> Result<bool, DstError> {
        let now = self.clock.now();
        // next_work read this key from the queue in this step, so it is there.
        let Some(p) = self.queue.remove(&key) else {
            return Ok(false);
        };
        let from = self
            .nodes
            .get(&p.from)
            .map(|n| n.addr)
            .ok_or(DstError::UnknownNode)?;
        let node = self.nodes.get_mut(&p.to).ok_or(DstError::UnknownNode)?;
        if !node.open {
            self.meter.dropped(
                &p.from,
                Some(&p.to),
                now,
                p.data.len(),
                DropCause::Undeliverable,
            )?;
            return Ok(false);
        }
        self.meter.delivered(&p.from, &p.to, now, p.data.len())?;
        let mut buf = p.data;
        let meta = RecvMeta::new(from);
        match &mut node.role {
            Role::Server(s) => {
                s.conn
                    .handle_datagram(now, unix_at(now), meta, &mut buf, &mut node.protocol)
                    .map_err(DstError::Endpoint)?;
            }
            Role::Client(c) => {
                c.conn
                    .handle_datagram(now, meta, &mut buf, &mut node.protocol)
                    .map_err(DstError::Endpoint)?;
            }
        }
        Ok(true)
    }

    fn timeout(&mut self, name: &NodeName) -> Result<(), DstError> {
        let now = self.clock.now();
        let node = self.nodes.get_mut(name).ok_or(DstError::UnknownNode)?;
        match &mut node.role {
            Role::Server(s) => s.conn.handle_timeout(now),
            Role::Client(c) => c.conn.handle_timeout(now),
        }
        .map_err(DstError::Endpoint)
    }

    fn update_model(&mut self, name: &NodeName) -> Result<(), DstError> {
        let now = self.clock.now();
        let node = self.nodes.get_mut(name).ok_or(DstError::UnknownNode)?;
        let seam = Seam {
            meter: &mut self.meter,
            node: name,
            now,
            fault: None,
        };
        match &mut node.role {
            Role::Server(s) => {
                let mut link = ServerLink {
                    conn: &mut s.conn,
                    nodes: &self.by_addr,
                    seam,
                };
                let r = s.model.update(now, &mut link, &mut node.driver);
                finish(link.seam.fault, r)
            }
            Role::Client(c) => {
                let mut link = ClientLink {
                    conn: &mut c.conn,
                    server: &c.server,
                    seam,
                };
                let r = c.model.update(now, &mut link, &mut node.driver);
                finish(link.seam.fault, r)
            }
        }
    }

    /// Drains the node's events, then its deliveries, into its model (C7 › Events › Order;
    /// C13 › Inbound), until both are empty.
    fn drain(&mut self, name: &NodeName) -> Result<(), DstError> {
        let now = self.clock.now();
        let node = self.nodes.get_mut(name).ok_or(DstError::UnknownNode)?;
        match &mut node.role {
            Role::Server(s) => loop {
                while let Some(ev) = s.conn.poll_event() {
                    match ev {
                        ServerEvent::Connected { conn: peer, .. } => {
                            let mut link = ServerLink {
                                conn: &mut s.conn,
                                nodes: &self.by_addr,
                                seam: Seam {
                                    meter: &mut self.meter,
                                    node: name,
                                    now,
                                    fault: None,
                                },
                            };
                            let r = s.model.join(now, peer, &mut link);
                            if finish(link.seam.fault, r)? == Verdict::Fatal {
                                s.refused.insert(peer);
                                // As a FATAL message's: refused only when already closed.
                                let _: Result<(), SendError> = s.conn.disconnect(peer);
                            }
                        }
                        ServerEvent::Closed { conn: peer, .. } if !s.refused.remove(&peer) => {
                            s.model.leave(peer)?;
                        }
                        // A refused peer's Closed (the guard above has removed it from
                        // `refused`) gives no leave. C7 has no other event; a later one
                        // arrives with its driver handling.
                        _ => {}
                    }
                }
                let (peer, verdict) = match s.conn.poll_delivery() {
                    Some((peer, d)) => (peer, s.model.receive(now, peer, d.bytes())?),
                    None => break,
                };
                if verdict == Verdict::Fatal {
                    // disconnect refuses only a handle that is already closed, which is the
                    // outcome FATAL asks for.
                    let _: Result<(), SendError> = s.conn.disconnect(peer);
                }
            },
            Role::Client(c) => loop {
                while let Some(ev) = c.conn.poll_event() {
                    match ev {
                        ClientEvent::Connected => c.model.connected(now),
                        ClientEvent::Closed { reason } => c.model.closed(reason),
                        // As the server's events above.
                        _ => {}
                    }
                }
                let verdict = match c.conn.poll_delivery() {
                    Some(d) => c.model.receive(now, d.bytes())?,
                    None => break,
                };
                if verdict == Verdict::Fatal {
                    // As the server's: refused only when already closed.
                    let _: Result<(), SendError> = c.conn.disconnect();
                }
            },
        }
        Ok(())
    }

    /// Writes every datagram the node's endpoint has due, then routes each.
    fn transmit(&mut self, name: &NodeName) -> Result<(), DstError> {
        let now = self.clock.now();
        let node = self.nodes.get_mut(name).ok_or(DstError::UnknownNode)?;
        let mut out = Vec::new();
        let mut buf = [0u8; MAX_DATAGRAM];
        let mut budget = SendBudget::UNLIMITED;
        loop {
            let t = match &mut node.role {
                Role::Server(s) => s
                    .conn
                    .poll_transmit(now, &mut budget, &mut buf)
                    .map(|t| t.map(|t| (t.destination, t.len))),
                Role::Client(c) => c
                    .conn
                    .poll_transmit(now, &mut budget, &mut buf)
                    .map(|t| t.map(|t| (t.destination, t.len))),
            }
            .map_err(DstError::Endpoint)?;
            let Some((to, len)) = t else { break };
            // C7 writes at most MAX_DATAGRAM bytes.
            let bytes = buf
                .get(..len)
                .ok_or(DstError::Endpoint(ConnError::BufferTooSmall))?;
            out.push((to, bytes.to_vec()));
        }
        for (to, bytes) in out {
            self.route(name, to, &bytes)?;
        }
        Ok(())
    }

    /// Puts one datagram on the network at the current time (module docs), and returns the
    /// arrival time of each copy queued (none for a drop).
    fn route(
        &mut self,
        src: &NodeName,
        to: CanonicalAddr,
        data: &[u8],
    ) -> Result<Vec<Time>, DstError> {
        let now = self.clock.now();
        let dst = self.by_addr.get(&to).cloned();
        self.trace.record(now, src, dst.as_ref(), data)?;
        self.meter.sent(src, dst.as_ref(), now, data.len())?;
        if data.len() > self.config.mtu {
            return self
                .meter
                .dropped(src, dst.as_ref(), now, data.len(), DropCause::Oversize)
                .map(|()| Vec::new());
        }
        let Some(dst) = dst else {
            return self
                .meter
                .dropped(src, None, now, data.len(), DropCause::UnknownNode)
                .map(|()| Vec::new());
        };
        let sc = self.nodes.get(src).ok_or(DstError::UnknownNode)?.conditions;
        let dc = self
            .nodes
            .get(&dst)
            .ok_or(DstError::UnknownNode)?
            .conditions;
        let mut rng = match self.config.streams {
            StreamMode::PerLink => self
                .links
                .get(&(src.clone(), dst.clone()))
                .copied()
                .unwrap_or_else(|| {
                    Xoshiro128ss::seed(link_stream_seed(self.config.seed, src, &dst))
                }),
            StreamMode::Shared => self.shared,
        };
        let lost = chance(&mut rng) < probability(sc.loss_ppm)
            || chance(&mut rng) < probability(dc.loss_ppm);
        let mut arrivals = Vec::with_capacity(2);
        if !lost {
            // TS's sum: each probability rounded, then the sum rounded (C16).
            let copies = if chance(&mut rng)
                < probability(sc.duplicate_ppm) + probability(dc.duplicate_ppm)
            {
                2
            } else {
                1
            };
            let base = now
                .checked_add_micros(sc.latency_us)
                .and_then(|t| t.checked_add_micros(dc.latency_us))
                .map_err(|_| DstError::TimeOverflow)?;
            for _ in 0..copies {
                let j_src = jitter(rng.next(), sc.jitter_us);
                let j_dst = jitter(rng.next(), dc.jitter_us);
                let at = base
                    .checked_add_micros(j_src)
                    .and_then(|t| t.checked_add_micros(j_dst))
                    .map_err(|_| DstError::TimeOverflow)?;
                arrivals.push(at);
            }
        }
        // Everything that can fail has; commit the stream and the outcome.
        match self.config.streams {
            StreamMode::PerLink => {
                self.links.insert((src.clone(), dst.clone()), rng);
            }
            StreamMode::Shared => self.shared = rng,
        }
        if lost {
            return self
                .meter
                .dropped(src, Some(&dst), now, data.len(), DropCause::Loss)
                .map(|()| Vec::new());
        }
        if arrivals.len() == 2 {
            self.meter.duplicated(src, &dst, now, data.len())?;
        }
        for &at in &arrivals {
            let order = self.order;
            self.order = order.checked_add(1).ok_or(DstError::MeterOverflow)?;
            self.queue.insert(
                (at, order),
                Pending {
                    from: src.clone(),
                    to: dst.clone(),
                    data: data.to_vec(),
                },
            );
        }
        Ok(arrivals)
    }

    /// Test only: puts `data` on the network from `src` to `dst` at the current time, as if
    /// `src`'s endpoint had written it, and returns the copies' arrival times.
    #[cfg(test)]
    pub(crate) fn inject(
        &mut self,
        src: &NodeName,
        dst: &NodeName,
        data: &[u8],
    ) -> Result<Vec<Time>, DstError> {
        let to = self.addr_of(dst).ok_or(DstError::UnknownNode)?;
        self.route(src, to, data)
    }

    // ---- observation ------------------------------------------------------------------

    /// The current virtual time.
    #[must_use]
    pub const fn now(&self) -> Time {
        self.clock.now()
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &NetworkConfig {
        &self.config
    }

    /// The byte meter.
    #[must_use]
    pub const fn meter(&self) -> &Meter {
        &self.meter
    }

    /// The transmit trace.
    #[must_use]
    pub const fn trace(&self) -> &Trace {
        &self.trace
    }

    /// Takes the transmit trace's kept entries ([`Trace::take_entries`]).
    pub fn take_trace_entries(&mut self) -> Option<Vec<TraceEntry>> {
        self.trace.take_entries()
    }

    /// Directed links whose stream seed another link's equals: they draw correlated
    /// sequences, as in TS (C16 › Collisions).
    #[must_use]
    pub const fn link_collisions(&self) -> u64 {
        self.link_collisions
    }

    /// The fault that ended the run, if one did.
    #[must_use]
    pub const fn fault(&self) -> Option<DstError> {
        self.fault
    }

    /// The node names, in order.
    pub fn nodes(&self) -> impl Iterator<Item = &NodeName> {
        self.nodes.keys()
    }

    /// The node at `addr`.
    #[must_use]
    pub fn node_at(&self, addr: CanonicalAddr) -> Option<&NodeName> {
        self.by_addr.get(&addr)
    }

    /// `name`'s address.
    #[must_use]
    pub fn addr_of(&self, name: &NodeName) -> Option<CanonicalAddr> {
        self.nodes.get(name).map(|n| n.addr)
    }

    /// `name`'s conditions.
    #[must_use]
    pub fn conditions(&self, name: &NodeName) -> Option<Conditions> {
        self.nodes.get(name).map(|n| n.conditions)
    }

    /// The server endpoint at `name`.
    #[must_use]
    pub fn server(&self, name: &NodeName) -> Option<&Server<CanonicalAddr>> {
        match &self.nodes.get(name)?.role {
            Role::Server(s) => Some(&s.conn),
            Role::Client(_) => None,
        }
    }

    /// The server model at `name`.
    #[must_use]
    pub fn server_model(&self, name: &NodeName) -> Option<&S> {
        match &self.nodes.get(name)?.role {
            Role::Server(s) => Some(&s.model),
            Role::Client(_) => None,
        }
    }

    /// The client endpoint at `name`.
    #[must_use]
    pub fn client(&self, name: &NodeName) -> Option<&Client<CanonicalAddr>> {
        match &self.nodes.get(name)?.role {
            Role::Client(c) => Some(&c.conn),
            Role::Server(_) => None,
        }
    }

    /// The client model at `name`.
    #[must_use]
    pub fn client_model(&self, name: &NodeName) -> Option<&C> {
        match &self.nodes.get(name)?.role {
            Role::Client(c) => Some(&c.model),
            Role::Server(_) => None,
        }
    }
}

/// A model call's result, with the first meter fault its link met reported first.
fn finish<T>(fault: Option<DstError>, r: Result<T, DstError>) -> Result<T, DstError> {
    match fault {
        Some(e) => Err(e),
        None => r,
    }
}

/// A draw as TS's `rngNext(rng) / 0x100000000`: exact in binary64.
fn chance(rng: &mut Xoshiro128ss) -> f64 {
    f64::from(rng.next()) / 4_294_967_296.0
}

/// A probability in ppm as binary64, correctly rounded: the double TS holds for the same
/// decimal probability.
fn probability(ppm: u32) -> f64 {
    f64::from(ppm) / f64::from(PPM)
}

/// ⌊d × bound ÷ 2³²⌋, below `bound` (C16 › Per-packet draws).
fn jitter(d: u32, bound_us: u64) -> u64 {
    // d < 2³², so the quotient is below bound_us: the cast is exact.
    ((u128::from(d) * u128::from(bound_us)) >> 32) as u64
}
