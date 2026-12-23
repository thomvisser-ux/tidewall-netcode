//! The runtime glue over real loopback sockets (C19 › The runtime): a core binds, its shard is built
//! on the address set it bound, clients connect through the core's turns and under [`run`], the
//! mailbox carries the agent's calls to a running core, and the signals are polled.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use netcore_io::{CoreAddrs, DestError, PacerConfig};
use netcore_proto::conn::InactivityTimeout;
use netcore_proto::conn::v2::{
    ClientConfigV2, ClientEventV2, ClientPolicyV2, ClientV2 as ConnClient, CookieMode,
    LocalPolicyV2, RecvMetaV2, ServerConfigV2 as ListenerConfig,
};
use netcore_proto::keys::KeyUpdateThreshold;
use netcore_proto::link::AllocationId;
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::TOKEN_SKEW_MS;
use netcore_proto::token::v2::{ClientTokenEntryV2, EpochIssuer, MAX_EPOCH_SUITE2_MS};
use netcore_proto::wire::v2::{Addr, AddrSet};
use netcore_proto::{Entropy, EntropyError, SendBudget, Time, UnixMs};

use super::rig::{MAX_TTL_MS, Mix, PID, id};
use super::toy::{TOY, Toy, params};
use crate::alloc_agent::{AllocAgent, AllocationError, AllocationRequest};
use crate::config::{ConfigError, ShardConfig, UNCALIBRATED_CORE_BUDGET_WU_PER_S};
use crate::runtime::{
    BLOCKED_BACKOFF_US, Bound, CommandError, Core, CoreConfig, DEFAULT_RECV_BUFFER_BYTES,
    DEFAULT_SEND_BUFFER_BYTES_PER_CLIENT, POLL_US_MAX, POLL_US_MIN, RuntimeError, SharedAgent, run,
};
use crate::session::LockstepHost;
use crate::shard::Hosting;

const UNIX_START: u64 = 1_700_000_000_000;

fn config_with(max_ttl_ms: u32, v6: bool) -> CoreConfig {
    let mut policy = LocalPolicyV2::default();
    policy.cookie = CookieMode::Never;
    CoreConfig {
        addrs: CoreAddrs {
            v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            v6: v6.then(|| SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
        },
        shard: ShardConfig {
            listener: ListenerConfig {
                protocol_id: PID,
                // Replaced by the bound set.
                addr_set: AddrSet::new(Some([127, 0, 0, 1]), None, 1).unwrap(),
                max_ttl_ms,
                inactivity: InactivityTimeout::MIN,
                flush: FlushConfig::new(NonZeroU64::new(5_000).unwrap()),
                policy,
                core_index: 0,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            shard_memory_bytes: NonZeroU64::new(512 << 20).unwrap(),
            max_sessions: NonZeroU32::new(4).unwrap(),
            fold_share_wu: NonZeroU64::new(crate::budget::DEVELOPMENT_FOLD_SHARE_WU).unwrap(),
            core_budget_wu_per_s: UNCALIBRATED_CORE_BUDGET_WU_PER_S,
            sizing_margin_pct: 25,
            join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
        },
        pacer: PacerConfig {
            interval_us: 1_000,
            capacity: 256,
        },
        recv_buffer_bytes: NonZeroUsize::new(DEFAULT_RECV_BUFFER_BYTES).unwrap(),
        send_buffer_bytes_per_client: NonZeroUsize::new(DEFAULT_SEND_BUFFER_BYTES_PER_CLIENT)
            .unwrap(),
        poll_us: NonZeroU64::new(1_000).unwrap(),
    }
}

fn config() -> CoreConfig {
    config_with(MAX_TTL_MS, false)
}

fn toy_hosting() -> Vec<Hosting> {
    vec![Hosting {
        host: Box::new(LockstepHost::new(Toy { broken: false })),
        largest: params(),
    }]
}

fn request() -> AllocationRequest {
    AllocationRequest {
        sim_id: TOY,
        params: params(),
    }
}

/// A bound core and its shared agent, nothing allocated.
fn bare(c: CoreConfig) -> (Core, SharedAgent) {
    let max_ttl_ms = c.shard.listener.max_ttl_ms;
    let bound = Bound::bind(c).unwrap();
    let set = bound.addr_set();
    let issuer = EpochIssuer::new(
        PID,
        max_ttl_ms,
        MAX_EPOCH_SUITE2_MS,
        vec![set],
        1,
        UnixMs::from_millis(UNIX_START),
        &mut Mix(7),
    )
    .unwrap();
    let agent = SharedAgent::new(AllocAgent::new(issuer).unwrap());
    let core = bound
        .into_core(toy_hosting(), &agent, &mut Mix(8), &mut Mix(9))
        .unwrap();
    (core, agent)
}

/// A bound core with a toy lockstep allocation, and its agent.
fn with_allocation(c: CoreConfig) -> (Core, SharedAgent, AllocationId) {
    let (mut core, agent) = bare(c);
    let a = agent
        .lock()
        .unwrap()
        .allocate(
            core.shard_mut().unwrap(),
            Time::ZERO,
            &request(),
            &mut Mix(70),
        )
        .unwrap();
    (core, agent, a)
}

fn v4_server(core: &Core) -> Addr {
    Addr::v4([127, 0, 0, 1], core.shard().addr_set().port()).unwrap()
}

/// A client on a real socket, with a token.
struct Client {
    socket: UdpSocket,
    conn: ConnClient,
    server: Addr,
    to: SocketAddr,
    buf: Vec<u8>,
    connected: bool,
    received: u64,
}

impl Client {
    fn new(entry: Box<ClientTokenEntryV2>, exp: u32, server: Addr, now: Time) -> Self {
        let to = match server.ip() {
            core::net::IpAddr::V4(ip) => SocketAddr::from((ip, server.port())),
            core::net::IpAddr::V6(ip) => SocketAddr::from((ip, server.port())),
        };
        let socket = UdpSocket::bind(if to.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        })
        .unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut conn = ConnClient::new(
            ClientConfigV2 {
                protocol_id: PID,
                expires_at: exp,
                server,
                max_server_to_client: 1 << 16,
                inactivity: InactivityTimeout::MIN,
                flush: FlushConfig::new(NonZeroU64::new(5_000).unwrap()),
                policy: ClientPolicyV2::default(),
                max_datagram: 1200,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            entry,
            now,
        )
        .unwrap();
        conn.connect(now, &mut Mix(12)).unwrap();
        Self {
            socket,
            conn,
            server,
            to,
            buf: vec![0; 1500],
            connected: false,
            received: 0,
        }
    }

    /// Sends what the connection has due, then reads what arrived, each datagram's source checked
    /// against the server's address the client sent to (C18: a reply leaves from the socket the
    /// request arrived on).
    fn step(&mut self, now: Time) {
        self.conn.handle_timeout(now).unwrap();
        let mut b = SendBudget::UNLIMITED;
        while let Some(tx) = self.conn.poll_transmit(now, &mut b, &mut self.buf).unwrap() {
            self.socket.send_to(&self.buf[..tx.len], self.to).unwrap();
        }
        self.read(now);
    }

    fn read(&mut self, now: Time) {
        while let Ok((n, src)) = self.socket.recv_from(&mut self.buf) {
            assert_eq!(
                src, self.to,
                "a datagram from another socket than the one sent to"
            );
            self.received += 1;
            let _ =
                self.conn
                    .handle_datagram(now, RecvMetaV2::new(self.server), &mut self.buf[..n]);
            while self.conn.poll_delivery().is_some() {}
            while let Some(e) = self.conn.poll_event() {
                if matches!(e, ClientEventV2::Connected) {
                    self.connected = true;
                }
            }
        }
    }
}

/// A token for `who` from the locked agent, through the core's shard (before it runs).
fn token(
    core: &Core,
    agent: &SharedAgent,
    a: AllocationId,
    who: u32,
) -> (Box<ClientTokenEntryV2>, u32) {
    let (_, unix) = core.clocks().unwrap();
    let exp = u32::try_from(unix.as_millis() / 1000 + 20).unwrap();
    let entry = agent
        .lock()
        .unwrap()
        .issue(core.shard(), a, id(who), b"", exp, unix, &mut Mix(11))
        .unwrap();
    (entry, exp)
}

/// A command's answer within 5 s, or `None` (review IJKL-4): a driver thread given `None` stops the
/// core and the test fails at its own deadline, where a blocking `wait` would hang the suite if the
/// core never answered.
fn within<T>(p: &crate::runtime::Pending<T>) -> Option<Result<T, CommandError>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(r) = p.try_take() {
            return Some(r);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Drives `core` by hand and `client` until it connects.
fn connect_by_turns<E: Entropy>(
    core: &mut Core,
    agent: &SharedAgent,
    client: &mut Client,
    e: &mut E,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !client.connected && Instant::now() < deadline {
        let (now, unix) = core.clocks().unwrap();
        client.step(now);
        core.turn(now, unix, e, agent).unwrap();
        std::thread::sleep(Duration::from_millis(1));
        client.read(now);
    }
    assert!(client.connected, "the client did not connect");
}

fn connect(core: &mut Core, agent: &SharedAgent, a: AllocationId) -> Client {
    let (entry, exp) = token(core, agent, a, 1);
    let (now, _) = core.clocks().unwrap();
    let mut client = Client::new(entry, exp, v4_server(core), now);
    connect_by_turns(core, agent, &mut client, &mut Mix(10));
    client
}

#[test]
fn a_client_connects_through_the_cores_turns_over_loopback() {
    let (mut core, agent, a) = with_allocation(config());
    connect(&mut core, &agent, a);
    let s = core.signals();
    // Polled, not pushed: the driver's and the loop's counts moved with the exchange.
    assert!(s.recv.delivered >= 2, "{:?}", s.recv);
    assert!(s.dest.sent >= 1, "{:?}", s.dest);
    assert!(s.loop_counts.received >= 2);
    assert!(s.loop_counts.replies_sent >= 1);
    assert_eq!(s.shard.sessions, 1);
    assert_eq!(core.shard().connections_of(a).count(), 1);
}

/// Review CE10, PE2 (fix round 1, C, I): `run` sleeps between turns. A loop with no sleep turns tens
/// of thousands of times in 400 ms; this one at most once per `poll_us` (1 ms) or deadline, with
/// slack for tokio's rounding, and far fewer on Windows' 15.6 ms timer.
#[test]
fn run_drives_the_core_on_tokio_until_stopped() {
    let (mut core, agent, _) = with_allocation(config());
    let stop = AtomicBool::new(false);
    let mut e = Mix(13);
    let window = Duration::from_millis(400);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(window);
            stop.store(true, Ordering::Release);
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
    });
    let turns = core.signals().loop_counts.turns;
    let bound = 2 * window.as_micros() as u64 / POLL_US_MIN + 50;
    assert!(turns >= 5, "{turns} turns");
    assert!(
        turns <= bound,
        "{turns} turns over {bound}: the loop did not sleep"
    );
}

/// Review CE1, CE10 (fix round 1, E, I): a running core takes an allocation and issues a token
/// through its mailbox, and a client connects to it while `run` carries the traffic.
#[test]
fn a_running_core_allocates_issues_and_connects_a_client_through_its_mailbox() {
    let (mut core, agent) = bare(config());
    let handle = core.handle();
    let server = v4_server(&core);
    let stop = AtomicBool::new(false);
    let mut e = Mix(14);
    let started = Instant::now();
    let (a, connected) = std::thread::scope(|scope| {
        let client = scope.spawn(|| {
            let out = (|| {
                let a = within(&handle.allocate(request()).ok()?)?.ok()?;
                let unix_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?
                    .as_secs();
                let exp = u32::try_from(unix_s + 20).ok()?;
                let entry = within(&handle.issue(a, id(1), Vec::new(), exp).ok()?)?.ok()?;
                let now = || Time::from_micros(started.elapsed().as_micros() as u64);
                let mut c = Client::new(entry, exp, server, now());
                let deadline = Instant::now() + Duration::from_secs(5);
                while !c.connected && Instant::now() < deadline {
                    c.step(now());
                    std::thread::sleep(Duration::from_millis(1));
                }
                Some((a, c.connected))
            })();
            stop.store(true, Ordering::Release);
            out
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
        client
            .join()
            .unwrap()
            .expect("the client missed an in-test deadline")
    });
    assert!(connected, "the client did not connect under run");
    assert_eq!(core.shard().connections_of(a).count(), 1);
    let s = core.signals().loop_counts;
    assert!(s.commands >= 2, "{s:?}");
    assert_eq!(s.answers_unclaimed, 0);
}

/// Review CE1 (fix round 1, E): a session recorded lost through the mailbox is released by the
/// agent's timer under `run` once the token lifetime has passed (SPEC §4.7's third case); a
/// heartbeat'd one is not.
#[test]
fn a_lost_session_is_released_under_run() {
    // A short token lifetime: the listener's and the issuer's, equal.
    let (mut core, agent) = bare(config_with(1_500, false));
    let handle = core.handle();
    let stop = AtomicBool::new(false);
    let mut e = Mix(15);
    let (lost, kept, waited) = std::thread::scope(|scope| {
        let driver = scope.spawn(|| {
            let out = (|| {
                let lost = within(&handle.allocate(request()).ok()?)?.ok()?;
                let kept = within(&handle.allocate(request()).ok()?)?.ok()?;
                let t = Instant::now();
                within(&handle.record_lost(lost).ok()?)?.ok()?;
                within(&handle.record_lost(kept).ok()?)?.ok()?;
                std::thread::sleep(Duration::from_millis(500));
                within(&handle.heartbeat(kept).ok()?)?.ok()?;
                // The probe changes nothing: `record_lost` keeps the first time it was recorded,
                // and answers UnknownAllocation once the release has freed the allocation.
                let deadline = t + Duration::from_secs(5);
                loop {
                    match within(&handle.record_lost(lost).ok()?)? {
                        Err(CommandError::Agent(AllocationError::UnknownAllocation)) => break,
                        _ if Instant::now() > deadline => return None,
                        _ => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
                Some((lost, kept, t.elapsed()))
            })();
            stop.store(true, Ordering::Release);
            out
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
        driver
            .join()
            .unwrap()
            .expect("the driver missed an in-test deadline")
    });
    // Not before the lifetime; within it and one sweep (1 s) of slack, and a timer's rounding.
    assert!(
        waited >= Duration::from_millis(1_500),
        "released after {waited:?}"
    );
    assert!(
        waited < Duration::from_millis(4_000),
        "released after {waited:?}"
    );
    assert!(!core.shard().hosts(lost));
    assert!(
        core.shard().hosts(kept),
        "the heartbeat'd session was released"
    );
    let a = agent.lock().unwrap();
    assert!(a.counts().expired >= 1, "{:?}", a.counts());
}

/// Review PE8 (fix round 1, H): with a pacer of one datagram, egress the pacer has no room for waits
/// in the core and goes later; `pacer_full` counts only turns where a datagram was refused room;
/// and none is lost: every datagram the shard's egress produced was queued, and every one queued
/// and sent reached the client.
#[test]
fn egress_waits_in_the_shard_when_the_pacer_is_full_and_none_is_lost() {
    let mut c = config();
    c.pacer.capacity = 1;
    let (mut core, agent, a) = with_allocation(c);
    let mut client = connect(&mut core, &agent, a);
    let before = core.signals().loop_counts;
    let received_before = client.received;
    // The send buffer is full for a while: the one-slot pacer cannot drain, so the session's next
    // datagrams find no room. Then it drains, and everything goes.
    core.io_mut()
        .inject_send_errors(std::iter::repeat_n(DestError::WouldBlock, 30));
    let deadline = Instant::now() + Duration::from_millis(300);
    let mut e = Mix(20);
    let mut full_turns = 0;
    while Instant::now() < deadline {
        let (now, unix) = core.clocks().unwrap();
        let full = core.signals().loop_counts.pacer_full;
        core.turn(now, unix, &mut e, &agent).unwrap();
        // A turn counts pacer_full exactly when it ends holding a datagram the pacer refused.
        let counted = core.signals().loop_counts.pacer_full - full;
        assert_eq!(counted, u64::from(core.holds_egress()), "turn {full_turns}");
        full_turns += counted;
        std::thread::sleep(Duration::from_millis(1));
        client.read(now);
    }
    assert!(full_turns >= 1);
    // Let the last sends land.
    std::thread::sleep(Duration::from_millis(50));
    let (now, _) = core.clocks().unwrap();
    client.read(now);
    let s = core.signals();
    let l = s.loop_counts;
    assert!(l.pacer_full >= 1, "{l:?}");
    assert!(
        l.pacer_full < l.turns,
        "pacer_full counted turns with nothing held: {l:?}"
    );
    assert_eq!(l.egress_refused, 0, "{l:?}");
    // Every datagram polled was pushed, or is the one held.
    let held = l.egress_polled - l.egress_pushed;
    assert!(held <= 1, "{l:?}");
    // Every datagram pushed and sent arrived: none queued is lost.
    let pushed = l.egress_pushed - before.egress_pushed;
    let replies = l.replies_sent - before.replies_sent;
    assert_eq!(
        client.received - received_before,
        pushed - s.pacer_queued + replies,
        "{l:?}"
    );
}

/// Review PE4 (fix round 1, C): a handshake reply refused `WouldBlock` is sent at the next poll
/// (C18), not dropped.
#[test]
fn a_handshake_reply_refused_would_block_is_sent_at_the_next_poll() {
    let (mut core, agent, a) = with_allocation(config());
    let (entry, exp) = token(&core, &agent, a, 1);
    let (now, unix) = core.clocks().unwrap();
    let mut e = Mix(21);
    // The issue may have rotated the agent's key (its epoch began at UNIX_START): one turn
    // delivers it to the core's store before the request arrives.
    core.turn(now, unix, &mut e, &agent).unwrap();
    let mut client = Client::new(entry, exp, v4_server(&core), now);
    client.step(now);
    std::thread::sleep(Duration::from_millis(5));
    // Refused at the poll after the request's, and at the next (the socket then empty): it waits,
    // and the turn's deadline is the backoff, so it is tried again soon.
    core.io_mut()
        .inject_send_errors([DestError::WouldBlock, DestError::WouldBlock]);
    let next = core.turn(now, unix, &mut e, &agent).unwrap();
    let l = core.signals().loop_counts;
    assert_eq!((l.replies_blocked, l.replies_sent), (2, 0), "{l:?}");
    assert!(next <= now.checked_add_micros(BLOCKED_BACKOFF_US).unwrap());
    // The next turn's first poll sends it, though nothing new arrived.
    core.turn(now, unix, &mut e, &agent).unwrap();
    let l = core.signals().loop_counts;
    assert_eq!((l.replies_blocked, l.replies_sent), (2, 1), "{l:?}");
    std::thread::sleep(Duration::from_millis(5));
    client.read(now);
    assert_eq!(client.received, 1, "the held reply did not arrive");
    connect_by_turns(&mut core, &agent, &mut client, &mut e);
}

/// Review SE4 (fix round 1, C): sends refused `WouldBlock` do not spin the loop: after one, the
/// batch's past-due time is not a deadline, and `run` waits the backoff.
#[test]
fn a_send_buffer_that_stays_full_does_not_spin_the_loop() {
    let (mut core, agent, a) = with_allocation(config());
    let _client = connect(&mut core, &agent, a);
    // Every send would block from here.
    core.io_mut()
        .inject_send_errors(std::iter::repeat_n(DestError::WouldBlock, 1 << 20));
    let stop = AtomicBool::new(false);
    let mut e = Mix(22);
    let window = Duration::from_millis(300);
    let before = core.signals().loop_counts.turns;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(window);
            stop.store(true, Ordering::Release);
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
    });
    let l = core.signals().loop_counts;
    let turns = l.turns - before;
    let bound = 2 * window.as_micros() as u64 / BLOCKED_BACKOFF_US + 50;
    assert!(l.blocked >= 1, "{l:?}: nothing was blocked");
    assert!(
        turns <= bound,
        "{turns} turns over {bound}: the loop spun while blocked"
    );
}

/// Review PE6 (fix round 1, C): a turn that stops at its poll cap with datagrams still queued
/// returns `now`, so the next turn runs at once, and the next turn reads on.
#[test]
fn a_turn_stopped_at_its_poll_cap_turns_again_at_once() {
    let (mut core, agent, _) = with_allocation(config());
    core.set_polls_per_turn(2);
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, core.shard().addr_set().port()));
    // Datagrams from many sockets, so no GRO coalesces them: each is its own buffer.
    let senders: Vec<UdpSocket> = (0..120)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    for s in &senders {
        s.send_to(&[0x40; 64], to).unwrap();
    }
    std::thread::sleep(Duration::from_millis(50));
    let (now, unix) = core.clocks().unwrap();
    let mut e = Mix(23);
    let next = core.turn(now, unix, &mut e, &agent).unwrap();
    let l = core.signals().loop_counts;
    assert_eq!(next, now, "{l:?}");
    assert_eq!(l.polls_capped, 1, "{l:?}");
    let first = l.received;
    let mut turns = 0;
    while core.signals().loop_counts.received < 120 && turns < 1_000 {
        core.turn(now, unix, &mut e, &agent).unwrap();
        turns += 1;
    }
    assert_eq!(core.signals().loop_counts.received, 120);
    assert!(first < 120);
    // Control: drained, a turn does not stop at the cap.
    let next = core.turn(now, unix, &mut e, &agent).unwrap();
    assert!(next > now);
}

/// SplitMix64 that refuses its first `refuse` draws.
struct Flaky {
    inner: Mix,
    refuse: u32,
}

impl Entropy for Flaky {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if self.refuse > 0 {
            self.refuse -= 1;
            return Err(EntropyError::Unavailable);
        }
        self.inner.fill(out)
    }
}

/// Review CE4 (fix round 1, F): an entropy source that refuses once costs a turn nothing: the refusal
/// is counted, the run goes on, and the client connects on its next attempt.
#[test]
fn an_entropy_source_that_refuses_once_is_counted_and_the_turn_goes_on() {
    let (mut core, agent, a) = with_allocation(config());
    let (entry, exp) = token(&core, &agent, a, 1);
    let (now, _) = core.clocks().unwrap();
    let mut client = Client::new(entry, exp, v4_server(&core), now);
    let mut flaky = Flaky {
        inner: Mix(24),
        refuse: 1,
    };
    connect_by_turns(&mut core, &agent, &mut client, &mut flaky);
    assert_eq!(core.signals().loop_counts.entropy_refused, 1);
}

/// Review CC10, CE17 (fix round 1, I, C): M2-E1 through the shipped composition, `Core::turn`. An
/// idle issuer rotates at its epoch end, the core's store takes the new key and holds no ended key
/// past its erase time. Control: with no turn, nothing rotates.
#[test]
fn an_idle_issuer_rotates_through_the_cores_turns_and_no_store_keeps_an_ended_key() {
    let (mut core, agent) = bare(config());
    let first_end = agent.epoch_end().as_millis();
    let erase_at = first_end + u64::from(MAX_TTL_MS) + u64::from(TOKEN_SKEW_MS);
    let mut e = Mix(25);
    let step = 10_000_u64;
    let mut unix = UNIX_START;
    for k in 0..180 {
        unix += step;
        let now = Time::from_micros(k * step * 1_000);
        core.turn(now, UnixMs::from_millis(unix), &mut e, &agent)
            .unwrap();
    }
    assert!(unix > erase_at);
    let keys = core.shard().epoch_keys();
    assert!(agent.key_id() >= 3, "rotated to {}", agent.key_id());
    assert!(
        !keys.is_live(1, UnixMs::from_millis(first_end - 1)),
        "the ended key outlived its erase time"
    );
    assert!(
        keys.is_live(agent.key_id(), UnixMs::from_millis(unix)),
        "the store lacks the current key"
    );
    assert_eq!(core.shard().delivered_key_id(), Some(agent.key_id()));
    // Control: the same span with no turn leaves the first key and never rotates.
    let (core, agent) = bare(config());
    assert_eq!(agent.key_id(), 1);
    assert!(
        core.shard()
            .epoch_keys()
            .is_live(1, UnixMs::from_millis(first_end - 1))
    );
}

/// Review CE17 (fix round 1, C): an idle core takes the agent's lock once a sweep (1 s), not once a
/// turn. 2,000 turns 1 ms apart: at most a lock a second, plus the first.
#[test]
fn an_idle_core_takes_the_agents_lock_once_a_sweep_not_once_a_turn() {
    let (mut core, agent) = bare(config());
    let mut e = Mix(26);
    for k in 0..2_000_u64 {
        let now = Time::from_micros(k * 1_000);
        core.turn(now, UnixMs::from_millis(UNIX_START + k), &mut e, &agent)
            .unwrap();
    }
    let l = core.signals().loop_counts;
    assert_eq!(l.turns, 2_000);
    assert!(l.agent_locks <= 3, "{} locks in 2 s", l.agent_locks);
    assert!(
        l.agent_locks >= 2,
        "{} locks: the sweep never ran",
        l.agent_locks
    );
}

/// Review PE11, CE2, CE7, SE5 (fix round 1, C): the buffers are sized (the send buffer from the
/// client count) and what the OS applied is reported; `poll_us` and the buffers' domains are refused
/// typed at bind.
#[test]
fn the_core_reports_its_buffers_and_refuses_values_outside_their_domains() {
    let (core, _) = bare(config());
    let b = core.signals().buffers;
    assert_eq!(b.recv_asked, DEFAULT_RECV_BUFFER_BYTES);
    let clients = config().shard.listener.policy.max_connections as usize;
    assert_eq!(b.send_asked, DEFAULT_SEND_BUFFER_BYTES_PER_CLIENT * clients);
    let (recv, send) = (b.recv_v4.unwrap(), b.send_v4.unwrap());
    // Linux reports twice what it applied (review CE-3).
    let applied = |n: usize| if cfg!(target_os = "linux") { n / 2 } else { n };
    assert_eq!(
        b.capped,
        applied(recv) < b.recv_asked || applied(send) < b.send_asked
    );
    assert!(recv > 64 << 10);
    // Each buffer took what was asked, up to the OS's cap: Linux's `{r,w}mem_max`, doubled.
    let cap = |name: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()
            .and_then(|t| t.trim().parse::<usize>().ok())
            .map(|n| n * 2)
    };
    let want = |asked: usize, name: &str| {
        if cfg!(target_os = "linux") {
            cap(name).map_or(asked, |c| c.min(asked))
        } else {
            asked
        }
    };
    assert!(recv >= want(b.recv_asked, "rmem_max"), "{b:?}");
    assert!(send >= want(b.send_asked, "wmem_max"), "{b:?}");
    assert_eq!((b.recv_v6, b.send_v6), (None, None));
    for poll in [POLL_US_MIN - 1, POLL_US_MAX + 1] {
        let mut c = config();
        c.poll_us = NonZeroU64::new(poll).unwrap();
        assert_eq!(
            Bound::bind(c).err(),
            Some(ConfigError::OutOfDomain),
            "{poll}"
        );
    }
    for edge in [POLL_US_MIN, POLL_US_MAX] {
        let mut c = config();
        c.poll_us = NonZeroU64::new(edge).unwrap();
        assert!(Bound::bind(c).is_ok(), "{edge}");
    }
    let mut c = config();
    c.recv_buffer_bytes = NonZeroUsize::new((64 << 10) - 1).unwrap();
    assert_eq!(Bound::bind(c).err(), Some(ConfigError::OutOfDomain));
    let mut c = config();
    c.send_buffer_bytes_per_client = NonZeroUsize::new(usize::MAX).unwrap();
    assert_eq!(Bound::bind(c).err(), Some(ConfigError::OutOfDomain));
}

/// Review CE10 (fix round 1, I): each handshake reply leaves from the socket its request arrived
/// on (C18), on a core with both families.
#[test]
fn each_reply_leaves_from_the_socket_its_request_arrived_on() {
    let (mut core, agent, a) = with_allocation(config_with(MAX_TTL_MS, true));
    let port = core.shard().addr_set().port();
    let mut e = Mix(27);
    for (n, server) in [
        Addr::v4([127, 0, 0, 1], port).unwrap(),
        Addr::from_socket(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).unwrap(),
    ]
    .into_iter()
    .enumerate()
    {
        let (entry, exp) = token(&core, &agent, a, n as u32 + 1);
        let (now, _) = core.clocks().unwrap();
        // `Client::read` asserts every datagram's source is the address it sent to.
        let mut client = Client::new(entry, exp, server, now);
        connect_by_turns(&mut core, &agent, &mut client, &mut e);
        assert!(client.received >= 1);
    }
    assert_eq!(core.shard().connections_of(a).count(), 2);
}

/// Review PE2 (fix round 1, C): the loop wakes at the deadline a turn returned, measured when it
/// goes to sleep, so a turn's own length is not added to the wait. Turns of 30 ms under a 50 ms
/// `poll_us` and no other deadline: a wake at the deadline turns about 20 times a second (16 even
/// with Windows' 15.6 ms timer rounding the wake up); one that waits 50 ms after each turn ends turns
/// at most 12.5 times.
#[test]
fn the_loop_wakes_at_the_deadline_not_a_turns_length_after_it() {
    let mut c = config();
    c.poll_us = NonZeroU64::new(50_000).unwrap();
    let (mut core, agent) = bare(c);
    core.set_slow_turn(Duration::from_millis(30));
    let stop = AtomicBool::new(false);
    let mut e = Mix(28);
    let window = Duration::from_secs(1);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(window);
            stop.store(true, Ordering::Release);
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
    });
    let turns = core.signals().loop_counts.turns;
    assert!(
        turns >= 15,
        "{turns} turns in 1 s: each wait began after its turn ended"
    );
    assert!(turns <= 40, "{turns} turns in 1 s: the loop did not wait");
}

/// Fails with a message once `limit` passes without an answer, instead of hanging the suite (review
/// IJKL-4).
fn answer_within<T>(p: &crate::runtime::Pending<T>, limit: Duration) -> Result<T, CommandError> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(r) = p.try_take() {
            return r;
        }
        assert!(
            Instant::now() < deadline,
            "no answer within {limit:?}: the command hangs"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Review SE4, CE-1 (fix round 2): with a pacer of one datagram and every send refused `WouldBlock`
/// for good, egress waits in the core and the shard's own deadline falls past due (a flush it cannot
/// finish). That deadline must not turn the loop at once: it waits the backoff like the pacer's. The
/// same bound as `a_send_buffer_that_stays_full_does_not_spin_the_loop`; before the fix, 28,240 turns
/// in 300 ms.
#[test]
fn a_full_pacer_behind_a_full_send_buffer_does_not_spin_the_loop() {
    let mut c = config();
    c.pacer.capacity = 1;
    let (mut core, agent, a) = with_allocation(c);
    let _client = connect(&mut core, &agent, a);
    core.io_mut()
        .inject_send_errors(std::iter::repeat_n(DestError::WouldBlock, 1 << 20));
    let stop = AtomicBool::new(false);
    let mut e = Mix(30);
    let window = Duration::from_millis(300);
    let before = core.signals().loop_counts;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(window);
            stop.store(true, Ordering::Release);
        });
        run(&mut core, &mut e, &agent, &stop).unwrap();
    });
    let l = core.signals().loop_counts;
    let turns = l.turns - before.turns;
    let bound = 2 * window.as_micros() as u64 / BLOCKED_BACKOFF_US + 50;
    // The state was reached: sends blocked, and egress was held for the pacer's room.
    assert!(l.blocked > before.blocked, "{l:?}: nothing was blocked");
    assert!(l.pacer_full > before.pacer_full, "{l:?}: nothing was held");
    assert!(
        turns <= bound,
        "{turns} turns over {bound}: the loop spun while egress was stuck"
    );
}

/// Review CE-2 (fix round 2): once `run` has returned, the mailbox is closed for good. A command
/// queued before and never answered reads `CoreGone`, and a later one is refused `CoreGone` at once,
/// rather than waiting for a turn that never comes.
#[test]
fn a_cores_mailbox_closes_when_run_returns() {
    let (mut core, agent) = bare(config());
    let handle = core.handle();
    let queued = handle.allocate(request()).unwrap();
    let stop = AtomicBool::new(true);
    run(&mut core, &mut Mix(31), &agent, &stop).unwrap();
    assert_eq!(
        core.signals().loop_counts.turns,
        0,
        "run turned once stopped"
    );
    assert_eq!(
        answer_within(&queued, Duration::from_secs(5)).err(),
        Some(CommandError::CoreGone)
    );
    assert_eq!(
        handle.release(AllocationId([0; 16])).err(),
        Some(CommandError::CoreGone)
    );
    assert_eq!(
        core.handle().allocate(request()).err(),
        Some(CommandError::CoreGone)
    );
}

/// Review CE-4 (fix round 2): a buffer size the OS's C `int` cannot hold is refused at bind, not
/// truncated to the OS's smallest buffer. The largest it holds is accepted.
#[test]
fn a_buffer_past_a_c_int_is_refused_at_bind() {
    use crate::runtime::MAX_BUFFER_BYTES;
    assert_eq!(MAX_BUFFER_BYTES, i32::MAX as usize);
    let mut c = config();
    c.recv_buffer_bytes = NonZeroUsize::new(MAX_BUFFER_BYTES + 1).unwrap();
    assert_eq!(Bound::bind(c).err(), Some(ConfigError::OutOfDomain));
    // 1 MiB a client at the default 4,096 clients: 2 to the 32, which an `as c_int` makes 0.
    let mut c = config();
    assert_eq!(c.shard.listener.policy.max_connections, 4_096);
    c.send_buffer_bytes_per_client = NonZeroUsize::new(1 << 20).unwrap();
    assert_eq!(Bound::bind(c).err(), Some(ConfigError::OutOfDomain));
    // The edge: a send total of MAX_BUFFER_BYTES + 1 is refused, MAX_BUFFER_BYTES taken.
    let mut c = config();
    c.shard.listener.policy.max_connections = 1;
    c.send_buffer_bytes_per_client = NonZeroUsize::new(MAX_BUFFER_BYTES + 1).unwrap();
    assert_eq!(Bound::bind(c).err(), Some(ConfigError::OutOfDomain));
    for edge in ["recv", "send"] {
        let mut c = config();
        if edge == "recv" {
            c.recv_buffer_bytes = NonZeroUsize::new(MAX_BUFFER_BYTES).unwrap();
        } else {
            c.shard.listener.policy.max_connections = 1;
            c.send_buffer_bytes_per_client = NonZeroUsize::new(MAX_BUFFER_BYTES).unwrap();
        }
        let b = Bound::bind(c).unwrap_or_else(|e| panic!("{edge}: {e:?}"));
        assert!(b.buffers().recv_v4.is_some(), "{edge}");
    }
}

/// Review CE-5, FH-1 (fix round 2): a core built on a poisoned agent is refused `AgentPoisoned`, not a
/// configuration value out of its domain.
#[test]
fn a_core_built_on_a_poisoned_agent_is_refused_agent_poisoned() {
    let bound = Bound::bind(config()).unwrap();
    let issuer = EpochIssuer::new(
        PID,
        MAX_TTL_MS,
        MAX_EPOCH_SUITE2_MS,
        vec![bound.addr_set()],
        1,
        UnixMs::from_millis(UNIX_START),
        &mut Mix(7),
    )
    .unwrap();
    let agent = SharedAgent::new(AllocAgent::new(issuer).unwrap());
    std::thread::scope(|scope| {
        let poisoner = scope.spawn(|| {
            let _guard = agent.lock().unwrap();
            panic!("a panic under the agent's lock");
        });
        assert!(poisoner.join().is_err());
    });
    let refused = bound
        .into_core(toy_hosting(), &agent, &mut Mix(8), &mut Mix(9))
        .err();
    assert_eq!(refused, Some(ConfigError::AgentPoisoned));
}

/// The value of `/proc/sys/net/core/<name>`.
#[cfg(target_os = "linux")]
fn proc_net_core(name: &str) -> usize {
    std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Review CE-3 (fix round 2), Linux: the kernel applies min(asked, `rmem_max`) and reports twice
/// that, so a request one past the cap is capped, and one at the cap is not. Before the fix the
/// doubled figure read as met.
#[cfg(target_os = "linux")]
#[test]
fn linux_a_buffer_one_past_the_kernels_cap_is_reported_capped() {
    let max = proc_net_core("rmem_max");
    let mut c = config();
    // A send total the kernel takes whole: 64 KiB, at most `wmem_max`.
    c.shard.listener.policy.max_connections = 1;
    c.send_buffer_bytes_per_client = NonZeroUsize::new(64 << 10).unwrap();
    assert!(proc_net_core("wmem_max") >= 64 << 10);
    for (asked, capped) in [(max, false), (max + 1, true)] {
        let mut c = c.clone();
        c.recv_buffer_bytes = NonZeroUsize::new(asked).unwrap();
        let b = Bound::bind(c).unwrap().buffers();
        assert_eq!(b.capped, capped, "{asked} of {max}: {b:?}");
        assert_eq!(b.recv_v4, Some(2 * max.min(asked)), "{b:?}");
    }
}

/// Review SE1, PE5 (fix round 2), Linux: nothing a poll reads is held back. More than 1,024 small
/// datagrams from one 4-tuple, sent as GSO bursts so that the receive coalesces them (64 segments a
/// buffer), and one from a second source: the core's first poll hands the shard every one. Before
/// fix round 1 an inbox of 1,024 entries dropped what passed it.
#[cfg(target_os = "linux")]
#[test]
fn linux_one_poll_hands_the_shard_every_coalesced_segment_and_a_second_source() {
    use netcore_io::{Outgoing, SocketPair};
    let (mut core, agent) = bare(config());
    let port = core.shard().addr_set().port();
    let to = Addr::v4([127, 0, 0, 1], port).unwrap();
    let mut sender = SocketPair::start(&CoreAddrs {
        v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        v6: None,
    })
    .unwrap();
    let (bursts, per_burst, size) = (18_u64, 64_usize, 16_usize);
    let burst = vec![0x40_u8; per_burst * size];
    for _ in 0..bursts {
        sender
            .send(&Outgoing {
                source: None,
                destination: to,
                contents: &burst,
                segment_size: Some(NonZeroUsize::new(size).unwrap()),
            })
            .unwrap();
    }
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    second
        .send_to(&[0x41; 16], SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .unwrap();
    let sent = bursts * per_burst as u64 + 1;
    std::thread::sleep(Duration::from_millis(50));
    let (now, unix) = core.clocks().unwrap();
    core.turn(now, unix, &mut Mix(32), &agent).unwrap();
    let s = core.signals();
    // The control: the kernel did coalesce, and one poll read past 1,024.
    assert!(s.recv.coalesced >= 16, "{:?}", s.recv);
    assert!(
        s.loop_counts.most_per_poll > 1_024,
        "{:?}: no poll read past 1,024, so this measured nothing",
        s.loop_counts
    );
    assert_eq!(s.recv.delivered, sent, "{:?}", s.recv);
    assert_eq!(s.loop_counts.received, sent, "{:?}", s.loop_counts);
}

/// Review DG-1 (fix round 2): when `run` returns, the agent retires the core's allocation records,
/// counted, since no other core can reap, expire or release them.
#[test]
fn run_retires_the_cores_records_from_the_agent_as_it_returns() {
    let (mut core, agent, a) = with_allocation(config());
    assert!(agent.lock().unwrap().identities_issued(&a).is_some());
    let stop = AtomicBool::new(true);
    run(&mut core, &mut Mix(33), &agent, &stop).unwrap();
    let a_ = agent.lock().unwrap();
    assert_eq!(a_.identities_issued(&a), None);
    assert_eq!(a_.counts().retired, 1);
}

/// Two clients connected to `core`'s allocation `a`, by turns.
fn two_clients(core: &mut Core, agent: &SharedAgent, a: AllocationId) -> (Client, Client) {
    let mut out = Vec::new();
    for who in [1, 2] {
        let (entry, exp) = token(core, agent, a, who);
        let (now, _) = core.clocks().unwrap();
        let mut c = Client::new(entry, exp, v4_server(core), now);
        connect_by_turns(core, agent, &mut c, &mut Mix(40 + u64::from(who)));
        out.push(c);
    }
    let b = out.pop().unwrap();
    (out.pop().unwrap(), b)
}

/// Review RT2-1 (fix round 3): a datagram held for the pacer's room goes in the same turn once a send
/// makes room. With a pacer of one and no send refused, two clients' egress passes the pacer's
/// capacity in a turn; no turn ends holding a datagram while the pacer has room, and none is lost.
/// (Before, the turn ended holding it with the pacer empty, and the backoff floor then delayed it.)
#[test]
fn a_datagram_held_for_room_goes_in_the_turn_the_room_appears() {
    held_datagram_run(false);
}

/// Review RUN3-2 (fix round 4): a send round whose due batch was refused for good made room, since the
/// refused batch is removed: the held datagram goes in the same turn, with no backoff. Each turn's
/// first send is refused `Unreachable`; no turn ends holding a datagram while the pacer has room.
#[test]
fn a_batch_refused_for_good_makes_room_for_a_held_datagram_in_the_same_turn() {
    held_datagram_run(true);
}

/// A pacer of one and two clients, so some turn's egress passes the pacer's capacity; with `refuse`,
/// each turn's first send is refused for good. Asserts that no turn ends holding a datagram with the
/// pacer empty, and that the case was reached.
fn held_datagram_run(refuse: bool) {
    let mut c = config();
    c.pacer.capacity = 1;
    let (mut core, agent, a) = with_allocation(c);
    let (mut c1, mut c2) = two_clients(&mut core, &agent, a);
    let mut e = Mix(43);
    let (mut past_capacity, mut refused_past_capacity) = (0, 0);
    // At least 300 ms, and on until three turns passed the pacer's capacity (with a refusal, when
    // refusing), within 5 s: on a loaded machine fewer turns see both clients' egress at once.
    let started = Instant::now();
    let reached = |p: u64, r: u64| if refuse { r >= 3 } else { p >= 3 };
    while started.elapsed() < Duration::from_millis(300)
        || (!reached(past_capacity, refused_past_capacity)
            && started.elapsed() < Duration::from_secs(5))
    {
        let (now, unix) = core.clocks().unwrap();
        let before = core.signals().loop_counts;
        c1.step(now);
        c2.step(now);
        if refuse {
            core.io_mut().inject_send_errors([DestError::Unreachable]);
        }
        core.turn(now, unix, &mut e, &agent).unwrap();
        let s = core.signals();
        let past = s.loop_counts.egress_polled - before.egress_polled > 1;
        past_capacity += u64::from(past);
        refused_past_capacity +=
            u64::from(past && s.loop_counts.batches_refused > before.batches_refused);
        assert!(
            !core.holds_egress() || s.pacer_queued >= 1,
            "a turn ended holding egress with the pacer empty: {:?}",
            s.loop_counts
        );
        // Turns 8 ms apart gather both clients' flushes (5 ms each, out of phase) into one turn,
        // so most turns pass the pacer's capacity.
        std::thread::sleep(Duration::from_millis(8));
    }
    // The control: some turn's egress did pass the pacer's capacity (behind a refused batch).
    assert!(
        past_capacity > 0,
        "no turn passed the pacer's capacity: {:?} {:?}",
        core.signals().loop_counts,
        core.shard().signals().session_ends
    );
    if refuse {
        assert!(refused_past_capacity > 0, "no refused batch made room");
    }
    let l = core.signals().loop_counts;
    assert_eq!(l.egress_refused, 0, "{l:?}");
    assert!(l.egress_polled - l.egress_pushed <= 1, "{l:?}");
}

/// Review SE4, CE-1, RT2-1 (fix round 3): each arm of the wake's backoff floor. A past-due shard
/// deadline waits the backoff exactly while egress cannot move: a send refused `WouldBlock`, or a
/// datagram held for the pacer's room after a send that moved nothing (a pacer full by its rate). A
/// datagram held while the last send moved something, and no egress held at all, keep the deadline
/// due at once. A pacer's past-due time waits the backoff only after `WouldBlock`.
#[test]
fn the_wake_waits_the_backoff_exactly_while_egress_cannot_move() {
    use crate::runtime::{Egress, Waits, next_wake};
    let now = Time::from_micros(10_000_000);
    let poll = NonZeroU64::new(50_000).unwrap();
    let backoff = now.checked_add_micros(BLOCKED_BACKOFF_US).unwrap();
    let past = Time::from_micros(9_000_000);
    let at = |shard, pacer, blocked, held, moved| {
        next_wake(
            now,
            poll,
            Waits {
                shard,
                pacer,
                replies: false,
            },
            Egress {
                blocked,
                held,
                moved,
            },
        )
        .unwrap()
    };
    // The shard's past-due flush.
    assert_eq!(
        at(Some(past), None, true, false, false),
        backoff,
        "WouldBlock"
    );
    assert_eq!(
        at(Some(past), None, true, true, true),
        backoff,
        "WouldBlock, held"
    );
    assert_eq!(
        at(Some(past), None, false, true, false),
        backoff,
        "full by its rate"
    );
    assert_eq!(
        at(Some(past), None, false, true, true),
        past,
        "held, room made"
    );
    assert_eq!(
        at(Some(past), None, false, false, true),
        past,
        "nothing held"
    );
    assert_eq!(at(Some(past), None, false, false, false), past, "idle");
    // A deadline beyond the backoff is untouched, stuck or not.
    let later = now.checked_add_micros(5_000).unwrap();
    assert_eq!(at(Some(later), None, true, true, false), later);
    // The pacer's past-due time.
    assert_eq!(
        at(None, Some(past), true, false, false),
        backoff,
        "pacer, WouldBlock"
    );
    assert_eq!(
        at(None, Some(past), false, true, false),
        past,
        "pacer, held"
    );
    // Nothing due: poll_us.
    assert_eq!(
        at(None, None, false, false, false),
        now.checked_add_micros(50_000).unwrap()
    );
}

/// Review RT2-2, AG2-1, RL2-1 (fix round 3): a core runs once. Once its `run` has returned, a second
/// `run`, a `turn` and `shard_mut` are refused `Stopped` and change nothing: no turn, and no agent
/// record made for a shard no core runs.
#[test]
fn a_core_whose_run_returned_is_refused_stopped() {
    let (mut core, agent, a) = with_allocation(config());
    let stop = AtomicBool::new(true);
    run(&mut core, &mut Mix(45), &agent, &stop).unwrap();
    assert!(core.stopped());
    let turns = core.signals().loop_counts.turns;
    // A second run with the stop flag still set is refused too, before it builds anything (review
    // RUN3-1): without the check it would return Ok without turning.
    let stop_set = AtomicBool::new(true);
    assert_eq!(
        run(&mut core, &mut Mix(49), &agent, &stop_set).err(),
        Some(RuntimeError::Stopped)
    );
    // A second run is refused at once; were it not, the stop below would end it after 200 ms with Ok,
    // and the test fails rather than hangs.
    let stop = AtomicBool::new(false);
    let again = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            stop.store(true, Ordering::Release);
        });
        run(&mut core, &mut Mix(46), &agent, &stop)
    });
    assert_eq!(again.err(), Some(RuntimeError::Stopped));
    let (now, unix) = core.clocks().unwrap();
    assert_eq!(
        core.turn(now, unix, &mut Mix(47), &agent).err(),
        Some(RuntimeError::Stopped)
    );
    assert_eq!(core.shard_mut().err(), Some(RuntimeError::Stopped));
    assert_eq!(
        core.signals().loop_counts.turns,
        turns,
        "a stopped core turned"
    );
    // The first run retired the record; nothing brought it back.
    let a_ = agent.lock().unwrap();
    assert_eq!(a_.identities_issued(&a), None);
    assert_eq!(a_.counts().retired, 1);
}

/// Review AG2-3 (fix round 3): `run`'s error exit closes the mailbox and retires the core's records,
/// as its stop does. A turn fails fatally: `run` returns that error, a command queued before it reads
/// `CoreGone`, and the agent holds no record of the core's allocation.
#[test]
fn run_closes_the_mailbox_and_retires_the_records_on_its_error_exit() {
    let (mut core, agent, a) = with_allocation(config());
    let queued = core.handle().heartbeat(a).unwrap();
    core.fail_next_turn(RuntimeError::Clock);
    let stop = AtomicBool::new(false);
    assert_eq!(
        run(&mut core, &mut Mix(48), &agent, &stop).err(),
        Some(RuntimeError::Clock)
    );
    assert_eq!(
        answer_within(&queued, Duration::from_secs(5)).err(),
        Some(CommandError::CoreGone)
    );
    assert!(core.stopped());
    let a_ = agent.lock().unwrap();
    assert_eq!(
        a_.identities_issued(&a),
        None,
        "the record outlived the run"
    );
    assert_eq!(a_.counts().retired, 1);
}
