//! The runtime glue (docs/m2/CONTRACTS.md C19 › The runtime): one core's sockets (netcore-io's
//! [`PacedPair`], C18) feeding its shard, on a tokio current-thread runtime. The shard is sans-IO;
//! this is the only code here that reads a clock or a socket.
//!
//! - **One core, one loop.** [`Core::turn`] receives what the sockets hold, runs the shard's timers
//!   and the agent's, moves the shard's egress into the pacer and sends what is due. [`run`] repeats
//!   it on a tokio current-thread runtime, sleeping until the next deadline. A process runs one per
//!   core, each on its own thread with its own shard (the shard is `!Send`), so nothing is shared
//!   but the agent ([`SharedAgent`]).
//! - **Nothing read is discarded** (review SE1, PE5, CE9). Each datagram a poll delivers goes to the
//!   shard inside the poll's sink, so no inbox can be smaller than a poll (Linux's is up to 2 × 32
//!   buffers of GRO segments). A handshake reply waits in a bounded queue, sent after each poll;
//!   one refused `WouldBlock` or `GsoDisabled` stays queued and is sent at the next poll (C18).
//! - **The waiting model** (M2-WP18's handoff; review PE2, PE6, SE4, CE7, PE3). netcore-io lends no
//!   socket, so no readiness handle can bypass its checks: the loop waits on time, until the
//!   earliest of the shard's deadline, the pacer's next due datagram and `poll_us` after the turn's
//!   start, measured when it goes to sleep. A turn that stopped at its poll cap with datagrams still
//!   queued turns again at once. A datagram held for the pacer's room goes in the same turn as soon
//!   as a send makes room, by sending a batch or refusing one for good ([`EGRESS_ROUNDS`]; review
//!   RT2-1, RUN3-2). While egress cannot move (a send refused `WouldBlock`, or a datagram held after
//!   a send that made no room) the shard's deadline is no earlier than [`BLOCKED_BACKOFF_US`] after
//!   the turn's start, and after `WouldBlock` the pacer's due time is floored there too (review SE4,
//!   CE-1, DOC3-3): a past-due flush would otherwise turn the loop at once, so a full send buffer
//!   cannot spin it. tokio's
//!   timer rounds every deadline up to its next millisecond, and the OS may park longer (Windows'
//!   timer ticks at about 15.6 ms), so a datagram waits up to `poll_us` plus that rounding before it
//!   is read, and a deadline is met within that rounding. Nothing here promises finer; `poll_us`
//!   below 1 ms is refused.
//! - **The control plane** (review CE1). A running core's shard is reachable only from its own
//!   thread, so allocate, release, issue, record-lost and heartbeat reach it through the core's
//!   bounded mailbox ([`CoreHandle`]), drained once per turn under one lock of the agent. When
//!   [`run`] returns, by stop or by error, the mailbox closes for good: a command queued and not
//!   answered, and every later one, is [`CommandError::CoreGone`] (review CE-2). The agent's
//!   timer ([`AllocAgent::on_timer`]: rotation, key delivery, lost allocations' release, ended
//!   sessions' records) runs from the turn.
//! - **The agent's lock** (review CE17) is taken only when the turn has something for it: a
//!   command, an epoch end or a `keyId` this shard has not taken (both read from atomics the
//!   agent publishes as each lock is released), a session the shard ended, or the once-a-second
//!   sweep of lost allocations. An idle core does not touch it between sweeps.
//! - **Errors** (review CE4). A refused entropy draw (C7v2's `Entropy`: the datagram counts as never
//!   received) and a refused rotation are counted and the turn goes on; the rotation is tried again
//!   at the next turn. A backward or overflowing clock, an undrained endpoint and a refused key
//!   delivery end the run, typed.
//! - **Signals are polled** ([`Core::signals`]): the shard's, the driver's receive drops and send
//!   refusals by kind, the buffer sizes the OS applied, and the loop's own counts.
//! - **ECN** (M2-WP18's handoff): a GRO-coalesced receive whose codepoint netcore-io could not
//!   read reaches the shard as Not-ECT, which the connection layer counts nowhere; netcore-io
//!   counts it `ecn_unknown`.
//! - **Not pinned.** C19 asks for a runtime per core, pinned; pinning a thread to a core needs an
//!   OS call `std` does not offer, so a dependency or `unsafe`, neither of which this package may
//!   add. The thread per core is unpinned (the seat's ruling: revisit with measurement at
//!   M2-WP24 B).
//! - **Entropy** comes from the caller: the binary that ships supplies the OS's.

use core::fmt;
use core::num::{NonZeroU64, NonZeroUsize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netcore_base::ErrorCode;
use netcore_io::{
    CoreAddrs, DestCounters, DestError, Family, Outgoing, PacedPair, PacerConfig, PacerError,
    RECV_BUFFER_LEN, RecvBuffers, RecvCounters, SocketPair, StartError,
};
use netcore_proto::conn::ConnError;
use netcore_proto::conn::v2::TransmitV2;
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::token::v2::ClientTokenEntryV2;
use netcore_proto::wire::MAX_DATAGRAM;
use netcore_proto::wire::v2::{Addr, AddrSet};
use netcore_proto::{Entropy, SendBudget, Time, UnixMs};

use crate::alloc_agent::{AllocAgent, AllocationError, AllocationRequest};
use crate::config::{ConfigError, ShardConfig};
use crate::shard::{Hosting, Shard, ShardError};
use crate::signals::Signals;

/// The shortest `poll_us`: tokio's timer resolution, 1 ms. A shorter one would promise a wait the
/// timer cannot keep.
pub const POLL_US_MIN: u64 = 1_000;
/// The longest `poll_us`: 1 s. The endpoint's housekeeping wakes the loop at least once a second
/// whatever the configuration, so a longer one changes nothing.
pub const POLL_US_MAX: u64 = 1_000_000;
/// After a send refused `WouldBlock`, the loop waits this long before it tries again, instead of
/// waking at once for the batch still due (review SE4): one tick of tokio's timer.
pub const BLOCKED_BACKOFF_US: u64 = 1_000;
/// The most polls of both sockets one turn makes; a turn that stops here with datagrams still
/// queued turns again at once, after its timers and egress have had their share.
pub const POLLS_PER_TURN: usize = 64;
/// The most rounds of egress and sends one turn makes while a send keeps making room for a held
/// datagram (review RT2-1): each moves up to the pacer's capacity.
pub const EGRESS_ROUNDS: usize = 64;
/// The most handshake replies waiting to be sent. A reply past it is dropped and counted
/// (`replies_dropped`): the client resends its request, as for a reply lost on the path.
pub const REPLIES_HELD: usize = 1_024;
/// The most commands a core's mailbox holds; a command past it is refused [`CommandError::Full`].
pub const MAILBOX_CAPACITY: usize = 256;
/// How often a core sweeps the agent for its lost allocations past the token lifetime.
pub const AGENT_SWEEP_US: u64 = 1_000_000;
/// The largest receive or send buffer a core may ask for: `c_int::MAX`, since the OS takes the size
/// as a C `int` (review CE-4: socket2 casts with `as`, so a larger request would wrap to the OS's
/// smallest buffer).
pub const MAX_BUFFER_BYTES: usize = 0x7FFF_FFFF;
/// The receive buffer the runtime asks for unless configured otherwise: 1 MiB, room for many
/// 64 KiB datagrams queued at once (Windows' default of 64 KiB drops one queued behind another).
pub const DEFAULT_RECV_BUFFER_BYTES: usize = 1 << 20;
/// The send buffer per client the runtime asks for unless configured otherwise: one flush's worth
/// for a client, a State or Snapshot of up to 8 full datagrams (SPEC §4.7's driver contract sizes
/// `SO_SNDBUF` from the per-core client count).
pub const DEFAULT_SEND_BUFFER_BYTES_PER_CLIENT: usize = 8 * MAX_DATAGRAM;

/// A runtime failure (C19; codes `0x4700..=0x47FF`). `0x4705` (an agent timer's refusal, fatal
/// before fix round 1) is retired, never reused: a refused rotation is counted and retried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// The shard's own refusal: a backward clock, a time overflow, the endpoint's (an entropy
    /// refusal excepted, which is counted), a refused key delivery.
    Shard(ShardError),
    /// The pacer refused a commit: a backward clock or an overflow.
    Pacer(PacerError),
    /// The system clock is before the Unix epoch, or past what a `UnixMs` or an `Instant` holds.
    Clock,
    /// tokio could not build the core's runtime.
    Runtime,
    /// The core's [`run`] has returned (review RT2-2, AG2-1, RL2-1): a core runs once. Its mailbox is
    /// closed and the agent has retired its records, so neither [`run`] nor [`Core::turn`] drives it
    /// again; it can only be read and dropped, its sessions with it.
    Stopped,
    /// The agent's lock was poisoned: a panic in the agent's own code while another core held it.
    /// Every sim or game call the shard makes under the lock runs inside an unwind boundary: each
    /// catalogue entry's `simId` (read once at start and kept, so allocation's lookup runs none),
    /// sizing the largest session at start, sizing and building at allocation, the session's reads
    /// for admission, a session's `Drop` when a release ends it, and the catalogue's `Drop` on a
    /// refused start (fix rounds 1 to 3, F, FH-3, AG2-2).
    AgentPoisoned,
}

impl ErrorCode for RuntimeError {
    fn code(&self) -> u16 {
        match self {
            Self::Shard(_) => 0x4700,
            Self::Pacer(_) => 0x4701,
            Self::Clock => 0x4702,
            Self::Runtime => 0x4703,
            Self::AgentPoisoned => 0x4704,
            Self::Stopped => 0x4706,
        }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shard(_) => "the shard refused a call",
            Self::Pacer(_) => "the pacer refused a commit",
            Self::Clock => "the system clock is outside what the core's clocks hold",
            Self::Runtime => "tokio could not build the core's runtime",
            Self::AgentPoisoned => "the allocation agent's lock was poisoned",
            Self::Stopped => "the core's run has returned, and a core runs once",
        })
    }
}

impl std::error::Error for RuntimeError {}

/// A command a running core did not answer (C19; codes `0x4710..=0x471F`, inside the runtime's
/// range).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// The core's mailbox is full ([`MAILBOX_CAPACITY`]): nothing was queued.
    Full,
    /// The core has stopped: its mailbox, or the command, was dropped unanswered.
    CoreGone,
    /// The agent's answer.
    Agent(AllocationError),
}

impl ErrorCode for CommandError {
    fn code(&self) -> u16 {
        match self {
            Self::Full => 0x4710,
            Self::CoreGone => 0x4711,
            Self::Agent(_) => 0x4712,
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "the core's mailbox is full",
            Self::CoreGone => "the core has stopped",
            Self::Agent(_) => "the allocation agent refused",
        })
    }
}

impl std::error::Error for CommandError {}

/// One core's configuration.
#[derive(Clone, Debug)]
pub struct CoreConfig {
    /// What the core binds (C18): its address set's addresses, its port.
    pub addrs: CoreAddrs,
    /// The shard's; its listener's address set is replaced by the one the sockets bound.
    pub shard: ShardConfig,
    /// The pacer's flush interval and capacity. An interval under 1 ms is spread within tokio's
    /// timer resolution: datagrams due inside one millisecond leave together.
    pub pacer: PacerConfig,
    /// What each socket's receive buffer is sized to (`SO_RCVBUF`; the OS may cap it): at least
    /// 64 KiB (handshake.md §1.1).
    pub recv_buffer_bytes: NonZeroUsize,
    /// What each socket's send buffer is sized to per client the shard admits
    /// (`policy.max_connections`; SPEC §4.7's driver contract), at least 64 KiB in all.
    pub send_buffer_bytes_per_client: NonZeroUsize,
    /// The longest a loop sleeps before polling the sockets again: [`POLL_US_MIN`] to
    /// [`POLL_US_MAX`].
    pub poll_us: NonZeroU64,
}

/// The buffer sizes a core asked for and what the OS applied (`SO_RCVBUF`, `SO_SNDBUF`; review
/// PE11, CE2): an OS cap below the request is reported here, never silent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BufferSizes {
    /// The receive buffer asked for.
    pub recv_asked: usize,
    /// The send buffer asked for: the per-client size × `policy.max_connections`.
    pub send_asked: usize,
    /// The IPv4 socket's receive buffer as the OS reports it (Linux reports twice what it applied, its
    /// bookkeeping figure); `None` without one.
    pub recv_v4: Option<usize>,
    /// The IPv6 socket's.
    pub recv_v6: Option<usize>,
    /// The IPv4 socket's send buffer as the OS reports it.
    pub send_v4: Option<usize>,
    /// The IPv6 socket's.
    pub send_v6: Option<usize>,
    /// Whether any socket's buffer is below what was asked: on Linux, half the reported figure, which
    /// is what it applied (it caps at `rmem_max` and `wmem_max`; review CE-3).
    pub capped: bool,
}

/// A core's sockets, bound, before its shard exists: the agent's registry needs the address set
/// they bound (an ephemeral port is known only now).
#[derive(Debug)]
pub struct Bound {
    io: PacedPair,
    config: CoreConfig,
    buffers: BufferSizes,
}

impl Bound {
    /// Binds the core's sockets and sizes their receive and send buffers, reading back what the OS
    /// applied.
    ///
    /// # Errors
    /// [`ConfigError::OutOfDomain`] for a `poll_us` outside [`POLL_US_MIN`]..=[`POLL_US_MAX`], or a
    /// receive or send buffer under 64 KiB or over [`MAX_BUFFER_BYTES`];
    /// [`ConfigError::Listener`] for the sockets' refusal (a buffer's is `StartError::Buffer`),
    /// [`ConfigError::Pacer`] for the pacer's.
    pub fn bind(config: CoreConfig) -> Result<Self, ConfigError> {
        if !(POLL_US_MIN..=POLL_US_MAX).contains(&config.poll_us.get())
            || !(RECV_BUFFER_LEN..=MAX_BUFFER_BYTES).contains(&config.recv_buffer_bytes.get())
        {
            return Err(ConfigError::OutOfDomain);
        }
        let clients = usize::try_from(config.shard.listener.policy.max_connections)
            .map_err(|_| ConfigError::OutOfDomain)?;
        let send = config
            .send_buffer_bytes_per_client
            .get()
            .checked_mul(clients)
            .and_then(NonZeroUsize::new)
            .filter(|n| (RECV_BUFFER_LEN..=MAX_BUFFER_BYTES).contains(&n.get()))
            .ok_or(ConfigError::OutOfDomain)?;
        let pair = SocketPair::start(&config.addrs).map_err(ConfigError::Listener)?;
        pair.size_recv_buffers(config.recv_buffer_bytes)
            .map_err(ConfigError::Listener)?;
        pair.size_send_buffers(send)
            .map_err(ConfigError::Listener)?;
        let buffers = read_buffers(&pair, config.recv_buffer_bytes.get(), send.get())
            .map_err(ConfigError::Listener)?;
        let io = PacedPair::new(pair, config.pacer).map_err(ConfigError::Pacer)?;
        Ok(Self {
            io,
            config,
            buffers,
        })
    }

    /// The address set the sockets bound: what the core's tokens name.
    #[must_use]
    pub const fn addr_set(&self) -> AddrSet {
        self.io.pair().addr_set()
    }

    /// The buffer sizes asked for and applied.
    #[must_use]
    pub const fn buffers(&self) -> BufferSizes {
        self.buffers
    }

    /// The core, its shard built on the bound address set, with the agent's keys.
    ///
    /// # Errors
    /// [`Shard::new`]'s; [`ConfigError::AgentPoisoned`] if the agent's lock is poisoned.
    pub fn into_core<E: Entropy + ?Sized, P: Entropy + ?Sized>(
        self,
        catalogue: Vec<Hosting>,
        agent: &SharedAgent,
        protocol: &mut E,
        policy_entropy: &mut P,
    ) -> Result<Core, ConfigError> {
        let Self {
            io,
            config,
            buffers,
        } = self;
        let mut shard_config = config.shard;
        shard_config.listener.addr_set = io.pair().addr_set();
        let started = Instant::now();
        let shard = {
            let a = agent.lock().map_err(|_| ConfigError::AgentPoisoned)?;
            Shard::new(
                shard_config,
                catalogue,
                &a,
                protocol,
                policy_entropy,
                Time::ZERO,
            )?
        };
        let (handle, mailbox) = mpsc::sync_channel(MAILBOX_CAPACITY);
        Ok(Core {
            io,
            shard,
            bufs: Box::new(RecvBuffers::new()),
            scratch: vec![0; MAX_DATAGRAM],
            reply: vec![0; MAX_DATAGRAM],
            replies: VecDeque::new(),
            out: vec![0; MAX_DATAGRAM],
            held: None,
            polls_per_turn: POLLS_PER_TURN,
            #[cfg(test)]
            slow_turn: Duration::ZERO,
            #[cfg(test)]
            fail_next: None,
            poll_us: config.poll_us,
            started,
            buffers,
            mailbox: Some(mailbox),
            handle,
            seen_ends: 0,
            next_sweep: Time::ZERO,
            counts: LoopCounts::default(),
        })
    }
}

/// What the OS applied to each socket's buffers.
fn read_buffers(
    pair: &SocketPair,
    recv_asked: usize,
    send_asked: usize,
) -> Result<BufferSizes, StartError> {
    let mut b = BufferSizes {
        recv_asked,
        send_asked,
        recv_v4: pair.recv_buffer_bytes(Family::V4)?,
        recv_v6: pair.recv_buffer_bytes(Family::V6)?,
        send_v4: pair.send_buffer_bytes(Family::V4)?,
        send_v6: pair.send_buffer_bytes(Family::V6)?,
        capped: false,
    };
    b.capped = [b.recv_v4, b.recv_v6]
        .into_iter()
        .flatten()
        .any(|n| applied(n) < recv_asked)
        || [b.send_v4, b.send_v6]
            .into_iter()
            .flatten()
            .any(|n| applied(n) < send_asked);
    Ok(b)
}

/// What the OS applied, from what it reports: Linux reports twice the buffer it applied (its
/// bookkeeping overhead), so a request between the cap and twice it would read as met (review CE-3).
const fn applied(reported: usize) -> usize {
    if cfg!(target_os = "linux") {
        reported / 2
    } else {
        reported
    }
}

/// The allocation agent every core shares (C19), behind its lock, with what each core's turn reads
/// without the lock (review CE17): the epoch's end and the `keyId`, republished as each lock is
/// released.
#[derive(Debug)]
pub struct SharedAgent {
    agent: Mutex<AllocAgent>,
    epoch_end_ms: AtomicU64,
    key_id: AtomicU32,
}

impl SharedAgent {
    /// The agent, shared.
    #[must_use]
    pub fn new(agent: AllocAgent) -> Self {
        let epoch_end_ms = AtomicU64::new(agent.epoch_end().as_millis());
        let key_id = AtomicU32::new(agent.key_id());
        Self {
            agent: Mutex::new(agent),
            epoch_end_ms,
            key_id,
        }
    }

    /// The agent, locked; what the turns read is republished when the guard is dropped.
    ///
    /// # Errors
    /// [`RuntimeError::AgentPoisoned`].
    pub fn lock(&self) -> Result<AgentGuard<'_>, RuntimeError> {
        let guard = self.agent.lock().map_err(|_| RuntimeError::AgentPoisoned)?;
        Ok(AgentGuard {
            guard,
            shared: self,
        })
    }

    /// The current epoch's end, as last published.
    #[must_use]
    pub fn epoch_end(&self) -> UnixMs {
        UnixMs::from_millis(self.epoch_end_ms.load(Ordering::Acquire))
    }

    /// The current `keyId`, as last published.
    #[must_use]
    pub fn key_id(&self) -> u32 {
        self.key_id.load(Ordering::Acquire)
    }

    /// The agent.
    ///
    /// # Errors
    /// [`RuntimeError::AgentPoisoned`].
    pub fn into_inner(self) -> Result<AllocAgent, RuntimeError> {
        self.agent
            .into_inner()
            .map_err(|_| RuntimeError::AgentPoisoned)
    }
}

/// The agent, locked ([`SharedAgent::lock`]).
#[derive(Debug)]
pub struct AgentGuard<'a> {
    guard: MutexGuard<'a, AllocAgent>,
    shared: &'a SharedAgent,
}

impl core::ops::Deref for AgentGuard<'_> {
    type Target = AllocAgent;

    fn deref(&self) -> &AllocAgent {
        &self.guard
    }
}

impl core::ops::DerefMut for AgentGuard<'_> {
    fn deref_mut(&mut self) -> &mut AllocAgent {
        &mut self.guard
    }
}

impl Drop for AgentGuard<'_> {
    fn drop(&mut self) {
        self.shared
            .epoch_end_ms
            .store(self.guard.epoch_end().as_millis(), Ordering::Release);
        self.shared
            .key_id
            .store(self.guard.key_id(), Ordering::Release);
    }
}

/// A command for a running core's agent calls (review CE1).
enum Command {
    Allocate {
        request: AllocationRequest,
        reply: SyncSender<Result<AllocationId, AllocationError>>,
    },
    Release {
        allocation: AllocationId,
        reply: SyncSender<Result<(), AllocationError>>,
    },
    Issue {
        allocation: AllocationId,
        identity: PlayerId,
        user_data: Vec<u8>,
        expires_at: u32,
        reply: SyncSender<Result<Box<ClientTokenEntryV2>, AllocationError>>,
    },
    RecordLost {
        allocation: AllocationId,
        reply: SyncSender<Result<(), AllocationError>>,
    },
    Heartbeat {
        allocation: AllocationId,
        reply: SyncSender<Result<(), AllocationError>>,
    },
}

/// A handle on a core's mailbox (review CE1): the agent's calls for its shard, answered at the
/// core's next turn. `Send` and `Clone`, so any thread may hold one.
#[derive(Clone, Debug)]
pub struct CoreHandle {
    tx: SyncSender<Command>,
}

/// A command's answer, at the core's next turn.
#[derive(Debug)]
pub struct Pending<T> {
    rx: Receiver<Result<T, AllocationError>>,
}

impl<T> Pending<T> {
    /// Blocks until the core answers, or until its [`run`] returns (then [`CommandError::CoreGone`]).
    /// Never call it on the core's own thread: the core answers only between turns.
    ///
    /// # Errors
    /// [`CommandError::Agent`] with the agent's refusal; [`CommandError::CoreGone`].
    pub fn wait(self) -> Result<T, CommandError> {
        match self.rx.recv() {
            Ok(r) => r.map_err(CommandError::Agent),
            Err(_) => Err(CommandError::CoreGone),
        }
    }

    /// The answer, if the core has given it.
    pub fn try_take(&self) -> Option<Result<T, CommandError>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r.map_err(CommandError::Agent)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(CommandError::CoreGone)),
        }
    }
}

impl CoreHandle {
    fn submit<T>(
        &self,
        make: impl FnOnce(SyncSender<Result<T, AllocationError>>) -> Command,
    ) -> Result<Pending<T>, CommandError> {
        let (reply, rx) = mpsc::sync_channel(1);
        match self.tx.try_send(make(reply)) {
            Ok(()) => Ok(Pending { rx }),
            Err(TrySendError::Full(_)) => Err(CommandError::Full),
            Err(TrySendError::Disconnected(_)) => Err(CommandError::CoreGone),
        }
    }

    /// `AllocAgent::allocate` on this core's shard.
    ///
    /// # Errors
    /// [`CommandError::Full`], [`CommandError::CoreGone`]; nothing was queued.
    pub fn allocate(
        &self,
        request: AllocationRequest,
    ) -> Result<Pending<AllocationId>, CommandError> {
        self.submit(|reply| Command::Allocate { request, reply })
    }

    /// `AllocAgent::release` on this core's shard.
    ///
    /// # Errors
    /// As [`CoreHandle::allocate`].
    pub fn release(&self, allocation: AllocationId) -> Result<Pending<()>, CommandError> {
        self.submit(|reply| Command::Release { allocation, reply })
    }

    /// `AllocAgent::issue` for an allocation this core hosts, at the core's Unix time.
    ///
    /// # Errors
    /// As [`CoreHandle::allocate`].
    pub fn issue(
        &self,
        allocation: AllocationId,
        identity: PlayerId,
        user_data: Vec<u8>,
        expires_at: u32,
    ) -> Result<Pending<Box<ClientTokenEntryV2>>, CommandError> {
        self.submit(|reply| Command::Issue {
            allocation,
            identity,
            user_data,
            expires_at,
            reply,
        })
    }

    /// `AllocAgent::record_lost` for an allocation this core hosts, at the core's Unix time.
    ///
    /// # Errors
    /// As [`CoreHandle::allocate`].
    pub fn record_lost(&self, allocation: AllocationId) -> Result<Pending<()>, CommandError> {
        self.submit(|reply| Command::RecordLost { allocation, reply })
    }

    /// `AllocAgent::heartbeat` for an allocation this core hosts.
    ///
    /// # Errors
    /// As [`CoreHandle::allocate`].
    pub fn heartbeat(&self, allocation: AllocationId) -> Result<Pending<()>, CommandError> {
        self.submit(|reply| Command::Heartbeat { allocation, reply })
    }
}

/// The loop's own counts, each modulo 2⁶⁴.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoopCounts {
    /// Turns run.
    pub turns: u64,
    /// Datagrams handed to the shard.
    pub received: u64,
    /// The most datagrams one poll of both sockets handed the shard: every segment of every GRO
    /// buffer a poll read, none held back (review SE1, PE5).
    pub most_per_poll: u64,
    /// Received segments longer than the shard's buffer, dropped: netcore-io delivers none past
    /// `MAX_DATAGRAM`, so this stays 0.
    pub oversize: u64,
    /// Turns that stopped at [`POLLS_PER_TURN`] with datagrams still queued, and turned again at
    /// once.
    pub polls_capped: u64,
    /// Handshake replies sent.
    pub replies_sent: u64,
    /// Handshake reply sends refused `WouldBlock` (or `GsoDisabled`): the reply waits for the next
    /// poll (C18).
    pub replies_blocked: u64,
    /// Handshake replies the driver refused for good (counted there by kind too).
    pub replies_refused: u64,
    /// Handshake replies dropped because [`REPLIES_HELD`] were already waiting.
    pub replies_dropped: u64,
    /// Datagrams the shard's egress produced.
    pub egress_polled: u64,
    /// Datagrams queued into the pacer.
    pub egress_pushed: u64,
    /// Datagrams the pacer refused to queue for good (`Source`, `Family`, `TooLarge`, `Empty`).
    pub egress_refused: u64,
    /// Turns that ended holding a datagram of egress the pacer had no room for (`Full`), after the
    /// turn's sends made what room they could: it waits in the core, sealed, and goes first at the
    /// next turn with room.
    pub pacer_full: u64,
    /// Batches sent through the pacer.
    pub batches_sent: u64,
    /// Batches the driver refused for good, removed from the pacer.
    pub batches_refused: u64,
    /// Turns whose paced sends would block: what was due waits [`BLOCKED_BACKOFF_US`].
    pub blocked: u64,
    /// Shard calls the entropy source refused (C7v2 `Entropy`): counted, the turn goes on.
    pub entropy_refused: u64,
    /// Rotations the agent's timer found due and the entropy source refused: retried next turn.
    pub rotation_refused: u64,
    /// Turns that took the agent's lock.
    pub agent_locks: u64,
    /// Commands answered from the mailbox.
    pub commands: u64,
    /// Answers nobody was waiting for (the [`Pending`] was dropped).
    pub answers_unclaimed: u64,
}

/// One core's polled signals (C19 › Signals): the shard's, the driver's and the loop's.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreSignals {
    /// The shard's.
    pub shard: Signals,
    /// The driver's receive drops by reason, and deliveries.
    pub recv: RecvCounters,
    /// The driver's send refusals by kind, and sends.
    pub dest: DestCounters,
    /// The buffer sizes asked for and applied.
    pub buffers: BufferSizes,
    /// Datagrams waiting in the pacer.
    pub pacer_queued: u64,
    /// The loop's.
    pub loop_counts: LoopCounts,
}

/// A handshake reply waiting to be sent.
#[derive(Debug)]
struct HeldReply {
    source: Option<Addr>,
    destination: Addr,
    bytes: Vec<u8>,
}

/// One core: its sockets, its pacer and its shard.
#[derive(Debug)]
pub struct Core {
    io: PacedPair,
    shard: Shard,
    bufs: Box<RecvBuffers>,
    /// A received datagram, copied out of the receive buffers for the shard to open in place.
    scratch: Vec<u8>,
    /// The shard's handshake reply.
    reply: Vec<u8>,
    replies: VecDeque<HeldReply>,
    /// The shard's egress; while `held` is set, the datagram the pacer had no room for.
    out: Vec<u8>,
    held: Option<TransmitV2>,
    /// [`POLLS_PER_TURN`]; a test lowers it to reach the cap with few datagrams.
    polls_per_turn: usize,
    /// Test only: each turn first sleeps this long, a turn made slow.
    #[cfg(test)]
    slow_turn: Duration,
    /// Test only: the next turn fails with this.
    #[cfg(test)]
    fail_next: Option<RuntimeError>,
    poll_us: NonZeroU64,
    started: Instant,
    buffers: BufferSizes,
    /// `None` once [`run`] has returned: dropping the receiver drops every queued command unanswered
    /// and refuses every later send, so each waiter reads [`CommandError::CoreGone`] (review CE-2).
    mailbox: Option<Receiver<Command>>,
    handle: SyncSender<Command>,
    /// The shard's `sessions_ended` when the agent's timer last ran.
    seen_ends: u64,
    /// When the agent's sweep of lost allocations is next due.
    next_sweep: Time,
    counts: LoopCounts,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allocate { .. } => "Allocate",
            Self::Release { .. } => "Release",
            Self::Issue { .. } => "Issue",
            Self::RecordLost { .. } => "RecordLost",
            Self::Heartbeat { .. } => "Heartbeat",
        })
    }
}

impl Core {
    /// The shard.
    #[must_use]
    pub const fn shard(&self) -> &Shard {
        &self.shard
    }

    /// The shard, for the agent's calls before the core runs.
    ///
    /// # Errors
    /// [`RuntimeError::Stopped`] once the core's [`run`] has returned: the agent has retired its
    /// records, so a call through it would record an allocation no running core hosts.
    pub fn shard_mut(&mut self) -> Result<&mut Shard, RuntimeError> {
        if self.stopped() {
            return Err(RuntimeError::Stopped);
        }
        Ok(&mut self.shard)
    }

    /// Whether the core's [`run`] has returned.
    #[must_use]
    pub const fn stopped(&self) -> bool {
        self.mailbox.is_none()
    }

    /// Makes the next turn fail with `e`, for a test of `run`'s error exit (review AG2-3).
    #[cfg(test)]
    pub(crate) const fn fail_next_turn(&mut self, e: RuntimeError) {
        self.fail_next = Some(e);
    }

    /// A handle on the core's mailbox: the agent's calls for this core while it runs.
    #[must_use]
    pub fn handle(&self) -> CoreHandle {
        CoreHandle {
            tx: self.handle.clone(),
        }
    }

    /// Makes every turn take at least `d`, for a test of where the loop wakes.
    #[cfg(test)]
    pub(crate) const fn set_slow_turn(&mut self, d: Duration) {
        self.slow_turn = d;
    }

    /// Lowers the poll cap, for a test to reach it with few datagrams.
    #[cfg(test)]
    pub(crate) const fn set_polls_per_turn(&mut self, n: usize) {
        self.polls_per_turn = n;
    }

    /// Whether a datagram of egress waits for the pacer's room.
    #[cfg(test)]
    pub(crate) const fn holds_egress(&self) -> bool {
        self.held.is_some()
    }

    /// The pair, for a test to inject send refusals.
    #[cfg(test)]
    pub(crate) const fn io_mut(&mut self) -> &mut PacedPair {
        &mut self.io
    }

    /// The core's signals.
    #[must_use]
    pub fn signals(&self) -> CoreSignals {
        CoreSignals {
            shard: self.shard.signals(),
            recv: self.io.pair().recv_counters().clone(),
            dest: self.io.pair().dest_counters().clone(),
            buffers: self.buffers,
            pacer_queued: self.io.queued() as u64,
            loop_counts: self.counts,
        }
    }

    /// The core's clocks now: monotonic since it started, and Unix time.
    ///
    /// # Errors
    /// [`RuntimeError::Clock`].
    pub fn clocks(&self) -> Result<(Time, UnixMs), RuntimeError> {
        let mono =
            u64::try_from(self.started.elapsed().as_micros()).map_err(|_| RuntimeError::Clock)?;
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::Clock)?;
        let ms = u64::try_from(unix.as_millis()).map_err(|_| RuntimeError::Clock)?;
        Ok((Time::from_micros(mono), UnixMs::from_millis(ms)))
    }

    /// The instant the core's monotonic `at` falls on.
    ///
    /// # Errors
    /// [`RuntimeError::Clock`] past what an `Instant` holds.
    pub fn instant_at(&self, at: Time) -> Result<Instant, RuntimeError> {
        self.started
            .checked_add(Duration::from_micros(at.as_micros()))
            .ok_or(RuntimeError::Clock)
    }

    /// One turn at `now`: receive what the sockets hold, run the shard's timers and the agent's,
    /// queue the shard's egress and send what is due. Returns when the next turn is due: `now`
    /// itself when this one stopped at its poll cap.
    ///
    /// # Errors
    /// [`RuntimeError::Shard`] or [`RuntimeError::Pacer`] for a clock that went backward or
    /// overflowed, an undrained endpoint or a refused key delivery; [`RuntimeError::AgentPoisoned`];
    /// [`RuntimeError::Stopped`] once the core's [`run`] has returned, which changes nothing.
    pub fn turn<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
        agent: &SharedAgent,
    ) -> Result<Time, RuntimeError> {
        if self.stopped() {
            return Err(RuntimeError::Stopped);
        }
        #[cfg(test)]
        if let Some(e) = self.fail_next.take() {
            return Err(e);
        }
        self.counts.turns = self.counts.turns.wrapping_add(1);
        #[cfg(test)]
        std::thread::sleep(self.slow_turn);
        let capped = self.receive(now, unix, protocol)?;
        if self.shard.poll_timeout().is_some_and(|d| d <= now) {
            let out = self.shard.handle_timeout(now, unix, protocol);
            tolerate(out, &mut self.counts)?;
        }
        self.agent_turn(now, unix, protocol, agent)?;
        self.egress(now, protocol)?;
        let mut sent = self.send_due(now)?;
        // A datagram held for the pacer's room goes as soon as a send made room, within the turn
        // (review RT2-1): egress again while the last send moved something and nothing would block.
        let mut rounds = 1_usize;
        while self.held.is_some()
            && !sent.blocked
            && Self::made_room(&sent)
            && rounds < EGRESS_ROUNDS
        {
            self.egress(now, protocol)?;
            sent = self.send_due(now)?;
            rounds = rounds.wrapping_add(1);
        }
        if sent.blocked {
            self.counts.blocked = self.counts.blocked.wrapping_add(1);
        }
        if self.held.is_some() {
            self.counts.pacer_full = self.counts.pacer_full.wrapping_add(1);
        }
        if capped {
            return Ok(now);
        }
        next_wake(
            now,
            self.poll_us,
            Waits {
                shard: self.shard.poll_timeout(),
                pacer: self.io.next_due(),
                replies: !self.replies.is_empty(),
            },
            Egress {
                blocked: sent.blocked,
                held: self.held.is_some(),
                moved: Self::made_room(&sent),
            },
        )
    }

    /// Whether a send round made room in the pacer: a batch sent, or one refused for good and so removed
    /// (review RUN3-2).
    const fn made_room(sent: &netcore_io::SendDue) -> bool {
        sent.sent > 0 || sent.refused > 0
    }

    /// Sends what the pacer has due, counted.
    fn send_due(&mut self, now: Time) -> Result<netcore_io::SendDue, RuntimeError> {
        let sent = self.io.send_due(now).map_err(RuntimeError::Pacer)?;
        self.counts.batches_sent = self.counts.batches_sent.wrapping_add(sent.sent);
        self.counts.batches_refused = self.counts.batches_refused.wrapping_add(sent.refused);
        Ok(sent)
    }

    /// Polls the sockets, each datagram straight into the shard, until they are empty or the poll
    /// cap is reached; replies go after each poll. Whether it stopped at the cap with more queued.
    fn receive<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
    ) -> Result<bool, RuntimeError> {
        // Replies a send refused at the last poll go first.
        self.flush_replies();
        for _ in 0..self.polls_per_turn {
            let Self {
                io,
                bufs,
                shard,
                scratch,
                reply,
                replies,
                counts,
                ..
            } = self;
            let mut fatal = None;
            let poll = io.poll_recv(bufs, &mut |r| {
                if fatal.is_some() {
                    return;
                }
                let Some(buf) = scratch.get_mut(..r.bytes.len()) else {
                    counts.oversize = counts.oversize.wrapping_add(1);
                    return;
                };
                buf.copy_from_slice(r.bytes);
                counts.received = counts.received.wrapping_add(1);
                match shard.handle_datagram(now, unix, r.meta, buf, protocol, reply) {
                    Ok(handled) => {
                        if let Some(t) = handled.reply
                            && let Some(bytes) = reply.get(..t.len)
                        {
                            if replies.len() >= REPLIES_HELD {
                                counts.replies_dropped = counts.replies_dropped.wrapping_add(1);
                            } else {
                                replies.push_back(HeldReply {
                                    // From the socket the request arrived on (C18).
                                    source: t.source.or(r.meta.local),
                                    destination: t.destination,
                                    bytes: bytes.to_vec(),
                                });
                            }
                        }
                    }
                    Err(e) => {
                        if let Err(e) = tolerate::<()>(Err(e), counts) {
                            fatal = Some(e);
                        }
                    }
                }
            });
            if let Some(e) = fatal {
                return Err(e);
            }
            self.counts.most_per_poll = self.counts.most_per_poll.max(poll.delivered);
            self.flush_replies();
            if !poll.again {
                return Ok(false);
            }
        }
        self.counts.polls_capped = self.counts.polls_capped.wrapping_add(1);
        Ok(true)
    }

    /// Sends the waiting replies in order, until one would block, which stays for the next poll.
    fn flush_replies(&mut self) {
        while let Some(r) = self.replies.front() {
            let out = Outgoing {
                source: r.source,
                destination: r.destination,
                contents: &r.bytes,
                segment_size: None,
            };
            match self.io.send_now(&out) {
                Ok(()) => {
                    self.counts.replies_sent = self.counts.replies_sent.wrapping_add(1);
                }
                // Retried at the next poll (C18), in order.
                Err(DestError::WouldBlock | DestError::GsoDisabled) => {
                    self.counts.replies_blocked = self.counts.replies_blocked.wrapping_add(1);
                    return;
                }
                Err(_) => {
                    self.counts.replies_refused = self.counts.replies_refused.wrapping_add(1);
                }
            }
            self.replies.pop_front();
        }
    }

    /// The agent's share of the turn, under one lock and only when there is something for it: the
    /// mailbox's commands, and the agent's timer when it is due.
    fn agent_turn<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
        agent: &SharedAgent,
    ) -> Result<(), RuntimeError> {
        // The core holds a sender itself, so an open mailbox is never disconnected: empty or not.
        let first = self.mailbox.as_ref().and_then(|m| m.try_recv().ok());
        let timer = unix >= agent.epoch_end()
            || self.shard.delivered_key_id() != Some(agent.key_id())
            || self.shard.sessions_ended() != self.seen_ends
            || now >= self.next_sweep;
        if first.is_none() && !timer {
            return Ok(());
        }
        let mut a = agent.lock()?;
        self.counts.agent_locks = self.counts.agent_locks.wrapping_add(1);
        if timer {
            let tick = a
                .on_timer(&mut self.shard, now, unix, protocol)
                .map_err(RuntimeError::Shard)?;
            if tick.rotation_refused.is_some() {
                self.counts.rotation_refused = self.counts.rotation_refused.wrapping_add(1);
            }
            self.seen_ends = self.shard.sessions_ended();
            if now >= self.next_sweep {
                self.next_sweep = now
                    .checked_add_micros(AGENT_SWEEP_US)
                    .map_err(|_| RuntimeError::Shard(ShardError::TimeOverflow))?;
            }
        }
        let mut next = first;
        let mut taken = 0_usize;
        while let Some(c) = next {
            self.command(&mut a, c, now, unix, protocol);
            taken = taken.wrapping_add(1);
            // Once per turn: at most what the mailbox held, so a busy sender cannot hold the turn.
            if taken >= MAILBOX_CAPACITY {
                break;
            }
            next = self.mailbox.as_ref().and_then(|m| m.try_recv().ok());
        }
        // A command may have ended a session (a release): the timer drops its record next turn.
        Ok(())
    }

    /// Answers one command against this core's shard.
    fn command<E: Entropy + ?Sized>(
        &mut self,
        agent: &mut AllocAgent,
        command: Command,
        now: Time,
        unix: UnixMs,
        protocol: &mut E,
    ) {
        self.counts.commands = self.counts.commands.wrapping_add(1);
        let answered = match command {
            Command::Allocate { request, reply } => reply
                .try_send(agent.allocate(&mut self.shard, now, &request, protocol))
                .is_ok(),
            Command::Release { allocation, reply } => reply
                .try_send(agent.release(&mut self.shard, now, allocation))
                .is_ok(),
            Command::Issue {
                allocation,
                identity,
                user_data,
                expires_at,
                reply,
            } => reply
                .try_send(agent.issue(
                    &self.shard,
                    allocation,
                    identity,
                    &user_data,
                    expires_at,
                    unix,
                    protocol,
                ))
                .is_ok(),
            Command::RecordLost { allocation, reply } => reply
                .try_send(agent.record_lost(&self.shard, allocation, unix))
                .is_ok(),
            Command::Heartbeat { allocation, reply } => reply
                .try_send(agent.heartbeat(&self.shard, allocation))
                .is_ok(),
        };
        if !answered {
            self.counts.answers_unclaimed = self.counts.answers_unclaimed.wrapping_add(1);
        }
    }

    /// Moves the shard's egress into the pacer while it has room, then commits the flush. A
    /// datagram the pacer has no room for waits in the core and goes first next turn (review PE8:
    /// `pacer_full` counts a turn only when a datagram was actually refused room).
    fn egress<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        protocol: &mut E,
    ) -> Result<(), RuntimeError> {
        let mut budget = SendBudget::UNLIMITED;
        loop {
            let tx = match self.held.take() {
                Some(tx) => tx,
                None => {
                    let polled =
                        self.shard
                            .poll_transmit(now, &mut budget, protocol, &mut self.out);
                    match tolerate(polled, &mut self.counts)? {
                        Some(Some(tx)) => {
                            self.counts.egress_polled = self.counts.egress_polled.wrapping_add(1);
                            tx
                        }
                        // None left, or a refused draw: the rest waits for the next turn.
                        Some(None) | None => break,
                    }
                }
            };
            let pushed = match self.out.get(..tx.len) {
                Some(bytes) => self.io.push(tx.source, tx.destination, bytes),
                // `len` is `out[..len]` by TransmitV2's contract, so this cannot be.
                None => Err(PacerError::TooLarge),
            };
            match pushed {
                Ok(()) => {
                    self.counts.egress_pushed = self.counts.egress_pushed.wrapping_add(1);
                }
                Err(PacerError::Full) => {
                    self.held = Some(tx);
                    break;
                }
                Err(_) => {
                    self.counts.egress_refused = self.counts.egress_refused.wrapping_add(1);
                }
            }
        }
        self.io.commit(now).map_err(RuntimeError::Pacer)
    }
}

/// What a turn's wake waits on: the shard's deadline, the pacer's next due datagram, and whether a
/// handshake reply waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Waits {
    pub(crate) shard: Option<Time>,
    pub(crate) pacer: Option<Time>,
    pub(crate) replies: bool,
}

/// How the turn's egress ended: a send refused `WouldBlock`, a datagram held for the pacer's room, and
/// whether the last send moved anything.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Egress {
    pub(crate) blocked: bool,
    pub(crate) held: bool,
    pub(crate) moved: bool,
}

/// When a turn that started at `now` and did not stop at its poll cap is next due (the waiting model,
/// in the module doc): the earliest of the shard's deadline, the pacer's next due datagram, a waiting
/// reply's backoff and `poll_us`.
/// - A batch refused `WouldBlock` is still due: its time is not a deadline, the backoff is.
/// - While egress cannot move, the shard's own past-due deadline (a flush it has not finished) is not
///   one either: it would turn the loop at once, and the turn could do nothing about it (review SE4,
///   CE-1). Egress cannot move while a send is refused, or while a datagram is held and the last send
///   made no room (it sent nothing and refused nothing for good: the pacer's queued datagrams are all
///   due later, a pacer full by its rate; review RT2-1, RUN3-2). The pacer's own due time is floored
///   only after `WouldBlock`. A deadline beyond the backoff is untouched.
pub(crate) fn next_wake(
    now: Time,
    poll_us: NonZeroU64,
    w: Waits,
    e: Egress,
) -> Result<Time, RuntimeError> {
    let overflow = |_| RuntimeError::Shard(ShardError::TimeOverflow);
    let poll = now.checked_add_micros(poll_us.get()).map_err(overflow)?;
    let backoff = now
        .checked_add_micros(BLOCKED_BACKOFF_US)
        .map_err(overflow)?;
    let pacer = w.pacer.map(|d| if e.blocked { d.max(backoff) } else { d });
    let stuck = e.blocked || (e.held && !e.moved);
    let shard = w.shard.map(|d| if stuck { d.max(backoff) } else { d });
    let replies = w.replies.then_some(backoff);
    Ok([shard, pacer, replies]
        .into_iter()
        .flatten()
        .fold(poll, Time::min))
}

/// A shard call's outcome as a turn takes it (review CE4): a refused entropy draw is counted and
/// the turn goes on (`None`; C7v2: the datagram counts as never received, and an `Err` changes no
/// state); every other refusal ends the run.
fn tolerate<T>(
    out: Result<T, ShardError>,
    counts: &mut LoopCounts,
) -> Result<Option<T>, RuntimeError> {
    match out {
        Ok(t) => Ok(Some(t)),
        Err(ShardError::Endpoint(ConnError::Entropy(_))) => {
            counts.entropy_refused = counts.entropy_refused.wrapping_add(1);
            Ok(None)
        }
        Err(e) => Err(RuntimeError::Shard(e)),
    }
}

/// Runs `core` on a tokio current-thread runtime until `stop` is set: a turn, then a sleep until
/// the deadline it returned, measured when the sleep begins (review PE2). When it returns, by stop
/// or by error, the core's mailbox is closed for good ([`CommandError::CoreGone`]) and the agent
/// retires the shard's allocation records (`AllocAgent::retire_shard`, counted `retired`): the core
/// runs once. A second `run`, a [`Core::turn`] or [`Core::shard_mut`] then refuses
/// [`RuntimeError::Stopped`] and changes nothing; the core's sessions are abandoned with it, and end
/// when it is dropped.
///
/// # Errors
/// [`RuntimeError::Stopped`] for a core whose run has returned; [`RuntimeError::Runtime`] if tokio
/// cannot build the runtime, and any turn's; [`RuntimeError::AgentPoisoned`] if the records cannot be
/// retired.
pub fn run<E: Entropy + ?Sized>(
    core: &mut Core,
    protocol: &mut E,
    agent: &SharedAgent,
    stop: &AtomicBool,
) -> Result<(), RuntimeError> {
    // A core runs once (review RT2-2, RUN3-1): a second run is refused before anything, its stop flag
    // set or not.
    if core.stopped() {
        return Err(RuntimeError::Stopped);
    }
    let out = run_until(core, protocol, agent, stop);
    // Closed for good, by stop or by error: what waits is answered CoreGone (review CE-2), and the
    // agent forgets the shard's allocations, which no other shard can reap, expire or release
    // (review DG-1).
    core.mailbox = None;
    let retired = agent.lock().map(|mut a| a.retire_shard(core.shard.id()));
    out.and(retired.map(|_| ()))
}

fn run_until<E: Entropy + ?Sized>(
    core: &mut Core,
    protocol: &mut E,
    agent: &SharedAgent,
    stop: &AtomicBool,
) -> Result<(), RuntimeError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|_| RuntimeError::Runtime)?;
    rt.block_on(async {
        while !stop.load(Ordering::Acquire) {
            let (now, unix) = core.clocks()?;
            let next = core.turn(now, unix, protocol, agent)?;
            // The wake is at the deadline itself, not `next - now` after the turn ended, so a turn's
            // own length never adds to the wait. A deadline already passed is due: turn again at
            // once, without a timer (tokio would round even a zero sleep up to its next tick).
            let (after, _) = core.clocks()?;
            if next > after {
                let at = core.instant_at(next)?;
                tokio::time::sleep_until(at.into()).await;
            }
        }
        Ok(())
    })
}
