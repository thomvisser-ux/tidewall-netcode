//! The seeded UDP relay between a client and a server (CONTRACTS.md C10 › Impaired leg).
//!
//! The client sends to the relay's client-facing socket, which it takes for the server's
//! address; the relay forwards from its server-facing socket, which the server takes for the
//! client's. Each datagram is classified (opened with the test keys, [`crate::check`]'s
//! assertions applied), decided ([`crate::decide`]), logged with an id and its bytes, and
//! scheduled. The blackout starts at the first client datagram carrying fragment k of the
//! 1 MiB message and drops every datagram either way for 3 s of the relay's clock — never a
//! Disconnect (type 4), which is also never lost.
//!
//! The clean leg runs the same relay with [`Impairment::NONE`]: it forwards at once and
//! still asserts S1–S6.

use std::collections::{BTreeMap, BinaryHeap};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use netcore_proto::wire::{
    Key, MAX_DATAGRAM, PacketType, open_packet_in_place, read_sealed_header,
};

use crate::check::{DirCheck, Violations};
use crate::decide::{DecisionKey, Direction, Impairment, blackout_fragment, decide};
use crate::driver::{LoopCounters, send};
use crate::error::{Failure, InteropError};
use crate::json::Line;
use crate::rand::fnv1a64;
use crate::transcript::PROTOCOL_ID;

/// What a relay is given.
#[derive(Debug)]
pub struct RelayConfig {
    /// The seed every decision derives from.
    pub seed: u64,
    /// Each direction's impairment.
    pub impairment: Impairment,
    /// The server's socket address.
    pub server: SocketAddr,
    /// The client → server key, to open the client's packets.
    pub c2s_key: Key,
    /// The server → client key.
    pub s2c_key: Key,
    /// The decision log.
    pub log: PathBuf,
}

/// A running relay.
#[derive(Debug)]
pub struct RelayHandle {
    client_facing: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Result<State, InteropError>>,
}

/// A copy waiting for its delivery time.
#[derive(Debug, PartialEq, Eq)]
struct Pending {
    due: Instant,
    id: u64,
    dir: Direction,
    data: Vec<u8>,
    /// A Data packet's ack, applied to the other sender once forwarded.
    ack: Option<DataMeta>,
}

impl Ord for Pending {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // A max-heap: the earliest due first, then the lowest id.
        other
            .due
            .cmp(&self.due)
            .then_with(|| other.id.cmp(&self.id))
    }
}

impl PartialOrd for Pending {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The blackout window on the relay's clock, µs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blackout {
    /// Its start: the anchoring datagram's receipt.
    pub start_us: u64,
    /// Its end (exclusive).
    pub end_us: u64,
    /// The anchoring fragment id.
    pub fragment: u64,
    /// Whether the relay learned the fourth message's start only after it had seen the
    /// anchoring fragment (an OS drop delayed an earlier final), and started the blackout
    /// at the first datagram after.
    pub late: bool,
}

/// What a relay counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Datagrams received from the endpoints.
    pub received: u64,
    /// Copies forwarded.
    pub forwarded: u64,
    /// Datagrams dropped by the loss draw.
    pub lost: u64,
    /// Datagrams dropped by the blackout.
    pub blacked_out: u64,
    /// Duplicates made.
    pub duplicated: u64,
    /// Datagrams from neither endpoint, dropped.
    pub foreign: u64,
    /// Disconnects seen.
    pub disconnects: u64,
    /// Server datagrams due before the client's address was known, dropped.
    pub unroutable: u64,
    /// Data copies forwarded more than 256 counters below the highest already forwarded
    /// in their direction (c2s, s2c): what a receiver's implausible-counter pool pays for.
    pub implausible_forwarded: [u64; 2],
}

/// Both directions' checks.
#[derive(Debug)]
struct Checks {
    c2s: DirCheck,
    s2c: DirCheck,
}

impl Checks {
    const fn get(&self, d: Direction) -> &DirCheck {
        match d {
            Direction::C2s => &self.c2s,
            Direction::S2c => &self.s2c,
        }
    }

    const fn get_mut(&mut self, d: Direction) -> &mut DirCheck {
        match d {
            Direction::C2s => &mut self.c2s,
            Direction::S2c => &mut self.s2c,
        }
    }
}

#[derive(Debug)]
struct State {
    checks: Checks,
    violations: Violations,
    counts: Counts,
    blackout: Option<Blackout>,
    loop_counters: LoopCounters,
    log: BufWriter<File>,
    log_path: PathBuf,
    t_end_us: u64,
    /// The highest Data counter forwarded per direction (c2s, s2c).
    highest_forwarded: [Option<u64>; 2],
}

/// A finished relay's report.
#[derive(Debug)]
pub struct RelayReport {
    /// The violations of S1–S6 (and of authenticity) it found.
    pub violations: Vec<(Failure, Direction, String)>,
    /// How many in all.
    pub violation_count: u64,
    /// Its counters.
    pub counts: Counts,
    /// The blackout, if one ran.
    pub blackout: Option<Blackout>,
    /// The decision log.
    pub log: PathBuf,
}

impl RelayReport {
    /// Whether it found nothing.
    #[must_use]
    pub const fn clean(&self) -> bool {
        self.violation_count == 0
    }
}

impl RelayHandle {
    /// Binds the relay's two sockets on IPv4 loopback and starts it.
    ///
    /// # Errors
    /// [`InteropError::Io`].
    pub fn spawn(config: RelayConfig) -> Result<Self, InteropError> {
        let client_side =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| InteropError::io("bind the relay", &e))?;
        let server_side =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| InteropError::io("bind the relay", &e))?;
        for s in [&client_side, &server_side] {
            s.set_nonblocking(true)
                .map_err(|e| InteropError::io("make a socket non-blocking", &e))?;
        }
        let client_facing = client_side
            .local_addr()
            .map_err(|e| InteropError::io("read the relay's address", &e))?;
        let log_file =
            File::create(&config.log).map_err(|e| InteropError::io("create the relay log", &e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                let mut relay =
                    Relay::new(config, client_side, server_side, BufWriter::new(log_file))?;
                relay.run(&flag)?;
                Ok(relay.into_state())
            })
            .map_err(|e| InteropError::io("start the relay thread", &e))?;
        Ok(Self {
            client_facing,
            stop,
            thread,
        })
    }

    /// The address the client sends to.
    #[must_use]
    pub const fn client_facing(&self) -> SocketAddr {
        self.client_facing
    }

    /// Stops the relay and checks the run's messages (S3, S6). With `complete`, both
    /// endpoints passed, so all four messages must have crossed in each direction.
    ///
    /// # Errors
    /// [`InteropError`] when the relay thread failed.
    pub fn finish(self, complete: bool) -> Result<RelayReport, InteropError> {
        self.stop.store(true, Ordering::Release);
        let mut state = self
            .thread
            .join()
            .map_err(|_| InteropError::Child("the relay thread panicked".into()))??;
        for d in [Direction::C2s, Direction::S2c] {
            state
                .checks
                .get(d)
                .check_messages(complete, &mut state.violations);
        }
        for (code, dir, detail) in &state.violations.kept {
            let line = Line::new("event", "violation")
                .str("code", code.name())
                .str("dir", dir.name())
                .str("detail", detail);
            write_line(&mut state.log, line)?;
        }
        let c = state.counts;
        let mut line = Line::new("event", "summary")
            .u64("t_us", state.t_end_us)
            .u64("received", c.received)
            .u64("forwarded", c.forwarded)
            .u64("lost", c.lost)
            .u64("blacked_out", c.blacked_out)
            .u64("duplicated", c.duplicated)
            .u64("foreign", c.foreign)
            .u64("disconnects", c.disconnects)
            .u64("unroutable", c.unroutable)
            .u64("c2s_implausible_forwarded", c.implausible_forwarded[0])
            .u64("s2c_implausible_forwarded", c.implausible_forwarded[1])
            .u64("violations", state.violations.count)
            .u64("resets", state.loop_counters.resets)
            .u64("send_dropped", state.loop_counters.send_dropped);
        for d in [Direction::C2s, Direction::S2c] {
            line = state.checks.get(d).summary(line);
        }
        write_line(&mut state.log, line)?;
        state
            .log
            .flush()
            .map_err(|e| InteropError::io("flush the relay log", &e))?;
        Ok(RelayReport {
            violations: state.violations.kept,
            violation_count: state.violations.count,
            counts: state.counts,
            blackout: state.blackout,
            log: state.log_path,
        })
    }
}

fn write_line(log: &mut BufWriter<File>, line: Line) -> Result<(), InteropError> {
    log.write_all(line.finish().as_bytes())
        .and_then(|()| log.write_all(b"\n"))
        .map_err(|e| InteropError::io("write the relay log", &e))
}

/// A datagram's decision key, whether it is a Disconnect, and a Data packet's ack.
type Classified = (DecisionKey, bool, Option<DataMeta>);

/// What forwarding a Data copy needs: its ack (applied to the other sender) and its counter
/// (for the implausible-counter observation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DataMeta {
    ack: (u16, u32),
    counter: u64,
}

struct Relay {
    config: RelayConfig,
    client_side: UdpSocket,
    server_side: UdpSocket,
    client: Option<SocketAddr>,
    origin: Instant,
    next_id: u64,
    ordinals: BTreeMap<(Direction, u8), u64>,
    pending: BinaryHeap<Pending>,
    anchor: u64,
    state: State,
}

impl Relay {
    fn new(
        config: RelayConfig,
        client_side: UdpSocket,
        server_side: UdpSocket,
        log: BufWriter<File>,
    ) -> Result<Self, InteropError> {
        let anchor = blackout_fragment(config.seed);
        let log_path = config.log.clone();
        let mut relay = Self {
            client_side,
            server_side,
            client: None,
            origin: Instant::now(),
            next_id: 0,
            ordinals: BTreeMap::new(),
            pending: BinaryHeap::new(),
            anchor,
            state: State {
                checks: Checks {
                    c2s: DirCheck::new(Direction::C2s),
                    s2c: DirCheck::new(Direction::S2c),
                },
                violations: Violations::default(),
                counts: Counts::default(),
                blackout: None,
                loop_counters: LoopCounters::default(),
                log,
                log_path,
                t_end_us: 0,
                highest_forwarded: [None; 2],
            },
            config,
        };
        let imp = relay.config.impairment;
        let line = Line::new("event", "start")
            .u64("seed", relay.config.seed)
            .str("server", &relay.config.server.to_string())
            .u64("delay_us", imp.delay_us)
            .u64("loss_ppm", imp.loss_ppm)
            .u64("reorder_ppm", imp.reorder_ppm)
            .u64("reorder_max_us", imp.reorder_max_us)
            .u64("duplicate_ppm", imp.duplicate_ppm)
            .u64("duplicate_max_us", imp.duplicate_max_us)
            .u64("blackout_us", imp.blackout_us)
            .u64("blackout_fragment_k", anchor);
        write_line(&mut relay.state.log, line)?;
        Ok(relay)
    }

    fn into_state(self) -> State {
        self.state
    }

    fn t_us(&self, at: Instant) -> Result<u64, InteropError> {
        u64::try_from(at.duration_since(self.origin).as_micros()).map_err(|_| InteropError::Clock)
    }

    fn run(&mut self, stop: &AtomicBool) -> Result<(), InteropError> {
        let mut buf = vec![0u8; 65_536];
        while !stop.load(Ordering::Acquire) {
            // One datagram per direction per round, so neither direction's burst is
            // forwarded ahead of the other's packets (S7's observations read the
            // interleaving), and due copies go out between rounds.
            let mut busy = false;
            for dir in [Direction::C2s, Direction::S2c] {
                busy |= self.receive_one(dir, &mut buf)?;
            }
            let now = Instant::now();
            while self.pending.peek().is_some_and(|p| p.due <= now) {
                if let Some(p) = self.pending.pop() {
                    self.forward(p)?;
                }
            }
            if !busy {
                let wait = self.pending.peek().map_or(Duration::from_millis(1), |p| {
                    p.due
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(1))
                });
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
            }
        }
        self.state.t_end_us = self.t_us(Instant::now())?;
        Ok(())
    }

    /// Reads one datagram from `dir`'s socket, if one is waiting.
    fn receive_one(&mut self, dir: Direction, buf: &mut [u8]) -> Result<bool, InteropError> {
        let socket = match dir {
            Direction::C2s => &self.client_side,
            Direction::S2c => &self.server_side,
        };
        match socket.recv_from(buf) {
            Ok((n, from)) => {
                let now = Instant::now();
                let data = buf
                    .get(..n)
                    .ok_or(InteropError::Io {
                        what: "relay receive",
                        kind: std::io::ErrorKind::InvalidData,
                    })?
                    .to_vec();
                self.receive(dir, from, data, now)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                self.state.loop_counters.resets = self.state.loop_counters.resets.wrapping_add(1);
                Ok(true)
            }
            Err(e) => Err(InteropError::io("relay receive", &e)),
        }
    }

    fn forward(&mut self, p: Pending) -> Result<(), InteropError> {
        let (socket, to) = match p.dir {
            Direction::C2s => (&self.server_side, Some(self.config.server)),
            Direction::S2c => (&self.client_side, self.client),
        };
        let Some(to) = to else {
            // A server datagram before any client datagram: the relay has nowhere to send
            // it (no server sends unprompted), so it is counted, not forwarded.
            self.state.counts.unroutable = self.state.counts.unroutable.wrapping_add(1);
            return Ok(());
        };
        send(socket, to, &p.data, &mut self.state.loop_counters)?;
        self.state.counts.forwarded = self.state.counts.forwarded.wrapping_add(1);
        if let Some(meta) = p.ack {
            // C-E12: a receiver charges a counter outside [H − 256, H + 2²⁰] to its
            // implausible-counter pool. Count the copies the relay forwarded below H − 256
            // of what it had already forwarded that way (a reordered or duplicated copy),
            // to show whether a conforming transcript could ever spend that pool.
            let high = &mut self.state.highest_forwarded[usize::from(p.dir == Direction::S2c)];
            match *high {
                Some(h) if meta.counter.checked_add(256).is_some_and(|c| c < h) => {
                    let n = &mut self.state.counts.implausible_forwarded
                        [usize::from(p.dir == Direction::S2c)];
                    *n = n.wrapping_add(1);
                }
                Some(h) if h >= meta.counter => {}
                _ => *high = Some(meta.counter),
            }
            let (ack, bits) = meta.ack;
            // The acks this packet carries now reach the other sender (it may still lose
            // them on loopback, which keeps the relay's view a superset of the sender's).
            let c = self.state.checks.get_mut(p.dir.other());
            c.on_ack_forwarded(ack, bits);
            c.on_data_to_me();
        }
        Ok(())
    }

    fn receive(
        &mut self,
        dir: Direction,
        from: SocketAddr,
        data: Vec<u8>,
        now: Instant,
    ) -> Result<(), InteropError> {
        // Only the endpoints' datagrams cross; the first client-side source is the client.
        let ours = match dir {
            Direction::C2s => *self.client.get_or_insert(from) == from,
            Direction::S2c => from == self.config.server,
        };
        let t = self.t_us(now)?;
        if !ours {
            self.state.counts.foreign = self.state.counts.foreign.wrapping_add(1);
            let line = Line::new("event", "foreign")
                .u64("t_us", t)
                .str("dir", dir.name())
                .str("from", &from.to_string())
                .u64("len", data.len() as u64);
            return write_line(&mut self.state.log, line);
        }
        self.state.counts.received = self.state.counts.received.wrapping_add(1);
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let Some(&type_byte) = data.first() else {
            // No endpoint sends an empty datagram; it has no type to key a decision on.
            self.state
                .violations
                .add(Failure::Malformed, dir, "an empty datagram".into());
            let line = Line::new("event", "decision")
                .u64("id", id)
                .u64("t_us", t)
                .str("dir", dir.name())
                .str("decision", "reject")
                .u64("len", 0);
            return write_line(&mut self.state.log, line);
        };
        let (key, is_disconnect, ack) = self.classify(dir, type_byte, &data, t)?;
        if is_disconnect {
            self.state.counts.disconnects = self.state.counts.disconnects.wrapping_add(1);
        }
        let imp = self.config.impairment;
        let blacked = !is_disconnect
            && self
                .state
                .blackout
                .is_some_and(|b| b.start_us <= t && t < b.end_us);
        let d0 = decide(self.config.seed, &imp, dir, key, 0, is_disconnect);
        let decision = if blacked {
            "blackout"
        } else if d0.lost {
            "loss"
        } else {
            "deliver"
        };
        let line = Line::new("event", "decision")
            .u64("id", id)
            .u64("t_us", t)
            .str("dir", dir.name())
            .u64("type", u64::from(type_byte))
            .str("key", &key.label())
            .u64("copy", 0)
            .str("decision", decision)
            .u64("delay_us", d0.delay_us)
            .u64("len", data.len() as u64)
            .str("fnv", &format!("{:016x}", fnv1a64(&data)))
            .hex("hex", &data);
        write_line(&mut self.state.log, line)?;
        if blacked {
            self.state.counts.blacked_out = self.state.counts.blacked_out.wrapping_add(1);
            return Ok(());
        }
        if d0.lost {
            self.state.counts.lost = self.state.counts.lost.wrapping_add(1);
            return Ok(());
        }
        if d0.duplicate {
            let d1 = decide(self.config.seed, &imp, dir, key, 1, is_disconnect);
            let copy_id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            self.state.counts.duplicated = self.state.counts.duplicated.wrapping_add(1);
            let line = Line::new("event", "decision")
                .u64("id", copy_id)
                .u64("t_us", t)
                .str("dir", dir.name())
                .str("key", &key.label())
                .u64("copy", 1)
                .u64("copy_of", id)
                .str("decision", "deliver")
                .u64("delay_us", d1.delay_us);
            write_line(&mut self.state.log, line)?;
            self.schedule(copy_id, dir, now, d1.delay_us, data.clone(), ack)?;
        }
        self.schedule(id, dir, now, d0.delay_us, data, ack)
    }

    fn schedule(
        &mut self,
        id: u64,
        dir: Direction,
        now: Instant,
        delay_us: u64,
        data: Vec<u8>,
        ack: Option<DataMeta>,
    ) -> Result<(), InteropError> {
        let due = now
            .checked_add(Duration::from_micros(delay_us))
            .ok_or(InteropError::Clock)?;
        let p = Pending {
            due,
            id,
            dir,
            data,
            ack,
        };
        if delay_us == 0 {
            return self.forward(p);
        }
        self.pending.push(p);
        Ok(())
    }

    /// The datagram's decision key, whether it is a Disconnect, and a Data packet's ack;
    /// the checks run here.
    fn classify(
        &mut self,
        dir: Direction,
        type_byte: u8,
        data: &[u8],
        t: u64,
    ) -> Result<Classified, InteropError> {
        let ordinal_key = |relay: &mut Self| {
            let n = relay.ordinals.entry((dir, type_byte)).or_insert(0);
            let key = DecisionKey::Ordinal {
                type_byte,
                ordinal: *n,
            };
            *n = n.wrapping_add(1);
            key
        };
        if data.len() > MAX_DATAGRAM {
            self.state
                .violations
                .add(Failure::S6, dir, format!("a {}-byte datagram", data.len()));
            return Ok((ordinal_key(self), false, None));
        }
        let expected = match (dir, PacketType::from_byte(type_byte)) {
            (Direction::C2s, Some(PacketType::ConnectRequest)) => {
                return Ok((ordinal_key(self), false, None));
            }
            (
                Direction::C2s,
                Some(
                    t @ (PacketType::ChallengeResponse | PacketType::Data | PacketType::Disconnect),
                ),
            )
            | (
                Direction::S2c,
                Some(t @ (PacketType::Challenge | PacketType::Data | PacketType::Disconnect)),
            ) => t,
            _ => {
                self.state.violations.add(
                    Failure::Unauthentic,
                    dir,
                    format!("type {type_byte} in this direction"),
                );
                return Ok((ordinal_key(self), false, None));
            }
        };
        let is_disconnect = expected == PacketType::Disconnect;
        let key_bytes = match dir {
            Direction::C2s => &self.config.c2s_key,
            Direction::S2c => &self.config.s2c_key,
        };
        let mut copy = data.to_vec();
        let opened = read_sealed_header(data).and_then(|h| {
            open_packet_in_place(&mut copy, PROTOCOL_ID, key_bytes)
                .map(|range| (h.counter(), range))
        });
        let (counter, range) = match opened {
            Ok(v) => v,
            Err(e) => {
                self.state.violations.add(
                    Failure::Unauthentic,
                    dir,
                    format!("type {type_byte}: {e}"),
                );
                return Ok((ordinal_key(self), is_disconnect, None));
            }
        };
        let check = self.state.checks.get_mut(dir);
        check.on_sealed(t);
        Ok(match expected {
            PacketType::Challenge | PacketType::ChallengeResponse => {
                check.on_handshake(counter);
                (ordinal_key(self), false, None)
            }
            PacketType::Data => {
                let Some(plain) = copy.get(range) else {
                    self.state.violations.add(
                        Failure::Malformed,
                        dir,
                        "an opened range outside the datagram".into(),
                    );
                    return Ok((ordinal_key(self), false, None));
                };
                match check.on_data(t, counter, plain, &mut self.state.violations) {
                    Some(facts) => {
                        if dir == Direction::C2s {
                            self.maybe_start_blackout(&facts.ids, t)?;
                        }
                        (
                            DecisionKey::Seq(facts.seq),
                            false,
                            Some(DataMeta {
                                ack: facts.ack,
                                counter,
                            }),
                        )
                    }
                    None => (ordinal_key(self), false, None),
                }
            }
            _ => (ordinal_key(self), is_disconnect, None),
        })
    }

    /// Starts the blackout at the first client datagram carrying fragment k of the 1 MiB
    /// message (the fourth), that datagram included.
    fn maybe_start_blackout(&mut self, ids: &[u32], t: u64) -> Result<(), InteropError> {
        if self.config.impairment.blackout_us == 0 || self.state.blackout.is_some() {
            return Ok(());
        }
        let check = self.state.checks.get(Direction::C2s);
        let Some(start) = check.fourth_message_start() else {
            return Ok(());
        };
        let fragment = start.wrapping_add(self.anchor);
        let carried = ids.iter().any(|id| u64::from(*id) == fragment);
        if carried || check.seen(fragment) {
            let b = Blackout {
                start_us: t,
                end_us: t.wrapping_add(self.config.impairment.blackout_us),
                fragment,
                late: !carried,
            };
            self.state.blackout = Some(b);
            let line = Line::new("event", "blackout")
                .u64("start_us", b.start_us)
                .u64("end_us", b.end_us)
                .u64("fragment", fragment)
                .bool("late", b.late);
            write_line(&mut self.state.log, line)?;
        }
        Ok(())
    }
}

/// The path of a run file inside `dir`.
#[must_use]
pub fn file_in(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}
