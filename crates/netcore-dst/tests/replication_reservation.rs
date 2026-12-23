//! C15v2's `reservation()` for the replication server, against a counting allocator (M2-E17; here,
//! since dhat's dependency graph would break the model crates' ban canary), at the
//! reference sizes R32 and R64, and a sweep of small populations with their gross allocation. One test
//! in its own binary: the allocator counts process-wide. Nothing in the run itself allocates but the
//! server and the game: the link keeps nothing, and each Input is built on the stack.
//!
//! `connections` is left out of the compare: `connection_reservation` is pinned by M2-WP14's
//! `netcore-proto/tests/conn_v2_reservation.rs`.
//!
//! The worst cases for what the records share need no special game. An unchanged entity keeps the
//! `Rc` a client got it with, so clients joining one snapshot apart each hold their own (staggered);
//! moving afterwards leaves those behind and fills the ring as well (stagger, then move); the
//! accumulators and working lists follow the game's world, which can pass a client's cap (N > C); a
//! client gone or refused must not keep its ring (leave, refused); and a despawn and a spawn per
//! snapshot must not stretch a recycled list (churn). The worst shared entities need one Rc per client
//! per slot: every row here stays under that bound, and `reservation_grows_with_each_of_its_terms`
//! pins the formula itself.
//! Under `cargo test` run this binary with `--test-threads=1`: dhat counts process-wide. The R64 rows
//! are ignored outside release; `tools/ci/replication-reference.sh` runs them nightly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "a test: a failed expectation is the test failing"
)]

use netcore_base::codec::Writer;
use netcore_dst::budgets::{replication_work, world_sizes};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{
    PINNED_RECORDS, ReplicationServerV2, Reservation, ServerConfigV2,
};
use netcore_replication::wire::{
    InputV2Fields, ServerMessageV2, decode_server_message_v2, encode_input_v2,
};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter as GameMeter, PlayerHandle, Schema,
    SimError, Tick,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// Takes every message and keeps nothing, refusing the unreliable sends of the peers below `refuse`.
struct Null {
    refuse: u32,
    /// Which peers an unreliable send went to since the driver last read it.
    sent: Vec<bool>,
    /// Which peers have a Snapshot queued unsent, as a connection on the floor holds one until its next
    /// floor packet.
    queued: Vec<bool>,
    /// Per peer, the Snapshots it was sent on the empty world after its first: each takes from the
    /// client's world every entity it leaves out (M2-E23's "no entity taken from the baseline world").
    empties: Vec<u64>,
    /// Per peer, whether it has had its first Snapshot.
    served: Vec<bool>,
}

impl MessageLink for Null {
    type Peer = u32;

    fn send(&mut self, p: u32, r: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        if r == Reliability::Unreliable && p < self.refuse {
            return Err(SendError::Backpressure);
        }
        if r == Reliability::Unreliable
            && let Some(sent) = self.sent.get_mut(p as usize)
        {
            *sent = true;
        }
        if let Ok(ServerMessageV2::Snapshot(m)) = decode_server_message_v2(msg) {
            let baseline = m.header().unwrap().0.baseline;
            let i = p as usize;
            if baseline.is_none() && self.served[i] {
                self.empties[i] += 1;
            }
            self.served[i] = true;
        }
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        Some(LinkStats::new(Some(20_000), Some(0)))
    }

    fn unreliable_queued(&self, p: u32) -> bool {
        self.queued.get(p as usize).copied().unwrap_or(false)
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: u32, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

const STEP_US: u64 = 16_667;

fn identity(i: u32) -> PlayerId {
    let mut b = [0_u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    PlayerId(b)
}

fn config(players: u32, cap: u32, pickups: u32) -> ServerConfigV2 {
    // The game's own declaration (M2-E20), which the server checks against its game.
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap()
    .max_state_mem_bytes(players);
    ServerConfigV2::new(
        ServerConfig::new(),
        [1; 32],
        cap,
        players,
        players + pickups,
        game,
    )
    .unwrap()
    .with_max_identities(players)
    .unwrap()
}

/// The arena, its pickups still until tick `from`, and the first `churn` of them taking a new id each
/// tick, as projectiles do: a despawn and a spawn per client per snapshot.
struct Gated {
    game: ArenaGame,
    from: u32,
    churn: u32,
    shift: u32,
}

/// The arena's first pickup id.
const PICKUP_BASE: u32 = 1_000_000;

impl Authoritative for Gated {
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

    fn on_join(&mut self, p: PlayerHandle) -> Result<(), SimError> {
        self.game.on_join(p)
    }

    fn on_leave(&mut self, p: PlayerHandle) -> Result<(), SimError> {
        self.game.on_leave(p)
    }

    fn apply_input(
        &mut self,
        p: PlayerHandle,
        i: &ArenaInput,
        c: InputContext,
        m: &mut GameMeter,
    ) -> Result<(), SimError> {
        self.game.apply_input(p, i, c, m)
    }

    fn step(&mut self, t: Tick, m: &mut GameMeter) -> Result<(), SimError> {
        self.shift = t.get();
        if t.get() < self.from {
            return Ok(());
        }
        self.game.step(t, m)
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
        let (churn, shift) = (self.churn, self.shift);
        self.game.entities().map(move |(id, e)| {
            let n = id.get();
            if n >= PICKUP_BASE && n - PICKUP_BASE < churn {
                (EntityId::new(n + 1_000 * (shift + 1)), e)
            } else {
                (id, e)
            }
        })
    }

    fn max_handle(&self) -> u32 {
        self.game.max_handle()
    }

    fn priority(&self, p: PlayerHandle, id: EntityId, e: EntityRef<'_>) -> Result<u32, SimError> {
        if id.get() >= PICKUP_BASE {
            return Ok(1);
        }
        self.game.priority(p, id, e)
    }
}

/// One session's shape.
#[derive(Clone, Copy)]
struct Row {
    players: u32,
    pickups: u32,
    /// `maxWorldEntities`.
    cap: u32,
    /// One join per snapshot, from the first; otherwise all at once.
    stagger: bool,
    /// The tick the pickups start moving.
    move_from: u32,
    ticks: u32,
    /// Pickups taking a new id each tick.
    churn: u32,
    /// Every so many ticks another client leaves, inside the grace period; 0 for none.
    leave_every: u32,
    /// Every so many ticks another client's unreliable sends start being refused, and it stops
    /// acknowledging; 0 for none.
    refuse_every: u32,
    /// The tick the first client goes on the floor, 0 for none; client k goes `floor_gap` × k ticks
    /// later, so clients trip at different phases. A floored client acknowledges only what it was sent.
    floor_from: u32,
    floor_gap: u32,
    /// Every so many ticks each floored client comes off the floor, or goes back on; 0 for never.
    flap_every: u32,
    /// Every so many ticks another client's acknowledgement stops where it is, so the server keeps its
    /// record past the ring (M2-WP26); 0 for none.
    stall_every: u32,
    /// Each client stalls its ack just long enough for the ring to displace the record, then resumes, three
    /// times, the stalls this many ticks apart across clients; 0 for none (review round 2, G1).
    resume_run: u32,
    /// Client p acks 2 × (1 + p % this) ticks behind; 0 for none.
    lag_spread: u32,
    /// From this tick the first client's Snapshots wait queued for good, and it acknowledges the newest
    /// it was sent: the furthest behind, holding little; 0 for never.
    mute_first_from: u32,
    /// The last client acks this many ticks behind whatever `lag_spread` says: an honest high-RTT
    /// client among the others; 0 for no such client.
    honest_lag: u32,
    /// The `honest_lag` client is the first to join rather than the last (fix round 3, AB2-1).
    honest_first: bool,
    /// No share is ever read, so every estimate is 0 (fix round 4, EST3-1).
    zero_estimates: bool,
}

impl Row {
    fn plain(players: u32, pickups: u32, ticks: u32) -> Self {
        Self {
            players,
            pickups,
            cap: players + pickups,
            stagger: false,
            move_from: 0,
            ticks,
            churn: 0,
            leave_every: 0,
            refuse_every: 0,
            floor_from: 0,
            floor_gap: 0,
            flap_every: 0,
            stall_every: 0,
            resume_run: 0,
            lag_spread: 0,
            mute_first_from: 0,
            honest_lag: 0,
            honest_first: false,
            zero_estimates: false,
        }
    }
}

/// The arena's own `max_state_mem_bytes` (M2-E20) against the game itself, at the reference sizes and just past a list's
/// capacity, where each costs the most per entity. Retained bytes only: dhat's high-water mark is
/// process-wide, and does not see an old and a new block held together across a move, which the 3× in
/// the declaration allows for. Printed beside it: the two estimates this function replaced.
fn measure_game(players: u32, pickups: u32) {
    let before = dhat::HeapStats::get().curr_bytes as u64;
    let mut game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    for p in 1..=players {
        game.on_join(PlayerHandle::new(p)).unwrap();
    }
    let retained = dhat::HeapStats::get().curr_bytes as u64 - before;
    drop(game);
    let declared = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap()
    .max_state_mem_bytes(players);
    let (a, b) = (u64::from(players), u64::from(pickups));
    println!(
        "arena {players} players, {pickups} pickups: retained {retained} B; \
         declared {declared} B; players×120 + pickups×32 = {} B; field bytes×3 = {} B",
        a * 120 + b * 32,
        (a * 16 + b * 8) * 3
    );
    assert!(retained <= declared, "{retained} over {declared}");
}

struct Measured {
    declared: Reservation,
    peak: u64,
    gross_per_tick: u64,
    deferred: u64,
    /// The first client's Snapshots built on a baseline past the ring (M2-WP26).
    stale: u64,
    /// Baseline resets the retained-versions limit made (M2WP26-RESERVATION-LAG).
    resets: u64,
    /// The first client's and the last client's own resets.
    first_resets: u64,
    last_resets: u64,
    /// The most entity versions alive at once, a snapshot tick's world included, and the limit.
    versions_peak: u64,
    versions_limit: u64,
    /// Snapshot ticks that ended above the limit with no client left to reset.
    over: u64,
    /// Snapshots on the empty world after a client's first, every client's, and the last client's.
    empties: u64,
    last_empties: u64,
    /// Snapshot ticks run.
    snapshot_ticks: u64,
    /// The most records one snapshot tick's choice of offenders visited (fix round 2, AB-1), and its
    /// bound: one per record a client can hold, players × [`records_per_client`].
    visits_max: u64,
    visits_bound: u64,
    /// The most entries the first fix round's choice would have walked at one sampled tick, read by
    /// running that walk (`retained_walk_entries`) every 64 ticks of a lag-spread row (fix round 3,
    /// AB2-2); 0 for other rows.
    walk_entries_max: u64,
}

/// One run: every client acknowledging at once, so its records fill to the world in every ring slot,
/// peak live bytes from before the game was built.
fn measure(r: Row) -> Measured {
    let Row {
        players,
        pickups,
        cap,
        stagger,
        move_from,
        ticks,
        churn,
        leave_every,
        refuse_every,
        floor_from,
        floor_gap,
        flap_every,
        stall_every,
        resume_run,
        lag_spread,
        mute_first_from,
        honest_lag,
        honest_first,
        zero_estimates,
    } = r;
    let c = config(players, cap, pickups);
    let declared = ReplicationServerV2::<Gated, u32>::reservation(&c).unwrap();
    let before = dhat::HeapStats::get().curr_bytes as u64;
    let peak_before = dhat::HeapStats::get().max_bytes as u64;
    let game = Gated {
        game: ArenaGame::new(ArenaOptions {
            pickups,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .unwrap(),
        from: move_from,
        churn,
        shift: 0,
    };
    let mut s = ReplicationServerV2::<Gated, u32>::new(game, c).unwrap();
    if zero_estimates {
        s.read_shares_never();
    }
    let mut l = Null {
        refuse: 0,
        sent: vec![false; players as usize],
        queued: vec![false; players as usize],
        empties: vec![0; players as usize],
        served: vec![false; players as usize],
    };
    // The newest tick each client was sent, which a floored client acknowledges.
    let mut newest_sent: Vec<Option<Tick>> = vec![None; players as usize];
    let mut walk_entries_max = 0_u64;
    // Where each stalled client's acknowledgement stopped, from the first.
    let mut stalled: Vec<Option<Tick>> = Vec::new();
    // Where each resuming client's acknowledgement stands.
    let mut held: Vec<Option<Tick>> = vec![None; players as usize];

    let mut left = 0_u32;
    let mut joined = if stagger { 1 } else { players };
    for p in 0..joined {
        s.join(p, identity(p), &mut l).unwrap();
    }
    s.update(Time::ZERO, &mut l).unwrap();
    let mut now = 0;
    let input = [ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: true,
    }];
    let gross_from = dhat::HeapStats::get().total_bytes;
    for seq in 0..ticks {
        now += STEP_US;
        if joined < players && seq % 2 == 0 {
            s.join(joined, identity(joined), &mut l).unwrap();
            joined += 1;
        }
        if leave_every > 0 && seq > 0 && seq % leave_every == 0 && left + 1 < players {
            s.leave(left).unwrap();
            left += 1;
        }
        if refuse_every > 0 && seq > 0 && seq % refuse_every == 0 && l.refuse + 1 < players {
            l.refuse += 1;
        }
        if stall_every > 0
            && seq > 2
            && seq % stall_every == 0
            && stalled.len() + 1 < players as usize
        {
            stalled.push(
                s.tick()
                    .map(|t| Tick::new(t.get().saturating_sub(2) & !1).unwrap()),
            );
        }
        let floored = |p: u32| {
            let from = floor_from + floor_gap * p;
            floor_from > 0
                && seq >= from
                && (flap_every == 0 || ((seq - from) / flap_every).is_multiple_of(2))
        };
        // A floored client's connection sends one floor packet every sixth tick (100 ms at 60 Hz):
        // until then what was queued waits. Off the floor every poll drains it.
        let muted = |p: u32| p == 0 && mute_first_from > 0 && seq >= mute_first_from;
        for p in left.max(l.refuse)..joined {
            let floor_packet = (seq + floor_gap * p).is_multiple_of(6);
            if (!floored(p) || floor_packet) && !muted(p) {
                l.queued[p as usize] = false;
            }
        }
        s.update(Time::from_micros(now), &mut l).unwrap();
        let t = s.tick().unwrap();
        if lag_spread > 0 && t.get().is_multiple_of(64) {
            walk_entries_max = walk_entries_max.max(s.retained_walk_entries());
        }
        for (p, sent) in l.sent.iter_mut().enumerate() {
            if core::mem::take(sent) {
                newest_sent[p] = Some(t);
                l.queued[p] = floored(p as u32) || muted(p as u32);
            }
        }
        for p in left.max(l.refuse)..joined {
            let ack = if resume_run > 0 {
                let stalling = (0..3_u32).any(|k| {
                    let from = 100 + (k * players + p) * resume_run;
                    seq >= from && seq < from + 63
                });
                if !stalling {
                    held[p as usize] = Some(Tick::new(t.get() & !1).unwrap());
                }
                held[p as usize]
            } else if muted(p) {
                newest_sent[p as usize]
            } else if honest_lag > 0 && p == if honest_first { 0 } else { players - 1 } {
                Some(Tick::new(t.get().saturating_sub(honest_lag) & !1).unwrap())
            } else if lag_spread > 0 {
                Some(Tick::new(t.get().saturating_sub(2 * (1 + p % lag_spread)) & !1).unwrap())
            } else if let Some(stuck) = stalled.get(p as usize) {
                *stuck
            } else if floored(p) {
                newest_sent[p as usize]
            } else {
                Some(Tick::new(t.get() & !1).unwrap())
            };
            let views = [ack.map(|a| i64::from(a.get()) * 256)];
            let mut b = [0_u8; 64];
            let mut w = Writer::new(&mut b);
            encode_input_v2(
                &ArenaInputCodec,
                &mut w,
                &InputV2Fields {
                    newest_seq: seq,
                    inputs: &input,
                    ack,
                    views: &views,
                },
            )
            .unwrap();
            s.receive(Time::from_micros(now), p, w.written().unwrap())
                .unwrap();
        }
    }
    let stats = dhat::HeapStats::get();
    let gross = stats.total_bytes - gross_from;
    // Past the grace period a client that left has no counters: the last client always stays.
    let deferred = s
        .identity_stats(&identity(players - 1))
        .unwrap()
        .entities_deferred;
    let stale = s
        .identity_stats(&identity(0))
        .map_or(0, |st| st.stale_baselines);
    let resets = s.session_stats().retained_resets;
    let own = |i: u32| {
        s.identity_stats(&identity(i))
            .map_or(0, |st| st.baseline_resets)
    };
    let (first_resets, last_resets) = (own(0), own(players - 1));
    let (live, versions_limit, versions_peak) = s.retained_versions();
    // The limit holds at the peak, the tick's world counted (fix round 1, B4).
    assert!(
        live <= versions_limit && versions_peak <= versions_limit,
        "{live} versions live, {versions_peak} at the peak, past the limit of {versions_limit}"
    );
    let over = s.session_stats().retained_over;
    let visits_max = s.session_stats().retained_visits_max;
    let (choices, ranked) = (
        s.session_stats().retained_choices,
        s.session_stats().retained_ranked,
    );
    // Each choice ranked each client once, never once per pass (fix round 2, AB-1).
    assert_eq!(ranked, u64::from(players) * choices, "{choices} choices");
    let visits_bound = u64::from(players) * records_per_client();
    let empties = l.empties.iter().sum();
    let last_empties = l.empties[players as usize - 1];
    // The heap's high-water mark is process-wide and never falls: a smaller session after a larger
    // one reads only what it adds, so the sweep runs from small to large.
    assert!(stats.max_bytes as u64 >= peak_before);
    let peak = stats.max_bytes as u64 - before;
    drop(s);
    Measured {
        declared,
        peak,
        gross_per_tick: gross / u64::from(ticks),
        deferred,
        stale,
        resets,
        first_resets,
        last_resets,
        versions_peak,
        versions_limit,
        over,
        empties,
        last_empties,
        snapshot_ticks: u64::from(ticks / 2),
        visits_max,
        visits_bound,
        walk_entries_max,
    }
}

/// The retained-versions limit's record for a row: memory against the reservation, versions against the
/// limit, resets per snapshot tick, the records the choice of offenders visited. Then its gates: the limit
/// held at the peak with a client always left to reset, no Snapshot took an entity from a client's world
/// (M2-E23), and the choice visited each record at most once a tick (fix round 2, AB-1).
fn limit_held(label: &str, m: &Measured) {
    let without_conns = m.declared.model_bytes().unwrap();
    println!(
        "{label}: retained {} B of {without_conns} B ({}%); versions peak {} of {} ({}%); resets {} in {} snapshot ticks ({}.{:02}/tick; first client {}, last {}); empties {}; offender choice {} record visits a tick at most, of {}",
        m.peak,
        m.peak * 100 / without_conns,
        m.versions_peak,
        m.versions_limit,
        m.versions_peak * 100 / m.versions_limit.max(1),
        m.resets,
        m.snapshot_ticks,
        m.resets / m.snapshot_ticks.max(1),
        m.resets * 100 / m.snapshot_ticks.max(1) % 100,
        m.first_resets,
        m.last_resets,
        m.empties,
        m.visits_max,
        m.visits_bound,
    );
    assert_eq!(m.over, 0, "{label}: {} ticks over the limit", m.over);
    assert!(
        m.visits_max <= m.visits_bound,
        "{label}: the choice of offenders visited {} records in a tick, over one per record ({})",
        m.visits_max,
        m.visits_bound
    );
    assert_eq!(
        m.visits_max > 0,
        m.resets > 0,
        "{label}: {} visits, {} resets",
        m.visits_max,
        m.resets
    );
    assert_eq!(
        m.empties, 0,
        "{label}: {} Snapshots took entities",
        m.empties
    );
}

fn pin(label: &str, m: &Measured) {
    let without_conns = m.declared.model_bytes().unwrap();
    println!(
        "{label}: declared {} B (connections {}, per-client {}, world history {}, entities {}, identity \
         records {}, scratch {}, game {}); measured {} B of {} B without connections ({}%); gross {} \
         B/tick; entities deferred {}",
        m.declared.total().unwrap(),
        m.declared.connections,
        m.declared.per_client,
        m.declared.world_history,
        m.declared.entities,
        m.declared.identity_records,
        m.declared.scratch,
        m.declared.game_state,
        m.peak,
        without_conns,
        m.peak * 100 / without_conns,
        m.gross_per_tick,
        m.deferred
    );
    assert!(
        m.peak <= without_conns,
        "{label}: {} over {without_conns}",
        m.peak
    );
    // A declaration far above what the worst run reaches is a shard turned away for nothing.
    assert!(
        m.peak * 3 >= without_conns,
        "{label}: {} is under a third of {without_conns}",
        m.peak
    );
}

/// As [`pin`], without its lower bound: not every row is a session's worst.
fn pin_within(label: &str, m: &Measured) {
    let without_conns = m.declared.model_bytes().unwrap();
    println!(
        "{label}: measured {} B of {without_conns} B without connections ({}%); entities {}, world \
         history {}, per-client {}, scratch {}; session total {} B",
        m.peak,
        m.peak * 100 / without_conns,
        m.declared.entities,
        m.declared.world_history,
        m.declared.per_client,
        m.declared.scratch,
        m.declared.total().unwrap(),
    );
    assert!(
        m.peak <= without_conns,
        "{label}: {} over {without_conns}",
        m.peak
    );
}

#[test]
fn reservation_holds_at_the_reference_sizes_and_in_a_sweep_of_small_populations() {
    let _profiler = dhat::Profiler::builder().testing().build();
    // The sweep: small sessions, whose every entity fits a snapshot, with their gross allocation.
    for (players, pickups) in [(1, 4), (2, 8), (4, 16), (8, 32), (16, 64)] {
        let m = measure(Row::plain(players, pickups, 200));
        pin(
            &format!("{players} players, {} entities", players + pickups),
            &m,
        );
    }
    // R32 and R64 (PLAN §2.1): their budget binds, so the records take a while to fill.
    let m = measure(Row::plain(32, 468, 200));
    assert!(m.deferred > 0, "the budget binds at R32");
    pin("R32", &m);
    // Retired lists are reused: rebuilt per client per snapshot, 500 entries of 16 B would be 128 KB a
    // tick on top of the world's Rcs, so this holds only with the spare list working.
    assert!(
        m.gross_per_tick < 120_000,
        "gross {} B a tick",
        m.gross_per_tick
    );
    let m = measure(Row::plain(64, 1_936, 120));
    assert!(m.deferred > 0, "the budget binds at R64");
    pin("R64", &m);
    // Last: its allocations must not lift the high-water mark the pins above read.
    for (players, pickups) in [
        (1, 257),
        (1, 513),
        (32, 468),
        (64, 1_025),
        (64, 1_936),
        (64, 2_049),
    ] {
        measure_game(players, pickups);
    }
}

const STILL: u32 = u32::MAX - 1;

fn row(label: &str, r: Row) {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(r);
    // Every one of these rows' clients acknowledges at one depth, or stalls: none passes the
    // retained-versions limit, so none is reset.
    assert_eq!(m.resets, 0, "{label}: {} resets", m.resets);
    assert_eq!(m.over, 0, "{label}: {} ticks over the limit", m.over);
    assert_eq!(
        m.empties, 0,
        "{label}: {} Snapshots on the empty world",
        m.empties
    );
    // The control: a row whose acks stall builds on records past the ring, so it measured them.
    assert_eq!(
        m.stale > 0,
        r.stall_every > 0 || r.resume_run > 0,
        "{label}: stale {}",
        m.stale
    );
    pin_within(label, &m);
}

#[test]
fn r32_staggered_joins_in_a_still_world() {
    row(
        "R32 staggered",
        Row {
            stagger: true,
            move_from: STILL,
            ticks: 300,
            ..Row::plain(32, 468, 0)
        },
    );
}

#[test]
fn r32_staggered_then_moving() {
    row(
        "R32 stagger, then move",
        Row {
            stagger: true,
            move_from: 160,
            ticks: 300,
            ..Row::plain(32, 468, 0)
        },
    );
}

#[test]
fn r32_a_world_past_the_cap() {
    row(
        "R32 N > C (500 over 100)",
        Row {
            cap: 100,
            ..Row::plain(32, 468, 200)
        },
    );
}

#[test]
fn r32_a_world_far_past_the_cap() {
    row(
        "R32 N > C (5,000 over 100)",
        Row {
            cap: 100,
            ..Row::plain(32, 4_968, 100)
        },
    );
}

/// Clients whose acknowledgements stop at different times while the world moves: each keeps its ack's
/// record past the ring, beside a ring of Snapshots built on it (M2-WP26).
#[test]
fn small_sessions_whose_acks_go_stale_at_different_times() {
    row(
        "4p 32e, an ack stops every 50",
        Row {
            stall_every: 50,
            ..Row::plain(4, 28, 600)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_acks_go_stale_at_different_times() {
    row(
        "R32, an ack stops every 30",
        Row {
            stall_every: 30,
            ..Row::plain(32, 468, 1_200)
        },
    );
}

/// Review round 2, G1: each client stalls its ack to the ring's displacement and resumes, three times, staggered, so
/// a client can try to keep three worlds from different epochs. Only one acknowledged record is kept.
#[test]
fn small_sessions_whose_acks_stall_to_displacement_and_resume() {
    row(
        "4p 32e, three stalls to displacement",
        Row {
            resume_run: 20,
            ..Row::plain(4, 28, 100 + 12 * 20 + 80)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_acks_stall_to_displacement_and_resume() {
    row(
        "R32, three stalls to displacement",
        Row {
            resume_run: 10,
            ..Row::plain(32, 468, 100 + 96 * 10 + 80)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r64_acks_stall_to_displacement_and_resume() {
    row(
        "R64, three stalls to displacement",
        Row {
            resume_run: 32,
            ..Row::plain(64, 1_936, 100 + 192 * 32 + 80)
        },
    );
}

/// Report-only (review round 2): with acks lagging a spread of ticks, sibling Snapshots keep separate chains, each
/// holding its own Rc per entity, past `reservation`'s one older Rc per entity per client. So the declaration is
/// not a worst-case bound under lagging acks, on main too. Printed for the record, never a gate; the
/// question is the maintainer's.
fn lag_spread(label: &str, r: Row) -> Measured {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(r);
    // Held within its reservation by the retained-versions limit (M2WP26-RESERVATION-LAG): 108% at R32
    // and 153% at R64 before it.
    limit_held(label, &m);
    pin_within(label, &m);
    m
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_lag_spread_report() {
    lag_spread(
        "R32, acks 2..62 ticks behind",
        Row {
            lag_spread: 31,
            ..Row::plain(32, 468, 3_520)
        },
    );
}

/// C15's worst Snapshot message at the reference budget of 1,100 B (as `shard_budget.rs`, which pins it to
/// the record).
const SNAPSHOT_MSG: u64 = 20 + 1_076;

/// The most records one client holds (fix round 2, AB-1): the ring's slots the snapshot cadence fills,
/// history ÷ gcd(every, history) as `reservation()` counts them, and the pins. A choice that re-ranked
/// per pass would visit them again.
fn records_per_client() -> u64 {
    let c = ServerConfig::new();
    let (history, every) = (
        u64::from(c.history_ticks()),
        u64::from(c.snapshot_every_ticks().get()),
    );
    let (mut a, mut b) = (history, every);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    history / a + PINNED_RECORDS as u64
}

/// The work units one record visit of the retained limit's choice is charged: a length read, far under
/// the 16 B a copy's work unit stands for (budgets.md §3).
const VISIT_WU: u64 = 1;

/// Whether `visits` record visits a tick fit inside 1% of R64's on-time snapshot tick, the cost C19's CPU
/// admission reserves (fix round 2, AB-1): the limit's own cost must not move the reservation.
fn within_r64_reservation(visits: u64) -> bool {
    let (_, w) = world_sizes(64, 2_000).unwrap();
    let on_time = replication_work(64, 1_936, &w, SNAPSHOT_MSG)
        .unwrap()
        .on_time_tick;
    visits * VISIT_WU * 100 < on_time
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r64_lag_spread_report() {
    let r = Row {
        lag_spread: 31,
        ..Row::plain(64, 1_936, 3_520)
    };
    let m = lag_spread("R64, acks 2..62 ticks behind", r);
    // AB-1, AB2-2: the choice's measured visits, and their bound, are inside 1% of the tick; the
    // control, the first fix round's walk run for real on the same session, is not.
    let bound = 64 * records_per_client();
    println!(
        "R64 choice: {} record visits a tick at most (bound {bound}); the old walk: {} entries",
        m.visits_max, m.walk_entries_max
    );
    assert!(within_r64_reservation(bound), "{bound} visits");
    assert!(
        within_r64_reservation(m.visits_max),
        "{} visits",
        m.visits_max
    );
    assert!(
        !within_r64_reservation(m.walk_entries_max),
        "the control: the old walk, {} entries, would pass",
        m.walk_entries_max
    );
}

/// AB-1, AB2-2 in the normal suite: on the 16-player lag-spread row, the choice visits at least a
/// hundred times fewer records than the first fix round's walk visits entries, both measured on the same
/// session (the walk run for real every 64 ticks). This bounds the ranking's own record visits only: an
/// entry walk elsewhere would not move them. What keeps the choice off entries is the ranking's input,
/// shares alone, and netcore-replication's lib test that counts ring records handed out across the
/// whole choice, its ranking and its resets (fix rounds 5 and 6, EST4-2, EST5-2).
#[test]
fn the_offender_choice_visits_a_hundredth_of_what_the_old_walk_does() {
    let m = lag_spread(
        "16p 900k, acks 2..32 ticks behind (cost)",
        Row {
            lag_spread: 16,
            ..Row::plain(16, 900, 400)
        },
    );
    println!(
        "16p choice: {} record visits a tick at most; the old walk: {} entries",
        m.visits_max, m.walk_entries_max
    );
    assert!(
        m.visits_max > 0 && m.walk_entries_max > 0,
        "{} visits, {} entries",
        m.visits_max,
        m.walk_entries_max
    );
    assert!(
        m.visits_max * 100 <= m.walk_entries_max,
        "{} visits against the old walk's {} entries",
        m.visits_max,
        m.walk_entries_max
    );
}

/// Clients leaving at different times, each holding what it held: the grace period must not keep a ring.
#[test]
fn small_sessions_whose_clients_leave_at_different_times() {
    row(
        "4p 32e, a leave every 70",
        Row {
            leave_every: 70,
            ..Row::plain(4, 28, 1_200)
        },
    );
}

#[test]
fn few_clients_whose_clients_leave_at_different_times() {
    row(
        "2p 32e, a leave every 70",
        Row {
            leave_every: 70,
            ..Row::plain(2, 30, 300)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_clients_leave_at_different_times() {
    row(
        "R32, a leave every 56",
        Row {
            leave_every: 56,
            ..Row::plain(32, 468, 2_100)
        },
    );
}

/// The floor (C15v2): a floored client's last Snapshot waits unsent until its connection's next floor
/// packet, about every 100 ms, so its records reach past the history window, and clients that trip at
/// different phases hold different worlds. A snapshot tick that waits must not keep its slot's older
/// record, as a refused one does not (M2-WP16 review).
#[test]
fn floored_clients_out_of_phase() {
    for (label, players, pickups) in [
        ("2p 10e", 2, 8),
        ("3p 12e", 3, 9),
        ("4p 32e", 4, 28),
        ("8p 40e", 8, 32),
    ] {
        row(
            &format!("{label}, floored 2 ticks apart"),
            Row {
                floor_from: 10,
                floor_gap: 2,
                ..Row::plain(players, pickups, 300)
            },
        );
    }
}

#[test]
fn floored_clients_flapping() {
    row(
        "4p 32e, floored 2 apart, flapping every 50",
        Row {
            floor_from: 10,
            floor_gap: 2,
            flap_every: 50,
            ..Row::plain(4, 28, 600)
        },
    );
}

#[test]
fn floored_clients_with_leaves_and_churn() {
    row(
        "4p 32e, floored 2 apart, a leave every 70, churn 4",
        Row {
            floor_from: 10,
            floor_gap: 2,
            leave_every: 70,
            churn: 4,
            ..Row::plain(4, 28, 1_200)
        },
    );
}

/// The control: clients that trip together hold one world per slot.
#[test]
fn floored_clients_in_phase() {
    row(
        "4p 32e, floored together",
        Row {
            floor_from: 10,
            ..Row::plain(4, 28, 300)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_floored_clients_out_of_phase() {
    row(
        "R32, floored 2 ticks apart",
        Row {
            floor_from: 10,
            floor_gap: 2,
            ..Row::plain(32, 468, 2_000)
        },
    );
}

/// The same through refused sends, with no leave: a refused Snapshot leaves its slot's older record.
#[test]
fn small_sessions_whose_sends_start_being_refused() {
    row(
        "4p 32e, a refusal every 70",
        Row {
            refuse_every: 70,
            ..Row::plain(4, 28, 1_200)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r32_sends_start_being_refused() {
    row(
        "R32, a refusal every 56",
        Row {
            refuse_every: 56,
            ..Row::plain(32, 468, 2_100)
        },
    );
}

/// Entity churn: a despawn and a spawn per snapshot must not grow a recycled list past the cap.
#[test]
fn churn_16_players_80_entities() {
    row(
        "16p 80e, full churn",
        Row {
            churn: 64,
            ..Row::plain(16, 64, 400)
        },
    );
}

#[test]
fn churn_8_players_40_entities() {
    row(
        "8p 40e, full churn",
        Row {
            churn: 32,
            ..Row::plain(8, 32, 400)
        },
    );
}

#[test]
fn churn_32_players_64_entities() {
    row(
        "32p 64e, full churn",
        Row {
            churn: 32,
            ..Row::plain(32, 32, 400)
        },
    );
}

#[test]
fn churn_2_players_10_entities() {
    row(
        "2p 10e, full churn",
        Row {
            churn: 8,
            ..Row::plain(2, 8, 400)
        },
    );
}

#[test]
fn churn_1_player_61_entities() {
    row(
        "1p 61e, full churn",
        Row {
            churn: 60,
            ..Row::plain(1, 60, 400)
        },
    );
}

#[test]
fn churn_at_r32() {
    row(
        "R32, churn 40",
        Row {
            churn: 40,
            ..Row::plain(32, 468, 400)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r64_staggered_joins_in_a_still_world() {
    row(
        "R64 staggered",
        Row {
            stagger: true,
            move_from: STILL,
            ticks: 420,
            ..Row::plain(64, 1_936, 0)
        },
    );
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn r64_staggered_then_moving() {
    row(
        "R64 stagger, then move",
        Row {
            stagger: true,
            move_from: 240,
            ticks: 340,
            ..Row::plain(64, 1_936, 0)
        },
    );
}

/// M2WP26-RESERVATION-LAG, the maintainer's ruling of 2026-11-10: clients whose acks lag by different
/// amounts keep sibling baseline chains, each with its own entity versions, past what `reservation()`
/// reserves (116% here before the limit). The server's runtime limit on retained versions resets the
/// client whose records hold the most of them to its newest acknowledged world, typed and counted, so the
/// session stays within its reservation and no client loses an entity (M2-WP19 fix round 1, B).
#[test]
fn clients_whose_acks_lag_by_different_amounts_stay_within_the_reservation() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(Row {
        lag_spread: 16,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, acks 2..32 ticks behind", &m);
    pin_within("16p 900k, acks 2..32 ticks behind", &m);
    // The limit acted: without it this row measured 21,924,684 B, 116%.
    assert!(m.resets > 0);
    // And the peak it holds to is read: this row's peak runs at the limit.
    assert!(
        m.versions_peak * 10 >= m.versions_limit * 9,
        "peak {} of {}",
        m.versions_peak,
        m.versions_limit
    );
    // On the largest holder, by its estimate (fix rounds 2 to 4, AB-1, AB2-1, EST3-1): the first client,
    // 2 behind, shares most of what it holds. The exact share, a rescan of every entry that cost 38 ms a
    // tick at R64, never reset it. The estimate resets it once of 16. The cause is the estimate, not
    // join order (the 2-behind client is reset as often joining last, in the honest-first row): a long
    // chain of one client's records carrying a version counts one over the holders as each record was
    // built, so the chain sums to more than the whole version. The count moves with the sample: every
    // entry read gave 2, a fixed one-in-eight stride by position 1, round 4's hashed sample 2, and the
    // stride from a per-tick salted offset 1.
    // Deterministic: pinned as measured.
    assert!(
        m.first_resets <= 2,
        "the first client reset {} times",
        m.first_resets
    );
    // Control: the same clients all acknowledging at one depth share their chains and are never reset.
    let uniform = measure(Row {
        lag_spread: 1,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, acks 2 ticks behind", &uniform);
    pin_within("16p 900k, acks 2 ticks behind", &uniform);
    assert_eq!(uniform.resets, 0);
}

/// Fix round 1, B5: the offender is the client whose records hold the most, not the one furthest behind.
/// The first client's Snapshots wait queued for good from tick 100, so its ack falls further behind every
/// tick, but it holds only the little it was sent; the others lag 2..32 ticks and hold the chains. It is
/// never reset. (The limit before fix round 1 chose by lag: it reset this client and only it.)
#[test]
fn the_client_furthest_behind_is_not_reset_when_others_hold_more() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(Row {
        lag_spread: 16,
        mute_first_from: 100,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, acks 2..32 behind, the first muted", &m);
    pin_within("16p 900k, acks 2..32 behind, the first muted", &m);
    assert!(m.resets > 0, "the limit acted");
    assert_eq!(m.first_resets, 0, "the furthest behind was reset");
}

/// Fix round 1, B5: attackers ack at staggered depths below an honest high-RTT client's, each keeping a
/// chain of its own, to push the session over the limit and get the honest client reset. Whether or not
/// the limit picks it, it loses no entity: no Snapshot it is sent is built on the empty world.
#[test]
fn staggered_attackers_cannot_take_an_honest_clients_world() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(Row {
        lag_spread: 15,
        honest_lag: 48,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, attackers 2..30 behind, honest 48", &m);
    pin_within("16p 900k, attackers 2..30 behind, honest 48", &m);
    assert!(m.resets > 0, "the attack pushed the session to the limit");
    assert_eq!(m.last_empties, 0, "the honest client lost entities");
    println!("honest client: {} resets", m.last_resets);
}

/// Fix round 3, AB2-1: the same attack with the honest client first in join order, where a share that
/// counted the tick's earlier clones would rank it highest. It loses no entity, and it is reset no more
/// than when it joins last (deterministic: pinned as measured).
#[test]
fn staggered_attackers_cannot_take_an_honest_first_joiners_world() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(Row {
        lag_spread: 15,
        honest_lag: 48,
        honest_first: true,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, attackers 2..30 behind, honest 48 and first", &m);
    pin_within("16p 900k, attackers 2..30 behind, honest 48 and first", &m);
    assert!(m.resets > 0, "the attack pushed the session to the limit");
    println!("honest client, first: {} resets", m.first_resets);
    assert_eq!(m.first_resets, 0, "the honest first joiner was reset");
    // The 2-behind client, last here, is reset about as often as when it joins first (the 16p row).
    assert!(m.last_resets <= 2, "{} resets", m.last_resets);
}

/// Fix round 4, EST3-1: the estimate only orders the limit's candidates; it never decides whether the
/// limit acts. The 16-player lag-spread row with no share ever read (every estimate 0, as a periodic
/// layout aligned with a fixed sample once made them) still resets whenever the versions pass the
/// target, holds the peak within the limit (`measure` asserts it) and is never over it. Before round
/// 4, a client with a rank of 0 was never chosen: this row then reset nobody and passed the limit.
#[test]
fn with_every_estimate_zero_the_limit_still_holds() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let m = measure(Row {
        lag_spread: 16,
        zero_estimates: true,
        ..Row::plain(16, 900, 400)
    });
    limit_held("16p 900k, acks 2..32 behind, every estimate 0", &m);
    pin_within("16p 900k, acks 2..32 behind, every estimate 0", &m);
    assert!(m.resets > 0, "the limit never acted");
}
