//! C19's cost model and lockstep state admission against netcore-dst's budgets (M2-WP19):
//! - `on_time_cost_wu` and `client_budget_wu` pinned to `docs/m2/baselines/budgets-v1.txt`'s five
//!   rows (L32 arena, L32 ballast-64k, L32 ballast-k6, R32, R64), from the same inputs the record
//!   derives them from (C19 › CPU admission; Done (11)'s pin);
//! - Done (5): `state_needs_slicing`, `slice_too_small` and `slices_exceed_hash_interval` at the slice
//!   the shard actually passes (the development share less the slice's own hash and copy charges):
//!   ballast-k6 refused at L32's 30 ticks (and at 40), ballast-64k admitted, k6 admitted at 41 ticks.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::num::{NonZeroU32, NonZeroU64};

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::ItemCodec;
use netcore_dst::ballast::{Ballast, arena_step_wu};
use netcore_dst::budgets::{
    BALLAST_SMALL_BYTES, DEV_PC_SHARE_WU, LockstepSizes, k6_ballast, lockstep_messages,
    lockstep_sizes, lockstep_work, replication_work, world_sizes,
};
use netcore_dst::node::StreamEntropy;
use netcore_lockstep::server::ServerConfig as LsBase;
use netcore_lockstep::wire::TickRate;
use netcore_proto::Time;
use netcore_proto::UnixMs;
use netcore_proto::token::v2::{EpochIssuer, MAX_EPOCH_SUITE2_MS};
use netcore_server::alloc_agent::{AllocAgent, AllocationError, AllocationRequest};
use netcore_server::budget::{
    DEVELOPMENT_FOLD_SHARE_WU, SessionCostInput, client_budget_wu, on_time_cost_wu, slice_bytes,
};
use netcore_server::config::ShardConfig;
use netcore_server::session::{LockstepHost, LockstepParams, SessionParams};
use netcore_server::shard::{Hosting, Shard};
use netcore_sim::arena::{Arena, ArenaInput};
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, SimId, Simulation, SliceCursor, SliceError, StateCodec,
    Tick,
};

#[path = "support/shard.rs"]
mod harness;

// ------------------------------------------------------------------ the record's five rows

fn record() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/m2/baselines/budgets-v1.txt"
    ))
    .unwrap()
}

/// The number after `label` on the record's line starting `row:`.
fn figure(record: &str, row: &str, label: &str) -> u64 {
    let line = record
        .lines()
        .find(|l| l.starts_with(&format!("{row}:")) && l.contains(label))
        .unwrap_or_else(|| panic!("no row {row} with {label}"));
    let at = line
        .find(label)
        .unwrap_or_else(|| panic!("{row}: no {label}"))
        + label.len();
    let digits: String = line[at..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect();
    digits.parse().unwrap()
}

fn widest_arena() -> LockstepSizes {
    let arena = Arena::new();
    let mut s = arena.create(1, PlayerCount::new(32).unwrap()).unwrap();
    for p in s.players_mut() {
        p.score = u32::MAX;
    }
    lockstep_sizes(&arena, &s).unwrap()
}

fn lockstep_input(step: u64, z: &LockstepSizes, confirm: u64) -> SessionCostInput {
    SessionCostInput::lockstep(
        NonZeroU32::new(32).unwrap(),
        NonZeroU32::new(60).unwrap(),
        step,
        z.state_max_len,
        z.state_msg_v2,
        confirm,
    )
    .unwrap()
}

/// C15's worst Snapshot: a header of at most 20 B and a body of at most max(n − 24, ⌊(n − 24) ÷ 4⌋
/// + 5), at the reference budget of 1,100 B.
const SNAPSHOT_MSG: u64 = 20 + 1_076;

#[test]
fn the_cost_model_reproduces_the_records_five_rows() {
    let rec = record();
    let (_, confirm, _) = lockstep_messages().unwrap();
    let players = PlayerCount::new(32).unwrap();
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES).unwrap();
    let s = lockstep_sizes(&small, &small.create_widest(1).unwrap()).unwrap();
    let (k6, k) = k6_ballast().unwrap();
    let rows = [
        (
            "L32 arena",
            lockstep_input(arena_step_wu(32), &widest_arena(), confirm),
        ),
        (
            "L32 ballast-64k",
            lockstep_input(small.declared_step_wu(players), &s, confirm),
        ),
        (
            "L32 ballast-k6",
            lockstep_input(k6.declared_step_wu(players), &k, confirm),
        ),
    ];
    for (row, input) in rows {
        assert_eq!(
            on_time_cost_wu(&input),
            figure(&rec, row, "on-time"),
            "{row}"
        );
        assert_eq!(
            client_budget_wu(&input),
            figure(&rec, row, "per-client budget"),
            "{row}"
        );
    }
    for (row, players, entities) in [("R32", 32_u32, 500_u32), ("R64", 64, 2_000)] {
        let (_, w) = world_sizes(players, entities).unwrap();
        let pickups = u64::from(entities - players);
        let input = SessionCostInput::replication(
            NonZeroU32::new(players).unwrap(),
            NonZeroU32::new(60).unwrap(),
            pickups * 8,
            w.field_bytes,
            SNAPSHOT_MSG,
        )
        .unwrap();
        assert_eq!(
            on_time_cost_wu(&input),
            figure(&rec, row, "on-time"),
            "{row}"
        );
        assert_eq!(
            client_budget_wu(&input),
            figure(&rec, row, "per-client budget"),
            "{row}"
        );
        // And the module that wrote the record agrees, so the pin is to the model, not the text.
        let rw = replication_work(u64::from(players), pickups, &w, SNAPSHOT_MSG).unwrap();
        assert_eq!(on_time_cost_wu(&input), rw.on_time_tick);
    }
    let lw = lockstep_work(32, arena_step_wu(32), &widest_arena(), confirm).unwrap();
    assert_eq!(
        on_time_cost_wu(&lockstep_input(arena_step_wu(32), &widest_arena(), confirm)),
        lw.on_time_tick
    );
}

#[test]
fn the_development_share_is_the_records() {
    assert_eq!(DEVELOPMENT_FOLD_SHARE_WU, DEV_PC_SHARE_WU);
    // The slice: 2m + ⌈m ÷ 16⌉ ≤ 54,347, at its largest.
    let m = u64::from(
        slice_bytes(NonZeroU64::new(DEV_PC_SHARE_WU).unwrap())
            .unwrap()
            .get(),
    );
    assert!(2 * m + m.div_ceil(16) <= DEV_PC_SHARE_WU);
    assert!(2 * (m + 1) + (m + 1).div_ceil(16) > DEV_PC_SHARE_WU);
    assert_eq!(slice_bytes(NonZeroU64::new(2).unwrap()), None);
}

// ------------------------------------------------------------------ Done (5)

/// A sim with a bound `simId` around another: the ballasts report `SimId::UNBOUND`.
#[derive(Clone, Copy, Debug)]
struct Bound<S>(S, SimId);

impl<S: Simulation> Simulation for Bound<S> {
    type Input = S::Input;
    type State = S::State;
    type InputCodec = S::InputCodec;
    type StateCodec = S::StateCodec;

    fn input_codec(&self) -> &S::InputCodec {
        self.0.input_codec()
    }

    fn state_codec(&self) -> &S::StateCodec {
        self.0.state_codec()
    }

    fn neutral_input(&self) -> S::Input {
        self.0.neutral_input()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<S::State, SimError> {
        self.0.create(seed, players)
    }

    fn step(
        &self,
        s: &mut S::State,
        row: &[S::Input],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        self.0.step(s, row, tick, meter)
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.0.max_step_wu(players)
    }

    fn max_state_mem_bytes(&self) -> u64 {
        self.0.max_state_mem_bytes()
    }

    fn sim_id(&self) -> SimId {
        self.1
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Byte;

impl ItemCodec for Byte {
    type Item = ArenaInput;

    fn encode(&self, _: &ArenaInput, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(0)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<ArenaInput, CodecError> {
        r.read_u8().map(|_| ArenaInput::default())
    }

    fn equals(&self, a: &ArenaInput, b: &ArenaInput) -> bool {
        a == b
    }
}

/// A state codec that declares 40,000 B, above the whole-state limit, and cannot slice.
#[derive(Clone, Copy, Debug, Default)]
struct Unsliced;

impl StateCodec for Unsliced {
    type State = u32;
    type Cursor = ();

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        None
    }

    fn encode_from(
        &self,
        _: &u32,
        _: u64,
        _: &mut SliceCursor<()>,
        _: &mut Writer<'_>,
        _: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        Err(SliceError::SliceTooSmall)
    }

    fn max_len(&self) -> usize {
        40_000
    }

    fn encode(&self, s: &u32, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u32(*s)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u32, netcore_sim::WireError> {
        Ok(r.read_u32()?)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Wide;

impl Simulation for Wide {
    type Input = ArenaInput;
    type State = u32;
    type InputCodec = Byte;
    type StateCodec = Unsliced;

    fn input_codec(&self) -> &Byte {
        &Byte
    }

    fn state_codec(&self) -> &Unsliced {
        &Unsliced
    }

    fn neutral_input(&self) -> ArenaInput {
        ArenaInput::default()
    }

    fn create(&self, _: u32, _: PlayerCount) -> Result<u32, SimError> {
        Ok(0)
    }

    fn step(&self, s: &mut u32, _: &[ArenaInput], _: Tick, m: &mut Meter) -> Result<(), SimError> {
        m.charge(1)?;
        *s = s.wrapping_add(1);
        Ok(())
    }

    fn max_step_wu(&self, _: PlayerCount) -> u64 {
        1
    }

    fn sim_id(&self) -> SimId {
        WIDE
    }
}

const K6: SimId = SimId([0x66; 32]);
const B64K: SimId = SimId([0x64; 32]);
const WIDE: SimId = SimId([0x40; 32]);

fn l32(interval: u32) -> SessionParams {
    SessionParams::Lockstep(LockstepParams {
        base: LsBase::new(PlayerCount::new(32).unwrap(), TickRate::new(60).unwrap(), 1)
            .with_hash_interval(interval)
            .unwrap()
            .with_history_ticks(1_024)
            .unwrap(),
        grace_us: 10_000_000,
        input_max_bytes: NonZeroU32::new(1).unwrap(),
        max_identities: None,
        identity_records: None,
    })
}

fn shard(share_wu: u64) -> (Shard, AllocAgent, StreamEntropy) {
    let mut e = StreamEntropy::new(9);
    let listener = harness::listener();
    let issuer = EpochIssuer::new(
        harness::PID,
        harness::MAX_TTL_MS,
        MAX_EPOCH_SUITE2_MS,
        vec![listener.addr_set],
        1,
        UnixMs::from_millis(harness::UNIX0),
        &mut e,
    )
    .unwrap();
    let agent = AllocAgent::new(issuer).unwrap();
    let (k6, _) = k6_ballast().unwrap();
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES).unwrap();
    let catalogue = vec![
        Hosting {
            host: Box::new(LockstepHost::new(Bound(k6, K6))),
            largest: l32(30),
        },
        Hosting {
            host: Box::new(LockstepHost::new(Bound(small, B64K))),
            largest: l32(30),
        },
        Hosting {
            host: Box::new(LockstepHost::new(Wide)),
            largest: l32(30),
        },
    ];
    let shard = Shard::new(
        ShardConfig {
            listener,
            shard_memory_bytes: NonZeroU64::new(8 << 30).unwrap(),
            max_sessions: NonZeroU32::new(2).unwrap(),
            fold_share_wu: NonZeroU64::new(share_wu).unwrap(),
            core_budget_wu_per_s: netcore_server::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
            sizing_margin_pct: 25,
            join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
        },
        catalogue,
        &agent,
        &mut StreamEntropy::new(10),
        &mut StreamEntropy::new(11),
        Time::from_micros(harness::T0),
    )
    .unwrap();
    (shard, agent, e)
}

fn allocate(
    s: &mut (Shard, AllocAgent, StreamEntropy),
    sim: SimId,
    params: SessionParams,
) -> Result<(), AllocationError> {
    s.1.allocate(
        &mut s.0,
        Time::from_micros(harness::T0),
        &AllocationRequest {
            sim_id: sim,
            params,
        },
        &mut s.2,
    )
    .map(|_| ())
}

#[test]
fn ballast_k6_is_refused_at_30_ticks_at_the_development_share_and_64k_admitted() {
    let mut s = shard(DEVELOPMENT_FOLD_SHARE_WU);
    assert_eq!(
        allocate(&mut s, K6, l32(30)),
        Err(AllocationError::SlicesExceedHashInterval)
    );
    assert_eq!(allocate(&mut s, B64K, l32(30)), Ok(()));
    // Control: C19's bound exactly. The fold is the clone's tick and L7's 40 slices, so k6 is refused
    // at 40 ticks and admitted at 41: the refusal was the bound's and nothing else's. (budgets.md
    // §3.4's "admitted at 40 ticks or more" is its work-unit estimate, before finding B's L7 bound.)
    assert_eq!(
        allocate(&mut s, K6, l32(40)),
        Err(AllocationError::SlicesExceedHashInterval)
    );
    assert_eq!(allocate(&mut s, K6, l32(41)), Ok(()));
}

#[test]
fn the_bound_uses_the_slice_the_shard_passes() {
    // L7's bound at the development share's slice: the clone's tick and the slices, against the
    // hash interval: 41 ticks for k6.
    let (k6, k) = k6_ballast().unwrap();
    let m = u64::from(
        slice_bytes(NonZeroU64::new(DEVELOPMENT_FOLD_SHARE_WU).unwrap())
            .unwrap()
            .get(),
    );
    let min = u64::from(k6.state_codec().min_slice_bytes().unwrap().get());
    let ticks = 1 + k.state_max_len.div_ceil(m - min + 1);
    assert_eq!(ticks, 41, "the k6 fold takes {ticks} ticks");
    // A larger share's slice admits k6 at 30: the refusal follows the share, not a fixed size.
    let mut s = shard(DEVELOPMENT_FOLD_SHARE_WU * 2);
    assert_eq!(allocate(&mut s, K6, l32(30)), Ok(()));
}

#[test]
fn a_state_above_the_limit_that_cannot_slice_is_refused_state_needs_slicing() {
    let mut s = shard(DEVELOPMENT_FOLD_SHARE_WU);
    assert_eq!(
        allocate(&mut s, WIDE, l32(30)),
        Err(AllocationError::StateNeedsSlicing)
    );
}

#[test]
fn a_share_whose_slice_is_below_the_codecs_minimum_is_refused_slice_too_small() {
    // 50 wu: a slice of 24 B (2 × 24 + 2 = 50), one under the ballast's minimum of 25.
    assert_eq!(
        slice_bytes(NonZeroU64::new(50).unwrap()).map(NonZeroU32::get),
        Some(24)
    );
    let mut s = shard(50);
    assert_eq!(
        allocate(&mut s, B64K, l32(30)),
        Err(AllocationError::SliceTooSmall)
    );
    // Control: one more slice byte's share, 52 wu, gives 25 and passes the minimum (the fold then
    // needs far more than 30 ticks, its own refusal).
    let mut s = shard(52);
    assert_eq!(
        allocate(&mut s, B64K, l32(30)),
        Err(AllocationError::SlicesExceedHashInterval)
    );
}

// ------------------------------------------------------------------ what the shard reserves (J)

/// What the shard sizes for `row`'s allocation, through its catalogue entry: (on-time wu per tick,
/// per-client budget wu).
fn shard_cost(row: &str) -> (u64, u64, u64) {
    use netcore_replication::server::ServerConfig as RepBase;
    use netcore_server::session::{ReplicationHost, ReplicationParams, SimHost, Terms};
    use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
    let terms = Terms {
        slice_bytes: NonZeroU32::new(1_000).unwrap(),
    };
    let sizing = match row {
        "L32 arena" => LockstepHost::new(Arena::new()).size(&l32(30), &terms),
        "R32" | "R64" => {
            let (players, entities) = if row == "R32" { (32, 500) } else { (64, 2_000) };
            let game = ArenaGame::new(ArenaOptions {
                pickups: entities - players,
                moving_pickups: true,
                interest_radius_mm: None,
            })
            .unwrap();
            let params = SessionParams::Replication(ReplicationParams {
                base: RepBase::new(),
                max_world_entities: entities,
                max_players: players,
                max_game_entities: entities,
                grace_ms: 10_000,
                max_identities: None,
                identity_records: None,
            });
            ReplicationHost::new(game).size(&params, &terms)
        }
        _ => panic!("no row {row}"),
    }
    .unwrap();
    (
        on_time_cost_wu(&sizing.cost),
        client_budget_wu(&sizing.cost),
        netcore_server::budget::reservation_wu_per_s(&sizing.cost),
    )
}

/// Fix round 1, J (review CC8): what the shard reserves per tick, and the per-client budget it
/// closes against, for allocations at L32 arena, R32 and R64, through the catalogue entries
/// themselves. The shard feeds C19's formula the sim's declared figures (its state memory, its
/// declared step, its widest Snapshot or State message), so each is pinned here at its value, and is
/// at least the record's on-time figure, which is computed from measured sizes: the difference is
/// over-reservation, never under (C19 › CPU admission, "at the sim's declared state size").
#[test]
fn the_shards_reservations_are_the_declared_inputs_on_time_and_at_least_the_records() {
    let rec = record();
    // The last figure is the reservation, the on-time cost × the 60 Hz tick rate, in wu/s (review
    // RL2-4: C19 states it, so it is pinned too).
    for (row, on_time, budget, per_s) in [
        // The lockstep State message is the connection's widest server-to-client message, not the
        // widest arena State: +0.3%.
        ("L32 arena", 195_662_u64, 6_599_u64, 11_739_720_u64),
        // The world's field bytes are the game's whole declared state memory (7,880 B against 4,256
        // B of fields in memory), and the Snapshot its budget and widest header (1,120 B against
        // 1,096 B): +55%. The arena declares no tighter figure.
        ("R32", 655_725, 20_811, 39_343_500),
        // As R32's: +58%.
        ("R64", 3_820_786, 59_883, 229_247_160),
    ] {
        let (o, b, r) = shard_cost(row);
        assert_eq!(r, per_s, "{row}: the reservation per second");
        let (ro, rb) = (
            figure(&rec, row, "on-time"),
            figure(&rec, row, "per-client budget"),
        );
        println!(
            "{row}: shard on-time {o} wu (record {ro}), per-client budget {b} wu (record {rb})"
        );
        assert!(
            o >= ro,
            "{row}: the shard reserves {o} under the record's {ro}"
        );
        assert!(
            b >= rb,
            "{row}: the shard's client budget {b} under the record's {rb}"
        );
        assert_eq!((o, b), (on_time, budget), "{row}");
    }
}
