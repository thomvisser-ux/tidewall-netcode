//! The kit's wasm32 leg (docs/m2/CONTRACTS.md C14 › The kit; budgets.md H5; SPEC §4.2; X4): each
//! reference sim built for wasm32 runs under wasmi. Per-tick hashes are identical native and
//! wasm32, hostile decoded states included, and the fuel the harness measures for each step, which
//! the sim does not report, stays within the band the sim declares of its declared cost.
//!
//! The guest is driven by a script: a list of operations this file writes while it runs the same
//! calls natively, and the replies it compares afterwards. See `guest/src/main.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use netcore_base::ErrorCode;
use netcore_base::codec::{Reader, Writer};
use netcore_base::hash::fnv1a32;
use netcore_base::runs::ItemCodec;
use netcore_sim::arena::Arena;
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::kit::sims::{ArenaFuzz, TicTacToeFuzz, arena_input};
use netcore_sim::kit::{KitRng, LockstepFuzz, world_hash};
use netcore_sim::tictactoe::TicTacToe;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, FuelBand, GameFuelBand, InputContext, Meter, PlayerCount, PlayerHandle,
    Simulation, StateCodec, Tick,
};
use wasmi::{Caller, Config, Engine, Linker, Module, Store};

const CREATE: u32 = 1;
const INPUT: u32 = 2;
const STEP: u32 = 3;
const CHARGED: u32 = 4;
const HASH: u32 = 5;
const LOAD_BYTE: u32 = 6;
const LOAD_END: u32 = 7;
const GAME_NEW: u32 = 8;
const GAME_JOIN: u32 = 9;
const GAME_APPLY: u32 = 10;
const GAME_STEP: u32 = 11;
const GAME_WORLD: u32 = 12;
const GAME_CHARGED: u32 = 13;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Builds the guest once per process. Its own target directory, so this nested cargo never waits
/// on the one that built this test.
fn guest_wasm() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let root = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| manifest_dir().join("../../target"), PathBuf::from);
        let target = root.join("sim-guest");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = Command::new(cargo)
            .current_dir(manifest_dir().join("guest"))
            .args(["build", "--release", "--locked"])
            .args(["--target", "wasm32-unknown-unknown"])
            .arg("--target-dir")
            .arg(&target)
            .output()
            .expect("cargo");
        assert!(
            out.status.success(),
            "the guest did not build:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(target.join("wasm32-unknown-unknown/release/netcore-sim-guest.wasm")).unwrap()
    })
}

/// One operation: its number and arguments.
type Op = (u32, [u32; 3]);

/// A reply: its value, and the fuel between handing out the op and receiving the reply.
#[derive(Clone, Copy, Debug, Default)]
struct Reply {
    value: i64,
    fuel: u64,
}

#[derive(Default)]
struct Host {
    script: Vec<Op>,
    next: usize,
    current: [u32; 3],
    fuel_at_op: u64,
    replies: Vec<Reply>,
}

/// Runs `script` in a fresh guest.
fn run(script: Vec<Op>) -> Vec<Reply> {
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, guest_wasm()).unwrap();
    let want = script.len();
    let mut store = Store::new(
        &engine,
        Host {
            script,
            replies: Vec::with_capacity(want),
            ..Host::default()
        },
    );
    store.set_fuel(u64::MAX / 2).unwrap();
    let mut linker = Linker::<Host>::new(&engine);
    linker
        .func_wrap("host", "op", |mut c: Caller<'_, Host>| -> u32 {
            let h = c.data_mut();
            let Some((number, args)) = h.script.get(h.next).copied() else {
                return 0;
            };
            h.next += 1;
            h.current = args;
            let fuel = c.get_fuel().unwrap();
            c.data_mut().fuel_at_op = fuel;
            number
        })
        .unwrap();
    linker
        .func_wrap("host", "arg", |c: Caller<'_, Host>, i: u32| -> u32 {
            c.data().current[i as usize]
        })
        .unwrap();
    linker
        .func_wrap("host", "reply", |mut c: Caller<'_, Host>, value: i64| {
            let now = c.get_fuel().unwrap();
            let h = c.data_mut();
            let fuel = h.fuel_at_op - now;
            h.replies.push(Reply { value, fuel });
        })
        .unwrap();
    let instance = linker.instantiate_and_start(&mut store, &module).unwrap();
    let main = instance
        .get_typed_func::<(i32, i32), i32>(&store, "main")
        .expect("a wasm32-unknown-unknown bin exports its C main");
    assert_eq!(main.call(&mut store, (0, 0)).unwrap(), 0);
    let replies = core::mem::take(&mut store.data_mut().replies);
    assert_eq!(replies.len(), want, "the guest answered every operation");
    replies
}

/// Ticks at the start of a leg whose fuel is not compared with the band: the first calls pay the
/// guest's allocator growth, which is the harness's cost and not the step's.
const WARM_TICKS: u32 = 2;

/// Whether `fuel` for `declared` work units is in `band`: the one comparison, used by every leg and
/// every control.
fn in_band(band: FuelBand, fuel: u64, declared: u64) -> bool {
    fuel >= u64::from(band.min_fuel_per_wu) * declared
        && fuel <= u64::from(band.max_fuel_per_wu) * declared
}

#[derive(Debug)]
struct Measured {
    steps: u32,
    faults: u32,
    min_per_wu: f64,
    max_per_wu: f64,
}

impl Measured {
    fn new() -> Self {
        Self {
            steps: 0,
            faults: 0,
            min_per_wu: f64::MAX,
            max_per_wu: 0.0,
        }
    }

    fn observe(&mut self, name: &str, band: FuelBand, fuel: u64, declared: u64) {
        assert!(declared > 0, "{name}: a metered step declared nothing");
        self.steps += 1;
        let per = fuel as f64 / declared as f64;
        self.min_per_wu = self.min_per_wu.min(per);
        self.max_per_wu = self.max_per_wu.max(per);
        assert!(
            in_band(band, fuel, declared),
            "{name}: {fuel} fuel for {declared} wu ({per:.2} per wu) outside {band:?}"
        );
    }
}

/// What one tick must reply, by its step op's index in the script.
struct Expected {
    tick: u32,
    step_at: usize,
    charged: u64,
    hash: i64,
    outcome: i64,
}

/// A lockstep sim's script, and what native did at each tick: an honest run, with one tick in 50
/// from a fuzzed, possibly hostile, state, so a state that faults for good does not eat the run.
fn lockstep_run<F: LockstepFuzz>(
    number: u32,
    fuzz: &F,
    seed: u32,
    ticks: u32,
) -> (Vec<Op>, Vec<Expected>) {
    let sim = fuzz.sim();
    let players = fuzz.players();
    let n = usize::from(players.get());
    let codec = sim.state_codec();
    let encode = |s: &<F::Sim as Simulation>::State| {
        let mut buf = vec![0_u8; codec.max_len()];
        let mut w = Writer::new(&mut buf);
        codec.encode(s, &mut w).unwrap();
        w.written().unwrap().to_vec()
    };
    let mut rng = KitRng::new(seed);
    let mut script: Vec<Op> = vec![(CREATE, [number, seed, u32::from(players.get())])];
    let mut honest = sim.create(seed, players).unwrap();
    let mut expected = Vec::new();
    for t in 0..ticks {
        let hostile = t % 50 == 49;
        let mut s = if hostile {
            fuzz.state(&mut rng).unwrap()
        } else {
            honest.clone()
        };
        for b in encode(&s) {
            script.push((LOAD_BYTE, [u32::from(b), 0, 0]));
        }
        script.push((LOAD_END, [0; 3]));
        let row: Vec<_> = (0..n).map(|_| fuzz.input(&mut rng)).collect();
        for input in &row {
            let mut b = [0_u8; 1];
            sim.input_codec()
                .encode(input, &mut Writer::new(&mut b))
                .unwrap();
            script.push((INPUT, [u32::from(b[0]), 0, 0]));
        }
        let mut meter = Meter::new(u64::MAX);
        let native = sim.step(&mut s, &row, Tick::new(t).unwrap(), &mut meter);
        script.push((STEP, [t, 0, 0]));
        let step_at = script.len() - 1;
        script.push((CHARGED, [0; 3]));
        script.push((HASH, [0; 3]));
        expected.push(Expected {
            tick: t,
            step_at,
            charged: meter.charged(),
            hash: i64::from(fnv1a32(&encode(&s))),
            outcome: native.map_or_else(|e| i64::from(e.code()), |()| 0),
        });
        if !hostile {
            honest = s;
        }
    }
    (script, expected)
}

/// The two runs compared: every outcome, charge and hash, and each clean step's fuel.
fn compare_lockstep(
    name: &str,
    band: FuelBand,
    declared: u64,
    script: &[Op],
    expected: &[Expected],
    replies: &[Reply],
) -> Measured {
    for (i, (op, r)) in script.iter().zip(replies).enumerate() {
        if matches!(op.0, CREATE | LOAD_END | INPUT) {
            assert_eq!(r.value, 0, "{name}: op {i}: {op:?}");
        }
    }
    let mut m = Measured::new();
    for e in expected {
        let step = replies[e.step_at];
        let t = e.tick;
        assert_eq!(
            step.value, e.outcome,
            "{name}: tick {t}: the two outcomes differ"
        );
        assert_eq!(
            u64::try_from(replies[e.step_at + 1].value).unwrap(),
            e.charged,
            "{name}: tick {t}: the charges differ"
        );
        assert_eq!(
            replies[e.step_at + 2].value,
            e.hash,
            "{name}: tick {t}: the hashes differ"
        );
        if step.value != 0 {
            m.faults += 1;
        } else if t >= WARM_TICKS {
            m.observe(name, band, step.fuel, declared);
        }
    }
    assert!(m.steps > 0, "{name}: no step measured");
    band_is_tight(name, band, &m, true);
    m
}

fn lockstep_leg<F: LockstepFuzz>(name: &str, number: u32, fuzz: &F, seed: u32) -> Measured {
    let sim = fuzz.sim();
    let band = sim
        .fuel_per_wu_band()
        .expect("a reference sim declares its band");
    let declared = sim.max_step_wu(fuzz.players());
    let (script, expected) = lockstep_run(number, fuzz, seed, 3_000);
    let replies = run(script.clone());
    compare_lockstep(name, band, declared, &script, &expected, &replies)
}

/// A band a sim declares has to say something: its top within twice the measured worst, and its
/// bottom within three times under the measured best. A band widened until nothing can leave it
/// fails here, where the fuel check alone would stay green. `top` is false where a smaller session
/// than the one the band is set for is measured.
fn band_is_tight(name: &str, band: FuelBand, m: &Measured, top: bool) {
    assert!(
        !top || f64::from(band.max_fuel_per_wu) <= 2.0 * m.max_per_wu.ceil(),
        "{name}: {band:?} is slack over a measured worst of {:.1}",
        m.max_per_wu
    );
    assert!(
        f64::from(band.min_fuel_per_wu) >= m.min_per_wu / 3.0,
        "{name}: {band:?} is slack under a measured best of {:.1}",
        m.min_per_wu
    );
}

#[test]
fn the_arena_hashes_identically_native_and_wasm32_within_its_fuel_band() {
    for players in [2_u8, 32] {
        let fuzz = ArenaFuzz {
            sim: Arena::new(),
            players: PlayerCount::new(players).unwrap(),
        };
        let m = lockstep_leg("arena", 0, &fuzz, 0x4A5E + u32::from(players));
        println!("arena/{players}: {m:?}");
        assert!(m.faults > 0, "the hostile states reached no fault: {m:?}");
    }
}

#[test]
fn tictactoe_hashes_identically_native_and_wasm32_within_its_fuel_band() {
    let fuzz = TicTacToeFuzz {
        sim: TicTacToe::new(),
        players: PlayerCount::new(2).unwrap(),
    };
    let m = lockstep_leg("tictactoe", 1, &fuzz, 0x77);
    println!("tictactoe: {m:?}");
    assert_eq!(m.faults, 0);
}

/// A replicated game's script, and native's worlds and charges, in script order.
struct GameRun {
    players: u32,
    script: Vec<Op>,
    worlds: Vec<u32>,
    charges: Vec<u64>,
    native: ArenaGame,
}

fn game_run(pickups: u32, players: u32, ticks: u32) -> GameRun {
    let options = ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    };
    let mut native = ArenaGame::new(options).unwrap();
    let mut script: Vec<Op> = vec![(GAME_NEW, [pickups, 1, 0])];
    for h in 1..=players {
        native.on_join(PlayerHandle::new(h)).unwrap();
        script.push((GAME_JOIN, [h, 0, 0]));
    }
    let mut rng = KitRng::new(0xABCD ^ players);
    let mut worlds = Vec::new();
    let mut charges = Vec::new();
    for t in 0..ticks {
        let tick = Tick::new(t).unwrap();
        for h in 1..=players {
            let input = arena_input(&mut rng);
            let ctx = InputContext {
                tick,
                view_tick_256: 0,
                repeated: false,
            };
            let mut meter = Meter::new(u64::MAX);
            native
                .apply_input(PlayerHandle::new(h), &input, ctx, &mut meter)
                .unwrap();
            charges.push(meter.charged());
            let byte = u32::from(ArenaInputCodec::byte(&input));
            script.push((GAME_APPLY, [h, byte, t]));
            script.push((GAME_CHARGED, [0; 3]));
        }
        let mut meter = Meter::new(u64::MAX);
        native.step(tick, &mut meter).unwrap();
        charges.push(meter.charged());
        script.push((GAME_STEP, [t, 0, 0]));
        script.push((GAME_CHARGED, [0; 3]));
        script.push((GAME_WORLD, [0; 3]));
        worlds.push(world_hash(&native));
    }
    GameRun {
        players,
        script,
        worlds,
        charges,
        native,
    }
}

/// The two runs compared: every world and charge, in script order, and each call's fuel.
fn compare_game(g: &GameRun, replies: &[Reply], band: GameFuelBand) -> (Measured, Measured) {
    let (mut applied, mut stepped) = (Measured::new(), Measured::new());
    let (mut tick, mut charged) = (0_usize, 0_usize);
    for (op, r) in g.script.iter().zip(replies) {
        match op.0 {
            GAME_NEW | GAME_JOIN => assert_eq!(r.value, 0, "{op:?}"),
            GAME_APPLY => {
                assert_eq!(r.value, 0, "{op:?}");
                if op.1[2] >= WARM_TICKS {
                    applied.observe(
                        "arena_replicated apply_input",
                        band.apply_input,
                        r.fuel,
                        g.native.max_apply_input_wu(),
                    );
                }
            }
            GAME_STEP => {
                assert_eq!(r.value, 0, "{op:?}");
                if op.1[0] >= WARM_TICKS {
                    stepped.observe(
                        "arena_replicated step",
                        band.step,
                        r.fuel,
                        g.native.max_step_wu(),
                    );
                }
            }
            GAME_CHARGED => {
                assert_eq!(
                    u64::try_from(r.value).unwrap(),
                    g.charges[charged],
                    "charge {charged} differs native and wasm32"
                );
                charged += 1;
            }
            GAME_WORLD => {
                assert_eq!(r.value, i64::from(g.worlds[tick]), "tick {tick}");
                tick += 1;
            }
            _ => panic!("{op:?}"),
        }
    }
    assert_eq!(tick, g.worlds.len(), "the worlds compared");
    assert_eq!(charged, g.charges.len(), "the charges compared");
    band_is_tight(
        "arena_replicated apply_input",
        band.apply_input,
        &applied,
        g.players >= R64_PLAYERS,
    );
    band_is_tight("arena_replicated step", band.step, &stepped, true);
    (applied, stepped)
}

/// The largest session the arena game's `apply_input` band is set for.
const R64_PLAYERS: u32 = 64;

/// R32 and R64: `apply_input` finds its avatar by a linear search, so its fuel grows with the
/// players while its charge is C14's flat 16 wu. The band has to hold at the largest session, so its
/// top is only tight there.
fn game_leg(pickups: u32, players: u32, ticks: u32) {
    let g = game_run(pickups, players, ticks);
    let replies = run(g.script.clone());
    let band = g.native.fuel_per_wu_band().expect("declared");
    let (applied, stepped) = compare_game(&g, &replies, band);
    println!("arena_replicated/{players}: apply {applied:?}; step {stepped:?}");
}

#[test]
fn arena_replicated_worlds_match_native_and_wasm32_at_r32() {
    game_leg(468, 32, 300);
}

#[test]
fn arena_replicated_worlds_match_native_and_wasm32_at_r64() {
    game_leg(1_936, R64_PLAYERS, 60);
}

/// The comparison the wasm leg rests on must be able to fail: a charge or a world that differs in
/// any position, with the real replies, is refused. Deleting either assert fails this.
#[test]
fn the_game_comparison_fails_on_a_differing_charge_or_world() {
    let g = game_run(468, 2, 4);
    let band = g.native.fuel_per_wu_band().unwrap();
    let replies = run(g.script.clone());
    compare_game(&g, &replies, band);
    let refused = |f: &dyn Fn(&mut GameRun)| {
        let mut t = game_run(468, 2, 4);
        f(&mut t);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            compare_game(&t, &replies, band)
        }))
        .is_err()
    };
    assert!(refused(&|t| t.charges[0] += 1), "an apply_input's charge");
    assert!(
        refused(&|t| {
            let i = t.charges.len() - 1;
            t.charges[i] += 1;
        }),
        "a step's charge"
    );
    assert!(refused(&|t| t.worlds[3] ^= 1), "a world");
    assert!(
        refused(&|t| {
            t.charges.push(0);
        }),
        "a charge never compared"
    );
    assert!(
        refused(&|t| {
            t.worlds.push(0);
        }),
        "a world never compared"
    );
}

/// And the lockstep comparison: an outcome, a charge or a hash.
#[test]
fn the_lockstep_comparison_fails_on_a_differing_outcome_charge_or_hash() {
    let sim = Arena::new();
    let fuzz = ArenaFuzz {
        sim,
        players: PlayerCount::new(2).unwrap(),
    };
    let band = sim.fuel_per_wu_band().unwrap();
    let declared = sim.max_step_wu(fuzz.players);
    let (script, expected) = lockstep_run(0, &fuzz, 5, 6);
    let replies = run(script.clone());
    compare_lockstep("control", band, declared, &script, &expected, &replies);
    let refused = |f: &dyn Fn(&mut Expected)| {
        let (_, mut tampered) = lockstep_run(0, &fuzz, 5, 6);
        f(&mut tampered[3]);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            compare_lockstep("control", band, declared, &script, &tampered, &replies)
        }))
        .is_err()
    };
    assert!(refused(&|e| e.outcome += 1), "an outcome");
    assert!(refused(&|e| e.charged += 1), "a charge");
    assert!(refused(&|e| e.hash += 1), "a hash");
}

/// A band widened until nothing can leave it fails, each way, though the fuel check stays green.
#[test]
fn a_slack_band_is_refused() {
    let mut m = Measured::new();
    m.min_per_wu = 17.0;
    m.max_per_wu = 80.0;
    let band = |min_fuel_per_wu, max_fuel_per_wu| FuelBand {
        min_fuel_per_wu,
        max_fuel_per_wu,
    };
    band_is_tight("control", band(8, 128), &m, true);
    let slack = |b: FuelBand, top: bool| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            band_is_tight("control", b, &m, top);
        }))
        .is_err()
    };
    assert!(slack(band(8, 12_800), true), "128 widened to 12,800");
    assert!(
        !slack(band(8, 12_800), false),
        "the top is only read at the largest session"
    );
    assert!(slack(band(1, 128), true), "the bottom widened");
}

/// The comparison itself, at each edge.
#[test]
fn in_band_holds_at_its_edges() {
    let band = FuelBand {
        min_fuel_per_wu: 3,
        max_fuel_per_wu: 7,
    };
    let d = 10;
    for (fuel, want) in [(29, false), (30, true), (70, true), (71, false)] {
        assert_eq!(in_band(band, fuel, d), want, "{fuel}");
    }
}

/// `observe`, the check every leg runs: it passes in band and panics out of it. Deleting its
/// assert fails this. The panic is `observe`'s own, not this test's re-implementation.
fn observe_refuses(band: FuelBand, fuel: u64, declared: u64) -> bool {
    std::panic::catch_unwind(|| Measured::new().observe("control", band, fuel, declared)).is_err()
}

/// A control per band. A step's real fuel is scaled by more than the band's own span, `max / min`,
/// so it must leave the band either way: a fixed ×10 would stay inside tictactoe's 64×.
fn band_control(name: &str, band: FuelBand, fuel: u64, declared: u64) {
    assert!(
        !observe_refuses(band, fuel, declared),
        "{name}: {fuel} for {declared}"
    );
    let factor = u64::from(band.max_fuel_per_wu / band.min_fuel_per_wu) + 1;
    assert!(
        observe_refuses(band, fuel * factor, declared),
        "{name}: over"
    );
    assert!(
        observe_refuses(band, fuel / factor, declared),
        "{name}: under"
    );
}

#[test]
fn the_fuel_check_fails_out_of_band_for_every_declared_band() {
    let players = PlayerCount::new(32).unwrap();
    let sim = Arena::new();
    let mut script: Vec<Op> = vec![(CREATE, [0, 1, 32])];
    for t in 0..2 {
        script.extend(std::iter::repeat_n((INPUT, [5, 0, 0]), 32));
        script.push((STEP, [t, 0, 0]));
    }
    let last = *run(script).last().unwrap();
    assert_eq!(last.value, 0);
    band_control(
        "arena",
        sim.fuel_per_wu_band().unwrap(),
        last.fuel,
        sim.max_step_wu(players),
    );

    let sim = TicTacToe::new();
    let two = PlayerCount::new(2).unwrap();
    let mut script: Vec<Op> = vec![(CREATE, [1, 1, 2])];
    for (t, cell) in [(0, 4), (1, 5)] {
        script.push((INPUT, [cell, 0, 0]));
        script.push((INPUT, [9, 0, 0]));
        script.push((STEP, [t, 0, 0]));
    }
    let last = *run(script).last().unwrap();
    assert_eq!(last.value, 0);
    band_control(
        "tictactoe",
        sim.fuel_per_wu_band().unwrap(),
        last.fuel,
        sim.max_step_wu(two),
    );

    let game = ArenaGame::new(ArenaOptions {
        pickups: 468,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let band = game.fuel_per_wu_band().unwrap();
    let mut script: Vec<Op> = vec![(GAME_NEW, [468, 1, 0]), (GAME_JOIN, [1, 0, 0])];
    for t in 0..3 {
        script.push((GAME_APPLY, [1, 5, t]));
        script.push((GAME_STEP, [t, 0, 0]));
    }
    let replies = run(script);
    let (apply, step) = (replies[replies.len() - 2], replies[replies.len() - 1]);
    assert_eq!((apply.value, step.value), (0, 0));
    band_control(
        "game apply_input",
        band.apply_input,
        apply.fuel,
        game.max_apply_input_wu(),
    );
    band_control("game step", band.step, step.fuel, game.max_step_wu());
}

/// A control: the comparison must be able to fail. A guest stepped with another input hashes
/// differently from the native sim. And the guest decodes what it is given: a refused state is the
/// same typed code on both.
#[test]
fn the_hash_comparison_sees_a_diverged_input() {
    let sim = Arena::new();
    let players = PlayerCount::new(2).unwrap();
    let mut s = sim.create(9, players).unwrap();
    sim.step(
        &mut s,
        &[sim.neutral_input(); 2],
        Tick::ZERO,
        &mut Meter::new(u64::MAX),
    )
    .unwrap();
    let mut buf = vec![0_u8; sim.state_codec().max_len()];
    let mut w = Writer::new(&mut buf);
    sim.state_codec().encode(&s, &mut w).unwrap();
    let native = i64::from(fnv1a32(w.written().unwrap()));
    // The guest moves right; the native sim stood still.
    let bad = [0_u8; 3];
    let refused = sim
        .state_codec()
        .decode(&mut Reader::new(&bad))
        .unwrap_err();
    let mut script: Vec<Op> = vec![
        (CREATE, [0, 9, 2]),
        (INPUT, [0b0110, 0, 0]),
        (INPUT, [0b0101, 0, 0]),
        (STEP, [0, 0, 0]),
        (HASH, [0; 3]),
    ];
    script.extend(bad.iter().map(|b| (LOAD_BYTE, [u32::from(*b), 0, 0])));
    script.push((LOAD_END, [0; 3]));
    let replies = run(script);
    assert_eq!(replies[3].value, 0);
    assert_ne!(replies[4].value, native);
    assert_eq!(replies.last().unwrap().value, i64::from(refused.code()));
}

/// The guest imports nothing but the host's three functions. Its source rule is checklist item 3's
/// narrow exception, which `tools/check-settings.ts` holds.
#[test]
fn the_guest_imports_only_the_host() {
    let engine = Engine::default();
    let module = Module::new(&engine, guest_wasm()).unwrap();
    let imports: Vec<String> = module
        .imports()
        .map(|i| format!("{}.{}", i.module(), i.name()))
        .collect();
    assert_eq!(imports.len(), 3, "{imports:?}");
    for i in &imports {
        assert!(i.starts_with("host."), "{i}");
    }
}

/// The band check runs inside each comparison, so a leg cannot drop it: a slack band fails each one,
/// and only the largest session's `apply_input` top is held tight.
#[test]
fn each_comparison_holds_its_band_tight() {
    let sim = Arena::new();
    let fuzz = ArenaFuzz {
        sim,
        players: PlayerCount::new(2).unwrap(),
    };
    let declared = sim.max_step_wu(fuzz.players);
    let honest = sim.fuel_per_wu_band().unwrap();
    let (script, expected) = lockstep_run(0, &fuzz, 5, 6);
    let replies = run(script.clone());
    let lockstep = |band: FuelBand| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            compare_lockstep("control", band, declared, &script, &expected, &replies)
        }))
        .is_ok()
    };
    assert!(lockstep(honest));
    assert!(
        !lockstep(FuelBand {
            max_fuel_per_wu: 2_400,
            ..honest
        }),
        "lockstep's top"
    );
    assert!(
        !lockstep(FuelBand {
            min_fuel_per_wu: 1,
            ..honest
        }),
        "lockstep's bottom"
    );

    let r64 = game_run(1_936, R64_PLAYERS, 3);
    let replies = run(r64.script.clone());
    let band = r64.native.fuel_per_wu_band().unwrap();
    let game = |g: &GameRun, replies: &[Reply], band: GameFuelBand| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            compare_game(g, replies, band)
        }))
        .is_ok()
    };
    assert!(game(&r64, &replies, band));
    let slack_top = FuelBand {
        max_fuel_per_wu: 12_800,
        ..band.apply_input
    };
    assert!(
        !game(
            &r64,
            &replies,
            GameFuelBand {
                apply_input: slack_top,
                ..band
            }
        ),
        "R64's apply top"
    );
    let slack_step = FuelBand {
        max_fuel_per_wu: 800,
        ..band.step
    };
    assert!(
        !game(
            &r64,
            &replies,
            GameFuelBand {
                step: slack_step,
                ..band
            }
        ),
        "the game step's top"
    );

    // Below R64 the apply band's top is set for a larger session, so it is not held tight there.
    let small = game_run(468, 32, 3);
    let replies = run(small.script.clone());
    assert!(
        game(
            &small,
            &replies,
            GameFuelBand {
                apply_input: slack_top,
                ..band
            }
        ),
        "R32's apply top"
    );
}
