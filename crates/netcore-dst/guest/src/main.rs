//! The reference sims as a wasm32 program, driven by the host in
//! `crates/netcore-dst/tests/kit_wasm.rs`. The repository's one FFI boundary (settings checklist
//! item 3): a wasm guest cannot reach its host without an import block, which the lint refuses even
//! for `safe fn`, so this crate denies where the others forbid. The block is the one thing allowed;
//! nothing here calls through a raw pointer or holds an unsafe block, and only integers cross.
//!
//! The host answers [`op`] with the next operation and its arguments, the guest runs it and answers
//! [`reply`]; the host reads its fuel at those two calls, which the sim cannot see. A reply's
//! value is 0 for success, otherwise the refused call's error code, or the value the op asks for.

#![deny(unsafe_code)]

use netcore_sim::arena::Arena;
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::base::ErrorCode;
use netcore_sim::base::codec::{CodecError, Reader, Writer};
use netcore_sim::base::hash::fnv1a32;
use netcore_sim::base::runs::ItemCodec;
use netcore_sim::kit::world_hash;
use netcore_sim::tictactoe::TicTacToe;
use netcore_sim::{
    Authoritative, InputContext, Meter, PlayerCount, PlayerHandle, SimError, Simulation,
    StateCodec, Tick,
};

#[allow(
    unsafe_code,
    reason = "the FFI boundary: three safe integer imports from the test host"
)]
#[link(wasm_import_module = "host")]
unsafe extern "C" {
    /// The next operation (see `main`), or 0 to end.
    safe fn op() -> u32;
    /// The current operation's argument `i`.
    safe fn arg(i: u32) -> u32;
    /// The current operation's result.
    safe fn reply(value: i64);
}

/// A reply for an operation with nothing to run on.
const NOT_CREATED: i64 = -1;
/// A reply for a sim or operation number the guest does not know.
const UNKNOWN: i64 = -2;

struct Run<S: Simulation> {
    sim: S,
    state: S::State,
    row: Vec<S::Input>,
    charged: u64,
}

fn outcome<E: ErrorCode>(r: Result<(), E>) -> i64 {
    match r {
        Ok(()) => 0,
        Err(e) => i64::from(e.code()),
    }
}

impl<S: Simulation> Run<S> {
    fn new(sim: S, seed: u32, players: u32) -> Result<Self, SimError> {
        let players = u8::try_from(players).map_err(|_| SimError::PlayerCount)?;
        let state = sim.create(seed, PlayerCount::new(players)?)?;
        Ok(Self {
            sim,
            state,
            row: Vec::new(),
            charged: 0,
        })
    }

    fn input(&mut self, byte: u32) -> Result<(), CodecError> {
        let bytes = [byte.to_le_bytes()[0]];
        let input = self.sim.input_codec().decode(&mut Reader::new(&bytes))?;
        self.row.push(input);
        Ok(())
    }

    fn step(&mut self, tick: u32) -> Result<(), SimError> {
        let tick = Tick::new(tick)?;
        let mut meter = Meter::new(u64::MAX);
        let r = self.sim.step(&mut self.state, &self.row, tick, &mut meter);
        self.charged = meter.charged();
        self.row.clear();
        r
    }

    /// The state's FNV-1a over its encoding, or the encode's refusal as a negative code.
    fn hash(&self) -> i64 {
        let mut buf = vec![0_u8; self.sim.state_codec().max_len()];
        let mut w = Writer::new(&mut buf);
        let hash = self
            .sim
            .state_codec()
            .encode(&self.state, &mut w)
            .and_then(|()| w.written().map(fnv1a32));
        match hash {
            Ok(h) => i64::from(h),
            Err(e) => -i64::from(e.code()),
        }
    }

    fn load(&mut self, bytes: &[u8]) -> i64 {
        match self.sim.state_codec().decode(&mut Reader::new(bytes)) {
            Ok(s) => {
                self.state = s;
                0
            }
            Err(e) => i64::from(e.code()),
        }
    }
}

enum Lockstep {
    None,
    Arena(Run<Arena>),
    TicTacToe(Run<TicTacToe>),
}

/// Runs one lockstep operation, on whichever sim is live.
macro_rules! live {
    ($sim:expr, $run:ident => $e:expr) => {
        match $sim {
            Lockstep::None => NOT_CREATED,
            Lockstep::Arena($run) => $e,
            Lockstep::TicTacToe($run) => $e,
        }
    };
}

fn game_tick_ctx(tick: u32) -> Result<InputContext, SimError> {
    Ok(InputContext {
        tick: Tick::new(tick)?,
        view_tick_256: 0,
        repeated: false,
    })
}

fn main() {
    let mut sim = Lockstep::None;
    let mut game: Option<ArenaGame> = None;
    let mut load: Vec<u8> = Vec::new();
    let mut game_charged = 0_u64;
    loop {
        let value = match op() {
            0 => return,
            // create(sim, seed, players)
            1 => match arg(0) {
                0 => match Run::new(Arena::new(), arg(1), arg(2)) {
                    Ok(r) => {
                        sim = Lockstep::Arena(r);
                        0
                    }
                    Err(e) => i64::from(e.code()),
                },
                1 => match Run::new(TicTacToe::new(), arg(1), arg(2)) {
                    Ok(r) => {
                        sim = Lockstep::TicTacToe(r);
                        0
                    }
                    Err(e) => i64::from(e.code()),
                },
                _ => UNKNOWN,
            },
            // input(byte)
            2 => live!(&mut sim, r => outcome(r.input(arg(0)))),
            // step(tick)
            3 => live!(&mut sim, r => outcome(r.step(arg(0)))),
            // charged()
            4 => live!(&sim, r => i64::try_from(r.charged).unwrap_or(UNKNOWN)),
            // hash()
            5 => live!(&sim, r => r.hash()),
            // load_byte(byte)
            6 => {
                load.push(arg(0).to_le_bytes()[0]);
                0
            }
            // load_end()
            7 => {
                let bytes = core::mem::take(&mut load);
                live!(&mut sim, r => r.load(&bytes))
            }
            // game_new(pickups, moving)
            8 => match ArenaGame::new(ArenaOptions {
                pickups: arg(0),
                moving_pickups: arg(1) != 0,
                interest_radius_mm: None,
            }) {
                Ok(g) => {
                    game = Some(g);
                    0
                }
                Err(e) => i64::from(e.code()),
            },
            // game_join(player)
            9 => match &mut game {
                None => NOT_CREATED,
                Some(g) => outcome(g.on_join(PlayerHandle::new(arg(0)))),
            },
            // game_apply(player, byte, tick)
            10 => match &mut game {
                None => NOT_CREATED,
                Some(g) => {
                    let bytes = [arg(1).to_le_bytes()[0]];
                    match g.input_codec().decode(&mut Reader::new(&bytes)) {
                        Err(e) => i64::from(e.code()),
                        Ok(input) => match game_tick_ctx(arg(2)) {
                            Err(e) => i64::from(e.code()),
                            Ok(ctx) => {
                                let mut meter = Meter::new(u64::MAX);
                                let player = PlayerHandle::new(arg(0));
                                let r = g.apply_input(player, &input, ctx, &mut meter);
                                game_charged = meter.charged();
                                outcome(r)
                            }
                        },
                    }
                }
            },
            // game_step(tick)
            11 => match (&mut game, Tick::new(arg(0))) {
                (None, _) => NOT_CREATED,
                (_, Err(e)) => i64::from(e.code()),
                (Some(g), Ok(tick)) => {
                    let mut meter = Meter::new(u64::MAX);
                    let r = g.step(tick, &mut meter);
                    game_charged = meter.charged();
                    outcome(r)
                }
            },
            // game_world()
            12 => game
                .as_ref()
                .map_or(NOT_CREATED, |g| i64::from(world_hash(g))),
            // game_charged()
            13 => i64::try_from(game_charged).unwrap_or(UNKNOWN),
            _ => UNKNOWN,
        };
        reply(value);
    }
}
