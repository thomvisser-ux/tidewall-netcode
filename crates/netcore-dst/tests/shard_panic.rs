//! M2-WP19 Done (7) under DST (SPEC §7 M2 exit; X3): a panic injected into one session's step ends
//! that session `internal`, and every other session's fast clients keep their R2 projection exactly,
//! paired against the same run without the panic.
//!
//! Controls, each seen to fail: the panicked session's own clients' records differ (the panic reached
//! the shard); and `shard_isolation.rs`'s planted coupling shows the projection sees cross-session
//! timing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test harness: a failed expectation is the test failing"
)]

#[path = "support/shard.rs"]
mod harness;

use std::cell::Cell;
use std::rc::Rc;

use harness::{Net, Rec, SIM_A, SIM_B, T0, arena_params, identity};
use netcore_proto::conn::v2::CloseReasonV2;
use netcore_proto::wire::v2::CloseReason as WireClose;
use netcore_server::session::LockstepHost;
use netcore_server::shard::{Call, Cause, Hosting};
use netcore_sim::arena::{Arena, ArenaInput, ArenaState};
use netcore_sim::wire::arena::{ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{Meter, PlayerCount, SimError, SimId, Simulation, Tick};

const T1: u64 = T0 + 5_000_000;
const END: u64 = T0 + 15_000_000;

/// The arena, whose step panics once its shared switch is on: a sim bug the shard must contain.
#[derive(Clone, Debug)]
struct Panicky {
    arena: Arena,
    armed: Rc<Cell<bool>>,
}

impl Simulation for Panicky {
    type Input = ArenaInput;
    type State = ArenaState;
    type InputCodec = ArenaInputCodec;
    type StateCodec = ArenaStateCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        self.arena.input_codec()
    }

    fn state_codec(&self) -> &ArenaStateCodec {
        self.arena.state_codec()
    }

    fn neutral_input(&self) -> ArenaInput {
        self.arena.neutral_input()
    }

    fn create(&self, seed: u32, players: PlayerCount) -> Result<ArenaState, SimError> {
        self.arena.create(seed, players)
    }

    fn step(
        &self,
        s: &mut ArenaState,
        row: &[ArenaInput],
        tick: Tick,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        assert!(!self.armed.get(), "an injected sim bug");
        self.arena.step(s, row, tick, meter)
    }

    fn max_step_wu(&self, players: PlayerCount) -> u64 {
        self.arena.max_step_wu(players)
    }

    fn sim_id(&self) -> SimId {
        self.arena.sim_id()
    }
}

/// A's two clients on the plain arena, B's two on the panicky one.
fn build(seed: u32, armed: &Rc<Cell<bool>>) -> Net {
    let catalogue = vec![
        Hosting {
            host: Box::new(LockstepHost::new(Arena::with_sim_id(SIM_A)).with_commit_records()),
            largest: arena_params(8, 1),
        },
        Hosting {
            host: Box::new(
                LockstepHost::new(Panicky {
                    arena: Arena::with_sim_id(SIM_B),
                    armed: Rc::clone(armed),
                })
                .with_commit_records(),
            ),
            largest: arena_params(8, 1),
        },
    ];
    let mut net = Net::new(seed, catalogue, Net::shard_config(512 << 20));
    let a = net.allocate(SIM_A, arena_params(2, 11));
    let b = net.allocate(SIM_B, arena_params(2, 12));
    net.add_client(a, identity(1), SIM_A);
    net.add_client(a, identity(2), SIM_A);
    net.add_client(b, identity(1), SIM_B);
    net.add_client(b, identity(2), SIM_B);
    net
}

#[test]
fn a_panic_in_one_sessions_step_leaves_every_other_sessions_r2_projection_unchanged() {
    for seed in [3_u32, 4] {
        let (calm, armed) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let mut base = build(seed, &calm);
        let mut perturbed = build(seed, &armed);
        base.run_until(T1);
        perturbed.run_until(T1);
        for i in 0..4 {
            assert!(base.connected(i) && perturbed.connected(i), "client {i}");
        }
        armed.set(true);
        base.run_until(END);
        perturbed.run_until(END);
        // The panic ended session B alone, `internal`, with its diagnostic.
        let d = perturbed.shard.poll_diagnostic().unwrap();
        assert_eq!(
            (d.call, d.cause, d.build),
            (Call::Update, Cause::Panic, SIM_B.0)
        );
        assert_eq!(base.shard.poll_diagnostic(), None);
        assert_eq!(perturbed.shard.signals().session_ends.panicked, 1);
        assert_eq!(perturbed.shard.signals().sessions, 1);
        for i in [2, 3] {
            assert_eq!(
                perturbed.clients[i].closed,
                Some(CloseReasonV2::Wire(WireClose::Internal)),
                "client {i}"
            );
        }
        // Session A's fast clients: every record exact, and not an empty agreement.
        for i in [0, 1] {
            let commits = base.clients[i]
                .record
                .iter()
                .filter(|r| matches!(r, Rec::Commit(..)))
                .count();
            assert!(commits > 500, "client {i}: {commits} commits");
            assert_eq!(
                base.clients[i].record, perturbed.clients[i].record,
                "seed {seed}: client {i}'s R2 projection moved"
            );
        }
        // Control: the panicked session's own clients' records did move.
        assert_ne!(base.clients[2].record, perturbed.clients[2].record);
    }
}
