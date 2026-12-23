//! M2-WP19 Done (3), M2WP3-HANDLE-CHURN: join and leave churn through a replication session is held
//! under the game's `max_handle()`. Handles are never reused (C14, C15), so each new identity's join
//! spends one for good; admission refuses a new identity with `session_full` once its join would make
//! the issued handles reach `max_handle()`, and the model never meets `HandlesExhausted`.

use std::num::NonZeroU32;

use netcore_proto::conn::v2::ClientClose;
use netcore_proto::wire::v2::RefuseReason;
use netcore_replication::server::ServerConfig as RepBase;
use netcore_sim::arena::ArenaInput;
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, SimId,
    Tick,
};

use super::rig::{Outcome, Rig, SECOND, id};
use crate::session::{ReplicationHost, ReplicationParams, SessionParams};
use crate::shard::Hosting;

/// The arena game with a small `max_handle()`, so churn reaches it in a test.
#[derive(Clone, Debug)]
pub struct Small {
    game: ArenaGame,
    max_handle: u32,
}

impl Authoritative for Small {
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

    fn on_join(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.game.on_join(player)
    }

    fn on_leave(&mut self, player: PlayerHandle) -> Result<(), SimError> {
        self.game.on_leave(player)
    }

    fn apply_input(
        &mut self,
        player: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        self.game.apply_input(player, input, ctx, meter)
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        self.game.step(tick, meter)
    }

    fn max_step_wu(&self) -> u64 {
        self.game.max_step_wu()
    }

    fn max_apply_input_wu(&self) -> u64 {
        self.game.max_apply_input_wu()
    }

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        self.game.max_state_mem_bytes(slots)
    }

    fn sim_id(&self) -> SimId {
        self.game.sim_id()
    }

    fn input_codec_id(&self) -> &'static str {
        self.game.input_codec_id()
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.game.entities()
    }

    fn max_handle(&self) -> u32 {
        self.max_handle
    }
}

const MAX_HANDLE: u32 = 6;

pub fn rig_and_sim() -> (Rig, SimId) {
    rig()
}

pub fn small_game() -> Small {
    Small {
        game: ArenaGame::new(ArenaOptions {
            pickups: 4,
            moving_pickups: false,
            interest_radius_mm: None,
        })
        .unwrap(),
        max_handle: MAX_HANDLE,
    }
}

fn rig() -> (Rig, SimId) {
    let game = ArenaGame::new(ArenaOptions {
        pickups: 4,
        moving_pickups: false,
        interest_radius_mm: None,
    })
    .unwrap();
    let sim = game.sim_id();
    let rig = Rig::with_extra(
        64,
        512 << 20,
        4,
        1 << 20,
        vec![Hosting {
            host: Box::new(ReplicationHost::new(Small {
                game,
                max_handle: MAX_HANDLE,
            })),
            largest: params(),
        }],
    )
    .unwrap();
    (rig, sim)
}

pub fn params() -> SessionParams {
    SessionParams::Replication(ReplicationParams {
        base: RepBase::new(),
        max_world_entities: 64,
        max_players: 4,
        max_game_entities: 64,
        grace_ms: 100,
        max_identities: NonZeroU32::new(64),
        identity_records: None,
    })
}

#[test]
fn churn_is_held_under_max_handle_and_a_holder_still_rejoins() {
    let (mut rig, sim) = rig();
    let a = rig.allocate_params(sim, params()).unwrap();
    // One identity stays throughout: handle 1.
    assert_eq!(rig.connect_sim(a, id(100), sim), Outcome::Connected);
    // New identities join and leave, each spending a handle for good.
    let mut n = 0;
    loop {
        let who = id(n);
        let mut p = rig.attempt(a, who, sim);
        match rig.exchange(&mut p, a, who) {
            Outcome::Connected => {}
            Outcome::Refused(RefuseReason::SessionFull) => break,
            other => panic!("churn {n}: {other:?}"),
        }
        n += 1;
        // The client leaves; once its 100 ms grace period ends, an update releases its handle.
        p.conn.disconnect(ClientClose::Closed).unwrap();
        rig.round(&mut p);
        rig.advance(SECOND / 5);
        assert_eq!(rig.conn_of(a, who), None);
        assert!(n < 2 * MAX_HANDLE, "churn never reached the limit");
    }
    // Four churned (handles 2 to 5) beside the stayer's 1: a fifth new identity would issue the
    // sixth, reaching max_handle(), so it is refused, typed, and the model never refused a join.
    assert_eq!(n, 4);
    assert_eq!(rig.shard.handles_issued(a), Some(u64::from(MAX_HANDLE) - 1));
    assert_eq!(
        rig.shard.signals().join_refused,
        crate::signals::JoinRefusals::default()
    );
    assert_eq!(rig.shard.signals().admission.session_full, 1);
    // A holder's rejoin still passes at the limit: it spends no handle.
    assert_eq!(rig.connect_sim(a, id(100), sim), Outcome::Connected);
    assert_eq!(rig.shard.handles_issued(a), Some(u64::from(MAX_HANDLE) - 1));
}
