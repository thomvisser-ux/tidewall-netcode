//! The sessions a shard hosts (docs/m2/CONTRACTS.md C19 › The shard; C13; C15v2), behind one
//! object-safe trait so one shard hosts any sim of either model, and the per-session link.
//!
//! - **[`SimHost`]**, the catalogue entry a shard is built with: a sim or game and the session
//!   configuration it builds from an allocation's parameters. The session's `simId` is always the
//!   sim's own (`Simulation::sim_id`, `Authoritative::sim_id`), never the requester's (X4).
//! - The hosted session and the link it is handed are crate-private (`hosted`): the link is the
//!   endpoint narrowed to the session's own peers, so one session's model cannot send to, close or
//!   read another session's connections (R2).

use std::num::NonZeroU32;

use netcore_lockstep::ServerError as LockstepError;
use netcore_lockstep::server::ServerConfig as LockstepBase;
use netcore_lockstep::server::v2::{
    self as ls, ServerConfigV2 as LockstepConfig, ServerV2 as LockstepServer,
};
use netcore_proto::ConnId;
use netcore_proto::conn::v2::{ConnectionConfig, used_token_entry_bytes};
use netcore_replication::server::ServerConfig as ReplicationBase;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2 as ReplicationConfig};
use netcore_sim::{Authoritative, SimId, Simulation, StateCodec};

use crate::alloc_agent::{AllocationError, IDENTITIES_PER_SLOT};

/// C19's default `identity_records` per slot.
pub const RECORDS_PER_SLOT: u32 = 8;
use crate::budget::SessionCostInput;
use crate::hosted::{Hosted, Lockstep, Replication};
use netcore_replication::wire::SNAPSHOT_HEADER_MAX_LEN;

/// Which model a session runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Model {
    /// Lockstep (C15v2).
    Lockstep,
    /// Replication (C15v2).
    Replication,
}

/// A lockstep session's parameters (C19 › Allocations): its v1 part (slots, tick rate, seed,
/// hash interval, history, lead), the grace period and the most bytes one input encodes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockstepParams {
    /// Slots, tick rate, seed and the windows.
    pub base: LockstepBase,
    /// The grace period a closed connection's slot is held for, in µs (C13).
    pub grace_us: u64,
    /// The most bytes one input encodes to.
    pub input_max_bytes: NonZeroU32,
    /// C19's `max_identities`; `None` is 16 × slots.
    pub max_identities: Option<NonZeroU32>,
    /// C19's `identity_records`, the table size above which a new identity evicts; `None` is
    /// 8 × slots. At least the slots and at most `max_identities`.
    pub identity_records: Option<NonZeroU32>,
}

/// A replication session's parameters (C19 › Allocations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplicationParams {
    /// Tick rate, snapshot rate and budget, input queue and history.
    pub base: ReplicationBase,
    /// A client's world cap.
    pub max_world_entities: u32,
    /// Identities holding a handle at once: the session's slots.
    pub max_players: u32,
    /// The most entities the game's own world ever holds.
    pub max_game_entities: u32,
    /// The grace period, in ms (C13).
    pub grace_ms: u32,
    /// C19's `max_identities`; `None` is 16 × `max_players`.
    pub max_identities: Option<NonZeroU32>,
    /// C19's `identity_records`; `None` is 8 × `max_players`. At least `max_players` and at most
    /// `max_identities`.
    pub identity_records: Option<NonZeroU32>,
}

/// An allocation's session parameters, by model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionParams {
    /// A lockstep session.
    Lockstep(LockstepParams),
    /// A replication session.
    Replication(ReplicationParams),
}

/// What the shard passes every session it builds (C19): terms of the core, not of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The slice a sliced fold encodes per tick: the per-tick share less the slice's own hash and
    /// copy charges (C19 › Lockstep state admission; [`crate::budget::slice_bytes`]).
    pub slice_bytes: NonZeroU32,
}

/// What admission needs to know of a session before it exists (C19 › The memory budget).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizing {
    /// The model.
    pub model: Model,
    /// Its slots or players.
    pub capacity: u32,
    /// C19's `max_identities`: the agent issues to no more distinct identities.
    pub max_identities: u32,
    /// C19's `identity_records`: above it a new identity's record evicts the least recently used
    /// evictable one.
    pub identity_records: u32,
    /// The model's whole `reservation()`, in bytes.
    pub reservation_bytes: u64,
    /// The used-token partition share (M2-E17): the allocation's token cap × one entry's bytes.
    pub token_share_bytes: u64,
    /// What the shard and the agent keep for the allocation beside the session: its identity
    /// records, its issuance windows, its join order, its connections' entries
    /// ([`crate::shard::shard_share_bytes`]).
    pub shard_share_bytes: u64,
    /// What a connection takes from it, with the allocation's token cap (C7v2).
    pub connection: ConnectionConfig,
    /// What its CPU cost and client budget are computed from (C19 › CPU admission).
    pub cost: SessionCostInput,
}

impl Sizing {
    /// The memory the allocation reserves: the session and its token share.
    ///
    /// # Errors
    /// [`AllocationError::Config`] past `u64`.
    pub fn total_bytes(&self) -> Result<u64, AllocationError> {
        self.reservation_bytes
            .checked_add(self.token_share_bytes)
            .and_then(|n| n.checked_add(self.shard_share_bytes))
            .ok_or(AllocationError::Config)
    }
}

/// The allocation's cap on live used-token entries: handshake.md §2.3's default, 4 × slots + 8.
fn token_cap(capacity: u32) -> Result<u32, AllocationError> {
    capacity
        .checked_mul(4)
        .and_then(|n| n.checked_add(8))
        .ok_or(AllocationError::Config)
}

/// `max_identities`: the allocation's, or 16 × its capacity (C19).
fn identities(capacity: u32, asked: Option<NonZeroU32>) -> Result<u32, AllocationError> {
    match asked {
        Some(n) => Ok(n.get()),
        None => capacity
            .checked_mul(IDENTITIES_PER_SLOT)
            .ok_or(AllocationError::Config),
    }
}

/// `identity_records`: the allocation's, or 8 × its capacity (C19), within [capacity,
/// `max_identities`].
fn records(
    capacity: u32,
    max_identities: u32,
    asked: Option<NonZeroU32>,
) -> Result<u32, AllocationError> {
    let n = match asked {
        Some(n) => n.get(),
        None => capacity
            .checked_mul(RECORDS_PER_SLOT)
            .ok_or(AllocationError::Config)?
            .min(max_identities),
    };
    if n < capacity || n > max_identities {
        return Err(AllocationError::Config);
    }
    Ok(n)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one per Sizing field it fills; a builder would only rename them"
)]
fn sizing(
    model: Model,
    capacity: u32,
    max_identities: u32,
    identity_records: u32,
    reservation_bytes: u64,
    mut connection: ConnectionConfig,
    cost: SessionCostInput,
) -> Result<Sizing, AllocationError> {
    let cap = token_cap(capacity)?;
    connection.token_cap = Some(cap);
    let token_share_bytes = u64::from(cap)
        .checked_mul(used_token_entry_bytes())
        .ok_or(AllocationError::Config)?;
    Ok(Sizing {
        model,
        capacity,
        max_identities,
        identity_records,
        reservation_bytes,
        token_share_bytes,
        shard_share_bytes: crate::shard::shard_share_bytes(capacity, max_identities)?,
        connection,
        cost,
    })
}

/// What a shard's catalogue holds per sim (C19 › Allocations: "creates a session from its model,
/// sim, `simId`, ..."). Object-safe, so one shard hosts sims of both models.
pub trait SimHost {
    /// The sim's own `simId`.
    fn sim_id(&self) -> SimId;
    /// The model it runs under.
    fn model(&self) -> Model;
    /// The session `params` would build, sized, without building it.
    ///
    /// # Errors
    /// [`AllocationError::Config`] for parameters outside their domain or of the other model, and
    /// the lockstep state refusals (`StateNeedsSlicing`, `SliceTooSmall`,
    /// `SlicesExceedHashInterval`).
    fn size(&self, params: &SessionParams, terms: &Terms) -> Result<Sizing, AllocationError>;
    /// Builds the session.
    ///
    /// # Errors
    /// As [`SimHost::size`], and the model's own refusal at construction.
    #[doc(hidden)]
    fn build(
        &self,
        params: &SessionParams,
        terms: &Terms,
    ) -> Result<Box<dyn Hosted>, AllocationError>;
}

/// A lockstep sim, as a catalogue entry.
#[derive(Clone, Debug)]
pub struct LockstepHost<S> {
    sim: S,
    #[cfg(feature = "test-hooks")]
    commit_records: bool,
}

impl<S: Simulation + Clone> LockstepHost<S> {
    /// The entry for `sim`.
    pub const fn new(sim: S) -> Self {
        Self {
            sim,
            #[cfg(feature = "test-hooks")]
            commit_records: false,
        }
    }

    /// Keeps C15v2's commit records, for DST's R2 projection (test only).
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub const fn with_commit_records(mut self) -> Self {
        self.commit_records = true;
        self
    }

    fn config(
        &self,
        params: &SessionParams,
        terms: &Terms,
    ) -> Result<LockstepConfig, AllocationError> {
        let SessionParams::Lockstep(p) = params else {
            return Err(AllocationError::Config);
        };
        let config = LockstepConfig::new(
            &self.sim,
            self.sim.sim_id().0,
            p.base,
            p.grace_us,
            p.input_max_bytes,
        )
        .map_err(lockstep_refusal)?
        .with_slice_bytes(terms.slice_bytes);
        let slots = u32::from(p.base.player_count().get());
        let config = config
            .with_max_identities(identities(slots, p.max_identities)?)
            .map_err(lockstep_refusal)?;
        // The state rules (`ServerConfigV2::validate`) are the session's own: `ServerV2::new` judges
        // them at `build`, before anything is reserved, so `size` sizes memory only and the startup
        // check can size a sim those rules refuse; its allocation is then refused, typed.
        #[cfg(feature = "test-hooks")]
        let config = if self.commit_records {
            config.with_commit_records()
        } else {
            config
        };
        Ok(config)
    }
}

/// The lockstep state refusals, as C19 names them; everything else a configuration refusal.
const fn lockstep_refusal(e: LockstepError) -> AllocationError {
    match e {
        LockstepError::StateNeedsSlicing => AllocationError::StateNeedsSlicing,
        LockstepError::SliceTooSmall => AllocationError::SliceTooSmall,
        LockstepError::SlicesExceedHashInterval => AllocationError::SlicesExceedHashInterval,
        _ => AllocationError::Config,
    }
}

impl<S: Simulation + Clone + 'static> SimHost for LockstepHost<S> {
    fn sim_id(&self) -> SimId {
        self.sim.sim_id()
    }

    fn model(&self) -> Model {
        Model::Lockstep
    }

    fn size(&self, params: &SessionParams, terms: &Terms) -> Result<Sizing, AllocationError> {
        let config = self.config(params, terms)?;
        let reservation = ls::reservation::<S, ConnId>(&config)
            .and_then(|r| r.total())
            .map_err(lockstep_refusal)?;
        let connection = ls::connection_config(&config).map_err(lockstep_refusal)?;
        let SessionParams::Lockstep(p) = params else {
            return Err(AllocationError::Config);
        };
        let slots = u32::from(config.base().player_count().get());
        let base = config.base();
        let cost = SessionCostInput::lockstep(
            NonZeroU32::new(slots).ok_or(AllocationError::Config)?,
            NonZeroU32::new(base.tick_rate().get()).ok_or(AllocationError::Config)?,
            self.sim.max_step_wu(base.player_count()),
            u64::try_from(self.sim.state_codec().max_len()).map_err(|_| AllocationError::Config)?,
            u64::from(connection.max_server_to_client),
            u64::from(base.confirm_budget_bytes()),
        )
        .map_err(|_| AllocationError::Config)?;
        let max_identities = identities(slots, p.max_identities)?;
        sizing(
            Model::Lockstep,
            slots,
            max_identities,
            records(slots, max_identities, p.identity_records)?,
            reservation,
            connection,
            cost,
        )
    }

    fn build(
        &self,
        params: &SessionParams,
        terms: &Terms,
    ) -> Result<Box<dyn Hosted>, AllocationError> {
        let config = self.config(params, terms)?;
        let server = LockstepServer::new(self.sim.clone(), config).map_err(lockstep_refusal)?;
        Ok(Box::new(Lockstep(server)))
    }
}

/// A replication game, as a catalogue entry. Each session takes a clone of it.
#[derive(Clone, Debug)]
pub struct ReplicationHost<G> {
    game: G,
}

impl<G: Authoritative + Clone> ReplicationHost<G> {
    /// The entry for `game`.
    pub const fn new(game: G) -> Self {
        Self { game }
    }

    fn config(&self, params: &SessionParams) -> Result<ReplicationConfig, AllocationError> {
        let SessionParams::Replication(p) = params else {
            return Err(AllocationError::Config);
        };
        let config = ReplicationConfig::new(
            p.base,
            self.game.sim_id().0,
            p.max_world_entities,
            p.max_players,
            p.max_game_entities,
            self.game.max_state_mem_bytes(p.max_players),
        )
        .map_err(|_| AllocationError::Config)?
        .with_grace_ms(p.grace_ms)
        .with_max_identities(identities(p.max_players, p.max_identities)?)
        .map_err(|_| AllocationError::Config)?;
        Ok(config)
    }
}

impl<G: Authoritative + Clone + 'static> SimHost for ReplicationHost<G> {
    fn sim_id(&self) -> SimId {
        self.game.sim_id()
    }

    fn model(&self) -> Model {
        Model::Replication
    }

    fn size(&self, params: &SessionParams, _: &Terms) -> Result<Sizing, AllocationError> {
        let config = self.config(params)?;
        let reservation = ReplicationServerV2::<G, ConnId>::reservation(&config)
            .map_err(|_| AllocationError::Config)?
            .total()
            .ok_or(AllocationError::Config)?;
        let connection = config
            .connection_config()
            .map_err(|_| AllocationError::Config)?;
        let SessionParams::Replication(p) = params else {
            return Err(AllocationError::Config);
        };
        // Conservative where the game declares no tighter figure: the world's field bytes are at
        // most its whole state, and a Snapshot at most its budget and its widest header.
        let base = config.base();
        let cost = SessionCostInput::replication(
            NonZeroU32::new(p.max_players).ok_or(AllocationError::Config)?,
            NonZeroU32::new(base.tick_rate().get()).ok_or(AllocationError::Config)?,
            self.game.max_step_wu(),
            self.game.max_state_mem_bytes(p.max_players),
            u64::from(base.max_snapshot_bytes())
                .checked_add(SNAPSHOT_HEADER_MAX_LEN as u64)
                .ok_or(AllocationError::Config)?,
        )
        .map_err(|_| AllocationError::Config)?;
        let max_identities = identities(p.max_players, p.max_identities)?;
        sizing(
            Model::Replication,
            p.max_players,
            max_identities,
            records(p.max_players, max_identities, p.identity_records)?,
            reservation,
            connection,
            cost,
        )
    }

    fn build(&self, params: &SessionParams, _: &Terms) -> Result<Box<dyn Hosted>, AllocationError> {
        let config = self.config(params)?;
        let server = ReplicationServerV2::new(self.game.clone(), config)
            .map_err(|_| AllocationError::Config)?;
        Ok(Box::new(Replication(server)))
    }
}

/// Why a session ended, as C19 applies it to every client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndReason {
    /// The model's `SessionEnd`: `sim_fault`.
    SimFault,
    /// The model's `SessionEnd`: `session_cost`.
    SessionCost,
}
