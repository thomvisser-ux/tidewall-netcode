//! The replica's refusals of a decoded record (docs/m2/CONTRACTS.md C15 › Async;
//! async-log.md §4.1, §4.3). [`ChainError`] is the stage 2 skeleton's; the replica is M2-WP25's.
//!
//! The chain detects divergence; it is not tamper evidence (SPEC §4.6).

use alloc::vec::Vec;
use core::fmt;

use netcore_base::ErrorCode;

use crate::digest::{Hash32, genesis_hash, state_digest};
use crate::wire::{
    self, AsyncGame, Entry, SeatCount, Snapshot, WireError, decode_entry, decode_genesis,
    decode_snapshot,
};

/// A decoded record the replica refuses (codes `0x3D00..=0x3DFF`, async-log.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// The genesis `sessionId` is not the session the replica asked for.
    SessionMismatch,
    /// The genesis `ruleId` is not the replica's game.
    RuleMismatch,
    /// The game's params codec refuses `params`, trailing bytes included.
    ParamsRejected,
    /// The initial state's digest is not `initialState`.
    GenesisStateMismatch,
    /// `version` is past the head + 1.
    Gap,
    /// The entry does not link, or has the head's version and a different hash.
    HashMismatch,
    /// `seat` is at or past `seatCount`.
    SeatNotInSession,
    /// The game's command codec refuses `command`, trailing bytes included.
    CommandUndecodable,
    /// The game's `validate` refuses the command.
    CommandRejected,
    /// The state digest after applying is not `state`. The replica is unusable until a reset.
    StateMismatch,
    /// A record that does not decode.
    Wire(WireError),
    /// The replica diverged at a [`Self::StateMismatch`], and has not been reset since.
    Unusable,
    /// A snapshot of another session.
    SnapshotSessionMismatch,
    /// A snapshot behind the head: the chain never rolls back.
    SnapshotBehindHead,
    /// A snapshot whose head entry is not the version and head it names, or does not link.
    SnapshotHeadMismatch,
    /// The game's state codec refuses a snapshot's state, trailing bytes included.
    SnapshotStateUndecodable,
    /// A snapshot's state is not the state its head commits to, or not its canonical encoding.
    SnapshotStateMismatch,
}

impl ErrorCode for ChainError {
    fn code(&self) -> u16 {
        match self {
            Self::SessionMismatch => 0x3D00,
            Self::RuleMismatch => 0x3D01,
            Self::ParamsRejected => 0x3D02,
            Self::GenesisStateMismatch => 0x3D03,
            Self::Gap => 0x3D04,
            Self::HashMismatch => 0x3D05,
            Self::SeatNotInSession => 0x3D06,
            Self::CommandUndecodable => 0x3D07,
            Self::CommandRejected => 0x3D08,
            Self::StateMismatch => 0x3D09,
            Self::Wire(_) => 0x3D0A,
            Self::Unusable => 0x3D0B,
            Self::SnapshotSessionMismatch => 0x3D0C,
            Self::SnapshotBehindHead => 0x3D0D,
            Self::SnapshotHeadMismatch => 0x3D0E,
            Self::SnapshotStateUndecodable => 0x3D0F,
            Self::SnapshotStateMismatch => 0x3D10,
        }
    }
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionMismatch => f.write_str("async-log chain: session mismatch"),
            Self::RuleMismatch => f.write_str("async-log chain: rule mismatch"),
            Self::ParamsRejected => f.write_str("async-log chain: params rejected"),
            Self::GenesisStateMismatch => f.write_str("async-log chain: genesis state mismatch"),
            Self::Gap => f.write_str("async-log chain: gap"),
            Self::HashMismatch => f.write_str("async-log chain: hash mismatch"),
            Self::SeatNotInSession => f.write_str("async-log chain: seat not in session"),
            Self::CommandUndecodable => f.write_str("async-log chain: command undecodable"),
            Self::CommandRejected => f.write_str("async-log chain: command rejected"),
            Self::StateMismatch => f.write_str("async-log chain: state mismatch"),
            Self::Wire(_) => f.write_str("async-log chain: a record does not decode"),
            Self::Unusable => f.write_str("async-log chain: unusable until a reset"),
            Self::SnapshotSessionMismatch => f.write_str("async-log snapshot: another session"),
            Self::SnapshotBehindHead => f.write_str("async-log snapshot: behind the head"),
            Self::SnapshotHeadMismatch => f.write_str("async-log snapshot: head mismatch"),
            Self::SnapshotStateUndecodable => f.write_str("async-log snapshot: state undecodable"),
            Self::SnapshotStateMismatch => f.write_str("async-log snapshot: state mismatch"),
        }
    }
}

impl core::error::Error for ChainError {}

/// A log's head: a (version, hash) pair (AL.3). Genesis is head (0, `genesisHash`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The head's version.
    pub version: u32,
    /// The head's hash.
    pub hash: Hash32,
}

/// What a replica did with an entry it did not refuse (async-log.md §4.1 step 2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// It linked, applied and matched: the head moved.
    Applied,
    /// It has the head's version and hash: already applied. Counted. Its body is not re-verified, and
    /// nothing but the counter moves.
    DuplicateHead,
    /// It is below the head, so it cannot be compared. Counted.
    Stale,
}

/// A replica's counters, one per skip reason and one per adoption: nothing is skipped silently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplicaCounters {
    /// Entries applied.
    pub applied: u64,
    /// Entries skipped as [`Applied::DuplicateHead`].
    pub duplicate_head: u64,
    /// Entries skipped as [`Applied::Stale`].
    pub stale: u64,
    /// Snapshots adopted.
    pub resets: u64,
}

/// A snapshot a replica adopted, reported: a reset is never silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adopted {
    /// The head before it.
    pub from: Head,
    /// The head it adopted.
    pub to: Head,
    /// The entries from `from` to `to` that this replica did not replay. At 0 and at 1 the snapshot's
    /// link to `from` is verified: an equal head, or a head entry linking over it. At 2 or more
    /// nothing connects the two heads, and the snapshot is the backend's word for them (SPEC §4.6:
    /// the chain is not tamper evidence). The caller judges this before it trusts a jump: while a
    /// wrong one stays ahead of the honest log, honest entries are `Stale` and honest snapshots
    /// `SnapshotBehindHead`, and the way back is a new replica from the genesis.
    pub unverified_entries: u32,
    /// The replica was unusable (a [`ChainError::StateMismatch`]) when it adopted this.
    pub was_unusable: bool,
}

/// What a snapshot is checked against: its session's genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub(crate) genesis_hash: Hash32,
    pub(crate) initial_state: Hash32,
    pub(crate) seat_count: SeatCount,
}

/// §4.1 steps 2.1 to 2.4, everything about an entry that needs no game, in its order: a stale or
/// duplicate entry, a gap, a link, a seat.
///
/// # Errors
/// [`ChainError::HashMismatch`], [`ChainError::Gap`] or [`ChainError::SeatNotInSession`].
pub fn link_check(
    head: &Head,
    seat_count: SeatCount,
    entry: &Entry<'_>,
) -> Result<Applied, ChainError> {
    let version = entry.fields.version.get();
    if version < head.version {
        return Ok(Applied::Stale);
    }
    if version == head.version {
        return if entry.hash == head.hash {
            Ok(Applied::DuplicateHead)
        } else {
            Err(ChainError::HashMismatch)
        };
    }
    // No next version at 2³²−1, but then the version is not past the head: unreachable as a gap.
    if head.version.checked_add(1) != Some(version) {
        return Err(ChainError::Gap);
    }
    if !entry.links(&head.hash) {
        return Err(ChainError::HashMismatch);
    }
    if !seat_count.holds(entry.fields.seat) {
        return Err(ChainError::SeatNotInSession);
    }
    Ok(Applied::Applied)
}

/// The initial state from encoded params, every byte consumed.
pub(crate) fn initial_from_params<G: AsyncGame>(
    game: &G,
    params: &[u8],
) -> Result<G::State, ChainError> {
    let decoded = wire::game_params(game, params).map_err(|_| ChainError::ParamsRejected)?;
    game.initial(&decoded)
        .map_err(|_| ChainError::ParamsRejected)
}

/// The state's digest.
pub(crate) fn digest_of<G: AsyncGame>(game: &G, state: &G::State) -> Hash32 {
    let mut out = Vec::new();
    game.serialize_state(state, &mut out);
    state_digest(&out)
}

/// §4.3, everything but the comparison with a local head: the snapshot's session, its head entry
/// (which must carry its version and head and link over its `prev`, so that the entry's `state` is
/// the one the head commits to), and its state, which must decode exactly, re-serialize to the same
/// bytes and match that digest. Changes nothing.
pub(crate) fn verify_snapshot<G: AsyncGame>(
    game: &G,
    anchor: &Anchor,
    snap: &Snapshot<'_>,
) -> Result<G::State, ChainError> {
    if snap.genesis_hash != anchor.genesis_hash {
        return Err(ChainError::SnapshotSessionMismatch);
    }
    let committed = match snap.head_entry {
        None => {
            if snap.head != anchor.genesis_hash {
                return Err(ChainError::SnapshotHeadMismatch);
            }
            anchor.initial_state
        }
        Some(h) => {
            let e = decode_entry(h.record).map_err(ChainError::Wire)?;
            if e.fields.version.get() != snap.version || e.hash != snap.head || !e.links(&h.prev) {
                return Err(ChainError::SnapshotHeadMismatch);
            }
            // The head before entry 1 is the genesis, for anyone who holds the anchor.
            if snap.version == 1 && h.prev != anchor.genesis_hash {
                return Err(ChainError::SnapshotHeadMismatch);
            }
            if !anchor.seat_count.holds(e.fields.seat) {
                return Err(ChainError::SeatNotInSession);
            }
            e.fields.state
        }
    };
    let state =
        wire::game_state(game, snap.state).map_err(|_| ChainError::SnapshotStateUndecodable)?;
    let mut again = Vec::with_capacity(snap.state.len());
    game.serialize_state(&state, &mut again);
    if again != snap.state || state_digest(snap.state) != committed {
        return Err(ChainError::SnapshotStateMismatch);
    }
    Ok(state)
}

/// A client-side mirror that verifies each entry it applies, from its genesis (async-log.md §4.1). A
/// [`Applied::DuplicateHead`] is judged by its hash field and a [`Applied::Stale`] by its version
/// alone. On a divergence it reports it; it never resets itself.
pub struct Replica<G: AsyncGame> {
    game: G,
    anchor: Anchor,
    state: G::State,
    head: Head,
    unusable: bool,
    counters: ReplicaCounters,
}

impl<G: AsyncGame> Replica<G> {
    /// §4.1 step 1: starts from a genesis record, or refuses it.
    ///
    /// # Errors
    /// [`ChainError::Wire`], [`ChainError::SessionMismatch`], [`ChainError::RuleMismatch`],
    /// [`ChainError::ParamsRejected`] or [`ChainError::GenesisStateMismatch`], in that order.
    pub fn new(
        game: G,
        genesis_record: &[u8],
        expected_session: &[u8; 16],
    ) -> Result<Self, ChainError> {
        let g = decode_genesis(genesis_record).map_err(ChainError::Wire)?;
        if g.session_id != *expected_session {
            return Err(ChainError::SessionMismatch);
        }
        if g.rule_id != game.rule_id() {
            return Err(ChainError::RuleMismatch);
        }
        let state = initial_from_params(&game, g.params)?;
        if digest_of(&game, &state) != g.initial_state {
            return Err(ChainError::GenesisStateMismatch);
        }
        let hash = genesis_hash(genesis_record);
        Ok(Self {
            game,
            anchor: Anchor {
                genesis_hash: hash,
                initial_state: g.initial_state,
                seat_count: g.seat_count,
            },
            state,
            head: Head { version: 0, hash },
            unusable: false,
            counters: ReplicaCounters::default(),
        })
    }

    /// The verified head. After [`ChainError::StateMismatch`] it stays where it was.
    #[must_use]
    pub const fn head(&self) -> Head {
        self.head
    }

    /// The counters.
    #[must_use]
    pub const fn counters(&self) -> ReplicaCounters {
        self.counters
    }

    /// Whether the state can be read.
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        !self.unusable
    }

    /// The state.
    ///
    /// # Errors
    /// [`ChainError::Unusable`] after a [`ChainError::StateMismatch`], until a [`Self::reset`].
    pub const fn state(&self) -> Result<&G::State, ChainError> {
        if self.unusable {
            Err(ChainError::Unusable)
        } else {
            Ok(&self.state)
        }
    }

    /// One entry record, §4.1 step 2. A refusal in steps 2.1 to 2.5 changes nothing, its counters
    /// included. After [`ChainError::StateMismatch`] the replica refuses everything until a reset.
    ///
    /// # Errors
    /// [`ChainError`], the first failure in §4.1's order.
    pub fn apply(&mut self, entry_record: &[u8]) -> Result<Applied, ChainError> {
        if self.unusable {
            return Err(ChainError::Unusable);
        }
        let e = decode_entry(entry_record).map_err(ChainError::Wire)?;
        match link_check(&self.head, self.anchor.seat_count, &e)? {
            Applied::Stale => {
                self.counters.stale = self.counters.stale.wrapping_add(1);
                return Ok(Applied::Stale);
            }
            Applied::DuplicateHead => {
                self.counters.duplicate_head = self.counters.duplicate_head.wrapping_add(1);
                return Ok(Applied::DuplicateHead);
            }
            Applied::Applied => {}
        }
        let command = wire::game_command(&self.game, e.fields.command.as_slice())
            .map_err(|_| ChainError::CommandUndecodable)?;
        self.game
            .validate(&self.state, e.fields.seat, &command)
            .map_err(|_| ChainError::CommandRejected)?;
        self.game.apply(&mut self.state, e.fields.seat, &command);
        if digest_of(&self.game, &self.state) != e.fields.state {
            self.unusable = true;
            return Err(ChainError::StateMismatch);
        }
        self.head = Head {
            version: e.fields.version.get(),
            hash: e.hash,
        };
        self.counters.applied = self.counters.applied.wrapping_add(1);
        Ok(Applied::Applied)
    }

    /// Adopts a snapshot record (kind 2, §4.3), atomically: a refusal changes nothing. One behind
    /// the head is refused, since the chain never rolls back, and one at the head with another hash
    /// is a [`ChainError::HashMismatch`]: both are for the caller to decide on.
    ///
    /// # Errors
    /// [`ChainError::Wire`], [`ChainError::SnapshotSessionMismatch`],
    /// [`ChainError::SnapshotBehindHead`], [`ChainError::HashMismatch`] (at the head with another
    /// hash, or one past it with a head entry that does not link over it),
    /// [`ChainError::SnapshotHeadMismatch`], [`ChainError::SeatNotInSession`],
    /// [`ChainError::SnapshotStateUndecodable`] or [`ChainError::SnapshotStateMismatch`].
    pub fn reset(&mut self, snapshot_record: &[u8]) -> Result<Adopted, ChainError> {
        let snap = decode_snapshot(snapshot_record).map_err(ChainError::Wire)?;
        if snap.genesis_hash != self.anchor.genesis_hash {
            return Err(ChainError::SnapshotSessionMismatch);
        }
        let Some(unverified_entries) = snap.version.checked_sub(self.head.version) else {
            return Err(ChainError::SnapshotBehindHead);
        };
        if unverified_entries == 0 && snap.head != self.head.hash {
            return Err(ChainError::HashMismatch);
        }
        // One past the head, the head entry must link over this head: the replica holds the proof.
        if unverified_entries == 1 && snap.head_entry.is_some_and(|h| h.prev != self.head.hash) {
            return Err(ChainError::HashMismatch);
        }
        let state = verify_snapshot(&self.game, &self.anchor, &snap)?;
        let adopted = Adopted {
            from: self.head,
            to: Head {
                version: snap.version,
                hash: snap.head,
            },
            unverified_entries,
            was_unusable: self.unusable,
        };
        self.state = state;
        self.head = adopted.to;
        self.unusable = false;
        self.counters.resets = self.counters.resets.wrapping_add(1);
        Ok(adopted)
    }
}
