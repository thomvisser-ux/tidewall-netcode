//! The server's append (docs/m2/CONTRACTS.md C15 › Async). Security-class (docs/m2/PLAN.md
//! §3.1). [`SessionError`] is the stage 2 skeleton's, with async-log.md §3's layout-implied
//! variants; the session, and the rest of the enum, are M2-WP25's.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use netcore_base::ErrorCode;

use crate::chain::{Anchor, ChainError, Head, digest_of, initial_from_params, verify_snapshot};
use crate::digest::{Hash32, genesis_hash};
use crate::wire::{
    self, AsyncGame, CommandBytes, EntryFields, GameRefusal, Genesis, HeadEntry, Origin, Seat,
    SeatCount, Snapshot, WireError, decode_snapshot, encode_entry, encode_genesis, encode_snapshot,
};

/// An append the server refuses before anything is applied (codes `0x3E00..=0x3EFF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// An append at head 2³²−1.
    ChainExhausted,
    /// The encoded command is over 4096 bytes.
    CommandTooLarge,
    /// The expected head is not the head, which is given.
    Conflict {
        /// The head's version.
        head: u32,
    },
    /// The game's rules refuse the command.
    Invalid(GameRefusal),
    /// The game's command codec refuses the bytes, trailing bytes included.
    CommandUndecodable,
    /// A seat at or past the session's seat count.
    SeatNotInSession,
    /// A request id that is empty, or over 64 bytes.
    RequestIdInvalid,
    /// This seat used this request id for another command. A retry reuses both.
    RequestIdReused,
    /// A `now` lower than the last one recorded. A refused call records none.
    TimeBackward,
    /// The next deadline overflows.
    TimeOverflow,
    /// A read past the head, which is given: the reader's chain is not this one.
    VersionAhead {
        /// The head's version.
        head: u32,
    },
    /// The entries asked for are no longer retained: use a snapshot.
    EntriesPruned,
    /// A page limit outside `1..=1024`.
    LimitInvalid,
    /// The state is over the snapshot record's cap.
    SnapshotTooLarge,
    /// The game refuses the session's params.
    ParamsRejected,
    /// The game's rule id, or the params, cannot go in a Genesis record.
    GenesisInvalid(WireError),
    /// The snapshot to resume from was refused, as a replica would refuse it.
    ResumeRefused(ChainError),
}

impl ErrorCode for SessionError {
    fn code(&self) -> u16 {
        match self {
            Self::ChainExhausted => 0x3E00,
            Self::CommandTooLarge => 0x3E01,
            Self::Conflict { .. } => 0x3E02,
            Self::Invalid(_) => 0x3E03,
            Self::CommandUndecodable => 0x3E04,
            Self::SeatNotInSession => 0x3E05,
            Self::RequestIdInvalid => 0x3E06,
            Self::RequestIdReused => 0x3E07,
            Self::TimeBackward => 0x3E08,
            Self::TimeOverflow => 0x3E09,
            Self::VersionAhead { .. } => 0x3E0A,
            Self::EntriesPruned => 0x3E0B,
            Self::LimitInvalid => 0x3E0C,
            Self::SnapshotTooLarge => 0x3E0D,
            Self::ParamsRejected => 0x3E0E,
            Self::GenesisInvalid(_) => 0x3E0F,
            Self::ResumeRefused(_) => 0x3E10,
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainExhausted => f.write_str("async-log session: chain exhausted"),
            Self::CommandTooLarge => f.write_str("async-log session: command too large"),
            Self::Conflict { .. } => f.write_str("async-log session: not the expected head"),
            Self::Invalid(_) => f.write_str("async-log session: the game refused the command"),
            Self::CommandUndecodable => f.write_str("async-log session: command undecodable"),
            Self::SeatNotInSession => f.write_str("async-log session: seat not in session"),
            Self::RequestIdInvalid => f.write_str("async-log session: invalid request id"),
            Self::RequestIdReused => f.write_str("async-log session: request id reused"),
            Self::TimeBackward => f.write_str("async-log session: time ran backward"),
            Self::TimeOverflow => f.write_str("async-log session: deadline overflow"),
            Self::VersionAhead { .. } => f.write_str("async-log session: version past the head"),
            Self::EntriesPruned => f.write_str("async-log session: entries pruned"),
            Self::LimitInvalid => f.write_str("async-log session: invalid limit"),
            Self::SnapshotTooLarge => f.write_str("async-log session: snapshot too large"),
            Self::ParamsRejected => f.write_str("async-log session: params rejected"),
            Self::GenesisInvalid(_) => f.write_str("async-log session: invalid genesis"),
            Self::ResumeRefused(_) => f.write_str("async-log session: snapshot refused"),
        }
    }
}

impl core::error::Error for SessionError {}

/// A request id's cap: every length has one.
pub const MAX_REQUEST_ID_BYTES: usize = 64;
/// The most entries one [`Session::entries_since`] returns. Over it is a refusal, never a clamp.
pub const MAX_ENTRIES_PAGE: u32 = 1024;
/// The default for [`SessionConfig::max_remembered_per_seat`].
pub const DEFAULT_REMEMBERED_PER_SEAT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(63);
/// The default for [`SessionConfig::max_retained_entries`].
pub const DEFAULT_RETAINED_ENTRIES: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4095);

/// Monotonic microseconds from an arbitrary epoch, from the caller. netcore-async depends on
/// netcore-base and `sha2` alone (CONTRACTS › Crate graph), so this is its own type, with C2's
/// rules: a `now` lower than the last one recorded, or an overflow, is a typed error. A refused call
/// records no `now`, so its time does not bind the next call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(u64);

impl Time {
    /// A time `us` microseconds after the epoch.
    #[must_use]
    pub const fn from_micros(us: u64) -> Self {
        Self(us)
    }

    /// Microseconds since the epoch.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }
}

/// A session's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig<'a> {
    /// The session, opaque; the issuer draws it from a CSPRNG.
    pub session_id: [u8; 16],
    /// The seats in the session.
    pub seat_count: SeatCount,
    /// The game's encoded params.
    pub params: &'a [u8],
    /// The turn timeout, or none for no deadlines.
    pub turn_timeout_micros: Option<NonZeroU64>,
    /// Request ids remembered per seat, so one seat's flood never evicts another's. An id older than
    /// this many of its seat's later ids is forgotten ([`Submission`]'s retry contract).
    pub max_remembered_per_seat: NonZeroUsize,
    /// Entries kept for [`Session::entries_since`]; older ones need a snapshot.
    pub max_retained_entries: NonZeroUsize,
}

impl SessionConfig<'static> {
    /// Empty params, no deadlines and the default bounds.
    #[must_use]
    pub const fn new(session_id: [u8; 16], seat_count: SeatCount) -> Self {
        Self {
            session_id,
            seat_count,
            params: &[],
            turn_timeout_micros: None,
            max_remembered_per_seat: DEFAULT_REMEMBERED_PER_SEAT,
            max_retained_entries: DEFAULT_RETAINED_ENTRIES,
        }
    }
}

/// One submitted action. The seat is not in it: it comes from the authenticated session (A9).
///
/// **The retry contract.** A request id is remembered only while it is in its seat's table, the last
/// [`SessionConfig::max_remembered_per_seat`] ids of that seat, and not across a resume. A retry
/// keeps its first `expected_version`. A [`SessionError::Conflict`] ends the retry: the client
/// reconciles, and new intent takes a new id. A retry rebased onto the new head after its id was
/// forgotten is a new command and applies again, so it is the client's to not send. Durable ids are
/// M3's (SPEC §4.6): the store must keep them and restore them at a resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submission<'a> {
    /// The head the client believes it is writing on (the CAS).
    pub expected_version: u32,
    /// Unique per logical action of this seat. A retry reuses it, with the same command and the same
    /// `expected_version`; see the retry contract above.
    pub request_id: &'a [u8],
    /// The game's command encoding.
    pub command: &'a [u8],
}

/// An entry the session appended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    record: Vec<u8>,
    version: NonZeroU32,
    seat: Seat,
    origin: Origin,
    command: Vec<u8>,
    hash: Hash32,
}

impl LogEntry {
    /// The Entry record.
    #[must_use]
    pub fn record(&self) -> &[u8] {
        &self.record
    }

    /// Its version.
    #[must_use]
    pub const fn version(&self) -> NonZeroU32 {
        self.version
    }

    /// Its seat.
    #[must_use]
    pub const fn seat(&self) -> Seat {
        self.seat
    }

    /// Who produced it.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Its command bytes.
    #[must_use]
    pub fn command(&self) -> &[u8] {
        &self.command
    }

    /// Its hash: the head it made.
    #[must_use]
    pub const fn hash(&self) -> Hash32 {
        self.hash
    }
}

/// A submission the session took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// A new entry.
    Appended(Arc<LogEntry>),
    /// A retry: the original entry, and nothing changed.
    Duplicate(Arc<LogEntry>),
}

impl Submitted {
    /// The entry, new or original.
    #[must_use]
    pub const fn entry(&self) -> &Arc<LogEntry> {
        match self {
            Self::Appended(e) | Self::Duplicate(e) => e,
        }
    }
}

/// The session's counters, one per way a thing can be dropped or skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionCounters {
    /// Entries appended, deadline defaults included.
    pub appended: u64,
    /// Retries answered with their original entry.
    pub duplicates: u64,
    /// Deadline defaults applied.
    pub deadline_defaults: u64,
    /// A due deadline whose policy returned nothing.
    pub deadline_no_action: u64,
    /// A due deadline whose default the game's own codec or rules refused.
    pub deadline_refused: u64,
    /// Request ids forgotten to the per-seat cap.
    pub requests_evicted: u64,
}

/// One seat's remembered request ids, oldest first: a key is never shared across seats.
#[derive(Default)]
struct SeatRequests {
    entries: BTreeMap<Vec<u8>, Arc<LogEntry>>,
    order: VecDeque<Vec<u8>>,
}

/// The server's append for one session (async-log.md §4.2): an append-only hash chain, an
/// expected-head CAS, per-seat idempotency and deadlines. A refused call changes nothing: not the
/// state, the head, the deadline, the clock or an id table.
pub struct Session<G: AsyncGame> {
    game: G,
    anchor: Anchor,
    genesis: Vec<u8>,
    seat_count: SeatCount,
    turn_timeout: Option<NonZeroU64>,
    remember_cap: NonZeroUsize,
    retain_cap: NonZeroUsize,
    state: G::State,
    head: Head,
    /// The head entry and the head before it, which a snapshot carries.
    head_entry: Option<(Hash32, Vec<u8>)>,
    log: VecDeque<Arc<LogEntry>>,
    /// The version of `log`'s front, or of the next entry while `log` is empty. A u64: after the
    /// last entry, with a capacity of one, it is 2³²−1 and never moves again.
    oldest: u64,
    requests: Vec<SeatRequests>,
    deadline: Option<Time>,
    last_now: Time,
    counters: SessionCounters,
}

impl<G: AsyncGame> Session<G> {
    /// A new session at version 0.
    ///
    /// # Errors
    /// [`SessionError::ParamsRejected`], [`SessionError::GenesisInvalid`] or
    /// [`SessionError::TimeOverflow`].
    pub fn new(game: G, config: &SessionConfig<'_>, now: Time) -> Result<Self, SessionError> {
        let state =
            initial_from_params(&game, config.params).map_err(|_| SessionError::ParamsRejected)?;
        let initial_state = digest_of(&game, &state);
        let genesis = encode_genesis(&Genesis {
            session_id: config.session_id,
            rule_id: game.rule_id(),
            seat_count: config.seat_count,
            params: config.params,
            initial_state,
        })
        .map_err(SessionError::GenesisInvalid)?;
        let hash = genesis_hash(&genesis);
        let deadline = next_deadline(config.turn_timeout_micros, now)?;
        let mut requests = Vec::new();
        requests.resize_with(usize::from(config.seat_count.get()), SeatRequests::default);
        Ok(Self {
            game,
            anchor: Anchor {
                genesis_hash: hash,
                initial_state,
                seat_count: config.seat_count,
            },
            genesis,
            seat_count: config.seat_count,
            turn_timeout: config.turn_timeout_micros,
            remember_cap: config.max_remembered_per_seat,
            retain_cap: config.max_retained_entries,
            state,
            head: Head { version: 0, hash },
            head_entry: None,
            log: VecDeque::new(),
            oldest: 1,
            requests,
            deadline,
            last_now: now,
            counters: SessionCounters::default(),
        })
    }

    /// A session continued from its own snapshot record, checked as a replica checks one (§4.3).
    /// Its first deadline is `now` + the timeout. Request ids restart empty: a retry from before it
    /// that keeps its expected version gets a [`SessionError::Conflict`], and one rebased onto the
    /// head applies again ([`Submission`]'s retry contract).
    ///
    /// # Errors
    /// As [`Self::new`], or [`SessionError::ResumeRefused`].
    pub fn resume(
        game: G,
        config: &SessionConfig<'_>,
        snapshot_record: &[u8],
        now: Time,
    ) -> Result<Self, SessionError> {
        let mut session = Self::new(game, config, now)?;
        let snap = decode_snapshot(snapshot_record)
            .map_err(|e| SessionError::ResumeRefused(ChainError::Wire(e)))?;
        session.state = verify_snapshot(&session.game, &session.anchor, &snap)
            .map_err(SessionError::ResumeRefused)?;
        session.head = Head {
            version: snap.version,
            hash: snap.head,
        };
        session.head_entry = snap.head_entry.map(|h| (h.prev, h.record.to_vec()));
        // A u32 plus one cannot overflow a u64.
        session.oldest = u64::from(snap.version).wrapping_add(1);
        Ok(session)
    }

    /// The session's Genesis record.
    #[must_use]
    pub fn genesis_record(&self) -> &[u8] {
        &self.genesis
    }

    /// The head.
    #[must_use]
    pub const fn head(&self) -> Head {
        self.head
    }

    /// The state.
    #[must_use]
    pub const fn state(&self) -> &G::State {
        &self.state
    }

    /// The counters.
    #[must_use]
    pub const fn counters(&self) -> SessionCounters {
        self.counters
    }

    const fn time_check(&self, now: Time) -> Result<(), SessionError> {
        if now.0 < self.last_now.0 {
            Err(SessionError::TimeBackward)
        } else {
            Ok(())
        }
    }

    /// Takes one submission. `seat` comes from the authenticated session, never from a payload.
    /// A refusal changes nothing. A retry's id answers before the CAS, so a retry at a stale head
    /// gets its original entry, which changes only the clock and the duplicates counter.
    ///
    /// # Errors
    /// [`SessionError`]; in order, time, seat, request id, a reuse, chain exhaustion, the CAS, size,
    /// decode, the game's rules, and a next deadline that overflows.
    pub fn submit(
        &mut self,
        now: Time,
        seat: Seat,
        submission: Submission<'_>,
    ) -> Result<Submitted, SessionError> {
        self.time_check(now)?;
        // One table per seat of the session, so this is the seat check.
        let table = self
            .requests
            .get(usize::from(seat.get()))
            .ok_or(SessionError::SeatNotInSession)?;
        let id = submission.request_id;
        if id.is_empty() || id.len() > MAX_REQUEST_ID_BYTES {
            return Err(SessionError::RequestIdInvalid);
        }
        if let Some(prior) = table.entries.get(id) {
            if prior.command() != submission.command {
                return Err(SessionError::RequestIdReused);
            }
            let prior = Arc::clone(prior);
            self.counters.duplicates = self.counters.duplicates.wrapping_add(1);
            self.last_now = now;
            return Ok(Submitted::Duplicate(prior));
        }
        let next = self.next_version()?;
        if submission.expected_version != self.head.version {
            return Err(SessionError::Conflict {
                head: self.head.version,
            });
        }
        let command =
            CommandBytes::new(submission.command).map_err(|_| SessionError::CommandTooLarge)?;
        let decoded = wire::game_command(&self.game, command.as_slice())
            .map_err(|_| SessionError::CommandUndecodable)?;
        self.game
            .validate(&self.state, seat, &decoded)
            .map_err(SessionError::Invalid)?;
        let deadline = next_deadline(self.turn_timeout, now)?;
        let entry = self.commit(
            next,
            seat,
            Origin::Submitted,
            command,
            &decoded,
            deadline,
            now,
        );
        self.remember(seat, id, &entry);
        Ok(Submitted::Appended(entry))
    }

    /// Applies the deadline default when due, at the deadline exactly or after it, with origin 1.
    /// A default the game refuses, or none, is counted, and the deadline runs again from `now`.
    ///
    /// # Errors
    /// [`SessionError::TimeBackward`], [`SessionError::ChainExhausted`] or
    /// [`SessionError::TimeOverflow`]; each changes nothing.
    pub fn update(&mut self, now: Time) -> Result<Option<Arc<LogEntry>>, SessionError> {
        self.time_check(now)?;
        let due = self.deadline.is_some_and(|d| now.0 >= d.0);
        if !due {
            self.last_now = now;
            return Ok(None);
        }
        let next = self.next_version()?;
        let deadline = next_deadline(self.turn_timeout, now)?;
        let Some((seat, command)) = self.game.on_deadline(&self.state) else {
            self.counters.deadline_no_action = self.counters.deadline_no_action.wrapping_add(1);
            self.deadline = deadline;
            self.last_now = now;
            return Ok(None);
        };
        let mut bytes = Vec::new();
        let decoded = self
            .game
            .encode_command(&command, &mut bytes)
            .ok()
            .and_then(|()| CommandBytes::new(&bytes).ok())
            .and_then(|c| {
                wire::game_command(&self.game, c.as_slice())
                    .ok()
                    .map(|d| (c, d))
            })
            .filter(|(_, d)| {
                self.seat_count.holds(seat) && self.game.validate(&self.state, seat, d).is_ok()
            });
        let Some((encoded, decoded)) = decoded else {
            self.counters.deadline_refused = self.counters.deadline_refused.wrapping_add(1);
            self.deadline = deadline;
            self.last_now = now;
            return Ok(None);
        };
        let entry = self.commit(
            next,
            seat,
            Origin::DeadlineDefault,
            encoded,
            &decoded,
            deadline,
            now,
        );
        self.counters.deadline_defaults = self.counters.deadline_defaults.wrapping_add(1);
        Ok(Some(entry))
    }

    /// The retained entries after `version`, oldest first, at most `limit` of them.
    ///
    /// # Errors
    /// [`SessionError::LimitInvalid`] for a limit outside `1..=`[`MAX_ENTRIES_PAGE`],
    /// [`SessionError::VersionAhead`] past the head (a divergence, not an empty page), or
    /// [`SessionError::EntriesPruned`] when they are gone and a snapshot is needed.
    pub fn entries_since(
        &self,
        version: u32,
        limit: u32,
    ) -> Result<Vec<Arc<LogEntry>>, SessionError> {
        if limit == 0 || limit > MAX_ENTRIES_PAGE {
            return Err(SessionError::LimitInvalid);
        }
        if version > self.head.version {
            return Err(SessionError::VersionAhead {
                head: self.head.version,
            });
        }
        if version == self.head.version {
            return Ok(Vec::new());
        }
        // A u32 plus one cannot overflow a u64.
        let first = u64::from(version).wrapping_add(1);
        let skip = first
            .checked_sub(self.oldest)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or(SessionError::EntriesPruned)?;
        let take = usize::try_from(limit).map_err(|_| SessionError::LimitInvalid)?;
        Ok(self.log.iter().skip(skip).take(take).cloned().collect())
    }

    /// A snapshot record of the head (§4.3).
    ///
    /// # Errors
    /// [`SessionError::SnapshotTooLarge`] for a state over the record's cap, the one thing a session's
    /// own consistent fields can be refused for.
    pub fn snapshot(&self) -> Result<Vec<u8>, SessionError> {
        let mut state = Vec::new();
        self.game.serialize_state(&self.state, &mut state);
        encode_snapshot(&Snapshot {
            genesis_hash: self.anchor.genesis_hash,
            version: self.head.version,
            head: self.head.hash,
            head_entry: self.head_entry.as_ref().map(|(prev, record)| HeadEntry {
                prev: *prev,
                record,
            }),
            state: &state,
        })
        .map_err(|_| SessionError::SnapshotTooLarge)
    }

    /// The version after the head, or the refusal at 2³²−1 (AL.3: never a wrap).
    fn next_version(&self) -> Result<NonZeroU32, SessionError> {
        self.head
            .version
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(SessionError::ChainExhausted)
    }

    /// Every check has passed, and every value below is typed to be legal: this cannot refuse, so
    /// nothing is half-applied.
    #[expect(
        clippy::too_many_arguments,
        reason = "the checked values of one append, each computed before anything changes"
    )]
    fn commit(
        &mut self,
        version: NonZeroU32,
        seat: Seat,
        origin: Origin,
        command: CommandBytes<'_>,
        decoded: &G::Command,
        deadline: Option<Time>,
        now: Time,
    ) -> Arc<LogEntry> {
        // The decoded wire form, exactly what replicas will apply.
        self.game.apply(&mut self.state, seat, decoded);
        let state = digest_of(&self.game, &self.state);
        let prev = self.head.hash;
        let (record, hash) = encode_entry(
            &prev,
            &EntryFields {
                version,
                seat,
                origin,
                command,
                state,
            },
        );
        let entry = Arc::new(LogEntry {
            record: record.clone(),
            version,
            seat,
            origin,
            command: command.as_slice().to_vec(),
            hash,
        });
        self.log.push_back(Arc::clone(&entry));
        if self.log.len() > self.retain_cap.get() {
            self.log.pop_front();
            // At most one a commit, so at most 2³²−1: no overflow of a u64.
            self.oldest = self.oldest.wrapping_add(1);
        }
        self.head = Head {
            version: version.get(),
            hash,
        };
        self.head_entry = Some((prev, record));
        self.deadline = deadline;
        self.last_now = now;
        self.counters.appended = self.counters.appended.wrapping_add(1);
        entry
    }

    /// Records a seat's id, evicting only that seat's oldest at its cap.
    fn remember(&mut self, seat: Seat, id: &[u8], entry: &Arc<LogEntry>) {
        let Some(table) = self.requests.get_mut(usize::from(seat.get())) else {
            return;
        };
        table.entries.insert(id.to_vec(), Arc::clone(entry));
        table.order.push_back(id.to_vec());
        if table.order.len() > self.remember_cap.get() {
            if let Some(oldest) = table.order.pop_front() {
                table.entries.remove(&oldest);
            }
            self.counters.requests_evicted = self.counters.requests_evicted.wrapping_add(1);
        }
    }
}

/// The deadline `timeout` after `now`, checked (never a saturation).
fn next_deadline(timeout: Option<NonZeroU64>, now: Time) -> Result<Option<Time>, SessionError> {
    match timeout {
        None => Ok(None),
        Some(t) => now
            .0
            .checked_add(t.get())
            .map(|d| Some(Time(d)))
            .ok_or(SessionError::TimeOverflow),
    }
}
