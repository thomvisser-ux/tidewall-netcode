//! The replica and the session on a real game (docs/m2/CONTRACTS.md C15 › Async): what the vectors
//! in `vectors/async/f1` cannot reach, a clock near `u64::MAX`, scripted game faults and a seeded
//! run, and the classes the reviews of TS and Rust conn found, each with its control.

mod support {
    pub mod ttt;
}

use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use netcore_async::base::ErrorCode;
use netcore_async::base::codec::{CodecError, Reader};
use netcore_async::chain::{Applied, ChainError, Head, Replica};
use netcore_async::digest::{Hash32, entry_hash, genesis_hash, state_digest};
use netcore_async::session::{
    LogEntry, MAX_ENTRIES_PAGE, Session, SessionConfig, SessionError, Submission, Submitted, Time,
};
use netcore_async::wire::{
    AsyncGame, CommandBytes, EntryFields, GameRefusal, Genesis, HeadEntry, Origin, Seat, SeatCount,
    Snapshot, WireError, decode_entry, encode_entry, encode_genesis, encode_snapshot,
};
use support::ttt::{Ttt, TttState};

const SID: [u8; 16] = [5; 16];

fn seat(n: u8) -> Seat {
    Seat::new(n).expect("a seat")
}

fn count(n: u8) -> SeatCount {
    SeatCount::new(n).expect("a count")
}

fn config() -> SessionConfig<'static> {
    SessionConfig::new(SID, count(2))
}

fn timed(us: u64) -> SessionConfig<'static> {
    SessionConfig {
        turn_timeout_micros: NonZeroU64::new(us),
        ..config()
    }
}

fn t(us: u64) -> Time {
    Time::from_micros(us)
}

fn session() -> Session<Ttt> {
    Session::new(Ttt, &config(), t(0)).expect("a session")
}

fn sub<'a>(expected_version: u32, request_id: &'a [u8], command: &'a [u8]) -> Submission<'a> {
    Submission {
        expected_version,
        request_id,
        command,
    }
}

/// Plays moves, alternating seats.
fn play(s: &mut Session<Ttt>, moves: &[u8]) -> Vec<Arc<LogEntry>> {
    moves
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let v = s.head().version;
            let id = format!("m{v}");
            let r = s
                .submit(
                    t(u64::from(v)),
                    seat(u8::try_from(i % 2).expect("0 or 1")),
                    sub(v, id.as_bytes(), core::slice::from_ref(c)),
                )
                .expect("a legal move");
            Arc::clone(r.entry())
        })
        .collect()
}

fn state_bytes(s: &TttState) -> Vec<u8> {
    let mut out = Vec::new();
    Ttt.serialize_state(s, &mut out);
    out
}

/// A snapshot at `version`, on a linking head entry over an arbitrary head.
fn craft_snapshot(genesis_record: &[u8], version: u32, state: &[u8]) -> Vec<u8> {
    craft_snapshot_over(genesis_record, version, [7; 32], state)
}

/// The same, with the head entry linking over `prev`.
fn craft_snapshot_over(genesis_record: &[u8], version: u32, prev: Hash32, state: &[u8]) -> Vec<u8> {
    let (record, head) = encode_entry(
        &prev,
        &EntryFields {
            version: std::num::NonZeroU32::new(version).expect("past 0"),
            seat: seat(0),
            origin: Origin::Submitted,
            command: CommandBytes::new(&[0]).expect("small"),
            state: state_digest(state),
        },
    );
    encode_snapshot(&Snapshot {
        genesis_hash: genesis_hash(genesis_record),
        version,
        head,
        head_entry: Some(HeadEntry {
            prev,
            record: &record,
        }),
        state,
    })
    .expect("a snapshot")
}

/// Everything a refused call must leave unchanged.
fn fingerprint(s: &Session<Ttt>) -> (Head, Vec<u8>, usize, Vec<u8>) {
    let page = s.entries_since(0, MAX_ENTRIES_PAGE).map_or(0, |e| e.len());
    (
        s.head(),
        state_bytes(s.state()),
        page,
        s.snapshot().expect("a snapshot"),
    )
}

#[test]
fn the_replica_follows_the_session_to_each_end_of_the_game() {
    // A win, a draw, and a full board won on its last move.
    for moves in [
        &[0_u8, 3, 1, 4, 2][..],
        &[0, 1, 2, 4, 3, 5, 7, 6, 8][..],
        &[4, 0, 8, 2, 6, 3, 1, 5, 7][..],
    ] {
        let mut s = session();
        let entries = play(&mut s, moves);
        let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
        assert_eq!(r.head().hash, genesis_hash(s.genesis_record()));
        for e in &entries {
            assert_eq!(r.apply(e.record()), Ok(Applied::Applied));
        }
        assert_eq!(r.head(), s.head());
        assert_eq!(r.state().expect("usable"), s.state());
        assert_eq!(r.counters().applied, moves.len() as u64);
    }
}

#[test]
fn t1_two_sessions_of_one_game_with_the_same_moves_are_two_chains() {
    let mut a = session();
    let mut b = Session::new(Ttt, &SessionConfig::new([6; 16], count(2)), t(0)).expect("a session");
    let ea = play(&mut a, &[4, 0]);
    let eb = play(&mut b, &[4, 0]);
    assert_ne!(ea[0].record(), eb[0].record());
    let mut r = Replica::new(Ttt, a.genesis_record(), &SID).expect("a replica");
    assert_eq!(r.apply(eb[0].record()), Err(ChainError::HashMismatch));
    assert_eq!(r.apply(ea[0].record()), Ok(Applied::Applied));
    assert!(matches!(
        Replica::new(Ttt, b.genesis_record(), &SID),
        Err(ChainError::SessionMismatch)
    ));
}

#[test]
fn a_replica_reports_divergence_and_never_resets_itself() {
    let mut s = session();
    let e = play(&mut s, &[4, 0, 8]);
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
    r.apply(e[0].record()).expect("applies");
    let head = r.head();
    let d = decode_entry(e[1].record()).expect("decodes");
    let (wrong, _) = encode_entry(
        &head.hash,
        &EntryFields {
            state: [9; 32],
            ..d.fields
        },
    );
    assert_eq!(r.apply(&wrong), Err(ChainError::StateMismatch));
    assert_eq!(r.head(), head);
    assert!(!r.is_usable());
    assert_eq!(r.state().err(), Some(ChainError::Unusable));
    for rec in [e[1].record(), e[0].record(), &[][..]] {
        assert_eq!(r.apply(rec), Err(ChainError::Unusable));
    }
    assert_eq!(r.counters().resets, 0);
    let adopted = r.reset(&s.snapshot().expect("a snapshot")).expect("adopts");
    assert!(adopted.was_unusable);
    assert_eq!(adopted.from, head);
    assert_eq!(adopted.to, s.head());
    assert_eq!(adopted.unverified_entries, 2);
    assert_eq!(r.counters().resets, 1);
    assert_eq!(r.state().expect("usable"), s.state());
}

#[test]
fn at_version_1_a_wrong_prev_is_judged_before_an_out_of_session_seat() {
    let s = session();
    let genesis = s.genesis_record().to_vec();
    let state = state_bytes(s.state());
    let craft = |prev: Hash32| {
        let (record, head) = encode_entry(
            &prev,
            &EntryFields {
                version: std::num::NonZeroU32::MIN,
                seat: seat(2),
                origin: Origin::Submitted,
                command: CommandBytes::new(&[0]).expect("small"),
                state: state_digest(&state),
            },
        );
        encode_snapshot(&Snapshot {
            genesis_hash: genesis_hash(&genesis),
            version: 1,
            head,
            head_entry: Some(HeadEntry {
                prev,
                record: &record,
            }),
            state: &state,
        })
        .expect("a snapshot")
    };
    assert_eq!(
        Session::resume(Ttt, &config(), &craft([9; 32]), t(0)).err(),
        Some(SessionError::ResumeRefused(
            ChainError::SnapshotHeadMismatch
        ))
    );
    let mut r = Replica::new(Ttt, &genesis, &SID).expect("a replica");
    assert_eq!(
        r.reset(&craft([9; 32])),
        Err(ChainError::HashMismatch),
        "step 3 for a replica"
    );
    assert_eq!(
        Session::resume(Ttt, &config(), &craft(genesis_hash(&genesis)), t(0)).err(),
        Some(SessionError::ResumeRefused(ChainError::SeatNotInSession)),
        "the control: with the right prev the seat decides"
    );
}

#[test]
fn a_snapshot_one_past_the_head_must_link_over_it_and_version_1_over_the_genesis() {
    let mut s = session();
    let e = play(&mut s, &[4, 0]);
    let genesis = s.genesis_record().to_vec();
    let gh = genesis_hash(&genesis);
    let mut r = Replica::new(Ttt, &genesis, &SID).expect("a replica");
    for x in &e {
        r.apply(x.record()).expect("applies");
    }
    let state = state_bytes(s.state());
    let before = (r.head(), *r.state().expect("usable"), r.counters());
    // Head + 1 over another head: the replica holds proof of a fork.
    assert_eq!(
        r.reset(&craft_snapshot_over(&genesis, 3, [9; 32], &state)),
        Err(ChainError::HashMismatch)
    );
    assert_eq!(
        (r.head(), *r.state().expect("usable"), r.counters()),
        before
    );
    // The control: head + 1 over this head is adopted, with its link verified.
    let linked = craft_snapshot_over(&genesis, 3, r.head().hash, &state);
    let adopted = r.reset(&linked).expect("adopts");
    assert_eq!(adopted.unverified_entries, 1);
    // Head + 2 cannot be compared: it stays the backend's word, and is adopted.
    let mut far = Replica::new(Ttt, &genesis, &SID).expect("a replica");
    far.apply(e[0].record()).expect("applies");
    let adopted = far
        .reset(&craft_snapshot_over(&genesis, 3, [9; 32], &state))
        .expect("adopts");
    assert_eq!(adopted.unverified_entries, 2);

    // Version 1: the head before it is the genesis, whoever is asking.
    let mut after_one = session();
    play(&mut after_one, &[4]);
    let one = state_bytes(after_one.state());
    let mut fresh = Replica::new(Ttt, &genesis, &SID).expect("a replica");
    assert_eq!(
        fresh.reset(&craft_snapshot_over(&genesis, 1, [9; 32], &one)),
        Err(ChainError::HashMismatch),
        "a replica at head 0 compares with its head"
    );
    assert_eq!(
        Session::resume(
            Ttt,
            &config(),
            &craft_snapshot_over(&genesis, 1, [9; 32], &one),
            t(0)
        )
        .err(),
        Some(SessionError::ResumeRefused(
            ChainError::SnapshotHeadMismatch
        )),
        "a resume has no head, so it compares with the genesis"
    );
    let honest = craft_snapshot_over(&genesis, 1, gh, &one);
    assert_eq!(fresh.reset(&honest).expect("adopts").unverified_entries, 1);
    assert!(Session::resume(Ttt, &config(), &honest, t(0)).is_ok());
}

#[test]
fn the_head_entry_is_judged_before_the_state() {
    let s = session();
    let genesis = s.genesis_record().to_vec();
    let mut r = Replica::new(Ttt, &genesis, &SID).expect("a replica");
    let undecodable = [9_u8; 11];
    let prev = [7; 32];
    let (record, head) = encode_entry(
        &prev,
        &EntryFields {
            version: std::num::NonZeroU32::new(5).expect("past 0"),
            seat: seat(0),
            origin: Origin::Submitted,
            command: CommandBytes::new(&[0]).expect("small"),
            state: state_digest(&undecodable),
        },
    );
    let with = |head: Hash32| {
        encode_snapshot(&Snapshot {
            genesis_hash: genesis_hash(&genesis),
            version: 5,
            head,
            head_entry: Some(HeadEntry {
                prev,
                record: &record,
            }),
            state: &undecodable,
        })
        .expect("a snapshot")
    };
    assert_eq!(
        r.reset(&with([8; 32])),
        Err(ChainError::SnapshotHeadMismatch)
    );
    assert_eq!(
        r.reset(&with(head)),
        Err(ChainError::SnapshotStateUndecodable),
        "the control"
    );
}

#[test]
fn a_refused_snapshot_changes_nothing_and_a_rollback_is_refused() {
    let mut s = session();
    let e = play(&mut s, &[4, 0]);
    let old = s.snapshot().expect("a snapshot");
    let more = play(&mut s, &[8]);
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
    for x in e.iter().chain(&more) {
        r.apply(x.record()).expect("applies");
    }
    let before = (r.head(), *r.state().expect("usable"), r.counters());
    assert_eq!(r.reset(&old), Err(ChainError::SnapshotBehindHead));
    let state = state_bytes(s.state());
    let fork = craft_snapshot(s.genesis_record(), 3, &state);
    assert_eq!(r.reset(&fork), Err(ChainError::HashMismatch));
    let mut trailing = state.clone();
    trailing.push(0);
    assert_eq!(
        r.reset(&craft_snapshot_over(
            s.genesis_record(),
            4,
            r.head().hash,
            &trailing
        )),
        Err(ChainError::SnapshotStateUndecodable),
        "M2WP0-K-ASYNC: trailing bytes, though the digest commits to them"
    );
    assert_eq!(r.reset(&[]), Err(ChainError::Wire(WireError::Empty)));
    assert_eq!(
        (r.head(), *r.state().expect("usable"), r.counters()),
        before
    );
    // The control: the same craft, with nothing wrong, is adopted.
    assert!(
        r.reset(&craft_snapshot_over(
            s.genesis_record(),
            4,
            r.head().hash,
            &state
        ))
        .is_ok()
    );
    assert_eq!(r.head().version, 4);
}

#[test]
fn a_snapshot_of_another_session_is_that_even_when_it_is_also_behind_the_head() {
    let mut s = session();
    let e = play(&mut s, &[4, 0]);
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
    for x in &e {
        r.apply(x.record()).expect("applies");
    }
    let other = Session::new(Ttt, &SessionConfig::new([9; 16], count(2)), t(0)).expect("a session");
    let snap = other.snapshot().expect("a snapshot");
    assert_eq!(r.reset(&snap), Err(ChainError::SnapshotSessionMismatch));
}

#[test]
fn a_resume_at_version_0_needs_the_genesis_as_its_head() {
    let s = session();
    let state = state_bytes(s.state());
    let bad = encode_snapshot(&Snapshot {
        genesis_hash: genesis_hash(s.genesis_record()),
        version: 0,
        head: [8; 32],
        head_entry: None,
        state: &state,
    })
    .expect("a snapshot");
    assert_eq!(
        Session::resume(Ttt, &config(), &bad, t(0)).err(),
        Some(SessionError::ResumeRefused(
            ChainError::SnapshotHeadMismatch
        ))
    );
    let good = s.snapshot().expect("a snapshot");
    assert!(Session::resume(Ttt, &config(), &good, t(0)).is_ok());
}

/// A state codec that takes one trailing zero or none: two encodings of one state, of which only
/// the second is what `serialize_state` writes.
#[derive(Clone, Copy)]
struct Lax;

impl AsyncGame for Lax {
    type Params = ();
    type State = u8;
    type Command = u8;

    fn rule_id(&self) -> &[u8] {
        &[2]
    }

    fn decode_params(&self, _r: &mut Reader<'_>) -> Result<(), CodecError> {
        Ok(())
    }

    fn initial(&self, (): &()) -> Result<u8, GameRefusal> {
        Ok(1)
    }

    fn decode_command(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn encode_command(&self, c: &u8, out: &mut Vec<u8>) -> Result<(), GameRefusal> {
        out.push(*c);
        Ok(())
    }

    fn validate(&self, _s: &u8, _seat: Seat, _c: &u8) -> Result<(), GameRefusal> {
        Ok(())
    }

    fn apply(&self, _s: &mut u8, _seat: Seat, _c: &u8) {}

    fn serialize_state(&self, s: &u8, out: &mut Vec<u8>) {
        out.extend_from_slice(&[*s, 0]);
    }

    fn decode_state(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        let s = r.read_u8()?;
        if r.remaining() == 1 {
            r.read_u8()?;
        }
        Ok(s)
    }
}

#[test]
fn a_snapshot_state_that_is_not_its_canonical_encoding_is_refused() {
    let s = Session::new(Lax, &SessionConfig::new(SID, count(2)), t(0)).expect("a session");
    let gh = genesis_hash(s.genesis_record());
    let mut r = Replica::new(Lax, s.genesis_record(), &SID).expect("a replica");
    let prev = gh;
    let snapshot_of = |state: &[u8]| {
        let (record, head) = encode_entry(
            &prev,
            &EntryFields {
                version: std::num::NonZeroU32::MIN,
                seat: seat(0),
                origin: Origin::Submitted,
                command: CommandBytes::new(&[0]).expect("small"),
                // The digest commits to these very bytes, so only the re-serialization can refuse.
                state: state_digest(state),
            },
        );
        encode_snapshot(&Snapshot {
            genesis_hash: gh,
            version: 1,
            head,
            head_entry: Some(HeadEntry {
                prev,
                record: &record,
            }),
            state,
        })
        .expect("a snapshot")
    };
    assert_eq!(
        r.reset(&snapshot_of(&[1])),
        Err(ChainError::SnapshotStateMismatch)
    );
    assert!(r.reset(&snapshot_of(&[1, 0])).is_ok(), "the control");
}

#[test]
fn an_idle_update_still_moves_the_clock() {
    let mut s = Session::new(Ttt, &timed(1000), t(100)).expect("a session");
    assert_eq!(s.update(t(600)), Ok(None));
    assert_eq!(s.update(t(599)), Err(SessionError::TimeBackward));
    assert_eq!(
        s.submit(t(599), seat(0), sub(0, b"a", &[0])),
        Err(SessionError::TimeBackward)
    );
    assert_eq!(s.update(t(600)), Ok(None), "the same now again is fine");
}

#[test]
fn a_seat_outside_the_session_is_refused_before_its_request_id_is_read() {
    let mut s = session();
    assert_eq!(
        s.submit(t(0), seat(2), sub(0, b"", &[0])),
        Err(SessionError::SeatNotInSession)
    );
}

#[test]
fn a_failed_cas_and_every_other_refused_submit_leave_nothing_changed() {
    let mut s = Session::new(Ttt, &timed(1000), t(50)).expect("a session");
    s.submit(t(60), seat(0), sub(0, b"a", &[4]))
        .expect("a move");
    let before = fingerprint(&s);
    let counters = s.counters();
    let long_id = [1_u8; 65];
    let big = vec![0_u8; 4097];
    let cases: [(u8, Submission<'_>, SessionError); 9] = [
        (1, sub(0, b"b", &[0]), SessionError::Conflict { head: 1 }),
        (1, sub(7, b"b", &[0]), SessionError::Conflict { head: 1 }),
        (1, sub(1, b"b", &[4]), SessionError::Invalid(GameRefusal(3))),
        (0, sub(1, b"b", &[0]), SessionError::Invalid(GameRefusal(2))),
        (1, sub(1, b"b", &[9]), SessionError::CommandUndecodable),
        (1, sub(1, b"b", &[0, 0]), SessionError::CommandUndecodable),
        (1, sub(1, b"b", &big), SessionError::CommandTooLarge),
        (1, sub(1, b"", &[0]), SessionError::RequestIdInvalid),
        (1, sub(1, &long_id, &[0]), SessionError::RequestIdInvalid),
    ];
    for (who, submission, expected) in cases {
        assert_eq!(s.submit(t(70), seat(who), submission), Err(expected));
        assert_eq!(fingerprint(&s), before, "{expected:?} changed something");
        assert_eq!(s.counters(), counters);
    }
    assert_eq!(
        s.submit(t(70), seat(2), sub(1, b"b", &[0])),
        Err(SessionError::SeatNotInSession)
    );
    // A refused call records no id, and moves neither the deadline (1060) nor the clock.
    assert_eq!(s.update(t(1059)), Ok(None));
    assert!(s.update(t(1060)).expect("due").is_some());
}

#[test]
fn a_retry_returns_the_original_at_any_expected_head_and_a_reuse_is_refused() {
    let mut s = session();
    let first = s.submit(t(0), seat(0), sub(0, b"a", &[4])).expect("a move");
    let Submitted::Appended(original) = first else {
        panic!("not a new entry");
    };
    s.submit(t(0), seat(1), sub(1, b"b", &[0])).expect("a move");
    let head = s.head();
    let retry = s
        .submit(t(0), seat(0), sub(0, b"a", &[4]))
        .expect("a retry");
    let Submitted::Duplicate(again) = retry else {
        panic!("not a duplicate");
    };
    assert!(Arc::ptr_eq(&original, &again));
    assert_eq!(s.head(), head);
    assert_eq!(s.counters().duplicates, 1);
    assert_eq!(s.counters().appended, 2);
    assert_eq!(
        s.submit(t(0), seat(0), sub(2, b"a", &[5])),
        Err(SessionError::RequestIdReused)
    );
    assert_eq!(s.head(), head);
}

/// No rules, one state byte: to reach the bounds and the deadline paths.
#[derive(Clone, Copy)]
struct Open {
    default: Option<(u8, u8)>,
    encodes: bool,
    valid: bool,
    params_ok: bool,
    rule: &'static [u8],
}

impl Default for Open {
    fn default() -> Self {
        Self {
            default: None,
            encodes: true,
            valid: true,
            params_ok: true,
            rule: &[1],
        }
    }
}

impl AsyncGame for Open {
    type Params = ();
    type State = u32;
    type Command = u8;

    fn rule_id(&self) -> &[u8] {
        self.rule
    }

    fn decode_params(&self, r: &mut Reader<'_>) -> Result<(), CodecError> {
        r.read_rest().map(|_| ())
    }

    fn initial(&self, (): &()) -> Result<u32, GameRefusal> {
        if self.params_ok {
            Ok(0)
        } else {
            Err(GameRefusal(7))
        }
    }

    fn decode_command(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn encode_command(&self, c: &u8, out: &mut Vec<u8>) -> Result<(), GameRefusal> {
        if !self.encodes {
            return Err(GameRefusal(1));
        }
        // 200 stands for a default over the cap.
        if *c == 200 {
            out.extend_from_slice(&[0; 4097]);
        } else if *c == 201 {
            out.extend_from_slice(&[0, 0]);
        } else {
            out.push(*c);
        }
        Ok(())
    }

    fn validate(&self, _s: &u32, _seat: Seat, _c: &u8) -> Result<(), GameRefusal> {
        if self.valid {
            Ok(())
        } else {
            Err(GameRefusal(2))
        }
    }

    fn apply(&self, s: &mut u32, _seat: Seat, _c: &u8) {
        *s += 1;
    }

    fn serialize_state(&self, s: &u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&s.to_le_bytes());
    }

    fn decode_state(&self, r: &mut Reader<'_>) -> Result<u32, CodecError> {
        r.read_u32()
    }

    fn on_deadline(&self, _s: &u32) -> Option<(Seat, u8)> {
        self.default
            .map(|(s, c)| (Seat::new(s).expect("a seat"), c))
    }
}

#[test]
fn per_seat_idempotency_one_seats_flood_evicts_only_its_own() {
    let cfg = SessionConfig {
        max_remembered_per_seat: NonZeroUsize::new(4).expect("4"),
        ..config()
    };
    let mut s = Session::new(Open::default(), &cfg, t(0)).expect("a session");
    let victim = s
        .submit(t(0), seat(1), sub(0, b"mine", &[1]))
        .expect("a move");
    for i in 0..20 {
        let id = format!("f{i}");
        let v = s.head().version;
        s.submit(t(0), seat(0), sub(v, id.as_bytes(), &[1]))
            .expect("a move");
    }
    let retry = s
        .submit(t(0), seat(1), sub(0, b"mine", &[1]))
        .expect("a retry");
    assert!(matches!(retry, Submitted::Duplicate(_)));
    assert!(Arc::ptr_eq(retry.entry(), victim.entry()));
    assert_eq!(s.counters().requests_evicted, 16);
    // The same id from another seat is its own action; it neither answers nor blocks.
    let other = s
        .submit(t(0), seat(1), sub(21, b"f19", &[1]))
        .expect("a move");
    assert!(matches!(other, Submitted::Appended(_)));
    // The flooder's oldest is gone, and the CAS stops its retry: never applied twice.
    assert_eq!(
        s.submit(t(0), seat(0), sub(1, b"f0", &[1])),
        Err(SessionError::Conflict { head: 22 })
    );
    let kept = s
        .submit(t(0), seat(0), sub(1, b"f19", &[1]))
        .expect("a retry");
    assert!(matches!(kept, Submitted::Duplicate(_)));
}

/// Finding B, pinned as the contract: the id's window is exactly its seat's last 64.
#[test]
fn the_retry_contract_an_id_is_remembered_for_its_seats_last_64_ids() {
    let mut s = Session::new(Open::default(), &config(), t(0)).expect("a session");
    s.submit(t(0), seat(0), sub(0, b"r", &[1])).expect("a move");
    for i in 0..63 {
        let id = format!("later{i}");
        let v = s.head().version;
        s.submit(t(0), seat(0), sub(v, id.as_bytes(), &[1]))
            .expect("a move");
    }
    assert_eq!(*s.state(), 64);
    // 63 later ids: still a duplicate, even rebased.
    let v = s.head().version;
    let retry = s
        .submit(t(0), seat(0), sub(v, b"r", &[1]))
        .expect("a retry");
    assert!(matches!(retry, Submitted::Duplicate(_)));
    assert_eq!(s.counters().requests_evicted, 0);
    assert_eq!(*s.state(), 64);
    // 64 later ids: forgotten.
    s.submit(t(0), seat(0), sub(v, b"later63", &[1]))
        .expect("a move");
    assert_eq!(s.counters().requests_evicted, 1);
    assert_eq!(
        s.submit(t(0), seat(0), sub(0, b"r", &[1])),
        Err(SessionError::Conflict { head: 65 }),
        "a retry that keeps its first expected version ends here"
    );
    let rebased = s
        .submit(t(0), seat(0), sub(65, b"r", &[1]))
        .expect("a new command");
    assert!(matches!(rebased, Submitted::Appended(_)));
    assert_eq!(
        *s.state(),
        66,
        "rebased, it applies again: the client's to not send"
    );
}

#[test]
fn the_retry_contract_ids_do_not_cross_a_resume() {
    let mut s = Session::new(Open::default(), &config(), t(0)).expect("a session");
    s.submit(t(0), seat(0), sub(0, b"r", &[1])).expect("a move");
    let snap = s.snapshot().expect("a snapshot");
    let mut resumed = Session::resume(Open::default(), &config(), &snap, t(0)).expect("resumes");
    assert_eq!(
        resumed.submit(t(0), seat(0), sub(0, b"r", &[1])),
        Err(SessionError::Conflict { head: 1 })
    );
    assert_eq!(
        resumed.entries_since(0, 1),
        Err(SessionError::EntriesPruned)
    );
    let rebased = resumed
        .submit(t(0), seat(0), sub(1, b"r", &[1]))
        .expect("a new command");
    assert!(matches!(rebased, Submitted::Appended(_)));
    assert_eq!(*resumed.state(), 2, "rebased, it applies again");
}

/// Finding G: both paths that move a deadline without an entry move the clock too.
#[test]
fn the_no_action_and_refused_paths_record_the_clock() {
    let cfg = timed(100);
    let refused = Open {
        default: Some((5, 1)),
        ..Open::default()
    };
    for (game, what) in [(Open::default(), "no action"), (refused, "refused default")] {
        let mut s = Session::new(game, &cfg, t(10)).expect("a session");
        assert_eq!(s.update(t(110)), Ok(None), "{what}");
        assert_eq!(s.update(t(109)), Err(SessionError::TimeBackward), "{what}");
        assert_eq!(
            s.update(t(110)),
            Ok(None),
            "{what}: the same now is accepted"
        );
    }
}

/// Finding H: a resume's first deadline runs from its own now.
#[test]
fn a_resumed_sessions_first_deadline_is_its_now_plus_the_timeout() {
    let mut first = session();
    play(&mut first, &[4, 0]);
    let snap = first.snapshot().expect("a snapshot");
    let start = 1_000_000;
    let mut s = Session::resume(Ttt, &timed(1000), &snap, t(start)).expect("resumes");
    assert_eq!(s.update(t(start - 1)), Err(SessionError::TimeBackward));
    assert_eq!(s.update(t(start + 999)), Ok(None));
    assert_eq!(s.head().version, 2);
    let e = s
        .update(t(start + 1000))
        .expect("due")
        .expect("the default");
    assert_eq!(e.origin(), Origin::DeadlineDefault);
}

/// A state of a stated size and no rules: Ttt cannot reach the snapshot's cap.
#[derive(Clone, Copy)]
struct Sized(usize);

impl AsyncGame for Sized {
    type Params = ();
    type State = ();
    type Command = u8;

    fn rule_id(&self) -> &[u8] {
        &[3]
    }

    fn decode_params(&self, _r: &mut Reader<'_>) -> Result<(), CodecError> {
        Ok(())
    }

    fn initial(&self, (): &()) -> Result<(), GameRefusal> {
        Ok(())
    }

    fn decode_command(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn encode_command(&self, c: &u8, out: &mut Vec<u8>) -> Result<(), GameRefusal> {
        out.push(*c);
        Ok(())
    }

    fn validate(&self, (): &(), _seat: Seat, _c: &u8) -> Result<(), GameRefusal> {
        Ok(())
    }

    fn apply(&self, (): &mut (), _seat: Seat, _c: &u8) {}

    fn serialize_state(&self, (): &(), out: &mut Vec<u8>) {
        out.resize(self.0, 0);
    }

    fn decode_state(&self, r: &mut Reader<'_>) -> Result<(), CodecError> {
        r.read_rest().map(|_| ())
    }
}

/// Finding J: the session's own mapping, either side of the cap.
#[test]
fn a_state_over_the_snapshots_cap_is_refused_and_the_session_goes_on() {
    let mut over = Session::new(Sized((1 << 20) + 1), &config(), t(0)).expect("a session");
    assert_eq!(over.snapshot(), Err(SessionError::SnapshotTooLarge));
    assert_eq!(
        over.snapshot(),
        Err(SessionError::SnapshotTooLarge),
        "repeatable"
    );
    over.submit(t(0), seat(0), sub(0, b"a", &[1]))
        .expect("appends continue");
    assert_eq!(over.head().version, 1);
    assert_eq!(over.snapshot(), Err(SessionError::SnapshotTooLarge));
    let at = Session::new(Sized(1 << 20), &config(), t(0)).expect("a session");
    let snap = at.snapshot().expect("exactly at the cap");
    assert_eq!(
        netcore_async::wire::decode_snapshot(&snap).map(|d| d.state.len()),
        Ok(1 << 20)
    );
}

/// Finding M, pinned: a far jump is the backend's word, reported in `unverified_entries`, and leaves
/// honest input stale. A new replica from the genesis is the way back.
#[test]
fn a_wrong_jump_pins_the_replica_and_a_new_replica_is_the_way_back() {
    let mut s = session();
    let e = play(&mut s, &[4]);
    let state = state_bytes(s.state());
    let genesis = s.genesis_record().to_vec();
    for far in [1000, u32::MAX] {
        let mut r = Replica::new(Ttt, &genesis, &SID).expect("a replica");
        let adopted = r
            .reset(&craft_snapshot(&genesis, far, &state))
            .expect("adopts");
        assert_eq!(adopted.unverified_entries, far);
        assert_eq!(r.apply(e[0].record()), Ok(Applied::Stale));
        assert_eq!(r.counters().stale, 1);
        assert_eq!(
            r.reset(&s.snapshot().expect("a snapshot")),
            Err(ChainError::SnapshotBehindHead)
        );
        assert!(r.is_usable());
        let mut again = Replica::new(Ttt, &genesis, &SID).expect("a replica");
        assert_eq!(again.apply(e[0].record()), Ok(Applied::Applied));
    }
}

/// Finding O: a refused snapshot does not clear the latch, and exposes nothing.
#[test]
fn a_refused_reset_leaves_a_diverged_replica_unusable() {
    let mut s = session();
    let e = play(&mut s, &[4, 0]);
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
    r.apply(e[0].record()).expect("applies");
    let head = r.head();
    let d = decode_entry(e[1].record()).expect("decodes");
    let (wrong, _) = encode_entry(
        &head.hash,
        &EntryFields {
            state: [9; 32],
            ..d.fields
        },
    );
    assert_eq!(r.apply(&wrong), Err(ChainError::StateMismatch));
    let other = Session::new(Ttt, &SessionConfig::new([9; 16], count(2)), t(0)).expect("a session");
    for bad in [&[][..], &other.snapshot().expect("a snapshot")[..]] {
        assert!(r.reset(bad).is_err());
        assert!(!r.is_usable());
        assert_eq!(r.head(), head);
        assert_eq!(r.state().err(), Some(ChainError::Unusable));
        assert_eq!(r.counters().resets, 0);
    }
    let adopted = r.reset(&s.snapshot().expect("a snapshot")).expect("adopts");
    assert!(adopted.was_unusable);
    assert!(r.is_usable());
}

#[test]
fn deadlines_from_non_zero_starts_at_their_exact_boundaries() {
    for start in [0, 1, 1_000_000, 1 << 40, u64::MAX - 10_000] {
        let mut s = Session::new(Ttt, &timed(1000), t(start)).expect("a session");
        s.submit(t(start), seat(0), sub(0, b"x", &[4]))
            .expect("a move");
        assert_eq!(s.update(t(start + 999)), Ok(None), "start {start}");
        assert_eq!(s.head().version, 1);
        let auto = s
            .update(t(start + 1000))
            .expect("due")
            .expect("the default");
        assert_eq!(auto.origin(), Origin::DeadlineDefault);
        assert_eq!(auto.seat(), seat(1));
        assert_eq!(s.counters().deadline_defaults, 1);
        assert_eq!(
            s.update(t(start + 1999)),
            Ok(None),
            "it runs from the entry"
        );
        assert!(s.update(t(start + 2000)).expect("due").is_some());
        let first = &s.entries_since(0, 1).expect("a page")[0];
        assert_eq!(first.origin(), Origin::Submitted);
        let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
        for e in s.entries_since(0, 256).expect("a page") {
            assert_eq!(r.apply(e.record()), Ok(Applied::Applied));
        }
    }
}

#[test]
fn a_duplicate_records_its_now_and_moves_no_deadline() {
    let mut s = Session::new(Ttt, &timed(1000), t(0)).expect("a session");
    s.submit(t(100), seat(0), sub(0, b"a", &[0]))
        .expect("a move");
    let dup = s
        .submit(t(1000), seat(0), sub(0, b"a", &[0]))
        .expect("a retry");
    assert!(matches!(dup, Submitted::Duplicate(_)));
    assert_eq!(s.update(t(999)), Err(SessionError::TimeBackward));
    assert_eq!(s.update(t(1000)), Ok(None), "the deadline is still 1100");
    assert!(s.update(t(1100)).expect("due").is_some());
}

#[test]
fn a_request_id_reused_moves_no_clock() {
    let mut s = Session::new(Ttt, &timed(1000), t(0)).expect("a session");
    s.submit(t(100), seat(0), sub(0, b"a", &[0]))
        .expect("a move");
    assert_eq!(
        s.submit(t(1000), seat(0), sub(1, b"a", &[1])),
        Err(SessionError::RequestIdReused)
    );
    assert_eq!(
        s.update(t(999)),
        Ok(None),
        "an earlier now is still accepted"
    );
}

#[test]
fn a_resume_with_two_faults_reports_the_overflow_first() {
    assert_eq!(
        Session::resume(Ttt, &timed(1000), &[], t(u64::MAX - 999)).err(),
        Some(SessionError::TimeOverflow)
    );
    assert!(matches!(
        Session::resume(Ttt, &timed(1000), &[], t(0)).err(),
        Some(SessionError::ResumeRefused(_))
    ));
}

/// The fuzz target's session id and its two honest moves.
const FUZZ_SID: [u8; 16] = [7; 16];

fn fuzz_config() -> SessionConfig<'static> {
    SessionConfig::new(FUZZ_SID, count(2))
}

/// The target's fixture: a session and a replica at its head 2.
fn fuzz_pair() -> (Session<Ttt>, Replica<Ttt>) {
    let mut s = Session::new(Ttt, &fuzz_config(), t(0)).expect("a session");
    let e = play(&mut s, &[4, 0]);
    let mut r = Replica::new(Ttt, s.genesis_record(), &FUZZ_SID).expect("a replica");
    for x in &e {
        r.apply(x.record()).expect("applies");
    }
    (s, r)
}

/// How far a seed's arm of the target gets, the arm being its first byte.
fn fuzz_seed_depth(arm: u8, body: &[u8]) -> String {
    let (mut s, mut r) = fuzz_pair();
    match arm {
        0 => format!("{:?}", Replica::new(Ttt, body, &FUZZ_SID).map(|_| ()).err()),
        1 => format!("{:?}", r.apply(body)),
        2 => format!("{:?}", r.reset(body).map(|a| a.unverified_entries)),
        3 => {
            let who = seat(body[0] % 3);
            let v = s.head().version;
            format!(
                "{:?}",
                s.submit(t(3), who, sub(v, b"fuzz", &body[1..]))
                    .map(|x| x.entry().version().get())
            )
        }
        4 => format!(
            "{:?}",
            Session::resume(Ttt, &fuzz_config(), body, t(1))
                .map(|x| x.head().version)
                .err()
        ),
        5 => {
            let next = s
                .submit(t(3), seat(0), sub(2, b"next", &[8]))
                .expect("the move");
            let d = decode_entry(next.entry().record()).expect("decodes");
            let (wrong, _) = encode_entry(
                &r.head().hash,
                &EntryFields {
                    state: [9; 32],
                    ..d.fields
                },
            );
            assert_eq!(r.apply(&wrong), Err(ChainError::StateMismatch));
            format!(
                "{:?}",
                r.reset(body)
                    .map(|a| (a.was_unusable, a.unverified_entries))
            )
        }
        _ => panic!("an arm: {arm}"),
    }
}

/// Every committed seed: its bytes as this crate builds them, its arm, and the depth it must reach.
fn fuzz_seed_table() -> Vec<(&'static str, u8, Vec<u8>, &'static str)> {
    let (mut s, _) = fuzz_pair();
    let genesis = s.genesis_record().to_vec();
    let zero = Session::new(Ttt, &fuzz_config(), t(0))
        .expect("a session")
        .snapshot()
        .expect("a snapshot");
    let log = s.entries_since(0, 2).expect("a page");
    let first = log[0].record().to_vec();
    let mut timed_cfg = fuzz_config();
    timed_cfg.turn_timeout_micros = NonZeroU64::new(1000);
    let mut d = Session::new(Ttt, &timed_cfg, t(0)).expect("a session");
    play(&mut d, &[4, 0]);
    let default = d.update(t(2000)).expect("due").expect("the default");
    let third = s
        .submit(t(3), seat(0), sub(2, b"next", &[8]))
        .expect("the move");
    let three = s.snapshot().expect("a snapshot");
    let max = encode_genesis(&Genesis {
        session_id: FUZZ_SID,
        rule_id: &[1; 64],
        seat_count: count(64),
        params: &[2; 1024],
        initial_state: [3; 32],
    })
    .expect("a genesis");
    vec![
        ("genesis-a", 0, genesis.clone(), "None"),
        ("genesis-max", 0, max, "Some(RuleMismatch)"),
        ("entry-a", 1, first, "Ok(Stale)"),
        ("entry-origin", 1, default.record().to_vec(), "Ok(Applied)"),
        (
            "chain-entry",
            1,
            third.entry().record().to_vec(),
            "Ok(Applied)",
        ),
        ("snapshot-zero", 2, zero, "Err(SnapshotBehindHead)"),
        ("snapshot-three", 2, three.clone(), "Ok(1)"),
        ("command-legal", 3, vec![0, 5], "Ok(3)"),
        (
            "command-out-of-range",
            3,
            vec![0, 9],
            "Err(CommandUndecodable)",
        ),
        (
            "command-trailing",
            3,
            vec![0, 5, 0],
            "Err(CommandUndecodable)",
        ),
        ("resume-three", 4, three.clone(), "None"),
        (
            "latched-refused",
            5,
            craft_snapshot_over(&genesis, 4, [7; 32], &[9; 11]),
            "Err(SnapshotStateUndecodable)",
        ),
        ("latched-accepted", 5, three, "Ok((true, 1))"),
    ]
}

/// A seed holds if it is the bytes the table builds and reaches its depth.
fn fuzz_seed_holds(seed: &[u8], arm: u8, bytes: &[u8], depth: &str) -> Result<(), String> {
    let (&got_arm, body) = seed.split_first().ok_or("an empty seed")?;
    if got_arm != arm {
        return Err(format!("arm {got_arm}, not {arm}"));
    }
    if body != bytes {
        return Err("other bytes".to_owned());
    }
    let reached = fuzz_seed_depth(arm, body);
    if reached != depth {
        return Err(format!("reached {reached}, not {depth}"));
    }
    Ok(())
}

/// The seeds are the generator's (`cli.ts gen-async`, compared by `vectors:check`). Each is held here
/// to the bytes Rust builds under the target's fixture and to its depth there, so one that stops at
/// the session check, or a branch no seed takes, fails.
#[test]
fn the_fuzz_seeds_reach_past_the_session_check() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/async_log");
    let table = fuzz_seed_table();
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the seeds")
        .map(|f| {
            f.expect("a seed")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    let mut expected: Vec<String> = table.iter().map(|x| x.0.to_owned()).collect();
    expected.sort();
    assert_eq!(
        names, expected,
        "every seed is held, and every held seed exists"
    );
    for (name, arm, bytes, depth) in &table {
        let seed = std::fs::read(dir.join(name)).expect("a seed");
        assert_eq!(fuzz_seed_holds(&seed, *arm, bytes, depth), Ok(()), "{name}");
        // The control: any byte moved, and it no longer holds.
        for at in [0, seed.len() / 2, seed.len() - 1] {
            let mut moved = seed.clone();
            moved[at] ^= 1;
            assert!(
                fuzz_seed_holds(&moved, *arm, bytes, depth).is_err(),
                "{name} at {at}"
            );
        }
    }
    // Both branches of the latched arm are taken.
    assert_ne!(
        fuzz_seed_depth(
            5,
            &table
                .iter()
                .find(|x| x.0 == "latched-refused")
                .expect("a seed")
                .2
        ),
        fuzz_seed_depth(
            5,
            &table
                .iter()
                .find(|x| x.0 == "latched-accepted")
                .expect("a seed")
                .2
        )
    );
}

#[test]
fn a_refused_call_moves_no_deadline_and_no_clock() {
    let mut s = Session::new(Ttt, &timed(1000), t(100)).expect("a session");
    // Seat 1 is not on turn; its flood of refusals must not hold the deadline off.
    for i in 0..3_u8 {
        assert!(s.submit(t(1000), seat(1), sub(0, &[i + 1], &[0])).is_err());
    }
    assert!(s.submit(t(5000), seat(0), sub(9, b"r", &[0])).is_err());
    // Those nows were on refused calls: the earlier now is still good.
    assert_eq!(s.update(t(1099)), Ok(None));
    assert!(s.update(t(1100)).expect("due").is_some());
}

#[test]
fn time_backward_and_overflow_are_typed_and_change_nothing() {
    let mut s = Session::new(Ttt, &timed(1000), t(500)).expect("a session");
    let before = fingerprint(&s);
    assert_eq!(s.update(t(499)), Err(SessionError::TimeBackward));
    assert_eq!(
        s.submit(t(499), seat(0), sub(0, b"a", &[0])),
        Err(SessionError::TimeBackward)
    );
    assert_eq!(fingerprint(&s), before);
    let near = u64::MAX - 999;
    // now + 1000 is exactly 2⁶⁴ here, one past the largest deadline.
    assert_eq!(
        s.submit(t(near), seat(0), sub(0, b"a", &[0])),
        Err(SessionError::TimeOverflow)
    );
    assert_eq!(s.update(t(near)), Err(SessionError::TimeOverflow));
    assert_eq!(fingerprint(&s), before);
    // One below it is fine: the largest deadline, u64::MAX, is reachable.
    assert!(s.submit(t(near - 1), seat(0), sub(0, b"a", &[0])).is_ok());
    assert_eq!(s.update(t(u64::MAX - 1)), Ok(None));
    // Due at u64::MAX exactly, and its next deadline has nowhere to go: refused, not saturated.
    assert_eq!(s.update(t(u64::MAX)), Err(SessionError::TimeOverflow));
    assert_eq!(s.head().version, 1);
    assert!(matches!(
        Session::new(Ttt, &timed(1000), t(near)),
        Err(SessionError::TimeOverflow)
    ));
}

#[test]
fn an_update_runs_the_next_deadline_from_its_own_now() {
    let mut s = Session::new(Ttt, &timed(100), t(0)).expect("a session");
    // Late: the next deadline is 5100, not 200.
    assert!(s.update(t(5000)).expect("due").is_some());
    assert_eq!(s.update(t(5099)), Ok(None));
    assert!(s.update(t(5100)).expect("due").is_some());
}

#[test]
fn the_deadline_policy_counts_no_action_and_each_refused_default() {
    let cfg = SessionConfig {
        turn_timeout_micros: NonZeroU64::new(100),
        seat_count: count(2),
        ..config()
    };
    let cases: [(Open, &str); 5] = [
        (
            Open {
                default: Some((5, 1)),
                ..Open::default()
            },
            "a seat outside the session",
        ),
        (
            Open {
                default: Some((0, 1)),
                encodes: false,
                ..Open::default()
            },
            "a command it cannot encode",
        ),
        (
            Open {
                default: Some((0, 200)),
                ..Open::default()
            },
            "a command over the cap",
        ),
        (
            Open {
                default: Some((0, 201)),
                ..Open::default()
            },
            "a command its decoder refuses",
        ),
        (
            Open {
                default: Some((0, 1)),
                valid: false,
                ..Open::default()
            },
            "a command its rules refuse",
        ),
    ];
    for (game, what) in cases {
        let mut s = Session::new(game, &cfg, t(10)).expect("a session");
        assert_eq!(s.update(t(110)), Ok(None), "{what}");
        assert_eq!(s.counters().deadline_refused, 1, "{what}");
        assert_eq!(s.counters().deadline_defaults, 0, "{what}");
        assert_eq!(s.head().version, 0, "{what}");
        // The deadline moved on: not due again until 210.
        assert_eq!(s.update(t(209)), Ok(None), "{what}");
        assert_eq!(s.counters().deadline_refused, 1, "{what}");
        assert_eq!(s.update(t(210)), Ok(None), "{what}");
        assert_eq!(s.counters().deadline_refused, 2, "{what}");
    }
    let mut none = Session::new(Open::default(), &cfg, t(0)).expect("a session");
    assert_eq!(none.update(t(100)), Ok(None));
    assert_eq!(none.counters().deadline_no_action, 1);
    assert_eq!(none.update(t(199)), Ok(None));
    assert_eq!(
        none.counters().deadline_no_action,
        1,
        "the deadline moved to 200"
    );
    // The control: the same game with a legal default appends.
    let good = Open {
        default: Some((1, 3)),
        ..Open::default()
    };
    let mut s = Session::new(good, &cfg, t(0)).expect("a session");
    let e = s.update(t(100)).expect("due").expect("the default");
    assert_eq!(e.seat(), seat(1));
    assert_eq!(e.command(), &[3]);
    assert_eq!(e.version().get(), 1);
    assert_eq!(s.counters().deadline_refused, 0);
    // No timeout: never due.
    let mut off = Session::new(good, &config(), t(0)).expect("a session");
    assert_eq!(off.update(t(u64::MAX)), Ok(None));
    assert_eq!(off.head().version, 0);
}

#[test]
fn t8_at_head_2_32_minus_1_the_append_is_refused_before_anything_changes() {
    let probe = session();
    let state = state_bytes(probe.state());
    let snap = craft_snapshot(probe.genesis_record(), u32::MAX - 1, &state);
    let mut s = Session::resume(Ttt, &timed(1000), &snap, t(0)).expect("resumes");
    let last = s
        .submit(t(1), seat(0), sub(u32::MAX - 1, b"last", &[0]))
        .expect("the last entry");
    assert_eq!(last.entry().version().get(), u32::MAX);
    let before = fingerprint(&s);
    assert_eq!(
        s.submit(t(2), seat(1), sub(u32::MAX, b"next", &[1])),
        Err(SessionError::ChainExhausted)
    );
    // It wins over a stale expected version: a Conflict would only send the client round again.
    assert_eq!(
        s.submit(t(2), seat(1), sub(0, b"next", &[1])),
        Err(SessionError::ChainExhausted)
    );
    assert_eq!(
        s.update(t(1001)),
        Err(SessionError::ChainExhausted),
        "the deadline side"
    );
    assert_eq!(fingerprint(&s), before);
    assert_eq!(s.counters().deadline_defaults, 0);
    // A retry of the last entry still answers.
    let retry = s
        .submit(t(2), seat(0), sub(u32::MAX - 1, b"last", &[0]))
        .expect("a retry");
    assert!(matches!(retry, Submitted::Duplicate(_)));
    // And a replica at the end takes that entry's record and nothing after.
    let mut r = Replica::new(Ttt, probe.genesis_record(), &SID).expect("a replica");
    r.reset(&snap).expect("adopts");
    assert_eq!(r.apply(last.entry().record()), Ok(Applied::Applied));
    assert_eq!(r.head().version, u32::MAX);
    assert_eq!(r.apply(last.entry().record()), Ok(Applied::DuplicateHead));
}

#[test]
fn the_resume_path_refuses_what_a_replica_refuses() {
    let mut s = session();
    play(&mut s, &[4, 0]);
    let snap = s.snapshot().expect("a snapshot");
    let other = SessionConfig::new([9; 16], count(2));
    assert_eq!(
        Session::resume(Ttt, &other, &snap, t(0)).err(),
        Some(SessionError::ResumeRefused(
            ChainError::SnapshotSessionMismatch
        ))
    );
    assert_eq!(
        Session::resume(Ttt, &config(), &[], t(0)).err(),
        Some(SessionError::ResumeRefused(ChainError::Wire(
            WireError::Empty
        )))
    );
    let mut resumed = Session::resume(Ttt, &config(), &snap, t(0)).expect("resumes");
    assert_eq!(resumed.head(), s.head());
    assert_eq!(
        resumed.snapshot().expect("a snapshot"),
        snap,
        "it round trips"
    );
    // A retry from before the resume is stopped by the CAS, though its id is forgotten.
    assert_eq!(
        resumed.submit(t(0), seat(0), sub(0, b"m0", &[4])),
        Err(SessionError::Conflict { head: 2 })
    );
}

#[test]
fn entries_since_refuses_and_pages_within_its_caps() {
    let cfg = SessionConfig {
        max_retained_entries: NonZeroUsize::new(3).expect("3"),
        seat_count: count(1),
        ..config()
    };
    let mut s = Session::new(Open::default(), &cfg, t(0)).expect("a session");
    for i in 0..5_u32 {
        let id = format!("r{i}");
        s.submit(t(0), seat(0), sub(i, id.as_bytes(), &[0]))
            .expect("a move");
    }
    let versions = |e: Vec<Arc<LogEntry>>| e.iter().map(|x| x.version().get()).collect::<Vec<_>>();
    assert_eq!(
        versions(s.entries_since(2, 256).expect("a page")),
        [3, 4, 5]
    );
    assert_eq!(versions(s.entries_since(2, 2).expect("a page")), [3, 4]);
    assert_eq!(versions(s.entries_since(4, 1).expect("a page")), [5]);
    assert_eq!(s.entries_since(5, 1).expect("a page").len(), 0);
    assert_eq!(s.entries_since(1, 1), Err(SessionError::EntriesPruned));
    assert_eq!(
        s.entries_since(6, 1),
        Err(SessionError::VersionAhead { head: 5 })
    );
    assert_eq!(s.entries_since(0, 0), Err(SessionError::LimitInvalid));
    assert_eq!(
        s.entries_since(2, MAX_ENTRIES_PAGE + 1),
        Err(SessionError::LimitInvalid)
    );
    assert_eq!(
        s.entries_since(2, MAX_ENTRIES_PAGE).expect("a page").len(),
        3
    );
    // A remembered entry outlives its log slot.
    let retry = s
        .submit(t(0), seat(0), sub(0, b"r0", &[0]))
        .expect("a retry");
    assert_eq!(retry.entry().version().get(), 1);
}

#[test]
fn construction_refuses_typed() {
    let refusing = Open {
        params_ok: false,
        ..Open::default()
    };
    assert_eq!(
        Session::new(refusing, &config(), t(0)).err(),
        Some(SessionError::ParamsRejected)
    );
    let trailing = SessionConfig {
        params: &[1],
        ..config()
    };
    assert_eq!(
        Session::new(Ttt, &trailing, t(0)).err(),
        Some(SessionError::ParamsRejected),
        "a params codec's unread byte is refused"
    );
    let no_rule = Open {
        rule: &[],
        ..Open::default()
    };
    assert_eq!(
        Session::new(no_rule, &config(), t(0)).err(),
        Some(SessionError::GenesisInvalid(WireError::EmptyRuleId))
    );
    let long_rule = Open {
        rule: &[1; 65],
        ..Open::default()
    };
    assert_eq!(
        Session::new(long_rule, &config(), t(0)).err(),
        Some(SessionError::GenesisInvalid(WireError::Codec(
            CodecError::OverMaximum
        )))
    );
    let long_params = SessionConfig {
        params: &[0; 1025],
        ..config()
    };
    assert_eq!(
        Session::new(Open::default(), &long_params, t(0)).err(),
        Some(SessionError::GenesisInvalid(WireError::Codec(
            CodecError::OverMaximum
        )))
    );
}

#[test]
fn a_replica_refuses_each_genesis_in_its_order() {
    let g = |session_id, rule_id, params, initial_state| {
        encode_genesis(&Genesis {
            session_id,
            rule_id,
            seat_count: count(2),
            params,
            initial_state,
        })
        .expect("a genesis")
    };
    let digest = state_digest(&state_bytes(&Ttt.initial(&()).expect("initial")));
    assert_eq!(
        Replica::new(Ttt, &[], &SID).err(),
        Some(ChainError::Wire(WireError::Empty))
    );
    // Each wrong from here on, so each refusal shows it is checked before the next.
    assert_eq!(
        Replica::new(Ttt, &g([0; 16], b"x", &[1], [0; 32]), &SID).err(),
        Some(ChainError::SessionMismatch)
    );
    assert_eq!(
        Replica::new(Ttt, &g(SID, b"x", &[1], [0; 32]), &SID).err(),
        Some(ChainError::RuleMismatch)
    );
    assert_eq!(
        Replica::new(Ttt, &g(SID, b"ttt1", &[1], [0; 32]), &SID).err(),
        Some(ChainError::ParamsRejected)
    );
    assert_eq!(
        Replica::new(Ttt, &g(SID, b"ttt1", &[], [0; 32]), &SID).err(),
        Some(ChainError::GenesisStateMismatch)
    );
    assert!(Replica::new(Ttt, &g(SID, b"ttt1", &[], digest), &SID).is_ok());
    let refusing = Open {
        params_ok: false,
        rule: b"ttt1",
        ..Open::default()
    };
    assert_eq!(
        Replica::new(refusing, &g(SID, b"ttt1", &[], digest), &SID).err(),
        Some(ChainError::ParamsRejected)
    );
}

#[test]
fn a_link_is_checked_before_anything_the_hash_commits_to() {
    let s = session();
    let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
    let forged = EntryFields {
        version: std::num::NonZeroU32::MIN,
        seat: seat(5),
        origin: Origin::Submitted,
        command: CommandBytes::new(&[200]).expect("small"),
        state: [0; 32],
    };
    let (rec, _) = encode_entry(&[1; 32], &forged);
    assert_eq!(r.apply(&rec), Err(ChainError::HashMismatch));
    let (rec, hash) = encode_entry(&r.head().hash, &forged);
    assert_eq!(hash, entry_hash(&r.head().hash, &rec[..rec.len() - 32]));
    assert_eq!(
        r.apply(&rec),
        Err(ChainError::SeatNotInSession),
        "linked, so the seat decides"
    );
    assert_eq!(r.head().version, 0);
    assert_eq!(r.counters().applied, 0);
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The command decoder and the session under hostile bytes: every call returns `Ok` or a code in the
/// session's range, a refusal changes nothing, and a replica fed the same log and a stream of garbage
/// ends equal to the server with only the chain's codes returned.
#[test]
fn property_a_seeded_run_only_the_typed_error_escapes_and_a_replica_keeps_up() {
    let mut rng = 0x26_u64;
    let (mut appended, mut refused, mut dropped) = (0_u32, 0_u32, 0_u32);
    for _ in 0..300 {
        let mut s =
            Session::new(Ttt, &timed(1000), t(splitmix(&mut rng) % 1000)).expect("a session");
        let mut r = Replica::new(Ttt, s.genesis_record(), &SID).expect("a replica");
        let mut now = 2000;
        for step in 0..40_u32 {
            now += splitmix(&mut rng) % 400;
            let before = (s.head(), state_bytes(s.state()));
            let result = if splitmix(&mut rng).is_multiple_of(8) {
                s.update(t(now)).map(|e| e.is_some())
            } else {
                let who = seat((splitmix(&mut rng) % 3) as u8);
                let len = (splitmix(&mut rng) % 3) as usize;
                let cmd: Vec<u8> = (0..len).map(|_| (splitmix(&mut rng) % 12) as u8).collect();
                let expected = if splitmix(&mut rng).is_multiple_of(4) {
                    (splitmix(&mut rng) % 5) as u32
                } else {
                    s.head().version
                };
                let id = format!("{}", splitmix(&mut rng) % 8);
                s.submit(t(now), who, sub(expected, id.as_bytes(), &cmd))
                    .map(|x| matches!(x, Submitted::Appended(_)))
            };
            match result {
                Ok(true) => appended += 1,
                Ok(false) => assert_eq!((s.head(), state_bytes(s.state())), before),
                Err(e) => {
                    refused += 1;
                    assert!((0x3E00..=0x3EFF).contains(&e.code()), "{e:?}");
                    assert_eq!((s.head(), state_bytes(s.state())), before);
                }
            }
            // Garbage, with the replica's state compared after.
            let n = (splitmix(&mut rng) % 90) as usize;
            let mut junk: Vec<u8> = (0..n).map(|_| splitmix(&mut rng) as u8).collect();
            if let [format, kind, ..] = junk.as_mut_slice() {
                *format = 1;
                *kind = (step % 3) as u8;
            }
            let head = r.head();
            match r.apply(&junk) {
                Ok(Applied::Applied) => panic!("garbage applied"),
                Ok(_) => assert_eq!(r.head(), head),
                Err(e) => {
                    dropped += 1;
                    assert!((0x3D00..=0x3DFF).contains(&e.code()), "{e:?}");
                    assert_eq!(r.head(), head);
                    assert!(r.is_usable());
                }
            }
            match r.reset(&junk) {
                Ok(_) => panic!("a garbage snapshot adopted"),
                Err(e) => assert!((0x3D00..=0x3DFF).contains(&e.code()), "{e:?}"),
            }
            let since = r.head().version;
            for e in s.entries_since(since, 256).expect("a page") {
                assert_eq!(r.apply(e.record()), Ok(Applied::Applied));
            }
            assert_eq!(r.head(), s.head());
            assert_eq!(r.state().expect("usable"), s.state());
        }
    }
    assert!(
        appended > 500 && refused > 1000 && dropped > 1000,
        "appended={appended} refused={refused} dropped={dropped}"
    );
}
