//! What one session's fault can reach (R2): a panic (Done (7), its shard half), a terminal fault, a
//! FATAL message, a send to another session's connection, a session end; and the memory budget's
//! refusals (Done (4)).

use netcore_proto::conn::v2::shard_map_bytes;
use netcore_proto::conn::{Reliability, SendError};
use netcore_proto::link::ModelClose;
use netcore_proto::wire::v2::RefuseReason;

use super::rig::{Cmd, Outcome, Rig, SIM, id};
use crate::alloc_agent::AllocationError;
use crate::config::ConfigError;
use crate::session::EndReason;
use crate::shard::{Call, Cause};

/// Two sessions, two clients each.
fn two() -> (
    Rig,
    netcore_proto::link::AllocationId,
    netcore_proto::link::AllocationId,
) {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let b = rig.allocate(SIM, 2).unwrap();
    for (s, n) in [(a, 1), (a, 2), (b, 1), (b, 2)] {
        assert_eq!(rig.connect(s, id(n)), Outcome::Connected);
    }
    (rig, a, b)
}

#[test]
fn the_server_is_built_to_unwind() {
    // C19: the built profile is `panic = "unwind"`. This build's, at compile time (and `lib.rs`
    // refuses to build otherwise)...
    const { assert!(cfg!(panic = "unwind")) };
    // ...and every profile the workspace declares, release included, which tests do not build.
    let manifest = include_str!("../../../../Cargo.toml");
    let code = manifest
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().replace(' ', ""));
    let mut profiles = 0;
    for l in code {
        profiles += usize::from(l.starts_with("[profile."));
        assert_ne!(l, "panic=\"abort\"", "a profile builds the server to abort");
    }
    // The sweep read the profiles it guards.
    assert!(profiles > 0);
}

#[test]
fn a_panic_in_one_sessions_update_ends_it_internal_and_no_other() {
    let (mut rig, a, b) = two();
    rig.advance(1_000);
    let before = rig.script(1, |s| s.updates);
    rig.script(0, |s| s.commands.push_back(Cmd::Panic));
    rig.advance(1_000);
    let d = rig.shard.poll_diagnostic().unwrap();
    assert_eq!(
        (d.allocation, d.call, d.cause),
        (a, Call::Update, Cause::Panic)
    );
    assert_eq!(d.build, SIM.0);
    assert!(d.tick.is_some());
    assert!(!rig.shard.hosts(a));
    assert_eq!(rig.shard.connections_of(a).count(), 0);
    assert_eq!(rig.shard.signals().session_ends.panicked, 1);
    // The other session runs on, its connections untouched.
    assert!(rig.shard.hosts(b));
    assert_eq!(rig.shard.connections_of(b).count(), 2);
    rig.advance(1_000);
    assert_eq!(rig.script(1, |s| s.updates), before + 2);
    // Control: the panicked session's script stopped being called.
    let after = rig.script(0, |s| s.updates);
    rig.advance(1_000);
    assert_eq!(rig.script(0, |s| s.updates), after);
}

#[test]
fn a_panic_in_a_join_ends_that_session_and_the_shard_goes_on() {
    let (mut rig, a, b) = two();
    let c = rig.allocate(SIM, 2).unwrap();
    rig.script(2, |s| s.panic_on_join = true);
    let mut p = rig.attempt(c, id(9), SIM);
    rig.exchange(&mut p, c, id(9));
    let d = rig.shard.poll_diagnostic().unwrap();
    assert_eq!(
        (d.allocation, d.call, d.cause),
        (c, Call::Join, Cause::Panic)
    );
    assert!(!rig.shard.hosts(c));
    assert!(rig.shard.hosts(a) && rig.shard.hosts(b));
    assert_eq!(
        rig.shard.connections_of(a).count() + rig.shard.connections_of(b).count(),
        4
    );
}

#[test]
fn a_terminal_fault_ends_its_session_internal_with_a_diagnostic() {
    let (mut rig, a, b) = two();
    rig.script(0, |s| s.commands.push_back(Cmd::Fault));
    rig.advance(1_000);
    let d = rig.shard.poll_diagnostic().unwrap();
    assert_eq!((d.allocation, d.cause), (a, Cause::Fault(0x7777)));
    assert!(!rig.shard.hosts(a) && rig.shard.hosts(b));
    assert_eq!(rig.shard.signals().session_ends.faulted, 1);
    assert_eq!(rig.shard.poll_diagnostic(), None);
}

#[test]
fn a_session_end_closes_every_client_of_that_session_and_releases_it() {
    let (mut rig, a, b) = two();
    let reserved = rig.shard.signals().reserved_bytes;
    rig.script(0, |s| s.commands.push_back(Cmd::End(EndReason::SimFault)));
    rig.advance(1_000);
    let s = rig.shard.signals();
    assert_eq!(s.session_ends.sim_fault, 1);
    assert_eq!(s.reserved_bytes, reserved / 2);
    assert_eq!(rig.shard.connections_of(a).count(), 0);
    assert_eq!(rig.shard.connections_of(b).count(), 2);
    assert_eq!(
        rig.connect(a, id(1)),
        Outcome::Refused(RefuseReason::AllocationUnknown)
    );
    rig.script(1, |s| {
        s.commands.push_back(Cmd::End(EndReason::SessionCost))
    });
    rig.advance(1_000);
    assert_eq!(rig.shard.signals().session_ends.session_cost, 1);
    assert_eq!(rig.shard.signals().reserved_bytes, 0);
}

#[test]
fn a_session_cannot_reach_another_sessions_connection() {
    let (mut rig, a, b) = two();
    let theirs = rig.conn_of(b, id(1)).unwrap();
    let own = rig.conn_of(a, id(1)).unwrap();
    rig.script(0, |s| {
        s.commands.push_back(Cmd::SendTo(theirs));
        s.commands.push_back(Cmd::SendTo(own));
    });
    rig.advance(1_000);
    assert_eq!(
        rig.script(0, |s| s.sends.clone()),
        vec![Err(SendError::UnknownConnection), Ok(())]
    );
    assert_eq!(rig.shard.signals().cross_session, 1);
    // Nor close it: the identity is another session's.
    rig.script(0, |s| {
        s.live.push((theirs, id(7)));
        s.commands
            .push_back(Cmd::Close(id(7), ModelClose::Nondeterminism));
    });
    rig.advance(1_000);
    assert_eq!(
        rig.script(0, |s| s.closes.clone()),
        vec![Err(SendError::UnknownConnection)]
    );
    assert_eq!(rig.conn_of(b, id(1)), Some(theirs));
    assert_eq!(rig.shard.identity_record(&b, &id(1)).unwrap().refused, None);
}

#[test]
fn a_fatal_message_closes_that_connection_alone() {
    let (mut rig, a, b) = two();
    // A fresh connection for id(1), connected at the client once the server's first Data arrives.
    let mut q = rig.attempt(a, id(1), SIM);
    assert_eq!(rig.exchange(&mut q, a, id(1)), Outcome::Connected);
    let conn = rig.conn_of(a, id(1)).unwrap();
    rig.script(0, |s| s.commands.push_back(Cmd::SendTo(conn)));
    rig.advance_with(10_000, &mut q);
    rig.advance_with(10_000, &mut q);
    // Control: an accepted message reaches the session and closes nothing.
    q.conn.send(Reliability::Reliable, b"fine").unwrap();
    rig.advance_with(10_000, &mut q);
    rig.advance_with(10_000, &mut q);
    assert_eq!(rig.script(0, |s| s.received), 1);
    assert_eq!(rig.conn_of(a, id(1)), Some(conn));
    rig.script(0, |s| s.fatal_next = true);
    q.conn.send(Reliability::Reliable, b"bad").unwrap();
    rig.advance_with(10_000, &mut q);
    rig.advance_with(10_000, &mut q);
    assert_eq!(rig.shard.signals().fatal_closes, 1);
    assert_eq!(rig.conn_of(a, id(1)), None);
    assert!(rig.conn_of(a, id(2)).is_some());
    assert_eq!(rig.shard.connections_of(b).count(), 2);
    assert!(rig.shard.hosts(a));
}

#[test]
fn an_allocation_over_the_memory_budget_is_refused_and_release_makes_room() {
    // Room for exactly two sessions of 1 MiB after the endpoint's map roots.
    let bytes = 1 << 20;
    let memory = shard_map_bytes() + 2 * bytes;
    let mut rig = Rig::build(64, memory, 2, bytes).unwrap();
    let a = rig.allocate(SIM, 2).unwrap();
    rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.shard.signals().memory_headroom_bytes, 0);
    assert_eq!(rig.allocate(SIM, 2), Err(AllocationError::OverBudget));
    let now = rig.t();
    rig.agent.release(&mut rig.shard, now, a).unwrap();
    assert_eq!(rig.shard.signals().memory_headroom_bytes, bytes);
    assert!(rig.allocate(SIM, 2).is_ok());
}

#[test]
fn the_startup_check_counts_the_map_roots_and_refuses_one_byte_short() {
    let bytes = 1 << 20;
    let exact = shard_map_bytes() + 3 * bytes;
    assert!(Rig::build(64, exact, 3, bytes).is_ok());
    // Without the roots it would fit: the roots are counted.
    assert_eq!(
        Rig::build(64, exact - 1, 3, bytes).err(),
        Some(ConfigError::MemoryBudget)
    );
    assert_eq!(
        Rig::build(64, 3 * bytes, 3, bytes).err(),
        Some(ConfigError::MemoryBudget)
    );
}

#[test]
fn every_sessions_retained_counts_are_one_signal_and_outlive_the_session() {
    let (mut rig, a, _) = two();
    rig.script(0, |s| (s.retained_resets, s.retained_over) = (3, 1));
    rig.script(1, |s| (s.retained_resets, s.retained_over) = (4, 2));
    let both = |rig: &Rig| {
        let s = rig.shard.signals();
        (s.retained_resets, s.retained_over)
    };
    assert_eq!(both(&rig), (7, 3));
    // Session 0 ends: its 3 and 1 stay counted.
    let now = rig.t();
    rig.agent.release(&mut rig.shard, now, a).unwrap();
    assert_eq!(both(&rig), (7, 3));
    rig.script(1, |s| (s.retained_resets, s.retained_over) = (5, 4));
    assert_eq!(both(&rig), (8, 5));
}

/// Review SC5 (fix round 1, H): a join the model refuses is counted by its reason, and the
/// connection closes; the session goes on.
#[test]
fn a_join_the_model_refuses_is_counted_by_its_reason() {
    use crate::hosted::{
        JoinRefusal, lockstep_join_refusal as ls, replication_join_refusal as rep,
    };
    use netcore_lockstep::server::ServerError as L;
    use netcore_replication::ServerError as R;
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 4).unwrap();
    rig.script(0, |s| s.refuse_join = Some(JoinRefusal::Identity));
    assert_ne!(rig.connect(a, id(1)), Outcome::Connected);
    rig.script(0, |s| s.refuse_join = Some(JoinRefusal::SessionFull));
    assert_ne!(rig.connect(a, id(2)), Outcome::Connected);
    let r = rig.shard.signals().join_refused;
    assert_eq!((r.identity, r.session_full, r.other), (1, 1, 0));
    assert_eq!(rig.shard.signals().session_ends, Default::default());
    // Control: the next join is not refused.
    assert_eq!(rig.connect(a, id(3)), Outcome::Connected);
    // Each model's join errors, classified.
    assert_eq!(ls(L::SessionFull), JoinRefusal::SessionFull);
    assert_eq!(ls(L::AlreadyJoined), JoinRefusal::AlreadyJoined);
    for e in [L::IdentityRefused, L::IdentityLive, L::IdentityCap] {
        assert_eq!(ls(e), JoinRefusal::Identity);
    }
    assert_eq!(ls(L::StateTooLarge), JoinRefusal::Other);
    assert_eq!(rep(R::SessionFull), JoinRefusal::SessionFull);
    assert_eq!(rep(R::AlreadyJoined), JoinRefusal::AlreadyJoined);
    assert_eq!(rep(R::HandlesExhausted), JoinRefusal::HandlesExhausted);
    assert_eq!(rep(R::Config), JoinRefusal::Other);
}

/// Review SC9, CE5, CC7 (fix round 1, F): a sim that panics while its session is sized or built is
/// refused, typed and counted. The shard and its other sessions go on, and a caller holding the shared
/// agent's lock, as every core's allocation does, finds it not poisoned.
#[test]
fn a_sim_that_panics_while_its_session_is_sized_or_built_is_refused_and_nothing_else_moves() {
    use super::rig::{PanicAt, PanicHost, ScriptHost};
    use crate::shard::Hosting;
    use std::sync::Mutex;
    const PANICKY: netcore_sim::SimId = netcore_sim::SimId([0x53; 32]);
    for at in [PanicAt::Size, PanicAt::Build] {
        let host = PanicHost {
            inner: ScriptHost {
                sim: PANICKY,
                bytes: 1 << 20,
                scripts: std::rc::Rc::default(),
            },
            players: 3,
            at,
        };
        let mut rig = Rig::with_extra(
            64,
            512 << 20,
            4,
            1 << 20,
            vec![Hosting {
                host: Box::new(host),
                largest: super::rig::params(2),
            }],
        )
        .unwrap();
        let a = rig.allocate(SIM, 2).unwrap();
        assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
        let reserved = rig.shard.signals().reserved_bytes;
        let now = rig.t();
        let agent = Mutex::new(std::mem::replace(
            &mut rig.agent,
            super::rig::Rig::new(64).agent,
        ));
        let refused = {
            let mut guard = agent.lock().unwrap();
            guard.allocate(
                &mut rig.shard,
                now,
                &crate::alloc_agent::AllocationRequest {
                    sim_id: PANICKY,
                    params: super::rig::params(3),
                },
                &mut rig.ae,
            )
        };
        assert_eq!(refused, Err(AllocationError::SimPanicked), "{at:?}");
        assert!(!agent.is_poisoned(), "{at:?}: the panic poisoned the agent");
        let s = rig.shard.signals();
        assert_eq!(s.allocations_panicked, 1, "{at:?}");
        assert_eq!(s.reserved_bytes, reserved, "{at:?}: the refusal reserved");
        assert_eq!(s.sessions, 1);
        // The other session goes on; the same sim at another size is hosted.
        rig.agent = agent.into_inner().unwrap();
        rig.advance(1_000);
        assert!(rig.shard.hosts(a));
        assert_eq!(rig.shard.connections_of(a).count(), 1);
        assert!(rig.allocate(PANICKY, 2).is_ok(), "{at:?}");
    }
}

/// Review SC9, CC7 (fix round 1, F): a session's reads for admission (`holds`, and `handles_left`,
/// which calls the game's `max_handle()`) run inside the unwind boundary: a panic there ends that
/// session `internal` with a diagnostic, and the other session goes on.
#[test]
fn a_panic_in_a_sessions_reads_for_admission_ends_that_session_alone() {
    let (mut rig, a, b) = two();
    rig.advance(1_000);
    rig.script(0, |s| s.panic_on_read = true);
    rig.advance(1_000);
    let d = rig.shard.poll_diagnostic().unwrap();
    assert_eq!(
        (d.allocation, d.call, d.cause),
        (a, Call::Admission, Cause::Panic)
    );
    assert!(!rig.shard.hosts(a));
    assert_eq!(rig.shard.connections_of(a).count(), 0);
    assert_eq!(rig.shard.signals().session_ends.panicked, 1);
    assert!(rig.shard.hosts(b));
    assert_eq!(rig.shard.connections_of(b).count(), 2);
    let before = rig.script(1, |s| s.updates);
    rig.advance(1_000);
    assert_eq!(rig.script(1, |s| s.updates), before + 1);
}

/// Review FH-3 (fix round 2): a session's own `Drop` runs inside the unwind boundary. A session whose
/// `Drop` panics, released through the agent under a held lock, ends counted and leaves the lock
/// unpoisoned, and the other session goes on.
#[test]
fn a_session_whose_drop_panics_is_released_under_the_agents_lock_and_nothing_else_moves() {
    use std::sync::Mutex;
    let (mut rig, a, b) = two();
    rig.script(0, |s| s.panic_on_drop = true);
    let now = rig.t();
    let agent = Mutex::new(std::mem::replace(&mut rig.agent, Rig::new(64).agent));
    let out = {
        let mut guard = agent.lock().unwrap();
        guard.release(&mut rig.shard, now, a)
    };
    assert_eq!(out, Ok(()));
    assert!(
        !agent.is_poisoned(),
        "the session's Drop poisoned the agent"
    );
    let s = rig.shard.signals();
    assert_eq!(s.drop_panicked, 1);
    assert_eq!(s.session_ends.released, 1);
    rig.agent = agent.into_inner().unwrap();
    assert!(!rig.shard.hosts(a));
    assert!(rig.shard.hosts(b));
    let before = rig.script(1, |s| s.updates);
    rig.advance(1_000);
    assert_eq!(rig.script(1, |s| s.updates), before + 1);
    // Control: a session whose Drop does not panic counts nothing.
    let now = rig.t();
    assert_eq!(rig.agent.release(&mut rig.shard, now, b), Ok(()));
    assert_eq!(rig.shard.signals().drop_panicked, 1);
}

/// Review FH-5 (fix round 2): `Shard::new` sizes each catalogue entry's largest session inside the
/// unwind boundary. A sim that panics there refuses the start `Catalogue`, and a caller holding the
/// shared agent's lock, as every core's start does, finds it not poisoned. Control: the same sim
/// panicking only when a session is built (never at start) starts.
#[test]
fn a_sim_that_panics_sizing_its_largest_session_refuses_the_start_under_the_agents_lock() {
    use super::rig::{Mix, PanicAt, PanicHost, ScriptHost, listener, params};
    use crate::config::ShardConfig;
    use crate::shard::{Hosting, Shard};
    use core::num::{NonZeroU32, NonZeroU64};
    use std::sync::Mutex;
    let agent = Mutex::new(Rig::new(64).agent);
    for (at, refused) in [(PanicAt::Size, true), (PanicAt::Build, false)] {
        let host = PanicHost {
            inner: ScriptHost {
                sim: netcore_sim::SimId([0x54; 32]),
                bytes: 1 << 20,
                scripts: std::rc::Rc::default(),
            },
            players: 2,
            at,
        };
        let out = {
            let guard = agent.lock().unwrap();
            Shard::new(
                ShardConfig {
                    listener: listener(64),
                    shard_memory_bytes: NonZeroU64::new(512 << 20).unwrap(),
                    max_sessions: NonZeroU32::new(4).unwrap(),
                    fold_share_wu: NonZeroU64::new(crate::budget::DEVELOPMENT_FOLD_SHARE_WU)
                        .unwrap(),
                    core_budget_wu_per_s: crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
                    sizing_margin_pct: 25,
                    join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
                },
                vec![Hosting {
                    host: Box::new(host),
                    largest: params(2),
                }],
                &guard,
                &mut Mix(44),
                &mut Mix(55),
                netcore_proto::Time::ZERO,
            )
        };
        assert_eq!(
            out.err(),
            refused.then_some(ConfigError::Catalogue),
            "{at:?}"
        );
        assert!(!agent.is_poisoned(), "{at:?}: the panic poisoned the agent");
    }
}

/// Review AG2-2 (fix round 3): no sim code runs under the agent's lock outside the unwind boundary at a
/// core's start. A sim whose `simId` panics refuses the start `Catalogue`, and one whose `Drop` panics
/// on a start refused for another reason (here `MemoryBudget`) leaves that refusal; either way the lock
/// stays unpoisoned.
#[test]
fn a_sims_sim_id_and_drop_cannot_poison_the_agent_at_start() {
    use super::rig::{Mix, PanicAt, PanicHost, ScriptHost, listener, params};
    use crate::config::ShardConfig;
    use crate::shard::{Hosting, Shard};
    use core::num::{NonZeroU32, NonZeroU64};
    use std::sync::Mutex;
    let agent = Mutex::new(Rig::new(64).agent);
    // The last case is two entries of one `simId` (refused `OutOfDomain`) whose `Drop`s both panic,
    // the second even while unwinding (review DOC3-4): dropped in one boundary, that second panic
    // would abort the process.
    for (at, memory, entries, want) in [
        (PanicAt::SimId, 512 << 20, 1, Some(ConfigError::Catalogue)),
        (PanicAt::Drop, 1 << 20, 1, Some(ConfigError::MemoryBudget)),
        (
            PanicAt::DropAlways,
            512 << 20,
            2,
            Some(ConfigError::OutOfDomain),
        ),
    ] {
        let host = || PanicHost {
            inner: ScriptHost {
                sim: netcore_sim::SimId([0x55; 32]),
                bytes: 1 << 20,
                scripts: std::rc::Rc::default(),
            },
            players: 2,
            at,
        };
        let out = {
            let guard = agent.lock().unwrap();
            Shard::new(
                ShardConfig {
                    listener: listener(64),
                    shard_memory_bytes: NonZeroU64::new(memory).unwrap(),
                    max_sessions: NonZeroU32::new(4).unwrap(),
                    fold_share_wu: NonZeroU64::new(crate::budget::DEVELOPMENT_FOLD_SHARE_WU)
                        .unwrap(),
                    core_budget_wu_per_s: crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
                    sizing_margin_pct: 25,
                    join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
                },
                (0..entries)
                    .map(|_| Hosting {
                        host: Box::new(host()),
                        largest: params(2),
                    })
                    .collect(),
                &guard,
                &mut Mix(44),
                &mut Mix(55),
                netcore_proto::Time::ZERO,
            )
        };
        assert_eq!(out.err(), want, "{at:?}");
        assert!(!agent.is_poisoned(), "{at:?}: the panic poisoned the agent");
    }
}
