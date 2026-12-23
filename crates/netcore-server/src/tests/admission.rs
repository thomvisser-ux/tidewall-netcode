//! M2-WP19 Done (2) and the M2-E18 item: each admission refusal over a real handshake, answered from
//! the shard's state (C19 › Admission), with its control admitted.

use netcore_proto::conn::v2::DropReasonV2;
use netcore_proto::link::ModelClose;
use netcore_proto::wire::v2::RefuseReason;
use netcore_sim::SimId;

use super::rig::{Cmd, OTHER, Outcome, Rig, SECOND, SIM, id};
use crate::admission::backoff_ms;
use crate::alloc_agent::AllocationError;

#[test]
fn a_token_whose_sim_id_is_not_the_allocations_is_refused_incompatible() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(
        rig.connect_sim(a, id(1), OTHER),
        Outcome::Refused(RefuseReason::Incompatible)
    );
    // Control: the allocation's own simId is admitted.
    assert_eq!(rig.connect_sim(a, id(1), SIM), Outcome::Connected);
    let d = rig.shard.signals().admission;
    assert_eq!((d.incompatible, d.admitted, d.response_admitted), (1, 1, 1));
}

#[test]
fn an_unbound_or_unknown_sim_is_refused_at_allocation() {
    let mut rig = Rig::new(64);
    assert_eq!(
        rig.allocate(SimId::UNBOUND, 2),
        Err(AllocationError::UnboundSimId)
    );
    assert_eq!(
        rig.allocate(SimId([0x99; 32]), 2),
        Err(AllocationError::UnknownSim)
    );
    // Control: a catalogued, bound sim is hosted.
    assert!(rig.allocate(SIM, 2).is_ok());
    assert_eq!(rig.shard.signals().sessions, 1);
}

#[test]
fn an_allocation_the_shard_does_not_host_is_refused_allocation_unknown() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let mut p = rig.attempt(a, id(1), SIM);
    let now = rig.t();
    rig.agent.release(&mut rig.shard, now, a).unwrap();
    assert_eq!(
        rig.exchange(&mut p, a, id(1)),
        Outcome::Refused(RefuseReason::AllocationUnknown)
    );
}

fn refused_after(reason: ModelClose) {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 4).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    rig.script(0, |s| s.commands.push_back(Cmd::Close(id(1), reason)));
    rig.advance(1_000);
    assert_eq!(rig.script(0, |s| s.closes.clone()), vec![Ok(())]);
    assert_eq!(rig.conn_of(a, id(1)), None);
    // The identity is refused for the session, however long it waits, each refusal counted.
    assert_eq!(
        rig.connect(a, id(1)),
        Outcome::Refused(RefuseReason::IdentityRefused)
    );
    rig.advance(600 * SECOND);
    assert_eq!(
        rig.connect(a, id(1)),
        Outcome::Refused(RefuseReason::IdentityRefused)
    );
    assert_eq!(rig.shard.signals().admission.identity_refused, 2);
    // Refusing it refuses no other identity: a live one rejoins, a new one joins.
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(3)), Outcome::Connected);
}

#[test]
fn an_identity_closed_nondeterminism_is_refused_for_the_session() {
    refused_after(ModelClose::Nondeterminism);
}

#[test]
fn an_identity_closed_sim_culprit_is_refused_for_the_session() {
    refused_after(ModelClose::SimCulprit);
}

#[test]
fn a_too_slow_close_is_no_refusal() {
    // Control for the two above: the same close path with `too_slow` holds the identity only for
    // its backoff.
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    rig.script(0, |s| {
        s.commands.push_back(Cmd::Close(id(1), ModelClose::TooSlow))
    });
    rig.advance(1_000);
    rig.advance(5 * SECOND);
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
}

#[test]
fn the_rejoin_backoff_is_5_s_doubling_to_300_s_and_server_enforced() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let schedule = [
        5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000,
    ];
    for (n, &ms) in schedule.iter().enumerate() {
        assert_eq!(backoff_ms(n as u32 + 1), ms);
        assert_eq!(rig.connect(a, id(1)), Outcome::Connected, "close {n}");
        rig.script(0, |s| {
            s.commands.push_back(Cmd::Close(id(1), ModelClose::TooSlow))
        });
        rig.advance(1_000);
        // The close carried the backoff, and the record holds it.
        let rec = rig.shard.identity_record(&a, &id(1)).unwrap();
        assert_eq!(rec.too_slow_closes, n as u32 + 1);
        // At once: refused with the whole backoff left.
        assert_eq!(
            rig.connect(a, id(1)),
            Outcome::Refused(RefuseReason::RejoinBackoff { retry_after_ms: ms })
        );
        // 1.5 ms before its end: still refused, the time left rounded up to 2 ms.
        rig.advance(u64::from(ms) * 1000 - 1_500);
        assert_eq!(
            rig.connect(a, id(1)),
            Outcome::Refused(RefuseReason::RejoinBackoff { retry_after_ms: 2 })
        );
        rig.advance(500);
        assert_eq!(
            rig.connect(a, id(1)),
            Outcome::Refused(RefuseReason::RejoinBackoff { retry_after_ms: 1 })
        );
        rig.advance(1_000);
    }
    // Another identity was never held back.
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    // Three refusals per close, each counted where it was decided.
    assert_eq!(rig.shard.signals().admission.rejoin_backoff, 24);
}

#[test]
fn a_new_identity_is_refused_session_full_while_every_slot_is_held() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    assert_eq!(
        rig.connect(a, id(3)),
        Outcome::Refused(RefuseReason::SessionFull)
    );
    // A holder supersedes its own connection.
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    // A slot in grace is still held.
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(2), ModelClose::ResyncTimeout))
    });
    rig.advance(1_000);
    assert_eq!(rig.conn_of(a, id(2)), None);
    assert_eq!(
        rig.connect(a, id(3)),
        Outcome::Refused(RefuseReason::SessionFull)
    );
    assert_eq!(rig.shard.signals().admission.session_full, 2);
    // Control: once released, the slot is free for a new identity.
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(2))));
    rig.advance(1_000);
    assert_eq!(rig.connect(a, id(3)), Outcome::Connected);
}

#[test]
fn a_full_shard_refuses_server_full_and_counts_a_supersede_as_replaced() {
    let mut rig = Rig::new(2);
    let a = rig.allocate(SIM, 2).unwrap();
    let b = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    assert_eq!(
        rig.connect(b, id(1)),
        Outcome::Refused(RefuseReason::ServerFull)
    );
    assert_eq!(rig.shard.signals().admission.server_full, 1);
    // A supersede replaces a connection, so a full shard still takes it, and counts it.
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.shard.signals().supersedes, 1);
    assert_eq!(rig.shard.identity_record(&a, &id(1)).unwrap().supersedes, 1);
    assert_eq!(rig.shard.connections_of(a).count(), 2);
    // Control: a freed connection makes room.
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(2), ModelClose::ResyncTimeout))
    });
    rig.advance(1_000);
    assert_eq!(rig.connect(b, id(1)), Outcome::Connected);
}

/// M2-E18: C19's real `at_response` through a `too_slow` close. A second attempt passes
/// `at_request` while the identity is live; its connection is closed `too_slow` before the
/// ChallengeResponse arrives, which is then the counted drop `refused_since`. After the backoff it is
/// accepted.
fn response_after_close(close: bool) -> (Outcome, u64) {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    let first = rig.conn_of(a, id(1)).unwrap();
    let mut p = rig.attempt(a, id(1), SIM);
    // ConnectRequest out, Challenge back: the ChallengeResponse waits in the client.
    let t = rig.t();
    let mut buf = vec![0_u8; 1500];
    let mut reply = vec![0_u8; 1500];
    let mut b = netcore_proto::SendBudget::UNLIMITED;
    let tx = p.conn.poll_transmit(t, &mut b, &mut buf).unwrap().unwrap();
    let h = rig
        .shard
        .handle_datagram(
            t,
            super::rig::unix(rig.now),
            netcore_proto::conn::v2::RecvMetaV2::new(p.addr),
            &mut buf[..tx.len],
            &mut rig.e,
            &mut reply,
        )
        .unwrap();
    let r = h.reply.unwrap();
    p.conn
        .handle_datagram(
            t,
            netcore_proto::conn::v2::RecvMetaV2::new(rig.server),
            &mut reply[..r.len],
        )
        .unwrap();
    if close {
        rig.script(0, |s| {
            s.commands.push_back(Cmd::Close(id(1), ModelClose::TooSlow))
        });
    }
    rig.advance(1_000);
    assert_eq!(rig.conn_of(a, id(1)).is_some(), !close);
    let outcome = rig.exchange(&mut p, a, id(1));
    let since = rig.shard.endpoint_drops().get(DropReasonV2::RefusedSince);
    assert_eq!(rig.shard.signals().admission.refused_since, since);
    if close {
        assert_eq!(rig.conn_of(a, id(1)), None);
        rig.advance(5 * SECOND);
        assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    } else {
        assert_ne!(rig.conn_of(a, id(1)), Some(first));
    }
    (outcome, since)
}

#[test]
fn at_response_drops_refused_since_inside_the_backoff_and_accepts_after_it() {
    let (outcome, since) = response_after_close(true);
    assert_eq!(outcome, Outcome::Pending);
    assert_eq!(since, 1);
    // Control: without the close, the same ChallengeResponse supersedes.
    let (outcome, since) = response_after_close(false);
    assert_eq!(outcome, Outcome::Connected);
    assert_eq!(since, 0);
}

#[test]
fn a_shard_refuses_to_start_with_an_unbound_sim_in_its_catalogue() {
    use std::num::{NonZeroU32, NonZeroU64};

    use super::rig::{Mix, ScriptHost, T0, listener, params};
    use crate::config::{ConfigError, ShardConfig};
    use crate::shard::{Hosting, Shard};

    let build = |sim: SimId| {
        let rig = Rig::new(64);
        Shard::new(
            ShardConfig {
                listener: listener(64),
                shard_memory_bytes: NonZeroU64::new(512 << 20).unwrap(),
                max_sessions: NonZeroU32::new(4).unwrap(),
                fold_share_wu: NonZeroU64::new(crate::budget::DEVELOPMENT_FOLD_SHARE_WU).unwrap(),
                core_budget_wu_per_s: crate::config::UNCALIBRATED_CORE_BUDGET_WU_PER_S,
                sizing_margin_pct: 25,
                join_deadline_us: NonZeroU64::new(60_000_000).unwrap(),
            },
            vec![Hosting {
                host: Box::new(ScriptHost {
                    sim,
                    bytes: 1 << 20,
                    scripts: std::rc::Rc::default(),
                }),
                largest: params(2),
            }],
            &rig.agent,
            &mut Mix(1),
            &mut Mix(2),
            netcore_proto::Time::from_micros(T0),
        )
        .map(|_| ())
    };
    assert_eq!(build(SimId::UNBOUND), Err(ConfigError::Catalogue));
    assert_eq!(build(SIM), Ok(()));
}

/// Review CC12 (fix round 1, H; the erratum route, decided): an identity's `supersedes` lives in its
/// record while the record is held; once it is reclaimed only the core's total keeps the count.
#[test]
fn a_reclaimed_records_supersedes_stay_in_the_core_total() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.shard.identity_record(&a, &id(1)).unwrap().supersedes, 1);
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(1), ModelClose::ResyncTimeout));
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(1))));
    rig.advance(1_000);
    assert!(rig.shard.identity_record(&a, &id(1)).is_none(), "reclaimed");
    assert_eq!(rig.shard.signals().supersedes, 1);
}

/// Review SC13 (fix round 1, F): a `too_slow` close's backoff is whole at any clock. No magic end of
/// time stands in for an end past `Time`'s range, which shortened the backoff near it.
#[test]
fn a_too_slow_backoff_is_whole_at_any_clock() {
    use crate::admission::{IdentityRecord, Registry};
    use netcore_proto::Time;
    for start in [0, 7_000_000_000, u64::MAX - 1_000_000] {
        let now = Time::from_micros(start);
        let mut record = IdentityRecord::default();
        record.note_too_slow(now);
        assert_eq!(
            Registry::new(now, 4).backoff_left_ms(&record),
            Some(5_000),
            "a close at {start} us"
        );
    }
}
