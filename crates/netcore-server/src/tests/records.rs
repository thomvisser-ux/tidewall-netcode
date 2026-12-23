//! M2-WP19 Done (10): identity records under churn (C19 › Identity records; findings G, V2).
//! - A record equal to a fresh one is reclaimed; one in backoff is kept.
//! - Above `identity_records` (8 × slots) a new identity's record evicts the least recently used
//!   evictable one, counted `identity_evicted`; a record in backoff, holding a count or refused is
//!   never evicted, so churn through a free slot launders nothing; a refused identity stays refused
//!   and refuses no other.
//! - 10⁵ identities through one real lockstep allocation: the agent issues to `max_identities` and
//!   no more, and every table the churn reaches stays within its bound.

use std::num::NonZeroU32;

use netcore_proto::conn::v2::ClientClose;
use netcore_proto::link::ModelClose;
use netcore_proto::wire::v2::RefuseReason;

use super::rig::{Cmd, Outcome, Rig, SECOND, SIM, id, unix};
use super::toy::{TOY, rig as toy_rig};
use crate::alloc_agent::AllocationError;
use crate::session::{LockstepParams, SessionParams};

/// Connects `n`, then closes it (a resync timeout: a plain close) and releases its slot. Then 3 s
/// pass: the allocation's cap on live used-token entries (4 × slots + 8) holds each connection's
/// consumed entry until its token expires, and churn must not outrun it.
fn churn_one(rig: &mut Rig, a: netcore_proto::link::AllocationId, n: u32) {
    assert_eq!(rig.connect(a, id(n)), Outcome::Connected, "identity {n}");
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(n), ModelClose::ResyncTimeout));
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(n))));
    rig.advance(1_000);
    rig.advance(3 * SECOND);
}

#[test]
fn a_fresh_equal_record_is_reclaimed_and_one_in_backoff_kept() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    churn_one(&mut rig, a, 1);
    // Closed, released, no count, no backoff: nothing an honest rejoin would see, so dropped.
    assert_eq!(rig.shard.identity_record(&a, &id(1)), None);
    // Control: the same with a `too_slow` close keeps its record, its backoff in it.
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    rig.script(0, |s| {
        s.commands.push_back(Cmd::Close(id(2), ModelClose::TooSlow))
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(2))));
    rig.advance(1_000);
    let r = rig.shard.identity_record(&a, &id(2)).unwrap();
    assert_eq!(r.too_slow_closes, 1);
    assert!(r.backoff.is_some());
}

#[test]
fn only_an_evictable_record_is_evicted_and_churn_launders_nothing() {
    let mut rig = Rig::new(64);
    // One slot: identity_records is 8.
    let a = rig.allocate(SIM, 1).unwrap();
    // Three identities that must outlive the churn: a count, a backoff, a refusal.
    assert_eq!(rig.connect(a, id(100)), Outcome::Connected);
    rig.script(0, |s| s.commands.push_back(Cmd::Count(id(100))));
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(100), ModelClose::ResyncTimeout));
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(100))));
    rig.advance(1_000);
    assert_eq!(rig.connect(a, id(101)), Outcome::Connected);
    rig.script(0, |s| s.commands.push_back(Cmd::Count(id(101))));
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(101), ModelClose::TooSlow))
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(101))));
    rig.advance(1_000);
    assert_eq!(rig.connect(a, id(102)), Outcome::Connected);
    rig.script(0, |s| s.commands.push_back(Cmd::Count(id(102))));
    rig.script(0, |s| {
        s.commands
            .push_back(Cmd::Close(id(102), ModelClose::SimCulprit));
    });
    rig.advance(1_000);
    rig.script(0, |s| s.commands.push_back(Cmd::Release(id(102))));
    rig.advance(1_000);
    // Twenty plain identities churn through the one free slot.
    for n in 0..20 {
        churn_one(&mut rig, a, n);
        let held = rig.script(0, |s| s.records.len());
        assert!(held <= 8, "after {n}: {held} records");
    }
    // The table sits at its cap; the 3 kept records are in it, the plain ones evicted oldest first.
    let kept: Vec<_> = rig.script(0, |s| s.records.iter().map(|(i, _)| *i).collect());
    for n in [100, 101, 102] {
        assert!(kept.contains(&id(n)), "identity {n} was evicted");
    }
    assert!(kept.contains(&id(19)) && !kept.contains(&id(0)));
    assert_eq!(rig.shard.signals().identity_evicted, 3 + 20 - 8);
    // What churn could not launder: the `too_slow` count (its backoff has run out by now; the count,
    // which doubles the next one, has not) and the refusal.
    assert_eq!(
        rig.shard
            .identity_record(&a, &id(101))
            .unwrap()
            .too_slow_closes,
        1
    );
    assert_eq!(
        rig.connect(a, id(102)),
        Outcome::Refused(RefuseReason::IdentityRefused)
    );
    // Refusing never refused another: a new identity still joins.
    assert_eq!(rig.connect(a, id(500)), Outcome::Connected);
}

fn toy_params(max_identities: u32) -> SessionParams {
    toy_params_with(max_identities, None)
}

fn toy_params_with(max_identities: u32, identity_records: Option<u32>) -> SessionParams {
    let SessionParams::Lockstep(p) = super::toy::params() else {
        panic!("the toy is lockstep")
    };
    SessionParams::Lockstep(LockstepParams {
        grace_us: 100_000,
        max_identities: NonZeroU32::new(max_identities),
        identity_records: identity_records.and_then(NonZeroU32::new),
        ..p
    })
}

#[test]
fn ten_to_the_five_identities_through_one_allocation_stay_within_their_bounds() {
    let mut rig = toy_rig();
    // Two slots: max_identities 32 (16 × slots), identity_records 16.
    let a = rig.allocate_params(TOY, toy_params(32)).unwrap();
    let mut issued = Vec::new();
    for n in 0..100_000_u32 {
        let u = unix(rig.now);
        let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
        match rig
            .agent
            .issue(&rig.shard, a, id(n), b"", exp, u, &mut rig.ae)
        {
            Ok(entry) => issued.push((n, entry, exp)),
            Err(AllocationError::IdentitiesExhausted) => {}
            Err(e) => panic!("identity {n}: {e:?}"),
        }
    }
    // The agent issued to max_identities identities and no more, and keeps no more.
    assert_eq!(issued.len(), 32);
    assert_eq!(rig.agent.identities_issued(&a), Some(32));
    // Each issued identity joins the real session and leaves; the grace period ends. Its token is
    // issued fresh at its turn (the first ones would have expired): an identity already issued to
    // gets more, within R13's window.
    for (n, _, _) in issued {
        let u = unix(rig.now);
        let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
        let entry = rig
            .agent
            .issue(&rig.shard, a, id(n), b"", exp, u, &mut rig.ae)
            .unwrap();
        let mut p = rig.attempt_with(entry, exp);
        assert_eq!(rig.exchange(&mut p, a, id(n)), Outcome::Connected, "{n}");
        p.conn.disconnect(ClientClose::Closed).unwrap();
        rig.round(&mut p);
        // 2 s: the allocation's 16 live used-token entries hold each for its token's 20 s.
        rig.advance(2 * SECOND);
        let records = rig.shard.model_identity_records(a).unwrap();
        assert!(records <= 16, "after {n}: {records} model records");
        assert_eq!(rig.shard.identity_record(&a, &id(n)), None, "{n} reclaimed");
    }
    assert_eq!(rig.shard.signals().identity_evicted, 32 - 16);
    // The agent stops at max_identities for the session: a new identity is refused at issuance.
    let u = unix(rig.now);
    assert_eq!(
        rig.agent
            .issue(&rig.shard, a, id(200_000), b"", 0, u, &mut rig.ae)
            .err(),
        Some(AllocationError::IdentitiesExhausted)
    );
}

#[test]
fn identity_records_is_configured_per_allocation_within_its_domain() {
    let mut rig = toy_rig();
    // Two slots, 32 identities: a table of 4 rather than the default 16.
    let a = rig
        .allocate_params(TOY, toy_params_with(32, Some(4)))
        .unwrap();
    for n in 0..10_u32 {
        let u = unix(rig.now);
        let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
        let entry = rig
            .agent
            .issue(&rig.shard, a, id(n), b"", exp, u, &mut rig.ae)
            .unwrap();
        let mut p = rig.attempt_with(entry, exp);
        assert_eq!(rig.exchange(&mut p, a, id(n)), Outcome::Connected, "{n}");
        p.conn.disconnect(ClientClose::Closed).unwrap();
        rig.round(&mut p);
        rig.advance(2 * SECOND);
        assert!(rig.shard.model_identity_records(a).unwrap() <= 4);
    }
    assert_eq!(rig.shard.signals().identity_evicted, 10 - 4);
    // Below the slots, or above max_identities: outside its domain.
    for bad in [1, 33] {
        assert_eq!(
            rig.allocate_params(TOY, toy_params_with(32, Some(bad))),
            Err(AllocationError::Config),
            "{bad}"
        );
    }
}

#[test]
fn an_allocation_reserves_the_shards_own_share_beside_its_session() {
    use crate::session::{LockstepHost, SimHost, Terms};
    use crate::shard::shard_share_bytes;

    let host = LockstepHost::new(super::toy::Toy { broken: false });
    let terms = Terms {
        slice_bytes: NonZeroU32::new(1_000).unwrap(),
    };
    let s = host.size(&super::toy::params(), &terms).unwrap();
    // The shard's share: every identity up to max_identities, every slot, the allocation's entries.
    assert_eq!(
        s.shard_share_bytes,
        shard_share_bytes(s.capacity, s.max_identities).unwrap()
    );
    assert!(s.shard_share_bytes > u64::from(s.max_identities) * 32);
    assert_eq!(
        s.total_bytes().unwrap(),
        s.reservation_bytes + s.token_share_bytes + s.shard_share_bytes
    );
    // And the shard reserves that total.
    let mut rig = toy_rig();
    rig.allocate_params(TOY, super::toy::params()).unwrap();
    assert_eq!(rig.shard.signals().reserved_bytes, s.total_bytes().unwrap());
}
