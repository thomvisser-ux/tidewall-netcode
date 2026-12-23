//! The allocation agent: R13's sliding window (Done (8), its issuance half), the `max_identities`
//! bound (Done (10), its issuance half), and M2-E1's key erasure on the shard's timer (Done (12)).

use netcore_proto::UnixMs;
use netcore_proto::token::TOKEN_SKEW_MS;
use netcore_proto::token::v2::ClientTokenEntryV2;

use super::rig::{MAX_TTL_MS, Mix, Rig, SECOND, SIM, id, unix};
use crate::alloc_agent::{AllocationError, MAX_BLOB_LIFETIME_MS};
use netcore_proto::link::{AllocationId, PlayerId};

fn issue(
    rig: &mut Rig,
    a: AllocationId,
    who: PlayerId,
    at_ms: u64,
) -> Result<Box<ClientTokenEntryV2>, AllocationError> {
    let u = UnixMs::from_millis(at_ms);
    let exp = u32::try_from(at_ms / 1000 + 20).unwrap();
    rig.agent
        .issue(&rig.shard, a, who, b"", exp, u, &mut rig.ae)
}

#[test]
fn the_window_is_max_ttl_plus_skew_plus_the_longest_blob_lifetime() {
    let rig = Rig::new(64);
    assert_eq!(
        rig.agent.window_ms(),
        u64::from(MAX_TTL_MS) + u64::from(TOKEN_SKEW_MS) + MAX_BLOB_LIFETIME_MS
    );
    assert_eq!(MAX_BLOB_LIFETIME_MS, 10_000);
}

#[test]
fn a_fifth_token_inside_the_sliding_window_is_refused() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(super::rig::SIM, 2).unwrap();
    let b = rig.allocate(super::rig::SIM, 2).unwrap();
    let w = rig.agent.window_ms();
    let t = unix(rig.now).as_millis();
    // Four spread over the window's first 30 s.
    for k in 0..4 {
        assert!(
            issue(&mut rig, a, id(1), t + k * 10_000).is_ok(),
            "token {k}"
        );
    }
    let last = t + 30_000;
    assert_eq!(
        issue(&mut rig, a, id(1), last).err(),
        Some(AllocationError::IssueLimit)
    );
    // Other identities and other allocations have their own.
    assert!(issue(&mut rig, a, id(2), last).is_ok());
    assert!(issue(&mut rig, b, id(1), last).is_ok());
    // A millisecond before the first leaves the window: still four in it.
    assert_eq!(
        issue(&mut rig, a, id(1), t + w - 1).err(),
        Some(AllocationError::IssueLimit)
    );
    // The window slides: once the first has left it, one more, and only one.
    assert!(issue(&mut rig, a, id(1), t + w).is_ok());
    assert_eq!(
        issue(&mut rig, a, id(1), t + w).err(),
        Some(AllocationError::IssueLimit)
    );
    assert!(issue(&mut rig, a, id(1), t + w + 10_000).is_ok());
}

#[test]
fn the_agent_issues_to_no_new_identity_past_max_identities() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 1).unwrap();
    let t = unix(rig.now).as_millis();
    for n in 0..16 {
        assert!(issue(&mut rig, a, id(n), t).is_ok(), "identity {n}");
    }
    assert_eq!(rig.agent.identities_issued(&a), Some(16));
    assert_eq!(
        issue(&mut rig, a, id(16), t).err(),
        Some(AllocationError::IdentitiesExhausted)
    );
    // An identity already issued to still gets its tokens.
    assert!(issue(&mut rig, a, id(3), t).is_ok());
    assert_eq!(rig.agent.identities_issued(&a), Some(16));
}

#[test]
fn an_allocation_the_shard_ended_gets_no_token() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    rig.script(0, |s| {
        s.commands
            .push_back(super::rig::Cmd::End(crate::session::EndReason::SimFault));
    });
    rig.advance(1_000);
    assert!(!rig.shard.hosts(a));
    let t = unix(rig.now).as_millis();
    assert_eq!(
        issue(&mut rig, a, id(1), t).err(),
        Some(AllocationError::UnknownAllocation)
    );
    assert_eq!(rig.agent.identities_issued(&a), None);
}

/// M2-E1: an agent that issues nothing rotates at `epoch_end()` on the timer, the shard takes the new
/// key, and no store holds an ended key past its erase time (its end + `maxTtl` + `TOKEN_SKEW`).
fn idle_issuer(timer: bool) -> (u32, bool, bool) {
    let mut rig = Rig::new(64);
    let first_end = rig.agent.epoch_end().as_millis();
    let erase_at = first_end + u64::from(MAX_TTL_MS) + u64::from(TOKEN_SKEW_MS);
    // Thirty minutes, in 10 s steps: three epochs of 10 minutes.
    for _ in 0..180 {
        if timer {
            rig.advance(10 * SECOND);
        } else {
            rig.now += 10 * SECOND;
        }
    }
    assert!(unix(rig.now).as_millis() > erase_at);
    let keys = rig.shard.epoch_keys();
    let first_held = keys.is_live(1, UnixMs::from_millis(first_end - 1));
    let current_live = keys.is_live(rig.agent.key_id(), unix(rig.now));
    (rig.agent.key_id(), first_held, current_live)
}

#[test]
fn an_idle_issuer_rotates_on_the_timer_and_no_store_keeps_an_ended_key() {
    let (key_id, first_held, current_live) = idle_issuer(true);
    assert!(key_id >= 3, "rotated to {key_id}");
    assert!(!first_held, "the first epoch's key outlived its erase time");
    assert!(current_live, "the store lacks the agent's current key");
    // Control: the same run with no timer keeps the ended key, and never rotates.
    let (key_id, first_held, _) = idle_issuer(false);
    assert_eq!(key_id, 1);
    assert!(first_held);
}

#[test]
fn a_rotation_reaches_the_store_only_through_accept_keys() {
    let mut rig = Rig::new(64);
    let end = rig.agent.epoch_end();
    rig.agent.handle_timeout(end, &mut Mix(5)).unwrap();
    assert_eq!(rig.agent.key_id(), 2);
    // Key 3 is drawn ahead at the rotation; the store learns it at the next delivery.
    assert!(!rig.shard.epoch_keys().is_live(3, end));
    assert!(rig.shard.accept_keys(&rig.agent).unwrap());
    assert!(
        rig.shard
            .epoch_keys()
            .is_live(3, UnixMs::from_millis(end.as_millis() + 600_001))
    );
    // Unchanged keyId: nothing to deliver.
    assert!(!rig.shard.accept_keys(&rig.agent).unwrap());
}

/// Done (8), its second half: one identity reconnecting as fast as it can get tokens, through the
/// agent or (the control) straight from the issuer. Returns the most consumed used-token entries of
/// that identity at any instant of the run, read from the endpoint's canonical state every step.
fn consumed_peak(through_agent: bool) -> usize {
    use netcore_proto::token::v2::{IssueParamsV2, issue_v2};
    use netcore_proto::wire::v2::Suite;

    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let who = id(1);
    let mut nonces: Vec<[u8; 12]> = Vec::new();
    let mut peak = 0;
    let mut connects = 0;
    // Two minutes in 250 ms steps: three windows and more.
    for _ in 0..480 {
        let u = unix(rig.now);
        let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
        let entry = if through_agent {
            rig.agent
                .issue(&rig.shard, a, who, b"", exp, u, &mut rig.ae)
                .ok()
        } else {
            let set = *rig.shard.addr_set();
            Some(
                issue_v2(
                    rig.agent.issuer_mut(),
                    &IssueParamsV2 {
                        suite: Suite::NoExchange,
                        addr_set: &set,
                        allocation: a,
                        player: who,
                        sim_id: &SIM.0,
                        user_data: b"",
                        expires_at: exp,
                    },
                    u,
                    &mut rig.ae,
                )
                .unwrap(),
            )
        };
        if let Some(entry) = entry {
            nonces.push(*entry.nonce());
            let mut p = rig.attempt_with(entry, exp);
            if rig.exchange(&mut p, a, who) == super::rig::Outcome::Connected {
                connects += 1;
            }
        }
        rig.advance(SECOND / 4);
        let consumed = rig
            .shard
            .endpoint_for_test()
            .canonical_state()
            .tokens
            .iter()
            .filter(|t| t.consumed && nonces.contains(&t.nonce))
            .count();
        peak = peak.max(consumed);
    }
    assert!(
        connects >= 8,
        "{connects} connects: the run measured little"
    );
    peak
}

#[test]
fn at_no_instant_does_one_identity_hold_more_than_4_consumed_entries() {
    let peak = consumed_peak(true);
    assert!(peak <= 4, "{peak} consumed entries at once");
    assert!(peak >= 1, "the instrument read nothing");
    // Control: tokens issued past the agent's window, as fast as the allocation's budgets allow,
    // leave more than 4 consumed at once: what R13's window prevents.
    let uncapped = consumed_peak(false);
    assert!(
        uncapped > 4,
        "the control held {uncapped}: the instrument cannot tell"
    );
}

/// Review PC4, CC4 (fix round 1, G): R13's window is the issuer's own `maxTtl` + `TOKEN_SKEW` + the
/// longest blob lifetime. An agent cannot be given a shorter lifetime than the tokens its issuer
/// signs, so the window never ends while a token it issued can still be consumed.
#[test]
fn the_window_comes_from_the_issuers_max_ttl() {
    use super::rig::{PID, T0, listener};
    use crate::alloc_agent::AllocAgent;
    use netcore_proto::token::v2::{EpochIssuer, MAX_EPOCH_SUITE2_MS};
    let issuer = EpochIssuer::new(
        PID,
        60_000,
        MAX_EPOCH_SUITE2_MS,
        vec![listener(4).addr_set],
        1,
        unix(T0),
        &mut Mix(9),
    )
    .unwrap();
    let agent = AllocAgent::new(issuer).unwrap();
    assert_eq!(agent.max_ttl_ms(), 60_000);
    assert_eq!(
        agent.window_ms(),
        60_000 + u64::from(TOKEN_SKEW_MS) + MAX_BLOB_LIFETIME_MS
    );
}

/// Review CC4 (fix round 1, G): a shard whose listener accepts tokens under another `maxTtl` than the
/// agent's issuer signs them with is refused at start. Control: the same `maxTtl` starts.
#[test]
fn a_listener_max_ttl_other_than_the_issuers_is_refused() {
    use super::rig::Rig;
    use crate::config::{ConfigError, UNCALIBRATED_CORE_BUDGET_WU_PER_S};
    let with = |ttl| {
        Rig::with_issuer_ttl(
            64,
            512 << 20,
            4,
            1 << 20,
            Vec::new(),
            (UNCALIBRATED_CORE_BUDGET_WU_PER_S, 25),
            ttl,
        )
        .err()
    };
    assert_eq!(with(MAX_TTL_MS * 2), Some(ConfigError::OutOfDomain));
    assert_eq!(with(MAX_TTL_MS - 1), Some(ConfigError::OutOfDomain));
    assert_eq!(with(MAX_TTL_MS), None);
}

/// Review SE3, PE1, CE6, CC5 (fix round 1, D): one agent serves every core, so `expire_lost` acts
/// only on the allocations the shard it is given hosts. Core 0's sweep leaves core 1's lost
/// allocation, its record and its reservation alone; core 1's own sweep then releases it.
#[test]
fn expire_lost_on_one_core_leaves_another_cores_lost_allocation_alone() {
    let mut rig = Rig::new(64);
    let mut other = rig.other_shard();
    let a = rig.allocate(SIM, 2).unwrap();
    let b = rig.allocate_on(&mut other, SIM, 2).unwrap();
    rig.agent.record_lost(&rig.shard, a, unix(rig.now)).unwrap();
    rig.agent.record_lost(&other, b, unix(rig.now)).unwrap();
    // The lifetime passes; the clock moves without the rig's timer, which would sweep core 0 itself.
    rig.now += u64::from(MAX_TTL_MS) * 1_000;
    let (now, u) = (rig.t(), unix(rig.now));
    assert_eq!(rig.agent.expire_lost(&mut rig.shard, now, u), Ok(1));
    assert!(!rig.shard.hosts(a));
    assert!(other.hosts(b), "core 0's sweep released core 1's session");
    assert!(
        rig.agent.identities_issued(&b).is_some(),
        "core 0's sweep dropped core 1's record"
    );
    assert_eq!(rig.agent.expire_lost(&mut other, now, u), Ok(1));
    assert!(!other.hosts(b));
    assert_eq!(other.signals().reserved_bytes, 0);
}

/// Review SC8, PE1 (fix round 1, D): an issue through a shard that does not host the allocation is
/// refused and changes nothing: the hosting core still issues for it.
#[test]
fn an_issue_through_another_cores_shard_changes_nothing() {
    let mut rig = Rig::new(64);
    let mut other = rig.other_shard();
    let b = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let u = unix(rig.now);
    let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
    assert_eq!(
        rig.agent
            .issue(&rig.shard, b, id(1), b"", exp, u, &mut rig.ae)
            .err(),
        Some(AllocationError::WrongShard)
    );
    assert_eq!(rig.agent.counts().wrong_shard, 1);
    assert!(rig.agent.identities_issued(&b).is_some());
    assert!(
        rig.agent
            .issue(&other, b, id(1), b"", exp, u, &mut rig.ae)
            .is_ok()
    );
}

/// Review SC7, PC6, CC5 (fix round 1, D): a release the shard refuses (a backward clock) leaves the
/// agent's record and the hosted session as they were, so a second release succeeds.
#[test]
fn a_release_the_shard_refuses_changes_nothing() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    rig.advance(SECOND);
    let before = rig.t().as_micros() - 1;
    assert_eq!(
        rig.agent
            .release(&mut rig.shard, netcore_proto::Time::from_micros(before), a),
        Err(AllocationError::Backward)
    );
    assert!(rig.shard.hosts(a));
    assert!(rig.agent.identities_issued(&a).is_some());
    let now = rig.t();
    assert!(rig.agent.release(&mut rig.shard, now, a).is_ok());
    assert!(!rig.shard.hosts(a));
}

/// Review SC6, PC7, CC6 (fix round 1, D): a session the shard ends itself (here at its join deadline)
/// frees the agent's record on the agent's timer, with no release and no issue for it, so the
/// agent's map cannot grow with abandoned allocations.
#[test]
fn a_session_ending_without_a_release_frees_the_agents_state() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let kept = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(kept, id(9)), super::rig::Outcome::Connected);
    rig.advance(61 * SECOND);
    assert!(!rig.shard.hosts(a));
    assert_eq!(rig.agent.identities_issued(&a), None, "the agent kept it");
    // Control: the session a player joined keeps its record.
    assert!(rig.shard.hosts(kept));
    assert!(rig.agent.identities_issued(&kept).is_some());
}

/// Review SC13 (fix round 1, F): an allocation at a `now` behind the shard's clock is refused with
/// its own typed error, not `Config`, and hosts nothing.
#[test]
fn an_allocation_at_a_backward_clock_is_refused_backward() {
    let mut rig = Rig::new(64);
    rig.advance(SECOND);
    let behind = netcore_proto::Time::from_micros(rig.t().as_micros() - 1);
    let refused = rig.agent.allocate(
        &mut rig.shard,
        behind,
        &crate::alloc_agent::AllocationRequest {
            sim_id: SIM,
            params: super::rig::params(2),
        },
        &mut rig.ae,
    );
    assert_eq!(refused, Err(AllocationError::Backward));
    assert_eq!(rig.shard.signals().sessions, 0);
}

/// Done (8) at R13's worst case, finding Q's (review CC11, PC5; fix round 1, I). Each of an identity's
/// first four tokens carries the full `maxTtl` and is first used 250 ms before it expires, so its
/// Challenge is as late as it can be and its used-token entry lives until the blob lifetime (10 s,
/// H.6's longest) after it: about `maxTtl` + 10 s after its issue. Every later token is used at once.
/// Returns the most consumed entries of that identity at any instant, read from the endpoint's
/// canonical state every step.
fn worst_case_peak(window_ms: Option<u64>) -> (usize, usize) {
    let mut rig = Rig::with_blob_lifetime(10_000);
    if let Some(w) = window_ms {
        rig.agent.set_window_for_test(w);
    }
    let a = rig.allocate(SIM, 2).unwrap();
    let who = id(1);
    let mut nonces: Vec<[u8; 12]> = Vec::new();
    let mut late: Vec<(Box<ClientTokenEntryV2>, u32)> = Vec::new();
    let (mut issued, mut peak) = (0, 0);
    // Ninety seconds in 250 ms steps: past the fifth token at either window.
    for _ in 0..360 {
        let u = unix(rig.now);
        let exp = u32::try_from(u.as_millis() / 1000).unwrap() + MAX_TTL_MS / 1000;
        if let Ok(entry) = rig
            .agent
            .issue(&rig.shard, a, who, b"", exp, u, &mut rig.ae)
        {
            nonces.push(*entry.nonce());
            issued += 1;
            if issued <= 4 {
                late.push((entry, exp));
            } else {
                let mut p = rig.attempt_with(entry, exp);
                rig.exchange(&mut p, a, who);
            }
        }
        // A held token whose expiry is within the next step is used now, its last chance.
        let now_ms = u.as_millis();
        while let Some(k) = late
            .iter()
            .position(|(_, e)| u64::from(*e) * 1000 <= now_ms + 250)
        {
            let (entry, exp) = late.remove(k);
            let mut p = rig.attempt_with(entry, exp);
            rig.exchange(&mut p, a, who);
        }
        rig.advance(SECOND / 4);
        let consumed = rig
            .shard
            .endpoint_for_test()
            .canonical_state()
            .tokens
            .iter()
            .filter(|t| t.consumed && nonces.contains(&t.nonce))
            .count();
        peak = peak.max(consumed);
    }
    assert!(late.is_empty());
    (peak, issued)
}

#[test]
fn at_r13s_worst_case_no_identity_holds_more_than_4_consumed_entries() {
    let (peak, issued) = worst_case_peak(None);
    assert!(
        issued >= 5,
        "{issued} tokens: the run never reached a fifth"
    );
    assert!(peak <= 4, "{peak} consumed entries at once");
    assert_eq!(
        peak, 4,
        "the instrument read fewer than the four late entries"
    );
    // Control: R13's original window, maxTtl + TOKEN_SKEW (finding Q's defect), lets the fifth
    // token in while the four late entries still live.
    let short = u64::from(MAX_TTL_MS) + u64::from(TOKEN_SKEW_MS);
    let (peak, _) = worst_case_peak(Some(short));
    assert!(
        peak > 4,
        "the control held {peak}: the test cannot tell the windows apart"
    );
}

/// Review CE4 (fix round 1, F): a rotation the agent's timer finds due and its entropy source refuses
/// is counted and changes nothing; the next timer rotates.
#[test]
fn a_refused_rotation_is_counted_and_the_next_timer_rotates() {
    struct Refuse(u32, Mix);
    impl netcore_proto::Entropy for Refuse {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), netcore_proto::EntropyError> {
            if self.0 > 0 {
                self.0 -= 1;
                return Err(netcore_proto::EntropyError::Unavailable);
            }
            self.1.fill(out)
        }
    }
    let mut rig = Rig::new(64);
    let end = rig.agent.epoch_end();
    let at = netcore_proto::Time::from_micros(rig.now);
    let mut flaky = Refuse(1, Mix(3));
    let tick = rig
        .agent
        .on_timer(&mut rig.shard, at, end, &mut flaky)
        .unwrap();
    assert!(!tick.rotated);
    assert!(tick.rotation_refused.is_some());
    assert_eq!(rig.agent.key_id(), 1);
    assert_eq!(rig.agent.counts().rotation_refused, 1);
    let tick = rig
        .agent
        .on_timer(&mut rig.shard, at, end, &mut flaky)
        .unwrap();
    assert!(tick.rotated && tick.delivered, "{tick:?}");
    assert_eq!(rig.agent.key_id(), 2);
    assert_eq!(rig.shard.delivered_key_id(), Some(2));
}

/// Review SE3, PE1, CC5, DG-2 (fix round 2): a release through a shard that does not host the
/// allocation is refused `WrongShard` and changes nothing: the session stays hosted on its own core
/// with its record, and a release through that core then ends it.
#[test]
fn a_release_through_another_cores_shard_changes_nothing() {
    let mut rig = Rig::new(64);
    let mut other = rig.other_shard();
    let b = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let now = rig.t();
    assert_eq!(
        rig.agent.release(&mut rig.shard, now, b),
        Err(AllocationError::WrongShard)
    );
    assert_eq!(rig.agent.counts().wrong_shard, 1);
    assert!(other.hosts(b), "the wrong core's release ended the session");
    assert!(
        rig.agent.identities_issued(&b).is_some(),
        "the wrong core's release dropped the record"
    );
    assert_eq!(rig.agent.release(&mut other, now, b), Ok(()));
    assert!(!other.hosts(b));
    assert_eq!(rig.agent.identities_issued(&b), None);
}

/// Review DG-2 (fix round 2): `record_lost` and `heartbeat` through a shard that does not host the
/// allocation are refused `WrongShard` and change nothing. A loss recorded through the wrong core is
/// not recorded, so the host's sweep past the lifetime keeps the session; one recorded through the
/// host is, and a heartbeat through the wrong core does not restore it, so the sweep releases it.
#[test]
fn record_lost_and_heartbeat_through_another_cores_shard_change_nothing() {
    let mut rig = Rig::new(64);
    let mut other = rig.other_shard();
    let kept = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let lost = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let u = unix(rig.now);
    assert_eq!(
        rig.agent.record_lost(&rig.shard, kept, u),
        Err(AllocationError::WrongShard)
    );
    assert_eq!(rig.agent.record_lost(&other, lost, u), Ok(()));
    assert_eq!(
        rig.agent.heartbeat(&rig.shard, lost),
        Err(AllocationError::WrongShard)
    );
    assert_eq!(rig.agent.counts().wrong_shard, 2);
    rig.now += u64::from(MAX_TTL_MS) * 1_000;
    let (now, u) = (rig.t(), unix(rig.now));
    assert_eq!(rig.agent.expire_lost(&mut other, now, u), Ok(1));
    assert!(
        other.hosts(kept),
        "a loss recorded through the wrong core was kept"
    );
    assert!(
        !other.hosts(lost),
        "a heartbeat through the wrong core restored it"
    );
}

/// Review PC6, CC5, DG-2 (fix round 2): `expire_lost` and the agent's timer at a `now` behind the
/// shard's clock are refused `Backward`, never swallowed: nothing is released and the lost records
/// stay, so a later sweep at a valid `now` releases them.
#[test]
fn a_sweep_at_a_backward_clock_is_refused_and_a_later_one_releases() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let kept = rig.allocate(SIM, 2).unwrap();
    rig.agent.record_lost(&rig.shard, a, unix(rig.now)).unwrap();
    // The lifetime passes on the shard's clock, without the agent's timer, which would sweep.
    rig.agent_timer = false;
    rig.advance(u64::from(MAX_TTL_MS) * 1_000);
    let (now, u) = (rig.t(), unix(rig.now));
    let behind = netcore_proto::Time::from_micros(now.as_micros() - 1);
    assert_eq!(
        rig.agent.expire_lost(&mut rig.shard, behind, u),
        Err(AllocationError::Backward)
    );
    assert_eq!(
        rig.agent
            .on_timer(&mut rig.shard, behind, u, &mut rig.ae)
            .err(),
        Some(crate::shard::ShardError::Backward)
    );
    assert!(rig.shard.hosts(a), "a refused sweep released");
    assert!(
        rig.agent.identities_issued(&a).is_some(),
        "a refused sweep dropped the record"
    );
    assert_eq!(rig.agent.counts().expired, 0);
    assert_eq!(rig.agent.expire_lost(&mut rig.shard, now, u), Ok(1));
    assert!(!rig.shard.hosts(a));
    assert!(rig.shard.hosts(kept));
    assert_eq!(rig.agent.counts().expired, 1);
}

/// Review DG-1 (fix round 2): a stopped core's records are retired from the shared agent, counted;
/// another core's are untouched.
#[test]
fn a_stopped_cores_records_are_retired_and_another_cores_kept() {
    let mut rig = Rig::new(64);
    let mut other = rig.other_shard();
    let a = rig.allocate(SIM, 2).unwrap();
    let b = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let c = rig.allocate_on(&mut other, SIM, 2).unwrap();
    let u = unix(rig.now);
    let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
    rig.agent
        .issue(&other, b, id(1), b"", exp, u, &mut rig.ae)
        .unwrap();
    assert_eq!(rig.agent.retire_shard(other.id()), 2);
    assert_eq!(rig.agent.counts().retired, 2);
    assert_eq!(rig.agent.identities_issued(&b), None);
    assert_eq!(rig.agent.identities_issued(&c), None);
    assert!(
        rig.agent.identities_issued(&a).is_some(),
        "another core's record went"
    );
    assert_eq!(rig.agent.retire_shard(other.id()), 0);
    assert_eq!(rig.agent.counts().retired, 2);
}
