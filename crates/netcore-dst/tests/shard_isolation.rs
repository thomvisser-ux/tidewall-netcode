//! M2-WP19 Done (1): C19's shard under DST, two sessions isolated, the R2 projections paired exactly
//! (SPEC §5; C16 › Paired runs).
//!
//! Two lockstep arena sessions of two sims share one shard: A with two clients, B with three. Then
//! both models: a replication arena session beside a lockstep one, the degraded client in each in
//! turn, its processing record (every input the game applied, and at which tick) compared too. The
//! paired runs share the seed, the roster and the inputs; at t₁ one of B's clients degrades to SPEC
//! §5's profile, 250 ms one way and 10% loss each way. Every other client's R2 record (the send and
//! receive time of every datagram it exchanges with the server, the commit tick of each of its
//! inputs, its timeline) must be exactly equal across the pair, the other session's and its own
//! session's fast clients alike.
//!
//! Controls, each seen to fail:
//! - the degraded client's own record differs, so the perturbation reached the shard;
//! - a planted coupling, a per-step egress allowance of one datagram shared by every connection,
//!   below a tick's burst, makes session A's records differ, so a projection that read nothing, or one
//!   blind to cross-session timing, cannot agree.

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

use harness::{Net, Rec, SIM_A, SIM_B, T0, arena_catalogue, arena_params, identity};

const T1: u64 = T0 + 5_000_000;
const END: u64 = T0 + 20_000_000;
const DEGRADED: usize = 4;

/// The roster: A's clients 0 and 1, B's 2, 3 and 4.
fn build(seed: u32) -> Net {
    let mut net = Net::new(seed, arena_catalogue(), Net::shard_config(512 << 20));
    let a = net.allocate(SIM_A, arena_params(2, 11));
    let b = net.allocate(SIM_B, arena_params(3, 12));
    net.add_client(a, identity(1), SIM_A);
    net.add_client(a, identity(2), SIM_A);
    net.add_client(b, identity(1), SIM_B);
    net.add_client(b, identity(2), SIM_B);
    net.add_client(b, identity(3), SIM_B);
    net
}

fn paired(seed: u32, coupled: Option<u32>) -> (Vec<Vec<Rec>>, Vec<Vec<Rec>>) {
    let mut base = build(seed);
    let mut perturbed = build(seed);
    base.run_until(T1);
    perturbed.run_until(T1);
    for i in 0..5 {
        assert!(
            base.connected(i),
            "client {i} joined before t1: {:?} {:?}",
            base.clients[i].closed,
            base.shard.signals(),
        );
        assert!(perturbed.connected(i), "client {i} joined before t1");
    }
    // The coupled control's shared allowance starts at t1 too: the handshake needs a whole datagram.
    base.coupled = coupled;
    perturbed.coupled = coupled;
    perturbed.degrade(DEGRADED, 250_000, 100);
    base.run_until(END);
    perturbed.run_until(END);
    for net in [&base, &perturbed] {
        let s = net.shard.signals();
        assert_eq!(s.sessions, 2);
        assert_eq!(s.cross_session, 0);
        assert_eq!(s.session_ends.panicked + s.session_ends.faulted, 0);
        // No honest client, the degraded one included, ever reaches its per-client budget.
        assert_eq!(s.client_cost, 0);
    }
    (
        base.clients.into_iter().map(|c| c.record).collect(),
        perturbed.clients.into_iter().map(|c| c.record).collect(),
    )
}

/// The record without datagram lengths: what SPEC §5 compares for a client sharing a session with
/// the degraded one.
fn times(r: &[Rec]) -> Vec<Rec> {
    r.iter()
        .map(|x| match *x {
            Rec::Sent(t, _) => Rec::Sent(t, 0),
            Rec::ServerGot(t, _) => Rec::ServerGot(t, 0),
            Rec::ServerSent(t, _) => Rec::ServerSent(t, 0),
            Rec::Got(t, _) => Rec::Got(t, 0),
            other => other,
        })
        .collect()
}

fn count(r: &[Rec], f: impl Fn(&Rec) -> bool) -> usize {
    r.iter().filter(|x| f(x)).count()
}

#[test]
fn two_sessions_on_one_shard_keep_every_fast_clients_r2_projection_exact() {
    for seed in [1_u32, 2] {
        let (base, perturbed) = paired(seed, None);
        for i in [0, 1, 2, 3] {
            // The record measured something: it is no empty agreement.
            let commits = count(&base[i], |r| matches!(r, Rec::Commit(..)));
            assert!(commits > 500, "client {i}: {commits} commits");
            assert!(count(&base[i], |r| matches!(r, Rec::ServerSent(t, _) if *t > T1)) > 500);
            assert!(count(&base[i], |r| matches!(r, Rec::ServerGot(t, _) if *t > T1)) > 500);
            // The degraded client's session shares its rows, so the datagrams carrying them may
            // differ in length (SPEC §5 excludes content derived from its inputs); their times may not.
            let (b, p) = if i < 2 {
                (base[i].clone(), perturbed[i].clone())
            } else {
                (times(&base[i]), times(&perturbed[i]))
            };
            assert_eq!(b, p, "seed {seed}: client {i}'s R2 projection moved");
        }
        // Control: the perturbation reached the shard.
        assert_ne!(base[DEGRADED], perturbed[DEGRADED]);
    }
}

#[test]
fn a_planted_coupling_moves_the_other_sessions_projection() {
    // One datagram per millisecond for the whole shard: below a tick's burst to five clients, so the
    // shared allowance queues some, and which ones depends on the degraded client's traffic. (A byte
    // allowance of 100 or 250 B a step did not move session A: too loose to bind on this roster.)
    let (base, perturbed) = paired(1, Some(1));
    assert!(
        [0, 1].iter().any(|&i| base[i] != perturbed[i]),
        "the coupled control did not move session A: the projection is blind"
    );
}

/// Both models on one shard: a replication session R (clients 0, 1 and 2) and a lockstep session L
/// (clients 3, 4 and 5).
fn mixed(seed: u32) -> (Net, harness::AppliedLog) {
    let (rep, log) = harness::replication_entry(4, 8);
    let mut catalogue = arena_catalogue();
    catalogue.push(rep);
    let mut net = Net::new(seed, catalogue, Net::shard_config(512 << 20));
    let r = net.allocate(
        netcore_sim::arena_replicated::ARENA_GAME_SIM_ID,
        harness::replication_params(4, 8),
    );
    let l = net.allocate(SIM_A, arena_params(3, 21));
    net.add_replication_client(r, identity(1), 1, 0);
    net.add_replication_client(r, identity(2), 2, 1);
    net.add_replication_client(r, identity(3), 3, 2);
    net.add_client(l, identity(1), SIM_A);
    net.add_client(l, identity(2), SIM_A);
    net.add_client(l, identity(3), SIM_A);
    (net, log)
}

/// A mixed pair's records and processing logs: base, then perturbed.
type MixedPair = (
    Vec<Vec<Rec>>,
    Vec<Vec<Rec>>,
    Vec<(u32, u32)>,
    Vec<(u32, u32)>,
);

fn mixed_pair(seed: u32, degraded: usize) -> MixedPair {
    let (mut base, base_log) = mixed(seed);
    let (mut perturbed, perturbed_log) = mixed(seed);
    base.run_until(T1);
    perturbed.run_until(T1);
    for i in 0..6 {
        assert!(base.connected(i) && perturbed.connected(i), "client {i}");
    }
    perturbed.degrade(degraded, 250_000, 100);
    base.run_until(END);
    perturbed.run_until(END);
    for net in [&base, &perturbed] {
        let s = net.shard.signals();
        assert_eq!(s.sessions, 2);
        assert_eq!(s.cross_session + s.client_cost, 0);
        assert_eq!(s.session_ends.panicked + s.session_ends.faulted, 0);
    }
    let b = base_log.borrow().clone();
    let p = perturbed_log.borrow().clone();
    (
        base.clients.into_iter().map(|c| c.record).collect(),
        perturbed.clients.into_iter().map(|c| c.record).collect(),
        b,
        p,
    )
}

#[test]
fn a_replication_and_a_lockstep_session_keep_each_others_r2_projection_exact() {
    // The lockstep session's client 5 degrades: the replication session's every record, and every
    // input it processed and when, are exact; the lockstep session's fast clients by time.
    let (base, perturbed, base_log, perturbed_log) = mixed_pair(7, 5);
    for i in [0, 1, 2] {
        let received = count(&base[i], |r| matches!(r, Rec::Got(t, _) if *t > T1));
        assert!(received > 400, "client {i}: {received} datagrams after t1");
        assert_eq!(
            base[i], perturbed[i],
            "replication client {i}'s projection moved"
        );
    }
    assert!(
        base_log.len() > 1_000,
        "{} inputs processed",
        base_log.len()
    );
    assert_eq!(
        base_log, perturbed_log,
        "the replication session's processing moved"
    );
    for i in [3, 4] {
        assert_eq!(times(&base[i]), times(&perturbed[i]), "lockstep client {i}");
    }
    assert_ne!(base[5], perturbed[5]);

    // The replication session's client 2 degrades: the lockstep session's every record is exact,
    // and the replication session's fast clients' times and their own inputs' processing ticks.
    let (base, perturbed, base_log, perturbed_log) = mixed_pair(8, 2);
    for i in [3, 4, 5] {
        assert!(count(&base[i], |r| matches!(r, Rec::Commit(..))) > 500);
        assert_eq!(
            base[i], perturbed[i],
            "lockstep client {i}'s projection moved"
        );
    }
    for i in [0, 1] {
        assert_eq!(
            times(&base[i]),
            times(&perturbed[i]),
            "replication client {i}"
        );
    }
    // Handles 1 and 2 are the fast clients (join order); their inputs' processing ticks hold.
    let own = |log: &[(u32, u32)]| -> Vec<(u32, u32)> {
        log.iter().copied().filter(|(h, _)| *h <= 2).collect()
    };
    assert!(own(&base_log).len() > 1_000);
    assert_eq!(own(&base_log), own(&perturbed_log));
    assert_ne!(base[2], perturbed[2]);
}
