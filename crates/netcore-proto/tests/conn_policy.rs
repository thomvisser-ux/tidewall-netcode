//! The v1 local policy through the sans-IO server (CONTRACTS.md C7 › Local policy in M1;
//! SPEC §4.5): WP-T 8's three scenarios (multi-port flood, spoofed flood, displacement),
//! mirrored from the TS regression tests in `ts/test/dos.test.ts` and
//! `ts/test/handshake.test.ts`, plus the shared-address (CGNAT) join, the work-conserving
//! verify budget under spoofed junk, the IPv4-mapped dodge (WP-T review S2), and the
//! policy-entropy separation. These gate WP6.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

mod conn_support;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;

use conn_support::{Faults, MS, PID, Rng, Sim, Stream, UNIX0, addr, server_addr, token, token_key};
use netcore_proto::conn::{
    BucketConfig, CanonicalAddr, ClientConfig, ClientEvent, ClientPhase, DropReason, LocalPolicy,
    RecvMeta, Reliability, Server, ServerConfig, ServerEvent,
};
use netcore_proto::{Disposition, Time, UnixMs};

/// A ConnectRequest that passes steps 1–3 and reaches the budget, but whose token never
/// opens (step 5).
fn junk_request(sim: &mut Sim) -> Vec<u8> {
    let mut d = vec![0u8];
    d.extend_from_slice(&PID.to_le_bytes());
    d.extend_from_slice(&u32::try_from(sim.unix() / 1000 + 30).unwrap().to_le_bytes());
    d.extend(sim.rng.bytes(12));
    d.push(100);
    d.extend(std::iter::repeat_n(0u8, 100));
    d
}

fn path() -> Faults {
    Faults {
        delay_us: 2 * MS,
        ..Faults::default()
    }
}

/// Floods `per_tick` junk requests every 5 ms from `source(i)` for `ms`, creating the
/// player at 1 s (so any table of sources is already full); the join then has the
/// flood's last 500 ms. Returns the player's index.
fn flood_while(
    sim: &mut Sim,
    ms: u64,
    per_tick: u32,
    source: impl Fn(u32) -> CanonicalAddr,
) -> usize {
    let mut i = 0;
    let mut player = None;
    for t in (0..ms).step_by(5) {
        if t == 1000 {
            player = Some(sim.add_client(addr(198, 51, 100, 7, 4000), token(1, sim.unix(), 1)));
        }
        for _ in 0..per_tick {
            let d = junk_request(sim);
            sim.inject(source(i), server_addr(), d);
            i += 1;
        }
        sim.run_ms(5);
    }
    player.unwrap()
}

#[test]
fn a_multi_port_flood_from_one_host_does_not_lock_out_a_join() {
    let mut sim = Sim::new(1, LocalPolicy::default(), path());
    // 10 000 requests/s, each from a fresh port of one host.
    let p = flood_while(&mut sim, 1500, 50, |i| {
        addr(203, 0, 113, 66, 10_000 + u16::try_from(i % 50_000).unwrap())
    });
    assert_eq!(sim.phase(p), ClientPhase::Connected);
    let drops = sim.server.drops();
    assert!(
        drops.get(DropReason::HandshakeBudget) > 10_000,
        "the flood was limited: {drops:?}"
    );
    // Only the host's share and the global budget ever paid: at most 20 + 15 refills,
    // and 1000 + 1500 from the global budget, reached the AEAD.
    assert!(drops.get(DropReason::TokenRejected) <= 20 + 15 + 1000 + 1500);
}

#[test]
fn a_spoofed_flood_from_many_hosts_does_not_lock_out_a_join() {
    let mut sim = Sim::new(2, LocalPolicy::default(), path());
    // 10 000 requests/s, each from a fresh host.
    let p = flood_while(&mut sim, 1500, 50, |i| {
        let [_, a, b, c] = i.to_be_bytes();
        addr(10, a, b, c, 1)
    });
    assert_eq!(sim.phase(p), ClientPhase::Connected);
    assert!(sim.server.drops().get(DropReason::TokenRejected) > 10_000);
}

#[test]
fn a_flood_switching_address_family_is_still_one_source() {
    // WP-T review S2: the IPv4-mapped form of the attacker's host shares its share. Share
    // burst 2 and global burst 1, at one instant: 3 of 10 reach the AEAD, whichever form.
    let one = NonZeroU32::new(1).unwrap();
    let mut policy = LocalPolicy::default();
    policy.limiter.slot = BucketConfig::new(one, NonZeroU32::new(2).unwrap());
    policy.limiter.global = BucketConfig::new(one, one);
    let mut sim = Sim::new(3, policy, path());
    let ip = Ipv4Addr::new(203, 0, 113, 9);
    for i in 0..10u16 {
        let from: CanonicalAddr = if i % 2 == 0 {
            addr(203, 0, 113, 9, 1000 + i)
        } else {
            SocketAddr::V6(SocketAddrV6::new(ip.to_ipv6_mapped(), 1000 + i, 0, 0)).into()
        };
        let d = junk_request(&mut sim);
        sim.inject(from, server_addr(), d);
    }
    sim.tick();
    assert_eq!(sim.server.drops().get(DropReason::TokenRejected), 3);
    assert_eq!(sim.server.drops().get(DropReason::HandshakeBudget), 7);
}

#[test]
fn no_displacement_spoofed_at_the_victims_address() {
    // A valid token of the attacker's, spoofing the victim's address while the victim holds
    // handshake state, is IGNORED (step 8), and the victim completes (hs-(h) as a DoS).
    let mut sim = Sim::new(
        4,
        LocalPolicy::default(),
        Faults {
            delay_us: 50 * MS,
            ..Faults::default()
        },
    );
    let victim_addr = addr(198, 51, 100, 20, 1);
    let v = sim.add_client(victim_addr, token(1, UNIX0, 11));
    sim.run_ms(60);
    assert_eq!(sim.server.handshake_count(), 1);
    let attacker = token(2, UNIX0, 12);
    let cr = attacker.connect_request();
    let mut d = vec![0u8; cr.encoded_len()];
    cr.encode(&mut d).unwrap();
    sim.inject(victim_addr, server_addr(), d);
    sim.run_ms(1000);
    assert_eq!(sim.phase(v), ClientPhase::Connected);
    assert_eq!(sim.server.drops().get(DropReason::Displacement), 1);
    assert_eq!(sim.server.connections().count(), 1);
    assert_eq!(
        sim.server
            .client_id(sim.server.connections().next().unwrap()),
        Some(1)
    );
}

#[test]
fn junk_challenge_responses_spend_their_states_budget_and_the_victim_connects() {
    let mut sim = Sim::new(
        5,
        LocalPolicy::default(),
        Faults {
            delay_us: 20 * MS,
            ..Faults::default()
        },
    );
    let victim_addr = addr(198, 51, 100, 21, 1);
    let v = sim.add_client(victim_addr, token(1, UNIX0, 13));
    sim.run_ms(25);
    assert_eq!(sim.server.handshake_count(), 1);
    let mut r = Rng(3);
    for _ in 0..20_000 {
        let mut d = r.bytes(65);
        d[0] = 2;
        d[8] = 0;
        d[7] &= 0x1f;
        sim.inject(victim_addr, server_addr(), d);
    }
    sim.run_ms(500);
    assert!(sim.server.drops().get(DropReason::VerifyBudget) > 0);
    assert_eq!(sim.phase(v), ClientPhase::Connected);
}

#[test]
fn many_players_behind_one_address_all_join() {
    // A spent share degrades to the global budget; it never refuses the host outright.
    let mut sim = Sim::new(6, LocalPolicy::default(), path());
    let players: Vec<usize> = (0..60u16)
        .map(|i| {
            sim.add_client(
                addr(100, 64, 0, 1, 20_000 + i),
                token(100 + u32::from(i), UNIX0, u64::from(i)),
            )
        })
        .collect();
    sim.run_ms(3000);
    let stuck: Vec<ClientPhase> = players
        .iter()
        .map(|&p| sim.phase(p))
        .filter(|ph| *ph != ClientPhase::Connected)
        .collect();
    assert_eq!(stuck, vec![]);
}

/// What the spoofed junk Data carries as its counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Junk {
    /// Uniform in [0, 2⁵³): an off-path spoofer, who cannot see the connection's counters.
    Uniform,
    /// 2⁵³ − 1, the largest counter rule 3 lets through.
    Max,
    /// Within 1000 above the victim's latest counter: an on-path attacker (positive
    /// control: no counter rule can tell these from the victim's own).
    InRange,
}

/// The victim's side of a flood run.
struct VictimRun {
    /// The victim's packets the server processed (accepted, duplicate or stale) during the
    /// flood window.
    processed: u64,
    /// The victim's reliable messages delivered to the server during the window.
    delivered: usize,
    /// Whether either side saw a close.
    closed: bool,
    sim: Sim,
}

/// Poisson-many junk Data per millisecond (mean `rate / 1000`), 25 bytes each, from the
/// connected victim's own address, for `secs` simulated seconds; each millisecond's burst
/// lands just before the victim's packets. `None` is the no-attack baseline. The victim
/// sends a reliable message every 10 ms.
fn victim_under_flood(policy: LocalPolicy, rate: u64, secs: u64, junk: Option<Junk>) -> VictimRun {
    let mut sim = Sim::new(7, policy, Faults::default());
    let victim_addr = addr(198, 51, 100, 30, 1);
    let v = sim.add_client(victim_addr, token(1, UNIX0, 14));
    sim.run_ms(300);
    assert_eq!(sim.phase(v), ClientPhase::Connected);
    let conn = sim.server.connections().next().unwrap();
    // A closed connection has no stats: it processed nothing more.
    let processed = |sim: &Sim| {
        sim.server.stats(conn).map_or(0, |s| {
            s.core.packets_accepted + s.core.packets_duplicate + s.core.packets_stale
        })
    };
    let processed_before = processed(&sim);
    let delivered_before = sim.server_rx.len();
    let mut r = Rng(0x5EED);
    let mean = rate as f64 / 1000.0;
    let limit = (-mean).exp();
    for ms in 0..secs * 1000 {
        // A closed victim sends nothing more; the close itself is what the tests judge.
        if ms % 10 == 0 && sim.phase(v) == ClientPhase::Connected {
            sim.peers[v]
                .client
                .send(Reliability::Reliable, &ms.to_le_bytes())
                .unwrap();
        }
        if let Some(kind) = junk {
            // Knuth's Poisson sampler.
            let mut k = 0u64;
            let mut p = 1.0f64;
            loop {
                p *= (r.next() >> 11) as f64 / (1u64 << 53) as f64;
                if p <= limit {
                    break;
                }
                k += 1;
            }
            let latest = sim
                .transcript
                .iter()
                .rev()
                .find(|(_, from, _, d)| *from == victim_addr && d[0] == 3)
                .map(|(_, _, _, d)| u64::from_le_bytes(d[1..9].try_into().unwrap()));
            for _ in 0..k {
                let counter = match kind {
                    Junk::Uniform => r.next() >> 11,
                    Junk::Max => (1 << 53) - 1,
                    Junk::InRange => latest.unwrap() + 1 + r.below(1000),
                };
                let mut d = vec![3u8];
                d.extend_from_slice(&counter.to_le_bytes());
                d.extend(r.bytes(16));
                sim.hit_server(victim_addr, &mut d);
            }
        }
        sim.tick();
    }
    sim.run_ms(200);
    let closed = sim.peers[v]
        .events
        .iter()
        .any(|e| matches!(e, ClientEvent::Closed { .. }))
        || sim
            .server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::Closed { .. }));
    VictimRun {
        processed: processed(&sim).saturating_sub(processed_before),
        delivered: sim.server_rx.len() - delivered_before,
        closed,
        sim,
    }
}

/// SPEC §4.5: spoofed junk at a victim's address cannot starve that victim. The flood (100k
/// junk Data per second for 10 s, Poisson, from the victim's own ip:port) spends the
/// implausible-counter pool, never the victim's bucket or the shared pool, so the victim
/// keeps at least 95% of its no-attack baseline and never closes.
fn assert_not_starved(junk: Junk) {
    let base = victim_under_flood(LocalPolicy::default(), 0, 10, None);
    assert!(base.processed > 1000, "baseline {}", base.processed);
    let run = victim_under_flood(LocalPolicy::default(), 100_000, 10, Some(junk));
    eprintln!(
        "{junk:?}: processed {}/{}, delivered {}/{}, implausible drops {}",
        run.processed,
        base.processed,
        run.delivered,
        base.delivered,
        run.sim.server.drops().get(DropReason::ImplausibleCounter)
    );
    assert!(!run.closed, "{junk:?}: the victim closed");
    assert!(
        run.processed * 100 >= base.processed * 95,
        "{junk:?}: {} of the baseline's {} packets processed",
        run.processed,
        base.processed
    );
    assert!(
        run.delivered * 100 >= base.delivered * 95,
        "{junk:?}: {} of the baseline's {} messages delivered",
        run.delivered,
        base.delivered
    );
    let d = run.sim.server.drops();
    assert!(d.get(DropReason::ImplausibleCounter) > 900_000, "{d:?}");
    assert!(run.sim.errors.is_empty());
}

#[test]
fn a_100k_per_second_spoofed_flood_with_uniform_counters_does_not_starve_the_victim() {
    assert_not_starved(Junk::Uniform);
}

#[test]
fn a_100k_per_second_spoofed_flood_at_counter_2_pow_53_minus_1_does_not_starve_the_victim() {
    assert_not_starved(Junk::Max);
}

#[test]
fn positive_control_in_range_counters_still_starve_the_victim() {
    // An on-path attacker who sees the victim's counters is outside the mitigation: junk in
    // range spends the victim's bucket and the shared pool, so the checks above can fail.
    let base = victim_under_flood(LocalPolicy::default(), 0, 2, None);
    let run = victim_under_flood(LocalPolicy::default(), 100_000, 2, Some(Junk::InRange));
    assert!(
        run.processed * 100 < base.processed * 95,
        "{} of {} processed: the control did not starve the victim",
        run.processed,
        base.processed
    );
    assert!(run.sim.server.drops().get(DropReason::VerifyBudget) > 0);
}

#[test]
fn the_limiter_key_comes_from_the_policy_entropy_only() {
    let mut policy_stream = Stream(vec![7; 16]);
    let server: Server<CanonicalAddr> = Server::new(
        ServerConfig::new(token_key(), conn_support::PUBLIC, PID),
        &mut policy_stream,
        Time::ZERO,
    )
    .unwrap();
    assert!(policy_stream.0.is_empty(), "the limiter key was drawn");
    drop(server);
    // A refused policy draw refuses construction.
    let refused = Server::<CanonicalAddr>::new(
        ServerConfig::new(token_key(), conn_support::PUBLIC, PID),
        &mut Stream(vec![0; 15]),
        Time::ZERO,
    );
    assert!(refused.is_err());
    // The protocol stream pays exactly one 24-byte draw per handshake state.
    let mut server: Server<CanonicalAddr> = Server::new(
        ServerConfig::new(token_key(), conn_support::PUBLIC, PID),
        &mut Stream(vec![7; 16]),
        Time::ZERO,
    )
    .unwrap();
    let t = token(1, UNIX0, 1);
    let mut client =
        netcore_proto::conn::Client::new(ClientConfig::new(t, server_addr()), Time::ZERO).unwrap();
    let mut out = [0u8; 1200];
    let tx = client
        .poll_transmit(
            Time::ZERO,
            &mut netcore_proto::SendBudget::bytes(u64::MAX),
            &mut out,
        )
        .unwrap()
        .unwrap();
    let mut protocol = Stream(vec![1; 24]);
    let mut buf = out[..tx.len].to_vec();
    assert_eq!(
        server.handle_datagram(
            Time::ZERO,
            UnixMs::from_millis(UNIX0),
            RecvMeta::new(addr(198, 51, 100, 1, 1)),
            &mut buf,
            &mut protocol,
        ),
        Ok(Disposition::Accept)
    );
    assert!(protocol.0.is_empty());
}
