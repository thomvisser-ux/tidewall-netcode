//! End to end over the sans-IO API (C7): a client and a server handshake and exchange
//! reliable and unreliable data across a seeded network that drops, duplicates and
//! reorders, and both sides converge: every reliable message arrives once, intact and in
//! order, in both directions, and the run is deterministic per seed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

mod conn_support;

use conn_support::{Faults, MS, Rng, Sim, UNIX0, addr, token};
use netcore_proto::conn::{ClientEvent, ClientPhase, LocalPolicy, Reliability, ServerEvent};
use netcore_proto::reliable::DeliveryKind;

/// The client's messages: sizes up to the 16 KiB client → server default maximum.
fn messages(seed: u64) -> Vec<Vec<u8>> {
    let mut r = Rng(seed ^ 0x77);
    (0..40)
        .map(|i| {
            let len = match i % 5 {
                0 => 0,
                1 => r.below(64) as usize,
                2 => 1100 + r.below(200) as usize,
                3 => 16 * 1024,
                _ => r.below(4000) as usize,
            };
            let mut m = r.bytes(len);
            if let Some(b) = m.first_mut() {
                *b = i as u8;
            }
            m
        })
        .collect()
}

struct Outcome {
    transcript_digest: u64,
    to_server: Vec<Vec<u8>>,
    echoed: Vec<Vec<u8>>,
    unreliable_at_server: usize,
}

fn run(seed: u64, faults: Faults) -> Outcome {
    let mut sim = Sim::new(seed, LocalPolicy::default(), faults);
    let c = sim.add_client(addr(198, 51, 100, 7, 5000), token(42, UNIX0, seed));
    let sent = messages(seed);
    let mut submitted = false;
    let mut echoed_upto = 0;
    let mut unreliable = 0u32;
    for _ in 0..30_000 {
        sim.tick();
        if sim.phase(c) == ClientPhase::Connected && !submitted {
            for m in &sent {
                sim.peers[c].client.send(Reliability::Reliable, m).unwrap();
            }
            submitted = true;
        }
        if submitted && unreliable < 200 && sim.now.as_micros().is_multiple_of(10 * MS) {
            let msg = unreliable.to_le_bytes();
            // Backpressure is the caller's to handle; with a 64 KiB bound it never comes.
            sim.peers[c]
                .client
                .send(Reliability::Unreliable, &msg)
                .unwrap();
            unreliable += 1;
        }
        // The server echoes each reliable message as it delivers it.
        let fresh: Vec<_> = sim.server_rx[echoed_upto..].to_vec();
        echoed_upto = sim.server_rx.len();
        for (conn, kind, bytes) in fresh {
            if kind == DeliveryKind::Reliable {
                sim.server
                    .send(conn, Reliability::Reliable, &bytes)
                    .unwrap();
            }
        }
        let back = sim.peers[c]
            .rx
            .iter()
            .filter(|(k, _)| *k == DeliveryKind::Reliable)
            .count();
        if back == sent.len() && unreliable == 200 {
            break;
        }
    }
    // Let the last unreliable messages land.
    sim.run_ms(500);
    assert!(sim.errors.is_empty(), "seed {seed}: {:?}", sim.errors);
    assert_eq!(sim.phase(c), ClientPhase::Connected, "seed {seed}");
    assert_eq!(
        sim.peers[c].events,
        vec![ClientEvent::Connected],
        "seed {seed}"
    );
    assert!(
        matches!(
            sim.server_events[..],
            [ServerEvent::Connected { client_id: 42, .. }]
        ),
        "seed {seed}: {:?}",
        sim.server_events
    );
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for (t, from, to, bytes) in &sim.transcript {
        for b in t
            .to_le_bytes()
            .iter()
            .chain(format!("{from:?}{to:?}").as_bytes())
            .chain(bytes)
        {
            h = (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    let to_server = sim
        .server_rx
        .iter()
        .filter(|(_, k, _)| *k == DeliveryKind::Reliable)
        .map(|(_, _, b)| b.clone())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for (_, k, b) in &sim.server_rx {
        if *k == DeliveryKind::Unreliable {
            assert!(
                seen.insert(b.clone()),
                "seed {seed}: unreliable {b:?} twice"
            );
        }
    }
    Outcome {
        transcript_digest: h,
        to_server,
        echoed: sim.peers[c]
            .rx
            .iter()
            .filter(|(k, _)| *k == DeliveryKind::Reliable)
            .map(|(_, b)| b.clone())
            .collect(),
        unreliable_at_server: seen.len(),
    }
}

fn impaired() -> Faults {
    Faults {
        delay_us: 20 * MS,
        loss_ppm: 100_000,
        dup_ppm: 50_000,
        reorder_ppm: 100_000,
        jitter_us: 40 * MS,
    }
}

#[test]
fn both_sides_converge_over_a_clean_path() {
    let out = run(
        1,
        Faults {
            delay_us: 10 * MS,
            ..Faults::default()
        },
    );
    assert_eq!(out.to_server, messages(1));
    assert_eq!(out.echoed, messages(1));
    assert_eq!(out.unreliable_at_server, 200, "a clean path loses nothing");
}

#[test]
fn both_sides_converge_under_loss_duplication_and_reordering() {
    for seed in 1..=8 {
        let out = run(seed, impaired());
        assert_eq!(
            out.to_server,
            messages(seed),
            "seed {seed}: client → server"
        );
        assert_eq!(out.echoed, messages(seed), "seed {seed}: server → client");
        assert!(out.unreliable_at_server > 0, "seed {seed}");
    }
}

#[test]
fn a_seed_replays_exactly() {
    let a = run(5, impaired());
    let b = run(5, impaired());
    assert_eq!(a.transcript_digest, b.transcript_digest);
    assert_ne!(a.transcript_digest, run(6, impaired()).transcript_digest);
}

#[test]
fn heavy_loss_still_connects_and_delivers() {
    let faults = Faults {
        loss_ppm: 300_000,
        ..impaired()
    };
    for seed in 20..=23 {
        let out = run(seed, faults);
        assert_eq!(out.echoed, messages(seed), "seed {seed}");
    }
}
