//! M2-WP19 Done (10), its bytes: 10⁵ identities through one allocation never grow the shard's
//! retained memory past what the allocation reserved (C19 › Identity records: identity churn cannot
//! grow the shard's memory outside `reservation()`).
//!
//! One real lockstep arena allocation of 2 slots (`max_identities` 32, `identity_records` 16) on a
//! real shard, its agent asked for tokens by 100,000 distinct identities. Each identity it issues to
//! connects over a real handshake, leaves, and its grace period ends; its client is then dropped, so
//! what stays allocated is the shard's and the agent's own. After every such cycle the retained bytes
//! since the shard was built must be within the allocation's reservation (the session's, its token
//! share and the shard's share) plus the endpoint's map roots (M2-E17), measured by a counting
//! allocator. The measure reads something: its peak is above a twentieth of the reservation (about
//! 42 KB of 506 KB here, the session's own buffers and records). The agent's 99,968 refusals are
//! counted, and the model's identity table stays at its 16.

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

use std::num::{NonZeroU32, NonZeroU64};

use harness::{
    MAX_TTL_MS, PID, SIM_A, T0, arena_catalogue, arena_params, identity, listener, unix,
};
use netcore_dst::node::StreamEntropy;
use netcore_proto::conn::InactivityTimeout;
use netcore_proto::conn::v2::{
    ClientClose, ClientConfigV2, ClientPolicyV2, ClientV2 as ConnClient, RecvMetaV2,
    shard_map_bytes,
};
use netcore_proto::keys::KeyUpdateThreshold;
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::{EpochIssuer, MAX_EPOCH_SUITE2_MS};
use netcore_proto::wire::v2::Addr;
use netcore_proto::{SendBudget, Time};
use netcore_server::alloc_agent::{AllocAgent, AllocationError, AllocationRequest};
use netcore_server::config::{ShardConfig, UNCALIBRATED_CORE_BUDGET_WU_PER_S};
use netcore_server::session::{LockstepParams, SessionParams};
use netcore_server::shard::Shard;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn bytes() -> u64 {
    dhat::HeapStats::get().curr_bytes as u64
}

/// Runs the shard and one client against each other at `now` until neither has anything to send.
fn exchange(shard: &mut Shard, e: &mut StreamEntropy, c: &mut ConnClient, from: Addr, now: u64) {
    let (t, u) = (Time::from_micros(now), unix(now));
    let server = Addr::v4([10, 0, 0, 1], 4000).unwrap();
    let mut buf = vec![0_u8; 1500];
    let mut reply = vec![0_u8; 1500];
    for _ in 0..32 {
        let mut moved = false;
        let mut b = SendBudget::UNLIMITED;
        while let Some(tx) = c.poll_transmit(t, &mut b, &mut buf).unwrap() {
            moved = true;
            let h = shard
                .handle_datagram(
                    t,
                    u,
                    RecvMetaV2::new(from),
                    &mut buf[..tx.len],
                    e,
                    &mut reply,
                )
                .unwrap();
            if let Some(r) = h.reply {
                c.handle_datagram(t, RecvMetaV2::new(server), &mut reply[..r.len])
                    .unwrap();
                while c.poll_delivery().is_some() {}
            }
        }
        let mut b = SendBudget::UNLIMITED;
        while let Some(tx) = shard.poll_transmit(t, &mut b, e, &mut buf).unwrap() {
            if tx.destination == from {
                moved = true;
                c.handle_datagram(t, RecvMetaV2::new(server), &mut buf[..tx.len])
                    .unwrap();
                while c.poll_delivery().is_some() {}
            }
        }
        if !moved {
            break;
        }
    }
}

#[test]
fn a_hundred_thousand_identities_through_one_allocation_stay_within_its_reservation() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut now = T0;
    let mut ae = StreamEntropy::new(41);
    let mut e = StreamEntropy::new(42);
    let listener = listener();
    let issuer = EpochIssuer::new(
        PID,
        MAX_TTL_MS,
        MAX_EPOCH_SUITE2_MS,
        vec![listener.addr_set],
        1,
        unix(now),
        &mut ae,
    )
    .unwrap();
    let mut agent = AllocAgent::new(issuer).unwrap();
    let mut shard = Shard::new(
        ShardConfig {
            listener,
            shard_memory_bytes: NonZeroU64::new(512 << 20).unwrap(),
            max_sessions: NonZeroU32::new(4).unwrap(),
            fold_share_wu: NonZeroU64::new(netcore_server::budget::DEVELOPMENT_FOLD_SHARE_WU)
                .unwrap(),
            core_budget_wu_per_s: UNCALIBRATED_CORE_BUDGET_WU_PER_S,
            sizing_margin_pct: 25,
            join_deadline_us: NonZeroU64::new(600_000_000).unwrap(),
        },
        arena_catalogue(),
        &agent,
        &mut e,
        &mut StreamEntropy::new(43),
        Time::from_micros(now),
    )
    .unwrap();
    let before = bytes();
    let SessionParams::Lockstep(p) = arena_params(2, 7) else {
        panic!("lockstep")
    };
    let params = SessionParams::Lockstep(LockstepParams {
        grace_us: 100_000,
        ..p
    });
    let a = agent
        .allocate(
            &mut shard,
            Time::from_micros(now),
            &AllocationRequest {
                sim_id: SIM_A,
                params,
            },
            &mut ae,
        )
        .unwrap();
    let reserved = shard.signals().reserved_bytes;
    let allowed = reserved + shard_map_bytes();
    let (mut issued, mut refused, mut peak) = (0_u32, 0_u32, 0_u64);
    for n in 0..100_000_u32 {
        let u = unix(now);
        let exp = u32::try_from(u.as_millis() / 1000 + 20).unwrap();
        let entry = match agent.issue(&shard, a, identity(n), b"", exp, u, &mut ae) {
            Ok(entry) => entry,
            Err(AllocationError::IdentitiesExhausted) => {
                refused += 1;
                continue;
            }
            Err(e) => panic!("identity {n}: {e:?}"),
        };
        issued += 1;
        {
            let t = Time::from_micros(now);
            let mut c = ConnClient::new(
                ClientConfigV2 {
                    protocol_id: PID,
                    expires_at: exp,
                    server: Addr::v4([10, 0, 0, 1], 4000).unwrap(),
                    max_server_to_client: 1 << 20,
                    inactivity: InactivityTimeout::MIN,
                    flush: FlushConfig::new(NonZeroU64::new(5_000).unwrap()),
                    policy: ClientPolicyV2::default(),
                    max_datagram: 1200,
                    key_update: KeyUpdateThreshold::PROTOCOL,
                },
                entry,
                t,
            )
            .unwrap();
            c.connect(t, &mut StreamEntropy::new(1_000 + n)).unwrap();
            let from = Addr::v4([192, 168, 9, 2 + (n % 200) as u8], 5000).unwrap();
            exchange(&mut shard, &mut e, &mut c, from, now);
            assert_eq!(shard.connections_of(a).count(), 1, "identity {n} connected");
            c.disconnect(ClientClose::Closed).unwrap();
            exchange(&mut shard, &mut e, &mut c, from, now);
        }
        // 2 s: its grace ends, and the allocation's live used-token entries make room.
        for _ in 0..4 {
            now += 500_000;
            shard
                .handle_timeout(Time::from_micros(now), unix(now), &mut e)
                .unwrap();
            let mut buf = vec![0_u8; 1500];
            let mut b = SendBudget::UNLIMITED;
            while shard
                .poll_transmit(Time::from_micros(now), &mut b, &mut e, &mut buf)
                .unwrap()
                .is_some()
            {}
        }
        let retained = bytes() - before;
        peak = peak.max(retained);
        assert!(
            retained <= allowed,
            "after identity {n}: {retained} B retained, over {allowed} B reserved"
        );
    }
    assert_eq!(issued, 32);
    assert_eq!(refused, 100_000 - 32);
    assert!(shard.model_identity_records(a).unwrap() <= 16);
    assert!(
        peak > reserved / 20,
        "the measure read little: {peak} of {reserved}"
    );
    println!("retained at most {peak} B of {allowed} B reserved (with the map roots)");
}
