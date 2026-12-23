//! M2-E17: `connection_reservation` and `used_token_entry_bytes` against a counting allocator, at the
//! reference sizes, so the figures C15v2 and C19 read cannot drift from what the endpoint allocates.
//! One test, in its own binary: dhat counts process-wide.

#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::field_reassign_with_default,
    reason = "a test: a failed expectation is the test failing"
)]

use std::num::NonZeroU64;

use netcore_proto::conn::InactivityTimeout;
use netcore_proto::conn::v2::{
    Admission, Admit, AdmitResponse, ClientConfigV2, ClientPolicyV2, ClientV2, ConnectionConfig,
    CookieMode, LocalPolicyV2, RecvMetaV2, ServerConfigV2, ServerV2, TickRate,
    allocation_budget_bytes, connection_reservation, map_root_bytes, map_share_bytes,
    pinned_generation_bytes, shard_map_bytes, transfer_bucket_bytes, used_token_entry_bytes,
};
use netcore_proto::entropy::TestEntropy;
use netcore_proto::keys::{EpochKeys, KeyUpdateThreshold};
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::{EpochIssuer, IssueParamsV2, MAX_EPOCH_SUITE2_MS, issue_v2};
use netcore_proto::wire::v2::{Addr, AddrSet, Suite};
use netcore_proto::{SendBudget, Time, UnixMs};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

struct Open(ConnectionConfig);

impl Admission for Open {
    fn at_request(&self, _: AllocationId, _: &[u8; 32], _: PlayerId) -> Admit {
        Admit::Admit
    }

    fn at_response(&self, _: AllocationId, _: PlayerId) -> AdmitResponse {
        AdmitResponse::Admit
    }

    fn connection_config(&self, _: AllocationId) -> Option<ConnectionConfig> {
        Some(self.0)
    }

    fn too_slow_retry_after_ms(&self, _: AllocationId, _: PlayerId) -> u32 {
        0
    }
}

const PID: u32 = 0x4d50_0002;
const UNIX0: u64 = 1_700_000_000_000;

const TRANSFER_BUCKET_BYTES: u64 = 264;
const ALLOCATION_BUDGET_BYTES: u64 = 179;

fn curr() -> u64 {
    dhat::HeapStats::get().curr_bytes as u64
}

/// (per connection measured, per entry measured).
fn measure(config: ConnectionConfig, count: u8) -> (u64, u64) {
    let flush = FlushConfig::new(NonZeroU64::new(5_000).unwrap());
    let set = AddrSet::new(Some([10, 0, 0, 1]), None, 4000).unwrap();
    let server_addr = Addr::v4([10, 0, 0, 1], 4000).unwrap();
    let now = UnixMs::from_millis(UNIX0);
    let t = Time::from_micros(7_000_000_000);
    let mut e = TestEntropy::from_seed(1, 1 << 22);
    let mut pe = TestEntropy::from_seed(2, 1024);
    let mut issuer =
        EpochIssuer::new(PID, 30_000, MAX_EPOCH_SUITE2_MS, vec![set], 1, now, &mut e).unwrap();
    let mut keys = EpochKeys::new(30_000);
    issuer.deliver_to(&mut keys).unwrap();
    let mut policy = LocalPolicyV2::default();
    policy.cookie = CookieMode::Never;
    policy.allocation_token_cap = 65_536;
    let mut server = ServerV2::new(
        ServerConfigV2 {
            protocol_id: PID,
            addr_set: set,
            max_ttl_ms: 30_000,
            inactivity: InactivityTimeout::MIN,
            flush,
            policy,
            core_index: 0,
            key_update: KeyUpdateThreshold::PROTOCOL,
        },
        keys,
        Open(config),
        &mut e,
        &mut pe,
        t,
    )
    .unwrap();
    // The requests and responses, built first: only the server's calls are measured.
    let mut requests = Vec::new();
    let mut clients = Vec::new();
    let mut seed = 3;
    for i in 0..count {
        let entry = issue_v2(
            &mut issuer,
            &IssueParamsV2 {
                suite: Suite::NoExchange,
                addr_set: &set,
                allocation: AllocationId([1; 16]),
                player: PlayerId([i; 32]),
                sim_id: &[7; 32],
                user_data: b"",
                expires_at: (UNIX0 / 1000 + 20) as u32,
            },
            now,
            &mut e,
        )
        .unwrap();
        let mut client = ClientV2::new(
            ClientConfigV2 {
                protocol_id: PID,
                expires_at: (UNIX0 / 1000 + 20) as u32,
                server: server_addr,
                max_server_to_client: config.max_server_to_client,
                inactivity: InactivityTimeout::MIN,
                flush,
                policy: ClientPolicyV2::default(),
                max_datagram: 1200,
                key_update: KeyUpdateThreshold::PROTOCOL,
            },
            entry,
            t,
        )
        .unwrap();
        seed += 1;
        let mut ce = TestEntropy::from_seed(seed, 256);
        client.connect(t, &mut ce).unwrap();
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let tx = client.poll_transmit(t, &mut b, &mut out).unwrap().unwrap();
        out.truncate(tx.len);
        requests.push(out);
        clients.push(client);
    }
    let peer = |i: u8| Addr::v4([192, 168, i, 7], 5000).unwrap();
    let mut reply = vec![0u8; 1200];
    let mut responses = Vec::new();
    let before = curr();
    let mut challenges = Vec::new();
    for (i, request) in requests.iter().enumerate() {
        let mut d = request.clone();
        let h = server
            .handle_datagram(
                t,
                now,
                RecvMetaV2::new(peer(i as u8)),
                &mut d,
                &mut e,
                &mut reply,
            )
            .unwrap();
        challenges.push((h.reply.unwrap().len, reply.clone()));
    }
    let per_entry_bytes = curr() - before;
    let held_outside = challenges.len() as u64 * 1200 + challenges.capacity() as u64 * 32;
    for (i, client) in clients.iter_mut().enumerate() {
        let (len, ch) = &challenges[i];
        let mut d = ch[..*len].to_vec();
        client
            .handle_datagram(t, RecvMetaV2::new(server_addr), &mut d)
            .unwrap();
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let tx = client.poll_transmit(t, &mut b, &mut out).unwrap().unwrap();
        out.truncate(tx.len);
        responses.push(out);
    }
    let before = curr();
    for (i, response) in responses.iter().enumerate() {
        let mut d = response.clone();
        server
            .handle_datagram(
                t,
                now,
                RecvMetaV2::new(peer(i as u8)),
                &mut d,
                &mut e,
                &mut reply,
            )
            .unwrap();
        while server.poll_event().is_some() {}
    }
    let conns = curr() - before;
    let entries = per_entry_bytes.saturating_sub(held_outside);
    (conns, entries)
}

/// What a map of `n` `entry`-byte entries allocates, gross, inserted ascending.
fn gross_map_bytes(entry: usize, n: u64) -> u64 {
    fn run<const V: usize>(n: u64) -> u64 {
        let before = dhat::HeapStats::get().total_bytes;
        let mut map = std::collections::BTreeMap::new();
        for i in 0..n {
            map.insert(i, [0u64; V]);
        }
        let after = dhat::HeapStats::get().total_bytes;
        drop(map);
        after - before
    }
    match entry {
        16 => run::<1>(n),
        24 => run::<2>(n),
        56 => run::<6>(n),
        64 => run::<7>(n),
        104 => run::<12>(n),
        200 => run::<24>(n),
        _ => panic!("no map of {entry} B entries here"),
    }
}

#[test]
fn the_public_figures_are_what_a_real_connection_allocates() {
    let _profiler = dhat::Profiler::builder().testing().build();

    // The B-tree figures against gross allocation: an ascending insert frees nothing, and it is the
    // worst fill. Roots are the shard's term (M2-E17, V2-6).
    let mut gross_swept = 0;
    for entry in [16usize, 24, 56, 64, 104, 200] {
        for n in (1..=64u64).chain([100, 200, 500, 1000, 3000]) {
            let measured = gross_map_bytes(entry, n);
            let declared = map_root_bytes(entry) + n * map_share_bytes(entry);
            assert!(
                measured <= declared,
                "entry {entry} B, n {n}: measured {measured}, declared {declared}"
            );
            gross_swept += 1;
        }
        // The share is the real one, not a padded one.
        let n = 3000;
        let measured = gross_map_bytes(entry, n);
        assert!(
            measured * 2 > n * map_share_bytes(entry),
            "entry {entry} B: measured {measured} at {n}, share {}",
            map_share_bytes(entry)
        );
    }
    assert_eq!(gross_swept, 6 * 69);

    // The shard's roots: the eight maps, each one leaf and one internal node.
    assert!(shard_map_bytes() > 8 * map_root_bytes(1));

    // M2-E17: the generation a stalled client pins, at each reference State: what the buffer is.
    for (prefix, body, expected) in [
        (92usize, 697usize, 0u64),
        (93, 65_526, 65_544),
        (93, 1_048_474, 1_048_496),
    ] {
        assert_eq!(pinned_generation_bytes(prefix, body), expected);
        if expected > 0 {
            let bytes = vec![0u8; body];
            let before = curr();
            let shared = netcore_proto::link::SharedMessage::new(&bytes);
            assert_eq!(curr() - before, expected, "body {body}");
            drop(shared);
        }
    }
    assert_eq!(
        pinned_generation_bytes(0, 1),
        24,
        "a body with no prefix is external"
    );
    assert_eq!(
        pinned_generation_bytes(1159, 1),
        24,
        "one chunk past the prefix"
    );
    assert_eq!(
        pinned_generation_bytes(1160, 1157),
        0,
        "the boundary chunk holds it all"
    );
    assert_eq!(
        pinned_generation_bytes(1159, 0),
        0,
        "no body, nothing pinned"
    );
    assert_eq!(pinned_generation_bytes(0, 0), 0);

    // M2-E15's figures, by value: nothing else reads them.
    assert_eq!(transfer_bucket_bytes(), TRANSFER_BUCKET_BYTES);
    assert_eq!(allocation_budget_bytes(), ALLOCATION_BUDGET_BYTES);

    let mut swept = 0;
    for max in [729u32, 789, 64_000, 1 << 20] {
        let config = ConnectionConfig {
            max_server_to_client: max,
            tick_rate: TickRate::new(60).unwrap(),
            reliable_rate: None,
            token_cap: None,
            handshake_budget: None,
        };
        let declared = connection_reservation(&config).unwrap();
        let entry_declared = used_token_entry_bytes();
        // By value too: the net measure below has slack enough to hide one whole term.
        if max == 789 {
            assert_eq!(declared, 212_573);
            assert_eq!(
                entry_declared, 655,
                "592 B and its expiry index slot, 63 B (review C-new-3)"
            );
        }
        // Small populations too: a root node is shared by few, which is the shard's term.
        let counts: &[u8] = if max == 789 {
            &[1, 2, 3, 4, 5, 6, 8, 11, 12, 13, 16, 24, 32, 64]
        } else {
            &[1, 32]
        };
        for &count in counts {
            let (conns, entries) = measure(config, count);
            let n = u64::from(count);
            println!(
                "max {max}, {n} connections: measured {conns} B, declared {} B + {} B; entries measured {entries} B, declared {} B + {} B",
                n * declared,
                shard_map_bytes(),
                n * entry_declared,
                shard_map_bytes(),
            );
            // A figure under what is allocated is the clean wrong answer this guards; one far over
            // it would waste the shard's budget.
            assert!(
                conns <= shard_map_bytes() + n * declared,
                "max {max}, {n}: measured {conns}, declared {declared} each"
            );
            assert!(
                entries <= shard_map_bytes() + n * entry_declared,
                "max {max}, {n}: entries measured {entries}, declared {entry_declared} each"
            );
            if count >= 32 {
                assert!(
                    (n * declared).saturating_sub(conns) <= n * 512,
                    "max {max}, {n}: declared {declared} each, measured {conns}"
                );
                assert!(
                    n * entry_declared <= entries + n * 256,
                    "max {max}, {n}: declared {entry_declared} each, measured {entries}"
                );
            }
            swept += 1;
        }
    }
    assert_eq!(swept, 14 + 3 * 2);
}
