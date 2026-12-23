//! The v2 server's Snapshot bytes, pinned while its internals change for speed (review C): R32 with
//! staggered joins, mixed acks, a client that never acks and steering that differs per client, with no
//! interest radius and two radii, so despawns and deferral are both in the stream. An FNV-1a 64 of every
//! (peer, message) the link was handed, and their total, so a rewrite of the diff is shown byte-neutral
//! rather than argued. A deliberate change to the bytes moves these; say why in the same commit.
//!
//! The merges and the top-K selection left all three of the review's digests of 3db754e's output
//! unchanged (no radius `0xad9308e21d442af3`, wide `0xa191be4115ed42d2`, narrow `0xc4e5bd68d7c27065`).
//! Id-sorted records then moved the two with despawns, whose lists now run by id as P.13 allows. With
//! each list sorted, which is the second digest, those read the same before and after, and the raw
//! digests below are that sorted form.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a test: a failed expectation is the test failing"
)]

use core::num::NonZeroU32;

use netcore_base::codec::{Writer, decode_var_u32, encode_var_u32};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{InputV2Fields, SNAPSHOT, encode_input_v2};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, Tick};

const STEP_US: u64 = 16_667;

/// Two digests of every (peer, message): the raw bytes, and the same with each Snapshot's despawn list
/// sorted, since P.13 leaves its order to the sender.
struct Digest {
    raw: u64,
    any_despawn_order: u64,
    total: u64,
}

fn fnv(h: u64, b: &[u8]) -> u64 {
    b.iter()
        .fold(h, |h, x| (h ^ u64::from(*x)).wrapping_mul(0x100_0000_01b3))
}

/// A Snapshot with its despawn ids in ascending order; any other message as it is.
fn sorted_despawns(m: &[u8]) -> Vec<u8> {
    if m.first() != Some(&SNAPSHOT) {
        return m.to_vec();
    }
    let mut at = 1;
    let mut read = |m: &[u8]| {
        let (v, n) = decode_var_u32(&m[at..]).unwrap();
        at += n;
        v
    };
    for _ in 0..3 {
        read(m);
    }
    let count = read(m);
    let mut ids: Vec<u32> = (0..count).map(|_| read(m)).collect();
    let start = m.len() - decode_rest_len(m, at);
    ids.sort_unstable();
    let mut out = m[..start].to_vec();
    let mut b = [0_u8; 5];
    let mut tail_from = start;
    // Rewind to the first id: every id's width is its own, so the list's length is unchanged.
    let list: usize = ids
        .iter()
        .map(|i| encode_var_u32(*i, &mut b).unwrap())
        .sum();
    tail_from += list;
    for i in &ids {
        let n = encode_var_u32(*i, &mut b).unwrap();
        out.extend_from_slice(&b[..n]);
    }
    out.extend_from_slice(&m[tail_from..]);
    out
}

/// The bytes from the first despawn id to the message's end.
fn decode_rest_len(m: &[u8], after_list: usize) -> usize {
    let mut at = 1;
    for _ in 0..4 {
        let (_, n) = decode_var_u32(&m[at..]).unwrap();
        at += n;
    }
    assert!(at <= after_list);
    m.len() - at
}

impl Digest {
    fn feed(&mut self, p: u32, m: &[u8]) {
        let peer = p.to_le_bytes();
        self.raw = fnv(fnv(self.raw, &peer), m);
        self.any_despawn_order = fnv(fnv(self.any_despawn_order, &peer), &sorted_despawns(m));
        self.total += m.len() as u64 + 4;
    }
}

impl MessageLink for Digest {
    type Peer = u32;

    fn send(&mut self, p: u32, _: Reliability, m: &[u8]) -> Result<Sent, SendError> {
        self.feed(p, m);
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        Some(LinkStats::new(Some(20_000), Some(0)))
    }

    /// Each message is delivered at once: nothing waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, p: u32, m: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        self.feed(p, m);
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }
}

fn identity(i: u32) -> PlayerId {
    let mut b = [0_u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    PlayerId(b)
}

fn run(radius: Option<u32>) -> (u64, u64) {
    run_capped(radius, 500)
}

fn run_capped(radius: Option<u32>, cap: u32) -> (u64, u64) {
    let (players, pickups) = (32_u32, 468_u32);
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: radius.map(|r| NonZeroU32::new(r).unwrap()),
    })
    .unwrap();
    let c = ServerConfigV2::new(
        ServerConfig::new(),
        [1; 32],
        cap,
        players,
        500,
        game.max_state_mem_bytes(players),
    )
    .unwrap();
    let mut s = ReplicationServerV2::<ArenaGame, u32>::new(game, c).unwrap();
    let mut l = Digest {
        raw: 0xcbf2_9ce4_8422_2325,
        any_despawn_order: 0xcbf2_9ce4_8422_2325,
        total: 0,
    };
    let mut now = 0;
    for seq in 0..600_u32 {
        if seq < 160 && seq % 5 == 0 {
            let p = seq / 5;
            s.join(p, identity(p), &mut l).unwrap();
        }
        now += STEP_US;
        s.update(Time::from_micros(now), &mut l).unwrap();
        let Some(t) = s.tick() else { continue };
        for p in 0..(seq / 5 + 1).min(players) {
            // Each client acks at its own lag, some never, and steers differently.
            if p % 7 == 0 {
                continue;
            }
            let back = (p % 5) * 2;
            let Some(a) = (t.get() & !1).checked_sub(back) else {
                continue;
            };
            let ack = Tick::new(a).unwrap();
            let input = [ArenaInput {
                dx: if (seq / 37 + p) % 2 == 0 {
                    Axis::Pos
                } else {
                    Axis::Neg
                },
                dy: if (seq / 53 + p) % 3 == 0 {
                    Axis::Neg
                } else {
                    Axis::Pos
                },
                boost: p % 2 == 0,
            }];
            let views = [Some(i64::from(a) * 256)];
            let mut b = [0_u8; 64];
            let mut w = Writer::new(&mut b);
            encode_input_v2(
                &ArenaInputCodec,
                &mut w,
                &InputV2Fields {
                    newest_seq: seq,
                    inputs: &input,
                    ack: Some(ack),
                    views: &views,
                },
            )
            .unwrap();
            s.receive(Time::from_micros(now), p, w.written().unwrap())
                .unwrap();
        }
    }
    eprintln!(
        "radius {radius:?} cap {cap}: raw {:#x}, any despawn order {:#x}, {} B",
        l.raw, l.any_despawn_order, l.total
    );
    (l.raw, l.total)
}

#[test]
fn snapshot_bytes_are_pinned_with_no_radius() {
    assert_eq!(run(None), (0xad93_08e2_1d44_2af3, 9_082_562));
}

#[test]
fn snapshot_bytes_are_pinned_with_a_wide_radius() {
    assert_eq!(run(Some(40_000)), (0x4d1f_8478_f2a8_aad2, 9_084_749));
}

#[test]
fn snapshot_bytes_are_pinned_with_a_narrow_radius() {
    assert_eq!(run(Some(8_000)), (0x6b7d_c308_f5c8_8983, 2_018_179));
}

/// A cap far under the world: new entities are passed over, past however many a budget could write, so
/// what the client holds comes from beyond the first ordered ones.
#[test]
fn snapshot_bytes_are_pinned_with_a_cap_under_the_world() {
    assert_eq!(
        run_capped(None, 20),
        (12_255_275_202_408_226_340, 1_332_013)
    );
}
