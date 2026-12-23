//! A v2 replication client's memory at the reference sizes (M2-E23: a v2 client keeps a 128-tick history of
//! worlds), against a counting allocator: report-only, printed by the reference lane. One test in its own binary:
//! the allocator counts process-wide. A session's Snapshots are captured first, then the server is dropped and a
//! client applies them, so the peak read is the client's alone.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "a test: a failed expectation is the test failing"
)]

use netcore_base::codec::Writer;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::types::{MsgId, UnreliableTicket};
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{NoPrediction, ReplicationClientV2};
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{InputV2Fields, encode_input_v2};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions, arena_schema};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{Authoritative, Tick};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const SIM: [u8; 32] = [3; 32];

/// Keeps what peer 0 is sent.
#[derive(Default)]
struct ServerSide {
    kept: Vec<Vec<u8>>,
    n: u64,
}

impl MessageLink for ServerSide {
    type Peer = u32;

    fn send(&mut self, p: u32, r: Reliability, m: &[u8]) -> Result<Sent, SendError> {
        if p == 0 {
            self.kept.push(m.to_vec());
        }
        self.n += 1;
        Ok(match r {
            Reliability::Reliable => Sent::Reliable(MsgId::new(self.n as u32)),
            Reliability::Unreliable => Sent::Unreliable(UnreliableTicket::new(self.n)),
        })
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: u32, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Err(SendError::WrongRole)
    }
}

struct ClientSide;

impl MessageLink for ClientSide {
    type Peer = ();

    fn send(&mut self, _: (), r: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(match r {
            Reliability::Reliable => Sent::Reliable(MsgId::new(1)),
            Reliability::Unreliable => Sent::Unreliable(UnreliableTicket::new(1)),
        })
    }

    fn stats(&self, _: ()) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: ()) -> bool {
        false
    }

    fn close(&mut self, _: (), _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Err(SendError::WrongRole)
    }
}

/// Peer 0's messages over 20 s of a session, every client acknowledging at once.
fn capture(players: u32, pickups: u32, every: u32) -> Vec<Vec<u8>> {
    let game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let n = players + pickups;
    let base = ServerConfig::new()
        .with_snapshot_every_ticks(every)
        .unwrap();
    let c =
        ServerConfigV2::new(base, SIM, n, players, n, game.max_state_mem_bytes(players)).unwrap();
    let mut s = ReplicationServerV2::<ArenaGame, u32>::new(game, c).unwrap();
    let mut l = ServerSide::default();
    for p in 0..players {
        s.join(p, PlayerId([p as u8 + 1; 32]), &mut l).unwrap();
    }
    s.update(Time::ZERO, &mut l).unwrap();
    let input = [ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Neg,
        boost: false,
    }];
    let mut now = 0;
    for seq in 0..1_200_u32 {
        now += 16_667;
        s.update(Time::from_micros(now), &mut l).unwrap();
        let t = s.tick().unwrap();
        let last = Tick::new(t.get() / every * every).unwrap();
        for p in 0..players {
            let views = [Some(i64::from(last.get()) * 256)];
            let mut b = [0_u8; 64];
            let mut w = Writer::new(&mut b);
            encode_input_v2(
                &ArenaInputCodec,
                &mut w,
                &InputV2Fields {
                    newest_seq: seq,
                    inputs: &input,
                    ack: Some(last),
                    views: &views,
                },
            )
            .unwrap();
            s.receive(Time::from_micros(now), p, w.written().unwrap())
                .unwrap();
        }
    }
    l.kept
}

fn measure(label: &str, players: u32, pickups: u32, every: u32) {
    let msgs = capture(players, pickups, every);
    let before = dhat::HeapStats::get().curr_bytes as u64;
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
    let mut c = ReplicationClientV2::new(config, SIM, NoPrediction).unwrap();
    let (mut peak, mut now) = (0_u64, 1_u64);
    for m in &msgs {
        c.receive(Time::from_micros(now), m, &mut ClientSide)
            .unwrap();
        now += 16_667;
        peak = peak.max(dhat::HeapStats::get().curr_bytes as u64 - before);
    }
    assert_eq!(c.world().len(), (players + pickups) as usize);
    println!("{label}, a Snapshot every {every} ticks: client peak {peak} B");
}

#[test]
#[ignore = "release: tools/ci/replication-reference.sh"]
fn client_memory_at_the_reference_sizes_report() {
    let _profiler = dhat::Profiler::builder().testing().build();
    measure("R32", 32, 468, 2);
    measure("R32", 32, 468, 1);
    measure("R64", 64, 1_936, 2);
    measure("R64", 64, 1_936, 1);
}
