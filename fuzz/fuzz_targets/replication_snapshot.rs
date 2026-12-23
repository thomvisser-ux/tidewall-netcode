//! M2-WP3: the replication client's Welcome and Snapshot decoders and decode-and-apply
//! (netcore-replication `wire` and `client`, docs/m2/CONTRACTS.md C15), client side.
//!
//! Not differential (the TS side is vectored: `replication_welcome`, `replication_snapshot`
//! and `replication_apply`). Two twin clients are welcomed, hold a world at tick 1 and have
//! an input pending; then the input goes whole, and again split into messages each
//! prefixed by a `u16le` length. Each message is accepted (applied or dropped), FATAL, or
//! refused as `WorldTooLarge` (64 entities here, an 8-tick history). An accepted one goes to
//! both twins, which must agree; a refused one only to the first, and the twins must still
//! show the same world, counters, ticks, acknowledgement, pending inputs, deadline and
//! Welcome, and send the same next Input (review M2-WP3 F). A panic, or a broken
//! invariant, is the crash libFuzzer records.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::ClientError;
use netcore_replication::client::{ClientConfig, ReplicationClient};
use netcore_replication::wire::{Entity, SnapshotHeader, encode_entity, encode_snapshot};
use netcore_sim::arena::ArenaInput;
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{EntityId, Tick};

/// Welcome: 60 Hz, a snapshot every 2 ticks.
const WELCOME: [u8; 4] = [0x20, 60, 2, 0];

/// A full Snapshot at tick 1: an avatar (id 1) and two pickups (ids 1000000 and 1000001).
fn base() -> Vec<u8> {
    let mut u = [0_u8; 128];
    let mut uw = Writer::new(&mut u);
    let entities = [
        (1, Entity::new(1, &[50_000, 50_000, 1, 0]).unwrap()),
        (1_000_000, Entity::new(2, &[0, 0]).unwrap()),
        (1_000_001, Entity::new(2, &[7_919, 4_729]).unwrap()),
    ];
    for (id, e) in &entities {
        encode_entity(&mut uw, EntityId::new(*id), None, e).unwrap();
    }
    let header = SnapshotHeader {
        tick: Tick::new(1).unwrap(),
        baseline: None,
        last_processed_seq: None,
    };
    let mut out = [0_u8; 160];
    let mut w = Writer::new(&mut out);
    encode_snapshot(&mut w, &header, 0, &[], 3, uw.written().unwrap()).unwrap();
    w.written().unwrap().to_vec()
}

/// A link that keeps every Input the client sends.
#[derive(Default)]
struct Keep(Vec<Vec<u8>>);

impl MessageLink for Keep {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.0.push(msg.to_vec());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, (): (), _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        (): (),
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut kept = prefix.to_vec();
        kept.extend_from_slice(body.bytes());
        self.0.push(kept);
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }
}

type Client = ReplicationClient<ArenaInputCodec>;

/// Everything a client shows: equal for twins.
fn view(c: &Client) -> impl PartialEq + core::fmt::Debug + '_ {
    (
        c.world(),
        c.stats(),
        c.latest_tick(),
        c.ack_tick(),
        c.last_processed_seq(),
        c.pending_inputs(),
        c.next_deadline(),
        c.welcome(),
    )
}

/// A welcomed client holding tick 1's world, its clock started and one input pending.
fn welcomed() -> (Client, Keep) {
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec)
        .with_world_history(8)
        .unwrap()
        .with_max_world_entities(64)
        .unwrap();
    let mut c = ReplicationClient::new(config).unwrap();
    let mut link = Keep::default();
    c.receive(Time::ZERO, &WELCOME).unwrap();
    c.receive(Time::ZERO, &base()).unwrap();
    c.update(Time::ZERO, &mut link, ArenaInput::default)
        .unwrap();
    c.update(Time::from_micros(STEP_US), &mut link, ArenaInput::default)
        .unwrap();
    assert_eq!((c.world().len(), c.pending_inputs()), (3, 1));
    (c, link)
}

/// 60 Hz, rounded up to the µs.
const STEP_US: u64 = 16_667;

/// One message to `a`. Accepted, it goes to the twin `b` too, which must agree; refused
/// (FATAL or WorldTooLarge), it does not, and the two must still show the same state and,
/// at the next tick, send the same Input (review M2-WP3 F).
fn deliver(a: &mut (Client, Keep), b: &mut (Client, Keep), now: &mut u64, msg: &[u8]) {
    *now += STEP_US;
    let t = Time::from_micros(*now);
    match a.0.receive(t, msg) {
        Ok(()) => {
            assert!(a.0.world().len() <= 64);
            assert_eq!(b.0.receive(t, msg), Ok(()), "the twin disagrees");
        }
        Err(ClientError::Fatal(_) | ClientError::WorldTooLarge) => {
            assert_eq!(
                view(&a.0),
                view(&b.0),
                "a refused message changed the client"
            );
            // A Welcome earlier in the input may have restarted the clock, so this update
            // can run no tick; whatever it sends, the twins must send the same.
            a.0.update(t, &mut a.1, ArenaInput::default).unwrap();
            b.0.update(t, &mut b.1, ArenaInput::default).unwrap();
            assert_eq!(a.1.0, b.1.0, "the next Input differs");
        }
        Err(e) => panic!("receive returned {e:?}"),
    }
    assert_eq!(view(&a.0), view(&b.0));
}

fuzz_target!(|data: &[u8]| {
    let mut a = welcomed();
    let mut b = welcomed();
    let mut now = STEP_US;
    deliver(&mut a, &mut b, &mut now, data);
    let mut rest = data;
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let n = usize::from(u16::from_le_bytes(*len)).min(tail.len());
        let (msg, next) = tail.split_at(n);
        deliver(&mut a, &mut b, &mut now, msg);
        rest = next;
    }
});
