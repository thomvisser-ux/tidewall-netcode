//! M2-WP16: the v2 replication client's Welcome and Snapshot path (PROTOCOL v2 P.8, P.13;
//! docs/m2/CONTRACTS.md C15v2), client side. Not differential: TS's side is vectored
//! (`crates/netcore-replication/tests/wire_v2_vectors`) until M2-WP21's targets.
//!
//! The input is a sequence of messages, each `u16 length` then its bytes, delivered to a client that
//! is first handed a good Welcome when the first byte's low bit is set. The client returns only `Ok`
//! or the typed `Fatal`, a FATAL one changes nothing against what it held, and its world never passes
//! this client's own limit. An update after each keeps the sending path honest: every Input decodes. A panic,
//! or a broken invariant, is the crash libFuzzer records.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::ClientError;
use netcore_replication::client::ClientConfig;
use netcore_replication::client::v2::{NoPrediction, ReplicationClientV2};
use netcore_replication::wire::{
    INPUTS_PER_PACKET, TickRate, WELCOME_V2_MAX_LEN, WelcomeV2, decode_input_v2, encode_welcome_v2,
};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::arena_schema;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;

const SIM: [u8; 32] = [1; 32];
const CAP: u32 = 64;
/// `ClientConfig::new`'s `max_world_entities`.
const LIMIT: usize = 8_192;

#[derive(Default)]
struct Keep {
    sent: Vec<Vec<u8>>,
    closes: Vec<ModelClose>,
}

impl MessageLink for Keep {
    type Peer = ();

    fn send(&mut self, _: (), _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.sent.push(msg.to_vec());
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, _: (), reason: ModelClose) -> Result<(), SendError> {
        self.closes.push(reason);
        Ok(())
    }

    fn send_shared(&mut self, _: (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Err(SendError::WrongRole)
    }

    fn stats(&self, _: ()) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: ()) -> bool {
        false
    }
}

fn zero() -> ArenaInput {
    ArenaInput {
        dx: Axis::Zero,
        dy: Axis::Zero,
        boost: false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };
    let config = ClientConfig::new(arena_schema().unwrap(), ArenaInputCodec);
    let mut c = ReplicationClientV2::new(config, SIM, NoPrediction).unwrap();
    let mut l = Keep::default();
    let mut now = 1_u64;
    if flags & 1 == 1 {
        let w = WelcomeV2 {
            tick_rate: TickRate::new(60).unwrap(),
            snapshot_every_ticks: std::num::NonZeroU32::new(2).unwrap(),
            server_tick: None,
            sim_id: SIM,
            max_world_entities: std::num::NonZeroU32::new(CAP).unwrap(),
        };
        let mut b = [0_u8; WELCOME_V2_MAX_LEN];
        let mut wr = Writer::new(&mut b);
        encode_welcome_v2(&mut wr, &w).unwrap();
        c.receive(Time::from_micros(now), wr.written().unwrap(), &mut l)
            .unwrap();
    }
    while rest.len() >= 2 {
        let n = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let n = n.min(rest.len() - 2);
        let (msg, tail) = rest[2..].split_at(n);
        rest = tail;
        now += 8_000;
        let (world, latest, ack) = (c.world().clone(), c.latest_tick(), c.ack_tick());
        match c.receive(Time::from_micros(now), msg, &mut l) {
            Ok(()) => {}
            Err(ClientError::Fatal(_)) => {
                assert_eq!(c.world(), &world, "a FATAL message changed the world");
                assert_eq!((c.latest_tick(), c.ack_tick()), (latest, ack));
            }
            Err(e) => panic!("a typed error escaped the receive path: {e:?}"),
        }
        if let Some(w) = c.welcome() {
            let _ = w;
            // At most this client's own limit: every Welcome it took was at or below it. A later
            // Welcome can lower the cap under a world already held, and then a body must shrink it.
            assert!(c.world().len() <= LIMIT);
            if let Err(e) = c.update(Time::from_micros(now), &mut l, zero) {
                panic!("update: {e:?}");
            }
            let _ = c.render(Time::from_micros(now));
        }
    }
    // Everything it sent is a well-formed Input.
    for m in &l.sent {
        let mut out = [zero(); INPUTS_PER_PACKET];
        decode_input_v2(&ArenaInputCodec, m, &mut out).unwrap();
    }
    // It closed at most once.
    assert!(l.closes.len() <= 1, "{:?}", l.closes);
});
