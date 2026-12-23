//! M2-WP3: the replication server's Input decoder (netcore-replication `wire`,
//! docs/m2/CONTRACTS.md C15), server side, over the arena's input codec.
//!
//! Not differential (the C9 targets are; the TS side is vectored, `replication_input` and
//! `replication_server`). The first byte picks the server's tick (none, or 1 to 255 ticks
//! run); the rest is the message. The decoder returns only `Ok` or the typed `WireError`;
//! an accepted Input is in its domain and decodes the same after a canonical re-encoding.
//! The same message then goes to a server holding one player at that tick: it is accepted
//! or FATAL, and the next tick runs. A FATAL one changes nothing: against a twin server
//! that never got it, the next tick's Snapshot bytes, the counters and the deadline are
//! the same (review M2-WP3 F), which covers the acknowledgement, the queue, the sequence
//! numbers and the time guard. A panic, or a broken invariant, is the crash libFuzzer
//! records.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::ServerError;
use netcore_replication::server::{ReplicationServer, ServerConfig};
use netcore_replication::wire::{INPUTS_PER_PACKET, MAX_INPUT_SEQ, decode_input, encode_input};
use netcore_sim::Tick;
use netcore_sim::arena::ArenaInput;
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;

/// A link that keeps every message it is given.
#[derive(Default)]
struct Keep(Vec<(u32, Vec<u8>)>);

impl MessageLink for Keep {
    type Peer = u32;

    fn send(&mut self, peer: u32, _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.0.push((peer, msg.to_vec()));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(
        &mut self,
        peer: u32,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        let mut kept = prefix.to_vec();
        kept.extend_from_slice(body.bytes());
        self.0.push((peer, kept));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, msg)) = data.split_first() else {
        return;
    };
    // sel 0: before the first tick; otherwise `sel` ticks run, so the tick is sel − 1.
    let server_tick = sel.checked_sub(1).map(|t| Tick::new(u32::from(t)).unwrap());
    let mut out = [ArenaInput::default(); INPUTS_PER_PACKET];
    if let Ok(m) = decode_input(&ArenaInputCodec, msg, server_tick, &mut out) {
        assert!(m.newest_seq <= MAX_INPUT_SEQ && usize::from(m.count) <= INPUTS_PER_PACKET);
        assert!(u64::from(m.count) <= u64::from(m.newest_seq) + 1);
        assert!(m.ack.is_none_or(|a| server_tick.is_some_and(|t| a <= t)));
        let inputs = &out[..usize::from(m.count)];
        let mut buf = [0_u8; 64];
        let mut w = Writer::new(&mut buf);
        encode_input(
            &ArenaInputCodec,
            &mut w,
            m.newest_seq,
            inputs,
            m.ack,
            m.view_tick_256,
        )
        .expect("an accepted Input re-encodes");
        let mut again = [ArenaInput::default(); INPUTS_PER_PACKET];
        let m2 = decode_input(
            &ArenaInputCodec,
            w.written().unwrap(),
            server_tick,
            &mut again,
        )
        .expect("a re-encoded Input decodes");
        assert_eq!((m2, &again[..usize::from(m2.count)]), (m, inputs));
    }

    // A server at that tick, and its twin, which never gets the message (review M2-WP3 F).
    let (mut s, now) = server_at(server_tick);
    let (mut twin, _) = server_at(server_tick);
    match s.receive(Time::from_micros(now), 1, msg) {
        Ok(()) => {}
        Err(ServerError::Fatal(_)) => {
            // FATAL changes nothing: the next tick's Snapshot and the counters are the twin's.
            let next = Time::from_micros(now + 2_000);
            let mut a = Keep::default();
            let mut b = Keep::default();
            s.update(next, &mut a).expect("the next tick runs");
            twin.update(next, &mut b)
                .expect("the twin's next tick runs");
            assert_eq!(a.0, b.0, "a FATAL message changed the next Snapshot");
            assert_eq!(s.player_stats(1), twin.player_stats(1));
            assert_eq!(s.next_deadline(), twin.next_deadline());
            return;
        }
        Err(e) => panic!("receive returned {e:?}"),
    }
    s.update(Time::from_micros(now + 2_000), &mut Keep::default())
        .expect("the next tick runs");
});

/// A server holding player 1 at `tick` (1000 Hz, a snapshot every 2 ticks, three
/// pickups), and the time it is at.
fn server_at(tick: Option<Tick>) -> (ReplicationServer<ArenaGame, u32>, u64) {
    let game = ArenaGame::new(ArenaOptions {
        pickups: 3,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .unwrap();
    let config = ServerConfig::new().with_tick_rate(1000).unwrap();
    let mut s = ReplicationServer::new(game, config).unwrap();
    let mut link = Keep::default();
    s.join(1, &mut link).unwrap();
    s.update(Time::ZERO, &mut link).unwrap();
    let mut now = 0_u64;
    while s.tick() != tick {
        now += 1_000;
        s.update(Time::from_micros(now), &mut link).unwrap();
    }
    (s, now)
}
