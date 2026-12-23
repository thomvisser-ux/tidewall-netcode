//! M2-WP2: the lockstep server's handling of a client's Inputs (netcore-lockstep `wire` and
//! `server`, docs/m2/CONTRACTS.md C15), the server side of item 1's untrusted input.
//!
//! Not differential (the C9 targets are): the decoder returns only `Ok` or the typed
//! `WireError`, and an accepted message re-encodes to one, no longer, that decodes to the same
//! value. Then the same bytes go to a two-player arena server, at a head of 40 with one joined
//! peer, through `receive` and an `update`: each returns `Ok` or a typed `ServerError`, a FATAL
//! message changes no counter, and the server keeps committing. A panic, or a broken property,
//! is the crash libFuzzer records. The TS side is vectored (`vectors/v1/lockstep_inputs.jsonl`,
//! `lockstep_commit.jsonl`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ServerError;
use netcore_lockstep::server::{Server, ServerConfig};
use netcore_lockstep::wire::{self, InputStorage, TickRate};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::Arena;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{PlayerCount, Simulation};

struct Sink;

impl MessageLink for Sink {
    type Peer = u32;

    fn send(&mut self, _: u32, _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, _: u32, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }
}

const fn us(t: u64) -> Time {
    Time::from_micros(t)
}

fuzz_target!(|data: &[u8]| {
    let neutral = Arena::new().neutral_input();
    let mut st = InputStorage::new(neutral);
    if let Ok(m) = wire::decode_inputs(&ArenaInputCodec, data, &mut st) {
        let mut buf = [0_u8; 256];
        let mut w = Writer::new(&mut buf);
        let encoded = wire::encode_inputs(
            &ArenaInputCodec,
            &mut w,
            m.confirmed,
            m.start_tick,
            m.inputs,
            m.hash,
        );
        if encoded.is_err() {
            panic!("an accepted Inputs does not re-encode");
        }
        let again = w.written().unwrap_or_default().to_vec();
        if again.len() > data.len() {
            panic!("the re-encoding is longer");
        }
        let (c, s, i, h) = (m.confirmed, m.start_tick, m.inputs.to_vec(), m.hash);
        let mut st2 = InputStorage::new(neutral);
        match wire::decode_inputs(&ArenaInputCodec, &again, &mut st2) {
            Ok(n) if (n.confirmed, n.start_tick, n.inputs, n.hash) == (c, s, &i[..], h) => {}
            _ => panic!("the re-encoding decodes to another value"),
        }
    }

    let (Ok(players), Some(rate)) = (PlayerCount::new(2), TickRate::new(60)) else {
        return;
    };
    let config = ServerConfig::new(players, rate, 7);
    let Ok(mut server) = Server::<Arena, u32>::new(Arena::new(), config) else {
        return;
    };
    let mut link = Sink;
    if server.join(1, &mut link).is_err() || server.update(us(0), &mut link).is_err() {
        panic!("the session did not start");
    }
    // 41 ticks: tick 40 is due ⌈41 × 10⁶ ÷ 60⌉ µs after the first update.
    let t = us(683_334);
    if server.update(t, &mut link).is_err() {
        panic!("the session did not commit");
    }
    let before = server.player_stats(1);
    match server.receive(t, 1, data) {
        Ok(()) => {}
        Err(ServerError::Fatal(_)) => {
            if server.player_stats(1) != before {
                panic!("a FATAL message changed a counter");
            }
        }
        Err(e) => panic!("receive refused with {e:?}"),
    }
    if let Err(e) = server.update(us(700_000), &mut link) {
        panic!("update refused with {e:?}");
    }
});
