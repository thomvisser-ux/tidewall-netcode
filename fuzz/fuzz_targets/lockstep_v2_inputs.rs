//! M2-WP15: the v2 lockstep server's handling of a client's Inputs (PROTOCOL v2 P.8, P.13;
//! docs/m2/CONTRACTS.md C15v2). Only the typed `WireError` escapes the decoder, and an accepted message
//! re-encodes byte for byte (P.13). Then the same bytes reach an arena session at a non-zero head: the
//! receive returns `Ok` or `Fatal`, never anything else, and the session keeps committing.

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ServerError;
use netcore_lockstep::server::ServerConfig;
use netcore_lockstep::server::v2::{ServerConfigV2, ServerV2};
use netcore_lockstep::wire::v2::{decode_inputs_v2, encode_inputs_v2};
use netcore_lockstep::wire::{InputStorage, TickRate};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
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

    /// It drops every message at the send: nothing waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }
}

const fn us(t: u64) -> Time {
    Time::from_micros(t)
}

fuzz_target!(|data: &[u8]| {
    let sim = Arena::new();
    let mut storage = InputStorage::new(sim.neutral_input());
    if let Ok(m) = decode_inputs_v2(&ArenaInputCodec, data, &mut storage) {
        let mut buf = vec![0_u8; data.len() + 64];
        let mut w = Writer::new(&mut buf);
        encode_inputs_v2(&ArenaInputCodec, &mut w, &m).expect("an accepted Inputs re-encodes");
        assert_eq!(w.written().expect("written"), data, "P.13");
    }
    let base = ServerConfig::new(
        PlayerCount::new(2).expect("2"),
        TickRate::new(60).expect("60"),
        1,
    );
    let one = NonZeroU32::new(1).expect("1");
    let c = ServerConfigV2::new(&sim, [7; 32], base, 1_000_000, one).expect("the config");
    let mut s: ServerV2<Arena, u32> = ServerV2::new(sim, c).expect("the server");
    let mut link = Sink;
    let mut now = 1_000;
    s.update(us(now), &mut link).expect("update");
    s.join(us(now), 1, PlayerId([1; 32]), &mut link).expect("join");
    for _ in 0..40 {
        now += 16_667;
        s.update(us(now), &mut link).expect("update");
    }
    let head = s.head();
    match s.receive(us(now), 1, data) {
        Ok(()) | Err(ServerError::Fatal(_)) => {}
        Err(e) => panic!("the receive path let {e:?} escape"),
    }
    assert_eq!(s.head(), head, "a receive commits nothing");
    now += 16_667;
    s.update(us(now), &mut link).expect("update");
    assert!(s.head() > head, "the session keeps committing");
    assert_eq!(s.fault(), None);
});
