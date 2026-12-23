//! M2-WP15: a v2 lockstep client's handling of the server's State (PROTOCOL v2 P.8, P.13;
//! docs/m2/CONTRACTS.md C15v2). Only the typed `WireError` escapes, and an accepted State re-encodes byte
//! for byte. A client that does not run its `simId` closes with zero steps, whatever the state holds.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ClientError;
use netcore_lockstep::client::ClientConfig;
use netcore_lockstep::client::v2::ClientV2;
use netcore_lockstep::wire::InputStorage;
use netcore_lockstep::wire::v2::{decode_state_v2, encode_state_v2, state_sim_id};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::Simulation;
use netcore_sim::arena::Arena;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::StateCodec;
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};

struct Sink;

impl MessageLink for Sink {
    type Peer = ();

    fn send(&mut self, (): (), _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, (): (), _: ModelClose) -> Result<(), SendError> {
        Ok(())
    }

    fn send_shared(&mut self, (): (), _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, (): ()) -> Option<LinkStats> {
        None
    }

    /// It drops every message at the send: nothing waits.
    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let sim = Arena::new();
    let mut storage = InputStorage::new(sim.neutral_input());
    if let Ok(m) = decode_state_v2(&ArenaInputCodec, &ArenaStateCodec, data, &mut storage) {
        let mut body = vec![0_u8; ARENA_STATE_MAX_LEN];
        let mut bw = Writer::new(&mut body);
        ArenaStateCodec.encode(&m.state, &mut bw).expect("its state re-encodes");
        let mut buf = vec![0_u8; data.len() + 64];
        let mut w = Writer::new(&mut buf);
        encode_state_v2(
            &ArenaInputCodec,
            &mut w,
            &m.header,
            m.last_inputs,
            bw.written().expect("written"),
        )
        .expect("an accepted State re-encodes");
        assert_eq!(w.written().expect("written"), data, "P.13");
    }
    // A client of whichever sim this is not, and one of whichever it is.
    let id = state_sim_id(data).ok();
    for own in [[1_u8; 32], id.unwrap_or([2; 32])] {
        let mut c = ClientV2::new(Arena::new(), own, ClientConfig::new()).expect("the client");
        let mut link = Sink;
        match c.receive(Time::from_micros(1), data, &mut link) {
            Ok(()) | Err(ClientError::Fatal(_)) => {}
            Err(ClientError::Sim(_) | ClientError::Encode(_)) => return,
            Err(e) => panic!("the receive path let {e:?} escape"),
        }
        if id.is_some_and(|i| i != own) {
            assert_eq!(c.closed(), Some(ModelClose::Incompatible), "a foreign simId");
            assert_eq!(c.stats().steps, 0, "with zero steps");
        }
        let _ = c.update(Time::from_micros(50_000), &mut link, |_| Arena::new().neutral_input());
    }
});
