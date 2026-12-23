//! M2-WP2: a lockstep client's handling of the server's State (netcore-lockstep `wire` and
//! `client`, docs/m2/CONTRACTS.md C15), the client side of item 1's untrusted input.
//!
//! Not differential: the decoder returns only `Ok` or the typed `WireError`, and an accepted
//! State re-encodes to one, no longer, that decodes to the same value. Then a fresh arena client
//! receives the bytes, a Confirm of one row for the tick after, and an update: each returns
//! `Ok` or a typed `ClientError` (a State whose sim state's player count is not its
//! `playerCount` meets `Sim(InputCount)` at the first step), the client accepts exactly what
//! the decoder accepts but for a Confirm, which it drops unread and counts before its State,
//! and a FATAL State leaves it unstarted. A panic, or a broken property,
//! is the crash libFuzzer records. The TS side is vectored (`vectors/v1/lockstep_state.jsonl`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ClientError;
use netcore_lockstep::client::{Client, ClientConfig};
use netcore_lockstep::wire::{self, ConfirmBody, InputStorage};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::Arena;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::StateCodec;
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{Simulation, Tick};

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

    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let neutral = Arena::new().neutral_input();
    let mut st = InputStorage::new(neutral);
    let decoded = match wire::decode_state(&ArenaInputCodec, &ArenaStateCodec, data, &mut st) {
        Ok(m) => {
            let mut sb = [0_u8; ARENA_STATE_MAX_LEN];
            let mut sw = Writer::new(&mut sb);
            if ArenaStateCodec.encode(&m.state, &mut sw).is_err() {
                panic!("an accepted sim state does not re-encode");
            }
            let mut buf = vec![0_u8; 4096];
            let mut w = Writer::new(&mut buf);
            let state = sw.written().unwrap_or_default();
            if wire::encode_state(&ArenaInputCodec, &mut w, &m.header, m.last_inputs, state)
                .is_err()
            {
                panic!("an accepted State does not re-encode");
            }
            let again = w.written().unwrap_or_default().to_vec();
            if again.len() > data.len() {
                panic!("the re-encoding is longer");
            }
            let (h, last, s) = (m.header, m.last_inputs.to_vec(), m.state);
            let mut st2 = InputStorage::new(neutral);
            match wire::decode_state(&ArenaInputCodec, &ArenaStateCodec, &again, &mut st2) {
                Ok(n) if n.header == h && n.last_inputs == &last[..] && n.state == s => {}
                _ => panic!("the re-encoding decodes to another value"),
            }
            Some(h)
        }
        Err(_) => None,
    };

    let Ok(mut c) = Client::new(Arena::new(), ClientConfig::new()) else {
        return;
    };
    match c.receive(Time::ZERO, data) {
        // Before its State, a client drops a Confirm unread and counts it (C15 › Dropped),
        // so the State decoder's refusal of it is expected.
        Ok(()) if data.first() == Some(&wire::CONFIRM) => {
            if c.slot().is_some() || c.stats().confirms_before_state != 1 {
                panic!("a Confirm before the State was not dropped and counted");
            }
            return;
        }
        Ok(()) => {}
        Err(ClientError::Fatal(_)) => {
            if c.slot().is_some() || decoded.is_some() {
                panic!("a FATAL State started the client, or the decoder accepted it");
            }
            return;
        }
        Err(e) => panic!("receive refused with {e:?}"),
    }
    let Some(h) = decoded else {
        panic!("the client accepted a State the decoder refused");
    };
    // A Confirm of one neutral row for the tick after the State's.
    let Ok(next) = h.tick.map_or(Ok(Tick::ZERO), Tick::next) else {
        return;
    };
    let row = vec![neutral; usize::from(h.player_count.get())];
    let mut body_buf = [0_u8; 1076];
    let mut body = ConfirmBody::new(&mut body_buf);
    if !matches!(body.push_row(&ArenaInputCodec, &row, None), Ok(true)) {
        panic!("a row of neutral inputs does not fit");
    }
    let mut buf = [0_u8; 1167];
    let mut w = Writer::new(&mut buf);
    if wire::encode_confirm(&mut w, None, Some(next), next.get(), &body).is_err() {
        panic!("a Confirm does not encode");
    }
    let msg = w.written().unwrap_or_default().to_vec();
    match c.receive(Time::from_micros(1), &msg) {
        Ok(()) | Err(ClientError::Sim(_)) => {}
        Err(e) => panic!("the Confirm was refused with {e:?}"),
    }
    match c.update(Time::from_micros(20_000), &mut Sink, |_| neutral) {
        Ok(()) | Err(ClientError::Sim(_)) => {}
        Err(e) => panic!("update refused with {e:?}"),
    }
});
