//! M2-WP15: a v2 lockstep client's handling of the server's Confirm (PROTOCOL v2 P.8, P.13;
//! docs/m2/CONTRACTS.md C15v2). The first byte picks the player count. Only the typed `WireError` escapes,
//! an accepted Confirm re-encodes byte for byte, and a client's receive returns `Ok` or `Fatal`, or its
//! terminal typed fault; a Confirm never moves the confirmed tick back.

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ClientError;
use netcore_lockstep::client::ClientConfig;
use netcore_lockstep::client::v2::ClientV2;
use netcore_lockstep::wire::v2::{StateHeaderV2, decode_confirm_v2, encode_state_v2};
use netcore_lockstep::wire::{ConfirmBody, ConfirmStorage, Reason, TickRate, encode_confirm};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::{Arena, ArenaInput};
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::StateCodec;
use netcore_sim::wire::arena::{ARENA_STATE_MAX_LEN, ArenaInputCodec, ArenaStateCodec};
use netcore_sim::{PlayerCount, Simulation, Slot, Tick};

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
    let Some((&b, msg)) = data.split_first() else {
        return;
    };
    let count = PlayerCount::new(1 + b % 32).expect("1..=32");
    let sim = Arena::new();
    let mut storage = ConfirmStorage::new(sim.neutral_input());
    if let Ok(m) = decode_confirm_v2(&ArenaInputCodec, msg, count, &mut storage) {
        let mut body_buf = vec![0_u8; msg.len() + 64];
        let mut body = ConfirmBody::new(&mut body_buf);
        let mut prev: Option<&[ArenaInput]> = None;
        for row in m.rows.iter() {
            assert!(
                body.push_row(&ArenaInputCodec, row, prev).expect("a row"),
                "it fits"
            );
            prev = Some(row);
        }
        let mut out = vec![0_u8; msg.len() + 64];
        let mut w = Writer::new(&mut out);
        encode_confirm(&mut w, m.highest_input_tick, m.head, m.start_tick, &body)
            .expect("an accepted Confirm re-encodes");
        assert_eq!(w.written().expect("written"), msg, "P.13");
    }
    let state = sim.create(1, count).expect("create");
    let mut sb = vec![0_u8; ARENA_STATE_MAX_LEN];
    let mut sw = Writer::new(&mut sb);
    ArenaStateCodec.encode(&state, &mut sw).expect("encode");
    let h = StateHeaderV2 {
        reason: Reason::Start,
        epoch: 0,
        sim_id: [7; 32],
        slot: Slot::new(0).expect("0"),
        player_count: count,
        tick_rate: TickRate::new(60).expect("60"),
        hash_interval: NonZeroU32::new(30).expect("30"),
        tick: Some(Tick::new(5).expect("5")),
    };
    let row = vec![sim.neutral_input(); usize::from(count.get())];
    let mut mb = vec![0_u8; 2048];
    let mut mw = Writer::new(&mut mb);
    encode_state_v2(&ArenaInputCodec, &mut mw, &h, &row, sw.written().expect("written"))
        .expect("the State");
    let mut c = ClientV2::new(Arena::new(), [7; 32], ClientConfig::new()).expect("the client");
    let mut link = Sink;
    c.receive(Time::from_micros(1), mw.written().expect("written"), &mut link)
        .expect("the State");
    let before = c.confirmed_tick();
    match c.receive(Time::from_micros(2), msg, &mut link) {
        Ok(()) => assert!(c.confirmed_tick() >= before, "a Confirm never moves it back"),
        Err(ClientError::Fatal(_)) => assert_eq!(c.confirmed_tick(), before),
        Err(ClientError::Sim(_) | ClientError::Encode(_)) => return,
        Err(e) => panic!("the receive path let {e:?} escape"),
    }
    let _ = c.update(Time::from_micros(50_000), &mut link, |_| Arena::new().neutral_input());
});
