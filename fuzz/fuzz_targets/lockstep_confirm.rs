//! M2-WP2: a lockstep client's handling of the server's Confirm (netcore-lockstep `wire` and
//! `client`, docs/m2/CONTRACTS.md C15), the client side of item 1's untrusted input.
//!
//! The first byte picks the session's player count (`1 + b % 32`); the rest is the Confirm.
//! Not differential: the decoder returns only `Ok` or the typed `WireError`, and an accepted
//! Confirm re-encodes to one, no longer, that decodes to the same value. Then an arena client
//! started by a State of that count at tick 5 receives it and updates: each returns `Ok` or a
//! typed `ClientError`, a FATAL message leaves the confirmed tick unchanged, and a Confirm
//! never moves it back (a State may set it to any tick). A panic, or a broken property, is
//! the crash libFuzzer records. The TS side is vectored (`vectors/v1/lockstep_confirm.jsonl`).

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ClientError;
use netcore_lockstep::client::{Client, ClientConfig};
use netcore_lockstep::wire::{self, ConfirmBody, ConfirmStorage, Reason, StateHeader, TickRate};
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

    fn unreliable_queued(&self, (): ()) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, msg)) = data.split_first() else {
        return;
    };
    let Ok(players) = PlayerCount::new(first % 32 + 1) else {
        return;
    };
    let sim = Arena::new();
    let neutral = sim.neutral_input();
    let mut st = ConfirmStorage::new(neutral);
    if let Ok(m) = wire::decode_confirm(&ArenaInputCodec, msg, players, &mut st) {
        let rows: Vec<Vec<ArenaInput>> = m.rows.iter().map(<[ArenaInput]>::to_vec).collect();
        let mut body_buf = vec![0_u8; 1 << 14];
        let mut body = ConfirmBody::new(&mut body_buf);
        let mut prev: Option<&[ArenaInput]> = None;
        for row in &rows {
            if !matches!(body.push_row(&ArenaInputCodec, row, prev), Ok(true)) {
                panic!("an accepted row does not re-encode");
            }
            prev = Some(row);
        }
        let mut buf = vec![0_u8; 1 << 15];
        let mut w = Writer::new(&mut buf);
        if wire::encode_confirm(&mut w, m.highest_input_tick, m.head, m.start_tick, &body).is_err()
        {
            panic!("an accepted Confirm does not re-encode");
        }
        let again = w.written().unwrap_or_default().to_vec();
        if again.len() > msg.len() {
            panic!("the re-encoding is longer");
        }
        let mut st2 = ConfirmStorage::new(neutral);
        match wire::decode_confirm(&ArenaInputCodec, &again, players, &mut st2) {
            Ok(n)
                if n.highest_input_tick == m.highest_input_tick
                    && n.head == m.head
                    && n.start_tick == m.start_tick
                    && n.rows
                        .iter()
                        .map(<[ArenaInput]>::to_vec)
                        .collect::<Vec<_>>()
                        == rows => {}
            _ => panic!("the re-encoding decodes to another value"),
        }
    }

    // A client started at tick 5.
    let Ok(state) = sim.create(3, players) else {
        return;
    };
    let mut sb = [0_u8; ARENA_STATE_MAX_LEN];
    let mut sw = Writer::new(&mut sb);
    if ArenaStateCodec.encode(&state, &mut sw).is_err() {
        panic!("a created state does not encode");
    }
    let (Ok(slot), Some(rate), Some(interval), Ok(tick)) = (
        Slot::new(0),
        TickRate::new(60),
        NonZeroU32::new(2),
        Tick::new(5),
    ) else {
        return;
    };
    let header = StateHeader {
        reason: Reason::Start,
        slot,
        player_count: players,
        tick_rate: rate,
        hash_interval: interval,
        tick: Some(tick),
    };
    let mut buf = vec![0_u8; 4096];
    let mut w = Writer::new(&mut buf);
    let last = vec![neutral; usize::from(players.get())];
    let state_bytes = sw.written().unwrap_or_default();
    if wire::encode_state(&ArenaInputCodec, &mut w, &header, &last, state_bytes).is_err() {
        panic!("a State does not encode");
    }
    let Ok(mut c) = Client::new(Arena::new(), ClientConfig::new()) else {
        return;
    };
    if c.receive(Time::ZERO, w.written().unwrap_or_default())
        .is_err()
    {
        panic!("the State was refused");
    }
    let before = c.confirmed_tick();
    match c.receive(Time::from_micros(1), msg) {
        Ok(()) | Err(ClientError::Sim(_)) => {}
        Err(ClientError::Fatal(_)) => {
            if c.confirmed_tick() != before {
                panic!("a FATAL Confirm moved the confirmed tick");
            }
        }
        Err(e) => panic!("receive refused with {e:?}"),
    }
    // A Confirm never moves the confirmed tick back; a State (the client's other message)
    // sets it, to any tick.
    if msg.first() == Some(&wire::CONFIRM) && c.confirmed_tick() < before {
        panic!("a Confirm moved the confirmed tick back");
    }
    match c.update(Time::from_micros(20_000), &mut Sink, |_| neutral) {
        Ok(()) | Err(ClientError::Sim(_)) => {}
        Err(e) => panic!("update refused with {e:?}"),
    }
});
