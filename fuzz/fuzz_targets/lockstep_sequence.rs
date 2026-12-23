//! M2-WP2 review H: sequences of server messages and updates on one lockstep client, so the
//! multi-message attacks of reviews A (a far Resync, then an update) and B (descending States
//! with held rows) are reachable, which the single-message targets cannot reach.
//!
//! The input is a list of ops, each a byte and its operands (little-endian):
//! - `0` reason `u8` tick `u32`: a one-player State (reason `& 1`; with reason bit 1 set, no
//!   tick; otherwise the tick's low 24 bits, so a far Resync costs a reverted review A fix at
//!   most 2²⁴ fill writes, which the bound assertion catches at once rather than a timeout);
//! - `1` start `u32` count `u8` head `u32`: a Confirm of `count % 65` neutral rows;
//! - `2` dt `u16`: an update `dt × 100` µs later;
//! - any other byte, then a length `u8` and that many bytes: a raw message.
//!
//! After every op: the client returns `Ok`, a FATAL refusal or a terminal `Sim` fault, never
//! another error; it holds at most `history_ticks ÷ 2` Confirm rows; and an update's fill of
//! skipped ticks writes at most `history_ticks` once plus the input delay per step (the
//! `test-hooks` probe). A panic is the crash libFuzzer records.

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ClientError;
use netcore_lockstep::client::{Client, ClientConfig};
use netcore_lockstep::wire::{self, ConfirmBody, Reason, StateHeader, TickRate};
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

struct Ops<'a>(&'a [u8]);

impl Ops<'_> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes::<4>().map(u32::from_le_bytes)
    }
}

fn state_msg(reason: u8, tick: u32, neutral: ArenaInput) -> Option<Vec<u8>> {
    let players = PlayerCount::new(1).ok()?;
    let s = Arena::new().create(9, players).ok()?;
    let mut sb = [0_u8; ARENA_STATE_MAX_LEN];
    let mut sw = Writer::new(&mut sb);
    ArenaStateCodec.encode(&s, &mut sw).ok()?;
    let header = StateHeader {
        reason: if reason & 1 == 0 {
            Reason::Start
        } else {
            Reason::Resync
        },
        slot: Slot::new(0).ok()?,
        player_count: players,
        tick_rate: TickRate::new(60)?,
        hash_interval: NonZeroU32::new(30)?,
        tick: if reason & 2 == 0 {
            Tick::new(tick & 0x00FF_FFFF).ok()
        } else {
            None
        },
    };
    let mut buf = vec![0_u8; 4096];
    let mut w = Writer::new(&mut buf);
    wire::encode_state(
        &ArenaInputCodec,
        &mut w,
        &header,
        &[neutral],
        sw.written().ok()?,
    )
    .ok()?;
    Some(w.written().ok()?.to_vec())
}

fn confirm_msg(start: u32, count: u8, head: u32, neutral: ArenaInput) -> Option<Vec<u8>> {
    let mut body_buf = [0_u8; 1076];
    let mut body = ConfirmBody::new(&mut body_buf);
    let row = [neutral];
    let mut prev: Option<&[ArenaInput]> = None;
    for _ in 0..count % 65 {
        if !body.push_row(&ArenaInputCodec, &row, prev).ok()? {
            break;
        }
        prev = Some(&row);
    }
    let mut buf = [0_u8; 1167];
    let mut w = Writer::new(&mut buf);
    wire::encode_confirm(&mut w, None, Tick::new(head).ok(), start, &body).ok()?;
    Some(w.written().ok()?.to_vec())
}

fuzz_target!(|data: &[u8]| {
    let neutral = Arena::new().neutral_input();
    let config = ClientConfig::new();
    let history = u64::from(config.history_ticks());
    let delay = u64::from(config.input_delay_ticks());
    let Ok(mut c) = Client::new(Arena::new(), config) else {
        return;
    };
    let mut ops = Ops(data);
    let mut now = 0_u64;
    let mut link = Sink;
    while let Some(op) = ops.u8() {
        now += 1;
        let r = match op {
            0 => {
                let (Some(reason), Some(tick)) = (ops.u8(), ops.u32()) else {
                    return;
                };
                let Some(m) = state_msg(reason, tick, neutral) else {
                    return;
                };
                c.receive(Time::from_micros(now), &m)
            }
            1 => {
                let (Some(start), Some(n), Some(head)) = (ops.u32(), ops.u8(), ops.u32()) else {
                    return;
                };
                let Some(m) = confirm_msg(start, n, head, neutral) else {
                    return;
                };
                c.receive(Time::from_micros(now), &m)
            }
            2 => {
                let Some(dt) = ops.bytes::<2>().map(u16::from_le_bytes) else {
                    return;
                };
                now += u64::from(dt) * 100;
                let before = c.local_tick().map_or(-1, |t| i64::from(t.get()));
                let r = c.update(Time::from_micros(now), &mut link, |_| neutral);
                let after = c.local_tick().map_or(-1, |t| i64::from(t.get()));
                let steps = u64::try_from(after - before).unwrap_or(0);
                let writes = c.probe().fill_writes;
                if r.is_ok() && writes > history + steps * delay {
                    panic!("{writes} fill writes in {steps} steps");
                }
                r
            }
            _ => {
                let Some(n) = ops.u8() else { return };
                let Some((m, rest)) = ops.0.split_at_checked(usize::from(n)) else {
                    return;
                };
                ops.0 = rest;
                c.receive(Time::from_micros(now), m)
            }
        };
        match r {
            Ok(()) | Err(ClientError::Fatal(_)) => {}
            Err(ClientError::Sim(_)) => return,
            Err(e) => panic!("op {op} refused with {e:?}"),
        }
        let held = c.probe().held_rows;
        if held as u64 > history / 2 {
            panic!("{held} rows held, over the window");
        }
    }
});
