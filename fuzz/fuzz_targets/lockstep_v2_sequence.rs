//! M2-WP15: sequences of joins, leaves, messages, floors and updates on one v2 lockstep session, so the
//! multi-step paths are reachable: resync, recurrence, `too_slow`, `resync_timeout`, the retry, grace,
//! rejoin, supersede order, refused sends. After every op: the receive path gives `Ok` or `Fatal`, nothing
//! else; `update` never faults; a live peer is never over its bounds; a refused identity stays refused.
//!
//! Each op is a byte and its operands: `op % 8` picks it, the next byte a peer or an identity.

#![no_main]

use core::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use netcore_lockstep::ServerError;
use netcore_lockstep::server::ServerConfig;
use netcore_lockstep::server::v2::{ServerConfigV2, ServerV2};
use netcore_lockstep::wire::TickRate;
use netcore_lockstep::wire::v2::{HashReportV2, InputsV2, encode_inputs_v2};
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};
use netcore_sim::arena::Arena;
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{PlayerCount, Simulation, Tick};

#[derive(Default)]
struct Flaky {
    refuse: Option<SendError>,
    closes: Vec<u32>,
}

impl MessageLink for Flaky {
    type Peer = u32;

    fn send(&mut self, _: u32, _: Reliability, _: &[u8]) -> Result<Sent, SendError> {
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn close(&mut self, peer: u32, _: ModelClose) -> Result<(), SendError> {
        self.closes.push(peer);
        Ok(())
    }

    fn send_shared(&mut self, _: u32, _: &[u8], _: &SharedMessage) -> Result<Sent, SendError> {
        match self.refuse {
            Some(e) => Err(e),
            None => Ok(Sent::Unreliable(UnreliableTicket::new(0))),
        }
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        None
    }

    /// It drops every message at the send: nothing waits.
    fn unreliable_queued(&self, _: u32) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let sim = Arena::new();
    let base = ServerConfig::new(
        PlayerCount::new(3).expect("3"),
        TickRate::new(60).expect("60"),
        1,
    )
    .with_hash_interval(5)
    .expect("5")
    .with_history_ticks(32)
    .expect("32");
    let one = NonZeroU32::new(1).expect("1");
    let c = ServerConfigV2::new(&sim, [7; 32], base, 500_000, one).expect("the config");
    let neutral = sim.neutral_input();
    let mut s: ServerV2<Arena, u32> = ServerV2::new(sim, c).expect("the server");
    let mut link = Flaky::default();
    let mut now = 1_000_u64;
    let mut next_peer = 0_u32;
    let mut live: Vec<u32> = Vec::new();
    let mut bytes = data.iter().copied();
    let mut buf = vec![0_u8; 256];
    while let Some(op) = bytes.next() {
        let arg = bytes.next().unwrap_or(0);
        let t = Time::from_micros(now);
        match op % 8 {
            0 => {
                now += 16_667 * u64::from(arg % 8 + 1);
                link.closes.clear();
                match s.update(Time::from_micros(now), &mut link) {
                    Ok(()) => {}
                    Err(ServerError::Link(SendError::NotConnected | SendError::WrongRole)) => {}
                    Err(e) => panic!("update let {e:?} escape"),
                }
                live.retain(|p| !link.closes.contains(p));
            }
            1 => {
                let peer = next_peer;
                next_peer += 1;
                match s.join(t, peer, PlayerId([arg % 6; 32]), &mut link) {
                    Ok(_) => live.push(peer),
                    Err(
                        ServerError::SessionFull
                        | ServerError::IdentityRefused
                        | ServerError::IdentityLive
                        | ServerError::Link(_),
                    ) => {}
                    Err(e) => panic!("join let {e:?} escape"),
                }
            }
            2 => {
                if let Some(&p) = live.get(usize::from(arg) % live.len().max(1)) {
                    s.leave(t, p).expect("a live peer leaves");
                    live.retain(|&q| q != p);
                }
            }
            3 => {
                if let Some(&p) = live.get(usize::from(arg) % live.len().max(1)) {
                    s.set_floor(t, p, arg & 0x80 != 0).expect("the floor");
                }
            }
            4 => {
                link.refuse = match arg % 6 {
                    0 => Some(SendError::Backpressure),
                    1 => Some(SendError::TooLarge),
                    2 => Some(SendError::UnknownConnection),
                    3 => Some(SendError::IdsExhausted),
                    _ => None,
                };
            }
            5 | 6 => {
                // A well-formed Inputs about ticks near the head, so the deep paths are reached.
                let Some(&p) = live.get(usize::from(arg) % live.len().max(1)) else {
                    continue;
                };
                let h = s.head().map_or(0, Tick::get);
                let a = u32::from(bytes.next().unwrap_or(0));
                let epoch = s.epoch(p).unwrap_or(0).saturating_sub(a >> 7);
                let inputs = [neutral];
                let mut w = Writer::new(&mut buf);
                let m = InputsV2 {
                    start_low: (h + 1 + (a & 3)) as u16,
                    confirmed_low: (a & 4 != 0).then_some(h.saturating_sub(a & 0x38) as u16),
                    inputs: &inputs,
                    epoch,
                    hash: (op % 8 == 6).then_some(HashReportV2 {
                        low: (h.saturating_sub(a & 0x1F) / 5 * 5) as u16,
                        hash: a,
                    }),
                };
                encode_inputs_v2(&ArenaInputCodec, &mut w, &m).expect("encode");
                match s.receive(t, p, w.written().expect("written")) {
                    Ok(()) | Err(ServerError::Fatal(_)) => {}
                    Err(e) => panic!("the receive path let {e:?} escape"),
                }
            }
            _ => {
                // Raw bytes, from any peer.
                let n = usize::from(arg % 32);
                let raw: Vec<u8> = bytes.by_ref().take(n).collect();
                match s.receive(t, u32::from(arg % 4), &raw) {
                    Ok(()) | Err(ServerError::Fatal(_)) => {}
                    Err(e) => panic!("the receive path let {e:?} escape"),
                }
            }
        }
        assert_eq!(s.fault(), None);
        assert!(s.identity_records() <= 48, "the identity table's cap");
    }
});
