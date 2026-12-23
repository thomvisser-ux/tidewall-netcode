//! M2-WP16: the v2 replication server's Input path (PROTOCOL v2 P.8, P.13; docs/m2/CONTRACTS.md
//! C15v2), server side, over the arena's input codec. Not differential: TS's side is vectored
//! (`crates/netcore-replication/tests/wire_v2_vectors`) until M2-WP21's targets.
//!
//! The first two bytes pick how many ticks the server has run and its RTT; the rest is a sequence of
//! frames, `u8 op | u16 len | len bytes`, so a case reaches deep connection state: R past a wrap, acks
//! that moved, a full queue, a rejoin's reset. Op 0 delivers the bytes as an Input, op 1 runs ticks, op 2
//! detaches the player and rejoins it on a new peer, op 3 makes the link hold a Snapshot unsent, as the
//! connection's floor does, or lets it go (`MessageLink::unreliable_queued`). The first byte's top three
//! bits, when not 0, make the neutral input's cost depend on its view: as deep as that many ticks or
//! deeper, it goes over its ceiling (the M2-WP16 review's game). Clean
//! at the top, it must never end the session. The decoder returns only `Ok` or the typed
//! `WireError`, and what it accepts re-encodes byte for byte (P.13). Each message goes to a server
//! holding two players, and is accepted or FATAL. A FATAL one changes nothing: a twin handed only the
//! accepted ones ends with the same messages sent, the same counters and the same deadline. The game
//! only ever sees a view inside its bounds. A panic, or a broken invariant, is the crash libFuzzer records.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netcore_proto::conn::{Reliability, SendError, Sent};
use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
use netcore_proto::types::UnreliableTicket;
use netcore_proto::{LinkStats, MessageLink, Time};
use netcore_replication::ServerError;
use netcore_replication::server::ServerConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{
    INPUTS_PER_PACKET, InputV2Fields, decode_input_v2, encode_input_v2,
};
use netcore_sim::arena::{ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::base::codec::Writer;
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, EntityId, EntityRef, InputContext, Meter, PlayerHandle, Schema, SimError, Tick,
};

/// A link that keeps every message it is given.
#[derive(Default)]
struct Keep {
    sent: Vec<(u32, Vec<u8>)>,
    rtt: Option<u64>,
    /// A Snapshot queued unsent, as the floor holds one.
    queued: bool,
}

impl MessageLink for Keep {
    type Peer = u32;

    fn send(&mut self, peer: u32, _: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        self.sent.push((peer, msg.to_vec()));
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
        self.sent.push((peer, kept));
        Ok(Sent::Unreliable(UnreliableTicket::new(0)))
    }

    fn stats(&self, _: u32) -> Option<LinkStats> {
        Some(LinkStats::new(self.rtt, Some(0)))
    }

    /// What the case sets: a Snapshot waiting unsent, as on the floor.
    fn unreliable_queued(&self, _: u32) -> bool {
        self.queued
    }
}

/// The arena, asserting every view the server hands it.
struct Checked {
    game: ArenaGame,
    /// The neutral input goes over its ceiling at this rewind or deeper, in ticks; `None` never.
    neutral_over_from: Option<u64>,
}

impl Authoritative for Checked {
    type Input = ArenaInput;
    type InputCodec = ArenaInputCodec;

    fn input_codec(&self) -> &ArenaInputCodec {
        self.game.input_codec()
    }

    fn neutral_input(&self) -> ArenaInput {
        self.game.neutral_input()
    }

    fn schema(&self) -> &Schema {
        self.game.schema()
    }

    fn on_join(&mut self, p: PlayerHandle) -> Result<(), SimError> {
        self.game.on_join(p)
    }

    fn on_leave(&mut self, p: PlayerHandle) -> Result<(), SimError> {
        self.game.on_leave(p)
    }

    fn apply_input(
        &mut self,
        p: PlayerHandle,
        input: &ArenaInput,
        ctx: InputContext,
        meter: &mut Meter,
    ) -> Result<(), SimError> {
        let t = u64::from(ctx.tick.get());
        assert!(ctx.view_tick_256 <= t * 256, "a view after its tick");
        assert!(
            ctx.view_tick_256 >= t.saturating_sub(REWIND) * 256,
            "a view past maxRewindTicks"
        );
        if self
            .neutral_over_from
            .is_some_and(|d| t * 256 - ctx.view_tick_256 >= d * 256)
            && *input == self.game.neutral_input()
        {
            // As the contract asks of a failed call: the game is as it was.
            return Err(SimError::OverCeiling);
        }
        self.game.apply_input(p, input, ctx, meter)
    }

    fn step(&mut self, tick: Tick, meter: &mut Meter) -> Result<(), SimError> {
        self.game.step(tick, meter)
    }

    fn max_step_wu(&self) -> u64 {
        self.game.max_step_wu()
    }

    fn max_apply_input_wu(&self) -> u64 {
        self.game.max_apply_input_wu()
    }

    fn max_state_mem_bytes(&self, slots: u32) -> u64 {
        self.game.max_state_mem_bytes(slots)
    }

    fn sim_id(&self) -> netcore_sim::SimId {
        self.game.sim_id()
    }

    fn input_codec_id(&self) -> &'static str {
        self.game.input_codec_id()
    }

    fn entities(&self) -> impl Iterator<Item = (EntityId, EntityRef<'_>)> {
        self.game.entities()
    }

    fn max_handle(&self) -> u32 {
        self.game.max_handle()
    }

    fn priority(&self, p: PlayerHandle, id: EntityId, e: EntityRef<'_>) -> Result<u32, SimError> {
        self.game.priority(p, id, e)
    }
}

const REWIND: u64 = 20;
const STEP_US: u64 = 16_667;

type Server = ReplicationServerV2<Checked, u32>;

fn server(ticks: u8, rtt: Option<u64>, neutral_over_from: Option<u64>) -> (Server, Keep, u64) {
    let game = Checked {
        game: ArenaGame::new(ArenaOptions {
            pickups: 2,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .unwrap(),
        neutral_over_from,
    };
    // The game's own declaration, which the server checks (M2-E20).
    let declared = game.max_state_mem_bytes(2);
    let config = ServerConfigV2::new(ServerConfig::new(), [1; 32], 16, 2, 16, declared)
        .unwrap()
        .with_max_rewind_ticks(REWIND as u32);
    let mut s = Server::new(game, config).unwrap();
    let mut l = Keep {
        sent: Vec::new(),
        rtt,
        queued: false,
    };
    s.join(1, PlayerId([1; 32]), &mut l).unwrap();
    s.join(2, PlayerId([2; 32]), &mut l).unwrap();
    s.update(Time::ZERO, &mut l).unwrap();
    let mut now = 0;
    for _ in 0..ticks {
        now += STEP_US;
        s.update(Time::from_micros(now), &mut l).unwrap();
    }
    l.sent.clear();
    (s, l, now)
}

fn run_on(s: &mut Server, l: &mut Keep, mut now: u64) {
    for _ in 0..4 {
        now += STEP_US;
        s.update(Time::from_micros(now), l).unwrap();
    }
}

fn canonical(msg: &[u8]) {
    let zero = ArenaInput {
        dx: Axis::Zero,
        dy: Axis::Zero,
        boost: false,
    };
    let mut out = [zero; INPUTS_PER_PACKET];
    if let Ok(h) = decode_input_v2(&ArenaInputCodec, msg, &mut out) {
        // P.13: what is accepted is what the encoder writes. Low bits are what travelled.
        let n = usize::from(h.count);
        let ack = h
            .ack_low
            .map(|a| Tick::new(u32::from(a) + (1 << 20)).unwrap());
        let mut views = vec![None; n];
        if let Some(a) = ack {
            views.copy_from_slice(&h.views(a)[..n]);
        }
        let mut b = vec![0_u8; msg.len() + 16];
        let mut w = Writer::new(&mut b);
        encode_input_v2(
            &ArenaInputCodec,
            &mut w,
            &InputV2Fields {
                newest_seq: u32::from(h.newest_seq_low) + (1 << 16),
                inputs: &out[..n],
                ack,
                views: &views,
            },
        )
        .unwrap();
        assert_eq!(w.written().unwrap(), msg, "accepted but not canonical");
    }
}

fuzz_target!(|data: &[u8]| {
    let (Some(&ticks), Some(&rtt)) = (data.first(), data.get(1)) else {
        return;
    };
    let mut rest = &data[2..];
    let rtt = (rtt > 0).then(|| u64::from(rtt) * 1_000);
    // A few ticks are enough to reach every path; many only slow the run.
    let deep = (ticks >= 32).then_some(u64::from(ticks / 32));
    let (mut s, mut l, mut now) = server(ticks % 32, rtt, deep);
    let (mut twin, mut twin_link, _) = server(ticks % 32, rtt, deep);
    let mut peer = 1_u32;
    let mut frames = 0;
    while rest.len() >= 3 && frames < 64 {
        frames += 1;
        let op = rest[0];
        let tail = &rest[3..];
        let n = usize::from(u16::from_le_bytes([rest[1], rest[2]])).min(tail.len());
        let (msg, after) = tail.split_at(n);
        rest = after;
        match op % 4 {
            0 => {
                canonical(msg);
                let at = Time::from_micros(now);
                match s.receive(at, peer, msg) {
                    Ok(()) => twin.receive(at, peer, msg).unwrap(),
                    Err(ServerError::Fatal(_)) => {}
                    Err(e) => panic!("a typed error escaped the receive path: {e:?}"),
                }
            }
            1 => {
                for _ in 0..msg.first().map_or(1, |k| k % 8) {
                    now += STEP_US;
                    s.update(Time::from_micros(now), &mut l).unwrap();
                    twin.update(Time::from_micros(now), &mut twin_link).unwrap();
                }
            }
            3 => {
                // The link holds a Snapshot unsent, as the connection's floor does, or lets it go.
                let queued = msg.first().is_some_and(|b| b % 2 == 1);
                l.queued = queued;
                twin_link.queued = queued;
            }
            _ => {
                let next = peer + 2;
                for (x, link) in [(&mut s, &mut l), (&mut twin, &mut twin_link)] {
                    x.leave(peer).unwrap();
                    x.join(next, PlayerId([1; 32]), link).unwrap();
                }
                peer = next;
            }
        }
    }
    run_on(&mut s, &mut l, now);
    run_on(&mut twin, &mut twin_link, now);
    assert_eq!(l.sent, twin_link.sent, "a FATAL Input changed something");
    assert_eq!(s.player_stats(peer), twin.player_stats(peer));
    assert_eq!(s.player_stats(2), twin.player_stats(2));
    assert_eq!(s.next_deadline(), twin.next_deadline());
    // Clean at the top, a deep neutral is the client's, never the session's.
    assert_eq!(
        s.session_end(),
        None,
        "a view-dependent neutral ended the session"
    );
});
