//! The Rust side of the C9v2 trace target `0x29` `key_phase_trace_v2` (docs/m2/CONTRACTS.md C8v2,
//! C9v2; PROTOCOL v2 H.8, P.7 steps 3–6; M2-WP21 part 2's layout, erratum wording Q): one end of an
//! established sealed connection, its `SealedState` driven directly, the peer's packets sealed by
//! the trace under the phase it names. The payload and output are the TS engine's
//! (`ts/src/conformance/oracle/key-phase-v2.ts`), whose header comment is the layout.
//!
//! A close ends the trace with no state: TS's state moves past a violating packet and Rust's does
//! not, and neither is observable once the connection has closed.

use netcore_proto::conn::v2::{OpenDrop, SealedState};
use netcore_proto::keys::{IntegrityCounter, KeyUpdateThreshold, Secret, next_secret, packet_key};
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    Cid, KeyPhaseBit, Profile, SHORT_HEADER_LEN, ShortKind, read_short_header, seal_short,
};
use netcore_proto::{Counter, Time};

use crate::codec::{OutputWriter, PayloadReader};
use crate::harness::{Accepted, Decided, HarnessError};
use crate::traces::Marks;

const START_LIMIT: u64 = 1 << 43;
const LIMIT_53: u64 = 1 << 53;
const INTEGRITY_LIMIT: u64 = 1 << 36;
const MAX_PHASE: u32 = 64;
const MAX_PLAINTEXT: usize = 1200 - 27;
const MAX_DATAGRAM: usize = 1200;
/// `0x28`'s drop codes (erratum wording P).
const COUNTER: u8 = 22;
const OLD_PHASE: u8 = 36;
const PHASE: u8 = 37;
const REPLAYED: u8 = 38;
const FORGED: u8 = 39;
const INTERNAL: u8 = 40;
const MALFORMED: u8 = 2;

enum Event<'a> {
    Tx {
        kind: ShortKind,
        ack_of: Option<u64>,
        plaintext: &'a [u8],
    },
    Rx {
        phase: u32,
        counter: u64,
        kind: ShortKind,
        plaintext: &'a [u8],
        flip: Option<(u16, u8)>,
    },
    Ack(u64),
    Advance(u32),
}

struct Trace<'a> {
    start_ms: u64,
    cid: [u8; 8],
    send_secret: [u8; 32],
    receive_secret: [u8; 32],
    committed: u64,
    send_from: u64,
    grace_ms: u32,
    update_packets: u64,
    update_ms: u64,
    failures: u64,
    events: Vec<Event<'a>>,
}

fn kind(p: &mut PayloadReader<'_>) -> Option<ShortKind> {
    match p.enum_u8(2).ok()? {
        0 => Some(ShortKind::Data),
        _ => Some(ShortKind::Disconnect),
    }
}

fn plaintext<'a>(p: &mut PayloadReader<'a>) -> Option<&'a [u8]> {
    let b = p.bytes().ok()?;
    (b.len() <= MAX_PLAINTEXT).then_some(b)
}

fn below_53(p: &mut PayloadReader<'_>) -> Option<u64> {
    let v = p.u64().ok()?;
    (v < LIMIT_53).then_some(v)
}

fn parse(payload: &[u8]) -> Option<Trace<'_>> {
    let mut p = PayloadReader::new(payload);
    let start_ms = below_53(&mut p)?;
    let cid = p.fixed::<8>().ok()?;
    let send_secret = p.fixed::<32>().ok()?;
    let receive_secret = p.fixed::<32>().ok()?;
    let committed = below_53(&mut p)?;
    let send_from = below_53(&mut p)?;
    let grace_ms = p.u32().ok()?;
    let update_packets = below_53(&mut p)?;
    let update_ms = below_53(&mut p)?;
    let failures = below_53(&mut p)?;
    if start_ms >= START_LIMIT
        || update_packets < 1
        || !(1..START_LIMIT).contains(&update_ms)
        || failures >= INTEGRITY_LIMIT
    {
        return None;
    }
    let mut events = Vec::new();
    while !p.is_empty() {
        let e = match p.enum_u8(4).ok()? {
            0 => {
                let k = kind(&mut p)?;
                let ack_of = if p.present().ok()? {
                    Some(below_53(&mut p)?)
                } else {
                    None
                };
                if ack_of.is_some() && k != ShortKind::Data {
                    return None;
                }
                Event::Tx {
                    kind: k,
                    ack_of,
                    plaintext: plaintext(&mut p)?,
                }
            }
            1 => {
                let phase = p.u32().ok()?;
                if phase >= MAX_PHASE {
                    return None;
                }
                let counter = below_53(&mut p)?;
                let k = kind(&mut p)?;
                let plain = plaintext(&mut p)?;
                let flip = if p.present().ok()? {
                    let (offset, xor) = (p.u16().ok()?, p.u8().ok()?);
                    if xor == 0 {
                        return None;
                    }
                    Some((offset, xor))
                } else {
                    None
                };
                Event::Rx {
                    phase,
                    counter,
                    kind: k,
                    plaintext: plain,
                    flip,
                }
            }
            2 => Event::Ack(below_53(&mut p)?),
            _ => Event::Advance(p.u32().ok()?),
        };
        events.push(e);
    }
    Some(Trace {
        start_ms,
        cid,
        send_secret,
        receive_secret,
        committed,
        send_from,
        grace_ms,
        update_packets,
        update_ms,
        failures,
        events,
    })
}

fn time(ms: u64) -> Result<Time, HarnessError> {
    ms.checked_mul(1000)
        .map(Time::from_micros)
        .ok_or(HarnessError::Engine)
}

fn counter(v: u64) -> Result<Counter, HarnessError> {
    Counter::new(v).map_err(|_| HarnessError::Engine)
}

/// `0x29` key_phase_trace_v2.
#[allow(
    clippy::too_many_lines,
    reason = "one arm per event, in the layout's order"
)]
pub(crate) fn key_phase_trace_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let Some(t) = parse(payload) else {
        return Ok(Decided::Reject);
    };
    let mut now_ms = t.start_ms;
    let cid = Cid(t.cid);
    let mut state = SealedState::new(
        cid,
        &Secret::from_bytes(t.send_secret),
        &Secret::from_bytes(t.receive_secret),
        counter(t.committed)?,
        time(now_ms)?,
        t.grace_ms,
        KeyUpdateThreshold::for_test(
            t.update_packets,
            t.update_ms.checked_mul(1000).ok_or(HarnessError::Engine)?,
        ),
        IntegrityCounter::preset_for_test(t.failures),
    )
    .map_err(|_| HarnessError::Engine)?;
    let mut peer_secret = Secret::from_bytes(t.receive_secret);
    let mut peer_keys: Vec<Key> = vec![packet_key(&peer_secret).map_err(|_| HarnessError::Engine)?];
    let mut send_counter = t.send_from;
    let mut out = OutputWriter::new();
    let mut first_code = None;
    let mut last_field = None;
    let mut codes = Vec::new();
    let mut buf = [0u8; MAX_DATAGRAM];
    for e in &t.events {
        let now = time(now_ms)?;
        first_code.get_or_insert(out.len());
        let mut closed = false;
        match e {
            Event::Tx {
                kind,
                ack_of,
                plaintext,
            } => {
                if send_counter >= LIMIT_53 {
                    return Ok(Decided::Reject);
                }
                let end = SHORT_HEADER_LEN
                    .checked_add(plaintext.len())
                    .ok_or(HarnessError::Engine)?;
                buf.get_mut(SHORT_HEADER_LEN..end)
                    .ok_or(HarnessError::Engine)?
                    .copy_from_slice(plaintext);
                let ack = match ack_of {
                    Some(a) => Some(counter(*a)?),
                    None => None,
                };
                let n = state
                    .seal(
                        *kind,
                        counter(send_counter)?,
                        now,
                        ack,
                        &mut buf,
                        plaintext.len(),
                    )
                    .map_err(|_| HarnessError::Engine)?;
                send_counter = send_counter.checked_add(1).ok_or(HarnessError::Engine)?;
                let d = buf.get(..n).ok_or(HarnessError::Engine)?;
                out.u8(0);
                codes.push(0);
                out.u8(d.first().ok_or(HarnessError::Engine)? & 1);
                out.bytes(d)?;
            }
            Event::Rx {
                phase,
                counter: c,
                kind,
                plaintext,
                flip,
            } => {
                while peer_keys.len()
                    <= usize::try_from(*phase).map_err(|_| HarnessError::Engine)?
                {
                    peer_secret = next_secret(&peer_secret).map_err(|_| HarnessError::Engine)?;
                    peer_keys.push(packet_key(&peer_secret).map_err(|_| HarnessError::Engine)?);
                }
                let key = peer_keys
                    .get(usize::try_from(*phase).map_err(|_| HarnessError::Engine)?)
                    .ok_or(HarnessError::Engine)?;
                let end = SHORT_HEADER_LEN
                    .checked_add(plaintext.len())
                    .ok_or(HarnessError::Engine)?;
                buf.get_mut(SHORT_HEADER_LEN..end)
                    .ok_or(HarnessError::Engine)?
                    .copy_from_slice(plaintext);
                let n = seal_short(
                    *kind,
                    KeyPhaseBit::of_phase(u64::from(*phase)),
                    cid,
                    counter(*c)?,
                    key,
                    &mut buf,
                    plaintext.len(),
                )
                .map_err(|_| HarnessError::Engine)?;
                let mut data = buf.get(..n).ok_or(HarnessError::Engine)?.to_vec();
                if let Some((offset, xor)) = flip {
                    let Some(b) = data.get_mut(usize::from(*offset)) else {
                        return Ok(Decided::Reject);
                    };
                    *b ^= xor;
                }
                let Ok(header) = read_short_header(&data, Profile::Sealed) else {
                    out.u8(2);
                    codes.push(2);
                    out.u8(MALFORMED);
                    write_state(&mut out, &state)?;
                    last_field = out.len().checked_sub(1);
                    continue;
                };
                match state.open(&mut data, &header, now) {
                    Ok(o) if o.violation => {
                        out.u8(6);
                        codes.push(6);
                        closed = true;
                    }
                    Ok(o) => {
                        out.u8(4);
                        codes.push(4);
                        out.u64(o.counter.get());
                        out.bool(o.newest);
                        out.bytes(data.get(o.range).ok_or(HarnessError::Engine)?)?;
                    }
                    Err(OpenDrop::IntegrityLimit) => {
                        out.u8(7);
                        codes.push(7);
                        closed = true;
                    }
                    Err(drop) => {
                        out.u8(2);
                        codes.push(2);
                        out.u8(match drop {
                            OpenDrop::Counter => COUNTER,
                            OpenDrop::Replayed => REPLAYED,
                            OpenDrop::OldPhase => OLD_PHASE,
                            OpenDrop::Phase => PHASE,
                            OpenDrop::Forged => FORGED,
                            OpenDrop::IntegrityLimit | OpenDrop::Internal => INTERNAL,
                        });
                    }
                }
            }
            Event::Ack(c) => {
                state.on_ack(counter(*c)?);
                out.u8(0);
                codes.push(0);
            }
            Event::Advance(ms) => {
                now_ms = now_ms
                    .checked_add(u64::from(*ms))
                    .ok_or(HarnessError::Engine)?;
                if now_ms >= START_LIMIT {
                    return Ok(Decided::Reject);
                }
                state.erase_expired(time(now_ms)?);
                out.u8(0);
                codes.push(0);
            }
        }
        if closed {
            // A close's result is its code alone: the output canary keeps the last field before it.
            break;
        }
        write_state(&mut out, &state)?;
        last_field = out.len().checked_sub(1);
    }
    Ok(Decided::Accept(Accepted::trace(
        out.finish(),
        Marks {
            first_code,
            last_field,
        },
        codes,
    )))
}

fn write_state(out: &mut OutputWriter, s: &SealedState) -> Result<(), HarnessError> {
    out.u64(s.send_phase());
    out.u64(s.receive_phase());
    out.u64(s.first_m().get());
    out.u64(s.highest().ok_or(HarnessError::Engine)?);
    out.u64(s.failures());
    Ok(())
}
