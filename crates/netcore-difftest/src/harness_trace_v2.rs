//! The Rust side of the C9v2 trace target `0x27` `receiver_trace_v2` (docs/m2/CONTRACTS.md C9v2;
//! PROTOCOL v2 P.5, P.7 steps 10–14; erratum wording B, decided by M2-WP21): it drives the C6v2
//! core directly, as `0x0D` drives C6's.
//!
//! Payload: receiver u8 (0 server, 1 client: which guarantee G is the receive window), maxMessage
//! u32 (≤ 2²⁰, the receive maximum), firstRemote u64 (< 2⁵³, the counter of the handshake packet
//! the endpoint committed: P.5's starting `remoteSeq`), then events until the payload ends, each a
//! tag u8: `0` tx, then count u16 (≥ 1); `1` rx, then counter u64 (< 2⁵³), newest u8 (0 or 1),
//! datagramBytes u16 (≤ 1200), ecn u8 (the IP codepoint, 0–3) and the plaintext `bytes`. The
//! profile is sealed: the core is the sealed profile's (C7v2), and the transport-secured decode
//! rules are `reliable_packet_v2`'s. The send side is fixed: maxSend 1159, its queue 1160, the
//! send history 256, from counter 0.
//!
//! Output: one result per event, a code u8 then its fields:
//! - `0` tx OK and `1` tx FATAL (S2, the send limit): no fields;
//! - `3` IGNORE-AFTER-AUTH (`stale`): no fields;
//! - `4` ACCEPT: deliveries [kind u8 (0 unreliable, 1 reliable), `bytes`] in delivery order;
//!   acknowledged [u64]; ackEliciting bool; carriesData bool; ackDelay opt u32; ecnApplied opt
//!   (3 × u32: the peer's counts this packet applied, as they arrived);
//!   ecnDecreased bool; extensionsSkipped u32; pathFrames [kind u8 (5 challenge, 6 response), 8
//!   bytes]; ack u16; ackBits u32;
//! - `5` FATAL: its P.11 cause u8.
//!
//! After the first FATAL, the remaining events yield nothing.

use netcore_proto::Counter;
use netcore_proto::reliable::v2::{
    ConfigV2, CoreV2, EcnCodepoint, PathFrame, PlanV2, RxCtx, RxOutcomeV2, WriteErrorV2,
};
use netcore_proto::reliable::{ConfigParams, DeliveryKind, MAX_PLAINTEXT};
use netcore_proto::wire::v2::Role;

use crate::codec::{OutputWriter, PayloadReader};
use crate::harness::{Accepted, Decided, HarnessError};
use crate::traces::Marks;

/// The send maximum of the trace endpoint: no event submits a message (WP10-T1's record: a
/// 2²⁰ ring per execution is most of a trace's setup).
const TRACE_MAX_SEND: u32 = 1159;
/// The trace endpoint's send history, `0x0D`'s.
const TRACE_SEND_HISTORY: u32 = 256;
/// Counters, Unix ms and the like stay below 2⁵³ (C9 Encoding rules).
const LIMIT_53: u64 = 1 << 53;

enum Event<'a> {
    Tx(u16),
    Rx {
        counter: u64,
        newest: bool,
        datagram: u16,
        ecn: u8,
        plaintext: &'a [u8],
    },
}

/// `0x27` receiver_trace_v2.
pub(crate) fn receiver_trace_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    let mut p = PayloadReader::new(payload);
    let (Ok(receiver), Ok(max_message), Ok(first_remote)) = (p.enum_u8(2), p.u32(), p.u64()) else {
        return Ok(Decided::Reject);
    };
    if max_message > 1 << 20 || first_remote >= LIMIT_53 {
        return Ok(Decided::Reject);
    }
    let mut events = Vec::new();
    while !p.is_empty() {
        let Ok(tag) = p.enum_u8(2) else {
            return Ok(Decided::Reject);
        };
        if tag == 0 {
            match p.u16() {
                Ok(n) if n >= 1 => events.push(Event::Tx(n)),
                _ => return Ok(Decided::Reject),
            }
            continue;
        }
        let (Ok(counter), Ok(newest), Ok(datagram), Ok(ecn), Ok(plaintext)) =
            (p.u64(), p.enum_u8(2), p.u16(), p.enum_u8(4), p.bytes())
        else {
            return Ok(Decided::Reject);
        };
        if counter >= LIMIT_53 || datagram > 1200 {
            return Ok(Decided::Reject);
        }
        events.push(Event::Rx {
            counter,
            newest: newest == 1,
            datagram,
            ecn,
            plaintext,
        });
    }
    let role = if receiver == 0 {
        Role::Server
    } else {
        Role::Client
    };
    let config = ConfigV2::new(
        ConfigParams {
            max_send: TRACE_MAX_SEND,
            max_receive: max_message,
            send_history: TRACE_SEND_HISTORY,
            reliable_queue_bytes: TRACE_MAX_SEND + 1,
            unreliable_queue_bytes: 2 * 1165,
        },
        role,
    )
    .map_err(|_| HarnessError::Engine)?;
    let zero = Counter::new(0).map_err(|_| HarnessError::Engine)?;
    let remote = Counter::new(first_remote).map_err(|_| HarnessError::Engine)?;
    let mut core = CoreV2::new(config, zero, remote).map_err(|_| HarnessError::Engine)?;
    let mut out = OutputWriter::new();
    let mut first_code = None;
    let mut last_field = None;
    let mut codes = Vec::new();
    let mut buf = [0u8; MAX_PLAINTEXT];
    let plan = PlanV2::default();
    'events: for e in events {
        first_code.get_or_insert(out.len());
        match e {
            Event::Tx(n) => {
                for _ in 0..n {
                    match core.write_packet(&plan, &mut buf) {
                        Ok(_) => {}
                        Err(WriteErrorV2::SendLimit) => {
                            out.u8(1);
                            codes.push(1);
                            break 'events;
                        }
                        Err(_) => return Err(HarnessError::Engine),
                    }
                }
                out.u8(0);
                codes.push(0);
            }
            Event::Rx {
                counter,
                newest,
                datagram,
                ecn,
                plaintext,
            } => {
                let counter = Counter::new(counter).map_err(|_| HarnessError::Engine)?;
                core.note_ecn(match ecn {
                    1 => EcnCodepoint::Ect1,
                    2 => EcnCodepoint::Ect0,
                    3 => EcnCodepoint::Ce,
                    _ => EcnCodepoint::NotEct,
                });
                let ctx = RxCtx {
                    counter,
                    newest,
                    datagram_len: usize::from(datagram),
                };
                let r = core
                    .receive(plaintext, ctx)
                    .map_err(|_| HarnessError::Engine)?;
                match r.outcome() {
                    RxOutcomeV2::Stale => {
                        out.u8(3);
                        codes.push(3);
                    }
                    RxOutcomeV2::Fatal(cause) => {
                        out.u8(5);
                        codes.push(5);
                        out.u8(u8::try_from(cause.code()).map_err(|_| HarnessError::Encode)?);
                        last_field = out.len().checked_sub(1);
                        break 'events;
                    }
                    RxOutcomeV2::Internal => return Err(HarnessError::Engine),
                    RxOutcomeV2::Accepted => {
                        out.u8(4);
                        codes.push(4);
                        let mut deliveries = Vec::new();
                        while let Some((kind, bytes)) = core.poll_delivery() {
                            deliveries.push((kind, bytes.to_vec()));
                        }
                        out.count(deliveries.len())?;
                        for (kind, bytes) in &deliveries {
                            out.u8(match kind {
                                DeliveryKind::Unreliable => 0,
                                DeliveryKind::Reliable => 1,
                            });
                            out.bytes(bytes)?;
                        }
                        let acked: Vec<u64> = r.acknowledged().collect();
                        out.count(acked.len())?;
                        for a in acked {
                            out.u64(a);
                        }
                        out.bool(r.ack_eliciting);
                        out.bool(r.carries_data);
                        match r.ack_delay {
                            Some(d) => {
                                out.u8(1);
                                out.u32(u32::from(d));
                            }
                            None => out.u8(0),
                        }
                        if r.ecn_applied {
                            out.u8(1);
                            for c in core.peer_ecn_wire() {
                                out.u32(c);
                            }
                        } else {
                            out.u8(0);
                        }
                        out.bool(r.ecn_decreased);
                        out.u32(r.extensions_skipped);
                        let frames = core.path_frames();
                        out.count(frames.len())?;
                        for f in frames {
                            let (kind, data) = match f {
                                PathFrame::Challenge(d) => (5, d),
                                PathFrame::Response(d) => (6, d),
                            };
                            out.u8(kind);
                            out.fixed(data);
                        }
                        let (ack, bits) = core.ack_state();
                        out.u16(ack);
                        out.u32(bits);
                        last_field = out.len().checked_sub(1);
                    }
                }
            }
        }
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
