//! The trace targets' binary layouts (CONTRACTS.md C9 `0x0C`–`0x0E`): payload to the
//! engine's parsed trace, the engine's results to the output layout, and the reverse
//! payload encoders that the seed corpus and the property tests build traces with.
//!
//! The engine itself judges each trace's domain; the parsers here judge only what the
//! layout fixes (widths, tags, presence flags, counts, the 2⁵³ bounds C9 states on Unix ms
//! and the receiver trace's n), as the TS oracle's parsers do.

use crate::codec::{CountOverflow, OutputWriter, ParseError, PayloadReader};
use crate::engine::{
    AddressPhase, Choice, ClientState, ConnCode, ConnEvent, ConnOutput, ConnTrace, DeliveryKind,
    InitState, KeyDir, MAX_TOKENS, ReceiverEvent, ReceiverResult, ReceiverTrace, ReplayOp,
    RxOutcome, SERVER_ENTROPY_PER_TOKEN, TraceToken, TraceTransmit, WindowState,
};

/// The smallest header token: every fixed field, and empty counted fields.
const MIN_TOKEN_BYTES: usize = 4 + 4 + 12 + 4 + 32 + 32 + 4 + 8;

/// Where the canaries act in an encoded trace output (C9 › Liveness).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// The first event's code, when there is an event.
    pub first_code: Option<usize>,
    /// The last output byte that is not an event code, when there is one: `0x0C`'s last
    /// result, `0x0D`'s last byte of the last result that has fields, `0x0E`'s last byte.
    pub last_field: Option<usize>,
}

// ------------------------------------------------------------------------------------
// 0x0C

/// Parses a `0x0C` payload: ops until the payload ends, each `op u8 (0 check, 1 commit),
/// counter u64`.
///
/// # Errors
/// [`ParseError`].
pub fn parse_replay_ops(payload: &[u8]) -> Result<Vec<ReplayOp>, ParseError> {
    let mut p = PayloadReader::new(payload);
    let mut ops = Vec::new();
    while !p.is_empty() {
        let op = p.enum_u8(2)?;
        let counter = p.u64()?;
        ops.push(if op == 0 {
            ReplayOp::Check(counter)
        } else {
            ReplayOp::Commit(counter)
        });
    }
    Ok(ops)
}

/// Encodes `0x0C`'s output: one bool per op, with no count (C9 writes no list here).
#[must_use]
pub fn encode_replay_results(results: &[bool]) -> (Vec<u8>, Marks) {
    let mut out = OutputWriter::new();
    for r in results {
        out.bool(*r);
    }
    let len = out.len();
    let marks = Marks {
        first_code: (len > 0).then_some(0),
        last_field: len.checked_sub(1),
    };
    (out.finish(), marks)
}

/// Encodes ops as a `0x0C` payload.
#[must_use]
pub fn encode_replay_ops(ops: &[ReplayOp]) -> Vec<u8> {
    let mut out = OutputWriter::new();
    for op in ops {
        let (tag, counter) = match *op {
            ReplayOp::Check(c) => (0, c),
            ReplayOp::Commit(c) => (1, c),
        };
        out.u8(tag);
        out.u64(counter);
    }
    out.finish()
}

// ------------------------------------------------------------------------------------
// 0x0D

/// Parses a `0x0D` payload: maxMessage u32; init opt {n u64, acked u64, hasRemote bool,
/// remoteSeq u16, bits u32, nextExpected u64}; then tagged events until the payload ends.
///
/// # Errors
/// [`ParseError`]; init's u64 fields at or above 2⁵³ are [`ParseError::OutOfDomain`], as
/// for the TS oracle, which holds them as Numbers.
pub fn parse_receiver_trace(payload: &[u8]) -> Result<ReceiverTrace, ParseError> {
    let mut p = PayloadReader::new(payload);
    let max_message = p.u32()?;
    let init = if p.present()? {
        Some(InitState {
            n: p.u64_below_2p53()?,
            acked: p.u64_below_2p53()?,
            has_remote: p.bool()?,
            remote_seq: p.u16()?,
            bits: p.u32()?,
            next_expected: p.u64_below_2p53()?,
        })
    } else {
        None
    };
    let mut events = Vec::new();
    while !p.is_empty() {
        events.push(if p.enum_u8(2)? == 0 {
            ReceiverEvent::Tx { count: p.u16()? }
        } else {
            ReceiverEvent::Rx {
                plaintext: p.bytes()?.to_vec(),
            }
        });
    }
    Ok(ReceiverTrace {
        max_message,
        init,
        events,
    })
}

/// Encodes `0x0D`'s output: per result a code (0 tx OK, 1 tx FATAL, 3 IGNORE-AFTER-AUTH,
/// 4 ACCEPT, 5 FATAL), then for 3 and 4 the deliveries, the acknowledged seqs, ack and
/// ackBits.
///
/// # Errors
/// [`CountOverflow`].
pub fn encode_receiver_results(
    results: &[ReceiverResult],
) -> Result<(Vec<u8>, Marks), CountOverflow> {
    let mut out = OutputWriter::new();
    let mut marks = Marks::default();
    for r in results {
        if marks.first_code.is_none() {
            marks.first_code = Some(out.len());
        }
        let (code, outcome) = match r {
            ReceiverResult::TxOk => (0, None),
            ReceiverResult::TxFatal => (1, None),
            ReceiverResult::IgnoreAfterAuth(o) => (3, Some(o)),
            ReceiverResult::Accept(o) => (4, Some(o)),
            ReceiverResult::Fatal => (5, None),
        };
        out.u8(code);
        if let Some(o) = outcome {
            write_rx_outcome(&mut out, o)?;
            marks.last_field = out.len().checked_sub(1);
        }
    }
    Ok((out.finish(), marks))
}

fn write_rx_outcome(out: &mut OutputWriter, o: &RxOutcome) -> Result<(), CountOverflow> {
    out.count(o.deliveries.len())?;
    for (kind, bytes) in &o.deliveries {
        out.u8(match kind {
            DeliveryKind::Unreliable => 0,
            DeliveryKind::Reliable => 1,
        });
        out.bytes(bytes)?;
    }
    out.count(o.acknowledged.len())?;
    for s in &o.acknowledged {
        out.u64(*s);
    }
    out.u16(o.ack);
    out.u32(o.ack_bits);
    Ok(())
}

/// Encodes a receiver trace as a `0x0D` payload.
///
/// # Errors
/// [`CountOverflow`] for a plaintext over `u32::MAX` bytes.
pub fn encode_receiver_trace(t: &ReceiverTrace) -> Result<Vec<u8>, CountOverflow> {
    let mut out = OutputWriter::new();
    out.u32(t.max_message);
    match &t.init {
        None => out.u8(0),
        Some(i) => {
            out.u8(1);
            out.u64(i.n);
            out.u64(i.acked);
            out.bool(i.has_remote);
            out.u16(i.remote_seq);
            out.u32(i.bits);
            out.u64(i.next_expected);
        }
    }
    for e in &t.events {
        match e {
            ReceiverEvent::Tx { count } => {
                out.u8(0);
                out.u16(*count);
            }
            ReceiverEvent::Rx { plaintext } => {
                out.u8(1);
                out.bytes(plaintext)?;
            }
        }
    }
    Ok(out.finish())
}

// ------------------------------------------------------------------------------------
// 0x0E

fn parse_token(p: &mut PayloadReader<'_>) -> Result<TraceToken, ParseError> {
    Ok(TraceToken {
        client_id: p.u32()?,
        expires_at: p.u32()?,
        nonce: p.fixed()?,
        address: p.bytes()?.to_vec(),
        c2s_key: p.fixed()?,
        s2c_key: p.fixed()?,
        user_data: p.bytes()?.to_vec(),
        client_entropy: p.fixed()?,
    })
}

fn token_index(p: &mut PayloadReader<'_>, token_count: usize) -> Result<u8, ParseError> {
    let t = p.u8()?;
    if usize::from(t) >= token_count {
        return Err(ParseError::OutOfDomain);
    }
    Ok(t)
}

fn parse_choice(p: &mut PayloadReader<'_>, token_count: usize) -> Result<Choice, ParseError> {
    Ok(match p.enum_u8(6)? {
        0 => Choice::Deliver,
        1 => Choice::Replay { index: p.u16()? },
        2 => Choice::Corrupt {
            index: p.u16()?,
            offset: p.u16()?,
            xor: p.u8()?,
        },
        3 => {
            let ty = p.u8()?;
            let counter = p.u64()?;
            let token = token_index(p, token_count)?;
            let key = if p.enum_u8(2)? == 0 {
                KeyDir::C2s
            } else {
                KeyDir::S2c
            };
            Choice::Seal {
                ty,
                counter,
                token,
                key,
                plaintext: p.bytes()?.to_vec(),
            }
        }
        4 => Choice::Disconnect {
            token: token_index(p, token_count)?,
        },
        _ => Choice::Raw {
            bytes: p.bytes()?.to_vec(),
        },
    })
}

/// Parses a `0x0E` payload: the header, then events until the payload ends.
///
/// # Errors
/// [`ParseError`]: besides the layout, a token count outside 1..=4, a target with no
/// client, a source above 3, a token index past the token count, and a Unix time at or
/// above 2⁵³ do not parse (C9). The engine judges the rest of the domain.
pub fn parse_conn_trace(payload: &[u8]) -> Result<ConnTrace, ParseError> {
    let mut p = PayloadReader::new(payload);
    let max_ttl = p.u32()?;
    let public_address = p.bytes()?.to_vec();
    let max_c2s = p.u32()?;
    let count = p.list_count(MIN_TOKEN_BYTES)?;
    if !(1..=MAX_TOKENS).contains(&count) {
        return Err(ParseError::OutOfDomain);
    }
    let mut tokens = Vec::with_capacity(count);
    for _ in 0..count {
        tokens.push(parse_token(&mut p)?);
    }
    let entropy: [u8; SERVER_ENTROPY_PER_TOKEN] = p.fixed()?;
    let mut server_entropy = entropy.to_vec();
    for _ in 1..count {
        let more: [u8; SERVER_ENTROPY_PER_TOKEN] = p.fixed()?;
        server_entropy.extend_from_slice(&more);
    }
    let mut events = Vec::new();
    while !p.is_empty() {
        let target = p.u8()?;
        if usize::from(target) > count {
            return Err(ParseError::OutOfDomain);
        }
        let source = p.u8()?;
        if source > 3 {
            return Err(ParseError::OutOfDomain);
        }
        let unix = if target == 0 {
            Some(p.u64_below_2p53()?)
        } else {
            None
        };
        let choice = parse_choice(&mut p, count)?;
        events.push(ConnEvent {
            target,
            source,
            unix,
            choice,
        });
    }
    Ok(ConnTrace {
        max_ttl,
        public_address,
        max_c2s,
        tokens,
        server_entropy,
        events,
    })
}

fn write_window(out: &mut OutputWriter, w: Option<&WindowState>) -> Result<(), CountOverflow> {
    match w {
        None => out.u8(0),
        Some(w) => {
            out.u8(1);
            out.u64(w.h);
            out.count(w.committed.len())?;
            for c in &w.committed {
                out.u64(*c);
            }
        }
    }
    Ok(())
}

fn write_transmits(out: &mut OutputWriter, ts: &[TraceTransmit]) -> Result<(), CountOverflow> {
    out.count(ts.len())?;
    for t in ts {
        out.u8(t.sender);
        out.u8(t.destination);
        out.bytes(&t.datagram)?;
    }
    Ok(())
}

/// The C9 byte of a connection-trace code.
#[must_use]
pub const fn conn_code_byte(code: ConnCode) -> u8 {
    match code {
        ConnCode::Ignore => 2,
        ConnCode::IgnoreAfterAuth => 3,
        ConnCode::Accept => 4,
        ConnCode::Fatal => 5,
        ConnCode::NoDatagram => 6,
        ConnCode::EntropyRefused => 7,
    }
}

/// Encodes `0x0E`'s output: the initial transmits, then per event its code, the server's
/// canonical state, each client's, and the transmits drained after it.
///
/// # Errors
/// [`CountOverflow`].
pub fn encode_conn_output(o: &ConnOutput) -> Result<(Vec<u8>, Marks), CountOverflow> {
    let mut out = OutputWriter::new();
    let mut marks = Marks::default();
    write_transmits(&mut out, &o.initial)?;
    for r in &o.results {
        if marks.first_code.is_none() {
            marks.first_code = Some(out.len());
        }
        out.u8(conn_code_byte(r.code));
        out.u64(r.server.token_time);
        for a in &r.server.addresses {
            match a {
                AddressPhase::None => out.u8(0),
                AddressPhase::Handshake => out.u8(1),
                AddressPhase::Connected { client_id, window } => {
                    out.u8(2);
                    out.u32(*client_id);
                    write_window(&mut out, window.as_ref())?;
                }
            }
        }
        out.count(r.server.used_tokens.len())?;
        for u in &r.server.used_tokens {
            out.fixed(&u.nonce);
            out.u8(u.source);
            out.u32(u.expires_at);
        }
        for c in &r.clients {
            match c {
                ClientState::Requesting(w) => {
                    out.u8(0);
                    write_window(&mut out, w.as_ref())?;
                }
                ClientState::Responding(w) => {
                    out.u8(1);
                    write_window(&mut out, w.as_ref())?;
                }
                ClientState::Connected(w) => {
                    out.u8(2);
                    write_window(&mut out, w.as_ref())?;
                }
                // A closed client writes no window field, not even a presence flag.
                ClientState::Closed => out.u8(3),
            }
        }
        write_transmits(&mut out, &r.transmits)?;
    }
    marks.last_field = out.len().checked_sub(1);
    Ok((out.finish(), marks))
}

/// Encodes a connection trace as a `0x0E` payload.
///
/// # Errors
/// [`CountOverflow`] for a byte string over `u32::MAX` bytes.
pub fn encode_conn_trace(t: &ConnTrace) -> Result<Vec<u8>, CountOverflow> {
    let mut out = OutputWriter::new();
    out.u32(t.max_ttl);
    out.bytes(&t.public_address)?;
    out.u32(t.max_c2s);
    out.count(t.tokens.len())?;
    for k in &t.tokens {
        out.u32(k.client_id);
        out.u32(k.expires_at);
        out.fixed(&k.nonce);
        out.bytes(&k.address)?;
        out.fixed(&k.c2s_key);
        out.fixed(&k.s2c_key);
        out.bytes(&k.user_data)?;
        out.fixed(&k.client_entropy);
    }
    out.fixed(&t.server_entropy);
    for e in &t.events {
        out.u8(e.target);
        out.u8(e.source);
        if let Some(u) = e.unix {
            out.u64(u);
        }
        match &e.choice {
            Choice::Deliver => out.u8(0),
            Choice::Replay { index } => {
                out.u8(1);
                out.u16(*index);
            }
            Choice::Corrupt { index, offset, xor } => {
                out.u8(2);
                out.u16(*index);
                out.u16(*offset);
                out.u8(*xor);
            }
            Choice::Seal {
                ty,
                counter,
                token,
                key,
                plaintext,
            } => {
                out.u8(3);
                out.u8(*ty);
                out.u64(*counter);
                out.u8(*token);
                out.u8(match key {
                    KeyDir::C2s => 0,
                    KeyDir::S2c => 1,
                });
                out.bytes(plaintext)?;
            }
            Choice::Disconnect { token } => {
                out.u8(4);
                out.u8(*token);
            }
            Choice::Raw { bytes } => {
                out.u8(5);
                out.bytes(bytes)?;
            }
        }
    }
    Ok(out.finish())
}
