//! The reliability plaintext of wire v2 (PROTOCOL v2 P.5; P.7 steps 11 and 12; C6v2): its decoder
//! and writer. Owned by M2-WP14 (M2-E3). Security-class.
//!
//! The decoder takes untrusted, authenticated bytes and never allocates: it walks the plaintext
//! once, hands each message to a visitor, and every failure is one [`FatalCause`]. Judging the
//! body against the connection's state is the caller's: the visitor only records.

use netcore_base::codec::{CodecError, Writer, decode_var_u32, var_u32_len};

use super::{FatalCause, MAX_PLAINTEXT_UDP, MAX_PLAINTEXT_WT, Profile, Role};

/// The reliability header: `u16 ack ‖ u32 ackBits`.
pub const RELIABILITY_HEADER_LEN: usize = 6;
/// The body ceiling on UDP (P.2).
pub const BODY_CEILING_UDP: usize = MAX_PLAINTEXT_UDP - RELIABILITY_HEADER_LEN;
/// The body ceiling on WebTransport (P.2).
pub const BODY_CEILING_WT: usize = MAX_PLAINTEXT_WT - RELIABILITY_HEADER_LEN;
/// A path frame's data bytes (P.5).
pub const PATH_DATA_LEN: usize = 8;
/// The largest extension body (P.5).
pub const MAX_EXTENSION_BODY: u32 = 255;
/// The largest `ack_delay`, in 8 µs units (P.5).
pub const MAX_ACK_DELAY_UNITS: u32 = 12_500;
/// The datagram size a path frame must arrive in (P.7 step 12): `MAX_DATAGRAM`.
pub const PATH_FRAME_DATAGRAM: usize = 1200;

const KIND_UNRELIABLE: u8 = 0;
const KIND_FRAGMENT: u8 = 1;
const KIND_FINAL: u8 = 2;
const KIND_PADDING: u8 = 3;
const KIND_PING: u8 = 4;
const KIND_PATH_CHALLENGE: u8 = 5;
const KIND_PATH_RESPONSE: u8 = 6;
const KIND_EXTENSION_FIRST: u8 = 0x40;
const EXT_ECN: u8 = 0x40;
const EXT_ACK_DELAY: u8 = 0x41;

/// What a message's parse needs from the receive path (P.7 step 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseCtx {
    /// The whole datagram's size: a path frame in one under `MAX_DATAGRAM` is FATAL.
    pub datagram_len: usize,
    /// The role of the endpoint receiving this plaintext.
    pub receiver: Role,
    /// The connection's profile.
    pub profile: Profile,
}

/// One message of a body, borrowed from the plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyMessage<'a> {
    /// Kind 0.
    Unreliable(&'a [u8]),
    /// Kinds 1 and 2.
    Fragment {
        /// The fragment id.
        id: u32,
        /// Its chunk; empty only in a final fragment.
        chunk: &'a [u8],
        /// Kind 2.
        is_final: bool,
    },
    /// Kind 4.
    Ping,
    /// Kind 5, received by a client only.
    PathChallenge([u8; PATH_DATA_LEN]),
    /// Kind 6, received by a server only.
    PathResponse([u8; PATH_DATA_LEN]),
}

/// The body's fixed-size summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BodySummary {
    /// `ack`.
    pub ack: u16,
    /// `ackBits`.
    pub ack_bits: u32,
    /// The ECN counts extension: `[ect0, ect1, ce]`.
    pub ecn: Option<[u32; 3]>,
    /// The `ack_delay` extension, in 8 µs units.
    pub ack_delay: Option<u16>,
    /// Unknown extensions skipped (`extension_skipped`).
    pub extensions_skipped: u32,
    /// A message of kind 0, 1, 2, 4, 5 or 6 (P.5).
    pub ack_eliciting: bool,
    /// A message of kind 0, 1 or 2.
    pub carries_data: bool,
}

fn varu(rest: &[u8]) -> Result<(u32, usize), FatalCause> {
    decode_var_u32(rest).map_err(|e| match e {
        CodecError::Truncated | CodecError::BufferTooSmall => FatalCause::Truncated,
        CodecError::NonCanonicalVarint
        | CodecError::OutOfRange
        | CodecError::OverMaximum
        | CodecError::TrailingBytes => FatalCause::NonCanonical,
    })
}

fn ecn_body(body: &[u8]) -> Option<[u32; 3]> {
    let mut at = 0usize;
    let mut out = [0u32; 3];
    for slot in &mut out {
        let (v, n) = decode_var_u32(body.get(at..)?).ok()?;
        *slot = v;
        at = at.checked_add(n)?;
    }
    (at == body.len()).then_some(out)
}

fn ack_delay_body(body: &[u8]) -> Option<u16> {
    let (v, n) = decode_var_u32(body).ok()?;
    if n != body.len() || v > MAX_ACK_DELAY_UNITS {
        return None;
    }
    u16::try_from(v).ok()
}

/// A length-prefixed run at the start of `rest`: the bytes, and the slice after them. A length
/// from the wire is bounded by the bytes remaining, never trusted.
fn var_bytes(rest: &[u8]) -> Result<(&[u8], &[u8]), FatalCause> {
    let (len, n) = varu(rest)?;
    let after = rest.get(n..).ok_or(FatalCause::Truncated)?;
    let len = usize::try_from(len).map_err(|_| FatalCause::Truncated)?;
    after.split_at_checked(len).ok_or(FatalCause::Truncated)
}

/// P.7 steps 11 and 12 for one authenticated plaintext. `visit` sees each message in wire order;
/// on an `Err` it may have seen some, so it only records. Never panics, whatever the bytes.
///
/// # Errors
/// The [`FatalCause`] P.7 and P.11 name: `body_size`, `kind`, `truncated`, `empty_chunk`,
/// `padding`, `path`, `extension` or `noncanonical`.
pub fn parse_reliable_v2<'a>(
    plain: &'a [u8],
    ctx: ParseCtx,
    visit: &mut impl FnMut(BodyMessage<'a>),
) -> Result<BodySummary, FatalCause> {
    let ceiling = match ctx.profile {
        Profile::Sealed => MAX_PLAINTEXT_UDP,
        Profile::TransportSecured => MAX_PLAINTEXT_WT,
    };
    if plain.len() > ceiling {
        return Err(FatalCause::BodySize);
    }
    let Some((header, mut rest)) = plain.split_first_chunk::<RELIABILITY_HEADER_LEN>() else {
        return Err(FatalCause::BodySize);
    };
    let [a0, a1, b0, b1, b2, b3] = *header;
    let mut s = BodySummary {
        ack: u16::from_le_bytes([a0, a1]),
        ack_bits: u32::from_le_bytes([b0, b1, b2, b3]),
        ..BodySummary::default()
    };
    while let Some((&kind, after_kind)) = rest.split_first() {
        rest = after_kind;
        match kind {
            KIND_UNRELIABLE => {
                let (bytes, after) = var_bytes(rest)?;
                rest = after;
                visit(BodyMessage::Unreliable(bytes));
                s.ack_eliciting = true;
                s.carries_data = true;
            }
            KIND_FRAGMENT | KIND_FINAL => {
                let (id, n) = varu(rest)?;
                let after_id = rest.get(n..).ok_or(FatalCause::Truncated)?;
                let (chunk, after) = var_bytes(after_id)?;
                rest = after;
                if kind == KIND_FRAGMENT && chunk.is_empty() {
                    return Err(FatalCause::EmptyChunk);
                }
                visit(BodyMessage::Fragment {
                    id,
                    chunk,
                    is_final: kind == KIND_FINAL,
                });
                s.ack_eliciting = true;
                s.carries_data = true;
            }
            KIND_PADDING => {
                if rest.iter().any(|b| *b != 0) {
                    return Err(FatalCause::Padding);
                }
                rest = &[];
            }
            KIND_PING => {
                visit(BodyMessage::Ping);
                s.ack_eliciting = true;
            }
            KIND_PATH_CHALLENGE | KIND_PATH_RESPONSE => {
                let Some((data, after)) = rest.split_first_chunk::<PATH_DATA_LEN>() else {
                    return Err(FatalCause::Path);
                };
                rest = after;
                let wrong_way = match ctx.receiver {
                    Role::Server => kind == KIND_PATH_CHALLENGE,
                    Role::Client => kind == KIND_PATH_RESPONSE,
                };
                if wrong_way
                    || ctx.datagram_len < PATH_FRAME_DATAGRAM
                    || ctx.profile == Profile::TransportSecured
                {
                    return Err(FatalCause::Path);
                }
                visit(if kind == KIND_PATH_CHALLENGE {
                    BodyMessage::PathChallenge(*data)
                } else {
                    BodyMessage::PathResponse(*data)
                });
                s.ack_eliciting = true;
            }
            k if k >= KIND_EXTENSION_FIRST => {
                let (len, n) = match varu(rest) {
                    Ok(v) => v,
                    Err(FatalCause::NonCanonical) => return Err(FatalCause::NonCanonical),
                    Err(_) => return Err(FatalCause::Extension),
                };
                if len > MAX_EXTENSION_BODY {
                    return Err(FatalCause::Extension);
                }
                let after_len = rest.get(n..).ok_or(FatalCause::Extension)?;
                let len = usize::try_from(len).map_err(|_| FatalCause::Extension)?;
                let (ext, after) = after_len
                    .split_at_checked(len)
                    .ok_or(FatalCause::Extension)?;
                rest = after;
                match k {
                    EXT_ECN => {
                        if s.ecn.is_some() {
                            return Err(FatalCause::Extension);
                        }
                        s.ecn = Some(ecn_body(ext).ok_or(FatalCause::Extension)?);
                    }
                    EXT_ACK_DELAY => {
                        if s.ack_delay.is_some() {
                            return Err(FatalCause::Extension);
                        }
                        s.ack_delay = Some(ack_delay_body(ext).ok_or(FatalCause::Extension)?);
                    }
                    _ => s.extensions_skipped = s.extensions_skipped.wrapping_add(1),
                }
            }
            _ => return Err(FatalCause::Kind),
        }
    }
    Ok(s)
}

/// The wire size of an unreliable message of `len` bytes, or `None` over 2³² − 1.
#[must_use]
pub fn unreliable_size(len: usize) -> Option<usize> {
    let l = u32::try_from(len).ok()?;
    1usize.checked_add(var_u32_len(l))?.checked_add(len)
}

/// The wire size of an ECN counts extension: kind, a 1-byte length (the body is at most 15
/// bytes), then the body.
#[must_use]
pub fn ecn_size(counts: &[u32; 3]) -> usize {
    counts
        .iter()
        .fold(2usize, |a, c| a.wrapping_add(var_u32_len(*c)))
}

/// Writes the reliability header.
///
/// # Errors
/// [`CodecError::BufferTooSmall`].
pub fn write_reliable_header(
    w: &mut Writer<'_>,
    ack: u16,
    ack_bits: u32,
) -> Result<(), CodecError> {
    w.write_u16(ack)?;
    w.write_u32(ack_bits)
}

/// Writes one ECN counts extension.
///
/// # Errors
/// [`CodecError::BufferTooSmall`], or [`CodecError::OutOfRange`], which no three `u32`s reach.
pub fn write_ecn(w: &mut Writer<'_>, counts: &[u32; 3]) -> Result<(), CodecError> {
    let body = ecn_size(counts)
        .checked_sub(2)
        .ok_or(CodecError::OutOfRange)?;
    w.write_u8(EXT_ECN)?;
    w.write_var_u32(u32::try_from(body).map_err(|_| CodecError::OutOfRange)?)?;
    for c in counts {
        w.write_var_u32(*c)?;
    }
    Ok(())
}

/// Writes one unreliable message.
///
/// # Errors
/// [`CodecError::BufferTooSmall`], or [`CodecError::OutOfRange`] for a length over 2³² − 1.
pub fn write_unreliable(w: &mut Writer<'_>, payload: &[u8]) -> Result<(), CodecError> {
    w.write_u8(KIND_UNRELIABLE)?;
    w.write_var_u32(u32::try_from(payload.len()).map_err(|_| CodecError::OutOfRange)?)?;
    w.write_bytes(payload)
}

/// Writes one reliable fragment.
///
/// # Errors
/// [`CodecError::BufferTooSmall`], or [`CodecError::OutOfRange`] for a length over 2³² − 1.
pub fn write_fragment(
    w: &mut Writer<'_>,
    id: u32,
    chunk: &[u8],
    is_final: bool,
) -> Result<(), CodecError> {
    w.write_u8(if is_final { KIND_FINAL } else { KIND_FRAGMENT })?;
    w.write_var_u32(id)?;
    w.write_var_u32(u32::try_from(chunk.len()).map_err(|_| CodecError::OutOfRange)?)?;
    w.write_bytes(chunk)
}

/// Writes one ping.
///
/// # Errors
/// [`CodecError::BufferTooSmall`].
pub fn write_ping(w: &mut Writer<'_>) -> Result<(), CodecError> {
    w.write_u8(KIND_PING)
}

/// Writes a path challenge (`response` false) or response (`response` true).
///
/// # Errors
/// [`CodecError::BufferTooSmall`].
pub fn write_path_frame(
    w: &mut Writer<'_>,
    response: bool,
    data: &[u8; PATH_DATA_LEN],
) -> Result<(), CodecError> {
    w.write_u8(if response {
        KIND_PATH_RESPONSE
    } else {
        KIND_PATH_CHALLENGE
    })?;
    w.write_bytes(data)
}

/// Writes the padding message when `room` is at least 1: its kind, then zeros to fill `room`.
///
/// # Errors
/// [`CodecError::BufferTooSmall`].
pub fn write_padding(w: &mut Writer<'_>, room: usize) -> Result<(), CodecError> {
    if room == 0 {
        return Ok(());
    }
    w.write_u8(KIND_PADDING)?;
    for _ in 1..room {
        w.write_u8(0)?;
    }
    Ok(())
}
