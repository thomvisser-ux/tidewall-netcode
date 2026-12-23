//! The Data plaintext codec: the reliability header and the message stream (PROTOCOL
//! §Reliability layer; Data steps 8 and 10).
//!
//! [`parse_packet`] and [`Messages`] are the one decoder of untrusted reliability bytes:
//! `Core::receive` runs exactly this code, and C9 `0x0B` drives it directly, so the decode
//! target and the receive path cannot disagree.

use core::ops::Range;

use netcore_base::codec::{CodecError, Reader, Writer, var_u32_len};

use super::error::PacketError;
use super::{HEADER_LEN, MAX_PLAINTEXT};

/// Message kind 0: an unreliable message.
pub(crate) const KIND_UNRELIABLE: u8 = 0;
/// Message kind 1: a non-final reliable fragment.
pub(crate) const KIND_FRAGMENT: u8 = 1;
/// Message kind 2: a final reliable fragment.
pub(crate) const KIND_FINAL: u8 = 2;

/// The reliability header of a Data plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketHeader {
    /// The low 16 bits of the sender's seq.
    pub seq: u16,
    /// The sender's `remoteSeq` when it sealed the packet.
    pub ack: u16,
    /// The sender's ack bits when it sealed the packet.
    pub ack_bits: u32,
}

/// One message of a Data body, borrowed from the plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Kind 0.
    Unreliable(&'a [u8]),
    /// Kind 1 (`is_final` false) or kind 2 (`is_final` true).
    Fragment {
        /// The fragment id.
        id: u32,
        /// The chunk; non-empty unless `is_final`.
        chunk: &'a [u8],
        /// Whether the fragment completes its message.
        is_final: bool,
    },
}

/// A message with its chunk's byte range inside the plaintext, for the receive path.
#[derive(Clone, Debug)]
pub(crate) struct RawMessage<'a> {
    /// `None` for an unreliable message, else the fragment id and final flag.
    pub(crate) fragment: Option<(u32, bool)>,
    /// The payload or chunk.
    pub(crate) bytes: &'a [u8],
    /// Where `bytes` lies in the plaintext.
    pub(crate) range: Range<usize>,
}

/// The messages of a Data body, in wire order (Data step 10).
///
/// It yields each message, or the first decode failure and then nothing: a body that fails
/// anywhere fails as a whole.
#[derive(Clone, Debug)]
pub struct Messages<'a> {
    reader: Reader<'a>,
    failed: bool,
}

/// Splits a Data plaintext into its header and messages, applying Data step 8: at least the
/// 8-byte header, and a body of at most 1167 bytes. The messages are decoded lazily (step
/// 10) by the returned iterator.
///
/// # Errors
/// [`PacketError::ShortHeader`] or [`PacketError::BodyTooLarge`].
pub fn parse_packet(plaintext: &[u8]) -> Result<(PacketHeader, Messages<'_>), PacketError> {
    if plaintext.len() < HEADER_LEN {
        return Err(PacketError::ShortHeader);
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(PacketError::BodyTooLarge);
    }
    let mut reader = Reader::new(plaintext);
    let header = PacketHeader {
        seq: reader.read_u16().map_err(PacketError::Codec)?,
        ack: reader.read_u16().map_err(PacketError::Codec)?,
        ack_bits: reader.read_u32().map_err(PacketError::Codec)?,
    };
    Ok((
        header,
        Messages {
            reader,
            failed: false,
        },
    ))
}

impl<'a> Messages<'a> {
    /// The next message with its byte range, or `None` at the end of the body.
    pub(crate) fn next_raw(&mut self) -> Option<Result<RawMessage<'a>, PacketError>> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let result = read_message(&mut self.reader);
        if result.is_err() {
            self.failed = true;
        }
        Some(result)
    }
}

impl<'a> Iterator for Messages<'a> {
    type Item = Result<Message<'a>, PacketError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_raw().map(|r| {
            r.map(|m| match m.fragment {
                None => Message::Unreliable(m.bytes),
                Some((id, is_final)) => Message::Fragment {
                    id,
                    chunk: m.bytes,
                    is_final,
                },
            })
        })
    }
}

/// Reads one message. A message's length is bounded only by the bytes remaining
/// (PROTOCOL Data step 10), so the length prefix is read as a plain `varU` and the bytes
/// must be present.
fn read_message<'a>(reader: &mut Reader<'a>) -> Result<RawMessage<'a>, PacketError> {
    let kind = reader.read_u8().map_err(PacketError::Codec)?;
    let fragment = match kind {
        KIND_UNRELIABLE => None,
        KIND_FRAGMENT | KIND_FINAL => Some((
            reader.read_var_u32().map_err(PacketError::Codec)?,
            kind == KIND_FINAL,
        )),
        other => return Err(PacketError::UnknownKind(other)),
    };
    let len = reader.read_var_u32().map_err(PacketError::Codec)?;
    // A length that does not fit in usize cannot be present in the input either.
    let len = usize::try_from(len)
        .map_err(|_| PacketError::Codec(netcore_base::codec::CodecError::Truncated))?;
    let start = reader.position();
    let bytes = reader.read_bytes(len).map_err(PacketError::Codec)?;
    let end = reader.position();
    if matches!(fragment, Some((_, false))) && bytes.is_empty() {
        return Err(PacketError::EmptyNonFinal);
    }
    Ok(RawMessage {
        fragment,
        bytes,
        range: start..end,
    })
}

/// Writes the reliability header: `u16 seq | u16 ack | u32 ackBits`. The one header
/// encoder: `write_packet` and [`encode_packet`] both use it.
pub(crate) fn write_header(w: &mut Writer<'_>, header: &PacketHeader) -> Result<(), CodecError> {
    w.write_u16(header.seq)?;
    w.write_u16(header.ack)?;
    w.write_u32(header.ack_bits)
}

/// Writes one message: `u8 kind | [varU id] | varBytes` (Data step 10's layout). The one
/// message encoder: `write_packet` and [`encode_packet`] both use it.
pub(crate) fn write_message(w: &mut Writer<'_>, message: &Message<'_>) -> Result<(), CodecError> {
    match *message {
        Message::Unreliable(payload) => {
            w.write_u8(KIND_UNRELIABLE)?;
            w.write_var_bytes(payload, u32::MAX)
        }
        Message::Fragment {
            id,
            chunk,
            is_final,
        } => {
            w.write_u8(if is_final { KIND_FINAL } else { KIND_FRAGMENT })?;
            w.write_var_u32(id)?;
            w.write_var_bytes(chunk, u32::MAX)
        }
    }
}

/// Encodes a decoded Data plaintext, the header then `messages` in order, into the start
/// of `out` and returns its length (test only: the C9 `0x0B` re-encoding check, SPEC
/// §4.10). It encodes what it is given and judges no Data step 8 or 10 rule; [`parse_packet`]
/// does. A canonical plaintext re-encodes to itself.
///
/// # Errors
/// [`CodecError::BufferTooSmall`] when `out` cannot hold the encoding (a length over
/// `u32::MAX` is [`CodecError::OverMaximum`]); what `out` then holds is unspecified.
#[cfg(any(test, feature = "test-hooks"))]
pub fn encode_packet(
    header: &PacketHeader,
    messages: &[Message<'_>],
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let mut w = Writer::new(out);
    write_header(&mut w, header)?;
    for m in messages {
        write_message(&mut w, m)?;
    }
    Ok(w.written()?.len())
}

/// The wire size of an unreliable message with a `len`-byte payload, or `None` when it
/// cannot be expressed (a length over `u32`).
pub(crate) fn unreliable_wire_len(len: usize) -> Option<usize> {
    let l32 = u32::try_from(len).ok()?;
    1usize.checked_add(var_u32_len(l32))?.checked_add(len)
}

/// The wire size of fragment `id` with a `len`-byte chunk.
pub(crate) fn fragment_wire_len(id: u32, len: usize) -> Option<usize> {
    let l32 = u32::try_from(len).ok()?;
    1usize
        .checked_add(var_u32_len(id))?
        .checked_add(var_u32_len(l32))?
        .checked_add(len)
}
