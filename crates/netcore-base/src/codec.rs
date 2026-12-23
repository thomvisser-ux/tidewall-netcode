//! Reader, writer and varints (CONTRACTS.md C1; PROTOCOL §Primitive encodings).
//! Owned by WP1.
//!
//! Every decoder in netcore reads untrusted bytes through [`Reader`], so a hostile input
//! surfaces as a [`CodecError`], never as a panic, an out-of-bounds read or an allocation:
//! the crate is `no_std` without `alloc`, and both sides work over caller-owned slices.
//!
//! **Atomicity.** A read or write that fails leaves its [`Reader`] or [`Writer`] exactly as
//! it was, so a caller can report the error, or back out, without tracking partial progress.
//!
//! **Canonical varints.** `varU` is LEB128 of a `u32` in at most 5 bytes, canonical: a
//! multi-byte encoding ends in a non-zero byte, and a 5th byte is at most `0x0F`. So every
//! `u32` has exactly one accepted encoding, and accept ⇔ the input starts with `encode(v)`
//! for some `v` (proved by the Kani harnesses in `codec/proofs.rs`, CONTRACTS.md C11). The
//! decoder never reads a 6th byte. Reject classes, in the order they are judged per byte:
//! - the input ends inside the value: [`CodecError::Truncated`];
//! - a 5th byte with its continuation bit set (a 6-byte or longer encoding):
//!   [`CodecError::NonCanonicalVarint`];
//! - a 5th byte in `0x10..=0x7F` (a value of 2³² or more): [`CodecError::OutOfRange`];
//! - a final zero byte after the first (an over-long encoding):
//!   [`CodecError::NonCanonicalVarint`].
//!
//! **u64.** The `u64` primitive decodes its full range. Fields whose domain is narrower,
//! such as a counter below 2⁵³ (PROTOCOL §Keys, nonces and counters), are judged by the
//! layer that owns the field, never here.

use core::fmt;

use crate::ErrorCode;

/// A codec failure. `BufferTooSmall` is a writer's; the rest are decode failures, one per
/// reject class of CONTRACTS.md C8. A writer also refuses a value outside its field's
/// domain (a `tick+1` tick, a `varBytes` over its maximum, a `truncate` past the written
/// length) with `OutOfRange` or `OverMaximum`, as a decoder would refuse the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The caller's output slice cannot hold the encoding.
    BufferTooSmall,
    /// The input ended inside a value.
    Truncated,
    /// A varint used more bytes than its value needs.
    NonCanonicalVarint,
    /// A value lies outside its field's domain.
    OutOfRange,
    /// A length or count exceeds its field's maximum.
    OverMaximum,
    /// Bytes remain after a value that must end the input.
    TrailingBytes,
}

impl ErrorCode for CodecError {
    fn code(&self) -> u16 {
        match self {
            Self::BufferTooSmall => 0x0100,
            Self::Truncated => 0x0101,
            Self::NonCanonicalVarint => 0x0102,
            Self::OutOfRange => 0x0103,
            Self::OverMaximum => 0x0104,
            Self::TrailingBytes => 0x0105,
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BufferTooSmall => "output buffer too small",
            Self::Truncated => "input truncated",
            Self::NonCanonicalVarint => "non-canonical varint",
            Self::OutOfRange => "value out of range",
            Self::OverMaximum => "length or count over its maximum",
            Self::TrailingBytes => "trailing bytes",
        })
    }
}

impl core::error::Error for CodecError {}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

/// The longest `varU` encoding, in bytes (PROTOCOL §Primitive encodings).
pub const VAR_U32_MAX_LEN: usize = 5;

/// The highest tick a `tick+1` field carries: `varU(tick + 1)` holds at most 2³² − 1.
pub const TICK_MAX: i64 = 0xFFFF_FFFE;

/// The lowest tick a `tick+1` field carries: −1, "no tick".
pub const TICK_MIN: i64 = -1;

/// The first four `varU` groups: each one's bit shift, and the bytes used when it ends the
/// value. The 5th group (shift 28, 5 bytes) is judged apart, because it is the one byte
/// with its own canonical rule.
const LOW_GROUPS: [(u32, usize); 4] = [(0, 1), (7, 2), (14, 3), (21, 4)];

/// The number of bytes `varU` uses for `v`.
#[must_use]
pub const fn var_u32_len(v: u32) -> usize {
    match v {
        0..=0x7F => 1,
        0x80..=0x3FFF => 2,
        0x4000..=0x1F_FFFF => 3,
        0x20_0000..=0x0FFF_FFFF => 4,
        _ => 5,
    }
}

/// Fills `dst` with the `varU` groups of `v`. `dst` must be exactly
/// [`var_u32_len`]`(v)` bytes long: every byte but the last then carries the continuation
/// bit, and the last holds the top group.
fn fill_var_u32(v: u32, dst: &mut [u8]) {
    let mut rest = v;
    for slot in dst {
        // Masked to seven bits, so the low byte is the whole group.
        let [group, ..] = (rest & 0x7F).to_le_bytes();
        rest >>= 7;
        *slot = if rest == 0 { group } else { group | 0x80 };
    }
}

/// Writes the canonical `varU` encoding of `v` at the start of `out` and returns its
/// length. `out` is left untouched when it is too small.
///
/// # Errors
/// [`CodecError::BufferTooSmall`] when `out` is shorter than [`var_u32_len`]`(v)`.
pub fn encode_var_u32(v: u32, out: &mut [u8]) -> Result<usize, CodecError> {
    let len = var_u32_len(v);
    let dst = out.get_mut(..len).ok_or(CodecError::BufferTooSmall)?;
    fill_var_u32(v, dst);
    Ok(len)
}

/// Decodes a canonical `varU` from the start of `input`, returning the value, the number
/// of bytes it used and the rest of the input after it.
fn split_var_u32(input: &[u8]) -> Result<(u32, usize, &[u8]), CodecError> {
    let mut value: u32 = 0;
    let mut rest = input;
    for (shift, used) in LOW_GROUPS {
        let (&byte, tail) = rest.split_first().ok_or(CodecError::Truncated)?;
        rest = tail;
        // Seven bits at a shift of at most 21 stay below 2²⁸: no bit is lost.
        value |= u32::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            if byte == 0 && shift != 0 {
                return Err(CodecError::NonCanonicalVarint);
            }
            return Ok((value, used, rest));
        }
    }
    let (&byte, tail) = rest.split_first().ok_or(CodecError::Truncated)?;
    if byte & 0x80 != 0 {
        // A 6th byte would follow: longer than PROTOCOL's 5-byte bound.
        return Err(CodecError::NonCanonicalVarint);
    }
    if byte > 0x0F {
        // Bits 32 and up: a value of 2³² or more.
        return Err(CodecError::OutOfRange);
    }
    if byte == 0 {
        return Err(CodecError::NonCanonicalVarint);
    }
    // At most four bits at shift 28: exactly the top of the u32.
    value |= u32::from(byte) << 28;
    Ok((value, VAR_U32_MAX_LEN, tail))
}

/// Decodes a canonical `varU` from the start of `input` and returns the value and the
/// number of bytes it used. Bytes after the value are not examined.
///
/// # Errors
/// [`CodecError::Truncated`], [`CodecError::NonCanonicalVarint`] or
/// [`CodecError::OutOfRange`], as the module documentation describes.
pub fn decode_var_u32(input: &[u8]) -> Result<(u32, usize), CodecError> {
    let (value, used, _) = split_var_u32(input)?;
    Ok((value, used))
}

/// Zig-zag maps an `i32` onto a `u32` (`(v << 1) ^ (v >> 31)`, PROTOCOL `varI`), so small
/// magnitudes of either sign encode short.
#[must_use]
pub const fn zigzag_encode(v: i32) -> u32 {
    // The left shift drops the sign bit by design; the arithmetic right shift restores it
    // as all-ones or all-zeros.
    (v.wrapping_shl(1) ^ (v >> 31)).cast_unsigned()
}

/// The inverse of [`zigzag_encode`]. Every `u32` maps to exactly one `i32`.
#[must_use]
pub const fn zigzag_decode(n: u32) -> i32 {
    // `n & 1` is 0 or 1, so its negation is 0 or −1 (all ones) and never overflows.
    (n >> 1).cast_signed() ^ (n & 1).cast_signed().wrapping_neg()
}

/// Writes the `varI` encoding of `v` (zig-zag, then `varU`) at the start of `out` and
/// returns its length.
///
/// # Errors
/// [`CodecError::BufferTooSmall`] when `out` cannot hold the encoding.
pub fn encode_var_i32(v: i32, out: &mut [u8]) -> Result<usize, CodecError> {
    encode_var_u32(zigzag_encode(v), out)
}

/// Decodes a `varI` from the start of `input` and returns the value and the number of
/// bytes it used.
///
/// # Errors
/// As [`decode_var_u32`].
pub fn decode_var_i32(input: &[u8]) -> Result<(i32, usize), CodecError> {
    let (n, used) = decode_var_u32(input)?;
    Ok((zigzag_decode(n), used))
}

/// A bounded reader over a caller-owned input.
///
/// Every read returns a [`Result`]; a failed read leaves the reader unchanged. Byte-string
/// reads borrow from the input and never copy.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
    /// Bytes read so far. Every read advances it, by checked addition, by exactly the bytes
    /// it split off `rest`.
    position: usize,
}

impl<'a> Reader<'a> {
    /// A reader positioned at the start of `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            rest: input,
            position: 0,
        }
    }

    /// Commits a read that used `used` bytes and left `tail` unread.
    ///
    /// The position counts bytes of one slice, so it cannot exceed `usize::MAX`; were the
    /// addition ever to overflow, the read is refused with [`CodecError::OutOfRange`] and the
    /// reader is unchanged, rather than the count wrapping.
    const fn advance(&mut self, used: usize, tail: &'a [u8]) -> Result<(), CodecError> {
        let Some(position) = self.position.checked_add(used) else {
            return Err(CodecError::OutOfRange);
        };
        self.position = position;
        self.rest = tail;
        Ok(())
    }

    /// The number of bytes read so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// The number of bytes not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether every byte has been read.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The unread bytes, without consuming them.
    #[must_use]
    pub const fn peek_rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Consumes and returns every unread byte (a field that takes the rest of its input).
    ///
    /// # Errors
    /// None reachable; see [`CodecError::OutOfRange`] on the position count.
    pub const fn read_rest(&mut self) -> Result<&'a [u8], CodecError> {
        let rest = self.rest;
        match self.advance(rest.len(), &[]) {
            Ok(()) => Ok(rest),
            Err(e) => Err(e),
        }
    }

    /// Ends the read: the input must be exhausted.
    ///
    /// # Errors
    /// [`CodecError::TrailingBytes`] when bytes remain.
    pub const fn finish(self) -> Result<(), CodecError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }

    /// Reads exactly `n` raw bytes.
    ///
    /// # Errors
    /// [`CodecError::Truncated`] when fewer than `n` remain.
    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(CodecError::Truncated)?;
        self.advance(n, tail)?;
        Ok(head)
    }

    /// Reads a fixed-length raw field, such as a nonce or a key.
    ///
    /// # Errors
    /// [`CodecError::Truncated`] when fewer than `N` bytes remain.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let (head, tail) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(CodecError::Truncated)?;
        self.advance(N, tail)?;
        Ok(*head)
    }

    /// Reads a `u8`.
    ///
    /// # Errors
    /// [`CodecError::Truncated`].
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        self.read_array::<1>().map(u8::from_le_bytes)
    }

    /// Reads a little-endian `u16`.
    ///
    /// # Errors
    /// [`CodecError::Truncated`].
    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        self.read_array().map(u16::from_le_bytes)
    }

    /// Reads a little-endian `u32`.
    ///
    /// # Errors
    /// [`CodecError::Truncated`].
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        self.read_array().map(u32::from_le_bytes)
    }

    /// Reads a little-endian `u64`, over its full range.
    ///
    /// # Errors
    /// [`CodecError::Truncated`].
    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        self.read_array().map(u64::from_le_bytes)
    }

    /// Reads a little-endian `i32`.
    ///
    /// # Errors
    /// [`CodecError::Truncated`].
    pub fn read_i32(&mut self) -> Result<i32, CodecError> {
        self.read_array().map(i32::from_le_bytes)
    }

    /// Reads a `bool`: a `u8` that is 0 or 1.
    ///
    /// # Errors
    /// [`CodecError::Truncated`], or [`CodecError::OutOfRange`] for any other byte.
    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        let (&byte, tail) = self.rest.split_first().ok_or(CodecError::Truncated)?;
        let value = match byte {
            0 => false,
            1 => true,
            _ => return Err(CodecError::OutOfRange),
        };
        self.advance(1, tail)?;
        Ok(value)
    }

    /// Reads a canonical `varU`.
    ///
    /// # Errors
    /// As [`decode_var_u32`].
    pub fn read_var_u32(&mut self) -> Result<u32, CodecError> {
        let (value, used, tail) = split_var_u32(self.rest)?;
        self.advance(used, tail)?;
        Ok(value)
    }

    /// Reads a canonical `varU` that must not exceed `max`, for a length or a count.
    ///
    /// # Errors
    /// As [`decode_var_u32`], or [`CodecError::OverMaximum`] above `max`.
    pub fn read_var_u32_max(&mut self, max: u32) -> Result<u32, CodecError> {
        let (value, used, tail) = split_var_u32(self.rest)?;
        if value > max {
            return Err(CodecError::OverMaximum);
        }
        self.advance(used, tail)?;
        Ok(value)
    }

    /// Reads a `varI` (zig-zag `i32`).
    ///
    /// # Errors
    /// As [`decode_var_u32`].
    pub fn read_var_i32(&mut self) -> Result<i32, CodecError> {
        self.read_var_u32().map(zigzag_decode)
    }

    /// Reads a `varBytes` field whose length must not exceed `max`. The maximum is judged
    /// before the bytes are looked for, so an over-long length is
    /// [`CodecError::OverMaximum`] even when the input also ends early.
    ///
    /// # Errors
    /// As [`decode_var_u32`] for the length, [`CodecError::OverMaximum`] above `max`, or
    /// [`CodecError::Truncated`] when fewer bytes than the length remain.
    pub fn read_var_bytes(&mut self, max: u32) -> Result<&'a [u8], CodecError> {
        let (len, prefix_used, tail) = split_var_u32(self.rest)?;
        if len > max {
            return Err(CodecError::OverMaximum);
        }
        // A length that does not fit in usize cannot be present in the input either.
        let len = usize::try_from(len).map_err(|_| CodecError::Truncated)?;
        let (bytes, tail) = tail.split_at_checked(len).ok_or(CodecError::Truncated)?;
        let used = prefix_used.checked_add(len).ok_or(CodecError::OutOfRange)?;
        self.advance(used, tail)?;
        Ok(bytes)
    }

    /// Reads a `tick+1` field and returns the tick, in [[`TICK_MIN`], [`TICK_MAX`]].
    ///
    /// # Errors
    /// As [`decode_var_u32`]. A failed read leaves the reader unchanged.
    pub fn read_tick_plus_one(&mut self) -> Result<i64, CodecError> {
        // tick + 1 ∈ [0, 2³² − 1], so the tick is in [−1, 2³² − 2]: the subtraction cannot
        // overflow, and the checked form makes that a typed refusal, never a wrap.
        let mut probe = self.clone();
        let tick = i64::from(probe.read_var_u32()?)
            .checked_sub(1)
            .ok_or(CodecError::OutOfRange)?;
        *self = probe;
        Ok(tick)
    }
}

/// A bounded writer into a caller-owned buffer.
///
/// Every write returns a [`Result`]; a failed write leaves the writer and the unwritten part
/// of the buffer unchanged.
///
/// The writer holds the whole buffer and a length. Safe Rust cannot rejoin two `&mut`
/// halves of one slice, so a written half that grows in place is not expressible without
/// `unsafe`; every view of the written prefix is therefore a checked split, and the
/// accessors return a typed error rather than a default if `len` ever exceeded the buffer.
/// `len` only ever rises in `reserve`, to the end of a range just obtained from `buf`.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    /// A writer positioned at the start of `buf`.
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// The number of bytes written so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing has been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The length of the whole buffer, written and free.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// The number of bytes still free in the buffer.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`] if the written length exceeded the buffer, which no
    /// sequence of writes produces.
    pub const fn remaining(&self) -> Result<usize, CodecError> {
        match self.buf.len().checked_sub(self.len) {
            Some(free) => Ok(free),
            None => Err(CodecError::BufferTooSmall),
        }
    }

    /// The bytes written so far.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`] if the written length exceeded the buffer, which no
    /// sequence of writes produces.
    pub fn written(&self) -> Result<&[u8], CodecError> {
        self.buf
            .split_at_checked(self.len)
            .map(|(head, _)| head)
            .ok_or(CodecError::BufferTooSmall)
    }

    /// Ends the write and returns the written prefix of the buffer.
    ///
    /// # Errors
    /// As [`Writer::written`].
    pub fn into_written(self) -> Result<&'a mut [u8], CodecError> {
        self.buf
            .split_at_mut_checked(self.len)
            .map(|(head, _)| head)
            .ok_or(CodecError::BufferTooSmall)
    }

    /// Claims the next `n` bytes of the buffer for a write, or fails with nothing changed.
    fn reserve(&mut self, n: usize) -> Result<&mut [u8], CodecError> {
        let end = self.len.checked_add(n).ok_or(CodecError::BufferTooSmall)?;
        let (_, free) = self
            .buf
            .split_at_mut_checked(self.len)
            .ok_or(CodecError::BufferTooSmall)?;
        let (dst, _) = free
            .split_at_mut_checked(n)
            .ok_or(CodecError::BufferTooSmall)?;
        self.len = end;
        Ok(dst)
    }

    /// Backs out to an earlier length, for an item that overran a size budget. The bytes
    /// past `len` stay in the buffer and are overwritten by later writes.
    ///
    /// # Errors
    /// [`CodecError::OutOfRange`] when `len` exceeds the length written so far.
    pub const fn truncate(&mut self, len: usize) -> Result<(), CodecError> {
        if len > self.len {
            return Err(CodecError::OutOfRange);
        }
        self.len = len;
        Ok(())
    }

    /// Writes raw bytes, with no length prefix.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`] when they do not fit.
    pub fn write_bytes(&mut self, src: &[u8]) -> Result<(), CodecError> {
        self.reserve(src.len())?.copy_from_slice(src);
        Ok(())
    }

    /// Writes a `u8`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_u8(&mut self, v: u8) -> Result<(), CodecError> {
        self.write_bytes(&[v])
    }

    /// Writes a little-endian `u16`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_u16(&mut self, v: u16) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    /// Writes a little-endian `u32`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_u32(&mut self, v: u32) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    /// Writes a little-endian `u64`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_u64(&mut self, v: u64) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    /// Writes a little-endian `i32`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_i32(&mut self, v: i32) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    /// Writes a `bool` as the `u8` 0 or 1.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_bool(&mut self, v: bool) -> Result<(), CodecError> {
        self.write_u8(u8::from(v))
    }

    /// Writes a canonical `varU`.
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_var_u32(&mut self, v: u32) -> Result<(), CodecError> {
        fill_var_u32(v, self.reserve(var_u32_len(v))?);
        Ok(())
    }

    /// Writes a `varI` (zig-zag `i32`).
    ///
    /// # Errors
    /// [`CodecError::BufferTooSmall`].
    pub fn write_var_i32(&mut self, v: i32) -> Result<(), CodecError> {
        self.write_var_u32(zigzag_encode(v))
    }

    /// Writes a `varBytes` field whose length must not exceed `max`. Length and bytes are
    /// written together or not at all.
    ///
    /// # Errors
    /// [`CodecError::OverMaximum`] when `src` is longer than `max`, or
    /// [`CodecError::BufferTooSmall`].
    pub fn write_var_bytes(&mut self, src: &[u8], max: u32) -> Result<(), CodecError> {
        let len = u32::try_from(src.len()).map_err(|_| CodecError::OverMaximum)?;
        if len > max {
            return Err(CodecError::OverMaximum);
        }
        let prefix_len = var_u32_len(len);
        let dst = self.reserve(
            prefix_len
                .checked_add(src.len())
                .ok_or(CodecError::BufferTooSmall)?,
        )?;
        let (prefix, body) = dst
            .split_at_mut_checked(prefix_len)
            .ok_or(CodecError::BufferTooSmall)?;
        fill_var_u32(len, prefix);
        body.copy_from_slice(src);
        Ok(())
    }

    /// Writes a `tick+1` field: `varU(tick + 1)`, for a tick in
    /// [[`TICK_MIN`], [`TICK_MAX`]].
    ///
    /// # Errors
    /// [`CodecError::OutOfRange`] for a tick outside that domain, or
    /// [`CodecError::BufferTooSmall`].
    pub fn write_tick_plus_one(&mut self, tick: i64) -> Result<(), CodecError> {
        let shifted = tick.checked_add(1).ok_or(CodecError::OutOfRange)?;
        let shifted = u32::try_from(shifted).map_err(|_| CodecError::OutOfRange)?;
        self.write_var_u32(shifted)
    }
}
