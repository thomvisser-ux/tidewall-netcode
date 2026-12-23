//! Change-mask runs and rows (CONTRACTS.md C1; PROTOCOL §Lockstep). Owned by WP2.
//!
//! A run or row is `varU mask`, then the items whose bit is set, each written by an
//! [`ItemCodec`]. In a **run**, bit *i* means item *i* differs from item *i − 1*; in a
//! **row**, bit *p* means item *p* differs from item *p* of the previous row. Items live in
//! caller-owned slices of at most [`MAX_ITEMS`]; the slice's length is the item count.
//!
//! The decoders enforce PROTOCOL's mask rules on the mask before any item is read, in this
//! order:
//! - a run: an empty run with a non-zero mask ([`RunsError::EmptyRunWithMask`]; such a mask
//!   also has a bit at or above the count), then a bit at or above the count
//!   ([`RunsError::MaskBitAboveCount`]), then a non-empty run without bit 0
//!   ([`RunsError::MissingFirstBit`]);
//! - a row: a bit at or above the count, then a first row (no previous row) whose mask is
//!   not full ([`RunsError::FirstRowNotFull`]).
//!
//! A decoder accepts a set bit on an item that equals its reference (E9): the item is
//! decoded. The encoders are canonical and set a bit only on an item that differs, so a
//! re-encoding clears that bit.
//!
//! **Atomicity.** A failed decode leaves its [`Reader`] where it was, and a failed encode
//! leaves its [`Writer`] at its earlier length. A failed decode may have overwritten items
//! of `out` before the failure; their values are then unspecified.
//!
//! [`VarI32Codec`] is the C9 test item codec (an `i32` written as `varI`). It lives here,
//! public, so the vector runner and difftest share one definition.

use core::fmt;

use crate::ErrorCode;
use crate::codec::{CodecError, Reader, Writer};

/// The most items a run or row holds (one per mask bit).
pub const MAX_ITEMS: usize = 32;

/// A runs or rows decode or encode failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunsError {
    /// The underlying codec failed.
    Codec(CodecError),
    /// A count above 32 items, or a caller slice that cannot hold the items.
    TooManyItems,
    /// A mask bit at or above the item count (C8 `runs-a`).
    MaskBitAboveCount,
    /// An empty run with a non-zero mask (C8 `runs-b`).
    EmptyRunWithMask,
    /// A non-empty run without bit 0 (C8 `runs-c`).
    MissingFirstBit,
    /// A first row (no previous row) whose mask is not full (C8 `runs-d`).
    FirstRowNotFull,
    /// A previous row whose length differs from the row's.
    PrevLengthMismatch,
}

impl ErrorCode for RunsError {
    fn code(&self) -> u16 {
        match self {
            Self::Codec(_) => 0x0300,
            Self::TooManyItems => 0x0301,
            Self::MaskBitAboveCount => 0x0302,
            Self::EmptyRunWithMask => 0x0303,
            Self::MissingFirstBit => 0x0304,
            Self::FirstRowNotFull => 0x0305,
            Self::PrevLengthMismatch => 0x0306,
        }
    }
}

impl From<CodecError> for RunsError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl fmt::Display for RunsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "runs codec: {e}"),
            Self::TooManyItems => f.write_str("more than 32 items"),
            Self::MaskBitAboveCount => f.write_str("mask bit at or above the item count"),
            Self::EmptyRunWithMask => f.write_str("empty run with a non-zero mask"),
            Self::MissingFirstBit => f.write_str("non-empty run without bit 0"),
            Self::FirstRowNotFull => f.write_str("first row without a full mask"),
            Self::PrevLengthMismatch => f.write_str("previous row of a different length"),
        }
    }
}

impl core::error::Error for RunsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}

/// How one item is written, read and compared.
///
/// An item that fails to decode is a [`CodecError`]: a codec reads through the bounded
/// [`Reader`], and refuses a value outside its domain with [`CodecError::OutOfRange`].
pub trait ItemCodec {
    /// The item type.
    type Item: Clone;

    /// Writes one item.
    ///
    /// # Errors
    /// A [`CodecError`]. The run or row encoder then backs out its whole encoding.
    fn encode(&self, item: &Self::Item, w: &mut Writer<'_>) -> Result<(), CodecError>;

    /// Reads one item.
    ///
    /// # Errors
    /// A [`CodecError`] for an input that does not hold an item. The run or row decoder
    /// then restores the reader.
    fn decode(&self, r: &mut Reader<'_>) -> Result<Self::Item, CodecError>;

    /// Whether two items are equal, which decides a mask bit.
    fn equals(&self, a: &Self::Item, b: &Self::Item) -> bool;
}

/// The C9 test item codec: an item is an `i32` written as `varI`, and two items are equal
/// when their values are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VarI32Codec;

impl ItemCodec for VarI32Codec {
    type Item = i32;

    fn encode(&self, item: &i32, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_var_i32(*item)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<i32, CodecError> {
        r.read_var_i32()
    }

    fn equals(&self, a: &i32, b: &i32) -> bool {
        a == b
    }
}

/// The mask with bits `0..count` set.
///
/// # Errors
/// [`RunsError::TooManyItems`] above [`MAX_ITEMS`].
const fn full_mask(count: usize) -> Result<u32, RunsError> {
    match count {
        MAX_ITEMS => Ok(u32::MAX),
        // count < 32: the cast is exact, the shift is in range, and 2^count ≥ 1, so the
        // subtraction does not wrap.
        0..MAX_ITEMS => Ok(1u32.wrapping_shl(count as u32).wrapping_sub(1)),
        _ => Err(RunsError::TooManyItems),
    }
}

/// Runs `body` against the reader, restoring the reader when `body` fails.
fn atomic_read<'a, T>(
    r: &mut Reader<'a>,
    body: impl FnOnce(&mut Reader<'a>) -> Result<T, RunsError>,
) -> Result<T, RunsError> {
    let saved = r.clone();
    let result = body(r);
    if result.is_err() {
        *r = saved;
    }
    result
}

/// Runs `body` against the writer, backing out to its earlier length when `body` fails.
fn atomic_write(
    w: &mut Writer<'_>,
    body: impl FnOnce(&mut Writer<'_>) -> Result<(), RunsError>,
) -> Result<(), RunsError> {
    let start = w.len();
    let result = body(w);
    if result.is_err() {
        // Backing out to a length already written cannot fail; were it to, that failure
        // is reported in place of the body's, never dropped.
        w.truncate(start)?;
    }
    result
}

/// Writes the mask, then each item whose bit is set.
fn write_masked<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    mask: u32,
    items: &[C::Item],
) -> Result<(), RunsError> {
    w.write_var_u32(mask)?;
    let mut bits = mask;
    for item in items {
        if bits & 1 != 0 {
            codec.encode(item, w)?;
        }
        bits = bits.wrapping_shr(1);
    }
    Ok(())
}

/// Encodes a run, canonically: bit 0 is set on a non-empty run, and bit *i* exactly when
/// item *i* differs from item *i − 1*.
///
/// # Errors
/// [`RunsError::TooManyItems`] above [`MAX_ITEMS`] items, or a [`RunsError::Codec`] from
/// the writer or the item codec. On an error, nothing is written.
pub fn encode_run<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    items: &[C::Item],
) -> Result<(), RunsError> {
    full_mask(items.len())?;
    let mut mask = 0u32;
    let mut bit = 1u32;
    let mut prev: Option<&C::Item> = None;
    for item in items {
        if prev.is_none_or(|p| !codec.equals(item, p)) {
            mask |= bit;
        }
        prev = Some(item);
        bit = bit.wrapping_shl(1);
    }
    atomic_write(w, |w| write_masked(codec, w, mask, items))
}

/// Decodes a run of `out.len()` items into `out`.
///
/// # Errors
/// [`RunsError::TooManyItems`] when `out` holds more than [`MAX_ITEMS`]; a mask that breaks
/// a run rule (see the module documentation); or a [`RunsError::Codec`] from the mask or
/// an item. On an error the reader is unchanged.
pub fn decode_run<C: ItemCodec>(
    codec: &C,
    r: &mut Reader<'_>,
    out: &mut [C::Item],
) -> Result<(), RunsError> {
    let full = full_mask(out.len())?;
    atomic_read(r, |r| {
        let mask = r.read_var_u32()?;
        if out.is_empty() && mask != 0 {
            return Err(RunsError::EmptyRunWithMask);
        }
        if mask & !full != 0 {
            return Err(RunsError::MaskBitAboveCount);
        }
        let Some((first, rest)) = out.split_first_mut() else {
            return Ok(());
        };
        if mask & 1 == 0 {
            return Err(RunsError::MissingFirstBit);
        }
        *first = codec.decode(r)?;
        let mut bits = mask.wrapping_shr(1);
        let mut prev: &C::Item = first;
        for slot in rest {
            if bits & 1 != 0 {
                *slot = codec.decode(r)?;
            } else {
                slot.clone_from(prev);
            }
            prev = slot;
            bits = bits.wrapping_shr(1);
        }
        Ok(())
    })
}

/// Encodes a row, canonically: against `prev`, bit *p* exactly when item *p* differs from
/// `prev`'s; with no previous row (the first row of a message), every bit.
///
/// # Errors
/// [`RunsError::TooManyItems`] above [`MAX_ITEMS`] items,
/// [`RunsError::PrevLengthMismatch`] when `prev` is not as long as `row`, or a
/// [`RunsError::Codec`] from the writer or the item codec. On an error, nothing is
/// written.
pub fn encode_row<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    row: &[C::Item],
    prev: Option<&[C::Item]>,
) -> Result<(), RunsError> {
    let full = full_mask(row.len())?;
    let mask = match prev {
        None => full,
        Some(prev) => {
            if prev.len() != row.len() {
                return Err(RunsError::PrevLengthMismatch);
            }
            let mut mask = 0u32;
            let mut bit = 1u32;
            for (item, before) in row.iter().zip(prev) {
                if !codec.equals(item, before) {
                    mask |= bit;
                }
                bit = bit.wrapping_shl(1);
            }
            mask
        }
    };
    atomic_write(w, |w| write_masked(codec, w, mask, row))
}

/// Decodes a row of `out.len()` items into `out`, against `prev`, the previous row, or
/// `None` for the first row of a message, whose mask must then be full.
///
/// # Errors
/// [`RunsError::TooManyItems`] when `out` holds more than [`MAX_ITEMS`];
/// [`RunsError::PrevLengthMismatch`] when `prev` is not as long as `out`; a mask that
/// breaks a row rule (see the module documentation); or a [`RunsError::Codec`] from the
/// mask or an item. On an error the reader is unchanged.
pub fn decode_row<C: ItemCodec>(
    codec: &C,
    r: &mut Reader<'_>,
    out: &mut [C::Item],
    prev: Option<&[C::Item]>,
) -> Result<(), RunsError> {
    let full = full_mask(out.len())?;
    if prev.is_some_and(|p| p.len() != out.len()) {
        return Err(RunsError::PrevLengthMismatch);
    }
    atomic_read(r, |r| {
        let mask = r.read_var_u32()?;
        if mask & !full != 0 {
            return Err(RunsError::MaskBitAboveCount);
        }
        match prev {
            None => {
                if mask != full {
                    return Err(RunsError::FirstRowNotFull);
                }
                for slot in out.iter_mut() {
                    *slot = codec.decode(r)?;
                }
            }
            Some(prev) => {
                let mut bits = mask;
                for (slot, before) in out.iter_mut().zip(prev) {
                    if bits & 1 != 0 {
                        *slot = codec.decode(r)?;
                    } else {
                        slot.clone_from(before);
                    }
                    bits = bits.wrapping_shr(1);
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
