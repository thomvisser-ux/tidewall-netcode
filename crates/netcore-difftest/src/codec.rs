//! The C9 payload and output encodings (CONTRACTS.md C9 › Encoding rules): little-endian
//! integers at the stated width, `bool` and enum fields as u8, fixed-length byte fields raw,
//! a variable byte string (`bytes`) as a `u32le` count then the bytes, a list `[T]` as a
//! `u32le` count then the items, `opt T` as a u8 presence flag then T, and `rest` as the
//! rest of the payload.
//!
//! [`PayloadReader`] is a decoder of untrusted bytes: every failure is a [`ParseError`],
//! which both harnesses answer as reject with an empty output (C9 › Parsing).

use core::fmt;

use netcore_proto::base::ErrorCode;

use crate::engine::LIMIT_53;

/// Why a payload does not parse into its target's fields (C9 › Parsing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The payload ends inside a field, or a count names more items than remain.
    Truncated,
    /// A tag, enum value, presence flag or bool outside its listed values.
    UnknownValue,
    /// A value outside its stated domain (a count over its bound, a value at or above
    /// 2⁵³ where C9 bounds it below).
    OutOfDomain,
}

impl ErrorCode for ParseError {
    fn code(&self) -> u16 {
        match self {
            Self::Truncated => 0x2110,
            Self::UnknownValue => 0x2111,
            Self::OutOfDomain => 0x2112,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "payload truncated",
            Self::UnknownValue => "unknown tag or enum value",
            Self::OutOfDomain => "value outside its stated domain",
        })
    }
}

impl std::error::Error for ParseError {}

/// A bounded reader over a C9 payload.
#[derive(Clone, Debug)]
pub struct PayloadReader<'a> {
    rest: &'a [u8],
}

impl<'a> PayloadReader<'a> {
    /// A reader over `payload`.
    #[must_use]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rest: payload }
    }

    /// Whether the payload has ended.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The bytes not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(ParseError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    /// A fixed-length raw field.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ParseError> {
        self.take(N)?.try_into().map_err(|_| ParseError::Truncated)
    }

    /// A u8.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(u8::from_le_bytes(self.fixed()?))
    }

    /// A u16le.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn u16(&mut self) -> Result<u16, ParseError> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }

    /// A u32le.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn u32(&mut self) -> Result<u32, ParseError> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }

    /// An i32le.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn i32(&mut self) -> Result<i32, ParseError> {
        Ok(i32::from_le_bytes(self.fixed()?))
    }

    /// A u64le over its whole range (counters: PROTOCOL judges 2⁵³ and above, so the
    /// target does).
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn u64(&mut self) -> Result<u64, ParseError> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }

    /// A u64le that C9 bounds below 2⁵³ (Unix ms, token times, unwrapped seqs, the receiver
    /// trace's n).
    ///
    /// # Errors
    /// [`ParseError::Truncated`], or [`ParseError::OutOfDomain`] at 2⁵³ or above.
    pub fn u64_below_2p53(&mut self) -> Result<u64, ParseError> {
        let v = self.u64()?;
        if v >= LIMIT_53 {
            return Err(ParseError::OutOfDomain);
        }
        Ok(v)
    }

    /// A bool: a u8 that is 0 or 1.
    ///
    /// # Errors
    /// [`ParseError::Truncated`] or [`ParseError::UnknownValue`].
    pub fn bool(&mut self) -> Result<bool, ParseError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ParseError::UnknownValue),
        }
    }

    /// An enum or tag byte, which must be below `count`.
    ///
    /// # Errors
    /// [`ParseError::Truncated`] or [`ParseError::UnknownValue`].
    pub fn enum_u8(&mut self, count: u8) -> Result<u8, ParseError> {
        let v = self.u8()?;
        if v >= count {
            return Err(ParseError::UnknownValue);
        }
        Ok(v)
    }

    /// A `bytes` field: a u32le count, then the bytes.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn bytes(&mut self) -> Result<&'a [u8], ParseError> {
        let n = usize::try_from(self.u32()?).map_err(|_| ParseError::Truncated)?;
        self.take(n)
    }

    /// A list's u32le count, refused before any item is read when the remaining bytes
    /// cannot hold that many items of at least `min_item_bytes` each.
    ///
    /// # Errors
    /// [`ParseError::Truncated`].
    pub fn list_count(&mut self, min_item_bytes: usize) -> Result<usize, ParseError> {
        let count = usize::try_from(self.u32()?).map_err(|_| ParseError::Truncated)?;
        let need = count
            .checked_mul(min_item_bytes)
            .ok_or(ParseError::Truncated)?;
        if need > self.rest.len() {
            return Err(ParseError::Truncated);
        }
        Ok(count)
    }

    /// An `opt` presence flag: 0 absent, 1 present.
    ///
    /// # Errors
    /// [`ParseError::Truncated`] or [`ParseError::UnknownValue`].
    pub fn present(&mut self) -> Result<bool, ParseError> {
        self.bool()
    }

    /// A `rest` field: the rest of the payload.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.rest)
    }
}

/// Why an output could not be encoded: a byte string or list longer than a u32 count can
/// say. No decoded value is that long; reaching it is a harness failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountOverflow;

impl fmt::Display for CountOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte string or list longer than a u32 count")
    }
}

impl std::error::Error for CountOverflow {}

/// A C9 output under construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutputWriter {
    buf: Vec<u8>,
}

impl OutputWriter {
    /// An empty output.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// The bytes written so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing is written yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// A u8.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// A u16le.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// A u32le.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// An i32le.
    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// A u64le.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// An i64le.
    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// A bool as a u8.
    pub fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// A fixed-length raw field.
    pub fn fixed(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// A list's or byte string's u32le count.
    ///
    /// # Errors
    /// [`CountOverflow`] above `u32::MAX`.
    pub fn count(&mut self, n: usize) -> Result<(), CountOverflow> {
        self.u32(u32::try_from(n).map_err(|_| CountOverflow)?);
        Ok(())
    }

    /// A `bytes` field.
    ///
    /// # Errors
    /// [`CountOverflow`] above `u32::MAX` bytes.
    pub fn bytes(&mut self, b: &[u8]) -> Result<(), CountOverflow> {
        self.count(b.len())?;
        self.fixed(b);
        Ok(())
    }

    /// The output.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}
