//! Shared types (CONTRACTS.md C2). Owned by WP0 and frozen at the WP0 freeze, so that no
//! parallel work package defines one.
//!
//! `Time`, `UnixMs` and `SendBudget` are C2's conventions; `Disposition`, `Seq`, `MsgId`,
//! `UnreliableTicket`, `ConnId` and `PrefixKey` are consumed by more than one work package.

use core::fmt;

use netcore_base::ErrorCode;

/// The first unacceptable packet counter, 2⁵³ (PROTOCOL §Keys, nonces and counters; v2 H.5,
/// P.9). The one definition: `wire`, `replay` and `conn` all name this constant
/// (docs/m2/CONTRACTS.md C3v2, closing erratum candidate WP4-2).
pub const COUNTER_LIMIT: u64 = 0x0020_0000_0000_0000;

/// A packet counter: a value below [`COUNTER_LIMIT`], so a counter that may not be sealed or
/// accepted is unrepresentable (docs/m2/CONTRACTS.md C3v2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Counter(u64);

impl Counter {
    /// Counter 0, the first of every sequence (PROTOCOL v2 H.5).
    pub const ZERO: Self = Self(0);

    /// The counter `value`.
    ///
    /// # Errors
    /// [`CounterError::AtLimit`] at or above 2⁵³.
    pub const fn new(value: u64) -> Result<Self, CounterError> {
        if value < COUNTER_LIMIT {
            Ok(Self(value))
        } else {
            Err(CounterError::AtLimit)
        }
    }

    /// The counter's value, below 2⁵³.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The counter's low 16 bits: `counterLow` on the wire (PROTOCOL v2 P.4).
    #[must_use]
    pub const fn low(self) -> u16 {
        let [b0, b1, ..] = self.0.to_le_bytes();
        u16::from_le_bytes([b0, b1])
    }

    /// The next counter of the sequence.
    ///
    /// # Errors
    /// [`CounterError::AtLimit`] when the next value would be 2⁵³: the sender closes
    /// (`exhausted`, 0) rather than seal it (PROTOCOL v2 P.4).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "self.0 < 2^53, so self.0 + 1 <= 2^53 < u64::MAX: the sum is exact"
    )]
    pub const fn next(self) -> Result<Self, CounterError> {
        Self::new(self.0 + 1)
    }
}

/// Monotonic microseconds from an arbitrary epoch (C2). Zero is valid. Arithmetic is
/// checked: an overflow is [`TimeError::Overflow`], never a saturation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(u64);

impl Time {
    /// The epoch.
    pub const ZERO: Self = Self(0);

    /// A time `us` microseconds after the epoch.
    #[must_use]
    pub const fn from_micros(us: u64) -> Self {
        Self(us)
    }

    /// Microseconds since the epoch.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// `self` plus `us` microseconds.
    ///
    /// # Errors
    /// [`TimeError::Overflow`] when the sum exceeds `u64::MAX` microseconds.
    pub const fn checked_add_micros(self, us: u64) -> Result<Self, TimeError> {
        match self.0.checked_add(us) {
            Some(t) => Ok(Self(t)),
            None => Err(TimeError::Overflow),
        }
    }

    /// Microseconds from `earlier` to `self`.
    ///
    /// # Errors
    /// [`TimeError::Backward`] when `earlier` is later than `self`.
    pub const fn micros_since(self, earlier: Self) -> Result<u64, TimeError> {
        match self.0.checked_sub(earlier.0) {
            Some(d) => Ok(d),
            None => Err(TimeError::Backward),
        }
    }
}

/// Enforces C2's rule that a `now` lower than one already supplied is a typed error, never
/// clamped. A call checks first and advances only when it commits, so an `Err` changes no
/// state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonotonicGuard {
    last: Option<Time>,
}

impl MonotonicGuard {
    /// A guard that has seen no `now`.
    #[must_use]
    pub const fn new() -> Self {
        Self { last: None }
    }

    /// The highest `now` committed so far.
    #[must_use]
    pub const fn last(&self) -> Option<Time> {
        self.last
    }

    /// Checks `now` without changing anything.
    ///
    /// # Errors
    /// [`TimeError::Backward`] when `now` is lower than the last committed `now`.
    pub const fn check(&self, now: Time) -> Result<(), TimeError> {
        match self.last {
            Some(last) if now.0 < last.0 => Err(TimeError::Backward),
            _ => Ok(()),
        }
    }

    /// Checks `now` and, if it passes, records it.
    ///
    /// # Errors
    /// [`TimeError::Backward`] when `now` is lower than the last committed `now`; nothing
    /// changes.
    pub const fn advance(&mut self, now: Time) -> Result<(), TimeError> {
        match self.check(now) {
            Ok(()) => {
                self.last = Some(now);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Unix milliseconds (C2). A separate type from [`Time`], with no arithmetic against it.
/// Only the server takes it (C7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixMs(u64);

impl UnixMs {
    /// The given count of milliseconds since the Unix epoch.
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Milliseconds since the Unix epoch.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }
}

/// The caller's per-call egress allowance for the shard, in bytes, passed to
/// `poll_transmit` and `poll_packet` (C2, C7). It is never a client's congestion budget.
/// M1 uses only [`SendBudget::UNLIMITED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendBudget {
    /// `None` is the distinguished unlimited value.
    remaining: Option<u64>,
}

impl SendBudget {
    /// The unlimited allowance.
    pub const UNLIMITED: Self = Self { remaining: None };

    /// An allowance of `bytes` bytes.
    #[must_use]
    pub const fn bytes(bytes: u64) -> Self {
        Self {
            remaining: Some(bytes),
        }
    }

    /// Whether this is the unlimited allowance.
    #[must_use]
    pub const fn is_unlimited(&self) -> bool {
        self.remaining.is_none()
    }

    /// The bytes left, or `None` when unlimited.
    #[must_use]
    pub const fn remaining(&self) -> Option<u64> {
        self.remaining
    }

    /// Whether `bytes` more bytes fit.
    #[must_use]
    pub const fn allows(&self, bytes: u64) -> bool {
        match self.remaining {
            None => true,
            Some(r) => bytes <= r,
        }
    }

    /// Charges `bytes` bytes.
    ///
    /// # Errors
    /// [`BudgetError::Exhausted`] when they do not fit; nothing is charged.
    pub const fn charge(&mut self, bytes: u64) -> Result<(), BudgetError> {
        match self.remaining {
            None => Ok(()),
            Some(r) => match r.checked_sub(bytes) {
                Some(left) => {
                    self.remaining = Some(left);
                    Ok(())
                }
                None => Err(BudgetError::Exhausted),
            },
        }
    }
}

/// The disposition of a received datagram (PROTOCOL §Receive processing). Every received
/// datagram ends in exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// Dropped with no state change.
    Ignore,
    /// Authenticated: the counter is committed and the inactivity timer refreshed; nothing
    /// else changes.
    IgnoreAfterAuth,
    /// Accepted (including ACCEPT (retransmit)).
    Accept,
    /// The connection closes.
    Fatal,
}

/// An unwrapped reliable sequence number (C2). The wire carries its low 16 bits, which
/// `seq_diff` takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(u64);

impl Seq {
    /// The given unwrapped sequence number.
    #[must_use]
    pub const fn new(seq: u64) -> Self {
        Self(seq)
    }

    /// The unwrapped value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The low 16 bits, as the wire carries them.
    #[must_use]
    pub const fn wire(self) -> u16 {
        // Truncation to the low 16 bits is the definition (PROTOCOL §Sequence model).
        (self.0 & 0xFFFF) as u16
    }
}

/// A reliable message id (C2; PROTOCOL S3): at most 2³² − 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MsgId(u32);

impl MsgId {
    /// The given message id.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The id.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Names a queued unreliable message (C6): per direction, assigned in submission order and
/// never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnreliableTicket(u64);

impl UnreliableTicket {
    /// The given ticket number.
    #[must_use]
    pub const fn new(ticket: u64) -> Self {
        Self(ticket)
    }

    /// The ticket number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// An opaque handle naming one of a server's connections (C7). One `Server` never reuses
/// one: it counts the connections that server has created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(u64);

impl ConnId {
    /// Only the server creates handles.
    #[must_use]
    pub(crate) const fn new(n: u64) -> Self {
        Self(n)
    }

    /// The handle's number, for logs.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn#{}", self.0)
    }
}

/// A source-prefix key for the local policy's prefix accounting (C7 `PolicyAddr::prefix`;
/// SPEC §4.5): an address family tag, a prefix length in bits, and the address's leading
/// bits, with every bit past the prefix cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixKey {
    family: u8,
    len: u8,
    bytes: [u8; Self::MAX_BYTES],
}

impl PrefixKey {
    /// The longest address a key holds (IPv6).
    pub const MAX_BYTES: usize = 16;

    /// The key for the first `len` bits of `addr`, an address of family `family` (a tag the
    /// address type chooses) given as its canonical bytes.
    ///
    /// # Errors
    /// [`PrefixKeyError::AddressTooLong`] for an address over 16 bytes, and
    /// [`PrefixKeyError::LengthTooLong`] for a `len` beyond the address's bits.
    pub fn new(family: u8, addr: &[u8], len: u8) -> Result<Self, PrefixKeyError> {
        if addr.len() > Self::MAX_BYTES {
            return Err(PrefixKeyError::AddressTooLong);
        }
        let addr_bits = addr
            .len()
            .checked_mul(8)
            .ok_or(PrefixKeyError::AddressTooLong)?;
        if usize::from(len) > addr_bits {
            return Err(PrefixKeyError::LengthTooLong);
        }
        let full = usize::from(len >> 3);
        let rem = len & 7;
        let mut bytes = [0u8; Self::MAX_BYTES];
        for (i, (dst, src)) in bytes.iter_mut().zip(addr.iter()).enumerate() {
            if i < full {
                *dst = *src;
            } else if i == full && rem != 0 {
                *dst = *src & !(0xFFu8 >> rem);
            }
        }
        Ok(Self { family, len, bytes })
    }

    /// The address family tag.
    #[must_use]
    pub const fn family(&self) -> u8 {
        self.family
    }

    /// The prefix length in bits.
    #[must_use]
    pub const fn len_bits(&self) -> u8 {
        self.len
    }

    /// The prefix bytes, zero past the prefix.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; Self::MAX_BYTES] {
        &self.bytes
    }
}

/// A [`Time`] failure (C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeError {
    /// A `now` lower than one already supplied.
    Backward,
    /// Checked `Time` arithmetic overflowed.
    Overflow,
}

/// A [`SendBudget`] failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The charge does not fit the remaining allowance.
    Exhausted,
}

/// A [`Counter`] construction failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterError {
    /// The value is at or above 2⁵³.
    AtLimit,
}

/// A [`PrefixKey`] construction failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixKeyError {
    /// The address is longer than 16 bytes.
    AddressTooLong,
    /// The prefix is longer than the address.
    LengthTooLong,
}

impl ErrorCode for TimeError {
    fn code(&self) -> u16 {
        match self {
            Self::Backward => 0x1000,
            Self::Overflow => 0x1001,
        }
    }
}

impl ErrorCode for BudgetError {
    fn code(&self) -> u16 {
        match self {
            Self::Exhausted => 0x1010,
        }
    }
}

impl ErrorCode for PrefixKeyError {
    fn code(&self) -> u16 {
        match self {
            Self::AddressTooLong => 0x1020,
            Self::LengthTooLong => 0x1021,
        }
    }
}

impl ErrorCode for CounterError {
    fn code(&self) -> u16 {
        match self {
            Self::AtLimit => 0x1030,
        }
    }
}

impl fmt::Display for CounterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AtLimit => "counter at or above 2^53",
        })
    }
}

impl core::error::Error for CounterError {}

impl fmt::Display for TimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Backward => "monotonic time went backward",
            Self::Overflow => "time arithmetic overflowed",
        })
    }
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exhausted => "send budget exhausted",
        })
    }
}

impl fmt::Display for PrefixKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AddressTooLong => "address longer than 16 bytes",
            Self::LengthTooLong => "prefix longer than the address",
        })
    }
}

impl core::error::Error for TimeError {}
impl core::error::Error for BudgetError {}
impl core::error::Error for PrefixKeyError {}

#[cfg(test)]
mod counter_tests {
    use super::*;

    #[test]
    fn counter_bounds_and_low_bits() {
        assert_eq!(COUNTER_LIMIT, 1u64 << 53);
        assert_eq!(
            Counter::new(COUNTER_LIMIT - 1).map(Counter::get),
            Ok(COUNTER_LIMIT - 1)
        );
        assert_eq!(Counter::new(COUNTER_LIMIT), Err(CounterError::AtLimit));
        assert_eq!(Counter::new(u64::MAX), Err(CounterError::AtLimit));
        assert_eq!(Counter::ZERO.get(), 0);
        assert_eq!(Counter::new(0x1_2345).map(Counter::low), Ok(0x2345));
        assert_eq!(
            Counter::new(5).and_then(Counter::next).map(Counter::get),
            Ok(6)
        );
        assert_eq!(
            Counter::new(COUNTER_LIMIT - 1).and_then(Counter::next),
            Err(CounterError::AtLimit)
        );
        assert_eq!(CounterError::AtLimit.code(), 0x1030);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_arithmetic_is_checked() {
        assert_eq!(
            Time::from_micros(u64::MAX).checked_add_micros(1),
            Err(TimeError::Overflow)
        );
        assert_eq!(
            Time::from_micros(5).checked_add_micros(7),
            Ok(Time::from_micros(12))
        );
        assert_eq!(
            Time::from_micros(5).micros_since(Time::from_micros(6)),
            Err(TimeError::Backward)
        );
        assert_eq!(
            Time::from_micros(6).micros_since(Time::from_micros(5)),
            Ok(1)
        );
    }

    #[test]
    fn guard_refuses_backward_now_and_changes_nothing() {
        let mut g = MonotonicGuard::new();
        assert_eq!(g.advance(Time::ZERO), Ok(()));
        assert_eq!(g.advance(Time::from_micros(10)), Ok(()));
        assert_eq!(g.advance(Time::from_micros(9)), Err(TimeError::Backward));
        assert_eq!(g.last(), Some(Time::from_micros(10)));
        assert_eq!(g.check(Time::from_micros(10)), Ok(()));
    }

    #[test]
    fn budget_charges_or_refuses_whole() {
        let mut b = SendBudget::bytes(10);
        assert_eq!(b.charge(4), Ok(()));
        assert_eq!(b.charge(7), Err(BudgetError::Exhausted));
        assert_eq!(b.remaining(), Some(6));
        let mut u = SendBudget::UNLIMITED;
        assert_eq!(u.charge(u64::MAX), Ok(()));
        assert!(u.is_unlimited());
    }

    #[test]
    fn seq_wire_is_low_16_bits() {
        assert_eq!(Seq::new(0x1_2345).wire(), 0x2345);
    }

    #[test]
    fn prefix_key_clears_bits_past_the_prefix() {
        let k = PrefixKey::new(4, &[192, 168, 0xAB, 9], 20);
        assert_eq!(
            k.map(|k| *k.bytes()),
            Ok([192, 168, 0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            PrefixKey::new(4, &[1, 2, 3, 4], 33),
            Err(PrefixKeyError::LengthTooLong)
        );
        assert_eq!(
            PrefixKey::new(6, &[0; 17], 8),
            Err(PrefixKeyError::AddressTooLong)
        );
        assert_ne!(PrefixKey::new(4, &[1], 8), PrefixKey::new(6, &[1], 8));
    }

    #[test]
    fn error_codes_are_distinct() {
        let codes = [
            TimeError::Backward.code(),
            TimeError::Overflow.code(),
            BudgetError::Exhausted.code(),
            PrefixKeyError::AddressTooLong.code(),
            PrefixKeyError::LengthTooLong.code(),
        ];
        for (i, a) in codes.iter().enumerate() {
            assert!((0x1000..=0x10FF).contains(a));
            for b in codes.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }
}
