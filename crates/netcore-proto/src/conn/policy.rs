//! The v1 local policy (CONTRACTS.md C7 › Local policy in M1; SPEC §4.5 Denial of service;
//! PROTOCOL §Receive processing's *local* steps).
//!
//! Every step here is local: it can only IGNORE, or IGNORE-AFTER-AUTH once a packet has
//! authenticated, and conformance traces run it non-binding under the reference policy.
//!
//! - **Handshake limiter** (ConnectRequest step 4). A fixed-size, O(1) table of token buckets
//!   ("shares"), one chosen per request by SipHash-2-4 of the source's
//!   [`PolicyAddr::key_bytes`](super::PolicyAddr::key_bytes) under a 128-bit key drawn from the
//!   policy entropy, so nobody can aim at another source's share. When a share is spent the
//!   request falls back to one bounded budget shared by the whole server: service degrades,
//!   and no source is ever refused because a table of sources is full (WP-T 8).
//! - **Verify budget** (ChallengeResponse step 1, Data step 1). Each handshake state and each
//!   connection has its own bucket of AEAD verifications, and falls back to one server-wide
//!   pool. It is work-conserving: a datagram that authenticates is refunded, so only failed
//!   verifications spend it, and spoofed junk at a victim's address spends the victim's own
//!   bucket and then competes for the pool, never starving the victim while the pool has room.
//!   A datagram refused by the replay check after its charge keeps the charge (it was work).
//! - **Counter plausibility** (Data step 1; review S3). A connection's packets carry
//!   counters near its window's highest committed counter H, and counter starts are uniform
//!   in [0, 2⁵²), so an off-path spoofer, who cannot see them, lands within
//!   [H − 256, H + 2²⁰] with probability about 2⁻³². A Data or Disconnect counter outside
//!   that range is charged to a separate server-wide implausible-counter pool, never to the
//!   connection's bucket or the shared pool, so such junk at any rate cannot starve the
//!   connection (SPEC §4.5). The range follows H, never the counter start: a legitimate
//!   sender passes start + 2²⁰ after about a million packets. Dispositions and the step
//!   order are unchanged; only which local budget pays differs.
//! - **Post-authentication rate limit** (Data step 5), per connection.
//! - **Capacity** (ConnectRequest step 10, ChallengeResponse step 5): the connection cap and
//!   the handshake-state cap.
//!
//! Buckets count in micro-tokens (10⁶ per token) on the caller's monotonic [`Time`], so a
//! refill of `elapsed µs × rate/s` is exact integer arithmetic and a refund restores exactly
//! the state the charge left. A bucket never holds more than its burst: that cap is the
//! bucket's definition, not an error path.

use alloc::vec::Vec;
use core::fmt;
use core::hash::Hasher;
use core::num::NonZeroU32;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Time, TimeError};

/// A `NonZeroU32` constant. The `match` runs in a `const` item, at compile time, so a zero
/// literal fails the build and nothing here can run at run time.
macro_rules! nz {
    ($n:expr) => {{
        #[allow(
            clippy::panic,
            reason = "const evaluation: a zero literal is a build error, never a run-time panic"
        )]
        const V: NonZeroU32 = match NonZeroU32::new($n) {
            Some(v) => v,
            None => panic!("a policy constant is at least 1"),
        };
        V
    }};
}

/// A bucket shape from two compile-time constants.
macro_rules! bucket {
    ($rate:expr, $burst:expr) => {
        BucketConfig::new(nz!($rate), nz!($burst))
    };
}

/// Micro-tokens per token.
const UNIT: u64 = 1_000_000;
/// The largest limiter table, 2¹⁶ shares.
pub const MAX_LIMITER_SLOTS_LOG2: u8 = 16;

/// A token bucket's shape: a sustained rate per second and a burst, both at least 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketConfig {
    rate_per_sec: NonZeroU32,
    burst: NonZeroU32,
}

impl BucketConfig {
    /// `rate_per_sec` tokens per second, bursts up to `burst`.
    #[must_use]
    pub const fn new(rate_per_sec: NonZeroU32, burst: NonZeroU32) -> Self {
        Self {
            rate_per_sec,
            burst,
        }
    }

    /// The sustained rate, per second.
    #[must_use]
    pub const fn rate_per_sec(&self) -> NonZeroU32 {
        self.rate_per_sec
    }

    /// The burst.
    #[must_use]
    pub const fn burst(&self) -> NonZeroU32 {
        self.burst
    }

    /// The burst in micro-tokens: at most (2³² − 1) × 10⁶ < 2⁵².
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "u32::MAX × 10^6 < 2^52: the product is exact"
    )]
    fn capacity(&self) -> u64 {
        u64::from(self.burst.get()) * UNIT
    }
}

/// A token bucket on the caller's monotonic clock. `Copy`, so a charge can remember the
/// state it replaced and a refund can restore it exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TokenBucket {
    config: BucketConfig,
    /// Micro-tokens held, at most the capacity.
    units: u64,
    last: Time,
}

impl TokenBucket {
    /// A full bucket at `now`.
    pub(crate) fn new(config: BucketConfig, now: Time) -> Self {
        Self {
            config,
            units: config.capacity(),
            last: now,
        }
    }

    /// The micro-tokens held at `now`, refilled.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "u64 × u32 and the sum of two values below 2^96 both fit u128"
    )]
    fn refilled(&self, now: Time) -> Result<u64, TimeError> {
        let elapsed = now.micros_since(self.last)?;
        // rate/s × 10⁶ units per token ÷ 10⁶ µs per second: `rate` units per microsecond.
        let total = u128::from(self.units)
            + u128::from(elapsed) * u128::from(self.config.rate_per_sec.get());
        let capacity = self.config.capacity();
        // Refill stops at the burst by definition.
        Ok(match u64::try_from(total) {
            Ok(t) if t < capacity => t,
            _ => capacity,
        })
    }

    /// Takes one token at `now`. `Ok(false)` takes nothing (the refill is still recorded,
    /// which changes no future answer).
    ///
    /// # Errors
    /// [`TimeError::Backward`] for a `now` before the bucket's last; nothing changes.
    pub(crate) fn take(&mut self, now: Time) -> Result<bool, TimeError> {
        let units = self.refilled(now)?;
        self.last = now;
        match units.checked_sub(UNIT) {
            Some(left) => {
                self.units = left;
                Ok(true)
            }
            None => {
                self.units = units;
                Ok(false)
            }
        }
    }

    /// Whole tokens held at `now` (test only).
    #[cfg(test)]
    pub(crate) fn tokens_at(&self, now: Time) -> Result<u64, TimeError> {
        Ok(self.refilled(now)? / UNIT)
    }
}

/// The handshake limiter's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LimiterConfig {
    /// log₂ of the number of shares, at most [`MAX_LIMITER_SLOTS_LOG2`].
    pub slots_log2: u8,
    /// Each share's bucket, in ConnectRequests.
    pub slot: BucketConfig,
    /// The one budget the whole server falls back to once a share is spent.
    pub global: BucketConfig,
}

impl Default for LimiterConfig {
    /// 4096 shares of 10/s with bursts of 20, over a global 1000/s with bursts of 1000 (the
    /// TS reference's defaults).
    fn default() -> Self {
        Self {
            slots_log2: 12,
            slot: bucket!(10, 20),
            global: bucket!(1000, 1000),
        }
    }
}

/// The verify budgets' shape (in failed AEAD verifications).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyConfig {
    /// Each connection's own bucket.
    pub connection: BucketConfig,
    /// Each handshake state's own bucket.
    pub handshake: BucketConfig,
    /// The server-wide pool every connection and handshake state falls back to.
    pub shared: BucketConfig,
    /// The server-wide pool that alone pays for Data and Disconnect whose counter lies
    /// outside the connection's plausible range (module docs), so junk with off-path
    /// counters never spends a connection's bucket or the shared pool.
    pub implausible: BucketConfig,
}

impl Default for VerifyConfig {
    /// The TS reference's defaults: 100/s burst 50 per connection, 20/s burst 10 per
    /// handshake state, a shared 5000/s burst 5000; and an implausible-counter pool of
    /// 100/s burst 100, small because legitimate traffic never needs it, so it adds little to
    /// the pre-authentication AEAD work spoofed junk can force server-wide.
    fn default() -> Self {
        Self {
            connection: bucket!(100, 50),
            handshake: bucket!(20, 10),
            shared: bucket!(5000, 5000),
            implausible: bucket!(100, 100),
        }
    }
}

/// Whether the policy binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// SPEC §4.5's v1 policy.
    Production,
    /// C7's reference policy (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    Reference,
}

/// A server's local policy (C7): budgets, rate limits, caps and the handshake-state lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalPolicy {
    /// The most connections at once (ConnectRequest step 10, ChallengeResponse step 5).
    pub max_connections: NonZeroU32,
    /// The most handshake states at once (PROTOCOL §Handshake: at most 256).
    pub max_handshakes: NonZeroU32,
    /// A handshake state is discarded this long after its creation (PROTOCOL: 5000 ms).
    pub handshake_lifetime_ms: NonZeroU32,
    /// The handshake limiter (ConnectRequest step 4).
    pub limiter: LimiterConfig,
    /// The pre-authentication verify budgets.
    pub verify: VerifyConfig,
    /// The post-authentication rate limit per connection, in authenticated packets.
    pub post_auth: BucketConfig,
    mode: Mode,
}

impl Default for LocalPolicy {
    /// The production policy: 64 connections, 256 handshake states, a 5000 ms handshake
    /// lifetime, the default limiter and verify budgets, and 400 authenticated packets per
    /// second with bursts of 200 per connection.
    fn default() -> Self {
        Self {
            max_connections: nz!(64),
            max_handshakes: nz!(256),
            handshake_lifetime_ms: nz!(5000),
            limiter: LimiterConfig::default(),
            verify: VerifyConfig::default(),
            post_auth: bucket!(400, 200),
            mode: Mode::Production,
        }
    }
}

impl LocalPolicy {
    /// C7's reference policy (test only): every local step is non-binding, handshake state
    /// ends only when a connection consumes it, nothing is drawn from the policy entropy, and
    /// every connection runs the null scheduler (C6).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn reference() -> Self {
        Self {
            mode: Mode::Reference,
            ..Self::default()
        }
    }

    /// Whether this is the reference policy.
    #[must_use]
    pub const fn is_reference(&self) -> bool {
        match self.mode {
            Mode::Production => false,
            #[cfg(any(test, feature = "test-hooks"))]
            Mode::Reference => true,
        }
    }
}

/// A client's local policy. In M1 the client's local steps (Data steps 1 and 5) are
/// non-binding, as in the TS reference: a client holds one connection, so a verify budget
/// could only starve that connection. The policy selects the scheduler.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientPolicy {
    reference: bool,
}

impl ClientPolicy {
    /// C7's reference policy (test only): the client runs the null scheduler.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn reference() -> Self {
        Self { reference: true }
    }

    /// Whether this is the reference policy.
    #[must_use]
    pub const fn is_reference(&self) -> bool {
        self.reference
    }
}

/// What a limiter charge replaced, so an implementation fault later in the same call can
/// restore it exactly.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LimiterCharge {
    /// A share paid; its previous state.
    Slot(usize, TokenBucket),
    /// The global budget paid; its previous state (and the share's refill, also restored).
    Global(usize, TokenBucket, TokenBucket),
}

/// A limiter decision.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LimiterOutcome {
    /// Paid for; the charge can be rolled back.
    Charged(LimiterCharge),
    /// The share and the global budget are spent: IGNORE.
    Spent,
    /// The limiter found its own state inconsistent (no input reaches this): IGNORE,
    /// counted under its own reason.
    Internal,
}

/// The limiter's 128-bit SipHash key, a local-policy secret drawn from the policy entropy.
/// Modelled on `wire::Key`: it owns its bytes, wipes them on drop, and its `Debug` never
/// prints them (review S1).
pub(crate) struct LimiterKey([u8; 16]);

impl LimiterKey {
    /// A key drawn whole from `entropy`, straight into the key's own array.
    pub(crate) fn draw<E: crate::Entropy + ?Sized>(
        entropy: &mut E,
    ) -> Result<Self, crate::EntropyError> {
        let mut key = Self([0; 16]);
        entropy.fill(&mut key.0)?;
        Ok(key)
    }

    /// A key holding these bytes (unit tests).
    #[cfg(test)]
    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// SipHash's two key words, built on the caller's stack for one hash.
    pub(crate) fn words(&self) -> (u64, u64) {
        let (lo, hi) = self.0.split_at(8);
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        a.copy_from_slice(lo);
        b.copy_from_slice(hi);
        let words = (u64::from_le_bytes(a), u64::from_le_bytes(b));
        a.zeroize();
        b.zeroize();
        words
    }
}

impl Drop for LimiterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for LimiterKey {}

impl fmt::Debug for LimiterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LimiterKey(..)")
    }
}

/// The handshake limiter (module docs).
#[derive(Debug)]
pub(crate) struct HandshakeLimiter {
    key: LimiterKey,
    /// `slots.len() − 1`; the length is a power of two.
    mask: usize,
    slots: Vec<TokenBucket>,
    global: TokenBucket,
}

impl HandshakeLimiter {
    /// A limiter at `now` whose share-choosing key is `key` (from the policy entropy).
    /// `config.slots_log2` is at most [`MAX_LIMITER_SLOTS_LOG2`] (the caller checked it).
    pub(crate) fn new(config: &LimiterConfig, key: LimiterKey, now: Time) -> Option<Self> {
        if config.slots_log2 > MAX_LIMITER_SLOTS_LOG2 {
            return None;
        }
        let len = 1usize.checked_shl(u32::from(config.slots_log2))?;
        let mask = len.checked_sub(1)?;
        Some(Self {
            key,
            mask,
            slots: alloc::vec![TokenBucket::new(config.slot, now); len],
            global: TokenBucket::new(config.global, now),
        })
    }

    /// The share of the source whose key bytes are `key`.
    fn slot_of(&self, key: &[u8]) -> usize {
        // SipHash-2-4, the standard defence against hash flooding, from `core`; the type
        // is deprecated only in favour of `std`'s RandomState wrappers, which a `no_std`
        // crate cannot use, and its output is fixed by the SipHash paper.
        #[allow(
            deprecated,
            reason = "core::hash::SipHasher is SipHash-2-4; no_std has no undeprecated keyed form"
        )]
        let mut h = {
            let (mut k0, mut k1) = self.key.words();
            let h = core::hash::SipHasher::new_with_keys(k0, k1);
            k0.zeroize();
            k1.zeroize();
            h
        };
        h.write(key);
        // Truncating the hash to a usize keeps its low bits, which are all a share index
        // reads: the mask is below 2¹⁶.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "only the low bits of the hash choose the share"
        )]
        let low = h.finish() as usize;
        low & self.mask
    }

    /// Charges one ConnectRequest from the source `key` at `now`.
    ///
    /// # Errors
    /// [`TimeError::Backward`]; nothing changes.
    pub(crate) fn take(&mut self, key: &[u8], now: Time) -> Result<LimiterOutcome, TimeError> {
        let index = self.slot_of(key);
        let Some(slot) = self.slots.get_mut(index) else {
            // The index is masked below the table's length; this arm only names the
            // invariant's failure so the server can count it, never a silent pass.
            return Ok(LimiterOutcome::Internal);
        };
        let before_slot = *slot;
        let before_global = self.global;
        // Both refills are checked before either bucket changes.
        let mut trial_slot = before_slot;
        if trial_slot.take(now)? {
            *slot = trial_slot;
            return Ok(LimiterOutcome::Charged(LimiterCharge::Slot(
                index,
                before_slot,
            )));
        }
        let mut trial_global = before_global;
        let paid = trial_global.take(now)?;
        *slot = trial_slot;
        self.global = trial_global;
        Ok(if paid {
            LimiterOutcome::Charged(LimiterCharge::Global(index, before_slot, before_global))
        } else {
            LimiterOutcome::Spent
        })
    }

    /// Restores the state `charge` replaced: the request it paid for ended on an
    /// implementation fault and counts as never received.
    pub(crate) fn rollback(&mut self, charge: LimiterCharge) {
        match charge {
            LimiterCharge::Slot(index, before) => {
                if let Some(slot) = self.slots.get_mut(index) {
                    *slot = before;
                }
            }
            LimiterCharge::Global(index, before_slot, before_global) => {
                if let Some(slot) = self.slots.get_mut(index) {
                    *slot = before_slot;
                }
                self.global = before_global;
            }
        }
    }
}

/// Which bucket paid a verification, and the state it replaced (for the refund).
#[derive(Clone, Copy, Debug)]
pub(crate) enum VerifyCharge {
    /// The handshake state's or connection's own bucket.
    Own(TokenBucket),
    /// The shared pool (and the own bucket's refill).
    Shared(TokenBucket, TokenBucket),
}

/// Charges one verification to `own`, falling back to `shared`; `Ok(None)` when both are
/// spent (IGNORE).
///
/// # Errors
/// [`TimeError::Backward`]; nothing changes.
pub(crate) fn verify_take(
    own: &mut TokenBucket,
    shared: &mut TokenBucket,
    now: Time,
) -> Result<Option<VerifyCharge>, TimeError> {
    let before_own = *own;
    let mut trial_own = before_own;
    if trial_own.take(now)? {
        *own = trial_own;
        return Ok(Some(VerifyCharge::Own(before_own)));
    }
    let before_shared = *shared;
    let mut trial_shared = before_shared;
    let paid = trial_shared.take(now)?;
    *own = trial_own;
    *shared = trial_shared;
    Ok(paid.then_some(VerifyCharge::Shared(before_own, before_shared)))
}

/// Refunds a verification: the datagram authenticated, so it cost nothing.
pub(crate) fn verify_refund(own: &mut TokenBucket, shared: &mut TokenBucket, charge: VerifyCharge) {
    match charge {
        VerifyCharge::Own(before) => *own = before,
        VerifyCharge::Shared(before_own, before_shared) => {
            *own = before_own;
            *shared = before_shared;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        reason = "test code: a failed expectation is the test failing"
    )]

    use super::*;

    const fn ms(n: u64) -> Time {
        Time::from_micros(n * 1000)
    }

    fn cfg(rate: u32, burst: u32) -> BucketConfig {
        BucketConfig::new(
            NonZeroU32::new(rate).unwrap(),
            NonZeroU32::new(burst).unwrap(),
        )
    }

    #[test]
    fn bucket_refills_exactly_and_stops_at_its_burst() {
        let mut b = TokenBucket::new(cfg(10, 2), ms(0));
        assert_eq!(b.take(ms(0)), Ok(true));
        assert_eq!(b.take(ms(0)), Ok(true));
        assert_eq!(b.take(ms(0)), Ok(false));
        // 10/s: one token per 100 ms, exactly.
        assert_eq!(b.take(ms(99)), Ok(false));
        assert_eq!(b.take(ms(100)), Ok(true));
        assert_eq!(b.tokens_at(ms(10_000)), Ok(2), "never more than the burst");
        assert_eq!(b.take(ms(5)), Err(TimeError::Backward));
        assert_eq!(
            b.tokens_at(ms(100)),
            Ok(0),
            "a refused take changed nothing"
        );
    }

    #[test]
    fn huge_elapsed_times_saturate_at_the_burst_without_overflow() {
        let mut b = TokenBucket::new(cfg(u32::MAX, u32::MAX), Time::ZERO);
        assert_eq!(b.take(Time::from_micros(u64::MAX)), Ok(true));
        assert_eq!(
            b.tokens_at(Time::from_micros(u64::MAX)),
            Ok(u64::from(u32::MAX) - 1)
        );
    }

    fn limiter(slots_log2: u8, slot: (u32, u32), global: (u32, u32)) -> HandshakeLimiter {
        let config = LimiterConfig {
            slots_log2,
            slot: cfg(slot.0, slot.1),
            global: cfg(global.0, global.1),
        };
        HandshakeLimiter::new(&config, LimiterKey::from_bytes([7; 16]), ms(0)).unwrap()
    }

    #[test]
    fn a_spent_share_falls_back_to_the_bounded_global_budget() {
        let mut l = limiter(2, (1, 1), (1, 1));
        let key = [4u8, 10, 0, 0, 1];
        assert!(matches!(
            l.take(&key, ms(0)),
            Ok(LimiterOutcome::Charged(LimiterCharge::Slot(..)))
        ));
        assert!(matches!(
            l.take(&key, ms(0)),
            Ok(LimiterOutcome::Charged(LimiterCharge::Global(..)))
        ));
        assert!(matches!(l.take(&key, ms(0)), Ok(LimiterOutcome::Spent)));
        assert!(
            matches!(
                l.take(&key, ms(1000)),
                Ok(LimiterOutcome::Charged(LimiterCharge::Slot(..)))
            ),
            "the share refills with time"
        );
    }

    #[test]
    fn rollback_restores_the_exact_state() {
        let mut l = limiter(2, (1, 1), (1, 1));
        let key = [4u8, 1, 2, 3, 4];
        let before_slots = l.slots.clone();
        let before_global = l.global;
        let charged = |o| match o {
            Ok(LimiterOutcome::Charged(c)) => c,
            other => panic!("expected a charge, got {other:?}"),
        };
        let charge = charged(l.take(&key, ms(3)));
        l.rollback(charge);
        assert_eq!(l.slots, before_slots);
        assert_eq!(l.global, before_global);
        let first = charged(l.take(&key, ms(3)));
        let second = charged(l.take(&key, ms(3)));
        assert!(matches!(second, LimiterCharge::Global(..)));
        let (s, g) = (l.slots.clone(), l.global);
        l.rollback(second);
        assert_ne!((l.slots.clone(), l.global), (s, g));
        l.rollback(first);
        assert_eq!((l.slots.clone(), l.global), (before_slots, before_global));
    }

    #[test]
    fn the_share_depends_on_the_key_and_the_policy_secret() {
        let config = LimiterConfig::default();
        let a = HandshakeLimiter::new(&config, LimiterKey::from_bytes([1; 16]), ms(0)).unwrap();
        let b = HandshakeLimiter::new(&config, LimiterKey::from_bytes([2; 16]), ms(0)).unwrap();
        let keys: Vec<[u8; 5]> = (0u8..64).map(|i| [4, 10, 0, 0, i]).collect();
        let sa: Vec<usize> = keys.iter().map(|k| a.slot_of(k)).collect();
        let sb: Vec<usize> = keys.iter().map(|k| b.slot_of(k)).collect();
        assert_ne!(sa, sb, "another secret maps sources to other shares");
        assert!(sa.iter().all(|&s| s < 4096));
        let distinct = {
            let mut v = sa.clone();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        assert!(
            distinct > 56,
            "64 sources spread over 4096 shares ({distinct} distinct)"
        );
    }

    #[test]
    fn oversized_tables_are_refused() {
        let config = LimiterConfig {
            slots_log2: MAX_LIMITER_SLOTS_LOG2 + 1,
            ..LimiterConfig::default()
        };
        assert!(HandshakeLimiter::new(&config, LimiterKey::from_bytes([0; 16]), ms(0)).is_none());
    }

    #[test]
    fn verify_budget_is_work_conserving() {
        let mut own = TokenBucket::new(cfg(1, 1), ms(0));
        let mut shared = TokenBucket::new(cfg(1, 1), ms(0));
        let c1 = verify_take(&mut own, &mut shared, ms(0)).unwrap().unwrap();
        assert!(matches!(c1, VerifyCharge::Own(_)));
        let c2 = verify_take(&mut own, &mut shared, ms(0)).unwrap().unwrap();
        assert!(matches!(c2, VerifyCharge::Shared(..)));
        assert!(verify_take(&mut own, &mut shared, ms(0)).unwrap().is_none());
        // Both authenticated: refunded, in reverse order, back to full.
        verify_refund(&mut own, &mut shared, c2);
        verify_refund(&mut own, &mut shared, c1);
        assert_eq!(own.tokens_at(ms(0)), Ok(1));
        assert_eq!(shared.tokens_at(ms(0)), Ok(1));
    }

    #[test]
    fn reference_policy_is_marked_and_production_is_the_default() {
        assert!(!LocalPolicy::default().is_reference());
        assert!(LocalPolicy::reference().is_reference());
        assert!(!ClientPolicy::default().is_reference());
        assert!(ClientPolicy::reference().is_reference());
    }
}
