//! Wire v2's local policy (H.6, H.7, H.9, P.7's *local* steps; handshake.md §2.3, §2.5; C7v2) and
//! the admission seam. Every number is an integer in a type that cannot hold a value that switches
//! a budget off: a rate and a depth are `NonZeroU32`, and a depth too small to deliver what it
//! guards is refused where it is built, so no budget can read NaN or ever stop delivering.

use alloc::vec::Vec;
use core::hash::Hasher as _;
use core::num::NonZeroU32;

use zeroize::Zeroize;

use super::super::policy::LimiterKey;
use super::ConfigErrorV2;
use crate::link::{AllocationId, PlayerId};
use crate::reliable::v2::GUARANTEED_CHUNK_V2;
use crate::wire::v2::{Addr, Cid, MIN_SEALED_SHORT, RefuseReason};
use crate::{Entropy, Time};

// ------------------------------------------------------------------ admission (C7v2)

/// `at_request`'s answer: admit, or the first failing reason in H.7's order. A reason and a
/// retry-after that do not belong together cannot be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admit {
    /// All clear.
    Admit,
    /// Step 13.
    AllocationUnknown,
    /// Step 14.
    IdentityRefused,
    /// Step 14.
    RejoinBackoff {
        /// What the Refuse carries.
        retry_after_ms: u32,
    },
    /// Step 16, held until step 15 passed.
    Incompatible,
    /// Step 16, held until step 15 passed.
    SessionFull,
    /// Step 16, held until step 15 passed.
    ServerFull,
}

impl Admit {
    pub(super) const fn refusal(self) -> Option<RefuseReason> {
        match self {
            Self::Admit => None,
            Self::AllocationUnknown => Some(RefuseReason::AllocationUnknown),
            Self::IdentityRefused => Some(RefuseReason::IdentityRefused),
            Self::RejoinBackoff { retry_after_ms } => {
                Some(RefuseReason::RejoinBackoff { retry_after_ms })
            }
            Self::Incompatible => Some(RefuseReason::Incompatible),
            Self::SessionFull => Some(RefuseReason::SessionFull),
            Self::ServerFull => Some(RefuseReason::ServerFull),
        }
    }

    /// Steps 13 and 14's reasons apply at once; step 16's wait for step 15.
    pub(super) const fn is_immediate(self) -> bool {
        matches!(
            self,
            Self::AllocationUnknown | Self::IdentityRefused | Self::RejoinBackoff { .. }
        )
    }
}

/// `at_response`'s answer: a ChallengeResponse is never refused, only dropped under a counted
/// reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdmitResponse {
    /// All clear.
    Admit,
    /// Step 9.
    RefusedSince,
    /// Step 11.
    Capacity,
}

/// The session's tick rate, 1..=1000 (P.8), so the inbound budget's refill cannot be zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TickRate(u16);

impl TickRate {
    /// A tick rate, or `None` outside 1..=1000.
    #[must_use]
    pub const fn new(hz: u16) -> Option<Self> {
        if hz >= 1 && hz <= 1000 {
            Some(Self(hz))
        } else {
            None
        }
    }

    /// Hertz.
    #[must_use]
    pub const fn hz(self) -> u16 {
        self.0
    }
}

/// A bucket's rate and depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BucketRate {
    /// Tokens per second.
    pub per_second: NonZeroU32,
    /// The depth, and the start.
    pub depth: NonZeroU32,
}

/// The reliable rate (budgets.md G1): chunk bytes per second, per (allocation, identity). A depth
/// below the guaranteed chunk could never send a full fragment, so it cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReliableRate {
    bytes_per_second: NonZeroU32,
    depth_bytes: NonZeroU32,
}

impl ReliableRate {
    /// A rate, or `None` for a depth below 1,159 B.
    #[must_use]
    pub const fn new(bytes_per_second: NonZeroU32, depth_bytes: NonZeroU32) -> Option<Self> {
        if (depth_bytes.get() as usize) < GUARANTEED_CHUNK_V2 {
            None
        } else {
            Some(Self {
                bytes_per_second,
                depth_bytes,
            })
        }
    }
}

/// What a connection takes from its allocation (C7v2, C15v2's `connection_config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionConfig {
    /// The model's largest reliable message, server to client (C6v2).
    pub max_server_to_client: u32,
    /// The session's tick rate.
    pub tick_rate: TickRate,
    /// The reliable rate; `None` means an unlimited allowance (replication).
    pub reliable_rate: Option<ReliableRate>,
    /// The allocation's cap on live used-token entries; `None`: the policy's default.
    pub token_cap: Option<u32>,
    /// The allocation's handshake budget; `None`: the policy's default.
    pub handshake_budget: Option<BucketRate>,
}

/// The admission seam (handshake.md §2.10; C7v2). It never sees key material and never draws
/// entropy. C19's `admission` implements it.
pub trait Admission {
    /// H.7 step 13, called once.
    fn at_request(&self, allocation: AllocationId, sim_id: &[u8; 32], identity: PlayerId) -> Admit;
    /// ChallengeResponse step 9, called once, judged at that moment.
    fn at_response(&self, allocation: AllocationId, identity: PlayerId) -> AdmitResponse;
    /// The allocation's per-connection numbers. `None` for one it no longer has: the datagram is
    /// dropped and counted (`admission_fault`), never an error out of the receive path.
    fn connection_config(&self, allocation: AllocationId) -> Option<ConnectionConfig>;
    /// The identity's backoff, for a `too_slow` close's `retryAfterMs` (C13: "the shard fills it from
    /// the identity's record"). Read-only; called once per such close.
    fn too_slow_retry_after_ms(&self, allocation: AllocationId, identity: PlayerId) -> u32;
}

// ------------------------------------------------------------------ the buckets

const MICROS_PER_SECOND: u128 = 1_000_000;

/// An integer token bucket: tokens held in millionths, so every refill is exact. Starts full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Bucket {
    /// Tokens × 10⁶; below `depth × 10⁶ + 1`.
    tokens: u128,
    last: Option<Time>,
}

impl Bucket {
    pub(super) const fn full(rate: BucketRate) -> Self {
        Self {
            tokens: scale(rate.depth.get() as u64),
            last: None,
        }
    }

    fn refill(&mut self, rate: BucketRate, now: Time) {
        let cap = scale(u64::from(rate.depth.get()));
        if let Some(last) = self.last {
            // `now` passed the endpoint's monotonic guard, so a backward read cannot be here;
            // an elapsed of 0 is the safe reading of one that is.
            let elapsed = u128::from(now.micros_since(last).unwrap_or(0));
            let added = elapsed.saturating_mul(u128::from(rate.per_second.get()));
            self.tokens = self.tokens.saturating_add(added).min(cap);
        }
        self.last = Some(now);
    }

    pub(super) fn take(&mut self, rate: BucketRate, now: Time, cost: u64) -> bool {
        self.refill(rate, now);
        match self.tokens.checked_sub(scale(cost)) {
            Some(left) => {
                self.tokens = left;
                true
            }
            None => false,
        }
    }

    pub(super) fn refund(&mut self, rate: BucketRate, cost: u64) {
        let cap = scale(u64::from(rate.depth.get()));
        self.tokens = self.tokens.saturating_add(scale(cost)).min(cap);
    }

    /// Whether it holds its whole depth at `now`.
    pub(super) fn is_full(&mut self, rate: BucketRate, now: Time) -> bool {
        self.refill(rate, now);
        self.tokens >= scale(u64::from(rate.depth.get()))
    }

    /// The whole tokens held at `now`.
    pub(super) fn available(&mut self, rate: BucketRate, now: Time) -> u64 {
        self.refill(rate, now);
        u64::try_from(self.tokens / MICROS_PER_SECOND).unwrap_or(u64::MAX)
    }

    /// Spends `cost` tokens the caller has already seen are there: a reliable allowance.
    pub(super) fn spend(&mut self, cost: u64) {
        self.tokens = self.tokens.saturating_sub(scale(cost));
    }

    #[cfg(test)]
    pub(super) const fn tokens_for_test(&self) -> u128 {
        self.tokens / MICROS_PER_SECOND
    }
}

const fn scale(v: u64) -> u128 {
    // A u64 × 10⁶ fits a u128.
    (v as u128).wrapping_mul(MICROS_PER_SECOND)
}

// ------------------------------------------------------------------ the limiter

/// The largest limiter table: 2¹⁶ buckets.
pub const MAX_LIMITER_SLOTS_LOG2_V2: u8 = 16;
const LEVEL_CID: u8 = 7;
/// One ConnectRequest, what a limiter must be able to pass (H.1).
const HS_BYTES: u32 = 1200;

/// The byte-charging hierarchical limiter's numbers (handshake.md §2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimiterConfigV2 {
    /// Table size, as a power of two; bounded, so a flood cannot grow memory.
    pub slots_log2: u8,
    /// One level's share, in bytes.
    pub level: BucketRate,
    /// One CID bucket's small guaranteed share, in bytes (review I).
    pub cid: BucketRate,
    /// The core's shared pool, in bytes.
    pub shared: BucketRate,
}

/// A charge that can be returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LimiterCharge {
    slots: [Option<usize>; 3],
    cid_slot: Option<usize>,
    bytes: u64,
    shared: bool,
}

/// The hierarchical limiter: IPv4 /32 within /24; IPv6 /64 within /56 within /48; never finer than
/// /64. A datagram is charged at every level; it passes if every level has budget, and otherwise
/// falls to the shared pool. A level is a fairness share, never a hard key. A key holds no port.
#[derive(Debug)]
pub(super) struct HierarchicalLimiter {
    key: LimiterKey,
    mask: usize,
    slots: Vec<Bucket>,
    cid_slots: Vec<Bucket>,
    shared: Bucket,
    cfg: LimiterConfigV2,
}

impl HierarchicalLimiter {
    pub(super) fn new<E: Entropy + ?Sized>(
        cfg: LimiterConfigV2,
        entropy: &mut E,
    ) -> Result<Self, ConfigErrorV2> {
        if cfg.slots_log2 > MAX_LIMITER_SLOTS_LOG2_V2 {
            return Err(ConfigErrorV2::LimiterSlots);
        }
        let len = 1usize
            .checked_shl(u32::from(cfg.slots_log2))
            .ok_or(ConfigErrorV2::LimiterSlots)?;
        let mask = len.checked_sub(1).ok_or(ConfigErrorV2::LimiterSlots)?;
        let key = LimiterKey::draw(entropy).map_err(ConfigErrorV2::Entropy)?;
        Ok(Self {
            key,
            mask,
            slots: alloc::vec![Bucket::full(cfg.level); len],
            cid_slots: alloc::vec![Bucket::full(cfg.cid); len],
            shared: Bucket::full(cfg.shared),
            cfg,
        })
    }

    fn slot_of(&self, level: u8, id: &[u8]) -> usize {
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
        h.write_u8(level);
        h.write(id);
        #[allow(
            clippy::cast_possible_truncation,
            reason = "only the low bits of the hash choose the share"
        )]
        let low = h.finish() as usize;
        low & self.mask
    }

    /// The source's levels, coarsest last.
    fn keys(&self, source: &Addr) -> [Option<usize>; 3] {
        let mut out = [None; 3];
        let mut at = 0usize;
        match source.ip() {
            core::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                for (level, n) in [(0u8, 4usize), (1, 3)] {
                    if let (Some(s), Some(p)) = (out.get_mut(at), o.get(..n)) {
                        *s = Some(self.slot_of(level, p));
                    }
                    at = at.wrapping_add(1);
                }
            }
            core::net::IpAddr::V6(v6) => {
                let o = v6.octets();
                for (level, n) in [(2u8, 8usize), (3, 7), (4, 6)] {
                    if let (Some(s), Some(p)) = (out.get_mut(at), o.get(..n)) {
                        *s = Some(self.slot_of(level, p));
                    }
                    at = at.wrapping_add(1);
                }
            }
        }
        out
    }

    /// A ChallengeResponse's verify charge (H.7 ChallengeResponse step 2; handshake.md §2.5): it
    /// passes if its CID bucket has budget, and otherwise falls through to the prefix levels and
    /// the shared pool. An off-path attacker does not know the victim's CID, so its junk spreads
    /// over every bucket, and to starve one victim it must exhaust the whole level.
    pub(super) fn take_response(
        &mut self,
        source: &Addr,
        cid: Option<Cid>,
        bytes: u64,
        now: Time,
    ) -> Option<LimiterCharge> {
        if let Some(c) = cid {
            let slot = self.slot_of(LEVEL_CID, c.as_bytes());
            let rate = self.cfg.cid;
            if self
                .cid_slots
                .get_mut(slot)
                .is_some_and(|b| b.take(rate, now, bytes))
            {
                return Some(LimiterCharge {
                    slots: [None; 3],
                    cid_slot: Some(slot),
                    bytes,
                    shared: false,
                });
            }
        }
        self.take(source, bytes, now)
    }

    pub(super) fn take(&mut self, source: &Addr, bytes: u64, now: Time) -> Option<LimiterCharge> {
        let keys = self.keys(source);
        let level = self.cfg.level;
        let mut taken: [Option<usize>; 3] = [None; 3];
        for (i, k) in keys.iter().enumerate() {
            let Some(k) = *k else { continue };
            let passes = self
                .slots
                .get_mut(k)
                .is_some_and(|b| b.take(level, now, bytes));
            if !passes {
                for t in taken.iter().flatten() {
                    if let Some(b) = self.slots.get_mut(*t) {
                        b.refund(level, bytes);
                    }
                }
                return self
                    .shared
                    .take(self.cfg.shared, now, bytes)
                    .then_some(LimiterCharge {
                        slots: [None; 3],
                        cid_slot: None,
                        bytes,
                        shared: true,
                    });
            }
            if let Some(t) = taken.get_mut(i) {
                *t = Some(k);
            }
        }
        Some(LimiterCharge {
            slots: taken,
            cid_slot: None,
            bytes,
            shared: false,
        })
    }

    /// A CID bucket's whole tokens (test only).
    #[cfg(test)]
    pub(super) fn cid_tokens_for_test(&mut self, cid: Cid, now: Time) -> u64 {
        let slot = self.slot_of(LEVEL_CID, cid.as_bytes());
        let rate = self.cfg.cid;
        self.cid_slots
            .get_mut(slot)
            .map_or(0, |b| b.available(rate, now))
    }

    pub(super) fn refund(&mut self, charge: LimiterCharge) {
        if charge.shared {
            self.shared.refund(self.cfg.shared, charge.bytes);
        }
        for s in charge.slots.iter().flatten() {
            if let Some(b) = self.slots.get_mut(*s) {
                b.refund(self.cfg.level, charge.bytes);
            }
        }
        if let Some(s) = charge.cid_slot
            && let Some(b) = self.cid_slots.get_mut(s)
        {
            b.refund(self.cfg.cid, charge.bytes);
        }
    }
}

// ------------------------------------------------------------------ the policy

/// When the core asks for a cookie (H.7 step 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieMode {
    /// Never.
    Never,
    /// Always.
    Always,
    /// Above this many requests a second.
    AboveRequestsPerSecond(u32),
}

/// The verify budget's numbers (H7; C7v2 › The verify budget): work units, per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyConfigV2 {
    /// Refill, in ceiling-sized opens per tick of the session's rate.
    pub refill_opens_per_tick: NonZeroU32,
    /// Depth, in ceiling-sized opens: at least the inbound bucket's 20.
    pub depth_opens: NonZeroU32,
    /// The core's verify pool, separate from the handshake's shared pool: work units.
    pub pool: BucketRate,
}

/// The largest open's work (budgets.md §3.1): 505 + ⌈1,173 × 5 ÷ 4⌉.
pub const CEILING_OPEN_WU: u32 = 1972;
/// The opens the inbound bucket admits in a tick with its depth spent (C7v2).
pub const INBOUND_ADMITS_OPENS: u32 = 20;

/// The work an AEAD open of a `datagram_len`-byte datagram costs (budgets.md §3.1): 505 wu plus
/// 5 wu per 4 B of its real plaintext, rounded up.
#[must_use]
pub fn open_work_units(datagram_len: usize) -> u64 {
    let plain = datagram_len.saturating_sub(MIN_SEALED_SHORT);
    let plain = u64::try_from(plain).unwrap_or(0);
    plain.saturating_mul(5).div_ceil(4).saturating_add(505)
}

/// The inbound budget's depth floor (C7v2): 2 × `MAX_DATAGRAM`, set by the wire, no lever.
pub const INBOUND_DEPTH_FLOOR: u32 = 2400;
/// The inbound budget's refill per tick (C7v2).
pub const INBOUND_BYTES_PER_TICK: u32 = 256;
/// Each authenticated datagram is charged at least this (P.7 step 7).
pub const INBOUND_MIN_CHARGE: u64 = 128;

/// A server's local policy: the budgets and caps of handshake.md §2.3 and §2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalPolicyV2 {
    /// The cookie trigger.
    pub cookie: CookieMode,
    /// Live connections on the core; a superseded one counts as replaced.
    pub max_connections: u32,
    /// The pre-open, CookieReply and ChallengeResponse verify limiter.
    pub limiter: LimiterConfigV2,
    /// The server-wide handshake budget.
    pub handshake: BucketRate,
    /// The verify budget.
    pub verify: VerifyConfigV2,
    /// The core-wide cap on used-token entries.
    pub core_token_cap: u32,
    /// The default allocation cap.
    pub allocation_token_cap: u32,
    /// The default allocation budget.
    pub allocation_handshake: BucketRate,
    /// At most 10 s (H.6).
    pub blob_lifetime_ms: u32,
    /// How long a previous key still opens packets (H.8).
    pub previous_key_grace_ms: u32,
    /// A path challenge's retry interval.
    pub path_retry_ms: u32,
    /// A validation timeout returns the connection to its last validated path (H.9).
    pub path_validation_timeout_ms: u32,
    /// The inbound budget's depth, at least [`INBOUND_DEPTH_FLOOR`].
    pub inbound_depth: u32,
    /// Local pacing of Challenges per token (H.6).
    pub challenge_pacing_ms: u32,
    /// Local cap of Challenges per token (H.6).
    pub challenge_cap: u32,
    pub(super) reference: bool,
}

#[allow(
    clippy::panic,
    reason = "const evaluation over literals: a zero is a build error, never a run-time panic"
)]
const fn nz(v: u32) -> NonZeroU32 {
    match NonZeroU32::new(v) {
        Some(n) => n,
        None => panic!("a literal budget is not zero"),
    }
}

impl Default for LocalPolicyV2 {
    /// The defaults. Numbers the design names are its own: pacing, the cap, the inbound budget.
    /// The rest are development defaults M2-WP11 B calibrates on the §9.1 host.
    fn default() -> Self {
        Self {
            cookie: CookieMode::AboveRequestsPerSecond(2000),
            max_connections: 4096,
            limiter: LimiterConfigV2 {
                slots_log2: 12,
                level: BucketRate {
                    per_second: nz(120_000),
                    depth: nz(24_000),
                },
                cid: BucketRate {
                    per_second: nz(2400),
                    depth: nz(4800),
                },
                shared: BucketRate {
                    per_second: nz(6_000_000),
                    depth: nz(600_000),
                },
            },
            handshake: BucketRate {
                per_second: nz(1000),
                depth: nz(1000),
            },
            verify: VerifyConfigV2 {
                refill_opens_per_tick: nz(2),
                depth_opens: nz(INBOUND_ADMITS_OPENS),
                // About 5,000 ceiling-sized opens a second (C7v2: about 0.9% of a core).
                pool: BucketRate {
                    per_second: nz(5000 * CEILING_OPEN_WU),
                    depth: nz(100 * CEILING_OPEN_WU),
                },
            },
            core_token_cap: 65_536,
            allocation_token_cap: 4 * 32 + 8,
            allocation_handshake: BucketRate {
                per_second: nz(32),
                depth: nz(64),
            },
            blob_lifetime_ms: 5000,
            previous_key_grace_ms: 3000,
            path_retry_ms: 500,
            path_validation_timeout_ms: 3000,
            inbound_depth: INBOUND_DEPTH_FLOOR,
            challenge_pacing_ms: 250,
            challenge_cap: 16,
            reference: false,
        }
    }
}

impl LocalPolicyV2 {
    /// The reference policy (test only; C7v2, C9v2's traces): every local step non-binding, the
    /// null scheduler, no periodic rotation (the blob key still rotates at its seal limit, PROTOCOL
    /// v2 H.3).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn reference() -> Self {
        Self {
            cookie: CookieMode::Never,
            max_connections: u32::MAX,
            core_token_cap: u32::MAX,
            allocation_token_cap: u32::MAX,
            challenge_pacing_ms: 0,
            challenge_cap: u32::MAX,
            reference: true,
            ..Self::default()
        }
    }

    /// Judges the numbers no type holds alone.
    ///
    /// # Errors
    /// [`ConfigErrorV2`].
    pub(super) const fn check(&self) -> Result<(), ConfigErrorV2> {
        if self.blob_lifetime_ms == 0 || self.blob_lifetime_ms > 10_000 {
            return Err(ConfigErrorV2::BlobLifetime);
        }
        if self.verify.depth_opens.get() < INBOUND_ADMITS_OPENS {
            return Err(ConfigErrorV2::VerifyDepth);
        }
        if self.inbound_depth < INBOUND_DEPTH_FLOOR {
            return Err(ConfigErrorV2::VerifyDepth);
        }
        // A level's failure falls through to the shared pool, so one depth is enough.
        let (level, shared) = (
            self.limiter.level.depth.get(),
            self.limiter.shared.depth.get(),
        );
        if level < HS_BYTES && shared < HS_BYTES {
            return Err(ConfigErrorV2::LimiterDepth);
        }
        // Each product fits, at the largest tick rate, or the rate would not be what was asked.
        let Some(per_tick) = self
            .verify
            .refill_opens_per_tick
            .get()
            .checked_mul(CEILING_OPEN_WU)
        else {
            return Err(ConfigErrorV2::VerifyDepth);
        };
        if per_tick.checked_mul(1000).is_none()
            || self
                .verify
                .depth_opens
                .get()
                .checked_mul(CEILING_OPEN_WU)
                .is_none()
        {
            return Err(ConfigErrorV2::VerifyDepth);
        }
        Ok(())
    }

    pub(super) const fn is_reference(&self) -> bool {
        self.reference
    }

    /// One connection's verify bucket, in work units.
    pub(super) fn verify_rate(&self, tick: TickRate) -> BucketRate {
        let per_tick = self
            .verify
            .refill_opens_per_tick
            .get()
            .saturating_mul(CEILING_OPEN_WU);
        BucketRate {
            per_second: NonZeroU32::new(per_tick.saturating_mul(u32::from(tick.hz())))
                .unwrap_or(nz(1)),
            depth: NonZeroU32::new(
                self.verify
                    .depth_opens
                    .get()
                    .saturating_mul(CEILING_OPEN_WU),
            )
            .unwrap_or(nz(1)),
        }
    }

    /// One connection's inbound bucket, in bytes.
    pub(super) fn inbound_rate(&self, tick: TickRate) -> BucketRate {
        BucketRate {
            per_second: NonZeroU32::new(
                INBOUND_BYTES_PER_TICK.saturating_mul(u32::from(tick.hz())),
            )
            .unwrap_or(nz(1)),
            depth: NonZeroU32::new(self.inbound_depth).unwrap_or(nz(INBOUND_DEPTH_FLOOR)),
        }
    }
}

impl ReliableRate {
    pub(super) const fn bucket(self) -> BucketRate {
        BucketRate {
            per_second: self.bytes_per_second,
            depth: self.depth_bytes,
        }
    }
}

/// A client's local numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientPolicyV2 {
    /// Abandon after this long with no authenticated packet (H.6).
    pub handshake_timeout_ms: u32,
    /// How long a previous key still opens packets (H.8).
    pub previous_key_grace_ms: u32,
}

impl Default for ClientPolicyV2 {
    fn default() -> Self {
        Self {
            handshake_timeout_ms: 5000,
            previous_key_grace_ms: 3000,
        }
    }
}
