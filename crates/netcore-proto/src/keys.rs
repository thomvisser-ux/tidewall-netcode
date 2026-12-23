//! Wire v2's keys: the HKDF schedule, key update, the integrity limit, and the epoch, cookie and
//! blob key stores (docs/m2/CONTRACTS.md C4v2; PROTOCOL v2 H.3–H.5, H.8; handshake.md §4). Owned
//! by M2-WP13. Security-class.
//!
//! **Nothing here is hand-rolled.** HKDF-SHA256 and HMAC-SHA256 are the `hkdf` crate's, over
//! `sha2`; the AEAD stays `chacha20poly1305`. No direct `hmac`: `hkdf` re-exports it.
//!
//! **Suite 1 is not enabled.** C4v2 gates it on audit evidence for `curve25519-dalek` 5.x (PLAN
//! §3.5), which M2-WP23 records and which does not exist yet, so `x25519-dalek` is not a
//! dependency. [`public_share`] and [`agree`] are the seam: under suite 2 they are the whole of
//! H.4's zero-share rule, and under suite 1 they return [`KeyError::Suite1NotEnabled`]. Enabling
//! suite 1 changes those two match arms and [`SUITE_1_ENABLED`], and nothing else, because the
//! schedule already takes the DH input ([`DhSecret`]) as a value.
//!
//! **Key memory** (C4v2 › Key memory). Every secret lives in a type that wipes on drop: [`Secret`]
//! (`K_tok`, the attempt secrets), [`EphemeralSecret`], [`DhSecret`], and [`crate::wire::Key`]
//! (epoch, cookie, blob, Refuse and packet keys). `Debug` never prints them. The HMAC and SHA-256
//! states the schedule builds wipe through `sha2/zeroize`, which reaches `digest` and so the
//! HMAC buffers; `hmac`'s own key-derivation block and `hkdf`'s intermediate outputs live on the
//! library's stack and are wiped only best-effort, as C2 allows for copies a dependency's internal
//! moves leave behind.
//!
//! **Sans-IO.** Time and entropy are arguments; nothing here allocates except the epoch store.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU8;

use hkdf::Hkdf;
use hkdf::hmac::{Hmac, KeyInit, Mac};
use netcore_base::ErrorCode;
use netcore_base::codec::Writer;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::token::TOKEN_SKEW_MS;
use crate::types::{Counter, Time, UnixMs};
use crate::wire::v2::{
    Addr, AddrSet, COOKIE_LEN, KeyPhaseBit, MAX_ADDR_LEN, Profile, RANDOM_LEN, SHARE_LEN, Suite,
    WireError,
};
use crate::wire::{KEY_LEN, Key};
use crate::{Entropy, EntropyError};

#[cfg(test)]
mod tests;

/// Whether suite 1 may be issued and exchanged: false until PLAN §3.5's evidence is recorded.
pub const SUITE_1_ENABLED: bool = false;
/// An `Expand` output and a transcript hash: 32 bytes (PROTOCOL v2 H.4).
pub const SECRET_LEN: usize = 32;
/// The integrity limit: 2³⁶ failed verifications per connection (PROTOCOL v2 H.8, H.10).
pub const INTEGRITY_LIMIT: u64 = 1 << 36;
/// Packets under one phase before a sender moves on: 2³⁰ (PROTOCOL v2 H.8).
pub const KEY_UPDATE_PACKETS: u64 = 1 << 30;
/// Microseconds under one phase before a sender moves on: 1 hour (PROTOCOL v2 H.8).
pub const KEY_UPDATE_MICROS: u64 = 3_600_000_000;
/// The cookie period, 60 s (C4v2).
pub const COOKIE_PERIOD_MICROS: u64 = 60_000_000;
/// The longest blob-key period, 30 s (C4v2).
pub const BLOB_PERIOD_MICROS: u64 = 30_000_000;
/// The seals one blob key takes: rotate before 2³² (PROTOCOL v2 H.3).
pub const BLOB_SEAL_LIMIT: u64 = 1 << 32;
/// The most epoch keys a server holds: the current one, the one delivered ahead, and those whose
/// tokens may still arrive. A bound on a store the backend fills, never reached by a client.
pub const MAX_EPOCH_KEYS: usize = 8;

/// `lbl("netcore v2 cr")`.
const LBL_CR: &[u8] = b"\x0dnetcore v2 cr";
/// `lbl("netcore v2 c2s")`.
const LBL_C2S: &[u8] = b"\x0enetcore v2 c2s";
/// `lbl("netcore v2 s2c")`.
const LBL_S2C: &[u8] = b"\x0enetcore v2 s2c";
/// `lbl("netcore v2 key")`.
const LBL_KEY: &[u8] = b"\x0enetcore v2 key";
/// `lbl("netcore v2 ku")`.
const LBL_KU: &[u8] = b"\x0dnetcore v2 ku";
/// `lbl("netcore v2 refuse")`.
const LBL_REFUSE: &[u8] = b"\x11netcore v2 refuse";
/// `lbl("netcore v2 cookie")`.
const LBL_COOKIE: &[u8] = b"\x11netcore v2 cookie";

/// A `keys` failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// HKDF refused an output length. No call here asks for one it refuses; the variant keeps
    /// that refusal typed.
    Hkdf,
    /// An entropy draw was refused; nothing changed (PROTOCOL v2 H.5).
    Entropy(EntropyError),
    /// Suite 1 is gated on audit evidence (C4v2).
    Suite1NotEnabled,
    /// `EpochKeys` is full: [`MAX_EPOCH_KEYS`] live keys.
    EpochStoreFull,
    /// A key delivered under a `keyId` that already names a different key.
    EpochKeyConflict,
    /// A time computation overflowed.
    TimeOverflow,
    /// A `now` lower than one already supplied.
    TimeBackward,
    /// The blob key has sealed 2³² blobs and was not rotated (PROTOCOL v2 H.3).
    BlobKeyExhausted,
    /// The peer moved two phases without the required acknowledgement (PROTOCOL v2 H.8): close
    /// with `key_update_violation`.
    KeyUpdateViolation,
    /// The 2³⁶th failed verification (PROTOCOL v2 H.8): close with `integrity_limit`.
    IntegrityLimit,
    /// A count no connection can reach overflowed.
    PhaseCountOverflow,
}

impl ErrorCode for KeyError {
    fn code(&self) -> u16 {
        match self {
            Self::Hkdf => 0x1700,
            Self::Entropy(_) => 0x1701,
            Self::Suite1NotEnabled => 0x1702,
            Self::EpochStoreFull => 0x1703,
            Self::EpochKeyConflict => 0x1704,
            Self::TimeOverflow => 0x1705,
            Self::TimeBackward => 0x1706,
            Self::BlobKeyExhausted => 0x1707,
            Self::KeyUpdateViolation => 0x1708,
            Self::IntegrityLimit => 0x1709,
            Self::PhaseCountOverflow => 0x170A,
        }
    }
}

impl From<EntropyError> for KeyError {
    fn from(e: EntropyError) -> Self {
        Self::Entropy(e)
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hkdf => f.write_str("HKDF refused an output length"),
            Self::Entropy(e) => write!(f, "keys: {e}"),
            Self::Suite1NotEnabled => f.write_str("suite 1 is not enabled"),
            Self::EpochStoreFull => f.write_str("epoch key store full"),
            Self::EpochKeyConflict => f.write_str("keyId already names a different key"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::TimeBackward => f.write_str("monotonic time went backward"),
            Self::BlobKeyExhausted => f.write_str("blob key has sealed 2^32 blobs"),
            Self::KeyUpdateViolation => f.write_str("key update without acknowledgement"),
            Self::IntegrityLimit => f.write_str("integrity limit reached"),
            Self::PhaseCountOverflow => f.write_str("key phase count overflowed"),
        }
    }
}

impl core::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            _ => None,
        }
    }
}

/// Byte storage that wipes itself when it drops. Generic so a test can hand it borrowed storage
/// and read the bytes after a real drop, with no `unsafe`; the key types use the owned array.
pub(crate) struct Wiped<B: AsMut<[u8]>>(pub(crate) B);

impl<B: AsMut<[u8]>> Drop for Wiped<B> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

/// A 32-byte secret that is not itself a cipher key: `K_tok`, a c2s or s2c secret. It wipes on
/// drop (C4v2). A clone is a second owner that wipes its own copy. No equality, so no secret is
/// compared in variable time.
pub struct Secret(Wiped<[u8; SECRET_LEN]>);

impl Clone for Secret {
    fn clone(&self) -> Self {
        Self::from_bytes(self.0.0)
    }
}

impl Secret {
    /// A secret holding these bytes. The array passed in is moved; a copy the move leaves behind
    /// in the caller's frame is the caller's (C2).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(Wiped(bytes))
    }

    /// A secret copied from `bytes`, which the caller still owns.
    #[must_use]
    pub fn from_array_ref(bytes: &[u8; SECRET_LEN]) -> Self {
        Self::from_bytes(*bytes)
    }

    /// A uniformly random secret.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; nothing is drawn.
    pub fn generate<E: Entropy + ?Sized>(entropy: &mut E) -> Result<Self, EntropyError> {
        let mut secret = Self::from_bytes([0; SECRET_LEN]);
        entropy.fill(&mut secret.0.0)?;
        Ok(secret)
    }

    /// The bytes, borrowed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0.0
    }
}

impl ZeroizeOnDrop for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// An ephemeral X25519 secret, or under suite 2 the discarded draw (PROTOCOL v2 H.6 step 1). It
/// wipes on drop and cannot be cloned.
pub struct EphemeralSecret(
    #[allow(
        dead_code,
        reason = "suite 1's seam: read once `x25519-dalek` arrives; under suite 2 it is discarded"
    )]
    Wiped<[u8; SHARE_LEN]>,
);

impl EphemeralSecret {
    /// A secret holding these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHARE_LEN]) -> Self {
        Self(Wiped(bytes))
    }
}

impl ZeroizeOnDrop for EphemeralSecret {}

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralSecret(..)")
    }
}

/// `DH`, the schedule's second IKM input (PROTOCOL v2 H.4). It wipes on drop.
pub struct DhSecret(Wiped<[u8; SHARE_LEN]>);

impl DhSecret {
    /// Suite 2's DH: 32 zero bytes (PROTOCOL v2 H.4).
    #[must_use]
    pub(crate) const fn suite2() -> Self {
        Self(Wiped([0; SHARE_LEN]))
    }

    /// A DH output from its bytes (test only: the `keyschedule` vectors and T10, which need the
    /// schedule's result for a non-zero DH while suite 1 is gated).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn from_bytes_for_test(bytes: [u8; SHARE_LEN]) -> Self {
        Self(Wiped(bytes))
    }
}

impl ZeroizeOnDrop for DhSecret {}

impl fmt::Debug for DhSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DhSecret(..)")
    }
}

/// The share this end sends under `suite` (PROTOCOL v2 H.6 step 1): 32 zero bytes under suite 2,
/// whatever the draw held.
///
/// # Errors
/// [`KeyError::Suite1NotEnabled`] under suite 1. This is suite 1's seam (see the module docs).
pub fn public_share(suite: Suite, _secret: &EphemeralSecret) -> Result<[u8; SHARE_LEN], KeyError> {
    match suite {
        Suite::NoExchange => Ok([0; SHARE_LEN]),
        Suite::X25519 => Err(KeyError::Suite1NotEnabled),
    }
}

/// `DH` for this attempt under `suite` (PROTOCOL v2 H.4). The caller has judged the shares against
/// the suite (H.7 step 12, and the client's Challenge path).
///
/// # Errors
/// [`KeyError::Suite1NotEnabled`] under suite 1. This is suite 1's seam: when `x25519-dalek`
/// arrives, the library's contributory test is the only rejection rule (C4v2).
pub fn agree(
    suite: Suite,
    _secret: &EphemeralSecret,
    _peer_share: &[u8; SHARE_LEN],
) -> Result<DhSecret, KeyError> {
    match suite {
        Suite::NoExchange => Ok(DhSecret::suite2()),
        Suite::X25519 => Err(KeyError::Suite1NotEnabled),
    }
}

/// A client's one 64-byte draw per attempt (PROTOCOL v2 H.5, H.6 step 1), the same under both
/// suites.
#[derive(Debug)]
pub struct ClientDraw {
    /// `client_random`.
    pub client_random: [u8; RANDOM_LEN],
    /// The ephemeral secret; under suite 2, discarded by dropping it.
    pub ephemeral: EphemeralSecret,
}

impl ClientDraw {
    /// Draws 64 bytes in one draw.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; a refused draw consumes nothing.
    #[allow(
        clippy::indexing_slicing,
        reason = "constant ranges inside a 64-byte array, each exactly its destination's length"
    )]
    pub fn draw<E: Entropy + ?Sized>(entropy: &mut E) -> Result<Self, EntropyError> {
        let mut bytes = Wiped([0u8; 64]);
        entropy.fill(&mut bytes.0)?;
        let mut client_random = [0u8; RANDOM_LEN];
        let mut ephemeral = EphemeralSecret::from_bytes([0; SHARE_LEN]);
        client_random.copy_from_slice(&bytes.0[..32]);
        ephemeral.0.0.copy_from_slice(&bytes.0[32..]);
        Ok(Self {
            client_random,
            ephemeral,
        })
    }
}

/// A server's one 70-byte draw per Challenge (PROTOCOL v2 H.5, H.6 step 3), the same under both
/// suites.
#[derive(Debug)]
pub struct ChallengeDraw {
    /// `server_random`.
    pub server_random: [u8; RANDOM_LEN],
    /// The ephemeral secret; erased before the receive call returns.
    pub ephemeral: EphemeralSecret,
    /// The CID's 48 random bits.
    pub cid_random: [u8; 6],
}

impl ChallengeDraw {
    /// Draws 70 bytes in one draw.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; a refused draw consumes nothing.
    #[allow(
        clippy::indexing_slicing,
        reason = "constant ranges inside a 70-byte array, each exactly its destination's length"
    )]
    pub fn draw<E: Entropy + ?Sized>(entropy: &mut E) -> Result<Self, EntropyError> {
        let mut bytes = Wiped([0u8; 70]);
        entropy.fill(&mut bytes.0)?;
        let mut server_random = [0u8; RANDOM_LEN];
        let mut ephemeral = EphemeralSecret::from_bytes([0; SHARE_LEN]);
        let mut cid_random = [0u8; 6];
        server_random.copy_from_slice(&bytes.0[..32]);
        ephemeral.0.0.copy_from_slice(&bytes.0[32..64]);
        cid_random.copy_from_slice(&bytes.0[64..]);
        Ok(Self {
            server_random,
            ephemeral,
            cid_random,
        })
    }
}

/// A server's one 32-byte draw per Refuse (PROTOCOL v2 H.5): `server_random`.
///
/// # Errors
/// The source's [`EntropyError`]; a refused draw consumes nothing.
pub fn draw_refuse_random<E: Entropy + ?Sized>(
    entropy: &mut E,
) -> Result<[u8; RANDOM_LEN], EntropyError> {
    let mut server_random = [0u8; RANDOM_LEN];
    entropy.fill(&mut server_random)?;
    Ok(server_random)
}

/// The transcript hash `th` (PROTOCOL v2 H.4). Public: it enters only derivations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcript(pub [u8; SECRET_LEN]);

/// `th = SHA-256(lbl("netcore v2 cr") ‖ the ConnectRequest datagram, all HS bytes)`.
#[must_use]
pub fn transcript_hash(request_datagram: &[u8]) -> Transcript {
    let mut hash = Sha256::new();
    hash.update(LBL_CR);
    hash.update(request_datagram);
    Transcript(hash.finalize().into())
}

/// The public inputs of an attempt's schedule (PROTOCOL v2 H.4).
#[derive(Clone, Copy, Debug)]
pub struct ScheduleInput<'a> {
    /// `protocolId`.
    pub protocol_id: u32,
    /// The listener's profile.
    pub profile: Profile,
    /// At the server, its own configured set, never the token's; at the client, the set of the
    /// client-token entry it is using (H.4).
    pub addr_set: &'a AddrSet,
    /// `th`.
    pub transcript: &'a Transcript,
    /// `client_random`.
    pub client_random: &'a [u8; RANDOM_LEN],
    /// `server_random`.
    pub server_random: &'a [u8; RANDOM_LEN],
    /// `client_share`.
    pub client_share: &'a [u8; SHARE_LEN],
    /// `server_share`.
    pub server_share: &'a [u8; SHARE_LEN],
}

impl ScheduleInput<'_> {
    /// `client_random ‖ server_random`, the salt of both Extracts.
    fn salt(&self) -> [u8; 2 * RANDOM_LEN] {
        let mut salt = [0u8; 2 * RANDOM_LEN];
        let (a, b) = salt.split_at_mut(RANDOM_LEN);
        a.copy_from_slice(self.client_random);
        b.copy_from_slice(self.server_random);
        salt
    }
}

/// An attempt's two direction secrets, `c2s_0` and `s2c_0` (PROTOCOL v2 H.4).
#[derive(Clone, Debug)]
pub struct AttemptSecrets {
    /// `c2s_0`: only the client seals with its packet keys.
    pub c2s: Secret,
    /// `s2c_0`: only the server seals with its packet keys.
    pub s2c: Secret,
}

/// `HKDF-Expand(prk, info_parts…)` to 32 bytes.
fn expand(prk: &Hkdf<Sha256>, info: &[&[u8]]) -> Result<Secret, KeyError> {
    let mut okm = Secret::from_bytes([0; SECRET_LEN]);
    prk.expand_multi_info(info, &mut okm.0.0)
        .map_err(|_| KeyError::Hkdf)?;
    Ok(okm)
}

/// `c2s_0` and `s2c_0` (PROTOCOL v2 H.4): `prk = Extract(client_random ‖ server_random, K_tok ‖
/// DH)`, each secret `Expand(prk, label ‖ ctx)`.
///
/// # Errors
/// [`KeyError::Hkdf`], which no input reaches.
pub fn derive_attempt_secrets(
    k_tok: &Secret,
    dh: &DhSecret,
    input: &ScheduleInput<'_>,
) -> Result<AttemptSecrets, KeyError> {
    let salt = input.salt();
    let mut ikm = Wiped([0u8; SECRET_LEN + SHARE_LEN]);
    let (k_part, dh_part) = ikm.0.split_at_mut(SECRET_LEN);
    k_part.copy_from_slice(k_tok.as_bytes());
    dh_part.copy_from_slice(&dh.0.0);
    let prk = Hkdf::<Sha256>::new(Some(&salt), &ikm.0);
    let protocol = input.protocol_id.to_le_bytes();
    let profile = [input.profile.to_byte()];
    let (set_bytes, set_len) = input
        .addr_set
        .encoded()
        .map_err(|_: WireError| KeyError::Hkdf)?;
    let (set, _) = set_bytes.split_at_checked(set_len).ok_or(KeyError::Hkdf)?;
    let ctx: [&[u8]; 6] = [
        &protocol,
        &profile,
        set,
        &input.transcript.0,
        input.client_share,
        input.server_share,
    ];
    let [p0, p1, p2, p3, p4, p5] = ctx;
    let c2s = expand(&prk, &[LBL_C2S, p0, p1, p2, p3, p4, p5])?;
    let s2c = expand(&prk, &[LBL_S2C, p0, p1, p2, p3, p4, p5])?;
    Ok(AttemptSecrets { c2s, s2c })
}

/// The Refuse key (PROTOCOL v2 H.4): `prk0 = Extract(client_random ‖ server_random, K_tok)`, no
/// DH, then `Expand(prk0, lbl("netcore v2 refuse") ‖ u32 protocolId ‖ u8 profile ‖ addrSet ‖ th)`.
/// `input`'s shares do not enter it.
///
/// # Errors
/// [`KeyError::Hkdf`], which no input reaches.
pub fn derive_refuse_key(k_tok: &Secret, input: &ScheduleInput<'_>) -> Result<Key, KeyError> {
    let salt = input.salt();
    let prk0 = Hkdf::<Sha256>::new(Some(&salt), k_tok.as_bytes());
    let protocol = input.protocol_id.to_le_bytes();
    let profile = [input.profile.to_byte()];
    let (set_bytes, set_len) = input
        .addr_set
        .encoded()
        .map_err(|_: WireError| KeyError::Hkdf)?;
    let (set, _) = set_bytes.split_at_checked(set_len).ok_or(KeyError::Hkdf)?;
    let refuse = expand(
        &prk0,
        &[LBL_REFUSE, &protocol, &profile, set, &input.transcript.0],
    )?;
    Ok(Key::from_array_ref(refuse.as_bytes()))
}

/// `key_n = HKDF-Expand(secret_n, lbl("netcore v2 key"))` (PROTOCOL v2 H.4).
///
/// # Errors
/// [`KeyError::Hkdf`], which no input reaches.
pub fn packet_key(secret: &Secret) -> Result<Key, KeyError> {
    let prk = Hkdf::<Sha256>::from_prk(secret.as_bytes()).map_err(|_| KeyError::Hkdf)?;
    let key = expand(&prk, &[LBL_KEY])?;
    Ok(Key::from_array_ref(key.as_bytes()))
}

/// `secret_{n+1} = HKDF-Expand(secret_n, lbl("netcore v2 ku"))` (PROTOCOL v2 H.4).
///
/// # Errors
/// [`KeyError::Hkdf`], which no input reaches.
pub fn next_secret(secret: &Secret) -> Result<Secret, KeyError> {
    let prk = Hkdf::<Sha256>::from_prk(secret.as_bytes()).map_err(|_| KeyError::Hkdf)?;
    expand(&prk, &[LBL_KU])
}

/// Compares two 32-byte values without a data-dependent branch over their contents.
fn fixed_eq(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `K_tok` equality for the client token's duplicate check, in fixed time.
pub(crate) fn secrets_equal(a: &Secret, b: &Secret) -> bool {
    fixed_eq(a.as_bytes(), b.as_bytes())
}

/// When a sender moves to the next phase (PROTOCOL v2 H.8), settable by the test hook (C7v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUpdateThreshold {
    packets: u64,
    micros: u64,
}

impl KeyUpdateThreshold {
    /// The protocol's: 2³⁰ packets or 1 hour under a phase, whichever comes first.
    pub const PROTOCOL: Self = Self {
        packets: KEY_UPDATE_PACKETS,
        micros: KEY_UPDATE_MICROS,
    };

    /// Any other threshold (test only: X5c, X5f, C10v2's key update mid-transfer).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn for_test(packets: u64, micros: u64) -> Self {
        Self { packets, micros }
    }

    /// The packets under one phase.
    #[must_use]
    pub const fn packets(&self) -> u64 {
        self.packets
    }

    /// The microseconds under one phase.
    #[must_use]
    pub const fn micros(&self) -> u64 {
        self.micros
    }
}

/// One direction's keys at the sender (PROTOCOL v2 H.8). Counters continue across updates and
/// stay the connection's; this holds what the phase decides.
#[derive(Debug)]
pub struct SendKeys {
    secret: Secret,
    key: Key,
    phase: u64,
    packets: u64,
    phase_start: Time,
    /// The first counter sealed under the current phase.
    first: Option<Counter>,
    /// Whether the peer has acknowledged a packet sealed under the current phase.
    acked: bool,
    threshold: KeyUpdateThreshold,
}

impl SendKeys {
    /// Phase 0 from the direction's `secret_0`.
    ///
    /// # Errors
    /// [`KeyError::Hkdf`], which no input reaches.
    pub fn new(
        secret_0: &Secret,
        now: Time,
        threshold: KeyUpdateThreshold,
    ) -> Result<Self, KeyError> {
        Ok(Self {
            secret: secret_0.clone(),
            key: packet_key(secret_0)?,
            phase: 0,
            packets: 0,
            phase_start: now,
            first: None,
            acked: false,
            threshold,
        })
    }

    /// The current phase.
    #[must_use]
    pub const fn phase(&self) -> u64 {
        self.phase
    }

    /// The key and bit for sealing `counter` now, moving to the next phase first when the
    /// threshold is met and H.8 allows it: a sender in phase n ≥ 1 stays there until the peer has
    /// acknowledged a packet sealed under n. The first update has nothing to wait for.
    ///
    /// # Errors
    /// [`KeyError::TimeBackward`] for a `now` before the phase began, [`KeyError::Hkdf`] and
    /// [`KeyError::PhaseCountOverflow`]. Nothing changes.
    pub fn for_seal(
        &mut self,
        counter: Counter,
        now: Time,
    ) -> Result<(KeyPhaseBit, &Key), KeyError> {
        let elapsed = now
            .micros_since(self.phase_start)
            .map_err(|_| KeyError::TimeBackward)?;
        let due = self.packets >= self.threshold.packets || elapsed >= self.threshold.micros;
        if due && (self.phase == 0 || self.acked) {
            let secret = next_secret(&self.secret)?;
            let key = packet_key(&secret)?;
            let phase = self
                .phase
                .checked_add(1)
                .ok_or(KeyError::PhaseCountOverflow)?;
            self.secret = secret;
            self.key = key;
            self.phase = phase;
            self.packets = 0;
            self.phase_start = now;
            self.first = None;
            self.acked = false;
        }
        self.packets = self
            .packets
            .checked_add(1)
            .ok_or(KeyError::PhaseCountOverflow)?;
        if self.first.is_none() {
            self.first = Some(counter);
        }
        Ok((KeyPhaseBit::of_phase(self.phase), &self.key))
    }

    /// Records that the peer acknowledged `counter`, one of this direction's own (a reliability
    /// ack).
    pub fn on_ack(&mut self, counter: Counter) {
        if self.first.is_some_and(|first| counter >= first) {
            self.acked = true;
        }
    }
}

/// Which key a short-header packet's bit names (PROTOCOL v2 H.8).
#[derive(Debug)]
pub enum KeyChoice<'a> {
    /// The current phase m.
    Current(&'a Key),
    /// The previous phase, inside the local grace.
    Previous(&'a Key),
    /// A possible next phase: if it authenticates, [`RecvKeys::commit_next`].
    Next(&'a Key),
}

/// A packet whose bit names no usable key (P.7 step 4), each IGNORED under its counted reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseRefusal {
    /// `old_phase`: the previous phase, past its grace.
    OldPhase,
    /// `phase`: no phase fits this bit at this counter.
    Phase,
}

impl ErrorCode for PhaseRefusal {
    fn code(&self) -> u16 {
        match self {
            Self::OldPhase => 0x170B,
            Self::Phase => 0x170C,
        }
    }
}

impl fmt::Display for PhaseRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OldPhase => "the previous phase, past its grace",
            Self::Phase => "no phase fits this bit at this counter",
        })
    }
}

impl core::error::Error for PhaseRefusal {}

/// One direction's keys at the receiver (PROTOCOL v2 H.8). The next phase's key is precomputed
/// when its predecessor commits, so trying it costs no derivation and its timing does not depend
/// on whether the packet is real.
#[derive(Debug)]
pub struct RecvKeys {
    current: Key,
    previous: Option<(Key, Time)>,
    next_secret: Secret,
    next_key: Key,
    phase: u64,
    /// `first_m`: the lowest counter committed under the current phase.
    first: Counter,
    /// Whether this end has sent an acknowledgement covering a packet received under the current
    /// phase.
    ack_sent: bool,
    grace_micros: u64,
}

impl RecvKeys {
    /// Phase 0 from the direction's `secret_0`, with `first` the handshake counter this end
    /// committed (the client: the Challenge's 0; the server: the accepted ChallengeResponse's),
    /// and the previous key's *local* grace.
    ///
    /// # Errors
    /// [`KeyError::Hkdf`], which no input reaches.
    pub fn new(secret_0: &Secret, first: Counter, grace_micros: u64) -> Result<Self, KeyError> {
        let next_secret = next_secret(secret_0)?;
        let next_key = packet_key(&next_secret)?;
        Ok(Self {
            current: packet_key(secret_0)?,
            previous: None,
            next_secret,
            next_key,
            phase: 0,
            first,
            ack_sent: false,
            grace_micros,
        })
    }

    /// The current phase m.
    #[must_use]
    pub const fn phase(&self) -> u64 {
        self.phase
    }

    /// `first_m`.
    #[must_use]
    pub const fn first(&self) -> Counter {
        self.first
    }

    /// H.8's selection for a packet with `bit` at the reconstructed `counter`, `highest` being the
    /// window's H. The window's own check runs first (P.7 step 3).
    ///
    /// # Errors
    /// [`PhaseRefusal::OldPhase`] or [`PhaseRefusal::Phase`] (P.7 step 4).
    pub fn select(
        &self,
        bit: KeyPhaseBit,
        counter: Counter,
        highest: Counter,
        now: Time,
    ) -> Result<KeyChoice<'_>, PhaseRefusal> {
        if bit == KeyPhaseBit::of_phase(self.phase) {
            return Ok(KeyChoice::Current(&self.current));
        }
        if counter < self.first {
            if self.phase == 0 {
                return Err(PhaseRefusal::Phase);
            }
            return match &self.previous {
                Some((key, grace_end)) if now < *grace_end => Ok(KeyChoice::Previous(key)),
                _ => Err(PhaseRefusal::OldPhase),
            };
        }
        if counter > highest {
            return Ok(KeyChoice::Next(&self.next_key));
        }
        Err(PhaseRefusal::Phase)
    }

    /// Records a commit under the current phase: `first_m` is the lowest such counter.
    pub fn commit_current(&mut self, counter: Counter) {
        if counter < self.first {
            self.first = counter;
        }
    }

    /// Records that this end has sent an acknowledgement covering `counter`.
    pub fn note_ack_sent(&mut self, counter: Counter) {
        if counter >= self.first {
            self.ack_sent = true;
        }
    }

    /// A packet authenticated under the next phase: commits it, with `counter` as its `first`,
    /// precomputes the phase after it, and keeps the old current key for the grace.
    ///
    /// # Errors
    /// [`KeyError::KeyUpdateViolation`] in a phase m ≥ 1 when this end has sent no acknowledgement
    /// of a phase-m packet (m = 0 has nothing to check); [`KeyError::TimeOverflow`],
    /// [`KeyError::Hkdf`], [`KeyError::PhaseCountOverflow`]. Nothing changes.
    pub fn commit_next(&mut self, counter: Counter, now: Time) -> Result<(), KeyError> {
        if self.phase >= 1 && !self.ack_sent {
            return Err(KeyError::KeyUpdateViolation);
        }
        let grace_end = now
            .checked_add_micros(self.grace_micros)
            .map_err(|_| KeyError::TimeOverflow)?;
        let after = next_secret(&self.next_secret)?;
        let after_key = packet_key(&after)?;
        let phase = self
            .phase
            .checked_add(1)
            .ok_or(KeyError::PhaseCountOverflow)?;
        let old_current = core::mem::replace(
            &mut self.current,
            core::mem::replace(&mut self.next_key, after_key),
        );
        self.previous = Some((old_current, grace_end));
        self.next_secret = after;
        self.phase = phase;
        self.first = counter;
        self.ack_sent = false;
        Ok(())
    }

    /// Erases the previous key once its grace has ended.
    pub fn erase_expired(&mut self, now: Time) {
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, grace_end)| now >= *grace_end)
        {
            self.previous = None;
        }
    }

    /// Whether the previous key is still held (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn holds_previous(&self) -> bool {
        self.previous.is_some()
    }
}

/// Failed AEAD verifications over all of a connection's keys (PROTOCOL v2 H.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntegrityCounter {
    failures: u64,
}

impl IntegrityCounter {
    /// No failures yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { failures: 0 }
    }

    /// The failures so far.
    #[must_use]
    pub const fn failures(&self) -> u64 {
        self.failures
    }

    /// Counts one failed verification.
    ///
    /// # Errors
    /// [`KeyError::IntegrityLimit`] at the 2³⁶th and at every one after it: close with
    /// `integrity_limit`.
    pub const fn record_failure(&mut self) -> Result<(), KeyError> {
        if self.failures >= INTEGRITY_LIMIT {
            return Err(KeyError::IntegrityLimit);
        }
        let Some(failures) = self.failures.checked_add(1) else {
            return Err(KeyError::IntegrityLimit);
        };
        self.failures = failures;
        if failures == INTEGRITY_LIMIT {
            return Err(KeyError::IntegrityLimit);
        }
        Ok(())
    }

    /// Presets the failure count (test only: 2³⁶ − 1 for X5f and handshake.md T19).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn preset_for_test(failures: u64) -> Self {
        Self { failures }
    }
}

/// A server's epoch keys, by `keyId` (C4v2; handshake.md §1.3). Each is erased once token time
/// passes end(e) + `maxTtl` + `TOKEN_SKEW`.
#[derive(Debug)]
pub struct EpochKeys {
    /// Boxed, so `retain` and growth move pointers and no freed slot keeps a key.
    #[allow(
        clippy::vec_box,
        reason = "each entry holds a key: a boxed one never moves, so no freed slot keeps it"
    )]
    entries: Vec<Box<EpochEntry>>,
    max_ttl_ms: u32,
}

#[derive(Debug)]
struct EpochEntry {
    key_id: u32,
    key: Key,
    /// The last token time at which this key is live.
    live_until: UnixMs,
}

impl EpochKeys {
    /// An empty store for a deployment's `maxTtl`.
    #[must_use]
    pub const fn new(max_ttl_ms: u32) -> Self {
        Self {
            entries: Vec::new(),
            max_ttl_ms,
        }
    }

    /// Delivers epoch `key_id`'s key, ending at `end`. Delivering the same key again moves its end,
    /// because the issuer's current and next epochs move when a rotation comes early or late. A key
    /// the issuer has already rotated away cannot be redelivered: [`EpochKeys::end_early`] shortens
    /// that one.
    ///
    /// # Errors
    /// [`KeyError::EpochKeyConflict`] when `key_id` names a different key,
    /// [`KeyError::EpochStoreFull`], and [`KeyError::TimeOverflow`]. Nothing changes.
    pub fn deliver(&mut self, key_id: u32, key: &Key, end: UnixMs) -> Result<(), KeyError> {
        let live_until = self.live_until(end)?;
        if let Some(entry) = self.entries.iter_mut().find(|e| e.key_id == key_id) {
            if !fixed_eq(entry.key.as_bytes(), key.as_bytes()) {
                return Err(KeyError::EpochKeyConflict);
            }
            entry.live_until = live_until;
            return Ok(());
        }
        if self.entries.len() >= MAX_EPOCH_KEYS {
            return Err(KeyError::EpochStoreFull);
        }
        self.entries.push(Box::new(EpochEntry {
            key_id,
            key: key.clone(),
            live_until,
        }));
        Ok(())
    }

    /// Ends epoch `key_id` no later than `end`: it only ever lowers a key's life, and an id this
    /// store no longer holds is nothing to do.
    ///
    /// # Errors
    /// [`KeyError::TimeOverflow`]. Nothing changes.
    pub fn end_early(&mut self, key_id: u32, end: UnixMs) -> Result<(), KeyError> {
        let live_until = self.live_until(end)?;
        if let Some(entry) = self.entries.iter_mut().find(|e| e.key_id == key_id) {
            entry.live_until = entry.live_until.min(live_until);
        }
        Ok(())
    }

    /// The last token time at which a key of an epoch ending at `end` is live: end(e) + `maxTtl` +
    /// `TOKEN_SKEW` (C4v2).
    fn live_until(&self, end: UnixMs) -> Result<UnixMs, KeyError> {
        end.as_millis()
            .checked_add(u64::from(self.max_ttl_ms))
            .and_then(|t| t.checked_add(u64::from(TOKEN_SKEW_MS)))
            .map(UnixMs::from_millis)
            .ok_or(KeyError::TimeOverflow)
    }

    /// Whether `key_id` names a live key at `token_time` (H.7 step 5).
    #[must_use]
    pub fn is_live(&self, key_id: u32, token_time: UnixMs) -> bool {
        self.get(key_id, token_time).is_some()
    }

    /// `EK[key_id]`, if it is live at `token_time`.
    #[must_use]
    pub fn get(&self, key_id: u32, token_time: UnixMs) -> Option<&Key> {
        self.entries
            .iter()
            .find(|e| e.key_id == key_id && token_time <= e.live_until)
            .map(|e| &e.key)
    }

    /// Erases every key past its life. Each entry is boxed, so its drop wipes the key where it
    /// lives; `retain` then moves only pointers.
    pub fn erase_expired(&mut self, token_time: UnixMs) {
        self.entries.retain(|e| token_time <= e.live_until);
    }

    /// The keys held, live or not yet erased.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no key is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What a cookie is judged as (H.7 step 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieCheck {
    /// A live tag whose MAC verifies.
    Valid,
    /// `cookieTag` 0, or a tag naming no live period: answered with a CookieReply.
    NoLivePeriod,
    /// A live tag whose MAC fails: `bad_cookie`, answered the same way.
    BadMac,
}

/// One live cookie period.
#[derive(Debug)]
struct CookiePeriod {
    tag: NonZeroU8,
    key: Key,
    started: Time,
}

/// A core's cookie keys: the current 60 s period and the previous one (C4v2; PROTOCOL v2 H.3).
#[derive(Debug)]
pub struct CookieKeys {
    current: CookiePeriod,
    previous: Option<CookiePeriod>,
}

/// The tag after `tag`, skipping 0: tags run 1..=255 (PROTOCOL v2 H.3).
const fn next_cookie_tag(tag: NonZeroU8) -> NonZeroU8 {
    match NonZeroU8::new(tag.get().wrapping_add(1)) {
        Some(next) => next,
        None => NonZeroU8::MIN,
    }
}

/// The cookie MAC over its H.3 input, unfinalized.
fn cookie_mac(
    key: &Key,
    protocol_id: u32,
    tag: u8,
    source: &Addr,
) -> Result<Hmac<Sha256>, KeyError> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_bytes()).map_err(|_| KeyError::Hkdf)?;
    let mut addr = [0u8; MAX_ADDR_LEN];
    let mut w = Writer::new(&mut addr);
    source.write(&mut w).map_err(|_| KeyError::Hkdf)?;
    let addr = w.written().map_err(|_| KeyError::Hkdf)?;
    mac.update(LBL_COOKIE);
    mac.update(&protocol_id.to_le_bytes());
    mac.update(&[tag]);
    mac.update(addr);
    Ok(mac)
}

impl CookieKeys {
    /// The first period, its key drawn from protocol entropy (C7v2's draws), tag 1.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; nothing is drawn.
    pub fn new<E: Entropy + ?Sized>(entropy: &mut E, now: Time) -> Result<Self, EntropyError> {
        Ok(Self {
            current: CookiePeriod {
                tag: NonZeroU8::MIN,
                key: Key::generate(entropy)?,
                started: now,
            },
            previous: None,
        })
    }

    /// Pinned keys (test only: C8v2's and C9v2's trace headers).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn pinned(tag: NonZeroU8, key: Key, started: Time) -> Self {
        Self {
            current: CookiePeriod { tag, key, started },
            previous: None,
        }
    }

    /// Moves to a new period if the current one has run 60 s. The new period's tag follows the
    /// old, and the old stays live one period more, unless it ended a whole period ago.
    ///
    /// # Errors
    /// [`KeyError::Entropy`], drawn before any change, and [`KeyError::TimeBackward`].
    pub fn rotate_if_due<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        entropy: &mut E,
    ) -> Result<(), KeyError> {
        let elapsed = now
            .micros_since(self.current.started)
            .map_err(|_| KeyError::TimeBackward)?;
        if elapsed < COOKIE_PERIOD_MICROS {
            return Ok(());
        }
        let key = Key::generate(entropy)?;
        let new = CookiePeriod {
            tag: next_cookie_tag(self.current.tag),
            key,
            started: now,
        };
        let old = core::mem::replace(&mut self.current, new);
        self.previous = (elapsed < 2 * COOKIE_PERIOD_MICROS).then_some(old);
        Ok(())
    }

    /// The current period's cookie for `source`: the tag and the MAC truncated to 16 bytes.
    ///
    /// # Errors
    /// [`KeyError::Hkdf`], which no input reaches.
    pub fn cookie_for(
        &self,
        protocol_id: u32,
        source: &Addr,
    ) -> Result<(NonZeroU8, [u8; COOKIE_LEN]), KeyError> {
        let tag = self.current.tag;
        let mac = cookie_mac(&self.current.key, protocol_id, tag.get(), source)?;
        let full: [u8; SECRET_LEN] = mac.finalize().into_bytes().into();
        let mut cookie = [0u8; COOKIE_LEN];
        for (dst, src) in cookie.iter_mut().zip(full) {
            *dst = src;
        }
        Ok((tag, cookie))
    }

    /// Judges a request's cookie field in constant time over the MAC (H.7 step 6).
    ///
    /// # Errors
    /// [`KeyError::Hkdf`], which no input reaches.
    pub fn check(
        &self,
        protocol_id: u32,
        tag: u8,
        cookie: &[u8; COOKIE_LEN],
        source: &Addr,
    ) -> Result<CookieCheck, KeyError> {
        let period = if self.current.tag.get() == tag {
            Some(&self.current)
        } else {
            self.previous.as_ref().filter(|p| p.tag.get() == tag)
        };
        let Some(period) = period else {
            return Ok(CookieCheck::NoLivePeriod);
        };
        let mac = cookie_mac(&period.key, protocol_id, tag, source)?;
        Ok(if mac.verify_truncated_left(cookie).is_ok() {
            CookieCheck::Valid
        } else {
            CookieCheck::BadMac
        })
    }
}

/// One live blob key.
#[derive(Debug)]
struct BlobPeriod {
    tag: u8,
    key: Key,
    started: Time,
    /// The next `blobCounter`: starts at 0 under each key, up by 1 per seal.
    seals: u64,
}

/// What [`BlobKeys::next_seal`] hands [`crate::wire::v2::seal_blob`].
#[derive(Debug)]
pub struct BlobSeal<'a> {
    /// The key.
    pub key: &'a Key,
    /// `blobKeyTag`.
    pub tag: u8,
    /// `blobCounter`, consumed by this call.
    pub counter: u64,
}

/// A core's blob keys: two periods of at most 30 s or 2³² seals (C4v2; PROTOCOL v2 H.3).
#[derive(Debug)]
pub struct BlobKeys {
    current: BlobPeriod,
    previous: Option<BlobPeriod>,
}

impl BlobKeys {
    /// The first period, its key drawn from protocol entropy, tag 0.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; nothing is drawn.
    pub fn new<E: Entropy + ?Sized>(entropy: &mut E, now: Time) -> Result<Self, EntropyError> {
        Ok(Self {
            current: BlobPeriod {
                tag: 0,
                key: Key::generate(entropy)?,
                started: now,
                seals: 0,
            },
            previous: None,
        })
    }

    /// Pinned keys (test only: C8v2's and C9v2's trace headers pin the key, its tag and its
    /// starting `blobCounter`).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn pinned(tag: u8, key: Key, started: Time, first_counter: u64) -> Self {
        Self {
            current: BlobPeriod {
                tag,
                key,
                started,
                seals: first_counter,
            },
            previous: None,
        }
    }

    /// Moves to a new key if the current one has run 30 s or sealed 2³² blobs; the old one stays
    /// live one period more for blobs in flight, and any older is erased.
    ///
    /// # Errors
    /// [`KeyError::Entropy`], drawn before any change, and [`KeyError::TimeBackward`].
    pub fn rotate_if_due<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        entropy: &mut E,
    ) -> Result<(), KeyError> {
        let elapsed = now
            .micros_since(self.current.started)
            .map_err(|_| KeyError::TimeBackward)?;
        if elapsed < BLOB_PERIOD_MICROS && self.current.seals < BLOB_SEAL_LIMIT {
            return Ok(());
        }
        let key = Key::generate(entropy)?;
        let new = BlobPeriod {
            tag: self.current.tag.wrapping_add(1),
            key,
            started: now,
            seals: 0,
        };
        let old = core::mem::replace(&mut self.current, new);
        self.previous = (elapsed < 2 * BLOB_PERIOD_MICROS).then_some(old);
        Ok(())
    }

    /// Moves to a new key only at the seal limit, with no period: the reference policy's rotation
    /// (C7v2: no periodic rotation; PROTOCOL v2 H.3: a core rotates its blob key before 2³²
    /// seals). The old key stays live as the previous one, so its blobs still open, and any older
    /// is erased.
    ///
    /// # Errors
    /// [`KeyError::Entropy`], drawn before any change.
    pub fn rotate_at_seal_limit<E: Entropy + ?Sized>(
        &mut self,
        now: Time,
        entropy: &mut E,
    ) -> Result<(), KeyError> {
        if self.current.seals < BLOB_SEAL_LIMIT {
            return Ok(());
        }
        let key = Key::generate(entropy)?;
        let new = BlobPeriod {
            tag: self.current.tag.wrapping_add(1),
            key,
            started: now,
            seals: 0,
        };
        let old = core::mem::replace(&mut self.current, new);
        self.previous = Some(old);
        Ok(())
    }

    /// The key, tag and counter for the next seal; the counter is consumed.
    ///
    /// # Errors
    /// [`KeyError::BlobKeyExhausted`] at 2³² seals: rotate first.
    pub fn next_seal(&mut self) -> Result<BlobSeal<'_>, KeyError> {
        let counter = self.current.seals;
        if counter >= BLOB_SEAL_LIMIT {
            return Err(KeyError::BlobKeyExhausted);
        }
        self.current.seals = counter.checked_add(1).ok_or(KeyError::BlobKeyExhausted)?;
        Ok(BlobSeal {
            key: &self.current.key,
            tag: self.current.tag,
            counter,
        })
    }

    /// The live key `tag` names, if any.
    #[must_use]
    pub fn key_for_tag(&self, tag: u8) -> Option<&Key> {
        if self.current.tag == tag {
            return Some(&self.current.key);
        }
        self.previous
            .as_ref()
            .filter(|p| p.tag == tag)
            .map(|p| &p.key)
    }
}
