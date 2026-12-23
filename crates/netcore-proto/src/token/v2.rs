//! The v2 token, the client token and issuance (docs/m2/CONTRACTS.md C4v2; PROTOCOL v2 H.3, H.7
//! steps 4–12, P.12). Owned by M2-WP13. Security-class.
//!
//! **The server's path** is H.7: [`check_token_time`] (step 4) returns the [`TimelyRequestV2`]
//! that [`open_token_v2`] alone takes (steps 5, 9 and 10), parse, don't validate. It selects
//! `EK[keyId]` before any AEAD. The address-set comparison (step 11) and the suite judgement
//! (step 12) are the connection layer's, on what this returns.
//!
//! **Key memory** (C4v2). The plaintext only ever exists in a [`TokenScratchV2`]: the opened token
//! moves `K_tok` into a [`Secret`] and wipes its whole region when it drops; a failed open or
//! decode wipes before it returns. Issuing encodes in a scratch of its own and encrypts from it
//! straight into the sealed output. Every sealed token is exactly [`TOKEN_SEALED`] bytes.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::TOKEN_SKEW_MS;
use crate::keys::{
    EpochKeys, KeyError, MAX_EPOCH_KEYS, SUITE_1_ENABLED, Secret, Wiped, secrets_equal,
};
use crate::link::{AllocationId, PlayerId};
use crate::types::UnixMs;
use crate::wire::v2::{
    AddrSet, ConnectRequestV2, MAX_USER_DATA, MAX_USER_DATA_U32, Suite, TOKEN_PLAINTEXT,
    TOKEN_SEALED, WireError,
};
use crate::wire::{self, KEY_LEN, Key, NONCE_LEN, TAG_LEN};
use crate::{Entropy, EntropyError};

#[cfg(test)]
mod tests;

/// `lbl("netcore v2 token")`.
const LBL_TOKEN: &[u8; 17] = b"\x10netcore v2 token";
/// The most client-token entries (PROTOCOL v2 P.9).
pub const MAX_CLIENT_TOKEN_ENTRIES: usize = 4;
/// An epoch's longest life under suite 1 (C4v2; handshake.md §1.3), in milliseconds.
pub const MAX_EPOCH_MS: u64 = 3_600_000;
/// An epoch's longest life under suite 2 (C4v2; handshake.md §2.2), in milliseconds.
pub const MAX_EPOCH_SUITE2_MS: u64 = 600_000;
/// The seals one epoch key takes (PROTOCOL v2 H.5).
pub const EPOCH_SEAL_LIMIT: u32 = 1 << 24;

/// A step-4, open or decode failure of the v2 token (C4v2; H.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenErrorV2 {
    /// Token time is at or past `expiresAt` × 1000 (step 4: `token_time`).
    Expired,
    /// `expiresAt` lies beyond `maxTtl` + `TOKEN_SKEW` ahead of token time (step 4: `token_time`).
    TooFarAhead,
    /// `keyId` names no live epoch key; no AEAD ran (step 5: `unknown_key`).
    UnknownKey,
    /// The token's AEAD refused it (step 9: `token_open`).
    AuthenticationFailed,
    /// The plaintext failed to decode (step 10: `token_malformed`).
    Codec(CodecError),
    /// The plaintext's address set broke H.2 (step 10: `token_malformed`).
    Addr(crate::wire::v2::AddrError),
    /// A non-zero padding byte (step 10: `token_malformed`).
    NonZeroPadding,
}

impl ErrorCode for TokenErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::Expired => 0x1390,
            Self::TooFarAhead => 0x1391,
            Self::UnknownKey => 0x1392,
            Self::AuthenticationFailed => 0x1393,
            Self::Codec(_) => 0x1394,
            Self::Addr(_) => 0x1395,
            Self::NonZeroPadding => 0x1396,
        }
    }
}

impl From<CodecError> for TokenErrorV2 {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<WireError> for TokenErrorV2 {
    /// `AddrSet::read` is the only source: a read yields only these two, and the third arm keeps
    /// any other typed as a failed decode rather than a panic.
    fn from(e: WireError) -> Self {
        match e {
            WireError::Addr(a) => Self::Addr(a),
            WireError::Codec(c) => Self::Codec(c),
            _ => Self::Codec(CodecError::Truncated),
        }
    }
}

impl fmt::Display for TokenErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => f.write_str("token expired"),
            Self::TooFarAhead => f.write_str("token expires beyond maxTtl + TOKEN_SKEW"),
            Self::UnknownKey => f.write_str("keyId names no live epoch key"),
            Self::AuthenticationFailed => f.write_str("token authentication failed"),
            Self::Codec(e) => write!(f, "token decode: {e}"),
            Self::Addr(e) => write!(f, "token address set: {e}"),
            Self::NonZeroPadding => f.write_str("non-zero token padding"),
        }
    }
}

impl core::error::Error for TokenErrorV2 {}

/// A client-token decode or construction failure (PROTOCOL v2 P.12; C4v2's typed errors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTokenErrorV2 {
    /// For another `protocolId`, checked first.
    Protocol,
    /// A count outside 1..4 (`entry_count`).
    EntryCount,
    /// A suite other than 1 or 2 (`suite`).
    Suite,
    /// Two entries' address sets share an address (`address_overlap`).
    AddressOverlap,
    /// Two entries with equal `K_tok` (`duplicate_key`).
    DuplicateKey,
    /// Bytes after the last entry (`trailing`).
    Trailing,
    /// An entry failed to decode.
    Codec(CodecError),
    /// An entry's address set broke H.2.
    Addr(crate::wire::v2::AddrError),
    /// The caller's buffer lacks room, on encode.
    BufferTooSmall,
}

impl ErrorCode for ClientTokenErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::Protocol => 0x13A0,
            Self::EntryCount => 0x13A1,
            Self::Suite => 0x13A2,
            Self::AddressOverlap => 0x13A3,
            Self::DuplicateKey => 0x13A4,
            Self::Trailing => 0x13A5,
            Self::Codec(_) => 0x13A6,
            Self::Addr(_) => 0x13A7,
            Self::BufferTooSmall => 0x13A8,
        }
    }
}

impl From<CodecError> for ClientTokenErrorV2 {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::BufferTooSmall => Self::BufferTooSmall,
            other => Self::Codec(other),
        }
    }
}

impl From<WireError> for ClientTokenErrorV2 {
    /// `AddrSet::read` and `AddrSet::write` are the only sources; the last arm keeps any other
    /// typed as a failed decode rather than a panic.
    fn from(e: WireError) -> Self {
        match e {
            WireError::Addr(a) => Self::Addr(a),
            WireError::Codec(c) => Self::Codec(c),
            WireError::BufferTooSmall => Self::BufferTooSmall,
            _ => Self::Codec(CodecError::Truncated),
        }
    }
}

impl fmt::Display for ClientTokenErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol => f.write_str("client token for another protocolId"),
            Self::EntryCount => f.write_str("client token entry count outside 1..4"),
            Self::Suite => f.write_str("client token entry suite is not 1 or 2"),
            Self::AddressOverlap => f.write_str("client token entries share an address"),
            Self::DuplicateKey => f.write_str("client token entries share K_tok"),
            Self::Trailing => f.write_str("bytes after the last client token entry"),
            Self::Codec(e) => write!(f, "client token decode: {e}"),
            Self::Addr(e) => write!(f, "client token address set: {e}"),
            Self::BufferTooSmall => f.write_str("client token buffer too small"),
        }
    }
}

impl core::error::Error for ClientTokenErrorV2 {}

/// An `issue_v2` refusal (C4v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueErrorV2 {
    /// Suite 1 is gated on audit evidence (C4v2).
    Suite1NotEnabled,
    /// The lifetime exceeds `maxTtl`.
    LifetimeTooLong,
    /// `expiresAt` × 1000 is not after `now`.
    AlreadyExpired,
    /// The address set is not in this issuer's registry (PROTOCOL v2 H.2).
    AddressNotRegistered,
    /// Two registry address sets overlap (PROTOCOL v2 H.2).
    AddressOverlap,
    /// userData over 256 bytes.
    UserDataTooLong,
    /// An epoch length of zero or over the suite's limit.
    EpochLength,
    /// The epoch numbers ran out.
    KeyIdExhausted,
    /// An entropy draw was refused.
    Entropy(EntropyError),
    /// A time computation overflowed.
    TimeOverflow,
    /// The AEAD refused to seal, or the encoder failed: no input reaches either.
    SealRefused,
    /// Delivering a key failed.
    Key(KeyError),
    /// Epochs so short, for this `maxTtl`, that the server's store could not hold every live key
    /// even with no traffic.
    EpochTooShort,
}

impl ErrorCode for IssueErrorV2 {
    fn code(&self) -> u16 {
        match self {
            Self::Suite1NotEnabled => 0x13B0,
            Self::LifetimeTooLong => 0x13B1,
            Self::AlreadyExpired => 0x13B2,
            Self::AddressNotRegistered => 0x13B3,
            Self::AddressOverlap => 0x13B4,
            Self::UserDataTooLong => 0x13B5,
            Self::EpochLength => 0x13B6,
            Self::KeyIdExhausted => 0x13B7,
            Self::Entropy(_) => 0x13B8,
            Self::TimeOverflow => 0x13B9,
            Self::SealRefused => 0x13BA,
            Self::Key(_) => 0x13BB,
            Self::EpochTooShort => 0x13BC,
        }
    }
}

impl From<EntropyError> for IssueErrorV2 {
    fn from(e: EntropyError) -> Self {
        Self::Entropy(e)
    }
}

impl fmt::Display for IssueErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suite1NotEnabled => f.write_str("suite 1 is not enabled"),
            Self::LifetimeTooLong => f.write_str("token lifetime over maxTtl"),
            Self::AlreadyExpired => f.write_str("token would expire at or before now"),
            Self::AddressNotRegistered => f.write_str("address set not in the registry"),
            Self::AddressOverlap => f.write_str("registry address sets overlap"),
            Self::UserDataTooLong => f.write_str("userData over 256 bytes"),
            Self::EpochLength => f.write_str("epoch length out of range"),
            Self::KeyIdExhausted => f.write_str("epoch numbers exhausted"),
            Self::Entropy(e) => write!(f, "token issue: {e}"),
            Self::TimeOverflow => f.write_str("time arithmetic overflowed"),
            Self::SealRefused => f.write_str("the AEAD refused to seal"),
            Self::Key(e) => write!(f, "token issue: {e}"),
            Self::EpochTooShort => f.write_str("epochs too short for the server's key store"),
        }
    }
}

impl core::error::Error for IssueErrorV2 {}

/// The token AAD: `lbl("netcore v2 token") ‖ u32 protocolId ‖ u32 keyId ‖ u32 expiresAt` (H.3).
fn token_aad(protocol_id: u32, key_id: u32, expires_at: u32) -> Result<[u8; 29], CodecError> {
    let mut aad = [0u8; 29];
    let mut w = Writer::new(&mut aad);
    w.write_bytes(LBL_TOKEN)?;
    w.write_u32(protocol_id)?;
    w.write_u32(key_id)?;
    w.write_u32(expires_at)?;
    Ok(aad)
}

/// `expiresAt` (Unix seconds) in Unix milliseconds.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "u32::MAX × 1000 < 2^42 < u64::MAX: the product is exact"
)]
fn expiry_ms(expires_at: u32) -> u64 {
    u64::from(expires_at) * 1000
}

/// How far ahead of token time a token may expire: `maxTtl` + `TOKEN_SKEW`.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "u32::MAX + 5000 < u64::MAX: the sum is exact"
)]
fn horizon_ms(max_ttl: u32) -> u64 {
    u64::from(max_ttl) + u64::from(TOKEN_SKEW_MS)
}

/// The netcore-owned buffer a token plaintext is opened in: 496 bytes, wiped on drop (C4v2).
pub struct TokenScratchV2 {
    buf: Wiped<[u8; TOKEN_PLAINTEXT]>,
}

impl TokenScratchV2 {
    /// A zeroed scratch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Wiped([0; TOKEN_PLAINTEXT]),
        }
    }

    /// Whether every byte is zero: what every drop and failure leaves behind.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn is_wiped(&self) -> bool {
        self.buf.0.iter().all(|b| *b == 0)
    }
}

impl Default for TokenScratchV2 {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroizeOnDrop for TokenScratchV2 {}

impl fmt::Debug for TokenScratchV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenScratchV2(..)")
    }
}

/// An opened v2 token (P.12), borrowing its scratch mutably for its whole life. It wipes that
/// region and `K_tok` when it drops. The connection layer drops it before the receive call
/// returns.
pub struct TokenV2Private<'s> {
    suite: u8,
    addr_set: AddrSet,
    k_tok: Secret,
    allocation: AllocationId,
    player: PlayerId,
    sim_id: [u8; 32],
    user_data: &'s mut [u8],
    /// The region's other bytes: wiped with it.
    head: &'s mut [u8],
    padding: &'s mut [u8],
}

impl<'s> TokenV2Private<'s> {
    /// Decodes the 496-byte plaintext in `region`, wiping it on failure.
    fn decode_in_place(region: &'s mut [u8]) -> Result<Self, TokenErrorV2> {
        match parse_plaintext(region) {
            Ok(parsed) => {
                // The range is one the reader walked inside `region`, so it is in bounds; the
                // check keeps that from being a panic if it ever were not.
                let Some(user_data_end) = parsed
                    .user_data_start
                    .checked_add(parsed.user_data_len)
                    .filter(|end| *end <= region.len())
                else {
                    region.zeroize();
                    return Err(TokenErrorV2::Codec(CodecError::Truncated));
                };
                let (head_and_user, padding) = region.split_at_mut(user_data_end);
                let (head, user_data) = head_and_user.split_at_mut(parsed.user_data_start);
                Ok(Self {
                    suite: parsed.suite,
                    addr_set: parsed.addr_set,
                    k_tok: parsed.k_tok,
                    allocation: parsed.allocation,
                    player: parsed.player,
                    sim_id: parsed.sim_id,
                    user_data,
                    head,
                    padding,
                })
            }
            Err(e) => {
                region.zeroize();
                Err(e)
            }
        }
    }

    /// The suite byte, unjudged (P.12); step 12 refuses a value other than 1 or 2.
    #[must_use]
    pub const fn suite_byte(&self) -> u8 {
        self.suite
    }

    /// The suite, or `None` for `unknown_suite`.
    #[must_use]
    pub const fn suite(&self) -> Option<Suite> {
        Suite::from_byte(self.suite)
    }

    /// The token's address set; step 11 compares it with the server's own.
    #[must_use]
    pub const fn addr_set(&self) -> &AddrSet {
        &self.addr_set
    }

    /// `K_tok`.
    #[must_use]
    pub const fn k_tok(&self) -> &Secret {
        &self.k_tok
    }

    /// The allocation.
    #[must_use]
    pub const fn allocation(&self) -> AllocationId {
        self.allocation
    }

    /// The identity.
    #[must_use]
    pub const fn player(&self) -> PlayerId {
        self.player
    }

    /// `simId` (X4).
    #[must_use]
    pub const fn sim_id(&self) -> &[u8; 32] {
        &self.sim_id
    }

    /// The userData, at most 256 bytes.
    #[must_use]
    pub fn user_data(&self) -> &[u8] {
        self.user_data
    }
}

impl Drop for TokenV2Private<'_> {
    fn drop(&mut self) {
        self.head.zeroize();
        self.user_data.zeroize();
        self.padding.zeroize();
    }
}

impl ZeroizeOnDrop for TokenV2Private<'_> {}

impl fmt::Debug for TokenV2Private<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenV2Private")
            .field("suite", &self.suite)
            .field("addr_set", &self.addr_set)
            .field("user_data_len", &self.user_data.len())
            .finish_non_exhaustive()
    }
}

/// A plaintext's fields, before the region is split around the userData.
struct ParsedToken {
    suite: u8,
    addr_set: AddrSet,
    k_tok: Secret,
    allocation: AllocationId,
    player: PlayerId,
    sim_id: [u8; 32],
    user_data_start: usize,
    user_data_len: usize,
}

/// P.12's decoder over a whole plaintext.
fn parse_plaintext(region: &[u8]) -> Result<ParsedToken, TokenErrorV2> {
    let mut r = Reader::new(region);
    let suite = r.read_u8()?;
    let addr_set = AddrSet::read(&mut r)?;
    let mut k: [u8; KEY_LEN] = r.read_array()?;
    let k_tok = Secret::from_array_ref(&k);
    k.zeroize();
    let allocation = AllocationId(r.read_array()?);
    let player = PlayerId(r.read_array()?);
    let sim_id = r.read_array()?;
    let user_data_len = r.read_var_bytes(MAX_USER_DATA_U32)?.len();
    let user_data_start = r
        .position()
        .checked_sub(user_data_len)
        .ok_or(CodecError::Truncated)?;
    if r.peek_rest().iter().any(|b| *b != 0) {
        return Err(TokenErrorV2::NonZeroPadding);
    }
    Ok(ParsedToken {
        suite,
        addr_set,
        k_tok,
        allocation,
        player,
        sim_id,
        user_data_start,
        user_data_len,
    })
}

/// A ConnectRequest whose `expiresAt` has passed H.7 step 4 at a token time: the only input
/// [`open_token_v2`] takes.
#[derive(Clone, Copy, Debug)]
pub struct TimelyRequestV2<'a> {
    request: &'a ConnectRequestV2<'a>,
    token_time: UnixMs,
}

impl<'a> TimelyRequestV2<'a> {
    /// The request.
    #[must_use]
    pub const fn request(&self) -> &'a ConnectRequestV2<'a> {
        self.request
    }

    /// A timely request built with no time check (test only: C8v2's `token_v2` vectors).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn untimed(request: &'a ConnectRequestV2<'a>, token_time: UnixMs) -> Self {
        Self {
            request,
            token_time,
        }
    }
}

/// H.7 step 4 (v1's rule): the token is unexpired at `token_time` and expires no more than
/// `max_ttl` + [`TOKEN_SKEW_MS`] after it. `max_ttl` is in milliseconds.
///
/// # Errors
/// [`TokenErrorV2::Expired`] or [`TokenErrorV2::TooFarAhead`].
pub fn check_token_time<'a>(
    request: &'a ConnectRequestV2<'a>,
    token_time: UnixMs,
    max_ttl: u32,
) -> Result<TimelyRequestV2<'a>, TokenErrorV2> {
    match expiry_ms(request.expires_at()).checked_sub(token_time.as_millis()) {
        None | Some(0) => Err(TokenErrorV2::Expired),
        Some(ahead) if ahead > horizon_ms(max_ttl) => Err(TokenErrorV2::TooFarAhead),
        Some(_) => Ok(TimelyRequestV2 {
            request,
            token_time,
        }),
    }
}

/// Selects `EK[keyId]`, opens the sealed token in `scratch` and decodes it (H.7 steps 5, 9 and
/// 10). The address-set comparison and the suite judgement are steps 11 and 12, on the result. On
/// any error `scratch` is left wiped.
///
/// # Errors
/// [`TokenErrorV2::UnknownKey`], with no AEAD; [`TokenErrorV2::AuthenticationFailed`]; then the
/// decode's [`TokenErrorV2::Codec`], [`TokenErrorV2::Addr`] and [`TokenErrorV2::NonZeroPadding`].
pub fn open_token_v2<'s>(
    epoch_keys: &EpochKeys,
    request: &TimelyRequestV2<'_>,
    scratch: &'s mut TokenScratchV2,
) -> Result<TokenV2Private<'s>, TokenErrorV2> {
    let timely = request;
    let request = timely.request();
    let key = epoch_keys
        .get(request.key_id(), timely.token_time)
        .ok_or(TokenErrorV2::UnknownKey)?;
    let (ciphertext, tag) = request
        .sealed_token()
        .split_at_checked(TOKEN_PLAINTEXT)
        .ok_or(TokenErrorV2::AuthenticationFailed)?;
    let tag: &[u8; TAG_LEN] = tag
        .try_into()
        .map_err(|_| TokenErrorV2::AuthenticationFailed)?;
    scratch.buf.0.copy_from_slice(ciphertext);
    let aad = token_aad(
        request.protocol_id(),
        request.key_id(),
        request.expires_at(),
    )?;
    if wire::aead_open(key, request.nonce(), &aad, &mut scratch.buf.0, tag).is_err() {
        scratch.buf.0.zeroize();
        return Err(TokenErrorV2::AuthenticationFailed);
    }
    TokenV2Private::decode_in_place(&mut scratch.buf.0)
}

/// Decodes a v2 token plaintext with no AEAD (test only: the `token_v2` vectors and the fuzz
/// target). A plaintext of any length but 496 is refused.
///
/// # Errors
/// [`TokenErrorV2::Codec`] and the decode's errors.
#[cfg(any(test, feature = "test-hooks"))]
pub fn decode_token_plaintext_v2<'s>(
    plaintext: &[u8],
    scratch: &'s mut TokenScratchV2,
) -> Result<TokenV2Private<'s>, TokenErrorV2> {
    if plaintext.len() != TOKEN_PLAINTEXT {
        return Err(TokenErrorV2::Codec(CodecError::OutOfRange));
    }
    scratch.buf.0.copy_from_slice(plaintext);
    TokenV2Private::decode_in_place(&mut scratch.buf.0)
}

/// A v2 token plaintext's fields, to seal. `suite` is a raw byte so that harnesses can seal 0 and
/// 3; [`issue_v2`] takes a [`Suite`].
#[derive(Clone, Copy, Debug)]
pub struct TokenFieldsV2<'a> {
    /// The suite byte.
    pub suite: u8,
    /// The address set.
    pub addr_set: &'a AddrSet,
    /// `K_tok`.
    pub k_tok: &'a Secret,
    /// The allocation.
    pub allocation: AllocationId,
    /// The identity.
    pub player: PlayerId,
    /// `simId`.
    pub sim_id: &'a [u8; 32],
    /// The userData.
    pub user_data: &'a [u8],
}

impl TokenFieldsV2<'_> {
    /// Encodes the zero-padded 496-byte plaintext into `scratch`.
    fn encode_into(&self, scratch: &mut TokenScratchV2) -> Result<(), IssueErrorV2> {
        if self.user_data.len() > MAX_USER_DATA {
            return Err(IssueErrorV2::UserDataTooLong);
        }
        scratch.buf.0.fill(0);
        let mut w = Writer::new(&mut scratch.buf.0);
        self.write(&mut w).map_err(|_| IssueErrorV2::SealRefused)
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), WireError> {
        w.write_u8(self.suite)?;
        self.addr_set.write(w)?;
        w.write_bytes(self.k_tok.as_bytes())?;
        w.write_bytes(&self.allocation.0)?;
        w.write_bytes(&self.player.0)?;
        w.write_bytes(self.sim_id)?;
        w.write_var_bytes(self.user_data, MAX_USER_DATA_U32)?;
        Ok(())
    }
}

/// Seals a token from its fields under one epoch key, writing exactly [`TOKEN_SEALED`] bytes.
fn seal_fields(
    fields: &TokenFieldsV2<'_>,
    epoch_key: &Key,
    key_id: u32,
    nonce: &[u8; NONCE_LEN],
    protocol_id: u32,
    expires_at: u32,
    out: &mut [u8; TOKEN_SEALED],
) -> Result<(), IssueErrorV2> {
    let mut scratch = TokenScratchV2::new();
    fields.encode_into(&mut scratch)?;
    let (body, tag_dst) = out
        .split_at_mut_checked(TOKEN_PLAINTEXT)
        .ok_or(IssueErrorV2::SealRefused)?;
    let buffer = InOutBuf::new(&scratch.buf.0, body).map_err(|_| IssueErrorV2::SealRefused)?;
    let aad = token_aad(protocol_id, key_id, expires_at).map_err(|_| IssueErrorV2::SealRefused)?;
    let tag =
        wire::aead_seal(epoch_key, nonce, &aad, buffer).map_err(|_| IssueErrorV2::SealRefused)?;
    tag_dst.copy_from_slice(&tag);
    Ok(())
}

/// Seals a token with every value explicit, any suite byte included (test only: harnesses and
/// vectors; production issues through [`issue_v2`]).
///
/// # Errors
/// [`IssueErrorV2::UserDataTooLong`] and [`IssueErrorV2::SealRefused`].
#[cfg(any(test, feature = "test-hooks"))]
pub fn seal_token_v2(
    fields: &TokenFieldsV2<'_>,
    epoch_key: &Key,
    key_id: u32,
    nonce: &[u8; NONCE_LEN],
    protocol_id: u32,
    expires_at: u32,
    out: &mut [u8; TOKEN_SEALED],
) -> Result<(), IssueErrorV2> {
    seal_fields(
        fields,
        epoch_key,
        key_id,
        nonce,
        protocol_id,
        expires_at,
        out,
    )
}

/// Encodes a v2 token plaintext into `scratch` (test only: the fuzz target's re-encoding check).
///
/// # Errors
/// [`IssueErrorV2::UserDataTooLong`] and [`IssueErrorV2::SealRefused`].
#[cfg(any(test, feature = "test-hooks"))]
pub fn encode_token_plaintext_v2<'s>(
    fields: &TokenFieldsV2<'_>,
    scratch: &'s mut TokenScratchV2,
) -> Result<&'s [u8], IssueErrorV2> {
    fields.encode_into(scratch)?;
    Ok(&scratch.buf.0)
}

/// One client-token entry (PROTOCOL v2 P.12): for one listed server. `K_tok` wipes on drop.
pub struct ClientTokenEntryV2 {
    addr_set: AddrSet,
    suite: Suite,
    key_id: u32,
    nonce: [u8; NONCE_LEN],
    sealed_token: [u8; TOKEN_SEALED],
    k_tok: Secret,
}

impl ClientTokenEntryV2 {
    /// An entry from its parts.
    #[must_use]
    pub const fn new(
        addr_set: AddrSet,
        suite: Suite,
        key_id: u32,
        nonce: [u8; NONCE_LEN],
        sealed_token: [u8; TOKEN_SEALED],
        k_tok: Secret,
    ) -> Self {
        Self {
            addr_set,
            suite,
            key_id,
            nonce,
            sealed_token,
            k_tok,
        }
    }

    /// The address set of the server this entry is for; the client's `addrSet` in `ctx` (H.4).
    #[must_use]
    pub const fn addr_set(&self) -> &AddrSet {
        &self.addr_set
    }

    /// The suite, which tells the client whether to send a zero share.
    #[must_use]
    pub const fn suite(&self) -> Suite {
        self.suite
    }

    /// `keyId`.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The token nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The sealed token.
    #[must_use]
    pub const fn sealed_token(&self) -> &[u8; TOKEN_SEALED] {
        &self.sealed_token
    }

    /// `K_tok`.
    #[must_use]
    pub const fn k_tok(&self) -> &Secret {
        &self.k_tok
    }
}

impl ZeroizeOnDrop for ClientTokenEntryV2 {}

impl fmt::Debug for ClientTokenEntryV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTokenEntryV2")
            .field("addr_set", &self.addr_set)
            .field("suite", &self.suite)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// The client token (PROTOCOL v2 P.12): 1..=4 entries in the backend's order of preference,
/// consumed entry by entry by the attempts that use them. A client never reuses a sealed token.
///
/// Each entry stays in its own box from decoding to its drop, so moving one moves a pointer and
/// dropping it wipes `K_tok` where it lives: nothing is left in a freed block.
#[derive(Debug)]
pub struct ClientTokenV2 {
    protocol_id: u32,
    expires_at: u32,
    /// The entries not yet taken, in reverse order, so taking the next one pops.
    #[allow(
        clippy::vec_box,
        reason = "each entry holds K_tok: a boxed one never moves, so no freed block keeps the key"
    )]
    entries: Vec<Box<ClientTokenEntryV2>>,
}

impl ClientTokenV2 {
    /// A client token from its entries, judged as the decoder judges them.
    ///
    /// # Errors
    /// [`ClientTokenErrorV2::EntryCount`], [`ClientTokenErrorV2::AddressOverlap`] and
    /// [`ClientTokenErrorV2::DuplicateKey`].
    #[allow(
        clippy::vec_box,
        reason = "each entry holds K_tok: a boxed one never moves, so no freed block keeps the key"
    )]
    pub fn new(
        protocol_id: u32,
        expires_at: u32,
        mut entries: Vec<Box<ClientTokenEntryV2>>,
    ) -> Result<Self, ClientTokenErrorV2> {
        if entries.is_empty() || entries.len() > MAX_CLIENT_TOKEN_ENTRIES {
            return Err(ClientTokenErrorV2::EntryCount);
        }
        judge_entries(&entries)?;
        entries.reverse();
        Ok(Self {
            protocol_id,
            expires_at,
            entries,
        })
    }

    /// Decodes a client token. `protocolId` first, then the count, each entry (its suite among
    /// them), the pairwise rules, and trailing bytes last (P.12's order).
    ///
    /// # Errors
    /// Each of [`ClientTokenErrorV2`]'s decode variants.
    pub fn decode(bytes: &[u8], expected_protocol_id: u32) -> Result<Self, ClientTokenErrorV2> {
        let mut r = Reader::new(bytes);
        let protocol_id = r.read_u32()?;
        if protocol_id != expected_protocol_id {
            return Err(ClientTokenErrorV2::Protocol);
        }
        let expires_at = r.read_u32()?;
        let n = usize::from(r.read_u8()?);
        if n == 0 || n > MAX_CLIENT_TOKEN_ENTRIES {
            return Err(ClientTokenErrorV2::EntryCount);
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let addr_set = AddrSet::read(&mut r)?;
            let suite = Suite::from_byte(r.read_u8()?).ok_or(ClientTokenErrorV2::Suite)?;
            let key_id = r.read_u32()?;
            let nonce = r.read_array()?;
            let sealed_token = r.read_array()?;
            let mut k: [u8; KEY_LEN] = r.read_array()?;
            let k_tok = Secret::from_array_ref(&k);
            k.zeroize();
            entries.push(Box::new(ClientTokenEntryV2 {
                addr_set,
                suite,
                key_id,
                nonce,
                sealed_token,
                k_tok,
            }));
        }
        judge_entries(&entries)?;
        if !r.is_empty() {
            return Err(ClientTokenErrorV2::Trailing);
        }
        entries.reverse();
        Ok(Self {
            protocol_id,
            expires_at,
            entries,
        })
    }

    /// Encodes the entries not yet taken and returns the length. The buffer holds every `K_tok`
    /// by design (P.12): it is the backend's response, and the caller's to protect.
    ///
    /// # Errors
    /// [`ClientTokenErrorV2::BufferTooSmall`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, ClientTokenErrorV2> {
        let mut w = Writer::new(out);
        w.write_u32(self.protocol_id)?;
        w.write_u32(self.expires_at)?;
        let n = u8::try_from(self.entries.len()).map_err(|_| ClientTokenErrorV2::EntryCount)?;
        w.write_u8(n)?;
        for entry in self.entries.iter().rev() {
            entry.addr_set.write(&mut w)?;
            w.write_u8(entry.suite.to_byte())?;
            w.write_u32(entry.key_id)?;
            w.write_bytes(&entry.nonce)?;
            w.write_bytes(&entry.sealed_token)?;
            w.write_bytes(entry.k_tok.as_bytes())?;
        }
        Ok(w.len())
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// `expiresAt`, Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> u32 {
        self.expires_at
    }

    /// The entries not yet taken.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.entries.len()
    }

    /// Takes the next entry, in the backend's order, for one attempt. Once taken it cannot be
    /// taken again. It stays boxed: the attempt holds the box, and unboxing would leave `K_tok`
    /// in the freed block.
    pub fn take_next(&mut self) -> Option<Box<ClientTokenEntryV2>> {
        self.entries.pop()
    }
}

/// P.12's pairwise rules: overlap first, then duplicate keys.
fn judge_entries(entries: &[Box<ClientTokenEntryV2>]) -> Result<(), ClientTokenErrorV2> {
    for (i, a) in entries.iter().enumerate() {
        for b in entries.iter().skip(i.saturating_add(1)) {
            if a.addr_set.overlaps(&b.addr_set) {
                return Err(ClientTokenErrorV2::AddressOverlap);
            }
        }
    }
    for (i, a) in entries.iter().enumerate() {
        for b in entries.iter().skip(i.saturating_add(1)) {
            if secrets_equal(&a.k_tok, &b.k_tok) {
                return Err(ClientTokenErrorV2::DuplicateKey);
            }
        }
    }
    Ok(())
}

/// One issuer's token keys for one server (C4v2; handshake.md §1.3): the current epoch's key and
/// the next epoch's, drawn ahead so it can be delivered before it starts (at most one epoch
/// ahead), plus the registry of the server's address sets.
#[derive(Debug)]
pub struct EpochIssuer {
    protocol_id: u32,
    max_ttl_ms: u32,
    epoch_ms: u64,
    registry: Vec<AddrSet>,
    key_id: u32,
    key: Key,
    next_key: Key,
    end: UnixMs,
    seals: u32,
    /// The epoch a seal-limit rotation ended early, and when: not secret, and all
    /// [`EpochIssuer::deliver_to`] needs to shorten that key's life at the server.
    retired: Option<(u32, UnixMs)>,
}

impl EpochIssuer {
    /// The longest token lifetime this issuer signs, in ms (`maxTtl`): `issue_v2` refuses a longer
    /// one. Local, never on the wire (M2-WP19: the allocation agent's R13 window is derived from it).
    #[must_use]
    pub const fn max_ttl_ms(&self) -> u32 {
        self.max_ttl_ms
    }

    /// An issuer whose first epoch is `first_key_id`, starting at `now`. Draws the first two epoch
    /// keys, one draw each.
    ///
    /// # Errors
    /// [`IssueErrorV2::EpochLength`] for a zero `epoch_ms`, one over 10 minutes while suite 2 is
    /// all that may be issued, or one over 1 hour; [`IssueErrorV2::EpochTooShort`] for one the
    /// server's store cannot hold; [`IssueErrorV2::AddressOverlap`] for a registry
    /// whose sets overlap; [`IssueErrorV2::KeyIdExhausted`]; [`IssueErrorV2::TimeOverflow`];
    /// [`IssueErrorV2::Entropy`].
    pub fn new<E: Entropy + ?Sized>(
        protocol_id: u32,
        max_ttl_ms: u32,
        epoch_ms: u64,
        registry: Vec<AddrSet>,
        first_key_id: u32,
        now: UnixMs,
        entropy: &mut E,
    ) -> Result<Self, IssueErrorV2> {
        let longest = if SUITE_1_ENABLED {
            MAX_EPOCH_MS
        } else {
            MAX_EPOCH_SUITE2_MS
        };
        if epoch_ms == 0 || epoch_ms > longest {
            return Err(IssueErrorV2::EpochLength);
        }
        check_epoch_fits_store(max_ttl_ms, epoch_ms)?;
        for (i, a) in registry.iter().enumerate() {
            for b in registry.iter().skip(i.saturating_add(1)) {
                if a.overlaps(b) {
                    return Err(IssueErrorV2::AddressOverlap);
                }
            }
        }
        first_key_id
            .checked_add(1)
            .ok_or(IssueErrorV2::KeyIdExhausted)?;
        let end = now
            .as_millis()
            .checked_add(epoch_ms)
            .ok_or(IssueErrorV2::TimeOverflow)?;
        let key = Key::generate(entropy)?;
        let next_key = Key::generate(entropy)?;
        Ok(Self {
            protocol_id,
            max_ttl_ms,
            epoch_ms,
            registry,
            key_id: first_key_id,
            key,
            next_key,
            end: UnixMs::from_millis(end),
            seals: 0,
            retired: None,
        })
    }

    /// The current epoch's number.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The current epoch's end.
    #[must_use]
    pub const fn epoch_end(&self) -> UnixMs {
        self.end
    }

    /// The seals under the current key.
    #[must_use]
    pub const fn seals(&self) -> u32 {
        self.seals
    }

    /// Delivers the current and next epochs' keys to a server's store. In M2 the allocation agent
    /// does this in process (C19); in M3 the backend, over hybrid TLS. The next epoch's end is
    /// this epoch's end plus an epoch, its latest; a later delivery updates it if the epoch
    /// starts early. An epoch a seal-limit rotation ended early has its life shortened by keyId
    /// ([`EpochKeys::end_early`]), since the issuer no longer holds that key. Erase first
    /// ([`EpochKeys::erase_expired`]): [`EpochIssuer::new`]'s bound on the store counts live keys.
    ///
    /// # Errors
    /// [`IssueErrorV2::TimeOverflow`] and [`IssueErrorV2::Key`].
    pub fn deliver_to(&self, store: &mut EpochKeys) -> Result<(), IssueErrorV2> {
        let next_end = self
            .end
            .as_millis()
            .checked_add(self.epoch_ms)
            .ok_or(IssueErrorV2::TimeOverflow)?;
        let next_id = self
            .key_id
            .checked_add(1)
            .ok_or(IssueErrorV2::KeyIdExhausted)?;
        if let Some((key_id, end)) = self.retired {
            store.end_early(key_id, end).map_err(IssueErrorV2::Key)?;
        }
        store
            .deliver(self.key_id, &self.key, self.end)
            .map_err(IssueErrorV2::Key)?;
        store
            .deliver(next_id, &self.next_key, UnixMs::from_millis(next_end))
            .map_err(IssueErrorV2::Key)
    }

    /// Moves to the next epoch if this one has ended or has taken 2²⁴ seals, as
    /// [`crate::keys::CookieKeys::rotate_if_due`] and [`crate::keys::BlobKeys::rotate_if_due`] do for
    /// theirs. [`issue_v2`] calls it, but an idle issuer issues nothing, so whoever owns the issuer
    /// also calls it on a timer: the old key is erased here (handshake.md §1.3, "erases it at e's
    /// end"), and only here. After a rotation, deliver ([`EpochIssuer::deliver_to`]).
    ///
    /// A timer away for a whole epoch past the end discards the key drawn ahead too, unused, and
    /// skips its `keyId`: a key is never first used more than an epoch after it is drawn, plus the
    /// timer's lag under an epoch.
    ///
    /// # Errors
    /// [`IssueErrorV2::KeyIdExhausted`], [`IssueErrorV2::TimeOverflow`] and
    /// [`IssueErrorV2::Entropy`]; every draw comes first, so a refusal changes nothing.
    pub fn rotate_if_due<E: Entropy + ?Sized>(
        &mut self,
        now: UnixMs,
        entropy: &mut E,
    ) -> Result<(), IssueErrorV2> {
        if now < self.end && self.seals < EPOCH_SEAL_LIMIT {
            return Ok(());
        }
        let end = now
            .as_millis()
            .checked_add(self.epoch_ms)
            .ok_or(IssueErrorV2::TimeOverflow)?;
        let stale_after = self
            .end
            .as_millis()
            .checked_add(self.epoch_ms)
            .ok_or(IssueErrorV2::TimeOverflow)?;
        let skip_drawn_ahead = now.as_millis() >= stale_after;
        let steps = if skip_drawn_ahead { 2 } else { 1 };
        let new_id = self
            .key_id
            .checked_add(steps)
            .ok_or(IssueErrorV2::KeyIdExhausted)?;
        new_id.checked_add(1).ok_or(IssueErrorV2::KeyIdExhausted)?;
        let ended_early = now < self.end;
        if skip_drawn_ahead {
            let fresh = Key::generate(entropy)?;
            let after = Key::generate(entropy)?;
            self.key = fresh;
            self.next_key = after;
        } else {
            let after = Key::generate(entropy)?;
            self.key = core::mem::replace(&mut self.next_key, after);
        }
        if ended_early {
            self.retired = Some((self.key_id, now));
        }
        self.key_id = new_id;
        self.end = UnixMs::from_millis(end);
        self.seals = 0;
        Ok(())
    }

    /// Presets the seal count (test only: the 2²⁴ rotation).
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn preset_seals_for_test(&mut self, seals: u32) {
        self.seals = seals;
    }
}

/// The longest epoch `suite` may be issued under: 10 minutes for suite 2, 1 hour for suite 1
/// (handshake.md §1.3, §2.2). It follows the suite issued, not [`SUITE_1_ENABLED`], so enabling
/// suite 1 leaves suite 2's cap in place.
const fn check_epoch_for_suite(suite: Suite, epoch_ms: u64) -> Result<(), IssueErrorV2> {
    let longest = match suite {
        Suite::X25519 => MAX_EPOCH_MS,
        Suite::NoExchange => MAX_EPOCH_SUITE2_MS,
    };
    if epoch_ms > longest {
        return Err(IssueErrorV2::EpochLength);
    }
    Ok(())
}

/// Whether a server's [`EpochKeys`] can hold every key of this schedule. At a rotation it holds the
/// current key, the next one, and each past epoch that ended at most `maxTtl` + `TOKEN_SKEW` ago, a
/// key being live through its last millisecond: ⌊(`maxTtl` + `TOKEN_SKEW`) ÷ epoch⌋ + 1 of those.
fn check_epoch_fits_store(max_ttl_ms: u32, epoch_ms: u64) -> Result<(), IssueErrorV2> {
    let held = horizon_ms(max_ttl_ms)
        .checked_div(epoch_ms)
        .and_then(|past| past.checked_add(3))
        .ok_or(IssueErrorV2::EpochLength)?;
    let capacity = u64::try_from(MAX_EPOCH_KEYS).map_err(|_| IssueErrorV2::EpochTooShort)?;
    if held > capacity {
        return Err(IssueErrorV2::EpochTooShort);
    }
    Ok(())
}

/// What [`issue_v2`] needs for one token.
#[derive(Clone, Copy, Debug)]
pub struct IssueParamsV2<'a> {
    /// The suite.
    pub suite: Suite,
    /// The server's address set, which must be in the issuer's registry.
    pub addr_set: &'a AddrSet,
    /// The allocation.
    pub allocation: AllocationId,
    /// The identity.
    pub player: PlayerId,
    /// `simId`.
    pub sim_id: &'a [u8; 32],
    /// The userData, at most 256 bytes.
    pub user_data: &'a [u8],
    /// `expiresAt`, Unix seconds.
    pub expires_at: u32,
}

/// Issues one token for one server (C4v2): refuses a lifetime over `maxTtl`, seals under the
/// current epoch key with a random 96-bit nonce and a fresh `K_tok`, and rotates the epoch key at
/// 2²⁴ seals or the epoch's end. Suite 1 is refused until the audit evidence is recorded.
///
/// The entry joins others in a [`ClientTokenV2`]. A rotation here is silent: the entry's `keyId`
/// and [`EpochIssuer::key_id`] show it, and the caller delivers ([`EpochIssuer::deliver_to`]) after
/// any issue that changed them, so the next epoch's key stays ahead of its use.
///
/// # Errors
/// [`IssueErrorV2::Suite1NotEnabled`], [`IssueErrorV2::EpochLength`],
/// [`IssueErrorV2::AddressNotRegistered`],
/// [`IssueErrorV2::UserDataTooLong`], [`IssueErrorV2::AlreadyExpired`],
/// [`IssueErrorV2::LifetimeTooLong`], then the draws' and the rotation's. A refused draw leaves
/// the seal count unchanged.
pub fn issue_v2<E: Entropy + ?Sized>(
    issuer: &mut EpochIssuer,
    params: &IssueParamsV2<'_>,
    now: UnixMs,
    entropy: &mut E,
) -> Result<Box<ClientTokenEntryV2>, IssueErrorV2> {
    if matches!(params.suite, Suite::X25519) && !SUITE_1_ENABLED {
        return Err(IssueErrorV2::Suite1NotEnabled);
    }
    check_epoch_for_suite(params.suite, issuer.epoch_ms)?;
    if !issuer.registry.contains(params.addr_set) {
        return Err(IssueErrorV2::AddressNotRegistered);
    }
    if params.user_data.len() > MAX_USER_DATA {
        return Err(IssueErrorV2::UserDataTooLong);
    }
    let lifetime = expiry_ms(params.expires_at)
        .checked_sub(now.as_millis())
        .filter(|lifetime| *lifetime > 0)
        .ok_or(IssueErrorV2::AlreadyExpired)?;
    if lifetime > u64::from(issuer.max_ttl_ms) {
        return Err(IssueErrorV2::LifetimeTooLong);
    }
    issuer.rotate_if_due(now, entropy)?;
    let mut nonce = [0u8; NONCE_LEN];
    entropy.fill(&mut nonce)?;
    let k_tok = Secret::generate(entropy)?;
    let mut sealed_token = [0u8; TOKEN_SEALED];
    seal_fields(
        &TokenFieldsV2 {
            suite: params.suite.to_byte(),
            addr_set: params.addr_set,
            k_tok: &k_tok,
            allocation: params.allocation,
            player: params.player,
            sim_id: params.sim_id,
            user_data: params.user_data,
        },
        &issuer.key,
        issuer.key_id,
        &nonce,
        issuer.protocol_id,
        params.expires_at,
        &mut sealed_token,
    )?;
    issuer.seals = issuer
        .seals
        .checked_add(1)
        .ok_or(IssueErrorV2::SealRefused)?;
    Ok(Box::new(ClientTokenEntryV2 {
        addr_set: *params.addr_set,
        suite: params.suite,
        key_id: issuer.key_id,
        nonce,
        sealed_token,
        k_tok,
    }))
}
