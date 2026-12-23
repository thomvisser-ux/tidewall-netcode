//! Connect tokens: sealing, the step-3 time check, opening, decoding, the client token
//! and issuing (CONTRACTS.md C4; PROTOCOL §Connect token). Owned by WP3. Security-class.
//!
//! **The server's path** is PROTOCOL ConnectRequest steps 3, 5 and 6, in that order and
//! with nothing else: [`check_token_time`] judges the cleartext `expiresAt` against the
//! token time it is given and returns a [`TimelyRequest`], the only input
//! [`open_token`] takes, so no caller can open a token that has not passed step 3 (parse,
//! don't validate). [`open_token`] then authenticates and decodes the token and compares
//! its address bytewise with the expected one. Step 4 (the local budget) runs between
//! them, in the connection layer (C7), which also owns token time.
//!
//! **Key memory** (C2). The plaintext only ever exists inside a netcore-owned
//! [`TokenScratch`]: [`open_token`] copies the ciphertext there and decrypts it in place.
//! Decoding moves both traffic keys into [`Key`]s the opened token owns and wipes every
//! scratch byte it does not keep; the opened token wipes the address and userData it
//! borrows when it drops, and a failed open or decode wipes everything it touched before it
//! returns. Issuing encodes the plaintext into a scratch of its own and encrypts from it
//! straight into the sealed output, so no plaintext reaches a caller's buffer. The client
//! token's own encoding carries both keys by design (PROTOCOL §Connect token): the buffer
//! the caller asks it to write is the caller's. The AEAD's own state (its copy of the token
//! key, the ChaCha20 and Poly1305 state, and the leftover keystream block, which XORed with
//! the public ciphertext would give back plaintext) is wiped on drop through the
//! dependencies' `zeroize` features (CONTRACTS.md erratum C-E1); copies the crate's
//! internal moves leave behind are best-effort, as C2 allows.
//!
//! **Addresses are opaque bytes**, 1..=256 of them, never parsed or normalized: a
//! BOM-prefixed or invalid UTF-8 address is as valid as any other, and only bytewise
//! equality matches.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer, decode_var_u32};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::wire::{
    self, BufferTooSmall, ConnectRequest, KEY_LEN, Key, NONCE_LEN, SEALED_TOKEN_MAX,
    SEALED_TOKEN_MIN, TAG_LEN,
};
use crate::{Entropy, EntropyError, UnixMs};

pub mod v2;

pub use v2::{
    ClientTokenEntryV2, ClientTokenErrorV2, ClientTokenV2, EpochIssuer, IssueErrorV2,
    IssueParamsV2, TimelyRequestV2, TokenErrorV2, TokenFieldsV2, TokenScratchV2, TokenV2Private,
    issue_v2, open_token_v2,
};

/// The skew allowed between the issuer's clock and a server's token time (PROTOCOL
/// §Connect token › Validity).
pub const TOKEN_SKEW_MS: u32 = 5000;
/// `maxTtl` unless a deployment configures it.
pub const DEFAULT_MAX_TTL_MS: u32 = 30_000;
/// The longest token address.
pub const MAX_ADDRESS_LEN: usize = 256;
/// The longest userData.
pub const MAX_USER_DATA_LEN: usize = 256;
/// The scratch size: the largest token plaintext, a 1024-byte sealed token less its tag.
pub const SCRATCH_LEN: usize = 1008;
/// The only address count wire v1 allows.
const ADDRESS_COUNT: u32 = 1;
/// [`MAX_ADDRESS_LEN`] as the codec's bound.
const MAX_ADDRESS_LEN_U32: u32 = 256;
/// [`MAX_USER_DATA_LEN`] as the codec's bound.
const MAX_USER_DATA_LEN_U32: u32 = 256;
/// [`SEALED_TOKEN_MAX`] as the codec's bound.
const SEALED_TOKEN_MAX_U32: u32 = 1024;
/// The client token's fixed fields: protocolId, clientId, expiresAt, nonce, the
/// one-byte count, and both keys.
const CLIENT_TOKEN_FIXED: usize = 4 + 4 + 4 + NONCE_LEN + 1 + KEY_LEN + KEY_LEN;

/// A step-3, open or decode failure (C4), including the client token's decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Token time is at or past `expiresAt` × 1000 (ConnectRequest step 3).
    Expired,
    /// `expiresAt` lies beyond `maxTtl` + `TOKEN_SKEW` ahead of token time (step 3).
    TooFarAhead,
    /// The token's AEAD refused it (step 5).
    AuthenticationFailed,
    /// A token field failed to decode (step 5: the plaintext decodes), or a client
    /// token's field failed to decode.
    Codec(CodecError),
    /// An address count other than 1 (step 5: the plaintext decodes).
    AddressCount,
    /// The token's address differs from the expected address (step 6).
    AddressMismatch,
    /// A client token for a protocolId this decoder does not implement (C9 `0x0A`).
    UnsupportedProtocol,
}

/// An `issue()` or token-sealing refusal (C4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueError {
    /// The sealed token would exceed 1024 bytes.
    SealedTooLarge,
    /// The requested lifetime exceeds `max_ttl`.
    LifetimeTooLong,
    /// The entropy source refused a draw.
    Entropy(EntropyError),
    /// An address outside 1..=256 bytes.
    AddressLength,
    /// userData over 256 bytes.
    UserDataTooLong,
    /// `expiresAt` × 1000 is not after the issuer's `now`: the token would be born expired.
    AlreadyExpired,
    /// The caller's output buffer cannot hold the sealed token.
    BufferTooSmall,
    /// The AEAD refused to seal: its input exceeds the cipher's limit. No input under the
    /// 1008-byte plaintext bound reaches it; the variant keeps that refusal typed.
    SealRefused,
}

impl ErrorCode for TokenError {
    fn code(&self) -> u16 {
        match self {
            Self::Expired => 0x1300,
            Self::TooFarAhead => 0x1301,
            Self::AuthenticationFailed => 0x1302,
            Self::Codec(_) => 0x1303,
            Self::AddressCount => 0x1304,
            Self::AddressMismatch => 0x1305,
            Self::UnsupportedProtocol => 0x1306,
        }
    }
}

impl ErrorCode for IssueError {
    fn code(&self) -> u16 {
        match self {
            Self::SealedTooLarge => 0x1380,
            Self::LifetimeTooLong => 0x1381,
            Self::Entropy(_) => 0x1382,
            Self::AddressLength => 0x1383,
            Self::UserDataTooLong => 0x1384,
            Self::AlreadyExpired => 0x1385,
            Self::BufferTooSmall => 0x1386,
            Self::SealRefused => 0x1387,
        }
    }
}

impl From<CodecError> for TokenError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<EntropyError> for IssueError {
    fn from(e: EntropyError) -> Self {
        Self::Entropy(e)
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => f.write_str("token expired"),
            Self::TooFarAhead => f.write_str("token expires beyond maxTtl + TOKEN_SKEW"),
            Self::AuthenticationFailed => f.write_str("token authentication failed"),
            Self::Codec(e) => write!(f, "token decode: {e}"),
            Self::AddressCount => f.write_str("token address count is not 1"),
            Self::AddressMismatch => f.write_str("token address mismatch"),
            Self::UnsupportedProtocol => f.write_str("unsupported protocolId"),
        }
    }
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SealedTooLarge => f.write_str("sealed token over 1024 bytes"),
            Self::LifetimeTooLong => f.write_str("token lifetime over max_ttl"),
            Self::Entropy(e) => write!(f, "token issue: {e}"),
            Self::AddressLength => f.write_str("token address not 1..=256 bytes"),
            Self::UserDataTooLong => f.write_str("token userData over 256 bytes"),
            Self::AlreadyExpired => f.write_str("token would expire at or before now"),
            Self::BufferTooSmall => f.write_str("sealed token buffer too small"),
            Self::SealRefused => f.write_str("the AEAD refused to seal"),
        }
    }
}

impl core::error::Error for TokenError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}

/// A [`ClientToken::new`] refusal: a part outside its length bound. Distinct from
/// [`TokenError`], which judges received bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTokenError {
    /// A sealed token outside 88..=1024 bytes.
    SealedTokenLength,
    /// An address outside 1..=256 bytes.
    AddressLength,
}

impl ErrorCode for ClientTokenError {
    fn code(&self) -> u16 {
        match self {
            Self::SealedTokenLength => 0x1340,
            Self::AddressLength => 0x1341,
        }
    }
}

impl fmt::Display for ClientTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SealedTokenLength => "client token: sealed token not 88..=1024 bytes",
            Self::AddressLength => "client token: address not 1..=256 bytes",
        })
    }
}

impl core::error::Error for ClientTokenError {}

impl core::error::Error for IssueError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            _ => None,
        }
    }
}

/// The token AAD: protocolId and expiresAt, each as u32 little-endian.
const fn token_aad(protocol_id: u32, expires_at: u32) -> [u8; 8] {
    let [p0, p1, p2, p3] = protocol_id.to_le_bytes();
    let [e0, e1, e2, e3] = expires_at.to_le_bytes();
    [p0, p1, p2, p3, e0, e1, e2, e3]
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

/// The netcore-owned buffer a token plaintext is opened and decoded in: 1008 bytes, the
/// largest plaintext. It wipes itself on drop; between uses it holds zeros, because every
/// opened token wipes what it kept when it drops, and every failure wipes before it
/// returns. A server keeps one and lends it to each [`open_token`] call.
pub struct TokenScratch {
    buf: [u8; SCRATCH_LEN],
}

impl TokenScratch {
    /// A zeroed scratch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; SCRATCH_LEN],
        }
    }

    /// The first `len` bytes, as the working region of one open or decode.
    fn region(&mut self, len: usize) -> Result<&mut [u8], CodecError> {
        self.buf
            .split_at_mut_checked(len)
            .map(|(region, _)| region)
            .ok_or(CodecError::OverMaximum)
    }
}

impl Default for TokenScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TokenScratch {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl ZeroizeOnDrop for TokenScratch {}

impl fmt::Debug for TokenScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenScratch(..)")
    }
}

/// An opened (or decoded) token plaintext: the clientId, its one address and userData,
/// borrowed from the [`TokenScratch`] it was opened in, and both traffic keys in [`Key`]s it
/// owns.
///
/// It holds its part of the scratch mutably for its whole life, and wipes it, and its
/// keys, when it drops. The connection layer drops it before `handle_datagram` returns
/// (C7), cloning the keys it keeps into its own state.
pub struct TokenPrivate<'s> {
    client_id: u32,
    address: &'s mut [u8],
    user_data: &'s mut [u8],
    c2s_key: Key,
    s2c_key: Key,
    /// The bytes not yet decoded: empty once decoding succeeds. While decoding, a failure
    /// drops the partly built token, and its drop wipes these with the rest.
    unread: &'s mut [u8],
}

impl<'s> TokenPrivate<'s> {
    /// Decodes the plaintext that fills `region` (PROTOCOL §Connect token), keeping the
    /// address and userData in place and wiping every other byte once read.
    fn decode_in_place(region: &'s mut [u8]) -> Result<Self, TokenError> {
        let mut t = Self {
            client_id: 0,
            address: <&mut [u8]>::default(),
            user_data: <&mut [u8]>::default(),
            c2s_key: Key::from_bytes([0; KEY_LEN]),
            s2c_key: Key::from_bytes([0; KEY_LEN]),
            unread: region,
        };
        // Every `?` below drops `t`, which wipes what it holds and what it has not read.
        let id = t.take_array::<4>()?;
        t.client_id = u32::from_le_bytes(*id);
        id.zeroize();
        if t.take_var_u32()? != ADDRESS_COUNT {
            return Err(TokenError::AddressCount);
        }
        t.address = t.take_var_bytes(1, MAX_ADDRESS_LEN_U32)?;
        let c2s = t.take_array::<KEY_LEN>()?;
        t.c2s_key = Key::from_array_ref(c2s);
        c2s.zeroize();
        let s2c = t.take_array::<KEY_LEN>()?;
        t.s2c_key = Key::from_array_ref(s2c);
        s2c.zeroize();
        t.user_data = t.take_var_bytes(0, MAX_USER_DATA_LEN_U32)?;
        if !t.unread.is_empty() {
            return Err(TokenError::Codec(CodecError::TrailingBytes));
        }
        Ok(t)
    }

    /// Splits the next `n` unread bytes off.
    fn take(&mut self, n: usize) -> Result<&'s mut [u8], CodecError> {
        let unread = core::mem::take(&mut self.unread);
        if n > unread.len() {
            self.unread = unread;
            return Err(CodecError::Truncated);
        }
        // The length was checked above, so this split succeeds; it stays checked so no
        // path can panic.
        let (head, tail) = unread
            .split_at_mut_checked(n)
            .ok_or(CodecError::Truncated)?;
        self.unread = tail;
        Ok(head)
    }

    /// Splits the next `N` unread bytes off as an array.
    fn take_array<const N: usize>(&mut self) -> Result<&'s mut [u8; N], CodecError> {
        <&mut [u8; N]>::try_from(self.take(N)?).map_err(|_| CodecError::Truncated)
    }

    /// Reads a canonical `varU` and wipes its bytes.
    fn take_var_u32(&mut self) -> Result<u32, CodecError> {
        let (value, used) = decode_var_u32(self.unread)?;
        self.take(used)?.zeroize();
        Ok(value)
    }

    /// Reads a `varBytes` field of `min..=max` bytes and returns its bytes in place.
    fn take_var_bytes(&mut self, min: u32, max: u32) -> Result<&'s mut [u8], CodecError> {
        let len = self.take_var_u32()?;
        if len > max {
            return Err(CodecError::OverMaximum);
        }
        if len < min {
            return Err(CodecError::OutOfRange);
        }
        let len = usize::try_from(len).map_err(|_| CodecError::Truncated)?;
        self.take(len)
    }

    /// The client ID.
    #[must_use]
    pub const fn client_id(&self) -> u32 {
        self.client_id
    }

    /// The token's one address: 1..=256 opaque bytes.
    #[must_use]
    pub fn address(&self) -> &[u8] {
        self.address
    }

    /// The userData: at most 256 bytes.
    #[must_use]
    pub fn user_data(&self) -> &[u8] {
        self.user_data
    }

    /// The client → server key.
    #[must_use]
    pub const fn c2s_key(&self) -> &Key {
        &self.c2s_key
    }

    /// The server → client key.
    #[must_use]
    pub const fn s2c_key(&self) -> &Key {
        &self.s2c_key
    }
}

impl Drop for TokenPrivate<'_> {
    fn drop(&mut self) {
        self.address.zeroize();
        self.user_data.zeroize();
        self.unread.zeroize();
    }
}

impl ZeroizeOnDrop for TokenPrivate<'_> {}

impl fmt::Debug for TokenPrivate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPrivate")
            .field("client_id", &self.client_id)
            .field("address_len", &self.address.len())
            .field("user_data_len", &self.user_data.len())
            .finish_non_exhaustive()
    }
}

/// A ConnectRequest whose cleartext `expiresAt` has passed step 3 against some token time:
/// the only input [`open_token`] takes. [`check_token_time`] is its only production
/// constructor.
#[derive(Clone, Copy, Debug)]
pub struct TimelyRequest<'a> {
    request: &'a ConnectRequest<'a>,
}

impl<'a> TimelyRequest<'a> {
    /// The request.
    #[must_use]
    pub const fn request(&self) -> &'a ConnectRequest<'a> {
        self.request
    }

    /// A `TimelyRequest` built with no time check (test only: C8 `token` `open` records,
    /// C9 `0x09` and their corpora, CONTRACTS.md C4).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn untimed(request: &'a ConnectRequest<'a>) -> Self {
        Self { request }
    }
}

/// PROTOCOL ConnectRequest step 3, on the cleartext `expiresAt`: the token is unexpired at
/// `token_time` (token time < `expiresAt` × 1000) and expires no more than
/// `max_ttl` + [`TOKEN_SKEW_MS`] after it. `max_ttl` is in milliseconds.
///
/// Pure: the caller (C7) owns token time, raises it before calling, and calls this before
/// the step-4 budget.
///
/// # Errors
/// [`TokenError::Expired`] or [`TokenError::TooFarAhead`].
pub fn check_token_time<'a>(
    request: &'a ConnectRequest<'a>,
    token_time: UnixMs,
    max_ttl: u32,
) -> Result<TimelyRequest<'a>, TokenError> {
    match expiry_ms(request.expires_at()).checked_sub(token_time.as_millis()) {
        // Token time at or past the expiry.
        None | Some(0) => Err(TokenError::Expired),
        Some(ahead) if ahead > horizon_ms(max_ttl) => Err(TokenError::TooFarAhead),
        Some(_) => Ok(TimelyRequest { request }),
    }
}

/// PROTOCOL ConnectRequest steps 5 and 6, and nothing else: copies the sealed token's
/// ciphertext into `scratch`, opens it there under `key` with the request's nonce and the
/// AAD `protocolId ‖ expiresAt`, decodes the plaintext, and compares its address bytewise
/// with `expected_address` (the server's configured public address).
///
/// Pure: no time, no state beyond `scratch`. On any error `scratch` is left wiped.
///
/// # Errors
/// [`TokenError::AuthenticationFailed`]; the decode failures ([`TokenError::Codec`],
/// [`TokenError::AddressCount`]); then [`TokenError::AddressMismatch`].
pub fn open_token<'s>(
    key: &Key,
    request: &TimelyRequest<'_>,
    expected_address: &[u8],
    scratch: &'s mut TokenScratch,
) -> Result<TokenPrivate<'s>, TokenError> {
    let request = request.request();
    let sealed = request.sealed_token();
    // A ConnectRequest holds 88..=1024 sealed bytes, so these splits succeed; a sealed
    // token too short to carry a tag could not authenticate, which is how they would fail.
    let ciphertext_len = sealed
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(TokenError::AuthenticationFailed)?;
    let (ciphertext, tag) = sealed
        .split_at_checked(ciphertext_len)
        .ok_or(TokenError::AuthenticationFailed)?;
    let tag: &[u8; TAG_LEN] = tag
        .try_into()
        .map_err(|_| TokenError::AuthenticationFailed)?;
    let region = scratch.region(ciphertext_len)?;
    region.copy_from_slice(ciphertext);
    let aad = token_aad(request.protocol_id(), request.expires_at());
    if wire::aead_open(key, request.nonce(), &aad, region, tag).is_err() {
        region.zeroize();
        return Err(TokenError::AuthenticationFailed);
    }
    let token = TokenPrivate::decode_in_place(region)?;
    if token.address() != expected_address {
        // Dropping the token wipes the scratch.
        return Err(TokenError::AddressMismatch);
    }
    Ok(token)
}

/// Copies a token plaintext into `scratch` and decodes it there (C8 `token` `decode`
/// records, C9 `0x08`).
///
/// # Errors
/// [`TokenError::Codec`] (a plaintext over 1008 bytes is [`CodecError::OverMaximum`]) or
/// [`TokenError::AddressCount`]. On any error `scratch` is left wiped.
pub fn decode_token_plaintext<'s>(
    plaintext: &[u8],
    scratch: &'s mut TokenScratch,
) -> Result<TokenPrivate<'s>, TokenError> {
    let region = scratch.region(plaintext.len())?;
    region.copy_from_slice(plaintext);
    TokenPrivate::decode_in_place(region)
}

/// Seals `plaintext` into the start of `out` and returns the sealed length (plaintext +
/// 16): ChaCha20-Poly1305 under `key`, with `nonce` and the AAD `protocolId ‖ expiresAt`.
/// Encryption reads `plaintext` and writes only ciphertext and tag into `out`.
fn seal_into(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    protocol_id: u32,
    expires_at: u32,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, IssueError> {
    if plaintext.len() > SCRATCH_LEN {
        return Err(IssueError::SealedTooLarge);
    }
    let sealed_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(IssueError::SealedTooLarge)?;
    let (sealed, _) = out
        .split_at_mut_checked(sealed_len)
        .ok_or(IssueError::BufferTooSmall)?;
    let (body, tag_dst) = sealed
        .split_at_mut_checked(plaintext.len())
        .ok_or(IssueError::BufferTooSmall)?;
    let buffer = InOutBuf::new(plaintext, body).map_err(|_| IssueError::BufferTooSmall)?;
    let aad = token_aad(protocol_id, expires_at);
    let tag = wire::aead_seal(key, nonce, &aad, buffer).map_err(|_| IssueError::SealRefused)?;
    Writer::new(tag_dst)
        .write_bytes(&tag)
        .map_err(|_| IssueError::BufferTooSmall)?;
    Ok(sealed_len)
}

/// Seals a token plaintext with every value explicit (C4; driven by the C8 `token` `seal`
/// records) and returns the sealed length, plaintext + 16. The plaintext is judged only on
/// its length: at most 1008 bytes, because a sealed token over 1024 bytes cannot travel in
/// a ConnectRequest. Its content is not decoded, so a vector can seal a malformed
/// plaintext for `open` to refuse.
///
/// # Errors
/// [`IssueError::SealedTooLarge`] for a plaintext over 1008 bytes, then
/// [`IssueError::BufferTooSmall`]; `out` is then unchanged.
pub fn seal_token(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    protocol_id: u32,
    expires_at: u32,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, IssueError> {
    seal_into(key, nonce, protocol_id, expires_at, plaintext, out)
}

/// A token plaintext's fields, for sealing without the plaintext ever reaching a caller's
/// buffer ([`seal_token_fields`]).
#[derive(Clone, Copy, Debug)]
pub struct TokenFields<'a> {
    /// The client ID.
    pub client_id: u32,
    /// The one address, 1..=256 opaque bytes.
    pub address: &'a [u8],
    /// The client → server key.
    pub c2s_key: &'a Key,
    /// The server → client key.
    pub s2c_key: &'a Key,
    /// userData, at most 256 bytes.
    pub user_data: &'a [u8],
}

impl TokenFields<'_> {
    /// Encodes the plaintext (n = 1) into `scratch` and returns it.
    fn encode_into<'s>(&self, scratch: &'s mut TokenScratch) -> Result<&'s [u8], IssueError> {
        if self.address.is_empty() || self.address.len() > MAX_ADDRESS_LEN {
            return Err(IssueError::AddressLength);
        }
        if self.user_data.len() > MAX_USER_DATA_LEN {
            return Err(IssueError::UserDataTooLong);
        }
        // With both lengths checked the plaintext is at most 585 bytes, so no write below
        // can overflow the 1008-byte scratch; were one to, the plaintext would exceed
        // 1008 bytes and the sealed token 1024, which is what each error then says.
        let mut w = Writer::new(&mut scratch.buf);
        w.write_u32(self.client_id)
            .map_err(|_| IssueError::SealedTooLarge)?;
        w.write_var_u32(ADDRESS_COUNT)
            .map_err(|_| IssueError::SealedTooLarge)?;
        w.write_var_bytes(self.address, MAX_ADDRESS_LEN_U32)
            .map_err(|e| match e {
                CodecError::OverMaximum => IssueError::AddressLength,
                _ => IssueError::SealedTooLarge,
            })?;
        w.write_bytes(self.c2s_key.as_bytes())
            .map_err(|_| IssueError::SealedTooLarge)?;
        w.write_bytes(self.s2c_key.as_bytes())
            .map_err(|_| IssueError::SealedTooLarge)?;
        w.write_var_bytes(self.user_data, MAX_USER_DATA_LEN_U32)
            .map_err(|e| match e {
                CodecError::OverMaximum => IssueError::UserDataTooLong,
                _ => IssueError::SealedTooLarge,
            })?;
        let written = w.into_written().map_err(|_| IssueError::SealedTooLarge)?;
        Ok(written)
    }

    /// The sealed length these fields give: the plaintext plus the tag.
    fn sealed_len(&self) -> Result<usize, IssueError> {
        let mut scratch = TokenScratch::new();
        let plaintext_len = self.encode_into(&mut scratch)?.len();
        plaintext_len
            .checked_add(TAG_LEN)
            .ok_or(IssueError::SealedTooLarge)
    }
}

/// Encodes `fields` as a token plaintext (n = 1) into `scratch` and returns it (test only:
/// the C9 `0x08` re-encoding check, SPEC §4.10). It is the issuer's own encoder, the one
/// [`seal_token_fields`] and [`issue`] seal from; a canonical plaintext decoded by
/// [`decode_token_plaintext`] re-encodes to itself.
///
/// # Errors
/// [`IssueError::AddressLength`] or [`IssueError::UserDataTooLong`], as for
/// [`seal_token_fields`].
#[cfg(any(test, feature = "test-hooks"))]
pub fn encode_token_plaintext<'s>(
    fields: &TokenFields<'_>,
    scratch: &'s mut TokenScratch,
) -> Result<&'s [u8], IssueError> {
    fields.encode_into(scratch)
}

/// Encodes `fields` as a token plaintext (n = 1) in a netcore-owned scratch, wiped on
/// return, and seals it from there straight into `out`, returning the sealed length. Used
/// by [`issue`], and by harnesses that seal a token from explicit fields (C9 `0x0E`).
///
/// # Errors
/// [`IssueError::AddressLength`], [`IssueError::UserDataTooLong`], then
/// [`IssueError::BufferTooSmall`]; `out` is then unchanged.
pub fn seal_token_fields(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    protocol_id: u32,
    expires_at: u32,
    fields: &TokenFields<'_>,
    out: &mut [u8],
) -> Result<usize, IssueError> {
    let mut scratch = TokenScratch::new();
    let plaintext = fields.encode_into(&mut scratch)?;
    seal_into(key, nonce, protocol_id, expires_at, plaintext, out)
}

/// What [`ClientToken::new`] assembles a client token from.
#[derive(Debug)]
pub struct ClientTokenParts<'a> {
    /// The protocolId the token was sealed for.
    pub protocol_id: u32,
    /// The client ID.
    pub client_id: u32,
    /// The expiry, in Unix seconds.
    pub expires_at: u32,
    /// The token nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The sealed token, 88..=1024 bytes.
    pub sealed: &'a [u8],
    /// The one address, 1..=256 opaque bytes.
    pub address: &'a [u8],
    /// The client → server key, moved in.
    pub c2s_key: Key,
    /// The server → client key, moved in.
    pub s2c_key: Key,
}

/// Everything a client holds for one connection attempt (PROTOCOL §Connect token › Client
/// token): the ConnectRequest's cleartext fields and sealed token, the address, and both
/// traffic keys, which it owns and wipes on drop.
///
/// It is move-only (no `Clone`): the connection attempt that uses it consumes it, so it
/// cannot start a second attempt (PROTOCOL §Handshake: a client never reuses a sealed
/// token).
pub struct ClientToken {
    protocol_id: u32,
    client_id: u32,
    expires_at: u32,
    nonce: [u8; NONCE_LEN],
    sealed: Box<[u8]>,
    address: Box<[u8]>,
    c2s_key: Key,
    s2c_key: Key,
}

impl ClientToken {
    /// A client token from its parts.
    ///
    /// # Errors
    /// [`ClientTokenError::SealedTokenLength`] for a sealed token outside 88..=1024
    /// bytes, then [`ClientTokenError::AddressLength`] for an address outside 1..=256.
    pub fn new(parts: ClientTokenParts<'_>) -> Result<Self, ClientTokenError> {
        check_len(parts.sealed.len(), SEALED_TOKEN_MIN, SEALED_TOKEN_MAX)
            .map_err(|_| ClientTokenError::SealedTokenLength)?;
        check_len(parts.address.len(), 1, MAX_ADDRESS_LEN)
            .map_err(|_| ClientTokenError::AddressLength)?;
        Ok(Self {
            protocol_id: parts.protocol_id,
            client_id: parts.client_id,
            expires_at: parts.expires_at,
            nonce: parts.nonce,
            sealed: Box::from(parts.sealed),
            address: Box::from(parts.address),
            c2s_key: parts.c2s_key,
            s2c_key: parts.s2c_key,
        })
    }

    /// Decodes a client token for a decoder implementing `protocol_id` only. The
    /// protocolId is checked first.
    ///
    /// # Errors
    /// [`TokenError::UnsupportedProtocol`]; [`TokenError::AddressCount`] for n ≠ 1;
    /// [`TokenError::Codec`] for the codec's failures and the length bounds (sealed token
    /// 88..=1024, address 1..=256).
    pub fn decode(bytes: &[u8], protocol_id: u32) -> Result<Self, TokenError> {
        let mut r = Reader::new(bytes);
        if r.read_u32()? != protocol_id {
            return Err(TokenError::UnsupportedProtocol);
        }
        let client_id = r.read_u32()?;
        let expires_at = r.read_u32()?;
        let nonce = r.read_array::<NONCE_LEN>()?;
        let sealed = r.read_var_bytes(SEALED_TOKEN_MAX_U32)?;
        check_len(sealed.len(), SEALED_TOKEN_MIN, SEALED_TOKEN_MAX)?;
        if r.read_var_u32()? != ADDRESS_COUNT {
            return Err(TokenError::AddressCount);
        }
        let address = r.read_var_bytes(MAX_ADDRESS_LEN_U32)?;
        check_len(address.len(), 1, MAX_ADDRESS_LEN)?;
        let c2s_key = read_key(&mut r)?;
        let s2c_key = read_key(&mut r)?;
        r.finish()?;
        Ok(Self {
            protocol_id,
            client_id,
            expires_at,
            nonce,
            sealed: Box::from(sealed),
            address: Box::from(address),
            c2s_key,
            s2c_key,
        })
    }

    /// The encoded length: 180..=1373 bytes, by the bounds every value holds.
    #[must_use]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "sealed ≤ 1024 and address ≤ 256 bytes (type invariant): the sum is at most 1373"
    )]
    pub fn encoded_len(&self) -> usize {
        CLIENT_TOKEN_FIXED
            + wire::bounded_var_bytes_len(self.sealed.len())
            + wire::bounded_var_bytes_len(self.address.len())
    }

    /// Writes the client token (PROTOCOL §Connect token layout, n = 1) at the start of
    /// `out` and returns its length. The encoding carries both keys: deliver it only over
    /// an authenticated, encrypted channel.
    ///
    /// # Errors
    /// [`BufferTooSmall`] when `out` is shorter than [`ClientToken::encoded_len`]; `out` is
    /// then unchanged. Nothing else can fail: every field is within its bound by
    /// construction.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
        let (dst, _) = out
            .split_at_mut_checked(self.encoded_len())
            .ok_or(BufferTooSmall)?;
        // `dst` is exactly the encoded length and every field is within the maximum its
        // write checks, so a write can fail only by running out of `dst`.
        self.write_fields(&mut Writer::new(dst))
            .map_err(|_| BufferTooSmall)
    }

    /// Writes every field, in the PROTOCOL §Connect token order, and returns the length.
    fn write_fields(&self, w: &mut Writer<'_>) -> Result<usize, CodecError> {
        w.write_u32(self.protocol_id)?;
        w.write_u32(self.client_id)?;
        w.write_u32(self.expires_at)?;
        w.write_bytes(&self.nonce)?;
        w.write_var_bytes(&self.sealed, SEALED_TOKEN_MAX_U32)?;
        w.write_var_u32(ADDRESS_COUNT)?;
        w.write_var_bytes(&self.address, MAX_ADDRESS_LEN_U32)?;
        w.write_bytes(self.c2s_key.as_bytes())?;
        w.write_bytes(self.s2c_key.as_bytes())?;
        Ok(w.len())
    }

    /// The ConnectRequest this token sends (PROTOCOL §Handshake step 1). Infallible: the
    /// sealed token's 88..=1024 bound was checked when this token was built.
    #[must_use]
    pub const fn connect_request(&self) -> ConnectRequest<'_> {
        ConnectRequest::from_valid_parts(
            self.protocol_id,
            self.expires_at,
            self.nonce,
            &self.sealed,
        )
    }

    /// The protocolId.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The client ID.
    #[must_use]
    pub const fn client_id(&self) -> u32 {
        self.client_id
    }

    /// The expiry, in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> u32 {
        self.expires_at
    }

    /// The token nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The sealed token, 88..=1024 bytes.
    #[must_use]
    pub fn sealed_token(&self) -> &[u8] {
        &self.sealed
    }

    /// The token's one address. The client never derives its server's socket address from
    /// it (PROTOCOL §Connect token).
    #[must_use]
    pub fn address(&self) -> &[u8] {
        &self.address
    }

    /// The client → server key.
    #[must_use]
    pub const fn c2s_key(&self) -> &Key {
        &self.c2s_key
    }

    /// The server → client key.
    #[must_use]
    pub const fn s2c_key(&self) -> &Key {
        &self.s2c_key
    }
}

impl fmt::Debug for ClientToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientToken")
            .field("protocol_id", &self.protocol_id)
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .field("sealed_len", &self.sealed.len())
            .field("address_len", &self.address.len())
            .finish_non_exhaustive()
    }
}

/// A length bound, `min..=max`: [`CodecError::OverMaximum`] above, `OutOfRange` below.
const fn check_len(len: usize, min: usize, max: usize) -> Result<(), CodecError> {
    if len > max {
        Err(CodecError::OverMaximum)
    } else if len < min {
        Err(CodecError::OutOfRange)
    } else {
        Ok(())
    }
}

/// Reads a 32-byte key straight from the input into a [`Key`].
fn read_key(r: &mut Reader<'_>) -> Result<Key, TokenError> {
    let bytes: &[u8; KEY_LEN] = r
        .read_bytes(KEY_LEN)?
        .try_into()
        .map_err(|_| CodecError::Truncated)?;
    Ok(Key::from_array_ref(bytes))
}

/// The length of `issue()`'s one draw: the nonce, then the client → server key, then the
/// server → client key.
const ISSUE_DRAW_LEN: usize = NONCE_LEN + KEY_LEN + KEY_LEN;

/// `issue()`'s draw buffer, wiped on drop: it holds both traffic keys until they are
/// copied into their [`Key`]s.
struct IssueDraw([u8; ISSUE_DRAW_LEN]);

impl Drop for IssueDraw {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The issuer's request: everything about a token except its keys and nonce, which
/// [`issue`] draws.
#[derive(Clone, Copy, Debug)]
pub struct IssueParams<'a> {
    /// The protocolId the token is for.
    pub protocol_id: u32,
    /// The client ID.
    pub client_id: u32,
    /// The expiry, in Unix seconds.
    pub expires_at: u32,
    /// The server's configured public address, 1..=256 opaque bytes. The issuer refuses
    /// an address its server registry holds more than once before calling this (PROTOCOL
    /// §Handshake); the registry is not this module's.
    pub address: &'a [u8],
    /// userData, at most 256 bytes.
    pub user_data: &'a [u8],
}

/// Issues a token (PROTOCOL §Connect token): draws the nonce and both keys from `entropy`
/// in one 76-byte draw, seals the plaintext under `token_key`, and returns the
/// [`ClientToken`]. `max_ttl` is in milliseconds; the lifetime is `expiresAt` × 1000 −
/// `now`.
///
/// **Draw layout** (76 bytes, one `fill`): bytes 0..12 are the nonce, 12..44 the client →
/// server key, 44..76 the server → client key. The draw lands in a stack buffer that is
/// wiped once the keys are built.
///
/// Every other refusal is judged before the draw, and the draw is the only call to
/// `entropy`, so a refused issue, the entropy refusal included, consumes nothing (C2).
///
/// # Errors
/// [`IssueError::AddressLength`], [`IssueError::UserDataTooLong`],
/// [`IssueError::AlreadyExpired`], [`IssueError::LifetimeTooLong`], then
/// [`IssueError::Entropy`].
pub fn issue<E: Entropy + ?Sized>(
    entropy: &mut E,
    token_key: &Key,
    params: &IssueParams<'_>,
    now: UnixMs,
    max_ttl: u32,
) -> Result<ClientToken, IssueError> {
    // The checks below use placeholder keys of the right length only to size the
    // plaintext; no secret exists yet.
    let placeholder = Key::from_bytes([0; KEY_LEN]);
    let sealed_len = TokenFields {
        client_id: params.client_id,
        address: params.address,
        c2s_key: &placeholder,
        s2c_key: &placeholder,
        user_data: params.user_data,
    }
    .sealed_len()?;
    match expiry_ms(params.expires_at).checked_sub(now.as_millis()) {
        None | Some(0) => return Err(IssueError::AlreadyExpired),
        Some(lifetime) if lifetime > u64::from(max_ttl) => {
            return Err(IssueError::LifetimeTooLong);
        }
        Some(_) => {}
    }
    if sealed_len > SEALED_TOKEN_MAX {
        return Err(IssueError::SealedTooLarge);
    }

    let mut draw = IssueDraw([0; ISSUE_DRAW_LEN]);
    entropy.fill(&mut draw.0)?;
    let mut nonce = [0u8; NONCE_LEN];
    let mut c2s_key = Key::zeroed();
    let mut s2c_key = Key::zeroed();
    // The destination chain is exactly ISSUE_DRAW_LEN bytes long (its definition), so the
    // zip copies every drawn byte and leaves no destination byte unwritten.
    for (dst, src) in nonce
        .iter_mut()
        .chain(c2s_key.bytes_mut().iter_mut())
        .chain(s2c_key.bytes_mut().iter_mut())
        .zip(draw.0.iter())
    {
        *dst = *src;
    }
    drop(draw);

    let mut sealed = vec![0u8; sealed_len].into_boxed_slice();
    let written = seal_token_fields(
        token_key,
        &nonce,
        params.protocol_id,
        params.expires_at,
        &TokenFields {
            client_id: params.client_id,
            address: params.address,
            c2s_key: &c2s_key,
            s2c_key: &s2c_key,
            user_data: params.user_data,
        },
        &mut sealed,
    )?;
    if written != sealed.len() {
        return Err(IssueError::BufferTooSmall);
    }
    Ok(ClientToken {
        protocol_id: params.protocol_id,
        client_id: params.client_id,
        expires_at: params.expires_at,
        nonce,
        sealed,
        address: Box::from(params.address),
        c2s_key,
        s2c_key,
    })
}

#[cfg(test)]
mod tests;
