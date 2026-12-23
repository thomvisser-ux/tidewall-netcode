//! Wire v1: packet types, the sealed header, sealing and opening, and the ConnectRequest
//! (CONTRACTS.md C3; PROTOCOL §Datagram layer). Owned by WP3. Security-class.
//!
//! **Sealed packets.** `u8 type | u64 counter | ciphertext | 16-byte tag`, under
//! ChaCha20-Poly1305 (RFC 8439, the audited `chacha20poly1305` crate; nothing here is
//! hand-rolled). The nonce is `00000000 ‖ u64le counter` and the AAD is
//! `u32le protocolId ‖ u8 type`, so a packet cannot be re-typed or moved to another
//! protocol without failing authentication. Neither names a direction: the two directions
//! are separated only by their independent keys (PROTOCOL §Keys, nonces and counters).
//!
//! **Counters.** Valid counters are [0, 2⁵³). [`read_sealed_header`] refuses a larger one
//! before any AEAD work, and [`seal_packet`] refuses to seal one, so a sender closes rather
//! than reuse a nonce (the connection layer, C7, turns that refusal into a close).
//!
//! **In place.** [`seal_packet`] encrypts the plaintext where the caller wrote it
//! (`out[9..]`) and [`open_packet_in_place`] decrypts where the datagram arrived, so no
//! packet is copied. Opening authenticates before it decrypts: a refused datagram is left
//! byte for byte as it was.
//!
//! **Key memory** (C2). [`Key`] owns its 32 bytes and wipes them on drop. The AEAD
//! instance built from it per call holds a copy, and each seal or open builds from that a
//! ChaCha20 state, a Poly1305 state (its one-time key) and a buffered keystream block. All
//! of them are wiped when they drop, through the dependencies' `zeroize` features:
//! `chacha20poly1305/zeroize` (the key and the ChaCha20 state), and `poly1305/zeroize` and
//! `cipher/zeroize` (the Poly1305 state and the leftover keystream block), which
//! netcore-proto turns on directly because chacha20poly1305 does not forward them
//! (CONTRACTS.md erratum C-E1). As C2 says, copies that moves leave behind are outside the
//! guarantee and wiped only best-effort: the crate passes its internal cipher by value, and
//! Poly1305's `finalize` moves its state.

use core::fmt;
use core::ops::Range;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use netcore_base::ErrorCode;
use netcore_base::codec::{CodecError, Reader, Writer};
use zeroize::ZeroizeOnDrop;

use crate::keys::Wiped;
use crate::{Entropy, EntropyError};

pub mod v2;

/// Wire v1 under its contract path (docs/m2/CONTRACTS.md C3v2: `wire::v1` beside `wire::v2`).
/// v1's items stay at the top of [`crate::wire`], where M1's contracts name them; this module
/// adds a path and changes nothing.
pub mod v1 {
    pub use super::{
        BufferTooSmall, COUNTER_LIMIT, ConnectRequest, HEADER_LEN, KEY_LEN, Key, MAX_DATAGRAM,
        MAX_PLAINTEXT, NONCE_LEN, PacketType, SEALED_OVERHEAD, SEALED_TOKEN_MAX, SEALED_TOKEN_MIN,
        SealedHeader, SealedType, TAG_LEN, WireError, open_packet_in_place, read_sealed_header,
        seal_packet,
    };
}

/// The largest datagram a sender may send and a receiver accepts (PROTOCOL §Sizes).
pub const MAX_DATAGRAM: usize = 1200;
/// The sealed header: the type byte and the u64 counter.
pub const HEADER_LEN: usize = 9;
/// The Poly1305 tag.
pub const TAG_LEN: usize = 16;
/// A sealed packet's overhead, and so the smallest sealed datagram: header plus tag.
pub const SEALED_OVERHEAD: usize = 25;
/// The largest sealed plaintext: `MAX_DATAGRAM` less the overhead.
pub const MAX_PLAINTEXT: usize = 1175;
pub use crate::types::COUNTER_LIMIT;
/// A ChaCha20-Poly1305 key.
pub const KEY_LEN: usize = 32;
/// A ChaCha20-Poly1305 nonce, and the ConnectRequest's token nonce.
pub const NONCE_LEN: usize = 12;
/// The smallest sealed token a ConnectRequest carries: the smallest valid token plaintext
/// (72 bytes) plus the tag.
pub const SEALED_TOKEN_MIN: usize = 88;
/// The largest sealed token (PROTOCOL §Packets; the issuer limit).
pub const SEALED_TOKEN_MAX: usize = 1024;
/// [`SEALED_TOKEN_MAX`] as the codec's length bound.
const SEALED_TOKEN_MAX_U32: u32 = 1024;
/// The fixed part of a ConnectRequest: type, protocolId, expiresAt and nonce.
const CONNECT_REQUEST_FIXED: usize = 21;

/// A wire v1 failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A datagram under the minimum sealed size (25 bytes).
    TooShort,
    /// A datagram over `MAX_DATAGRAM` (1200 bytes): on receive, or a seal whose plaintext
    /// would make one.
    TooLong,
    /// A counter at or above 2⁵³: unacceptable on receive, and refused by `seal_packet`.
    CounterTooLarge,
    /// The caller's buffer lacks room for the header, plaintext or tag.
    BufferTooSmall,
    /// The AEAD refused the datagram.
    AuthenticationFailed,
    /// A ConnectRequest field failed to decode.
    Codec(CodecError),
    /// The AEAD refused to seal: its input exceeds the cipher's limit. No input this module
    /// accepts reaches it; the variant keeps that refusal typed.
    SealRefused,
}

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::TooShort => 0x1200,
            Self::TooLong => 0x1201,
            Self::CounterTooLarge => 0x1202,
            Self::BufferTooSmall => 0x1203,
            Self::AuthenticationFailed => 0x1204,
            Self::Codec(_) => 0x1205,
            Self::SealRefused => 0x1206,
        }
    }
}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("datagram under 25 bytes"),
            Self::TooLong => f.write_str("datagram over 1200 bytes"),
            Self::CounterTooLarge => f.write_str("counter at or above 2^53"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::Codec(e) => write!(f, "connect request: {e}"),
            Self::SealRefused => f.write_str("the AEAD refused to seal"),
        }
    }
}

/// A caller's buffer cannot hold an encoding: the only failure of an encoder whose input
/// is valid by construction ([`ConnectRequest::encode`], `ClientToken::encode`). It is
/// the caller's sizing fault, never a judgement of received bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

impl ErrorCode for BufferTooSmall {
    fn code(&self) -> u16 {
        0x1207
    }
}

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("output buffer too small for the encoding")
    }
}

impl core::error::Error for BufferTooSmall {}

impl From<BufferTooSmall> for WireError {
    fn from(_: BufferTooSmall) -> Self {
        Self::BufferTooSmall
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}

/// A 32-byte ChaCha20-Poly1305 key: the token key, or a per-direction traffic key.
///
/// It owns its bytes and wipes them on drop (C2). A clone is a second owner that wipes its
/// own copy. `Debug` never prints the bytes, and there is no equality, so no key is
/// compared in variable time.
pub struct Key(Wiped<[u8; KEY_LEN]>);

impl Clone for Key {
    fn clone(&self) -> Self {
        Self::from_bytes(self.0.0)
    }
}

impl Key {
    /// A key holding these bytes. The array passed in is moved; a copy the move leaves
    /// behind in the caller's frame is the caller's (C2).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Wiped(bytes))
    }

    /// A key copied from `bytes`, which the caller still owns.
    #[must_use]
    pub fn from_array_ref(bytes: &[u8; KEY_LEN]) -> Self {
        let mut key = Self::zeroed();
        key.0.0.copy_from_slice(bytes);
        key
    }

    /// A uniformly random key drawn from `entropy`, written straight into the key's own
    /// array.
    ///
    /// # Errors
    /// The source's [`EntropyError`]; nothing is drawn.
    pub fn generate<E: Entropy + ?Sized>(entropy: &mut E) -> Result<Self, EntropyError> {
        let mut key = Self::zeroed();
        entropy.fill(&mut key.0.0)?;
        Ok(key)
    }

    /// An all-zero key, to be filled in place (crate only).
    pub(crate) const fn zeroed() -> Self {
        Self(Wiped([0; KEY_LEN]))
    }

    /// The key bytes, mutably, for filling in place (crate only).
    pub(crate) const fn bytes_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0.0
    }

    /// The key bytes, borrowed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }

    /// The AEAD keyed with this key. It borrows the bytes through a reference cast, with no
    /// intermediate copy. The instance's own copy of the key, and the ChaCha20 state,
    /// Poly1305 state and keystream block each seal or open derives from it, are wiped when
    /// they drop (the dependency `zeroize` features, erratum C-E1); copies left behind by
    /// the crate's internal moves are best-effort (C2).
    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(<&chacha20poly1305::Key>::from(&self.0.0))
    }
}

impl ZeroizeOnDrop for Key {}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Seals `buffer` in place with ChaCha20-Poly1305 and returns the tag. The buffer is either
/// one in-place slice or an input and an equal-length output (`InOutBuf`).
pub(crate) fn aead_seal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: InOutBuf<'_, '_, u8>,
) -> Result<[u8; TAG_LEN], chacha20poly1305::Error> {
    let tag = key.cipher().encrypt_inout_detached(
        <&chacha20poly1305::Nonce>::from(nonce),
        aad,
        buffer,
    )?;
    Ok(tag.into())
}

/// Authenticates `buffer` against `tag` and, only if it authenticates, decrypts it in
/// place. A refusal leaves `buffer` unchanged (the crate verifies before it decrypts).
pub(crate) fn aead_open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), chacha20poly1305::Error> {
    key.cipher().decrypt_inout_detached(
        <&chacha20poly1305::Nonce>::from(nonce),
        aad,
        buffer.into(),
        <&chacha20poly1305::Tag>::from(tag),
    )
}

/// The packet nonce: four zero bytes, then the counter as u64 little-endian.
const fn packet_nonce(counter: u64) -> [u8; NONCE_LEN] {
    let [c0, c1, c2, c3, c4, c5, c6, c7] = counter.to_le_bytes();
    [0, 0, 0, 0, c0, c1, c2, c3, c4, c5, c6, c7]
}

/// The packet AAD: protocolId as u32 little-endian, then the type byte.
const fn packet_aad(protocol_id: u32, type_byte: u8) -> [u8; 5] {
    let [p0, p1, p2, p3] = protocol_id.to_le_bytes();
    [p0, p1, p2, p3, type_byte]
}

/// A wire v1 packet type: byte 0 of every datagram. Bytes 5–255 have no variant; the state
/// gate ignores them (PROTOCOL §Receive processing rule 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// The client's plaintext request carrying a sealed token.
    ConnectRequest = 0,
    /// The server's challenge.
    Challenge = 1,
    /// The client's echo of the challenge.
    ChallengeResponse = 2,
    /// Reliability-layer traffic.
    Data = 3,
    /// Closes the connection.
    Disconnect = 4,
}

impl PacketType {
    /// The type named by byte 0, or `None` for a reserved byte (5–255).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::ConnectRequest),
            1 => Some(Self::Challenge),
            2 => Some(Self::ChallengeResponse),
            3 => Some(Self::Data),
            4 => Some(Self::Disconnect),
            _ => None,
        }
    }

    /// The type's byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// The sealed type this is, or `None` for `ConnectRequest`, which is never sealed.
    #[must_use]
    pub const fn sealed(self) -> Option<SealedType> {
        match self {
            Self::ConnectRequest => None,
            Self::Challenge => Some(SealedType::Challenge),
            Self::ChallengeResponse => Some(SealedType::ChallengeResponse),
            Self::Data => Some(SealedType::Data),
            Self::Disconnect => Some(SealedType::Disconnect),
        }
    }
}

/// A [`PacketType`] that is sealed (1–4), the only types [`seal_packet`] takes, so a
/// sealed ConnectRequest is unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealedType {
    /// Type 1.
    Challenge = 1,
    /// Type 2.
    ChallengeResponse = 2,
    /// Type 3.
    Data = 3,
    /// Type 4.
    Disconnect = 4,
}

impl SealedType {
    /// The type's byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// The same type as a [`PacketType`].
    #[must_use]
    pub const fn packet_type(self) -> PacketType {
        match self {
            Self::Challenge => PacketType::Challenge,
            Self::ChallengeResponse => PacketType::ChallengeResponse,
            Self::Data => PacketType::Data,
            Self::Disconnect => PacketType::Disconnect,
        }
    }
}

impl From<SealedType> for PacketType {
    fn from(t: SealedType) -> Self {
        t.packet_type()
    }
}

/// A sealed datagram's header, as [`read_sealed_header`] accepted it: a size in
/// [25, 1200] and a counter below 2⁵³. The type byte is raw and unjudged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SealedHeader {
    type_byte: u8,
    counter: u64,
}

impl SealedHeader {
    /// Byte 0, raw: the state gate judges it, including 0 and 5–255.
    #[must_use]
    pub const fn type_byte(&self) -> u8 {
        self.type_byte
    }

    /// Byte 0 as a [`PacketType`], or `None` for a reserved byte.
    #[must_use]
    pub const fn packet_type(&self) -> Option<PacketType> {
        PacketType::from_byte(self.type_byte)
    }

    /// The counter, below 2⁵³.
    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }
}

/// Reads a sealed datagram's type byte and counter (PROTOCOL §Receive processing rule 3,
/// plus rule 1's upper bound), before the replay check and the AEAD.
///
/// # Errors
/// [`WireError::TooShort`] under 25 bytes, [`WireError::TooLong`] over 1200, and
/// [`WireError::CounterTooLarge`] for a counter ≥ 2⁵³, judged in that order.
pub fn read_sealed_header(datagram: &[u8]) -> Result<SealedHeader, WireError> {
    if datagram.len() < SEALED_OVERHEAD {
        return Err(WireError::TooShort);
    }
    if datagram.len() > MAX_DATAGRAM {
        return Err(WireError::TooLong);
    }
    let mut r = Reader::new(datagram);
    let type_byte = r.read_u8()?;
    let counter = r.read_u64()?;
    if counter >= COUNTER_LIMIT {
        return Err(WireError::CounterTooLarge);
    }
    Ok(SealedHeader { type_byte, counter })
}

/// Seals a packet in place and returns the datagram's length.
///
/// The caller has written the plaintext at `out[9..9 + plaintext_len]`; `out` also needs
/// the 16 bytes after it for the tag. On success `out[..len]` is the datagram: type,
/// counter, ciphertext, tag.
///
/// # Errors
/// [`WireError::CounterTooLarge`] for a counter ≥ 2⁵³ (the sender must close instead),
/// [`WireError::TooLong`] for a plaintext over 1175 bytes, and
/// [`WireError::BufferTooSmall`] when `out` cannot hold the datagram, judged in that
/// order. On any error `out` is unchanged.
pub fn seal_packet(
    packet_type: SealedType,
    protocol_id: u32,
    counter: u64,
    key: &Key,
    out: &mut [u8],
    plaintext_len: usize,
) -> Result<usize, WireError> {
    if counter >= COUNTER_LIMIT {
        return Err(WireError::CounterTooLarge);
    }
    if plaintext_len > MAX_PLAINTEXT {
        return Err(WireError::TooLong);
    }
    seal_any(
        packet_type.to_byte(),
        protocol_id,
        counter,
        key,
        out,
        plaintext_len,
    )
}

/// The sealing mechanism with no policy: any type byte, any u64 counter, any length the
/// buffer holds. [`seal_packet`] applies the policy; the test hook exposes this directly.
fn seal_any(
    type_byte: u8,
    protocol_id: u32,
    counter: u64,
    key: &Key,
    out: &mut [u8],
    plaintext_len: usize,
) -> Result<usize, WireError> {
    let datagram_len = plaintext_len
        .checked_add(SEALED_OVERHEAD)
        .ok_or(WireError::BufferTooSmall)?;
    let (datagram, _) = out
        .split_at_mut_checked(datagram_len)
        .ok_or(WireError::BufferTooSmall)?;
    let (header, sealed) = datagram
        .split_at_mut_checked(HEADER_LEN)
        .ok_or(WireError::BufferTooSmall)?;
    let (body, tag_dst) = sealed
        .split_at_mut_checked(plaintext_len)
        .ok_or(WireError::BufferTooSmall)?;
    // The AEAD runs first: it refuses before it writes, so an error leaves `out` unchanged.
    let tag = aead_seal(
        key,
        &packet_nonce(counter),
        &packet_aad(protocol_id, type_byte),
        body.into(),
    )
    .map_err(|_| WireError::SealRefused)?;
    let mut w = Writer::new(header);
    w.write_u8(type_byte)?;
    w.write_u64(counter)?;
    Writer::new(tag_dst).write_bytes(&tag)?;
    Ok(datagram_len)
}

/// Authenticates and decrypts a sealed datagram in place, returning the plaintext's range
/// within `datagram`.
///
/// It re-reads the header ([`read_sealed_header`]), so it refuses what that refuses. The
/// AAD uses the raw type byte, whatever it is: judging the type is the state gate's job,
/// before this call. The replay check also belongs before this call, and the commit after.
///
/// # Errors
/// [`read_sealed_header`]'s errors, then [`WireError::AuthenticationFailed`]. On any error
/// `datagram` is unchanged.
pub fn open_packet_in_place(
    datagram: &mut [u8],
    protocol_id: u32,
    key: &Key,
) -> Result<Range<usize>, WireError> {
    let header = read_sealed_header(datagram)?;
    let body_end = datagram
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(WireError::TooShort)?;
    let (head_and_body, tag) = datagram
        .split_at_mut_checked(body_end)
        .ok_or(WireError::TooShort)?;
    let (_, body) = head_and_body
        .split_at_mut_checked(HEADER_LEN)
        .ok_or(WireError::TooShort)?;
    let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| WireError::TooShort)?;
    aead_open(
        key,
        &packet_nonce(header.counter),
        &packet_aad(protocol_id, header.type_byte),
        body,
        tag,
    )
    .map_err(|_| WireError::AuthenticationFailed)?;
    Ok(HEADER_LEN..body_end)
}

/// A ConnectRequest: `u8 0 | u32 protocolId | u32 expiresAt | 12-byte nonce |
/// varBytes sealedToken (88..=1024)`, borrowing the sealed token from the datagram.
///
/// Every value of this type holds a sealed token of 88..=1024 bytes: [`ConnectRequest::new`]
/// and [`ConnectRequest::decode`] are its only constructors, and both check it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRequest<'a> {
    protocol_id: u32,
    expires_at: u32,
    nonce: [u8; NONCE_LEN],
    sealed_token: &'a [u8],
}

impl<'a> ConnectRequest<'a> {
    /// A request from its fields.
    ///
    /// # Errors
    /// [`WireError::Codec`] with [`CodecError::OutOfRange`] for a sealed token under 88
    /// bytes, or [`CodecError::OverMaximum`] over 1024.
    pub const fn new(
        protocol_id: u32,
        expires_at: u32,
        nonce: [u8; NONCE_LEN],
        sealed_token: &'a [u8],
    ) -> Result<Self, WireError> {
        if let Err(e) = check_sealed_token_len(sealed_token.len()) {
            return Err(WireError::Codec(e));
        }
        Ok(Self::from_valid_parts(
            protocol_id,
            expires_at,
            nonce,
            sealed_token,
        ))
    }

    /// A request from fields whose sealed token the caller's own type invariant already
    /// holds to 88..=1024 bytes (crate only: `ClientToken`). Every public constructor
    /// checks that bound instead.
    pub(crate) const fn from_valid_parts(
        protocol_id: u32,
        expires_at: u32,
        nonce: [u8; NONCE_LEN],
        sealed_token: &'a [u8],
    ) -> Self {
        Self {
            protocol_id,
            expires_at,
            nonce,
            sealed_token,
        }
    }

    /// Decodes a whole datagram as a ConnectRequest (PROTOCOL ConnectRequest step 1).
    ///
    /// # Errors
    /// [`WireError::Codec`]: [`CodecError::OutOfRange`] when byte 0 is not 0 or the sealed
    /// token is under 88 bytes; [`CodecError::OverMaximum`] over 1024;
    /// [`CodecError::Truncated`], [`CodecError::NonCanonicalVarint`] and
    /// [`CodecError::TrailingBytes`] as the codec judges them.
    pub fn decode(datagram: &'a [u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(datagram);
        if r.read_u8()? != PacketType::ConnectRequest.to_byte() {
            return Err(WireError::Codec(CodecError::OutOfRange));
        }
        let protocol_id = r.read_u32()?;
        let expires_at = r.read_u32()?;
        let nonce = r.read_array::<NONCE_LEN>()?;
        let sealed_token = r.read_var_bytes(SEALED_TOKEN_MAX_U32)?;
        check_sealed_token_len(sealed_token.len())?;
        r.finish()?;
        Ok(Self {
            protocol_id,
            expires_at,
            nonce,
            sealed_token,
        })
    }

    /// The encoded length: 110..=1047 bytes, by the sealed-token bound every value holds.
    #[must_use]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the sealed token is at most 1024 bytes (type invariant): the sum is at most 1047"
    )]
    pub const fn encoded_len(&self) -> usize {
        CONNECT_REQUEST_FIXED + bounded_var_bytes_len(self.sealed_token.len())
    }

    /// Writes the request at the start of `out` and returns its length,
    /// [`ConnectRequest::encoded_len`].
    ///
    /// # Errors
    /// [`BufferTooSmall`] when `out` is shorter than that; `out` is then unchanged.
    /// Nothing else can fail: every field is within its bound by construction.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
        let (dst, _) = out
            .split_at_mut_checked(self.encoded_len())
            .ok_or(BufferTooSmall)?;
        // `dst` is exactly the encoded length and the sealed token is within the maximum
        // its write checks, so a write can fail only by running out of `dst`.
        self.write_fields(&mut Writer::new(dst))
            .map_err(|_| BufferTooSmall)
    }

    /// Writes every field, in the PROTOCOL §Packets order, and returns the length.
    fn write_fields(&self, w: &mut Writer<'_>) -> Result<usize, CodecError> {
        w.write_u8(PacketType::ConnectRequest.to_byte())?;
        w.write_u32(self.protocol_id)?;
        w.write_u32(self.expires_at)?;
        w.write_bytes(&self.nonce)?;
        w.write_var_bytes(self.sealed_token, SEALED_TOKEN_MAX_U32)?;
        Ok(w.len())
    }

    /// The protocolId.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The token's expiry, in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> u32 {
        self.expires_at
    }

    /// The token nonce, which also identifies the token (PROTOCOL §Handshake).
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The sealed token: ciphertext then tag, 88..=1024 bytes.
    #[must_use]
    pub const fn sealed_token(&self) -> &'a [u8] {
        self.sealed_token
    }
}

/// The encoded length of a `varBytes` field of `len` bytes, for the bounded fields of this
/// crate's encoders, each at most 1024 bytes by its owner's type invariant: a one-byte
/// length prefix below 128, two bytes from 128 up to 16 383.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "callers pass a length of at most 1024 (a type invariant): the sum is at most 1026"
)]
pub(crate) const fn bounded_var_bytes_len(len: usize) -> usize {
    if len < 0x80 { len + 1 } else { len + 2 }
}

/// A ConnectRequest's sealed-token length bound, 88..=1024.
const fn check_sealed_token_len(len: usize) -> Result<(), CodecError> {
    if len > SEALED_TOKEN_MAX {
        Err(CodecError::OverMaximum)
    } else if len < SEALED_TOKEN_MIN {
        Err(CodecError::OutOfRange)
    } else {
        Ok(())
    }
}

/// Test-only entry points (the netcore-proto `test-hooks` feature, CONTRACTS.md C4): the
/// raw AEAD for the C8 `aead` category, and sealing with any type byte and any u64 counter
/// for the C9 `0x0E` harness choices 3 and 4, which the production [`seal_packet`] refuses.
#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    use super::{Key, NONCE_LEN, TAG_LEN, WireError};

    /// Seals `buffer` in place under (key, nonce, aad) and returns the tag.
    ///
    /// # Errors
    /// [`WireError::SealRefused`] for an input over the cipher's limit.
    pub fn aead_seal_in_place(
        key: &Key,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_LEN], WireError> {
        super::aead_seal(key, nonce, aad, buffer.into()).map_err(|_| WireError::SealRefused)
    }

    /// Opens `buffer` in place against `tag`.
    ///
    /// # Errors
    /// [`WireError::AuthenticationFailed`]; `buffer` is then unchanged.
    pub fn aead_open_in_place(
        key: &Key,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), WireError> {
        super::aead_open(key, nonce, aad, buffer, tag).map_err(|_| WireError::AuthenticationFailed)
    }

    /// Seals as [`super::seal_packet`] does, but with any type byte, any u64 counter and
    /// any plaintext length the buffer holds.
    ///
    /// # Errors
    /// [`WireError::BufferTooSmall`]; `out` is then unchanged.
    pub fn seal_packet_unchecked(
        type_byte: u8,
        protocol_id: u32,
        counter: u64,
        key: &Key,
        out: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, WireError> {
        super::seal_any(type_byte, protocol_id, counter, key, out, plaintext_len)
    }
}

#[cfg(test)]
mod tests;
