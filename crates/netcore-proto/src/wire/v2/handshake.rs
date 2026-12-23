//! The five handshake packets and the Refuse plaintext (PROTOCOL v2 H.3; H.7's decode steps).

use core::num::NonZeroU8;
use core::ops::Range;

use netcore_base::codec::{CodecError, Reader, Writer};

use super::super::{MAX_DATAGRAM, NONCE_LEN, TAG_LEN, aead_open, aead_seal, packet_nonce};
use super::{
    BYTE_CHALLENGE, BYTE_CHALLENGE_RESPONSE, BYTE_CONNECT_REQUEST, BYTE_COOKIE_REPLY, BYTE_REFUSE,
    CID_LEN, COOKIE_LEN, Cid, MAX_BLOB_U32, Profile, RANDOM_LEN, SHARE_LEN, TOKEN_SEALED,
    WireError,
};
use crate::types::Counter;
use crate::wire::{BufferTooSmall, Key};

/// The largest Refuse plaintext: a 1-byte reason and a 5-byte `retryAfterMs`.
pub const MAX_REFUSE_PLAINTEXT: usize = 6;
/// A CookieReply's exact size.
const COOKIE_REPLY_LEN: usize = 54;
/// A Refuse's bytes before its ciphertext.
const REFUSE_HEADER_LEN: usize = 86;

/// The request's 17-byte cookie field: `u8 cookieTag | 16B cookie` (PROTOCOL v2 H.3). Challenge
/// and Refuse echo it unjudged, so a client can compare it with what it sent (H.7: `echo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CookieField {
    /// `cookieTag`: 0 means no cookie.
    pub tag: u8,
    /// The 16 cookie bytes.
    pub mac: [u8; COOKIE_LEN],
}

impl CookieField {
    /// No cookie: tag 0 and zero bytes.
    pub const NONE: Self = Self {
        tag: 0,
        mac: [0; COOKIE_LEN],
    };

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            tag: r.read_u8()?,
            mac: r.read_array()?,
        })
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(self.tag)?;
        w.write_bytes(&self.mac)
    }
}

/// Reads and checks byte 0 against what this decoder reads.
fn read_type(r: &mut Reader<'_>, expected: u8) -> Result<(), WireError> {
    if r.read_u8()? == expected {
        Ok(())
    } else {
        Err(WireError::WrongType)
    }
}

/// Reads a `varBytes blob(1..MAX_BLOB)`.
fn read_blob<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], CodecError> {
    let blob = r.read_var_bytes(MAX_BLOB_U32)?;
    if blob.is_empty() {
        return Err(CodecError::OutOfRange);
    }
    Ok(blob)
}

/// Writes a `varBytes blob(1..MAX_BLOB)`.
fn write_blob(w: &mut Writer<'_>, blob: &[u8]) -> Result<(), WireError> {
    if blob.is_empty() {
        return Err(WireError::Codec(CodecError::OutOfRange));
    }
    w.write_var_bytes(blob, MAX_BLOB_U32)?;
    Ok(())
}

/// A decoded ConnectRequest (PROTOCOL v2 H.3), borrowing the datagram for `th` and the sealed
/// token. Every value passed H.7 steps 1 to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRequestV2<'a> {
    protocol_id: u32,
    key_id: u32,
    expires_at: u32,
    nonce: [u8; NONCE_LEN],
    client_random: [u8; RANDOM_LEN],
    client_share: [u8; SHARE_LEN],
    cookie: CookieField,
    sealed_token: &'a [u8; TOKEN_SEALED],
    datagram: &'a [u8],
}

impl<'a> ConnectRequestV2<'a> {
    /// Decodes a ConnectRequest: H.7 steps 1, 2 and 3, in that order.
    ///
    /// # Errors
    /// [`WireError::RequestSize`] unless exactly `HS` bytes (step 1); [`WireError::WrongType`]
    /// for another byte 0, which the state gate has already routed; [`WireError::Protocol`] for
    /// another `protocolId` (step 2); [`WireError::CookieWithoutTag`] and
    /// [`WireError::NonZeroPadding`] (step 3).
    pub fn decode(
        datagram: &'a [u8],
        profile: Profile,
        expected_protocol_id: u32,
    ) -> Result<Self, WireError> {
        if datagram.len() != profile.handshake_size() {
            return Err(WireError::RequestSize);
        }
        let mut r = Reader::new(datagram);
        read_type(&mut r, BYTE_CONNECT_REQUEST)?;
        let protocol_id = r.read_u32()?;
        if protocol_id != expected_protocol_id {
            return Err(WireError::Protocol);
        }
        let key_id = r.read_u32()?;
        let expires_at = r.read_u32()?;
        let nonce = r.read_array()?;
        let client_random = r.read_array()?;
        let client_share = r.read_array()?;
        let cookie = CookieField::read(&mut r)?;
        if cookie.tag == 0 && cookie.mac != [0; COOKIE_LEN] {
            return Err(WireError::CookieWithoutTag);
        }
        let sealed_token = <&[u8; TOKEN_SEALED]>::try_from(r.read_bytes(TOKEN_SEALED)?)
            .map_err(|_| WireError::Codec(CodecError::Truncated))?;
        if r.read_rest()?.iter().any(|b| *b != 0) {
            return Err(WireError::NonZeroPadding);
        }
        Ok(Self {
            protocol_id,
            key_id,
            expires_at,
            nonce,
            client_random,
            client_share,
            cookie,
            sealed_token,
            datagram,
        })
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// `keyId`.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.key_id
    }

    /// `expiresAt`, Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> u32 {
        self.expires_at
    }

    /// The token nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// `client_random`.
    #[must_use]
    pub const fn client_random(&self) -> &[u8; RANDOM_LEN] {
        &self.client_random
    }

    /// `client_share`.
    #[must_use]
    pub const fn client_share(&self) -> &[u8; SHARE_LEN] {
        &self.client_share
    }

    /// The cookie field.
    #[must_use]
    pub const fn cookie(&self) -> &CookieField {
        &self.cookie
    }

    /// The sealed token, always [`TOKEN_SEALED`] bytes.
    #[must_use]
    pub const fn sealed_token(&self) -> &'a [u8; TOKEN_SEALED] {
        self.sealed_token
    }

    /// The whole datagram, the input of `th` (PROTOCOL v2 H.4).
    #[must_use]
    pub const fn datagram(&self) -> &'a [u8] {
        self.datagram
    }
}

/// A ConnectRequest's fields, to encode.
#[derive(Clone, Copy, Debug)]
pub struct ConnectRequestFields<'a> {
    /// `protocolId`.
    pub protocol_id: u32,
    /// `keyId`.
    pub key_id: u32,
    /// `expiresAt`, Unix seconds.
    pub expires_at: u32,
    /// The token nonce.
    pub nonce: &'a [u8; NONCE_LEN],
    /// `client_random`.
    pub client_random: &'a [u8; RANDOM_LEN],
    /// `client_share`.
    pub client_share: &'a [u8; SHARE_LEN],
    /// The cookie field.
    pub cookie: CookieField,
    /// The sealed token.
    pub sealed_token: &'a [u8; TOKEN_SEALED],
}

impl ConnectRequestFields<'_> {
    /// Encodes the request, zero-padded to exactly `HS` bytes for `profile`, and returns `HS`.
    ///
    /// # Errors
    /// [`WireError::CookieWithoutTag`], then [`WireError::BufferTooSmall`]; `out` is then
    /// unchanged.
    pub fn encode(&self, profile: Profile, out: &mut [u8]) -> Result<usize, WireError> {
        if self.cookie.tag == 0 && self.cookie.mac != [0; COOKIE_LEN] {
            return Err(WireError::CookieWithoutTag);
        }
        let size = profile.handshake_size();
        let (datagram, _) = out
            .split_at_mut_checked(size)
            .ok_or(WireError::BufferTooSmall)?;
        datagram.fill(0);
        let mut w = Writer::new(datagram);
        w.write_u8(BYTE_CONNECT_REQUEST)?;
        w.write_u32(self.protocol_id)?;
        w.write_u32(self.key_id)?;
        w.write_u32(self.expires_at)?;
        w.write_bytes(self.nonce)?;
        w.write_bytes(self.client_random)?;
        w.write_bytes(self.client_share)?;
        self.cookie.write(&mut w)?;
        w.write_bytes(self.sealed_token)?;
        Ok(size)
    }
}

/// A CookieReply (PROTOCOL v2 H.3). Its `cookieTag` names a period, so it is never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CookieReply {
    protocol_id: u32,
    client_random: [u8; RANDOM_LEN],
    tag: NonZeroU8,
    cookie: [u8; COOKIE_LEN],
}

impl CookieReply {
    /// A reply from its fields.
    #[must_use]
    pub const fn new(
        protocol_id: u32,
        client_random: [u8; RANDOM_LEN],
        tag: NonZeroU8,
        cookie: [u8; COOKIE_LEN],
    ) -> Self {
        Self {
            protocol_id,
            client_random,
            tag,
            cookie,
        }
    }

    /// Decodes a CookieReply. `protocolId` is exposed, not judged (reported: PROTOCOL v2 H.7 names
    /// no client check of it here).
    ///
    /// # Errors
    /// [`WireError::TooLong`] over `MAX_DATAGRAM`, [`WireError::WrongType`], [`WireError::Codec`]
    /// when truncated or with trailing bytes, and [`WireError::CookieTagZero`].
    pub fn decode(datagram: &[u8]) -> Result<Self, WireError> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        let mut r = Reader::new(datagram);
        read_type(&mut r, BYTE_COOKIE_REPLY)?;
        let protocol_id = r.read_u32()?;
        let client_random = r.read_array()?;
        let cookie = CookieField::read(&mut r)?;
        r.finish()?;
        let tag = NonZeroU8::new(cookie.tag).ok_or(WireError::CookieTagZero)?;
        Ok(Self {
            protocol_id,
            client_random,
            tag,
            cookie: cookie.mac,
        })
    }

    /// Encodes the reply and returns its length.
    ///
    /// # Errors
    /// [`WireError::BufferTooSmall`]; `out` is then unchanged.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if out.len() < COOKIE_REPLY_LEN {
            return Err(WireError::BufferTooSmall);
        }
        let mut w = Writer::new(out);
        w.write_u8(BYTE_COOKIE_REPLY)?;
        w.write_u32(self.protocol_id)?;
        w.write_bytes(&self.client_random)?;
        self.cookie_field().write(&mut w)?;
        Ok(w.len())
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The echoed `client_random`.
    #[must_use]
    pub const fn client_random(&self) -> &[u8; RANDOM_LEN] {
        &self.client_random
    }

    /// The cookie, as a request's cookie field.
    #[must_use]
    pub const fn cookie_field(&self) -> CookieField {
        CookieField {
            tag: self.tag.get(),
            mac: self.cookie,
        }
    }
}

/// A decoded Challenge (PROTOCOL v2 H.3), not yet opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge<'a> {
    protocol_id: u32,
    cid: Cid,
    client_random: [u8; RANDOM_LEN],
    cookie: CookieField,
    server_random: [u8; RANDOM_LEN],
    server_share: [u8; SHARE_LEN],
    blob: &'a [u8],
    ciphertext_start: usize,
}

impl<'a> Challenge<'a> {
    /// Decodes a Challenge's cleartext. Its size against the answered request is judged after
    /// it authenticates ([`open_challenge_in_place`]), because H.7 makes that FATAL.
    ///
    /// # Errors
    /// [`WireError::TooLong`] over `MAX_DATAGRAM`, [`WireError::WrongType`], and
    /// [`WireError::Codec`] for a truncated packet or a blob outside 1..=455 bytes.
    pub fn decode(datagram: &'a [u8]) -> Result<Self, WireError> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        let mut r = Reader::new(datagram);
        read_type(&mut r, BYTE_CHALLENGE)?;
        let protocol_id = r.read_u32()?;
        let cid = Cid(r.read_array::<CID_LEN>()?);
        let client_random = r.read_array()?;
        let cookie = CookieField::read(&mut r)?;
        let server_random = r.read_array()?;
        let server_share = r.read_array()?;
        let blob = read_blob(&mut r)?;
        let ciphertext_start = r.position();
        if r.remaining() < TAG_LEN {
            return Err(WireError::Codec(CodecError::Truncated));
        }
        Ok(Self {
            protocol_id,
            cid,
            client_random,
            cookie,
            server_random,
            server_share,
            blob,
            ciphertext_start,
        })
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The CID.
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    /// The echoed `client_random`.
    #[must_use]
    pub const fn client_random(&self) -> &[u8; RANDOM_LEN] {
        &self.client_random
    }

    /// The echoed cookie field.
    #[must_use]
    pub const fn cookie(&self) -> &CookieField {
        &self.cookie
    }

    /// `server_random`.
    #[must_use]
    pub const fn server_random(&self) -> &[u8; RANDOM_LEN] {
        &self.server_random
    }

    /// `server_share`.
    #[must_use]
    pub const fn server_share(&self) -> &[u8; SHARE_LEN] {
        &self.server_share
    }

    /// The blob, opaque to the client.
    #[must_use]
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }
}

/// A Challenge's fields, to seal.
#[derive(Clone, Copy, Debug)]
pub struct ChallengeFields<'a> {
    /// `protocolId`.
    pub protocol_id: u32,
    /// The CID.
    pub cid: Cid,
    /// The request's `client_random`.
    pub client_random: &'a [u8; RANDOM_LEN],
    /// The request's cookie field.
    pub cookie: CookieField,
    /// `server_random`.
    pub server_random: &'a [u8; RANDOM_LEN],
    /// `server_share`.
    pub server_share: &'a [u8; SHARE_LEN],
    /// The sealed blob.
    pub blob: &'a [u8],
}

impl ChallengeFields<'_> {
    /// Seals the Challenge under the attempt's s2c packet key at counter 0, exactly `request_len`
    /// bytes in all (PROTOCOL v2 H.3), and returns `request_len`.
    ///
    /// # Errors
    /// [`WireError::TooLong`] for a `request_len` over `MAX_DATAGRAM`, [`WireError::Codec`] for a
    /// blob outside 1..=455 bytes, [`WireError::RequestTooSmall`], and
    /// [`WireError::BufferTooSmall`].
    pub fn seal(&self, key: &Key, request_len: usize, out: &mut [u8]) -> Result<usize, WireError> {
        if request_len > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        let (datagram, _) = out
            .split_at_mut_checked(request_len)
            .ok_or(WireError::BufferTooSmall)?;
        let mut w = Writer::new(datagram);
        let header_len = (|| -> Result<usize, WireError> {
            w.write_u8(BYTE_CHALLENGE)?;
            w.write_u32(self.protocol_id)?;
            w.write_bytes(self.cid.as_bytes())?;
            w.write_bytes(self.client_random)?;
            self.cookie.write(&mut w)?;
            w.write_bytes(self.server_random)?;
            w.write_bytes(self.server_share)?;
            write_blob(&mut w, self.blob)?;
            Ok(w.len())
        })()
        .map_err(|e| match e {
            WireError::BufferTooSmall => WireError::RequestTooSmall,
            other => other,
        })?;
        let body_end = request_len
            .checked_sub(TAG_LEN)
            .filter(|end| *end >= header_len)
            .ok_or(WireError::RequestTooSmall)?;
        let (head_and_body, tag_dst) = datagram
            .split_at_mut_checked(body_end)
            .ok_or(WireError::RequestTooSmall)?;
        let (aad, body) = head_and_body
            .split_at_mut_checked(header_len)
            .ok_or(WireError::RequestTooSmall)?;
        body.fill(0);
        let tag = aead_seal(key, &packet_nonce(0), aad, body.into())
            .map_err(|_| WireError::SealRefused)?;
        tag_dst.copy_from_slice(&tag);
        Ok(request_len)
    }
}

/// Opens a Challenge in place under the attempt's s2c packet key at counter 0, then judges what
/// only an authenticated Challenge can be blamed for (PROTOCOL v2 H.7).
///
/// # Errors
/// [`Challenge::decode`]'s errors; [`WireError::AuthenticationFailed`] (`challenge_open`), leaving
/// `datagram` unchanged; then, both FATAL, [`WireError::ChallengeSize`] when it is not
/// `request_len` bytes and [`WireError::ChallengePlaintext`] when its plaintext is not all zero.
pub fn open_challenge_in_place(
    datagram: &mut [u8],
    key: &Key,
    request_len: usize,
) -> Result<(), WireError> {
    let start = Challenge::decode(datagram)?.ciphertext_start;
    let len = datagram.len();
    let body_end = len.checked_sub(TAG_LEN).ok_or(WireError::TooShort)?;
    let (head_and_body, tag) = datagram
        .split_at_mut_checked(body_end)
        .ok_or(WireError::TooShort)?;
    let (aad, body) = head_and_body
        .split_at_mut_checked(start)
        .ok_or(WireError::TooShort)?;
    let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| WireError::TooShort)?;
    aead_open(key, &packet_nonce(0), aad, body, tag)
        .map_err(|_| WireError::AuthenticationFailed)?;
    if len != request_len {
        return Err(WireError::ChallengeSize);
    }
    if body.iter().any(|b| *b != 0) {
        return Err(WireError::ChallengePlaintext);
    }
    Ok(())
}

/// A decoded ChallengeResponse (PROTOCOL v2 H.3), not yet opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChallengeResponse<'a> {
    protocol_id: u32,
    cid: Cid,
    blob: &'a [u8],
    counter: Counter,
    aad: &'a [u8],
    tag: [u8; TAG_LEN],
}

impl<'a> ChallengeResponse<'a> {
    /// Decodes a ChallengeResponse: H.7's ChallengeResponse step 1.
    ///
    /// # Errors
    /// [`WireError::TooLong`] over `MAX_DATAGRAM`, [`WireError::WrongType`], [`WireError::Codec`]
    /// when truncated, with a blob outside 1..=455 bytes or with trailing bytes (`malformed`),
    /// then [`WireError::CounterTooLarge`] (`counter`), before the blob is opened.
    pub fn decode(datagram: &'a [u8]) -> Result<Self, WireError> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        let mut r = Reader::new(datagram);
        read_type(&mut r, BYTE_CHALLENGE_RESPONSE)?;
        let protocol_id = r.read_u32()?;
        let cid = Cid(r.read_array::<CID_LEN>()?);
        let blob = read_blob(&mut r)?;
        let counter = r.read_u64()?;
        let aad_len = r.position();
        let tag: [u8; TAG_LEN] = r.read_array()?;
        r.finish()?;
        let counter = Counter::new(counter).map_err(|_| WireError::CounterTooLarge)?;
        let (aad, _) = datagram
            .split_at_checked(aad_len)
            .ok_or(WireError::Codec(CodecError::Truncated))?;
        Ok(Self {
            protocol_id,
            cid,
            blob,
            counter,
            aad,
            tag,
        })
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The CID.
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    /// The blob.
    #[must_use]
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    /// The counter.
    #[must_use]
    pub const fn counter(&self) -> Counter {
        self.counter
    }

    /// Authenticates the response under the blob's c2s packet key at its counter (H.7's
    /// ChallengeResponse step 8). Its plaintext is empty by construction.
    ///
    /// # Errors
    /// [`WireError::AuthenticationFailed`] (`response_open`).
    pub fn open(&self, key: &Key) -> Result<(), WireError> {
        aead_open(
            key,
            &packet_nonce(self.counter.get()),
            self.aad,
            &mut [],
            &self.tag,
        )
        .map_err(|_| WireError::AuthenticationFailed)
    }
}

/// Seals a ChallengeResponse under the attempt's c2s packet key and returns its length (PROTOCOL
/// v2 H.3). AAD = every byte before the tag, the counter included.
///
/// # Errors
/// [`WireError::Codec`] for a blob outside 1..=455 bytes, [`WireError::BufferTooSmall`].
pub fn seal_challenge_response(
    protocol_id: u32,
    cid: Cid,
    blob: &[u8],
    counter: Counter,
    key: &Key,
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut w = Writer::new(out);
    w.write_u8(BYTE_CHALLENGE_RESPONSE)?;
    w.write_u32(protocol_id)?;
    w.write_bytes(cid.as_bytes())?;
    write_blob(&mut w, blob)?;
    w.write_u64(counter.get())?;
    let aad_len = w.len();
    if w.remaining()? < TAG_LEN {
        return Err(WireError::BufferTooSmall);
    }
    let aad = w.written()?;
    let tag = aead_seal(key, &packet_nonce(counter.get()), aad, (&mut [][..]).into())
        .map_err(|_| WireError::SealRefused)?;
    w.write_bytes(&tag)?;
    aad_len
        .checked_add(TAG_LEN)
        .ok_or(WireError::BufferTooSmall)
}

/// A reason a server refuses a request (PROTOCOL v2 H.3): the list of its own, not P.11's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefuseReason {
    /// 0.
    Incompatible,
    /// 1.
    AllocationUnknown,
    /// 2.
    IdentityRefused,
    /// 3, with when to retry.
    RejoinBackoff {
        /// `retryAfterMs`.
        retry_after_ms: u32,
    },
    /// 4.
    SessionFull,
    /// 5.
    ServerFull,
}

impl RefuseReason {
    /// The reason's code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Incompatible => 0,
            Self::AllocationUnknown => 1,
            Self::IdentityRefused => 2,
            Self::RejoinBackoff { .. } => 3,
            Self::SessionFull => 4,
            Self::ServerFull => 5,
        }
    }
}

/// What an authenticated, well-formed Refuse plaintext reads as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodedRefuse {
    /// A known reason.
    Known(RefuseReason),
    /// A reason the client does not know: a generic refusal, its tail ignored.
    Unknown {
        /// The reason's code.
        code: u32,
    },
}

/// Encodes a Refuse plaintext and returns its length.
///
/// # Errors
/// [`BufferTooSmall`]; [`MAX_REFUSE_PLAINTEXT`] always suffices.
pub fn encode_refuse_plaintext(
    reason: &RefuseReason,
    out: &mut [u8],
) -> Result<usize, BufferTooSmall> {
    let mut w = Writer::new(out);
    w.write_var_u32(reason.code()).map_err(|_| BufferTooSmall)?;
    if let RefuseReason::RejoinBackoff { retry_after_ms } = *reason {
        w.write_var_u32(retry_after_ms)
            .map_err(|_| BufferTooSmall)?;
    }
    Ok(w.len())
}

/// Decodes a Refuse plaintext (PROTOCOL v2 H.3's grammar).
///
/// # Errors
/// [`WireError::RefuseMalformed`]: an unreadable reason, or anything but exactly its fields after
/// a known reason. The caller abandons the attempt (`refuse_malformed`).
pub fn decode_refuse_plaintext(plaintext: &[u8]) -> Result<DecodedRefuse, WireError> {
    let mut r = Reader::new(plaintext);
    let code = r.read_var_u32().map_err(|_| WireError::RefuseMalformed)?;
    let reason = match code {
        0 => RefuseReason::Incompatible,
        1 => RefuseReason::AllocationUnknown,
        2 => RefuseReason::IdentityRefused,
        3 => RefuseReason::RejoinBackoff {
            retry_after_ms: r.read_var_u32().map_err(|_| WireError::RefuseMalformed)?,
        },
        4 => RefuseReason::SessionFull,
        5 => RefuseReason::ServerFull,
        _ => return Ok(DecodedRefuse::Unknown { code }),
    };
    r.finish().map_err(|_| WireError::RefuseMalformed)?;
    Ok(DecodedRefuse::Known(reason))
}

/// A decoded Refuse (PROTOCOL v2 H.3), not yet opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refuse {
    protocol_id: u32,
    client_random: [u8; RANDOM_LEN],
    cookie: CookieField,
    server_random: [u8; RANDOM_LEN],
}

impl Refuse {
    /// Decodes a Refuse's cleartext. An empty ciphertext decodes: it is judged after it
    /// authenticates, when [`decode_refuse_plaintext`] finds no reason (`refuse_malformed`).
    ///
    /// # Errors
    /// [`WireError::TooLong`] over `MAX_DATAGRAM`, [`WireError::WrongType`], and
    /// [`WireError::Codec`] when truncated.
    pub fn decode(datagram: &[u8]) -> Result<Self, WireError> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        let mut r = Reader::new(datagram);
        read_type(&mut r, BYTE_REFUSE)?;
        let protocol_id = r.read_u32()?;
        let client_random = r.read_array()?;
        let cookie = CookieField::read(&mut r)?;
        let server_random = r.read_array()?;
        if r.remaining() < TAG_LEN {
            return Err(WireError::Codec(CodecError::Truncated));
        }
        Ok(Self {
            protocol_id,
            client_random,
            cookie,
            server_random,
        })
    }

    /// `protocolId`.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }

    /// The echoed `client_random`.
    #[must_use]
    pub const fn client_random(&self) -> &[u8; RANDOM_LEN] {
        &self.client_random
    }

    /// The echoed cookie field.
    #[must_use]
    pub const fn cookie(&self) -> &CookieField {
        &self.cookie
    }

    /// `server_random`, an input of the Refuse key.
    #[must_use]
    pub const fn server_random(&self) -> &[u8; RANDOM_LEN] {
        &self.server_random
    }
}

/// A Refuse's fields, to seal.
#[derive(Clone, Copy, Debug)]
pub struct RefuseFields<'a> {
    /// `protocolId`.
    pub protocol_id: u32,
    /// The request's `client_random`.
    pub client_random: &'a [u8; RANDOM_LEN],
    /// The request's cookie field.
    pub cookie: CookieField,
    /// `server_random`.
    pub server_random: &'a [u8; RANDOM_LEN],
}

impl RefuseFields<'_> {
    /// Seals a Refuse under the Refuse key at counter 0 and returns its length (PROTOCOL v2 H.3).
    ///
    /// # Errors
    /// [`WireError::BufferTooSmall`].
    pub fn seal(
        &self,
        reason: &RefuseReason,
        key: &Key,
        out: &mut [u8],
    ) -> Result<usize, WireError> {
        let mut plaintext = [0u8; MAX_REFUSE_PLAINTEXT];
        let plaintext_len = encode_refuse_plaintext(reason, &mut plaintext)
            .map_err(|_| WireError::BufferTooSmall)?;
        let (plaintext, _) = plaintext
            .split_at_checked(plaintext_len)
            .ok_or(WireError::BufferTooSmall)?;
        let body_end = REFUSE_HEADER_LEN
            .checked_add(plaintext_len)
            .ok_or(WireError::BufferTooSmall)?;
        let total = body_end
            .checked_add(TAG_LEN)
            .ok_or(WireError::BufferTooSmall)?;
        let (datagram, _) = out
            .split_at_mut_checked(total)
            .ok_or(WireError::BufferTooSmall)?;
        let (head_and_body, tag_dst) = datagram
            .split_at_mut_checked(body_end)
            .ok_or(WireError::BufferTooSmall)?;
        let (aad, body) = head_and_body
            .split_at_mut_checked(REFUSE_HEADER_LEN)
            .ok_or(WireError::BufferTooSmall)?;
        let mut w = Writer::new(aad);
        w.write_u8(BYTE_REFUSE)?;
        w.write_u32(self.protocol_id)?;
        w.write_bytes(self.client_random)?;
        self.cookie.write(&mut w)?;
        w.write_bytes(self.server_random)?;
        body.copy_from_slice(plaintext);
        let tag = aead_seal(key, &packet_nonce(0), aad, body.into())
            .map_err(|_| WireError::SealRefused)?;
        tag_dst.copy_from_slice(&tag);
        Ok(total)
    }
}

/// Opens a Refuse in place under the Refuse key at counter 0 and returns its plaintext's range
/// within `datagram`, for [`decode_refuse_plaintext`].
///
/// # Errors
/// [`Refuse::decode`]'s errors, then [`WireError::AuthenticationFailed`] (`refuse_open`), leaving
/// `datagram` unchanged.
pub fn open_refuse_in_place(datagram: &mut [u8], key: &Key) -> Result<Range<usize>, WireError> {
    Refuse::decode(datagram)?;
    let body_end = datagram
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(WireError::TooShort)?;
    let (head_and_body, tag) = datagram
        .split_at_mut_checked(body_end)
        .ok_or(WireError::TooShort)?;
    let (aad, body) = head_and_body
        .split_at_mut_checked(REFUSE_HEADER_LEN)
        .ok_or(WireError::TooShort)?;
    let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| WireError::TooShort)?;
    aead_open(key, &packet_nonce(0), aad, body, tag)
        .map_err(|_| WireError::AuthenticationFailed)?;
    Ok(REFUSE_HEADER_LEN..body_end)
}
