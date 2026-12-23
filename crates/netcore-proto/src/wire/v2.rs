//! Wire v2: byte 0, the short header, counter reconstruction, the handshake packets, the blob
//! and the Disconnect plaintext (docs/m2/CONTRACTS.md C3v2; PROTOCOL v2 H.1–H.3, P.1–P.4, P.10,
//! P.11). Owned by M2-WP13. Security-class.
//!
//! This module and its children hold codecs and the AEAD framing only. What a failure means
//! (IGNORE, FATAL, which counted reason) is the connection layer's (C7v2): each error says which
//! step it answers. The key schedule is [`crate::keys`] and the token is [`crate::token::v2`].
//!
//! Every decoder caps every length before it reads: datagrams at `MAX_DATAGRAM`, the blob at
//! [`MAX_BLOB`], the sealed token at [`TOKEN_SEALED`], userData at 256 bytes and the address set
//! at two entries, and its only failure is its typed error.

use core::fmt;

use netcore_base::ErrorCode;
use netcore_base::codec::CodecError;

use super::MAX_DATAGRAM;
use crate::keys::KeyError;

mod addr;
mod blob;
mod close;
mod handshake;
mod reliable;
mod short;

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod tests;

pub use addr::{Addr, AddrError, AddrSet, MAX_ADDR_LEN, MAX_ADDR_SET_LEN};
pub use blob::{
    BLOB_OVERHEAD, BlobFields, BlobOpened, BlobScratch, MAX_BLOB_PLAINTEXT, open_blob, seal_blob,
};
#[cfg(any(test, feature = "test-hooks"))]
pub use blob::{decode_blob_plaintext, encode_blob_plaintext};
pub use close::{
    CloseReason, DecodedClose, ExhaustedWhich, FatalCause, MAX_DISCONNECT_PLAINTEXT,
    decode_disconnect, encode_disconnect,
};
pub use handshake::{
    Challenge, ChallengeFields, ChallengeResponse, ConnectRequestFields, ConnectRequestV2,
    CookieField, CookieReply, DecodedRefuse, MAX_REFUSE_PLAINTEXT, Refuse, RefuseFields,
    RefuseReason, decode_refuse_plaintext, encode_refuse_plaintext, open_challenge_in_place,
    open_refuse_in_place, seal_challenge_response,
};
pub use reliable::{
    BODY_CEILING_UDP, BODY_CEILING_WT, BodyMessage, BodySummary, MAX_ACK_DELAY_UNITS,
    MAX_EXTENSION_BODY, PATH_DATA_LEN, PATH_FRAME_DATAGRAM, ParseCtx, RELIABILITY_HEADER_LEN,
    ecn_size, parse_reliable_v2, unreliable_size, write_ecn, write_fragment, write_padding,
    write_path_frame, write_ping, write_reliable_header, write_unreliable,
};
pub use short::{
    ShortHeader, ShortKind, open_short_in_place, read_short_header, reconstruct, seal_short,
    write_short_plain,
};

/// The wire version in the low 16 bits of a v2 `protocolId` (PROTOCOL v2 P.1).
pub const WIRE_VERSION: u16 = 2;
/// `HS` on WebTransport, a protocol constant (PROTOCOL v2 H.1).
pub const HS_WT: usize = 1148;
/// The sealed token's fixed length (PROTOCOL v2 P.12).
pub const TOKEN_SEALED: usize = 512;
/// The token plaintext's fixed length: `TOKEN_SEALED` less the tag (PROTOCOL v2 P.12).
pub const TOKEN_PLAINTEXT: usize = 496;
/// The ConnectRequest's fixed fields before the sealed token (PROTOCOL v2 H.3).
pub const CR_FIXED: usize = 106;
/// The smallest a ConnectRequest could be: its fields and the sealed token (PROTOCOL v2 H.10).
pub const CR_MIN: usize = 618;
/// The largest blob (PROTOCOL v2 H.3).
pub const MAX_BLOB: usize = 455;
/// [`MAX_BLOB`] as the codec's length bound.
pub(crate) const MAX_BLOB_U32: u32 = 455;
/// The largest Challenge (PROTOCOL v2 H.3).
pub const CH_MAX: usize = 599;
/// A connection ID (PROTOCOL v2 H.10).
pub const CID_LEN: usize = 8;
/// `client_random` and `server_random` (PROTOCOL v2 H.10).
pub const RANDOM_LEN: usize = 32;
/// An X25519 share (PROTOCOL v2 H.10).
pub const SHARE_LEN: usize = 32;
/// The cookie's truncated MAC (PROTOCOL v2 H.3).
pub const COOKIE_LEN: usize = 16;
/// The short header (PROTOCOL v2 P.2).
pub const SHORT_HEADER_LEN: usize = 11;
/// The smallest sealed short-header datagram (PROTOCOL v2 P.2).
pub const MIN_SEALED_SHORT: usize = 27;
/// The plaintext ceiling on UDP (PROTOCOL v2 P.2).
pub const MAX_PLAINTEXT_UDP: usize = 1173;
/// The plaintext ceiling on WebTransport (PROTOCOL v2 P.2).
pub const MAX_PLAINTEXT_WT: usize = 1137;
/// The largest userData (PROTOCOL v2 P.12).
pub const MAX_USER_DATA: usize = 256;
/// [`MAX_USER_DATA`] as the codec's length bound.
pub(crate) const MAX_USER_DATA_U32: u32 = 256;

/// `protocolId` for `app_id`: `appId:u16 << 16 | 2` (PROTOCOL v2 P.1).
#[must_use]
pub const fn protocol_id(app_id: u16) -> u32 {
    let [a0, a1] = app_id.to_le_bytes();
    let [v0, v1] = WIRE_VERSION.to_le_bytes();
    u32::from_le_bytes([v0, v1, a0, a1])
}

/// A listener's profile (PROTOCOL v2 H.1). The listener fixes it; no packet or token names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Profile 0: UDP, sealed by this layer.
    Sealed,
    /// Profile 1: WebTransport, secured by the transport.
    TransportSecured,
}

impl Profile {
    /// The `u8 profile` of the key schedule's context (PROTOCOL v2 H.4).
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Sealed => 0,
            Self::TransportSecured => 1,
        }
    }

    /// `HS`, the exact size of this profile's handshake request (PROTOCOL v2 H.1).
    #[must_use]
    pub const fn handshake_size(self) -> usize {
        match self {
            Self::Sealed => MAX_DATAGRAM,
            Self::TransportSecured => HS_WT,
        }
    }

    /// The smallest short-header datagram (PROTOCOL v2 P.2).
    #[must_use]
    pub const fn min_short(self) -> usize {
        match self {
            Self::Sealed => MIN_SEALED_SHORT,
            Self::TransportSecured => SHORT_HEADER_LEN,
        }
    }

    /// The plaintext ceiling (PROTOCOL v2 P.2).
    #[must_use]
    pub const fn plaintext_ceiling(self) -> usize {
        match self {
            Self::Sealed => MAX_PLAINTEXT_UDP,
            Self::TransportSecured => MAX_PLAINTEXT_WT,
        }
    }
}

/// The token's AEAD suite (PROTOCOL v2 H.4, P.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Suite {
    /// Suite 1: ChaCha20-Poly1305, HKDF-SHA256 and X25519. Gated (C4v2).
    X25519,
    /// Suite 2: the same without the exchange; both shares and the DH input are zero.
    NoExchange,
}

impl Suite {
    /// The suite named by `byte`, or `None` for any other value (H.7 step 12: `unknown_suite`).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::X25519),
            2 => Some(Self::NoExchange),
            _ => None,
        }
    }

    /// The suite's byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::X25519 => 1,
            Self::NoExchange => 2,
        }
    }
}

/// Which end of a connection a peer is, for what its role may send (PROTOCOL v2 P.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The client.
    Client,
    /// The server.
    Server,
}

/// A short-header packet's key-phase bit (PROTOCOL v2 P.1, H.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyPhaseBit {
    /// An even phase.
    Zero,
    /// An odd phase.
    One,
}

impl KeyPhaseBit {
    /// The bit as 0 or 1.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
        }
    }

    /// The bit of key phase `phase`.
    #[must_use]
    pub const fn of_phase(phase: u64) -> Self {
        if phase.is_multiple_of(2) {
            Self::Zero
        } else {
            Self::One
        }
    }
}

/// A v2 packet type: byte 0 of a datagram (PROTOCOL v2 P.1). Every other value has no variant;
/// the state gate ignores it (`wrong_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketTypeV2 {
    /// Data, `0x40` or `0x41`.
    Data(KeyPhaseBit),
    /// Disconnect, `0x42` or `0x43`.
    Disconnect(KeyPhaseBit),
    /// ConnectRequest, `0x50`.
    ConnectRequest,
    /// CookieReply, `0x51`.
    CookieReply,
    /// Challenge, `0x52`.
    Challenge,
    /// ChallengeResponse, `0x53`.
    ChallengeResponse,
    /// Refuse, `0x54`.
    Refuse,
}

/// Byte 0 of a ConnectRequest.
pub(crate) const BYTE_CONNECT_REQUEST: u8 = 0x50;
/// Byte 0 of a CookieReply.
pub(crate) const BYTE_COOKIE_REPLY: u8 = 0x51;
/// Byte 0 of a Challenge.
pub(crate) const BYTE_CHALLENGE: u8 = 0x52;
/// Byte 0 of a ChallengeResponse.
pub(crate) const BYTE_CHALLENGE_RESPONSE: u8 = 0x53;
/// Byte 0 of a Refuse.
pub(crate) const BYTE_REFUSE: u8 = 0x54;

impl PacketTypeV2 {
    /// The type named by `byte`, or `None` for a reserved value.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x40 => Some(Self::Data(KeyPhaseBit::Zero)),
            0x41 => Some(Self::Data(KeyPhaseBit::One)),
            0x42 => Some(Self::Disconnect(KeyPhaseBit::Zero)),
            0x43 => Some(Self::Disconnect(KeyPhaseBit::One)),
            BYTE_CONNECT_REQUEST => Some(Self::ConnectRequest),
            BYTE_COOKIE_REPLY => Some(Self::CookieReply),
            BYTE_CHALLENGE => Some(Self::Challenge),
            BYTE_CHALLENGE_RESPONSE => Some(Self::ChallengeResponse),
            BYTE_REFUSE => Some(Self::Refuse),
            _ => None,
        }
    }

    /// The type's byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Data(KeyPhaseBit::Zero) => 0x40,
            Self::Data(KeyPhaseBit::One) => 0x41,
            Self::Disconnect(KeyPhaseBit::Zero) => 0x42,
            Self::Disconnect(KeyPhaseBit::One) => 0x43,
            Self::ConnectRequest => BYTE_CONNECT_REQUEST,
            Self::CookieReply => BYTE_COOKIE_REPLY,
            Self::Challenge => BYTE_CHALLENGE,
            Self::ChallengeResponse => BYTE_CHALLENGE_RESPONSE,
            Self::Refuse => BYTE_REFUSE,
        }
    }

    /// The type of `datagram`, by its byte 0; `None` for an empty datagram or a reserved value.
    #[must_use]
    pub fn of_datagram(datagram: &[u8]) -> Option<Self> {
        datagram.first().copied().and_then(Self::from_byte)
    }
}

/// A connection ID: 8 opaque bytes on the wire (PROTOCOL v2 H.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cid(pub [u8; CID_LEN]);

impl Cid {
    /// A server's CID: 16 routing bits, then 48 random bits (handshake.md §2.6).
    #[must_use]
    pub const fn from_parts(routing: u16, random: &[u8; 6]) -> Self {
        let [r0, r1] = routing.to_be_bytes();
        let [a, b, c, d, e, f] = *random;
        Self([r0, r1, a, b, c, d, e, f])
    }

    /// The CID's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CID_LEN] {
        &self.0
    }
}

/// A wire v2 failure. The codes follow v1's `WireError` in `netcore_proto::wire`'s range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A datagram under the type's minimum size (P.7 step 1: `malformed`).
    TooShort,
    /// A datagram over `MAX_DATAGRAM` (v1's rule 1: `size`), or a seal that would make one.
    TooLong,
    /// A ConnectRequest that is not exactly `HS` bytes (H.7 step 1: `size`).
    RequestSize,
    /// A ConnectRequest for another `protocolId` (H.7 step 2: `protocol`).
    Protocol,
    /// Byte 0 is not the type this decoder reads (the state gate's job first: `wrong_type`).
    WrongType,
    /// A field failed to decode (`malformed`; in a blob, `blob_malformed`).
    Codec(CodecError),
    /// A non-zero byte in a ConnectRequest's padding (H.7 step 3: `malformed`).
    NonZeroPadding,
    /// `cookieTag` 0 with non-zero cookie bytes (H.7 step 3: `malformed`).
    CookieWithoutTag,
    /// A CookieReply carrying `cookieTag` 0, which names no period (H.3).
    CookieTagZero,
    /// A counter at or above 2⁵³ (`counter`), or a reconstruction that reaches it.
    CounterTooLarge,
    /// The caller's buffer lacks room.
    BufferTooSmall,
    /// The AEAD refused the packet (`forged`, `challenge_open`, `refuse_open`, `response_open`).
    AuthenticationFailed,
    /// The AEAD refused to seal: its input exceeds the cipher's limit. No input this module
    /// accepts reaches it; the variant keeps that refusal typed.
    SealRefused,
    /// A plaintext over the profile's ceiling, on send.
    PlaintextTooLong,
    /// An address field failed H.2's rules (`malformed`; in a blob, `blob_malformed`).
    Addr(AddrError),
    /// An authenticated Challenge whose size differs from its request (H.7: FATAL).
    ChallengeSize,
    /// An authenticated Challenge whose plaintext is not all zero (H.7: FATAL).
    ChallengePlaintext,
    /// A Challenge cannot be made the size of the request it answers, on send.
    RequestTooSmall,
    /// A Refuse plaintext that is malformed for a known reason (H.7: `refuse_malformed`).
    RefuseMalformed,
    /// A blob plaintext whose version is not 1 (ChallengeResponse step 4: `blob_malformed`).
    BlobVersion,
    /// The blob names no live key or does not open (ChallengeResponse step 3: `blob_open`).
    BlobOpen,
    /// A key-holding step failed; [`KeyError`] says which.
    Key(KeyError),
}

impl ErrorCode for WireError {
    fn code(&self) -> u16 {
        match self {
            Self::TooShort => 0x1210,
            Self::TooLong => 0x1211,
            Self::RequestSize => 0x1212,
            Self::Protocol => 0x1213,
            Self::WrongType => 0x1214,
            Self::Codec(_) => 0x1215,
            Self::NonZeroPadding => 0x1216,
            Self::CookieWithoutTag => 0x1217,
            Self::CookieTagZero => 0x1218,
            Self::CounterTooLarge => 0x1219,
            Self::BufferTooSmall => 0x121A,
            Self::AuthenticationFailed => 0x121B,
            Self::SealRefused => 0x121C,
            Self::PlaintextTooLong => 0x121D,
            Self::Addr(_) => 0x121E,
            Self::ChallengeSize => 0x121F,
            Self::ChallengePlaintext => 0x1220,
            Self::RequestTooSmall => 0x1221,
            Self::RefuseMalformed => 0x1222,
            Self::BlobVersion => 0x1223,
            Self::BlobOpen => 0x1224,
            Self::Key(_) => 0x1225,
        }
    }
}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::BufferTooSmall => Self::BufferTooSmall,
            other => Self::Codec(other),
        }
    }
}

impl From<AddrError> for WireError {
    fn from(e: AddrError) -> Self {
        Self::Addr(e)
    }
}

impl From<KeyError> for WireError {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("datagram under the type's minimum"),
            Self::TooLong => f.write_str("datagram over 1200 bytes"),
            Self::RequestSize => f.write_str("connect request is not exactly HS bytes"),
            Self::Protocol => f.write_str("connect request for another protocolId"),
            Self::WrongType => f.write_str("byte 0 is not this packet's type"),
            Self::Codec(e) => write!(f, "decode: {e}"),
            Self::NonZeroPadding => f.write_str("non-zero byte in the padding"),
            Self::CookieWithoutTag => f.write_str("cookie tag 0 with non-zero cookie bytes"),
            Self::CookieTagZero => f.write_str("cookie reply with cookie tag 0"),
            Self::CounterTooLarge => f.write_str("counter at or above 2^53"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::SealRefused => f.write_str("the AEAD refused to seal"),
            Self::PlaintextTooLong => f.write_str("plaintext over the profile's ceiling"),
            Self::Addr(e) => write!(f, "address: {e}"),
            Self::ChallengeSize => f.write_str("challenge size differs from its request"),
            Self::ChallengePlaintext => f.write_str("challenge plaintext is not all zero"),
            Self::RequestTooSmall => f.write_str("request too small for its challenge"),
            Self::RefuseMalformed => f.write_str("refuse plaintext malformed for a known reason"),
            Self::BlobVersion => f.write_str("blob version is not 1"),
            Self::BlobOpen => f.write_str("blob names no live key or does not open"),
            Self::Key(e) => write!(f, "key: {e}"),
        }
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Addr(e) => Some(e),
            Self::Key(e) => Some(e),
            _ => None,
        }
    }
}
