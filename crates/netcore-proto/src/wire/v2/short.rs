//! The short header, its sealing and counter reconstruction (PROTOCOL v2 P.2–P.4, P.10).

use core::ops::Range;

use netcore_base::codec::{Reader, Writer};

use super::super::{MAX_DATAGRAM, TAG_LEN, aead_open, aead_seal, packet_nonce};
use super::{
    CID_LEN, Cid, KeyPhaseBit, MAX_PLAINTEXT_UDP, MAX_PLAINTEXT_WT, PacketTypeV2, Profile,
    SHORT_HEADER_LEN, WireError,
};
use crate::types::{COUNTER_LIMIT, Counter};
use crate::wire::Key;

/// The value of 2¹⁶, the wire counter's period.
const PERIOD: u64 = 0x1_0000;
/// The value of 2¹⁵, half the period.
const HALF_PERIOD: u64 = 0x8000;

/// A short-header packet's kind (PROTOCOL v2 P.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShortKind {
    /// Data.
    Data,
    /// Disconnect.
    Disconnect,
}

impl ShortKind {
    /// Byte 0 for this kind in the given key phase.
    #[must_use]
    pub const fn byte0(self, phase: KeyPhaseBit) -> u8 {
        match self {
            Self::Data => PacketTypeV2::Data(phase).to_byte(),
            Self::Disconnect => PacketTypeV2::Disconnect(phase).to_byte(),
        }
    }
}

/// A short header as [`read_short_header`] accepted it. Byte 0 is raw: the state gate judges it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShortHeader {
    byte0: u8,
    cid: Cid,
    counter_low: u16,
}

impl ShortHeader {
    /// Byte 0, raw.
    #[must_use]
    pub const fn byte0(&self) -> u8 {
        self.byte0
    }

    /// Byte 0 as a type, or `None` for a reserved value.
    #[must_use]
    pub const fn packet_type(&self) -> Option<PacketTypeV2> {
        PacketTypeV2::from_byte(self.byte0)
    }

    /// The CID, at offset 1.
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    /// `counterLow`, at offset 9.
    #[must_use]
    pub const fn counter_low(&self) -> u16 {
        self.counter_low
    }
}

/// Reads a short-header datagram's byte 0, CID and `counterLow` (C3v2; PROTOCOL v2 P.2, P.7 step
/// 1).
///
/// # Errors
/// [`WireError::TooShort`] under 27 bytes sealed or 11 transport-secured, and
/// [`WireError::TooLong`] over `MAX_DATAGRAM`, in that order.
pub fn read_short_header(datagram: &[u8], profile: Profile) -> Result<ShortHeader, WireError> {
    if datagram.len() < profile.min_short() {
        return Err(WireError::TooShort);
    }
    if datagram.len() > MAX_DATAGRAM {
        return Err(WireError::TooLong);
    }
    let mut r = Reader::new(datagram);
    let byte0 = r.read_u8()?;
    let cid = Cid(r.read_array::<CID_LEN>()?);
    let counter_low = r.read_u16()?;
    Ok(ShortHeader {
        byte0,
        cid,
        counter_low,
    })
}

/// Seals a short-header packet in place and returns the datagram's length (PROTOCOL v2 P.3).
///
/// The caller has written the plaintext at `out[11..11 + plaintext_len]`; `out` also needs the 16
/// bytes after it for the tag. The nonce is `0⁴ ‖ u64le counter` with the **full** counter, and
/// the AAD the 11 header bytes. A counter at or above 2⁵³ is unrepresentable in [`Counter`].
///
/// # Errors
/// [`WireError::PlaintextTooLong`] over 1173 bytes, then [`WireError::BufferTooSmall`]. On any
/// error `out` is unchanged.
pub fn seal_short(
    kind: ShortKind,
    phase: KeyPhaseBit,
    cid: Cid,
    counter: Counter,
    key: &Key,
    out: &mut [u8],
    plaintext_len: usize,
) -> Result<usize, WireError> {
    if plaintext_len > MAX_PLAINTEXT_UDP {
        return Err(WireError::PlaintextTooLong);
    }
    let datagram_len = SHORT_HEADER_LEN
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or(WireError::BufferTooSmall)?;
    let (datagram, _) = out
        .split_at_mut_checked(datagram_len)
        .ok_or(WireError::BufferTooSmall)?;
    let (header, sealed) = datagram
        .split_at_mut_checked(SHORT_HEADER_LEN)
        .ok_or(WireError::BufferTooSmall)?;
    let (body, tag_dst) = sealed
        .split_at_mut_checked(plaintext_len)
        .ok_or(WireError::BufferTooSmall)?;
    let aad = header_bytes(kind.byte0(phase), cid, counter.low());
    let tag = aead_seal(key, &packet_nonce(counter.get()), &aad, body.into())
        .map_err(|_| WireError::SealRefused)?;
    header.copy_from_slice(&aad);
    tag_dst.copy_from_slice(&tag);
    Ok(datagram_len)
}

/// Writes the header of a transport-secured short-header packet and returns the datagram's length
/// (PROTOCOL v2 P.3: no AEAD, no tag, key-phase bit 0). The caller has written the plaintext at
/// `out[11..11 + plaintext_len]`.
///
/// # Errors
/// [`WireError::PlaintextTooLong`] over 1137 bytes, then [`WireError::BufferTooSmall`]. On any
/// error `out` is unchanged.
pub fn write_short_plain(
    kind: ShortKind,
    cid: Cid,
    counter: Counter,
    out: &mut [u8],
    plaintext_len: usize,
) -> Result<usize, WireError> {
    if plaintext_len > MAX_PLAINTEXT_WT {
        return Err(WireError::PlaintextTooLong);
    }
    let datagram_len = SHORT_HEADER_LEN
        .checked_add(plaintext_len)
        .ok_or(WireError::BufferTooSmall)?;
    if out.len() < datagram_len {
        return Err(WireError::BufferTooSmall);
    }
    let bytes = header_bytes(kind.byte0(KeyPhaseBit::Zero), cid, counter.low());
    Writer::new(out).write_bytes(&bytes)?;
    Ok(datagram_len)
}

/// The 11 header bytes.
fn header_bytes(byte0: u8, cid: Cid, counter_low: u16) -> [u8; SHORT_HEADER_LEN] {
    let [c0, c1, c2, c3, c4, c5, c6, c7] = cid.0;
    let [l0, l1] = counter_low.to_le_bytes();
    [byte0, c0, c1, c2, c3, c4, c5, c6, c7, l0, l1]
}

/// Authenticates and decrypts a sealed short-header datagram in place under `key` at the **full
/// reconstructed** `counter`, returning the plaintext's range within `datagram` (PROTOCOL v2 P.3,
/// P.7 step 5). The AAD is the 11 header bytes as they arrived.
///
/// # Errors
/// [`read_short_header`]'s errors under the sealed profile, then
/// [`WireError::AuthenticationFailed`]. On any error `datagram` is unchanged.
pub fn open_short_in_place(
    datagram: &mut [u8],
    counter: Counter,
    key: &Key,
) -> Result<Range<usize>, WireError> {
    read_short_header(datagram, Profile::Sealed)?;
    let body_end = datagram
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(WireError::TooShort)?;
    let (head_and_body, tag) = datagram
        .split_at_mut_checked(body_end)
        .ok_or(WireError::TooShort)?;
    let (aad, body) = head_and_body
        .split_at_mut_checked(SHORT_HEADER_LEN)
        .ok_or(WireError::TooShort)?;
    let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| WireError::TooShort)?;
    aead_open(key, &packet_nonce(counter.get()), aad, body, tag)
        .map_err(|_| WireError::AuthenticationFailed)?;
    Ok(SHORT_HEADER_LEN..body_end)
}

/// Reconstructs a counter from its low 16 bits against H, the highest committed counter of the
/// direction's one window (PROTOCOL v2 P.10; RFC 9000 Appendix A.3).
///
/// With e = H + 1, the result is the value congruent to `low` in (e − 2¹⁵, e + 2¹⁵], except that
/// the procedure never goes below 0: near the start of the sequence, where the lower alias does
/// not exist, the result can be above e + 2¹⁵. Under S2's bound it is exact.
///
/// # Errors
/// [`WireError::CounterTooLarge`] for a result at or above 2⁵³, before any AEAD (`counter`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "highest < 2^53, so e <= 2^53; c <= e + 2^16 and c + 2^15, c + 2^16 and e + 2^15 stay \
              below 2^54; c - 2^16 runs only when c >= 2^16; the first line's subtraction removes \
              e's own remainder. Kani checks each (wire/v2/proofs.rs)"
)]
pub fn reconstruct(low: u16, highest: Counter) -> Result<Counter, WireError> {
    let e = highest.get() + 1;
    let mut c = (e - (e % PERIOD)) + u64::from(low);
    if c + HALF_PERIOD <= e {
        c += PERIOD;
    } else if c > e + HALF_PERIOD && c >= PERIOD {
        c -= PERIOD;
    }
    if c >= COUNTER_LIMIT {
        return Err(WireError::CounterTooLarge);
    }
    Counter::new(c).map_err(|_| WireError::CounterTooLarge)
}
