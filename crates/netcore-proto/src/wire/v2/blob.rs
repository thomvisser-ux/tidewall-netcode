//! The blob: the core's sealed handshake state (PROTOCOL v2 H.3, H.6's stateless challenge). Only
//! its sealer opens it, and its decoder runs only after it opens.
//!
//! **Key memory** (C4v2). The plaintext holds the attempt secrets, so it is opened in a
//! netcore-owned [`BlobScratch`], never in the datagram: [`BlobOpened`] copies the secrets into
//! [`Secret`]s, keeps the userData in place and wipes the whole region when it drops; a failed
//! open or decode wipes before it returns.

use core::fmt;

use netcore_base::codec::{CodecError, Reader, Writer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::super::{NONCE_LEN, TAG_LEN, aead_open, aead_seal, packet_nonce};
use super::{Addr, CID_LEN, Cid, MAX_BLOB, MAX_USER_DATA, MAX_USER_DATA_U32, WireError};
use crate::keys::{BlobKeys, Secret, Wiped};
use crate::link::{AllocationId, PlayerId};
use crate::wire::{KEY_LEN, Key};

/// The largest blob plaintext: a family 7 source and 256 bytes of userData (PROTOCOL v2 H.3).
pub const MAX_BLOB_PLAINTEXT: usize = 430;
/// A blob's key tag, counter and AEAD tag: `MAX_BLOB` − [`MAX_BLOB_PLAINTEXT`].
pub const BLOB_OVERHEAD: usize = 25;
/// The blob's key tag and counter, before its ciphertext.
const BLOB_HEADER_LEN: usize = 9;
/// The plaintext's version byte.
const BLOB_VERSION: u8 = 1;
/// `lbl("netcore v2 blob")`.
const LBL_BLOB: &[u8; 16] = b"\x0fnetcore v2 blob";

/// The blob AAD: `lbl("netcore v2 blob") ‖ u32 protocolId ‖ u8 blobKeyTag`.
fn blob_aad(protocol_id: u32, tag: u8) -> Result<[u8; 21], WireError> {
    let mut aad = [0u8; 21];
    let mut w = Writer::new(&mut aad);
    w.write_bytes(LBL_BLOB)?;
    w.write_u32(protocol_id)?;
    w.write_u8(tag)?;
    Ok(aad)
}

/// A blob plaintext's fields, to seal.
#[derive(Clone, Copy, Debug)]
pub struct BlobFields<'a> {
    /// The CID.
    pub cid: Cid,
    /// The attempt's c2s secret.
    pub c2s_secret: &'a Secret,
    /// The attempt's s2c secret.
    pub s2c_secret: &'a Secret,
    /// The token's `keyId`.
    pub key_id: u32,
    /// The token's nonce.
    pub nonce: &'a [u8; NONCE_LEN],
    /// The core's monotonic time at sealing, in microseconds.
    pub issued_at: u64,
    /// The request's source.
    pub source: &'a Addr,
    /// The token's allocation.
    pub allocation: AllocationId,
    /// The token's identity.
    pub player: PlayerId,
    /// The token's `expiresAt`.
    pub expires_at: u32,
    /// The token's userData, at most 256 bytes.
    pub user_data: &'a [u8],
}

impl BlobFields<'_> {
    /// Writes the plaintext and returns its length.
    fn write(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut w = Writer::new(out);
        w.write_u8(BLOB_VERSION)?;
        w.write_bytes(self.cid.as_bytes())?;
        w.write_bytes(self.c2s_secret.as_bytes())?;
        w.write_bytes(self.s2c_secret.as_bytes())?;
        w.write_u32(self.key_id)?;
        w.write_bytes(self.nonce)?;
        w.write_u64(self.issued_at)?;
        self.source.write(&mut w)?;
        w.write_bytes(&self.allocation.0)?;
        w.write_bytes(&self.player.0)?;
        w.write_u32(self.expires_at)?;
        w.write_var_bytes(self.user_data, MAX_USER_DATA_U32)?;
        Ok(w.len())
    }
}

/// Seals a blob under one blob key at one counter and returns its length (PROTOCOL v2 H.3).
/// [`BlobKeys::next_seal`] supplies the three key values; `out` receives only ciphertext once this
/// returns, and is wiped if it fails.
///
/// # Errors
/// [`WireError::Codec`] for userData over 256 bytes, and [`WireError::BufferTooSmall`] unless
/// `out` holds the blob.
pub fn seal_blob(
    fields: &BlobFields<'_>,
    protocol_id: u32,
    key: &Key,
    key_tag: u8,
    blob_counter: u64,
    out: &mut [u8],
) -> Result<usize, WireError> {
    if fields.user_data.len() > MAX_USER_DATA {
        return Err(WireError::Codec(CodecError::OverMaximum));
    }
    let mut w = Writer::new(&mut *out);
    w.write_u8(key_tag)?;
    w.write_u64(blob_counter)?;
    let (_, rest) = out
        .split_at_mut_checked(BLOB_HEADER_LEN)
        .ok_or(WireError::BufferTooSmall)?;
    let plaintext_len = match fields.write(rest) {
        Ok(n) => n,
        Err(e) => {
            rest.zeroize();
            return Err(e);
        }
    };
    let (body, tag_dst) = rest
        .split_at_mut_checked(plaintext_len)
        .ok_or(WireError::BufferTooSmall)?;
    if tag_dst.len() < TAG_LEN {
        body.zeroize();
        return Err(WireError::BufferTooSmall);
    }
    let aad = blob_aad(protocol_id, key_tag)?;
    let tag = match aead_seal(key, &packet_nonce(blob_counter), &aad, (&mut *body).into()) {
        Ok(tag) => tag,
        Err(_) => {
            body.zeroize();
            return Err(WireError::SealRefused);
        }
    };
    Writer::new(tag_dst).write_bytes(&tag)?;
    BLOB_HEADER_LEN
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or(WireError::BufferTooSmall)
}

/// The netcore-owned buffer a blob plaintext is opened in, wiped on drop. A server keeps one and
/// lends it to each [`open_blob`] call.
pub struct BlobScratch {
    buf: Wiped<[u8; MAX_BLOB_PLAINTEXT]>,
}

impl BlobScratch {
    /// A zeroed scratch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Wiped([0; MAX_BLOB_PLAINTEXT]),
        }
    }

    /// Whether every byte is zero: what every drop and failure leaves behind.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn is_wiped(&self) -> bool {
        self.buf.0.iter().all(|b| *b == 0)
    }
}

impl Default for BlobScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroizeOnDrop for BlobScratch {}

impl fmt::Debug for BlobScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobScratch(..)")
    }
}

/// An opened blob. It wipes its region of the scratch and its secrets when it drops.
pub struct BlobOpened<'s> {
    cid: Cid,
    c2s_secret: Secret,
    s2c_secret: Secret,
    key_id: u32,
    nonce: [u8; NONCE_LEN],
    issued_at: u64,
    source: Addr,
    allocation: AllocationId,
    player: PlayerId,
    expires_at: u32,
    before_user_data: &'s mut [u8],
    user_data: &'s mut [u8],
}

impl<'s> BlobOpened<'s> {
    /// Decodes the plaintext that fills `region`. On failure, `region` is wiped.
    fn decode_in_place(region: &'s mut [u8]) -> Result<Self, WireError> {
        match Self::parse(region) {
            Ok(parts) => parts.finish(region),
            Err(e) => {
                region.zeroize();
                Err(e)
            }
        }
    }

    fn parse(region: &[u8]) -> Result<Parsed, WireError> {
        let mut r = Reader::new(region);
        if r.read_u8()? != BLOB_VERSION {
            return Err(WireError::BlobVersion);
        }
        let cid = Cid(r.read_array::<CID_LEN>()?);
        let mut c2s: [u8; KEY_LEN] = r.read_array()?;
        let c2s_secret = Secret::from_array_ref(&c2s);
        c2s.zeroize();
        let mut s2c: [u8; KEY_LEN] = r.read_array()?;
        let s2c_secret = Secret::from_array_ref(&s2c);
        s2c.zeroize();
        let key_id = r.read_u32()?;
        let nonce = r.read_array()?;
        let issued_at = r.read_u64()?;
        let source = Addr::read(&mut r)?;
        let allocation = AllocationId(r.read_array()?);
        let player = PlayerId(r.read_array()?);
        let expires_at = r.read_u32()?;
        let user_data_len = r.read_var_bytes(MAX_USER_DATA_U32)?.len();
        let user_data_end = r.position();
        r.finish()?;
        let user_data_start = user_data_end
            .checked_sub(user_data_len)
            .ok_or(CodecError::Truncated)?;
        Ok(Parsed {
            cid,
            c2s_secret,
            s2c_secret,
            key_id,
            nonce,
            issued_at,
            source,
            allocation,
            player,
            expires_at,
            user_data_start,
        })
    }

    /// The CID.
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    /// The attempt's c2s secret.
    #[must_use]
    pub const fn c2s_secret(&self) -> &Secret {
        &self.c2s_secret
    }

    /// The attempt's s2c secret.
    #[must_use]
    pub const fn s2c_secret(&self) -> &Secret {
        &self.s2c_secret
    }

    /// The token's `keyId`, half of the used-token key.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The token's nonce, the other half of the used-token key.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The core's monotonic time at sealing, in microseconds.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The source the blob was sealed for.
    #[must_use]
    pub const fn source(&self) -> &Addr {
        &self.source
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

    /// The token's `expiresAt`.
    #[must_use]
    pub const fn expires_at(&self) -> u32 {
        self.expires_at
    }

    /// The userData.
    #[must_use]
    pub fn user_data(&self) -> &[u8] {
        self.user_data
    }
}

/// The fields of a parsed plaintext, before the region is split around the userData.
struct Parsed {
    cid: Cid,
    c2s_secret: Secret,
    s2c_secret: Secret,
    key_id: u32,
    nonce: [u8; NONCE_LEN],
    issued_at: u64,
    source: Addr,
    allocation: AllocationId,
    player: PlayerId,
    expires_at: u32,
    user_data_start: usize,
}

impl Parsed {
    fn finish(self, region: &mut [u8]) -> Result<BlobOpened<'_>, WireError> {
        // The start is a position the reader reached inside `region`, so it is in range; the
        // check keeps that from being a panic if it ever were not.
        if self.user_data_start > region.len() {
            region.zeroize();
            return Err(WireError::Codec(CodecError::Truncated));
        }
        let (before_user_data, user_data) = region.split_at_mut(self.user_data_start);
        Ok(BlobOpened {
            cid: self.cid,
            c2s_secret: self.c2s_secret,
            s2c_secret: self.s2c_secret,
            key_id: self.key_id,
            nonce: self.nonce,
            issued_at: self.issued_at,
            source: self.source,
            allocation: self.allocation,
            player: self.player,
            expires_at: self.expires_at,
            before_user_data,
            user_data,
        })
    }
}

impl Drop for BlobOpened<'_> {
    fn drop(&mut self) {
        self.before_user_data.zeroize();
        self.user_data.zeroize();
    }
}

impl ZeroizeOnDrop for BlobOpened<'_> {}

impl fmt::Debug for BlobOpened<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobOpened")
            .field("cid", &self.cid)
            .field("key_id", &self.key_id)
            .field("issued_at", &self.issued_at)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Opens and decodes a blob: H.7's ChallengeResponse steps 3 and 4. On any error `scratch` is left
/// wiped.
///
/// # Errors
/// [`WireError::BlobOpen`] for a blob whose tag names no live key, outside 25..=455 bytes, or that
/// does not authenticate (`blob_open`); then any other error is the decode's (`blob_malformed`). At
/// 25 bytes the ciphertext is empty: a genuine one authenticates, and its empty plaintext is
/// `blob_malformed`.
pub fn open_blob<'s>(
    keys: &BlobKeys,
    protocol_id: u32,
    blob: &[u8],
    scratch: &'s mut BlobScratch,
) -> Result<BlobOpened<'s>, WireError> {
    if blob.len() > MAX_BLOB {
        return Err(WireError::BlobOpen);
    }
    let mut r = Reader::new(blob);
    let key_tag = r.read_u8().map_err(|_| WireError::BlobOpen)?;
    let blob_counter = r.read_u64().map_err(|_| WireError::BlobOpen)?;
    let key = keys.key_for_tag(key_tag).ok_or(WireError::BlobOpen)?;
    let sealed = r.peek_rest();
    let ciphertext_len = sealed
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(WireError::BlobOpen)?;
    let (ciphertext, tag) = sealed
        .split_at_checked(ciphertext_len)
        .ok_or(WireError::BlobOpen)?;
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| WireError::BlobOpen)?;
    let (region, _) = scratch
        .buf
        .0
        .split_at_mut_checked(ciphertext_len)
        .ok_or(WireError::BlobOpen)?;
    region.copy_from_slice(ciphertext);
    let aad = blob_aad(protocol_id, key_tag)?;
    if aead_open(key, &packet_nonce(blob_counter), &aad, region, tag).is_err() {
        region.zeroize();
        return Err(WireError::BlobOpen);
    }
    BlobOpened::decode_in_place(region)
}

/// Decodes a blob plaintext with no AEAD (test only: the fuzz target and the `blob` vectors).
///
/// # Errors
/// The decode's errors, and [`WireError::Codec`] over [`MAX_BLOB_PLAINTEXT`] bytes.
#[cfg(any(test, feature = "test-hooks"))]
pub fn decode_blob_plaintext<'s>(
    plaintext: &[u8],
    scratch: &'s mut BlobScratch,
) -> Result<BlobOpened<'s>, WireError> {
    let (region, _) = scratch
        .buf
        .0
        .split_at_mut_checked(plaintext.len())
        .ok_or(WireError::Codec(CodecError::OverMaximum))?;
    region.copy_from_slice(plaintext);
    BlobOpened::decode_in_place(region)
}

/// Encodes a blob plaintext with no AEAD (test only: the re-encoding property).
///
/// # Errors
/// [`WireError::BufferTooSmall`] and [`WireError::Codec`].
#[cfg(any(test, feature = "test-hooks"))]
pub fn encode_blob_plaintext(fields: &BlobFields<'_>, out: &mut [u8]) -> Result<usize, WireError> {
    fields.write(out)
}

#[cfg(test)]
mod wipe_pins {
    use super::*;

    fn zod<T: ZeroizeOnDrop + ?Sized>(_: &T) {}

    /// The scratch wipes through `Wiped`, whose drop is observed on real storage: its own `Drop`
    /// would have nothing observing it.
    #[test]
    fn the_scratch_wipes_through_the_observed_storage() {
        fn leaf(s: &BlobScratch) -> &crate::keys::Wiped<[u8; MAX_BLOB_PLAINTEXT]> {
            &s.buf
        }
        let _: fn(&BlobScratch) -> &crate::keys::Wiped<[u8; MAX_BLOB_PLAINTEXT]> = leaf;
    }

    /// Done (5): every field named, with no `..`, each secret one asserted to wipe. The two regions
    /// are wiped by the drop that `blob_seal_open_round_trip_and_wipe` observes on real storage.
    #[test]
    fn every_secret_field_wipes() {
        fn opened(o: &BlobOpened<'_>) {
            let BlobOpened {
                cid: _,
                c2s_secret,
                s2c_secret,
                key_id: _,
                nonce: _,
                issued_at: _,
                source: _,
                allocation: _,
                player: _,
                expires_at: _,
                before_user_data,
                user_data,
            } = o;
            zod(c2s_secret);
            zod(s2c_secret);
            let _: [&&mut [u8]; 2] = [before_user_data, user_data];
        }
        fn parsed(p: &Parsed) {
            let Parsed {
                cid: _,
                c2s_secret,
                s2c_secret,
                key_id: _,
                nonce: _,
                issued_at: _,
                source: _,
                allocation: _,
                player: _,
                expires_at: _,
                user_data_start: _,
            } = p;
            zod(c2s_secret);
            zod(s2c_secret);
        }
        let _: fn(&Parsed) = parsed;
        let _: fn(&BlobOpened<'_>) = opened;
    }
}
