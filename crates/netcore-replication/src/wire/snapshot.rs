//! Snapshot (PROTOCOL §Replication), its entity updates, the client's world, and
//! decode-and-apply. Owned by M2-WP3.
//!
//! ```text
//! 0x22 Snapshot  varU tick | baselineTick+1 | lastProcessedInputSeq+1
//!                | varU despawnCount | despawnCount × varU id
//!                | varU updateCount | update*
//! update: varU id | varU (fieldMask × 2 + isNew) | [varU type if isNew] | varI delta per set bit
//! ```
//!
//! The client reads a Snapshot in the order C15 pins (› Dropped): [`SnapshotMsg::header`]
//! first, then, only if the client holds the baseline and not yet the tick,
//! [`SnapshotBody::apply`]. A dropped Snapshot's body is never read.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_sim::{EntityId, EntityRef, FieldCount, MAX_FIELDS, Schema, SimError, Tick};

use super::{
    MAX_ENTITIES_PER_SNAPSHOT, MAX_INPUT_SEQ, SNAPSHOT, WireError, atomic, tick_from_wire,
};

/// The longest Snapshot header: the type byte, three `varU`s of at most 5 bytes, and the
/// two counts, each at most 4096 and so 2 bytes.
pub const SNAPSHOT_HEADER_MAX_LEN: usize = 20;

/// The longest entity update: id, flags and type (5 bytes each), and a 5-byte delta for
/// each of at most 31 fields.
pub const MAX_ENTITY_LEN: usize = 170;

/// [`MAX_FIELDS`] as an array length.
const FIELDS: usize = MAX_FIELDS as usize;

/// One entity's state: its type and its fields, which wrap at int32 (PROTOCOL
/// §Replication). Immutable once built; worlds and the server's records share it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Entity {
    kind: u32,
    count: FieldCount,
    /// The fields, then zeros to [`MAX_FIELDS`].
    fields: [i32; FIELDS],
}

impl Entity {
    /// An entity of type `kind` with `fields`.
    ///
    /// # Errors
    /// [`SimError::FieldCount`] for a field count outside `1..=31`.
    pub fn new(kind: u32, fields: &[i32]) -> Result<Self, SimError> {
        let count = u8::try_from(fields.len()).map_err(|_| SimError::FieldCount)?;
        let count = FieldCount::new(count)?;
        let mut all = [0_i32; FIELDS];
        for (dst, src) in all.iter_mut().zip(fields) {
            *dst = *src;
        }
        Ok(Self {
            kind,
            count,
            fields: all,
        })
    }

    /// The entity type.
    #[must_use]
    pub const fn kind(&self) -> u32 {
        self.kind
    }

    /// The fields, exactly the type's field count of them.
    #[must_use]
    pub fn fields(&self) -> &[i32] {
        let (head, _) = self
            .fields
            .split_at(usize::from(self.count.get()).min(FIELDS));
        head
    }

    /// A borrowed view, as the game's `priority` takes one.
    #[must_use]
    pub fn as_ref(&self) -> EntityRef<'_> {
        EntityRef {
            kind: self.kind,
            fields: self.fields(),
        }
    }
}

/// A client's reconstruction of the server's world at one snapshot tick, by entity id.
/// Only its content is observable, so it is ordered by id (C15 › Order of the per-client
/// records).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct World {
    entities: BTreeMap<EntityId, Arc<Entity>>,
}

impl World {
    /// The empty world, every baseline-less Snapshot's base.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entities: BTreeMap::new(),
        }
    }

    /// How many entities the world holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// Whether the world is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Entity `id`.
    #[must_use]
    pub fn get(&self, id: EntityId) -> Option<&Entity> {
        self.entities.get(&id).map(AsRef::as_ref)
    }

    /// Every entity, by id.
    pub fn iter(&self) -> impl Iterator<Item = (EntityId, &Entity)> {
        self.entities.iter().map(|(id, e)| (*id, e.as_ref()))
    }

    /// Removes entity `id`, reporting whether the world held it.
    pub(super) fn remove(&mut self, id: EntityId) -> bool {
        self.entities.remove(&id).is_some()
    }

    /// Stores entity `id`.
    pub(super) fn insert(&mut self, id: EntityId, entity: Entity) {
        self.entities.insert(id, Arc::new(entity));
    }
}

/// A Snapshot whose type byte has been read ([`super::decode_server_message`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotMsg<'a> {
    rest: &'a [u8],
}

/// A Snapshot's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotHeader {
    /// The snapshot's tick, at most [`MAX_INPUT_SEQ`] (TS `varUMax`), so the `+ 1` the
    /// client acknowledges it with stays a `u32`.
    pub tick: Tick,
    /// The tick of the world the update deltas against, older than `tick`; `None` for the
    /// empty world.
    pub baseline: Option<Tick>,
    /// The newest input sequence number the server had applied, `None` for none.
    pub last_processed_seq: Option<u32>,
}

/// A Snapshot's despawns and updates, not yet read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotBody<'a> {
    rest: &'a [u8],
}

impl<'a> SnapshotMsg<'a> {
    pub(super) const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    /// Reads the header (TS `onSnapshot`'s first reads), and checks `baselineTick < tick`.
    ///
    /// # Errors
    /// [`WireError::Codec`]: `OverMaximum` for a tick above [`MAX_INPUT_SEQ`], a truncated
    /// or non-canonical field, or `OutOfRange` for a baseline not older than the tick.
    pub fn header(&self) -> Result<(SnapshotHeader, SnapshotBody<'a>), WireError> {
        let mut r = Reader::new(self.rest);
        let tick =
            Tick::new(r.read_var_u32_max(MAX_INPUT_SEQ)?).map_err(|_| CodecError::OverMaximum)?;
        let baseline = tick_from_wire(r.read_tick_plus_one()?)?;
        let last_processed_seq = r.read_var_u32()?.checked_sub(1);
        if baseline.is_some_and(|b| b >= tick) {
            return Err(CodecError::OutOfRange.into());
        }
        let header = SnapshotHeader {
            tick,
            baseline,
            last_processed_seq,
        };
        Ok((
            header,
            SnapshotBody {
                rest: r.peek_rest(),
            },
        ))
    }
}

impl SnapshotBody<'_> {
    /// The body's unread bytes.
    pub(super) const fn rest(&self) -> &[u8] {
        self.rest
    }

    /// Decodes the body and applies it to `base`, the world at the header's baseline (the
    /// empty world for none), returning the new world (TS `onSnapshot` and `decodeEntity`):
    /// the despawns are removed, then each update is applied in order, to the world as the
    /// earlier ones left it, so a delta for an entity despawned or never sent is refused.
    /// A new entity, or a type change, deltas against zeros; fields wrap at int32.
    ///
    /// Atomic: `base` is never changed, and on an error no world is returned.
    ///
    /// # Errors
    /// [`WireError::Codec`] (`OverMaximum` for a count above 4096, `TrailingBytes`, or a
    /// truncated or non-canonical field); [`WireError::UnknownEntityType`] for a new
    /// entity's type the schema lacks; [`WireError::UnknownEntity`] for a delta to an entity
    /// the world does not hold; [`WireError::FieldMask`] for a mask bit at or above the
    /// type's field count. Each is checked in TS's order.
    pub fn apply(&self, base: &World, schema: &Schema) -> Result<World, WireError> {
        let mut r = Reader::new(self.rest);
        let mut world = base.clone();
        let despawns = r.read_var_u32_max(MAX_ENTITIES_PER_SNAPSHOT)?;
        for _ in 0..despawns {
            world.entities.remove(&EntityId::new(r.read_var_u32()?));
        }
        let updates = r.read_var_u32_max(MAX_ENTITIES_PER_SNAPSHOT)?;
        for _ in 0..updates {
            decode_entity(&mut r, &mut world, schema)?;
        }
        r.finish()?;
        Ok(world)
    }
}

/// An all-zero entity of a type the schema holds.
pub(super) const fn entity_fresh(kind: u32, count: FieldCount) -> Entity {
    Entity {
        kind,
        count,
        fields: [0; FIELDS],
    }
}

impl Entity {
    /// Applies a mask's deltas, canonical-only (P.13): a set bit whose delta is 0 is
    /// [`WireError::NonCanonical`], and a bit at or above the field count
    /// [`WireError::FieldMask`]. Fields wrap at int32.
    pub(super) fn apply_deltas(&mut self, mask: u32, r: &mut Reader<'_>) -> Result<(), WireError> {
        // A count is 1..=31, so the shift is exact.
        if mask.wrapping_shr(u32::from(self.count.get())) != 0 {
            return Err(WireError::FieldMask);
        }
        let mut bits = mask;
        for field in self.fields.iter_mut().take(usize::from(self.count.get())) {
            if bits & 1 == 1 {
                let delta = r.read_var_i32()?;
                if delta == 0 {
                    return Err(WireError::NonCanonical);
                }
                *field = field.wrapping_add(delta);
            }
            bits = bits.wrapping_shr(1);
        }
        Ok(())
    }
}

/// One update (TS `decodeEntity`).
fn decode_entity(r: &mut Reader<'_>, world: &mut World, schema: &Schema) -> Result<(), WireError> {
    let id = EntityId::new(r.read_var_u32()?);
    let flags = r.read_var_u32()?;
    let is_new = flags & 1 == 1;
    let mask = flags.wrapping_shr(1);
    let mut next = if is_new {
        let kind = r.read_var_u32()?;
        let count = schema
            .field_count(kind)
            .ok_or(WireError::UnknownEntityType)?;
        Entity {
            kind,
            count,
            fields: [0; FIELDS],
        }
    } else {
        **world.entities.get(&id).ok_or(WireError::UnknownEntity)?
    };
    // A count is 1..=31, so the shift is exact (TS `mask >>> fields.length !== 0`).
    if mask.wrapping_shr(u32::from(next.count.get())) != 0 {
        return Err(WireError::FieldMask);
    }
    let mut bits = mask;
    for field in next.fields.iter_mut().take(usize::from(next.count.get())) {
        if bits & 1 == 1 {
            *field = field.wrapping_add(r.read_var_i32()?);
        }
        bits = bits.wrapping_shr(1);
    }
    world.entities.insert(id, Arc::new(next));
    Ok(())
}

/// Writes entity `id`'s update from `base` (what the client holds for it, if anything) to
/// `next` (TS `encodeEntity`): a new entity, or one whose type changed, deltas against
/// zeros; each field that differs from its reference sets its mask bit and writes its
/// int32-wrapping delta.
///
/// It takes no schema (review M2-WP3 I): an entity whose type the client's schema lacks
/// is written, and the client refuses it. The server checks every entity against the
/// schema before it encodes one.
///
/// # Errors
/// [`CodecError::BufferTooSmall`]; nothing is written then.
pub fn encode_entity(
    w: &mut Writer<'_>,
    id: EntityId,
    base: Option<&Entity>,
    next: &Entity,
) -> Result<(), CodecError> {
    let reference = base.filter(|b| b.kind == next.kind);
    let is_new = reference.is_none();
    let zeros = [0_i32; FIELDS];
    let refs = reference.map_or(&zeros, |b| &b.fields);
    let count = usize::from(next.count.get());
    let mut mask = 0_u32;
    for (i, (n, b)) in next.fields.iter().zip(refs).take(count).enumerate() {
        if n != b {
            // i < 31, so the bit is in range.
            mask |= 1_u32.wrapping_shl(u32::try_from(i).map_err(|_| CodecError::OutOfRange)?);
        }
    }
    // mask < 2³¹, so mask × 2 + 1 fits a u32 (TS `mask * 2 + isNew`).
    let flags = mask.wrapping_shl(1) | u32::from(is_new);
    atomic(w, |w| {
        w.write_var_u32(id.get())?;
        w.write_var_u32(flags)?;
        if is_new {
            w.write_var_u32(next.kind)?;
        }
        let mut bits = mask;
        for (n, b) in next.fields.iter().zip(refs).take(count) {
            if bits & 1 == 1 {
                w.write_var_i32(n.wrapping_sub(*b))?;
            }
            bits = bits.wrapping_shr(1);
        }
        Ok(())
    })
}

/// Writes a Snapshot from its header and its pre-encoded despawn ids and updates (as TS's
/// server assembles one).
///
/// It trusts that `despawns` and `updates` hold exactly `despawn_count` and `update_count`
/// items, and checks no schema (review M2-WP3 I): its caller, the server, builds both
/// itself and checks the schema first.
///
/// # Errors
/// [`CodecError::OverMaximum`] for a count above 4096 or a `last_processed_seq` above
/// [`MAX_INPUT_SEQ`], [`CodecError::OutOfRange`] for a baseline not older than the tick,
/// as the decoder refuses them; [`CodecError::BufferTooSmall`]. Nothing is written then.
pub fn encode_snapshot(
    w: &mut Writer<'_>,
    header: &SnapshotHeader,
    despawn_count: u32,
    despawns: &[u8],
    update_count: u32,
    updates: &[u8],
) -> Result<(), CodecError> {
    if despawn_count > MAX_ENTITIES_PER_SNAPSHOT || update_count > MAX_ENTITIES_PER_SNAPSHOT {
        return Err(CodecError::OverMaximum);
    }
    if header.baseline.is_some_and(|b| b >= header.tick) {
        return Err(CodecError::OutOfRange);
    }
    let last = match header.last_processed_seq {
        None => 0,
        Some(s) if s <= MAX_INPUT_SEQ => s.wrapping_add(1),
        Some(_) => return Err(CodecError::OverMaximum),
    };
    atomic(w, |w| {
        w.write_u8(SNAPSHOT)?;
        w.write_var_u32(header.tick.get())?;
        w.write_tick_plus_one(super::tick_to_wire(header.baseline))?;
        w.write_var_u32(last)?;
        w.write_var_u32(despawn_count)?;
        w.write_bytes(despawns)?;
        w.write_var_u32(update_count)?;
        w.write_bytes(updates)
    })
}

/// Writes one despawned id.
///
/// # Errors
/// [`CodecError::BufferTooSmall`]; nothing is written then.
pub fn encode_despawn(w: &mut Writer<'_>, id: EntityId) -> Result<(), CodecError> {
    w.write_var_u32(id.get())
}

/// Builds a world from entities, for a test or a harness that holds one (a later entity
/// with an id already present replaces it).
impl FromIterator<(EntityId, Entity)> for World {
    fn from_iter<T: IntoIterator<Item = (EntityId, Entity)>>(iter: T) -> Self {
        Self {
            entities: iter.into_iter().map(|(id, e)| (id, Arc::new(e))).collect(),
        }
    }
}
