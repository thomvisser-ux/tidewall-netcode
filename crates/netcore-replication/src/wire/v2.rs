//! The replication messages of wire v2 (PROTOCOL v2 P.8, P.13; docs/m2/CONTRACTS.md C15v2).
//! Security-class (docs/m2/PLAN.md §3.1). Owned by M2-WP16.
//!
//! Beside v1's codecs and split by direction as they are: the server decodes only Input, a
//! client only Welcome and Snapshot. Every decoder is canonical-only: it accepts exactly the
//! bytes the canonical encoder produces, and for a Snapshot, whose update and despawn order
//! follow the sender's priorities, that holds up to those orders (V6). Any other message is
//! the model's `Fatal`. Only [`WireError`] escapes.

use alloc::collections::BTreeSet;
use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer, decode_var_u32};
use netcore_base::runs::{ItemCodec, RunsError, decode_run, encode_run};
use netcore_sim::{EntityId, Schema, Tick};

use super::input::INPUTS_PER_PACKET;
use super::snapshot::{Entity, SnapshotBody, SnapshotMsg, World, entity_fresh};
use super::welcome::TickRate;
use super::{
    INPUT, MAX_ENTITIES_PER_SNAPSHOT, MAX_INPUT_SEQ, MAX_INPUTS_PER_PACKET, SNAPSHOT, WELCOME,
    WireError, atomic, tick_from_wire, tick_to_wire,
};

/// A `simId`'s length (P.9).
pub const SIM_ID_LEN: usize = 32;
/// The highest `maxWorldEntities` (P.9).
pub const MAX_WORLD_ENTITIES: u32 = 1 << 20;
/// The longest v2 Welcome: v1's 13 bytes, the `simId`, and a `maxWorldEntities` of at most
/// 2²⁰, 3 bytes.
pub const WELCOME_V2_MAX_LEN: usize = 48;
/// The anchor and every d have magnitude below this (P.8).
pub const VIEW_RANGE: u32 = 1 << 20;
/// How far a reconstruction looks either side of its reference (P.8).
const HALF_WINDOW: i64 = 1 << 15;
/// The 16-bit fields' modulus.
const WINDOW: i64 = 1 << 16;
/// The d values one Input can carry: one fewer than its inputs.
const MAX_DELTAS: usize = 15;

/// A decoded v2 Welcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WelcomeV2 {
    /// The server's tick rate.
    pub tick_rate: TickRate,
    /// A snapshot every this many ticks.
    pub snapshot_every_ticks: NonZeroU32,
    /// The server's tick at the join, `None` before its first tick.
    pub server_tick: Option<Tick>,
    /// The game this session runs.
    pub sim_id: [u8; SIM_ID_LEN],
    /// The most entities a client's world holds in this session, `1..=2²⁰`.
    pub max_world_entities: NonZeroU32,
}

/// Writes a v2 Welcome.
///
/// # Errors
/// [`CodecError::OutOfRange`] for a `maxWorldEntities` above 2²⁰, as the decoder refuses it;
/// [`CodecError::BufferTooSmall`]. Nothing is written then.
pub fn encode_welcome_v2(w: &mut Writer<'_>, welcome: &WelcomeV2) -> Result<(), CodecError> {
    if welcome.max_world_entities.get() > MAX_WORLD_ENTITIES {
        return Err(CodecError::OutOfRange);
    }
    atomic(w, |w| {
        w.write_u8(WELCOME)?;
        w.write_var_u32(welcome.tick_rate.get())?;
        w.write_var_u32(welcome.snapshot_every_ticks.get())?;
        w.write_tick_plus_one(tick_to_wire(welcome.server_tick))?;
        w.write_bytes(&welcome.sim_id)?;
        w.write_var_u32(welcome.max_world_entities.get())
    })
}

/// A server message as a v2 client splits it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerMessageV2<'a> {
    /// A Welcome, decoded.
    Welcome(WelcomeV2),
    /// A Snapshot, its type byte read and nothing else: P.8's "as v1".
    Snapshot(SnapshotMsg<'a>),
}

/// Splits a server message by its first byte, decoding a Welcome whole.
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but Welcome's and
/// Snapshot's; for a Welcome, [`WireError::Codec`]: a truncated or non-canonical field,
/// trailing bytes, or `OutOfRange` for a `tickRate`, `snapshotEveryTicks` or
/// `maxWorldEntities` outside its domain.
pub fn decode_server_message_v2(msg: &[u8]) -> Result<ServerMessageV2<'_>, WireError> {
    let (&kind, rest) = msg.split_first().ok_or(WireError::Empty)?;
    match kind {
        WELCOME => decode_welcome_body(rest).map(ServerMessageV2::Welcome),
        SNAPSHOT => Ok(ServerMessageV2::Snapshot(SnapshotMsg::new(rest))),
        other => Err(WireError::UnexpectedType(other)),
    }
}

fn decode_welcome_body(body: &[u8]) -> Result<WelcomeV2, WireError> {
    let mut r = Reader::new(body);
    let tick_rate = TickRate::new(r.read_var_u32()?)?;
    let every = NonZeroU32::new(r.read_var_u32()?).ok_or(CodecError::OutOfRange)?;
    let server_tick = tick_from_wire(r.read_tick_plus_one()?)?;
    let sim_id = r.read_array::<SIM_ID_LEN>()?;
    let cap = r.read_var_u32()?;
    let max_world_entities = NonZeroU32::new(cap)
        .filter(|c| c.get() <= MAX_WORLD_ENTITIES)
        .ok_or(CodecError::OutOfRange)?;
    r.finish()?;
    Ok(WelcomeV2 {
        tick_rate,
        snapshot_every_ticks: every,
        server_tick,
        sim_id,
        max_world_entities,
    })
}

/// A decoded v2 Input's header; its inputs are in the caller's storage, the first
/// [`InputV2::count`] of it, oldest first. Stateless: the receiver reconstructs the 16-bit
/// fields with [`reconstruct_seq`] and [`reconstruct_ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputV2 {
    /// `newestSeq`'s low 16 bits.
    pub newest_seq_low: u16,
    /// How many inputs the message carries, at most 16.
    pub count: u8,
    /// The acknowledgement's low 16 bits; `None`: no view run, and every input is viewless.
    pub ack_low: Option<u16>,
    /// k: how many of the oldest inputs have no view.
    pub viewless: u8,
    anchor: Option<i32>,
    /// d₁ ..= d_(m−1), zero where the mask bit is clear.
    deltas: [i32; MAX_DELTAS],
}

impl InputV2 {
    /// Each input's claimed view in 1/256 ticks, oldest first, for the reconstructed `ack`
    /// (P.8); `None` for a viewless input, and for an index at or past [`Self::count`]. 64-bit
    /// signed arithmetic: `ack × 256` is below 2⁴⁰, and each of at most 16 terms is below 2²¹,
    /// so nothing wraps. The claim is not clamped: the server does that when it applies it.
    #[must_use]
    pub fn views(&self, ack: Tick) -> [Option<i64>; INPUTS_PER_PACKET] {
        let mut out = [None; INPUTS_PER_PACKET];
        let Some(anchor) = self.anchor else {
            return out;
        };
        let mut view = i64::from(ack.get())
            .wrapping_mul(256)
            .wrapping_sub(i64::from(anchor));
        let first = usize::from(self.viewless);
        let last = usize::from(self.count);
        let mut deltas = self.deltas.iter();
        for slot in out.get_mut(first..last).into_iter().flatten().rev() {
            *slot = Some(view);
            let d = deltas.next().map_or(0, |d| i64::from(*d));
            view = view.wrapping_sub(256).wrapping_sub(d);
        }
        out
    }

    /// Whether the view run holds more than one non-zero d (`view_unsteady`, P.8's steady
    /// rule; never FATAL).
    #[must_use]
    pub fn unsteady(&self) -> bool {
        self.deltas.iter().filter(|d| **d != 0).count() > 1
    }
}

/// Decodes a client's v2 Input (P.8; P.13's runs rule).
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`]; [`WireError::Codec`] for a truncated
/// or non-canonical field, a `count` over 16, or trailing bytes; [`WireError::Runs`] for a run
/// that breaks a mask rule or an input the game's codec refuses; [`WireError::NonCanonical`]
/// for a set bit on an item equal to its reference, or a set view bit whose d is 0;
/// [`WireError::ViewRun`] for a k outside `1..=n`, a mask bit at or above m − 1, or an anchor
/// or d of magnitude 2²⁰ or more. On an error the inputs in `out` are unspecified.
pub fn decode_input_v2<C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    out: &mut [C::Item; INPUTS_PER_PACKET],
) -> Result<InputV2, WireError> {
    let (&kind, body) = msg.split_first().ok_or(WireError::Empty)?;
    if kind != INPUT {
        return Err(WireError::UnexpectedType(kind));
    }
    let mut r = Reader::new(body);
    let newest_seq_low = r.read_u16()?;
    let head = r.read_var_u32()?;
    let n = head.wrapping_shr(1);
    if n > MAX_INPUTS_PER_PACKET {
        return Err(CodecError::OverMaximum.into());
    }
    let count = u8::try_from(n).map_err(|_| CodecError::OverMaximum)?;
    let items = out
        .get_mut(..usize::from(count))
        .ok_or(CodecError::OverMaximum)?;
    let (run_mask, _) = decode_var_u32(r.peek_rest())?;
    decode_run(codec, &mut r, items)?;
    let mut prev: Option<&C::Item> = None;
    let mut bits = run_mask;
    for item in items.iter() {
        if bits & 1 == 1 && prev.is_some_and(|p| codec.equals(item, p)) {
            return Err(WireError::NonCanonical);
        }
        prev = Some(item);
        bits = bits.wrapping_shr(1);
    }
    let mut msg = InputV2 {
        newest_seq_low,
        count,
        ack_low: None,
        viewless: count,
        anchor: None,
        deltas: [0; MAX_DELTAS],
    };
    if head & 1 == 0 {
        r.finish()?;
        return Ok(msg);
    }
    msg.ack_low = Some(r.read_u16()?);
    msg.viewless = 0;
    if count == 0 {
        r.finish()?;
        return Ok(msg);
    }
    let flags = r.read_var_u32()?;
    let mask = flags.wrapping_shr(1);
    if flags & 1 == 1 {
        let k = r.read_var_u32()?;
        if k < 1 || k > n {
            return Err(WireError::ViewRun);
        }
        msg.viewless = u8::try_from(k).map_err(|_| WireError::ViewRun)?;
    }
    // m ≤ 16, so the shift is exact; with m ≤ 1 no bit is allowed at all.
    let m = n.wrapping_sub(u32::from(msg.viewless));
    let bits_allowed = if m == 0 { 0 } else { m.wrapping_sub(1) };
    if mask.wrapping_shr(bits_allowed) != 0 {
        return Err(WireError::ViewRun);
    }
    if m > 0 {
        msg.anchor = Some(read_view_term(&mut r)?);
    }
    let mut bits = mask;
    let terms = usize::try_from(bits_allowed).map_err(|_| WireError::ViewRun)?;
    for d in msg.deltas.iter_mut().take(terms) {
        if bits & 1 == 1 {
            *d = read_view_term(&mut r)?;
            if *d == 0 {
                return Err(WireError::NonCanonical);
            }
        }
        bits = bits.wrapping_shr(1);
    }
    r.finish()?;
    Ok(msg)
}

fn read_view_term(r: &mut Reader<'_>) -> Result<i32, WireError> {
    let v = r.read_var_i32()?;
    if v.unsigned_abs() >= VIEW_RANGE {
        return Err(WireError::ViewRun);
    }
    Ok(v)
}

/// P.8's `newestSeq`: the value congruent to `low` modulo 2¹⁶ in `[R − 2¹⁵, R + 2¹⁵)`, R the
/// highest received on the connection (0 before any).
///
/// # Errors
/// [`WireError::SeqRange`] below 0 or above [`MAX_INPUT_SEQ`].
pub fn reconstruct_seq(low: u16, highest: u32) -> Result<u32, WireError> {
    // Each term is within ±2³³, so nothing wraps in an i64.
    let floor = i64::from(highest).wrapping_sub(HALF_WINDOW);
    let v = floor.wrapping_add(i64::from(low).wrapping_sub(floor).rem_euclid(WINDOW));
    u32::try_from(v)
        .ok()
        .filter(|s| *s <= MAX_INPUT_SEQ)
        .ok_or(WireError::SeqRange)
}

/// P.8's acknowledgement: `T − ((T − ackLow) mod 2¹⁶)`, T the server's tick now.
///
/// # Errors
/// [`WireError::AckBeyondTick`] with no server tick yet, or for a result below 0.
pub fn reconstruct_ack(low: u16, server_tick: Option<Tick>) -> Result<Tick, WireError> {
    let t = i64::from(server_tick.ok_or(WireError::AckBeyondTick)?.get());
    let ack = t.wrapping_sub(t.wrapping_sub(i64::from(low)).rem_euclid(WINDOW));
    u32::try_from(ack)
        .ok()
        .and_then(|a| Tick::new(a).ok())
        .ok_or(WireError::AckBeyondTick)
}

/// What [`encode_input_v2`] writes. `views` has one entry per input, oldest first: `None` for
/// a viewless input, which only the oldest may be.
#[derive(Clone, Copy, Debug)]
pub struct InputV2Fields<'a, I> {
    /// The sequence number of the last input.
    pub newest_seq: u32,
    /// The inputs, oldest first, at most 16.
    pub inputs: &'a [I],
    /// The newest snapshot the client acknowledges.
    pub ack: Option<Tick>,
    /// Each input's claimed view in 1/256 ticks.
    pub views: &'a [Option<i64>],
}

/// Writes a canonical v2 Input.
///
/// # Errors
/// [`WireError::ViewRun`] for an anchor or d of magnitude 2²⁰ or more: a view too far from its
/// ack to encode, which closes the client `stalled` (P.8). [`WireError::Codec`]:
/// `OverMaximum` for more than 16 inputs or a `newest_seq` above [`MAX_INPUT_SEQ`],
/// `OutOfRange` for more inputs than `newest_seq + 1`, for views that do not line up with the
/// inputs, for a view with no ack, or for a viewless input after one with a view;
/// `BufferTooSmall`, or the game codec's own error. Nothing is written then.
pub fn encode_input_v2<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    fields: &InputV2Fields<'_, C::Item>,
) -> Result<(), WireError> {
    let n = u32::try_from(fields.inputs.len()).map_err(|_| CodecError::OverMaximum)?;
    if n > MAX_INPUTS_PER_PACKET || fields.newest_seq > MAX_INPUT_SEQ {
        return Err(CodecError::OverMaximum.into());
    }
    if u64::from(n) > u64::from(fields.newest_seq).wrapping_add(1)
        || fields.views.len() != fields.inputs.len()
    {
        return Err(CodecError::OutOfRange.into());
    }
    let k = fields.views.iter().take_while(|v| v.is_none()).count();
    let tail = fields.views.get(k..).ok_or(CodecError::OutOfRange)?;
    let mut views = [0_i64; INPUTS_PER_PACKET];
    for (slot, v) in views.iter_mut().zip(tail) {
        *slot = v.ok_or(CodecError::OutOfRange)?;
    }
    let views = views.get(..tail.len()).ok_or(CodecError::OutOfRange)?;
    if fields.ack.is_none() && !views.is_empty() {
        return Err(CodecError::OutOfRange.into());
    }
    let run = ViewRun::of(fields.ack, views)?;
    let low = |v: u32| u16::try_from(v & 0xFFFF).map_err(|_| CodecError::OutOfRange);
    let mut runs_error = None;
    let wrote = atomic(w, |w| {
        w.write_u8(INPUT)?;
        // Only the low 16 bits travel (P.8).
        w.write_u16(low(fields.newest_seq)?)?;
        w.write_var_u32(n.wrapping_mul(2) | u32::from(fields.ack.is_some()))?;
        encode_run(codec, w, fields.inputs).map_err(|e| match e {
            RunsError::Codec(c) => c,
            other => {
                runs_error = Some(other);
                CodecError::OverMaximum
            }
        })?;
        let Some(ack) = fields.ack else {
            return Ok(());
        };
        w.write_u16(low(ack.get())?)?;
        if n == 0 {
            return Ok(());
        }
        w.write_var_u32(run.mask.wrapping_mul(2) | u32::from(k > 0))?;
        if k > 0 {
            w.write_var_u32(u32::try_from(k).map_err(|_| CodecError::OutOfRange)?)?;
        }
        if let Some(anchor) = run.anchor {
            w.write_var_i32(anchor)?;
        }
        for d in run.deltas.iter().filter(|d| **d != 0) {
            w.write_var_i32(*d)?;
        }
        Ok(())
    });
    if let Some(e) = runs_error {
        return Err(WireError::Runs(e));
    }
    wrote.map_err(WireError::from)
}

/// A view run's parts, checked for range.
struct ViewRun {
    mask: u32,
    anchor: Option<i32>,
    deltas: [i32; MAX_DELTAS],
}

impl ViewRun {
    fn of(ack: Option<Tick>, views: &[i64]) -> Result<Self, WireError> {
        let mut run = Self {
            mask: 0,
            anchor: None,
            deltas: [0; MAX_DELTAS],
        };
        let (Some(ack), Some(&newest)) = (ack, views.last()) else {
            return Ok(run);
        };
        let anchor = i64::from(ack.get())
            .wrapping_mul(256)
            .checked_sub(newest)
            .ok_or(WireError::ViewRun)?;
        run.anchor = Some(view_term(anchor)?);
        let mut later = newest;
        let mut bit = 1_u32;
        for (slot, earlier) in run.deltas.iter_mut().zip(views.iter().rev().skip(1)) {
            let d = later
                .checked_sub(256)
                .and_then(|v| v.checked_sub(*earlier))
                .ok_or(WireError::ViewRun)?;
            *slot = view_term(d)?;
            if d != 0 {
                run.mask |= bit;
            }
            bit = bit.wrapping_shl(1);
            later = *earlier;
        }
        Ok(run)
    }
}

fn view_term(v: i64) -> Result<i32, WireError> {
    i32::try_from(v)
        .ok()
        .filter(|x| x.unsigned_abs() < VIEW_RANGE)
        .ok_or(WireError::ViewRun)
}

impl SnapshotBody<'_> {
    /// The despawn ids in the order they travelled, for tests of the order a server writes them in.
    #[cfg(test)]
    pub(crate) fn despawn_ids(&self) -> Result<alloc::vec::Vec<EntityId>, WireError> {
        let mut r = Reader::new(self.rest());
        let n = r.read_var_u32_max(MAX_ENTITIES_PER_SNAPSHOT)?;
        (0..n)
            .map(|_| Ok(EntityId::new(r.read_var_u32()?)))
            .collect()
    }

    /// Decodes the body and applies it to `base`, canonical-only (P.13): no despawn of an
    /// entity `base` does not hold or a repeated one; no update id repeated, or also
    /// despawned; `isNew` never on an entity `base` holds with the same type; no update that
    /// is not new with an empty mask; no set bit whose delta is 0; and a world of at most
    /// `max_world` entities. Atomic, as [`SnapshotBody::apply`].
    ///
    /// # Errors
    /// [`WireError::NonCanonical`] for those; [`WireError::WorldCap`] for the world's size;
    /// [`WireError::Codec`], [`WireError::UnknownEntityType`], [`WireError::UnknownEntity`]
    /// and [`WireError::FieldMask`] as [`SnapshotBody::apply`].
    pub fn apply_v2(
        &self,
        base: &World,
        schema: &Schema,
        max_world: u32,
    ) -> Result<World, WireError> {
        let mut r = Reader::new(self.rest());
        let mut world = base.clone();
        let despawns = r.read_var_u32_max(MAX_ENTITIES_PER_SNAPSHOT)?;
        for _ in 0..despawns {
            if !world.remove(EntityId::new(r.read_var_u32()?)) {
                return Err(WireError::NonCanonical);
            }
        }
        let updates = r.read_var_u32_max(MAX_ENTITIES_PER_SNAPSHOT)?;
        let mut updated = BTreeSet::new();
        for _ in 0..updates {
            let id = EntityId::new(r.read_var_u32()?);
            let prev = base.get(id);
            // In the base and out of the world so far: this snapshot despawned it.
            if !updated.insert(id) || (prev.is_some() && world.get(id).is_none()) {
                return Err(WireError::NonCanonical);
            }
            let next = decode_update_v2(&mut r, prev, schema)?;
            world.insert(id, next);
        }
        if u64::try_from(world.len()).map_err(|_| WireError::WorldCap)? > u64::from(max_world) {
            return Err(WireError::WorldCap);
        }
        r.finish()?;
        Ok(world)
    }
}

/// One canonical update against `prev`, what the reference world holds for its id.
fn decode_update_v2(
    r: &mut Reader<'_>,
    prev: Option<&Entity>,
    schema: &Schema,
) -> Result<Entity, WireError> {
    let flags = r.read_var_u32()?;
    let mask = flags.wrapping_shr(1);
    let mut next = if flags & 1 == 1 {
        let kind = r.read_var_u32()?;
        let count = schema
            .field_count(kind)
            .ok_or(WireError::UnknownEntityType)?;
        if prev.is_some_and(|p| p.kind() == kind) {
            return Err(WireError::NonCanonical);
        }
        entity_fresh(kind, count)
    } else {
        let held = *prev.ok_or(WireError::UnknownEntity)?;
        if mask == 0 {
            return Err(WireError::NonCanonical);
        }
        held
    };
    next.apply_deltas(mask, r)?;
    Ok(next)
}
