//! The lockstep messages of wire v2 (PROTOCOL v2 P.8, P.13; docs/m2/CONTRACTS.md C15v2).
//! Security-class (docs/m2/PLAN.md §3.1).
//!
//! Split by direction as v1's are: a server decodes only Inputs, a client only State and Confirm.
//! Every decoder is canonical-only, so an accepted message re-encodes byte for byte (P.13): v1's
//! leniencies, a set mask bit on an item equal to its reference above all, are FATAL here. Each
//! reads through the bounded `Reader`, caps every count before it reads an item, and returns only
//! [`WireError`]. Confirm's layout is v1's, so [`super::encode_confirm`] writes it.

use core::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::{self, ItemCodec, RunsError};
use netcore_sim::{MAX_PLAYERS, PlayerCount, Slot, StateCodec, Tick};

use super::{
    CONFIRM, Confirm, ConfirmStorage, INPUTS, InputStorage, MAX_CONFIRM_TICKS,
    MAX_INPUTS_PER_MESSAGE, MAX_STATE_BYTES, OUT_OF_RANGE, REASON_RESYNC, REASON_START, Reason,
    Rows, STATE, TickRate, WireError, atomic, encode_err, len, prefix, read_tick, split_type,
    write_tick,
};

/// A `simId` (PROTOCOL v2 P.9): 32 bytes.
pub type SimId = [u8; 32];

/// The first epoch no State may carry (P.8: `epoch × 2 + hasHash` is at most 2³² − 1).
pub const EPOCH_LIMIT: u32 = 1 << 31;

/// The most a v2 lockstep session's `history_ticks` and `max_lead_ticks` may be (P.8).
pub const MAX_WINDOW_TICKS: u32 = 1 << 14;

/// A State's bytes before its row and `state` field, at their widest: the type and reason, a `varU`
/// epoch, the `simId`, `varU` slot and count, `varU` tick rate (at most 1000), `varU` hash interval
/// and `tick+1`.
pub const STATE_FIXED_MAX: u32 = 1 + 1 + 5 + 32 + 1 + 1 + 2 + 5 + 5;

/// A v2 State's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateHeaderV2 {
    /// Why the state was sent.
    pub reason: Reason,
    /// The connection's epoch: 0 for a start State, the previous State's + 1 for a resync (P.8).
    pub epoch: u32,
    /// The sim the session runs.
    pub sim_id: SimId,
    /// The receiving client's slot, below `player_count`.
    pub slot: Slot,
    /// The session's player count.
    pub player_count: PlayerCount,
    /// The session's tick rate.
    pub tick_rate: TickRate,
    /// Ticks between hash reports, at least 1.
    pub hash_interval: NonZeroU32,
    /// The tick the state is at, `None` before the first commit.
    pub tick: Option<Tick>,
}

/// A decoded v2 State.
#[derive(Debug, PartialEq, Eq)]
pub struct StateV2<'s, S, I> {
    /// The header.
    pub header: StateHeaderV2,
    /// The row committed at `header.tick`, one input per slot.
    pub last_inputs: &'s [I],
    /// The sim state.
    pub state: S,
}

/// A v2 Inputs' hash report: the low 16 bits of its tick, and the hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashReportV2 {
    /// `hashLow`.
    pub low: u16,
    /// FNV-1a 32 of the client's confirmed state at that tick.
    pub hash: u32,
}

/// A decoded v2 Inputs.
#[derive(Debug, PartialEq, Eq)]
pub struct InputsV2<'s, I> {
    /// `startLow`: the first input's tick, low 16 bits.
    pub start_low: u16,
    /// `confirmedLow`: the client's confirmed tick, low 16 bits, or `None` before its first.
    pub confirmed_low: Option<u16>,
    /// The inputs, at most 32.
    pub inputs: &'s [I],
    /// The epoch of the newest State the client has applied.
    pub epoch: u32,
    /// The hash report, if any.
    pub hash: Option<HashReportV2>,
}

/// The value congruent to `low` modulo 2¹⁶ in `[T − 2¹⁵, T + 2¹⁵)`, `T` the commit head (−1 before
/// the first commit), P.8's lockstep rule.
///
/// # Errors
/// [`WireError::TickBelowZero`] for a value below 0, which P.8 makes FATAL.
pub fn reconstruct_tick(low: u16, head: Option<Tick>) -> Result<i64, WireError> {
    const SPAN: i64 = 1 << 16;
    const HALF: i64 = 1 << 15;
    let t = head.map_or(-1, |h| i64::from(h.get()));
    // t is in −1..2³², so every sum below fits i64.
    let floor = t.wrapping_sub(HALF);
    let v = floor.wrapping_add(i64::from(low).wrapping_sub(floor).rem_euclid(SPAN));
    if v < 0 {
        return Err(WireError::TickBelowZero);
    }
    Ok(v)
}

/// P.13's rule for a run just decoded from `raw`: a set bit marks a changed item.
fn check_run<C: ItemCodec>(codec: &C, raw: &[u8], items: &[C::Item]) -> Result<(), WireError> {
    let mask = Reader::new(raw).read_var_u32()?;
    let mut bits = mask.wrapping_shr(1);
    for pair in items.windows(2) {
        if let [older, newer] = pair
            && bits & 1 != 0
            && codec.equals(older, newer)
        {
            return Err(WireError::NonCanonicalMask);
        }
        bits = bits.wrapping_shr(1);
    }
    Ok(())
}

/// P.13's rule for a row just decoded from `raw` against `prev`.
fn check_row<C: ItemCodec>(
    codec: &C,
    raw: &[u8],
    row: &[C::Item],
    prev: Option<&[C::Item]>,
) -> Result<(), WireError> {
    let Some(prev) = prev else {
        return Ok(());
    };
    let mut bits = Reader::new(raw).read_var_u32()?;
    for (item, older) in row.iter().zip(prev) {
        if bits & 1 != 0 && codec.equals(item, older) {
            return Err(WireError::NonCanonicalMask);
        }
        bits = bits.wrapping_shr(1);
    }
    Ok(())
}

/// A v2 State's `simId`, read before anything the sim's own codec would have to accept: a client
/// that does not run the sim closes `incompatible` before stepping (P.8), and a foreign sim's state
/// need not decode under this one's codec.
///
/// # Errors
/// [`WireError::Empty`], [`WireError::UnexpectedType`], or [`WireError::Codec`] for a reason or
/// epoch out of range, or a truncated header.
pub fn state_sim_id(msg: &[u8]) -> Result<SimId, WireError> {
    let mut r = split_type(msg, STATE)?;
    read_reason_and_epoch(&mut r)?;
    Ok(r.read_array()?)
}

fn read_reason_and_epoch(r: &mut Reader<'_>) -> Result<(Reason, u32), WireError> {
    let reason = match r.read_u8()? {
        REASON_START => Reason::Start,
        REASON_RESYNC => Reason::Resync,
        _ => return Err(OUT_OF_RANGE),
    };
    let epoch = r.read_var_u32()?;
    if epoch >= EPOCH_LIMIT {
        return Err(OUT_OF_RANGE);
    }
    Ok((reason, epoch))
}

/// Decodes a v2 State (a client's decoder).
///
/// # Errors
/// As v1's [`super::decode_state`], with an epoch at or above 2³¹ `Codec(OutOfRange)`.
pub fn decode_state_v2<'s, C: ItemCodec, SC: StateCodec>(
    input_codec: &C,
    state_codec: &SC,
    msg: &[u8],
    storage: &'s mut InputStorage<C::Item>,
) -> Result<StateV2<'s, SC::State, C::Item>, WireError> {
    let mut r = split_type(msg, STATE)?;
    let (reason, epoch) = read_reason_and_epoch(&mut r)?;
    let sim_id: SimId = r.read_array()?;
    let slot = r.read_var_u32()?;
    let count = r.read_var_u32()?;
    if count < 1 || count > u32::from(MAX_PLAYERS) || slot >= count {
        return Err(OUT_OF_RANGE);
    }
    let player_count = u8::try_from(count)
        .ok()
        .and_then(|n| PlayerCount::new(n).ok())
        .ok_or(OUT_OF_RANGE)?;
    let slot = u8::try_from(slot)
        .ok()
        .and_then(|n| Slot::new(n).ok())
        .ok_or(OUT_OF_RANGE)?;
    let rate = r.read_var_u32()?;
    let interval = r.read_var_u32()?;
    let (Some(tick_rate), Some(hash_interval)) = (TickRate::new(rate), NonZeroU32::new(interval))
    else {
        return Err(OUT_OF_RANGE);
    };
    let tick = read_tick(&mut r)?;
    let out = prefix(&mut storage.items, usize::from(player_count.get()))?;
    runs::decode_row(input_codec, &mut r, out, None)?;
    let field = r.read_var_bytes(MAX_STATE_BYTES)?;
    let mut sr = Reader::new(field);
    let state = state_codec.decode(&mut sr)?;
    sr.finish()?;
    r.finish()?;
    Ok(StateV2 {
        header: StateHeaderV2 {
            reason,
            epoch,
            sim_id,
            slot,
            player_count,
            tick_rate,
            hash_interval,
            tick,
        },
        last_inputs: out,
        state,
    })
}

/// Writes a v2 State's per-client part, everything up to and including the `state` field's length:
/// C13's `send_shared` prefix, whose body is the state's `state_len` bytes.
///
/// # Errors
/// [`WireError::Codec`]: `BufferTooSmall`, `OutOfRange` for a row that is not one input per player
/// or an epoch at or above 2³¹, `OverMaximum` for a state over [`MAX_STATE_BYTES`]. Nothing is
/// written then.
pub fn encode_state_prefix_v2<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    header: &StateHeaderV2,
    last_inputs: &[C::Item],
    state_len: u32,
) -> Result<(), WireError> {
    if last_inputs.len() != usize::from(header.player_count.get()) || header.epoch >= EPOCH_LIMIT {
        return Err(OUT_OF_RANGE);
    }
    if state_len > MAX_STATE_BYTES {
        return Err(WireError::Codec(CodecError::OverMaximum));
    }
    atomic(w, |w| {
        w.write_u8(STATE)?;
        w.write_u8(header.reason.byte())?;
        w.write_var_u32(header.epoch)?;
        w.write_bytes(&header.sim_id)?;
        w.write_var_u32(u32::from(header.slot.get()))?;
        w.write_var_u32(u32::from(header.player_count.get()))?;
        w.write_var_u32(header.tick_rate.get())?;
        w.write_var_u32(header.hash_interval.get())?;
        write_tick(w, header.tick)?;
        runs::encode_row(codec, w, last_inputs, None).map_err(encode_err)?;
        w.write_var_u32(state_len)?;
        Ok(())
    })
}

/// Writes a whole v2 State.
///
/// # Errors
/// As [`encode_state_prefix_v2`]. Nothing is written then.
pub fn encode_state_v2<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    header: &StateHeaderV2,
    last_inputs: &[C::Item],
    state: &[u8],
) -> Result<(), WireError> {
    let n = u32::try_from(state.len()).map_err(|_| WireError::Codec(CodecError::OverMaximum))?;
    atomic(w, |w| {
        encode_state_prefix_v2(codec, w, header, last_inputs, n)?;
        Ok(w.write_bytes(state)?)
    })
}

/// Decodes a v2 Inputs (the server's only v2 decoder). Reconstructing its ticks and judging its
/// epoch take the server's state, so the server does both.
///
/// # Errors
/// [`WireError::Empty`], [`WireError::UnexpectedType`], [`WireError::Codec`] (`OverMaximum` for a
/// count over 32, `TrailingBytes` after the message), [`WireError::Runs`], or
/// [`WireError::NonCanonicalMask`] for a set bit on an unchanged input.
pub fn decode_inputs_v2<'s, C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    storage: &'s mut InputStorage<C::Item>,
) -> Result<InputsV2<'s, C::Item>, WireError> {
    let mut r = split_type(msg, INPUTS)?;
    let head = r.read_var_u32()?;
    let count = head.wrapping_shr(1);
    if count > MAX_INPUTS_PER_MESSAGE {
        return Err(WireError::Codec(CodecError::OverMaximum));
    }
    let start_low = r.read_u16()?;
    let confirmed_low = if head & 1 == 1 {
        Some(r.read_u16()?)
    } else {
        None
    };
    let out = prefix(&mut storage.items, len(count)?)?;
    let raw = r.peek_rest();
    runs::decode_run(codec, &mut r, out)?;
    check_run(codec, raw, out)?;
    let tail = r.read_var_u32()?;
    let hash = if tail & 1 == 1 {
        let low = r.read_u16()?;
        let hash = r.read_u32()?;
        Some(HashReportV2 { low, hash })
    } else {
        None
    };
    r.finish()?;
    Ok(InputsV2 {
        start_low,
        confirmed_low,
        inputs: out,
        epoch: tail.wrapping_shr(1),
        hash,
    })
}

/// Writes a v2 Inputs.
///
/// # Errors
/// [`WireError::Codec`]: `BufferTooSmall`, or `OutOfRange` for an epoch at or above 2³¹;
/// [`WireError::Runs`] `TooManyItems` above 32 inputs. Nothing is written then.
pub fn encode_inputs_v2<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    m: &InputsV2<'_, C::Item>,
) -> Result<(), WireError> {
    let count = u32::try_from(m.inputs.len())
        .ok()
        .filter(|&n| n <= MAX_INPUTS_PER_MESSAGE)
        .ok_or(WireError::Runs(RunsError::TooManyItems))?;
    if m.epoch >= EPOCH_LIMIT {
        return Err(OUT_OF_RANGE);
    }
    atomic(w, |w| {
        w.write_u8(INPUTS)?;
        // count ≤ 32 and epoch < 2³¹, so neither doubling overflows.
        w.write_var_u32(
            count
                .wrapping_mul(2)
                .wrapping_add(u32::from(m.confirmed_low.is_some())),
        )?;
        w.write_u16(m.start_low)?;
        if let Some(c) = m.confirmed_low {
            w.write_u16(c)?;
        }
        runs::encode_run(codec, w, m.inputs).map_err(encode_err)?;
        w.write_var_u32(
            m.epoch
                .wrapping_mul(2)
                .wrapping_add(u32::from(m.hash.is_some())),
        )?;
        if let Some(h) = m.hash {
            w.write_u16(h.low)?;
            w.write_u32(h.hash)?;
        }
        Ok(())
    })
}

/// Decodes a v2 Confirm (a client's decoder) for a session of `player_count` players.
///
/// # Errors
/// As v1's [`super::decode_confirm`], and [`WireError::NonCanonicalMask`] for a set bit on an item
/// equal to the previous row's.
pub fn decode_confirm_v2<'s, C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    player_count: PlayerCount,
    storage: &'s mut ConfirmStorage<C::Item>,
) -> Result<Confirm<'s, C::Item>, WireError> {
    let too_many = WireError::Runs(RunsError::TooManyItems);
    let mut r = split_type(msg, CONFIRM)?;
    let highest_input_tick = read_tick(&mut r)?;
    let head = read_tick(&mut r)?;
    let start_tick = r.read_var_u32()?;
    let count = r.read_var_u32_max(MAX_CONFIRM_TICKS)?;
    let pc = usize::from(player_count.get());
    let total = len(count)?.checked_mul(pc).ok_or(too_many)?;
    let out = prefix(&mut storage.items, total)?;
    let mut done = 0_usize;
    while done < total {
        let (before, rest) = out.split_at_mut(done);
        let cur = prefix(rest, pc)?;
        let prev: Option<&[C::Item]> = match done.checked_sub(pc) {
            None => None,
            Some(p) => Some(before.get(p..).ok_or(too_many)?),
        };
        let raw = r.peek_rest();
        runs::decode_row(codec, &mut r, cur, prev)?;
        check_row(codec, raw, cur, prev)?;
        done = done.checked_add(pc).ok_or(too_many)?;
    }
    r.finish()?;
    if count > 0 {
        let last = u64::from(start_tick)
            .checked_add(u64::from(count))
            .and_then(|v| v.checked_sub(1))
            .ok_or(OUT_OF_RANGE)?;
        if head.is_none_or(|h| last > u64::from(h.get())) {
            return Err(OUT_OF_RANGE);
        }
    }
    Ok(Confirm {
        highest_input_tick,
        head,
        start_tick,
        rows: Rows {
            items: &*out,
            player_count,
            count: len(count)?,
        },
    })
}

#[cfg(test)]
mod tests;
