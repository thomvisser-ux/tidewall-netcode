//! Input (PROTOCOL §Replication: `0x21 varU newestSeq | varU count(≤16) | run inputs |
//! ackSnapshotTick+1 | varU floor(viewTick × 256)`). The server's decoder of client bytes
//! and the client's encoder. Owned by M2-WP3.

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::{ItemCodec, RunsError, decode_run, encode_run};
use netcore_sim::Tick;

use super::{
    INPUT, MAX_INPUT_SEQ, MAX_INPUTS_PER_PACKET, WireError, atomic, tick_from_wire, tick_to_wire,
};

/// The inputs one Input carries at most, as a `usize` for the caller's storage.
pub const INPUTS_PER_PACKET: usize = 16;

/// A decoded Input's header; its inputs are in the caller's storage, the first
/// [`InputMsg::count`] of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputMsg {
    /// The sequence number of the last input, at most [`MAX_INPUT_SEQ`].
    pub newest_seq: u32,
    /// How many inputs the message carries, at most 16 and at most `newest_seq + 1`; they
    /// are inputs `newest_seq − count + 1 ..= newest_seq`, oldest first.
    pub count: u8,
    /// The newest snapshot tick the client acknowledges, `None` for none. At most the
    /// server's tick when the message was decoded.
    pub ack: Option<Tick>,
    /// The client's view tick in 1/256 ticks, as sent (`floor(viewTick × 256)`), before the
    /// server's clamp ([`InputMsg::view_tick_256_at`]).
    pub view_tick_256: u32,
}

impl InputMsg {
    /// The sequence number of input `i` (0 the oldest), or `None` for `i ≥ count`.
    #[must_use]
    pub fn seq(&self, i: u8) -> Option<u32> {
        if i >= self.count {
            return None;
        }
        // count ≤ newest_seq + 1 (decoded so), so newest_seq + 1 − count + i ≤ newest_seq.
        u64::from(self.newest_seq)
            .checked_add(1)
            .and_then(|n| n.checked_sub(u64::from(self.count)))
            .and_then(|first| first.checked_add(u64::from(i)))
            .and_then(|s| u32::try_from(s).ok())
    }

    /// The view tick as the server stores it at its tick `server_tick` (C15 › View tick):
    /// `min(v, max(tick, 0) × 256)`, so a client cannot claim to see the future. TS stores
    /// `min(v ÷ 256, max(tick, 0))`, the same quantity in ticks.
    #[must_use]
    pub fn view_tick_256_at(&self, server_tick: Option<Tick>) -> u32 {
        let Some(t) = server_tick else {
            return 0;
        };
        // t < 2³², so t × 256 < 2⁴⁰ does not wrap in a u64. A ceiling past u32::MAX is above
        // every u32, so the minimum is then the value itself.
        match u32::try_from(u64::from(t.get()).wrapping_shl(8)) {
            Ok(ceiling) => self.view_tick_256.min(ceiling),
            Err(_) => self.view_tick_256,
        }
    }
}

/// Decodes a client's Input, in TS's read order (`ReplicationServer.receive`): the type
/// byte, `newestSeq` (at most [`MAX_INPUT_SEQ`]), `count` (at most 16, then at most
/// `newestSeq + 1`), the inputs run into `out`, the acknowledgement, the view tick, the
/// end of the message; and last the acknowledgement against `server_tick`, the server's
/// tick now.
///
/// # Errors
/// [`WireError::Empty`]; [`WireError::UnexpectedType`] for any first byte but Input's;
/// [`WireError::Codec`] (`OverMaximum` for a `newestSeq` or `count` over its maximum,
/// `OutOfRange` for a `count` above `newestSeq + 1`, `TrailingBytes`, or a truncated or
/// non-canonical field); [`WireError::Runs`] for a run that breaks a mask rule or an input
/// the game's codec refuses; [`WireError::AckBeyondTick`]. On an error the inputs in `out`
/// are unspecified.
pub fn decode_input<C: ItemCodec>(
    codec: &C,
    msg: &[u8],
    server_tick: Option<Tick>,
    out: &mut [C::Item; INPUTS_PER_PACKET],
) -> Result<InputMsg, WireError> {
    let (&kind, body) = msg.split_first().ok_or(WireError::Empty)?;
    if kind != INPUT {
        return Err(WireError::UnexpectedType(kind));
    }
    let mut r = Reader::new(body);
    let newest_seq = r.read_var_u32_max(MAX_INPUT_SEQ)?;
    let count = r.read_var_u32_max(MAX_INPUTS_PER_PACKET)?;
    // TS: `count > newestSeq + 1`, exact in u64.
    if u64::from(count) > u64::from(newest_seq).wrapping_add(1) {
        return Err(CodecError::OutOfRange.into());
    }
    let count = u8::try_from(count).map_err(|_| CodecError::OverMaximum)?;
    let items = out
        .get_mut(..usize::from(count))
        .ok_or(CodecError::OverMaximum)?;
    decode_run(codec, &mut r, items)?;
    let ack = tick_from_wire(r.read_tick_plus_one()?)?;
    let view_tick_256 = r.read_var_u32()?;
    r.finish()?;
    if let Some(a) = ack
        && server_tick.is_none_or(|t| a > t)
    {
        return Err(WireError::AckBeyondTick);
    }
    Ok(InputMsg {
        newest_seq,
        count,
        ack,
        view_tick_256,
    })
}

/// Writes an Input carrying `inputs`, the last of which is `newest_seq`.
///
/// # Errors
/// [`CodecError::OverMaximum`] for more than 16 inputs or a `newest_seq` above
/// [`MAX_INPUT_SEQ`], [`CodecError::OutOfRange`] for more inputs than `newest_seq + 1`,
/// as the decoder refuses them; [`CodecError::BufferTooSmall`], or the game codec's own
/// error. Nothing is written then.
pub fn encode_input<C: ItemCodec>(
    codec: &C,
    w: &mut Writer<'_>,
    newest_seq: u32,
    inputs: &[C::Item],
    ack: Option<Tick>,
    view_tick_256: u32,
) -> Result<(), CodecError> {
    let count = u32::try_from(inputs.len()).map_err(|_| CodecError::OverMaximum)?;
    if count > MAX_INPUTS_PER_PACKET || newest_seq > MAX_INPUT_SEQ {
        return Err(CodecError::OverMaximum);
    }
    if u64::from(count) > u64::from(newest_seq).wrapping_add(1) {
        return Err(CodecError::OutOfRange);
    }
    atomic(w, |w| {
        w.write_u8(INPUT)?;
        w.write_var_u32(newest_seq)?;
        w.write_var_u32(count)?;
        encode_run(codec, w, inputs).map_err(|e| match e {
            RunsError::Codec(c) => c,
            // At most 16 items, checked above.
            _ => CodecError::OverMaximum,
        })?;
        w.write_tick_plus_one(tick_to_wire(ack))?;
        w.write_var_u32(view_tick_256)
    })
}
