//! A lockstep toy sim for the unit tests: an input of `OVER` charges past any ceiling, and `broken`
//! makes every step overrun. Atomic on both, as C14's L6 asks.

use std::num::NonZeroU32;

use netcore_base::codec::{CodecError, Reader, Writer};
use netcore_base::runs::ItemCodec;
use netcore_lockstep::server::ServerConfig as LsBase;
use netcore_lockstep::wire::TickRate as LsRate;
use netcore_sim::{
    Meter, PlayerCount, Progress, SimError, SimId, Simulation, SliceCursor, SliceError, StateCodec,
    Tick,
};

use super::rig::{Rig, SECOND};
use crate::session::{LockstepHost, LockstepParams, SessionParams};
use crate::shard::Hosting;

pub const NEUTRAL: u8 = 0;
pub const OVER: u8 = 0xFD;
pub const TOY: SimId = SimId([0x70; 32]);
pub const BROKEN: SimId = SimId([0x71; 32]);
pub const TICK_US: u64 = 16_667;

#[derive(Clone, Copy, Debug, Default)]
pub struct Bytes;

impl ItemCodec for Bytes {
    type Item = u8;

    fn encode(&self, item: &u8, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u8(*item)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u8, CodecError> {
        r.read_u8()
    }

    fn equals(&self, a: &u8, b: &u8) -> bool {
        a == b
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counter;

impl StateCodec for Counter {
    type State = u64;
    type Cursor = ();

    fn min_slice_bytes(&self) -> Option<NonZeroU32> {
        None
    }

    fn encode_from(
        &self,
        _: &u64,
        _: u64,
        _: &mut SliceCursor<()>,
        _: &mut Writer<'_>,
        _: NonZeroU32,
    ) -> Result<Progress, SliceError> {
        Err(SliceError::SliceTooSmall)
    }

    fn max_len(&self) -> usize {
        8
    }

    fn encode(&self, s: &u64, w: &mut Writer<'_>) -> Result<(), CodecError> {
        w.write_u64(*s)
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<u64, netcore_sim::WireError> {
        Ok(r.read_u64()?)
    }
}

/// An input of `OVER` charges past any ceiling; `broken` makes every step overrun, its own work
/// over its declaration. Atomic on both, as C14's L6 asks.
#[derive(Clone, Copy, Debug)]
pub struct Toy {
    pub broken: bool,
}

impl Simulation for Toy {
    type Input = u8;
    type State = u64;
    type InputCodec = Bytes;
    type StateCodec = Counter;

    fn input_codec(&self) -> &Bytes {
        &Bytes
    }

    fn state_codec(&self) -> &Counter {
        &Counter
    }

    fn neutral_input(&self) -> u8 {
        NEUTRAL
    }

    fn create(&self, _: u32, _: PlayerCount) -> Result<u64, SimError> {
        Ok(0)
    }

    fn step(&self, s: &mut u64, row: &[u8], _: Tick, meter: &mut Meter) -> Result<(), SimError> {
        if self.broken || row.contains(&OVER) {
            meter.charge(u64::MAX)?;
        }
        meter.charge(4)?;
        *s = s.wrapping_add(1);
        Ok(())
    }

    fn max_step_wu(&self, _: PlayerCount) -> u64 {
        100
    }

    fn sim_id(&self) -> SimId {
        if self.broken { BROKEN } else { TOY }
    }
}

pub fn params() -> SessionParams {
    SessionParams::Lockstep(LockstepParams {
        base: LsBase::new(PlayerCount::new(2).unwrap(), LsRate::new(60).unwrap(), 1),
        grace_us: 10 * SECOND,
        input_max_bytes: NonZeroU32::new(1).unwrap(),
        max_identities: None,
        identity_records: None,
    })
}

pub fn rig() -> Rig {
    Rig::with_extra(
        64,
        512 << 20,
        4,
        1 << 20,
        vec![
            Hosting {
                host: Box::new(LockstepHost::new(Toy { broken: false })),
                largest: params(),
            },
            Hosting {
                host: Box::new(LockstepHost::new(Toy { broken: true })),
                largest: params(),
            },
        ],
    )
    .unwrap()
}
