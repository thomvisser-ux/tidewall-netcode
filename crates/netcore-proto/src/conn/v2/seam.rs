//! C13's seam for the v2 endpoints: [`MessageLink`] for [`ServerV2`] (`Peer = ConnId`) and for
//! [`ClientV2`] (`Peer = ()`), as v1's in `conn::seam`.

use super::super::{Reliability, SendError, Sent};
use super::policy::Admission;
use super::{ClientClose, ClientV2, ServerClose, ServerV2};
use crate::ConnId;
use crate::link::{LinkStats, MessageLink, ModelClose, SharedMessage};
use crate::wire::v2::ExhaustedWhich;

impl<AD: Admission> MessageLink for ServerV2<AD> {
    type Peer = ConnId;

    fn send(
        &mut self,
        peer: ConnId,
        reliability: Reliability,
        msg: &[u8],
    ) -> Result<Sent, SendError> {
        Self::send(self, peer, reliability, msg)
    }

    /// `None` for a handle that never existed or has closed, as `send` refuses it.
    fn stats(&self, peer: ConnId) -> Option<LinkStats> {
        Self::stats(self, peer).map(|s| LinkStats::new(s.scheduler.srtt_us, s.scheduler.rttvar_us))
    }

    fn unreliable_queued(&self, peer: ConnId) -> bool {
        Self::unreliable_queued(self, peer)
    }

    /// Into C7v2's `ServerClose`. `TooSlow`'s retry comes from [`Admission`], which holds the
    /// identity's backoff, read only when the close is real.
    fn close(&mut self, peer: ConnId, reason: ModelClose) -> Result<(), SendError> {
        let close = match reason {
            ModelClose::TooSlow => ServerClose::TooSlow {
                retry_after_ms: self.too_slow_retry_after_ms(peer)?,
            },
            ModelClose::ResyncTimeout => ServerClose::ResyncTimeout,
            ModelClose::Nondeterminism => ServerClose::Nondeterminism,
            ModelClose::SimCulprit => ServerClose::SimCulprit,
            ModelClose::ResyncEpochExhausted => ServerClose::Exhausted(ExhaustedWhich::ResyncEpoch),
            ModelClose::TickWindow => ServerClose::Exhausted(ExhaustedWhich::TickWindow),
            ModelClose::Incompatible | ModelClose::Stalled => return Err(SendError::WrongRole),
        };
        self.disconnect(peer, close)
    }

    fn send_shared(
        &mut self,
        peer: ConnId,
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        Self::send_shared(self, peer, prefix, body)
    }
}

impl MessageLink for ClientV2 {
    type Peer = ();

    fn send(&mut self, (): (), reliability: Reliability, msg: &[u8]) -> Result<Sent, SendError> {
        Self::send(self, reliability, msg)
    }

    /// Always `Some`: both values are `None` before the first RTT sample.
    fn stats(&self, (): ()) -> Option<LinkStats> {
        Some(Self::stats(self).map_or(LinkStats::default(), |s| {
            LinkStats::new(s.scheduler.srtt_us, s.scheduler.rttvar_us)
        }))
    }

    /// Into C7v2's `ClientClose`.
    fn unreliable_queued(&self, (): ()) -> bool {
        Self::unreliable_queued(self)
    }

    fn close(&mut self, (): (), reason: ModelClose) -> Result<(), SendError> {
        let close = match reason {
            ModelClose::Incompatible => ClientClose::Incompatible,
            ModelClose::Stalled => ClientClose::Stalled,
            ModelClose::TooSlow
            | ModelClose::ResyncTimeout
            | ModelClose::Nondeterminism
            | ModelClose::SimCulprit
            | ModelClose::ResyncEpochExhausted
            | ModelClose::TickWindow => return Err(SendError::WrongRole),
        };
        self.disconnect(close)
    }

    fn send_shared(
        &mut self,
        (): (),
        prefix: &[u8],
        body: &SharedMessage,
    ) -> Result<Sent, SendError> {
        Self::send_shared(self, prefix, body)
    }
}
