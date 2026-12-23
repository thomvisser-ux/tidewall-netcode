//! What both ends of a sealed v2 connection keep: the one replay window per direction (H.5), the
//! key phases of H.8 and the integrity limit. P.7 steps 3–6 live here; a role's own steps are its.
//!
//! Every key is a [`Key`](crate::wire::Key) or a [`Secret`], which wipe on drop, so dropping a
//! `SealedState` is what zeroes a closed connection's keys.

use core::ops::Range;

use crate::keys::{
    IntegrityCounter, KeyChoice, KeyError, KeyUpdateThreshold, PhaseRefusal, RecvKeys, Secret,
    SendKeys,
};
#[cfg(any(test, feature = "test-hooks"))]
use crate::reliable::v2::NullSchedulerV2;
use crate::reliable::v2::{
    Breaker, ConfigV2, CoreV2, EndpointV2, FlushSchedulerV2, NewEndpointErrorV2, PollErrorV2,
    PollLimits, ReceivedV2, SchedulerV2, StatsV2,
};
use crate::reliable::{FlushConfig, SchedulerStats};
use crate::replay::Window;
use crate::wire::v2::KeyPhaseBit;
use crate::wire::v2::{Cid, ShortHeader, ShortKind, open_short_in_place, reconstruct, seal_short};
use crate::{Counter, SendBudget, Time};

/// How P.7 steps 3–6 ended without a commit, or with a typed close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenDrop {
    /// Step 3.
    Counter,
    /// Step 3.
    Replayed,
    /// Step 4.
    OldPhase,
    /// Step 4.
    Phase,
    /// Step 5.
    Forged,
    /// Step 5, the 2³⁶th failure: the connection closes `integrity_limit`.
    IntegrityLimit,
    /// Step 6, or a key derivation that failed: no input reaches it.
    Internal,
}

/// A packet that opened and committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// Where the plaintext is, in the datagram.
    pub range: Range<usize>,
    /// The reconstructed counter.
    pub counter: Counter,
    /// c > `H_before` (P.4).
    pub newest: bool,
    /// It authenticated as the next phase with no acknowledgement sent under this one (H.8).
    pub violation: bool,
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
std::thread_local! {
    /// `SealedState`s dropped on this thread: the moment a connection's keys wipe (test only).
    pub(super) static SEALED_DROPPED: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
impl Drop for SealedState {
    fn drop(&mut self) {
        SEALED_DROPPED.with(|c| c.set(c.get().wrapping_add(1)));
    }
}

/// One connection's keys, window and integrity count.
#[derive(Debug)]
pub struct SealedState {
    cid: Cid,
    window: Window,
    send: SendKeys,
    recv: RecvKeys,
    integrity: IntegrityCounter,
    /// A deliberately planted per-key count, the control of the integrity test (test only).
    #[cfg(test)]
    pub(super) per_key_integrity: bool,
    #[cfg(test)]
    send_secret_for_test: Secret,
}

impl SealedState {
    /// A connection's state at creation: `committed` is the handshake counter its window commits,
    /// which is also `first_0`.
    ///
    /// # Errors
    /// [`KeyError`] from the key schedule; no input reaches it.
    #[allow(
        clippy::too_many_arguments,
        reason = "one call per role; each is a distinct input the schedule names"
    )]
    pub fn new(
        cid: Cid,
        send_secret: &Secret,
        recv_secret: &Secret,
        committed: Counter,
        now: Time,
        grace_ms: u32,
        threshold: KeyUpdateThreshold,
        integrity: IntegrityCounter,
    ) -> Result<Self, KeyError> {
        let mut window = Window::new();
        if !window.commit(committed.get()) {
            return Err(KeyError::Hkdf);
        }
        Ok(Self {
            cid,
            window,
            send: SendKeys::new(send_secret, now, threshold)?,
            recv: RecvKeys::new(
                recv_secret,
                committed,
                crate::conn::millis_to_micros(grace_ms),
            )?,
            integrity,
            #[cfg(test)]
            per_key_integrity: false,
            #[cfg(test)]
            send_secret_for_test: send_secret.clone(),
        })
    }

    /// The connection's CID.
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    /// The send phase.
    #[must_use]
    pub const fn send_phase(&self) -> u64 {
        self.send.phase()
    }

    /// The receive phase.
    #[must_use]
    pub const fn receive_phase(&self) -> u64 {
        self.recv.phase()
    }

    /// `first_m`, the lowest counter committed under the receive phase.
    #[must_use]
    pub const fn first_m(&self) -> Counter {
        self.recv.first()
    }

    /// H, the highest committed counter.
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        self.window.highest()
    }

    /// Failed AEAD verifications over all of this connection's keys.
    #[must_use]
    pub const fn failures(&self) -> u64 {
        self.integrity.failures()
    }

    /// The window, for C7v2's canonical state.
    #[must_use]
    pub const fn window(&self) -> &Window {
        &self.window
    }

    /// Whether a previous key is still held (test only).
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub const fn holds_previous(&self) -> bool {
        self.recv.holds_previous()
    }

    /// Seals in place at `counter`, moving to the next phase first when H.8 says it may. `ack_of`
    /// is the counter a Data packet's reliability header acknowledges; a Disconnect has none.
    ///
    /// # Errors
    /// [`KeyError`] when the update's derivation fails, and `Hkdf` for a seal the buffer cannot
    /// hold; nothing was sent.
    pub fn seal(
        &mut self,
        kind: ShortKind,
        counter: Counter,
        now: Time,
        ack_of: Option<Counter>,
        out: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, KeyError> {
        let (bit, key) = self.send.for_seal(counter, now)?;
        let n = seal_short(kind, bit, self.cid, counter, key, out, plaintext_len)
            .map_err(|_| KeyError::Hkdf)?;
        if let Some(a) = ack_of {
            self.recv.note_ack_sent(a);
        }
        Ok(n)
    }

    /// Seals at an arbitrary phase of this direction's secret chain (test only).
    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test only: a failed expectation is the test failing"
    )]
    pub(super) fn seal_at_phase_for_test(
        &mut self,
        kind: ShortKind,
        phase: u64,
        counter: Counter,
        now: Time,
        out: &mut [u8],
        plaintext_len: usize,
    ) -> usize {
        let _ = now;
        let mut secret = self.send_secret_for_test.clone();
        for _ in 0..phase {
            secret = crate::keys::next_secret(&secret).unwrap();
        }
        let key = crate::keys::packet_key(&secret).unwrap();
        seal_short(
            kind,
            KeyPhaseBit::of_phase(phase),
            self.cid,
            counter,
            &key,
            out,
            plaintext_len,
        )
        .unwrap()
    }

    /// An acknowledgement of one of this endpoint's packets, as H.8's send rule cares.
    pub fn on_ack(&mut self, counter: Counter) {
        self.send.on_ack(counter);
    }

    /// The key that opens a ChallengeResponse (H.3): the client seals them under phase 0.
    pub(super) fn seal_response_key(
        &mut self,
        counter: Counter,
        now: Time,
    ) -> Result<(KeyPhaseBit, &crate::wire::Key), KeyError> {
        self.send.for_seal(counter, now)
    }

    /// P.7 steps 3–6 for a short-header datagram.
    ///
    /// # Errors
    /// [`OpenDrop`]; only a failed open changes anything, the failure count.
    pub fn open(
        &mut self,
        datagram: &mut [u8],
        header: &ShortHeader,
        now: Time,
    ) -> Result<Opened, OpenDrop> {
        let highest = self.window.highest().ok_or(OpenDrop::Internal)?;
        let h = Counter::new(highest).map_err(|_| OpenDrop::Internal)?;
        let counter = reconstruct(header.counter_low(), h).map_err(|_| OpenDrop::Counter)?;
        if !self.window.check(counter.get()) {
            return Err(OpenDrop::Replayed);
        }
        let bit = if header.byte0() & 1 == 0 {
            KeyPhaseBit::Zero
        } else {
            KeyPhaseBit::One
        };
        let choice = self
            .recv
            .select(bit, counter, h, now)
            .map_err(|e| match e {
                PhaseRefusal::OldPhase => OpenDrop::OldPhase,
                PhaseRefusal::Phase => OpenDrop::Phase,
            })?;
        let (key, is_next, is_current) = match choice {
            KeyChoice::Current(k) => (k, false, true),
            KeyChoice::Previous(k) => (k, false, false),
            KeyChoice::Next(k) => (k, true, false),
        };
        let range = match open_short_in_place(datagram, counter, key) {
            Ok(range) => range,
            Err(_) => {
                #[cfg(test)]
                if self.per_key_integrity {
                    // The planted defect: a failure under a later phase starts a new count.
                    self.integrity = IntegrityCounter::new();
                }
                return Err(match self.integrity.record_failure() {
                    Ok(()) => OpenDrop::Forged,
                    Err(_) => OpenDrop::IntegrityLimit,
                });
            }
        };
        if !self.window.commit(counter.get()) {
            return Err(OpenDrop::Internal);
        }
        let mut violation = false;
        if is_next {
            match self.recv.commit_next(counter, now) {
                Ok(()) => {}
                Err(KeyError::KeyUpdateViolation) => violation = true,
                Err(_) => return Err(OpenDrop::Internal),
            }
        } else if is_current {
            self.recv.commit_current(counter);
        }
        Ok(Opened {
            range,
            counter,
            newest: counter.get() > highest,
            violation,
        })
    }

    /// Erases the previous key once its grace has ended (H.8).
    pub fn erase_expired(&mut self, now: Time) {
        self.recv.erase_expired(now);
    }
}

/// The scheduler a connection runs: the flush scheduler in its breaker, or the null scheduler under
/// the reference policy (test only).
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "the small variant exists only under the test hooks; boxing would add an indirection to every production poll"
)]
pub enum ConnScheduler {
    /// Production.
    Flush(Breaker<FlushSchedulerV2>),
    /// The reference policy's.
    #[cfg(any(test, feature = "test-hooks"))]
    Null(NullSchedulerV2),
}

impl ConnScheduler {
    pub(super) fn endpoint(
        config: ConfigV2,
        flush: FlushConfig,
        sent: Counter,
        remote: Counter,
        now: Time,
        reference: bool,
    ) -> Result<EndpointV2<Self>, NewEndpointErrorV2> {
        let core = CoreV2::new(config, sent, remote).map_err(NewEndpointErrorV2::Reserve)?;
        #[cfg(any(test, feature = "test-hooks"))]
        if reference {
            return Ok(EndpointV2::with_scheduler(
                core,
                Self::Null(NullSchedulerV2),
            ));
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        let _: bool = reference;
        let inner = FlushSchedulerV2::new(flush, &core, now)?;
        let breaker = Breaker::new(inner, &core, now);
        Ok(EndpointV2::with_scheduler(core, Self::Flush(breaker)))
    }

    pub(super) const fn on_floor(&self) -> bool {
        match self {
            Self::Flush(b) => b.on_floor(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(_) => false,
        }
    }

    pub(super) fn stats_v2(&self, core: &CoreV2) -> StatsV2 {
        let breaker = match self {
            Self::Flush(b) => b.breaker_stats(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(_) => crate::reliable::v2::BreakerStats::default(),
        };
        StatsV2 {
            core: core.stats(),
            scheduler: self.stats(),
            breaker,
        }
    }
}

impl SchedulerV2 for ConnScheduler {
    fn poll_packet(
        &mut self,
        core: &mut CoreV2,
        now: Time,
        budget: &mut SendBudget,
        limits: PollLimits,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollErrorV2> {
        match self {
            Self::Flush(s) => s.poll_packet(core, now, budget, limits, out),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.poll_packet(core, now, budget, limits, out),
        }
    }

    fn next_deadline(&self, core: &CoreV2) -> Option<Time> {
        match self {
            Self::Flush(s) => s.next_deadline(core),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.next_deadline(core),
        }
    }

    fn on_receive(&mut self, core: &CoreV2, now: Time, received: &ReceivedV2) {
        match self {
            Self::Flush(s) => s.on_receive(core, now, received),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.on_receive(core, now, received),
        }
    }

    fn note_written(&mut self, core: &CoreV2, now: Time) {
        match self {
            Self::Flush(s) => s.note_written(core, now),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.note_written(core, now),
        }
    }

    fn s7_deadline(&self) -> Option<Time> {
        match self {
            Self::Flush(s) => s.s7_deadline(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.s7_deadline(),
        }
    }

    fn held_by_body_limit(&self) -> bool {
        match self {
            Self::Flush(s) => s.held_by_body_limit(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.held_by_body_limit(),
        }
    }

    fn stats(&self) -> SchedulerStats {
        match self {
            Self::Flush(s) => s.stats(),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::Null(s) => s.stats(),
        }
    }
}
