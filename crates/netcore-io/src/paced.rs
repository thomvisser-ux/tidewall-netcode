//! A socket pair with its one pacer (docs/m2/CONTRACTS.md C18: "The pacer is made for one socket
//! pair"). The pair owns the pacer, so a pacer cannot be used with another pair, or kept across a
//! pair restarted on another port, where every send would be `UnknownSource` (M2-WP18's handoff to
//! M2-WP19). And it drives the pacer's tickets itself: after `WouldBlock` the batch stays queued and
//! the next call re-offers it, consuming the new ticket; after `GsoDisabled` the batch is re-offered
//! at once one datagram at a time; only a queue's latest offer is ever consumed.

use core::num::NonZeroUsize;
#[cfg(any(test, feature = "test-hooks"))]
use std::collections::VecDeque;

use netcore_proto::Time;
use netcore_proto::wire::v2::Addr;

use crate::pacer::{Pacer, PacerConfig, PacerError};
use crate::recv::{Received, RecvBuffers, RecvPoll};
use crate::send::{DestError, Outgoing};
use crate::socket::{Family, SocketPair};

/// What one [`PacedPair::send_due`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendDue {
    /// Batches sent.
    pub sent: u64,
    /// Batches refused for good (each counted under its kind in [`SocketPair::dest_counters`]):
    /// removed from the pacer.
    pub refused: u64,
    /// Whether a send would block: what is still due waits for the next call.
    pub blocked: bool,
    /// GSO batches the platform refused, resent one datagram at a time.
    pub gso_retries: u64,
}

/// A core's sockets and their pacer.
#[derive(Debug)]
pub struct PacedPair {
    pair: SocketPair,
    pacer: Pacer,
    /// Test only (`test-hooks`): the next sends report these refusals in turn instead of sending,
    /// for the ones no loopback reproduces.
    #[cfg(any(test, feature = "test-hooks"))]
    injected: VecDeque<DestError>,
}

impl PacedPair {
    /// The pair, with a pacer made for it.
    ///
    /// # Errors
    /// [`PacerError::Config`]; the pair is dropped, its sockets closed.
    pub fn new(pair: SocketPair, config: PacerConfig) -> Result<Self, PacerError> {
        let pacer = Pacer::new(config, &pair)?;
        Ok(Self {
            pair,
            pacer,
            #[cfg(any(test, feature = "test-hooks"))]
            injected: VecDeque::new(),
        })
    }

    /// Test only (`test-hooks`): the next sends, paced or not, report `errors` in turn instead of
    /// sending (`WouldBlock`, `GsoDisabled`: refusals no loopback reproduces).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn inject_send_errors(&mut self, errors: impl IntoIterator<Item = DestError>) {
        self.injected.extend(errors);
    }

    /// The next injected refusal, if any.
    #[cfg(any(test, feature = "test-hooks"))]
    fn injected(&mut self) -> Option<DestError> {
        self.injected.pop_front()
    }

    /// No refusal is ever injected outside `test-hooks`.
    #[cfg(not(any(test, feature = "test-hooks")))]
    #[allow(
        clippy::unused_self,
        clippy::missing_const_for_fn,
        clippy::needless_pass_by_ref_mut,
        reason = "the test-hooks build's counterpart takes from its queue"
    )]
    fn injected(&mut self) -> Option<DestError> {
        None
    }

    /// The pair: its addresses and counters.
    #[must_use]
    pub const fn pair(&self) -> &SocketPair {
        &self.pair
    }

    /// The pair's receive: as [`SocketPair::poll_recv`].
    pub fn poll_recv(
        &mut self,
        bufs: &mut RecvBuffers,
        sink: &mut dyn FnMut(Received<'_>),
    ) -> RecvPoll {
        self.pair.poll_recv(bufs, sink)
    }

    /// Sends one datagram now, unpaced: a handshake reply, which leaves from the socket its request
    /// arrived on.
    ///
    /// # Errors
    /// As [`SocketPair::send`].
    pub fn send_now(&mut self, out: &Outgoing<'_>) -> Result<(), DestError> {
        match self.injected() {
            Some(e) => Err(e),
            None => self.pair.send(out),
        }
    }

    /// Queues a datagram into the open flush: as [`Pacer::push`].
    ///
    /// # Errors
    /// As [`Pacer::push`].
    pub fn push(
        &mut self,
        source: Option<Addr>,
        destination: Addr,
        datagram: &[u8],
    ) -> Result<(), PacerError> {
        self.pacer.push(source, destination, datagram)
    }

    /// Closes the open flush: as [`Pacer::commit`].
    ///
    /// # Errors
    /// As [`Pacer::commit`].
    pub fn commit(&mut self, now: Time) -> Result<(), PacerError> {
        self.pacer.commit(now)
    }

    /// The earliest due time of a committed datagram.
    pub fn next_due(&mut self) -> Option<Time> {
        self.pacer.next_due()
    }

    /// Datagrams queued.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.pacer.len()
    }

    /// The most segments a batch may take now: the smallest of the bound sockets' GSO limits (a
    /// destination's family is known only once a batch is offered), at least 1.
    fn gso_limit(&self) -> NonZeroUsize {
        [Family::V4, Family::V6]
            .into_iter()
            .filter_map(|f| self.pair.max_gso_segments(f))
            .min()
            .and_then(NonZeroUsize::new)
            .unwrap_or(NonZeroUsize::MIN)
    }

    /// Sends every batch due at `now`, until none is due or a send would block.
    ///
    /// # Errors
    /// [`PacerError::StaleTicket`], which a ticket consumed as offered never meets.
    pub fn send_due(&mut self, now: Time) -> Result<SendDue, PacerError> {
        let mut out = SendDue::default();
        let mut limit = self.gso_limit();
        loop {
            if self.pacer.next_due().is_none_or(|due| due > now) {
                return Ok(out);
            }
            let injected = self.injected();
            let Some(batch) = self.pacer.next_batch(now, limit) else {
                return Ok(out);
            };
            let sent = match injected {
                Some(e) => Err(e),
                None => self.pair.send(&batch.outgoing()),
            };
            let ticket = batch.ticket;
            match sent {
                Ok(()) => {
                    self.pacer.consume(ticket)?;
                    out.sent = out.sent.wrapping_add(1);
                }
                // The batch stays queued, its ticket unspent: the next call re-offers it and
                // consumes that offer's ticket, the latest.
                Err(DestError::WouldBlock) => {
                    out.blocked = true;
                    return Ok(out);
                }
                // Nothing went: re-offer it at once, one datagram at a time.
                Err(DestError::GsoDisabled) => {
                    out.gso_retries = out.gso_retries.wrapping_add(1);
                    if limit == NonZeroUsize::MIN {
                        // A single datagram refused as a GSO batch cannot happen; were it to, it is
                        // refused for good rather than retried for ever.
                        self.pacer.consume(ticket)?;
                        out.refused = out.refused.wrapping_add(1);
                    }
                    limit = NonZeroUsize::MIN;
                }
                Err(_) => {
                    self.pacer.consume(ticket)?;
                    out.refused = out.refused.wrapping_add(1);
                }
            }
        }
    }
}
