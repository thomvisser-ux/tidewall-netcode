//! The packet plan: the seam between a scheduler and the core (CONTRACTS.md C6).
//!
//! A scheduler decides *what* a packet carries; the core decides *how* it is written. A
//! plan therefore names content only by handle (fragment ids and unreliable tickets), never
//! by bytes, so no scheduler can break S1–S6 or S10: the core writes the seq, the acks and
//! the chunks from its own state and refuses a plan it cannot honour.
//!
//! The plan has fixed capacity, so a scheduler reuses one plan and building it never
//! allocates. The capacities are the most messages a 1167-byte body can hold: a fragment
//! takes at least 3 bytes (kind, id, length), an unreliable message at least 2.

use crate::UnreliableTicket;

use super::MAX_BODY;
use super::error::WriteError;

/// The most fragments one body can carry.
pub const MAX_PLAN_FRAGMENTS: usize = MAX_BODY / 3;
/// The most unreliable messages one body can carry.
pub const MAX_PLAN_UNRELIABLE: usize = MAX_BODY / 2;

/// What one packet carries: unreliable tickets, written first in plan order, then fragment
/// ids in plan order (the TS reference's layout; CONTRACTS C8). An empty plan is an empty
/// body (an acknowledgement or keepalive).
#[derive(Clone, Debug)]
pub struct PacketPlan {
    fragments: [u32; MAX_PLAN_FRAGMENTS],
    fragment_count: usize,
    tickets: [UnreliableTicket; MAX_PLAN_UNRELIABLE],
    ticket_count: usize,
}

impl Default for PacketPlan {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketPlan {
    /// An empty plan.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fragments: [0; MAX_PLAN_FRAGMENTS],
            fragment_count: 0,
            tickets: [UnreliableTicket::new(0); MAX_PLAN_UNRELIABLE],
            ticket_count: 0,
        }
    }

    /// Empties the plan for reuse.
    pub const fn clear(&mut self) {
        self.fragment_count = 0;
        self.ticket_count = 0;
    }

    /// Adds a fragment id.
    ///
    /// # Errors
    /// [`WriteError::InvalidPlan`] when the plan already names [`MAX_PLAN_FRAGMENTS`]
    /// fragments: so many cannot fit in one body. Nothing changes.
    pub fn push_fragment(&mut self, id: u32) -> Result<(), WriteError> {
        let slot = self
            .fragments
            .get_mut(self.fragment_count)
            .ok_or(WriteError::InvalidPlan)?;
        *slot = id;
        self.fragment_count = self
            .fragment_count
            .checked_add(1)
            .ok_or(WriteError::InvalidPlan)?;
        Ok(())
    }

    /// Adds an unreliable ticket.
    ///
    /// # Errors
    /// [`WriteError::InvalidPlan`] when the plan already names [`MAX_PLAN_UNRELIABLE`]
    /// tickets. Nothing changes.
    pub fn push_unreliable(&mut self, ticket: UnreliableTicket) -> Result<(), WriteError> {
        let slot = self
            .tickets
            .get_mut(self.ticket_count)
            .ok_or(WriteError::InvalidPlan)?;
        *slot = ticket;
        self.ticket_count = self
            .ticket_count
            .checked_add(1)
            .ok_or(WriteError::InvalidPlan)?;
        Ok(())
    }

    /// The fragment ids, in plan order.
    pub fn fragments(&self) -> impl ExactSizeIterator<Item = u32> + Clone + '_ {
        // `take` is total: the push methods keep the count within the array.
        self.fragments.iter().copied().take(self.fragment_count)
    }

    /// The unreliable tickets, in plan order.
    pub fn unreliable(&self) -> impl ExactSizeIterator<Item = UnreliableTicket> + Clone + '_ {
        self.tickets.iter().copied().take(self.ticket_count)
    }

    /// The number of fragments named.
    #[must_use]
    pub const fn fragment_count(&self) -> usize {
        self.fragment_count
    }

    /// Whether the plan names nothing (an empty body).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.fragment_count == 0 && self.ticket_count == 0
    }
}
