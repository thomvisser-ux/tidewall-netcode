//! Drop counters: every datagram a receive path does not accept, and every transmit an
//! endpoint owes but cannot make, is counted under one enumerated reason (coding
//! preferences: hostile input may be dropped without a reply, never without a count).
//! PROTOCOL's IGNORE changes nothing "local drop counters excepted"; these are those.

/// Why a datagram was dropped (or an owed transmit was not made).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DropReason {
    /// Rule 1: empty, or larger than `MAX_DATAGRAM`.
    Size,
    /// Rule 2, client: not from the server's socket address.
    WrongSource,
    /// Rule 2: a type the receiver's state does not take (reserved types included).
    StateGate,
    /// Rule 3: under 25 bytes, or a counter at or above 2⁵³.
    SealedHeader,
    /// ConnectRequest step 1: it does not decode.
    Malformed,
    /// ConnectRequest step 2: another protocolId.
    WrongProtocol,
    /// ConnectRequest step 3: expired, or beyond `maxTtl` + `TOKEN_SKEW`.
    TokenTime,
    /// ConnectRequest step 4 (local): the handshake budget is spent.
    HandshakeBudget,
    /// ConnectRequest steps 5–6: the token does not open, decode, or name this server.
    TokenRejected,
    /// ConnectRequest step 7: a used token, from another address or already consumed.
    UsedToken,
    /// ConnectRequest step 8: the address holds handshake state for another token.
    Displacement,
    /// ConnectRequest step 9, ChallengeResponse step 4: the clientId is connected.
    ClientIdInUse,
    /// ConnectRequest step 10, ChallengeResponse step 5 (local): no capacity.
    Capacity,
    /// ChallengeResponse and Data step 1 (local): the verify budget is spent.
    VerifyBudget,
    /// The AEAD refused the datagram.
    Forged,
    /// ChallengeResponse step 3: the echo differs from the challenge.
    ChallengeMismatch,
    /// The replay window refused the counter (Challenge step 1, Data step 2).
    Replayed,
    /// Data step 5 (local): over the post-authentication rate limit (IGNORE-AFTER-AUTH).
    PostAuthLimited,
    /// An invariant failed (a commit refused right after its check passed, a limiter index
    /// out of its table). No input reaches this; it is counted, never silent.
    Internal,
    /// A Challenge owed but not sealable: its handshake state's counter is exhausted.
    ChallengeUnsealable,
    /// A closed connection's unsent Disconnect copies, discarded because the backlog of
    /// closing connections reached its bound.
    DisconnectBacklog,
    /// Data step 1 (local): a counter outside the connection's plausible range, and the
    /// implausible-counter pool is spent.
    ImplausibleCounter,
}

impl DropReason {
    /// Every reason, in declaration order.
    pub const ALL: [Self; 22] = [
        Self::Size,
        Self::WrongSource,
        Self::StateGate,
        Self::SealedHeader,
        Self::Malformed,
        Self::WrongProtocol,
        Self::TokenTime,
        Self::HandshakeBudget,
        Self::TokenRejected,
        Self::UsedToken,
        Self::Displacement,
        Self::ClientIdInUse,
        Self::Capacity,
        Self::VerifyBudget,
        Self::Forged,
        Self::ChallengeMismatch,
        Self::Replayed,
        Self::PostAuthLimited,
        Self::Internal,
        Self::ChallengeUnsealable,
        Self::DisconnectBacklog,
        Self::ImplausibleCounter,
    ];

    /// The reason's stable index into [`DropReason::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Counts per [`DropReason`], each modulo 2⁶⁴.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Drops {
    counts: [u64; DropReason::ALL.len()],
}

impl Drops {
    /// The count for `reason`.
    #[must_use]
    pub fn get(&self, reason: DropReason) -> u64 {
        self.counts
            .iter()
            .zip(DropReason::ALL)
            .filter(|(_, r)| *r == reason)
            .fold(0, |a, (c, _)| a.wrapping_add(*c))
    }

    /// Every count, modulo 2⁶⁴.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts.iter().fold(0, |a, c| a.wrapping_add(*c))
    }

    /// Counts one more.
    pub(crate) fn bump(&mut self, reason: DropReason) {
        if let Some(c) = self.counts.get_mut(reason.index()) {
            *c = c.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_its_own_slot() {
        for (i, r) in DropReason::ALL.iter().enumerate() {
            assert_eq!(r.index(), i);
        }
        let mut d = Drops::default();
        for r in DropReason::ALL {
            d.bump(r);
            assert_eq!(d.get(r), 1);
        }
        assert_eq!(d.total(), 22);
    }
}
