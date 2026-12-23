//! Drop and refusal counters of wire v2, per core (C7v2; handshake.md §5; P.7; wire-v2.md R3): every
//! datagram not accepted, and every owed send not made, is counted under one enumerated reason.

/// Why a v2 datagram was dropped, or an owed send not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DropReasonV2 {
    /// Rule 1, H.7 step 1.
    Size,
    /// H.7 step 2.
    Protocol,
    /// H.7 step 3, a suite that disagrees with its share, P.7 step 1, a bad Challenge or Refuse.
    Malformed,
    /// H.7 step 4.
    TokenTime,
    /// A hook on the receive path had no answer (`connection_config`).
    AdmissionFault,
    /// H.7 step 5.
    UnknownKey,
    /// H.7 step 6: the CookieReply budget.
    CookieBudget,
    /// H.7 step 6: a live tag whose MAC fails (answered, so also not a drop of its own).
    BadCookie,
    /// H.7 step 7.
    OpenBudget,
    /// H.7 step 8, ChallengeResponse step 7.
    TokenConsumed,
    /// H.7 step 8.
    TokenElsewhere,
    /// H.7 step 8.
    ChallengePacing,
    /// H.7 step 8.
    ChallengeCap,
    /// H.7 step 9.
    TokenOpen,
    /// H.7 step 10.
    TokenMalformed,
    /// H.7 step 11.
    WrongAddress,
    /// H.7 step 12.
    UnknownSuite,
    /// H.7 step 15.
    CoreTokens,
    /// H.7 step 15.
    AllocationTokens,
    /// H.7 step 15.
    AllocationBudget,
    /// H.7 step 15.
    HandshakeBudget,
    /// H.7 step 17, a client's non-contributory DH; also suite 1 while `x25519` is off (M2-E4).
    Share,
    /// State gate, P.7 step 3.
    Counter,
    /// ChallengeResponse step 2, P.7 step 2.
    VerifyBudget,
    /// ChallengeResponse step 3.
    BlobOpen,
    /// ChallengeResponse step 4.
    BlobMalformed,
    /// ChallengeResponse step 5.
    BlobExpired,
    /// ChallengeResponse step 6.
    AddressMismatch,
    /// ChallengeResponse step 6.
    CidMismatch,
    /// ChallengeResponse step 8.
    ResponseOpen,
    /// ChallengeResponse step 9.
    RefusedSince,
    /// ChallengeResponse step 11.
    Capacity,
    /// ChallengeResponse step 10.
    CidCollision,
    /// State gate.
    WrongType,
    /// State gate.
    UnknownCid,
    /// State gate.
    State,
    /// P.7 step 4.
    OldPhase,
    /// P.7 step 4.
    Phase,
    /// P.7 step 3.
    Replayed,
    /// P.7 step 5.
    Forged,
    /// P.7 step 6, and any invariant no input reaches.
    Internal,
    /// P.7 step 7 (IGNORE-AFTER-AUTH).
    PostAuthLimited,
    /// P.7 step 10 (IGNORE-AFTER-AUTH).
    Stale,
    /// P.7 step 13: a path response that validates nothing (not a drop of the packet).
    PathUnmatched,
    /// S13: a send the caps do not cover is not made.
    PathBudget,
    /// P.5 (not a drop).
    ExtensionSkipped,
    /// P.5 (not a drop).
    EcnDecrease,
    /// P.5 (not a drop).
    FeedbackRate,
    /// P.11 (the connection closes anyway).
    CloseMalformed,
    /// A client: not from its server's address.
    WrongSource,
    /// A client: a `client_random` or cookie field it does not hold.
    Echo,
    /// A client: at most 2 Challenges per resend interval reach the DH.
    ChallengeBudget,
    /// A client: a forged Challenge.
    ChallengeOpen,
    /// A client: a forged Refuse.
    RefuseOpen,
    /// A protocol draw refused, the datagram counting as never received (H.5).
    EntropyRefused,
    /// Disconnect copies discarded: the backlog of closing connections is at its bound.
    DisconnectBacklog,
    /// Disconnect copies an exhausted counter sequence could not seal, counted per copy.
    DisconnectExhausted,
    /// A client: a path response it could not queue, more challenges than one packet's worth.
    PathResponseOverflow,
}

impl DropReasonV2 {
    /// Every reason, in declaration order.
    pub const ALL: [Self; 58] = [
        Self::Size,
        Self::Protocol,
        Self::Malformed,
        Self::TokenTime,
        Self::AdmissionFault,
        Self::UnknownKey,
        Self::CookieBudget,
        Self::BadCookie,
        Self::OpenBudget,
        Self::TokenConsumed,
        Self::TokenElsewhere,
        Self::ChallengePacing,
        Self::ChallengeCap,
        Self::TokenOpen,
        Self::TokenMalformed,
        Self::WrongAddress,
        Self::UnknownSuite,
        Self::CoreTokens,
        Self::AllocationTokens,
        Self::AllocationBudget,
        Self::HandshakeBudget,
        Self::Share,
        Self::Counter,
        Self::VerifyBudget,
        Self::BlobOpen,
        Self::BlobMalformed,
        Self::BlobExpired,
        Self::AddressMismatch,
        Self::CidMismatch,
        Self::ResponseOpen,
        Self::RefusedSince,
        Self::Capacity,
        Self::CidCollision,
        Self::WrongType,
        Self::UnknownCid,
        Self::State,
        Self::OldPhase,
        Self::Phase,
        Self::Replayed,
        Self::Forged,
        Self::Internal,
        Self::PostAuthLimited,
        Self::Stale,
        Self::PathUnmatched,
        Self::PathBudget,
        Self::ExtensionSkipped,
        Self::EcnDecrease,
        Self::FeedbackRate,
        Self::CloseMalformed,
        Self::WrongSource,
        Self::Echo,
        Self::ChallengeBudget,
        Self::ChallengeOpen,
        Self::RefuseOpen,
        Self::EntropyRefused,
        Self::DisconnectBacklog,
        Self::DisconnectExhausted,
        Self::PathResponseOverflow,
    ];

    /// The reason's stable index.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Counts per [`DropReasonV2`], each modulo 2⁶⁴.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropsV2 {
    counts: [u64; DropReasonV2::ALL.len()],
}

impl Default for DropsV2 {
    fn default() -> Self {
        Self {
            counts: [0; DropReasonV2::ALL.len()],
        }
    }
}

impl DropsV2 {
    /// The count for `reason`.
    #[must_use]
    pub fn get(&self, reason: DropReasonV2) -> u64 {
        self.counts.get(reason.index()).copied().unwrap_or(0)
    }

    /// Every count, modulo 2⁶⁴.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts.iter().fold(0, |a, c| a.wrapping_add(*c))
    }

    pub(super) fn bump(&mut self, reason: DropReasonV2) {
        self.add(reason, 1);
    }

    pub(super) fn add(&mut self, reason: DropReasonV2, n: u64) {
        if let Some(c) = self.counts.get_mut(reason.index()) {
            *c = c.wrapping_add(n);
        }
    }
}
