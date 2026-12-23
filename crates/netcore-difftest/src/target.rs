//! The C9 targets and verdicts (CONTRACTS.md C9 › Oracle, › Rust side).

use core::fmt;

/// One C9 target. Its byte is the request's target byte; its name is the fuzz target's and
/// its corpus directory's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// `0x01`.
    Varu,
    /// `0x02`.
    Vari,
    /// `0x03`.
    Primitives,
    /// `0x04`.
    Runs,
    /// `0x05`.
    Rows,
    /// `0x06`.
    SealedHeader,
    /// `0x07`.
    ConnectRequest,
    /// `0x08`.
    TokenPlaintext,
    /// `0x09`.
    TokenOpenRandom,
    /// `0x0A`.
    ClientToken,
    /// `0x0B`.
    ReliablePacketDecode,
    /// `0x0C`.
    ReplayOps,
    /// `0x0D`.
    ReliableReceiverTrace,
    /// `0x0E`.
    ConnTrace,
    /// `0x0F`: C8v2 `keyschedule` (PROTOCOL v2 H.4, H.8).
    Keyschedule,
    /// `0x10`: C8v2 `cookie` (PROTOCOL v2 H.3).
    Cookie,
    /// `0x11`: C8v2 `token_v2` (PROTOCOL v2 P.12).
    TokenV2,
    /// `0x12`: C8v2 `connect_request_v2` (PROTOCOL v2 H.3).
    ConnectRequestV2,
    /// `0x13`: C8v2 `cookie_reply` (PROTOCOL v2 H.3).
    CookieReply,
    /// `0x14`: C8v2 `challenge` (PROTOCOL v2 H.3).
    Challenge,
    /// `0x15`: C8v2 `challenge_response` (PROTOCOL v2 H.3).
    ChallengeResponse,
    /// `0x16`: C8v2 `refuse` (PROTOCOL v2 H.3).
    Refuse,
    /// `0x17`: C8v2 `refuse_plaintext` (PROTOCOL v2 H.3).
    RefusePlaintext,
    /// `0x19`: C8v2 `blob` (H.3).
    Blob,
    /// `0x1A`: C8v2 `addr_set` (H.2).
    AddrSet,
    /// `0x1B`: C8v2 `client_token_v2` (P.12).
    ClientTokenV2,
    /// `0x1C`: C8v2 `short_header` (P.3).
    ShortHeader,
    /// `0x1D`: C8v2 `counter_reconstruct` (P.10).
    CounterReconstruct,
    /// `0x1E`: C8v2 `reliable_packet_v2` (P.5, P.7).
    ReliablePacketV2,
    /// `0x1F`: C8v2 `disconnect` (P.11).
    Disconnect,
    /// `0x20`: C8v2 `lockstep_state_v2` (P.8).
    LockstepStateV2,
    /// `0x21`: C8v2 `lockstep_inputs_v2` (P.8).
    LockstepInputsV2,
    /// `0x22`: C8v2 `lockstep_confirm_v2` (P.8).
    LockstepConfirmV2,
    /// `0x23`: C8v2 `replication_welcome_v2` (P.8).
    ReplicationWelcomeV2,
    /// `0x24`: C8v2 `replication_input_v2` (P.8).
    ReplicationInputV2,
    /// `0x25`: C8v2 `replication_snapshot_v2` (P.8).
    ReplicationSnapshotV2,
    /// `0x26`: C8v2 `replication_apply_v2` (P.8, P.13).
    ReplicationApplyV2,
    /// `0x27`: C8v2 `receiver_trace_v2` (P.5, P.7), the first C9v2 trace target.
    ReceiverTraceV2,
    /// `0x28`: C8v2 `handshake_trace_v2` (H.5–H.7), one server and its clients.
    HandshakeTraceV2,
    /// `0x29`: C8v2 `key_phase_trace_v2` (H.8, P.7 steps 3–6), one end's `SealedState`.
    KeyPhaseTraceV2,
    /// `0x2A`: C8v2 `migration_trace_v2` (H.9, P.6 S12–S13), `0x28`'s with a data event.
    MigrationTraceV2,
}

impl Target {
    /// Every target, in byte order.
    pub const ALL: [Self; 41] = [
        Self::Varu,
        Self::Vari,
        Self::Primitives,
        Self::Runs,
        Self::Rows,
        Self::SealedHeader,
        Self::ConnectRequest,
        Self::TokenPlaintext,
        Self::TokenOpenRandom,
        Self::ClientToken,
        Self::ReliablePacketDecode,
        Self::ReplayOps,
        Self::ReliableReceiverTrace,
        Self::ConnTrace,
        Self::Keyschedule,
        Self::Cookie,
        Self::TokenV2,
        Self::ConnectRequestV2,
        Self::CookieReply,
        Self::Challenge,
        Self::ChallengeResponse,
        Self::Refuse,
        Self::RefusePlaintext,
        Self::Blob,
        Self::AddrSet,
        Self::ClientTokenV2,
        Self::ShortHeader,
        Self::CounterReconstruct,
        Self::ReliablePacketV2,
        Self::Disconnect,
        Self::LockstepStateV2,
        Self::LockstepInputsV2,
        Self::LockstepConfirmV2,
        Self::ReplicationWelcomeV2,
        Self::ReplicationInputV2,
        Self::ReplicationSnapshotV2,
        Self::ReplicationApplyV2,
        Self::ReceiverTraceV2,
        Self::HandshakeTraceV2,
        Self::KeyPhaseTraceV2,
        Self::MigrationTraceV2,
    ];

    /// The v1 harness's targets (C9), which M1's corpus and canaries cover.
    pub const V1: [Self; 14] = [
        Self::Varu,
        Self::Vari,
        Self::Primitives,
        Self::Runs,
        Self::Rows,
        Self::SealedHeader,
        Self::ConnectRequest,
        Self::TokenPlaintext,
        Self::TokenOpenRandom,
        Self::ClientToken,
        Self::ReliablePacketDecode,
        Self::ReplayOps,
        Self::ReliableReceiverTrace,
        Self::ConnTrace,
    ];

    /// The target byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Varu => 0x01,
            Self::Vari => 0x02,
            Self::Primitives => 0x03,
            Self::Runs => 0x04,
            Self::Rows => 0x05,
            Self::SealedHeader => 0x06,
            Self::ConnectRequest => 0x07,
            Self::TokenPlaintext => 0x08,
            Self::TokenOpenRandom => 0x09,
            Self::ClientToken => 0x0A,
            Self::ReliablePacketDecode => 0x0B,
            Self::ReplayOps => 0x0C,
            Self::ReliableReceiverTrace => 0x0D,
            Self::ConnTrace => 0x0E,
            // C9v2: one byte per C8v2 W category, in its table's order from 0x0F
            // (keyschedule 0x0F … replication_apply_v2 0x26); a byte with no handler yet
            // is unknown to both harnesses.
            Self::Keyschedule => 0x0F,
            Self::Cookie => 0x10,
            Self::TokenV2 => 0x11,
            Self::ConnectRequestV2 => 0x12,
            Self::CookieReply => 0x13,
            Self::Challenge => 0x14,
            Self::ChallengeResponse => 0x15,
            Self::Refuse => 0x16,
            Self::RefusePlaintext => 0x17,
            Self::Blob => 0x19,
            Self::AddrSet => 0x1A,
            Self::ClientTokenV2 => 0x1B,
            Self::ShortHeader => 0x1C,
            Self::CounterReconstruct => 0x1D,
            Self::ReliablePacketV2 => 0x1E,
            Self::Disconnect => 0x1F,
            Self::LockstepStateV2 => 0x20,
            Self::LockstepInputsV2 => 0x21,
            Self::LockstepConfirmV2 => 0x22,
            Self::ReplicationWelcomeV2 => 0x23,
            Self::ReplicationInputV2 => 0x24,
            Self::ReplicationSnapshotV2 => 0x25,
            Self::ReplicationApplyV2 => 0x26,
            Self::ReceiverTraceV2 => 0x27,
            Self::HandshakeTraceV2 => 0x28,
            Self::KeyPhaseTraceV2 => 0x29,
            Self::MigrationTraceV2 => 0x2A,
        }
    }

    /// The target with this byte, or `None` for a byte no target has.
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.byte() == byte)
    }

    /// The fuzz target's name (C9's table), also its corpus directory's.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Varu => "varu",
            Self::Vari => "vari",
            Self::Primitives => "primitives",
            Self::Runs => "runs",
            Self::Rows => "rows",
            Self::SealedHeader => "sealed_header",
            Self::ConnectRequest => "connect_request",
            Self::TokenPlaintext => "token_plaintext",
            Self::TokenOpenRandom => "token_open_random",
            Self::ClientToken => "client_token",
            Self::ReliablePacketDecode => "reliable_packet_decode",
            Self::ReplayOps => "replay_ops",
            Self::ReliableReceiverTrace => "reliable_receiver_trace",
            Self::ConnTrace => "conn_trace",
            Self::Keyschedule => "keyschedule",
            Self::Cookie => "cookie",
            Self::TokenV2 => "token_v2",
            Self::ConnectRequestV2 => "connect_request_v2",
            Self::CookieReply => "cookie_reply",
            Self::Challenge => "challenge",
            Self::ChallengeResponse => "challenge_response",
            Self::Refuse => "refuse",
            Self::RefusePlaintext => "refuse_plaintext",
            Self::Blob => "blob",
            Self::AddrSet => "addr_set",
            Self::ClientTokenV2 => "client_token_v2",
            Self::ShortHeader => "short_header",
            Self::CounterReconstruct => "counter_reconstruct",
            Self::ReliablePacketV2 => "reliable_packet_v2",
            Self::Disconnect => "disconnect",
            Self::LockstepStateV2 => "lockstep_state_v2",
            Self::LockstepInputsV2 => "lockstep_inputs_v2",
            Self::LockstepConfirmV2 => "lockstep_confirm_v2",
            Self::ReplicationWelcomeV2 => "replication_welcome_v2",
            Self::ReplicationInputV2 => "replication_input_v2",
            Self::ReplicationSnapshotV2 => "replication_snapshot_v2",
            Self::ReplicationApplyV2 => "replication_apply_v2",
            Self::ReceiverTraceV2 => "receiver_trace_v2",
            Self::HandshakeTraceV2 => "handshake_trace_v2",
            Self::KeyPhaseTraceV2 => "key_phase_trace_v2",
            Self::MigrationTraceV2 => "migration_trace_v2",
        }
    }

    /// The target with this name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == name)
    }

    /// Whether it is a v2 target (C9v2), which only the v2 harness serves.
    #[must_use]
    pub const fn is_v2(self) -> bool {
        self.byte() >= 0x0F
    }

    /// Whether it is a trace target (`0x0C`–`0x0E`, `0x27`–`0x2A`), whose output is one result
    /// per event.
    #[must_use]
    pub const fn is_trace(self) -> bool {
        matches!(
            self,
            Self::ReplayOps
                | Self::ReliableReceiverTrace
                | Self::ConnTrace
                | Self::ReceiverTraceV2
                | Self::HandshakeTraceV2
                | Self::KeyPhaseTraceV2
                | Self::MigrationTraceV2
        )
    }

    /// The per-event codes the target can produce, which its corpus must reach (C9 ›
    /// Liveness): `0x0C`'s two results (false 0, true 1), `0x0D`'s codes 0, 1, 3, 4 and 5,
    /// `0x0E`'s codes 2–7, `0x27`'s 0, 1, 3, 4 and 5, and `0x28`'s 0, 2, 4, 7, 8 and 9 (its 3 and 5
    /// need a sealed Data packet, which no handshake trace carries), `0x29`'s 0, 2, 4, 6 and 7, and `0x2A`'s 0, 2, 3, 4 and 5. Empty for a decoder, whose
    /// classes are accept and reject.
    #[must_use]
    pub const fn codes(self) -> &'static [u8] {
        match self {
            Self::ReplayOps => &[0, 1],
            Self::ReliableReceiverTrace => &[0, 1, 3, 4, 5],
            Self::ConnTrace => &[2, 3, 4, 5, 6, 7],
            Self::ReceiverTraceV2 => &[0, 1, 3, 4, 5],
            Self::HandshakeTraceV2 => &[0, 2, 4, 7, 8, 9],
            Self::KeyPhaseTraceV2 => &[0, 2, 4, 6, 7],
            Self::MigrationTraceV2 => &[0, 2, 3, 4, 5],
            _ => &[],
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:02X})", self.name(), self.byte())
    }
}

/// Which harness the TS oracle serves (CONTRACTS.md C9v2), chosen when it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Harness {
    /// M1's: an unknown target byte is a compared reject (C-E23). The oracle's default, so
    /// it starts with no flag, exactly as M1 started it.
    V1,
    /// v2's, which serves v1's targets too: an unknown target byte is oracle_error
    /// (ERRATA-REVIEW-P4), because a target one side has and the other lacks is a version
    /// mismatch between harnesses, never a verdict.
    V2,
}

impl Harness {
    /// The oracle's command-line arguments that select this harness.
    #[must_use]
    pub const fn args(self) -> &'static [&'static str] {
        match self {
            Self::V1 => &[],
            Self::V2 => &["--harness", "v2"],
        }
    }
}

/// A verdict class (C9 › Oracle).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// `0x00`.
    Accept,
    /// `0x01`: a decode failure, a refused operation, or a payload outside its target's
    /// domain. Its output is empty.
    Reject,
    /// `0x02`: a TS exception other than `ProtocolError`, an oracle bug. Its output is a
    /// diagnostic, never compared. The Rust side never answers it.
    OracleError,
}

impl Class {
    /// The verdict byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Accept => 0x00,
            Self::Reject => 0x01,
            Self::OracleError => 0x02,
        }
    }

    /// The class with this verdict byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Accept),
            0x01 => Some(Self::Reject),
            0x02 => Some(Self::OracleError),
            _ => None,
        }
    }
}

/// One side's answer to a request (C9 › Rust side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The verdict class.
    pub class: Class,
    /// The output: the target's layout on accept, empty on reject, a diagnostic on
    /// oracle_error.
    pub output: Vec<u8>,
}

impl Verdict {
    /// Accept with `output`.
    #[must_use]
    pub const fn accept(output: Vec<u8>) -> Self {
        Self {
            class: Class::Accept,
            output,
        }
    }

    /// Reject, with the empty output C9 requires.
    #[must_use]
    pub const fn reject() -> Self {
        Self {
            class: Class::Reject,
            output: Vec::new(),
        }
    }
}
