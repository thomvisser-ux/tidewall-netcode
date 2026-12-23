//! The Rust side of the C9v2 trace targets `0x28` `handshake_trace_v2` and `0x2A`
//! `migration_trace_v2` (docs/m2/CONTRACTS.md C8v2, C9v2; PROTOCOL v2 H.5–H.7, H.9; M2-WP21 part
//! 2's layouts, erratum wording P and R): one server under the reference policy and the reference
//! admission policy, and up to 16 clients, every datagram placed by an event. `0x2A` adds a data
//! event, the client's Data packet sealed under phase 0 of its attempt. The payload and output are the TS engine's
//! (`ts/src/conformance/oracle/handshake-v2.ts`), whose header comment is the layout.
//!
//! Three things are the harness's, not an endpoint's, and both sides do them alike:
//! - when a send leaves: an endpoint's handshake answer to a datagram is that event's (a server's
//!   Challenge, CookieReply or Refuse, as C7v2's `handle_datagram` returns it; a client's
//!   ChallengeResponse to the Challenge it accepted); anything else an endpoint sends outside a
//!   poll (a close's copies) leaves at that endpoint's next poll, and a server poll's sends are
//!   ordered stably by destination;
//! - a server poll supplies no Unix time: PROTOCOL raises token time from datagrams only;
//! - a used-token entry PROTOCOL lets a server prune (its token expired, and more than a blob
//!   lifetime since its last Challenge, strictly: review IDX-1) is left out of the canonical
//!   state: it counts toward no step-15 cap and is never evicted (PROTOCOL v2 V13, M2-E37), and no
//!   response can still use it, since step 5 refuses its blob, so nothing observes it.

use std::collections::BTreeMap;

use core::num::{NonZeroU8, NonZeroU64};

use netcore_proto::conn::v2::{
    Admission, Admit, AdmitResponse, ClientClose, ClientConfigV2, ClientEventV2, ClientPhaseV2,
    ClientPolicyV2, ClientV2, CloseOrigin, CloseReasonV2, ConnectionConfig, CookieMode,
    DispositionV2, DropReasonV2, LocalPolicyV2, RecvMetaV2, ServerConfigV2, ServerEventV2,
    ServerV2, TickRate,
};
use netcore_proto::conn::{ConnError, InactivityTimeout};
use netcore_proto::entropy::TestEntropy;
use netcore_proto::keys::{
    BlobKeys, CookieKeys, DhSecret, EpochKeys, KeyUpdateThreshold, ScheduleInput, Secret,
    derive_attempt_secrets, packet_key, transcript_hash,
};
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::reliable::FlushConfig;
use netcore_proto::token::v2::ClientTokenV2;
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    Addr, AddrSet, Cid, CloseReason, DecodedRefuse, KeyPhaseBit, Profile, RefuseReason,
    SHORT_HEADER_LEN, ShortKind, Suite, seal_short,
};
use netcore_proto::{ConnId, Counter, SendBudget, Time, UnixMs};

use crate::codec::{OutputWriter, PayloadReader};
use crate::harness::{Accepted, Decided, HarnessError};
use crate::traces::Marks;

const PROTOCOL_ID: u32 = 0x4d50_0002;
const SERVER: u8 = 255;
const MAX_CLIENTS: usize = 16;
const MAX_EPOCH_KEYS: usize = 8;
const START_LIMIT: u64 = 1 << 43;
const UNIX_LIMIT: u64 = 1 << 53;
/// The reference policy's blob lifetime (C7v2; H.6).
const BLOB_LIFETIME_MS: u64 = 5000;
const MAX_TTL_MS: u32 = 30_000;
/// An epoch key with no end: its life runs past every token time a trace can reach.
const NO_END_MS: u64 = 1 << 53;
/// The drop reasons a trace reports: `DropReasonV2::ALL`'s first 55, `size` through
/// `entropy_refused`, PROTOCOL v2's and handshake.md §5's in the order both endpoints keep. TS's
/// `source_invalid` is a driver's (C18); the rest of `ALL` are this crate's own counters.
const REPORTED: usize = 55;
/// The flush interval, 5 ms.
const FLUSH_US: u64 = 5000;
const MAX_DATAGRAM: usize = 1200;
/// The largest sealed plaintext (H.3): `MAX_DATAGRAM` less the 27 bytes of header and tag.
const MAX_PLAINTEXT: usize = MAX_DATAGRAM - 27;
/// Byte 0 of a ConnectRequest (H.3).
const CONNECT_REQUEST: u8 = 0x50;
/// Byte 0 of a Challenge (H.3).
const CHALLENGE: u8 = 0x52;

#[derive(Clone, Copy)]
struct Pin {
    tag: u8,
    key: [u8; 32],
    counter: u64,
}

#[derive(Clone, Copy)]
struct Row {
    allocation: [u8; 16],
    player: [u8; 32],
    sim_id: [u8; 32],
    request: u8,
    retry_after_ms: u32,
    response: u8,
}

struct ClientSpec<'a> {
    token: &'a [u8],
    entry: u8,
    server: usize,
    source: usize,
    entropy: &'a [u8],
}

enum Event<'a> {
    Connect(usize),
    ClientPoll(usize),
    ServerPoll,
    Deliver {
        index: u16,
        to: u8,
        from: usize,
        flip: Option<(u16, u8)>,
    },
    Inject {
        to: u8,
        from: usize,
        bytes: &'a [u8],
    },
    Advance(u32),
    Restart(Pin, Pin),
    Admission {
        row: usize,
        request: u8,
        retry_after_ms: u32,
        response: u8,
    },
    Disconnect(usize),
    /// `0x2A` only: a Data packet the client seals at `counter` under phase 0 of the attempt the
    /// Challenge at `challenge` answered.
    Data {
        client: usize,
        challenge: u16,
        from: usize,
        counter: u64,
        plaintext: &'a [u8],
    },
}

struct Trace<'a> {
    start_ms: u64,
    unix_ms: u64,
    addr_set: AddrSet,
    core_index: u8,
    epoch_keys: Vec<(u32, [u8; 32])>,
    cookie: Pin,
    blob: Pin,
    cookie_mode: u8,
    pacing_ms: u32,
    cap: u32,
    max_connections: u32,
    rows: Vec<Row>,
    server_entropy: &'a [u8],
    addresses: Vec<Addr>,
    clients: Vec<ClientSpec<'a>>,
    events: Vec<Event<'a>>,
}

fn read_pin(p: &mut PayloadReader<'_>, blob: bool) -> Option<Pin> {
    let tag = p.u8().ok()?;
    let key = p.fixed::<32>().ok()?;
    if !blob {
        return (tag != 0).then_some(Pin {
            tag,
            key,
            counter: 0,
        });
    }
    let counter = p.u64().ok()?;
    (counter < 1 << 32).then_some(Pin { tag, key, counter })
}

fn read_address(bytes: &[u8]) -> Option<Addr> {
    let a = Addr::decode(bytes).ok()?;
    a.scope_id().is_none().then_some(a)
}

/// The payload, judged; `None` for anything outside the layout's domain.
#[allow(
    clippy::too_many_lines,
    reason = "one reader per field, in the layout's order"
)]
fn parse(payload: &[u8], migration: bool) -> Option<Trace<'_>> {
    let mut p = PayloadReader::new(payload);
    let start_ms = p.u64().ok()?;
    let unix_ms = p.u64().ok()?;
    if start_ms >= START_LIMIT || unix_ms >= UNIX_LIMIT {
        return None;
    }
    let addr_set = AddrSet::decode(p.bytes().ok()?).ok()?;
    let core_index = p.u8().ok()?;
    let n = p.list_count(36).ok()?;
    let mut epoch_keys = Vec::new();
    for _ in 0..n {
        epoch_keys.push((p.u32().ok()?, p.fixed::<32>().ok()?));
    }
    if epoch_keys.len() > MAX_EPOCH_KEYS {
        return None;
    }
    for (i, (id, _)) in epoch_keys.iter().enumerate() {
        if epoch_keys
            .iter()
            .skip(i.saturating_add(1))
            .any(|(o, _)| o == id)
        {
            return None;
        }
    }
    let cookie = read_pin(&mut p, false)?;
    let blob = read_pin(&mut p, true)?;
    let cookie_mode = p.enum_u8(2).ok()?;
    let pacing_ms = p.u32().ok()?;
    let cap = p.u32().ok()?;
    let max_connections = p.u32().ok()?;
    if max_connections == 0 {
        return None;
    }
    let n = p.list_count(86).ok()?;
    let mut rows = Vec::new();
    for _ in 0..n {
        rows.push(Row {
            allocation: p.fixed::<16>().ok()?,
            player: p.fixed::<32>().ok()?,
            sim_id: p.fixed::<32>().ok()?,
            request: p.enum_u8(7).ok()?,
            retry_after_ms: p.u32().ok()?,
            response: p.enum_u8(3).ok()?,
        });
    }
    let server_entropy = p.bytes().ok()?;
    let n = p.list_count(4).ok()?;
    let mut addresses = Vec::new();
    for _ in 0..n {
        addresses.push(read_address(p.bytes().ok()?)?);
    }
    let n = p.list_count(15).ok()?;
    let mut clients = Vec::new();
    for _ in 0..n {
        let token = p.bytes().ok()?;
        let (entry, server, source) = (p.u8().ok()?, p.u8().ok()?, p.u8().ok()?);
        let entropy = p.bytes().ok()?;
        clients.push(ClientSpec {
            token,
            entry,
            server: usize::from(server),
            source: usize::from(source),
            entropy,
        });
    }
    if clients.len() > MAX_CLIENTS
        || clients
            .iter()
            .any(|c| c.server >= addresses.len() || c.source >= addresses.len())
    {
        return None;
    }
    let address = |i: u8| (usize::from(i) < addresses.len()).then_some(usize::from(i));
    let client = |i: u8| (usize::from(i) < clients.len()).then_some(usize::from(i));
    let to = |i: u8| (i == SERVER || usize::from(i) < clients.len()).then_some(i);
    let mut events = Vec::new();
    while !p.is_empty() {
        let e = match p.enum_u8(if migration { 10 } else { 9 }).ok()? {
            0 => Event::Connect(client(p.u8().ok()?)?),
            1 => Event::ClientPoll(client(p.u8().ok()?)?),
            2 => Event::ServerPoll,
            3 => {
                let index = p.u16().ok()?;
                let t = to(p.u8().ok()?)?;
                let from = address(p.u8().ok()?)?;
                let flip = if p.present().ok()? {
                    let (offset, xor) = (p.u16().ok()?, p.u8().ok()?);
                    if xor == 0 {
                        return None;
                    }
                    Some((offset, xor))
                } else {
                    None
                };
                Event::Deliver {
                    index,
                    to: t,
                    from,
                    flip,
                }
            }
            4 => {
                let t = to(p.u8().ok()?)?;
                let from = address(p.u8().ok()?)?;
                Event::Inject {
                    to: t,
                    from,
                    bytes: p.bytes().ok()?,
                }
            }
            5 => Event::Advance(p.u32().ok()?),
            6 => Event::Restart(read_pin(&mut p, false)?, read_pin(&mut p, true)?),
            7 => {
                let row = usize::from(p.u8().ok()?);
                if row >= rows.len() {
                    return None;
                }
                Event::Admission {
                    row,
                    request: p.enum_u8(7).ok()?,
                    retry_after_ms: p.u32().ok()?,
                    response: p.enum_u8(3).ok()?,
                }
            }
            8 => Event::Disconnect(client(p.u8().ok()?)?),
            _ => {
                let c = client(p.u8().ok()?)?;
                let challenge = p.u16().ok()?;
                let from = address(p.u8().ok()?)?;
                let counter = p.u64().ok()?;
                let plaintext = p.bytes().ok()?;
                if counter >= UNIX_LIMIT || plaintext.len() > MAX_PLAINTEXT {
                    return None;
                }
                Event::Data {
                    client: c,
                    challenge,
                    from,
                    counter,
                    plaintext,
                }
            }
        };
        events.push(e);
    }
    Some(Trace {
        start_ms,
        unix_ms,
        addr_set,
        core_index,
        epoch_keys,
        cookie,
        blob,
        cookie_mode,
        pacing_ms,
        cap,
        max_connections,
        rows,
        server_entropy,
        addresses,
        clients,
        events,
    })
}

/// The reference admission policy (C7v2): its whole state is the trace's rows.
#[derive(Debug)]
struct Reference {
    rows: core::cell::RefCell<Vec<RowState>>,
    last_step16: core::cell::Cell<bool>,
}

#[derive(Clone, Copy, Debug)]
struct RowState {
    allocation: [u8; 16],
    player: [u8; 32],
    sim_id: [u8; 32],
    request: u8,
    retry_after_ms: u32,
    response: u8,
}

impl Admission for &Reference {
    fn at_request(&self, allocation: AllocationId, sim_id: &[u8; 32], identity: PlayerId) -> Admit {
        self.last_step16.set(false);
        let rows = self.rows.borrow();
        if !rows.iter().any(|r| r.allocation == allocation.0) {
            return Admit::AllocationUnknown;
        }
        let Some(row) = rows
            .iter()
            .find(|r| r.allocation == allocation.0 && r.player == identity.0)
        else {
            return Admit::IdentityRefused;
        };
        match row.request {
            2 => return Admit::AllocationUnknown,
            3 => return Admit::IdentityRefused,
            4 => {
                return Admit::RejoinBackoff {
                    retry_after_ms: row.retry_after_ms,
                };
            }
            _ => {}
        }
        let verdict = if row.sim_id != *sim_id {
            Admit::Incompatible
        } else {
            match row.request {
                1 => Admit::Incompatible,
                5 => Admit::SessionFull,
                6 => Admit::ServerFull,
                _ => Admit::Admit,
            }
        };
        self.last_step16.set(verdict != Admit::Admit);
        verdict
    }

    fn at_response(&self, allocation: AllocationId, identity: PlayerId) -> AdmitResponse {
        let rows = self.rows.borrow();
        match rows
            .iter()
            .find(|r| r.allocation == allocation.0 && r.player == identity.0)
            .map(|r| r.response)
        {
            Some(0) => AdmitResponse::Admit,
            Some(2) => AdmitResponse::Capacity,
            _ => AdmitResponse::RefusedSince,
        }
    }

    fn connection_config(&self, _: AllocationId) -> Option<ConnectionConfig> {
        Some(ConnectionConfig {
            max_server_to_client: 1 << 16,
            tick_rate: TickRate::new(60)?,
            reliable_rate: None,
            token_cap: None,
            handshake_budget: None,
        })
    }

    fn too_slow_retry_after_ms(&self, _: AllocationId, _: PlayerId) -> u32 {
        0
    }
}

/// The close, as the layout writes it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Close {
    class: u8,
    code: Option<u32>,
    field: Option<u32>,
    known: Option<bool>,
    origin: u8,
}

fn close_of(reason: CloseReasonV2, origin: CloseOrigin) -> Close {
    let origin = match origin {
        CloseOrigin::Peer => 0,
        CloseOrigin::Local => 1,
    };
    let c = |class, code, field, known| Close {
        class,
        code,
        field,
        known,
        origin,
    };
    match reason {
        CloseReasonV2::Wire(w) => {
            let field = match w {
                CloseReason::ProtocolViolation(cause) => Some(cause.code()),
                CloseReason::Exhausted(which) => Some(which.code()),
                CloseReason::TooSlow { retry_after_ms } => Some(retry_after_ms),
                CloseReason::Application(code) => Some(code),
                _ => None,
            };
            c(0, Some(w.code()), field, None)
        }
        CloseReasonV2::GenericViolation { .. } => c(1, Some(2), None, None),
        CloseReasonV2::GenericExhausted { .. } => c(1, Some(6), None, None),
        CloseReasonV2::UnknownClose { code } => c(2, Some(code), None, None),
        CloseReasonV2::CloseMalformed { code } => c(3, code, None, None),
        CloseReasonV2::HandshakeTimeout => c(4, None, None, None),
        CloseReasonV2::PathTooSmall => c(5, None, None, None),
        CloseReasonV2::Refused(DecodedRefuse::Known(r)) => {
            let retry = match r {
                RefuseReason::RejoinBackoff { retry_after_ms } => Some(retry_after_ms),
                _ => None,
            };
            c(6, Some(r.code()), retry, Some(true))
        }
        CloseReasonV2::Refused(DecodedRefuse::Unknown { code }) => {
            c(6, Some(code), None, Some(false))
        }
        CloseReasonV2::RefuseMalformed => c(7, None, None, None),
        CloseReasonV2::ChallengeMalformed => c(8, None, None, None),
    }
}

enum EndpointEvent {
    ServerConnected {
        conn: u32,
        allocation: [u8; 16],
        player: [u8; 32],
        user_data: Vec<u8>,
    },
    ServerClosed {
        conn: u32,
        close: Close,
    },
    ClientConnected(u8),
    ClientClosed(u8, Close),
}

struct Slot<'r> {
    server: ServerV2<&'r Reference>,
    ordinals: BTreeMap<u64, u32>,
    next_ordinal: u32,
}

struct Client {
    client: ClientV2,
    entropy: TestEntropy,
    /// `K_tok` and the entry's address set, kept for `0x2A`'s data event.
    k_tok: Secret,
    addr_set: AddrSet,
}

fn time(ms: u64) -> Result<Time, HarnessError> {
    ms.checked_mul(1000)
        .map(Time::from_micros)
        .ok_or(HarnessError::Engine)
}

fn encoded(a: &Addr) -> Result<Vec<u8>, HarnessError> {
    let (bytes, n) = a.encoded().map_err(|_| HarnessError::Encode)?;
    Ok(bytes.get(..n).ok_or(HarnessError::Encode)?.to_vec())
}

fn code_of(d: DispositionV2) -> u8 {
    match d {
        DispositionV2::Ignore => 2,
        DispositionV2::IgnoreAfterAuth => 3,
        DispositionV2::Accept => 4,
        DispositionV2::Fatal => 5,
        DispositionV2::Refuse => 8,
    }
}

fn phase_of(p: ClientPhaseV2) -> u8 {
    match p {
        ClientPhaseV2::Idle => 0,
        ClientPhaseV2::Requesting => 1,
        ClientPhaseV2::Responding => 2,
        ClientPhaseV2::Connected => 3,
        ClientPhaseV2::Closed => 4,
    }
}

fn build<'r>(
    t: &Trace<'_>,
    admission: &'r Reference,
    cookie: Pin,
    blob: Pin,
    now: Time,
    next_ordinal: u32,
) -> Result<Slot<'r>, HarnessError> {
    let mut keys = EpochKeys::new(MAX_TTL_MS);
    for (id, key) in &t.epoch_keys {
        keys.deliver(*id, &Key::from_bytes(*key), UnixMs::from_millis(NO_END_MS))
            .map_err(|_| HarnessError::Engine)?;
    }
    let mut policy = LocalPolicyV2::reference();
    policy.cookie = if t.cookie_mode == 1 {
        CookieMode::Always
    } else {
        CookieMode::Never
    };
    policy.challenge_pacing_ms = t.pacing_ms;
    policy.challenge_cap = t.cap;
    policy.max_connections = t.max_connections;
    let flush = FlushConfig::new(NonZeroU64::new(FLUSH_US).ok_or(HarnessError::Engine)?);
    // `new` draws its own keys, which the pins replace: those draws come from neither stream.
    let mut keys_drawn = TestEntropy::from_bytes(&[0x5a; 64]);
    let mut policy_entropy = TestEntropy::from_bytes(&[0xa5; 1024]);
    let mut server = ServerV2::new(
        ServerConfigV2 {
            protocol_id: PROTOCOL_ID,
            addr_set: t.addr_set,
            max_ttl_ms: MAX_TTL_MS,
            inactivity: InactivityTimeout::MIN,
            flush,
            policy,
            core_index: t.core_index,
            key_update: KeyUpdateThreshold::PROTOCOL,
        },
        keys,
        admission,
        &mut keys_drawn,
        &mut policy_entropy,
        now,
    )
    .map_err(|_| HarnessError::Engine)?;
    let tag = NonZeroU8::new(cookie.tag).ok_or(HarnessError::Engine)?;
    server.pin_keys_for_test(
        CookieKeys::pinned(tag, Key::from_bytes(cookie.key), now),
        BlobKeys::pinned(blob.tag, Key::from_bytes(blob.key), now, blob.counter),
    );
    Ok(Slot {
        server,
        ordinals: BTreeMap::new(),
        next_ordinal,
    })
}

/// A judged client, or `None` for one the layout refuses.
fn client_of(
    t: &Trace<'_>,
    spec: &ClientSpec<'_>,
    now: Time,
) -> Result<Option<Client>, HarnessError> {
    let Ok(mut token) = ClientTokenV2::decode(spec.token, PROTOCOL_ID) else {
        return Ok(None);
    };
    let expires_at = token.expires_at();
    let mut entry = None;
    for _ in 0..=spec.entry {
        entry = token.take_next();
        if entry.is_none() {
            return Ok(None);
        }
    }
    let Some(entry) = entry else {
        return Ok(None);
    };
    let server = *t.addresses.get(spec.server).ok_or(HarnessError::Engine)?;
    let in_set = match server.ip() {
        core::net::IpAddr::V4(v4) => entry.addr_set().v4() == Some(v4.octets()),
        core::net::IpAddr::V6(v6) => entry.addr_set().v6() == Some(v6.octets()),
    } && entry.addr_set().port() == server.port();
    if entry.suite() != Suite::NoExchange
        || entry.k_tok().as_bytes().iter().all(|b| *b == 0)
        || !in_set
    {
        return Ok(None);
    }
    let cfg = ClientConfigV2 {
        protocol_id: PROTOCOL_ID,
        expires_at,
        server,
        max_server_to_client: 1 << 16,
        inactivity: InactivityTimeout::MIN,
        flush: FlushConfig::new(NonZeroU64::new(FLUSH_US).ok_or(HarnessError::Engine)?),
        policy: ClientPolicyV2::default(),
        max_datagram: MAX_DATAGRAM,
        key_update: KeyUpdateThreshold::PROTOCOL,
    };
    let k_tok = entry.k_tok().clone();
    let addr_set = *entry.addr_set();
    let Ok(client) = ClientV2::new(cfg, entry, now) else {
        return Ok(None);
    };
    Ok(Some(Client {
        client,
        entropy: TestEntropy::from_bytes(spec.entropy),
        k_tok,
        addr_set,
    }))
}

fn counters(slot: &Slot<'_>, clients: &[Client]) -> Vec<[u64; REPORTED]> {
    let read = |get: &dyn Fn(DropReasonV2) -> u64| {
        let mut row = [0u64; REPORTED];
        for (v, r) in row.iter_mut().zip(DropReasonV2::ALL.iter()) {
            *v = get(*r);
        }
        row
    };
    let mut all = vec![read(&|r| slot.server.drops().get(r))];
    for c in clients {
        all.push(read(&|r| c.client.drops().get(r)));
    }
    all
}

/// The entry bookkeeping of the harness: per (keyId, nonce), the token's expiresAt and the last
/// answer that recorded its entry (a Challenge, or a step-16 Refuse).
type Answered = BTreeMap<(u32, [u8; 12]), (u32, u64)>;

fn note_answer(answered: &mut Answered, data: &[u8], code: u8, step16: bool, now_ms: u64) {
    if data.first() != Some(&CONNECT_REQUEST) || !(code == 4 || (code == 8 && step16)) {
        return;
    }
    let (Some(id), Some(exp), Some(nonce)) = (data.get(5..9), data.get(9..13), data.get(13..25))
    else {
        return;
    };
    let (Ok(id), Ok(exp), Ok(nonce)) = (
        <[u8; 4]>::try_from(id),
        <[u8; 4]>::try_from(exp),
        <[u8; 12]>::try_from(nonce),
    ) else {
        return;
    };
    answered.insert(
        (u32::from_le_bytes(id), nonce),
        (u32::from_le_bytes(exp), now_ms),
    );
}

/// `0x28` handshake_trace_v2.
pub(crate) fn handshake_trace_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    run(payload, false)
}

/// `0x2A` migration_trace_v2: `0x28`'s layout and engine, with the data event (tag 9).
pub(crate) fn migration_trace_v2(payload: &[u8]) -> Result<Decided, HarnessError> {
    run(payload, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "one arm per event, in the layout's order"
)]
fn run(payload: &[u8], migration: bool) -> Result<Decided, HarnessError> {
    let Some(t) = parse(payload, migration) else {
        return Ok(Decided::Reject);
    };
    let mut now_ms = t.start_ms;
    let mut unix_ms = t.unix_ms;
    let reference = Reference {
        rows: core::cell::RefCell::new(
            t.rows
                .iter()
                .map(|r| RowState {
                    allocation: r.allocation,
                    player: r.player,
                    sim_id: r.sim_id,
                    request: r.request,
                    retry_after_ms: r.retry_after_ms,
                    response: r.response,
                })
                .collect(),
        ),
        last_step16: core::cell::Cell::new(false),
    };
    let mut server_entropy = TestEntropy::from_bytes(t.server_entropy);
    let mut slot = build(&t, &reference, t.cookie, t.blob, time(now_ms)?, 0)?;
    let mut clients = Vec::new();
    for spec in &t.clients {
        let Some(c) = client_of(&t, spec, time(now_ms)?)? else {
            return Ok(Decided::Reject);
        };
        clients.push(c);
    }
    let mut queue: Vec<Vec<u8>> = Vec::new();
    let mut answered = Answered::new();
    let mut out = OutputWriter::new();
    let mut first_code = None;
    let mut last_field = None;
    let mut codes = Vec::new();
    let mut buf = [0u8; MAX_DATAGRAM];
    for e in &t.events {
        let now = time(now_ms)?;
        let before = counters(&slot, &clients);
        let mut transmits: Vec<(u8, Vec<u8>, Vec<u8>)> = Vec::new();
        let mut code = 0u8;
        match e {
            Event::Connect(i) => {
                let c = clients.get_mut(*i).ok_or(HarnessError::Engine)?;
                if c.client.phase() == ClientPhaseV2::Idle {
                    match c.client.connect(now, &mut c.entropy) {
                        Ok(()) => {}
                        Err(ConnError::Entropy(_)) => code = 7,
                        Err(_) => return Err(HarnessError::Engine),
                    }
                } else {
                    code = 9;
                }
            }
            Event::ClientPoll(i) => {
                let c = clients.get_mut(*i).ok_or(HarnessError::Engine)?;
                let sender = u8::try_from(*i).map_err(|_| HarnessError::Engine)?;
                c.client
                    .handle_timeout(now)
                    .map_err(|_| HarnessError::Engine)?;
                loop {
                    let mut b = SendBudget::UNLIMITED;
                    let Some(tx) = c
                        .client
                        .poll_transmit(now, &mut b, &mut buf)
                        .map_err(|_| HarnessError::Engine)?
                    else {
                        break;
                    };
                    let d = buf.get(..tx.len).ok_or(HarnessError::Engine)?.to_vec();
                    transmits.push((sender, encoded(&tx.destination)?, d));
                }
            }
            Event::ServerPoll => {
                let token_time = slot.server.token_time();
                slot.server
                    .handle_timeout(now, token_time, &mut server_entropy)
                    .map_err(|_| HarnessError::Engine)?;
                loop {
                    let mut b = SendBudget::UNLIMITED;
                    let Some(tx) = slot
                        .server
                        .poll_transmit(now, &mut b, &mut server_entropy, &mut buf)
                        .map_err(|_| HarnessError::Engine)?
                    else {
                        break;
                    };
                    let d = buf.get(..tx.len).ok_or(HarnessError::Engine)?.to_vec();
                    transmits.push((SERVER, encoded(&tx.destination)?, d));
                }
                // Stable by destination: which connection a poll serves first is the
                // implementation's.
                transmits.sort_by(|a, b| a.1.cmp(&b.1));
            }
            Event::Deliver { .. } | Event::Inject { .. } | Event::Data { .. } => {
                let (to, from) = match e {
                    Event::Deliver { to, from, .. } | Event::Inject { to, from, .. } => {
                        (*to, *from)
                    }
                    Event::Data { from, .. } => (SERVER, *from),
                    _ => return Err(HarnessError::Engine),
                };
                let mut data = match e {
                    Event::Deliver { index, flip, .. } => {
                        let Some(q) = queue.get(usize::from(*index)) else {
                            return Ok(Decided::Reject);
                        };
                        let mut d = q.clone();
                        if let Some((offset, xor)) = flip {
                            let Some(b) = d.get_mut(usize::from(*offset)) else {
                                return Ok(Decided::Reject);
                            };
                            *b ^= xor;
                        }
                        d
                    }
                    Event::Inject { bytes, .. } => bytes.to_vec(),
                    Event::Data {
                        client,
                        challenge,
                        counter,
                        plaintext,
                        ..
                    } => {
                        let c = clients.get(*client).ok_or(HarnessError::Engine)?;
                        match sealed_data(&queue, *challenge, *counter, plaintext, c)? {
                            Some(d) => d,
                            None => return Ok(Decided::Reject),
                        }
                    }
                    _ => return Err(HarnessError::Engine),
                };
                let from = *t.addresses.get(from).ok_or(HarnessError::Engine)?;
                let meta = RecvMetaV2::new(from);
                if to == SERVER {
                    let mut reply = [0u8; MAX_DATAGRAM];
                    let original = data.clone();
                    match slot.server.handle_datagram(
                        now,
                        UnixMs::from_millis(unix_ms),
                        meta,
                        &mut data,
                        &mut server_entropy,
                        &mut reply,
                    ) {
                        Ok(h) => {
                            code = code_of(h.disposition);
                            note_answer(
                                &mut answered,
                                &original,
                                code,
                                reference.last_step16.get(),
                                now_ms,
                            );
                            if let Some(r) = h.reply {
                                let d = reply.get(..r.len).ok_or(HarnessError::Engine)?.to_vec();
                                transmits.push((SERVER, encoded(&r.destination)?, d));
                            }
                        }
                        Err(ConnError::Entropy(_)) => code = 7,
                        Err(_) => return Err(HarnessError::Engine),
                    }
                    while slot.server.poll_delivery().is_some() {}
                } else {
                    let c = clients
                        .get_mut(usize::from(to))
                        .ok_or(HarnessError::Engine)?;
                    let was = c.client.phase();
                    let d = c
                        .client
                        .handle_datagram(now, meta, &mut data)
                        .map_err(|_| HarnessError::Engine)?;
                    code = code_of(d);
                    while c.client.poll_delivery().is_some() {}
                    // The answer to an accepted Challenge is this event's, as TS sends it.
                    if was == ClientPhaseV2::Requesting
                        && c.client.phase() == ClientPhaseV2::Responding
                    {
                        loop {
                            let mut b = SendBudget::UNLIMITED;
                            let Some(tx) = c
                                .client
                                .poll_transmit(now, &mut b, &mut buf)
                                .map_err(|_| HarnessError::Engine)?
                            else {
                                break;
                            };
                            let d = buf.get(..tx.len).ok_or(HarnessError::Engine)?.to_vec();
                            transmits.push((to, encoded(&tx.destination)?, d));
                        }
                    }
                }
            }
            Event::Advance(ms) => {
                now_ms = now_ms
                    .checked_add(u64::from(*ms))
                    .ok_or(HarnessError::Engine)?;
                unix_ms = unix_ms
                    .checked_add(u64::from(*ms))
                    .ok_or(HarnessError::Engine)?;
                if now_ms >= START_LIMIT || unix_ms >= UNIX_LIMIT {
                    return Ok(Decided::Reject);
                }
            }
            Event::Restart(cookie, blob) => {
                let next = slot.next_ordinal;
                slot = build(&t, &reference, *cookie, *blob, now, next)?;
                answered.clear();
            }
            Event::Admission {
                row,
                request,
                retry_after_ms,
                response,
            } => {
                let mut rows = reference.rows.borrow_mut();
                let r = rows.get_mut(*row).ok_or(HarnessError::Engine)?;
                r.request = *request;
                r.retry_after_ms = *retry_after_ms;
                r.response = *response;
            }
            Event::Disconnect(i) => {
                let c = clients.get_mut(*i).ok_or(HarnessError::Engine)?;
                if c.client.disconnect(ClientClose::Closed).is_err() {
                    code = 9;
                }
            }
        }
        // Events: the server's first, then each client's.
        let mut events = Vec::new();
        while let Some(ev) = slot.server.poll_event() {
            match ev {
                ServerEventV2::Connected {
                    conn,
                    allocation,
                    player,
                    user_data,
                } => {
                    let ordinal = slot.next_ordinal;
                    slot.next_ordinal = ordinal.checked_add(1).ok_or(HarnessError::Engine)?;
                    slot.ordinals.insert(conn_key(conn), ordinal);
                    events.push(EndpointEvent::ServerConnected {
                        conn: ordinal,
                        allocation: allocation.0,
                        player: player.0,
                        user_data,
                    });
                }
                // A close's final counters (M2-WP19) are not in M2-E32's layout: the trace compares
                // the drops each event moved, not a connection's closing statistics.
                ServerEventV2::Closed {
                    conn,
                    reason,
                    origin,
                    stats: _,
                } => {
                    let ordinal = *slot
                        .ordinals
                        .get(&conn_key(conn))
                        .ok_or(HarnessError::Engine)?;
                    events.push(EndpointEvent::ServerClosed {
                        conn: ordinal,
                        close: close_of(reason, origin),
                    });
                }
            }
        }
        for (i, c) in clients.iter_mut().enumerate() {
            let i = u8::try_from(i).map_err(|_| HarnessError::Engine)?;
            while let Some(ev) = c.client.poll_event() {
                events.push(match ev {
                    ClientEventV2::Connected => EndpointEvent::ClientConnected(i),
                    ClientEventV2::Closed { reason, origin } => {
                        EndpointEvent::ClientClosed(i, close_of(reason, origin))
                    }
                });
            }
        }
        let after = counters(&slot, &clients);
        // A restart's counters start again from zero.
        let before = if matches!(e, Event::Restart(..)) {
            let mut b = before;
            if let Some(s) = b.first_mut() {
                *s = [0; REPORTED];
            }
            b
        } else {
            before
        };
        first_code.get_or_insert(out.len());
        out.u8(code);
        codes.push(code);
        let mut drops = Vec::new();
        for (k, (a, b)) in after.iter().zip(before.iter()).enumerate() {
            for (reason, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                let moved = x.wrapping_sub(*y);
                if moved != 0 {
                    let endpoint = if k == 0 {
                        SERVER
                    } else {
                        u8::try_from(k.wrapping_sub(1)).map_err(|_| HarnessError::Engine)?
                    };
                    drops.push((
                        endpoint,
                        u8::try_from(reason).map_err(|_| HarnessError::Engine)?,
                        u32::try_from(moved).map_err(|_| HarnessError::Engine)?,
                    ));
                }
            }
        }
        out.count(drops.len())?;
        for (endpoint, reason, count) in drops {
            out.u8(endpoint);
            out.u8(reason);
            out.u32(count);
        }
        out.count(events.len())?;
        for ev in &events {
            match ev {
                EndpointEvent::ServerConnected {
                    conn,
                    allocation,
                    player,
                    user_data,
                } => {
                    out.u8(SERVER);
                    out.u8(0);
                    out.u32(*conn);
                    out.fixed(allocation);
                    out.fixed(player);
                    out.bytes(user_data)?;
                }
                EndpointEvent::ServerClosed { conn, close } => {
                    out.u8(SERVER);
                    out.u8(1);
                    out.u32(*conn);
                    write_close(&mut out, *close);
                }
                EndpointEvent::ClientConnected(i) => {
                    out.u8(*i);
                    out.u8(0);
                }
                EndpointEvent::ClientClosed(i, close) => {
                    out.u8(*i);
                    out.u8(1);
                    write_close(&mut out, *close);
                }
            }
        }
        out.count(transmits.len())?;
        for (sender, to, bytes) in transmits {
            out.u8(sender);
            out.bytes(&to)?;
            out.bytes(&bytes)?;
            queue.push(bytes);
        }
        let state = slot.server.canonical_state();
        let token_time = state.token_time.as_millis();
        out.u64(token_time);
        let mut tokens: Vec<_> = state
            .tokens
            .iter()
            .filter(|k| {
                answered.get(&(k.key_id, k.nonce)).is_none_or(|(exp, at)| {
                    !(token_time >= u64::from(*exp).saturating_mul(1000)
                        && now_ms > at.saturating_add(BLOB_LIFETIME_MS))
                })
            })
            .collect();
        tokens.sort_by_key(|k| (k.key_id, k.nonce));
        out.count(tokens.len())?;
        for k in tokens {
            out.u32(k.key_id);
            out.fixed(&k.nonce);
            out.bytes(&encoded(&k.source)?)?;
            out.bool(k.consumed);
            out.u32(k.challenges);
        }
        let mut conns: Vec<_> = state.connections.iter().collect();
        conns.sort_by_key(|c| c.cid.0);
        out.count(conns.len())?;
        for c in conns {
            out.fixed(&c.cid.0);
            out.fixed(&c.allocation.0);
            out.fixed(&c.player.0);
            out.u64(c.send_phase);
            out.u64(c.receive_phase);
            out.u64(c.first_m);
            out.bytes(&encoded(&c.path)?)?;
            out.bool(c.validated);
            match c.budget {
                Some((received, sent)) => {
                    out.u8(1);
                    out.u64(received);
                    out.u64(sent);
                }
                None => out.u8(0),
            }
        }
        out.count(clients.len())?;
        for c in &clients {
            out.u8(phase_of(c.client.phase()));
        }
        last_field = out.len().checked_sub(1);
    }
    Ok(Decided::Accept(Accepted::trace(
        out.finish(),
        Marks {
            first_code,
            last_field,
        },
        codes,
    )))
}

/// `0x2A`'s data event: the Data packet the client would seal at `counter` under phase 0, its
/// keys derived (H.4) from the Challenge at `challenge` and the request it answers, the first
/// queued ConnectRequest with that Challenge's echo. `None` when the queue holds neither.
fn sealed_data(
    queue: &[Vec<u8>],
    challenge: u16,
    counter: u64,
    plaintext: &[u8],
    c: &Client,
) -> Result<Option<Vec<u8>>, HarnessError> {
    let Some(ch) = queue.get(usize::from(challenge)) else {
        return Ok(None);
    };
    let field = |r: core::ops::Range<usize>| ch.get(r).map(<[u8]>::to_vec);
    let (Some(cid), Some(echo), Some(cookie), Some(server_random), Some(server_share)) = (
        field(5..13),
        field(13..45),
        field(45..62),
        field(62..94),
        field(94..126),
    ) else {
        return Ok(None);
    };
    if ch.first() != Some(&CHALLENGE) {
        return Ok(None);
    }
    let Some(request) = queue.iter().find(|q| {
        q.first() == Some(&CONNECT_REQUEST)
            && q.get(25..57) == Some(echo.as_slice())
            && q.get(89..106) == Some(cookie.as_slice())
    }) else {
        return Ok(None);
    };
    let fixed = |v: &[u8]| <[u8; 32]>::try_from(v).map_err(|_| HarnessError::Engine);
    let client_share = fixed(request.get(57..89).ok_or(HarnessError::Engine)?)?;
    let th = transcript_hash(request);
    let (client_random, server_random, server_share) =
        (fixed(&echo)?, fixed(&server_random)?, fixed(&server_share)?);
    let input = ScheduleInput {
        protocol_id: PROTOCOL_ID,
        profile: Profile::Sealed,
        addr_set: &c.addr_set,
        transcript: &th,
        client_random: &client_random,
        server_random: &server_random,
        client_share: &client_share,
        server_share: &server_share,
    };
    let secrets = derive_attempt_secrets(&c.k_tok, &DhSecret::from_bytes_for_test([0; 32]), &input)
        .map_err(|_| HarnessError::Engine)?;
    let key = packet_key(&secrets.c2s).map_err(|_| HarnessError::Engine)?;
    let mut out = [0u8; MAX_DATAGRAM];
    let end = SHORT_HEADER_LEN
        .checked_add(plaintext.len())
        .ok_or(HarnessError::Engine)?;
    out.get_mut(SHORT_HEADER_LEN..end)
        .ok_or(HarnessError::Engine)?
        .copy_from_slice(plaintext);
    let cid = <[u8; 8]>::try_from(cid.as_slice()).map_err(|_| HarnessError::Engine)?;
    let n = seal_short(
        ShortKind::Data,
        KeyPhaseBit::Zero,
        Cid(cid),
        Counter::new(counter).map_err(|_| HarnessError::Engine)?,
        &key,
        &mut out,
        plaintext.len(),
    )
    .map_err(|_| HarnessError::Engine)?;
    Ok(Some(out.get(..n).ok_or(HarnessError::Engine)?.to_vec()))
}

fn conn_key(c: ConnId) -> u64 {
    c.get()
}

fn write_close(out: &mut OutputWriter, c: Close) {
    out.u8(c.class);
    match c.class {
        0 | 6 => {
            out.u32(c.code.unwrap_or(0));
            if c.class == 6 {
                out.bool(c.known.unwrap_or(false));
            }
            match c.field {
                Some(v) => {
                    out.u8(1);
                    out.u32(v);
                }
                None => out.u8(0),
            }
        }
        1 | 2 => out.u32(c.code.unwrap_or(0)),
        3 => match c.code {
            Some(v) => {
                out.u8(1);
                out.u32(v);
            }
            None => out.u8(0),
        },
        _ => {}
    }
    out.u8(c.origin);
}
