//! The S-class traces of M2-WP14 (handshake.md §6 and §7; wire-v2.md R4): each row marked WP14, each
//! guard with its positive control. Times start far from zero, so an expression that only works
//! from t = 0 fails here. The named traces become `hs2-`, `kp-` and `mg-` vectors at M2-WP21.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention,
    clippy::field_reassign_with_default,
    clippy::unnecessary_to_owned,
    clippy::manual_is_multiple_of,
    reason = "test code: a failed expectation is the test failing"
)]

extern crate std;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::num::{NonZeroU32, NonZeroU64};

use super::policy::{CEILING_OPEN_WU, INBOUND_DEPTH_FLOOR, open_work_units};
use super::server::ServerMutation;
use super::*;
use crate::conn::{InactivityTimeout, Reliability};
use crate::entropy::TestEntropy;
use crate::keys::{EpochKeys, KeyUpdateThreshold};
use crate::link::{AllocationId, PlayerId};
use crate::reliable::FlushConfig;
use crate::token::v2::{
    ClientTokenEntryV2, EpochIssuer, IssueParamsV2, MAX_EPOCH_SUITE2_MS, issue_v2,
};
use crate::wire::v2::{
    Addr, AddrSet, CloseReason, ConnectRequestV2, DecodedRefuse, ExhaustedWhich, FatalCause,
    Profile, RefuseReason, Suite,
};
use crate::{ConnId, SendBudget, Time, UnixMs};

const PID: u32 = 0x4d50_0002;
const T0: u64 = 7_000_000_000;
const UNIX0: u64 = 1_700_000_000_000;
const SIM: [u8; 32] = [7; 32];
const TICK_US: u64 = 16_667;

fn set() -> AddrSet {
    AddrSet::new(Some([10, 0, 0, 1]), None, 4000).unwrap()
}

fn server_addr() -> Addr {
    Addr::v4([10, 0, 0, 1], 4000).unwrap()
}

fn peer(n: u8) -> Addr {
    Addr::v4([192, 168, n, 7], 5000).unwrap()
}

fn config_default() -> ConnectionConfig {
    ConnectionConfig {
        max_server_to_client: 4096,
        tick_rate: TickRate::new(60).unwrap(),
        reliable_rate: None,
        token_cap: None,
        handshake_budget: None,
    }
}

#[derive(Debug)]
struct Ad {
    request: Cell<Admit>,
    response: Cell<AdmitResponse>,
    config: Cell<Option<ConnectionConfig>>,
    requests: Cell<u32>,
    responses: Cell<u32>,
    retry: Cell<u32>,
    seen_request: Cell<Option<(AllocationId, [u8; 32], PlayerId)>>,
    seen_response: Cell<Option<(AllocationId, PlayerId)>>,
    seen_config: Cell<Option<AllocationId>>,
    seen_retry: Cell<Option<(AllocationId, PlayerId)>>,
}

impl Default for Ad {
    fn default() -> Self {
        Self {
            request: Cell::new(Admit::Admit),
            response: Cell::new(AdmitResponse::Admit),
            config: Cell::new(Some(config_default())),
            requests: Cell::new(0),
            responses: Cell::new(0),
            retry: Cell::new(0),
            seen_request: Cell::new(None),
            seen_response: Cell::new(None),
            seen_config: Cell::new(None),
            seen_retry: Cell::new(None),
        }
    }
}

impl Admission for Ad {
    fn at_request(&self, a: AllocationId, sim: &[u8; 32], p: PlayerId) -> Admit {
        self.seen_request.set(Some((a, *sim, p)));
        self.requests.set(self.requests.get() + 1);
        self.request.get()
    }

    fn at_response(&self, a: AllocationId, p: PlayerId) -> AdmitResponse {
        self.seen_response.set(Some((a, p)));
        self.responses.set(self.responses.get() + 1);
        self.response.get()
    }

    fn connection_config(&self, a: AllocationId) -> Option<ConnectionConfig> {
        self.seen_config.set(Some(a));
        self.config.get()
    }

    fn too_slow_retry_after_ms(&self, a: AllocationId, p: PlayerId) -> u32 {
        self.seen_retry.set(Some((a, p)));
        self.retry.get()
    }
}

fn flush() -> FlushConfig {
    FlushConfig::new(NonZeroU64::new(5_000).unwrap())
}

struct Rig {
    server: ServerV2<Ad>,
    issuer: EpochIssuer,
    entropy: TestEntropy,
    now: u64,
    unix: u64,
    next_token_seed: u64,
    threshold: KeyUpdateThreshold,
}

fn rig_with(policy: LocalPolicyV2, threshold: KeyUpdateThreshold) -> Rig {
    rig_seeded(1, policy, threshold)
}

fn rig_seeded(seed: u64, policy: LocalPolicyV2, threshold: KeyUpdateThreshold) -> Rig {
    let mut e = TestEntropy::from_seed(seed, 4 << 20);
    let mut pe = TestEntropy::from_seed(2, 1024);
    let now = UnixMs::from_millis(UNIX0);
    let issuer = EpochIssuer::new(
        PID,
        30_000,
        MAX_EPOCH_SUITE2_MS,
        vec![set()],
        1,
        now,
        &mut e,
    )
    .unwrap();
    let mut keys = EpochKeys::new(30_000);
    issuer.deliver_to(&mut keys).unwrap();
    let server = ServerV2::new(
        ServerConfigV2 {
            protocol_id: PID,
            addr_set: set(),
            max_ttl_ms: 30_000,
            inactivity: InactivityTimeout::MIN,
            flush: flush(),
            policy,
            core_index: 3,
            key_update: threshold,
        },
        keys,
        Ad::default(),
        &mut e,
        &mut pe,
        Time::from_micros(T0),
    )
    .unwrap();
    Rig {
        server,
        issuer,
        entropy: e,
        now: T0,
        unix: UNIX0,
        next_token_seed: 100,
        threshold,
    }
}

fn rig() -> Rig {
    rig_with(open_policy(), KeyUpdateThreshold::PROTOCOL)
}

/// The defaults with cookies off, so a trace about something else needs no CookieReply round.
fn open_policy() -> LocalPolicyV2 {
    LocalPolicyV2 {
        cookie: CookieMode::Never,
        ..LocalPolicyV2::default()
    }
}

fn alloc_id(a: u8) -> AllocationId {
    AllocationId([a; 16])
}

fn player(p: u8) -> PlayerId {
    PlayerId([p; 32])
}

impl Rig {
    fn t(&self) -> Time {
        Time::from_micros(self.now)
    }

    fn u(&self) -> UnixMs {
        UnixMs::from_millis(self.unix)
    }

    fn advance(&mut self, us: u64) {
        self.now += us;
        self.unix += us / 1000;
    }

    fn token(&mut self, a: u8, p: u8) -> Box<ClientTokenEntryV2> {
        self.token_ttl(a, p, 20)
    }

    /// A token expiring `ttl_s` seconds from the rig's Unix time.
    fn token_ttl(&mut self, a: u8, p: u8, ttl_s: u64) -> Box<ClientTokenEntryV2> {
        self.next_token_seed += 1;
        let mut e = TestEntropy::from_seed(self.next_token_seed, 4096);
        let addr_set = set();
        let params = IssueParamsV2 {
            suite: Suite::NoExchange,
            addr_set: &addr_set,
            allocation: alloc_id(a),
            player: player(p),
            sim_id: &SIM,
            user_data: b"user",
            expires_at: (self.unix / 1000 + ttl_s) as u32,
        };
        let now = self.u();
        issue_v2(&mut self.issuer, &params, now, &mut e).unwrap()
    }

    fn client(&mut self, a: u8, p: u8) -> ClientV2 {
        let entry = self.token(a, p);
        self.client_from(entry)
    }

    fn client_from(&mut self, entry: Box<ClientTokenEntryV2>) -> ClientV2 {
        self.client_from_ttl(entry, 20)
    }

    /// A client whose token expires `ttl_s` seconds from the rig's Unix time.
    fn client_from_ttl(&mut self, entry: Box<ClientTokenEntryV2>, ttl_s: u64) -> ClientV2 {
        let cfg = ClientConfigV2 {
            protocol_id: PID,
            expires_at: (self.unix / 1000 + ttl_s) as u32,
            server: server_addr(),
            max_server_to_client: 4096,
            inactivity: InactivityTimeout::MIN,
            flush: flush(),
            policy: ClientPolicyV2::default(),
            max_datagram: 1200,
            key_update: self.threshold,
        };
        let mut c = ClientV2::new(cfg, entry, self.t()).unwrap();
        self.next_token_seed += 1;
        let mut e = TestEntropy::from_seed(self.next_token_seed, 256);
        c.connect(self.t(), &mut e).unwrap();
        c
    }

    /// One client datagram, in order, or `None`.
    fn client_tx(&mut self, c: &mut ClientV2) -> Option<Vec<u8>> {
        let mut out = vec![0u8; 1200];
        let mut b = SendBudget::UNLIMITED;
        let t = c.poll_transmit(self.t(), &mut b, &mut out).unwrap()?;
        out.truncate(t.len);
        Some(out)
    }

    fn to_server(&mut self, from: Addr, bytes: &[u8]) -> (DispositionV2, Option<Vec<u8>>) {
        self.to_server_meta(RecvMetaV2::new(from), bytes)
    }

    fn to_server_meta(
        &mut self,
        meta: RecvMetaV2,
        bytes: &[u8],
    ) -> (DispositionV2, Option<Vec<u8>>) {
        let mut buf = bytes.to_vec();
        let mut out = vec![0u8; 1200];
        let (t, u) = (self.t(), self.u());
        let h = self
            .server
            .handle_datagram(t, u, meta, &mut buf, &mut self.entropy, &mut out)
            .unwrap();
        while self.server.poll_delivery().is_some() {}
        let reply = h.reply.map(|r| {
            assert_eq!(
                r.destination, meta.from,
                "H.6: replies go to the request's source"
            );
            assert_eq!(
                r.source, meta.local,
                "H.6: and from the address it arrived at"
            );
            out[..r.len].to_vec()
        });
        (h.disposition, reply)
    }

    /// Every server datagram owed now, with its destination.
    fn server_tx(&mut self) -> Vec<(Addr, Vec<u8>)> {
        let mut all = Vec::new();
        loop {
            let mut out = vec![0u8; 1200];
            let mut b = SendBudget::UNLIMITED;
            let t = self.t();
            let Some(tx) = self
                .server
                .poll_transmit(t, &mut b, &mut self.entropy, &mut out)
                .unwrap()
            else {
                return all;
            };
            out.truncate(tx.len);
            all.push((tx.destination, out));
        }
    }

    fn to_client(&mut self, c: &mut ClientV2, bytes: &[u8]) -> DispositionV2 {
        let mut buf = bytes.to_vec();
        let d = c
            .handle_datagram(self.t(), RecvMetaV2::new(server_addr()), &mut buf)
            .unwrap();
        while c.poll_delivery().is_some() {}
        d
    }

    /// One exchange in each direction at this instant, with `from` as the client's source.
    fn exchange(&mut self, c: &mut ClientV2, from: Addr) {
        while let Some(d) = self.client_tx(c) {
            let (_, reply) = self.to_server(from, &d);
            if let Some(r) = reply {
                self.to_client(c, &r);
            }
        }
        for (to, d) in self.server_tx() {
            if to == from {
                self.to_client(c, &d);
            }
        }
    }

    /// A full handshake; the connection's handle.
    fn connect(&mut self, c: &mut ClientV2, from: Addr) -> ConnId {
        for _ in 0..16 {
            self.exchange(c, from);
            if c.phase() == ClientPhaseV2::Connected {
                break;
            }
            self.advance(10_000);
        }
        assert_eq!(
            c.phase(),
            ClientPhaseV2::Connected,
            "the handshake did not complete"
        );
        let mut conn = None;
        while let Some(e) = self.server.poll_event() {
            if let ServerEventV2::Connected { conn: id, .. } = e {
                conn = Some(id);
            }
        }
        while c.poll_event().is_some() {}
        conn.expect("a Connected event")
    }

    fn drop_count(&self, r: DropReasonV2) -> u64 {
        self.server.drops().get(r)
    }
}

/// A ConnectRequest whose sealed token is junk: it reaches the AEAD and fails there.
fn junk_request(seed: u64, tag: Option<(u8, [u8; 16])>) -> Vec<u8> {
    let mut e = TestEntropy::from_seed(seed, 2048);
    let mut token = [0u8; 512];
    crate::Entropy::fill(&mut e, &mut token).unwrap();
    let mut nonce = [0u8; 12];
    crate::Entropy::fill(&mut e, &mut nonce).unwrap();
    let mut random = [0u8; 32];
    crate::Entropy::fill(&mut e, &mut random).unwrap();
    let cookie = match tag {
        Some((t, m)) => crate::wire::v2::CookieField { tag: t, mac: m },
        None => crate::wire::v2::CookieField::NONE,
    };
    let fields = crate::wire::v2::ConnectRequestFields {
        protocol_id: PID,
        key_id: 1,
        expires_at: (UNIX0 / 1000 + 20) as u32,
        nonce: &nonce,
        client_random: &random,
        client_share: &[0; 32],
        cookie,
        sealed_token: &token,
    };
    let mut out = vec![0u8; 1200];
    let n = fields.encode(Profile::Sealed, &mut out).unwrap();
    out.truncate(n);
    out
}

// ------------------------------------------------------------------ the handshake

#[test]
fn a_full_handshake_connects_with_the_tokens_identity() {
    let mut r = rig();
    let mut c = r.client(9, 5);
    let from = peer(1);
    let cr = r.client_tx(&mut c).unwrap();
    assert_eq!(cr.len(), 1200);
    let (d, reply) = r.to_server(from, &cr);
    assert_eq!(d, DispositionV2::Accept);
    let ch = reply.unwrap();
    assert_eq!(
        ch.len(),
        1200,
        "T2: a Challenge is the answered request's size"
    );
    assert_eq!(r.to_client(&mut c, &ch), DispositionV2::Accept);
    assert_eq!(c.phase(), ClientPhaseV2::Responding);
    let resp = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(from, &resp).0, DispositionV2::Accept);
    let Some(ServerEventV2::Connected {
        conn,
        allocation,
        player: p,
        user_data,
    }) = r.server.poll_event()
    else {
        panic!("Connected");
    };
    assert_eq!((allocation, p), (alloc_id(9), player(5)));
    assert_eq!(user_data, b"user");
    // H.6 step 5: the first Data at once, which connects the client (P.7 step 9).
    let out = r.server_tx();
    assert!(!out.is_empty());
    r.to_client(&mut c, &out[0].1);
    assert_eq!(c.phase(), ClientPhaseV2::Connected);
    assert_eq!(c.poll_event(), Some(ClientEventV2::Connected));
    // Messages both ways.
    r.server
        .send(conn, Reliability::Reliable, b"hello")
        .unwrap();
    c.send(Reliability::Unreliable, b"up").unwrap();
    r.advance(5_000);
    let d = r.server_tx();
    assert!(!d.is_empty());
    let mut got = Vec::new();
    for (_, bytes) in d {
        let mut buf = bytes.clone();
        c.handle_datagram(r.t(), RecvMetaV2::new(server_addr()), &mut buf)
            .unwrap();
        while let Some((_, b)) = c.poll_delivery() {
            got.push(b.to_vec());
        }
    }
    assert_eq!(got, vec![b"hello".to_vec()]);
    let up = r.client_tx(&mut c).unwrap();
    let mut buf = up.clone();
    let mut out = vec![0u8; 1200];
    let (t, u) = (r.t(), r.u());
    r.server
        .handle_datagram(
            t,
            u,
            RecvMetaV2::new(from),
            &mut buf,
            &mut r.entropy,
            &mut out,
        )
        .unwrap();
    let (id, _, b) = r.server.poll_delivery().unwrap();
    assert_eq!((id, b), (conn, b"up".as_slice()));
    assert!(r.server.poll_delivery().is_none());
    // C13's `unreliable_queued`: an unreliable message waits until a poll sends it, at either end.
    r.server
        .send(conn, Reliability::Unreliable, b"down")
        .unwrap();
    c.send(Reliability::Unreliable, b"up2").unwrap();
    assert!(crate::link::MessageLink::unreliable_queued(&r.server, conn));
    assert!(crate::link::MessageLink::unreliable_queued(&c, ()));
    r.advance(5_000);
    assert!(!r.server_tx().is_empty());
    assert!(!r.server.unreliable_queued(conn), "polled, it went");
    r.client_tx(&mut c).unwrap();
    assert!(!c.unreliable_queued(), "polled, it went");
}

#[test]
fn the_cid_carries_the_core_index_in_its_routing_bits() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let state = r.server.canonical_state();
    assert_eq!(state.connections[0].cid.0[0], 3);
    assert_eq!(state.connections[0].cid.0[1], 0);
}

/// handshake.md §7: between a Challenge and its ChallengeResponse the server's canonical state holds
/// only the used-token entry.
#[test]
fn the_stateless_property() {
    let mut r = rig();
    let before = r.server.canonical_state();
    assert!(before.tokens.is_empty() && before.connections.is_empty());
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Accept);
    let after = r.server.canonical_state();
    assert_eq!(after.tokens.len(), 1, "the entry");
    assert_eq!(after.tokens[0].challenges, 1);
    assert!(!after.tokens[0].consumed);
    assert!(after.connections.is_empty(), "and nothing else");
}

/// T2: per source, bytes sent ≤ bytes received over the handshake; every reply no larger.
#[test]
fn t2_no_handshake_reply_is_larger_than_its_request() {
    let mut p = LocalPolicyV2::default();
    p.cookie = CookieMode::Always;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (received, sent);
    {
        let (_, reply) = r.to_server(peer(1), &cr);
        let reply = reply.expect("a CookieReply");
        assert!(reply.len() < cr.len(), "T31: a CookieReply is smaller");
        r.to_client(&mut c, &reply);
        let cr2 = r.client_tx(&mut c).unwrap();
        let (_, ch) = r.to_server(peer(1), &cr2);
        let ch = ch.expect("a Challenge");
        received = cr.len() + cr2.len();
        sent = reply.len() + ch.len();
    }
    assert!(sent <= received, "{sent} > {received}");
    // A Refuse is smaller than its request too.
    r.server.admission().request.set(Admit::ServerFull);
    let mut c2 = r.client(1, 2);
    let cr = r.client_tx(&mut c2).unwrap();
    let (_, cy) = r.to_server(peer(2), &cr);
    r.to_client(&mut c2, &cy.unwrap());
    let cr = r.client_tx(&mut c2).unwrap();
    let (d, refuse) = r.to_server(peer(2), &cr);
    assert_eq!(d, DispositionV2::Refuse);
    assert!(refuse.unwrap().len() < cr.len());
}

/// §7: cookie mode forced on and off.
#[test]
fn cookie_mode_on_answers_first_and_off_does_not() {
    let mut on = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = on.client(1, 1);
    let cr = on.client_tx(&mut c).unwrap();
    let (d, reply) = on.to_server(peer(1), &cr);
    assert_eq!(d, DispositionV2::Ignore);
    let reply = reply.unwrap();
    assert_eq!(reply[0], 0x51);
    assert!(
        on.server.canonical_state().tokens.is_empty(),
        "no state before the cookie"
    );
    assert_eq!(
        on.server.admission().requests.get(),
        0,
        "no admission before the cookie"
    );
    on.to_client(&mut c, &reply);
    on.connect(&mut c, peer(1));
    let mut off = rig();
    let mut c = off.client(1, 1);
    let cr = off.client_tx(&mut c).unwrap();
    let (d, reply) = off.to_server(peer(1), &cr);
    assert_eq!(d, DispositionV2::Accept);
    assert_eq!(reply.unwrap()[0], 0x52);
}

/// T31: a bad cookie is answered within its budget, and counted; past the budget, nothing goes.
#[test]
fn t31_cookie_reply_reflection_is_budgeted() {
    let mut p = LocalPolicyV2::default();
    p.cookie = CookieMode::Always;
    p.limiter.level = BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(2400).unwrap(),
    };
    p.limiter.shared = p.limiter.level;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut answered = 0;
    for i in 0..10 {
        let (_, reply) = r.to_server(peer(1), &junk_request(i, Some((9, [1; 16]))));
        answered += usize::from(reply.is_some());
    }
    // Level 2,400 B then the shared pool 2,400 B: 4 answers of 1,200 B, and no more.
    assert_eq!(answered, 4);
    assert_eq!(r.drop_count(DropReasonV2::CookieBudget), 6);
    // A tag naming no live period has no MAC to fail: `bad_cookie` only for a live tag's MAC.
    assert_eq!(r.drop_count(DropReasonV2::BadCookie), 0);
    let mut bad = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = bad.client(1, 1);
    let cr = bad.client_tx(&mut c).unwrap();
    let (_, reply) = bad.to_server(peer(1), &cr);
    let reply = reply.unwrap();
    let tag = reply[37];
    let (_, again) = bad.to_server(peer(1), &junk_request(99, Some((tag, [0xAB; 16]))));
    assert!(again.is_some(), "a live tag whose MAC fails is answered");
    assert_eq!(bad.drop_count(DropReasonV2::BadCookie), 1);
}

/// §7: pacing and the 16-Challenge cap.
#[test]
fn pacing_and_the_challenge_cap() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Accept);
    // Inside 250 ms: pacing.
    r.advance(249_000);
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::ChallengePacing), 1);
    // At 250 ms it passes, 15 more times, and then the cap holds.
    for i in 2..=16 {
        r.advance(if i == 2 { 1_000 } else { 250_000 });
        assert_eq!(
            r.to_server(peer(1), &cr).0,
            DispositionV2::Accept,
            "challenge {i}"
        );
    }
    assert_eq!(r.server.canonical_state().tokens[0].challenges, 16);
    r.advance(250_000);
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::ChallengeCap), 1);
}

/// T4: a replayed ConnectRequest from a second source is ignored before the AEAD.
#[test]
fn t4_a_request_from_a_second_source_never_reaches_the_token() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    r.to_server(peer(1), &cr);
    r.advance(300_000);
    let opens = r.drop_count(DropReasonV2::TokenOpen);
    assert_eq!(r.to_server(peer(2), &cr).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::TokenElsewhere), 1);
    assert_eq!(r.drop_count(DropReasonV2::TokenOpen), opens);
    assert_eq!(
        r.server.admission().requests.get(),
        1,
        "never reached step 13"
    );
    // Control: the first source passes, at the same instant.
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Accept);
}

fn response_of(r: &mut Rig, a: u8, p: u8, from: Addr) -> (ClientV2, Vec<u8>) {
    let mut c = r.client(a, p);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(from, &cr);
    r.to_client(&mut c, &ch.unwrap());
    let resp = r.client_tx(&mut c).unwrap();
    (c, resp)
}

/// T5: the three replays: after close, from elsewhere, after a restart. Control: with the consumed
/// flag removed, the replay after close creates a second connection (review V).
#[test]
fn t5_the_three_replays_and_the_consumed_flag_control() {
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Accept);
    let conn = r.server.connections().next().unwrap();
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    // After close.
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::TokenConsumed), 1);
    // From elsewhere: the blob's source differs.
    assert_eq!(r.to_server(peer(2), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::AddressMismatch), 1);
    // After a restart: a fresh server has other blob keys.
    let mut restarted = rig_seeded(2, open_policy(), KeyUpdateThreshold::PROTOCOL);
    assert_eq!(restarted.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(restarted.drop_count(DropReasonV2::BlobOpen), 1);
    // The control.
    let mut m = rig();
    m.server.mutation = ServerMutation::NoConsumedFlag;
    let (_c, resp) = response_of(&mut m, 1, 1, peer(1));
    assert_eq!(m.to_server(peer(1), &resp).0, DispositionV2::Accept);
    let conn = m.server.connections().next().unwrap();
    m.server.disconnect(conn, ServerClose::Closed).unwrap();
    assert_eq!(
        m.to_server(peer(1), &resp).0,
        DispositionV2::Accept,
        "without the consumed flag the replay must connect, or the trace shows nothing"
    );
}

/// T5's fourth part: a blob past its lifetime, and pinned from a non-zero start.
#[test]
fn an_expired_blob_is_dropped_at_exactly_its_lifetime() {
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    r.advance(5_000_001);
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::BlobExpired), 1);
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    r.advance(5_000_000);
    assert_eq!(
        r.to_server(peer(1), &resp).0,
        DispositionV2::Accept,
        "the boundary is inclusive"
    );
}

fn foreign_server(r: &mut Rig, addr_set: AddrSet) -> (ServerV2<Ad>, TestEntropy) {
    let mut keys = EpochKeys::new(30_000);
    r.issuer.deliver_to(&mut keys).unwrap();
    let mut e = TestEntropy::from_seed(50, 1 << 16);
    let mut pe = TestEntropy::from_seed(51, 256);
    let server = ServerV2::new(
        ServerConfigV2 {
            protocol_id: PID,
            addr_set,
            max_ttl_ms: 30_000,
            inactivity: InactivityTimeout::MIN,
            flush: flush(),
            policy: open_policy(),
            core_index: 0,
            key_update: KeyUpdateThreshold::PROTOCOL,
        },
        keys,
        Ad::default(),
        &mut e,
        &mut pe,
        r.t(),
    )
    .unwrap();
    (server, e)
}

fn ask(server: &mut ServerV2<Ad>, e: &mut TestEntropy, r: &Rig, cr: &[u8]) -> Option<Vec<u8>> {
    let mut buf = cr.to_vec();
    let mut out = vec![0u8; 1200];
    let h = server
        .handle_datagram(
            r.t(),
            r.u(),
            RecvMetaV2::new(peer(1)),
            &mut buf,
            e,
            &mut out,
        )
        .unwrap();
    h.reply.map(|t| out[..t.len].to_vec())
}

/// T6 (X5f): a server sharing the epoch key under another address set refuses at step 11; one that
/// skipped that check seals a Challenge that fails the client's AEAD, because its own set is in
/// `ctx`. Control: the same trace with the set equal connects. A previous attempt's Challenge fails
/// the echo.
#[test]
fn t6_a_foreign_challenge_fails_and_the_equal_set_control_connects() {
    let other_set = AddrSet::new(Some([10, 0, 0, 2]), None, 4000).unwrap();
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (mut foreign, mut e) = foreign_server(&mut r, other_set);
    assert_eq!(ask(&mut foreign, &mut e, &r, &cr), None);
    assert_eq!(foreign.drops().get(DropReasonV2::WrongAddress), 1);
    // One that skips step 11 seals under its own set.
    foreign.mutation = ServerMutation::NoAddressCheck;
    let ch = ask(&mut foreign, &mut e, &r, &cr).expect("it answers");
    assert_eq!(ch[0], 0x52);
    assert_eq!(r.to_client(&mut c, &ch), DispositionV2::Ignore);
    assert_eq!(c.drops().get(DropReasonV2::ChallengeOpen), 1);
    assert_eq!(
        c.phase(),
        ClientPhaseV2::Requesting,
        "a forgery must not cost the attempt"
    );
    // The control: the same trace, the set equal.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (mut same, mut e) = foreign_server(&mut r, set());
    same.mutation = ServerMutation::NoAddressCheck;
    let ch = ask(&mut same, &mut e, &r, &cr).expect("it answers");
    assert_eq!(r.to_client(&mut c, &ch), DispositionV2::Accept);
    // A previous attempt's Challenge fails the echo.
    let mut c2 = r.client(1, 2);
    let _ = r.client_tx(&mut c2);
    assert_eq!(r.to_client(&mut c2, &ch), DispositionV2::Ignore);
    assert_eq!(c2.drops().get(DropReasonV2::Echo), 1);
}

/// T8: flip one byte in each field class of a request: never a connection.
#[test]
fn t8_a_flip_in_each_field_class_never_connects() {
    // Offsets: type, protocolId, keyId, expiresAt, nonce, client_random, share, cookie tag, cookie,
    // sealed token, padding.
    let offsets = [0usize, 1, 5, 9, 13, 25, 57, 89, 90, 106, 700];
    let mut swept = 0;
    for off in offsets {
        let mut r = rig();
        let mut c = r.client(1, 1);
        let mut cr = r.client_tx(&mut c).unwrap();
        cr[off] ^= 0x01;
        let (d, reply) = r.to_server(peer(1), &cr);
        swept += 1;
        match reply {
            None => assert_ne!(d, DispositionV2::Accept, "offset {off}"),
            // The client_random and share reach the schedule: the client refuses the Challenge.
            Some(ch) => {
                let disposition = r.to_client(&mut c, &ch);
                assert_eq!(disposition, DispositionV2::Ignore, "offset {off}");
                assert_eq!(c.phase(), ClientPhaseV2::Requesting, "offset {off}");
            }
        }
        assert_eq!(r.server.connections().count(), 0, "offset {off}");
    }
    assert_eq!(swept, offsets.len());
    // Control: unflipped connects.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
}

/// T13: a burst of 50 junk Challenges with the right echo, then the real one, connects within one
/// extra interval. Control: a per-attempt cap of 8 would fail (the budget refills).
#[test]
fn t13_a_junk_challenge_burst_delays_by_at_most_an_interval() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(peer(1), &cr);
    let ch = ch.unwrap();
    let mut junk = ch.clone();
    let last = junk.len() - 1;
    junk[last] ^= 1;
    for _ in 0..50 {
        r.to_client(&mut c, &junk);
    }
    assert_eq!(c.drops().get(DropReasonV2::ChallengeOpen), 2);
    assert_eq!(c.drops().get(DropReasonV2::ChallengeBudget), 48);
    assert_eq!(
        r.to_client(&mut c, &ch),
        DispositionV2::Ignore,
        "budget spent"
    );
    r.advance(100_000);
    assert_eq!(
        r.to_client(&mut c, &ch),
        DispositionV2::Accept,
        "the interval refills it"
    );
}

/// T14: a burst of 5 forged CookieReplies before the real one; the attempt still connects.
#[test]
fn t14_forged_cookie_replies_do_not_deny_the_attempt() {
    let mut r = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, real) = r.to_server(peer(1), &cr);
    let real = real.unwrap();
    for i in 0..5u8 {
        let mut f = real.clone();
        *f.last_mut().unwrap() ^= i + 1;
        assert_eq!(r.to_client(&mut c, &f), DispositionV2::Accept);
    }
    r.to_client(&mut c, &real);
    r.connect(&mut c, peer(1));
    // A reply that fails the echo is not taken at all.
    let mut r2 = rig();
    let mut c2 = r2.client(1, 1);
    let _ = r2.client_tx(&mut c2);
    let mut bad = real;
    bad[5] ^= 1;
    assert_eq!(r2.to_client(&mut c2, &bad), DispositionV2::Ignore);
    assert_eq!(c2.drops().get(DropReasonV2::Echo), 1);
}

/// T23: a refused identity meets Refuse `identity_refused`; T24: `incompatible` before any
/// connection. Each with what it must not touch: no entry at step 14, an entry at step 16.
#[test]
fn t23_t24_refusals_reach_the_client_typed() {
    let cases = [
        (
            Admit::AllocationUnknown,
            RefuseReason::AllocationUnknown,
            0usize,
        ),
        (Admit::IdentityRefused, RefuseReason::IdentityRefused, 0),
        (
            Admit::RejoinBackoff { retry_after_ms: 7 },
            RefuseReason::RejoinBackoff { retry_after_ms: 7 },
            0,
        ),
        (Admit::Incompatible, RefuseReason::Incompatible, 1),
        (Admit::SessionFull, RefuseReason::SessionFull, 1),
        (Admit::ServerFull, RefuseReason::ServerFull, 1),
    ];
    for (admit, want, entries) in cases {
        let mut r = rig();
        r.server.admission().request.set(admit);
        let mut c = r.client(1, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let (d, reply) = r.to_server(peer(1), &cr);
        assert_eq!(d, DispositionV2::Refuse, "{admit:?}");
        assert_eq!(
            r.server.canonical_state().tokens.len(),
            entries,
            "{admit:?}"
        );
        assert_eq!(
            r.server.admission().requests.get(),
            1,
            "at_request is called once"
        );
        assert_eq!(r.to_client(&mut c, &reply.unwrap()), DispositionV2::Accept);
        assert_eq!(
            c.poll_event(),
            Some(ClientEventV2::Closed {
                reason: CloseReasonV2::Refused(DecodedRefuse::Known(want)),
                origin: CloseOrigin::Peer,
            }),
            "{admit:?}"
        );
    }
}

/// C7v2: a step-16 reason waits for step 15; a step-13 reason does not.
#[test]
fn a_step_16_reason_is_applied_only_after_step_15_passed() {
    let mut p = open_policy();
    p.handshake = BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(1).unwrap(),
    };
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Accept);
    r.server.admission().request.set(Admit::ServerFull);
    let mut c2 = r.client(1, 2);
    let cr = r.client_tx(&mut c2).unwrap();
    let (d, reply) = r.to_server(peer(2), &cr);
    assert_eq!((d, reply), (DispositionV2::Ignore, None));
    assert_eq!(r.drop_count(DropReasonV2::HandshakeBudget), 1);
    r.server.admission().request.set(Admit::IdentityRefused);
    let mut c3 = r.client(1, 3);
    let cr = r.client_tx(&mut c3).unwrap();
    assert_eq!(r.to_server(peer(3), &cr).0, DispositionV2::Refuse);
}

/// Done (7), finding E: an identity closed `too_slow` presents a ChallengeResponse for a blob it
/// obtained before the close: dropped `refused_since` until its backoff ends. Control: the same
/// response after the backoff connects.
#[test]
fn done7_refused_since_until_the_backoff_ends_then_connects() {
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    r.server
        .admission()
        .response
        .set(AdmitResponse::RefusedSince);
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::RefusedSince), 1);
    assert_eq!(r.server.connections().count(), 0);
    assert_eq!(
        r.server.admission().responses.get(),
        1,
        "at_response is called once per response"
    );
    assert!(
        !r.server.canonical_state().tokens[0].consumed,
        "the entry stays usable"
    );
    r.server.admission().response.set(AdmitResponse::Admit);
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Accept);
    assert_eq!(r.server.connections().count(), 1);
}

/// A hook with no answer on the receive path is a counted drop, never an error (brief's defect
/// class), on both paths.
#[test]
fn a_hook_fault_is_a_counted_drop_on_both_paths() {
    let mut r = rig();
    r.server.admission().config.set(None);
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::AdmissionFault), 1);
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    r.server.admission().config.set(None);
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::AdmissionFault), 1);
    r.server.admission().config.set(Some(config_default()));
    assert_eq!(
        r.to_server(peer(1), &resp).0,
        DispositionV2::Accept,
        "the control"
    );
}

/// §7: supersede: `Closed(old, superseded)` before `Connected(new)`. Control: the mutation that
/// queues it after fails the order check.
#[test]
fn supersede_order_and_its_control() {
    let run = |m: ServerMutation| -> Vec<&'static str> {
        let mut r = rig();
        r.server.mutation = m;
        let mut c1 = r.client(1, 1);
        r.connect(&mut c1, peer(1));
        let (_c2, resp) = response_of(&mut r, 1, 1, peer(2));
        assert_eq!(r.to_server(peer(2), &resp).0, DispositionV2::Accept);
        let mut order = Vec::new();
        while let Some(e) = r.server.poll_event() {
            order.push(match e {
                ServerEventV2::Connected { .. } => "connected",
                ServerEventV2::Closed {
                    reason: CloseReasonV2::Wire(CloseReason::Superseded),
                    ..
                } => "superseded",
                ServerEventV2::Closed { .. } => "other",
            });
        }
        order
    };
    assert_eq!(run(ServerMutation::None), vec!["superseded", "connected"]);
    assert_eq!(
        run(ServerMutation::ClosedAfterConnected),
        vec!["connected", "superseded"]
    );
}

/// §7: at a full session the capacity check counts a superseded connection as a replacement.
/// Control: another identity at the same cap is refused `capacity`.
#[test]
fn supersede_at_capacity_counts_as_a_replacement() {
    let mut p = open_policy();
    p.max_connections = 1;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut c1 = r.client(1, 1);
    r.connect(&mut c1, peer(1));
    let (_other, resp) = response_of(&mut r, 1, 2, peer(2));
    assert_eq!(r.to_server(peer(2), &resp).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Capacity), 1);
    let (_same, resp) = response_of(&mut r, 1, 1, peer(3));
    assert_eq!(r.to_server(peer(3), &resp).0, DispositionV2::Accept);
    assert_eq!(r.server.connections().count(), 1);
}

/// T25b: one identity presents 100 tokens; another identity still joins, and the evicted entries'
/// ChallengeResponses are dropped.
#[test]
fn t25b_one_identitys_tokens_do_not_block_its_allocation() {
    let mut p = open_policy();
    p.allocation_handshake = BucketRate {
        per_second: NonZeroU32::new(1000).unwrap(),
        depth: NonZeroU32::new(1000).unwrap(),
    };
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut first = None;
    for i in 0..100 {
        let (c, resp) = response_of(&mut r, 1, 1, peer(1));
        if i == 0 {
            first = Some((c, resp));
        }
    }
    let unconsumed = r.server.canonical_state().tokens.len();
    assert_eq!(unconsumed, 4, "the identity holds 4, oldest evicted");
    let (_c, resp) = first.unwrap();
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Ignore);
    assert_eq!(
        r.drop_count(DropReasonV2::TokenConsumed),
        1,
        "an absent entry is ignored"
    );
    let mut other = r.client(1, 2);
    r.connect(&mut other, peer(2));
}

/// T25: the caps: core-wide and per allocation, with each control just under.
#[test]
fn t25_the_used_token_caps() {
    let mut p = open_policy();
    p.core_token_cap = 2;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    for i in 0..3u8 {
        let mut c = r.client(i, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let (d, _) = r.to_server(peer(i), &cr);
        assert_eq!(d == DispositionV2::Accept, i < 2);
    }
    assert_eq!(r.drop_count(DropReasonV2::CoreTokens), 1);
    let mut p = open_policy();
    p.allocation_token_cap = 2;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    for i in 0..3u8 {
        let mut c = r.client(1, i);
        let cr = r.client_tx(&mut c).unwrap();
        let (d, _) = r.to_server(peer(i), &cr);
        assert_eq!(d == DispositionV2::Accept, i < 2);
    }
    assert_eq!(r.drop_count(DropReasonV2::AllocationTokens), 1);
}

/// Review C-contract-2 (PROTOCOL v2 erratum): an entry past H.6's retention counts toward neither
/// the core-wide nor the allocation cap, at the token time the request's own datagram raises: no
/// housekeeping runs here, so only step 15 frees them.
#[test]
fn t25_an_entry_past_retention_counts_toward_no_cap() {
    for core in [true, false] {
        let mut p = open_policy();
        if core {
            p.core_token_cap = 2;
        } else {
            p.allocation_token_cap = 2;
        }
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        for i in 0..2u8 {
            let mut c = if core { r.client(i, 1) } else { r.client(1, i) };
            let cr = r.client_tx(&mut c).unwrap();
            assert_eq!(r.to_server(peer(i), &cr).0, DispositionV2::Accept);
        }
        // Past both tokens' expiresAt (20 s) and a blob lifetime since their Challenges.
        r.advance(21_000_000);
        let mut c = if core { r.client(2, 1) } else { r.client(1, 2) };
        let cr = r.client_tx(&mut c).unwrap();
        assert_eq!(
            r.to_server(peer(2), &cr).0,
            DispositionV2::Accept,
            "core {core}"
        );
        assert_eq!(r.drop_count(DropReasonV2::CoreTokens), 0);
        assert_eq!(r.drop_count(DropReasonV2::AllocationTokens), 0);
        assert_eq!(
            r.server.canonical_state().tokens.len(),
            1,
            "the two expired entries are freed"
        );
    }
}

/// Review C-new-1 (H.5): a refused draw changes nothing, so step 15 frees no entry past retention
/// before it. Both ways step 15 reads them: the requester's own (an entry of the same identity) and
/// the whole record's (a core cap that binds). The datagram that commits frees them.
#[test]
fn a_refused_draw_frees_no_entry_past_retention() {
    for core in [false, true] {
        let mut p = open_policy();
        if core {
            p.core_token_cap = 2;
        }
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        // Two entries: the requester's identity's own, and (with the core cap) another's.
        for i in 0..2u8 {
            let mut c = if core { r.client(i, 1) } else { r.client(1, 1) };
            let cr = r.client_tx(&mut c).unwrap();
            assert_eq!(r.to_server(peer(i), &cr).0, DispositionV2::Accept);
        }
        // Past both tokens' expiresAt (20 s) and a blob lifetime since their Challenges.
        r.advance(21_000_000);
        let before = r.server.canonical_state();
        assert_eq!(before.tokens.len(), 2);
        // With the core cap, a third identity: only the whole record's scan can find room.
        let mut c = if core { r.client(2, 1) } else { r.client(1, 1) };
        let cr = r.client_tx(&mut c).unwrap();
        let mut empty = TestEntropy::from_bytes(&[]);
        let mut buf = cr.clone();
        let mut out = vec![0u8; 1200];
        let (t, u) = (r.t(), r.u());
        let refused = r.server.handle_datagram(
            t,
            u,
            RecvMetaV2::new(peer(2)),
            &mut buf,
            &mut empty,
            &mut out,
        );
        assert!(
            matches!(refused, Err(crate::conn::ConnError::Entropy(_))),
            "core {core}: {refused:?}"
        );
        assert_eq!(
            r.server.canonical_state(),
            before,
            "core {core}: a refused draw changes nothing (H.5)"
        );
        // The same datagram, drawn: it commits, and frees them.
        assert_eq!(r.to_server(peer(2), &cr).0, DispositionV2::Accept);
        assert_eq!(r.server.canonical_state().tokens.len(), 1, "core {core}");
    }
}

/// Review C-new-3: a request while the core cap binds visits only the entries whose token has
/// expired (the expiry index), never the whole record. N live entries hold the cap: the index visits
/// none of them, where the full scan it replaced visits all N (the control). With all N expired, the
/// index visits each once and the request finds room.
#[test]
fn a_cap_bound_request_visits_only_expired_entries() {
    const N: u8 = 48;
    for (mutation, expired, visits) in [
        (ServerMutation::None, false, 0),
        (ServerMutation::FullScanDead, false, u64::from(N)),
        (ServerMutation::None, true, u64::from(N)),
    ] {
        let mut p = open_policy();
        p.core_token_cap = u32::from(N);
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        for i in 0..N {
            let mut c = r.client(i, 1);
            let cr = r.client_tx(&mut c).unwrap();
            assert_eq!(r.to_server(peer(i), &cr).0, DispositionV2::Accept);
        }
        if expired {
            // Past every token's expiresAt (20 s) and a blob lifetime since its Challenge.
            r.advance(21_000_000);
        }
        r.server.mutation = mutation;
        r.server.retention_visits.set(0);
        let mut c = r.client(N, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let d = r.to_server(peer(N), &cr).0;
        let case = alloc::format!("{mutation:?}, expired {expired}");
        assert_eq!(r.server.retention_visits.get(), visits, "{case}");
        if expired {
            assert_eq!(d, DispositionV2::Accept, "{case}");
            assert_eq!(r.server.canonical_state().tokens.len(), 1, "{case}");
        } else {
            assert_eq!(r.drop_count(DropReasonV2::CoreTokens), 1, "{case}");
            assert_eq!(
                r.server.canonical_state().tokens.len(),
                usize::from(N),
                "{case}"
            );
        }
    }
}

/// Review IDX-1: retention ends strictly after the blob lifetime, where step 5 stops accepting a
/// blob. A 1 s token's entry, its token expired by an injected datagram's token time, still answers
/// its ChallengeResponse at exactly the lifetime, whether or not housekeeping runs at that instant
/// (each run is one second after the last, so one lands on the lifetime itself).
#[test]
fn an_expired_tokens_entry_at_exactly_the_blob_lifetime_answers_its_response() {
    for housekeep in [true, false] {
        let mut r = rig();
        let entry = r.token_ttl(1, 1, 1);
        let mut c = r.client_from_ttl(entry, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let (d, ch) = r.to_server(peer(1), &cr);
        assert_eq!(d, DispositionV2::Accept);
        r.to_client(&mut c, &ch.unwrap());
        let resp = r.client_tx(&mut c).unwrap();
        // The Challenge went at the rig's start, and housekeeping is due each second from it, so the
        // last tick here is at exactly the blob lifetime (5 s), after a datagram raised token time
        // past the token's expiry.
        let lifetime_s = u64::from(LocalPolicyV2::default().blob_lifetime_ms) / 1000;
        for second in 1..=lifetime_s {
            r.advance(1_000_000);
            if second == lifetime_s {
                assert_eq!(r.to_server(peer(9), &[0]).0, DispositionV2::Ignore);
            }
            if housekeep {
                tick_timers(&mut r);
            }
        }
        assert_eq!(
            r.to_server(peer(1), &resp).0,
            DispositionV2::Accept,
            "housekeeping {housekeep}: within the lifetime, the entry answers"
        );
        assert_eq!(
            r.server.connections().count(),
            1,
            "housekeeping {housekeep}"
        );
    }
}

/// T30: a token for one listener presented to another.
#[test]
fn t30_a_token_for_another_listener_is_refused_at_its_own_address_set() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let mut keys = EpochKeys::new(30_000);
    r.issuer.deliver_to(&mut keys).unwrap();
    let mut e = TestEntropy::from_seed(60, 1 << 16);
    let mut pe = TestEntropy::from_seed(61, 256);
    let mut other = ServerV2::new(
        ServerConfigV2 {
            protocol_id: PID,
            addr_set: AddrSet::new(Some([10, 0, 0, 9]), None, 4000).unwrap(),
            max_ttl_ms: 30_000,
            inactivity: InactivityTimeout::MIN,
            flush: flush(),
            policy: open_policy(),
            core_index: 0,
            key_update: KeyUpdateThreshold::PROTOCOL,
        },
        keys,
        Ad::default(),
        &mut e,
        &mut pe,
        r.t(),
    )
    .unwrap();
    let mut buf = cr;
    let mut out = vec![0u8; 1200];
    let h = other
        .handle_datagram(
            r.t(),
            r.u(),
            RecvMetaV2::new(peer(1)),
            &mut buf,
            &mut e,
            &mut out,
        )
        .unwrap();
    assert_eq!(h.reply, None);
    assert_eq!(other.drops().get(DropReasonV2::WrongAddress), 1);
}

/// H.5: a refused draw changes nothing, raises no token time, and returns every charge.
#[test]
fn a_refused_draw_counts_the_datagram_as_never_received() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let mut empty = TestEntropy::from_bytes(&[]);
    let mut buf = cr.clone();
    let mut out = vec![0u8; 1200];
    let later = UnixMs::from_millis(UNIX0 + 1000);
    let token_before = r.server.token_time();
    let e = r.server.handle_datagram(
        r.t(),
        later,
        RecvMetaV2::new(peer(1)),
        &mut buf,
        &mut empty,
        &mut out,
    );
    assert!(matches!(e, Err(crate::conn::ConnError::Entropy(_))));
    assert_eq!(r.server.token_time(), token_before);
    assert!(r.server.canonical_state().tokens.is_empty());
    // Every budget is back: a budget of one handshake still answers.
    assert_eq!(r.to_server(peer(1), &cr).0, DispositionV2::Accept);
}

/// C7v2's draws: 70 bytes per Challenge, 32 per Refuse, 8 per path challenge.
#[test]
fn the_draw_sizes_are_the_protocols() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let before = r.entropy.remaining();
    r.to_server(peer(1), &cr);
    assert_eq!(before - r.entropy.remaining(), 70);
    r.server.admission().request.set(Admit::ServerFull);
    let mut c2 = r.client(1, 2);
    let cr = r.client_tx(&mut c2).unwrap();
    let before = r.entropy.remaining();
    r.to_server(peer(2), &cr);
    assert_eq!(before - r.entropy.remaining(), 32);
}

// ------------------------------------------------------------------ key update (H.8)

fn counter_of(d: &[u8]) -> u16 {
    u16::from_le_bytes([d[9], d[10]])
}

/// Connected, with a client whose threshold moves after `packets`.
fn connected_with_threshold(packets: u64) -> (Rig, ClientV2, ConnId) {
    let mut r = rig_with(
        open_policy(),
        KeyUpdateThreshold::for_test(packets, u64::MAX / 4),
    );
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    (r, c, conn)
}

/// §7: key update across the window boundary (findings A, N): a connection whose counter is past
/// 256 updates its key; the first new-phase packet, at the counter after the last old-phase one, is
/// accepted, and so is every later one.
#[test]
fn key_update_across_the_window_boundary() {
    let (mut r, mut c, conn) = connected_with_threshold(300);
    let mut sent = 0u32;
    let mut phases = Vec::new();
    for _ in 0..340 {
        c.send(Reliability::Unreliable, b"m").unwrap();
        r.advance(TICK_US);
        while let Some(d) = r.client_tx(&mut c) {
            phases.push(d[0] & 1);
            let (disposition, _) = r.to_server(peer(1), &d);
            assert_eq!(disposition, DispositionV2::Accept, "packet {sent}");
            sent += 1;
        }
        for (_, d) in r.server_tx() {
            r.to_client(&mut c, &d);
        }
    }
    assert!(sent > 300);
    assert!(phases.contains(&1), "the threshold moved the client");
    let state = r.server.canonical_state();
    assert_eq!(state.connections[0].receive_phase, 1);
    assert!(state.connections[0].first_m > 256, "past the window");
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(r.drop_count(DropReasonV2::Forged), 0);
}

/// §7's positive control: the same trace with the counter restarted at 0 under the new key is
/// ignored by the window.
#[test]
fn a_counter_restarted_under_the_new_key_is_ignored_by_the_window() {
    let (mut r, mut c, _) = connected_with_threshold(u64::MAX / 2);
    for _ in 0..300 {
        c.send(Reliability::Unreliable, b"m").unwrap();
        r.advance(TICK_US);
        while let Some(d) = r.client_tx(&mut c) {
            r.to_server(peer(1), &d);
        }
        for (_, d) in r.server_tx() {
            r.to_client(&mut c, &d);
        }
    }
    let raw = c.seal_raw_for_test(r.t(), 1, 5, &[0, 0, 0, 0, 0, 0, 4]);
    assert_eq!(counter_of(&raw), 5);
    let replayed = r.drop_count(DropReasonV2::Replayed);
    assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Replayed), replayed + 1);
}

/// H.8: `first_m` lowers on a same-phase commit below it (review B): a forgery at a counter between
/// the old and the new `first_m` is `phase`, never opened.
#[test]
fn first_m_lowers_on_a_same_phase_commit() {
    let (mut r, mut c, _) = connected_with_threshold(u64::MAX / 2);
    let a = c.seal_raw_for_test(r.t(), 0, 40, &[0, 0, 0, 0, 0, 0, 4]);
    r.to_server(peer(1), &a);
    assert_eq!(r.server.canonical_state().connections[0].first_m, 0);
    // In phase 1, committed 50 then 45: first_m is 45.
    let b = c.seal_raw_for_test(r.t(), 1, 50, &[0, 0, 0, 0, 0, 0, 4]);
    assert_eq!(r.to_server(peer(1), &b).0, DispositionV2::Accept);
    let d = c.seal_raw_for_test(r.t(), 1, 45, &[0, 0, 0, 0, 0, 0, 4]);
    assert_eq!(r.to_server(peer(1), &d).0, DispositionV2::Accept);
    assert_eq!(r.server.canonical_state().connections[0].first_m, 45);
    let forged_before = r.drop_count(DropReasonV2::Forged);
    let phase_before = r.drop_count(DropReasonV2::Phase);
    // A differing bit at 47, between first_m and H: `phase`, no AEAD, no failure count.
    let mut f = c.seal_raw_for_test(r.t(), 0, 47, &[0, 0, 0, 0, 0, 0, 4]);
    *f.last_mut().unwrap() ^= 1;
    assert_eq!(r.to_server(peer(1), &f).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Phase), phase_before + 1);
    assert_eq!(r.drop_count(DropReasonV2::Forged), forged_before);
}

/// §7: `key_update_violation`, its m = 0 exemption and its control.
#[test]
fn key_update_violation_and_the_m0_exemption() {
    // m = 0: the first update is accepted with no acknowledgement sent.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(peer(1), &cr);
    r.to_client(&mut c, &ch.unwrap());
    let resp = r.client_tx(&mut c).unwrap();
    r.to_server(peer(1), &resp);
    let ping = [0u8, 0, 0, 0, 0, 0, 4];
    let first = c.seal_raw_for_test(r.t(), 1, 10, &ping);
    assert_eq!(
        r.to_server(peer(1), &first).0,
        DispositionV2::Accept,
        "m = 0's exemption"
    );
    // In phase 1 no acknowledgement of a phase-1 packet has gone: the next phase is a violation.
    let second = c.seal_raw_for_test(r.t(), 2, 11, &ping);
    assert_eq!(r.to_server(peer(1), &second).0, DispositionV2::Fatal);
    let mut saw = false;
    while let Some(e) = r.server.poll_event() {
        if let ServerEventV2::Closed { reason, .. } = e {
            assert_eq!(reason, CloseReasonV2::Wire(CloseReason::KeyUpdateViolation));
            saw = true;
        }
    }
    assert!(saw);
    // Control: the same packet after the server has sent that acknowledgement is the next phase.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(peer(1), &cr);
    r.to_client(&mut c, &ch.unwrap());
    let resp = r.client_tx(&mut c).unwrap();
    r.to_server(peer(1), &resp);
    let first = c.seal_raw_for_test(r.t(), 1, 10, &ping);
    r.to_server(peer(1), &first);
    r.advance(1000);
    let out = r.server_tx();
    assert!(!out.is_empty(), "the server acknowledges phase 1");
    let second = c.seal_raw_for_test(r.t(), 2, 11, &ping);
    assert_eq!(r.to_server(peer(1), &second).0, DispositionV2::Accept);
    assert_eq!(r.server.canonical_state().connections[0].receive_phase, 2);
}

/// §7: previous-phase grace: a differing-bit packet below `first_m` is opened as the previous phase,
/// not as n + 2; inside the grace it is accepted, after it ignored; reordered behind new-phase ones.
#[test]
fn the_previous_phase_is_opened_inside_its_grace_and_ignored_after() {
    let (mut r, mut c, _) = connected_with_threshold(u64::MAX / 2);
    let ping = [0u8, 0, 0, 0, 0, 0, 4];
    // Phase 0 at 20 and 30 (held back), phase 1 at 40.
    let old_a = c.seal_raw_for_test(r.t(), 0, 20, &ping);
    let old_b = c.seal_raw_for_test(r.t(), 0, 30, &ping);
    r.to_server(peer(1), &old_a);
    let new = c.seal_raw_for_test(r.t(), 1, 40, &ping);
    assert_eq!(r.to_server(peer(1), &new).0, DispositionV2::Accept);
    assert_eq!(
        r.to_server(peer(1), &old_b).0,
        DispositionV2::Accept,
        "reordered, inside the grace"
    );
    assert_eq!(r.server.canonical_state().connections[0].receive_phase, 1);
    // After the grace: `old_phase`, and the key is gone.
    let old_c = c.seal_raw_for_test(r.t(), 0, 25, &ping);
    r.advance(3_000_000);
    assert_eq!(r.to_server(peer(1), &old_c).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::OldPhase), 1);
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(5, 1024);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert!(
        !r.server.canonical_state().connections[0].holds_previous,
        "the timer erases it (a wipe a test observes)"
    );
}

/// In phase 0 there is no previous phase: a differing bit below `first_0` is `phase`.
#[test]
fn phase_zero_has_no_previous_phase() {
    let mut r = rig();
    let (mut c, resp) = response_of(&mut r, 1, 1, peer(1));
    // Connect at a response counter above 0, so `first_0` > 0: the second response.
    r.advance(100_000);
    let later = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(1), &later).0, DispositionV2::Accept);
    let _ = resp;
    let first_0 = r.server.canonical_state().connections[0].first_m;
    assert_eq!(first_0, 1);
    let raw = c.seal_raw_for_test(r.t(), 0, 0, &[0, 0, 0, 0, 0, 0, 4]);
    let mut flipped = raw.clone();
    flipped[0] ^= 1;
    // Counter 0 is below first_0 and in the window: a differing bit at phase 0.
    assert_eq!(r.to_server(peer(1), &flipped).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Phase), 1);
}

/// §7, T19 (X5f): the integrity limit across keys: 2³⁶ − 1 failures under phase n, then a key
/// update, then one failure under n + 1 closes `integrity_limit`. Control: the same trace against a
/// planted per-key counter does not close, and the test reports that.
#[test]
fn the_integrity_limit_counts_across_keys_and_the_per_key_control_does_not_close() {
    let run = |plant: bool| -> (bool, DispositionV2) {
        let mut r = rig();
        r.server.preset_integrity_for_test((1 << 36) - 1);
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        if plant {
            r.server.plant_per_key_integrity(conn);
        }
        let ping = [0u8, 0, 0, 0, 0, 0, 4];
        // A key update.
        let next = c.seal_raw_for_test(r.t(), 1, 20, &ping);
        assert_eq!(r.to_server(peer(1), &next).0, DispositionV2::Accept);
        // One failure under the new phase.
        let mut bad = c.seal_raw_for_test(r.t(), 1, 21, &ping);
        *bad.last_mut().unwrap() ^= 1;
        let (d, _) = r.to_server(peer(1), &bad);
        let closed = r.server.connections().count() == 0;
        (closed, d)
    };
    let (closed, d) = run(false);
    assert!(closed, "the 2^36th failure across keys closes");
    assert_eq!(d, DispositionV2::Ignore);
    let (closed, _) = run(true);
    assert!(
        !closed,
        "the planted per-key count must not close, or the trace shows nothing"
    );
}

/// The 2³⁶th exactly: one under does not close.
#[test]
fn one_failure_under_the_limit_does_not_close() {
    let mut r = rig();
    r.server.preset_integrity_for_test((1 << 36) - 2);
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let ping = [0u8, 0, 0, 0, 0, 0, 4];
    let mut bad = c.seal_raw_for_test(r.t(), 0, 20, &ping);
    *bad.last_mut().unwrap() ^= 1;
    r.to_server(peer(1), &bad);
    assert_eq!(r.server.connections().count(), 1);
    assert_eq!(
        r.server.canonical_state().connections[0].failures,
        (1 << 36) - 1
    );
    r.to_server(peer(1), &bad);
    assert_eq!(r.server.connections().count(), 0);
}

// ------------------------------------------------------------------ migration (H.9; Done (2))

fn ping_plain() -> Vec<u8> {
    vec![0, 0, 0, 0, 0, 0, 4]
}

/// R4: an authenticated packet from a new source that ends FATAL leaves the path where it was and
/// sends nothing to the new source; the same packet made valid moves it.
#[test]
fn done2_step_reorder_only_an_accepted_packet_moves_the_path() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    // An empty Data packet: under the reliability header, FATAL `body_size`.
    let spoofed = c.seal_raw_for_test(r.t(), 0, 30, &[]);
    assert_eq!(r.to_server(peer(9), &spoofed).0, DispositionV2::Fatal);
    assert!(
        r.server_tx().iter().all(|(to, _)| *to != peer(9)),
        "T3: a FATAL sends no byte to the new source"
    );
    let events: Vec<_> = core::iter::from_fn(|| r.server.poll_event()).collect();
    assert!(events.iter().any(|e| matches!(
        e,
        ServerEventV2::Closed {
            reason: CloseReasonV2::Wire(CloseReason::ProtocolViolation(FatalCause::BodySize)),
            ..
        }
    )));
    // The control: the same source, a valid packet.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn2 = r.connect(&mut c, peer(1));
    let valid = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    assert_eq!(r.to_server(peer(9), &valid).0, DispositionV2::Accept);
    assert_eq!(r.server.path(conn2), Some(peer(9)));
    assert_eq!(r.server.path_validated(conn2), Some(false));
    let _ = conn;
}

/// Only the newest moves the path.
#[test]
fn an_older_packet_from_a_new_source_does_not_move_the_path() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let newer = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    let older = c.seal_raw_for_test(r.t(), 0, 25, &ping_plain());
    r.to_server(peer(1), &newer);
    assert_eq!(r.to_server(peer(9), &older).0, DispositionV2::Accept);
    assert_eq!(r.server.path(conn), Some(peer(1)));
}

fn padded(frame_kind: u8, data: [u8; 8]) -> Vec<u8> {
    let mut p = vec![0u8; 1173];
    p[6] = frame_kind;
    p[7..15].copy_from_slice(&data);
    p[15] = 3;
    p
}

/// R4 and T3: path frames in the wrong direction or under-padded are FATAL `path`, drawing no answer.
#[test]
fn done2_path_frame_rules() {
    // A path challenge sent by a client: FATAL at the server.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let raw = c.seal_raw_for_test(r.t(), 0, 30, &padded(5, [1; 8]));
    assert_eq!(raw.len(), 1200);
    assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Fatal);
    // An unpadded response: FATAL at the server, and its padded control is only `path_unmatched`.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let mut small = vec![0u8; 15];
    small[6] = 6;
    let raw = c.seal_raw_for_test(r.t(), 0, 30, &small);
    assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Fatal);
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let raw = c.seal_raw_for_test(r.t(), 0, 30, &padded(6, [1; 8]));
    assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Accept);
    assert_eq!(r.drop_count(DropReasonV2::PathUnmatched), 1);
    // At a client: a path response is FATAL; a 1,199-byte challenge is FATAL.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .seal_raw_for_test(conn, r.t(), 30, &padded(6, [1; 8]));
    let out = r.server.take_raw_for_test();
    assert_eq!(r.to_client(&mut c, &out), DispositionV2::Fatal);
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let mut small = padded(5, [1; 8]);
    small.pop();
    r.server.seal_raw_for_test(conn, r.t(), 30, &small);
    let out = r.server.take_raw_for_test();
    assert_eq!(out.len(), 1199);
    assert_eq!(r.to_client(&mut c, &out), DispositionV2::Fatal);
    // The control: a padded challenge at a client is answered, padded.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .seal_raw_for_test(conn, r.t(), 30, &padded(5, [1; 8]));
    let out = r.server.take_raw_for_test();
    assert_eq!(r.to_client(&mut c, &out), DispositionV2::Accept);
    assert_eq!(r.client_tx(&mut c).unwrap().len(), 1200);
}

/// T3, Done (2): with the 3× budget spent, the S7 ping and a Disconnect copy are skipped and counted
/// `path_budget`. Control: the same trace with the caps removed sends them.
#[test]
fn done2_path_budget_counts_what_the_caps_stop_and_the_no_caps_control_sends_it() {
    let run = |m: ServerMutation| -> (u64, usize, usize) {
        let mut r = rig();
        r.server.mutation = m;
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        r.server_tx();
        // A small authenticated packet moves the path: 34 B received, so 102 B of budget, all of it
        // under the challenge's first claim.
        let moved = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
        assert_eq!(r.to_server(peer(9), &moved).0, DispositionV2::Accept);
        assert_eq!(r.server.path(conn), Some(peer(9)));
        r.advance(150_000);
        let tx = r.server_tx();
        let to_new = tx.iter().filter(|(to, _)| *to == peer(9)).count();
        r.server.disconnect(conn, ServerClose::Closed).unwrap();
        let copies = r.server_tx().len();
        (r.drop_count(DropReasonV2::PathBudget), to_new, copies)
    };
    let (budget, to_new, copies) = run(ServerMutation::None);
    assert_eq!(to_new, 0, "nothing goes while the challenge's claim holds");
    assert_eq!(copies, 0, "no Disconnect copy goes either");
    assert!(
        budget >= 4,
        "the ping and three copies are counted, read {budget}"
    );
    let (budget, to_new, copies) = run(ServerMutation::NoPathCaps);
    assert!(to_new > 0, "the control must send the S7 ping");
    assert_eq!(copies, 3, "the control must send the Disconnect copies");
    assert_eq!(budget, 0);
}

/// T3: the challenge goes as soon as the budget covers it, padded, and at most 3× ever goes before
/// the path validates. A padded response from that address validates it.
#[test]
fn done2_three_times_budget_and_validation() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    c.pad_next();
    let padded_first = r.client_tx(&mut c).unwrap();
    assert_eq!(
        padded_first.len(),
        1200,
        "H.9: a padded first packet on a new path"
    );
    assert_eq!(r.to_server(peer(9), &padded_first).0, DispositionV2::Accept);
    assert_eq!(r.server.path_validated(conn), Some(false));
    let mut challenge_out = None;
    let mut sent = 0usize;
    for (to, d) in r.server_tx() {
        assert_eq!(to, peer(9));
        sent += d.len();
        if d.len() == 1200 {
            challenge_out = Some(d);
        }
    }
    assert!(sent <= 3600, "3x of 1,200 B: {sent}");
    let ch = challenge_out.expect("the padded challenge went at once");
    assert_eq!(r.to_client(&mut c, &ch), DispositionV2::Accept);
    let resp = r.client_tx(&mut c).unwrap();
    assert_eq!(resp.len(), 1200, "S12: the response is padded");
    // From another address it validates nothing.
    assert_eq!(r.to_server(peer(8), &resp).0, DispositionV2::Accept);
    assert_eq!(r.drop_count(DropReasonV2::PathUnmatched), 1);
    let _ = conn;
}

#[test]
fn done2_a_padded_response_from_the_challenged_address_validates() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &first);
    let ch = r
        .server_tx()
        .into_iter()
        .find(|(_, d)| d.len() == 1200)
        .unwrap()
        .1;
    r.to_client(&mut c, &ch);
    let resp = r.client_tx(&mut c).unwrap();
    assert_eq!(r.to_server(peer(9), &resp).0, DispositionV2::Accept);
    assert_eq!(r.server.path_validated(conn), Some(true));
    assert_eq!(r.drop_count(DropReasonV2::PathUnmatched), 0);
}

/// H.5: a refused path-challenge draw sends nothing, is counted, leaves the path capped, undoes
/// nothing, and is tried again at the next opportunity.
#[test]
fn a_refused_path_challenge_draw_sends_nothing_and_retries() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &first);
    assert_eq!(
        r.server.path(conn),
        Some(peer(9)),
        "the receive that moved the path stands"
    );
    let mut empty = TestEntropy::from_bytes(&[]);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let tx = r
        .server
        .poll_transmit(r.t(), &mut b, &mut empty, &mut out)
        .unwrap();
    assert!(tx.is_none_or(|t| t.len < 1200), "no challenge");
    assert!(r.drop_count(DropReasonV2::EntropyRefused) >= 1);
    assert_eq!(r.server.path_validated(conn), Some(false));
    assert!(
        r.server.poll_timeout().unwrap() > r.t(),
        "a refusing source does not spin the driver"
    );
    let refused = r.drop_count(DropReasonV2::EntropyRefused);
    let mut b = SendBudget::UNLIMITED;
    r.server
        .poll_transmit(r.t(), &mut b, &mut empty, &mut out)
        .unwrap();
    assert_eq!(
        r.drop_count(DropReasonV2::EntropyRefused),
        refused,
        "a second poll at one instant does not draw again"
    );
    // One retry later, eight bytes from a working source, and the challenge goes.
    r.advance(500_000);
    let before = r.entropy.remaining();
    let tx = r.server_tx();
    assert!(tx.iter().any(|(_, d)| d.len() == 1200));
    assert_eq!(before - r.entropy.remaining(), 8);
}

/// H.9: a return to the last validated path within the recency bound needs no validation; after the
/// bound it is validated like any new path; a validation timeout goes back.
#[test]
fn the_recency_bound_and_the_validation_timeout() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let away = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server(peer(9), &away);
    assert_eq!(r.server.path_validated(conn), Some(false));
    r.advance(1_000_000);
    let back = c.seal_raw_for_test(r.t(), 0, 31, &ping_plain());
    r.to_server(peer(1), &back);
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(
        r.server.path_validated(conn),
        Some(true),
        "inside the bound"
    );
    // A validation timeout returns it.
    let away = c.seal_raw_for_test(r.t(), 0, 32, &ping_plain());
    r.to_server(peer(9), &away);
    r.advance(3_000_000);
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(5, 1024);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(r.server.path_validated(conn), Some(true));
}

#[test]
fn after_the_recency_bound_the_old_path_is_validated_again() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    // Stay on another path past the bound, its connection kept alive from there.
    let away = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server(peer(9), &away);
    let mut n = 31;
    for _ in 0..6 {
        r.advance(1_000_000);
        let keep = c.seal_raw_for_test(r.t(), 0, n, &ping_plain());
        r.to_server(peer(9), &keep);
        n += 1;
        // Validation timeouts move it back and the next packet moves it away again.
        let (t, u) = (r.t(), r.u());
        let mut e = TestEntropy::from_seed(5, 1024);
        r.server.handle_timeout(t, u, &mut e).unwrap();
    }
    r.advance(100_000);
    let back = c.seal_raw_for_test(r.t(), 0, n, &ping_plain());
    r.to_server(peer(1), &back);
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(
        r.server.path_validated(conn),
        Some(false),
        "past the bound it validates again"
    );
}

// ------------------------------------------------------------------ budgets (Done (5), (8))

fn stream_ping(r: &mut Rig, c: &mut ClientV2, counter: &mut u64, from: Addr) -> DispositionV2 {
    *counter += 1;
    let raw = c.seal_raw_for_test(r.t(), 0, *counter, &ping_plain());
    r.to_server(from, &raw).0
}

/// Done (5): an honest client at its inbound cap (2 floor-charged datagrams a tick) is never dropped
/// after a late tick; a forgery never charges the inbound bucket (budgets.md §4).
#[test]
fn done5_an_honest_client_at_its_cap_survives_a_late_tick() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let mut n = 20;
    // Nine ticks late, and everything queued in them arrives at one instant, then steady ticks.
    r.advance(9 * TICK_US);
    for _ in 0..18 {
        assert_eq!(
            stream_ping(&mut r, &mut c, &mut n, peer(1)),
            DispositionV2::Accept
        );
    }
    for _ in 0..600 {
        r.advance(TICK_US);
        for _ in 0..2 {
            assert_eq!(
                stream_ping(&mut r, &mut c, &mut n, peer(1)),
                DispositionV2::Accept
            );
        }
        r.server_tx();
    }
    assert_eq!(r.drop_count(DropReasonV2::PostAuthLimited), 0);
    assert_eq!(r.drop_count(DropReasonV2::VerifyBudget), 0);
}

#[test]
fn done5_over_the_cap_is_post_auth_limited_and_a_forgery_never_charges_the_bucket() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let mut n = 20;
    // Twenty forgeries spend nothing of the inbound bucket.
    let full = r.server.inbound_tokens(conn).unwrap();
    for i in 0..20 {
        let mut bad = c.seal_raw_for_test(r.t(), 0, 100 + i, &ping_plain());
        *bad.last_mut().unwrap() ^= 1;
        r.to_server(peer(1), &bad);
    }
    assert_eq!(
        r.server.inbound_tokens(conn).unwrap(),
        full,
        "a forgery never charges it"
    );
    assert_eq!(r.drop_count(DropReasonV2::Forged), 20);
    // The control: the draft's defect, charging before the AEAD, does.
    let mut m = rig();
    m.server.mutation = ServerMutation::InboundBeforeOpen;
    let mut mc = m.client(1, 1);
    let mconn = m.connect(&mut mc, peer(1));
    let mfull = m.server.inbound_tokens(mconn).unwrap();
    let mut bad = mc.seal_raw_for_test(m.t(), 0, 100, &ping_plain());
    *bad.last_mut().unwrap() ^= 1;
    m.to_server(peer(1), &bad);
    assert!(
        m.server.inbound_tokens(mconn).unwrap() < mfull,
        "the control must spend it"
    );
    // Over the depth at one instant: 2,400 ÷ 128 passes, then `post_auth_limited`, no reply, no parse.
    let mut limited = 0;
    for _ in 0..25 {
        if stream_ping(&mut r, &mut c, &mut n, peer(1)) == DispositionV2::IgnoreAfterAuth {
            limited += 1;
        }
    }
    assert_eq!(limited, 25 - (INBOUND_DEPTH_FLOOR as usize / 128));
    assert_eq!(r.drop_count(DropReasonV2::PostAuthLimited), limited as u64);
}

/// The inbound depth is a floor no configuration can lower (C7v2), and a verify depth under the
/// inbound bucket's 20 cannot be built.
#[test]
fn the_budgets_floors_are_refused_at_construction() {
    let mut p = LocalPolicyV2::default();
    p.inbound_depth = 2399;
    assert_eq!(p.check(), Err(ConfigErrorV2::VerifyDepth));
    let mut p = LocalPolicyV2::default();
    p.verify.depth_opens = NonZeroU32::new(19).unwrap();
    assert_eq!(p.check(), Err(ConfigErrorV2::VerifyDepth));
    let mut p = LocalPolicyV2::default();
    p.blob_lifetime_ms = 10_001;
    assert_eq!(p.check(), Err(ConfigErrorV2::BlobLifetime));
    assert!(TickRate::new(0).is_none() && TickRate::new(1001).is_none());
    assert!(
        ReliableRate::new(NonZeroU32::new(1).unwrap(), NonZeroU32::new(1158).unwrap()).is_none(),
        "a depth too small to deliver a fragment"
    );
    assert!(
        ReliableRate::new(NonZeroU32::new(1).unwrap(), NonZeroU32::new(1159).unwrap()).is_some()
    );
    assert_eq!(open_work_units(1200), u64::from(CEILING_OPEN_WU));
    assert_eq!(open_work_units(27), 505);
    assert_eq!(open_work_units(28), 507, "rounded up");
}

/// Done (8): the valid-key flood with fresh counters is bounded: opens per tick ≤ the refill + what
/// passes step 7 returns. Its negative control, C-E21's refund of every authenticated datagram, must
/// fail the bound; a passing-datagram trace pins the refund, since a never-refund policy passes the
/// flood case too.
#[test]
fn done8_the_valid_key_flood_is_bounded_and_its_controls_fail() {
    let measure = |m: ServerMutation, ticks: u64, per_tick: u64| -> (u64, u64, u64, u64) {
        let mut p = open_policy();
        // The pool out of the way: this bounds the bucket.
        p.verify.pool = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(1).unwrap(),
        };
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        r.server.mutation = m;
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        // Spend the depth first, so the sustained rate is what is read.
        let mut n = 20u64;
        let flood = |r: &mut Rig, c: &mut ClientV2, n: &mut u64| {
            for _ in 0..per_tick {
                stream_ping(r, c, n, peer(1));
            }
            r.server_tx();
        };
        for _ in 0..200 {
            flood(&mut r, &mut c, &mut n);
        }
        let opens_before = n - 20;
        let dropped_before = r.drop_count(DropReasonV2::VerifyBudget);
        for _ in 0..ticks {
            r.advance(TICK_US);
            flood(&mut r, &mut c, &mut n);
        }
        let sent = n - 20 - opens_before;
        let dropped = r.drop_count(DropReasonV2::VerifyBudget) - dropped_before;
        let limited = r.drop_count(DropReasonV2::PostAuthLimited);
        let _ = conn;
        (
            sent - dropped,
            dropped,
            limited,
            r.server.verify_tokens(conn).unwrap() as u64,
        )
    };
    let ticks = 120;
    let (opens, dropped, ..) = measure(ServerMutation::None, ticks, 50);
    // At a refill of 2 ceiling opens a tick: 1,010 wu a... each ping open is 505 + ⌈7 × 5 ÷ 4⌉ wu.
    let wu = open_work_units(34);
    let refill_per_tick = 2 * u64::from(CEILING_OPEN_WU);
    let passing_per_tick = 256 / 128 + 1;
    let bound = ticks * (refill_per_tick / wu + 1 + passing_per_tick);
    assert!(
        opens <= bound,
        "{opens} opens over {ticks} ticks, bound {bound}"
    );
    assert!(
        dropped > 0,
        "the flood is over the bound: `verify_budget` counted"
    );
    // C-E21's refund never spends the budget: every datagram is opened.
    let (opens_c21, dropped_c21, ..) = measure(ServerMutation::RefundEveryAuthenticated, ticks, 50);
    assert!(
        opens_c21 > bound,
        "the C-E21 control must fail the bound: {opens_c21} opens against {bound}"
    );
    assert_eq!(dropped_c21, 0);
    // The passing-datagram trace pins the refund: an honest stream under its cap spends nothing...
    let (_, dropped_ok, ..) = measure(ServerMutation::None, ticks, 2);
    assert_eq!(dropped_ok, 0, "a passing datagram returns its charge");
    // ...and a never-refund policy, which also passes the flood case, starves it.
    let (opens_never, dropped_never, ..) = measure(ServerMutation::NeverRefund, ticks, 50);
    assert!(opens_never <= bound);
    assert!(dropped_never > 0);
    let (_, never_small, ..) = measure(ServerMutation::NeverRefund, 2000, 8);
    assert!(
        never_small > 0,
        "the never-refund control must starve the passing stream"
    );
    let (_, ok_small, ..) = measure(ServerMutation::None, 2000, 2);
    assert_eq!(ok_small, 0);
}

/// C7v2: a forgery from the current path charges the connection's verify budget, from elsewhere the
/// source's prefix; past the bucket, the core's pool. A victim's bucket is not drained by junk from
/// another address (handshake.md §2.8, T20).
#[test]
fn t20_junk_from_elsewhere_is_charged_to_its_prefix_never_the_victims_bucket() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let full = r.server.verify_tokens(conn).unwrap();
    for i in 0..200 {
        let mut bad = c.seal_raw_for_test(r.t(), 0, 100 + i, &ping_plain());
        *bad.last_mut().unwrap() ^= 1;
        r.to_server(peer(9), &bad);
    }
    assert_eq!(
        r.server.verify_tokens(conn).unwrap(),
        full,
        "T20: off the path"
    );
    let mut bad = c.seal_raw_for_test(r.t(), 0, 400, &ping_plain());
    *bad.last_mut().unwrap() ^= 1;
    r.to_server(peer(1), &bad);
    assert!(
        r.server.verify_tokens(conn).unwrap() < full,
        "the control: on the path it charges"
    );
    // A passing datagram returns its charge exactly.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let full = r.server.verify_tokens(conn).unwrap();
    let ok = c.seal_raw_for_test(r.t(), 0, 100, &ping_plain());
    assert_eq!(r.to_server(peer(1), &ok).0, DispositionV2::Accept);
    assert_eq!(r.server.verify_tokens(conn).unwrap(), full);
}

// ------------------------------------------------------------------ floods (Done (6))

fn flood_source(v: u64) -> Addr {
    Addr::v4(
        [(11 + (v % 200)) as u8, (v >> 3) as u8, (v >> 7) as u8, 1],
        1000 + (v % 1000) as u16,
    )
    .unwrap()
}

struct FloodRun {
    joined: Option<u64>,
    cookie_replies: u64,
    token_open: u64,
    flood: u64,
    tokens: usize,
    open_budget: u64,
}

/// The flood from ms 0; the client starts at ms 60, inside it, past the cookie's trigger.
fn run_flood(seed: u64, per_ms: u64, policy: LocalPolicyV2, until_ms: u64) -> FloodRun {
    let mut r = rig_seeded(seed, policy, KeyUpdateThreshold::PROTOCOL);
    let mut out = FloodRun {
        joined: None,
        cookie_replies: 0,
        token_open: 0,
        flood: 0,
        tokens: 0,
        open_budget: 0,
    };
    let mut c: Option<ClientV2> = None;
    for ms in 0..until_ms {
        r.advance(1000);
        for i in 0..per_ms {
            let v = seed
                .wrapping_mul(1_000_003)
                .wrapping_add(ms * 1000)
                .wrapping_add(i);
            r.to_server(flood_source(v), &junk_request(v, None));
            out.flood += 1;
        }
        if ms == 60 {
            c = Some(r.client(1, 1));
        }
        let Some(client) = c.as_mut() else {
            continue;
        };
        while let Some(d) = r.client_tx(client) {
            let (_, reply) = r.to_server(peer(1), &d);
            if let Some(reply) = reply {
                out.cookie_replies += u64::from(reply[0] == 0x51);
                r.to_client(client, &reply);
            }
        }
        for (to, d) in r.server_tx() {
            if to == peer(1) {
                r.to_client(client, &d);
            }
        }
        if client.phase() == ClientPhaseV2::Connected {
            out.joined = Some(ms);
            break;
        }
    }
    out.token_open = r.drop_count(DropReasonV2::TokenOpen);
    out.open_budget = r.drop_count(DropReasonV2::OpenBudget);
    out.tokens = r.server.canonical_state().tokens.len();
    out
}

/// T1, S3b: 20k/s and 100k/s spoofed ConnectRequest floods on 4 seeds: a join started inside the flood
/// completes through a cookie, and the flood reaches the AEAD only up to the trigger. Cookie control:
/// with the cookie off, every flood datagram opens. Join control: with the limiter starved, the flood
/// denies the join.
#[test]
fn done6_s3b_floods_do_not_lock_out_joins() {
    let trigger = 1000;
    let on = || LocalPolicyV2 {
        cookie: CookieMode::AboveRequestsPerSecond(trigger),
        ..LocalPolicyV2::default()
    };
    for per_ms in [20u64, 100] {
        for seed in 1..=4u64 {
            let f = run_flood(seed, per_ms, on(), 300);
            let tag = alloc::format!("{per_ms}/ms seed {seed}");
            assert!(f.joined.is_some_and(|ms| ms >= 60), "{tag}: the join");
            assert!(f.cookie_replies >= 1, "{tag}: it took a CookieReply");
            assert!(
                f.token_open <= u64::from(trigger),
                "{tag}: {} opens",
                f.token_open
            );
            assert_eq!(
                f.tokens, 1,
                "{tag}: T25: a spoofed flood never reaches the record"
            );
        }
        // The cookie's control: the same flood and start.
        let mut off = LocalPolicyV2::default();
        off.cookie = CookieMode::Never;
        let f = run_flood(1, per_ms, off, 300);
        assert!(f.joined.is_some());
        assert_eq!(f.cookie_replies, 0);
        assert_eq!(
            f.token_open, f.flood,
            "{per_ms}/ms: with the cookie off every datagram opens"
        );
        // The join's control: the same flood and start, the limiter starved.
        let mut starved = on();
        starved.limiter.level = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(1).unwrap(),
        };
        starved.limiter.shared = BucketRate {
            per_second: NonZeroU32::new(1000).unwrap(),
            depth: NonZeroU32::new(1200).unwrap(),
        };
        let f = run_flood(1, per_ms, starved, 300);
        assert!(
            f.joined.is_none(),
            "{per_ms}/ms: the control must deny the join"
        );
    }
}

/// T15, the fair race (X6): one allocation's token flood does not delay another's join. Control:
/// with the server-wide budget as the only limit the same flood does delay it.
#[test]
fn done6_the_fair_race_one_allocations_flood_does_not_delay_anothers_join() {
    let run = |alloc_rate: u32, server_rate: u32| -> (bool, u64) {
        let mut p = open_policy();
        p.allocation_handshake = BucketRate {
            per_second: NonZeroU32::new(alloc_rate).unwrap(),
            depth: NonZeroU32::new(alloc_rate).unwrap(),
        };
        p.handshake = BucketRate {
            per_second: NonZeroU32::new(server_rate).unwrap(),
            depth: NonZeroU32::new(server_rate).unwrap(),
        };
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        for i in 0..40u8 {
            let mut f = r.client(1, i);
            let cr = r.client_tx(&mut f).unwrap();
            r.to_server(peer(i), &cr);
        }
        let mut victim = r.client(2, 1);
        let cr = r.client_tx(&mut victim).unwrap();
        let (d, _) = r.to_server(peer(200), &cr);
        (
            d == DispositionV2::Accept,
            r.drop_count(DropReasonV2::AllocationBudget),
        )
    };
    let (joined, spent) = run(8, 1000);
    assert!(joined, "the other allocation's join goes through");
    assert!(spent > 0, "the flood met its own budget");
    let (joined, _) = run(1000, 8);
    assert!(
        !joined,
        "the control: only the server-wide budget, and the flood spends it"
    );
}

/// T16 (X6): a byte flood from one prefix at each level, both families: the victim outside the prefix
/// joins, and the flood is bounded by the level's share. Control: a shared pool that serves everything
/// shows the drops came from the levels.
#[test]
fn done6_byte_flood_at_each_ipv4_and_ipv6_level() {
    fn v4(c: u8, d: u8) -> Addr {
        Addr::v4([11, 22, c, d], 7000).unwrap()
    }
    fn v6(bytes: [u8; 3]) -> Addr {
        let mut ip = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        ip[5] = bytes[0];
        ip[6] = bytes[1];
        ip[7] = bytes[2];
        Addr::v6(ip, 7000).unwrap()
    }
    // (name, the flood's nth source): /32 and /24; /64, /56 and /48.
    type Source = fn(u8) -> Addr;
    let levels: [(&str, Source); 5] = [
        ("/32", |_| v4(1, 1)),
        ("/24", |n| v4(1, n)),
        ("/64", |_| v6([1, 1, 1])),
        ("/56", |n| v6([1, 1, n])),
        ("/48", |n| v6([1, n, n])),
    ];
    let mut swept = 0;
    for (name, source) in levels {
        let mut p = open_policy();
        p.limiter.level = BucketRate {
            per_second: NonZeroU32::new(1200).unwrap(),
            depth: NonZeroU32::new(12_000).unwrap(),
        };
        p.limiter.shared = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(1200).unwrap(),
        };
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        for i in 0..100u8 {
            r.to_server(source(i), &junk_request(u64::from(i), None));
        }
        let stopped = r.drop_count(DropReasonV2::OpenBudget);
        assert!(stopped > 0, "{name}: the flood met its share");
        let opened = r.drop_count(DropReasonV2::TokenOpen);
        // The coarsest level holds 10 datagrams, the pool one more.
        assert!(opened <= 11 + 1, "{name}: {opened} reached the AEAD");
        let mut c = r.client(1, 1);
        r.connect(&mut c, peer(1));
        swept += 1;
        // The control.
        let mut p = open_policy();
        p.limiter.shared = BucketRate {
            per_second: NonZeroU32::new(1 << 30).unwrap(),
            depth: NonZeroU32::new(1 << 30).unwrap(),
        };
        p.limiter.level = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(1).unwrap(),
        };
        let mut open = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        for i in 0..100u8 {
            open.to_server(source(i), &junk_request(u64::from(i), None));
        }
        assert_eq!(
            open.drop_count(DropReasonV2::OpenBudget),
            0,
            "{name}: the control"
        );
    }
    assert_eq!(swept, 5);
}

/// T20b: a junk-response flood from the victim's /32 at 10× its prefix share; the victim's join
/// completes; control: without the CID level it does not.
#[test]
fn t20b_the_cid_level_protects_a_victims_response() {
    let run = |m: ServerMutation| -> bool {
        let mut p = open_policy();
        p.limiter.level = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(4800).unwrap(),
        };
        p.limiter.shared = BucketRate {
            per_second: NonZeroU32::new(1).unwrap(),
            depth: NonZeroU32::new(1).unwrap(),
        };
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        r.server.mutation = m;
        let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
        // The flood: the junk's own CID differs, the source is the victim's.
        let mut junk = resp.clone();
        for i in 0..40u8 {
            junk[5] = i;
            junk[6] = 0xEE;
            r.to_server(peer(1), &junk);
        }
        r.to_server(peer(1), &resp).0 == DispositionV2::Accept
    };
    let protected = run(ServerMutation::None);
    let unprotected = run(ServerMutation::NoCidLevel);
    assert!(protected, "the victim's join completes");
    assert!(
        !unprotected,
        "the control: without the CID level the flood starves it"
    );
}

// ------------------------------------------------------------------ M2-E1 (Done (10))

/// Done (10): an idle core still rotates its cookie and blob keys and erases its ended epoch keys
/// on time. Control: the same run without the `handle_timeout` calls keeps them.
#[test]
fn done10_an_idle_core_rotates_and_erases_from_handle_timeout() {
    let run = |timers: bool| -> (bool, usize, UnixMs) {
        let mut r = rig();
        let before = r.server.cookie_for_test();
        let keys_before = r.server.epoch_keys().len();
        assert!(keys_before > 0);
        // Past the epoch keys' end + maxTtl + skew, and past both rotation periods.
        let step = 30_000_000u64;
        for _ in 0..80 {
            r.advance(step);
            if timers {
                let (t, u) = (r.t(), r.u());
                let mut e = TestEntropy::from_seed(70, 4096);
                r.server.handle_timeout(t, u, &mut e).unwrap();
            }
        }
        (
            r.server.cookie_for_test() == before,
            r.server.epoch_keys().len(),
            r.server.token_time(),
        )
    };
    let (cookie_same, keys, token_time) = run(true);
    assert!(!cookie_same, "the idle core rotated its cookie key");
    assert_eq!(keys, 0, "the idle core erased its ended epoch keys");
    assert!(
        token_time.as_millis() >= UNIX0,
        "token time rises from the timer's Unix time"
    );
    let (cookie_same, keys, _) = run(false);
    assert!(cookie_same, "the control keeps them");
    assert!(keys > 0, "the control keeps them");
}

/// A refused rotation draw is counted and retried, and the old key still serves.
#[test]
fn a_refused_rotation_draw_is_counted_and_the_old_key_serves() {
    let mut r = rig();
    let before = r.server.cookie_for_test();
    r.advance(61_000_000);
    let (t, u) = (r.t(), r.u());
    let mut empty = TestEntropy::from_bytes(&[]);
    r.server.handle_timeout(t, u, &mut empty).unwrap();
    assert_eq!(r.server.cookie_for_test(), before);
    assert!(r.drop_count(DropReasonV2::EntropyRefused) >= 1);
    let mut e = TestEntropy::from_seed(70, 4096);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_ne!(r.server.cookie_for_test(), before);
}

// ------------------------------------------------------------------ closes

/// Every close sweeps: a connection closed in `handle_timeout` sends its Disconnect copies under its
/// real keys, and nothing else afterwards: the client reads the reason.
#[test]
fn an_inactivity_close_seals_three_copies_under_live_keys_then_nothing() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    r.advance(5_000_001);
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(70, 4096);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(r.server.connections().count(), 0);
    let out = r.server_tx();
    assert_eq!(out.len(), 3, "S8's three copies");
    assert!(r.server_tx().is_empty(), "and nothing after them");
    assert_eq!(r.to_client(&mut c, &out[0].1), DispositionV2::Accept);
    let mut closed = None;
    while let Some(e) = c.poll_event() {
        if let ClientEventV2::Closed { reason, origin } = e {
            closed = Some((reason, origin));
        }
    }
    assert_eq!(
        closed,
        Some((
            CloseReasonV2::Wire(CloseReason::Inactivity),
            CloseOrigin::Peer
        ))
    );
}

/// P.11: a malformed close, a role-impossible reason and an unknown reason each close, and only the
/// first two are `close_malformed`.
#[test]
fn received_closes_read_as_p11_says() {
    let cases: [(&[u8], CloseReasonV2, u64); 4] = [
        (&[], CloseReasonV2::CloseMalformed { code: None }, 1),
        (&[3], CloseReasonV2::CloseMalformed { code: Some(3) }, 1),
        (&[99, 1, 2, 3], CloseReasonV2::UnknownClose { code: 99 }, 0),
        (&[0], CloseReasonV2::Wire(CloseReason::Closed), 0),
    ];
    for (plain, want, malformed) in cases {
        let mut r = rig();
        let mut c = r.client(1, 1);
        r.connect(&mut c, peer(1));
        let raw = c.seal_disconnect_raw_for_test(r.t(), 30, plain);
        assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Accept);
        let mut got = None;
        while let Some(e) = r.server.poll_event() {
            if let ServerEventV2::Closed { reason, origin, .. } = e {
                assert_eq!(origin, CloseOrigin::Peer);
                got = Some(reason);
            }
        }
        assert_eq!(got, Some(want));
        assert_eq!(r.drop_count(DropReasonV2::CloseMalformed), malformed);
        assert!(r.server_tx().is_empty(), "with no reply");
    }
}

/// S3: ids exhausted closes `exhausted`, 2; S2 closes `exhausted`, 1; 2⁵³ closes `exhausted`, 0.
#[test]
fn the_exhaustion_closes_are_typed() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .core_for_test(conn)
        .unwrap()
        .preset_counters_for_test(40_000, 0);
    r.advance(100_000);
    r.server_tx();
    let mut closed = None;
    while let Some(e) = r.server.poll_event() {
        if let ServerEventV2::Closed { reason, .. } = e {
            closed = Some(reason);
        }
    }
    assert_eq!(
        closed,
        Some(CloseReasonV2::Wire(CloseReason::Exhausted(
            ExhaustedWhich::Unacknowledged
        )))
    );
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let top = crate::COUNTER_LIMIT - 1;
    r.server
        .core_for_test(conn)
        .unwrap()
        .preset_counters_for_test(top, top);
    r.advance(100_000);
    r.server_tx();
    let mut closed = None;
    while let Some(e) = r.server.poll_event() {
        if let ServerEventV2::Closed { reason, .. } = e {
            closed = Some(reason);
        }
    }
    assert_eq!(
        closed,
        Some(CloseReasonV2::Wire(CloseReason::Exhausted(
            ExhaustedWhich::CounterLimit
        )))
    );
}

/// A client's path-too-small, handshake timeout and malformed Refuse are local, typed outcomes.
#[test]
fn the_clients_local_outcomes_are_typed() {
    let mut r = rig();
    let entry = r.token(1, 1);
    let cfg = ClientConfigV2 {
        protocol_id: PID,
        expires_at: (r.unix / 1000 + 20) as u32,
        server: server_addr(),
        max_server_to_client: 4096,
        inactivity: InactivityTimeout::MIN,
        flush: flush(),
        policy: ClientPolicyV2::default(),
        max_datagram: 1199,
        key_update: KeyUpdateThreshold::PROTOCOL,
    };
    let mut c = ClientV2::new(cfg, entry, r.t()).unwrap();
    let mut e = TestEntropy::from_seed(8, 256);
    c.connect(r.t(), &mut e).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(ClientEventV2::Closed {
            reason: CloseReasonV2::PathTooSmall,
            origin: CloseOrigin::Local,
        })
    );
    let mut c = r.client(1, 2);
    let _ = r.client_tx(&mut c);
    r.advance(5_000_001);
    c.handle_timeout(r.t()).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(ClientEventV2::Closed {
            reason: CloseReasonV2::HandshakeTimeout,
            origin: CloseOrigin::Local,
        })
    );
}

/// M2-E8's floor state reaches the connection layer's accessor, off by default.
#[test]
fn on_floor_is_off_until_a_trip() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    assert!(!r.server.on_floor(conn));
    assert!(!c.on_floor());
}

/// The reliable rate: the allowance holds back chunk bytes past its bucket, without calling it a
/// loss; a supersede shares the bucket (C7v2).
#[test]
fn the_reliable_rate_paces_chunk_bytes_and_survives_a_supersede() {
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 64 * 1024;
    cfg.reliable_rate = ReliableRate::new(
        NonZeroU32::new(10_000).unwrap(),
        NonZeroU32::new(2000).unwrap(),
    );
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    r.server
        .send(conn, Reliability::Reliable, &[9; 20_000])
        .unwrap();
    r.advance(5_000);
    let first: usize = r.server_tx().iter().map(|(_, d)| d.len()).sum();
    assert!(
        first < 2000 + 200,
        "at most the bucket's depth goes: {first}"
    );
    assert!(first > 1000, "and at least a fragment: {first}");
    r.advance(100_000);
    let next: usize = r.server_tx().iter().map(|(_, d)| d.len()).sum();
    assert!(next < 1500 + 200, "100 ms at 10 kB/s: {next}");
    assert_eq!(
        r.server.stats(conn).unwrap().scheduler.timeouts,
        0,
        "held back is not lost"
    );
    // A supersede shares the bucket: a fresh connection finds it as it was left.
    let mut c2 = r.client(1, 1);
    let conn2 = r.connect(&mut c2, peer(2));
    r.server_tx();
    r.server
        .send(conn2, Reliability::Reliable, &[9; 5000])
        .unwrap();
    r.advance(1000);
    let after: usize = r.server_tx().iter().map(|(_, d)| d.len()).sum();
    assert!(
        after < 1300,
        "a fresh bucket would have let the depth go: {after}"
    );
}

/// The denominator of the drop reasons: every enumerated reason has its own slot.
#[test]
fn every_drop_reason_has_its_own_slot() {
    let mut d = DropsV2::default();
    for (i, reason) in DropReasonV2::ALL.iter().enumerate() {
        assert_eq!(reason.index(), i);
        d.bump(*reason);
        assert_eq!(d.get(*reason), 1);
    }
    d.bump(DropReasonV2::PathResponseOverflow);
    assert_eq!(d.total(), DropReasonV2::ALL.len() as u64 + 1);
}

/// Parse-free decoding guard: a request the wire layer refuses never reaches the policy.
#[test]
fn a_malformed_request_is_counted_before_anything_else() {
    let mut r = rig();
    let mut bad = junk_request(1, None);
    bad[1000] = 1;
    bad[1199] = 1;
    assert_eq!(r.to_server(peer(1), &bad).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Malformed), 1);
    let (protocol, size, wrong);
    {
        let mut p = junk_request(1, None);
        p[1] ^= 0xFF;
        protocol = r.to_server(peer(1), &p).0;
        size = r.to_server(peer(1), &p[..1199]).0;
        wrong = r.to_server(peer(1), &[0x51, 1, 2]).0;
    }
    assert_eq!(
        (protocol, size, wrong),
        (
            DispositionV2::Ignore,
            DispositionV2::Ignore,
            DispositionV2::Ignore
        )
    );
    assert_eq!(r.drop_count(DropReasonV2::Protocol), 1);
    assert_eq!(r.drop_count(DropReasonV2::Size), 1);
    assert_eq!(r.drop_count(DropReasonV2::WrongType), 1);
    let _ = ConnectRequestV2::decode;
}

// ------------------------------------------------------------------ wipes

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// Every type the layer keeps a key in wipes on drop; what cannot be seen from outside a dropped
/// value is held to this list, and the moments below are seen directly.
#[test]
fn every_key_type_the_layer_holds_wipes_on_drop() {
    assert_zeroize_on_drop::<crate::keys::Secret>();
    assert_zeroize_on_drop::<crate::keys::EphemeralSecret>();
    assert_zeroize_on_drop::<crate::keys::DhSecret>();
    assert_zeroize_on_drop::<crate::wire::Key>();
    assert_zeroize_on_drop::<crate::wire::v2::BlobScratch>();
    assert_zeroize_on_drop::<crate::token::v2::TokenScratchV2>();
}

/// H.6 step 4: the client's ephemeral and `K_tok` go when a Challenge authenticates, and not at a
/// forgery; on every other way out, they go too.
#[test]
fn the_clients_attempt_secrets_go_at_the_right_moments() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    assert_eq!(c.attempt_secrets_wiped_for_test(), (false, false));
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(peer(1), &cr);
    let ch = ch.unwrap();
    let mut forged = ch.clone();
    *forged.last_mut().unwrap() ^= 1;
    r.to_client(&mut c, &forged);
    assert_eq!(
        c.attempt_secrets_wiped_for_test(),
        (false, false),
        "a forged Challenge must not cost the attempt its secret"
    );
    r.to_client(&mut c, &ch);
    assert_eq!(c.attempt_secrets_wiped_for_test(), (true, true));
    // A timeout, before any Challenge.
    let mut c = r.client(1, 2);
    r.advance(5_000_001);
    c.handle_timeout(r.t()).unwrap();
    assert_eq!(c.attempt_secrets_wiped_for_test(), (true, true));
    // A close drops the connection's keys.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    assert!(!c.keys_gone_for_test());
    c.disconnect(ClientClose::Closed).unwrap();
    assert!(c.keys_gone_for_test());
    assert_eq!(
        r.client_tx(&mut c).unwrap().len(),
        33 - 6 + 1,
        "its copies are already sealed"
    );
}

/// A connection's keys wipe at its close, in the call that closes it, with its Disconnect copies
/// still to go: every path out of a live connection, swept. The brief's defect class: a connection
/// closed during a loop still sending under an all-zero key cannot exist here.
#[test]
fn a_connections_keys_wipe_at_its_close_on_every_path_out() {
    use super::sealed::SEALED_DROPPED;
    let dropped = || SEALED_DROPPED.with(core::cell::Cell::get);
    // disconnect.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let before = dropped();
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    assert_eq!(dropped(), before + 1, "disconnect");
    assert_eq!(
        r.server_tx().len(),
        3,
        "the copies go after the keys are gone"
    );
    // The timer's inactivity.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let before = dropped();
    r.advance(5_000_001);
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(70, 4096);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(dropped(), before + 1, "inactivity");
    // A received Disconnect.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let before = dropped();
    let raw = c.seal_disconnect_raw_for_test(r.t(), 30, &[0]);
    r.to_server(peer(1), &raw);
    assert_eq!(dropped(), before + 1, "a peer's close");
    // A FATAL.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let before = dropped();
    let raw = c.seal_raw_for_test(r.t(), 0, 30, &[]);
    r.to_server(peer(1), &raw);
    assert_eq!(dropped(), before + 1, "a FATAL");
    // A supersede.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let (_c2, resp) = response_of(&mut r, 1, 1, peer(2));
    let before = dropped();
    r.to_server(peer(2), &resp);
    assert_eq!(
        dropped(),
        before + 1,
        "a supersede drops the old one, and keeps the new"
    );
}

// ------------------------------------------------------------------ the rest of the outcomes

/// T3b: migration onto a path whose MTU is 1199 never validates, and the connection keeps its old
/// path. The client migrates with small real packets; both directions drop anything over 1,199 B, so
/// the padded challenge goes and is lost while smaller traffic gets through. Control at 1200:
/// `done2_a_padded_response_from_the_challenged_address_validates`.
#[test]
fn t3b_a_path_too_small_never_validates_and_the_old_path_comes_back() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    while r.client_tx(&mut c).is_some() {}
    let (mut lost, mut delivered) = (0, 0);
    for _ in 0..30 {
        c.send(Reliability::Unreliable, b"small").unwrap();
        while let Some(d) = r.client_tx(&mut c) {
            if d.len() <= 1199 {
                r.to_server(peer(9), &d);
            }
        }
        for (to, d) in r.server_tx() {
            assert_eq!(
                to,
                peer(9),
                "under the challenge nothing goes to the old path"
            );
            if d.len() > 1199 {
                lost += 1;
            } else {
                delivered += 1;
                assert_ne!(r.to_client(&mut c, &d), DispositionV2::Fatal);
            }
        }
        r.advance(10_000);
    }
    std::eprintln!("T3b: over 1,199 B lost {lost}, delivered {delivered}");
    assert!(lost >= 1, "the challenge went, and the path ate it");
    assert_eq!(r.server.path_validated(conn), Some(false));
    assert_eq!(r.server.path(conn), Some(peer(9)));
    r.advance(3_000_000);
    tick_timers(&mut r);
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(r.server.path_validated(conn), Some(true));
}

/// T21 at the connection level: two identities from one address are two connections; one identity
/// from a new address replaces its own (the model's slots are M2-WP15's and M2-WP16's).
#[test]
fn t21_identity_only_from_the_token() {
    let mut r = rig();
    let mut a = r.client(1, 1);
    let mut b = r.client(1, 2);
    r.connect(&mut a, peer(1));
    r.connect(&mut b, peer(1));
    assert_eq!(r.server.connections().count(), 2);
    let state = r.server.canonical_state();
    assert_ne!(state.connections[0].player, state.connections[1].player);
}

/// S3 at the connection layer: ids exhausted closes `exhausted`, 2, typed to the caller too.
#[test]
fn fragment_id_exhaustion_closes_typed() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .core_for_test(conn)
        .unwrap()
        .preset_next_fragment_id_for_test(1 << 32);
    assert_eq!(
        r.server.send(conn, Reliability::Reliable, b"x"),
        Err(crate::conn::SendError::IdsExhausted)
    );
    assert_eq!(r.server.connections().count(), 0);
    let mut reason = None;
    while let Some(e) = r.server.poll_event() {
        if let ServerEventV2::Closed { reason: why, .. } = e {
            reason = Some(why);
        }
    }
    assert_eq!(
        reason,
        Some(CloseReasonV2::Wire(CloseReason::Exhausted(
            ExhaustedWhich::FragmentIds
        )))
    );
    assert_eq!(
        r.server.send(conn, Reliability::Reliable, b"x"),
        Err(crate::conn::SendError::UnknownConnection),
        "a closed handle is typed"
    );
}

/// M2-E12, V1, V9: an authenticated Challenge or Refuse that is malformed ends the attempt, typed;
/// a forged one is only dropped.
#[test]
fn authenticated_malformed_challenge_and_refuse_end_the_attempt_typed() {
    use crate::keys::{
        DhSecret, ScheduleInput, derive_attempt_secrets, derive_refuse_key, packet_key,
        transcript_hash,
    };
    use crate::wire::v2::{ChallengeFields, Cid, CookieField, RefuseFields};

    let forge = |refuse: bool| -> (ClientV2, Rig, Vec<u8>) {
        let mut r = rig();
        let entry = r.token(1, 1);
        let k_tok = entry.k_tok().clone();
        let mut c = r.client_from(entry);
        let cr = r.client_tx(&mut c).unwrap();
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&cr[25..57]);
        let server_random = [9u8; 32];
        let transcript = transcript_hash(&cr);
        let addr_set = set();
        let schedule = ScheduleInput {
            protocol_id: PID,
            profile: Profile::Sealed,
            addr_set: &addr_set,
            transcript: &transcript,
            client_random: &client_random,
            server_random: &server_random,
            client_share: &[0; 32],
            server_share: &[0; 32],
        };
        let mut out = vec![0u8; 1200];
        let n = if refuse {
            let key = derive_refuse_key(&k_tok, &schedule).unwrap();
            let fields = RefuseFields {
                protocol_id: PID,
                client_random: &client_random,
                cookie: CookieField::NONE,
                server_random: &server_random,
            };
            // A known reason, then its plaintext's bytes replaced by an empty one (V1).
            let n = fields
                .seal(&RefuseReason::ServerFull, &key, &mut out)
                .unwrap();
            let head = n - 16 - 1;
            let mut body: [u8; 0] = [];
            let tag = crate::wire::aead_seal(
                &key,
                &[0; 12],
                &out[..head].to_vec(),
                (&mut body[..]).into(),
            )
            .unwrap();
            out[head..head + 16].copy_from_slice(&tag);
            head + 16
        } else {
            let secrets = derive_attempt_secrets(&k_tok, &DhSecret::suite2(), &schedule).unwrap();
            let key = packet_key(&secrets.s2c).unwrap();
            let fields = ChallengeFields {
                protocol_id: PID,
                cid: Cid([1; 8]),
                client_random: &client_random,
                cookie: CookieField::NONE,
                server_random: &server_random,
                server_share: &[0; 32],
                blob: &[0; 40],
            };
            fields.seal(&key, 1100, &mut out).unwrap()
        };
        out.truncate(n);
        (c, r, out)
    };
    let (mut c, mut r, bad) = forge(false);
    assert_eq!(r.to_client(&mut c, &bad), DispositionV2::Fatal);
    assert_eq!(
        c.poll_event(),
        Some(ClientEventV2::Closed {
            reason: CloseReasonV2::ChallengeMalformed,
            origin: CloseOrigin::Local,
        })
    );
    let (mut c, mut r, bad) = forge(true);
    assert_eq!(r.to_client(&mut c, &bad), DispositionV2::Fatal);
    assert_eq!(
        c.poll_event(),
        Some(ClientEventV2::Closed {
            reason: CloseReasonV2::RefuseMalformed,
            origin: CloseOrigin::Local,
        })
    );
    // The control: the same bytes, one bit off, are forgeries, and are only dropped.
    let (mut c, mut r, mut bad) = forge(false);
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(r.to_client(&mut c, &bad), DispositionV2::Ignore);
    assert_eq!(c.phase(), ClientPhaseV2::Requesting);
    let (mut c, mut r, mut bad) = forge(true);
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(r.to_client(&mut c, &bad), DispositionV2::Ignore);
    assert_eq!(c.drops().get(DropReasonV2::RefuseOpen), 1);
}

/// `send_shared` is byte-identical to an unshared send of the concatenation (C13).
#[test]
fn a_shared_send_is_byte_identical_to_an_unshared_one() {
    let run = |shared: bool| -> Vec<Vec<u8>> {
        let mut r = rig();
        let mut cfg = config_default();
        cfg.max_server_to_client = 8192;
        r.server.admission().config.set(Some(cfg));
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        r.server_tx();
        let body = crate::link::SharedMessage::new(&[3u8; 3000]);
        if shared {
            r.server.send_shared(conn, b"prefix", &body).unwrap();
        } else {
            let mut whole = b"prefix".to_vec();
            whole.extend_from_slice(body.bytes());
            r.server.send(conn, Reliability::Reliable, &whole).unwrap();
        }
        r.advance(5_000);
        r.server_tx().into_iter().map(|(_, d)| d).collect()
    };
    assert_eq!(run(true), run(false));
}

// ------------------------------------------------------------------ the breaker at the connection

/// (h) at the connection layer: a peer that keeps sending but acknowledges nothing: the server closes
/// `congestion`, no earlier than 63 s after its first send, with the copies going out typed; its
/// breaker's floor shows on the accessor on the way (C6v2).
#[test]
fn a_silent_acknowledger_closes_congestion_at_the_connection_layer() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let start = r.now;
    let mut n = 20u64;
    let mut floor_seen = false;
    let mut closed_at = None;
    let plain = [0u8, 0, 0, 0, 0, 0, 4];
    while r.now < start + 80_000_000 {
        r.advance(100_000);
        n += 1;
        let raw = c.seal_raw_for_test(r.t(), 0, n, &plain);
        r.to_server(peer(1), &raw);
        r.server_tx();
        floor_seen |= r.server.on_floor(conn);
        let (t, u) = (r.t(), r.u());
        let mut e = TestEntropy::from_seed(5, 1 << 16);
        r.server.handle_timeout(t, u, &mut e).unwrap();
        while let Some(ev) = r.server.poll_event() {
            if let ServerEventV2::Closed { reason, origin, .. } = ev {
                assert_eq!(reason, CloseReasonV2::Wire(CloseReason::Congestion));
                assert_eq!(origin, CloseOrigin::Local);
                closed_at = Some(r.now - start);
            }
        }
        if closed_at.is_some() {
            break;
        }
    }
    let at = closed_at.expect("the congestion close");
    assert!(floor_seen, "the floor held on the way");
    assert!(at >= 63_000_000, "{at}");
    std::eprintln!("connection-level congestion close at {at} us");
}

#[test]
fn a_client_that_hears_no_acknowledgement_closes_congestion_typed() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let mut n = 20u64;
    let plain = [0u8, 0, 0, 0, 0, 0, 4];
    let mut b = SendBudget::UNLIMITED;
    let mut out = vec![0u8; 1200];
    let mut reason = None;
    let start = r.now;
    while r.now < start + 80_000_000 && reason.is_none() {
        r.advance(100_000);
        n += 1;
        r.server.seal_raw_for_test(conn, r.t(), n, &plain);
        let raw = r.server.take_raw_for_test();
        r.to_client(&mut c, &raw);
        while c.poll_transmit(r.t(), &mut b, &mut out).unwrap().is_some() {}
        while let Some(e) = c.poll_event() {
            if let ClientEventV2::Closed { reason: why, .. } = e {
                reason = Some(why);
            }
        }
    }
    assert_eq!(reason, Some(CloseReasonV2::Wire(CloseReason::Congestion)));
    assert!(r.now - start >= 63_000_000);
}

// ------------------------------------------------------------------ the reference policy

/// Test only (C7v2, C9v2's traces): every local step non-binding, the null scheduler.
#[test]
fn the_reference_policy_binds_nothing_and_sends_no_data() {
    let mut r = rig_with(LocalPolicyV2::reference(), KeyUpdateThreshold::PROTOCOL);
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Accept);
    assert!(
        r.server_tx().is_empty(),
        "the null scheduler writes nothing"
    );
    assert_eq!(r.server.drops().total(), 0);
}

/// H7: the size weighed against victim starvation by spoofed junk (handshake.md §2.8): forgeries from
/// the victim's own address at 50 a tick, with the default pool: the honest datagram a tick is never
/// refused. With the pool spent as well, it is, and the rate it survives at is printed for M2-WP11 B.
#[test]
fn done8_victim_starvation_by_spoofed_junk_is_weighed() {
    let run = |pool: Option<BucketRate>| -> (u64, u64) {
        let mut p = open_policy();
        if let Some(pool) = pool {
            p.verify.pool = pool;
        }
        let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
        let mut c = r.client(1, 1);
        r.connect(&mut c, peer(1));
        let (mut honest_sent, mut honest_refused) = (0u64, 0u64);
        let mut n = 100u64;
        for _ in 0..600 {
            r.advance(TICK_US);
            for i in 0..50 {
                let mut bad = c.seal_raw_for_test(r.t(), 0, 50_000 + i, &ping_plain());
                *bad.last_mut().unwrap() ^= 1;
                r.to_server(peer(1), &bad);
            }
            n += 1;
            honest_sent += 1;
            let good = c.seal_raw_for_test(r.t(), 0, n, &ping_plain());
            let before = r.drop_count(DropReasonV2::VerifyBudget);
            r.to_server(peer(1), &good);
            honest_refused += r.drop_count(DropReasonV2::VerifyBudget) - before;
            r.server_tx();
        }
        (honest_sent, honest_refused)
    };
    let (sent, refused) = run(None);
    assert_eq!(
        refused, 0,
        "the default pool carries the victim: {refused} of {sent}"
    );
    let (sent, refused) = run(Some(BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(1).unwrap(),
    }));
    assert!(
        refused > 0,
        "the control: with the pool spent the forger starves it"
    );
    std::eprintln!("victim under 50 forgeries a tick, pool spent: {refused} of {sent} refused");
}

// ------------------------------------------------------------------ what the hand sample left

fn server_closed(r: &mut Rig) -> Option<CloseReasonV2> {
    let mut why = None;
    while let Some(e) = r.server.poll_event() {
        if let ServerEventV2::Closed { reason, .. } = e {
            why = Some(reason);
        }
    }
    why
}

fn client_closed(c: &mut ClientV2) -> Option<CloseReasonV2> {
    let mut why = None;
    while let Some(e) = c.poll_event() {
        if let ClientEventV2::Closed { reason, .. } = e {
            why = Some(reason);
        }
    }
    why
}

#[test]
fn response_drops_read_under_their_own_reasons() {
    // A CID in the header that is not the blob's.
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    let mut other = resp.clone();
    other[6] ^= 1;
    assert_eq!(r.to_server(peer(1), &other).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::CidMismatch), 1);
    // A forged tag.
    let mut forged = resp.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(r.to_server(peer(1), &forged).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::ResponseOpen), 1);
    assert_eq!(
        r.to_server(peer(1), &resp).0,
        DispositionV2::Accept,
        "the control"
    );
}

/// H.7 step 10: two attempts drawing one CID: the second is `cid_collision`, and stays no connection.
#[test]
fn a_cid_collision_is_dropped_and_counted() {
    let mut r = rig();
    let mut draws = Vec::new();
    for i in 0..2u8 {
        draws.extend_from_slice(&[i + 1; 64]);
        draws.extend_from_slice(&[0xAA; 6]);
    }
    r.entropy = TestEntropy::from_bytes(&draws);
    let (_a, ra) = response_of(&mut r, 1, 1, peer(1));
    let (_b, rb) = response_of(&mut r, 1, 2, peer(2));
    assert_eq!(r.to_server(peer(1), &ra).0, DispositionV2::Accept);
    assert_eq!(r.to_server(peer(2), &rb).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::CidCollision), 1);
    assert_eq!(r.server.connections().count(), 1);
}

#[test]
fn gate_drops_read_under_their_own_reasons() {
    let mut r = rig();
    let mut short = vec![0x40u8];
    short.extend_from_slice(&[9; 40]);
    assert_eq!(r.to_server(peer(1), &short).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::UnknownCid), 1);
    let mut unknown = junk_request(3, None);
    unknown[5] = 99;
    assert_eq!(r.to_server(peer(1), &unknown).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::UnknownKey), 1);
    assert_eq!(r.drop_count(DropReasonV2::TokenOpen), 0);
    // A client's gate.
    let mut c = r.client(1, 1);
    let mut d = vec![0x51u8; 60];
    let got = c
        .handle_datagram(r.t(), RecvMetaV2::new(peer(9)), &mut d)
        .unwrap();
    assert_eq!(got, DispositionV2::Ignore);
    assert_eq!(c.drops().get(DropReasonV2::WrongSource), 1);
    assert_eq!(c.drops().get(DropReasonV2::State), 0);
}

#[test]
fn a_stale_packet_is_ignore_after_auth_and_counted_at_the_connection() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let newer = c.seal_raw_for_test(r.t(), 0, 100, &ping_plain());
    r.to_server(peer(1), &newer);
    let older = c.seal_raw_for_test(r.t(), 0, 60, &ping_plain());
    assert_eq!(
        r.to_server(peer(1), &older).0,
        DispositionV2::IgnoreAfterAuth
    );
    assert_eq!(r.drop_count(DropReasonV2::Stale), 1);
}

/// `ecn_decrease`, `feedback_rate` and `extension_skipped` reach the connection's counters.
#[test]
fn feedback_counters_reach_the_core_counts() {
    let ecn = |v: u8| vec![0, 0, 0, 0, 0, 0, 0x40, 3, v, 0, 0];
    let skip = [0u8, 0, 0, 0, 0, 0, 0x80, 0];
    let ack_delay = |v: u8| vec![0, 0, 0, 0, 0, 0, 0x41, 1, v];
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let mut sent = Vec::new();
    for (i, plain) in [
        ecn(1),
        ecn(1),
        ack_delay(1),
        ack_delay(1),
        ecn(0),
        skip.to_vec(),
    ]
    .iter()
    .enumerate()
    {
        sent.push(c.seal_raw_for_test(r.t(), 0, 30 + i as u64, plain));
    }
    for d in &sent {
        assert_eq!(r.to_server(peer(1), d).0, DispositionV2::Accept);
    }
    assert_eq!(r.drop_count(DropReasonV2::FeedbackRate), 2);
    assert_eq!(r.drop_count(DropReasonV2::EcnDecrease), 1);
    assert_eq!(r.drop_count(DropReasonV2::ExtensionSkipped), 1);
    // The same at a client.
    for (i, plain) in [ecn(1), ecn(1), ecn(0), skip.to_vec()].iter().enumerate() {
        r.server
            .seal_raw_for_test(conn, r.t(), 30 + i as u64, plain);
        let raw = r.server.take_raw_for_test();
        assert_eq!(r.to_client(&mut c, &raw), DispositionV2::Accept);
    }
    assert_eq!(c.drops().get(DropReasonV2::FeedbackRate), 1);
    assert_eq!(c.drops().get(DropReasonV2::EcnDecrease), 1);
    assert_eq!(c.drops().get(DropReasonV2::ExtensionSkipped), 1);
}

#[test]
fn the_integrity_close_is_typed_at_both_ends() {
    let mut r = rig();
    r.server.preset_integrity_for_test((1 << 36) - 1);
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let mut bad = c.seal_raw_for_test(r.t(), 0, 20, &ping_plain());
    *bad.last_mut().unwrap() ^= 1;
    r.to_server(peer(1), &bad);
    assert_eq!(
        server_closed(&mut r),
        Some(CloseReasonV2::Wire(CloseReason::IntegrityLimit))
    );
    let mut r = rig();
    let entry = r.token(1, 1);
    let cfg_now = r.t();
    let mut c = {
        let cfg = ClientConfigV2 {
            protocol_id: PID,
            expires_at: (r.unix / 1000 + 20) as u32,
            server: server_addr(),
            max_server_to_client: 4096,
            inactivity: InactivityTimeout::MIN,
            flush: flush(),
            policy: ClientPolicyV2::default(),
            max_datagram: 1200,
            key_update: KeyUpdateThreshold::PROTOCOL,
        };
        ClientV2::new(cfg, entry, cfg_now).unwrap()
    };
    c.preset_integrity_for_test((1 << 36) - 1);
    let mut e = TestEntropy::from_seed(77, 256);
    c.connect(r.t(), &mut e).unwrap();
    let conn = r.connect(&mut c, peer(1));
    r.server.seal_raw_for_test(conn, r.t(), 20, &ping_plain());
    let mut bad = r.server.take_raw_for_test();
    *bad.last_mut().unwrap() ^= 1;
    r.to_client(&mut c, &bad);
    assert_eq!(
        client_closed(&mut c),
        Some(CloseReasonV2::Wire(CloseReason::IntegrityLimit))
    );
}

#[test]
fn the_clients_closes_are_typed() {
    // key_update_violation.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .seal_raw_phase_for_test(conn, r.t(), 1, 20, &ping_plain());
    let raw = r.server.take_raw_for_test();
    assert_eq!(r.to_client(&mut c, &raw), DispositionV2::Accept);
    r.server
        .seal_raw_phase_for_test(conn, r.t(), 2, 21, &ping_plain());
    let raw = r.server.take_raw_for_test();
    assert_eq!(r.to_client(&mut c, &raw), DispositionV2::Fatal);
    assert_eq!(
        client_closed(&mut c),
        Some(CloseReasonV2::Wire(CloseReason::KeyUpdateViolation))
    );
    // protocol_violation with its cause.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .seal_raw_for_test(conn, r.t(), 20, &[0, 0, 0, 0, 0, 0, 7]);
    let raw = r.server.take_raw_for_test();
    assert_eq!(r.to_client(&mut c, &raw), DispositionV2::Fatal);
    assert_eq!(
        client_closed(&mut c),
        Some(CloseReasonV2::Wire(CloseReason::ProtocolViolation(
            FatalCause::Kind
        )))
    );
    // inactivity, sent best effort.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.advance(5_000_001);
    c.handle_timeout(r.t()).unwrap();
    assert_eq!(
        client_closed(&mut c),
        Some(CloseReasonV2::Wire(CloseReason::Inactivity))
    );
    assert!(r.client_tx(&mut c).is_some(), "its copies go");
}

/// The client's timer erases its previous key too (H.8).
#[test]
fn the_clients_timer_erases_the_previous_key() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server
        .seal_raw_phase_for_test(conn, r.t(), 1, 20, &ping_plain());
    let raw = r.server.take_raw_for_test();
    r.to_client(&mut c, &raw);
    assert!(c.sealed_for_test().unwrap().holds_previous());
    r.advance(1_000_000);
    c.handle_timeout(r.t()).unwrap();
    assert!(
        c.sealed_for_test().unwrap().holds_previous(),
        "inside the grace"
    );
    r.server.seal_raw_for_test(conn, r.t(), 21, &ping_plain());
    r.advance(2_000_000);
    c.handle_timeout(r.t()).unwrap();
    assert!(!c.sealed_for_test().unwrap().holds_previous(), "after it");
}

/// M2-E1's other half: the timer rotates the blob key: the blob's tag moves.
#[test]
fn done10_the_timer_rotates_the_blob_key() {
    let blob_tag = |ch: &[u8]| ch[128];
    let run = |timers: bool| -> bool {
        let mut r = rig();
        let mut c = r.client(1, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let first = r.to_server(peer(1), &cr).1.unwrap();
        r.advance(31_000_000);
        if timers {
            let (t, u) = (r.t(), r.u());
            let mut e = TestEntropy::from_seed(70, 4096);
            r.server.handle_timeout(t, u, &mut e).unwrap();
        }
        let mut c2 = r.client(1, 2);
        let cr = r.client_tx(&mut c2).unwrap();
        // The request path rotates a due key too, before its draw: so read an idle core's state
        // through the entropy the timer spent.
        let before = r.entropy.remaining();
        let second = r.to_server(peer(2), &cr).1.unwrap();
        assert_ne!(blob_tag(&first), blob_tag(&second));
        before - r.entropy.remaining() == 70
    };
    assert!(
        run(true),
        "the timer already rotated: the request drew only its own 70 bytes"
    );
    assert!(
        !run(false),
        "the control: without the timer the request had to rotate"
    );
}

/// H.9: exactly 3x: a full queue on an unvalidated path sends no more than 3 x what it received, and
/// counts what it could not.
#[test]
fn done2_the_budget_is_exactly_three_times_what_was_received() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    assert_eq!(first.len(), 1200);
    r.to_server(peer(9), &first);
    let mut total = 0usize;
    for _ in 0..6 {
        for _ in 0..3 {
            let _queued = r
                .server
                .send(conn, Reliability::Unreliable, &[5; 1100])
                .is_ok();
        }
        r.advance(5_000);
        for (to, d) in r.server_tx() {
            assert_eq!(to, peer(9));
            total += d.len();
        }
    }
    assert!(total <= 3600, "3x of 1,200 B: {total}");
    assert!(total > 2400, "it uses the budget: {total}");
    assert!(r.drop_count(DropReasonV2::PathBudget) > 0);
}

/// H.6: an entry is kept until token time passes `expiresAt` and the blob lifetime its last Challenge.
#[test]
fn a_used_token_entry_is_pruned_only_when_both_have_passed() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    r.to_server(peer(1), &cr);
    let mut e = TestEntropy::from_seed(70, 1 << 16);
    r.advance(19_000_000);
    let (t, u) = (r.t(), r.u());
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(
        r.server.canonical_state().tokens.len(),
        1,
        "before expiresAt"
    );
    r.advance(2_000_000);
    let (t, u) = (r.t(), r.u());
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(r.server.canonical_state().tokens.len(), 0, "after both");
}

/// H.6: the client keeps its 4 newest cookies, so a Challenge answering a request it still holds
/// passes, and one answering a forgotten request fails the echo.
#[test]
fn the_client_keeps_its_four_newest_cookies() {
    let run = |later_cookies: u8| -> (DispositionV2, u64) {
        let mut r = rig_with(
            LocalPolicyV2 {
                cookie: CookieMode::Always,
                ..LocalPolicyV2::default()
            },
            KeyUpdateThreshold::PROTOCOL,
        );
        let mut c = r.client(1, 1);
        let cr = r.client_tx(&mut c).unwrap();
        let real = r.to_server(peer(1), &cr).1.unwrap();
        r.to_client(&mut c, &real);
        let carried = r.client_tx(&mut c).unwrap();
        let ch = r.to_server(peer(1), &carried).1.unwrap();
        for i in 0..later_cookies {
            let mut f = real.clone();
            *f.last_mut().unwrap() ^= i + 1;
            r.to_client(&mut c, &f);
            r.advance(100_000);
            r.client_tx(&mut c).unwrap();
        }
        let d = r.to_client(&mut c, &ch);
        (d, c.drops().get(DropReasonV2::Echo))
    };
    assert_eq!(run(3), (DispositionV2::Accept, 0));
    assert_eq!(run(4), (DispositionV2::Ignore, 1));
}

/// H.7's CookieReply names only "decodes" and `echo`: `protocolId` is exposed, not judged.
#[test]
fn a_cookie_reply_is_not_judged_on_its_protocol_id() {
    let mut r = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let mut wrong = r.to_server(peer(1), &cr).1.unwrap();
    wrong[1] ^= 1;
    assert_eq!(r.to_client(&mut c, &wrong), DispositionV2::Accept);
    let carried = r.client_tx(&mut c).unwrap();
    assert_eq!(carried[89], wrong[37], "the next request carries it");
    let mut bad_echo = wrong.clone();
    bad_echo[5] ^= 1;
    assert_eq!(r.to_client(&mut c, &bad_echo), DispositionV2::Ignore);
    assert_eq!(c.drops().get(DropReasonV2::Echo), 1);
    assert_eq!(c.drops().get(DropReasonV2::Malformed), 0);
}

/// H.7 › Draw before state: a request dropped `handshake_budget` keeps its allocation charge.
#[test]
fn a_handshake_budget_drop_keeps_the_allocation_charge() {
    let mut p = open_policy();
    p.allocation_handshake = BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(2).unwrap(),
    };
    p.handshake = BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(1).unwrap(),
    };
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    for i in 0..3u8 {
        let mut c = r.client(1, i);
        let cr = r.client_tx(&mut c).unwrap();
        r.to_server(peer(i), &cr);
    }
    assert_eq!(r.drop_count(DropReasonV2::HandshakeBudget), 1);
    assert_eq!(r.drop_count(DropReasonV2::AllocationBudget), 1);
}

/// Every owed Disconnect copy not made is counted: an exhausted sequence too, per copy.
#[test]
fn disconnect_copies_an_exhausted_sequence_cannot_seal_are_counted() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let core = r.server.core_for_test(conn).unwrap();
    // One counter left under S2: one copy goes, two are counted.
    core.preset_counters_for_test(40_000, 40_000 - (1 << 15) + 2);
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    assert_eq!(r.server_tx().len(), 1);
    assert_eq!(r.drop_count(DropReasonV2::DisconnectExhausted), 2);
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    let top = crate::COUNTER_LIMIT - 1;
    c.core_for_test()
        .unwrap()
        .preset_counters_for_test(top, top);
    c.disconnect(ClientClose::Closed).unwrap();
    assert!(r.client_tx(&mut c).is_none());
    assert_eq!(c.drops().get(DropReasonV2::DisconnectExhausted), 3);
}

/// A limiter whose every depth is under one request can never deliver one; either depth alone can.
#[test]
fn limiter_depths_that_can_never_deliver_are_refused() {
    let depth = |d: u32| BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(d).unwrap(),
    };
    let with = |level: u32, shared: u32| {
        let mut p = LocalPolicyV2::default();
        p.limiter.level = depth(level);
        p.limiter.shared = depth(shared);
        p.check()
    };
    assert_eq!(with(1199, 1199), Err(ConfigErrorV2::LimiterDepth));
    assert_eq!(with(1200, 1), Ok(()));
    assert_eq!(with(1, 1200), Ok(()));
}

/// H.6 step 4 "immediately", S12: what a client owes now is what `poll_timeout` says.
#[test]
fn the_clients_poll_timeout_says_now_for_what_it_owes() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let (_, ch) = r.to_server(peer(1), &cr);
    r.advance(30_000);
    r.to_client(&mut c, &ch.unwrap());
    assert_eq!(c.poll_timeout(), Some(r.t()), "the response is owed");
    let resp = r.client_tx(&mut c).unwrap();
    assert!(c.poll_timeout().unwrap() > r.t(), "and then it is not");
    r.to_server(peer(1), &resp);
    let conn = r.server.connections().next().unwrap();
    for (_, d) in r.server_tx() {
        r.to_client(&mut c, &d);
    }
    while r.client_tx(&mut c).is_some() {}
    r.server
        .seal_raw_for_test(conn, r.t(), 30, &padded(5, [1; 8]));
    let raw = r.server.take_raw_for_test();
    r.advance(1_000);
    r.to_client(&mut c, &raw);
    assert_eq!(c.poll_timeout(), Some(r.t()), "S12's response is owed");
    while r.client_tx(&mut c).is_some() {}
    assert!(c.poll_timeout().unwrap() > r.t());
}

/// N8: P.7's preamble puts the CID lookup before the size check, and a 10-byte datagram holds a CID.
#[test]
fn a_ten_byte_datagram_with_an_unknown_cid_counts_unknown_cid() {
    let mut r = rig();
    assert_eq!(
        r.to_server(peer(1), &[0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9]).0,
        DispositionV2::Ignore
    );
    assert_eq!(r.drop_count(DropReasonV2::UnknownCid), 1);
    assert_eq!(r.drop_count(DropReasonV2::Malformed), 0);
}

/// A suite this build cannot run is refused at construction, typed, before any entropy (M2-E4).
#[test]
fn a_suite_1_entry_is_refused_at_construction() {
    let r = rig();
    let cfg = ClientConfigV2 {
        protocol_id: PID,
        expires_at: (r.unix / 1000 + 20) as u32,
        server: server_addr(),
        max_server_to_client: 4096,
        inactivity: InactivityTimeout::MIN,
        flush: flush(),
        policy: ClientPolicyV2::default(),
        max_datagram: 1200,
        key_update: KeyUpdateThreshold::PROTOCOL,
    };
    let entry = Box::new(ClientTokenEntryV2::new(
        set(),
        Suite::X25519,
        1,
        [0; 12],
        [0; crate::wire::v2::TOKEN_SEALED],
        crate::keys::Secret::from_bytes([1; 32]),
    ));
    assert!(matches!(
        ClientV2::new(cfg, entry, r.t()),
        Err(ConfigErrorV2::SuiteNotEnabled)
    ));
}

/// N1, v1's review S1: the limiter's key and a path challenge's bytes never reach a log through
/// `Debug`. The control shows the needle is the form `Debug` would print.
#[test]
fn debug_output_never_prints_the_limiter_key_or_a_path_challenge() {
    let mut key = [0u8; 16];
    crate::Entropy::fill(&mut TestEntropy::from_seed(2, 1024), &mut key).unwrap();
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    // A challenge on a moved path, its 8 bytes known from a clone of the stream.
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &first);
    let mut stream = r.entropy.clone();
    let mut bytes = [0u8; 8];
    crate::Entropy::fill(&mut stream, &mut bytes).unwrap();
    assert!(
        r.server_tx().iter().any(|(_, d)| d.len() == 1200),
        "a challenge went"
    );
    let needle = alloc::format!("{bytes:?}");
    let needle = needle.trim_matches(['[', ']']);
    assert!(alloc::format!("{bytes:?}").contains(needle), "the control");
    let server = alloc::format!("{:?}", r.server);
    assert!(
        !server.contains(&alloc::format!("{k0}")),
        "the limiter key's first word"
    );
    assert!(
        !server.contains(&alloc::format!("{k1}")),
        "the limiter key's second word"
    );
    assert!(!server.contains(needle), "the path challenge");
    // The answering side holds one too, until it goes.
    r.server
        .seal_raw_for_test(conn, r.t(), 30, &padded(5, [0xC1; 8]));
    let raw = r.server.take_raw_for_test();
    r.to_client(&mut c, &raw);
    let client = alloc::format!("{c:?}");
    assert!(
        !client.contains("193, 193, 193, 193, 193, 193, 193, 193"),
        "a client's owed response"
    );
}

/// C-E16: a refused reservation at connection creation is `capacity`, and nothing moved.
#[test]
fn a_refused_reservation_is_capacity_and_nothing_moves() {
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    crate::reliable::refuse_reservations(true);
    let d = r.to_server(peer(1), &resp).0;
    crate::reliable::refuse_reservations(false);
    assert_eq!(d, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::Capacity), 1);
    assert_eq!(r.drop_count(DropReasonV2::Internal), 0);
    assert!(!r.server.canonical_state().tokens[0].consumed);
    assert_eq!(
        r.to_server(peer(1), &resp).0,
        DispositionV2::Accept,
        "the control"
    );
}

fn ka_tx(r: &mut Rig) -> (Addr, Option<Addr>) {
    r.advance(200_000);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let t = r.t();
    let tx = r
        .server
        .poll_transmit(t, &mut b, &mut r.entropy, &mut out)
        .unwrap()
        .unwrap();
    (tx.destination, tx.source)
}

fn second_local() -> Addr {
    Addr::v6(
        [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        4000,
    )
    .unwrap()
}

/// Finding A's first route: a validation timeout restores the validated path's local address, at
/// once, with no packet from the client in between.
#[test]
fn a_validation_timeout_restores_the_validated_local_address() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let l1 = server_addr();
    let p = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(1)).with_local(l1), &p);
    let p = c.seal_raw_for_test(r.t(), 0, 31, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(second_local()), &p);
    r.advance(3_000_000);
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(5, 1024);
    r.server.handle_timeout(t, u, &mut e).unwrap();
    assert_eq!(r.server.path(conn), Some(peer(1)));
    assert_eq!(ka_tx(&mut r), (peer(1), Some(l1)));
}

/// Its second route, no timeout: a return to the last validated path at another listener address,
/// then honest packets: each accepted newest packet refreshes the local address.
#[test]
fn every_accepted_newest_packet_refreshes_the_local_address() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let l1 = server_addr();
    let p = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(1)).with_local(l1), &p);
    let p = c.seal_raw_for_test(r.t(), 0, 31, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(l1), &p);
    r.advance(50_000);
    let p = c.seal_raw_for_test(r.t(), 0, 32, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(1)).with_local(second_local()), &p);
    assert_eq!(r.server.path_validated(conn), Some(true));
    let p = c.seal_raw_for_test(r.t(), 0, 33, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(1)).with_local(l1), &p);
    assert_eq!(ka_tx(&mut r), (peer(1), Some(l1)));
    // An older packet refreshes nothing: only the newest speaks for the path.
    let p = c.seal_raw_for_test(r.t(), 0, 20, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(1)).with_local(second_local()), &p);
    assert_eq!(ka_tx(&mut r), (peer(1), Some(l1)));
}

/// H.6: a reply goes from the address the request arrived at. Every TransmitV2 the server builds, by
/// site: CookieReply, Challenge, Refuse, a Data packet, a path challenge, a Disconnect copy.
#[test]
fn every_transmit_names_the_local_address_it_answers_from() {
    let l1 = server_addr();
    let meta = RecvMetaV2::new(peer(1)).with_local(l1);
    let mut r = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let cy = r.to_server_meta(meta, &cr).1.unwrap(); // to_server_meta asserts the source
    r.to_client(&mut c, &cy);
    let cr = r.client_tx(&mut c).unwrap();
    let ch = r.to_server_meta(meta, &cr).1.unwrap();
    assert_eq!(ch[0], 0x52);
    r.server.admission().request.set(Admit::ServerFull);
    let mut c2 = r.client(1, 2);
    let cr = r.client_tx(&mut c2).unwrap();
    let cy = r.to_server_meta(meta, &cr).1.unwrap();
    r.to_client(&mut c2, &cy);
    let cr = r.client_tx(&mut c2).unwrap();
    let rf = r.to_server_meta(meta, &cr).1.unwrap();
    assert_eq!(rf[0], 0x54);
    // A connection, whose response came in at l1.
    r.server.admission().request.set(Admit::Admit);
    r.to_client(&mut c, &ch);
    let resp = r.client_tx(&mut c).unwrap();
    r.to_server_meta(meta, &resp);
    let conn = r.server.connections().next().unwrap();
    assert_eq!(ka_tx(&mut r), (peer(1), Some(l1)), "Data");
    r.advance(1000);
    // A padded packet from a new source at l2: the challenge goes from l2.
    let l2 = second_local();
    let first = c.seal_raw_for_test(r.t(), 0, 30, &padded(4, [0; 8]));
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(l2), &first);
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let t = r.t();
    let tx = r
        .server
        .poll_transmit(t, &mut b, &mut r.entropy, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(
        (tx.len, tx.destination, tx.source),
        (1200, peer(9), Some(l2)),
        "the challenge"
    );
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    let tx = r
        .server
        .poll_transmit(t, &mut b, &mut r.entropy, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(
        (tx.destination, tx.source),
        (peer(9), Some(l2)),
        "a Disconnect copy"
    );
}

fn cid_of(resp: &[u8]) -> crate::wire::v2::Cid {
    crate::wire::v2::Cid(resp[5..13].try_into().unwrap())
}

/// M2-E14: an authenticated response returns its verify charge only at step 12. A refused flood keeps
/// paying for its opens, and reaches `verify_budget`; an accepted response is refunded, the control.
#[test]
fn only_a_created_connection_refunds_the_response_charge() {
    for (verdict, reason) in [
        (AdmitResponse::RefusedSince, DropReasonV2::RefusedSince),
        (AdmitResponse::Capacity, DropReasonV2::Capacity),
    ] {
        let mut r = rig();
        let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
        r.server.admission().response.set(verdict);
        let t = r.t();
        let full = r.server.cid_tokens_for_test(cid_of(&resp), t);
        r.to_server(peer(1), &resp);
        assert_eq!(r.drop_count(reason), 1);
        assert_eq!(
            r.server.cid_tokens_for_test(cid_of(&resp), t),
            full - resp.len() as u64,
            "{reason:?} keeps its charge"
        );
        for _ in 0..20_000 {
            r.to_server(peer(1), &resp);
            if r.drop_count(DropReasonV2::VerifyBudget) > 0 {
                break;
            }
        }
        assert!(
            r.drop_count(DropReasonV2::VerifyBudget) > 0,
            "the flood is bounded"
        );
    }
    // A hook's fault after the open keeps it too.
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    r.server.admission().config.set(None);
    let t = r.t();
    let full = r.server.cid_tokens_for_test(cid_of(&resp), t);
    r.to_server(peer(1), &resp);
    assert_eq!(
        r.server.cid_tokens_for_test(cid_of(&resp), t),
        full - resp.len() as u64
    );
    // The control: an accepted response gets it back.
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
    let t = r.t();
    let full = r.server.cid_tokens_for_test(cid_of(&resp), t);
    assert_eq!(r.to_server(peer(1), &resp).0, DispositionV2::Accept);
    assert_eq!(r.server.cid_tokens_for_test(cid_of(&resp), t), full);
}

/// V10: one cookie-triggered immediate send per attempt. N replies at one instant cost one extra
/// request, and later ones wait for the tick.
#[test]
fn only_the_first_cookie_reply_sends_at_once() {
    let mut r = rig_with(
        LocalPolicyV2 {
            cookie: CookieMode::Always,
            ..LocalPolicyV2::default()
        },
        KeyUpdateThreshold::PROTOCOL,
    );
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let real = r.to_server(peer(1), &cr).1.unwrap();
    let mut sent = 0;
    for i in 0..1000u32 {
        let mut f = real.clone();
        *f.last_mut().unwrap() ^= (i % 251 + 1) as u8;
        r.to_client(&mut c, &f);
        while r.client_tx(&mut c).is_some() {
            sent += 1;
        }
    }
    assert_eq!(sent, 1, "baseline plus one");
    // A forgery's cookie evicting the held ones stays the accepted residual (R6). The tick resumes.
    r.advance(100_000);
    assert!(r.client_tx(&mut c).is_some());
    assert!(r.client_tx(&mut c).is_none());
}

fn rated(r: &Rig) {
    let mut cfg = config_default();
    cfg.max_server_to_client = 64 * 1024;
    cfg.reliable_rate = ReliableRate::new(
        NonZeroU32::new(10_000).unwrap(),
        NonZeroU32::new(2000).unwrap(),
    );
    r.server.admission().config.set(Some(cfg));
}

fn tick_timers(r: &mut Rig) {
    let (t, u) = (r.t(), r.u());
    let mut e = TestEntropy::from_seed(5, 1 << 16);
    r.server.handle_timeout(t, u, &mut e).unwrap();
}

/// M2-E15: a full allocation budget, and a full transfer bucket with no live connection, are reclaimed
/// in the housekeeping: 50 identities across 50 allocations leave both maps empty.
#[test]
fn full_budgets_and_buckets_are_reclaimed() {
    let mut r = rig();
    rated(&r);
    for i in 0..50u8 {
        let mut c = r.client(i, i);
        let conn = r.connect(&mut c, peer(i));
        r.server_tx();
        r.server
            .send(conn, Reliability::Reliable, &[9; 3000])
            .unwrap();
        r.advance(5_000);
        r.server_tx();
        r.server.disconnect(conn, ServerClose::Closed).unwrap();
        r.server_tx();
        while r.server.poll_event().is_some() {}
    }
    assert_eq!(r.server.reclaim_counts_for_test(), (50, 50));
    r.advance(10_000_000);
    tick_timers(&mut r);
    assert_eq!(r.server.reclaim_counts_for_test(), (0, 0));
}

/// A live connection keeps its bucket even when full, or its sends would go unpaced.
#[test]
fn a_live_connection_keeps_its_full_transfer_bucket() {
    let mut r = rig();
    rated(&r);
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    for _ in 0..3 {
        r.advance(1_000_000);
        let p = c.seal_raw_for_test(r.t(), 0, 30 + r.now / 1_000_000, &ping_plain());
        r.to_server(peer(1), &p);
        tick_timers(&mut r);
    }
    assert_eq!(r.server.reclaim_counts_for_test().1, 1);
    assert_eq!(r.server.connections().count(), 1);
}

/// A rejoin before the bucket refills shares the drained bucket: reclaim is unobservable.
#[test]
fn a_rejoin_before_refill_shares_the_drained_bucket() {
    let mut r = rig();
    rated(&r);
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    r.server
        .send(conn, Reliability::Reliable, &[9; 3000])
        .unwrap();
    r.advance(5_000);
    r.server_tx();
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    r.advance(1_000);
    tick_timers(&mut r);
    let id = (alloc_id(1), player(1));
    let t = r.t();
    let drained = r.server.transfer_tokens_for_test(id, t).unwrap();
    assert!(drained < 2000, "{drained}");
    let mut c2 = r.client(1, 1);
    r.connect(&mut c2, peer(2));
    let t = r.t();
    assert!(r.server.transfer_tokens_for_test(id, t).unwrap() < 2000);
}

/// Drives a capped path as a sleeping driver would: to `poll_timeout`, then every call, as DST's
/// virtual time does (`t.max(now)`). Returns the steps it took and whether the path timer fired.
fn capped_path_steps(m: ServerMutation) -> (u32, bool, u64) {
    let mut r = rig();
    r.server.set_mutation(m);
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let moved = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    assert_eq!(r.to_server(peer(9), &moved).0, DispositionV2::Accept);
    let mut steps = 0;
    let mut at_now = 0;
    while steps < 500 && r.server.path_validated(conn) == Some(false) {
        steps += 1;
        let next = r.server.poll_timeout().unwrap().as_micros();
        if next <= r.now {
            at_now += 1;
        }
        let by = next.saturating_sub(r.now);
        r.advance(by);
        tick_timers(&mut r);
        r.server_tx();
    }
    (steps, r.server.path_validated(conn) == Some(true), at_now)
}

/// Finding G: a capped path's endpoint deadline is no deadline at all: `poll_timeout` moves on, the
/// path timer fires, and `path_budget` counts each owed send once. Control: without the omission, the
/// same driver never advances.
#[test]
fn a_capped_path_does_not_spin_poll_timeout() {
    let (steps, fired, at_now) = capped_path_steps(ServerMutation::None);
    assert!(fired, "the validation timeout fires, in {steps} steps");
    assert!(steps < 40, "{steps} steps");
    assert_eq!(at_now, 0, "no step found poll_timeout at or before now");
    let (steps, fired, _) = capped_path_steps(ServerMutation::CappedPathDeadline);
    assert!(
        !fired && steps == 500,
        "the control must spin: {steps} steps, fired {fired}"
    );
    // The count is per owed deadline, not per poll.
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    let moved = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server(peer(9), &moved);
    r.advance(150_000);
    for _ in 0..50 {
        r.server_tx();
    }
    assert_eq!(r.drop_count(DropReasonV2::PathBudget), 1);
}

/// C13: a shared body is not copied. The store holds the buffer, and only the prefix and the chunk
/// that spans it lie in the ring. The body goes back to its one holder once it is released.
#[test]
fn a_shared_body_is_held_not_copied_and_released_on_acknowledgement() {
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 16 * 1024;
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let body = crate::link::SharedMessage::new(&[3u8; 3_000]);
    let prefix = [7u8; 40];
    assert_eq!(body.holders_for_test(), 1);
    r.server.send_shared(conn, &prefix, &body).unwrap();
    assert_eq!(body.holders_for_test(), 2, "queued: the store holds it");
    let ring = r.server.core_for_test(conn).unwrap().ring_span_for_test();
    // Prefix and one chunk, with its header, and a 1-byte record per body chunk (3 chunks in all).
    assert!(ring <= 40 + 1159 + 2 + 3, "{ring} ring bytes");
    // Queueing charges prefix + body + 1, as any message: a second one does not fit a tight queue.
    for _ in 0..200 {
        r.advance(10_000);
        for (_, d) in r.server_tx() {
            let mut buf = d.clone();
            c.handle_datagram(r.t(), RecvMetaV2::new(server_addr()), &mut buf)
                .unwrap();
            while c.poll_delivery().is_some() {}
        }
        while let Some(d) = r.client_tx(&mut c) {
            r.to_server(peer(1), &d);
        }
    }
    assert_eq!(body.holders_for_test(), 1, "released: the store let it go");
    assert_eq!(
        r.server.core_for_test(conn).unwrap().ring_span_for_test(),
        0
    );
}

/// Chunked over the concatenation, whatever the split: every chunk boundary, on both sides.
#[test]
fn a_shared_send_is_byte_identical_at_every_split() {
    let wire = |prefix: usize, body: usize, shared: bool| -> Vec<Vec<u8>> {
        let mut r = rig();
        let mut cfg = config_default();
        cfg.max_server_to_client = 8192;
        r.server.admission().config.set(Some(cfg));
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        r.server_tx();
        let p: Vec<u8> = (0..prefix).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..body).map(|i| (i * 7) as u8).collect();
        if shared {
            r.server
                .send_shared(conn, &p, &crate::link::SharedMessage::new(&b))
                .unwrap();
        } else {
            let mut whole = p.clone();
            whole.extend_from_slice(&b);
            r.server.send(conn, Reliability::Reliable, &whole).unwrap();
        }
        r.advance(5_000);
        r.server_tx().into_iter().map(|(_, d)| d).collect()
    };
    let sizes = [0, 1, 1158, 1159, 1160, 2318, 2319];
    let mut swept = 0;
    for prefix in sizes {
        for body in sizes {
            assert_eq!(
                wire(prefix, body, true),
                wire(prefix, body, false),
                "{prefix} + {body}"
            );
            swept += 1;
        }
    }
    assert_eq!(swept, 49);
}

/// M2-E16: each model reason's wire code on each role, the wrong-role refusal, and `TooSlow`'s retry
/// from the admission seam.
#[test]
fn model_closes_map_into_each_roles_send_enum() {
    use crate::link::{MessageLink, ModelClose};
    let server_cases = [
        (
            ModelClose::TooSlow,
            CloseReason::TooSlow {
                retry_after_ms: 777,
            },
        ),
        (ModelClose::ResyncTimeout, CloseReason::ResyncTimeout),
        (ModelClose::Nondeterminism, CloseReason::Nondeterminism),
        (ModelClose::SimCulprit, CloseReason::SimCulprit),
        (
            ModelClose::ResyncEpochExhausted,
            CloseReason::Exhausted(ExhaustedWhich::ResyncEpoch),
        ),
        (
            ModelClose::TickWindow,
            CloseReason::Exhausted(ExhaustedWhich::TickWindow),
        ),
    ];
    for (reason, want) in server_cases {
        let mut r = rig();
        r.server.admission().retry.set(777);
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        r.server_tx();
        MessageLink::close(&mut r.server, conn, reason).unwrap();
        assert_eq!(
            server_closed(&mut r),
            Some(CloseReasonV2::Wire(want)),
            "{reason:?}"
        );
        // On the wire, as the peer reads it.
        let copies = r.server_tx();
        assert_eq!(copies.len(), 3, "{reason:?}");
        r.to_client(&mut c, &copies[0].1);
        assert_eq!(
            client_closed(&mut c),
            Some(CloseReasonV2::Wire(want)),
            "{reason:?}"
        );
    }
    for (reason, want) in [
        (ModelClose::Incompatible, CloseReason::Incompatible),
        (ModelClose::Stalled, CloseReason::Stalled),
    ] {
        let mut r = rig();
        let mut c = r.client(1, 1);
        r.connect(&mut c, peer(1));
        MessageLink::close(&mut c, (), reason).unwrap();
        assert_eq!(
            client_closed(&mut c),
            Some(CloseReasonV2::Wire(want)),
            "{reason:?}"
        );
        let copy = r.client_tx(&mut c).unwrap();
        r.to_server(peer(1), &copy);
        assert_eq!(
            server_closed(&mut r),
            Some(CloseReasonV2::Wire(want)),
            "{reason:?}"
        );
    }
    // The other role's reasons are refused, typed, and change nothing.
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    let mut refused = 0;
    for reason in [ModelClose::Incompatible, ModelClose::Stalled] {
        assert_eq!(
            MessageLink::close(&mut r.server, conn, reason),
            Err(crate::conn::SendError::WrongRole)
        );
        refused += 1;
    }
    for (reason, _) in server_cases {
        assert_eq!(
            MessageLink::close(&mut c, (), reason),
            Err(crate::conn::SendError::WrongRole),
            "{reason:?}"
        );
        refused += 1;
    }
    assert_eq!(refused, 8);
    assert_eq!(r.server.connections().count(), 1);
    assert_eq!(c.phase(), ClientPhaseV2::Connected);
    // A closed handle is typed on the seam too.
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    assert_eq!(
        MessageLink::close(&mut r.server, conn, ModelClose::TooSlow),
        Err(crate::conn::SendError::UnknownConnection)
    );
}

fn two_connections() -> (Rig, ClientV2, ClientV2, ConnId, ConnId) {
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 8192;
    r.server.admission().config.set(Some(cfg));
    let mut a = r.client(1, 1);
    let ca = r.connect(&mut a, peer(1));
    let mut b = r.client(1, 2);
    let cb = r.connect(&mut b, peer(2));
    r.server_tx();
    (r, a, b, ca, cb)
}

fn one_destination(r: &mut Rig) -> Option<Addr> {
    let mut out = vec![0u8; 1200];
    let mut b = SendBudget::UNLIMITED;
    let t = r.t();
    r.server
        .poll_transmit(t, &mut b, &mut r.entropy, &mut out)
        .unwrap()
        .map(|tx| tx.destination)
}

/// K: `poll_transmit`'s walk is a round robin: two backlogs alternate.
#[test]
fn the_round_robin_alternates_between_two_backlogs() {
    let (mut r, _a, _b, ca, cb) = two_connections();
    r.server
        .send(ca, Reliability::Reliable, &[1u8; 3000])
        .unwrap();
    r.server
        .send(cb, Reliability::Reliable, &[2u8; 3000])
        .unwrap();
    r.advance(5_000);
    let mut order = Vec::new();
    while let Some(d) = one_destination(&mut r) {
        order.push(d);
    }
    assert!(order.len() >= 4, "{order:?}");
    assert_eq!(
        &order[..4],
        &[peer(1), peer(2), peer(1), peer(2)],
        "{order:?}"
    );
}

/// K: an idle first connection does not hide the second.
#[test]
fn an_idle_first_connection_does_not_hide_the_second() {
    let (mut r, _a, _b, _ca, cb) = two_connections();
    r.server
        .send(cb, Reliability::Reliable, &[2u8; 100])
        .unwrap();
    r.advance(5_000);
    assert_eq!(one_destination(&mut r), Some(peer(2)));
}

/// K: `handle_timeout`'s walk reaches every connection.
#[test]
fn handle_timeout_reaches_every_connection() {
    let (mut r, _a, _b, _ca, _cb) = two_connections();
    r.advance(5_000_001);
    tick_timers(&mut r);
    assert_eq!(r.server.connections().count(), 0);
}

/// T1: every hook is asked about the token's own allocation, simulation and identity.
#[test]
fn the_admission_hooks_see_the_tokens_values() {
    use crate::link::{MessageLink, ModelClose};
    let mut r = rig();
    let (_c, resp) = response_of(&mut r, 9, 5, peer(1));
    let ad = r.server.admission();
    assert_eq!(ad.seen_request.get(), Some((alloc_id(9), SIM, player(5))));
    assert_eq!(ad.seen_config.get(), Some(alloc_id(9)));
    ad.seen_config.set(None);
    r.to_server(peer(1), &resp);
    let ad = r.server.admission();
    assert_eq!(ad.seen_response.get(), Some((alloc_id(9), player(5))));
    assert_eq!(ad.seen_config.get(), Some(alloc_id(9)));
    let conn = r.server.connections().next().unwrap();
    MessageLink::close(&mut r.server, conn, ModelClose::TooSlow).unwrap();
    assert_eq!(
        r.server.admission().seen_retry.get(),
        Some((alloc_id(9), player(5)))
    );
}

/// Done (7), finding E, the faithful trace: an identity closed `too_slow` presents a ChallengeResponse
/// for a second token's blob it obtained before the close. It is dropped `refused_since` until its
/// backoff ends; the same response then connects, which needs a blob that outlives the backoff.
/// The connection's own token never gets as far: `token_consumed`.
#[test]
fn done7_a_too_slow_identitys_earlier_blob_waits_for_its_backoff() {
    let mut p = open_policy();
    p.blob_lifetime_ms = 10_000;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let (_c1, first) = response_of(&mut r, 1, 1, peer(1));
    assert_eq!(r.to_server(peer(1), &first).0, DispositionV2::Accept);
    let conn = r.server.connections().next().unwrap();
    let (_c2, second) = response_of(&mut r, 1, 1, peer(1));
    r.server
        .disconnect(
            conn,
            ServerClose::TooSlow {
                retry_after_ms: 5000,
            },
        )
        .unwrap();
    assert_eq!(r.server.connections().count(), 0);
    r.server
        .admission()
        .response
        .set(AdmitResponse::RefusedSince);
    assert_eq!(r.to_server(peer(1), &second).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::RefusedSince), 1);
    assert_eq!(r.to_server(peer(1), &first).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::TokenConsumed), 1);
    r.advance(5_000_001);
    r.server.admission().response.set(AdmitResponse::Admit);
    assert_eq!(
        r.to_server(peer(1), &second).0,
        DispositionV2::Accept,
        "the control"
    );
    assert_eq!(r.to_server(peer(1), &first).0, DispositionV2::Ignore);
    assert_eq!(r.drop_count(DropReasonV2::TokenConsumed), 2);
}

/// Done (10), T3: "on time": each ended key goes at its second, not just eventually.
#[test]
fn done10_an_idle_core_erases_each_epoch_key_on_time() {
    let mut r = rig();
    let mut seen = Vec::new();
    for s in 1..=1236u64 {
        r.advance(1_000_000);
        tick_timers(&mut r);
        if [635, 636, 1235, 1236].contains(&s) {
            seen.push((s, r.server.epoch_keys().len()));
        }
    }
    assert_eq!(seen, vec![(635, 2), (636, 1), (1235, 1), (1236, 0)]);
}

fn flip_offsets(len: usize) -> Vec<usize> {
    (0..len)
        .filter(|o| *o < 260 || o % 97 == 0 || *o + 40 > len)
        .collect()
}

/// T7, T8's wider form: a flipped byte in each of the three handshake messages, at two masks, never
/// connects: every offset of the response, and the 1,200 B messages sampled. Every flip of a request
/// field that reaches the client dies at the echo: no `th` input has a passing echo under suite 2.
#[test]
fn t8_a_flip_in_each_handshake_message_never_connects() {
    let (mut requests, mut challenges, mut responses) = (0, 0, 0);
    for mask in [0x01u8, 0x80] {
        for off in flip_offsets(1200) {
            let mut r = rig();
            let mut c = r.client(1, 1);
            let mut cr = r.client_tx(&mut c).unwrap();
            cr[off] ^= mask;
            let (_, reply) = r.to_server(peer(1), &cr);
            if let Some(ch) = reply {
                r.to_client(&mut c, &ch);
                assert_ne!(c.phase(), ClientPhaseV2::Connected, "request offset {off}");
                assert_eq!(c.phase(), ClientPhaseV2::Requesting, "request offset {off}");
            }
            assert_eq!(r.server.connections().count(), 0, "request offset {off}");
            requests += 1;
        }
        for off in flip_offsets(1200) {
            let mut r = rig();
            let mut c = r.client(1, 1);
            let cr = r.client_tx(&mut c).unwrap();
            let (_, ch) = r.to_server(peer(1), &cr);
            let mut ch = ch.unwrap();
            ch[off] ^= mask;
            assert_ne!(
                r.to_client(&mut c, &ch),
                DispositionV2::Accept,
                "challenge offset {off}"
            );
            challenges += 1;
        }
        let len = {
            let mut r = rig();
            response_of(&mut r, 1, 1, peer(1)).1.len()
        };
        for off in 0..len {
            let mut r = rig();
            let (_c, resp) = response_of(&mut r, 1, 1, peer(1));
            let mut bad = resp.clone();
            bad[off] ^= mask;
            assert_ne!(
                r.to_server(peer(1), &bad).0,
                DispositionV2::Accept,
                "response offset {off}"
            );
            assert_eq!(r.server.connections().count(), 0, "response offset {off}");
            assert_eq!(
                r.to_server(peer(1), &resp).0,
                DispositionV2::Accept,
                "control {off}"
            );
            responses += 1;
        }
    }
    std::eprintln!("flips: requests {requests}, challenges {challenges}, responses {responses}");
    assert!(requests >= 600 && challenges >= 600 && responses >= 400);
}

/// T7: path frames: each FATAL names `path`, and draws no answer but the 3 small Disconnect copies.
#[test]
fn done2_path_frame_faults_name_their_cause_and_draw_no_answer() {
    let path = Some(CloseReasonV2::Wire(CloseReason::ProtocolViolation(
        FatalCause::Path,
    )));
    let mut small_response = vec![0u8; 15];
    small_response[6] = 6;
    for plain in [padded(5, [1; 8]), small_response] {
        let mut r = rig();
        let mut c = r.client(1, 1);
        r.connect(&mut c, peer(1));
        r.server_tx();
        let raw = c.seal_raw_for_test(r.t(), 0, 30, &plain);
        assert_eq!(r.to_server(peer(1), &raw).0, DispositionV2::Fatal);
        assert_eq!(server_closed(&mut r), path);
        let tx = r.server_tx();
        assert_eq!(tx.len(), 3);
        assert!(
            tx.iter().all(|(_, d)| d.len() < 40),
            "no answer but the copies"
        );
    }
    let mut short = padded(5, [1; 8]);
    short.pop();
    for plain in [padded(6, [1; 8]), short] {
        let mut r = rig();
        let mut c = r.client(1, 1);
        let conn = r.connect(&mut c, peer(1));
        while r.client_tx(&mut c).is_some() {}
        r.server.seal_raw_for_test(conn, r.t(), 30, &plain);
        let raw = r.server.take_raw_for_test();
        assert_eq!(r.to_client(&mut c, &raw), DispositionV2::Fatal);
        assert_eq!(client_closed(&mut c), path);
        let mut copies = 0;
        while let Some(d) = r.client_tx(&mut c) {
            assert!(d.len() < 40);
            copies += 1;
        }
        assert_eq!(copies, 3);
    }
}

/// A validated migration's local address, the newest packet's, is the one a later timeout restores.
#[test]
fn a_validated_path_keeps_the_newest_packets_local_address() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(second_local()), &first);
    let ch = r
        .server_tx()
        .into_iter()
        .find(|(_, d)| d.len() == 1200)
        .unwrap()
        .1;
    r.to_client(&mut c, &ch);
    let resp = r.client_tx(&mut c).unwrap();
    // A newer packet overtakes the response. Only the newest speaks for the local address (V1-7), so
    // validating records the connection's, not where the older response arrived.
    let newer = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(server_addr()), &newer);
    r.advance(1_000_000);
    r.to_server_meta(RecvMetaV2::new(peer(9)).with_local(second_local()), &resp);
    assert_eq!(r.server.path_validated(conn), Some(true));
    r.advance(1_000_000);
    let away = c.seal_raw_for_test(r.t(), 0, 40, &ping_plain());
    r.to_server_meta(RecvMetaV2::new(peer(8)).with_local(server_addr()), &away);

    assert_eq!(r.server.path(conn), Some(peer(8)));
    r.advance(3_000_000);
    tick_timers(&mut r);
    assert_eq!(ka_tx(&mut r), (peer(9), Some(server_addr())));
}

/// M2-E15's other half: a drained budget survives the housekeeping, or a reconnect would refill it.
#[test]
fn a_drained_budget_or_bucket_is_not_reclaimed() {
    let mut p = LocalPolicyV2::default();
    p.allocation_handshake = BucketRate {
        per_second: NonZeroU32::new(1).unwrap(),
        depth: NonZeroU32::new(64).unwrap(),
    };
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut cfg = config_default();
    cfg.max_server_to_client = 64 * 1024;
    cfg.reliable_rate = ReliableRate::new(
        NonZeroU32::new(100).unwrap(),
        NonZeroU32::new(2000).unwrap(),
    );
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    for i in 0..5u8 {
        let mut other = r.client(1, 10 + i);
        let cr = r.client_tx(&mut other).unwrap();
        r.to_server(peer(1), &cr);
    }
    r.server
        .send(conn, Reliability::Reliable, &[9; 3000])
        .unwrap();
    r.advance(5_000);
    r.server_tx();
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    r.server_tx();
    while r.server.poll_event().is_some() {}
    assert_eq!(r.server.reclaim_counts_for_test(), (1, 1));
    r.advance(1_500_000);
    tick_timers(&mut r);
    assert_eq!(
        r.server.reclaim_counts_for_test(),
        (1, 1),
        "neither is full"
    );
    r.advance(120_000_000);
    tick_timers(&mut r);
    assert_eq!(r.server.reclaim_counts_for_test(), (0, 0), "the control");
}

/// `poll_timeout` names the validation timeout on a capped path: a driver that sleeps until it wakes
/// on time, not at the next housekeeping.
#[test]
fn poll_timeout_names_the_path_validation_timeout() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    r.advance(100_000);
    let moved = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    let started = r.t();
    r.to_server(peer(9), &moved);
    r.server_tx();
    let deadline = started.checked_add_micros(3_000_000).unwrap();
    r.advance(2_500_000);
    tick_timers(&mut r);
    r.server_tx();
    assert_eq!(r.server.poll_timeout(), Some(deadline));
    assert_eq!(r.server.path_validated(conn), Some(false));
}

/// `poll_timeout` names the challenge's retry: following it alone resends on time.
#[test]
fn poll_timeout_names_the_path_challenge_retry() {
    // Off every other timer's grid.
    let mut p = LocalPolicyV2::default();
    p.path_retry_ms = 437;
    let mut r = rig_with(p, KeyUpdateThreshold::PROTOCOL);
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    r.advance(100_000);
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &first);
    let sent = r.t();
    assert!(r.server_tx().iter().any(|(_, d)| d.len() == 1200));
    let due = sent.checked_add_micros(437_000).unwrap();
    for _ in 0..200 {
        let at = r.server.poll_timeout().unwrap();
        assert!(at <= due, "the driver sleeps past the retry: {at:?}");
        if at == due {
            return;
        }
        r.advance(at.micros_since(r.t()).unwrap().max(1));
        tick_timers(&mut r);
        assert!(r.server_tx().iter().all(|(_, d)| d.len() != 1200));
    }
    panic!("the retry never came up");
}

/// C13's admission: a shared body is charged to the queue bound though it never enters the ring.
#[test]
fn a_shared_send_is_charged_to_the_queue_bound() {
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 16 * 1024;
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let bound = crate::reliable::v2::ConfigV2::per_model(crate::wire::v2::Role::Server, 16 * 1024)
        .unwrap()
        .base()
        .reliable_queue_bytes();
    let body = crate::link::SharedMessage::new(&[3u8; 3_000]);
    let prefix = [7u8; 40];
    let mut queued = 0u32;
    let refusal = loop {
        match r.server.send_shared(conn, &prefix, &body) {
            Ok(_) => queued += 1,
            Err(e) => break e,
        }
        assert!(queued < 10_000);
    };
    assert_eq!(refusal, crate::conn::SendError::Backpressure);
    assert_eq!(queued, bound / 3041, "each charged its 3,040 B and one");
}

/// A driver that only ever sleeps until `poll_timeout` (DST's virtual time): each wake runs the timers
/// and drains the transmit queue. A wake that leaves `poll_timeout` at or before now is a spin, and
/// a `poll_timeout` that names a time `handle_timeout` does nothing at never ends.
fn drive_client(
    r: &mut Rig,
    c: &mut ClientV2,
    mut done: impl FnMut(&mut Rig, &mut ClientV2, &[Vec<u8>]) -> bool,
) {
    for step in 0..5_000 {
        let Some(at) = c.poll_timeout() else {
            panic!("no timeout, and not done, at step {step}");
        };
        r.advance(at.as_micros().saturating_sub(r.now));
        c.handle_timeout(r.t()).unwrap();
        let mut sent = Vec::new();
        while let Some(d) = r.client_tx(c) {
            sent.push(d);
        }
        if done(r, c, &sent) {
            return;
        }
        if let Some(next) = c.poll_timeout() {
            assert!(
                next > r.t(),
                "the client spins at step {step}, {:?}",
                c.phase()
            );
        }
    }
    panic!("the driver never got there: {:?}", c.phase());
}

fn drive_server(r: &mut Rig, mut done: impl FnMut(&mut Rig, &[(Addr, Vec<u8>)]) -> bool) {
    for step in 0..5_000 {
        let Some(at) = r.server.poll_timeout() else {
            panic!("no timeout, and not done, at step {step}");
        };
        r.advance(at.as_micros().saturating_sub(r.now));
        tick_timers(r);
        let sent = r.server_tx();
        if done(r, &sent) {
            return;
        }
        if let Some(next) = r.server.poll_timeout() {
            assert!(next > r.t(), "the server spins at step {step}");
        }
    }
    panic!("the driver never got there");
}

/// A client that has its Challenge and has not sent its response.
fn responding(r: &mut Rig) -> ClientV2 {
    let mut c = r.client(1, 1);
    let cr = r.client_tx(&mut c).unwrap();
    let ch = r.to_server(peer(1), &cr).1.unwrap();
    r.to_client(&mut c, &ch);
    assert_eq!(c.phase(), ClientPhaseV2::Responding);
    c
}

/// Client arm: Idle and Closed have no timer.
#[test]
fn client_arm_idle_and_closed_have_no_timer() {
    let mut r = rig();
    let entry = r.token(1, 1);
    let cfg = ClientConfigV2 {
        protocol_id: PID,
        expires_at: (r.unix / 1000 + 20) as u32,
        server: server_addr(),
        max_server_to_client: 4096,
        inactivity: InactivityTimeout::MIN,
        flush: flush(),
        policy: ClientPolicyV2::default(),
        max_datagram: 1200,
        key_update: r.threshold,
    };
    let idle = ClientV2::new(cfg, entry, r.t()).unwrap();
    assert_eq!(idle.phase(), ClientPhaseV2::Idle);
    assert_eq!(idle.poll_timeout(), None);
    let mut c = r.client(1, 2);
    drive_client(&mut r, &mut c, |_, c, _| c.phase() == ClientPhaseV2::Closed);
    assert_eq!(c.poll_timeout(), None);
}

/// Client arm: Requesting resends on its 100 ms timer, then gives up past the handshake timeout.
#[test]
fn client_arm_requesting_resends_and_gives_up() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.client_tx(&mut c).unwrap();
    let start = r.now;
    let mut wakes = 0u64;
    drive_client(&mut r, &mut c, |r, c, sent| {
        wakes += 1;
        if c.phase() == ClientPhaseV2::Closed {
            return true;
        }
        assert_eq!(sent.len(), 1, "wake {wakes} sends");
        assert_eq!(r.now, start + wakes * 100_000);
        false
    });
    assert_eq!(
        wakes, 51,
        "50 resends by 5,000 ms, then the wake the timer needs"
    );
    assert_eq!(client_closed(&mut c), Some(CloseReasonV2::HandshakeTimeout));
    assert_eq!(r.now, start + 5_000_001, "the wake the timer needs");
}

/// Client arm: Responding owes its response at once, then resends, then gives up.
#[test]
fn client_arm_responding_owes_resends_and_gives_up() {
    let mut r = rig();
    let mut c = responding(&mut r);
    let start = r.now;
    assert_eq!(c.poll_timeout(), Some(r.t()), "owed");
    let mut wakes = 0u64;
    drive_client(&mut r, &mut c, |r, c, sent| {
        if c.phase() == ClientPhaseV2::Closed {
            return true;
        }
        assert_eq!(sent.len(), 1, "wake {wakes} sends");
        assert_eq!(r.now, start + wakes * 100_000);
        wakes += 1;
        false
    });
    assert_eq!(client_closed(&mut c), Some(CloseReasonV2::HandshakeTimeout));
    assert_eq!(r.now, start + 5_000_001);
}

/// Client arm: a close owes its copies at once, then nothing.
#[test]
fn client_arm_pending_close_goes_at_once() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    while r.client_tx(&mut c).is_some() {}
    c.disconnect(ClientClose::Closed).unwrap();
    assert_eq!(c.poll_timeout(), Some(r.t()));
    let mut copies = 0;
    drive_client(&mut r, &mut c, |_, _, sent| {
        copies += sent.len();
        true
    });
    assert_eq!(copies, 3);
    assert_eq!(c.poll_timeout(), None);
}

/// Client arm: Connected owes a path response at once.
#[test]
fn client_arm_connected_owes_a_path_response_at_once() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    while r.client_tx(&mut c).is_some() {}
    r.server
        .seal_raw_for_test(conn, r.t(), 30, &padded(5, [1; 8]));
    let raw = r.server.take_raw_for_test();
    r.to_client(&mut c, &raw);
    assert_eq!(c.poll_timeout(), Some(r.t()));
    let mut sent_len = 0;
    drive_client(&mut r, &mut c, |_, _, sent| {
        sent_len = sent.len();
        true
    });
    assert!(sent_len >= 1);
}

/// Client arm: Connected keeps its endpoint's deadlines, then closes past the inactivity timeout.
#[test]
fn client_arm_connected_keeps_alive_then_closes_inactive() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    let heard = r.now;
    let mut keepalives = 0;
    drive_client(&mut r, &mut c, |_, c, sent| {
        keepalives += sent.len();
        c.phase() == ClientPhaseV2::Closed
    });
    assert!(keepalives > 3, "{keepalives}");
    assert_eq!(
        r.now,
        heard + InactivityTimeout::MIN.as_micros() + 1,
        "on its own timer, not at the next keepalive"
    );
    assert_eq!(
        client_closed(&mut c),
        Some(CloseReasonV2::Wire(CloseReason::Inactivity))
    );
}

/// Server arm: the housekeeping alone erases an idle core's epoch keys.
#[test]
fn server_arm_housekeeping_runs_with_no_connection() {
    let mut r = rig();
    assert!(!r.server.epoch_keys().is_empty());
    drive_server(&mut r, |r, _| r.server.epoch_keys().is_empty());
}

/// Server arm: an endpoint deadline sends what was queued and its keepalives.
#[test]
fn server_arm_endpoint_deadline_sends() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    r.server.send(conn, Reliability::Unreliable, b"x").unwrap();
    drive_server(&mut r, |_, sent| !sent.is_empty());
    let before = r.now;
    drive_server(&mut r, |_, sent| !sent.is_empty());
    assert!(r.now > before, "and a keepalive later");
}

/// Server arm: past the inactivity timeout it closes; the copies are owed at once.
#[test]
fn server_arm_inactivity_closes_and_the_copies_go() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    let mut copies = 0;
    drive_server(&mut r, |r, sent| {
        if r.server.connections().count() == 0 {
            copies = sent.len();
            return true;
        }
        false
    });
    assert_eq!(copies, 3);
    assert_eq!(
        server_closed(&mut r),
        Some(CloseReasonV2::Wire(CloseReason::Inactivity))
    );
}

/// Server arm: a capped path goes back on its validation timeout, on time.
#[test]
fn server_arm_path_validation_timeout_goes_back() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let moved = c.seal_raw_for_test(r.t(), 0, 30, &ping_plain());
    r.to_server(peer(9), &moved);
    let start = r.now;
    drive_server(&mut r, |r, _| r.server.path(conn) == Some(peer(1)));
    assert!(r.now <= start + 3_000_000, "{}", r.now - start);
}

/// Server arm: a covered path's challenge goes again on its retry.
#[test]
fn server_arm_path_challenge_retries() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    r.connect(&mut c, peer(1));
    r.server_tx();
    c.pad_next();
    let first = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &first);
    let start = r.now;
    assert!(r.server_tx().iter().any(|(_, d)| d.len() == 1200));
    drive_server(&mut r, |_, sent| sent.iter().any(|(_, d)| d.len() == 1200));
    assert_eq!(r.now, start + 500_000);
}

/// Server arm: a disconnect's copies are owed at once.
#[test]
fn server_arm_pending_copies_go_at_once() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    r.server.disconnect(conn, ServerClose::Closed).unwrap();
    assert_eq!(r.server.poll_timeout(), Some(r.t()));
    let mut copies = 0;
    drive_server(&mut r, |_, sent| {
        copies = sent.len();
        true
    });
    assert_eq!(copies, 3);
}

/// S13's count is per owed deadline where the body limit holds something back too (V1-3), as where the
/// path is capped outright.
#[test]
fn a_body_held_path_counts_path_budget_once_per_owed_deadline() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    c.send(Reliability::Unreliable, &[1; 420]).unwrap();
    let moved = r.client_tx(&mut c).unwrap();
    r.to_server(peer(9), &moved);
    r.server
        .send(conn, Reliability::Reliable, &[5; 1100])
        .unwrap();
    r.advance(150_000);
    r.server_tx();
    let first = r.drop_count(DropReasonV2::PathBudget);
    assert!(first >= 1, "the body limit held it");
    for _ in 0..50 {
        r.server_tx();
    }
    assert_eq!(
        r.drop_count(DropReasonV2::PathBudget),
        first,
        "per deadline, not per poll"
    );
}

/// C13: a shared message wholly in the ring holds no entry, so it pins no body (V2-4): an arena State
/// fits one boundary chunk.
#[test]
fn a_shared_send_with_no_external_chunk_pins_nothing() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let body = crate::link::SharedMessage::new(&[3u8; 697]);
    r.server.send_shared(conn, &[7u8; 92], &body).unwrap();
    assert_eq!(body.holders_for_test(), 1, "the ring holds all of it");
    // Past the last chunk's end nothing is external either: an empty message, a prefix of whole chunks.
    let empty = crate::link::SharedMessage::new(&[]);
    r.server.send_shared(conn, &[], &empty).unwrap();
    r.server.send_shared(conn, &[7u8; 1159], &empty).unwrap();
    assert_eq!(
        empty.holders_for_test(),
        1,
        "nothing external, nothing held"
    );

    // A body with a chunk wholly inside it is held: the control.
    let big = crate::link::SharedMessage::new(&[3u8; 1200]);
    let mut cfg = config_default();
    cfg.max_server_to_client = 16 * 1024;
    r.server.admission().config.set(Some(cfg));
    let mut c2 = r.client(1, 2);
    let conn2 = r.connect(&mut c2, peer(2));
    r.server.send_shared(conn2, &[], &big).unwrap();
    assert_eq!(big.holders_for_test(), 2);
}

/// V2-5: the entries the store holds are capped and counted: the smallest messages that need one get a
/// typed refusal at the cap, not a deque that grows outside every figure.
#[test]
fn shared_entries_stop_at_their_cap_with_backpressure() {
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 64 * 1024;
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let body = crate::link::SharedMessage::new(&[3u8]);
    let mut queued = 0;
    let refusal = loop {
        match r.server.send_shared(conn, &[], &body) {
            Ok(_) => queued += 1,
            Err(e) => break e,
        }
        assert!(queued < 100_000);
    };
    assert_eq!(refusal, crate::conn::SendError::Backpressure);
    assert_eq!(queued, 64, "SHARED_ENTRY_CAP");
    // A message that needs no entry still goes: only the entries are full.
    let small = crate::link::SharedMessage::new(&[3u8; 10]);
    r.server.send_shared(conn, &[7], &small).unwrap();
}

struct XorShift(u64);
impl XorShift {
    fn n(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Wire, delivered, results, bodies still held, ring span.
type DifferentialRun = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<bool>, usize, u64);

fn shared_differential_run(seed: u64, max: u32, shared_mode: u8, tiny: bool) -> DifferentialRun {
    let mut r = rig_seeded(seed, open_policy(), KeyUpdateThreshold::PROTOCOL);
    let mut cfg = config_default();
    cfg.max_server_to_client = max;
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let mut x = XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut wire = Vec::new();
    let mut delivered = Vec::new();
    let mut results = Vec::new();
    let mut bodies: Vec<crate::link::SharedMessage> = Vec::new();
    let mut counter = 0u32;
    for step in 0..1500u32 {
        let k = x.n();
        let sends = if tiny && step < 3 {
            1200
        } else {
            (k % 3) as u32
        };
        for _ in 0..sends {
            let k2 = x.n();
            let (pl, bl) = if tiny && step < 3 {
                // Small enough that no message needs an entry: the cap has its own test.
                let pl = (k2 % 2) as usize;
                (pl, if pl == 0 { 0 } else { ((k2 >> 8) % 2) as usize })
            } else {
                match k2 % 5 {
                    0 => ((k2 >> 8) as usize % 8, (k2 >> 20) as usize % 40),
                    1 => (1157 + (k2 >> 8) as usize % 4, (k2 >> 20) as usize % 2400),
                    2 => (0, (k2 >> 20) as usize % 3000),
                    3 => ((k2 >> 8) as usize % 2400, 1 + (k2 >> 20) as usize % 1200),
                    _ => (92, 697),
                }
            };
            counter += 1;
            let p: Vec<u8> = (0..pl).map(|i| (i as u32 ^ counter) as u8).collect();
            let b: Vec<u8> = (0..bl).map(|i| ((i as u32 * 7) ^ counter) as u8).collect();
            let use_shared = match shared_mode {
                0 => false,
                1 => true,
                _ => k2 & (1 << 40) != 0,
            };
            let res = if use_shared {
                let s = crate::link::SharedMessage::new(&b);
                let out = r.server.send_shared(conn, &p, &s);
                if out.is_ok() {
                    bodies.push(s);
                }
                out
            } else {
                let mut whole = p.clone();
                whole.extend_from_slice(&b);
                r.server.send(conn, Reliability::Reliable, &whole)
            };
            results.push(res.is_ok());
        }
        r.advance(5_000 + (k >> 32) % 20_000);
        for (_, d) in r.server_tx() {
            wire.push(d.clone());
            if x.n() % 100 < 25 {
                continue;
            }
            let mut buf = d.clone();
            if c.handle_datagram(r.t(), RecvMetaV2::new(server_addr()), &mut buf)
                .is_err()
            {
                continue;
            }
            while let Some((_k, m)) = c.poll_delivery() {
                delivered.push(m.to_vec());
            }
        }
        while let Some(d) = r.client_tx(&mut c) {
            if x.n() % 100 < 10 {
                continue;
            }
            r.to_server(peer(1), &d);
        }
    }
    // Quiesce with no loss.
    for _ in 0..1500 {
        r.advance(20_000);
        for (_, d) in r.server_tx() {
            wire.push(d.clone());
            let mut buf = d.clone();
            let _ = c.handle_datagram(r.t(), RecvMetaV2::new(server_addr()), &mut buf);
            while let Some((_k, m)) = c.poll_delivery() {
                delivered.push(m.to_vec());
            }
        }
        while let Some(d) = r.client_tx(&mut c) {
            r.to_server(peer(1), &d);
        }
    }
    let held = bodies.iter().filter(|b| b.holders_for_test() != 1).count();
    let span = r.server.core_for_test(conn).unwrap().ring_span_for_test();
    (wire, delivered, results, held, span)
}

/// C13: a shared send is an ordinary send on the wire. Unshared, shared and mixed runs of one seed, under
/// loss, agree on every refusal, every datagram and every delivery, and release every body (V2-1).
#[test]
fn a_shared_store_is_byte_identical_to_an_unshared_one_under_loss() {
    let mut swept = 0;
    let (mut wires, mut msgs, mut refused) = (0usize, 0usize, 0usize);
    for seed in 1..=4u64 {
        for (max, tiny) in [
            (4096u32, false),
            (8192, true),
            (64_000, false),
            (5000, true),
        ] {
            let a = shared_differential_run(seed, max, 0, tiny);
            for mode in [1u8, 2] {
                let b = shared_differential_run(seed, max, mode, tiny);
                assert_eq!(a.2, b.2, "results seed {seed} max {max} mode {mode}");
                assert_eq!(
                    a.0.len(),
                    b.0.len(),
                    "wire count seed {seed} max {max} mode {mode}"
                );
                assert!(a.0 == b.0, "wire bytes seed {seed} max {max} mode {mode}");
                assert!(a.1 == b.1, "delivered seed {seed} max {max} mode {mode}");
                assert_eq!(
                    b.3, 0,
                    "bodies still held seed {seed} max {max} mode {mode}"
                );
                assert_eq!(b.4, 0, "ring span");
                swept += 1;
                wires += b.0.len();
                msgs += b.1.len();
                refused += b.2.iter().filter(|o| !**o).count();
            }
        }
    }
    std::eprintln!(
        "differential: runs={swept} datagrams={wires} delivered={msgs} refused={refused}"
    );
    assert_eq!(swept, 32);
    assert!(
        msgs > 1000 && refused > 0,
        "delivered {msgs}, refused {refused}"
    );
}

/// C13: a shared message over the maximum is `TooLarge`, as an unshared one is.
#[test]
fn a_shared_send_over_the_maximum_is_too_large() {
    let mut r = rig();
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    let max = usize::try_from(config_default().max_server_to_client).unwrap();
    let body = crate::link::SharedMessage::new(&vec![3u8; max]);
    assert_eq!(
        r.server.send_shared(conn, b"p", &body),
        Err(crate::conn::SendError::TooLarge)
    );
    let fits = crate::link::SharedMessage::new(&vec![3u8; max - 1]);
    r.server.send_shared(conn, b"p", &fits).unwrap();
}

/// M2-E16 and C13 through the seam itself: both v2 roles forward a shared send, byte for byte, and hold
/// the body rather than copy it (V2-2).
#[test]
fn v2_message_link_forwards_a_shared_send_without_a_copy() {
    use crate::link::{MessageLink, SharedMessage};
    let mut r = rig();
    let mut cfg = config_default();
    cfg.max_server_to_client = 16 * 1024;
    r.server.admission().config.set(Some(cfg));
    let mut c = r.client(1, 1);
    let conn = r.connect(&mut c, peer(1));
    r.server_tx();
    while r.client_tx(&mut c).is_some() {}

    let body = SharedMessage::new(&[3u8; 2_000]);
    MessageLink::send_shared(&mut r.server, conn, b"srv", &body).unwrap();
    assert_eq!(body.holders_for_test(), 2, "the server's store holds it");
    let up = SharedMessage::new(&[4u8; 40]);
    MessageLink::send_shared(&mut c, (), b"", &up).unwrap();
    assert_eq!(up.holders_for_test(), 2, "the client's store holds it");

    r.advance(10_000);
    let whole = up.bytes().to_vec();
    let mut at_server = Vec::new();
    while let Some(d) = r.client_tx(&mut c) {
        let (t, u) = (r.t(), r.u());
        let mut buf = d.clone();
        let mut reply = vec![0u8; 1200];
        r.server
            .handle_datagram(
                t,
                u,
                RecvMetaV2::new(peer(1)),
                &mut buf,
                &mut r.entropy,
                &mut reply,
            )
            .unwrap();
        while let Some((_, _, m)) = r.server.poll_delivery() {
            at_server.push(m.to_vec());
        }
    }
    assert_eq!(at_server, [whole]);
    let mut whole = b"srv".to_vec();
    whole.extend_from_slice(body.bytes());
    let mut at_client = Vec::new();
    for (_, d) in r.server_tx() {
        let mut buf = d.clone();
        c.handle_datagram(r.t(), RecvMetaV2::new(server_addr()), &mut buf)
            .unwrap();
        while let Some((_, m)) = c.poll_delivery() {
            at_client.push(m.to_vec());
        }
    }
    assert_eq!(at_client, [whole]);
}
