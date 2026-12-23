//! Unit tests of the connection layer: the handshake's per-type check order (PROTOCOL
//! §Receive processing), the multi-token checks (C8 hs-(h)–(k), referenced by C9), the
//! token-time checks (hs-(m)–(o)), the entropy draw (hs-(l), C-E5), the closes C7 requires,
//! and C2's rule that an `Err` changes nothing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a failed expectation is the test failing"
)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use super::*;
use crate::reliable::DeliveryKind;
use crate::token::{ClientToken, IssueParams, issue};
use crate::types::PrefixKeyError;
use crate::wire::{self, COUNTER_LIMIT, Key, SealedType};
use crate::{ConnId, Disposition, Entropy, EntropyError, PrefixKey, SendBudget, Time, UnixMs};

const PID: u32 = 0x4d50_0001;
const PUBLIC: &[u8] = b"server.test:40000";
/// A Unix time on a whole second.
const UNIX0: u64 = 1_700_000_000_000;

/// A harness address: one byte, every byte its own host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Addr([u8; 1]);

impl PolicyAddr for Addr {
    fn key_bytes(&self) -> &[u8] {
        &self.0
    }

    fn prefix(&self, len: u8) -> Result<PrefixKey, PrefixKeyError> {
        PrefixKey::new(0, &self.0, len)
    }
}

const SERVER: Addr = Addr([0]);

/// A finite entropy stream (C2): a draw longer than what remains is refused whole.
struct Stream(Vec<u8>);

impl Entropy for Stream {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.0.len() {
            return Err(EntropyError::Refused);
        }
        out.copy_from_slice(&self.0[..out.len()]);
        self.0.drain(..out.len());
        Ok(())
    }
}

fn stream(seed: u64, len: usize) -> Stream {
    let mut x = seed;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        v.extend(z.to_le_bytes().into_iter().take(len - v.len()));
    }
    Stream(v)
}

fn unlimited() -> SendBudget {
    SendBudget::UNLIMITED
}

fn token_key() -> Key {
    Key::from_bytes([9; 32])
}

/// A token for `client_id`, issued at `unix_ms` (a whole second) for 30 s, plus copies of
/// its keys and nonce for the tests that seal as the client or the server.
fn token(client_id: u32, unix_ms: u64, seed: u64) -> (ClientToken, Key, Key) {
    let params = IssueParams {
        protocol_id: PID,
        client_id,
        expires_at: u32::try_from(unix_ms / 1000 + 30).unwrap(),
        address: PUBLIC,
        user_data: b"user",
    };
    let t = issue(
        &mut stream(seed, 76),
        &token_key(),
        &params,
        UnixMs::from_millis(unix_ms),
        30_000,
    )
    .unwrap();
    let (c2s, s2c) = (t.c2s_key().clone(), t.s2c_key().clone());
    (t, c2s, s2c)
}

fn connect_request(t: &ClientToken) -> Vec<u8> {
    let r = t.connect_request();
    let mut out = vec![0u8; r.encoded_len()];
    r.encode(&mut out).unwrap();
    out
}

fn sealed(kind: SealedType, counter: u64, key: &Key, plaintext: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; plaintext.len() + 25];
    out[9..9 + plaintext.len()].copy_from_slice(plaintext);
    let n = wire::seal_packet(kind, PID, counter, key, &mut out, plaintext.len()).unwrap();
    out.truncate(n);
    out
}

/// A Data plaintext with seq, ack 0 and ackBits 0, and the given body.
fn data(seq: u16, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p[..2].copy_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(body);
    p
}

fn counter_of(d: &[u8]) -> u64 {
    u64::from_le_bytes(d[1..9].try_into().unwrap())
}

fn server_with(policy: LocalPolicy) -> Server<Addr> {
    let mut cfg = ServerConfig::new(token_key(), PUBLIC, PID);
    cfg.policy = policy;
    Server::new(cfg, &mut stream(1, 16), Time::ZERO).unwrap()
}

fn client_with(t: ClientToken, policy: ClientPolicy, now: Time) -> Client<Addr> {
    let mut cfg = ClientConfig::new(t, SERVER);
    cfg.policy = policy;
    Client::new(cfg, now).unwrap()
}

/// A server and its clients, driven by hand.
struct Net {
    server: Server<Addr>,
    clients: Vec<(Addr, Client<Addr>, Stream)>,
    server_entropy: Stream,
    now: Time,
    unix: u64,
    /// Deliveries `pump` drained because a datagram met them pending (C7's `Undrained`):
    /// the server's, and each client's.
    drained_server: Vec<(ConnId, DeliveryKind, Vec<u8>)>,
    drained_clients: Vec<Vec<(DeliveryKind, Vec<u8>)>>,
}

impl Net {
    fn new(policy: LocalPolicy) -> Self {
        Self {
            server: server_with(policy),
            clients: Vec::new(),
            server_entropy: stream(2, 24 * 64),
            now: Time::ZERO,
            unix: UNIX0,
            drained_server: Vec::new(),
            drained_clients: Vec::new(),
        }
    }

    fn add(&mut self, addr: Addr, t: ClientToken, policy: ClientPolicy) -> usize {
        let seed = u64::from(addr.0[0]) + 100;
        self.clients
            .push((addr, client_with(t, policy, self.now), stream(seed, 8)));
        self.drained_clients.push(Vec::new());
        self.clients.len() - 1
    }

    fn send_to_server(&mut self, from: Addr, d: &[u8]) -> Result<Disposition, ConnError> {
        let mut buf = d.to_vec();
        self.server.handle_datagram(
            self.now,
            UnixMs::from_millis(self.unix),
            RecvMeta::new(from),
            &mut buf,
            &mut self.server_entropy,
        )
    }

    fn send_to_client(&mut self, i: usize, from: Addr, d: &[u8]) -> Result<Disposition, ConnError> {
        let mut buf = d.to_vec();
        let (_, c, e) = &mut self.clients[i];
        c.handle_datagram(self.now, RecvMeta::new(from), &mut buf, e)
    }

    fn drain_server(&mut self) -> Vec<(Addr, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 1200];
        while let Some(t) = self
            .server
            .poll_transmit(self.now, &mut unlimited(), &mut buf)
            .unwrap()
        {
            out.push((t.destination, buf[..t.len].to_vec()));
        }
        out
    }

    fn drain_client(&mut self, i: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 1200];
        while let Some(t) = self.clients[i]
            .1
            .poll_transmit(self.now, &mut unlimited(), &mut buf)
            .unwrap()
        {
            assert_eq!(t.destination, SERVER);
            out.push(buf[..t.len].to_vec());
        }
        out
    }

    /// Delivers everything both ways until both sides go quiet.
    fn pump(&mut self) {
        for _ in 0..64 {
            let mut moved = false;
            for i in 0..self.clients.len() {
                let addr = self.clients[i].0;
                for d in self.drain_client(i) {
                    moved = true;
                    if let Err(e) = self.send_to_server(addr, &d) {
                        assert_eq!(e, ConnError::Undrained);
                        while let Some((c, del)) = self.server.poll_delivery() {
                            self.drained_server
                                .push((c, del.kind(), del.bytes().to_vec()));
                        }
                        self.send_to_server(addr, &d).unwrap();
                    }
                }
            }
            for (to, d) in self.drain_server() {
                moved = true;
                let Some(i) = self.clients.iter().position(|c| c.0 == to) else {
                    continue;
                };
                if let Err(e) = self.send_to_client(i, SERVER, &d) {
                    assert_eq!(e, ConnError::Undrained);
                    while let Some(del) = self.clients[i].1.poll_delivery() {
                        self.drained_clients[i].push((del.kind(), del.bytes().to_vec()));
                    }
                    self.send_to_client(i, SERVER, &d).unwrap();
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the network never went quiet");
    }

    /// Advances both clocks and runs every timer.
    fn advance(&mut self, us: u64) {
        self.now = Time::from_micros(self.now.as_micros() + us);
        self.unix += us / 1000;
        self.server.handle_timeout(self.now).unwrap();
        for (_, c, _) in &mut self.clients {
            c.handle_timeout(self.now).unwrap();
        }
    }

    fn server_events(&mut self) -> Vec<ServerEvent> {
        core::iter::from_fn(|| self.server.poll_event()).collect()
    }

    fn client_events(&mut self, i: usize) -> Vec<ClientEvent> {
        core::iter::from_fn(|| self.clients[i].1.poll_event()).collect()
    }
}

fn the_conn(events: &[ServerEvent]) -> ConnId {
    events
        .iter()
        .find_map(|e| match e {
            ServerEvent::Connected { conn, .. } => Some(*conn),
            _ => None,
        })
        .expect("a Connected event")
}

#[test]
fn handshake_then_reliable_and_unreliable_data_both_ways() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(7, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let ev = net.server_events();
    assert_eq!(
        ev,
        vec![ServerEvent::Connected {
            conn: the_conn(&ev),
            client_id: 7,
            user_data: b"user".to_vec()
        }]
    );
    let conn = the_conn(&ev);
    // The server's first Data (S7: at once, here within the same pump) connects the client.
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Connected);
    assert_eq!(net.client_events(0), vec![ClientEvent::Connected]);

    let big = vec![0xAB; 5000];
    net.server.send(conn, Reliability::Reliable, &big).unwrap();
    net.clients[0]
        .1
        .send(Reliability::Reliable, b"hello")
        .unwrap();
    net.clients[0]
        .1
        .send(Reliability::Unreliable, b"u1")
        .unwrap();
    for _ in 0..10 {
        net.advance(5_000);
        net.pump();
    }
    // What a datagram met pending was drained by `pump` (C7's `Undrained`), then the rest.
    let mut at_server: Vec<_> = net
        .drained_server
        .iter()
        .map(|(c, k, b)| {
            assert_eq!(*c, conn);
            (*k, b.clone())
        })
        .collect();
    while let Some((c, d)) = net.server.poll_delivery() {
        assert_eq!(c, conn);
        at_server.push((d.kind(), d.bytes().to_vec()));
    }
    assert_eq!(
        at_server,
        vec![
            (DeliveryKind::Reliable, b"hello".to_vec()),
            (DeliveryKind::Unreliable, b"u1".to_vec())
        ]
    );
    let mut at_client: Vec<_> = net.drained_clients[0]
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    while let Some(d) = net.clients[0].1.poll_delivery() {
        at_client.push(d.bytes().to_vec());
    }
    assert_eq!(at_client, vec![big]);
    // C13's `unreliable_queued`: an unreliable message waits until a poll sends it, at either end.
    net.clients[0]
        .1
        .send(Reliability::Unreliable, b"u2")
        .unwrap();
    net.server
        .send(conn, Reliability::Unreliable, b"d2")
        .unwrap();
    assert!(crate::link::MessageLink::unreliable_queued(
        &net.clients[0].1,
        ()
    ));
    assert!(crate::link::MessageLink::unreliable_queued(
        &net.server,
        conn
    ));
    net.advance(5_000);
    net.pump();
    assert!(!net.clients[0].1.unreliable_queued(), "polled, it went");
    assert!(!net.server.unreliable_queued(conn), "polled, it went");
}

#[test]
fn connect_request_checks_run_in_protocol_order() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    let cr = connect_request(&t);
    let a = Addr([1]);
    // Step 1: a ConnectRequest with a trailing byte.
    let mut long = cr.clone();
    long.push(0);
    assert_eq!(net.send_to_server(a, &long), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Malformed), 1);
    // Step 2: another protocolId.
    let mut other = cr.clone();
    other[1] ^= 1;
    assert_eq!(net.send_to_server(a, &other), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::WrongProtocol), 1);
    // Step 5: a flipped sealed-token byte fails the AEAD.
    let mut forged = cr.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(net.send_to_server(a, &forged), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::TokenRejected), 1);
    // Rule 2: a ChallengeResponse from an address without handshake state.
    assert_eq!(net.send_to_server(a, &[2; 60]), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::StateGate), 1);
    // Rule 1.
    assert_eq!(net.send_to_server(a, &[]), Ok(Disposition::Ignore));
    assert_eq!(net.send_to_server(a, &[0; 1201]), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Size), 2);
    assert!(net.drain_server().is_empty(), "nothing above earns a reply");
    // Step 11.
    assert_eq!(net.send_to_server(a, &cr), Ok(Disposition::Accept));
    assert_eq!(net.server.handshake_count(), 1);
    let sent = net.drain_server();
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].1.len(), sent[0].1[0]), (a, 41, 1));
}

#[test]
fn a_token_for_another_server_address_is_ignored() {
    let mut net = Net::new(LocalPolicy::default());
    let params = IssueParams {
        protocol_id: PID,
        client_id: 1,
        expires_at: u32::try_from(UNIX0 / 1000 + 30).unwrap(),
        address: b"elsewhere:1",
        user_data: b"",
    };
    let t = issue(
        &mut stream(5, 76),
        &token_key(),
        &params,
        UnixMs::from_millis(UNIX0),
        30_000,
    )
    .unwrap();
    assert_eq!(
        net.send_to_server(Addr([1]), &connect_request(&t)),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::TokenRejected), 1);
}

#[test]
fn token_time_expiry_boundary_upper_bound_and_ratchet() {
    // hs-(m): token time expiresAt × 1000 − 1 accepts; expiresAt × 1000 refuses.
    let (t, ..) = token(1, UNIX0, 1);
    let expiry = u64::from(t.expires_at()) * 1000;
    let cr = connect_request(&t);
    let mut net = Net::new(LocalPolicy::reference());
    net.unix = expiry - 1;
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    let mut net = Net::new(LocalPolicy::reference());
    net.unix = expiry;
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::TokenTime), 1);
    // hs-(n): expiresAt × 1000 − maxTtl − 5000 accepts; 1 ms less refuses.
    let mut net = Net::new(LocalPolicy::reference());
    net.unix = expiry - 30_000 - 5000;
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    let mut net = Net::new(LocalPolicy::reference());
    net.unix = expiry - 30_000 - 5000 - 1;
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Ignore));
    // hs-(o): a later event raises token time past expiry; a lower Unix time revives
    // nothing, and token time stays.
    let mut net = Net::new(LocalPolicy::reference());
    net.unix = expiry;
    assert_eq!(
        net.send_to_server(Addr([3]), &[9; 30]),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.token_time(), UnixMs::from_millis(expiry));
    net.unix = UNIX0;
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Ignore));
    assert_eq!(net.server.token_time(), UnixMs::from_millis(expiry));
    assert!(net.drain_server().is_empty(), "no Challenge is sealed");
}

#[test]
fn a_repeated_connect_request_retransmits_at_the_next_counter() {
    // hs-(c), and a used token from another address (hs-(d)).
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    let cr = connect_request(&t);
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    let first = net.drain_server();
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    let second = net.drain_server();
    assert_eq!(counter_of(&second[0].1), counter_of(&first[0].1) + 1);
    assert_eq!(net.send_to_server(Addr([2]), &cr), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::UsedToken), 1);
    assert!(net.drain_server().is_empty());
}

/// Two tokens of one clientId at addresses 1 and 2, both in handshake state; the client
/// at 1 holds its Challenge. Returns the net with clients 0 (address 1) and 1 (address 2).
fn two_tokens_one_client_id() -> Net {
    let mut net = Net::new(LocalPolicy::reference());
    let (t1, ..) = token(5, UNIX0, 1);
    let (t2, ..) = token(5, UNIX0, 2);
    net.add(Addr([1]), t1, ClientPolicy::reference());
    net.add(Addr([2]), t2, ClientPolicy::reference());
    for i in 0..2 {
        let a = net.clients[i].0;
        let cr = net.drain_client(i);
        assert_eq!(net.send_to_server(a, &cr[0]), Ok(Disposition::Accept));
        let ch = net.drain_server();
        assert_eq!(
            net.send_to_client(i, SERVER, &ch[0].1),
            Ok(Disposition::Accept)
        );
    }
    net
}

#[test]
fn multi_token_checks_h_to_k() {
    // (h) No displacement: a second token's ConnectRequest from an address that holds the
    // first token's handshake state is IGNORED, and the first handshake then completes.
    let mut net = Net::new(LocalPolicy::reference());
    let (t1, ..) = token(1, UNIX0, 1);
    let (t2, ..) = token(2, UNIX0, 2);
    let cr2 = connect_request(&t2);
    net.add(Addr([1]), t1, ClientPolicy::reference());
    let cr1 = net.drain_client(0);
    assert_eq!(
        net.send_to_server(Addr([1]), &cr1[0]),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.send_to_server(Addr([1]), &cr2), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Displacement), 1);
    net.pump();
    let ev = net.server_events();
    assert!(matches!(
        ev[..],
        [ServerEvent::Connected { client_id: 1, .. }]
    ));

    // (i) One connection per clientId: while token A's clientId is connected, token B with
    // that clientId, from another address, is IGNORED at step 9.
    let mut net = Net::new(LocalPolicy::reference());
    let (a, ..) = token(9, UNIX0, 3);
    let (b, ..) = token(9, UNIX0, 4);
    net.add(Addr([1]), a, ClientPolicy::reference());
    net.pump();
    assert_eq!(net.server.connections().count(), 1);
    assert_eq!(
        net.send_to_server(Addr([2]), &connect_request(&b)),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::ClientIdInUse), 1);
    assert!(net.drain_server().is_empty());

    // (j) ChallengeResponse step 4: two tokens with one clientId reach handshake state; the
    // first connects, and the second's ChallengeResponse is IGNORED.
    let mut net = two_tokens_one_client_id();
    // (k) In (j)'s state before the second ChallengeResponse, the second token's
    // ConnectRequest, resent from its own address, is ACCEPT (retransmit) at step 7, ahead
    // of step 9's clientId check.
    let resp1 = net.drain_client(0);
    assert_eq!(
        net.send_to_server(Addr([1]), &resp1[0]),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.server.connections().count(), 1);
    let (t2_again, ..) = token(5, UNIX0, 2);
    let challenges_before = net.drain_server();
    assert!(challenges_before.is_empty());
    assert_eq!(
        net.send_to_server(Addr([2]), &connect_request(&t2_again)),
        Ok(Disposition::Accept),
        "(k): step 7 retransmits before step 9 is reached"
    );
    assert_eq!(net.drain_server().len(), 1);
    let resp2 = net.drain_client(1);
    assert_eq!(
        net.send_to_server(Addr([2]), &resp2[0]),
        Ok(Disposition::Ignore),
        "(j): step 4 refuses the second clientId"
    );
    assert_eq!(net.server.drops().get(DropReason::ClientIdInUse), 1);
    assert_eq!(net.server.connections().count(), 1);
}

#[test]
fn creating_the_connection_consumes_the_handshake_state() {
    // hs-(f): connect, Disconnect, then replay the ConnectRequest and the ChallengeResponse
    // from the same address: each IGNORED, nothing sealed, no connection.
    let mut net = Net::new(LocalPolicy::reference());
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    let cr = net.drain_client(0);
    net.send_to_server(Addr([1]), &cr[0]).unwrap();
    let ch = net.drain_server();
    net.send_to_client(0, SERVER, &ch[0].1).unwrap();
    let resp = net.drain_client(0);
    assert_eq!(
        net.send_to_server(Addr([1]), &resp[0]),
        Ok(Disposition::Accept)
    );
    let resp_counter = counter_of(&resp[0]);
    let bye = sealed(SealedType::Disconnect, resp_counter + 1, &c2s, &[]);
    assert_eq!(net.send_to_server(Addr([1]), &bye), Ok(Disposition::Accept));
    assert_eq!(net.server.connections().count(), 0);
    assert_eq!(
        net.send_to_server(Addr([1]), &cr[0]),
        Ok(Disposition::Ignore)
    );
    assert_eq!(
        net.send_to_server(Addr([1]), &resp[0]),
        Ok(Disposition::Ignore)
    );
    assert!(net.drain_server().is_empty());
    assert_eq!(net.server.connections().count(), 0);
    let ev = net.server_events();
    assert!(matches!(
        ev[..],
        [
            ServerEvent::Connected { .. },
            ServerEvent::Closed {
                reason: CloseReason::PeerDisconnect,
                ..
            }
        ]
    ));
}

#[test]
fn a_refused_draw_changes_nothing_token_time_and_limiter_included() {
    // hs-(l), with a binding limiter: share burst 1, global burst 1.
    let mut policy = LocalPolicy::default();
    let one = NonZeroU32::new(1).unwrap();
    policy.limiter = LimiterConfig {
        slots_log2: 0,
        slot: BucketConfig::new(one, one),
        global: BucketConfig::new(one, one),
    };
    let mut net = Net::new(policy);
    net.server_entropy = Stream(vec![0; 23]);
    let (t1, ..) = token(1, UNIX0, 1);
    let (t2, ..) = token(2, UNIX0, 2);
    let (t3, ..) = token(3, UNIX0, 3);
    net.unix = UNIX0 + 7;
    assert_eq!(
        net.send_to_server(Addr([1]), &connect_request(&t1)),
        Err(ConnError::Entropy(EntropyError::Refused))
    );
    assert_eq!(net.server.token_time(), UnixMs::from_millis(0));
    assert_eq!(net.server.handshake_count(), 0);
    assert_eq!(net.server.drops().total(), 0);
    assert_eq!(
        net.server_entropy.0.len(),
        23,
        "a refused draw consumes nothing"
    );
    // The step-4 charge was rolled back: the share and the global budget pay for two more.
    net.server_entropy = stream(3, 48);
    assert_eq!(
        net.send_to_server(Addr([1]), &connect_request(&t2)),
        Ok(Disposition::Accept)
    );
    assert_eq!(
        net.send_to_server(Addr([2]), &connect_request(&t3)),
        Ok(Disposition::Accept)
    );
    assert_eq!(
        net.server_entropy.0.len(),
        0,
        "one 24-byte draw per handshake state"
    );
    assert_eq!(net.server.token_time(), UnixMs::from_millis(UNIX0 + 7));
    let (t4, ..) = token(4, UNIX0, 4);
    assert_eq!(
        net.send_to_server(Addr([3]), &connect_request(&t4)),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::HandshakeBudget), 1);
}

#[test]
fn counter_start_and_challenge_come_from_one_24_byte_draw() {
    let mut net = Net::new(LocalPolicy::reference());
    let mut draw = vec![0xFFu8; 8];
    draw.extend(1..=16u8);
    net.server_entropy = Stream(draw);
    let (t, _, s2c) = token(1, UNIX0, 1);
    net.send_to_server(Addr([1]), &connect_request(&t)).unwrap();
    let ch = net.drain_server();
    // Bytes 0–7: u64 LE, low 52 bits kept.
    assert_eq!(counter_of(&ch[0].1), (1 << 52) - 1);
    let mut d = ch[0].1.clone();
    let r = wire::open_packet_in_place(&mut d, PID, &s2c).unwrap();
    assert_eq!(d[r], (1..=16u8).collect::<Vec<_>>()[..]);
}

#[test]
fn client_state_gate_and_malformed_challenge() {
    // hs-(e): an authenticated Challenge of the wrong length is FATAL; the attempt ends.
    let (t, _, s2c) = token(1, UNIX0, 1);
    let mut net = Net::new(LocalPolicy::reference());
    net.add(Addr([1]), t, ClientPolicy::reference());
    let bad = sealed(SealedType::Challenge, 5, &s2c, &[0; 15]);
    assert_eq!(net.send_to_client(0, SERVER, &bad), Ok(Disposition::Fatal));
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
    assert_eq!(
        net.client_events(0),
        vec![ClientEvent::Closed {
            reason: CloseReason::FatalReceive
        }]
    );
    assert!(
        net.drain_client(0).is_empty(),
        "no counter: nothing to seal"
    );

    // hs-(b): an authentic Challenge far ahead, delivered connected, is IGNORED and leaves
    // the window; the next Data is accepted.
    let (t, _, s2c) = token(2, UNIX0, 2);
    let mut net = Net::new(LocalPolicy::reference());
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let conn = the_conn(&net.server_events());
    let _ = conn;
    let (_, before) = net.clients[0].1.canonical_state();
    let h = before.as_ref().unwrap().highest;
    let d1 = sealed(SealedType::Data, h + 1, &s2c, &data(1, &[]));
    assert_eq!(net.send_to_client(0, SERVER, &d1), Ok(Disposition::Accept));
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Connected);
    let (_, w) = net.clients[0].1.canonical_state();
    let far = sealed(SealedType::Challenge, h + 1 + 256, &s2c, &[0; 16]);
    assert_eq!(net.send_to_client(0, SERVER, &far), Ok(Disposition::Ignore));
    assert_eq!(net.clients[0].1.canonical_state().1, w);
    let d2 = sealed(SealedType::Data, h + 2, &s2c, &data(2, &[]));
    assert_eq!(net.send_to_client(0, SERVER, &d2), Ok(Disposition::Accept));
    // Rule 2: another source, and reserved types.
    assert_eq!(
        net.send_to_client(0, Addr([3]), &d2),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.clients[0].1.drops().get(DropReason::WrongSource), 1);
    let mut reserved = d2.clone();
    reserved[0] = 5;
    assert_eq!(
        net.send_to_client(0, SERVER, &reserved),
        Ok(Disposition::Ignore)
    );
    assert_eq!(
        net.clients[0].1.drops().get(DropReason::StateGate),
        2,
        "the far Challenge and the reserved type"
    );
}

#[test]
fn null_scheduler_acknowledgement_cases() {
    // hs-(g), at the server and at the client: ack 0 ACCEPT; ack 65535 with every bit set
    // ACCEPT, acknowledging nothing; ack 1 FATAL (a packet never sent, n = 0).
    let (t, c2s, s2c) = token(1, UNIX0, 1);
    let mut net = Net::new(LocalPolicy::reference());
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let conn = the_conn(&net.server_events());
    let resp_counter = net.clients[0].1.canonical_state().1.unwrap().highest;
    let _ = resp_counter;
    let server_h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    let client_h = net.clients[0].1.canonical_state().1.unwrap().highest;
    let mut acks = data(1, &[]);
    acks[2..4].copy_from_slice(&65535u16.to_le_bytes());
    acks[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut ack1 = data(3, &[]);
    ack1[2..4].copy_from_slice(&1u16.to_le_bytes());
    for (i, (pt, want)) in [
        (data(1, &[]), Disposition::Accept),
        (
            {
                let mut p = acks.clone();
                p[..2].copy_from_slice(&2u16.to_le_bytes());
                p
            },
            Disposition::Accept,
        ),
        (ack1, Disposition::Fatal),
    ]
    .into_iter()
    .enumerate()
    {
        let n = u64::try_from(i).unwrap() + 1;
        let to_server = sealed(SealedType::Data, server_h + n, &c2s, &pt);
        assert_eq!(
            net.send_to_server(Addr([1]), &to_server),
            Ok(want),
            "server, case {i}"
        );
        let to_client = sealed(SealedType::Data, client_h + n, &s2c, &pt);
        assert_eq!(
            net.send_to_client(0, SERVER, &to_client),
            Ok(want),
            "client, case {i}"
        );
    }
    assert!(net.server.core(conn).is_none(), "the FATAL closed it");
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
}

#[test]
fn closed_handles_stay_unknown_even_when_the_client_id_returns() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(4, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let first = the_conn(&net.server_events());
    assert_eq!(net.server.disconnect(first), Ok(()));
    assert_eq!(
        net.server.disconnect(first),
        Err(SendError::UnknownConnection)
    );
    // The Disconnect copies reach the client, which closes.
    net.pump();
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
    let (t, ..) = token(4, UNIX0, 2);
    net.add(Addr([2]), t, ClientPolicy::default());
    net.pump();
    let ev = net.server_events();
    let second = the_conn(&ev);
    assert_ne!(second, first);
    assert_eq!(
        net.server.send(first, Reliability::Reliable, b"x"),
        Err(SendError::UnknownConnection)
    );
    assert!(net.server.send(second, Reliability::Reliable, b"x").is_ok());
    assert_eq!(
        net.clients[0].1.send(Reliability::Reliable, b"x"),
        Err(SendError::NotConnected)
    );
    assert_eq!(net.clients[0].1.disconnect(), Err(SendError::NotConnected));
}

#[test]
fn disconnect_sends_three_copies_and_the_peer_closes() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(4, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    net.advance(1000);
    net.pump();
    let _ = net.server_events();
    assert_eq!(net.client_events(0), vec![ClientEvent::Connected]);
    net.clients[0].1.disconnect().unwrap();
    let copies = net.drain_client(0);
    assert_eq!(copies.len(), 3);
    assert!(copies.iter().all(|d| d[0] == 4 && d.len() == 25));
    assert_eq!(counter_of(&copies[1]), counter_of(&copies[0]) + 1);
    for d in &copies {
        net.send_to_server(Addr([1]), d).unwrap();
    }
    assert!(matches!(
        net.server_events()[..],
        [ServerEvent::Closed {
            reason: CloseReason::PeerDisconnect,
            ..
        }]
    ));
    assert!(
        net.drain_server().is_empty(),
        "a peer Disconnect gets no reply"
    );
}

#[test]
fn counter_exhaustion_closes_rather_than_seal_at_2_pow_53() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let conn = the_conn(&net.server_events());
    // Server: the last valid counter seals; the next poll closes, sealing nothing.
    net.server.set_send_counter(conn, COUNTER_LIMIT - 1);
    net.advance(100_000);
    let sent = net.drain_server();
    assert_eq!(sent.len(), 1);
    assert_eq!(counter_of(&sent[0].1), COUNTER_LIMIT - 1);
    net.advance(100_000);
    assert!(net.drain_server().is_empty());
    assert!(matches!(
        net.server_events()[..],
        [ServerEvent::Closed {
            reason: CloseReason::CounterExhausted,
            ..
        }]
    ));
    // Client.
    net.clients[0].1.set_send_counter(COUNTER_LIMIT);
    net.clients[0]
        .1
        .send(Reliability::Reliable, b"x")
        .unwrap_or_else(|e| panic!("{e:?} in phase {:?}", ClientPhase::Connected));
    net.advance(5_000);
    assert!(net.drain_client(0).is_empty());
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
    assert!(net.client_events(0).contains(&ClientEvent::Closed {
        reason: CloseReason::CounterExhausted
    }));
}

#[test]
fn the_s2_limit_closes_with_disconnect() {
    // The client's packets reach the server, which never acknowledges them (its packets
    // are lost), so the client's next seq reaches 2¹⁵ above `acked`.
    let mut net = Net::new(LocalPolicy::reference());
    let (t, ..) = token(1, UNIX0, 1);
    let mut cfg = ClientConfig::new(t, SERVER);
    cfg.inactivity = InactivityTimeout::from_millis(u32::MAX).unwrap();
    net.clients.push((
        Addr([1]),
        Client::new(cfg, Time::ZERO).unwrap(),
        stream(9, 8),
    ));
    net.pump();
    let conn = the_conn(&net.server_events());
    // Connect the client with one harness Data from the server.
    let _ = conn;
    let h = net.clients[0].1.canonical_state().1.unwrap().highest;
    let (_, _, s2c) = token(1, UNIX0, 1);
    let d = sealed(SealedType::Data, h + 1, &s2c, &data(1, &[]));
    assert_eq!(net.send_to_client(0, SERVER, &d), Ok(Disposition::Accept));
    let mut sent = 0u64;
    let mut buf = [0u8; 1200];
    loop {
        net.now = Time::from_micros(net.now.as_micros() + 100_000);
        let c = &mut net.clients[0].1;
        c.handle_timeout(net.now).unwrap();
        match c
            .poll_transmit(net.now, &mut unlimited(), &mut buf)
            .unwrap()
        {
            Some(t) if t.packet_type == wire::PacketType::Data => sent += 1,
            Some(t) => {
                assert_eq!(t.packet_type, wire::PacketType::Disconnect);
                break;
            }
            None => {}
        }
        assert!(sent <= 40_000);
    }
    assert_eq!(sent, (1 << 15) - 1, "seqs 1..2¹⁵ − 1 went out, never 2¹⁵");
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
    assert_eq!(
        net.client_events(0).last(),
        Some(&ClientEvent::Closed {
            reason: CloseReason::SendLimit
        })
    );
    assert_eq!(
        net.drain_client(0).len(),
        2,
        "the other two Disconnect copies"
    );
}

#[test]
fn timers_inactivity_handshake_timeout_and_handshake_lifetime() {
    // Server inactivity (S8: not before 5000 ms) with no Disconnect.
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let _ = net.server_events();
    net.clients.clear();
    net.advance(4_999_000);
    assert_eq!(net.server.connections().count(), 1);
    net.advance(1_000);
    assert_eq!(net.server.connections().count(), 0);
    assert!(matches!(
        net.server_events()[..],
        [ServerEvent::Closed {
            reason: CloseReason::Inactivity,
            ..
        }]
    ));
    // The handshake state is discarded 5000 ms after creation; its token stays used.
    let (t, ..) = token(2, UNIX0, 2);
    let cr = connect_request(&t);
    net.send_to_server(Addr([2]), &cr).unwrap();
    net.advance(4_999_999);
    assert_eq!(net.server.handshake_count(), 1);
    net.advance(1);
    assert_eq!(net.server.handshake_count(), 0);
    assert_eq!(net.send_to_server(Addr([2]), &cr), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::UsedToken), 1);
    // The client abandons an attempt after 5000 ms without an authenticated packet, and
    // resends its ConnectRequest every 100 ms meanwhile.
    let (t, ..) = token(3, UNIX0, 3);
    net.add(Addr([3]), t, ClientPolicy::default());
    assert_eq!(net.drain_client(0).len(), 1);
    net.advance(99_999);
    assert!(net.drain_client(0).is_empty());
    net.advance(1);
    assert_eq!(net.drain_client(0).len(), 1);
    assert_eq!(
        net.clients[0].1.poll_timeout(),
        Some(Time::from_micros(net.now.as_micros() + 100_000))
    );
    net.advance(4_900_000);
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Closed);
    assert_eq!(
        net.client_events(0),
        vec![ClientEvent::Closed {
            reason: CloseReason::HandshakeTimeout
        }]
    );
}

#[test]
fn an_err_changes_nothing() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.advance(10_000);
    let cr = net.drain_client(0);
    let back = Time::from_micros(9_999);
    let mut buf = cr[0].clone();
    assert_eq!(
        net.server.handle_datagram(
            back,
            UnixMs::from_millis(UNIX0 + 99),
            RecvMeta::new(Addr([1])),
            &mut buf,
            &mut net.server_entropy,
        ),
        Err(ConnError::Backward)
    );
    assert_eq!(net.server.token_time(), UnixMs::from_millis(0));
    assert_eq!(net.server.handshake_count(), 0);
    let mut small = [0u8; 1199];
    assert_eq!(
        net.server
            .poll_transmit(net.now, &mut unlimited(), &mut small),
        Err(ConnError::BufferTooSmall)
    );
    assert_eq!(net.server.handle_timeout(back), Err(ConnError::Backward));
    assert_eq!(
        net.clients[0]
            .1
            .poll_transmit(back, &mut unlimited(), &mut [0; 1200]),
        Err(ConnError::Backward)
    );
    // A refused client draw: the Challenge is not committed and can be delivered again.
    net.send_to_server(Addr([1]), &cr[0]).unwrap();
    let ch = net.drain_server();
    net.clients[0].2 = Stream(vec![1; 7]);
    assert_eq!(
        net.send_to_client(0, SERVER, &ch[0].1),
        Err(ConnError::Entropy(EntropyError::Refused))
    );
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Requesting);
    assert_eq!(net.clients[0].1.canonical_state().1, None);
    net.clients[0].2 = stream(4, 8);
    assert_eq!(
        net.send_to_client(0, SERVER, &ch[0].1),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Responding);
}

#[test]
fn post_auth_limit_commits_but_does_not_process() {
    let mut policy = LocalPolicy::default();
    policy.post_auth = BucketConfig::new(NonZeroU32::new(1).unwrap(), NonZeroU32::new(2).unwrap());
    let mut net = Net::new(policy);
    let (t, c2s, _) = token(1, UNIX0, 1);
    // The client runs the null scheduler, so every Data below is the harness's.
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let conn = the_conn(&net.server_events());
    let h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    let mut results = Vec::new();
    for i in 1..=4u16 {
        let d = sealed(SealedType::Data, h + u64::from(i), &c2s, &data(i, &[]));
        results.push(net.send_to_server(Addr([1]), &d).unwrap());
    }
    assert_eq!(
        results,
        vec![
            Disposition::Accept,
            Disposition::Accept,
            Disposition::IgnoreAfterAuth,
            Disposition::IgnoreAfterAuth
        ],
        "a burst of 2 at one instant"
    );
    assert_eq!(net.server.drops().get(DropReason::PostAuthLimited), 2);
    // Each was committed (step 4 precedes step 5): replayed, each is IGNORED at step 2.
    for i in 1..=4u16 {
        let d = sealed(SealedType::Data, h + u64::from(i), &c2s, &data(i, &[]));
        assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Ignore));
    }
    assert_eq!(net.server.drops().get(DropReason::Replayed), 4);
    assert_eq!(net.server.stats(conn).unwrap().core.packets_accepted, 2);
}

#[test]
fn verify_budget_spends_on_forgeries_and_refunds_authentic_packets() {
    let mut policy = LocalPolicy::default();
    let one = NonZeroU32::new(1).unwrap();
    policy.verify = VerifyConfig {
        connection: BucketConfig::new(one, one),
        handshake: BucketConfig::new(one, one),
        shared: BucketConfig::new(one, one),
        implausible: BucketConfig::new(one, one),
    };
    let mut net = Net::new(policy);
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    // Authentic packets are refunded: any number pass.
    for i in 1..=5u16 {
        let d = sealed(SealedType::Data, h + u64::from(i), &c2s, &data(i, &[]));
        assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Accept));
    }
    // Two forgeries spend the connection's bucket and the shared pool; the third is turned
    // away before the AEAD, and so is the authentic packet behind it, until a refill.
    let mut junk = sealed(SealedType::Data, h + 100, &c2s, &data(100, &[]));
    *junk.last_mut().unwrap() ^= 1;
    assert_eq!(
        net.send_to_server(Addr([1]), &junk),
        Ok(Disposition::Ignore)
    );
    assert_eq!(
        net.send_to_server(Addr([1]), &junk),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::Forged), 2);
    assert_eq!(
        net.send_to_server(Addr([1]), &junk),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::VerifyBudget), 1);
    net.now = Time::from_micros(net.now.as_micros() + 1_000_000);
    let d = sealed(SealedType::Data, h + 6, &c2s, &data(6, &[]));
    assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Accept));
}

#[test]
fn connections_are_served_round_robin() {
    let mut net = Net::new(LocalPolicy::default());
    for i in 1..=3u8 {
        let (t, ..) = token(u32::from(i), UNIX0, u64::from(i));
        net.add(Addr([i]), t, ClientPolicy::default());
    }
    net.pump();
    net.advance(1000);
    net.pump();
    let conns: Vec<ConnId> = net.server.connections().collect();
    assert_eq!(conns.len(), 3);
    for c in &conns {
        for _ in 0..4 {
            net.server
                .send(*c, Reliability::Reliable, &[1; 1100])
                .unwrap();
        }
    }
    net.advance(5_000);
    let order: Vec<Addr> = net.drain_server().into_iter().map(|(a, _)| a).collect();
    assert!(order.len() >= 12);
    for w in order[..9].chunks(3) {
        let mut s = w.to_vec();
        s.sort();
        assert_eq!(s, vec![Addr([1]), Addr([2]), Addr([3])], "{order:?}");
    }
}

#[test]
fn connected_comes_before_any_delivery() {
    let mut net = Net::new(LocalPolicy::reference());
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    let cr = net.drain_client(0);
    net.send_to_server(Addr([1]), &cr[0]).unwrap();
    let ch = net.drain_server();
    net.send_to_client(0, SERVER, &ch[0].1).unwrap();
    let resp = net.drain_client(0);
    net.send_to_server(Addr([1]), &resp[0]).unwrap();
    assert!(net.server.poll_delivery().is_none());
    let conn = the_conn(&net.server_events());
    let mut body = vec![2u8];
    body.push(0);
    body.push(2);
    body.extend_from_slice(b"hi");
    let d = sealed(
        SealedType::Data,
        counter_of(&resp[0]) + 1,
        &c2s,
        &data(1, &body),
    );
    assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Accept));
    assert!(net.server_events().is_empty());
    let (c, del) = net.server.poll_delivery().unwrap();
    assert_eq!((c, del.bytes()), (conn, &b"hi"[..]));
    assert!(net.server.poll_delivery().is_none());
}

#[test]
fn debug_output_never_prints_the_limiter_key_or_a_challenge() {
    // Review S1: the limiter's SipHash key is a policy secret, and the challenge is
    // sealed on the wire; neither may reach a log through `Debug`.
    let key: Vec<u8> = (0x11..=0x20).collect();
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut server = Server::new(
        ServerConfig::new(token_key(), PUBLIC, PID),
        &mut Stream(key.clone()),
        Time::ZERO,
    )
    .unwrap();
    // A handshake state whose challenge is 0xC1 repeated, and a client holding it.
    let (t, ..) = token(1, UNIX0, 1);
    let mut client = client_with(t, ClientPolicy::default(), Time::ZERO);
    let mut out = [0u8; 1200];
    let n = client
        .poll_transmit(Time::ZERO, &mut unlimited(), &mut out)
        .unwrap()
        .unwrap()
        .len;
    let mut draw = vec![0u8; 8];
    draw.extend([0xC1u8; 16]);
    let mut buf = out[..n].to_vec();
    assert_eq!(
        server.handle_datagram(
            Time::ZERO,
            UnixMs::from_millis(UNIX0),
            RecvMeta::new(Addr([1])),
            &mut buf,
            &mut Stream(draw),
        ),
        Ok(Disposition::Accept)
    );
    let n = server
        .poll_transmit(Time::ZERO, &mut unlimited(), &mut out)
        .unwrap()
        .unwrap()
        .len;
    let mut ch = out[..n].to_vec();
    assert_eq!(
        client.handle_datagram(
            Time::ZERO,
            RecvMeta::new(SERVER),
            &mut ch,
            &mut stream(3, 8)
        ),
        Ok(Disposition::Accept)
    );
    let printed = alloc::format!("{server:?} {client:?}");
    for k in [k0, k1] {
        for form in [
            alloc::format!("{k}"),
            alloc::format!("{k:x}"),
            alloc::format!("{k:X}"),
        ] {
            assert!(
                !printed.contains(&form),
                "Debug printed a limiter key half {form}"
            );
        }
    }
    assert!(
        !printed.contains("193, 193, 193"),
        "Debug printed a challenge"
    );
    assert!(!printed.contains("0xc1"), "Debug printed a challenge");
}

impl Net {
    /// One `poll_transmit` on the server.
    fn poll_server_once(&mut self) -> Option<(Addr, Vec<u8>)> {
        let mut buf = [0u8; 1200];
        self.server
            .poll_transmit(self.now, &mut unlimited(), &mut buf)
            .unwrap()
            .map(|t| (t.destination, buf[..t.len].to_vec()))
    }

    /// Client `i`'s ConnectRequest to the server, the server's one Challenge back, and the
    /// client's ChallengeResponse, which is returned undelivered.
    fn challenge(&mut self, i: usize) -> Vec<u8> {
        let a = self.clients[i].0;
        let cr = self.drain_client(i);
        assert_eq!(self.send_to_server(a, &cr[0]), Ok(Disposition::Accept));
        let (to, ch) = self.poll_server_once().expect("a Challenge");
        assert_eq!((to, ch[0]), (a, 1));
        assert_eq!(self.send_to_client(i, SERVER, &ch), Ok(Disposition::Accept));
        self.drain_client(i).remove(0)
    }
}

#[test]
fn the_handshake_state_cap_ignores_then_frees_after_the_lifetime() {
    // Review C1 (a): ConnectRequest step 10's handshake-state cap.
    let mut policy = LocalPolicy::default();
    policy.max_handshakes = NonZeroU32::new(1).unwrap();
    let mut net = Net::new(policy);
    let (t1, ..) = token(1, UNIX0, 1);
    let (t2, ..) = token(2, UNIX0, 2);
    let cr2 = connect_request(&t2);
    assert_eq!(
        net.send_to_server(Addr([1]), &connect_request(&t1)),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.send_to_server(Addr([2]), &cr2), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Capacity), 1);
    assert_eq!(net.server.handshake_count(), 1);
    let out = net.drain_server();
    assert_eq!(out.len(), 1, "one Challenge out");
    assert_eq!(out[0].0, Addr([1]));
    // The first state is discarded at its lifetime; the second token was never recorded as
    // used, so it is accepted now.
    net.advance(5_000_000);
    assert_eq!(net.server.handshake_count(), 0);
    assert_eq!(net.send_to_server(Addr([2]), &cr2), Ok(Disposition::Accept));
    assert_eq!(net.drain_server().len(), 1);
}

#[test]
fn the_connection_cap_ignores_a_second_challenge_response() {
    // Review C1 (b): ChallengeResponse step 5's connection cap.
    let mut policy = LocalPolicy::default();
    policy.max_connections = NonZeroU32::new(1).unwrap();
    let mut net = Net::new(policy);
    for i in 1..=2u8 {
        let (t, ..) = token(u32::from(i), UNIX0, u64::from(i));
        net.add(Addr([i]), t, ClientPolicy::default());
    }
    let r1 = net.challenge(0);
    let r2 = net.challenge(1);
    assert_eq!(net.send_to_server(Addr([1]), &r1), Ok(Disposition::Accept));
    assert_eq!(net.send_to_server(Addr([2]), &r2), Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Capacity), 1);
    assert_eq!(net.server.connections().count(), 1);
    assert!(matches!(
        net.server_events()[..],
        [ServerEvent::Connected { client_id: 1, .. }]
    ));
}

#[test]
fn the_disconnect_backlog_is_bounded_and_counts_what_it_discards() {
    // Review C1 (c) / S2: the closing-connection backlog holds max_connections records.
    let mut policy = LocalPolicy::default();
    policy.max_connections = NonZeroU32::new(1).unwrap();
    let mut net = Net::new(policy);
    for i in 1..=2u8 {
        let (t, ..) = token(u32::from(i), UNIX0, u64::from(i));
        net.add(Addr([i]), t, ClientPolicy::default());
    }
    let r1 = net.challenge(0);
    assert_eq!(net.send_to_server(Addr([1]), &r1), Ok(Disposition::Accept));
    let first = the_conn(&net.server_events());
    net.server.disconnect(first).unwrap();
    // The second connection forms without any drain: the Challenge goes before the first
    // connection's queued Disconnect copies, and is the only datagram polled.
    let r2 = net.challenge(1);
    assert_eq!(net.send_to_server(Addr([2]), &r2), Ok(Disposition::Accept));
    let ev = net.server_events();
    let second = ev
        .iter()
        .find_map(|e| match e {
            ServerEvent::Connected { conn, .. } => Some(*conn),
            _ => None,
        })
        .unwrap();
    net.server.disconnect(second).unwrap();
    assert_eq!(net.server.drops().get(DropReason::DisconnectBacklog), 1);
    let sent = net.drain_server();
    assert_eq!(sent.len(), 3);
    assert!(
        sent.iter().all(|(to, d)| *to == Addr([2]) && d[0] == 4),
        "only the second connection's copies: {sent:?}"
    );
}

#[test]
fn a_challenge_at_counter_2_pow_53_is_never_sealed_and_is_counted() {
    // Review C1: ChallengeUnsealable. The last valid counter seals; the next retransmit
    // is answered ACCEPT (step 7) but nothing is sealed, and the omission is counted.
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    let cr = connect_request(&t);
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    net.server
        .set_handshake_counter(Addr([1]), COUNTER_LIMIT - 1);
    let out = net.drain_server();
    assert_eq!(out.len(), 1);
    assert_eq!(counter_of(&out[0].1), COUNTER_LIMIT - 1);
    assert_eq!(net.send_to_server(Addr([1]), &cr), Ok(Disposition::Accept));
    assert!(net.drain_server().is_empty());
    assert_eq!(net.server.drops().get(DropReason::ChallengeUnsealable), 1);
    assert_eq!(
        net.server.poll_timeout().map(|t| t > net.now),
        Some(true),
        "nothing owed"
    );
}

#[test]
fn a_client_needs_no_policy_address() {
    // Review C2: C7 asks PolicyAddr only of Server<A>; a client over a plain SocketAddr works.
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    let server = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000));
    let (t, ..) = token(1, UNIX0, 1);
    let mut client: Client<SocketAddr> =
        Client::new(ClientConfig::new(t, server), Time::ZERO).unwrap();
    let mut out = [0u8; 1200];
    let tx = client
        .poll_transmit(Time::ZERO, &mut unlimited(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!((tx.destination, out[0]), (server, 0));
}

#[test]
fn an_authentic_challenge_response_with_the_wrong_echo_is_ignored() {
    // Review C5 (a): ChallengeResponse step 3. Authentic under c2sKey, wrong 16 bytes:
    // IGNORE, counted, nothing changes; the correct echo afterwards still connects.
    let mut net = Net::new(LocalPolicy::default());
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    let resp = net.challenge(0);
    let wrong = sealed(
        SealedType::ChallengeResponse,
        counter_of(&resp) + 7,
        &c2s,
        &[0xEE; 16],
    );
    assert_eq!(
        net.send_to_server(Addr([1]), &wrong),
        Ok(Disposition::Ignore)
    );
    assert_eq!(net.server.drops().get(DropReason::ChallengeMismatch), 1);
    assert_eq!(net.server.handshake_count(), 1);
    assert_eq!(net.server.connections().count(), 0);
    assert!(net.server_events().is_empty());
    assert_eq!(
        net.send_to_server(Addr([1]), &resp),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.server.connections().count(), 1);
    assert_eq!(net.server.handshake_count(), 0);
}

#[test]
fn a_conn_id_the_server_never_issued_is_unknown() {
    // Review C5 (b): C7's UnknownConnection covers an id that never existed.
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let issued = the_conn(&net.server_events());
    let never = ConnId::new(issued.get() + 1000);
    assert_eq!(
        net.server.send(never, Reliability::Reliable, b"x"),
        Err(SendError::UnknownConnection)
    );
    assert_eq!(
        net.server.send(never, Reliability::Unreliable, b"x"),
        Err(SendError::UnknownConnection)
    );
    assert_eq!(
        net.server.disconnect(never),
        Err(SendError::UnknownConnection)
    );
    assert_eq!(net.server.connections().collect::<Vec<_>>(), vec![issued]);
    assert!(net.server_events().is_empty());
}

#[test]
fn a_client_delivers_a_server_message_of_exactly_2_pow_20_bytes() {
    // Review P1: PROTOCOL §Sizes fixes server → client at 2²⁰ and RX3 forbids a receive
    // result that depends on local configuration, so the client's receive maximum is the
    // protocol constant, never a setting.
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    let cfg = ClientConfig::new(t, SERVER);
    net.clients
        .push((Addr([1]), Client::new(cfg, net.now).unwrap(), stream(5, 8)));
    net.pump();
    let conn = the_conn(&net.server_events());
    let big: Vec<u8> = (0..1u32 << 20).map(|i| i as u8).collect();
    net.server.send(conn, Reliability::Reliable, &big).unwrap();
    let mut got = None;
    for _ in 0..4000 {
        net.advance(5_000);
        net.pump();
        if let Some(d) = net.clients[0].1.poll_delivery() {
            got = Some(d.bytes().len());
            assert!(d.bytes() == &big[..], "the message arrived altered");
            break;
        }
    }
    assert_eq!(got, Some(1 << 20));
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Connected);
}

#[test]
fn counter_plausibility_follows_the_window_not_the_counter_start() {
    // Review S3: Data step 1 charges a counter outside [H − 256, H + 2²⁰] to the
    // implausible-counter pool, and every other counter to the connection's bucket and the
    // shared pool, where H is the window's highest committed counter. A connection whose
    // counter has advanced more than 2²⁰ past its start is still charged normally.
    let one = NonZeroU32::new(1).unwrap();
    let mut policy = LocalPolicy::default();
    policy.verify.connection = BucketConfig::new(one, one);
    policy.verify.shared = BucketConfig::new(one, one);
    policy.verify.implausible = BucketConfig::new(one, one);
    let mut net = Net::new(policy);
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let start = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    // Authentic packets walk H more than 2²⁰ past the start, each step within range.
    let mut h = start;
    for seq in 1..=3u16 {
        h += 1 << 19;
        let d = sealed(SealedType::Data, h, &c2s, &data(seq, &[]));
        assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Accept));
    }
    assert!(h - start > 1 << 20);
    let forged = |counter: u64| {
        let mut d = sealed(SealedType::Data, counter, &c2s, &data(9, &[]));
        *d.last_mut().unwrap() ^= 1;
        d
    };
    // In range (the upper boundary included): the connection's bucket, then the shared
    // pool, then VerifyBudget; the implausible pool is untouched.
    for c in [h + (1 << 20), h + 5, h + 6] {
        assert_eq!(
            net.send_to_server(Addr([1]), &forged(c)),
            Ok(Disposition::Ignore)
        );
    }
    let d = net.server.drops();
    assert_eq!(
        (d.get(DropReason::Forged), d.get(DropReason::VerifyBudget)),
        (2, 1)
    );
    assert_eq!(d.get(DropReason::ImplausibleCounter), 0);
    // Out of range: the implausible pool alone, then ImplausibleCounter; the others are
    // not consulted (they are spent, yet these reach the AEAD first).
    for c in [h + (1 << 20) + 1, h + (1 << 20) + 2] {
        assert_eq!(
            net.send_to_server(Addr([1]), &forged(c)),
            Ok(Disposition::Ignore)
        );
    }
    let d = net.server.drops();
    assert_eq!(d.get(DropReason::Forged), 3);
    assert_eq!(d.get(DropReason::ImplausibleCounter), 1);
    assert_eq!(d.get(DropReason::VerifyBudget), 1);
    // An authentic in-range packet is still verified (the own bucket refills) and refunded.
    net.now = Time::from_micros(net.now.as_micros() + 1_000_000);
    let d = sealed(SealedType::Data, h + 1, &c2s, &data(4, &[]));
    assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Accept));
}

#[test]
fn an_authentic_implausible_counter_refunds_the_implausible_pool() {
    // Review D1: Data step 1's implausible-pool charge is refunded when the packet
    // authenticates, as the verify budget's is. With a pool of one, an authentic packet at
    // H + 2²⁰ + 1 leaves the pool full, so the forgery right after it reaches the AEAD.
    let one = NonZeroU32::new(1).unwrap();
    let mut policy = LocalPolicy::default();
    policy.verify.implausible = BucketConfig::new(one, one);
    let mut net = Net::new(policy);
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    let authentic = sealed(SealedType::Data, h + (1 << 20) + 1, &c2s, &data(1, &[]));
    assert_eq!(
        net.send_to_server(Addr([1]), &authentic),
        Ok(Disposition::Accept)
    );
    // H is now h + 2²⁰ + 1, so a counter 2²⁰ + 1 above that is implausible again.
    let h = h + (1 << 20) + 1;
    let mut forged = sealed(SealedType::Data, h + (1 << 20) + 1, &c2s, &data(2, &[]));
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        net.send_to_server(Addr([1]), &forged),
        Ok(Disposition::Ignore)
    );
    let d = net.server.drops();
    assert_eq!(d.get(DropReason::Forged), 1, "the pool was refunded: {d:?}");
    assert_eq!(d.get(DropReason::ImplausibleCounter), 0);
}

#[test]
fn the_default_implausible_pool_bounds_forced_aead_work_at_100() {
    // Review D2: legitimate traffic never needs the implausible-counter pool, so its default
    // (100/s, burst 100) adds little to the pre-authentication AEAD work spoofed junk can
    // force server-wide: of 200 implausible forgeries at one instant, 100 reach the AEAD.
    let mut net = Net::new(LocalPolicy::default());
    let (t, c2s, _) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    for i in 0..200u64 {
        let mut d = sealed(SealedType::Data, h + (1 << 21) + i, &c2s, &data(1, &[]));
        *d.last_mut().unwrap() ^= 1;
        assert_eq!(net.send_to_server(Addr([1]), &d), Ok(Disposition::Ignore));
    }
    let d = net.server.drops();
    assert_eq!(
        (
            d.get(DropReason::Forged),
            d.get(DropReason::ImplausibleCounter)
        ),
        (100, 100)
    );
}

// ---- undrained deliveries (review S2) -----------------------------------------------------------

/// One run of the server-side `Undrained` check: two Data datagrams from the client, each
/// carrying deliveries. With `drain_each` the deliveries are drained after each datagram;
/// without, the second datagram meets the first's pending and must be refused with
/// `Undrained`, changing nothing (token time included), then succeed once drained.
fn server_undrained_run(drain_each: bool) -> (Vec<Disposition>, Vec<Vec<u8>>, String) {
    let mut net = Net::new(LocalPolicy::default());
    let (t, c2s, _) = token(1, UNIX0, 1);
    // The client runs the null scheduler, so every Data below is the harness's.
    net.add(Addr([1]), t, ClientPolicy::reference());
    net.pump();
    let _ = net.server_events();
    let h = match &net.server.canonical_state(&[Addr([1])]).addresses[0] {
        AddressPhase::Connected { window, .. } => window.as_ref().unwrap().highest,
        other => panic!("{other:?}"),
    };
    let bodies: [&[u8]; 2] = [
        &[2, 0, 3, b'o', b'n', b'e', 0, 1, b'u'],
        &[2, 1, 3, b't', b'w', b'o'],
    ];
    let mut dispositions = Vec::new();
    let mut got = Vec::new();
    let drain = |net: &mut Net, got: &mut Vec<Vec<u8>>| {
        while let Some((_, d)) = net.server.poll_delivery() {
            got.push(d.bytes().to_vec());
        }
    };
    for (i, body) in bodies.iter().enumerate() {
        let seq = u16::try_from(i + 1).unwrap();
        let d = sealed(SealedType::Data, h + u64::from(seq), &c2s, &data(seq, body));
        if !drain_each && net.server.has_pending_delivery() {
            let before = format!("{:?}", net.server);
            let unix = net.server.token_time();
            net.unix += 1000;
            assert_eq!(net.send_to_server(Addr([1]), &d), Err(ConnError::Undrained));
            net.unix -= 1000;
            assert_eq!(
                format!("{:?}", net.server),
                before,
                "Undrained changes nothing"
            );
            assert_eq!(net.server.token_time(), unix);
            drain(&mut net, &mut got);
        }
        dispositions.push(net.send_to_server(Addr([1]), &d).unwrap());
        if drain_each {
            drain(&mut net, &mut got);
        }
    }
    drain(&mut net, &mut got);
    (dispositions, got, format!("{:?}", net.server))
}

#[test]
fn server_refuses_an_undrained_datagram_and_takes_it_once_drained() {
    let drained = server_undrained_run(true);
    let refused = server_undrained_run(false);
    assert_eq!(
        drained.0,
        vec![Disposition::Accept, Disposition::Accept],
        "the control: both datagrams are accepted"
    );
    assert_eq!(
        drained.1,
        vec![b"one".to_vec(), b"u".to_vec(), b"two".to_vec()]
    );
    assert_eq!(
        refused, drained,
        "draining and resubmitting is a fully drained run"
    );
}

/// The client-side twin: two server Data datagrams, each carrying one reliable message.
fn client_undrained_run(drain_each: bool) -> (Vec<Disposition>, Vec<Vec<u8>>, String, usize) {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let conn = the_conn(&net.server_events());
    let mut datagrams = Vec::new();
    for m in [&b"one"[..], b"two"] {
        net.server.send(conn, Reliability::Reliable, m).unwrap();
        net.advance(20_000);
        datagrams.extend(net.drain_server().into_iter().map(|(_, d)| d));
    }
    let mut dispositions = Vec::new();
    let mut got = Vec::new();
    let mut refusals = 0;
    for d in &datagrams {
        if !drain_each && net.clients[0].1.has_pending_delivery() {
            let before = format!("{:?}", net.clients[0].1);
            assert_eq!(net.send_to_client(0, SERVER, d), Err(ConnError::Undrained));
            assert_eq!(
                format!("{:?}", net.clients[0].1),
                before,
                "Undrained changes nothing"
            );
            refusals += 1;
            while let Some(del) = net.clients[0].1.poll_delivery() {
                got.push(del.bytes().to_vec());
            }
        }
        dispositions.push(net.send_to_client(0, SERVER, d).unwrap());
        if drain_each {
            while let Some(del) = net.clients[0].1.poll_delivery() {
                got.push(del.bytes().to_vec());
            }
        }
    }
    while let Some(del) = net.clients[0].1.poll_delivery() {
        got.push(del.bytes().to_vec());
    }
    (
        dispositions,
        got,
        format!("{:?}", net.clients[0].1),
        refusals,
    )
}

#[test]
fn client_refuses_an_undrained_datagram_and_takes_it_once_drained() {
    let drained = client_undrained_run(true);
    let refused = client_undrained_run(false);
    assert_eq!(drained.1, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(
        refused.3, 1,
        "the control: the second message met the first pending"
    );
    assert_eq!(
        (refused.0, refused.1, refused.2),
        (drained.0, drained.1, drained.2),
        "draining and resubmitting is a fully drained run"
    );
}

// ---- refused reservations (review S1) ---------------------------------------------------------

/// A server whose endpoint reservation is refused at ChallengeResponse step 6 drops the
/// datagram as `Capacity` before consuming the handshake state, so the client's next
/// ChallengeResponse connects; the control is the same exchange with the allocator agreeing.
#[test]
fn a_refused_reservation_keeps_the_handshake_for_a_later_attempt() {
    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    let cr = net.drain_client(0);
    assert_eq!(
        net.send_to_server(Addr([1]), &cr[0]),
        Ok(Disposition::Accept)
    );
    let ch = net.drain_server();
    assert_eq!(
        net.send_to_client(0, SERVER, &ch[0].1),
        Ok(Disposition::Accept)
    );
    let resp = net.drain_client(0);
    let capacity = net.server.drops().get(DropReason::Capacity);
    crate::reliable::refuse_reservations(true);
    let refused = net.send_to_server(Addr([1]), &resp[0]);
    crate::reliable::refuse_reservations(false);
    assert_eq!(refused, Ok(Disposition::Ignore));
    assert_eq!(net.server.drops().get(DropReason::Capacity), capacity + 1);
    assert_eq!(
        net.server.handshake_count(),
        1,
        "the handshake state survives"
    );
    assert!(net.server_events().is_empty());
    // The same ChallengeResponse, resent, now connects.
    assert_eq!(
        net.send_to_server(Addr([1]), &resp[0]),
        Ok(Disposition::Accept)
    );
    assert_eq!(net.server.handshake_count(), 0);
    assert_eq!(net.server_events().len(), 1);
}

/// `Client::new` reports a refused reservation as a typed `ConfigError`.
#[test]
fn a_refused_reservation_is_a_client_config_error() {
    let (t, ..) = token(1, UNIX0, 1);
    crate::reliable::refuse_reservations(true);
    let r = Client::new(ClientConfig::new(t, SERVER), Time::ZERO).map(|_| ());
    crate::reliable::refuse_reservations(false);
    assert_eq!(
        r,
        Err(ConfigError::Reserve(crate::reliable::ReserveError::Refused))
    );
    let (t, ..) = token(1, UNIX0, 1);
    assert!(Client::new(ClientConfig::new(t, SERVER), Time::ZERO).is_ok());
}

// ---- default memory per connection (review default queue) ------------------------------------

/// The bytes a connection's reliable core reserves at the default configuration, pinned, so a
/// memory regression fails here: the 2 MiB reliable ring (bound + bound/65 + one record) and
/// its 1024-slot window index, the 64 KiB unreliable ring, the 1024 × 1163-byte receive
/// window and its headers, the ledger, reassembly at the receive maximum (16 KiB on a server,
/// 2^20 on a client), the delivery index, one body's unreliable bytes and the scratch.
#[test]
fn default_reserved_bytes_per_connection_are_pinned() {
    let server = server_with(LocalPolicy::default());
    let (t, ..) = token(1, UNIX0, 1);
    let client = client_with(t, ClientPolicy::default(), Time::ZERO);
    let shared = 2_146_965 + 67_711 + 1_190_912 + 8_192 + 38_912 + 19_284 + 1_167 + 18_664;
    assert_eq!(
        server.reserved_bytes_per_connection_for_test(),
        Ok(shared + 16_384)
    );
    assert_eq!(client.reserved_bytes_for_test(), shared + 1_048_576);
    assert_eq!(shared + 16_384, 3_508_191);
    assert_eq!(shared + 1_048_576, 4_540_383);
}

// ---- a delivery fault does not wedge the server (seat follow-up) -----------------------------

/// A connection whose endpoint meets an invariant fault while lending a delivery returns
/// `None`; that must end the server's drain without leaving the connection counted as
/// pending, so the next datagram, from another client, is not refused as `Undrained` and its
/// deliveries come out. The control: the same exchange without the fault delivers both.
fn delivery_fault_run(fault: bool) -> (Result<Disposition, ConnError>, Vec<Vec<u8>>) {
    let mut net = Net::new(LocalPolicy::default());
    let mut keys = Vec::new();
    for i in 1..=2u8 {
        let (t, c2s, _) = token(u32::from(i), UNIX0, u64::from(i));
        net.add(Addr([i]), t, ClientPolicy::reference());
        keys.push(c2s);
    }
    net.pump();
    let conns: Vec<ConnId> = net
        .server_events()
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Connected { conn, .. } => Some(*conn),
            _ => None,
        })
        .collect();
    assert_eq!(conns.len(), 2);
    let mut highest = Vec::new();
    for i in 1..=2u8 {
        match &net.server.canonical_state(&[Addr([i])]).addresses[0] {
            AddressPhase::Connected { window, .. } => {
                highest.push(window.as_ref().unwrap().highest);
            }
            other => panic!("{other:?}"),
        }
    }
    let body: &[u8] = &[2, 0, 1, b'a', 0, 1, b'u'];
    let first = sealed(SealedType::Data, highest[0] + 1, &keys[0], &data(1, body));
    assert_eq!(
        net.send_to_server(Addr([1]), &first),
        Ok(Disposition::Accept)
    );
    if fault {
        net.server.fault_next_delivery_for_test(conns[0]);
    }
    let mut got = Vec::new();
    while let Some((_, d)) = net.server.poll_delivery() {
        got.push(d.bytes().to_vec());
    }
    let second = sealed(
        SealedType::Data,
        highest[1] + 1,
        &keys[1],
        &data(1, &[2, 0, 1, b'b']),
    );
    let r = net.send_to_server(Addr([2]), &second);
    while let Some((_, d)) = net.server.poll_delivery() {
        got.push(d.bytes().to_vec());
    }
    (r, got)
}

#[test]
fn a_delivery_fault_ends_the_drain_without_wedging_the_server() {
    assert_eq!(
        delivery_fault_run(false),
        (
            Ok(Disposition::Accept),
            vec![b"a".to_vec(), b"u".to_vec(), b"b".to_vec()]
        ),
        "the control"
    );
    let (r, got) = delivery_fault_run(true);
    assert_eq!(
        r,
        Ok(Disposition::Accept),
        "not Undrained after the drain ended"
    );
    assert_eq!(
        got,
        vec![b"b".to_vec()],
        "the other connection's delivery comes out"
    );
}

// ---- error codes (C2: 0x1600..=0x16FF; WP0 retro review C1) --------------------------------

/// One enum's pinned table, `Vec<(error, variant name, code)>`: a unit variant gives one row,
/// a tuple variant one row per payload its iterable yields. The same tokens also build a
/// `match` with no wildcard arm, so a variant added to the enum and not pinned here is a
/// build error (E0004), never a silently shorter table.
macro_rules! pinned {
    ($ty:ident { $($variant:ident $(($payloads:expr))? => $code:literal),+ $(,)? }) => {{
        let mut rows: Vec<($ty, &'static str, u16)> = Vec::new();
        $( pinned!(@push rows, $ty, $variant, $code $(, $payloads)?); )+
        for (e, _, _) in &rows {
            match e {
                $( $ty::$variant { .. } => {} )+
            }
        }
        rows
    }};
    (@push $rows:ident, $ty:ident, $variant:ident, $code:literal) => {
        $rows.push(($ty::$variant, stringify!($variant), $code));
    };
    (@push $rows:ident, $ty:ident, $variant:ident, $code:literal, $payloads:expr) => {
        for p in $payloads {
            $rows.push(($ty::$variant(p), stringify!($variant), $code));
        }
    };
}

/// A checked row: the type and variant it pins, its `Debug`, the code `.code()` returned and
/// the pinned literal.
struct CodeRow {
    key: (&'static str, &'static str),
    name: String,
    code: u16,
    pin: u16,
}

fn code_rows<E: netcore_base::ErrorCode + core::fmt::Debug>(
    ty: &'static str,
    rows: Vec<(E, &'static str, u16)>,
) -> Vec<CodeRow> {
    rows.into_iter()
        .map(|(e, variant, pin)| CodeRow {
            key: (ty, variant),
            name: format!("{e:?}"),
            code: e.code(),
            pin,
        })
        .collect()
}

#[test]
fn error_codes_are_distinct_and_in_range() {
    use crate::reliable::{ConfigError as Rel, ReserveError};

    let entropy = [EntropyError::Refused, EntropyError::Unavailable];
    let mut rows = code_rows(
        "ConnError",
        pinned!(ConnError {
            Backward => 0x1600,
            TimeOverflow => 0x1601,
            Entropy(entropy) => 0x1602,
            BufferTooSmall => 0x1603,
            Undrained => 0x1604,
        }),
    );
    rows.extend(code_rows(
        "SendError",
        pinned!(SendError {
            TooLarge => 0x1610,
            Backpressure => 0x1611,
            IdsExhausted => 0x1612,
            UnknownConnection => 0x1613,
            NotConnected => 0x1614,
            WrongRole => 0x1615,
        }),
    ));
    rows.extend(code_rows(
        "ConfigError",
        pinned!(ConfigError {
            PublicAddressLength => 0x1620,
            Reliable([
                Rel::SendHistoryTooSmall,
                Rel::MaximumTooLarge,
                Rel::SendHistoryTooLarge,
                Rel::QueueTooLarge,
                Rel::QueueBelowMaxMessage,
            ]) => 0x1621,
            InactivityTooShort => 0x1622,
            LimiterSlots => 0x1623,
            Entropy(entropy) => 0x1624,
            ProtocolMismatch => 0x1625,
            TimeOverflow => 0x1626,
            Reserve([ReserveError::Refused]) => 0x1627,
        }),
    ));
    // CloseReason carries no code: it is a C7 event payload, not an error.

    let mut own: Vec<((&'static str, &'static str), u16)> = Vec::new();
    for r in &rows {
        assert!(
            (0x1600..=0x16FF).contains(&r.code),
            "{} = {:#06x} out of range",
            r.name,
            r.code
        );
        assert_eq!(r.code, r.pin, "{} renumbered", r.name);
        if !own.iter().any(|(k, _)| *k == r.key) {
            own.push((r.key, r.pin));
        }
    }
    for (i, (ka, a)) in own.iter().enumerate() {
        for (kb, b) in &own[i + 1..] {
            assert_ne!(a, b, "{ka:?} and {kb:?} share {a:#06x}");
        }
    }
    assert_eq!(own.len(), 19);
}

/// C13's C7 implementations (docs/m2/CONTRACTS.md C13, M2-WP4): `send` is C7's `send`, and
/// `stats` reads the scheduler's SRTT and RTTVAR, `None` before a sample and for a handle
/// the server does not hold.
#[test]
fn message_link_sends_as_c7_and_reports_the_scheduler_rtt() {
    use crate::link::{LinkStats, MessageLink};

    fn send_via<L: MessageLink>(l: &mut L, p: L::Peer, msg: &[u8]) -> Result<Sent, SendError> {
        l.send(p, Reliability::Reliable, msg)
    }

    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(7, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    // Before any packet, the client's one peer is held and has no sample.
    assert_eq!(
        MessageLink::stats(&net.clients[0].1, ()),
        Some(LinkStats::new(None, None))
    );
    net.pump();
    let conn = the_conn(&net.server_events());
    let _ = net.client_events(0);

    for i in 0..20u8 {
        send_via(&mut net.server, conn, &[i; 40]).unwrap();
        send_via(&mut net.clients[0].1, (), &[i; 30]).unwrap();
        net.advance(5_000);
        net.pump();
        while net.server.poll_delivery().is_some() {}
        while net.clients[0].1.poll_delivery().is_some() {}
    }
    for (got, sched) in [
        (
            MessageLink::stats(&net.server, conn),
            net.server.stats(conn).unwrap().scheduler,
        ),
        (
            MessageLink::stats(&net.clients[0].1, ()),
            net.clients[0].1.stats().scheduler,
        ),
    ] {
        assert!(sched.rtt_samples > 0, "the run took no RTT sample");
        assert!(sched.srtt_us.is_some() && sched.rttvar_us.is_some());
        assert_eq!(got, Some(LinkStats::new(sched.srtt_us, sched.rttvar_us)));
    }

    // A closed handle is not held: `stats` is `None` and `send` refuses as C7 does.
    net.server.disconnect(conn).unwrap();
    assert_eq!(MessageLink::stats(&net.server, conn), None);
    assert_eq!(
        send_via(&mut net.server, conn, b"x"),
        Err(SendError::UnknownConnection)
    );
}

/// RFC 6298 §2.2, through C13's seam (review J): from SRTT = RTTVAR = 0 (the handshake's
/// zero-delay sample), a sample R gives SRTT = ⌊R/8⌋ and RTTVAR = ⌊R/4⌋, so RTTVAR is its own
/// value, 2 × SRTT or one more, never a copy of SRTT.
#[test]
fn rttvar_follows_rfc_6298_not_srtt() {
    use crate::link::{LinkStats, MessageLink};

    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(7, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let conn = the_conn(&net.server_events());
    let _ = net.client_events(0);
    let s0 = net.server.stats(conn).unwrap().scheduler;
    assert_eq!(
        (s0.rtt_samples, s0.srtt_us, s0.rttvar_us),
        (1, Some(0), Some(0))
    );

    // One reliable message, held 7 ms in flight to the client, then acknowledged.
    net.server
        .send(conn, Reliability::Reliable, &[1; 20])
        .unwrap();
    net.advance(5_000);
    let out = net.drain_server();
    assert!(!out.is_empty());
    net.advance(7_000);
    for (_, d) in out {
        net.send_to_client(0, SERVER, &d).unwrap();
        while net.clients[0].1.poll_delivery().is_some() {}
    }
    for _ in 0..4 {
        net.pump();
        while net.server.poll_delivery().is_some() {}
        if net.server.stats(conn).unwrap().scheduler.rtt_samples > 1 {
            break;
        }
        net.advance(1_000);
    }
    let s = net.server.stats(conn).unwrap().scheduler;
    assert_eq!(s.rtt_samples, 2);
    let srtt = s.srtt_us.unwrap();
    let rttvar = s.rttvar_us.unwrap();
    assert!(
        srtt >= 7_000 / 8,
        "R is at least the 7 ms hold: SRTT {srtt}"
    );
    assert!(
        rttvar == 2 * srtt || rttvar == 2 * srtt + 1,
        "RTTVAR {rttvar} is not ⌊R/4⌋ for SRTT {srtt} = ⌊R/8⌋"
    );
    assert_eq!(
        MessageLink::stats(&net.server, conn),
        Some(LinkStats::new(Some(srtt), Some(rttvar)))
    );
}

/// M2-E16 at v1's seam: a model's close ends in a plain disconnect, its role judged; a shared send is
/// `prefix || body` on the wire (V2-2).
#[test]
fn v1_message_link_judges_a_close_and_copies_a_shared_send() {
    use crate::link::{MessageLink, ModelClose, SharedMessage};
    const SERVERS: [ModelClose; 6] = [
        ModelClose::TooSlow,
        ModelClose::ResyncTimeout,
        ModelClose::Nondeterminism,
        ModelClose::SimCulprit,
        ModelClose::ResyncEpochExhausted,
        ModelClose::TickWindow,
    ];
    const CLIENTS: [ModelClose; 2] = [ModelClose::Incompatible, ModelClose::Stalled];
    assert!(SERVERS.iter().all(|r| r.is_servers()));
    assert!(CLIENTS.iter().all(|r| !r.is_servers()));

    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(7, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    let conn = the_conn(&net.server_events());
    let _ = net.client_events(0);

    let body = SharedMessage::new(b"-body");
    MessageLink::send_shared(&mut net.server, conn, b"srv", &body).unwrap();
    MessageLink::send_shared(&mut net.clients[0].1, (), b"cli", &body).unwrap();
    net.advance(5_000);
    net.pump();
    let mut at_server: Vec<_> = net
        .drained_server
        .iter()
        .map(|(_, _, b)| b.clone())
        .collect();
    while let Some((_, d)) = net.server.poll_delivery() {
        at_server.push(d.bytes().to_vec());
    }
    let mut at_client: Vec<_> = net.drained_clients[0]
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    while let Some(d) = net.clients[0].1.poll_delivery() {
        at_client.push(d.bytes().to_vec());
    }
    assert_eq!(at_server, [b"cli-body".to_vec()]);
    assert_eq!(at_client, [b"srv-body".to_vec()]);

    for r in CLIENTS {
        assert_eq!(
            MessageLink::close(&mut net.server, conn, r),
            Err(SendError::WrongRole)
        );
    }
    for r in SERVERS {
        assert_eq!(
            MessageLink::close(&mut net.clients[0].1, (), r),
            Err(SendError::WrongRole)
        );
    }
    assert!(
        MessageLink::stats(&net.server, conn).is_some(),
        "a refusal changes nothing"
    );
    assert_eq!(net.clients[0].1.phase(), ClientPhase::Connected);

    MessageLink::close(&mut net.server, conn, ModelClose::TooSlow).unwrap();
    assert_eq!(MessageLink::stats(&net.server, conn), None);

    let mut net = Net::new(LocalPolicy::default());
    let (t, ..) = token(7, UNIX0, 1);
    net.add(Addr([1]), t, ClientPolicy::default());
    net.pump();
    MessageLink::close(&mut net.clients[0].1, (), ModelClose::Stalled).unwrap();
    assert_ne!(net.clients[0].1.phase(), ClientPhase::Connected);
}
