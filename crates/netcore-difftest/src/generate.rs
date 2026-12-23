//! Seeded, structure-aware input generators for every C9 target: the property tests, the
//! in-gate differential test and the `soak` binary draw from them. A seeded splitmix64
//! stream drives everything, so a failing input regenerates from its seed.
//!
//! Decoder inputs are seed-corpus inputs under byte mutations, or random bytes. Trace
//! inputs are built as traces (biased toward the boundaries the targets judge) and then
//! encoded, with a mutation now and then so the parsers see damaged layouts too.

use netcore_proto::token::{TokenFields, seal_token_fields};
use netcore_proto::wire::{ConnectRequest, Key, SEALED_TOKEN_MAX};

use crate::engine::{
    Choice, ConnEvent, ConnTrace, InitState, KeyDir, LIMIT_53, PINNED_TOKEN_KEY, PROTOCOL_ID,
    ReceiverEvent, ReceiverTrace, ReplayOp, SERVER_ENTROPY_PER_TOKEN, TraceToken,
};
use crate::seeds::Seed;
use crate::target::Target;
use crate::traces;

/// A splitmix64 stream.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A stream from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 bits.
    pub const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n`; the empty range `0..0` gives 0.
    pub const fn below(&mut self, n: u64) -> u64 {
        match n {
            0 => 0,
            _ => self.next_u64() % n,
        }
    }

    /// An index into a collection of `len` items; an empty one gives 0, which its `get`
    /// refuses.
    pub const fn index(&mut self, len: usize) -> usize {
        // usize is at most 64 bits on every supported target, so both casts are exact: the
        // remainder is below `len`.
        self.below(len as u64) as usize
    }

    /// A u8 in `0..n`.
    pub const fn u8_below(&mut self, n: u8) -> u8 {
        self.below(n as u64).to_le_bytes()[0]
    }

    /// A u16 in `0..n`.
    pub const fn u16_below(&mut self, n: u16) -> u16 {
        low16(self.below(n as u64))
    }

    /// A u32 in `0..n`.
    pub const fn u32_below(&mut self, n: u32) -> u32 {
        low32(self.below(n as u64))
    }

    /// True with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    /// A byte.
    pub fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    /// A u16.
    pub fn u16(&mut self) -> u16 {
        let [a, b, ..] = self.next_u64().to_le_bytes();
        u16::from_le_bytes([a, b])
    }

    /// A u32.
    pub fn u32(&mut self) -> u32 {
        let [a, b, c, d, ..] = self.next_u64().to_le_bytes();
        u32::from_le_bytes([a, b, c, d])
    }

    /// `n` random bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }

    /// A fixed array of random bytes.
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        for b in &mut a {
            *b = self.byte();
        }
        a
    }

    /// One of `items`.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.index(items.len()))
    }
}

/// The low 16 bits.
const fn low16(v: u64) -> u16 {
    let [a, b, ..] = v.to_le_bytes();
    u16::from_le_bytes([a, b])
}

/// The low 32 bits.
const fn low32(v: u64) -> u32 {
    let [a, b, c, d, ..] = v.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// A length that a generator keeps far below 2³², as a u32.
fn len32(len: usize) -> u32 {
    low32(len as u64)
}

/// Bytes that sit on decoder boundaries.
const INTERESTING: [u8; 12] = [
    0, 1, 2, 0x0F, 0x10, 0x7F, 0x80, 0x81, 0xA5, 0x5A, 0xFE, 0xFF,
];

/// Applies one to four byte mutations.
pub fn mutate(rng: &mut Rng, data: &mut Vec<u8>) {
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        match rng.below(7) {
            0 if !data.is_empty() => {
                let i = rng.index(data.len());
                if let Some(b) = data.get_mut(i) {
                    *b ^= 1 << rng.below(8);
                }
            }
            1 if !data.is_empty() => {
                let i = rng.index(data.len());
                let v = INTERESTING.get(rng.index(INTERESTING.len())).copied();
                if let (Some(b), Some(v)) = (data.get_mut(i), v) {
                    *b = v;
                }
            }
            2 => {
                let i = rng.index(data.len() + 1);
                let v = rng.byte();
                data.insert(i.min(data.len()), v);
            }
            3 if !data.is_empty() => {
                let i = rng.index(data.len());
                data.remove(i);
            }
            4 => {
                let keep = rng.index(data.len() + 1);
                data.truncate(keep);
            }
            5 => {
                let n = rng.index(9);
                let more = rng.bytes(n);
                data.extend(more);
            }
            _ => {
                if let Some(b) = data.last_mut() {
                    *b = if rng.chance(1, 2) { 0xA5 } else { 0x5A };
                }
            }
        }
    }
}

/// An input for `target`: a mutated seed of that target, random bytes, or (for the trace
/// targets) a generated trace.
#[must_use]
pub fn input(rng: &mut Rng, target: Target, seeds: &[Seed]) -> Vec<u8> {
    let structured = match target {
        Target::ReplayOps => Some(traces::encode_replay_ops(&replay_ops(rng))),
        Target::ReliableReceiverTrace => traces::encode_receiver_trace(&receiver_trace(rng)).ok(),
        Target::ConnTrace => traces::encode_conn_trace(&conn_trace(rng)).ok(),
        Target::TokenOpenRandom if rng.chance(1, 2) => token_open(rng),
        Target::ClientToken if rng.chance(1, 3) => client_token(rng),
        _ => None,
    };
    if let Some(mut data) = structured {
        if rng.chance(1, 5) {
            mutate(rng, &mut data);
        }
        return data;
    }
    let own: Vec<&Seed> = seeds.iter().filter(|s| s.target == target).collect();
    if rng.chance(1, 8) || own.is_empty() {
        let n = rng.index(64);
        return rng.bytes(n);
    }
    let mut data = match own.get(rng.index(own.len())) {
        Some(s) => s.data.clone(),
        None => Vec::new(),
    };
    mutate(rng, &mut data);
    data
}

// ------------------------------------------------------------------------------------
// tokens

fn sealed(rng: &mut Rng, nonce: &[u8; 12], expires_at: u32, address: &[u8]) -> Option<Vec<u8>> {
    let pinned = Key::from_bytes(PINNED_TOKEN_KEY);
    let c2s = Key::from_bytes(rng.array());
    let s2c = Key::from_bytes(rng.array());
    let user_data = {
        let n = rng.index(8);
        rng.bytes(n)
    };
    let mut out = vec![0u8; SEALED_TOKEN_MAX];
    let n = seal_token_fields(
        &pinned,
        nonce,
        PROTOCOL_ID,
        expires_at,
        &TokenFields {
            client_id: rng.u32(),
            address,
            c2s_key: &c2s,
            s2c_key: &s2c,
            user_data: &user_data,
        },
        &mut out,
    )
    .ok()?;
    out.truncate(n);
    Some(out)
}

/// A `0x09` input sealed under the pinned key, opened against the right or a wrong
/// expected address, expiry or nonce.
fn token_open(rng: &mut Rng) -> Option<Vec<u8>> {
    let nonce: [u8; 12] = rng.array();
    let expires_at = rng.u32();
    let address: &[u8] = if rng.chance(1, 2) {
        b"pub:1"
    } else {
        b"\xef\xbb\xbfx"
    };
    let token = sealed(rng, &nonce, expires_at, address)?;
    let expected: &[u8] = if rng.chance(3, 4) { address } else { b"pub:2" };
    let mut out = nonce.to_vec();
    if rng.chance(1, 8)
        && let Some(b) = out.first_mut()
    {
        *b ^= 1;
    }
    out.extend_from_slice(&PROTOCOL_ID.to_le_bytes());
    let exp = if rng.chance(1, 8) {
        expires_at.wrapping_add(1)
    } else {
        expires_at
    };
    out.extend_from_slice(&exp.to_le_bytes());
    out.extend_from_slice(&len32(expected.len()).to_le_bytes());
    out.extend_from_slice(expected);
    out.extend(token);
    Some(out)
}

/// A `0x0A` client token of plausible shape.
fn client_token(rng: &mut Rng) -> Option<Vec<u8>> {
    let nonce: [u8; 12] = rng.array();
    let expires_at = rng.u32();
    let sealed = sealed(rng, &nonce, expires_at, b"pub:1")?;
    let mut out = PROTOCOL_ID.to_le_bytes().to_vec();
    out.extend_from_slice(&rng.u32().to_le_bytes());
    out.extend_from_slice(&rng.u32().to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend(var_bytes(&sealed));
    out.push(1);
    let n = 1 + rng.index(4);
    out.extend(var_bytes(&rng.bytes(n)));
    out.extend(rng.bytes(64));
    Some(out)
}

fn var_u(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let [low, ..] = (v & 0x7F).to_le_bytes();
        v >>= 7;
        if v == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

fn var_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = var_u(len32(b.len()));
    out.extend_from_slice(b);
    out
}

// ------------------------------------------------------------------------------------
// 0x0C

/// Replay ops around a moving H, with the 2⁵³ boundary and the window's edges.
fn replay_ops(rng: &mut Rng) -> Vec<ReplayOp> {
    let n = rng.index(40);
    let mut h: u64 = if rng.chance(1, 4) {
        LIMIT_53 - 1 - rng.below(600)
    } else {
        rng.below(1 << 20)
    };
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        let c = match rng.below(10) {
            0 => LIMIT_53.wrapping_add(rng.below(3)).wrapping_sub(1),
            1 => rng.next_u64(),
            2 => h.wrapping_sub(255),
            3 => h.wrapping_sub(256),
            4 => h.wrapping_add(rng.below(300)),
            _ => h.wrapping_add(rng.below(600)).wrapping_sub(300),
        };
        if rng.chance(1, 3) {
            h = c;
        }
        ops.push(if rng.chance(1, 2) {
            ReplayOp::Check(c)
        } else {
            ReplayOp::Commit(c)
        });
    }
    ops
}

// ------------------------------------------------------------------------------------
// 0x0D

/// A Data plaintext's body: a few messages, valid or slightly not.
fn body(rng: &mut Rng, next_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let n = rng.index(5);
    for _ in 0..n {
        match rng.below(6) {
            0 | 1 => {
                out.push(0);
                let len = rng.index(6);
                out.extend(var_bytes(&rng.bytes(len)));
            }
            2..=4 => {
                let id_off = match rng.below(6) {
                    0 => 1024,
                    1 => 1023,
                    _ => rng.below(4),
                };
                let id = low32(next_id.wrapping_add(id_off));
                let is_final = rng.chance(1, 2);
                out.push(if is_final { 2 } else { 1 });
                out.extend(var_u(id));
                let len = if rng.chance(1, 10) {
                    0
                } else {
                    1 + rng.index(5)
                };
                out.extend(var_bytes(&rng.bytes(len)));
            }
            _ => out.push(rng.byte()),
        }
    }
    if rng.chance(1, 30) {
        out.resize(1167 + rng.index(3), 0);
    }
    out
}

/// A receiver trace from a new connection or a valid initial state, with tx events and
/// Data plaintexts whose seqs and acks sit near the state's edges.
fn receiver_trace(rng: &mut Rng) -> ReceiverTrace {
    let init = if rng.chance(1, 2) {
        let n = if rng.chance(1, 4) {
            rng.below(1 << 20)
        } else {
            rng.below(400)
        };
        let acked = n - rng.below(n.min(300) + 1);
        let has_remote = acked > 0 || rng.chance(1, 2);
        let next_expected = if !has_remote {
            0
        } else if rng.chance(1, 5) {
            (1 << 32) - rng.below(2)
        } else {
            rng.below(50)
        };
        Some(InitState {
            n,
            acked,
            has_remote,
            remote_seq: if has_remote { rng.u16() } else { 0 },
            bits: if has_remote { rng.u32() } else { 0 },
            next_expected,
        })
    } else {
        None
    };
    let mut sent = init.map_or(0, |i| i.n);
    let mut remote = init.map_or(0, |i| u64::from(i.remote_seq));
    let mut next_id = init.map_or(0, |i| i.next_expected);
    let events_n = rng.index(12);
    let mut events = Vec::with_capacity(events_n);
    for _ in 0..events_n {
        if rng.chance(1, 4) {
            let count = match rng.below(8) {
                0 => 32767,
                1 => rng.u16_below(40_000),
                _ => 1 + rng.u16_below(40),
            };
            sent = sent.wrapping_add(u64::from(count));
            events.push(ReceiverEvent::Tx { count });
            continue;
        }
        let seq = match rng.below(6) {
            0 => remote.wrapping_sub(32),
            1 => remote.wrapping_sub(33),
            2 => remote,
            3 => remote.wrapping_add(32),
            _ => remote.wrapping_add(1 + rng.below(3)),
        };
        if rng.chance(2, 3) {
            remote = seq;
        }
        let ack = match rng.below(5) {
            0 => sent.wrapping_add(1),
            1 => 65535,
            2 => sent.wrapping_sub(rng.below(300)),
            _ => sent,
        };
        let seq16 = low16(seq);
        let ack16 = low16(ack);
        let mut plaintext = seq16.to_le_bytes().to_vec();
        plaintext.extend_from_slice(&ack16.to_le_bytes());
        plaintext.extend_from_slice(&rng.u32().to_le_bytes());
        plaintext.extend(body(rng, next_id));
        if rng.chance(1, 3) {
            next_id = next_id.wrapping_add(1);
        }
        if rng.chance(1, 20) {
            plaintext.truncate(rng.index(8));
        }
        events.push(ReceiverEvent::Rx { plaintext });
    }
    ReceiverTrace {
        max_message: match rng.below(4) {
            0 => 0,
            1 => 1 << 20,
            _ => rng.u32_below(64),
        },
        init,
        events,
    }
}

// ------------------------------------------------------------------------------------
// 0x0E

const BASE_EXPIRES_AT: u32 = 1_700_000_030;

/// A connection trace in the style of the WP6 review's generator: one to four tokens with
/// colliding clientIds and nonces now and then, Unix times near the token-time
/// boundaries, and events biased toward completing handshakes.
fn conn_trace(rng: &mut Rng) -> ConnTrace {
    let pub_addr = b"pub:1".to_vec();
    let token_count = 1 + rng.u8_below(4);
    let n = usize::from(token_count);
    let tokens: Vec<TraceToken> = (0..token_count)
        .map(|j| TraceToken {
            client_id: rng.u32_below(3),
            expires_at: if rng.chance(15, 100) {
                BASE_EXPIRES_AT
                    .wrapping_add(rng.u32_below(40))
                    .wrapping_sub(20)
            } else {
                BASE_EXPIRES_AT
            },
            nonce: if rng.chance(1, 10) && j > 0 {
                [j; 12]
            } else {
                rng.array()
            },
            address: if rng.chance(8, 100) {
                b"other".to_vec()
            } else {
                pub_addr.clone()
            },
            c2s_key: rng.array(),
            s2c_key: rng.array(),
            user_data: {
                let k = rng.index(5);
                rng.bytes(k)
            },
            client_entropy: match rng.below(5) {
                0 => [0xFF; 8],
                1 => [0; 8],
                _ => rng.array(),
            },
        })
        .collect();
    let server_entropy = if rng.chance(1, 5) {
        vec![0xFF; SERVER_ENTROPY_PER_TOKEN * n]
    } else {
        rng.bytes(SERVER_ENTROPY_PER_TOKEN * n)
    };
    let base_ms = u64::from(BASE_EXPIRES_AT) * 1000;
    let mut unix = base_ms - 20_000;
    let m = 1 + rng.index(30);
    let mut events = Vec::with_capacity(m);
    // Often complete some handshakes first, so the events reach connected state: the
    // server takes client j's ConnectRequest (initial transmit j) from address j mod 3 + 1,
    // the client takes the Challenge, and the server the ChallengeResponse.
    if rng.chance(2, 3) {
        for j in 0..token_count {
            if rng.chance(1, 3) {
                continue;
            }
            let source = j % 3 + 1;
            events.push(ConnEvent {
                target: 0,
                source,
                unix: Some(unix),
                choice: Choice::Replay {
                    index: u16::from(j),
                },
            });
            events.push(ConnEvent {
                target: j + 1,
                source: 0,
                unix: None,
                choice: Choice::Deliver,
            });
            events.push(ConnEvent {
                target: 0,
                source,
                unix: Some(unix),
                choice: Choice::Deliver,
            });
            // Then, now and then, a Data at the server and one at the client, each twice
            // with one seq (ACCEPT, then IGNORE-AFTER-AUTH) at fresh counters.
            if rng.chance(1, 2) {
                let seq = 1 + rng.u16_below(3);
                let mut plaintext = seq.to_le_bytes().to_vec();
                plaintext.extend_from_slice(&[0; 6]);
                for k in 0..2u64 {
                    let counter = (1 << 52) + 2 * rng.below(1 << 20) + k;
                    let to_server = rng.chance(1, 2);
                    events.push(ConnEvent {
                        target: if to_server { 0 } else { j + 1 },
                        source: if to_server { source } else { 0 },
                        unix: to_server.then_some(unix),
                        choice: Choice::Seal {
                            ty: 3,
                            counter,
                            token: j,
                            key: if to_server { KeyDir::C2s } else { KeyDir::S2c },
                            plaintext: plaintext.clone(),
                        },
                    });
                }
            }
        }
    }
    for _ in 0..m {
        let target = rng.u8_below(token_count + 1);
        let bias = rng.chance(1, 2);
        let source = if rng.chance(3, 4) {
            if target == 0 {
                1 + rng.u8_below(token_count.min(3))
            } else {
                0
            }
        } else {
            rng.u8_below(4)
        };
        match rng.below(100) {
            0..=4 => unix = base_ms - 1 - rng.below(3),
            5..=7 => unix = base_ms + rng.below(3),
            8..=9 => unix = base_ms - 35_000 + rng.below(3),
            10..=11 => unix = base_ms - 35_001,
            12..=29 => unix += rng.below(500),
            _ => {}
        }
        let choice = match rng.below(100) {
            0..=39 => Choice::Deliver,
            40..=57 => Choice::Replay {
                index: rng.u16_below(8),
            },
            58..=65 => Choice::Corrupt {
                index: rng.u16_below(8),
                offset: rng.u16_below(50),
                xor: 1 + rng.u8_below(255),
            },
            66..=81 => seal_choice(rng, target, source, token_count, bias),
            82..=91 => Choice::Disconnect {
                token: rng.u8_below(token_count),
            },
            _ => Choice::Raw {
                bytes: match rng.below(10) {
                    0..=2 => Vec::new(),
                    3..=4 => vec![0; 1201],
                    // Sealing never fails here; were it to, an empty raw datagram is
                    // itself one of the cases.
                    5 => raw_connect_request(rng).unwrap_or_default(),
                    _ => {
                        let k = rng.index(150);
                        rng.bytes(k)
                    }
                },
            },
        };
        events.push(ConnEvent {
            target,
            source,
            unix: (target == 0).then_some(unix),
            choice,
        });
    }
    ConnTrace {
        max_ttl: 30_000,
        public_address: pub_addr,
        max_c2s: 16_384,
        tokens,
        server_entropy,
        events,
    }
}

/// A ConnectRequest for a token the header does not hold, sealed under the pinned key.
fn raw_connect_request(rng: &mut Rng) -> Option<Vec<u8>> {
    let nonce: [u8; 12] = rng.array();
    let sealed = sealed(rng, &nonce, BASE_EXPIRES_AT, b"pub:1")?;
    let req = ConnectRequest::new(PROTOCOL_ID, BASE_EXPIRES_AT, nonce, &sealed).ok()?;
    let mut out = vec![0u8; req.encoded_len()];
    let len = req.encode(&mut out).ok()?;
    out.truncate(len);
    Some(out)
}

fn seal_choice(rng: &mut Rng, target: u8, source: u8, token_count: u8, bias: bool) -> Choice {
    let ty = if rng.chance(7, 10) {
        3
    } else {
        rng.u8_below(6)
    };
    let plaintext = if ty == 3 {
        let seq = 1 + rng.u16_below(4);
        let ack: u16 = match rng.below(4) {
            0 | 1 => 0,
            2 => 1,
            _ => 65535,
        };
        let bits: u32 = if ack == 65535 { 0xFFFF_FFFF } else { 0 };
        let msgs: &[u8] = match rng.below(4) {
            0 => &[0, 2, 7, 8],
            1 => &[2, 0, 1, 9],
            2 => &[9],
            _ => &[],
        };
        if rng.chance(1, 10) {
            let k = rng.index(8);
            rng.bytes(k)
        } else {
            let mut p = seq.to_le_bytes().to_vec();
            p.extend_from_slice(&ack.to_le_bytes());
            p.extend_from_slice(&bits.to_le_bytes());
            p.extend_from_slice(msgs);
            p
        }
    } else {
        let k = if rng.chance(1, 2) { 16 } else { rng.index(20) };
        rng.bytes(k)
    };
    let counter = match rng.below(20) {
        0..=7 => rng.below(1 << 52),
        8..=9 => LIMIT_53,
        10 => LIMIT_53 - 1,
        11 => u64::MAX,
        _ if bias => (1 << 52) + rng.below(1 << 30),
        _ => rng.below(1000),
    };
    // Biased: the token whose handshake prefix used this source, or the client's own.
    let token = if bias && target > 0 {
        target - 1
    } else if bias && source >= 1 && source <= token_count {
        source - 1
    } else {
        rng.u8_below(token_count)
    };
    let key = if bias {
        if target == 0 {
            KeyDir::C2s
        } else {
            KeyDir::S2c
        }
    } else if rng.chance(1, 2) {
        KeyDir::C2s
    } else {
        KeyDir::S2c
    };
    Choice::Seal {
        ty,
        counter,
        token,
        key,
        plaintext,
    }
}
