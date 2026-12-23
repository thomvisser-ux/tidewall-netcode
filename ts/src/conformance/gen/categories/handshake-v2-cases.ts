import { HS_SERVER } from '../../oracle/handshake-v2.ts';
import { GeneratorError, RecordSet, bytes, concat, fill, omitted } from '../record.ts';
import { CLIENT_AT, FOREIGN_AT, OTHER_AT, SERVER_AT, Scenario, blobPin, cookiePin, resultJson, traceJson, type Setup } from './handshake-v2.ts';

/**
 * C8v2's `handshake_trace_v2` cases (`hs2-`; handshake.md §7's M2-WP14 list and §6's traces marked
 * WP14, each guard with its positive control). Under the reference policy the scheduler is the
 * null one, so a server sends no Data and a client stays `responding`: a connection is the
 * server's `Connected`, and the client's is `kp-`'s and `mg-`'s, whose traces seal Data.
 *
 * - a: a full handshake connects with the token's identity; two identities, two connections.
 * - b: the stateless property: between Challenge and ChallengeResponse, only the used-token entry.
 * - c: cookie mode forced on and off; a live tag whose MAC fails is counted and answered.
 * - d: pacing and the Challenge cap.
 * - e: T2: a 1199- or 1201-byte request draws nothing; no answer is larger than its request.
 * - f: T4: a request replayed from a second source never reaches the token; its control.
 * - g: T5: a response replayed after its connection closed, from elsewhere, after a restart; the
 *   blob lifetime's edge, inclusive; the control is the response's own first use.
 * - h: T6: another attempt's Challenge fails the echo; its control.
 * - i: T30: a token for another address set, sharing the epoch key, is ignored; its control.
 * - j: T8: a flip in each field class never connects; each with the unflipped control.
 * - k: T13: a burst of junk Challenges with the right echo delays the real one by one interval.
 * - l: T14: forged CookieReplies before the real one do not deny the attempt.
 * - m: T23: `identity_refused` reaches the client typed.
 * - n: T24: `incompatible` (a `simId` mismatch) reaches the client typed.
 * - o: the other Refuse reasons, and which of them record a used-token entry.
 * - p: `refused_since` and `capacity` at the ChallengeResponse.
 * - q: supersede: `Closed(old, superseded)` before `Connected(new)`; a replacement at capacity.
 * - r: T25b: one identity's fifth token evicts its oldest entry; another identity still joins.
 * - s: refused entropy draws: the datagram counts as never received.
 * - t: token time: an expired token, and one past `maxTtl` and the skew.
 * - u: a connection idle past the timeout closes, its Disconnect copies at the next poll.
 */

const PID = bytes(0x02, 0x00, 0x50, 0x4d);
/** Field offsets (H.3). */
const CR = { protocolId: 1, keyId: 5, expiresAt: 9, nonce: 13, clientRandom: 25, share: 57, cookieTag: 89, cookie: 90, token: 106, padding: 700 } as const;
const CH = { cid: 5, clientRandom: 13, cookieTag: 45, serverShare: 94 } as const;
const CS = { cid: 5, blob: 14 } as const;

function one(o: Partial<Setup> = {}): Setup {
  return { clients: [{ nonce: 5, player: 0xb2 }], ...o };
}

export function handshakeTraceV2Records(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, note: string, build: () => Scenario): void => {
    if (omitted(name)) return;
    let s: Scenario;
    try {
      s = build();
    } catch (e) {
      if (e instanceof GeneratorError) throw new GeneratorError(e.code, `${name}: ${e.message}`);
      throw e;
    }
    set.add({ case: name, in: traceJson(s.trace), out: { results: s.results.map(resultJson) }, note });
  };
  const expectConnections = (s: Scenario, n: number): void => {
    if (s.last().connections.length !== n) throw new GeneratorError('unexpected_verdict', `${s.last().connections.length} connections, built to ${n}`);
  };

  // a
  add('hs2-a-1', 'a full handshake: the server connects with the token’s allocation, identity and userData', () => {
    const s = new Scenario(one());
    s.connect(0);
    s.handshake(0);
    expectConnections(s, 1);
    return s;
  });
  add('hs2-a-2', 'two identities, two connections, each its own CID', () => {
    const s = new Scenario({ rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    s.handshake(0);
    s.handshake(1, OTHER_AT);
    expectConnections(s, 2);
    return s;
  });
  // b
  add('hs2-b-1', 'the stateless property: after the Challenge, only the used-token entry', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    expectConnections(s, 0);
    if (s.last().tokens.length !== 1) throw new GeneratorError('unexpected_verdict', 'the entry');
    return s;
  });
  add('hs2-b-2', 'a resent request: a second Challenge, the entry’s count 2, still no connection', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.advance(100);
    const [again] = s.clientPoll(0);
    s.toServer(again!, CLIENT_AT, 'accept');
    expectConnections(s, 0);
    return s;
  });
  // c
  add('hs2-c-1', 'cookie mode on: a CookieReply first, nothing recorded; the cookie’s request draws the Challenge', () => {
    const s = new Scenario(one({ cookie: 'always' }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [reply] = s.toServer(req!, CLIENT_AT, 'ignore');
    s.toClient(reply!, 0, 'accept');
    s.handshake(0);
    expectConnections(s, 1);
    return s;
  });
  add('hs2-c-2', 'cookie mode off: the first request draws the Challenge', () => {
    const s = new Scenario(one({ cookie: 'never' }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    return s;
  });
  add('hs2-c-3', 'a live cookie tag whose MAC fails: counted bad_cookie and answered with a fresh CookieReply; the good cookie passes', () => {
    const s = new Scenario(one({ cookie: 'always' }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [reply] = s.toServer(req!, CLIENT_AT, 'ignore');
    s.toClient(reply!, 0, 'accept');
    const [withCookie] = s.clientPoll(0);
    s.toServer(withCookie!, CLIENT_AT, 'ignore', { offset: CR.cookie, xor: 1 });
    s.toServer(withCookie!, CLIENT_AT, 'accept');
    return s;
  });
  // d
  add('hs2-d-1', 'inside the pacing interval: challenge_pacing', () => {
    const s = new Scenario(one({ challengePacingMs: 250 }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.advance(249);
    s.toServer(req!, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-d-2', 'at the pacing interval: answered', () => {
    const s = new Scenario(one({ challengePacingMs: 250 }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.advance(250);
    s.toServer(req!, CLIENT_AT, 'accept');
    return s;
  });
  add('hs2-d-3', 'a cap of 2 Challenges: the third request is challenge_cap', () => {
    const s = new Scenario(one({ challengeCap: 2 }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.toServer(req!, CLIENT_AT, 'accept');
    s.toServer(req!, CLIENT_AT, 'ignore');
    return s;
  });
  // e
  add('hs2-e-1', 'a 1199-byte request draws nothing (size), nor does a 1201-byte one', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const full = s.datagram(req!);
    s.inject(HS_SERVER, CLIENT_AT, full.subarray(0, 1199), 'ignore');
    s.inject(HS_SERVER, CLIENT_AT, concat(full, bytes(0)), 'ignore');
    s.toServer(req!, CLIENT_AT, 'accept');
    return s;
  });
  add('hs2-e-2', 'T2: a CookieReply and a Refuse are smaller than their request, a Challenge its size', () => {
    const s = new Scenario({ cookie: 'always', rows: [{ player: 0xb2 }, { player: 0xb3, request: 'server_full' }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    const [req] = s.clientPoll(0);
    const [reply] = s.toServer(req!, CLIENT_AT, 'ignore');
    s.toClient(reply!, 0, 'accept');
    const [req2] = s.clientPoll(0);
    s.toServer(req2!, CLIENT_AT, 'accept');
    const [other] = s.clientPoll(1);
    const [reply1] = s.toServer(other!, OTHER_AT, 'ignore');
    s.toClient(reply1!, 1, 'accept');
    const [other2] = s.clientPoll(1);
    s.toServer(other2!, OTHER_AT, 'refuse');
    return s;
  });
  // f
  add('hs2-f-1', 'T4: the request replayed from a second source is token_elsewhere, and opens no token', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.advance(300);
    s.toServer(req!, OTHER_AT, 'ignore');
    return s;
  });
  add('hs2-f-2', 'T4’s control: the first source, at the same instant, is answered', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'accept');
    s.advance(300);
    s.toServer(req!, OTHER_AT, 'ignore');
    s.toServer(req!, CLIENT_AT, 'accept');
    return s;
  });
  // g
  const supersede = (): { s: Scenario; resp: number } => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb2, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    const resp = s.handshake(0);
    s.handshake(1, OTHER_AT);
    return { s, resp };
  };
  add('hs2-g-1', 'T5: a response replayed after its connection closed (superseded) is token_consumed', () => {
    const { s, resp } = supersede();
    s.toServer(resp, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-g-2', 'T5: a response replayed from elsewhere is address_mismatch', () => {
    const s = new Scenario(one());
    s.connect(0);
    const resp = s.handshake(0);
    s.toServer(resp, OTHER_AT, 'ignore');
    return s;
  });
  add('hs2-g-3', 'T5: a response replayed after a restart is blob_open: the restarted server has other blob keys', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const [resp] = s.toClient(ch!, 0, 'accept');
    s.restart(cookiePin(1, 0x44), blobPin(0, 0x55));
    s.toServer(resp!, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-g-4', 'T5’s control: the response’s first use connects', () => {
    const s = new Scenario(one());
    s.connect(0);
    s.handshake(0);
    expectConnections(s, 1);
    return s;
  });
  add('hs2-g-5', 'a blob one millisecond past its lifetime (5001 ms) is blob_expired', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const [resp] = s.toClient(ch!, 0, 'accept');
    s.advance(5001);
    s.toServer(resp!, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-g-7', 'H.3: the blob key rotates at 2^32 seals (no period): the second Challenge seals under a new key, and a blob of the old one still opens', () => {
    const s = new Scenario({ blob: blobPin(0, 0x33, 2 ** 32 - 1), rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3 }] });
    for (const c of [0, 1]) s.connect(c);
    const [r0] = s.clientPoll(0);
    const [r1] = s.clientPoll(1);
    const [ch0] = s.toServer(r0!, CLIENT_AT, 'accept');
    const [ch1] = s.toServer(r1!, CLIENT_AT, 'accept');
    const [resp0] = s.toClient(ch0!, 0, 'accept');
    const [resp1] = s.toClient(ch1!, 1, 'accept');
    s.toServer(resp0!, CLIENT_AT, 'accept');
    s.toServer(resp1!, CLIENT_AT, 'accept');
    expectConnections(s, 2);
    return s;
  });
  add('hs2-g-8', 'the seal-limit rotation from tag 255: the new blob key is tag 0, a plain u8', () => {
    const s = new Scenario({ blob: blobPin(255, 0x33, 2 ** 32 - 1), rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3 }] });
    for (const c of [0, 1]) s.connect(c);
    const [r0] = s.clientPoll(0);
    const [r1] = s.clientPoll(1);
    s.toServer(r0!, CLIENT_AT, 'accept');
    const [ch1] = s.toServer(r1!, CLIENT_AT, 'accept');
    const [resp1] = s.toClient(ch1!, 1, 'accept');
    s.toServer(resp1!, CLIENT_AT, 'accept');
    expectConnections(s, 1);
    return s;
  });
  add('hs2-g-6', 'a blob at exactly its lifetime (5000 ms) is within it: the response connects', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const [resp] = s.toClient(ch!, 0, 'accept');
    s.advance(5000);
    s.toServer(resp!, CLIENT_AT, 'accept');
    return s;
  });
  // Retention ends strictly after the blob lifetime, where step 5 stops accepting (review IDX-1): an expired
  // token's entry at exactly the lifetime still answers its response, whether or not the server polls (and
  // TS frees, Rust housekeeps) at that instant. Token time passes the token's expiry by an injected byte.
  for (const [name, poll] of [['hs2-g-9', true], ['hs2-g-10', false]] as const) {
    add(name, `an expired token's entry at exactly the blob lifetime is retained: its response connects${poll ? ' (a server poll at that instant)' : ''}`, () => {
      const s = new Scenario(one({ clients: [{ nonce: 5, player: 0xb2, ttl: 1 }] }));
      s.connect(0);
      const [req] = s.clientPoll(0);
      const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
      const [resp] = s.toClient(ch!, 0, 'accept');
      s.advance(4500);
      s.serverPoll();
      s.advance(500);
      s.inject(HS_SERVER, CLIENT_AT, bytes(0), 'ignore');
      if (poll) s.serverPoll();
      s.toServer(resp!, CLIENT_AT, 'accept');
      return s;
    });
  }
  // h
  add('hs2-h-1', 'T6: another attempt’s Challenge fails the echo at the client', () => {
    const s = new Scenario({ rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    s.clientPoll(0);
    const [req1] = s.clientPoll(1);
    const [ch1] = s.toServer(req1!, OTHER_AT, 'accept');
    s.toClient(ch1!, 0, 'ignore');
    return s;
  });
  add('hs2-h-2', 'T6’s control: its own Challenge is accepted', () => {
    const s = new Scenario({ rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    s.clientPoll(0);
    const [req1] = s.clientPoll(1);
    const [ch1] = s.toServer(req1!, OTHER_AT, 'accept');
    s.toClient(ch1!, 0, 'ignore');
    s.toClient(ch1!, 1, 'accept');
    return s;
  });
  // i
  add('hs2-i-1', 'T30: a token for another address set, sharing the epoch key, is wrong_address', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2, set: FOREIGN_AT }] });
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-i-2', 'T30’s control: a token for this address set is answered', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2, set: FOREIGN_AT }, { nonce: 6, player: 0xb2 }] });
    s.connect(0);
    s.connect(1);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'ignore');
    const [req1] = s.clientPoll(1);
    s.toServer(req1!, CLIENT_AT, 'accept');
    return s;
  });
  // j
  const flipRequest = (name: string, what: string, offset: number, code: string): void => {
    add(name, `T8: the request’s ${what} flipped draws no Challenge; the unflipped request does`, () => {
      const s = new Scenario(one());
      s.connect(0);
      const [req] = s.clientPoll(0);
      s.toServer(req!, CLIENT_AT, code, { offset, xor: 1 });
      s.toServer(req!, CLIENT_AT, 'accept');
      return s;
    });
  };
  flipRequest('hs2-j-1', 'protocolId', CR.protocolId, 'ignore');
  flipRequest('hs2-j-2', 'keyId', CR.keyId, 'ignore');
  flipRequest('hs2-j-3', 'expiresAt', CR.expiresAt, 'ignore');
  flipRequest('hs2-j-4', 'nonce', CR.nonce, 'ignore');
  flipRequest('hs2-j-5', 'client_share', CR.share, 'ignore');
  flipRequest('hs2-j-6', 'sealed token', CR.token + 100, 'ignore');
  flipRequest('hs2-j-7', 'padding', CR.padding, 'ignore');
  const flipChallenge = (name: string, what: string, offset: (len: number) => number): void => {
    add(name, `T8: the Challenge’s ${what} flipped is ignored at the client; the unflipped one is accepted`, () => {
      const s = new Scenario(one());
      s.connect(0);
      const [req] = s.clientPoll(0);
      const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
      s.toClient(ch!, 0, 'ignore', { offset: offset(s.datagram(ch!).length), xor: 1 });
      s.toClient(ch!, 0, 'accept');
      return s;
    });
  };
  flipChallenge('hs2-j-8', 'CID', () => CH.cid);
  flipChallenge('hs2-j-9', 'client_random', () => CH.clientRandom);
  flipChallenge('hs2-j-10', 'server_share', () => CH.serverShare);
  flipChallenge('hs2-j-11', 'tag', (n) => n - 1);
  const flipResponse = (name: string, what: string, offset: (len: number) => number): void => {
    add(name, `T8: the ChallengeResponse’s ${what} flipped never connects; the unflipped one does`, () => {
      const s = new Scenario(one());
      s.connect(0);
      const [req] = s.clientPoll(0);
      const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
      const [resp] = s.toClient(ch!, 0, 'accept');
      s.toServer(resp!, CLIENT_AT, 'ignore', { offset: offset(s.datagram(resp!).length), xor: 1 });
      expectConnections(s, 0);
      s.toServer(resp!, CLIENT_AT, 'accept');
      return s;
    });
  };
  flipResponse('hs2-j-12', 'CID', () => CS.cid);
  flipResponse('hs2-j-13', 'blob', () => CS.blob + 20);
  flipResponse('hs2-j-14', 'counter', (n) => n - 24);
  flipResponse('hs2-j-15', 'tag', (n) => n - 1);
  // k
  add('hs2-k-1', 'T13: junk Challenges with the right echo: two reach the DH (challenge_open), the rest and the real one are challenge_budget; one interval later the real one is accepted', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const last = s.datagram(ch!).length - 1;
    for (let i = 0; i < 5; i++) s.toClient(ch!, 0, 'ignore', { offset: last, xor: 1 + i });
    s.toClient(ch!, 0, 'ignore');
    s.advance(100);
    s.toClient(ch!, 0, 'accept');
    return s;
  });
  add('hs2-k-2', 'T13’s control: one junk Challenge leaves the interval’s budget for the real one', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    s.toClient(ch!, 0, 'ignore', { offset: s.datagram(ch!).length - 1, xor: 1 });
    s.toClient(ch!, 0, 'accept');
    return s;
  });
  // l
  add('hs2-l-1', 'T14: five forged CookieReplies, then the real one: the client sends the real cookie and connects', () => {
    const s = new Scenario(one({ cookie: 'always' }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [reply] = s.toServer(req!, CLIENT_AT, 'ignore');
    const clientRandom = fill(32, () => 5);
    for (let i = 0; i < 5; i++) s.inject(0, SERVER_AT, concat(bytes(0x51), PID, clientRandom, bytes(1), fill(16, () => 0xe0 + i)), 'accept');
    s.toClient(reply!, 0, 'accept');
    s.handshake(0);
    expectConnections(s, 1);
    return s;
  });
  add('hs2-l-2', 'T14: a forged CookieReply’s cookie, once sent, is answered by a fresh CookieReply (bad_cookie); the client still connects', () => {
    const s = new Scenario(one({ cookie: 'always' }));
    s.connect(0);
    s.clientPoll(0);
    s.inject(0, SERVER_AT, concat(bytes(0x51), PID, fill(32, () => 5), bytes(1), fill(16, () => 0xe0)), 'accept');
    const [forged] = s.clientPoll(0);
    const [fresh] = s.toServer(forged!, CLIENT_AT, 'ignore');
    s.toClient(fresh!, 0, 'accept');
    s.advance(100);
    s.handshake(0);
    expectConnections(s, 1);
    return s;
  });
  // m, n, o
  const refusal = (name: string, note: string, o: Partial<Setup>, spec = { nonce: 5, player: 0xb2 } as Setup['clients'][number]): void => {
    add(name, note, () => {
      const s = new Scenario({ ...o, clients: [spec] });
      s.connect(0);
      const [req] = s.clientPoll(0);
      const [refuse] = s.toServer(req!, CLIENT_AT, 'refuse');
      s.toClient(refuse!, 0, 'accept');
      return s;
    });
  };
  refusal('hs2-m-1', 'T23: identity_refused reaches the client typed, and records no entry', { rows: [{ player: 0xb2, request: 'identity_refused' }] });
  refusal('hs2-m-2', 'an identity with no row in a known allocation: identity_refused', { rows: [{ player: 0xb3 }] });
  refusal('hs2-n-1', 'T24: a simId that is not the allocation’s: incompatible, after the local steps, recording the entry', { rows: [{ player: 0xb2, simId: fill(32, () => 0xc4) }] });
  refusal('hs2-o-1', 'rejoin_backoff carries its retryAfterMs to the client', { rows: [{ player: 0xb2, request: 'rejoin_backoff', retryAfterMs: 1500 }] });
  refusal('hs2-o-2', 'a token for an allocation the server does not host: allocation_unknown', {}, { nonce: 5, player: 0xb2, allocation: 0xa9 });
  refusal('hs2-o-3', 'session_full, a step-16 reason: the entry is recorded', { rows: [{ player: 0xb2, request: 'session_full' }] });
  refusal('hs2-o-4', 'server_full, a step-16 reason: the entry is recorded', { rows: [{ player: 0xb2, request: 'server_full' }] });
  // p
  add('hs2-p-1', 'refused_since at the response: dropped, never refused; once admitted again, the response connects', () => {
    const s = new Scenario(one());
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const [resp] = s.toClient(ch!, 0, 'accept');
    s.admission(0, 'admit', 'refused_since');
    s.toServer(resp!, CLIENT_AT, 'ignore');
    s.admission(0, 'admit', 'admit');
    s.toServer(resp!, CLIENT_AT, 'accept');
    return s;
  });
  add('hs2-p-2', 'capacity at the response: another identity at a full server is dropped', () => {
    const s = new Scenario({ maxConnections: 1, rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb3, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    s.handshake(0);
    const [req] = s.clientPoll(1);
    const [ch] = s.toServer(req!, OTHER_AT, 'accept');
    const [resp] = s.toClient(ch!, 1, 'accept');
    s.toServer(resp!, OTHER_AT, 'ignore');
    expectConnections(s, 1);
    return s;
  });
  // q
  add('hs2-q-1', 'supersede: the old connection’s Closed (superseded) comes before the new Connected', () => supersede().s);
  add('hs2-q-2', 'at maxConnections 1 the superseding connection counts as a replacement', () => {
    const s = new Scenario({ maxConnections: 1, clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb2, source: OTHER_AT }] });
    s.connect(0);
    s.connect(1);
    s.handshake(0);
    s.handshake(1, OTHER_AT);
    expectConnections(s, 1);
    return s;
  });
  // r
  add('hs2-r-1', 'T25b: an identity’s fifth token evicts its oldest entry; that response is dropped; another identity joins', () => {
    const clients = [5, 6, 7, 8, 9].map((n) => ({ nonce: n, player: 0xb2 }));
    const s = new Scenario({ rows: [{ player: 0xb2 }, { player: 0xb3 }], clients: [...clients, { nonce: 10, player: 0xb3, source: OTHER_AT }] });
    const responses: number[] = [];
    for (let c = 0; c < 5; c++) {
      s.connect(c);
      const [req] = s.clientPoll(c);
      const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
      const [resp] = s.toClient(ch!, c, 'accept');
      responses.push(resp!);
    }
    if (s.last().tokens.length !== 4) throw new GeneratorError('unexpected_verdict', `${s.last().tokens.length} entries, built to 4`);
    s.toServer(responses[0]!, CLIENT_AT, 'ignore');
    s.connect(5);
    s.handshake(5, OTHER_AT);
    expectConnections(s, 1);
    return s;
  });
  // An entry past H.6's retention neither counts toward a step-15 cap nor is chosen for eviction (review
  // C-contract-2; PROTOCOL v2 erratum): X (ttl 1 s) is past it once B's request raises token time, so D is
  // the identity's fourth live entry and A (ttl 20 s), the oldest, is not evicted.
  for (const [name, poll] of [['hs2-r-2', false], ['hs2-r-3', true]] as const) {
    add(name, `T25b with a retention-expired entry: it does not count toward the identity cap${poll ? ' (a server poll after B)' : ' (no poll before the check)'}`, () => {
      const ttls = [20, 1, 20, 20, 20];
      const s = new Scenario({ clients: ttls.map((ttl, n) => ({ nonce: 5 + n, player: 0xb2, ttl })) });
      const req: number[] = [];
      for (let c = 0; c < 5; c++) {
        s.connect(c);
        req.push(s.clientPoll(c)[0]!);
      }
      s.toServer(req[0]!, CLIENT_AT, 'accept');
      s.toServer(req[1]!, CLIENT_AT, 'accept');
      s.advance(6000);
      s.serverPoll();
      s.toServer(req[2]!, CLIENT_AT, 'accept');
      if (poll) s.serverPoll();
      s.toServer(req[3]!, CLIENT_AT, 'accept');
      s.toServer(req[4]!, CLIENT_AT, 'accept');
      if (s.last().tokens.length !== 4) throw new GeneratorError('unexpected_verdict', `${name}: ${s.last().tokens.length} live entries, built to 4 (A kept, X absent)`);
      return s;
    });
  }
  // s
  add('hs2-s-1', 'a refused Challenge draw (69 bytes left): entropy_refused, token time not raised, no entry', () => {
    const s = new Scenario(one({ serverEntropy: fill(69, (i) => i + 1) }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'entropy_refused');
    return s;
  });
  add('hs2-s-2', 'a refused Refuse draw (31 bytes left): entropy_refused', () => {
    const s = new Scenario(one({ serverEntropy: fill(31, (i) => i + 1), rows: [{ player: 0xb2, request: 'server_full' }] }));
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'entropy_refused');
    return s;
  });
  add('hs2-s-3', 'a client’s refused 64-byte draw: entropy_refused, the client still idle; connect again draws nothing new', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2, entropy: fill(63, () => 5) }] });
    s.connect(0, 'entropy_refused');
    s.connect(0, 'entropy_refused');
    return s;
  });
  add('hs2-s-5', 'a refused blob-key rotation draw at the seal limit (31 bytes left after a Challenge): entropy_refused', () => {
    const s = new Scenario({ blob: blobPin(0, 0x33, 2 ** 32 - 1), serverEntropy: fill(70 + 31, (i) => (i % 251) + 1), clients: [{ nonce: 5, player: 0xb2 }, { nonce: 6, player: 0xb2 }] });
    for (const c of [0, 1]) s.connect(c);
    const [r0] = s.clientPoll(0);
    const [r1] = s.clientPoll(1);
    s.toServer(r0!, CLIENT_AT, 'accept');
    s.toServer(r1!, CLIENT_AT, 'entropy_refused');
    return s;
  });
  // A refused draw changes nothing (H.5; review C-new-1): step 15 frees no entry past retention before the
  // draw. X (ttl 1 s) is past it at A's token time; A's 70-byte draw is refused, so X stays, in both stacks.
  for (const [name, same] of [['hs2-s-6', false], ['hs2-s-7', true]] as const) {
    add(name, `a refused Challenge draw with an entry past retention present (${same ? 'the same identity' : 'another identity'}): the record unchanged`, () => {
      const s = new Scenario({
        serverEntropy: fill(70 + 69, (i) => (i % 251) + 1),
        rows: [{ player: 0xb2 }, { player: 0xb3 }],
        clients: [
          { nonce: 5, player: same ? 0xb2 : 0xb3, ttl: 1, source: OTHER_AT },
          { nonce: 6, player: 0xb2 },
        ],
      });
      for (const c of [0, 1]) s.connect(c);
      const [x] = s.clientPoll(0);
      const [a] = s.clientPoll(1);
      s.toServer(x!, OTHER_AT, 'accept');
      s.advance(6000);
      const before = JSON.stringify(s.last().tokens);
      s.toServer(a!, CLIENT_AT, 'entropy_refused');
      if (JSON.stringify(s.last().tokens) !== before || s.last().tokens.length !== 1) {
        throw new GeneratorError('unexpected_verdict', `${name}: the refused draw changed the record: ${before} to ${JSON.stringify(s.last().tokens)}`);
      }
      return s;
    });
  }
  add('hs2-s-4', 'connect on a client past idle, and disconnect once closed: not_connected', () => {
    const s = new Scenario(one());
    s.connect(0);
    s.connect(0, 'not_connected');
    s.disconnect(0);
    s.disconnect(0, 'not_connected');
    return s;
  });
  // t
  add('hs2-t-1', 'an expired token (token time at expiresAt × 1000) is token_time', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2, ttl: 1 }] });
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.advance(1000);
    s.toServer(req!, CLIENT_AT, 'ignore');
    return s;
  });
  add('hs2-t-2', 'a token whose expiresAt is past token time + maxTtl + TOKEN_SKEW (35 s): token_time; at 35 s: answered', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2, ttl: 36 }, { nonce: 6, player: 0xb2, ttl: 35 }] });
    s.connect(0);
    s.connect(1);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'ignore');
    const [req1] = s.clientPoll(1);
    s.toServer(req1!, CLIENT_AT, 'accept');
    return s;
  });
  // u
  add('hs2-u-1', 'a connection idle past the 5000 ms timeout closes (inactivity), its Disconnect copies at that poll', () => {
    const s = new Scenario(one());
    s.connect(0);
    s.handshake(0);
    s.advance(5001);
    s.serverPoll();
    expectConnections(s, 0);
    return s;
  });
  return set;
}
