import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../../src/core/bytes.ts';
import { NetClientV2 } from '../../src/net/client-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { HS_UDP, TEST_PROTOCOL_ID_V2, encodeCookieReply, encodeRefusePlaintext } from '../../src/net/wire-v2.ts';
import type { ClientTokenV2 } from '../../src/security/token-v2.ts';
import { TOKEN_SEALED } from '../../src/net/wire-v2.ts';
import { fixture, kTok } from './client-fixture.ts';
import { CountingEntropy, SERVER, SERVER_ADDR } from './rig.ts';

/**
 * H.7's client paths on the bytes: the test plays the server, with the keys, so every authenticated
 * malformation the real server never sends is reachable (V1, V9).
 */

describe('H.7: an authenticated Challenge (V9)', () => {
  test('a good one: responding, and the response goes at once', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.challenge(), 0), 'accept');
    assert.equal(f.c.state, 'responding');
    assert.equal(f.sent.at(-1)![0], 0x53);
    assert.deepEqual(f.c.canonicalState().window, { H: 0, committed: [0] });
  });

  test('a non-zero plaintext is FATAL `challenge_malformed`', () => {
    const f = fixture();
    const size = HS_UDP - (1 + 4 + 8 + 32 + 1 + 16 + 32 + 32 + 1 + 20) - 16;
    const plaintext = new Uint8Array(size);
    plaintext[size - 1] = 1;
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ plaintext }), 0), 'fatal');
    assert.deepEqual(f.c.closeReason, { reason: 'challenge_malformed', origin: 'local' });
  });

  test('a size other than the request\'s is FATAL `challenge_malformed`', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ size: HS_UDP - 1 }), 0), 'fatal');
    assert.deepEqual(f.c.closeReason, { reason: 'challenge_malformed', origin: 'local' });
  });

  test('what does not authenticate is `challenge_open`; a wrong echo `echo`; a share under suite 2 `malformed`', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ forge: true }), 0), 'ignore');
    assert.equal(f.c.counters.challenge_open, 1);
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ random: new Uint8Array(32) }), 0), 'ignore');
    assert.equal(f.c.counters.echo, 1);
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ cookieTag: 9, cookie: new Uint8Array(16).fill(1) }), 0), 'ignore');
    assert.equal(f.c.counters.echo, 2, 'a cookie this client never sent');
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ share: new Uint8Array(32).fill(1) }), 0), 'ignore');
    assert.equal(f.c.counters.malformed, 1);
    assert.equal(f.c.handleDatagram(SERVER, new Uint8Array(40).fill(0x52), 0), 'ignore');
    assert.equal(f.c.counters.malformed, 2);
    assert.equal(f.c.state, 'requesting');
  });

  test('the Challenge budget: 2 per 100 ms interval reach the DH, the third does not, and the next interval refills', () => {
    const f = fixture();
    const junk = (): Uint8Array => f.challenge({ forge: true });
    for (let i = 0; i < 2; i++) f.c.handleDatagram(SERVER, junk(), 10);
    assert.equal(f.c.counters.challenge_open, 2);
    f.c.handleDatagram(SERVER, junk(), 10);
    assert.equal(f.c.counters.challenge_budget, 1);
    assert.equal(f.c.counters.challenge_open, 2);
    f.c.handleDatagram(SERVER, junk(), 109);
    assert.equal(f.c.counters.challenge_budget, 2, 'still the same interval');
    f.c.handleDatagram(SERVER, junk(), 110);
    assert.equal(f.c.counters.challenge_open, 3, 'exactly 100 ms on, a fresh interval');
    assert.equal(f.c.handleDatagram(SERVER, f.challenge(), 111), 'accept', 'junk delays the real Challenge by at most an interval');
  });

  test('the Challenge answering a held cookie\'s request authenticates under that request\'s transcript', () => {
    const f = fixture();
    const cookie = new Uint8Array(16).fill(7);
    f.c.handleDatagram(SERVER, encodeCookieReply({ protocolId: TEST_PROTOCOL_ID_V2, clientRandom: f.clientRandom, cookieTag: 3, cookie }), 0);
    f.c.update(0);
    const withCookie = f.sent.at(-1)!;
    assert.equal(withCookie[89], 3);
    assert.equal(f.c.handleDatagram(SERVER, f.challenge({ cookieTag: 3, cookie, req: withCookie }), 1), 'accept');
  });
});

describe('H.7: Refuse (V1)', () => {
  test('a known reason abandons with `refused`; rejoin_backoff carries its retry', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.refuse(encodeRefusePlaintext({ reason: 3, retryAfterMs: 7 })), 0), 'accept');
    assert.deepEqual(f.c.closeReason, { reason: 'refused', refuse: 3, known: true, retryAfterMs: 7, origin: 'peer' });
    const g = fixture();
    g.c.handleDatagram(SERVER, g.refuse(encodeRefusePlaintext({ reason: 4 })), 0);
    assert.deepEqual(g.c.closeReason, { reason: 'refused', refuse: 4, known: true, origin: 'peer' });
  });

  test('an unknown reason is a generic refusal, whatever follows it', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.refuse(new Uint8Array([9, 1, 2])), 0), 'accept');
    assert.deepEqual(f.c.closeReason, { reason: 'refused', refuse: 9, known: false, origin: 'peer' });
  });

  test('V1: an empty plaintext, or one malformed for a known reason, is FATAL `refuse_malformed`', () => {
    for (const plain of [new Uint8Array(0), new Uint8Array([3]), new Uint8Array([1, 0]), new Uint8Array([0x80, 0])]) {
      const f = fixture();
      assert.equal(f.c.handleDatagram(SERVER, f.refuse(plain), 0), 'fatal');
      assert.deepEqual(f.c.closeReason, { reason: 'refuse_malformed', origin: 'local' });
    }
  });

  test('what does not open is `refuse_open`; a wrong echo `echo`; neither ends the attempt', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, f.refuse(new Uint8Array([1]), { forge: true }), 0), 'ignore');
    assert.equal(f.c.counters.refuse_open, 1);
    f.c.handleDatagram(SERVER, f.refuse(new Uint8Array([1]), { random: new Uint8Array(32) }), 0);
    f.c.handleDatagram(SERVER, f.refuse(new Uint8Array([1]), { cookieTag: 2, cookie: new Uint8Array(16).fill(1) }), 0);
    assert.equal(f.c.counters.echo, 2);
    f.c.handleDatagram(SERVER, new Uint8Array(20).fill(0x54), 0);
    assert.equal(f.c.counters.malformed, 1);
    assert.equal(f.c.state, 'requesting');
  });
});

describe('H.7: CookieReply and the requests a client holds', () => {
  const reply = (f: ReturnType<typeof fixture>, n: number): Uint8Array => encodeCookieReply({ protocolId: TEST_PROTOCOL_ID_V2, clientRandom: f.clientRandom, cookieTag: n, cookie: new Uint8Array(16).fill(n) });

  test('the next request carries the newest cookie, at once', () => {
    const f = fixture();
    assert.equal(f.c.handleDatagram(SERVER, reply(f, 5), 0), 'accept');
    const n = f.sent.length;
    f.c.update(0);
    assert.equal(f.sent.length, n + 1);
    assert.equal(f.sent.at(-1)![89], 5);
    assert.equal(f.c.handleDatagram(SERVER, encodeCookieReply({ protocolId: TEST_PROTOCOL_ID_V2, clientRandom: new Uint8Array(32), cookieTag: 6, cookie: new Uint8Array(16) }), 0), 'ignore');
    assert.equal(f.c.counters.echo, 1);
    assert.equal(f.c.handleDatagram(SERVER, new Uint8Array(20).fill(0x51), 0), 'ignore');
    assert.equal(f.c.counters.malformed, 1);
  });

  test('one immediate send per attempt: a burst of forged replies sends one request, the rest wait for the tick (V10)', () => {
    const f = fixture();
    const n = f.sent.length;
    for (let i = 0; i < 1000; i++) {
      assert.equal(f.c.handleDatagram(SERVER, reply(f, (i % 250) + 1), 0), 'accept');
      f.c.update(0);
    }
    assert.equal(f.sent.length, n + 1);
    f.c.update(99);
    assert.equal(f.sent.length, n + 1);
    f.c.update(100);
    assert.equal(f.sent.length, n + 2);
    assert.equal(f.sent.at(-1)![89], (999 % 250) + 1, 'the tick carries the newest');
  });

  test('its protocol id is exposed, not judged (H.7): only `decodes` and the echo', () => {
    const f = fixture();
    const wrong = encodeCookieReply({ protocolId: TEST_PROTOCOL_ID_V2 ^ 1, clientRandom: f.clientRandom, cookieTag: 5, cookie: new Uint8Array(16).fill(5) });
    assert.equal(f.c.handleDatagram(SERVER, wrong, 0), 'accept');
    f.c.update(0);
    assert.equal(f.sent.at(-1)![89], 5, 'the next request carries it');
    assert.equal(f.c.counters.malformed, 0);
  });

  test('it keeps its 4 newest: the oldest cookie\'s request is forgotten, so its echo no longer counts', () => {
    const f = fixture();
    const requests: Uint8Array[] = [];
    let t = 0;
    for (let n = 1; n <= 5; n++) {
      f.c.handleDatagram(SERVER, reply(f, n), t);
      f.c.update(t);
      requests.push(f.sent.at(-1)!);
      t += 100; // one cookie-triggered send per attempt (V10): the rest go at the tick
    }
    const answer = (n: number, at: number): string => f.c.handleDatagram(SERVER, f.refuse(new Uint8Array([9]), { cookieTag: n, cookie: new Uint8Array(16).fill(n), req: requests[n - 1]! }), at);
    assert.equal(answer(1, t), 'ignore');
    assert.equal(f.c.counters.echo, 1);
    assert.equal(answer(2, t), 'accept', 'the second is the oldest it still holds');
  });
});

describe('the client\'s clocks and gate', () => {
  test('requests resend every 100 ms exactly; 5,000 ms without an authenticated packet abandons, not before', () => {
    const f = fixture();
    const n = f.sent.length;
    f.c.update(99);
    assert.equal(f.sent.length, n);
    f.c.update(100);
    assert.equal(f.sent.length, n + 1);
    f.c.update(5000);
    assert.equal(f.c.state, 'requesting');
    f.c.update(5001);
    assert.deepEqual(f.c.closeReason, { reason: 'handshake_timeout', origin: 'local' });
  });

  test('a response resends every 100 ms at successive counters', () => {
    const f = fixture();
    f.c.handleDatagram(SERVER, f.challenge(), 0);
    const n = f.sent.length;
    const first = f.sent.at(-1)!;
    f.c.update(99);
    assert.equal(f.sent.length, n);
    f.c.update(100);
    const second = f.sent.at(-1)!;
    assert.equal(f.sent.length, n + 1);
    const counterOf = (d: Uint8Array): number => new DataView(d.buffer, d.byteOffset).getUint32(d.length - 24, true);
    assert.deepEqual([counterOf(first), counterOf(second)], [0, 1]);
  });

  test('the gate: wrong source first, then type, then state, at each state', () => {
    const f = fixture();
    const short = new Uint8Array(40).fill(0x40);
    assert.equal(f.c.handleDatagram('10.0.0.9:1', short, 0), 'ignore');
    assert.equal(f.c.counters.wrong_source, 1);
    assert.equal(f.c.handleDatagram(SERVER, short, 0), 'ignore');
    assert.equal(f.c.counters.state, 1);
    for (const b of [0x50, 0x53, 0x55, 0x3f, 0x44]) f.c.handleDatagram(SERVER, new Uint8Array(40).fill(b), 0);
    assert.equal(f.c.counters.wrong_type, 5);
    assert.equal(f.c.handleDatagram(SERVER, new Uint8Array(1201), 0), 'ignore');
    assert.equal(f.c.handleDatagram(SERVER, new Uint8Array(0), 0), 'ignore');
    assert.equal(f.c.counters.size, 2);
    f.c.disconnect();
    assert.equal(f.c.handleDatagram(SERVER, short, 0), 'ignore');
    assert.equal(f.c.counters.state, 2);
  });

  test('responding: long-header types are `state`; a short header too short for its CID is `malformed`; another CID `unknown_cid`', () => {
    const f = fixture();
    f.c.handleDatagram(SERVER, f.challenge(), 0);
    assert.equal(f.c.handleDatagram(SERVER, f.challenge(), 0), 'ignore');
    assert.equal(f.c.counters.state, 1);
    assert.equal(f.c.handleDatagram(SERVER, new Uint8Array(10).fill(0x40), 0), 'ignore');
    assert.equal(f.c.counters.malformed, 1);
    const wrong = new Uint8Array(40);
    wrong[0] = 0x40;
    assert.equal(f.c.handleDatagram(SERVER, wrong, 0), 'ignore');
    assert.equal(f.c.counters.unknown_cid, 1);
    const shortCid = new Uint8Array(20);
    shortCid[0] = 0x40;
    shortCid.fill(1, 1, 9);
    assert.equal(f.c.handleDatagram(SERVER, shortCid, 0), 'ignore');
    assert.equal(f.c.counters.malformed, 2, 'the right CID, under the 27-byte floor');
  });

  test('the entry and address are checked at construction', () => {
    const net = new SimNetwork(2);
    const token: ClientTokenV2 = { protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 1, entries: [{ addrSet: SERVER_ADDR, suite: 2, keyId: 1, nonce: new Uint8Array(12), sealedToken: new Uint8Array(TOKEN_SEALED), kTok }] };
    const make = (o: object): NetClientV2 => new NetClientV2({ socket: net.createSocket(`10.0.0.${Object.keys(o).length + 50}:1`), token, serverAddress: SERVER, now: () => 0, protocolEntropy: new CountingEntropy(), maxServerToClient: 1, ...o });
    assert.throws(() => make({ serverAddress: '10.0.0.77:5000' }));
    assert.throws(() => make({ entry: 1, handshakeTimeoutMs: 1 }));
    assert.ok(new ByteWriter(1).length === 0);
  });
});
