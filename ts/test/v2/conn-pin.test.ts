import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { NetClientV2 } from '../../src/net/client-v2.ts';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { ConfigError } from '../../src/core/config.ts';
import { DEFAULT_POLICY_V2 } from '../../src/net/policy-v2.ts';
import { PollErrorV2, ReliableEndpointV2, SendErrorV2 } from '../../src/net/reliable-v2.ts';
import { HS_UDP, PacketTypeV2, encodeChallengeHead, encodeClosePlaintext, encodeConnectRequestV2, sealShort } from '../../src/net/wire-v2.ts';
import { nextSecret, packetKey } from '../../src/security/keys-v2.ts';
import { withTestHooks } from '../../src/security/test-seam.ts';
import { TOKEN_SKEW_MS } from '../../src/security/token.ts';
import type { ClientTokenV2 } from '../../src/security/token-v2.ts';
import { CLIENT, OTHER, SERVER, UNIX0, connectedPair, pingOf, rig, serverConn, type Rig } from './rig.ts';

/** H.6, H.7, H.9 and C7v2 at the server and the client, for the sites the mutant sweep found unpinned. */

const request = (t: ClientTokenV2, over: { cookieTag?: number; cookie?: Uint8Array } = {}): Uint8Array => {
  const e = t.entries[0]!;
  return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: new Uint8Array(32).fill(9), clientShare: new Uint8Array(32), cookieTag: over.cookieTag ?? 0, cookie: over.cookie ?? new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
};
const send = (r: Rig, data: Uint8Array, from = CLIENT, now = r.net.now): string => r.server.handleDatagram(from, data, now, UNIX0 + now);

/** Runs `f` with every endpoint's poll throwing `error`. */
function withPollThrowing(error: Error, f: () => void): void {
  const original = ReliableEndpointV2.prototype.pollPacket;
  ReliableEndpointV2.prototype.pollPacket = () => {
    throw error;
  };
  try {
    f();
  } finally {
    ReliableEndpointV2.prototype.pollPacket = original;
  }
}

const hidden = <T>(x: unknown): T => x as T;
const flushOf = (e: unknown): number => hidden<{ scheduler: { inner: { flushInterval: number } } }>(e).scheduler.inner.flushInterval;

describe('C7v2 the local closes, server', () => {
  test('inactivity: exactly the timeout stays; a millisecond more closes', () => {
    const r = rig({ timeoutMs: 5000 });
    connectedPair(r);
    const last = hidden<{ byId: Map<number, { lastReceiveAt: number }> }>(r.server).byId.values().next().value!.lastReceiveAt;
    const closes: string[] = [];
    r.server.onClose = (_c, why) => void closes.push(why.reason);
    r.server.update(last + 5000);
    assert.deepEqual(closes, []);
    r.server.update(last + 5001);
    assert.deepEqual(closes, ['inactivity']);
  });

  for (const [code, want] of [['congestion', 'congestion'], ['invalid_plan', 'internal'], ['counter_limit', 'exhausted:0'], ['send_limit', 'exhausted:1']] as const) {
    test(`a poll refused with ${code} closes ${want}`, () => {
      const r = rig();
      connectedPair(r);
      const closes: string[] = [];
      r.server.onClose = (_c, why) => void closes.push(why.reason === 'exhausted' ? `exhausted:${String(why.which)}` : why.reason);
      withPollThrowing(new PollErrorV2(code, 'planted'), () => r.server.update(r.net.now));
      assert.deepEqual(closes, [want]);
    });
  }

  for (const [name, error] of [['backward_time', new PollErrorV2('backward_time', 'p')], ['time_overflow', new PollErrorV2('time_overflow', 'p')], ['any other error', new TypeError('a bug')]] as const) {
    test(`a poll throwing ${name} closes nothing, and propagates`, () => {
      const r = rig();
      connectedPair(r);
      withPollThrowing(error, () => assert.throws(() => r.server.update(r.net.now), (e: unknown) => e === error));
      assert.equal(r.server.connections.length, 1);
    });
  }
});

describe('C4v2 rotation', () => {
  const rotating = (field: 'cookiePeriodMs' | 'blobPeriodMs', store: 'cookieKeys' | 'blobKeys') => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', [field]: 1000 }) });
    const startedAt = (): number => hidden<Record<string, { current: { startedAtMs: number } }>>(r.server)[store]!.current.startedAtMs;
    return { r, startedAt };
  };

  for (const [field, store] of [['cookiePeriodMs', 'cookieKeys'], ['blobPeriodMs', 'blobKeys']] as const) {
    test(`${store}: rotates at exactly its period, once, with one 32-byte draw`, () => {
      const { r, startedAt } = rotating(field, store);
      const draws = r.entropy.draws.length;
      r.server.update(999);
      assert.equal(r.entropy.draws.length, draws);
      assert.equal(startedAt(), 0);
      r.server.update(1000);
      assert.deepEqual(r.entropy.draws.slice(draws), [32]);
      assert.equal(startedAt(), 1000);
      r.server.update(1001);
      assert.equal(r.entropy.draws.length, draws + 1);
    });

    test(`${store}: a refused draw is counted, keeps the key, and tries again`, () => {
      const { r, startedAt } = rotating(field, store);
      r.entropy.refuse = true;
      r.server.update(1000);
      assert.equal(r.server.counters.entropy_refused, 1);
      assert.equal(startedAt(), 0);
      r.entropy.refuse = false;
      r.server.update(1001);
      assert.equal(startedAt(), 1001);
    });
  }

  test('a null period never rotates', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', cookiePeriodMs: null, blobPeriodMs: null }) });
    const draws = r.entropy.draws.length;
    r.server.update(10_000_000);
    assert.equal(r.entropy.draws.length, draws);
  });

  test('an ended epoch key goes at exactly end + maxTtl + skew, and one with no end stays', () => {
    const key = new Uint8Array(32).fill(1);
    const r = rig({ maxTtlMs: 1000, epochKeys: [{ keyId: 1, key, endMs: 100_000 }, { keyId: 2, key }] });
    const held = (id: number): boolean => hidden<{ epochKeys: Map<number, unknown> }>(r.server).epochKeys.has(id);
    const gone = 100_000 + 1000 + TOKEN_SKEW_MS;
    r.server.handleDatagram(CLIENT, new Uint8Array([0xff]), 1, gone - 1);
    r.server.update(1);
    assert.equal(held(1), true);
    r.server.handleDatagram(CLIENT, new Uint8Array([0xff]), 2, gone);
    r.server.update(2);
    assert.equal(held(1), false);
    assert.equal(held(2), true);
  });
});

describe('H.6 the used-token record, by identity', () => {
  const nonceOf = (t: ClientTokenV2): string => Buffer.from(t.entries[0]!.nonce).toString('hex');
  const holds = (r: Rig, t: ClientTokenV2): boolean => r.server.canonicalState().usedTokens.some((k) => k.key.endsWith(nonceOf(t)));

  test('an entry pruned from the record leaves its identity’s count', () => {
    const r = rig();
    const first = r.token();
    assert.equal(send(r, request(first)), 'accept');
    r.net.advance(15_000);
    const rest = [r.token(), r.token(), r.token()];
    for (const t of rest) assert.equal(send(r, request(t)), 'accept');
    r.net.advance(10_000);
    send(r, new Uint8Array([0xff])); // token time moves on a datagram
    r.server.update(r.net.now);
    assert.equal(holds(r, first), false, 'expired and past its blob lifetime');
    const more = [r.token(), r.token()];
    assert.equal(send(r, request(more[0]!)), 'accept');
    assert.ok(rest.every((t) => holds(r, t)), 'three are left, so a fourth evicts nothing');
    assert.equal(send(r, request(more[1]!)), 'accept');
    assert.equal(holds(r, rest[0]!), false, 'a fifth evicts the oldest still held');
    assert.equal(r.server.canonicalState().usedTokens.length, 4);
  });

  test('a consumed entry leaves its identity’s count and stays in the record', () => {
    const r = rig();
    const consumed = r.token();
    const c = r.client({ token: consumed });
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'connected');
    const others = [r.token(), r.token(), r.token(), r.token()];
    for (const t of others) assert.equal(send(r, request(t), OTHER), 'accept');
    assert.equal(holds(r, consumed), true);
    assert.ok(others.every((t) => holds(r, t)), 'four unconsumed evict nothing');
    assert.equal(send(r, request(r.token()), OTHER), 'accept');
    assert.equal(holds(r, others[0]!), false);
    assert.equal(holds(r, consumed), true, 'never the consumed one');
  });
});

describe('H.6 the used-token record, a consumption among others', () => {
  test('a token consumed with others held leaves those others counted', () => {
    const r = rig();
    const nonce = (t: ClientTokenV2): string => Buffer.from(t.entries[0]!.nonce).toString('hex');
    const holds = (t: ClientTokenV2): boolean => r.server.canonicalState().usedTokens.some((k) => k.key.endsWith(nonce(t)));
    const held = [r.token(), r.token(), r.token()];
    for (const t of held) assert.equal(send(r, request(t), OTHER), 'accept');
    const c = r.client({ token: r.token() });
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'connected');
    assert.equal(send(r, request(r.token()), OTHER), 'accept');
    assert.ok(held.every(holds), 'three held and one more is four');
    assert.equal(send(r, request(r.token()), OTHER), 'accept');
    assert.equal(holds(held[0]!), false, 'the fifth evicts the oldest');
  });
});

describe('H.7 at the server', () => {
  test('the reliable rate spends what it sends: one chunk from a bucket of 2,000 B, then none', () => {
    const r = rig();
    r.admission.connectionConfig = () => ({ maxServerToClient: 1 << 16, tickRate: 60, reliableRate: { bytesPerSecond: 1, depthBytes: 2000 } });
    connectedPair(r);
    r.sent.length = 0;
    r.server.send(r.server.connections[0]!, new Uint8Array(10_000), true);
    r.server.update(r.net.now + 5);
    assert.equal(r.sent.filter((d) => d.data.length > 1000).length, 1);
  });

  test('a cookie under a tag no period holds is no cookie: not counted bad, and answered', () => {
    const r = rig({ policy: { cookie: 'always' } });
    assert.equal(send(r, request(r.token(), { cookieTag: 99, cookie: new Uint8Array(16).fill(1) })), 'ignore');
    assert.equal(r.server.counters.bad_cookie, 0);
    assert.equal(r.server.answers.cookieReply, 1);
  });

  test('a blob of exactly its lifetime passes; a millisecond more is blob_expired', () => {
    const r = rig();
    r.admission.response = 'refused_since';
    const c = r.client();
    let cs: Uint8Array | undefined;
    const socket = hidden<{ socket: { send: (to: string, d: Uint8Array) => void } }>(c).socket;
    const orig = socket.send.bind(socket);
    socket.send = (to, d): void => {
      if (d[0] === 0x53) cs = d;
      orig(to, d);
    };
    c.connect();
    r.run(5, c);
    assert.notEqual(cs, undefined);
    const entry = [...hidden<{ entries: Map<string, { lastChallengeAt: number }> }>(r.server).entries.values()][0]!;
    const at = entry.lastChallengeAt + 5000;
    r.server.handleDatagram(CLIENT, cs!, at, UNIX0);
    assert.equal(r.server.counters.blob_expired, 0);
    r.server.handleDatagram(CLIENT, cs!, at + 1, UNIX0);
    assert.equal(r.server.counters.blob_expired, 1);
  });

  // Review IDX3-1: retention is measured on the same whole µs as step 5 (the blob's issuedAt), so a response
  // inside the lifetime at a sub-µs `now` connects whether or not an update freed what is past retention.
  test('retention and step 5 share whole microseconds: a response 0.4 µs past the lifetime in ms connects, with an update before it or not', () => {
    for (const update of [true, false]) {
      const r = rig();
      const c = r.client();
      let cs: Uint8Array | undefined;
      const socket = hidden<{ socket: { send: (to: string, d: Uint8Array) => void } }>(c).socket;
      const orig = socket.send.bind(socket);
      socket.send = (to, d): void => {
        if (d[0] === 0x53) cs = d; // the ChallengeResponse is held back
        else orig(to, d);
      };
      c.connect();
      r.run(5, c);
      assert.notEqual(cs, undefined);
      const entry = [...hidden<{ entries: Map<string, { lastChallengeAt: number; expiresAt: number }> }>(r.server).entries.values()][0]!;
      // 5000.0004 ms rounds to 5,000,000 µs: within the lifetime for step 5.
      const at = entry.lastChallengeAt + 5000.0004;
      const expired = entry.expiresAt * 1000;
      r.server.handleDatagram(OTHER, new Uint8Array([0xff]), at, expired); // token time past the token's expiry
      if (update) r.server.update(at);
      assert.equal(r.server.handleDatagram(CLIENT, cs!, at, expired), 'accept', `update ${update}`);
      assert.equal(r.server.counters.token_consumed, 0, `update ${update}`);
    }
  });

  test('a short packet of 11 bytes reaches the CID lookup; a sealed one of exactly 27 reaches the AEAD', () => {
    const r = rig();
    connectedPair(r);
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const short = (length: number, withCid: Uint8Array): Uint8Array => {
      const d = new Uint8Array(length);
      d[0] = PacketTypeV2.DataPhase0;
      d[9] = 0xe8; // counter 1,000: ahead of the window
      d[10] = 3;
      d.set(withCid, 1);
      return d;
    };
    send(r, short(10, cid));
    assert.equal(r.server.counters.malformed, 1);
    send(r, short(11, new Uint8Array(8).fill(0xee)));
    assert.equal(r.server.counters.unknown_cid, 1);
    assert.equal(r.server.counters.malformed, 1);
    send(r, short(26, cid));
    assert.equal(r.server.counters.malformed, 2);
    send(r, short(27, cid));
    assert.equal(r.server.counters.malformed, 2);
    assert.equal(r.server.counters.forged, 1);
  });

  test('a Disconnect at phase 1 is a Disconnect', () => {
    const r = rig();
    const p = connectedPair(r);
    const secret = hidden<{ sealed: { sendSecret: Uint8Array } }>(p.c).sealed.sendSecret;
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const data = sealShort('disconnect', 1, cid, 1000, packetKey(nextSecret(secret)), encodeClosePlaintext({ reason: 'closed' }));
    assert.equal(send(r, data), 'accept');
    assert.equal(r.server.connections.length, 0);
  });

  test('a connection that closes leaves its identity: the next one supersedes nothing', () => {
    const r = rig();
    const closes: string[] = [];
    r.server.onClose = (_c, why) => void closes.push(why.reason);
    const a = r.client();
    a.connect();
    r.run(60, a);
    a.disconnect();
    r.run(60, a);
    assert.deepEqual(closes, ['closed']);
    assert.equal(hidden<{ byIdentity: Map<string, unknown> }>(r.server).byIdentity.size, 0, 'or it would count as a replaced connection at the capacity check');
    const b = r.client({ socket: r.net.createSocket(OTHER) });
    b.connect();
    r.run(60, b);
    assert.equal(b.state, 'connected');
    assert.deepEqual(closes, ['closed']);
  });

  test('a superseded connection leaves its successor as the identity’s, and the next supersedes that one', () => {
    const r = rig();
    const closes: string[] = [];
    r.server.onClose = (_c, why) => void closes.push(why.reason);
    for (let i = 0; i < 3; i++) {
      const c = r.client({ socket: r.net.createSocket(`10.0.0.${10 + i}:4000`) });
      c.connect();
      r.run(60, c);
      assert.equal(c.state, 'connected');
    }
    assert.deepEqual(closes, ['superseded', 'superseded']);
    assert.equal(r.server.connections.length, 1);
  });

  test('the flush interval is the server’s option; 5 ms by default', () => {
    const endpointOf = (r: Rig): unknown => [...hidden<{ byId: Map<number, { endpoint: unknown }> }>(r.server).byId.values()][0]!.endpoint;
    const set = rig({ flushIntervalMs: 50 });
    connectedPair(set);
    assert.equal(flushOf(endpointOf(set)), 50);
    const plain = rig();
    const noFlush = hidden<{ o: { flushIntervalMs?: number } }>(plain.server).o;
    delete noFlush.flushIntervalMs;
    connectedPair(plain);
    assert.equal(flushOf(endpointOf(plain)), 5);
  });
});

describe('H.9 at their exact bytes', () => {
  /** A client gone to OTHER with `room` bytes left under H.9. */
  const away = (received: number) => {
    const r = rig();
    const p = connectedPair(r);
    assert.equal(p.inject(OTHER, pingOf(100)), 'accept');
    r.server.update(r.net.now);
    const u = serverConn(r).unvalidated as unknown as { received: number; sent: number; largest: number; challengeSent: boolean };
    assert.notEqual(u, null);
    u.received = received;
    u.sent = 0;
    u.largest = 1200;
    u.challengeSent = true;
    return { r, p, u };
  };

  test('a Disconnect fits a budget of exactly its size, and the rest are counted', () => {
    const { r, u } = away(0);
    u.received = 10; // 3 × 10 = 30, and a Disconnect is 1 byte plus its 27 is 28
    u.sent = 2;
    const sent = u.sent;
    r.server.send(r.server.connections[0]!, new Uint8Array(0), true);
    const before = r.server.counters.path_budget;
    hidden<{ closeConnection: (c: unknown, why: unknown, o: string, n: boolean) => void; byId: Map<number, unknown> }>(r.server).closeConnection([...hidden<{ byId: Map<number, unknown> }>(r.server).byId.values()][0], { reason: 'closed' }, 'local', true);
    assert.equal(u.sent, sent + 28);
    assert.equal(r.server.counters.path_budget, before + 2);
  });

  test('a room of exactly the smallest Data datagram still polls: an owed ack goes', () => {
    const { r, p, u } = away(11);
    p.inject(OTHER, pingOf(100)); // owed an answer
    u.received = 11; // 33 B
    u.sent = 0;
    r.net.advance(200); // well past S7
    r.server.update(r.net.now);
    assert.equal(u.sent, 33);
  });

  test('a room one byte short with a send due at exactly now is counted', () => {
    const { r, u } = away(0);
    u.received = 10;
    u.sent = -2 + 3; // room 29: under 33
    const before = r.server.counters.path_budget;
    r.net.advance(200);
    r.server.update(r.net.now);
    assert.equal(r.server.counters.path_budget, before + 1);
    assert.equal(u.sent, 1);
    r.server.update(r.net.now);
    assert.equal(r.server.counters.path_budget, before + 2, 'the deadline is now, since time has not moved');
  });

  test('a room too small is counted from exactly the deadline', () => {
    const { r, u } = away(0);
    u.received = 0;
    u.sent = 0;
    const endpoint = [...hidden<{ byId: Map<number, { endpoint: ReliableEndpointV2 }> }>(r.server).byId.values()][0]!.endpoint;
    const due = endpoint.nextDeadline()!;
    assert.ok(due > r.net.now);
    const before = r.server.counters.path_budget;
    r.server.update(due - 1);
    assert.equal(r.server.counters.path_budget, before);
    r.server.update(due);
    assert.equal(r.server.counters.path_budget, before + 1);
  });

  test('a receipt on the validated path renews its recency; one elsewhere does not', () => {
    const r = rig();
    const p = connectedPair(r);
    assert.equal(p.inject(CLIENT, pingOf(100)), 'accept');
    assert.equal(p.inject(OTHER, pingOf(100)), 'accept');
    r.net.advance(5000);
    assert.equal(p.inject(OTHER, pingOf(100)), 'accept');
    r.net.advance(2);
    p.inject(CLIENT, pingOf(100));
    assert.equal(serverConn(r).path, CLIENT);
    assert.notEqual(serverConn(r).unvalidated, null, 'the last receipt on the validated path is 5,002 ms old');
  });
});

describe('C7v2 and H.7 at the client', () => {
  const connected = (over: Parameters<Rig['client']>[0] = {}): { r: Rig; c: NetClientV2 } => {
    const r = rig();
    const { c } = connectedPair(r, over);
    return { r, c };
  };

  test('a clock gone backward on a received datagram is swallowed at the socket', () => {
    const r = rig();
    let now = 1000;
    const c = r.client({ now: () => now });
    c.connect(1000);
    now = 5;
    const peer = r.net.createSocket('9.9.9.9:1');
    peer.send(CLIENT, new Uint8Array(40));
    r.net.advance(100);
    assert.equal(c.state, 'requesting');
  });

  test('maxDatagram: exactly HS connects; one less is path_too_small; more connects', () => {
    for (const [maxDatagram, state] of [[HS_UDP - 1, 'disconnected'], [HS_UDP, 'requesting'], [1500, 'requesting']] as const) {
      const c = rig().client({ maxDatagram });
      c.connect(0);
      assert.equal(c.state, state, String(maxDatagram));
    }
    const c = rig().client();
    c.connect(0);
    assert.equal(c.state, 'requesting');
  });

  test('a refused reliable send closes only on ids_exhausted', () => {
    const { c } = connected();
    assert.throws(() => c.sendReliable(new Uint8Array(1 << 20)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'too_large');
    assert.equal(c.state, 'connected');
    const e = c.testOnlyEndpoint()!;
    e.sendReliable = () => {
      throw new SendErrorV2('ids_exhausted', 'planted');
    };
    assert.throws(() => c.sendReliable(new Uint8Array(1)), (x: unknown) => x instanceof SendErrorV2 && x.code === 'ids_exhausted');
    assert.deepEqual(c.closeReason, { reason: 'exhausted', which: 2, origin: 'local' });
  });

  test('sending is for a connected client only', () => {
    const { c } = connected();
    c.disconnect();
    assert.throws(() => c.sendReliable(new Uint8Array(1)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'not_connected');
    const idle = rig().client();
    assert.throws(() => idle.sendUnreliable(new Uint8Array(1)), (e: unknown) => e instanceof SendErrorV2 && e.code === 'not_connected');
  });

  test('an idle client’s update does nothing, however late', () => {
    const c = rig().client();
    c.update(10_000_000);
    assert.equal(c.state, 'idle');
    assert.equal(c.closeReason, undefined);
  });

  test('inactivity: exactly the timeout stays; a millisecond more closes', () => {
    const { c } = connected({ timeoutMs: 5000 });
    const last = hidden<{ lastAuthenticatedAt: number }>(c).lastAuthenticatedAt;
    c.update(last + 5000);
    assert.equal(c.state, 'connected');
    c.update(last + 5001);
    assert.deepEqual(c.closeReason, { reason: 'inactivity', origin: 'local' });
  });

  for (const [code, want] of [['congestion', { reason: 'congestion' }], ['invalid_plan', { reason: 'closed' }], ['counter_limit', { reason: 'exhausted', which: 0 }], ['send_limit', { reason: 'exhausted', which: 1 }]] as const) {
    test(`a poll refused with ${code} closes ${want.reason}`, () => {
      const { r, c } = connected();
      withPollThrowing(new PollErrorV2(code, 'planted'), () => c.update(r.net.now));
      assert.deepEqual(c.closeReason, { ...want, origin: 'local' });
    });
  }

  for (const [name, error] of [['backward_time', new PollErrorV2('backward_time', 'p')], ['time_overflow', new PollErrorV2('time_overflow', 'p')], ['any other error', new TypeError('a bug')]] as const) {
    test(`a poll throwing ${name} closes nothing, and propagates`, () => {
      const { r, c } = connected();
      withPollThrowing(error, () => assert.throws(() => c.update(r.net.now), (e: unknown) => e === error));
      assert.equal(c.state, 'connected');
    });
  }

  test('a Disconnect at phase 1 is a Disconnect', () => {
    const { r, c } = connected();
    const inner = hidden<{ cid: Uint8Array; sealed: { recvNext: Uint8Array } }>(c);
    const data = sealShort('disconnect', 1, inner.cid, 1000, inner.sealed.recvNext, encodeClosePlaintext({ reason: 'closed' }));
    assert.equal(c.handleDatagram(SERVER, data, r.net.now), 'accept');
    assert.deepEqual(c.closeReason, { reason: 'closed', origin: 'peer' });
    assert.equal(c.counters.close_malformed, 0);
  });

  test('a malformed close is counted, once', () => {
    const { r, c } = connected();
    const inner = hidden<{ cid: Uint8Array; sealed: { recvNext: Uint8Array } }>(c);
    const data = sealShort('disconnect', 1, inner.cid, 1000, inner.sealed.recvNext, new Uint8Array(0));
    assert.equal(c.handleDatagram(SERVER, data, r.net.now), 'accept');
    assert.equal(c.closeReason?.reason, 'close_malformed');
    assert.equal(c.counters.close_malformed, 1);
  });

  test('a short packet of 11 bytes reaches the CID check; a sealed one of exactly 27 reaches the AEAD', () => {
    const { r, c } = connected();
    const cid = hidden<{ cid: Uint8Array }>(c).cid;
    const short = (length: number, withCid: Uint8Array): Uint8Array => {
      const d = new Uint8Array(length);
      d[0] = PacketTypeV2.DataPhase0;
      d[9] = 0xe8; // counter 1,000: ahead of the window
      d[10] = 3;
      d.set(withCid, 1);
      return d;
    };
    c.handleDatagram(SERVER, short(10, cid), r.net.now);
    assert.equal(c.counters.malformed, 1);
    c.handleDatagram(SERVER, short(11, new Uint8Array(8).fill(0xee)), r.net.now);
    assert.equal(c.counters.unknown_cid, 1);
    assert.equal(c.counters.malformed, 1);
    c.handleDatagram(SERVER, short(26, cid), r.net.now);
    assert.equal(c.counters.malformed, 2);
    c.handleDatagram(SERVER, short(27, cid), r.net.now);
    assert.equal(c.counters.malformed, 2);
    assert.equal(c.counters.forged, 1);
  });

  test('a Challenge’s cookie field names a request held: tag and bytes both', () => {
    const r = rig();
    const c = r.client();
    c.connect(r.net.now);
    c.update(r.net.now);
    const clientRandom = hidden<{ clientRandom: Uint8Array }>(c).clientRandom;
    const challenge = (cookieTag: number, cookie: Uint8Array): Uint8Array => new Uint8Array([...encodeChallengeHead({ protocolId: hidden<{ protocolId: number }>(c).protocolId, cid: new Uint8Array(8), clientRandom, cookieTag, cookie, serverRandom: new Uint8Array(32), serverShare: new Uint8Array(32), blob: new Uint8Array(1) }), ...new Uint8Array(16)]);
    c.handleDatagram(SERVER, challenge(0, new Uint8Array(16).fill(1)), r.net.now);
    assert.equal(c.counters.echo, 1, 'tag 0 with a cookie');
    c.handleDatagram(SERVER, challenge(5, new Uint8Array(16)), r.net.now);
    assert.equal(c.counters.echo, 2, 'a tag with no cookie');
    assert.equal(c.counters.challenge_open, 0);
    c.handleDatagram(SERVER, challenge(0, new Uint8Array(16)), r.net.now);
    assert.equal(c.counters.challenge_open, 1, 'the request it did send');
  });

  test('the flush interval is the client’s option; 5 ms by default', () => {
    assert.equal(flushOf(connected({ flushIntervalMs: 50 }).c.testOnlyEndpoint()), 50);
    const r = rig();
    const c = r.client();
    delete hidden<{ o: { flushIntervalMs?: number } }>(c).o.flushIntervalMs;
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'connected');
    assert.equal(flushOf(c.testOnlyEndpoint()), 5);
  });

  test('a preset failure count reaches the client’s state', () => {
    const { c } = connected(withTestHooks({}, { failedVerifications: 7 }));
    assert.equal(hidden<{ sealed: { failedVerifications: number } }>(c).sealed.failedVerifications, 7);
  });

  test('the first Data is delivered with its connection', () => {
    const r = rig();
    r.server.onConnect = (conn) => r.server.send(conn, new Uint8Array([7]), false);
    const c = r.client();
    const got: number[][] = [];
    c.onMessage = (b) => void got.push([...b]);
    c.connect();
    r.run(60, c);
    assert.deepEqual(got, [[7]]);
  });

  test('a callback that closes the connection ends the packet', () => {
    const r = rig();
    const c = r.client();
    c.onConnect = () => c.disconnect();
    c.connect();
    r.run(60, c);
    assert.deepEqual(c.closeReason, { reason: 'closed', origin: 'local' });
  });

  test('a close sends its Disconnect exactly three times', () => {
    const { r, c } = connected();
    const socket = hidden<{ socket: { send: (to: string, d: Uint8Array) => void } }>(c).socket;
    let sent = 0;
    socket.send = (): void => void sent++;
    c.disconnect();
    assert.equal(sent, 3);
    void r;
  });

  test('canonicalState has no window before an attempt keys one, or after a close', () => {
    const idle = rig().client();
    assert.equal(idle.canonicalState().window, null);
    const { c } = connected();
    assert.notEqual(c.canonicalState().window, null);
    c.disconnect();
    assert.equal(c.canonicalState().window, null);
  });
});

describe('W12-R2-5, R2-6: closes and clocks, from a start that is not 0', () => {
  const hiddenEndpoint = (r: Rig): ReliableEndpointV2 => [...hidden<{ byId: Map<number, { endpoint: ReliableEndpointV2 }> }>(r.server).byId.values()][0]!.endpoint;

  test('server: a send refused with ids_exhausted closes exhausted (2)', () => {
    const r = rig();
    connectedPair(r);
    const closes: unknown[] = [];
    r.server.onClose = (_c, why) => void closes.push(why);
    hiddenEndpoint(r).sendReliable = () => {
      throw new SendErrorV2('ids_exhausted', 'planted');
    };
    assert.throws(() => r.server.send(r.server.connections[0]!, new Uint8Array(1), true), (e: unknown) => e instanceof SendErrorV2 && e.code === 'ids_exhausted');
    assert.deepEqual(closes, [{ reason: 'exhausted', which: 2, origin: 'local' }]);
  });

  test('server: a send refused for any other reason closes nothing', () => {
    const r = rig();
    connectedPair(r);
    const closes: unknown[] = [];
    r.server.onClose = (_c, why) => void closes.push(why);
    hiddenEndpoint(r).sendReliable = () => {
      throw new SendErrorV2('backpressure', 'planted');
    };
    assert.throws(() => r.server.send(r.server.connections[0]!, new Uint8Array(1), true), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
    assert.deepEqual(closes, []);
    assert.equal(r.server.connections.length, 1);
  });

  test('server: the integrity limit, found at the update', () => {
    const r = rig();
    connectedPair(r);
    const closes: string[] = [];
    r.server.onClose = (_c, why) => void closes.push(why.reason);
    hidden<{ byId: Map<number, { state: { failedVerifications: number } }> }>(r.server).byId.values().next().value!.state.failedVerifications = 2 ** 36;
    r.server.update(r.net.now);
    assert.deepEqual(closes, ['integrity_limit']);
  });

  test('client: the integrity limit, at the update and on a forgery', () => {
    const r = rig();
    const { c } = connectedPair(r);
    hidden<{ sealed: { failedVerifications: number } }>(c).sealed.failedVerifications = 2 ** 36;
    c.update(r.net.now);
    assert.deepEqual(c.closeReason, { reason: 'integrity_limit', origin: 'local' });
    const q = rig();
    const d = connectedPair(q).c;
    const inner = hidden<{ cid: Uint8Array; sealed: { failedVerifications: number; window: { highest(): number } } }>(d);
    inner.sealed.failedVerifications = 2 ** 36 - 1;
    const forged = sealShort('data', 0, inner.cid, inner.sealed.window.highest() + 1, new Uint8Array(32).fill(0x7e), new Uint8Array(6));
    assert.equal(d.handleDatagram(SERVER, forged, q.net.now), 'ignore');
    assert.deepEqual(d.closeReason, { reason: 'integrity_limit', origin: 'local' });
  });

  test('client: a second early phase is key_update_violation; a FATAL plaintext is protocol_violation', () => {
    const r = rig();
    const { c } = connectedPair(r);
    const inner = hidden<{ cid: Uint8Array; sealed: { recvNext: Uint8Array; window: { highest(): number } } }>(c);
    const at = inner.sealed.window.highest();
    assert.equal(c.handleDatagram(SERVER, sealShort('data', 1, inner.cid, at + 1, inner.sealed.recvNext, new Uint8Array(6)), r.net.now), 'accept');
    assert.equal(c.handleDatagram(SERVER, sealShort('data', 0, inner.cid, at + 2, inner.sealed.recvNext, new Uint8Array(6)), r.net.now), 'fatal');
    assert.deepEqual(c.closeReason, { reason: 'key_update_violation', origin: 'local' });
    const q = rig();
    const d = connectedPair(q).c;
    const x = hidden<{ cid: Uint8Array; sealed: { recvCurrent: Uint8Array; window: { highest(): number } } }>(d);
    const bad = new Uint8Array(7);
    bad[6] = 7; // a reserved kind
    assert.equal(d.handleDatagram(SERVER, sealShort('data', 0, x.cid, x.sealed.window.highest() + 1, x.sealed.recvCurrent, bad), q.net.now), 'fatal');
    assert.deepEqual(d.closeReason, { reason: 'protocol_violation', cause: 'kind', origin: 'local' });
  });

  test('a blob’s age is from its issue, far from 0', () => {
    const r = rig();
    r.admission.response = 'refused_since';
    r.net.advance(20_000);
    r.server.update(r.net.now);
    const cs = (() => {
      const c = r.client();
      const socket = hidden<{ socket: { send: (to: string, d: Uint8Array) => void } }>(c).socket;
      const orig = socket.send.bind(socket);
      let captured: Uint8Array | undefined;
      socket.send = (to, d): void => {
        if (d[0] === 0x53) captured ??= d.slice();
        orig(to, d);
      };
      c.connect();
      r.run(5, c);
      return captured!;
    })();
    const at = [...hidden<{ entries: Map<string, { lastChallengeAt: number }> }>(r.server).entries.values()][0]!.lastChallengeAt;
    assert.ok(at >= 20_000);
    r.server.handleDatagram(CLIENT, cs, at + 5000, UNIX0 + at);
    assert.equal(r.server.counters.blob_expired, 0);
    r.server.handleDatagram(CLIENT, cs, at + 5001, UNIX0 + at);
    assert.equal(r.server.counters.blob_expired, 1);
  });

  test('a client’s handshake timeout is from its start, far from 0', () => {
    const r = rig();
    r.net.advance(20_000);
    const c = r.client({ handshakeTimeoutMs: 1000 });
    c.connect(r.net.now);
    c.update(r.net.now + 1000);
    assert.equal(c.state, 'requesting');
    c.update(r.net.now + 1001);
    assert.deepEqual(c.closeReason, { reason: 'handshake_timeout', origin: 'local' });
  });

  test('the entry index is checked against the token', () => {
    const r = rig();
    assert.throws(() => r.client({ entry: 1 }), (e: unknown) => e instanceof ConfigError && e.field === 'entry');
  });

  test('feedback_rate adds only what this packet added, at both ends', () => {
    const r = rig();
    const p = connectedPair(r);
    const inner = hidden<{ cid: Uint8Array; sealed: { sendKey: Uint8Array; recvCurrent: Uint8Array; window: { highest(): number } } }>(p.c);
    const body = new Uint8Array([0, 0, 0, 0, 0, 0, 0x41, 1, 7]);
    const base = hidden<{ testOnlyEndpoint(): { core: { sendCount: number } } }>(p.c).testOnlyEndpoint().core.sendCount;
    for (let i = 1; i <= 4; i++) r.server.handleDatagram(CLIENT, sealShort('data', 0, inner.cid, base + i, inner.sealed.sendKey, body), r.net.now, UNIX0 + r.net.now);
    assert.equal(r.server.counters.feedback_rate, 3);
    const at = inner.sealed.window.highest();
    for (let i = 1; i <= 4; i++) p.c.handleDatagram(SERVER, sealShort('data', 0, inner.cid, at + i, inner.sealed.recvCurrent, body), r.net.now);
    assert.equal(p.c.counters.feedback_rate, 3);
  });

  test('H.9: `covered` is what the budget has left: a retry waits for it', () => {
    const r = rig();
    const p = connectedPair(r);
    assert.equal(p.inject(OTHER, pingOf(1000)), 'accept');
    r.server.update(r.net.now);
    const u = serverConn(r).unvalidated as unknown as { received: number; sent: number; challengeSent: boolean; lastChallengeAt: number; largest: number };
    u.received = 400; // 1,200 B
    u.sent = 1;
    u.challengeSent = false;
    u.largest = 1200;
    const before = r.sent.filter((d) => d.data.length === 1200).length;
    r.server.update(r.net.now);
    assert.equal(r.sent.filter((d) => d.data.length === 1200).length, before, '1,199 B does not cover a 1,200 B challenge');
    u.sent = 0;
    r.server.update(r.net.now);
    assert.equal(r.sent.filter((d) => d.data.length === 1200).length, before + 1);
  });

  test('the reliable rate refills from now, not from the time since 0', () => {
    const r = rig();
    r.admission.connectionConfig = () => ({ maxServerToClient: 1 << 16, tickRate: 60, reliableRate: { bytesPerSecond: 1159, depthBytes: 1159 } });
    r.net.advance(10_000);
    connectedPair(r);
    r.sent.length = 0;
    const id = r.server.connections[0]!;
    r.server.send(id, new Uint8Array(10_000), true);
    const t0 = r.net.now;
    r.server.update(t0 + 5);
    const big = (): number => r.sent.filter((d) => d.data.length > 1000).length;
    assert.equal(big(), 1);
    r.server.update(t0 + 505);
    assert.equal(big(), 1, 'half refilled');
    r.server.update(t0 + 1005);
    assert.equal(big(), 2, 'one chunk per second');
  });

  test('an allocation’s token count rises with each entry, and falls with each prune', () => {
    const r = rig();
    const base = r.admission.connectionConfig();
    r.admission.connectionConfig = () => ({ ...base, tokenCap: 2 });
    const a = r.token(2, 1);
    const b = r.token(2, 2);
    assert.equal(send(r, request(a)), 'accept');
    assert.equal(send(r, request(b)), 'accept');
    assert.equal(send(r, request(r.token(2, 3))), 'ignore');
    assert.equal(r.server.counters.allocation_tokens, 1);
    r.net.advance(26_000);
    send(r, new Uint8Array([0xff]));
    r.server.update(r.net.now);
    assert.deepEqual(r.server.canonicalState().usedTokens, []);
    assert.equal(send(r, request(r.token(2, 4))), 'accept');
    assert.equal(send(r, request(r.token(2, 5))), 'accept', 'both pruned: the count is 0 again');
    assert.equal(send(r, request(r.token(2, 6))), 'ignore');
    assert.equal(r.server.counters.allocation_tokens, 2);
  });

  test('the production defaults hold their numbers', () => {
    assert.equal(DEFAULT_POLICY_V2.allocationTokenCap, 136);
  });
});
