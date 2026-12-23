import assert from 'node:assert/strict';
import { describe, mock, test } from 'node:test';
import { Gen, onlyTypedErrorEscapes } from './prop.ts';
import { ConfigError } from '../../src/core/config.ts';
import { ByteStreamEntropy, EntropyError, type Entropy } from '../../src/security/entropy.ts';
import { encodeTokenV2Plaintext, issueEntryWith, sealTokenV2, type ClientTokenV2, type IssuerEpochKey } from '../../src/security/token-v2.ts';
import { NetClientV2, type NetClientV2Options } from '../../src/net/client-v2.ts';
import { NetServerV2, type NetServerV2Options } from '../../src/net/server-v2.ts';
import { DEFAULT_POLICY_V2, type Admission, type Admit, type AdmitResponse } from '../../src/net/policy-v2.ts';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { HS_UDP, TEST_PROTOCOL_ID_V2, encodeAddrSet, parseSocketAddress, sealShort, type Addr } from '../../src/net/wire-v2.ts';
import { encodeConnectRequestV2 } from '../../src/net/wire-v2.ts';
import { testHooksOf, withTestHooks } from '../../src/security/test-seam.ts';
import { nextSecret as nextSecretTest, packetKey as packetKeyTest } from '../../src/security/keys-v2.ts';

const SERVER = '10.0.0.1:5000';
const CLIENT = '10.0.0.2:4000';
const CLIENT2 = '10.0.0.3:4000';
const serverAddr = parseSocketAddress(SERVER);
const set: Addr[] = [serverAddr];
const ALLOCATION = new Uint8Array(16).fill(0xa1);
const PLAYER = new Uint8Array(32).fill(0xb2);
const SIM = new Uint8Array(32).fill(0xc3);

class Counting implements Entropy {
  readonly draws: number[] = [];
  private n = 1;
  refuse = false;

  fill(out: Uint8Array): void {
    if (this.refuse) throw new EntropyError('refused');
    this.draws.push(out.length);
    for (let i = 0; i < out.length; i++) out[i] = this.n++ & 0xff;
  }
}

class Admit0 implements Admission {
  request: Admit = { admit: true };
  response: AdmitResponse = 'admit';
  requests = 0;
  responses = 0;

  atRequest(): Admit {
    this.requests++;
    return this.request;
  }

  atResponse(): AdmitResponse {
    this.responses++;
    return this.response;
  }

  connectionConfig(): { maxServerToClient: number; tickRate: number } {
    return { maxServerToClient: 1 << 16, tickRate: 60 };
  }
}

interface Rig {
  net: SimNetwork;
  server: NetServerV2;
  admission: Admit0;
  entropy: Counting;
  epoch: IssuerEpochKey;
  token(over?: Partial<{ suite: 1 | 2; player: Uint8Array; addrSet: Addr[]; kTok: Uint8Array; ttl: number }>): ClientTokenV2;
  client(token: ClientTokenV2, address?: string, over?: Partial<NetClientV2Options>): NetClientV2;
  clock: { now: number; unix: number };
  /** Advances virtual time, updating everything, in steps. */
  run(ms: number, ...clients: NetClientV2[]): void;
  seen: { from: string; to: string; data: Uint8Array }[];
}

let tokenCounter = 1;

function rig(over: Partial<NetServerV2Options> = {}): Rig {
  const net = new SimNetwork(1);
  const clock = { now: 0, unix: 1_000_000 };
  const epoch: IssuerEpochKey = { keyId: 7, key: new Uint8Array(32).fill(0x11), seals: 0 };
  const admission = new Admit0();
  const entropy = new Counting();
  const serverSocket = net.createSocket(SERVER);
  const seen: Rig['seen'] = [];
  const origSend = serverSocket.send.bind(serverSocket);
  serverSocket.send = (to, data): void => {
    seen.push({ from: SERVER, to, data });
    origSend(to, data);
  };
  const server = new NetServerV2(withTestHooks({
    socket: serverSocket,
    protocolId: TEST_PROTOCOL_ID_V2,
    addressSet: set,
    epochKeys: [{ keyId: epoch.keyId, key: epoch.key }],
    admission,
    now: () => net.now,
    unixNow: () => clock.unix + net.now,
    protocolEntropy: entropy,
    policyEntropy: new Counting(),
    flushIntervalMs: 5,
    ...over,
  }, testHooksOf(over)));
  const token: Rig['token'] = (o = {}) => {
    const n = tokenCounter++;
    const { expiresAt, entry } = issueEntryWith(
      { protocolId: TEST_PROTOCOL_ID_V2, epoch, suite: o.suite ?? 2, addrSet: o.addrSet ?? set, allocationId: ALLOCATION, playerId: o.player ?? PLAYER, simId: SIM, userData: new Uint8Array([1, 2, 3]), nowMs: clock.unix + net.now, ttlSeconds: o.ttl ?? 20 },
      () => ({ nonce: new Uint8Array(12).fill(n & 0xff).map((v, i) => (i === 0 ? n >> 8 : v)), kTok: o.kTok ?? new Uint8Array(32).fill(n & 0xff) }),
    );
    return { protocolId: TEST_PROTOCOL_ID_V2, expiresAt, entries: [entry] };
  };
  const client: Rig['client'] = (t, address = CLIENT, o = {}) =>
    new NetClientV2(withTestHooks({ socket: net.createSocket(address), token: t, serverAddress: SERVER, now: () => net.now, protocolEntropy: new Counting(), maxServerToClient: 1 << 16, flushIntervalMs: 5, ...o }, testHooksOf(o)));
  const run: Rig['run'] = (ms, ...clients) => {
    const end = net.now + ms;
    while (net.now < end) {
      server.update(net.now);
      for (const c of clients) c.update(net.now);
      net.advance(Math.min(5, end - net.now));
    }
    server.update(net.now);
    for (const c of clients) c.update(net.now);
  };
  return { net, server, admission, entropy, epoch, token, client, clock, run, seen };
}

function connected(r: Rig, over: Partial<NetClientV2Options> = {}, suite: 1 | 2 = 2): { c: NetClientV2; conn: number } {
  const c = r.client(r.token({ suite }), CLIENT, over);
  c.connect();
  r.run(60, c);
  assert.equal(c.state, 'connected');
  return { c, conn: r.server.connections[0]! };
}

describe('H.6 the handshake', () => {
  for (const suite of [1, 2] as const) {
    test(`suite ${suite}: connects, delivers both ways, and closes with its reason`, () => {
      const r = rig();
      let info: { player: Uint8Array; userData: Uint8Array } | undefined;
      r.server.onConnect = (_c, i) => {
        info = i;
      };
      const got: string[] = [];
      r.server.onMessage = (_c, p, rel) => got.push(`s:${p.length}:${rel}`);
      const { c, conn } = connected(r, {}, suite);
      assert.deepEqual([...info!.player], [...PLAYER]);
      assert.deepEqual([...info!.userData], [1, 2, 3]);
      c.onMessage = (p, rel) => got.push(`c:${p.length}:${rel}`);
      c.sendReliable(new Uint8Array(1000));
      c.sendUnreliable(new Uint8Array(3));
      r.server.send(conn, new Uint8Array(5000), true);
      r.server.send(conn, new Uint8Array(4), false);
      r.run(50, c);
      assert.deepEqual(got.sort(), ['c:4:false', 'c:5000:true', 's:1000:true', 's:3:false']);
      let closed: unknown;
      c.onClose = (why) => {
        closed = why;
      };
      r.server.disconnect(conn, { reason: 'application', appCode: 9 });
      r.run(20, c);
      assert.deepEqual(closed, { reason: 'application', appCode: 9, origin: 'peer' });
      assert.equal(c.state, 'disconnected');
    });
  }

  test('entropy: 64 at the client, 70 per Challenge at the server, in one draw each', () => {
    const r = rig();
    const before = r.entropy.draws.length;
    const e = new Counting();
    const c = r.client(r.token(), CLIENT, { protocolEntropy: e });
    c.connect();
    assert.deepEqual(e.draws, [64]);
    r.run(60, c);
    assert.deepEqual(r.entropy.draws.slice(before), [70]);
    assert.deepEqual(e.draws, [64]);
  });

  test('a refused draw consumes nothing and changes no state, at either end', () => {
    const r = rig();
    const e = new Counting();
    e.refuse = true;
    const c = r.client(r.token(), CLIENT, { protocolEntropy: e });
    assert.throws(() => c.connect(), EntropyError);
    assert.equal(c.state, 'idle');
    e.refuse = false;
    c.connect();
    r.entropy.refuse = true;
    r.run(30, c);
    assert.deepEqual(r.server.canonicalState().usedTokens, []);
    assert.ok(r.server.counters.entropy_refused > 0);
    assert.equal(r.server.tokenTime, 0); // the datagram counts as never received: no token time raised
    r.entropy.refuse = false;
    r.run(200, c);
    assert.equal(c.state, 'connected');
  });

  // Review C-new-1 (H.5): step 15 frees no entry past retention before a draw that is refused; the
  // datagram that commits does. X (ttl 1 s) is past retention at A's token time, whether it is A's own
  // identity's or another's.
  test('a refused draw frees no entry past retention, of its own identity or another (H.5, V13)', () => {
    for (const same of [true, false]) {
      const r = rig();
      const x = r.client(r.token({ ttl: 1, player: same ? PLAYER : new Uint8Array(32).fill(0x5e) }), CLIENT);
      x.connect();
      x.update(r.net.now); // X's request goes out; X is never updated again, so it never answers its Challenge
      r.run(10); // the server answers it, and X's entry stays unconsumed
      assert.equal(r.server.canonicalState().usedTokens.length, 1);
      r.run(6000); // past X's expiry and a blob lifetime; no datagram raises token time
      const before = r.server.canonicalState();
      const tokenTime = r.server.tokenTime;
      const a = r.client(r.token(), CLIENT2);
      a.connect();
      r.entropy.refuse = true;
      a.update(r.net.now);
      r.run(10);
      assert.ok(r.server.counters.entropy_refused > 0, 'the draw was refused');
      assert.deepEqual(r.server.canonicalState(), before, `a refused draw changes nothing (H.5), same identity ${same}`);
      assert.equal(r.server.tokenTime, tokenTime);
      r.entropy.refuse = false;
      r.run(150, a); // A's resend commits, and frees X
      assert.deepEqual(r.server.canonicalState().usedTokens.length, 1, `X freed, A recorded, same identity ${same}`);
    }
  });

  // Review C-new-3: a request while the core cap binds visits only the entries whose token has expired (the
  // expiry index), never the whole record. N live entries hold the cap: none is visited, where the full
  // scan the index replaced visits all N (the control, the old scan put back on the instance). With all N
  // expired, each is visited once and the request finds room.
  test('a cap-bound request visits only expired entries (V13; review C-new-3)', () => {
    for (const [label, expired, fullScan, visits] of [
      ['live, the index', false, false, 0],
      ['live, the full scan (control)', false, true, null],
      ['expired, the index', true, false, 12],
    ] as const) {
      const N = 12;
      const r = rig({ policy: referencePolicyV2({ coreTokenCap: N }) });
      const server = r.server as unknown as { pastRetention: (...a: unknown[]) => boolean; deadEntries: (now: number, t: number) => unknown[]; entries: Map<string, unknown> };
      for (let i = 0; i < N; i++) {
        const c = r.client(r.token({ player: new Uint8Array(32).fill(0x40 + i) }), `10.0.1.${i + 1}:4000`);
        c.connect();
        c.update(r.net.now);
        r.run(10); // answered; never updated again, so the entry stays unconsumed
      }
      assert.equal(r.server.canonicalState().usedTokens.length, N);
      if (expired) r.run(21_000); // past every token's 20 s and a blob lifetime since its Challenge
      if (fullScan) {
        server.deadEntries = function (this: typeof server, now: number, t: number) {
          return [...this.entries.values()].filter((e) => this.pastRetention(e, now, t));
        };
      }
      const spy = mock.method(server, 'pastRetention');
      const c = r.client(r.token({ player: new Uint8Array(32).fill(0x7f) }), CLIENT2);
      c.connect();
      c.update(r.net.now);
      const dropsBefore = r.server.counters.core_tokens;
      r.run(10);
      // The full scan runs at each update's prune as well as the request's step 15: N per scan.
      if (fullScan) assert.ok(spy.mock.callCount() >= N && spy.mock.callCount() % N === 0, `${label}: ${spy.mock.callCount()} visits`);
      else assert.equal(spy.mock.callCount(), visits, label);
      spy.mock.restore();
      if (expired) assert.equal(r.server.canonicalState().usedTokens.length, 1, label);
      else assert.equal(r.server.counters.core_tokens, dropsBefore + 1, label);
    }
  });

  test('the stateless property: between Challenge and response, only the used-token entry', () => {
    const r = rig();
    const c = r.client(r.token());
    r.net.setConditions(CLIENT, { latencyMs: 5 });
    c.connect();
    c.update(r.net.now);
    r.net.advance(6);
    const s = r.server.canonicalState();
    assert.equal(s.usedTokens.length, 1);
    assert.equal(s.usedTokens[0]!.consumed, false);
    assert.equal(s.usedTokens[0]!.challenges, 1);
    assert.deepEqual(s.connections, []);
    r.run(20, c);
    assert.equal(r.server.canonicalState().usedTokens[0]!.consumed, true);
  });

  test('a Challenge is exactly the request\'s size; every reply no larger than it', () => {
    const r = rig();
    const c = r.client(r.token());
    c.connect();
    r.run(30, c);
    const challenge = r.seen.find((s) => s.data[0] === 0x52)!;
    assert.equal(challenge.data.length, HS_UDP);
    assert.ok(r.seen.every((s) => s.data.length <= HS_UDP));
  });

  test('the server sends its first Data within 100 ms; the client connects on it', () => {
    const r = rig();
    const c = r.client(r.token());
    c.connect();
    r.run(5, c);
    const start = r.net.now;
    r.run(100, c);
    assert.equal(c.state, 'connected');
    assert.ok(r.net.now - start <= 105);
  });

  test('a client abandons after 5 s with no authenticated packet', () => {
    const r = rig({ addressSet: [parseSocketAddress('10.0.0.99:5000')] });
    const c = r.client(r.token());
    c.connect();
    r.run(5200, c);
    assert.equal(c.state, 'disconnected');
    assert.deepEqual(c.closeReason, { reason: 'handshake_timeout', origin: 'local' });
    assert.ok(r.server.counters.wrong_address > 0);
  });

  test('a path too small ends the attempt, typed, drawing nothing', () => {
    const r = rig();
    const e = new Counting();
    const c = r.client(r.token(), CLIENT, { maxDatagram: 1100, protocolEntropy: e });
    c.connect();
    assert.deepEqual(c.closeReason, { reason: 'path_too_small', origin: 'local' });
    assert.deepEqual(e.draws, []);
  });

  test('entropy is required: the option cannot be undefined, and there is no default', () => {
    const r = rig();
    assert.throws(() => r.client(r.token(), CLIENT2, { protocolEntropy: undefined } as never), (e: unknown) => e instanceof ConfigError && e.reason === 'entropy_undefined');
    const base = { socket: new SimNetwork(2).createSocket(SERVER), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [], admission: new Admit0(), now: () => 0, unixNow: () => 0 };
    assert.throws(() => new NetServerV2({ ...base, protocolEntropy: new Counting() } as never), (e: unknown) => e instanceof ConfigError && e.field === 'policyEntropy');
    assert.throws(() => new NetServerV2({ ...base, policyEntropy: new Counting() } as never), (e: unknown) => e instanceof ConfigError && e.field === 'protocolEntropy');
    assert.throws(() => new NetServerV2({ ...base, protocolEntropy: undefined, policyEntropy: new Counting() } as never), (e: unknown) => e instanceof ConfigError && e.reason === 'entropy_undefined');
  });
});

describe('H.7 ConnectRequest', () => {
  const request = (_r: Rig, t: ClientTokenV2, over: { share?: Uint8Array; cookieTag?: number; cookie?: Uint8Array; random?: Uint8Array } = {}): Uint8Array => {
    const e = t.entries[0]!;
    return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: over.random ?? new Uint8Array(32).fill(9), clientShare: over.share ?? new Uint8Array(32), cookieTag: over.cookieTag ?? 0, cookie: over.cookie ?? new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
  };
  const send = (r: Rig, data: Uint8Array, from = CLIENT, now = r.net.now) => r.server.handleDatagram(from, data, now, r.clock.unix + now);

  test('each drop, under its reason, with a control that connects', () => {
    const r = rig();
    const t = r.token();
    const good = request(r, t);
    const drop = (data: Uint8Array, reason: keyof NetServerV2['counters']): void => {
      const before = r.server.counters[reason];
      assert.equal(send(r, data), 'ignore', reason);
      assert.equal(r.server.counters[reason], before + 1, reason);
    };
    drop(good.subarray(0, 1199), 'size');
    const wrongProtocol = good.slice();
    wrongProtocol[1] = 0;
    drop(wrongProtocol, 'protocol');
    const padded = good.slice();
    padded[1199] = 1;
    drop(padded, 'malformed');
    const expired = r.token({ ttl: 1 });
    r.clock.unix += 5000;
    drop(request(r, expired), 'token_time');
    r.clock.unix -= 5000;
    const unknownKey = good.slice();
    unknownKey[5] = 99;
    drop(unknownKey, 'unknown_key');
    const forged = good.slice();
    forged[200] = forged[200]! ^ 1;
    drop(forged, 'token_open');
    drop(request(r, r.token({ addrSet: [parseSocketAddress('10.0.0.9:5000')] })), 'wrong_address');
    drop(request(r, r.token({ suite: 1 })), 'malformed'); // a zero share under suite 1
    drop(request(r, t, { share: new Uint8Array(32).fill(1) }), 'malformed'); // a share under suite 2
    assert.equal(r.server.canonicalState().usedTokens.length, 0);
    assert.equal(send(r, good), 'accept'); // the positive control
    assert.equal(r.server.canonicalState().usedTokens.length, 1);
    assert.deepEqual(r.admission.requests, 1);
  });

  test('an unknown suite is `unknown_suite`, judged by the server after the token opens', () => {
    const r = rig();
    const t = r.token();
    const e = t.entries[0]!;
    const plaintext = encodeTokenV2Plaintext({ suite: 9, addrSet: set, kTok: new Uint8Array(32), allocationId: ALLOCATION, playerId: PLAYER, simId: SIM, userData: new Uint8Array(0) });
    e.sealedToken = sealTokenV2(r.epoch.key, e.nonce, t.protocolId, e.keyId, t.expiresAt, plaintext);
    send(r, request(r, t));
    assert.equal(r.server.counters.unknown_suite, 1);
  });

  test('the used-token record: another source is ignored before the AEAD; pacing and cap; consumed refuses', () => {
    const r = rig({ policy: referencePolicyV2({ challengePacingMs: 250, challengeCap: 3, scheduler: 'default' }) });
    const t = r.token();
    const q = request(r, t);
    assert.equal(send(r, q), 'accept');
    assert.equal(send(r, q, CLIENT2), 'ignore');
    assert.equal(r.server.counters.token_elsewhere, 1);
    assert.equal(send(r, q), 'ignore');
    assert.equal(r.server.counters.challenge_pacing, 1);
    assert.equal(send(r, q, CLIENT, r.net.now + 250), 'accept');
    assert.equal(send(r, q, CLIENT, r.net.now + 500), 'accept');
    assert.equal(send(r, q, CLIENT, r.net.now + 750), 'ignore');
    assert.equal(r.server.counters.challenge_cap, 1);
    assert.equal(r.server.canonicalState().usedTokens[0]!.challenges, 3);
  });

  test('an identity holds at most 4 unconsumed entries, evicting its oldest; consumed ones do not count', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default' }) });
    const tokens = [r.token(), r.token(), r.token(), r.token(), r.token()];
    for (const t of tokens) assert.equal(send(r, request(r, t)), 'accept');
    const keys = r.server.canonicalState().usedTokens;
    assert.equal(keys.length, 4);
    const nonceHex = (t: ClientTokenV2): string => Buffer.from(t.entries[0]!.nonce).toString('hex');
    assert.ok(!keys.some((k) => k.key.endsWith(nonceHex(tokens[0]!))), 'the oldest was evicted');
    assert.ok(keys.some((k) => k.key.endsWith(nonceHex(tokens[4]!))));
  });

  test('Refuse: each admission reason, authenticated, with no entry at 13 and 14 and one at 16', () => {
    for (const [reason, entries, code] of [
      ['allocation_unknown', 0, 1],
      ['identity_refused', 0, 2],
      ['rejoin_backoff', 0, 3],
      ['incompatible', 1, 0],
      ['session_full', 1, 4],
      ['server_full', 1, 5],
    ] as const) {
      const r = rig();
      r.admission.request = reason === 'rejoin_backoff' ? { admit: false, reason, retryAfterMs: 5000 } : { admit: false, reason };
      const before = r.entropy.draws.length;
      const c = r.client(r.token());
      c.connect();
      r.run(20, c);
      assert.deepEqual(r.entropy.draws.slice(before), [32], reason);
      assert.equal(r.server.canonicalState().usedTokens.length, entries, reason);
      assert.equal(c.state, 'disconnected', reason);
      assert.deepEqual(c.closeReason, reason === 'rejoin_backoff' ? { reason: 'refused', refuse: code, known: true, retryAfterMs: 5000, origin: 'peer' } : { reason: 'refused', refuse: code, known: true, origin: 'peer' });
    }
  });

  test('a Refuse that does not open is dropped; the attempt lives', () => {
    const r = rig();
    r.admission.request = { admit: false, reason: 'session_full' };
    const c = r.client(r.token());
    c.connect();
    c.update(0);
    r.net.advance(0);
    const refuse = r.seen.find((s) => s.data[0] === 0x54)!;
    assert.ok(refuse.data.length <= HS_UDP);
    const r2 = rig();
    const c2 = r2.client(r2.token());
    c2.connect();
    c2.update(0);
    const forged = refuse.data.slice();
    forged[forged.length - 1] = forged[forged.length - 1]! ^ 1;
    assert.equal(c2.handleDatagram(SERVER, forged, 0), 'ignore');
    assert.ok(c2.counters.echo + c2.counters.refuse_open === 1);
    assert.equal(c2.state, 'requesting');
  });

  test('the cookie: asked once under load, then carried; a bad MAC is counted and answered the same', () => {
    const r = rig({ policy: { cookie: 'always' } });
    const c = r.client(r.token());
    c.connect();
    r.run(5, c);
    assert.equal(r.server.answers.cookieReply, 1);
    assert.equal(r.server.answers.challenge, 0);
    assert.deepEqual(r.server.canonicalState().usedTokens, []); // a spoofed flood never reaches the record
    r.run(150, c);
    assert.equal(c.state, 'connected');
    assert.equal(r.server.answers.challenge, 1);
    const q = request(r, r.token(), { cookieTag: 1, cookie: new Uint8Array(16).fill(1) });
    assert.equal(send(r, q), 'ignore');
    assert.equal(r.server.counters.bad_cookie, 1);
    assert.equal(r.server.answers.cookieReply, 2);
  });

  test('draw before state: a refused Refuse draw records nothing', () => {
    const r = rig();
    r.admission.request = { admit: false, reason: 'session_full' };
    const t = r.token();
    r.entropy.refuse = true;
    assert.throws(() => send(r, request(r, t)), EntropyError);
    assert.deepEqual(r.server.canonicalState().usedTokens, []);
  });
});

describe('H.7 ChallengeResponse', () => {
  function challengeResponse(r: Rig, c: NetClientV2): Uint8Array {
    let captured: Uint8Array | undefined;
    const s = (c as unknown as { socket: { send: (to: string, d: Uint8Array) => void } }).socket;
    const orig = s.send.bind(s);
    s.send = (to, d) => {
      if (d[0] === 0x53) captured = d;
      orig(to, d);
    };
    r.run(5, c);
    s.send = orig;
    return captured!;
  }

  test('one connection per blob: a replay of an accepted response is token_consumed', () => {
    const r = rig();
    const c = r.client(r.token());
    c.connect();
    const cs = challengeResponse(r, c);
    r.run(10, c);
    assert.equal(r.server.connections.length, 1);
    assert.equal(r.server.handleDatagram(CLIENT, cs, r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.token_consumed, 1);
    assert.equal(r.server.connections.length, 1);
  });

  test('a response from another address is address_mismatch; a stale blob is blob_expired; forged tag response_open', () => {
    const r = rig();
    r.admission.response = 'refused_since';
    const c = r.client(r.token());
    c.connect();
    const cs = challengeResponse(r, c);
    assert.equal(r.server.counters.refused_since, 1);
    assert.equal(r.server.handleDatagram(CLIENT2, cs, r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.address_mismatch, 1);
    const forged = cs.slice();
    forged[forged.length - 1] = forged[forged.length - 1]! ^ 1;
    assert.equal(r.server.handleDatagram(CLIENT, forged, r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.response_open, 1);
    const badBlob = cs.slice();
    badBlob[1 + 4 + 8 + 2 + 20] = badBlob[1 + 4 + 8 + 2 + 20]! ^ 1;
    assert.equal(r.server.handleDatagram(CLIENT, badBlob, r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.blob_open, 1);
    r.server.handleDatagram(CLIENT, cs, r.net.now + 5001, r.clock.unix);
    assert.equal(r.server.counters.blob_expired, 1);
    assert.equal(r.admission.responses, 1); // every drop above came before step 9
  });

  test('a counter at 2^53 is `counter`, before the blob opens', () => {
    const r = rig();
    const c = r.client(r.token());
    c.connect();
    const cs = challengeResponse(r, c);
    const high = cs.slice();
    high.set([0, 0, 0, 0, 0, 0, 0x20, 0], high.length - 16 - 8);
    r.net.advance(1);
    assert.equal(r.server.handleDatagram(CLIENT, high, r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.counter, 1);
    assert.equal(r.server.counters.blob_open, 0);
  });

  test('supersede: Closed(old, superseded) before Connected(new), at either end', () => {
    const r = rig();
    const order: string[] = [];
    r.server.onConnect = (conn) => order.push(`connect ${conn}`);
    r.server.onClose = (conn, why) => order.push(`close ${conn} ${why.reason}`);
    const a = r.client(r.token());
    a.connect();
    r.run(30, a);
    const b = r.client(r.token(), CLIENT2);
    b.connect();
    r.run(30, a, b);
    assert.deepEqual(order, ['connect 1', 'close 1 superseded', 'connect 2']);
    assert.deepEqual(a.closeReason, { reason: 'superseded', origin: 'peer' });
    assert.equal(b.state, 'connected');
  });

  test('capacity counts a superseded connection as replaced', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', maxConnections: 1 }) });
    const a = r.client(r.token());
    a.connect();
    r.run(30, a);
    const b = r.client(r.token(), CLIENT2);
    b.connect();
    r.run(30, a, b);
    assert.equal(b.state, 'connected');
    const other = r.client(r.token({ player: new Uint8Array(32).fill(1) }), '10.0.0.4:1');
    other.connect();
    r.run(30, b, other);
    assert.ok(r.server.counters.capacity > 0);
    assert.notEqual(other.state, 'connected');
  });
});

describe('P.7 Data and Disconnect', () => {
  test('state gate and short drops, each under its reason', () => {
    const r = rig();
    const { c, conn } = connected(r);
    const cid = new Uint8Array(8).fill(0xee);
    const short = (bytes: number): Uint8Array => new Uint8Array(bytes).fill(0x40);
    assert.equal(r.server.handleDatagram(CLIENT, sealShort('data', 0, cid, 1, new Uint8Array(32), new Uint8Array(6)), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.unknown_cid, 1);
    assert.equal(r.server.handleDatagram(CLIENT, new Uint8Array([0x51, 0, 0, 0, 0]), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.handleDatagram(CLIENT, new Uint8Array([0x99]), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.wrong_type, 2);
    assert.equal(r.server.handleDatagram('not an address', short(40), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.source_invalid, 1);
    assert.equal(r.server.handleDatagram(CLIENT, new Uint8Array(1201), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.size, 1);
    // At the client: its own gate.
    assert.equal(c.handleDatagram(CLIENT, short(40), r.net.now), 'ignore');
    assert.equal(c.counters.wrong_source, 1);
    assert.equal(c.handleDatagram(SERVER, new Uint8Array(84).fill(0x52), r.net.now), 'ignore');
    assert.equal(c.counters.state, 1);
    assert.equal(c.handleDatagram(SERVER, new Uint8Array(84).fill(0x50), r.net.now), 'ignore');
    assert.equal(c.counters.wrong_type, 1);
    assert.equal(c.handleDatagram(SERVER, short(40), r.net.now), 'ignore');
    assert.equal(c.counters.unknown_cid, 1);
    assert.ok(r.server.stats(conn) !== undefined);
  });

  test('a forgery counts toward the integrity limit; at 2^36 the connection closes, either end', () => {
    const r = rig(withTestHooks({}, { failedVerifications: 2 ** 36 - 1 }));
    let closed: unknown;
    r.server.onClose = (_c, why) => {
      closed = why;
    };
    const { c } = connected(r);
    const cidField = r.server.canonicalState().connections[0]!.cid;
    const cid = new Uint8Array(Buffer.from(cidField, 'hex'));
    assert.equal(r.server.handleDatagram(CLIENT, sealShort('data', 0, cid, 5000, new Uint8Array(32), new Uint8Array(6)), r.net.now, r.clock.unix), 'ignore');
    assert.deepEqual(closed, { reason: 'integrity_limit', origin: 'local' });
    r.run(30, c);
    assert.deepEqual(c.closeReason, { reason: 'integrity_limit', origin: 'peer' });
  });

  test('a FATAL closes with protocol_violation and its cause', () => {
    const r = rig();
    const { c, conn } = connected(r);
    let why: unknown;
    r.server.onClose = (_c, w) => {
      why = w;
    };
    // The client's connection packet with a reserved kind, sealed with its real key: through the endpoint's core.
    const e = c.testOnlyEndpoint()!;
    const sealed = (c as unknown as { sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, en: unknown) => Uint8Array } }).sealed;
    const bad = sealed.seal('data', new Uint8Array([0, 0, 0, 0, 0, 0, 7]), e.core.takeCounter(), r.net.now, e);
    assert.equal(r.server.handleDatagram(CLIENT, bad, r.net.now, r.clock.unix), 'fatal');
    assert.deepEqual(why, { reason: 'protocol_violation', cause: 'kind', origin: 'local' });
    r.run(20, c);
    assert.deepEqual(c.closeReason, { reason: 'protocol_violation', cause: 'kind', origin: 'peer' });
    assert.equal(r.server.stats(conn), undefined);
  });

  test('close_malformed: the connection still closes, reported and counted', () => {
    const r = rig();
    const { c } = connected(r);
    let why: unknown;
    r.server.onClose = (_c, w) => {
      why = w;
    };
    const e = c.testOnlyEndpoint()!;
    const sealed = (c as unknown as { sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, en: unknown) => Uint8Array } }).sealed;
    const bad = sealed.seal('disconnect', new Uint8Array([3]), e.core.takeCounter(), r.net.now, e); // a client's superseded
    r.server.handleDatagram(CLIENT, bad, r.net.now, r.clock.unix);
    assert.deepEqual(why, { reason: 'close_malformed', code: 3, origin: 'peer' });
    assert.equal(r.server.counters.close_malformed, 1);
  });

  test('inactivity: never before 5 s, and sent best effort', () => {
    const r = rig();
    const { c, conn } = connected(r);
    let why: unknown;
    r.server.onClose = (_c, w) => {
      why = w;
    };
    r.run(4900);
    assert.ok(r.server.stats(conn) !== undefined);
    r.run(200);
    assert.deepEqual(why, { reason: 'inactivity', origin: 'local' });
    assert.deepEqual(c.closeReason, { reason: 'inactivity', origin: 'peer' });
  });

  test('the inbound budget: over 2,400 B the datagram is IGNORE-AFTER-AUTH, and its verify charge stays', () => {
    const r = rig({ policy: { connectionVerifyBurst: 100, connectionVerifyPerSecond: 1 } });
    const { c } = connected(r);
    const e = c.testOnlyEndpoint()!;
    const sealed = (c as unknown as { sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, en: unknown) => Uint8Array } }).sealed;
    let dispositions: string[] = [];
    for (let i = 0; i < 40; i++) {
      const counter = e.core.takeCounter();
      dispositions.push(r.server.handleDatagram(CLIENT, sealed.seal('data', new Uint8Array([0, 0, 0, 0, 0, 0, 4]), counter, r.net.now, e), r.net.now, r.clock.unix));
    }
    dispositions = [...new Set(dispositions)];
    assert.ok(dispositions.includes('accept') && dispositions.includes('ignore_after_auth'), dispositions.join());
    assert.ok(r.server.counters.post_auth_limited > 0);
  });

  test('the server survives any bytes from anywhere: only ClockError or EntropyError ever escapes', () => {
    const r = rig();
    const { c } = connected(r);
    const g = new Gen(31);
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const seeds = [sealShort('data', 0, cid, 3, new Uint8Array(32), new Uint8Array(6)), new Uint8Array(HS_UDP).fill(0x50), new Uint8Array(100).fill(0x53)];
    const stats = onlyTypedErrorEscapes(32, 5000, seeds, (b) => r.server.handleDatagram(g.int(2) === 0 ? CLIENT : CLIENT2, b, r.net.now, r.clock.unix), () => false);
    assert.equal(stats.refused, 0);
    onlyTypedErrorEscapes(33, 5000, seeds, (b) => c.handleDatagram(SERVER, b, r.net.now), () => false);
  });
});

describe('H.8 key update', () => {
  test('a sender moves after its threshold; counters continue; traffic keeps flowing across many updates', () => {
    const r = rig(withTestHooks({}, { keyUpdateAfterPackets: 50 }));
    let got = 0;
    r.server.onMessage = () => got++;
    const { c, conn } = connected(r, withTestHooks({}, { keyUpdateAfterPackets: 40 }));
    for (let i = 0; i < 400; i++) {
      c.sendUnreliable(new Uint8Array(1));
      r.server.send(conn, new Uint8Array(1), false);
      r.run(20, c);
    }
    const s = r.server.canonicalState().connections[0]!;
    assert.ok(s.sendPhase >= 2, `server phase ${s.sendPhase}`);
    assert.ok(s.receivePhase >= 2, `server receive phase ${s.receivePhase}`);
    assert.ok(c.canonicalState().receivePhase >= 2);
    assert.equal(c.state, 'connected');
    assert.ok(got > 300, `${got} delivered`);
    assert.ok(s.window.H > 256, 'the window crossed its boundary with one counter sequence');
  });

  function phaseRig(): { r: Rig; c: NetClientV2; send: (kind: 'data' | 'disconnect', phaseKey: Uint8Array, phase: 0 | 1, counter: number) => string; clientSecret: () => { key0: Uint8Array; next: (n: number) => Uint8Array } } {
    const r = rig();
    const { c } = connected(r);
    const internals = (c as unknown as { sealed: { sendSecret: Uint8Array } }).sealed;
    const clientSecret = (): { key0: Uint8Array; next: (n: number) => Uint8Array } => {
      const base = internals.sendSecret.slice(); // the client's own is zeroed if it closes
      const next = (n: number): Uint8Array => {
        let s: Uint8Array = base;
        for (let i = 0; i < n; i++) s = nextSecretTest(s);
        return packetKeyTest(s);
      };
      return { key0: packetKeyTest(base), next };
    };
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const send = (kind: 'data' | 'disconnect', key: Uint8Array, phase: 0 | 1, counter: number): string => r.server.handleDatagram(CLIENT, sealShort(kind, phase, cid, counter, key, new Uint8Array([0, 0, 0, 0, 0, 0, 4])), r.net.now, r.clock.unix);
    return { r, c, send, clientSecret };
  }

  test('the m = 0 exemption: the first update is accepted with no acknowledgement sent', () => {
    const { r, send, clientSecret } = phaseRig();
    const k = clientSecret();
    assert.equal(send('data', k.next(1), 1, 1000), 'accept');
    const s = r.server.canonicalState().connections[0]!;
    assert.equal(s.receivePhase, 1);
    assert.equal(s.firstM, 1000);
  });

  test('moving on again before an acknowledgement under the phase is key_update_violation; after one it is accepted', () => {
    const { r, send, clientSecret } = phaseRig();
    const k = clientSecret();
    let why: unknown;
    r.server.onClose = (_c, w) => {
      why = w;
    };
    assert.equal(send('data', k.next(1), 1, 1000), 'accept');
    assert.equal(send('data', k.next(2), 0, 1001), 'fatal');
    assert.deepEqual(why, { reason: 'key_update_violation', origin: 'local' });

    const b = phaseRig();
    const kb = b.clientSecret();
    assert.equal(b.send('data', kb.next(1), 1, 1000), 'accept');
    b.r.run(120); // the server's ping acknowledges 1000, a packet of phase 1
    assert.equal(b.send('data', kb.next(2), 0, 1001), 'accept');
    assert.equal(b.r.server.canonicalState().connections[0]!.receivePhase, 2);
  });

  test('a differing bit below first_m is the previous phase; after its grace `old_phase`; in between `phase`', () => {
    const { r, send, clientSecret } = phaseRig();
    const k = clientSecret();
    assert.equal(send('data', k.next(1), 1, 1000), 'accept');
    assert.equal(send('data', k.key0, 0, 999), 'accept'); // previous, inside its grace
    assert.equal(r.server.canonicalState().connections[0]!.receivePhase, 1);
    r.run(1000);
    assert.equal(send('data', k.next(1), 1, 1100), 'accept');
    assert.equal(send('data', k.next(2), 0, 1050), 'ignore'); // between first_1 and H, a differing bit
    assert.equal(r.server.counters.phase, 1);
    r.run(2100);
    assert.equal(send('data', k.key0, 0, 998), 'ignore');
    assert.equal(r.server.counters.old_phase, 1);
  });

  test('in phase 0 a differing bit below first_0 is `phase`', () => {
    const r = rig();
    const c = r.client(r.token());
    r.net.setConditions(CLIENT, { latencyMs: 5 });
    c.connect();
    c.update(r.net.now);
    r.net.advance(6);
    r.net.setConditions(CLIENT, { loss: 1 }); // the responses at counters 0, 1, 2 are lost
    r.run(300, c);
    r.net.setConditions(CLIENT, { loss: 0 });
    r.run(150, c);
    assert.equal(c.state, 'connected');
    const s = r.server.canonicalState().connections[0]!;
    assert.ok(s.firstM >= 2, `first_0 ${s.firstM}`);
    const cid = new Uint8Array(Buffer.from(s.cid, 'hex'));
    const secret = (c as unknown as { sealed: { sendSecret: Uint8Array } }).sealed.sendSecret;
    const next = packetKeyTest(nextSecretTest(secret));
    assert.equal(r.server.handleDatagram(CLIENT, sealShort('data', 1, cid, s.firstM - 1, next, new Uint8Array([0, 0, 0, 0, 0, 0, 4])), r.net.now, r.clock.unix), 'ignore');
    assert.equal(r.server.counters.phase, 1);
  });

  test('a counter restarted under a new key is refused by the one window (findings A, N)', () => {
    const { r, send, clientSecret } = phaseRig();
    const k = clientSecret();
    assert.equal(send('data', k.key0, 0, 600), 'accept');
    assert.equal(send('data', k.next(1), 1, 1), 'ignore');
    assert.equal(r.server.counters.replayed, 1);
    assert.equal(send('data', k.next(1), 1, 601), 'accept'); // the positive control: the counter continues
  });

  test('a failed verification under any key counts the same, across an update (not per key)', () => {
    const r = rig(withTestHooks({}, { failedVerifications: 2 ** 36 - 2 }));
    let why: unknown;
    r.server.onClose = (_c, w) => {
      why = w;
    };
    connected(r);
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const junk = (counter: number, phase: 0 | 1): Uint8Array => sealShort('data', phase, cid, counter, new Uint8Array(32), new Uint8Array(6));
    r.server.handleDatagram(CLIENT, junk(2000, 0), r.net.now, r.clock.unix);
    assert.equal(why, undefined);
    r.server.handleDatagram(CLIENT, junk(2001, 1), r.net.now, r.clock.unix); // tried as the next key
    assert.deepEqual(why, { reason: 'integrity_limit', origin: 'local' });
  });
});

describe('H.9 migration', () => {
  function migrated(): { r: Rig; c: NetClientV2; conn: number; moved: { to: string; bytes: number }[] } {
    const r = rig();
    const { c, conn } = connected(r);
    r.run(100, c);
    const moved: { to: string; bytes: number }[] = [];
    const before = r.seen.length;
    void before;
    return { r, c, conn, moved };
  }

  const sentTo = (r: Rig, to: string): Uint8Array[] => r.seen.filter((s) => s.to === to).map((s) => s.data);

  test('a padded first packet moves the path; a padded challenge goes first; a padded echo validates', () => {
    const { r, c } = migrated();
    const next = r.net.createSocket(CLIENT2);
    c.rebind(next);
    r.run(30, c);
    const s = r.server.canonicalState().connections[0]!;
    assert.equal(s.path, CLIENT2);
    assert.equal(s.validated, true);
    const to = sentTo(r, CLIENT2);
    assert.equal(to[0]!.length, 1200, 'the challenge is the first thing sent there');
    assert.equal(r.server.counters.path_unmatched, 0);
    assert.equal(c.state, 'connected');
  });

  test('the 3× budget: an unpadded rebinding sends nothing it cannot cover, counting path_budget', () => {
    const { r, c } = migrated();
    const silentSocket = r.net.createSocket(CLIENT2);
    (c as unknown as { socket: unknown }).socket = silentSocket;
    silentSocket.onReceive(() => {}); // the client hears nothing: no response ever comes
    c.sendUnreliable(new Uint8Array(10));
    r.net.advance(5);
    c.update(r.net.now);
    const before = r.seen.length;
    r.net.advance(1);
    for (let i = 0; i < 4; i++) r.run(100);
    const s = r.server.canonicalState().connections[0]!;
    const toNew = r.seen.slice(before).filter((x) => x.to === CLIENT2);
    const total = toNew.reduce((a, x) => a + x.data.length, 0);
    assert.ok(s.budget === null || total <= 3 * s.budget.received);
    assert.ok(toNew.every((x) => x.data.length <= 60), `a datagram larger than received: ${toNew.map((x) => x.data.length).join()}`);
    assert.ok(r.server.counters.path_budget > 0);
    assert.ok(!toNew.some((x) => x.data.length === 1200));
  });

  test('every send counts: a server send past the budget is not made, and a large message waits', () => {
    const { r, c, conn } = migrated();
    const socket2 = r.net.createSocket(CLIENT2);
    (c as unknown as { socket: unknown }).socket = socket2;
    socket2.onReceive(() => {});
    c.sendUnreliable(new Uint8Array(10));
    r.net.advance(5);
    c.update(r.net.now);
    r.net.advance(1);
    r.server.send(conn, new Uint8Array(5000), true);
    const before = r.seen.length;
    r.run(20);
    const toNew = r.seen.slice(before).filter((x) => x.to === CLIENT2);
    assert.ok(toNew.every((x) => x.data.length < 200), `sizes ${toNew.map((x) => x.data.length).join()}`);
  });

  test('a return to the last validated path within the bound needs no validation', () => {
    const { r, c } = migrated();
    const other = r.net.createSocket(CLIENT2);
    (c as unknown as { socket: unknown }).socket = other;
    c.sendUnreliable(new Uint8Array(1));
    r.net.advance(5);
    c.update(r.net.now);
    r.net.advance(1);
    assert.equal(r.server.canonicalState().connections[0]!.validated, false);
    const home = (c as unknown as { o: { socket: unknown } }).o.socket;
    (c as unknown as { socket: unknown }).socket = home;
    c.sendUnreliable(new Uint8Array(1));
    r.net.advance(5);
    c.update(r.net.now);
    r.net.advance(1);
    const s = r.server.canonicalState().connections[0]!;
    assert.equal(s.path, CLIENT);
    assert.equal(s.validated, true);
  });

  test('a validation timeout returns the connection to its last validated path', () => {
    const { r, c } = migrated();
    const socket2 = r.net.createSocket(CLIENT2);
    (c as unknown as { socket: unknown }).socket = socket2;
    socket2.onReceive(() => {});
    c.sendUnreliable(new Uint8Array(10));
    r.net.advance(5);
    c.update(r.net.now);
    r.net.advance(1);
    r.run(3100);
    const s = r.server.canonicalState().connections[0]!;
    assert.equal(s.path, CLIENT);
    assert.equal(s.validated, true);
  });

  test('an old packet from a new source moves nothing; an unmatched response is counted, not fatal', () => {
    const { r, c } = migrated();
    const e = c.testOnlyEndpoint()!;
    const sealed = (c as unknown as { sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, en: unknown) => Uint8Array } }).sealed;
    const oldCounter = e.core.takeCounter();
    const newCounter = e.core.takeCounter();
    const ping = new Uint8Array([0, 0, 0, 0, 0, 0, 4]);
    const newer = sealed.seal('data', ping, newCounter, r.net.now, e);
    const older = sealed.seal('data', ping, oldCounter, r.net.now, e);
    assert.equal(r.server.handleDatagram(CLIENT, newer, r.net.now, r.clock.unix), 'accept');
    assert.equal(r.server.handleDatagram(CLIENT2, older, r.net.now, r.clock.unix), 'accept');
    assert.equal(r.server.canonicalState().connections[0]!.path, CLIENT);
    const stray = new Uint8Array(1173);
    stray[6] = 6;
    stray[7] = 9;
    stray[15] = 3;
    assert.equal(r.server.handleDatagram(CLIENT, sealed.seal('data', stray, e.core.takeCounter(), r.net.now, e), r.net.now, r.clock.unix), 'accept');
    assert.equal(r.server.counters.path_unmatched, 1);
  });

  test('a refused path-challenge draw sends nothing, keeps the caps, and the move stands', () => {
    const { r, c } = migrated();
    r.entropy.refuse = true;
    const socket2 = r.net.createSocket(CLIENT2);
    c.rebind(socket2);
    r.run(20, c);
    const s = r.server.canonicalState().connections[0]!;
    assert.equal(s.path, CLIENT2);
    assert.equal(s.validated, false);
    assert.ok(r.server.counters.entropy_refused > 0);
    r.entropy.refuse = false;
    r.run(30, c);
    assert.equal(r.server.canonicalState().connections[0]!.validated, true);
  });
});

describe('local policy constants', () => {
  test('the inbound depth is a floor: 2 × MAX_DATAGRAM (C7v2), and a lower value is refused', () => {
    assert.equal(DEFAULT_POLICY_V2.inboundDepthBytes, 2400);
    assert.throws(() => rig({ policy: { inboundDepthBytes: 2399 } }), ConfigError);
  });

  test('the blob lifetime is at most 10 s (H.6)', () => {
    assert.throws(() => rig({ policy: { blobLifetimeMs: 10_001 } }), ConfigError);
  });

  test('wire byte is the address set the server was given', () => {
    assert.equal(encodeAddrSet(set).length, 8);
    assert.ok(new ByteStreamEntropy(new Uint8Array(0)).remaining === 0);
  });
});
