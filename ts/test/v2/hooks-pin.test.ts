import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, test } from 'node:test';
import { ConfigError } from '../../src/core/config.ts';
import * as pkg from '../../src/index.ts';
import { DEFAULT_POLICY_V2, productionPolicyV2 } from '../../src/net/policy-v2.ts';
import { ReliableCoreV2, ReliableEndpointV2, G_C2S, G_S2C } from '../../src/net/reliable-v2.ts';
import { SealedState } from '../../src/net/conn-v2.ts';
import { TEST_PROTOCOL_ID_V2, decodeChallengeResponse, decodeCookieReply, encodeChallengeResponseHead, encodeCookieReply, parseSocketAddress, type Addr } from '../../src/net/wire-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { BlobKeys, CookieKeys } from '../../src/security/keys-v2.ts';
import { observeWipes, referencePolicyV2, withTestHooks, type WipeSite } from '../../src/security/test-seam.ts';
import { ClientTokenError, IssueV2Error, decodeClientToken, encodeClientToken, issueEntryWith, type ClientTokenEntry } from '../../src/security/token-v2.ts';
import type { ArenaInput } from '../../examples/arena-lockstep.ts';
import { ArenaGame } from '../../examples/arena-replicated.ts';
import { CLIENT, CountingEntropy, SERVER_ADDR, UNIX0, rig, type Rig } from './rig.ts';

/** The third verification pass: minted policies, owned bytes, and what a hook may hand back. */

const SIM = new Uint8Array(32).fill(5);
const hidden = <T>(x: unknown): T => x as T;

describe('W12-R3-3: a minted policy cannot be changed', () => {
  const minted = (): ReturnType<typeof productionPolicyV2> => productionPolicyV2({}, new CountingEntropy(), 0);

  test('assignment, a new key, defineProperty and setPrototypeOf all fail', () => {
    for (const make of [minted, () => referencePolicyV2()]) {
      const p = make();
      assert.throws(() => Object.assign(p, { kind: 'reference', scheduler: 'null', challengeCap: Number.POSITIVE_INFINITY }), TypeError);
      assert.throws(() => Object.assign(p, { brandNew: 1 }), TypeError);
      assert.throws(() => Object.defineProperty(p, 'scheduler', { value: 'changed' }), TypeError);
      assert.throws(() => Object.setPrototypeOf(p, { scheduler: 'null' }), TypeError);
      assert.ok(Object.isFrozen(p));
    }
    assert.equal(minted().scheduler, 'default');
  });

  test('a production policy holds its own copy of what it was given, frozen', () => {
    const openLimiter = { ...DEFAULT_POLICY_V2.openLimiter };
    const cookie = { aboveRequestsPerSecond: 1 };
    const options = { openLimiter, cookie };
    const p = productionPolicyV2(options, new CountingEntropy(), 0);
    cookie.aboveRequestsPerSecond = Number.NaN;
    openLimiter.burstBytes = Number.POSITIVE_INFINITY;
    assert.equal(p.cookieRequired(0), false, 'the first request');
    assert.equal(p.cookieRequired(0), true, 'over 1 a second: the change did not reach it');
    assert.throws(() => void (DEFAULT_POLICY_V2.openLimiter.slots = 1), TypeError, 'the defaults are frozen, nested too');
    assert.throws(() => void ((DEFAULT_POLICY_V2 as { maxConnections: number }).maxConnections = 1), TypeError);
  });

  test('a changed copy is not minted', () => {
    assert.throws(() => rig({ policy: { ...productionPolicyV2({}, new CountingEntropy(), 0), challengeCap: Number.POSITIVE_INFINITY } }), (e: unknown) => e instanceof ConfigError && e.reason === 'not_for_production');
  });
});

describe('W12-R3-4: an owned copy of a Buffer is a copy', () => {
  test('two listeners sharing an epoch key Buffer: one’s erasure leaves the other’s', () => {
    const key = randomBytes(32);
    const first = rig({ maxTtlMs: 0, epochKeys: [{ keyId: 7, key, endMs: UNIX0 }] });
    first.server.handleDatagram(CLIENT, new Uint8Array([0xff]), first.net.now, UNIX0 + 60_000);
    first.server.update(first.net.now);
    assert.ok(hidden<{ epochKeys: Map<number, unknown> }>(first.server).epochKeys.size === 0, 'erased at the first listener');
    assert.ok(key.some((v) => v !== 0), 'the caller’s Buffer is the caller’s');
  });

  test('a client erases the entry it consumed, Buffer or Uint8Array: the rest of the token, and a pool around it, stay (finding B)', () => {
    const live = (over: 'connect' | 'abandon'): void => {
      const r = rig();
      const token = r.token();
      const pool = Buffer.alloc(96, 5);
      const kTok = pool.subarray(32, 64);
      kTok.set(token.entries[0]!.kTok);
      const before = [...kTok];
      token.entries[0]!.kTok = kTok;
      const other = { ...token.entries[0]!, kTok: new Uint8Array(32).fill(9) };
      (token.entries as ClientTokenEntry[]).push(other);
      const c = r.client({ token });
      c.connect();
      assert.deepEqual([...kTok], before, 'not before the attempt ends');
      if (over === 'connect') {
        r.run(60, c);
        assert.equal(c.state, 'connected');
      } else {
        r.net.advance(6000);
        c.update(r.net.now);
        assert.equal(c.state, 'disconnected');
      }
      assert.ok(kTok.every((v) => v === 0), over);
      assert.equal(pool[31], 5);
      assert.equal(pool[64], 5);
      assert.ok(other.kTok.every((v) => v === 9));
    };
    live('connect');
    live('abandon');
    for (const wrap of [(b: Uint8Array): Uint8Array => Buffer.from(b), (b: Uint8Array): Uint8Array => b.slice()]) {
      const r = rig();
      const token = r.token();
      const kTok = wrap(token.entries[0]!.kTok);
      token.entries[0]!.kTok = kTok;
      const c = r.client({ token });
      c.connect();
      r.run(60, c);
      assert.equal(c.state, 'connected');
      assert.ok(kTok.every((v) => v === 0));
    }
  });

  test('an entry whose key is erased is refused at construction: a consumed entry, not 16 `challenge_open`s (V1-4, V3-7)', () => {
    const r = rig();
    const token = r.token();
    const consumed = r.client({ token, socket: r.net.createSocket('10.0.0.9:1') });
    consumed.connect();
    r.net.advance(6000);
    consumed.update(r.net.now);
    assert.equal(consumed.state, 'disconnected');
    assert.throws(() => r.client({ token, socket: r.net.createSocket('10.0.0.10:1') }), (e: unknown) => e instanceof ConfigError && e.field === 'entry' && e.reason === 'entry_key_erased');
  });

  test('a client built before the entry was consumed refuses at connect, with the same code (R-2)', () => {
    const r = rig();
    const token = r.token();
    const consumed = r.client({ token, socket: r.net.createSocket('10.0.0.9:1') });
    const second = r.client({ token, socket: r.net.createSocket('10.0.0.10:1') });
    consumed.connect();
    r.net.advance(6000);
    consumed.update(r.net.now);
    assert.equal(consumed.state, 'disconnected');
    assert.throws(() => second.connect(), (e: unknown) => e instanceof ConfigError && e.field === 'entry' && e.reason === 'entry_key_erased');
    assert.equal(second.state, 'idle');
  });

  test('a client holds no copy of K_tok: the entry is the attempt\'s, and it goes at the attempt\'s end (finding B, V3-2)', () => {
    const r = rig();
    const c = r.client();
    assert.equal((c as unknown as { kTok?: Uint8Array }).kTok, undefined);
  });

  test('a store’s, a state’s and a core’s bytes do not move with the caller’s Buffer', () => {
    const key = Buffer.alloc(32, 7);
    const cookie = new CookieKeys({ tag: 1, key, startedAtMs: 0 });
    const blob = new BlobKeys({ tag: 1, key, startedAtMs: 0 });
    const secret = Buffer.alloc(32, 8);
    const s = new SealedState({ cid: new Uint8Array(8), sendSecret: secret, receiveSecret: Buffer.alloc(32, 9), committed: 0, now: 0, previousKeyGraceMs: 3000 });
    const sealedSecret = hidden<{ sendSecret: Uint8Array }>(s).sendSecret;
    key.fill(0);
    secret.fill(0);
    assert.ok(cookie.current.key.every((v) => v === 7));
    assert.ok(blob.current.key.every((v) => v === 7));
    assert.ok(sealedSecret.every((v) => v === 8));
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 0 });
    const unreliable = Buffer.from([1, 2, 3]);
    const reliable = Buffer.from([4, 5, 6]);
    const t = c.sendUnreliable(unreliable);
    const id = c.sendReliable(reliable);
    unreliable.fill(0);
    reliable.fill(0);
    const body = [...c.writePacket({ fragmentIds: [id], tickets: [t] }).bytes];
    assert.ok(body.includes(1) && body.includes(4), 'the queued bytes are their own');
  });

  test('what a decoder returns from a Buffer does not move with it', () => {
    const cid = new Uint8Array(8).fill(1);
    const reply = Buffer.from(encodeCookieReply({ protocolId: TEST_PROTOCOL_ID_V2, clientRandom: new Uint8Array(32).fill(2), cookieTag: 1, cookie: new Uint8Array(16).fill(3) }));
    const a = decodeCookieReply(reply);
    reply.fill(0);
    assert.ok(a.cookie.every((v) => v === 3) && a.clientRandom.every((v) => v === 2));
    const cs = Buffer.from([...encodeChallengeResponseHead({ protocolId: TEST_PROTOCOL_ID_V2, cid, blob: new Uint8Array(30).fill(4), counter: 0 }), ...new Uint8Array(16)]);
    const b = decodeChallengeResponse(cs);
    cs.fill(0);
    assert.ok(b.blob.every((v) => v === 4) && b.cid.every((v) => v === 1));
  });

  const entry = (i: number): ClientTokenEntry => ({ addrSet: [parseSocketAddress(`1.2.3.${i}:5`)], suite: 2, keyId: 1, nonce: new Uint8Array(12), sealedToken: new Uint8Array(512), kTok: new Uint8Array(32).fill(i) });

  test('decodeClientToken(Buffer) owns what it returns', () => {
    const bytes = Buffer.from(encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 9, entries: [entry(1)] }));
    const t = decodeClientToken(bytes, TEST_PROTOCOL_ID_V2);
    bytes.fill(0);
    assert.ok(t.entries[0]!.kTok.every((v) => v === 1));
  });

  test('R3-13: a client token refused late wipes the K_tok of every entry it had read', () => {
    for (const wrap of [(b: Uint8Array): Uint8Array => b, (b: Uint8Array): Uint8Array => Buffer.from(b)]) {
      const good = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 9, entries: [entry(1), entry(2)] });
      const trailing = wrap(new Uint8Array([...good, 0]));
      const seen: { site: WipeSite; held: boolean; buffer: Uint8Array }[] = [];
      const stop = observeWipes((site, buffer, held) => void seen.push({ site, held, buffer }));
      try {
        assert.throws(() => decodeClientToken(trailing, TEST_PROTOCOL_ID_V2), (e: unknown) => e instanceof ClientTokenError && e.code === 'trailing');
      } finally {
        stop();
      }
      const wiped = seen.filter((s) => s.site === 'token.clientTokenKeys' && s.held);
      assert.equal(wiped.length, 2);
      assert.ok(wiped.every((s) => s.buffer.every((v) => v === 0)));
      assert.ok(trailing.some((v) => v === 1), 'the caller’s bytes stay');
    }
  });

  test('a decode that succeeds wipes nothing it returns', () => {
    const bytes = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 9, entries: [entry(1), entry(2)] });
    assert.ok(decodeClientToken(bytes, TEST_PROTOCOL_ID_V2).entries.every((e, i) => e.kTok.every((v) => v === i + 1)));
  });
});

describe('W12-R3-5: a hook’s wrong-shaped answer is a counted drop, and fails closed', () => {
  const run = (change: (r: Rig) => void): Rig => {
    const r = rig();
    change(r);
    const c = r.client();
    c.connect();
    r.run(60, c);
    return r;
  };

  for (const [name, value] of [['undefined', undefined], ['null', null], ['{}', {}], ['a number', 1], ['an unknown reason', { admit: false, reason: 'nope' }], ['admit not a boolean', { admit: 1 }], ['no retry', { admit: false, reason: 'rejoin_backoff' }]] as const) {
    test(`atRequest returning ${name}`, () => {
      const r = run((q) => {
        q.admission.atRequest = () => value as never;
      });
      assert.ok(r.server.counters.admission_fault >= 1);
      assert.equal(r.server.connections.length, 0);
      assert.equal(r.server.answers.challenge, 0);
      assert.equal(r.server.answers.refuse, 0);
    });
  }

  for (const [name, value] of [['undefined', undefined], ['null', null], ['junk', 'junk'], ['0', 0], ['true', true], ['{}', {}]] as const) {
    test(`atResponse returning ${name} fails closed`, () => {
      const r = run((q) => {
        q.admission.atResponse = () => value as never;
      });
      assert.ok(r.server.counters.admission_fault >= 1);
      assert.equal(r.server.connections.length, 0, 'not admitted');
    });
  }

  for (const [name, value] of [['undefined', undefined], ['null', null], ['a string', 'x'], ['reliableRate null', { maxServerToClient: 1 << 16, tickRate: 60, reliableRate: null }], ['handshakeBudget null', { maxServerToClient: 1 << 16, tickRate: 60, handshakeBudget: null }], ['a rate that is a number', { maxServerToClient: 1 << 16, tickRate: 60, reliableRate: 5 }]] as const) {
    test(`connectionConfig returning ${name}, at the request`, () => {
      const r = run((q) => {
        q.admission.connectionConfig = () => value as never;
      });
      assert.ok(r.server.counters.admission_fault >= 1);
      assert.equal(r.server.connections.length, 0);
    });

    test(`connectionConfig returning ${name}, at the response`, () => {
      const r = run((q) => {
        const good = q.admission.connectionConfig();
        let calls = 0;
        q.admission.connectionConfig = () => (++calls > 1 ? (value as never) : good);
      });
      assert.ok(r.server.counters.admission_fault >= 1);
      assert.equal(r.server.connections.length, 0);
    });
  }

  test('a hook’s own bug still propagates, at each of the three', () => {
    for (const hook of ['atRequest', 'atResponse', 'connectionConfig'] as const) {
      const r = rig();
      r.admission[hook] = () => {
        throw new TypeError('a bug');
      };
      const c = r.client();
      c.connect();
      assert.throws(() => r.run(60, c), TypeError, hook);
    }
  });

  test('a good answer of each kind still passes', () => {
    const r = run(() => {});
    assert.equal(r.server.connections.length, 1);
    assert.equal(r.server.counters.admission_fault, 0);
  });
});

describe('W12-R3-8: test hooks are not reachable by naming them', () => {
  test('a Proxy over the options sees no key that holds them', () => {
    const options = { now: 0, receiver: 'client' as const, start: { sent: 0, remote: 0 }, config: { sendWindow: G_C2S, receiveWindow: G_S2C } };
    const hooked = withTestHooks(options, { nullScheduler: true });
    assert.deepEqual(Object.getOwnPropertySymbols(hooked), []);
    assert.deepEqual(Object.keys(hooked).sort(), Object.keys(options).sort());
    const seen: (string | symbol)[] = [];
    const watched = new Proxy(options, {
      get(target, key, receiver) {
        seen.push(key);
        return Reflect.get(target, key, receiver);
      },
    });
    assert.notEqual(new pkg.v2.ReliableEndpointV2(watched).pollPacket(1), null, 'a plain options object gets the real scheduler');
    assert.equal(seen.filter((k) => typeof k === 'symbol').length, 0, 'the endpoint reads no symbol it could be handed');
    assert.equal(new ReliableEndpointV2(hooked).pollPacket(1), null, 'and the seam still works');
    assert.notEqual(new ReliableEndpointV2({ ...hooked }).pollPacket(1), null, 'a copy carries no hook');
  });
});

describe('W12-R3-9, R3-10, R3-11', () => {
  test('R3-9: the core cap is judged before connectionConfig', () => {
    const r = rig({ policy: { coreTokenCap: 0 } });
    const good = r.admission.connectionConfig();
    r.admission.connectionConfig = () => ({ ...good, tickRate: 1.5 });
    const c = r.client();
    c.connect();
    r.run(5, c);
    assert.ok(r.server.counters.core_tokens >= 1);
    assert.equal(r.server.counters.admission_fault, 0);
  });

  test('R3-10: the cookie option is one of its three forms', () => {
    const bad = (e: unknown): boolean => e instanceof ConfigError && e.field === 'cookie' && e.reason === 'wrong_shape';
    for (const cookie of ['sometimes', null, 1, true, []]) assert.throws(() => rig({ policy: { cookie: cookie as never } }), bad, String(cookie));
    for (const cookie of ['never', 'always', { aboveRequestsPerSecond: 5 }] as const) assert.ok(rig({ policy: { cookie } }).server);
  });

  const ADDRESS_SETS: [string, unknown][] = [
    ['port 70000', [{ family: 4, bytes: new Uint8Array(4).fill(1), port: 70_000 }]],
    ['port 1.5', [{ family: 4, bytes: new Uint8Array(4).fill(1), port: 1.5 }]],
    ['no bytes', [{ family: 4, port: 5 }]],
    ['a null entry', [null]],
    ['not a list', 5],
    ['empty', []],
    ['bytes of the wrong length', [{ family: 4, bytes: new Uint8Array(3), port: 5 }]],
  ];

  for (const [name, set] of ADDRESS_SETS) {
    test(`R3-11: an address set with ${name} is the typed refusal, at the server and the issuer`, () => {
      assert.throws(() => rig({ addressSet: set as Addr[] }), (e: unknown) => e instanceof ConfigError && e.field === 'addressSet' && e.reason === 'bad_address_set');
      const issue = (): unknown => issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch: { keyId: 1, key: new Uint8Array(32), seals: 0 }, suite: 2, addrSet: set as Addr[], allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), nowMs: 1000, ttlSeconds: 60, maxTtlMs: 3_600_000 }, () => ({ nonce: new Uint8Array(12), kTok: new Uint8Array(32) }));
      assert.throws(issue, (e: unknown) => e instanceof IssueV2Error && e.code === 'bad_address_set');
    });
  }

  test('a good address set still passes', () => {
    assert.ok(rig({ addressSet: SERVER_ADDR }).server);
  });
});

describe('W12-R3-12: a re-entrant call from join', () => {
  test('a game whose neutralInput calls back during join: the input is ignored, and the join completes', () => {
    const game = new ArenaGame({ pickups: 0 });
    const neutral = game.neutralInput;
    let server: ReplicationServerV2<ArenaInput> | undefined;
    let called = 0;
    Object.defineProperty(game, 'neutralInput', {
      get() {
        if (server !== undefined) {
          called++;
          server.receive(1, new Uint8Array([9]));
        }
        return neutral;
      },
    });
    server = new ReplicationServerV2<ArenaInput>({ game, now: () => 0, simId: SIM, maxWorldEntities: 100, onModelClose: () => {} });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
    assert.ok(called > 0, 'the accessor ran during join');
    assert.equal(server.refusalsOf(1), 0);
  });
});

