import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError } from '../../src/core/config.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { DEFAULT_POLICY_V2 } from '../../src/net/policy-v2.ts';
import { HS_UDP, TEST_PROTOCOL_ID_V2, parseSocketAddress } from '../../src/net/wire-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { IssueV2Error, TokenV2Error, issueEntryWith, type ClientTokenV2, type IssueV2Options } from '../../src/security/token-v2.ts';
import { arenaSim } from '../../examples/arena-lockstep.ts';
import { ArenaGame } from '../../examples/arena-replicated.ts';
import { connectedPair, rig, type Rig } from './rig.ts';

/**
 * W12-V17: a `number` a local caller hands the core is judged where it enters, under a typed error,
 * and never reaches a writer or a BigInt on a datagram's path. Every field is in a table, with the
 * values its domain refuses; the exit 8 record gives the denominator.
 */

const SIM = new Uint8Array(32).fill(5);
const typed = (e: unknown): boolean => e instanceof ConfigError;

const INTEGER = [1.5, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53];
const CAP = [1.5, -1, Number.NaN, 2 ** 53]; // an infinity means no cap
const TIME = [-1, Number.NaN, Number.POSITIVE_INFINITY]; // a fraction of a millisecond is a time
const RATE = [-1, Number.NaN, Number.POSITIVE_INFINITY];

describe('T15, T16, T17', () => {
  test('T15: a fractional retryAfterMs from at_request is dropped and counted: a token holder’s datagram never throws', () => {
    for (const retryAfterMs of [1500.5, ...INTEGER, 2 ** 32]) {
      const r = rig();
      r.admission.request = { admit: false, reason: 'rejoin_backoff', retryAfterMs };
      const c = r.client();
      c.connect();
      r.run(60, c);
      assert.ok(r.server.counters.admission_fault >= 1, String(retryAfterMs));
      assert.deepEqual(r.server.canonicalState().usedTokens, []);
      assert.equal(r.server.answers.refuse, 0);
    }
    const r = rig();
    r.admission.request = { admit: false, reason: 'rejoin_backoff', retryAfterMs: 2 ** 32 - 1 };
    const c = r.client();
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'disconnected', 'the largest a varU holds is a refusal like any other');
  });

  test('T16: a fractional appCode or retryAfterMs is a ConfigError, and the connection stays open', () => {
    for (const bad of [1.5, ...INTEGER, 2 ** 32]) {
      const r = rig();
      const { c } = connectedPair(r);
      const id = r.server.connections[0]!;
      const sent = r.sent.length;
      assert.throws(() => r.server.disconnect(id, { reason: 'application', appCode: bad }), (e: unknown) => e instanceof ConfigError && e.field === 'appCode', String(bad));
      assert.throws(() => r.server.disconnect(id, { reason: 'too_slow', retryAfterMs: bad }), (e: unknown) => e instanceof ConfigError && e.field === 'retryAfterMs', String(bad));
      assert.equal(r.server.connections.length, 1);
      assert.equal(r.sent.length, sent);
      assert.throws(() => c.disconnect({ reason: 'application', appCode: bad }), (e: unknown) => e instanceof ConfigError && e.field === 'appCode', String(bad));
      assert.equal(c.state, 'connected');
    }
    const r = rig();
    const { c } = connectedPair(r);
    c.disconnect({ reason: 'application', appCode: 2 ** 32 - 1 });
    assert.equal(c.state, 'disconnected');
  });

  test('T17: a fractional blobLifetimeMs is a ConfigError at construction', () => {
    assert.throws(() => rig({ policy: { blobLifetimeMs: 1000.0005 } }), (e: unknown) => e instanceof ConfigError && e.field === 'blobLifetimeMs');
    assert.throws(() => rig({ policy: referencePolicyV2({ blobLifetimeMs: 1000.0005 }) }), (e: unknown) => e instanceof ConfigError && e.field === 'blobLifetimeMs');
  });
});

describe('every other number at its seam', () => {
  const server = (name: string, field: string, values: number[], build: (v: number) => void): void => {
    test(`${name}.${field}`, () => {
      for (const v of values) assert.throws(() => build(v), (e: unknown) => typed(e) && (e as ConfigError).field === field, String(v));
    });
  };

  server('server', 'coreIndex', [...INTEGER, 256], (v) => rig({ coreIndex: v }));
  server('server', 'flushIntervalMs', [0, -1, Number.NaN, 3_600_001], (v) => rig({ flushIntervalMs: v }));
  server('epochKey', 'keyId', [...INTEGER, 2 ** 32], (v) => rig({ epochKeys: [{ keyId: v, key: new Uint8Array(32) }] }));
  server('epochKey', 'endMs', TIME, (v) => rig({ epochKeys: [{ keyId: 1, key: new Uint8Array(32), endMs: v }] }));
  server('client', 'flushIntervalMs', [0, -1, Number.NaN, 3_600_001], (v) => rig().client({ flushIntervalMs: v }));
  server('client', 'maxDatagram', INTEGER, (v) => rig().client({ maxDatagram: v }));

  for (const [field, values] of [
    ['challengePacingMs', TIME],
    ['challengeCap', CAP],
    ['coreTokenCap', CAP],
    ['identityTokenCap', [...CAP, 0]],
    ['defaultAllocationTokenCap', CAP],
    ['blobLifetimeMs', [...INTEGER, 0]],
    ['previousKeyGraceMs', TIME],
    ['pathRetryMs', [...TIME, 0]],
    ['pathValidationTimeoutMs', [...TIME, 0]],
    ['maxConnections', [...CAP, 0]],
    ['cookiePeriodMs', [...TIME, 0]],
    ['blobPeriodMs', [...TIME, 0]],
  ] as const) {
    server('policy', field, [...values], (v) => rig({ policy: referencePolicyV2({ [field]: v }) }));
  }

  for (const [field, values] of [
    ['handshakesPerSecond', RATE],
    ['handshakeBurst', RATE],
    ['connectionVerifyPerSecond', RATE],
    ['connectionVerifyBurst', RATE],
    ['coreTokenCap', CAP],
    ['blobLifetimeMs', [...INTEGER, 0]],
    ['previousKeyGraceMs', TIME],
    ['pathRetryMs', [...TIME, 0]],
    ['pathValidationTimeoutMs', [...TIME, 0]],
    ['inboundBytesPerTick', RATE],
    ['allocationTokenCap', CAP],
    ['allocationHandshakesPerSecond', RATE],
    ['allocationHandshakeBurst', RATE],
  ] as const) {
    server('production', field, [...values], (v) => rig({ policy: { [field]: v } }));
  }

  /** A bad value from the hook is a counted drop on the receive path (R2-4); the client never connects. */
  const withConfig = (over: object): number => {
    const r: Rig = rig();
    const base = r.admission.connectionConfig();
    r.admission.connectionConfig = () => ({ ...base, ...over });
    const c = r.client();
    c.connect();
    r.run(60, c);
    return r.server.counters.admission_fault;
  };
  const config = (field: string, values: readonly number[], build: (v: number) => object): void => {
    test(`config.${field}`, () => {
      for (const v of values) assert.ok(withConfig(build(v)) >= 1, `${field} = ${v}`);
    });
  };
  config('maxServerToClient', [...INTEGER, (1 << 20) + 1], (v) => ({ maxServerToClient: v }));
  config('tickRate', [...INTEGER, 0, 1001], (v) => ({ tickRate: v }));
  config('tokenCap', [...CAP, Number.POSITIVE_INFINITY], (v) => ({ tokenCap: v }));
  config('bytesPerSecond', [...RATE, 0], (v) => ({ reliableRate: { bytesPerSecond: v, depthBytes: 2000 } }));
  config('depthBytes', [...RATE, 0, 500, 1158], (v) => ({ reliableRate: { bytesPerSecond: 1000, depthBytes: v } }));
  config('perSecond', RATE, (v) => ({ handshakeBudget: { perSecond: v, burst: 1 } }));
  config('burst', RATE, (v) => ({ handshakeBudget: { perSecond: 0, burst: v } }));

  test('a depth of exactly the largest chunk is legal, and delivers', () => {
    assert.equal(withConfig({ reliableRate: { bytesPerSecond: 1000, depthBytes: 1159 } }), 0);
  });

  test('R2-4: a hook that throws ConfigError is a counted drop; anything else it throws is a bug, and propagates', () => {
    const r = rig();
    r.admission.atRequest = () => {
      throw new ConfigError('x', 'not_a_number', 'a game’s bad hook');
    };
    const c = r.client();
    c.connect();
    r.run(30, c);
    assert.ok(r.server.counters.admission_fault >= 1);
    const q = rig();
    q.admission.atRequest = () => {
      throw new TypeError('a bug');
    };
    const d = q.client();
    d.connect();
    assert.throws(() => q.run(30, d), TypeError);
  });

  test('R2-4: a ConfigError from connectionConfig at the response drops the same way', () => {
    const r = rig();
    const good = r.admission.connectionConfig();
    let calls = 0;
    r.admission.connectionConfig = () => {
      if (++calls > 1) throw new ConfigError('x', 'not_a_number', 'a game’s bad hook');
      return good;
    };
    const c = r.client();
    c.connect();
    r.run(30, c);
    assert.ok(r.server.counters.admission_fault >= 1);
    assert.equal(r.server.connections.length, 0);
  });

  test('R2-11: a capacity drop comes before a bad config, and the hook is not asked', () => {
    const r = rig();
    r.admission.response = 'capacity';
    const good = r.admission.connectionConfig();
    let calls = 0;
    r.admission.connectionConfig = () => (++calls > 1 ? { ...good, tickRate: 1.5 } : good);
    const c = r.client();
    c.connect();
    r.run(5, c);
    assert.ok(r.server.counters.capacity >= 1);
    assert.equal(r.server.counters.admission_fault, 0);
    assert.equal(calls, 1, 'only at the request');
  });

  test('a bad ConnectionConfig at the response changes nothing: the old connection stands', () => {
    const r = rig();
    const closes: string[] = [];
    r.server.onClose = (_c, why) => void closes.push(why.reason);
    const a = r.client();
    a.connect();
    r.run(60, a);
    assert.equal(a.state, 'connected');
    const good = r.admission.connectionConfig();
    const b = r.client({ socket: r.net.createSocket('10.0.0.30:4000') });
    let calls = 0;
    r.admission.connectionConfig = () => (++calls > 1 ? { ...good, tickRate: 1.5 } : good);
    b.connect();
    r.run(60, b);
    assert.ok(r.server.counters.admission_fault >= 1);
    assert.deepEqual(closes, [], 'not superseded');
    assert.equal(r.server.connections.length, 1);
    assert.equal(r.server.canonicalState().usedTokens.filter((t) => t.consumed).length, 1, 'only the first token is consumed');
  });

  const lockstep = (over: object): void => {
    const s = new LockstepServerV2({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => 0, simId: SIM, onModelClose: () => {}, ...over });
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
  };
  server('lockstep', 'playerCount', [...INTEGER, 0, 33], (v) => lockstep({ playerCount: v }));
  server('lockstep', 'tickRate', [...INTEGER, 0, 1001], (v) => lockstep({ tickRate: v }));
  server('lockstep', 'hashInterval', [...INTEGER, 0], (v) => lockstep({ hashInterval: v }));
  server('lockstep', 'historyTicks', [...INTEGER, 0, 3, 2 ** 15], (v) => lockstep({ historyTicks: v }));
  server('lockstep', 'maxLeadTicks', [...INTEGER, 2 ** 14 + 1], (v) => lockstep({ maxLeadTicks: v }));
  server('lockstep', 'maxMessageBytes', [...INTEGER, 23, 1168], (v) => lockstep({ maxMessageBytes: v }));

  const replication = (over: object): void => {
    const s = new ReplicationServerV2({ game: new ArenaGame({ pickups: 0 }), now: () => 0, simId: SIM, maxWorldEntities: 100, onModelClose: () => {}, ...over });
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
  };
  server('replication', 'tickRate', [...INTEGER, 0, 1001], (v) => replication({ tickRate: v }));
  server('replication', 'snapshotEveryTicks', [...INTEGER, 0], (v) => replication({ snapshotEveryTicks: v }));
  server('replication', 'maxSnapshotBytes', [...INTEGER, 23, 1152, 1169, 2000, 100_000], (v) => replication({ maxSnapshotBytes: v }));
  server('replication', 'maxInputQueue', [...INTEGER, 0], (v) => replication({ maxInputQueue: v }));
  server('replication', 'historyTicks', [...INTEGER, 0, 3, 256], (v) => replication({ historyTicks: v }));

  const lockstepClient = (over: object): void => void new LockstepClientV2({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: () => {} }, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: () => {}, ...over });
  server('lockstepClient', 'inputDelayTicks', [...INTEGER, 65], (v) => lockstepClient({ inputDelayTicks: v }));
  server('lockstepClient', 'maxPredictionTicks', [...INTEGER, 0, 257], (v) => lockstepClient({ maxPredictionTicks: v }));

  const withToken = (change: (t: ClientTokenV2) => void): void => {
    const r = rig();
    const token = r.token();
    change(token);
    r.client({ token });
  };
  server('clientToken', 'expiresAt', [...INTEGER, 2 ** 32], (v) => withToken((t) => void (t.expiresAt = v)));
  server('clientToken', 'protocolId', [...INTEGER, 2 ** 32], (v) => withToken((t) => void (t.protocolId = v)));
  server('clientToken', 'keyId', [...INTEGER, 2 ** 32], (v) => withToken((t) => void (t.entries[0]!.keyId = v)));
  test('clientToken: a nonce, sealed token or K_tok of the wrong length is refused at construction', () => {
    for (const [field, change] of [
      ['nonce', (t: ClientTokenV2) => void (t.entries[0]!.nonce = new Uint8Array(11))],
      ['sealedToken', (t: ClientTokenV2) => void (t.entries[0]!.sealedToken = new Uint8Array(1))],
      ['kTok', (t: ClientTokenV2) => void (t.entries[0]!.kTok = new Uint8Array(16))],
    ] as const) {
      assert.throws(() => withToken(change), (e: unknown) => e instanceof ConfigError && e.field === field && e.reason === 'wrong_length', field);
    }
  });

  test('server.addressSet: empty, family 7, unequal ports and a repeated family are refused', () => {
    const bad = (e: unknown): boolean => e instanceof ConfigError && e.field === 'addressSet' && e.reason === 'bad_address_set';
    assert.throws(() => rig({ addressSet: [] }), bad);
    assert.throws(() => rig({ addressSet: [parseSocketAddress('[fe80::1%3]:5000')] }), bad);
    assert.throws(() => rig({ addressSet: [parseSocketAddress('1.2.3.4:5000'), parseSocketAddress('[2001:db8::1]:5001')] }), bad);
    assert.throws(() => rig({ addressSet: [parseSocketAddress('1.2.3.4:5000'), parseSocketAddress('1.2.3.5:5000')] }), bad);
  });

  test('epochKey: a key of any length but 32 is refused at construction, never left to fail as token_open', () => {
    for (const n of [0, 16, 31, 33]) {
      assert.throws(() => rig({ epochKeys: [{ keyId: 1, key: new Uint8Array(n) }] }), (e: unknown) => e instanceof ConfigError && e.field === 'key' && e.reason === 'wrong_length', String(n));
    }
  });

  server('cookie', 'aboveRequestsPerSecond', RATE, (v) => rig({ policy: { cookie: { aboveRequestsPerSecond: v } } }));
  for (const field of ['bytesPerSecond', 'burstBytes', 'sharedBytesPerSecond', 'sharedBurstBytes'] as const) {
    server('openLimiter', field, RATE, (v) => rig({ policy: { openLimiter: { ...DEFAULT_POLICY_V2.openLimiter, [field]: v } } }));
  }
  server('openLimiter', 'slots', [...INTEGER, 0], (v) => rig({ policy: { openLimiter: { ...DEFAULT_POLICY_V2.openLimiter, slots: v } } }));

  test('a limiter or budget given NaN or an infinity is refused, so it can never turn a budget off', () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
      assert.throws(() => rig({ policy: { handshakeBurst: bad } }), typed);
      assert.throws(() => rig({ policy: { openLimiter: { ...DEFAULT_POLICY_V2.openLimiter, burstBytes: bad } } }), typed);
    }
    assert.throws(() => rig({ policy: { coreTokenCap: Number.POSITIVE_INFINITY } }), typed, 'only a reference policy has no cap');
    assert.throws(() => rig({ policy: { allocationTokenCap: Number.POSITIVE_INFINITY } }), typed);
  });

  test('legal values stay legal', () => {
    lockstep({ playerCount: 32, tickRate: 1000, hashInterval: 1, historyTicks: 1, maxLeadTicks: 0, maxMessageBytes: 24 });
    lockstep({ historyTicks: 2 ** 14, maxLeadTicks: 2 ** 14, maxMessageBytes: 1167 });
    replication({ tickRate: 1000, snapshotEveryTicks: 1, maxSnapshotBytes: 24, maxInputQueue: 1, historyTicks: 1 });
    replication({ maxSnapshotBytes: 1151, historyTicks: 128 });
    lockstepClient({ inputDelayTicks: 0, maxPredictionTicks: 1 });
    lockstepClient({ inputDelayTicks: 64, maxPredictionTicks: 256 });
    rig({ coreIndex: 255, flushIntervalMs: 3.3, policy: referencePolicyV2({ challengeCap: Number.POSITIVE_INFINITY, cookiePeriodMs: null }) });
    rig().client({ maxDatagram: HS_UDP, flushIntervalMs: 3.3 });
  });

  const issue = (over: Partial<IssueV2Options>, epoch: Partial<IssueV2Options['epoch']> = {}): void => {
    issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch: { keyId: 1, key: new Uint8Array(32), seals: 0, ...epoch }, suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), nowMs: 1000, ttlSeconds: 60, maxTtlMs: 3_600_000, ...over }, () => ({ nonce: new Uint8Array(12), kTok: new Uint8Array(32) }));
  };
  const issueCode = (f: () => void): string => {
    try {
      f();
      return 'accepted';
    } catch (e) {
      assert.ok(e instanceof IssueV2Error, String(e));
      return e.code;
    }
  };

  test('R2-15: the issuer judges every field before it draws', () => {
    let draws = 0;
    const attempt = (over: Partial<IssueV2Options>, epoch: Partial<IssueV2Options['epoch']> = {}): string => {
      try {
        issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch: { keyId: 1, key: new Uint8Array(32), seals: 0, ...epoch }, suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), nowMs: 1000, ttlSeconds: 60, maxTtlMs: 3_600_000, ...over }, () => {
          draws++;
          return { nonce: new Uint8Array(12), kTok: new Uint8Array(32) };
        });
        return 'accepted';
      } catch (e) {
        assert.ok(e instanceof IssueV2Error || e instanceof TokenV2Error, String(e));
        return e.code;
      }
    };
    assert.equal(attempt({ userData: new Uint8Array(257) }), 'token_too_large');
    assert.equal(attempt({}, { key: new Uint8Array(16) }), 'bad_key');
    assert.equal(attempt({ allocationId: new Uint8Array(15) }), 'bad_field');
    assert.equal(attempt({ playerId: new Uint8Array(31) }), 'bad_field');
    assert.equal(attempt({ simId: new Uint8Array(31) }), 'bad_field');
    assert.equal(attempt({ addrSet: [] }), 'bad_address_set');
    assert.equal(attempt({ addrSet: [parseSocketAddress('[fe80::1%3]:5')] }), 'bad_address_set');
    assert.equal(draws, 0, 'nothing was drawn');
    assert.equal(attempt({ userData: new Uint8Array(256) }), 'accepted');
    assert.equal(draws, 1);
  });

  test('the issuer: protocolId, keyId, seals and maxTtlMs are typed refusals before anything is drawn', () => {
    for (const v of [...INTEGER, 2 ** 32]) {
      assert.equal(issueCode(() => issue({ protocolId: v })), 'bad_protocol_id', String(v));
      assert.equal(issueCode(() => issue({}, { keyId: v })), 'bad_key_id', String(v));
    }
    for (const v of [1.5, -1, Number.NaN]) assert.equal(issueCode(() => issue({}, { seals: v })), 'bad_seals', String(v));
    for (const v of INTEGER) assert.equal(issueCode(() => issue({ maxTtlMs: v })), 'bad_max_ttl', String(v));
    assert.equal(issueCode(() => issue({})), 'accepted');
    for (const v of [0, 2 ** 32 - 1]) {
      assert.equal(issueCode(() => issue({ protocolId: v })), 'accepted', `protocolId ${v}`);
      assert.equal(issueCode(() => issue({}, { keyId: v })), 'accepted', `keyId ${v}`);
    }
    assert.equal(issueCode(() => issue({ maxTtlMs: 0 })), 'lifetime_exceeds_max_ttl', 'a maxTtl of 0 is a number, and no lifetime fits it');
  });
});
