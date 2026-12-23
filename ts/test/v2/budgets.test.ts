import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DEFAULT_POLICY_V2, HierarchicalLimiter, openWorkUnits, productionPolicyV2, type AdmitResponse, type Charge, type ServerPolicyV2 } from '../../src/net/policy-v2.ts';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { encodeConnectRequestV2, parseSocketAddress, sealShort, HS_UDP } from '../../src/net/wire-v2.ts';
import { EntropyError } from '../../src/security/entropy.ts';
import { CLIENT, CountingEntropy, OTHER, UNIX0, connectedPair, pingOf, rig, serverConn } from './rig.ts';

/** P.7 steps 2 and 7, the handshake budgets, and draw before state (H.7): who pays, and who gets it back. */

class Ledger {
  takes = 0;
  refunds = 0;

  charge(): Charge {
    this.takes++;
    return { refund: () => void this.refunds++ };
  }
}

function policy(over: Partial<ServerPolicyV2> = {}): { verify: Ledger; prefix: Ledger; response: Ledger; open: Ledger; allocation: Ledger; handshake: Ledger; cookie: Ledger; p: ServerPolicyV2 } {
  const l = { verify: new Ledger(), prefix: new Ledger(), response: new Ledger(), open: new Ledger(), allocation: new Ledger(), handshake: new Ledger(), cookie: new Ledger() };
  return {
    ...l,
    p: referencePolicyV2({
      scheduler: 'default',
      connectionVerify: () => ({ take: () => l.verify.charge() }),
      prefixVerify: () => l.prefix.charge(),
      responseVerify: () => l.response.charge(),
      openBudget: () => l.open.charge(),
      allocationBudget: () => l.allocation.charge(),
      handshakeBudget: () => l.handshake.charge(),
      cookieBudget: () => l.cookie.charge(),
      ...over,
    }),
  };
}

describe('P.7 step 2 and C7v2\'s refund: a datagram pays for its AEAD unless it passes step 7', () => {
  test('a passing Data or Disconnect from the current path is refunded, once', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    const p = connectedPair(r);
    const takes = b.verify.takes;
    const refunds = b.verify.refunds;
    assert.equal(p.inject(CLIENT, pingOf(100)), 'accept');
    assert.equal(b.verify.takes, takes + 1);
    assert.equal(b.verify.refunds, refunds + 1);
    assert.equal(p.inject(CLIENT, new Uint8Array([0]), 'disconnect'), 'accept');
    assert.equal(b.verify.refunds, refunds + 2);
  });

  test('one dropped at step 7 keeps its charge', () => {
    const b = policy({ inbound: () => ({ take: () => false }) });
    const r = rig({ policy: b.p });
    const p = connectedPair(r);
    const refunds = b.verify.refunds;
    const limited = r.server.counters.post_auth_limited;
    assert.equal(p.inject(CLIENT, pingOf(100)), 'ignore_after_auth');
    assert.equal(b.verify.refunds, refunds);
    assert.equal(r.server.counters.post_auth_limited, limited + 1);
  });

  test('a forgery and a replay keep theirs', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    const p = connectedPair(r);
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    const good = p.seal(pingOf(100));
    assert.equal(r.server.handleDatagram(CLIENT, good, r.net.now, UNIX0), 'accept');
    const refunds = b.verify.refunds;
    assert.equal(r.server.handleDatagram(CLIENT, good, r.net.now, UNIX0), 'ignore');
    assert.equal(r.server.counters.replayed, 1);
    assert.equal(r.server.handleDatagram(CLIENT, sealShort('data', 0, cid, 500, new Uint8Array(32), new Uint8Array(7)), r.net.now, UNIX0), 'ignore');
    assert.equal(r.server.counters.forged, 1);
    assert.equal(b.verify.refunds, refunds);
  });

  test('a source that is not the current path pays its prefix, never the connection', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    const p = connectedPair(r);
    const v = b.verify.takes;
    const pf = b.prefix.takes;
    p.inject(OTHER, pingOf(100));
    assert.equal(b.verify.takes, v);
    assert.equal(b.prefix.takes, pf + 1);
    assert.equal(b.prefix.refunds, 1, 'it passed step 7');
  });

  test('over its budget a datagram is `verify_budget`, unopened', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', connectionVerify: () => ({ take: () => null }), verifyPool: () => null }) });
    const p = connectedPair(r);
    const fails = r.server.counters.forged;
    const spent = r.server.counters.verify_budget;
    assert.equal(p.inject(CLIENT, pingOf(100)), 'ignore');
    assert.equal(r.server.counters.verify_budget, spent + 1);
    assert.equal(r.server.counters.forged, fails);
  });
});

describe('C7v2: past the connection\'s verify bucket a charge falls back to the core\'s pool', () => {
  const small = (over: object = {}): ServerPolicyV2 => productionPolicyV2({ cookie: 'never', connectionVerifyPerSecond: 1, connectionVerifyBurst: 2, ...over }, new CountingEntropy(), 0);

  test('on the path: the connection first, then the pool, then `verify_budget`; a refund goes back to the pool', () => {
    const r = rig({ policy: small({ verifyPoolWuPerSecond: 1, verifyPoolBurstWu: 3 * openWorkUnits(100) }) });
    const p = connectedPair(r);
    const forged = r.server.counters.forged;
    const junk = p.seal(pingOf(100));
    junk[junk.length - 1]! ^= 1;
    for (let i = 0; i < 5; i++) assert.equal(r.server.handleDatagram(CLIENT, junk, r.net.now, UNIX0), 'ignore');
    assert.equal(r.server.counters.forged - forged, 5, 'two on the bucket and three on the pool');
    assert.equal(r.server.handleDatagram(CLIENT, junk, r.net.now, UNIX0), 'ignore');
    assert.equal(r.server.counters.verify_budget, 1, 'both dry');
  });

  test('a passing datagram refunds what it took from the pool', () => {
    const r = rig({ policy: small({ verifyPoolWuPerSecond: 1, verifyPoolBurstWu: 600 }) });
    const p = connectedPair(r);
    const budget = r.server.counters.verify_budget;
    const spend = p.seal(pingOf(100));
    spend[spend.length - 1]! ^= 1;
    r.server.handleDatagram(CLIENT, spend, r.net.now, UNIX0);
    r.server.handleDatagram(CLIENT, spend, r.net.now, UNIX0);
    for (let i = 0; i < 10; i++) assert.equal(p.inject(CLIENT, pingOf(100)), 'accept', `${i}: the pool's charge came back`);
    assert.equal(r.server.counters.verify_budget, budget);
  });

  test('the default pool is Rust\'s: 5,000 ceiling-sized opens a second of depth 100', () => {
    assert.equal(DEFAULT_POLICY_V2.verifyPoolWuPerSecond, 5000 * 1972);
    assert.equal(DEFAULT_POLICY_V2.verifyPoolBurstWu, 100 * 1972);
    assert.equal(openWorkUnits(1200), 1972);
    assert.equal(openWorkUnits(27), 505);
  });
});

describe('a ChallengeResponse pays too (H.7 step 2)', () => {
  test('an authenticated one is refunded (it has no step 7), a forged one keeps its charge', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    const c = r.client();
    c.connect();
    r.run(30, c);
    assert.equal(b.response.takes, 1);
    assert.equal(b.response.refunds, 1);
    r.server.handleDatagram(CLIENT, new Uint8Array(100).fill(0x53), r.net.now, UNIX0); // does not even decode
    assert.equal(b.response.takes, 1);
  });

  test('a drop after the open keeps its charge: only the commit refunds (M2-E14)', () => {
    for (const [verdict, counter] of [['refused_since', 'refused_since'], ['capacity', 'capacity'], ['nonsense', 'admission_fault']] as const) {
      const b = policy();
      const r = rig({ policy: b.p });
      r.admission.response = verdict as AdmitResponse;
      const c = r.client();
      c.connect();
      r.run(30, c);
      assert.equal(r.server.counters[counter], 1, verdict);
      assert.equal(b.response.takes, 1);
      assert.equal(b.response.refunds, 0, `${verdict} keeps its charge`);
      r.admission.response = 'admit';
      r.run(200, c);
      assert.equal(c.state, 'connected');
      assert.ok(b.response.takes >= 2);
      assert.equal(b.response.refunds, 1, 'the commit refunds, once');
    }
  });

  test('T20b: junk from the victim\'s own address cannot starve its response: its CID\'s bucket is its own', () => {
    const run = (cidLevel: boolean): string => {
      const openLimiter = { slots: 4096, bytesPerSecond: 1, burstBytes: 4800, sharedBytesPerSecond: 1, sharedBurstBytes: 1, ...(cidLevel ? {} : { cidBytesPerSecond: 0, cidBurstBytes: 0 }) };
      const r = rig({ policy: productionPolicyV2({ openLimiter, cookie: 'never' }, new CountingEntropy(), 0) });
      const c = r.client();
      const socket = (c as unknown as { socket: { send(to: string, d: Uint8Array): void } }).socket;
      const send = socket.send.bind(socket);
      let held: Uint8Array | null = null;
      socket.send = (to, d): void => {
        if (d[0] === 0x53) held = d;
        else send(to, d);
      };
      c.connect();
      r.run(30, c);
      const response = held! as Uint8Array;
      for (let i = 0; i < 40; i++) {
        const junk = response.slice();
        junk[5] = i;
        junk[6] = 0xee;
        r.server.handleDatagram(CLIENT, junk, r.net.now, UNIX0);
      }
      return r.server.handleDatagram(CLIENT, response, r.net.now, UNIX0);
    };
    assert.equal(run(true), 'accept');
    assert.equal(run(false), 'ignore', 'the control: with no CID bucket the flood starves it');
  });

  test('a response past its CID bucket falls through to the prefixes and the shared pool', () => {
    const l = new HierarchicalLimiter({ slots: 4096, bytesPerSecond: 1, burstBytes: 100, sharedBytesPerSecond: 1, sharedBurstBytes: 50, cidBytesPerSecond: 1, cidBurstBytes: 10 }, new CountingEntropy(), 0);
    const a = parseSocketAddress('10.1.2.3:1');
    const cid = new Uint8Array(8).fill(1);
    assert.equal(l.take(a, 10, 0, cid)!.keys.length, 1);
    const past = l.take(a, 10, 0, cid)!;
    assert.equal(past.keys.length, 2, 'the two IPv4 levels');
    assert.equal(past.shared, false);
    l.refund(past, 0);
    assert.equal(l.take(a, 100, 0, cid)!.shared, false, 'its refund was whole');
    assert.equal(l.take(a, 50, 0, cid)!.shared, true);
    assert.equal(l.take(a, 1, 0, cid), null);
  });

  test('over its budget: `verify_budget`, before the blob is opened', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', responseVerify: () => null }) });
    const c = r.client();
    c.connect();
    r.run(30, c);
    assert.ok(r.server.counters.verify_budget > 0);
    assert.equal(r.server.counters.blob_open, 0);
    assert.equal(c.state, 'responding');
  });
});

describe('the ConnectRequest budgets and draw before state (H.7)', () => {
  const request = (r: ReturnType<typeof rig>): Uint8Array => {
    const t = r.token();
    const e = t.entries[0]!;
    return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: new Uint8Array(32).fill(2), clientShare: new Uint8Array(32), cookieTag: 0, cookie: new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
  };

  test('a Challenge commits all three charges', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    assert.equal(r.server.handleDatagram(CLIENT, request(r), 0, UNIX0), 'accept');
    assert.deepEqual([b.open.takes, b.allocation.takes, b.handshake.takes], [1, 1, 1]);
    assert.deepEqual([b.open.refunds, b.allocation.refunds, b.handshake.refunds], [0, 0, 0]);
  });

  test('a refused draw refunds every charge, changes nothing, and is counted', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    r.entropy.refuse = true;
    assert.throws(() => r.server.handleDatagram(CLIENT, request(r), 0, UNIX0), EntropyError);
    assert.deepEqual([b.open.refunds, b.allocation.refunds, b.handshake.refunds], [1, 1, 1]);
    assert.deepEqual(r.server.canonicalState().usedTokens, []);
    assert.equal(r.server.counters.entropy_refused, 1);
    assert.equal(r.server.tokenTime, 0);
  });

  test('a drop keeps what it incurred: open at a bad token, open and allocation at the server budget', () => {
    const b = policy();
    const r = rig({ policy: b.p });
    const forged = request(r);
    forged[200] = forged[200]! ^ 1;
    assert.equal(r.server.handleDatagram(CLIENT, forged, 0, UNIX0), 'ignore');
    assert.deepEqual([b.open.takes, b.open.refunds, b.allocation.takes], [1, 0, 0]);
    const c = policy({ handshakeBudget: () => null });
    const s = rig({ policy: c.p });
    assert.equal(s.server.handleDatagram(CLIENT, request(s), 0, UNIX0), 'ignore');
    assert.equal(s.server.counters.handshake_budget, 1);
    assert.deepEqual([c.open.refunds, c.allocation.refunds], [0, 0]);
    assert.deepEqual(s.server.canonicalState().usedTokens, []);
  });

  test('each budget drops under its own reason, in order', () => {
    const open = rig({ policy: policy({ openBudget: () => null }).p });
    open.server.handleDatagram(CLIENT, request(open), 0, UNIX0);
    assert.equal(open.server.counters.open_budget, 1);
    const allocation = rig({ policy: policy({ allocationBudget: () => null }).p });
    allocation.server.handleDatagram(CLIENT, request(allocation), 0, UNIX0);
    assert.equal(allocation.server.counters.allocation_budget, 1);
    const cap = rig({ policy: policy({ coreTokenCap: 0 }).p });
    cap.server.handleDatagram(CLIENT, request(cap), 0, UNIX0);
    assert.equal(cap.server.counters.core_tokens, 1);
    const alloc = rig({ policy: policy({ defaultAllocationTokenCap: 0 }).p });
    alloc.server.handleDatagram(CLIENT, request(alloc), 0, UNIX0);
    assert.equal(alloc.server.counters.allocation_tokens, 1);
  });

  test('a cookie drop keeps its charge, and its budget is its own', () => {
    const b = policy({ cookieRequired: () => true, cookieBudget: () => null });
    const r = rig({ policy: b.p });
    assert.equal(r.server.handleDatagram(CLIENT, request(r), 0, UNIX0), 'ignore');
    assert.equal(r.server.counters.cookie_budget, 1);
    assert.equal(b.open.takes, 0, 'the cookie comes before the pre-open budget');
  });

  test('an allocation at its token cap evicts through the identity cap first, so a full identity still gets in', () => {
    const b = policy({ defaultAllocationTokenCap: 4 });
    const r = rig({ policy: b.p });
    for (let i = 0; i < 5; i++) assert.equal(r.server.handleDatagram(CLIENT, request(r), i, UNIX0), 'accept', String(i));
    assert.equal(r.server.canonicalState().usedTokens.length, 4);
    assert.equal(r.server.counters.allocation_tokens, 0);
  });

  // The v2 mutant lane's survivors on the used-token record (M2-WP21 part 2): retention from a late
  // Challenge, the expiry index's buckets, an eviction from the front of an identity's list, when step 15
  // reads the whole record, and the allocation cap's count.
  const requestOf = (r: ReturnType<typeof rig>, player: number): Uint8Array => {
    const t = r.token(2, player);
    const e = t.entries[0]!;
    return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: new Uint8Array(32).fill(2), clientShare: new Uint8Array(32), cookieTag: 0, cookie: new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
  };
  const expiryOf = (q: Uint8Array): number => new DataView(q.buffer, q.byteOffset).getUint32(9, true) * 1000;

  test('retention counts from the last Challenge, not from the clock\'s zero', () => {
    const r = rig();
    const q = request(r);
    r.server.handleDatagram(CLIENT, q, 100_000, UNIX0); // a Challenge late in the server's run
    r.server.handleDatagram(OTHER, new Uint8Array(1), 100_001, expiryOf(q)); // token time past the token's expiry
    r.server.update(101_000);
    assert.equal(r.server.canonicalState().usedTokens.length, 1, 'a second after its Challenge, within the lifetime');
    r.server.update(105_001);
    assert.equal(r.server.canonicalState().usedTokens.length, 0);
  });

  test('an identity at its cap evicts its oldest live entry each time, and every entry of one expiry second is freed', () => {
    const r = rig();
    let q = request(r);
    for (let i = 0; i < 6; i++) {
      q = request(r); // one identity, one expiry second
      assert.equal(r.server.handleDatagram(CLIENT, q, i, UNIX0), 'accept', String(i));
    }
    assert.equal(r.server.canonicalState().usedTokens.length, 4, 'the identity cap holds at 4');
    r.server.handleDatagram(OTHER, new Uint8Array(1), 6_000, expiryOf(q));
    r.server.update(6_000);
    assert.equal(r.server.canonicalState().usedTokens.length, 0, 'every entry of the expired second is freed');
  });

  test('step 15 reads the whole record only when a cap binds: another identity\'s expired entry waits for the update', () => {
    const r = rig({ policy: policy({ coreTokenCap: 3 }).p });
    const x = requestOf(r, 0xb3);
    assert.equal(r.server.handleDatagram(CLIENT, x, 0, UNIX0), 'accept');
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb2), 1, UNIX0), 'accept');
    // Both past retention at the next request's token time (its own token issued later); the core cap (3) does not bind.
    r.net.advance(6_000);
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb2), 6_000, expiryOf(x)), 'accept');
    assert.equal(r.server.canonicalState().usedTokens.length, 2, 'its own expired entry freed, the other identity\'s not yet');
    r.server.update(6_000);
    assert.equal(r.server.canonicalState().usedTokens.length, 1);
  });

  test('the allocation cap counts no entry past retention, and reads the whole record before it refuses', () => {
    const r = rig({ policy: policy({ defaultAllocationTokenCap: 2 }).p });
    const x = requestOf(r, 0xb3);
    assert.equal(r.server.handleDatagram(CLIENT, x, 0, UNIX0), 'accept');
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb4), 1, UNIX0), 'accept');
    // The allocation holds 2, both past retention by then: a third identity (its token issued later) finds room.
    r.net.advance(6_000);
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb2), 6_000, expiryOf(x)), 'accept');
    assert.equal(r.server.counters.allocation_tokens, 0);
  });

  test('the allocation cap refuses a new identity when its live entries fill it', () => {
    const r = rig({ policy: policy({ defaultAllocationTokenCap: 2 }).p });
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb3), 0, UNIX0), 'accept');
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb4), 1, UNIX0), 'accept');
    assert.equal(r.server.handleDatagram(CLIENT, requestOf(r, 0xb2), 2, UNIX0), 'ignore');
    assert.equal(r.server.counters.allocation_tokens, 1);
  });

  test('an entry is forgotten only once token time passes expiresAt and more than the blob lifetime has passed since its last Challenge', () => {
    const r = rig();
    const q = request(r);
    r.server.handleDatagram(CLIENT, q, 0, UNIX0);
    const expiresMs = new DataView(q.buffer, q.byteOffset).getUint32(9, true) * 1000;
    r.server.handleDatagram(OTHER, new Uint8Array(1), 1, expiresMs); // raises token time to expiresAt
    r.net.advance(5000);
    r.server.update(5000);
    // Strict (review IDX-1): at exactly the lifetime step 5 still accepts the blob, so the entry is kept.
    assert.equal(r.server.canonicalState().usedTokens.length, 1, 'the lifetime has not been exceeded');
    r.net.advance(1);
    r.server.update(5001);
    assert.equal(r.server.canonicalState().usedTokens.length, 0);
    const s = rig();
    const q2 = request(s);
    s.server.handleDatagram(CLIENT, q2, 0, UNIX0);
    s.net.advance(5000);
    s.server.update(5000);
    assert.equal(s.server.canonicalState().usedTokens.length, 1, 'token time has not passed');
    const late = new DataView(q2.buffer, q2.byteOffset).getUint32(9, true) * 1000 - 1;
    s.server.handleDatagram(OTHER, new Uint8Array(1), 5000, late);
    s.server.update(5000);
    assert.equal(s.server.canonicalState().usedTokens.length, 1);
  });
});

describe('the production policy\'s numbers', () => {
  const production = (over = {}): ServerPolicyV2 => productionPolicyV2(over, new CountingEntropy(), 0);

  test('the inbound budget: a depth of 2,400 B, each datagram at least 128 B, 256 B per tick', () => {
    const inbound = production().inbound(60, 0);
    for (let i = 0; i < 18; i++) assert.equal(inbound.take(40, 0), true, String(i)); // 18 × 128 = 2,304
    assert.equal(inbound.take(40, 0), false, '128 more would pass 2,400');
    assert.equal(inbound.take(96, 0), false, 'the smallest charge is 128, not 96');
    const big = production().inbound(60, 0);
    assert.equal(big.take(1200, 0), true);
    assert.equal(big.take(1200, 0), true, 'two padded frames back to back');
    assert.equal(big.take(1, 0), false);
    const rate = production().inbound(60, 0);
    assert.equal(rate.take(2400, 0), true);
    assert.equal(rate.take(256, 1000 / 60 - 0.001), false);
    assert.equal(rate.take(256, 1000 / 60 + 0.001), true);
  });

  test('the handshake and allocation budgets, and pacing\'s constants', () => {
    const p = production({ handshakesPerSecond: 1, handshakeBurst: 2, allocationHandshakesPerSecond: 1, allocationHandshakeBurst: 1 });
    assert.notEqual(p.handshakeBudget(0), null);
    const c = p.handshakeBudget(0)!;
    assert.equal(p.handshakeBudget(0), null);
    c.refund();
    assert.notEqual(p.handshakeBudget(0), null);
    const config = { maxServerToClient: 1, tickRate: 60 };
    assert.notEqual(p.allocationBudget('a', config, 0), null);
    assert.equal(p.allocationBudget('a', config, 0), null);
    assert.notEqual(p.allocationBudget('b', config, 0), null, 'a budget per allocation');
    assert.notEqual(p.allocationBudget('c', { ...config, handshakeBudget: { perSecond: 1, burst: 2 } }, 0), null);
    assert.notEqual(p.allocationBudget('c', { ...config, handshakeBudget: { perSecond: 1, burst: 2 } }, 0), null);
    assert.equal(p.allocationBudget('c', { ...config, handshakeBudget: { perSecond: 1, burst: 2 } }, 0), null);
    assert.equal(p.challengePacingMs, 250);
    assert.equal(p.challengeCap, 16);
    assert.equal(p.identityTokenCap, 4);
    assert.equal(p.blobLifetimeMs, 5000);
  });

  test('the cookie trigger: never, always, or above its request rate per second', () => {
    assert.equal(production({ cookie: 'never' }).cookieRequired(0), false);
    assert.equal(production({ cookie: 'always' }).cookieRequired(0), true);
    const p = production({ cookie: { aboveRequestsPerSecond: 2 } });
    assert.deepEqual([p.cookieRequired(0), p.cookieRequired(1), p.cookieRequired(2)], [false, false, true]);
    assert.equal(p.cookieRequired(999), true);
    assert.equal(p.cookieRequired(1000), false, 'a new second');
  });

  test('a connection\'s verify budget has at least the depth step 7 can admit (C7v2)', () => {
    const v = production().connectionVerify(0);
    for (let i = 0; i < 20; i++) assert.notEqual(v.take(0), null, String(i));
    assert.ok(DEFAULT_POLICY_V2.connectionVerifyBurst >= 20);
    const small = production({ connectionVerifyBurst: 1, connectionVerifyPerSecond: 1 }).connectionVerify(0);
    const c = small.take(0)!;
    assert.equal(small.take(0), null);
    c.refund();
    assert.notEqual(small.take(0), null);
  });

  test('the hierarchical limiter: a charge at every level, a level full falling to the shared pool, refunds exact', () => {
    const a = parseSocketAddress('10.1.2.3:1');
    const neighbour = parseSocketAddress('10.1.2.4:1');
    const elsewhere = parseSocketAddress('10.9.9.9:1');
    const l = new HierarchicalLimiter({ slots: 4096, bytesPerSecond: 1, burstBytes: 100, sharedBytesPerSecond: 1, sharedBurstBytes: 50 }, new CountingEntropy(), 0);
    const first = l.take(a, 100, 0)!;
    assert.equal(first.shared, false);
    assert.equal(first.keys.length, 2, 'IPv4 is /32 within /24');
    // The /24 is spent, so the neighbour falls to the pool, then past it; elsewhere has its own.
    const pooled = l.take(neighbour, 50, 0)!;
    assert.equal(pooled.shared, true);
    assert.equal(l.take(neighbour, 1, 0), null);
    l.refund(pooled, 0);
    assert.equal(l.take(neighbour, 50, 0)!.shared, true);
    assert.equal(l.take(elsewhere, 100, 0)!.shared, false);
    l.refund(first, 0);
    assert.equal(l.take(a, 100, 0)!.shared, false);
    const v6 = l.take(parseSocketAddress('[2001:db8::1]:1'), 1, 0)!;
    assert.equal(v6.keys.length, 3, 'IPv6 is /64 within /56 within /48');
    const withCid = l.take(parseSocketAddress('[2001:db9::1]:1'), 1, 0, new Uint8Array(8))!;
    assert.equal(withCid.keys.length, 1, 'a CID\'s bucket alone, when it passes (H.7 step 2)');
    assert.equal(l.take(parseSocketAddress('[2001:db9::1]:1'), 100, 0)!.shared, false, 'and the prefixes were not charged');
  });
});

describe('ECN: counted once, when its counter is committed (P.5, P.7 step 6)', () => {
  test('a committed packet counts its codepoint; a replay or a forgery does not', () => {
    const r = rig();
    const p = connectedPair(r);
    const core = (r.server as unknown as { byId: Map<number, { endpoint: { core: { ecnToSend(): number[] | null } } }> }).byId.values().next().value!.endpoint.core;
    assert.equal(core.ecnToSend(), null);
    const good = p.seal(pingOf(100));
    assert.equal(r.server.handleDatagram(CLIENT, good, r.net.now, UNIX0, 3), 'accept');
    assert.deepEqual(core.ecnToSend(), [0, 0, 1]);
    assert.equal(r.server.handleDatagram(CLIENT, good, r.net.now, UNIX0, 3), 'ignore');
    assert.deepEqual(core.ecnToSend(), [0, 0, 1]);
    p.inject(CLIENT, pingOf(100), 'data', 1);
    p.inject(CLIENT, pingOf(100), 'data', 2);
    p.inject(CLIENT, pingOf(100), 'data', 0);
    assert.deepEqual(core.ecnToSend(), [1, 1, 1]);
    assert.ok(serverConn(r) !== undefined);
  });

  test('the client counts too', () => {
    const r = rig();
    const { c } = connectedPair(r);
    const server = (r.server as unknown as { byId: Map<number, { state: { seal: (k: string, p: Uint8Array, n: number, t: number, e: unknown) => Uint8Array }; endpoint: { core: { takeCounter(): number } } }> }).byId.values().next().value!;
    const d = server.state.seal('data', pingOf(100), server.endpoint.core.takeCounter(), r.net.now, server.endpoint);
    assert.equal(c.handleDatagram('10.0.0.1:5000', d, r.net.now, 2), 'accept');
    assert.deepEqual(c.testOnlyEndpoint()!.core.ecnToSend(), [1, 0, 0]);
  });
});
