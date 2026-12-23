import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { randomNonce } from '../src/security/crypto.ts';
import { ByteStreamEntropy } from '../src/security/entropy.ts';
import { HandshakeLimiter, sourceKey } from '../src/security/ratelimit.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, counterOf, rig, run, tapSend, token, type Rig } from './support.ts';

/**
 * Handshake denial of service (SPEC §4.5 Denial of service; CONTRACTS WP-T 8). The handshake
 * budget (ConnectRequest step 4) is an O(1), fixed-size limiter keyed by a secret from the
 * policy entropy. It accounts per source host, so many ports of one host share one share, and
 * when a share is spent it degrades to one bounded budget for the whole server instead of
 * refusing: no table of sources can fill up and lock out a join.
 */

/** A ConnectRequest that passes steps 1–3 and reaches the budget, but whose token never opens. */
function junkRequest(r: Rig): Uint8Array {
  const expiresAt = Math.floor(r.net.now / 1000) + 30;
  return new ByteWriter(160).u8(PacketType.ConnectRequest).u32(PROTOCOL_ID).u32(expiresAt).bytes(randomNonce()).varBytes(new Uint8Array(100)).finish();
}

/**
 * Floods `perTick` junk requests every 5 ms from sources named by `source(i)`, while the rig runs,
 * calling `at1s` once the flood has run for one second (so any table of sources is already full).
 * The join then has the flood's last 500 ms to complete: a handshake takes a few ms here.
 */
function floodWhile(r: Rig, ms: number, perTick: number, source: (i: number) => string, at1s: () => void): void {
  let i = 0;
  const sockets = new Map<string, ReturnType<Rig['net']['createSocket']>>();
  for (let t = 0; t < ms; t += 5) {
    if (t === 1000) at1s();
    for (let k = 0; k < perTick; k++, i++) {
      const name = source(i);
      let s = sockets.get(name);
      if (s === undefined) {
        s = r.net.createSocket(name);
        sockets.set(name, s);
      }
      s.send('server:40000', junkRequest(r));
    }
    run(r, 5);
  }
}

describe('handshake DoS (WP-T 8)', () => {
  test('a multi-port flood from one host does not lock out a join from another', () => {
    const r = rig(1);
    const c = client(r, r.net.createSocket('player:4000'), token(r, 1));
    floodWhile(r, 1500, 50, (i) => `attacker:${10_000 + i}`, () => c.connect()); // 10 000 requests/s, each from a fresh port
    assert.equal(c.state, 'connected');
    assert.ok(r.server.counters.rateLimited > 0, 'the flood was never limited');
  });

  test('a spoofed flood from many hosts does not lock out a join', () => {
    const r = rig(2);
    const c = client(r, r.net.createSocket('player:4000'), token(r, 1));
    floodWhile(r, 1500, 50, (i) => `spoofed-${i}:1`, () => c.connect()); // 10 000 requests/s, each from a fresh host
    assert.equal(c.state, 'connected');
  });

  test('many players behind one address (CGNAT) all join: a spent share degrades to the global budget', () => {
    const r = rig(3);
    const players = Array.from({ length: 60 }, (_, i) => client(r, r.net.createSocket(`carrier-nat:${20_000 + i}`), token(r, 100 + i)));
    for (const p of players) p.connect();
    run(r, 3000);
    assert.deepEqual(
      players.filter((p) => p.state !== 'connected').map((p) => p.state),
      [],
    );
  });

  test('the limiter is keyed from the policy entropy, never the protocol entropy', () => {
    const policy = new ByteStreamEntropy(new Uint8Array(32).fill(7));
    const protocol = new ByteStreamEntropy(new Uint8Array(24));
    const r = rig(4, { policyEntropy: policy, protocolEntropy: protocol });
    assert.equal(policy.remaining, 0, 'the limiter key was not drawn from the policy entropy');
    assert.equal(protocol.remaining, 24, 'construction drew from the protocol entropy');
    const c = client(r, r.net.createSocket('player:1'), token(r, 1));
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    assert.equal(protocol.remaining, 0, 'one handshake state drew its 24 bytes');
  });

  test('the source key strips the port and keys IPv6 by its /64', () => {
    assert.equal(sourceKey('203.0.113.7:4000'), '203.0.113.7');
    assert.equal(sourceKey('203.0.113.7:4001'), sourceKey('203.0.113.7:4000'));
    assert.equal(sourceKey('[2001:db8:1:2:aaaa::1]:9'), sourceKey('[2001:0db8:1:2:bbbb:cccc:dddd:eeee]:10'));
    assert.notEqual(sourceKey('[2001:db8:1:2::1]:9'), sourceKey('[2001:db8:1:3::1]:9'));
    assert.equal(sourceKey('[::1]:9'), 'v6:0:0:0:0');
    assert.equal(sourceKey('client0:5000'), 'client0');
  });

  test('a spent share falls back to the global budget, which is bounded; a refund restores a charge', () => {
    const limiter = new HandshakeLimiter({ slots: 4, slotRatePerSecond: 1, slotBurst: 1, globalRatePerSecond: 1, globalBurst: 1 }, new ByteStreamEntropy(new Uint8Array(32)), 0);
    assert.deepEqual(limiter.take('h:1', 0)?.kind, 'slot');
    assert.deepEqual(limiter.take('h:2', 0)?.kind, 'global', 'another port of the host shares its slot');
    assert.equal(limiter.take('h:3', 0), null);
    limiter.refund({ kind: 'global' });
    assert.deepEqual(limiter.take('h:4', 0)?.kind, 'global');
    assert.deepEqual(limiter.take('h:5', 1000)?.kind, 'slot', 'the share refills with time');
  });
});

/** A datagram of type `type` from no key: it fails the AEAD wherever it lands. */
function junkSealed(type: number, seed: { s: ReturnType<typeof rngSeed> }): Uint8Array {
  const d = new Uint8Array(65).map(() => rngNext(seed.s) & 0xff);
  d[0] = type;
  // Keep the u64 counter (bytes 1–8) below 2^53, so the junk passes rule 3 and reaches the budgets.
  d[8] = 0;
  d[7]! &= 0x1f;
  return d;
}

describe('verify budgets and the post-authentication limit (WP-T 8)', () => {
  test('authenticated packets over the post-authentication limit are IGNORE-AFTER-AUTH: committed, not processed', () => {
    // The replayed burst's oldest 743 counters lie below H − 256, so Data step 1 charges them to the
    // implausible-counter pool (review S3); it holds the whole burst here, so each reaches step 2.
    const r = rig(6, { verifyBudget: { implausibleBurst: 1000 } });
    const t = token(r, 1);
    const out: Uint8Array[] = [];
    const socket = tapSend(r.net.createSocket('c:1'), (_, d) => (out.push(d.slice()), d));
    const c = client(r, socket, t);
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    r.clients.length = 0; // the client goes quiet; the test speaks for it
    const id = r.server.connections[0]!;
    const processedBefore = r.server.stats(id)!.packetsReceived;
    let counter = counterOf(out.filter((d) => d[0] === PacketType.Data).at(-1)!) + 1;
    let seq = c.stats.packetsSent + 1;
    const burst: Uint8Array[] = [];
    for (let i = 0; i < 1000; i++) {
      const plain = new ByteWriter(8).u16(seq++ & 0xffff).u16(0).u32(0).finish();
      burst.push(sealPacket(PacketType.Data, PROTOCOL_ID, counter++, t.clientToServerKey, plain));
    }
    for (const d of burst) socket.send('server:40000', d);
    r.net.advance(1);
    const processed = r.server.stats(id)!.packetsReceived - processedBefore;
    assert.ok(processed > 0 && processed <= 250, `${processed} of 1000 authentic packets processed at one instant`);
    assert.equal(r.server.counters.postAuthLimited, 1000 - processed);
    // Every one of them was committed (step 4 precedes step 5): replayed, each is IGNORED at step 2.
    const replayedBefore = r.server.counters.replayed;
    for (const d of burst) socket.send('server:40000', d);
    r.net.advance(1);
    assert.equal(r.server.counters.replayed - replayedBefore, 1000);
    assert.equal(r.server.counters.implausibleCounter, 0);
    assert.equal(r.server.connections.length, 1);
  });

  test('junk ChallengeResponses spend their handshake state’s budget, then the shared pool, and the client still connects', () => {
    const r = rig(7);
    const socket = r.net.createSocket('c:1', { latencyMs: 20 });
    const c = client(r, socket, token(r, 1));
    c.connect();
    run(r, 25); // the handshake state exists; the real ChallengeResponse arrives at about 60 ms
    assert.equal(r.server.handshakeCount, 1);
    const seed = { s: rngSeed(3) };
    for (let k = 0; k < 20_000; k++) socket.send('server:40000', junkSealed(PacketType.ChallengeResponse, seed));
    run(r, 500);
    assert.ok(r.server.counters.verifyBudgetSpent > 0, 'no junk ChallengeResponse was turned away before the AEAD');
    assert.equal(c.state, 'connected');
  });
});
