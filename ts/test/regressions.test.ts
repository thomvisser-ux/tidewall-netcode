import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import { randomKey, randomNonce, seal } from '../src/security/crypto.ts';
import { issueConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_ADDRESS, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';
import { client, connectRequest, counterOf, rig, run, sentOfType, tapSend, token, type Rig } from './support.ts';

/**
 * M1 exit 8 (SPEC §7; CONTRACTS WP-T 11): the regression set the TS reference must pass before
 * any conformance vector is generated. Each scenario is one test, named for it.
 */

/** Counters the server sealed to `to` under the token's s2c key (Challenge, Data, Disconnect). */
const sealedCounters = (r: Rig, to: string): number[] => r.out.filter((s) => s.to === to && s.bytes[0] !== PacketType.ConnectRequest).map((s) => counterOf(s.bytes));

describe('M1 exit 8 regressions (WP-T 11)', () => {
  test('nonce reuse: no (key, nonce) reuse after a server restart inside the token lifetime', () => {
    const before = rig(1);
    const sent: Uint8Array[] = [];
    const t = token(before, 1);
    const c = client(before, tapSend(before.net.createSocket('victim:1'), (_, d) => (sent.push(d.slice()), d)), t);
    c.connect();
    run(before, 2000);
    assert.equal(c.state, 'connected');
    const sealedBefore = new Set(sealedCounters(before, 'victim:1'));
    // The server restarts: a new process, the same token key and address, no used-token record.
    const after = rig(2, { serverKey: before.serverKey });
    after.server.handleDatagram('victim:1', sent.find((d) => d[0] === PacketType.ConnectRequest)!, 0, 1000);
    const resealed = sealedCounters(after, 'victim:1');
    assert.equal(resealed.length, 1, 'the restarted server sealed one Challenge');
    assert.ok(!sealedBefore.has(resealed[0]!), `the restarted server reused counter ${resealed[0]} under the token's s2c key`);
  });

  test('nonce reuse: none from a sibling process sharing the address', () => {
    const a = rig(3);
    const b = rig(4, { serverKey: a.serverKey }); // a deployment breaking the shared-record rule
    const sent: Uint8Array[] = [];
    const c = client(a, tapSend(a.net.createSocket('victim:1'), (_, d) => (sent.push(d.slice()), d)), token(a, 1));
    c.connect();
    run(a, 1000);
    for (const d of sent.filter((x) => x[0] === PacketType.ConnectRequest)) b.server.handleDatagram('victim:1', d, 0, 1000);
    const fromA = new Set(sealedCounters(a, 'victim:1'));
    const fromB = sealedCounters(b, 'victim:1');
    assert.ok(fromB.length >= 1);
    assert.deepEqual(fromB.filter((n) => fromA.has(n)), [], 'two processes sealed one counter under one key');
  });

  test('nonce reuse: none from a two-address token replayed to a second server', () => {
    const a = rig(5);
    const second = new TextEncoder().encode('second.test:40000');
    const b = rig(6, { serverKey: a.serverKey, publicAddress: second });
    const w = new ByteWriter(256).u32(1).varU(2).varBytes(SERVER_PUBLIC_ADDRESS).varBytes(second).bytes(randomKey()).bytes(randomKey()).varBytes(new Uint8Array(0));
    const nonce = randomNonce();
    const sealed = seal(a.serverKey, nonce, new ByteWriter(8).u32(PROTOCOL_ID).u32(30).finish(), w.finish());
    const request = new ByteWriter(200).u8(PacketType.ConnectRequest).u32(PROTOCOL_ID).u32(30).bytes(nonce).varBytes(sealed).finish();
    assert.equal(a.server.handleDatagram('c:1', request, 0, 1000), 'ignore');
    assert.equal(b.server.handleDatagram('c:1', request, 0, 1000), 'ignore');
    assert.equal(sentOfType(a, PacketType.Challenge).length + sentOfType(b, PacketType.Challenge).length, 0);
  });

  test('nonce reuse: a closed connection’s ConnectRequest and ChallengeResponse replayed from the same address yield no Challenge and no second connection', () => {
    const r = rig(7);
    const sent: Uint8Array[] = [];
    const socket = tapSend(r.net.createSocket('a:1'), (_, d) => (sent.push(d.slice()), d));
    const c = client(r, socket, token(r, 5));
    c.connect();
    run(r, 300);
    c.disconnect();
    run(r, 100);
    const challenges = sentOfType(r, PacketType.Challenge).length;
    for (const type of [PacketType.ConnectRequest, PacketType.ChallengeResponse]) {
      assert.equal(r.server.handleDatagram('a:1', sent.find((d) => d[0] === type)!, r.net.now, r.net.now), 'ignore');
    }
    assert.equal(sentOfType(r, PacketType.Challenge).length, challenges);
    assert.deepEqual(r.server.connections, []);
  });

  test('state gate: an authentic out-of-state Challenge leaves the session alive', () => {
    const r = rig(8);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 500);
    const latest = counterOf(sentOfType(r, PacketType.Data).at(-1)!.bytes);
    const challenge = sealPacket(PacketType.Challenge, PROTOCOL_ID, latest + 10_000, t.serverToClientKey, new Uint8Array(16));
    assert.equal(c.handleDatagram(SERVER_ADDRESS, challenge, r.net.now), 'ignore');
    const received = c.stats.packetsReceived;
    run(r, 6000);
    assert.equal(c.state, 'connected');
    assert.ok(c.stats.packetsReceived > received + 10);
  });

  test('clock: a 15 s backward Unix step neither admits a replayed token nor seals a second Challenge', () => {
    const unix = { ms: 1_700_000_000_000 };
    const r = rig(9, { unixNow: () => unix.ms });
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: r.serverKey, clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: unix.ms, ttlSeconds: 10 });
    const c = client(r, r.net.createSocket('victim:1'), t);
    c.connect();
    // 22 s, past the token's 10 s expiry: the client's keepalives carry those Unix times into token time.
    for (let i = 0; i < 4400; i++) {
      unix.ms += 5;
      run(r, 5);
    }
    assert.equal(c.state, 'connected');
    c.disconnect();
    run(r, 100);
    const challenges = sentOfType(r, PacketType.Challenge).length;
    unix.ms -= 15_000; // the token would be valid again on this clock
    assert.ok(unix.ms < t.expiresAt * 1000);
    assert.equal(r.server.handleDatagram('victim:1', connectRequest(t), r.net.now, unix.ms), 'ignore');
    assert.equal(r.server.handleDatagram('thief:1', connectRequest(t), r.net.now, unix.ms), 'ignore');
    assert.equal(sentOfType(r, PacketType.Challenge).length, challenges, 'a second Challenge was sealed');
  });
});
