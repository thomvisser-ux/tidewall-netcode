import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { NetClient } from '../src/net/client.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { randomKey } from '../src/security/crypto.ts';
import { deserializeConnectToken, issueConnectToken, serializeConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_ADDRESS, SERVER_PUBLIC_ADDRESS, addNetClient, createStack, type SimStack } from '../examples/harness.ts';

function run(stack: SimStack, ms: number): void {
  for (let t = 0; t < ms; t += 5) {
    stack.net.advance(5);
    stack.server.update(stack.net.now);
    for (const c of stack.clients) c.update(stack.net.now);
  }
}

function tokenFor(stack: SimStack, clientId: number, overrides: { serverKey?: Uint8Array; address?: string; ttlSeconds?: number } = {}) {
  return issueConnectToken({
    protocolId: PROTOCOL_ID,
    serverKey: overrides.serverKey ?? stack.serverKey,
    clientId,
    address: overrides.address === undefined ? SERVER_PUBLIC_ADDRESS : new TextEncoder().encode(overrides.address),
    nowMs: stack.net.now,
    ttlSeconds: overrides.ttlSeconds ?? 30,
  });
}

/** Socket wrapper that lets a test observe or rewrite outgoing datagrams. */
function tap(inner: DatagramSocket, onSend: (data: Uint8Array) => Uint8Array): DatagramSocket {
  return {
    address: inner.address,
    send: (to, data) => inner.send(to, onSend(data)),
    onReceive: (h) => inner.onReceive(h),
    close: () => inner.close(),
  };
}

describe('secure transport', () => {
  test('handshake completes and messages flow both ways, encrypted', () => {
    const stack = createStack(1);
    const client = addNetClient(stack, { latencyMs: 20 });
    const serverGot: string[] = [];
    const clientGot: string[] = [];
    stack.server.onMessage = (id, p) => {
      serverGot.push(new TextDecoder().decode(p));
      stack.server.send(id, new TextEncoder().encode('pong'), true);
    };
    client.onMessage = (p) => clientGot.push(new TextDecoder().decode(p));
    // C7: a client sends only once connected (not_connected before).
    client.onConnect = () => client.sendReliable(new TextEncoder().encode('ping'));
    run(stack, 1000);
    assert.equal(client.state, 'connected');
    assert.deepEqual(serverGot, ['ping']);
    assert.deepEqual(clientGot, ['pong']);
  });

  test('token survives serialization for delivery to the client', () => {
    const stack = createStack(1);
    const t = tokenFor(stack, 9);
    assert.deepEqual(deserializeConnectToken(serializeConnectToken(t), PROTOCOL_ID), t);
  });

  test('expired, foreign-key, and wrong-server tokens are rejected', () => {
    for (const bad of ['expired', 'key', 'address'] as const) {
      const stack = createStack(2);
      const token =
        bad === 'expired' ? tokenFor(stack, 1, { ttlSeconds: 1 }) : bad === 'key' ? tokenFor(stack, 1, { serverKey: randomKey() }) : tokenFor(stack, 1, { address: 'other:1' });
      if (bad === 'expired') stack.net.advance(2000);
      const client = new NetClient({ socket: stack.net.createSocket('c:1'), token, now: () => stack.net.now, serverAddress: SERVER_ADDRESS, handshakeTimeoutMs: 1000 });
      stack.clients.push(client);
      client.connect();
      run(stack, 1500);
      assert.equal(client.state, 'disconnected', bad);
      assert.ok(stack.server.counters.rejectedTokens > 0, bad);
    }
  });

  test('a token presented from two addresses connects at most once', () => {
    const stack = createStack(3);
    const token = tokenFor(stack, 1);
    const a = new NetClient({ socket: stack.net.createSocket('a:1'), token, now: () => stack.net.now, serverAddress: SERVER_ADDRESS, handshakeTimeoutMs: 1000 });
    const b = new NetClient({ socket: stack.net.createSocket('b:1'), token, now: () => stack.net.now, serverAddress: SERVER_ADDRESS, handshakeTimeoutMs: 1000 });
    stack.clients.push(a, b);
    a.connect();
    b.connect();
    run(stack, 2000);
    assert.equal([a, b].filter((c) => c.state === 'connected').length, 1);
    assert.ok(stack.server.counters.rejectedTokens > 0);
  });

  test('tampered and replayed packets are dropped without harming the session', () => {
    const stack = createStack(4);
    const captured: Uint8Array[] = [];
    let tamperNext = false;
    const raw = stack.net.createSocket('victim:1');
    const socket = tap(raw, (data) => {
      if (data[0] !== 3) return data;
      if (tamperNext) {
        // The genuine original never reaches the server, so it is not captured as a replay candidate.
        tamperNext = false;
        const bad = data.slice();
        bad[bad.length - 1]! ^= 1;
        return bad;
      }
      captured.push(data.slice());
      return data;
    });
    const client = new NetClient({ socket, token: tokenFor(stack, 1), now: () => stack.net.now, serverAddress: SERVER_ADDRESS });
    stack.clients.push(client);
    let delivered = 0;
    stack.server.onMessage = () => delivered++;
    client.connect();
    run(stack, 500);
    assert.equal(client.state, 'connected');

    tamperNext = true;
    client.sendReliable(new Uint8Array([1]));
    run(stack, 500);
    assert.ok(stack.server.counters.forged >= 1, 'tampered packet was accepted');

    // Stay under the per-connection packet rate limit so every replay reaches the replay check.
    const replays = captured.slice(-50);
    for (const packet of replays) raw.send(SERVER_ADDRESS, packet);
    run(stack, 200);
    assert.equal(stack.server.counters.replayed, replays.length, 'replay not detected');
    assert.equal(delivered, 1, 'message lost or delivered twice');
    assert.equal(client.state, 'connected');
  });

  test('garbage and handshake floods neither crash the server nor block real clients', () => {
    const stack = createStack(5);
    const attacker = stack.net.createSocket('attacker:1');
    const s = rngSeed(11);
    for (let i = 0; i < 3000; i++) {
      const data = new Uint8Array(1 + (rngNext(s) % 200)).map(() => rngNext(s) & 0xff);
      if (i % 3 === 0) data[0] = 0;
      attacker.send(SERVER_ADDRESS, data);
    }
    const client = addNetClient(stack, {});
    run(stack, 1000);
    assert.equal(client.state, 'connected');
    // Garbage ConnectRequests fail decode at step 1, before the step-4 budget or any AEAD.
    assert.ok(stack.server.counters.malformed > 0);
  });
});
