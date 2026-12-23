import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { NetClient } from '../src/net/client.ts';
import { PacketType } from '../src/net/packet.ts';
import { NetServer } from '../src/net/server.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { bindUdp } from '../src/net/udp.ts';
import { randomKey } from '../src/security/crypto.ts';
import { issueConnectToken, type ConnectToken } from '../src/security/token.ts';
import { ClockError } from '../src/time/clock.ts';
import { PROTOCOL_ID, SERVER_ADDRESS, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';

/**
 * Clocks (PROTOCOL header and §Connect token › Validity; SPEC §4.5 Clocks and §4.11; CONTRACTS
 * WP-T 7). Timers read a monotonic `now`; token validity and the used-token record read the
 * server's token time, the highest Unix time it has seen, raised by every datagram's Unix time
 * whatever its disposition. A backward monotonic `now` is a typed error to the caller.
 */

const BASE = 1_700_000_000_000; // Unix ms
const MAX_TTL = 30_000;

interface Rig {
  net: SimNetwork;
  server: NetServer;
  serverKey: Uint8Array;
  /** The server's Unix clock, set by the test. */
  unix: { ms: number };
  /** Every datagram the server sent. */
  out: Uint8Array[];
}

function tapSend(inner: DatagramSocket, record: (d: Uint8Array) => void): DatagramSocket {
  return {
    address: inner.address,
    send: (to, d) => {
      record(d);
      inner.send(to, d);
    },
    onReceive: (h) => inner.onReceive(h),
    close: () => inner.close(),
  };
}

function rig(seed: number): Rig {
  const net = new SimNetwork(seed);
  const serverKey = randomKey();
  const unix = { ms: BASE };
  const out: Uint8Array[] = [];
  const server = new NetServer({
    socket: tapSend(net.createSocket(SERVER_ADDRESS), (d) => out.push(d)),
    protocolId: PROTOCOL_ID,
    serverKey,
    now: () => net.now,
    unixNow: () => unix.ms,
    maxTtlMs: MAX_TTL,
    publicAddress: SERVER_PUBLIC_ADDRESS,
  });
  return { net, server, serverKey, unix, out };
}

function token(r: Rig, clientId: number, issuedAtMs: number, ttlSeconds: number): ConnectToken {
  return issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: r.serverKey, clientId, address: SERVER_PUBLIC_ADDRESS, nowMs: issuedAtMs, ttlSeconds });
}

function connectRequest(t: ConnectToken): Uint8Array {
  return new ByteWriter(128).u8(PacketType.ConnectRequest).u32(t.protocolId).u32(t.expiresAt).bytes(t.nonce).varBytes(t.sealed).finish();
}

const challenges = (r: Rig): number => r.out.filter((d) => d[0] === PacketType.Challenge).length;

/** Delivers one datagram to the server from `from` at the given Unix time. */
function deliver(r: Rig, from: DatagramSocket, d: Uint8Array, unixMs: number): void {
  r.unix.ms = unixMs;
  from.send(SERVER_ADDRESS, d);
  r.net.advance(1);
}

function run(r: Rig, clients: NetClient[], ms: number, unixStep = true): void {
  for (let t = 0; t < ms; t += 5) {
    r.net.advance(5);
    if (unixStep) r.unix.ms += 5;
    r.server.update(r.net.now);
    for (const c of clients) c.update(r.net.now);
  }
}

describe('clocks (WP-T 7)', () => {
  test('the expiry boundary: token time expiresAt × 1000 − 1 is ACCEPT, expiresAt × 1000 is IGNORED (hs-m)', () => {
    for (const [offset, expected] of [
      [-1, 1],
      [0, 0],
    ] as const) {
      const r = rig(1);
      const t = token(r, 1, BASE, 10);
      deliver(r, r.net.createSocket('c:1'), connectRequest(t), t.expiresAt * 1000 + offset);
      assert.equal(challenges(r), expected, `offset ${offset}`);
    }
  });

  test('the upper bound: expiresAt × 1000 − maxTtl − 5000 is ACCEPT, 1 ms earlier IGNORED (hs-n)', () => {
    for (const [offset, expected] of [
      [0, 1],
      [-1, 0],
    ] as const) {
      const r = rig(2);
      const t = token(r, 1, BASE, 30);
      deliver(r, r.net.createSocket('c:1'), connectRequest(t), t.expiresAt * 1000 - MAX_TTL - 5000 + offset);
      assert.equal(challenges(r), expected, `offset ${offset}`);
    }
  });

  test('token time is raised by every datagram, an IGNORED one included, and never falls (hs-o)', () => {
    const r = rig(3);
    const t = token(r, 1, BASE, 10);
    const junk = r.net.createSocket('junk:1');
    deliver(r, junk, new Uint8Array([9]), t.expiresAt * 1000); // a reserved type: IGNORED at the state gate
    deliver(r, r.net.createSocket('c:1'), connectRequest(t), t.expiresAt * 1000 - 5000);
    assert.equal(challenges(r), 0, 'a token expired at token time was accepted after a backward Unix step');
  });

  test('V5: a 15 s backward Unix step neither admits a replayed token nor seals a second Challenge', () => {
    const r = rig(4);
    const t = token(r, 1, BASE, 10);
    const captured: Uint8Array[] = [];
    const clientSocket = tapSend(r.net.createSocket('victim:1'), (d) => {
      if (d[0] === PacketType.ConnectRequest) captured.push(d.slice());
    });
    const client = new NetClient({ socket: clientSocket, token: t, now: () => r.net.now, serverAddress: SERVER_ADDRESS });
    client.connect();
    run(r, [client], 22_000); // past expiry: the client's keepalives carry Unix times beyond it
    assert.equal(client.state, 'connected');
    client.disconnect();
    run(r, [], 1000);
    const before = challenges(r);
    r.unix.ms -= 15_000; // the token would be valid again on this clock
    assert.ok(r.unix.ms < t.expiresAt * 1000);
    deliver(r, clientSocket, captured[0]!, r.unix.ms);
    deliver(r, r.net.createSocket('thief:1'), captured[0]!, r.unix.ms);
    run(r, [], 500, false);
    assert.equal(challenges(r), before, 'a second Challenge was sealed for a replayed token');
    // Positive control: a token issued at the real time still connects.
    const fresh = new NetClient({ socket: r.net.createSocket('fresh:1'), token: token(r, 2, BASE + 23_000, 10), now: () => r.net.now, serverAddress: SERVER_ADDRESS });
    fresh.connect();
    run(r, [fresh], 1000, false);
    assert.equal(fresh.state, 'connected');
  });

  test('a backward monotonic now is a typed error to the caller, handled in both UDP socket callbacks', async () => {
    const uncaught: unknown[] = [];
    const onUncaught = (e: unknown): void => void uncaught.push(e);
    process.on('uncaughtException', onUncaught);
    const serverKey = randomKey();
    const ss = await bindUdp('127.0.0.1', 0);
    const cs = await bindUdp('127.0.0.1', 0);
    const clock = { server: 1000, client: 1000 };
    const server = new NetServer({ socket: ss, protocolId: PROTOCOL_ID, serverKey, now: () => clock.server, unixNow: () => Date.now(), publicAddress: new TextEncoder().encode(ss.address) });
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey, clientId: 1, address: new TextEncoder().encode(ss.address), nowMs: Date.now(), ttlSeconds: 30 });
    const client = new NetClient({ socket: cs, token: t, now: () => clock.client, serverAddress: ss.address });
    const tick = (): void => {
      clock.server += 5;
      clock.client += 5;
      server.update(clock.server);
      client.update(clock.client);
    };
    const until = async (cond: () => boolean): Promise<void> => {
      for (let i = 0; i < 1000 && !cond(); i++) {
        tick();
        await new Promise((res) => setTimeout(res, 5));
      }
      assert.ok(cond(), 'timed out');
    };
    try {
      client.connect();
      await until(() => client.state === 'connected');
      clock.server -= 500;
      clock.client -= 500;
      assert.throws(() => server.update(clock.server), (e) => e instanceof ClockError && e.code === 'backward_time');
      assert.throws(() => client.update(clock.client), (e) => e instanceof ClockError && e.code === 'backward_time');
      // Datagrams arriving while each clock is behind reach the callbacks, which must not throw.
      cs.send(ss.address, new Uint8Array([3, 0, 0]));
      ss.send(cs.address, new Uint8Array([3, 0, 0]));
      for (let i = 0; i < 200 && (server.counters.clockErrors < 1 || client.counters.clockErrors < 1); i++) await new Promise((res) => setTimeout(res, 5));
      assert.ok(server.counters.clockErrors >= 1);
      assert.ok(client.counters.clockErrors >= 1);
      clock.server += 1000;
      clock.client += 1000;
      const received = client.stats.packetsReceived;
      await until(() => client.stats.packetsReceived > received + 5);
      assert.equal(client.state, 'connected');
      assert.deepEqual(uncaught, []);
    } finally {
      process.off('uncaughtException', onUncaught);
      server.close();
      cs.close();
    }
  });

  test('a now earlier than construction time is refused before any state change (review S3, P2)', () => {
    const net = new SimNetwork(9);
    const serverKey = randomKey();
    const server = new NetServer({ socket: net.createSocket('srv:1'), protocolId: PROTOCOL_ID, serverKey, now: () => 1000, unixNow: () => BASE, publicAddress: SERVER_PUBLIC_ADDRESS });
    const backward = (e: unknown): boolean => e instanceof ClockError && e.code === 'backward_time';
    assert.throws(() => server.handleDatagram('x:1', new Uint8Array([9]), 500, BASE + 1), backward);
    assert.equal(server.tokenTime, 0, 'the refused call raised token time');
    assert.throws(() => server.update(500), backward);
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey, clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: BASE, ttlSeconds: 30 });
    const client = new NetClient({ socket: net.createSocket('c:1'), token: t, now: () => 1000, serverAddress: 'srv:1' });
    assert.throws(() => client.connect(500), backward);
    assert.equal(client.state, 'idle', 'the refused connect changed state');
    assert.throws(() => client.handleDatagram('srv:1', new Uint8Array([9]), 500), backward);
    assert.doesNotThrow(() => client.connect(1000));
  });
});
