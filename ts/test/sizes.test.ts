import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { NetClient } from '../src/net/client.ts';
import { MAX_DATAGRAM, PacketType, readSealedHeader } from '../src/net/packet.ts';
import { NetServer } from '../src/net/server.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { bindUdp } from '../src/net/udp.ts';
import { nonceFromCounter, randomKey, seal } from '../src/security/crypto.ts';
import { ByteStreamEntropy } from '../src/security/entropy.ts';
import { issueConnectToken, type ConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_ADDRESS, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';

/**
 * PROTOCOL §Sizes and §Receive processing rule 1: a datagram that is empty or larger than
 * MAX_DATAGRAM (1200 bytes) is IGNORED on every receive path, before rate limiting, the replay
 * check or the AEAD. The oversize datagrams below are otherwise authentic, so only the size
 * rule can stop them; the 1200-byte twin of each is the positive control.
 */

const SEALED_OVERHEAD = 25;

// Counter starts pinned to 0 through the protocol entropy, so the injected datagrams' counter
// (1 000 000) is ahead of every replay window.
const zeroStart = { server: (): ByteStreamEntropy => new ByteStreamEntropy(new Uint8Array(24)), client: (): ByteStreamEntropy => new ByteStreamEntropy(new Uint8Array(8)) };

/** A Data plaintext (seq, ack 0, ackBits 0, one unreliable message) whose sealed datagram is exactly `datagramBytes`. */
function dataPlaintext(seq: number, marker: number, datagramBytes: number): Uint8Array {
  const plaintextBytes = datagramBytes - SEALED_OVERHEAD;
  const payloadBytes = plaintextBytes - 8 - 1 - 2; // header, kind, two-byte varU length
  const payload = new Uint8Array(payloadBytes).fill(marker);
  const out = new ByteWriter(plaintextBytes).u16(seq).u16(0).u32(0).u8(0).varBytes(payload).finish();
  assert.equal(out.length, plaintextBytes);
  return out;
}

/**
 * Seals with the AEAD directly: sealPacket refuses a plaintext over 1175 bytes (review P1), and a
 * test of the receive-side size rule needs an authentic datagram over MAX_DATAGRAM.
 */
function sealDirect(type: number, counter: number, key: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const aad = new Uint8Array(5);
  new DataView(aad.buffer).setUint32(0, PROTOCOL_ID >>> 0, true);
  aad[4] = type;
  const sealed = seal(key, nonceFromCounter(counter), aad, plaintext);
  const out = new Uint8Array(9 + sealed.length);
  const view = new DataView(out.buffer);
  out[0] = type;
  view.setUint32(1, counter >>> 0, true);
  view.setUint32(5, Math.floor(counter / 0x100000000), true);
  out.set(sealed, 9);
  return out;
}

function sealedData(token: ConnectToken, toServer: boolean, counter: number, seq: number, marker: number, datagramBytes: number): Uint8Array {
  const key = toServer ? token.clientToServerKey : token.serverToClientKey;
  const datagram = sealDirect(PacketType.Data, counter, key, dataPlaintext(seq, marker, datagramBytes));
  assert.equal(datagram.length, datagramBytes);
  return datagram;
}

async function until(cond: () => boolean, ms: number, tick: () => void): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('timed out');
    tick();
    await new Promise((r) => setTimeout(r, 5));
  }
}

describe('sizes (PROTOCOL §Sizes, rule 1)', () => {
  test('readSealedHeader refuses inputs under 25 or over 1200 bytes (C3, C9 0x06)', () => {
    assert.equal(MAX_DATAGRAM, 1200);
    for (const n of [0, 24, 25, 1200, 1201, 1500]) {
      const d = new Uint8Array(n);
      if (n > 0) d[0] = 3;
      if (n > 1) d[1] = 7;
      const expected = n >= 25 && n <= 1200 ? { type: 3, counter: 7 } : null;
      assert.deepEqual(readSealedHeader(d), expected, `${n} bytes`);
    }
  });

  test('a real UDP server ignores an authentic 1201-byte Data datagram and accepts its 1200-byte twin', async () => {
    const serverKey = randomKey();
    const serverSocket = await bindUdp('127.0.0.1', 0);
    const clientSocket = await bindUdp('127.0.0.1', 0);
    const server = new NetServer({ socket: serverSocket, protocolId: PROTOCOL_ID, serverKey, now: () => performance.now(), unixNow: () => Date.now(), publicAddress: new TextEncoder().encode(serverSocket.address), protocolEntropy: zeroStart.server() });
    const token = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey, clientId: 1, address: new TextEncoder().encode(serverSocket.address), nowMs: Date.now(), ttlSeconds: 30 });
    const client = new NetClient({ socket: clientSocket, token, now: () => performance.now(), serverAddress: serverSocket.address, protocolEntropy: zeroStart.client() });
    const delivered: number[] = [];
    server.onMessage = (_, payload) => delivered.push(payload[0]!);
    try {
      client.connect();
      const tick = (): void => {
        server.update();
        client.update();
      };
      await until(() => client.state === 'connected', 5000, tick);

      clientSocket.send(serverSocket.address, sealedData(token, true, 1_000_000, 1000, 0xa1, 1201));
      clientSocket.send(serverSocket.address, sealedData(token, true, 1_000_001, 1001, 0xa0, 1200));
      await until(() => delivered.includes(0xa0), 5000, tick);
      // Loopback may reorder: give the 1201-byte datagram, sent first, time to arrive if it was sent late.
      await new Promise((r) => setTimeout(r, 100));
      tick();
      assert.deepEqual(delivered, [0xa0], 'the 1201-byte datagram was delivered');
      assert.equal(server.counters.sizeDropped, 1);
      assert.equal(client.state, 'connected');
    } finally {
      server.close();
      clientSocket.close();
    }
  });

  test('the server ignores an empty datagram from a connected address and from an unknown one', () => {
    const net = new SimNetwork(7, 2000);
    const serverKey = randomKey();
    const server = new NetServer({ socket: net.createSocket(SERVER_ADDRESS), protocolId: PROTOCOL_ID, serverKey, now: () => net.now, unixNow: () => net.now, publicAddress: SERVER_PUBLIC_ADDRESS });
    const token = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey, clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: 0, ttlSeconds: 30 });
    const clientSocket = net.createSocket('c:1');
    const client = new NetClient({ socket: clientSocket, token, now: () => net.now, serverAddress: SERVER_ADDRESS });
    client.connect();
    for (let i = 0; i < 100 && client.state !== 'connected'; i++) {
      net.advance(5);
      server.update(net.now);
      client.update(net.now);
    }
    assert.equal(client.state, 'connected');
    clientSocket.send(SERVER_ADDRESS, new Uint8Array(0));
    net.createSocket('stranger:1').send(SERVER_ADDRESS, new Uint8Array(0));
    net.advance(1);
    assert.equal(server.counters.sizeDropped, 2);
  });

  test('the client ignores an authentic 1201-byte Data datagram and an empty one, and accepts a 1200-byte one', () => {
    // A SimNetwork whose MTU admits 1201 bytes, so the datagram reaches the client's receive path.
    const net = new SimNetwork(8, 2000);
    const serverKey = randomKey();
    const serverSocket: DatagramSocket = net.createSocket(SERVER_ADDRESS);
    const server = new NetServer({ socket: serverSocket, protocolId: PROTOCOL_ID, serverKey, now: () => net.now, unixNow: () => net.now, publicAddress: SERVER_PUBLIC_ADDRESS, protocolEntropy: zeroStart.server() });
    const token = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey, clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: 0, ttlSeconds: 30 });
    const client = new NetClient({ socket: net.createSocket('c:1'), token, now: () => net.now, serverAddress: SERVER_ADDRESS, protocolEntropy: zeroStart.client() });
    const delivered: number[] = [];
    client.onMessage = (payload) => delivered.push(payload[0]!);
    client.connect();
    for (let i = 0; i < 100 && client.state !== 'connected'; i++) {
      net.advance(5);
      server.update(net.now);
      client.update(net.now);
    }
    assert.equal(client.state, 'connected');

    serverSocket.send('c:1', new Uint8Array(0));
    serverSocket.send('c:1', sealedData(token, false, 1_000_000, 1000, 0xa1, 1201));
    serverSocket.send('c:1', sealedData(token, false, 1_000_001, 1001, 0xa0, 1200));
    net.advance(1);
    assert.deepEqual(delivered, [0xa0], 'the 1201-byte datagram was delivered');
    assert.equal(client.counters.sizeDropped, 2);
    assert.equal(client.state, 'connected');
  });
});
