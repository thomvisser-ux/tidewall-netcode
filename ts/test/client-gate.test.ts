import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import { randomKey } from '../src/security/crypto.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, counterOf, rig, run, sentOfType, token } from './support.ts';

/**
 * The client's receive path (PROTOCOL §Receive processing rule 2 and the Challenge steps;
 * CONTRACTS WP-T 5): the packet type is judged against the client's state before the replay
 * check and the AEAD, so an authentic packet of the wrong type changes nothing, not even the
 * replay window; and an authenticated Challenge whose plaintext is not 16 bytes is FATAL.
 */

const emptyData = (): Uint8Array => new ByteWriter(8).u16(1).u16(0).u32(0).finish();

describe('client state gate and Challenge checks (WP-T 5)', () => {
  test('an authentic Challenge far ahead, delivered while connected, is IGNORED and the session lives (hs-b)', () => {
    const r = rig(1);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 500);
    assert.equal(c.state, 'connected');
    const latest = counterOf(sentOfType(r, PacketType.Data).at(-1)!.bytes);
    r.serverSocket.send('c:1', sealPacket(PacketType.Challenge, PROTOCOL_ID, latest + 10_000, t.serverToClientKey, new Uint8Array(16)));
    const received = c.stats.packetsReceived;
    run(r, 6000);
    assert.equal(c.state, 'connected', 'the session died after an out-of-state Challenge');
    assert.ok(c.stats.packetsReceived > received + 10, 'the server’s Data stopped being accepted');
  });

  test('an authentic Data packet reaching a requesting client is IGNORED, so the real Challenge still opens', () => {
    const r = rig(2);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    // Committing this counter would put every real Challenge below the replay window.
    r.serverSocket.send('c:1', sealPacket(PacketType.Data, PROTOCOL_ID, 2 ** 53 - 1, t.serverToClientKey, emptyData()));
    r.serverSocket.send('c:1', sealPacket(PacketType.Disconnect, PROTOCOL_ID, 2 ** 53 - 2, t.serverToClientKey, new Uint8Array(0)));
    run(r, 500);
    assert.equal(c.state, 'connected');
  });

  test('an authenticated Challenge of the wrong length is FATAL: the client abandons the attempt (hs-e)', () => {
    for (const length of [15, 17]) {
      const r = rig(3);
      const t = token(r, 1);
      const c = client(r, r.net.createSocket('c:1'), t);
      const closes: [string, string | null][] = [];
      c.onClose = (why, _detail, cause) => closes.push([why, cause]);
      c.connect();
      r.serverSocket.send('c:1', sealPacket(PacketType.Challenge, PROTOCOL_ID, 7, t.serverToClientKey, new Uint8Array(length)));
      run(r, 500);
      assert.equal(c.state, 'disconnected', `${length}-byte Challenge`);
      assert.deepEqual(closes, [['fatal_receive', 'challenge_length']], `${length}-byte Challenge`);
    }
  });

  test('a FATAL Data plaintext closes a connected client with its typed cause (review C8)', () => {
    const r = rig(5);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    const closes: [string, string | null][] = [];
    c.onClose = (why, _detail, cause) => closes.push([why, cause]);
    c.connect();
    run(r, 200);
    assert.equal(c.state, 'connected');
    // A reserved message kind (7) after the header: Data step 10, malformed.
    const plaintext = new ByteWriter(16).u16(1000).u16(0).u32(0).u8(7).finish();
    r.serverSocket.send('c:1', sealPacket(PacketType.Data, PROTOCOL_ID, 2 ** 53 - 10, t.serverToClientKey, plaintext));
    run(r, 100);
    assert.equal(c.state, 'disconnected');
    assert.deepEqual(closes, [['fatal_receive', 'malformed']]);
  });

  test('a wrong-length Challenge that fails authentication is IGNORED', () => {
    const r = rig(4);
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    c.connect();
    r.serverSocket.send('c:1', sealPacket(PacketType.Challenge, PROTOCOL_ID, 7, randomKey(), new Uint8Array(15)));
    run(r, 500);
    assert.equal(c.state, 'connected');
  });
});
