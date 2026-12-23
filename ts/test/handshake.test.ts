import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { PacketType } from '../src/net/packet.ts';
import { client, connectRequest, rig, run, sentOfType, tapSend, token } from './support.ts';

/**
 * The server's handshake checks in PROTOCOL order (§Receive processing, ConnectRequest steps 7–11
 * and ChallengeResponse steps 4–6; §Handshake): a retransmit from the token's own address (7)
 * before no displacement (8) and one connection per clientId (9); consumption of the handshake
 * state by its connection; and a discard timer that runs from creation.
 */

describe('handshake order (WP-T 5, WP-T 8)', () => {
  test('one clientId, two tokens: the second ChallengeResponse is IGNORED, yet its ConnectRequest is a retransmit (hs-j, hs-k)', () => {
    const r = rig(1);
    const captured = new Map<string, Uint8Array>();
    const capture = (addr: string) =>
      tapSend(r.net.createSocket(addr), (_, d) => {
        if (d[0] === PacketType.ConnectRequest) captured.set(addr, d.slice());
        return d;
      });
    const a = client(r, capture('a:1'), token(r, 5));
    const b = client(r, capture('b:1'), token(r, 5));
    a.connect();
    b.connect();
    run(r, 1000);
    const states = [a.state, b.state];
    assert.deepEqual([...states].sort(), ['connected', 'responding'], 'exactly one of the two connects');
    const loser = a.state === 'connected' ? 'b:1' : 'a:1';
    const before = sentOfType(r, PacketType.Challenge, loser).length;
    // The loser's ConnectRequest, resent from its own address: step 7 retransmits ahead of step 9.
    injectFrom(r, loser, captured.get(loser)!);
    assert.equal(sentOfType(r, PacketType.Challenge, loser).length, before + 1, 'no Challenge retransmitted for the second token');
    assert.equal(r.server.connections.length, 1);
  });

  test('a second token with a connected clientId, from another address, is IGNORED (hs-i)', () => {
    const r = rig(2);
    const a = client(r, r.net.createSocket('a:1'), token(r, 5));
    a.connect();
    run(r, 300);
    assert.equal(a.state, 'connected');
    const b = client(r, r.net.createSocket('b:1'), token(r, 5));
    b.connect();
    run(r, 300);
    assert.equal(sentOfType(r, PacketType.Challenge, 'b:1').length, 0);
    assert.equal(b.state, 'requesting');
  });

  test('consumption: after a connection closes, its ConnectRequest and ChallengeResponse replayed from the same address are IGNORED (hs-f)', () => {
    const r = rig(3);
    const sent: Uint8Array[] = [];
    const socket = tapSend(r.net.createSocket('a:1'), (_, d) => (sent.push(d.slice()), d));
    const a = client(r, socket, token(r, 5));
    a.connect();
    run(r, 300);
    assert.equal(a.state, 'connected');
    a.disconnect();
    run(r, 100);
    assert.equal(r.server.connections.length, 0);
    const before = r.out.length;
    for (const type of [PacketType.ConnectRequest, PacketType.ChallengeResponse]) socket.send('server:40000', sent.find((d) => d[0] === type)!);
    run(r, 100);
    assert.equal(r.out.length, before, 'something was sealed for a replayed handshake');
    assert.equal(r.server.connections.length, 0);
    assert.equal(r.server.handshakeCount, 0);
  });

  test('a handshake state is discarded 5000 ms after creation, whatever its retransmits, and its token stays used', () => {
    const r = rig(4);
    const t = token(r, 5);
    const raw = r.net.createSocket('a:1');
    for (let elapsed = 0; elapsed <= 5100; elapsed += 100) {
      raw.send('server:40000', connectRequest(t));
      run(r, 100);
      if (elapsed < 4900) assert.equal(r.server.handshakeCount, 1, `at ${elapsed} ms`);
    }
    assert.equal(r.server.handshakeCount, 0, 'retransmits extended the handshake state');
    const challenges = sentOfType(r, PacketType.Challenge).length;
    raw.send('server:40000', connectRequest(t));
    run(r, 100);
    assert.equal(sentOfType(r, PacketType.Challenge).length, challenges, 'a used token created handshake state again');
  });

  test('no displacement: another token from an address holding handshake state is IGNORED, and the first completes (hs-h)', () => {
    const r = rig(5);
    const victimSocket = r.net.createSocket('v:1', { latencyMs: 50 });
    const victim = client(r, victimSocket, token(r, 1));
    victim.connect();
    run(r, 60); // the victim's ConnectRequest has created handshake state (at 50 ms); its response is due at 150 ms
    assert.equal(r.server.handshakeCount, 1);
    victimSocket.send('server:40000', connectRequest(token(r, 2))); // a valid token of the attacker's, spoofing the victim's address
    run(r, 1000);
    assert.equal(victim.state, 'connected', 'the victim’s handshake state was displaced');
    assert.equal(sentOfType(r, PacketType.Challenge, 'v:1').length, 1, 'a Challenge was sealed for the displacing token');
  });
});

/** Delivers `d` to the server as if sent from `from` (the sim delivers by source address). */
function injectFrom(r: ReturnType<typeof rig>, from: string, d: Uint8Array): void {
  r.server.handleDatagram(from, d, r.net.now, r.net.now);
}
