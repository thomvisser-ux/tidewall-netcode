import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { PacketType } from '../src/net/packet.ts';
import { ReplayWindow } from '../src/security/crypto.ts';
import { client, connectRequest, counterOf, rig, run, sentOfType, tapSend, token } from './support.ts';

/**
 * The policy seam and canonical state (CONTRACTS C7 reference policy and canonical state, WP-T
 * 10): every local step behind one policy, a reference policy under which each is non-binding,
 * the handshake state's discard timer never fires and both endpoints run the null scheduler; and
 * the state accessors the trace engine compares.
 */

describe('policy seam and canonical state (WP-T 10)', () => {
  test('under the reference policy every local step is non-binding and no endpoint writes Data', () => {
    const r = rig(1, { policy: 'reference', maxClients: 1 });
    const flood = r.net.createSocket('f:1');
    for (let i = 0; i < 2000; i++) flood.send('server:40000', connectRequest(token(r, 100 + i)));
    r.net.advance(1);
    assert.equal(r.server.counters.rateLimited, 0, 'the handshake budget bound');
    assert.equal(sentOfType(r, PacketType.Challenge, 'f:1').length, 1, 'one handshake state per address, the rest IGNORED at step 8');
    const a = client(r, r.net.createSocket('a:1'), token(r, 1), { policy: 'reference' });
    const b = client(r, r.net.createSocket('b:1'), token(r, 2), { policy: 'reference' });
    a.connect();
    b.connect();
    run(r, 1000);
    // maxClients = 1 is a cap, so it is non-binding: both handshakes complete on the server.
    assert.equal(r.server.connections.length, 2);
    // No Data reaches the clients, so they stay responding: becoming connected needs a Data packet.
    assert.deepEqual([a.state, b.state], ['responding', 'responding']);
    run(r, 6000); // past the 5000 ms discard timer (local) and S8's inactivity timeout (protocol)
    assert.equal(r.server.handshakeCount, 1, 'the flood address’s handshake state was discarded');
    assert.equal(sentOfType(r, PacketType.Data).length, 0, 'the server wrote a Data packet');
  });

  test('the server’s canonical state: token time, each address’s phase, clientId and window, live used tokens', () => {
    const r = rig(2);
    const sent: Uint8Array[] = [];
    const t = token(r, 7);
    const c = client(r, tapSend(r.net.createSocket('c:1'), (_, d) => (sent.push(d.slice()), d)), t);
    c.connect();
    run(r, 300);
    r.net.createSocket('h:1').send('server:40000', connectRequest(token(r, 8)));
    r.net.advance(1);
    const state = r.server.canonicalState(['c:1', 'h:1', 'z:1']);
    assert.equal(state.tokenTime, r.net.now - 1);
    const committed = sent.filter((d) => d[0] === PacketType.ChallengeResponse || d[0] === PacketType.Data).map(counterOf);
    const connected = state.addresses[0]!;
    assert.equal(connected.phase, 'connected');
    assert.equal(connected.phase === 'connected' && connected.clientId, 7);
    assert.ok(connected.phase === 'connected' && connected.window !== null);
    if (connected.phase === 'connected' && connected.window !== null) {
      assert.equal(connected.window.H, Math.max(...committed));
      assert.ok(connected.window.committed.every((n, i, all) => i === 0 || n > all[i - 1]!), 'committed counters ascend');
    }
    assert.deepEqual(state.addresses.slice(1).map((a) => a.phase), ['handshake', 'none']);
    assert.deepEqual(state.usedTokens.map((u) => u.source).sort(), ['c:1', 'h:1']);
    assert.ok(state.usedTokens.every((u) => u.expiresAt === t.expiresAt));
    assert.ok(Buffer.compare(state.usedTokens[0]!.nonce, state.usedTokens[1]!.nonce) < 0, 'used tokens ascend by nonce');
    // Once token time passes their expiry, used tokens leave the canonical state (no check consults them).
    r.net.createSocket('late:1');
    r.server.handleDatagram('late:1', new Uint8Array([9]), r.net.now, t.expiresAt * 1000);
    assert.deepEqual(r.server.canonicalState([]).usedTokens, []);
    // ack_state on the server's connection: what its next packet would carry.
    const ack = r.server.ackState(r.server.connections[0]!);
    assert.equal(typeof ack.ack, 'number');
    assert.equal(typeof ack.ackBits, 'number');
  });

  test('the client’s canonical state: phase and window; a closed client has no window', () => {
    const r = rig(3);
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    c.connect();
    assert.deepEqual(c.canonicalState(), { phase: 'requesting', window: null });
    run(r, 300);
    const s = c.canonicalState();
    assert.equal(s.phase, 'connected');
    assert.ok(s.window !== null && s.window.committed.includes(s.window.H));
    c.disconnect();
    assert.deepEqual(c.canonicalState(), { phase: 'closed', window: null });
  });

  test('a replay window’s canonical part (C5, C-E7): highest() and committed() in (H − 256, H], ascending', () => {
    const w = new ReplayWindow();
    assert.equal(w.highest(), null);
    assert.deepEqual(w.committed(), []);
    for (const c of [10, 500, 300, 400, 245, 499]) w.commit(c);
    assert.equal(w.highest(), 500);
    assert.deepEqual(w.committed(), [245, 300, 400, 499, 500]); // 245 > H − 256 = 244; 10 is below the window
  });
});
