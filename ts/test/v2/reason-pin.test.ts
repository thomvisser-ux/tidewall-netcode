import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { G_C2S, G_S2C, ReliableCoreV2 } from '../../src/net/reliable-v2.ts';
import { HS_UDP, encodeChallengeHead, encodeChallengeResponseHead, encodeConnectRequestV2, sealShort } from '../../src/net/wire-v2.ts';
import { seal } from '../../src/security/crypto.ts';
import { blobNonce, lbl } from '../../src/security/keys-v2.ts';
import { withTestHooks } from '../../src/security/test-seam.ts';
import { sealTokenV2, type ClientTokenV2 } from '../../src/security/token-v2.ts';
import { CLIENT, SERVER, UNIX0, connectedPair, rig, type Rig } from './rig.ts';

/**
 * W12-V3: each drop reason and count no test pinned. A wrong reason would go into M2-WP21's vectors.
 * The lane renames every reason and removes every count, so a new one is swept too.
 */

const hidden = <T>(x: unknown): T => x as T;

const request = (t: ClientTokenV2): Uint8Array => {
  const e = t.entries[0]!;
  return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: new Uint8Array(32).fill(9), clientShare: new Uint8Array(32), cookieTag: 0, cookie: new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
};
const send = (r: Rig, data: Uint8Array, from = CLIENT, now = r.net.now): string => r.server.handleDatagram(from, data, now, UNIX0 + now);

/** A client's real ChallengeResponse, held back from the server. */
function heldResponse(r: Rig): Uint8Array {
  const c = r.client();
  const socket = hidden<{ socket: { send: (to: string, d: Uint8Array) => void } }>(c).socket;
  const orig = socket.send.bind(socket);
  let captured: Uint8Array | undefined;
  socket.send = (to, d): void => {
    if (d[0] === 0x53) captured ??= d.slice();
    else orig(to, d);
  };
  c.connect();
  r.run(10, c);
  assert.notEqual(captured, undefined);
  return captured!;
}

describe('H.7 ConnectRequest and ChallengeResponse, at the server', () => {
  test('token_consumed: a request naming a consumed token', () => {
    const r = rig();
    const t = r.token();
    const c = r.client({ token: t });
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'connected');
    assert.equal(send(r, request(t), '10.0.0.40:4000'), 'ignore');
    assert.equal(r.server.counters.token_consumed, 1);
  });

  test('token_malformed: a token that authenticates and does not decode', () => {
    const r = rig();
    const t = r.token();
    const e = t.entries[0]!;
    const sealedToken = sealTokenV2(new Uint8Array(32).fill(0x11), e.nonce, t.protocolId, e.keyId, t.expiresAt, new Uint8Array(496));
    const bad: ClientTokenV2 = { ...t, entries: [{ ...e, sealedToken }] };
    assert.equal(send(r, request(bad)), 'ignore');
    assert.equal(r.server.counters.token_malformed, 1);
    assert.equal(r.server.counters.token_open, 0);
  });

  test('blob_open: a blob whose tag names no live key', () => {
    const r = rig();
    const cs = heldResponse(r).slice();
    const tagAt = 1 + 4 + 8 + 2; // type, protocolId, CID, a two-byte varU length
    cs[tagAt] = (cs[tagAt]! + 77) & 0xff;
    assert.equal(send(r, cs), 'ignore');
    assert.equal(r.server.counters.blob_open, 1);
  });

  test('blob_open: a blob that does not authenticate', () => {
    const r = rig();
    const cs = heldResponse(r).slice();
    cs[1 + 4 + 8 + 2 + 20] = cs[1 + 4 + 8 + 2 + 20]! ^ 1;
    assert.equal(send(r, cs), 'ignore');
    assert.equal(r.server.counters.blob_open, 1);
  });

  test('blob_malformed: a genuine blob over an empty plaintext', () => {
    const key = new Uint8Array(32).fill(0x61);
    const r = rig(withTestHooks({}, { keys: { cookie: { tag: 1, key: new Uint8Array(32).fill(0x60), startedAtMs: 0 }, blob: { tag: 5, key, startedAtMs: 0 } } }));
    const protocolId = hidden<{ o: { protocolId: number } }>(r.server).o.protocolId;
    const aad = new Uint8Array([...lbl('netcore v2 blob'), ...new Uint8Array(new Uint32Array([protocolId]).buffer), 5]);
    const blob = new Uint8Array([5, 7, 0, 0, 0, 0, 0, 0, 0, ...seal(key, blobNonce(7n), aad, new Uint8Array(0))]);
    assert.equal(blob.length, 25);
    const cs = new Uint8Array([...encodeChallengeResponseHead({ protocolId, cid: new Uint8Array(8), blob, counter: 0 }), ...new Uint8Array(16)]);
    assert.equal(send(r, cs), 'ignore');
    assert.equal(r.server.counters.blob_malformed, 1);
    assert.equal(r.server.counters.blob_open, 0);
  });

  test('malformed: a ChallengeResponse that does not decode', () => {
    const r = rig();
    const short = new Uint8Array(40);
    short[0] = 0x53;
    new DataView(short.buffer).setUint32(1, hidden<{ o: { protocolId: number } }>(r.server).o.protocolId, true);
    assert.equal(send(r, short), 'ignore');
    assert.equal(r.server.counters.malformed, 1);
  });

  test('answers.refuse: a Refuse sent is counted once', () => {
    const r = rig();
    r.admission.request = { admit: false, reason: 'session_full' };
    send(r, request(r.token()));
    assert.equal(r.server.answers.refuse, 1);
  });

  test('cid_mismatch: the header’s CID is not the blob’s', () => {
    const r = rig();
    const cs = heldResponse(r).slice();
    cs[5] = cs[5]! ^ 1;
    assert.equal(send(r, cs), 'ignore');
    assert.equal(r.server.counters.cid_mismatch, 1);
  });

  test('cid_collision: the blob’s CID is a live connection’s', () => {
    const r = rig();
    const cs = heldResponse(r);
    const cid = Buffer.from(cs.subarray(5, 13)).toString('hex');
    hidden<{ byCid: Map<string, unknown> }>(r.server).byCid.set(cid, {});
    assert.equal(send(r, cs), 'ignore');
    assert.equal(r.server.counters.cid_collision, 1);
    assert.equal(r.server.connections.length, 0);
  });
});

describe('H.7 at the client', () => {
  test('share: a Challenge whose share is low-order', () => {
    const r = rig();
    const c = r.client({}, 1);
    c.connect(r.net.now);
    c.update(r.net.now);
    const inner = hidden<{ clientRandom: Uint8Array; protocolId: number }>(c);
    const serverShare = new Uint8Array(32);
    serverShare[0] = 1;
    const head = encodeChallengeHead({ protocolId: inner.protocolId, cid: new Uint8Array(8), clientRandom: inner.clientRandom, cookieTag: 0, cookie: new Uint8Array(16), serverRandom: new Uint8Array(32), serverShare, blob: new Uint8Array(1) });
    assert.equal(c.handleDatagram(SERVER, new Uint8Array([...head, ...new Uint8Array(HS_UDP - head.length)]), r.net.now), 'ignore');
    assert.equal(c.counters.share, 1);
  });
});

describe('P.5 and P.7: what a connection counts', () => {
  const plain = (...body: number[]): Uint8Array => new Uint8Array([0, 0, 0, 0, 0, 0, ...body]);

  const atServer = () => {
    const r = rig();
    const p = connectedPair(r);
    const inner = hidden<{ cid: Uint8Array; sealed: { sendKey: Uint8Array } }>(p.c);
    const counterBase = hidden<{ testOnlyEndpoint(): { core: { sendCount: number } } }>(p.c).testOnlyEndpoint().core.sendCount;
    const at = (offset: number, body: Uint8Array): string => r.server.handleDatagram(CLIENT, sealShort('data', 0, inner.cid, counterBase + offset, inner.sealed.sendKey, body), r.net.now, UNIX0 + r.net.now);
    return { r, at };
  };

  const atClient = () => {
    const r = rig();
    const { c } = connectedPair(r);
    const inner = hidden<{ cid: Uint8Array; sealed: { recvCurrent: Uint8Array; window: { highest(): number } } }>(c);
    const counterBase = inner.sealed.window.highest();
    const at = (offset: number, body: Uint8Array): string => c.handleDatagram(SERVER, sealShort('data', 0, inner.cid, counterBase + offset, inner.sealed.recvCurrent, body), r.net.now);
    return { c, at };
  };

  test('stale, at the server: more than 32 below the newest', () => {
    const { r, at } = atServer();
    assert.equal(at(50, plain()), 'accept');
    assert.equal(at(5, plain()), 'ignore_after_auth');
    assert.equal(r.server.counters.stale, 1);
  });

  test('extension_skipped, at the server', () => {
    const { r, at } = atServer();
    assert.equal(at(1, plain(0x50, 0)), 'accept');
    assert.equal(r.server.counters.extension_skipped, 1);
  });

  test('ecn_decrease, at the server', () => {
    const { r, at } = atServer();
    assert.equal(at(1, plain(0x40, 3, 1, 0, 0)), 'accept');
    assert.equal(r.server.counters.ecn_decrease, 0);
    assert.equal(at(2, plain(0x40, 3, 0, 0, 0)), 'accept');
    assert.equal(r.server.counters.ecn_decrease, 1);
  });

  test('feedback_rate, at the server', () => {
    const { r, at } = atServer();
    assert.equal(at(1, plain(0x41, 1, 7)), 'accept');
    assert.equal(r.server.counters.feedback_rate, 0);
    assert.equal(at(2, plain(0x41, 1, 7)), 'accept');
    assert.equal(r.server.counters.feedback_rate, 1);
  });

  test('stale, extension_skipped, ecn_decrease and feedback_rate, at the client', () => {
    const { c, at } = atClient();
    assert.equal(at(60, plain()), 'accept');
    assert.equal(at(5, plain()), 'ignore_after_auth');
    assert.equal(c.counters.stale, 1);
    assert.equal(at(61, plain(0x50, 0)), 'accept');
    assert.equal(c.counters.extension_skipped, 1);
    assert.equal(at(62, plain(0x40, 3, 1, 0, 0)), 'accept');
    assert.equal(at(63, plain(0x40, 3, 0, 0, 0)), 'accept');
    assert.equal(c.counters.ecn_decrease, 1);
    assert.equal(at(64, plain(0x41, 1, 7)), 'accept');
    assert.equal(c.counters.feedback_rate, 0);
    assert.equal(at(65, plain(0x41, 1, 7)), 'accept');
    assert.equal(c.counters.feedback_rate, 1);
  });

  test('the core’s stats: sent, received, stale, ECN decreases, skipped extensions', () => {
    const c = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 0 });
    c.writePacket({ fragmentIds: [], tickets: [], ping: true });
    assert.equal(c.stats.packetsSent, 1);
    assert.equal(c.stats.bytesSent, 7);
    const ctx = (counter: number) => ({ counter, newest: true, datagramBytes: 40, receiver: 'client' as const });
    assert.equal(c.receive(plain(0x50, 0), ctx(1)).disposition, 'accept');
    assert.equal(c.stats.packetsReceived, 1);
    assert.equal(c.stats.bytesReceived, 8);
    assert.equal(c.stats.extensionSkipped, 1);
    assert.equal(c.receive(plain(), { ...ctx(1), newest: false }).disposition, 'ignore_after_auth');
    assert.equal(c.stats.packetsStale, 1);
    assert.equal(c.stats.packetsReceived, 1, 'a stale one is not received');
    assert.equal(c.receive(plain(0x40, 3, 1, 0, 0), ctx(2)).disposition, 'accept');
    assert.equal(c.stats.ecnDecrease, 0);
    assert.equal(c.receive(plain(0x40, 3, 0, 0, 0), ctx(3)).disposition, 'accept');
    assert.equal(c.stats.ecnDecrease, 1);
  });
});

