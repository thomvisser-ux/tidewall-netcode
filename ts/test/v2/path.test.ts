import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { OTHER, CLIENT, connectedPair, pathResponse, pingOf, rig, serverConn, type Rig } from './rig.ts';

/**
 * H.9 and S12–S13 at their exact bounds: a test seals the client's packets, so the bytes the 3×
 * budget counts are the test's to choose.
 */

const THIRD = '10.0.0.4:4000';
const toOther = (r: Rig, from = 0): Uint8Array[] => r.sent.slice(from).filter((s) => s.to === OTHER).map((s) => s.data);
const total = (ds: Uint8Array[]): number => ds.reduce((a, d) => a + d.length, 0);

describe('H.9: the 3× budget', () => {
  test('399 B received: 3× does not cover the challenge; 400 B does, exactly, and it goes first', () => {
    const a = rig();
    const pa = connectedPair(a);
    pa.inject(OTHER, pingOf(399));
    a.server.update(a.net.now);
    assert.deepEqual(toOther(a), []);
    assert.ok(a.server.counters.path_budget > 0 || serverConn(a).unvalidated !== null);
    const b = rig();
    const pb = connectedPair(b);
    pb.inject(OTHER, pingOf(400));
    b.server.update(b.net.now);
    const sent = toOther(b);
    assert.equal(sent.length, 1);
    assert.equal(sent[0]!.length, 1200);
    assert.equal(serverConn(b).unvalidated!.sent, 1200);
  });

  test('only 3 × what it received: at 500 B one challenge and at most 300 B more, none over the largest', () => {
    const r = rig();
    const p = connectedPair(r);
    const conn = r.server.connections[0]!;
    const from = r.sent.length;
    p.inject(OTHER, pingOf(500));
    r.server.send(conn, new Uint8Array(5000), true);
    for (let i = 0; i < 40; i++) {
      r.net.advance(5);
      r.server.update(r.net.now);
    }
    const sent = toOther(r, from);
    assert.equal(sent[0]!.length, 1200);
    assert.ok(total(sent) <= 1500, `${total(sent)} B`);
    assert.ok(sent.slice(1).every((d) => d.length <= 500), sent.map((d) => d.length).join());
    assert.ok(r.server.counters.path_budget > 0);
    assert.equal(serverConn(r).unvalidated!.sent, total(sent));
  });

  test('the challenge has the first claim: under its cover nothing else takes the budget', () => {
    const r = rig();
    const p = connectedPair(r);
    const from = r.sent.length;
    p.inject(OTHER, pingOf(300)); // 900 B of budget: below a challenge
    r.run(120);
    assert.deepEqual(toOther(r, from), [], 'a ping came due, and was not made');
    assert.ok(r.server.counters.path_budget > 0);
    p.inject(OTHER, pingOf(100)); // 1,200 B: exactly a challenge
    r.server.update(r.net.now);
    const sent = toOther(r, from);
    assert.equal(sent.length, 1);
    assert.equal(sent[0]!.length, 1200);
  });

  test('every send counts: a Disconnect the budget cannot cover is not made, and is counted', () => {
    const r = rig();
    const p = connectedPair(r);
    const from = r.sent.length;
    p.inject(OTHER, pingOf(300));
    const before = r.server.counters.path_budget;
    r.server.disconnect(r.server.connections[0]!, { reason: 'closed' });
    assert.deepEqual(toOther(r, from), []);
    assert.equal(r.server.counters.path_budget, before + 3);
  });

  test('a Disconnect the budget covers goes, three times', () => {
    const r = rig();
    const p = connectedPair(r);
    p.inject(OTHER, pingOf(1200));
    r.server.update(r.net.now); // the challenge: 1,200 of 3,600
    const from = r.sent.length;
    r.server.disconnect(r.server.connections[0]!, { reason: 'closed' });
    assert.equal(toOther(r, from).filter((d) => d[0] === 0x42 || d[0] === 0x43).length, 3);
  });

  test('bytes count only from the path itself', () => {
    const r = rig();
    const p = connectedPair(r);
    p.inject(OTHER, pingOf(100));
    const before = serverConn(r).unvalidated!.received;
    assert.equal(before, 100);
    // An authenticated older packet from a third source is not newest, moves nothing, adds nothing.
    const older = p.seal(pingOf(200));
    p.inject(OTHER, pingOf(150));
    assert.equal(serverConn(r).unvalidated!.received, 250);
    assert.equal(r.server.handleDatagram(THIRD, older, r.net.now, 1_000_000 + r.net.now), 'accept');
    assert.equal(serverConn(r).path, OTHER);
    assert.equal(serverConn(r).unvalidated!.received, 250);
  });
});

describe('H.9: validation', () => {
  const challenged = (): { r: Rig; p: ReturnType<typeof connectedPair>; bytes: Uint8Array } => {
    const r = rig();
    const p = connectedPair(r);
    p.inject(OTHER, pingOf(1200));
    r.server.update(r.net.now);
    return { r, p, bytes: serverConn(r).unvalidated!.outstanding[0]! };
  };

  test('a padded echo from the path validates it', () => {
    const { r, p, bytes } = challenged();
    assert.equal(p.inject(OTHER, pathResponse(bytes)), 'accept');
    assert.equal(serverConn(r).unvalidated, null);
    assert.equal(r.server.counters.path_unmatched, 0);
  });

  test('the same echo from another address validates nothing: the response names its own path only', () => {
    const { r, p, bytes } = challenged();
    assert.equal(p.inject(THIRD, pathResponse(bytes)), 'accept');
    assert.equal(r.server.counters.path_unmatched, 1);
    assert.equal(serverConn(r).path, THIRD);
    assert.notEqual(serverConn(r).unvalidated, null, 'it moved, unvalidated, as any newest packet does');
  });

  test('a wrong echo is counted, and the rest of the packet stands', () => {
    const { r, p } = challenged();
    assert.equal(p.inject(OTHER, pathResponse(new Uint8Array(8).fill(9))), 'accept');
    assert.equal(r.server.counters.path_unmatched, 1);
    assert.notEqual(serverConn(r).unvalidated, null);
  });

  test('a retry at exactly its interval draws new bytes; before it, none', () => {
    const { r } = challenged();
    const draws = r.entropy.draws.length;
    r.net.advance(499);
    r.server.update(r.net.now);
    assert.equal(r.entropy.draws.length, draws);
    r.net.advance(1);
    r.server.update(r.net.now);
    assert.deepEqual(r.entropy.draws.slice(draws), [8]);
    const u = serverConn(r).unvalidated!;
    assert.equal(u.outstanding.length, 2);
    assert.notDeepEqual(u.outstanding[0], u.outstanding[1]);
    assert.equal(r.sent.filter((s) => s.to === OTHER && s.data.length === 1200).length, 2);
  });

  test('every recent challenge\'s bytes still validate; the ninth pushes out the first', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', pathRetryMs: 1, pathValidationTimeoutMs: 1e9 }) });
    const p = connectedPair(r);
    for (let i = 0; i < 4; i++) p.inject(OTHER, pingOf(1200));
    for (let i = 0; i < 9; i++) {
      r.net.advance(1);
      r.server.update(r.net.now);
    }
    const u = serverConn(r).unvalidated!;
    assert.equal(u.outstanding.length, 8);
    p.inject(OTHER, pathResponse(u.outstanding[0]!));
    assert.equal(serverConn(r).unvalidated, null);
  });

  test('a validation timeout at exactly its bound returns to the last validated path', () => {
    const { r } = challenged();
    r.net.advance(2999);
    r.server.update(r.net.now);
    assert.equal(serverConn(r).path, OTHER);
    r.net.advance(1);
    r.server.update(r.net.now);
    assert.equal(serverConn(r).path, CLIENT);
    assert.equal(serverConn(r).unvalidated, null);
  });

  test('a validated path becomes the one a later return may reach without validation', () => {
    const { r, p, bytes } = challenged();
    p.inject(OTHER, pathResponse(bytes));
    r.net.advance(50); // the inbound budget's two frames are spent
    p.inject(THIRD, pingOf(100));
    assert.notEqual(serverConn(r).unvalidated, null);
    p.inject(OTHER, pingOf(100));
    assert.equal(serverConn(r).path, OTHER);
    assert.equal(serverConn(r).unvalidated, null);
  });
});

describe('H.9: the return to the last validated path', () => {
  const away = (): { r: Rig; p: ReturnType<typeof connectedPair> } => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', pathValidationTimeoutMs: 1e9 }) });
    const p = connectedPair(r);
    p.inject(CLIENT, pingOf(100)); // the last authenticated packet from the validated path
    p.inject(OTHER, pingOf(100));
    assert.notEqual(serverConn(r).unvalidated, null);
    return { r, p };
  };

  test('at exactly the recency bound it needs no validation', () => {
    const { r, p } = away();
    r.net.advance(5000);
    p.inject(CLIENT, pingOf(100));
    assert.equal(serverConn(r).path, CLIENT);
    assert.equal(serverConn(r).unvalidated, null);
  });

  test('past it, it is validated like any new path', () => {
    const { r, p } = away();
    r.net.advance(5001);
    p.inject(CLIENT, pingOf(100));
    assert.equal(serverConn(r).path, CLIENT);
    assert.notEqual(serverConn(r).unvalidated, null);
  });
});

describe('P.7 step 15: what moves the path', () => {
  test('a packet dropped at step 7 moves nothing: only ACCEPT does', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', inbound: () => ({ take: () => false }) }) });
    const p = connectedPair(r);
    assert.equal(p.inject(OTHER, pingOf(100)), 'ignore_after_auth');
    assert.equal(serverConn(r).path, CLIENT);
  });

  test('a FATAL packet moves nothing', () => {
    const r = rig();
    const p = connectedPair(r);
    const bad = pingOf(100);
    bad[6] = 7;
    assert.equal(p.inject(OTHER, bad), 'fatal');
    assert.equal(r.server.connections.length, 0);
  });

  test('a Disconnect closes from anywhere, and never moves the path first', () => {
    const r = rig();
    const p = connectedPair(r);
    const conn = r.server.connections[0]!;
    assert.equal(p.inject(OTHER, new Uint8Array([0]), 'disconnect'), 'accept');
    assert.equal(r.server.stats(conn), undefined);
  });
});

describe('S12: the client\'s side', () => {
  test('a client answers a challenge padded, from where it is; the server validates it, end to end', () => {
    const r = rig();
    const p = connectedPair(r);
    const next = r.net.createSocket(OTHER);
    p.c.rebind(next);
    r.run(30, p.c);
    assert.equal(serverConn(r).path, OTHER);
    assert.equal(serverConn(r).unvalidated, null);
    assert.equal(r.server.counters.path_unmatched, 0);
  });

  test('its first packet on the new path is padded, so the challenge is covered at once', () => {
    const r = rig();
    const p = connectedPair(r);
    const next = r.net.createSocket(OTHER);
    const sizes: number[] = [];
    const send = next.send.bind(next);
    next.send = (to, d): void => {
      sizes.push(d.length);
      send(to, d);
    };
    p.c.rebind(next);
    p.c.update(r.net.now);
    assert.equal(sizes[0], 1200);
    p.c.update(r.net.now);
    assert.equal(sizes.filter((s) => s === 1200).length, 1, 'padded once');
  });
});
