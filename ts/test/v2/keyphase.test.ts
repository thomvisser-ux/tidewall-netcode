import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { SealedState } from '../../src/net/conn-v2.ts';
import { readShortHeader, sealShort } from '../../src/net/wire-v2.ts';
import { nextSecret, packetKey } from '../../src/security/keys-v2.ts';

/**
 * H.8 on SealedState, packet by packet. The `kp-` names are the cases M2-WP21 carries into
 * `key_phase_trace` (C8v2).
 */

const cid = new Uint8Array(8).fill(3);
const recv = new Uint8Array(32).fill(2);
const send = new Uint8Array(32).fill(1);
const keyOf = (secret: Uint8Array, phase: number): Uint8Array => {
  let s = secret;
  for (let i = 0; i < phase; i++) s = nextSecret(s);
  return packetKey(s);
};
const state = (over: Partial<ConstructorParameters<typeof SealedState>[0]> = {}): SealedState => new SealedState({ cid, sendSecret: send, receiveSecret: recv, committed: 0, now: 0, previousKeyGraceMs: 3000, ...over });
const open = (s: SealedState, phase: 0 | 1, counter: number, key: Uint8Array, now = 1) => {
  const d = sealShort('data', phase, cid, counter, key, new Uint8Array(7));
  return s.open(d, readShortHeader(d, 0), now);
};

describe('H.8 the sender: which phase seals', () => {
  const noRemote = { core: { remoteCounter: -1 } } as never;
  const sealWith = (s: SealedState, counter: number, now = 1): number => {
    const d = s.seal('data', new Uint8Array(7), counter, now, noRemote);
    return d[0]! & 1;
  };

  test('it moves after exactly its threshold of packets, and the bit says so', () => {
    const s = state({ keyUpdateAfterPackets: 3 });
    assert.deepEqual([sealWith(s, 1), sealWith(s, 2), sealWith(s, 3)], [0, 0, 0]);
    assert.equal(sealWith(s, 4), 1);
    assert.equal(s.sendPhase, 1);
  });

  test('it moves at exactly 1 hour under a phase, not a millisecond sooner', () => {
    const s = state();
    assert.equal(sealWith(s, 1, 3_599_999), 0);
    assert.equal(sealWith(s, 2, 3_600_000), 1);
  });

  test('n + 2 needs an acknowledgement of a packet sealed under n + 1: the first such counter counts, an older one does not', () => {
    const s = state({ keyUpdateAfterPackets: 1 });
    sealWith(s, 1);
    assert.equal(sealWith(s, 2), 1); // phase 1, first sealed at 2
    assert.equal(sealWith(s, 3), 1, 'no ack yet: it stays');
    assert.equal(sealWith(s, 4), 1);
    s.noteAcknowledged([1]);
    assert.equal(sealWith(s, 5), 1, 'an ack of phase 0 does not count');
    s.noteAcknowledged([2]);
    assert.equal(sealWith(s, 6), 0, 'phase 2');
    assert.equal(s.sendPhase, 2);
    assert.equal(sealWith(s, 7), 0, 'and the next phase needs its own');
    s.noteAcknowledged([5]);
    assert.equal(sealWith(s, 8), 0, 'an ack from before phase 2 moves nothing');
  });

  test('a phase 0 sender needs no acknowledgement for its first move', () => {
    const s = state({ keyUpdateAfterPackets: 1 });
    sealWith(s, 1);
    assert.equal(sealWith(s, 2), 1);
  });

  test('a packet opens under the key its phase names', () => {
    const s = state({ keyUpdateAfterPackets: 1, sendSecret: send });
    const d0 = s.seal('data', new Uint8Array(7), 1, 1, noRemote);
    const d1 = s.seal('data', new Uint8Array(7), 2, 1, noRemote);
    const peer = state({ sendSecret: recv, receiveSecret: send });
    assert.equal(peer.open(d0, readShortHeader(d0, 0), 1).ok, true);
    assert.equal(peer.open(d1, readShortHeader(d1, 0), 1).ok, true);
    assert.equal(peer.receivePhase, 1);
  });
});

describe('H.8 the receiver', () => {
  const key = (p: number): Uint8Array => keyOf(recv, p);
  const withAck = (s: SealedState, remote: number): void => {
    s.seal('data', new Uint8Array(7), 1000, 1, { core: { remoteCounter: remote } } as never);
  };

  test('m = 0 is exempt: the first update needs no acknowledgement sent', () => {
    const r = open(state(), 1, 5, key(1));
    assert.deepEqual(r.ok && r.violation, false);
  });

  test('m ≥ 1: next phase with no acknowledgement covering this phase is the violation', () => {
    const s = state();
    assert.equal(open(s, 1, 5, key(1)).ok, true);
    const r = open(s, 0, 6, key(2));
    assert.equal(r.ok && r.violation, true);
  });

  test('an acknowledgement covering first_m clears it; one below first_m, or a Disconnect, does not', () => {
    const below = state();
    open(below, 1, 5, key(1));
    withAck(below, 4);
    const a = open(below, 0, 6, key(2));
    assert.equal(a.ok && a.violation, true);
    const exact = state();
    open(exact, 1, 5, key(1));
    withAck(exact, 5);
    const b = open(exact, 0, 6, key(2));
    assert.equal(b.ok && b.violation, false);
    const disconnect = state();
    open(disconnect, 1, 5, key(1));
    disconnect.seal('disconnect', new Uint8Array(1), 1000, 1, { core: { remoteCounter: 5 } } as never);
    const c = open(disconnect, 0, 6, key(2));
    assert.equal(c.ok && c.violation, true);
  });

  test('the next phase commits first_{m+1}, and its own next key is ready', () => {
    const s = state();
    open(s, 1, 5, key(1));
    withAck(s, 5);
    open(s, 0, 9, key(2));
    assert.deepEqual([s.receivePhase, s.firstCommittedInPhase], [2, 9]);
    withAck(s, 9);
    assert.equal(open(s, 1, 12, key(3)).ok, true);
    assert.equal(s.receivePhase, 3);
  });

  test('the previous key opens until exactly its grace ends: then `old_phase`, and no AEAD', () => {
    const s = state();
    assert.equal(open(s, 1, 500, key(1), 1000).ok, true);
    assert.equal(open(s, 0, 499, key(0), 3999).ok, true);
    const before = s.failedVerifications;
    assert.deepEqual(open(s, 0, 498, key(0), 4000), { ok: false, drop: 'old_phase' });
    assert.equal(s.failedVerifications, before);
  });

  test('a failed next-phase try counts, and commits nothing', () => {
    const s = state();
    const r = open(s, 1, 5, new Uint8Array(32).fill(9));
    assert.deepEqual(r, { ok: false, drop: 'forged' });
    assert.equal(s.failedVerifications, 1);
    assert.equal(s.receivePhase, 0);
    assert.deepEqual(s.window.committed(), [0]);
  });

  test('newest is above H_before, whatever the phase; an older commit is not newest', () => {
    const s = state();
    const a = open(s, 0, 10, key(0));
    assert.equal(a.ok && a.newest, true);
    const b = open(s, 0, 9, key(0));
    assert.equal(b.ok && b.newest, false);
    const c = open(s, 1, 11, key(1));
    assert.equal(c.ok && c.newest, true);
  });

  test('integrity: exceeded at exactly 2^36', () => {
    const s = state({ failedVerifications: 2 ** 36 - 1 });
    assert.equal(s.integrityExceeded, false);
    open(s, 0, 5, new Uint8Array(32).fill(9));
    assert.equal(s.integrityExceeded, true);
  });

  test('a counter past the limit is `counter`, before any AEAD', () => {
    const s = state({ committed: 2 ** 53 - 1 });
    const d = sealShort('data', 0, cid, 2 ** 53 - 1, keyOf(recv, 0), new Uint8Array(7));
    const low = new Uint8Array(d);
    low[9] = 1;
    low[10] = 0;
    assert.deepEqual(s.open(low, readShortHeader(low, 0), 1), { ok: false, drop: 'counter' });
    assert.equal(s.failedVerifications, 0);
  });
});

describe('H.8 first_m, the lowest counter committed under the phase', () => {
  test('kp-first-m-lowers: commit 5 then 3 under phase 1; first_1 is 3, and a differing bit at 4 is `phase` with no AEAD', () => {
    const s = state();
    assert.equal(open(s, 1, 5, keyOf(recv, 1)).ok, true);
    assert.equal(s.firstCommittedInPhase, 5);
    assert.equal(open(s, 1, 3, keyOf(recv, 1)).ok, true);
    assert.equal(s.firstCommittedInPhase, 3);
    const before = s.failedVerifications;
    const forged = open(s, 0, 4, new Uint8Array(32).fill(9));
    assert.deepEqual(forged, { ok: false, drop: 'phase' });
    assert.equal(s.failedVerifications, before, 'no AEAD, no count');
  });

  test('kp-first-m-previous-keeps: a previous-phase commit below first_m does not lower it', () => {
    const s = state();
    assert.equal(open(s, 1, 5, keyOf(recv, 1)).ok, true);
    assert.equal(open(s, 0, 3, keyOf(recv, 0)).ok, true); // phase 0, within its grace
    assert.equal(s.receivePhase, 1);
    assert.equal(s.firstCommittedInPhase, 5);
  });
});
