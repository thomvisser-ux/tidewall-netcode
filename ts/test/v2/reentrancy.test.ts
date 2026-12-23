import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { open as openAead, nonceFromCounter } from '../../src/security/crypto.ts';
import { arenaSim, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { ArenaGame } from '../../examples/arena-replicated.ts';
import { OTHER, UNIX0, pingOf, rig } from './rig.ts';

/**
 * W12-V2's sweep: a loop over a snapshot, whose callback (onClose, onModelClose) closes a peer that
 * is still ahead in the snapshot. docs/review/m2-wp12-exit8.md lists every loop swept.
 */

const SIM = new Uint8Array(32).fill(5);
const hidden = <T>(x: unknown): T => x as T;

describe('server update: a connection onClose closed earlier in the loop', () => {
  test('T1: a peer closed by onClose sends nothing more, and nothing under its zeroed key', () => {
    const r = rig();
    const a = r.client({ socket: r.net.createSocket('10.0.0.20:4000'), token: r.token(2, 0xa0) });
    a.connect();
    r.run(60, a);
    const b = r.client({ socket: r.net.createSocket('10.0.0.21:4000'), token: r.token(2, 0xb0) });
    b.connect();
    r.run(60, b);
    assert.equal(a.state, 'connected');
    assert.equal(b.state, 'connected');
    const [connA, connB] = r.server.connections;
    const byId = hidden<{ byId: Map<number, { lastReceiveAt: number }> }>(r.server).byId;
    r.run(byId.get(connA!)!.lastReceiveAt + 4950 - r.net.now, b);
    const inner = hidden<{ sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, e: unknown) => Uint8Array }; testOnlyEndpoint(): { core: { takeCounter(): number } } }>(b);
    const e = inner.testOnlyEndpoint();
    const ping = inner.sealed.seal('data', pingOf(1000), e.core.takeCounter(), r.net.now, e);
    assert.equal(r.server.handleDatagram(OTHER, ping, r.net.now, UNIX0 + r.net.now), 'accept');
    let closedAt = -1;
    r.server.onClose = (id) => {
      if (id !== connA) return;
      r.server.disconnect(connB!, { reason: 'closed' });
      closedAt = r.sent.length;
    };
    r.net.advance(100);
    r.server.update(r.net.now);
    assert.notEqual(closedAt, -1, 'A went inactive, and its onClose closed B');
    const after = r.sent.slice(closedAt).filter((d) => d.to === OTHER);
    assert.deepEqual(after.map((d) => d.data.length), [], 'B sends nothing after its close');
    const zero = new Uint8Array(32);
    const opens = r.sent
      .filter((d) => d.to === OTHER)
      .filter((d) => {
        const low = d.data[9]! | (d.data[10]! << 8);
        for (let c = low; c < low + 4 * 65536; c += 65536) if (openAead(zero, nonceFromCounter(c), d.data.subarray(0, 11), d.data.subarray(11)) !== null) return true;
        return false;
      });
    assert.equal(opens.length, 0, 'nothing opens under the all-zero key');
  });
});

const lockstep = (playerCount = 2) => {
  let now = 0;
  const closes: string[] = [];
  const sent: { id: number; reliable: boolean }[] = [];
  const server: LockstepServerV2<ArenaState, ArenaInput> = new LockstepServerV2<ArenaState, ArenaInput>({
    sim: arenaSim,
    playerCount,
    tickRate: 1000,
    seed: 1,
    now: () => now,
    simId: SIM,
    maxLeadTicks: 2000,
    onModelClose: (id, c) => {
      closes.push(`${id}:${c.reason}:${c.which}`);
      onClose(id);
    },
  });
  let onClose: (id: number) => void = () => {};
  const link = (id: number) => ({ sendReliable: () => void sent.push({ id, reliable: true }), sendUnreliable: () => void sent.push({ id, reliable: false }) });
  server.join(1, link(1));
  server.join(2, link(2));
  return {
    server,
    closes,
    sent,
    at: (t: number) => {
      now = t;
    },
    setOnClose: (f: (id: number) => void) => {
      onClose = f;
    },
    extras: hidden<{ extras: Map<number, { epoch: number; pausedReason: number | null; deferred: boolean }> }>(server).extras,
    players: hidden<{ byClient: Map<number, { lastStateSentAt: number; resyncPending: boolean; resyncTick: number; ackConfirmed: number }> }>(server).byClient,
  };
};

describe('lockstep: a client onModelClose left earlier in the loop', () => {
  test('the paused-State loop neither revives nor sends to a client that has left', () => {
    const s = lockstep();
    s.extras.get(1)!.pausedReason = 1;
    s.extras.get(1)!.epoch = 2 ** 31 - 1;
    s.extras.get(2)!.pausedReason = 1;
    s.setOnClose((id) => {
      if (id === 1) s.server.leave(2);
    });
    s.at(3001);
    const before = s.sent.filter((m) => m.id === 2 && m.reliable).length;
    s.server.update(3001);
    assert.deepEqual(s.closes, ['1:exhausted:3']);
    assert.equal(s.sent.filter((m) => m.id === 2 && m.reliable).length, before, 'no State to the client that left');
    assert.equal(s.extras.has(2), false, 'and no per-client state rebuilt for it');
  });

  test('the tick-window loop neither revives nor closes a client that has left', () => {
    const s = lockstep();
    s.setOnClose((id) => {
      if (id === 1) s.server.leave(2);
    });
    for (let t = 500; s.server.headTick <= 2 ** 14; t += 500) {
      s.at(t);
      s.server.update(t);
    }
    assert.deepEqual(s.closes, ['1:exhausted:4']);
    assert.equal(s.extras.has(2), false);
  });

  test('a player closed by its own resync State gets no Confirm after it', () => {
    const s = lockstep();
    // The State in flight is at a committed tick: a retry sends its committed row, and one whose tick has no
    // row in the history is dropped, not sent (M2-E21; review C-new-2), so the State cannot sit at tick 0 with
    // nothing committed yet.
    s.at(0);
    s.server.update(0);
    s.at(50);
    s.server.update(50);
    s.players.get(1)!.resyncPending = true;
    s.players.get(1)!.resyncTick = s.server.headTick;
    s.players.get(1)!.ackConfirmed = -1;
    s.players.get(1)!.lastStateSentAt = 50;
    s.extras.get(1)!.epoch = 2 ** 31 - 1;
    s.at(3051);
    let closedAt = -1;
    s.setOnClose(() => {
      closedAt = s.sent.length;
    });
    s.server.update(3051);
    assert.deepEqual(s.closes, ['1:exhausted:3']);
    assert.deepEqual(s.sent.slice(closedAt).filter((m) => m.id === 1), [], 'nothing to the player after its close');
  });

  test('a player the behind-history path closes gets no Confirm either', () => {
    let now = 0;
    const sent: number[] = [];
    const closes: string[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 1000, seed: 1, historyTicks: 16, now: () => now, simId: SIM, maxLeadTicks: 2000, onModelClose: (id, c) => closes.push(`${id}:${c.reason}:${c.which}`) });
    server.join(1, { sendReliable: () => void sent.push(now), sendUnreliable: () => void sent.push(now) });
    hidden<{ extras: Map<number, { epoch: number }> }>(server).extras.get(1)!.epoch = 2 ** 31 - 1;
    server.update(now); // starts the tick clock
    now = 100;
    const count = sent.length;
    server.update(now);
    assert.deepEqual(closes, ['1:exhausted:3']);
    assert.equal(sent.length, count, 'neither State nor Confirm');
  });
});

describe('replication: a client onModelClose left earlier in the loop', () => {
  test('the tick-window loop does not close a client that has left', () => {
    let now = 0;
    const closes: string[] = [];
    let leaveOther = false;
    const server: ReplicationServerV2<ArenaInput> = new ReplicationServerV2<ArenaInput>({
      game: new ArenaGame({ pickups: 0 }),
      now: () => now,
      simId: SIM,
      maxWorldEntities: 100,
      maxRewindTicks: 8,
      onModelClose: (id, c) => {
        closes.push(`${id}:${c.reason}:${c.which}`);
        if (leaveOther) server.leave(2);
      },
    });
    const link = { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false };
    server.join(1, link);
    server.join(2, link);
    leaveOther = true;
    while (server.currentTick <= 2 ** 15) {
      now += 1000;
      server.update(now);
    }
    assert.deepEqual(closes, ['1:exhausted:4']);
  });
});
