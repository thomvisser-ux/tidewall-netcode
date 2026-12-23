import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ProtocolError } from '../../src/core/bytes.ts';
import type { MessageLink } from '../../src/core/types.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { encodeInputsV2, encodeStateV2 } from '../../src/lockstep/wire-v2.ts';
import { NetClientV2 } from '../../src/net/client-v2.ts';
import type { Admission } from '../../src/net/policy-v2.ts';
import { ReliableEndpointV2, SendErrorV2, perModelReliableConfig } from '../../src/net/reliable-v2.ts';
import { NetServerV2 } from '../../src/net/server-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { TEST_PROTOCOL_ID_V2, parseSocketAddress } from '../../src/net/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { SeededTestEntropy } from '../../src/security/test-seam.ts';
import { issueEntryWith, type ClientTokenV2, type IssuerEpochKey } from '../../src/security/token-v2.ts';
import { arenaInputCodec, arenaSim, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';

/**
 * Review finding A (S1, S2, P1, C1; M2-E6): a model's send refusal never escapes its tick. C6v2's
 * tight per-model queues make `backpressure` reachable. Each scenario here is a review PoC.
 */

const SERVER = '10.0.0.1:5000';
const SIM = new Uint8Array(32).fill(5);
const set = [parseSocketAddress(SERVER)];

function tokenFor(epoch: IssuerEpochKey, player: number): ClientTokenV2 {
  const { expiresAt, entry } = issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch, suite: 2, addrSet: set, allocationId: new Uint8Array(16).fill(6), playerId: new Uint8Array(32).fill(player), simId: SIM, nowMs: 1_000_000, ttlSeconds: 20 }, () => ({ nonce: new Uint8Array(12).fill(player), kTok: new Uint8Array(32).fill(player + 100) }));
  return { protocolId: TEST_PROTOCOL_ID_V2, expiresAt, entries: [entry] };
}

function stateBytes(): number {
  return encodeStateV2(arenaSim, { reason: 0, epoch: 1, simId: SIM, slot: 0, playerCount: 2, tickRate: 60, hashInterval: 30, tick: 100, lastInputs: [arenaSim.neutralInput, arenaSim.neutralInput], state: arenaSim.create(3, 2) }).length;
}

function lockstepSession(maxServerToClient: number, clientLatencyMs: number) {
  const net = new SimNetwork(11);
  const epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 };
  const admission: Admission = { atRequest: () => ({ admit: true }), atResponse: () => 'admit', connectionConfig: () => ({ maxServerToClient, tickRate: 60 }) };
  const server = new NetServerV2({ socket: net.createSocket(SERVER, { latencyMs: 15 }), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 1, key: epoch.key }], admission, now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: new SeededTestEntropy(1), policyEntropy: new SeededTestEntropy(2), flushIntervalMs: 16 });
  const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 3, hashInterval: 30, now: () => net.now, simId: SIM, onModelClose: (id, close) => server.disconnect(id, close) });
  server.onConnect = (conn) => assert.notEqual(model.join(conn, server.link(conn)), null);
  server.onClose = (conn) => model.leave(conn);
  server.onMessage = (conn, payload) => {
    try {
      model.receive(conn, payload);
    } catch (e) {
      if (e instanceof ProtocolError) server.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
      else throw e;
    }
  };
  const client = new NetClientV2({ socket: net.createSocket('10.0.1.1:4000', { latencyMs: clientLatencyMs }), token: tokenFor(epoch, 1), serverAddress: SERVER, now: () => net.now, protocolEntropy: new SeededTestEntropy(10), maxServerToClient, flushIntervalMs: 16 });
  client.connect();
  return { net, server, model, client, epoch };
}

/** A bare lockstep model on a link whose reliable sends the test refuses at will. */
function bareLockstep() {
  let now = 0;
  const sent: { reliable: boolean; bytes: Uint8Array }[] = [];
  const attempts: number[] = [];
  let refuse: SendErrorV2 | null = null;
  const link: MessageLink = {
    sendReliable: (bytes) => {
      attempts.push(now);
      if (refuse !== null) throw refuse;
      sent.push({ reliable: true, bytes });
    },
    sendUnreliable: (bytes) => {
      if (refuse !== null) throw refuse;
      sent.push({ reliable: false, bytes });
    },
  };
  const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 3, hashInterval: 30, now: () => now, simId: SIM, onModelClose: () => {} });
  return {
    model,
    link,
    sent,
    attempts,
    advance: (ms: number) => {
      for (let t = 0; t < ms; t += 16) {
        now += 16;
        model.update(now);
      }
    },
    setRefuse: (e: SendErrorV2 | null) => {
      refuse = e;
    },
    now: () => now,
  };
}

const backpressure = (): SendErrorV2 => new SendErrorV2('backpressure', 'queue full');
const epochOf = (bytes: Uint8Array): number => bytes[2]!; // u8 type | u8 reason | varU epoch, small here

describe('A: a refused send never leaves the tick (M2-E6)', () => {
  test('S1 scenario B: a hostile client forcing resyncs at a 1,400 ms RTT throws nothing out of the receive path', () => {
    const { net, server, model, client } = lockstepSession(stateBytes() + 8, 700);
    for (let i = 0; i < 2000; i++) {
      server.update(net.now);
      model.update(net.now);
      client.update(net.now);
      const head = model.headTick;
      if (client.state === 'connected' && head >= 30 && i % 10 === 0) {
        const tick = head - (head % 30);
        client.sendUnreliable(encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: null, inputs: [], epoch: model.playerStats(1)!.resyncs, hash: { low: tick & 0xffff, value: 0xdeadbeef } }));
      }
      net.advance(4);
    }
    // One State in flight (C15v2, SPEC §7 M2; review C-contract-4): this client never acknowledges its
    // start State, so every forged report arrives with a State in flight and is dropped, as Rust drops it;
    // nothing stacks behind the State, and a queue sized for one State and 8 bytes never refuses one. The
    // refusal path itself is pinned by 'A: a State refused after join commits nothing'.
    assert.equal(model.playerStats(1)!.desyncs, 0, 'no report is judged while a State is in flight');
    assert.equal(model.playerStats(1)!.resyncs, 0);
    assert.equal(model.counters.state_deferred, 0, 'never a second State behind it');
  });

  test('S1 scenario C: one 150 ms stall with near-1,100 B snapshots throws nothing out of the replication tick', () => {
    const net = new SimNetwork(12);
    const epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 };
    const admission: Admission = { atRequest: () => ({ admit: true }), atResponse: () => 'admit', connectionConfig: () => ({ maxServerToClient: 4096, tickRate: 60 }) };
    const server = new NetServerV2({ socket: net.createSocket(SERVER, { latencyMs: 15 }), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 1, key: epoch.key }], admission, now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: new SeededTestEntropy(1), policyEntropy: new SeededTestEntropy(2), flushIntervalMs: 16 });
    const model = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 300 }), now: () => net.now, simId: SIM, maxWorldEntities: 1000, onModelClose: (id, close) => server.disconnect(id, close) });
    server.onConnect = (conn) => model.join(conn, server.link(conn));
    server.onClose = (conn) => model.leave(conn);
    const client = new NetClientV2({ socket: net.createSocket('10.0.1.1:4000'), token: tokenFor(epoch, 1), serverAddress: SERVER, now: () => net.now, protocolEntropy: new SeededTestEntropy(10), maxServerToClient: 4096, flushIntervalMs: 16 });
    client.connect();
    for (let i = 0; i < 400; i++) {
      server.update(net.now);
      model.update(net.now);
      client.update(net.now);
      net.advance(i === 200 ? 150 : 4);
    }
    // C15v2 (M2-WP16 round 5): the model waits while its last Snapshot is queued, so the stall holds
    // Snapshots back instead of filling the queue until it refuses one.
    assert.ok(model.counters.snapshots_waited > 0, 'the stall held Snapshots back');
    assert.equal(model.counters.unreliable_refused, 0, 'and none was refused');
    assert.equal(model.refusalsOf(server.connections[0]!), model.counters.unreliable_refused);
  });

  test('P1: a silent client, the State re-send at 3 s meets a queue of maximum + 1', () => {
    const { net, server, model, client } = lockstepSession(stateBytes() + 32, 0);
    while (net.now <= 4500) {
      server.update(net.now);
      model.update(net.now);
      if (client.state !== 'connected') client.update(net.now);
      net.advance(4);
    }
    assert.equal(model.counters.state_deferred, 1, 'one deferral in the window: the retry at 3 s only');
  });

  test('C1 (b): a 3 s outage at join, on the bare endpoint and the per-model queue', () => {
    const run = (maxServerToClient: number): { first: number; deferred: number } => {
      let now = 0;
      const e = new ReliableEndpointV2({ now: 0, receiver: 'server', start: { sent: 0, remote: 0 }, flushIntervalMs: 16, config: perModelReliableConfig({ role: 'server', maxServerToClient }) });
      const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 3, hashInterval: 30, now: () => now, simId: SIM, onModelClose: () => {} });
      let first = 0;
      model.join(9, { sendReliable: () => {}, sendUnreliable: () => {} });
      for (; now < 1000; now += 16) model.update(now);
      model.join(1, {
        sendReliable: (p) => {
          if (first === 0) first = p.length;
          e.sendReliable(p);
        },
        sendUnreliable: (p) => void e.sendUnreliable(p),
      });
      for (; now < 4600; now += 16) {
        model.update(now);
        while (e.pollPacket(now) !== null);
      }
      return { first, deferred: model.counters.state_deferred };
    };
    const probe = run(1 << 16);
    assert.equal(probe.deferred, 0);
    assert.ok(run(probe.first + 16).deferred > 0);
  });

  test('C1 (a): a dead new path fills the unreliable queue; the other client of the session keeps its tick', () => {
    const net = new SimNetwork(13);
    const epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 };
    const admission: Admission = { atRequest: () => ({ admit: true }), atResponse: () => 'admit', connectionConfig: () => ({ maxServerToClient: 1 << 16, tickRate: 60 }) };
    const server = new NetServerV2({ socket: net.createSocket(SERVER), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 1, key: epoch.key }], admission, now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: new SeededTestEntropy(1), policyEntropy: new SeededTestEntropy(2), flushIntervalMs: 16 });
    const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 3, hashInterval: 30, now: () => net.now, simId: SIM, onModelClose: (id, close) => server.disconnect(id, close) });
    server.onConnect = (conn) => assert.notEqual(model.join(conn, server.link(conn)), null);
    server.onClose = (conn) => model.leave(conn);
    const clients = [1, 2].map((i) => new NetClientV2({ socket: net.createSocket(`10.0.1.${i}:4000`), token: tokenFor(epoch, i), serverAddress: SERVER, now: () => net.now, protocolEntropy: new SeededTestEntropy(10 + i), maxServerToClient: 1 << 16, flushIntervalMs: 16 }));
    for (const c of clients) c.connect();
    const step = (ms: number, live: NetClientV2[]): void => {
      for (let t = 0; t < ms; t += 4) {
        server.update(net.now);
        model.update(net.now);
        for (const c of live) c.update(net.now);
        net.advance(4);
      }
    };
    step(200, clients);
    const [victim, other] = clients as [NetClientV2, NetClientV2];
    // One padded packet from a new source, then that path is gone: 3 × 1,200 B of budget, spent.
    victim.rebind(net.createSocket('10.0.2.1:4000'));
    victim.update(net.now);
    net.setConditions('10.0.2.1:4000', { loss: 1 });
    const head = model.headTick;
    step(1500, [other]);
    assert.ok(model.headTick > head + 60, 'the session ticks on');
    assert.ok(model.counters.unreliable_refused > 0, 'the scenario reached the refusal');
    assert.equal(other.state, 'connected');
  });
});

describe('A: a State refused after join commits nothing (M2-E6)', () => {
  function resyncPendingModel() {
    const b = bareLockstep();
    b.model.join(1, b.link);
    b.advance(100);
    return b;
  }

  test('the epoch, the resync state and the stats stay as they were; the tick goes on', () => {
    const b = resyncPendingModel();
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: b.model.headTick & 0xffff, confirmedLow: b.model.headTick & 0xffff, inputs: [], epoch: 0, hash: null }));
    b.advance(100);
    const before = b.attempts.length;
    b.setRefuse(backpressure());
    const head = b.model.headTick;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } }));
    assert.equal(b.attempts.length, before + 1);
    assert.equal(b.model.counters.state_deferred, 1);
    assert.equal(b.model.playerStats(1)!.resyncs, 0);
    // The client's echoes stay current: its epoch was never moved past it.
    const stale = b.model.counters.stale_epoch;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: null }));
    assert.equal(b.model.counters.stale_epoch, stale);
    assert.throws(() => b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: null, inputs: [], epoch: 1, hash: null })), ProtocolError);
    b.advance(100);
    assert.ok(b.model.headTick > head, 'the tick went on');
  });

  test('retried at the next 3 s retry only, never per tick, and then its epoch is the next one', () => {
    const b = resyncPendingModel();
    const head = b.model.headTick;
    b.setRefuse(backpressure());
    const before = b.attempts.length;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } }));
    const refusedAt = b.now();
    b.advance(2900);
    assert.equal(b.attempts.length, before + 1, 'no re-encode inside the 3 s');
    b.setRefuse(null);
    b.advance(150);
    assert.equal(b.attempts.length, before + 2);
    assert.ok(b.attempts.at(-1)! > refusedAt + 3000 && b.attempts.at(-1)! <= refusedAt + 3016 + 16, String(b.attempts.at(-1)! - refusedAt));
    const states = b.sent.filter((m) => m.reliable);
    assert.equal(epochOf(states.at(-1)!.bytes), 1);
    assert.equal(b.model.playerStats(1)!.resyncs, 1);
  });

  test('behind the history, a deferred State is not re-encoded every Confirm', () => {
    let now = 0;
    let attempts = 0;
    const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 3, historyTicks: 16, now: () => now, simId: SIM, onModelClose: () => {} });
    let refusing = false;
    model.join(1, {
      sendReliable: () => {
        attempts++;
        if (refusing) throw backpressure();
      },
      sendUnreliable: () => {},
    });
    for (; now < 3200; now += 16) model.update(now); // it never acknowledges, and falls behind 16 ticks
    refusing = true;
    attempts = 0;
    for (const end = now + 2900; now < end; now += 16) model.update(now);
    assert.ok(attempts <= 1, `${attempts} encodes in 2.9 s`);
  });

  test('ids_exhausted is not deferred: the connection layer has closed it', () => {
    const b = resyncPendingModel();
    b.setRefuse(new SendErrorV2('ids_exhausted', 'S3'));
    const head = b.model.headTick;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } }));
    assert.equal(b.model.counters.state_deferred, 0);
    b.advance(50);
  });

  test('unknown_connection on a State after join changes no state, is counted, and the tick goes on (M2-E6)', () => {
    const b = resyncPendingModel();
    b.setRefuse(new SendErrorV2('unknown_connection', 'gone'));
    const head = b.model.headTick;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } }));
    assert.equal(b.model.counters.state_unknown_conn, 1);
    assert.equal(b.model.counters.state_deferred, 0);
    assert.equal(b.model.playerStats(1)!.resyncs, 0);
    b.advance(50);
    assert.ok(b.model.headTick > head);
    assert.throws(() => b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: null, inputs: [], epoch: 1, hash: null })), ProtocolError, 'the epoch did not move');
    b.model.leave(1);
    assert.equal(b.model.playerStats(1), undefined);
  });

  test("not_connected on a State stays the model's typed SendErrorV2: only a client meets it, so it is never deferred (M2-E6)", () => {
    const b = resyncPendingModel();
    b.setRefuse(new SendErrorV2('not_connected', 'only a client meets it'));
    const head = b.model.headTick;
    assert.throws(
      () => b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } })),
      (e: unknown) => e instanceof SendErrorV2 && e.code === 'not_connected',
    );
    assert.equal(b.model.counters.state_deferred, 0);
    assert.equal(b.model.counters.state_unknown_conn, 0);
    assert.equal(b.model.playerStats(1)!.resyncs, 0);
  });

  test('a State over the maximum is counted and the tick goes on', () => {
    const b = resyncPendingModel();
    b.setRefuse(new SendErrorV2('too_large', 'over the maximum'));
    const head = b.model.headTick;
    b.model.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: head & 0xffff, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 0xdeadbeef } }));
    assert.equal(b.model.counters.state_too_large, 1);
    assert.equal(b.model.counters.state_deferred, 0);
    assert.equal(b.model.playerStats(1)!.resyncs, 0);
    const before = b.model.headTick;
    b.advance(50);
    assert.ok(b.model.headTick > before);
  });
});

describe('A: join stays atomic (C15, M2-E6)', () => {
  test('lockstep: a refused State at join throws, and the slot stays free', () => {
    const b = bareLockstep();
    b.setRefuse(backpressure());
    assert.throws(() => b.model.join(1, b.link), (e: unknown) => e instanceof SendErrorV2 && e.code === 'backpressure');
    assert.equal(b.model.playerStats(1), undefined);
    assert.equal(b.model.counters.state_deferred, 0);
    b.setRefuse(null);
    assert.equal(b.model.join(2, b.link), 0, 'the lowest free slot is the one the failed join would have held');
    assert.equal(epochOf(b.sent.at(-1)!.bytes), 0);
    b.advance(50);
  });

  test('replication: a refused Welcome throws, and the game never holds the client', () => {
    const joined: number[] = [];
    const game = new ArenaGame({ pickups: 0 });
    const onJoin = game.onJoin.bind(game);
    const onLeave = game.onLeave.bind(game);
    game.onJoin = (id: number): void => {
      joined.push(id);
      onJoin(id);
    };
    game.onLeave = (id: number): void => {
      joined.splice(joined.indexOf(id), 1);
      onLeave(id);
    };
    const model = new ReplicationServerV2<ArenaInput>({ game, now: () => 0, simId: SIM, maxWorldEntities: 10, onModelClose: () => {} });
    assert.throws(
      () =>
        model.join(1, {
          unreliableQueued: () => false,
          sendReliable: () => {
            throw backpressure();
          },
          sendUnreliable: () => {},
        }),
      SendErrorV2,
    );
    assert.deepEqual(joined, []);
    assert.equal(model.clientStats(1), undefined);
  });
});

describe('A: the client side of the same rule', () => {
  test('a refused Inputs or Input is counted, and the client ticks on', () => {
    const refuse: MessageLink = {
      sendReliable: () => {},
      sendUnreliable: () => {
        throw backpressure();
      },
    };
    const ls = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: refuse, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: () => {} });
    ls.receive(encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: -1, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) }), 0);
    ls.update(100, () => arenaSim.neutralInput);
    assert.ok(ls.counters.unreliable_refused > 0);
    const rc = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: refuse, simId: SIM, maxWorldEntities: 10, onModelClose: () => {} });
    const server = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 0 }), now: () => 0, simId: SIM, maxWorldEntities: 10, onModelClose: () => {} });
    server.join(1, { sendReliable: (w) => rc.receive(w, 0), sendUnreliable: () => {}, unreliableQueued: () => false });
    rc.update(50, () => arenaSim.neutralInput);
    rc.update(100, () => arenaSim.neutralInput);
    assert.ok(rc.counters.unreliable_refused > 0);
  });
});
