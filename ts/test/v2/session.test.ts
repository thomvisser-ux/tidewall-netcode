import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ProtocolError } from '../../src/core/bytes.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { NetClientV2 } from '../../src/net/client-v2.ts';
import type { CloseReasonV2 } from '../../src/net/conn-v2.ts';
import type { Admission } from '../../src/net/policy-v2.ts';
import { NetServerV2 } from '../../src/net/server-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { TEST_PROTOCOL_ID_V2, parseSocketAddress } from '../../src/net/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { SeededTestEntropy } from '../../src/security/test-seam.ts';
import { issueEntryWith, type ClientTokenV2, type IssuerEpochKey } from '../../src/security/token-v2.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';

/**
 * The stack end to end under v2: tokens, the handshake, the v2 connection, the v2 model messages,
 * on a lossy SimNetwork. A model's refusal closes `protocol_violation` (`model`), and its own close
 * the connection, as C7v2 and C13 say.
 */

const SERVER = '10.0.0.1:5000';
const SIM = new Uint8Array(32).fill(5);
const ALLOCATION = new Uint8Array(16).fill(6);
const set = [parseSocketAddress(SERVER)];
const admission = (maxServerToClient: number): Admission => ({
  atRequest: () => ({ admit: true }),
  atResponse: () => 'admit',
  connectionConfig: () => ({ maxServerToClient, tickRate: 60 }),
});

function tokenFor(epoch: IssuerEpochKey, player: number, nowMs: number): ClientTokenV2 {
  const { expiresAt, entry } = issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch, suite: 1, addrSet: set, allocationId: ALLOCATION, playerId: new Uint8Array(32).fill(player), simId: SIM, nowMs, ttlSeconds: 20 }, () => ({ nonce: new Uint8Array(12).fill(player), kTok: new Uint8Array(32).fill(player + 100) }));
  return { protocolId: TEST_PROTOCOL_ID_V2, expiresAt, entries: [entry] };
}

describe('sessions over the v2 connection', () => {
  test('lockstep, two clients at 5% loss: both follow the head with equal hashes and no close', () => {
    const net = new SimNetwork(11);
    const epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 };
    const server = new NetServerV2({ socket: net.createSocket(SERVER, { latencyMs: 15, loss: 0.05 }), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 1, key: epoch.key }], admission: admission(65_536), now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: new SeededTestEntropy(1), policyEntropy: new SeededTestEntropy(2), flushIntervalMs: 16 });
    const model = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 3, hashInterval: 30, now: () => net.now, simId: SIM, onModelClose: (id, close) => server.disconnect(id, close), onFloor: (id) => server.onFloor(id) });
    const closes: string[] = [];
    server.onConnect = (conn) => assert.notEqual(model.join(conn, server.link(conn)), null);
    server.onClose = (conn, why) => {
      closes.push(`s${conn}:${why.reason}`);
      model.leave(conn);
    };
    server.onMessage = (conn, payload) => {
      try {
        model.receive(conn, payload);
      } catch (e) {
        if (e instanceof ProtocolError) server.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
        else throw e;
      }
    };
    const clients = [0, 1].map((i) => {
      const net1 = new NetClientV2({ socket: net.createSocket(`10.0.1.${i + 1}:4000`), token: tokenFor(epoch, i + 1, 1_000_000), serverAddress: SERVER, now: () => net.now, protocolEntropy: new SeededTestEntropy(10 + i), maxServerToClient: 65_536, flushIntervalMs: 16 });
      const ls = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: net1, linkStats: () => ({ rttMs: net1.stats?.rttMs ?? 0, rttVarMs: net1.stats?.rttVarMs ?? 0 }), simId: SIM, onModelClose: (c) => net1.disconnect(c) });
      net1.onMessage = (p) => ls.receive(p, net.now);
      net1.onClose = (why: CloseReasonV2) => closes.push(`c${i}:${why.reason}`);
      net1.connect();
      return { net1, ls, i };
    });
    while (net.now < 20_000) {
      server.update(net.now);
      model.update(net.now);
      for (const c of clients) {
        c.net1.update(net.now);
        if (c.net1.state === 'connected') c.ls.update(net.now, () => botInput(c.ls.slot, c.ls.localTick + 1));
      }
      net.advance(4);
    }
    assert.deepEqual(closes, []);
    assert.ok(model.headTick > 1100, String(model.headTick));
    for (const c of clients) {
      assert.ok(model.headTick - c.ls.confirmedTick < 60, `client ${c.i} at ${c.ls.confirmedTick}, head ${model.headTick}`);
      assert.equal(c.net1.stats!.breaker!.trips, 0);
    }
    // Each client reports a hash every 30 ticks; the server compares them with its own.
    assert.equal(model.playerStats(1)!.desyncs + model.playerStats(2)!.desyncs, 0);
    assert.equal(server.counters.forged, 0);
  });

  test('replication, 5% loss: a client tracks the world through deltas with no close, and its views stay steady', () => {
    const net = new SimNetwork(12);
    const epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 };
    const server = new NetServerV2({ socket: net.createSocket(SERVER, { latencyMs: 15, loss: 0.05 }), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 1, key: epoch.key }], admission: admission(4096), now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: new SeededTestEntropy(1), policyEntropy: new SeededTestEntropy(2), flushIntervalMs: 16 });
    const model = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 8 }), now: () => net.now, simId: SIM, maxWorldEntities: 100, onModelClose: (id, close) => server.disconnect(id, close), linkStats: (id) => ({ rttMs: server.stats(id)?.rttMs ?? 0, rttVarMs: server.stats(id)?.rttVarMs ?? 0 }) });
    const closes: string[] = [];
    server.onConnect = (conn) => model.join(conn, server.link(conn));
    server.onClose = (conn, why) => {
      closes.push(`s${conn}:${why.reason}`);
      model.leave(conn);
    };
    server.onMessage = (conn, payload) => {
      try {
        model.receive(conn, payload);
      } catch (e) {
        if (e instanceof ProtocolError) server.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
        else throw e;
      }
    };
    const n = new NetClientV2({ socket: net.createSocket('10.0.1.1:4000'), token: tokenFor(epoch, 1, 1_000_000), serverAddress: SERVER, now: () => net.now, protocolEntropy: new SeededTestEntropy(10), maxServerToClient: 4096, flushIntervalMs: 16 });
    const rc = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: n, simId: SIM, maxWorldEntities: 100, onModelClose: (c) => n.disconnect(c) });
    n.onMessage = (p) => rc.receive(p, net.now);
    n.onClose = (why) => closes.push(`c:${why.reason}`);
    n.connect();
    while (net.now < 15_000) {
      server.update(net.now);
      model.update(net.now);
      n.update(net.now);
      if (n.state === 'connected') {
        rc.render(net.now);
        rc.update(net.now, () => botInput(0, 1));
      }
      net.advance(4);
    }
    assert.deepEqual(closes, []);
    assert.ok(model.currentTick > 800);
    assert.ok(rc.latestTick > model.currentTick - 60, `${rc.latestTick} against ${model.currentTick}`);
    assert.equal(rc.latestWorld.size, 9);
    assert.equal(model.counters.view_unsteady, 0);
    assert.ok(model.clientStats(1)!.snapshotsSent > 300);
  });
});
