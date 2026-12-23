import { ByteWriter } from '../src/core/bytes.ts';
import { PERFECT_LINK } from '../src/net/simulated.ts';
import { encodeEntity } from '../src/replication/snapshot.ts';
import { hashState } from '../src/lockstep/server.ts';
import { arenaSim } from './arena-lockstep.ts';
import { createLockstepMatch, createReplicationMatch, runLockstep, runReplication } from './harness.ts';

/**
 * Runs both real-time models over the full secure stack on a simulated network with one
 * badly connected player, and prints what each participant experienced.
 *   node examples/demo.ts
 */

const FAST = { latencyMs: 20, jitterMs: 5 };
const SLOW = { latencyMs: 200, jitterMs: 60, loss: 0.1 };
const pct = (v: number): string => `${(v * 100).toFixed(1)}%`;

console.log('\n== Deterministic lockstep (rollback), 30 Hz, 20 s: players 1-3 fast, player 4 ~400 ms RTT + 10% loss ==');
const ls = createLockstepMatch({ seed: 1, links: [FAST, FAST, FAST, SLOW], tickRate: 30 });
runLockstep(ls, 20_000);
console.table(
  ls.clients.map((lc, i) => {
    const net = ls.stack.clients[i]!.stats;
    const server = ls.server.playerStats(i + 1)!;
    return {
      player: i + 1,
      rttMs: Math.round(net.rttMs),
      loss: pct(net.loss),
      predictedTicks: lc.stats.predictionDepth,
      rollbacks: lc.stats.rollbacks,
      maxRollback: lc.stats.maxRollbackDepth,
      ownLateInputs: server.lateInputs,
      resyncs: lc.stats.resyncs,
    };
  }),
);
console.log(`server head tick ${ls.server.headTick} (expected ~${20 * 30}): the timeline never waited for player 4`);

const victim = ls.clients[1]!;
victim.corruptForTesting((s) => {
  s.players[2]!.x += 12345;
});
runLockstep(ls, 2000);
for (const a of ls.stack.addresses) ls.stack.net.setConditions(a, PERFECT_LINK);
runLockstep(ls, 2000);
const agree = ls.clients.every((lc) => hashState(arenaSim, lc.confirmedState!) === ls.serverHashes.get(lc.confirmedTick));
console.log(`injected corruption into player 2 → desyncs detected: ${ls.server.playerStats(2)!.desyncs}, resyncs: ${victim.stats.resyncs}, all peers agree now: ${agree}`);

console.log('\n== Authoritative replication, 60 Hz sim / 30 Hz snapshots, 10 s, 50 moving entities: clients 1-2 fast, client 3 slow ==');
const rep = createReplicationMatch({ seed: 2, links: [FAST, FAST, SLOW], game: { pickups: 50, movingPickups: true } });
runReplication(rep, 10_000);
console.table(
  rep.clients.map((rc, i) => {
    const s = rep.server.clientStats(i + 1)!;
    return {
      client: i + 1,
      rttMs: Math.round(rep.stack.clients[i]!.stats.rttMs),
      received: `${rc.stats.snapshotsReceived}/${s.snapshotsSent}`,
      avgBytes: Math.round(s.bytesSent / s.snapshotsSent),
      fullSnapshots: s.fullSnapshots,
      interpDelayTicks: rc.stats.interpolationDelayTicks.toFixed(1),
      inputsRepeated: s.inputsRepeated,
    };
  }),
);
const latest = rep.serverWorlds.get(rep.clients[0]!.latestTick)!;
const full = new ByteWriter();
for (const [id, e] of latest) encodeEntity(full, id, undefined, e);
console.log(`Every entity here moves every tick; a full (non-delta) world is ${full.length} B per snapshot versus the avgBytes above.\n`);
