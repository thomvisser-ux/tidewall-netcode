import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { PERFECT_LINK } from '../src/net/simulated.ts';
import { LagCompensation } from '../src/replication/lagcomp.ts';
import type { World } from '../src/replication/snapshot.ts';
import type { ArenaInput } from '../examples/arena-lockstep.ts';
import { createReplicationMatch, runReplication, type ReplicationMatch } from '../examples/harness.ts';
import {
  SERVER_WAITS_ON_SLOW,
  SPEC_DEGRADATION,
  fastClientDifferences,
  fastPacketLostAfter,
  firstDifference,
  runReplicationProjection,
  type PairedScenario,
  type ReplicationProjection,
} from './r2-projection.ts';

const FAST = { latencyMs: 15, jitterMs: 5 };
const IDLE = (): ArenaInput => ({ dx: 0, dy: 0, boost: false });

function assertWorldEqual(actual: World, expected: World, label: string): void {
  assert.equal(actual.size, expected.size, `${label}: entity count`);
  for (const [id, e] of expected) {
    const a = actual.get(id);
    assert.ok(a, `${label}: missing entity ${id}`);
    assert.equal(a.type, e.type, `${label}: type of ${id}`);
    assert.deepEqual([...a.fields], [...e.fields], `${label}: fields of ${id}`);
  }
}

function assertConverged(m: ReplicationMatch): void {
  m.clients.forEach((rc, i) => {
    const expected = m.serverWorlds.get(rc.latestTick);
    assert.ok(expected, `client ${i} has no snapshot`);
    assertWorldEqual(rc.latestWorld, expected, `client ${i} @${rc.latestTick}`);
  });
}

describe('state replication', () => {
  test('clients converge exactly; a slow lossy client costs the others nothing', () => {
    const slow = { latencyMs: 150, jitterMs: 50, loss: 0.15, duplicate: 0.02 };
    const m = createReplicationMatch({ seed: 11, links: [FAST, FAST, slow], game: { pickups: 20, movingPickups: true } });
    runReplication(m, 10_000);

    for (const id of [1, 2]) {
      const sent = m.server.clientStats(id)!.snapshotsSent;
      const received = m.clients[id - 1]!.stats.snapshotsReceived;
      assert.ok(received >= sent * 0.97, `fast client ${id} received ${received}/${sent}`);
      assert.ok(m.clients[id - 1]!.stats.interpolationDelayTicks <= 4, 'fast client interpolation delay inflated');
    }
    assert.ok(m.server.currentTick >= 10 * 60 - 2, 'server tick loop stalled');

    for (const address of m.stack.addresses) m.stack.net.setConditions(address, PERFECT_LINK);
    runReplication(m, 1500, IDLE);
    assertConverged(m);
    m.clients.forEach((rc, i) => {
      assert.deepEqual([...rc.predicted!], [...rc.latestWorld.get(i + 1)!.fields], `client ${i} prediction disagrees with server`);
    });
  });

  test('recovers from a total outage without any reliable resend', () => {
    const m = createReplicationMatch({ seed: 12, links: [FAST, FAST], game: { pickups: 10, movingPickups: true } });
    runReplication(m, 2000);
    const fullBefore = m.server.clientStats(2)!.fullSnapshots;
    m.stack.net.setConditions(m.stack.addresses[1]!, { loss: 1 });
    runReplication(m, 3000);
    m.stack.net.setConditions(m.stack.addresses[1]!, { loss: 0 });
    runReplication(m, 1500, IDLE);
    assert.ok(m.server.clientStats(2)!.fullSnapshots > fullBefore, 'expected a full-snapshot fallback');
    assertConverged(m);
  });

  test('respects the per-client byte budget and still delivers every entity', () => {
    const m = createReplicationMatch({ seed: 13, links: [FAST], game: { pickups: 600 }, maxSnapshotBytes: 900 });
    runReplication(m, 3000, IDLE);
    const stats = m.server.clientStats(1)!;
    assert.ok(stats.largestSnapshotBytes <= 900, `snapshot of ${stats.largestSnapshotBytes} bytes`);
    assert.ok(stats.entitiesDeferred > 0, 'budget never engaged');
    assertConverged(m);
  });

  test('interest management withholds distant entities', () => {
    const m = createReplicationMatch({ seed: 14, links: [FAST], game: { pickups: 200, interestRadiusMm: 20_000 } });
    runReplication(m, 1000, IDLE);
    const world = m.clients[0]!.latestWorld;
    assert.ok(world.size > 1 && world.size < 201, `saw ${world.size} entities`);
    for (const e of world.values()) {
      assert.ok(Math.abs(e.fields[0]! - 50_000) <= 20_000 && Math.abs(e.fields[1]! - 50_000) <= 20_000);
    }
  });
});

/**
 * SPEC §5 R2 in exact paired form (the M2 prep port of the first test above): two runs share
 * the seed, the roster and the inputs, and at t₁ client 2 degrades in one of them. Every fast
 * client's R2 projection (test/r2-projection.ts) must be identical between the runs. The test
 * above stays: it bounds absolute behaviour (delivery ratio, interpolation delay, no stall,
 * exact convergence after healing), which an exact comparison against a baseline does not.
 */
describe('replication R2, paired runs (SPEC §5)', () => {
  const PAIRED: PairedScenario & { game: { pickups: number; movingPickups: boolean } } = {
    seed: 11,
    links: [FAST, FAST, FAST],
    degraded: 2,
    degradeAtMs: 2000,
    degradeTo: SPEC_DEGRADATION,
    durationMs: 8000,
    game: { pickups: 20, movingPickups: true },
  };
  let baseline: ReplicationProjection[] | undefined;
  const clean = (): ReplicationProjection[] => (baseline ??= runReplicationProjection(PAIRED, false));

  function assertIsolated(degraded: ReplicationProjection[]): void {
    const base = clean();
    for (const p of base.filter((_, i) => i !== PAIRED.degraded)) {
      assert.ok(p.processed.length > 300 && p.samples.length > 1000, 'the projection is too thin to compare');
      for (const list of Object.values(p.packets)) assert.ok(list.length > 200, 'too few packets to compare');
    }
    // The degradation must have happened: the slow client's own projection changes.
    assert.notEqual(firstDifference(base[PAIRED.degraded], degraded[PAIRED.degraded]), undefined, 'the degraded client was not degraded');
    assert.deepEqual(fastClientDifferences(base, degraded, PAIRED.degraded), [undefined, undefined]);
  }

  test('a client degrading to 250 ms one-way and 10% loss leaves every fast projection exactly unchanged', () => {
    assertIsolated(runReplicationProjection(PAIRED, true));
  });

  test('the same with jitter and duplication on the degraded link', () => {
    assertIsolated(runReplicationProjection({ ...PAIRED, degradeTo: { latencyMs: 250, jitterMs: 50, loss: 0.1, duplicate: 0.02 } }, true));
  });

  test('control: with one shared random stream, the fast projections diverge', () => {
    const shared = { ...PAIRED, streams: 'shared' as const };
    const diffs = fastClientDifferences(runReplicationProjection(shared, false), runReplicationProjection(shared, true), PAIRED.degraded);
    assert.ok(diffs.some((d) => d !== undefined), 'a shared stream must couple the links');
  });

  test('control: a server that waits on the slow client fails the comparison', () => {
    const diffs = fastClientDifferences(clean(), runReplicationProjection(PAIRED, true, SERVER_WAITS_ON_SLOW), PAIRED.degraded);
    assert.ok(diffs.every((d) => d !== undefined), `every fast client must see the wait: ${diffs.join('; ')}`);
  });

  test("control: one lost packet on a fast client's link fails the comparison", () => {
    const diffs = fastClientDifferences(clean(), runReplicationProjection(PAIRED, true, fastPacketLostAfter(3000)), PAIRED.degraded);
    assert.notEqual(diffs[0], undefined, 'client 0 lost a packet');
  });
});

describe('lag compensation', () => {
  test('rewinds to the view tick but never further than the limit', () => {
    const lc = new LagCompensation<number>(64, 12);
    for (let t = 0; t <= 100; t++) lc.record(t, t * 10);
    assert.deepEqual(lc.resolve(100, 95.5), { tick: 95.5, from: 950, to: 960, alpha: 0.5 });
    assert.equal(lc.resolve(100, 10)!.tick, 88, 'rewind must be clamped');
    assert.equal(lc.resolve(100, 150)!.tick, 100, 'cannot claim a future view');
  });

  test('a view at the current tick, not yet recorded, reads the newest state (M2WP5-LAGCOMP-CLAMP)', () => {
    // A game applies inputs before it steps, so tick 100 is not recorded when its inputs resolve.
    const lc = new LagCompensation<number>(64, 12);
    for (let t = 0; t <= 99; t++) lc.record(t, t * 10);
    assert.deepEqual(lc.resolve(100, 100), { tick: 99, from: 990, to: 990, alpha: 0 });
    assert.deepEqual(lc.resolve(100, 150), { tick: 99, from: 990, to: 990, alpha: 0 }, 'a future claim clamps to it');
    assert.deepEqual(lc.resolve(100, 99.5), { tick: 99.5, from: 990, to: 990, alpha: 0.5 }, 'continuous below it');
    lc.record(100, 1000);
    assert.deepEqual(lc.resolve(100, 100), { tick: 100, from: 1000, to: 1000, alpha: 0 }, 'recorded: the control');
    // Below the top a tick the history lacks is a gap, even with a newer state to hand.
    const gap = new LagCompensation<number>(64, 12);
    gap.record(99, 990);
    assert.equal(gap.resolve(100, 95), undefined);
    // No history at all, the first tick: no rewind, which is not an error.
    assert.equal(new LagCompensation<number>(64, 12).resolve(0, 0), undefined);
  });
});
