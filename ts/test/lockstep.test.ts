import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import { encodeRow } from '../src/core/runs.ts';
import { LockstepClient } from '../src/lockstep/client.ts';
import { LockstepMsg, StateReason } from '../src/lockstep/messages.ts';
import { hashState } from '../src/lockstep/server.ts';
import { PERFECT_LINK } from '../src/net/simulated.ts';
import { ArenaInputCountError, arenaSim } from '../examples/arena-lockstep.ts';
import { addLockstepClient, createLockstepMatch, runLockstep, type LockstepMatch } from '../examples/harness.ts';
import {
  SERVER_WAITS_ON_SLOW,
  SPEC_DEGRADATION,
  fastClientDifferences,
  fastPacketLostAfter,
  firstDifference,
  runLockstepProjection,
  type LockstepProjection,
  type PairedScenario,
} from './r2-projection.ts';

const FAST = { latencyMs: 15, jitterMs: 5 };
const TICK_RATE = 30;

function healAll(m: LockstepMatch): void {
  for (const address of m.stack.addresses) m.stack.net.setConditions(address, PERFECT_LINK);
}

function assertConverged(m: LockstepMatch): void {
  m.clients.forEach((lc, i) => {
    assert.ok(lc.isStarted, `client ${i} never started`);
    assert.ok(m.server.headTick - lc.confirmedTick < 10, `client ${i} is ${m.server.headTick - lc.confirmedTick} ticks behind`);
    assert.equal(hashState(arenaSim, lc.confirmedState!), m.serverHashes.get(lc.confirmedTick), `client ${i} diverged at tick ${lc.confirmedTick}`);
  });
}

describe('lockstep', () => {
  test('a high-latency, lossy player neither slows nor desyncs the others', () => {
    const slow = { latencyMs: 180, jitterMs: 60, loss: 0.1, duplicate: 0.02 };
    const m = createLockstepMatch({ seed: 7, links: [FAST, FAST, FAST, slow], tickRate: TICK_RATE });
    runLockstep(m, 20_000);

    assert.ok(m.server.headTick >= 20 * TICK_RATE - 3, `server stalled at ${m.server.headTick}`);
    for (const id of [1, 2, 3]) {
      const s = m.server.playerStats(id)!;
      assert.ok(s.lateInputs <= 2, `fast player ${id} had ${s.lateInputs} late inputs`);
    }
    for (let i = 0; i < 3; i++) {
      assert.ok(m.clients[i]!.stats.predictionDepth <= 6, `fast client ${i} predicting ${m.clients[i]!.stats.predictionDepth} ticks`);
    }
    const slowClient = m.clients[3]!;
    assert.ok(slowClient.stats.predictionDepth > m.clients[0]!.stats.predictionDepth, 'slow client should carry its own latency');

    healAll(m);
    runLockstep(m, 3000);
    assertConverged(m);
    for (const lc of m.clients) assert.equal(lc.stats.resyncs, 0, 'no desync expected from latency alone');
  });

  test('extreme latency and 30% loss on one player still leaves the others untouched', () => {
    const terrible = { latencyMs: 600, jitterMs: 200, loss: 0.3 };
    const m = createLockstepMatch({ seed: 8, links: [FAST, FAST, terrible], tickRate: TICK_RATE });
    runLockstep(m, 15_000);
    assert.ok(m.server.headTick >= 15 * TICK_RATE - 3);
    for (const id of [1, 2]) assert.ok(m.server.playerStats(id)!.lateInputs <= 2);
    healAll(m);
    runLockstep(m, 4000);
    assertConverged(m);
  });

  test('a corrupted client is detected by hash and healed from authoritative state', () => {
    const m = createLockstepMatch({ seed: 3, links: [FAST, FAST], tickRate: TICK_RATE });
    runLockstep(m, 3000);
    const victim = m.clients[1]!;
    victim.corruptForTesting((s) => {
      s.players[0]!.score += 100;
    });
    runLockstep(m, 2000);
    assert.ok(m.server.playerStats(2)!.desyncs >= 1, 'desync not detected');
    assert.ok(victim.stats.resyncs >= 1, 'victim not resynced');
    assert.equal(m.clients[0]!.stats.resyncs, 0, 'healthy client disturbed');
    assertConverged(m);
  });

  test('late joiners receive state and converge', () => {
    const m = createLockstepMatch({ seed: 5, links: [FAST], playerCount: 3, tickRate: TICK_RATE });
    runLockstep(m, 5000);
    addLockstepClient(m, { latencyMs: 60, jitterMs: 20 });
    runLockstep(m, 3000);
    assertConverged(m);
  });
});

/**
 * SPEC §5 R2 in exact paired form (the M2 prep port of the first test above): two runs share
 * the seed, the roster and the inputs, and at t₁ client 3 degrades in one of them. Every fast
 * client's R2 projection (test/r2-projection.ts) must be identical between the runs. The tests
 * above stay: they bound absolute behaviour (no stall, few late inputs, shallow prediction,
 * convergence after healing), which an exact comparison against a baseline does not.
 */
describe('lockstep R2, paired runs (SPEC §5)', () => {
  const PAIRED: PairedScenario = {
    seed: 7,
    links: [FAST, FAST, FAST, FAST],
    degraded: 3,
    degradeAtMs: 2000,
    degradeTo: SPEC_DEGRADATION,
    durationMs: 6000,
  };
  let baseline: LockstepProjection[] | undefined;
  const clean = (): LockstepProjection[] => (baseline ??= runLockstepProjection(PAIRED, false));

  function assertIsolated(degraded: LockstepProjection[]): void {
    const base = clean();
    for (const p of base.filter((_, i) => i !== PAIRED.degraded)) {
      assert.ok(p.commits.length > 150 && p.samples.length > 1000, 'the projection is too thin to compare');
      for (const list of Object.values(p.packets)) assert.ok(list.length > 150, 'too few packets to compare');
    }
    // The degradation must have happened: the slow client's own projection changes.
    assert.notEqual(firstDifference(base[PAIRED.degraded], degraded[PAIRED.degraded]), undefined, 'the degraded client was not degraded');
    assert.deepEqual(fastClientDifferences(base, degraded, PAIRED.degraded), [undefined, undefined, undefined]);
  }

  test('a client degrading to 250 ms one-way and 10% loss leaves every fast projection exactly unchanged', () => {
    assertIsolated(runLockstepProjection(PAIRED, true));
  });

  test('the same with jitter and duplication on the degraded link', () => {
    assertIsolated(runLockstepProjection({ ...PAIRED, degradeTo: { latencyMs: 250, jitterMs: 60, loss: 0.1, duplicate: 0.02 } }, true));
  });

  test('the same at the second test above: 600 ms one-way, 200 ms jitter and 30% loss', () => {
    assertIsolated(runLockstepProjection({ ...PAIRED, degradeTo: { latencyMs: 600, jitterMs: 200, loss: 0.3, duplicate: 0 } }, true));
  });

  test('control: with one shared random stream, the fast projections diverge', () => {
    const shared: PairedScenario = { ...PAIRED, streams: 'shared' };
    const diffs = fastClientDifferences(runLockstepProjection(shared, false), runLockstepProjection(shared, true), PAIRED.degraded);
    assert.ok(diffs.some((d) => d !== undefined), 'a shared stream must couple the links');
  });

  test('control: a server that waits on the slow client fails the comparison', () => {
    const diffs = fastClientDifferences(clean(), runLockstepProjection(PAIRED, true, SERVER_WAITS_ON_SLOW), PAIRED.degraded);
    assert.ok(diffs.every((d) => d !== undefined), `every fast client must see the wait: ${diffs.join('; ')}`);
  });

  test("control: one lost packet on a fast client's link fails the comparison", () => {
    const diffs = fastClientDifferences(clean(), runLockstepProjection(PAIRED, true, fastPacketLostAfter(3000)), PAIRED.degraded);
    assert.notEqual(diffs[0], undefined, 'client 0 lost a packet');
  });
});

describe('lockstep State decoding (PROTOCOL §Primitive encodings)', () => {
  /** A State for one player at tick −1, whose `state` field carries `extra` after the arena state. */
  function stateMessage(extra: Uint8Array): Uint8Array {
    const state = new ByteWriter(256);
    arenaSim.serialize(arenaSim.create(7, 1), state);
    const w = new ByteWriter(512).u8(LockstepMsg.State).u8(StateReason.Start).varU(0).varU(1).varU(30).varU(15).varU(0);
    encodeRow(arenaSim.input, w, [arenaSim.neutralInput], undefined);
    const field = new ByteWriter(256).bytes(state.finish()).bytes(extra);
    return w.varBytes(field.finish()).finish();
  }
  const client = (): LockstepClient<unknown, unknown> =>
    new LockstepClient({ sim: arenaSim, link: { sendReliable() {}, sendUnreliable() {} }, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }) }) as LockstepClient<unknown, unknown>;

  test('a State whose state field holds exactly the sim state is accepted', () => {
    const c = client();
    c.receive(stateMessage(new Uint8Array(0)), 0);
    assert.ok(c.isStarted);
  });

  test('a State whose state field has a trailing byte after the sim state is rejected', () => {
    const c = client();
    assert.throws(() => c.receive(stateMessage(Uint8Array.of(0)), 0), ProtocolError);
    assert.ok(!c.isStarted, 'a rejected State changes nothing');
  });
});

/**
 * A State whose sim state holds a player count other than its `playerCount` (M2-WP2). The
 * client cannot see the mismatch at the State: the generic client does not know the sim's
 * player count. The first confirmed step then hands the arena `playerCount` inputs for a state
 * of another size, which the arena refuses with a typed ArenaInputCountError, as the Rust
 * port's step refuses it with SimError::InputCount. Before the fix the step read an input past
 * the row's end and threw a TypeError (more players than inputs), or silently ignored the extra
 * inputs (fewer).
 */
describe('lockstep State with a sim state of another player count', () => {
  function stateMessage(simPlayers: number, playerCount: number): Uint8Array {
    const state = new ByteWriter(256);
    arenaSim.serialize(arenaSim.create(7, simPlayers), state);
    const w = new ByteWriter(512).u8(LockstepMsg.State).u8(StateReason.Start).varU(0).varU(playerCount).varU(30).varU(15).varU(0);
    encodeRow(arenaSim.input, w, new Array(playerCount).fill(arenaSim.neutralInput), undefined);
    return w.varBytes(state.finish()).finish();
  }
  /** A Confirm of tick 0, head 0, one row of `playerCount` neutral inputs. */
  function confirmMessage(playerCount: number): Uint8Array {
    const w = new ByteWriter(64).u8(LockstepMsg.Confirm).varU(0).varU(1).varU(0).varU(1);
    encodeRow(arenaSim.input, w, new Array(playerCount).fill(arenaSim.neutralInput), undefined);
    return w.finish();
  }
  const client = (): LockstepClient<unknown, unknown> =>
    new LockstepClient({ sim: arenaSim, link: { sendReliable() {}, sendUnreliable() {} }, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }) }) as LockstepClient<unknown, unknown>;

  for (const [simPlayers, playerCount] of [
    [2, 1],
    [1, 2],
  ] as const) {
    test(`a sim state of ${simPlayers} under playerCount ${playerCount} is refused at the first step with a typed error`, () => {
      const c = client();
      c.receive(stateMessage(simPlayers, playerCount), 0);
      assert.ok(c.isStarted);
      assert.throws(() => c.receive(confirmMessage(playerCount), 1), ArenaInputCountError);
    });
  }

  test('control: a matching sim state steps', () => {
    const c = client();
    c.receive(stateMessage(2, 2), 0);
    c.receive(confirmMessage(2), 1);
    assert.equal(c.confirmedTick, 0);
  });
});
