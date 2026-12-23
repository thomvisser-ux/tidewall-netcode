import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { ArenaInput } from '../examples/arena-lockstep.ts';
import type { AuthoritativeGame, InputContext } from '../src/replication/server.ts';
import { createLockstepMatch, createReplicationMatch, runLockstep, runReplication } from '../examples/harness.ts';

/**
 * The models' R2 observer hooks (onInputCommitted, onInputProcessed) report a tick only after it
 * has fully happened. A hook must not throw, and a server whose hook threw is to be discarded;
 * these tests pin the narrower property that the throw cannot tear the tick it reports: no input
 * is reported twice, none is reported without being applied, no stat is counted twice and no
 * step is skipped (review S1/C1). The first two tests throw on the last report of a tick, so no
 * report is cut off and the counts are exact. The last two throw on the first report of a tick,
 * which cuts off that tick's later reports; a twin run whose hook never throws names them, since
 * both runs are identical up to the throw.
 */

const FAST = { latencyMs: 15, jitterMs: 5 };

describe('observer hooks that throw', () => {
  test('lockstep: a throwing onInputCommitted neither repeats a commit nor double-counts its stats', () => {
    const reports: [number, number, number][] = [];
    let throws = 0;
    const m = createLockstepMatch({
      seed: 7,
      links: [FAST, FAST],
      tickRate: 30,
      onInputCommitted: (clientId, inputTick, commitTick) => {
        reports.push([clientId, inputTick, commitTick]);
        // Client 2's on-time input is the last report of its tick: slots go in order, and a
        // player's taken inputs in tick order, so the on-time one comes last.
        if (throws === 0 && clientId === 2 && inputTick === commitTick && commitTick > 60) {
          throws++;
          throw new Error('observer fault');
        }
      },
    });
    let caught = 0;
    for (let i = 0; i < 600; i++) {
      try {
        runLockstep(m, 5, 5);
      } catch (e) {
        assert.equal((e as Error).message, 'observer fault');
        caught++;
      }
    }
    assert.equal(caught, 1, 'the hook threw exactly once and the exception reached the caller');

    const keys = reports.map(([c, i]) => `${c}:${i}`);
    assert.equal(new Set(keys).size, keys.length, 'an input was reported committed twice');
    for (const clientId of [1, 2]) {
      const mine = reports.filter(([c]) => c === clientId);
      const stats = m.server.playerStats(clientId)!;
      assert.equal(stats.lateInputs, mine.filter(([, i, t]) => t > i).length, `client ${clientId}: lateInputs`);
    }
    for (let t = 0; t <= m.server.headTick; t++) assert.ok(m.serverHashes.has(t), `tick ${t} was never stepped`);
  });

  test('replication: a throwing onInputProcessed neither loses an applied input nor skips a step', () => {
    const reports: [number, number, number][] = [];
    let throws = 0;
    const m = createReplicationMatch({
      seed: 11,
      links: [FAST, FAST],
      game: { pickups: 5 },
      onInputProcessed: (clientId, seq, tick) => {
        reports.push([clientId, seq, tick]);
        // Client 2 is the last client in the tick, so its report is the tick's last.
        if (throws === 0 && clientId === 2 && tick > 60) {
          throws++;
          throw new Error('observer fault');
        }
      },
    });
    const fresh: [number, number][] = [];
    const stepped = new Map<number, number>();
    // Through the server's view of the game, whose applyInput receives the context.
    const game: AuthoritativeGame<ArenaInput> = m.game;
    const applyInput = game.applyInput.bind(game);
    game.applyInput = (clientId: number, input: ArenaInput, ctx: InputContext) => {
      if (!ctx.repeated) fresh.push([clientId, ctx.tick]);
      applyInput(clientId, input, ctx);
    };
    const step = m.game.step.bind(m.game);
    m.game.step = (tick) => {
      stepped.set(tick, (stepped.get(tick) ?? 0) + 1);
      step(tick);
    };
    let caught = 0;
    for (let i = 0; i < 500; i++) {
      try {
        runReplication(m, 4, () => ({ dx: 1, dy: 0, boost: false }), 4);
      } catch (e) {
        assert.equal((e as Error).message, 'observer fault');
        caught++;
      }
    }
    assert.equal(caught, 1, 'the hook threw exactly once and the exception reached the caller');

    const keys = reports.map(([c, s]) => `${c}:${s}`);
    assert.equal(new Set(keys).size, keys.length, 'an input was reported processed twice');
    assert.deepEqual(
      reports.map(([c, , t]) => `${c}@${t}`),
      fresh.map(([c, t]) => `${c}@${t}`),
      'every reported input, and only those, was applied fresh at its reported tick',
    );
    for (let t = 0; t <= m.server.currentTick; t++) assert.equal(stepped.get(t), 1, `tick ${t} stepped ${stepped.get(t) ?? 0} times`);
  });

  type Report = [number, number, number];
  const key = ([c, x]: Report): string => `${c}:${x}`;

  /** Runs 600 steps; with `throwAfter`, the hook throws once, on the first report of the first tick after it. */
  function lockstepRun(throwAfter: number | undefined) {
    const reports: Report[] = [];
    let throwTick = -1;
    const m = createLockstepMatch({
      seed: 7,
      links: [FAST, FAST],
      tickRate: 30,
      onInputCommitted: (clientId, inputTick, commitTick) => {
        reports.push([clientId, inputTick, commitTick]);
        if (throwAfter !== undefined && throwTick < 0 && commitTick > throwAfter) {
          throwTick = commitTick;
          throw new Error('observer fault');
        }
      },
    });
    let caught = 0;
    for (let i = 0; i < 600; i++) {
      try {
        runLockstep(m, 5, 5);
      } catch (e) {
        assert.equal((e as Error).message, 'observer fault');
        caught++;
      }
    }
    return { m, reports, throwTick, caught };
  }

  test("lockstep: a hook throwing on a tick's first report cuts off only that tick's later reports", () => {
    const run = lockstepRun(60);
    const twin = lockstepRun(undefined);
    assert.equal(run.caught, 1);
    const { throwTick } = run;
    const twinAt = twin.reports.filter(([, , t]) => t === throwTick);
    assert.ok(twinAt.length >= 2, 'the throwing tick must have a report to cut off');
    assert.deepEqual(
      run.reports.filter(([, , t]) => t <= throwTick),
      twin.reports.filter(([, , t]) => t < throwTick).concat([twinAt[0]!]),
      'up to the throw, the runs report the same commits',
    );
    for (let t = 0; t <= throwTick; t++) assert.equal(run.m.serverHashes.get(t), twin.m.serverHashes.get(t), `tick ${t} state`);

    const all = run.reports.concat(twinAt.slice(1));
    const keys = all.map(key);
    assert.equal(new Set(keys).size, keys.length, 'an input was committed twice');
    for (const clientId of [1, 2]) {
      const late = all.filter(([c, i, t]) => c === clientId && t > i).length;
      assert.equal(run.m.server.playerStats(clientId)!.lateInputs, late, `client ${clientId}: lateInputs`);
    }
    for (let t = 0; t <= run.m.server.headTick; t++) assert.ok(run.m.serverHashes.has(t), `tick ${t} was never stepped`);
  });

  function replicationRun(throwAfter: number | undefined) {
    const reports: Report[] = [];
    let throwTick = -1;
    const m = createReplicationMatch({
      seed: 11,
      links: [FAST, FAST],
      game: { pickups: 5 },
      onInputProcessed: (clientId, seq, tick) => {
        reports.push([clientId, seq, tick]);
        if (throwAfter !== undefined && throwTick < 0 && tick > throwAfter) {
          throwTick = tick;
          throw new Error('observer fault');
        }
      },
    });
    const fresh: [number, number][] = [];
    const stepped = new Map<number, number>();
    const game: AuthoritativeGame<ArenaInput> = m.game;
    const applyInput = game.applyInput.bind(game);
    game.applyInput = (clientId: number, input: ArenaInput, ctx: InputContext) => {
      if (!ctx.repeated) fresh.push([clientId, ctx.tick]);
      applyInput(clientId, input, ctx);
    };
    const step = m.game.step.bind(m.game);
    m.game.step = (tick) => {
      stepped.set(tick, (stepped.get(tick) ?? 0) + 1);
      step(tick);
    };
    let caught = 0;
    for (let i = 0; i < 500; i++) {
      try {
        runReplication(m, 4, () => ({ dx: 1, dy: 0, boost: false }), 4);
      } catch (e) {
        assert.equal((e as Error).message, 'observer fault');
        caught++;
      }
    }
    return { m, reports, throwTick, caught, fresh, stepped };
  }

  test("replication: a hook throwing on a tick's first report cuts off only that tick's later reports", () => {
    const run = replicationRun(60);
    const twin = replicationRun(undefined);
    assert.equal(run.caught, 1);
    const { throwTick } = run;
    const twinAt = twin.reports.filter(([, , t]) => t === throwTick);
    assert.ok(twinAt.length >= 2, 'the throwing tick must have a report to cut off');
    assert.deepEqual(
      run.reports.filter(([, , t]) => t <= throwTick),
      twin.reports.filter(([, , t]) => t < throwTick).concat([twinAt[0]!]),
      'up to the throw, the runs report the same inputs',
    );

    const all = run.reports.concat(twinAt.slice(1)).sort((a, b) => a[2] - b[2] || a[0] - b[0]);
    const keys = all.map(key);
    assert.equal(new Set(keys).size, keys.length, 'an input was processed twice');
    assert.deepEqual(
      all.map(([c, , t]) => `${c}@${t}`),
      run.fresh.map(([c, t]) => `${c}@${t}`),
      'every applied input, and only those, was reported or cut off at its tick',
    );
    for (let t = 0; t <= run.m.server.currentTick; t++) assert.equal(run.stepped.get(t), 1, `tick ${t} stepped ${run.stepped.get(t) ?? 0} times`);
  });
});
