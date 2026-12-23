import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationMsg } from '../../src/replication/snapshot.ts';
import { encodeWelcomeV2 } from '../../src/replication/wire-v2.ts';
import { arenaInputCodec, type ArenaInput } from '../../examples/arena-lockstep.ts';
import { arenaSchema } from '../../examples/arena-replicated.ts';
import type { MessageLink } from '../../src/core/types.ts';

/**
 * M2-WP16 Done (9), X4: a Welcome carrying a foreign simId closes the client `incompatible` before it
 * applies any snapshot or steps any prediction. The control is the same run with the client's own
 * simId, so a harness that never delivered or stepped anything cannot pass.
 */
const OWN = new Uint8Array(32).fill(7);
const NEUTRAL: ArenaInput = { dx: 0, dy: 0, boost: false } as ArenaInput;

function run(welcomeSim: Uint8Array): { closes: string[]; latest: number; predicted: number; sampled: number; sent: number } {
  let predicted = 0;
  let sampled = 0;
  let sent = 0;
  const closes: string[] = [];
  const link: MessageLink = {
    sendReliable: () => {},
    sendUnreliable: () => {
      sent++;
    },
  } as unknown as MessageLink;
  const c = new ReplicationClientV2<ArenaInput, number>({
    schema: arenaSchema,
    input: arenaInputCodec,
    link,
    simId: OWN,
    maxWorldEntities: 100,
    onModelClose: (x) => closes.push(x.reason),
    predictor: {
      fromWorld: () => 0,
      apply: () => {
        predicted++;
      },
    },
  });
  c.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: 0, simId: welcomeSim, maxWorldEntities: 100 }), 0);
  // A full Snapshot of tick 2: one new avatar, id 1, all zero.
  c.receive(new Uint8Array([ReplicationMsg.Snapshot, 2, 0, 0, 0, 1, 1, 1, 1]), 1);
  for (const now of [0, 17, 34, 51]) {
    c.update(now, () => {
      sampled++;
      return NEUTRAL;
    });
  }
  return { closes, latest: c.latestTick, predicted, sampled, sent };
}

describe('a foreign simId on Welcome (M2-WP16 Done 9, X4)', () => {
  test('closes incompatible before any snapshot applies or any prediction steps', () => {
    assert.deepEqual(run(new Uint8Array(32).fill(9)), { closes: ['incompatible'], latest: -1, predicted: 0, sampled: 0, sent: 0 });
  });

  test('the control: its own simId applies the snapshot, samples, predicts and sends', () => {
    const r = run(OWN);
    assert.deepEqual(r.closes, []);
    assert.equal(r.latest, 2);
    assert.ok(r.sampled > 0, 'it sampled');
    assert.equal(r.predicted, r.sampled, 'and predicted each');
    assert.ok(r.sent > 0, 'and sent');
  });
});
