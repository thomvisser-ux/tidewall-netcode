import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import { rngInt, rngNext, rngSeed } from '../src/core/rng.ts';
import { decodeRun } from '../src/core/runs.ts';
import type { Codec } from '../src/core/types.ts';
import { ReplicationClient } from '../src/replication/client.ts';
import { MAX_INPUT_SEQ, ReplicationServer } from '../src/replication/server.ts';
import { ReplicationMsg } from '../src/replication/snapshot.ts';

/**
 * Review S1 (fu-sec): an Input's newestSeq and a Snapshot's tick are capped at 2^32 − 2, the top
 * of PROTOCOL's tick + 1 domain, so the value each side later writes back as `+ 1` stays a u32. An
 * Input with newestSeq 2^32 − 1 used to be accepted and made the server's next update() throw.
 */

const byteCodec: Codec<number> = {
  encode: (w, v) => void w.u8(v),
  decode: (r) => r.u8(),
  equals: (a, b) => a === b,
};

function rig(): { server: ReplicationServer<number>; advance: () => void; sent: number[] } {
  let t = 0;
  const sent: number[] = [];
  const game = {
    input: byteCodec,
    neutralInput: 0,
    schema: [1],
    onJoin(): void {},
    onLeave(): void {},
    applyInput(): void {},
    step(): void {},
    entities: () => [[1, { type: 0, fields: new Int32Array([5]) }] as const],
  };
  const server = new ReplicationServer<number>({ game: game as never, now: () => t, tickRate: 30, snapshotEveryTicks: 1 });
  const link = (id: number) => ({ sendReliable: (): void => {}, sendUnreliable: (): void => void sent.push(id) });
  server.join(1, link(1));
  server.join(2, link(2));
  return {
    server,
    sent,
    advance: (): void => {
      t += 100;
      server.update(t);
    },
  };
}

/** Input: newestSeq, count, a run of `count` one-byte inputs (mask then bytes), ackTick + 1, viewTick × 256. */
function input(newestSeq: number, count = 1): Uint8Array {
  const w = new ByteWriter(32).u8(ReplicationMsg.Input).varU(newestSeq).varU(count);
  w.varU(count === 0 ? 0 : 1);
  if (count > 0) w.u8(0);
  return w.varU(0).varU(0).finish();
}

describe('replication Input and Snapshot sequence caps (review S1)', () => {
  test('MAX_INPUT_SEQ is 2^32 − 2', () => assert.equal(MAX_INPUT_SEQ, 2 ** 32 - 2));

  test('newestSeq 2^32 − 2 is accepted and update() keeps working; 2^32 − 1 is a ProtocolError', () => {
    const r = rig();
    r.server.receive(1, input(MAX_INPUT_SEQ));
    for (let i = 0; i < 3; i++) r.advance();
    assert.ok(r.sent.filter((id) => id === 2).length >= 3, 'the other client lost snapshots');
    assert.throws(() => r.server.receive(1, input(MAX_INPUT_SEQ + 1)), ProtocolError);
    for (let i = 0; i < 2; i++) assert.doesNotThrow(() => r.advance());
  });

  test('seeded property: no Input receive accepts makes the next update() throw', () => {
    const s = rngSeed(0x51);
    const edges = [0, 1, 15, 16, MAX_INPUT_SEQ - 1, MAX_INPUT_SEQ, MAX_INPUT_SEQ + 1, 0xffffffff];
    for (let i = 0; i < 400; i++) {
      const r = rig();
      for (let k = 0; k < 4; k++) {
        const seq = rngInt(s, 2) === 0 ? edges[rngInt(s, edges.length)]! : rngNext(s);
        const msg = input(seq, rngInt(s, 3));
        try {
          r.server.receive(1, msg);
        } catch (e) {
          if (!(e instanceof ProtocolError)) throw e;
        }
      }
      // The first update only starts the clock; the next ones tick and send snapshots.
      for (let k = 0; k < 3; k++) assert.doesNotThrow(() => r.advance(), `case ${i}, update ${k}`);
    }
  });

  test('a client refuses a Snapshot tick of 2^32 − 1, and keeps working at 2^32 − 2', () => {
    const sent: Uint8Array[] = [];
    const client = new ReplicationClient<number>({
      schema: [1],
      input: byteCodec,
      link: { sendReliable: (): void => {}, sendUnreliable: (p: Uint8Array): void => void sent.push(p) },
    });
    client.receive(new ByteWriter(8).u8(ReplicationMsg.Welcome).varU(30).varU(1).varU(0).finish(), 0);
    const snapshot = (tick: number): Uint8Array => new ByteWriter(16).u8(ReplicationMsg.Snapshot).varU(tick).varU(0).varU(0).varU(0).varU(0).finish();
    assert.throws(() => client.receive(snapshot(MAX_INPUT_SEQ + 1), 0), ProtocolError);
    client.receive(snapshot(MAX_INPUT_SEQ), 0);
    // The first update starts the clock; the second ticks and writes an Input acking 2^32 − 2.
    for (const now of [100, 200]) assert.doesNotThrow(() => client.update(now, () => 0));
    assert.ok(sent.length > 0, 'the client sent no Input');
    const last = new ByteReader(sent.at(-1)!);
    assert.equal(last.u8(), ReplicationMsg.Input);
    last.varU();
    const count = last.varU();
    decodeRun(byteCodec, last, count);
    assert.equal(last.varU(), MAX_INPUT_SEQ + 1, 'ackTick + 1');
  });
});

/**
 * M2PREP-C4: the client's pending-input buffer holds at most 256 unacknowledged inputs, and a
 * full one evicted the oldest with a bare `pending.shift()`, uncounted. Each eviction is now
 * counted under `inputsEvicted`, the enumerated reason (the Rust port mirrors it).
 */
describe('replication client pending inputs (M2PREP-C4)', () => {
  test('inputsEvicted counts every input a full pending buffer evicts, and nothing before', () => {
    const client = new ReplicationClient<number>({
      schema: [1],
      input: byteCodec,
      link: { sendReliable: (): void => {}, sendUnreliable: (): void => {} },
    });
    client.receive(new ByteWriter(8).u8(ReplicationMsg.Welcome).varU(50).varU(1).varU(0).finish(), 0);
    // 50 Hz: a step is exactly 20 ms. The first update starts the clock; each later one runs 5 ticks.
    client.update(0, () => 0);
    assert.equal(client.stats.inputsEvicted, 0);
    let now = 0;
    for (let i = 0; i < 51; i++) client.update((now += 100), () => 0);
    assert.equal(client.stats.predictionDepth, 255);
    assert.equal(client.stats.inputsEvicted, 0, 'no snapshot acknowledged anything, but the buffer is not full yet');
    client.update((now += 100), () => 0);
    assert.equal(client.stats.predictionDepth, 256);
    assert.equal(client.stats.inputsEvicted, 4, '260 inputs, 256 kept');
    client.update((now += 100), () => 0);
    assert.equal(client.stats.inputsEvicted, 9);
  });
});

/**
 * Review M2-WP3 A: a Snapshot at least WORLD_HISTORY (128) ticks older than the newest one shares
 * the newest world's ring slot, and applying it evicted that world: latestWorld went empty while
 * the client kept acknowledging the tick. Such a Snapshot is now dropped and counted
 * (snapshotsStale), before its baseline is looked up.
 */
describe('replication client stale snapshots (review M2-WP3 A)', () => {
  test('a Snapshot 128 ticks behind the newest is dropped and counted; the newest world stays', () => {
    const client = new ReplicationClient<number>({
      schema: [1],
      input: byteCodec,
      link: { sendReliable: (): void => {}, sendUnreliable: (): void => {} },
    });
    client.receive(new ByteWriter(8).u8(ReplicationMsg.Welcome).varU(60).varU(2).varU(0).finish(), 0);
    // A full Snapshot of entity 5 (type 0, one field = 7), then one 128 ticks older.
    const full = (tick: number): Uint8Array => new ByteWriter(16).u8(ReplicationMsg.Snapshot).varU(tick).varU(0).varU(0).varU(0).varU(1).varU(5).varU(0b11).varU(0).varI(7).finish();
    client.receive(full(130), 0);
    client.receive(full(3), 0);
    assert.equal(client.stats.snapshotsStale, 0, 'tick 3 is 127 behind: applied');
    client.receive(full(2), 0);
    assert.equal(client.stats.snapshotsStale, 1);
    assert.equal(client.stats.snapshotsReceived, 2);
    assert.equal(client.latestTick, 130);
    assert.deepEqual([...client.latestWorld.keys()], [5], 'the newest world is still held');
  });
});
