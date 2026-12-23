import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Gen, onlyTypedErrorEscapes } from './prop.ts';
import { ByteReader, ByteWriter, ProtocolError } from '../../src/core/bytes.ts';
import type { Codec } from '../../src/core/types.ts';
import { ModelErrorV2, decodeConfirmV2, decodeInputsV2, decodeStateV2, encodeConfirmV2, encodeInputsV2, encodeStateV2, reconstructTickV2, type InputsV2 } from '../../src/lockstep/wire-v2.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { ViewRunError, applySnapshotBodyV2, decodeInputV2, decodeSnapshotHeaderV2, decodeWelcomeV2, encodeInputV2, encodeWelcomeV2, reconstructAck, reconstructSeq, type InputV2 } from '../../src/replication/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import type { AuthoritativeGame, InputContext } from '../../src/replication/server.ts';
import { EMPTY_WORLD, encodeEntity, type EntitySchema, type EntityState, type World } from '../../src/replication/snapshot.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema, type ArenaGameOptions } from '../../examples/arena-replicated.ts';

const simId = new Uint8Array(32).fill(7);
const isModel = (e: unknown): boolean => e instanceof ModelErrorV2;
const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof ModelErrorV2, String(e));
    return e.code;
  }
  return 'accepted';
};
const byteCodec: Codec<number> = {
  encode: (w, v) => void w.u8(v),
  decode: (r) => r.u8(),
  equals: (a, b) => a === b,
};

describe('P.8 lockstep messages', () => {
  const stateFields = { reason: 0, epoch: 3, simId, slot: 1, playerCount: 2, tickRate: 60, hashInterval: 30, tick: 99 };
  const state = arenaSim.create(1, 2);

  test('State round-trips; each field out of range refuses', () => {
    const inputs = [botInput(0, 1), botInput(1, 1)];
    const bytes = encodeStateV2(arenaSim, { ...stateFields, lastInputs: inputs, state });
    assert.equal(bytes[0], 0x10);
    const d = decodeStateV2(arenaSim, bytes);
    assert.equal(d.epoch, 3);
    assert.deepEqual([...d.simId], [...simId]);
    assert.equal(d.tick, 99);
    assert.deepEqual(encodeStateV2(arenaSim, d), bytes);
    const bad = (over: object): string => code(() => decodeStateV2(arenaSim, encodeStateV2(arenaSim, { ...stateFields, lastInputs: inputs, state, ...over })));
    assert.notEqual(bad({ reason: 2 }), 'accepted');
    assert.notEqual(bad({ slot: 2 }), 'accepted');
    assert.notEqual(bad({ tickRate: 0 }), 'accepted');
    assert.notEqual(bad({ tickRate: 1001 }), 'accepted');
    assert.notEqual(bad({ hashInterval: 0 }), 'accepted');
    assert.equal(code(() => decodeStateV2(arenaSim, new Uint8Array([...bytes, 0]))), 'trailing');
    onlyTypedErrorEscapes(41, 2000, [bytes], (b) => decodeStateV2(arenaSim, b), isModel);
  });

  const inputs: InputsV2<number> = { startLow: 500, confirmedLow: 400, inputs: [1, 1, 2], epoch: 5, hash: { low: 390, value: 0xdeadbeef } };

  test('Inputs: the layout, and count ≤ 32 with hasConfirmed in its low bit', () => {
    const b = encodeInputsV2(byteCodec, inputs);
    assert.deepEqual(decodeInputsV2(byteCodec, b), inputs);
    assert.equal(b[1], 3 * 2 + 1);
    const none = encodeInputsV2(byteCodec, { startLow: 0, confirmedLow: null, inputs: [], epoch: 0, hash: null });
    assert.deepEqual([...none], [0x11, 0, 0, 0, 0, 0]);
    assert.deepEqual(decodeInputsV2(byteCodec, none).inputs, []);
    const over = new ByteWriter(8).u8(0x11).varU(33 * 2).finish();
    assert.notEqual(code(() => decodeInputsV2(byteCodec, over)), 'accepted');
    onlyTypedErrorEscapes(42, 3000, [b, none], (x) => decodeInputsV2(byteCodec, x), isModel);
  });

  test('P.13 runs and rows: a set bit on an item equal to its reference is malformed', () => {
    // count 2, no confirmed, start 0, mask 0b11 with two equal items, epoch 0.
    const dirty = new Uint8Array([0x11, 4, 0, 0, 0b11, 9, 9, 0]);
    assert.equal(code(() => decodeInputsV2(byteCodec, dirty)), 'noncanonical');
    const clean = new Uint8Array([0x11, 4, 0, 0, 0b01, 9, 0]);
    assert.deepEqual(decodeInputsV2(byteCodec, clean).inputs, [9, 9]);
    // A Confirm's second row repeats a player's item with its bit set.
    const row = new Uint8Array([0x12, 0, 3, 0, 2, 0b1, 5, 0b1, 5]);
    assert.equal(code(() => decodeConfirmV2(byteCodec, row, 1)), 'noncanonical');
    const good = new Uint8Array([0x12, 0, 3, 0, 2, 0b1, 5, 0b0]);
    assert.deepEqual(decodeConfirmV2(byteCodec, good, 1).rows, [[5], [5]]);
    // A non-canonical varU anywhere is refused, by ByteReader's rule.
    assert.notEqual(code(() => decodeInputsV2(byteCodec, new Uint8Array([0x11, 0x84, 0, 0, 0, 0b01, 9, 0]))), 'accepted');
  });

  test('Confirm: count ≤ 64, and no row beyond the head', () => {
    const c = { highestInputTick: 4, head: 10, start: 9, rows: [[1], [2]] };
    const b = encodeConfirmV2(byteCodec, c);
    assert.deepEqual(decodeConfirmV2(byteCodec, b, 1), c);
    assert.notEqual(code(() => decodeConfirmV2(byteCodec, encodeConfirmV2(byteCodec, { ...c, head: 9 }), 1)), 'accepted');
    onlyTypedErrorEscapes(43, 3000, [b], (x) => decodeConfirmV2(byteCodec, x, 2), isModel);
  });

  test('tick reconstruction: congruent, in [T − 2^15, T + 2^15), below 0 FATAL', () => {
    assert.equal(reconstructTickV2(5, 100), 5);
    assert.equal(reconstructTickV2(65535, 65530), 65535);
    assert.equal(reconstructTickV2(3, 65530), 65539);
    assert.equal(reconstructTickV2(32768 + 100 - 1, 100 + 65536), 32768 + 99 + 65536 - 65536 + 65536);
    assert.equal(code(() => reconstructTickV2(65535, 0)), 'tick_range');
    assert.equal(reconstructTickV2(32767, 0), 32767);
    const g = new Gen(44);
    for (let i = 0; i < 5000; i++) {
      const T = g.int(2 ** 30);
      const t = T + g.int(65536) - 32768;
      if (t >= 0) assert.equal(reconstructTickV2(t % 65536, T), t);
    }
  });

  test('P.8 lockstep windows: history and lead at most 2^14 are refused at construction', () => {
    assert.throws(() => new LockstepServerV2({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 1, now: () => 0, simId, historyTicks: 2 ** 15, onModelClose: () => {} }));
    assert.throws(() => new LockstepServerV2({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 1, now: () => 0, simId, maxLeadTicks: 2 ** 14 + 1, onModelClose: () => {} }));
  });
});

/** A lockstep session on a perfect in-memory link. */
function lockstepPair(over: { serverSimId?: Uint8Array } = {}) {
  let now = 0;
  const closes: string[] = [];
  const toClient: { reliable: boolean; bytes: Uint8Array }[] = [];
  const toServer: Uint8Array[] = [];
  const server = new LockstepServerV2<unknown, ArenaInput>({ sim: arenaSim as never, playerCount: 2, tickRate: 60, seed: 1, now: () => now, simId: over.serverSimId ?? simId, onModelClose: (id, c) => closes.push(`s${id}:${c.reason}`) });
  const client = new LockstepClientV2<unknown, ArenaInput>({
    sim: arenaSim as never,
    link: { sendReliable: () => {}, sendUnreliable: (b) => toServer.push(b) },
    linkStats: () => ({ rttMs: 20, rttVarMs: 1 }),
    simId,
    onModelClose: (c) => closes.push(`c:${c.reason}`),
  });
  server.join(1, { sendReliable: (b) => toClient.push({ reliable: true, bytes: b }), sendUnreliable: (b) => toClient.push({ reliable: false, bytes: b }) });
  const pump = (ms: number): void => {
    for (let t = 0; t < ms; t += 16) {
      now += 16;
      server.update(now);
      for (const m of toClient.splice(0)) client.receive(m.bytes, now);
      client.update(now, () => botInput(0, client.localTick + 1));
      for (const b of toServer.splice(0)) server.receive(1, b);
    }
  };
  return { server, client, pump, closes, toServer, advance: (ms: number) => (now += ms), now: () => now };
}

describe('P.8 lockstep sessions under v2', () => {
  test('a session converges, its confirmed hashes equal the server\'s, with no close', () => {
    const p = lockstepPair();
    p.pump(3000);
    assert.ok(p.server.headTick > 100);
    assert.ok(p.client.confirmedTick > 100);
    assert.deepEqual(p.closes, []);
    assert.equal(p.server.playerStats(1)!.desyncs, 0);
    assert.equal(p.server.counters.stale_epoch, 0);
  });

  test('a corrupted client is resynced: the epoch advances, older Inputs lose their ack and hash and keep their inputs', () => {
    const p = lockstepPair();
    p.pump(2000);
    const oldEpoch = encodeInputsV2(arenaInputCodec, { startLow: (p.server.headTick + 2) & 0xffff, confirmedLow: 0, inputs: [botInput(0, 1)], epoch: 0, hash: null });
    p.client.corruptForTesting((s) => {
      (s as { players: { x: number }[] }).players[0]!.x ^= 1024;
    });
    p.pump(1500);
    assert.ok(p.server.playerStats(1)!.resyncs > 0);
    assert.ok(p.client.epoch > 0);
    assert.deepEqual(p.closes, []);
    const before = p.server.counters.stale_epoch;
    p.server.receive(1, oldEpoch);
    assert.equal(p.server.counters.stale_epoch, before + 1);
  });

  test('an epoch above the newest State is FATAL; a tick reconstructing below 0 is FATAL', () => {
    const p = lockstepPair();
    p.pump(100);
    assert.throws(() => p.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: null, inputs: [], epoch: 1, hash: null })), ProtocolError);
    assert.throws(() => p.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 65535, confirmedLow: null, inputs: [botInput(0, 0)], epoch: 0, hash: null })), ProtocolError);
  });

  test('tick_window: the head 2^14 past the newest confirmedTick closes exhausted (4)', () => {
    let now = 0;
    const closes: unknown[] = [];
    const server = new LockstepServerV2<unknown, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 1000, seed: 1, now: () => now, simId, onModelClose: (_i, c) => closes.push(c) });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    for (; server.headTick <= 16384 && closes.length === 0; now += 900) server.update(now);
    assert.deepEqual(closes, [{ reason: 'exhausted', which: 4 }]);
    assert.ok(server.headTick >= 16384);
  });

  test('a client not running the State\'s simId closes `incompatible` before stepping', () => {
    const p = lockstepPair({ serverSimId: new Uint8Array(32).fill(8) });
    p.pump(100);
    assert.deepEqual(p.closes, ['c:incompatible']);
    assert.equal(p.client.isStarted, false);
  });

  test('a floor pauses a State: none goes out while it holds', () => {
    let onFloor = true;
    const sent: Uint8Array[] = [];
    const server = new LockstepServerV2<unknown, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 60, seed: 1, now: () => 0, simId, onModelClose: () => {}, onFloor: () => onFloor });
    server.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    assert.equal(sent.length, 0);
    onFloor = false;
    server.resendPausedState(1);
    assert.equal(sent.length, 1);
  });
});

describe('P.8 replication messages', () => {
  test('Welcome: simId and maxWorldEntities(1..2^20)', () => {
    const w = { tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId, maxWorldEntities: 1000 };
    const b = encodeWelcomeV2(w);
    assert.deepEqual(decodeWelcomeV2(b), w);
    assert.notEqual(code(() => decodeWelcomeV2(encodeWelcomeV2({ ...w, maxWorldEntities: 0 }))), 'accepted');
    assert.notEqual(code(() => decodeWelcomeV2(encodeWelcomeV2({ ...w, maxWorldEntities: 2 ** 20 + 1 }))), 'accepted');
    assert.notEqual(code(() => decodeWelcomeV2(encodeWelcomeV2({ ...w, tickRate: 0 }))), 'accepted');
    assert.equal(code(() => decodeWelcomeV2(new Uint8Array([...b, 0]))), 'trailing');
    onlyTypedErrorEscapes(45, 2000, [b], decodeWelcomeV2, isModel);
  });

  const input = (over: Partial<InputV2<number>> = {}): InputV2<number> => ({ newestSeqLow: 77, inputs: [1, 2, 2], ackLow: 500, views: [127_744, 128_000, 128_256], viewless: 0, ...over });

  test('Input: the view run decodes every copy to its value; a steady run costs one byte of mask', () => {
    const b = encodeInputV2(byteCodec, input());
    const d = decodeInputV2(byteCodec, b);
    assert.deepEqual(d.inputs, [1, 2, 2]);
    assert.equal(d.ackLow, 500);
    assert.deepEqual(d.anchor !== null, true);
    assert.deepEqual(d.ds, [0, 0]);
    assert.equal(d.viewless, 0);
  });

  test('the view run against P.8: ack × 256 − anchor, then back by 256 + d', () => {
    const views = [100_000, 100_300, 100_556];
    const d = decodeInputV2(byteCodec, encodeInputV2(byteCodec, input({ views, inputs: [1, 2, 3], ackLow: 400 })));
    assert.equal(d.anchor, 400 * 256 - 100_556);
    assert.deepEqual(d.ds, [0, 44]);
    const v = d.viewsFor(400);
    assert.deepEqual(v, views);
  });

  test('viewless inputs are the oldest k; hasAck = 0 carries no view run', () => {
    const d = decodeInputV2(byteCodec, encodeInputV2(byteCodec, input({ inputs: [1, 2, 3], views: [1000], viewless: 2, ackLow: 10 })));
    assert.equal(d.viewless, 2);
    assert.deepEqual(d.viewsFor(10), [1000]);
    const allViewless = encodeInputV2(byteCodec, { newestSeqLow: 1, inputs: [1], ackLow: null, views: [], viewless: 1 });
    assert.deepEqual([...allViewless], [0x21, 1, 0, 1 * 2, 0b1, 1]);
    assert.equal(decodeInputV2(byteCodec, allViewless).viewless, 1);
    const allK = decodeInputV2(byteCodec, encodeInputV2(byteCodec, { newestSeqLow: 1, inputs: [1, 2], ackLow: 3, views: [], viewless: 2 }));
    assert.equal(allK.anchor, null);
    assert.deepEqual(allK.viewsFor(3), []);
    const noneCount = encodeInputV2(byteCodec, { newestSeqLow: 1, inputs: [], ackLow: 3, views: [], viewless: 0 });
    assert.deepEqual([...noneCount], [0x21, 1, 0, 1, 0, 3, 0]);
  });

  test('view-run rejects: a set bit with a zero d, a bit at or above m − 1, k = 0, k > n, an over-range anchor or d', () => {
    const head = [0x21, 1, 0, 2 * 2 + 1, 0b11, 1, 2, 10, 0]; // count 2, hasAck, run of 2, ackLow 10
    const decodes = (...tail: number[]): string => code(() => decodeInputV2(byteCodec, new Uint8Array([...head, ...tail])));
    assert.equal(decodes(0 * 2, 0), 'accepted'); // mask 0, anchor 0
    assert.notEqual(decodes(1 * 2, 0, 0), 'accepted'); // bit 0 set with d_1 = 0
    assert.notEqual(decodes(2 * 2, 0, 2), 'accepted'); // bit 1 is at m − 1
    assert.notEqual(decodes(1, 0), 'accepted'); // hasViewless with k = 0
    assert.notEqual(decodes(1, 3), 'accepted'); // k > n
    const big = new ByteWriter(8).varI(2 ** 20).finish();
    assert.notEqual(decodes(0, ...big), 'accepted');
    assert.equal(decodes(0, ...new ByteWriter(8).varI(2 ** 20 - 1).finish()), 'accepted');
    assert.notEqual(decodes(1 * 2, 0, ...big), 'accepted');
    assert.equal(decodes(0, 0, 9), 'trailing');
    onlyTypedErrorEscapes(46, 4000, [encodeInputV2(byteCodec, input()), encodeInputV2(byteCodec, input({ views: [10], inputs: [1, 2], viewless: 1 }))], (x) => decodeInputV2(byteCodec, x), isModel);
  });

  test('the encoder refuses a view run out of range, typed', () => {
    assert.throws(() => encodeInputV2(byteCodec, input({ views: [0, 256, 512], ackLow: 60_000 })), ViewRunError);
  });

  test('newestSeq and ack reconstruction', () => {
    assert.equal(reconstructSeq(5, 0), 5);
    assert.equal(reconstructSeq(3, 65530), 65539);
    assert.equal(code(() => reconstructSeq(65535, 0)), 'tick_range');
    assert.equal(reconstructAck(100, 150), 100);
    assert.equal(reconstructAck(65530, 65536 + 5), 65530);
    assert.equal(code(() => reconstructAck(100, 50)), 'ack_range');
    assert.equal(code(() => reconstructAck(0, -1)), 'ack_range');
  });

  const schema: EntitySchema = { 1: 2 };
  const entity = (a: number, b: number): EntityState => ({ type: 1, fields: new Int32Array([a, b]) });
  const body = (build: (w: ByteWriter) => void): ByteReader => {
    const w = new ByteWriter(64);
    build(w);
    return new ByteReader(w.finish());
  };
  const update = (despawns: number[], updates: [number, EntityState | undefined, EntityState][]) =>
    body((w) => {
      w.varU(despawns.length);
      for (const d of despawns) w.varU(d);
      w.varU(updates.length);
      for (const [id, b, n] of updates) encodeEntity(w, id, b, n);
    });
  const base: World = new Map([[1, entity(5, 6)]]);

  test('the snapshot body applies, and every P.13 reject refuses', () => {
    const w = applySnapshotBodyV2(update([], [[2, undefined, entity(1, 0)], [1, entity(5, 6), entity(5, 7)]]), base, schema, 10);
    assert.deepEqual([...w.get(1)!.fields], [5, 7]);
    assert.deepEqual([...w.get(2)!.fields], [1, 0]);
    const reject = (r: ByteReader, ref: World = base, cap = 10): string => code(() => applySnapshotBodyV2(r, ref, schema, cap));
    assert.notEqual(reject(body((x) => x.varU(0).varU(1).varU(1).varU(1 * 4).varI(0))), 'accepted'); // a set bit with delta 0
    assert.notEqual(reject(body((x) => x.varU(0).varU(1).varU(1).varU(0))), 'accepted'); // not new, an empty mask
    assert.notEqual(reject(body((x) => x.varU(0).varU(1).varU(1).varU(1).varU(1))), 'accepted'); // isNew on a held entity of the same type
    assert.notEqual(reject(update([], [[2, undefined, entity(1, 0)], [2, undefined, entity(1, 0)]])), 'accepted'); // repeated
    assert.notEqual(reject(update([1], [[1, undefined, entity(1, 0)]])), 'accepted'); // despawned and updated
    assert.notEqual(reject(update([9], [])), 'accepted'); // a despawn of an absent entity
    assert.notEqual(reject(update([1, 1], [])), 'accepted'); // the same despawn twice
    assert.notEqual(reject(update([], [[2, undefined, entity(1, 0)]]), base, 1), 'accepted'); // the world cap
    assert.notEqual(reject(body((x) => x.varU(0).varU(1).varU(9).varU(1 * 2).varU(1).varI(1))), 'accepted'); // a delta on an absent entity
    assert.notEqual(reject(body((x) => x.varU(0).varU(1).varU(2).varU(1).varU(9))), 'accepted'); // an unknown type
    assert.notEqual(reject(body((x) => x.varU(5000))), 'accepted'); // over the count cap
    assert.equal(reject(body((x) => x.varU(0).varU(0).u8(0))), 'trailing');
    // A type change is new, on a held id, and legal.
    const ok = applySnapshotBodyV2(body((x) => x.varU(0).varU(1).varU(1).varU(1).varU(2)), new Map([[1, entity(1, 1)]]), { 1: 2, 2: 1 }, 10);
    assert.equal(ok.get(1)!.type, 2);
    onlyTypedErrorEscapes(47, 4000, [body((x) => x.varU(1).varU(1).varU(1).varU(2).varU(3).varU(1).varI(4)).bytes(0)], (b) => applySnapshotBodyV2(new ByteReader(b), base, schema, 10), isModel);
  });

  test('a snapshot header: baseline older than its tick', () => {
    const r = new ByteReader(new ByteWriter(8).varU(10).varU(11).varU(0).finish());
    assert.throws(() => decodeSnapshotHeaderV2(r), ModelErrorV2);
    assert.deepEqual(decodeSnapshotHeaderV2(new ByteReader(new ByteWriter(8).varU(10).varU(10 - 1).varU(0).finish())), { tick: 10, baselineTick: 8, lastProcessedSeq: -1 });
    onlyTypedErrorEscapes(48, 2000, [new Uint8Array([10, 9, 0])], (b) => decodeSnapshotHeaderV2(new ByteReader(b)), isModel);
  });
});

function replicationPair(over: { clientWorld?: number; serverSimId?: Uint8Array; game?: ArenaGameOptions; maxRewindTicks?: number } = {}) {
  let now = 0;
  const closes: string[] = [];
  const game = new ArenaGame(over.game ?? { pickups: 4 });
  const toClient: Uint8Array[] = [];
  const toServer: Uint8Array[] = [];
  const server = new ReplicationServerV2<ArenaInput>({
    game,
    now: () => now,
    simId: over.serverSimId ?? simId,
    maxWorldEntities: 1000,
    maxRewindTicks: over.maxRewindTicks ?? 30,
    linkStats: () => ({ rttMs: 40, rttVarMs: 1 }),
    onModelClose: (id, c) => closes.push(`s${id}:${c.reason}`),
  });
  const client = new ReplicationClientV2<ArenaInput>({
    schema: arenaSchema,
    input: arenaInputCodec,
    link: { sendReliable: () => {}, sendUnreliable: (b) => toServer.push(b) },
    simId,
    maxWorldEntities: over.clientWorld ?? 1000,
    onModelClose: (c) => closes.push(`c:${c.reason}`),
  });
  server.join(1, { sendReliable: (b) => toClient.push(b), sendUnreliable: (b) => toClient.push(b), unreliableQueued: () => false });
  return {
    server,
    client,
    closes,
    toServer,
    toClient,
    setNow: (t: number) => (now = t),
    now: () => now,
    pump(ms: number): void {
      for (let t = 0; t < ms; t += 16) {
        now += 16;
        server.update(now);
        for (const b of toClient.splice(0)) client.receive(b, now);
        client.render(now);
        client.update(now, () => botInput(0, 1));
        for (const b of toServer.splice(0)) server.receive(1, b);
      }
    },
  };
}

describe('P.8 replication sessions under v2', () => {
  test('a session applies snapshots and sends views under the steady rule', () => {
    const p = replicationPair();
    let unsteady = 0;
    const realReceive = p.server.receive.bind(p.server);
    p.server.receive = (id: number, b: Uint8Array): void => {
      const d = decodeInputV2(arenaInputCodec, b);
      if (d.ds.filter((x) => x !== 0).length > 1) unsteady++;
      realReceive(id, b);
    };
    p.pump(4000);
    assert.ok(p.client.latestTick > 100);
    assert.ok(p.client.latestWorld.size > 0);
    assert.deepEqual(p.closes, []);
    assert.equal(unsteady, 0);
    assert.equal(p.server.counters.view_unsteady, 0);
    assert.ok(p.server.clientStats(1)!.snapshotsSent > 50);
  });

  test('an unsteady run is counted, never FATAL; a viewless input takes the floor, counted', () => {
    const p = replicationPair();
    p.pump(500);
    const T = p.server.currentTick;
    const ack = T - 2;
    const views = [(ack - 10) * 256, (ack - 9) * 256 + 7, (ack - 8) * 256 + 77];
    p.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 200, inputs: [botInput(0, 1), botInput(0, 2), botInput(0, 3)], ackLow: ack & 0xffff, views, viewless: 0 }));
    assert.equal(p.server.counters.view_unsteady, 1);
    p.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 201, inputs: [botInput(0, 4)], ackLow: ack & 0xffff, views: [], viewless: 1 }));
    p.setNow(p.now() + 200);
    p.server.update(p.now());
    assert.ok(p.server.counters.view_none >= 1);
  });

  test('the server bounds a view: future to its tick, stale to the floor or maxRewindTicks, counting each', () => {
    const contexts: number[] = [];
    const p = replicationPair({ maxRewindTicks: 8 });
    const game = (p.server as unknown as { o: { game: AuthoritativeGame<ArenaInput> } }).o.game;
    const apply = game.applyInput.bind(game);
    game.applyInput = (id: number, input: ArenaInput, ctx: InputContext): void => {
      if (!ctx.repeated) contexts.push(ctx.viewTick);
      apply(id, input, ctx);
    };
    p.pump(600);
    contexts.length = 0;
    const T = p.server.currentTick;
    const start = 5000;
    p.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: start, inputs: [botInput(0, 1)], ackLow: T & 0xffff, views: [(T + 100) * 256], viewless: 0 }));
    p.setNow(p.now() + 100);
    p.server.update(p.now());
    assert.ok(p.server.counters.view_future >= 1);
    assert.ok(contexts.at(-1)! <= p.server.currentTick);
    p.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: start + 1, inputs: [botInput(0, 1)], ackLow: T & 0xffff, views: [(T - 2000) * 256], viewless: 0 }));
    p.setNow(p.now() + 100);
    p.server.update(p.now());
    assert.ok(p.server.counters.view_bounded >= 1);
    assert.ok(contexts.at(-1)! >= T + 1 - 8, String(contexts.at(-1)));
  });

  test('tick_window: the tick 2^15 past the newest ack closes exhausted (4)', () => {
    const p = replicationPair({ game: { pickups: 0 } });
    const closes: string[] = p.closes;
    for (let t = 0; closes.length === 0 && t < 40_000; t++) {
      p.setNow(p.now() + 100);
      p.server.update(p.now());
      p.toClient.length = 0;
    }
    assert.deepEqual(closes, ['s1:exhausted']);
    assert.ok(p.server.currentTick >= 2 ** 15);
  });

  test('`incompatible`: another simId, or a world cap above the client\'s limit', () => {
    const a = replicationPair({ serverSimId: new Uint8Array(32).fill(9) });
    a.pump(50);
    assert.deepEqual(a.closes, ['c:incompatible']);
    assert.equal(a.client.isStarted, false);
    const b = replicationPair({ clientWorld: 999 });
    b.pump(50);
    assert.deepEqual(b.closes, ['c:incompatible']);
  });

  test('a snapshot stall closes `stalled` after 5,000 ms, the first counted from Welcome', () => {
    const p = replicationPair();
    p.pump(50);
    const t0 = p.now();
    p.client.update(t0 + 4900, () => botInput(0, 1));
    assert.deepEqual(p.closes, []);
    p.client.update(t0 + 6000, () => botInput(0, 1));
    assert.deepEqual(p.closes, ['c:stalled']);
  });

  test('a world past maxWorldEntities in a snapshot is FATAL', () => {
    const p = replicationPair({ clientWorld: 1000, game: { pickups: 2 } });
    assert.ok(EMPTY_WORLD.size === 0);
    const small = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: () => {} }, simId, maxWorldEntities: 1000, onModelClose: () => {} });
    small.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId, maxWorldEntities: 1 }), 0);
    const w = new ByteWriter(32).u8(0x22).varU(1).varU(0).varU(0).varU(0).varU(2);
    encodeEntity(w, 1, undefined, { type: 2, fields: new Int32Array([1, 1]) });
    encodeEntity(w, 2, undefined, { type: 2, fields: new Int32Array([1, 1]) });
    assert.throws(() => small.receive(w.finish(), 1), ProtocolError);
    p.pump(16);
  });
});
