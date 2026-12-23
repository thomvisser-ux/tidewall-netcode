import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../../src/core/bytes.ts';
import type { Codec, DeterministicSimulation } from '../../src/core/types.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { ModelErrorV2, decodeConfirmV2, decodeInputsV2, decodeStateV2, encodeConfirmV2, encodeInputsV2, encodeStateV2 } from '../../src/lockstep/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { MAX_INPUT_SEQ_V2, applySnapshotBodyV2, decodeInputV2, decodeWelcomeV2, encodeInputV2, encodeWelcomeV2, reconstructSeq } from '../../src/replication/wire-v2.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';

/**
 * P.8 and P.13 at their boundaries. A toy sim with a lenient codec shows the canonical check is what
 * refuses (the arena's strict codec could not), and each window is walked to its exact tick.
 */

const SIM = new Uint8Array(32).fill(5);

/** A lenient codec: the high bit is ignored on decode, so two encodings read as one value. */
const lenient: Codec<number> = {
  encode: (w, v) => void w.u8(v),
  decode: (r) => r.u8() & 0x7f,
  equals: (a, b) => a === b,
};

const toySim: DeterministicSimulation<{ v: number }, number> = {
  input: lenient,
  neutralInput: 0,
  create: () => ({ v: 1 }),
  step: () => {},
  serialize: (s, w) => void w.u8(s.v),
  deserialize: (r: ByteReader) => ({ v: r.u8() & 0x7f }),
};

const noncanonical = (e: unknown): boolean => e instanceof ModelErrorV2 && e.code === 'noncanonical';

describe('P.13: a decoded message must re-encode to its bytes', () => {
  test('State: a lenient sim codec\'s second encoding of a state is refused', () => {
    const good = encodeStateV2(toySim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 1, tick: 0, lastInputs: [3], state: { v: 1 } });
    assert.equal(decodeStateV2(toySim, good).state.v, 1);
    const bent = good.slice();
    assert.equal(bent[bent.length - 1], 1);
    bent[bent.length - 1] = 0x81;
    assert.throws(() => decodeStateV2(toySim, bent), noncanonical);
    const bentInput = good.slice();
    assert.equal(bentInput[bentInput.length - 3], 3);
    bentInput[bentInput.length - 3] = 0x83;
    assert.throws(() => decodeStateV2(toySim, bentInput), noncanonical);
  });

  test('Inputs: a second encoding of an input is refused', () => {
    const good = encodeInputsV2(lenient, { startLow: 1, confirmedLow: null, inputs: [3], epoch: 0, hash: null });
    assert.deepEqual(decodeInputsV2(lenient, good).inputs, [3]);
    const bent = good.slice();
    bent[bent.length - 2] = 0x83;
    assert.throws(() => decodeInputsV2(lenient, bent), noncanonical);
  });

  test('Confirm: a second encoding of a row\'s item is refused', () => {
    const good = encodeConfirmV2(lenient, { highestInputTick: 0, head: 1, start: 0, rows: [[3]] });
    const bent = good.slice();
    bent[bent.length - 1] = 0x83;
    assert.throws(() => decodeConfirmV2(lenient, bent, 1), noncanonical);
    assert.deepEqual(decodeConfirmV2(lenient, good, 1).rows, [[3]]);
  });

  test('Input: a second encoding inside the run is refused', () => {
    const good = encodeInputV2(lenient, { newestSeqLow: 1, inputs: [3], ackLow: null, views: [], viewless: 1 });
    const bent = good.slice();
    bent[bent.length - 1] = 0x83;
    assert.throws(() => decodeInputV2(lenient, bent), noncanonical);
    assert.deepEqual(decodeInputV2(lenient, good).inputs, [3]);
  });
});

describe('P.8 boundaries of the fields', () => {
  test('State: tickRate 1000 and 1 pass, hashInterval 1 passes, a 32-player row, slot just inside', () => {
    const base = { reason: 1, epoch: 2 ** 31 - 1, simId: SIM, slot: 31, playerCount: 32, tickRate: 1000, hashInterval: 1, tick: -1, lastInputs: new Array<number>(32).fill(1), state: { v: 1 } };
    assert.equal(decodeStateV2(toySim, encodeStateV2(toySim, base)).epoch, 2 ** 31 - 1);
    assert.equal(decodeStateV2(toySim, encodeStateV2(toySim, { ...base, tickRate: 1 })).tickRate, 1);
    assert.throws(() => decodeStateV2(toySim, encodeStateV2(toySim, { ...base, epoch: 2 ** 31 })), ModelErrorV2);
    assert.throws(() => decodeStateV2(toySim, encodeStateV2(toySim, { ...base, slot: 32 })), ModelErrorV2);
    assert.throws(() => decodeStateV2(toySim, encodeStateV2(toySim, { ...base, playerCount: 33, slot: 0, lastInputs: new Array<number>(33).fill(1) })), Error);
  });

  test('Inputs: exactly 32 inputs pass, the hash and confirmed fields each appear only under their bit', () => {
    const inputs = new Array<number>(32).fill(1);
    assert.equal(decodeInputsV2(lenient, encodeInputsV2(lenient, { startLow: 0, confirmedLow: 7, inputs, epoch: 3, hash: { low: 8, value: 9 } })).inputs.length, 32);
    assert.throws(() => encodeInputsV2(lenient, { startLow: 0, confirmedLow: null, inputs: new Array<number>(33).fill(1), epoch: 0, hash: null }), ModelErrorV2);
    const m = decodeInputsV2(lenient, encodeInputsV2(lenient, { startLow: 0, confirmedLow: 7, inputs: [1], epoch: 3, hash: null }));
    assert.deepEqual([m.confirmedLow, m.hash, m.epoch], [7, null, 3]);
    const h = decodeInputsV2(lenient, encodeInputsV2(lenient, { startLow: 0, confirmedLow: null, inputs: [1], epoch: 3, hash: { low: 8, value: 9 } }));
    assert.deepEqual([h.confirmedLow, h.hash], [null, { low: 8, value: 9 }]);
  });

  test('Confirm: a last row exactly at the head passes; count 64 passes; 65 refuses', () => {
    assert.equal(decodeConfirmV2(lenient, encodeConfirmV2(lenient, { highestInputTick: -1, head: 1, start: 0, rows: [[1], [2]] }), 1).rows.length, 2);
    assert.throws(() => decodeConfirmV2(lenient, encodeConfirmV2(lenient, { highestInputTick: -1, head: 0, start: 0, rows: [[1], [2]] }), 1), ModelErrorV2);
    const rows = (n: number): number[][] => Array.from({ length: n }, () => [1]);
    assert.equal(decodeConfirmV2(lenient, encodeConfirmV2(lenient, { highestInputTick: -1, head: 100, start: 0, rows: rows(64) }), 1).rows.length, 64);
    assert.throws(() => decodeConfirmV2(lenient, encodeConfirmV2(lenient, { highestInputTick: -1, head: 100, start: 0, rows: rows(65) }), 1), ModelErrorV2);
    const noRows = encodeConfirmV2(lenient, { highestInputTick: -1, head: -1, start: 9, rows: [] });
    assert.equal(decodeConfirmV2(lenient, noRows, 1).start, 9, 'an empty Confirm judges no row against the head');
  });

  test('Welcome: both ends of each range pass', () => {
    const w = { tickRate: 1000, snapshotEveryTicks: 1, serverTick: 5, simId: SIM, maxWorldEntities: 2 ** 20 };
    assert.deepEqual(decodeWelcomeV2(encodeWelcomeV2(w)), w);
    assert.equal(decodeWelcomeV2(encodeWelcomeV2({ ...w, tickRate: 1, maxWorldEntities: 1 })).maxWorldEntities, 1);
    assert.throws(() => decodeWelcomeV2(encodeWelcomeV2({ ...w, snapshotEveryTicks: 0 })), ModelErrorV2);
    assert.throws(() => decodeWelcomeV2(encodeWelcomeV2({ ...w, tickRate: 1001 })), ModelErrorV2);
  });

  test('Input: exactly 16 inputs pass; a view at exactly 2^20 − 1 away encodes, 2^20 refuses', () => {
    const inputs = new Array<number>(16).fill(1);
    const views = inputs.map((_, i) => 1000 + i * 256);
    assert.equal(decodeInputV2(lenient, encodeInputV2(lenient, { newestSeqLow: 1, inputs, ackLow: 5, ack: 5, views, viewless: 0 })).inputs.length, 16);
    assert.throws(() => encodeInputV2(lenient, { newestSeqLow: 1, inputs: new Array<number>(17).fill(1), ackLow: null, views: [], viewless: 17 }), ModelErrorV2);
    const at = (anchor: number): Uint8Array => encodeInputV2(lenient, { newestSeqLow: 1, inputs: [1], ackLow: 0, ack: 0, views: [-anchor], viewless: 0 });
    assert.equal(decodeInputV2(lenient, at(2 ** 20 - 1)).anchor, 2 ** 20 - 1);
    assert.throws(() => at(2 ** 20));
    assert.throws(() => encodeInputV2(lenient, { newestSeqLow: 1, inputs: [1, 2], ackLow: 0, ack: 0, views: [-(2 ** 20) - 256, 0], viewless: 0 }));
    assert.equal(decodeInputV2(lenient, encodeInputV2(lenient, { newestSeqLow: 1, inputs: [1, 2], ackLow: 0, ack: 0, views: [-(2 ** 20) + 1 - 256, 0], viewless: 0 })).ds[0], 2 ** 20 - 1);
    assert.throws(() => encodeInputV2(lenient, { newestSeqLow: 1, inputs: [1, 2], ackLow: 0, ack: 0, views: [0], viewless: 0 }), ModelErrorV2);
    // The anchor reads against the whole ack, past 2^16.
    const far = decodeInputV2(lenient, encodeInputV2(lenient, { newestSeqLow: 1, inputs: [1], ackLow: 4, ack: 65_540, views: [65_540 * 256 - 10], viewless: 0 }));
    assert.deepEqual([far.anchor, far.viewsFor(65_540)], [10, [65_540 * 256 - 10]]);
  });
});

/** A lockstep server stepped one tick at a time, at 1,000 Hz, with a link that accepts anything. */
function ticking(clients = 1) {
  let now = 0;
  const closes: string[] = [];
  const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 1000, seed: 1, now: () => now, simId: SIM, maxLeadTicks: 2000, onModelClose: (id, c) => closes.push(`${id}:${c.reason}:${c.which}`) });
  for (let i = 1; i <= clients; i++) server.join(i, { sendReliable: () => {}, sendUnreliable: () => {} });
  const to = (head: number): void => {
    for (; server.headTick < head; ) {
      now += 500;
      if (now - 500 > 0 && head - server.headTick < 400) now -= 500 - (head - server.headTick);
      server.update(now);
    }
    assert.equal(server.headTick, head);
  };
  return { server, closes, to };
}

describe('P.8: the lockstep tick window, to its exact tick', () => {
  test('the head at exactly 2^14 past the join tick stays; one more closes exhausted (4)', () => {
    const s = ticking();
    s.to(2 ** 14 - 1);
    assert.deepEqual(s.closes, [], 'join tick −1, head 16,383: exactly 2^14 past');
    s.to(2 ** 14);
    assert.deepEqual(s.closes, ['1:exhausted:4']);
    assert.equal(s.server.playerStats(1), undefined);
  });

  test('a confirmedTick moves the base; only an applied one does', () => {
    const s = ticking();
    s.to(1000);
    const inputs = (confirmedLow: number | null, epoch: number): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: 1000, confirmedLow, inputs: [], epoch, hash: null });
    s.server.receive(1, inputs(1000, 0));
    s.to(1000 + 2 ** 14);
    assert.deepEqual(s.closes, []);
    s.to(1001 + 2 ** 14);
    assert.deepEqual(s.closes, ['1:exhausted:4']);
  });

  test('V7, ls1: an older epoch\'s Inputs moves no ack and no base, and skips its range checks', () => {
    const b = { sent: 0 };
    let now = 0;
    const closes: string[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 1000, seed: 1, now: () => now, simId: SIM, maxLeadTicks: 2000, onModelClose: (_i, c) => closes.push(c.reason) });
    server.join(1, { sendReliable: () => void b.sent++, sendUnreliable: () => {} });
    server.update(0);
    now = 500;
    server.update(now);
    const head = server.headTick;
    // A wrong hash at epoch 0: a resync, epoch 1.
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head, confirmedLow: head, inputs: [], epoch: 0, hash: { low: head - (head % 500), value: 1 } }));
    assert.equal(server.playerStats(1)!.resyncs, 1);
    const stale = server.counters.stale_epoch;
    // confirmedLow 0xffff and hash 0xffff at a low T would be FATAL at the current epoch; here they are skipped.
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head, confirmedLow: 0xffff, inputs: [], epoch: 0, hash: { low: 0xffff, value: 1 } }));
    assert.equal(server.counters.stale_epoch, stale + 1);
    assert.throws(() => server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head, confirmedLow: 0xffff, inputs: [], epoch: 1, hash: null })), ModelErrorV2);
    // Its startLow and inputs are processed.
    const inputAt = head + 5;
    const beforeRejected = server.playerStats(1)!.rejectedInputs;
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: inputAt, confirmedLow: head, inputs: [botInput(0, 1)], epoch: 0, hash: null }));
    assert.equal(server.playerStats(1)!.rejectedInputs, beforeRejected);
    assert.throws(() => server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0xffff, confirmedLow: null, inputs: [], epoch: 0, hash: null })), ModelErrorV2, 'startLow stays judged');
    // The stale ack moved no base: the window still counts from the last current-epoch ack, `head`.
    for (; server.headTick < 1000; ) {
      now += 100;
      server.update(now);
    }
    const later = server.headTick;
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: later, confirmedLow: later, inputs: [], epoch: 0, hash: null }));
    for (; server.headTick < head + 2 ** 14 - 2000; ) {
      now += 900;
      server.update(now);
    }
    while (closes.length === 0 && server.headTick < head + 2 ** 14 + 500) {
      now += 1;
      server.update(now);
    }
    assert.deepEqual(closes, ['exhausted']);
    assert.equal(server.headTick, head + 2 ** 14 + 1, 'closed one past 2^14 from the current-epoch ack: a stale ack moved nothing');
  });

  test('an ack beyond the head is FATAL; at the head it passes', () => {
    const s = ticking();
    s.to(100);
    const at = (low: number): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: 100, confirmedLow: low, inputs: [], epoch: 0, hash: null });
    s.server.receive(1, at(100));
    assert.throws(() => s.server.receive(1, at(101)), ProtocolError);
  });

  test('an input at exactly the lead passes; one past it is rejected and counted', () => {
    const s = ticking();
    s.to(100);
    s.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 100 + 2000, confirmedLow: null, inputs: [botInput(0, 1)], epoch: 0, hash: null }));
    assert.equal(s.server.playerStats(1)!.rejectedInputs, 0);
    s.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 101 + 2000, confirmedLow: null, inputs: [botInput(0, 1)], epoch: 0, hash: null }));
    assert.equal(s.server.playerStats(1)!.rejectedInputs, 1);
  });

  test('a hash for a tick not yet committed, or off the interval, compares nothing; a right one no resync', () => {
    const s = ticking();
    s.to(1000);
    const hash = (low: number, value: number): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: 1000, confirmedLow: 1000, inputs: [], epoch: 0, hash: { low, value } });
    s.server.receive(1, hash(1500, 1)); // beyond the head
    s.server.receive(1, hash(501, 1)); // off the 500-tick interval
    assert.equal(s.server.playerStats(1)!.desyncs, 0);
    s.server.receive(1, hash(500, 1));
    assert.equal(s.server.playerStats(1)!.desyncs, 1);
  });

  test('the State\'s first epoch is 0, a resync\'s the next; a rejoin after leave starts again', () => {
    const states: Uint8Array[] = [];
    let now = 0;
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => now, simId: SIM, onModelClose: () => {} });
    const link = { sendReliable: (b: Uint8Array) => void states.push(b), sendUnreliable: () => {} };
    server.join(1, link);
    server.update(0);
    now = 1000;
    server.update(now);
    const head = server.headTick;
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head, confirmedLow: head, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 1 } }));
    assert.deepEqual(states.map((b) => decodeStateV2(arenaSim, b).epoch), [0, 1]);
    assert.equal(decodeStateV2(arenaSim, states[0]!).reason, 0);
    assert.equal(decodeStateV2(arenaSim, states[1]!).reason, 1);
    server.leave(1);
    server.join(1, link);
    assert.equal(decodeStateV2(arenaSim, states[2]!).epoch, 0);
  });

  test('wrong messages are FATAL; an unknown client is ignored', () => {
    const s = ticking();
    assert.throws(() => s.server.receive(1, new Uint8Array([0x10])), ModelErrorV2);
    s.server.receive(9, new Uint8Array([0x10]));
  });
});

describe('P.8: the client echoes, and refuses', () => {
  const started = () => {
    const sent: Uint8Array[] = [];
    const closes: string[] = [];
    const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(b) }, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: (x) => closes.push(x.reason) });
    const state = (epoch: number, tick: number, reason = 0): Uint8Array => encodeStateV2(arenaSim, { reason, epoch, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) });
    return { c, sent, closes, state };
  };

  test('Inputs carry the applied epoch, 16-bit ticks, and confirmed only once there is one', () => {
    const f = started();
    f.c.receive(f.state(4, 70_000), 0);
    f.c.update(100, () => botInput(0, 1));
    const m = decodeInputsV2(arenaInputCodec, f.sent.at(-1)!);
    assert.equal(m.epoch, 4);
    assert.equal(m.confirmedLow, 70_000 - 65_536);
    assert.ok(m.startLow < 65_536);
    const fresh = started();
    fresh.c.receive(fresh.state(0, -1), 0);
    fresh.c.update(100, () => botInput(0, 1));
    assert.equal(decodeInputsV2(arenaInputCodec, fresh.sent.at(-1)!).confirmedLow, null);
  });

  test('a Confirm before the State is dropped unread; another first byte is FATAL', () => {
    const f = started();
    f.c.receive(new Uint8Array([0x12, 0xff, 0xff]), 0);
    assert.equal(f.c.isStarted, false);
    assert.throws(() => f.c.receive(new Uint8Array([0x13]), 0), ModelErrorV2);
    f.c.receive(f.state(0, -1), 0);
    assert.throws(() => f.c.receive(new Uint8Array([0x12, 0xff, 0xff]), 0), ModelErrorV2);
  });

  test('after `incompatible` nothing more is read', () => {
    const f = started();
    const other = encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: new Uint8Array(32).fill(9), slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: -1, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) });
    f.c.receive(other, 0);
    assert.deepEqual(f.closes, ['incompatible']);
    f.c.receive(f.state(0, -1), 0);
    assert.equal(f.c.isStarted, false);
    f.c.receive(new Uint8Array([0x13]), 0);
    assert.deepEqual(f.closes, ['incompatible']);
  });

  test('a hash report goes out its 3 times, and a refused send does not spend one', () => {
    const refusing = { on: false };
    const sent: Uint8Array[] = [];
    const c = new LockstepClientV2<ArenaState, ArenaInput>({
      sim: arenaSim,
      link: {
        sendReliable: () => {},
        sendUnreliable: (b) => {
          if (refusing.on) throw new (class extends SendRefusal {})('backpressure', 'full');
          sent.push(b);
        },
      },
      linkStats: () => ({ rttMs: 20, rttVarMs: 1 }),
      simId: SIM,
      onModelClose: () => {},
    });
    c.receive(encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 1, tick: -1, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) }), 0);
    (c as unknown as { pendingHash: { tick: number; value: number; sendsLeft: number } }).pendingHash = { tick: 7, value: 9, sendsLeft: 3 };
    refusing.on = true;
    c.update(100, () => botInput(0, 1));
    assert.equal((c as unknown as { pendingHash: { sendsLeft: number } }).pendingHash.sendsLeft, 3);
    refusing.on = false;
    let t = 100;
    for (let i = 0; i < 3; i++) {
      t += 60;
      c.update(t, () => botInput(0, 1));
      assert.deepEqual(decodeInputsV2(arenaInputCodec, sent.at(-1)!).hash, { low: 7, value: 9 });
    }
    t += 60;
    c.update(t, () => botInput(0, 1));
    assert.equal(decodeInputsV2(arenaInputCodec, sent.at(-1)!).hash, null);
  });
});

/** A replication server stepped to an exact tick. */
function replicating(pickups = 0) {
  let now = 0;
  const closes: string[] = [];
  const contexts: { view: number; tick: number }[] = [];
  const game = new ArenaGame({ pickups });
  const apply = game.applyInput.bind(game);
  (game as unknown as { applyInput: (id: number, i: ArenaInput, ctx: { viewTick: number; tick: number; repeated: boolean }) => void }).applyInput = (id, i, ctx) => {
    if (!ctx.repeated) contexts.push({ view: ctx.viewTick, tick: ctx.tick });
    (apply as (id: number, i: ArenaInput, ctx: unknown) => void)(id, i, ctx);
  };
  const server = new ReplicationServerV2<ArenaInput>({ game, now: () => now, simId: SIM, maxWorldEntities: 100, maxRewindTicks: 8, onModelClose: (id, c) => closes.push(`${id}:${c.reason}:${c.which}`) });
  server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
  const to = (tick: number): void => {
    while (server.currentTick < tick) {
      now += 1000 / 60;
      server.update(now);
    }
  };
  return { server, closes, contexts, to };
}

describe('P.8: the replication tick window and the views', () => {
  test('the tick at exactly 2^15 past the join stays; one more closes exhausted (4)', () => {
    const s = replicating();
    s.to(2 ** 15 - 1);
    assert.deepEqual(s.closes, []);
    s.to(2 ** 15);
    assert.deepEqual(s.closes, ['1:exhausted:4']);
  });

  test('an applied ack moves the base; a smaller one never moves it back', () => {
    const s = replicating();
    s.to(1000);
    const input = (seq: number, ack: number): Uint8Array => encodeInputV2(arenaInputCodec, { newestSeqLow: seq, inputs: [], ackLow: ack, views: [], viewless: 0 });
    s.server.receive(1, input(1, 1000));
    s.server.receive(1, input(2, 500));
    s.to(1000 + 2 ** 15);
    assert.deepEqual(s.closes, []);
    s.to(1001 + 2 ** 15);
    assert.deepEqual(s.closes, ['1:exhausted:4']);
  });

  test('a view at exactly the tick and exactly the bound passes uncounted; a step past each is replaced and counted', () => {
    const s = replicating();
    s.to(100);
    const T = s.server.currentTick;
    const send = (seq: number, view: number): void => s.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: seq, inputs: [botInput(0, 1)], ackLow: T, ack: T, views: [view], viewless: 0 }));
    const next = T + 1; // the tick the next input applies at
    send(1, next * 256);
    s.to(next);
    assert.equal(s.server.counters.view_future, 0);
    assert.equal(s.contexts.at(-1)!.view, next);
    send(2, (next + 1) * 256 + 1);
    s.to(next + 1);
    assert.equal(s.server.counters.view_future, 1);
    assert.equal(s.contexts.at(-1)!.view, next + 1);
    send(3, (next + 2 - 8) * 256);
    s.to(next + 2);
    assert.equal(s.server.counters.view_bounded, 0);
    assert.equal(s.contexts.at(-1)!.view, next + 2 - 8);
    send(4, (next + 3 - 8) * 256 - 1);
    s.to(next + 3);
    assert.equal(s.server.counters.view_bounded, 1);
    assert.equal(s.contexts.at(-1)!.view, next + 3 - 8);
  });

  test('a run of two non-zero d is unsteady; one is not', () => {
    const s = replicating();
    s.to(100);
    const T = s.server.currentTick;
    const run = (seq: number, views: number[]): Uint8Array => encodeInputV2(arenaInputCodec, { newestSeqLow: seq, inputs: views.map((_, i) => botInput(0, i)), ackLow: T, ack: T, views, viewless: 0 });
    s.server.receive(1, run(10, [1000, 1256, 1512 + 5]));
    assert.equal(s.server.counters.view_unsteady, 0);
    s.server.receive(1, run(20, [1000, 1256 + 3, 1512 + 9]));
    assert.equal(s.server.counters.view_unsteady, 1);
  });

  test('newestSeq: each copy applies once, oldest first; a count over newest + 1 underflows, FATAL', () => {
    const s = replicating();
    s.to(10);
    assert.throws(() => s.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 0, inputs: [botInput(0, 1), botInput(0, 2)], ackLow: null, views: [], viewless: 2 })), ModelErrorV2);
    s.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 1, inputs: [botInput(0, 1), botInput(0, 2)], ackLow: null, views: [], viewless: 2 }));
    s.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 1, inputs: [botInput(0, 1), botInput(0, 2)], ackLow: null, views: [], viewless: 2 }));
    s.to(14);
    assert.equal(s.contexts.length, 2);
    assert.equal(s.server.counters.view_none, 2);
  });

  test('an ack before the first tick is FATAL; a first byte other than Input too; an unknown client is ignored', () => {
    let now = 0;
    const server = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({}), now: () => now, simId: SIM, maxWorldEntities: 10, onModelClose: () => {} });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
    assert.throws(() => server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 0, inputs: [], ackLow: 0, views: [], viewless: 0 })), ModelErrorV2);
    assert.throws(() => server.receive(1, new Uint8Array([0x22])), ModelErrorV2);
    server.receive(2, new Uint8Array([0x22]));
    now = 100;
    server.update(now);
  });

  test('a world cap and simId of the wrong size are refused at construction', () => {
    const make = (o: object): unknown => new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({}), now: () => 0, simId: SIM, maxWorldEntities: 10, onModelClose: () => {}, ...o });
    assert.throws(() => make({ maxWorldEntities: 0 }));
    assert.throws(() => make({ maxWorldEntities: 8193 }));
    assert.ok(make({ maxWorldEntities: 8192 }));
    assert.throws(() => make({ simId: new Uint8Array(31) }));
  });
});

describe('P.8: the replication client', () => {
  const started = (over: object = {}) => {
    const sent: Uint8Array[] = [];
    const closes: string[] = [];
    const c = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(b) }, simId: SIM, maxWorldEntities: 100, onModelClose: (x) => closes.push(x.reason), ...over });
    c.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId: SIM, maxWorldEntities: 100 }), 0);
    return { c, sent, closes };
  };
  const snapshot = (tick: number, seq = 0): Uint8Array => new ByteWriter(16).u8(0x22).varU(tick).varU(0).varU(seq).varU(0).varU(0).finish();

  test('V6: a duplicate, stale or missing-baseline Snapshot is dropped with its body unparsed', () => {
    const f = started();
    f.c.receive(snapshot(200), 0);
    const garbageBody = (tick: number, baseline: number): Uint8Array => new Uint8Array([...new ByteWriter(8).u8(0x22).varU(tick).varU(baseline + 1).varU(0).finish(), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    f.c.receive(garbageBody(200, -1), 1); // held
    f.c.receive(garbageBody(50, -1), 1); // 128 or more behind
    assert.equal(f.c.stats.snapshotsStale, 1);
    f.c.receive(garbageBody(201, 150), 1); // no such baseline
    assert.equal(f.c.stats.missingBaseline, 1);
    assert.throws(() => f.c.receive(garbageBody(202, -1), 1), ModelErrorV2, 'a parsed body is judged');
  });

  test('the stall: exactly 5,000 ms after the last new snapshot closes, a re-delivered one does not reset it', () => {
    const f = started();
    f.c.receive(snapshot(10), 1000);
    f.c.receive(snapshot(10), 3000);
    f.c.update(5999, () => botInput(0, 1));
    assert.deepEqual(f.closes, []);
    f.c.update(6000, () => botInput(0, 1));
    assert.deepEqual(f.closes, ['stalled']);
    f.c.update(7000, () => botInput(0, 1));
    assert.deepEqual(f.closes, ['stalled'], 'closed once');
  });

  test('before Welcome a Snapshot is dropped, and nothing counts toward a stall; another first byte is FATAL', () => {
    const closes: string[] = [];
    const c = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: () => {} }, simId: SIM, maxWorldEntities: 100, onModelClose: (x) => closes.push(x.reason) });
    c.receive(new Uint8Array([0x22, 0xff]), 0);
    c.update(100_000, () => botInput(0, 1));
    assert.deepEqual(closes, []);
    assert.throws(() => c.receive(new Uint8Array([0x23]), 0), ModelErrorV2);
  });

  test('Welcome\'s cap equal to the client\'s limit passes; one above it is `incompatible`', () => {
    const f = started({ maxWorldEntities: 100 });
    assert.equal(f.c.isStarted, true);
    const g = started({ maxWorldEntities: 99 });
    assert.deepEqual(g.closes, ['incompatible']);
  });

  test('a Welcome\'s smaller cap governs the snapshots that follow', () => {
    const c = started({ maxWorldEntities: 100 }).c;
    c.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId: SIM, maxWorldEntities: 1 }), 0);
    const w = new ByteWriter(64).u8(0x22).varU(1).varU(0).varU(0).varU(0).varU(2);
    for (const id of [1, 2]) w.varU(id).varU(3).varU(2).varI(1);
    assert.throws(() => c.receive(w.finish(), 1), ModelErrorV2);
  });

  test('an input\'s view: none before a snapshot, in every copy; the steady 256 after; a change at most once in 16', () => {
    const f = started();
    f.c.update(50, () => botInput(0, 1));
    f.c.update(100, () => botInput(0, 1));
    const before = decodeInputV2(arenaInputCodec, f.sent.at(-1)!);
    assert.equal(before.ackLow, null);
    assert.equal(before.viewless, before.inputs.length);
    f.c.receive(snapshot(100), 100);
    f.c.update(150, () => botInput(0, 1));
    const mixed = decodeInputV2(arenaInputCodec, f.sent.at(-1)!);
    assert.equal(mixed.ackLow, 100);
    assert.ok(mixed.viewless > 0 && mixed.viewless < mixed.inputs.length);
    const holder = f.c as unknown as { renderTick: number | undefined };
    let t = 150;
    let tick = 100;
    let changes = 0;
    let previous: number[] = [];
    for (let i = 0; i < 80; i++) {
      t += 17;
      tick += 1;
      holder.renderTick = tick + (i % 7) * 5; // a jittering renderer
      f.c.receive(snapshot(tick), t);
      f.c.update(t, () => botInput(0, 1));
      const m = decodeInputV2(arenaInputCodec, f.sent.at(-1)!);
      assert.ok(m.ds.filter((d) => d !== 0).length <= 1, `a run with ${m.ds.filter((d) => d !== 0).length} changes`);
      previous = m.viewsFor(tick);
      if (m.ds.some((d) => d !== 0)) changes++;
    }
    assert.ok(changes > 0, 'the claimed view does follow a real delay change');
    assert.equal(f.closes.length, 0);
    assert.ok(previous.length > 0);
  });

  test('V8: a view too far from its ack to encode closes `stalled`', () => {
    const f = started();
    f.c.receive(snapshot(100), 0);
    Object.assign(f.c, { claimedView: 100 * 256 + 2 ** 21, inputsSinceViewChange: 0 });
    f.c.update(50, () => botInput(0, 1));
    f.c.update(70, () => botInput(0, 1));
    assert.deepEqual(f.closes, ['stalled']);
  });
});

describe('P.8 at the sites the mutant sweep found unpinned: lockstep, server', () => {
  const hidden = <T>(x: unknown): T => x as T;
  const inputsOf = (head: number, over: Partial<Parameters<typeof encodeInputsV2>[1]> = {}): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: head & 0xffff, confirmedLow: null, inputs: [], epoch: 0, hash: null, ...over });
  type SendState = { sendState: (p: unknown, reason: number, now: number) => void; byClient: Map<number, unknown> };

  test('a confirmedTick of 0 is an acknowledgement: it moves the base below the join tick', () => {
    const s = ticking();
    s.to(5);
    s.server.leave(1);
    s.server.join(2, { sendReliable: () => {}, sendUnreliable: () => {} });
    s.server.receive(2, inputsOf(5, { confirmedLow: 0 }));
    s.to(2 ** 14);
    assert.deepEqual(s.closes, []);
    s.to(2 ** 14 + 1);
    assert.deepEqual(s.closes, ['2:exhausted:4']);
  });

  test('an input for a tick already held is not queued again', () => {
    const s = ticking();
    s.to(10);
    const input = botInput(0, 1);
    s.server.receive(1, inputsOf(11, { inputs: [input] }));
    s.server.receive(1, inputsOf(11, { inputs: [input] }));
    const player = hidden<{ byClient: Map<number, { pending: unknown[]; highestTick: number }> }>(s.server).byClient.get(1)!;
    assert.equal(player.pending.length, 1);
    assert.equal(player.highestTick, 11);
  });

  test('a hash at exactly the head is compared', () => {
    const s = ticking();
    s.to(1000);
    s.server.receive(1, inputsOf(1000, { confirmedLow: 1000, hash: { low: 1000, value: 1 } }));
    assert.equal(s.server.playerStats(1)!.desyncs, 1);
  });

  test('while a resync is pending a hash at exactly its tick is ignored; a later one compares', () => {
    const s = ticking();
    s.to(1000);
    s.server.receive(1, inputsOf(1000, { confirmedLow: 1000, hash: { low: 500, value: 1 } }));
    assert.equal(s.server.playerStats(1)!.desyncs, 1);
    assert.equal(s.server.playerStats(1)!.resyncs, 1);
    s.server.receive(1, inputsOf(1000, { confirmedLow: 1000, epoch: 1, hash: { low: 1000, value: 1 } }));
    assert.equal(s.server.playerStats(1)!.desyncs, 1, 'the resync State carries tick 1000');
    s.to(1500);
    s.server.receive(1, inputsOf(1500, { confirmedLow: 1500, epoch: 1, hash: { low: 1500, value: 1 } }));
    assert.equal(s.server.playerStats(1)!.desyncs, 2);
  });

  test('epoch: 2^31 − 1 is the last sent; the next closes exhausted (3) and sends nothing', () => {
    const states: Uint8Array[] = [];
    const closes: string[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => 0, simId: SIM, onModelClose: (id, c) => closes.push(`${id}:${c.reason}:${c.which}`) });
    server.join(1, { sendReliable: (b) => void states.push(b), sendUnreliable: () => {} });
    hidden<{ extras: Map<number, { epoch: number }> }>(server).extras.get(1)!.epoch = 2 ** 31 - 2;
    const inner = hidden<SendState>(server);
    const resync = (): void => inner.sendState(inner.byClient.get(1), 1, 0);
    resync();
    assert.equal(decodeStateV2(arenaSim, states.at(-1)!).epoch, 2 ** 31 - 1);
    assert.deepEqual(closes, []);
    const count = states.length;
    resync();
    assert.equal(states.length, count);
    assert.deepEqual(closes, ['1:exhausted:3']);
  });

  test('a State drops what was pending at or before its tick', () => {
    const s = ticking();
    s.to(10);
    const player = hidden<{ byClient: Map<number, { pending: { tick: number }[] }> }>(s.server).byClient.get(1)!;
    player.pending = [{ tick: 10 }, { tick: 11 }];
    hidden<SendState>(s.server).sendState(player, 1, 0);
    assert.deepEqual(player.pending.map((e) => e.tick), [11]);
  });

  test('resendPausedState sends only a paused State, of a client it knows', () => {
    const states: Uint8Array[] = [];
    let floor = false;
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => 0, simId: SIM, onModelClose: () => {}, onFloor: () => floor });
    server.join(1, { sendReliable: (b) => void states.push(b), sendUnreliable: () => {} });
    const joined = states.length;
    server.resendPausedState(1);
    server.resendPausedState(9);
    assert.equal(states.length, joined, 'nothing is paused');
    floor = true;
    const inner = hidden<SendState>(server);
    inner.sendState(inner.byClient.get(1), 1, 0);
    assert.equal(states.length, joined);
    floor = false;
    server.resendPausedState(1);
    assert.equal(states.length, joined + 1);
  });

  test('a State the floor paused retries past 3 s and not at exactly it', () => {
    // The link refused it too (`deferred`): with nothing owed it would go at once.
    let now = 0;
    let floor = false;
    const attempts: number[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => now, simId: SIM, onModelClose: () => {}, onFloor: () => floor });
    server.join(1, { sendReliable: () => void attempts.push(now), sendUnreliable: () => {} });
    const inner = hidden<SendState>(server);
    const player = inner.byClient.get(1) as { resyncPending: boolean };
    player.resyncPending = false;
    floor = true;
    inner.sendState(player, 1, 0);
    (inner as unknown as { extras: Map<number, { deferred: boolean }> }).extras.get(1)!.deferred = true;
    floor = false;
    now = 3000;
    server.update(now);
    assert.deepEqual(attempts, [0]);
    now = 3001;
    server.update(now);
    assert.deepEqual(attempts, [0, 3001]);
  });

  test('a deferred State retries past 3 s and not at exactly it, by the update and by a resync', () => {
    let now = 0;
    let refuse = true;
    const attempts: number[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => now, simId: SIM, onModelClose: () => {} });
    server.join(1, {
      sendReliable: () => {
        attempts.push(now);
        if (refuse && attempts.length > 1) throw new SendRefusal('backpressure', 'full');
      },
      sendUnreliable: () => {},
    });
    const inner = hidden<SendState>(server);
    const player = inner.byClient.get(1) as { resyncPending: boolean };
    player.resyncPending = false;
    now = 1000;
    server.update(now);
    inner.sendState(player, 1, now);
    assert.deepEqual(attempts, [0, 1000]);
    player.resyncPending = false;
    now = 4000;
    inner.sendState(player, 1, now);
    assert.equal(attempts.length, 2, 'a resync at exactly 3 s does not retry early');
    server.update(now);
    assert.equal(attempts.length, 2, 'nor does the update');
    refuse = false;
    now = 4001;
    server.update(now);
    assert.equal(attempts.length, 3);
  });
});

describe('P.8 at the sites the mutant sweep found unpinned: clients and codecs', () => {
  test('a client sends its newest input, and confirmed tick 0', () => {
    const sent: Uint8Array[] = [];
    const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(b) }, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: () => {} });
    c.receive(encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: 0, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) }), 0);
    c.update(100, () => botInput(0, 1));
    const m = decodeInputsV2(arenaInputCodec, sent.at(-1)!);
    assert.equal(m.confirmedLow, 0, 'tick 0 is confirmed');
    const inner = c as unknown as { highestInputTick: number };
    assert.equal(m.startLow + m.inputs.length - 1, inner.highestInputTick);
  });

  test('newestSeq: the largest allowed passes, one more refuses', () => {
    assert.equal(reconstructSeq(MAX_INPUT_SEQ_V2 % 65536, MAX_INPUT_SEQ_V2 - 1), MAX_INPUT_SEQ_V2);
    assert.throws(() => reconstructSeq((MAX_INPUT_SEQ_V2 + 1) % 65536, MAX_INPUT_SEQ_V2), (e: unknown) => e instanceof ModelErrorV2 && e.code === 'tick_range');
  });

  test('a view-run mask bit at exactly m − 1 is `range`', () => {
    const head = [0x21, 1, 0, 2 * 2 + 1, 0b11, 1, 2, 10, 0]; // count 2, hasAck, run of 2, ackLow 10
    assert.throws(() => decodeInputV2(lenient, new Uint8Array([...head, 2 * 2, 0, 2])), (e: unknown) => e instanceof ModelErrorV2 && e.code === 'range');
  });

  const body = (despawns: number[], updates: number[]): ByteReader => {
    const w = new ByteWriter(1 << 16).varU(despawns.length);
    for (const d of despawns) w.varU(d);
    w.varU(updates.length);
    for (const id of updates) w.varU(id).varU(1).varU(0);
    return new ByteReader(w.finish());
  };
  const noFields = [0] as unknown as Parameters<typeof applySnapshotBodyV2>[2];

  test('a snapshot of exactly 4,096 despawns or updates passes; one more is `range`', () => {
    const base = new Map(Array.from({ length: 4097 }, (_, i) => [i, { type: 0, fields: new Int32Array(0) }] as const));
    const ids = Array.from({ length: 4097 }, (_, i) => i);
    const range = (e: unknown): boolean => e instanceof ModelErrorV2 && e.code === 'range';
    assert.equal(applySnapshotBodyV2(body(ids.slice(0, 4096), []), base, noFields, 5000).size, 1);
    assert.throws(() => applySnapshotBodyV2(body(ids, []), base, noFields, 5000), range);
    assert.equal(applySnapshotBodyV2(body([], ids.slice(0, 4096)), new Map(), noFields, 5000).size, 4096);
    assert.throws(() => applySnapshotBodyV2(body([], ids), new Map(), noFields, 5000), range);
  });

  test('a field mask of exactly 2^fields is `range`', () => {
    const twoFields = [2] as unknown as Parameters<typeof applySnapshotBodyV2>[2];
    const entity = new ByteReader(new ByteWriter(16).varU(0).varU(1).varU(1).varU(4 * 2 + 1).varU(0).finish());
    assert.throws(() => applySnapshotBodyV2(entity, new Map(), twoFields, 10), (e: unknown) => e instanceof ModelErrorV2 && e.code === 'range');
  });

  test('replication: the base follows each larger ack, not only the first', () => {
    const s = replicating();
    s.to(1000);
    const input = (seq: number, ack: number): Uint8Array => encodeInputV2(arenaInputCodec, { newestSeqLow: seq, inputs: [], ackLow: ack, views: [], viewless: 0 });
    s.server.receive(1, input(1, 500));
    s.server.receive(1, input(2, 1000));
    s.to(1000 + 2 ** 15);
    assert.deepEqual(s.closes, []);
  });

  test('replication client: tick 0 is a snapshot held and an ack; a view moves at exactly 256 off, and at exactly the 16th input', () => {
    const sent: Uint8Array[] = [];
    const c = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(b) }, simId: SIM, maxWorldEntities: 100, onModelClose: () => {} });
    c.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId: SIM, maxWorldEntities: 100 }), 0);
    c.receive(new ByteWriter(16).u8(0x22).varU(0).varU(0).varU(0).varU(0).varU(0).finish(), 0);
    const holder = c as unknown as { renderTick: number | undefined; claimedView: number | null; inputsSinceViewChange: number; newPendingInput: (seq: number, input: ArenaInput) => { view: number | null } };
    holder.renderTick = 0;
    assert.equal(holder.newPendingInput(1, botInput(0, 1)).view, 0, 'tick 0 is held, so the input has a view');
    c.update(50, () => botInput(0, 1));
    c.update(100, () => botInput(0, 1));
    assert.equal(decodeInputV2(arenaInputCodec, sent.at(-1)!).ackLow, 0, 'tick 0 is an ack');
    const steady = (claimed: number, actualTicks: number, spacedBy: number): number | null => {
      holder.claimedView = claimed;
      holder.inputsSinceViewChange = spacedBy;
      holder.renderTick = actualTicks;
      return holder.newPendingInput(9, botInput(0, 1)).view;
    };
    // Each call claims 256 more; `actual` is 256 × ticks.
    assert.equal(steady(0, 2, 15), 512, 'exactly 256 off, at the 16th: it moves');
    assert.equal(steady(0, 2, 14), 256, 'at the 15th it stays');
    assert.equal(steady(0, 1.75, 15), 256, 'under 256 off it stays');
  });
});

/** A SendErrorV2 lookalike base, so the refusal test reads as the link's. */
import { SendErrorV2 as SendRefusal } from '../../src/net/reliable-v2.ts';

describe('W12-R2-5: the models’ arithmetic', () => {
  const hiddenOf = <T>(x: unknown): T => x as T;

  test('lockstep: inputs land on consecutive ticks, and those past the lead are counted exactly', () => {
    const s = ticking();
    s.to(10);
    const input = botInput(0, 1);
    s.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 11, confirmedLow: null, inputs: [input, input, input], epoch: 0, hash: null }));
    const player = hiddenOf<{ byClient: Map<number, { pending: { tick: number }[] }> }>(s.server).byClient.get(1)!;
    assert.deepEqual(player.pending.map((e) => e.tick), [11, 12, 13]);
    const q = ticking();
    q.to(10);
    q.server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 10 + 2000 - 1, confirmedLow: null, inputs: [input, input, input, input], epoch: 0, hash: null }));
    assert.equal(q.server.playerStats(1)!.rejectedInputs, 2, 'at the lead, one over: two of four');
  });

  test('a floor-paused State retries by the time since it was last sent, far from 0', () => {
    // The link refused it too (`deferred`): with nothing owed it would go at once.
    let now = 1000;
    let floor = false;
    const attempts: number[] = [];
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => now, simId: SIM, onModelClose: () => {}, onFloor: () => floor });
    server.join(1, { sendReliable: () => void attempts.push(now), sendUnreliable: () => {} });
    const inner = hiddenOf<{ sendState: (p: unknown, reason: number, at: number) => void; byClient: Map<number, { resyncPending: boolean }> }>(server);
    const player = inner.byClient.get(1)!;
    player.resyncPending = false;
    floor = true;
    inner.sendState(player, 1, 1000);
    (inner as unknown as { extras: Map<number, { deferred: boolean }> }).extras.get(1)!.deferred = true;
    floor = false;
    now = 4000;
    server.update(now);
    assert.deepEqual(attempts, [1000], 'exactly 3 s since it was last sent');
    now = 4001;
    server.update(now);
    assert.deepEqual(attempts, [1000, 4001]);
  });

  test('lockstep client: an acknowledged input is not sent again', () => {
    const sent: Uint8Array[] = [];
    const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(b) }, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: () => {} });
    c.receive(encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: 0, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1) }), 0);
    c.update(100, () => botInput(0, 1));
    hiddenOf<{ serverAckedInputTick: number }>(c).serverAckedInputTick = 3;
    c.update(200, () => botInput(0, 1));
    assert.equal(decodeInputsV2(arenaInputCodec, sent.at(-1)!).startLow, 4);
  });

  test('replication: a view goes to its own input, past the viewless ones', () => {
    const s = replicating();
    s.to(100);
    const input = botInput(0, 1);
    s.server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 3, inputs: [input, input, input], ackLow: 100, views: [90 * 256, 91 * 256], viewless: 1 }));
    const queue = hiddenOf<{ clients: Map<number, { queue: { seq: number; view: number | null }[] }> }>(s.server).clients.get(1)!.queue;
    assert.deepEqual(queue.map((q) => q.view), [null, 90 * 256, 91 * 256]);
  });

  test('replication: with link stats the view’s floor is the tick less its RTT and the interpolation', () => {
    let now = 0;
    const game = new ArenaGame({ pickups: 0 });
    const server = new ReplicationServerV2<ArenaInput>({ game, now: () => now, simId: SIM, maxWorldEntities: 100, maxRewindTicks: 1000, linkStats: () => ({ rttMs: 100, rttVarMs: 0 }), onModelClose: () => {} });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
    while (server.currentTick < 200) {
      now += 1000 / 60;
      server.update(now);
    }
    const bound = hiddenOf<{ viewBound256: (id: number, tick: number) => number }>(server).viewBound256(1, 200);
    // 100 ms at 60 Hz is 6 ticks (⌈6⌉), and MAX_INTERPOLATION_TICKS is 30.
    assert.equal(bound, (200 - 6 - 30) * 256);
  });

  test('replication client: with no render tick, the view is a snapshot interval behind the newest', () => {
    const c = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: () => {} }, simId: SIM, maxWorldEntities: 100, onModelClose: () => {} });
    c.receive(encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId: SIM, maxWorldEntities: 100 }), 0);
    c.receive(new ByteWriter(16).u8(0x22).varU(100).varU(0).varU(0).varU(0).varU(0).finish(), 0);
    const holder = c as unknown as { newPendingInput: (seq: number, input: ArenaInput) => { view: number | null }; renderTick: number | undefined };
    holder.renderTick = undefined;
    assert.equal(holder.newPendingInput(1, botInput(0, 1)).view, 98 * 256);
  });
});
