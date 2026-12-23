import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError } from '../../src/core/config.ts';
import type { MessageLink } from '../../src/core/types.ts';
import { LockstepClient } from '../../src/lockstep/client.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { ByteWriter } from '../../src/core/bytes.ts';
import { encodeRow } from '../../src/core/runs.ts';
import { LockstepMsg, StateReason } from '../../src/lockstep/messages.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { decodeConfirmV2, decodeInputsV2, decodeStateV2, encodeConfirmV2, encodeInputsV2, encodeStateV2, EPOCH_LIMIT, ModelErrorV2, stateSimIdV2 } from '../../src/lockstep/wire-v2.ts';
import { SendErrorV2 } from '../../src/net/reliable-v2.ts';
import { arenaInputCodec, arenaSim, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';

const simId = new Uint8Array(32).fill(7);
/** A private field or method, read or set by a test that pins it. */
const hidden = <T>(x: unknown): T => x as T;
const foreign = new Uint8Array(32).fill(8);
const sink: MessageLink = { sendReliable: () => {}, sendUnreliable: () => {} };
const neutral = arenaSim.neutralInput;
const TICK_MS = 10;

function clientV2(closes: unknown[] = []): LockstepClientV2<ArenaState, ArenaInput> {
  return new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: sink, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }), simId, onModelClose: (c) => closes.push(c) });
}

function startState(id: Uint8Array, tick: number): Uint8Array {
  return encodeStateV2(arenaSim, { reason: StateReason.Start, epoch: 0, simId: id, slot: 0, playerCount: 1, tickRate: 100, hashInterval: 10, tick, lastInputs: [neutral], state: arenaSim.create(1, 1) });
}

describe('M2-WP15, X4 and finding O: a foreign simId', () => {
  test('closes `incompatible` with zero steps when its state decodes under this sim', () => {
    const closes: unknown[] = [];
    let steps = 0;
    const sim = { ...arenaSim, step: (...a: Parameters<typeof arenaSim.step>): void => { steps++; arenaSim.step(...a); } };
    const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim, link: sink, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }), simId, onModelClose: (x) => closes.push(x) });
    c.receive(startState(foreign, 3), 1);
    assert.deepEqual(closes, [{ reason: 'incompatible' }]);
    assert.equal(c.isStarted, false);
    c.update(100, () => neutral);
    assert.equal(steps, 0);
  });

  // P.8: the client "does not run" that sim, so its state need not decode here. Decoding first threw
  // `protocol_violation` (model) at a client that had only met another sim.
  test('closes `incompatible` when its state does not decode under this sim', () => {
    const closes: unknown[] = [];
    const c = clientV2(closes);
    const w = new ByteWriter(128).u8(LockstepMsg.State).u8(StateReason.Start).varU(0).bytes(foreign).varU(0).varU(1).varU(100).varU(10).varU(4);
    encodeRow(arenaSim.input, w, [neutral], undefined);
    c.receive(w.varBytes(new Uint8Array([0xff, 0xff, 0xff])).finish(), 1);
    assert.deepEqual(closes, [{ reason: 'incompatible' }]);
    assert.equal(c.isStarted, false);
  });

  test('its own simId with a state that does not decode stays FATAL', () => {
    const c = clientV2();
    const w = new ByteWriter(128).u8(LockstepMsg.State).u8(StateReason.Start).varU(0).bytes(simId).varU(0).varU(1).varU(100).varU(10).varU(4);
    encodeRow(arenaSim.input, w, [neutral], undefined);
    assert.throws(() => c.receive(w.varBytes(new Uint8Array([0xff, 0xff, 0xff])).finish(), 1), ModelErrorV2);
  });
});

/** The lead error after a forward clock step of 2 s, 200 ticks, past C = 300 ticks at 100 Hz (resilience.md §5). */
function leadAfterStep(client: { receive(p: Uint8Array, now: number): void; update(now: number, s: () => ArenaInput): void; stats: { leadErrorTicks: number } }, start: Uint8Array, confirm: (head: number) => Uint8Array): number {
  let now = 1;
  client.receive(start, now);
  let head = 0;
  for (let k = 0; k < 500; k++) {
    now += TICK_MS;
    if (k === 200) now += 2000;
    head++;
    client.receive(confirm(head), now);
    client.update(now, () => neutral);
  }
  return client.stats.leadErrorTicks;
}

describe('M2-WP15 (6), resilience.md §5: the head offset re-seeds', () => {
  const v1Start = (): Uint8Array => {
    const state = new ByteWriter(4096);
    arenaSim.serialize(arenaSim.create(1, 1), state);
    const w = new ByteWriter(4096).u8(LockstepMsg.State).u8(StateReason.Start).varU(0).varU(1).varU(100).varU(10).varU(1);
    encodeRow(arenaSim.input, w, [neutral], undefined);
    return w.varBytes(state.finish()).finish();
  };
  const v1Confirm = (head: number): Uint8Array => {
    const w = new ByteWriter(64).u8(LockstepMsg.Confirm).varU(0).varU(head + 1).varU(head).varU(1);
    encodeRow(arenaSim.input, w, [neutral], undefined);
    return w.finish();
  };

  test('a forward clock step converges within C ticks', () => {
    const error = leadAfterStep(clientV2(), startState(simId, 0), (head) => encodeConfirmV2(arenaSim.input, { highestInputTick: -1, head, start: head, rows: [[neutral]] }));
    assert.ok(Math.abs(error) <= 8, `lead error ${error}`);
  });

  test('the control: v1\'s decaying maximum alone does not', () => {
    const c = new LockstepClient<ArenaState, ArenaInput>({ sim: arenaSim, link: sink, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }) });
    const error = leadAfterStep(c, v1Start(), v1Confirm);
    assert.ok(Math.abs(error) > 8, `the control must fail: lead error ${error}`);
  });
});

describe('M2-WP15 review, finding I: older state must not cross an epoch', () => {
  // P.8: hashes from older epochs are ignored; a State's hash describes a state it replaced.
  test('a State drops the pending hash of the state it replaces', () => {
    const sent: Uint8Array[] = [];
    const link: MessageLink = { sendReliable: () => {}, sendUnreliable: (b) => sent.push(b) };
    const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }), simId, onModelClose: () => {} });
    c.receive(startState(simId, 10), 1);
    // Rows that overtook a slow State: a hash for tick 20 goes pending.
    const rows = Array.from({ length: 10 }, () => [neutral]);
    c.receive(encodeConfirmV2(arenaSim.input, { highestInputTick: -1, head: 20, start: 11, rows }), 2);
    assert.equal(c.confirmedTick, 20);
    c.receive(encodeStateV2(arenaSim, { reason: StateReason.Resync, epoch: 1, simId, slot: 0, playerCount: 1, tickRate: 100, hashInterval: 10, tick: 10, lastInputs: [neutral], state: arenaSim.create(1, 1) }), 3);
    c.update(4, () => neutral);
    const m = decodeInputsV2(arenaInputCodec, sent.at(-1)!);
    assert.equal(m.epoch, 1);
    assert.equal(m.confirmedLow, 10);
    assert.equal(m.hash, null, 'the replaced state\'s hash stays behind');
  });

  const server = (sent: Uint8Array[], closes: unknown[], options: { now: () => number; tickRate: number; historyTicks?: number; onFloor?: () => boolean }): LockstepServerV2<never, ArenaInput> => {
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, seed: 1, simId, onModelClose: (_i, c) => closes.push(c), ...options });
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    return s;
  };
  const inputs = (ack: number | null, epoch = 0): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: ack === null ? null : ack % 65536, inputs: [], epoch, hash: null });

  // P.8: the window runs from the newest confirmedTick applied.
  test('a reordered lower ack does not move the tick window back', () => {
    let now = 1;
    const closes: unknown[] = [];
    const s = server([], closes, { now: () => now, tickRate: 1000, historyTicks: 1024 });
    s.update(now);
    for (; s.headTick < 20_000; now += 1) {
      s.update(now);
      if (s.headTick >= 0 && s.headTick % 1000 === 0) s.receive(1, inputs(s.headTick));
    }
    s.receive(1, inputs(s.headTick));
    s.receive(1, inputs(s.headTick - 16_385));
    now += 1;
    s.update(now);
    assert.deepEqual(closes, []);
  });

  // SPEC §7 M2: acks are monotonic. An Inputs with no ack is no reason to send a State.
  test('an Inputs with no acknowledgement cannot force a State', () => {
    let now = 1;
    const sent: Uint8Array[] = [];
    const s = server(sent, [], { now: () => now, tickRate: 100, historyTicks: 64 });
    s.update(now);
    for (let k = 0; k < 200; k++) {
      now += 10;
      s.update(now);
      s.receive(1, inputs(s.headTick));
      now += 10;
      s.update(now);
      s.receive(1, inputs(null));
    }
    assert.equal(sent.length, 1, 'the start State alone');
  });

  // A State's epoch starts its acknowledgement afresh: a pre-State ack must not clear it.
  test('an ack from before a State does not clear the State', () => {
    let now = 1;
    const sent: Uint8Array[] = [];
    const s = server(sent, [], { now: () => now, tickRate: 100, historyTicks: 1024 });
    s.update(now);
    for (let k = 0; k < 30; k++) {
      now += 10;
      s.update(now);
    }
    s.receive(1, inputs(s.headTick));
    // A mismatch: State at the head, epoch 1.
    const h = s.headTick - (s.headTick % 50);
    s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: s.headTick % 65536, inputs: [], epoch: 0, hash: { low: h, value: 1 } }));
    assert.equal(sent.length, 2);
    now += 10;
    s.update(now);
    const old = sent.length;
    // Its own retry is due at 3 s: nothing acknowledged it.
    for (let k = 0; k < 301; k++) {
      now += 10;
      s.update(now);
    }
    assert.equal(sent.length, old + 1);
  });
});

describe('M2-WP15 review, finding K: a refused State waits strictly past 3 s', () => {
  test('at exactly 3 s after the refusal nothing is attempted, and just past it the State goes', () => {
    let now = 1;
    let attempts = 0;
    let refuse = false;
    const closes: unknown[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: (_i, c) => closes.push(c) });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: () => { attempts++; if (refuse) throw new SendErrorV2('backpressure', 'queue full'); }, sendUnreliable: () => {} });
    refuse = true;
    now = 3102;
    s.update(now);
    assert.equal(attempts, 2, 'the retry, refused');
    const refused = attempts;
    now += 3000;
    s.update(now);
    assert.equal(attempts, refused, 'at exactly 3 s');
    now += 1;
    s.update(now);
    assert.equal(attempts, refused + 1, 'past it');
  });
});

describe('M2-WP15 review, finding M: the floor is out of the retry clock', () => {
  test('a State in flight is not re-sent at the floor\'s exit, and is at 3 s of unpaused time', () => {
    let now = 1;
    let floor = false;
    const sent: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: () => {}, onFloor: () => floor });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    now = 601;
    s.update(now);
    floor = true;
    s.update(now);
    for (now = 611; now <= 10_601; now += 10) s.update(now);
    floor = false;
    now = 10_611;
    s.update(now);
    assert.equal(sent.length, 1, 'the first copy is still in flight');
    // 500 ms before the floor, and 2,500 after it.
    for (now = 10_621; now <= 13_101; now += 10) s.update(now);
    assert.equal(sent.length, 1);
    now = 13_102;
    s.update(now);
    assert.equal(sent.length, 2, 'past 3 s of unpaused time');
  });

  test('the control: with no floor it comes at 3 s', () => {
    let now = 1;
    const sent: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: () => {} });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    now = 3_102;
    s.update(now);
    assert.equal(sent.length, 2);
  });
});

describe('M2-WP15 round 2: a State the floor paused', () => {
  const session = (): { s: LockstepServerV2<never, ArenaInput>; sent: Uint8Array[]; at: (t: number) => void; floor: (on: boolean) => void; ack: (a: number, hash?: { low: number; value: number }) => void } => {
    let now = 1;
    let on = false;
    const sent: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: () => {}, onFloor: () => on });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    return {
      s,
      sent,
      at: (t) => {
        now = t;
        s.update(t);
      },
      floor: (x) => {
        on = x;
      },
      ack: (a, hash) => s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: a % 65536, inputs: [], epoch: 0, hash: hash ?? null })),
    };
  };

  // Nothing is in flight, so nothing can be doubled: it goes on the first update off the floor.
  test('goes on the first update after the floor when nothing is in flight', () => {
    const { s, sent, at, floor, ack } = session();
    at(201);
    ack(s.headTick);
    at(211);
    assert.equal(sent.length, 1);
    floor(true);
    at(741);
    // A mismatch under the floor: the State is paused.
    ack(s.headTick, { low: 0, value: 1 });
    assert.equal(sent.length, 1, 'paused');
    for (let t = 751; t <= 10_741; t += 10) at(t);
    floor(false);
    at(10_751);
    assert.equal(sent.length, 2, 'at once');
  });

  // A State in flight keeps M's rule: only a retry that is due may go.
  test('a retry the floor paused still waits for its clock', () => {
    const { sent, at, floor } = session();
    at(201);
    floor(true);
    for (let t = 211; t <= 10_201; t += 10) at(t);
    floor(false);
    at(10_211);
    assert.equal(sent.length, 1, 'the first copy is still in flight');
  });

  // A report past the tick of a State still in flight wants another under the floor: that one waits.
  test('a paused State with an earlier one in flight does not go at the exit', () => {
    const { s, sent, at, floor, ack } = session();
    for (let t = 201; t <= 801; t += 10) at(t);
    assert.ok(s.headTick >= 50);
    floor(true);
    at(811);
    ack(-1 + 1, { low: 50, value: 1 });
    assert.equal(sent.length, 1, 'paused');
    for (let t = 821; t <= 2_811; t += 10) at(t);
    floor(false);
    at(2_821);
    assert.equal(sent.length, 1, 'the first copy is still in flight');
  });

  // floorSince is cleared off the floor: a second floor removes only its own time.
  test('off-floor time between two floors counts towards the retry', () => {
    const { sent, at, floor } = session();
    at(201);
    floor(true);
    at(301);
    at(1_301);
    floor(false);
    at(1_311);
    at(2_311);
    floor(true);
    at(2_321);
    at(3_321);
    floor(false);
    // Unpaused: 101..301 and 1,301..2,321 (the first floor update ends it), so 1,220 ms by now.
    at(3_331);
    assert.equal(sent.length, 1);
    for (let t = 3_341; t < 5_111; t += 10) at(t);
    assert.equal(sent.length, 1, 'short of 3 s of unpaused time');
    at(5_131);
    assert.equal(sent.length, 2, 'past it');
  });
});

describe('M2-WP15 round 2: guards the tests did not pin', () => {
  const inputs = (ack: number | null): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: ack === null ? null : ack % 65536, inputs: [], epoch: 0, hash: null });

  // No ack applied: the window's base stays the tick the client joined at.
  test('an Inputs with no acknowledgement leaves the tick window at the join tick', () => {
    let now = 1;
    const closes: unknown[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 1000, seed: 1, now: () => now, simId, historyTicks: 1024, onModelClose: (_i, c) => closes.push(c) });
    s.update(now);
    for (; s.headTick < 20_000; now += 1) s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    s.receive(1, inputs(null));
    now += 1;
    s.update(now);
    assert.deepEqual(closes, []);
  });

  test('a lower ack by exactly one moves the rows back by none', () => {
    let now = 1;
    const unreliable: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, onModelClose: () => {} });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: (b) => unreliable.push(b) });
    now = 301;
    s.update(now);
    const at = s.headTick;
    s.receive(1, inputs(at));
    s.receive(1, inputs(at - 1));
    now += 10;
    s.update(now);
    const m = decodeConfirmV2(arenaInputCodec, unreliable.at(-1)!, 1);
    assert.equal(m.start, at + 1);
  });
});

describe('M2-WP15 round 2: the counters Rust has', () => {
  // Rust's confirm_rows_unfit. TS's codecs declare no input maximum, so it has no two-row Config check.
  test('a Confirm whose first row does not fit is counted', () => {
    let now = 1;
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 8, tickRate: 100, seed: 1, now: () => now, simId, maxMessageBytes: 26, onModelClose: () => {} });
    s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    for (let k = 0; k < 10; k++) {
      now += 10;
      s.update(now);
    }
    assert.ok(s.counters.confirm_rows_unfit > 0);
  });

  test('an empty Confirm with nothing due is not', () => {
    let now = 1;
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 10, seed: 1, now: () => now, simId, onModelClose: () => {} });
    s.update(now);
    now = 201;
    s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: s.headTick, inputs: [], epoch: 0, hash: null }));
    s.update(now);
    now += 50;
    s.update(now);
    assert.equal(s.counters.confirm_rows_unfit, 0);
  });

  // Rust's inputs_dropped_at_state: at or before the head goes, past it stays.
  test('inputs a State drops are counted', () => {
    let now = 1;
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, hashInterval: 10, onModelClose: () => {} });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    now = 301;
    s.update(now);
    const h = s.headTick;
    const a: ArenaInput = { dx: 1, dy: 0, boost: false };
    // The join's tick is below h, so all of these are new: two late or at the head, one past it.
    s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: h - 1, confirmedLow: h, inputs: [a, { ...a, dx: -1 }, a], epoch: 0, hash: { low: 10, value: 1 } }));
    assert.equal(s.counters.inputs_dropped_at_state, 2);
  });
});

describe('M2-WP15 round 3: what the verification found unpinned', () => {
  // Rust labels an epoch-0 State Start; the floor's pause must not relabel it Resync at v1's retry.
  test('a client that joins on the floor gets a Start State, epoch 0, and no resync', () => {
    let now = 1;
    let on = true;
    const sent: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: () => {}, onFloor: () => on });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    for (let t = 111; t <= 5_111; t += 10) {
      now = t;
      s.update(t);
    }
    assert.equal(sent.length, 0, 'paused');
    on = false;
    now = 5_121;
    s.update(now);
    assert.equal(sent.length, 1);
    const st = decodeStateV2(arenaSim as never, sent[0]!) as { reason: number; epoch: number };
    assert.deepEqual([st.reason, st.epoch], [StateReason.Start, 0]);
    assert.equal(s.playerStats(1)!.resyncs, 0);
  });

  // The counter is for a Confirm with no row though one was due: one row that fits is not that.
  // At 34 B a Confirm holds exactly one row of 8 arena inputs (measured: 33 B holds none).
  test('a Confirm that carries one row of several due is not counted', () => {
    let now = 1;
    const unreliable: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 8, tickRate: 100, seed: 1, now: () => now, simId, maxMessageBytes: 34, onModelClose: () => {} });
    s.update(now);
    s.join(1, { sendReliable: () => {}, sendUnreliable: (b) => unreliable.push(b) });
    for (let k = 0; k < 10; k++) {
      now += 10;
      s.update(now);
    }
    const rows = unreliable.map((b) => decodeConfirmV2(arenaInputCodec, b, 8).rows.length);
    assert.ok(rows.length > 0 && rows.every((n) => n === 1), `one row each: ${JSON.stringify(rows)}`);
    assert.ok(s.headTick > 2, 'several were due');
    assert.equal(s.counters.confirm_rows_unfit, 0);
  });

  // With a State in flight, a State the floor paused goes past 3 s of its clock, never at exactly 3 s.
  test('a paused State behind one in flight waits strictly past 3 s', () => {
    let now = 1;
    let on = false;
    const sent: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks: 4096, onModelClose: () => {}, onFloor: () => on });
    const at = (t: number): void => {
      now = t;
      s.update(t);
    };
    at(1);
    at(101);
    s.join(1, { sendReliable: (b) => sent.push(b), sendUnreliable: () => {} });
    for (let t = 111; t <= 801; t += 10) at(t);
    on = true;
    at(811);
    s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: 0, inputs: [], epoch: 0, hash: { low: 50, value: 1 } }));
    on = false;
    for (let t = 821; t <= 3_091; t += 10) at(t);
    at(3_101);
    assert.equal(sent.length, 1, 'at exactly 3 s of the first copy');
    at(3_102);
    assert.equal(sent.length, 2, 'past it');
  });
});

// Review C-contract-4 (M2-WP21): one State in flight (C15v2, SPEC §7 M2), and its retry is the same State
// (M2-E21: the same generation at the same tick, the next epoch, reason resync).
describe('one State in flight, and its retry at its own tick', () => {
  const session = (historyTicks: number): { s: LockstepServerV2<never, ArenaInput>; states: Uint8Array[]; confirms: () => number; step: (ms: number) => void } => {
    let now = 1;
    const states: Uint8Array[] = [];
    let confirms = 0;
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => now, simId, historyTicks, onModelClose: () => {} });
    s.update(now);
    now = 101;
    s.update(now);
    s.join(1, { sendReliable: (b) => void states.push(b), sendUnreliable: () => void confirms++ });
    return { s, states, confirms: () => confirms, step: (ms) => { for (let t = 0; t < ms; t += 10) { now += 10; s.update(now); } } };
  };

  test('behind the history with a State in flight: no second State and no Confirm, even past 3 s', () => {
    const { s, states, confirms, step } = session(16);
    assert.equal(states.length, 1, 'the start State, never acknowledged');
    step(200); // 20 ticks: the State's tick is past the 16-tick history
    const at = confirms();
    step(100);
    assert.equal(confirms(), at, 'no Confirm while behind with a State in flight');
    step(3500); // past the retry clock: the State's tick has left the history, so no retry either
    assert.equal(states.length, 1, 'never a second State in flight');
    assert.equal(confirms(), at);
    assert.ok(s.headTick > 300);
  });

  test('the retry re-sends the State at its own tick: the same row and body, the next epoch', () => {
    const { s, states, step } = session(4096);
    const first = decodeStateV2(arenaSim, states[0]!);
    step(3010); // strictly past 3 s
    assert.equal(states.length, 2);
    const retry = decodeStateV2(arenaSim, states[1]!);
    assert.equal(retry.tick, first.tick, 'its own tick, not the head');
    assert.ok(s.headTick > first.tick + 200);
    assert.equal(retry.epoch, first.epoch + 1);
    assert.equal(retry.reason, StateReason.Resync);
    assert.deepEqual(states[1]!.subarray(3), states[0]!.subarray(3), 'the same generation: every byte after the epoch');
    assert.equal(s.playerStats(1)!.resyncs, 0, 'a retry is no new divergence');
    assert.equal(s.counters.state_retries, 1);
  });
});

// Review C-new-2 (M2-E21): once a State's tick has left the history no retry is sent and a wanted one is
// dropped, whichever path wanted it: a retry the link refused, or one the floor paused. The State stays in
// flight; resync_timeout bounds the client. Never a State whose row the history no longer holds.
describe('a paused or refused retry is dropped once its State has left the history', () => {
  const setup = (): { s: LockstepServerV2<never, ArenaInput>; states: Uint8Array[]; link: { refuse: boolean; attempts: number }; floor: { on: boolean }; clock: { now: number } } => {
    const clock = { now: 1 };
    const link = { refuse: false, attempts: 0 };
    const floor = { on: false };
    const states: Uint8Array[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => clock.now, simId, historyTicks: 512, onModelClose: () => {}, onFloor: () => floor.on });
    s.update(clock.now);
    clock.now = 101;
    s.update(clock.now);
    s.join(1, {
      sendReliable: (b) => {
        link.attempts++;
        if (link.refuse) throw new SendErrorV2('backpressure', 'queue full');
        states.push(b);
      },
      sendUnreliable: () => {},
    });
    return { s, states, link, floor, clock };
  };
  const step = (s: LockstepServerV2<never, ArenaInput>, clock: { now: number }, until: number): void => {
    for (; clock.now < until; clock.now += 10) s.update(clock.now);
  };

  test('a retry the link refused, then healthy again past the history: nothing is sent', () => {
    const { s, states, link, clock } = setup();
    const tick = decodeStateV2(arenaSim, states[0]!).tick;
    link.refuse = true;
    step(s, clock, 3_300);
    assert.equal(link.attempts, 2, 'the retry, refused, with its tick still in the history');
    link.refuse = false;
    step(s, clock, 7_000);
    assert.ok(s.headTick - 512 + 1 > tick, 'the State has left the history');
    assert.equal(link.attempts, 2, 'no retry of a State whose tick left the history');
    assert.equal(states.length, 1);
    assert.equal(s.counters.state_retries, 0);
  });

  test('a retry the floor paused, the floor held past the history: nothing is sent after it', () => {
    const { s, states, link, floor, clock } = setup();
    const tick = decodeStateV2(arenaSim, states[0]!).tick;
    step(s, clock, 3_111);
    floor.on = true; // at the update where the retry falls due
    step(s, clock, 9_000);
    floor.on = false;
    s.resendPausedState(1);
    step(s, clock, 15_000);
    assert.ok(s.headTick - 512 + 1 > tick, 'the State has left the history');
    assert.equal(link.attempts, 1, 'no retry of a State whose tick left the history');
    assert.equal(s.counters.state_retries, 0);
  });
});

// The v2 mutant lane's survivors on the retry (M2-WP21 part 2): the retry's own epoch-limit close, its
// history bound at exactly the oldest tick, and a refused resync State's 3 s wait with nothing in flight.
describe('the retry of the State in flight, at its limits', () => {
  const session = (historyTicks: number) => {
    const clock = { now: 1 };
    const link = { refuse: false, attempts: 0 };
    const states: Uint8Array[] = [];
    const closes: string[] = [];
    const s = new LockstepServerV2<never, ArenaInput>({ sim: arenaSim as never, playerCount: 1, tickRate: 100, seed: 1, now: () => clock.now, simId, historyTicks, onModelClose: (id, c) => void closes.push(`${id}:${c.reason}:${c.which}`) });
    s.update(clock.now);
    clock.now = 101;
    s.update(clock.now);
    s.join(1, {
      sendReliable: (b) => {
        link.attempts++;
        if (link.refuse) throw new SendErrorV2('backpressure', 'queue full');
        states.push(b);
      },
      sendUnreliable: () => {},
    });
    const step = (until: number): void => {
      for (; clock.now < until; clock.now += 10) s.update(clock.now);
    };
    return { s, states, closes, link, clock, step };
  };

  test('a retry at the epoch limit closes exhausted (3) and sends nothing', () => {
    const { s, states, closes, step } = session(4096);
    hidden<{ extras: Map<number, { epoch: number }> }>(s).extras.get(1)!.epoch = EPOCH_LIMIT - 1;
    step(3_300); // the retry falls due at 3.1 s, its tick well inside the history
    assert.deepEqual(closes, ['1:exhausted:3']);
    assert.equal(states.length, 1, 'only the start State');
  });

  test('a retry whose State sits at exactly the oldest tick of the history goes', () => {
    const { s, states, clock } = session(64);
    const p = hidden<{ byClient: Map<number, { resyncTick: number; lastStateSentAt: number }> }>(s).byClient.get(1)!;
    const x = hidden<{ extras: Map<number, { stateBytes: Uint8Array | null }> }>(s).extras.get(1)!;
    assert.notEqual(x.stateBytes, null, 'the start State is in flight');
    for (clock.now = 111; s.headTick < 200; clock.now += 10) s.update(clock.now);
    // Its tick is the oldest the 64-tick history holds, and its retry is due.
    p.resyncTick = s.headTick - 64 + 1;
    p.lastStateSentAt = clock.now - 3_001;
    hidden<{ sendConfirm: (p: unknown, now: number) => void }>(s).sendConfirm(p, clock.now);
    assert.equal(states.length, 2, 'the retry went');
    assert.equal(decodeStateV2(arenaSim, states[1]!).tick, p.resyncTick);
  });

  test('a resync State the link refused, with nothing in flight, waits out its 3 s', () => {
    const { s, link, step } = session(16);
    s.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: s.headTick % 65536, inputs: [], epoch: 0, hash: null }));
    link.refuse = true;
    step(400); // the acknowledged player falls behind the 16-tick history: its resync State is refused
    assert.equal(link.attempts, 2, 'the start State, then the refused resync State');
    link.refuse = false;
    const refusedAt = hidden<{ byClient: Map<number, { lastStateSentAt: number }> }>(s).byClient.get(1)!.lastStateSentAt;
    step(refusedAt + 3_000);
    assert.equal(link.attempts, 2, 'nothing within 3 s of the refusal');
    step(refusedAt + 3_200);
    assert.equal(link.attempts, 3, 'then the State goes');
  });
});

describe('M2-WP15 lane: the simId pre-read refuses as the decoder does', () => {
  // stateSimIdV2 runs before the sim's codec: its refusals carry the decoder's codes, and its epoch
  // bound is the decoder's, 2^31 refused and one below it read.
  const header = (type: number, reason: number, epoch: number): Uint8Array => new ByteWriter(64).u8(type).u8(reason).varU(epoch).bytes(simId).finish();
  const code = (f: () => unknown): string | undefined => {
    try {
      f();
    } catch (e) {
      return e instanceof ModelErrorV2 ? e.code : `not typed: ${String(e)}`;
    }
    return undefined;
  };

  test('a type that is not State is wrong_type', () => {
    assert.equal(code(() => stateSimIdV2(header(LockstepMsg.Confirm, StateReason.Start, 0))), 'wrong_type');
  });

  test('a reason other than Start or Resync is range', () => {
    assert.equal(code(() => stateSimIdV2(header(LockstepMsg.State, 2, 0))), 'range');
    assert.deepEqual(stateSimIdV2(header(LockstepMsg.State, StateReason.Resync, 0)), simId);
  });

  test('an epoch at 2^31 is range, and one below it is read', () => {
    assert.equal(code(() => stateSimIdV2(header(LockstepMsg.State, StateReason.Resync, EPOCH_LIMIT))), 'range');
    assert.deepEqual(stateSimIdV2(header(LockstepMsg.State, StateReason.Resync, EPOCH_LIMIT - 1)), simId);
  });
});

describe('M2-WP15 lane: the head re-seed, sample by sample', () => {
  // resilience.md §5 at 100 Hz with no RTT variation: the margin is 2 ticks, 20 ms. Every sample is
  // at one `now`, so the estimate does not decay between them.
  class Probe extends LockstepClientV2<ArenaState, ArenaInput> {
    feed(v: number, now: number): void {
      this.sampleHead(v, now);
    }
    estimate(now: number): number | undefined {
      return this.headOffset.get(now);
    }
  }
  const T = 5;
  const probe = (): Probe => {
    const c = new Probe({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: () => {} }, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }), simId, onModelClose: () => {} });
    c.receive(startState(simId, 0), T);
    c.feed(1000, T);
    assert.equal(c.estimate(T), 1000);
    return c;
  };

  test('samples at exactly the margin below never re-seed', () => {
    const c = probe();
    for (let k = 0; k < 5; k++) c.feed(980, T);
    assert.equal(c.estimate(T), 1000);
  });

  test('the third consecutive sample past the margin re-seeds, not the second', () => {
    const c = probe();
    c.feed(900, T);
    c.feed(900, T);
    assert.equal(c.estimate(T), 1000, 'two are not enough');
    c.feed(900, T);
    assert.equal(c.estimate(T), 900);
  });

  test('it re-seeds to the highest of the three', () => {
    const c = probe();
    c.feed(900, T);
    c.feed(950, T);
    c.feed(920, T);
    assert.equal(c.estimate(T), 950);
  });
});

describe('M2-E52: a resync State far from the client is refused before a step', () => {
  const at = (reason: number, tick: number): Uint8Array =>
    encodeStateV2(arenaSim, { reason, epoch: reason, simId, slot: 0, playerCount: 1, tickRate: 100, hashInterval: 10, tick, lastInputs: [neutral], state: arenaSim.create(1, 1) });
  // A tenth of the gap that hung a client, so the failure is a count and not a hang.
  for (const [from, to] of [[200_000, 5], [5, 200_000], [20_000, 20_000 - 2 ** 14 - 1], [5, 5 + 2 ** 14 + 1]] as const) {
    test(`from ${from} to ${to}`, () => {
      let steps = 0;
      const sim = { ...arenaSim, step: (...a: Parameters<typeof arenaSim.step>): void => { steps++; arenaSim.step(...a); } };
      const c = new LockstepClientV2<ArenaState, ArenaInput>({ sim, link: sink, linkStats: () => ({ rttMs: 0, rttVarMs: 0 }), simId, onModelClose: () => {} });
      c.receive(at(StateReason.Start, from), 1);
      assert.throws(() => c.receive(at(StateReason.Resync, to), 2), (e) => e instanceof ModelErrorV2 && e.code === 'tick_range');
      assert.deepEqual([steps, c.confirmedTick, c.epoch], [0, from, 0]);
    });
  }

  test('M2-E53: other session parameters are refused, and a start State drops held rows', () => {
    const state = (o: object): Uint8Array =>
      encodeStateV2(arenaSim, { reason: StateReason.Resync, epoch: 1, simId, slot: 0, playerCount: 1, tickRate: 100, hashInterval: 10, tick: 5, lastInputs: [neutral], state: arenaSim.create(1, 1), ...o });
    const two = { playerCount: 2, lastInputs: [neutral, neutral], state: arenaSim.create(1, 2) };
    for (const o of [two, { tickRate: 50 }, { hashInterval: 20 }, { ...two, slot: 1 }]) {
      const c = clientV2();
      c.receive(at(StateReason.Start, 5), 1);
      assert.throws(() => c.receive(state(o), 2), (e) => e instanceof ModelErrorV2 && e.code === 'range');
      assert.equal(c.epoch, 0);
    }
    const c = clientV2();
    c.receive(at(StateReason.Start, 5), 1);
    c.receive(encodeConfirmV2(arenaSim.input, { highestInputTick: -1, head: 8, start: 8, rows: [[neutral]] }), 2);
    const held = hidden<{ pendingConfirm: Map<number, unknown> }>(c).pendingConfirm;
    assert.equal(held.size, 1);
    c.receive(state({ ...two, reason: StateReason.Start, epoch: 0, tick: 7 }), 3);
    assert.equal(held.size, 0);
  });

  test('the window itself is accepted, and a start State goes anywhere', () => {
    for (const to of [20_000 - 2 ** 14, 20_000 + 2 ** 14]) {
      const c = clientV2();
      c.receive(at(StateReason.Start, 20_000), 1);
      c.receive(at(StateReason.Resync, to), 2);
      assert.equal(c.confirmedTick, to);
      c.receive(at(StateReason.Start, 4_000_000_000), 3);
      assert.equal(c.confirmedTick, 4_000_000_000);
    }
  });
});

describe('M2-E54: join at a named slot', () => {
  const server = (): LockstepServerV2<ArenaState, ArenaInput> => new LockstepServerV2({ sim: arenaSim, playerCount: 3, tickRate: 100, seed: 1, now: () => 0, simId, onFloor: () => false, onModelClose: () => {} });

  test('players who return in the other order get their own slots', () => {
    const s = server();
    assert.deepEqual([s.join(1, sink, 0), s.join(2, sink, 1), s.join(3, sink, 2)], [0, 1, 2]);
    s.leave(1);
    s.leave(2);
    assert.deepEqual([s.join(2, sink, 1), s.join(1, sink, 0)], [1, 0]);
  });

  test('a taken slot is null and changes nothing; the lowest free one is still the default', () => {
    const s = server();
    s.join(1, sink, 1);
    assert.equal(s.join(2, sink, 1), null);
    assert.equal(s.join(1, sink, 2), 1, 'a client that is in keeps its slot');
    assert.deepEqual([s.join(2, sink), s.join(3, sink), s.join(4, sink)], [0, 2, null]);
  });

  test('a slot outside the session is a ConfigError', () => {
    for (const at of [-1, 3, 0.5, NaN]) assert.throws(() => server().join(1, sink, at), ConfigError, String(at));
  });

  test('a State the link refuses leaves the named slot free', () => {
    const s = server();
    const refusing: MessageLink = { sendReliable: () => { throw new SendErrorV2('too_large', 'no'); }, sendUnreliable: () => {} };
    assert.throws(() => s.join(1, refusing, 2), SendErrorV2);
    assert.equal(s.join(2, sink, 2), 2);
  });
});
