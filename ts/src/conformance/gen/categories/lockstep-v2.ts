// The arena comes through arena.ts, the seam guard's one allowed edge out of src/ (test/seam-guard.ts).
import { arenaInputCodec, arenaLockstep, botInput, type ArenaInput } from './arena.ts';
import { ByteReader, ByteWriter } from '../../../core/bytes.ts';
import { LockstepMsg } from '../../../lockstep/messages.ts';
import { ModelErrorV2, decodeConfirmV2, decodeInputsV2, decodeStateV2, encodeConfirmV2, encodeInputsV2, encodeStateV2, reconstructTickV2, type StateV2Fields } from '../../../lockstep/wire-v2.ts';
import { GeneratorError, RecordSet, bytes, concat, fill, hex, omitted, verdict, type JsonObject } from '../record.ts';

const arenaSim = arenaLockstep.sim;

/**
 * The v2 lockstep model-message categories of C8v2 (PROTOCOL v2 P.8, P.13; wire-v2.md R4's
 * lockstep-ticks bullet), over the arena reference sim: `lockstep_state_v2`,
 * `lockstep_inputs_v2` and `lockstep_confirm_v2`. Every output is the reference's own decoder's; a
 * decoder accepts only the bytes its canonical encoder produces (P.13).
 *
 * `in.bytes` is the whole message, type byte first. `lockstep_inputs_v2` rows may carry `in.head`,
 * the server's commit head T, and then also give the ticks the server reconstructs from the 16-bit
 * fields against it (`start`, `confirmed`, `hashTick`), or reject when one reconstructs below 0
 * (`tick_range`). `lockstep_confirm_v2` rows carry `in.playerCount`. Inputs are their wire bytes;
 * ticks are `tick` with -1 for none.
 */

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

const note = (n: string | undefined): { note?: string } => (n === undefined ? {} : { note: n });

const inputOf = (b: number): ArenaInput => arenaInputCodec.decode(new ByteReader(bytes(b)));
const N = inputOf(0x05);
const R = inputOf(0x06);
const UB = inputOf(0x11);

function inputBytes(items: readonly ArenaInput[]): number[] {
  const w = new ByteWriter(items.length + 1);
  for (const i of items) arenaInputCodec.encode(w, i);
  return [...w.finish()];
}

/** A canonical varU, or a padded one of `width` bytes (non-canonical). */
function varU(v: number, width?: number): Uint8Array {
  const out: number[] = [];
  let x = v;
  do {
    const b = x % 128;
    x = Math.floor(x / 128);
    out.push(x > 0 ? b | 0x80 : b);
  } while (x > 0);
  while (width !== undefined && out.length < width) {
    out[out.length - 1]! |= 0x80;
    out.push(0);
  }
  return Uint8Array.from(out);
}

// ------------------------------------------------------------------ State

const SIM_ID = fill(32, (i) => 0x51 + i);

function stateFields(o: Partial<StateV2Fields<ArenaInput>> = {}): StateV2Fields<ArenaInput> & { state: ReturnType<typeof arenaSim.create> } {
  const players = o.playerCount ?? 2;
  const state = arenaSim.create(7, players);
  for (let t = 0; t < 3; t++)
    arenaSim.step(
      state,
      Array.from({ length: players }, (_, p) => botInput(p, t)),
      t,
    );
  return { reason: 0, epoch: 0, simId: SIM_ID, slot: 0, playerCount: players, tickRate: 60, hashInterval: 30, tick: 2, lastInputs: Array.from({ length: players }, () => N), state, ...o };
}

/** A State built field by field, for the values the encoder would refuse or never write. */
function rawState(o: { type?: number; reason?: number; epoch?: Uint8Array; slot?: number; players?: number; tickRate?: number; hashInterval?: number; stateTail?: Uint8Array; trailing?: Uint8Array }): Uint8Array {
  const f = stateFields();
  const enc = encodeStateV2(arenaSim, f);
  // Re-split the canonical encoding: everything after hashInterval is kept.
  const r = new ByteReader(enc);
  r.u8();
  r.u8();
  r.varU();
  r.bytes(32);
  r.varU();
  r.varU();
  r.varU();
  r.varU();
  const rest = enc.subarray(enc.length - r.remaining);
  return concat(bytes(o.type ?? LockstepMsg.State, o.reason ?? 0), o.epoch ?? varU(0), SIM_ID, varU(o.slot ?? 0), varU(o.players ?? 2), varU(o.tickRate ?? 60), varU(o.hashInterval ?? 30), rest, o.stateTail ?? bytes(), o.trailing ?? bytes());
}

export function lockstepStateV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeStateV2(arenaSim, b), ModelErrorV2);
    check(name, expect, v.ok);
    let out: JsonObject | 'reject' = 'reject';
    if (v.ok) {
      const w = new ByteWriter(1024);
      arenaSim.serialize(v.value.state, w);
      const m = v.value;
      out = { reason: m.reason, epoch: m.epoch, simId: hex(m.simId), slot: m.slot, playerCount: m.playerCount, tickRate: m.tickRate, hashInterval: m.hashInterval, tick: m.tick, lastInputs: inputBytes(m.lastInputs), state: hex(w.finish()) };
    }
    s.add({ case: name, in: { bytes: hex(b) }, out, ...note(why) });
  };
  add('ls2-a-1', 'accept', encodeStateV2(arenaSim, stateFields()), 'a start');
  add('ls2-a-2', 'accept', encodeStateV2(arenaSim, stateFields({ playerCount: 32, slot: 31, lastInputs: Array.from({ length: 32 }, (_, i) => (i % 2 === 0 ? R : UB)) })), '32 players, the last slot');
  add('ls2-a-3', 'accept', encodeStateV2(arenaSim, stateFields({ tick: -1 })), 'tick+1 = 0: no tick yet');
  add('ls2-b', 'accept', encodeStateV2(arenaSim, stateFields({ reason: 1, epoch: 3 })), 'a resync at epoch 3');
  add('ls2-c-1', 'accept', encodeStateV2(arenaSim, stateFields({ reason: 1, epoch: 2 ** 31 - 1 })), 'epoch 2^31 minus 1');
  add('ls2-c-2', 'reject', rawState({ reason: 1, epoch: varU(2 ** 31) }), 'epoch 2^31');
  add('ls2-d', 'reject', rawState({ reason: 2 }), 'reason 2');
  add('ls2-e', 'reject', rawState({ slot: 2 }), 'slot = playerCount');
  add('ls2-f-1', 'reject', rawState({ players: 0, slot: 0 }), 'playerCount 0');
  add('ls2-f-2', 'reject', rawState({ players: 33 }), 'playerCount 33');
  add('ls2-g-1', 'reject', rawState({ tickRate: 0 }), 'tickRate 0');
  add('ls2-g-2', 'reject', rawState({ tickRate: 1001 }), 'tickRate 1001');
  add('ls2-g-3', 'reject', rawState({ hashInterval: 0 }), 'hashInterval 0');
  add('ls2-h', 'reject', rawState({ trailing: bytes(0) }), 'a trailing byte');
  add('ls2-i-1', 'reject', rawState({ epoch: varU(0, 2) }), 'a non-canonical epoch');
  const base = rawState({});
  add('ls2-i-2', 'reject', concat(base.subarray(0, 35), varU(0, 2), base.subarray(36)), 'a non-canonical slot (type, reason, epoch and simId are 35 bytes)');
  add('ls2-j', 'reject', rawState({ type: LockstepMsg.Inputs }), 'an Inputs type byte');
  const enc = encodeStateV2(arenaSim, stateFields());
  add('ls2-k-1', 'reject', enc.subarray(0, enc.length - 1), 'truncated inside the state');
  add('ls2-k-2', 'reject', bytes(), 'empty');
  return s;
}

// ------------------------------------------------------------------ Inputs

function inputsJson(m: ReturnType<typeof decodeInputsV2<ArenaInput>>): JsonObject {
  return {
    startLow: m.startLow,
    ...(m.confirmedLow === null ? {} : { confirmedLow: m.confirmedLow }),
    inputs: inputBytes(m.inputs),
    epoch: m.epoch,
    ...(m.hash === null ? {} : { hashLow: m.hash.low, hash: m.hash.value }),
  };
}

export function lockstepInputsV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, head?: number, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const m = decodeInputsV2(arenaInputCodec, b);
      if (head === undefined) return { m, ticks: {} };
      const ticks: JsonObject = {
        start: reconstructTickV2(m.startLow, head),
        ...(m.confirmedLow === null ? {} : { confirmed: reconstructTickV2(m.confirmedLow, head) }),
        ...(m.hash === null ? {} : { hashTick: reconstructTickV2(m.hash.low, head) }),
      };
      return { m, ticks };
    }, ModelErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: head === undefined ? { bytes: hex(b) } : { bytes: hex(b), head }, out: v.ok ? { ...inputsJson(v.value.m), ...v.value.ticks } : 'reject', ...note(why) });
  };
  const msg = (startLow: number, confirmedLow: number | null, inputs: ArenaInput[], epoch = 0, hash: { low: number; value: number } | null = null): Uint8Array => encodeInputsV2(arenaInputCodec, { startLow, confirmedLow, inputs, epoch, hash });
  add('li2-a-1', 'accept', msg(5, null, [N, R]), undefined, 'nothing confirmed, no hash');
  add('li2-a-2', 'accept', msg(5, 4, [R, R, UB], 2, { low: 3, value: 0xdeadbeef }), undefined, 'confirmed and a hash report, epoch 2');
  add('li2-b-1', 'accept', msg(0, 0, Array.from({ length: 32 }, (_, i) => (i % 3 === 0 ? UB : N))), undefined, '32 inputs, the maximum');
  const head = 100_000;
  const low = (t: number): number => ((t % 65536) + 65536) % 65536;
  add('li2-c-1', 'accept', msg(low(head - 32768), low(head - 32768), [N], 0, { low: low(head - 32768), value: 1 }), head, 'every tick at T minus 2^15');
  add('li2-c-2', 'accept', msg(low(head + 32767), null, [N]), head, 'startLow at T plus 2^15 minus 1');
  add('li2-d-1', 'accept', msg(low(head - 32769), null, [N]), head, 'one below T minus 2^15 reconstructs to T plus 2^15 minus 1');
  add('li2-d-2', 'accept', msg(low(head + 32768), null, [N]), head, 'T plus 2^15 reconstructs to T minus 2^15');
  add('li2-e-1', 'accept', msg(0x0003, 0xfffe, [N]), 0x2ffff, 'across a 2^16 wrap of the head');
  add('li2-e-2', 'accept', msg(0xfff0, 0x0002, [N]), 0x30001, 'back across the wrap');
  add('li2-f-1', 'reject', msg(0xffff, null, [N]), 10, 'a reconstruction below 0 (tick_range)');
  add('li2-f-2', 'reject', msg(5, null, [N], 0, { low: 0x9000, value: 1 }), 100, 'a hash tick below 0');
  add('li2-g', 'accept', msg(7, null, [N]), 7, 'hasConfirmed 0: no confirmed tick');
  const m = msg(5, 4, [R, R]);
  add('li2-h-1', 'reject', concat(m, bytes(0)), undefined, 'a trailing byte');
  add('li2-h-2', 'reject', m.subarray(0, m.length - 1), undefined, 'truncated');
  add('li2-h-3', 'reject', concat(bytes(LockstepMsg.Inputs), varU(2 * 33), fill(40, () => 0)), undefined, '33 inputs');
  add('li2-h-4', 'reject', concat(bytes(LockstepMsg.Inputs), varU(2 * 1, 2), m.subarray(2)), undefined, 'a non-canonical head');
  add('li2-h-5', 'reject', concat(bytes(LockstepMsg.State), m.subarray(1)), undefined, 'a State type byte');
  return s;
}

// ------------------------------------------------------------------ Confirm

export function lockstepConfirmV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, playerCount: number, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeConfirmV2(arenaInputCodec, b, playerCount), ModelErrorV2);
    check(name, expect, v.ok);
    const out: JsonObject | 'reject' = v.ok ? { highestInputTick: v.value.highestInputTick, head: v.value.head, start: v.value.start, rows: v.value.rows.map(inputBytes) } : 'reject';
    s.add({ case: name, in: { playerCount, bytes: hex(b) }, out, ...note(why) });
  };
  const msg = (highestInputTick: number, head: number, start: number, rows: ArenaInput[][]): Uint8Array => encodeConfirmV2(arenaInputCodec, { highestInputTick, head, start, rows });
  add('lc2-a-1', 'accept', 2, msg(12, 10, 9, [[N, R], [R, R]]), 'two rows, the second a delta');
  add('lc2-a-2', 'accept', 32, msg(70, 63, 0, Array.from({ length: 64 }, (_, t) => Array.from({ length: 32 }, (_, p) => botInput(p, t)))), '64 rows of 32 players, the maximum');
  add('lc2-b', 'accept', 2, msg(-1, -1, 0, []), 'nothing yet: both ticks none, no rows');
  add('lc2-c', 'reject', 2, concat(bytes(LockstepMsg.Confirm), varU(13), varU(11), varU(10), varU(2), msg(12, 10, 10, [[N, R], [R, R]]).subarray(5)), 'the last row past head');
  const m = msg(12, 10, 9, [[N, R], [R, R]]);
  add('lc2-d', 'reject', 2, concat(m, bytes(0)), 'a trailing byte');
  add('lc2-e', 'reject', 3, m, 'rows read with another playerCount');
  add('lc2-f-1', 'reject', 2, concat(bytes(LockstepMsg.Confirm), varU(13, 2), m.subarray(2)), 'a non-canonical tick');
  add('lc2-f-2', 'reject', 2, concat(bytes(LockstepMsg.Confirm), varU(1), varU(1), varU(0), varU(65)), '65 rows');
  add('lc2-g', 'reject', 2, m.subarray(0, m.length - 1), 'truncated');
  add('lc2-h', 'reject', 2, concat(bytes(LockstepMsg.Inputs), m.subarray(1)), 'an Inputs type byte');
  add('lc2-i', 'accept', 1, msg(0, 0, 0, [[UB]]), 'one player, tick 0');
  [2, 5, 8, 16, 32].forEach((n, i) => add(`lc2-j-${i + 1}`, 'accept', n, msg(3, 3, 0, Array.from({ length: 4 }, (_, t) => Array.from({ length: n }, (_, p) => botInput(p, t)))), `${n} players, 4 rows`));
  return s;
}
