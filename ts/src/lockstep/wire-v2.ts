import { ByteReader, ByteWriter, EncodeError, ProtocolError } from '../core/bytes.ts';
import { decodeRow, decodeRun, encodeRow, encodeRun } from '../core/runs.ts';
import { MAX_PLAYERS, type Codec, type DeterministicSimulation, type Tick } from '../core/types.ts';
import { LockstepMsg, MAX_CONFIRM_TICKS, MAX_INPUTS_PER_MESSAGE, MAX_STATE_BYTES, StateReason } from './messages.ts';

/**
 * The lockstep model messages of wire v2 (PROTOCOL P.8, P.13). Every decoder is canonical-only: it
 * accepts exactly the bytes its encoder produces, and lets only ModelErrorV2 escape, which the
 * connection layer closes with `protocol_violation`, cause `model`.
 */

export const SIM_ID_BYTES = 32;

/** P.8: a v2 lockstep session's history_ticks and max_lead_ticks are each at most this. */
export const MAX_LOCKSTEP_WINDOW = 2 ** 14;
/** P.8: `epoch × 2 + hasHash` fits a varU, so the epoch is below 2^31. */
export const EPOCH_LIMIT = 2 ** 31;

export type ModelErrorCode = 'truncated' | 'trailing' | 'noncanonical' | 'range' | 'wrong_type' | 'tick_range' | 'ack_range' | 'unknown_entity' | 'world_cap';

/** A model message the receiving side refuses: FATAL (`model`). It is a ProtocolError, as v1's are. */
export class ModelErrorV2 extends ProtocolError {
  override name = 'ModelErrorV2';
  readonly code: ModelErrorCode;

  constructor(code: ModelErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** Runs a decoder, typing what ByteReader or a sim's codec raises. */
export function decoding<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof ModelErrorV2) throw e;
    if (e instanceof ProtocolError) throw new ModelErrorV2('truncated', e.message);
    if (e instanceof EncodeError) throw new ModelErrorV2('noncanonical', e.message);
    throw e;
  }
}

export function endOf(r: ByteReader): void {
  if (r.remaining !== 0) throw new ModelErrorV2('trailing', `${r.remaining} trailing bytes`);
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** P.13: a decoded message must re-encode to the bytes it came from. */
export function canonical(bytes: Uint8Array, reencoded: Uint8Array): void {
  if (!sameBytes(bytes, reencoded)) throw new ModelErrorV2('noncanonical', 'not the bytes the canonical encoder produces');
}

/** The value congruent to `low` modulo 2^16 in [T − 2^15, T + 2^15); below 0 is FATAL (P.8). */
export function reconstructTickV2(low: number, T: Tick): number {
  const floor = T - 32768;
  const v = floor + ((((low - floor) % 65536) + 65536) % 65536);
  if (v < 0) throw new ModelErrorV2('tick_range', `tick low ${low} against ${T} reconstructs below 0`);
  return v;
}

// ------------------------------------------------------------------ State

export interface StateV2Fields<I> {
  reason: number;
  epoch: number;
  simId: Uint8Array;
  slot: number;
  playerCount: number;
  tickRate: number;
  hashInterval: number;
  tick: Tick;
  lastInputs: readonly I[];
}

export interface StateV2<S, I> extends StateV2Fields<I> {
  state: S;
  lastInputs: I[];
}

export function encodeStateV2<S, I>(sim: DeterministicSimulation<S, I>, m: StateV2Fields<I> & { state: S }): Uint8Array {
  return encodeStateV2Serialized(sim, m, serializeStateV2(sim, m.state));
}

/** A sim state's serialization, as a State carries it. */
export function serializeStateV2<S, I>(sim: DeterministicSimulation<S, I>, state: S): Uint8Array {
  const stateBytes = new ByteWriter(4096);
  sim.serialize(state, stateBytes);
  return stateBytes.finish();
}

/** A State around an already serialized state: a retry re-sends the same generation (M2-E21). */
export function encodeStateV2Serialized<S, I>(sim: DeterministicSimulation<S, I>, m: StateV2Fields<I>, stateBytes: Uint8Array): Uint8Array {
  const w = new ByteWriter(stateBytes.length + 128).u8(LockstepMsg.State).u8(m.reason).varU(m.epoch).bytes(m.simId).varU(m.slot).varU(m.playerCount).varU(m.tickRate).varU(m.hashInterval).varU(m.tick + 1);
  encodeRow(sim.input, w, m.lastInputs, undefined);
  return w.varBytes(stateBytes).finish();
}

/** A State's simId, read before anything the sim's own codec would have to accept (P.8). */
export function stateSimIdV2(bytes: Uint8Array): Uint8Array {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== LockstepMsg.State) throw new ModelErrorV2('wrong_type', 'not a State');
    const reason = r.u8();
    if (reason !== StateReason.Start && reason !== StateReason.Resync) throw new ModelErrorV2('range', 'bad state reason');
    if (r.varU() >= EPOCH_LIMIT) throw new ModelErrorV2('range', 'epoch at or above 2^31');
    return r.bytes(SIM_ID_BYTES).slice();
  });
}

export function decodeStateV2<S, I>(sim: DeterministicSimulation<S, I>, bytes: Uint8Array): StateV2<S, I> {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== LockstepMsg.State) throw new ModelErrorV2('wrong_type', 'not a State');
    const reason = r.u8();
    if (reason !== StateReason.Start && reason !== StateReason.Resync) throw new ModelErrorV2('range', 'bad state reason');
    const epoch = r.varU();
    if (epoch >= EPOCH_LIMIT) throw new ModelErrorV2('range', 'epoch at or above 2^31');
    const simId = r.bytes(SIM_ID_BYTES).slice();
    const slot = r.varU();
    const playerCount = r.varU();
    if (playerCount < 1 || playerCount > MAX_PLAYERS || slot >= playerCount) throw new ModelErrorV2('range', 'bad slot');
    const tickRate = r.varU();
    const hashInterval = r.varU();
    if (tickRate < 1 || tickRate > 1000 || hashInterval < 1) throw new ModelErrorV2('range', 'bad timing');
    const tick = r.varU() - 1;
    const lastInputs = decodeRow(sim.input, r, playerCount, undefined);
    const stateReader = new ByteReader(r.varBytes(MAX_STATE_BYTES));
    const state = sim.deserialize(stateReader);
    if (stateReader.remaining !== 0) throw new ModelErrorV2('trailing', 'bytes the state codec left');
    endOf(r);
    const m = { reason, epoch, simId, slot, playerCount, tickRate, hashInterval, tick, lastInputs, state };
    canonical(bytes, encodeStateV2(sim, m));
    return m;
  });
}

// ------------------------------------------------------------------ Inputs

export interface InputsV2<I> {
  /** Low 16 bits of the first input's tick. */
  startLow: number;
  /** Low 16 bits of confirmedTick; null: nothing confirmed yet. */
  confirmedLow: number | null;
  inputs: I[];
  epoch: number;
  hash: { low: number; value: number } | null;
}

export function encodeInputsV2<I>(codec: Codec<I>, m: InputsV2<I>): Uint8Array {
  if (m.inputs.length > MAX_INPUTS_PER_MESSAGE) throw new ModelErrorV2('range', `${m.inputs.length} inputs`);
  const w = new ByteWriter(128).u8(LockstepMsg.Inputs).varU(m.inputs.length * 2 + (m.confirmedLow === null ? 0 : 1)).u16(m.startLow);
  if (m.confirmedLow !== null) w.u16(m.confirmedLow);
  encodeRun(codec, w, m.inputs);
  w.varU(m.epoch * 2 + (m.hash === null ? 0 : 1));
  if (m.hash !== null) w.u16(m.hash.low).u32(m.hash.value);
  return w.finish();
}

export function decodeInputsV2<I>(codec: Codec<I>, bytes: Uint8Array): InputsV2<I> {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== LockstepMsg.Inputs) throw new ModelErrorV2('wrong_type', 'not an Inputs');
    const head = r.varU();
    const count = Math.floor(head / 2);
    if (count > MAX_INPUTS_PER_MESSAGE) throw new ModelErrorV2('range', `${count} inputs`);
    const startLow = r.u16();
    const confirmedLow = head % 2 === 1 ? r.u16() : null;
    const inputs = decodeRun(codec, r, count);
    const tail = r.varU();
    const epoch = Math.floor(tail / 2);
    const hash = tail % 2 === 1 ? { low: r.u16(), value: r.u32() } : null;
    endOf(r);
    const m = { startLow, confirmedLow, inputs, epoch, hash };
    canonical(bytes, encodeInputsV2(codec, m));
    return m;
  });
}

// ------------------------------------------------------------------ Confirm

export interface ConfirmV2<I> {
  highestInputTick: Tick;
  head: Tick;
  start: number;
  rows: I[][];
}

export function encodeConfirmV2<I>(codec: Codec<I>, m: ConfirmV2<I>): Uint8Array {
  const w = new ByteWriter(256).u8(LockstepMsg.Confirm).varU(m.highestInputTick + 1).varU(m.head + 1).varU(m.start).varU(m.rows.length);
  m.rows.forEach((row, i) => encodeRow(codec, w, row, m.rows[i - 1]));
  return w.finish();
}

export function decodeConfirmV2<I>(codec: Codec<I>, bytes: Uint8Array, playerCount: number): ConfirmV2<I> {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== LockstepMsg.Confirm) throw new ModelErrorV2('wrong_type', 'not a Confirm');
    const highestInputTick = r.varU() - 1;
    const head = r.varU() - 1;
    const start = r.varU();
    const count = r.varUMax(MAX_CONFIRM_TICKS);
    const rows: I[][] = [];
    for (let i = 0; i < count; i++) rows.push(decodeRow(codec, r, playerCount, rows[i - 1]));
    endOf(r);
    if (count > 0 && start + count - 1 > head) throw new ModelErrorV2('range', 'confirmed tick beyond head');
    const m = { highestInputTick, head, start, rows };
    canonical(bytes, encodeConfirmV2(codec, m));
    return m;
  });
}
