/**
 * Lockstep wire messages (first byte of each transport message). Ticks that may be -1
 * ("nothing yet") travel as tick+1.
 *
 * State   (reliable,   S→C) u8 type | u8 reason | varU slot | varU playerCount | varU tickRate
 *                           | varU hashInterval | varU tick+1 | row lastInputs | varBytes state
 * Inputs  (unreliable, C→S) u8 type | varU confirmedTick+1 | varU startTick | varU count | run inputs
 *                           | u8 hasHash | [varU hashTick | u32 hash]
 * Confirm (unreliable, S→C) u8 type | varU yourHighestInputTick+1 | varU headTick+1 | varU startTick
 *                           | varU count | row* (each row delta-masked against the previous)
 */
import { ByteReader, ProtocolError } from '../core/bytes.ts';
import { decodeRow, decodeRun } from '../core/runs.ts';
import { MAX_PLAYERS, type Codec, type DeterministicSimulation, type Tick } from '../core/types.ts';

export const LockstepMsg = {
  State: 0x10,
  Inputs: 0x11,
  Confirm: 0x12,
} as const;

export const StateReason = {
  Start: 0,
  Resync: 1,
} as const;

/** Redundant inputs per Inputs message; covers ~0.5 s of loss at 60 Hz. */
export const MAX_INPUTS_PER_MESSAGE = 32;
export const MAX_CONFIRM_TICKS = 64;
export const MAX_STATE_BYTES = 1 << 20;

/**
 * The three decoders, each reading a message's body after its type byte (M2-WP2: shared by the
 * client, the server and the vector generator, so the vectors are the receive paths' own reads).
 * Each makes exactly the receive path's checks, in its read order, and throws ProtocolError.
 */

/** A decoded State. */
export interface StateMessage<S, I> {
  reason: number;
  slot: number;
  playerCount: number;
  tickRate: number;
  hashInterval: number;
  tick: Tick;
  lastInputs: I[];
  state: S;
}

export function decodeState<S, I>(sim: DeterministicSimulation<S, I>, r: ByteReader): StateMessage<S, I> {
  const reason = r.u8();
  if (reason !== StateReason.Start && reason !== StateReason.Resync) throw new ProtocolError('bad state reason');
  const slot = r.varU();
  const playerCount = r.varU();
  if (playerCount < 1 || playerCount > MAX_PLAYERS || slot >= playerCount) throw new ProtocolError('bad slot');
  const tickRate = r.varU();
  const hashInterval = r.varU();
  if (tickRate < 1 || tickRate > 1000 || hashInterval < 1) throw new ProtocolError('bad timing');
  const tick = r.varU() - 1;
  const lastInputs = decodeRow(sim.input, r, playerCount, undefined);
  // The state field holds exactly one state: bytes the sim left unread are trailing bytes,
  // which PROTOCOL §Primitive encodings makes an error (review M2-WP0 K).
  const stateReader = new ByteReader(r.varBytes(MAX_STATE_BYTES));
  const state = sim.deserialize(stateReader);
  stateReader.expectEnd();
  r.expectEnd();
  return { reason, slot, playerCount, tickRate, hashInterval, tick, lastInputs, state };
}

/** A decoded Inputs. `hash` is absent when the message carries none. */
export interface InputsMessage<I> {
  ack: Tick;
  start: number;
  inputs: I[];
  hash: { tick: number; value: number } | undefined;
}

export function decodeInputs<I>(codec: Codec<I>, r: ByteReader): InputsMessage<I> {
  const ack = r.varU() - 1;
  const start = r.varU();
  const count = r.varUMax(MAX_INPUTS_PER_MESSAGE);
  const inputs = decodeRun(codec, r, count);
  const hasHash = r.bool();
  const hashTick = hasHash ? r.varU() : -1;
  const hashValue = hasHash ? r.u32() : 0;
  r.expectEnd();
  return { ack, start, inputs, hash: hasHash ? { tick: hashTick, value: hashValue } : undefined };
}

/** A decoded Confirm, for a session of `playerCount` players. */
export interface ConfirmMessage<I> {
  highestInputTick: Tick;
  head: Tick;
  start: number;
  rows: I[][];
}

export function decodeConfirm<I>(codec: Codec<I>, r: ByteReader, playerCount: number): ConfirmMessage<I> {
  const highestInputTick = r.varU() - 1;
  const head = r.varU() - 1;
  const start = r.varU();
  const count = r.varUMax(MAX_CONFIRM_TICKS);
  const rows: I[][] = [];
  for (let i = 0; i < count; i++) rows.push(decodeRow(codec, r, playerCount, rows[i - 1]));
  r.expectEnd();
  if (count > 0 && start + count - 1 > head) throw new ProtocolError('confirmed tick beyond head');
  return { highestInputTick, head, start, rows };
}
