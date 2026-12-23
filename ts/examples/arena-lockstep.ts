import { ProtocolError, type ByteReader, type ByteWriter } from '../src/core/bytes.ts';
import { SimFault } from '../src/core/fault.ts';
import { FX_ONE, fxClamp, fxFromInt, fxMul, fxRatio, type Fixed } from '../src/core/fixed.ts';
import { rngInt, rngNext, rngSeed, type RngState } from '../src/core/rng.ts';
import type { Codec, DeterministicSimulation } from '../src/core/types.ts';

/**
 * Example deterministic simulation: players accelerate around a bounded arena and race
 * for a coin that respawns at RNG-chosen positions. Exercises every determinism rule:
 * fixed-point physics, simulation-owned RNG, and complete serialization.
 */

export interface ArenaInput {
  /** -1, 0, 1 */
  dx: number;
  dy: number;
  boost: boolean;
}

export interface ArenaPlayer {
  x: Fixed;
  y: Fixed;
  vx: Fixed;
  vy: Fixed;
  score: number;
}

export interface ArenaState {
  rng: RngState;
  coinX: Fixed;
  coinY: Fixed;
  players: ArenaPlayer[];
}

/**
 * `step` was given an input count other than the state's player count: a refused call, not a
 * sim fault (the Rust port's SimError::InputCount, for which is_fault() is false). A lockstep
 * client meets it when a State's sim state holds a player count other than its `playerCount`.
 */
export class ArenaInputCountError extends Error {
  override name = 'ArenaInputCountError';
  readonly code = 'input_count';
}

const ARENA = fxFromInt(100);
const ACCEL = fxRatio(1, 4);
const BOOST_ACCEL = fxRatio(1, 2);
const DRAG = fxRatio(9, 10);
const MAX_SPEED = fxFromInt(3);
const PICKUP_RADIUS = fxFromInt(3);

export const arenaInputCodec: Codec<ArenaInput> = {
  encode(w: ByteWriter, v: ArenaInput): void {
    w.u8((v.dx + 1) | ((v.dy + 1) << 2) | (v.boost ? 16 : 0));
  },
  decode(r: ByteReader): ArenaInput {
    const b = r.u8();
    const dx = (b & 3) - 1;
    const dy = ((b >> 2) & 3) - 1;
    if (dx > 1 || dy > 1 || b >> 5 !== 0) throw new ProtocolError('bad arena input');
    return { dx, dy, boost: (b & 16) !== 0 };
  },
  equals: (a, b) => a.dx === b.dx && a.dy === b.dy && a.boost === b.boost,
};

function placeCoin(s: ArenaState): void {
  s.coinX = fxFromInt(rngInt(s.rng, 100));
  s.coinY = fxFromInt(rngInt(s.rng, 100));
}

export const arenaSim: DeterministicSimulation<ArenaState, ArenaInput> = {
  input: arenaInputCodec,
  neutralInput: { dx: 0, dy: 0, boost: false },

  create(seed, playerCount) {
    const s: ArenaState = { rng: rngSeed(seed), coinX: 0, coinY: 0, players: [] };
    for (let i = 0; i < playerCount; i++) {
      s.players.push({ x: fxFromInt(10 + ((i * 80) / Math.max(1, playerCount - 1)) | 0), y: fxFromInt(50), vx: 0, vy: 0, score: 0 });
    }
    placeCoin(s);
    return s;
  },

  step(s, inputs) {
    if (inputs.length !== s.players.length) throw new ArenaInputCountError(`arena: ${inputs.length} inputs for ${s.players.length} players`);
    for (let i = 0; i < s.players.length; i++) {
      const p = s.players[i]!;
      const input = inputs[i]!;
      const accel = input.boost ? BOOST_ACCEL : ACCEL;
      p.vx = fxClamp(fxMul(p.vx, DRAG) + input.dx * accel, -MAX_SPEED, MAX_SPEED);
      p.vy = fxClamp(fxMul(p.vy, DRAG) + input.dy * accel, -MAX_SPEED, MAX_SPEED);
      p.x = fxClamp(p.x + p.vx, 0, ARENA);
      p.y = fxClamp(p.y + p.vy, 0, ARENA);
    }
    // Resolve pickups in slot order so simultaneous arrivals are deterministic.
    for (const p of s.players) {
      const dx = Math.abs(p.x - s.coinX);
      const dy = Math.abs(p.y - s.coinY);
      if (dx < PICKUP_RADIUS && dy < PICKUP_RADIUS) {
        // The score is a varU on the wire: a pickup past 2^32 − 1 is a fault, never a state
        // serialize refuses (the Rust port's SimError::Overflow).
        if (p.score >= 0xffffffff) throw new SimFault('arena: score past 2^32 − 1');
        p.score++;
        placeCoin(s);
      }
    }
    rngNext(s.rng); // ambient randomness each tick, so any divergence snowballs visibly
  },

  serialize(s, w) {
    for (const v of s.rng) w.u32(v);
    w.i32(s.coinX).i32(s.coinY).varU(s.players.length);
    for (const p of s.players) w.i32(p.x).i32(p.y).i32(p.vx).i32(p.vy).varU(p.score);
  },

  deserialize(r) {
    const rng: RngState = [r.u32(), r.u32(), r.u32(), r.u32()];
    const coinX = r.i32();
    const coinY = r.i32();
    const count = r.varUMax(32);
    const players: ArenaPlayer[] = [];
    for (let i = 0; i < count; i++) players.push({ x: r.i32(), y: r.i32(), vx: r.i32(), vy: r.i32(), score: r.varU() });
    return { rng, coinX, coinY, players };
  },

  mergeInputs(older, newer) {
    return { dx: newer.dx, dy: newer.dy, boost: older.boost || newer.boost };
  },
};

/** Deterministic "bot" input pattern for tests and the demo. */
export function botInput(player: number, tick: number): ArenaInput {
  const phase = Math.floor((tick + player * 7) / 12) % 9;
  return { dx: (phase % 3) - 1, dy: (Math.floor(phase / 3) % 3) - 1, boost: (tick + player) % 30 < 3 };
}

export { FX_ONE };
