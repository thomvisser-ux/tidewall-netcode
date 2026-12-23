import { ArenaGame, arenaSchema, type ArenaGameOptions } from '../../../../examples/arena-replicated.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput, type ArenaPlayer, type ArenaState } from '../../../../examples/arena-lockstep.ts';
import { ticTacToe, type Move, type TicTacToeState } from '../../../../examples/tictactoe.ts';
import { ByteReader, ByteWriter, ProtocolError } from '../../../core/bytes.ts';
import { SimFault } from '../../../core/fault.ts';
import { fxMul, fxRatio } from '../../../core/fixed.ts';
import { fnv1a32 } from '../../../core/hash.ts';
import { rngSeed } from '../../../core/rng.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, hex, verdict, type Json, type JsonObject } from '../record.ts';
import { u32le, varU, varUPadded } from '../synth.ts';

// The replication categories (replication.ts, C-E35) reach the arena games through this module,
// the generator's one importer of `examples/` (the seam guard's named edges, CONTRACTS C16),
// re-exported by binding so the guard sees no second specifier.
export { ArenaGame, arenaInputCodec, arenaSchema, arenaSim, botInput, type ArenaGameOptions };
// The async categories (async.ts, M2-WP25) reach tic-tac-toe the same way.
export { ticTacToe, type Move, type TicTacToeState };

/**
 * The arena categories (CONTRACTS erratum C-E33, M2-WP1): the lockstep arena's input and state
 * codecs (`arena_input`, `arena_state`), its per-tick FNV-1a state hashes under the bot inputs
 * (`arena_hash`), and the replication arena's world over a session (`arena_world`). Every output
 * is the TS reference's (`ts/examples/arena-*.ts`), which the Rust port in netcore-sim matches.
 */

/**
 * The lockstep arena, for the lockstep categories (categories/lockstep.ts, erratum C-E34): this file
 * is the generator's one gateway to ts/examples (the seam guard's named edges, C16), so the other
 * categories reach the reference sims through it.
 */
export const arenaLockstep = { sim: arenaSim, codec: arenaInputCodec } as const;
export type { ArenaInput, ArenaState };

type Expect = 'accept' | 'reject' | 'fault';

function check(name: string, expect: Expect, got: Expect): void {
  if (expect !== got) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference gave ${got}`);
}

const serialize = (s: ArenaState): Uint8Array => {
  const w = new ByteWriter();
  arenaSim.serialize(s, w);
  return w.finish();
};

const playerJson = (p: ArenaPlayer): Json => ({ x: p.x, y: p.y, vx: p.vx, vy: p.vy, score: p.score });

// ------------------------------------------------------------------ arena_input

export function arenaInputRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      const i = arenaInputCodec.decode(r);
      return { dx: i.dx, dy: i.dy, boost: i.boost, consumed: b.length - r.remaining };
    }, ProtocolError);
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  for (let b = 0; b < 256; b++) {
    const note = b >> 5 !== 0 ? 'out of range: a bit of 5–7 set' : (b & 3) === 3 || ((b >> 2) & 3) === 3 ? 'out of range: an axis field of 3' : undefined;
    add(`byte-${b.toString(16).padStart(2, '0')}`, bytes(b), note);
  }
  add('empty', bytes(), 'truncated');
  add('trailing-1', bytes(0x15, 0x00), 'one input byte is consumed; the rest is the caller’s');
  add('trailing-2', bytes(0x05, 0xff, 0xff));
  return set;
}

// ------------------------------------------------------------------ arena_state

/** A state from its fields, for the crafted records. */
function state(rng: [number, number, number, number], coinX: number, coinY: number, players: ArenaPlayer[]): ArenaState {
  return { rng, coinX, coinY, players };
}

const player = (x: number, y: number, vx = 0, vy = 0, score = 0): ArenaPlayer => ({ x, y, vx, vy, score });

function simState(seed: number, players: number, ticks: number): ArenaState {
  const s = arenaSim.create(seed, players);
  for (let t = 0; t < ticks; t++) {
    arenaSim.step(
      s,
      Array.from({ length: players }, (_, p) => botInput(p, t)),
      t,
    );
  }
  return s;
}

export function arenaStateRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Exclude<Expect, 'fault'>, note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      const s = arenaSim.deserialize(r);
      return { rng: [...s.rng], coinX: s.coinX, coinY: s.coinY, players: s.players.map(playerJson), consumed: b.length - r.remaining };
    }, ProtocolError);
    check(name, expect, v.ok ? 'accept' : 'reject');
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  for (const [seed, players, ticks] of [
    [1, 1, 0],
    [1, 2, 60],
    [0xffffffff, 3, 7],
    [0, 8, 300],
    [12345, 16, 120],
    [0x4d500001, 32, 600],
  ] as const) {
    add(`sim-${seed}-${players}-${ticks}`, serialize(simState(seed, players, ticks)), 'accept');
  }
  const extremes = player(-0x80000000, 0x7fffffff, -0x80000000, 0x7fffffff, 0xffffffff);
  const big = serialize(state([0, 0xffffffff, 1, 0x80000000], -1, 0x7fffffff, Array.from({ length: 32 }, () => extremes)));
  add('max-len', big, 'accept', 'the declared maximum, 697 bytes');
  const zero = serialize(state([1, 2, 3, 4], 0, 0, []));
  add('zero-players', zero, 'accept', 'varUMax(32) accepts a count of 0');
  add('trailing', concat(zero, bytes(0, 1, 2)), 'accept', 'bytes after the state are the caller’s: consumed stops at the state');
  const two = serialize(simState(7, 2, 40));
  // Truncation at every field boundary of a two-player state, and inside a field.
  for (const at of [0, 1, 15, 16, 20, 23, 24, 25, 29, 41, 42, two.length - 1]) add(`truncated-${at}`, two.slice(0, at), 'reject', `truncated: ${at} of ${two.length} bytes`);
  const head = two.slice(0, 24);
  add('count-33', concat(head, varU(33)), 'reject', 'over a field maximum: 32 players');
  add('count-255', concat(head, varU(255)), 'reject', 'over a field maximum, as a two-byte varU');
  add('count-non-canonical', concat(head, varUPadded(1, 1), two.slice(25)), 'reject', 'non-canonical varint: count 1 as 0x81 0x00');
  const onePlayer = (score: Uint8Array): Uint8Array => concat(head, varU(1), new Uint8Array(16), score);
  add('score-max', onePlayer(varU(0xffffffff)), 'accept');
  add('score-non-canonical', onePlayer(varUPadded(5, 2)), 'reject', 'non-canonical varint: a padded score');
  add('score-overflow', onePlayer(bytes(0xff, 0xff, 0xff, 0xff, 0x10)), 'reject', 'out of range: a fifth score byte above 0x0f');
  add('score-too-long', onePlayer(bytes(0x80, 0x80, 0x80, 0x80, 0x80, 0x00)), 'reject', 'out of range: a six-byte score');
  add('rng-words', concat(u32le(0xdeadbeef), u32le(0), u32le(0x7fffffff), u32le(0x80000000), new Uint8Array(8), varU(0)), 'accept');
  return set;
}

// ------------------------------------------------------------------ arena_hash

interface HashCase {
  name: string;
  start: { seed: number; players: number } | { state: ArenaState };
  tick0?: number;
  ticks: number;
  expect: Expect;
  note?: string;
}

function hashRecord(c: HashCase): { in: JsonObject; out: JsonObject | 'fault' } {
  const s = 'seed' in c.start ? arenaSim.create(c.start.seed, c.start.players) : structuredClone(c.start.state);
  const input: JsonObject = 'seed' in c.start ? { seed: c.start.seed, players: c.start.players } : { state: hex(serialize(c.start.state)) };
  const tick0 = c.tick0 ?? 0;
  const inJson: JsonObject = { ...input, ...(c.tick0 === undefined ? {} : { tick0 }), ticks: c.ticks };
  const hashes: number[] = [fnv1a32(serialize(s))];
  try {
    for (let k = 0; k < c.ticks; k++) {
      const t = tick0 + k;
      arenaSim.step(
        s,
        s.players.map((_, p) => botInput(p, t)),
        t,
      );
      hashes.push(fnv1a32(serialize(s)));
    }
  } catch (e) {
    if (!(e instanceof SimFault)) throw e;
    check(c.name, c.expect, 'fault');
    return { in: inJson, out: 'fault' };
  }
  check(c.name, c.expect, 'accept');
  return { in: inJson, out: { hashes, state: hex(serialize(s)) } };
}

const FX = 65536;

export function arenaHashRecords(): RecordSet {
  const set = new RecordSet();
  const add = (c: HashCase): void => {
    if (omitted(c.name)) return;
    const r = hashRecord(c);
    set.add({ case: c.name, in: r.in, out: r.out, ...(c.note === undefined ? {} : { note: c.note }) });
  };
  const rng = (seed: number): [number, number, number, number] => rngSeed(seed);
  // (a) the L32 reference session: 32 players, 60 s at 60 Hz (PLAN §2.1).
  add({ name: 'ah-a', start: { seed: 0x4d500001, players: 32 }, ticks: 3600, expect: 'accept', note: 'L32: 32 players, 3600 ticks' });
  // (b) an int32 position sum: TS's fxClamp operand fault, Rust's SimError::Overflow.
  add({ name: 'ah-b', start: { state: state(rng(2), 0, 0, [player(0x7fffffff - FX, 50 * FX, 3 * FX, 0)]) }, ticks: 2, expect: 'fault', note: 'x + vx leaves int32' });
  // (c) a pickup at score 2^32 − 1.
  add({ name: 'ah-c', start: { state: state(rng(3), 40 * FX, 40 * FX, [player(40 * FX, 40 * FX, 0, 0, 0xffffffff)]) }, ticks: 1, expect: 'fault', note: 'score past 2^32 − 1' });
  // (d) a state of zero players, which decodes: only the ambient draw.
  add({ name: 'ah-d', start: { state: state(rng(4), 5 * FX, 6 * FX, []) }, ticks: 20, expect: 'accept' });
  for (const seed of [0, 1, 0xffffffff, 0x4d500001]) {
    for (const players of [1, 2, 3, 8, 16, 31, 32]) {
      add({ name: `grid-${seed}-${players}`, start: { seed, players }, ticks: 240, expect: 'accept' });
    }
  }
  add({ name: 'bot-near-tick-max', start: { seed: 9, players: 4 }, tick0: 0xfffffefe, ticks: 256, expect: 'accept', note: 'botInput at ticks up to 2^32 − 3' });
  add({ name: 'hostile-velocity', start: { state: state(rng(5), 0, 0, [player(50 * FX, 50 * FX, -0x80000000, 0x7fffffff), player(0, 100 * FX, 0x7fffffff, -0x80000000)]) }, ticks: 30, expect: 'accept', note: 'fxMul is total; the clamp brings the velocity back' });
  add({ name: 'outside-arena', start: { state: state(rng(6), 50 * FX, 50 * FX, [player(-0x80000000 + 4 * FX, 0x7fffffff - 4 * FX, 0, 0), player(200 * FX, -200 * FX)]) }, ticks: 30, expect: 'accept', note: 'positions outside [0, 100] clamp back in without a fault' });
  add({ name: 'pickup-simultaneous', start: { state: state(rng(7), 30 * FX, 30 * FX, [player(30 * FX, 30 * FX), player(30 * FX + 1, 30 * FX - 1), player(31 * FX, 29 * FX)]) }, ticks: 60, expect: 'accept', note: 'slot 0 takes the coin; the others test the new one' });
  add({ name: 'pickup-edge', start: { state: state(rng(8), 30 * FX, 30 * FX, [player(33 * FX - 1, 27 * FX + 1), player(33 * FX, 30 * FX)]) }, ticks: 1, expect: 'accept', note: 'players at the pickup half-width after their first move' });
  add({ name: 'score-max-minus-1', start: { state: state(rng(9), 40 * FX, 40 * FX, [player(40 * FX, 40 * FX, 0, 0, 0xfffffffe)]) }, ticks: 3, expect: 'accept', note: 'the last pickup that fits' });
  add({ name: 'coin-hostile', start: { state: state(rng(10), -0x80000000, 0x7fffffff, [player(0, 100 * FX)]) }, ticks: 30, expect: 'accept', note: 'a coin outside the arena: distances are exact' });
  add({ name: 'fault-later', start: { state: state(rng(11), 0, 0, [player(10 * FX, 10 * FX), player(0x7fffffff - FX, 0, 3 * FX, 0)]) }, ticks: 10, expect: 'fault', note: 'a fault in slot 1 after slot 0 has moved' });
  // Review C: the int32 bound of `p + v'` on each axis and side. At tick 48, botInput(0) is
  // no stick and no boost, so v' = fxMul(v, DRAG) and the sum TS checks is exactly p + v'.
  const v3 = fxMul(3 * FX, fxRatio(9, 10));
  const MAXI = 0x7fffffff;
  const MINI = -0x80000000;
  const edge = (name: string, p: ArenaPlayer, expect: Expect, note: string): void =>
    add({ name, start: { state: state(rng(12), 0, 0, [p]) }, tick0: 48, ticks: 1, expect, note });
  edge('x-exact-max', player(MAXI - v3, 50 * FX, 3 * FX, 0), 'accept', 'x + vx is exactly INT_MAX: in range, clamped to 100');
  edge('x-exact-min', player(MINI + v3, 50 * FX, -3 * FX, 0), 'accept', 'x + vx is exactly INT_MIN: in range, clamped to 0');
  edge('x-min-1', player(MINI + v3 - 1, 50 * FX, -3 * FX, 0), 'fault', 'x + vx is INT_MIN − 1');
  edge('y-max+1', player(50 * FX, MAXI - v3 + 1, 0, 3 * FX), 'fault', 'y + vy is INT_MAX + 1');
  edge('y-min-1', player(50 * FX, MINI + v3 - 1, 0, -3 * FX), 'fault', 'y + vy is INT_MIN − 1');
  // Review F: the pickup test is strict, |d| < 3 on each axis. At tick 48 with no velocity
  // the player does not move, so the distance after the move is exactly what is written.
  const reach = (name: string, x: number, y: number, note: string): void =>
    add({ name, start: { state: state(rng(13), 30 * FX, 30 * FX, [player(x, y)]) }, tick0: 48, ticks: 1, expect: 'accept', note });
  reach('pickup-x-at-radius', 33 * FX, 30 * FX, 'dx is exactly 3: no pickup');
  reach('pickup-x-inside', 33 * FX - 1, 30 * FX, 'dx is 3 − 2^−16: a pickup');
  reach('pickup-y-at-radius', 30 * FX, 27 * FX, 'dy is exactly 3: no pickup');
  reach('pickup-y-inside', 30 * FX, 27 * FX + 1, 'dy is 3 − 2^−16: a pickup');
  add({ name: 'no-ticks', start: { seed: 77, players: 5 }, ticks: 0, expect: 'accept', note: 'the created state’s hash alone' });
  return set;
}

// ------------------------------------------------------------------ arena_world

type WorldEvent = { event: 'join'; player: number } | { event: 'leave'; player: number } | { event: 'input'; player: number; input: number } | { event: 'step'; tick: number };

function worldRecord(name: string, options: { pickups: number; moving: boolean }, events: WorldEvent[]): { in: JsonObject; out: JsonObject } {
  const o: ArenaGameOptions = { pickups: options.pickups, movingPickups: options.moving };
  const g = new ArenaGame(o);
  const worlds: Json[] = [];
  for (const e of events) {
    if (e.event === 'join') g.onJoin(e.player);
    else if (e.event === 'leave') g.onLeave(e.player);
    else if (e.event === 'input') g.applyInput(e.player, arenaInputCodec.decode(new ByteReader(bytes(e.input))));
    else {
      g.step(e.tick);
      worlds.push([...g.entities()].map(([id, s]) => ({ id, kind: s.type, fields: [...s.fields] })));
    }
  }
  if (worlds.length === 0) throw new GeneratorError('unexpected_verdict', `${name}: no step event, so no world`);
  return { in: { pickups: options.pickups, moving: options.moving, events: events.map((e) => ({ ...e })) }, out: { worlds } };
}

export function arenaWorldRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, options: { pickups: number; moving: boolean }, events: WorldEvent[], note?: string): void => {
    if (omitted(name)) return;
    const r = worldRecord(name, options, events);
    set.add({ case: name, in: r.in, out: r.out, ...(note === undefined ? {} : { note }) });
  };
  const join = (player: number): WorldEvent => ({ event: 'join', player });
  const leave = (player: number): WorldEvent => ({ event: 'leave', player });
  const input = (player: number, b: number): WorldEvent => ({ event: 'input', player, input: b });
  const step = (tick: number): WorldEvent => ({ event: 'step', tick });
  // Every input byte the codec accepts, twice, for one avatar.
  const accepted = Array.from({ length: 32 }, (_, b) => b).filter((b) => (b & 3) !== 3 && ((b >> 2) & 3) !== 3);
  add('inputs-every-byte', { pickups: 0, moving: false }, [join(1), ...accepted.flatMap((b, t) => [input(1, b), input(1, b), step(t)])]);
  add('clamp-at-edges', { pickups: 0, moving: false }, [join(3), ...Array.from({ length: 900 }, () => input(3, 0x10 | 2 | (0 << 2))), step(0), ...Array.from({ length: 900 }, () => input(3, 0x10 | 0 | (2 << 2))), step(1)], 'boosted to x = 100000, y = 0, then back');
  add('join-order-and-rejoin', { pickups: 3, moving: false }, [join(5), join(2), join(9), step(0), leave(2), step(1), join(2), input(2, 0x06), step(2), leave(5), leave(9), step(3)], 'Map insertion order: a rejoin appends');
  add('moving-pickups', { pickups: 8, moving: true }, [join(1), step(0), step(1), step(59), step(0x7fffffff), step(0xfffffffe)], 'the pickup formula at large ticks');
  add('owner-max-handle', { pickups: 0, moving: false }, [join(0), join(999_999), join(500_000), step(0)], 'the owner field holds the handle, up to the game ceiling 999999 (review B)');
  add('r32-shape', { pickups: 468, moving: true }, [...Array.from({ length: 32 }, (_, i) => join(i + 1)), ...Array.from({ length: 32 }, (_, i) => input(i + 1, botByte(i, 0))), step(0), ...Array.from({ length: 32 }, (_, i) => input(i + 1, botByte(i, 1))), step(1)], 'R32: 32 players and 468 moving pickups');
  add('no-avatars', { pickups: 2, moving: false }, [step(0), step(1)]);
  add('leave-all', { pickups: 1, moving: true }, [join(1), join(2), leave(1), leave(2), step(4)]);
  return set;
}

/** The byte of botInput(player, tick). */
function botByte(player: number, tick: number): number {
  const w = new ByteWriter(1);
  arenaInputCodec.encode(w, botInput(player, tick));
  return w.finish()[0]!;
}
