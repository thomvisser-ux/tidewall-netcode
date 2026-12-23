import { ProtocolError, type ByteReader, type ByteWriter } from '../../ts/src/core/bytes.ts';
import { rngInt, rngNext, rngSeed, type RngState } from '../../ts/src/core/rng.ts';
import type { Codec, DeterministicSimulation } from '../../ts/src/core/types.ts';

/**
 * Tidewall's rules: build dikes on a tidal flat, shell the other dikes, then keep the tide out.
 * Integers only; every rule that needs chance draws from the state's own RNG.
 */

export const W = 44;
export const H = 28;
export const TICK_RATE = 20;
export const ROUNDS = 5;
export const MAX_MORTARS = 12;
export const RELOAD_TICKS = 40;
export const LANTERN_POINTS = 15;
const BLAST_TICKS = 8;
const FLOOD_EVERY = 4;
/** The tide's first 5 s are a warning: the breaches show, and the water has not moved yet. */
const TIDE_RISES_AT = 280;
const MAX_SHELLS = 4 * MAX_MORTARS;
/** One blast a shell at most: a mortar reloads for longer than a blast lasts. */
const MAX_BLASTS = MAX_SHELLS;
/** Every cell of the largest territory dry, and three lanterns lit. */
const MAX_GAIN = 18 * 24 + 3 * LANTERN_POINTS;
const SEA_EDGE = 2;

export const Cell = { Sea: 0, Mud: 1, Wall: 2, Lantern: 3, Mortar: 4 } as const;
export const Phase = { Lobby: 0, Build: 1, Barrage: 2, Tide: 3, Result: 4, Over: 5 } as const;
export type Phase = (typeof Phase)[keyof typeof Phase];

/** Ticks per phase; the lobby has no clock. */
export const PHASE_TICKS: Record<Phase, number> = { 0: 0, 1: 600, 2: 300, 3: 380, 4: 100, 5: 300 };

/** Cell offsets from the cursor, rotated in quarter turns. */
export const PIECES: readonly (readonly (readonly [number, number])[])[] = [
  [[0, 0]],
  [[0, 0], [1, 0]],
  [[-1, 0], [0, 0], [1, 0]],
  [[0, 0], [1, 0], [0, 1]],
  [[-1, 0], [0, 0], [1, 0], [2, 0]],
  [[-1, 0], [0, 0], [1, 0], [1, 1]],
  [[-1, 0], [0, 0], [1, 0], [-1, 1]],
  [[-1, 0], [0, 0], [1, 0], [0, 1]],
  [[-1, 0], [0, 0], [0, 1], [1, 1]],
  [[-1, 1], [-1, 0], [0, 0], [1, 0], [1, 1]],
  [[-1, 0], [0, 0], [1, 0], [1, 1], [1, 2]],
];

export interface TideInput {
  /** False: nobody is at this seat, and a bot plays it. */
  human: boolean;
  x: number;
  y: number;
  /** Press counters, mod 16 (rotate, again and pause: mod 4): a repeated or merged input never repeats a press. */
  act: number;
  rotate: number;
  mortar: number;
  again: number;
  pause: number;
}

export interface TidePlayer {
  human: boolean;
  ready: boolean;
  x: number;
  y: number;
  act: number;
  rotate: number;
  mortar: number;
  again: number;
  pause: number;
  /** Asks for a new match; a second press takes it back. */
  wantsNew: boolean;
  piece: number;
  next: number;
  turn: number;
  /** Mortars waiting to be placed. */
  stock: number;
  score: number;
  gain: number;
  lit: number;
}

export interface Mortar { owner: number; x: number; y: number; reload: number }
export interface Shell { owner: number; fx: number; fy: number; tx: number; ty: number; left: number; total: number }
export interface Blast { x: number; y: number; left: number }

export interface TideState {
  rng: RngState;
  phase: Phase;
  left: number;
  /** Nothing moves and no clock runs. Anyone playing can stop a match, and anyone can resume it. */
  paused: boolean;
  round: number;
  cells: Uint8Array;
  /** 1 where the tide stands on a cell that is not sea. */
  water: Uint8Array;
  players: TidePlayer[];
  mortars: Mortar[];
  shells: Shell[];
  blasts: Blast[];
}

export interface Territory { x0: number; y0: number; x1: number; y1: number; lanterns: readonly (readonly [number, number])[] }

export const at = (x: number, y: number): number => y * W + x;

/** The seats a map exists for. */
export const isSeatCount = (n: number): n is 2 | 4 => n === 2 || n === 4;

const TWO: readonly Territory[] = [0, 1].map((p) => {
  const x0 = p === 0 ? SEA_EDGE : 24;
  const mirror = (dx: number): number => (p === 0 ? x0 + dx : x0 + 17 - dx);
  return { x0, y0: SEA_EDGE, x1: x0 + 17, y1: 25, lanterns: [[mirror(9), 13], [mirror(4), 6], [mirror(4), 21]] };
});
const FOUR: readonly Territory[] = [0, 1, 2, 3].map((p) => {
  const x0 = p % 2 === 0 ? SEA_EDGE : 24;
  const y0 = p < 2 ? SEA_EDGE : 16;
  const mirror = (dx: number): number => (p % 2 === 0 ? x0 + dx : x0 + 17 - dx);
  return { x0, y0, x1: x0 + 17, y1: y0 + 9, lanterns: [[mirror(9), y0 + 4], [mirror(3), y0 + 5], [mirror(15), y0 + 5]] };
});

export function territories(seats: number): readonly Territory[] {
  if (!isSeatCount(seats)) throw new RangeError(`Tidewall seats 2 or 4 players, not ${seats}`);
  return seats === 2 ? TWO : FOUR;
}

export function ownerAt(seats: number, x: number, y: number): number {
  return territories(seats).findIndex((t) => x >= t.x0 && x <= t.x1 && y >= t.y0 && y <= t.y1);
}

export function pieceCells(piece: number, turn: number, x: number, y: number): [number, number][] {
  return PIECES[piece]!.map(([dx, dy]) => {
    for (let i = 0; i < turn; i++) [dx, dy] = [-dy, dx];
    return [x + dx, y + dy];
  });
}

export function canPlace(s: TideState, slot: number, cells: readonly (readonly [number, number])[]): boolean {
  return cells.every(([x, y]) => ownerAt(s.players.length, x, y) === slot && s.cells[at(x, y)] === Cell.Mud && s.water[at(x, y)] === 0);
}

const NEIGHBOURS = [[1, 0], [-1, 0], [0, 1], [0, -1]] as const;

/** One step of the tide: water enters every open cell beside the sea or beside water. Returns the cells it took. */
function floodStep(cells: Uint8Array, water: Uint8Array): number[] {
  const taken: number[] = [];
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      const i = at(x, y);
      if (cells[i] === Cell.Sea || cells[i] === Cell.Wall || water[i] === 1) continue;
      const wet = NEIGHBOURS.some(([dx, dy]) => {
        const nx = x + dx;
        const ny = y + dy;
        if (nx < 0 || ny < 0 || nx >= W || ny >= H) return false;
        return cells[at(nx, ny)] === Cell.Sea || water[at(nx, ny)] === 1;
      });
      if (wet) taken.push(i);
    }
  }
  for (const i of taken) water[i] = 1;
  return taken;
}

/** Where a full tide would stand if it came now: the client shades what this leaves dry. */
export function fullTide(s: TideState): Uint8Array {
  const water = s.water.slice();
  while (floodStep(s.cells, water).length > 0);
  return water;
}

function drawPiece(s: TideState): number {
  return rngInt(s.rng, PIECES.length);
}

function newPlayer(s: TideState): TidePlayer {
  return { human: false, ready: false, x: 0, y: 0, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0, wantsNew: false, piece: drawPiece(s), next: drawPiece(s), turn: 0, stock: 1, score: 0, gain: 0, lit: 0 };
}

/** The ring a lantern starts in, and the one bots keep. */
function ring([lx, ly]: readonly [number, number]): [number, number][] {
  const out: [number, number][] = [];
  for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) if (Math.max(Math.abs(dx), Math.abs(dy)) === 2) out.push([lx + dx, ly + dy]);
  return out;
}

function create(seed: number, seats: number): TideState {
  const s: TideState = { rng: rngSeed(seed), phase: Phase.Lobby, left: 0, paused: false, round: 1, cells: new Uint8Array(W * H), water: new Uint8Array(W * H), players: [], mortars: [], shells: [], blasts: [] };
  territories(seats).forEach((t, owner) => {
    for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) s.cells[at(x, y)] = Cell.Mud;
    for (const [x, y] of t.lanterns) s.cells[at(x, y)] = Cell.Lantern;
    const [lx, ly] = t.lanterns[0]!;
    for (const [x, y] of ring([lx, ly])) s.cells[at(x, y)] = Cell.Wall;
    for (const dy of [-1, 1]) addMortar(s, owner, lx, ly + dy);
    s.players.push({ ...newPlayer(s), x: lx, y: ly });
  });
  return s;
}

function addMortar(s: TideState, owner: number, x: number, y: number): void {
  s.cells[at(x, y)] = Cell.Mortar;
  s.mortars.push({ owner, x, y, reload: 0 });
}

const owned = (s: TideState, owner: number): number => s.mortars.filter((m) => m.owner === owner).length;

function placePiece(s: TideState, slot: number): void {
  const p = s.players[slot]!;
  const cells = pieceCells(p.piece, p.turn, p.x, p.y);
  if (!canPlace(s, slot, cells)) return;
  for (const [x, y] of cells) s.cells[at(x, y)] = Cell.Wall;
  p.piece = p.next;
  p.next = drawPiece(s);
  p.turn = 0;
}

function placeMortar(s: TideState, slot: number, x: number, y: number): boolean {
  const p = s.players[slot]!;
  if (p.stock === 0 || owned(s, slot) >= MAX_MORTARS || !canPlace(s, slot, [[x, y]])) return false;
  addMortar(s, slot, x, y);
  p.stock--;
  return true;
}

function fire(s: TideState, slot: number, tx: number, ty: number): void {
  const target = ownerAt(s.players.length, tx, ty);
  if (target < 0 || target === slot || s.shells.length >= MAX_SHELLS) return;
  let best: Mortar | undefined;
  let bestDistance = 0;
  for (const m of s.mortars) {
    if (m.owner !== slot || m.reload > 0) continue;
    const d = Math.max(Math.abs(m.x - tx), Math.abs(m.y - ty));
    if (best === undefined || d < bestDistance) [best, bestDistance] = [m, d];
  }
  if (best === undefined) return;
  best.reload = RELOAD_TICKS;
  const total = 10 + (bestDistance >> 1);
  s.shells.push({ owner: slot, fx: best.x, fy: best.y, tx, ty, left: total, total });
}

function breakCell(s: TideState, x: number, y: number): void {
  const i = at(x, y);
  if (s.cells[i] === Cell.Mortar) s.mortars = s.mortars.filter((m) => m.x !== x || m.y !== y);
  if (s.cells[i] === Cell.Wall || s.cells[i] === Cell.Mortar) s.cells[i] = Cell.Mud;
}

function stepShells(s: TideState): void {
  for (const b of s.blasts) b.left--;
  s.blasts = s.blasts.filter((b) => b.left > 0);
  for (const shell of s.shells) {
    if (--shell.left > 0) continue;
    breakCell(s, shell.tx, shell.ty);
    // Targets are inside a territory, so every neighbour is on the board.
    for (const [dx, dy] of NEIGHBOURS) if (rngInt(s.rng, 4) === 0) breakCell(s, shell.tx + dx, shell.ty + dy);
    if (s.blasts.length < MAX_BLASTS) s.blasts.push({ x: shell.tx, y: shell.ty, left: BLAST_TICKS });
  }
  s.shells = s.shells.filter((shell) => shell.left > 0);
}

/** Bots mend the rings round their lanterns one block at a time, and shell a random enemy wall. */
function stepBot(s: TideState, slot: number, tick: number): void {
  const t = territories(s.players.length)[slot]!;
  const p = s.players[slot]!;
  const beat = tick + slot * 5;
  if ((s.phase === Phase.Build && beat % 14 === 0) || (s.phase === Phase.Tide && beat % 16 === 0)) {
    // The ring nearest to closed first: under the tide, one lantern saved beats three half-mended.
    const gaps = t.lanterns.map((lantern) => ring(lantern).filter((c) => canPlace(s, slot, [c]))).filter((g) => g.length > 0);
    const gap = gaps.sort((a, b) => a.length - b.length)[0]?.[0];
    if (gap !== undefined) {
      [p.x, p.y] = gap;
      s.cells[at(gap[0], gap[1])] = Cell.Wall;
      return;
    }
    for (const [lx, ly] of t.lanterns) for (const [dx, dy] of [[-1, 0], [1, 0], [0, -1], [0, 1]] as const) if (placeMortar(s, slot, lx + dx, ly + dy)) return;
  }
  if (s.phase === Phase.Barrage && beat % 30 === 0) {
    const targets: number[] = [];
    for (let i = 0; i < s.cells.length; i++) if (s.cells[i] === Cell.Wall && ownerAt(s.players.length, i % W, Math.floor(i / W)) !== slot) targets.push(i);
    if (targets.length === 0) return;
    const i = targets[rngInt(s.rng, targets.length)]!;
    p.x = i % W;
    p.y = Math.floor(i / W);
    fire(s, slot, p.x, p.y);
  }
}

/** Returns whether this player just asked for a new match. */
function stepHuman(s: TideState, slot: number, input: TideInput): boolean {
  const p = s.players[slot]!;
  p.x = input.x;
  p.y = input.y;
  if (!p.human) {
    // Taking the seat: the counters start wherever this client's are.
    p.human = true;
    takeCounters(p, input);
    return false;
  }
  const asked = s.phase !== Phase.Lobby && ((input.again - p.again) & 1) === 1;
  if (asked) p.wantsNew = !p.wantsNew;
  if (s.phase !== Phase.Lobby && s.phase !== Phase.Over && ((input.pause - p.pause) & 1) === 1) s.paused = !s.paused;
  if (s.paused) {
    takeCounters(p, input); // a press made while stopped is spent, not saved up
    return asked && p.wantsNew;
  }
  const acts = (input.act - p.act) & 15;
  p.turn = (p.turn + input.rotate - p.rotate) & 3;
  const mortars = (input.mortar - p.mortar) & 15;
  takeCounters(p, input);
  const building = s.phase === Phase.Build || s.phase === Phase.Tide;
  if (building && mortars > 0) placeMortar(s, slot, p.x, p.y);
  for (let i = 0; i < acts; i++) {
    if (s.phase === Phase.Lobby) p.ready = true;
    else if (building) placePiece(s, slot);
    else if (s.phase === Phase.Barrage) fire(s, slot, p.x, p.y);
  }
  return asked && p.wantsNew;
}

function takeCounters(p: TidePlayer, { act, rotate, mortar, again, pause }: TideInput): void {
  Object.assign(p, { act, rotate, mortar, again, pause });
}

function endTide(s: TideState): void {
  s.water = fullTide(s);
  const seats = s.players.length;
  s.players.forEach((p, slot) => {
    const t = territories(seats)[slot]!;
    let dry = 0;
    for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) if (s.cells[at(x, y)] !== Cell.Wall && s.water[at(x, y)] === 0) dry++;
    p.lit = t.lanterns.filter(([x, y]) => s.water[at(x, y)] === 0).length;
    // Dry ground counts only under a lit lantern: an empty pond scores nothing.
    p.gain = p.lit === 0 ? 0 : dry + p.lit * LANTERN_POINTS;
    p.score += p.gain;
    p.stock = Math.min(MAX_MORTARS, p.stock + 1 + p.lit);
  });
}

function enter(s: TideState, phase: Phase): void {
  s.phase = phase;
  s.left = PHASE_TICKS[phase];
}

function nextPhase(s: TideState): void {
  switch (s.phase) {
    case Phase.Build:
      return enter(s, Phase.Barrage);
    case Phase.Barrage:
      return enter(s, Phase.Tide);
    case Phase.Tide:
      endTide(s);
      return enter(s, Phase.Result);
    case Phase.Result:
      s.water.fill(0);
      if (s.round >= ROUNDS) return enter(s, Phase.Over);
      s.round++;
      return enter(s, Phase.Build);
    case Phase.Over:
      return newMatch(s);
    case Phase.Lobby:
      return;
  }
}

/** Back to the lobby with a fresh board and the same people. */
function newMatch(s: TideState): void {
  const fresh = create(rngNext(s.rng), s.players.length);
  fresh.players.forEach((p, i) => {
    const old = s.players[i]!;
    Object.assign(p, { human: old.human, x: old.x, y: old.y });
    takeCounters(p, old);
  });
  Object.assign(s, fresh);
}

function step(s: TideState, inputs: readonly TideInput[], tick: number): void {
  if (inputs.length !== s.players.length) throw new RangeError(`tidewall: ${inputs.length} inputs for ${s.players.length} seats`);
  if (!s.paused) for (const m of s.mortars) if (m.reload > 0) m.reload--;
  let asked = false;
  inputs.forEach((input, slot) => {
    if (input.human) {
      if (stepHuman(s, slot, input)) asked = true;
      return;
    }
    Object.assign(s.players[slot]!, { human: false, ready: false, wantsNew: false });
    if (!s.paused) stepBot(s, slot, tick);
  });
  // Judged only when somebody asks: a player whose connection drops has not agreed to anything.
  if (asked && s.players.every((p) => !p.human || p.wantsNew)) {
    newMatch(s);
    return enter(s, Phase.Build);
  }
  if (s.paused) return;
  stepShells(s);
  if (s.phase === Phase.Lobby) {
    const humans = s.players.filter((p) => p.human);
    if (humans.length > 0 && humans.every((p) => p.ready)) enter(s, Phase.Build);
    return;
  }
  if (s.phase === Phase.Tide && s.left <= TIDE_RISES_AT && s.left % FLOOD_EVERY === 0) floodStep(s.cells, s.water);
  if (--s.left <= 0) nextPhase(s);
}

const inputCodec: Codec<TideInput> = {
  encode(w: ByteWriter, v: TideInput): void {
    w.u8(v.x).u8(v.y).u8(v.act | (v.rotate << 4) | (v.human ? 64 : 0)).u8(v.mortar | (v.again << 4) | (v.pause << 6));
  },
  decode(r: ByteReader): TideInput {
    const x = r.u8();
    const y = r.u8();
    const b = r.u8();
    const c = r.u8();
    if (x >= W || y >= H || b > 127) throw new ProtocolError('bad tidewall input');
    return { human: (b & 64) !== 0, x, y, act: b & 15, rotate: (b >> 4) & 3, mortar: c & 15, again: (c >> 4) & 3, pause: c >> 6 };
  },
  equals: (a, b) => a.human === b.human && a.x === b.x && a.y === b.y && a.act === b.act && a.rotate === b.rotate && a.mortar === b.mortar && a.again === b.again && a.pause === b.pause,
};

function readCell(r: ByteReader): { x: number; y: number } {
  const x = r.u8();
  const y = r.u8();
  if (x >= W || y >= H) throw new ProtocolError('a position off the board');
  return { x, y };
}

/** A u8 no greater than `max`. */
function small(r: ByteReader, max: number): number {
  const v = r.u8();
  if (v > max) throw new ProtocolError(`${v} is over ${max}`);
  return v;
}

/** Cells and water share a byte; runs of equal bytes are one entry. */
function writeBoard(s: TideState, w: ByteWriter): void {
  const byte = (i: number): number => s.cells[i]! | (s.water[i]! << 3);
  for (let i = 0; i < W * H; ) {
    let n = 1;
    while (i + n < W * H && byte(i + n) === byte(i)) n++;
    w.u8(byte(i)).varU(n);
    i += n;
  }
}

function readBoard(r: ByteReader): { cells: Uint8Array; water: Uint8Array } {
  const cells = new Uint8Array(W * H);
  const water = new Uint8Array(W * H);
  for (let i = 0; i < W * H; ) {
    const b = small(r, 15);
    const n = r.varUMax(W * H - i);
    if (n === 0 || (b & 7) > Cell.Mortar) throw new ProtocolError('bad board run');
    cells.fill(b & 7, i, i + n);
    water.fill(b >> 3, i, i + n);
    i += n;
  }
  return { cells, water };
}

export const tideSim: DeterministicSimulation<TideState, TideInput> = {
  input: inputCodec,
  neutralInput: { human: false, x: 0, y: 0, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0 },
  /** Late inputs share a tick: a press must land where it was made, not where the cursor went next. */
  mergeInputs: (older, newer) =>
    older.human && newer.human && older.act === newer.act && older.rotate === newer.rotate && older.mortar === newer.mortar ? { ...newer, x: older.x, y: older.y } : newer,
  create,
  step,

  serialize(s, w) {
    for (const v of s.rng) w.u32(v);
    w.u8(s.phase).varU(s.left).bool(s.paused).u8(s.round).u8(s.players.length);
    writeBoard(s, w);
    for (const p of s.players) {
      w.bool(p.human).bool(p.ready).u8(p.x).u8(p.y).u8(p.act).u8(p.rotate).u8(p.mortar).u8(p.again).u8(p.pause).bool(p.wantsNew);
      w.u8(p.piece).u8(p.next).u8(p.turn).u8(p.stock).varU(p.score).varU(p.gain).u8(p.lit);
    }
    w.u8(s.mortars.length);
    for (const m of s.mortars) w.u8(m.owner).u8(m.x).u8(m.y).u8(m.reload);
    w.u8(s.shells.length);
    for (const b of s.shells) w.u8(b.owner).u8(b.fx).u8(b.fy).u8(b.tx).u8(b.ty).u8(b.left).u8(b.total);
    w.u8(s.blasts.length);
    for (const b of s.blasts) w.u8(b.x).u8(b.y).u8(b.left);
  },

  deserialize(r) {
    const rng: RngState = [r.u32(), r.u32(), r.u32(), r.u32()];
    const phase = small(r, Phase.Over) as Phase;
    const left = r.varUMax(600);
    const paused = r.bool();
    const round = small(r, ROUNDS);
    const seats = r.u8();
    if (!isSeatCount(seats)) throw new ProtocolError(`${seats} seats`);
    const { cells, water } = readBoard(r);
    const players: TidePlayer[] = [];
    for (let i = 0; i < seats; i++) {
      const human = r.bool();
      const ready = r.bool();
      const { x, y } = readCell(r);
      players.push({
        human, ready, x, y, act: small(r, 15), rotate: small(r, 3), mortar: small(r, 15),
        again: small(r, 3), pause: small(r, 3), wantsNew: r.bool(),
        piece: small(r, PIECES.length - 1), next: small(r, PIECES.length - 1), turn: small(r, 3), stock: small(r, MAX_MORTARS),
        score: r.varUMax(ROUNDS * MAX_GAIN), gain: r.varUMax(MAX_GAIN), lit: small(r, 3),
      });
    }
    const mortars: Mortar[] = [];
    for (let n = small(r, MAX_SHELLS); n > 0; n--) mortars.push({ owner: small(r, seats - 1), ...readCell(r), reload: small(r, RELOAD_TICKS) });
    const shells: Shell[] = [];
    for (let n = small(r, MAX_SHELLS); n > 0; n--) {
      const owner = small(r, seats - 1);
      const from = readCell(r);
      const to = readCell(r);
      if (ownerAt(seats, to.x, to.y) < 0) throw new ProtocolError('a shell aimed at the sea');
      shells.push({ owner, fx: from.x, fy: from.y, tx: to.x, ty: to.y, left: r.u8(), total: r.u8() });
    }
    const blasts: Blast[] = [];
    for (let n = small(r, MAX_BLASTS); n > 0; n--) blasts.push({ ...readCell(r), left: small(r, BLAST_TICKS) });
    return { rng, phase, left, paused, round, cells, water, players, mortars, shells, blasts };
  },
};
