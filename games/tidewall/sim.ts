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
/** Room for this many kinds of program in an input. */
const MAX_PERSONA = 7;
export const MAX_MORTARS = 12;
export const RELOAD_TICKS = 40;
/** How long a mortar that was hit is out of the fight. */
export const KNOCKED_TICKS = 70;
export const LANTERN_POINTS = 15;
const BLAST_TICKS = 8;
const FLOOD_EVERY = 4;
const MAX_ENGINES = 4 * MAX_MORTARS;
/** How many stones a volley has. */
export const VOLLEY = 6;
const MAX_SHELLS = MAX_ENGINES + 4 * VOLLEY;
/** One blast a shell at most: a mortar reloads for longer than a blast lasts, and a volley comes once a round. */
const MAX_BLASTS = MAX_SHELLS;
/** Every cell of the largest territory dry, and three lanterns lit. */
const MAX_DRY = 18 * 24 + 3 * LANTERN_POINTS;
/** What a point is worth in each round under the growing moon. */
export const MOON = [1, 1, 2, 2, 3] as const;
const MAX_GAIN = MAX_DRY * MOON[4];
/** The round a match under the moon goes from the Bronze Age to the Age of Dikes. */
export const DIKES_FROM = 3;
/** Under the moon a block of up to this many cells is stone, and a larger one timber. */
export const STONE_CELLS = 3;
const SEA_EDGE = 2;
/** A skipping shot's first landing and the walls it goes on to, and how far it reaches for the next. */
const SKIP_HITS = 5;
const SKIP_REACH = 8;
/** How far a pump keeps the water off, across and down, and for how long. */
export const PUMP_RADIUS = 4;
export const PUMP_TICKS = 100;
/** The leader's uses of a special weapon in a round, and everyone else's. */
const CHARGES = [1, 2] as const;
const MAX_PUMPS = 4 * CHARGES[1];
/** How far wet hides reach over their owner's walls, and for how long. */
export const HIDES_RADIUS = 3;
export const HIDES_TICKS = 100;
/** How far hornets fly from where their nest breaks, and how long the crews stay away. */
const HORNETS_RADIUS = 3;
export const HORNETS_TICKS = 110;
/** How long a wall burns, how long before that takes the walls beside it, and how often it does. */
export const BURN_TICKS = 50;
const CATCH_AFTER = 20;
const CATCH_PERCENT = 65;
const MAX_FIRES = 96;
/** How far along the walls a player is told a fire may well go. */
const LIKELY_BURN = 2;

export const Cell = { Sea: 0, Mud: 1, Wall: 2, Lantern: 3, Mortar: 4, /** Where a heavy shell struck bare ground: nothing can be built there until the ebb. */ Crater: 5 } as const;
export const Phase = { Lobby: 0, Build: 1, Barrage: 2, Tide: 3, Result: 4, Over: 5 } as const;
/** What a player can carry into a round beside plain shells. A shell's kind is Plain or one of these; pumps and hides are no shells. */
export const Special = { Heavy: 0, Skip: 1, Pump: 2, Pot: 4, Hornets: 5, Hides: 6 } as const;
const PLAIN = 3;
/** A stone of a volley that also sets light to the timber beside where it lands. */
const EMBER = 7;
/** Heron's one shot. Its `hops` say how it lands: bit 0 upright, bit 1 five cells and not three, bit 2 leaves a crater. */
const LANCE = 8;
const MAX_HOPS = 7;
/** Who gives a player's orders under the moon: one order each, once a round. */
export const Chief = { Bricklayer: 0, Cinder: 1, Dredge: 2, Magpie: 3, Heron: 4 } as const;
export const CHIEFS = 5;
/** From this round, the half moon, every commander is a veteran, whose order takes one of two better forms. */
export const VETERAN_FROM = 3;
/** How many single stones Bricklayer's order brings, and in a veteran's first form; in the second they also fill craters. */
export const SINGLES = 4;
export const MORE_SINGLES = 6;
/** How many cells Dredge's bank covers, and in a veteran's first form; in the second it also fills craters. */
const BANK = 5;
const LONG_BANK = 7;
/** How many engines Magpie turns, from how far round the cursor, and in a veteran's first form; in the second their crews also run off. */
const TURNED = 4;
const REACH = 3;
const LONG_REACH = 5;
/** How long everybody sees where an order will strike before it does, and Heron's cold light. */
export const WARN_TICKS = 10;
export const LIGHT_TICKS = 20;
export const Era = { Dikes: 0, Bronze: 1 } as const;
/**
 * What is played. Moon goes through the ages: rounds are worth more and more, blocks are timber or stone,
 * water cut off from the sea drains, and each weapon is carried once. The others stay in one age and have none of that.
 */
export const Mode = { Moon: 0, Dikes: 1, Bronze: 2 } as const;
export const MODES = 3;
/** Every weapon there is, in the order a player's `pick` counts them: the Bronze Age's three, then those of the Age of Dikes. */
export const ARMS = [Special.Pot, Special.Hornets, Special.Hides, Special.Heavy, Special.Skip, Special.Pump] as const;
const ARMS_AN_AGE = 3;
/** The `pick` of a player who carries nothing. */
export const NOTHING = ARMS.length;
export type Phase = (typeof Phase)[keyof typeof Phase];

/** Ticks per phase; the lobby has no clock. */
export const PHASE_TICKS: Record<Phase, number> = { 0: 0, 1: 600, 2: 300, 3: 380, 4: 100, 5: 300 };
/** The tide's first 5 s are a warning: the breaches show, and the water has not moved yet. */
const WARNING_TICKS = 100;
/** Under the moon late repairs drain a fort, so there is less time for them: with 14 s, whoever built nothing at all before the tide won with four seats. */
const MOON_TIDE_TICKS = 200;

export const phaseTicks = (mode: number, phase: Phase): number => (mode === Mode.Moon && phase === Phase.Tide ? MOON_TIDE_TICKS : PHASE_TICKS[phase]);
/** What is left of a tide when its water begins to move. */
export const risesAt = (mode: number): number => phaseTicks(mode, Phase.Tide) - WARNING_TICKS;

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
  /** Press counters, mod 16 for act and mortar and mod 4 for the rest: a repeated or merged input never repeats a press. */
  act: number;
  rotate: number;
  mortar: number;
  again: number;
  pause: number;
  level: number;
  /** Trades the piece in hand for the next one. */
  swap: number;
  /** Uses the special weapon at the cursor. */
  special: number;
  /** Which of ARMS is wanted, or NOTHING: what it says as a barrage begins is what is carried. */
  pick: number;
  /** Asks for the next of the modes; only between matches. */
  mode: number;
  /** Which of Chief is wanted: it stands once the first barrage begins, or the first order is given. */
  chief: number;
  /** Which of its two forms a veteran's order takes: it stands once such an order is given. */
  form: number;
  /** Gives the commander's order, at the cursor. */
  order: number;
  /** 0 for a person; otherwise which program is at the controls, so that everyone can see it. */
  persona: number;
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
  level: number;
  swap: number;
  special: number;
  /** What is carried, or will be if the barrage begins now: an index into ARMS, or NOTHING. */
  pick: number;
  mode: number;
  chief: number;
  form: number;
  order: number;
  /** Orders left: 1 or 0. */
  orders: number;
  /** The veteran's form has been used, and stays. */
  sworn: boolean;
  /** Loose stones left: a press lays one where the block in hand does not fit. */
  singles: number;
  /** The ticks until an order that is shown first is carried out, or 0, and where. */
  wait: number;
  ox: number;
  oy: number;
  oturn: number;
  /** Which of ARMS have been carried in this match under the moon, a bit each. */
  spent: number;
  /** Uses left of the special weapon this round. */
  charges: number;
  persona: number;
  /** Asks for a new match; a second press takes it back. */
  wantsNew: boolean;
  piece: number;
  next: number;
  turn: number;
  /** Mortars waiting to be placed. */
  stock: number;
  score: number;
  gain: number;
  /** What each round so far has brought. */
  gains: number[];
  lit: number;
}

export interface Mortar { owner: number; x: number; y: number; reload: number }
export interface Shell { owner: number; fx: number; fy: number; tx: number; ty: number; left: number; total: number; kind: number; hops: number }
export interface Blast { x: number; y: number; left: number; kind: number }
/** A pump at work, or hides hung over walls. */
export interface Pump { owner: number; x: number; y: number; left: number; kind: number }
/** A burning wall. */
export interface Fire { x: number; y: number; left: number }

export interface TideState {
  rng: RngState;
  phase: Phase;
  left: number;
  /** Nothing moves and no clock runs. Anyone playing can stop a match, and anyone can resume it. */
  paused: boolean;
  /** How well the bots play: an index into BOTS. Anyone playing can change it. */
  level: number;
  /** Which of Mode is played. */
  mode: number;
  round: number;
  cells: Uint8Array;
  /** 1 where the tide stands on a cell that is not sea. */
  water: Uint8Array;
  /** 1 where a wall is of stone: it neither burns nor splinters. Only under the moon. */
  stone: Uint8Array;
  players: TidePlayer[];
  mortars: Mortar[];
  shells: Shell[];
  blasts: Blast[];
  pumps: Pump[];
  fires: Fire[];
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

/** Which age's engines and weapons a match is at. */
export const eraOf = (s: TideState): number => (s.mode === Mode.Moon ? (s.round < DIKES_FROM ? Era.Bronze : Era.Dikes) : s.mode === Mode.Bronze ? Era.Bronze : Era.Dikes);

/** What a point is worth this round. */
export const moonOf = (s: TideState): number => (s.mode === Mode.Moon ? MOON[s.round - 1]! : 1);

/** Whether a piece is laid in stone. */
export const isStone = (s: TideState, piece: number): boolean => s.mode === Mode.Moon && PIECES[piece]!.length <= STONE_CELLS;

/** Stone sinks: it can also be laid where the water already stands. */
export function canPlace(s: TideState, slot: number, cells: readonly (readonly [number, number])[], stone = false, fills = false): boolean {
  return cells.every(([x, y]) => ownerAt(s.players.length, x, y) === slot && (s.cells[at(x, y)] === Cell.Mud || (fills && s.cells[at(x, y)] === Cell.Crater)) && (stone || s.water[at(x, y)] === 0));
}

export const isVeteran = (s: TideState): boolean => s.mode === Mode.Moon && s.round >= VETERAN_FROM;
/** Whether a player's loose stones can also close a crater. */
export const fillsCraters = (s: TideState, p: TidePlayer): boolean => p.singles > 0 && p.form === 1 && isVeteran(s);
/** Whether a loose stone can go on a cell. It does only where the block in hand does not fit, so having some never holds a player up. */
export const canLoose = (s: TideState, slot: number, x: number, y: number): boolean => s.players[slot]!.singles > 0 && canPlace(s, slot, [[x, y]], true, fillsCraters(s, s.players[slot]!));

const NEIGHBOURS = [[1, 0], [-1, 0], [0, 1], [0, -1]] as const;

/** Whether the sea or standing water is beside cell `i`. */
function besideWater(cells: Uint8Array, water: Uint8Array, i: number): boolean {
  const x = i % W;
  return (x > 0 && (cells[i - 1] === Cell.Sea || water[i - 1] === 1))
    || (x < W - 1 && (cells[i + 1] === Cell.Sea || water[i + 1] === 1))
    || (i >= W && (cells[i - W] === Cell.Sea || water[i - W] === 1))
    || (i < W * (H - 1) && (cells[i + W] === Cell.Sea || water[i + W] === 1));
}

/** One step of the tide: water enters every open cell beside the sea or beside water. */
function floodStep(cells: Uint8Array, water: Uint8Array): void {
  const taken: number[] = [];
  for (let i = 0; i < W * H; i++) {
    if (cells[i] !== Cell.Sea && cells[i] !== Cell.Wall && water[i] === 0 && besideWater(cells, water, i)) taken.push(i);
  }
  for (const i of taken) water[i] = 1;
}

/** Where a full tide would stand if it came now: the client shades what this leaves dry. Under the moon, water the sea cannot reach drains. */
export function fullTide(s: TideState): Uint8Array {
  const { cells } = s;
  const water = s.mode === Mode.Moon ? new Uint8Array(W * H) : s.water.slice();
  const open: number[] = [];
  const enter = (i: number): void => {
    if (cells[i] === Cell.Sea || cells[i] === Cell.Wall || water[i] === 1) return;
    water[i] = 1;
    open.push(i);
  };
  for (let i = 0; i < W * H; i++) if (besideWater(cells, water, i)) enter(i);
  for (let i = open.pop(); i !== undefined; i = open.pop()) {
    const x = i % W;
    if (x > 0) enter(i - 1);
    if (x < W - 1) enter(i + 1);
    if (i >= W) enter(i - W);
    if (i < W * (H - 1)) enter(i + W);
  }
  return water;
}

/** Any piece but the one it will wait behind, and under the moon one of the other material, so that a swap always offers a choice. */
function drawPiece(s: TideState, held: number): number {
  if (s.mode === Mode.Moon) {
    const others = PIECES.flatMap((_, i) => (isStone(s, i) === isStone(s, held) ? [] : [i]));
    return others[rngInt(s.rng, others.length)]!;
  }
  return (held + 1 + rngInt(s.rng, PIECES.length - 1)) % PIECES.length;
}

function newPlayer(s: TideState): TidePlayer {
  const piece = rngInt(s.rng, PIECES.length);
  return { human: false, ready: false, x: 0, y: 0, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0, level: 0, swap: 0, special: 0, pick: NOTHING, mode: 0, chief: 0, form: 0, order: 0, orders: 1, sworn: false, singles: 0, wait: 0, ox: 0, oy: 0, oturn: 0, spent: 0, charges: CHARGES[s.mode === Mode.Moon ? 1 : 0], persona: 0, wantsNew: false, piece, next: drawPiece(s, piece), turn: 0, stock: 1, score: 0, gain: 0, gains: [], lit: 0 };
}

/** The square ring of cells `r` from a lantern. The one at 2 is where a lantern starts, and what every bot keeps. */
function ring([lx, ly]: readonly [number, number], r = 2): [number, number][] {
  const out: [number, number][] = [];
  for (let dy = -r; dy <= r; dy++) for (let dx = -r; dx <= r; dx++) if (Math.max(Math.abs(dx), Math.abs(dy)) === r) out.push([lx + dx, ly + dy]);
  return out;
}

/** For each map, territory and radius from 2: a ring round each lantern, smaller where the territory has no room. */
const RINGS = [TWO, FOUR].map((map) => map.map((t) => [2, 3, 4].map((widest) => t.lanterns.map(([x, y]) => {
  let r = widest;
  while (x - r < t.x0 || x + r > t.x1 || y - r < t.y0 || y + r > t.y1) r--;
  return ring([x, y], r);
}))));

export function create(seed: number, seats: number, mode: number = Mode.Moon): TideState {
  const s: TideState = { rng: rngSeed(seed), phase: Phase.Lobby, left: 0, paused: false, level: 0, mode, round: 1, cells: new Uint8Array(W * H), water: new Uint8Array(W * H), stone: new Uint8Array(W * H), players: [], mortars: [], shells: [], blasts: [], pumps: [], fires: [] };
  territories(seats).forEach((t, owner) => {
    for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) s.cells[at(x, y)] = Cell.Mud;
    for (const [x, y] of t.lanterns) s.cells[at(x, y)] = Cell.Lantern;
    const [lx, ly] = t.lanterns[0]!;
    for (const [x, y] of ring([lx, ly])) s.cells[at(x, y)] = Cell.Wall;
    for (const dy of [-1, 1]) addMortar(s, owner, lx, ly + dy);
    s.players.push({ ...newPlayer(s), x: lx, y: ly });
    s.players[owner]!.pick = settle(s, owner, 0);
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
  const stone = isStone(s, p.piece);
  if (!canPlace(s, slot, cells, stone)) {
    if (!canLoose(s, slot, p.x, p.y)) return;
    [s.cells[at(p.x, p.y)], s.stone[at(p.x, p.y)]] = [Cell.Wall, 1];
    p.singles--;
    return;
  }
  for (const [x, y] of cells) [s.cells[at(x, y)], s.stone[at(x, y)]] = [Cell.Wall, stone ? 1 : 0];
  p.piece = p.next;
  p.next = drawPiece(s, p.piece);
  p.turn = 0;
}

function placeMortar(s: TideState, slot: number, x: number, y: number): boolean {
  const p = s.players[slot]!;
  if (p.stock === 0 || owned(s, slot) >= MAX_MORTARS || !canPlace(s, slot, [[x, y]])) return false;
  addMortar(s, slot, x, y);
  p.stock--;
  return true;
}

/** The mortar nearest to a cell, of those that are loaded or, for a special shot, only standing. */
function nearestMortar(s: TideState, slot: number, tx: number, ty: number, special: boolean): { best: Mortar; distance: number } | null {
  let best: Mortar | undefined;
  let bestDistance = 0;
  for (const m of s.mortars) {
    if (m.owner !== slot || m.reload > (special ? RELOAD_TICKS : 0)) continue;
    const d = Math.max(Math.abs(m.x - tx), Math.abs(m.y - ty));
    if (best === undefined || d < bestDistance) [best, bestDistance] = [m, d];
  }
  return best === undefined ? null : { best, distance: bestDistance };
}

/** Returns whether a shot was fired. */
function fire(s: TideState, slot: number, tx: number, ty: number, kind: number = PLAIN): boolean {
  const target = ownerAt(s.players.length, tx, ty);
  if (target < 0 || target === slot || s.shells.length >= MAX_SHELLS) return false;
  const from = nearestMortar(s, slot, tx, ty, kind !== PLAIN);
  if (from === null) return false;
  if (kind === PLAIN) from.best.reload = RELOAD_TICKS;
  const total = (10 + (from.distance >> 1)) * (kind === Special.Heavy ? 2 : 1);
  s.shells.push({ owner: slot, fx: from.best.x, fy: from.best.y, tx, ty, left: total, total, kind, hops: kind === Special.Skip ? SKIP_HITS - 1 : 0 });
  return true;
}

/** Where a skipping shot goes from its landing: on the way it came, along the longer axis, to the next thing standing on that ground. */
function nextSkip(s: TideState, fx: number, fy: number, x: number, y: number): [number, number] | null {
  const across = Math.abs(x - fx) >= Math.abs(y - fy);
  const [dx, dy] = across ? [Math.sign(x - fx), 0] : [0, Math.sign(y - fy)];
  for (let k = 1; k <= SKIP_REACH; k++) {
    const [nx, ny] = [x + dx * k, y + dy * k];
    if (ownerAt(s.players.length, nx, ny) !== ownerAt(s.players.length, x, y)) return null;
    const cell = s.cells[at(nx, ny)];
    if (cell === Cell.Wall || cell === Cell.Mortar) return [nx, ny];
  }
  return null;
}

/** What a player carries: one of Special, or null. */
export const carried = (s: TideState, slot: number): number | null => ARMS[s.players[slot]!.pick] ?? null;

/** Whether a player can still choose one of ARMS: its age has come, and under the moon it has not been carried yet. */
export function offered(s: TideState, slot: number, pick: number): boolean {
  if (pick >= ARMS.length) return false;
  const era = pick < ARMS_AN_AGE ? Era.Bronze : Era.Dikes;
  if (s.mode !== Mode.Moon) return era === eraOf(s);
  return (era === Era.Bronze || s.round >= DIKES_FROM) && ((s.players[slot]!.spent >> pick) & 1) === 0;
}

/** What a player will carry who wants `pick`: with that one gone or not yet come, the first left of the newest age. Only under the moon can it be nothing. */
function settle(s: TideState, slot: number, pick: number): number {
  if ((pick === NOTHING && s.mode === Mode.Moon) || offered(s, slot, pick)) return pick;
  const first = eraOf(s) === Era.Bronze ? 0 : ARMS_AN_AGE;
  for (let k = 0; k < ARMS.length; k++) if (offered(s, slot, (first + k) % ARMS.length)) return (first + k) % ARMS.length;
  return NOTHING;
}

/** The walls a fire pot sets alight, and those the fire is likely to reach from them. */
function kindling(s: TideState, x: number, y: number): number[] {
  const burns = (i: number): boolean => s.cells[i] === Cell.Wall && s.stone[i] === 0 && !hung(s, i % W, Math.floor(i / W));
  const out = [[0, 0], ...NEIGHBOURS].map(([dx, dy]) => at(x + dx!, y + dy!)).filter(burns);
  for (let from = 0, k = 0; k < LIKELY_BURN; k++) {
    const to = out.length;
    for (; from < to; from++) for (const [dx, dy] of NEIGHBOURS) {
      const j = out[from]! + at(dx, dy);
      if (burns(j) && !out.includes(j)) out.push(j);
    }
  }
  return out;
}

/** Every cell a special shot fired now would hit, if nothing else moved: for choosing where to send it. */
export function specialHits(s: TideState, slot: number, kind: number, x: number, y: number): number[] {
  if (kind === Special.Heavy) return [-1, 0, 1].flatMap((dy) => [-1, 0, 1].map((dx) => at(x + dx, y + dy)));
  if (kind === Special.Pot) return kindling(s, x, y);
  if (kind === Special.Hornets) return s.mortars.filter((m) => stung(s, m, x, y)).map((m) => at(m.x, m.y));
  const from = nearestMortar(s, slot, x, y, true)?.best;
  if (from === undefined) return [];
  const hits = [at(x, y)];
  let [a, b] = [from.x, from.y];
  while (hits.length < SKIP_HITS) {
    const next = nextSkip(s, a, b, x, y);
    if (next === null) break;
    [a, b, x, y] = [x, y, ...next];
    hits.push(at(x, y));
  }
  return hits;
}

function useSpecial(s: TideState, slot: number): void {
  const p = s.players[slot]!;
  if (p.charges === 0) return;
  const kind = carried(s, slot);
  if (kind === null) return;
  if (kind === Special.Pump || kind === Special.Hides) {
    if (s.phase !== (kind === Special.Pump ? Phase.Tide : Phase.Barrage) || ownerAt(s.players.length, p.x, p.y) !== slot || s.pumps.length >= MAX_PUMPS) return;
    s.pumps.push({ owner: slot, x: p.x, y: p.y, left: kind === Special.Pump ? PUMP_TICKS : HIDES_TICKS, kind });
  } else if (s.phase !== Phase.Barrage || !fire(s, slot, p.x, p.y, kind)) return;
  p.charges--;
}

/** Where the stones of a volley at a cell land, the middle first: three by two, or six in a line, on the ground of whoever holds that cell. */
export function volleyCells(s: TideState, x: number, y: number, turn: number, line: boolean): number[] {
  const seats = s.players.length;
  const theirs = ownerAt(seats, x, y);
  const spot = line ? [0, 1, -1, 2, -2, 3].map((d) => [d, 0]) : [[0, 0], [0, 1], [-1, 0], [1, 0], [-1, 1], [1, 1]];
  return theirs < 0 ? [] : spot.map(([a, b]) => ((turn & 1) === 0 ? [x + a!, y + b!] : [x - b!, y + a!])).filter(([a, b]) => ownerAt(seats, a!, b!) === theirs).map(([a, b]) => at(a!, b!));
}

/** A veteran's volley in its second form lands in a line. */
export const inLine = (s: TideState, p: TidePlayer): boolean => isVeteran(s) && p.form === 1;
/** The engines whose crews are at their places, loaded or not: those a volley can use. */
const manned = (s: TideState, slot: number): Mortar[] => s.mortars.filter((m) => m.owner === slot && m.reload <= RELOAD_TICKS);

const isForm = (s: TideState, p: TidePlayer, form: number): boolean => isVeteran(s) && p.form === form;
/** The cells of a line, its middle first and then outwards, lying or upright. */
const lineAt = (x: number, y: number, turn: number, length: number): [number, number][] =>
  Array.from({ length }, (_, k) => (k % 2 === 1 ? (k + 1) >> 1 : -(k >> 1))).map((d) => ((turn & 1) === 0 ? [x + d, y] : [x, y + d]));

/** Where a bank of stone would rise: every free cell of a line on its owner's ground, dry or under water. */
function bankCells(s: TideState, slot: number, x: number, y: number, turn: number): number[] {
  const p = s.players[slot]!;
  return lineAt(x, y, turn, isForm(s, p, 0) ? LONG_BANK : BANK).filter((c) => canPlace(s, slot, [c], true, isForm(s, p, 1))).map(([a, b]) => at(a, b));
}

/** The loaded engines round a cell that Magpie would turn, the nearest first, and the wall of their own each would hit. */
export function turncoats(s: TideState, slot: number, x: number, y: number): { engine: Mortar; wall: number }[] {
  const theirs = ownerAt(s.players.length, x, y);
  if (theirs < 0 || theirs === slot) return [];
  const reach = isForm(s, s.players[slot]!, 0) ? LONG_REACH : REACH;
  const far = (m: Mortar): number => Math.max(Math.abs(m.x - x), Math.abs(m.y - y));
  const taken = new Set<number>();
  const t = territories(s.players.length)[theirs]!;
  return s.mortars.filter((m) => m.owner === theirs && m.reload === 0 && far(m) <= reach).sort((a, b) => far(a) - far(b)).slice(0, TURNED).flatMap((engine) => {
    let wall = -1;
    let nearest = Infinity;
    for (let b = t.y0; b <= t.y1; b++) for (let a = t.x0; a <= t.x1; a++) {
      const d = (a - engine.x) ** 2 + (b - engine.y) ** 2;
      if (d < nearest && s.cells[at(a, b)] === Cell.Wall && !taken.has(at(a, b))) [wall, nearest] = [at(a, b), d];
    }
    if (wall < 0) return [];
    taken.add(wall);
    return [{ engine, wall }];
  });
}

/** The cells one lance opens, on the ground of whoever holds the one it is aimed at. */
function lanceCells(seats: number, x: number, y: number, turn: number, long: boolean): number[] {
  const theirs = ownerAt(seats, x, y);
  return theirs < 0 ? [] : lineAt(x, y, turn, long ? 5 : 3).filter(([a, b]) => ownerAt(seats, a, b) === theirs).map(([a, b]) => at(a, b));
}

/** The cells a player's order would strike or fill if it were carried out now at a cell; none for loose stones, or where it can do nothing. */
export function orderCells(s: TideState, slot: number, x: number, y: number, turn: number): number[] {
  const p = s.players[slot]!;
  const owner = ownerAt(s.players.length, x, y);
  if (p.chief === Chief.Dredge) return owner === slot ? bankCells(s, slot, x, y, turn) : [];
  if (owner < 0 || owner === slot) return [];
  switch (p.chief) {
    case Chief.Cinder: return volleyCells(s, x, y, turn, inLine(s, p));
    case Chief.Magpie: return turncoats(s, slot, x, y).map((c) => c.wall);
    case Chief.Heron: return lanceCells(s.players.length, x, y, turn, isForm(s, p, 0));
    default: return [];
  }
}

/** Whether the match is at a moment for a commander's order, with time left to carry it out. */
export function orderTime(s: TideState, chief: number): boolean {
  if (s.mode !== Mode.Moon) return false;
  const building = s.phase === Phase.Build || s.phase === Phase.Tide;
  switch (chief) {
    case Chief.Bricklayer: return building;
    case Chief.Dredge: return (building || s.phase === Phase.Barrage) && s.left > WARN_TICKS;
    // The one shot that can come after the barrage, but not once the water moves: a hole must leave time to close it.
    case Chief.Heron: return (s.phase === Phase.Barrage && s.left > LIGHT_TICKS) || (s.phase === Phase.Tide && s.left > risesAt(s.mode) + LIGHT_TICKS);
    default: return s.phase === Phase.Barrage && s.left > WARN_TICKS;
  }
}

/** Gives the commander's order, if it can do anything now. */
function giveOrder(s: TideState, slot: number): void {
  const p = s.players[slot]!;
  if (p.orders === 0 || !orderTime(s, p.chief)) return;
  if (p.chief === Chief.Bricklayer) p.singles = isForm(s, p, 0) ? MORE_SINGLES : SINGLES;
  else {
    if (orderCells(s, slot, p.x, p.y, p.turn).length === 0) return;
    if ((p.chief === Chief.Cinder || p.chief === Chief.Heron) && manned(s, slot).length === 0) return;
    Object.assign(p, { wait: p.chief === Chief.Heron ? LIGHT_TICKS : WARN_TICKS, ox: p.x, oy: p.y, oturn: p.turn });
  }
  p.orders = 0;
  if (isVeteran(s)) p.sworn = true;
}

function launch(s: TideState, owner: number, from: Mortar, target: number, kind: number, hops = 0): void {
  if (s.shells.length >= MAX_SHELLS) return;
  const [tx, ty] = [target % W, Math.floor(target / W)];
  const total = 10 + (Math.max(Math.abs(from.x - tx), Math.abs(from.y - ty)) >> 1);
  s.shells.push({ owner, fx: from.x, fy: from.y, tx, ty, left: total, total, kind, hops });
}

/** Carries out the orders whose warning is over. */
function stepOrders(s: TideState): void {
  s.players.forEach((p, slot) => {
    if (p.wait === 0 || --p.wait > 0) return;
    if (p.chief === Chief.Dredge) {
      for (const i of bankCells(s, slot, p.ox, p.oy, p.oturn)) [s.cells[i], s.stone[i]] = [Cell.Wall, 1];
      return;
    }
    if (p.chief === Chief.Magpie) {
      // Whatever its owner fired in time is no longer loaded, and stays theirs.
      for (const { engine, wall } of turncoats(s, slot, p.ox, p.oy)) {
        engine.reload = isForm(s, p, 1) ? KNOCKED_TICKS : RELOAD_TICKS;
        launch(s, slot, engine, wall, PLAIN);
      }
      return;
    }
    const far = (m: Mortar): number => Math.max(Math.abs(m.x - p.ox), Math.abs(m.y - p.oy));
    const engines = manned(s, slot).sort((a, b) => far(a) - far(b));
    if (p.chief === Chief.Heron) {
      if (engines[0] !== undefined) launch(s, slot, engines[0], at(p.ox, p.oy), LANCE, (p.oturn & 1) | (isForm(s, p, 0) ? 2 : 0) | (isForm(s, p, 1) ? 4 : 0));
      return;
    }
    // A volley: one stone from each of the nearest engines still manned, on top of its own shots.
    volleyCells(s, p.ox, p.oy, p.oturn, inLine(s, p)).forEach((i, k) => {
      const m = engines[k];
      if (m !== undefined) launch(s, slot, m, i, isForm(s, p, 0) ? EMBER : PLAIN);
    });
  });
}

/** A working pump clears the ground round it, whoever's walls stand in between. The sea and other players' ground it leaves. */
function stepPumps(s: TideState): void {
  for (const pump of s.pumps) {
    pump.left--;
    if (pump.kind !== Special.Pump) continue;
    const t = territories(s.players.length)[pump.owner]!;
    for (let y = Math.max(t.y0, pump.y - PUMP_RADIUS); y <= Math.min(t.y1, pump.y + PUMP_RADIUS); y++) {
      for (let x = Math.max(t.x0, pump.x - PUMP_RADIUS); x <= Math.min(t.x1, pump.x + PUMP_RADIUS); x++) s.water[at(x, y)] = 0;
    }
  }
  s.pumps = s.pumps.filter((pump) => pump.left > 0);
}

/** Whether wet hides cover a cell: no wall under them breaks or burns. */
function hung(s: TideState, x: number, y: number): boolean {
  return s.pumps.some((p) => p.kind === Special.Hides && Math.max(Math.abs(p.x - x), Math.abs(p.y - y)) <= HIDES_RADIUS && ownerAt(s.players.length, x, y) === p.owner);
}

/** Whether hornets from a nest broken at a cell reach a crew: they stay on that player's ground. */
const stung = (s: TideState, m: Mortar, x: number, y: number): boolean =>
  Math.max(Math.abs(m.x - x), Math.abs(m.y - y)) <= HORNETS_RADIUS && ownerAt(s.players.length, x, y) === m.owner;

function ignite(s: TideState, x: number, y: number): void {
  if (s.cells[at(x, y)] !== Cell.Wall || s.stone[at(x, y)] === 1 || s.fires.length >= MAX_FIRES || hung(s, x, y) || s.fires.some((f) => f.x === x && f.y === y)) return;
  s.fires.push({ x, y, left: BURN_TICKS });
}

/** Fire goes from wall to wall side by side, never across a corner, and dies as the tide begins to move. */
function stepFires(s: TideState): void {
  if (s.fires.length === 0) return;
  if (s.phase !== Phase.Barrage && (s.phase !== Phase.Tide || s.left <= risesAt(s.mode))) {
    s.fires = [];
    return;
  }
  for (const f of [...s.fires]) {
    f.left--;
    if (hung(s, f.x, f.y)) f.left = 0; // put out, and the wall still stands
    else if (f.left === 0) breakCell(s, f.x, f.y);
    else if (f.left === BURN_TICKS - CATCH_AFTER) for (const [dx, dy] of NEIGHBOURS) if (rngInt(s.rng, 100) < CATCH_PERCENT) ignite(s, f.x + dx, f.y + dy);
  }
  s.fires = s.fires.filter((f) => f.left > 0 && s.cells[at(f.x, f.y)] === Cell.Wall);
}

function breakCell(s: TideState, x: number, y: number, through = false): void {
  const i = at(x, y);
  if (s.cells[i] === Cell.Mortar) {
    // Knocked over, not gone: else shelling the mortars first would beat every other plan.
    for (const m of s.mortars) if (m.x === x && m.y === y) m.reload = KNOCKED_TICKS;
  }
  if (s.cells[i] === Cell.Wall && (through || !hung(s, x, y))) [s.cells[i], s.stone[i]] = [Cell.Mud, 0];
}

function stepShells(s: TideState): void {
  for (const b of s.blasts) b.left--;
  s.blasts = s.blasts.filter((b) => b.left > 0);
  for (const shell of s.shells) {
    if (--shell.left > 0) continue;
    const { tx, ty, kind } = shell;
    // A lance bursts along its whole line, through hides too.
    const line = kind === LANCE ? lanceCells(s.players.length, tx, ty, shell.hops, (shell.hops & 2) !== 0) : [at(tx, ty)];
    for (const i of line) if (s.blasts.length < MAX_BLASTS) s.blasts.push({ x: i % W, y: Math.floor(i / W), left: BLAST_TICKS, kind });
    // Targets are inside a territory, so every neighbour is on the board.
    if (kind === Special.Heavy) for (let y = ty - 1; y <= ty + 1; y++) for (let x = tx - 1; x <= tx + 1; x++) breakCell(s, x, y);
    else if (kind === Special.Pot) for (const [dx, dy] of [[0, 0], ...NEIGHBOURS] as const) ignite(s, tx + dx, ty + dy);
    else if (kind === Special.Hornets) for (const m of s.mortars) m.reload = stung(s, m, tx, ty) ? HORNETS_TICKS : m.reload;
    else for (const i of line) breakCell(s, i % W, Math.floor(i / W), kind === LANCE);
    if ((kind === Special.Heavy || (kind === LANCE && (shell.hops & 4) !== 0)) && s.cells[at(tx, ty)] === Cell.Mud) s.cells[at(tx, ty)] = Cell.Crater;
    if (kind === EMBER) for (const [dx, dy] of NEIGHBOURS) ignite(s, tx + dx, ty + dy);
    if (kind === PLAIN) for (const [dx, dy] of NEIGHBOURS) if (rngInt(s.rng, 4) === 0 && s.stone[at(tx + dx, ty + dy)] === 0) breakCell(s, tx + dx, ty + dy);
    const next = kind === Special.Skip && shell.hops > 0 ? nextSkip(s, shell.fx, shell.fy, tx, ty) : null;
    if (next === null) continue;
    const total = 3 + ((Math.abs(next[0] - tx) + Math.abs(next[1] - ty)) >> 1);
    Object.assign(shell, { fx: tx, fy: ty, tx: next[0], ty: next[1], left: total, total, hops: shell.hops - 1 });
  }
  s.shells = s.shells.filter((shell) => shell.left > 0);
}

/** How the bots play, by level: the ticks between two blocks, two repairs and two shots. */
interface BotSkill {
  build: number;
  mend: number;
  fire: number;
  /** Out of 4 shots, how many go for a wall that is all that holds the water back. */
  aimed: number;
  /** Radii of the rings it keeps round each lantern, most urgent first. */
  rings: readonly number[];
}
export const BOTS: readonly BotSkill[] = [
  { build: 14, mend: 16, fire: 30, aimed: 0, rings: [2] },
  { build: 9, mend: 11, fire: 14, aimed: 2, rings: [2] },
  { build: 6, mend: 9, fire: 8, aimed: 3, rings: [2, 4] },
];

/** The enemy walls with dry ground on one side and the tide on the other, less those a shell is already on its way to. */
function dams(s: TideState, slot: number): number[] {
  const tide = fullTide(s);
  const out: number[] = [];
  for (let i = W; i < W * (H - 1); i++) {
    if (s.cells[i] !== Cell.Wall) continue;
    let dry = false;
    let wet = false;
    for (const j of [i - 1, i + 1, i - W, i + W]) {
      if (s.cells[j] === Cell.Wall) continue;
      if (s.cells[j] === Cell.Sea || tide[j] === 1) wet = true;
      else dry = true;
    }
    if (!dry || !wet) continue;
    const [x, y] = [i % W, Math.floor(i / W)];
    if (ownerAt(s.players.length, x, y) !== slot && !s.shells.some((b) => b.tx === x && b.ty === y)) out.push(i);
  }
  return out;
}

/** Bots mend the rings round their lanterns one block at a time, and shell enemy walls. */
function stepBot(s: TideState, slot: number, tick: number, level: number): void {
  const skill = BOTS[level]!;
  const t = territories(s.players.length)[slot]!;
  const p = s.players[slot]!;
  const beat = tick + slot * 5;
  if ((s.phase === Phase.Build && beat % skill.build === 0) || (s.phase === Phase.Tide && beat % skill.mend === 0)) {
    for (const [k, r] of skill.rings.entries()) {
      // The ring nearest to closed first: under the tide, one lantern saved beats three half-mended.
      const rings = RINGS[s.players.length === 2 ? 0 : 1]![slot]![r - 2]!;
      const gaps = rings.map((cells) => cells.filter((c) => canPlace(s, slot, [c]))).filter((g) => g.length > 0);
      const gap = gaps.sort((a, b) => a.length - b.length)[0]?.[0];
      if (gap !== undefined) {
        [p.x, p.y] = gap;
        s.cells[at(gap[0], gap[1])] = Cell.Wall;
        return;
      }
      if (k > 0) continue;
      for (const [lx, ly] of t.lanterns) for (const [dx, dy] of [[-1, 0], [1, 0], [0, -1], [0, 1]] as const) if (placeMortar(s, slot, lx + dx, ly + dy)) return;
    }
  }
  if (s.phase === Phase.Barrage && beat % skill.fire === 0 && s.mortars.some((m) => m.owner === slot && m.reload === 0)) {
    const targets = skill.aimed > 0 && rngInt(s.rng, 4) < skill.aimed ? dams(s, slot) : [];
    if (targets.length === 0) for (let i = 0; i < s.cells.length; i++) if (s.cells[i] === Cell.Wall && ownerAt(s.players.length, i % W, Math.floor(i / W)) !== slot) targets.push(i);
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
  p.persona = input.persona;
  p.x = input.x;
  p.y = input.y;
  // What is carried is settled before the shelling: a pump must be a guess, not an answer.
  if (s.phase !== Phase.Barrage && s.phase !== Phase.Tide) p.pick = settle(s, slot, input.pick);
  if (s.phase === Phase.Lobby || s.phase === Phase.Over || (s.phase === Phase.Build && s.round === 1 && p.orders === 1)) p.chief = input.chief;
  if (!p.sworn && p.wait === 0) p.form = input.form;
  if (!p.human) {
    // Taking the seat: the counters start wherever this client's are.
    p.human = true;
    takeCounters(p, input);
    return false;
  }
  const asked = s.phase !== Phase.Lobby && ((input.again - p.again) & 1) === 1;
  if (asked) p.wantsNew = !p.wantsNew;
  if (s.phase !== Phase.Lobby && s.phase !== Phase.Over && ((input.pause - p.pause) & 1) === 1) s.paused = !s.paused;
  s.level = (s.level + ((input.level - p.level) & 3)) % BOTS.length;
  const modes = (input.mode - p.mode) & 3;
  if (modes > 0 && (s.phase === Phase.Lobby || s.phase === Phase.Over)) {
    s.mode = (s.mode + modes) % MODES;
    if (s.phase === Phase.Over) {
      // The board and scores belong to the match that ended, and so does every yes to another one like it.
      takeCounters(p, input);
      newMatch(s);
      return false;
    }
    for (const q of s.players) {
      q.ready = false; // nobody has said yes to this one
      q.next = drawPiece(s, q.piece);
      q.charges = CHARGES[s.mode === Mode.Moon ? 1 : 0];
    }
    s.players.forEach((q, i) => void (q.pick = settle(s, i, q.pick)));
  }
  if (s.paused) {
    takeCounters(p, input); // a press made while stopped is spent, not saved up
    return asked && p.wantsNew;
  }
  const acts = (input.act - p.act) & 15;
  const building = s.phase === Phase.Build || s.phase === Phase.Tide;
  if (building && ((input.swap - p.swap) & 1) === 1) Object.assign(p, { piece: p.next, next: p.piece, turn: 0 });
  p.turn = (p.turn + input.rotate - p.rotate) & 3;
  const mortars = (input.mortar - p.mortar) & 15;
  const specials = (input.special - p.special) & 3;
  const orders = (input.order - p.order) & 3;
  takeCounters(p, input);
  if (building && mortars > 0) placeMortar(s, slot, p.x, p.y);
  for (let i = 0; i < specials; i++) useSpecial(s, slot);
  if (orders > 0) giveOrder(s, slot);
  for (let i = 0; i < acts; i++) {
    if (s.phase === Phase.Lobby) p.ready = true;
    else if (building) placePiece(s, slot);
    else if (s.phase === Phase.Barrage) fire(s, slot, p.x, p.y);
  }
  return asked && p.wantsNew;
}

function takeCounters(p: TidePlayer, { act, rotate, mortar, again, pause, level, swap, special, mode, order }: Pick<TideInput, 'act' | 'rotate' | 'mortar' | 'again' | 'pause' | 'level' | 'swap' | 'special' | 'mode' | 'order'>): void {
  Object.assign(p, { act, rotate, mortar, again, pause, level, swap, special, mode, order });
}

function endTide(s: TideState): void {
  s.pumps = [];
  s.water = fullTide(s);
  const seats = s.players.length;
  s.players.forEach((p, slot) => {
    const t = territories(seats)[slot]!;
    let dry = 0;
    for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) if (s.cells[at(x, y)] !== Cell.Wall && s.water[at(x, y)] === 0) dry++;
    p.lit = t.lanterns.filter(([x, y]) => s.water[at(x, y)] === 0).length;
    // Dry ground counts only under a lit lantern: an empty pond scores nothing.
    p.gain = p.lit === 0 ? 0 : (dry + p.lit * LANTERN_POINTS) * moonOf(s);
    p.score += p.gain;
    p.gains.push(p.gain);
    p.stock = Math.min(MAX_MORTARS, p.stock + 1 + p.lit);
  });
}

function enter(s: TideState, phase: Phase): void {
  for (const p of s.players) p.wait = 0;
  s.phase = phase;
  s.left = phaseTicks(s.mode, phase);
}

function nextPhase(s: TideState): void {
  switch (s.phase) {
    case Phase.Build:
      if (s.mode === Mode.Moon) for (const p of s.players) {
        // Carried is spent, used or not. Whoever is away now spends nothing and has nothing to use on coming back.
        if (!p.human || p.pick === NOTHING) p.charges = 0;
        else p.spent |= 1 << p.pick;
      }
      return enter(s, Phase.Barrage);
    case Phase.Barrage:
      return enter(s, Phase.Tide);
    case Phase.Tide:
      endTide(s);
      return enter(s, Phase.Result);
    case Phase.Result: {
      s.water.fill(0);
      s.cells.forEach((c, i) => void (c === Cell.Crater && (s.cells[i] = Cell.Mud)));
      if (s.round >= ROUNDS) return enter(s, Phase.Over);
      s.round++;
      const best = Math.max(...s.players.map((p) => p.score));
      for (const p of s.players) {
        p.charges = CHARGES[s.mode === Mode.Moon || p.score < best ? 1 : 0];
        p.singles = 0;
        // An order comes back every round, but to whoever leads only with a new moon.
        if (p.score < best || MOON[s.round - 1] !== MOON[s.round - 2]) p.orders = 1;
      }
      return enter(s, Phase.Build);
    }
    case Phase.Over:
      return newMatch(s);
    case Phase.Lobby:
      return;
  }
}

/** Those whose say counts: a program goes along with them. */
const people = (s: TideState): TidePlayer[] => s.players.filter((p) => p.human && p.persona === 0);

/** Back to the lobby with a fresh board and the same people. */
function newMatch(s: TideState): void {
  const fresh = create(rngNext(s.rng), s.players.length, s.mode);
  fresh.players.forEach((p, i) => {
    const old = s.players[i]!;
    Object.assign(p, { human: old.human, persona: old.persona, x: old.x, y: old.y, pick: old.pick, chief: old.chief, form: old.form });
    takeCounters(p, old);
  });
  Object.assign(s, fresh, { level: s.level });
  s.players.forEach((p, i) => void (p.pick = settle(s, i, p.pick)));
}

/** `levelOf` lets a test play one level against another. */
export function step(s: TideState, inputs: readonly TideInput[], tick: number, levelOf = (_slot: number): number => s.level): void {
  if (inputs.length !== s.players.length) throw new RangeError(`tidewall: ${inputs.length} inputs for ${s.players.length} seats`);
  if (!s.paused) for (const m of s.mortars) if (m.reload > 0) m.reload--;
  let asked = false;
  inputs.forEach((input, slot) => {
    if (input.human) {
      if (stepHuman(s, slot, input)) asked = true;
      return;
    }
    Object.assign(s.players[slot]!, { human: false, persona: 0, ready: false, wantsNew: false });
    if (!s.paused) stepBot(s, slot, tick, levelOf(slot));
  });
  // Judged only when somebody asks: a player whose connection drops has not agreed to anything.
  if (asked && people(s).every((p) => p.wantsNew)) {
    newMatch(s);
    return enter(s, Phase.Build);
  }
  if (s.paused) return;
  stepOrders(s);
  stepShells(s);
  stepFires(s);
  if (s.phase === Phase.Lobby) {
    // With no people at all the programs' word counts: they are playing for somebody to watch.
    const waiting = people(s).length > 0 ? people(s) : s.players.filter((p) => p.human);
    if (waiting.length > 0 && waiting.every((p) => p.ready)) enter(s, Phase.Build);
    return;
  }
  if (s.phase === Phase.Tide && s.left <= risesAt(s.mode) && s.left % FLOOD_EVERY === 0) {
    floodStep(s.cells, s.water);
    if (s.mode === Mode.Moon) fullTide(s).forEach((wet, i) => void (wet === 0 && (s.water[i] = 0)));
  }
  stepPumps(s);
  if (--s.left <= 0) nextPhase(s);
}

const inputCodec: Codec<TideInput> = {
  encode(w: ByteWriter, v: TideInput): void {
    w.u8(v.x | (v.level << 6)).u8(v.y | (v.persona << 5)).u8(v.act | (v.rotate << 4) | (v.human ? 64 : 0) | ((v.pick >> 2) << 7)).u8(v.mortar | (v.again << 4) | (v.pause << 6)).u8(v.swap | (v.special << 2) | ((v.pick & 3) << 4) | (v.mode << 6)).u8(v.chief | (v.form << 3) | (v.order << 4));
  },
  decode(r: ByteReader): TideInput {
    const a = r.u8();
    const x = a & 63;
    const d = r.u8();
    const y = d & 31;
    const b = r.u8();
    const c = r.u8();
    const e = r.u8();
    const f = r.u8();
    const chief = f & 7;
    const pick = ((e >> 4) & 3) | ((b >> 7) << 2);
    if (x >= W || y >= H || pick > NOTHING || chief >= CHIEFS || f > 63) throw new ProtocolError('bad tidewall input');
    return { human: (b & 64) !== 0, x, y, act: b & 15, rotate: (b >> 4) & 3, mortar: c & 15, again: (c >> 4) & 3, pause: c >> 6, level: a >> 6, swap: e & 3, special: (e >> 2) & 3, pick, mode: e >> 6, chief, form: (f >> 3) & 1, order: f >> 4, persona: d >> 5 };
  },
  equals: (a, b) => a.human === b.human && a.x === b.x && a.y === b.y && a.act === b.act && a.rotate === b.rotate && a.mortar === b.mortar && a.again === b.again && a.pause === b.pause && a.level === b.level && a.swap === b.swap && a.special === b.special && a.pick === b.pick && a.mode === b.mode && a.chief === b.chief && a.form === b.form && a.order === b.order && a.persona === b.persona,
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

/** Cells, water and stone share a byte; runs of equal bytes are one entry. */
function writeBoard(s: TideState, w: ByteWriter): void {
  const byte = (i: number): number => s.cells[i]! | (s.water[i]! << 3) | (s.stone[i]! << 4);
  for (let i = 0; i < W * H; ) {
    let n = 1;
    while (i + n < W * H && byte(i + n) === byte(i)) n++;
    w.u8(byte(i)).varU(n);
    i += n;
  }
}

function readBoard(r: ByteReader): { cells: Uint8Array; water: Uint8Array; stone: Uint8Array } {
  const cells = new Uint8Array(W * H);
  const water = new Uint8Array(W * H);
  const stone = new Uint8Array(W * H);
  for (let i = 0; i < W * H; ) {
    const b = small(r, 31);
    const n = r.varUMax(W * H - i);
    if (n === 0 || (b & 7) > Cell.Crater || (b > 15 && (b & 7) !== Cell.Wall)) throw new ProtocolError('bad board run');
    cells.fill(b & 7, i, i + n);
    water.fill((b >> 3) & 1, i, i + n);
    stone.fill(b >> 4, i, i + n);
    i += n;
  }
  return { cells, water, stone };
}

export const tideSim: DeterministicSimulation<TideState, TideInput> = {
  input: inputCodec,
  neutralInput: { human: false, x: 0, y: 0, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0, level: 0, swap: 0, special: 0, pick: 0, mode: 0, chief: 0, form: 0, order: 0, persona: 0 },
  /** Late inputs share a tick: a press must land where it was made, not where the cursor went next. */
  mergeInputs: (older, newer) =>
    older.human && newer.human && older.act === newer.act && older.rotate === newer.rotate && older.mortar === newer.mortar && older.special === newer.special && older.order === newer.order ? { ...newer, x: older.x, y: older.y } : newer,
  create: (seed, seats) => create(seed, seats),
  step: (s, inputs, tick) => step(s, inputs, tick),

  serialize(s, w) {
    for (const v of s.rng) w.u32(v);
    w.u8(s.phase).varU(s.left).bool(s.paused).u8(s.level).u8(s.mode).u8(s.round).u8(s.players.length);
    writeBoard(s, w);
    for (const p of s.players) {
      w.bool(p.human).bool(p.ready).u8(p.x).u8(p.y).u8(p.act).u8(p.rotate).u8(p.mortar).u8(p.again).u8(p.pause).u8(p.level).u8(p.swap).u8(p.special).u8(p.pick).u8(p.mode).u8(p.spent).u8(p.charges).u8(p.persona).bool(p.wantsNew);
      w.u8(p.chief).u8(p.form).u8(p.order).u8(p.orders).bool(p.sworn).u8(p.singles).u8(p.wait).u8(p.ox).u8(p.oy).u8(p.oturn);
      w.u8(p.piece).u8(p.next).u8(p.turn).u8(p.stock).varU(p.score).varU(p.gain).u8(p.lit).u8(p.gains.length);
      for (const gain of p.gains) w.varU(gain);
    }
    w.u8(s.mortars.length);
    for (const m of s.mortars) w.u8(m.owner).u8(m.x).u8(m.y).u8(m.reload);
    w.u8(s.shells.length);
    for (const b of s.shells) w.u8(b.owner).u8(b.fx).u8(b.fy).u8(b.tx).u8(b.ty).u8(b.left).u8(b.total).u8(b.kind).u8(b.hops);
    w.u8(s.blasts.length);
    for (const b of s.blasts) w.u8(b.x).u8(b.y).u8(b.left).u8(b.kind);
    w.u8(s.pumps.length);
    for (const b of s.pumps) w.u8(b.owner).u8(b.x).u8(b.y).u8(b.left).u8(b.kind);
    w.u8(s.fires.length);
    for (const f of s.fires) w.u8(f.x).u8(f.y).u8(f.left);
  },

  deserialize(r) {
    const rng: RngState = [r.u32(), r.u32(), r.u32(), r.u32()];
    const phase = small(r, Phase.Over) as Phase;
    const left = r.varUMax(600);
    const paused = r.bool();
    const level = small(r, BOTS.length - 1);
    const mode = small(r, MODES - 1);
    const round = small(r, ROUNDS);
    if (round === 0) throw new ProtocolError('round 0');
    const seats = r.u8();
    if (!isSeatCount(seats)) throw new ProtocolError(`${seats} seats`);
    const { cells, water, stone } = readBoard(r);
    const players: TidePlayer[] = [];
    for (let i = 0; i < seats; i++) {
      const human = r.bool();
      const ready = r.bool();
      const { x, y } = readCell(r);
      const presses = {
        act: small(r, 15), rotate: small(r, 3), mortar: small(r, 15),
        again: small(r, 3), pause: small(r, 3), level: small(r, 3), swap: small(r, 3), special: small(r, 3), pick: small(r, NOTHING), mode: small(r, 3), spent: small(r, (1 << ARMS.length) - 1), charges: small(r, CHARGES[1]), persona: small(r, MAX_PERSONA), wantsNew: r.bool(),
        chief: small(r, CHIEFS - 1), form: small(r, 1), order: small(r, 3), orders: small(r, 1), sworn: r.bool(), singles: small(r, MORE_SINGLES), wait: small(r, LIGHT_TICKS),
      };
      const at = readCell(r);
      if (presses.wait > 0) {
        const holder = ownerAt(seats, at.x, at.y);
        if (presses.chief === Chief.Bricklayer || (presses.chief !== Chief.Heron && presses.wait > WARN_TICKS)) throw new ProtocolError('nothing to wait for');
        if (holder < 0 || (holder === i) !== (presses.chief === Chief.Dredge)) throw new ProtocolError('an order at the wrong ground');
      }
      players.push({
        human, ready, x, y, ...presses, ox: at.x, oy: at.y, oturn: small(r, 3),
        piece: small(r, PIECES.length - 1), next: small(r, PIECES.length - 1), turn: small(r, 3), stock: small(r, MAX_MORTARS),
        score: r.varUMax(ROUNDS * MAX_GAIN), gain: r.varUMax(MAX_GAIN), lit: small(r, 3), gains: Array.from({ length: small(r, ROUNDS) }, () => r.varUMax(MAX_GAIN)),
      });
    }
    const mortars: Mortar[] = [];
    for (let n = small(r, MAX_ENGINES); n > 0; n--) mortars.push({ owner: small(r, seats - 1), ...readCell(r), reload: small(r, HORNETS_TICKS) });
    const shells: Shell[] = [];
    for (let n = small(r, MAX_SHELLS); n > 0; n--) {
      const owner = small(r, seats - 1);
      const from = readCell(r);
      const to = readCell(r);
      if (ownerAt(seats, to.x, to.y) < 0) throw new ProtocolError('a shell aimed at the sea');
      shells.push({ owner, fx: from.x, fy: from.y, tx: to.x, ty: to.y, left: r.u8(), total: r.u8(), kind: small(r, LANCE), hops: small(r, MAX_HOPS) });
    }
    const blasts: Blast[] = [];
    for (let n = small(r, MAX_BLASTS); n > 0; n--) blasts.push({ ...readCell(r), left: small(r, BLAST_TICKS), kind: small(r, LANCE) });
    const pumps: Pump[] = [];
    for (let n = small(r, MAX_PUMPS); n > 0; n--) pumps.push({ owner: small(r, seats - 1), ...readCell(r), left: small(r, Math.max(PUMP_TICKS, HIDES_TICKS)), kind: small(r, Special.Hides) });
    const fires: Fire[] = [];
    for (let n = small(r, MAX_FIRES); n > 0; n--) {
      const { x, y } = readCell(r);
      if (ownerAt(seats, x, y) < 0) throw new ProtocolError('a fire at sea');
      fires.push({ x, y, left: small(r, BURN_TICKS) });
    }
    return { rng, phase, left, paused, level, mode, round, cells, water, stone, players, mortars, shells, blasts, pumps, fires };
  },
};
