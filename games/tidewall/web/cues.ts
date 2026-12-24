import type { View } from '../view.ts';

/** What can be heard between two views of the match. Looks only at the views, so it is tested without sound. */

type Game = NonNullable<View['game']>;
/**
 * Whether `game` is a new match rather than `last` played on. It must be at a match's very start, so a
 * corrected prediction that steps back over a phase's end does not look like one.
 */
export function isNewMatch(last: Game, game: Game): boolean {
  if (game.phase === LOBBY) return last.phase !== LOBBY;
  const start = game.phase === BUILD && game.round === 1 && game.seconds >= game.phaseSeconds - 2;
  return start && (last.round > 1 || last.phase > BUILD || (last.phase === BUILD && game.seconds > last.seconds + 2));
}

/**
 * The lanterns that are saved between two views: the tide was moving and would have had them, or had them, and
 * now it cannot reach them. Only under the moon, where a ring closed late drains.
 */
export function saves(last: Game, game: Game): number[] {
  if (game.mode !== MOON || last.phase !== TIDE || game.phase !== TIDE || last.tide === game.tide || game.seconds > game.rises) return [];
  const out: number[] = [];
  for (let i = game.cells.indexOf(LANTERN); i >= 0; i = game.cells.indexOf(LANTERN, i + 1)) if (last.tide[i] === '1' && game.tide[i] === '0') out.push(i);
  return out;
}

const MOON = 0;
const [WALL, LANTERN] = ['2', '3'];
const W = 44;
const H = 28;
const [LOBBY, BUILD, TIDE, RESULT, OVER] = [0, 1, 3, 4, 5];
/** A corrected prediction can undo and redo a change: the same cue at the same place stays quiet this long. */
const REPEAT_QUIET_MS = 400;
/** A saved lantern's bell rings on for longer than that. */
const BELL_QUIET_MS = 2500;

export type CueKind =
  | 'build' | 'mortar' | 'fire' | 'incoming' | 'blast' | 'crash' | 'pump' | 'sling' | 'thud' | 'burn' | 'hornets' | 'hides' | 'splash' | 'drowned' | 'saved' | 'moon' | 'volley' | 'stones' | 'bank' | 'turncoats' | 'light' | 'lance'
  | 'phase-build' | 'phase-barrage' | 'phase-tide' | 'scored' | 'scoreless' | 'won' | 'lost' | 'tick';

export interface Cue {
  kind: CueKind;
  /** Left to right, -1 to 1. */
  pan: number;
  /** Whether it is this player's own doing or loss: played louder. */
  mine: boolean;
  /** For a shell on its way here: the seconds until it lands. */
  landsInS?: number;
}

const PHASE_CUES: Record<number, CueKind> = { 1: 'phase-build', 2: 'phase-barrage', 3: 'phase-tide' };
/** The rules' numbers for the special shells, and a skipping shot's hops as it leaves the mortar. */
const [HEAVY, SKIP, POT, HORNETS, HIDES, LANCE, FIRST_HOPS] = [0, 1, 4, 5, 6, 8, 4];
/** What an order that is shown first sounds like, in the order of CHIEFS. */
const ORDER_CUES: readonly CueKind[] = ['stones', 'volley', 'bank', 'turncoats', 'light'];
const TICK_S = 1 / 20;
const panOf = (x: number): number => (x / (W - 1)) * 1.4 - 0.7;

export class Cues {
  private last: Game | undefined;
  private readonly heard = new Map<string, number>();

  /** The cues a new view brings. The first view is only a starting point. */
  next(game: Game, slot: number, ownerAt: (x: number, y: number) => number, now: number): Cue[] {
    const last = this.last;
    this.last = game;
    if (last === undefined || last.players.length !== game.players.length) return [];
    for (const [key, at] of this.heard) if (now - at >= (key.startsWith('saved') ? BELL_QUIET_MS : REPEAT_QUIET_MS)) this.heard.delete(key);
    const cues: Cue[] = [];
    const add = (kind: CueKind, x?: number, y = 0, mine = false, landsInS?: number): void => {
      const key = `${kind},${x ?? ''},${y}`;
      if (this.heard.has(key)) return;
      this.heard.set(key, now);
      cues.push({ kind, pan: x === undefined ? 0 : panOf(x), mine, ...(landsInS === undefined ? {} : { landsInS }) });
    };

    const fresh = isNewMatch(last, game);
    if (game.phase !== last.phase || fresh) {
      const me = game.players[slot];
      if (PHASE_CUES[game.phase] !== undefined) add(PHASE_CUES[game.phase]!);
      if (game.phase === BUILD && game.moon > last.moon) add('moon');
      if (game.phase === RESULT) add((me === undefined ? Math.max(...game.players.map((p) => p.gain)) : me.gain) > 0 ? 'scored' : 'scoreless');
      else if (game.phase === OVER) add(me === undefined || me.score === Math.max(...game.players.map((p) => p.score)) ? 'won' : 'lost');
    }
    if (game.phase >= BUILD && game.phase <= TIDE && game.seconds <= 5 && game.seconds > 0 && game.seconds !== last.seconds) add('tick', undefined, game.seconds);

    // A new match redraws the whole board: nothing in it was just built.
    const inPlay = (phase: number): boolean => phase >= BUILD && phase <= TIDE;
    if (!fresh && inPlay(game.phase) && inPlay(last.phase)) {
      const wall = new Map<number, number>();
      let wet = -1;
      for (let i = 0; i < W * H; i++) {
        const [x, y] = [i % W, Math.floor(i / W)];
        // A piece is several cells and one sound.
        if (game.cells[i] === WALL && last.cells[i] !== WALL) {
          wall.set(ownerAt(x, y), i);
          if (last.water[i] === '1') wet = i;
        }
        if (game.cells[i] === LANTERN && game.water[i] === '1' && last.water[i] !== '1') add('drowned', x, y, ownerAt(x, y) === slot);
      }
      for (const [who, i] of wall) add('build', i % W, Math.floor(i / W), who === slot);
      if (wet >= 0) add('splash', wet % W, Math.floor(wet / W), ownerAt(wet % W, Math.floor(wet / W)) === slot); // stone into standing water
      // One bell a view, this player's own first: one wall can save three lanterns at once.
      const saved = saves(last, game);
      const isMine = (i: number): boolean => ownerAt(i % W, Math.floor(i / W)) === slot;
      const bell = saved.find(isMine) ?? saved[0];
      if (bell !== undefined) add('saved', bell % W, Math.floor(bell / W), isMine(bell));
      for (const m of game.mortars) if (!last.mortars.some((o) => o.x === m.x && o.y === m.y)) add('mortar', m.x, m.y, m.owner === slot);
    }
    for (const s of game.shells) {
      if (!last.shells.some((o) => o.fx === s.fx && o.fy === s.fy && o.tx === s.tx && o.ty === s.ty)) {
        if (s.kind !== SKIP || s.hops === FIRST_HOPS) add(game.era === 1 ? 'sling' : 'fire', s.fx, s.fy, s.owner === slot);
        if (ownerAt(s.tx, s.ty) === slot) add('incoming', s.tx, s.ty, true, s.left * TICK_S);
      }
    }
    for (const b of game.blasts) {
      if (last.blasts.some((o) => o.x === b.x && o.y === b.y && o.left >= b.left)) continue;
      // A lance opens several cells and is one sound.
      if (b.kind === LANCE) {
        if (!cues.some((c) => c.kind === 'lance')) add('lance', b.x, b.y, ownerAt(b.x, b.y) === slot);
        continue;
      }
      add(game.water[b.y * W + b.x] === '1' ? 'splash' : b.kind === HEAVY ? 'crash' : b.kind === POT ? 'burn' : b.kind === HORNETS ? 'hornets' : game.era === 1 ? 'thud' : 'blast', b.x, b.y, ownerAt(b.x, b.y) === slot);
    }
    if (!fresh) game.players.forEach((p, i) => {
      const before = last.players[i]!;
      if (p.wait > 0 && before.wait === 0) add(ORDER_CUES[p.chief] ?? 'volley', p.ox, p.oy, i === slot);
      if (p.singles > before.singles) add('stones', p.x, p.y, i === slot);
    });
    for (const p of game.pumps) if (!last.pumps.some((o) => o.x === p.x && o.y === p.y)) add(p.kind === HIDES ? 'hides' : 'pump', p.x, p.y, p.owner === slot);
    // One crackle a view, however many walls caught.
    const caught = game.fires.find((f) => !last.fires.some((o) => o.x === f.x && o.y === f.y));
    if (caught !== undefined) add('burn', caught.x, caught.y, ownerAt(caught.x, caught.y) === slot);
    return cues;
  }
}

/** How loud the sea is, 0 to 1: a murmur, then the share of the land under water while the tide is in. */
export function seaLevel(game: Game): number {
  if (game.phase !== TIDE && game.phase !== RESULT) return 0.25;
  let land = 0;
  let wet = 0;
  for (let i = 0; i < W * H; i++) {
    if (game.cells[i] === '0') continue;
    land++;
    if (game.water[i] === '1') wet++;
  }
  return land === 0 ? 0.25 : 0.4 + 0.6 * (wet / land);
}
