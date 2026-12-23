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

const [WALL, LANTERN] = ['2', '3'];
const W = 44;
const H = 28;
const [LOBBY, BUILD, TIDE, RESULT, OVER] = [0, 1, 3, 4, 5];
/** A corrected prediction can undo and redo a change: the same cue at the same place stays quiet this long. */
const REPEAT_QUIET_MS = 400;

export type CueKind =
  | 'build' | 'mortar' | 'fire' | 'blast' | 'splash' | 'drowned'
  | 'phase-build' | 'phase-barrage' | 'phase-tide' | 'scored' | 'scoreless' | 'won' | 'lost' | 'tick';

export interface Cue {
  kind: CueKind;
  /** Left to right, -1 to 1. */
  pan: number;
  /** Whether it is this player's own doing or loss: played louder. */
  mine: boolean;
}

const PHASE_CUES: Record<number, CueKind> = { 1: 'phase-build', 2: 'phase-barrage', 3: 'phase-tide' };
const panOf = (x: number): number => (x / (W - 1)) * 1.4 - 0.7;

export class Cues {
  private last: Game | undefined;
  private readonly heard = new Map<string, number>();

  /** The cues a new view brings. The first view is only a starting point. */
  next(game: Game, slot: number, ownerAt: (x: number, y: number) => number, now: number): Cue[] {
    const last = this.last;
    this.last = game;
    if (last === undefined || last.players.length !== game.players.length) return [];
    for (const [key, at] of this.heard) if (now - at >= REPEAT_QUIET_MS) this.heard.delete(key);
    const cues: Cue[] = [];
    const add = (kind: CueKind, x?: number, y = 0, mine = false): void => {
      const key = `${kind},${x ?? ''},${y}`;
      if (this.heard.has(key)) return;
      this.heard.set(key, now);
      cues.push({ kind, pan: x === undefined ? 0 : panOf(x), mine });
    };

    const fresh = isNewMatch(last, game);
    if (game.phase !== last.phase || fresh) {
      const me = game.players[slot];
      if (PHASE_CUES[game.phase] !== undefined) add(PHASE_CUES[game.phase]!);
      else if (game.phase === RESULT) add((me?.gain ?? 0) > 0 ? 'scored' : 'scoreless');
      else if (game.phase === OVER) add(me !== undefined && me.score === Math.max(...game.players.map((p) => p.score)) ? 'won' : 'lost');
    }
    if (game.phase >= BUILD && game.phase <= TIDE && game.seconds <= 5 && game.seconds > 0 && game.seconds !== last.seconds) add('tick', undefined, game.seconds);

    // A new match redraws the whole board: nothing in it was just built.
    const inPlay = (phase: number): boolean => phase >= BUILD && phase <= TIDE;
    if (!fresh && inPlay(game.phase) && inPlay(last.phase)) {
      const wall = new Map<number, number>();
      for (let i = 0; i < W * H; i++) {
        const [x, y] = [i % W, Math.floor(i / W)];
        // A piece is several cells and one sound.
        if (game.cells[i] === WALL && last.cells[i] !== WALL) wall.set(ownerAt(x, y), i);
        if (game.cells[i] === LANTERN && game.water[i] === '1' && last.water[i] !== '1') add('drowned', x, y, ownerAt(x, y) === slot);
      }
      for (const [who, i] of wall) add('build', i % W, Math.floor(i / W), who === slot);
      for (const m of game.mortars) if (!last.mortars.some((o) => o.x === m.x && o.y === m.y)) add('mortar', m.x, m.y, m.owner === slot);
    }
    for (const s of game.shells) {
      if (!last.shells.some((o) => o.fx === s.fx && o.fy === s.fy && o.tx === s.tx && o.ty === s.ty)) add('fire', s.fx, s.fy, s.owner === slot);
    }
    for (const b of game.blasts) {
      if (last.blasts.some((o) => o.x === b.x && o.y === b.y && o.left >= b.left)) continue;
      add(game.water[b.y * W + b.x] === '1' ? 'splash' : 'blast', b.x, b.y, ownerAt(b.x, b.y) === slot);
    }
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
