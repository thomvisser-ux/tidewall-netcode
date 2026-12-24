import type { View } from '../view.ts';
import { CHIEFS, PERSONAS } from './names.ts';

/** What the commanders say, worked out from two views of a match, so it is tested without a page. */

type Game = NonNullable<View['game']>;
export type Mood = 'plain' | 'glad' | 'sour';
export interface Word { slot: number; text: string; mood: Mood }

const [BUILD, BARRAGE, RESULT, OVER] = [1, 2, 4, 5];
const MOON = 0;

/** Whose face and voice a seat has: a program's own, and a person's commander's. */
export const faceOf = (p: Game['players'][number]): number => (!p.human ? 0 : p.persona > 0 ? (PERSONAS[p.persona] === undefined ? 0 : p.persona) : CHIEFS[p.chief]!.persona);

/** The seats whose commanders gave their order between two views of one round. */
export const ordersGiven = (last: Game, game: Game): number[] =>
  game.mode !== MOON || last.players.length !== game.players.length || game.round !== last.round || game.phase < BUILD || game.phase >= RESULT ? []
    : game.players.flatMap((p, i) => (p.orders < last.players[i]!.orders ? [i] : []));

export class Voices {
  private last: Game | undefined;
  /** Orders given while shells were flying: a word about them waits for quiet. */
  private readonly owed = new Set<number>();

  next(game: Game): Word[] {
    const last = this.last;
    this.last = game;
    if (last === undefined || last.players.length !== game.players.length || game.mode !== MOON) {
      this.owed.clear();
      return [];
    }
    const words = new Map<number, Word>();
    const say = (slot: number, what: keyof (typeof PERSONAS)[number]['says'], mood: Mood): void => void words.set(slot, { slot, text: PERSONAS[faceOf(game.players[slot]!)]!.says[what], mood });
    for (const i of ordersGiven(last, game)) this.owed.add(i);
    if (game.phase !== BARRAGE) {
      for (const i of this.owed) say(i, 'order', 'glad');
      this.owed.clear();
    }
    if (game.phase !== last.phase) {
      const best = Math.max(...game.players.map((p) => p.score));
      const most = Math.max(...game.players.map((p) => p.gain));
      game.players.forEach((p, i) => {
        if (game.phase === BUILD && game.round === 1) say(i, 'begin', 'plain');
        else if (game.phase === BUILD && game.veteran && !last.veteran) say(i, 'veteran', 'glad');
        else if (game.phase === RESULT) p.gain === most && p.gain > 0 ? say(i, 'good', 'glad') : say(i, 'bad', 'sour');
        else if (game.phase === OVER) p.score === best ? say(i, 'won', 'glad') : say(i, 'lost', 'sour');
      });
    }
    return [...words.values()];
  }
}
