import type { Crew } from './crew.ts';
import { FeedError } from './feed.ts';
import type { Host } from './host.ts';
import type { Command, Player } from './player.ts';
import { Playback, SPEEDS, type Replay } from './replay.ts';
import { Phase } from './sim.ts';
import { gameView, viewOf, type View } from './view.ts';
import type { Watcher } from './watcher.ts';

/** What a page can be shown, and what it can ask for: playing, a replay, a match elsewhere, or a show of rivals. */

export type WatchCommand =
  | { do: 'open' | 'leave' | 'toggle' }
  | { do: 'seek'; position: number }
  | { do: 'speed'; speed: number };

export interface Screen {
  view(): View;
  command(c: Command): void;
  /** Puts a program at a seat; false when it cannot. */
  seat(seat: number, persona: number): boolean;
  /** Null when done, else why not, in words for the player. */
  watch(c: WatchCommand): string | null;
}

/** A command for the replay controls from the page, or null for anything else. */
export function parseWatch(text: string): WatchCommand | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== 'object' || v === null) return null;
  const { do: act, position, speed } = v as Record<string, unknown>;
  if (act === 'open' || act === 'leave' || act === 'toggle') return { do: act };
  if (act === 'seek' && Number.isSafeInteger(position)) return { do: act, position: position as number };
  const known = SPEEDS.find((s) => s === speed);
  return act === 'speed' && known !== undefined ? { do: act, speed: known } : null;
}

const NO_NET = { rttMs: 0, loss: 0, predicted: 0, rollbacks: 0, resyncs: 0, attempts: 0 };
const NO_REPLAY = 'There is no replay here.';

function control(p: Playback, c: WatchCommand): string | null {
  if (c.do === 'toggle') p.toggle();
  else if (c.do === 'seek') p.seek(c.position);
  else if (c.do === 'speed') p.setSpeed(c.speed);
  else return NO_REPLAY;
  return null;
}

function replayView(p: Playback, canLeave: boolean): View {
  p.update();
  return {
    status: 'replay', slot: -1, open: [], net: NO_NET, canReplay: false,
    scene: `replay ${p.jumps}`,
    watch: { kind: 'replay', position: p.position, length: p.length, speed: p.speed, playing: p.playing, marks: p.replay.marks, canLeave },
    game: gameView(p.state, p.tick),
  };
}

/** A player's own page. Between matches it can show the last one. */
export function playScreen(player: Player, now: () => number, crew?: Crew, newest?: () => Replay | null): Screen {
  let playback: Playback | undefined;
  let opened = 0;
  const between = (): boolean => {
    const s = player.game?.state;
    return s !== undefined && (s.phase === Phase.Lobby || s.phase === Phase.Over);
  };
  return {
    view() {
      // A match never runs unseen behind a replay.
      if (playback !== undefined && !between()) playback = undefined;
      if (playback === undefined) return { ...viewOf(player, crew?.free()), scene: `play ${opened}`, canReplay: newest !== undefined && between() };
      const v = replayView(playback, true);
      return { ...v, scene: `${opened} ${v.scene}` };
    },
    command(c) {
      if (playback === undefined) player.command(c);
    },
    seat: (seat, persona) => playback === undefined && crew?.seat(seat, persona) === true,
    watch(c) {
      if (c.do === 'leave') {
        playback = undefined;
        return null;
      }
      if (c.do !== 'open') return playback === undefined ? NO_REPLAY : control(playback, c);
      if (newest === undefined || !between()) return 'Replays open between matches.';
      try {
        const replay = newest();
        if (replay === null) return 'No match has been recorded yet.';
        playback = new Playback(replay, now);
        opened++;
        return null;
      } catch (e) {
        if (!(e instanceof FeedError)) throw e;
        return `The last replay cannot be shown: ${e.message}.`;
      }
    },
  };
}

export function replayScreen(playback: Playback): Screen {
  return {
    view: () => replayView(playback, false),
    command: () => {},
    seat: () => false,
    watch: (c) => control(playback, c),
  };
}

const LIVE = { position: 0, length: 0, speed: 1, playing: true, marks: [], canLeave: false };

export function watcherScreen(w: Watcher): Screen {
  return {
    view: () => ({
      status: w.link.status, slot: -1, open: [], canReplay: false, scene: `live ${w.jumps}`,
      watch: { kind: 'live', ...LIVE },
      net: { ...NO_NET, rttMs: Math.round(w.link.net?.stats?.rttMs ?? 0), loss: w.link.net?.stats?.loss ?? 0, attempts: w.link.attempts },
      game: w.state === undefined ? null : gameView(w.state, w.tick),
    }),
    command: () => {},
    seat: () => false,
    watch: () => NO_REPLAY,
  };
}

/** Rivals playing each other on this PC. The onlooker can still pause, restart, and change who plays and how well. */
export function showScreen(host: Host, crew: Crew): Screen {
  return {
    view: () => ({
      status: 'the rivals are playing', slot: -1, open: crew.free(), canReplay: false, scene: 'show',
      watch: { kind: 'show', ...LIVE }, net: NO_NET,
      game: gameView(host.game.authoritativeState, host.game.headTick),
    }),
    command(c) {
      if (c.press === 'pause' || c.press === 'again' || c.press === 'level' || c.press === 'mode') crew.press(c.press);
    },
    seat: (seat, persona) => crew.seat(seat, persona),
    watch: () => NO_REPLAY,
  };
}
