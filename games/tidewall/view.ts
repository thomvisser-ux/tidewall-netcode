import { plugs } from './advice.ts';
import type { Player } from './player.ts';
import { ARMS, Chief, LIGHT_TICKS, Phase, Mode, MOON, ROUNDS, Special, TICK_RATE, WARN_TICKS, at, carried, eraOf, fullTide, moonOf, offered, isVeteran, orderCells, orderTime, ownerAt, phaseTicks, risesAt, specialHits, turncoats, type Blast, type Fire, type Mortar, type Pump, type Shell, type TidePlayer, type TideState } from './sim.ts';

/** What the browser draws: the predicted state, and what the network did to get it there. */
export interface View {
  status: string;
  slot: number;
  /** The seats whose player this page may choose. */
  open: number[];
  /** Changes when the picture jumps: nothing in the next view happened just now. */
  scene: string;
  /** The last match can be shown now. */
  canReplay: boolean;
  /** Set when this page looks on and does not play. */
  watch: null | {
    kind: 'replay' | 'live' | 'show';
    /** In ticks of play; a replay's only. */
    position: number;
    length: number;
    speed: number;
    playing: boolean;
    marks: readonly { at: number; phase: number; round: number }[];
    canLeave: boolean;
  };
  net: { rttMs: number; loss: number; predicted: number; rollbacks: number; resyncs: number; attempts: number };
  game: null | {
    tick: number;
    phase: number;
    paused: boolean;
    /** How well the bots play, from 0. */
    level: number;
    /** What is played: an index into MODES in web/names.ts. */
    mode: number;
    /** Which age it is now: an index into ERAS in web/names.ts. */
    era: number;
    /** What a point is worth this round, and in every round. */
    moon: number;
    moons: readonly number[];
    /** Which weapons this player can still choose. */
    shelf: number[];
    seconds: number;
    phaseSeconds: number;
    /** The seconds left of a tide when its water begins to move. */
    rises: number;
    round: number;
    rounds: number;
    /** One digit per cell. */
    cells: string;
    water: string;
    /** 1 where a wall is of stone, 0 where of timber. */
    stone: string;
    /** Cells where one block of this player's would keep a lantern dry. */
    plugs: number[];
    /** Cells this player's special shell would hit if fired at the cursor now. */
    aim: number[];
    /** Whether commanders are veterans now. */
    veteran: boolean;
    /** What this player's order would strike or fill if given at the cursor now, and the engines it would turn. */
    order: { cells: number[]; engines: number[] };
    /** Whether it is a moment for this player's order at all. */
    orderNow: boolean;
    /** The orders given and not yet carried out: everybody sees where they will strike. `total`: how long that is shown. */
    warned: { owner: number; chief: number; cells: number[]; engines: number[]; x: number; y: number; left: number; total: number }[];
    /** 1 where a tide now would stand. */
    tide: string;
    players: TidePlayer[];
    mortars: Mortar[];
    shells: Shell[];
    blasts: Blast[];
    pumps: Pump[];
    fires: Fire[];
  };
}

export function viewOf(p: Player, open: number[] = []): View {
  const s = p.game?.state;
  const g = p.game?.stats;
  const n = p.net?.stats;
  return {
    status: p.status,
    slot: p.game?.slot ?? -1,
    open,
    scene: 'play',
    canReplay: false,
    watch: null,
    net: { rttMs: Math.round(n?.rttMs ?? 0), loss: n?.loss ?? 0, predicted: g?.predictionDepth ?? 0, rollbacks: g?.rollbacks ?? 0, resyncs: g?.resyncs ?? 0, attempts: p.attempts },
    game: s === undefined ? null : gameView(s, p.game!.localTick, p.game!.slot),
  };
}

function aimed(s: TideState, slot: number): number[] {
  const p = s.players[slot];
  if (p === undefined || p.charges === 0) return [];
  const kind = carried(s, slot);
  if (kind === null || kind === Special.Pump || kind === Special.Hides) return [];
  const target = ownerAt(s.players.length, p.x, p.y);
  return target < 0 || target === slot ? [] : specialHits(s, slot, kind, p.x, p.y);
}

function ordered(s: TideState, slot: number, x: number, y: number, turn: number): { cells: number[]; engines: number[] } {
  return { cells: orderCells(s, slot, x, y, turn), engines: s.players[slot]!.chief === Chief.Magpie ? turncoats(s, slot, x, y).map(({ engine }) => at(engine.x, engine.y)) : [] };
}

export function gameView(s: TideState, tick: number, slot = -1): NonNullable<View['game']> {
  const me = s.players[slot];
  const orderNow = me !== undefined && me.orders > 0 && orderTime(s, me.chief);
  return {
    tick,
    phase: s.phase,
    paused: s.paused,
    level: s.level,
    mode: s.mode,
    era: eraOf(s),
    moon: moonOf(s),
    moons: s.mode === Mode.Moon ? MOON : Array.from({ length: ROUNDS }, () => 1),
    shelf: slot < 0 ? [] : ARMS.flatMap((_, i) => (offered(s, slot, i) ? [i] : [])),
    seconds: Math.ceil(s.left / TICK_RATE),
    phaseSeconds: phaseTicks(s.mode, s.phase) / TICK_RATE,
    rises: risesAt(s.mode) / TICK_RATE,
    round: s.round,
    rounds: ROUNDS,
    cells: s.cells.join(''),
    water: s.water.join(''),
    stone: s.mode === Mode.Moon ? s.stone.join('') : (s.mode === Mode.Dikes ? '1' : '0').repeat(s.cells.length),
    plugs: s.phase === Phase.Build || s.phase === Phase.Tide ? plugs(s, slot) : [],
    aim: s.phase === Phase.Barrage ? aimed(s, slot) : [],
    veteran: isVeteran(s),
    order: orderNow ? ordered(s, slot, me.x, me.y, me.turn) : { cells: [], engines: [] },
    orderNow,
    warned: s.players.flatMap((p, owner) => (p.wait > 0 ? [{ owner, chief: p.chief, ...ordered(s, owner, p.ox, p.oy, p.oturn), x: p.ox, y: p.oy, left: p.wait, total: p.chief === Chief.Heron ? LIGHT_TICKS : WARN_TICKS }] : [])),
    tide: fullTide(s).join(''),
    players: s.players,
    mortars: s.mortars,
    shells: s.shells,
    blasts: s.blasts,
    pumps: s.pumps,
    fires: s.fires,
  };
}
