import type { Player } from './player.ts';
import { PHASE_TICKS, ROUNDS, TICK_RATE, fullTide, type Blast, type Mortar, type Shell, type TidePlayer } from './sim.ts';

/** What the browser draws: the predicted state, and what the network did to get it there. */
export interface View {
  status: string;
  slot: number;
  net: { rttMs: number; loss: number; predicted: number; rollbacks: number; resyncs: number; attempts: number };
  game: null | {
    tick: number;
    phase: number;
    paused: boolean;
    seconds: number;
    phaseSeconds: number;
    round: number;
    rounds: number;
    /** One digit per cell. */
    cells: string;
    water: string;
    /** 1 where a tide now would stand. */
    tide: string;
    players: TidePlayer[];
    mortars: Mortar[];
    shells: Shell[];
    blasts: Blast[];
  };
}

export function viewOf(p: Player): View {
  const s = p.game?.state;
  const g = p.game?.stats;
  const n = p.net?.stats;
  return {
    status: p.status,
    slot: p.game?.slot ?? -1,
    net: { rttMs: Math.round(n?.rttMs ?? 0), loss: n?.loss ?? 0, predicted: g?.predictionDepth ?? 0, rollbacks: g?.rollbacks ?? 0, resyncs: g?.resyncs ?? 0, attempts: p.attempts },
    game: s === undefined ? null : {
      tick: p.game!.localTick,
      phase: s.phase,
      paused: s.paused,
      seconds: Math.ceil(s.left / TICK_RATE),
      phaseSeconds: PHASE_TICKS[s.phase] / TICK_RATE,
      round: s.round,
      rounds: ROUNDS,
      cells: s.cells.join(''),
      water: s.water.join(''),
      tide: fullTide(s).join(''),
      players: s.players,
      mortars: s.mortars,
      shells: s.shells,
      blasts: s.blasts,
    },
  };
}
