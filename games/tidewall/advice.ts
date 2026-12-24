import { Cell, H, Mode, W, canPlace, fullTide, territories, type TideState } from './sim.ts';

/**
 * For each of a player's lanterns that a tide now would reach: the one block, if one is enough, that would
 * keep it dry, and of several the one that saves the most ground.
 */
export function plugs(s: TideState, slot: number): number[] {
  const t = territories(s.players.length)[slot];
  if (t === undefined) return [];
  const tide = fullTide(s);
  // Under the moon a stone goes into water, and what it cuts off drains: a drowned lantern can be won back.
  const moon = s.mode === Mode.Moon;
  const out: number[] = [];
  for (const [lx, ly] of t.lanterns) {
    const lantern = ly * W + lx;
    if (tide[lantern] === 0 || (!moon && s.water[lantern] === 1)) continue;
    const way = wayOut(s, lantern, -1);
    if (way === null) continue;
    // Any block that alone is enough stands on every way out, so on this one. Outermost first.
    const plug = way.find((i) => i !== lantern && canPlace(s, slot, [[i % W, Math.floor(i / W)]], moon) && wayOut(s, lantern, i) === null);
    if (plug !== undefined && !out.includes(plug)) out.push(plug);
  }
  return out;
}

/** The shortest way from a lantern to the sea or standing water, from its wet end inwards; null when there is none. */
function wayOut(s: TideState, lantern: number, blocked: number): number[] | null {
  const from = new Int32Array(W * H).fill(-1);
  from[lantern] = lantern;
  const queue = [lantern];
  for (let k = 0; k < queue.length; k++) {
    const i = queue[k]!;
    if (s.cells[i] === Cell.Sea || (s.mode !== Mode.Moon && s.water[i] === 1)) {
      const way: number[] = [];
      for (let j = i; ; j = from[j]!) {
        way.push(j);
        if (j === lantern) return way;
      }
    }
    // Land never touches the board's edge, so every neighbour is on it.
    for (const d of [1, -1, W, -W]) {
      const j = i + d;
      if (from[j] !== -1 || j === blocked || s.cells[j] === Cell.Wall) continue;
      from[j] = i;
      queue.push(j);
    }
  }
  return null;
}
