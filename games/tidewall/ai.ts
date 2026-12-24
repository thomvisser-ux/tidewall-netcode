import { CHIEFS, FORMS, PICKS, type Command, type Press } from './player.ts';
import { ARMS, Cell, Chief, H, MAX_MORTARS, HIDES_RADIUS, Mode, NOTHING, Phase, PUMP_RADIUS, PUMP_TICKS, Special, W, at, canPlace, carried, fillsCraters, canLoose, fullTide, isStone, isVeteran, offered, orderCells, orderTime, ownerAt, pieceCells, risesAt, specialHits, territories, type TideState } from './sim.ts';

/**
 * Players made of code. They sit outside the rules and press a player's buttons: the same pieces, the
 * same reload, one press at a time, no faster than their level's hands. They only ever read the match.
 */

interface Persona {
  /** What a dry cell and a lit lantern are worth to it when it chooses what to wall in. */
  ground: number;
  lantern: number;
  /** What a block costs it: high keeps its forts small. */
  thrift: number;
  /** What it does with the time left once nothing more is worth walling in, in order. */
  fortify: readonly ('rings' | 'outside')[];
  /** Whether it places its mortars before it walls anything in. */
  mortarsFirst: boolean;
  /** `weigh` silences the enemy's mortars while they outnumber its own, and breaches after. */
  aim: 'breach' | 'mortars' | 'weigh';
  /** Whom it shells when there is a choice. */
  hunts: 'leader' | 'weakest' | 'nearest';
  /** Which of ARMS it takes along: round by round under the moon, and in each match of one age. */
  carries: { moon: readonly [number, number, number, number, number]; dikes: number; bronze: number };
  /** Under the moon, where wide forts and late repairs pay more, what differs from the above. */
  moon?: { ground?: number; thrift?: number; hunts?: Persona['hunts']; aim?: Persona['aim'] };
  /** Whose orders it gives, and which form of them once its commander is a veteran. */
  chief: number;
  form: 0 | 1;
}

/** Index 0 is the bot inside the rules, which is not played from here. */
export const RIVALS: readonly (Persona | null)[] = [
  null,
  { ground: 1, lantern: 30, thrift: 0.5, fortify: ['outside', 'rings'], mortarsFirst: false, aim: 'breach', hunts: 'nearest', carries: { moon: [0, 2, 4, 5, 3], dikes: 3, bronze: 0 }, chief: Chief.Dredge, form: 0 },
  { ground: 0.5, lantern: 60, thrift: 1.6, fortify: ['rings'], mortarsFirst: true, aim: 'breach', hunts: 'weakest', carries: { moon: [1, 2, 0, 4, 3], dikes: 4, bronze: 0 }, moon: { ground: 0.75, thrift: 2.2, hunts: 'leader' }, chief: Chief.Cinder, form: 0 },
  { ground: 0.9, lantern: 40, thrift: 1.2, fortify: ['rings'], mortarsFirst: true, aim: 'mortars', hunts: 'nearest', carries: { moon: [0, 2, 3, 1, 4], dikes: 4, bronze: 1 }, moon: { hunts: 'leader' }, chief: Chief.Magpie, form: 1 },
  { ground: 1, lantern: 45, thrift: 0.8, fortify: ['rings'], mortarsFirst: false, aim: 'weigh', hunts: 'leader', carries: { moon: [1, 0, 3, 2, 5], dikes: 5, bronze: 2 }, moon: { aim: 'breach' }, chief: Chief.Heron, form: 0 },
];

/** Hands, by the match's level: ticks between two pieces and two shots, and how often it settles for a worse move. */
const HANDS = [
  { place: 36, fire: 22, slip: 0.4 },
  { place: 17, fire: 8, slip: 0.15 },
  { place: 10, fire: 4, slip: 0 },
] as const;

/** The next piece must be this much better to be worth the press: most of a block. */
const SWAP_GAIN = 8;
/** Under the moon: how much more a cell counts where it takes the right material, stone in water and timber on dry ground. */
const RIGHT_STUFF = 3;
/** And how few of the enemy's timber walls make a fire pot worth keeping for another round. */
const TINDER = 20;
/** When it looks at that: late in the building, once most of those walls stand. */
const LOOKS_AT = 200;
/** And how long before the end of a barrage it stops silencing mortars, to open walls while there is time. */
const OPEN_FROM = 150;
/** And from when it uses what it carries for less than it had hoped for: unused is lost. */
const LATE = 150;
const SIDES = [1, -1, W, -W] as const;

/** An order at a place, lying or upright. */
interface Order { x: number; y: number; turn: number }
interface Placement { x: number; y: number; turns: number; score: number }

export class Rival {
  private readonly persona: Persona;
  private readonly random: () => number;
  private readonly presses: Command[] = [];
  private nextAt = 0;
  /** The board as the barrage began: what each enemy had to lose. */
  private prize: { round: number; dry: Uint8Array; walls: Uint8Array } | undefined;

  /** What it decided to carry, late in the building of a round under the moon. */
  private choice = { round: 0, pick: 0 };

  /** Says it is ready in the lobby, for a match nobody else will start. */
  private readonly eager: boolean;

  constructor(persona: number, random: () => number = Math.random, eager = false) {
    const p = RIVALS[persona];
    if (p == null) throw new RangeError(`no player number ${persona}`);
    [this.persona, this.random, this.eager] = [p, random, eager];
  }

  /** What to do this tick, if anything. Call it once a tick with the newest state. */
  next(s: TideState, slot: number, tick: number): Command | null {
    const pressed = this.presses.shift();
    if (pressed !== undefined) return pressed;
    if (s.paused || tick < this.nextAt) return null;
    const hands = HANDS[s.level]!;
    // No two gaps are alike, as with real hands.
    const rest = (ticks: number): void => void (this.nextAt = tick + Math.max(1, Math.round(ticks * (0.8 + this.random() * 0.4))));
    const wish = s.mode === Mode.Moon ? this.wish(s, slot) : null;
    if (wish !== null) {
      rest(hands.place);
      return { x: s.players[slot]!.x, y: s.players[slot]!.y, press: wish };
    }
    if (s.phase === Phase.Build || s.phase === Phase.Tide) {
      rest(hands.place);
      const p = s.players[slot]!;
      const { dikes, bronze } = this.persona.carries;
      const wanted = s.mode === Mode.Moon ? this.choose(s, slot) : s.mode === Mode.Dikes ? dikes : bronze;
      if (s.phase === Phase.Build && p.pick !== wanted && offered(s, slot, wanted)) return { x: p.x, y: p.y, press: PICKS[wanted]! };
      const flooded = s.phase === Phase.Tide && carried(s, slot) === Special.Pump && p.charges > 0 ? (s.mode === Mode.Moon ? this.toDrain(s, slot) : this.toPump(s, slot)) : null;
      if (flooded !== null) return { x: flooded % W, y: Math.floor(flooded / W), press: 'special' };
      const lance = s.phase === Phase.Tide ? this.strike(s, slot) : null;
      if (lance !== null) return this.give(s, slot, lance);
      this.build(s, slot, hands.slip);
      return this.presses.shift() ?? null;
    }
    if (s.phase === Phase.Lobby && this.eager && !s.players[slot]!.ready) {
      rest(40);
      return { x: s.players[slot]!.x, y: s.players[slot]!.y, press: 'act' };
    }
    if (s.phase === Phase.Barrage) {
      rest(hands.fire);
      const order = this.strike(s, slot);
      if (order !== null) return this.give(s, slot, order);
      const kind = carried(s, slot);
      const blow = kind === null || s.players[slot]!.charges === 0 || kind === Special.Pump ? null : kind === Special.Hides ? this.toHang(s, slot) : kind === Special.Hornets ? this.nest(s, slot) : this.blow(s, slot, (x, y) => specialHits(s, slot, kind, x, y))?.i ?? null;
      if (blow !== null) return { x: blow % W, y: Math.floor(blow / W), press: 'special' };
      if (!s.mortars.some((m) => m.owner === slot && m.reload === 0)) return null;
      const target = this.random() < hands.slip ? this.anyWall(s, slot) : this.target(s, slot);
      return target === null ? null : { x: target % W, y: Math.floor(target / W), press: 'act' };
    }
    return null;
  }

  /** The commander it wants, and the form of a veteran's order, while they can still be chosen. */
  private wish(s: TideState, slot: number): Press | null {
    const p = s.players[slot]!;
    const { chief, form } = this.persona;
    if (p.chief !== chief && (s.phase === Phase.Lobby || (s.phase === Phase.Build && s.round === 1 && p.orders === 1))) return CHIEFS[chief]!;
    return s.phase === Phase.Build && isVeteran(s) && !p.sworn && p.form !== form ? FORMS[form]! : null;
  }

  /** Turns the order the way it is wanted, and gives it. */
  private give(s: TideState, slot: number, { x, y, turn }: Order): Command {
    if (((s.players[slot]!.turn ^ turn) & 1) === 1) this.press(x, y, 'rotate');
    this.press(x, y, 'order');
    return this.presses.shift()!;
  }

  /** Where an order against an enemy would do the most, once it would do enough. */
  private strike(s: TideState, slot: number): Order | null {
    const p = s.players[slot]!;
    if (p.orders === 0 || !orderTime(s, p.chief)) return null;
    if (p.chief === Chief.Magpie) return this.turnGuns(s, slot);
    if (p.chief !== Chief.Cinder && p.chief !== Chief.Heron) return null;
    const volley = p.chief === Chief.Cinder;
    // Six holes at once want a wall two deep, or a run of it, and enough engines there to make them.
    if (volley && s.left <= 40) return null;
    if (s.mortars.filter((m) => m.owner === slot && m.reload <= 40).length < (!volley ? 1 : s.left > LATE ? 5 : 2)) return null;
    // A lance comes last, so that it opens what is still whole.
    if (!volley && s.phase === Phase.Barrage && s.left > OPEN_FROM) return null;
    let best: Order | null = null;
    let bestScore = 0;
    for (const turn of [0, 1]) {
      const spot = this.blow(s, slot, (x, y) => orderCells(s, slot, x, y, turn), volley ? 3 : 1);
      if (spot !== null && spot.score > bestScore) [best, bestScore] = [{ x: spot.i % W, y: Math.floor(spot.i / W), turn }, spot.score];
    }
    return best;
  }

  /** Where turning their engines does the most: three or more at once, or later on whatever there is. */
  private turnGuns(s: TideState, slot: number): Order | null {
    const least = Math.min(s.mortars.filter((m) => m.owner === this.enemy(s, slot)).length, s.left > LATE ? 3 : s.left > 60 ? 2 : 1);
    const spot = this.blow(s, slot, (x, y) => orderCells(s, slot, x, y, 0), least);
    return spot === null ? null : { x: spot.i % W, y: Math.floor(spot.i / W), turn: 0 };
  }

  /** The line that would close the most of what is wanted: most of a bank, or towards the end of the time whatever is left to close. */
  private bank(s: TideState, slot: number, wanted: ReadonlySet<number>): Order | null {
    const p = s.players[slot]!;
    if (p.chief !== Chief.Dredge || p.orders === 0 || !orderTime(s, p.chief)) return null;
    let best: Order | null = null;
    let most = s.phase === Phase.Tide && s.left < LATE ? 2 : 4;
    for (const i of wanted) for (const turn of [0, 1]) for (let d = -3; d <= 3; d++) {
      const [x, y] = turn === 0 ? [(i % W) + d, Math.floor(i / W)] : [i % W, Math.floor(i / W) + d];
      const closed = orderCells(s, slot, x, y, turn).filter((c) => wanted.has(c)).length;
      if (closed > most) [best, most] = [{ x, y, turn }, closed];
    }
    return best;
  }

  /** This round's weapon in its own order, or the next one left if that is a fire pot and there is little to burn. */
  private choose(s: TideState, slot: number): number {
    if (this.choice.round === s.round && offered(s, slot, this.choice.pick)) return this.choice.pick;
    const { moon } = this.persona.carries;
    const left = [...moon.slice(s.round - 1), ...moon.slice(0, s.round - 1)].filter((k) => offered(s, slot, k));
    if (s.left > LOOKS_AT) return left[0] ?? NOTHING;
    const enemy = this.enemy(s, slot);
    let timber = 0;
    for (let i = 0; i < W * H; i++) if (s.cells[i] === Cell.Wall && s.stone[i] === 0 && ownerAt(s.players.length, i % W, Math.floor(i / W)) === enemy) timber++;
    const pick = left.find((k) => ARMS[k] !== Special.Pot || timber >= TINDER) ?? left[0] ?? NOTHING;
    this.choice = { round: s.round, pick };
    return pick;
  }

  /** Where a special shot would flood the most ground and break the most. */
  private blow(s: TideState, slot: number, reach: (x: number, y: number) => number[], least = 3): { i: number; score: number } | null {
    // Two uses in one round: the second must not go where the first is still falling or burning.
    if (s.mode === Mode.Moon) s = { ...s, cells: struck(s) };
    const enemy = this.enemy(s, slot);
    const mine = (i: number): boolean => ownerAt(s.players.length, i % W, Math.floor(i / W)) === enemy;
    const before = fullTide(s);
    let best: number | null = null;
    let bestScore = 0;
    for (let i = W; i < W * (H - 1); i++) {
      if (!mine(i) || s.cells[i] === Cell.Mud) continue;
      const hits = reach(i % W, Math.floor(i / W)).filter((j) => mine(j) && (s.cells[j] === Cell.Wall || s.cells[j] === Cell.Mortar));
      if (hits.length < least) continue;
      const cells = s.cells.slice();
      for (const j of hits) if (cells[j] === Cell.Wall) cells[j] = Cell.Mud;
      const after = fullTide({ ...s, cells });
      let score = hits.length * 2 + this.random();
      for (let j = 0; j < W * H; j++) if (after[j] === 1 && before[j] === 0 && s.cells[j] !== Cell.Wall) score += s.cells[j] === Cell.Lantern ? 15 : 1;
      if (score > bestScore) [best, bestScore] = [i, score];
    }
    return best === null ? null : { i: best, score: bestScore };
  }

  /** The most loaded crews one nest would drive off. */
  private nest(s: TideState, slot: number): number | null {
    const enemy = this.enemy(s, slot);
    const ready = (i: number): boolean => s.mortars.some((m) => at(m.x, m.y) === i && m.reload < 40);
    let best: number | null = null;
    let most = 1; // one alone is only worth it when there are no more
    const theirs = s.mortars.filter((m) => m.owner === enemy);
    if (theirs.length < 3) most = 0;
    for (const m of theirs) {
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
        const [x, y] = [m.x + dx, m.y + dy];
        if (ownerAt(s.players.length, x, y) !== enemy) continue;
        const crews = specialHits(s, slot, Special.Hornets, x, y).filter(ready).length;
        if (crews > most) [best, most] = [at(x, y), crews];
      }
    }
    return best;
  }

  /** The lit lantern under the heaviest attack, once there is one. */
  private toHang(s: TideState, slot: number): number | null {
    if (s.pumps.some((p) => p.owner === slot)) return null;
    if (s.mode === Mode.Moon) return this.toCover(s, slot);
    const tide = fullTide(s);
    let best: number | null = null;
    let worst = 1;
    for (const [lx, ly] of territories(s.players.length)[slot]!.lanterns) {
      if (tide[at(lx, ly)] === 1) continue;
      const near = (x: number, y: number): boolean => Math.max(Math.abs(x - lx), Math.abs(y - ly)) <= HIDES_RADIUS;
      const danger = s.shells.filter((b) => near(b.tx, b.ty)).length + s.fires.filter((f) => near(f.x, f.y)).length * 2;
      if (danger > worst) [best, worst] = [at(lx, ly), danger];
    }
    return best;
  }

  /** Where hides save the most walls from what is falling and burning now. */
  private toCover(s: TideState, slot: number): number | null {
    const seats = s.players.length;
    const risks = [...s.shells.map((b): [number, number, number] => [b.tx, b.ty, b.kind === Special.Heavy ? 3 : 1]), ...s.fires.map((f): [number, number, number] => [f.x, f.y, 1])]
      .filter(([x, y]) => s.cells[at(x, y)] === Cell.Wall && ownerAt(seats, x, y) === slot);
    let best: number | null = null;
    let most = s.left > LATE ? 2 : 0;
    for (const [rx, ry] of risks) for (let y = ry - HIDES_RADIUS; y <= ry + HIDES_RADIUS; y++) for (let x = rx - HIDES_RADIUS; x <= rx + HIDES_RADIUS; x++) {
      if (ownerAt(seats, x, y) !== slot) continue;
      let saved = 0;
      for (const [a, b, walls] of risks) if (Math.max(Math.abs(a - x), Math.abs(b - y)) <= HIDES_RADIUS) saved += walls;
      if (saved > most) [best, most] = [at(x, y), saved];
    }
    return best;
  }

  /** Where a pump dries the most of what it wants to wall in, so that timber can go there too. */
  private toDrain(s: TideState, slot: number): number | null {
    if (s.left < 40 || s.pumps.some((p) => p.owner === slot)) return null;
    const wet = (this.enclosure(s, slot, fullTide(s)) ?? []).filter((i) => s.water[i] === 1);
    let best: number | null = null;
    let most = s.left > LATE ? 3 : 0;
    for (const i of wet) {
      const dried = wet.filter((j) => Math.max(Math.abs((i % W) - (j % W)), Math.abs(Math.floor(i / W) - Math.floor(j / W))) <= PUMP_RADIUS).length;
      if (dried > most) [best, most] = [i, dried];
    }
    return best;
  }

  /** The drowned lantern that is nearest to being walled in, if there is still time to do it. */
  private toPump(s: TideState, slot: number): number | null {
    if (s.left < 30 || s.pumps.some((p) => p.owner === slot)) return null;
    let best: number | null = null;
    let fewest = (Math.min(PUMP_TICKS, s.left) / HANDS[s.level]!.place) * 1.5;
    for (const [lx, ly] of territories(s.players.length)[slot]!.lanterns) {
      if (s.water[at(lx, ly)] === 0) continue;
      let gaps = 0;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) if (Math.max(Math.abs(dx), Math.abs(dy)) === 2 && s.cells[at(lx + dx, ly + dy)] !== Cell.Wall) gaps++;
      if (gaps <= fewest) [best, fewest] = [at(lx, ly), gaps];
    }
    return best;
  }

  private press(x: number, y: number, press: Press): void {
    this.presses.push({ x, y, press });
  }

  private build(s: TideState, slot: number, slip: number): void {
    const p = s.players[slot]!;
    const tide = fullTide(s);
    const building = s.phase === Phase.Build;
    const armed = s.mortars.filter((m) => m.owner === slot).length;
    const spot = building && p.stock > 0 && armed < MAX_MORTARS ? this.mortarSpot(s, slot, tide) : null;
    if (spot !== null && this.persona.mortarsFirst) return this.press(spot % W, Math.floor(spot / W), 'mortar');
    const plan = this.enclosure(s, slot, tide);
    if (plan === null && spot !== null) return this.press(spot % W, Math.floor(spot / W), 'mortar');
    // Walls take ground that would score, so nothing is fortified once the shelling is over.
    const wanted = plan ?? (building ? this.fortification(s, slot, tide) : []);
    if (wanted.length === 0) return;
    const wants = new Set(wanted);
    const bank = plan === null ? null : this.bank(s, slot, wants);
    if (bank !== null) return void this.presses.unshift(this.give(s, slot, bank));
    let { piece, turn } = p;
    let place = this.fit(s, slot, piece, turn, wants, tide, slip);
    const other = this.fit(s, slot, p.next, 0, wants, tide, slip);
    if (other !== null && (place === null || other.score > place.score + SWAP_GAIN)) [place, piece, turn] = [other, p.next, 0];
    // Loose stones only where neither block goes: one laid instead of a poor block leaves that block in hand (25% of matches won against 56%).
    if (place === null) {
      if (p.chief === Chief.Bricklayer && s.mode === Mode.Moon && p.orders > 0) return this.press(p.x, p.y, 'order');
      const gap = wanted.find((i) => canLoose(s, slot, i % W, Math.floor(i / W)) && !canPlace(s, slot, pieceCells(p.piece, p.turn, i % W, Math.floor(i / W)), isStone(s, p.piece)));
      if (gap !== undefined) return this.press(gap % W, Math.floor(gap / W), 'act');
    }
    // A pair that fits nowhere useful goes against a wall outside, to bring on others.
    place ??= this.discard(s, slot, piece, turn, tide);
    if (place === null) return;
    // Walls score nothing and stay for the rest of the match: past a point only a piece that is all of use goes down.
    if (building && walled(s, slot) > 0.55) {
      const cells = pieceCells(piece, (turn + place.turns) & 3, place.x, place.y);
      if (!cells.every(([x, y]) => wanted.includes(at(x, y)))) return;
    }
    if (piece !== p.piece || turn !== p.turn) this.press(place.x, place.y, 'swap');
    for (let i = 0; i < place.turns; i++) this.press(place.x, place.y, 'rotate');
    this.press(place.x, place.y, 'act');
  }

  /**
   * The rectangle most worth closing now, as the cells still open in its sides, or null when none is.
   * Every rectangle in the territory is weighed; running totals make each a handful of additions.
   */
  private enclosure(s: TideState, slot: number, tide: Uint8Array): number[] | null {
    const t = territories(s.players.length)[slot]!;
    const { ground, lantern, thrift } = s.mode === Mode.Moon ? { ...this.persona, ...this.persona.moon } : this.persona;
    const [w, h] = [t.x1 - t.x0 + 1, t.y1 - t.y0 + 1];
    const fills = fillsCraters(s, s.players[slot]!);
    // Running totals over the territory: cells to fill, cells no wall can go on, and what is still to be won.
    const across = Array.from({ length: 2 }, () => new Int32Array((w + 1) * h));
    const down = Array.from({ length: 2 }, () => new Int32Array(w * (h + 1)));
    const worth = new Float64Array((w + 1) * (h + 1));
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = at(t.x0 + x, t.y0 + y);
        const wall = s.cells[i] === Cell.Wall;
        const open = !wall && (s.cells[i] === Cell.Mud || (fills && s.cells[i] === Cell.Crater)) && (s.mode === Mode.Moon || s.water[i] === 0) ? 1 : 0;
        const stuck = !wall && open === 0 ? 1 : 0;
        for (const [k, v] of [open, stuck].entries()) {
          across[k]![y * (w + 1) + x + 1] = across[k]![y * (w + 1) + x]! + v;
          down[k]![(y + 1) * w + x] = down[k]![y * w + x]! + v;
        }
        const gain = wall || tide[i] === 0 ? 0 : s.mode !== Mode.Moon && s.water[i] === 1 ? 0 : s.cells[i] === Cell.Lantern ? ground + lantern : ground;
        worth[(y + 1) * (w + 1) + x + 1] = worth[y * (w + 1) + x + 1]! + worth[(y + 1) * (w + 1) + x]! - worth[y * (w + 1) + x]! + gain;
      }
    }
    const pumped = Math.min(s.left, Math.max(0, ...s.pumps.filter((p) => p.owner === slot).map((p) => p.left)));
    const left = s.phase === Phase.Build || s.mode === Mode.Moon ? s.left : Math.max(30, s.left - risesAt(s.mode) + 30, pumped);
    // A piece could close three cells, but few fit so well; a wall begun and not closed is worth nothing.
    const budget = (left / HANDS[s.level]!.place) * 1.5;
    let best = 0;
    let chosen: [number, number, number, number] | null = null;
    for (let y0 = 0; y0 < h - 2; y0++) {
      for (let y1 = y0 + 2; y1 < h; y1++) {
        for (let x0 = 0; x0 < w - 2; x0++) {
          for (let x1 = x0 + 2; x1 < w; x1++) {
            const side = (k: number): number =>
              across[k]![y0 * (w + 1) + x1 + 1]! - across[k]![y0 * (w + 1) + x0]! + across[k]![y1 * (w + 1) + x1 + 1]! - across[k]![y1 * (w + 1) + x0]!
              + down[k]![y1 * w + x0]! - down[k]![(y0 + 1) * w + x0]! + down[k]![y1 * w + x1]! - down[k]![(y0 + 1) * w + x1]!;
            const gain = worth[y1 * (w + 1) + x1]! - worth[(y0 + 1) * (w + 1) + x1]! - worth[y1 * (w + 1) + x0 + 1]! + worth[(y0 + 1) * (w + 1) + x0 + 1]!;
            if (gain <= best) continue; // no cost can make it better
            const open = side(0);
            if (open === 0 || open > budget || side(1) > 0) continue;
            const value = gain - open * thrift;
            if (value > best) [best, chosen] = [value, [x0, y0, x1, y1]];
          }
        }
      }
    }
    if (chosen === null) return null;
    const [x0, y0, x1, y1] = chosen;
    const cells: number[] = [];
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        const i = at(t.x0 + x, t.y0 + y);
        if ((x === x0 || x === x1 || y === y0 || y === y1) && s.cells[i] !== Cell.Wall) cells.push(i);
      }
    }
    return cells;
  }

  private fortification(s: TideState, slot: number, tide: Uint8Array): number[] {
    const t = territories(s.players.length)[slot]!;
    const mine = (i: number): boolean => ownerAt(s.players.length, i % W, Math.floor(i / W)) === slot;
    const free = (i: number): boolean => s.cells[i] === Cell.Mud && s.water[i] === 0 && mine(i);
    for (const kind of this.persona.fortify) {
      const cells: number[] = [];
      if (kind === 'rings') {
        for (const [lx, ly] of t.lanterns) {
          for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
            if (Math.max(Math.abs(dx), Math.abs(dy)) === 2 && free(at(lx + dx, ly + dy))) cells.push(at(lx + dx, ly + dy));
          }
        }
      } else {
        // A second wall inside would cost ground that scores; outside it costs nothing.
        for (let i = 0; i < W * H; i++) if (free(i) && tide[i] === 1 && SIDES.some((d) => s.cells[i + d] === Cell.Wall && this.dam(s, tide, i + d))) cells.push(i);
      }
      if (cells.length > 0) return cells;
    }
    return [];
  }

  /** A wall with dry ground on one side and the tide on the other. */
  private dam(s: TideState, tide: Uint8Array, i: number): boolean {
    let [dry, wet] = [false, false];
    for (const d of SIDES) {
      const j = i + d;
      if (s.cells[j] === Cell.Wall) continue;
      if (s.cells[j] === Cell.Sea || tide[j] === 1) wet = true;
      else dry = true;
    }
    return dry && wet;
  }

  /** Where the piece in hand covers the most of what is wanted and spoils the least else. */
  private fit(s: TideState, slot: number, piece: number, turned: number, wanted: ReadonlySet<number>, tide: Uint8Array, slip: number): Placement | null {
    let best: Placement | null = null;
    let bestScore = -Infinity;
    const stone = isStone(s, piece);
    // Only stone can close a gap under water: while there is one, it is not spent where timber would do.
    const wet = s.mode === Mode.Moon && [...wanted].some((i) => s.water[i] === 1);
    for (let turns = 0; turns < 4; turns++) {
      const turn = (turned + turns) & 3;
      const offsets = pieceCells(piece, turn, 0, 0);
      const tried = new Set<number>();
      for (const i of wanted) {
        for (const [dx, dy] of offsets) {
          const [x, y] = [(i % W) - dx, Math.floor(i / W) - dy];
          if (x < 0 || y < 0 || x >= W || y >= H || tried.has(at(x, y))) continue;
          tried.add(at(x, y));
          const cells = pieceCells(piece, turn, x, y);
          if (!canPlace(s, slot, cells, stone)) continue;
          let score = -turns * 0.1 + this.random() * 0.05;
          for (const [cx, cy] of cells) {
            const c = at(cx, cy);
            if (wanted.has(c)) score += 10 + (!wet ? 0 : s.water[c] === 1 ? RIGHT_STUFF : stone ? -RIGHT_STUFF : 0);
            else score -= tide[c] === 0 ? 4 : 1.5; // a block on dry ground is a point lost
          }
          if (slip > 0 && this.random() < slip) score -= 8;
          if (score > bestScore) [best, bestScore] = [{ x, y, turns, score }, score];
        }
      }
    }
    return best;
  }

  private discard(s: TideState, slot: number, piece: number, turned: number, tide: Uint8Array): Placement | null {
    const t = territories(s.players.length)[slot]!;
    let best: Placement | null = null;
    let bestScore = -Infinity;
    for (let turns = 0; turns < 4; turns++) {
      for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) {
        const cells = pieceCells(piece, (turned + turns) & 3, x, y);
        if (!canPlace(s, slot, cells, isStone(s, piece))) continue;
        let score = 0;
        for (const [cx, cy] of cells) {
          if (tide[at(cx, cy)] === 0) score -= 5;
          score += SIDES.filter((d) => s.cells[at(cx, cy) + d] === Cell.Wall).length;
        }
        if (score > bestScore) [best, bestScore] = [{ x, y, turns, score }, score];
      }
    }
    return best;
  }

  /** A dry cell for a mortar, near the enemy but with no wall at its back to lose with it. */
  private mortarSpot(s: TideState, slot: number, tide: Uint8Array): number | null {
    const t = territories(s.players.length)[slot]!;
    const front = t.x0 < W / 2 ? 1 : -1;
    let best: number | null = null;
    let bestScore = -Infinity;
    for (let y = t.y0 + 1; y < t.y1; y++) for (let x = t.x0 + 1; x < t.x1; x++) {
      const i = at(x, y);
      if (tide[i] === 1 || !canPlace(s, slot, [[x, y]])) continue;
      const score = x * front * 0.2 - SIDES.filter((d) => s.cells[i + d] !== Cell.Mud).length * 2 + this.random();
      if (score > bestScore) [best, bestScore] = [i, score];
    }
    return best;
  }

  private anyWall(s: TideState, slot: number): number | null {
    const walls: number[] = [];
    for (let i = 0; i < W * H; i++) if (s.cells[i] === Cell.Wall && ownerAt(s.players.length, i % W, Math.floor(i / W)) !== slot) walls.push(i);
    return walls[Math.floor(this.random() * walls.length)] ?? null;
  }

  private enemy(s: TideState, slot: number): number {
    const others = s.players.map((_, i) => i).filter((i) => i !== slot);
    const by = (score: (i: number) => number): number => others.reduce((a, b) => (score(b) > score(a) ? b : a));
    switch ((s.mode === Mode.Moon ? this.persona.moon?.hunts : undefined) ?? this.persona.hunts) {
      case 'leader': return by((i) => s.players[i]!.score);
      case 'weakest': return by((i) => -s.players[i]!.score);
      case 'nearest': return by((i) => (i === (slot ^ 1) ? 1 : 0));
    }
  }

  private target(s: TideState, slot: number): number | null {
    if (this.prize?.round !== s.round) {
      const tide = fullTide(s);
      this.prize = { round: s.round, dry: Uint8Array.from(tide, (wet, i) => (wet === 0 && s.cells[i] !== Cell.Sea && s.cells[i] !== Cell.Wall ? 1 : 0)), walls: Uint8Array.from(s.cells, (c) => (c === Cell.Wall ? 1 : 0)) };
    }
    const { dry, walls } = this.prize;
    const enemy = this.enemy(s, slot);
    // Shells on their way have as good as landed.
    const cells = s.cells.slice();
    for (const b of s.shells) if (cells[at(b.tx, b.ty)] === Cell.Wall) cells[at(b.tx, b.ty)] = Cell.Mud;
    const mortars = s.mortars.filter((m) => m.owner === enemy && m.reload < 20 && !s.shells.some((b) => b.tx === m.x && b.ty === m.y));
    const aim = (s.mode === Mode.Moon ? this.persona.moon?.aim : undefined) ?? this.persona.aim;
    const silence = aim === 'mortars' || (aim === 'weigh' && mortars.length > s.mortars.filter((m) => m.owner === slot && m.reload < 20).length);
    if (silence && mortars.length > 0 && !(s.mode === Mode.Moon && aim === 'mortars' && s.left < OPEN_FROM)) {
      const m = mortars[Math.floor(this.random() * mortars.length)]!;
      return at(m.x, m.y);
    }
    const way = breach({ ...s, cells }, enemy, dry);
    if (way !== null) return way;
    // Everything will flood already: open it somewhere else too, far from the holes, so one piece cannot mend both.
    const holes: number[] = [];
    const whole: number[] = [];
    for (let i = W; i < W * (H - 1); i++) {
      if (walls[i] !== 1 || ownerAt(s.players.length, i % W, Math.floor(i / W)) !== enemy) continue;
      if (cells[i] !== Cell.Wall) holes.push(i);
      else if (SIDES.some((d) => dry[i + d] === 1) && SIDES.some((d) => dry[i + d] === 0 && walls[i + d] === 0)) whole.push(i);
    }
    let best: number | null = null;
    let bestScore = -Infinity;
    for (const i of whole) {
      const near = Math.min(12, ...holes.map((j) => Math.abs((i % W) - (j % W)) + Math.abs(Math.floor(i / W) - Math.floor(j / W))));
      const score = near + this.random() * 2;
      if (score > bestScore) [best, bestScore] = [i, score];
    }
    return best ?? this.anyWall(s, slot);
  }
}

/** The board with every wall gone that is about to be: under a shell on its way, or on fire. */
function struck(s: TideState): Uint8Array {
  const cells = s.cells.slice();
  const strike = (x: number, y: number): void => void (cells[at(x, y)] === Cell.Wall && (cells[at(x, y)] = Cell.Mud));
  for (const b of s.shells) {
    // Targets are inside a territory, so every neighbour is on the board.
    const r = b.kind === Special.Heavy || b.kind === Special.Pot ? 1 : 0;
    for (let dy = -r; dy <= r; dy++) for (let dx = -r; dx <= r; dx++) {
      const [x, y] = [b.tx + dx, b.ty + dy];
      if (b.kind !== Special.Pot || (Math.abs(dx) + Math.abs(dy) < 2 && s.stone[at(x, y)] === 0)) strike(x, y);
    }
  }
  for (const f of s.fires) strike(f.x, f.y);
  return cells;
}

/** The share of a territory that is wall. */
function walled(s: TideState, slot: number): number {
  const t = territories(s.players.length)[slot]!;
  let walls = 0;
  for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) if (s.cells[at(x, y)] === Cell.Wall) walls++;
  return walls / ((t.x1 - t.x0 + 1) * (t.y1 - t.y0 + 1));
}

/**
 * The next wall on the cheapest way from the tide into the enemy's richest dry ground, by ground won per
 * wall broken. Null when none of `dry` would still be dry.
 */
function breach(s: TideState, enemy: number, dry: Uint8Array): number | null {
  const tide = fullTide(s);
  const cost = new Int32Array(W * H).fill(1 << 20);
  const from = new Int32Array(W * H).fill(-1);
  let ring: number[] = [];
  for (let i = 0; i < W * H; i++) {
    if (s.cells[i] !== Cell.Sea && (s.cells[i] === Cell.Wall || tide[i] === 0)) continue;
    cost[i] = 0;
    ring.push(i);
  }
  // Rings of equal cost: open ground is free to cross, a wall costs one shell.
  const pools: { cost: number; value: number; entry: number }[] = [];
  for (let c = 0; ring.length > 0; c++) {
    const later: number[] = [];
    for (let k = 0; k < ring.length; k++) {
      const i = ring[k]!;
      if (cost[i]! < c) continue;
      const x = i % W;
      for (const d of SIDES) {
        const j = i + d;
        if (j < 0 || j >= W * H || (d === 1 && x === W - 1) || (d === -1 && x === 0)) continue;
        const next = s.cells[j] === Cell.Wall ? c + 1 : c;
        if (next >= cost[j]! || s.cells[j] === Cell.Sea) continue;
        [cost[j], from[j]] = [next, i];
        (next === c ? ring : later).push(j);
      }
    }
    ring = later;
  }
  const seen = new Uint8Array(W * H);
  for (let i = 0; i < W * H; i++) {
    if (seen[i] === 1 || tide[i] === 1 || dry[i] === 0 || s.cells[i] === Cell.Wall || s.cells[i] === Cell.Sea || ownerAt(s.players.length, i % W, Math.floor(i / W)) !== enemy) continue;
    const pool = [i];
    seen[i] = 1;
    let [value, entry] = [0, i];
    for (let k = 0; k < pool.length; k++) {
      const a = pool[k]!;
      value += s.cells[a] === Cell.Lantern ? 25 : 1;
      if (cost[a]! < cost[entry]!) entry = a;
      for (const d of SIDES) {
        const b = a + d;
        if (seen[b] === 1 || s.cells[b] === Cell.Wall || s.cells[b] === Cell.Sea || tide[b] === 1) continue;
        seen[b] = 1;
        pool.push(b);
      }
    }
    pools.push({ cost: cost[entry]!, value, entry });
  }
  const goal = pools.sort((a, b) => b.value / b.cost - a.value / a.cost)[0];
  if (goal === undefined) return null;
  for (let i = goal.entry; i !== -1; i = from[i]!) if (s.cells[i] === Cell.Wall) return i;
  return null;
}
