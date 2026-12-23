import { isNewMatch } from './cues.ts';
import type { View } from '../view.ts';

/**
 * The board's drawing. Everything here is looks: smoke, wave fronts and shake are worked out from
 * the differences between two views and never go back to the game.
 */

type Game = NonNullable<View['game']>;
type Ctx = CanvasRenderingContext2D;
export interface Cursor { x: number; y: number }

export const W = 44;
export const H = 28;
const C = 25;
const BW = W * C;
const BH = H * C;
const LIFT = 8;
export const COLOURS = ['#f08a5d', '#5cc8d7', '#c6d65b', '#c99bf0'];
const STONE = [
  { top: '#d98a68', light: '#f7b794', side: '#6f3b2b' },
  { top: '#63b3bf', light: '#a5e4ea', side: '#245660' },
  { top: '#a9b45a', light: '#dbe690', side: '#535b26' },
  { top: '#ab88c9', light: '#dcc2f3', side: '#533c69' },
];
export const PHASES = ['Low water', 'Build', 'Barrage', 'The tide', 'Slack water', 'Final score'];
// The same shapes as sim.ts's PIECES: this page draws the ghost at once, and the sim decides.
const PIECES = [
  [[0, 0]], [[0, 0], [1, 0]], [[-1, 0], [0, 0], [1, 0]], [[0, 0], [1, 0], [0, 1]], [[-1, 0], [0, 0], [1, 0], [2, 0]],
  [[-1, 0], [0, 0], [1, 0], [1, 1]], [[-1, 0], [0, 0], [1, 0], [-1, 1]], [[-1, 0], [0, 0], [1, 0], [0, 1]],
  [[-1, 0], [0, 0], [0, 1], [1, 1]], [[-1, 1], [-1, 0], [0, 0], [1, 0], [1, 1]], [[-1, 0], [0, 0], [1, 0], [1, 1], [1, 2]],
];
const SIDES = [[1, 0], [-1, 0], [0, 1], [0, -1]] as const;
const TAU = Math.PI * 2;
const calm = matchMedia('(prefers-reduced-motion: reduce)');

/** A fixed pseudo-random fraction for a place, so textures hold still. */
function hash(x: number, y: number, k = 0): number {
  let h = Math.imul(x + 101, 374761393) ^ Math.imul(y + 57, 668265263) ^ Math.imul(k + 13, 1274126177);
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 2 ** 32;
}

/** Smooth noise over hash. */
function noise(x: number, y: number, k: number): number {
  const [ix, iy] = [Math.floor(x), Math.floor(y)];
  const ease = (f: number): number => f * f * (3 - 2 * f);
  const [fx, fy] = [ease(x - ix), ease(y - iy)];
  const mix = (a: number, b: number, f: number): number => a + (b - a) * f;
  return mix(mix(hash(ix, iy, k), hash(ix + 1, iy, k), fx), mix(hash(ix, iy + 1, k), hash(ix + 1, iy + 1, k), fx), fy);
}

function layer(w: number, h: number, scale: number, paint: (g: Ctx) => void): HTMLCanvasElement {
  const c = document.createElement('canvas');
  c.width = w * scale;
  c.height = h * scale;
  const g = c.getContext('2d')!;
  g.scale(scale, scale);
  paint(g);
  return c;
}

function glow(colour: string): HTMLCanvasElement {
  return layer(128, 128, 1, (g) => {
    const r = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    r.addColorStop(0, `rgba(${colour},1)`);
    r.addColorStop(0.25, `rgba(${colour},.45)`);
    r.addColorStop(1, `rgba(${colour},0)`);
    g.fillStyle = r;
    g.fillRect(0, 0, 128, 128);
  });
}
const WARM = glow('255,186,92');
const FLASH = glow('255,226,160');
const SMOKE = glow('150,142,130');

const inside = (x: number, y: number): boolean => x >= 0 && y >= 0 && x < W && y < H;
const cellOf = (game: Game, x: number, y: number): string => (inside(x, y) ? game.cells[y * W + x]! : '0');

export function owner(seats: number, x: number, y: number): number {
  const right = x >= 24 ? 1 : 0;
  return seats === 2 ? right : right + (y >= 16 ? 2 : 0);
}

function banks(seats: number): [number, number, number, number][] {
  const xs = [2, 24];
  return seats === 2 ? xs.map((x) => [x * C, 2 * C, 18 * C, 24 * C]) : [2, 16].flatMap((y) => xs.map((x): [number, number, number, number] => [x * C, y * C, 18 * C, 10 * C]));
}

/** A bank's outline, worn by the sea: `out` px outside its cells, wandering by `wander`. */
function shore(g: Ctx, [x, y, w, h]: [number, number, number, number], out: number, wander: number, phase = 0): void {
  const step = 12;
  g.beginPath();
  const edge = (px: number, py: number, nx: number, ny: number): void => {
    const d = out + (noise(px / 31, py / 31, 5) - 0.5) * wander + Math.sin(phase + (px + py) / 40) * (phase === 0 ? 0 : 2);
    g.lineTo(px + nx * d, py + ny * d);
  };
  for (let i = 0; i <= w; i += step) edge(x + i, y, 0, -1);
  for (let i = 0; i <= h; i += step) edge(x + w, y + i, 1, 0);
  for (let i = w; i >= 0; i -= step) edge(x + i, y + h, 0, 1);
  for (let i = h; i >= 0; i -= step) edge(x, y + i, -1, 0);
  g.closePath();
}

function paintGround(g: Ctx, seats: number): void {
  const sea = g.createLinearGradient(0, 0, BW, BH);
  sea.addColorStop(0, '#0e3a48');
  sea.addColorStop(0.5, '#124a56');
  sea.addColorStop(1, '#0a2c3b');
  g.fillStyle = sea;
  g.fillRect(0, 0, BW, BH);
  for (let y = 0; y < BH; y += 10) {
    for (let x = 0; x < BW; x += 10) {
      g.fillStyle = `rgba(120,205,205,${noise(x / 90, y / 60, 1) * 0.12})`;
      g.fillRect(x, y, 10, 10);
    }
  }
  g.lineJoin = 'round';
  for (const b of banks(seats)) {
    for (const [out, colour] of [[26, 'rgba(70,160,160,.16)'], [18, 'rgba(95,180,170,.2)'], [11, 'rgba(150,200,175,.3)']] as const) {
      shore(g, b, out, 12);
      g.fillStyle = colour;
      g.fill();
    }
    shore(g, b, 5, 8);
    g.fillStyle = '#4a4031';
    g.fill();
    g.save();
    g.clip();
    const [x0, y0, w, h] = b;
    for (let y = y0 - 10; y < y0 + h + 10; y += 5) {
      for (let x = x0 - 10; x < x0 + w + 10; x += 5) {
        const n = noise(x / 70, y / 70, 2) * 0.65 + noise(x / 17, y / 17, 3) * 0.35;
        const v = n + (hash(x, y) - 0.5) * 0.1;
        g.fillStyle = `rgb(${72 + v * 50},${62 + v * 42},${47 + v * 31})`;
        g.fillRect(x, y, 5, 5);
      }
    }
    // Ripple marks the last tide left, pools, and scattered stones and weed.
    g.lineWidth = 1.2;
    for (let y = y0; y < y0 + h; y += 9) {
      for (let x = x0; x < x0 + w; x += 34) {
        if (noise(x / 80, y / 50, 8) < 0.48) continue;
        const [px, py] = [x + hash(x, y, 1) * 18, y + hash(x, y, 2) * 5];
        g.strokeStyle = 'rgba(28,22,15,.3)';
        g.beginPath();
        g.moveTo(px, py);
        g.quadraticCurveTo(px + 11, py - 5, px + 23, py);
        g.stroke();
        g.strokeStyle = 'rgba(225,200,150,.13)';
        g.beginPath();
        g.moveTo(px, py + 1.5);
        g.quadraticCurveTo(px + 11, py - 3.5, px + 23, py + 1.5);
        g.stroke();
      }
    }
    for (let i = 0; i < (w * h) / 2300; i++) {
      const [px, py, kind] = [x0 + hash(i, x0, 20) * w, y0 + hash(i, y0 + x0, 21) * h, hash(i, x0 + y0, 22)];
      if (kind < 0.1) {
        g.fillStyle = 'rgba(70,125,125,.5)';
        g.beginPath();
        g.ellipse(px, py, 9 + kind * 90, 4 + kind * 30, 0.2, 0, TAU);
        g.fill();
        g.strokeStyle = 'rgba(190,225,210,.22)';
        g.stroke();
      } else if (kind < 0.35) {
        g.strokeStyle = 'rgba(92,112,62,.75)';
        for (let k = -2; k <= 2; k++) {
          g.beginPath();
          g.moveTo(px + k, py);
          g.quadraticCurveTo(px + k * 2, py - 5, px + k * 3.2, py - 7 - hash(i, k + 5));
          g.stroke();
        }
      } else {
        g.fillStyle = kind < 0.7 ? 'rgba(30,25,20,.45)' : 'rgba(205,190,160,.35)';
        g.beginPath();
        g.ellipse(px, py, 1 + kind * 1.8, 1 + kind, kind * 6, 0, TAU);
        g.fill();
      }
    }
    g.restore();
  }
}

interface Spark { x: number; y: number; z: number; vx: number; vy: number; vz: number; born: number; life: number; size: number; kind: 'smoke' | 'chip' | 'drop' | 'ember'; colour: string }

export class Renderer {
  private readonly canvas: HTMLCanvasElement;
  private readonly g: Ctx;
  private ground: { seats: number; image: HTMLCanvasElement } | undefined;
  private readonly vignette = layer(BW / 4, BH / 4, 1, (g) => {
    const [w, h] = [BW / 4, BH / 4];
    const r = g.createRadialGradient(w / 2, h / 2, h * 0.45, w / 2, h / 2, w * 0.66);
    r.addColorStop(0, 'rgba(4,10,22,0)');
    r.addColorStop(1, 'rgba(4,10,22,.62)');
    g.fillStyle = r;
    g.fillRect(0, 0, w, h);
  });
  private last: Game | undefined;
  private lastAt = 0;
  private sparks: Spark[] = [];
  private scorches: { x: number; y: number }[] = [];
  private readonly builtAt = new Float64Array(W * H);
  private readonly wetAt = new Float64Array(W * H);
  private readonly aim = new Map<string, number>();
  private readonly firedAt = new Map<string, number>();
  private shake = 0;
  private phaseAt = -1e9;
  private frameAt = 0;

  constructor(canvas: HTMLCanvasElement) {
    this.canvas = canvas;
    this.g = canvas.getContext('2d')!;
  }

  /** Compares a new view with the last and starts what changed. */
  update(game: Game, now: number): void {
    const last = this.last;
    this.last = game;
    this.lastAt = now;
    if (last === undefined || last.players.length !== game.players.length) {
      this.phaseAt = now;
      return;
    }
    const fresh = isNewMatch(last, game);
    if (last.phase !== game.phase || fresh) {
      this.phaseAt = now;
      if (game.phase === 0 || game.phase === 1) this.scorches = [];
    }
    if (fresh) return; // the new board was not built just now
    for (let i = 0; i < W * H; i++) {
      const [x, y] = [(i % W) + 0.5, Math.floor(i / W) + 0.5];
      if (game.cells[i] === '2' && last.cells[i] !== '2') {
        this.builtAt[i] = now;
        for (let k = 0; k < 4; k++) this.puff(x * C, y * C + 8, now, 7, 350, 25);
      }
      if (game.water[i] === '1' && last.water[i] !== '1') this.wetAt[i] = now;
    }
    for (const s of game.shells) {
      if (last.shells.some((o) => o.fx === s.fx && o.fy === s.fy && o.tx === s.tx && o.ty === s.ty)) continue;
      const key = `${s.fx},${s.fy}`;
      const angle = Math.atan2(s.ty - s.fy, s.tx - s.fx);
      this.aim.set(key, angle);
      this.firedAt.set(key, now);
      for (let k = 0; k < 7; k++) this.puff((s.fx + 0.5) * C + Math.cos(angle) * 14, (s.fy + 0.5) * C + Math.sin(angle) * 10 - 9, now, 9, 650, 45);
    }
    for (const b of game.blasts) {
      if (last.blasts.some((o) => o.x === b.x && o.y === b.y && o.left >= b.left)) continue;
      this.burst(b.x, b.y, game, now);
    }
    if (this.sparks.length > 900) this.sparks.splice(0, this.sparks.length - 900);
  }

  private puff(x: number, y: number, now: number, size: number, life: number, speed: number): void {
    const a = Math.random() * TAU;
    const v = Math.random() * speed;
    this.sparks.push({ x, y, z: 0, vx: Math.cos(a) * v, vy: Math.sin(a) * v * 0.6, vz: 12, born: now, life: life * (0.6 + Math.random() * 0.8), size, kind: 'smoke', colour: '' });
  }

  private burst(cx: number, cy: number, game: Game, now: number): void {
    const [x, y] = [(cx + 0.5) * C, (cy + 0.5) * C];
    const wet = game.water[cy * W + cx] === '1';
    if (!calm.matches) this.shake = Math.min(7, this.shake + 4);
    if (!wet && this.scorches.length < 200) this.scorches.push({ x, y });
    for (let k = 0; k < 12; k++) this.puff(x, y - 4, now, 15, 900, 70);
    for (let k = 0; k < 26; k++) {
      const a = Math.random() * TAU;
      const v = 40 + Math.random() * 130;
      const kind = wet ? 'drop' : k % 3 === 0 ? 'ember' : 'chip';
      const colour = kind === 'drop' ? '#b9ecec' : kind === 'ember' ? '#ffb65c' : STONE[owner(game.players.length, cx, cy)]![k % 2 === 0 ? 'top' : 'side'];
      this.sparks.push({ x, y, z: 4, vx: Math.cos(a) * v, vy: Math.sin(a) * v * 0.65, vz: 90 + Math.random() * 170, born: now, life: 500 + Math.random() * 500, size: 2 + Math.random() * 3.5, kind, colour });
    }
  }

  draw(slot: number, cursor: Cursor, now: number): void {
    const { g, canvas } = this;
    const game = this.last;
    const scale = Math.min(2, devicePixelRatio || 1) * Math.max(0.5, canvas.clientWidth / BW);
    const [pw, ph] = [Math.round(BW * scale), Math.round(BH * scale)];
    if (canvas.width !== pw || canvas.height !== ph) [canvas.width, canvas.height] = [pw, ph];
    const dt = Math.min(0.05, (now - this.frameAt) / 1000);
    this.frameAt = now;
    this.shake *= Math.exp(-dt * 9);
    g.setTransform(pw / BW, 0, 0, ph / BH, 0, 0);
    const seats = game?.players.length ?? 2;
    if (this.ground?.seats !== seats) this.ground = { seats, image: layer(BW, BH, 2, (l) => paintGround(l, seats)) };
    if (this.shake > 0.2) g.translate((Math.random() - 0.5) * this.shake, (Math.random() - 0.5) * this.shake);
    g.drawImage(this.ground.image, 0, 0, BW, BH);
    this.sea(seats, now);
    if (game === undefined) return;
    this.land(game, now);
    this.tide(game, now);
    this.standing(game, slot, cursor, now);
    this.lights(game, now);
    this.air(game, now, dt);
    this.others(game, slot);
    g.drawImage(this.vignette, 0, 0, BW, BH);
    this.ghost(game, slot, cursor, now);
    this.banner(game, now);
  }

  private sea(seats: number, now: number): void {
    const { g } = this;
    g.lineCap = 'round';
    for (let i = 0; i < 150; i++) {
      const y = hash(i, 1, 30) * BH;
      const x = ((hash(i, 2, 30) * BW + now * (0.004 + hash(i, 3, 30) * 0.006)) % (BW + 60)) - 30;
      const [cx, cy] = [Math.floor(x / C), Math.floor(y / C)];
      if (banks(seats).some(([bx, by, w, h]) => x > bx - 34 && x < bx + w + 8 && y > by - 10 && y < by + h + 10)) continue;
      const a = 0.5 + 0.5 * Math.sin(now / 900 + i * 2.4);
      g.strokeStyle = `rgba(190,235,230,${a * 0.26})`;
      g.lineWidth = 1.4;
      const w = 9 + hash(cx, cy, i) * 3 + hash(i, 4, 30) * 12;
      g.beginPath();
      g.moveTo(x, y);
      g.quadraticCurveTo(x + w / 2, y - 4, x + w, y);
      g.stroke();
    }
    banks(seats).forEach((b, i) => {
      for (const [out, a] of [[9, 0.42], [16, 0.17]] as const) {
        shore(g, b, out + Math.sin(now / 1300 + i) * 2.5, 9, now / 700 + i);
        g.strokeStyle = `rgba(226,246,236,${a})`;
        g.lineWidth = out === 9 ? 2.4 : 1.5;
        g.stroke();
      }
    });
  }

  private land(game: Game, now: number): void {
    const { g } = this;
    for (const s of this.scorches) {
      g.globalAlpha = 0.55;
      g.fillStyle = '#17110d';
      g.beginPath();
      for (let k = 0; k < 9; k++) {
        const r = 9 + hash(s.x, s.y, k) * 9;
        g.lineTo(s.x + Math.cos((k / 9) * TAU) * r, s.y + Math.sin((k / 9) * TAU) * r * 0.8);
      }
      g.fill();
    }
    g.globalAlpha = 1;
    const shimmer = 0.24 + 0.03 * Math.sin(now / 700);
    g.fillStyle = `rgba(236,178,88,${shimmer})`;
    for (let i = 0; i < W * H; i++) if (game.cells[i] !== '0' && game.tide[i] === '0') g.fillRect((i % W) * C, Math.floor(i / W) * C, C, C);
  }

  private tide(game: Game, now: number): void {
    const { g } = this;
    if (!game.water.includes('1')) return;
    const wet = (x: number, y: number): boolean => cellOf(game, x, y) === '0' || game.water[y * W + x] === '1';
    for (let i = 0; i < W * H; i++) {
      if (game.water[i] !== '1') continue;
      const [cx, cy] = [i % W, Math.floor(i / W)];
      const [x, y] = [cx * C, cy * C];
      const age = Math.min(1, (now - this.wetAt[i]!) / 350);
      const swell = Math.sin(now / 520 + cx * 0.7 + cy * 0.45);
      g.fillStyle = `rgba(${24 + swell * 5},${106 + swell * 9},${120 + swell * 9},${age * 0.8})`;
      // The bank is drawn a little past its cells, so water at its edge reaches past them too.
      const spill = (dx: number, dy: number): number => (cellOf(game, cx + dx, cy + dy) === '0' ? 9 : 0);
      const [left, up] = [spill(-1, 0), spill(0, -1)];
      g.fillRect(x - left, y - up, C + left + (spill(1, 0) || 0.4), C + up + (spill(0, 1) || 0.4));
      if (hash(cx, cy, 40) > 0.62) {
        g.strokeStyle = `rgba(200,240,235,${age * (0.12 + 0.12 * swell)})`;
        g.lineWidth = 1.4;
        const sx = x + ((now / 90 + hash(cx, cy, 41) * C) % C) * 0.5;
        g.beginPath();
        g.moveTo(sx, y + 13);
        g.quadraticCurveTo(sx + 6, y + 9, sx + 12, y + 13);
        g.stroke();
      }
      const front = 1 - Math.min(1, (now - this.wetAt[i]!) / 1100);
      if (front > 0) {
        g.fillStyle = `rgba(232,250,244,${front * 0.55})`;
        for (let k = 0; k < 7; k++) {
          g.beginPath();
          g.ellipse(x + hash(cx, cy, 50 + k) * C + swell * 2, y + hash(cx, cy, 60 + k) * C, 1.2 + hash(cx, cy, 70 + k) * 3.6 * front, 1 + hash(cx, cy, 80 + k) * 1.6 * front, 0, 0, TAU);
          g.fill();
        }
      }
      g.strokeStyle = 'rgba(230,248,242,.6)';
      g.lineWidth = 2.2;
      for (const [dx, dy] of SIDES) {
        if (wet(cx + dx, cy + dy)) continue;
        const [ex, ey] = [x + C / 2 + (dx * C) / 2 - dx * 2, y + C / 2 + (dy * C) / 2 - dy * 2];
        g.beginPath();
        g.moveTo(ex - (dy * C) / 2, ey - (dx * C) / 2);
        g.quadraticCurveTo(ex - dx * (3 + swell * 2), ey - dy * (3 + swell * 2), ex + (dy * C) / 2, ey + (dx * C) / 2);
        g.stroke();
      }
    }
  }

  /** Dikes, lanterns and mortars, back row first so each stands in front of the one behind. */
  private standing(game: Game, slot: number, cursor: Cursor, now: number): void {
    const { g } = this;
    const seats = game.players.length;
    g.fillStyle = 'rgba(6,8,12,.34)';
    for (let i = 0; i < W * H; i++) if (game.cells[i] === '2') g.fillRect((i % W) * C + 5, Math.floor(i / W) * C + 5, C, C);
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const kind = cellOf(game, x, y);
        if (kind === '2') {
          const drop = Math.max(0, 1 - (now - this.builtAt[y * W + x]!) / 150);
          this.dike(x, y, owner(seats, x, y), (dx, dy) => cellOf(game, x + dx, y + dy) === '2', drop * 12);
        } else if (kind === '3') this.lantern(x, y, this.isLit(game, x, y));
      }
      for (const m of game.mortars) if (m.y === y) this.mortar(m, game, slot, cursor, now);
    }
  }

  private isLit(game: Game, x: number, y: number): boolean {
    return (game.phase === 3 || game.phase === 4 ? game.water : game.tide)[y * W + x] === '0';
  }

  private dike(cx: number, cy: number, who: number, joined: (dx: number, dy: number) => boolean, drop: number): void {
    const { g } = this;
    const { top, light, side } = STONE[who]!;
    const [x, y] = [cx * C, cy * C - LIFT - drop];
    const r = 6;
    const [n, s, e, w] = [joined(0, -1), joined(0, 1), joined(1, 0), joined(-1, 0)];
    const corners = [n || w ? 0 : r, n || e ? 0 : r, s || e ? 0 : r, s || w ? 0 : r];
    g.fillStyle = side;
    g.beginPath();
    g.roundRect(x, y + LIFT, C, C, corners);
    g.fill();
    if (!s) {
      g.fillStyle = 'rgba(0,0,0,.28)';
      g.fillRect(x + 1, y + C + 3, C - 2, 1.2);
      g.fillRect(x + 6 + hash(cx, cy) * 12, y + C, 1.2, LIFT - 1);
    }
    g.fillStyle = top;
    g.beginPath();
    g.roundRect(x, y, C, C, corners);
    g.fill();
    // Two courses of stones, each a slightly different shade.
    const split = 7 + hash(cx, cy, 2) * 11;
    const split2 = 7 + hash(cx, cy, 3) * 11;
    for (const [sx, sy, sw, k] of [[0, 0, split, 4], [split, 0, C - split, 5], [0, 12.5, split2, 6], [split2, 12.5, C - split2, 7]] as const) {
      const v = hash(cx, cy, k) - 0.5;
      g.fillStyle = v > 0 ? `rgba(255,245,225,${v * 0.34})` : `rgba(20,12,16,${-v * 0.42})`;
      g.beginPath();
      g.roundRect(x + sx + 1, y + sy + 1, sw - 2, 10.5, 2.5);
      g.fill();
    }
    g.strokeStyle = 'rgba(20,14,14,.34)';
    g.lineWidth = 1.1;
    g.beginPath();
    g.moveTo(x, y + 12.5);
    g.lineTo(x + C, y + 12.5);
    g.moveTo(x + split, y + 1);
    g.lineTo(x + split, y + 12);
    g.moveTo(x + split2, y + 13);
    g.lineTo(x + split2, y + C - 1);
    g.stroke();
    g.fillStyle = light;
    if (!n) g.fillRect(x + (w ? 0 : 5), y, C - (w ? 0 : 5) - (e ? 0 : 5), 2);
    if (!w) g.fillRect(x, y + (n ? 0 : 5), 1.6, C - (n ? 0 : 5) - (s ? 0 : 5));
  }

  private lantern(cx: number, cy: number, lit: boolean): void {
    const { g } = this;
    const [x, y] = [cx * C + C / 2, cy * C + C / 2];
    g.fillStyle = 'rgba(0,0,0,.35)';
    g.beginPath();
    g.ellipse(x + 3, y + 9, 11, 5, 0, 0, TAU);
    g.fill();
    g.fillStyle = '#5a5349';
    g.beginPath();
    g.ellipse(x, y + 7, 9, 5, 0, 0, TAU);
    g.fill();
    g.fillStyle = '#80776a';
    g.beginPath();
    g.ellipse(x, y + 5, 9, 4.5, 0, 0, TAU);
    g.fill();
    g.fillStyle = '#221c18';
    g.fillRect(x - 2, y - 8, 4, 13);
    g.fillStyle = lit ? '#ffd27a' : '#33464b';
    g.beginPath();
    g.roundRect(x - 6, y - 23, 12, 15, 3);
    g.fill();
    if (lit) {
      g.fillStyle = '#fff6d6';
      g.beginPath();
      g.ellipse(x, y - 14, 2.4, 4.4, 0, 0, TAU);
      g.fill();
    }
    g.strokeStyle = '#1c1613';
    g.lineWidth = 1.7;
    g.stroke();
    g.beginPath();
    g.roundRect(x - 6, y - 23, 12, 15, 3);
    g.moveTo(x, y - 23);
    g.lineTo(x, y - 20);
    g.stroke();
    g.fillStyle = '#1c1613';
    g.beginPath();
    g.moveTo(x - 8, y - 22);
    g.lineTo(x, y - 30);
    g.lineTo(x + 8, y - 22);
    g.fill();
  }

  private mortar(m: Game['mortars'][number], game: Game, slot: number, cursor: Cursor, now: number): void {
    const { g } = this;
    const [x, y] = [(m.x + 0.5) * C, (m.y + 0.5) * C];
    const key = `${m.x},${m.y}`;
    const rest = owner(game.players.length, m.x, m.y) % 2 === 0 ? 0 : Math.PI;
    const angle = m.owner === slot && game.phase === 2 ? Math.atan2(cursor.y - m.y, cursor.x - m.x) : (this.aim.get(key) ?? rest);
    const since = now - (this.firedAt.get(key) ?? -1e9);
    const recoil = Math.max(0, 1 - since / 260) * 5;
    const submerged = game.water[m.y * W + m.x] === '1';
    g.globalAlpha = submerged ? 0.55 : 1;
    g.fillStyle = 'rgba(0,0,0,.4)';
    g.beginPath();
    g.ellipse(x + 3, y + 6, 12, 7, 0, 0, TAU);
    g.fill();
    g.fillStyle = '#4b3524';
    g.beginPath();
    g.ellipse(x, y + 3, 11.5, 8.5, 0, 0, TAU);
    g.fill();
    g.strokeStyle = COLOURS[m.owner]!;
    g.lineWidth = 2;
    g.stroke();
    // The barrel leans towards its target and up, so its far end is drawn higher.
    const [dx, dy] = [Math.cos(angle), Math.sin(angle) * 0.7];
    const [bx, by] = [x - dx * (3 + recoil), y - dy * (3 + recoil)];
    const [mx, my] = [x + dx * (10 - recoil), y + dy * (10 - recoil) - 9];
    g.lineCap = 'round';
    for (const [colour, width, off] of [['#15171a', 12, 0], ['#3b4147', 9, -0.6], ['#6d767c', 2.4, -3]] as const) {
      g.strokeStyle = colour;
      g.lineWidth = width;
      g.beginPath();
      g.moveTo(bx, by + off);
      g.lineTo(mx, my + off);
      g.stroke();
    }
    g.fillStyle = '#0b0c0e';
    g.beginPath();
    g.ellipse(mx + dx * 3, my + dy * 2, 3.4, 3, 0, 0, TAU);
    g.fill();
    g.globalAlpha = 1;
    if (m.owner === slot && m.reload > 0 && game.phase === 2) {
      g.strokeStyle = 'rgba(255,225,160,.9)';
      g.lineWidth = 2.4;
      g.beginPath();
      g.arc(x, y + 2, 14, -Math.PI / 2, -Math.PI / 2 + TAU * (1 - m.reload / 40));
      g.stroke();
    }
    if (since < 90) {
      g.globalCompositeOperation = 'lighter';
      g.drawImage(FLASH, mx - 30, my - 30, 60, 60);
      g.globalCompositeOperation = 'source-over';
    }
  }

  private lights(game: Game, now: number): void {
    const { g } = this;
    g.fillStyle = game.phase === 3 ? 'rgba(6,20,50,.3)' : 'rgba(10,18,44,.17)';
    g.fillRect(-10, -10, BW + 20, BH + 20);
    g.globalCompositeOperation = 'lighter';
    for (let i = 0; i < W * H; i++) {
      if (game.cells[i] !== '3') continue;
      const [cx, cy] = [i % W, Math.floor(i / W)];
      if (!this.isLit(game, cx, cy)) continue;
      const flicker = calm.matches ? 1 : 1 + 0.05 * Math.sin(now / 130 + i) + 0.04 * Math.sin(now / 57 + i * 3);
      for (const [r, a] of [[125, 0.42], [34, 0.8]] as const) {
        g.globalAlpha = a * flicker;
        g.drawImage(WARM, (cx + 0.5) * C - r, (cy + 0.5) * C - 14 - r, r * 2, r * 2);
      }
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = 'source-over';
  }

  private air(game: Game, now: number, dt: number): void {
    const { g } = this;
    this.sparks = this.sparks.filter((p) => now - p.born < p.life);
    for (const p of this.sparks) {
      const age = (now - p.born) / p.life;
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      if (p.kind === 'smoke') {
        p.z += p.vz * dt;
        p.vx *= 1 - dt * 2;
        p.vy *= 1 - dt * 2;
        const r = p.size * (1 + age * 1.8);
        g.globalAlpha = (1 - age) * 0.5;
        g.drawImage(SMOKE, p.x - r, p.y - p.z - r, r * 2, r * 2);
        continue;
      }
      p.vz -= 520 * dt;
      p.z = Math.max(0, p.z + p.vz * dt);
      if (p.z === 0) p.vx = p.vy = 0;
      g.globalAlpha = Math.min(1, (1 - age) * 2);
      g.fillStyle = p.colour;
      g.fillRect(p.x - p.size / 2, p.y - p.z - p.size / 2, p.size, p.size);
    }
    g.globalAlpha = 1;
    const ahead = Math.min(1, (now - this.lastAt) / 50);
    for (const s of game.shells) {
      const f = Math.min(1, (s.total - s.left + ahead) / s.total);
      const x = (s.fx + (s.tx - s.fx) * f + 0.5) * C;
      const y = (s.fy + (s.ty - s.fy) * f + 0.5) * C;
      const height = Math.sin(f * Math.PI);
      const z = height * 120 + 8 * (1 - f);
      g.fillStyle = `rgba(0,0,0,${0.45 - height * 0.25})`;
      g.beginPath();
      g.ellipse(x, y, 6 + height * 4, 4 + height * 2, 0, 0, TAU);
      g.fill();
      if (Math.random() < dt * 60) this.sparks.push({ x, y, z, vx: 0, vy: 0, vz: 5, born: now, life: 420, size: 5, kind: 'smoke', colour: '' });
      g.globalCompositeOperation = 'lighter';
      g.globalAlpha = 0.6;
      g.drawImage(WARM, x - 17, y - z - 17, 34, 34);
      g.globalCompositeOperation = 'source-over';
      g.globalAlpha = 1;
      const r = 5 + height * 3;
      g.fillStyle = '#1c1512';
      g.beginPath();
      g.arc(x, y - z, r + 1.5, 0, TAU);
      g.fill();
      g.fillStyle = COLOURS[s.owner]!;
      g.beginPath();
      g.arc(x, y - z, r, 0, TAU);
      g.fill();
      g.fillStyle = 'rgba(255,250,230,.85)';
      g.beginPath();
      g.arc(x - r * 0.3, y - z - r * 0.35, r * 0.34, 0, TAU);
      g.fill();
    }
    g.globalCompositeOperation = 'lighter';
    for (const b of game.blasts) {
      const f = Math.min(1, (8 - b.left + ahead) / 8);
      const [x, y] = [(b.x + 0.5) * C, (b.y + 0.5) * C];
      const r = 30 + f * 50;
      g.globalAlpha = (1 - f) ** 1.5;
      g.drawImage(FLASH, x - r, y - r, r * 2, r * 2);
      g.strokeStyle = 'rgba(255,214,140,.8)';
      g.lineWidth = 3 * (1 - f) + 0.5;
      g.beginPath();
      g.ellipse(x, y, r * 0.75, r * 0.52, 0, 0, TAU);
      g.stroke();
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = 'source-over';
  }

  private others(game: Game, slot: number): void {
    const { g } = this;
    game.players.forEach((p, i) => {
      if (i === slot || !p.human) return;
      this.brackets(p.x, p.y, COLOURS[i]!);
    });
    g.globalAlpha = 1;
  }

  private brackets(cx: number, cy: number, colour: string): void {
    const { g } = this;
    const [x, y] = [(cx + 0.5) * C, (cy + 0.5) * C];
    g.strokeStyle = colour;
    g.lineWidth = 2.2;
    g.beginPath();
    for (const [sx, sy] of [[-1, -1], [1, -1], [1, 1], [-1, 1]] as const) {
      g.moveTo(x + sx * 13, y + sy * 6);
      g.lineTo(x + sx * 13, y + sy * 13);
      g.lineTo(x + sx * 6, y + sy * 13);
    }
    g.stroke();
  }

  private ghost(game: Game, slot: number, cursor: Cursor, now: number): void {
    const { g } = this;
    const me = game.players[slot];
    if (me === undefined) return;
    if (game.phase === 1 || game.phase === 3) {
      const cells = PIECES[me.piece]!.map(([dx, dy]) => {
        let [a, b] = [dx!, dy!];
        for (let i = 0; i < me.turn; i++) [a, b] = [-b, a];
        return [cursor.x + a, cursor.y + b] as const;
      });
      const has = (x: number, y: number): boolean => cells.some(([a, b]) => a === x && b === y);
      const free = (x: number, y: number): boolean => cellOf(game, x, y) === '1' && game.water[y * W + x] === '0' && owner(game.players.length, x, y) === slot;
      const ok = cells.every(([a, b]) => free(a, b));
      g.globalAlpha = 0.78;
      for (const [x, y] of [...cells].sort((a, b) => a[1] - b[1])) this.dike(x, y, slot, (dx, dy) => has(x + dx, y + dy), 3 + Math.sin(now / 200));
      g.globalAlpha = 1;
      g.fillStyle = ok ? 'rgba(255,244,205,.16)' : 'rgba(225,45,40,.58)';
      for (const [x, y] of cells) g.fillRect(x * C, y * C - LIFT - 3, C, C + LIFT);
      return;
    }
    const [x, y] = [(cursor.x + 0.5) * C, (cursor.y + 0.5) * C];
    const ready = game.mortars.filter((m) => m.owner === slot && m.reload === 0).length;
    const armed = game.phase === 2 && ready > 0;
    g.strokeStyle = armed || game.phase !== 2 ? COLOURS[slot]! : 'rgba(170,170,165,.8)';
    g.lineWidth = 2.4;
    const spin = calm.matches ? 0 : now / 900;
    for (let k = 0; k < 4; k++) {
      g.beginPath();
      g.arc(x, y, 17, spin + (k * TAU) / 4 + 0.25, spin + ((k + 1) * TAU) / 4 - 0.25);
      g.stroke();
    }
    g.beginPath();
    for (const [dx, dy] of SIDES) {
      g.moveTo(x + dx * 5, y + dy * 5);
      g.lineTo(x + dx * 12, y + dy * 12);
    }
    g.stroke();
    if (game.phase !== 2) return;
    g.fillStyle = '#ffdc92';
    for (let k = 0; k < ready; k++) {
      g.beginPath();
      g.arc(x - (ready - 1) * 3.5 + k * 7, y + 27, 2.4, 0, TAU);
      g.fill();
    }
  }

  private banner(game: Game, now: number): void {
    const { g } = this;
    const age = (now - this.phaseAt) / 1500;
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    if (game.phase === 4) {
      game.players.forEach((p, i) => {
        const [x, y, w, h] = banks(game.players.length)[i]!;
        this.caption(`+${p.gain}`, x + w / 2, y + h * 0.22 - Math.min(1, age) * 14, 46, COLOURS[i]!, 1);
      });
    }
    if (game.phase === 5) {
      const best = Math.max(...game.players.map((p) => p.score));
      game.players.forEach((p, i) => {
        const [x, y, w, h] = banks(game.players.length)[i]!;
        this.caption(String(p.score), x + w / 2, y + h * 0.45, p.score === best ? 92 : 60, COLOURS[i]!, 1);
        if (p.score === best) this.caption('Winner', x + w / 2, y + h * 0.45 - 74, 32, '#fff1d0', 1);
      });
      return;
    }
    if (game.paused) this.caption('Paused', BW / 2, BH / 2, 74, '#fff1d0', 1);
    else if (age < 1 && game.phase !== 0 && game.phase !== 4) this.caption(PHASES[game.phase]!, BW / 2, BH / 2, 74, '#fff1d0', Math.min(1, age * 8, (1 - age) * 3));
  }

  private caption(text: string, x: number, y: number, size: number, colour: string, alpha: number): void {
    const { g } = this;
    g.globalAlpha = alpha;
    g.font = `700 ${size}px "Palatino Linotype", Palatino, serif`;
    g.lineJoin = 'round';
    g.strokeStyle = 'rgba(8,16,24,.8)';
    g.lineWidth = size / 7;
    g.strokeText(text, x, y);
    g.fillStyle = colour;
    g.fillText(text, x, y);
    g.globalAlpha = 1;
  }
}
