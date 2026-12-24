import { isNewMatch, saves } from './cues.ts';
import { ERAS, MODES } from './names.ts';
import type { View } from '../view.ts';
import { ATLAS, LAYER, Sprites, type Picture } from './sprites.ts';
import { LIGHTS, Water } from './water.ts';

/**
 * The board's drawing. Everything here is looks: smoke, wave fronts and shake are worked out from
 * the differences between two views and never go back to the game.
 *
 * Three canvases: `Water` draws the ground, sea and light on the graphics card, `Sprites` what stands on
 * them and flies over them, and this one the marks and words on top. Without a graphics card this one
 * paints everything.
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
/** The same players' timber: weathered wood, painted. */
const TIMBER = ['#a9623c', '#7c7f68', '#8f8040', '#8a6680'];
const SPLINTERS = ['#a87443', '#5b3b20'];
const [DIKES, BRONZE] = [0, 1];
/** The one of MODES with a moon, stone beside timber, and water that drains. */
const MOON_MODE = 0;
export const PHASES = ['Low water', 'Build', 'Barrage', 'The tide', 'Slack water', 'Final score'];
// The same shapes as sim.ts's PIECES: this page draws the ghost at once, and the sim decides.
export const PIECES = [
  [[0, 0]], [[0, 0], [1, 0]], [[-1, 0], [0, 0], [1, 0]], [[0, 0], [1, 0], [0, 1]], [[-1, 0], [0, 0], [1, 0], [2, 0]],
  [[-1, 0], [0, 0], [1, 0], [1, 1]], [[-1, 0], [0, 0], [1, 0], [-1, 1]], [[-1, 0], [0, 0], [1, 0], [0, 1]],
  [[-1, 0], [0, 0], [0, 1], [1, 1]], [[-1, 1], [-1, 0], [0, 0], [1, 0], [1, 1]], [[-1, 0], [0, 0], [1, 0], [1, 1], [1, 2]],
];
const SIDES = [[1, 0], [-1, 0], [0, 1], [0, -1]] as const;
/** The rules' reload, in ticks; a mortar with longer to go was hit. */
const RELOAD = 40;
const TAU = Math.PI * 2;
const calm = matchMedia('(prefers-reduced-motion: reduce)');
/** How dark each phase is. */
const NIGHT = [0.3, 0.12, 0.42, 0.72, 0.6, 0.35];
/** Under the moon each new one brings a darker sky, from dusk to deep night. */
const LATER = [0, 0, 0.1, 0.16];
const BUILD_MS = 150;
/** How long water that was cut off from the sea takes to sink away, and how long a saved lantern flares. */
const SINK_MS = 1300;
const FLARE_MS = 1800;
/** How long a new moon is announced. */
const RISE_MS = 2400;
/** A corrected prediction can lose a lantern and save it again: one flare is enough. */
const FLARE_QUIET_MS = 2500;
/** The burn marks and the water are soft, so neither needs the screen's full sharpness. */
const BURN_SCALE = 0.5;
const WATER_SCALE = 1.25;
/** Between two drawings of a quiet sea; a little under two frames at 60 Hz. */
const WATER_MS = 25;
const RAIN = 110;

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
const VIOLET = glow('190,140,255');

/** A flame's brightness: a slow waver and a quick one. */
const flicker = (now: number, i: number): number => (calm.matches ? 1 : 1 + 0.05 * Math.sin(now / 130 + i) + 0.04 * Math.sin(now / 57 + i * 3));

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

function paintGround(g: Ctx, seats: number, era: number): void {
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
    const height = (x: number, y: number): number => noise(x / 70, y / 70, 2) * 0.62 + noise(x / 26, y / 20, 3) * 0.28 + noise(x / 9, y / 7, 4) * 0.1;
    const FINE = 2.5;
    for (let y = y0 - 10; y < y0 + h + 10; y += FINE) {
      for (let x = x0 - 10; x < x0 + w + 10; x += FINE) {
        const n = height(x, y);
        // Lit from the upper left, and darker where the last tide still wets the edge.
        const slope = (n - height(x - 4, y - 5)) * 1.5;
        const edge = Math.min(x - x0, y - y0, x0 + w - x, y0 + h - y) + noise(x / 22, y / 22, 6) * 16;
        const v = n + slope + (hash(x, y) - 0.5) * 0.09 - Math.max(0, 1 - Math.max(0, edge) / 26) * 0.42;
        // A pale sandy shore in the Bronze Age, dark tidal mud later.
        g.fillStyle = era === BRONZE ? `rgb(${88 + v * 58},${76 + v * 48},${50 + v * 32})` : `rgb(${72 + v * 50},${62 + v * 42},${47 + v * 31})`;
        g.fillRect(x, y, FINE + 0.3, FINE + 0.3);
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
    litter(g, b, era);
    g.restore();
  }
  skerries(g, seats);
}

/** What the sea has left along the edges of the flat: reeds, stones, driftwood and shells. Low and dull, so nothing looks like a wall. */
function litter(g: Ctx, [x0, y0, w, h]: [number, number, number, number], era: number): void {
  const round = 2 * (w + h);
  const count = Math.round(round / 15);
  for (let i = 0; i < count; i++) {
    const along = ((i + hash(i, x0, 101) * 0.9) / count) * round;
    const deep = 3 + hash(i, y0, 102) * 17;
    const [x, y] = along < w ? [x0 + along, y0 + deep] : along < w + h ? [x0 + w - deep, y0 + along - w] : along < 2 * w + h ? [x0 + 2 * w + h - along, y0 + h - deep] : [x0 + deep, y0 + round - along];
    const kind = noise(x / 60, y / 60, 103) * 0.7 + hash(i, x0 + y0, 104) * 0.3;
    if (kind > 0.52) {
      // A clump of reeds, leaning with the wind.
      for (let k = 0; k < 7; k++) {
        const [dx, tall] = [(hash(i, k, 105) - 0.5) * 11, 8 + hash(i, k, 106) * 9];
        g.strokeStyle = k % 3 === 0 ? 'rgba(150,152,86,.75)' : era === BRONZE ? 'rgba(104,112,58,.8)' : 'rgba(76,96,62,.8)';
        g.lineWidth = 1.3;
        g.beginPath();
        g.moveTo(x + dx, y + 2);
        g.quadraticCurveTo(x + dx + 1, y - tall * 0.6, x + dx + 3 + tall * 0.22, y - tall);
        g.stroke();
      }
    } else if (kind > 0.36) {
      const r = 2.4 + hash(i, 9, 107) * 4;
      g.fillStyle = 'rgba(14,12,10,.4)';
      g.beginPath();
      g.ellipse(x + 1.5, y + 2, r * 1.15, r * 0.7, 0, 0, TAU);
      g.fill();
      g.fillStyle = '#6d6a60';
      g.beginPath();
      g.ellipse(x, y, r, r * 0.72, hash(i, 10, 108), 0, TAU);
      g.fill();
      g.fillStyle = 'rgba(205,205,190,.4)';
      g.beginPath();
      g.ellipse(x - r * 0.25, y - r * 0.28, r * 0.5, r * 0.26, 0, 0, TAU);
      g.fill();
    } else if (kind > 0.28) {
      const a = hash(i, 11, 109) * Math.PI;
      const l = 8 + hash(i, 12, 110) * 9;
      for (const [off, wide, colour] of [[1.6, 4.4, 'rgba(14,12,10,.4)'], [0, 3.8, '#75644c'], [-0.9, 1.1, 'rgba(214,196,160,.5)']] as const) {
        g.strokeStyle = colour;
        g.lineWidth = wide;
        g.lineCap = 'round';
        g.beginPath();
        g.moveTo(x - Math.cos(a) * l, y - Math.sin(a) * l * 0.6 + off);
        g.lineTo(x + Math.cos(a) * l, y + Math.sin(a) * l * 0.6 + off);
        g.stroke();
      }
      g.lineCap = 'butt';
    } else {
      g.fillStyle = 'rgba(232,218,190,.6)';
      for (let k = 0; k < 3; k++) g.fillRect(x + hash(i, k, 111) * 12, y + hash(i, k, 112) * 8, 2, 1.6);
    }
  }
}

/** Rocks standing in the channels. */
function skerries(g: Ctx, seats: number): void {
  const spots = [[BW / 2 - 4, 92], [BW / 2 + 9, BH - 118], [22, 26], [BW - 26, BH - 24], ...(seats === 4 ? [] : [[BW / 2 + 5, 372]])];
  for (const [n, [cx, cy]] of spots.entries()) for (let k = 0; k < 4; k++) {
    const [x, y, r] = [cx! + (hash(n, k, 120) - 0.5) * 24, cy! + (hash(n, k, 121) - 0.5) * 26, 4 + hash(n, k, 122) * 6];
    g.fillStyle = 'rgba(190,232,226,.28)';
    g.beginPath();
    g.ellipse(x, y + 2, r * 1.55, r * 1.1, 0, 0, TAU);
    g.fill();
    g.fillStyle = '#2f3a3b';
    g.beginPath();
    g.ellipse(x, y, r, r * 0.8, k, 0, TAU);
    g.fill();
    g.fillStyle = 'rgba(150,170,162,.55)';
    g.beginPath();
    g.ellipse(x - r * 0.25, y - r * 0.3, r * 0.5, r * 0.28, k, 0, TAU);
    g.fill();
  }
}

/** The moons, by what a point is worth under them. `name` begins a sentence. */
export const MOONS = [
  { name: 'No moon', says: '' },
  { name: 'Crescent moon', says: 'Every point counts once' },
  { name: 'Half moon', says: 'Every point counts double' },
  { name: 'Full moon', says: 'Every point counts three times' },
] as const;
/** Where the shadow's edge crosses the moon's middle, from -1 to 1 of its radius: all of it lit at -1. */
const SHADOW = [0.5, 0.5, 0, -1];
/** How much light each moon gives. */
const SHINE = [0, 0.3, 0.62, 1];

/** The lit part of a moon round 0, 0 as an SVG path. */
export function moonPath(worth: number, r: number): string {
  const dark = worth === 1 ? `A${r * 1.25},${r * 1.25} 0 0 0 0,${-r}` : worth === 2 ? `L0,${-r}` : `A${r},${r} 0 0 1 0,${-r}`;
  return `M0,${-r}A${r},${r} 0 0 1 0,${r}${dark}Z`;
}

const moons = new Map<number, HTMLCanvasElement>();
/** A moon in the sky, 260 across with its glow; its disc is 76 from the middle to the edge. */
function moonImage(worth: number): HTMLCanvasElement {
  let image = moons.get(worth);
  if (image !== undefined) return image;
  image = layer(260, 260, 2, (g) => {
    g.translate(130, 130);
    const r = 76;
    const halo = g.createRadialGradient(0, 0, r * 0.8, 0, 0, 130);
    halo.addColorStop(0, `rgba(196,218,255,${0.16 + worth * 0.13})`);
    halo.addColorStop(1, 'rgba(196,218,255,0)');
    g.fillStyle = halo;
    g.fillRect(-130, -130, 260, 260);
    g.fillStyle = 'rgba(17,28,46,.92)';
    g.beginPath();
    g.arc(0, 0, r, 0, TAU);
    g.fill();
    g.clip(new Path2D(moonPath(worth, r)));
    const light = g.createRadialGradient(20, -22, 8, 0, 0, r * 1.15);
    light.addColorStop(0, '#fffbea');
    light.addColorStop(0.7, '#efe6c8');
    light.addColorStop(1, '#c2b894');
    g.fillStyle = light;
    g.fillRect(-r, -r, r * 2, r * 2);
    // Seas and craters, in the same places under every moon.
    for (const [x, y, size, a] of [[-26, -22, 25, 0.17], [6, -34, 15, 0.14], [30, -6, 19, 0.16], [-34, 18, 17, 0.12], [38, 28, 11, 0.13], [6, 14, 8, 0.12], [14, 46, 12, 0.13], [-10, 48, 6, 0.14], [54, -20, 7, 0.14]] as const) {
      g.fillStyle = `rgba(108,104,96,${a})`;
      g.beginPath();
      g.ellipse(x, y, size, size * 0.84, x / 40, 0, TAU);
      g.fill();
    }
  });
  moons.set(worth, image);
  return image;
}

function dike(g: Ctx, cx: number, cy: number, who: number, joined: (dx: number, dy: number) => boolean, drop: number): void {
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

/** A block of palisade: posts driven side by side, seen on their cut ends, bound with a painted rope. */
function palisade(g: Ctx, cx: number, cy: number, who: number, joined: (dx: number, dy: number) => boolean): void {
  const [x, y] = [cx * C, cy * C - LIFT];
  const [n, s, e, w] = [joined(0, -1), joined(0, 1), joined(1, 0), joined(-1, 0)];
  const post = C / 3;
  g.fillStyle = '#4a3220';
  g.beginPath();
  g.roundRect(x, y + (n ? 0 : 2), C, C + LIFT - (n ? 0 : 2), 3);
  g.fill();
  if (!s) {
    for (let k = 0; k < 3; k++) {
      g.fillStyle = `rgb(${92 + hash(cx, cy, k) * 26},${62 + hash(cx, cy, k) * 18},38)`;
      g.fillRect(x + k * post + 0.8, y + C - post / 2, post - 1.6, LIFT + post / 2 - 0.5);
    }
  }
  for (let row = 0; row < 3; row++) {
    for (let k = 0; k < 3; k++) {
      const v = hash(cx * 3 + k, cy * 3 + row, 7);
      const [px, py] = [x + (k + 0.5) * post, y + (row + 0.5) * post + (v - 0.5) * 1.4];
      g.fillStyle = TIMBER[who]!;
      g.beginPath();
      g.arc(px, py, post / 2 - 0.3, 0, TAU);
      g.fill();
      g.fillStyle = v > 0.5 ? `rgba(255,232,190,${(v - 0.5) * 0.5})` : `rgba(20,10,4,${(0.5 - v) * 0.6})`;
      g.fill();
      g.strokeStyle = 'rgba(48,27,12,.3)';
      g.lineWidth = 0.8;
      g.beginPath();
      g.arc(px, py, 1.8, 0, TAU);
      g.stroke();
    }
  }
  // The rope runs along the open sides, so a wall reads as one line in its owner's colour.
  g.fillStyle = COLOURS[who]!;
  if (!s) g.fillRect(x + (w ? 0 : 2), y + C + 2.5, C - (w ? 0 : 2) - (e ? 0 : 2), 2);
  if (!n) g.fillRect(x + (w ? 0 : 3), y + 0.8, C - (w ? 0 : 3) - (e ? 0 : 3), 1.6);
  if (!w) g.fillRect(x, y + (n ? 0 : 3), 1.6, C - (n ? 0 : 3));
  if (!e) g.fillRect(x + C - 1.6, y + (n ? 0 : 3), 1.6, C - (n ? 0 : 3));
}

const wall = (stone: boolean, g: Ctx, x: number, y: number, who: number, joined: (dx: number, dy: number) => boolean): void => (stone ? dike(g, x, y, who, joined, 0) : palisade(g, x, y, who, joined));

/** Whether a piece is laid in stone: under the moon the small ones are, in one age all of them or none. The same as sim.ts's isStone. */
export const isStone = (game: Game, piece: number): boolean => (game.mode === MOON_MODE ? PIECES[piece]!.length <= 3 : game.era === DIKES);

/** A flame standing on a burning wall; `k` is which of its shapes. */
function flame(g: Ctx, x: number, y: number, k: number): void {
  for (const [colour, w, h] of [['rgba(214,66,22,.85)', 10, 30], ['rgba(250,146,38,.95)', 7, 22], ['rgba(255,232,150,.95)', 3.6, 12]] as const) {
    const [lean, tall] = [(hash(k, 1, 95) - 0.5) * 9, h * (0.8 + hash(k, 2, 95) * 0.35)];
    g.fillStyle = colour;
    g.beginPath();
    g.moveTo(x - w, y);
    g.quadraticCurveTo(x - w * 1.1, y - tall * 0.45, x + lean, y - tall);
    g.quadraticCurveTo(x + w * 1.1, y - tall * 0.4, x + w, y);
    g.quadraticCurveTo(x, y + w * 0.7, x - w, y);
    g.fill();
  }
}

function lantern(g: Ctx, x: number, y: number, lit: boolean): void {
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

/** The mount under a mortar's barrel. */
function mount(g: Ctx, x: number, y: number, colour: string): void {
  g.fillStyle = 'rgba(0,0,0,.4)';
  g.beginPath();
  g.ellipse(x + 3, y + 6, 12, 7, 0, 0, TAU);
  g.fill();
  g.fillStyle = '#4b3524';
  g.beginPath();
  g.ellipse(x, y + 3, 11.5, 8.5, 0, 0, TAU);
  g.fill();
  g.strokeStyle = colour;
  g.lineWidth = 2;
  g.stroke();
}

function barrel(g: Ctx, x: number, y: number, angle: number, recoil: number, knocked: boolean): void {
  // It leans towards its target and up, so its far end is drawn higher.
  const [dx, dy] = [Math.cos(angle), Math.sin(angle) * 0.7];
  const [bx, by] = [x - dx * (3 + recoil), y - dy * (3 + recoil)];
  const [mx, my] = [x + dx * (10 - recoil), y + dy * (10 - recoil) - (knocked ? -3 : 9)];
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
}

/** A sling engine's arm: a pole on a bronze pivot with its pouch at the end. */
function arm(g: Ctx, x: number, y: number, angle: number, recoil: number, knocked: boolean): void {
  const [dx, dy] = [Math.cos(angle), Math.sin(angle) * 0.7];
  const [bx, by] = [x - dx * 9, y - dy * 9 + 1];
  const [mx, my] = [x + dx * (13 - recoil), y + dy * (13 - recoil) - (knocked ? -4 : 10)];
  g.lineCap = 'round';
  for (const [colour, width] of [['#26170c', 6.5], ['#8a5c33', 4.2], ['#c08c52', 1.4]] as const) {
    g.strokeStyle = colour;
    g.lineWidth = width;
    g.beginPath();
    g.moveTo(bx, by);
    g.lineTo(mx, my);
    g.stroke();
  }
  for (const [px, py, r, colour] of [[bx, by, 4.6, '#6d675d'], [x, y - 2, 3.4, '#c98a3a'], [mx, my, 4.4, '#3a2415'], [mx, my - 1, 2.8, '#a39a8a']] as const) {
    g.fillStyle = colour;
    g.beginPath();
    g.arc(px, py, r, 0, TAU);
    g.fill();
  }
}

function ball(g: Ctx, x: number, y: number, r: number, colour: string): void {
  g.fillStyle = '#1c1512';
  g.beginPath();
  g.arc(x, y, r + 1.5, 0, TAU);
  g.fill();
  g.fillStyle = colour;
  g.beginPath();
  g.arc(x, y, r, 0, TAU);
  g.fill();
  g.fillStyle = 'rgba(255,250,230,.85)';
  g.beginPath();
  g.arc(x - r * 0.3, y - r * 0.35, r * 0.34, 0, TAU);
  g.fill();
}

/** Ground nothing can stand on until the ebb. */
function crater(g: Ctx, cx: number, cy: number): void {
  const [x, y] = [(cx + 0.5) * C, (cy + 0.5) * C];
  for (const [r, colour, down] of [[14, 'rgba(150,120,85,.75)', 0], [11.5, '#2a1f17', 0.5], [8, '#120d0a', 2]] as const) {
    g.fillStyle = colour;
    g.beginPath();
    for (let k = 0; k < 11; k++) {
      const wide = r * (0.88 + hash(cx, cy, k + 90) * 0.24);
      g.lineTo(x + Math.cos((k / 11) * TAU) * wide, y + down + Math.sin((k / 11) * TAU) * wide * 0.8);
    }
    g.fill();
  }
}

const [WALL, CRATER] = ['2', '5'];
/** What the dikes' layer shows of a cell: nothing, a crater, or a wall and what it is made of. */
const stands = (cells: string, stone: string, i: number): string => (cells[i] === WALL ? (stone[i] === '1' ? 'stone' : 'timber') : cells[i] === CRATER ? 'crater' : '');
/** The rules' numbers for the special weapons. */
const [HEAVY, SKIP, PUMP, POT, HORNETS, HIDES, EMBER, LANCE] = [0, 1, 2, 4, 5, 6, 7, 8];
/** The commanders whose orders look like something, by their places in CHIEFS. */
const [CINDER, DREDGE, MAGPIE, HERON] = [1, 2, 3, 4];
/** What each order's marks are drawn in, as r, g, b. */
const MARKS: Record<number, string> = { [CINDER]: '255,140,70', [DREDGE]: '232,222,190', [MAGPIE]: '205,170,255', [HERON]: '160,225,255' };
/** What a player carries, by choice; nothing past the end. */
const CARRIED: readonly number[] = [POT, HORNETS, HIDES, HEAVY, SKIP, PUMP];
const HIDES_REACH = 3;
const HIDES_TICKS = 100;
/** A crew kept away for longer than a hit would has hornets round it. */
const HIT_TICKS = 70;
const PUMP_REACH = 4;
const PUMP_TICKS = 100;
const FIRST_HOPS = 4;
/** How many ticks a wall burns. */
const BURNS = 50;
type Shell = Game['shells'][number];
/** A skipping shot on its way from one landing to the next: no mortar fired it. */
export const isHop = (s: Shell): boolean => s.kind === SKIP && s.hops < FIRST_HOPS;

/** A piece in the hand, on a square of seven cells round the cursor's. `open`: which of its blocks have room. */
function held(stone: boolean, slot: number, cells: readonly (readonly [number, number])[], open: readonly boolean[], scale: number): HTMLCanvasElement {
  const has = (x: number, y: number): boolean => cells.some(([a, b]) => a === x && b === y);
  const ok = open.every((v) => v);
  return layer(7 * C, 7 * C, scale, (g) => {
    g.globalAlpha = 0.78;
    for (const [x, y] of [...cells].sort((a, b) => a[1] - b[1])) wall(stone, g, x, y, slot, (dx, dy) => has(x + dx, y + dy));
    g.globalAlpha = 1;
    cells.forEach(([x, y], i) => {
      // The blocks in the way are red; the rest of a piece that will not go down is only tinted.
      g.fillStyle = ok ? 'rgba(255,244,205,.16)' : open[i] ? 'rgba(225,45,40,.24)' : 'rgba(225,45,40,.7)';
      g.fillRect(x * C, y * C - LIFT, C, C + LIFT);
    });
  });
}

/** Where a raindrop's streak begins now. */
function drop(i: number, now: number): [number, number] {
  const f = (now / (420 + hash(i, 1, 91) * 260) + hash(i, 2, 91)) % 1;
  return [hash(i, Math.floor(now / 680 + hash(i, 2, 91)), 92) * (BW + 120) - f * 90, f * (BH + 60) - 40];
}

/** Where a shell is on the board, how high over it, and how big. */
function flight(s: Shell, ahead: number): { x: number; y: number; z: number; height: number; size: number } {
  const f = Math.min(1, (s.total - s.left + ahead) / s.total);
  const height = Math.sin(f * Math.PI) * (isHop(s) ? 0.2 : s.kind === SKIP ? 0.4 : 1);
  return { x: (s.fx + (s.tx - s.fx) * f + 0.5) * C, y: (s.fy + (s.ty - s.fy) * f + 0.5) * C, z: height * (s.kind === HEAVY ? 170 : 120) + 8 * (1 - f), height, size: s.kind === HEAVY ? 1.8 : s.kind === POT || s.kind === HORNETS ? 1.35 : 1 };
}

/** Lanterns and mortars, back row first so each stands in front of the one behind. */
function itemsOf(game: Game): { x: number; y: number; mortar?: Game['mortars'][number] }[] {
  const items: { x: number; y: number; mortar?: Game['mortars'][number] }[] = game.mortars.map((mortar) => ({ x: mortar.x, y: mortar.y, mortar }));
  for (let i = game.cells.indexOf('3'); i >= 0; i = game.cells.indexOf('3', i + 1)) items.push({ x: i % W, y: Math.floor(i / W) });
  return items.sort((a, b) => a.y - b.y);
}

const colours = new Map<string, readonly [number, number, number]>();
/** A #rrggbb colour's parts, 0 to 1. */
function rgb(hex: string): readonly [number, number, number] {
  let c = colours.get(hex);
  if (c === undefined) {
    const v = Number.parseInt(hex.slice(1), 16);
    colours.set(hex, (c = [(v >> 16) / 255, ((v >> 8) & 255) / 255, (v & 255) / 255]));
  }
  return c;
}

const FLAMES = 6;
/** Which shape a fire has now. */
const flicks = (now: number, x: number, y: number): number => (x * 5 + y * 3 + (calm.matches ? 0 : Math.floor(now / 95))) % FLAMES;
/** Where the hornets round a crew are, from its middle. */
const hornet = (now: number, k: number): [number, number] => {
  const t = (calm.matches ? 0 : now / 260) + k * 2.1;
  return [Math.sin(t * (1 + k * 0.13)) * 15, Math.cos(t * 1.3 + k) * 10 - 8];
};
const HORNETS_SHOWN = 8;
/** Directions a barrel is drawn in. */
const TURNS = 48;
interface Pictures { warm: Picture; flash: Picture; smoke: Picture; dot: Picture; drop: Picture; shadow: Picture; ring: Picture; shell: Picture[]; lantern: Picture[]; mortar: Picture[]; barrel: Picture[][]; fallen: Picture[][]; flame: Picture[]; pot: Picture; nest: Picture; cold: Picture }
let sheet: { image: HTMLCanvasElement; pics: Pictures } | undefined;

/** Every picture on one sheet, painted once at twice its size on the board. */
function atlas(): { image: HTMLCanvasElement; pics: Pictures } {
  if (sheet !== undefined) return sheet;
  const size = 2048;
  const image = document.createElement('canvas');
  [image.width, image.height] = [size, size];
  const g = image.getContext('2d')!;
  let [x, y, row] = [0, 0, 0];
  const cut = (w: number, h: number, paint: (x: number, y: number) => void): Picture => {
    const [pw, ph] = [w * 2 + 2, h * 2 + 2];
    if (x + pw > size) [x, y, row] = [0, y + row, 0];
    if (y + ph > size) throw new RangeError('the pictures do not fit their sheet');
    g.setTransform(2, 0, 0, 2, x + 1, y + 1);
    paint(w / 2, h / 2);
    const p = { u: (x + 1) / size, v: (y + 1) / size, uw: (w * 2) / size, vh: (h * 2) / size, w, h };
    x += pw;
    row = Math.max(row, ph);
    return p;
  };
  const glowing = (from: HTMLCanvasElement): Picture => cut(64, 64, () => g.drawImage(from, 0, 0, 64, 64));
  const turned = (engine: typeof barrel, knocked: boolean): Picture[] => Array.from({ length: TURNS }, (_, k) => cut(44, 44, (cx, cy) => engine(g, cx, cy, (k / TURNS) * TAU, 0, knocked)));
  const pics: Pictures = {
    warm: glowing(WARM), flash: glowing(FLASH), smoke: glowing(SMOKE),
    ring: cut(64, 64, (cx, cy) => {
      g.strokeStyle = 'rgba(255,214,140,.8)';
      g.lineWidth = 1.6;
      g.beginPath();
      g.arc(cx, cy, 30, 0, TAU);
      g.stroke();
    }),
    shadow: cut(24, 24, (cx, cy) => {
      g.beginPath();
      g.arc(cx, cy, 12, 0, TAU);
      g.fillStyle = '#000';
      g.fill();
    }),
    dot: cut(4, 4, () => {}),
    drop: cut(8, 28, (cx, cy) => {
      g.strokeStyle = 'rgb(190,215,235)';
      g.lineWidth = 1.1;
      g.beginPath();
      g.moveTo(cx + 2.5, cy - 13);
      g.lineTo(cx - 2.5, cy + 13);
      g.stroke();
    }),
    shell: COLOURS.map((c) => cut(24, 24, (cx, cy) => ball(g, cx, cy, 10.5, c))),
    lantern: [false, true].map((lit) => cut(32, 50, (cx, cy) => lantern(g, cx, cy + 6, lit))),
    mortar: COLOURS.map((c) => cut(36, 32, (cx, cy) => mount(g, cx, cy, c))),
    barrel: [turned(barrel, false), turned(arm, false)],
    fallen: [turned(barrel, true), turned(arm, true)],
    flame: Array.from({ length: FLAMES }, (_, k) => cut(34, 46, (cx, cy) => flame(g, cx, cy + 14, k))),
    pot: cut(24, 24, (cx, cy) => ball(g, cx, cy, 10.5, '#c25a2a')),
    nest: cut(24, 24, (cx, cy) => ball(g, cx, cy, 10.5, '#b99a4e')),
    cold: cut(24, 24, (cx, cy) => ball(g, cx, cy, 10.5, '#bfeaff')),
  };
  // Its edges are cut from inside a white patch, so they stay sharp.
  g.setTransform(1, 0, 0, 1, 0, 0);
  g.fillStyle = '#fff';
  g.fillRect(pics.dot.u * size - 1, pics.dot.v * size - 1, 10, 10);
  return (sheet = { image, pics });
}

interface Spark { x: number; y: number; z: number; vx: number; vy: number; vz: number; born: number; life: number; size: number; kind: 'smoke' | 'chip' | 'drop' | 'ember'; colour: string }

export class Renderer {
  private readonly canvas: HTMLCanvasElement;
  private readonly g: Ctx;
  private readonly water: Water | null;
  private readonly sprites: Sprites | null;
  private ground: { seats: number; era: number; image: HTMLCanvasElement } | undefined;
  private readonly vignette = layer(BW / 4, BH / 4, 1, (g) => {
    const [w, h] = [BW / 4, BH / 4];
    const r = g.createRadialGradient(w / 2, h / 2, h * 0.45, w / 2, h / 2, w * 0.66);
    r.addColorStop(0, 'rgba(4,10,22,0)');
    r.addColorStop(1, 'rgba(4,10,22,.62)');
    g.fillStyle = r;
    g.fillRect(0, 0, w, h);
  });
  /** Whether to point out leaks and falling shells. */
  help = true;
  private last: Game | undefined;
  private lastAt = 0;
  private sparks: Spark[] = [];
  private readonly burns = layer(BW, BH, BURN_SCALE, () => {});
  private burnt = false;
  private burnsChanged = true;
  /** The dikes that have settled, drawn once and copied every frame until one changes. */
  private walls: { image: HTMLCanvasElement; cells: string; stone: string; scale: number } | undefined;
  /** The layer holds dikes the graphics card has not been given yet. */
  private wallsChanged = false;
  /** Per cell, how flooded and how safe, each easing towards what the view says. */
  private readonly flood = new Float32Array(W * H);
  private readonly safe = new Float32Array(W * H);
  private readonly cellBytes = new Uint8Array(W * H * 4);
  /** Some cell is still on its way to wet or dry. */
  private easing = true;
  private readonly lamps = new Float32Array(LIGHTS * 4);
  private lampCount = 0;
  private night = NIGHT[0]!;
  private rough = 0;
  private readonly builtAt = new Float64Array(W * H);
  private readonly wetAt = new Float64Array(W * H);
  /** When water that was cut off from the sea began to sink from a cell. */
  private readonly drainedAt = new Float64Array(W * H).fill(-1e9);
  private drained = -1e9;
  /** When each lantern was last saved. */
  private readonly savedAt = new Map<number, number>();
  /** How much light the moon gives now, and where its shadow's edge is: both ease from one moon to the next. */
  private shine = 0;
  private shadow = SHADOW[1]!;
  private readonly aim = new Map<string, number>();
  private readonly firedAt = new Map<string, number>();
  /** The engines being turned on their own walls now, by cell, and where each points. */
  private readonly turning = new Map<number, number>();
  private shake = 0;
  private phaseAt = -1e9;
  /** When the sea was last drawn, how sharply, and whether it was off its place. */
  private waterAt = -1e9;
  private waterScale = 0;
  private shook = false;
  /** The piece in hand as it looks now. */
  private held: { key: string; image: HTMLCanvasElement } | undefined;
  private uploaded: typeof this.ground;
  private frameAt = 0;

  constructor(canvas: HTMLCanvasElement, under: HTMLCanvasElement, middle: HTMLCanvasElement) {
    this.canvas = canvas;
    this.water = Water.create(under);
    this.sprites = this.water === null ? null : Sprites.create(middle, BW, BH, atlas().image);
    this.g = canvas.getContext('2d')!;
  }

  /** Compares a new view with the last and starts what changed. */
  update(game: Game, now: number): void {
    const last = this.last;
    this.last = game;
    this.lastAt = now;
    this.turning.clear();
    for (const w of game.warned) w.engines.forEach((e, k) => {
      const wall = w.cells[k];
      if (wall !== undefined) this.turning.set(e, Math.atan2(Math.floor(wall / W) - Math.floor(e / W), (wall % W) - (e % W)));
    });
    if (last === undefined || last.water !== game.water || last.tide !== game.tide || last.cells !== game.cells) this.easing = true;
    if (last === undefined || last.players.length !== game.players.length) {
      // Whoever comes in the middle of a phase has missed its opening.
      this.phaseAt = now - (game.phaseSeconds - game.seconds) * 1000;
      return;
    }
    const fresh = isNewMatch(last, game);
    if (last.phase !== game.phase || last.round !== game.round || fresh) {
      this.phaseAt = now;
      if (game.phase === 0 || game.phase === 1) this.clearBurns();
    }
    if (fresh) return; // the new board was not built just now
    for (const w of last.warned) if (w.chief === DREDGE && !game.warned.some((o) => o.owner === w.owner)) this.heave(w.cells.filter((i) => game.cells[i] === WALL && last.cells[i] !== WALL), last, now);
    for (const i of saves(last, game)) if (now - (this.savedAt.get(i) ?? -1e9) > FLARE_QUIET_MS) this.save(i, now);
    const draining = game.mode === MOON_MODE && last.phase === 3 && game.phase === 3;
    for (let i = 0; i < W * H; i++) {
      const [x, y] = [(i % W) + 0.5, Math.floor(i / W) + 0.5];
      if (game.cells[i] === '2' && last.cells[i] !== '2') {
        this.builtAt[i] = now;
        for (let k = 0; k < 4; k++) this.puff(x * C, y * C + 8, now, 7, 350, 25);
        if (last.water[i] === '1') this.splash(x * C, y * C, now, 7);
      }
      if (game.cells[i] === '1' && last.cells[i] === '2' && last.fires.some((f) => f.x === i % W && f.y === Math.floor(i / W))) {
        this.burn(x * C, y * C);
        for (let k = 0; k < 6; k++) this.puff(x * C, y * C, now, 13, 1100, 30);
      }
      if (game.water[i] === '1' && last.water[i] !== '1') this.wetAt[i] = now;
      if (draining && last.water[i] === '1' && game.water[i] === '0' && game.tide[i] === '0' && game.cells[i] !== WALL) this.drainedAt[i] = this.drained = now;
    }
    for (const s of game.shells) {
      if (isHop(s) || last.shells.some((o) => o.fx === s.fx && o.fy === s.fy && o.tx === s.tx && o.ty === s.ty)) continue;
      const key = `${s.fx},${s.fy}`;
      const angle = Math.atan2(s.ty - s.fy, s.tx - s.fx);
      this.aim.set(key, angle);
      this.firedAt.set(key, now);
      for (let k = 0; k < 7; k++) this.puff((s.fx + 0.5) * C + Math.cos(angle) * 14, (s.fy + 0.5) * C + Math.sin(angle) * 10 - 9, now, 9, 650, 45);
    }
    for (const b of game.blasts) {
      if (last.blasts.some((o) => o.x === b.x && o.y === b.y && o.left >= b.left)) continue;
      const i = b.y * W + b.x;
      this.burst(b.x, b.y, game, last.cells[i] === WALL && last.stone[i] === '0', now, b.kind === HEAVY ? 2.4 : b.kind === HORNETS ? 0.4 : game.era === BRONZE ? 0.65 : 1);
    }
    if (this.sparks.length > 700) this.sparks.splice(0, this.sparks.length - 700);
  }

  /** Forgets what was on screen: the next view does not follow from it. */
  reset(): void {
    this.last = undefined;
    this.sparks = [];
    this.aim.clear();
    this.firedAt.clear();
    this.builtAt.fill(-1e9);
    this.wetAt.fill(-1e9);
    this.drainedAt.fill(-1e9);
    this.savedAt.clear();
    this.shake = 0;
    this.clearBurns();
  }

  private clearBurns(): void {
    if (!this.burnt) return;
    this.burns.getContext('2d')!.clearRect(0, 0, BW, BH);
    [this.burnt, this.burnsChanged] = [false, true];
  }

  private burn(x: number, y: number): void {
    const g = this.burns.getContext('2d')!;
    for (const [size, alpha] of [[1.5, 0.3], [1, 0.55]] as const) {
      g.fillStyle = `rgba(23,17,13,${alpha})`;
      g.beginPath();
      for (let k = 0; k < 9; k++) {
        const r = (9 + hash(x, y, k) * 9) * size;
        g.lineTo(x + Math.cos((k / 9) * TAU) * r, y + Math.sin((k / 9) * TAU) * r * 0.8);
      }
      g.fill();
    }
    [this.burnt, this.burnsChanged] = [true, true];
  }

  private puff(x: number, y: number, now: number, size: number, life: number, speed: number): void {
    const a = Math.random() * TAU;
    const v = Math.random() * speed;
    this.sparks.push({ x, y, z: 0, vx: Math.cos(a) * v, vy: Math.sin(a) * v * 0.6, vz: 12, born: now, life: life * (0.6 + Math.random() * 0.8), size, kind: 'smoke', colour: '' });
  }

  /** A lantern the sea had, or nearly: sparks go up from it, and it flares for a while. */
  private save(i: number, now: number): void {
    this.savedAt.set(i, now);
    const [x, y] = [((i % W) + 0.5) * C, (Math.floor(i / W) + 0.5) * C];
    for (let k = 0; k < 34; k++) this.sparks.push({ x, y, z: 14, vx: (Math.random() - 0.5) * 150, vy: (Math.random() - 0.5) * 90, vz: 120 + Math.random() * 210, born: now, life: 700 + Math.random() * 800, size: 2 + Math.random() * 2.5, kind: 'ember', colour: k % 2 === 0 ? '#ffd27a' : '#fff1c4' });
  }

  /** A bank comes up: mud and water thrown off all along it. */
  private heave(cells: readonly number[], last: Game, now: number): void {
    if (cells.length === 0) return;
    if (!calm.matches) this.shake = Math.min(7, this.shake + 4);
    for (const i of cells) {
      const [x, y] = [((i % W) + 0.5) * C, (Math.floor(i / W) + 0.5) * C];
      if (last.water[i] === '1') this.splash(x, y, now, 14);
      for (let k = 0; k < 6; k++) this.puff(x, y + 6, now, 15, 1000, 60);
      for (let k = 0; k < 9; k++) this.sparks.push({ x, y, z: 4, vx: (Math.random() - 0.5) * 150, vy: (Math.random() - 0.5) * 90, vz: 110 + Math.random() * 170, born: now, life: 500 + Math.random() * 500, size: 2.5 + Math.random() * 3, kind: 'chip', colour: k % 2 === 0 ? '#6b5a41' : '#a08a63' });
    }
  }

  /** How brightly a lantern flares from being saved, 1 to 0. */
  private flare(i: number, now: number): number {
    const age = (now - (this.savedAt.get(i) ?? -1e9)) / FLARE_MS;
    return age >= 1 ? 0 : (1 - age) ** 2;
  }

  private splash(x: number, y: number, now: number, drops: number): void {
    for (let k = 0; k < drops; k++) this.sparks.push({ x, y, z: 2, vx: (Math.random() - 0.5) * 120, vy: (Math.random() - 0.5) * 80, vz: 90 + Math.random() * 110, born: now, life: 500, size: 2 + Math.random() * 2.5, kind: 'drop', colour: '#b9ecec' });
  }

  private burst(cx: number, cy: number, game: Game, timber: boolean, now: number, size: number): void {
    const [x, y] = [(cx + 0.5) * C, (cy + 0.5) * C];
    const wet = game.water[cy * W + cx] === '1';
    if (!calm.matches) this.shake = Math.min(7 * size, this.shake + 4 * size);
    if (!wet) this.burn(x, y);
    for (let k = 0; k < 12 * size; k++) this.puff(x, y - 4, now, 15 * Math.sqrt(size), 900, 70 * size);
    for (let k = 0; k < 26 * size; k++) {
      const a = Math.random() * TAU;
      const v = (40 + Math.random() * 130) * Math.sqrt(size);
      const kind = wet ? 'drop' : k % 3 === 0 ? 'ember' : 'chip';
      const colour = kind === 'drop' ? '#b9ecec' : kind === 'ember' ? '#ffb65c' : timber ? SPLINTERS[k & 1]! : STONE[owner(game.players.length, cx, cy)]![k % 2 === 0 ? 'top' : 'side'];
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
    const era = game?.era ?? DIKES;
    if (this.ground?.seats !== seats || this.ground.era !== era) this.ground = { seats, era, image: layer(BW, BH, 2, (l) => paintGround(l, seats, era)) };
    const shake: [number, number] = this.shake > 0.2 ? [(Math.random() - 0.5) * this.shake, (Math.random() - 0.5) * this.shake] : [0, 0];
    const towards = 1 - Math.exp(-dt * 1.2);
    const worth = game?.mode === MOON_MODE ? game.moon : 0;
    this.night += (NIGHT[game?.phase ?? 0]! + (game?.level ?? 0) * 0.08 + LATER[worth]! - this.night) * towards;
    this.shine += (SHINE[worth]! - this.shine) * towards;
    this.shadow += (SHADOW[worth]! - this.shadow) * towards;
    this.rough += ((game?.level ?? 0) - this.rough) * towards;
    const below = this.water !== null && !this.water.lost;
    if (below) this.below(this.water!, game, seats, shake, now, dt, scale);
    else this.paintBelow(game, seats, shake, now);
    const fast = below && this.sprites !== null && !this.sprites.lost;
    if (game === undefined) return;
    this.moveSparks(now, dt);
    this.smoulder(game, now, dt);
    if (fast) this.pictures(this.sprites!, game, slot, cursor, now, dt, scale, shake);
    else {
      this.standing(game, slot, cursor, now, scale);
      this.dim(game);
      this.halos(game, now);
      this.rings(game, now);
      this.air(game, now, dt);
      if (this.raining > 0) this.rain(now);
    }
    this.pumps(game, now);
    this.orders(game, now);
    this.others(game, slot);
    if (this.help) this.warn(game, slot, now);
    if (!below) g.drawImage(this.vignette, 0, 0, BW, BH);
    this.ghost(game, slot, cursor, now);
    this.banner(game, now);
  }

  /** Has the graphics card draw everything below the dikes. */
  private below(water: Water, game: Game | undefined, seats: number, shake: [number, number], now: number, dt: number, scale: number): void {
    const { g } = this;
    if (this.uploaded !== this.ground) {
      water.setGround(this.ground!.image);
      this.uploaded = this.ground;
    }
    if (this.burnsChanged) {
      water.setBurns(this.burns);
      this.burnsChanged = false;
    }
    if (game !== undefined) {
      this.ease(water, game, dt);
      this.gatherLights(game, now);
    }
    const sharp = Math.min(scale, WATER_SCALE);
    // The sea drifts a few pixels a second: it needs every frame only while something lights it up or shakes it.
    const busy = game === undefined || game.shells.length > 0 || game.blasts.length > 0 || game.fires.length > 0 || shake[0] !== 0 || this.shook;
    this.shook = shake[0] !== 0;
    if (busy || now - this.waterAt >= WATER_MS || now < this.waterAt || this.waterScale !== sharp) {
      [this.waterAt, this.waterScale] = [now, sharp];
      water.draw({ time: (now / 1000) % 3600, night: Math.min(0.9, this.night), moon: [this.shine, this.shadow], rough: this.rough, shake, seats, lights: this.lamps, lightCount: this.lampCount }, Math.round(BW * sharp), Math.round(BH * sharp));
    }
    g.clearRect(0, 0, BW, BH);
    g.translate(...shake);
  }

  /** The same, painted here: for a PC whose browser has no graphics card to use. */
  private paintBelow(game: Game | undefined, seats: number, shake: [number, number], now: number): void {
    const { g } = this;
    g.translate(...shake);
    g.drawImage(this.ground!.image, 0, 0, BW, BH);
    this.sea(seats, now);
    this.mirrored(game, now);
    if (game === undefined) return;
    this.land(game, now);
    this.tide(game, now);
  }

  /** Moves each cell towards wet or dry, and sends the board to the water when any has moved. */
  private ease(water: Water, game: Game, dt: number): void {
    if (!this.easing) return;
    let moved = false;
    const step = dt / 0.45;
    // Water cut off from the sea sinks slowly enough to be seen.
    const sink = (dt * 1000) / SINK_MS;
    for (let i = 0; i < W * H; i++) {
      const flood = this.flood[i]!;
      const wetter = game.water[i] === '1' ? Math.min(1, flood + step) : Math.max(0, flood - (this.sinking(i) ? sink : step));
      const safe = this.safe[i]!;
      const safer = game.cells[i] !== '0' && game.tide[i] === '0' ? Math.min(1, safe + step) : Math.max(0, safe - step);
      if (wetter === flood && safer === safe) continue;
      [this.flood[i], this.safe[i], moved] = [wetter, safer, true];
    }
    this.easing = moved;
    const four = game.players.length === 4;
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        // A sea cell takes its nearest bank's values, so neither fades out over the bank's edge.
        const nx = x < 22 ? Math.max(2, Math.min(19, x)) : Math.max(24, Math.min(41, x));
        const ny = !four ? Math.max(2, Math.min(25, y)) : y < 14 ? Math.max(2, Math.min(11, y)) : Math.max(16, Math.min(25, y));
        const [from, to] = [ny * W + nx, (y * W + x) * 4];
        this.cellBytes[to] = this.sinking(from) ? 255 : 0;
        this.cellBytes[to + 1] = this.flood[from]! * 255;
        this.cellBytes[to + 2] = this.safe[from]! * 255;
      }
    }
    water.setCells(W, H, this.cellBytes);
  }

  /** Whether the water on a cell was cut off from the sea and is on its way down. */
  private sinking(i: number): boolean {
    return this.last!.water[i] === '0' && this.lastAt - this.drainedAt[i]! < SINK_MS * 1.2;
  }

  private lamp(x: number, y: number, radius: number, strength: number): void {
    if (this.lampCount === LIGHTS) return;
    this.lamps.set([x, y, radius, strength], this.lampCount++ * 4);
  }

  private gatherLights(game: Game, now: number): void {
    this.lampCount = 0;
    const ahead = Math.min(1, (now - this.lastAt) / 50);
    for (let i = game.cells.indexOf('3'); i >= 0; i = game.cells.indexOf('3', i + 1)) {
      const [cx, cy] = [i % W, Math.floor(i / W)];
      const flare = this.flare(i, now);
      if (flare > 0 || this.isLit(game, cx, cy)) this.lamp((cx + 0.5) * C, (cy + 0.5) * C - 6, 180 + flare * 170, 0.62 * flicker(now, i) + flare * 1.5);
    }
    for (const b of game.blasts) {
      const f = Math.min(1, (8 - b.left + ahead) / 8);
      this.lamp((b.x + 0.5) * C, (b.y + 0.5) * C, 170, 2.2 * (1 - f) ** 2);
    }
    // Neighbours light each other's ground: every second fire is enough, and leaves lamps for the shells.
    for (const f of game.fires) if ((f.x + f.y) % 2 === 0 && this.lampCount < LIGHTS - 6) this.lamp((f.x + 0.5) * C, (f.y + 0.5) * C, 120, 0.8 * flicker(now, f.x + f.y));
    for (const s of game.shells) {
      const f = Math.min(1, (s.total - s.left + ahead) / s.total);
      this.lamp((s.fx + (s.tx - s.fx) * f + 0.5) * C, (s.fy + (s.ty - s.fy) * f + 0.5) * C, 70, 0.55 * (1 - Math.sin(f * Math.PI) * 0.6));
    }
  }

  /** Smoke and embers off what burns. */
  private smoulder(game: Game, now: number, dt: number): void {
    for (const f of game.fires) {
      const [x, y] = [(f.x + 0.5) * C, (f.y + 0.5) * C - 20];
      if (Math.random() < dt * 4) this.puff(x, y, now, 9, 1300, 14);
      if (Math.random() < dt * 3) this.sparks.push({ x, y, z: 0, vx: (Math.random() - 0.5) * 50, vy: 0, vz: 90 + Math.random() * 90, born: now, life: 700, size: 2.2, kind: 'ember', colour: '#ffb65c' });
    }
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

  /** The moon on the water where the channels meet, in strips the swell moves about. */
  private mirrored(game: Game | undefined, now: number): void {
    if (game === undefined || this.shine < 0.02 || game.mode !== MOON_MODE) return;
    const { g } = this;
    const image = moonImage(game.moon);
    const strips = 9;
    const size = 74 + this.shine * 34;
    g.globalAlpha = Math.min(0.75, this.shine * (0.35 + this.night));
    for (let k = 0; k < strips; k++) {
      const sway = calm.matches ? 0 : Math.sin(now / 640 + k * 1.1) * 3.4;
      g.drawImage(image, 0, (k / strips) * image.height, image.width, image.height / strips, BW / 2 - size / 2 + sway, BH / 2 - size / 2 + (k / strips) * size, size, size / strips);
    }
    // Its light on the crests, up and down the channel.
    g.strokeStyle = '#dbe6f5';
    g.lineWidth = 1.6;
    g.beginPath();
    for (let k = 0; k < 10 + this.shine * 26; k++) {
      const f = calm.matches ? hash(k, 1, 98) : (hash(k, 1, 98) + now / 60_000) % 1;
      const [y, w] = [f * BH, 5 + hash(k, 2, 98) * 14];
      const x = BW / 2 + (hash(k, 3, 98) - 0.5) * 62 - w / 2;
      g.moveTo(x, y);
      g.quadraticCurveTo(x + w / 2, y - 3, x + w, y);
    }
    g.stroke();
    g.globalAlpha = 1;
  }

  private land(game: Game, now: number): void {
    const { g } = this;
    if (this.burnt) g.drawImage(this.burns, 0, 0, BW, BH);
    const shimmer = 0.24 + 0.03 * Math.sin(now / 700);
    g.fillStyle = `rgba(236,178,88,${shimmer})`;
    for (let i = 0; i < W * H; i++) if (game.cells[i] !== '0' && game.tide[i] === '0') g.fillRect((i % W) * C, Math.floor(i / W) * C, C, C);
  }

  private tide(game: Game, now: number): void {
    const { g } = this;
    if (now - this.drained < SINK_MS) {
      for (let i = 0; i < W * H; i++) {
        const left = 1 - (now - this.drainedAt[i]!) / SINK_MS;
        if (left <= 0 || game.water[i] === '1') continue;
        // The last of it lies in pools.
        const pool = C * Math.min(1, left * (1 + hash(i, 3, 99)));
        g.fillStyle = `rgba(24,106,120,${0.8 * Math.min(1, left * 1.4)})`;
        g.fillRect((i % W) * C + (C - pool) / 2, Math.floor(i / W) * C + (C - pool) / 2, pool, pool);
      }
    }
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
  private standing(game: Game, slot: number, cursor: Cursor, now: number, scale: number): void {
    const { g } = this;
    const isWall = (x: number, y: number): boolean => cellOf(game, x, y) === '2';
    const walls = this.settled(game, scale);
    g.drawImage(walls, 0, 0, BW, BH);
    const s = walls.width / BW;
    for (const { x, y, mortar } of itemsOf(game)) {
      if (mortar === undefined) lantern(g, (x + 0.5) * C, (y + 0.5) * C, this.isLit(game, x, y));
      else this.mortar(mortar, game, slot, cursor, now);
      // The dikes in front stand before it: copy their tops back over it.
      for (let wx = x - 1; wx <= x + 1; wx++) {
        if (!isWall(wx, y + 1)) continue;
        const [px, py] = [wx * C, (y + 1) * C - LIFT];
        g.drawImage(walls, px * s, py * s, C * s, C * s, px, py, C, C);
      }
    }
  }

  /** The dikes' layer, brought up to date by repainting only round the cells that changed. */
  private settled(game: Game, scale: number): HTMLCanvasElement {
    const old = this.walls;
    if (old !== undefined && old.cells === game.cells && old.stone === game.stone && old.scale === scale) return old.image;
    const image = old?.image ?? document.createElement('canvas');
    const [pw, ph] = [Math.round(BW * scale), Math.round(BH * scale)];
    const whole = old === undefined || old.scale !== scale;
    const changed: number[] = [];
    if (!whole) for (let i = 0; i < W * H; i++) if (stands(game.cells, game.stone, i) !== stands(old.cells, old.stone, i)) changed.push(i);
    this.walls = { image, cells: game.cells, stone: game.stone, scale };
    if (!whole && changed.length === 0) return image; // a mortar, say: the graphics card has this picture already
    if (image.width !== pw || image.height !== ph) [image.width, image.height] = [pw, ph];
    const g = image.getContext('2d')!;
    g.save();
    g.setTransform(1, 0, 0, 1, 0, 0);
    const near = new Uint8Array(W * H).fill(whole ? 1 : 0);
    if (whole) g.clearRect(0, 0, pw, ph);
    else {
      g.beginPath();
      for (const i of changed) {
        const [x, y] = [i % W, Math.floor(i / W)];
        // A dike's neighbours change shape with it. Whole pixels, or the edge of the patch would show.
        const [x0, y0] = [Math.floor((x - 1) * C * (pw / BW)), Math.floor(((y - 1) * C - LIFT) * (ph / BH))];
        g.rect(x0, y0, Math.ceil((x + 2) * C * (pw / BW)) - x0, Math.ceil((y + 2) * C * (ph / BH)) - y0);
        for (let ny = Math.max(0, y - 2); ny <= Math.min(H - 1, y + 2); ny++) for (let nx = Math.max(0, x - 2); nx <= Math.min(W - 1, x + 2); nx++) near[ny * W + nx] = 1;
      }
      g.clip();
      g.clearRect(0, 0, pw, ph);
    }
    g.setTransform(pw / BW, 0, 0, ph / BH, 0, 0);
    const still: number[] = [];
    for (let i = 0; i < W * H; i++) {
      if (near[i] === 0) continue;
      if (game.cells[i] === WALL) still.push(i);
      else if (game.cells[i] === CRATER) crater(g, i % W, Math.floor(i / W));
    }
    g.fillStyle = 'rgba(6,8,12,.34)';
    for (const i of still) g.fillRect((i % W) * C + 5, Math.floor(i / W) * C + 5, C, C);
    for (const i of still) {
      const [x, y] = [i % W, Math.floor(i / W)];
      wall(game.stone[i] === '1', g, x, y, owner(game.players.length, x, y), (dx, dy) => cellOf(game, x + dx, y + dy) === WALL);
    }
    g.restore();
    this.wallsChanged = true;
    return image;
  }

  /** Everything between the ground and the marks on top, handed to the graphics card. */
  private pictures(sprites: Sprites, game: Game, slot: number, cursor: Cursor, now: number, dt: number, scale: number, shake: [number, number]): void {
    const { pics } = atlas();
    const layer = this.settled(game, scale);
    if (this.wallsChanged) {
      sprites.setSheet(LAYER, layer);
      this.wallsChanged = false;
    }
    const dim = this.night * (0.42 - this.shine * 0.12);
    /** Puts a picture's middle at a place. */
    const put = (p: Picture, x: number, y: number, w: number, h: number, alpha: number, dark = 0, solid = 1): void => sprites.add(p, ATLAS, x - w / 2, y - h / 2, w, h, alpha, dark, solid);
    /** A piece of the dikes' layer, in board pixels, shown `up` from its place. */
    const piece = (x: number, y: number, w: number, h: number, up: number, alpha: number): void => sprites.add({ u: x / BW, v: y / BH, uw: w / BW, vh: h / BH, w, h }, LAYER, x, y - up, w, h, alpha, dim);
    piece(0, 0, BW, BH, 0, 1);
    for (let i = game.cells.indexOf(WALL); i >= 0; i = game.cells.indexOf(WALL, i + 1)) {
      const age = (now - this.builtAt[i]!) / BUILD_MS;
      if (age < 1) piece((i % W) * C, Math.floor(i / W) * C - LIFT, C, C + LIFT, (1 - age) * 12, 1 - age * 0.5);
    }
    for (const { x: cx, y: cy, mortar: m } of itemsOf(game)) {
      const [x, y] = [(cx + 0.5) * C, (cy + 0.5) * C];
      if (m === undefined) {
        const p = pics.lantern[this.isLit(game, cx, cy) ? 1 : 0]!;
        put(p, x, y - 6, p.w, p.h, 1, dim);
      } else {
        const { angle, recoil, knocked, since } = this.pose(m, game, slot, cursor, now);
        const alpha = game.water[cy * W + cx] === '1' ? 0.55 : 1;
        const base = pics.mortar[m.owner]!;
        put(base, x, y, base.w, base.h, alpha, dim);
        const turn = ((Math.round((angle / TAU) * TURNS) % TURNS) + TURNS) % TURNS;
        const barrel = (knocked ? pics.fallen : pics.barrel)[game.era]![turn]!;
        put(barrel, x - Math.cos(angle) * recoil, y - Math.sin(angle) * 0.7 * recoil, barrel.w, barrel.h, alpha, dim);
        if (m.reload > HIT_TICKS) {
          for (let k = 0; k < HORNETS_SHOWN; k++) {
            const [hx, hy] = hornet(now, k);
            sprites.add(pics.dot, ATLAS, x + hx - 2.2, y + hy - 1.7, 4.4, 3.4, 1, 0, 1, k % 2, (k % 2) * 0.78, (k % 2) * 0.25);
          }
        } else if (knocked) {
          for (let k = 0; k < 3; k++) {
            const up = calm.matches ? k / 3 : (now / 900 + k / 3) % 1;
            put(pics.smoke, x + Math.sin(up * 5 + k) * 4, y - 6 - up * 22, 14 + up * 22, 14 + up * 22, (1 - up) * 0.7, dim);
          }
        }
        if (since < 90 && game.era === DIKES) put(pics.flash, x + Math.cos(angle) * 10, y + Math.sin(angle) * 7 - 9, 60, 60, 1, 0, 0);
      }
      // The dikes in front stand before it.
      for (let wx = cx - 1; wx <= cx + 1; wx++) if (cellOf(game, wx, cy + 1) === WALL) piece(wx * C, (cy + 1) * C - LIFT, C, C, 0, 1);
    }
    for (let i = game.cells.indexOf('3'); i >= 0; i = game.cells.indexOf('3', i + 1)) {
      const [cx, cy] = [i % W, Math.floor(i / W)];
      const flare = this.flare(i, now);
      if (flare === 0 && !this.isLit(game, cx, cy)) continue;
      const f = flicker(now, i);
      put(pics.warm, (cx + 0.5) * C, (cy + 0.5) * C - 14, 250 + flare * 200, 250 + flare * 200, 0.24 * f + flare * 0.5, 0, 0);
      put(pics.warm, (cx + 0.5) * C, (cy + 0.5) * C - 14, 68 + flare * 60, 68 + flare * 60, 0.8 * f, 0, 0);
    }
    for (const f of game.fires) {
      const [x, y] = [(f.x + 0.5) * C, (f.y + 0.5) * C];
      const grown = Math.min(1, (BURNS - f.left + 1) / 10, (f.left + 4) / 12);
      const p = pics.flame[flicks(now, f.x, f.y)]!;
      put(pics.warm, x, y - 14, 110, 110, 0.4 * grown * flicker(now, f.x + f.y), 0, 0);
      put(p, x, y - 14 + (1 - grown) * 14, p.w * grown, p.h * grown, 1);
    }
    for (const p of this.sparks) {
      const age = (now - p.born) / p.life;
      if (p.kind === 'smoke') {
        const r = p.size * (1 + age * 1.8);
        sprites.add(pics.smoke, ATLAS, p.x - r, p.y - p.z - r, r * 2, r * 2, (1 - age) * 0.5);
      } else {
        const [r, g, b] = rgb(p.colour);
        sprites.add(pics.dot, ATLAS, p.x - p.size / 2, p.y - p.z - p.size / 2, p.size, p.size, Math.min(1, (1 - age) * 2), 0, 1, r, g, b);
      }
    }
    const ahead = Math.min(1, (now - this.lastAt) / 50);
    for (const s of game.shells) {
      const { x, y, z, height, size } = flight(s, ahead);
      put(pics.shadow, x, y, (6 + height * 4) * 2 * size, (4 + height * 2) * 2 * size, 0.45 - height * 0.25);
      this.trail(x, y, z, size, now, dt);
      put(pics.warm, x, y - z, 34 * size, 34 * size, 0.6, 0, 0);
      const r = (5 + height * 3) * size + 1.5;
      put(s.kind === POT || s.kind === EMBER ? pics.pot : s.kind === HORNETS ? pics.nest : s.kind === LANCE ? pics.cold : pics.shell[s.owner]!, x, y - z, r * 2, r * 2, 1);
    }
    for (const b of game.blasts) {
      const f = Math.min(1, (8 - b.left + ahead) / 8);
      const r = (30 + f * 50) * (b.kind === HEAVY ? 1.8 : 1);
      const [x, y] = [(b.x + 0.5) * C, (b.y + 0.5) * C];
      if (b.kind === LANCE) {
        // Cold, and standing: a sheet of light along the line it opened.
        sprites.add(pics.flash, ATLAS, x - r, y - r * 2.2, r * 2, r * 3.2, (1 - f) ** 1.2, 0, 0, 0.5, 0.85, 1.4);
        continue;
      }
      put(pics.flash, x, y, r * 2, r * 2, (1 - f) ** 1.5, 0, 0);
      put(pics.ring, x, y, r * 1.5, r * 1.04, (1 - f) ** 1.5, 0, 0);
    }
    const { raining } = this;
    for (let i = 0; raining > 0 && i < RAIN; i++) {
      const [dx, dy] = drop(i, now);
      put(pics.drop, dx - 2.5, dy + 13, pics.drop.w, pics.drop.h, raining);
    }
    sprites.flush(Math.round(BW * scale), Math.round(BH * scale), shake);
    this.rings(game, now);
    // The player's own mortars show how far each has loaded.
    if (game.phase !== 2) return;
    for (const m of game.mortars) if (m.owner === slot && m.reload > 0 && m.reload <= RELOAD) this.loading(m);
  }

  /** How a mortar stands now. */
  private pose(m: Game['mortars'][number], game: Game, slot: number, cursor: Cursor, now: number): { angle: number; recoil: number; knocked: boolean; since: number } {
    const key = `${m.x},${m.y}`;
    const rest = owner(game.players.length, m.x, m.y) % 2 === 0 ? 0 : Math.PI;
    const knocked = m.reload > RELOAD && game.phase === 2;
    const since = now - (this.firedAt.get(key) ?? -1e9);
    // An engine Magpie is turning swings round to its own wall, whatever its crew wants.
    const turning = this.turning.get(m.y * W + m.x);
    if (turning !== undefined) return { angle: turning, recoil: 0, knocked: false, since };
    return { angle: knocked ? rest + 0.9 : m.owner === slot && game.phase === 2 ? Math.atan2(cursor.y - m.y, cursor.x - m.x) : (this.aim.get(key) ?? rest), recoil: Math.max(0, 1 - since / 260) * 5, knocked, since };
  }

  private loading(m: Game['mortars'][number]): void {
    const { g } = this;
    g.strokeStyle = 'rgba(255,225,160,.9)';
    g.lineWidth = 2.4;
    g.beginPath();
    g.arc((m.x + 0.5) * C, (m.y + 0.5) * C + 2, 14, -Math.PI / 2, -Math.PI / 2 + TAU * (1 - m.reload / RELOAD));
    g.stroke();
  }

  private trail(x: number, y: number, z: number, size: number, now: number, dt: number): void {
    if (Math.random() < dt * 60) this.sparks.push({ x, y, z, vx: 0, vy: 0, vz: 5, born: now, life: 420 * size, size: 5 * size, kind: 'smoke', colour: '' });
  }

  private isLit(game: Game, x: number, y: number): boolean {
    return (game.phase === 3 || game.phase === 4 ? game.water : game.tide)[y * W + x] === '0';
  }

  private mortar(m: Game['mortars'][number], game: Game, slot: number, cursor: Cursor, now: number): void {
    const { g } = this;
    const [x, y] = [(m.x + 0.5) * C, (m.y + 0.5) * C];
    const { angle, recoil, knocked, since } = this.pose(m, game, slot, cursor, now);
    g.globalAlpha = game.water[m.y * W + m.x] === '1' ? 0.55 : 1;
    mount(g, x, y, COLOURS[m.owner]!);
    (game.era === BRONZE ? arm : barrel)(g, x, y, angle, recoil, knocked);
    g.globalAlpha = 1;
    if (m.reload > HIT_TICKS) {
      for (let k = 0; k < HORNETS_SHOWN; k++) {
        const [hx, hy] = hornet(now, k);
        g.fillStyle = k % 2 === 0 ? '#000' : '#ffc740';
        g.fillRect(x + hx - 2.2, y + hy - 1.7, 4.4, 3.4);
      }
    } else if (knocked) {
      // Out of the fight: smoke, and no ring until it is up again.
      g.fillStyle = 'rgba(190,190,185,.3)';
      for (let k = 0; k < 3; k++) {
        const up = calm.matches ? k / 3 : (now / 900 + k / 3) % 1;
        g.globalAlpha = 1 - up;
        g.beginPath();
        g.arc(x + Math.sin(up * 5 + k) * 4, y - 6 - up * 22, 3 + up * 6, 0, TAU);
        g.fill();
      }
      g.globalAlpha = 1;
    } else if (m.owner === slot && m.reload > 0 && game.phase === 2) this.loading(m);
    if (since < 90 && game.era === DIKES) {
      g.globalCompositeOperation = 'lighter';
      g.drawImage(FLASH, x + Math.cos(angle) * 10 - 30, y + Math.sin(angle) * 7 - 39, 60, 60);
      g.globalCompositeOperation = 'source-over';
    }
  }

  /** Evening falls on what stands here too. Over the water's canvas only what is already drawn darkens. */
  private dim(game: Game): void {
    const { g } = this;
    const own = this.water !== null && !this.water.lost;
    if (own) g.globalCompositeOperation = 'source-atop';
    g.fillStyle = own ? `rgba(8,18,48,${this.night * 0.42})` : game.phase === 3 ? 'rgba(6,20,50,.3)' : 'rgba(10,18,44,.17)';
    g.fillRect(-10, -10, BW + 20, BH + 20);
    g.globalCompositeOperation = 'source-over';
  }

  private halos(game: Game, now: number): void {
    const { g } = this;
    const wide = this.water === null || this.water.lost ? 0.42 : 0.24;
    g.globalCompositeOperation = 'lighter';
    for (let i = game.cells.indexOf('3'); i >= 0; i = game.cells.indexOf('3', i + 1)) {
      const [cx, cy] = [i % W, Math.floor(i / W)];
      const flare = this.flare(i, now);
      if (flare === 0 && !this.isLit(game, cx, cy)) continue;
      for (const [r, a] of [[125 + flare * 100, wide + flare * 0.4], [34 + flare * 30, 0.8]] as const) {
        g.globalAlpha = Math.min(1, a * flicker(now, i));
        g.drawImage(WARM, (cx + 0.5) * C - r, (cy + 0.5) * C - 14 - r, r * 2, r * 2);
      }
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = 'source-over';
  }

  /** What a saved lantern sends out, like a bell's sound: two rings and a word. */
  private rings(game: Game, now: number): void {
    const { g } = this;
    for (const [i, since] of this.savedAt) {
      const age = (now - since) / FLARE_MS;
      if (age >= 1 || game.cells[i] !== '3') continue;
      const [x, y] = [((i % W) + 0.5) * C, (Math.floor(i / W) + 0.5) * C];
      g.lineWidth = 3;
      for (const late of calm.matches ? [] : [0, 0.22]) {
        const f = (age - late) / (1 - late);
        if (f <= 0) continue;
        g.strokeStyle = `rgba(255,226,150,${(1 - f) * 0.8})`;
        g.beginPath();
        g.ellipse(x, y, 14 + f * 105, 10 + f * 84, 0, 0, TAU);
        g.stroke();
      }
      this.caption('Saved', x, y - 46 - (calm.matches ? 0 : age * 14), 26, '#ffe6a3', Math.min(1, (1 - age) * 3));
    }
  }

  /** One path for every drop: a storm costs a single stroke. */
  private rain(now: number): void {
    const { g } = this;
    g.strokeStyle = `rgba(190,215,235,${this.raining})`;
    g.lineWidth = 1.1;
    g.beginPath();
    for (let i = 0; i < RAIN; i++) {
      const [x, y] = drop(i, now);
      g.moveTo(x, y);
      g.lineTo(x - 5, y + 26);
    }
    g.stroke();
  }

  /** How thick the rain looks; 0 for none. */
  private get raining(): number {
    return this.rough > 1.2 && !calm.matches ? 0.26 * Math.min(1, this.rough - 1) : 0;
  }

  private moveSparks(now: number, dt: number): void {
    let kept = 0;
    for (const p of this.sparks) if (now - p.born < p.life) this.sparks[kept++] = p;
    this.sparks.length = kept;
    for (const p of this.sparks) {
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      if (p.kind === 'smoke') {
        p.z += p.vz * dt;
        p.vx *= 1 - dt * 2;
        p.vy *= 1 - dt * 2;
        continue;
      }
      p.vz -= 520 * dt;
      p.z = Math.max(0, p.z + p.vz * dt);
      if (p.z === 0) p.vx = p.vy = 0;
    }
  }

  private air(game: Game, now: number, dt: number): void {
    const { g } = this;
    for (const f of game.fires) flame(g, (f.x + 0.5) * C, (f.y + 0.5) * C, flicks(now, f.x, f.y));
    for (const p of this.sparks) {
      const age = (now - p.born) / p.life;
      if (p.kind === 'smoke') {
        const r = p.size * (1 + age * 1.8);
        g.globalAlpha = (1 - age) * 0.5;
        g.drawImage(SMOKE, p.x - r, p.y - p.z - r, r * 2, r * 2);
        continue;
      }
      g.globalAlpha = Math.min(1, (1 - age) * 2);
      g.fillStyle = p.colour;
      g.fillRect(p.x - p.size / 2, p.y - p.z - p.size / 2, p.size, p.size);
    }
    g.globalAlpha = 1;
    const ahead = Math.min(1, (now - this.lastAt) / 50);
    for (const s of game.shells) {
      const { x, y, z, height, size } = flight(s, ahead);
      g.fillStyle = `rgba(0,0,0,${0.45 - height * 0.25})`;
      g.beginPath();
      g.ellipse(x, y, (6 + height * 4) * size, (4 + height * 2) * size, 0, 0, TAU);
      g.fill();
      this.trail(x, y, z, size, now, dt);
      g.globalCompositeOperation = 'lighter';
      g.globalAlpha = 0.6;
      g.drawImage(WARM, x - 17 * size, y - z - 17 * size, 34 * size, 34 * size);
      g.globalCompositeOperation = 'source-over';
      g.globalAlpha = 1;
      ball(g, x, y - z, (5 + height * 3) * size, s.kind === POT || s.kind === EMBER ? '#c25a2a' : s.kind === HORNETS ? '#b99a4e' : s.kind === LANCE ? '#bfeaff' : COLOURS[s.owner]!);
    }
    g.globalCompositeOperation = 'lighter';
    for (const b of game.blasts) {
      const f = Math.min(1, (8 - b.left + ahead) / 8);
      const [x, y] = [(b.x + 0.5) * C, (b.y + 0.5) * C];
      const r = (30 + f * 50) * (b.kind === HEAVY ? 1.8 : 1);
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

  /** Where the orders just given will strike: everybody sees it before they do. */
  private orders(game: Game, now: number): void {
    const { g } = this;
    const ahead = Math.min(1, (now - this.lastAt) / 50);
    for (const v of game.warned) {
      const done = Math.max(0, Math.min(1, 1 - (v.left - ahead) / v.total));
      if (v.chief === DREDGE) this.rising(v.cells, done);
      else if (v.chief === MAGPIE) this.threads(v, done, now);
      else if (v.chief === HERON) this.coldLight(v.cells, done, now);
      const beat = calm.matches ? 0.8 : 0.6 + 0.4 * Math.sin(now / 45);
      const mark = MARKS[v.chief] ?? MARKS[CINDER]!;
      for (const i of v.cells) {
        const [x, y] = [(i % W) * C, Math.floor(i / W) * C - LIFT / 2];
        if (v.chief !== DREDGE) {
          g.fillStyle = `rgba(${mark},${(v.chief === CINDER ? 0.42 : 0.26) * beat})`;
          g.fillRect(x + 1, y + 1, C - 2, C - 2);
        }
        g.strokeStyle = COLOURS[v.owner]!;
        g.lineWidth = v.chief === DREDGE ? 1.6 : 3;
        g.strokeRect(x + 1.5, y + 1.5, C - 3, C - 3);
      }
    }
  }

  /** Mud swelling where a bank is about to come up, from its middle outwards. */
  private rising(cells: readonly number[], done: number): void {
    const { g } = this;
    cells.forEach((i, k) => {
      const up = Math.max(0, Math.min(1, done * 1.8 - (k / cells.length) * 0.8));
      const [x, y] = [((i % W) + 0.5) * C, (Math.floor(i / W) + 0.5) * C];
      g.fillStyle = 'rgba(20,14,8,.5)';
      g.beginPath();
      g.ellipse(x, y + 6, 13 * up, 8 * up, 0, 0, TAU);
      g.fill();
      g.fillStyle = '#8d7a58';
      g.beginPath();
      g.ellipse(x, y + 4 - up * 6, 11 * up, 9 * up, 0, 0, TAU);
      g.fill();
      g.fillStyle = 'rgba(240,226,190,.45)';
      g.beginPath();
      g.ellipse(x - 2, y - up * 8, 6 * up, 3 * up, -0.3, 0, TAU);
      g.fill();
    });
  }

  /** A bright thread from every engine that is being turned to the wall it will fire at. */
  private threads(v: Game['warned'][number], done: number, now: number): void {
    const { g } = this;
    v.engines.forEach((e, k) => {
      const wall = v.cells[k];
      if (wall === undefined) return;
      const [x, y] = [((e % W) + 0.5) * C, (Math.floor(e / W) + 0.5) * C];
      const [tx, ty] = [((wall % W) + 0.5) * C, (Math.floor(wall / W) + 0.5) * C - LIFT / 2];
      g.globalCompositeOperation = 'lighter';
      g.globalAlpha = 0.5 + 0.5 * done;
      g.drawImage(VIOLET, x - 34, y - 38, 68, 68);
      g.globalCompositeOperation = 'source-over';
      g.strokeStyle = `rgba(${MARKS[MAGPIE]},.95)`;
      g.lineWidth = 2.4;
      g.setLineDash([5, 5]);
      g.lineDashOffset = calm.matches ? 0 : -now / 18;
      g.beginPath();
      g.moveTo(x, y - 6);
      g.quadraticCurveTo((x + tx) / 2, Math.min(y, ty) - 34, x + (tx - x) * done, y + (ty - y) * done);
      g.stroke();
      g.setLineDash([]);
      g.lineDashOffset = 0;
      g.globalAlpha = 1;
      g.beginPath();
      g.arc(x, y, 18 - done * 3, 0, TAU);
      g.stroke();
    });
  }

  /** Light with no warmth in it, falling on the line one shot will open, and narrowing until it does. */
  private coldLight(cells: readonly number[], done: number, now: number): void {
    const { g } = this;
    const [xs, ys] = [cells.map((i) => i % W), cells.map((i) => Math.floor(i / W))];
    const [x0, x1] = [Math.min(...xs) * C, (Math.max(...xs) + 1) * C];
    const [y0, y1] = [Math.min(...ys) * C - LIFT / 2, (Math.max(...ys) + 1) * C - LIFT / 2];
    const wide = (1 - done) * 34;
    const top = Math.max(-20, y0 - 320);
    g.fillStyle = `rgba(6,14,34,${0.22 * Math.min(1, done * 3)})`;
    g.fillRect(-10, -10, BW + 20, BH + 20);
    g.globalCompositeOperation = 'lighter';
    const beam = g.createLinearGradient(0, top, 0, y1);
    beam.addColorStop(0, 'rgba(120,190,255,0)');
    beam.addColorStop(1, `rgba(150,220,255,${0.2 + 0.5 * done})`);
    g.fillStyle = beam;
    for (const grow of [1, 0.4]) {
      g.beginPath();
      g.moveTo(x0 - wide * grow, y1);
      g.lineTo(x1 + wide * grow, y1);
      g.lineTo(x1 + (wide + 26) * grow, top);
      g.lineTo(x0 - (wide + 26) * grow, top);
      g.fill();
    }
    g.fillStyle = 'rgba(225,245,255,.9)';
    for (let k = 0; k < 14; k++) {
      const fall = calm.matches ? hash(k, 7) : (now / 900 + hash(k, 7)) % 1;
      g.fillRect(x0 + hash(k, 8) * (x1 - x0), top + (y0 - top) * fall, 1.6, 5);
    }
    g.globalCompositeOperation = 'source-over';
  }

  /** What needs the player's eye: the one block that would save a lantern, and where shells will land. */
  private warn(game: Game, slot: number, now: number): void {
    const { g } = this;
    const pulse = calm.matches ? 0.8 : 0.55 + 0.35 * Math.sin(now / 170);
    for (const i of game.plugs) {
      const [x, y] = [(i % W) * C, Math.floor(i / W) * C];
      g.fillStyle = `rgba(120,220,255,${pulse * 0.4})`;
      g.fillRect(x + 1, y + 1, C - 2, C - 2);
      g.strokeStyle = `rgba(205,245,255,${pulse})`;
      g.lineWidth = 2.5;
      g.setLineDash([7, 5]);
      g.strokeRect(x + 1, y + 1, C - 2, C - 2);
      g.setLineDash([]);
    }
    for (const s of game.shells) {
      if (s.owner === slot || owner(game.players.length, s.tx, s.ty) !== slot) continue;
      const left = Math.max(0, s.left / s.total);
      g.strokeStyle = `rgba(255,120,80,${0.85 - left * 0.5})`;
      g.lineWidth = 2.2;
      g.beginPath();
      g.ellipse((s.tx + 0.5) * C, (s.ty + 0.5) * C, 9 + left * 22, 7 + left * 17, 0, 0, TAU);
      g.stroke();
    }
  }

  /** The ground a working pump keeps clear, and how long it has left. */
  private pumps(game: Game, now: number): void {
    const { g } = this;
    for (const p of game.pumps) {
      const reach = p.kind === HIDES ? HIDES_REACH : PUMP_REACH;
      if (p.kind === HIDES) this.hides(game, p, reach);
      this.pumped(game, p.owner, p.x, p.y, reach, COLOURS[p.owner]!, 0.85);
      // The hides' clock hangs at their corner: what they guard is in the middle.
      const off = p.kind === HIDES ? reach : 0;
      const [x, y] = [(p.x - off + 0.5) * C, (p.y - off + 0.5) * C];
      g.fillStyle = 'rgba(9,22,28,.8)';
      g.beginPath();
      g.arc(x, y, 13, 0, TAU);
      g.fill();
      g.strokeStyle = COLOURS[p.owner]!;
      g.lineWidth = 3.5;
      g.beginPath();
      g.arc(x, y, 13, -Math.PI / 2, -Math.PI / 2 + TAU * (p.left / (p.kind === HIDES ? HIDES_TICKS : PUMP_TICKS)));
      g.stroke();
      if (p.kind === HIDES) continue;
      const turn = calm.matches ? 0 : now / 160;
      g.lineWidth = 2.6;
      g.beginPath();
      for (let k = 0; k < 3; k++) {
        const a = turn + (k * TAU) / 3;
        g.moveTo(x, y);
        g.quadraticCurveTo(x + Math.cos(a) * 6, y + Math.sin(a) * 6, x + Math.cos(a + 0.7) * 8, y + Math.sin(a + 0.7) * 8);
      }
      g.stroke();
    }
  }

  /** Skins over every wall they cover. */
  private hides(game: Game, p: Game['pumps'][number], reach: number): void {
    const { g } = this;
    for (let y = p.y - reach; y <= p.y + reach; y++) for (let x = p.x - reach; x <= p.x + reach; x++) {
      if (cellOf(game, x, y) !== WALL || owner(game.players.length, x, y) !== p.owner) continue;
      const v = hash(x, y, 97);
      g.fillStyle = v < 0.4 ? '#8b7358' : v < 0.75 ? '#a58c6c' : '#6e5a45';
      g.beginPath();
      g.ellipse((x + 0.5) * C, (y + 0.5) * C - LIFT, 12.5, 10.5 + v * 2, (v - 0.5) * 0.9, 0, TAU);
      g.fill();
      g.fillStyle = 'rgba(225,240,245,.3)'; // wet
      g.beginPath();
      g.ellipse((x + 0.38) * C, (y + 0.36) * C - LIFT, 4.5, 2.2, -0.4, 0, TAU);
      g.fill();
    }
  }

  /** The edge of what a pump or hides at a cell reach: their owner's ground only. */
  private pumped(game: Game, who: number, x: number, y: number, reach: number, colour: string, alpha: number): void {
    const { g } = this;
    const [bx, by, bw, bh] = banks(game.players.length)[who]!;
    const [x0, y0] = [Math.max(bx, (x - reach) * C), Math.max(by, (y - reach) * C)];
    const [x1, y1] = [Math.min(bx + bw, (x + reach + 1) * C), Math.min(by + bh, (y + reach + 1) * C)];
    g.globalAlpha = alpha;
    g.strokeStyle = colour;
    g.lineWidth = 2;
    g.setLineDash([9, 6]);
    g.strokeRect(x0, y0, x1 - x0, y1 - y0);
    g.setLineDash([]);
    g.globalAlpha = 1;
  }

  /** What the special weapon would do at the cursor. */
  private special(game: Game, slot: number, cursor: Cursor): void {
    const { g } = this;
    const me = game.players[slot]!;
    if (me.charges === 0) return;
    const kind = CARRIED[me.pick];
    if (kind === undefined) return;
    const home = owner(game.players.length, cursor.x, cursor.y) === slot;
    if (home && ((game.phase === 3 && kind === PUMP) || (game.phase === 2 && kind === HIDES))) this.pumped(game, slot, cursor.x, cursor.y, kind === PUMP ? PUMP_REACH : HIDES_REACH, '#bfeaf2', 0.55);
    if (game.phase !== 2) return;
    g.strokeStyle = 'rgba(255,220,146,.8)';
    g.lineWidth = 2;
    for (const i of game.aim) g.strokeRect((i % W) * C + 4, Math.floor(i / W) * C + 4 - LIFT / 2, C - 8, C - 8);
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
    this.special(game, slot, cursor);
    if (game.orderNow) {
      // Solid corners, where the carried weapon's mark is a whole square. While building the block in hand comes first.
      const mark = MARKS[me.chief] ?? MARKS[CINDER]!;
      g.setLineDash([6, C - 14, 6, 0]);
      g.strokeStyle = `rgba(${mark},${game.phase === 2 ? 0.95 : 0.6})`;
      g.lineWidth = 2.6;
      for (const i of game.order.cells) g.strokeRect((i % W) * C + 2, Math.floor(i / W) * C + 2 - LIFT / 2, C - 4, C - 4);
      g.setLineDash([]);
      for (const e of game.order.engines) {
        g.beginPath();
        g.arc(((e % W) + 0.5) * C, (Math.floor(e / W) + 0.5) * C, 17, 0, TAU);
        g.stroke();
      }
    }
    if (game.phase === 1 || game.phase === 3) {
      // Where the block does not fit, a loose stone goes down instead, as in the rules.
      const land = (x: number, y: number, sinks: boolean, fills = false): boolean => (cellOf(game, x, y) === '1' || (fills && cellOf(game, x, y) === '5')) && (sinks || game.water[y * W + x] === '0') && owner(game.players.length, x, y) === slot;
      const lies = (piece: number): (readonly [number, number])[] => PIECES[piece]!.map(([dx, dy]) => {
        let [a, b] = [dx!, dy!];
        for (let i = 0; i < me.turn; i++) [a, b] = [-b, a];
        return [cursor.x + a, cursor.y + b] as const;
      });
      const fills = game.veteran && me.form === 1;
      const loose = me.singles > 0 && land(cursor.x, cursor.y, true, fills) && !lies(me.piece).every(([x, y]) => land(x, y, isStone(game, me.piece)));
      const piece = loose ? 0 : me.piece;
      const cells = lies(piece);
      const stone = isStone(game, piece);
      const sinks = stone && game.mode === MOON_MODE;
      const open = cells.map(([x, y]) => land(x, y, sinks, loose && fills));
      const bob = 3 + Math.sin(now / 200);
      const size = this.canvas.width / BW;
      const key = [stone, slot, piece, me.turn, size, ...open].join();
      if (this.held?.key !== key) this.held = { key, image: held(stone, slot, cells.map(([x, y]) => [x - cursor.x + 3, y - cursor.y + 3]), open, size) };
      g.drawImage(this.held.image, (cursor.x - 3) * C, (cursor.y - 3) * C - bob, 7 * C, 7 * C);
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

  /** Before the match: its name and what it is, and under the moon what each tide will be worth. */
  private title(game: Game): void {
    const { g } = this;
    const mode = MODES[game.mode]!;
    this.caption(mode.name, BW / 2, 112, 76, '#fff1d0', 1);
    this.caption(mode.about, BW / 2, 168, 24, '#e9e2cf', 1);
    if (game.mode !== MOON_MODE) return;
    game.moons.forEach((worth, i) => {
      const x = BW / 2 + (i - 2) * 92;
      const size = 92 + worth * 12;
      g.drawImage(moonImage(worth), x - size / 2, 250 - size / 2, size, size);
      this.caption(`x${worth}`, x, 312, 22, '#fff1d0', 1);
    });
  }

  /** A new moon's first moments: it comes up over the channel, and the age it brings is named. */
  private rise(game: Game, age: number): void {
    const { g } = this;
    const alpha = Math.min(1, age * 6, (1 - age) * 4);
    const moon = MOONS[game.moon]!;
    const size = 84 + game.moon * 12;
    const up = calm.matches ? 0 : (1 - Math.min(1, age * 2.4)) ** 3 * 60;
    g.globalAlpha = alpha;
    g.drawImage(moonImage(game.moon), BW / 2 - size / 2, 96 - size / 2 + up, size, size);
    this.caption(moon.name, BW / 2, 186, 48, '#fff1d0', alpha);
    this.caption(moon.says, BW / 2, 224, 24, '#dfe8f4', alpha);
    const from = game.moons.indexOf(game.moon);
    if (game.moon === 2) this.caption(`The ${ERAS[game.era]!.name}: three new weapons`, BW / 2, 256, 24, '#ffc978', alpha);
    else if (from === game.rounds - 1) this.caption('The last tide', BW / 2, 256, 24, '#ffc978', alpha);
  }

  private banner(game: Game, now: number): void {
    const { g } = this;
    const age = (now - this.phaseAt) / 1500;
    const moon = game.mode === MOON_MODE;
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    if (game.phase === 4) {
      game.players.forEach((p, i) => {
        const [x, y, w, h] = banks(game.players.length)[i]!;
        this.caption(`+${p.gain}`, x + w / 2, y + h * 0.22 - Math.min(1, age) * 14, 46, COLOURS[i]!, 1);
        const ground = p.gain / game.moon - p.lit * 15;
        const lanterns = `${p.lit} lantern${p.lit === 1 ? '' : 's'}`;
        const times = game.moon === 1 ? '' : ` x${game.moon}`;
        this.caption(p.lit === 0 ? 'no lantern lit' : !moon ? `${ground} ground, ${lanterns}` : times === '' ? `${ground} ground + ${p.lit * 15} for ${lanterns}` : `(${ground} ground + ${p.lit * 15} for ${lanterns})${times}`, x + w / 2, y + h * 0.22 + 26 - Math.min(1, age) * 14, 19, '#e9e2cf', 1);
      });
    }
    if (game.phase === 5) return; // the page shows who won
    if (game.paused) this.caption('Paused', BW / 2, BH / 2, 74, '#fff1d0', 1);
    else if (game.phase === 0) this.title(game);
    else if (moon && game.phase === 1 && game.moon !== (game.moons[game.round - 2] ?? 0)) {
      if (now - this.phaseAt < RISE_MS) this.rise(game, (now - this.phaseAt) / RISE_MS);
    } else if (age < 1 && game.phase !== 0 && game.phase !== 4) this.caption(PHASES[game.phase]!, BW / 2, BH / 2, 74, '#fff1d0', Math.min(1, age * 8, (1 - age) * 3));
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
