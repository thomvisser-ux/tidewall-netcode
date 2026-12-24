/**
 * The ground, the sea, the tide and the light on them, drawn by the graphics card in one pass.
 * Looks only: it is told what the match looks like and tells nobody anything.
 */

export const LIGHTS = 24;
const NOISE = 128;
/** The noise's slope from one texel to the next is kept this many times over, round the middle of a byte. */
const STEEP = 4;

export interface Scene {
  /** Seconds. */
  time: number;
  /** 0 by day, 1 at night. */
  night: number;
  /** How much light the moon gives, 0 for no moon, and where its shadow's edge crosses its middle, 1 to -1. */
  moon: readonly [number, number];
  /** 0 calm to 2 storm. */
  rough: number;
  shake: readonly [number, number];
  seats: number;
  /** x, y, radius and strength of each light, four numbers a light, in board pixels. */
  lights: Float32Array;
  lightCount: number;
}

const VERTEX = `#version 300 es
uniform vec2 size;
out vec2 at;
void main() {
  vec2 c = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2);
  at = c * size;
  gl_Position = vec4(c.x * 2.0 - 1.0, 1.0 - c.y * 2.0, 0.0, 1.0);
}`;

const FRAGMENT = `#version 300 es
precision highp float;
uniform sampler2D ground, cells, noise, burns;
uniform vec2 size, shake, moon;
uniform float time, night, rough;
uniform int seats, lightCount;
uniform vec4 lights[${LIGHTS}];
in vec2 at;
out vec4 colour;

float n(vec2 p) { return texture(noise, p).r; }

float box(vec2 p, vec4 b) {
  vec2 q = abs(p - b.xy) - b.zw;
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0);
}

/** Pixels out from the nearest bank; negative on land. */
float shore(vec2 p) {
  p.x = p.x < 550.0 ? p.x : 1100.0 - p.x;
  if (seats == 2) return box(p, vec4(275.0, 350.0, 225.0, 300.0));
  p.y = p.y < 350.0 ? p.y : 700.0 - p.y;
  return box(p, vec4(275.0, 175.0, 225.0, 125.0));
}

/** The waves' height, and how much it changes over four pixels across and down. */
vec3 swell(vec2 p) {
  // Stretched along the crests, so the waves read as rollers rather than lumps.
  vec2 q = vec2(p.x * 0.8 + p.y * 0.35, p.y * 1.5 - p.x * 0.3);
  vec3 a = texture(noise, q * 0.0011 + time * vec2(0.006, 0.009)).rgb;
  vec3 b = texture(noise, q * 0.0023 + time * vec2(-0.008, 0.014)).rgb;
  vec3 c = texture(noise, q * 0.0046 + time * vec2(0.012, -0.018)).rgb;
  vec2 g = ((a.gb - 0.5) * 0.6 * 0.0011 + (b.gb - 0.5) * 0.28 * 0.0023 + (c.gb - 0.5) * 0.12 * 0.0046) * (4.0 * ${NOISE}.0 / ${STEEP}.0);
  return vec3(a.r * 0.6 + b.r * 0.28 + c.r * 0.12, 0.8 * g.x - 0.3 * g.y, 0.35 * g.x + 1.5 * g.y);
}

void main() {
  vec2 p = at - shake;
  float grain = n(p * 0.0024);
  float d = shore(p) + (n(p * 0.0019 + 0.3) - 0.5) * 16.0;
  vec4 c = texture(cells, (p + (vec2(grain, n(p * 0.0024 + 0.5)) - 0.5) * 14.0) / size);

  float lap = sin(time * 0.9 + grain * 9.0) * 2.5;
  float sea = smoothstep(4.0, 9.0, d + lap);
  float flood = smoothstep(0.4, 0.6, c.g);
  // Water cut off from the sea sinks: the high ground comes out first, and the last lies in pools.
  float sinks = step(0.5, c.r);
  if (sinks > 0.0) {
    float high = 0.1 + 0.75 * n(p * 0.0085 + 0.7);
    flood = smoothstep(high - 0.08, high + 0.08, c.g);
  }
  float water = max(sea, flood);

  vec3 land = texture(ground, p / size).rgb;
  land *= 1.0 - 0.72 * texture(burns, p / size).a;
  land *= 1.0 - 0.38 * smoothstep(-20.0, 2.0, d + lap);
  float dry = smoothstep(0.4, 0.6, c.b) * (1.0 - flood);
  float rim = smoothstep(0.3, 0.5, c.b) * (1.0 - smoothstep(0.5, 0.7, c.b)) * (1.0 - flood);
  land = mix(land, land * vec3(1.35, 1.16, 0.82) + vec3(0.075, 0.045, 0.0), dry * 0.7);
  land *= 1.0 - 0.35 * sinks * c.g; // still wet
  land += vec3(0.5, 0.33, 0.1) * rim * (0.35 + 0.12 * sin(time * 2.0));

  vec3 base = land;
  float shine = 0.0;
  float silver = 0.0;
  if (water > 0.0) {
    vec3 waves = swell(p);
    float h = waves.x;
    vec2 slope = waves.yz * (5.0 + rough * 2.0);
    float deep = smoothstep(6.0, 85.0, d);
    vec3 bed = texture(ground, (p + slope * 26.0) / size).rgb;
    vec3 tide = mix(bed * vec3(0.55, 0.85, 0.85), vec3(0.055, 0.29, 0.34), 0.66);
    vec3 open = mix(vec3(0.13, 0.43, 0.43), vec3(0.03, 0.15, 0.215), deep);
    vec3 w = mix(tide, open, sea);
    w *= 0.8 + 0.42 * h + dot(slope, vec2(-0.3, -0.6));
    float web = 1.0 - abs(2.0 * n(p * 0.0034 + slope * 0.05 + time * 0.006) - 1.0);
    w += vec3(0.35, 0.6, 0.5) * pow(web, 10.0) * 0.26 * (1.0 - deep);
    vec3 normal = normalize(vec3(-slope, 0.5));
    shine = pow(max(dot(normal, normalize(vec3(-0.35, -0.5, 0.8))), 0.0), 42.0) * 0.4;
    // Foam: at the waterline, in rollers coming in, along the tide's front, and on the crests of a rough sea.
    float line = exp(-abs(d + lap - 9.0) / 2.4) * 0.75;
    float roll = fract(time * 0.075 + grain * 0.5);
    line += exp(-abs(d - mix(52.0, 8.0, roll)) / 2.2) * 0.32 * sin(roll * 3.1416);
    line *= 1.0 - flood * step(d, 4.0);
    float front = smoothstep(0.3, 0.5, c.g) * (1.0 - smoothstep(0.5, 0.95, c.g)) * step(d, 9.0) * (1.0 - 0.8 * sinks);
    float caps = smoothstep(0.62 - rough * 0.03, 0.78, h) * rough * 0.3 * deep;
    float froth = 0.55 + 0.9 * n(p * 0.009 + time * 0.01);
    w = mix(w, vec3(0.86, 0.95, 0.92), clamp((line + front * 0.85 + caps) * froth, 0.0, 0.9));
    base = mix(land, w, water);
    shine *= water;
    if (moon.x > 0.0 && sea > 0.0) {
      // The moon where the channels meet, broken by the swell, and its light on the crests along the channel.
      vec2 q = p + slope * vec2(70.0, 26.0) + vec2(sin(p.y * 0.42 + time * 1.7) * 2.2, 0.0);
      vec2 m = (q - size * 0.5) / (21.0 + 13.0 * moon.x);
      float e = dot(m, m);
      float disc = smoothstep(1.12, 0.72, e) * (0.45 + 0.8 * h) * smoothstep(-0.09, 0.09, m.x - moon.y * sqrt(max(0.0, 1.0 - m.y * m.y)));
      float across = (q.x - size.x * 0.5) / (15.0 + 30.0 * moon.x);
      float path = exp(-across * across) * smoothstep(0.5, 0.78, n(q * vec2(0.004, 0.015) + time * vec2(0.004, 0.011)) * 0.7 + h * 0.3);
      silver = (disc * (0.95 - 0.4 * n(m * 0.055 + 0.4)) + exp(-e * 0.4) * 0.16 + path * 0.5 + shine * 1.6) * moon.x * (0.35 + night) * sea;
    }
  }

  float cloud = 1.0 - 0.2 * smoothstep(0.48, 0.74, n(p * 0.0008 + time * vec2(0.0035, 0.0015)));
  vec3 light = mix(vec3(1.08, 1.0, 0.9), vec3(0.4, 0.52, 0.76), night) * cloud;
  // Amber dusk under the crescent, silver light under the full moon.
  light *= mix(vec3(1.0), vec3(1.1, 0.95, 0.78), smoothstep(0.0, 0.3, moon.x) * smoothstep(0.62, 0.3, moon.x) * (1.0 - night));
  light += vec3(0.2, 0.25, 0.31) * night * smoothstep(0.3, 1.0, moon.x) * cloud;
  vec3 glow = vec3(0.0);
  for (int i = 0; i < lightCount; i++) {
    vec4 l = lights[i];
    vec2 to = p - l.xy;
    float f = max(0.0, 1.0 - dot(to, to) / (l.z * l.z));
    glow += vec3(1.0, 0.72, 0.42) * f * f * l.w;
  }
  vec3 lit = base * (light + glow * 1.25) + shine * (light * 0.8 + glow * 1.6) + vec3(0.86, 0.93, 1.0) * silver;
  lit /= 1.0 + 0.22 * lit; // bright light rolls off instead of burning out
  vec2 v = at / size - 0.5;
  lit *= 1.0 - 0.75 * smoothstep(0.32, 0.78, length(v * vec2(1.0, 0.9)));
  colour = vec4(lit, 1.0);
}`;

export class Water {
  /** Set when the graphics card drops the page: the renderer then paints the water itself. */
  lost = false;
  private readonly gl: WebGL2RenderingContext;
  private readonly canvas: HTMLCanvasElement;
  private readonly uniforms = new Map<string, WebGLUniformLocation | null>();
  private readonly textures: WebGLTexture[] = [];

  /** Null where there is no WebGL 2, or only one done by the processor, which would be slower than painting. */
  static create(canvas: HTMLCanvasElement): Water | null {
    const gl = canvas.getContext('webgl2', { alpha: false, antialias: false, depth: false, stencil: false, failIfMajorPerformanceCaveat: true });
    if (gl === null) return null;
    const program = gl.createProgram();
    for (const [kind, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
      const shader = gl.createShader(kind)!;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(program, shader);
    }
    gl.linkProgram(program);
    if (gl.getProgramParameter(program, gl.LINK_STATUS) !== true) {
      const log = gl.getAttachedShaders(program)!.map((s) => gl.getShaderInfoLog(s)).join('\n');
      console.warn(`Tidewall: the water shader was refused, so the page paints it instead.\n${log}`);
      return null;
    }
    gl.useProgram(program);
    return new Water(canvas, gl, program);
  }

  private constructor(canvas: HTMLCanvasElement, gl: WebGL2RenderingContext, program: WebGLProgram) {
    [this.canvas, this.gl] = [canvas, gl];
    canvas.addEventListener('webglcontextlost', () => (this.lost = true));
    for (const name of ['size', 'shake', 'time', 'night', 'moon', 'rough', 'seats', 'lightCount', 'lights']) this.uniforms.set(name, gl.getUniformLocation(program, name));
    for (const [unit, name] of ['ground', 'cells', 'noise', 'burns'].entries()) {
      gl.uniform1i(gl.getUniformLocation(program, name), unit);
      this.textures.push(gl.createTexture());
      this.bind(unit);
      const wrap = name === 'noise' ? gl.REPEAT : gl.CLAMP_TO_EDGE;
      for (const [k, v] of [[gl.TEXTURE_WRAP_S, wrap], [gl.TEXTURE_WRAP_T, wrap], [gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR]] as const) gl.texParameteri(gl.TEXTURE_2D, k, v);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4));
    }
    this.bind(2);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, NOISE, NOISE, 0, gl.RGBA, gl.UNSIGNED_BYTE, smoothNoise());
    gl.uniform2f(this.uniforms.get('size')!, 1100, 700);
  }

  private bind(unit: number): void {
    this.gl.activeTexture(this.gl.TEXTURE0 + unit);
    this.gl.bindTexture(this.gl.TEXTURE_2D, this.textures[unit]!);
  }

  setGround(image: HTMLCanvasElement): void {
    this.bind(0);
    this.gl.texImage2D(this.gl.TEXTURE_2D, 0, this.gl.RGB, this.gl.RGB, this.gl.UNSIGNED_BYTE, image);
  }

  setBurns(image: HTMLCanvasElement): void {
    this.bind(3);
    this.gl.texImage2D(this.gl.TEXTURE_2D, 0, this.gl.RGBA, this.gl.RGBA, this.gl.UNSIGNED_BYTE, image);
  }

  /** Four bytes a cell: whether its water is sinking away, how flooded, how safe from the tide, spare. */
  setCells(w: number, h: number, bytes: Uint8Array): void {
    this.bind(1);
    this.gl.texImage2D(this.gl.TEXTURE_2D, 0, this.gl.RGBA, w, h, 0, this.gl.RGBA, this.gl.UNSIGNED_BYTE, bytes);
  }

  draw(s: Scene, width: number, height: number): void {
    const { gl, canvas, uniforms } = this;
    if (canvas.width !== width || canvas.height !== height) [canvas.width, canvas.height] = [width, height];
    gl.viewport(0, 0, width, height);
    gl.uniform2f(uniforms.get('shake')!, s.shake[0], s.shake[1]);
    gl.uniform1f(uniforms.get('time')!, s.time);
    gl.uniform1f(uniforms.get('night')!, s.night);
    gl.uniform2f(uniforms.get('moon')!, s.moon[0], s.moon[1]);
    gl.uniform1f(uniforms.get('rough')!, s.rough);
    gl.uniform1i(uniforms.get('seats')!, s.seats);
    gl.uniform1i(uniforms.get('lightCount')!, s.lightCount);
    gl.uniform4fv(uniforms.get('lights')!, s.lights);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }
}

/** Three octaves of noise that tile, stretched to use the whole byte, and beside each value its slope across and down. */
function smoothNoise(): Uint8Array {
  const sum = new Float32Array(NOISE * NOISE);
  for (const [cells, weight] of [[8, 1], [16, 0.5], [32, 0.25]] as const) {
    const grid = Float32Array.from({ length: cells * cells }, () => Math.random());
    const ease = (f: number): number => f * f * (3 - 2 * f);
    for (let y = 0; y < NOISE; y++) {
      for (let x = 0; x < NOISE; x++) {
        const [gx, gy] = [(x / NOISE) * cells, (y / NOISE) * cells];
        const [ix, iy] = [Math.floor(gx), Math.floor(gy)];
        const [fx, fy] = [ease(gx - ix), ease(gy - iy)];
        const v = (a: number, b: number): number => grid[(b % cells) * cells + (a % cells)]!;
        const top = v(ix, iy) + (v(ix + 1, iy) - v(ix, iy)) * fx;
        const low = v(ix, iy + 1) + (v(ix + 1, iy + 1) - v(ix, iy + 1)) * fx;
        sum[y * NOISE + x]! += (top + (low - top) * fy) * weight;
      }
    }
  }
  const [min, max] = sum.reduce(([a, b], v) => [Math.min(a, v), Math.max(b, v)], [Infinity, -Infinity] as [number, number]);
  const value = (x: number, y: number): number => (sum[(y % NOISE) * NOISE + (x % NOISE)]! - min) / (max - min);
  const out = new Uint8Array(NOISE * NOISE * 4);
  for (let y = 0; y < NOISE; y++) {
    for (let x = 0; x < NOISE; x++) {
      const v = value(x, y);
      const slope = (to: number): number => Math.round(Math.max(0, Math.min(1, 0.5 + (to - v) * STEEP)) * 255);
      out.set([v * 255, slope(value(x + 1, y)), slope(value(x, y + 1)), 255], (y * NOISE + x) * 4);
    }
  }
  return out;
}
