import type { CueKind } from './cues.ts';

/**
 * Every sound, made from noise and oscillators: there are no audio files. Each is rendered once into
 * a buffer when the page opens, so playing one costs a single voice however many layers it has.
 */

export const RATE = 44_100;
export type SoundName = CueKind | 'turn' | 'drums' | 'pulse' | 'sea' | 'wind' | 'echo';
export type Bank = Record<SoundName, AudioBuffer[]>;

interface Tone { type?: OscillatorType; from: number; to?: number; at?: number; for: number; gain: number; attack?: number; cutoff?: number }
interface Noise { type?: BiquadFilterType; from: number; to: number; at?: number; for: number; gain: number; attack?: number; q?: number }

/** A frequency `n` semitones from A3. */
const note = (n: number): number => 220 * 2 ** (n / 12);
const between = (a: number, b: number): number => a + Math.random() * (b - a);

class Synth {
  private readonly ctx: OfflineAudioContext;
  private readonly noise: AudioBuffer;

  constructor(ctx: OfflineAudioContext, noise: AudioBuffer) {
    [this.ctx, this.noise] = [ctx, noise];
  }

  tone(t: Tone): void {
    const { ctx } = this;
    const start = t.at ?? 0;
    const osc = new OscillatorNode(ctx, { type: t.type ?? 'sine', frequency: t.from });
    osc.frequency.setValueAtTime(t.from, start);
    if (t.to !== undefined) osc.frequency.exponentialRampToValueAtTime(t.to, start + t.for);
    this.shape(osc, t.cutoff === undefined ? osc : osc.connect(new BiquadFilterNode(ctx, { type: 'lowpass', frequency: t.cutoff })), start, t);
  }

  hiss(n: Noise): void {
    const { ctx } = this;
    const start = n.at ?? 0;
    const source = new AudioBufferSourceNode(ctx, { buffer: this.noise, loop: true });
    const filter = new BiquadFilterNode(ctx, { type: n.type ?? 'lowpass', frequency: n.from, Q: n.q ?? 0.7 });
    filter.frequency.setValueAtTime(n.from, start);
    filter.frequency.exponentialRampToValueAtTime(n.to, start + n.for);
    this.shape(source, source.connect(filter), start, n, Math.random() * 2);
  }

  /** Plucked notes, as [semitones from A3, seconds]. */
  tune(notes: readonly (readonly [number, number])[], length: number): void {
    for (const [n, at] of notes) {
      this.tone({ type: 'triangle', from: note(n), at, for: length, gain: 0.26 });
      this.tone({ from: note(n + 12), at, for: length * 0.6, gain: 0.08 });
      this.tone({ from: note(n + 19), at, for: length * 0.25, gain: 0.03 });
    }
  }

  private shape(source: AudioScheduledSourceNode, shaped: AudioNode, start: number, v: { for: number; gain: number; attack?: number }, offset?: number): void {
    const envelope = new GainNode(this.ctx, { gain: 0 });
    envelope.gain.setValueAtTime(0.0001, start);
    envelope.gain.exponentialRampToValueAtTime(v.gain, start + (v.attack ?? 0.004));
    // To a thirtieth, about 30 dB down, and then out: a fall to silence itself sounds clipped short.
    envelope.gain.exponentialRampToValueAtTime(v.gain / 30, start + v.for);
    envelope.gain.linearRampToValueAtTime(0, start + v.for + 0.03);
    shaped.connect(envelope).connect(this.ctx.destination);
    if (source instanceof AudioBufferSourceNode) source.start(start, offset);
    else source.start(start);
    source.stop(start + v.for + 0.04);
  }
}

/** Seconds, how many different takes, and the recipe. A shot heard forty times a round needs more than one take. */
const RECIPES: Record<Exclude<SoundName, 'sea' | 'wind' | 'echo'>, readonly [number, number, (s: Synth) => void]> = {
  build: [0.3, 5, (s) => {
    const pitch = between(0.88, 1.12);
    s.tone({ from: 170 * pitch, to: 62, for: 0.18, gain: 1.3 });
    s.hiss({ from: 1500 * pitch, to: 300, for: 0.1, gain: 1 });
    s.hiss({ type: 'bandpass', from: 2600 * pitch, to: 1400, at: between(0.04, 0.07), for: 0.08, gain: 0.2, q: 2 });
  }],
  mortar: [0.4, 1, (s) => {
    for (const [at, f] of [[0, 310], [0.09, 235]] as const) {
      s.tone({ type: 'square', from: f, to: f * 0.9, at, for: 0.12, gain: 0.12, cutoff: 1800 });
      s.hiss({ type: 'bandpass', from: 3200, to: 2400, at, for: 0.05, gain: 0.3, q: 4 });
    }
    s.tone({ from: 110, to: 60, at: 0.09, for: 0.2, gain: 0.5 });
  }],
  fire: [0.7, 4, (s) => {
    const pitch = between(0.9, 1.12);
    s.tone({ from: 150 * pitch, to: 38, for: 0.36, gain: 1.3 });
    s.hiss({ type: 'highpass', from: 2400, to: 1200, for: 0.03, gain: 0.5 });
    s.hiss({ from: 1800 * pitch, to: 120, for: 0.36, gain: 1 });
    s.tone({ type: 'triangle', from: 900 * pitch, to: 420, at: 0.08, for: 0.5, gain: 0.035, attack: 0.1 });
  }],
  blast: [1.4, 5, (s) => {
    const size = between(0.8, 1.2);
    s.hiss({ type: 'highpass', from: 3000, to: 900, for: 0.05, gain: 0.7 });
    s.tone({ from: 95 * size, to: 27, for: 0.65, gain: 1.1 });
    s.tone({ type: 'triangle', from: 210 * size, to: 40, for: 0.22, gain: 0.5 });
    s.hiss({ from: 2600 * size, to: 80, for: 0.8, gain: 0.9 });
    for (let k = 0; k < 9; k++) s.hiss({ type: 'bandpass', from: between(700, 2600), to: 500, at: 0.18 + k * 0.08 + between(0, 0.06), for: between(0.03, 0.07), gain: 0.26 * (1 - k / 11), q: 3 }); // rubble
  }],
  crash: [2.2, 2, (s) => {
    s.hiss({ type: 'highpass', from: 2600, to: 600, for: 0.08, gain: 0.7 });
    s.tone({ from: 70, to: 20, for: 1.2, gain: 1.3 });
    s.tone({ type: 'triangle', from: 150, to: 30, for: 0.4, gain: 0.7 });
    s.hiss({ from: 1800, to: 50, for: 1.4, gain: 1.1 });
    for (let k = 0; k < 16; k++) s.hiss({ type: 'bandpass', from: between(400, 2000), to: 350, at: 0.25 + k * 0.09 + between(0, 0.08), for: between(0.04, 0.1), gain: 0.34 * (1 - k / 18), q: 3 });
  }],
  pump: [2, 1, (s) => {
    for (let k = 0; k < 6; k++) {
      s.tone({ type: 'triangle', from: 95, to: 60, at: k * 0.3, for: 0.18, gain: 0.5 * (1 - k / 9) });
      s.hiss({ type: 'bandpass', from: 500, to: 1500, at: k * 0.3 + 0.1, for: 0.18, gain: 0.5 * (1 - k / 9), q: 1.2 });
    }
  }],
  // A cord let go: a creak, then the swish of the arm.
  sling: [0.6, 4, (s) => {
    const pitch = between(0.88, 1.14);
    s.tone({ type: 'sawtooth', from: 190 * pitch, to: 120, for: 0.09, gain: 0.16, cutoff: 900 });
    s.hiss({ type: 'bandpass', from: 500 * pitch, to: 2600 * pitch, at: 0.04, for: 0.2, gain: 0.9, attack: 0.09, q: 1.4 });
    s.tone({ from: 130 * pitch, to: 55, at: 0.15, for: 0.2, gain: 0.8 });
  }],
  // A stone into timber.
  thud: [0.9, 5, (s) => {
    const size = between(0.85, 1.2);
    s.tone({ from: 140 * size, to: 45, for: 0.28, gain: 1.1 });
    s.tone({ type: 'triangle', from: 420 * size, to: 180, for: 0.09, gain: 0.5 });
    s.hiss({ type: 'highpass', from: 2400, to: 1200, for: 0.04, gain: 0.6 });
    for (let k = 0; k < 6; k++) s.hiss({ type: 'bandpass', from: between(900, 2200), to: 700, at: 0.07 + k * 0.07 + between(0, 0.04), for: between(0.02, 0.05), gain: 0.4 * (1 - k / 8), q: 5 }); // splinters
  }],
  burn: [1.6, 3, (s) => {
    s.hiss({ type: 'bandpass', from: 300, to: 900, for: 0.5, gain: 0.9, attack: 0.12, q: 0.8 });
    s.hiss({ from: 700, to: 250, at: 0.2, for: 1.2, gain: 0.35, attack: 0.2 });
    for (let k = 0; k < 16; k++) s.hiss({ type: 'highpass', from: between(1800, 4200), to: 1500, at: 0.12 + k * 0.085 + between(0, 0.06), for: between(0.01, 0.03), gain: between(0.15, 0.5) * (1 - k / 20) });
  }],
  hornets: [2, 2, (s) => {
    s.hiss({ type: 'highpass', from: 1600, to: 700, for: 0.05, gain: 0.5 });
    for (let k = 0; k < 7; k++) {
      const f = between(150, 235);
      s.tone({ type: 'sawtooth', from: f, to: f * between(0.8, 1.25), at: k * 0.12, for: between(0.8, 1.1), gain: 0.1, attack: 0.2, cutoff: 1500 });
    }
  }],
  hides: [0.9, 1, (s) => {
    for (const at of [0, 0.16, 0.36]) {
      s.hiss({ from: 900, to: 180, at, for: 0.15, gain: 0.9, attack: 0.02 });
      s.tone({ from: 100, to: 55, at, for: 0.14, gain: 0.5 });
    }
    s.hiss({ type: 'highpass', from: 4000, to: 2200, at: 0.4, for: 0.4, gain: 0.2, attack: 0.08 });
  }],
  splash: [1, 3, (s) => {
    s.tone({ from: 120, to: 45, for: 0.3, gain: 0.5 });
    s.hiss({ type: 'bandpass', from: 600, to: 2400, for: 0.6, gain: 1.1, attack: 0.05, q: 0.8 });
    for (let k = 0; k < 5; k++) s.tone({ from: between(700, 1200), to: between(1300, 1900), at: 0.35 + k * 0.08, for: 0.05, gain: 0.07 }); // drops falling back
  }],
  // A second long and loudest at its end: it is started so that the end is the shell landing.
  incoming: [1, 2, (s) => {
    const top = between(1500, 1800);
    s.tone({ from: top, to: top * 0.42, for: 0.95, gain: 0.16, attack: 0.9 });
    s.hiss({ type: 'bandpass', from: top * 1.2, to: top * 0.5, for: 0.95, gain: 0.3, attack: 0.9, q: 7 });
  }],
  drowned: [1, 1, (s) => {
    s.hiss({ type: 'highpass', from: 5200, to: 1800, for: 0.7, gain: 0.25 });
    s.tone({ type: 'triangle', from: note(7), to: note(-5), for: 0.8, gain: 0.3 });
  }],
  // A bell over the water, struck once: partials out of tune with each other, the high ones dying first.
  saved: [2.8, 1, (s) => {
    s.hiss({ type: 'highpass', from: 5000, to: 3000, for: 0.03, gain: 0.25 });
    for (const [ratio, gain, long] of [[0.5, 0.12, 2.6], [1, 0.26, 2.2], [1.19, 0.1, 1.5], [1.5, 0.07, 1.2], [2, 0.15, 1], [2.74, 0.06, 0.6], [4.1, 0.04, 0.35]] as const) {
      s.tone({ from: note(12) * ratio, for: long, gain });
      s.tone({ from: note(12) * ratio * 1.003, for: long, gain: gain * 0.5 });
    }
  }],
  // Six crews at once: a shout of a drum, twice, rising.
  volley: [1, 2, (s) => {
    for (const [at, f] of [[0, 110], [0.13, 150], [0.26, 200]] as const) {
      s.tone({ from: f, to: f * 0.45, at, for: 0.2, gain: 0.8 });
      s.hiss({ type: 'bandpass', from: 1400, to: 500, at, for: 0.08, gain: 0.5, q: 2 });
    }
    s.tone({ type: 'sawtooth', from: note(0), to: note(7), at: 0.28, for: 0.3, gain: 0.14, attack: 0.05, cutoff: 1300 });
  }],
  // Stone pushed up through mud: a long groan, then the blocks knocking home.
  bank: [1.5, 2, (s) => {
    s.tone({ type: 'sawtooth', from: 48, to: 82, for: 0.9, gain: 0.5, attack: 0.3, cutoff: 260 });
    s.hiss({ from: 260, to: 900, for: 0.9, gain: 0.8, attack: 0.35 });
    for (let k = 0; k < 5; k++) s.tone({ from: between(120, 170), to: 58, at: 0.5 + k * 0.09, for: 0.14, gain: 0.6 });
  }],
  // Something polite and wrong: two bright notes, and the creak of an engine turning the other way.
  turncoats: [1.3, 2, (s) => {
    for (const [n, at] of [[19, 0], [18, 0.11], [12, 0.22]] as const) s.tone({ type: 'triangle', from: note(n), at, for: 0.3, gain: 0.2 });
    for (let k = 0; k < 7; k++) s.hiss({ type: 'bandpass', from: between(500, 760), to: 420, at: 0.2 + k * 0.06, for: 0.05, gain: 0.7, q: 9 });
    s.tone({ type: 'sawtooth', from: 210, to: 90, at: 0.2, for: 0.5, gain: 0.16, attack: 0.1, cutoff: 800 });
  }],
  // A second of cold light: glass, rising, and nothing under it.
  light: [1.5, 1, (s) => {
    for (const [ratio, gain] of [[1, 0.13], [1.5, 0.09], [2.01, 0.09], [3.02, 0.05]] as const) s.tone({ from: note(12) * ratio, to: note(17) * ratio, for: 1.1, gain, attack: 0.8 });
    s.hiss({ type: 'highpass', from: 5200, to: 7800, for: 1, gain: 0.12, attack: 0.85 });
  }],
  // The shot goes in and keeps going.
  lance: [1.6, 2, (s) => {
    s.hiss({ type: 'highpass', from: 6000, to: 1600, for: 0.12, gain: 0.9 });
    s.tone({ from: 1900, to: 110, for: 0.2, gain: 0.35 });
    for (const at of [0, 0.07, 0.14]) {
      s.tone({ from: 120, to: 34, at, for: 0.45, gain: 0.8 });
      s.hiss({ from: 2200, to: 140, at, for: 0.35, gain: 0.6 });
    }
    s.tone({ from: note(24), for: 1.2, gain: 0.05 });
  }],
  // Loose stones tipped out by the wall.
  stones: [0.9, 2, (s) => {
    for (let k = 0; k < 6; k++) {
      const f = between(480, 900);
      s.tone({ type: 'triangle', from: f, to: f * 0.6, at: k * 0.075 + between(0, 0.03), for: 0.06, gain: 0.4 * (1 - k / 9) });
      s.hiss({ type: 'bandpass', from: f * 3, to: f * 2, at: k * 0.075, for: 0.04, gain: 0.4 * (1 - k / 9), q: 3 });
    }
  }],
  // A new moon comes up: low voices one above the other, then a glint.
  moon: [3.6, 1, (s) => {
    for (const [n, at] of [[-24, 0], [-12, 0.3], [-5, 0.6], [0, 0.9], [4, 1.2]] as const) s.tone({ type: 'sawtooth', from: note(n), at, for: 3.4 - at, gain: 0.13, attack: 0.9, cutoff: 700 });
    for (const [n, at] of [[12, 1.5], [19, 1.65], [24, 1.8]] as const) s.tone({ from: note(n), at, for: 1.4, gain: 0.1 });
  }],
  'phase-build': [0.8, 1, (s) => s.tune([[0, 0], [4, 0.13], [7, 0.26]], 0.3)],
  'phase-barrage': [0.8, 1, (s) => {
    for (const [at, gain] of [[0, 0.5], [0.17, 0.35], [0.34, 0.65]] as const) {
      s.tone({ from: 130, to: 48, at, for: 0.26, gain });
      s.hiss({ from: 700, to: 200, at, for: 0.1, gain: gain * 0.3 });
    }
  }],
  // A horn over the water.
  'phase-tide': [2.2, 1, (s) => {
    for (const [f, gain] of [[note(-24), 0.32], [note(-17), 0.2], [note(-23.93), 0.25]] as const) s.tone({ type: 'sawtooth', from: f, for: 1.9, gain, attack: 0.25, cutoff: 460 });
  }],
  scored: [1, 1, (s) => s.tune([[0, 0], [4, 0.1], [7, 0.2], [12, 0.3]], 0.45)],
  scoreless: [1.1, 1, (s) => s.tune([[0, 0], [-2, 0.2], [-5, 0.4]], 0.5)],
  won: [1.8, 1, (s) => s.tune([[0, 0], [4, 0.14], [7, 0.28], [12, 0.42], [7, 0.6], [12, 0.72], [16, 0.72], [19, 0.72]], 0.9)],
  lost: [1.9, 1, (s) => s.tune([[3, 0], [0, 0.25], [-4, 0.5], [-9, 0.8], [-5, 0.8]], 0.9)],
  tick: [0.15, 1, (s) => s.tone({ type: 'triangle', from: 1150, to: 1050, for: 0.07, gain: 0.8 })],
  turn: [0.12, 1, (s) => s.tone({ type: 'triangle', from: 520, to: 700, for: 0.05, gain: 0.12 })],
  // Loops: every hit has died away by the end, so the seam is silent.
  drums: [4, 1, (s) => {
    for (let k = 0; k < 16; k++) {
      const at = k * 0.25;
      if ([0, 3, 6, 8, 11, 14, 15].includes(k)) {
        s.tone({ from: k % 8 === 0 ? 92 : 118, to: 44, at, for: 0.21, gain: k % 8 === 0 ? 0.8 : 0.45 });
        s.hiss({ from: 480, to: 160, at, for: 0.07, gain: 0.25 });
      }
      if (k % 2 === 1) s.hiss({ type: 'highpass', from: 6000, to: 5000, at, for: 0.04, gain: 0.05 });
    }
  }],
  pulse: [2, 1, (s) => {
    for (const [at, gain] of [[0, 0.8], [0.28, 0.5], [1, 0.8], [1.28, 0.5]] as const) s.tone({ from: 70, to: 38, at, for: 0.24, gain });
  }],
};

/** Noise whose end runs into its start, so a loop of it has no seam. */
function endless(seconds: number, sample: () => number): AudioBuffer {
  const n = seconds * RATE;
  const fade = RATE / 2;
  const raw = Float32Array.from({ length: n + fade }, sample);
  for (let i = 0; i < fade; i++) raw[i] = raw[i]! * Math.sqrt(i / fade) + raw[n + i]! * Math.sqrt(1 - i / fade);
  const buffer = new AudioBuffer({ length: n, sampleRate: RATE });
  buffer.copyToChannel(raw.subarray(0, n), 0);
  return buffer;
}

/** Noise through two one-pole filters: `low` and `high` are how fast each follows, 0 to 1. */
function coloured(low: number, high: number, gain: number): () => number {
  let [a, b] = [0, 0];
  return () => {
    a += ((Math.random() * 2 - 1) - a) * low;
    b += (a - b) * high;
    return (a - b) * gain;
  };
}

/** A wide open place's echo: decaying noise that loses its highs as it fades. */
function echo(): AudioBuffer {
  const n = Math.round(1.5 * RATE);
  const buffer = new AudioBuffer({ length: n, numberOfChannels: 2, sampleRate: RATE });
  for (const channel of [0, 1]) {
    let v = 0;
    buffer.copyToChannel(Float32Array.from({ length: n }, (_, i) => {
      const f = i / n;
      v += (Math.random() * 2 - 1 - v) * (0.5 * (1 - f) ** 2 + 0.03);
      return v * (1 - f) ** 3;
    }), channel);
  }
  return buffer;
}

export async function makeBank(): Promise<Bank> {
  const noise = new AudioBuffer({ length: RATE * 3, sampleRate: RATE });
  noise.copyToChannel(Float32Array.from({ length: RATE * 3 }, () => Math.random() * 2 - 1), 0);
  const takes = await Promise.all(Object.entries(RECIPES).map(async ([name, [seconds, count, recipe]]) => [name, await Promise.all(Array.from({ length: count }, () => {
    const ctx = new OfflineAudioContext(1, Math.ceil(seconds * RATE), RATE);
    recipe(new Synth(ctx, noise));
    return ctx.startRendering();
  }))] as const));
  return {
    ...(Object.fromEntries(takes) as Record<keyof typeof RECIPES, AudioBuffer[]>),
    sea: [endless(7, coloured(0.05, 0.004, 2.2))],
    wind: [endless(5, coloured(0.12, 0.04, 1.6))],
    echo: [echo()],
  };
}
