import type { Cue, CueKind } from './cues.ts';

/** Every sound is made here from noise and oscillators: there are no audio files. */

const MAX_VOICES = 28;
const VOLUME = 0.75;
const STORE = 'tidewall-muted';

interface Tone { type?: OscillatorType; from: number; to?: number; at?: number; for: number; gain: number; attack?: number; cutoff?: number }
interface Noise { type?: BiquadFilterType; from: number; to: number; at?: number; for: number; gain: number; attack?: number; q?: number }

/** A frequency `n` semitones from A3. */
const note = (n: number): number => 220 * 2 ** (n / 12);

export class Sound {
  muted = readMuted();
  private ctx: AudioContext | undefined;
  private master!: GainNode;
  private sea!: GainNode;
  private noise!: AudioBuffer;
  private voices = 0;

  /** Browsers allow sound only after a click or a key press: call this from one. */
  unlock(): void {
    if (this.ctx !== undefined) {
      if (this.ctx.state === 'suspended') void this.ctx.resume().catch(() => {}); // the next press tries again
      return;
    }
    const ctx = new AudioContext();
    this.ctx = ctx;
    this.master = new GainNode(ctx, { gain: this.muted ? 0 : VOLUME });
    // The compressor lets a barrage's first milliseconds through; the curve rounds them off below 0.77.
    const curve = Float32Array.from({ length: 257 }, (_, i) => Math.tanh((i - 128) / 128));
    this.master.connect(new DynamicsCompressorNode(ctx, { threshold: -16, ratio: 5, attack: 0.003, release: 0.2 })).connect(new WaveShaperNode(ctx, { curve })).connect(ctx.destination);
    this.noise = ctx.createBuffer(1, ctx.sampleRate * 3, ctx.sampleRate);
    const samples = this.noise.getChannelData(0);
    for (let i = 0; i < samples.length; i++) samples[i] = Math.random() * 2 - 1;
    this.startSea(ctx);
  }

  toggle(): void {
    this.muted = !this.muted;
    try {
      localStorage.setItem(STORE, this.muted ? '1' : '0');
    } catch {
      // Storage is off: the choice lasts until the page closes.
    }
    if (this.ctx !== undefined) this.master.gain.setTargetAtTime(this.muted ? 0 : VOLUME, this.ctx.currentTime, 0.03);
  }

  setSea(level: number): void {
    if (this.ctx !== undefined) this.sea.gain.setTargetAtTime(level * 0.4, this.ctx.currentTime, 0.6);
  }

  play(cue: Cue): void {
    if (this.ctx === undefined || this.muted || this.ctx.state !== 'running') return;
    const out = new StereoPannerNode(this.ctx, { pan: cue.pan });
    const level = new GainNode(this.ctx, { gain: cue.mine || cue.pan === 0 ? 1 : 0.6 });
    level.connect(out).connect(this.master);
    this[SOUNDS[cue.kind]](level);
  }

  /** The local player's piece turning: heard at once, not when the match confirms it. */
  turn(): void {
    if (this.ctx === undefined || this.muted) return;
    this.tone(this.master, { type: 'triangle', from: 520, to: 700, for: 0.05, gain: 0.12 });
  }

  build(out: AudioNode): void {
    const pitch = 0.9 + Math.random() * 0.2;
    this.tone(out, { from: 170 * pitch, to: 62, for: 0.18, gain: 1.3 });
    this.hiss(out, { from: 1500 * pitch, to: 300, for: 0.1, gain: 1 });
    this.hiss(out, { type: 'bandpass', from: 2600, to: 1400, at: 0.05, for: 0.08, gain: 0.12, q: 2 });
  }

  mortar(out: AudioNode): void {
    for (const [at, f] of [[0, 310], [0.09, 235]] as const) {
      this.tone(out, { type: 'square', from: f, to: f * 0.9, at, for: 0.12, gain: 0.12, cutoff: 1800 });
      this.hiss(out, { type: 'bandpass', from: 3200, to: 2400, at, for: 0.05, gain: 0.3, q: 4 });
    }
    this.tone(out, { from: 110, to: 60, at: 0.09, for: 0.2, gain: 0.5 });
  }

  fire(out: AudioNode): void {
    this.tone(out, { from: 150, to: 38, for: 0.36, gain: 1.3 });
    this.hiss(out, { from: 1800, to: 120, for: 0.36, gain: 1 });
    this.tone(out, { type: 'triangle', from: 900, to: 420, at: 0.08, for: 0.5, gain: 0.035, attack: 0.1 }); // the shell leaving
  }

  blast(out: AudioNode): void {
    const size = 0.85 + Math.random() * 0.3;
    this.tone(out, { from: 95 * size, to: 27, for: 0.6, gain: 1 });
    this.hiss(out, { from: 2600 * size, to: 80, for: 0.75, gain: 0.85 });
    for (let k = 0; k < 4; k++) this.hiss(out, { type: 'bandpass', from: 900 + Math.random() * 1500, to: 600, at: 0.22 + k * 0.07 + Math.random() * 0.05, for: 0.05, gain: 0.16, q: 3 }); // rubble
  }

  splash(out: AudioNode): void {
    this.tone(out, { from: 120, to: 45, for: 0.3, gain: 0.5 });
    this.hiss(out, { type: 'bandpass', from: 600, to: 2400, for: 0.6, gain: 1.1, attack: 0.05, q: 0.8 });
  }

  drowned(out: AudioNode): void {
    this.hiss(out, { type: 'highpass', from: 5200, to: 1800, for: 0.7, gain: 0.25 });
    this.tone(out, { type: 'triangle', from: note(7), to: note(-5), for: 0.8, gain: 0.3 });
  }

  phaseBuild(out: AudioNode): void {
    this.tune(out, [[0, 0], [4, 0.13], [7, 0.26]], 0.3);
  }

  phaseBarrage(out: AudioNode): void {
    for (const [at, gain] of [[0, 0.5], [0.17, 0.35], [0.34, 0.65]] as const) {
      this.tone(out, { from: 130, to: 48, at, for: 0.26, gain });
      this.hiss(out, { from: 700, to: 200, at, for: 0.1, gain: gain * 0.3 });
    }
  }

  phaseTide(out: AudioNode): void {
    for (const [f, gain] of [[note(-24), 0.32], [note(-17), 0.2], [note(-23.93), 0.25]] as const) this.tone(out, { type: 'sawtooth', from: f, for: 1.9, gain, attack: 0.25, cutoff: 460 });
  }

  scored(out: AudioNode): void {
    this.tune(out, [[0, 0], [4, 0.1], [7, 0.2], [12, 0.3]], 0.45);
  }

  scoreless(out: AudioNode): void {
    this.tune(out, [[0, 0], [-2, 0.2], [-5, 0.4]], 0.5);
  }

  won(out: AudioNode): void {
    this.tune(out, [[0, 0], [4, 0.14], [7, 0.28], [12, 0.42], [7, 0.6], [12, 0.72], [16, 0.72], [19, 0.72]], 0.9);
  }

  lost(out: AudioNode): void {
    this.tune(out, [[3, 0], [0, 0.25], [-4, 0.5], [-9, 0.8], [-5, 0.8]], 0.9);
  }

  tick(out: AudioNode): void {
    this.tone(out, { type: 'triangle', from: 1150, to: 1050, for: 0.07, gain: 0.8 });
  }

  /** Plucked notes, as [semitones from A3, seconds from now]. */
  private tune(out: AudioNode, notes: readonly (readonly [number, number])[], length: number): void {
    for (const [n, at] of notes) {
      this.tone(out, { type: 'triangle', from: note(n), at, for: length, gain: 0.26 });
      this.tone(out, { from: note(n + 12), at, for: length * 0.6, gain: 0.08 });
    }
  }

  private tone(out: AudioNode, t: Tone): void {
    const ctx = this.ctx!;
    const start = ctx.currentTime + (t.at ?? 0);
    const osc = new OscillatorNode(ctx, { type: t.type ?? 'sine', frequency: t.from });
    osc.frequency.setValueAtTime(t.from, start);
    if (t.to !== undefined) osc.frequency.exponentialRampToValueAtTime(t.to, start + t.for);
    const shaped = t.cutoff === undefined ? osc : osc.connect(new BiquadFilterNode(ctx, { type: 'lowpass', frequency: t.cutoff }));
    this.voice(osc, shaped, out, start, t);
  }

  private hiss(out: AudioNode, n: Noise): void {
    const ctx = this.ctx!;
    const start = ctx.currentTime + (n.at ?? 0);
    const source = new AudioBufferSourceNode(ctx, { buffer: this.noise, loop: true, loopStart: Math.random() * 2, loopEnd: 3 });
    const filter = new BiquadFilterNode(ctx, { type: n.type ?? 'lowpass', frequency: n.from, Q: n.q ?? 0.7 });
    filter.frequency.setValueAtTime(n.from, start);
    filter.frequency.exponentialRampToValueAtTime(n.to, start + n.for);
    this.voice(source, source.connect(filter), out, start, n);
  }

  /** Plays one source under an envelope, and drops it when a barrage has too many going. */
  private voice(source: AudioScheduledSourceNode, shaped: AudioNode, out: AudioNode, start: number, v: { for: number; gain: number; attack?: number }): void {
    if (this.voices >= MAX_VOICES) return;
    this.voices++;
    const envelope = new GainNode(this.ctx!, { gain: 0 });
    envelope.gain.setValueAtTime(0.0001, start);
    envelope.gain.exponentialRampToValueAtTime(v.gain, start + (v.attack ?? 0.004));
    // To a thirtieth, about 30 dB down, and then out: a fall to silence itself sounds clipped short.
    envelope.gain.exponentialRampToValueAtTime(v.gain / 30, start + v.for);
    envelope.gain.linearRampToValueAtTime(0, start + v.for + 0.03);
    shaped.connect(envelope).connect(out);
    source.onended = () => {
      this.voices--;
      envelope.disconnect();
    };
    source.start(start);
    source.stop(start + v.for + 0.04);
  }

  /** Two bands of noise that swell out of step, so the sea never repeats audibly. */
  private startSea(ctx: AudioContext): void {
    this.sea = new GainNode(ctx, { gain: 0 });
    this.sea.connect(this.master);
    for (const [frequency, rate, depth] of [[340, 0.11, 0.35], [900, 0.073, 0.18]] as const) {
      const source = new AudioBufferSourceNode(ctx, { buffer: this.noise, loop: true });
      const swell = new GainNode(ctx, { gain: depth });
      const lfo = new OscillatorNode(ctx, { frequency: rate });
      lfo.connect(new GainNode(ctx, { gain: depth * 0.6 })).connect(swell.gain);
      source.connect(new BiquadFilterNode(ctx, { type: 'lowpass', frequency })).connect(swell).connect(this.sea);
      source.start();
      lfo.start();
    }
  }
}

const SOUNDS = {
  build: 'build', mortar: 'mortar', fire: 'fire', blast: 'blast', splash: 'splash', drowned: 'drowned',
  'phase-build': 'phaseBuild', 'phase-barrage': 'phaseBarrage', 'phase-tide': 'phaseTide',
  scored: 'scored', scoreless: 'scoreless', won: 'won', lost: 'lost', tick: 'tick',
} as const satisfies Record<CueKind, string>;

function readMuted(): boolean {
  try {
    return localStorage.getItem(STORE) === '1';
  } catch {
    return false;
  }
}
