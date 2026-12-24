import type { View } from '../view.ts';
import { seaLevel, type Cue, type CueKind } from './cues.ts';
import { RATE, makeBank, type Bank } from './synth.ts';

type Game = NonNullable<View['game']>;

const MAX_VOICES = 32;
const VOLUME = 0.55;
const MUTED = 'tidewall-muted';
const NO_DRUMS = 'tidewall-no-drums';
const WHISTLE_S = 1;
/** How much of a sound the far shore sends back. */
const ECHO: Partial<Record<CueKind, number>> = { fire: 0.35, blast: 0.5, splash: 0.25, drowned: 0.4, saved: 0.5, moon: 0.5, 'phase-tide': 0.5, 'phase-barrage': 0.4, won: 0.3, lost: 0.3, scored: 0.2, scoreless: 0.2 };

interface Mixer { ctx: AudioContext; master: GainNode; echo: GainNode; sea: GainNode; wind: GainNode; drums: GainNode; pulse: GainNode }

export class Sound {
  muted = flag(MUTED);
  drums = !flag(NO_DRUMS);
  private readonly bank = makeBank();
  private takes: Bank | undefined;
  private mixer: Mixer | undefined;
  private started = false;
  private voices = 0;

  /** Browsers allow sound only after a click or a key press: call this from one. */
  unlock(): void {
    if (this.mixer !== undefined) {
      if (this.mixer.ctx.state === 'suspended') void this.mixer.ctx.resume().catch(() => {}); // the next press tries again
      return;
    }
    if (this.started) return;
    this.started = true;
    const ctx = new AudioContext({ sampleRate: RATE, latencyHint: 'interactive' });
    void this.bank.then((bank) => {
      this.takes = bank;
      this.mixer = this.wire(ctx, bank);
    });
  }

  private wire(ctx: AudioContext, bank: Bank): Mixer {
    const master = new GainNode(ctx, { gain: this.muted ? 0 : VOLUME });
    // The compressor lets a barrage's first milliseconds through; the curve rounds them off below 0.77.
    const curve = Float32Array.from({ length: 257 }, (_, i) => Math.tanh((i - 128) / 128));
    master.connect(new DynamicsCompressorNode(ctx, { threshold: -16, ratio: 5, attack: 0.003, release: 0.2 })).connect(new WaveShaperNode(ctx, { curve })).connect(ctx.destination);
    const echo = new GainNode(ctx);
    echo.connect(new ConvolverNode(ctx, { buffer: bank.echo[0]! })).connect(master);
    const loop = (buffer: AudioBuffer): GainNode => {
      const gain = new GainNode(ctx, { gain: 0 });
      const source = new AudioBufferSourceNode(ctx, { buffer, loop: true });
      source.connect(gain).connect(master);
      source.start();
      return gain;
    };
    return { ctx, master, echo, sea: loop(bank.sea[0]!), wind: loop(bank.wind[0]!), drums: loop(bank.drums[0]!), pulse: loop(bank.pulse[0]!) };
  }

  toggle(): void {
    this.muted = !this.muted;
    remember(MUTED, this.muted);
    this.fade('master', this.muted ? 0 : VOLUME, 0.03);
  }

  toggleDrums(): void {
    this.drums = !this.drums;
    remember(NO_DRUMS, !this.drums);
  }

  private fade(name: Exclude<keyof Mixer, 'ctx'>, level: number, seconds: number): void {
    if (this.mixer !== undefined) this.mixer[name].gain.setTargetAtTime(level, this.mixer.ctx.currentTime, seconds);
  }

  /** What is heard all the time: the sea, the wind of the harder levels, and the drums under a fight. */
  mood(game: Game, now: number): void {
    const swell = 1 + 0.35 * Math.sin(now / 1900) * Math.sin(now / 1130);
    this.fade('sea', 0.14 * seaLevel(game) * swell * (1 + game.level * 0.3), 0.5);
    this.fade('wind', game.level * 0.045 * (0.7 + 0.3 * Math.sin(now / 2700)), 0.8);
    const beating = this.drums && !game.paused;
    this.fade('drums', beating && game.phase === 2 ? 0.2 : 0, 0.25);
    this.fade('pulse', beating && game.phase === 3 ? 0.14 + 0.02 * Math.max(0, 8 - game.seconds) : 0, 0.3);
  }

  play(cue: Cue): void {
    const lands = cue.landsInS;
    const wait = lands === undefined ? 0 : lands - WHISTLE_S;
    this.start(cue.kind, cue.mine || cue.pan === 0 ? 1 : 0.6, cue.pan, Math.max(0, wait), Math.max(0, -wait));
  }

  /** The local player's piece turning: heard at once, not when the match confirms it. */
  turn(): void {
    this.start('turn', 1, 0);
  }

  private start(name: CueKind | 'turn', level: number, pan: number, after = 0, skip = 0): void {
    const { mixer, takes } = this;
    if (mixer === undefined || takes === undefined || this.muted || mixer.ctx.state !== 'running' || this.voices >= MAX_VOICES) return;
    const { ctx } = mixer;
    const choice = takes[name];
    const source = new AudioBufferSourceNode(ctx, { buffer: choice[Math.floor(Math.random() * choice.length)]! });
    const gain = new GainNode(ctx, { gain: level });
    const out = new StereoPannerNode(ctx, { pan });
    source.connect(gain).connect(out).connect(mixer.master);
    const sent = name === 'turn' ? undefined : ECHO[name];
    const send = sent === undefined ? undefined : new GainNode(ctx, { gain: sent });
    if (send !== undefined) out.connect(send).connect(mixer.echo);
    this.voices++;
    source.onended = () => {
      this.voices--;
      out.disconnect();
      send?.disconnect();
    };
    source.start(ctx.currentTime + after, skip);
  }
}

function flag(name: string): boolean {
  try {
    return localStorage.getItem(name) === '1';
  } catch {
    return false;
  }
}

function remember(name: string, on: boolean): void {
  try {
    localStorage.setItem(name, on ? '1' : '0');
  } catch {
    // Storage is off: the choice lasts until the page closes.
  }
}
