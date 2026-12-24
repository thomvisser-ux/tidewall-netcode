import { ByteReader, ByteWriter, ProtocolError } from '../../ts/src/core/bytes.ts';
import { hashState } from '../../ts/src/lockstep/server.ts';
import { FeedError, FeedWriter, decodeFeed, encodeState } from './feed.ts';
import { PHASE_TICKS, Phase, TICK_RATE, tideSim, type TideInput, type TideState } from './sim.ts';

/** Recording a match, reading it back, and playing it at any speed from any point. */

const MAGIC = new TextEncoder().encode('TWR1');
const SIM_ID_BYTES = 32;
/** An hour. A match is six minutes, and pauses count. */
export const MAX_REPLAY_TICKS = 3600 * TICK_RATE;
export const MAX_REPLAY_BYTES = 4 * 1024 * 1024;
const MAX_PART_BYTES = 16_384;
const ROWS_A_PART = 20;
/** Less than this is a match given up at once, not worth a file. */
const MIN_TICKS = 20 * TICK_RATE;
const KEYFRAME_EVERY = 100;

/** Watches a host's ticks and hands over each match as a replay file when it ends. */
export class Recorder {
  private readonly simId: Uint8Array;
  private readonly save: (file: Uint8Array) => void;
  private parts: Uint8Array[] = [];
  private ticks = 0;
  private writer: FeedWriter | undefined;

  constructor(simId: Uint8Array, save: (file: Uint8Array) => void) {
    [this.simId, this.save] = [simId, save];
  }

  tick(tick: number, row: readonly TideInput[], s: TideState): void {
    if (s.phase === Phase.Build && s.round === 1 && s.left === PHASE_TICKS[Phase.Build] && !s.paused) {
      this.finish();
      this.parts = [encodeState(s, tick)];
      this.ticks = 0;
      this.writer = new FeedWriter(ROWS_A_PART, (part) => this.parts.push(part));
      return;
    }
    if (this.writer === undefined) return;
    this.writer.tick(tick, row, s);
    if (++this.ticks < MAX_REPLAY_TICKS && s.phase !== Phase.Over) return;
    this.writer.flush(s);
    this.finish();
  }

  /** Ends the recording here: the match is over, another begins, or the host closes. */
  finish(): void {
    this.writer?.flush();
    this.writer = undefined;
    const { parts } = this;
    this.parts = [];
    if (parts.length === 0 || this.ticks < MIN_TICKS) return;
    const w = new ByteWriter(65_536).bytes(MAGIC).bytes(this.simId);
    for (const part of parts) w.varBytes(part);
    this.save(w.finish());
  }
}

/** A match read back, played through once to prove it, and ready to be shown from any point. */
export interface Replay {
  rows: readonly TideInput[][];
  /** The tick before the first row. */
  startTick: number;
  /** The serialized state before row k * KEYFRAME_EVERY. */
  keyframes: readonly Uint8Array[];
  /** How many rows are in at each position: paused time has no positions. */
  shown: readonly number[];
  marks: readonly { at: number; phase: number; round: number }[];
}

/** Throws FeedError, and nothing else, for a file that is not a replay of these rules. */
export function readReplay(file: Uint8Array, simId: Uint8Array): Replay {
  if (file.length > MAX_REPLAY_BYTES) throw new FeedError('too_long', `a replay of ${file.length} bytes`);
  const rows: TideInput[][] = [];
  const hashes = new Map<number, number>();
  let start: { tick: number; state: TideState } | undefined;
  try {
    const r = new ByteReader(file);
    if (!Buffer.from(r.bytes(MAGIC.length)).equals(MAGIC)) throw new FeedError('malformed', 'this is not a Tidewall replay');
    if (!Buffer.from(r.bytes(SIM_ID_BYTES)).equals(simId)) throw new FeedError('other_rules', 'this match was recorded by a version of Tidewall with other rules');
    while (r.remaining > 0) {
      const m = decodeFeed(r.varBytes(MAX_PART_BYTES));
      if (m.kind === 'state') {
        if (start !== undefined) throw new FeedError('malformed', 'a second state');
        start = { tick: m.tick, state: m.state };
        continue;
      }
      if (start === undefined || m.first !== start.tick + 1 + rows.length || m.rows[0]!.length !== start.state.players.length) throw new FeedError('gap', `rows at tick ${m.first} do not follow`);
      rows.push(...m.rows);
      if (rows.length > MAX_REPLAY_TICKS) throw new FeedError('too_long', 'a replay of over an hour');
      if (m.hash !== null) hashes.set(rows.length, m.hash);
    }
  } catch (e) {
    if (e instanceof ProtocolError) throw new FeedError('malformed', e.message);
    throw e;
  }
  if (start === undefined || rows.length === 0) throw new FeedError('malformed', 'an empty replay');

  const s = start.state;
  const keyframes: Uint8Array[] = [];
  const shown = [0];
  const marks = [{ at: 0, phase: s.phase as number, round: s.round }];
  rows.forEach((row, i) => {
    if (i % KEYFRAME_EVERY === 0) keyframes.push(bytesOf(s));
    tideSim.step(s, row, start.tick + 1 + i);
    const hash = hashes.get(i + 1);
    if (hash !== undefined && hash !== hashState(tideSim, s)) throw new FeedError('diverged', `the replay goes another way at tick ${i + 1}`);
    if (s.paused) return;
    shown.push(i + 1);
    const last = marks.at(-1)!;
    if (last.phase !== s.phase) marks.push({ at: shown.length - 1, phase: s.phase, round: s.round });
  });
  return { rows, startTick: start.tick, keyframes, shown, marks };
}

function bytesOf(s: TideState): Uint8Array {
  const w = new ByteWriter(4096);
  tideSim.serialize(s, w);
  return w.finish();
}

export const SPEEDS = [0.5, 1, 2, 4, 8] as const;

export class Playback {
  readonly replay: Replay;
  state: TideState;
  position = 0;
  playing = true;
  speed: number = 1;
  /** Counts the jumps: what is on screen after one did not follow from what was. */
  jumps = 0;
  private row = 0;
  private at: number;
  private readonly now: () => number;

  constructor(replay: Replay, now: () => number) {
    [this.replay, this.now, this.at] = [replay, now, now()];
    this.state = this.load(0);
  }

  get length(): number {
    return this.replay.shown.length - 1;
  }

  get tick(): number {
    return this.replay.startTick + this.row;
  }

  /** Moves on to where the clock says it should be. */
  update(): void {
    const now = this.now();
    const tickMs = 1000 / TICK_RATE / this.speed;
    if (!this.playing) {
      this.at = now;
      return;
    }
    const due = Math.floor((now - this.at) / tickMs);
    if (due <= 0) return;
    this.at += due * tickMs;
    this.position = Math.min(this.length, this.position + due);
    this.runTo(this.replay.shown[this.position]!);
    if (this.position === this.length) this.playing = false;
  }

  toggle(): void {
    if (!this.playing && this.position === this.length) this.seek(0);
    this.playing = !this.playing;
    this.at = this.now();
  }

  seek(position: number): void {
    this.position = Math.max(0, Math.min(this.length, position));
    const row = this.replay.shown[this.position]!;
    // A frame at the very end of the rows would have no key of its own.
    const key = Math.min(this.replay.keyframes.length - 1, Math.floor(row / KEYFRAME_EVERY));
    this.state = this.load(key);
    this.runTo(row);
    this.at = this.now();
    this.jumps++;
  }

  setSpeed(speed: number): void {
    this.update();
    [this.speed, this.at] = [speed, this.now()];
  }

  private load(key: number): TideState {
    this.row = key * KEYFRAME_EVERY;
    return tideSim.deserialize(new ByteReader(this.replay.keyframes[key]!));
  }

  private runTo(row: number): void {
    for (; this.row < row; this.row++) tideSim.step(this.state, this.replay.rows[this.row]!, this.replay.startTick + 1 + this.row);
  }
}
