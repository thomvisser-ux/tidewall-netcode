import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { TickBuffer } from '../core/ring.ts';
import { encodeRun } from '../core/runs.ts';
import { type DeterministicSimulation, type LinkStats, type MessageLink, type Tick } from '../core/types.ts';
import { DecayingMax, FixedStepClock } from '../time/clock.ts';
import { LockstepMsg, MAX_INPUTS_PER_MESSAGE, StateReason, decodeConfirm, decodeState, type ConfirmMessage, type StateMessage } from './messages.ts';
import { hashState } from './server.ts';

/**
 * Predict-and-rollback lockstep client.
 *
 * Holds two states:
 *  - `confirmed`: advanced only by server-committed input rows; always correct.
 *  - `predicted`: runs ahead to `localTick` using the local player's real inputs and each
 *    remote player's last confirmed input.
 * When a confirmed row differs from the row used for prediction, `predicted` is rebuilt
 * from `confirmed`. When predictions match, which is most of the time since inputs are
 * sticky, no re-simulation happens at all.
 *
 * Timing: the client runs ahead of the server's commit head by its own RTT plus a jitter
 * margin, so its inputs arrive before their tick is committed. The lead is steered by
 * gently scaling tick speed and is computed from this client's link alone, so a
 * high-latency client just leads further (and rolls back more) without affecting others.
 * If it cannot keep up, its inputs are merged late by the server and it alone feels the delay.
 */

export interface LockstepClientOptions<S, I> {
  sim: DeterministicSimulation<S, I>;
  link: MessageLink;
  linkStats: () => LinkStats;
  /** Ticks between sampling an input and applying it; trades input lag for fewer rollbacks. */
  inputDelayTicks?: number;
  /** Cap on unconfirmed ticks; bounds rollback cost. Defaults to one second. */
  maxPredictionTicks?: number;
}

export interface LockstepClientStats {
  rollbacks: number;
  maxRollbackDepth: number;
  resyncs: number;
  catchUpTicks: number;
  heldTicks: number;
  predictionDepth: number;
  leadErrorTicks: number;
}

const HISTORY = 512;
const HASH_REPEATS = 3;
const INPUT_HEARTBEAT_MS = 50;

export class LockstepClient<S, I> {
  slot = -1;
  playerCount = 0;
  tickRate = 0;
  confirmedTick: Tick = -1;
  localTick: Tick = -1;
  readonly stats: LockstepClientStats = {
    rollbacks: 0,
    maxRollbackDepth: 0,
    resyncs: 0,
    catchUpTicks: 0,
    heldTicks: 0,
    predictionDepth: 0,
    leadErrorTicks: 0,
  };

  protected readonly sim: DeterministicSimulation<S, I>;
  protected readonly link: MessageLink;
  protected readonly linkStats: () => LinkStats;
  private readonly inputDelay: number;
  private readonly maxPredictionOption: number | undefined;
  private maxPrediction = 0;
  protected hashInterval = 1;
  protected started = false;
  private clock: FixedStepClock | undefined;

  protected confirmed: S | undefined;
  private predicted: S | undefined;
  protected lastConfirmedInputs: I[] = [];
  protected readonly pendingConfirm = new Map<Tick, I[]>();
  protected readonly localInputs = new TickBuffer<I>(HISTORY);
  private readonly usedInputs = new TickBuffer<I[]>(HISTORY);
  protected highestInputTick: Tick = -1;
  protected lastOwnInput: I;
  protected serverAckedInputTick: Tick = -1;
  protected readonly headOffset = new DecayingMax(20);
  protected pendingHash: { tick: Tick; value: number; sendsLeft: number } | undefined;
  private lastInputSendAt = -Infinity;

  constructor(o: LockstepClientOptions<S, I>) {
    this.sim = o.sim;
    this.link = o.link;
    this.linkStats = o.linkStats;
    this.inputDelay = o.inputDelayTicks ?? 1;
    this.maxPredictionOption = o.maxPredictionTicks;
    this.lastOwnInput = o.sim.neutralInput;
  }

  get isStarted(): boolean {
    return this.started;
  }

  /** Predicted state for rendering. Never feed it back into anything authoritative. */
  get state(): S | undefined {
    return this.predicted;
  }

  get confirmedState(): S | undefined {
    return this.confirmed;
  }

  receive(payload: Uint8Array, now: number): void {
    const r = new ByteReader(payload);
    const type = r.u8();
    if (type === LockstepMsg.State) this.onState(r, now);
    else if (type === LockstepMsg.Confirm) this.onConfirm(r, now);
    else throw new ProtocolError(`unexpected lockstep message ${type}`);
  }

  update(now: number, sampleInput: () => I): void {
    if (!this.started) return;
    const clock = this.clock!;
    const stepMs = clock.stepMs;
    const offset = this.headOffset.get(now);
    let error = 0;
    if (offset !== undefined) {
      const { rttMs, rttVarMs } = this.linkStats();
      const margin = Math.max(2 * rttVarMs, stepMs / 2) + stepMs;
      // Head now ≈ (now + offset + rtt/2)/step; our input needs another rtt/2 to arrive.
      const target = (now + offset + rttMs + margin) / stepMs + 1 - this.inputDelay;
      error = target - this.localTick;
    }
    clock.timeScale = 1 + Math.max(-0.25, Math.min(0.25, error * 0.05));
    let steps = clock.advance(now);
    if (error > 8) {
      const extra = Math.min(Math.floor(error) - 2, 30);
      steps += extra;
      this.stats.catchUpTicks += extra;
    } else if (error < -8) {
      this.stats.heldTicks += steps;
      steps = 0;
    }
    const room = Math.max(0, this.maxPrediction - (this.localTick - this.confirmedTick));
    if (steps > room) {
      this.stats.heldTicks += steps - room;
      steps = room;
    }
    for (let i = 0; i < steps; i++) this.advanceLocal(sampleInput);

    this.stats.leadErrorTicks = error;
    this.stats.predictionDepth = this.localTick - this.confirmedTick;
    if (steps > 0 || now - this.lastInputSendAt >= INPUT_HEARTBEAT_MS) {
      this.sendInputs();
      this.lastInputSendAt = now;
    }
  }

  /** Test hook: mutate both states as a cosmic-ray/nondeterminism bug would. */
  corruptForTesting(mutate: (state: S) => void): void {
    if (this.confirmed) mutate(this.confirmed);
    if (this.predicted) mutate(this.predicted);
  }

  protected onState(r: ByteReader, now: number): void {
    this.applyState(decodeState(this.sim, r), now);
  }

  /** A decoded State, of either wire version. */
  protected applyState({ reason, slot, playerCount, tickRate, hashInterval, tick, lastInputs, state }: StateMessage<S, I>, now: number): void {
    if (reason === StateReason.Start || !this.started) {
      this.slot = slot;
      this.playerCount = playerCount;
      this.tickRate = tickRate;
      this.hashInterval = hashInterval;
      this.maxPrediction = Math.min(HISTORY / 2, this.maxPredictionOption ?? tickRate);
      this.clock = new FixedStepClock(tickRate, 4);
      this.localTick = tick;
      this.highestInputTick = tick;
      this.localInputs.clear();
      this.usedInputs.clear();
      this.pendingConfirm.clear(); // a new timeline: its rows may even have another player count
      this.started = true;
    } else {
      this.stats.resyncs++;
    }
    this.confirmed = state;
    this.confirmedTick = tick;
    this.lastConfirmedInputs = lastInputs;
    for (const t of this.pendingConfirm.keys()) if (t <= tick) this.pendingConfirm.delete(t);
    if (this.pendingHash && this.pendingHash.tick <= tick) this.pendingHash = undefined;
    this.sampleHead((tick * 1000) / tickRate - now, now);
    this.rollback();
    this.applyConfirmed();
  }

  /** One sample of the head's clock offset. */
  protected sampleHead(v: number, now: number): void {
    this.headOffset.sample(v, now);
  }

  protected onConfirm(r: ByteReader, now: number): void {
    if (!this.started) return;
    this.applyConfirm(decodeConfirm(this.sim.input, r, this.playerCount), now);
  }

  /** A decoded Confirm, of either wire version. */
  protected applyConfirm({ highestInputTick, head, start, rows }: ConfirmMessage<I>, now: number): void {
    const count = rows.length;

    if (highestInputTick > this.serverAckedInputTick) this.serverAckedInputTick = highestInputTick;
    this.sampleHead((head * 1000) / this.tickRate - now, now);
    for (let i = 0; i < count; i++) {
      const t = start + i;
      if (t > this.confirmedTick && t <= this.confirmedTick + HISTORY / 2) this.pendingConfirm.set(t, rows[i]!);
    }
    this.applyConfirmed();
  }

  protected applyConfirmed(): void {
    const confirmed = this.confirmed!;
    let mispredicted = false;
    for (let row = this.pendingConfirm.get(this.confirmedTick + 1); row; row = this.pendingConfirm.get(this.confirmedTick + 1)) {
      const t = this.confirmedTick + 1;
      this.pendingConfirm.delete(t);
      if (!mispredicted) {
        const used = t <= this.localTick ? this.usedInputs.get(t) : undefined;
        mispredicted = !used || !rowsEqual(this.sim, used, row);
      }
      this.sim.step(confirmed, row, t);
      this.confirmedTick = t;
      this.lastConfirmedInputs = row;
      if (t % this.hashInterval === 0) {
        this.pendingHash = { tick: t, value: hashState(this.sim, confirmed), sendsLeft: HASH_REPEATS };
      }
    }
    if (mispredicted) this.rollback();
  }

  protected rollback(): void {
    const depth = this.localTick - this.confirmedTick;
    if (this.localTick < this.confirmedTick) this.localTick = this.confirmedTick;
    this.predicted = cloneState(this.sim, this.confirmed!);
    for (let t = this.confirmedTick + 1; t <= this.localTick; t++) this.stepPredicted(t);
    this.stats.rollbacks++;
    if (depth > this.stats.maxRollbackDepth) this.stats.maxRollbackDepth = depth;
  }

  private advanceLocal(sampleInput: () => I): void {
    const t = this.localTick + 1;
    this.fillInputsThrough(t + this.inputDelay - 1);
    const input = sampleInput();
    this.localInputs.set(t + this.inputDelay, input);
    this.highestInputTick = Math.max(this.highestInputTick, t + this.inputDelay);
    this.lastOwnInput = input;
    this.stepPredicted(t);
    this.localTick = t;
  }

  /** Ticks skipped by catch-up or joins repeat the last input, and that same value is what gets sent. */
  private fillInputsThrough(tick: Tick): void {
    for (let t = Math.max(this.highestInputTick + 1, 0); t <= tick; t++) this.localInputs.set(t, this.lastOwnInput);
    if (tick > this.highestInputTick) this.highestInputTick = tick;
  }

  private stepPredicted(t: Tick): void {
    const row = new Array<I>(this.playerCount);
    for (let p = 0; p < this.playerCount; p++) {
      row[p] = p === this.slot ? (this.localInputs.get(t) ?? this.lastOwnInput) : (this.lastConfirmedInputs[p] ?? this.sim.neutralInput);
    }
    this.usedInputs.set(t, row);
    this.sim.step(this.predicted!, row, t);
  }

  protected sendInputs(): void {
    const newest = this.highestInputTick;
    const start = Math.max(this.serverAckedInputTick + 1, newest - MAX_INPUTS_PER_MESSAGE + 1, 0);
    const inputs: I[] = [];
    for (let t = start; t <= newest; t++) inputs.push(this.localInputs.get(t) ?? this.lastOwnInput);
    const w = new ByteWriter(128).u8(LockstepMsg.Inputs).varU(this.confirmedTick + 1).varU(start).varU(inputs.length);
    encodeRun(this.sim.input, w, inputs);
    const hash = this.pendingHash;
    w.bool(hash !== undefined);
    if (hash) {
      w.varU(hash.tick).u32(hash.value);
      if (--hash.sendsLeft === 0) this.pendingHash = undefined;
    }
    this.link.sendUnreliable(w.finish());
  }
}

function rowsEqual<S, I>(sim: DeterministicSimulation<S, I>, a: readonly I[], b: readonly I[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (!sim.input.equals(a[i]!, b[i]!)) return false;
  return true;
}

function cloneState<S, I>(sim: DeterministicSimulation<S, I>, state: S): S {
  const w = new ByteWriter(4096);
  sim.serialize(state, w);
  return sim.deserialize(new ByteReader(w.finish()));
}
