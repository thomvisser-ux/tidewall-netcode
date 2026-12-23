import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { TickBuffer } from '../core/ring.ts';
import { encodeRun } from '../core/runs.ts';
import type { Codec, MessageLink, Tick } from '../core/types.ts';
import { DecayingMax, FixedStepClock } from '../time/clock.ts';
import { MAX_INPUTS_PER_PACKET, MAX_INPUT_SEQ } from './server.ts';
import {
  EMPTY_WORLD,
  MAX_ENTITIES_PER_SNAPSHOT,
  ReplicationMsg,
  decodeEntity,
  validateSchema,
  type EntitySchema,
  type EntityState,
  type World,
} from './snapshot.ts';

/**
 * Replication client: snapshot reconstruction, adaptive interpolation, and client-side
 * prediction with server reconciliation.
 *
 *  - Remote entities render slightly in the past (interpolation delay), sized from this
 *    client's measured jitter so they stay smooth without adding more delay than needed.
 *  - The locally controlled state is predicted by replaying un-acknowledged inputs on top
 *    of every authoritative snapshot, so local controls respond instantly and mispredictions
 *    converge on the next snapshot.
 */

export interface PredictionModel<P, I> {
  /** Extracts the predicted subset (e.g. the local avatar) from an authoritative world. */
  fromWorld(world: World): P | undefined;
  /** Must mirror the server's applyInput + step for this subset. */
  apply(state: P, input: I): void;
}

export interface RenderedEntity {
  type: number;
  /** Quantized field units, interpolated (fractional). */
  values: Float64Array;
}

export interface ReplicationClientOptions<I, P> {
  schema: EntitySchema;
  input: Codec<I>;
  link: MessageLink;
  predictor?: PredictionModel<P, I>;
  /** Per-type custom interpolation (e.g. angle wrap). Default: linear on every field. */
  blend?: (type: number, a: Int32Array, b: Int32Array, t: number, out: Float64Array) => void;
}

export interface ReplicationClientStatsView {
  snapshotsReceived: number;
  missingBaseline: number;
  reconciliations: number;
  heldFrames: number;
  interpolationDelayTicks: number;
  /** Unacknowledged inputs replayed on top of the newest snapshot (the prediction's depth). */
  predictionDepth: number;
  /** Unacknowledged inputs a full pending buffer (MAX_PENDING_INPUTS) evicted, oldest first (M2PREP-C4). */
  inputsEvicted: number;
  /** Snapshots dropped because they are WORLD_HISTORY or more ticks older than the newest (review M2-WP3 A). */
  snapshotsStale: number;
}

export const WORLD_HISTORY = 128;
const TIMELINE_LENGTH = 32;
const MAX_PENDING_INPUTS = 256;

export class ReplicationClient<I, P = never> {
  tickRate = 0;
  snapshotEvery = 1;
  latestTick: Tick = -1;
  predicted: P | undefined;
  readonly stats: ReplicationClientStatsView = {
    snapshotsReceived: 0,
    missingBaseline: 0,
    reconciliations: 0,
    heldFrames: 0,
    interpolationDelayTicks: 0,
    predictionDepth: 0,
    inputsEvicted: 0,
    snapshotsStale: 0,
  };

  protected readonly o: ReplicationClientOptions<I, P>;
  protected started = false;
  protected clock: FixedStepClock | undefined;
  private readonly worlds = new TickBuffer<World>(WORLD_HISTORY);
  private timeline: { tick: Tick; world: World }[] = [];
  protected ackTick: Tick = -1;
  protected seq = -1;
  protected pending: { seq: number; input: I; view?: number | null }[] = [];
  private lastProcessedSeq = -1;
  private readonly serverOffset = new DecayingMax(20);
  private jitterTicks = 0;
  protected renderTick: number | undefined;
  private lastRenderAt = 0;

  constructor(options: ReplicationClientOptions<I, P>) {
    validateSchema(options.schema);
    this.o = options;
  }

  get isStarted(): boolean {
    return this.started;
  }

  /** The newest reconstructed authoritative world. */
  get latestWorld(): World {
    return this.worlds.get(this.latestTick) ?? EMPTY_WORLD;
  }

  receive(payload: Uint8Array, now: number): void {
    const r = new ByteReader(payload);
    const type = r.u8();
    if (type === ReplicationMsg.Welcome) {
      const tickRate = r.varU();
      const snapshotEvery = r.varU();
      r.varU();
      r.expectEnd();
      if (tickRate < 1 || tickRate > 1000 || snapshotEvery < 1) throw new ProtocolError('bad welcome');
      this.tickRate = tickRate;
      this.snapshotEvery = snapshotEvery;
      this.clock = new FixedStepClock(tickRate, 8);
      this.started = true;
    } else if (type === ReplicationMsg.Snapshot) {
      if (this.started) this.onSnapshot(r, now);
    } else {
      throw new ProtocolError(`unexpected replication message ${type}`);
    }
  }

  update(now: number, sampleInput: () => I): void {
    if (!this.started) return;
    const steps = this.clock!.advance(now);
    for (let i = 0; i < steps; i++) {
      const input = sampleInput();
      this.pending.push(this.newPendingInput(++this.seq, input));
      if (this.pending.length > MAX_PENDING_INPUTS) {
        this.pending.shift();
        this.stats.inputsEvicted++;
      }
      if (this.predicted !== undefined) this.o.predictor!.apply(this.predicted, input);
    }
    this.stats.predictionDepth = this.pending.length;
    if (steps === 0 || this.seq < 0) return;
    this.sendInputMessage(this.pending.slice(-MAX_INPUTS_PER_PACKET));
  }

  protected newPendingInput(seq: number, input: I): { seq: number; input: I; view?: number | null } {
    return { seq, input };
  }

  protected sendInputMessage(recent: { seq: number; input: I; view?: number | null }[]): void {
    const w = new ByteWriter(128).u8(ReplicationMsg.Input).varU(this.seq).varU(recent.length);
    encodeRun(
      this.o.input,
      w,
      recent.map((p) => p.input),
    );
    const viewTick = Math.max(0, Math.min(Math.floor((this.renderTick ?? 0) * 256), 0xffffffff));
    w.varU(this.ackTick + 1).varU(viewTick);
    this.o.link.sendUnreliable(w.finish());
  }

  /** The world after a snapshot's body, read after its header. */
  protected applySnapshotBody(r: ByteReader, base: World): Map<number, EntityState> {
    const world = new Map<number, EntityState>(base);
    const despawnCount = r.varUMax(MAX_ENTITIES_PER_SNAPSHOT);
    for (let i = 0; i < despawnCount; i++) world.delete(r.varU());
    const updateCount = r.varUMax(MAX_ENTITIES_PER_SNAPSHOT);
    for (let i = 0; i < updateCount; i++) decodeEntity(r, world, this.o.schema);
    r.expectEnd();
    return world;
  }

  /** Interpolated view of the world for this frame. */
  render(now: number): Map<number, RenderedEntity> {
    const out = new Map<number, RenderedEntity>();
    const offset = this.serverOffset.get(now);
    if (!this.started || offset === undefined || this.timeline.length === 0) return out;
    const stepMs = 1000 / this.tickRate;
    const delay = Math.min(30, Math.max(this.snapshotEvery, this.snapshotEvery + 2 * this.jitterTicks + 1));
    this.stats.interpolationDelayTicks = delay;
    const target = (now + offset) / stepMs - delay;
    if (this.renderTick === undefined || Math.abs(target - this.renderTick) > 10) {
      this.renderTick = target;
    } else {
      const elapsed = (now - this.lastRenderAt) / stepMs;
      // Converge on the target by bending time ±10% rather than jumping.
      this.renderTick += elapsed * (1 + Math.max(-0.1, Math.min(0.1, (target - this.renderTick) * 0.1)));
    }
    this.lastRenderAt = now;

    const renderTick = this.renderTick;
    let ai = -1;
    for (let i = 0; i < this.timeline.length; i++) if (this.timeline[i]!.tick <= renderTick) ai = i;
    const a = this.timeline[Math.max(ai, 0)]!;
    const b = ai >= 0 ? this.timeline[ai + 1] : undefined;
    if (ai >= 0 && !b) this.stats.heldFrames++;
    const t = b ? (renderTick - a.tick) / (b.tick - a.tick) : 0;

    for (const [id, ea] of a.world) {
      const eb = b?.world.get(id);
      const values = new Float64Array(ea.fields.length);
      if (eb && eb.type === ea.type) {
        if (this.o.blend) this.o.blend(ea.type, ea.fields, eb.fields, t, values);
        else for (let i = 0; i < values.length; i++) values[i] = ea.fields[i]! + (eb.fields[i]! - ea.fields[i]!) * t;
      } else {
        values.set(ea.fields);
      }
      out.set(id, { type: ea.type, values });
    }
    return out;
  }

  protected onSnapshot(r: ByteReader, now: number): void {
    // At most 2^32 − 2, so the ackTick + 1 this client writes back stays a u32 (review S1).
    const tick = r.varUMax(MAX_INPUT_SEQ);
    const baselineTick = r.varU() - 1;
    const lastProcessedSeq = r.varU() - 1;
    if (baselineTick >= tick) throw new ProtocolError('baseline not older than snapshot');
    if (this.worlds.has(tick)) return;
    // Its ring slot would be the newest world's (review M2-WP3 A): storing it would evict that world.
    if (this.latestTick >= 0 && tick + WORLD_HISTORY <= this.latestTick) {
      this.stats.snapshotsStale++;
      return;
    }
    const base = baselineTick < 0 ? EMPTY_WORLD : this.worlds.get(baselineTick);
    if (!base) {
      // Baseline aged out locally; stop acking forward progress and the server falls back to a full snapshot.
      this.stats.missingBaseline++;
      return;
    }
    const world = this.applySnapshotBody(r, base);

    this.stats.snapshotsReceived++;
    this.worlds.set(tick, world);
    if (tick > this.ackTick) this.ackTick = tick;
    this.insertTimeline(tick, world);

    const stepMs = 1000 / this.tickRate;
    const sample = tick * stepMs - now;
    this.serverOffset.sample(sample, now);
    const lateness = (this.serverOffset.get(now)! - sample) / stepMs;
    this.jitterTicks = this.jitterTicks * 0.9 + lateness * 0.1;

    if (tick <= this.latestTick) return;
    this.latestTick = tick;
    if (lastProcessedSeq > this.lastProcessedSeq) this.lastProcessedSeq = lastProcessedSeq;
    this.pending = this.pending.filter((p) => p.seq > this.lastProcessedSeq);
    this.stats.predictionDepth = this.pending.length;
    const predictor = this.o.predictor;
    if (predictor) {
      const reconciled = predictor.fromWorld(world);
      if (reconciled !== undefined) {
        for (const p of this.pending) predictor.apply(reconciled, p.input);
        this.stats.reconciliations++;
      }
      this.predicted = reconciled;
    }
  }

  private insertTimeline(tick: Tick, world: World): void {
    let i = this.timeline.length;
    while (i > 0 && this.timeline[i - 1]!.tick > tick) i--;
    this.timeline.splice(i, 0, { tick, world });
    if (this.timeline.length > TIMELINE_LENGTH) this.timeline.shift();
  }
}
