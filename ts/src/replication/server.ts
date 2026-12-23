import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { TickBuffer } from '../core/ring.ts';
import { decodeRun } from '../core/runs.ts';
import type { Codec, MessageLink, Now, Tick } from '../core/types.ts';
import { FixedStepClock } from '../time/clock.ts';
import {
  EMPTY_WORLD,
  MAX_ENTITIES_PER_SNAPSHOT,
  ReplicationMsg,
  encodeEntity,
  fieldsEqual,
  validateSchema,
  type EntitySchema,
  type EntityState,
  type World,
} from './snapshot.ts';

/**
 * Authoritative state replication server.
 *
 * Clients send inputs; only the server simulates. Clients cannot desync by construction:
 * whatever they predict is overwritten by the next snapshot they receive.
 *
 * Loss tolerance without retransmission: each snapshot is delta-encoded against the
 * newest snapshot that client has acknowledged. The server keeps, per client, exactly
 * what the client reconstructed for every recent snapshot, so a lost snapshot is simply
 * never used as a baseline. If acks stop for longer than the history window, the next
 * snapshot is a full one. Recovery is automatic and needs no reliable channel.
 *
 * Isolation of slow clients:
 *  - the simulation loop never waits on anyone: each client has its own input queue
 *    (missing input repeats the last one, overflow drops the oldest);
 *  - every client has its own byte budget and priority accumulator, so a congested
 *    client receives fewer entity updates per snapshot but the same correctness, and
 *    nobody else's stream changes.
 */

export interface InputContext {
  tick: Tick;
  /** Fractional server tick the client was rendering when it sampled this input (for lag compensation). */
  viewTick: number;
  /** True when no fresh input arrived and the previous one is being repeated. */
  repeated: boolean;
}

export interface AuthoritativeGame<I> {
  readonly input: Codec<I>;
  readonly neutralInput: I;
  readonly schema: EntitySchema;
  onJoin(clientId: number): void;
  onLeave(clientId: number): void;
  applyInput(clientId: number, input: I, ctx: InputContext): void;
  step(tick: Tick): void;
  entities(): Iterable<readonly [number, EntityState]>;
  /** Relevance/priority of an entity to a client per snapshot; ≤0 means not visible. Default 1. */
  priority?(clientId: number, entityId: number, entity: EntityState): number;
}

export interface ReplicationServerOptions<I> {
  game: AuthoritativeGame<I>;
  now: Now;
  tickRate?: number;
  snapshotEveryTicks?: number;
  maxSnapshotBytes?: number;
  /** Jitter buffer depth per client in ticks. */
  maxInputQueue?: number;
  /** Snapshot baselines kept per client; power of two. */
  historyTicks?: number;
  /**
   * Read-only observer (tests, and the SPEC §5 R2 projection): called for each client input
   * `seq` that tick `tick` applied (not for a repeated input), once that tick is whole (stepped,
   * and its snapshots sent). It must not call back into the server, and must not throw: see
   * update().
   */
  onInputProcessed?: (clientId: number, seq: number, tick: Tick) => void;
}

export interface ReplicationClientStats {
  inputsRepeated: number;
  inputsDropped: number;
  snapshotsSent: number;
  fullSnapshots: number;
  entitiesDeferred: number;
  bytesSent: number;
  largestSnapshotBytes: number;
}

export interface Client<I> {
  clientId: number;
  link: MessageLink;
  queue: { seq: number; input: I; view?: number | null }[];
  highestSeq: number;
  lastProcessedSeq: number;
  lastInput: I;
  ackTick: Tick;
  viewTick: number;
  /** For each snapshot tick: the world this client holds after applying it. */
  sent: TickBuffer<World>;
  accumulators: Map<number, number>;
  stats: ReplicationClientStats;
}

export const MAX_INPUTS_PER_PACKET = 16;
/**
 * The largest Input newestSeq (and Snapshot tick): 2^32 − 2, the top of PROTOCOL's tick + 1
 * domain [−1, 2^32 − 2], so the `+ 1` each side writes back stays a u32.
 */
export const MAX_INPUT_SEQ = 0xfffffffe;

export class ReplicationServer<I> {
  protected readonly o: Required<Omit<ReplicationServerOptions<I>, 'onInputProcessed'>>;
  private readonly onInputProcessed: ((clientId: number, seq: number, tick: Tick) => void) | undefined;
  /** The tick in progress's reports, as (clientId, seq) pairs; allocated only with a hook. */
  private readonly processed: number[] | undefined;
  private readonly clock: FixedStepClock;
  protected readonly clients = new Map<number, Client<I>>();
  protected tick: Tick = -1;

  constructor(options: ReplicationServerOptions<I>) {
    this.o = { tickRate: 60, snapshotEveryTicks: 2, maxSnapshotBytes: 1100, maxInputQueue: 8, historyTicks: 64, ...options };
    this.onInputProcessed = options.onInputProcessed;
    this.processed = options.onInputProcessed === undefined ? undefined : [];
    validateSchema(this.o.game.schema);
    this.clock = new FixedStepClock(this.o.tickRate, 8);
  }

  get currentTick(): Tick {
    return this.tick;
  }

  clientStats(clientId: number): ReplicationClientStats | undefined {
    return this.clients.get(clientId)?.stats;
  }

  join(clientId: number, link: MessageLink): void {
    if (this.clients.has(clientId)) return;
    this.clients.set(clientId, {
      clientId,
      link,
      queue: [],
      highestSeq: -1,
      lastProcessedSeq: -1,
      lastInput: this.o.game.neutralInput,
      ackTick: -1,
      viewTick: 0,
      sent: new TickBuffer<World>(this.o.historyTicks),
      accumulators: new Map(),
      stats: { inputsRepeated: 0, inputsDropped: 0, snapshotsSent: 0, fullSnapshots: 0, entitiesDeferred: 0, bytesSent: 0, largestSnapshotBytes: 0 },
    });
    this.o.game.onJoin(clientId);
    this.sendWelcome(link);
  }

  protected sendWelcome(link: MessageLink): void {
    link.sendReliable(
      new ByteWriter(16).u8(ReplicationMsg.Welcome).varU(this.o.tickRate).varU(this.o.snapshotEveryTicks).varU(this.tick + 1).finish(),
    );
  }

  /** Whether an update of `id` may join a snapshot whose client world is `record` so far (v2 caps it, P.8). */
  protected admitsUpdate(_record: ReadonlyMap<number, EntityState>, _id: number): boolean {
    return true;
  }

  /** The view an input is applied with (v2 carries one per input, P.8). */
  protected viewFor(c: Client<I>, _next: { seq: number; input: I; view?: number | null } | undefined, _tick: Tick): number {
    return c.viewTick;
  }

  leave(clientId: number): void {
    if (this.clients.delete(clientId)) this.o.game.onLeave(clientId);
  }

  /** Throws ProtocolError on malformed input; the caller should disconnect that client. */
  receive(clientId: number, payload: Uint8Array): void {
    const c = this.clients.get(clientId);
    if (!c) return;
    const r = new ByteReader(payload);
    if (r.u8() !== ReplicationMsg.Input) throw new ProtocolError('unexpected replication message');
    const newestSeq = r.varUMax(MAX_INPUT_SEQ);
    const count = r.varUMax(MAX_INPUTS_PER_PACKET);
    if (count > newestSeq + 1) throw new ProtocolError('input sequence underflow');
    const inputs = decodeRun(this.o.game.input, r, count);
    const ackTick = r.varU() - 1;
    const viewTick256 = r.varU();
    r.expectEnd();
    if (ackTick > this.tick) throw new ProtocolError('ack for future snapshot');

    for (let i = 0; i < count; i++) {
      const seq = newestSeq - count + 1 + i;
      if (seq <= c.highestSeq) continue;
      c.queue.push({ seq, input: inputs[i]! });
      c.highestSeq = seq;
    }
    if (ackTick > c.ackTick) c.ackTick = ackTick;
    // Clamp: a client cannot claim to see the future; how far back it may rewind is the game's lag-comp policy.
    c.viewTick = Math.min(viewTick256 / 256, Math.max(this.tick, 0));
  }

  /**
   * Simulates every tick due by `now`. Every injected callback (the game, the links, `now`,
   * onInputProcessed) must not throw: an exception from any of them propagates from here and
   * leaves the server unusable, so discard it.
   */
  update(now = this.o.now()): void {
    const steps = this.clock.advance(now);
    for (let i = 0; i < steps; i++) this.simulateTick();
  }

  private simulateTick(): void {
    const tick = ++this.tick;
    const game = this.o.game;
    const processed = this.processed;
    if (processed !== undefined) processed.length = 0;
    for (const c of this.clients.values()) {
      const excess = c.queue.length - this.o.maxInputQueue;
      if (excess > 0) {
        c.queue.splice(0, excess);
        c.stats.inputsDropped += excess;
      }
      const next = c.queue.shift();
      if (next) {
        c.lastInput = next.input;
        c.lastProcessedSeq = next.seq;
        processed?.push(c.clientId, next.seq);
      } else {
        c.stats.inputsRepeated++;
      }
      game.applyInput(c.clientId, c.lastInput, { tick, viewTick: this.viewFor(c, next, tick), repeated: !next });
    }
    game.step(tick);
    if (tick % this.o.snapshotEveryTicks === 0 && this.clients.size > 0) {
      const world = new Map<number, EntityState>();
      for (const [id, e] of game.entities()) {
        if (game.schema[e.type] !== e.fields.length) throw new Error(`entity ${id} does not match schema`);
        world.set(id, { type: e.type, fields: e.fields.slice() });
      }
      for (const c of this.clients.values()) this.sendSnapshot(c, world);
    }
    // Reported only now that the tick is whole, so a throwing hook cannot tear it (review S1).
    const hook = this.onInputProcessed;
    if (processed !== undefined && hook !== undefined) {
      for (let i = 0; i + 1 < processed.length; i += 2) hook(processed[i]!, processed[i + 1]!, tick);
    }
  }

  /** Whether the link took the message just handed to it. v1's throws when it does not. */
  protected lastSendAccepted(_c: Client<I>, _tick: Tick): boolean {
    return true;
  }

  /** Whether `clientId`'s last Snapshot still waits unsent: v2's link answers, and the Snapshot waits too. */
  protected snapshotWaits(_clientId: number): boolean {
    return false;
  }

  /** The baseline of `c`'s Snapshot at `tick` and its tick: its newest ack's record, within the history (v2 keeps it past). */
  protected baselineOf(c: Client<I>, tick: Tick): { tick: Tick; world: World } | undefined {
    if (c.ackTick < 0 || tick - c.ackTick >= this.o.historyTicks) return undefined;
    const world = c.sent.get(c.ackTick);
    return world === undefined ? undefined : { tick: c.ackTick, world };
  }

  /** Whether this tick sends `c` nothing on baseline `b` (v2: one on its own baseline's slot). */
  protected skipsSnapshot(_c: Client<I>, _tick: Tick, _b: { tick: Tick; world: World } | undefined): boolean {
    return false;
  }

  /** The score `id` holds before this snapshot adds its priority (v2 gives back a lost write's). */
  protected heldScore(c: Client<I>, id: number): number {
    return c.accumulators.get(id) ?? 0;
  }

  /** `id` is owed nothing, unchanged or not visible: its score goes. */
  protected dropScore(c: Client<I>, id: number): void {
    c.accumulators.delete(id);
  }

  /** The merge is done: `changed` is everything owed this snapshot. */
  protected owedSettled(_c: Client<I>, _changed: readonly { id: number }[]): void {}

  /** `tick`'s record is about to take its slot in `c.sent`, displacing what the slot holds. */
  protected beforeRecord(_c: Client<I>, _tick: Tick): void {}

  /** The link took `tick`'s Snapshot, which wrote `written`, each with the score its write cleared. */
  protected snapshotAccepted(_c: Client<I>, _tick: Tick, _written: readonly { id: number; score: number }[]): void {}

  private sendSnapshot(c: Client<I>, world: World): void {
    if (this.snapshotWaits(c.clientId)) return;
    const tick = this.tick;
    let baselineTick = -1;
    let base: World = EMPTY_WORLD;
    const b = this.baselineOf(c, tick);
    if (this.skipsSnapshot(c, tick, b)) return;
    if (b) {
      base = b.world;
      baselineTick = b.tick;
    }

    const visible = new Set<number>();
    const changed: { id: number; entity: EntityState; score: number }[] = [];
    for (const [id, entity] of world) {
      const priority = this.o.game.priority ? this.o.game.priority(c.clientId, id, entity) : 1;
      if (!(priority > 0)) continue;
      visible.add(id);
      const b = base.get(id);
      if (b && b.type === entity.type && fieldsEqual(b.fields, entity.fields)) {
        this.dropScore(c, id);
        continue;
      }
      // Starvation-free: deferred entities accumulate priority until they win a slot.
      const score = this.heldScore(c, id) + priority;
      c.accumulators.set(id, score);
      changed.push({ id, entity, score });
    }
    for (const id of c.accumulators.keys()) if (!visible.has(id)) this.dropScore(c, id);
    this.owedSettled(c, changed);
    changed.sort((a, b) => b.score - a.score || a.id - b.id);

    const budget = this.o.maxSnapshotBytes - 24;
    const record = new Map(base);
    const despawns = new ByteWriter(64);
    let despawnCount = 0;
    for (const id of base.keys()) {
      if (visible.has(id) || despawnCount >= MAX_ENTITIES_PER_SNAPSHOT || despawns.length > budget / 4) continue;
      despawns.varU(id);
      record.delete(id);
      despawnCount++;
    }
    const updates = new ByteWriter(1024);
    let updateCount = 0;
    const written: { id: number; score: number }[] = [];
    for (const item of changed) {
      if (!this.admitsUpdate(record, item.id)) {
        continue;
      }
      const mark = updates.length;
      encodeEntity(updates, item.id, base.get(item.id), item.entity);
      if (despawns.length + updates.length > budget || updateCount >= MAX_ENTITIES_PER_SNAPSHOT) {
        updates.truncate(mark);
        break;
      }
      record.set(item.id, item.entity);
      c.accumulators.delete(item.id);
      written.push({ id: item.id, score: item.score });
      updateCount++;
    }

    const w = new ByteWriter(despawns.length + updates.length + 24)
      .u8(ReplicationMsg.Snapshot)
      .varU(tick)
      .varU(baselineTick + 1)
      .varU(c.lastProcessedSeq + 1)
      .varU(despawnCount)
      .bytes(despawns.finish())
      .varU(updateCount)
      .bytes(updates.finish());
    const payload = w.finish();
    this.beforeRecord(c, tick);
    c.sent.set(tick, record);
    c.link.sendUnreliable(payload);
    if (!this.lastSendAccepted(c, tick)) return; // v2's link counts a refusal and returns
    this.snapshotAccepted(c, tick, written);
    if (baselineTick < 0) c.stats.fullSnapshots++;
    // Everything changed and not written, each once, whichever limit held it back.
    c.stats.entitiesDeferred += changed.length - updateCount;
    c.stats.snapshotsSent++;
    c.stats.bytesSent += payload.length;
    c.stats.largestSnapshotBytes = Math.max(c.stats.largestSnapshotBytes, payload.length);
  }
}
