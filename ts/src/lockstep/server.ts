import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { checkNumber } from '../core/config.ts';
import { fnv1a32 } from '../core/hash.ts';
import { TickBuffer } from '../core/ring.ts';
import { encodeRow } from '../core/runs.ts';
import { MAX_PLAYERS, type DeterministicSimulation, type MessageLink, type Now, type Tick } from '../core/types.ts';
import { LockstepMsg, MAX_CONFIRM_TICKS, StateReason, decodeInputs } from './messages.ts';

/**
 * Authoritative-timeline lockstep server.
 *
 * Classic lockstep advances only when every peer's input for a tick has arrived, so the
 * slowest connection sets everyone's pace. Here the server owns the input timeline and
 * commits tick T on its own clock whether or not everyone has spoken:
 *  - on-time input for T is used as sent;
 *  - missing input is substituted with that player's previous committed input;
 *  - input that arrives after T was committed is merged into the next uncommitted tick
 *    (sim.mergeInputs), so a lagging player's actions are delayed, never lost, and never
 *    delay anyone else.
 * Committed ticks are streamed to clients, which predict ahead and roll back on mismatch
 * (see client.ts).
 *
 * Desync handling: the server runs the same simulation headlessly. Clients report a state
 * hash every `hashInterval` ticks; any mismatch, or a client too far behind to catch up
 * from input history, gets the authoritative state over the reliable channel and resumes
 * from it. Desyncs are therefore detected within one interval and self-heal.
 */

export interface LockstepServerOptions<S, I> {
  sim: DeterministicSimulation<S, I>;
  playerCount: number;
  tickRate: number;
  seed: number;
  now: Now;
  hashInterval?: number;
  /** Committed input rows kept for clients catching up; power of two. */
  historyTicks?: number;
  /** Inputs further than this ahead of the head are rejected. */
  maxLeadTicks?: number;
  maxMessageBytes?: number;
  /**
   * Read-only observer (tests, and the SPEC §5 R2 projection): called for each received input
   * that tick `commitTick` committed, once that tick is fully committed (stepped and hashed);
   * `commitTick` > `inputTick` means the input was late and merged. It must not call back into
   * the server, and must not throw: see update().
   */
  onInputCommitted?: (clientId: number, inputTick: Tick, commitTick: Tick) => void;
}

export interface LockstepPlayerStats {
  lateInputs: number;
  substitutedTicks: number;
  rejectedInputs: number;
  desyncs: number;
  resyncs: number;
}

export interface Player<I> {
  clientId: number;
  slot: number;
  link: MessageLink;
  /** Received, not yet committed; strictly increasing by tick. */
  pending: { tick: Tick; input: I }[];
  highestTick: Tick;
  lastCommitted: I;
  ackConfirmed: Tick;
  resyncTick: Tick;
  resyncPending: boolean;
  lastStateSentAt: number;
  lastConfirmSentAt: number;
  lastConfirmSentHead: Tick;
  stats: LockstepPlayerStats;
}

const RESYNC_RETRY_MS = 3000;
const CONFIRM_HEARTBEAT_MS = 50;

export class LockstepServer<S, I> {
  protected readonly o: Required<Omit<LockstepServerOptions<S, I>, 'onInputCommitted'>>;
  private readonly onInputCommitted: ((clientId: number, inputTick: Tick, commitTick: Tick) => void) | undefined;
  /** The commit in progress's reports, as (clientId, inputTick) pairs; allocated only with a hook. */
  private readonly committed: number[] | undefined;
  protected readonly state: S;
  protected head: Tick = -1;
  private startTime: number | undefined;
  protected readonly slots: (Player<I> | undefined)[];
  protected readonly byClient = new Map<number, Player<I>>();
  protected readonly history: TickBuffer<I[]>;
  protected readonly hashes = new TickBuffer<number>(64);
  private readonly merge: (older: I, newer: I) => I;

  constructor(options: LockstepServerOptions<S, I>) {
    if (options.playerCount < 1 || options.playerCount > MAX_PLAYERS) throw new RangeError('bad player count');
    this.o = {
      hashInterval: Math.max(1, Math.round(options.tickRate / 2)),
      historyTicks: 1024,
      maxLeadTicks: options.tickRate * 2,
      maxMessageBytes: 1100,
      ...options,
    };
    this.onInputCommitted = options.onInputCommitted;
    this.committed = options.onInputCommitted === undefined ? undefined : [];
    this.history = new TickBuffer<I[]>(this.o.historyTicks);
    this.slots = new Array<Player<I> | undefined>(options.playerCount).fill(undefined);
    this.state = options.sim.create(options.seed, options.playerCount);
    const merge = options.sim.mergeInputs?.bind(options.sim);
    this.merge = merge ?? ((_older, newer) => newer);
  }

  get headTick(): Tick {
    return this.head;
  }

  /** Read-only view of the authoritative state (for spectators, persistence, tests). */
  get authoritativeState(): S {
    return this.state;
  }

  stateHash(): number {
    return hashState(this.o.sim, this.state);
  }

  playerStats(clientId: number): LockstepPlayerStats | undefined {
    return this.byClient.get(clientId)?.stats;
  }

  /**
   * Returns the assigned slot, or null if there is none. Sends the current state to the joiner.
   * `at` names the slot, for a game whose players own theirs, and null then means it is taken;
   * without it the joiner gets the lowest free one, which a returning player may not have held.
   */
  join(clientId: number, link: MessageLink, at?: number): number | null {
    if (at !== undefined) checkNumber(at, 'at', { min: 0, max: this.slots.length - 1, integer: true });
    if (this.byClient.has(clientId)) return this.byClient.get(clientId)!.slot;
    const slot = at ?? this.slots.indexOf(undefined);
    if (slot < 0 || this.slots[slot] !== undefined) return null;
    const p: Player<I> = {
      clientId,
      slot,
      link,
      pending: [],
      highestTick: this.head,
      lastCommitted: this.o.sim.neutralInput,
      ackConfirmed: -1,
      resyncTick: this.head,
      resyncPending: true,
      lastStateSentAt: -Infinity,
      lastConfirmSentAt: -Infinity,
      lastConfirmSentHead: -1,
      stats: { lateInputs: 0, substitutedTicks: 0, rejectedInputs: 0, desyncs: 0, resyncs: 0 },
    };
    this.slots[slot] = p;
    this.byClient.set(clientId, p);
    this.sendState(p, StateReason.Start, this.o.now());
    return slot;
  }

  /** The slot keeps receiving neutral input so the simulation stays well-defined. */
  leave(clientId: number): void {
    const p = this.byClient.get(clientId);
    if (!p) return;
    this.byClient.delete(clientId);
    this.slots[p.slot] = undefined;
  }

  /** Throws ProtocolError on malformed input; the caller should disconnect that client. */
  receive(clientId: number, payload: Uint8Array): void {
    const p = this.byClient.get(clientId);
    if (!p) return;
    const r = new ByteReader(payload);
    if (r.u8() !== LockstepMsg.Inputs) throw new ProtocolError('unexpected lockstep message');
    const { ack, start, inputs, hash } = decodeInputs(this.o.sim.input, r);
    const count = inputs.length;
    const hasHash = hash !== undefined;
    const hashTick = hash?.tick ?? -1;
    const hashValue = hash?.value ?? 0;
    if (ack > this.head) throw new ProtocolError('ack beyond committed head');

    // Not max(): after a resync the client's ack legitimately moves back relative to our guess.
    p.ackConfirmed = ack;
    for (let i = 0; i < count; i++) {
      const tick = start + i;
      if (tick <= p.highestTick) continue;
      if (tick > this.head + this.o.maxLeadTicks) {
        p.stats.rejectedInputs += count - i;
        break;
      }
      p.pending.push({ tick, input: inputs[i]! });
      p.highestTick = tick;
    }

    if (hasHash && hashTick <= this.head && hashTick % this.o.hashInterval === 0) {
      if (p.resyncPending && hashTick <= p.resyncTick) return;
      const expected = this.hashes.get(hashTick / this.o.hashInterval);
      if (expected !== undefined && expected !== hashValue) {
        p.stats.desyncs++;
        this.sendState(p, StateReason.Resync, this.o.now());
      }
    }
  }

  /**
   * Commits every tick due by `now` and sends each player its Confirm. Every injected callback
   * (the simulation, the links, `now`, onInputCommitted) must not throw: an exception from any of
   * them propagates from here and leaves the server unusable, so discard it.
   */
  update(now = this.o.now()): void {
    if (this.startTime === undefined) this.startTime = now;
    const stepMs = 1000 / this.o.tickRate;
    let target = Math.floor((now - this.startTime) / stepMs) - 1;
    // After a long stall (debugger, GC, VM pause) skip ahead instead of replaying seconds of ticks.
    const maxCatchUp = this.o.tickRate * 4;
    if (target - this.head > maxCatchUp) {
      this.startTime += (target - this.head - maxCatchUp) * stepMs;
      target = this.head + maxCatchUp;
    }
    while (this.head < target) this.commit(this.head + 1);
    for (const p of this.byClient.values()) this.sendConfirm(p, now);
  }

  private commit(tick: Tick): void {
    const committed = this.committed;
    if (committed !== undefined) committed.length = 0;
    const row: I[] = new Array<I>(this.o.playerCount);
    for (let slot = 0; slot < this.o.playerCount; slot++) {
      const p = this.slots[slot];
      if (!p) {
        row[slot] = this.o.sim.neutralInput;
        continue;
      }
      let take = 0;
      while (take < p.pending.length && p.pending[take]!.tick <= tick) take++;
      if (take > 0) {
        let merged = p.pending[0]!.input;
        for (let i = 1; i < take; i++) merged = this.merge(merged, p.pending[i]!.input);
        for (let i = 0; i < take; i++) {
          if (p.pending[i]!.tick < tick) p.stats.lateInputs++;
          committed?.push(p.clientId, p.pending[i]!.tick);
        }
        p.pending.splice(0, take);
        p.lastCommitted = merged;
      } else {
        p.stats.substitutedTicks++;
      }
      row[slot] = p.lastCommitted;
    }
    this.history.set(tick, row);
    this.o.sim.step(this.state, row, tick);
    this.head = tick;
    if (tick % this.o.hashInterval === 0) this.hashes.set(tick / this.o.hashInterval, this.stateHash());
    // Reported only now that the tick is whole, so a throwing hook cannot tear it (review S1).
    const hook = this.onInputCommitted;
    if (committed !== undefined && hook !== undefined) {
      for (let i = 0; i + 1 < committed.length; i += 2) hook(committed[i]!, committed[i + 1]!, tick);
    }
  }

  protected sendConfirm(p: Player<I>, now: number): void {
    if (p.resyncPending) {
      if (p.ackConfirmed >= p.resyncTick) p.resyncPending = false;
      else if (now - p.lastStateSentAt > RESYNC_RETRY_MS) this.sendState(p, StateReason.Resync, now);
      if (this.byClient.get(p.clientId) !== p) return; // v2's sendState can close the player
    }
    if (this.head === p.lastConfirmSentHead && now - p.lastConfirmSentAt < CONFIRM_HEARTBEAT_MS) return;

    const oldest = this.head - this.history.capacity + 1;
    let from = Math.max(p.ackConfirmed + 1, p.resyncPending ? p.resyncTick + 1 : 0);
    if (from < oldest) {
      this.sendState(p, StateReason.Resync, now);
      if (this.byClient.get(p.clientId) !== p) return;
      from = this.head + 1;
    }

    const budget = this.o.maxMessageBytes - 24;
    const body = new ByteWriter(512);
    let count = 0;
    let prev: I[] | undefined;
    for (let t = from; t <= this.head && count < MAX_CONFIRM_TICKS; t++) {
      const row = this.history.get(t)!;
      const mark = body.length;
      encodeRow(this.o.sim.input, body, row, prev);
      if (body.length > budget) {
        body.truncate(mark);
        break;
      }
      prev = row;
      count++;
    }
    if (count === 0 && from <= this.head) this.onRowUnfit();
    const w = new ByteWriter(body.length + 24)
      .u8(LockstepMsg.Confirm)
      .varU(p.highestTick + 1)
      .varU(this.head + 1)
      .varU(Math.max(0, from))
      .varU(count)
      .bytes(body.finish());
    p.link.sendUnreliable(w.finish());
    p.lastConfirmSentAt = now;
    p.lastConfirmSentHead = this.head;
  }

  /** A Confirm is carrying no row though one is due: the budget is below it. Observed by v2's counter. */
  protected onRowUnfit(): void {}

  protected sendState(p: Player<I>, reason: number, now: number): void {
    const sim = this.o.sim;
    const lastInputs = this.history.get(this.head) ?? new Array<I>(this.o.playerCount).fill(sim.neutralInput);
    const stateBytes = new ByteWriter(4096);
    sim.serialize(this.state, stateBytes);
    const w = new ByteWriter(stateBytes.length + 64)
      .u8(LockstepMsg.State)
      .u8(reason)
      .varU(p.slot)
      .varU(this.o.playerCount)
      .varU(this.o.tickRate)
      .varU(this.o.hashInterval)
      .varU(this.head + 1);
    encodeRow(sim.input, w, lastInputs, undefined);
    w.varBytes(stateBytes.finish());
    p.link.sendReliable(w.finish());
    if (reason === StateReason.Resync) p.stats.resyncs++;
    p.resyncTick = this.head;
    p.resyncPending = true;
    p.lastStateSentAt = now;
    p.pending = p.pending.filter((e) => e.tick > this.head);
  }
}

export function hashState<S, I>(sim: DeterministicSimulation<S, I>, state: S): number {
  const w = new ByteWriter(4096);
  sim.serialize(state, w);
  return fnv1a32(w.finish());
}
