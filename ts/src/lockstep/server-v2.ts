import { ConfigError, checkNumber, isPowerOfTwo } from '../core/config.ts';
import { MAX_PLAYERS, type MessageLink, type Tick } from '../core/types.ts';
import { SendErrorV2 } from '../net/reliable-v2.ts';
import { LockstepMsg, StateReason } from './messages.ts';
import { LockstepServer, type LockstepServerOptions, type Player } from './server.ts';
import { EPOCH_LIMIT, MAX_LOCKSTEP_WINDOW, ModelErrorV2, SIM_ID_BYTES, decodeInputsV2, encodeStateV2Serialized, reconstructTickV2, serializeStateV2 } from './wire-v2.ts';

/**
 * The lockstep server under wire v2 (PROTOCOL P.8): v1's commit, Confirm and hash logic with v2's
 * messages, the per-connection epoch, the 16-bit ticks and the tick window. A model's close comes
 * through onModelClose, and the caller maps it to the connection's close; a refused message
 * throws ModelErrorV2, FATAL (`model`), as v1's throw ProtocolError.
 *
 * TS has no two-row Config check, unlike Rust's `validate`: its codecs declare no input maximum, so there
 * is nothing to compute it from. `confirm_rows_unfit` counts the symptom.
 *
 * A send refusal never leaves the tick (C13, M2-E6). A refused unreliable send is counted per peer.
 * A refused State at join throws and leaves no slot; after join it commits nothing, is counted, and
 * is retried at the next 3 s retry, never per tick.
 *
 * One State is in flight (C15v2, SPEC §7 M2): while one is unacknowledged nothing sends another, a
 * player behind the history meanwhile gets no State and no Confirm, and the retry re-sends that State:
 * the same generation at the same tick, the next epoch, reason resync, while its tick is in the history
 * (M2-E21). Its clock is a flat 3 s where Rust's is max(3 s, srtt + RTO_b + transfer); they agree with no
 * RTT sample.
 */

export type LockstepModelClose = { reason: 'exhausted'; which: 3 | 4 };

export interface LockstepServerV2Options<S, I> extends LockstepServerOptions<S, I> {
  simId: Uint8Array;
  onModelClose: (clientId: number, close: LockstepModelClose) => void;
  /** Whether this client's breaker floor holds: a pending State is paused (C6v2). */
  onFloor?: (clientId: number) => boolean;
}

interface PlayerV2 {
  /** The newest State's epoch for this connection: only a State the link accepted moves it. */
  epoch: number;
  /** The newest confirmedTick applied from it; null until one. */
  confirmedApplied: Tick | null;
  joinTick: Tick;
  /** A State the floor paused or the link deferred, waiting for its retry. */
  pausedReason: number | null;
  /** The last refusal was the link's, so the retry clock holds. A floor's pause has no clock. */
  deferred: boolean;
  /** When the floor was last seen holding: its time is out of the retry clock (M2-WP15, review M). */
  floorSince: number | null;
  unreliableRefused: number;
  /** The serialized state of the State in flight, which its retry re-sends. */
  stateBytes: Uint8Array | null;
  /** The paused State is that retry (the floor, or the link's refusal, held it). */
  pausedRetry: boolean;
}

/** C15v2's State re-send period, v1's RESYNC_RETRY_MS. */
const STATE_RETRY_MS = 3000;

/** Judged before v1's constructor, whose buffers and writers would throw untyped on these. */
function checkedOptions<S, I>(o: LockstepServerV2Options<S, I>): LockstepServerV2Options<S, I> {
  checkNumber(o.playerCount, 'playerCount', { min: 1, max: MAX_PLAYERS, integer: true });
  checkNumber(o.tickRate, 'tickRate', { min: 1, max: 1000, integer: true });
  if (o.hashInterval !== undefined) checkNumber(o.hashInterval, 'hashInterval', { min: 1, integer: true });
  if (o.historyTicks !== undefined) {
    checkNumber(o.historyTicks, 'historyTicks', { min: 1, max: MAX_LOCKSTEP_WINDOW, integer: true });
    if (!isPowerOfTwo(o.historyTicks)) throw new ConfigError('historyTicks', 'not_power_of_two', String(o.historyTicks));
  }
  if (o.maxLeadTicks !== undefined) checkNumber(o.maxLeadTicks, 'maxLeadTicks', { min: 0, max: MAX_LOCKSTEP_WINDOW, integer: true });
  // C13: rows fill `bytes - 24`, and the worst-case Confirm (21 + rows) fits one unreliable message of 1,164.
  if (o.maxMessageBytes !== undefined) checkNumber(o.maxMessageBytes, 'maxMessageBytes', { min: 24, max: 1167, integer: true });
  return o;
}

export class LockstepServerV2<S, I> extends LockstepServer<S, I> {
  /**
   * stale_epoch: Inputs whose epoch is older than the newest State's: acknowledgement and hash
   * ignored (P.8). unreliable_refused: the link refused an unreliable send (C13). state_deferred:
   * it refused a State after join (M2-E6). state_too_large: a State over the connection's maximum,
   * a configuration fault, counted and deferred the same way so one client cannot end the tick.
   * state_unknown_conn: a State on a connection already gone; the model then sees the leave.
   * confirm_rows_unfit: a Confirm that carried no row though one was due. inputs_dropped_at_state:
   * inputs at or before the head that an accepted State dropped. state_retries: a State in flight
   * re-sent (Rust's `state_retries`; no new divergence, so not a resync).
   */
  readonly counters = { stale_epoch: 0, unreliable_refused: 0, state_deferred: 0, state_too_large: 0, state_unknown_conn: 0, confirm_rows_unfit: 0, inputs_dropped_at_state: 0, state_retries: 0 };

  private readonly simId: Uint8Array;
  private readonly onModelClose: (clientId: number, close: LockstepModelClose) => void;
  private readonly onFloor: ((clientId: number) => boolean) | undefined;
  private extras: Map<number, PlayerV2> | undefined;
  private joining: number | null = null;

  constructor(options: LockstepServerV2Options<S, I>) {
    super(checkedOptions(options));
    checkNumber(this.o.maxLeadTicks, 'maxLeadTicks', { min: 0, max: MAX_LOCKSTEP_WINDOW, integer: true }); // defaulted from tickRate
    if (options.simId.length !== SIM_ID_BYTES) throw new ConfigError('simId', 'below_minimum', `a simId of ${options.simId.length} bytes`);
    this.simId = options.simId;
    this.onModelClose = options.onModelClose;
    this.onFloor = options.onFloor;
  }

  /** Built on first use: v1's constructor and join reach the overrides below. */
  private extra(clientId: number): PlayerV2 {
    this.extras ??= new Map();
    let x = this.extras.get(clientId);
    if (x === undefined) {
      x = { epoch: -1, confirmedApplied: null, joinTick: this.head, pausedReason: null, deferred: false, floorSince: null, unreliableRefused: 0, stateBytes: null, pausedRetry: false };
      this.extras.set(clientId, x);
    }
    return x;
  }

  override leave(clientId: number): void {
    super.leave(clientId);
    this.extras?.delete(clientId);
  }

  /** Throws ModelErrorV2 on a refused message: the caller closes `protocol_violation` (`model`). */
  override receive(clientId: number, payload: Uint8Array): void {
    const p = this.byClient.get(clientId);
    if (p === undefined) return;
    if (payload[0] !== LockstepMsg.Inputs) throw new ModelErrorV2('wrong_type', 'unexpected lockstep message');
    const m = decodeInputsV2(this.o.sim.input, payload);
    const x = this.extra(clientId);
    if (m.epoch > x.epoch) throw new ModelErrorV2('range', `epoch ${m.epoch} above the newest State's ${x.epoch}`);
    const T = this.head;
    const start = reconstructTickV2(m.startLow, T);
    const current = m.epoch === x.epoch;
    if (!current) this.counters.stale_epoch++;
    if (current) {
      const ack = m.confirmedLow === null ? -1 : reconstructTickV2(m.confirmedLow, T);
      if (ack > T) throw new ModelErrorV2('range', 'ack beyond committed head');
      // Monotonic within an epoch (SPEC §7 M2; P.8's "newest"): an accepted State resets the first.
      if (ack > p.ackConfirmed) p.ackConfirmed = ack;
      if (ack >= 0 && (x.confirmedApplied === null || ack > x.confirmedApplied)) x.confirmedApplied = ack;
    }
    const count = m.inputs.length;
    for (let i = 0; i < count; i++) {
      const tick = start + i;
      if (tick <= p.highestTick) continue;
      if (tick > T + this.o.maxLeadTicks) {
        p.stats.rejectedInputs += count - i;
        break;
      }
      p.pending.push({ tick, input: m.inputs[i]! });
      p.highestTick = tick;
    }
    if (!current || m.hash === null) return;
    const hashTick = reconstructTickV2(m.hash.low, T);
    if (hashTick <= T && hashTick % this.o.hashInterval === 0) {
      if (p.resyncPending && hashTick <= p.resyncTick) return;
      // A report while a State is in flight is dropped, as Rust's (budgets.md: hash_drops.resync_pending):
      // it could only ask for a second State in flight.
      if (this.inFlight(p)) return;
      const expected = this.hashes.get(hashTick / this.o.hashInterval);
      if (expected !== undefined && expected !== m.hash.value) {
        p.stats.desyncs++;
        this.sendState(p, StateReason.Resync, this.o.now());
      }
    }
  }

  override update(now = this.o.now()): void {
    // A part-sent State has no first send under the floor, so its first copy is still in flight at
    // the exit: the floor's time does not count towards a retry.
    for (const p of this.byClient.values()) {
      const x = this.extra(p.clientId);
      if (this.onFloor?.(p.clientId) === true) {
        if (x.floorSince !== null) p.lastStateSentAt += now - x.floorSince;
        x.floorSince = now;
      } else {
        x.floorSince = null;
      }
    }
    super.update(now);
    // A paused or deferred State whose resync state would not retry it (v1 retries only a pending one).
    for (const p of [...this.byClient.values()]) {
      if (this.byClient.get(p.clientId) !== p) continue; // an onModelClose earlier in this loop left it
      const x = this.extra(p.clientId);
      if (x.pausedReason === null) continue;
      // With nothing in flight and no refusal to wait out, nothing can be doubled, so it goes at once;
      // a retry of a State in flight, or a State the link refused, keeps its 3 s clock.
      const nothingOwed = !x.deferred && !p.resyncPending;
      if (nothingOwed || now - p.lastStateSentAt > STATE_RETRY_MS) {
        if (x.pausedRetry) this.retryState(p, now);
        else this.sendState(p, x.pausedReason, now);
      }
    }
    // P.8: the head passing 2^14 beyond the newest confirmedTick applied (or the tick the client joined at).
    for (const p of [...this.byClient.values()]) {
      if (this.byClient.get(p.clientId) !== p) continue;
      const x = this.extra(p.clientId);
      if (this.head - (x.confirmedApplied ?? x.joinTick) > MAX_LOCKSTEP_WINDOW) this.closeModel(p.clientId, { reason: 'exhausted', which: 4 });
    }
  }

  private closeModel(clientId: number, close: LockstepModelClose): void {
    this.leave(clientId);
    this.onModelClose(clientId, close);
  }

  /**
   * The floor has ended: a State it paused goes now, whatever its clock says. `update` does this by
   * itself for a State with nothing in flight, and holds any other to its 3 s retry; only tests call this.
   */
  resendPausedState(clientId: number): void {
    const p = this.byClient.get(clientId);
    const paused = this.extras?.get(clientId)?.pausedReason;
    if (p !== undefined && paused !== null && paused !== undefined) {
      if (this.extra(clientId).pausedRetry) this.retryState(p, this.o.now());
      else this.sendState(p, paused, this.o.now());
    }
  }

  /**
   * A State is in flight: the link accepted it (only then is its body kept; v1's join marks a player
   * pending before its first State goes) and its epoch's acknowledgement is short of its tick.
   */
  private inFlight(p: Player<I>): boolean {
    const body = this.extras?.get(p.clientId)?.stateBytes;
    return body !== undefined && body !== null && p.resyncPending && p.ackConfirmed < p.resyncTick;
  }

  /**
   * v1's Confirm under one State in flight: a due retry re-sends that State while its tick is in the
   * history, and a player behind the history with a State in flight gets no Confirm (C15v2).
   */
  protected override sendConfirm(p: Player<I>, now: number): void {
    const x = this.extra(p.clientId);
    if (this.inFlight(p)) {
      const oldest = this.head - this.history.capacity + 1;
      if (x.pausedReason === null && now - p.lastStateSentAt > STATE_RETRY_MS && p.resyncTick >= oldest) {
        this.retryState(p, now);
        if (this.byClient.get(p.clientId) !== p) return;
      }
      if (Math.max(p.ackConfirmed + 1, p.resyncTick + 1) < oldest) return;
    } else if (p.resyncPending) {
      x.stateBytes = null; // acknowledged: v1 clears resyncPending below
    }
    super.sendConfirm(p, now);
  }

  /** The retry of the State in flight: the same generation at its own tick, the next epoch (M2-E21). */
  private retryState(p: Player<I>, now: number): void {
    const x = this.extra(p.clientId);
    if (x.stateBytes === null) return;
    // M2-E21: once the State's tick has left the history no retry is sent, and a wanted one (paused by the
    // floor, or refused by the link) is dropped, as Rust drops it; the State stays in flight and
    // resync_timeout bounds the client (review C-new-2). Its row is the committed one, never a stand-in.
    const lastInputs = p.resyncTick >= this.head - this.history.capacity + 1 ? this.history.get(p.resyncTick) : undefined;
    if (lastInputs === undefined) {
      x.pausedReason = null;
      x.pausedRetry = false;
      x.deferred = false;
      return;
    }
    if (this.onFloor?.(p.clientId) === true) {
      x.pausedReason = StateReason.Resync;
      x.pausedRetry = true;
      return;
    }
    const epoch = x.epoch + 1;
    if (epoch >= EPOCH_LIMIT) {
      this.closeModel(p.clientId, { reason: 'exhausted', which: 3 });
      return;
    }
    const sim = this.o.sim;
    const fields = { reason: StateReason.Resync, epoch, simId: this.simId, slot: p.slot, playerCount: this.o.playerCount, tickRate: this.o.tickRate, hashInterval: this.o.hashInterval, tick: p.resyncTick, lastInputs };
    if (!this.sendReliableState(p, encodeStateV2Serialized(sim, fields, x.stateBytes), StateReason.Resync, now)) {
      x.pausedRetry = true;
      return;
    }
    x.epoch = epoch;
    x.pausedReason = null;
    x.pausedRetry = false;
    x.deferred = false;
    this.counters.state_retries++;
    p.lastStateSentAt = now;
    this.dropPendingAtState(p);
  }

  /** Sends a State; a refusal is counted by its typed error, and the State waits for its 3 s retry. */
  private sendReliableState(p: Player<I>, bytes: Uint8Array, reason: number, now: number): boolean {
    const x = this.extra(p.clientId);
    try {
      p.link.sendReliable(bytes);
    } catch (e) {
      if (!(e instanceof SendErrorV2) || this.joining === p.clientId) throw e;
      // ids_exhausted: the connection layer has closed it, and the model sees the leave.
      if (e.code === 'ids_exhausted') return false;
      if (e.code === 'unknown_connection') {
        this.counters.state_unknown_conn++; // M2-E6: no state changes, and the leave follows
        return false;
      }
      // not_connected is only a client's (C7): a server's State never meets it, so it stays typed.
      if (e.code === 'not_connected') throw e;
      if (e.code === 'too_large') this.counters.state_too_large++;
      else this.counters.state_deferred++;
      x.pausedReason = reason;
      x.deferred = true;
      p.lastStateSentAt = now; // the retry clock; nothing else is committed
      return false;
    }
    return true;
  }

  /** Inputs at or before the head that an accepted State drops, counted. */
  private dropPendingAtState(p: Player<I>): void {
    const kept = p.pending.filter((e) => e.tick > this.head);
    this.counters.inputs_dropped_at_state += p.pending.length - kept.length;
    p.pending = kept;
  }

  protected override sendState(p: Player<I>, _asked: number, now: number): void {
    const x = this.extra(p.clientId);
    // One State in flight (C15v2, SPEC §7 M2): its retry is retryState, never a second State.
    if (this.inFlight(p)) return;
    // The label is the epoch's, as Rust's: a client's first State is Start whichever path asks for it,
    // so v1's 3 s retry of a start State the floor paused does not relabel it Resync.
    const reason = x.epoch < 0 ? StateReason.Start : StateReason.Resync;
    if (this.onFloor?.(p.clientId) === true) {
      x.pausedReason = reason;
      return;
    }
    if (x.deferred && now - p.lastStateSentAt <= STATE_RETRY_MS) return; // retried at the 3 s retry, never per tick
    const epoch = x.epoch + 1; // a start State's is 0: x.epoch begins at −1
    if (epoch >= EPOCH_LIMIT) {
      this.closeModel(p.clientId, { reason: 'exhausted', which: 3 });
      return;
    }
    const sim = this.o.sim;
    const lastInputs = this.history.get(this.head) ?? new Array<I>(this.o.playerCount).fill(sim.neutralInput);
    const stateBytes = serializeStateV2(sim, this.state);
    const fields = { reason, epoch, simId: this.simId, slot: p.slot, playerCount: this.o.playerCount, tickRate: this.o.tickRate, hashInterval: this.o.hashInterval, tick: this.head, lastInputs };
    if (!this.sendReliableState(p, encodeStateV2Serialized(sim, fields, stateBytes), reason, now)) {
      x.pausedRetry = false;
      return;
    }
    x.epoch = epoch;
    x.pausedReason = null;
    x.pausedRetry = false;
    x.deferred = false;
    x.stateBytes = stateBytes;
    if (reason === StateReason.Resync) p.stats.resyncs++;
    p.resyncTick = this.head;
    p.resyncPending = true;
    // This epoch's acknowledgement starts afresh: an ack from before this State must not clear it.
    p.ackConfirmed = -1;
    p.lastStateSentAt = now;
    this.dropPendingAtState(p);
  }

  protected override onRowUnfit(): void {
    this.counters.confirm_rows_unfit++;
  }

  /**
   * v1's join with a counting link. Atomic: a refused State throws its SendErrorV2 (C15's
   * `Link(SendError)`) and leaves no slot.
   */
  override join(clientId: number, link: MessageLink, at?: number): number | null {
    if (this.byClient.has(clientId)) return super.join(clientId, link, at);
    this.joining = clientId;
    try {
      return super.join(clientId, this.countingLink(clientId, link), at);
    } catch (e) {
      this.leave(clientId);
      throw e;
    } finally {
      this.joining = null;
    }
  }

  private countingLink(clientId: number, link: MessageLink): MessageLink {
    return {
      sendReliable: (payload) => link.sendReliable(payload),
      sendUnreliable: (payload) => {
        try {
          link.sendUnreliable(payload);
        } catch (e) {
          if (!(e instanceof SendErrorV2)) throw e;
          this.counters.unreliable_refused++;
          this.extra(clientId).unreliableRefused++;
        }
      },
    };
  }

  /** C13's per-peer count of refused unreliable sends. */
  refusalsOf(clientId: number): number {
    return this.extras?.get(clientId)?.unreliableRefused ?? 0;
  }
}
