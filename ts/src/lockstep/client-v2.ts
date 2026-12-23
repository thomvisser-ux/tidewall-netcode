import { checkNumber } from '../core/config.ts';
import { SendErrorV2 } from '../net/reliable-v2.ts';
import { LockstepClient, type LockstepClientOptions } from './client.ts';
import { LockstepMsg, MAX_INPUTS_PER_MESSAGE, StateReason } from './messages.ts';
import { MAX_LOCKSTEP_WINDOW, ModelErrorV2, decodeConfirmV2, decodeStateV2, encodeInputsV2, sameBytes, stateSimIdV2 } from './wire-v2.ts';

/**
 * The lockstep client under wire v2 (PROTOCOL P.8): v1's prediction and rollback, with v2's
 * messages, the epoch echo and the `incompatible` close before stepping (P.8). A refused message
 * throws ModelErrorV2: the caller closes `protocol_violation` (`model`).
 */

export interface LockstepClientV2Options<S, I> extends LockstepClientOptions<S, I> {
  simId: Uint8Array;
  /** The client's own closes; the caller maps them to the connection's. */
  onModelClose: (close: { reason: 'incompatible' }) => void;
}

export class LockstepClientV2<S, I> extends LockstepClient<S, I> {
  /** The epoch of the newest State this client has applied. */
  epoch = 0;
  /** unreliable_refused: the link refused an Inputs (C13); the tick goes on. */
  readonly counters = { unreliable_refused: 0 };

  private readonly simId: Uint8Array;
  private readonly onModelClose: (close: { reason: 'incompatible' }) => void;
  private closed = false;
  /** Consecutive head samples below the estimate by more than the margin, and the highest of them. */
  private lowSamples = 0;
  private lowest = 0;

  constructor(o: LockstepClientV2Options<S, I>) {
    if (o.inputDelayTicks !== undefined) checkNumber(o.inputDelayTicks, 'inputDelayTicks', { min: 0, max: 64, integer: true });
    if (o.maxPredictionTicks !== undefined) checkNumber(o.maxPredictionTicks, 'maxPredictionTicks', { min: 1, max: 256, integer: true });
    super(o);
    this.simId = o.simId;
    this.onModelClose = o.onModelClose;
  }

  override receive(payload: Uint8Array, now: number): void {
    if (this.closed) return;
    const type = payload[0];
    if (type === LockstepMsg.State) {
      // Before the state decodes: another sim's state need not decode under this one's codec (P.8).
      if (!sameBytes(stateSimIdV2(payload), this.simId)) {
        this.closed = true;
        this.onModelClose({ reason: 'incompatible' });
        return;
      }
      const m = decodeStateV2(this.sim, payload);
      const resync = this.started && m.reason !== StateReason.Start;
      if (resync && (m.slot !== this.slot || m.playerCount !== this.playerCount || m.tickRate !== this.tickRate || m.hashInterval !== this.hashInterval)) {
        throw new ModelErrorV2('range', 'a resync State with other session parameters'); // M2-E53
      }
      // M2-E52: the client replays the gap between this tick and its own, so an unbounded one is a hang.
      if (resync && Math.abs(m.tick - this.localTick) > MAX_LOCKSTEP_WINDOW) {
        throw new ModelErrorV2('tick_range', `a resync State at ${m.tick}, ${Math.abs(m.tick - this.localTick)} ticks from the client`);
      }
      // A hash from before this State describes a state it replaces: never in the new epoch (P.8).
      this.pendingHash = undefined;
      this.epoch = m.epoch;
      this.applyState(m, now);
    } else if (type === LockstepMsg.Confirm) {
      // Dropped before the State, as v1 (C15): a Confirm's rows need the session's player count.
      if (this.started) this.applyConfirm(decodeConfirmV2(this.sim.input, payload, this.playerCount), now);
    } else throw new ModelErrorV2('wrong_type', `unexpected lockstep message ${String(type)}`);
  }

  /**
   * resilience.md §5: the decaying maximum forgets a forward clock step at 20 ms per second, so it
   * re-seeds when 3 consecutive samples fall below it by more than max(4 × RTTVAR, 2 ticks).
   */
  protected override sampleHead(v: number, now: number): void {
    const current = this.headOffset.get(now);
    if (current !== undefined && current - v > Math.max(4 * this.linkStats().rttVarMs, 2000 / this.tickRate)) {
      this.lowest = this.lowSamples === 0 ? v : Math.max(this.lowest, v);
      if (++this.lowSamples >= 3) {
        this.lowSamples = 0;
        this.headOffset.reseed(this.lowest, now);
        return;
      }
    } else {
      this.lowSamples = 0;
    }
    this.headOffset.sample(v, now);
  }

  protected override sendInputs(): void {
    const newest = this.highestInputTick;
    const start = Math.max(this.serverAckedInputTick + 1, newest - MAX_INPUTS_PER_MESSAGE + 1, 0);
    const inputs: I[] = [];
    for (let t = start; t <= newest; t++) inputs.push(this.localInputs.get(t) ?? this.lastOwnInput);
    const hash = this.pendingHash;
    try {
      this.link.sendUnreliable(
        encodeInputsV2(this.sim.input, {
          startLow: start % 65536,
          confirmedLow: this.confirmedTick >= 0 ? this.confirmedTick % 65536 : null,
          inputs,
          epoch: this.epoch,
          hash: hash === undefined ? null : { low: hash.tick % 65536, value: hash.value },
        }),
      );
    } catch (e) {
      if (!(e instanceof SendErrorV2)) throw e;
      this.counters.unreliable_refused++;
      return; // the next Inputs carries these again, and the hash's repeats are unspent
    }
    if (hash !== undefined && --hash.sendsLeft === 0) this.pendingHash = undefined;
  }
}
