import { ByteReader } from '../core/bytes.ts';
import { checkNumber } from '../core/config.ts';
import { ModelErrorV2, decoding, sameBytes } from '../lockstep/wire-v2.ts';
import { SendErrorV2 } from '../net/reliable-v2.ts';
import { FixedStepClock } from '../time/clock.ts';
import { ReplicationClient, type ReplicationClientOptions } from './client.ts';
import { ReplicationMsg, type EntityState, type World } from './snapshot.ts';
import { ViewRunError, applySnapshotBodyV2, decodeWelcomeV2, encodeInputV2 } from './wire-v2.ts';

/**
 * The replication client under wire v2 (PROTOCOL P.8): Welcome's checks, the view fixed per input
 * under the steady rule, the canonical Snapshot apply, and the 5,000 ms snapshot stall.
 */

/**
 * M2-E23 (the maintainer's ruling of 2026-11-10): a v2 client keeps at least 128 worlds (TS keeps WORLD_HISTORY, always)
 * and holds at most 2^20 entries over them, so its world is at most this many entities.
 */
export const MAX_CLIENT_WORLD_ENTITIES_V2 = 8192;

/** P.8: closes with `stalled` after this long without a new snapshot while connected. */
export const SNAPSHOT_STALL_MS = 5000;
/** The steady rule: at most one change of the claimed view in any 16 consecutive inputs. */
const VIEW_CHANGE_SPACING = 16;

export type ReplicationClientClose = { reason: 'incompatible' | 'stalled' };

export interface ReplicationClientV2Options<I, P> extends ReplicationClientOptions<I, P> {
  simId: Uint8Array;
  /** The client's own per-world limit, 1..8192 (C15's max_world_entities): a Welcome above it is `incompatible`. */
  maxWorldEntities: number;
  onModelClose: (close: ReplicationClientClose) => void;
}

export class ReplicationClientV2<I, P = never> extends ReplicationClient<I, P> {
  /** unreliable_refused: the link refused an Input (C13); the tick goes on. */
  readonly counters = { unreliable_refused: 0 };

  private readonly simId: Uint8Array;
  private readonly limit: number;
  private readonly onModelClose: (close: ReplicationClientClose) => void;
  private closed = false;
  private worldCap: number;
  private lastNewSnapshotAt = 0;
  private claimedView: number | null = null;
  private inputsSinceViewChange = VIEW_CHANGE_SPACING;

  constructor(o: ReplicationClientV2Options<I, P>) {
    super(o);
    this.simId = o.simId;
    this.limit = checkNumber(o.maxWorldEntities, 'maxWorldEntities', { min: 1, max: MAX_CLIENT_WORLD_ENTITIES_V2, integer: true });
    this.worldCap = this.limit;
    this.onModelClose = o.onModelClose;
  }

  private close(close: ReplicationClientClose): void {
    if (this.closed) return;
    this.closed = true;
    this.onModelClose(close);
  }

  override receive(payload: Uint8Array, now: number): void {
    if (this.closed) return;
    const type = payload[0];
    if (type === ReplicationMsg.Welcome) {
      const w = decodeWelcomeV2(payload);
      if (!sameBytes(w.simId, this.simId) || w.maxWorldEntities > this.limit) {
        this.close({ reason: 'incompatible' });
        return;
      }
      this.tickRate = w.tickRate;
      this.snapshotEvery = w.snapshotEveryTicks;
      this.worldCap = w.maxWorldEntities;
      this.clock = new FixedStepClock(w.tickRate, 8);
      this.started = true;
      this.lastNewSnapshotAt = now;
    } else if (type === ReplicationMsg.Snapshot) {
      if (!this.started) return;
      const before = this.latestTick;
      const r = new ByteReader(payload);
      r.u8();
      decoding(() => this.onSnapshot(r, now));
      if (this.latestTick > before) this.lastNewSnapshotAt = now;
    } else throw new ModelErrorV2('wrong_type', `unexpected replication message ${String(type)}`);
  }

  override update(now: number, sampleInput: () => I): void {
    if (this.closed || !this.started) return;
    if (now >= this.lastNewSnapshotAt + SNAPSHOT_STALL_MS) {
      this.close({ reason: 'stalled' });
      return;
    }
    super.update(now, sampleInput);
  }

  protected override applySnapshotBody(r: ByteReader, base: World): Map<number, EntityState> {
    return applySnapshotBodyV2(r, base, this.o.schema, this.worldCap);
  }

  /** A view is fixed when the input is created: none before a snapshot is held, in every copy (P.8). */
  protected override newPendingInput(seq: number, input: I): { seq: number; input: I; view: number | null } {
    if (this.latestTick < 0) return { seq, input, view: null };
    const actual = Math.floor((this.renderTick ?? this.latestTick - this.snapshotEvery) * 256);
    this.inputsSinceViewChange++;
    let claimed: number;
    if (this.claimedView === null) claimed = actual;
    else {
      claimed = this.claimedView + 256;
      // The steady rule: exactly 256 per input, but for a change at most once in any 16 inputs.
      if (Math.abs(actual - claimed) >= 256 && this.inputsSinceViewChange >= VIEW_CHANGE_SPACING) {
        claimed = actual;
        this.inputsSinceViewChange = 0;
      }
    }
    this.claimedView = claimed;
    return { seq, input, view: claimed };
  }

  protected override sendInputMessage(recent: { seq: number; input: I; view?: number | null }[]): void {
    const hasAck = this.ackTick >= 0;
    const views = hasAck ? recent.flatMap((p) => (p.view === null || p.view === undefined ? [] : [p.view])) : [];
    try {
      this.o.link.sendUnreliable(
        encodeInputV2(this.o.input, {
          newestSeqLow: this.seq % 65536,
          inputs: recent.map((p) => p.input),
          ackLow: hasAck ? this.ackTick % 65536 : null,
          ack: this.ackTick,
          views,
          viewless: recent.length - views.length,
        }),
      );
    } catch (e) {
      // A view too far from its ack to encode: no snapshot has moved the ack for over 2^20 / 256 ticks.
      if (e instanceof ViewRunError) this.close({ reason: 'stalled' });
      else if (e instanceof SendErrorV2) this.counters.unreliable_refused++;
      else throw e;
    }
  }
}
