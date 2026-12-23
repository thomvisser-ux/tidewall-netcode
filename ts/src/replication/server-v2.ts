import { ConfigError, checkNumber, isPowerOfTwo } from '../core/config.ts';
import type { LinkStats, MessageLink, MessageLinkV2, Tick } from '../core/types.ts';
import { ModelErrorV2, SIM_ID_BYTES } from '../lockstep/wire-v2.ts';
import { SendErrorV2 } from '../net/reliable-v2.ts';
import { WORLD_HISTORY } from './client.ts';
import { MAX_CLIENT_WORLD_ENTITIES_V2 } from './client-v2.ts';
import { ReplicationServer, type Client, type ReplicationServerOptions } from './server.ts';
import { ReplicationMsg, type EntityState, type World } from './snapshot.ts';
import { decodeInputV2, encodeWelcomeV2, reconstructAck, reconstructSeq } from './wire-v2.ts';

/**
 * The replication server under wire v2 (PROTOCOL P.8): Welcome's simId and world cap, Input's
 * 16-bit newestSeq and ack, a view per input with the server's bounds, the tick window.
 *
 * TS has no retained-versions limit, unlike Rust's server (M2WP26-RESERVATION-LAG, redesigned in
 * M2-WP19): after a snapshot tick, while a session's live entity versions would leave no room
 * under its `reservation()` for the next tick's world, Rust resets clients one at a time to their
 * newest acknowledged world, so a reset client's next Snapshot is a delta on it and no entity is
 * taken. Clients are ranked once per snapshot tick by an estimate of the versions only their own
 * records hold (each record's share, read once the tick's records are built), not by an exact
 * count. It is a local resource limit, not protocol (no wire change), and acts only on a
 * `reservation()` TS does not have.
 */

/** P.8: the tick passing 2^15 beyond the newest ack applied (or the join tick). */
const TICK_WINDOW = 2 ** 15;
/** The client's bounded interpolation delay in the view floor (SPEC §4.5), its render clamp in ticks. */
const MAX_INTERPOLATION_TICKS = 30;

export type ReplicationModelClose = { reason: 'exhausted'; which: 4 };

export interface ReplicationServerV2Options<I> extends ReplicationServerOptions<I> {
  simId: Uint8Array;
  /** 1..8192 (M2-E23: no v2 client holds more); the client refuses a session whose cap exceeds its own limit. */
  maxWorldEntities: number;
  /** The hard bound on rewind, a title parameter (SPEC §4.5). One second of ticks unless given. */
  maxRewindTicks?: number;
  /** The server-measured RTT per client, for the view floor. Without it the floor is maxRewindTicks alone. */
  linkStats?: (clientId: number) => LinkStats;
  onModelClose: (clientId: number, close: ReplicationModelClose) => void;
}

/** The world history every v2 client keeps at least (M2-E23). */
export const CLIENT_WORLD_HISTORY = WORLD_HISTORY;
/** How many records a client's ring keeps past it (M2-WP26): one acknowledged, the newest, and the newest others. */
export const PINNED_RECORDS = 3;

/** A record the ring moved past (M2-WP26). */
interface Pin {
  tick: Tick;
  world: World;
  /** An ack named it: the client applied it, so holds it until it applies a Snapshot on its slot. */
  acked: boolean;
  /** The first Snapshot sent after it on its slot in a CLIENT_WORLD_HISTORY ring: from then the client may not hold it. */
  shadow: Tick | null;
}

/**
 * An entity's newest accepted write (M2-WP26): its Snapshot's tick and the score it cleared, given back if the write
 * is found lost. A rewrite supersedes it without carrying its score (review round 1, F3).
 */
interface Write {
  tick: Tick;
  own: number;
}

/**
 * Whether a client whose newest is `ack` holds a kept world: it acknowledged it, so applied it, and no Snapshot on its
 * slot in a CLIENT_WORLD_HISTORY ring has been sent since, so nothing can have displaced it, in whatever order
 * Snapshots arrived. Every v2 client keeps at least that many worlds (M2-E23).
 */
export function pinHolds(pin: Pick<Pin, 'tick' | 'acked' | 'shadow'>, ack: Tick): boolean {
  return pin.acked && pin.tick <= ack && pin.shadow === null;
}

interface ClientV2 {
  /** R: the highest newestSeq received. */
  highestNewest: number;
  ackApplied: Tick | null;
  joinTick: Tick;
  /** The view of the last applied input, for a repeated one. */
  lastView: number | null;
  unreliableRefused: number;
  lastSendRefused: boolean;
  /** By id, each owed entity's write in flight (M2-WP26). */
  writes: Map<number, Write>;
  /** Records the ring moved past (M2-WP26): the newest ack's, and the newest others, which a late ack may name. */
  pins: Pin[];
  /** Whether the Snapshot being built is on the ack before the newest, whose record was gone. */
  olderBase: boolean;
  /** Whether the Snapshot being built is on a baseline a history or more old. */
  staleBase: boolean;
}

/** Judged before v1's constructor, whose clock and buffers would throw untyped on these. */
function checkedOptions<I>(o: ReplicationServerV2Options<I>): ReplicationServerV2Options<I> {
  if (o.tickRate !== undefined) checkNumber(o.tickRate, 'tickRate', { min: 1, max: 1000, integer: true });
  if (o.snapshotEveryTicks !== undefined) checkNumber(o.snapshotEveryTicks, 'snapshotEveryTicks', { min: 1, integer: true });
  // C15: b = it − 24, and the worst case, a 20-byte header and max(b, ⌊b ÷ 4⌋ + 5). C6v2: on the floor that Snapshot,
  // its 3-byte unreliable frame and the largest ECN block, 17 bytes, share one 1,167-byte body, so b ≤ 1,127.
  if (o.maxSnapshotBytes !== undefined) checkNumber(o.maxSnapshotBytes, 'maxSnapshotBytes', { min: 24, max: 1151, integer: true });
  if (o.maxInputQueue !== undefined) checkNumber(o.maxInputQueue, 'maxInputQueue', { min: 1, integer: true });
  if (o.historyTicks !== undefined) {
    // A record must reach the kept ones before the client's history wraps, or a Snapshot on its slot goes unseen.
    checkNumber(o.historyTicks, 'historyTicks', { min: 1, max: WORLD_HISTORY, integer: true });
    if (!isPowerOfTwo(o.historyTicks)) throw new ConfigError('historyTicks', 'not_power_of_two', String(o.historyTicks));
  }
  return o;
}

export class ReplicationServerV2<I> extends ReplicationServer<I> {
  /**
   * P.8's view counters. unreliable_refused: the link refused a Snapshot (C13), and the tick goes on.
   * entities_deferred: a new entity held back because the client's world is at maxWorldEntities (P.8).
   * scores_restored: a write's cleared score given back, the newest ack having passed its Snapshot without
   * naming it; stale_baselines: Snapshots sent on a baseline a history or more old (M2-WP26).
   */
  readonly counters = {
    view_none: 0,
    view_future: 0,
    view_bounded: 0,
    view_unsteady: 0,
    unreliable_refused: 0,
    entities_deferred: 0,
    snapshots_waited: 0,
    scores_restored: 0,
    stale_baselines: 0,
    older_baselines: 0,
    own_slot_skips: 0,
  };

  private readonly simId: Uint8Array;
  private readonly maxWorld: number;
  private readonly maxRewind: number;
  private readonly linkStats: ((clientId: number) => LinkStats) | undefined;
  private readonly onModelClose: (clientId: number, close: ReplicationModelClose) => void;
  private readonly extras = new Map<number, ClientV2>();
  private readonly links = new Map<number, MessageLinkV2>();

  constructor(options: ReplicationServerV2Options<I>) {
    super(checkedOptions(options));
    if (options.simId.length !== SIM_ID_BYTES) throw new ConfigError('simId', 'below_minimum', `a simId of ${options.simId.length} bytes`);
    this.simId = options.simId;
    this.maxWorld = checkNumber(options.maxWorldEntities, 'maxWorldEntities', { min: 1, max: MAX_CLIENT_WORLD_ENTITIES_V2, integer: true });
    this.maxRewind = checkNumber(options.maxRewindTicks ?? this.o.tickRate, 'maxRewindTicks', { min: 0, integer: true });
    this.linkStats = options.linkStats;
    this.onModelClose = options.onModelClose;
  }

  /** Atomic: a refused Welcome throws its SendErrorV2 (C15's `Link(SendError)`), and the game holds no client. */
  override join(clientId: number, link: MessageLinkV2): void {
    // A second join of a live client changes nothing, its link included: sends and the wait check stay on one.
    if (this.clients.has(clientId)) return;
    // A plain MessageLink can reach here through a base-class reference: refused, typed, before anything changes.
    if (typeof (link as Partial<MessageLinkV2>).unreliableQueued !== 'function') {
      throw new ConfigError('link', 'wrong_shape', 'a v2 replication link answers unreliableQueued() (MessageLinkV2)');
    }
    this.links.set(clientId, link);
    this.extras.set(clientId, {
      highestNewest: 0,
      ackApplied: null,
      joinTick: this.tick,
      lastView: null,
      unreliableRefused: 0,
      lastSendRefused: false,
      writes: new Map(),
      pins: [],
      olderBase: false,
      staleBase: false,
    });
    try {
      super.join(clientId, {
        sendReliable: (payload) => link.sendReliable(payload),
        sendUnreliable: (payload) => {
          try {
            link.sendUnreliable(payload);
          } catch (e) {
            if (!(e instanceof SendErrorV2)) throw e;
            this.counters.unreliable_refused++;
            const x = this.extras.get(clientId);
            if (x !== undefined) {
              x.unreliableRefused++;
              x.lastSendRefused = true;
            }
          }
        },
      });
    } catch (e) {
      this.leave(clientId);
      throw e;
    }
  }

  /** C15v2: while the last Snapshot waits unsent, as on the connection's floor, the next waits too, counted. */
  protected override snapshotWaits(clientId: number): boolean {
    if (this.links.get(clientId)?.unreliableQueued() !== true) return false;
    this.counters.snapshots_waited++;
    this.evictSlot(clientId);
    return true;
  }

  /** A tick that sends nothing still ages out what its slot held (M2-WP26), as a sent one displaces it. */
  private evictSlot(clientId: number): void {
    const c = this.clients.get(clientId);
    const x = this.extras.get(clientId);
    if (c === undefined || x === undefined) return;
    const displaced = c.sent.slotKey(this.tick);
    if (displaced === undefined) return;
    const world = c.sent.get(displaced);
    c.sent.delete(displaced);
    if (world !== undefined) this.retire(c, x, displaced, world);
  }

  /** Brings the kept records up to the newest ack: one acknowledged, the newest; none it passed unacknowledged. */
  private settlePins(c: Client<I>, x: ClientV2): void {
    const ack = c.ackTick;
    if (ack < 0) return;
    for (const pin of x.pins) if (pin.tick === ack) pin.acked = true;
    const newest = Math.max(-1, ...x.pins.filter((p) => p.acked).map((p) => p.tick));
    x.pins = x.pins.filter((p) => (p.acked ? p.tick === newest : p.tick >= ack));
  }

  /** A record the ring displaced: the newest ack's replaces the acknowledged one; one newer than the ack the oldest such. */
  private retire(c: Client<I>, x: ClientV2, tick: Tick, world: World): void {
    this.settlePins(c, x);
    const ack = c.ackTick;
    const acked = tick === ack;
    if (!acked && tick < ack) return;
    const pin: Pin = { tick, world, acked, shadow: null };
    if (acked) x.pins = x.pins.filter((p) => !p.acked);
    else if (x.pins.filter((p) => !p.acked).length >= PINNED_RECORDS - 1) {
      const oldest = Math.min(...x.pins.filter((p) => !p.acked).map((p) => p.tick));
      x.pins = x.pins.filter((p) => p.acked || p.tick !== oldest);
    }
    x.pins.push(pin);
  }

  /** A refused send leaves no record: the client was never sent that world, so its slot coming round must pin nothing. */
  protected override lastSendAccepted(c: Client<I>, tick: Tick): boolean {
    const x = this.extras.get(c.clientId);
    if (x === undefined || !x.lastSendRefused) return true;
    x.lastSendRefused = false;
    c.sent.delete(tick);
    return false;
  }

  /**
   * M2-WP26: the newest ack's record, in the ring or pinned past it, however old: the client acknowledges its
   * newest world, so it holds it, and a stale ack no longer means a full Snapshot from the empty world.
   */
  protected override baselineOf(c: Client<I>, tick: Tick): { tick: Tick; world: World } | undefined {
    const x = this.extras.get(c.clientId);
    if (x === undefined) return super.baselineOf(c, tick);
    const ack = c.ackTick;
    this.settlePins(c, x);
    const inRing = ack >= 0 ? c.sent.get(ack) : undefined;
    // An ack whose record is gone (it arrived after the ring reused its slot): the acknowledged world the client still
    // holds is the baseline.
    let b: { tick: Tick; world: World } | undefined;
    if (inRing !== undefined) b = { tick: ack, world: inRing };
    else if (ack >= 0) {
      const held = x.pins.find((pin) => pinHolds(pin, ack)); // settlePins left at most one acknowledged
      if (held !== undefined) b = { tick: held.tick, world: held.world };
    }
    x.olderBase = b !== undefined && b.tick !== ack;
    x.staleBase = b !== undefined && tick - b.tick >= this.o.historyTicks;
    return b;
  }

  /**
   * A Snapshot on its own baseline's slot would, once applied, displace the world later Snapshots are built on while
   * the client's ack of it is outstanding: skipped, as a waited tick (review round 2, G2). A cadence that is a multiple
   * of the history has every Snapshot on one slot, so nothing can be skipped.
   */
  protected override skipsSnapshot(c: Client<I>, tick: Tick, b: { tick: Tick; world: World } | undefined): boolean {
    if (b === undefined || this.o.snapshotEveryTicks % CLIENT_WORLD_HISTORY === 0 || (tick - b.tick) % CLIENT_WORLD_HISTORY !== 0) return false;
    this.counters.own_slot_skips++;
    this.evictSlot(c.clientId);
    return true;
  }

  /**
   * M2-WP26: a write is judged by the newest ack. At its tick it landed; past it, the client acknowledged a later
   * Snapshot and not that one, so the world it holds lacks the write, and the score it cleared comes back.
   */
  protected override heldScore(c: Client<I>, id: number): number {
    const held = super.heldScore(c, id);
    const x = this.extras.get(c.clientId);
    const w = x?.writes.get(id);
    if (x === undefined || w === undefined || c.ackTick < 0 || w.tick > c.ackTick) return held;
    x.writes.delete(id);
    if (w.tick === c.ackTick) return held;
    this.counters.scores_restored++;
    return held + w.own;
  }

  protected override dropScore(c: Client<I>, id: number): void {
    super.dropScore(c, id);
    this.extras.get(c.clientId)?.writes.delete(id);
  }

  /** An entity owed nothing keeps no write: the world the client acknowledges has its value. */
  protected override owedSettled(c: Client<I>, changed: readonly { id: number }[]): void {
    const x = this.extras.get(c.clientId);
    if (x === undefined || x.writes.size === 0) return;
    const owed = new Set(changed.map((e) => e.id));
    for (const id of x.writes.keys()) if (!owed.has(id)) x.writes.delete(id);
  }

  /** The ack's record leaving the ring is pinned instead (M2-WP26). */
  protected override beforeRecord(c: Client<I>, tick: Tick): void {
    const x = this.extras.get(c.clientId);
    const displaced = c.sent.slotKey(tick);
    if (x === undefined || displaced === undefined) return;
    const world = c.sent.get(displaced);
    if (world !== undefined) this.retire(c, x, displaced, world);
  }

  /** Each write remembers its tick and the score it cleared; a rewrite supersedes the one before it (M2-WP26). */
  protected override snapshotAccepted(c: Client<I>, tick: Tick, written: readonly { id: number; score: number }[]): void {
    const x = this.extras.get(c.clientId);
    if (x === undefined) return;
    for (const { id, score } of written) x.writes.set(id, { tick, own: score });
    if (x.staleBase) this.counters.stale_baselines++;
    if (x.olderBase) this.counters.older_baselines++;
    for (const pin of x.pins) if (pin.shadow === null && (tick - pin.tick) % CLIENT_WORLD_HISTORY === 0) pin.shadow = tick;
  }

  /** C13's per-peer count of refused unreliable sends. */
  refusalsOf(clientId: number): number {
    return this.extras.get(clientId)?.unreliableRefused ?? 0;
  }

  override leave(clientId: number): void {
    this.links.delete(clientId);
    this.extras.delete(clientId); // first: the game's onLeave can call back in, and finds neither map holding it
    super.leave(clientId);
  }

  protected override sendWelcome(link: MessageLink): void {
    link.sendReliable(encodeWelcomeV2({ tickRate: this.o.tickRate, snapshotEveryTicks: this.o.snapshotEveryTicks, serverTick: this.tick, simId: this.simId, maxWorldEntities: this.maxWorld }));
  }

  /** Throws ModelErrorV2 on a refused message: the caller closes `protocol_violation` (`model`). */
  override receive(clientId: number, payload: Uint8Array): void {
    const c = this.clients.get(clientId);
    const x = this.extras.get(clientId);
    if (c === undefined || x === undefined) return;
    if (payload[0] !== ReplicationMsg.Input) throw new ModelErrorV2('wrong_type', 'unexpected replication message');
    const m = decodeInputV2(this.o.game.input, payload);
    const newestSeq = reconstructSeq(m.newestSeqLow, x.highestNewest);
    const count = m.inputs.length;
    if (count > newestSeq + 1) throw new ModelErrorV2('range', 'input sequence underflow');
    let views: number[] = [];
    if (m.ackLow !== null) {
      const ack = reconstructAck(m.ackLow, this.tick);
      views = m.viewsFor(ack);
      if (ack > c.ackTick) c.ackTick = ack;
      if (x.ackApplied === null || ack > x.ackApplied) x.ackApplied = ack;
    }
    if (m.ds.filter((d) => d !== 0).length > 1) this.counters.view_unsteady++;
    if (newestSeq > x.highestNewest) x.highestNewest = newestSeq;
    for (let i = 0; i < count; i++) {
      const seq = newestSeq - count + 1 + i;
      if (seq <= c.highestSeq) continue;
      c.queue.push({ seq, input: m.inputs[i]!, view: i < m.viewless ? null : views[i - m.viewless]! });
      c.highestSeq = seq;
    }
  }

  override update(now = this.o.now()): void {
    super.update(now);
    for (const clientId of [...this.clients.keys()]) {
      const x = this.extras.get(clientId);
      if (x === undefined) continue;
      if (this.tick - (x.ackApplied ?? x.joinTick) > TICK_WINDOW) {
        this.leave(clientId);
        this.onModelClose(clientId, { reason: 'exhausted', which: 4 });
      }
    }
  }

  /** P.8: the world after a snapshot applies holds at most maxWorldEntities: baseline − despawns + new. */
  protected override admitsUpdate(record: ReadonlyMap<number, EntityState>, id: number): boolean {
    if (record.has(id) || record.size < this.maxWorld) return true;
    this.counters.entities_deferred++;
    return false;
  }

  /** The lower bound on a view at `tick`, ×256: the floor (SPEC §4.5) or maxRewindTicks, whichever is later. */
  private viewBound256(clientId: number, tick: Tick): number {
    const rewind = tick - this.maxRewind;
    if (this.linkStats === undefined) return Math.max(rewind, 0) * 256;
    const stepMs = 1000 / this.o.tickRate;
    const floor = tick - Math.ceil(this.linkStats(clientId).rttMs / stepMs) - MAX_INTERPOLATION_TICKS;
    return Math.max(rewind, floor, 0) * 256;
  }

  protected override viewFor(c: Client<I>, next: { seq: number; input: I; view?: number | null } | undefined, tick: Tick): number {
    const x = this.extras.get(c.clientId);
    if (x === undefined) return c.viewTick;
    const bound = this.viewBound256(c.clientId, tick);
    const top = tick * 256;
    let view: number;
    if (next === undefined) view = Math.min(top, Math.max(bound, x.lastView ?? bound));
    else if (next.view === null || next.view === undefined) {
      this.counters.view_none++;
      view = bound;
    } else if (next.view > top) {
      this.counters.view_future++;
      view = top;
    } else if (next.view < bound) {
      this.counters.view_bounded++;
      view = bound;
    } else view = next.view;
    x.lastView = view;
    return view / 256;
  }
}
