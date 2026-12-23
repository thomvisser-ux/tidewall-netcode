import { ByteReader, ByteWriter } from '../core/bytes.ts';
import { decodeRun, encodeRun } from '../core/runs.ts';
import type { Codec, Tick } from '../core/types.ts';
import { ModelErrorV2, SIM_ID_BYTES, canonical, decoding, endOf } from '../lockstep/wire-v2.ts';
import { MAX_ENTITIES_PER_SNAPSHOT, ReplicationMsg, type EntitySchema, type EntityState, type World } from './snapshot.ts';

/**
 * The replication model messages of wire v2 (PROTOCOL P.8, P.13): Welcome with its simId and world
 * cap, Input with its 16-bit newestSeq and ack and the view run, and the canonical-only Snapshot
 * decode-and-apply. Only ModelErrorV2 escapes a decoder.
 */

export const MAX_WORLD_ENTITIES_V2 = 2 ** 20;
export const MAX_INPUTS_PER_INPUT_V2 = 16;
/** P.8: the anchor and every d have magnitude below 2^20. */
export const VIEW_RANGE = 2 ** 20;
/** The largest Input newestSeq: tick+1's domain (v1's MAX_INPUT_SEQ). */
export const MAX_INPUT_SEQ_V2 = 0xfffffffe;

export interface WelcomeV2 {
  tickRate: number;
  snapshotEveryTicks: number;
  serverTick: Tick;
  simId: Uint8Array;
  maxWorldEntities: number;
}

export function encodeWelcomeV2(m: WelcomeV2): Uint8Array {
  return new ByteWriter(48).u8(ReplicationMsg.Welcome).varU(m.tickRate).varU(m.snapshotEveryTicks).varU(m.serverTick + 1).bytes(m.simId).varU(m.maxWorldEntities).finish();
}

export function decodeWelcomeV2(bytes: Uint8Array): WelcomeV2 {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== ReplicationMsg.Welcome) throw new ModelErrorV2('wrong_type', 'not a Welcome');
    const tickRate = r.varU();
    const snapshotEveryTicks = r.varU();
    if (tickRate < 1 || tickRate > 1000 || snapshotEveryTicks < 1) throw new ModelErrorV2('range', 'bad welcome');
    const serverTick = r.varU() - 1;
    const simId = r.bytes(SIM_ID_BYTES).slice();
    const maxWorldEntities = r.varU();
    if (maxWorldEntities < 1 || maxWorldEntities > MAX_WORLD_ENTITIES_V2) throw new ModelErrorV2('range', `maxWorldEntities ${maxWorldEntities}`);
    endOf(r);
    return { tickRate, snapshotEveryTicks, serverTick, simId, maxWorldEntities };
  });
}

// ------------------------------------------------------------------ Input

/** An encoder's input: `views` are the newest inputs' views, oldest first; `viewless` the k before them. */
export interface InputV2<I> {
  newestSeqLow: number;
  inputs: I[];
  /** Low 16 bits of the ack; null: hasAck = 0, no view run, every input viewless. */
  ackLow: number | null;
  /** The ack itself, when it is past 2^16 (the anchor is against it); ackLow when omitted. */
  ack?: number;
  views: number[];
  viewless: number;
}

/** The view run is out of range: a client view too far from its ack to encode. */
export class ViewRunError extends Error {
  override name = 'ViewRunError';
  readonly code = 'view_range';
}

export function encodeInputV2<I>(codec: Codec<I>, m: InputV2<I>): Uint8Array {
  const n = m.inputs.length;
  if (n > MAX_INPUTS_PER_INPUT_V2) throw new ModelErrorV2('range', `${n} inputs`);
  const w = new ByteWriter(128).u8(ReplicationMsg.Input).u16(m.newestSeqLow).varU(n * 2 + (m.ackLow === null ? 0 : 1));
  encodeRun(codec, w, m.inputs);
  if (m.ackLow === null) return w.finish();
  w.u16(m.ackLow);
  if (n === 0) return w.finish();
  const k = m.viewless;
  const views = m.views;
  const count = views.length;
  if (k + count !== n) throw new ModelErrorV2('range', `${k} viewless and ${count} views for ${n} inputs`);
  const ds: number[] = [];
  for (let j = 1; j < count; j++) ds.push(views[count - j]! - 256 - views[count - 1 - j]!);
  let mask = 0;
  ds.forEach((d, i) => {
    if (d !== 0) mask |= 1 << i;
  });
  w.varU(mask * 2 + (k > 0 ? 1 : 0));
  if (k > 0) w.varU(k);
  if (k < n) {
    const anchor = (m.ack ?? m.ackLow) * 256 - views[count - 1]!;
    if (Math.abs(anchor) >= VIEW_RANGE) throw new ViewRunError(`anchor ${anchor}`);
    w.varI(anchor);
  }
  for (const d of ds) {
    if (d === 0) continue;
    if (Math.abs(d) >= VIEW_RANGE) throw new ViewRunError(`d ${d}`);
    w.varI(d);
  }
  return w.finish();
}

export interface DecodedInputV2<I> {
  newestSeqLow: number;
  inputs: I[];
  ackLow: number | null;
  /** The oldest k have no view (all of them when hasAck = 0). */
  viewless: number;
  anchor: number | null;
  /** d_1 .. d_(m−1). */
  ds: number[];
  /** The views of the newest inputs, oldest first, for the reconstructed ack (P.8). */
  viewsFor(ack: number): number[];
}

export function decodeInputV2<I>(codec: Codec<I>, bytes: Uint8Array): DecodedInputV2<I> {
  return decoding(() => {
    const r = new ByteReader(bytes);
    if (r.u8() !== ReplicationMsg.Input) throw new ModelErrorV2('wrong_type', 'not an Input');
    const newestSeqLow = r.u16();
    const head = r.varU();
    const n = Math.floor(head / 2);
    if (n > MAX_INPUTS_PER_INPUT_V2) throw new ModelErrorV2('range', `${n} inputs`);
    const runStart = bytes.length - r.remaining;
    const inputs = decodeRun(codec, r, n);
    const run = new ByteWriter(64);
    encodeRun(codec, run, inputs);
    canonical(bytes.subarray(runStart, bytes.length - r.remaining), run.finish());
    const none = { newestSeqLow, inputs, anchor: null, ds: [] as number[], viewsFor: (): number[] => [] };
    if (head % 2 === 0) {
      endOf(r);
      return { ...none, ackLow: null, viewless: n };
    }
    const ackLow = r.u16();
    if (n === 0) {
      endOf(r);
      return { ...none, ackLow, viewless: 0 };
    }
    const flags = r.varU();
    const hasViewless = flags % 2 === 1;
    const mask = Math.floor(flags / 2);
    const k = hasViewless ? r.varU() : 0;
    if (hasViewless && (k < 1 || k > n)) throw new ModelErrorV2('range', `k = ${k} of ${n}`);
    const m = n - k;
    if (m <= 1 ? mask !== 0 : mask >= 2 ** (m - 1)) throw new ModelErrorV2('range', `a mask bit at or above m − 1 = ${m - 1}`);
    const anchor = k < n ? r.varI() : null;
    if (anchor !== null && Math.abs(anchor) >= VIEW_RANGE) throw new ModelErrorV2('range', `anchor ${anchor}`);
    const ds: number[] = [];
    for (let j = 1; j < m; j++) {
      if (Math.floor(mask / 2 ** (j - 1)) % 2 === 0) {
        ds.push(0);
        continue;
      }
      const d = r.varI();
      if (d === 0) throw new ModelErrorV2('noncanonical', 'a set mask bit on a zero d');
      if (Math.abs(d) >= VIEW_RANGE) throw new ModelErrorV2('range', `d ${d}`);
      ds.push(d);
    }
    endOf(r);
    const viewsFor = (ack: number): number[] => {
      if (anchor === null) return [];
      const out = new Array<number>(m);
      out[m - 1] = ack * 256 - anchor;
      for (let j = 1; j < m; j++) out[m - 1 - j] = out[m - j]! - 256 - ds[j - 1]!;
      return out;
    };
    return { newestSeqLow, inputs, ackLow, viewless: k, anchor, ds, viewsFor };
  });
}

/** P.8: congruent to `low` in [R − 2^15, R + 2^15), R the highest received (0 before any). */
export function reconstructSeq(low: number, highest: number): number {
  const floor = highest - 32768;
  const v = floor + ((((low - floor) % 65536) + 65536) % 65536);
  if (v < 0 || v > MAX_INPUT_SEQ_V2) throw new ModelErrorV2('tick_range', `newestSeq low ${low} against ${highest}`);
  return v;
}

/** P.8: ack = T − ((T − ackLow) mod 2^16). No server tick yet, or a result below 0, is FATAL. */
export function reconstructAck(ackLow: number, T: Tick): number {
  if (T < 0) throw new ModelErrorV2('ack_range', 'an ack with no server tick yet');
  const ack = T - (((T - ackLow) % 65536) + 65536) % 65536;
  if (ack < 0) throw new ModelErrorV2('ack_range', `ack low ${ackLow} against ${T}`);
  return ack;
}

// ------------------------------------------------------------------ Snapshot

export function decodeSnapshotHeaderV2(r: ByteReader): { tick: Tick; baselineTick: Tick; lastProcessedSeq: number } {
  return decoding(() => {
    const tick = r.varUMax(MAX_INPUT_SEQ_V2);
    const baselineTick = r.varU() - 1;
    const lastProcessedSeq = r.varU() - 1;
    if (baselineTick >= tick) throw new ModelErrorV2('range', 'baseline not older than snapshot');
    return { tick, baselineTick, lastProcessedSeq };
  });
}

/**
 * The world after a snapshot's body, canonical-only (P.13): no set bit with delta 0, no update
 * that is not new with an empty mask, no `isNew` on an entity the reference holds with the same
 * type, no id updated twice, no id both despawned and updated, no despawn of an absent entity, and
 * a world of at most `maxWorld` entities.
 */
export function applySnapshotBodyV2(r: ByteReader, base: World, schema: EntitySchema, maxWorld: number): Map<number, EntityState> {
  return decoding(() => {
    const world = new Map<number, EntityState>(base);
    const despawned = new Set<number>();
    const despawnCount = r.varU();
    if (despawnCount > MAX_ENTITIES_PER_SNAPSHOT) throw new ModelErrorV2('range', `${despawnCount} despawns`);
    for (let i = 0; i < despawnCount; i++) {
      const id = r.varU();
      if (!base.has(id) || despawned.has(id)) throw new ModelErrorV2('noncanonical', `a despawn of ${id}, not held or repeated`);
      despawned.add(id);
      world.delete(id);
    }
    const updated = new Set<number>();
    const updateCount = r.varU();
    if (updateCount > MAX_ENTITIES_PER_SNAPSHOT) throw new ModelErrorV2('range', `${updateCount} updates`);
    for (let i = 0; i < updateCount; i++) {
      const id = r.varU();
      if (updated.has(id) || despawned.has(id)) throw new ModelErrorV2('noncanonical', `update ${id} repeated, or despawned too`);
      updated.add(id);
      const flags = r.varU();
      const isNew = flags % 2 === 1;
      const mask = Math.floor(flags / 2);
      const prev = base.get(id);
      let type: number;
      let fields: Int32Array;
      if (isNew) {
        type = r.varU();
        const count = schema[type];
        if (count === undefined) throw new ModelErrorV2('unknown_entity', `unknown entity type ${type}`);
        if (prev !== undefined && prev.type === type) throw new ModelErrorV2('noncanonical', `isNew on held entity ${id}`);
        fields = new Int32Array(count);
      } else {
        if (prev === undefined) throw new ModelErrorV2('unknown_entity', `delta for unknown entity ${id}`);
        if (mask === 0) throw new ModelErrorV2('noncanonical', `an empty update of ${id}`);
        type = prev.type;
        fields = prev.fields.slice();
      }
      if (mask >= 2 ** fields.length) throw new ModelErrorV2('range', 'field mask exceeds schema');
      for (let f = 0; f < fields.length; f++) {
        if (Math.floor(mask / 2 ** f) % 2 === 0) continue;
        const delta = r.varI();
        if (delta === 0) throw new ModelErrorV2('noncanonical', 'a set field bit with delta 0');
        fields[f] = (fields[f]! + delta) | 0;
      }
      world.set(id, { type, fields });
    }
    if (world.size > maxWorld) throw new ModelErrorV2('world_cap', `a world of ${world.size} over ${maxWorld}`);
    endOf(r);
    return world;
  });
}
