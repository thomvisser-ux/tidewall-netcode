// The arena comes through arena.ts, the seam guard's one allowed edge out of src/ (test/seam-guard.ts).
import { arenaInputCodec, arenaSchema, type ArenaInput } from './arena.ts';
import { ByteReader, ByteWriter, ProtocolError } from '../../../core/bytes.ts';
import { encodeRun } from '../../../core/runs.ts';
import { ModelErrorV2 } from '../../../lockstep/wire-v2.ts';
import { applySnapshotBodyV2, decodeInputV2, decodeSnapshotHeaderV2, decodeWelcomeV2, encodeInputV2, encodeWelcomeV2, reconstructAck, reconstructSeq } from '../../../replication/wire-v2.ts';
import { ReplicationMsg, type EntityState, type World } from '../../../replication/snapshot.ts';
import { ReplicationClientV2 } from '../../../replication/client-v2.ts';
import type { MessageLink } from '../../../core/types.ts';
import { GeneratorError, RecordSet, bytes, concat, fill, hex, omitted, verdict, type JsonObject } from '../record.ts';

/**
 * The v2 replication Welcome and Input categories of C8v2 (PROTOCOL v2 P.8, P.13; wire-v2.md R4's
 * view-run, `newestSeq` and viewless bullets), over the arena: `replication_welcome_v2` and
 * `replication_input_v2`. Every output is the reference's own decoder's.
 *
 * An Input row may carry the server's tick (`in.serverTick`) and the highest sequence it has
 * received (`in.highestSeq`); it then also gives the server's reconstructions: `ack`
 * (reconstructAck), `newestSeq` (reconstructSeq) and the newest inputs' `views` read against that
 * ack, oldest first; a reconstruction outside its range rejects. Inputs are their wire bytes.
 */

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

const note = (n: string | undefined): { note?: string } => (n === undefined ? {} : { note: n });
const inputOf = (b: number): ArenaInput => arenaInputCodec.decode(new ByteReader(bytes(b)));

function inputBytes(items: readonly ArenaInput[]): number[] {
  const w = new ByteWriter(items.length + 1);
  for (const i of items) arenaInputCodec.encode(w, i);
  return [...w.finish()];
}

function varU(v: number, width?: number): Uint8Array {
  const out: number[] = [];
  let x = v;
  do {
    const b = x % 128;
    x = Math.floor(x / 128);
    out.push(x > 0 ? b | 0x80 : b);
  } while (x > 0);
  while (width !== undefined && out.length < width) {
    out[out.length - 1]! |= 0x80;
    out.push(0);
  }
  return Uint8Array.from(out);
}

/** A signed varint as the reference writes one (zigzag, then varU). */
function varI(v: number): Uint8Array {
  return varU(v >= 0 ? v * 2 : -v * 2 - 1);
}

// ------------------------------------------------------------------ Welcome

const SIM_ID = fill(32, (i) => 0x51 + i);

export function replicationWelcomeV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeWelcomeV2(b), ModelErrorV2);
    check(name, expect, v.ok);
    const out: JsonObject | 'reject' = v.ok ? { tickRate: v.value.tickRate, snapshotEveryTicks: v.value.snapshotEveryTicks, serverTick: v.value.serverTick, simId: hex(v.value.simId), maxWorldEntities: v.value.maxWorldEntities } : 'reject';
    s.add({ case: name, in: { bytes: hex(b) }, out, ...note(why) });
  };
  const w = (o: { tickRate?: number; every?: number; tick?: number; cap?: number } = {}): Uint8Array => encodeWelcomeV2({ tickRate: o.tickRate ?? 60, snapshotEveryTicks: o.every ?? 2, serverTick: o.tick ?? 1000, simId: SIM_ID, maxWorldEntities: o.cap ?? 2000 });
  const raw = (tickRate: Uint8Array, every: Uint8Array, tickPlus1: Uint8Array, cap: Uint8Array, tail = bytes()): Uint8Array => concat(bytes(ReplicationMsg.Welcome), tickRate, every, tickPlus1, SIM_ID, cap, tail);
  add('rw2-a-1', 'accept', w(), 'a session at tick 1000');
  add('rw2-a-2', 'accept', w({ tickRate: 1000, every: 1, tick: 2 ** 32 - 2 }), 'tickRate 1000, a snapshot every tick, the last tick');
  add('rw2-b', 'accept', w({ tick: -1 }), 'no server tick yet (tick+1 = 0)');
  add('rw2-c-1', 'accept', w({ cap: 1 }), 'maxWorldEntities 1');
  add('rw2-c-2', 'accept', w({ cap: 2 ** 20 }), 'maxWorldEntities 2^20');
  add('rw2-d-1', 'reject', raw(varU(60), varU(2), varU(1), varU(0)), 'maxWorldEntities 0');
  add('rw2-d-2', 'reject', raw(varU(60), varU(2), varU(1), varU(2 ** 20 + 1)), 'maxWorldEntities 2^20 + 1');
  add('rw2-e-1', 'reject', raw(varU(0), varU(2), varU(1), varU(9)), 'tickRate 0');
  add('rw2-e-2', 'reject', raw(varU(1001), varU(2), varU(1), varU(9)), 'tickRate 1001');
  add('rw2-e-3', 'reject', raw(varU(60), varU(0), varU(1), varU(9)), 'snapshotEveryTicks 0');
  add('rw2-f', 'reject', concat(w(), bytes(0)), 'a trailing byte');
  add('rw2-g-1', 'reject', w().subarray(0, w().length - 1), 'truncated inside maxWorldEntities');
  add('rw2-g-2', 'reject', w().subarray(0, 20), 'truncated inside simId');
  add('rw2-h', 'reject', concat(bytes(ReplicationMsg.Input), w().subarray(1)), 'an Input type byte');
  add('rw2-i-1', 'reject', raw(varU(60, 2), varU(2), varU(1), varU(9)), 'a non-canonical tickRate');
  add('rw2-i-2', 'reject', raw(varU(60), varU(2), varU(1), varU(9, 2)), 'a non-canonical maxWorldEntities');
  return s;
}

// ------------------------------------------------------------------ Input

const N = inputOf(0x05);
const R = inputOf(0x06);
const L = inputOf(0x04);

interface Server {
  serverTick: number;
  highestSeq: number;
}

export function replicationInputV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, server?: Server, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const m = decodeInputV2(arenaInputCodec, b);
      const fields: JsonObject = { newestSeqLow: m.newestSeqLow, inputs: inputBytes(m.inputs), ...(m.ackLow === null ? {} : { ackLow: m.ackLow }), viewless: m.viewless };
      if (server === undefined) return fields;
      const newestSeq = reconstructSeq(m.newestSeqLow, server.highestSeq);
      if (m.ackLow === null) return { ...fields, newestSeq };
      const ack = reconstructAck(m.ackLow, server.serverTick);
      return { ...fields, newestSeq, ack, views: m.viewsFor(ack) };
    }, ModelErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: server === undefined ? { bytes: hex(b) } : { bytes: hex(b), ...server }, out: v.ok ? v.value : 'reject', ...note(why) });
  };
  const msg = (newestSeq: number, inputs: ArenaInput[], ackLow: number | null, views: number[], viewless = 0, ack?: number): Uint8Array =>
    encodeInputV2(arenaInputCodec, { newestSeqLow: newestSeq % 65536, inputs, ackLow, ...(ack === undefined ? {} : { ack }), views, viewless });
  const T = 1000;
  const S: Server = { serverTick: T + 2, highestSeq: 40 };
  const steady = (ack: number, n: number): number[] => Array.from({ length: n }, (_, i) => ack * 256 + (i - n + 1) * 256);
  add('ri2-a', 'accept', msg(41, [N, R, R], T, steady(T, 3)), S, 'a steady run: mask 0');
  add('ri2-b', 'accept', msg(42, [R, R], T, steady(T + 3, 2)), S, 'a snapshot stall: the render extrapolates past its ack (negative anchor)');
  add('ri2-c-1', 'accept', msg(43, [R, L], T, [T * 256 + 10, T * 256 + 300]), S, 'one copy of an input');
  add('ri2-c-2', 'accept', msg(43, [R, L], T + 2, [T * 256 + 10, T * 256 + 300]), S, 'the same input with the ack 2 later: the same views decode');
  add('ri2-d', 'accept', msg(5, [N, N, N, N, N], 2, steady(2, 5)), { serverTick: 2, highestSeq: 0 }, 'an early join: ack 2 with 5 pending inputs, views before tick 0');
  const good = msg(44, [N, R, L], T, [T * 256 - 700, T * 256 - 300, T * 256]);
  add('ri2-e', 'accept', good, S, 'two non-zero deltas: accepted, view_unsteady');
  add('ri2-f', 'reject', rawInput(44, [N, R, L], T, 0b10, false, 0, [0]), S, 'a set mask bit with a zero delta (FATAL, noncanonical)');
  add('ri2-g', 'accept', msg(45, [N], 0xfffe, [0x1fffe * 256], 0, 0x1fffe), { serverTick: 0x20001, highestSeq: 44 }, 'a 16-bit ack across a 2^16 wrap of the server tick');
  add('ri2-h', 'reject', msg(46, [N], 0xfff0, [0xfff0 * 256]), { serverTick: 10, highestSeq: 45 }, 'an ack reconstructing below 0 while the server tick is below 2^16 (FATAL)');
  add('ri2-i-1', 'accept', msg(65537, [N], T, steady(T, 1)), { serverTick: T, highestSeq: 65530 }, 'newestSeq across a 2^16 wrap');
  add('ri2-i-2', 'accept', msg(30, [N], T, steady(T, 1)), S, 'a reordered, older Input');
  add('ri2-i-3', 'reject', msg(0xfff0, [N], T, steady(T, 1)), { serverTick: T, highestSeq: 5 }, 'newestSeq reconstructing below 0 (FATAL)');
  const A = 2 ** 20 - 1;
  add('ri2-j-1', 'accept', msg(47, [N, R], T, [T * 256 - A - 256 - A, T * 256 - A]), S, 'an anchor at 2^20 - 1 and a delta at 2^20 - 1');
  add('ri2-j-2', 'reject', rawInput(47, [N], T, 0, false, 2 ** 20, []), S, 'an anchor at 2^20 (FATAL)');
  add('ri2-j-3', 'reject', rawInput(47, [N, R], T, 0b1, false, 0, [2 ** 20]), S, 'a delta at 2^20 (FATAL)');
  add('ri2-k-1', 'accept', msg(48, [N, R], T, [T * 256], 1), S, 'one viewless input before the view run (k = 1)');
  add('ri2-k-2', 'accept', msg(49, [N, R], T, [], 2), S, 'k = n: no anchor');
  add('ri2-k-3', 'reject', rawInput(49, [N, R], T, 0, true, 0, [], 0), S, 'hasViewless set with k = 0 (FATAL, non-canonical)');
  add('ri2-l', 'accept', msg(3, [N, N], null, [], 2), S, 'no ack yet: every input viewless');
  add('ri2-m-1', 'reject', concat(good, bytes(0)), undefined, 'a trailing byte');
  add('ri2-m-2', 'reject', good.subarray(0, good.length - 1), undefined, 'truncated');
  add('ri2-m-3', 'reject', concat(bytes(ReplicationMsg.Welcome), good.subarray(1)), undefined, 'a Welcome type byte');
  return s;
}

/** An Input written field by field, for what the encoder never writes. */
function rawInput(newestSeq: number, inputs: ArenaInput[], ackLow: number, mask: number, hasViewless: boolean, anchor: number, ds: number[], k?: number): Uint8Array {
  const w = new ByteWriter(64).u8(ReplicationMsg.Input).u16(newestSeq % 65536).varU(inputs.length * 2 + 1);
  encodeRun(arenaInputCodec, w, inputs);
  w.u16(ackLow);
  const head = w.finish();
  return concat(head, varU(mask * 2 + (hasViewless ? 1 : 0)), hasViewless ? varU(k ?? 1) : bytes(), varI(anchor), ...ds.map(varI));
}

// ------------------------------------------------------------------ Snapshot (header) and apply

const AVATAR = 1;
const PICKUP = 2;

/** A v2 Snapshot: type, tick, baseline + 1, lastProcessedSeq + 1, then `body`. */
function snap(tick: number, baseline: number, lastSeq: number, body: Uint8Array = bytes()): Uint8Array {
  return concat(bytes(ReplicationMsg.Snapshot), varU(tick), varU(baseline + 1), varU(lastSeq + 1), body);
}

/** A body: despawned ids, then updates, each `id, flags (mask * 2 + isNew), [type], deltas`. */
function body(despawns: number[], updates: { id: number; isNew?: boolean; type?: number; mask: number; deltas: number[] }[]): Uint8Array {
  return concat(
    varU(despawns.length),
    ...despawns.map((d) => varU(d)),
    varU(updates.length),
    ...updates.map((u) => concat(varU(u.id), varU(u.mask * 2 + (u.isNew ? 1 : 0)), u.isNew ? varU(u.type ?? AVATAR) : bytes(), ...u.deltas.map(varI))),
  );
}

export function replicationSnapshotV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      if (r.u8() !== ReplicationMsg.Snapshot) throw new ModelErrorV2('wrong_type', 'not a Snapshot');
      return decodeSnapshotHeaderV2(r);
    }, ProtocolError); // the type byte's own read is a ProtocolError; ModelErrorV2 is one too
    check(name, expect, v.ok);
    s.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? { tick: v.value.tick, baselineTick: v.value.baselineTick, lastProcessedSeq: v.value.lastProcessedSeq } : 'reject', ...note(why) });
  };
  add('rs2-a-1', 'accept', snap(5, -1, -1), 'a full Snapshot: no baseline, no input processed');
  add('rs2-a-2', 'accept', snap(0, -1, -1), 'tick 0');
  add('rs2-b-1', 'accept', snap(5, 4, 9, body([], [])), 'a delta against tick 4');
  add('rs2-b-2', 'accept', snap(70000, 0, 2 ** 31, body([1], [])), 'a delta against tick 0, a body after the header');
  add('rs2-c', 'accept', snap(5, -1, 0), 'lastProcessedSeq 0');
  add('rs2-d-1', 'accept', snap(0xfffffffe, 0xfffffffd, 7), 'tick at MAX_INPUT_SEQ');
  add('rs2-d-2', 'reject', concat(bytes(ReplicationMsg.Snapshot), varU(0xffffffff), varU(0), varU(0)), 'tick over MAX_INPUT_SEQ');
  add('rs2-e-1', 'reject', snap(5, 5, 0), 'a baseline equal to the tick');
  add('rs2-e-2', 'reject', snap(5, 6, 0), 'a baseline after the tick');
  add('rs2-f-1', 'reject', bytes(ReplicationMsg.Snapshot, 5), 'truncated');
  add('rs2-f-2', 'reject', bytes(), 'empty');
  add('rs2-g', 'reject', concat(bytes(ReplicationMsg.Input), snap(5, -1, -1).subarray(1)), 'an Input type byte');
  add('rs2-h-1', 'reject', concat(bytes(ReplicationMsg.Snapshot), varU(5, 2), varU(0), varU(0)), 'a non-canonical tick');
  add('rs2-h-2', 'reject', concat(bytes(ReplicationMsg.Snapshot), varU(5), varU(0, 2), varU(0)), 'a non-canonical baseline');
  add('rs2-h-3', 'reject', concat(bytes(ReplicationMsg.Snapshot), varU(5), varU(0), varU(0, 3)), 'a non-canonical lastProcessedSeq');
  add('rs2-i', 'accept', snap(1000, 998, 40, fill(30, (i) => i)), 'the header alone is judged: the body is apply’s');
  return s;
}

interface BaseEntity {
  id: number;
  type: number;
  fields: number[];
}

const BASE: BaseEntity[] = [
  { id: 1, type: AVATAR, fields: [100, -5, 0, 7] },
  { id: 2, type: AVATAR, fields: [0, 0, 0, 0] },
  { id: 1_000_000, type: PICKUP, fields: [12, -12] },
];

export function replicationApplyV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, maxWorld: number, base: BaseEntity[], b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const world = new Map<number, EntityState>(base.map((e) => [e.id, { type: e.type, fields: Int32Array.from(e.fields) }]));
    const v = verdict(() => {
      const r = new ByteReader(b);
      if (r.u8() !== ReplicationMsg.Snapshot) throw new ModelErrorV2('wrong_type', 'not a Snapshot');
      const h = decodeSnapshotHeaderV2(r);
      return { h, w: applySnapshotBodyV2(r, world, arenaSchema, maxWorld) };
    }, ProtocolError);
    check(name, expect, v.ok);
    const out: JsonObject | 'reject' = v.ok
      ? {
          tick: v.value.h.tick,
          baselineTick: v.value.h.baselineTick,
          lastProcessedSeq: v.value.h.lastProcessedSeq,
          world: [...v.value.w.keys()].sort((x, y) => x - y).map((id) => ({ id, type: v.value.w.get(id)!.type, fields: [...v.value.w.get(id)!.fields] })),
        }
      : 'reject';
    s.add({ case: name, in: { maxWorld, base: base.map((e) => ({ id: e.id, type: e.type, fields: e.fields })), bytes: hex(b) }, out, ...note(why) });
  };
  const S = (bd: Uint8Array): Uint8Array => snap(10, 9, 3, bd);
  add('ra2-a-1', 'accept', 16, BASE, S(body([], [{ id: 1, mask: 0b0101, deltas: [3, -2] }])), 'fields 0 and 2 of a held avatar');
  add('ra2-a-2', 'accept', 16, BASE, S(body([], [{ id: 1, mask: 0b0001, deltas: [2 ** 31 - 1] }])), 'a delta that wraps the i32 field');
  add('ra2-b-1', 'accept', 16, BASE, S(body([], [{ id: 7, isNew: true, type: PICKUP, mask: 0b11, deltas: [1, -1] }])), 'a new pickup');
  add('ra2-b-2', 'accept', 16, [], S(body([], [{ id: 3, isNew: true, type: AVATAR, mask: 0, deltas: [] }])), 'a new avatar from an empty world, every field 0');
  add('ra2-c', 'accept', 16, BASE, S(body([2, 1_000_000], [])), 'two despawns');
  add('ra2-d', 'reject', 16, BASE, S(body([], [{ id: 1, mask: 0b0001, deltas: [0] }])), 'a set field bit with delta 0');
  add('ra2-e', 'reject', 16, BASE, S(body([], [{ id: 1, mask: 0, deltas: [] }])), 'an empty update of a held entity');
  add('ra2-f', 'reject', 16, BASE, S(body([], [{ id: 1, isNew: true, type: AVATAR, mask: 0, deltas: [] }])), 'isNew on a held entity of the same type');
  add('ra2-g', 'reject', 16, BASE, S(body([], [{ id: 1, mask: 1, deltas: [1] }, { id: 1, mask: 2, deltas: [1] }])), 'an id updated twice');
  add('ra2-h', 'reject', 16, BASE, S(body([1], [{ id: 1, isNew: true, type: AVATAR, mask: 0, deltas: [] }])), 'an id despawned and updated');
  add('ra2-i-1', 'reject', 16, BASE, S(body([9], [])), 'a despawn of an absent entity');
  add('ra2-i-2', 'reject', 16, BASE, S(body([2, 2], [])), 'a repeated despawn');
  add('ra2-j-1', 'accept', 4, BASE, S(body([], [{ id: 7, isNew: true, type: PICKUP, mask: 0, deltas: [] }])), 'a world of exactly maxWorld');
  add('ra2-j-2', 'reject', 3, BASE, S(body([], [{ id: 7, isNew: true, type: PICKUP, mask: 0, deltas: [] }])), 'a world over maxWorld (world_cap)');
  add('ra2-k-1', 'reject', 16, BASE, S(body([], [{ id: 7, isNew: true, type: 3, mask: 0, deltas: [] }])), 'an unknown entity type');
  add('ra2-k-2', 'reject', 16, BASE, S(body([], [{ id: 8, mask: 1, deltas: [1] }])), 'a delta for an unknown entity');
  add('ra2-l', 'reject', 16, BASE, S(body([], [{ id: 1_000_000, mask: 0b100, deltas: [1] }])), 'a field mask past the schema');
  add('ra2-m', 'reject', 16, BASE, concat(S(body([], [])), bytes(0)), 'a trailing byte');
  add('ra2-n', 'accept', 16, BASE, S(body([], [{ id: 1_000_000, isNew: true, type: AVATAR, mask: 0b1000, deltas: [9] }])), 'isNew on a held entity of another type: replaced');
  add('ra2-o', 'reject', 16, BASE, S(concat(varU(4097))), 'over MAX_ENTITIES_PER_SNAPSHOT despawns');
  return s;
}

// ------------------------------------------------------------------ the decode-and-apply trace

/** One message's outcome at a v2 client (P.8, P.13; C15's Snapshot order). */
type TraceOutcome = 'welcome' | 'incompatible' | 'after_close' | 'before_welcome' | 'applied' | 'held' | 'stale' | 'missing_baseline' | 'reject';

const silent: MessageLink = { sendReliable: (): void => {}, sendUnreliable: (): void => {} };

const worldOf = (w: World): JsonObject[] =>
  [...w.keys()].sort((x, y) => x - y).map((id) => ({ id, type: w.get(id)!.type, fields: [...w.get(id)!.fields] }));

type Update = { id: number; isNew?: boolean; type?: number; mask: number; deltas: number[] };

/**
 * C8v2's `replication_apply_trace_v2` (`rat2-`; X5g with M2-WP16): a message sequence to one v2 client of
 * the arena game, which holds each world it applied until one whose tick is congruent to it modulo 128
 * (P.8), and what each message did. `in.simId` and `in.limit` are the client's game and its own per-world
 * limit (C15's `max_world_entities`); `out.steps` has one outcome per message, and an `applied` step the
 * newest tick and its world. A FATAL (`reject`) is the last message; after an `incompatible` close every
 * message is `after_close`. Each case is built to its outcomes, and the generator refuses one that differs.
 */
export function replicationApplyTraceV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, messages: Uint8Array[], expect: TraceOutcome[], o: { limit?: number; simId?: Uint8Array; why?: string } = {}): void => {
    if (omitted(name)) return;
    if (expect.length !== messages.length) throw new GeneratorError('unexpected_verdict', `${name}: ${expect.length} outcomes for ${messages.length} messages`);
    const limit = o.limit ?? 8192;
    const simId = o.simId ?? SIM_ID;
    let closed = false;
    const c = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: silent, simId, maxWorldEntities: limit, onModelClose: () => void (closed = true) });
    const steps: JsonObject[] = [];
    messages.forEach((m, i) => {
      const wasClosed = closed;
      const started = c.isStarted;
      const before = { ...c.stats };
      const v = verdict(() => c.receive(m, 0), ProtocolError);
      let got: TraceOutcome;
      if (!v.ok) got = 'reject';
      else if (wasClosed) got = 'after_close';
      else if (closed) got = 'incompatible';
      else if (m[0] === ReplicationMsg.Welcome) got = 'welcome';
      else if (!started) got = 'before_welcome';
      else if (c.stats.snapshotsReceived === before.snapshotsReceived + 1) got = 'applied';
      else if (c.stats.missingBaseline === before.missingBaseline + 1) got = 'missing_baseline';
      else if (c.stats.snapshotsStale === before.snapshotsStale + 1) got = 'stale';
      else got = 'held';
      if (got !== expect[i]) throw new GeneratorError('unexpected_verdict', `${name}: message ${i} built to ${expect[i]}, the reference gave ${got}`);
      if (got === 'reject' && i !== messages.length - 1) throw new GeneratorError('unexpected_verdict', `${name}: a FATAL message must be the last`);
      steps.push(got === 'applied' ? { outcome: got, latestTick: c.latestTick, world: worldOf(c.latestWorld) } : { outcome: got });
    });
    s.add({ case: name, in: { simId: hex(simId), limit, messages: messages.map(hex) }, out: { steps }, ...note(o.why) });
  };
  const W = (cap = 2000, simId = SIM_ID): Uint8Array => encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId, maxWorldEntities: cap });
  const av = (id: number, deltas: [number, number, number, number]): Update => {
    let mask = 0;
    deltas.forEach((d, j) => {
      if (d !== 0) mask |= 1 << j;
    });
    return { id, isNew: true, type: AVATAR, mask, deltas: deltas.filter((d) => d !== 0) };
  };
  const pk = (id: number, x: number, y: number): Update => ({ id, isNew: true, type: PICKUP, mask: 0b11, deltas: [x, y] });
  const move = (id: number, dx: number): Update => ({ id, mask: 0b0001, deltas: [dx] });
  const full = (tick: number, n = 3): Uint8Array => snap(tick, -1, -1, body([], [av(1, [100, -5, 0, 7]), pk(2, 30, 40), pk(3, 50, 60)].slice(0, n)));
  const s0 = full(0);
  const s2 = snap(2, 0, 4, body([], [move(1, 1)]));
  const s4 = snap(4, 2, 9, body([2], [pk(4, 7, 7)]));
  const OTHER_SIM = fill(32, (i) => 0xa0 + i);

  add('rat2-a-1', [W(), s0, s2, s4, s2, snap(3, 0, 1, body([1], [])), snap(6, 1, -1, body([], [])), snap(8, 4, 12, body([], [move(4, -7)]))],
    ['welcome', 'applied', 'applied', 'applied', 'held', 'applied', 'missing_baseline', 'applied'], { why: 'deltas, a held tick, an older tick applied beside the newest, a missing baseline' });
  add('rat2-a-2', [W(), s0, s2, full(9, 1), snap(11, 9, -1, body([], [move(1, -100)]))], ['welcome', 'applied', 'applied', 'applied', 'applied'], { why: 'a full Snapshot after deltas starts the world again' });
  add('rat2-b-1', [s0, bytes(ReplicationMsg.Snapshot, 0xff), W(), s0], ['before_welcome', 'before_welcome', 'welcome', 'applied'], { why: 'Snapshots before the Welcome are dropped unread' });
  add('rat2-c-1', [W(2000, OTHER_SIM), s0, W()], ['incompatible', 'after_close', 'after_close'], { why: 'a Welcome of another simId closes incompatible; nothing after the close is read' });
  add('rat2-c-2', [W(), s0, W(2000, OTHER_SIM), s2], ['welcome', 'applied', 'incompatible', 'after_close'], { why: 'a second Welcome of another simId closes incompatible' });
  add('rat2-d-1', [W(101), s0], ['incompatible', 'after_close'], { limit: 100, why: 'a Welcome cap above the client’s own limit is incompatible' });
  add('rat2-d-2', [W(100), s0], ['welcome', 'applied'], { limit: 100, why: 'a Welcome cap equal to the client’s own limit' });
  add('rat2-e-1', [W(), s0, W(2), snap(2, 0, -1, body([], [move(1, 1)]))], ['welcome', 'applied', 'welcome', 'reject'], { why: 'a second Welcome lowers the cap under a held world: a body that leaves it over the cap is FATAL' });
  add('rat2-e-2', [W(), s0, W(2), snap(2, 0, -1, body([3], []))], ['welcome', 'applied', 'welcome', 'applied'], { why: 'a second Welcome lowers the cap: a body that brings the world within it applies' });
  add('rat2-f-1', [W(3), s0, snap(2, 0, -1, body([], [pk(9, 1, 1)]))], ['welcome', 'applied', 'reject'], { why: 'the world cap reached exactly, then exceeded' });
  add('rat2-g-1', [W(), s0, snap(2, 0, -1, body([], [{ id: 1, mask: 0b0001, deltas: [0] }]))], ['welcome', 'applied', 'reject'], { why: 'a P.13 body reject ends the trace: a set bit with delta 0' });
  add('rat2-g-2', [W(), s0, snap(2, 0, -1, body([], [move(8, 1)]))], ['welcome', 'applied', 'reject'], { why: 'a P.13 body reject ends the trace: a delta for an entity the baseline lacks' });
  add('rat2-h-1', [W(), s0, full(200), snap(72, 0, -1, body([], [])), snap(73, 0, -1, body([], []))], ['welcome', 'applied', 'applied', 'stale', 'applied'], { why: 'a tick 128 below the newest is stale; 127 below applies' });
  add('rat2-i-1', [W(), s0, full(128), snap(130, 0, -1, body([], []))], ['welcome', 'applied', 'applied', 'missing_baseline'], { why: 'a world is held until one congruent to it modulo 128 is applied' });
  add('rat2-i-2', [W(), s0, snap(1, 0, -1, body([], [move(1, 1)])), full(128), snap(130, 1, -1, body([], []))], ['welcome', 'applied', 'applied', 'applied', 'applied'], { why: 'a world not yet replaced modulo 128 is still a baseline' });
  add('rat2-j-1', [W(), s0, concat(s0.subarray(0, 4), bytes(0xff))], ['welcome', 'applied', 'held'], { why: 'a held tick is dropped before its body is read' });
  add('rat2-k-1', [W(), s0, bytes(ReplicationMsg.Input, 0, 0)], ['welcome', 'applied', 'reject'], { why: 'a message of another type is FATAL' });
  return s;
}
