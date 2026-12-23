// Generates the replication W-class v2 vectors (docs/m2/CONTRACTS.md C8v2's categories, prefixes and
// record shape: `replication_welcome_v2`, `replication_input_v2`, `replication_snapshot_v2` and
// `replication_apply_v2`) from the TS reference's own decoders, so `wire_v2_vectors.rs` checks the
// Rust decode-and-apply against TS on the same bytes (X5g). C8v2's `vectors/v2/` are M2-WP21's, with
// the generator, manifest and grader, and replace these as the conformance record. Deterministic: a
// rerun reproduces the committed files byte for byte.
//
//   node crates/netcore-replication/tests/wire_v2_vectors/generate.mts
//
// A case's bytes are built here, by the TS encoders or by hand; its verdict and fields are what the TS
// decoder returns, never what this file expects. `want` says what a case was written to reach, and a
// case that misses it stops the generator, so a reject cannot silently become an accept.

import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ByteReader } from '../../../../ts/src/core/bytes.ts';
import { ModelErrorV2 } from '../../../../ts/src/lockstep/wire-v2.ts';
import { ReplicationMsg, type EntityState } from '../../../../ts/src/replication/snapshot.ts';
import {
  applySnapshotBodyV2,
  decodeInputV2,
  decodeSnapshotHeaderV2,
  decodeWelcomeV2,
  encodeInputV2,
  encodeWelcomeV2,
  reconstructAck,
  reconstructSeq,
} from '../../../../ts/src/replication/wire-v2.ts';
import { arenaInputCodec, type ArenaInput } from '../../../../ts/examples/arena-lockstep.ts';
import { arenaSchema } from '../../../../ts/examples/arena-replicated.ts';

const here = dirname(fileURLToPath(import.meta.url));
const hex = (b: Uint8Array | number[]): string => Buffer.from(b as Uint8Array).toString('hex');
const SIM = new Uint8Array(32).fill(7);

type Case = { id: string; in: Record<string, unknown>; out?: unknown; reject?: true; code?: string };
const categories: Record<string, Case[]> = {};
function emit(category: string, c: Case): void {
  (categories[category] ??= []).push(c);
}

/** Runs the TS decoder; `reject` holds its code. Anything but ModelErrorV2 stops the generator. */
function verdict(want: 'ok' | 'reject', id: string, f: () => unknown): { out?: unknown; reject?: true; code?: string } {
  try {
    const out = f();
    if (want !== 'ok') throw new Error(`${id}: TS accepted it`);
    return { out };
  } catch (e) {
    if (!(e instanceof ModelErrorV2)) throw e;
    if (want !== 'reject') throw new Error(`${id}: TS refused it: ${e.message}`);
    return { reject: true, code: e.code };
  }
}

function varU(v: number): number[] {
  const o: number[] = [];
  let n = v;
  while (n >= 0x80) {
    o.push((n % 128) | 0x80);
    n = Math.floor(n / 128);
  }
  o.push(n);
  return o;
}
const varI = (v: number): number[] => varU(v >= 0 ? v * 2 : -v * 2 - 1);

// ------------------------------------------------------------------ Welcome

const welcomeOut = (b: Uint8Array) => {
  const w = decodeWelcomeV2(b);
  return { tickRate: w.tickRate, snapshotEveryTicks: w.snapshotEveryTicks, serverTick: w.serverTick, simId: hex(w.simId), maxWorldEntities: w.maxWorldEntities };
};
function welcome(id: string, want: 'ok' | 'reject', b: Uint8Array | number[]): void {
  const bytes = Uint8Array.from(b);
  emit('replication_welcome_v2', { id: `rw2-${id}`, in: { bytes: hex(bytes) }, ...verdict(want, id, () => welcomeOut(bytes)) });
}
const w0 = { tickRate: 60, snapshotEveryTicks: 2, serverTick: 9, simId: SIM, maxWorldEntities: 500 };
const good = encodeWelcomeV2(w0);
welcome('reference', 'ok', good);
welcome('before-first-tick', 'ok', encodeWelcomeV2({ ...w0, serverTick: -1 }));
welcome('cap-1', 'ok', encodeWelcomeV2({ ...w0, maxWorldEntities: 1 }));
welcome('cap-2-20', 'ok', encodeWelcomeV2({ ...w0, maxWorldEntities: 2 ** 20 }));
welcome('rate-1', 'ok', encodeWelcomeV2({ ...w0, tickRate: 1 }));
welcome('rate-1000', 'ok', encodeWelcomeV2({ ...w0, tickRate: 1000 }));
welcome('every-max', 'ok', encodeWelcomeV2({ ...w0, snapshotEveryTicks: 2 ** 32 - 1 }));
welcome('tick-max', 'ok', encodeWelcomeV2({ ...w0, serverTick: 2 ** 32 - 2 }));
const welcomeBody = (rate: number[], every: number[], tick: number[], sim: Uint8Array, cap: number[]) => [0x20, ...rate, ...every, ...tick, ...sim, ...cap];
welcome('cap-0', 'reject', welcomeBody([60], [2], [10], SIM, [0]));
welcome('cap-over', 'reject', welcomeBody([60], [2], [10], SIM, varU(2 ** 20 + 1)));
welcome('rate-0', 'reject', welcomeBody([0], [2], [10], SIM, [1]));
welcome('rate-1001', 'reject', welcomeBody(varU(1001), [2], [10], SIM, [1]));
welcome('every-0', 'reject', welcomeBody([60], [0], [10], SIM, [1]));
welcome('over-long-cap', 'reject', welcomeBody([60], [2], [10], SIM, [0x81, 0x00]));
welcome('short-sim-id', 'reject', welcomeBody([60], [2], [10], SIM.subarray(0, 31), []));
welcome('trailing', 'reject', [...good, 0]);
welcome('truncated-at-cap', 'reject', good.subarray(0, good.length - 1));
welcome('v1-shape', 'reject', [0x20, 60, 2, 10]);
welcome('wrong-type', 'reject', [0x21, ...good.subarray(1)]);
welcome('empty', 'reject', []);

// ------------------------------------------------------------------ Input

const i = (dx: -1 | 0 | 1, dy: -1 | 0 | 1, boost: boolean): ArenaInput => ({ dx, dy, boost }) as ArenaInput;
const run = (n: number): ArenaInput[] => Array.from({ length: n }, (_, k) => i(((k % 3) - 1) as -1 | 0 | 1, 0, k % 2 === 0));
const ACK_AT = 70_000;

function inputOut(b: Uint8Array): unknown {
  const m = decodeInputV2(arenaInputCodec, b);
  const ack = m.ackLow === null ? null : ACK_AT - ((((ACK_AT - m.ackLow) % 65536) + 65536) % 65536);
  return {
    newestSeqLow: m.newestSeqLow,
    inputs: m.inputs.map((x) => [x.dx, x.dy, x.boost]),
    ackLow: m.ackLow,
    viewless: m.viewless,
    // The views at a reconstructed ack past the 16-bit wrap, so the arithmetic is pinned off zero.
    ack,
    views: ack === null ? [] : m.viewsFor(ack),
    unsteady: m.ds.filter((d) => d !== 0).length > 1,
  };
}
function input(id: string, want: 'ok' | 'reject', b: Uint8Array | number[]): void {
  const bytes = Uint8Array.from(b);
  emit('replication_input_v2', { id: `ri2-${id}`, in: { bytes: hex(bytes) }, ...verdict(want, id, () => inputOut(bytes)) });
}
const enc = (seq: number, inputs: ArenaInput[], ack: number | null, views: number[], viewless: number) =>
  encodeInputV2(arenaInputCodec, { newestSeqLow: seq & 0xffff, inputs, ackLow: ack === null ? null : ack & 0xffff, ack: ack ?? undefined, views, viewless });

input('no-ack-no-inputs', 'ok', enc(0, [], null, [], 0));
input('no-ack-all-viewless', 'ok', enc(9, run(3), null, [], 0));
input('ack-no-inputs', 'ok', enc(9, [], 5, [], 0));
input('one-view', 'ok', enc(9, run(1), 5, [1000], 0));
input('steady-16', 'ok', enc(65_535, run(16), 5, Array.from({ length: 16 }, (_, k) => 5000 + 256 * k), 0));
input('one-change', 'ok', enc(9, run(4), 5, [0, 256, 700, 956], 0));
input('unsteady', 'ok', enc(9, run(4), 5, [0, 300, 700, 956], 0));
input('all-d-set', 'ok', enc(9, run(4), 5, [0, 1, 2, 3], 0));
input('viewless-prefix', 'ok', enc(9, run(5), 5, [5000, 5256, 5512], 2));
input('viewless-one-left', 'ok', enc(9, run(4), 5, [5000], 3));
input('viewless-all', 'ok', enc(9, run(5), 5, [], 5));
input('anchor-above-ack-at-the-wrap', 'ok', enc(9, run(1), 0, [-77], 0));
input('anchor-edge', 'ok', enc(9, run(1), 8192, [8192 * 256 - (2 ** 20 - 1)], 0));
input('anchor-edge-negative', 'ok', enc(9, run(1), 8192, [8192 * 256 + (2 ** 20 - 1)], 0));
input('d-edge', 'ok', enc(9, run(2), 8192, [8192 * 256 - 256 - (2 ** 20 - 1), 8192 * 256], 0));
input('repeated-item', 'ok', enc(9, [i(1, 0, true), i(1, 0, true)], null, [], 0));
input('high-ack-low', 'ok', enc(9, run(1), 0xffff, [0xffff * 256], 0));

const onePrefix = [...enc(1, [i(0, 0, false)], 0, [0], 0)].slice(0, 8); // type, seq, head, run, ack
input('anchor-over', 'reject', [...onePrefix, 0, ...varI(2 ** 20)]);
input('anchor-over-negative', 'reject', [...onePrefix, 0, ...varI(-(2 ** 20))]);
const two = [...enc(2, [i(0, 0, false), i(1, 0, false)], 0, [0, 256], 0)].slice(0, 9);
input('d-over', 'reject', [...two, 1 * 2, 0, ...varI(2 ** 20)]);
input('d-over-negative', 'reject', [...two, 1 * 2, 0, ...varI(-(2 ** 20))]);
input('d-zero-with-bit', 'reject', [...two, 1 * 2, 0, 0]);
input('mask-bit-at-m-minus-1', 'reject', [...two, 2 * 2, 0, 2]);
input('mask-on-m-1', 'reject', [...onePrefix, 1 * 2, 0, 2]);
const three = [...enc(3, run(3), 0, [0, 256, 512], 0)].slice(0, 10);
input('k-0', 'reject', [...three, 1, 0, 0]);
input('k-1-mask-bit-at-m-minus-1', 'reject', [...three, 2 * 2 + 1, 1, 0, 2]);
input('k-over-n', 'reject', [...three, 1, 4, 0]);
input('k-n-with-mask', 'reject', [...three, 2 * 2 + 1, 3]);
input('anchor-missing', 'reject', three);
input('trailing-after-run', 'reject', [...enc(1, [i(0, 0, false)], 0, [0], 0), 0]);
input('trailing-no-ack', 'reject', [...enc(1, [i(0, 0, false)], null, [], 0), 0]);
input('trailing-no-inputs', 'reject', [...enc(1, [], 0, [], 0), 0]);
input('count-over-16', 'reject', [0x21, 0, 0, 17 * 2, 1]);
input('run-mask-above-count', 'reject', [0x21, 0, 0, 1 * 2, 0b11, 1 + 4]);
input('run-first-bit-clear', 'reject', [0x21, 0, 0, 2 * 2, 0b10, 1 + 4]);
input('run-empty-with-mask', 'reject', [0x21, 0, 0, 0, 1]);
input('run-set-bit-on-equal', 'reject', [0x21, 2, 0, 2 * 2, 0b11, 1 + 4, 1 + 4]);
input('run-bad-item', 'reject', [0x21, 0, 0, 1 * 2, 1, 0xff]);
input('run-set-bit-on-a-later-equal', 'reject', [0x21, 3, 0, 3 * 2, 0b111, 1 + 4, 2 + 4, 2 + 4]);
input('run-three-canonical', 'ok', [0x21, 3, 0, 3 * 2, 0b011, 1 + 4, 2 + 4]);
input('over-long-head', 'reject', [0x21, 0, 0, 0x80, 0x00, 0]);
input('truncated-seq', 'reject', [0x21, 0]);
input('wrong-type', 'reject', [0x22, 0, 0, 0, 0]);
input('empty', 'reject', []);

// Against a server's own state (wire-v2.md R4: an early join, a sequence below 0, an ack wrap): each row
// carries the server's tick (-1 before its first) and R, so a reader runs reconstruction as a server does.
function inputAt(id: string, want: 'ok' | 'reject', b: Uint8Array | number[], serverTick: number, highestSeq: number): void {
  const bytes = Uint8Array.from(b);
  const out = (): unknown => {
    const m = decodeInputV2(arenaInputCodec, bytes);
    const newestSeq = reconstructSeq(m.newestSeqLow, highestSeq);
    if (m.inputs.length > newestSeq + 1) throw new ModelErrorV2('range', 'input sequence underflow');
    const ack = m.ackLow === null ? null : reconstructAck(m.ackLow, serverTick);
    return {
      newestSeqLow: m.newestSeqLow,
      newestSeq,
      inputs: m.inputs.map((x) => [x.dx, x.dy, x.boost]),
      ackLow: m.ackLow,
      viewless: m.viewless,
      ack,
      views: ack === null ? [] : m.viewsFor(ack),
      unsteady: m.ds.filter((d) => d !== 0).length > 1,
    };
  };
  emit('replication_input_v2', { id: `ri2-${id}`, in: { bytes: hex(bytes), serverTick, highestSeq }, ...verdict(want, id, out) });
}
inputAt('early-join-ack-2', 'ok', enc(1, run(2), 2, [-300, 44], 0), 2, 0);
inputAt('negative-view-from-the-anchor', 'ok', enc(0, run(1), 2, [-77], 0), 3, 0);
inputAt('ack-at-tick', 'ok', enc(0, run(1), 5, [1280], 0), 5, 0);
inputAt('ack-a-full-wrap-back', 'ok', [...enc(0, run(1), 4465, [4465 * 256], 0)], 70_000, 0);
inputAt('ack-just-under-the-tick-past-the-wrap', 'ok', enc(0, run(1), 70_000, [70_000 * 256], 0), 70_000, 0);
inputAt('ack-tick-0', 'ok', enc(0, run(1), 0, [0], 0), 0, 0);
inputAt('ack-beyond-tick', 'reject', enc(0, run(1), 6, [1536], 0), 5, 0);
inputAt('ack-before-the-first-tick', 'reject', enc(0, run(1), 0, [0], 0), -1, 0);
inputAt('ack-at-tick-max', 'ok', [...enc(0, run(1), 2 ** 32 - 2, [(2 ** 32 - 2) * 256], 0)], 2 ** 32 - 2, 0);
inputAt('seq-window-top', 'ok', enc(32_767, run(1), null, [], 0), 0, 0);
inputAt('seq-below-0', 'reject', enc(32_768, run(1), null, [], 0), 0, 0);
inputAt('seq-across-the-wrap', 'ok', enc(100_000, run(1), null, [], 0), 0, 99_999);
inputAt('seq-window-bottom', 'ok', enc(100_000 - 32_768, run(1), null, [], 0), 0, 100_000);
inputAt('seq-window-top-past-the-wrap', 'ok', enc(100_000 + 32_767, run(1), null, [], 0), 0, 100_000);
inputAt('seq-at-max', 'ok', enc(0xfffffffe, run(1), null, [], 0), 0, 0xfffffffb);
inputAt('seq-over-max', 'reject', [...enc(0xffffffff - 1, run(1), null, [], 0)].map((b, i) => (i === 1 ? 0xff : b)), 0, 0xfffffffe);
inputAt('count-over-seq-plus-1', 'reject', enc(1, run(3).slice(0, 2), null, [], 0).map((b, i) => (i === 1 ? 0 : b)), 0, 0);
inputAt('count-at-seq-plus-1', 'ok', enc(1, run(2), null, [], 0), 0, 0);

// ------------------------------------------------------------------ Snapshot, and apply

type W = Array<[number, number, number[]]>;
const toMap = (w: W): Map<number, EntityState> => new Map(w.map(([id, type, fields]) => [id, { type, fields: Int32Array.from(fields) }]));
const fromMap = (m: Map<number, EntityState>): W =>
  [...m.entries()].sort((a, b) => a[0] - b[0]).map(([id, e]) => [id, e.type, [...e.fields]]);

function applyOut(bytes: Uint8Array, base: W, cap: number): unknown {
  if (bytes[0] !== ReplicationMsg.Snapshot) throw new ModelErrorV2('wrong_type', 'not a Snapshot');
  const r = new ByteReader(bytes);
  r.u8();
  const h = decodeSnapshotHeaderV2(r);
  return { tick: h.tick, baselineTick: h.baselineTick, lastProcessedSeq: h.lastProcessedSeq, world: fromMap(applySnapshotBodyV2(r, toMap(base), arenaSchema, cap)) };
}
const snap = (tick: number, baseline: number, despawns: number[], updates: number[][], processed = -1): number[] => [
  0x22,
  ...varU(tick),
  ...varU(baseline + 1),
  ...varU(processed + 1),
  ...varU(despawns.length),
  ...despawns.flatMap(varU),
  ...varU(updates.length),
  ...updates.flat(),
];
const full = (id: string, want: 'ok' | 'reject', b: number[], cap = 100) => {
  const bytes = Uint8Array.from(b);
  emit('replication_snapshot_v2', { id: `rs2-${id}`, in: { bytes: hex(bytes), maxWorldEntities: cap }, ...verdict(want, id, () => applyOut(bytes, [], cap)) });
};
const avatarNew = (id: number, x: number) => [...varU(id), 0b11, 1, ...varI(x)];
const pickupNew = (id: number, x: number, y: number) => [...varU(id), 0b111, 2, ...varI(x), ...varI(y)];
full('empty', 'ok', snap(0, -1, [], []));
full('one-avatar', 'ok', snap(4, -1, [], [avatarNew(1, 40)], 3));
full('new-all-zero', 'ok', snap(4, -1, [], [[1, 0b01, 1]]));
full('both-types', 'ok', snap(6, -1, [], [avatarNew(1, -5), pickupNew(1000, 1, 2)]));
full('permuted-updates', 'ok', snap(6, -1, [], [pickupNew(1000, 1, 2), avatarNew(1, -5)]));
full('tick-max', 'ok', snap(2 ** 32 - 2, -1, [], []));
full('field-wrap', 'ok', snap(8, -1, [], [[...varU(9), 0b11, 2, ...varI(-(2 ** 31))]]));
full('at-cap', 'ok', snap(8, -1, [], [avatarNew(1, 1), avatarNew(2, 1)]), 2);
full('over-cap', 'reject', snap(8, -1, [], [avatarNew(1, 1), avatarNew(2, 1)]), 1);
full('tick-over-max', 'reject', snap(2 ** 32 - 1, -1, [], []));
full('baseline-not-older', 'reject', snap(8, 8, [], []));
full('baseline-after', 'reject', snap(8, 9, [], []));
full('unknown-type', 'reject', snap(8, -1, [], [[1, 0b01, 9]]));
full('delta-unknown', 'reject', snap(8, -1, [], [[1, 0b10, 2]]));
full('mask-over-fields', 'reject', snap(8, -1, [], [[1, (1 << 4) * 2 + 1, 1, 2]]));
full('despawn-absent', 'reject', snap(8, -1, [7], []));
full('update-repeated', 'reject', snap(8, -1, [], [avatarNew(1, 1), avatarNew(1, 2)]));
full('set-bit-zero-delta-new', 'reject', snap(8, -1, [], [[1, 0b11, 1, 0]]));
full('despawns-over', 'reject', [0x22, 8, 0, 0, ...varU(4097)]);
full('updates-over', 'reject', [0x22, 8, 0, 0, 0, ...varU(4097)]);
full('trailing', 'reject', [...snap(8, -1, [], []), 0]);
full('truncated-update', 'reject', [0x22, 8, 0, 0, 0, 1, 1]);
full('over-long-tick', 'reject', [0x22, 0x88, 0x00, 0, 0, 0, 0]);
full('empty-message', 'reject', []);
full('wrong-type', 'reject', [0x21, 8, 0, 0, 0, 0]);

const apply = (id: string, want: 'ok' | 'reject', base: W, b: number[], cap = 100) => {
  const bytes = Uint8Array.from(b);
  emit('replication_apply_v2', { id: `ra2-${id}`, in: { base, bytes: hex(bytes), maxWorldEntities: cap }, ...verdict(want, id, () => applyOut(bytes, base, cap)) });
};
const B: W = [
  [1, 1, [1, 2, 3, 4]],
  [2, 2, [5, 6]],
];
const sb = (d: number[], u: number[][], p = -1) => snap(9, 3, d, u, p);
apply('no-change', 'ok', B, sb([], []));
apply('one-field', 'ok', B, sb([], [[1, 0b10, ...varI(4)]]));
apply('fields-together', 'ok', B, sb([], [[1, 0b1010, ...varI(1), ...varI(-1)]]));
apply('despawn', 'ok', B, sb([2], []));
apply('despawn-all-and-new', 'ok', B, sb([1, 2], [pickupNew(7, 1, 1)]));
apply('despawn-order', 'ok', B, sb([2, 1], []));
apply('type-change', 'ok', B, sb([], [[...varU(1), 0b011, 2, ...varI(9)]]));
apply('type-change-all-zero', 'ok', B, sb([], [[...varU(1), 0b001, 2]]));
apply('new-beside-base', 'ok', B, sb([], [avatarNew(3, 3)]));
apply('wrap-up', 'ok', [[1, 2, [2 ** 31 - 1, 0]]], sb([], [[1, 0b10, ...varI(1)]]));
apply('wrap-down', 'ok', [[1, 2, [-(2 ** 31), 0]]], sb([], [[1, 0b10, ...varI(-1)]]));
apply('room-from-despawn', 'ok', B, sb([1], [avatarNew(3, 3)]), 2);
apply('last-processed', 'ok', B, sb([], [], 70_000));
apply('set-bit-zero-delta', 'reject', B, sb([], [[1, 0b10, 0]]));
apply('empty-update', 'reject', B, sb([], [[1, 0]]));
apply('is-new-same-type', 'reject', B, sb([], [[1, 0b01, 1]]));
apply('is-new-same-type-with-delta', 'reject', B, sb([], [[1, 0b11, 1, ...varI(1)]]));
apply('update-repeated', 'reject', B, sb([], [[1, 0b10, ...varI(1)], [1, 0b100, ...varI(1)]]));
apply('despawned-and-updated', 'reject', B, sb([2], [[2, 0b10, ...varI(1)]]));
apply('despawned-and-recreated', 'reject', B, sb([2], [[2, 0b11, 2, ...varI(1)]]));
apply('despawn-absent', 'reject', B, sb([9], []));
apply('despawn-twice', 'reject', B, sb([2, 2], []));
apply('over-cap', 'reject', B, sb([], [avatarNew(3, 3)]), 2);
apply('delta-unknown', 'reject', B, sb([], [[9, 0b10, ...varI(1)]]));
apply('new-unknown-type', 'reject', B, sb([], [[9, 0b01, 9]]));
apply('mask-over-fields', 'reject', B, sb([], [[2, 0b1000, ...varI(1)]]));
apply('trailing', 'reject', B, [...sb([], []), 0]);

for (const [category, cases] of Object.entries(categories)) {
  writeFileSync(join(here, `${category}.jsonl`), cases.map((c) => JSON.stringify(c)).join('\n') + '\n');
}
