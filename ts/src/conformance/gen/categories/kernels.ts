import { createHash } from 'node:crypto';
import { SimFault } from '../../../core/fault.ts';
import { FX_ONE, fxAbs, fxAdd, fxClamp, fxDiv, fxFromInt, fxMul, fxNeg, fxRatio, fxSqrt, fxSub, fxToInt } from '../../../core/fixed.ts';
import { fnv1a32 } from '../../../core/hash.ts';
import { rngInt, rngNext, rngSeed, type RngState } from '../../../core/rng.ts';
import { runReplayOps, type ReplayOp } from '../../trace.ts';
import { GeneratorError, RecordSet, omitted, bytes, fill, hex, u64, utf8, verdict, type JsonObject } from '../record.ts';

/**
 * The kernel categories: `fx`, `rng`, `fnv` (PROTOCOL §Determinism; CONTRACTS C8 › Kernels, RNG,
 * FNV), and `replay` (C5; C9 0x0C, through the trace engine). Every value comes from the
 * reference's kernels; a SimFault is the record's "fault".
 */

const INT_MIN = -0x80000000;
const INT_MAX = 0x7fffffff;

/** C8's special-value set S, in its listed order. */
export const S: readonly number[] = [INT_MIN, INT_MIN + 1, -FX_ONE - 1, -FX_ONE, -FX_ONE + 1, -2, -1, 0, 1, 2, FX_ONE - 1, FX_ONE, FX_ONE + 1, INT_MAX - 1, INT_MAX];

export type UnaryOp = 'neg' | 'from_int' | 'to_int' | 'sqrt' | 'abs';
export type BinaryOp = 'add' | 'sub' | 'mul' | 'div' | 'ratio';

export const UNARY: Record<UnaryOp, (a: number) => number> = { neg: fxNeg, from_int: fxFromInt, to_int: fxToInt, sqrt: fxSqrt, abs: fxAbs };
export const BINARY: Record<BinaryOp, (a: number, b: number) => number> = { add: fxAdd, sub: fxSub, mul: fxMul, div: fxDiv, ratio: fxRatio };

/** The value, or "fault" when the reference kernel raises a SimFault. */
function fxOut(f: () => number): { r: number } | 'fault' {
  const v = verdict(f, SimFault);
  return v.ok ? { r: v.value } : 'fault';
}

export function fxRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, op: string, operands: Record<string, number>, out: { r: number } | 'fault', tsOnly = false, note?: string): void => {
    set.add({ case: name, in: { op, ...operands }, out, ...(tsOnly ? { ts_only: true as const } : {}), ...(note === undefined ? {} : { note }) });
  };
  // Every tuple of S for every op, the first operand varying slowest.
  for (const op of ['neg', 'from_int', 'to_int', 'sqrt', 'abs'] as const) {
    S.forEach((a, i) => add(`fx-${op}-${i}`, op, { a }, fxOut(() => UNARY[op](a))));
  }
  for (const op of ['add', 'sub', 'mul', 'div', 'ratio'] as const) {
    S.forEach((a, i) => S.forEach((b, j) => add(`fx-${op}-${i}-${j}`, op, { a, b }, fxOut(() => BINARY[op](a, b)))));
  }
  S.forEach((a, i) => S.forEach((b, j) => S.forEach((c, k) => add(`fx-clamp-${i}-${j}-${k}`, 'clamp', { a, b, c }, fxOut(() => fxClamp(a, b, c))))));
  // Edge rows: fromInt around ±2^15, and ratios whose fromInt(d) wraps to 0.
  for (const n of [32767, 32768, -32768, -32769]) add(`fx-from_int-edge-${n}`, 'from_int', { a: n }, fxOut(() => fxFromInt(n)));
  for (const d of [65536, -65536, 131072]) add(`fx-ratio-edge-1-${d}`, 'ratio', { a: 1, b: d }, fxOut(() => fxRatio(1, d)), false, 'fromInt(d) wraps to 0: a fault');
  add('fx-ratio-edge-1-65537', 'ratio', { a: 1, b: 65537 }, fxOut(() => fxRatio(1, 65537)), false, 'fromInt(65537) wraps to 65536');
  add('fx-sqrt-edge-int-max', 'sqrt', { a: INT_MAX }, fxOut(() => fxSqrt(INT_MAX)));
  add('fx-div-edge-min-minus-1', 'div', { a: INT_MIN, b: -1 }, fxOut(() => fxDiv(INT_MIN, -1)), false, 'wraps');
  add('fx-mul-edge-min-min', 'mul', { a: INT_MIN, b: INT_MIN }, fxOut(() => fxMul(INT_MIN, INT_MIN)), false, 'wraps');
  // ts_only rows: operands no Rust i32 holds fault in TS and are refused construction in Rust.
  const nonInt32 = [2 ** 31, -(2 ** 31) - 1, 0.5];
  const tsOnly = (name: string, op: string, operands: Record<string, number>, f: () => number): void => {
    const out = fxOut(f);
    if (out !== 'fault') throw new GeneratorError('unexpected_verdict', `${name}: a non-int32 operand did not fault`);
    add(name, op, operands, out, true);
  };
  for (const op of ['neg', 'from_int', 'to_int', 'sqrt', 'abs'] as const) {
    nonInt32.forEach((x, n) => tsOnly(`fx-${op}-ts_only-${n}`, op, { a: x }, () => UNARY[op](x)));
  }
  for (const op of ['add', 'sub', 'mul', 'div', 'ratio'] as const) {
    nonInt32.forEach((x, n) => {
      tsOnly(`fx-${op}-ts_only-a-${n}`, op, { a: x, b: 1 }, () => BINARY[op](x, 1));
      tsOnly(`fx-${op}-ts_only-b-${n}`, op, { a: 1, b: x }, () => BINARY[op](1, x));
    });
  }
  nonInt32.forEach((x, n) => {
    tsOnly(`fx-clamp-ts_only-a-${n}`, 'clamp', { a: x, b: 0, c: 1 }, () => fxClamp(x, 0, 1));
    tsOnly(`fx-clamp-ts_only-b-${n}`, 'clamp', { a: 0, b: x, c: 2 ** 31 + 1 }, () => fxClamp(0, x, 2 ** 31 + 1));
    tsOnly(`fx-clamp-ts_only-c-${n}`, 'clamp', { a: 0, b: -(2 ** 31) - 2, c: x }, () => fxClamp(0, -(2 ** 31) - 2, x));
  });
  return set;
}

// ------------------------------------------------------------------ rng

/** sha256 over the u32le outputs. */
function u32Digest(values: Iterable<number>): string {
  const h = createHash('sha256');
  const buf = new Uint8Array(4096);
  const view = new DataView(buf.buffer);
  let at = 0;
  for (const v of values) {
    view.setUint32(at, v, true);
    at += 4;
    if (at === buf.length) {
      h.update(buf);
      at = 0;
    }
  }
  h.update(buf.subarray(0, at));
  return h.digest('hex');
}

function* draws(n: number, next: () => number): Generator<number> {
  for (let i = 0; i < n; i++) yield next();
}

/** C8: values when n ≤ 64, otherwise the sha256 over the u32le outputs. */
function drawOut(n: number, next: () => number): JsonObject {
  return n <= 64 ? { values: [...draws(n, next)] } : { sha256: u32Digest(draws(n, next)) };
}

export function rngRecords(): RecordSet {
  const set = new RecordSet();
  // (a) splitmix seeds.
  [0, 1, 0xffffffff].forEach((seed, i) => set.add({ case: `rng-a-${i + 1}`, in: { op: 'seed', seed }, out: { state: [...rngSeed(seed)] } }));
  set.add({ case: 'rng-seed-0x4d500001', in: { op: 'seed', seed: 0x4d500001 }, out: { state: [...rngSeed(0x4d500001)] } });
  // (b) the xoshiro128** reference output, from a raw state.
  const anchor: RngState = [1, 2, 3, 4];
  set.add({ case: 'rng-b', in: { op: 'next', state: [...anchor], n: 10 }, out: drawOut(10, () => rngNext(anchor)), note: 'the xoshiro128** reference implementation from state [1, 2, 3, 4]' });
  // (c) int bounds for each seed, over 2^20 draws: a u32 `limit` diverges at 2^16 and 2^31.
  let c = 0;
  for (const seed of [0, 1, 0xffffffff]) {
    for (const bound of [1, 7, 2 ** 16, 2 ** 31, 2 ** 31 + 1, 2 ** 32 - 1]) {
      const s = rngSeed(seed);
      set.add({ case: `rng-c-${++c}`, in: { op: 'int', seed, bound, n: 2 ** 20 }, out: drawOut(2 ** 20, () => rngInt(s, bound)) });
    }
  }
  // (d) fault rows (ts_only): bounds 0 and 2^32, and non-u32 seeds.
  let d = 0;
  for (const bound of [0, 2 ** 32]) {
    const s = rngSeed(1);
    const v = verdict(() => rngInt(s, bound), SimFault);
    if (v.ok) throw new GeneratorError('unexpected_verdict', `int bound ${bound} did not fault`);
    set.add({ case: `rng-d-${++d}`, in: { op: 'int', seed: 1, bound, n: 1 }, out: 'fault', ts_only: true });
  }
  for (const seed of [-1, 2 ** 32, 0.5]) {
    const v = verdict(() => rngSeed(seed), SimFault);
    if (v.ok) throw new GeneratorError('unexpected_verdict', `seed ${seed} did not fault`);
    set.add({ case: `rng-d-${++d}`, in: { op: 'seed', seed }, out: 'fault', ts_only: true });
  }
  // Further next and int records.
  for (const [seed, n] of [
    [0, 8],
    [1, 64],
    [0xffffffff, 65],
    [0x4d500001, 1000],
  ] as const) {
    const s = rngSeed(seed);
    set.add({ case: `rng-next-${seed}-${n}`, in: { op: 'next', seed, n }, out: drawOut(n, () => rngNext(s)) });
  }
  for (const [seed, bound, n] of [
    [1, 7, 16],
    [2, 6, 64],
    [3, 2 ** 31 + 1, 32],
    [4, 0xffffffff, 64],
    [5, 1000, 100000],
  ] as const) {
    const s = rngSeed(seed);
    set.add({ case: `rng-int-${seed}-${bound}-${n}`, in: { op: 'int', seed, bound, n }, out: drawOut(n, () => rngInt(s, bound)) });
  }
  const st: RngState = [0xdeadbeef, 0, 0, 0x12345678];
  set.add({ case: 'rng-state-int', in: { op: 'int', state: [...st], bound: 3, n: 20 }, out: drawOut(20, () => rngInt(st, 3)), note: 'int from a raw state' });
  return set;
}

// ------------------------------------------------------------------ fnv

/** FNV-1a 32-bit published values (the FNV reference test suite). */
export const FNV_PUBLISHED: readonly [string, number][] = [
  ['', 0x811c9dc5],
  ['a', 0xe40c292c],
  ['foobar', 0xbf9cf968],
];

export function fnvRecords(): RecordSet {
  const set = new RecordSet();
  FNV_PUBLISHED.forEach(([text], i) => {
    const b = utf8(text);
    set.add({ case: `fnv-a-${i + 1}`, in: { bytes: hex(b) }, out: { h: fnv1a32(b) }, note: `"${text}"` });
  });
  const seeded: [number, Uint8Array][] = [
    [0, bytes()],
    [0, bytes(0)],
    [1, utf8('a')],
    [0xffffffff, utf8('foobar')],
    [0x811c9dc5, utf8('foobar')],
    [0x12345678, fill(256, (i) => i)],
    [0xdeadbeef, fill(1000, (i) => i * 31)],
    [0x80000000, bytes(0xff, 0xff, 0xff, 0xff)],
  ];
  seeded.forEach(([seed, b], i) => set.add({ case: `fnv-b-${i + 1}`, in: { seed, bytes: hex(b) }, out: { h: fnv1a32(b, seed) } }));
  const plain: Uint8Array[] = [bytes(0), bytes(0xff), utf8('chongo was here!\n'), fill(64, (i) => i), fill(4096, (i) => (i * 7) ^ (i >> 3)), utf8('The quick brown fox jumps over the lazy dog')];
  plain.forEach((b, i) => set.add({ case: `fnv-plain-${i + 1}`, in: { bytes: hex(b) }, out: { h: fnv1a32(b) } }));
  return set;
}

// ------------------------------------------------------------------ replay

export function replayRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, ops: ReplayOp[], note?: string): void => {
    if (omitted(name)) return;
    const results = runReplayOps(ops);
    set.add({ case: name, in: { ops: ops.map((o) => ({ op: o.op, counter: u64(o.counter) })) }, out: { results }, ...(note === undefined ? {} : { note }) });
  };
  const ck = (c: bigint): ReplayOp => ({ op: 'check', counter: c });
  const cm = (c: bigint): ReplayOp => ({ op: 'commit', counter: c });
  const L = 2n ** 53n;
  const H = 10_000n;
  // (a) counters 2^53 − 1, 2^53, H − 255, H − 256 and H + 1000.
  add('replay-a-1', [ck(L - 1n), cm(L - 1n), ck(L - 1n), ck(L - 256n), ck(L - 255n)], 'the largest acceptable counter');
  add('replay-a-2', [ck(L), cm(L), ck(L + 1n), ck(2n ** 64n - 1n), cm(2n ** 64n - 1n), ck(0n)], 'counters ≥ 2^53 are never acceptable and commit nothing');
  add('replay-a-3', [cm(H), ck(H - 255n), cm(H - 255n), ck(H - 255n)], 'H − 255 is inside the window');
  add('replay-a-4', [cm(H), ck(H - 256n), cm(H - 256n)], 'H − 256 is outside');
  add('replay-a-5', [cm(H), ck(H + 1000n), cm(H + 1000n), ck(H), ck(H + 744n), ck(H + 745n)], 'a jump of 1000 moves the window past H');
  // (b) advances from a populated window.
  for (const [i, d] of [1n, 63n, 64n, 65n, 255n, 256n, 257n].entries()) {
    const pop = [cm(H), cm(H - 1n), cm(H - 63n), cm(H - 64n), cm(H - 200n), cm(H - 255n)];
    const probes = [H, H - 1n, H - 2n, H - 63n, H - 64n, H - 65n, H - 200n, H - 255n, H + d - 255n, H + d - 256n, H + d - 1n].filter((c) => c >= 0n);
    add(`replay-b-${i + 1}`, [...pop, cm(H + d), ...probes.map(ck), cm(H + d)], `an advance of ${d}`);
  }
  // (c) a refused commit.
  add('replay-c', [ck(5n), ck(5n), cm(5n), cm(5n)]);
  add('replay-zero', [ck(0n), cm(0n), cm(0n), ck(1n), cm(1n)]);
  add('replay-empty-window-low', [cm(300n), ck(44n), ck(45n), cm(45n), ck(45n)], 'from H = 300: 44 is outside, 45 inside');
  add('replay-descending', [cm(1000n), cm(999n), cm(998n), cm(745n), cm(744n), ck(999n)]);
  add('replay-ring-collision', [cm(7n), cm(263n), ck(7n), cm(7n), ck(519n), cm(519n), ck(263n)], 'counters 256 apart share a ring slot');
  return set;
}
