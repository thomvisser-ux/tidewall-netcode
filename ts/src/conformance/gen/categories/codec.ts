import { ByteReader, ByteWriter, ProtocolError } from '../../../core/bytes.ts';
import { decodeRow, decodeRun, encodeRow, encodeRun } from '../../../core/runs.ts';
import type { Codec } from '../../../core/types.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, fill, hex, u64, verdict, type Json } from '../record.ts';
import { u32le, u64le, varBytes, varU, varUPadded } from '../synth.ts';

/**
 * The codec categories: `varint`, `primitives` and `runs` (CONTRACTS C8; C9 0x01–0x05). Each record
 * reads one value through the reference's ByteReader (or its run and row decoders) and reports the
 * bytes consumed; trailing bytes after the value are not a failure for these targets, so their
 * reject classes are truncation, a non-canonical varint, a value out of range and a field maximum.
 */

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

// ------------------------------------------------------------------ varint

export function varintRecords(): RecordSet {
  const set = new RecordSet();
  const add = (op: 'var_u' | 'var_i', label: string, b: Uint8Array, expect: Expect, note?: string): void => {
    const name = `${op}-${label}`;
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      const value = op === 'var_u' ? r.varU() : r.varI();
      return { value, consumed: b.length - r.remaining };
    }, ProtocolError);
    check(name, expect, v.ok);
    set.add({ case: name, in: { op, bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  // Every canonical length boundary, from the reference's own writer.
  const unsigned = [0, 1, 0x7f, 0x80, 0xff, 0x3fff, 0x4000, 0x1fffff, 0x200000, 0xfffffff, 0x10000000, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 300, 12345678];
  for (const v of unsigned) add('var_u', `ok-${v}`, varU(v), 'accept');
  add('var_u', 'ok-1-trailing-zero', bytes(0x01, 0x00), 'accept', 'a zero after a complete 1-byte value is trailing, not part of it');
  add('var_u', 'ok-0x7f-0x80', concat(varU(0x7f), bytes(0x80)), 'accept', 'consumed stops after the value');
  add('var_u', 'ok-2-byte-max', bytes(0xff, 0x7f), 'accept');
  add('var_u', 'ok-3-byte-min', bytes(0x80, 0x80, 0x01), 'accept');
  add('var_u', 'ok-4-byte-min', bytes(0x80, 0x80, 0x80, 0x01), 'accept');
  add('var_u', 'ok-trailing', concat(varU(0x80), bytes(0x00, 0xff)), 'accept', 'consumed stops after the value');
  add('var_u', 'ok-5th-byte-0x0f', bytes(0xff, 0xff, 0xff, 0xff, 0x0f), 'accept');
  add('var_u', 'ok-5th-byte-0x01', bytes(0x80, 0x80, 0x80, 0x80, 0x01), 'accept');
  // Truncated.
  add('var_u', 'reject-empty', bytes(), 'reject', 'truncated');
  add('var_u', 'reject-trunc-1', bytes(0x80), 'reject', 'truncated');
  add('var_u', 'reject-trunc-4', bytes(0xff, 0xff, 0xff, 0xff), 'reject', 'truncated');
  // Non-canonical: a zero final byte after the first.
  add('var_u', 'reject-noncanon-2', bytes(0x80, 0x00), 'reject', 'non-canonical varint');
  add('var_u', 'reject-noncanon-1-padded', varUPadded(1, 1), 'reject', 'non-canonical varint');
  add('var_u', 'reject-noncanon-127-padded', varUPadded(0x7f, 2), 'reject', 'non-canonical varint');
  add('var_u', 'reject-noncanon-5', bytes(0xff, 0xff, 0xff, 0xff, 0x00), 'reject', 'non-canonical varint (a zero 5th byte)');
  add('var_u', 'reject-5th-continuation', bytes(0xff, 0xff, 0xff, 0xff, 0x8f), 'reject', 'non-canonical varint (a 5th byte with its continuation bit set; WP1-1)');
  add('var_u', 'reject-6-bytes', bytes(0x80, 0x80, 0x80, 0x80, 0x80, 0x00), 'reject', 'non-canonical varint (longer than 5 bytes)');
  // Out of range: a 5th byte above 0x0f.
  add('var_u', 'reject-5th-0x10', bytes(0xff, 0xff, 0xff, 0xff, 0x10), 'reject', 'out of range');
  add('var_u', 'reject-5th-0x7f', bytes(0x80, 0x80, 0x80, 0x80, 0x7f), 'reject', 'out of range');

  // varI: zig-zag of int32.
  const zz = (v: number): number => ((v << 1) ^ (v >> 31)) >>> 0;
  const signed = [0, -1, 1, -2, 2, 63, -64, 64, -65, 8191, -8192, 8192, 0x7fffffff, -0x80000000, -0x7fffffff, 1000000, -1000000];
  for (const v of signed) add('var_i', `ok-${v}`, varU(zz(v)), 'accept');
  add('var_i', 'ok-trailing', concat(varU(zz(-3)), bytes(0x01)), 'accept', 'consumed stops after the value');
  add('var_i', 'ok-trailing-zero', bytes(0x02, 0x00), 'accept', 'value 1, then a trailing zero');
  add('var_i', 'ok-max-5-byte', bytes(0xfe, 0xff, 0xff, 0xff, 0x0f), 'accept', 'zig-zag 2^32 − 2: INT_MAX');
  add('var_i', 'ok-min-5-byte', bytes(0xff, 0xff, 0xff, 0xff, 0x0f), 'accept', 'zig-zag 2^32 − 1: INT_MIN');
  add('var_i', 'reject-noncanon-3', bytes(0x80, 0x80, 0x00), 'reject', 'non-canonical varint');
  add('var_i', 'reject-trunc-5', bytes(0xfe, 0xff, 0xff, 0xff), 'reject', 'truncated');
  add('var_i', 'reject-6-bytes', bytes(0x81, 0x80, 0x80, 0x80, 0x80, 0x00), 'reject', 'non-canonical varint (longer than 5 bytes)');
  add('var_i', 'reject-empty', bytes(), 'reject', 'truncated');
  add('var_i', 'reject-trunc-3', bytes(0x80, 0x80, 0x80), 'reject', 'truncated');
  add('var_i', 'reject-noncanon', bytes(0x81, 0x00), 'reject', 'non-canonical varint');
  add('var_i', 'reject-noncanon-5', bytes(0xfe, 0xff, 0xff, 0xff, 0x00), 'reject', 'non-canonical varint (a zero 5th byte)');
  add('var_i', 'reject-5th-continuation', bytes(0xfe, 0xff, 0xff, 0xff, 0x8f), 'reject', 'non-canonical varint (a 5th byte with its continuation bit set; WP1-1)');
  add('var_i', 'reject-5th-0x10', bytes(0xfe, 0xff, 0xff, 0xff, 0x1f), 'reject', 'out of range');
  return set;
}

// ------------------------------------------------------------------ primitives

type Kind = 'u8' | 'u16' | 'u32' | 'u64' | 'i32' | 'bool' | 'var_bytes' | 'tick_plus_one';

function readKind(kind: Kind, r: ByteReader, max: number | undefined): Json {
  switch (kind) {
    case 'u8':
      return r.u8();
    case 'u16':
      return r.u16();
    case 'u32':
      return r.u32();
    case 'u64':
      return u64(r.u64());
    case 'i32':
      return r.i32();
    case 'bool':
      return r.bool();
    case 'var_bytes':
      if (max === undefined) throw new GeneratorError('bad_value', 'var_bytes needs a max');
      return hex(r.varBytes(max));
    case 'tick_plus_one':
      // PROTOCOL §Primitive encodings: a tick that may be −1, sent as varU(tick + 1).
      return r.varU() - 1;
  }
}

export function primitivesRecords(): RecordSet {
  const set = new RecordSet();
  const add = (kind: Kind, label: string, b: Uint8Array, expect: Expect, max?: number, note?: string): void => {
    const name = `${kind}-${label}`;
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      const value = readKind(kind, r, max);
      return { value, consumed: b.length - r.remaining };
    }, ProtocolError);
    check(name, expect, v.ok);
    set.add({ case: name, in: { kind, ...(max === undefined ? {} : { max }), bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  add('u8', 'ok-0', bytes(0), 'accept');
  add('u8', 'ok-255', bytes(255), 'accept');
  add('u8', 'ok-trailing', bytes(0x7f, 0x01), 'accept');
  add('u8', 'reject-empty', bytes(), 'reject', undefined, 'truncated');
  add('u16', 'ok-0', bytes(0, 0), 'accept');
  add('u16', 'ok-le', bytes(0x34, 0x12), 'accept');
  add('u16', 'ok-max', bytes(0xff, 0xff), 'accept');
  add('u16', 'ok-trailing', bytes(0x01, 0x80, 0xaa), 'accept');
  add('u16', 'reject-trunc', bytes(0xff), 'reject', undefined, 'truncated');
  add('u32', 'ok-0', u32le(0), 'accept');
  add('u32', 'ok-le', bytes(0x78, 0x56, 0x34, 0x12), 'accept');
  add('u32', 'ok-max', u32le(0xffffffff), 'accept');
  add('u32', 'ok-high-bit', u32le(0x80000000), 'accept');
  add('u32', 'reject-trunc', bytes(1, 2, 3), 'reject', undefined, 'truncated');
  add('u64', 'ok-0', u64le(0n), 'accept');
  add('u64', 'ok-2^53-1', u64le(2n ** 53n - 1n), 'accept');
  add('u64', 'ok-2^53', u64le(2n ** 53n), 'accept');
  add('u64', 'ok-max', u64le(2n ** 64n - 1n), 'accept');
  add('u64', 'ok-le', bytes(1, 2, 3, 4, 5, 6, 7, 8), 'accept');
  add('u64', 'ok-trailing', concat(u64le(2n ** 63n), bytes(9)), 'accept');
  add('u64', 'reject-trunc', bytes(1, 2, 3, 4, 5, 6, 7), 'reject', undefined, 'truncated');
  add('i32', 'ok-0', u32le(0), 'accept');
  add('i32', 'ok-minus-1', u32le(0xffffffff), 'accept');
  add('i32', 'ok-min', u32le(0x80000000), 'accept');
  add('i32', 'ok-max', u32le(0x7fffffff), 'accept');
  add('i32', 'ok-trailing', concat(u32le(0xfffffffe), bytes(0)), 'accept');
  add('i32', 'reject-trunc', bytes(0xff, 0xff), 'reject', undefined, 'truncated');
  add('bool', 'ok-false', bytes(0), 'accept');
  add('bool', 'ok-true', bytes(1), 'accept');
  add('bool', 'ok-trailing', bytes(1, 2), 'accept');
  add('bool', 'reject-2', bytes(2), 'reject', undefined, 'out of range (WP1-2)');
  add('bool', 'reject-255', bytes(255), 'reject', undefined, 'out of range (WP1-2)');
  add('bool', 'reject-empty', bytes(), 'reject', undefined, 'truncated');
  add('var_bytes', 'ok-empty', varBytes(bytes()), 'accept', 0);
  add('var_bytes', 'ok-empty-max-256', varBytes(bytes()), 'accept', 256);
  add('var_bytes', 'ok-at-max', varBytes(fill(16, (i) => i)), 'accept', 16);
  add('var_bytes', 'ok-under-max', varBytes(fill(3, (i) => 0xa0 + i)), 'accept', 16);
  add('var_bytes', 'ok-128', varBytes(fill(128, (i) => i * 7)), 'accept', 1024);
  add('var_bytes', 'ok-trailing', concat(varBytes(bytes(1, 2)), bytes(3, 4)), 'accept', 2);
  add('var_bytes', 'ok-max-u32', varBytes(bytes(0xee)), 'accept', 0xffffffff);
  add('var_bytes', 'reject-over-max', varBytes(fill(17, (i) => i)), 'reject', 16, 'over a field maximum');
  add('var_bytes', 'reject-over-max-0', varBytes(bytes(1)), 'reject', 0, 'over a field maximum');
  add('var_bytes', 'reject-over-max-truncated', bytes(0x05, 0x01), 'reject', 4, 'over a field maximum, judged before truncation (WP1-3)');
  add('var_bytes', 'reject-trunc-body', bytes(0x05, 0x01, 0x02), 'reject', 16, 'truncated');
  add('var_bytes', 'reject-trunc-length', bytes(0x80), 'reject', 1024, 'truncated');
  add('var_bytes', 'reject-noncanon-length', bytes(0x81, 0x00, 0x01), 'reject', 16, 'non-canonical varint');
  add('var_bytes', 'reject-length-out-of-range', bytes(0xff, 0xff, 0xff, 0xff, 0x10), 'reject', 0xffffffff, 'out of range');
  add('u8', 'ok-1', bytes(1), 'accept');
  add('u16', 'ok-0x8000', bytes(0x00, 0x80), 'accept');
  add('u32', 'ok-trailing', concat(u32le(7), bytes(1, 2, 3, 4)), 'accept');
  add('u32', 'reject-empty', bytes(), 'reject', undefined, 'truncated');
  add('u64', 'reject-empty', bytes(), 'reject', undefined, 'truncated');
  add('i32', 'reject-trunc-3', bytes(0, 0, 0x80), 'reject', undefined, 'truncated');
  add('var_bytes', 'ok-256-at-max', varBytes(fill(256, (i) => 255 - i)), 'accept', 256);
  add('var_bytes', 'reject-257-over-256', varBytes(fill(257, (i) => i)), 'reject', 256, 'over a field maximum');
  add('tick_plus_one', 'ok-minus-1', varU(0), 'accept');
  add('tick_plus_one', 'ok-0', varU(1), 'accept');
  add('tick_plus_one', 'ok-127', varU(128), 'accept');
  add('tick_plus_one', 'ok-max', varU(0xffffffff), 'accept', undefined, 'tick 2^32 − 2');
  add('tick_plus_one', 'ok-2^31', varU(0x80000001), 'accept');
  add('tick_plus_one', 'ok-trailing', concat(varU(5), bytes(0)), 'accept');
  add('tick_plus_one', 'reject-empty', bytes(), 'reject', undefined, 'truncated');
  add('tick_plus_one', 'reject-noncanon', bytes(0x80, 0x00), 'reject', undefined, 'non-canonical varint');
  add('tick_plus_one', 'reject-5th-0x10', bytes(0xff, 0xff, 0xff, 0xff, 0x10), 'reject', undefined, 'out of range');
  add('tick_plus_one', 'reject-5th-continuation', bytes(0xff, 0xff, 0xff, 0xff, 0x8f), 'reject', undefined, 'non-canonical varint (WP1-1)');
  return set;
}

// ------------------------------------------------------------------ runs

/** The C9 test item codec: an item is an i32 written as varI; two items are equal when their values are. */
const ITEM: Codec<number> = {
  encode: (w, v) => {
    w.varI(v);
  },
  decode: (r) => r.varI(),
  equals: (a, b) => a === b,
};

const zz = (v: number): number => ((v << 1) ^ (v >> 31)) >>> 0;
/** A mask then items, each item as varI. */
const items = (mask: number, ...vs: number[]): Uint8Array => concat(varU(mask >>> 0), ...vs.map((v) => varU(zz(v))));

export function runsRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, kind: 'run' | 'row', count: number, prev: readonly number[] | undefined, b: Uint8Array, expect: Expect, note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      const out = kind === 'run' ? decodeRun(ITEM, r, count) : decodeRow(ITEM, r, count, prev);
      return { items: out, consumed: b.length - r.remaining };
    }, ProtocolError);
    check(name, expect, v.ok);
    set.add({
      case: name,
      in: { kind, count, ...(prev === undefined ? {} : { prev: [...prev] }), bytes: hex(b) },
      out: v.ok ? v.value : 'reject',
      ...(note === undefined ? {} : { note }),
    });
  };
  // The lettered minimum cases (C8 Runs).
  add('runs-a-1', 'run', 2, undefined, items(0b101, 1, 2), 'reject', 'a run mask bit at the count');
  add('runs-a-2', 'run', 3, undefined, items(0b10000001, 1), 'reject', 'a run mask bit above the count');
  add('runs-a-3', 'row', 2, [1, 2], items(0b100, 3), 'reject', 'a row mask bit at the count');
  add('runs-a-4', 'row', 0, [], items(0b1, 3), 'reject', 'a row of no items with bit 0 set');
  add('runs-b', 'run', 0, undefined, items(0b1, 3), 'reject', 'an empty run with a non-zero mask');
  add('runs-c-1', 'run', 2, undefined, items(0b10, 7), 'reject', 'a non-empty run without bit 0');
  add('runs-c-2', 'run', 1, undefined, items(0), 'reject', 'a one-item run with mask 0');
  add('runs-d-1', 'row', 2, undefined, items(0b01, 4), 'reject', 'a first row (no prev) not full');
  add('runs-d-2', 'row', 32, undefined, items(0x7fffffff, ...Array.from({ length: 31 }, (_, i) => i)), 'reject', 'a first row of 32 missing bit 31');
  add('runs-e-1', 'run', 3, undefined, items(0b111, 5, 5, 6), 'accept', 'bit 1 is set on an item equal to item 0: decoded; a canonical re-encoding clears it');
  add('runs-e-2', 'row', 2, [8, 9], items(0b11, 8, 10), 'accept', 'bit 0 is set on an item equal to prev[0]: decoded; a canonical re-encoding clears it');
  // Accepts.
  add('run-empty', 'run', 0, undefined, items(0), 'accept');
  add('run-one', 'run', 1, undefined, items(1, -1), 'accept');
  add('run-repeats', 'run', 5, undefined, items(0b01001, 3, 4), 'accept', 'items 1, 2 and 4 repeat their predecessors');
  add('run-all-change', 'run', 4, undefined, items(0b1111, 0x7fffffff, -0x80000000, 0, -1), 'accept');
  add('run-32-full', 'run', 32, undefined, items(0xffffffff, ...Array.from({ length: 32 }, (_, i) => i - 16)), 'accept');
  add('run-32-sparse', 'run', 32, undefined, items(0x80000001, 1, 2), 'accept', 'bit 31 set: the last item changes');
  add('run-trailing', 'run', 2, undefined, concat(items(0b01, 9), bytes(0xff)), 'accept', 'consumed stops after the run');
  add('row-first-full', 'row', 3, undefined, items(0b111, 1, 2, 3), 'accept');
  add('row-first-empty', 'row', 0, undefined, items(0), 'accept', 'a first row of no items is full with mask 0');
  add('row-first-32', 'row', 32, undefined, items(0xffffffff, ...Array.from({ length: 32 }, (_, i) => i * 1000)), 'accept');
  add('row-unchanged', 'row', 3, [4, 5, 6], items(0), 'accept');
  add('row-partial', 'row', 3, [4, 5, 6], items(0b010, -50), 'accept');
  add('row-32-last', 'row', 32, Array.from({ length: 32 }, () => 0), items(0x80000000, 77), 'accept');
  // The reference's own encoders as a source: canonical encodings, decoded back.
  const encoded = (f: (w: ByteWriter) => void): Uint8Array => {
    const w = new ByteWriter(4);
    f(w);
    return w.finish();
  };
  const runItems = [3, 3, 3, -7, -7, 0x7fffffff, 0x7fffffff, -0x80000000];
  add('runs-ts-encoded-run', 'run', runItems.length, undefined, encoded((w) => encodeRun(ITEM, w, runItems)), 'accept', 'encodeRun output');
  const prevRow = [1, 2, 3, 4];
  const row = [1, 9, 3, -4];
  add('runs-ts-encoded-row', 'row', row.length, prevRow, encoded((w) => encodeRow(ITEM, w, row, prevRow)), 'accept', 'encodeRow output');
  add('runs-ts-encoded-first-row', 'row', row.length, undefined, encoded((w) => encodeRow(ITEM, w, row, undefined)), 'accept', 'encodeRow output with no prev');
  // Rejects by codec failure class.
  add('row-first-31', 'row', 31, undefined, items(0x7fffffff, ...Array.from({ length: 31 }, (_, i) => -i)), 'accept');
  add('run-31-bit-30', 'run', 31, undefined, items(0x40000001, 4, 5), 'accept');
  add('run-reject-31-bit-31', 'run', 31, undefined, items(0x80000001, 4, 5), 'reject', 'a mask bit at the count of 31');
  add('run-reject-trunc-mask', 'run', 1, undefined, bytes(), 'reject', 'truncated');
  add('run-reject-trunc-item', 'run', 2, undefined, concat(varU(0b11), varU(2)), 'reject', 'truncated');
  add('run-reject-noncanon-mask', 'run', 1, undefined, bytes(0x81, 0x00, 0x02), 'reject', 'non-canonical varint');
  add('run-reject-noncanon-item', 'run', 1, undefined, bytes(0x01, 0x82, 0x00), 'reject', 'non-canonical varint');
  add('run-reject-mask-out-of-range', 'run', 32, undefined, bytes(0xff, 0xff, 0xff, 0xff, 0x10), 'reject', 'out of range');
  add('row-reject-trunc', 'row', 2, undefined, concat(varU(0b11), varU(2)), 'reject', 'truncated');
  add('row-reject-item-out-of-range', 'row', 1, undefined, concat(varU(1), bytes(0xff, 0xff, 0xff, 0xff, 0x7f)), 'reject', 'out of range');
  add('row-reject-noncanon-mask', 'row', 1, [0], bytes(0x80, 0x00), 'reject', 'non-canonical varint');
  return set;
}
