import { ProtocolError, type ByteReader, type ByteWriter } from './bytes.ts';
import type { Codec } from './types.ts';

/**
 * Change-mask encoding for short sequences of inputs (≤32 items). Game inputs are highly
 * repetitive (a held key stays held for many ticks), so each item costs one mask bit
 * when unchanged from its reference and a full encoding only when it changed.
 */

const MAX_ITEMS = 32;

function checkMask(mask: number, length: number): void {
  if (length < MAX_ITEMS && mask >>> length !== 0) throw new ProtocolError('change mask has bits beyond item count');
}

/** Consecutive items; each is compared with the previous item. */
export function encodeRun<T>(codec: Codec<T>, w: ByteWriter, items: readonly T[]): void {
  if (items.length > MAX_ITEMS) throw new RangeError('run too long');
  let mask = 0;
  for (let i = 0; i < items.length; i++) {
    if (i === 0 || !codec.equals(items[i]!, items[i - 1]!)) mask = (mask | (1 << i)) >>> 0;
  }
  w.varU(mask);
  for (let i = 0; i < items.length; i++) if ((mask >>> i) & 1) codec.encode(w, items[i]!);
}

export function decodeRun<T>(codec: Codec<T>, r: ByteReader, count: number): T[] {
  const mask = r.varU();
  checkMask(mask, count);
  if (count > 0 && (mask & 1) === 0) throw new ProtocolError('run must start with a full item');
  const out: T[] = [];
  for (let i = 0; i < count; i++) out.push((mask >>> i) & 1 ? codec.decode(r) : out[i - 1]!);
  return out;
}

/** One row per player; each item is compared with the same player's item in `prev`. */
export function encodeRow<T>(codec: Codec<T>, w: ByteWriter, row: readonly T[], prev: readonly T[] | undefined): void {
  if (row.length > MAX_ITEMS) throw new RangeError('row too long');
  let mask = 0;
  for (let i = 0; i < row.length; i++) {
    if (!prev || !codec.equals(row[i]!, prev[i]!)) mask = (mask | (1 << i)) >>> 0;
  }
  w.varU(mask);
  for (let i = 0; i < row.length; i++) if ((mask >>> i) & 1) codec.encode(w, row[i]!);
}

export function decodeRow<T>(codec: Codec<T>, r: ByteReader, length: number, prev: readonly T[] | undefined): T[] {
  const mask = r.varU();
  checkMask(mask, length);
  const full = length === MAX_ITEMS ? 0xffffffff : 2 ** length - 1;
  if (!prev && mask !== full) throw new ProtocolError('first row must be complete');
  const out: T[] = [];
  for (let i = 0; i < length; i++) out.push((mask >>> i) & 1 ? codec.decode(r) : prev![i]!);
  return out;
}
