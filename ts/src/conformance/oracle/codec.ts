import { ByteReader, ByteWriter, ProtocolError } from '../../core/bytes.ts';

/**
 * The C9 payload and output encodings (CONTRACTS C9 › Encoding rules): little-endian integers at
 * the stated width, `bool` and enum fields as u8, fixed-length byte fields raw, a variable byte
 * string (`bytes`) as a u32le count then the bytes, a list `[T]` as a u32le count then the items,
 * and `opt T` as a u8 presence flag (0 absent, 1 present) then T.
 *
 * Every parse failure is a ProtocolError, which the oracle answers as reject with an empty output
 * (C9 › Parsing): too short, bytes left over, an unknown tag or enum value, or a value outside its
 * stated domain.
 */

/** 2^53: unix ms, token times, unwrapped seqs and the receiver trace's n must stay below it (C9). */
const SAFE_LIMIT = 2n ** 53n;

export class PayloadReader {
  private readonly r: ByteReader;

  constructor(payload: Uint8Array) {
    this.r = new ByteReader(payload);
  }

  get remaining(): number {
    return this.r.remaining;
  }

  u8(): number {
    return this.r.u8();
  }

  u16(): number {
    return this.r.u16();
  }

  u32(): number {
    return this.r.u32();
  }

  i32(): number {
    return this.r.i32();
  }

  /** A u64 over its whole range, exactly (counters: PROTOCOL judges 2^53 and above, so the caller does). */
  u64(): bigint {
    return this.r.u64();
  }

  /** A u64 that C9 bounds below 2^53, so a Number holds it exactly; a larger value does not parse. */
  u64Below2p53(what: string): number {
    const v = this.r.u64();
    if (v >= SAFE_LIMIT) throw new ProtocolError(`${what} ${v} is not below 2^53`);
    return Number(v);
  }

  /** A u8 that is 0 or 1. */
  bool(): boolean {
    return this.r.bool();
  }

  /** An enum or tag byte: its value, which must be below `count`. */
  enumU8(count: number, what: string): number {
    const v = this.r.u8();
    if (v >= count) throw new ProtocolError(`${what} ${v} is not a known value`);
    return v;
  }

  /** A fixed-length raw field (a nonce, a key, an entropy stream), copied. */
  fixed(n: number): Uint8Array {
    return this.r.bytes(n).slice();
  }

  /** A `bytes` field: u32le count, then the bytes, copied. */
  bytes(): Uint8Array {
    return this.r.bytes(this.r.u32()).slice();
  }

  /**
   * A list `[T]`: u32le count, then the items. `minItemBytes` is the smallest an item can be, so a
   * count the remaining bytes cannot hold is refused before any item is read.
   */
  list<T>(minItemBytes: number, item: () => T): T[] {
    const count = this.r.u32();
    if (count * minItemBytes > this.r.remaining) throw new ProtocolError(`truncated: ${count} items cannot fit in ${this.r.remaining} bytes`);
    const out: T[] = [];
    for (let i = 0; i < count; i++) out.push(item());
    return out;
  }

  /** `opt T`: a presence flag of 0 or 1, then T when present. */
  opt<T>(item: () => T): T | undefined {
    const flag = this.r.u8();
    if (flag > 1) throw new ProtocolError(`presence flag ${flag} is neither 0 nor 1`);
    return flag === 1 ? item() : undefined;
  }

  /** A `rest` field: the rest of the payload, copied. */
  rest(): Uint8Array {
    return this.r.bytes(this.r.remaining).slice();
  }

  /** No bytes may be left over. */
  end(): void {
    this.r.expectEnd();
  }
}

export class OutputWriter {
  private readonly w = new ByteWriter(64);

  u8(v: number): this {
    this.w.u8(v);
    return this;
  }

  u16(v: number): this {
    this.w.u16(v);
    return this;
  }

  u32(v: number): this {
    this.w.u32(v);
    return this;
  }

  i32(v: number): this {
    this.w.i32(v);
    return this;
  }

  /** A u64 from a bigint, or from a Number that is a safe non-negative integer. */
  u64(v: number | bigint): this {
    const b = typeof v === 'bigint' ? v : BigInt(v);
    if (b < 0n || b >= 2n ** 64n) throw new RangeError(`${b} is not a u64`);
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, b, true);
    this.w.bytes(out);
    return this;
  }

  /** An i64, little-endian two's complement (C9 0x03 tick_plus_one). */
  i64(v: number): this {
    if (!Number.isSafeInteger(v)) throw new RangeError(`${v} is not a safe integer`);
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigInt64(0, BigInt(v), true);
    this.w.bytes(out);
    return this;
  }

  bool(v: boolean): this {
    this.w.u8(v ? 1 : 0);
    return this;
  }

  /** A fixed-length raw field. */
  fixed(b: Uint8Array): this {
    this.w.bytes(b);
    return this;
  }

  /** A `bytes` field: u32le count, then the bytes. */
  bytes(b: Uint8Array): this {
    this.w.u32(b.length).bytes(b);
    return this;
  }

  /** A list `[T]`: u32le count, then each item. */
  list<T>(items: readonly T[], item: (v: T) => void): this {
    this.w.u32(items.length);
    for (const v of items) item(v);
    return this;
  }

  finish(): Uint8Array {
    return this.w.finish();
  }
}
