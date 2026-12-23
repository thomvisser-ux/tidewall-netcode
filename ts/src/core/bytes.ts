/**
 * Bounds-checked binary encoding. Every decoder in the codebase reads through
 * ByteReader, so malformed or hostile input surfaces as a ProtocolError rather
 * than an out-of-range read or an unbounded allocation.
 */

export class ProtocolError extends Error {
  override name = 'ProtocolError';
}

/**
 * Why a ByteWriter refused, writing nothing. out_of_range: a value outside its writer's range (a
 * non-integer, NaN, an infinity, or an integer below or above the range; for bool, a non-boolean).
 * bad_truncate: a length that is not an integer in [0, length]. bad_capacity: an initial capacity
 * that is not a positive safe integer. A refusal is a writing-side programming error, never a wire
 * behaviour; it extends RangeError, which varU threw before it was coded.
 */
export type EncodeErrorCode = 'out_of_range' | 'bad_truncate' | 'bad_capacity';

export class EncodeError extends RangeError {
  override name = 'EncodeError';
  readonly code: EncodeErrorCode;

  constructor(code: EncodeErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** Refuses v unless it is an integer in [min, max]: every integer writer's range check. */
function checkInt(v: number, min: number, max: number, writer: string): void {
  if (!Number.isInteger(v) || v < min || v > max) throw new EncodeError('out_of_range', `${writer} ${String(v)} is not an integer in [${min}, ${max}]`);
}

export class ByteWriter {
  private buf: Uint8Array;
  private view: DataView;
  private pos = 0;

  constructor(initialCapacity = 256) {
    if (!Number.isSafeInteger(initialCapacity) || initialCapacity < 1) throw new EncodeError('bad_capacity', `initial capacity ${String(initialCapacity)} is not a positive integer`);
    this.buf = new Uint8Array(initialCapacity);
    this.view = new DataView(this.buf.buffer);
  }

  get length(): number {
    return this.pos;
  }

  private ensure(n: number): void {
    const need = this.pos + n;
    if (need <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < need) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
    this.view = new DataView(next.buffer);
  }

  /** An integer in [0, 0xff]; otherwise EncodeError, writing nothing. */
  u8(v: number): this {
    checkInt(v, 0, 0xff, 'u8');
    this.ensure(1);
    this.buf[this.pos++] = v;
    return this;
  }

  /** An integer in [0, 0xffff], little-endian; otherwise EncodeError, writing nothing. */
  u16(v: number): this {
    checkInt(v, 0, 0xffff, 'u16');
    this.ensure(2);
    this.view.setUint16(this.pos, v, true);
    this.pos += 2;
    return this;
  }

  /** An integer in [0, 2^32 − 1], little-endian; otherwise EncodeError, writing nothing. */
  u32(v: number): this {
    checkInt(v, 0, 0xffffffff, 'u32');
    this.ensure(4);
    this.view.setUint32(this.pos, v, true);
    this.pos += 4;
    return this;
  }

  /** An integer in [−2^31, 2^31 − 1], little-endian two's complement; otherwise EncodeError, writing nothing. */
  i32(v: number): this {
    checkInt(v, -0x80000000, 0x7fffffff, 'i32');
    this.ensure(4);
    this.view.setInt32(this.pos, v, true);
    this.pos += 4;
    return this;
  }

  /** Unsigned LEB128, an integer in [0, 2^32 − 1]; otherwise EncodeError, writing nothing. */
  varU(v: number): this {
    checkInt(v, 0, 0xffffffff, 'varU');
    this.ensure(5);
    while (v >= 0x80) {
      this.buf[this.pos++] = (v & 0x7f) | 0x80;
      v = Math.floor(v / 128);
    }
    this.buf[this.pos++] = v;
    return this;
  }

  /**
   * Zigzag LEB128 for an integer in [−2^31, 2^31 − 1]: small magnitudes of either sign encode in
   * one byte. Otherwise EncodeError, writing nothing.
   */
  varI(v: number): this {
    checkInt(v, -0x80000000, 0x7fffffff, 'varI');
    return this.varU(((v << 1) ^ (v >> 31)) >>> 0);
  }

  /** 1 or 0; a non-boolean is EncodeError, writing nothing. */
  bool(v: boolean): this {
    if (typeof v !== 'boolean') throw new EncodeError('out_of_range', `bool ${String(v)} is not a boolean`);
    return this.u8(v ? 1 : 0);
  }

  bytes(b: Uint8Array): this {
    this.ensure(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
    return this;
  }

  varBytes(b: Uint8Array): this {
    return this.varU(b.length).bytes(b);
  }

  /** Rewind to a previous length; used to back out an item that overflowed a size budget. */
  truncate(length: number): void {
    if (!Number.isInteger(length) || length < 0 || length > this.pos) throw new EncodeError('bad_truncate', `truncate to ${String(length)} is not an integer in [0, ${this.pos}]`);
    this.pos = length;
  }

  /** Returns a copy; the writer may be reused afterwards. */
  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

export class ByteReader {
  private readonly buf: Uint8Array;
  private readonly view: DataView;
  private pos = 0;

  constructor(buf: Uint8Array) {
    // A plain view: Buffer's slice() is a view too, and a decoder's `.slice()` must be a copy.
    this.buf = Object.getPrototypeOf(buf) === Uint8Array.prototype ? buf : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  private need(n: number): void {
    if (this.pos + n > this.buf.length) throw new ProtocolError(`truncated: need ${n}, have ${this.remaining}`);
  }

  u8(): number {
    this.need(1);
    return this.buf[this.pos++]!;
  }

  u16(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  /** A u64, exactly, as a bigint: counters span the whole u64 range before 2^53 is judged. */
  u64(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  i32(): number {
    this.need(4);
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  varU(): number {
    let result = 0;
    let scale = 1;
    for (let i = 0; i < 5; i++) {
      const b = this.u8();
      if (i === 4 && b > 0x0f) throw new ProtocolError('varU overflow');
      result += (b & 0x7f) * scale;
      if ((b & 0x80) === 0) {
        if (i > 0 && b === 0) throw new ProtocolError('non-canonical varU');
        return result;
      }
      scale *= 128;
    }
    throw new ProtocolError('varU too long');
  }

  /** varU with an inclusive upper bound; use for every length or count read from the wire. */
  varUMax(max: number): number {
    const v = this.varU();
    if (v > max) throw new ProtocolError(`value ${v} exceeds limit ${max}`);
    return v;
  }

  varI(): number {
    const n = this.varU();
    return (n >>> 1) ^ -(n & 1);
  }

  bool(): boolean {
    const v = this.u8();
    if (v > 1) throw new ProtocolError('invalid bool');
    return v === 1;
  }

  /** Returns a view into the source buffer (no copy). */
  bytes(n: number): Uint8Array {
    this.need(n);
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  varBytes(maxLength: number): Uint8Array {
    return this.bytes(this.varUMax(maxLength));
  }

  expectEnd(): void {
    if (this.remaining !== 0) throw new ProtocolError(`${this.remaining} trailing bytes`);
  }
}
