/**
 * Fixed-capacity history keyed by monotonically increasing integer (tick or sequence).
 * O(1) set/get with no allocation after construction; entries older than `capacity`
 * behind the newest key are overwritten and read back as undefined.
 */
export class TickBuffer<T> {
  private readonly keys: Float64Array;
  private readonly values: (T | undefined)[];
  private readonly mask: number;

  constructor(capacity: number) {
    if (capacity <= 0 || (capacity & (capacity - 1)) !== 0) throw new RangeError('capacity must be a power of two');
    this.mask = capacity - 1;
    this.keys = new Float64Array(capacity).fill(-1);
    this.values = new Array<T | undefined>(capacity);
  }

  get capacity(): number {
    return this.mask + 1;
  }

  set(key: number, value: T): void {
    const i = key & this.mask;
    this.keys[i] = key;
    this.values[i] = value;
  }

  get(key: number): T | undefined {
    if (key < 0) return undefined;
    const i = key & this.mask;
    return this.keys[i] === key ? this.values[i] : undefined;
  }

  has(key: number): boolean {
    return key >= 0 && this.keys[key & this.mask] === key;
  }

  /** The key `key`'s slot holds, if any: what a `set(key, …)` would displace. */
  slotKey(key: number): number | undefined {
    const k = this.keys[key & this.mask];
    return k === undefined || k < 0 ? undefined : k;
  }

  delete(key: number): void {
    const i = key & this.mask;
    if (this.keys[i] === key) {
      this.keys[i] = -1;
      this.values[i] = undefined;
    }
  }

  clear(): void {
    this.keys.fill(-1);
    this.values.fill(undefined);
  }
}
