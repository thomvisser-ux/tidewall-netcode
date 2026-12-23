/** A small seeded generator for the v2 property tests (splitmix64, as M1's Rust property tests use). */
export class Gen {
  private s: bigint;

  constructor(seed: number) {
    this.s = BigInt(seed) * 0x100000001n;
  }

  private next(): bigint {
    this.s = (this.s + 0x9e3779b97f4a7c15n) & 0xffffffffffffffffn;
    let z = this.s;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffffffffffffffffn;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffffffffffffffffn;
    return z ^ (z >> 31n);
  }

  /** A uniform integer in [0, n), n ≤ 2^32. */
  int(n: number): number {
    return Number(this.next() % BigInt(n));
  }

  big(n: bigint): bigint {
    return this.next() % n;
  }

  bytes(n: number): Uint8Array {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = this.int(256);
    return out;
  }
}

/**
 * Runs `decode` on `cases` hostile inputs: random bytes, and mutations of `seeds` (a flipped byte,
 * a truncation, an extension). Whatever it does, only an error `allowed` accepts may escape.
 */
export function onlyTypedErrorEscapes(seed: number, cases: number, seeds: readonly Uint8Array[], decode: (bytes: Uint8Array) => unknown, allowed: (e: unknown) => boolean): { accepted: number; refused: number } {
  const g = new Gen(seed);
  let accepted = 0;
  let refused = 0;
  for (let i = 0; i < cases; i++) {
    let input: Uint8Array;
    if (seeds.length === 0 || i % 4 === 0) input = g.bytes(g.int(1300));
    else {
      const base = seeds[g.int(seeds.length)]!;
      const mode = g.int(4);
      if (mode === 0 && base.length > 0) {
        input = base.slice();
        for (let k = g.int(4) + 1; k > 0; k--) input[g.int(input.length)] = g.int(256);
      } else if (mode === 1) input = base.slice(0, g.int(base.length + 1));
      else if (mode === 2) {
        input = new Uint8Array(base.length + 1 + g.int(16));
        input.set(base);
      } else input = base.slice();
    }
    try {
      decode(input);
      accepted++;
    } catch (e) {
      if (!allowed(e)) throw e;
      refused++;
    }
  }
  return { accepted, refused };
}

export function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

export function fromHex(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, 'hex'));
}
