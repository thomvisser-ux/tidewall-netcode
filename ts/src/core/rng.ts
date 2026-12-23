/**
 * xoshiro128** seeded via splitmix32. Pure 32-bit integer math (Math.imul, shifts),
 * so sequences are identical on every platform. The full state is exposed so it can
 * live inside simulation state and be serialized, hashed, and rolled back with it.
 * A seed that is not a u32, and an int() bound outside [1, 2^32 − 1], are SimFaults.
 */

import { SimFault, u32 } from './fault.ts';

/** Four u32 words, each an integer in [0, 2^32 − 1], as Rust's [u32; 4] and C8's rng records. */
export type RngState = [number, number, number, number];

function splitmix32(seed: number): () => number {
  let x = seed >>> 0;
  return () => {
    x = (x + 0x9e3779b9) | 0;
    let z = x;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b);
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35);
    return (z ^ (z >>> 16)) >>> 0;
  };
}

function rotl(x: number, k: number): number {
  return (x << k) | (x >>> (32 - k));
}

export function rngSeed(seed: number): RngState {
  const sm = splitmix32(u32(seed, 'seed'));
  const s: RngState = [sm(), sm(), sm(), sm()];
  if ((s[0] | s[1] | s[2] | s[3]) === 0) s[0] = 1; // all-zero state is a fixed point
  return s;
}

/** Advances `s` in place, keeping every word a u32, and returns a uniform uint32. */
export function rngNext(s: RngState): number {
  const result = Math.imul(rotl(Math.imul(s[1], 5), 7), 9) >>> 0;
  const t = s[1] << 9;
  // The int32 bit operations below give signed words; each is stored back as its u32 (>>> 0).
  const s2 = (s[2] ^ s[0]) >>> 0;
  const s3 = (s[3] ^ s[1]) >>> 0;
  const s1 = (s[1] ^ s2) >>> 0;
  const s0 = (s[0] ^ s3) >>> 0;
  s[0] = s0;
  s[1] = s1;
  s[2] = (s2 ^ t) >>> 0;
  s[3] = rotl(s3, 11) >>> 0;
  return result;
}

/**
 * Unbiased integer in [0, bound) by rejection sampling, 1 ≤ bound ≤ 2^32 − 1 (0 or 2^32 is a fault:
 * use rngNext for a full-range draw). `limit` is exact: 2^32 for a power-of-two bound.
 */
export function rngInt(s: RngState, bound: number): number {
  if (!Number.isInteger(bound) || bound < 1 || bound > 0xffffffff) throw new SimFault(`int: bound ${bound} is not in [1, 2^32 − 1]`);
  const limit = 0x100000000 - (0x100000000 % bound);
  for (;;) {
    const r = rngNext(s);
    if (r < limit) return r % bound;
  }
}
