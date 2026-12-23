/**
 * A sim fault (PROTOCOL §Determinism): an operation was given an operand outside its domain, so
 * it produces no value and the simulation step that called it fails. It depends only on the
 * step's inputs, so it occurs identically on every peer. TypeScript numbers can hold values no
 * Rust operand type can (fractions, NaN, out-of-range integers); those fault the same way and are
 * never coerced.
 */
export class SimFault extends Error {
  override name = 'SimFault';
  readonly code = 'sim_fault';
}

/** Returns `x` when it is an int32 operand; otherwise a SimFault. */
export function int32(x: number, what: string): number {
  if (!Number.isInteger(x) || x < -0x80000000 || x > 0x7fffffff) throw new SimFault(`${what}: ${x} is not an int32`);
  return x;
}

/** Returns `x` when it is a u32 operand; otherwise a SimFault. */
export function u32(x: number, what: string): number {
  if (!Number.isInteger(x) || x < 0 || x > 0xffffffff) throw new SimFault(`${what}: ${x} is not a u32`);
  return x;
}
