/**
 * Q16.16 fixed-point arithmetic for deterministic simulation.
 *
 * Values are int32 held in JS numbers. Every operation is exact integer math with
 * explicitly specified rounding (truncate toward zero) and overflow (wrap mod 2^32),
 * so results are bit-identical across JS engines, CPUs, and a future native port
 * (see docs/PROTOCOL.md §Determinism). Never feed floats into simulation state.
 *
 * Every operation is defined on its stated domain: an operand that is not an int32, a zero
 * divisor, a negative square root or a clamp with lo > hi is a SimFault, never a coerced value.
 */

import { SimFault, int32 } from './fault.ts';

export type Fixed = number;

export const FX_SHIFT = 16;
export const FX_ONE: Fixed = 1 << FX_SHIFT;
export const FX_HALF: Fixed = FX_ONE >> 1;

export function fxFromInt(n: number): Fixed {
  return (int32(n, 'fromInt') << FX_SHIFT) | 0;
}

/** Ratio constant, e.g. fxRatio(3, 2) === 1.5. Exact; prefer over float literals. A fault when fromInt(den) is 0. */
export function fxRatio(num: number, den: number): Fixed {
  return fxDiv(fxFromInt(num), fxFromInt(den));
}

/** Presentation only. The result must never flow back into simulation state. */
export function fxToFloat(a: Fixed): number {
  return a / FX_ONE;
}

/** floor(a / 2^16): rounds toward −∞. */
export function fxToInt(a: Fixed): number {
  return int32(a, 'toInt') >> FX_SHIFT;
}

export function fxAdd(a: Fixed, b: Fixed): Fixed {
  return (int32(a, 'add') + int32(b, 'add')) | 0;
}

export function fxSub(a: Fixed, b: Fixed): Fixed {
  return (int32(a, 'sub') - int32(b, 'sub')) | 0;
}

/** wrap32(−a); neg(INT_MIN) = INT_MIN. */
export function fxNeg(a: Fixed): Fixed {
  return -int32(a, 'neg') | 0;
}

/** trunc(a*b / 2^16), wrapped to int32. Split into 16-bit limbs so no intermediate exceeds 2^53. */
export function fxMul(a: Fixed, b: Fixed): Fixed {
  int32(a, 'mul');
  int32(b, 'mul');
  const negative = a < 0 !== b < 0;
  const ua = Math.abs(a);
  const ub = Math.abs(b);
  const ah = ua >>> 16;
  const al = ua & 0xffff;
  const bh = ub >>> 16;
  const bl = ub & 0xffff;
  const magnitude = ah * bh * 65536 + ah * bl + al * bh + ((al * bl) >>> 16);
  return negative ? -magnitude | 0 : magnitude | 0;
}

/**
 * trunc(a * 2^16 / b), wrapped to int32; b = 0 is a fault. The numerator is below 2^47, and for
 * such operands IEEE division cannot round across an integer boundary, so Math.trunc is exact.
 */
export function fxDiv(a: Fixed, b: Fixed): Fixed {
  int32(a, 'div');
  if (int32(b, 'div') === 0) throw new SimFault('div: division by zero');
  return Math.trunc((a * FX_ONE) / b) | 0;
}

/** floor(sqrt(a * 2^16)); a < 0 is a fault. Math.sqrt is correctly rounded per IEEE-754; the loops make the floor exact. */
export function fxSqrt(a: Fixed): Fixed {
  if (int32(a, 'sqrt') < 0) throw new SimFault(`sqrt: ${a} is negative`);
  if (a === 0) return 0;
  const n = a * FX_ONE;
  let r = Math.floor(Math.sqrt(n));
  while (r * r > n) r--;
  while ((r + 1) * (r + 1) <= n) r++;
  return r | 0;
}

/** a < 0 ? wrap32(−a) : a; abs(INT_MIN) = INT_MIN. */
export function fxAbs(a: Fixed): Fixed {
  return int32(a, 'abs') < 0 ? -a | 0 : a;
}

/** a < lo ? lo : a > hi ? hi : a; lo > hi is a fault. */
export function fxClamp(a: Fixed, lo: Fixed, hi: Fixed): Fixed {
  int32(a, 'clamp');
  if (int32(lo, 'clamp') > int32(hi, 'clamp')) throw new SimFault(`clamp: lo ${lo} > hi ${hi}`);
  return a < lo ? lo : a > hi ? hi : a;
}
