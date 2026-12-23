import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as fx from '../src/core/fixed.ts';
import { SimFault } from '../src/core/fault.ts';
import { rngInt, rngNext, rngSeed } from '../src/core/rng.ts';

/**
 * PROTOCOL §Determinism (CONTRACTS WP-T 9): every kernel is defined on its stated domain, and an
 * operand outside it is a sim fault. A TypeScript number that is not an int32 operand (or a u32
 * seed) is refused with the same fault and never coerced.
 */

const INT_MIN = -(2 ** 31);
const INT_MAX = 2 ** 31 - 1;
const NOT_INT32 = [1.5, -0.25, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 2 ** 31, INT_MIN - 1, 2 ** 53];

const isFault = (e: unknown): boolean => e instanceof SimFault;

describe('kernels (WP-T 9)', () => {
  test('every fixed-point op refuses a non-int32 operand with a sim fault', () => {
    const unary: [string, (a: number) => number][] = [
      ['neg', fx.fxNeg],
      ['abs', fx.fxAbs],
      ['fromInt', fx.fxFromInt],
      ['toInt', fx.fxToInt],
      ['sqrt', fx.fxSqrt],
    ];
    const binary: [string, (a: number, b: number) => number][] = [
      ['add', fx.fxAdd],
      ['sub', fx.fxSub],
      ['mul', fx.fxMul],
      ['div', fx.fxDiv],
      ['ratio', fx.fxRatio],
    ];
    for (const bad of NOT_INT32) {
      for (const [name, op] of unary) assert.throws(() => op(bad), isFault, `${name}(${bad})`);
      for (const [name, op] of binary) {
        assert.throws(() => op(bad, 1), isFault, `${name}(${bad}, 1)`);
        assert.throws(() => op(1, bad), isFault, `${name}(1, ${bad})`);
      }
      assert.throws(() => fx.fxClamp(bad, 0, 1), isFault, `clamp(${bad}, 0, 1)`);
      assert.throws(() => fx.fxClamp(0, bad, 1), isFault);
      assert.throws(() => fx.fxClamp(0, 0, bad), isFault);
    }
  });

  test('the domain faults: div by 0, ratio with fromInt(d) = 0, sqrt of a negative, clamp with lo > hi', () => {
    assert.throws(() => fx.fxDiv(5, 0), isFault);
    assert.throws(() => fx.fxRatio(1, 0), isFault);
    assert.throws(() => fx.fxRatio(1, 65536), isFault, 'fromInt(65536) wraps to 0');
    assert.throws(() => fx.fxSqrt(-1), isFault);
    assert.throws(() => fx.fxSqrt(INT_MIN), isFault);
    assert.equal(fx.fxSqrt(0), 0);
    assert.throws(() => fx.fxClamp(0, 2, 1), isFault);
    assert.equal(fx.fxClamp(5, 1, 1), 1);
  });

  test('neg wraps, and the edge rows hold', () => {
    assert.equal(fx.fxNeg(5), -5);
    assert.equal(fx.fxNeg(INT_MIN), INT_MIN);
    assert.equal(fx.fxNeg(INT_MAX), -INT_MAX);
    assert.equal(fx.fxAbs(INT_MIN), INT_MIN);
    assert.equal(fx.fxFromInt(32767), 32767 * 65536);
    assert.equal(fx.fxFromInt(32768), INT_MIN);
    assert.equal(fx.fxFromInt(-32768), INT_MIN);
    assert.equal(fx.fxFromInt(-32769), INT_MAX - 65535);
    assert.equal(fx.fxToInt(-1), -1);
    assert.equal(fx.fxMul(INT_MIN, INT_MIN), 0);
    assert.equal(fx.fxDiv(INT_MIN, -1), 0); // wrap32(2^47)
    assert.equal(fx.fxSqrt(INT_MAX), Math.floor(Math.sqrt(INT_MAX * 65536)));
  });

  test('rng: a seed must be a u32, and int(bound) needs 1 ≤ bound ≤ 2^32 − 1', () => {
    for (const bad of [-1, 2 ** 32, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => rngSeed(bad), isFault, `seed ${bad}`);
    assert.doesNotThrow(() => rngSeed(0xffffffff));
    const s = rngSeed(1);
    for (const bad of [0, 2 ** 32, -1, 1.5, Number.NaN]) assert.throws(() => rngInt(s, bad), isFault, `int(${bad})`);
    const before = [...s];
    assert.throws(() => rngInt(s, 0), isFault);
    assert.deepEqual([...s], before, 'a faulting int() drew from the generator');
    assert.ok(rngInt(s, 2 ** 32 - 1) < 2 ** 32 - 1);
    // A power-of-two bound has limit 2^32 exactly, so no draw is ever rejected.
    const a = rngSeed(7);
    const b = rngSeed(7);
    assert.equal(rngInt(a, 2 ** 31), rngNext(b) % 2 ** 31);
  });
});
