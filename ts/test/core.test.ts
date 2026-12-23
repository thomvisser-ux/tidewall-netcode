import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter, EncodeError, ProtocolError } from '../src/core/bytes.ts';
import { FX_ONE, fxDiv, fxFromInt, fxMul, fxSqrt } from '../src/core/fixed.ts';
import { SimFault } from '../src/core/fault.ts';
import { fnv1a32 } from '../src/core/hash.ts';
import { TickBuffer } from '../src/core/ring.ts';
import { rngInt, rngNext, rngSeed } from '../src/core/rng.ts';
import { decodeRow, decodeRun, encodeRow, encodeRun } from '../src/core/runs.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput } from '../examples/arena-lockstep.ts';

const rng = rngSeed(12345);
const randI32 = (): number => rngNext(rng) | 0;

/** Throws anything other than ProtocolError → test failure. */
function onlyProtocolErrors(fn: () => void): void {
  try {
    fn();
  } catch (e) {
    if (!(e instanceof ProtocolError)) throw e;
  }
}

describe('fixed point', () => {
  test('mul and div match exact 64-bit reference (truncate toward zero, wrap int32)', () => {
    const specials = [0, 1, -1, FX_ONE, -FX_ONE, 0x7fffffff, -0x80000000, 0x10000, 0xffff, -0xffff];
    const values = [...specials, ...Array.from({ length: 4000 }, randI32)];
    for (let i = 0; i < values.length; i++) {
      const a = values[i]!;
      const b = values[(i * 7 + 3) % values.length]!;
      const mulRef = Number(BigInt.asIntN(32, (BigInt(a) * BigInt(b)) / 65536n));
      assert.equal(fxMul(a, b), mulRef, `mul ${a} ${b}`);
      if (b !== 0) {
        const divRef = Number(BigInt.asIntN(32, (BigInt(a) * 65536n) / BigInt(b)));
        assert.equal(fxDiv(a, b), divRef, `div ${a} ${b}`);
      }
    }
  });

  test('sqrt is the exact floor', () => {
    for (let i = 0; i < 2000; i++) {
      const a = (rngNext(rng) >>> 1) | 0;
      const ref = sqrtBig(BigInt(a) * 65536n);
      assert.equal(fxSqrt(a), Number(ref));
    }
    assert.equal(fxSqrt(fxFromInt(4)), fxFromInt(2));
  });
});

function sqrtBig(n: bigint): bigint {
  if (n < 2n) return n;
  let x = n;
  let y = (x + 1n) / 2n;
  while (y < x) {
    x = y;
    y = (x + n / x) / 2n;
  }
  return x;
}

describe('rng', () => {
  test('same seed, same sequence; state is a plain serializable tuple', () => {
    const a = rngSeed(99);
    const b = rngSeed(99);
    for (let i = 0; i < 1000; i++) assert.equal(rngNext(a), rngNext(b));
    const copy = [...a] as typeof a;
    assert.equal(rngNext(copy), rngNext(a));
  });

  test('RngState is four u32 words: after rngSeed and after every rngNext (review C3)', () => {
    const isU32 = (v: number): boolean => Number.isInteger(v) && v >= 0 && v <= 0xffffffff;
    for (const seed of [0, 1, 99, 0x4d500001, 0xffffffff]) {
      const s = rngSeed(seed);
      assert.ok(s.every(isU32), `seed ${seed}: ${s}`);
      for (let i = 0; i < 2000; i++) {
        rngNext(s);
        assert.ok(s.every(isU32), `seed ${seed}, draw ${i}: ${s}`);
      }
    }
  });

  test('the arena state round-trips through plain u32 rng words (review C3)', () => {
    const s = arenaSim.create(7, 3);
    for (let t = 0; t < 200; t++) arenaSim.step(s, [botInput(0, t), botInput(1, t), botInput(2, t)], t);
    const w = new ByteWriter();
    arenaSim.serialize(s, w);
    const bytes = w.finish();
    const back = arenaSim.deserialize(new ByteReader(bytes));
    assert.deepEqual(back.rng, s.rng, 'the deserialized rng words equal the live ones');
    const again = new ByteWriter();
    arenaSim.serialize(back, again);
    assert.deepEqual(again.finish(), bytes);
  });

  test('an arena pickup at score 2^32 − 1 is a SimFault, never an unserializable state (M2-WP1)', () => {
    // The score is serialized as a varU, at most 2^32 − 1: a step that took it past that left
    // a state whose serialize, and so whose hash, threw an EncodeError instead.
    const s = arenaSim.create(1, 1);
    const p = s.players[0]!;
    p.x = s.coinX;
    p.y = s.coinY;
    p.score = 0xffffffff;
    assert.throws(() => arenaSim.step(s, [arenaSim.neutralInput], 0), SimFault);
    const ok = arenaSim.create(1, 1);
    const q = ok.players[0]!;
    q.x = ok.coinX;
    q.y = ok.coinY;
    q.score = 0xfffffffe;
    arenaSim.step(ok, [arenaSim.neutralInput], 0);
    assert.equal(q.score, 0xffffffff);
    arenaSim.serialize(ok, new ByteWriter());
  });

  test('rngInt stays in range and covers it', () => {
    const s = rngSeed(1);
    const seen = new Set<number>();
    for (let i = 0; i < 5000; i++) {
      const v = rngInt(s, 7);
      assert.ok(v >= 0 && v < 7);
      seen.add(v);
    }
    assert.equal(seen.size, 7);
  });
});

describe('bytes', () => {
  test('varU / varI round-trip at boundaries', () => {
    const us = [0, 1, 127, 128, 16383, 16384, 0xfffffff, 0x10000000, 0xffffffff];
    const is = [0, 1, -1, 63, -64, 64, -65, 0x7fffffff, -0x80000000];
    const w = new ByteWriter(1);
    for (const v of us) w.varU(v);
    for (const v of is) w.varI(v);
    const r = new ByteReader(w.finish());
    for (const v of us) assert.equal(r.varU(), v);
    for (const v of is) assert.equal(r.varI(), v);
    r.expectEnd();
  });

  test('rejects truncated, overlong, and oversized input', () => {
    assert.throws(() => new ByteReader(new Uint8Array([0x80])).varU(), ProtocolError);
    assert.throws(() => new ByteReader(new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x7f])).varU(), ProtocolError);
    assert.throws(() => new ByteReader(new Uint8Array([0x80, 0x00])).varU(), ProtocolError);
    assert.throws(() => new ByteReader(new ByteWriter().varU(5000).finish()).varBytes(100), ProtocolError);
    assert.throws(() => new ByteReader(new Uint8Array([1, 2])).u32(), ProtocolError);
  });

  test('fuzzed input only ever raises ProtocolError', () => {
    const s = rngSeed(7);
    for (let i = 0; i < 3000; i++) {
      const data = new Uint8Array(rngInt(s, 40)).map(() => rngNext(s) & 0xff);
      onlyProtocolErrors(() => decodeRun(arenaInputCodec, new ByteReader(data), rngInt(s, 33)));
      onlyProtocolErrors(() => decodeRow(arenaInputCodec, new ByteReader(data), 1 + rngInt(s, 32), undefined));
    }
  });
});

/**
 * REVIEW-WP7-R4: a ByteWriter refuses a value outside its writer's range with EncodeError
 * ('out_of_range') and writes nothing, where it used to mask (v & 0xff, v >>> 0, v | 0).
 */
describe('ByteWriter refuses out-of-range values (REVIEW-WP7-R4)', () => {
  type IntWriter = 'u8' | 'u16' | 'u32' | 'i32' | 'varU' | 'varI';
  const RANGES: Record<IntWriter, [number, number]> = {
    u8: [0, 0xff],
    u16: [0, 0xffff],
    u32: [0, 0xffffffff],
    i32: [-0x80000000, 0x7fffffff],
    varU: [0, 0xffffffff],
    varI: [-0x80000000, 0x7fffffff],
  };
  const WRITERS = Object.keys(RANGES) as IntWriter[];

  /** Writes v after a one-byte prefix; asserts EncodeError 'out_of_range' and that nothing was written. */
  function refuses(kind: IntWriter, v: number): void {
    const w = new ByteWriter(1).u8(0xaa);
    assert.throws(
      () => w[kind](v),
      (e: unknown) => e instanceof EncodeError && e instanceof RangeError && e.code === 'out_of_range',
      `${kind}(${v}) must throw EncodeError out_of_range`,
    );
    assert.equal(w.length, 1, `${kind}(${v}) wrote bytes before refusing`);
    assert.deepEqual(w.finish(), new Uint8Array([0xaa]), `${kind}(${v}) changed the buffer`);
  }

  /** The bytes a DataView (or the LEB128 rule) writes for an in-range v: the pre-change output. */
  function reference(kind: IntWriter, v: number): Uint8Array {
    const fixed = (n: number, set: (d: DataView) => void): Uint8Array => {
      const out = new Uint8Array(n);
      set(new DataView(out.buffer));
      return out;
    };
    switch (kind) {
      case 'u8':
        return new Uint8Array([v]);
      case 'u16':
        return fixed(2, (d) => d.setUint16(0, v, true));
      case 'u32':
        return fixed(4, (d) => d.setUint32(0, v, true));
      case 'i32':
        return fixed(4, (d) => d.setInt32(0, v, true));
      case 'varU':
      case 'varI': {
        let n = kind === 'varU' ? v : ((v << 1) ^ (v >> 31)) >>> 0;
        const out: number[] = [];
        while (n >= 0x80) {
          out.push((n % 0x80) | 0x80);
          n = Math.floor(n / 0x80);
        }
        out.push(n);
        return new Uint8Array(out);
      }
    }
  }

  test('each writer accepts its max and min, and refuses max + 1, min − 1, −1, a fraction and NaN', () => {
    for (const kind of WRITERS) {
      const [min, max] = RANGES[kind];
      for (const v of [min, max]) assert.deepEqual(new ByteWriter(1)[kind](v).finish(), reference(kind, v), `${kind}(${v})`);
      for (const v of [max + 1, min - 1, 0.5, max - 0.5, NaN, Infinity, -Infinity]) refuses(kind, v);
      if (min === 0) refuses(kind, -1);
    }
  });

  test('seeded property: in range writes the reference bytes; out of range throws only EncodeError and writes nothing', () => {
    const s = rngSeed(0x5eed);
    for (let i = 0; i < 20000; i++) {
      const kind = WRITERS[rngInt(s, WRITERS.length)]!;
      const [min, max] = RANGES[kind];
      const span = max - min + 1;
      const pick = rngInt(s, 6);
      const v =
        pick === 0 ? min + (rngNext(s) % span) // in range
        : pick === 1 ? max + 1 + rngInt(s, 0x10000) // just above
        : pick === 2 ? min - 1 - rngInt(s, 0x10000) // just below
        : pick === 3 ? min + (rngNext(s) % span) + 0.25 // a fraction
        : pick === 4 ? (rngNext(s) - 0x80000000) * 0x100000 // large magnitude
        : [NaN, Infinity, -Infinity, -0, 2 ** 53, -(2 ** 53)][rngInt(s, 6)]!;
      const inRange = Number.isInteger(v) && v >= min && v <= max;
      if (inRange) assert.deepEqual(new ByteWriter(1)[kind](v).finish(), reference(kind, Object.is(v, -0) ? 0 : v), `${kind}(${v})`);
      else refuses(kind, v);
    }
  });

  test('bool refuses a non-boolean; truncate and the capacity refuse a bad length', () => {
    const w = new ByteWriter(1).u8(1);
    assert.throws(() => w.bool(1 as unknown as boolean), (e: unknown) => e instanceof EncodeError && e.code === 'out_of_range');
    assert.equal(w.length, 1);
    assert.deepEqual(new ByteWriter(1).bool(true).bool(false).finish(), new Uint8Array([1, 0]));
    for (const n of [-1, 2, 0.5, NaN]) {
      assert.throws(() => w.truncate(n), (e: unknown) => e instanceof EncodeError && e.code === 'bad_truncate', `truncate(${n})`);
      assert.equal(w.length, 1);
    }
    for (const n of [0, -1, 1.5, NaN, Infinity]) {
      assert.throws(() => new ByteWriter(n), (e: unknown) => e instanceof EncodeError && e.code === 'bad_capacity', `capacity ${n}`);
    }
    assert.deepEqual(new ByteWriter(1).u32(0xffffffff).u8(7).finish(), new Uint8Array([0xff, 0xff, 0xff, 0xff, 7]));
  });
});

describe('change-mask runs', () => {
  test('round-trip and compress repeated inputs', () => {
    const idle: ArenaInput = { dx: 0, dy: 0, boost: false };
    const move: ArenaInput = { dx: 1, dy: -1, boost: true };
    const items = [idle, idle, idle, move, move, move, move, idle];
    const w = new ByteWriter();
    encodeRun(arenaInputCodec, w, items);
    const bytes = w.finish();
    assert.ok(bytes.length <= 5, `encoded ${bytes.length} bytes`);
    assert.deepEqual(decodeRun(arenaInputCodec, new ByteReader(bytes), items.length), items);

    const rw = new ByteWriter();
    encodeRow(arenaInputCodec, rw, [move, idle], [move, move]);
    assert.deepEqual(decodeRow(arenaInputCodec, new ByteReader(rw.finish()), 2, [move, move]), [move, idle]);
  });
});

describe('TickBuffer and hash', () => {
  test('overwritten entries read back as undefined', () => {
    const b = new TickBuffer<number>(8);
    for (let t = 0; t < 20; t++) b.set(t, t * 10);
    assert.equal(b.get(19), 190);
    assert.equal(b.get(12), 120);
    assert.equal(b.get(11), undefined);
    assert.equal(b.get(-1), undefined);
  });

  test('fnv1a32 known vector', () => {
    assert.equal(fnv1a32(new TextEncoder().encode('a')), 0xe40c292c);
  });
});
