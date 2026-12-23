import { createHash } from 'node:crypto';
import { availableParallelism } from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SimFault } from '../../core/fault.ts';
import { fxClamp } from '../../core/fixed.ts';
import { rngNext, rngSeed } from '../../core/rng.ts';
import { BINARY, S, UNARY, type BinaryOp, type UnaryOp } from './categories/kernels.ts';
import { GeneratorError, RecordSet } from './record.ts';

/**
 * The kernel digests (CONTRACTS C8 › Digests, category `fx_digest`), from the reference's kernels.
 * Unary ops: SHA-256 over 5-byte records for x = 0..2^32 − 1 in order, each x read as i32; a record
 * is 0x00 ‖ i32le result, or 0x01 ‖ 00000000 for a fault. Binary ops: the same records over every
 * tuple of S (first operand slowest), then 2^24 tuples, each op from a fresh seed(0x4d500001)
 * generator, each operand one next() read as i32. Each digest runs in its own child process.
 *
 * sqrt's negative half: a thrown SimFault costs about a microsecond, so calling the kernel on all
 * 2^31 negative inputs takes the better part of an hour. The digest therefore records the fault for
 * a < 0 (PROTOCOL's domain) and calls the kernel on a stride sample of the negatives (every 4096th,
 * and both ends), refusing to finish if any sampled call returns a value. `--verify-sqrt-faults`
 * calls it on every negative input instead, split across child processes.
 */

export const DIGEST_SEED = 0x4d500001;
export const SAMPLED_TUPLES = 2 ** 24;
const CHUNK_RECORDS = 1 << 20;
/** The sqrt fault sample: every negative x whose low 12 bits are zero, plus −1 and INT_MIN. */
const SQRT_SAMPLE_MASK = 0xfff;

export type DigestSpec = { op: UnaryOp; domain: 'exhaustive' } | { op: BinaryOp | 'clamp'; domain: 'sampled' };

/** C8's nine digests, in record order. */
export const DIGESTS: readonly DigestSpec[] = [
  { op: 'neg', domain: 'exhaustive' },
  { op: 'abs', domain: 'exhaustive' },
  { op: 'from_int', domain: 'exhaustive' },
  { op: 'to_int', domain: 'exhaustive' },
  { op: 'sqrt', domain: 'exhaustive' },
  { op: 'mul', domain: 'sampled' },
  { op: 'div', domain: 'sampled' },
  { op: 'ratio', domain: 'sampled' },
  { op: 'clamp', domain: 'sampled' },
];

class RecordHasher {
  private readonly hash = createHash('sha256');
  private readonly buf = new Uint8Array(CHUNK_RECORDS * 5);
  private readonly view = new DataView(this.buf.buffer);
  private at = 0;

  value(r: number): void {
    this.buf[this.at] = 0;
    this.view.setInt32(this.at + 1, r, true);
    this.advance();
  }

  fault(): void {
    this.buf[this.at] = 1;
    this.view.setInt32(this.at + 1, 0, true);
    this.advance();
  }

  private advance(): void {
    this.at += 5;
    if (this.at === this.buf.length) {
      this.hash.update(this.buf);
      this.at = 0;
    }
  }

  digest(): string {
    this.hash.update(this.buf.subarray(0, this.at));
    return this.hash.digest('hex');
  }
}

/** One unary digest over every i32. */
export function unaryDigest(op: UnaryOp): string {
  const f = UNARY[op];
  const h = new RecordHasher();
  const sqrt = op === 'sqrt';
  const one = (a: number): void => {
    if (sqrt && a < 0 && (a & SQRT_SAMPLE_MASK) !== 0 && a !== -1) {
      h.fault();
      return;
    }
    let r: number;
    try {
      r = f(a);
    } catch (e) {
      if (!(e instanceof SimFault)) throw e;
      h.fault();
      return;
    }
    if (sqrt && a < 0) throw new GeneratorError('unexpected_verdict', `sqrt(${a}) returned ${r}, not a fault`);
    h.value(r);
  };
  // x = 0..2^32 − 1 read as i32: 0..INT_MAX, then INT_MIN..−1 (two int32 loops, in x order).
  for (let a = 0; a <= 0x7fffffff; a++) one(a);
  for (let a = -0x80000000; a < 0; a++) one(a);
  return h.digest();
}

/** One sampled digest: every tuple of S, then 2^24 tuples drawn from seed(0x4d500001). */
export function sampledDigest(op: BinaryOp | 'clamp'): string {
  const h = new RecordHasher();
  const record = (f: () => number): void => {
    let r: number;
    try {
      r = f();
    } catch (e) {
      if (!(e instanceof SimFault)) throw e;
      h.fault();
      return;
    }
    h.value(r);
  };
  if (op === 'clamp') {
    for (const a of S) for (const b of S) for (const c of S) record(() => fxClamp(a, b, c));
    const s = rngSeed(DIGEST_SEED);
    for (let i = 0; i < SAMPLED_TUPLES; i++) {
      const a = rngNext(s) | 0;
      const b = rngNext(s) | 0;
      const c = rngNext(s) | 0;
      record(() => fxClamp(a, b, c));
    }
  } else {
    const f = BINARY[op];
    for (const a of S) for (const b of S) record(() => f(a, b));
    const s = rngSeed(DIGEST_SEED);
    for (let i = 0; i < SAMPLED_TUPLES; i++) {
      const a = rngNext(s) | 0;
      const b = rngNext(s) | 0;
      record(() => f(a, b));
    }
  }
  return h.digest();
}

/** Calls sqrt on every x in [lo, hi) (as i32, all negative) and returns how many did not fault. */
export function sqrtNonFaults(lo: number, hi: number): number {
  let n = 0;
  for (let x = lo; x < hi; x++) {
    try {
      UNARY.sqrt(x - 2 ** 32);
      n++;
    } catch (e) {
      if (!(e instanceof SimFault)) throw e;
    }
  }
  return n;
}

export type WorkerTask = { kind: 'digest'; spec: DigestSpec } | { kind: 'sqrt-faults'; lo: number; hi: number };

/**
 * Runs one task in a child process (digest-worker.ts), never a worker thread: under
 * NODE_V8_COVERAGE (the coverage gate) V8 counts blocks in every thread of the process, which
 * slows a 2^32-iteration loop about twentyfold, so the child runs without it. The coverage gate
 * reads the main thread alone (coverage.ts), and the kernels the digests run are covered there
 * by the fx rows.
 */
function runWorker<T>(task: WorkerTask): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    // Node re-adds NODE_V8_COVERAGE to a child's environment when it is absent; an empty value
    // turns coverage off.
    const env = { ...process.env, NODE_V8_COVERAGE: '' };
    const script = fileURLToPath(new URL('./digest-worker.ts', import.meta.url));
    const child = spawn(process.execPath, [script, JSON.stringify(task)], { env, stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d: string) => {
      out += d;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      let result: { ok: true; value: T } | { ok: false; message: string } | undefined;
      try {
        result = JSON.parse(out) as typeof result;
      } catch {
        result = undefined;
      }
      if (code === 0 && result?.ok === true) resolve(result.value);
      else reject(new GeneratorError('unexpected_verdict', `digest task ${JSON.stringify(task)} exited ${String(code)}: ${result?.ok === false ? result.message : 'no result'}`));
    });
  });
}

/** Runs tasks on at most `limit` child processes at once, keeping the results in task order. */
async function pool<T>(tasks: readonly WorkerTask[], limit: number): Promise<T[]> {
  const out = new Array<T>(tasks.length);
  let next = 0;
  const lane = async (): Promise<void> => {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await runWorker<T>(tasks[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, tasks.length)) }, lane));
  return out;
}

export interface DigestOptions {
  /** Child processes at once; availableParallelism − 1 unless given. */
  threads?: number;
  /** Call sqrt on every negative input (about 2^31 thrown faults), split across the threads. */
  verifySqrtFaults?: boolean;
}

export async function fxDigestRecords(o: DigestOptions = {}): Promise<RecordSet> {
  const threads = o.threads ?? Math.max(1, availableParallelism() - 1);
  const digests = await pool<string>(
    DIGESTS.map((spec) => ({ kind: 'digest', spec })),
    threads,
  );
  if (o.verifySqrtFaults === true) {
    const parts = 64;
    const span = 2 ** 31 / parts;
    const tasks: WorkerTask[] = Array.from({ length: parts }, (_, i) => ({ kind: 'sqrt-faults', lo: 2 ** 31 + i * span, hi: 2 ** 31 + (i + 1) * span }));
    const counts = await pool<number>(tasks, threads);
    const bad = counts.reduce((a, b) => a + b, 0);
    if (bad !== 0) throw new GeneratorError('unexpected_verdict', `sqrt returned a value for ${bad} negative inputs`);
  }
  const set = new RecordSet();
  DIGESTS.forEach((spec, i) => set.add({ case: `fx_digest-${spec.op}`, in: { op: spec.op, domain: spec.domain }, out: { sha256: digests[i]! } }));
  return set;
}
