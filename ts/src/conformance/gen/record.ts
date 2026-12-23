/**
 * The C8 JSON form of a vector record (CONTRACTS C8 › JSON form of a record, › Encoding): bytes as
 * lowercase hex, u64 values as decimal strings, every other integer as a JSON number, enums by their
 * lower-case names, and an absent field left out. Records are written one per line, keys in the
 * order the generator builds them, so the output is a pure function of the generator's inputs.
 */

/** A JSON value as C8 writes it. `undefined` members are left out (C8: an absent field is not written). */
export type Json = string | number | boolean | null | readonly Json[] | JsonObject;
export type JsonObject = { readonly [k: string]: Json | undefined };

/** One record: `case` unique within its file, `in`, `out` (an object, "reject" or "fault"). */
export interface VectorRecord {
  case: string;
  in: JsonObject;
  out: JsonObject | 'reject' | 'fault';
  /** C8: a row whose operand no Rust type can hold. */
  ts_only?: true;
  /** Free text, never compared. */
  note?: string;
}

/** A refused or failed generator step: the generator never writes a record it could not build. */
export class GeneratorError extends Error {
  override name = 'GeneratorError';
  readonly code: GeneratorErrorCode;

  constructor(code: GeneratorErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type GeneratorErrorCode =
  | 'duplicate_case' // two records in one file share a case name
  | 'unexpected_verdict' // a record built to accept rejected, or the reverse
  | 'anchor_mismatch' // a published anchor value did not match the reference's output
  | 'bad_value' // a value outside the C8 encoding's domain reached the writer
  | 'drift' // vectors:check found a difference
  | 'coverage' // vectors:coverage found an in-scope branch that is neither covered nor allowlisted
  | 'usage'; // a CLI misuse

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Lowercase hex (C8 bytes). */
export function hex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += HEX[b[i]!]!;
  return s;
}

/** Parses lowercase hex; any other text is a GeneratorError. */
export function unhex(s: string): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) throw new GeneratorError('bad_value', `not lowercase hex: ${s.slice(0, 32)}`);
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** A u64 as C8 writes it: a decimal string. Accepts an integer Number (exact by construction) or a bigint in [0, 2^64). */
export function u64(v: number | bigint): string {
  const b = typeof v === 'bigint' ? v : Number.isInteger(v) ? BigInt(v) : -1n;
  if (b < 0n || b >= 2n ** 64n) throw new GeneratorError('bad_value', `${String(v)} is not a u64`);
  return b.toString(10);
}

/** Bytes from a list of byte values. */
export function bytes(...v: number[]): Uint8Array {
  return Uint8Array.from(v);
}

/** n bytes, byte i being f(i) & 0xff. */
export function fill(n: number, f: (i: number) => number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = f(i) & 0xff;
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** Serializes one record as a JSON line (no trailing newline). */
export function recordLine(r: VectorRecord): string {
  return JSON.stringify(r, (_k, v: unknown) => {
    if (typeof v === 'number' && !Number.isFinite(v)) throw new GeneratorError('bad_value', `non-finite number in record ${r.case}`);
    if (typeof v === 'bigint') throw new GeneratorError('bad_value', `a bigint reached the writer in record ${r.case}; u64 values go through u64()`);
    if (v instanceof Uint8Array) throw new GeneratorError('bad_value', `raw bytes reached the writer in record ${r.case}; bytes go through hex()`);
    return v;
  });
}

/**
 * Case names the generator skips, for the coverage gate's negative control only (vectors:coverage
 * --omit-case): a skipped case runs no reference code. The CLI refuses to write such a run into the
 * committed directory.
 */
export const OMITTED_CASES = new Set<string>();

/** The omitted names some helper asked about, so an omission that matched nothing is refused. */
export const OMISSIONS_SEEN = new Set<string>();

/**
 * Whether the case is skipped. Every helper that runs the reference itself asks before running it
 * (the codec, wire, reliable, replay and trace categories); the kernel rows are computed by their
 * callers and cannot be omitted.
 */
export function omitted(name: string): boolean {
  if (!OMITTED_CASES.has(name)) return false;
  OMISSIONS_SEEN.add(name);
  return true;
}

/** Collects one category's records, refusing a repeated case name (C8: unique within the file). */
export class RecordSet {
  readonly records: VectorRecord[] = [];
  private readonly names = new Set<string>();

  add(r: VectorRecord): void {
    if (this.names.has(r.case)) throw new GeneratorError('duplicate_case', `case ${r.case} appears twice`);
    this.names.add(r.case);
    this.records.push(r);
  }

  /** The file's bytes: one JSON line per record, each ending in LF. */
  text(): string {
    return this.records.map((r) => `${recordLine(r)}\n`).join('');
  }
}

/** Calls f and returns its value, or the reject verdict when it throws one of the given classes. */
export function verdict<T>(f: () => T, ...rejects: (abstract new (...args: never[]) => Error)[]): { ok: true; value: T } | { ok: false; error: Error } {
  try {
    return { ok: true, value: f() };
  } catch (e) {
    if (rejects.some((c) => e instanceof c)) return { ok: false, error: e as Error };
    throw e;
  }
}
