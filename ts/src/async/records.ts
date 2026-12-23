import { createHash } from 'node:crypto';
import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';

/**
 * The async log's records (PROTOCOL › Async log, format 1): the layouts, the exact decoders and the
 * digests. A record is one byte slice, a decoder takes one slice and refuses trailing bytes, and
 * every refusal is a coded AsyncWireError (AL.7; docs/m2/design/async-log.md §3). The snapshot
 * record (kind 2) is M2-WP25's, under async-log.md §4.3.
 */

export const ASYNC_FORMAT = 1;
export const KIND_GENESIS = 0;
export const KIND_ENTRY = 1;
export const KIND_SNAPSHOT = 2;

export const MAX_RULE_ID_BYTES = 64;
export const MAX_SEAT_COUNT = 64;
export const MAX_SEAT = 63;
export const MAX_PARAMS_BYTES = 1024;
export const MAX_COMMAND_BYTES = 4096;
/** The most state bytes a snapshot record carries: the server → client maximum (PROTOCOL §Sizes). */
export const MAX_SNAPSHOT_STATE_BYTES = 1 << 20;
export const GENESIS_MAX_BYTES = 1142;
export const ENTRY_MIN_BYTES = 73;
export const ENTRY_MAX_BYTES = 4170;
/** 2 + 32 + 4 + 32 + 32 + (2 + 4170) + (3 + 2^20). */
export const SNAPSHOT_MAX_BYTES = 1052853;
export const MAX_CHAIN_VERSION = 0xffffffff;

export const TAG_STATE = 'netcore.async.state';
export const TAG_GENESIS = 'netcore.async.genesis';
export const TAG_ENTRY = 'netcore.async.entry';

const SESSION_ID_BYTES = 16;
const DIGEST_BYTES = 32;

/** Rust's WireError variants (0x3C00..), plus version_out_of_range, which only a wider type can hold (AL.3). */
export type AsyncWireCode =
  | 'codec'
  | 'empty'
  | 'too_long'
  | 'unsupported_format'
  | 'unexpected_kind'
  | 'empty_rule_id'
  | 'seat_count_out_of_range'
  | 'version_zero'
  | 'seat_out_of_range'
  | 'unknown_origin'
  | 'version_out_of_range';

/** What a `codec` refusal was: netcore_base's CodecError decode failures, by the same names. */
export type AsyncCodecReason = 'truncated' | 'non_canonical_varint' | 'out_of_range' | 'over_maximum' | 'trailing_bytes';

export class AsyncWireError extends ProtocolError {
  override name = 'AsyncWireError';
  readonly code: AsyncWireCode;
  /** For `codec`. */
  readonly reason: AsyncCodecReason | undefined;

  constructor(code: AsyncWireCode, detail: string, reason?: AsyncCodecReason) {
    super(detail);
    this.code = code;
    this.reason = reason;
  }
}

export interface GenesisFields {
  sessionId: Uint8Array;
  ruleId: Uint8Array;
  seatCount: number;
  params: Uint8Array;
  initialState: Uint8Array;
}

/** 0: submitted by the seat's authenticated player. 1: the server's deadline default for that seat. */
export type EntryOrigin = 0 | 1;

export interface EntryFields {
  version: number;
  seat: number;
  origin: EntryOrigin;
  command: Uint8Array;
  state: Uint8Array;
}

export interface EntryRecord extends EntryFields {
  hash: Uint8Array;
  /** The whole record. */
  bytes: Uint8Array;
}

export interface SnapshotFields {
  genesisHash: Uint8Array;
  version: number;
  head: Uint8Array;
  /** The head entry and the head before it: present exactly when version > 0. */
  headEntry?: { prev: Uint8Array; bytes: Uint8Array };
  state: Uint8Array;
}

/** digest(tag, m) = SHA-256(u8 len(tag) ‖ tag ‖ m) (AL.4). */
export function asyncDigest(tag: string, ...parts: Uint8Array[]): Uint8Array {
  const h = createHash('sha256');
  h.update(Uint8Array.of(tag.length));
  h.update(tag, 'latin1');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export const stateDigest = (serialized: Uint8Array): Uint8Array => asyncDigest(TAG_STATE, serialized);
export const genesisHashOf = (record: Uint8Array): Uint8Array => asyncDigest(TAG_GENESIS, record);

/** entryHash(n): over the previous head and the record's bytes up to and excluding its hash. */
export const entryHashOf = (prev: Uint8Array, recordWithoutHash: Uint8Array): Uint8Array => asyncDigest(TAG_ENTRY, prev, recordWithoutHash);

/** Whether `e` links over the head hash `prev` (AL.4's chain rule). */
export function entryLinks(prev: Uint8Array, e: EntryRecord): boolean {
  return asyncBytesEqual(entryHashOf(prev, e.bytes.subarray(0, e.bytes.length - DIGEST_BYTES)), e.hash);
}

export function asyncBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function fixed(b: Uint8Array, n: number, field: string): void {
  if (b.length !== n) throw new AsyncWireError('codec', `${field} is ${b.length} bytes, not ${n}`, 'out_of_range');
}

function capped(b: Uint8Array, max: number, field: string): void {
  if (b.length > max) throw new AsyncWireError('codec', `${field} is ${b.length} bytes, over ${max}`, 'over_maximum');
}

/** Refuses a version that is not an integer in [min, 2^32 − 1] (AL.3): never truncated or coerced. */
export function checkVersion(v: number, min: 0 | 1): void {
  if (!Number.isInteger(v) || v < 0 || v > MAX_CHAIN_VERSION) throw new AsyncWireError('version_out_of_range', `version ${String(v)} is not an integer in [${min}, 2^32 - 1]`);
  if (v < min) throw new AsyncWireError('version_zero', 'an entry version of 0');
}

export function checkSeatCount(n: number): void {
  if (!Number.isInteger(n) || n < 1 || n > MAX_SEAT_COUNT) throw new AsyncWireError('seat_count_out_of_range', `seatCount ${String(n)} is not in 1..64`);
}

function checkSeat(n: number): void {
  if (!Number.isInteger(n) || n < 0 || n > MAX_SEAT) throw new AsyncWireError('seat_out_of_range', `seat ${String(n)} is not in 0..63`);
}

export function encodeGenesis(g: GenesisFields): Uint8Array {
  fixed(g.sessionId, SESSION_ID_BYTES, 'sessionId');
  if (g.ruleId.length === 0) throw new AsyncWireError('empty_rule_id', 'a ruleId of length 0');
  capped(g.ruleId, MAX_RULE_ID_BYTES, 'ruleId');
  checkSeatCount(g.seatCount);
  capped(g.params, MAX_PARAMS_BYTES, 'params');
  fixed(g.initialState, DIGEST_BYTES, 'initialState');
  return new ByteWriter(GENESIS_MAX_BYTES).u8(ASYNC_FORMAT).u8(KIND_GENESIS).bytes(g.sessionId).varBytes(g.ruleId).varU(g.seatCount).varBytes(g.params).bytes(g.initialState).finish();
}

/** The record, with its hash computed over the head hash `prev`. */
export function encodeEntry(prev: Uint8Array, e: EntryFields): Uint8Array {
  fixed(prev, DIGEST_BYTES, 'prev');
  checkVersion(e.version, 1);
  checkSeat(e.seat);
  if (e.origin !== 0 && e.origin !== 1) throw new AsyncWireError('unknown_origin', `origin ${String(e.origin)}`);
  capped(e.command, MAX_COMMAND_BYTES, 'command');
  fixed(e.state, DIGEST_BYTES, 'state');
  const w = new ByteWriter(ENTRY_MAX_BYTES).u8(ASYNC_FORMAT).u8(KIND_ENTRY).u32(e.version).varU(e.seat).u8(e.origin).varBytes(e.command).bytes(e.state);
  const body = w.finish();
  return w.bytes(entryHashOf(prev, body)).finish();
}

export function encodeSnapshot(s: SnapshotFields): Uint8Array {
  fixed(s.genesisHash, DIGEST_BYTES, 'genesisHash');
  checkVersion(s.version, 0);
  fixed(s.head, DIGEST_BYTES, 'head');
  capped(s.state, MAX_SNAPSHOT_STATE_BYTES, 'state');
  const w = new ByteWriter(s.state.length + 4400).u8(ASYNC_FORMAT).u8(KIND_SNAPSHOT).bytes(s.genesisHash).u32(s.version).bytes(s.head);
  if (s.version === 0) {
    if (s.headEntry !== undefined) throw new AsyncWireError('codec', 'a snapshot at version 0 has no head entry', 'out_of_range');
  } else {
    if (s.headEntry === undefined) throw new AsyncWireError('codec', `a snapshot at version ${s.version} needs its head entry`, 'out_of_range');
    fixed(s.headEntry.prev, DIGEST_BYTES, 'prev');
    capped(s.headEntry.bytes, ENTRY_MAX_BYTES, 'headEntry');
    w.bytes(s.headEntry.prev).varBytes(s.headEntry.bytes);
  }
  return w.varBytes(s.state).finish();
}

function codec(reason: AsyncCodecReason, detail: string): AsyncWireError {
  return new AsyncWireError('codec', detail, reason);
}

function need(r: ByteReader, n: number): void {
  if (r.remaining < n) throw codec('truncated', `need ${n} bytes, have ${r.remaining}`);
}

function readU8(r: ByteReader): number {
  need(r, 1);
  return r.u8();
}

function readU32(r: ByteReader): number {
  need(r, 4);
  return r.u32();
}

function readBytes(r: ByteReader, n: number): Uint8Array {
  need(r, n);
  return r.bytes(n).slice();
}

/** A canonical varU, each refusal typed as netcore_base's CodecError reports it, judged per byte. */
function readVarU(r: ByteReader): number {
  let value = 0;
  let scale = 1;
  for (let i = 0; i < 4; i++) {
    const b = readU8(r);
    value += (b & 0x7f) * scale;
    if ((b & 0x80) === 0) {
      if (b === 0 && i > 0) throw codec('non_canonical_varint', 'an over-long varU');
      return value;
    }
    scale *= 128;
  }
  const b = readU8(r);
  if ((b & 0x80) !== 0) throw codec('non_canonical_varint', 'a varU of more than 5 bytes');
  if (b > 0x0f) throw codec('out_of_range', 'a varU of 2^32 or more');
  if (b === 0) throw codec('non_canonical_varint', 'an over-long varU');
  return value + b * scale;
}

/** The maximum is judged before the body is looked for (AL.7). */
function readVarBytes(r: ByteReader, max: number): Uint8Array {
  const len = readVarU(r);
  if (len > max) throw codec('over_maximum', `a length of ${len}, over ${max}`);
  return readBytes(r, len);
}

/** AL.7 steps 1 to 4, then the fields through `read`, then step 6. */
function decodeExact<T>(bytes: Uint8Array, max: number, kind: number, read: (r: ByteReader) => T): T {
  if (bytes.length === 0) throw new AsyncWireError('empty', 'an empty slice');
  if (bytes.length > max) throw new AsyncWireError('too_long', `${bytes.length} bytes, over ${max}`);
  const format = bytes[0]!;
  if (format !== ASYNC_FORMAT) throw new AsyncWireError('unsupported_format', `format ${format}`);
  const r = new ByteReader(bytes);
  readU8(r);
  const k = readU8(r);
  if (k !== kind) throw new AsyncWireError('unexpected_kind', `kind ${k}`);
  const out = read(r);
  if (r.remaining !== 0) throw codec('trailing_bytes', `${r.remaining} trailing bytes`);
  return out;
}

export function decodeGenesis(bytes: Uint8Array): GenesisFields {
  return decodeExact(bytes, GENESIS_MAX_BYTES, KIND_GENESIS, (r) => {
    const sessionId = readBytes(r, SESSION_ID_BYTES);
    const ruleId = readVarBytes(r, MAX_RULE_ID_BYTES);
    if (ruleId.length === 0) throw new AsyncWireError('empty_rule_id', 'a ruleId of length 0');
    const seatCount = readVarU(r);
    checkSeatCount(seatCount);
    const params = readVarBytes(r, MAX_PARAMS_BYTES);
    const initialState = readBytes(r, DIGEST_BYTES);
    return { sessionId, ruleId, seatCount, params, initialState };
  });
}

export function decodeEntry(bytes: Uint8Array): EntryRecord {
  return decodeExact(bytes, ENTRY_MAX_BYTES, KIND_ENTRY, (r) => {
    const version = readU32(r);
    if (version === 0) throw new AsyncWireError('version_zero', 'an entry version of 0');
    const seat = readVarU(r);
    checkSeat(seat);
    const origin = readU8(r);
    if (origin !== 0 && origin !== 1) throw new AsyncWireError('unknown_origin', `origin ${origin}`);
    const command = readVarBytes(r, MAX_COMMAND_BYTES);
    const state = readBytes(r, DIGEST_BYTES);
    const hash = readBytes(r, DIGEST_BYTES);
    return { version, seat, origin, command, state, hash, bytes: bytes.slice() };
  });
}

export function decodeSnapshot(bytes: Uint8Array): SnapshotFields {
  return decodeExact(bytes, SNAPSHOT_MAX_BYTES, KIND_SNAPSHOT, (r) => {
    const genesisHash = readBytes(r, DIGEST_BYTES);
    const version = readU32(r);
    const head = readBytes(r, DIGEST_BYTES);
    const headEntry = version === 0 ? undefined : { prev: readBytes(r, DIGEST_BYTES), bytes: readVarBytes(r, ENTRY_MAX_BYTES) };
    const state = readVarBytes(r, MAX_SNAPSHOT_STATE_BYTES);
    return { genesisHash, version, head, ...(headEntry === undefined ? {} : { headEntry }), state };
  });
}
