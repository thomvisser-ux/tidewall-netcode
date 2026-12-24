import { ByteReader, ByteWriter, ProtocolError } from '../../ts/src/core/bytes.ts';
import { decodeRow, encodeRow } from '../../ts/src/core/runs.ts';
import { hashState } from '../../ts/src/lockstep/server.ts';
import { isSeatCount, tideSim, type TideInput, type TideState } from './sim.ts';

/**
 * A match for those who only look on: one state, then everybody's inputs, tick by tick. The rules make
 * the rest. A replay file holds this feed and a watcher's connection carries it.
 */

export type FeedErrorCode = 'malformed' | 'other_rules' | 'gap' | 'diverged' | 'too_long';

export class FeedError extends Error {
  override name = 'FeedError';
  readonly code: FeedErrorCode;

  constructor(code: FeedErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type FeedMessage =
  | { kind: 'state'; tick: number; state: TideState }
  /** `hash` is of the state after the last row, where the sender still had it. */
  | { kind: 'rows'; first: number; rows: TideInput[][]; hash: number | null };

const [STATE, ROWS] = [1, 2];
const MAX_ROWS = 64;
/** Ticks are counted for as long as a host runs; this is over six years. */
const MAX_TICK = 2 ** 32;

export function encodeState(s: TideState, tick: number): Uint8Array {
  const w = new ByteWriter(4096).u8(STATE).varU(tick + 1);
  tideSim.serialize(s, w);
  return w.finish();
}

export function encodeRows(first: number, rows: readonly (readonly TideInput[])[], hash: number | null): Uint8Array {
  const w = new ByteWriter(256).u8(ROWS).varU(first).u8(rows.length).u8(rows[0]!.length);
  rows.forEach((row, i) => encodeRow(tideSim.input, w, row, rows[i - 1]));
  w.bool(hash !== null);
  if (hash !== null) w.u32(hash);
  return w.finish();
}

/** Throws FeedError, and nothing else, for bytes that are not a feed message. */
export function decodeFeed(bytes: Uint8Array): FeedMessage {
  try {
    const r = new ByteReader(bytes);
    const kind = r.u8();
    if (kind === STATE) {
      const tick = r.varUMax(MAX_TICK) - 1;
      const state = tideSim.deserialize(r);
      r.expectEnd();
      return { kind: 'state', tick, state };
    }
    if (kind !== ROWS) throw new ProtocolError(`feed message ${kind}`);
    const first = r.varUMax(MAX_TICK);
    const count = r.u8();
    const seats = r.u8();
    if (count === 0 || count > MAX_ROWS || !isSeatCount(seats)) throw new ProtocolError(`${count} rows of ${seats}`);
    const rows: TideInput[][] = [];
    for (let i = 0; i < count; i++) rows.push(decodeRow(tideSim.input, r, seats, rows[i - 1]));
    const hash = r.bool() ? r.u32() : null;
    r.expectEnd();
    return { kind: 'rows', first, rows, hash };
  } catch (e) {
    if (e instanceof ProtocolError) throw new FeedError('malformed', e.message);
    throw e;
  }
}

/** Gathers ticks into messages of `every` rows. */
export class FeedWriter {
  private readonly every: number;
  private readonly out: (message: Uint8Array) => void;
  private first = 0;
  private rows: (readonly TideInput[])[] = [];

  constructor(every: number, out: (message: Uint8Array) => void) {
    if (!Number.isInteger(every) || every < 1 || every > MAX_ROWS) throw new RangeError(`${every} rows a message`);
    [this.every, this.out] = [every, out];
  }

  /** `s` is the state this tick made. */
  tick(tick: number, row: readonly TideInput[], s: TideState): void {
    if (this.rows.length === 0) this.first = tick;
    this.rows.push(row);
    if (this.rows.length === this.every) this.flush(s);
  }

  /** Sends what is waiting; without its state, unhashed. */
  flush(s?: TideState): void {
    if (this.rows.length === 0) return;
    this.out(encodeRows(this.first, this.rows, s === undefined ? null : hashState(tideSim, s)));
    this.rows = [];
  }
}
