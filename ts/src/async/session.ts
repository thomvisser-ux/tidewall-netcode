import { ByteWriter, ProtocolError } from '../core/bytes.ts';
import type { Now } from '../core/types.ts';
import { AsyncChainError, decodeSnapshotOrChainError, decodeWhole, initialFromParams, isGameFault, serializeState, validateCoded, verifySnapshot, type AsyncChainCode, type AsyncGame, type AsyncHead, type SnapshotAnchor } from './chain.ts';
import { asyncBytesEqual, AsyncWireError, decodeEntry, encodeEntry, encodeGenesis, encodeSnapshot, genesisHashOf, MAX_CHAIN_VERSION, MAX_COMMAND_BYTES, MAX_SNAPSHOT_STATE_BYTES, stateDigest, type EntryOrigin, type EntryRecord } from './records.ts';

/**
 * The server's append (docs/m2/design/async-log.md §4.2; CONTRACTS C15 › Async): an append-only
 * hash-chained log. The seat comes from the authenticated session, never from a payload. Writes use
 * an expected-head CAS and per-seat idempotency keys, so no seat's requests can touch another's, and a
 * retry is safe within the retry contract on AsyncSubmission. A refused append changes nothing, the
 * deadline included: only an entry, or the deadline policy itself, moves a deadline.
 */

/** Rust's SessionError variants (0x3E00..), plus the refusals only TS's wider types can reach. */
export type AsyncSessionCode =
  | 'chain_exhausted'
  | 'command_too_large'
  | 'conflict'
  | 'invalid'
  | 'command_undecodable'
  | 'seat_not_in_session'
  | 'request_id_invalid'
  | 'request_id_reused'
  | 'time_backward'
  | 'time_overflow'
  | 'version_ahead'
  | 'entries_pruned'
  | 'limit_invalid'
  | 'snapshot_too_large'
  | 'params_rejected'
  | 'genesis_invalid'
  | 'resume_refused'
  // TS only: a value a Rust signature cannot hold (AL.3).
  | 'bad_version'
  | 'bad_time'
  | 'bad_config'
  // TS only: a game's apply or serialize threw a ProtocolError or a RangeError, as AsyncGame's comment says. Rust's cannot.
  | 'session_faulted';

export class AsyncSessionError extends ProtocolError {
  override name = 'AsyncSessionError';
  readonly code: AsyncSessionCode;
  /** The chain's refusal, for `resume_refused`, whose own decoder refusal it carries. */
  readonly chain: AsyncChainCode | undefined;
  readonly chainError: AsyncChainError | undefined;

  constructor(code: AsyncSessionCode, detail: string, chainError?: AsyncChainError) {
    super(detail);
    this.code = code;
    this.chain = chainError?.code;
    this.chainError = chainError;
  }
}

/** A request id's cap: every length has one. */
export const MAX_REQUEST_ID_BYTES = 64;
/** The most entries one entriesSince returns. Over it is a refusal, never a clamp. */
export const MAX_ENTRIES_PAGE = 1024;
const DEFAULT_ENTRIES_PAGE = 256;
export const DEFAULT_REMEMBERED_PER_SEAT = 64;
export const DEFAULT_RETAINED_ENTRIES = 4096;

/**
 * One submitted action. The seat is not in it.
 *
 * The retry contract. A request id is remembered only while it is in its seat's table, the last
 * `maxRememberedPerSeat` ids of that seat, and not across a resume. A retry keeps its first
 * `expectedVersion`. A `conflict` ends the retry: the client reconciles, and new intent takes a new
 * id. A retry rebased onto the new head after its id was forgotten is a new command and applies
 * again, so it is the client's to not send. Durable ids are M3's (SPEC §4.6): the store must keep them
 * and restore them at a resume.
 */
export interface AsyncSubmission {
  expectedVersion: number;
  /** Unique per logical action of this seat. A retry reuses it, with the same command and the same `expectedVersion`. */
  requestId: string;
  /** The game's command encoding. */
  command: Uint8Array;
}

export type AsyncSubmitResult =
  | { ok: true; entry: EntryRecord; duplicate: boolean }
  | { ok: false; code: 'conflict'; head: number }
  | { ok: false; code: 'invalid'; reason: string }
  | { ok: false; code: Exclude<AsyncSessionCode, 'conflict' | 'invalid'> };

export type AsyncUpdateResult =
  | { ok: true; entry: EntryRecord | undefined }
  | { ok: false; code: 'chain_exhausted' | 'time_backward' | 'time_overflow' | 'bad_time' | 'session_faulted' };

export interface AsyncSessionOptions {
  now: Now;
  sessionId: Uint8Array;
  seatCount: number;
  /** The game's encoded params. Default empty. */
  params?: Uint8Array;
  turnTimeoutMs?: number;
  /** Remembered request ids per seat, so one seat's flood never evicts another's. An id older than this many of its seat's later ids is forgotten (AsyncSubmission's retry contract). */
  maxRememberedPerSeat?: number;
  /** Entries kept for entriesSince; older ones need a snapshot. */
  maxRetainedEntries?: number;
}

export interface AsyncSessionCounters {
  appended: number;
  duplicates: number;
  deadlineDefaults: number;
  /** A due deadline whose policy returned nothing. */
  deadlineNoAction: number;
  /** A due deadline whose default the game's own codec or rules refused. */
  deadlineRefused: number;
  /** Request ids forgotten to the per-seat cap. */
  requestsEvicted: number;
}

const utf8 = new TextEncoder();

function positiveInt(v: number | undefined, fallback: number, name: string): number {
  if (v === undefined) return fallback;
  if (!Number.isSafeInteger(v) || v < 1) throw new AsyncSessionError('bad_config', `${name} ${String(v)} is not a positive integer`);
  return v;
}

export class AsyncSession<S, C, P = void> {
  private readonly game: AsyncGame<S, C, P>;
  private readonly o: AsyncSessionOptions;
  private readonly anchor: SnapshotAnchor;
  private readonly genesis: Uint8Array;
  private readonly rememberCap: number;
  private readonly retainCap: number;
  private state: S;
  private headNow: AsyncHead;
  /** The head entry and the head before it, which a snapshot carries. */
  private headEntry: { prev: Uint8Array; bytes: Uint8Array } | undefined;
  /** The retained tail of the log; log[0] has version `oldest`. */
  private readonly log: EntryRecord[] = [];
  private oldest: number;
  /** One table per seat, insertion-ordered: a key is never shared across seats. */
  private readonly requests: Map<string, EntryRecord>[];
  private deadline: number | undefined;
  /** The last `now` recorded. A lower one is `time_backward`; a refused call records none, so its time does not bind the next call. */
  private lastNow: number;
  /**
   * A game fault during a commit: the state has left its head, so it is refused, and so is every call
   * that would read or write it. `head` and `entriesSince` keep answering: they hold committed records.
   */
  private faulted = false;
  readonly counters: AsyncSessionCounters = { appended: 0, duplicates: 0, deadlineDefaults: 0, deadlineNoAction: 0, deadlineRefused: 0, requestsEvicted: 0 };

  /** A new session at version 0, or with `resume` one continued from a snapshot. Throws AsyncSessionError. */
  constructor(game: AsyncGame<S, C, P>, options: AsyncSessionOptions, resume?: Uint8Array) {
    this.game = game;
    this.o = options;
    if (options.turnTimeoutMs !== undefined && (!Number.isFinite(options.turnTimeoutMs) || options.turnTimeoutMs <= 0)) throw new AsyncSessionError('bad_config', `turnTimeoutMs ${String(options.turnTimeoutMs)} is not positive`);
    this.rememberCap = positiveInt(options.maxRememberedPerSeat, DEFAULT_REMEMBERED_PER_SEAT, 'maxRememberedPerSeat');
    this.retainCap = positiveInt(options.maxRetainedEntries, DEFAULT_RETAINED_ENTRIES, 'maxRetainedEntries');
    const params = options.params ?? new Uint8Array();
    let initial: S;
    try {
      initial = initialFromParams(game, params);
    } catch (err) {
      if (err instanceof AsyncChainError) throw new AsyncSessionError('params_rejected', err.message);
      throw err;
    }
    let initialState: Uint8Array;
    try {
      initialState = stateDigest(serializeState(game, initial));
    } catch (err) {
      if (isGameFault(err)) throw new AsyncSessionError('params_rejected', 'initial(params) cannot be written');
      throw err;
    }
    try {
      this.genesis = encodeGenesis({ sessionId: options.sessionId, ruleId: game.ruleId, seatCount: options.seatCount, params, initialState });
    } catch (err) {
      if (err instanceof AsyncWireError) throw new AsyncSessionError('genesis_invalid', err.message);
      throw err;
    }
    const genesisHash = genesisHashOf(this.genesis);
    this.anchor = { genesisHash, initialState, seatCount: options.seatCount };
    this.state = initial;
    this.headNow = { version: 0, hash: genesisHash };
    const now = options.now();
    if (!Number.isFinite(now)) throw new AsyncSessionError('bad_time', `now ${String(now)} is not a finite number`);
    this.lastNow = now;
    const next = this.nextDeadline(now);
    if (next === 'overflow') throw new AsyncSessionError('time_overflow', 'the first deadline overflows');
    this.deadline = next;
    if (resume !== undefined) {
      try {
        const snap = decodeSnapshotOrChainError(resume);
        this.state = verifySnapshot(game, this.anchor, snap);
        this.headNow = { version: snap.version, hash: snap.head };
        this.headEntry = snap.headEntry;
      } catch (err) {
        if (err instanceof AsyncChainError) throw new AsyncSessionError('resume_refused', err.message, err);
        throw err;
      }
    }
    this.oldest = this.headNow.version + 1;
    this.requests = Array.from({ length: options.seatCount }, () => new Map<string, EntryRecord>());
  }

  /**
   * A session continued from its own snapshot record, checked as a replica checks one (§4.3). Its
   * first deadline is `now` + the timeout. Request ids restart empty: a retry from before it that keeps
   * its expected version gets a `conflict`, and one rebased onto the head applies again
   * (AsyncSubmission's retry contract).
   */
  static resume<S, C, P>(game: AsyncGame<S, C, P>, options: AsyncSessionOptions, snapshotRecord: Uint8Array): AsyncSession<S, C, P> {
    return new AsyncSession(game, options, snapshotRecord);
  }

  get genesisRecord(): Uint8Array {
    return this.genesis;
  }

  get head(): AsyncHead {
    return this.headNow;
  }

  get currentVersion(): number {
    return this.headNow.version;
  }

  /** The state, refused after a game fault: `isUsable` says which. */
  get currentState(): Readonly<S> {
    if (this.faulted) throw new AsyncSessionError('session_faulted', 'a game fault ended this session');
    return this.state;
  }

  /** False after a game fault (`session_faulted`): the state can no longer be read or written. */
  get isUsable(): boolean {
    return !this.faulted;
  }

  /** The next deadline from `now`, computed before anything changes, or 'overflow'. */
  private nextDeadline(now: number): number | undefined | 'overflow' {
    const t = this.o.turnTimeoutMs;
    if (t === undefined) return undefined;
    const d = now + t;
    return Number.isFinite(d) && d > now ? d : 'overflow';
  }

  private timeCheck(now: number): 'bad_time' | 'time_backward' | undefined {
    if (!Number.isFinite(now)) return 'bad_time';
    return now < this.lastNow ? 'time_backward' : undefined;
  }

  /**
   * `seat` comes from the authenticated session (A9). A refusal changes nothing. A retry answered from
   * the seat's table changes only the clock and the duplicates counter; its deadline stays.
   */
  submit(seat: number, s: AsyncSubmission, now: number = this.o.now()): AsyncSubmitResult {
    if (this.faulted) return { ok: false, code: 'session_faulted' };
    const time = this.timeCheck(now);
    if (time !== undefined) return { ok: false, code: time };
    if (!Number.isInteger(seat) || seat < 0 || seat >= this.o.seatCount) return { ok: false, code: 'seat_not_in_session' };
    if (!Number.isInteger(s.expectedVersion) || s.expectedVersion < 0 || s.expectedVersion > MAX_CHAIN_VERSION) return { ok: false, code: 'bad_version' };
    if (typeof s.requestId !== 'string' || s.requestId.length === 0 || utf8.encode(s.requestId).length > MAX_REQUEST_ID_BYTES) return { ok: false, code: 'request_id_invalid' };
    const table = this.requests[seat]!;
    const prior = table.get(s.requestId);
    if (prior !== undefined) {
      if (!asyncBytesEqual(prior.command, s.command)) return { ok: false, code: 'request_id_reused' };
      this.counters.duplicates++;
      this.lastNow = now;
      return { ok: true, entry: prior, duplicate: true };
    }
    if (this.headNow.version === MAX_CHAIN_VERSION) return { ok: false, code: 'chain_exhausted' };
    if (s.expectedVersion !== this.headNow.version) return { ok: false, code: 'conflict', head: this.headNow.version };
    if (s.command.length > MAX_COMMAND_BYTES) return { ok: false, code: 'command_too_large' };
    const decoded = decodeWhole(s.command, (r) => this.game.command.decode(r));
    if (!decoded.ok) return { ok: false, code: 'command_undecodable' };
    const reason = validateCoded(this.game, this.state, seat, decoded.value);
    if (reason !== null) return { ok: false, code: 'invalid', reason };
    const next = this.nextDeadline(now);
    if (next === 'overflow') return { ok: false, code: 'time_overflow' };
    const entry = this.commit(seat, 0, s.command, decoded.value, next, now);
    if (entry === undefined) return { ok: false, code: 'session_faulted' };
    table.set(s.requestId, entry);
    if (table.size > this.rememberCap) {
      table.delete(table.keys().next().value!);
      this.counters.requestsEvicted++;
    }
    return { ok: true, entry, duplicate: false };
  }

  /** Applies the deadline default when due, at the deadline exactly or after it. Call periodically. */
  update(now: number = this.o.now()): AsyncUpdateResult {
    if (this.faulted) return { ok: false, code: 'session_faulted' };
    const time = this.timeCheck(now);
    if (time !== undefined) return { ok: false, code: time };
    if (this.deadline === undefined || now < this.deadline) {
      this.lastNow = now;
      return { ok: true, entry: undefined };
    }
    if (this.headNow.version === MAX_CHAIN_VERSION) return { ok: false, code: 'chain_exhausted' };
    const next = this.nextDeadline(now);
    if (next === 'overflow') return { ok: false, code: 'time_overflow' };
    let action: { seat: number; command: C } | null;
    try {
      action = this.game.onDeadline?.(this.state) ?? null;
    } catch (err) {
      if (!isGameFault(err)) throw err;
      this.counters.deadlineRefused++;
      this.lastNow = now;
      this.deadline = next;
      return { ok: true, entry: undefined };
    }
    if (action === null) {
      this.counters.deadlineNoAction++;
      this.lastNow = now;
      this.deadline = next;
      return { ok: true, entry: undefined };
    }
    const bytes = this.encodeDefault(action.command);
    const decoded = bytes === undefined ? undefined : decodeWhole(bytes, (r) => this.game.command.decode(r));
    if (
      bytes === undefined ||
      decoded === undefined ||
      !decoded.ok ||
      !Number.isInteger(action.seat) ||
      action.seat < 0 ||
      action.seat >= this.o.seatCount ||
      validateCoded(this.game, this.state, action.seat, decoded.value) !== null
    ) {
      this.counters.deadlineRefused++;
      this.lastNow = now;
      this.deadline = next;
      return { ok: true, entry: undefined };
    }
    const entry = this.commit(action.seat, 1, bytes, decoded.value, next, now);
    if (entry === undefined) return { ok: false, code: 'session_faulted' };
    this.counters.deadlineDefaults++;
    return { ok: true, entry };
  }

  private encodeDefault(command: C): Uint8Array | undefined {
    const w = new ByteWriter(64);
    try {
      this.game.command.encode(w, command);
    } catch (err) {
      if (err instanceof RangeError || err instanceof ProtocolError) return undefined;
      throw err;
    }
    const bytes = w.finish();
    return bytes.length > MAX_COMMAND_BYTES ? undefined : bytes;
  }

  /** The retained entries after `version`, oldest first. Throws AsyncSessionError. */
  entriesSince(version: number, limit: number = DEFAULT_ENTRIES_PAGE): EntryRecord[] {
    if (!Number.isInteger(version) || version < 0 || version > MAX_CHAIN_VERSION) throw new AsyncSessionError('bad_version', `version ${String(version)} is not an integer in [0, 2^32 - 1]`);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_ENTRIES_PAGE) throw new AsyncSessionError('limit_invalid', `limit ${String(limit)} is not in 1..${MAX_ENTRIES_PAGE}`);
    if (version > this.headNow.version) throw new AsyncSessionError('version_ahead', `version ${version} is past the head ${this.headNow.version}`);
    if (version === this.headNow.version) return [];
    if (version + 1 < this.oldest) throw new AsyncSessionError('entries_pruned', `entries before ${this.oldest} are gone; use a snapshot`);
    const from = version + 1 - this.oldest;
    return this.log.slice(from, from + limit);
  }

  /** A snapshot record of the head (§4.3). Throws AsyncSessionError. */
  snapshot(): Uint8Array {
    if (this.faulted) throw new AsyncSessionError('session_faulted', 'a game fault ended this session');
    const state = serializeState(this.game, this.state);
    if (state.length > MAX_SNAPSHOT_STATE_BYTES) throw new AsyncSessionError('snapshot_too_large', `a state of ${state.length} bytes`);
    return encodeSnapshot({ genesisHash: this.anchor.genesisHash, version: this.headNow.version, head: this.headNow.hash, ...(this.headEntry === undefined ? {} : { headEntry: this.headEntry }), state });
  }

  /**
   * Every check has passed, so the only way this fails is the game itself, after it may have moved the
   * state: then the session is faulted, its head stays, and it returns undefined (or rethrows a throw
   * that is not a game fault, still faulted). Nothing is half-recorded.
   */
  private commit(seat: number, origin: EntryOrigin, command: Uint8Array, decoded: C, nextDeadline: number | undefined, now: number): EntryRecord | undefined {
    const version = this.headNow.version + 1;
    let state: Uint8Array;
    try {
      // The decoded wire form, exactly what replicas will apply.
      this.game.apply(this.state, seat, decoded);
      state = stateDigest(serializeState(this.game, this.state));
    } catch (err) {
      this.faulted = true;
      if (isGameFault(err)) return undefined;
      throw err;
    }
    const prev = this.headNow.hash;
    const bytes = encodeEntry(prev, { version, seat, origin, command, state });
    const entry = decodeEntry(bytes);
    this.log.push(entry);
    if (this.log.length > this.retainCap) {
      this.log.shift();
      this.oldest++;
    }
    this.headNow = { version, hash: entry.hash };
    this.headEntry = { prev, bytes };
    this.deadline = nextDeadline;
    this.lastNow = now;
    this.counters.appended++;
    return entry;
  }
}
