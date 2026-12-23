import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import type { Codec } from '../core/types.ts';
import { asyncBytesEqual, AsyncWireError, checkSeatCount, checkVersion, decodeEntry, decodeGenesis, decodeSnapshot, entryLinks, genesisHashOf, stateDigest, type AsyncCodecReason, type AsyncWireCode, type EntryRecord, type GenesisFields, type SnapshotFields } from './records.ts';

/**
 * The replica's checks (docs/m2/design/async-log.md §4.1, in its order) and the snapshot's (§4.3).
 * The chain detects divergence; it is not tamper evidence (SPEC §4.6).
 */

export interface AsyncGame<S, C, P = void> {
  /** Identifies the rules and the codecs; the genesis commits to it. */
  readonly ruleId: Uint8Array;
  readonly params: Codec<P>;
  readonly command: Codec<C>;
  /** Throws ProtocolError (or a RangeError) for params the game refuses. */
  initial(params: P): S;
  /** Returns a rejection reason, or null if the command is legal now. See `apply` on what a throw means. */
  validate(state: S, seat: number, command: C): string | null;
  /**
   * A game bug if it throws, and if it leaves a state `serialize` cannot write. Entry bytes can reach
   * either, so a replica latches unusable and a session ends with `session_faulted`. `validate` and
   * `onDeadline` run before anything moves: a ProtocolError or RangeError from `validate` is a refusal
   * of the command (`command_rejected` on a replica, `invalid` on a session), and from either on a
   * deadline a refused default (`deadlineRefused`). Nothing latches. Another type is rethrown.
   */
  apply(state: S, seat: number, command: C): void;
  serialize(state: S, w: ByteWriter): void;
  /** Throws ProtocolError on malformed input; the caller refuses unread bytes. Returns only states `serialize` can write. */
  deserialize(r: ByteReader): S;
  /** The default for whoever is holding things up when the turn deadline passes. */
  onDeadline?(state: S): { seat: number; command: C } | null;
}

/** Rust's ChainError variants (0x3D00..). */
export type AsyncChainCode =
  | 'session_mismatch'
  | 'rule_mismatch'
  | 'params_rejected'
  | 'genesis_state_mismatch'
  | 'gap'
  | 'hash_mismatch'
  | 'seat_not_in_session'
  | 'command_undecodable'
  | 'command_rejected'
  | 'state_mismatch'
  | 'wire'
  | 'unusable'
  | 'snapshot_session_mismatch'
  | 'snapshot_behind_head'
  | 'snapshot_head_mismatch'
  | 'snapshot_state_undecodable'
  | 'snapshot_state_mismatch';

export class AsyncChainError extends ProtocolError {
  override name = 'AsyncChainError';
  readonly code: AsyncChainCode;
  /** The decoder's refusal, for `wire`. */
  readonly wire: AsyncWireCode | undefined;
  /** Its reason, when that refusal is `codec`. */
  readonly reason: AsyncCodecReason | undefined;

  constructor(code: AsyncChainCode, detail: string, wire?: AsyncWireCode, reason?: AsyncCodecReason) {
    super(detail);
    this.code = code;
    this.wire = wire;
    this.reason = reason;
  }
}

export interface AsyncHead {
  readonly version: number;
  readonly hash: Uint8Array;
}

/** A head at a wider-typed surface: a version outside [0, 2^32 − 1] is a coded refusal (AL.3). */
export function asyncHead(version: number, hash: Uint8Array): AsyncHead {
  checkVersion(version, 0);
  if (hash.length !== 32) throw new AsyncWireError('codec', `a head hash of ${hash.length} bytes`, 'out_of_range');
  return { version, hash };
}

export type LinkVerdict = 'link' | 'duplicate_head' | 'stale' | 'gap' | 'hash_mismatch' | 'seat_not_in_session';

/** §4.1 steps 2.1 to 2.4: everything about an entry that needs no game. */
function linkCheck(head: AsyncHead, seatCount: number, e: EntryRecord): LinkVerdict {
  if (e.version < head.version) return 'stale';
  if (e.version === head.version) return asyncBytesEqual(e.hash, head.hash) ? 'duplicate_head' : 'hash_mismatch';
  if (e.version !== head.version + 1) return 'gap';
  if (!entryLinks(head.hash, e)) return 'hash_mismatch';
  if (e.seat >= seatCount) return 'seat_not_in_session';
  return 'link';
}

/** What a game's code throws when it refuses or cannot write: its codecs' ProtocolError, a writer's EncodeError. */
export function isGameFault(err: unknown): boolean {
  return err instanceof ProtocolError || err instanceof RangeError;
}

/** The game's `validate`, a game fault from it being a refusal: nothing has moved, so nothing latches. */
export function validateCoded<S, C, P>(game: AsyncGame<S, C, P>, state: S, seat: number, command: C): string | null {
  try {
    return game.validate(state, seat, command);
  } catch (err) {
    if (isGameFault(err)) return (err as Error).message;
    throw err;
  }
}

/** Runs a game codec over a whole slice: its refusal, or a byte it left unread, is not ok. */
export function decodeWhole<T>(bytes: Uint8Array, decode: (r: ByteReader) => T): { ok: true; value: T } | { ok: false } {
  try {
    const r = new ByteReader(bytes);
    const value = decode(r);
    r.expectEnd();
    return { ok: true, value };
  } catch (e) {
    if (isGameFault(e)) return { ok: false };
    throw e;
  }
}

export function serializeState<S, C, P>(game: AsyncGame<S, C, P>, state: S): Uint8Array {
  const w = new ByteWriter(1024);
  game.serialize(state, w);
  return w.finish();
}

/** What a snapshot is checked against: its session's genesis. */
export interface SnapshotAnchor {
  genesisHash: Uint8Array;
  initialState: Uint8Array;
  seatCount: number;
}

/**
 * §4.3, everything but the comparison with a local head: the snapshot's session, its head entry
 * (which must carry its version and head and link over its prev, so that the entry's `state` is
 * the one the head commits to), and its state, which must decode exactly, re-serialize to the same
 * bytes and match that digest. Returns the state; changes nothing. Throws AsyncChainError, an
 * AsyncWireError for an anchor whose seatCount is outside 1..64, and any type a game throws other than
 * a game fault.
 */
export function verifySnapshot<S, C, P>(game: AsyncGame<S, C, P>, anchor: SnapshotAnchor, snap: SnapshotFields): S {
  checkSeatCount(anchor.seatCount);
  if (!asyncBytesEqual(snap.genesisHash, anchor.genesisHash)) throw new AsyncChainError('snapshot_session_mismatch', 'a snapshot of another session');
  let committed: Uint8Array;
  if (snap.headEntry === undefined) {
    if (!asyncBytesEqual(snap.head, anchor.genesisHash)) throw new AsyncChainError('snapshot_head_mismatch', 'a version 0 snapshot whose head is not the genesis');
    committed = anchor.initialState;
  } else {
    let e: EntryRecord;
    try {
      e = decodeEntry(snap.headEntry.bytes);
    } catch (err) {
      if (err instanceof AsyncWireError) throw new AsyncChainError('wire', err.message, err.code, err.reason);
      throw err;
    }
    if (e.version !== snap.version || !asyncBytesEqual(e.hash, snap.head) || !entryLinks(snap.headEntry.prev, e)) throw new AsyncChainError('snapshot_head_mismatch', 'the head entry is not the head the snapshot names');
    // The head before entry 1 is the genesis, for anyone who holds the anchor.
    if (snap.version === 1 && !asyncBytesEqual(snap.headEntry.prev, anchor.genesisHash)) throw new AsyncChainError('snapshot_head_mismatch', 'entry 1 does not link over the genesis');
    if (e.seat >= anchor.seatCount) throw new AsyncChainError('seat_not_in_session', `head entry seat ${e.seat}`);
    committed = e.state;
  }
  const decoded = decodeWhole(snap.state, (r) => game.deserialize(r));
  if (!decoded.ok) throw new AsyncChainError('snapshot_state_undecodable', 'the state codec refused the snapshot state');
  let again: Uint8Array;
  try {
    again = serializeState(game, decoded.value);
  } catch (err) {
    if (isGameFault(err)) throw new AsyncChainError('snapshot_state_mismatch', 'the decoded snapshot state cannot be written');
    throw err;
  }
  if (!asyncBytesEqual(again, snap.state) || !asyncBytesEqual(stateDigest(snap.state), committed)) throw new AsyncChainError('snapshot_state_mismatch', 'the snapshot state is not the state its head commits to');
  return decoded.value;
}

export function decodeSnapshotOrChainError(record: Uint8Array): SnapshotFields {
  try {
    return decodeSnapshot(record);
  } catch (err) {
    if (err instanceof AsyncWireError) throw new AsyncChainError('wire', err.message, err.code, err.reason);
    throw err;
  }
}

export function initialFromParams<S, C, P>(game: AsyncGame<S, C, P>, params: Uint8Array): S {
  try {
    const decoded = decodeWhole(params, (r) => game.params.decode(r));
    if (!decoded.ok) throw new AsyncChainError('params_rejected', 'the params codec refused the params');
    return game.initial(decoded.value);
  } catch (err) {
    if (err instanceof AsyncChainError) throw err;
    if (isGameFault(err)) throw new AsyncChainError('params_rejected', (err as Error).message);
    throw err;
  }
}

export type ReplicaApply =
  | { ok: true; applied: 'applied' | 'duplicate_head' | 'stale' }
  | { ok: false; code: AsyncChainCode; wire?: AsyncWireCode; reason?: AsyncCodecReason };

export type ReplicaReset =
  | {
      ok: true;
      from: AsyncHead;
      to: AsyncHead;
      /**
       * Entries from `from` to `to` that this replica did not replay. At 0 and at 1 the snapshot's link
       * to `from` is verified: an equal head, or a head entry linking over it. At 2 or more nothing
       * connects the two heads, and the snapshot is the backend's word for them (SPEC §4.6). The caller
       * judges this before it trusts a jump: while a wrong one stays ahead of the honest log, honest
       * entries are `stale` and honest snapshots `snapshot_behind_head`, and the way back is a new replica
       * from the genesis.
       */
      unverifiedEntries: number;
      /** The replica was unusable (a StateMismatch) when it adopted this. */
      wasUnusable: boolean;
    }
  | { ok: false; code: AsyncChainCode; wire?: AsyncWireCode; reason?: AsyncCodecReason };

export interface ReplicaCounters {
  applied: number;
  duplicateHead: number;
  stale: number;
  /** Snapshots adopted: every reset is reported in its result, and counted here. */
  resets: number;
}

/**
 * A client-side mirror that verifies each entry it applies; a `duplicate_head` is judged by its hash
 * field and a `stale` by its version alone, and their bodies are not re-verified. On a
 * divergence it reports it; it never resets itself.
 */
export class AsyncReplica<S, C, P = void> {
  private readonly game: AsyncGame<S, C, P>;
  private readonly anchor: SnapshotAnchor;
  private current: S;
  private headNow: AsyncHead;
  private unusable = false;
  readonly counters: ReplicaCounters = { applied: 0, duplicateHead: 0, stale: 0, resets: 0 };

  /** §4.1 step 1. Throws AsyncChainError, and any type a game throws other than a game fault. */
  constructor(game: AsyncGame<S, C, P>, genesisRecord: Uint8Array, expectedSession: Uint8Array) {
    this.game = game;
    let g: GenesisFields;
    try {
      g = decodeGenesis(genesisRecord);
    } catch (err) {
      if (err instanceof AsyncWireError) throw new AsyncChainError('wire', err.message, err.code, err.reason);
      throw err;
    }
    if (!asyncBytesEqual(g.sessionId, expectedSession)) throw new AsyncChainError('session_mismatch', 'the genesis names another session');
    if (!asyncBytesEqual(g.ruleId, game.ruleId)) throw new AsyncChainError('rule_mismatch', 'the genesis names other rules');
    this.current = initialFromParams(game, g.params);
    let initialBytes: Uint8Array;
    try {
      initialBytes = serializeState(game, this.current);
    } catch (err) {
      if (isGameFault(err)) throw new AsyncChainError('genesis_state_mismatch', 'initial(params) cannot be written');
      throw err;
    }
    if (!asyncBytesEqual(stateDigest(initialBytes), g.initialState)) throw new AsyncChainError('genesis_state_mismatch', 'initial(params) is not the state the genesis commits to');
    const hash = genesisHashOf(genesisRecord);
    this.headNow = { version: 0, hash };
    this.anchor = { genesisHash: hash, initialState: g.initialState, seatCount: g.seatCount };
  }

  get head(): AsyncHead {
    return this.headNow;
  }

  get isUsable(): boolean {
    return !this.unusable;
  }

  /** The state, which after a StateMismatch is unusable until a reset. */
  get state(): Readonly<S> {
    if (this.unusable) throw new AsyncChainError('unusable', 'the replica diverged; reset it from a snapshot');
    return this.current;
  }

  /** One entry record, §4.1 step 2. A refusal in steps 2.1 to 2.5 changes nothing. */
  apply(record: Uint8Array): ReplicaApply {
    if (this.unusable) return { ok: false, code: 'unusable' };
    let e: EntryRecord;
    try {
      e = decodeEntry(record);
    } catch (err) {
      if (err instanceof AsyncWireError) return { ok: false, code: 'wire', wire: err.code, ...(err.reason === undefined ? {} : { reason: err.reason }) };
      throw err;
    }
    const verdict = linkCheck(this.headNow, this.anchor.seatCount, e);
    switch (verdict) {
      case 'stale':
        this.counters.stale++;
        return { ok: true, applied: 'stale' };
      case 'duplicate_head':
        this.counters.duplicateHead++;
        return { ok: true, applied: 'duplicate_head' };
      case 'link':
        break;
      default:
        return { ok: false, code: verdict };
    }
    const command = decodeWhole(e.command, (r) => this.game.command.decode(r));
    if (!command.ok) return { ok: false, code: 'command_undecodable' };
    if (validateCoded(this.game, this.current, e.seat, command.value) !== null) return { ok: false, code: 'command_rejected' };
    let digest: Uint8Array;
    try {
      this.game.apply(this.current, e.seat, command.value);
      digest = stateDigest(serializeState(this.game, this.current));
    } catch (err) {
      // The state may have moved, so whatever was thrown, it cannot be read until a reset.
      this.unusable = true;
      if (isGameFault(err)) return { ok: false, code: 'state_mismatch' };
      throw err;
    }
    if (!asyncBytesEqual(digest, e.state)) {
      this.unusable = true;
      return { ok: false, code: 'state_mismatch' };
    }
    this.headNow = { version: e.version, hash: e.hash };
    this.counters.applied++;
    return { ok: true, applied: 'applied' };
  }

  /**
   * Adopts a snapshot record (§4.3), atomically: a refusal changes nothing. A snapshot behind the
   * head is refused (the chain never rolls back), and one at the head with another hash is a
   * HashMismatch: both are reported to the caller, who decides.
   */
  reset(record: Uint8Array): ReplicaReset {
    try {
      const snap = decodeSnapshotOrChainError(record);
      if (!asyncBytesEqual(snap.genesisHash, this.anchor.genesisHash)) return { ok: false, code: 'snapshot_session_mismatch' };
      if (snap.version < this.headNow.version) return { ok: false, code: 'snapshot_behind_head' };
      if (snap.version === this.headNow.version && !asyncBytesEqual(snap.head, this.headNow.hash)) return { ok: false, code: 'hash_mismatch' };
      // One past the head, the head entry must link over this head: the replica holds the proof.
      if (snap.version === this.headNow.version + 1 && snap.headEntry !== undefined && !asyncBytesEqual(snap.headEntry.prev, this.headNow.hash)) return { ok: false, code: 'hash_mismatch' };
      this.current = verifySnapshot(this.game, this.anchor, snap);
      const from = this.headNow;
      const wasUnusable = this.unusable;
      this.headNow = { version: snap.version, hash: snap.head };
      this.unusable = false;
      this.counters.resets++;
      return { ok: true, from, to: this.headNow, unverifiedEntries: snap.version - from.version, wasUnusable };
    } catch (err) {
      if (err instanceof AsyncChainError) return { ok: false, code: err.code, ...(err.wire === undefined ? {} : { wire: err.wire }), ...(err.reason === undefined ? {} : { reason: err.reason }) };
      throw err;
    }
  }
}

/** The start of a game-independent walk (`async_link`): a genesis record, or a head and a seat count. */
export type LinkStart = { genesis: Uint8Array } | { head: AsyncHead; seatCount: number };

export type LinkWalk =
  | { ok: true; verdicts: ('applied' | 'duplicate_head' | 'stale')[]; head: AsyncHead }
  | { ok: false; code: 'gap' | 'hash_mismatch' | 'seat_not_in_session'; at: number }
  | { ok: false; code: 'wire'; at: number; wire: AsyncWireCode; reason?: AsyncCodecReason };

/** §4.1 steps 2.1 to 2.4 over a list of records, stopping at the first refusal. Throws AsyncWireError for a start outside its range (AL.3). */
export function linkWalk(start: LinkStart, records: readonly Uint8Array[]): LinkWalk {
  let head: AsyncHead;
  let seatCount: number;
  if ('genesis' in start) {
    head = { version: 0, hash: genesisHashOf(start.genesis) };
    seatCount = decodeGenesis(start.genesis).seatCount;
  } else {
    head = asyncHead(start.head.version, start.head.hash);
    checkSeatCount(start.seatCount);
    seatCount = start.seatCount;
  }
  const verdicts: ('applied' | 'duplicate_head' | 'stale')[] = [];
  for (let at = 0; at < records.length; at++) {
    let e: EntryRecord;
    try {
      e = decodeEntry(records[at]!);
    } catch (err) {
      if (err instanceof AsyncWireError) return { ok: false, code: 'wire', at, wire: err.code, ...(err.reason === undefined ? {} : { reason: err.reason }) };
      throw err;
    }
    const v = linkCheck(head, seatCount, e);
    if (v === 'gap' || v === 'hash_mismatch' || v === 'seat_not_in_session') return { ok: false, code: v, at };
    if (v === 'link') {
      head = { version: e.version, hash: e.hash };
      verdicts.push('applied');
    } else verdicts.push(v);
  }
  return { ok: true, verdicts, head };
}
