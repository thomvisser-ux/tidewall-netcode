import { AsyncChainError, asyncHead, AsyncReplica, linkWalk, type LinkStart } from '../../../async/chain.ts';
import {
  asyncDigest,
  AsyncWireError,
  decodeEntry,
  decodeGenesis,
  decodeSnapshot,
  encodeEntry,
  encodeGenesis,
  encodeSnapshot,
  entryLinks,
  ENTRY_MAX_BYTES,
  GENESIS_MAX_BYTES,
  genesisHashOf,
  MAX_CHAIN_VERSION,
  SNAPSHOT_MAX_BYTES,
  stateDigest,
  TAG_ENTRY,
  TAG_GENESIS,
  TAG_STATE,
  type EntryFields,
} from '../../../async/records.ts';
import { AsyncSession, AsyncSessionError, type AsyncSessionOptions, type AsyncSubmitResult } from '../../../async/session.ts';
import { ByteWriter } from '../../../core/bytes.ts';
import { ticTacToe, type Move, type TicTacToeState } from './arena.ts';
import { bytes, concat, fill, GeneratorError, hex, RecordSet, utf8, type Json, type JsonObject } from '../record.ts';

/**
 * The async log's vectors (docs/m2/design/async-log.md §6; vectors/async/f1, whose manifest names a
 * format): `async_digest`, `async_genesis`, `async_entry`, `async_link` and, M2-WP25's own,
 * `async_snapshot` (the kind 2 record), `async_chain` (a replica against a real game, every
 * divergence kind) and `async_session` (the server's append: CAS, per-seat idempotency, deadlines).
 * The game is tic-tac-toe. Times are integers in the TS clock's milliseconds. A refusal's `note`, or
 * its `refused` field, names the Rust variant.
 */

const TAGS: Record<string, string> = { state: TAG_STATE, genesis: TAG_GENESIS, entry: TAG_ENTRY };

/** A snake_case code as its Rust variant's name. */
function variant(code: string): string {
  return code
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join('');
}

/** A decoder refusal as a row names it: `Codec` carries its reason, the shape of Rust's Debug. */
function wireNote(code: string, reason: string | undefined): string {
  return code === 'codec' ? `Codec(${variant(reason ?? 'none')})` : variant(code);
}

/** A chain refusal as a row names it: `Wire` carries the decoder's. */
function chainNote(code: string, wire: string | undefined, reason: string | undefined): string {
  return code === 'wire' ? `Wire(${wireNote(wire ?? 'none', reason)})` : variant(code);
}

function noteOf(e: AsyncWireError | AsyncChainError | AsyncSessionError): string {
  if (e instanceof AsyncWireError) return wireNote(e.code, e.reason);
  if (e instanceof AsyncChainError) return chainNote(e.code, e.wire, e.reason);
  return e.chainError === undefined ? variant(e.code) : `${variant(e.code)}(${noteOf(e.chainError)})`;
}

function reject(set: RecordSet, name: string, input: JsonObject, f: () => unknown, expected: string): void {
  try {
    f();
  } catch (e) {
    if (e instanceof AsyncWireError || e instanceof AsyncChainError || e instanceof AsyncSessionError) {
      if (variant(e.code) !== expected) throw new GeneratorError('unexpected_verdict', `${name}: refused ${e.code}, not ${expected}`);
      set.add({ case: name, in: input, out: 'reject', note: noteOf(e) });
      return;
    }
    throw e;
  }
  throw new GeneratorError('unexpected_verdict', `${name}: expected the refusal ${expected}`);
}

export function asyncDigestRecords(): RecordSet {
  const set = new RecordSet();
  const row = (name: string, tag: string, m: Uint8Array): void => set.add({ case: name, in: { tag, bytes: hex(m) }, out: { digest: hex(asyncDigest(TAGS[tag]!, m)) } });
  row('dig-a', 'state', new Uint8Array());
  row('dig-b', 'genesis', new Uint8Array());
  row('dig-c', 'entry', new Uint8Array());
  const m32 = fill(32, (i) => i * 7 + 3);
  for (const tag of ['state', 'genesis', 'entry']) row(`dig-d-${tag}`, tag, m32);
  if (new Set(['state', 'genesis', 'entry'].map((t) => hex(asyncDigest(TAGS[t]!, m32)))).size !== 3) throw new GeneratorError('unexpected_verdict', 'dig-d: the three domains agree');
  row('dig-e', 'entry', fill(ENTRY_MAX_BYTES, (i) => i));
  row('dig-f', 'state', bytes(0x61));
  // Either side of SHA-256's padding and block boundaries, given the tag's own length.
  [31, 32, 33, 55, 56, 63, 64, 65].forEach((n, i) => row(`dig-g-${n}`, ['state', 'genesis', 'entry'][i % 3]!, fill(n, (j) => j + n)));
  return set;
}

const SID = fill(16, (i) => i);
const TTT = utf8('ttt1');
const STATE9 = stateDigest(new Uint8Array(9));

interface G {
  sessionId: Uint8Array;
  ruleId: Uint8Array;
  seatCount: number;
  params: Uint8Array;
  initialState: Uint8Array;
}

const genesisJson = (g: G): JsonObject => ({ sessionId: hex(g.sessionId), ruleId: hex(g.ruleId), seatCount: g.seatCount, params: hex(g.params), initialState: hex(g.initialState) });

const GEN_A: G = { sessionId: SID, ruleId: TTT, seatCount: 2, params: new Uint8Array(), initialState: STATE9 };
const GEN_B: G = { sessionId: fill(16, () => 0xee), ruleId: bytes(1), seatCount: 1, params: new Uint8Array(), initialState: fill(32, (i) => i) };
const GEN_C: G = { sessionId: fill(16, (i) => 0xf0 + i), ruleId: fill(64, (i) => i + 1), seatCount: 64, params: fill(1024, (i) => i), initialState: fill(32, (i) => 255 - i) };

export function asyncGenesisRecords(): RecordSet {
  const set = new RecordSet();
  const accept = (name: string, g: G): void => {
    const b = encodeGenesis(g);
    const d = decodeGenesis(b);
    set.add({ case: name, in: { op: 'decode', bytes: hex(b) }, out: { ...genesisJson(d), genesisHash: hex(genesisHashOf(b)) } });
  };
  accept('gen-a', GEN_A);
  accept('gen-b', GEN_B);
  accept('gen-c', GEN_C);
  accept('gen-d', { ...GEN_A, sessionId: new Uint8Array(16) });
  [GEN_A, GEN_B, GEN_C].forEach((g, i) => set.add({ case: `gen-e-${'abc'[i]}`, in: { op: 'encode', ...genesisJson(g) }, out: { bytes: hex(encodeGenesis(g)) } }));

  const a = encodeGenesis(GEN_A);
  const refuse = (name: string, b: Uint8Array, expected: string): void => reject(set, name, { op: 'decode', bytes: hex(b) }, () => decodeGenesis(b), expected);
  const at = (i: number, ...v: number[]): Uint8Array => {
    const out = a.slice();
    out.set(v, i);
    return out;
  };
  // sessionId is at 2, ruleId's length at 18 and its 4 bytes at 19, seatCount at 23, params' length at 24, initialState at 25.
  refuse('gen-r1', new Uint8Array(), 'Empty');
  refuse('gen-r2', new Uint8Array(GENESIS_MAX_BYTES + 1), 'TooLong');
  for (const f of [0, 2, 255]) refuse(`gen-r3-${f}`, at(0, f), 'UnsupportedFormat');
  for (const k of [1, 2, 255]) refuse(`gen-r4-${k}`, at(1, k), 'UnexpectedKind');
  refuse('gen-r5-format', a.subarray(0, 1), 'Codec');
  refuse('gen-r5-kind', a.subarray(0, 2), 'Codec');
  refuse('gen-r5-session', a.subarray(0, 10), 'Codec');
  refuse('gen-r5-rule', a.subarray(0, 21), 'Codec');
  refuse('gen-r5-state', a.subarray(0, 25), 'Codec');
  refuse('gen-r5-last', a.subarray(0, a.length - 1), 'Codec');
  refuse('gen-r6', concat(a.subarray(0, 18), bytes(0), a.subarray(23)), 'EmptyRuleId');
  refuse('gen-r7', concat(a.subarray(0, 18), bytes(65), fill(65, () => 1), a.subarray(23)), 'Codec');
  refuse('gen-r8-0', at(23, 0), 'SeatCountOutOfRange');
  refuse('gen-r8-65', at(23, 65), 'SeatCountOutOfRange');
  refuse('gen-r9', concat(a.subarray(0, 23), bytes(0x81, 0x00), a.subarray(24)), 'Codec');
  refuse('gen-r10', concat(a.subarray(0, 24), bytes(0x81, 0x08), fill(1025, () => 2), a.subarray(25)), 'Codec');
  refuse('gen-r11', concat(a.subarray(0, 24), bytes(0x80, 0x00), a.subarray(25)), 'Codec');
  refuse('gen-r12', concat(a, bytes(0)), 'Codec');
  // A value no u8 holds must not truncate to a legal one, and a varU's own refusals.
  refuse('gen-r13', concat(a.subarray(0, 23), bytes(0x81, 0x02), a.subarray(24)), 'SeatCountOutOfRange');
  refuse('gen-r14', concat(a.subarray(0, 23), bytes(0x80, 0x80, 0x80, 0x80, 0x10), a.subarray(24)), 'Codec');
  refuse('gen-r15', concat(a.subarray(0, 18), bytes(0x80, 0x80, 0x80, 0x80, 0x80), a.subarray(19)), 'Codec');
  refuse('gen-r16', concat(a.subarray(0, 23), bytes(0x80, 0x80, 0x80, 0x80, 0x00), a.subarray(24)), 'Codec');
  return set;
}

const fieldsJson = (e: EntryFields): JsonObject => ({ version: e.version, seat: e.seat, origin: e.origin, command: hex(e.command), state: hex(e.state) });

const GH_A = genesisHashOf(encodeGenesis(GEN_A));
const AFTER_4 = stateDigest(Uint8Array.of(0, 0, 0, 0, 1, 0, 0, 0, 0));
const ENT_A: EntryFields = { version: 1, seat: 0, origin: 0, command: bytes(4), state: AFTER_4 };

export function asyncEntryRecords(): RecordSet {
  const set = new RecordSet();
  const accept = (name: string, prev: Uint8Array, e: EntryFields, over: Uint8Array = prev): void => {
    const b = encodeEntry(prev, e);
    const d = decodeEntry(b);
    const computed = asyncDigest(TAG_ENTRY, over, b.subarray(0, b.length - 32));
    if (entryLinks(over, d) !== (over === prev)) throw new GeneratorError('unexpected_verdict', `${name}: linked`);
    set.add({ case: name, in: { op: 'decode', prev: hex(over), bytes: hex(b) }, out: { ...fieldsJson(d), hash: hex(d.hash), entryHash: hex(computed), linked: entryLinks(over, d) } });
  };
  const state = fill(32, (i) => i * 3);
  const base: EntryFields = { version: 5, seat: 1, origin: 0, command: bytes(9), state };
  accept('ent-a', GH_A, ENT_A);
  accept('ent-b', GH_A, { ...base, command: new Uint8Array() });
  accept('ent-c', GH_A, { ...base, version: MAX_CHAIN_VERSION });
  accept('ent-d', GH_A, { ...base, seat: 63 });
  accept('ent-e', GH_A, { ...base, origin: 1 });
  accept('ent-f-127', GH_A, { ...base, command: fill(127, (i) => i) });
  accept('ent-f-128', GH_A, { ...base, command: fill(128, (i) => i) });
  accept('ent-g', GH_A, { ...base, command: fill(4096, (i) => i) });
  accept('ent-h', GH_A, ENT_A, fill(32, () => 0x11));
  const round = (name: string, prev: Uint8Array, e: EntryFields): void => set.add({ case: name, in: { op: 'encode', prev: hex(prev), ...fieldsJson(e) }, out: { bytes: hex(encodeEntry(prev, e)) } });
  round('ent-i-a', GH_A, ENT_A);
  round('ent-i-b', GH_A, { ...base, command: new Uint8Array() });
  round('ent-i-g', GH_A, { ...base, command: fill(4096, (i) => i) });

  const a = encodeEntry(GH_A, ENT_A);
  const refuse = (name: string, b: Uint8Array, expected: string): void => reject(set, name, { op: 'decode', prev: hex(GH_A), bytes: hex(b) }, () => decodeEntry(b), expected);
  const at = (i: number, ...v: number[]): Uint8Array => {
    const out = a.slice();
    out.set(v, i);
    return out;
  };
  // version at 2, seat at 6, origin at 7, the command's length at 8 and its byte at 9, state at 10, hash at 42.
  refuse('ent-r1', new Uint8Array(), 'Empty');
  refuse('ent-r2', new Uint8Array(ENTRY_MAX_BYTES + 1), 'TooLong');
  for (const f of [0, 2, 255]) refuse(`ent-r3-${f}`, at(0, f), 'UnsupportedFormat');
  for (const k of [0, 2, 255]) refuse(`ent-r4-${k}`, at(1, k), 'UnexpectedKind');
  refuse('ent-r5', at(2, 0, 0, 0, 0), 'VersionZero');
  refuse('ent-r6', at(6, 64), 'SeatOutOfRange');
  refuse('ent-r7', concat(a.subarray(0, 6), bytes(0x80, 0x00), a.subarray(7)), 'Codec');
  refuse('ent-r8-2', at(7, 2), 'UnknownOrigin');
  refuse('ent-r8-255', at(7, 255), 'UnknownOrigin');
  // The length alone: a whole record with 4097 command bytes is 4171, over the record maximum, so TooLong.
  refuse('ent-r9', concat(a.subarray(0, 8), bytes(0x81, 0x20)), 'Codec');
  refuse('ent-r10-version', a.subarray(0, 4), 'Codec');
  refuse('ent-r10-seat', a.subarray(0, 7), 'Codec');
  refuse('ent-r10-command', concat(a.subarray(0, 8), bytes(5, 1)), 'Codec');
  refuse('ent-r10-state', a.subarray(0, 20), 'Codec');
  refuse('ent-r10-last', a.subarray(0, a.length - 1), 'Codec');
  refuse('ent-r11', concat(a, bytes(0)), 'Codec');
  refuse('ent-r12', concat(a.subarray(0, 6), bytes(0x80, 0x02), a.subarray(7)), 'SeatOutOfRange');
  // AL.7: the first failure decides, so version 0 is judged before the truncation after it.
  refuse('ent-r13', a.slice(0, 6).fill(0, 2), 'VersionZero');
  refuse('ent-r14', concat(a.subarray(0, 6), bytes(0x80, 0x80, 0x80, 0x80, 0x10), a.subarray(7)), 'Codec');
  refuse('ent-r15', concat(a.subarray(0, 8), bytes(0x80, 0x80, 0x80, 0x80, 0x10)), 'Codec');
  return set;
}

/** A chain of stand-in entries over `start`, for the game-independent walk. */
function standIns(start: Uint8Array, from: number, n: number, seat = 0): Uint8Array[] {
  const out: Uint8Array[] = [];
  let prev = start;
  for (let i = 0; i < n; i++) {
    const b = encodeEntry(prev, { version: from + i, seat, origin: 0, command: bytes(i), state: fill(32, (j) => i + j) });
    out.push(b);
    prev = b.subarray(b.length - 32);
  }
  return out;
}

export function asyncLinkRecords(): RecordSet {
  const set = new RecordSet();
  const g = encodeGenesis(GEN_A);
  const startJson = (s: LinkStart): JsonObject => ('genesis' in s ? { genesis: hex(s.genesis) } : { version: s.head.version, hash: hex(s.head.hash), seatCount: s.seatCount });
  const walk = (name: string, s: LinkStart, entries: readonly Uint8Array[]): void => {
    const input: JsonObject = { op: 'walk', start: startJson(s), entries: entries.map(hex) };
    const w = linkWalk(s, entries);
    if (w.ok) set.add({ case: name, in: input, out: { verdicts: w.verdicts.map(variant), version: w.head.version, hash: hex(w.head.hash) } });
    else set.add({ case: name, in: input, out: 'reject', note: w.code === 'wire' ? chainNote(w.code, w.wire, w.reason) : variant(w.code) });
  };
  const expectRefusal = (name: string, s: LinkStart, entries: readonly Uint8Array[], code: string): void => {
    const w = linkWalk(s, entries);
    if (w.ok || w.code !== code) throw new GeneratorError('unexpected_verdict', `${name}: expected ${code}`);
    walk(name, s, entries);
  };
  const start: LinkStart = { genesis: g };
  const e = standIns(GH_A, 1, 3);
  walk('lnk-a', start, e);
  walk('lnk-b', start, [...e, e[1]!]);
  walk('lnk-c', start, [...e, e[2]!]);
  const high = fill(32, () => 0x5a);
  const last = standIns(high, MAX_CHAIN_VERSION - 1 + 1, 1);
  walk('lnk-d', { head: asyncHead(MAX_CHAIN_VERSION - 1, high), seatCount: 2 }, last);
  walk('lnk-e', { genesis: g }, standIns(GH_A, 1, 2, 1));
  walk('lnk-f', start, []);
  walk('lnk-g', start, [e[0]!, e[0]!, e[0]!]);
  walk('lnk-h', { head: asyncHead(2, e[1]!.subarray(e[1]!.length - 32)), seatCount: 2 }, [e[0]!, e[1]!, e[2]!]);
  walk('lnk-i', { head: asyncHead(MAX_CHAIN_VERSION, high), seatCount: 1 }, [encodeEntry(new Uint8Array(32), { version: 7, seat: 0, origin: 0, command: new Uint8Array(), state: new Uint8Array(32) })]);

  expectRefusal('lnk-r1', start, [e[1]!], 'gap');
  const flipped = e[1]!.slice();
  flipped[9] = flipped[9]! ^ 0x40;
  expectRefusal('lnk-r2', start, [e[0]!, flipped], 'hash_mismatch');
  const fork = encodeEntry(fill(32, () => 3), { version: 3, seat: 0, origin: 0, command: new Uint8Array(), state: new Uint8Array(32) });
  expectRefusal('lnk-r3', start, [...e, fork], 'hash_mismatch');
  const otherSession = encodeGenesis({ ...GEN_A, sessionId: fill(16, () => 0x77) });
  expectRefusal('lnk-r4', { genesis: otherSession }, [encodeEntry(GH_A, ENT_A)], 'hash_mismatch');
  expectRefusal('lnk-r5', start, [encodeEntry(GH_A, { ...ENT_A, seat: 2 })], 'seat_not_in_session');
  expectRefusal('lnk-r5-63', start, [encodeEntry(GH_A, { ...ENT_A, seat: 63 })], 'seat_not_in_session');
  expectRefusal('lnk-r8', start, [new Uint8Array()], 'wire');
  expectRefusal('lnk-r9', start, [concat(e[0]!, bytes(0))], 'wire');
  expectRefusal('lnk-r10', { head: asyncHead(MAX_CHAIN_VERSION - 1, high), seatCount: 2 }, [standIns(new Uint8Array(32), MAX_CHAIN_VERSION, 1)[0]!], 'hash_mismatch');
  // A link failure wins over a seat failure (§4.1's order).
  expectRefusal('lnk-r11', start, [encodeEntry(new Uint8Array(32), { ...ENT_A, seat: 9 })], 'hash_mismatch');

  // The append side, through a session on the real game.
  const exhausted = tttSnapshot(MAX_CHAIN_VERSION);
  const session = sessionFrom(exhausted);
  const refused = session.submit(0, { expectedVersion: MAX_CHAIN_VERSION, requestId: 'x', command: bytes(0) });
  if (refused.ok || refused.code !== 'chain_exhausted') throw new GeneratorError('unexpected_verdict', 'lnk-r6');
  set.add({ case: 'lnk-r6', in: { op: 'append', sessionId: hex(SID), seatCount: 2, snapshot: hex(exhausted), seat: 0, expectedVersion: MAX_CHAIN_VERSION, requestId: 'x', command: hex(bytes(0)) }, out: 'reject', note: 'ChainExhausted' });

  // TS only: a version no u32 holds, refused at the surface (AL.3).
  for (const [name, version, seatCount, expected] of [
    ['lnk-r7-2e32', 2 ** 32, 2, 'version_out_of_range'],
    ['lnk-r7-frac', 1.5, 2, 'version_out_of_range'],
    ['lnk-r7-neg', -1, 2, 'version_out_of_range'],
    ['lnk-r7-seats', 0, 999, 'seat_count_out_of_range'],
  ] as const) {
    let code = '';
    try {
      linkWalk({ head: { version, hash: high }, seatCount }, []);
    } catch (err) {
      if (err instanceof AsyncWireError) code = err.code;
      else throw err;
    }
    if (code !== expected) throw new GeneratorError('unexpected_verdict', name);
    set.add({ case: name, in: { op: 'head', version, hash: hex(high), seatCount }, out: 'reject', ts_only: true, note: variant(expected) });
  }
  return set;
}

const stateBytes = (s: Readonly<TicTacToeState>): Uint8Array => {
  const w = new ByteWriter();
  ticTacToe.serialize(s, w);
  return w.finish();
};

const INITIAL = stateBytes(ticTacToe.initial());
const TTT_GENESIS = encodeGenesis({ sessionId: SID, ruleId: TTT, seatCount: 2, params: new Uint8Array(), initialState: stateDigest(INITIAL) });
const TTT_GH = genesisHashOf(TTT_GENESIS);
const PREV = fill(32, () => 7);

function craftSnapshot(version: number, state: Uint8Array, o: { genesisHash?: Uint8Array; prev?: Uint8Array; committed?: Uint8Array; seat?: number } = {}): Uint8Array {
  const prev = o.prev ?? PREV;
  const entry = encodeEntry(prev, { version, seat: o.seat ?? 0, origin: 0, command: bytes(0), state: o.committed ?? stateDigest(state) });
  return encodeSnapshot({ genesisHash: o.genesisHash ?? TTT_GH, version, head: entry.subarray(entry.length - 32), headEntry: { prev, bytes: entry }, state });
}

/** A snapshot at `version` of a fresh board: the only public way to a high head. */
const tttSnapshot = (version: number): Uint8Array => craftSnapshot(version, INITIAL);

function sessionFrom(snapshot: Uint8Array, o: Partial<AsyncSessionOptions> = {}): AsyncSession<TicTacToeState, Move> {
  return AsyncSession.resume(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2, ...o }, snapshot);
}

export function asyncSnapshotRecords(): RecordSet {
  const set = new RecordSet();
  const accept = (name: string, b: Uint8Array): void => {
    const s = decodeSnapshot(b);
    if (hex(encodeSnapshot(s)) !== hex(b)) throw new GeneratorError('unexpected_verdict', `${name}: no round trip`);
    set.add({
      case: name,
      in: { op: 'decode', bytes: hex(b) },
      out: { genesisHash: hex(s.genesisHash), version: s.version, head: hex(s.head), ...(s.headEntry === undefined ? {} : { prev: hex(s.headEntry.prev), headEntry: hex(s.headEntry.bytes) }), state: hex(s.state) },
    });
  };
  const zero = encodeSnapshot({ genesisHash: TTT_GH, version: 0, head: TTT_GH, state: INITIAL });
  const three = craftSnapshot(3, INITIAL);
  accept('snp-a', zero);
  accept('snp-b', encodeSnapshot({ genesisHash: TTT_GH, version: 0, head: TTT_GH, state: new Uint8Array() }));
  accept('snp-c', three);
  accept('snp-d', craftSnapshot(MAX_CHAIN_VERSION, fill(127, (i) => i)));
  accept('snp-e', craftSnapshot(1, fill(128, (i) => i)));
  accept('snp-f', craftSnapshot(9, fill(16384, (i) => i)));
  // Decoding does not check the head entry: that is a chain verdict (async_chain).
  accept('snp-g', encodeSnapshot({ genesisHash: TTT_GH, version: 2, head: PREV, headEntry: { prev: PREV, bytes: new Uint8Array() }, state: INITIAL }));
  // The largest head entry, on a small state.
  const bigEntry = encodeEntry(PREV, { version: 2, seat: 0, origin: 0, command: new Uint8Array(4096), state: stateDigest(INITIAL) });
  const bigHead = bigEntry.subarray(bigEntry.length - 32);
  accept('snp-h', encodeSnapshot({ genesisHash: TTT_GH, version: 2, head: bigHead, headEntry: { prev: PREV, bytes: bigEntry }, state: INITIAL }));
  // The record maximum, exactly: zero fill, and `out` carries the state's digest, not its 2 MB of hex.
  const maxRecord = encodeSnapshot({ genesisHash: TTT_GH, version: 2, head: bigHead, headEntry: { prev: PREV, bytes: bigEntry }, state: new Uint8Array(1 << 20) });
  if (maxRecord.length !== SNAPSHOT_MAX_BYTES) throw new GeneratorError('unexpected_verdict', `snp-max: ${maxRecord.length} bytes`);
  const maxDecoded = decodeSnapshot(maxRecord);
  set.add({
    case: 'snp-max',
    in: { op: 'decode', digestState: true, bytes: hex(maxRecord) },
    out: { genesisHash: hex(maxDecoded.genesisHash), version: maxDecoded.version, head: hex(maxDecoded.head), prev: hex(PREV), headEntry: hex(bigEntry), stateDigest: hex(stateDigest(maxDecoded.state)) },
  });
  const refuse = (name: string, b: Uint8Array, expected: string): void => reject(set, name, { op: 'decode', bytes: hex(b) }, () => decodeSnapshot(b), expected);
  refuse('snp-r2', new Uint8Array(SNAPSHOT_MAX_BYTES + 1), 'TooLong');
  const at = (b: Uint8Array, i: number, ...v: number[]): Uint8Array => {
    const out = b.slice();
    out.set(v, i);
    return out;
  };
  refuse('snp-r1', new Uint8Array(), 'Empty');
  for (const f of [0, 2, 255]) refuse(`snp-r3-${f}`, at(zero, 0, f), 'UnsupportedFormat');
  for (const k of [0, 1, 3, 255]) refuse(`snp-r4-${k}`, at(zero, 1, k), 'UnexpectedKind');
  refuse('snp-r5-format', zero.subarray(0, 1), 'Codec');
  refuse('snp-r5-genesis', zero.subarray(0, 20), 'Codec');
  refuse('snp-r5-version', zero.subarray(0, 36), 'Codec');
  refuse('snp-r5-head', zero.subarray(0, 60), 'Codec');
  refuse('snp-r5-last', zero.subarray(0, zero.length - 1), 'Codec');
  refuse('snp-r5-prev', three.subarray(0, 80), 'Codec');
  // version > 0 needs what version 0 leaves out, so version 0's bytes with a version set are refused.
  refuse('snp-r6', at(zero, 34, 1), 'Codec');
  refuse('snp-r7', concat(zero, bytes(0)), 'Codec');
  refuse('snp-r8', concat(three, bytes(0)), 'Codec');
  // A state length over the cap, judged before its body; a non-canonical one; a head entry's too.
  refuse('snp-r9', concat(zero.subarray(0, 70), bytes(0x81, 0x80, 0x40)), 'Codec');
  refuse('snp-r10', concat(zero.subarray(0, 70), bytes(0x8b, 0x00), INITIAL), 'Codec');
  refuse('snp-r11', concat(three.subarray(0, 102), bytes(0xcb, 0x20)), 'Codec');
  // The same two lengths at their caps, so with no body they are truncated, not over.
  refuse('snp-r13', concat(zero.subarray(0, 70), bytes(0x80, 0x80, 0x40)), 'Codec');
  refuse('snp-r14', concat(three.subarray(0, 102), bytes(0xca, 0x20)), 'Codec');
  return set;
}

type ChainOp = { op: 'apply' | 'reset'; bytes: Uint8Array };
const apply = (b: Uint8Array): ChainOp => ({ op: 'apply', bytes: b });
const resetTo = (b: Uint8Array): ChainOp => ({ op: 'reset', bytes: b });

function played(moves: readonly number[]): { session: AsyncSession<TicTacToeState, Move>; entries: Uint8Array[] } {
  const session = new AsyncSession(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2 });
  const entries = moves.map((c, i) => {
    const r = session.submit(i % 2, { expectedVersion: i, requestId: `m${i}`, command: bytes(c) });
    if (!r.ok) throw new GeneratorError('unexpected_verdict', `move ${i}: ${r.code}`);
    return r.entry.bytes;
  });
  return { session, entries };
}

export function asyncChainRecords(): RecordSet {
  const set = new RecordSet();
  const row = (name: string, ops: readonly ChainOp[], o: { genesis?: Uint8Array; session?: Uint8Array; expectLast?: string; expect?: readonly string[] } = {}): void => {
    const genesis = o.genesis ?? TTT_GENESIS;
    const session = o.session ?? SID;
    const r = new AsyncReplica(ticTacToe, genesis, session);
    const results: Json[] = [];
    const seen: string[] = [];
    for (const op of ops) {
      if (op.op === 'apply') {
        const a = r.apply(op.bytes);
        const s = a.ok ? variant(a.applied) : variant(a.code);
        seen.push(s);
        results.push(a.ok ? s : { refused: chainNote(a.code, a.wire, a.reason) });
      } else {
        const a = r.reset(op.bytes);
        seen.push(a.ok ? 'Adopted' : variant(a.code));
        results.push(a.ok ? { adoptedFrom: a.from.version, adoptedTo: a.to.version, unverified: a.unverifiedEntries, wasUnusable: a.wasUnusable } : { refused: chainNote(a.code, a.wire, a.reason) });
      }
    }
    // A vector that did not reach its divergence proves nothing: the generator stops on it.
    if (o.expectLast !== undefined && seen.at(-1) !== o.expectLast) throw new GeneratorError('unexpected_verdict', `${name}: ended ${seen.at(-1)}, not ${o.expectLast}`);
    if (o.expect !== undefined && o.expect.join() !== seen.join()) throw new GeneratorError('unexpected_verdict', `${name}: saw ${seen.join()}, not ${o.expect.join()}`);
    set.add({
      case: name,
      in: { genesis: hex(genesis), session: hex(session), ops: ops.map((x) => ({ op: x.op, bytes: hex(x.bytes) })) },
      out: {
        results,
        version: r.head.version,
        hash: hex(r.head.hash),
        usable: r.isUsable,
        ...(r.isUsable ? { state: hex(stateBytes(r.state)) } : {}),
        counters: { applied: r.counters.applied, duplicateHead: r.counters.duplicateHead, stale: r.counters.stale, resets: r.counters.resets },
      },
    });
  };
  const construct = (name: string, genesis: Uint8Array, session: Uint8Array, expected: string): void =>
    reject(set, name, { genesis: hex(genesis), session: hex(session), ops: [] }, () => new AsyncReplica(ticTacToe, genesis, session), expected);

  // Honest play, to each end of the game.
  const win = played([4, 0, 8, 2, 6, 3, 1, 5, 7]);
  const x = played([0, 3, 1, 4, 2]);
  const draw = played([0, 1, 2, 4, 3, 5, 7, 6, 8]);
  row('chn-a', x.entries.map(apply), { expect: ['Applied', 'Applied', 'Applied', 'Applied', 'Applied'] });
  row('chn-b', draw.entries.map(apply));
  row('chn-c', win.entries.map(apply));
  row('chn-d', [apply(x.entries[0]!), apply(x.entries[0]!), apply(x.entries[1]!), apply(x.entries[0]!)], { expect: ['Applied', 'DuplicateHead', 'Applied', 'Stale'] });

  // A deadline default is a chain entry like any other; its origin is in the hash.
  const clock = { now: 500 };
  const d = new AsyncSession(ticTacToe, { now: () => clock.now, sessionId: SID, seatCount: 2, turnTimeoutMs: 1000 });
  clock.now = 1500;
  const dflt = d.update();
  if (!dflt.ok || dflt.entry === undefined) throw new GeneratorError('unexpected_verdict', 'the deadline entry');
  row('chn-e', [apply(dflt.entry.bytes)], { expectLast: 'Applied' });
  const flipOrigin = dflt.entry.bytes.slice();
  flipOrigin[7] = 0;
  row('chn-d-origin', [apply(flipOrigin)], { expectLast: 'HashMismatch' });

  // The genesis divergences.
  construct('chn-g-empty', new Uint8Array(), SID, 'Wire');
  construct('chn-g-session', TTT_GENESIS, fill(16, () => 9), 'SessionMismatch');
  construct('chn-g-rule', encodeGenesis({ sessionId: SID, ruleId: utf8('ttt2'), seatCount: 2, params: new Uint8Array(), initialState: stateDigest(INITIAL) }), SID, 'RuleMismatch');
  construct('chn-g-params', encodeGenesis({ sessionId: SID, ruleId: TTT, seatCount: 2, params: bytes(1), initialState: stateDigest(INITIAL) }), SID, 'ParamsRejected');
  construct('chn-g-state', encodeGenesis({ sessionId: SID, ruleId: TTT, seatCount: 2, params: new Uint8Array(), initialState: STATE9 }), SID, 'GenesisStateMismatch');
  // §4.1's order: each row is wrong from its check on, so a check moved earlier names the wrong one.
  const allWrong = (session: Uint8Array, ruleId: Uint8Array, params: Uint8Array): Uint8Array => encodeGenesis({ sessionId: session, ruleId, seatCount: 2, params, initialState: STATE9 });
  construct('chn-o-session-over-rule', allWrong(fill(16, () => 9), utf8('ttt2'), bytes(1)), SID, 'SessionMismatch');
  construct('chn-o-rule-over-params', allWrong(SID, utf8('ttt2'), bytes(1)), SID, 'RuleMismatch');
  construct('chn-o-params-over-state', allWrong(SID, TTT, bytes(1)), SID, 'ParamsRejected');

  // Every entry divergence, each after an honest prefix, then the honest entry to show nothing moved.
  const [e1, e2, e3] = x.entries as [Uint8Array, Uint8Array, Uint8Array];
  const h1 = e1.subarray(e1.length - 32);
  const fields2 = decodeEntry(e2);
  const forged = (f: Partial<EntryFields>): Uint8Array => encodeEntry(h1, { version: 2, seat: fields2.seat, origin: fields2.origin, command: fields2.command, state: fields2.state, ...f });
  const divergence = (name: string, bad: Uint8Array, expected: string): void =>
    row(name, [apply(e1), apply(bad), apply(e2), apply(e3)], { expect: ['Applied', expected, 'Applied', 'Applied'] });
  divergence('chn-x-wire-empty', new Uint8Array(), 'Wire');
  divergence('chn-x-wire-trailing', concat(e2, bytes(0)), 'Wire');
  divergence('chn-x-wire-kind', TTT_GENESIS, 'Wire');
  divergence('chn-x-gap', e3, 'Gap');
  const flip = e2.slice();
  flip[9] = flip[9]! ^ 1;
  divergence('chn-x-hash-command', flip, 'HashMismatch');
  const flipHash = e2.slice();
  flipHash[flipHash.length - 1] = flipHash.at(-1)! ^ 1;
  divergence('chn-x-hash-field', flipHash, 'HashMismatch');
  const flipState = e2.slice();
  flipState[10] = flipState[10]! ^ 1;
  divergence('chn-x-hash-state', flipState, 'HashMismatch');
  divergence('chn-x-hash-other-session', played2(), 'HashMismatch');
  divergence('chn-x-seat', forged({ seat: 2 }), 'SeatNotInSession');
  divergence('chn-x-seat-63', forged({ seat: 63 }), 'SeatNotInSession');
  divergence('chn-x-undecodable', forged({ command: bytes(9) }), 'CommandUndecodable');
  divergence('chn-x-undecodable-empty', forged({ command: new Uint8Array() }), 'CommandUndecodable');
  divergence('chn-x-undecodable-trailing', forged({ command: concat(fields2.command, bytes(0)) }), 'CommandUndecodable');
  divergence('chn-o-seat-over-command', forged({ seat: 2, command: bytes(9) }), 'SeatNotInSession');
  divergence('chn-o-undecodable-over-state', forged({ command: bytes(9), state: fill(32, () => 9) }), 'CommandUndecodable');
  divergence('chn-o-rejected-over-state', forged({ command: bytes(0), state: fill(32, () => 9) }), 'CommandRejected');
  divergence('chn-x-rejected-occupied', forged({ command: bytes(0) }), 'CommandRejected');
  divergence('chn-x-rejected-turn', forged({ seat: 0 }), 'CommandRejected');
  row('chn-x-head-fork', [apply(e1), apply(encodeEntry(fill(32, () => 3), decodeEntry(e1)))], { expect: ['Applied', 'HashMismatch'] });

  // StateMismatch: unusable until a snapshot, which reports it. It stays at its head.
  const wrong = forged({ state: fill(32, () => 9) });
  const snap = x.session.snapshot();
  row('chn-s-state', [apply(e1), apply(wrong)], { expect: ['Applied', 'StateMismatch'] });
  row('chn-s-unusable', [apply(e1), apply(wrong), apply(e2), apply(e1)], { expect: ['Applied', 'StateMismatch', 'Unusable', 'Unusable'] });
  row('chn-s-recover', [apply(e1), apply(wrong), resetTo(snap)], { expect: ['Applied', 'StateMismatch', 'Adopted'] });
  row('chn-s-recover-same-head', [apply(e1), apply(wrong), resetTo(played([0]).session.snapshot()), apply(e2)], { expect: ['Applied', 'StateMismatch', 'Adopted', 'Applied'] });

  // The snapshot's divergences, each from a usable replica at version 1, which each leaves as it was.
  const state5 = stateBytes(x.session.currentState);
  const e5 = x.entries[4]!;
  const prev4 = x.entries[3]!.subarray(x.entries[3]!.length - 32);
  const head5 = e5.subarray(e5.length - 32);
  const snapRefused = (name: string, bad: Uint8Array, expected: string): void =>
    row(name, [apply(e1), resetTo(bad), apply(e2)], { expect: ['Applied', expected, 'Applied'] });
  snapRefused('chn-p-wire-empty', new Uint8Array(), 'Wire');
  snapRefused('chn-p-wire-kind', e1, 'Wire');
  snapRefused('chn-p-wire-head-entry', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: head5, headEntry: { prev: prev4, bytes: new Uint8Array(3) }, state: state5 }), 'Wire');
  snapRefused('chn-p-session', craftSnapshot(5, state5, { genesisHash: fill(32, () => 1) }), 'SnapshotSessionMismatch');
  snapRefused('chn-p-behind', played([]).session.snapshot(), 'SnapshotBehindHead');
  // Another session's, and also behind the head: the session is checked first.
  row('chn-p-session-behind', [apply(e1), apply(e2), resetTo(craftSnapshot(1, state5, { genesisHash: fill(32, () => 1) })), apply(e3)], { expect: ['Applied', 'Applied', 'SnapshotSessionMismatch', 'Applied'] });
  snapRefused('chn-p-at-head-fork', craftSnapshot(1, state5), 'HashMismatch');
  snapRefused('chn-p-version', encodeSnapshot({ genesisHash: TTT_GH, version: 6, head: head5, headEntry: { prev: prev4, bytes: e5 }, state: state5 }), 'SnapshotHeadMismatch');
  snapRefused('chn-p-head', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: fill(32, () => 8), headEntry: { prev: prev4, bytes: e5 }, state: state5 }), 'SnapshotHeadMismatch');
  snapRefused('chn-p-prev', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: head5, headEntry: { prev: fill(32, () => 1), bytes: e5 }, state: state5 }), 'SnapshotHeadMismatch');
  snapRefused('chn-p-seat', craftSnapshot(5, state5, { seat: 2 }), 'SeatNotInSession');
  snapRefused('chn-p-trailing', craftSnapshot(5, concat(state5, bytes(0))), 'SnapshotStateUndecodable');
  snapRefused('chn-p-undecodable', craftSnapshot(5, concat(bytes(9), state5.subarray(1))), 'SnapshotStateUndecodable');
  snapRefused('chn-p-state', craftSnapshot(5, state5, { committed: fill(32, () => 1) }), 'SnapshotStateMismatch');
  snapRefused('chn-p-state-real-entry', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: head5, headEntry: { prev: prev4, bytes: e5 }, state: INITIAL }), 'SnapshotStateMismatch');
  // §4.3's order, A's clause in it: session, behind the head, at the head, one past it, the head entry
  // (decodes, then names its version and head and links), its seat, the state's codec, then its digest.
  // Each row is wrong from its check on. The re-serialization between those two cannot be reached with
  // tic-tac-toe, whose codec has one encoding per state: the crate test on a lax codec holds it.
  const undecodable = concat(bytes(9), state5.subarray(1));
  const junkEntry = { prev: fill(32, () => 1), bytes: new Uint8Array(3) };
  row('chn-o-behind-over-head-entry', [apply(e1), apply(e2), resetTo(encodeSnapshot({ genesisHash: TTT_GH, version: 1, head: head5, headEntry: junkEntry, state: undecodable })), apply(e3)], { expect: ['Applied', 'Applied', 'SnapshotBehindHead', 'Applied'] });
  snapRefused('chn-o-at-head-over-state', craftSnapshot(1, undecodable), 'HashMismatch');
  snapRefused('chn-o-link-over-head-entry', encodeSnapshot({ genesisHash: TTT_GH, version: 2, head: head5, headEntry: junkEntry, state: undecodable }), 'HashMismatch');
  snapRefused('chn-o-wire-over-state', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: head5, headEntry: junkEntry, state: undecodable }), 'Wire');
  snapRefused('chn-o-head-over-seat', encodeSnapshot({ genesisHash: TTT_GH, version: 6, head: head5, headEntry: { prev: prev4, bytes: encodeEntry(prev4, { version: 5, seat: 2, origin: 0, command: bytes(0), state: stateDigest(state5) }) }, state: state5 }), 'SnapshotHeadMismatch');
  snapRefused('chn-o-head-over-state', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: fill(32, () => 8), headEntry: { prev: prev4, bytes: e5 }, state: undecodable }), 'SnapshotHeadMismatch');
  snapRefused('chn-o-seat-over-state', craftSnapshot(5, undecodable, { seat: 2 }), 'SeatNotInSession');
  snapRefused('chn-o-undecodable-over-digest', craftSnapshot(5, undecodable, { committed: fill(32, () => 1) }), 'SnapshotStateUndecodable');
  // At version 0, the anchors are the genesis.
  row('chn-p-zero-head', [resetTo(encodeSnapshot({ genesisHash: TTT_GH, version: 0, head: fill(32, () => 8), state: INITIAL }))], { expect: ['HashMismatch'] });
  const mid = played([0, 3]);
  const nonInitial = stateBytes(played([0]).session.currentState);
  row('chn-p-zero-state', [resetTo(encodeSnapshot({ genesisHash: TTT_GH, version: 0, head: TTT_GH, state: nonInitial }))], { expect: ['SnapshotStateMismatch'] });
  // One past the head, the head entry must link over it; at version 1, over the genesis. Past that
  // nothing can be compared, so the row after these is adopted though it links over nothing here.
  snapRefused('chn-a-fork-head-plus-1', craftSnapshot(2, state5, { prev: fill(32, () => 9) }), 'HashMismatch');
  row('chn-a-fork-at-genesis', [resetTo(craftSnapshot(1, state5, { prev: fill(32, () => 9) }))], { expect: ['HashMismatch'] });
  row('chn-a-honest-head-plus-1', [apply(e1), resetTo(mid.session.snapshot()), apply(e3)], { expect: ['Applied', 'Adopted', 'Applied'] });
  row('chn-a-honest-at-genesis', [resetTo(played([0]).session.snapshot()), apply(e2)], { expect: ['Adopted', 'Applied'] });
  row('chn-a-head-plus-2', [apply(e1), resetTo(craftSnapshot(3, state5, { prev: fill(32, () => 9) }))], { expect: ['Applied', 'Adopted'] });
  // A decoder's reason, on each path up: a snapshot record, its head entry, a genesis.
  snapRefused('chn-w-reset-codec', snap.subarray(0, 40), 'Wire');
  snapRefused('chn-w-head-entry-codec', encodeSnapshot({ genesisHash: TTT_GH, version: 5, head: head5, headEntry: { prev: prev4, bytes: bytes(1, 1) }, state: state5 }), 'Wire');
  construct('chn-w-genesis-codec', TTT_GENESIS.subarray(0, 10), SID, 'Wire');
  // §4.3: at version 1 a replica at head 0 compares with its head first. Past that step, which only a
  // resume reaches (ses-c-resume-v1-seat), the wrong prev decides over the seat.
  row('chn-a-v1-seat', [resetTo(craftSnapshot(1, state5, { prev: fill(32, () => 9), seat: 2 }))], { expect: ['HashMismatch'] });
  // Adoption, forward, with the entries it did not verify reported; then the chain goes on.
  row('chn-p-adopt-forward', [resetTo(snap)], { expect: ['Adopted'] });
  row('chn-p-adopt-zero', [resetTo(played([]).session.snapshot()), apply(e1)], { expect: ['Adopted', 'Applied'] });
  return set;
}

/** Entry 2 of the same moves in another session: it cannot link. */
function played2(): Uint8Array {
  const other = new AsyncSession(ticTacToe, { now: () => 0, sessionId: fill(16, () => 0x44), seatCount: 2 });
  let last: Uint8Array = new Uint8Array();
  for (const [i, c] of [0, 3].entries()) {
    const r = other.submit(i, { expectedVersion: i, requestId: `m${i}`, command: bytes(c) });
    if (!r.ok) throw new GeneratorError('unexpected_verdict', 'played2');
    last = r.entry.bytes;
  }
  return last;
}

type SessionEvent =
  | { event: 'submit'; now: number; seat: number; expectedVersion: number; requestId: string; command: Uint8Array }
  | { event: 'update'; now: number }
  | { event: 'entries'; version: number; limit: number }
  | { event: 'snapshot' };

const sub = (now: number, seat: number, expectedVersion: number, requestId: string, command: number | Uint8Array): SessionEvent => ({ event: 'submit', now, seat, expectedVersion, requestId, command: typeof command === 'number' ? bytes(command) : command });
const upd = (now: number): SessionEvent => ({ event: 'update', now });

interface SessionConfig {
  start?: number;
  timeout?: number;
  remembered?: number;
  retained?: number;
  resume?: Uint8Array;
}

/**
 * The `async_log` fuzz target's seeds (fuzz/seeds/async_log): the arm's byte, then its input, under the
 * target's fixture: session id [7; 16], two seats, moves 4 and 0, so a replica at head 2. The crate test
 * `the_fuzz_seeds_reach_past_the_session_check` holds each to its bytes and its depth.
 */
export function asyncFuzzSeeds(): Map<string, Uint8Array> {
  const sessionId = fill(16, () => 7);
  const options = { now: () => 1, sessionId, seatCount: 2 };
  const seeds = new Map<string, Uint8Array>();
  const seed = (name: string, arm: number, b: Uint8Array): void => void seeds.set(name, concat(bytes(arm), b));
  const moved = (s: AsyncSession<TicTacToeState, Move>, moves: readonly number[]): Uint8Array[] =>
    moves.map((cell, i) => {
      const r = s.submit(i % 2, { expectedVersion: i, requestId: `m${i}`, command: bytes(cell) }, 2);
      if (!r.ok) throw new GeneratorError('unexpected_verdict', `a seed's move: ${r.code}`);
      return r.entry.bytes;
    });
  const s = new AsyncSession(ticTacToe, options);
  const genesis = s.genesisRecord;
  seed('genesis-a', 0, genesis);
  seed('genesis-max', 0, encodeGenesis({ sessionId, ruleId: fill(64, () => 1), seatCount: 64, params: fill(1024, () => 2), initialState: fill(32, () => 3) }));
  seed('snapshot-zero', 2, s.snapshot());
  const [first, , third] = moved(s, [4, 0, 8]) as [Uint8Array, Uint8Array, Uint8Array];
  seed('entry-a', 1, first);
  seed('chain-entry', 1, third);
  // A deadline default at head 2, instead of the third move.
  const timed = new AsyncSession(ticTacToe, { ...options, turnTimeoutMs: 1 });
  moved(timed, [4, 0]);
  const dflt = timed.update(1000);
  if (!dflt.ok || dflt.entry === undefined) throw new GeneratorError('unexpected_verdict', "a seed's default");
  seed('entry-origin', 1, dflt.entry.bytes);
  const three = s.snapshot();
  seed('snapshot-three', 2, three);
  seed('resume-three', 4, three);
  seed('command-legal', 3, bytes(0, 5));
  seed('command-out-of-range', 3, bytes(0, 9));
  seed('command-trailing', 3, bytes(0, 5, 0));
  // The latched arm's two branches: past every check to the state's codec, and adopted.
  seed('latched-refused', 5, craftSnapshot(4, fill(11, () => 9), { genesisHash: genesisHashOf(genesis) }));
  seed('latched-accepted', 5, three);
  return seeds;
}

export function asyncSessionRecords(): RecordSet {
  const set = new RecordSet();
  const row = (name: string, events: readonly SessionEvent[], cfg: SessionConfig, expect: readonly string[]): void => {
    const start = cfg.start ?? 0;
    const options: AsyncSessionOptions = {
      now: () => start,
      sessionId: SID,
      seatCount: 2,
      ...(cfg.timeout === undefined ? {} : { turnTimeoutMs: cfg.timeout }),
      ...(cfg.remembered === undefined ? {} : { maxRememberedPerSeat: cfg.remembered }),
      ...(cfg.retained === undefined ? {} : { maxRetainedEntries: cfg.retained }),
    };
    const s = cfg.resume === undefined ? new AsyncSession(ticTacToe, options) : AsyncSession.resume(ticTacToe, options, cfg.resume);
    const results: Json[] = [];
    const seen: string[] = [];
    const refused = (code: string, extra: JsonObject = {}): void => {
      seen.push(variant(code));
      results.push({ refused: variant(code), ...extra });
    };
    for (const ev of events) {
      switch (ev.event) {
        case 'submit': {
          const r: AsyncSubmitResult = s.submit(ev.seat, { expectedVersion: ev.expectedVersion, requestId: ev.requestId, command: ev.command }, ev.now);
          if (r.ok) {
            seen.push(r.duplicate ? 'Duplicate' : 'Appended');
            results.push({ [r.duplicate ? 'duplicate' : 'appended']: hex(r.entry.bytes) });
          } else if (r.code === 'conflict') refused(r.code, { head: r.head });
          else refused(r.code);
          break;
        }
        case 'update': {
          const r = s.update(ev.now);
          if (!r.ok) refused(r.code);
          else if (r.entry === undefined) {
            seen.push('Idle');
            results.push('idle');
          } else {
            seen.push('Default');
            results.push({ default: hex(r.entry.bytes) });
          }
          break;
        }
        case 'entries':
          try {
            const got = s.entriesSince(ev.version, ev.limit);
            seen.push(`Entries${got.length}`);
            results.push({ entries: got.map((e) => hex(e.bytes)) });
          } catch (err) {
            if (!(err instanceof AsyncSessionError)) throw err;
            refused(err.code);
          }
          break;
        case 'snapshot':
          seen.push('Snapshot');
          results.push({ snapshot: hex(s.snapshot()) });
          break;
      }
    }
    if (expect.join() !== seen.join()) throw new GeneratorError('unexpected_verdict', `${name}: saw ${seen.join()}, not ${expect.join()}`);
    const c = s.counters;
    set.add({
      case: name,
      in: {
        start,
        ...(cfg.timeout === undefined ? {} : { timeout: cfg.timeout }),
        ...(cfg.remembered === undefined ? {} : { remembered: cfg.remembered }),
        ...(cfg.retained === undefined ? {} : { retained: cfg.retained }),
        ...(cfg.resume === undefined ? {} : { resume: hex(cfg.resume) }),
        events: events.map((e) => (e.event === 'submit' ? { ...e, command: hex(e.command) } : e)),
      },
      out: {
        results,
        genesis: hex(s.genesisRecord),
        version: s.head.version,
        hash: hex(s.head.hash),
        state: hex(stateBytes(s.currentState)),
        counters: { appended: c.appended, duplicates: c.duplicates, deadlineDefaults: c.deadlineDefaults, deadlineNoAction: c.deadlineNoAction, deadlineRefused: c.deadlineRefused, requestsEvicted: c.requestsEvicted },
      },
    });
  };

  row('ses-a', [sub(1, 0, 0, 'a', 0), sub(2, 1, 1, 'b', 3), sub(3, 0, 2, 'c', 1), sub(4, 1, 3, 'd', 4), sub(5, 0, 4, 'e', 2)], {}, ['Appended', 'Appended', 'Appended', 'Appended', 'Appended']);
  // The CAS: a stale and a future expected head; neither records its id, so the id then goes through.
  row('ses-cas', [sub(1, 0, 0, 'a', 0), sub(2, 1, 0, 'b', 3), sub(3, 1, 9, 'b', 3), sub(4, 1, 1, 'b', 3)], {}, ['Appended', 'Conflict', 'Conflict', 'Appended']);
  // A retry: at a stale expected head, and after the head moved.
  row('ses-dup', [sub(1, 0, 0, 'a', 0), sub(2, 0, 0, 'a', 0), sub(3, 1, 1, 'b', 3), sub(4, 0, 0, 'a', 0), sub(5, 1, 1, 'b', 3)], {}, ['Appended', 'Duplicate', 'Appended', 'Duplicate', 'Duplicate']);
  // The same id is another seat's own action, and a reuse for another command is refused.
  row('ses-seats', [sub(1, 0, 0, 'same', 0), sub(2, 1, 1, 'same', 3), sub(3, 0, 2, 'same', 0), sub(4, 1, 2, 'same', 3)], {}, ['Appended', 'Appended', 'Duplicate', 'Duplicate']);
  row('ses-reuse', [sub(1, 0, 0, 'a', 0), sub(2, 0, 1, 'a', 1)], {}, ['Appended', 'RequestIdReused']);
  row('ses-seat', [sub(1, 2, 0, 'a', 0), sub(2, 63, 0, 'a', 0), sub(3, 0, 0, 'a', 0)], {}, ['SeatNotInSession', 'SeatNotInSession', 'Appended']);
  row('ses-invalid', [sub(1, 1, 0, 'a', 0), sub(2, 0, 0, 'b', 4), sub(3, 1, 1, 'c', 4), sub(4, 1, 1, 'c', 0)], {}, ['Invalid', 'Appended', 'Invalid', 'Appended']);
  row('ses-undecodable', [sub(1, 0, 0, 'a', 9), sub(2, 0, 0, 'a', new Uint8Array()), sub(3, 0, 0, 'a', bytes(0, 0)), sub(4, 0, 0, 'a', 0)], {}, ['CommandUndecodable', 'CommandUndecodable', 'CommandUndecodable', 'Appended']);
  row('ses-too-large', [sub(1, 0, 0, 'a', new Uint8Array(4097)), sub(2, 0, 0, 'a', new Uint8Array(4096)), sub(3, 0, 0, 'a', 0)], {}, ['CommandTooLarge', 'CommandUndecodable', 'Appended']);
  row('ses-request-id', [sub(1, 0, 0, '', 0), sub(2, 0, 0, 'x'.repeat(65), 0), sub(3, 0, 0, 'x'.repeat(64), 0)], {}, ['RequestIdInvalid', 'RequestIdInvalid', 'Appended']);

  // Deadlines, from a non-zero start, at their exact boundaries.
  for (const start of [0, 1, 1_000_000]) {
    row(`ses-deadline-${start}`, [upd(start + 999), upd(start + 1000), upd(start + 1999), upd(start + 2000), sub(start + 2500, 0, 2, 'a', 4), upd(start + 3499), upd(start + 3500)], { start, timeout: 1000 }, ['Idle', 'Default', 'Idle', 'Default', 'Appended', 'Idle', 'Default']);
  }
  // A refused submit moves no deadline; a late update takes the deadline from its own now.
  row('ses-deadline-refused', [sub(900, 1, 0, 'a', 0), sub(950, 0, 7, 'b', 0), sub(960, 0, 0, 'b', 9), upd(1000)], { timeout: 1000 }, ['Invalid', 'Conflict', 'CommandUndecodable', 'Default']);
  row('ses-deadline-late', [upd(5000), upd(5999), upd(6000)], { timeout: 1000 }, ['Default', 'Idle', 'Default']);
  // A duplicate moves no deadline.
  row('ses-deadline-duplicate', [sub(100, 0, 0, 'a', 0), sub(1000, 0, 0, 'a', 0), upd(1099), upd(1100)], { timeout: 1000 }, ['Appended', 'Duplicate', 'Idle', 'Default']);
  // A duplicate records its now, and its deadline stays.
  row('ses-duplicate-clock', [sub(100, 0, 0, 'a', 0), sub(1000, 0, 0, 'a', 0), upd(999), upd(1100)], { timeout: 1000 }, ['Appended', 'Duplicate', 'TimeBackward', 'Default']);
  // No default once the game is over: counted, and the deadline moves on.
  row('ses-deadline-none', [sub(1, 0, 0, 'a', 0), sub(2, 1, 1, 'b', 3), sub(3, 0, 2, 'c', 1), sub(4, 1, 3, 'd', 4), sub(5, 0, 4, 'e', 2), upd(1004), upd(1005), upd(1004), upd(1005), upd(2004), upd(2005)], { timeout: 1000 }, ['Appended', 'Appended', 'Appended', 'Appended', 'Appended', 'Idle', 'Idle', 'TimeBackward', 'Idle', 'Idle', 'Idle']);
  // Without a timeout, nothing is ever due.
  row('ses-deadline-off', [upd(1_000_000_000)], {}, ['Idle']);
  // Time: backward is refused, and a refusal does not advance the clock.
  row('ses-time', [sub(100, 0, 0, 'a', 0), sub(99, 1, 1, 'b', 3), upd(99), sub(500, 1, 0, 'b', 3), upd(101), upd(100), sub(102, 1, 1, 'b', 3)], { start: 50 }, ['Appended', 'TimeBackward', 'TimeBackward', 'Conflict', 'Idle', 'TimeBackward', 'Appended']);

  // One seat's flood evicts only its own ids.
  row('ses-evict', [sub(1, 1, 0, 'mine', 0), sub(2, 0, 1, 'f0', 3), sub(3, 0, 2, 'f1', 4), sub(4, 0, 3, 'f2', 5), sub(5, 1, 0, 'mine', 0), sub(6, 0, 1, 'f0', 3), sub(7, 0, 3, 'f2', 5)], { remembered: 2 }, ['Invalid', 'Conflict', 'Conflict', 'Conflict', 'Invalid', 'Conflict', 'Conflict']);
  row('ses-evict-seats', [sub(1, 0, 0, 's', 0), sub(2, 1, 1, 'mine', 3), sub(3, 0, 2, 'f0', 1), sub(4, 1, 3, 'x', 4), sub(5, 0, 4, 'f1', 6), sub(6, 1, 1, 'mine', 3), sub(7, 0, 0, 's', 0), sub(8, 0, 2, 'f0', 1)], { remembered: 2 }, ['Appended', 'Appended', 'Appended', 'Appended', 'Appended', 'Duplicate', 'Conflict', 'Duplicate']);

  // entriesSince and retention.
  const ents = (version: number, limit: number): SessionEvent => ({ event: 'entries', version, limit });
  const three = [sub(1, 0, 0, 'a', 0), sub(2, 1, 1, 'b', 3), sub(3, 0, 2, 'c', 1)];
  row('ses-entries', [...three, ents(0, 256), ents(1, 1), ents(3, 256), ents(4, 256), ents(0, 0), ents(0, 1025), ents(0, 1024)], {}, ['Appended', 'Appended', 'Appended', 'Entries3', 'Entries1', 'Entries0', 'VersionAhead', 'LimitInvalid', 'LimitInvalid', 'Entries3']);
  row('ses-retained', [...three, ents(1, 256), ents(0, 256), ents(3, 256), sub(9, 0, 0, 'a', 0)], { retained: 2 }, ['Appended', 'Appended', 'Appended', 'Entries2', 'EntriesPruned', 'Entries0', 'Duplicate']);

  // Snapshots, and the chain's end through the only public road to it.
  row('ses-snapshot', [{ event: 'snapshot' }, ...three, { event: 'snapshot' }], {}, ['Snapshot', 'Appended', 'Appended', 'Appended', 'Snapshot']);
  row('ses-end', [sub(1, 0, MAX_CHAIN_VERSION - 1, 'last', 0), sub(2, 1, MAX_CHAIN_VERSION, 'next', 3), sub(3, 1, 0, 'next', 3), sub(4, 0, MAX_CHAIN_VERSION - 1, 'last', 0), upd(9000)], { resume: tttSnapshot(MAX_CHAIN_VERSION - 1), timeout: 1000 }, ['Appended', 'ChainExhausted', 'ChainExhausted', 'Duplicate', 'ChainExhausted']);
  // A resume's first deadline is its now + the timeout, from a non-zero now, either side of it.
  row('ses-resume-deadline', [upd(999_999), upd(1_000_999), upd(1_001_000)], { start: 1_000_000, resume: tttSnapshot(7), timeout: 1000 }, ['TimeBackward', 'Idle', 'Default']);
  // A resumed session's snapshot, before any append, is the one it resumed from.
  row('ses-resume-snapshot', [{ event: 'snapshot' }], { resume: tttSnapshot(7) }, ['Snapshot']);
  // A refusal moves no clock: the next call may be earlier than the refused one.
  row('ses-reuse-clock', [sub(100, 0, 0, 'a', 0), sub(1000, 0, 1, 'a', 1), upd(999)], { timeout: 2000 }, ['Appended', 'RequestIdReused', 'Idle']);
  row('ses-exhausted-clock', [upd(1500), upd(1400)], { resume: tttSnapshot(MAX_CHAIN_VERSION), timeout: 1000 }, ['ChainExhausted', 'ChainExhausted']);
  row('ses-resume-v1', [sub(1, 0, 1, 'a', 0)], { resume: craftSnapshot(1, INITIAL, { prev: TTT_GH }) }, ['Appended']);
  row('ses-resume', [sub(1, 0, 7, 'a', 0), ents(7, 256), ents(8, 256), ents(6, 256)], { resume: tttSnapshot(7) }, ['Appended', 'Entries1', 'Entries0', 'EntriesPruned']);

  // Construction refusals.
  const options = { now: () => 0, sessionId: SID, seatCount: 2 };
  reject(set, 'ses-c-params', { start: 0, params: hex(bytes(1)), events: [] }, () => new AsyncSession(ticTacToe, { ...options, params: bytes(1) }), 'ParamsRejected');
  for (const [name, snap] of [
    ['ses-c-resume-empty', new Uint8Array()],
    ['ses-c-resume-codec', tttSnapshot(3).subarray(0, 40)],
    ['ses-c-resume-head-entry-codec', encodeSnapshot({ genesisHash: TTT_GH, version: 3, head: PREV, headEntry: { prev: PREV, bytes: bytes(1, 1) }, state: INITIAL })],
    ['ses-c-resume-v1-seat', craftSnapshot(1, INITIAL, { prev: fill(32, () => 9), seat: 2 })],
    ['ses-c-resume-v1-prev', craftSnapshot(1, INITIAL, { prev: fill(32, () => 9) })],
    ['ses-c-resume-zero-head', encodeSnapshot({ genesisHash: TTT_GH, version: 0, head: fill(32, () => 8), state: INITIAL })],
    ['ses-c-resume-session', craftSnapshot(3, INITIAL, { genesisHash: fill(32, () => 1) })],
    ['ses-c-resume-state', craftSnapshot(3, INITIAL, { committed: fill(32, () => 1) })],
    ['ses-c-resume-trailing', craftSnapshot(3, concat(INITIAL, bytes(0)))],
  ] as const) {
    reject(set, name, { start: 0, resume: hex(snap), events: [] }, () => AsyncSession.resume(ticTacToe, options, snap), 'ResumeRefused');
  }
  return set;
}
