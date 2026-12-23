import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import {
  ASYNC_FORMAT,
  asyncDigest,
  AsyncWireError,
  decodeEntry,
  decodeGenesis,
  decodeSnapshot,
  encodeEntry,
  encodeGenesis,
  encodeSnapshot,
  ENTRY_MAX_BYTES,
  GENESIS_MAX_BYTES,
  genesisHashOf,
  KIND_ENTRY,
  MAX_CHAIN_VERSION,
  SNAPSHOT_MAX_BYTES,
  stateDigest,
  TAG_ENTRY,
  TAG_GENESIS,
  TAG_STATE,
} from '../src/async/records.ts';
import * as chainModule from '../src/async/chain.ts';
import { AsyncChainError, asyncHead, AsyncReplica, linkWalk, verifySnapshot, type AsyncGame } from '../src/async/chain.ts';
import { AsyncSession, AsyncSessionError, MAX_ENTRIES_PAGE, type AsyncSessionOptions, type AsyncSubmission } from '../src/async/session.ts';
import { ticTacToe, type Move, type TicTacToeState } from '../examples/tictactoe.ts';

const SID = Uint8Array.from({ length: 16 }, (_, i) => i);
const OTHER_SID = Uint8Array.from({ length: 16 }, (_, i) => 255 - i);
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const unhex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s.replaceAll(' ', ''), 'hex'));
const cell = (n: number): Uint8Array => Uint8Array.of(n);
const wireCode = (code: string) => (e: unknown): boolean => e instanceof AsyncWireError && e.code === code;
const chainCode = (code: string) => (e: unknown): boolean => e instanceof AsyncChainError && e.code === code;
const sessionCode = (code: string) => (e: unknown): boolean => e instanceof AsyncSessionError && e.code === code;

function setup(o: Partial<AsyncSessionOptions> = {}, start = 0) {
  const clock = { now: start };
  const session = new AsyncSession(ticTacToe, { now: () => clock.now, sessionId: SID, seatCount: 2, turnTimeoutMs: 60_000, ...o });
  return { clock, session };
}

/** Plays moves as alternating seats and returns the records. */
function play(session: AsyncSession<TicTacToeState, Move>, moves: readonly number[]): Uint8Array[] {
  return moves.map((c, i) => {
    const r = session.submit(i % 2, { expectedVersion: session.currentVersion, requestId: `m${session.currentVersion}`, command: cell(c) });
    assert.ok(r.ok, JSON.stringify(r));
    return r.entry.bytes;
  });
}

const replicaOf = (s: AsyncSession<TicTacToeState, Move>) => new AsyncReplica(ticTacToe, s.genesisRecord, SID);
const stateBytes = (s: Readonly<TicTacToeState>): Uint8Array => {
  const w = new ByteWriter();
  ticTacToe.serialize(s, w);
  return w.finish();
};

/** A snapshot at `version`, on a linking head entry over `prev`, with the bytes `state` as stated. */
function craftSnapshot(genesisHash: Uint8Array, version: number, state: Uint8Array, opts: { prev?: Uint8Array; committed?: Uint8Array; seat?: number } = {}): Uint8Array {
  const prev = opts.prev ?? new Uint8Array(32).fill(7);
  const bytes = encodeEntry(prev, { version, seat: opts.seat ?? 0, origin: 0, command: cell(0), state: opts.committed ?? stateDigest(state) });
  return encodeSnapshot({ genesisHash, version, head: bytes.subarray(bytes.length - 32), headEntry: { prev, bytes }, state });
}

/** splitmix64, as M1's property tests. */
function splitmix(seed: bigint): () => number {
  let x = seed;
  return () => {
    x = (x + 0x9e3779b97f4a7c15n) & 0xffffffffffffffffn;
    let z = x;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffffffffffffffffn;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffffffffffffffffn;
    return Number((z ^ (z >> 31n)) & 0xffffffffn);
  };
}

/** A game with no rules, to reach the bounds. */
function openGame(extra: Partial<AsyncGame<number, number>> = {}): AsyncGame<number, number> {
  return {
    ruleId: cell(1),
    params: ticTacToe.params,
    command: { encode: (w, v) => void w.u8(v), decode: (r) => r.u8(), equals: (x, y) => x === y },
    initial: () => 0,
    validate: () => null,
    apply: () => {},
    serialize: (s, w) => void w.u8(s),
    deserialize: (r) => r.u8(),
    ...extra,
  };
}

describe('async records (AL.2 to AL.8)', () => {
  const genesisHex = '0100 000102030405060708090a0b0c0d0e0f 0474747431 02 00 5290026f2f1c73d59f87b5e2fc7d60d8252370de2f6be6388b425b01220b27ae';
  const entryHex = '0101 01000000 00 00 0104 6c778b37f377b8f10fa5bf7f205e859de74afc4f00075c651756e86bf628e200 f2ba02c99bcecb914f97a009eddc1e6bcf057c12cb94541596daf07e30cb0530';

  test('AL.8: the worked example, byte for byte', () => {
    assert.equal(hexOf(asyncDigest(TAG_STATE)), 'f99b2657da7c77a8e4e432dce5d4ea5198f2f60ec8cf3d238deb433edc5cdbee');
    assert.equal(hexOf(asyncDigest(TAG_GENESIS)), 'e2341d72e12b21c6fa3f044636baed9c02fe8d9778ac9f84b9017fa4bba9c640');
    assert.equal(hexOf(asyncDigest(TAG_ENTRY)), '75987e5ddbbbfc4c568cb967ce0691061314c557415c77b7e9e61e5675c3dff2');
    const initialState = stateDigest(new Uint8Array(9));
    const genesis = encodeGenesis({ sessionId: SID, ruleId: new TextEncoder().encode('ttt1'), seatCount: 2, params: new Uint8Array(), initialState });
    assert.equal(hexOf(genesis), genesisHex.replaceAll(' ', ''));
    const gh = genesisHashOf(genesis);
    assert.equal(hexOf(gh), 'cae3967c57a41857286dcdac06ba3fa87513fbb898d478f892908bfea3c5e027');
    const after = new Uint8Array(9);
    after[4] = 1;
    const entry = encodeEntry(gh, { version: 1, seat: 0, origin: 0, command: cell(4), state: stateDigest(after) });
    assert.equal(hexOf(entry), entryHex.replaceAll(' ', ''));
    assert.deepEqual(decodeGenesis(genesis).initialState, initialState);
    assert.equal(decodeEntry(entry).version, 1);
  });

  test('T2: each domain gives another digest over the same bytes', () => {
    const m = new Uint8Array(32).fill(0xab);
    const three = [TAG_STATE, TAG_GENESIS, TAG_ENTRY].map((t) => hexOf(asyncDigest(t, m)));
    assert.equal(new Set(three).size, 3);
  });

  test('T3, T4: a record starts with format and kind and has one fixed u32 version', () => {
    const e = encodeEntry(new Uint8Array(32), { version: 0x01020304, seat: 0, origin: 0, command: new Uint8Array(), state: new Uint8Array(32) });
    assert.deepEqual([...e.subarray(0, 6)], [ASYNC_FORMAT, KIND_ENTRY, 4, 3, 2, 1]);
  });

  const entry = unhex(entryHex);
  const genesis = unhex(genesisHex);
  const patch = (b: Uint8Array, at: number, ...v: number[]): Uint8Array => {
    const out = b.slice();
    out.set(v, at);
    return out;
  };
  const noState = new Uint8Array(32);
  const empty = new Uint8Array();
  const cases: readonly [string, () => unknown, string][] = [
    ['genesis empty', () => decodeGenesis(empty), 'empty'],
    ['genesis too long', () => decodeGenesis(new Uint8Array(GENESIS_MAX_BYTES + 1)), 'too_long'],
    ['genesis format 0, an all-zero page', () => decodeGenesis(new Uint8Array(57)), 'unsupported_format'],
    ['genesis format 2', () => decodeGenesis(patch(genesis, 0, 2)), 'unsupported_format'],
    ['genesis kind 1', () => decodeGenesis(patch(genesis, 1, 1)), 'unexpected_kind'],
    ['genesis kind 2, the snapshot', () => decodeGenesis(patch(genesis, 1, 2)), 'unexpected_kind'],
    ['genesis truncated after the format', () => decodeGenesis(genesis.subarray(0, 1)), 'codec'],
    ['genesis one byte short', () => decodeGenesis(genesis.subarray(0, genesis.length - 1)), 'codec'],
    ['genesis ruleId empty', () => decodeGenesis(patch(genesis, 18, 0)), 'empty_rule_id'],
    ['genesis ruleId over its cap', () => decodeGenesis(patch(genesis, 18, 65)), 'codec'],
    ['genesis seatCount 0', () => decodeGenesis(patch(genesis, 23, 0)), 'seat_count_out_of_range'],
    ['genesis seatCount 65', () => decodeGenesis(patch(genesis, 23, 65)), 'seat_count_out_of_range'],
    ['genesis trailing byte', () => decodeGenesis(Uint8Array.of(...genesis, 0)), 'codec'],
    ['entry empty', () => decodeEntry(empty), 'empty'],
    ['entry too long', () => decodeEntry(new Uint8Array(ENTRY_MAX_BYTES + 1)), 'too_long'],
    ['entry format 255', () => decodeEntry(patch(entry, 0, 255)), 'unsupported_format'],
    ['entry kind 0', () => decodeEntry(patch(entry, 1, 0)), 'unexpected_kind'],
    ['T5: entry version 0', () => decodeEntry(patch(entry, 2, 0, 0, 0, 0)), 'version_zero'],
    ['T5: entry seat 64', () => decodeEntry(patch(entry, 6, 64)), 'seat_out_of_range'],
    ['entry origin 2', () => decodeEntry(patch(entry, 7, 2)), 'unknown_origin'],
    ['entry truncated inside the version', () => decodeEntry(entry.subarray(0, 4)), 'codec'],
    ['entry one byte short', () => decodeEntry(entry.subarray(0, entry.length - 1)), 'codec'],
    ['T6: entry trailing byte', () => decodeEntry(Uint8Array.of(...entry, 0)), 'codec'],
    ['snapshot empty', () => decodeSnapshot(empty), 'empty'],
    ['snapshot too long', () => decodeSnapshot(new Uint8Array(SNAPSHOT_MAX_BYTES + 1)), 'too_long'],
    ['snapshot kind 1', () => decodeSnapshot(entry), 'unexpected_kind'],
    ['encode: version 2^32', () => encodeEntry(noState, { version: 2 ** 32, seat: 0, origin: 0, command: empty, state: noState }), 'version_out_of_range'],
    ['encode: version 1.5', () => encodeEntry(noState, { version: 1.5, seat: 0, origin: 0, command: empty, state: noState }), 'version_out_of_range'],
    ['encode: version 0', () => encodeEntry(noState, { version: 0, seat: 0, origin: 0, command: empty, state: noState }), 'version_zero'],
    ['encode: seat 64', () => encodeEntry(noState, { version: 1, seat: 64, origin: 0, command: empty, state: noState }), 'seat_out_of_range'],
    ['encode: origin 2', () => encodeEntry(noState, { version: 1, seat: 0, origin: 2 as 0, command: empty, state: noState }), 'unknown_origin'],
    ['encode: a command of 4097', () => encodeEntry(noState, { version: 1, seat: 0, origin: 0, command: new Uint8Array(4097), state: noState }), 'codec'],
    ['encode: a ruleId of 0', () => encodeGenesis({ sessionId: SID, ruleId: empty, seatCount: 1, params: empty, initialState: noState }), 'empty_rule_id'],
    ['encode: seatCount 65', () => encodeGenesis({ sessionId: SID, ruleId: cell(1), seatCount: 65, params: empty, initialState: noState }), 'seat_count_out_of_range'],
    ['encode: a snapshot at 0 with a head entry', () => encodeSnapshot({ genesisHash: noState, version: 0, head: noState, headEntry: { prev: noState, bytes: entry }, state: empty }), 'codec'],
    ['encode: a snapshot at 1 without one', () => encodeSnapshot({ genesisHash: noState, version: 1, head: noState, state: empty }), 'codec'],
    ['encode: a snapshot state over its cap', () => encodeSnapshot({ genesisHash: noState, version: 0, head: noState, state: new Uint8Array((1 << 20) + 1) }), 'codec'],
  ];
  for (const [name, f, code] of cases) test(`refuses: ${name} (${code})`, () => assert.throws(f, wireCode(code)));

  const reasons: readonly [string, () => unknown, string][] = [
    ['the input ends', () => decodeEntry(entry.subarray(0, 4)), 'truncated'],
    ['a length over its cap, with no body', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 8), 0x81, 0x20)), 'over_maximum'],
    ['a length at its cap, with no body', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 8), 0x80, 0x20)), 'truncated'],
    ['a varU of 2^32', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 6), 0x80, 0x80, 0x80, 0x80, 0x10)), 'out_of_range'],
    ['a varU of 6 bytes', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 6), 0x80, 0x80, 0x80, 0x80, 0x80, 0)), 'non_canonical_varint'],
    ['an over-long varU', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 6), 0x80, 0x00)), 'non_canonical_varint'],
    ['an over-long 5-byte varU', () => decodeEntry(Uint8Array.of(...entry.subarray(0, 6), 0x80, 0x80, 0x80, 0x80, 0x00)), 'non_canonical_varint'],
    ['trailing bytes', () => decodeEntry(Uint8Array.of(...entry, 0)), 'trailing_bytes'],
  ];
  for (const [name, f, reason] of reasons) test(`a codec refusal says why: ${name} (${reason})`, () => assert.throws(f, (e) => e instanceof AsyncWireError && e.code === 'codec' && e.reason === reason));

  test('a seat of 2^32 - 1 is a value, and refused as a seat', () => {
    assert.throws(() => decodeEntry(Uint8Array.of(...entry.subarray(0, 6), 0xff, 0xff, 0xff, 0xff, 0x0f, ...entry.subarray(7))), wireCode('seat_out_of_range'));
  });

  test('property: on random and mutated bytes, every decoder returns or throws only its typed error', () => {
    const rnd = splitmix(25n);
    const samples = [genesis, entry, encodeSnapshot({ genesisHash: noState, version: 0, head: noState, state: new Uint8Array(11) }), craftSnapshot(noState, 3, new Uint8Array(11))];
    let accepted = 0;
    let refused = 0;
    for (let i = 0; i < 20_000; i++) {
      let input: Uint8Array;
      if (i % 2 === 0) {
        input = Uint8Array.from({ length: rnd() % 200 }, () => rnd() & 0xff);
        if (input.length > 1 && i % 4 === 0) {
          input[0] = 1;
          input[1] = rnd() % 3;
        }
      } else {
        input = samples[rnd() % samples.length]!.slice();
        for (let m = 0, n = 1 + (rnd() % 3); m < n; m++) input[rnd() % input.length] = rnd() & 0xff;
      }
      for (const dec of [decodeGenesis, decodeEntry, decodeSnapshot]) {
        try {
          dec(input);
          accepted++;
        } catch (e) {
          assert.ok(e instanceof AsyncWireError, String(e));
          refused++;
        }
      }
    }
    // A property that accepted nothing, or refused nothing, read nothing.
    assert.ok(accepted > 100 && refused > 1000, `accepted=${accepted} refused=${refused}`);
  });
});

describe('the replica (async-log.md §4.1)', () => {
  test("T1: the genesis commits to the session, so one game's same moves are two chains", () => {
    const a = setup().session;
    const b = setup({ sessionId: OTHER_SID }).session;
    const ea = play(a, [4, 0]);
    const eb = play(b, [4, 0]);
    assert.notEqual(hexOf(ea[0]!), hexOf(eb[0]!));
    const r = replicaOf(a);
    assert.notEqual(hexOf(r.head.hash), hexOf(new Uint8Array(32)));
    assert.deepEqual(r.apply(eb[0]!), { ok: false, code: 'hash_mismatch' });
    assert.deepEqual(r.apply(ea[0]!), { ok: true, applied: 'applied' });
  });

  function withParams(g: Uint8Array, params: Uint8Array): Uint8Array {
    return encodeGenesis({ ...decodeGenesis(g), params });
  }

  test('genesis: each refusal, in its order', () => {
    const { session } = setup();
    const g = session.genesisRecord;
    assert.throws(() => new AsyncReplica(ticTacToe, new Uint8Array(), SID), (e) => e instanceof AsyncChainError && e.code === 'wire' && e.wire === 'empty');
    assert.throws(() => new AsyncReplica(ticTacToe, g, OTHER_SID), chainCode('session_mismatch'));
    assert.throws(() => new AsyncReplica({ ...ticTacToe, ruleId: cell(1) }, g, SID), chainCode('rule_mismatch'));
    assert.throws(() => new AsyncReplica(ticTacToe, withParams(g, cell(1)), SID), chainCode('params_rejected'));
    const refusing = { ...ticTacToe, initial: (): TicTacToeState => { throw new ProtocolError('no'); } };
    assert.throws(() => new AsyncReplica(refusing, g, SID), chainCode('params_rejected'));
    const otherStart: typeof ticTacToe = { ...ticTacToe, initial: () => ({ ...ticTacToe.initial(), turn: 1 }) };
    assert.throws(() => new AsyncReplica(otherStart, g, SID), chainCode('genesis_state_mismatch'));
    // Session first, then rules: both wrong reports the session.
    assert.throws(() => new AsyncReplica({ ...ticTacToe, ruleId: cell(1) }, g, OTHER_SID), chainCode('session_mismatch'));
  });

  function flipCommand(rec: Uint8Array): Uint8Array {
    const out = rec.slice();
    out[9] = (out[9]! + 1) % 9;
    return out;
  }

  test('each entry refusal changes nothing, and every divergence kind is reported', () => {
    const { session } = setup();
    const entries = play(session, [4, 0, 8]);
    const r = replicaOf(session);
    assert.deepEqual(r.apply(entries[0]!), { ok: true, applied: 'applied' });
    const snap = () => ({ head: r.head, state: hexOf(stateBytes(r.state)), counters: { ...r.counters } });
    const before = snap();
    const prev = r.head.hash;
    const v2 = (fields: Partial<{ seat: number; command: Uint8Array; state: Uint8Array }>): Uint8Array =>
      encodeEntry(prev, { version: 2, seat: 1, origin: 0, command: cell(0), state: decodeEntry(entries[1]!).state, ...fields });
    const refusals: readonly [Uint8Array, string, string?][] = [
      [new Uint8Array(), 'wire', 'empty'],
      [entries[2]!, 'gap'],
      [flipCommand(entries[1]!), 'hash_mismatch'],
      [Uint8Array.of(...entries[1]!.subarray(0, entries[1]!.length - 1), entries[1]!.at(-1)! ^ 1), 'hash_mismatch'],
      [v2({ seat: 2 }), 'seat_not_in_session'],
      [v2({ command: cell(9) }), 'command_undecodable'],
      [v2({ command: Uint8Array.of(0, 0) }), 'command_undecodable'],
      [v2({ command: cell(4) }), 'command_rejected'],
      [v2({ seat: 0 }), 'command_rejected'],
    ];
    for (const [rec, code, wire] of refusals) {
      assert.deepEqual(r.apply(rec), { ok: false, code, ...(wire === undefined ? {} : { wire }) }, code);
      assert.deepEqual(snap(), before, `${code} changed something`);
      assert.ok(r.isUsable);
    }
    assert.deepEqual(r.apply(entries[1]!), { ok: true, applied: 'applied' }, 'the honest entry still applies after every refusal');
  });

  test('the link is checked before anything the hash commits to', () => {
    const { session } = setup();
    const [first] = play(session, [4]);
    const r = replicaOf(session);
    // A bad seat and a bad command, but it does not link: divergence is reported as divergence.
    const forged = encodeEntry(new Uint8Array(32).fill(1), { version: 1, seat: 5, origin: 0, command: cell(200), state: new Uint8Array(32) });
    assert.deepEqual(r.apply(forged), { ok: false, code: 'hash_mismatch' });
    assert.deepEqual(r.apply(first!), { ok: true, applied: 'applied' });
  });

  test('T9: a repeat at the head is compared; below it is stale; both are counted, neither silently', () => {
    const { session } = setup();
    const entries = play(session, [4, 0, 8]);
    const r = replicaOf(session);
    for (const e of entries) assert.deepEqual(r.apply(e), { ok: true, applied: 'applied' });
    assert.deepEqual(r.apply(entries[2]!), { ok: true, applied: 'duplicate_head' });
    assert.deepEqual(r.apply(entries[0]!), { ok: true, applied: 'stale' });
    assert.deepEqual(r.apply(entries[1]!), { ok: true, applied: 'stale' });
    assert.deepEqual(r.counters, { applied: 3, duplicateHead: 1, stale: 2, resets: 0 });
    const fork = encodeEntry(new Uint8Array(32).fill(3), decodeEntry(entries[2]!));
    assert.deepEqual(r.apply(fork), { ok: false, code: 'hash_mismatch' });
    assert.deepEqual(r.counters, { applied: 3, duplicateHead: 1, stale: 2, resets: 0 });
  });

  test('StateMismatch: the head stays, the replica is unusable until a snapshot, and the reset reports it', () => {
    const { session } = setup();
    const entries = play(session, [4, 0, 8, 2]);
    const r = replicaOf(session);
    r.apply(entries[0]!);
    r.apply(entries[1]!);
    const head = r.head;
    const wrong = encodeEntry(head.hash, { ...decodeEntry(entries[2]!), state: new Uint8Array(32).fill(9) });
    assert.deepEqual(r.apply(wrong), { ok: false, code: 'state_mismatch' });
    assert.deepEqual(r.head, head);
    assert.equal(r.isUsable, false);
    assert.throws(() => r.state, chainCode('unusable'));
    assert.deepEqual(r.apply(entries[2]!), { ok: false, code: 'unusable' });
    assert.deepEqual(r.apply(entries[0]!), { ok: false, code: 'unusable' }, 'not even a stale skip');
    const reset = r.reset(session.snapshot());
    assert.ok(reset.ok);
    assert.equal(reset.wasUnusable, true);
    assert.equal(reset.from.version, 2);
    assert.equal(reset.to.version, 4);
    assert.equal(reset.unverifiedEntries, 2);
    assert.equal(r.counters.resets, 1);
    assert.deepEqual(r.state, session.currentState);
    assert.deepEqual(r.head, session.head);
  });

  test('a replica never resets itself: without reset() it stays unusable and reports each entry', () => {
    const { session } = setup();
    const entries = play(session, [4, 0]);
    const r = replicaOf(session);
    r.apply(entries[0]!);
    r.apply(encodeEntry(r.head.hash, { ...decodeEntry(entries[1]!), state: new Uint8Array(32) }));
    for (let i = 0; i < 3; i++) assert.deepEqual(r.apply(entries[1]!), { ok: false, code: 'unusable' });
    assert.equal(r.counters.resets, 0);
  });

  test('a local bug that corrupts state is caught at the next entry', () => {
    const { session } = setup();
    const entries = play(session, [4, 0, 8]);
    const r = replicaOf(session);
    r.apply(entries[0]!);
    r.apply(entries[1]!);
    (r.state as TicTacToeState).board[5] = 1;
    assert.deepEqual(r.apply(entries[2]!), { ok: false, code: 'state_mismatch' });
  });
});

describe('the snapshot record (async-log.md §4.3)', () => {
  test('a round trip at version 0 and past it; a replica adopts each', () => {
    const { session } = setup();
    const zero = session.snapshot();
    assert.equal(decodeSnapshot(zero).version, 0);
    assert.equal(decodeSnapshot(zero).headEntry, undefined);
    const r0 = replicaOf(session);
    const adopted = r0.reset(zero);
    assert.ok(adopted.ok);
    assert.equal(adopted.unverifiedEntries, 0);
    assert.equal(adopted.wasUnusable, false);
    play(session, [4, 0, 8]);
    const snap = decodeSnapshot(session.snapshot());
    assert.equal(snap.version, 3);
    assert.deepEqual(snap.head, session.head.hash);
    const r = replicaOf(session);
    assert.ok(r.reset(session.snapshot()).ok);
    assert.deepEqual(r.head, session.head);
    assert.deepEqual(r.state, session.currentState);
    // It continues from there.
    const next = session.submit(1, { expectedVersion: 3, requestId: 'n', command: cell(2) });
    assert.ok(next.ok);
    assert.deepEqual(r.apply(next.entry.bytes), { ok: true, applied: 'applied' });
  });

  function refusalCases() {
    const { session } = setup();
    play(session, [4, 0]);
    return { session, gh: genesisHashOf(session.genesisRecord), state: stateBytes(session.currentState) };
  }

  test('T7 (M2WP0-K-ASYNC): trailing state bytes are refused, even when the digest commits to them', () => {
    const { session, gh, state } = refusalCases();
    const r = replicaOf(session);
    assert.deepEqual(r.reset(craftSnapshot(gh, 5, Uint8Array.of(...state, 0))), { ok: false, code: 'snapshot_state_undecodable' });
    assert.equal(r.head.version, 0);
    assert.equal(r.counters.resets, 0);
  });

  test('T7: each unverified claim is refused, and a refusal changes nothing', () => {
    const { session, gh, state } = refusalCases();
    const r = replicaOf(session);
    const before = hexOf(stateBytes(r.state));
    const prev = new Uint8Array(32).fill(7);
    const entry = encodeEntry(prev, { version: 5, seat: 0, origin: 0, command: cell(0), state: stateDigest(state) });
    const head = entry.subarray(entry.length - 32);
    const tampered = entry.slice();
    tampered[9] = 1;
    const bad: readonly [Uint8Array, string, string?][] = [
      [new Uint8Array(), 'wire', 'empty'],
      [session.genesisRecord, 'wire', 'unexpected_kind'],
      [craftSnapshot(new Uint8Array(32).fill(1), 5, state), 'snapshot_session_mismatch'],
      // A version and a head the entry does not carry, a prev it does not link over, and bytes that moved.
      [encodeSnapshot({ genesisHash: gh, version: 6, head, headEntry: { prev, bytes: entry }, state }), 'snapshot_head_mismatch'],
      [encodeSnapshot({ genesisHash: gh, version: 5, head: new Uint8Array(32).fill(8), headEntry: { prev, bytes: entry }, state }), 'snapshot_head_mismatch'],
      [encodeSnapshot({ genesisHash: gh, version: 5, head, headEntry: { prev: new Uint8Array(32).fill(1), bytes: entry }, state }), 'snapshot_head_mismatch'],
      [encodeSnapshot({ genesisHash: gh, version: 5, head, headEntry: { prev, bytes: tampered }, state }), 'snapshot_head_mismatch'],
      [encodeSnapshot({ genesisHash: gh, version: 5, head, headEntry: { prev, bytes: new Uint8Array(3) }, state }), 'wire', 'unsupported_format'],
      [encodeSnapshot({ genesisHash: gh, version: 0, head: new Uint8Array(32), state }), 'hash_mismatch'],
      [craftSnapshot(gh, 5, state, { seat: 2 }), 'seat_not_in_session'],
      [craftSnapshot(gh, 5, Uint8Array.of(9, ...state.subarray(1))), 'snapshot_state_undecodable'],
      [craftSnapshot(gh, 5, state, { committed: new Uint8Array(32).fill(1) }), 'snapshot_state_mismatch'],
    ];
    for (const [rec, code, wire] of bad) {
      assert.deepEqual(r.reset(rec), { ok: false, code, ...(wire === undefined ? {} : { wire }) }, code);
      assert.equal(r.head.version, 0);
      assert.equal(r.counters.resets, 0);
      assert.equal(hexOf(stateBytes(r.state)), before);
    }
    // The control: the same craft with nothing wrong is adopted.
    assert.ok(r.reset(craftSnapshot(gh, 5, state)).ok);
  });

  test('a snapshot one past the head must link over it, and version 1 over the genesis', () => {
    const { session } = setup();
    const entries = play(session, [4, 0]);
    const gh = genesisHashOf(session.genesisRecord);
    const r = replicaOf(session);
    for (const e of entries) r.apply(e);
    const state = stateBytes(session.currentState);
    const head = r.head;
    const counters = { ...r.counters };
    const fork = new Uint8Array(32).fill(9);
    assert.deepEqual(r.reset(craftSnapshot(gh, 3, state, { prev: fork })), { ok: false, code: 'hash_mismatch' }, 'head + 1 over another head');
    assert.deepEqual(r.head, head);
    assert.deepEqual(r.counters, counters);
    const linked = r.reset(craftSnapshot(gh, 3, state, { prev: head.hash }));
    assert.ok(linked.ok);
    assert.equal(linked.unverifiedEntries, 1, 'the control');
    // Head + 2 cannot be compared: it stays the backend's word, and is adopted.
    const far = replicaOf(session);
    far.apply(entries[0]!);
    const adopted = far.reset(craftSnapshot(gh, 3, state, { prev: fork }));
    assert.ok(adopted.ok);
    assert.equal(adopted.unverifiedEntries, 2);
    // Version 1: the head before it is the genesis, whoever is asking.
    const one = setup().session;
    play(one, [4]);
    const oneState = stateBytes(one.currentState);
    const fresh = replicaOf(session);
    assert.deepEqual(fresh.reset(craftSnapshot(gh, 1, oneState, { prev: fork })), { ok: false, code: 'hash_mismatch' }, 'a replica at head 0');
    const o = { now: () => 0, sessionId: SID, seatCount: 2 };
    assert.throws(() => AsyncSession.resume(ticTacToe, o, craftSnapshot(gh, 1, oneState, { prev: fork })), (e) => e instanceof AsyncSessionError && e.code === 'resume_refused' && e.chain === 'snapshot_head_mismatch', 'a resume has no head');
    const honest = craftSnapshot(gh, 1, oneState, { prev: gh });
    const ok = fresh.reset(honest);
    assert.ok(ok.ok);
    assert.equal(ok.unverifiedEntries, 1);
    assert.equal(AsyncSession.resume(ticTacToe, o, honest).currentVersion, 1);
  });

  test('a wrong jump leaves honest input stale, and a new replica is the way back (finding M)', () => {
    const { session } = setup();
    const [e] = play(session, [4]);
    const gh = genesisHashOf(session.genesisRecord);
    for (const far of [1000, MAX_CHAIN_VERSION]) {
      const r = replicaOf(session);
      const adopted = r.reset(craftSnapshot(gh, far, stateBytes(session.currentState)));
      assert.ok(adopted.ok);
      assert.equal(adopted.unverifiedEntries, far);
      assert.deepEqual(r.apply(e!), { ok: true, applied: 'stale' });
      assert.deepEqual(r.reset(session.snapshot()), { ok: false, code: 'snapshot_behind_head' });
      assert.ok(r.isUsable);
      assert.deepEqual(replicaOf(session).apply(e!), { ok: true, applied: 'applied' });
    }
  });

  test('a refused reset leaves a diverged replica unusable (finding O)', () => {
    const { session } = setup();
    const entries = play(session, [4, 0]);
    const r = replicaOf(session);
    r.apply(entries[0]!);
    const head = r.head;
    assert.deepEqual(r.apply(encodeEntry(head.hash, { ...decodeEntry(entries[1]!), state: new Uint8Array(32).fill(9) })), { ok: false, code: 'state_mismatch' });
    for (const bad of [new Uint8Array(), setup({ sessionId: OTHER_SID }).session.snapshot()]) {
      assert.equal(r.reset(bad).ok, false);
      assert.equal(r.isUsable, false);
      assert.deepEqual(r.head, head);
      assert.throws(() => r.state, chainCode('unusable'));
      assert.equal(r.counters.resets, 0);
    }
    const adopted = r.reset(session.snapshot());
    assert.ok(adopted.ok && adopted.wasUnusable);
  });

  test('a snapshot behind the head never rolls back; one at the head with another hash is reported', () => {
    const { session } = setup();
    const entries = play(session, [4, 0]);
    const old = session.snapshot();
    const r = replicaOf(session);
    const more = session.submit(0, { expectedVersion: 2, requestId: 'x', command: cell(8) });
    assert.ok(more.ok);
    for (const e of [...entries, more.entry.bytes]) r.apply(e);
    assert.deepEqual(r.reset(old), { ok: false, code: 'snapshot_behind_head' });
    const state = stateBytes(session.currentState);
    assert.deepEqual(r.reset(craftSnapshot(genesisHashOf(session.genesisRecord), 3, state)), { ok: false, code: 'hash_mismatch' });
    assert.equal(r.head.version, 3);
    assert.ok(r.reset(session.snapshot()).ok, 'the same head again is fine');
  });

  test('version 0: the head must be the genesis and the state its initial state', () => {
    const { session } = setup();
    const gh = genesisHashOf(session.genesisRecord);
    const r = replicaOf(session);
    const played: TicTacToeState = { board: [1, 0, 0, 0, 0, 0, 0, 0, 0], turn: 1, winner: -1 };
    assert.deepEqual(r.reset(encodeSnapshot({ genesisHash: gh, version: 0, head: gh, state: stateBytes(played) })), { ok: false, code: 'snapshot_state_mismatch' });
    // A non-canonical state that decodes to the same value is refused by the re-serialization.
    const lax: typeof ticTacToe = {
      ...ticTacToe,
      serialize: (s, w) => {
        ticTacToe.serialize(s, w);
        w.u8(0);
      },
      deserialize: (x) => {
        const s = ticTacToe.deserialize(x);
        if (x.remaining === 1) x.u8();
        return s;
      },
    };
    const sl = new AsyncSession(lax, { now: () => 0, sessionId: SID, seatCount: 2 });
    const rl = new AsyncReplica(lax, sl.genesisRecord, SID);
    const canonical = decodeSnapshot(sl.snapshot()).state;
    const glx = genesisHashOf(sl.genesisRecord);
    assert.deepEqual(rl.reset(encodeSnapshot({ genesisHash: glx, version: 0, head: glx, state: canonical.subarray(0, canonical.length - 1) })), { ok: false, code: 'snapshot_state_mismatch' });
    // The digest commits to those very bytes here, so only the re-serialization can refuse.
    assert.deepEqual(rl.reset(craftSnapshot(glx, 1, canonical.subarray(0, canonical.length - 1), { prev: glx })), { ok: false, code: 'snapshot_state_mismatch' });
    assert.ok(rl.reset(encodeSnapshot({ genesisHash: glx, version: 0, head: glx, state: canonical })).ok);
  });

  test('another session is reported as that, even when it is also behind the head', () => {
    const { session } = setup();
    const entries = play(session, [4, 0]);
    const r = replicaOf(session);
    for (const e of entries) r.apply(e);
    const other = setup({ sessionId: OTHER_SID }).session;
    assert.deepEqual(r.reset(other.snapshot()), { ok: false, code: 'snapshot_session_mismatch' });
  });

  test('a resume at version 0 needs the genesis as its head', () => {
    const { session } = setup();
    const bad = encodeSnapshot({ genesisHash: genesisHashOf(session.genesisRecord), version: 0, head: new Uint8Array(32).fill(8), state: stateBytes(session.currentState) });
    assert.throws(() => AsyncSession.resume(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2 }, bad), (e) => e instanceof AsyncSessionError && e.code === 'resume_refused' && e.chain === 'snapshot_head_mismatch');
  });

  test('the resume path checks a snapshot as a replica does', () => {
    const { session, clock } = setup();
    play(session, [4, 0]);
    const o = { now: () => clock.now, sessionId: SID, seatCount: 2 };
    const s2 = AsyncSession.resume(ticTacToe, o, session.snapshot());
    assert.deepEqual(s2.head, session.head);
    assert.deepEqual(s2.currentState, session.currentState);
    assert.throws(() => AsyncSession.resume(ticTacToe, { ...o, sessionId: OTHER_SID }, session.snapshot()), (e) => e instanceof AsyncSessionError && e.code === 'resume_refused' && e.chain === 'snapshot_session_mismatch');
    assert.throws(() => AsyncSession.resume(ticTacToe, o, new Uint8Array()), (e) => e instanceof AsyncSessionError && e.code === 'resume_refused' && e.chain === 'wire');
    // A retry from before the resume is stopped by the CAS, though its id is forgotten.
    assert.deepEqual(s2.submit(0, { expectedVersion: 0, requestId: 'm0', command: cell(4) }), { ok: false, code: 'conflict', head: 2 });
  });
});

describe('the session (async-log.md §4.2)', () => {
  /** Everything a refused call must leave unchanged. */
  function fingerprint(s: AsyncSession<TicTacToeState, Move>) {
    return JSON.stringify({ head: hexOf(s.head.hash), v: s.currentVersion, state: stateBytes(s.currentState).join(), entries: s.entriesSince(0).length, counters: s.counters, snapshot: hexOf(s.snapshot()) });
  }

  test('the replica follows the session: same state, same head, every entry', () => {
    const { session } = setup();
    const entries = play(session, [4, 0, 8, 2, 6, 3, 1]);
    const r = replicaOf(session);
    for (const e of entries) assert.deepEqual(r.apply(e), { ok: true, applied: 'applied' });
    assert.deepEqual(r.state, session.currentState);
    assert.deepEqual(r.head, session.head);
    assert.deepEqual(session.entriesSince(0).map((e) => hexOf(e.bytes)), entries.map(hexOf));
    assert.deepEqual(session.entriesSince(5).map((e) => e.version), [6, 7]);
  });

  test('a failed CAS, a refused command and a bad seat each leave nothing changed', () => {
    const { session } = setup({}, 5_000);
    assert.ok(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(4) }).ok);
    const before = fingerprint(session);
    const refused: readonly [number, AsyncSubmission, string][] = [
      [1, { expectedVersion: 0, requestId: 'b', command: cell(0) }, 'conflict'],
      [1, { expectedVersion: 7, requestId: 'b', command: cell(0) }, 'conflict'],
      [1, { expectedVersion: 1, requestId: 'b', command: cell(4) }, 'invalid'],
      [0, { expectedVersion: 1, requestId: 'b', command: cell(0) }, 'invalid'],
      [1, { expectedVersion: 1, requestId: 'b', command: cell(9) }, 'command_undecodable'],
      [1, { expectedVersion: 1, requestId: 'b', command: Uint8Array.of(0, 0) }, 'command_undecodable'],
      [1, { expectedVersion: 1, requestId: 'b', command: new Uint8Array(4097) }, 'command_too_large'],
      [2, { expectedVersion: 1, requestId: 'b', command: cell(0) }, 'seat_not_in_session'],
      [-1, { expectedVersion: 1, requestId: 'b', command: cell(0) }, 'seat_not_in_session'],
      [1, { expectedVersion: 1, requestId: '', command: cell(0) }, 'request_id_invalid'],
      [1, { expectedVersion: 1, requestId: 'x'.repeat(65), command: cell(0) }, 'request_id_invalid'],
      [1, { expectedVersion: 1.5, requestId: 'b', command: cell(0) }, 'bad_version'],
      [1, { expectedVersion: 2 ** 32, requestId: 'b', command: cell(0) }, 'bad_version'],
      [1, { expectedVersion: -1, requestId: 'b', command: cell(0) }, 'bad_version'],
    ];
    for (const [seat, sub, code] of refused) {
      const r = session.submit(seat, sub);
      assert.equal(r.ok, false, code);
      assert.equal((r as { code: string }).code, code);
      assert.equal(fingerprint(session), before, `${code} changed something`);
    }
    // A refused call never records its request id: the same id then goes through.
    const ok = session.submit(1, { expectedVersion: 1, requestId: 'b', command: cell(0) });
    assert.ok(ok.ok && !ok.duplicate);
    assert.deepEqual(session.submit(0, { expectedVersion: 0, requestId: 'c', command: cell(8) }), { ok: false, code: 'conflict', head: 2 });
  });

  test('a retry returns the original entry whatever its expected version, and changes nothing', () => {
    const { session } = setup();
    const first = session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(4) });
    assert.ok(first.ok && !first.duplicate);
    assert.ok(session.submit(1, { expectedVersion: 1, requestId: 'b', command: cell(0) }).ok);
    const head = session.head;
    const retry = session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(4) });
    assert.ok(retry.ok && retry.duplicate && retry.entry === first.entry);
    assert.deepEqual(session.head, head);
    assert.equal(session.counters.duplicates, 1);
    assert.equal(session.counters.appended, 2);
  });

  test('a request id reused for another command is refused, not answered with the old entry', () => {
    const { session } = setup();
    assert.ok(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(4) }).ok);
    assert.deepEqual(session.submit(0, { expectedVersion: 1, requestId: 'a', command: cell(5) }), { ok: false, code: 'request_id_reused' });
    assert.equal(session.currentVersion, 1);
  });

  test("idempotency is per seat: one seat's id never answers, replays or blocks another's", () => {
    const { session } = setup();
    const a = session.submit(0, { expectedVersion: 0, requestId: 'same', command: cell(4) });
    assert.ok(a.ok);
    // The same id from the other seat is that seat's own new action.
    const b = session.submit(1, { expectedVersion: 1, requestId: 'same', command: cell(0) });
    assert.ok(b.ok && !b.duplicate);
    assert.equal(b.entry.seat, 1);
    assert.notEqual(b.entry.version, a.entry.version);
    // Ids that would collide under a naive `${seat}${id}` concatenation stay apart too, on a 12-seat game.
    const s12 = new AsyncSession(openGame(), { now: () => 0, sessionId: SID, seatCount: 12 });
    assert.ok(s12.submit(1, { expectedVersion: 0, requestId: '1x', command: cell(1) }).ok);
    const other = s12.submit(11, { expectedVersion: 1, requestId: 'x', command: cell(1) });
    assert.ok(other.ok && !other.duplicate);
  });

  test("one seat's flood of ids evicts only its own: another seat's retry still answers", () => {
    const s = new AsyncSession(openGame(), { now: () => 0, sessionId: SID, seatCount: 2, maxRememberedPerSeat: 4 });
    const victim = s.submit(1, { expectedVersion: 0, requestId: 'mine', command: cell(1) });
    assert.ok(victim.ok);
    for (let i = 0; i < 20; i++) assert.ok(s.submit(0, { expectedVersion: s.currentVersion, requestId: `flood${i}`, command: cell(1) }).ok);
    const retry = s.submit(1, { expectedVersion: 0, requestId: 'mine', command: cell(1) });
    assert.ok(retry.ok && retry.duplicate && retry.entry === victim.entry);
    assert.equal(s.counters.requestsEvicted, 16);
    // The flooder's oldest is gone: its retry is stopped by the CAS, never applied twice.
    assert.deepEqual(s.submit(0, { expectedVersion: 1, requestId: 'flood0', command: cell(1) }), { ok: false, code: 'conflict', head: 21 });
    assert.equal(s.currentVersion, 21);
    const kept = s.submit(0, { expectedVersion: 1, requestId: 'flood19', command: cell(1) });
    assert.ok(kept.ok && kept.duplicate);
  });

  test('T8: at head 2^32 − 1 the append is refused, typed, before anything changes', () => {
    const { session, clock } = setup({ turnTimeoutMs: 1000 }, 7_000);
    const gh = genesisHashOf(session.genesisRecord);
    const state = stateBytes(session.currentState);
    const s = AsyncSession.resume(ticTacToe, { now: () => clock.now, sessionId: SID, seatCount: 2, turnTimeoutMs: 1000 }, craftSnapshot(gh, MAX_CHAIN_VERSION, state));
    assert.equal(s.currentVersion, MAX_CHAIN_VERSION);
    const before = stateBytes(s.currentState).join();
    const head = s.head;
    assert.deepEqual(s.submit(0, { expectedVersion: MAX_CHAIN_VERSION, requestId: 'x', command: cell(0) }), { ok: false, code: 'chain_exhausted' });
    // It wins over a stale expected version: a conflict would only send the client round again.
    assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'x', command: cell(0) }), { ok: false, code: 'chain_exhausted' });
    clock.now += 1000;
    assert.deepEqual(s.update(), { ok: false, code: 'chain_exhausted' }, 'the deadline side too');
    assert.equal(stateBytes(s.currentState).join(), before);
    assert.deepEqual(s.head, head);
    assert.equal(s.counters.appended, 0);
    assert.equal(s.counters.deadlineDefaults, 0);
  });

  test('T8: the last entry can be appended, at 2^32 − 1 exactly, and it links', () => {
    const { session, clock } = setup();
    const gh = genesisHashOf(session.genesisRecord);
    const state = stateBytes(session.currentState);
    const snap = craftSnapshot(gh, MAX_CHAIN_VERSION - 1, state);
    const s = AsyncSession.resume(ticTacToe, { now: () => clock.now, sessionId: SID, seatCount: 2 }, snap);
    const last = s.submit(0, { expectedVersion: MAX_CHAIN_VERSION - 1, requestId: 'x', command: cell(0) });
    assert.ok(last.ok);
    assert.equal(last.entry.version, MAX_CHAIN_VERSION);
    const w = linkWalk({ head: asyncHead(MAX_CHAIN_VERSION - 1, decodeSnapshot(snap).head), seatCount: 2 }, [last.entry.bytes]);
    assert.ok(w.ok);
    assert.equal(w.head.version, MAX_CHAIN_VERSION);
    // A retry of it still answers at the exhausted head.
    const retry = s.submit(0, { expectedVersion: MAX_CHAIN_VERSION - 1, requestId: 'x', command: cell(0) });
    assert.ok(retry.ok && retry.duplicate);
    assert.deepEqual(s.submit(1, { expectedVersion: MAX_CHAIN_VERSION, requestId: 'y', command: cell(1) }), { ok: false, code: 'chain_exhausted' });
  });

  test('AL.3: asyncHead refuses a version a u32 cannot hold', () => {
    const h = new Uint8Array(32);
    assert.throws(() => asyncHead(2 ** 32, h), wireCode('version_out_of_range'));
    assert.throws(() => asyncHead(1.5, h), wireCode('version_out_of_range'));
    assert.throws(() => asyncHead(-1, h), wireCode('version_out_of_range'));
    assert.throws(() => asyncHead(0, new Uint8Array(31)), wireCode('codec'));
    assert.equal(asyncHead(MAX_CHAIN_VERSION, h).version, MAX_CHAIN_VERSION);
  });

  for (const start of [0, 1, 1_000_000, 2 ** 40]) {
    test(`T10, deadlines: from start ${start}, at their exact boundaries, origin 1`, () => {
      const { clock, session } = setup({}, start);
      assert.ok(session.submit(0, { expectedVersion: 0, requestId: 'x', command: cell(4) }).ok);
      clock.now = start + 59_999;
      assert.deepEqual(session.update(), { ok: true, entry: undefined }, 'one before the deadline');
      assert.equal(session.currentVersion, 1);
      clock.now = start + 60_000;
      const auto = session.update();
      assert.ok(auto.ok && auto.entry !== undefined, 'at the deadline exactly');
      assert.equal(auto.entry.seat, 1);
      assert.equal(auto.entry.origin, 1);
      assert.equal(session.currentVersion, 2);
      assert.equal(session.counters.deadlineDefaults, 1);
      // The next deadline runs from this entry.
      clock.now = start + 119_999;
      assert.deepEqual(session.update(), { ok: true, entry: undefined });
      clock.now = start + 120_000;
      const again = session.update();
      assert.ok(again.ok && again.entry !== undefined);
      // A submitted entry is origin 0.
      assert.equal(session.entriesSince(0)[0]!.origin, 0);
      const r = replicaOf(session);
      for (const e of session.entriesSince(0)) assert.deepEqual(r.apply(e.bytes), { ok: true, applied: 'applied' });
    });
  }

  test('a refused submit never moves a deadline, and a committed one does', () => {
    const { clock, session } = setup({}, 1_000);
    clock.now = 60_000;
    // Seat 1 is not on turn: a flood of refusals must not hold the deadline off.
    for (let i = 0; i < 3; i++) assert.equal(session.submit(1, { expectedVersion: 0, requestId: `r${i}`, command: cell(0) }).ok, false);
    assert.equal(session.submit(1, { expectedVersion: 9, requestId: 'r', command: cell(0) }).ok, false);
    clock.now = 61_000;
    const auto = session.update();
    assert.ok(auto.ok && auto.entry !== undefined);
    assert.equal(auto.entry.seat, 0);
    clock.now = 61_500;
    assert.ok(session.submit(1, { expectedVersion: 1, requestId: 'ok', command: cell(4) }).ok);
    clock.now = 121_499;
    assert.deepEqual(session.update(), { ok: true, entry: undefined });
    clock.now = 121_500;
    const next = session.update();
    assert.ok(next.ok && next.entry !== undefined);
  });

  test('a committed entry moves the clock', () => {
    const { session } = setup({}, 100);
    assert.ok(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(4) }, 900).ok);
    assert.deepEqual(session.update(899), { ok: false, code: 'time_backward' });
    assert.deepEqual(session.submit(1, { expectedVersion: 1, requestId: 'b', command: cell(0) }, 899), { ok: false, code: 'time_backward' });
  });

  test('update(now) runs the next deadline from its own now, not from the clock option', () => {
    const { session } = setup({ turnTimeoutMs: 100 }, 0);
    const first = session.update(100);
    assert.ok(first.ok && first.entry !== undefined);
    assert.deepEqual(session.update(199), { ok: true, entry: undefined });
    const second = session.update(200);
    assert.ok(second.ok && second.entry !== undefined);
  });

  test('time: a clock that runs back, a non-finite one and an overflowing deadline are typed, and change nothing', () => {
    const { session } = setup({ turnTimeoutMs: 100 }, 500);
    const before = fingerprint(session);
    assert.deepEqual(session.update(499), { ok: false, code: 'time_backward' });
    assert.deepEqual(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(0) }, 499), { ok: false, code: 'time_backward' });
    assert.deepEqual(session.update(NaN), { ok: false, code: 'bad_time' });
    assert.deepEqual(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(0) }, Infinity), { ok: false, code: 'bad_time' });
    assert.equal(fingerprint(session), before);
    // A refused call does not advance time: the earlier now is still good.
    assert.equal(session.submit(0, { expectedVersion: 9, requestId: 'a', command: cell(0) }, 900).ok, false);
    assert.deepEqual(session.update(501), { ok: true, entry: undefined });
    assert.deepEqual(session.update(500), { ok: false, code: 'time_backward' }, 'an idle update moved the clock');
    // At 2^60 the timeout is absorbed: the deadline would never move.
    const huge = 2 ** 60;
    assert.deepEqual(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(0) }, huge), { ok: false, code: 'time_overflow' });
    assert.deepEqual(session.update(huge), { ok: false, code: 'time_overflow' }, 'due, but its next deadline overflows');
    assert.equal(session.currentVersion, 0);
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => huge, sessionId: SID, seatCount: 2, turnTimeoutMs: 100 }), sessionCode('time_overflow'));
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => NaN, sessionId: SID, seatCount: 2 }), sessionCode('bad_time'));
  });

  test('the deadline policy: no action and a refused default are each counted, and the deadline moves on', () => {
    let action: { seat: number; command: number } | null = null;
    let valid = true;
    const game = openGame({ onDeadline: () => action, validate: () => (valid ? null : 'no') });
    const clock = { now: 10 };
    const s = new AsyncSession(game, { now: () => clock.now, sessionId: SID, seatCount: 2, turnTimeoutMs: 100 });
    clock.now = 110;
    assert.deepEqual(s.update(), { ok: true, entry: undefined });
    assert.equal(s.counters.deadlineNoAction, 1);
    clock.now = 209;
    assert.deepEqual(s.update(), { ok: true, entry: undefined });
    assert.equal(s.counters.deadlineNoAction, 1, 'the deadline moved to 210');
    clock.now = 210;
    action = { seat: 5, command: 1 };
    s.update();
    assert.equal(s.counters.deadlineRefused, 1, 'a seat outside the session');
    clock.now = 310;
    action = { seat: 0, command: 300 };
    s.update();
    assert.equal(s.counters.deadlineRefused, 2, 'a command its codec cannot encode');
    clock.now = 410;
    action = { seat: 0, command: 1 };
    valid = false;
    s.update();
    assert.equal(s.counters.deadlineRefused, 3, 'a command its rules refuse');
    assert.equal(s.currentVersion, 0);
    valid = true;
    clock.now = 510;
    const r = s.update();
    assert.ok(r.ok && r.entry !== undefined && r.entry.origin === 1);
    assert.equal(s.counters.deadlineDefaults, 1);
    // A game with no policy holds nothing up and never fires.
    const none = new AsyncSession(openGame(), { now: () => 0, sessionId: SID, seatCount: 2, turnTimeoutMs: 1 });
    assert.deepEqual(none.update(5), { ok: true, entry: undefined });
    assert.equal(none.counters.deadlineNoAction, 1, 'counted as a policy that returned nothing, as in Rust');
    // No timeout: never due.
    const off = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 2 });
    assert.deepEqual(off.update(1e12), { ok: true, entry: undefined });
    assert.equal(off.currentVersion, 0);
  });

  test('T11: an over-long command, a default over the cap, and params are typed', () => {
    const big = openGame({ command: { encode: (w) => void w.bytes(new Uint8Array(4097)), decode: (r) => r.u8(), equals: () => true }, onDeadline: () => ({ seat: 0, command: 0 }) });
    const s = new AsyncSession(big, { now: () => 0, sessionId: SID, seatCount: 1, turnTimeoutMs: 1 });
    assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'a', command: new Uint8Array(4097) }), { ok: false, code: 'command_too_large' });
    s.update(1);
    assert.equal(s.counters.deadlineRefused, 1);
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2, params: cell(1) }), sessionCode('params_rejected'));
    const refusing = { ...ticTacToe, initial: (): TicTacToeState => { throw new ProtocolError('no'); } };
    assert.throws(() => new AsyncSession(refusing, { now: () => 0, sessionId: SID, seatCount: 2 }), sessionCode('params_rejected'));
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => 0, sessionId: new Uint8Array(3), seatCount: 2 }), sessionCode('genesis_invalid'));
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 0 }), sessionCode('genesis_invalid'));
    assert.throws(() => new AsyncSession(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 65 }), sessionCode('genesis_invalid'));
    for (const bad of [{ turnTimeoutMs: 0 }, { turnTimeoutMs: NaN }, { maxRememberedPerSeat: 0 }, { maxRetainedEntries: 1.5 }]) assert.throws(() => new AsyncSession(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2, ...bad }), sessionCode('bad_config'), JSON.stringify(bad));
    // Game params reach initial().
    const sized: AsyncGame<number, number, number> = { ...openGame(), params: { encode: (w, v) => void w.u8(v), decode: (r) => r.u8(), equals: (a, b) => a === b }, initial: (p) => p, onDeadline: () => null };
    const g = new AsyncSession(sized, { now: () => 0, sessionId: SID, seatCount: 1, params: cell(42) });
    assert.equal(g.currentState, 42);
    assert.equal(new AsyncReplica(sized, g.genesisRecord, SID).state, 42);
    assert.throws(() => new AsyncSession(sized, { now: () => 0, sessionId: SID, seatCount: 1, params: Uint8Array.of(1, 2) }), sessionCode('params_rejected'));
    // A snapshot over its cap.
    const heavy = openGame({ serialize: (_s, w) => void w.bytes(new Uint8Array((1 << 20) + 1)) });
    assert.throws(() => new AsyncSession(heavy, { now: () => 0, sessionId: SID, seatCount: 1 }).snapshot(), sessionCode('snapshot_too_large'));
  });

  test('T12: entriesSince refuses, typed, what it used to clamp, and pages within its cap', () => {
    const { session } = setup();
    play(session, [4, 0, 8]);
    for (const v of [-1, 1.5, 2 ** 32, NaN]) assert.throws(() => session.entriesSince(v), sessionCode('bad_version'), String(v));
    assert.throws(() => session.entriesSince(4), sessionCode('version_ahead'));
    for (const l of [0, -1, 1.5, MAX_ENTRIES_PAGE + 1]) assert.throws(() => session.entriesSince(0, l), sessionCode('limit_invalid'), String(l));
    assert.deepEqual(session.entriesSince(3), []);
    assert.deepEqual(session.entriesSince(0, 2).map((e) => e.version), [1, 2]);
    assert.deepEqual(session.entriesSince(1, MAX_ENTRIES_PAGE).map((e) => e.version), [2, 3]);
  });

  test('retention: the log holds its cap; an older read is told to use a snapshot', () => {
    const s = new AsyncSession(openGame(), { now: () => 0, sessionId: SID, seatCount: 1, maxRetainedEntries: 3 });
    for (let i = 0; i < 5; i++) assert.ok(s.submit(0, { expectedVersion: i, requestId: `r${i}`, command: cell(0) }).ok);
    assert.deepEqual(s.entriesSince(2).map((e) => e.version), [3, 4, 5]);
    assert.throws(() => s.entriesSince(1), sessionCode('entries_pruned'));
    assert.deepEqual(s.entriesSince(5), []);
    // A remembered entry outlives its log slot.
    const retry = s.submit(0, { expectedVersion: 0, requestId: 'r0', command: cell(0) });
    assert.ok(retry.ok && retry.duplicate && retry.entry.version === 1);
    // A resumed session starts its retention at the snapshot.
    const resumed = AsyncSession.resume(openGame(), { now: () => 0, sessionId: SID, seatCount: 1 }, s.snapshot());
    assert.deepEqual(resumed.entriesSince(5), []);
    assert.throws(() => resumed.entriesSince(4), sessionCode('entries_pruned'));
    assert.ok(resumed.submit(0, { expectedVersion: 5, requestId: 'n', command: cell(0) }).ok);
    assert.deepEqual(resumed.entriesSince(5).map((e) => e.version), [6]);
  });

  test('property: the command decoder only ever refuses as a typed result, on random bytes', () => {
    const rnd = splitmix(26n);
    let accepted = 0;
    let refused = 0;
    for (let i = 0; i < 5_000; i++) {
      const { session } = setup();
      const command = Uint8Array.from({ length: rnd() % 4 }, () => rnd() & 0xff);
      const r = session.submit(0, { expectedVersion: 0, requestId: 'r', command });
      if (r.ok) accepted++;
      else {
        refused++;
        assert.equal(r.code, 'command_undecodable');
        assert.equal(session.currentVersion, 0);
      }
    }
    assert.ok(accepted > 0 && refused > 0, `accepted=${accepted} refused=${refused}`);
  });
});

describe('the game-independent walk', () => {
  test('applied, stale, duplicate_head, and each refusal with its position', () => {
    const { session } = setup();
    const e = play(session, [4, 0, 8]);
    const start = { genesis: session.genesisRecord };
    const ok = linkWalk(start, [e[0]!, e[1]!, e[2]!, e[1]!, e[2]!]);
    assert.ok(ok.ok);
    assert.deepEqual(ok.verdicts, ['applied', 'applied', 'applied', 'stale', 'duplicate_head']);
    assert.deepEqual(ok.head, session.head);
    assert.deepEqual(linkWalk(start, [e[1]!]), { ok: false, code: 'gap', at: 0 });
    const flipped = e[1]!.slice();
    flipped[9] = 7;
    assert.deepEqual(linkWalk(start, [e[0]!, flipped]), { ok: false, code: 'hash_mismatch', at: 1 });
    assert.deepEqual(linkWalk(start, [new Uint8Array()]), { ok: false, code: 'wire', at: 0, wire: 'empty' });
    const prev = genesisHashOf(session.genesisRecord);
    assert.deepEqual(linkWalk(start, [encodeEntry(prev, { version: 1, seat: 2, origin: 0, command: cell(0), state: new Uint8Array(32) })]), { ok: false, code: 'seat_not_in_session', at: 0 });
  });
});

describe('the retry contract (finding B)', () => {
  /** No rules, and a state that counts what was applied. */
  const counting = (): AsyncGame<{ n: number }, number> => ({
    ...fragileGame(),
    command: { encode: (w, v) => void w.u8(v), decode: (r) => r.u8(), equals: (x, y) => x === y },
    apply: (s) => {
      s.n++;
    },
    serialize: (s, w) => void w.u32(s.n),
    deserialize: (r) => ({ n: r.u32() }),
  });

  test("an id is remembered for its seat's last 64 ids, exactly", () => {
    const s = new AsyncSession(counting(), { now: () => 0, sessionId: SID, seatCount: 2 });
    assert.ok(s.submit(0, { expectedVersion: 0, requestId: 'r', command: cell(1) }).ok);
    for (let i = 0; i < 63; i++) assert.ok(s.submit(0, { expectedVersion: s.currentVersion, requestId: `later${i}`, command: cell(1) }).ok);
    assert.equal(s.currentState.n, 64);
    const retry = s.submit(0, { expectedVersion: s.currentVersion, requestId: 'r', command: cell(1) });
    assert.ok(retry.ok && retry.duplicate, '63 later ids: still a duplicate, even rebased');
    assert.equal(s.counters.requestsEvicted, 0);
    assert.ok(s.submit(0, { expectedVersion: s.currentVersion, requestId: 'later63', command: cell(1) }).ok);
    assert.equal(s.counters.requestsEvicted, 1);
    assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'r', command: cell(1) }), { ok: false, code: 'conflict', head: 65 }, 'keeping its first expected version, it ends here');
    const rebased = s.submit(0, { expectedVersion: 65, requestId: 'r', command: cell(1) });
    assert.ok(rebased.ok && !rebased.duplicate);
    assert.equal(s.currentState.n, 66, "rebased, it applies again: the client's to not send");
  });

  test('ids do not cross a resume', () => {
    const o = { now: () => 0, sessionId: SID, seatCount: 2 };
    const s = new AsyncSession(counting(), o);
    assert.ok(s.submit(0, { expectedVersion: 0, requestId: 'r', command: cell(1) }).ok);
    const resumed = AsyncSession.resume(counting(), o, s.snapshot());
    assert.deepEqual(resumed.submit(0, { expectedVersion: 0, requestId: 'r', command: cell(1) }), { ok: false, code: 'conflict', head: 1 });
    assert.throws(() => resumed.entriesSince(0), sessionCode('entries_pruned'));
    const rebased = resumed.submit(0, { expectedVersion: 1, requestId: 'r', command: cell(1) });
    assert.ok(rebased.ok && !rebased.duplicate);
    assert.equal(resumed.currentState.n, 2, 'rebased, it applies again');
  });
});

describe('the clock and the deadline, where no entry is written (findings G, H)', () => {
  test('the no-action and refused paths record the clock', () => {
    for (const [what, onDeadline] of [
      ['no action', () => null],
      ['refused default', () => ({ seat: 5, command: 1 })],
    ] as const) {
      const clock = { now: 10 };
      const s = new AsyncSession(openGame({ onDeadline }), { now: () => clock.now, sessionId: SID, seatCount: 2, turnTimeoutMs: 100 });
      assert.deepEqual(s.update(110), { ok: true, entry: undefined }, what);
      assert.deepEqual(s.update(109), { ok: false, code: 'time_backward' }, what);
      assert.deepEqual(s.update(110), { ok: true, entry: undefined }, `${what}: the same now is accepted`);
    }
  });

  test('a refused default moves the deadline on', () => {
    const s = new AsyncSession(openGame({ onDeadline: () => ({ seat: 5, command: 1 }) }), { now: () => 10, sessionId: SID, seatCount: 2, turnTimeoutMs: 100 });
    s.update(110);
    assert.equal(s.counters.deadlineRefused, 1);
    s.update(209);
    assert.equal(s.counters.deadlineRefused, 1, 'not due again until 210');
    s.update(210);
    assert.equal(s.counters.deadlineRefused, 2);
  });

  test("a resumed session's first deadline is its now plus the timeout", () => {
    const { session } = setup();
    play(session, [4, 0]);
    const start = 1_000_000;
    const s = AsyncSession.resume(ticTacToe, { now: () => start, sessionId: SID, seatCount: 2, turnTimeoutMs: 1000 }, session.snapshot());
    assert.deepEqual(s.update(start - 1), { ok: false, code: 'time_backward' });
    assert.deepEqual(s.update(start + 999), { ok: true, entry: undefined });
    assert.equal(s.currentVersion, 2);
    const due = s.update(start + 1000);
    assert.ok(due.ok && due.entry !== undefined && due.entry.origin === 1);
  });
});

describe('a state at the snapshot cap (finding J)', () => {
  test('exactly 2^20 bytes is a snapshot', () => {
    const atCap = openGame({ serialize: (_s, w) => void w.bytes(new Uint8Array(1 << 20)) });
    const snap = new AsyncSession(atCap, { now: () => 0, sessionId: SID, seatCount: 1 }).snapshot();
    assert.equal(decodeSnapshot(snap).state.length, 1 << 20);
  });
});

describe('a start at the walk surface (AL.3; finding F)', () => {
  const hash = new Uint8Array(32);
  test('a version a u32 cannot hold is refused, typed, with or without records', () => {
    const { session } = setup();
    const [e] = play(session, [4]);
    for (const version of [2 ** 32, 1.5, -1, NaN, '7' as unknown as number]) {
      assert.throws(() => linkWalk({ head: { version, hash }, seatCount: 2 }, []), wireCode('version_out_of_range'), String(version));
      assert.throws(() => linkWalk({ head: { version, hash }, seatCount: 2 }, [e!]), wireCode('version_out_of_range'), String(version));
    }
    assert.throws(() => linkWalk({ head: { version: 1, hash: new Uint8Array(3) }, seatCount: 2 }, []), wireCode('codec'));
  });
  test('a seat count outside 1..64 is refused, and seat 63 does not pass on it', () => {
    const e63 = encodeEntry(hash, { version: 1, seat: 63, origin: 0, command: new Uint8Array(), state: hash });
    for (const seatCount of [999, 65, 0, NaN, 1.5]) assert.throws(() => linkWalk({ head: { version: 0, hash }, seatCount }, [e63]), wireCode('seat_count_out_of_range'), String(seatCount));
    assert.ok(linkWalk({ head: { version: 0, hash }, seatCount: 64 }, [e63]).ok, 'the control');
  });
  test('the head checks have one way in: linkCheck is not exported, and verifySnapshot checks its anchor', () => {
    assert.equal('linkCheck' in chainModule, false);
    const snap = { genesisHash: hash, version: 0, head: hash, state: stateBytes(ticTacToe.initial()) };
    const anchor = { genesisHash: hash, initialState: stateDigest(snap.state), seatCount: NaN };
    assert.throws(() => verifySnapshot(ticTacToe, anchor, snap), wireCode('seat_count_out_of_range'));
    assert.deepEqual(verifySnapshot(ticTacToe, { ...anchor, seatCount: 2 }, snap), ticTacToe.initial());
  });
});

/**
 * A game whose apply outruns its serializer (finding C): state is a count, its codec one byte, so a
 * command past 255 applies and then cannot be written. `throwInApply` writes first and then throws.
 */
function fragileGame(extra: Partial<AsyncGame<{ n: number }, number>> = {}): AsyncGame<{ n: number }, number> {
  return {
    ruleId: cell(3),
    params: ticTacToe.params,
    command: { encode: (w, v) => void w.u16(v), decode: (r) => r.u16(), equals: (x, y) => x === y },
    initial: () => ({ n: 0 }),
    validate: () => null,
    apply: (s, _seat, c) => {
      s.n += c;
    },
    serialize: (s, w) => void w.u8(s.n),
    deserialize: (r) => ({ n: r.u8() }),
    ...extra,
  };
}
const u16 = (v: number): Uint8Array => new ByteWriter().u16(v).finish();

describe('a game fault after a partial write (finding C)', () => {
  const faults: readonly [string, Partial<AsyncGame<{ n: number }, number>>, number][] = [
    ['a serializer refusal', {}, 300],
    [
      'an apply that throws after writing',
      {
        apply: (s, _seat, c) => {
          s.n += c;
          if (c === 300) throw new RangeError('partly applied');
        },
      },
      300,
    ],
  ];

  for (const [name, extra, poison] of faults) {
    test(`replica: ${name} latches it unusable, coded, and a reset recovers it`, () => {
      const game = fragileGame(extra);
      const honest = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1 });
      const first = honest.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) });
      assert.ok(first.ok);
      const r = new AsyncReplica(game, honest.genesisRecord, SID);
      assert.ok(r.apply(first.entry.bytes).ok);
      const head = r.head;
      const bad = encodeEntry(head.hash, { version: 2, seat: 0, origin: 0, command: u16(poison), state: new Uint8Array(32) });
      assert.deepEqual(r.apply(bad), { ok: false, code: 'state_mismatch' });
      assert.deepEqual(r.head, head);
      assert.equal(r.isUsable, false);
      assert.throws(() => r.state, chainCode('unusable'));
      assert.deepEqual(r.apply(bad), { ok: false, code: 'unusable' }, 'it does not apply twice');
      const reset = r.reset(honest.snapshot());
      assert.ok(reset.ok && reset.wasUnusable);
      assert.equal(r.state.n, 1);
    });

    test(`session: ${name} ends the session, coded, at its head`, () => {
      const s = new AsyncSession(fragileGame(extra), { now: () => 0, sessionId: SID, seatCount: 1 });
      assert.ok(s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }).ok);
      const head = s.head;
      assert.deepEqual(s.submit(0, { expectedVersion: 1, requestId: 'b', command: u16(poison) }), { ok: false, code: 'session_faulted' });
      assert.deepEqual(s.head, head);
      assert.deepEqual(s.submit(0, { expectedVersion: 1, requestId: 'c', command: u16(1) }), { ok: false, code: 'session_faulted' }, 'no phantom command reaches a later entry');
      assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), { ok: false, code: 'session_faulted' });
      assert.deepEqual(s.update(1), { ok: false, code: 'session_faulted' });
      assert.throws(() => s.snapshot(), sessionCode('session_faulted'));
    });
  }

  test('session: a deadline default that faults ends it the same way', () => {
    const game = fragileGame({ onDeadline: () => ({ seat: 0, command: 300 }) });
    const s = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1, turnTimeoutMs: 10 });
    assert.deepEqual(s.update(10), { ok: false, code: 'session_faulted' });
    assert.equal(s.currentVersion, 0);
    assert.equal(s.counters.deadlineDefaults, 0);
    assert.equal(s.counters.appended, 0);
  });

  test('a throw of any other type latches too, and is not disguised', () => {
    const game = fragileGame({
      apply: () => {
        throw new TypeError('a bug');
      },
    });
    const honest = new AsyncSession(fragileGame(), { now: () => 0, sessionId: SID, seatCount: 1 });
    const r = new AsyncReplica(game, honest.genesisRecord, SID);
    const rec = encodeEntry(r.head.hash, { version: 1, seat: 0, origin: 0, command: u16(1), state: new Uint8Array(32) });
    assert.throws(() => r.apply(rec), TypeError);
    assert.equal(r.isUsable, false);
    const s = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1 });
    assert.throws(() => s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), TypeError);
    assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), { ok: false, code: 'session_faulted' });
  });

  test('a snapshot whose decoded state cannot be written is refused, coded, on reset and on resume', () => {
    // deserialize widens a byte past what serialize can write: a game bug that bytes can reach.
    const game = fragileGame({ deserialize: (r) => ({ n: r.u8() + 256 }) });
    const honest = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1 });
    const gh = genesisHashOf(honest.genesisRecord);
    const snap = craftSnapshot(gh, 5, cell(0));
    const r = new AsyncReplica(game, honest.genesisRecord, SID);
    assert.deepEqual(r.reset(snap), { ok: false, code: 'snapshot_state_mismatch' });
    assert.equal(r.head.version, 0);
    assert.equal(r.isUsable, true);
    assert.throws(() => AsyncSession.resume(game, { now: () => 0, sessionId: SID, seatCount: 1 }, snap), (e) => e instanceof AsyncSessionError && e.code === 'resume_refused' && e.chain === 'snapshot_state_mismatch');
  });

  test('the constructors: hostile params whose state cannot be written are coded', () => {
    const sized: AsyncGame<{ n: number }, number, number> = {
      ...fragileGame(),
      params: { encode: (w, v) => void w.u16(v), decode: (r) => r.u16(), equals: (a, b) => a === b },
      initial: (p) => ({ n: p }),
    };
    const good = new AsyncSession(sized, { now: () => 0, sessionId: SID, seatCount: 1, params: u16(1) });
    const hostile = encodeGenesis({ ...decodeGenesis(good.genesisRecord), params: u16(300) });
    assert.throws(() => new AsyncReplica(sized, hostile, SID), chainCode('genesis_state_mismatch'));
    assert.throws(() => new AsyncSession(sized, { now: () => 0, sessionId: SID, seatCount: 1, params: u16(300) }), sessionCode('params_rejected'));
    // An initial that throws a RangeError on the params is a refusal of them.
    const ranged: AsyncGame<{ n: number }, number, number> = {
      ...sized,
      initial: () => {
        throw new RangeError('no');
      },
    };
    assert.throws(() => new AsyncReplica(ranged, good.genesisRecord, SID), chainCode('params_rejected'));
    assert.throws(() => new AsyncSession(ranged, { now: () => 0, sessionId: SID, seatCount: 1, params: u16(1) }), sessionCode('params_rejected'));
  });

  test('a game codec that throws a RangeError on bytes is a refusal of them', () => {
    const game = fragileGame({
      command: {
        encode: (w, v) => void w.u16(v),
        decode: () => {
          throw new RangeError('no');
        },
        equals: () => true,
      },
    });
    const s = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1 });
    assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), { ok: false, code: 'command_undecodable' });
    assert.equal(s.currentVersion, 0);
  });
});

describe('the clock on a retry (finding I)', () => {
  test('a Duplicate records its now, and moves no deadline', () => {
    const { session } = setup({ turnTimeoutMs: 1000 }, 0);
    const sub = { expectedVersion: 0, requestId: 'a', command: cell(0) };
    assert.ok(session.submit(0, sub, 100).ok);
    const dup = session.submit(0, sub, 1000);
    assert.ok(dup.ok && dup.duplicate);
    assert.deepEqual(session.update(999), { ok: false, code: 'time_backward' });
    assert.deepEqual(session.update(1000), { ok: true, entry: undefined }, 'the same now is fine, and the deadline is still 1100');
    const due = session.update(1100);
    assert.ok(due.ok && due.entry !== undefined);
  });
});

describe('after a fault (round 2)', () => {
  const faulted = () => {
    const s = new AsyncSession(fragileGame(), { now: () => 100, sessionId: SID, seatCount: 1, turnTimeoutMs: 10 });
    const first = s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(200) });
    assert.ok(first.ok);
    assert.equal(s.isUsable, true);
    assert.equal(s.currentState.n, 200);
    assert.deepEqual(s.submit(0, { expectedVersion: 1, requestId: 'b', command: u16(200) }), { ok: false, code: 'session_faulted' });
    return { s, first };
  };

  test('the state is refused, the accessor says so, and committed records still answer', () => {
    const { s, first } = faulted();
    assert.equal(s.isUsable, false);
    assert.throws(() => s.currentState, sessionCode('session_faulted'));
    assert.deepEqual(s.entriesSince(0).map((e) => hexOf(e.bytes)), [hexOf(first.entry.bytes)]);
    assert.equal(s.head.version, 1);
  });

  test('session_faulted is judged before the time check, on submit and on update', () => {
    const { s } = faulted();
    const sub = { expectedVersion: 1, requestId: 'c', command: u16(1) };
    assert.deepEqual(s.submit(0, sub, 1), { ok: false, code: 'session_faulted' }, 'a clock that ran back');
    assert.deepEqual(s.submit(0, sub, NaN), { ok: false, code: 'session_faulted' });
    assert.deepEqual(s.update(1), { ok: false, code: 'session_faulted' }, 'a clock that ran back');
    assert.deepEqual(s.update(NaN), { ok: false, code: 'session_faulted' });
  });
});

describe('a game whose validate or onDeadline throws (round 2): nothing has moved, so nothing latches', () => {
  for (const [name, make] of [
    ['a RangeError', () => new RangeError('no')],
    ['a ProtocolError', () => new ProtocolError('no')],
  ] as const) {
    test(`${name} from validate is command_rejected on a replica and invalid on a session`, () => {
      const honest = new AsyncSession(fragileGame(), { now: () => 0, sessionId: SID, seatCount: 1 });
      const game = fragileGame({
        validate: () => {
          throw make();
        },
      });
      const r = new AsyncReplica(game, honest.genesisRecord, SID);
      const head = r.head;
      const rec = encodeEntry(head.hash, { version: 1, seat: 0, origin: 0, command: u16(1), state: new Uint8Array(32) });
      assert.deepEqual(r.apply(rec), { ok: false, code: 'command_rejected' });
      assert.equal(r.isUsable, true);
      assert.deepEqual(r.head, head);
      const s = new AsyncSession(game, { now: () => 0, sessionId: SID, seatCount: 1 });
      assert.deepEqual(s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), { ok: false, code: 'invalid', reason: 'no' });
      assert.equal(s.isUsable, true);
      assert.equal(s.currentVersion, 0);
    });

    test(`${name} from validate on a default, or from onDeadline, is a refused default`, () => {
      const throwing = () => {
        throw make();
      };
      for (const extra of [{ validate: throwing, onDeadline: () => ({ seat: 0, command: 1 }) }, { onDeadline: throwing }]) {
        const s = new AsyncSession(fragileGame(extra), { now: () => 0, sessionId: SID, seatCount: 1, turnTimeoutMs: 10 });
        assert.deepEqual(s.update(10), { ok: true, entry: undefined });
        assert.equal(s.counters.deadlineRefused, 1);
        assert.equal(s.isUsable, true);
        assert.deepEqual(s.update(9), { ok: false, code: 'time_backward' }, 'the clock moved');
        assert.deepEqual(s.update(19), { ok: true, entry: undefined }, 'the deadline moved on');
        assert.equal(s.counters.deadlineRefused, 1);
      }
    });
  }

  test('a throw of any other type is not disguised, and latches nothing', () => {
    const bug = () => {
      throw new TypeError('a bug');
    };
    const honest = new AsyncSession(fragileGame(), { now: () => 0, sessionId: SID, seatCount: 1 });
    const r = new AsyncReplica(fragileGame({ validate: bug }), honest.genesisRecord, SID);
    const rec = encodeEntry(r.head.hash, { version: 1, seat: 0, origin: 0, command: u16(1), state: new Uint8Array(32) });
    assert.throws(() => r.apply(rec), TypeError);
    assert.equal(r.isUsable, true);
    const s = new AsyncSession(fragileGame({ validate: bug }), { now: () => 0, sessionId: SID, seatCount: 1 });
    assert.throws(() => s.submit(0, { expectedVersion: 0, requestId: 'a', command: u16(1) }), TypeError);
    assert.equal(s.isUsable, true);
    const d = new AsyncSession(fragileGame({ onDeadline: bug }), { now: () => 0, sessionId: SID, seatCount: 1, turnTimeoutMs: 10 });
    assert.throws(() => d.update(10), TypeError);
    assert.equal(d.isUsable, true);
    assert.equal(d.counters.deadlineRefused, 0);
  });
});

describe('orders and small refusals (round 2)', () => {
  test('a resume with two faults reports the overflow first, as Rust does', () => {
    const huge = Number.MAX_VALUE;
    assert.throws(() => AsyncSession.resume(ticTacToe, { now: () => huge, sessionId: SID, seatCount: 2, turnTimeoutMs: huge }, new Uint8Array()), sessionCode('time_overflow'));
    assert.throws(() => AsyncSession.resume(ticTacToe, { now: () => NaN, sessionId: SID, seatCount: 2 }, new Uint8Array()), sessionCode('bad_time'));
    assert.throws(() => AsyncSession.resume(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2 }, new Uint8Array()), sessionCode('resume_refused'), 'the control');
  });

  test("a short head hash's reason is stated", () => {
    assert.throws(() => asyncHead(0, new Uint8Array(31)), (e) => e instanceof AsyncWireError && e.code === 'codec' && e.reason === 'out_of_range');
  });

  test('§4.3: at version 1 a wrong prev is judged before an out-of-session seat', () => {
    const { session } = setup();
    const gh = genesisHashOf(session.genesisRecord);
    const state = stateBytes(session.currentState);
    const bad = craftSnapshot(gh, 1, state, { prev: new Uint8Array(32).fill(9), seat: 2 });
    const o = { now: () => 0, sessionId: SID, seatCount: 2 };
    assert.throws(() => AsyncSession.resume(ticTacToe, o, bad), (e) => e instanceof AsyncSessionError && e.chain === 'snapshot_head_mismatch');
    assert.throws(() => verifySnapshot(ticTacToe, { genesisHash: gh, initialState: stateDigest(state), seatCount: 2 }, decodeSnapshot(bad)), chainCode('snapshot_head_mismatch'));
    // A replica at head 0 compares with its head first: §4.3 step 3.
    assert.deepEqual(replicaOf(session).reset(bad), { ok: false, code: 'hash_mismatch' });
    // The control: with the right prev the seat decides.
    assert.throws(() => AsyncSession.resume(ticTacToe, o, craftSnapshot(gh, 1, state, { prev: gh, seat: 2 })), (e) => e instanceof AsyncSessionError && e.chain === 'seat_not_in_session');
  });

  test('a decoder reason survives each path up: reset, head entry, resume, genesis', () => {
    const { session } = setup();
    const gh = genesisHashOf(session.genesisRecord);
    const wire = { ok: false, code: 'wire', wire: 'codec', reason: 'truncated' };
    const cut = session.snapshot().subarray(0, 40);
    assert.deepEqual(replicaOf(session).reset(cut), wire, 'a snapshot record');
    const prev = new Uint8Array(32).fill(1);
    const shortEntry = encodeSnapshot({ genesisHash: gh, version: 5, head: prev, headEntry: { prev, bytes: Uint8Array.of(1, 1) }, state: stateBytes(session.currentState) });
    assert.deepEqual(replicaOf(session).reset(shortEntry), wire, 'its head entry');
    const o = { now: () => 0, sessionId: SID, seatCount: 2 };
    for (const bad of [cut, shortEntry]) {
      assert.throws(() => AsyncSession.resume(ticTacToe, o, bad), (e) => e instanceof AsyncSessionError && e.chain === 'wire' && e.chainError?.reason === 'truncated');
    }
    assert.throws(() => new AsyncReplica(ticTacToe, session.genesisRecord.subarray(0, 10), SID), (e) => e instanceof AsyncChainError && e.wire === 'codec' && e.reason === 'truncated');
    assert.deepEqual(replicaOf(session).apply(Uint8Array.of(1, 1, 1)), wire, 'an entry');
  });

  test('a resumed session snapshots before any append, to the same bytes', () => {
    const { session } = setup();
    play(session, [4, 0]);
    const snap = session.snapshot();
    const s = AsyncSession.resume(ticTacToe, { now: () => 0, sessionId: SID, seatCount: 2 }, snap);
    assert.equal(hexOf(s.snapshot()), hexOf(snap));
  });

  test('a RequestIdReused moves no clock, and neither does an exhausted update', () => {
    const { session } = setup({ turnTimeoutMs: 1000 }, 0);
    assert.ok(session.submit(0, { expectedVersion: 0, requestId: 'a', command: cell(0) }, 100).ok);
    assert.deepEqual(session.submit(0, { expectedVersion: 1, requestId: 'a', command: cell(1) }, 1000), { ok: false, code: 'request_id_reused' });
    assert.deepEqual(session.update(999), { ok: true, entry: undefined }, 'an earlier now is still accepted');
    const gh = genesisHashOf(session.genesisRecord);
    const o = { now: () => 7000, sessionId: SID, seatCount: 2, turnTimeoutMs: 1000 };
    const s = AsyncSession.resume(ticTacToe, o, craftSnapshot(gh, MAX_CHAIN_VERSION, stateBytes(ticTacToe.initial())));
    assert.deepEqual(s.update(8500), { ok: false, code: 'chain_exhausted' });
    assert.deepEqual(s.update(8400), { ok: false, code: 'chain_exhausted' }, 'not time_backward: the refusal moved nothing');
  });

  test("a decoded record owns its bytes: wiping the caller's buffer leaves the head intact", () => {
    const { session } = setup();
    const [e] = play(session, [4]);
    const buffer = e!.slice();
    const r = replicaOf(session);
    assert.ok(r.apply(buffer).ok);
    const hash = hexOf(e!.subarray(e!.length - 32));
    const decoded = decodeEntry(buffer);
    buffer.fill(0);
    assert.equal(hexOf(r.head.hash), hash);
    assert.equal(hexOf(decoded.hash), hash);
    assert.equal(decoded.command[0], 4);
    assert.equal(hexOf(decoded.bytes), hexOf(e!));
  });

  test('an encoder states its reason', () => {
    const h = new Uint8Array(32);
    const says = (reason: string) => (e: unknown): boolean => e instanceof AsyncWireError && e.code === 'codec' && e.reason === reason;
    assert.throws(() => encodeEntry(new Uint8Array(31), { version: 1, seat: 0, origin: 0, command: cell(0), state: h }), says('out_of_range'), 'a field of the wrong length');
    assert.throws(() => encodeEntry(h, { version: 1, seat: 0, origin: 0, command: new Uint8Array(4097), state: h }), says('over_maximum'), 'a field over its cap');
    assert.throws(() => encodeSnapshot({ genesisHash: h, version: 0, head: h, headEntry: { prev: h, bytes: cell(0) }, state: cell(0) }), says('out_of_range'), 'a head entry at version 0');
    assert.throws(() => encodeSnapshot({ genesisHash: h, version: 1, head: h, state: cell(0) }), says('out_of_range'), 'none past it');
  });
});

describe('the example game', () => {
  test('its state codec refuses out-of-domain bytes', () => {
    const good = stateBytes(ticTacToe.initial());
    const dec = (b: Uint8Array) => ticTacToe.deserialize(new ByteReader(b));
    assert.deepEqual(dec(good), ticTacToe.initial());
    const at = (i: number, v: number) => {
      const b = good.slice();
      b[i] = v;
      return b;
    };
    assert.throws(() => dec(at(0, 3)), ProtocolError);
    assert.throws(() => dec(at(9, 2)), ProtocolError);
    assert.throws(() => dec(at(10, 4)), ProtocolError);
  });
});
