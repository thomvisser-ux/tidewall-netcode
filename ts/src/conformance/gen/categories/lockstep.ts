import { ByteReader, ByteWriter, ProtocolError } from '../../../core/bytes.ts';
import { fnv1a32 } from '../../../core/hash.ts';
import { encodeRow, encodeRun } from '../../../core/runs.ts';
import type { MessageLink } from '../../../core/types.ts';
import { LockstepMsg, decodeConfirm, decodeInputs, decodeState } from '../../../lockstep/messages.ts';
import { LockstepServer } from '../../../lockstep/server.ts';
import { GeneratorError, RecordSet, bytes, concat, hex, omitted, verdict, type Json, type JsonObject } from '../record.ts';
import { u32le, varU, varUPadded } from '../synth.ts';
import { arenaLockstep, type ArenaInput, type ArenaState } from './arena.ts';

/**
 * The lockstep categories (CONTRACTS erratum C-E34, M2-WP2): the v1 State, Inputs and Confirm
 * decoders (`lockstep_state`, `lockstep_inputs`, `lockstep_confirm`), each a whole transport
 * message, type byte first, through the receive paths' own decoders (ts/src/lockstep/messages.ts)
 * with the arena sim; and the server's commit trace (`lockstep_commit`), a scripted session of
 * joins, leaves, received Inputs and updates through the TS LockstepServer, recording every message
 * it sends. Every output is the TS reference's, which the Rust port in netcore-lockstep matches.
 */

const { sim, codec } = arenaLockstep;

/** An arena input as its wire byte. */
function inputByte(i: ArenaInput): number {
  const w = new ByteWriter(1);
  codec.encode(w, i);
  return w.finish()[0]!;
}

/** The arena input of wire byte `b` (it must be one the codec accepts). */
function inputOf(b: number): ArenaInput {
  return codec.decode(new ByteReader(bytes(b)));
}

const N = inputOf(0x05); // neutral: dx 0, dy 0, no boost
const R = inputOf(0x06); // right
const L = inputOf(0x04); // left
const UB = inputOf(0x11); // up and boost: (dx + 1) | (dy + 1) << 2 | boost << 4

function serialize(s: ArenaState): Uint8Array {
  const w = new ByteWriter(1024);
  sim.serialize(s, w);
  return w.finish();
}

const tickPlus1 = (t: number): Uint8Array => varU(t + 1);

/** The row's bytes: a full first row (`prev` undefined) or a delta row. */
function row(items: readonly ArenaInput[], prev?: readonly ArenaInput[]): Uint8Array {
  const w = new ByteWriter(64);
  encodeRow(codec, w, items, prev);
  return w.finish();
}

function run(items: readonly ArenaInput[]): Uint8Array {
  const w = new ByteWriter(64);
  encodeRun(codec, w, items);
  return w.finish();
}

// ------------------------------------------------------------------ lockstep_state

interface StateFields {
  reason?: number;
  slot?: number;
  playerCount?: number;
  tickRate?: number;
  hashInterval?: number;
  tick?: number;
  last?: readonly ArenaInput[];
  state?: Uint8Array;
}

function stateMsg(f: StateFields): Uint8Array {
  const pc = f.playerCount ?? 2;
  const st = f.state ?? serialize(sim.create(7, pc));
  return concat(
    bytes(LockstepMsg.State, f.reason ?? 0),
    varU(f.slot ?? 0),
    varU(pc),
    varU(f.tickRate ?? 60),
    varU(f.hashInterval ?? 30),
    tickPlus1(f.tick ?? -1),
    row(f.last ?? Array.from({ length: pc }, () => N)),
    varU(st.length),
    st,
  );
}

export function lockstepStateRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: 'accept' | 'reject', note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      if (r.u8() !== LockstepMsg.State) throw new ProtocolError('not a State');
      const m = decodeState(sim, r);
      return {
        reason: m.reason,
        slot: m.slot,
        playerCount: m.playerCount,
        tickRate: m.tickRate,
        hashInterval: m.hashInterval,
        tick: m.tick,
        lastInputs: m.lastInputs.map(inputByte),
        state: hex(serialize(m.state)),
      };
    }, ProtocolError);
    if ((v.ok ? 'accept' : 'reject') !== expect) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}`);
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  // Accepted: player counts, slots, ticks, rates, intervals and both reasons.
  add('pc-1', stateMsg({ playerCount: 1 }), 'accept');
  add('pc-32-slot-31', stateMsg({ playerCount: 32, slot: 31, last: Array.from({ length: 32 }, (_, i) => inputOf([0x05, 0x06, 0x04, 0x15][i % 4]!)) }), 'accept');
  add('tick-0', stateMsg({ tick: 0, last: [R, L] }), 'accept');
  add('tick-max', stateMsg({ tick: 0xfffffffe }), 'accept', 'tick+1 = 2^32 − 1');
  add('rate-1', stateMsg({ tickRate: 1, hashInterval: 1 }), 'accept');
  add('rate-1000', stateMsg({ tickRate: 1000, hashInterval: 0xffffffff }), 'accept');
  add('reason-resync', stateMsg({ reason: 1, tick: 99 }), 'accept', 'the port never sends one; its client accepts one, as TS');
  add('sim-of-3-players', stateMsg({ playerCount: 2, state: serialize(sim.create(1, 3)) }), 'accept', 'the decoder cannot see the mismatch; the client faults at its first step');
  add('sim-of-0-players', stateMsg({ playerCount: 1, state: serialize({ rng: [1, 2, 3, 4], coinX: 0, coinY: 0, players: [] }) }), 'accept');
  const stepped = sim.create(3, 4);
  for (let t = 0; t < 50; t++) sim.step(stepped, [R, L, N, UB], t);
  add('pc-4-stepped', stateMsg({ playerCount: 4, slot: 2, tick: 49, last: [R, L, N, UB], state: serialize(stepped) }), 'accept');
  // Rejected: the type, the header domains, the row, the field and the ends.
  add('empty', bytes(), 'reject', 'truncated: no type byte');
  for (const t of [LockstepMsg.Inputs, LockstepMsg.Confirm, 0x20, 0x00]) add(`type-${t.toString(16).padStart(2, '0')}`, concat(bytes(t), stateMsg({}).slice(1)), 'reject', 'out of range: a type the client does not accept as State');
  add('reason-2', stateMsg({ reason: 2 }), 'reject', 'out of range: reason 2');
  add('slot-eq-pc', stateMsg({ slot: 2 }), 'reject', 'out of range: slot = playerCount');
  add('pc-0', concat(bytes(LockstepMsg.State, 0), varU(0), varU(0), varU(60), varU(30), varU(0), varU(0), varU(0)), 'reject', 'out of range: playerCount 0');
  add('pc-33', stateMsg({ playerCount: 33, slot: 0, last: Array.from({ length: 32 }, () => N) }).slice(0, 4), 'reject', 'out of range: playerCount 33');
  add('rate-0', stateMsg({ tickRate: 0 }), 'reject', 'out of range: tickRate 0');
  add('rate-1001', stateMsg({ tickRate: 1001 }), 'reject', 'out of range: tickRate 1001');
  add('interval-0', stateMsg({ hashInterval: 0 }), 'reject', 'out of range: hashInterval 0');
  const good = stateMsg({ tick: 4, last: [R, L] });
  for (const at of [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, good.length - 1]) add(`truncated-${at}`, good.slice(0, at), 'reject', `truncated: ${at} of ${good.length} bytes`);
  add('slot-non-canonical', concat(bytes(LockstepMsg.State, 0), varUPadded(0, 1), good.slice(3)), 'reject', 'non-canonical varint: slot 0 as 0x80 0x00');
  add('row-not-full', concat(good.slice(0, 7), bytes(0x01, 0x06), good.slice(10)), 'reject', 'out of range: a first row without every bit');
  add('row-input-3', concat(good.slice(0, 7), bytes(0x03, 0x07, 0x06), good.slice(10)), 'reject', 'out of range: an arena input with dx field 3');
  add('field-over-max', concat(good.slice(0, 10), varU(2 ** 20 + 1)), 'reject', 'over a field maximum: a state field of 2^20 + 1 bytes');
  const st = serialize(sim.create(7, 2));
  add('field-trailing', concat(good.slice(0, 10), varU(st.length + 1), st, bytes(0)), 'reject', 'trailing bytes: one byte after the sim state, inside the field (the C15 conformance fix)');
  add('message-trailing', concat(good, bytes(0)), 'reject', 'trailing bytes: one byte after the message');
  add('state-truncated', concat(good.slice(0, 10), varU(20), st.slice(0, 20)), 'reject', 'truncated: a 20-byte sim state');
  add('state-count-33', concat(good.slice(0, 10), varU(25), st.slice(0, 24), varU(33)), 'reject', 'over a field maximum: a sim state of 33 players');
  return set;
}

// ------------------------------------------------------------------ lockstep_inputs

function inputsMsg(confirmed: number, start: number, items: readonly ArenaInput[], hash?: { tick: number; value: number }): Uint8Array {
  return concat(
    bytes(LockstepMsg.Inputs),
    tickPlus1(confirmed),
    varU(start),
    varU(items.length),
    run(items),
    hash === undefined ? bytes(0) : concat(bytes(1), varU(hash.tick), u32le(hash.value)),
  );
}

export function lockstepInputsRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: 'accept' | 'reject', note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      if (r.u8() !== LockstepMsg.Inputs) throw new ProtocolError('not an Inputs');
      const m = decodeInputs(codec, r);
      return {
        confirmedTick: m.ack,
        startTick: m.start,
        inputs: m.inputs.map(inputByte),
        ...(m.hash === undefined ? {} : { hashTick: m.hash.tick, hash: m.hash.value }),
      };
    }, ProtocolError);
    if ((v.ok ? 'accept' : 'reject') !== expect) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}`);
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  add('empty-run', inputsMsg(-1, 0, []), 'accept');
  add('one', inputsMsg(-1, 0, [R]), 'accept');
  add('repeats', inputsMsg(10, 11, [R, R, R, L, L, N]), 'accept');
  add('thirty-two', inputsMsg(0, 1, Array.from({ length: 32 }, (_, i) => (i % 5 === 0 ? R : N))), 'accept');
  add('hash', inputsMsg(29, 30, [N, N], { tick: 30, value: 0xdeadbeef }), 'accept');
  add('hash-tick-max', inputsMsg(5, 6, [], { tick: 0xffffffff, value: 0 }), 'accept', 'hashTick is raw: any varU');
  add('start-max', inputsMsg(0xfffffffe, 0xffffffff, [UB, UB]), 'accept', 'startTick is raw: any varU');
  add('lenient-mask', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(2), bytes(0b11, 0x06, 0x06, 0)), 'accept', 'E9: a set bit on an unchanged item is accepted');
  add('empty', bytes(), 'reject', 'truncated: no type byte');
  for (const t of [LockstepMsg.State, LockstepMsg.Confirm, 0x21, 0x30, 0xff]) add(`type-${t.toString(16).padStart(2, '0')}`, concat(bytes(t), inputsMsg(-1, 0, []).slice(1)), 'reject', 'out of range: a type the server does not accept');
  add('count-33', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(33)), 'reject', 'over a field maximum: 33 inputs');
  add('mask-above-count', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(1), bytes(0b11, 0x06, 0x06, 0)), 'reject', 'out of range: a run bit at or above the count');
  add('run-without-bit-0', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(2), bytes(0b10, 0x06, 0)), 'reject', 'out of range: a non-empty run without bit 0');
  add('empty-run-with-mask', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(0), bytes(0b01, 0)), 'reject', 'out of range: an empty run with a non-zero mask');
  add('input-out-of-range', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(1), bytes(0b1, 0x20, 0)), 'reject', 'out of range: an arena input with bit 5 set');
  add('has-hash-2', concat(bytes(LockstepMsg.Inputs), varU(0), varU(0), varU(0), bytes(0, 2)), 'reject', 'out of range: hasHash 2');
  add('start-non-canonical', concat(bytes(LockstepMsg.Inputs), varU(0), varUPadded(3, 2), varU(0), bytes(0, 0)), 'reject', 'non-canonical varint: startTick 3 padded');
  add('ack-overflow', concat(bytes(LockstepMsg.Inputs), bytes(0xff, 0xff, 0xff, 0xff, 0x1f), varU(0), varU(0), bytes(0, 0)), 'reject', 'out of range: a fifth varint byte above 0x0f');
  const h = inputsMsg(29, 30, [N], { tick: 30, value: 7 });
  for (const at of [1, 2, 3, 4, 5, 6, 7, 8, 11]) add(`truncated-${at}`, h.slice(0, at), 'reject', `truncated: ${at} of ${h.length} bytes`);
  add('trailing', concat(h, bytes(0)), 'reject', 'trailing bytes: one byte after the message');
  return set;
}

// ------------------------------------------------------------------ lockstep_confirm

function confirmMsg(highest: number, head: number, start: number, rows: readonly (readonly ArenaInput[])[]): Uint8Array {
  const parts: Uint8Array[] = [bytes(LockstepMsg.Confirm), tickPlus1(highest), tickPlus1(head), varU(start), varU(rows.length)];
  rows.forEach((r, i) => parts.push(row(r, rows[i - 1])));
  return concat(...parts);
}

export function lockstepConfirmRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, playerCount: number, b: Uint8Array, expect: 'accept' | 'reject', note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const r = new ByteReader(b);
      if (r.u8() !== LockstepMsg.Confirm) throw new ProtocolError('not a Confirm');
      const m = decodeConfirm(codec, r, playerCount);
      return { highestInputTick: m.highestInputTick, head: m.head, startTick: m.start, rows: m.rows.map((x) => x.map(inputByte)) };
    }, ProtocolError);
    if ((v.ok ? 'accept' : 'reject') !== expect) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}`);
    set.add({ case: name, in: { playerCount, bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  const rows2 = (n: number): ArenaInput[][] => Array.from({ length: n }, (_, t) => [t % 3 === 0 ? R : L, t % 7 === 0 ? UB : N]);
  add('empty-no-head', 2, confirmMsg(-1, -1, 0, []), 'accept');
  add('empty-any-start', 2, confirmMsg(-1, -1, 0xffffffff, []), 'accept', 'count 0 is accepted whatever its startTick');
  add('one-row', 2, confirmMsg(3, 0, 0, rows2(1)), 'accept');
  add('rows-to-head', 2, confirmMsg(40, 30, 21, rows2(10)), 'accept', 'the last row is the head');
  add('sixty-four', 2, confirmMsg(70, 63, 0, rows2(64)), 'accept');
  add('pc-1', 1, confirmMsg(9, 9, 5, [[R], [R], [L], [N], [N]]), 'accept');
  add('pc-32', 32, confirmMsg(9, 9, 8, [Array.from({ length: 32 }, (_, i) => (i % 2 ? R : N)), Array.from({ length: 32 }, () => N)]), 'accept');
  add('head-max', 2, confirmMsg(0xfffffffe, 0xfffffffe, 0xfffffffe, rows2(1)), 'accept');
  add('lenient-row', 1, concat(bytes(LockstepMsg.Confirm), varU(0), varU(2), varU(0), varU(2), bytes(0x01, 0x06, 0x01, 0x06)), 'accept', 'E9: a delta row bit set on an unchanged input is accepted');
  add('empty', 2, bytes(), 'reject', 'truncated: no type byte');
  for (const t of [LockstepMsg.State, LockstepMsg.Inputs, 0x22, 0xff]) add(`type-${t.toString(16).padStart(2, '0')}`, 2, concat(bytes(t), confirmMsg(-1, -1, 0, []).slice(1)), 'reject', 'out of range: a type the client does not accept as Confirm');
  add('beyond-head', 2, confirmMsg(40, 29, 21, rows2(10)), 'reject', 'out of range: startTick + count − 1 > head');
  add('rows-no-head', 2, confirmMsg(-1, -1, 0, rows2(1)), 'reject', 'out of range: a row with no head');
  add('beyond-u32', 2, confirmMsg(0, 0xfffffffe, 0xffffffff, rows2(2)), 'reject', 'out of range: startTick + count − 1 past 2^32 − 1, no wrap');
  add('count-65', 2, concat(bytes(LockstepMsg.Confirm), varU(0), varU(0), varU(0), varU(65)), 'reject', 'over a field maximum: 65 rows');
  add('first-row-not-full', 2, concat(bytes(LockstepMsg.Confirm), varU(0), varU(1), varU(0), varU(1), bytes(0b01, 0x06)), 'reject', 'out of range: a first row without every bit');
  add('row-bit-above', 2, concat(bytes(LockstepMsg.Confirm), varU(0), varU(1), varU(0), varU(2), bytes(0b11, 0x06, 0x06, 0b100)), 'reject', 'out of range: a row bit at or above the player count');
  add('row-input-out-of-range', 1, concat(bytes(LockstepMsg.Confirm), varU(0), varU(0), varU(0), varU(1), bytes(0b1, 0x0c)), 'reject', 'out of range: an arena input with dy field 3');
  add('other-player-count', 3, confirmMsg(40, 30, 21, rows2(10)), 'reject', 'out of range: rows of two read as rows of three');
  add('head-non-canonical', 2, concat(bytes(LockstepMsg.Confirm), varU(0), varUPadded(1, 1), varU(0), varU(0)), 'reject', 'non-canonical varint: head+1 = 1 padded');
  const good = confirmMsg(40, 30, 28, rows2(3));
  for (const at of [1, 2, 3, 4, 5, 6, 8, good.length - 1]) add(`truncated-${at}`, 2, good.slice(0, at), 'reject', `truncated: ${at} of ${good.length} bytes`);
  add('trailing', 2, concat(good, bytes(0)), 'reject', 'trailing bytes: one byte after the message');
  return set;
}

// ------------------------------------------------------------------ lockstep_commit

type CommitEvent =
  | { event: 'join'; peer: number }
  | { event: 'leave'; peer: number }
  | { event: 'receive'; peer: number; bytes: Uint8Array }
  | { event: 'update'; now: number };

interface CommitCase {
  name: string;
  playerCount: number;
  tickRate: number;
  seed: number;
  hashInterval?: number;
  historyTicks?: number;
  maxLeadTicks?: number;
  maxMessageBytes?: number;
  events: CommitEvent[];
  note?: string;
}

/** The TS server's defaults for a config the case leaves out (server.ts's constructor). */
function config(c: CommitCase): Required<Omit<CommitCase, 'name' | 'events' | 'note'>> {
  return {
    playerCount: c.playerCount,
    tickRate: c.tickRate,
    seed: c.seed,
    hashInterval: c.hashInterval ?? Math.max(1, Math.round(c.tickRate / 2)),
    historyTicks: c.historyTicks ?? 1024,
    maxLeadTicks: c.maxLeadTicks ?? c.tickRate * 2,
    maxMessageBytes: c.maxMessageBytes ?? 1100,
  };
}

const MICROS = 1_000_000;

/**
 * Refuses an update time within 1 µs of a tick boundary, or a heartbeat gap of exactly 50 ms
 * (C15 › Tick schedule): there TS's binary64 milliseconds and the port's integer microseconds can
 * disagree by one tick or one Confirm, so a vector there would pin a rounding, not a behaviour.
 * Boundaries are k × 10^6 ÷ rate µs after the start, shifted by whole ticks after a catch-up skip.
 */
function checkTime(name: string, start: number, now: number, rate: number): void {
  const residue = ((now - start) * rate) % MICROS;
  if (residue !== 0 && (residue < rate || MICROS - residue < rate)) {
    throw new GeneratorError('bad_value', `${name}: update at ${now} µs is within 1 µs of a tick boundary`);
  }
}

function commitRecord(c: CommitCase): { in: JsonObject; out: JsonObject } {
  const o = config(c);
  let nowUs = 0;
  type Sent = { peer: number; reliable: boolean; bytes: Uint8Array };
  let sent: Sent[] = [];
  const link = (peer: number): MessageLink => ({
    sendReliable: (b) => sent.push({ peer, reliable: true, bytes: b.slice() }),
    sendUnreliable: (b) => sent.push({ peer, reliable: false, bytes: b.slice() }),
  });
  const server = new LockstepServer({ sim, playerCount: o.playerCount, tickRate: o.tickRate, seed: o.seed, now: () => nowUs / 1000, hashInterval: o.hashInterval, historyTicks: o.historyTicks, maxLeadTicks: o.maxLeadTicks, maxMessageBytes: o.maxMessageBytes });
  const results: Json[] = [];
  const joined: number[] = [];
  let start: number | undefined;
  const lastConfirm = new Map<number, { at: number; head: number }>();
  for (const e of c.events) {
    sent = [];
    if (e.event === 'join') {
      const slot = server.join(e.peer, link(e.peer));
      if (slot === null) results.push({ code: 'full' });
      else {
        joined.push(e.peer);
        results.push({ code: 'accept', slot, sent: sent.map((s) => hex(s.bytes)) });
      }
    } else if (e.event === 'leave') {
      server.leave(e.peer);
      joined.splice(joined.indexOf(e.peer), 1);
      results.push({ code: 'accept' });
    } else if (e.event === 'receive') {
      const v = verdict(() => server.receive(e.peer, e.bytes), ProtocolError);
      results.push({ code: v.ok ? 'accept' : 'fatal' });
    } else {
      if (e.now < nowUs) throw new GeneratorError('bad_value', `${c.name}: time went backward`);
      nowUs = e.now;
      start ??= e.now;
      checkTime(c.name, start, e.now, o.tickRate);
      const headBefore = server.headTick;
      server.update(e.now / 1000);
      // The heartbeat compares now − lastSent < 50 ms only while the head is unchanged; at a gap
      // of exactly 50 ms binary64 milliseconds could round either way.
      if (server.headTick === headBefore) {
        for (const [peer, last] of lastConfirm) {
          if (e.now - last.at === 50_000 && last.head === headBefore) throw new GeneratorError('bad_value', `${c.name}: peer ${peer}'s heartbeat at exactly 50 ms`);
        }
      }
      for (const s of sent) {
        if (s.reliable) throw new GeneratorError('unexpected_verdict', `${c.name}: TS sent a State in an update (a resync, which the port defers to M2-WP15)`);
        lastConfirm.set(s.peer, { at: e.now, head: server.headTick });
      }
      results.push({ code: 'accept', head: server.headTick, sent: sent.map((s) => ({ peer: s.peer, bytes: hex(s.bytes) })) });
    }
  }
  const stats = joined.map((peer) => {
    const s = server.playerStats(peer)!;
    if (s.resyncs !== 0 || s.desyncs !== 0) throw new GeneratorError('unexpected_verdict', `${c.name}: TS resynced peer ${peer}, which the port defers to M2-WP15`);
    return { peer, lateInputs: s.lateInputs, substitutedTicks: s.substitutedTicks, rejectedInputs: s.rejectedInputs };
  });
  const events: Json[] = c.events.map((e) => (e.event === 'receive' ? { event: 'receive', peer: e.peer, bytes: hex(e.bytes) } : { ...e }));
  const inJson: JsonObject = { ...o, events };
  return { in: inJson, out: { results, stats, stateHash: fnv1a32(serialize(server.authoritativeState)) } };
}

/** 60 Hz: tick T is due ⌈(T + 1) × 10^6 ÷ 60⌉ µs after the first update; this is half a tick after it. */
const mid60 = (t: number): number => Math.ceil(((t + 1) * MICROS) / 60) + 8_333;

export function lockstepCommitRecords(): RecordSet {
  const set = new RecordSet();
  const add = (c: CommitCase): void => {
    if (omitted(c.name)) return;
    const r = commitRecord(c);
    set.add({ case: c.name, in: r.in, out: r.out, ...(c.note === undefined ? {} : { note: c.note }) });
  };
  const join = (peer: number): CommitEvent => ({ event: 'join', peer });
  const leave = (peer: number): CommitEvent => ({ event: 'leave', peer });
  const recv = (peer: number, b: Uint8Array): CommitEvent => ({ event: 'receive', peer, bytes: b });
  const update = (now: number): CommitEvent => ({ event: 'update', now });
  const ins = (ack: number, startTick: number, items: readonly ArenaInput[], hash?: { tick: number; value: number }): Uint8Array => inputsMsg(ack, startTick, items, hash);
  const T0 = 1_000; // the first update's time, so t₀ is not 0

  // (a) on-time inputs, substitution and an empty slot.
  add({
    name: 'lc-a',
    playerCount: 3,
    tickRate: 60,
    seed: 1,
    events: [join(1), join(2), update(T0), recv(1, ins(-1, 0, [R, R, L, L])), recv(2, ins(-1, 0, [UB])), update(T0 + mid60(3)), recv(1, ins(3, 4, [N, R])), update(T0 + mid60(6))],
    note: 'slot 2 empty (neutral); slot 1 repeats its last input',
  });
  // (b) late inputs merged into the next uncommitted tick.
  add({
    name: 'lc-b',
    playerCount: 2,
    tickRate: 60,
    seed: 2,
    events: [join(10), join(11), update(T0), update(T0 + mid60(2)), recv(11, ins(-1, 0, [UB, R, L, N, N])), update(T0 + mid60(5)), recv(10, ins(5, 0, [R, R, R, R, R, R, R, R])), update(T0 + mid60(8))],
    note: 'merge keeps the newer stick and ORs the boosts; each late input counted',
  });
  // (c) the lead limit.
  add({
    name: 'lc-c',
    playerCount: 1,
    tickRate: 60,
    seed: 3,
    maxLeadTicks: 5,
    events: [join(1), update(T0), update(T0 + mid60(0)), recv(1, ins(0, 1, Array.from({ length: 10 }, () => R))), update(T0 + mid60(3)), recv(1, ins(3, 0xfffffff0, [L, L, L])), update(T0 + mid60(4))],
    note: 'inputs beyond head + maxLead are rejected with the rest of their message; a huge startTick never wraps',
  });
  // (d) after a stall, exactly 4 × tickRate ticks commit.
  add({
    name: 'lc-d',
    playerCount: 1,
    tickRate: 30,
    seed: 4,
    events: [join(1), update(T0), recv(1, ins(-1, 0, [R])), update(T0 + 10_000_000 + 16_000), recv(1, ins(119, 120, [L])), update(T0 + 10_000_000 + 16_000 + 40_000)],
    note: '300 ticks due, 120 commit; the start moves forward by the rest',
  });
  // (e) the row budget: 56 bytes hold the 37-byte first row of 32 players and then only
  // the deltas that fit; with 36 bytes not even the first row fits, and the Confirm is empty.
  const changing = Array.from({ length: 32 }, (_, i) => [R, L, UB, N][i % 4]!);
  add({
    name: 'lc-e',
    playerCount: 32,
    tickRate: 60,
    seed: 5,
    maxMessageBytes: 80,
    events: [join(1), join(2), update(T0), recv(1, ins(-1, 0, changing)), update(T0 + mid60(40)), recv(2, ins(20, 21, [R])), update(T0 + mid60(41))],
    note: 'a 56-byte row budget',
  });
  add({ name: 'budget-below-a-row', playerCount: 32, tickRate: 60, seed: 5, maxMessageBytes: 60, events: [join(1), update(T0), update(T0 + mid60(3))], note: 'a 36-byte budget holds no 37-byte first row' });
  add({ name: 'row-cap', playerCount: 2, tickRate: 60, seed: 5, events: [join(1), update(T0), recv(1, ins(-1, 0, changing)), update(T0 + mid60(80))], note: 'at most 64 rows' });
  // (f) the 50 ms Confirm heartbeat with the head unchanged (10 Hz: a tick every 100 ms).
  add({
    name: 'lc-f',
    playerCount: 1,
    tickRate: 10,
    seed: 6,
    events: [join(1), update(T0), update(T0 + 30_000), update(T0 + 49_000), update(T0 + 51_000), update(T0 + 99_000), update(T0 + 100_500), update(T0 + 120_000)],
    note: 'no Confirm within 50 ms of the last unless the head moved',
  });
  // (g) FATAL messages, judged before anything changes.
  add({
    name: 'lc-g',
    playerCount: 1,
    tickRate: 60,
    seed: 7,
    events: [join(1), update(T0), update(T0 + mid60(2)), recv(1, ins(3, 3, [R])), recv(1, bytes(LockstepMsg.State)), recv(1, bytes()), recv(1, ins(2, 3, [L])), update(T0 + mid60(4))],
    note: 'an acknowledgement beyond the head, a State, an empty message: FATAL, and nothing changed',
  });
  // Joins, leaves and rejoins: the lowest free slot, a full session, late joiners' State.
  add({
    name: 'join-leave',
    playerCount: 2,
    tickRate: 60,
    seed: 8,
    events: [join(1), join(2), join(3), update(T0), recv(2, ins(-1, 0, [R, R, R])), update(T0 + mid60(2)), leave(1), join(3), update(T0 + mid60(4)), leave(2), update(T0 + mid60(5)), join(4), update(T0 + mid60(6))],
    note: 'join order is the Confirm order; a rejoined slot takes the State at the head',
  });
  // Hash reports that match (the port compares; TS would resync a mismatch, so none is built here).
  const hashes = new Map<number, number>();
  {
    const s = sim.create(9, 1);
    for (let t = 0; t <= 20; t++) {
      sim.step(s, [N], t);
      hashes.set(t, fnv1a32(serialize(s)));
    }
  }
  add({
    name: 'hash-reports',
    playerCount: 1,
    tickRate: 60,
    seed: 9,
    hashInterval: 5,
    events: [join(1), update(T0), update(T0 + mid60(12)), recv(1, ins(12, 13, [], { tick: 10, value: hashes.get(10)! })), recv(1, ins(12, 13, [], { tick: 7, value: 1 })), recv(1, ins(12, 13, [], { tick: 15, value: 1 })), update(T0 + mid60(20)), recv(1, ins(20, 21, [N], { tick: 20, value: hashes.get(20)! }))],
    note: 'matching, not-a-hash-tick and future reports: none changes the session',
  });
  // Acknowledgements move the Confirm window; the first update sends from tick 0.
  add({
    name: 'ack-window',
    playerCount: 2,
    tickRate: 60,
    seed: 10,
    events: [join(5), update(T0), update(T0 + mid60(9)), recv(5, ins(4, 10, [R, R])), update(T0 + mid60(10)), recv(5, ins(10, 12, [L])), update(T0 + mid60(11)), join(6), update(T0 + mid60(12)), recv(6, ins(11, 13, [UB])), update(T0 + mid60(13))],
  });
  // A long session at the L32 rates: 32 players, 300 ticks, inputs from 8 of them.
  {
    const ev: CommitEvent[] = [];
    for (let p = 1; p <= 32; p++) ev.push(join(p));
    ev.push(update(T0));
    const pattern = [R, R, L, N, UB, N, N, L];
    for (let k = 0; k < 30; k++) {
      for (let p = 1; p <= 8; p++) {
        const start = k * 10 + p - 1;
        ev.push(recv(p, ins(Math.max(-1, k * 10 - 3), start, Array.from({ length: 12 }, (_, i) => pattern[(i + p + k) % pattern.length]!))));
      }
      ev.push(update(T0 + mid60(k * 10 + 9)));
    }
    add({ name: 'l32-shape', playerCount: 32, tickRate: 60, seed: 0x4d500001, hashInterval: 30, historyTicks: 1024, maxLeadTicks: 120, events: ev, note: 'L32 rates: 60 Hz, hash every 30, history 1024, lead 120' });
  }
  // Small history: a player that never acknowledges falls behind it (TS would resync; the port
  // counts it). The case stops before that tick.
  add({
    name: 'history-edge',
    playerCount: 1,
    tickRate: 60,
    seed: 11,
    historyTicks: 8,
    events: [join(1), update(T0), update(T0 + mid60(7))],
    note: 'from = 0 = head − history + 1: the last tick before the player is behind',
  });
  // Assorted rates.
  for (const [rate, seed] of [
    [1, 12],
    [7, 13],
    [1000, 14],
  ] as const) {
    const step = MICROS / rate;
    const mid = (t: number): number => Math.ceil((t + 1) * step) + Math.floor(step / 2);
    add({ name: `rate-${rate}`, playerCount: 2, tickRate: rate, seed, events: [join(1), join(2), update(T0), recv(1, ins(-1, 0, [R, L, R])), update(T0 + mid(2)), recv(2, ins(1, 0, [UB, UB, UB, UB])), update(T0 + mid(5))] });
  }
  add({ name: 'idle', playerCount: 4, tickRate: 60, seed: 15, events: [update(T0), update(T0 + mid60(30)), join(1), update(T0 + mid60(31))], note: 'ticks commit with nobody joined; a joiner gets the state at the head' });
  return set;
}
