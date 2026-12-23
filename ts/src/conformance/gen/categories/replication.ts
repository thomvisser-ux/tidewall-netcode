import { ByteReader, ByteWriter, ProtocolError } from '../../../core/bytes.ts';
import { encodeRun } from '../../../core/runs.ts';
import type { MessageLink } from '../../../core/types.ts';
import { ReplicationClient } from '../../../replication/client.ts';
import { MAX_INPUT_SEQ, ReplicationServer } from '../../../replication/server.ts';
import { ReplicationMsg, type EntityState, type World } from '../../../replication/snapshot.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, hex, unhex, verdict, type Json, type JsonObject } from '../record.ts';
import { varU, varUPadded } from '../synth.ts';
import { ArenaGame, arenaInputCodec, arenaSchema, botInput, type ArenaGameOptions, type ArenaInput } from './arena.ts';

/**
 * The replication categories (CONTRACTS erratum C-E35, M2-WP3): the client's Welcome decoder
 * (`replication_welcome`), the server's Input decoder with its acknowledgement check and view-tick
 * clamp (`replication_input`), the client's Snapshot decode-and-apply on one message
 * (`replication_snapshot`) and over a message sequence (`replication_apply`), and the server's
 * bytes over a scripted session (`replication_server`). Every output is the TS reference's
 * (`src/replication/*` over the arena game of `examples/arena-replicated.ts`), which the Rust port
 * in netcore-replication matches.
 */

const noLink: MessageLink = { sendReliable: (): void => {}, sendUnreliable: (): void => {} };

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, got: Expect): void {
  if (expect !== got) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference gave ${got}`);
}

/** The arena input a byte holds, through the reference's codec. */
function input(b: number): ArenaInput {
  return arenaInputCodec.decode(new ByteReader(bytes(b)));
}

function inputByte(i: ArenaInput): number {
  const w = new ByteWriter(1);
  arenaInputCodec.encode(w, i);
  return w.finish()[0]!;
}

/** An Input as the TS client writes one: newestSeq, count, the run, ackTick + 1, the view tick. */
function inputMsg(newestSeq: number, inputs: readonly number[], ackTick: number, view256 = 0): Uint8Array {
  const w = new ByteWriter(64).u8(ReplicationMsg.Input).varU(newestSeq).varU(inputs.length);
  encodeRun(arenaInputCodec, w, inputs.map(input));
  return w
    .varU(ackTick + 1)
    .varU(view256)
    .finish();
}

const welcomeMsg = (tickRate: number, every: number, tick: number): Uint8Array =>
  new ByteWriter(16).u8(ReplicationMsg.Welcome).varU(tickRate).varU(every).varU(tick + 1).finish();

/** An entity update: id, flags (mask × 2 + isNew), the type if new, then varI deltas. */
function update(id: number, mask: number, isNew: boolean, type: number | undefined, deltas: readonly number[]): Uint8Array {
  const w = new ByteWriter(64).varU(id).varU(mask * 2 + (isNew ? 1 : 0));
  if (type !== undefined) w.varU(type);
  for (const d of deltas) w.varI(d);
  return w.finish();
}

/** A Snapshot: tick, baselineTick + 1, lastProcessedSeq + 1, the despawns, then the updates. */
function snapshotMsg(tick: number, baseline: number, seq: number, despawns: readonly number[], updates: readonly Uint8Array[]): Uint8Array {
  const w = new ByteWriter(64).u8(ReplicationMsg.Snapshot).varU(tick).varU(baseline + 1).varU(seq + 1).varU(despawns.length);
  for (const d of despawns) w.varU(d);
  w.varU(updates.length);
  return concat(w.finish(), ...updates);
}

function worldJson(world: World): Json {
  return [...world]
    .sort((a, b) => a[0] - b[0])
    .map(([id, e]: readonly [number, EntityState]) => ({ id, kind: e.type, fields: [...e.fields] }));
}

// ------------------------------------------------------------------ replication_welcome

export function replicationWelcomeRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect, note?: string): void => {
    if (omitted(name)) return;
    const c = new ReplicationClient({ schema: arenaSchema, input: arenaInputCodec, link: noLink });
    const v = verdict(() => {
      c.receive(b, 0);
      if (!c.isStarted) throw new GeneratorError('unexpected_verdict', `${name}: accepted without starting`);
      return { tickRate: c.tickRate, snapshotEveryTicks: c.snapshotEvery };
    }, ProtocolError);
    check(name, expect, v.ok ? 'accept' : 'reject');
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  add('default', welcomeMsg(60, 2, -1), 'accept', 'TS defaults, before the first tick');
  add('later', welcomeMsg(30, 3, 41), 'accept');
  add('min', welcomeMsg(1, 1, -1), 'accept');
  add('max', welcomeMsg(1000, 0xffffffff, MAX_INPUT_SEQ), 'accept', 'the longest Welcome: serverTick + 1 is 2^32 − 1');
  add('server-tick-any', concat(bytes(0x20, 60, 2), varU(0x80000000)), 'accept', 'serverTick + 1 is read and discarded');
  add('empty', bytes(), 'reject', 'truncated: an empty message');
  for (const t of [0x00, 0x10, 0x12, 0x21, 0x23, 0x2f, 0x30, 0xff]) {
    add(`type-${t.toString(16).padStart(2, '0')}`, bytes(t, 60, 2, 0), 'reject', 'unexpected type: no Welcome or Snapshot');
  }
  const full = welcomeMsg(60, 2, 9);
  for (let at = 1; at < full.length; at++) add(`truncated-${at}`, full.slice(0, at), 'reject', `truncated: ${at} of ${full.length} bytes`);
  add('non-canonical-tick-rate', concat(bytes(0x20), varUPadded(60, 1), bytes(2, 0)), 'reject', 'non-canonical varint: tickRate');
  add('non-canonical-every', concat(bytes(0x20, 60), varUPadded(2, 2), bytes(0)), 'reject', 'non-canonical varint: snapshotEveryTicks');
  add('non-canonical-server-tick', concat(bytes(0x20, 60, 2), varUPadded(0, 1)), 'reject', 'non-canonical varint: serverTick + 1');
  add('varu-overflow', concat(bytes(0x20, 60, 2), bytes(0xff, 0xff, 0xff, 0xff, 0x10)), 'reject', 'out of range: a fifth varU byte above 0x0f');
  add('tick-rate-0', welcomeMsg(0, 2, -1), 'reject', 'out of range: tickRate 0');
  add('tick-rate-1001', welcomeMsg(1001, 2, -1), 'reject', 'out of range: tickRate 1001');
  add('every-0', welcomeMsg(60, 0, -1), 'reject', 'out of range: snapshotEveryTicks 0');
  add('trailing', concat(welcomeMsg(60, 2, -1), bytes(0)), 'reject', 'trailing bytes: one byte after the Welcome');
  add('trailing-before-range', concat(welcomeMsg(0, 0, -1), bytes(7)), 'reject', 'trailing bytes: read before the ranges (TS order)');
  return set;
}

// ------------------------------------------------------------------ replication_input

/** The private per-client record of the reference server, read for the generator only. */
interface ClientView {
  queue: { seq: number; input: ArenaInput }[];
  ackTick: number;
  viewTick: number;
}

/** A reference server with one client (clientId 1) at server tick `tick` (−1: before the first). */
function serverAt(tick: number): ReplicationServer<ArenaInput> {
  // 1000 Hz, so a step is exactly 1 ms; maxInputQueue 16, so the queue holds every input.
  const s = new ReplicationServer<ArenaInput>({ game: new ArenaGame(), now: () => 0, tickRate: 1000, maxInputQueue: 16 });
  s.join(1, noLink);
  let now = 0;
  s.update(now);
  while (s.currentTick < tick) s.update((now += 1));
  if (s.currentTick !== tick) throw new GeneratorError('unexpected_verdict', `server at ${s.currentTick}, wanted ${tick}`);
  return s;
}

function clientView(s: ReplicationServer<ArenaInput>): ClientView {
  const c = (s as unknown as { clients: Map<number, ClientView> }).clients.get(1);
  if (c === undefined) throw new GeneratorError('unexpected_verdict', 'the reference server lost its client');
  return c;
}

export function replicationInputRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, serverTick: number, expect: Expect, note?: string): void => {
    if (omitted(name)) return;
    const s = serverAt(serverTick);
    const v = verdict(() => {
      s.receive(1, b);
      const c = clientView(s);
      return {
        seqs: c.queue.map((q) => q.seq),
        inputs: c.queue.map((q) => inputByte(q.input)),
        ackTick: c.ackTick,
        viewTick256: c.viewTick * 256,
      };
    }, ProtocolError);
    check(name, expect, v.ok ? 'accept' : 'reject');
    set.add({ case: name, in: { bytes: hex(b), serverTick }, out: v.ok ? v.value : 'reject', ...(note === undefined ? {} : { note }) });
  };
  const bot = (n: number, t0 = 0): number[] => Array.from({ length: n }, (_, k) => inputByte(botInput(3, t0 + k)));
  add('empty-run', inputMsg(0, [], -1), 10, 'accept', 'count 0: nothing queued');
  add('one', inputMsg(0, [0x05], -1), 10, 'accept');
  add('count-is-newest-plus-1', inputMsg(2, bot(3), 10, 77), 10, 'accept', 'inputs 0..=2; the ack equals the server tick');
  add('sixteen', inputMsg(500, bot(16, 100), 3, 300), 10, 'accept', 'the most inputs');
  add('max-seq', inputMsg(MAX_INPUT_SEQ, bot(16, 7), 0, 0), 10, 'accept', 'newestSeq 2^32 − 2');
  add('repeated-items', inputMsg(40, [0x15, 0x15, 0x15, 0x06, 0x06], 9), 10, 'accept', 'the run masks the repeats');
  add('lenient-mask', concat(bytes(0x21, 1, 2, 0b11, 0x05, 0x05), varU(0), varU(0)), 10, 'accept', 'E9: a set bit on an unchanged item is accepted');
  add('view-clamped', inputMsg(5, [0x05], 4, 0xffffffff), 10, 'accept', 'the view tick clamps to the server tick: 10 × 256');
  add('view-below', inputMsg(5, [0x05], 4, 2559), 10, 'accept');
  add('view-before-tick', inputMsg(5, [0x05], -1, 999), -1, 'accept', 'before the first tick the clamp is 0');
  add('ack-at-tick-0', inputMsg(0, [0x05], 0, 0), 0, 'accept');
  add('every-input-byte', inputMsg(15, [0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0a, 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18], 2), 10, 'accept');
  add('empty', bytes(), 10, 'reject', 'truncated: an empty message');
  for (const t of [0x00, 0x11, 0x20, 0x22, 0x2f, 0xff]) {
    add(`type-${t.toString(16).padStart(2, '0')}`, concat(bytes(t), inputMsg(0, [5], -1).slice(1)), 10, 'reject', 'unexpected type: a server accepts only Input');
  }
  const full = inputMsg(300, bot(4), 5, 1000);
  for (let at = 1; at < full.length; at++) add(`truncated-${at}`, full.slice(0, at), 10, 'reject', `truncated: ${at} of ${full.length} bytes`);
  add('non-canonical-seq', concat(bytes(0x21), varUPadded(3, 1), full.slice(3)), 10, 'reject', 'non-canonical varint: newestSeq');
  add('non-canonical-ack', concat(inputMsg(0, [], -1).slice(0, 4), varUPadded(1, 1), varU(0)), 10, 'reject', 'non-canonical varint: ackTick + 1');
  add('seq-over-max', concat(bytes(0x21), varU(0xffffffff), bytes(0, 0, 0, 0)), 10, 'reject', 'over a field maximum: newestSeq 2^32 − 1');
  add('count-17', concat(bytes(0x21, 100, 17), new Uint8Array(20)), 10, 'reject', 'over a field maximum: 17 inputs');
  add('count-above-seq', concat(bytes(0x21, 1, 3, 1, 5, 0, 0)), 10, 'reject', 'out of range: count 3 > newestSeq + 1');
  add('mask-above-count', concat(bytes(0x21, 5, 1, 0b10, 0, 0)), 10, 'reject', 'out of range: a run mask bit at or above the count');
  add('mask-missing-first', concat(bytes(0x21, 5, 2, 0b10, 5, 0, 0)), 10, 'reject', 'out of range: a non-empty run without bit 0');
  add('mask-on-empty', concat(bytes(0x21, 5, 0, 1, 0, 0)), 10, 'reject', 'out of range: an empty run with a mask');
  add('input-byte-20', concat(bytes(0x21, 0, 1, 1, 0x20, 0, 0)), 10, 'reject', 'out of range: an arena input with bit 5 set');
  add('input-axis-3', concat(bytes(0x21, 0, 1, 1, 0x03, 0, 0)), 10, 'reject', 'out of range: an arena axis field of 3');
  add('ack-beyond', inputMsg(0, [5], 11), 10, 'reject', 'ack beyond tick: an acknowledgement past the server tick');
  add('ack-before-first-tick', inputMsg(0, [5], 0), -1, 'reject', 'ack beyond tick: any acknowledgement before the first tick');
  add('trailing', concat(inputMsg(0, [5], 3), bytes(0)), 10, 'reject', 'trailing bytes: one byte after the view tick');
  add('trailing-before-ack', concat(inputMsg(0, [5], 50), bytes(0)), 10, 'reject', 'trailing bytes: checked before the acknowledgement (TS order)');
  return set;
}

// ------------------------------------------------------------------ replication_snapshot, replication_apply

type Outcome = 'welcome' | 'applied' | 'held' | 'stale' | 'missing_baseline' | 'before_welcome' | 'reject';

/** One message to a reference client, and what it did. */
function deliver(c: ReplicationClient<ArenaInput>, b: Uint8Array): { outcome: Outcome; out: JsonObject } {
  const started = c.isStarted;
  const before = { ...c.stats };
  const v = verdict(() => c.receive(b, 0), ProtocolError);
  if (!v.ok) return { outcome: 'reject', out: { outcome: 'reject' } };
  if (b[0] === ReplicationMsg.Welcome) return { outcome: 'welcome', out: { outcome: 'welcome' } };
  if (!started) return { outcome: 'before_welcome', out: { outcome: 'before_welcome' } };
  if (c.stats.snapshotsReceived === before.snapshotsReceived + 1) {
    return { outcome: 'applied', out: { outcome: 'applied', latestTick: c.latestTick, world: worldJson(c.latestWorld) } };
  }
  if (c.stats.missingBaseline === before.missingBaseline + 1) return { outcome: 'missing_baseline', out: { outcome: 'missing_baseline' } };
  if (c.stats.snapshotsStale === before.snapshotsStale + 1) return { outcome: 'stale', out: { outcome: 'stale' } };
  return { outcome: 'held', out: { outcome: 'held' } };
}

const newClient = (): ReplicationClient<ArenaInput> => new ReplicationClient({ schema: arenaSchema, input: arenaInputCodec, link: noLink });

const AV = 1;
const PK = 2;

export function replicationSnapshotRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect | 'missing_baseline', note?: string): void => {
    if (omitted(name)) return;
    const c = newClient();
    c.receive(welcomeMsg(60, 2, -1), 0);
    const r = deliver(c, b);
    const got = r.outcome === 'reject' ? 'reject' : r.outcome === 'missing_baseline' ? 'missing_baseline' : 'accept';
    if (got !== expect) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference gave ${r.outcome}`);
    set.add({ case: name, in: { bytes: hex(b) }, out: r.outcome === 'reject' ? 'reject' : r.out, ...(note === undefined ? {} : { note }) });
  };
  const avatar = (id: number, x: number, y: number, owner: number, score: number): Uint8Array => {
    const f = [x, y, owner, score];
    let mask = 0;
    for (let i = 0; i < 4; i++) if (f[i] !== 0) mask |= 1 << i;
    return update(id, mask, true, AV, f.filter((v) => v !== 0));
  };
  add('empty', snapshotMsg(0, -1, -1, [], []), 'accept', 'tick 0, no baseline, no entities');
  add('full', snapshotMsg(4, -1, 7, [], [avatar(1, 50_000, 50_000, 1, 0), avatar(2, 1, -1, 2, 0x7fffffff), update(1_000_000, 0b11, true, PK, [7919, 4729])]), 'accept');
  add('tick-max', snapshotMsg(MAX_INPUT_SEQ, -1, MAX_INPUT_SEQ, [], []), 'accept', 'tick 2^32 − 2 and lastProcessedSeq 2^32 − 2');
  add('zero-mask-new', snapshotMsg(1, -1, -1, [], [update(9, 0, true, PK, [])]), 'accept', 'a new entity with no set bit is all zeros');
  add('set-bit-zero-delta', snapshotMsg(1, -1, -1, [], [update(9, 0b11, true, PK, [0, 0])]), 'accept', 'a set bit with a zero delta is accepted');
  add('wrap', snapshotMsg(1, -1, -1, [], [update(9, 0b01, true, PK, [0x7fffffff]), update(9, 0b01, false, undefined, [1])]), 'accept', 'fields wrap at int32: INT_MAX + 1');
  add('twice', snapshotMsg(1, -1, -1, [], [update(5, 0b11, true, PK, [1, 2]), update(5, 0b10, false, undefined, [3])]), 'accept', 'two updates of one id apply in order');
  add('type-change', snapshotMsg(1, -1, -1, [], [update(5, 0b11, true, PK, [1, 2]), update(5, 0b1, true, AV, [9])]), 'accept', 'a new update for a held id replaces it');
  add('despawn-unknown', snapshotMsg(1, -1, -1, [77, 1_000_000], []), 'accept', 'despawning an id the world lacks is a no-op');
  add('missing-baseline', snapshotMsg(5, 3, -1, [], []), 'missing_baseline', 'the client holds no tick 3');
  add('missing-baseline-body-unread', concat(snapshotMsg(5, 3, -1, [], []).slice(0, 4), bytes(0xff, 0xff)), 'missing_baseline', 'a dropped Snapshot body is never read');
  add('empty-message', bytes(), 'reject', 'truncated: an empty message');
  for (const t of [0x00, 0x11, 0x21, 0x23, 0xff]) add(`type-${t.toString(16).padStart(2, '0')}`, concat(bytes(t), snapshotMsg(0, -1, -1, [], []).slice(1)), 'reject', 'unexpected type: a client accepts only Welcome and Snapshot');
  const full = snapshotMsg(4, -1, 7, [], [avatar(1, 50_000, 50_000, 1, 0)]);
  for (let at = 1; at < full.length; at++) add(`truncated-${at}`, full.slice(0, at), 'reject', `truncated: ${at} of ${full.length} bytes`);
  add('non-canonical-tick', concat(bytes(0x22), varUPadded(4, 1), bytes(0, 0, 0, 0)), 'reject', 'non-canonical varint: tick');
  add('non-canonical-delta', concat(snapshotMsg(1, -1, -1, [], []).slice(0, 5), bytes(1, 9, 0b11, PK), varUPadded(2, 1)), 'reject', 'non-canonical varint: a field delta');
  add('tick-over-max', concat(bytes(0x22), varU(0xffffffff), bytes(0, 0, 0, 0)), 'reject', 'over a field maximum: tick 2^32 − 1');
  add('despawns-4097', concat(bytes(0x22, 1, 0, 0), varU(4097)), 'reject', 'over a field maximum: 4097 despawns');
  add('updates-4097', concat(bytes(0x22, 1, 0, 0, 0), varU(4097)), 'reject', 'over a field maximum: 4097 updates');
  add('baseline-equal', concat(bytes(0x22, 5, 6, 0, 0, 0)), 'reject', 'out of range: baselineTick = tick');
  add('baseline-later', concat(bytes(0x22, 5, 9, 0, 0, 0)), 'reject', 'out of range: baselineTick > tick');
  add('baseline-at-tick-0', concat(bytes(0x22, 0, 1, 0, 0, 0)), 'reject', 'out of range: baselineTick 0 = tick 0');
  add('varu-overflow', concat(bytes(0x22), bytes(0xff, 0xff, 0xff, 0xff, 0x1f), bytes(0, 0, 0, 0)), 'reject', 'out of range: a fifth varU byte above 0x0f');
  add('unknown-type', snapshotMsg(1, -1, -1, [], [update(9, 0b1, true, 3, [1])]), 'reject', 'unknown entity type: type 3');
  add('unknown-type-0', snapshotMsg(1, -1, -1, [], [update(9, 0, true, 0, [])]), 'reject', 'unknown entity type: type 0');
  add('unknown-entity', snapshotMsg(1, -1, -1, [], [update(9, 0b1, false, undefined, [1])]), 'reject', 'unknown entity: a delta for an entity the baseline lacks');
  add('unknown-after-despawn', snapshotMsg(1, -1, -1, [9], [update(9, 0b11, true, PK, [1, 1]), update(9, 0b1, false, undefined, [1])]), 'accept', 'despawns come first: the id is new again after them');
  add('field-mask-avatar', snapshotMsg(1, -1, -1, [], [update(9, 0b10000, true, AV, [1])]), 'reject', 'field mask: bit 4 of an avatar');
  add('field-mask-pickup', snapshotMsg(1, -1, -1, [], [update(9, 0b100, true, PK, [1])]), 'reject', 'field mask: bit 2 of a pickup');
  add('field-mask-delta', snapshotMsg(1, -1, -1, [], [update(9, 0b11, true, PK, [1, 1]), update(9, 0b100, false, undefined, [1])]), 'reject', 'field mask: bit 2 of a held pickup');
  add('field-mask-top', snapshotMsg(1, -1, -1, [], [update(9, 0x7fffffff, true, AV, [1, 1, 1, 1])]), 'reject', 'field mask: every bit');
  add('trailing', concat(snapshotMsg(1, -1, -1, [], []), bytes(0)), 'reject', 'trailing bytes: one byte after the updates');
  return set;
}

interface ApplyCase {
  name: string;
  messages: Uint8Array[];
  note?: string;
}

function applyRecord(c: ApplyCase): { in: JsonObject; out: JsonObject } {
  const client = newClient();
  const steps: Json[] = [];
  c.messages.forEach((m, i) => {
    const r = deliver(client, m);
    steps.push(r.out);
    if (r.outcome === 'reject' && i !== c.messages.length - 1) throw new GeneratorError('unexpected_verdict', `${c.name}: a FATAL message must be the last`);
  });
  return { in: { messages: c.messages.map(hex) }, out: { steps } };
}

/** The Snapshots and Welcome a reference server sends client 1 over a short session, with every
 * third Snapshot lost; the client acknowledges what it applies. */
function sessionMessages(ticks: number, options: ArenaGameOptions, budget: number): Uint8Array[] {
  const toClient: Uint8Array[] = [];
  const delivered: Uint8Array[] = [];
  const game = new ArenaGame(options);
  const server = new ReplicationServer<ArenaInput>({ game, now: () => 0, tickRate: 50, snapshotEveryTicks: 1, maxSnapshotBytes: budget });
  const link: MessageLink = { sendReliable: (p) => void toClient.push(p), sendUnreliable: (p) => void toClient.push(p) };
  const client = new ReplicationClient<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: (): void => {}, sendUnreliable: (p) => server.receive(1, p) } });
  server.join(1, link);
  server.join(2, noLink);
  let now = 0;
  server.update(now);
  let k = 0;
  for (let t = 0; t < ticks; t++) {
    server.update((now += 20));
    for (const m of toClient.splice(0)) {
      if (m[0] === ReplicationMsg.Snapshot && k++ % 3 === 2) continue;
      delivered.push(m);
      client.receive(m, now);
    }
    client.update(now, () => botInput(0, t));
  }
  return delivered;
}

export function replicationApplyRecords(): RecordSet {
  const set = new RecordSet();
  const add = (c: ApplyCase): void => {
    if (omitted(c.name)) return;
    const r = applyRecord(c);
    set.add({ case: c.name, in: r.in, out: r.out, ...(c.note === undefined ? {} : { note: c.note }) });
  };
  const W = welcomeMsg(60, 2, -1);
  const p = (id: number, dx: number, dy: number, isNew = false): Uint8Array => update(id, 0b11, isNew, isNew ? PK : undefined, [dx, dy]);
  const s0 = snapshotMsg(0, -1, -1, [], [p(1, 10, 20, true), p(2, 30, 40, true), p(3, 50, 60, true)]);
  const s2 = snapshotMsg(2, 0, 4, [], [p(1, 1, 1)]);
  const s4 = snapshotMsg(4, 2, 9, [2], [p(4, 7, 7, true)]);
  add({ name: 'before-welcome', messages: [bytes(0x22, 0xff), s0, W, s0], note: 'Snapshots before the Welcome are dropped unread' });
  add({ name: 'delta-chain', messages: [W, s0, s2, s4, s2, snapshotMsg(3, 0, 1, [1], []), snapshotMsg(6, 1, -1, [], []), snapshotMsg(8, 4, 12, [], [p(4, -7, -7)])], note: 'deltas, a held tick, an older tick applied, a missing baseline' });
  add({ name: 'held-body-unread', messages: [W, s0, concat(s0.slice(0, 4), bytes(0xff))], note: 'a held tick is dropped before its body is read' });
  add({ name: 'fatal-ends', messages: [W, s0, snapshotMsg(2, 0, -1, [], [update(99, 1, false, undefined, [1])])], note: 'a delta for an entity the baseline lacks' });
  add({ name: 'fatal-before-held', messages: [W, s0, bytes(0x22, 0, 1, 0)], note: 'the baseline check is FATAL before the held check' });
  add({ name: 'type-change', messages: [W, s0, snapshotMsg(2, 0, -1, [], [update(1, 0b1, true, AV, [5])])], note: 'id 1 becomes an avatar' });
  add({ name: 'second-welcome', messages: [W, s0, welcomeMsg(20, 1, 30), snapshotMsg(2, 0, -1, [], [])], note: 'a second Welcome keeps the worlds' });
  add({ name: 'history-slot', messages: [W, s0, snapshotMsg(128, -1, -1, [], [p(9, 1, 1, true)]), snapshotMsg(130, 0, -1, [], [])], note: 'tick 128 takes tick 0’s slot in a 128-tick history: its baseline is gone' });
  add({ name: 'stale', messages: [W, snapshotMsg(130, -1, -1, [], [p(9, 1, 1, true)]), snapshotMsg(3, -1, -1, [], []), snapshotMsg(2, -1, -1, [], [p(8, 1, 1, true)]), snapshotMsg(132, 130, -1, [], [p(9, 1, 1)])], note: 'tick 2 is a 128-tick history behind tick 130: stale, and tick 130’s world survives (review M2-WP3 A)' });
  add({ name: 'stale-missing-baseline', messages: [W, snapshotMsg(130, -1, -1, [], [p(9, 1, 1, true)]), snapshotMsg(2, 1, -1, [], [])], note: 'stale before the baseline lookup: tick 2 against an unheld baseline 1 is stale, not missing_baseline (review M2-WP3 V1)' });
  add({ name: 'stale-body-unread', messages: [W, snapshotMsg(130, -1, -1, [], [p(9, 1, 1, true)]), snapshotMsg(2, -1, -1, [], [update(9, 0b1, true, 77, [1])])], note: 'a stale Snapshot whose body names an unknown type is dropped unread, not FATAL (review M2-WP3 V1)' });
  add({ name: 'session', messages: sessionMessages(40, { pickups: 12, movingPickups: true }, 1100), note: 'a reference server’s Welcome and Snapshots, a third of them lost' });
  add({ name: 'session-budget', messages: sessionMessages(30, { pickups: 60, movingPickups: true }, 120), note: 'as session, under a 96-byte budget' });
  return set;
}

// ------------------------------------------------------------------ replication_server

type ServerEvent = { event: 'join'; client: number } | { event: 'leave'; client: number } | { event: 'receive'; client: number; bytes: string } | { event: 'update'; nowMs: number };

interface ServerCase {
  name: string;
  config: { tickRate: number; snapshotEveryTicks: number; maxSnapshotBytes: number; maxInputQueue: number; historyTicks: number };
  game: { pickups: number; moving: boolean; radius?: number };
  events: ServerEvent[];
  note?: string;
}

const DEFAULTS = { tickRate: 50, snapshotEveryTicks: 2, maxSnapshotBytes: 1100, maxInputQueue: 8, historyTicks: 64 };

function serverRecord(c: ServerCase): { in: JsonObject; out: JsonObject } {
  if (1000 % c.config.tickRate !== 0) throw new GeneratorError('bad_value', `${c.name}: a step must be whole milliseconds`);
  const options: ArenaGameOptions = { pickups: c.game.pickups, movingPickups: c.game.moving, ...(c.game.radius === undefined ? {} : { interestRadiusMm: c.game.radius }) };
  const server = new ReplicationServer<ArenaInput>({ game: new ArenaGame(options), now: () => 0, ...c.config });
  let sent: Json[] = [];
  const link = (client: number): MessageLink => ({
    sendReliable: (b) => void sent.push({ client, reliable: true, bytes: hex(b) }),
    sendUnreliable: (b) => void sent.push({ client, reliable: false, bytes: hex(b) }),
  });
  const joined: number[] = [];
  const out: Json[] = [];
  for (const e of c.events) {
    sent = [];
    if (e.event === 'join') {
      // The port's handles count up from 1 in join order; the TS server takes the clientId.
      if (e.client !== joined.length + 1) throw new GeneratorError('bad_value', `${c.name}: clients must join as 1, 2, …`);
      joined.push(e.client);
      server.join(e.client, link(e.client));
    } else if (e.event === 'leave') {
      server.leave(e.client);
    } else if (e.event === 'receive') {
      const v = verdict(() => server.receive(e.client, unhex(e.bytes)), ProtocolError);
      if (!v.ok) {
        out.push({ fatal: true });
        continue;
      }
    } else {
      server.update(e.nowMs);
    }
    out.push({ sent });
  }
  const stats = joined.flatMap((id): Json[] => {
    const s = server.clientStats(id);
    if (s === undefined) return [];
    return [{ client: id, inputsRepeated: s.inputsRepeated, inputsEvicted: s.inputsDropped, snapshotsSent: s.snapshotsSent, fullSnapshots: s.fullSnapshots, entitiesDeferred: s.entitiesDeferred, bytesSent: s.bytesSent, largestSnapshotBytes: s.largestSnapshotBytes }];
  });
  const inJson: JsonObject = { config: c.config, game: c.game, events: c.events };
  return { in: inJson, out: { events: out, stats } };
}

export function replicationServerRecords(): RecordSet {
  const set = new RecordSet();
  const add = (c: ServerCase): void => {
    if (omitted(c.name)) return;
    const r = serverRecord(c);
    set.add({ case: c.name, in: r.in, out: r.out, ...(c.note === undefined ? {} : { note: c.note }) });
  };
  const join = (client: number): ServerEvent => ({ event: 'join', client });
  const leave = (client: number): ServerEvent => ({ event: 'leave', client });
  const recv = (client: number, b: Uint8Array): ServerEvent => ({ event: 'receive', client, bytes: hex(b) });
  const upd = (nowMs: number): ServerEvent => ({ event: 'update', nowMs });
  /** Updates every step from `from` for `n` steps of `stepMs`. */
  const updates = (from: number, n: number, stepMs: number): ServerEvent[] => Array.from({ length: n }, (_, k) => upd(from + (k + 1) * stepMs));
  const b = (player: number, t: number): number => inputByte(botInput(player, t));

  add({
    name: 'basic',
    config: { ...DEFAULTS, snapshotEveryTicks: 1 },
    game: { pickups: 5, moving: false },
    events: [join(1), join(2), upd(0), upd(20), recv(1, inputMsg(0, [0x06], 0)), recv(2, inputMsg(1, [0x09, 0x09], 0)), upd(40), upd(60), recv(1, inputMsg(2, [0x06, 0x16, 0x16], 2)), upd(80), leave(2), upd(100), upd(120)],
    note: 'joins, acknowledged deltas, an unchanged world, a leave',
  });
  add({
    name: 'late-join',
    config: DEFAULTS,
    game: { pickups: 3, moving: true },
    events: [join(1), upd(0), ...updates(0, 5, 20), join(2), ...updates(100, 4, 20), recv(2, inputMsg(0, [0x05], 6)), ...updates(180, 3, 20)],
    note: 'a Welcome carries the server tick + 1',
  });
  add({
    name: 'moving',
    config: DEFAULTS,
    game: { pickups: 20, moving: true },
    events: [join(1), join(2), join(3), upd(0), ...Array.from({ length: 12 }, (_, t): ServerEvent[] => [upd((t + 1) * 20), recv(1, inputMsg(t, [b(0, t)], t - (t % 2) - 2 < -1 ? -1 : t - (t % 2) - 2)), recv(3, inputMsg(t, [b(2, t)], -1))]).flat()],
    note: 'client 1 acknowledges two ticks late; client 2 sends nothing; client 3 never acknowledges',
  });
  add({
    name: 'budget',
    config: { ...DEFAULTS, snapshotEveryTicks: 1, maxSnapshotBytes: 96 },
    game: { pickups: 60, moving: false },
    events: [join(1), upd(0), ...Array.from({ length: 25 }, (_, t): ServerEvent[] => [upd((t + 1) * 20), recv(1, inputMsg(t, [0x05], t))]).flat()],
    note: 'a 72-byte budget: deferral and the starvation-free accumulators',
  });
  add({
    name: 'budget-moving',
    config: { ...DEFAULTS, maxSnapshotBytes: 200 },
    game: { pickups: 80, moving: true },
    events: [join(1), join(2), upd(0), ...Array.from({ length: 30 }, (_, t): ServerEvent[] => [upd((t + 1) * 20), recv(1, inputMsg(t, [b(0, t)], t === 0 ? -1 : t - 1 - ((t - 1) % 2)))]).flat()],
    note: 'moving pickups under a 176-byte budget; client 2 never acknowledges',
  });
  add({
    name: 'interest',
    config: { ...DEFAULTS, snapshotEveryTicks: 1 },
    game: { pickups: 4, moving: false, radius: 10 },
    events: [join(1), join(2), join(3), upd(0), upd(20), ...Array.from({ length: 6 }, (_, t): ServerEvent[] => [recv(1, inputMsg(t, [0x06], t)), recv(2, inputMsg(t, [0x04], t)), recv(3, inputMsg(t, [0x09], t)), upd((t + 2) * 20)]).flat()],
    note: 'radius 10 mm (integral priorities): avatars move apart and despawn from each other',
  });
  add({
    name: 'queue',
    config: { ...DEFAULTS, snapshotEveryTicks: 1, maxInputQueue: 4 },
    game: { pickups: 0, moving: false },
    events: [join(1), upd(0), recv(1, inputMsg(11, Array.from({ length: 12 }, (_, k) => (k % 2 === 0 ? 0x06 : 0x16)), -1)), recv(1, inputMsg(12, [0x09, 0x0a], -1)), ...updates(0, 8, 20)],
    note: 'a burst past the queue depth: evictions, then repeats',
  });
  add({
    name: 'history',
    config: { ...DEFAULTS, snapshotEveryTicks: 1, historyTicks: 4 },
    game: { pickups: 2, moving: true },
    events: [join(1), upd(0), upd(20), recv(1, inputMsg(0, [0x05], 0)), ...updates(20, 6, 20)],
    note: 'an acknowledgement older than the history falls back to a full snapshot',
  });
  add({
    name: 'fatal',
    config: DEFAULTS,
    game: { pickups: 1, moving: false },
    events: [join(1), upd(0), upd(20), recv(1, inputMsg(0, [0x05], 1)), recv(1, bytes(0x21, 0, 2)), recv(1, concat(inputMsg(0, [0x05], 0), bytes(0))), recv(1, bytes(0x22, 0)), recv(1, bytes()), recv(1, inputMsg(0, [0x05], 0)), upd(40)],
    note: 'FATAL messages change nothing',
  });
  add({
    name: 'catch-up',
    config: { ...DEFAULTS, tickRate: 100 },
    game: { pickups: 2, moving: true },
    events: [join(1), upd(0), upd(5), upd(15), upd(500), upd(509), upd(510)],
    note: 'more than 8 ticks due runs 8 and drops the rest',
  });
  add({
    name: 'rejoin-new-id',
    config: { ...DEFAULTS, snapshotEveryTicks: 1 },
    game: { pickups: 2, moving: false },
    events: [join(1), join(2), upd(0), upd(20), leave(1), upd(40), join(3), upd(60), recv(3, inputMsg(0, [0x06], 2)), upd(80)],
    note: 'a leave and a later join under a new id (handles are never reused)',
  });
  add({
    name: 'despawn-cut',
    config: { ...DEFAULTS, snapshotEveryTicks: 1, maxSnapshotBytes: 48 },
    game: { pickups: 0, moving: false },
    events: [
      ...Array.from({ length: 20 }, (_, i) => join(i + 1)),
      upd(0),
      ...Array.from({ length: 14 }, (_, t): ServerEvent[] => [upd((t + 1) * 20), recv(1, inputMsg(t, [0x05], t))]).flat(),
      ...Array.from({ length: 19 }, (_, i) => leave(i + 2)),
      ...Array.from({ length: 4 }, (_, t): ServerEvent[] => [upd((t + 15) * 20), recv(1, inputMsg(t + 14, [0x05], t + 14))]).flat(),
    ],
    note: 'a 24-byte budget: 19 avatars leave at once and the quarter-budget cut spreads their despawns over snapshots (review M2-WP3 C)',
  });
  add({
    name: 'r32-shape',
    config: DEFAULTS,
    game: { pickups: 468, moving: true },
    events: [...Array.from({ length: 32 }, (_, i) => join(i + 1)), upd(0), ...Array.from({ length: 4 }, (_, t): ServerEvent[] => [...Array.from({ length: 32 }, (_, i) => recv(i + 1, inputMsg(t, [b(i, t)], t >= 2 ? 0 : -1))), upd((t + 1) * 20)]).flat()],
    note: 'R32’s shape at 50 Hz (a whole-millisecond step): 32 players and 468 moving pickups, the budget binding',
  });
  return set;
}
