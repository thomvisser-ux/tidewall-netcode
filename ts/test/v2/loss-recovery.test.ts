// The v2 replication server under heavy loss (C15v2 › Replication; M2-WP26, from M2-E22's "known, a follow-up"),
// beside crates/netcore-replication's `a_lost_writes_scores_come_back_once_a_later_ack_shows_it_lost` and
// `a_stale_ack_diffs_against_the_world_the_client_acknowledged`:
// - a write's score clears when the link takes it, and comes back once the newest ack passes its Snapshot without
//   naming it, so the lost entities are written next instead of waiting a rotation;
// - an ack more than a history old still names a world the client holds, so the Snapshot diffs against it rather
//   than going out full from the empty world, which the budget caps and the client takes as its whole world.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ByteReader } from '../../src/core/bytes.ts';
import { ConfigError } from '../../src/core/config.ts';
import { SendErrorV2 } from '../../src/net/reliable-v2.ts';
import { WORLD_HISTORY } from '../../src/replication/client.ts';
import { MAX_CLIENT_WORLD_ENTITIES_V2, ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import type { AuthoritativeGame } from '../../src/replication/server.ts';
import { CLIENT_WORLD_HISTORY, ReplicationServerV2, pinHolds } from '../../src/replication/server-v2.ts';
import { encodeWelcomeV2 } from '../../src/replication/wire-v2.ts';
import type { EntityState } from '../../src/replication/snapshot.ts';
import { arenaInputCodec, type ArenaInput } from '../../examples/arena-lockstep.ts';

const simId = new Uint8Array(32).fill(5);
const STEP_MS = 1000 / 60;

const still: ArenaInput = { dx: 0, dy: 0, boost: false };

/** `pickups` entities whose one field changes every tick, so every one is always owed. */
class Churn implements AuthoritativeGame<ArenaInput> {
  readonly input = arenaInputCodec;
  readonly neutralInput = still;
  readonly schema = { 1: 1, 2: 2 };
  readonly world = new Map<number, EntityState>();
  constructor(pickups: number) {
    for (let i = 0; i < pickups; i++) this.world.set(1000 + i, { type: 2, fields: Int32Array.of(i, -i) });
  }
  onJoin(clientId: number): void {
    this.world.set(clientId, { type: 1, fields: Int32Array.of(0) });
  }
  onLeave(clientId: number): void {
    this.world.delete(clientId);
  }
  applyInput(): void {}
  step(): void {
    for (const [id, e] of this.world) if (id >= 1000) e.fields[0] = (e.fields[0]! + 1) | 0;
  }
  entities(): Iterable<readonly [number, EntityState]> {
    return this.world;
  }
}

/** A converged session: a server whose budget writes a fraction of the pickups per Snapshot, and its client. */
function rig(pickups: number) {
  let now = 0;
  const queued = { on: false };
  const outbox: Uint8Array[] = [];
  const server = new ReplicationServerV2<ArenaInput>({
    game: new Churn(pickups),
    now: () => now,
    simId,
    maxWorldEntities: 1000,
    maxSnapshotBytes: 24 + 48,
    onModelClose: () => {},
  });
  const inputs: Uint8Array[] = [];
  const client = new ReplicationClientV2<ArenaInput>({
    schema: { 1: 1, 2: 2 },
    input: arenaInputCodec,
    link: { sendReliable: () => {}, sendUnreliable: (b) => void inputs.push(b) },
    simId,
    maxWorldEntities: 1000,
    onModelClose: () => {},
  });
  server.join(1, {
    sendReliable: (b) => client.receive(b, now),
    sendUnreliable: (b) => void outbox.push(b),
    unreliableQueued: () => queued.on,
  });
  /** One tick; returns the Snapshot it made, if any, undelivered. */
  const tick = (): Uint8Array | undefined => {
    now += STEP_MS;
    server.update(now);
    return outbox.splice(0).pop();
  };
  /** The client takes `m` (or nothing) and acknowledges its newest. */
  const deliver = (m: Uint8Array | undefined): void => {
    if (m !== undefined) client.receive(m, now);
    client.update(now, () => still);
    for (const i of inputs.splice(0)) server.receive(1, i);
  };
  const next = (): Uint8Array => {
    for (let k = 0; k < 8; k++) {
      const m = tick();
      if (m !== undefined) return m;
      deliver(undefined);
    }
    throw new Error('no Snapshot in 8 ticks');
  };
  for (let k = 0; k < 160; k++) deliver(tick());
  assert.equal(client.latestWorld.size, pickups + 1, 'converged');
  /** The client takes `m` and acknowledges nothing: its Inputs are lost. */
  const take = (m: Uint8Array): void => client.receive(m, now);
  return { server, client, tick, deliver, next, take, queued };
}

function header(m: Uint8Array): { tick: number; baseline: number } {
  const r = new ByteReader(m);
  r.u8();
  const tick = r.varU();
  return { tick, baseline: r.varU() - 1 };
}

/** The ids a Snapshot updates, read from its bytes (PROTOCOL §Replication's grammar). */
function written(m: Uint8Array): number[] {
  const r = new ByteReader(m);
  r.u8();
  r.varU();
  r.varU();
  r.varU();
  for (let n = r.varU(); n > 0; n--) r.varU();
  const ids: number[] = [];
  for (let n = r.varU(); n > 0; n--) {
    ids.push(r.varU());
    const flags = r.varU();
    if (flags % 2 === 1) r.varU();
    for (let mask = Math.floor(flags / 2); mask > 0; mask = Math.floor(mask / 2)) if (mask % 2 === 1) r.varI();
  }
  return ids;
}

test("M2-WP26: a lost write's score comes back once a later ack shows it lost; delivered, the rotation moves on", () => {
  const scenario = (loseFirst: boolean) => {
    const { server, deliver, next } = rig(30);
    const m1 = next();
    deliver(loseFirst ? undefined : m1);
    const m2 = next();
    deliver(m2);
    const m3 = next();
    deliver(m3);
    const [w1, w2, w3] = [written(m1), written(m2), written(m3)];
    return { lost: w1.filter((i) => !w2.includes(i)), w1, w3, restored: server.counters.scores_restored };
  };
  const { lost, w3, restored } = scenario(true);
  assert.ok(lost.length >= 5 && w3.length >= 5, `the budget binds: ${lost} ${w3}`);
  if (lost.length >= w3.length) assert.ok(w3.every((i) => lost.includes(i)), `the lost ones first: lost ${lost}, written ${w3}`);
  else assert.ok(lost.every((i) => w3.includes(i)), `lost ${lost}, written ${w3}`);
  assert.equal(restored, lost.length);
  const control = scenario(false);
  assert.equal(control.restored, 0, 'the control: nothing restored');
  assert.ok(!control.w3.every((i) => control.w1.includes(i)), 'the control: the rotation moves on past a delivered write');
  assert.notDeepEqual(control.w3, w3, 'the restore is what changed the order');
});

test('M2-WP26: a stale ack diffs against the world the client acknowledged, which it keeps whole', () => {
  for (const [silent, stale] of [
    [40, false],
    [80, true],
    [200, true],
  ] as const) {
    const { server, client, tick, deliver, next } = rig(60);
    const acked = client.latestTick;
    const held = client.latestWorld.size;
    const full = server.clientStats(1)!.fullSnapshots;
    for (let k = 0; k < silent; k++) {
      tick();
      deliver(undefined);
    }
    const m = next();
    const h = header(m);
    assert.equal(h.tick - acked >= 64, stale, `${silent} ticks`);
    assert.equal(h.baseline, acked, `${silent} ticks: on the acknowledged world`);
    deliver(m);
    assert.equal(client.latestTick, h.tick);
    assert.equal(client.latestWorld.size, held, `${silent} ticks: the client keeps every entity it held`);
    assert.equal(server.clientStats(1)!.fullSnapshots, full, `${silent} ticks`);
    assert.equal(server.counters.stale_baselines > 0, stale, `${silent} ticks`);
    // The ack moves on: the next Snapshot is on it, and nothing stale follows.
    const before = server.counters.stale_baselines;
    const m2 = next();
    assert.equal(header(m2).baseline, h.tick);
    assert.equal(server.counters.stale_baselines, before);
  }
});

test('M2-WP26 review F3: what a lost write gives back stays bounded while acks lag, and an entity owed nothing keeps no write', () => {
  // White-box: the writes a client's entities hold, read through the server's private state.
  const writesOf = (server: ReplicationServerV2<ArenaInput>): Map<number, { tick: number; own: number }> =>
    (server as unknown as { extras: Map<number, { writes: Map<number, { tick: number; own: number }> }> }).extras.get(1)!.writes;
  // 6 pickups under a budget that writes them all: each is written in every Snapshot, and every ack is
  // delivered two Snapshots late, so each write is superseded before its ack comes.
  const { server, tick, deliver } = rig(6);
  const late: (Uint8Array | undefined)[] = [];
  let most = 0;
  for (let k = 0; k < 400; k++) {
    late.push(tick());
    while (late.length > 3) deliver(late.shift());
    if (k > 100) for (const w of writesOf(server).values()) most = Math.max(most, w.own);
  }
  assert.ok(most > 0, 'the control: writes were in flight');
  assert.ok(most <= 3, `a give-back of ${most} after 400 ticks`);
  // A pickup that is no longer visible is owed nothing: its write goes.
  const game = (server as unknown as { o: { game: { world: Map<number, unknown> } } }).o.game;
  game.world.delete(1000);
  for (let k = 0; k < 12; k++) deliver(tick());
  assert.equal(writesOf(server).has(1000), false, 'an entity no longer visible keeps no write');
});

test('M2-WP26 review F1: a late ack whose record is gone diffs against the ack before it, which the client still holds', () => {
  const at = (silence: number, after: number) => {
    const { server, client, tick, deliver, next, take } = rig(60);
    const acked = client.latestTick;
    // The client applies T, built on `acked`, and every Input acknowledging it is lost.
    const m = next();
    const t = header(m).tick;
    assert.equal(header(m).baseline, acked);
    take(m);
    for (let k = 0; k < silence; k++) tick();
    deliver(undefined); // the ack of T arrives
    for (let k = 0; k < after; k++) {
      tick();
      deliver(undefined);
    }
    const m2 = next();
    const h = header(m2);
    const size = client.latestWorld.size;
    deliver(m2);
    return { acked, t, h, size, after: client.latestWorld.size, older: server.counters.older_baselines };
  };
  const late = at(80, 0);
  assert.equal(late.h.baseline, late.acked, 'on the world acknowledged before');
  assert.equal(late.after, late.size, 'the client keeps every entity it held');
  assert.equal(late.older, 1);
  const held = at(10, 0);
  assert.equal(held.h.baseline, held.t, 'an ack whose record is held is the baseline itself');
  assert.equal(held.older, 0);
  const long = at(140, 0);
  assert.equal(long.h.baseline, long.acked, 'a long silence alone changes nothing');
  assert.equal(long.after, long.size);
  const proven = at(80, 300);
  assert.equal(proven.h.baseline, proven.acked, 'nothing sent on its slot: held, however long the ack stays');
});

test('M2-WP26 review F1: a record newer than the ack is pinned, and an ack naming it acknowledges it', () => {
  type PinView = { tick: number; acked: boolean };
  const pinsOf = (server: ReplicationServerV2<ArenaInput>): PinView[] =>
    (server as unknown as { extras: Map<number, { pins: PinView[] }> }).extras.get(1)!.pins;
  const { server, client, tick, deliver, next, take, queued } = rig(60);
  const acked = client.latestTick;
  // Nothing more is sent for a while: the client's last Snapshot T waits on the link.
  const m = next();
  const t = header(m).tick;
  take(m);
  queued.on = true;
  for (let k = 0; k < 70; k++) tick();
  queued.on = false;
  // Sends resume, lost, until one reuses T's slot.
  for (let k = 0; k < 80 && !pinsOf(server).some((p) => p.tick === t); k++) tick();
  assert.ok(pinsOf(server).some((p) => p.tick === t && !p.acked), 'T, newer than the ack, is kept');
  assert.ok(pinsOf(server).some((p) => p.tick === acked && p.acked), JSON.stringify(pinsOf(server)));
  deliver(undefined); // the ack of T
  const m2 = next();
  assert.equal(header(m2).baseline, t, 'T, kept past the ring, is the baseline');
  const pin = pinsOf(server).find((p) => p.tick === t)!;
  assert.equal(pin.acked, true, 'acknowledged once an ack names it');
  assert.equal(pinsOf(server).filter((p) => p.acked).length, 1, 'one acknowledged record, the newest');
});

test('M2-E23: a v2 client keeps at least 128 worlds, so its world is at most 8,192 entities', () => {
  // TS has no world-history option: the client keeps WORLD_HISTORY, and the server relies on it.
  assert.equal(WORLD_HISTORY, 128);
  assert.equal(CLIENT_WORLD_HISTORY, WORLD_HISTORY);
  assert.equal(MAX_CLIENT_WORLD_ENTITIES_V2, 8192);
  const closes: string[] = [];
  const client = (limit: number) =>
    new ReplicationClientV2<ArenaInput>({
      schema: { 1: 1, 2: 2 },
      input: arenaInputCodec,
      link: { sendReliable: () => {}, sendUnreliable: () => {} },
      simId,
      maxWorldEntities: limit,
      onModelClose: (c) => closes.push(c.reason),
    });
  assert.throws(() => client(8193), (e: unknown) => e instanceof ConfigError && e.field === 'maxWorldEntities');
  const welcome = (cap: number): Uint8Array => encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: 0, simId, maxWorldEntities: cap });
  client(8192).receive(welcome(8192), 0);
  assert.deepEqual(closes, [], '8,192 is accepted');
  client(8192).receive(welcome(8193), 0);
  assert.deepEqual(closes, ['incompatible'], '8,193 is not');
  const server = (cap: number): unknown => new ReplicationServerV2<ArenaInput>({ game: new Churn(0), now: () => 0, simId, maxWorldEntities: cap, onModelClose: () => {} });
  assert.ok(server(8192));
  assert.throws(() => server(8193), (e: unknown) => e instanceof ConfigError && e.field === 'maxWorldEntities');
});

test('M2-WP26 review F1: when a client whose newest is the ack still holds an earlier acknowledged world', () => {
  const pin = (acked: boolean, shadow: number | null) => ({ tick: 100, acked, shadow });
  assert.equal(pinHolds(pin(true, null), 100), true, "the ack's own");
  assert.equal(pinHolds(pin(true, null), 240), true, "an earlier ack's");
  assert.equal(pinHolds(pin(false, null), 180), false, 'never acknowledged');
  assert.equal(pinHolds(pin(true, 228), 200), false, 'a Snapshot on its slot was sent, even after its newest: it may arrive first');
  assert.equal(pinHolds(pin(true, 228), 240), false, 'and before it');
  assert.equal(pinHolds(pin(true, null), 99), false, 'newer than the ack');
});

test('M2-WP26 review G2: a Snapshot on its own baseline slot is not sent, so a reordered one cannot displace the world', () => {
  const { server, client, tick, deliver, next, take } = rig(60);
  const p = client.latestTick;
  const kept: Uint8Array[] = [];
  while (server.currentTick < p + 132) {
    const m = tick();
    if (m !== undefined) kept.push(m);
  }
  const at = (n: number): Uint8Array | undefined => kept.find((m) => header(m).tick === n);
  assert.equal(at(p + 128), undefined, 'not sent on its own baseline slot');
  assert.equal(server.counters.own_slot_skips, 1);
  // The newer arrives first, the older after it, and the acks are all lost until the newer's record has gone.
  const [a, t] = [at(p + 130)!, at(p + 126)!];
  take(a);
  take(t);
  for (let k = 0; k < 72; k++) tick();
  deliver(undefined);
  const newest = client.latestTick;
  assert.equal(newest, p + 130);
  deliver(next());
  assert.ok(client.latestTick > newest, 'the next Snapshot is on a world it holds');
});

test('M2-WP26 review G4, G5: history above the client is refused; a waited tick ages out what its slot held', () => {
  const server = (historyTicks: number): unknown => new ReplicationServerV2<ArenaInput>({ game: new Churn(0), now: () => 0, simId, maxWorldEntities: 10, historyTicks, onModelClose: () => {} });
  assert.ok(server(128));
  assert.throws(() => server(256), (e: unknown) => e instanceof ConfigError && e.field === 'historyTicks');
  const { server: s, client, tick, queued } = rig(60);
  const p = client.latestTick;
  const sent = (s as unknown as { clients: Map<number, { sent: { get(k: number): unknown } }> }).clients.get(1)!.sent;
  assert.ok(sent.get(p), 'the ring holds the ack record');
  queued.on = true;
  for (let k = 0; k < 70; k++) tick();
  assert.equal(sent.get(p), undefined, 'a waited tick displaced it');
  const pins = (s as unknown as { extras: Map<number, { pins: { tick: number; acked: boolean }[] }> }).extras.get(1)!.pins;
  assert.ok(pins.some((x) => x.tick === p && x.acked), JSON.stringify(pins));
});

test('M2-WP26 review G2: a cadence that is a multiple of 128 still sends', () => {
  let now = 0;
  let sent = 0;
  const server = new ReplicationServerV2<ArenaInput>({ game: new Churn(3), now: () => now, simId, maxWorldEntities: 10, snapshotEveryTicks: 128, onModelClose: () => {} });
  server.join(1, { sendReliable: () => {}, sendUnreliable: () => void sent++, unreliableQueued: () => false });
  const set = (server as unknown as { clients: Map<number, { ackTick: number }> }).clients.get(1)!;
  for (let k = 0; k < 600; k++) {
    now += STEP_MS;
    server.update(now);
    if (server.currentTick % 128 === 0) set.ackTick = server.currentTick;
  }
  assert.ok(sent >= 4, String(sent));
  assert.equal(server.counters.own_slot_skips, 0);
});

interface PinView {
  tick: number;
  acked: boolean;
}

function pinsOf(server: ReplicationServerV2<ArenaInput>): PinView[] {
  return (server as unknown as { extras: Map<number, { pins: PinView[] }> }).extras.get(1)!.pins;
}

function clientOf(server: ReplicationServerV2<ArenaInput>): { ackTick: number } {
  return (server as unknown as { clients: Map<number, { ackTick: number }> }).clients.get(1)!;
}

test('M2-WP26 review G1: at most one acknowledged record is kept, the rest newer than the ack, three in all', () => {
  const { server, tick, next, deliver } = rig(30);
  const stall = (): void => {
    let most = 0;
    for (let k = 0; k < 80; k++) {
      tick();
      const pins = pinsOf(server);
      assert.ok(pins.length <= 3, JSON.stringify(pins));
      assert.ok(pins.filter((p) => p.acked).length <= 1, JSON.stringify(pins));
      const others = pins.filter((p) => !p.acked).length;
      assert.ok(others >= most, `replacing one keeps the other: ${JSON.stringify(pins)}`);
      most = others;
    }
  };
  const acked = clientOf(server).ackTick;
  stall();
  assert.ok(pinsOf(server).some((p) => p.tick === acked && p.acked), 'the ack is kept');
  assert.equal(pinsOf(server).filter((p) => !p.acked).length, 2, 'the others fill the slots left');
  const m = next();
  deliver(m);
  const newest = header(m).tick;
  assert.equal(clientOf(server).ackTick, newest);
  next();
  assert.deepEqual(pinsOf(server).filter((p) => !p.acked && p.tick < newest), [], 'one the ack passed unacknowledged is gone');
  stall();
  assert.deepEqual(pinsOf(server).filter((p) => p.acked).map((p) => p.tick), [newest], 'the newest ack replaced the older');
});

test('M2-WP26 review G2: a Snapshot on a kept world\'s slot disqualifies it', () => {
  const { server, tick, next, deliver, queued } = rig(30);
  const m = next();
  const p = header(m).tick;
  queued.on = true;
  while (server.currentTick + 1 < p + 128) tick();
  queued.on = false;
  assert.equal(header(next()).tick, p + 128);
  deliver(m);
  assert.equal(clientOf(server).ackTick, p);
  assert.equal(header(next()).baseline, -1, 'not P, which the client may have displaced: full, as before');
});

test('M2-WP26 review G6: an ack naming a tick never sent has no record of its own', () => {
  const a = rig(30);
  const acked = clientOf(a.server).ackTick;
  for (let k = 0; k < 70; k++) a.tick();
  clientOf(a.server).ackTick = acked + 1;
  const older = a.server.counters.older_baselines;
  assert.equal(header(a.next()).baseline, acked, 'a kept world it acknowledged earlier');
  assert.equal(a.server.counters.older_baselines, older + 1);

  const b = rig(30);
  assert.deepEqual(pinsOf(b.server), []);
  clientOf(b.server).ackTick = clientOf(b.server).ackTick + 1;
  assert.equal(header(b.next()).baseline, -1, 'none kept: full');
});

test('M2-WP26 review H1: a refused send leaves no record, so its slot coming round takes no pin and moves no baseline', () => {
  let now = 0;
  let refuse = false;
  const sent: { tick: number; baseline: number }[] = [];
  const server = new ReplicationServerV2<ArenaInput>({ game: new Churn(3), now: () => now, simId, maxWorldEntities: 10, snapshotEveryTicks: 2, historyTicks: 4, onModelClose: () => {} });
  server.join(1, {
    sendReliable: () => {},
    sendUnreliable: (b) => {
      if (refuse) throw new SendErrorV2('backpressure', 'queue full');
      sent.push(header(b));
    },
    unreliableQueued: () => false,
  });
  const nextSend = (): number => {
    const before = server.refusalsOf(1) + sent.length;
    for (let k = 0; k < 8; k++) {
      now += STEP_MS;
      server.update(now);
      if (server.refusalsOf(1) + sent.length > before) return server.currentTick;
    }
    throw new Error('no Snapshot in 8 ticks');
  };
  const first = nextSend();
  clientOf(server).ackTick = first;
  const late = nextSend(); // a record a late ack names
  nextSend();
  refuse = true;
  const refused = nextSend();
  refuse = false;
  assert.equal(server.refusalsOf(1), 1);
  assert.equal(server.clientStats(1)!.snapshotsSent, sent.length, 'a refused send is not counted sent');
  nextSend();
  const round = nextSend();
  assert.equal(round, refused + 4, 'its slot came round');
  assert.ok(!pinsOf(server).some((p) => p.tick === refused), JSON.stringify(pinsOf(server)));
  assert.ok(pinsOf(server).some((p) => p.tick === late), JSON.stringify(pinsOf(server)));
  clientOf(server).ackTick = late;
  nextSend();
  assert.equal(sent.at(-1)!.baseline, late, 'the late ack still names its record');
  assert.equal(server.counters.older_baselines, 0);
  assert.equal(server.clientStats(1)!.snapshotsSent, sent.length, 'the sends after a refusal count, and keep their records');
});

/** A session with a 4-tick ring and a Snapshot every 2 ticks, so a record leaves the ring within a few sends. */
function smallRing(game: Churn = new Churn(3)) {
  let now = 0;
  const sent: { tick: number; baseline: number }[] = [];
  const server = new ReplicationServerV2<ArenaInput>({ game, now: () => now, simId, maxWorldEntities: 10, snapshotEveryTicks: 2, historyTicks: 4, onModelClose: () => {} });
  server.join(1, { sendReliable: () => {}, sendUnreliable: (b) => void sent.push(header(b)), unreliableQueued: () => false });
  const step = (): { tick: number; baseline: number } => {
    const before = sent.length;
    for (let k = 0; k < 8; k++) {
      now += STEP_MS;
      server.update(now);
      if (sent.length > before) return sent.at(-1)!;
    }
    throw new Error('no Snapshot in 8 ticks');
  };
  return { server, step };
}

test('M2-WP26 lane: an ack of tick 0 is an ack, so the kept record it names is the baseline', () => {
  const { server, step } = smallRing();
  assert.equal(step().tick, 0);
  for (let k = 0; k < 3; k++) step();
  assert.ok(pinsOf(server).some((p) => p.tick === 0 && !p.acked), JSON.stringify(pinsOf(server)));
  clientOf(server).ackTick = 0;
  assert.equal(step().baseline, 0);
  assert.ok(pinsOf(server).some((p) => p.tick === 0 && p.acked), JSON.stringify(pinsOf(server)));
});

test('M2-WP26 lane: a baseline exactly history_ticks old counts as stale, one newer does not', () => {
  const { server, step } = smallRing();
  const first = step().tick;
  clientOf(server).ackTick = first;
  assert.equal(step().baseline, first);
  assert.equal(server.counters.stale_baselines, 0, 'history − 2 old');
  assert.equal(step().baseline, first);
  assert.equal(server.counters.stale_baselines, 1, 'history old');
});

class LeavesInPriority extends Churn {
  leave: (() => void) | null = null;
  priority(): number {
    const leave = this.leave;
    this.leave = null;
    leave?.();
    return 1;
  }
}

test('M2-WP26 lane: a game that removes a client while its Snapshot is built touches no kept state', () => {
  const game = new LeavesInPriority(3);
  const { server, step } = smallRing(game);
  const first = step().tick;
  clientOf(server).ackTick = first;
  for (let k = 0; k < 3; k++) step(); // the ring is full, so this Snapshot's record displaces one
  game.leave = () => server.leave(1);
  step();
  assert.equal(game.leave, null, 'it left mid-Snapshot');
  assert.equal(server.clientStats(1), undefined);
});
