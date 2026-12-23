// The TS replication server on a floored v2 connection (C15v2, C6v2; the M2-WP16 review): the floor sends
// one packet per 100 ms, so a server that submits a Snapshot each snapshot tick has the connection discard
// most of them, with the scores each cleared: entities freeze for the whole hold. The server asks its link
// whether its last Snapshot still waits, and submits only once it went.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ConfigError } from '../../src/core/config.ts';
import { ReliableEndpointV2, SendErrorV2 } from '../../src/net/reliable-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import type { ReplicationServer } from '../../src/replication/server.ts';
import { arenaInputCodec, botInput, type ArenaInput } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';

const simId = new Uint8Array(32).fill(3);

const endpoint = (server: boolean): ReliableEndpointV2 =>
  new ReliableEndpointV2({
    now: 0,
    receiver: server ? 'server' : 'client',
    flushIntervalMs: 16,
    start: { sent: 0, remote: 0 },
    config: { sendWindow: 1024, receiveWindow: 1024, maxSendMessage: 100_000, maxReceiveMessage: 100_000, reliableQueueBytes: 100_001, unreliableQueueBytes: 2330 },
  } as never);

/** 7 in 10 lost until the breaker trips, then a clean link for 9 s; or a clean link throughout, for 20 s. */
function run(pickups: number, trips: boolean): { frozen: number; floorDrops: number; onFloor: boolean; waited: number } {
  const se = endpoint(true);
  const ce = endpoint(false);
  let now = 0;
  const server = new ReplicationServerV2<ArenaInput>({
    game: new ArenaGame({ pickups, movingPickups: true }),
    now: () => now,
    simId,
    maxWorldEntities: pickups + 2,
    linkStats: () => ({ rttMs: 40, rttVarMs: 1 }),
    onModelClose: () => {},
  });
  const client = new ReplicationClientV2<ArenaInput>({
    schema: arenaSchema,
    input: arenaInputCodec,
    link: { sendReliable: (b) => ce.sendReliable(b), sendUnreliable: (b) => ce.sendUnreliable(b) },
    simId,
    maxWorldEntities: pickups + 2,
    onModelClose: () => {},
  });
  server.join(1, { sendReliable: (b) => se.sendReliable(b), sendUnreliable: (b) => se.sendUnreliable(b), unreliableQueued: () => se.unreliableQueued });
  const changedAt = new Map<number, { fields: string; at: number }>();
  let sSent = 0;
  let cSent = 0;
  let floorAt: number | null = null;
  let seen = -1;
  for (now = 0; floorAt === null ? now < 40_000 : now < floorAt + 9_000; now += 4) {
    const lossy = trips && floorAt === null;
    server.update(now);
    client.update(now, () => botInput(0, 1));
    for (let p = se.pollPacket(now); p !== null; p = se.pollPacket(now)) {
      sSent++;
      if (lossy && sSent % 10 < 7) continue;
      const r = ce.receive(p, now, { counter: sSent, newest: true, datagramBytes: p.length + 27 });
      if (r.disposition === 'accept') for (const d of r.deliveries) client.receive(d.bytes, now);
    }
    if (client.latestTick !== seen) {
      seen = client.latestTick;
      for (const [id, e] of client.latestWorld) {
        const fields = e.fields.join();
        if (changedAt.get(id)?.fields !== fields) changedAt.set(id, { fields, at: now });
      }
    }
    for (let p = ce.pollPacket(now); p !== null; p = ce.pollPacket(now)) {
      cSent++;
      if (lossy && cSent % 10 < 7) continue;
      const r = se.receive(p, now, { counter: cSent, newest: true, datagramBytes: p.length + 27 });
      if (r.disposition === 'accept') for (const d of r.deliveries) server.receive(1, d.bytes);
    }
    if (floorAt === null && se.onFloor) floorAt = now;
    if (!trips && now > 20_000) break;
  }
  let frozen = 0;
  for (const { at } of changedAt.values()) if (now - at > 3_000) frozen++;
  return { frozen, floorDrops: se.stats.floorDrops, onFloor: se.onFloor, waited: server.counters.snapshots_waited };
}

test('C15v2: on a floored v2 connection no entity is left behind, and the floor discards no Snapshot', () => {
  for (const pickups of [150, 300, 500]) {
    const clean = run(pickups, false);
    assert.equal(clean.onFloor, false, 'the control does not trip');
    assert.ok(clean.frozen <= 1, `the control, ${pickups} pickups: ${clean.frozen} frozen`);
    assert.equal(clean.waited, 0, 'the control: off the floor the model never waits');
    const o = run(pickups, true);
    assert.equal(o.onFloor, true, 'still inside the first hold');
    assert.ok(o.frozen <= 1, `${pickups} pickups: ${o.frozen} frozen`);
    assert.equal(o.floorDrops, 0, `${pickups} pickups: the floor discarded a Snapshot`);
    assert.ok(o.waited > 0, 'the model waited for the floor');
  }
});

test('C6v2: a Snapshot too large for a floor packet beside the largest ECN block is refused', () => {
  const at = (maxSnapshotBytes: number | undefined): unknown =>
    new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 4 }), now: () => 0, simId, maxWorldEntities: 8, onModelClose: () => {}, ...(maxSnapshotBytes === undefined ? {} : { maxSnapshotBytes }) });
  assert.ok(at(1151), 'the worst Snapshot, 1,147 B, its frame and 17 B of ECN fit 1,167');
  assert.throws(() => at(1152), (e: unknown) => e instanceof ConfigError && e.field === 'maxSnapshotBytes');
  assert.throws(() => at(1168), (e: unknown) => e instanceof ConfigError, "v1's own bound is not v2's");
  assert.ok(at(1100), 'the default');
  assert.ok(at(undefined));
});

/** A server and two links whose answers the test sets, counting what each was sent. */
function joinRig() {
  const server = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 4 }), now: () => 0, simId, maxWorldEntities: 8, onModelClose: () => {} });
  const link = (queued: boolean) => {
    const l = { queued, unreliable: 0, sendReliable: (): void => {}, sendUnreliable: (): void => void l.unreliable++, unreliableQueued: (): boolean => l.queued };
    return l;
  };
  let now = 0;
  const run = (ms: number): void => {
    for (const end = now + ms; now < end; now += 16) server.update(now);
  };
  return { server, link, run };
}

test('C15v2: a second join of a live client changes nothing: its sends and its wait check stay on the first link', () => {
  const { server, link, run } = joinRig();
  const a = link(false);
  const b = link(true);
  server.join(1, a);
  server.join(1, b);
  run(200);
  assert.ok(a.unreliable > 0, 'the first link is sent Snapshots: its answer, nothing queued, is the one read');
  assert.equal(b.unreliable, 0);
  assert.equal(server.counters.snapshots_waited, 0);
});

test('C15v2: a link without unreliableQueued is refused at join, typed, even through the base class', () => {
  const { server, run } = joinRig();
  const base: ReplicationServer<ArenaInput> = server;
  assert.throws(
    () => base.join(1, { sendReliable: () => {}, sendUnreliable: () => {} }),
    (e: unknown) => e instanceof ConfigError && e.field === 'link' && e.reason === 'wrong_shape',
  );
  assert.equal((server as unknown as { clients: Map<number, unknown> }).clients.size, 0, 'nothing joined');
  run(100);
});

test('C15v2: a client that left keeps no link, and one that rejoins is checked on its new one', () => {
  const { server, link, run } = joinRig();
  server.join(1, link(false));
  run(100);
  server.leave(1);
  assert.equal((server as unknown as { links: Map<number, unknown> }).links.size, 0, 'the link went with the client');
  const b = link(true);
  server.join(1, b);
  run(200);
  assert.equal(b.unreliable, 0, 'the new link says one waits');
  assert.ok(server.counters.snapshots_waited > 0);
});

test('C13: a refused Snapshot counts against its own peer, and no other', () => {
  // Round 5's wait ended the refusals in backpressure's scenario C: this one refuses outright.
  const { server, link, run } = joinRig();
  const refusing = { ...link(false), sendUnreliable: (): void => {
    throw new SendErrorV2('backpressure', 'full');
  } };
  const fine = link(false);
  server.join(1, refusing);
  server.join(2, fine);
  run(200);
  assert.ok(server.refusalsOf(1) > 0, 'the refusing peer was counted');
  assert.equal(server.refusalsOf(1), server.counters.unreliable_refused);
  assert.equal(server.refusalsOf(2), 0);
  assert.ok(fine.unreliable > 0);
});
