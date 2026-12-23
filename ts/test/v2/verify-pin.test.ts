import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter, type ByteReader } from '../../src/core/bytes.ts';
import { ConfigError } from '../../src/core/config.ts';
import * as pkg from '../../src/index.ts';
import { referencePolicyV2, withTestHooks } from '../../src/security/test-seam.ts';
import { ArenaGame } from '../../examples/arena-replicated.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { ModelErrorV2, decodeStateV2, encodeInputsV2, encodeStateV2 } from '../../src/lockstep/wire-v2.ts';
import { ReliableCoreV2, SchedulerV2, SendErrorV2, G_C2S, G_S2C } from '../../src/net/reliable-v2.ts';
import { PacketTypeV2, TEST_PROTOCOL_ID_V2, WireErrorV2 } from '../../src/net/wire-v2.ts';
import { seal } from '../../src/security/crypto.ts';
import { blobNonce, decodeBlobPlaintext, lbl, openBlob } from '../../src/security/keys-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import type { AuthoritativeGame } from '../../src/replication/server.ts';
import type { EntityState } from '../../src/replication/snapshot.ts';
import { encodeInputV2 } from '../../src/replication/wire-v2.ts';
import { arenaInputCodec, arenaSim, botInput, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { CLIENT, UNIX0, connectedPair, rig } from './rig.ts';

/** The verification pass's refuted annotations and its W12-V10 gaps, each pinned. */

const SIM = new Uint8Array(32).fill(5);
const hidden = <T>(x: unknown): T => x as T;

describe('the annotations the verification pass refuted', () => {
  test('R1: a State naming 33 players is `range`, whatever the slot', () => {
    const good = encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 2, tickRate: 60, hashInterval: 30, tick: 0, lastInputs: [arenaSim.neutralInput, arenaSim.neutralInput], state: arenaSim.create(1, 2) });
    assert.equal(decodeStateV2(arenaSim, good).playerCount, 2);
    const at = 1 + 1 + 1 + 32; // type, reason, epoch, simId
    assert.deepEqual([good[at], good[at + 1]], [0, 2], 'slot and playerCount');
    const bent = good.slice();
    bent[at + 1] = 33;
    assert.throws(() => decodeStateV2(arenaSim, bent), (e: unknown) => e instanceof ModelErrorV2 && e.code === 'range');
  });

  test('R2: a fractional flush interval: the next flush is past now, however it rounds', () => {
    const core = new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 0 });
    const s = new SchedulerV2(core, { flushIntervalMs: 3.3 }, 0);
    const now = 9.899999999999999;
    s.pollPacket(now);
    const next = hidden<{ nextFlushAt: number }>(s).nextFlushAt;
    assert.ok(next > now, `${next}`);
    assert.equal(next, 13.2);
  });

  test('R3: a genuine blob over an empty plaintext opens, and is malformed: not `blob_open`', () => {
    const key = new Uint8Array(32).fill(0x61);
    const aad = new Uint8Array([...lbl('netcore v2 blob'), ...new Uint8Array(new Uint32Array([TEST_PROTOCOL_ID_V2]).buffer), 5]);
    const sealed = seal(key, blobNonce(7n), aad, new Uint8Array(0));
    assert.equal(sealed.length, 16);
    const counter = new ByteWriter(8).u32(7).u32(0).finish();
    const blob = new Uint8Array([5, ...counter, ...sealed]);
    assert.equal(blob.length, 25);
    const opened = openBlob(key, TEST_PROTOCOL_ID_V2, blob);
    assert.notEqual(opened, null);
    assert.equal(opened!.length, 0);
    assert.throws(() => decodeBlobPlaintext(opened!), (e: unknown) => e instanceof WireErrorV2 && e.code === 'blob_malformed');
  });

  test('R4: an acknowledged fragment leaves no last-carrier entry behind', () => {
    const core = new ReliableCoreV2({ sendWindow: G_S2C, receiveWindow: G_S2C }, { sent: 0, remote: 0 });
    const s = new SchedulerV2(core, { flushIntervalMs: 1 }, 0);
    for (let i = 0; i < 300; i++) {
      const at = 1 + i;
      core.sendReliable(new Uint8Array(1));
      assert.notEqual(s.pollPacket(at), null);
      const n = core.sendCount;
      const acked = core.receive(new Uint8Array([n & 0xff, n >>> 8, 0, 0, 0, 0]), { counter: i + 1, newest: true, datagramBytes: 36, receiver: 'server' });
      s.onReceive(at, acked);
    }
    assert.ok(hidden<{ lastCarrier: Map<number, number> }>(s).lastCarrier.size <= 1);
  });
});

describe('W12-V18: what the replication counters say', () => {
  const held = (id: number, v = 1): [number, EntityState] => [id, { type: 1, fields: new Int32Array(8).fill(v * 1_000_000 + id) }];
  const setup = (over: object = {}) => {
    let now = 0;
    const world = new Map<number, EntityState>();
    const game: AuthoritativeGame<number> = {
      input: { encode: (w, v) => void w.u8(v), decode: (r: ByteReader) => r.u8(), equals: (a, b) => a === b },
      neutralInput: 0,
      schema: { 1: 8 },
      onJoin: () => {},
      onLeave: () => {},
      applyInput: () => {},
      step: () => {},
      entities: () => world,
    };
    const sent: Uint8Array[] = [];
    let refuse = false;
    const server = new ReplicationServerV2<number>({ game, now: () => now, simId: SIM, maxWorldEntities: 2, onModelClose: () => {}, ...over });
    server.join(1, {
          unreliableQueued: () => false,
      sendReliable: () => {},
      sendUnreliable: (b) => {
        if (refuse) throw new SendErrorV2('backpressure', 'full');
        sent.push(b);
      },
    });
    server.update(0);
    return {
      server,
      world,
      sent,
      refuse: (on: boolean) => {
        refuse = on;
      },
      step: () => {
        now += 34;
        server.update(now);
      },
      stats: () => hidden<{ clients: Map<number, { stats: { snapshotsSent: number; bytesSent: number; entitiesDeferred: number; fullSnapshots: number; largestSnapshotBytes: number } }> }>(server).clients.get(1)!.stats,
    };
  };

  test('T10: a refused Snapshot is not counted as sent', () => {
    const s = setup();
    s.world.set(1, held(1)[1]);
    s.step();
    const before = { ...s.stats() };
    assert.ok(before.snapshotsSent > 0, 'the control: an accepted one counts');
    s.refuse(true);
    s.step();
    s.step();
    assert.ok(s.server.counters.unreliable_refused >= 2);
    assert.equal(s.stats().snapshotsSent, before.snapshotsSent);
    assert.equal(s.stats().bytesSent, before.bytesSent);
    assert.equal(s.stats().fullSnapshots, before.fullSnapshots, 'P18: nor as a full one');
    s.refuse(false);
    s.step();
    assert.equal(s.stats().snapshotsSent, before.snapshotsSent + 1);
  });

  test('entitiesDeferred: one held back by the cap and then by the budget counts once', () => {
    // A world at its cap of 2, acknowledged; then a new entity, which the cap defers, and both held
    // ones changed, of which the budget lets one through: 3 changed, 1 written, 2 deferred.
    const s = setup({ maxSnapshotBytes: 24 + 50 });
    const codec = { encode: (w: ByteWriter, v: number) => void w.u8(v), decode: (r: ByteReader) => r.u8(), equals: (a: number, b: number) => a === b };
    let seq = 1;
    const ackLast = (): void => {
      const tick = s.server.currentTick - (s.server.currentTick % 2);
      s.server.receive(1, encodeInputV2(codec, { newestSeqLow: seq++, inputs: [], ackLow: tick, views: [], viewless: 0 }));
    };
    s.world.set(2, held(2)[1]);
    s.step();
    ackLast();
    s.world.set(3, held(3)[1]);
    s.step();
    ackLast();
    const before = s.stats().entitiesDeferred;
    assert.equal(before, 0, 'each fitted alone');
    s.world.set(1, held(1)[1]);
    s.world.set(2, held(2, 2)[1]);
    s.world.set(3, held(3, 3)[1]);
    s.sent.length = 0;
    s.step();
    assert.equal(s.sent.length, 1, 'the control: a snapshot went');
    assert.equal(s.server.counters.entities_deferred, 1, 'the cap deferred the new one');
    assert.equal(s.stats().entitiesDeferred - before, 2, 'each of the two held back counted once');
  });

  test('R2-14: a refused Snapshot defers nothing in the stats either', () => {
    const s = setup({ maxSnapshotBytes: 24 + 50 });
    s.world.set(1, held(1)[1]);
    s.world.set(2, held(2)[1]);
    s.world.set(3, held(3)[1]);
    s.refuse(true);
    s.step();
    assert.ok(s.server.counters.unreliable_refused >= 1);
    assert.equal(s.stats().entitiesDeferred, 0);
    assert.equal(s.stats().fullSnapshots, 0);
    s.refuse(false);
    s.step();
    assert.ok(s.stats().entitiesDeferred > 0, 'the control: an accepted one counts');
    assert.ok(s.stats().fullSnapshots > 0);
  });
});

describe('W12-R2-8: a test-only policy or scheduler needs the seam', () => {
  const noPolicy = { kind: 'reference', scheduler: 'null', cookieRequired: () => false, cookieBudget: () => ({ refund() {} }), openBudget: () => ({ refund() {} }), allocationBudget: () => ({ refund() {} }), handshakeBudget: () => ({ refund() {} }), responseVerify: () => ({ refund() {} }), prefixVerify: () => ({ refund() {} }), connectionVerify: () => ({ take: () => ({ refund() {} }) }), inbound: () => ({ take: () => true }), challengePacingMs: 0, challengeCap: 1, coreTokenCap: 1, identityTokenCap: 4, defaultAllocationTokenCap: 1, blobLifetimeMs: 5000, previousKeyGraceMs: 3000, pathRetryMs: 500, pathValidationTimeoutMs: 3000, maxConnections: 1, cookiePeriodMs: null, blobPeriodMs: null };
  const refused = (e: unknown): boolean => e instanceof ConfigError && e.reason === 'not_for_production';

  test('P7: a literal policy, of either kind, is refused through the public class', () => {
    assert.throws(() => rig({ policy: noPolicy as never }), refused);
    assert.throws(() => rig({ policy: { ...noPolicy, kind: 'production' } as never }), refused);
    assert.throws(() => rig({ policy: { ...referencePolicyV2() } }), refused, 'a copy carries no mint');
  });

  test('what the seam and the production builder mint is accepted', () => {
    assert.ok(rig({ policy: referencePolicyV2() }).server);
    assert.ok(rig({ policy: { cookie: 'never' } }).server);
  });

  test('P21: `scheduler: null` is refused on the public endpoint; the seam reaches it', () => {
    const options = { now: 0, receiver: 'client' as const, start: { sent: 0, remote: 0 }, config: { sendWindow: G_C2S, receiveWindow: G_S2C } };
    assert.throws(() => new pkg.v2.ReliableEndpointV2({ ...options, scheduler: 'null' } as never), refused);
    const viaSeam = new pkg.v2.ReliableEndpointV2(withTestHooks(options, { nullScheduler: true }));
    assert.equal(viaSeam.pollPacket(1), null, 'the null scheduler sends nothing');
    assert.notEqual(new pkg.v2.ReliableEndpointV2({ ...options }).pollPacket(1), null, 'the default one pings');
  });
});

describe('W12-R2-12: a re-entrant call from onLeave', () => {
  test('P13: an input received from inside the game’s onLeave returns cleanly', () => {
    const game = new ArenaGame({ pickups: 0 });
    const server = new ReplicationServerV2<ArenaInput>({ game, now: () => 0, simId: SIM, maxWorldEntities: 100, onModelClose: () => {} });
    const onLeave = game.onLeave.bind(game);
    let ran = false;
    game.onLeave = (id: number) => {
      server.receive(id, encodeInputV2(arenaInputCodec, { newestSeqLow: 1, inputs: [botInput(0, 1)], ackLow: null, views: [], viewless: 1 }));
      ran = true;
      onLeave(id);
    };
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
    server.leave(1);
    assert.equal(ran, true);
    assert.equal(server.refusalsOf(1), 0);
  });
});

describe('W12-V10: fix behaviour with no red test', () => {
  test('(a) T11: a reserved byte 0 with a live CID is wrong_type at the server: it reaches no AEAD', () => {
    const r = rig();
    connectedPair(r);
    const cid = new Uint8Array(Buffer.from(r.server.canonicalState().connections[0]!.cid, 'hex'));
    assert.equal(PacketTypeV2.DisconnectPhase1, 0x43);
    let wrong = 0;
    for (const b0 of [0x3f, 0x44, 0x45, 0x48, 0x4a, 0x4f, 0x60]) {
      const d = new Uint8Array(40);
      d[0] = b0;
      d.set(cid, 1);
      d[9] = 0xe8;
      d[10] = 3;
      assert.equal(r.server.handleDatagram(CLIENT, d, r.net.now, UNIX0 + r.net.now), 'ignore', b0.toString(16));
      assert.equal(r.server.counters.wrong_type, ++wrong, b0.toString(16));
    }
    assert.equal(r.server.counters.forged, 0);
  });

  test('(b) V7: an older epoch’s inputs are processed', () => {
    let now = 0;
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 1000, seed: 1, hashInterval: 30, now: () => now, simId: SIM, maxLeadTicks: 2000, onModelClose: () => {} });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    server.update(0);
    now = 500;
    server.update(now);
    const head = server.headTick;
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head, confirmedLow: head, inputs: [], epoch: 0, hash: { low: head - (head % 30), value: 1 } }));
    assert.equal(server.playerStats(1)!.resyncs, 1);
    const stale = server.counters.stale_epoch;
    const player = hidden<{ byClient: Map<number, { pending: { tick: number }[]; highestTick: number }> }>(server).byClient.get(1)!;
    const input = botInput(0, 1);
    server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: head + 5, confirmedLow: null, inputs: [input], epoch: 0, hash: null }));
    assert.equal(server.counters.stale_epoch, stale + 1);
    assert.deepEqual(player.pending.map((e) => e.tick), [head + 5]);
    assert.equal(player.highestTick, head + 5);
  });

  test('(c) lockstep: a refused unreliable send counts against its peer, and no other', () => {
    let now = 0;
    let refuse = false;
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 2, tickRate: 60, seed: 1, now: () => now, simId: SIM, onModelClose: () => {} });
    server.join(1, {
      sendReliable: () => {},
      sendUnreliable: () => {
        if (refuse) throw new SendErrorV2('backpressure', 'full');
      },
    });
    server.join(2, { sendReliable: () => {}, sendUnreliable: () => {} });
    server.update(0);
    refuse = true;
    now = 100;
    server.update(now);
    assert.ok(server.refusalsOf(1) > 0);
    assert.equal(server.refusalsOf(1), server.counters.unreliable_refused);
    assert.equal(server.refusalsOf(2), 0);
    assert.equal(server.refusalsOf(9), 0);
  });

  test('(d) T13: a plain testKeys, failure count or threshold option does nothing', () => {
    const pinned = new Uint8Array(32).fill(0x77);
    const options = { testKeys: { cookie: { tag: 9, key: pinned, startedAtMs: 0 }, blob: { tag: 9, key: pinned, startedAtMs: 0 } }, testFailedVerifications: 7, testKeyUpdateAfterPackets: 1, keys: { cookie: { tag: 9, key: pinned, startedAtMs: 0 } } };
    const r = rig(options as never);
    const inner = hidden<{ cookieKeys: { current: { tag: number; key: Uint8Array } }; blobKeys: { current: { tag: number; key: Uint8Array } } }>(r.server);
    assert.equal(inner.cookieKeys.current.tag, 1);
    assert.equal(inner.blobKeys.current.tag, 1);
    assert.notDeepEqual([...inner.cookieKeys.current.key], [...pinned]);
    const { c } = connectedPair(r, options as never);
    assert.equal(c.state, 'connected');
    assert.equal(hidden<{ sealed: { failedVerifications: number; updateAfterPackets: number } }>(c).sealed.failedVerifications, 0);
    assert.notEqual(hidden<{ sealed: { updateAfterPackets: number } }>(c).sealed.updateAfterPackets, 1);
  });
});

