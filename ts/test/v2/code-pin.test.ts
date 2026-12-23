import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter } from '../../src/core/bytes.ts';
import { ConfigError } from '../../src/core/config.ts';
import type { Codec, DeterministicSimulation } from '../../src/core/types.ts';
import { LockstepClientV2 } from '../../src/lockstep/client-v2.ts';
import { LockstepServerV2 } from '../../src/lockstep/server-v2.ts';
import { decodeConfirmV2, decodeInputsV2, decodeStateV2, encodeConfirmV2, encodeInputsV2, encodeStateV2 } from '../../src/lockstep/wire-v2.ts';
import { ReliableCoreV2, ReliableEndpointV2, SchedulerV2, G_C2S, G_S2C } from '../../src/net/reliable-v2.ts';
import {
  HS_UDP,
  MAX_DATAGRAM_V2,
  decodeAddr,
  decodeAddrSet,
  decodeChallenge,
  decodeChallengeResponse,
  decodeConnectRequestV2,
  decodeCookieReply,
  decodeRefuse,
  encodeChallengeHead,
  encodeClosePlaintext,
  encodeRefuseHead,
  encodeRefusePlaintext,
  parseSocketAddress,
  type CloseWire,
  judgedAddrSet,
} from '../../src/net/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import { applySnapshotBodyV2, decodeInputV2, decodeSnapshotHeaderV2, decodeWelcomeV2, encodeInputV2, encodeWelcomeV2 } from '../../src/replication/wire-v2.ts';
import { decodeBlobPlaintext, encodeBlobPlaintext, x25519Shared } from '../../src/security/keys-v2.ts';
import { withTestHooks } from '../../src/security/test-seam.ts';
import { decodeTokenV2Plaintext, encodeTokenV2Plaintext } from '../../src/security/token-v2.ts';
import { arenaInputCodec, arenaSim, type ArenaInput, type ArenaState } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';
import { UNIX0, connectedPair, rig } from './rig.ts';

/**
 * W12-R2-7: each thrown typed code, by name. The lane renames every `new XError('code'` and swaps
 * every FATAL cause; a test that says only "it refused" would not notice. A code is what a caller,
 * and M2-WP21's vectors, read.
 */

const SIM = new Uint8Array(32).fill(5);
const zero = (n: number): Uint8Array => new Uint8Array(n);

/** The code thrown, a ConfigError's field, or 'accepted'. */
function code(f: () => unknown): string {
  try {
    f();
    return 'accepted';
  } catch (e) {
    if (e instanceof ConfigError) return e.field;
    const c = (e as { code?: unknown }).code;
    if (typeof c !== 'string') throw e;
    return c;
  }
}

const byte: Codec<number> = { encode: (w, v) => void w.u8(v), decode: (r) => r.u8(), equals: (a, b) => a === b };

/** A ConfigError's reason. */
function reason(f: () => unknown): string {
  try {
    f();
    return 'accepted';
  } catch (e) {
    assert.ok(e instanceof ConfigError, String(e));
    return e.reason;
  }
}

describe('W12-R3-6: each ConfigError’s reason, by name', () => {
  const lockstep = (over: object): unknown => new LockstepServerV2<ArenaState, ArenaInput>({ sim: arenaSim, playerCount: 1, tickRate: 60, seed: 1, now: () => 0, simId: SIM, onModelClose: () => {}, ...over });
  const replication = (over: object): unknown => new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups: 0 }), now: () => 0, simId: SIM, maxWorldEntities: 100, onModelClose: () => {}, ...over });
  const core = (): ReliableCoreV2 => new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 0 });

  test('the clocks, the queue, the seam’s names', () => {
    const options = { receiver: 'client' as const, start: { sent: 0, remote: 0 }, config: { sendWindow: G_C2S, receiveWindow: G_S2C } };
    assert.equal(reason(() => new SchedulerV2(core(), {}, Number.NaN)), 'not_a_number');
    assert.equal(reason(() => new ReliableEndpointV2(withTestHooks({ ...options, now: Number.NaN }, { nullScheduler: true }))), 'not_a_number');
    assert.equal(reason(() => new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C, maxSendMessage: 100, reliableQueueBytes: 100 }, { sent: 0, remote: 0 })), 'queue_below_max_message');
    assert.equal(reason(() => new ReliableEndpointV2({ ...options, now: 0, scheduler: 'null' } as never)), 'not_for_production');
    assert.equal(reason(() => rig({ policy: { kind: 'reference' } as never })), 'not_for_production');
  });

  test('the server’s and the client’s construction', () => {
    assert.equal(reason(() => rig({ protocolEntropy: {} as never })), 'entropy_undefined');
    assert.equal(reason(() => rig().client({ protocolEntropy: {} as never })), 'entropy_undefined');
    assert.equal(reason(() => rig({ protocolId: 0x12340001 })), 'above_maximum');
    assert.equal(reason(() => rig().client({ serverAddress: '9.9.9.9:9' })), 'address_not_in_set');
    assert.equal(reason(() => rig({ epochKeys: [{ keyId: 1, key: zero(16) }] })), 'wrong_length');
    assert.equal(reason(() => rig({ addressSet: [] })), 'bad_address_set');
  });

  test('the models', () => {
    assert.equal(reason(() => lockstep({ historyTicks: 3 })), 'not_power_of_two');
    assert.equal(reason(() => replication({ historyTicks: 3 })), 'not_power_of_two');
    assert.equal(reason(() => lockstep({ simId: zero(1) })), 'below_minimum');
    assert.equal(reason(() => replication({ simId: zero(1) })), 'below_minimum');
  });
});

describe('H.2 and H.3: WireErrorV2', () => {
  test('a field of the wrong length', () => {
    const head = { protocolId: 2, cid: zero(7), clientRandom: zero(32), cookieTag: 0, cookie: zero(16), serverRandom: zero(32), serverShare: zero(32), blob: zero(1) };
    assert.equal(code(() => encodeChallengeHead(head)), 'bad_field');
  });

  test('an address: its family, an unspecified one, port 0', () => {
    assert.equal(code(() => decodeAddr(new Uint8Array([5, 1, 2, 3, 4, 0, 1]))), 'bad_address');
    assert.equal(code(() => decodeAddr(new Uint8Array([4, 0, 0, 0, 0, 0, 1]))), 'bad_address');
    assert.equal(code(() => decodeAddr(new Uint8Array([4, 1, 2, 3, 4, 0, 0]))), 'bad_address');
  });

  test('an address set: its count, its order, a trailing byte', () => {
    const one = [4, 1, 2, 3, 4, 0, 1];
    assert.equal(code(() => decodeAddrSet(new Uint8Array([0]))), 'address_set');
    assert.equal(code(() => decodeAddrSet(new Uint8Array([3, ...one, ...one, ...one]))), 'address_set');
    assert.equal(code(() => decodeAddrSet(new Uint8Array([2, ...one, ...one]))), 'address_set');
    assert.equal(code(() => decodeAddrSet(new Uint8Array([1, ...one, 0]))), 'trailing');
  });

  test('a set a local caller gives: not a list, an entry with no bytes, a port no u16 holds', () => {
    assert.equal(code(() => judgedAddrSet(5 as never)), 'address_set');
    assert.equal(code(() => judgedAddrSet([null] as never)), 'address_set');
    assert.equal(code(() => judgedAddrSet([{ family: 4, port: 5 }] as never)), 'address_set');
    assert.equal(code(() => judgedAddrSet([{ family: 4, bytes: new Uint8Array(4).fill(1), port: 70_000 }])), 'address_set');
    assert.equal(code(() => judgedAddrSet([{ family: 4, bytes: new Uint8Array(3), port: 5 }])), 'bad_field', 'it encodes, and the decoder refuses it under its own code');
  });

  test('each long packet under another type', () => {
    assert.equal(code(() => decodeConnectRequestV2(zero(HS_UDP), HS_UDP)), 'wrong_type');
    assert.equal(code(() => decodeCookieReply(zero(54))), 'wrong_type');
    assert.equal(code(() => decodeChallenge(zero(HS_UDP))), 'wrong_type');
    assert.equal(code(() => decodeChallengeResponse(zero(100))), 'wrong_type');
    assert.equal(code(() => decodeRefuse(zero(100))), 'wrong_type');
  });

  test('a Challenge too large, a blob too large, a Refuse with no tag', () => {
    assert.equal(code(() => decodeChallenge(zero(MAX_DATAGRAM_V2 + 1))), 'size');
    assert.equal(code(() => encodeChallengeHead({ protocolId: 2, cid: zero(8), clientRandom: zero(32), cookieTag: 0, cookie: zero(16), serverRandom: zero(32), serverShare: zero(32), blob: zero(456) })), 'blob_size');
    const head = encodeRefuseHead({ protocolId: 2, clientRandom: zero(32), cookieTag: 0, cookie: zero(16), serverRandom: zero(32) });
    assert.equal(code(() => decodeRefuse(new Uint8Array([...head, ...zero(15)]))), 'truncated');
  });

  test('a Refuse plaintext’s and a close’s local fields', () => {
    assert.equal(code(() => encodeRefusePlaintext({ reason: 3 })), 'bad_field');
    assert.equal(code(() => encodeRefusePlaintext({ reason: 1, retryAfterMs: 5 })), 'bad_field');
    assert.equal(code(() => encodeClosePlaintext({ reason: 'exhausted', which: 'generic' } as CloseWire)), 'bad_field');
  });
});

describe('C6v2: the core and the scheduler', () => {
  const core = (): ReliableCoreV2 => new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C }, { sent: 0, remote: 0 });

  test('a queue below its largest message, by name', () => {
    assert.equal(code(() => new ReliableCoreV2({ sendWindow: G_C2S, receiveWindow: G_S2C, maxSendMessage: 100, reliableQueueBytes: 100 }, { sent: 0, remote: 0 })), 'reliableQueueBytes');
  });

  test('a plan naming a fragment twice, or one that is gone', () => {
    const c = core();
    const id = c.sendReliable(zero(1));
    assert.equal(code(() => c.writePacket({ fragmentIds: [id, id], tickets: [] })), 'invalid_plan');
    assert.equal(code(() => c.writePacket({ fragmentIds: [99], tickets: [] })), 'invalid_plan');
  });

  test('time going backward, a start that is not finite, and the null scheduler’s name', () => {
    const c = core();
    const s = new SchedulerV2(c, {}, 10);
    assert.equal(code(() => s.pollPacket(9)), 'backward_time');
    assert.equal(code(() => new SchedulerV2(core(), {}, Number.NaN)), 'now');
    const options = { receiver: 'client' as const, start: { sent: 0, remote: 0 }, config: { sendWindow: G_C2S, receiveWindow: G_S2C } };
    assert.equal(code(() => new ReliableEndpointV2(withTestHooks({ ...options, now: Number.NaN }, { nullScheduler: true }))), 'now');
    assert.equal(code(() => new ReliableEndpointV2({ ...options, now: 0, scheduler: 'null' } as never)), 'scheduler');
  });
});

describe('C7v2: the server and the client', () => {
  test('the server’s wire version, its policy, an unknown connection, a clock that is not finite', () => {
    assert.equal(code(() => rig({ protocolId: 0x12340001 })), 'protocolId');
    assert.equal(code(() => rig({ policy: { kind: 'reference' } as never })), 'policy');
    const r = rig();
    assert.equal(code(() => r.server.send(99, zero(1), true)), 'unknown_connection');
    assert.equal(code(() => r.server.handleDatagram('1.2.3.4:5', zero(1), r.net.now, Number.NaN)), 'time_overflow');
    assert.equal(code(() => r.server.handleDatagram('1.2.3.4:5', zero(1), r.net.now, UNIX0)), 'accepted');
  });

  test('the client’s entropy and address, a second connect, a close after a close', () => {
    const r = rig();
    assert.equal(code(() => r.client({ protocolEntropy: {} as never })), 'protocolEntropy');
    const q = rig();
    assert.equal(code(() => q.client({ serverAddress: '9.9.9.9:9' })), 'serverAddress');
    const p = rig();
    const { c } = connectedPair(p);
    assert.equal(code(() => c.connect()), 'not_connected');
    c.disconnect();
    assert.equal(code(() => c.disconnect()), 'not_connected');
  });
});

describe('H.3 and P.12: keys and tokens', () => {
  const blob = (): Uint8Array => encodeBlobPlaintext({ cid: zero(8), c2sSecret: new Uint8Array(32).fill(4), s2cSecret: new Uint8Array(32).fill(5), keyId: 1, nonce: zero(12), issuedAt: 0n, source: parseSocketAddress('1.2.3.4:5'), allocationId: zero(16), playerId: zero(32), expiresAt: 1, userData: zero(0) });
  const token = (): Uint8Array => encodeTokenV2Plaintext({ suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], kTok: new Uint8Array(32).fill(9), allocationId: zero(16), playerId: zero(32), simId: zero(32), userData: zero(0) });

  test('an X25519 share of the wrong length', () => {
    assert.equal(code(() => x25519Shared(zero(32), zero(16))), 'bad_length');
  });

  test('a blob of another version, or with bytes after it', () => {
    const v2 = blob();
    v2[0] = 2;
    assert.equal(code(() => decodeBlobPlaintext(v2)), 'blob_malformed');
    assert.equal(code(() => decodeBlobPlaintext(new Uint8Array([...blob(), 0]))), 'blob_malformed');
  });

  test('a token plaintext of the wrong length, or that a read runs off', () => {
    assert.equal(code(() => decodeTokenV2Plaintext(zero(10))), 'token_malformed');
    const t = token();
    const at = 1 + 8 + 32 + 16 + 32 + 32; // suite, a one-address set, K_tok, allocation, player, sim
    t[at] = 0xff;
    t[at + 1] = 0x7f;
    assert.equal(code(() => decodeTokenV2Plaintext(t)), 'token_malformed');
  });
});

describe('P.8: lockstep’s ModelErrorV2', () => {
  const state = (over: object = {}): Uint8Array => encodeStateV2(arenaSim, { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: 0, lastInputs: [arenaSim.neutralInput], state: arenaSim.create(1, 1), ...over });

  test('State: type, reason, epoch, timing, a cut message', () => {
    const bent = state();
    bent[0] = 0xee;
    assert.equal(code(() => decodeStateV2(arenaSim, bent)), 'wrong_type');
    const reason = state();
    reason[1] = 9;
    assert.equal(code(() => decodeStateV2(arenaSim, reason)), 'range');
    assert.equal(code(() => decodeStateV2(arenaSim, state({ epoch: 2 ** 31 }))), 'range');
    assert.equal(code(() => decodeStateV2(arenaSim, state({ tickRate: 0 }))), 'range');
    assert.equal(code(() => decodeStateV2(arenaSim, state({ tickRate: 1001 }))), 'range');
    assert.equal(code(() => decodeStateV2(arenaSim, state({ hashInterval: 0 }))), 'range');
    assert.equal(code(() => decodeStateV2(arenaSim, state().subarray(0, 10))), 'truncated');
  });

  test('State: bytes the codec left, and a value that cannot re-encode', () => {
    const left: DeterministicSimulation<{ v: number }, number> = {
      input: byte,
      neutralInput: 0,
      create: () => ({ v: 1 }),
      step: () => {},
      serialize: (_s, w) => void w.u8(1).u8(2),
      deserialize: (r: ByteReader) => ({ v: r.u8() }),
    };
    const fields = { reason: 0, epoch: 0, simId: SIM, slot: 0, playerCount: 1, tickRate: 60, hashInterval: 30, tick: 0, lastInputs: [0], state: { v: 1 } };
    assert.equal(code(() => decodeStateV2(left, encodeStateV2(left, fields))), 'trailing');
    const huge: Codec<number> = { encode: (w, v) => void w.u8(v), decode: (r) => r.u8() + 300, equals: (a, b) => a === b };
    assert.equal(code(() => decodeInputsV2(huge, encodeInputsV2(byte, { startLow: 1, confirmedLow: null, inputs: [3], epoch: 0, hash: null }))), 'noncanonical');
  });

  test('Inputs and Confirm: type, count, a last row past the head', () => {
    assert.equal(code(() => encodeInputsV2(byte, { startLow: 0, confirmedLow: null, inputs: new Array<number>(33).fill(1), epoch: 0, hash: null })), 'range');
    const good = encodeInputsV2(byte, { startLow: 0, confirmedLow: null, inputs: [], epoch: 0, hash: null });
    const type = good.slice();
    type[0] = 0xee;
    assert.equal(code(() => decodeInputsV2(byte, type)), 'wrong_type');
    assert.equal(code(() => decodeInputsV2(byte, new ByteWriter(8).u8(good[0]!).varU(33 * 2).u16(0).finish())), 'range');
    const confirm = encodeConfirmV2(byte, { highestInputTick: 0, head: 1, start: 5, rows: [[3]] });
    assert.equal(code(() => decodeConfirmV2(byte, confirm, 1)), 'range');
    const notConfirm = encodeConfirmV2(byte, { highestInputTick: 0, head: 1, start: 0, rows: [[3]] });
    notConfirm[0] = 0xee;
    assert.equal(code(() => decodeConfirmV2(byte, notConfirm, 1)), 'wrong_type');
  });

  test('the models: a simId of the wrong size, a message of another type, an epoch or ack ahead', () => {
    const base = { sim: arenaSim, playerCount: 1, tickRate: 1000, seed: 1, now: () => 0, onModelClose: () => {} };
    assert.equal(code(() => new LockstepServerV2<ArenaState, ArenaInput>({ ...base, simId: zero(1) })), 'simId');
    const server = new LockstepServerV2<ArenaState, ArenaInput>({ ...base, simId: SIM });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {} });
    assert.equal(code(() => server.receive(1, new Uint8Array([0xee]))), 'wrong_type');
    assert.equal(code(() => server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: null, inputs: [], epoch: 9, hash: null }))), 'range');
    assert.equal(code(() => server.receive(1, encodeInputsV2(arenaInputCodec, { startLow: 0, confirmedLow: 100, inputs: [], epoch: 0, hash: null }))), 'range');
    const client = new LockstepClientV2<ArenaState, ArenaInput>({ sim: arenaSim, link: { sendReliable: () => {}, sendUnreliable: () => {} }, linkStats: () => ({ rttMs: 20, rttVarMs: 1 }), simId: SIM, onModelClose: () => {} });
    assert.equal(code(() => client.receive(new Uint8Array([0xee]), 0)), 'wrong_type');
  });
});

describe('P.8: replication’s ModelErrorV2', () => {
  const welcome = (over: object = {}): Uint8Array => encodeWelcomeV2({ tickRate: 60, snapshotEveryTicks: 2, serverTick: -1, simId: SIM, maxWorldEntities: 100, ...over });

  test('Welcome: type and ranges', () => {
    const bent = welcome();
    bent[0] = 0xee;
    assert.equal(code(() => decodeWelcomeV2(bent)), 'wrong_type');
    for (const over of [{ tickRate: 0 }, { tickRate: 1001 }, { snapshotEveryTicks: 0 }, { maxWorldEntities: 0 }, { maxWorldEntities: 2 ** 24 }]) assert.equal(code(() => decodeWelcomeV2(welcome(over))), 'range', JSON.stringify(over));
  });

  test('Input: type, counts, and the view run', () => {
    assert.equal(code(() => encodeInputV2(byte, { newestSeqLow: 0, inputs: new Array<number>(17).fill(1), ackLow: null, views: [], viewless: 0 })), 'range');
    assert.equal(code(() => encodeInputV2(byte, { newestSeqLow: 0, inputs: [1, 2], ackLow: 0, views: [1], viewless: 0 })), 'range');
    assert.equal(code(() => decodeInputV2(byte, new Uint8Array([0xee, 0, 0, 0]))), 'wrong_type');
    assert.equal(code(() => decodeInputV2(byte, new Uint8Array([0x21, 0, 0, 34]))), 'range');
    const head = [0x21, 1, 0, 2 * 2 + 1, 0b11, 1, 2, 10, 0]; // count 2, hasAck, run of 2, ackLow 10
    const decodes = (...tail: number[]): string => code(() => decodeInputV2(byte, new Uint8Array([...head, ...tail])));
    const big = [...new ByteWriter(8).varI(2 ** 20).finish()];
    assert.equal(decodes(1, 0), 'range', 'k = 0');
    assert.equal(decodes(1, 3), 'range', 'k > n');
    assert.equal(decodes(0, ...big), 'range', 'the anchor');
    assert.equal(decodes(2, 0, 0), 'noncanonical', 'a set bit with d = 0');
    assert.equal(decodes(2, 0, ...big), 'range', 'd');
  });

  test('Snapshot: its baseline', () => {
    assert.equal(code(() => decodeSnapshotHeaderV2(new ByteReader(new ByteWriter(8).varU(5).varU(7).varU(0).finish()))), 'range');
  });

  test('Snapshot: each refusal of its body', () => {
    const schema = { 1: 1 };
    const held = new Map([[1, { type: 1, fields: new Int32Array([5]) }]]);
    const body = (...values: number[]): ByteReader => {
      const w = new ByteWriter(32);
      for (const v of values) w.varU(v);
      return new ByteReader(w.finish());
    };
    const apply = (r: ByteReader, base = held, cap = 10): string => code(() => applySnapshotBodyV2(r, base, schema, cap));
    assert.equal(apply(body(1, 9, 0)), 'noncanonical', 'a despawn of what is not held');
    assert.equal(apply(body(0, 2, 1, 2, 1, 1, 2)), 'noncanonical', 'an update repeated');
    assert.equal(apply(body(0, 1, 2, 1, 7)), 'unknown_entity', 'an unknown type');
    assert.equal(apply(body(0, 1, 1, 1, 1)), 'noncanonical', 'isNew on a held entity of that type');
    assert.equal(apply(body(0, 1, 2, 2, 0)), 'unknown_entity', 'a delta for what is not held');
    assert.equal(apply(body(0, 1, 1, 0)), 'noncanonical', 'an empty update');
    const zeroDelta = new ByteWriter(16).varU(0).varU(1).varU(1).varU(2).varI(0).finish();
    assert.equal(apply(new ByteReader(zeroDelta)), 'noncanonical', 'a set bit with delta 0');
    assert.equal(apply(body(0, 1, 2, 1, 1, 0), held, 1), 'world_cap');
  });

  test('the models: a simId, a message of another type, an underflow', () => {
    const base = { game: new ArenaGame({ pickups: 0 }), now: () => 0, maxWorldEntities: 100, onModelClose: () => {} };
    assert.equal(code(() => new ReplicationServerV2<ArenaInput>({ ...base, simId: zero(1) })), 'simId');
    const server = new ReplicationServerV2<ArenaInput>({ ...base, simId: SIM });
    server.join(1, { sendReliable: () => {}, sendUnreliable: () => {}, unreliableQueued: () => false });
    assert.equal(code(() => server.receive(1, new Uint8Array([0xee]))), 'wrong_type');
    assert.equal(code(() => server.receive(1, encodeInputV2(arenaInputCodec, { newestSeqLow: 0, inputs: [arenaSim.neutralInput, arenaSim.neutralInput], ackLow: null, views: [], viewless: 2 }))), 'range');
    const client = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: () => {} }, simId: SIM, maxWorldEntities: 100, onModelClose: () => {} });
    assert.equal(code(() => client.receive(new Uint8Array([0xee]), 0)), 'wrong_type');
  });
});
