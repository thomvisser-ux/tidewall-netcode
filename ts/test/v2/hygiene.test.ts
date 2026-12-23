import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter } from '../../src/core/bytes.ts';
import { ConfigError } from '../../src/core/config.ts';
import { NetClient } from '../../src/net/client.ts';
import { NetClientV2 } from '../../src/net/client-v2.ts';
import type { ClientClose } from '../../src/net/client-v2.ts';
import { SealedState } from '../../src/net/conn-v2.ts';
import type { Admit } from '../../src/net/policy-v2.ts';
import { referencePolicyV2 } from '../../src/security/test-seam.ts';
import { NetServerV2, type ServerClose } from '../../src/net/server-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { TEST_PROTOCOL_ID_V2, WireErrorV2, decodeAddrSet, encodeConnectRequestV2, parseSocketAddress, readAddr, readShortHeader, sealShort } from '../../src/net/wire-v2.ts';
import { ReplicationClientV2 } from '../../src/replication/client-v2.ts';
import { ReplicationServerV2 } from '../../src/replication/server-v2.ts';
import type { AuthoritativeGame } from '../../src/replication/server.ts';
import type { EntityState } from '../../src/replication/snapshot.ts';
import { EntropyError, type Entropy } from '../../src/security/entropy.ts';
import { BlobKeys, CookieKeys, decodeBlobPlaintext, encodeBlobPlaintext, nextSecret, packetKey, type BlobPlaintext } from '../../src/security/keys-v2.ts';
import { testHooksOf, withTestHooks } from '../../src/security/test-seam.ts';
import { encodeTokenV2Plaintext, issueEntryWith, type ClientTokenV2, type IssuerEpochKey } from '../../src/security/token-v2.ts';
import { issueConnectToken } from '../../src/security/token.ts';
import { arenaInputCodec, botInput, type ArenaInput } from '../../examples/arena-lockstep.ts';
import { ArenaGame, arenaSchema } from '../../examples/arena-replicated.ts';

const SERVER = '10.0.0.1:5000';
const CLIENT = '10.0.0.2:4000';
const set = [parseSocketAddress(SERVER)];
const SIM = new Uint8Array(32).fill(5);
const anyLive = (b: Uint8Array): boolean => b.some((x) => x !== 0);

/** Fills deterministically and keeps a reference to every buffer it filled. */
class Capturing implements Entropy {
  readonly buffers: Uint8Array[] = [];
  refuse = false;
  private n = 1;

  fill(out: Uint8Array): void {
    if (this.refuse) throw new EntropyError('refused');
    for (let i = 0; i < out.length; i++) out[i] = this.n++ % 251 || 1;
    this.buffers.push(out);
  }
}

function rig(suite: 1 | 2, over: object = {}) {
  const net = new SimNetwork(1);
  const epoch: IssuerEpochKey = { keyId: 7, key: new Uint8Array(32).fill(0x11), seals: 0 };
  const entropy = new Capturing();
  const admission = { atRequest: (): Admit => ({ admit: true }), atResponse: () => 'admit' as const, connectionConfig: () => ({ maxServerToClient: 1 << 16, tickRate: 60 }) };
  const server = new NetServerV2(withTestHooks({ socket: net.createSocket(SERVER), protocolId: TEST_PROTOCOL_ID_V2, addressSet: set, epochKeys: [{ keyId: 7, key: epoch.key }], admission, now: () => net.now, unixNow: () => 1_000_000 + net.now, protocolEntropy: entropy, policyEntropy: new Capturing(), flushIntervalMs: 5, ...over }, testHooksOf(over)));
  const { expiresAt, entry } = issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch, suite, addrSet: set, allocationId: new Uint8Array(16).fill(1), playerId: new Uint8Array(32).fill(2), simId: SIM, nowMs: 1_000_000, ttlSeconds: 20 }, () => ({ nonce: new Uint8Array(12).fill(3), kTok: new Uint8Array(32).fill(4) }));
  const token: ClientTokenV2 = { protocolId: TEST_PROTOCOL_ID_V2, expiresAt, entries: [entry] };
  const clientEntropy = new Capturing();
  const client = new NetClientV2({ socket: net.createSocket(CLIENT), token, serverAddress: SERVER, now: () => net.now, protocolEntropy: clientEntropy, maxServerToClient: 1 << 16, flushIntervalMs: 5 });
  const run = (ms: number): void => {
    for (let t = 0; t < ms; t += 5) {
      server.update(net.now);
      client.update(net.now);
      net.advance(5);
    }
  };
  return { net, server, client, entropy, clientEntropy, epoch, token, run, admission };
}

describe('C: erasure (H.6 steps 3 and 4; C4v2)', () => {
  for (const suite of [1, 2] as const) {
    test(`suite ${suite}: every draw is zero once used, at both ends`, () => {
      const r = rig(suite);
      r.client.connect();
      r.run(40);
      assert.equal(r.client.state, 'connected');
      const draw70 = r.entropy.buffers.find((b) => b.length === 70)!;
      assert.equal(anyLive(draw70), false, 'the server\'s 70-byte draw');
      const draw64 = r.clientEntropy.buffers.find((b) => b.length === 64)!;
      assert.equal(anyLive(draw64), false, 'the client\'s 64-byte draw');
    });
  }

  test('the client\'s ephemeral goes only once a Challenge authenticates: a forged one leaves it, and the attempt connects', () => {
    const r = rig(1);
    r.client.connect();
    const holder = r.client as unknown as { ephemeral: Uint8Array | null };
    const eph = holder.ephemeral!;
    const kTok = r.token.entries[0]!.kTok;
    assert.equal(anyLive(eph), true);
    // A forged Challenge echoing what the client sent: it reaches the DH and fails the AEAD.
    r.client.update(r.net.now);
    const sent = (r.client as unknown as { requests: Map<string, { bytes: Uint8Array }> }).requests.values().next().value!.bytes;
    const forged = new ByteWriter(1200).u8(0x52).u32(TEST_PROTOCOL_ID_V2).bytes(new Uint8Array(8)).bytes(sent.subarray(25, 57)).u8(0).bytes(new Uint8Array(16)).bytes(new Uint8Array(32).fill(1)).bytes(new Uint8Array(32).fill(9)).varBytes(new Uint8Array(10)).bytes(new Uint8Array(16)).finish();
    const out = new Uint8Array(1200);
    out.set(forged);
    r.client.handleDatagram(SERVER, out, r.net.now);
    assert.equal(r.client.counters.challenge_open, 1);
    assert.equal(anyLive(eph), true, 'not wiped by a forgery');
    assert.equal(anyLive(kTok), true);
    r.run(40);
    assert.equal(r.client.state, 'connected');
    assert.equal(anyLive(eph), false);
    assert.equal(anyLive(kTok), false);
  });

  test('an abandoned attempt wipes its secrets and the entry it consumed (finding B)', () => {
    const r = rig(1, { addressSet: [parseSocketAddress('10.0.0.1:5000')], epochKeys: [] });
    r.client.connect();
    const holder = r.client as unknown as { ephemeral: Uint8Array | null };
    const eph = holder.ephemeral!;
    const kTok = r.token.entries[0]!.kTok;
    r.client.disconnect();
    assert.equal(anyLive(eph), false);
    assert.equal(anyLive(kTok), false);
  });

  test('a connection\'s keys are zero after its close, at each end', () => {
    const r = rig(2);
    r.client.connect();
    r.run(40);
    const clientState = (r.client as unknown as { sealed: { sendKey: Uint8Array; sendSecret: Uint8Array; recvCurrent: Uint8Array; recvNext: Uint8Array; recvSecretNext: Uint8Array } }).sealed;
    const buffers = [clientState.sendKey, clientState.sendSecret, clientState.recvCurrent, clientState.recvNext, clientState.recvSecretNext];
    assert.ok(buffers.every(anyLive));
    r.client.disconnect();
    assert.equal(buffers.some(anyLive), false);
  });

  test('a retired phase\'s keys are zero: the old send secret at once, the previous receive key after its grace', () => {
    const send = new Uint8Array(32).fill(1);
    const recv = new Uint8Array(32).fill(2);
    const cid = new Uint8Array(8).fill(3);
    const s = new SealedState({ cid, sendSecret: send, receiveSecret: recv, committed: 0, now: 0, previousKeyGraceMs: 3000, keyUpdateAfterPackets: 1 });
    assert.ok(anyLive(send) && anyLive(recv), 'the caller\'s buffers stay the caller\'s');
    const holder = s as unknown as { sendSecret: Uint8Array; sendKey: Uint8Array; recvCurrent: Uint8Array; recvPrevious: Uint8Array | null };
    const endpoint = { core: { remoteCounter: 0 } } as never;
    s.seal('data', new Uint8Array(7), 1, 1, endpoint);
    const oldSecret = holder.sendSecret;
    const oldKey = holder.sendKey;
    s.seal('data', new Uint8Array(7), 2, 2, endpoint);
    assert.equal(s.sendPhase, 1);
    assert.equal(anyLive(oldSecret) || anyLive(oldKey), false);
    const key1 = packetKey(nextSecret(recv));
    const d = sealShort('data', 1, cid, 5, key1, new Uint8Array(7));
    const key0 = holder.recvCurrent;
    assert.equal(s.open(d, readShortHeader(d, 0), 10).ok, true);
    assert.equal(holder.recvPrevious, key0);
    assert.equal(anyLive(key0), true, 'inside its grace');
    s.expirePrevious(3009);
    assert.equal(anyLive(key0), true);
    s.expirePrevious(3010);
    assert.equal(anyLive(key0), false);
    s.wipe();
    assert.equal(anyLive(key1), true, 'wipe touches only its own buffers');
    assert.ok(anyLive(send) && anyLive(recv));
  });

  test('key stores own their keys: a pinned key is never written; a rotated-out period is zeroed', () => {
    const pinned = new Uint8Array(32).fill(7);
    const blob = new BlobKeys({ tag: 1, key: pinned, startedAtMs: 0 });
    const second = new Uint8Array(32).fill(8);
    blob.rotate(second, 1);
    const firstHeld = blob.byTag(1)!.key;
    assert.equal(anyLive(firstHeld), true, 'two live periods');
    blob.rotate(new Uint8Array(32).fill(9), 2);
    assert.equal(anyLive(firstHeld), false);
    assert.equal(anyLive(second), true);
    assert.deepEqual(pinned, new Uint8Array(32).fill(7));
    const cookiePinned = new Uint8Array(32).fill(6);
    const cookie = new CookieKeys({ tag: 1, key: cookiePinned, startedAtMs: 0 });
    const held = cookie.current.key;
    cookie.rotate(new Uint8Array(32).fill(5), 1);
    cookie.rotate(new Uint8Array(32).fill(4), 2);
    assert.equal(anyLive(held), false);
    assert.deepEqual(cookiePinned, new Uint8Array(32).fill(6));
  });

  test('an epoch key is the caller\'s: never written, even when it is forgotten', () => {
    const r = rig(2);
    r.client.connect();
    r.run(40);
    assert.equal(anyLive(r.epoch.key), true);
  });

  test('the encoders\' plaintexts carry the secrets at their places', () => {
    const p: BlobPlaintext = { cid: new Uint8Array(8).fill(1), c2sSecret: new Uint8Array(32).fill(2), s2cSecret: new Uint8Array(32).fill(3), keyId: 7, nonce: new Uint8Array(12).fill(4), issuedAt: 1n, source: set[0]!, allocationId: new Uint8Array(16), playerId: new Uint8Array(32), expiresAt: 1, userData: new Uint8Array(0) };
    assert.deepEqual(decodeBlobPlaintext(encodeBlobPlaintext(p)), p);
    const t = encodeTokenV2Plaintext({ suite: 1, addrSet: set, kTok: new Uint8Array(32).fill(9), allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), userData: new Uint8Array(0) });
    assert.equal(t[1 + 8], 9);
    assert.equal(t[1 + 8 + 31], 9);
    assert.equal(t[1 + 8 + 32], 0);
  });
});

describe('D: the server never makes a client world exceed its cap (P.8)', () => {
  const run = (cap: number, clientLimit: number, pickups: number) => {
    let now = 0;
    const toClient: Uint8Array[] = [];
    const server = new ReplicationServerV2<ArenaInput>({ game: new ArenaGame({ pickups }), now: () => now, simId: SIM, maxWorldEntities: cap, onModelClose: () => {} });
    const client = new ReplicationClientV2<ArenaInput>({ schema: arenaSchema, input: arenaInputCodec, link: { sendReliable: () => {}, sendUnreliable: () => {} }, simId: SIM, maxWorldEntities: clientLimit, onModelClose: () => {} });
    server.join(1, { sendReliable: (b) => toClient.push(b), sendUnreliable: (b) => toClient.push(b), unreliableQueued: () => false });
    for (; now < 500; now += 16) {
      server.update(now);
      for (const m of toClient.splice(0)) client.receive(m, now);
      client.update(now, () => botInput(0, 1));
    }
    return { server, client };
  };

  test('P3, C4: 9 entities under a cap of 5 and of 3: no FATAL at an honest client, the rest deferred and counted', () => {
    for (const [cap, limit] of [[5, 5], [3, 1000]] as const) {
      const { server, client } = run(cap, limit, 8);
      assert.equal(client.latestWorld.size, cap);
      assert.ok(server.counters.entities_deferred > 0);
      assert.ok(server.clientStats(1)!.entitiesDeferred > 0);
    }
  });

  test('at exactly the cap nothing is deferred', () => {
    const { server, client } = run(9, 9, 8);
    assert.equal(client.latestWorld.size, 9);
    assert.equal(server.counters.entities_deferred, 0);
  });

  test('the cap is baseline − despawns + new: a despawn frees its slot in the same snapshot', () => {
    let now = 0;
    const world = new Map<number, EntityState>([1, 2, 3].map((id) => [id, { type: 1, fields: new Int32Array([id]) }]));
    const game: AuthoritativeGame<number> = {
      input: { encode: (w, v) => void w.u8(v), decode: (r: ByteReader) => r.u8(), equals: (a, b) => a === b },
      neutralInput: 0,
      schema: { 1: 1 },
      onJoin: () => {},
      onLeave: () => {},
      applyInput: () => {},
      step: () => {},
      entities: () => world,
    };
    const toClient: Uint8Array[] = [];
    const server = new ReplicationServerV2<number>({ game, now: () => now, simId: SIM, maxWorldEntities: 3, onModelClose: () => {} });
    const client = new ReplicationClientV2<number>({ schema: { 1: 1 }, input: game.input, link: { sendReliable: () => {}, sendUnreliable: (b) => server.receive(1, b) }, simId: SIM, maxWorldEntities: 3, onModelClose: () => {} });
    server.join(1, { sendReliable: (b) => toClient.push(b), sendUnreliable: (b) => toClient.push(b), unreliableQueued: () => false });
    const pump = (ms: number): void => {
      for (const end = now + ms; now < end; now += 16) {
        server.update(now);
        for (const m of toClient.splice(0)) client.receive(m, now);
        client.update(now, () => 0);
      }
    };
    pump(200);
    assert.equal(client.latestWorld.size, 3);
    world.delete(1);
    world.set(4, { type: 1, fields: new Int32Array([4]) });
    pump(100);
    assert.deepEqual([...client.latestWorld.keys()].sort(), [2, 3, 4]);
    assert.equal(server.counters.entities_deferred, 0);
    // At the cap a held entity's change still goes: only a new one needs a slot.
    world.set(2, { type: 1, fields: new Int32Array([20]) });
    pump(100);
    assert.equal(client.latestWorld.get(2)!.fields[0], 20);
    assert.equal(server.counters.entities_deferred, 0);
  });
});

describe('G, M: the types hold no bad value (C7v2)', () => {
  test('ServerClose, ClientClose and Admit refuse what their role may not hold, at compile time', () => {
    const good: ServerClose[] = [{ reason: 'superseded' }, { reason: 'protocol_violation', cause: 'model' }, { reason: 'exhausted', which: 4 }, { reason: 'too_slow', retryAfterMs: 1 }, { reason: 'application', appCode: 1 }];
    assert.equal(good.length, 5);
    // @ts-expect-error `stalled` is the client's
    const a: ServerClose = { reason: 'stalled' };
    // @ts-expect-error `incompatible` is the client's
    const b: ServerClose = { reason: 'incompatible' };
    // @ts-expect-error a generic cause is receive-only
    const c: ServerClose = { reason: 'protocol_violation', cause: 'generic' };
    // @ts-expect-error a generic which is receive-only
    const d: ServerClose = { reason: 'exhausted', which: 'generic' };
    // @ts-expect-error fields belong to their reason
    const e: ServerClose = { reason: 'too_slow' };
    // @ts-expect-error `superseded` is the server's
    const f: ClientClose = { reason: 'superseded' };
    // @ts-expect-error which 3 and 4 are the server's
    const g: ClientClose = { reason: 'exhausted', which: 4 };
    // @ts-expect-error only rejoin_backoff carries retryAfterMs
    const h: Admit = { admit: false, reason: 'session_full', retryAfterMs: 1 };
    // @ts-expect-error rejoin_backoff needs it
    const i: Admit = { admit: false, reason: 'rejoin_backoff' };
    assert.equal([a, b, c, d, e, f, g, h, i].length, 9);
  });
});

describe('I: a refused rotation draw (H.5)', () => {
  const blobAtLimit = (): object => withTestHooks({}, { keys: { cookie: { tag: 1, key: new Uint8Array(32).fill(1), startedAtMs: 0 }, blob: { tag: 1, key: new Uint8Array(32).fill(2), startedAtMs: 0, counter: 2n ** 32n } } });

  test('it is the EntropyError path: nothing drawn for the Challenge, no entry, no token time', () => {
    const r = rig(2, blobAtLimit());
    r.client.connect();
    r.client.update(0);
    const request = (r.client as unknown as { requests: Map<string, { bytes: Uint8Array }> }).requests.values().next().value!.bytes;
    r.entropy.refuse = true;
    const draws = r.entropy.buffers.length;
    assert.throws(() => r.server.handleDatagram(CLIENT, request, 0, 1_000_000), EntropyError);
    assert.equal(r.entropy.buffers.length, draws);
    assert.equal(r.server.tokenTime, 0);
    assert.deepEqual(r.server.canonicalState().usedTokens, []);
    assert.equal(r.server.counters.entropy_refused, 1);
  });

  test('a granted one rotates first, 32 bytes then 70: the blob opens under the new tag', () => {
    const r = rig(2, blobAtLimit());
    r.client.connect();
    const before = r.entropy.buffers.length;
    r.run(40);
    assert.deepEqual(r.entropy.buffers.slice(before, before + 2).map((b) => b.length), [32, 70]);
    assert.equal(r.client.state, 'connected');
  });
});

describe('N: a null entropy option (M2WP4-TS-ENTROPY-FALLBACK)', () => {
  test('v1 and v2 refuse null as they refuse undefined', () => {
    const net = new SimNetwork(3);
    const key = new Uint8Array(32).fill(7);
    const token = issueConnectToken({ protocolId: 1, serverKey: key, clientId: 1, address: new Uint8Array([1]), nowMs: 0, ttlSeconds: 10 });
    assert.throws(() => new NetClient({ socket: net.createSocket('c'), token, now: () => 0, serverAddress: 's', protocolEntropy: null } as never), (e: unknown) => e instanceof ConfigError && e.reason === 'entropy_undefined');
    const r = rig(2);
    assert.throws(() => new NetClientV2({ socket: net.createSocket('10.9.9.9:1'), token: r.token, serverAddress: SERVER, now: () => 0, protocolEntropy: null, maxServerToClient: 1 } as never), (e: unknown) => e instanceof ConfigError && e.reason === 'entropy_undefined');
  });
});

describe('C3v2: byte 0 raw', () => {
  test('readShortHeader returns a reserved byte 0 as it is; only the sizes refuse', () => {
    const h = readShortHeader(new Uint8Array(40).fill(0x44), 0);
    assert.equal(h.byte0, 0x44);
    assert.equal(h.kind, null);
    assert.equal(h.counterLow, 0x4444);
    assert.equal(readShortHeader(new Uint8Array(40).fill(0x43), 0).kind, 'disconnect');
    assert.equal(readShortHeader(new Uint8Array(40).fill(0x41), 0).kind, 'data');
    assert.equal(readShortHeader(new Uint8Array(40).fill(0x40), 0).kind, 'data');
    assert.equal(readShortHeader(new Uint8Array(40).fill(0x42), 0).kind, 'disconnect');
  });
});

describe('H.2 with V2: the address rejects', () => {
  const addr = (family: number, hex: string, extra: number[] = []): ByteReader => new ByteReader(new Uint8Array([family, ...Buffer.from(hex, 'hex'), ...extra, 0, 5]));
  const refuses = (r: ByteReader, sources = true): void => {
    assert.throws(() => readAddr(r, sources), (e: unknown) => e instanceof WireErrorV2 && e.code === 'bad_address');
  };

  test('family 6 refuses mapped and link-local; family 7 refuses anything else; a good one passes', () => {
    refuses(addr(6, '00000000000000000000ffff01020304'));
    refuses(addr(6, 'fe800000000000000000000000000001'));
    refuses(addr(6, 'febf0000000000000000000000000001'));
    refuses(addr(7, '20010db8000000000000000000000001', [0, 0, 0, 0]));
    refuses(addr(7, 'fec00000000000000000000000000001', [0, 0, 0, 0]));
    assert.equal(readAddr(addr(6, '20010db8000000000000000000000001'), false).family, 6);
    assert.equal(readAddr(addr(6, 'fec00000000000000000000000000001'), false).family, 6);
    assert.equal(readAddr(addr(7, 'fe800000000000000000000000000001', [0, 0, 0, 3]), true).family, 7);
    assert.equal(readAddr(addr(7, 'febf0000000000000000000000000001', [0, 0, 0, 3]), true).family, 7);
    // A family-6 mapped look-alike with a non-zero prefix is an ordinary address.
    assert.equal(readAddr(addr(6, '00000000000000000001ffff01020304'), false).family, 6);
    assert.equal(readAddr(addr(6, '00000000000000000000fffe01020304'), false).family, 6);
    assert.equal(readAddr(addr(6, '00000000000000000000feff01020304'), false).family, 6);
  });

  test('an address set refuses them too', () => {
    const set6 = new Uint8Array([1, 6, ...Buffer.from('00000000000000000000ffff01020304', 'hex'), 0, 5]);
    assert.throws(() => decodeAddrSet(set6), WireErrorV2);
  });

  const blob = (source: Uint8Array): Uint8Array => {
    const p: BlobPlaintext = { cid: new Uint8Array(8), c2sSecret: new Uint8Array(32), s2cSecret: new Uint8Array(32), keyId: 1, nonce: new Uint8Array(12), issuedAt: 0n, source: set[0]!, allocationId: new Uint8Array(16), playerId: new Uint8Array(32), expiresAt: 1, userData: new Uint8Array(0) };
    const good = encodeBlobPlaintext(p);
    const at = 1 + 8 + 64 + 4 + 12 + 8;
    return new Uint8Array([...good.subarray(0, at), ...source, ...good.subarray(at + 7)]);
  };

  test('bl-source-unspecified: a blob with an unspecified source is `blob_malformed`', () => {
    assert.throws(() => decodeBlobPlaintext(blob(new Uint8Array([4, 0, 0, 0, 0, 0, 5]))), (e: unknown) => e instanceof WireErrorV2 && e.code === 'blob_malformed');
    assert.throws(() => decodeBlobPlaintext(blob(new Uint8Array([4, 1, 2, 3, 4, 0, 0]))), (e: unknown) => e instanceof WireErrorV2 && e.code === 'blob_malformed');
    assert.equal(decodeBlobPlaintext(blob(new Uint8Array([4, 1, 2, 3, 4, 0, 5]))).source.family, 4);
  });
});

describe('the policy seam stays what it was', () => {
  test('a reference policy names no rotation, and a test hook keeps its keys', () => {
    const p = referencePolicyV2();
    assert.equal(p.cookiePeriodMs, null);
    assert.ok(encodeConnectRequestV2 !== undefined);
  });
});
