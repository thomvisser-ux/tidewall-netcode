import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { describe, mock, test } from 'node:test';
import { ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import { NetClient } from '../src/net/client.ts';
import { PacketType } from '../src/net/packet.ts';
import { NetServer } from '../src/net/server.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import { randomKey, randomNonce, seal } from '../src/security/crypto.ts';
import {
  TokenIssueError,
  decodeTokenPlaintext,
  deserializeConnectToken,
  issueConnectToken,
  sealToken,
  serializeConnectToken,
  type ConnectToken,
} from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_ADDRESS } from '../examples/harness.ts';

/**
 * Tokens and addresses (PROTOCOL §Connect token; CONTRACTS C4, WP-T 6): one address per token,
 * opaque bytes compared bytewise, sealed tokens of 88..1024 bytes, the issuer limits, the client
 * token layout, and a client that sends to the socket address it is given, never one taken
 * from token bytes.
 */

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const PUBLIC = enc(SERVER_ADDRESS);

/** A token plaintext with any address list, sealed directly under the token key. */
function sealRaw(key: Uint8Array, expiresAt: number, addresses: Uint8Array[], userData = new Uint8Array(0)) {
  const w = new ByteWriter(256).u32(7).varU(addresses.length);
  for (const a of addresses) w.varBytes(a);
  w.bytes(randomKey()).bytes(randomKey()).varBytes(userData);
  const nonce = randomNonce();
  const sealed = seal(key, nonce, new ByteWriter(8).u32(PROTOCOL_ID).u32(expiresAt).finish(), w.finish());
  return { nonce, sealed };
}

function connectRequest(expiresAt: number, nonce: Uint8Array, sealed: Uint8Array): Uint8Array {
  return new ByteWriter(128).u8(PacketType.ConnectRequest).u32(PROTOCOL_ID).u32(expiresAt).bytes(nonce).varBytes(sealed).finish();
}

function server(net: SimNetwork, key: Uint8Array, publicAddress: Uint8Array) {
  const out: number[] = [];
  const socket = net.createSocket(SERVER_ADDRESS);
  const s = new NetServer({
    socket: { address: socket.address, send: (to, d) => (out.push(d[0]!), socket.send(to, d)), onReceive: (h) => socket.onReceive(h), close: () => socket.close() },
    protocolId: PROTOCOL_ID,
    serverKey: key,
    now: () => net.now,
    unixNow: () => net.now,
    publicAddress,
  });
  return { s, challenges: () => out.filter((t) => t === PacketType.Challenge).length };
}

const EXPIRES = 20; // Unix seconds; the sim clock starts at 0

describe('tokens and addresses (WP-T 6)', () => {
  test('a token with other than exactly one address is refused, even when it lists ours (token-a)', () => {
    const key = randomKey();
    for (const addresses of [[], [PUBLIC, enc('other:1')], Array.from({ length: 9 }, () => PUBLIC)]) {
      const net = new SimNetwork(1);
      const { challenges } = server(net, key, PUBLIC);
      const { nonce, sealed } = sealRaw(key, EXPIRES, addresses);
      net.createSocket('c:1').send(SERVER_ADDRESS, connectRequest(EXPIRES, nonce, sealed));
      net.advance(1);
      assert.equal(challenges(), 0, `${addresses.length} addresses`);
    }
    for (const n of [0, 2, 9]) {
      const w = new ByteWriter(128).u32(1).varU(n);
      for (let i = 0; i < n; i++) w.varBytes(PUBLIC);
      assert.throws(() => decodeTokenPlaintext(w.bytes(new Uint8Array(64)).varBytes(new Uint8Array(0)).finish()), ProtocolError, `n = ${n}`);
    }
    for (const address of [new Uint8Array(0), new Uint8Array(257)]) {
      const p = new ByteWriter(400).u32(1).varU(1).varBytes(address).bytes(new Uint8Array(64)).varBytes(new Uint8Array(0)).finish();
      assert.throws(() => decodeTokenPlaintext(p), ProtocolError, `${address.length}-byte address`);
    }
  });

  test('addresses are opaque bytes compared bytewise: BOM and invalid UTF-8 accepted, never normalized (token-b)', () => {
    const key = randomKey();
    const invalidA = new Uint8Array([0x61, 0xff]);
    const invalidB = new Uint8Array([0x61, 0xfe]); // decodes to the same string as invalidA
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, 0x61]);
    for (const [configured, presented, expected] of [
      [invalidA, invalidA, 1],
      [bom, bom, 1],
      [invalidA, invalidB, 0],
      [bom, enc('a'), 0],
    ] as const) {
      const net = new SimNetwork(2);
      const { challenges } = server(net, key, configured);
      const { nonce, sealed } = sealRaw(key, EXPIRES, [presented]);
      net.createSocket('c:1').send(SERVER_ADDRESS, connectRequest(EXPIRES, nonce, sealed));
      net.advance(1);
      assert.equal(challenges(), expected, `${Buffer.from(configured).toString('hex')} vs ${Buffer.from(presented).toString('hex')}`);
    }
  });

  test('a ConnectRequest whose sealed token is under 88 or over 1024 bytes fails decode (step 1)', () => {
    for (const length of [87, 1025]) {
      const net = new SimNetwork(3);
      const { s } = server(net, randomKey(), PUBLIC);
      net.createSocket('c:1').send(SERVER_ADDRESS, connectRequest(EXPIRES, randomNonce(), new Uint8Array(length)));
      net.advance(1);
      assert.equal(s.counters.malformed, 1, `${length}-byte sealed token`);
    }
  });

  test('the issuer refuses a lifetime over maxTtl, an empty or 257-byte address, and oversized userData', () => {
    const base = { protocolId: PROTOCOL_ID, serverKey: randomKey(), clientId: 1, address: PUBLIC, nowMs: 5_000_000, maxTtlMs: 30_000 };
    const code = (o: Partial<Parameters<typeof issueConnectToken>[0]>): string => {
      try {
        issueConnectToken({ ...base, ttlSeconds: 30, ...o });
        return 'ok';
      } catch (e) {
        if (e instanceof TokenIssueError) return e.code;
        throw e;
      }
    };
    assert.equal(code({}), 'ok');
    assert.equal(code({ ttlSeconds: 31 }), 'lifetime_exceeds_max_ttl');
    assert.equal(code({ address: new Uint8Array(0) }), 'bad_address');
    assert.equal(code({ address: new Uint8Array(257) }), 'bad_address');
    assert.equal(code({ address: new Uint8Array(256) }), 'ok');
    assert.equal(code({ userData: new Uint8Array(257) }), 'user_data_too_large');
    const t = issueConnectToken({ ...base, ttlSeconds: 30, address: new Uint8Array(256).fill(1), userData: new Uint8Array(256) });
    assert.ok(t.sealed.length >= 88 && t.sealed.length <= 1024);
  });

  test('the issuer validates clientId, protocolId, nowMs and the derived expiresAt before drawing keys (review S2)', () => {
    const base = { serverKey: new Uint8Array(32), protocolId: 1, clientId: 7, address: new Uint8Array([1]), nowMs: 1_700_000_000_000, ttlSeconds: 30 };
    const code = (o: Record<string, unknown>): string => {
      try {
        issueConnectToken({ ...base, ...o } as never);
      } catch (e) {
        if (e instanceof TokenIssueError) return e.code;
        throw e;
      }
      return 'ok';
    };
    const cases: [Record<string, unknown>, string][] = [
      [{ clientId: 0 }, 'ok'],
      [{ clientId: 0xffffffff }, 'ok'],
      [{ clientId: 2 ** 32 }, 'bad_client_id'],
      [{ clientId: -1 }, 'bad_client_id'],
      [{ clientId: 1.5 }, 'bad_client_id'],
      [{ clientId: Number.NaN }, 'bad_client_id'],
      [{ protocolId: 0 }, 'ok'],
      [{ protocolId: 0xffffffff }, 'ok'],
      [{ protocolId: 2 ** 32 }, 'bad_protocol_id'],
      [{ protocolId: 2 ** 32 + 0x4d500001 }, 'bad_protocol_id'],
      [{ protocolId: -1 }, 'bad_protocol_id'],
      [{ protocolId: 0.5 }, 'bad_protocol_id'],
      [{ nowMs: 0 }, 'ok'],
      [{ nowMs: Number.NaN, ttlSeconds: 86_400 * 365 }, 'bad_now'],
      [{ nowMs: Number.POSITIVE_INFINITY }, 'bad_now'],
      [{ nowMs: Number.NEGATIVE_INFINITY }, 'bad_now'],
      [{ nowMs: -1 }, 'bad_now'],
      [{ nowMs: 0.5 }, 'bad_now'],
      [{ nowMs: 2 ** 53 }, 'bad_now'],
      // expiresAt = floor(now / 1000) + ttl: 0xffffffff is the last u32.
      [{ nowMs: (0xffffffff - 30) * 1000 }, 'ok'],
      [{ nowMs: (0xffffffff - 29) * 1000 }, 'expires_out_of_range'],
      [{ nowMs: 4_400_000_000_000 }, 'expires_out_of_range'],
    ];
    for (const [o, expected] of cases) assert.equal(code(o), expected, JSON.stringify(o, (_, v) => (typeof v === 'number' && !Number.isFinite(v) ? String(v) : v)));
    assert.equal(issueConnectToken({ ...base, nowMs: (0xffffffff - 30) * 1000 }).expiresAt, 0xffffffff);
  });

  test('every issuer refusal comes before any random draw (review S2, V2)', () => {
    // randomKey and randomNonce draw through node:crypto's randomBytes. Wrapping it on the builtin's
    // exports object and syncing the ESM bindings counts every draw without adding API.
    const calls = mock.method(nodeCrypto, 'randomBytes');
    syncBuiltinESMExports();
    try {
      const base = { serverKey: new Uint8Array(32), protocolId: 1, clientId: 7, address: new Uint8Array([1]), nowMs: 1_700_000_000_000, ttlSeconds: 30 };
      // Positive control: an issued token draws two keys and a nonce through the spy.
      issueConnectToken(base);
      assert.equal(calls.mock.callCount(), 3, 'the spy does not see the issuer draw');
      const refusals: [Record<string, unknown>, string][] = [
        [{ clientId: 2 ** 32 }, 'bad_client_id'],
        [{ protocolId: -1 }, 'bad_protocol_id'],
        [{ nowMs: Number.NaN }, 'bad_now'],
        [{ address: new Uint8Array(0) }, 'bad_address'],
        [{ userData: new Uint8Array(257) }, 'user_data_too_large'],
        [{ ttlSeconds: 0 }, 'bad_lifetime'],
        [{ maxTtlMs: Number.NaN }, 'bad_max_ttl'],
        [{ ttlSeconds: 3600 }, 'lifetime_exceeds_max_ttl'],
        [{ nowMs: 4_400_000_000_000 }, 'expires_out_of_range'],
      ];
      for (const [o, code] of refusals) {
        calls.mock.resetCalls();
        assert.throws(() => issueConnectToken({ ...base, ...o } as never), (e: unknown) => e instanceof TokenIssueError && e.code === code, code);
        assert.equal(calls.mock.callCount(), 0, `${code} drew randomness before refusing`);
      }
    } finally {
      calls.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('sealToken refuses a protocolId or expiresAt outside u32 with TokenIssueError (review S2)', () => {
    const key = new Uint8Array(32);
    const nonce = new Uint8Array(12);
    const plaintext = new Uint8Array(72);
    const code = (protocolId: number, expiresAt: number): string => {
      try {
        sealToken(key, nonce, protocolId, expiresAt, plaintext);
      } catch (e) {
        if (e instanceof TokenIssueError) return e.code;
        throw e;
      }
      return 'ok';
    };
    assert.equal(code(0xffffffff, 0xffffffff), 'ok');
    for (const p of [2 ** 32, -1, 0.5, Number.NaN, 2 ** 32 + 0x4d500001]) assert.equal(code(p, 1), 'bad_protocol_id', `protocolId ${p}`);
    for (const x of [2 ** 32, -1, 0.5, Number.NaN]) assert.equal(code(1, x), 'expires_out_of_range', `expiresAt ${x}`);
  });

  test('the client token follows PROTOCOL: protocolId checked first, n = 1, sealed 88..1024', () => {
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: randomKey(), clientId: 9, address: PUBLIC, nowMs: 0, ttlSeconds: 30 });
    const bytes = serializeConnectToken(t);
    assert.deepEqual(deserializeConnectToken(bytes, PROTOCOL_ID), t);
    assert.throws(() => deserializeConnectToken(bytes, PROTOCOL_ID + 1), ProtocolError, 'another protocolId');
    const build = (o: { sealed?: Uint8Array; addresses?: readonly Uint8Array[] }): Uint8Array => {
      const w = new ByteWriter(1200).u32(PROTOCOL_ID).u32(t.clientId).u32(t.expiresAt).bytes(t.nonce).varBytes(o.sealed ?? t.sealed);
      const addresses = o.addresses ?? [PUBLIC];
      w.varU(addresses.length);
      for (const a of addresses) w.varBytes(a);
      return w.bytes(t.clientToServerKey).bytes(t.serverToClientKey).finish();
    };
    assert.deepEqual(deserializeConnectToken(build({}), PROTOCOL_ID), t);
    for (const [name, o] of [
      ['sealed 87', { sealed: new Uint8Array(87) }],
      ['sealed 1025', { sealed: new Uint8Array(1025) }],
      ['n = 0', { addresses: [] }],
      ['n = 2', { addresses: [PUBLIC, PUBLIC] }],
      ['empty address', { addresses: [new Uint8Array(0)] }],
      ['257-byte address', { addresses: [new Uint8Array(257)] }],
    ] as const) {
      assert.throws(() => deserializeConnectToken(build(o), PROTOCOL_ID), ProtocolError, name);
    }
  });

  test('the client sends to the socket address it is given; the token address is opaque to it', () => {
    const net = new SimNetwork(4);
    const key = randomKey();
    const configured = enc('game-7.region-x'); // not a socket address
    const { s } = server(net, key, configured);
    const t: ConnectToken = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: key, clientId: 3, address: configured, nowMs: 0, ttlSeconds: 30 });
    const client = new NetClient({ socket: net.createSocket('c:1'), token: t, now: () => net.now, serverAddress: SERVER_ADDRESS });
    client.connect();
    for (let i = 0; i < 100 && client.state !== 'connected'; i++) {
      net.advance(5);
      s.update(net.now);
      client.update(net.now);
    }
    assert.equal(client.state, 'connected');
  });
});
