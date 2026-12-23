import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { HS_UDP, TEST_PROTOCOL_ID_V2, WireErrorV2, encodeConnectRequestV2, parseSocketAddress } from '../../src/net/wire-v2.ts';
import { open, nonceFromCounter } from '../../src/security/crypto.ts';
import { BlobKeys, CookieKeys, decodeBlobPlaintext, encodeBlobPlaintext } from '../../src/security/keys-v2.ts';
import { WIPE_SITES, observeWipes, referencePolicyV2, withTestHooks, type WipeSite } from '../../src/security/test-seam.ts';
import { TokenV2Error, decodeClientToken, decodeTokenV2Plaintext, encodeClientToken, encodeTokenV2Plaintext, issueTokenV2, type ClientTokenEntry, type ClientTokenV2 } from '../../src/security/token-v2.ts';
import { fixture } from './client-fixture.ts';
import { CLIENT, SERVER, UNIX0, connectedPair, rig } from './rig.ts';

/**
 * H.6's erasure, seen happening (W12-V1, W12-V11): every wipe site runs on its real path, and the
 * observer shows the buffer held something and holds zeros now. tools/ci/v2-mutants-curated.json
 * deletes each site in turn, and these tests must notice.
 */

interface Seen {
  buffer: Uint8Array;
  held: boolean;
}

const covered = new Set<WipeSite>();

function watching<T>(f: () => T): { result: T; seen: Map<WipeSite, Seen[]> } {
  const seen = new Map<WipeSite, Seen[]>();
  const stop = observeWipes((site, buffer, held) => {
    const list = seen.get(site) ?? [];
    list.push({ buffer, held });
    seen.set(site, list);
  });
  try {
    return { result: f(), seen };
  } finally {
    stop();
  }
}

/** The site ran, at least `count` buffers of `length` held something, and each is all zero. */
function zeroed(seen: Map<WipeSite, Seen[]>, site: WipeSite, length: number, count = 1): void {
  const list = (seen.get(site) ?? []).filter((s) => s.held);
  assert.ok(list.length >= count, `${site}: ${list.length} live buffers wiped, wanted ${count}`);
  for (const { buffer } of list) assert.ok(buffer.every((v) => v === 0), `${site}: not zero`);
  assert.ok(list.some((s) => s.buffer.length === length), `${site}: no buffer of ${length} bytes, saw ${list.map((s) => s.buffer.length).join(',')}`);
  covered.add(site);
}

const request = (t: ClientTokenV2, share: Uint8Array): Uint8Array => {
  const e = t.entries[0]!;
  return encodeConnectRequestV2({ protocolId: t.protocolId, keyId: e.keyId, expiresAt: t.expiresAt, nonce: e.nonce, clientRandom: new Uint8Array(32).fill(9), clientShare: share, cookieTag: 0, cookie: new Uint8Array(16), sealedToken: e.sealedToken }, HS_UDP);
};

describe('H.6: a suite 1 handshake, at both ends', () => {
  const { seen } = watching(() => {
    const r = rig();
    const c = r.client({}, 1);
    c.connect();
    r.run(60, c);
    assert.equal(c.state, 'connected');
  });

  test('the server’s key draw, once it has given the stores their copies (W12-V11)', () => zeroed(seen, 'server.initKeys', 64));
  test('the server’s opened token and its K_tok', () => {
    zeroed(seen, 'server.tokenPlain', 496);
    zeroed(seen, 'server.kTok', 32);
  });
  test('the server’s 70-byte draw, secret, and DH output', () => {
    zeroed(seen, 'server.draw', 70);
    zeroed(seen, 'server.secret', 32);
    zeroed(seen, 'server.dh', 32);
  });
  test('the server’s attempt key and both attempt secrets', () => zeroed(seen, 'server.attemptKeys', 32, 3));
  test('the blob’s plaintext as sealed and as opened, its secrets, and the response key', () => {
    zeroed(seen, 'keys.blobPlain', 158);
    zeroed(seen, 'server.blobPlain', 158);
    zeroed(seen, 'server.blobSecrets', 32, 2);
    zeroed(seen, 'server.c2sKey', 32);
  });
  test('the client’s 64-byte draw, DH output, response key and secrets', () => {
    zeroed(seen, 'client.draw', 64);
    zeroed(seen, 'client.dh', 32);
    zeroed(seen, 'client.s2cKey', 32);
    zeroed(seen, 'client.secrets', 32, 2);
  });
  test('the client’s ephemeral and K_tok once a Challenge authenticates', () => {
    zeroed(seen, 'client.ephemeral', 32);
    zeroed(seen, 'client.kTok', 32);
  });
  test('the key schedule: HKDF’s outputs, ikm and prk', () => {
    zeroed(seen, 'keys.digest', 32);
    zeroed(seen, 'keys.ikmPrk', 64);
    zeroed(seen, 'keys.ikmPrk', 32);
  });
  test('X25519: the PKCS8 forms of a secret, both copies (W12-V11)', () => {
    zeroed(seen, 'keys.pkcs8Raw', 48);
    zeroed(seen, 'keys.der', 48);
  });
  test('the AEAD’s own copy of what it opened (W12-V11)', () => zeroed(seen, 'crypto.openBody', 496));
  test('the issuer’s token plaintext', () => zeroed(seen, 'token.issuerPlain', 496));
});

describe('H.6 and H.7: the other paths', () => {
  test('a low-order share: the server’s secret goes on the drop', () => {
    const { seen } = watching(() => {
      const r = rig();
      const share = new Uint8Array(32);
      share[0] = 1;
      r.server.handleDatagram(CLIENT, request(r.token(1), share), r.net.now, UNIX0);
      assert.equal(r.server.counters.share, 1);
    });
    zeroed(seen, 'server.secretOnBadShare', 32);
    assert.equal(seen.has('server.secret'), false);
  });

  test('a Refuse: its key at both ends', () => {
    const { seen } = watching(() => {
      const r = rig();
      r.admission.request = { admit: false, reason: 'session_full' };
      const c = r.client();
      c.connect();
      r.run(60, c);
      assert.equal(c.state, 'disconnected');
    });
    zeroed(seen, 'server.refuseKey', 32);
    zeroed(seen, 'client.refuseKey', 32);
  });

  test('a forged Challenge: the attempt’s secrets go, and only those', () => {
    const f = fixture();
    const { seen } = watching(() => assert.equal(f.c.handleDatagram(SERVER, f.challenge({ forge: true }), 0), 'ignore'));
    zeroed(seen, 'client.secretsOnForged', 32, 2);
    zeroed(seen, 'client.s2cKey', 32);
    assert.equal(seen.has('client.ephemeral'), false);
    assert.equal(seen.has('client.kTok'), false);
  });

  test('a malformed authenticated Challenge: the secrets go, and the attempt ends', () => {
    const f = fixture();
    const size = HS_UDP - (1 + 4 + 8 + 32 + 1 + 16 + 32 + 32 + 1 + 20) - 16;
    const plaintext = new Uint8Array(size);
    plaintext[size - 1] = 1;
    const { seen } = watching(() => assert.equal(f.c.handleDatagram(SERVER, f.challenge({ plaintext }), 0), 'fatal'));
    zeroed(seen, 'client.secretsOnMalformed', 32, 2);
    zeroed(seen, 'client.finishKTok', 32);
  });

  test('an attempt that times out: its ephemeral and K_tok', () => {
    const r = rig();
    const c = r.client({ handshakeTimeoutMs: 1000 }, 1);
    c.connect(0);
    const { seen } = watching(() => {
      c.update(2000);
      assert.equal(c.state, 'disconnected');
    });
    zeroed(seen, 'client.finishEphemeral', 32);
    zeroed(seen, 'client.finishKTok', 32);
  });

  test('the Refuse path’s PRK', () => {
    const { seen } = watching(() => {
      const r = rig();
      r.admission.request = { admit: false, reason: 'session_full' };
      const c = r.client();
      c.connect();
      r.run(60, c);
    });
    zeroed(seen, 'keys.prk0', 32);
  });

  test('the production issuer’s K_tok draw (W12-V11)', () => {
    const { seen } = watching(() => issueTokenV2({ protocolId: TEST_PROTOCOL_ID_V2, epoch: { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 }, suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), nowMs: 1000, ttlSeconds: 60, maxTtlMs: 3_600_000 }));
    zeroed(seen, 'token.issueDraw', 32);
    zeroed(seen, 'token.issuerPlain', 496);
  });

  test('a forgery: the AEAD’s copy of what it decrypted goes too, and the buffer it returned does not exist', () => {
    const { seen, result } = watching(() => open(new Uint8Array(32).fill(1), nonceFromCounter(0), new Uint8Array(0), new Uint8Array(40).fill(7)));
    assert.equal(result, null);
    zeroed(seen, 'crypto.openBody', 24);
  });
});

describe('H.8: a connection’s keys', () => {
  /** A client that moves phase on every packet it may, and a server that follows. */
  const moving = () => {
    const r = rig();
    const p = connectedPair(r, withTestHooks({}, { keyUpdateAfterPackets: 1 }));
    return { r, c: p.c };
  };

  test('a phase change: the retired send secret and key, and the retired receive secret', () => {
    const { r, c } = moving();
    const { seen } = watching(() => r.run(400, c));
    assert.ok(c.canonicalState().sendPhase >= 2);
    zeroed(seen, 'conn.retiredSend', 32, 2);
    zeroed(seen, 'conn.retiredReceive', 32);
  });

  test('a second phase change: the older previous key, at once', () => {
    const { r, c } = moving();
    const { seen } = watching(() => r.run(400, c));
    assert.ok(r.server.canonicalState().connections[0]!.receivePhase >= 2);
    zeroed(seen, 'conn.olderPrevious', 32);
  });

  test('the previous key, at exactly the end of its grace', () => {
    const { r, c } = moving();
    r.run(100, c);
    const server = r.server.canonicalState().connections[0]!;
    assert.ok(server.receivePhase >= 1);
    const { seen } = watching(() => r.server.update(r.net.now + 3000));
    zeroed(seen, 'conn.expiredPrevious', 32);
    assert.equal(r.server.connections.length, 1);
  });

  test('a close at the server: every key it holds, the previous one too', () => {
    const { r, c } = moving();
    r.run(100, c);
    const { seen } = watching(() => r.server.disconnect(r.server.connections[0]!, { reason: 'closed' }));
    zeroed(seen, 'conn.close', 32, 5);
    zeroed(seen, 'conn.closePrevious', 32);
  });

  test('a close at the client: every key it holds', () => {
    const r = rig();
    const { c } = connectedPair(r);
    const { seen } = watching(() => c.disconnect());
    zeroed(seen, 'conn.close', 32, 5);
    assert.equal(seen.has('conn.closePrevious'), false, 'no phase moved, so no previous key');
  });
});

describe('R2-16: a decoder that refuses', () => {
  test('a blob plaintext that fails late: the secrets it had sliced', () => {
    const plain = encodeBlobPlaintext({ cid: new Uint8Array(8), c2sSecret: new Uint8Array(32).fill(4), s2cSecret: new Uint8Array(32).fill(5), keyId: 1, nonce: new Uint8Array(12), issuedAt: 0n, source: parseSocketAddress('1.2.3.4:5'), allocationId: new Uint8Array(16), playerId: new Uint8Array(32), expiresAt: 1, userData: new Uint8Array(0) });
    const trailing = new Uint8Array([...plain, 0]);
    const { seen } = watching(() => assert.throws(() => decodeBlobPlaintext(trailing), (e: unknown) => e instanceof WireErrorV2 && e.code === 'blob_malformed'));
    zeroed(seen, 'keys.blobDecodeSecrets', 32, 2);
  });

  test('a token plaintext that fails late: the K_tok it had sliced', () => {
    const plain = encodeTokenV2Plaintext({ suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], kTok: new Uint8Array(32).fill(9), allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), userData: new Uint8Array(0) });
    plain[plain.length - 1] = 1;
    const { seen } = watching(() => assert.throws(() => decodeTokenV2Plaintext(plain), (e: unknown) => e instanceof TokenV2Error && e.code === 'token_malformed'));
    zeroed(seen, 'token.decodeKTok', 32);
  });
});

describe('R3-13: a client token that refuses', () => {
  const entry = (i: number): ClientTokenEntry => ({ addrSet: [parseSocketAddress(`1.2.3.${i}:5`)], suite: 2, keyId: 1, nonce: new Uint8Array(12), sealedToken: new Uint8Array(512), kTok: new Uint8Array(32).fill(i) });

  test('bytes after its last entry: every K_tok it read', () => {
    const good = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 9, entries: [entry(1), entry(2)] });
    const { seen } = watching(() => assert.throws(() => decodeClientToken(new Uint8Array([...good, 0]), TEST_PROTOCOL_ID_V2)));
    zeroed(seen, 'token.clientTokenKeys', 32, 2);
  });

  test('a key repeated: the one it was reading too', () => {
    const repeated = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 9, entries: [entry(1), { ...entry(2), kTok: entry(1).kTok }] });
    const { seen } = watching(() => assert.throws(() => decodeClientToken(repeated, TEST_PROTOCOL_ID_V2)));
    zeroed(seen, 'token.clientTokenKeys', 32, 2);
  });
});

describe('R2-9: an ended epoch key', () => {
  test('is the server’s own copy, zeroed at erasure; the caller’s stays the caller’s', () => {
    const key = new Uint8Array(32).fill(1);
    const r = rig({ maxTtlMs: 0, epochKeys: [{ keyId: 7, key, endMs: UNIX0 + 10 }] });
    const held = (r.server as unknown as { epochKeys: Map<number, { key: Uint8Array }> }).epochKeys.get(7)!.key;
    assert.notEqual(held, key);
    const { seen } = watching(() => {
      r.server.handleDatagram(CLIENT, new Uint8Array([0xff]), r.net.now, UNIX0 + 60_010);
      r.server.update(r.net.now);
    });
    zeroed(seen, 'server.epochKey', 32);
    assert.ok(held.every((v) => v === 0));
    assert.ok(key.every((v) => v === 1));
  });
});

describe('C4v2: the periods', () => {
  test('a rotation wipes the period that falls out of the two', () => {
    const cookie = new CookieKeys({ tag: 1, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    const blob = new BlobKeys({ tag: 1, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    const { seen } = watching(() => {
      cookie.rotate(new Uint8Array(32).fill(2), 1);
      blob.rotate(new Uint8Array(32).fill(2), 1);
      cookie.rotate(new Uint8Array(32).fill(3), 2);
      blob.rotate(new Uint8Array(32).fill(3), 2);
    });
    zeroed(seen, 'keys.cookiePrev', 32);
    zeroed(seen, 'keys.blobPrev', 32);
  });

  test('at the server, on the policy’s period', () => {
    const r = rig({ policy: referencePolicyV2({ scheduler: 'default', cookiePeriodMs: 1000, blobPeriodMs: 1000 }) });
    const { seen } = watching(() => {
      r.server.update(1000);
      r.server.update(2000);
    });
    zeroed(seen, 'keys.cookiePrev', 32);
    zeroed(seen, 'keys.blobPrev', 32);
  });
});

describe('the observer', () => {
  test('production code reaches it only through test-seam.ts', () => {
    const src = new URL('../../src/', import.meta.url);
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (name.endsWith('.ts')) files.push(path);
      }
    };
    walk(src.pathname.replace(/^\/([A-Za-z]:)/, '$1'));
    assert.ok(files.length > 50, `${files.length} files`);
    const callers = files.filter((f) => readFileSync(f, 'utf8').includes('setWipeObserver')).map((f) => f.replace(/\\/g, '/').replace(/.*\/src\//, ''));
    assert.deepEqual(callers.sort(), ['security/test-seam.ts', 'security/wipe.ts']);
    const direct = files.filter((f) => /\.fill\(0\)/.test(readFileSync(f, 'utf8'))).map((f) => f.replace(/\\/g, '/').replace(/.*\/src\//, ''));
    for (const f of direct) assert.ok(!/(server|client|conn)-v2\.ts$|keys-v2\.ts$|token-v2\.ts$|crypto\.ts$/.test(f), `${f} zeroes a buffer without wipe()`);
  });

  after(() => {
    assert.deepEqual(WIPE_SITES.filter((s) => !covered.has(s)), [], 'every site is asserted by a test here');
  });
});
