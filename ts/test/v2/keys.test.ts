import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { fromHex, hex, onlyTypedErrorEscapes } from './prop.ts';
import {
  BlobKeys,
  CookieKeys,
  KeyError,
  blobNonce,
  cookieMac,
  decodeBlobPlaintext,
  deriveAttemptSecrets,
  deriveRefuseKey,
  encodeBlobPlaintext,
  hkdfExpand32,
  hkdfExtract,
  lbl,
  nextSecret,
  openBlob,
  packetKey,
  sealBlob,
  transcriptHash,
  x25519Public,
  x25519Shared,
  type BlobPlaintext,
} from '../../src/security/keys-v2.ts';
import { ClientTokenError, EPOCH_SEAL_LIMIT, IssueV2Error, MAX_USER_DATA_V2, issueTokenV2, TOKEN_PLAINTEXT_BYTES, TokenV2Error, decodeClientToken, decodeTokenV2Plaintext, encodeClientToken, encodeTokenV2Plaintext, openTokenV2, sealTokenV2, type ClientTokenEntry, type TokenV2Plaintext } from '../../src/security/token-v2.ts';
import { TOKEN_SEALED, WireErrorV2, encodeAddrSet, parseSocketAddress } from '../../src/net/wire-v2.ts';

const zero32 = new Uint8Array(32);
const v4 = parseSocketAddress('10.0.0.1:5000');
const v6 = parseSocketAddress('[2001:db8::1]:5000');

describe('H.4 key schedule', () => {
  test('RFC 5869 test case 1 anchors the HKDF', () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = fromHex('000102030405060708090a0b0c');
    const info = fromHex('f0f1f2f3f4f5f6f7f8f9');
    const prk = hkdfExtract(salt, ikm);
    assert.equal(hex(prk), '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5');
    assert.equal(hex(hkdfExpand32(prk, info)), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf');
  });

  test('a label is u8 length then ASCII', () => {
    assert.deepEqual([...lbl('ab')], [2, 97, 98]);
  });

  test('c2s and s2c are separated, and a change to any input changes both', () => {
    const base = { kTok: new Uint8Array(32).fill(1), dh: zero32, clientRandom: new Uint8Array(32).fill(2), serverRandom: new Uint8Array(32).fill(3), protocolId: 0x4d500002, profile: 0 as const, addrSet: encodeAddrSet([v4]), th: new Uint8Array(32).fill(4), clientShare: zero32, serverShare: zero32 };
    const a = deriveAttemptSecrets(base);
    assert.notEqual(hex(a.c2s), hex(a.s2c));
    for (const change of [{ kTok: zero32 }, { clientRandom: zero32 }, { serverRandom: zero32 }, { protocolId: 1 }, { profile: 1 as const }, { addrSet: encodeAddrSet([v6]) }, { th: zero32 }, { clientShare: new Uint8Array(32).fill(9) }, { serverShare: new Uint8Array(32).fill(9) }, { dh: new Uint8Array(32).fill(9) }]) {
      const b = deriveAttemptSecrets({ ...base, ...change });
      assert.notEqual(hex(b.c2s), hex(a.c2s));
      assert.notEqual(hex(b.s2c), hex(a.s2c));
    }
  });

  test('th covers the label and all HS bytes; key_n and secret_{n+1} are domain-separated', () => {
    const d = new Uint8Array(1200);
    const t = transcriptHash(d);
    d[1199] = 1;
    assert.notEqual(hex(transcriptHash(d)), hex(t));
    const s0 = new Uint8Array(32).fill(5);
    assert.notEqual(hex(packetKey(s0)), hex(nextSecret(s0)));
    assert.notEqual(hex(packetKey(s0)), hex(packetKey(nextSecret(s0))));
  });

  test('the Refuse key takes K_tok, not the DH, and names the address set', () => {
    const o = { kTok: new Uint8Array(32).fill(1), clientRandom: new Uint8Array(32).fill(2), serverRandom: new Uint8Array(32).fill(3), protocolId: 2, profile: 0 as const, addrSet: encodeAddrSet([v4]), th: new Uint8Array(32).fill(4) };
    assert.notEqual(hex(deriveRefuseKey(o)), hex(deriveRefuseKey({ ...o, addrSet: encodeAddrSet([v6]) })));
    assert.notEqual(hex(deriveRefuseKey(o)), hex(deriveRefuseKey({ ...o, kTok: zero32 })));
  });
});

describe('X25519 (suite 1)', () => {
  test('RFC 7748 §6.1', () => {
    const aSecret = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bSecret = fromHex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    assert.equal(hex(x25519Public(aSecret)), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
    const bPublic = x25519Public(bSecret);
    assert.equal(hex(bPublic), 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    assert.equal(hex(x25519Shared(aSecret, bPublic)!), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
  });

  test('each low-order point, and a non-canonical encoding of one, gives null; p + 9 is the base point', () => {
    const secret = new Uint8Array(32).fill(0x42);
    const low = ['0000000000000000000000000000000000000000000000000000000000000000', '0100000000000000000000000000000000000000000000000000000000000000', 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800', '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'];
    for (const u of low) assert.equal(x25519Shared(secret, fromHex(u)), null, u);
    const base = new Uint8Array(32);
    base[0] = 9;
    const pPlus9 = fromHex('f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f');
    assert.equal(hex(x25519Shared(secret, pPlus9)!), hex(x25519Shared(secret, base)!));
  });

  test('a share or secret of the wrong length is typed', () => {
    assert.throws(() => x25519Shared(new Uint8Array(31), zero32), (e: unknown) => e instanceof KeyError && e.code === 'bad_length');
  });
});

describe('H.3 cookie and blob', () => {
  test('the cookie is 16 bytes, keyed by tag, source, and protocol', () => {
    const key = new Uint8Array(32).fill(8);
    const c = cookieMac(key, 0x4d500002, 1, v4);
    assert.equal(c.length, 16);
    assert.notEqual(hex(c), hex(cookieMac(key, 0x4d500002, 2, v4)));
    assert.notEqual(hex(c), hex(cookieMac(key, 0x4d500003, 1, v4)));
    assert.notEqual(hex(c), hex(cookieMac(key, 0x4d500002, 1, parseSocketAddress('10.0.0.1:5001'))));
    assert.notEqual(hex(c), hex(cookieMac(new Uint8Array(32).fill(9), 0x4d500002, 1, v4)));
  });

  const plain: BlobPlaintext = { cid: new Uint8Array(8).fill(1), c2sSecret: new Uint8Array(32).fill(2), s2cSecret: new Uint8Array(32).fill(3), keyId: 7, nonce: new Uint8Array(12).fill(4), issuedAt: 123456789n, source: parseSocketAddress('[fe80::1%3]:5000'), allocationId: new Uint8Array(16).fill(5), playerId: new Uint8Array(32).fill(6), expiresAt: 99, userData: new Uint8Array(256).fill(7) };

  test('MAX_BLOB is exactly the largest blob the layout can produce', () => {
    const key = new Uint8Array(32).fill(9);
    assert.equal(encodeBlobPlaintext(plain).length, 430);
    const blob = sealBlob(key, 0x4d500002, 3, 11n, plain);
    assert.equal(blob.length, 455);
    assert.equal(blob[0], 3);
    assert.equal(new DataView(blob.buffer, blob.byteOffset).getBigUint64(1, true), 11n);
    assert.deepEqual(decodeBlobPlaintext(encodeBlobPlaintext(plain)), plain);
    assert.equal(hex(blobNonce(1n)), '000000000100000000000000');
  });

  test('a blob opens only under its key, protocol and key tag', () => {
    const key = new Uint8Array(32).fill(9);
    const blob = sealBlob(key, 2, 3, 0n, plain);
    assert.notEqual(openBlob(key, 2, blob), null);
    assert.equal(openBlob(new Uint8Array(32), 2, blob), null);
    assert.equal(openBlob(key, 3, blob), null);
    const retag = blob.slice();
    retag[0] = 4;
    assert.equal(openBlob(key, 2, retag), null);
  });

  test('BlobKeys: two live periods, counters from 0, rotated keys stay live one period', () => {
    const keys = new BlobKeys({ tag: 1, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    assert.equal(keys.current.tag, 1);
    assert.equal(keys.nextCounter(), 0n);
    assert.equal(keys.nextCounter(), 1n);
    keys.rotate(new Uint8Array(32).fill(2), 1000);
    assert.equal(keys.current.tag, 2);
    assert.notEqual(keys.byTag(1), undefined);
    assert.notEqual(keys.byTag(2), undefined);
    assert.equal(keys.nextCounter(), 0n);
    keys.rotate(new Uint8Array(32).fill(3), 2000);
    assert.equal(keys.byTag(1), undefined);
  });

  // A blob tag is a plain u8, as the Rust port's: unlike a cookie tag, 0 names a key, so after 255 comes 0.
  // The rotation's tag is in every Challenge's blob, so the two stacks must agree (review C-contract-1).
  test('BlobKeys: the tag after 255 is 0', () => {
    const keys = new BlobKeys({ tag: 255, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    keys.rotate(new Uint8Array(32).fill(2), 1000);
    assert.equal(keys.current.tag, 0);
    assert.notEqual(keys.byTag(255), undefined);
  });

  test('CookieKeys: each rotation takes the next tag', () => {
    const keys = new CookieKeys({ tag: 1, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    keys.rotate(new Uint8Array(32).fill(2), 60_000);
    assert.equal(keys.current.tag, 2);
    assert.notEqual(keys.byTag(1), undefined);
  });

  test('CookieKeys: two live periods; tag 0 is never a period', () => {
    const keys = new CookieKeys({ tag: 255, key: new Uint8Array(32).fill(1), startedAtMs: 0 });
    keys.rotate(new Uint8Array(32).fill(2), 60_000);
    assert.equal(keys.current.tag, 1);
    assert.notEqual(keys.byTag(255), undefined);
    assert.equal(keys.byTag(0), undefined);
  });

  test('the blob plaintext decoder lets only its typed error escape', () => {
    const r = onlyTypedErrorEscapes(1, 3000, [encodeBlobPlaintext(plain), encodeBlobPlaintext({ ...plain, userData: new Uint8Array(0), source: v4 })], decodeBlobPlaintext, (e) => e instanceof WireErrorV2);
    assert.ok(r.refused > 0 && r.accepted > 0, JSON.stringify(r));
  });
});

describe('P.12 token v2', () => {
  const set = encodeAddrSet([v4, v6]);
  const t: TokenV2Plaintext = { suite: 2, addrSet: [v4, v6], kTok: new Uint8Array(32).fill(1), allocationId: new Uint8Array(16).fill(2), playerId: new Uint8Array(32).fill(3), simId: new Uint8Array(32).fill(4), userData: new Uint8Array(MAX_USER_DATA_V2).fill(5) };

  test('the plaintext is always TOKEN_SEALED − 16 bytes, and 398 at its largest before padding', () => {
    assert.equal(set.length, 27);
    const p = encodeTokenV2Plaintext(t);
    assert.equal(p.length, TOKEN_PLAINTEXT_BYTES);
    assert.equal(TOKEN_PLAINTEXT_BYTES, TOKEN_SEALED - 16);
    assert.deepEqual(p.subarray(398), new Uint8Array(TOKEN_PLAINTEXT_BYTES - 398));
    assert.notEqual(p[397], 0);
    assert.deepEqual(decodeTokenV2Plaintext(p), t);
  });

  test('the decoder does not judge the suite, and refuses the rest with its typed error', () => {
    const p = encodeTokenV2Plaintext(t);
    const odd = p.slice();
    odd[0] = 9;
    assert.equal(decodeTokenV2Plaintext(odd).suite, 9);
    const dirty = p.slice();
    dirty[TOKEN_PLAINTEXT_BYTES - 1] = 1;
    assert.throws(() => decodeTokenV2Plaintext(dirty), TokenV2Error);
    assert.throws(() => decodeTokenV2Plaintext(p.subarray(1)), TokenV2Error);
    assert.throws(() => encodeTokenV2Plaintext({ ...t, userData: new Uint8Array(257) }), TokenV2Error);
    const r = onlyTypedErrorEscapes(2, 3000, [p], decodeTokenV2Plaintext, (e) => e instanceof TokenV2Error);
    assert.ok(r.refused > 0);
  });

  test('seal and open: each AAD field flipped refuses, and the length is the constant', () => {
    const key = new Uint8Array(32).fill(7);
    const nonce = new Uint8Array(12).fill(8);
    const sealed = sealTokenV2(key, nonce, 0x4d500002, 11, 1000, encodeTokenV2Plaintext(t));
    assert.equal(sealed.length, TOKEN_SEALED);
    assert.notEqual(openTokenV2(key, nonce, 0x4d500002, 11, 1000, sealed), null);
    assert.equal(openTokenV2(key, nonce, 0x4d500003, 11, 1000, sealed), null);
    assert.equal(openTokenV2(key, nonce, 0x4d500002, 12, 1000, sealed), null);
    assert.equal(openTokenV2(key, nonce, 0x4d500002, 11, 1001, sealed), null);
    assert.equal(openTokenV2(new Uint8Array(32), nonce, 0x4d500002, 11, 1000, sealed), null);
  });

  test('C4v2 issuance: the lifetime, the epoch limit, and a token that opens to what was issued', () => {
    const epoch = { keyId: 3, key: new Uint8Array(32).fill(1), seals: 0 };
    const o = { protocolId: 0x4d500002, epoch, suite: 2 as const, addrSet: [v4], allocationId: new Uint8Array(16), playerId: new Uint8Array(32).fill(1), simId: new Uint8Array(32).fill(2), nowMs: 1_000_000, ttlSeconds: 10 };
    const t = issueTokenV2(o);
    const e = t.entries[0]!;
    assert.equal(epoch.seals, 1);
    const opened = openTokenV2(epoch.key, e.nonce, o.protocolId, 3, t.expiresAt, e.sealedToken);
    assert.deepEqual(decodeTokenV2Plaintext(opened!).kTok, e.kTok);
    const refused = (over: object, code: string): void => assert.throws(() => issueTokenV2({ ...o, ...over }), (x: unknown) => x instanceof IssueV2Error && x.code === code);
    refused({ ttlSeconds: 31 }, 'lifetime_exceeds_max_ttl');
    refused({ ttlSeconds: 0 }, 'bad_lifetime');
    refused({ nowMs: Number.NaN }, 'bad_now');
    refused({ suite: 3 }, 'bad_suite');
    refused({ epoch: { ...epoch, seals: EPOCH_SEAL_LIMIT } }, 'epoch_exhausted');
    assert.equal(epoch.seals, 1);
  });

  const entry = (over: Partial<ClientTokenEntry> = {}): ClientTokenEntry => ({ addrSet: [v4], suite: 2, keyId: 1, nonce: new Uint8Array(12).fill(1), sealedToken: new Uint8Array(TOKEN_SEALED).fill(2), kTok: new Uint8Array(32).fill(3), ...over });
  const other = parseSocketAddress('10.0.0.2:5000');

  test('the client token: round trip, protocolId first, and each typed refusal', () => {
    const one = encodeClientToken({ protocolId: 2, expiresAt: 5, entries: [entry()] });
    assert.deepEqual(decodeClientToken(one, 2).entries[0], entry());
    const code = (bytes: Uint8Array, id = 2): string => {
      try {
        decodeClientToken(bytes, id);
      } catch (e) {
        assert.ok(e instanceof ClientTokenError);
        return e.code;
      }
      return 'accepted';
    };
    assert.equal(code(one, 3), 'protocol');
    const raw = one.slice();
    raw[8] = 0;
    assert.equal(code(raw), 'entry_count');
    raw[8] = 5;
    assert.equal(code(raw), 'entry_count');
    assert.equal(code(encodeClientToken({ protocolId: 2, expiresAt: 5, entries: [entry({ suite: 3 })] })), 'suite');
    assert.equal(code(encodeClientToken({ protocolId: 2, expiresAt: 5, entries: [entry(), entry({ kTok: new Uint8Array(32).fill(4) })] })), 'address_overlap');
    assert.equal(code(encodeClientToken({ protocolId: 2, expiresAt: 5, entries: [entry(), entry({ addrSet: [other] })] })), 'duplicate_key');
    assert.equal(code(new Uint8Array([...one, 0])), 'trailing');
    assert.equal(code(encodeClientToken({ protocolId: 2, expiresAt: 5, entries: [entry(), entry({ addrSet: [other], kTok: new Uint8Array(32).fill(4) })] })), 'accepted');
    onlyTypedErrorEscapes(3, 3000, [one], (b) => decodeClientToken(b, 2), (e) => e instanceof ClientTokenError);
  });
});
