import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  CID_BYTES,
  HS_UDP,
  HS_WT,
  MAX_DATAGRAM_V2,
  PacketTypeV2,
  TEST_PROTOCOL_ID_V2,
  WireErrorV2,
  decodeAddr,
  decodeChallenge,
  decodeChallengeResponse,
  decodeRefuse,
  encodeAddr,
  encodeChallengeHead,
  encodeChallengeResponseHead,
  encodeClosePlaintext,
  frameTransportShort,
  hsBytes,
  longHeaderProtocolId,
  parseSocketAddress,
  plaintextCeiling,
  sameAddr,
  type Addr,
} from '../../src/net/wire-v2.ts';
import { BLOB_SEAL_LIMIT, BlobKeys, KeyError, openBlob } from '../../src/security/keys-v2.ts';
import { rig } from './rig.ts';
import { ClientTokenError, decodeClientToken, encodeClientToken, issueEntryWith, type IssueV2Options } from '../../src/security/token-v2.ts';

/** H.1–H.3 and P.12 at their exact limits, for the sites the mutant sweep found unpinned. */


const zero = (n: number): Uint8Array => new Uint8Array(n);
const code = (f: () => unknown): string => {
  try {
    f();
    return 'accepted';
  } catch (e) {
    if (e instanceof WireErrorV2 || e instanceof ClientTokenError || e instanceof KeyError) return e.code;
    throw e;
  }
};

describe('H.1 and H.2: the sizes and the addresses', () => {
  test('HS is per profile', () => {
    assert.equal(hsBytes(0), HS_UDP);
    assert.equal(hsBytes(1), HS_WT);
    assert.notEqual(HS_UDP, HS_WT);
  });

  test('a port runs from 1 to 65535', () => {
    assert.equal(parseSocketAddress('1.2.3.4:65535').port, 65535);
    assert.equal(code(() => parseSocketAddress('1.2.3.4:65536')), 'bad_address');
    assert.equal(code(() => parseSocketAddress('1.2.3.4:0')), 'bad_address');
    assert.equal(parseSocketAddress('1.2.3.4:1').port, 1);
  });

  test('an address decodes exactly, and refuses a trailing byte', () => {
    const a = parseSocketAddress('1.2.3.4:5');
    const bytes = encodeAddr(a);
    assert.ok(sameAddr(decodeAddr(bytes), a));
    assert.equal(code(() => decodeAddr(new Uint8Array([...bytes, 0]))), 'trailing');
  });

  test('two addresses are the same by family, port, bytes and, in family 7, scope', () => {
    const local = (scopeId: number, port = 5): Addr => ({ family: 7, bytes: new Uint8Array(16).fill(1), scopeId, port });
    assert.equal(sameAddr(local(1), local(1)), true);
    assert.equal(sameAddr(local(1), local(2)), false);
    assert.equal(sameAddr(local(1, 5), local(1, 6)), false);
    const four = parseSocketAddress('1.2.3.4:5');
    assert.equal(sameAddr(four, parseSocketAddress('1.2.3.4:6')), false, 'the port alone differs');
    assert.equal(sameAddr(four, parseSocketAddress('1.2.3.5:5')), false, 'the bytes alone differ');
    const six: Addr = { family: 6, bytes: new Uint8Array(4).fill(1), port: 5 };
    const fourSame: Addr = { family: 4, bytes: new Uint8Array(4).fill(1), port: 5 };
    assert.equal(sameAddr(six, fourSame), false, 'the family alone differs');
    assert.equal(sameAddr(six, { ...six }), true);
  });

  test('a dotted quad’s octet runs to 255', () => {
    assert.deepEqual([...parseSocketAddress('255.0.0.1:5').bytes], [255, 0, 0, 1]);
    assert.equal(code(() => parseSocketAddress('256.0.0.1:5')), 'bad_address');
  });

  test('IPv6 text: a bad group on either side of :: is refused; :: stands for at least one group', () => {
    assert.equal(code(() => parseSocketAddress('[zz::1]:5')), 'bad_address');
    assert.equal(code(() => parseSocketAddress('[1::zz]:5')), 'bad_address');
    assert.equal(parseSocketAddress('[2001:2:3:4:5:6:7::]:5').family, 6);
    assert.equal(code(() => parseSocketAddress('[2001:2:3:4:5:6:7:8::]:5')), 'bad_address');
  });

  test('a scope runs to 2^32 − 1', () => {
    const a = parseSocketAddress('[fe80::1%4294967295]:5');
    assert.equal(a.family === 7 ? a.scopeId : null, 4294967295);
    assert.equal(code(() => parseSocketAddress('[fe80::1%4294967296]:5')), 'bad_address');
  });
});

describe('H.3: the long packets at their limits', () => {
  test('five bytes are enough for a long header’s protocolId', () => {
    const d = new Uint8Array([1, 0x78, 0x56, 0x34, 0x12]);
    assert.equal(longHeaderProtocolId(d), 0x12345678);
    assert.equal(code(() => longHeaderProtocolId(d.subarray(0, 4))), 'truncated');
  });

  const response = (blob: number[]): Uint8Array => new Uint8Array([...encodeChallengeResponseHead({ protocolId: 2, cid: zero(CID_BYTES), blob: new Uint8Array(blob), counter: 0 }), ...zero(16)]);

  test('a blob of one byte passes the decoder; of none it is blob_size', () => {
    assert.equal(decodeChallengeResponse(response([9])).blob.length, 1);
    const none = response([9]);
    const lengthAt = 1 + 4 + CID_BYTES;
    assert.equal(none[lengthAt], 1);
    none[lengthAt] = 0;
    assert.equal(code(() => decodeChallengeResponse(none)), 'blob_size');
  });

  test('a ChallengeResponse head’s counter is a safe non-negative integer', () => {
    const head = (counter: number): string => code(() => encodeChallengeResponseHead({ protocolId: 2, cid: zero(CID_BYTES), blob: new Uint8Array(1), counter }));
    assert.equal(head(0), 'accepted');
    assert.equal(head(2 ** 53 - 1), 'accepted');
    assert.equal(head(-1), 'counter');
    assert.equal(head(1.5), 'counter');
    assert.equal(head(2 ** 53), 'counter');
  });

  test('a Challenge whose ciphertext is exactly a tag decodes; one byte less is truncated', () => {
    const head = encodeChallengeHead({ protocolId: 2, cid: zero(8), clientRandom: zero(32), cookieTag: 0, cookie: zero(16), serverRandom: zero(32), serverShare: zero(32), blob: new Uint8Array(1) });
    const exact = decodeChallenge(new Uint8Array([...head, ...zero(16)]));
    assert.equal(exact.sealed.length, 16);
    assert.equal(code(() => decodeChallenge(new Uint8Array([...head, ...zero(15)]))), 'truncated');
  });

  test('a datagram of exactly the maximum is judged on its contents, one more on its size', () => {
    for (const [type, decode] of [[PacketTypeV2.ChallengeResponse, decodeChallengeResponse], [PacketTypeV2.Refuse, decodeRefuse]] as const) {
      const at = new Uint8Array(MAX_DATAGRAM_V2);
      at[0] = type;
      assert.notEqual(code(() => decode(at)), 'size');
      const over = new Uint8Array(MAX_DATAGRAM_V2 + 1);
      over[0] = type;
      assert.equal(code(() => decode(over)), 'size');
    }
  });
});

describe('P.3 and P.11: frames and closes', () => {
  test('a transport-secured frame runs to its plaintext ceiling', () => {
    assert.equal(frameTransportShort('data', zero(8), 1, zero(plaintextCeiling(1))).length, 11 + plaintextCeiling(1));
    assert.equal(code(() => frameTransportShort('data', zero(8), 1, zero(plaintextCeiling(1) + 1))), 'plaintext_size');
  });

  test('cause 0 is a cause; only generic is receive-only', () => {
    assert.deepEqual([...encodeClosePlaintext({ reason: 'protocol_violation', cause: 'body_size' })].slice(-1), [0]);
    assert.equal(code(() => encodeClosePlaintext({ reason: 'protocol_violation', cause: 'generic' })), 'bad_field');
  });
});

describe('H.3 the blob, and its key', () => {
  const key = new Uint8Array(32).fill(7);
  test('a blob too short or too long to be one is null, never a thrown read', () => {
    assert.equal(openBlob(key, TEST_PROTOCOL_ID_V2, zero(8)), null);
    assert.equal(openBlob(key, TEST_PROTOCOL_ID_V2, zero(24)), null);
    assert.equal(openBlob(key, TEST_PROTOCOL_ID_V2, zero(25)), null);
    assert.equal(openBlob(key, TEST_PROTOCOL_ID_V2, zero(2000)), null);
  });

  test('2^32 − 1 is the last blob counter under a key', () => {
    const keys = new BlobKeys({ tag: 1, key, startedAtMs: 0, counter: BLOB_SEAL_LIMIT - 1n });
    assert.equal(keys.nextCounter(), BLOB_SEAL_LIMIT - 1n);
    assert.equal(code(() => keys.nextCounter()), 'blob_counter_exhausted');
  });
});

describe('P.12 the client token and the issuer', () => {
  const issue = (over: Partial<IssueV2Options> = {}) =>
    issueEntryWith(
      { protocolId: TEST_PROTOCOL_ID_V2, epoch: { keyId: 1, key: new Uint8Array(32).fill(1), seals: 0 }, suite: 2, addrSet: [parseSocketAddress('1.2.3.4:5')], allocationId: new Uint8Array(16), playerId: new Uint8Array(32), simId: new Uint8Array(32), nowMs: 1000, ttlSeconds: 60, maxTtlMs: 3_600_000, ...over },
      () => ({ nonce: zero(12), kTok: new Uint8Array(32).fill(9) }),
    );

  test('four entries are the most; the count is judged before the entries', () => {
    const entry = (i: number) => ({ ...issue({ addrSet: [parseSocketAddress(`1.2.3.${i}:5`)] }).entry, kTok: new Uint8Array(32).fill(i) });
    const four = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 61, entries: [entry(1), entry(2), entry(3), entry(4)] });
    assert.equal(decodeClientToken(four, TEST_PROTOCOL_ID_V2).entries.length, 4);
    const five = four.slice();
    five[8] = 5;
    assert.equal(code(() => decodeClientToken(five, TEST_PROTOCOL_ID_V2)), 'entry_count');
  });

  test('a cut address set is truncated; a bad one is address', () => {
    const whole = encodeClientToken({ protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 61, entries: [issue().entry] });
    assert.equal(code(() => decodeClientToken(whole.subarray(0, 11), TEST_PROTOCOL_ID_V2)), 'truncated');
    const bad = whole.slice();
    bad[10] = 9; // the set's first family
    assert.equal(code(() => decodeClientToken(bad, TEST_PROTOCOL_ID_V2)), 'address');
  });

  const refused = (over: Partial<IssueV2Options>): string => {
    try {
      issue(over);
      return 'accepted';
    } catch (e) {
      return (e as { code: string }).code;
    }
  };

  test('now 0 is a time', () => {
    assert.equal(refused({ nowMs: 0 }), 'accepted');
    assert.equal(refused({ nowMs: -1 }), 'bad_now');
  });

  test('expiresAt runs to 2^32 − 1', () => {
    assert.equal(refused({ nowMs: (0xffffffff - 60) * 1000 }), 'accepted');
    assert.equal(refused({ nowMs: (0xffffffff - 59) * 1000 }), 'expires_out_of_range');
  });

  test('a lifetime of exactly maxTtl is accepted', () => {
    assert.equal(refused({ maxTtlMs: 59_000 }), 'lifetime_exceeds_max_ttl');
    assert.equal(refused({ maxTtlMs: 60_000 }), 'accepted');
  });
});

describe('W12-V16: H.2, a scope only for link-local', () => {
  test('the shared case: [2001:db8::1%5]:9 is [2001:db8::1]:9, as Rust’s from_socket reads it', () => {
    const plain = parseSocketAddress('[2001:db8::1]:9');
    assert.ok(sameAddr(parseSocketAddress('[2001:db8::1%5]:9'), plain));
    assert.equal(parseSocketAddress('[2001:db8::1%5]:9').family, 6);
  });

  test('a named scope on a global or mapped address is dropped the same way', () => {
    assert.ok(sameAddr(parseSocketAddress('[2001:db8::1%en0]:9'), parseSocketAddress('[2001:db8::1]:9')));
    const mapped = parseSocketAddress('[::ffff:1.2.3.4%3]:9');
    assert.equal(mapped.family, 4);
  });

  test('a link-local scope is kept; a named one is a typed refusal, until a driver maps it', () => {
    const a = parseSocketAddress('[fe80::1%5]:9');
    assert.equal(a.family === 7 ? a.scopeId : null, 5);
    const bad = (e: unknown): boolean => e instanceof WireErrorV2 && e.code === 'bad_address';
    assert.throws(() => parseSocketAddress('[fe80::1%eth0]:9'), bad);
    assert.throws(() => parseSocketAddress('[fe80::1%]:9'), bad);
    assert.throws(() => parseSocketAddress('[2001:db8::1%]:9'), bad);
  });

  test('at the server a named link-local source is counted, and goes no further', () => {
    const r = rig();
    assert.equal(r.server.handleDatagram('[fe80::1%eth0]:9', new Uint8Array(40), 0, 0), 'ignore');
    assert.equal(r.server.counters.source_invalid, 1);
  });
});

describe('W12-R2-5: IPv6 text', () => {
  test('`::` stands for exactly the groups left, wherever it falls', () => {
    const bytes = (text: string): number[] => [...parseSocketAddress(`[${text}]:5`).bytes];
    const full = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    assert.deepEqual(bytes('2001:db8:1::2'), full);
    assert.deepEqual(bytes('2001:db8:1:0:0:0:0:2'), full);
    assert.equal(code(() => parseSocketAddress('[1:2:3:4::5:6:7:8]:5')), 'bad_address', 'eight groups, and a ::');
    assert.equal(parseSocketAddress('[1:2:3:4::5:6:7]:5').family, 6);
  });
});
