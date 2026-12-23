import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Gen, hex, onlyTypedErrorEscapes } from './prop.ts';
import { ByteWriter } from '../../src/core/bytes.ts';
import {
  CLOSE_CODES,
  COUNTER_LIMIT_V2,
  CR_MIN,
  HS_UDP,
  HS_WT,
  MAX_BLOB,
  MAX_DATAGRAM_V2,
  PacketTypeV2,
  SHORT_HEADER_BYTES,
  TOKEN_SEALED,
  WireErrorV2,
  bodyCeiling,
  decodeAddrSet,
  decodeChallenge,
  decodeChallengeResponse,
  decodeClosePlaintext,
  decodeConnectRequestV2,
  decodeCookieReply,
  decodeRefuse,
  decodeRefusePlaintext,
  encodeAddr,
  encodeAddrSet,
  encodeChallengeHead,
  encodeChallengeResponseHead,
  encodeClosePlaintext,
  encodeConnectRequestV2,
  encodeCookieReply,
  encodeRefuseHead,
  encodeRefusePlaintext,
  openShort,
  parseSocketAddress,
  plaintextCeiling,
  readShortHeader,
  reconstructCounter,
  sealShort,
  type ConnectRequestV2,
} from '../../src/net/wire-v2.ts';

const isWire = (e: unknown): boolean => e instanceof WireErrorV2;
const zero = (n: number): Uint8Array => new Uint8Array(n);
const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof WireErrorV2, String(e));
    return e.code;
  }
  return 'accepted';
};

describe('H.2 addresses', () => {
  test('canonical parsing: mapped is family 4, link-local is family 7 with its scope', () => {
    assert.equal(parseSocketAddress('1.2.3.4:5').family, 4);
    assert.equal(parseSocketAddress('[::ffff:1.2.3.4]:5').family, 4);
    assert.deepEqual([...parseSocketAddress('[::ffff:1.2.3.4]:5').bytes], [1, 2, 3, 4]);
    assert.equal(parseSocketAddress('[2001:db8::1]:5').family, 6);
    const ll = parseSocketAddress('[fe80::1%7]:5');
    assert.equal(ll.family, 7);
    assert.equal(ll.family === 7 ? ll.scopeId : -1, 7);
    for (const bad of ['', 'host', '1.2.3:5', '1.2.3.4', '1.2.3.4:0', '1.2.3.4:70000', '[::]:5', '0.0.0.0:5', '[::1', '[1:2:3:4:5:6:7:8:9]:5', '[fe80::1%x]:5', '256.1.1.1:5']) assert.equal(code(() => parseSocketAddress(bad)), 'bad_address', bad);
  });

  const a4 = parseSocketAddress('1.2.3.4:5');
  const a6 = parseSocketAddress('[2001:db8::1]:5');

  test('an address set: 1..2 families distinct and ascending, one port, no family 7, no trailing bytes', () => {
    assert.deepEqual(decodeAddrSet(encodeAddrSet([a4, a6])), [a4, a6]);
    assert.deepEqual(decodeAddrSet(encodeAddrSet([a6])), [a6]);
    const raw = (n: number, ...addrs: Uint8Array[]): Uint8Array => {
      const w = new ByteWriter(64).u8(n);
      for (const a of addrs) w.bytes(a);
      return w.finish();
    };
    const e4 = encodeAddr(a4);
    const e6 = encodeAddr(a6);
    const reject = [raw(0), raw(3, e4, e6, e4), raw(2, e6, e4), raw(2, e4, e4), raw(2, e4, encodeAddr(parseSocketAddress('[2001:db8::1]:6'))), raw(1, encodeAddr(parseSocketAddress('[fe80::1%3]:5'))), raw(1, new Uint8Array([5, 1, 2, 3, 4, 0, 5])), raw(1, new Uint8Array([4, 1, 2, 3, 4, 0, 0])), raw(1, new Uint8Array([4, 0, 0, 0, 0, 5, 0])), new Uint8Array([...encodeAddrSet([a4]), 0])];
    for (const r of reject) assert.notEqual(code(() => decodeAddrSet(r)), 'accepted', hex(r));
    onlyTypedErrorEscapes(4, 3000, [encodeAddrSet([a4, a6])], decodeAddrSet, isWire);
  });
});

function request(over: Partial<ConnectRequestV2> = {}): ConnectRequestV2 {
  return { protocolId: 0x4d500002, keyId: 1, expiresAt: 100, nonce: zero(12).fill(1), clientRandom: zero(32).fill(2), clientShare: zero(32), cookieTag: 0, cookie: zero(16), sealedToken: zero(TOKEN_SEALED).fill(3), ...over };
}

describe('H.3 packets', () => {
  test('constants fit together', () => {
    assert.equal(CR_MIN, 618);
    assert.equal(HS_UDP, 1200);
    assert.equal(HS_WT, 1148);
    assert.equal(MAX_BLOB, 455);
    assert.equal(COUNTER_LIMIT_V2, 2 ** 53);
    assert.equal(plaintextCeiling(0), 1173);
    assert.equal(plaintextCeiling(1), 1137);
    assert.equal(bodyCeiling(0), 1167);
    assert.equal(bodyCeiling(1), 1131);
  });

  test('ConnectRequest: exactly HS bytes, zero padding, zero cookie under tag 0', () => {
    for (const hs of [HS_UDP, HS_WT]) {
      const b = encodeConnectRequestV2(request(), hs);
      assert.equal(b.length, hs);
      assert.equal(b[0], PacketTypeV2.ConnectRequest);
      assert.deepEqual(decodeConnectRequestV2(b, hs), request());
      assert.equal(code(() => decodeConnectRequestV2(b.subarray(0, hs - 1), hs)), 'size');
      assert.equal(code(() => decodeConnectRequestV2(new Uint8Array([...b, 0]), hs)), 'size');
      const pad = b.slice();
      pad[hs - 1] = 1;
      assert.equal(code(() => decodeConnectRequestV2(pad, hs)), 'padding');
      const cookied = encodeConnectRequestV2(request({ cookieTag: 5, cookie: zero(16).fill(9) }), hs);
      assert.equal(decodeConnectRequestV2(cookied, hs).cookieTag, 5);
      const tag0 = cookied.slice();
      tag0[1 + 4 + 4 + 4 + 12 + 32 + 32] = 0;
      assert.equal(code(() => decodeConnectRequestV2(tag0, hs)), 'cookie');
    }
    onlyTypedErrorEscapes(5, 2000, [encodeConnectRequestV2(request(), HS_UDP)], (b) => decodeConnectRequestV2(b, HS_UDP), isWire);
  });

  test('CookieReply: 54 bytes, tag 1..255', () => {
    const b = encodeCookieReply({ protocolId: 2, clientRandom: zero(32).fill(1), cookieTag: 7, cookie: zero(16).fill(2) });
    assert.equal(b.length, 54);
    assert.equal(decodeCookieReply(b).cookieTag, 7);
    assert.equal(code(() => decodeCookieReply(new Uint8Array([...b, 0]))), 'trailing');
    const t0 = b.slice();
    t0[37] = 0;
    assert.equal(code(() => decodeCookieReply(t0)), 'cookie');
    onlyTypedErrorEscapes(6, 2000, [b], decodeCookieReply, isWire);
  });

  test('Challenge: the AAD is every byte before the ciphertext, the blob capped', () => {
    const head = encodeChallengeHead({ protocolId: 2, cid: zero(8).fill(1), clientRandom: zero(32).fill(2), cookieTag: 0, cookie: zero(16), serverRandom: zero(32).fill(3), serverShare: zero(32), blob: zero(MAX_BLOB).fill(4) });
    const whole = new Uint8Array([...head, ...zero(HS_UDP - head.length)]);
    const d = decodeChallenge(whole);
    assert.equal(d.blob.length, MAX_BLOB);
    assert.equal(hex(d.aad), hex(head));
    assert.equal(d.sealed.length, HS_UDP - head.length);
    const over = head.slice();
    over[1 + 4 + 8 + 32 + 1 + 16 + 32 + 32] = 0xc8; // varU 456, low byte
    over[1 + 4 + 8 + 32 + 1 + 16 + 32 + 32 + 1] = 0x03;
    assert.notEqual(code(() => decodeChallenge(new Uint8Array([...over, ...zero(700)]))), 'accepted');
    onlyTypedErrorEscapes(7, 2000, [whole], decodeChallenge, isWire);
  });

  test('ChallengeResponse: the counter decodes whole, no trailing bytes, blob 1..455', () => {
    const head = encodeChallengeResponseHead({ protocolId: 2, cid: zero(8).fill(1), blob: zero(20).fill(2), counter: 5 });
    const b = new Uint8Array([...head, ...zero(16)]);
    const d = decodeChallengeResponse(b);
    assert.equal(d.counter, 5n);
    assert.equal(hex(d.aad), hex(head));
    assert.equal(code(() => decodeChallengeResponse(new Uint8Array([...b, 0]))), 'trailing');
    const noblob = new Uint8Array([...encodeChallengeResponseHead({ protocolId: 2, cid: zero(8), blob: new Uint8Array(0), counter: 0 }), ...zero(16)]);
    assert.notEqual(code(() => decodeChallengeResponse(noblob)), 'accepted');
    onlyTypedErrorEscapes(8, 2000, [b], decodeChallengeResponse, isWire);
  });

  test('Refuse and its plaintext grammar', () => {
    const head = encodeRefuseHead({ protocolId: 2, clientRandom: zero(32), cookieTag: 0, cookie: zero(16), serverRandom: zero(32).fill(1) });
    const d = decodeRefuse(new Uint8Array([...head, ...zero(17)]));
    assert.equal(hex(d.aad), hex(head));
    assert.equal(d.sealed.length, 17);
    assert.deepEqual(decodeRefusePlaintext(encodeRefusePlaintext({ reason: 1 })), { reason: 1, known: true });
    assert.deepEqual(decodeRefusePlaintext(encodeRefusePlaintext({ reason: 3, retryAfterMs: 5000 })), { reason: 3, known: true, retryAfterMs: 5000 });
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array([3]))), 'refuse_malformed');
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array([1, 0]))), 'refuse_malformed');
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array([3, 0x80, 0]))), 'refuse_malformed');
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array([3, 1, 0]))), 'refuse_malformed');
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array([0x81, 0]))), 'refuse_malformed');
    assert.equal(code(() => decodeRefusePlaintext(new Uint8Array(0))), 'refuse_malformed');
    assert.deepEqual(decodeRefusePlaintext(new Uint8Array([6, 1, 2, 3])), { reason: 6, known: false });
    onlyTypedErrorEscapes(9, 2000, [head], decodeRefuse, isWire);
    onlyTypedErrorEscapes(10, 2000, [encodeRefusePlaintext({ reason: 3, retryAfterMs: 1 })], decodeRefusePlaintext, isWire);
  });
});

describe('P.2–P.3 the short header', () => {
  const key = zero(32).fill(5);
  const cid = zero(8).fill(6);

  test('11 bytes, CID at 1, counterLow at 9; sealed at the reconstructed counter with the header as AAD', () => {
    const d = sealShort('data', 1, cid, 0x12345, key, zero(1));
    assert.equal(d[0], 0x41);
    assert.equal(d.length, SHORT_HEADER_BYTES + 1 + 16);
    const h = readShortHeader(d, 0);
    assert.equal(h.counterLow, 0x2345);
    assert.equal(h.phase, 1);
    assert.equal(h.kind, 'data');
    assert.equal(hex(h.cid), hex(cid));
    assert.deepEqual(openShort(d, key, 0x12345), zero(1));
    assert.equal(openShort(d, key, 0x2345), null);
    const flipped = d.slice();
    flipped[0] = 0x40;
    assert.equal(openShort(flipped, key, 0x12345), null);
  });

  test('the size floor is 27 sealed and 11 transport-secured; over MAX_DATAGRAM refuses', () => {
    assert.equal(code(() => readShortHeader(zero(26).fill(0x40), 0)), 'size');
    assert.notEqual(code(() => readShortHeader(zero(27).fill(0x40), 0)), 'size');
    assert.equal(code(() => readShortHeader(zero(10).fill(0x40), 1)), 'size');
    assert.notEqual(code(() => readShortHeader(zero(11).fill(0x40), 1)), 'size');
    assert.equal(code(() => readShortHeader(zero(MAX_DATAGRAM_V2 + 1).fill(0x40), 0)), 'size');
    assert.equal(code(() => readShortHeader(zero(40).fill(0x50), 0)), 'accepted'); // byte 0 raw (C3v2)
  });

  test('sealing refuses a counter at the limit and a plaintext over the ceiling', () => {
    assert.equal(code(() => sealShort('data', 0, cid, 2 ** 53, key, zero(0))), 'counter');
    assert.equal(code(() => sealShort('data', 0, cid, 0, key, zero(1174))), 'plaintext_size');
    assert.equal(sealShort('disconnect', 0, cid, 0, key, zero(1173)).length, 1200);
  });

  test('P.10 reconstruct: the unique counter within 2^15 of H + 1, against a BigInt reference', () => {
    const lim = 1n << 53n;
    const ref = (t: number, H: bigint): bigint | null => {
      const e = H + 1n;
      let c = e - e % 65536n + BigInt(t);
      if (c + 32768n <= e) c += 65536n;
      else if (c > e + 32768n && c >= 65536n) c -= 65536n;
      return c >= lim ? null : c;
    };
    const g = new Gen(11);
    const Hs: bigint[] = [0n, 1n, 32767n, 32768n, 65535n, 65536n, lim - 1n, lim - 2n, lim - 32768n, lim - 65536n, lim - 65537n, (1n << 52n) - 1n, 1n << 52n];
    for (let i = 0; i < 20000; i++) {
      const H = i < Hs.length * 200 ? Hs[i % Hs.length]! : g.big(lim);
      const t = i % 3 === 0 ? Number(((H + 1n) % 65536n + BigInt(g.int(5))) % 65536n) : g.int(65536);
      const want = ref(t, H);
      if (want === null) assert.equal(code(() => reconstructCounter(t, Number(H))), 'counter');
      else assert.equal(reconstructCounter(t, Number(H)), Number(want), `t=${t} H=${H}`);
    }
    // P.10's boundaries, exactly (M2-E2): at c + 2^15 = e it moves up; at c = e + 2^15 it stays.
    // With e mod 2^16 above 2^15 the candidate itself sits at e − 2^15, the first branch's tie.
    for (const up of [100_000, 2 ** 52 + 100_000]) {
      assert.equal(up % 65536, 34464);
      assert.equal(reconstructCounter((up - 32768) % 65536, up - 1), up + 32768, `the tie at ${up}`);
      assert.equal(reconstructCounter((up - 32767) % 65536, up - 1), up - 32767);
    }
    // With it below, the candidate sits at e + 2^15, the second branch's tie.
    for (const down of [200_000, 2 ** 52 + 200_000]) {
      assert.equal(down % 65536, 3392);
      assert.equal(reconstructCounter((down + 32768) % 65536, down - 1), down + 32768, `the tie at ${down}`);
      assert.equal(reconstructCounter((down + 32769) % 65536, down - 1), down + 32769 - 65536);
    }
    const e = 200_000;
    assert.equal(reconstructCounter((e - 32768) % 65536, e - 1), e - 32768 + 65536);
    assert.equal(reconstructCounter((e - 32767) % 65536, e - 1), e - 32767);
    assert.equal(reconstructCounter((e + 32768) % 65536, e - 1), e + 32768);
    assert.equal(reconstructCounter((e + 32767) % 65536, e - 1), e + 32767);
    // With H + 1 below 2^15 a value that would wrap below 0 is returned unwrapped.
    assert.equal(reconstructCounter(65535, 9), 65535);
    assert.equal(reconstructCounter(65536 - 32767, 0), 65536 - 32767);
    // In-window round trip: every counter within 2^15 of H + 1 reconstructs exactly.
    for (let i = 0; i < 5000; i++) {
      const H = g.big(1n << 40n) + 40000n;
      const c = H + 1n + BigInt(g.int(65535)) - 32767n;
      assert.equal(reconstructCounter(Number(c % 65536n), Number(H)), Number(c));
    }
  });
});

describe('P.11 close reasons', () => {
  const serverOnly = ['superseded', 'too_slow', 'resync_timeout', 'nondeterminism', 'sim_fault', 'server_shutdown', 'sim_culprit', 'internal', 'session_cost', 'client_cost'];
  const clientOnly = ['incompatible', 'stalled'];

  test('every code round-trips with its fields at the role that may receive it', () => {
    const fields: Record<string, object> = { protocol_violation: { cause: 'padding' }, exhausted: { which: 4 }, too_slow: { retryAfterMs: 5000 }, application: { appCode: 77 } };
    for (const [name, c] of Object.entries(CLOSE_CODES)) {
      const r = { reason: name, ...fields[name] } as never;
      const bytes = encodeClosePlaintext(r);
      assert.equal(bytes[0], c);
      if (!clientOnly.includes(name)) assert.deepEqual(decodeClosePlaintext(bytes, 'client'), r, name);
      if (!serverOnly.includes(name)) assert.deepEqual(decodeClosePlaintext(bytes, 'server'), r, name);
    }
  });

  test('V3: the role rule is per reason: a client\'s known sub-code it never sends reads as that reason', () => {
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([6, 4]), 'server'), { reason: 'exhausted', which: 4 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([6, 3]), 'server'), { reason: 'exhausted', which: 3 });
    for (const code of [3, 9, 10, 12, 13, 15, 16, 18, 19]) assert.deepEqual(decodeClosePlaintext(new Uint8Array([code]), 'server'), { reason: 'close_malformed', code });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([8, 1]), 'server'), { reason: 'close_malformed', code: 8 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([17]), 'client'), { reason: 'close_malformed', code: 17 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([17]), 'server'), { reason: 'stalled' });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([11]), 'server'), { reason: 'incompatible' });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([6, 5]), 'client'), { reason: 'exhausted', which: 'generic' }, 'a sub-code just past the table');
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([2, 12]), 'client'), { reason: 'protocol_violation', cause: 'noncanonical' });
  });

  test('receive details: empty, malformed fields, wrong role, unknown codes', () => {
    assert.deepEqual(decodeClosePlaintext(new Uint8Array(0), 'client'), { reason: 'close_malformed', code: null });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([0, 0]), 'client'), { reason: 'close_malformed', code: 0 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([2]), 'client'), { reason: 'close_malformed', code: 2 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([3]), 'server'), { reason: 'close_malformed', code: 3 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([11]), 'client'), { reason: 'close_malformed', code: 11 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([20, 1, 2]), 'client'), { reason: 'generic', code: 20 });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([2, 13]), 'client'), { reason: 'protocol_violation', cause: 'generic' });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([6, 9]), 'client'), { reason: 'exhausted', which: 'generic' });
    assert.deepEqual(decodeClosePlaintext(new Uint8Array([0x80, 0]), 'client'), { reason: 'close_malformed', code: null });
    // A decoder of untrusted bytes that never throws.
    onlyTypedErrorEscapes(12, 3000, [new Uint8Array([2, 1]), new Uint8Array([8, 0x81, 1])], (b) => decodeClosePlaintext(b, 'client'), () => false);
  });
});
