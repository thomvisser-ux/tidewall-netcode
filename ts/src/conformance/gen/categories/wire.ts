import { ProtocolError } from '../../../core/bytes.ts';
import { PINNED_TOKEN_KEY } from '../../trace.ts';
import { SealError, decodeConnectRequest, readSealedHeader, sealPacket } from '../../../net/packet.ts';
import { open, seal } from '../../../security/crypto.ts';
import {
  TokenIssueError,
  decodeTokenPlaintext,
  deserializeConnectToken,
  encodeTokenPlaintext,
  openConnectToken,
  sealToken,
  serializeConnectToken,
  type ConnectTokenPrivate,
} from '../../../security/token.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, fill, hex, u64, unhex, utf8, verdict, type JsonObject } from '../record.ts';
import { clientToken, connectRequest, tokenPlaintext, u32le, u64le, varU, varUPadded, type SynthTokenPlaintext } from '../synth.ts';

/**
 * The AEAD, packet and token categories: `aead`, `sealed_header`, `seal_packet`,
 * `connect_request`, `token` and `client_token` (CONTRACTS C3, C4, C8; C9 0x06–0x0A). Every output
 * is the reference's: its AEAD, its sealed-header reader, sealPacket, its ConnectRequest and token
 * decoders, sealToken and openConnectToken.
 */

export const PROTOCOL_ID = 0x4d500001;

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

const note = (n: string | undefined): { note?: string } => (n === undefined ? {} : { note: n });

// ------------------------------------------------------------------ aead

/** RFC 8439 §2.8.2: the AEAD test vector. */
export const RFC8439_282 = {
  key: fill(32, (i) => 0x80 + i),
  nonce: concat(bytes(0x07, 0, 0, 0), fill(8, (i) => 0x40 + i)),
  aad: unhex('50515253c0c1c2c3c4c5c6c7'),
  plaintext: utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."),
};

export function aeadRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, op: 'seal' | 'open', key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, b: Uint8Array, expect: Expect, n?: string): Uint8Array | null => {
    const out = op === 'seal' ? seal(key, nonce, aad, b) : open(key, nonce, aad, b);
    check(name, expect, out !== null);
    set.add({ case: name, in: { op, key: hex(key), nonce: hex(nonce), aad: hex(aad), bytes: hex(b) }, out: out === null ? 'reject' : { bytes: hex(out) }, ...note(n) });
    return out;
  };
  const r = RFC8439_282;
  const sealed = add('aead-rfc8439-2.8.2-seal', 'seal', r.key, r.nonce, r.aad, r.plaintext, 'accept', 'the anchor: RFC 8439 §2.8.2 (ciphertext ‖ tag)');
  if (sealed === null) throw new GeneratorError('unexpected_verdict', 'the anchor did not seal');
  add('aead-rfc8439-2.8.2-open', 'open', r.key, r.nonce, r.aad, sealed, 'accept');
  const tampered = sealed.slice();
  tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0x01;
  add('aead-open-bad-tag', 'open', r.key, r.nonce, r.aad, tampered, 'reject');
  const flipped = sealed.slice();
  flipped[0] = flipped[0]! ^ 0x80;
  add('aead-open-bad-ciphertext', 'open', r.key, r.nonce, r.aad, flipped, 'reject');
  add('aead-open-wrong-aad', 'open', r.key, r.nonce, r.aad.subarray(1), sealed, 'reject');
  const nonce2 = r.nonce.slice();
  nonce2[11] = nonce2[11]! ^ 1;
  add('aead-open-wrong-nonce', 'open', r.key, nonce2, r.aad, sealed, 'reject');
  const key2 = r.key.slice();
  key2[0] = key2[0]! ^ 1;
  add('aead-open-wrong-key', 'open', key2, r.nonce, r.aad, sealed, 'reject');
  const k = fill(32, (i) => i * 3 + 1);
  const n = fill(12, (i) => 0xf0 - i);
  const empty = add('aead-seal-empty', 'seal', k, n, bytes(), bytes(), 'accept', 'tag only');
  if (empty !== null) add('aead-open-empty', 'open', k, n, bytes(), empty, 'accept');
  add('aead-open-short', 'open', k, n, bytes(), fill(15, (i) => i), 'reject', 'shorter than a tag');
  add('aead-seal-one-byte', 'seal', k, n, utf8('aad'), bytes(0x5a), 'accept');
  add('aead-seal-packet-shape', 'seal', k, concat(bytes(0, 0, 0, 0), u64le(2n ** 53n - 1n)), concat(u32le(PROTOCOL_ID), bytes(3)), fill(64, (i) => i), 'accept', 'a packet nonce and AAD');
  return set;
}

// ------------------------------------------------------------------ sealed_header

export function sealedHeaderRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const h = readSealedHeader(b);
    check(name, expect, h !== null);
    set.add({ case: name, in: { bytes: hex(b) }, out: h === null ? 'reject' : { type: h.type, counter: u64(h.counter) }, ...note(n) });
  };
  const dg = (type: number, counter: bigint, length: number): Uint8Array => {
    const out = fill(length, (i) => i * 13 + 5);
    if (length >= 1) out[0] = type;
    if (length >= 9) out.set(u64le(counter), 1);
    else out.set(u64le(counter).subarray(0, Math.max(0, length - 1)), 1);
    return out;
  };
  add('sh-min-25', dg(3, 0n, 25), 'accept', 'the smallest sealed datagram: header and tag');
  add('sh-max-1200', dg(3, 7n, 1200), 'accept', 'MAX_DATAGRAM');
  add('sh-reject-24', dg(3, 0n, 24), 'reject', 'under 25 bytes');
  add('sh-reject-9', dg(1, 0n, 9), 'reject', 'under 25 bytes');
  add('sh-reject-empty', bytes(), 'reject', 'under 25 bytes');
  add('sh-reject-1201', dg(3, 0n, 1201), 'reject', 'over MAX_DATAGRAM (C3, WP-T 3)');
  add('sh-counter-2^53-1', dg(3, 2n ** 53n - 1n, 40), 'accept');
  add('sh-reject-counter-2^53', dg(3, 2n ** 53n, 40), 'reject', 'counter ≥ 2^53');
  add('sh-reject-counter-2^64-1', dg(3, 2n ** 64n - 1n, 40), 'reject', 'counter ≥ 2^53');
  add('sh-reject-counter-2^63', dg(2, 2n ** 63n, 25), 'reject', 'counter ≥ 2^53');
  add('sh-counter-2^32', dg(4, 2n ** 32n, 25), 'accept');
  add('sh-counter-2^32-1', dg(4, 2n ** 32n - 1n, 25), 'accept');
  add('sh-counter-2^52', dg(1, 2n ** 52n, 41), 'accept');
  add('sh-counter-le', dg(2, 0x0102030405060708n, 30), 'reject', 'counter ≥ 2^53 (0x0102030405060708)');
  add('sh-counter-le-ok', dg(2, 0x000f0e0d0c0b0a09n, 30), 'accept');
  for (const type of [0, 1, 2, 3, 4, 5, 0x7f, 0xff]) add(`sh-type-${type}`, dg(type, 42n, 41), 'accept', 'the type byte is returned raw; the state gate judges it');
  add('sh-counter-high-word-max', dg(3, 0x001fffff00000000n, 25), 'accept', 'the largest high word below 2^53');
  add('sh-reject-high-word-0x200000', dg(3, 0x0020000000000000n, 25), 'reject', 'exactly 2^53');
  add('sh-type-255-counter-max', dg(0xff, 2n ** 53n - 1n, 1200), 'accept');
  return set;
}

// ------------------------------------------------------------------ seal_packet

export function sealPacketRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, type: number, protocolId: number, counter: number, key: Uint8Array, plaintext: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => sealPacket(type, protocolId, counter, key, plaintext), SealError);
    check(name, expect, v.ok);
    set.add({
      case: name,
      in: { type, protocolId, counter: u64(counter), key: hex(key), plaintext: hex(plaintext) },
      out: v.ok ? { datagram: hex(v.value) } : 'reject',
      ...note(n),
    });
  };
  const key = fill(32, (i) => 0x10 + i);
  add('seal-a', 3, PROTOCOL_ID, 2 ** 53 - 1, key, fill(12, (i) => i), 'accept', 'counter 2^53 − 1 seals');
  add('seal-b', 3, PROTOCOL_ID, 2 ** 53, key, fill(12, (i) => i), 'reject', 'counter 2^53 is refused');
  add('seal-challenge', 1, PROTOCOL_ID, 0, key, fill(16, (i) => 0xc0 + i), 'accept');
  add('seal-challenge-response', 2, PROTOCOL_ID, 2 ** 52 - 1, key, fill(16, (i) => 0x30 + i), 'accept');
  add('seal-data-empty-body', 3, PROTOCOL_ID, 1, key, fill(8, () => 0), 'accept');
  add('seal-disconnect', 4, PROTOCOL_ID, 0x123456789a, key, bytes(), 'accept', 'an empty plaintext');
  add('seal-other-protocol', 3, 0x4d500002, 5, key, bytes(1, 2, 3), 'accept', 'the AAD carries the protocolId');
  add('seal-max-plaintext', 3, PROTOCOL_ID, 77, key, fill(1175, (i) => i), 'accept', 'a 1200-byte datagram');
  add('seal-reject-too-long', 3, PROTOCOL_ID, 77, key, fill(1176, (i) => i), 'reject', 'a plaintext over 1175 bytes');
  add('seal-counter-2^32', 3, PROTOCOL_ID, 2 ** 32, key, bytes(9), 'accept');
  return set;
}

// ------------------------------------------------------------------ connect_request

const cr = (r: ReturnType<typeof decodeConnectRequest>): JsonObject => ({
  protocolId: r.protocolId,
  expiresAt: r.expiresAt,
  nonce: hex(r.nonce),
  sealedToken: hex(r.sealedToken),
});

export function connectRequestRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeConnectRequest(b), ProtocolError);
    check(name, expect, v.ok);
    set.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? cr(v.value) : 'reject', ...note(n) });
  };
  const nonce = fill(12, (i) => 0x60 + i);
  const tok = (len: number): Uint8Array => fill(len, (i) => i * 31 + 7);
  for (const len of [88, 89, 127, 128, 500, 1023, 1024]) add(`cr-sealed-${len}`, connectRequest(PROTOCOL_ID, 1_800_000_000, nonce, tok(len)), 'accept');
  add('cr-other-protocol', connectRequest(0x12345678, 0, nonce, tok(100)), 'accept', 'the decoder does not judge protocolId (step 2 does)');
  add('cr-expires-max', connectRequest(PROTOCOL_ID, 0xffffffff, nonce, tok(90)), 'accept');
  add('cr-reject-type-1', connectRequest(PROTOCOL_ID, 1, nonce, tok(100), 1), 'reject', 'out of range: byte 0 is not 0 (WP3-3)');
  add('cr-reject-type-255', connectRequest(PROTOCOL_ID, 1, nonce, tok(100), 0xff), 'reject', 'out of range: byte 0 is not 0 (WP3-3)');
  add('cr-reject-empty', bytes(), 'reject', 'truncated');
  const good = connectRequest(PROTOCOL_ID, 1_800_000_000, nonce, tok(100));
  for (const cut of [1, 5, 9, 20, 21, 22, 100]) add(`cr-reject-trunc-${cut}`, good.subarray(0, cut), 'reject', 'truncated');
  add('cr-reject-trunc-last', good.subarray(0, good.length - 1), 'reject', 'truncated');
  add('cr-reject-sealed-87', connectRequest(PROTOCOL_ID, 1, nonce, tok(87)), 'reject', 'out of range: a sealed token under 88 bytes');
  add('cr-reject-sealed-0', connectRequest(PROTOCOL_ID, 1, nonce, bytes()), 'reject', 'out of range: a sealed token under 88 bytes');
  add('cr-reject-sealed-1025', connectRequest(PROTOCOL_ID, 1, nonce, tok(1025)), 'reject', 'over a field maximum: a sealed token over 1024 bytes');
  add('cr-reject-trailing', concat(good, bytes(0)), 'reject', 'trailing bytes');
  add('cr-reject-noncanon-length', concat(bytes(0), u32le(PROTOCOL_ID), u32le(1), nonce, varUPadded(100, 1), tok(100)), 'reject', 'non-canonical varint');
  add('cr-reject-length-out-of-range', concat(bytes(0), u32le(PROTOCOL_ID), u32le(1), nonce, bytes(0xff, 0xff, 0xff, 0xff, 0x10)), 'reject', 'out of range: a 5th varint byte over 0x0f');
  return set;
}

// ------------------------------------------------------------------ token and client_token

const tokenFields = (t: ConnectTokenPrivate): JsonObject => ({
  clientId: t.clientId,
  addresses: [hex(t.address)],
  c2sKey: hex(t.clientToServerKey),
  s2cKey: hex(t.serverToClientKey),
  userData: hex(t.userData),
});

const C2S = fill(32, (i) => 0xa0 + i);
const S2C = fill(32, (i) => 0x50 + i);

const plain = (o: Partial<SynthTokenPlaintext> = {}): SynthTokenPlaintext => ({
  clientId: 0x01020304,
  addresses: [utf8('203.0.113.7:40000')],
  c2sKey: C2S,
  s2cKey: S2C,
  userData: bytes(),
  ...o,
});

export function tokenRecords(): RecordSet {
  const set = new RecordSet();
  const decode = (name: string, b: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeTokenPlaintext(b), ProtocolError);
    check(name, expect, v.ok);
    set.add({ case: name, in: { op: 'decode', bytes: hex(b) }, out: v.ok ? tokenFields(v.value) : 'reject', ...note(n) });
  };
  const sealOp = (name: string, key: Uint8Array, nonce: Uint8Array, protocolId: number, expiresAt: number, b: Uint8Array, expect: Expect, n?: string): Uint8Array | null => {
    const v = verdict(() => sealToken(key, nonce, protocolId, expiresAt, b), TokenIssueError);
    check(name, expect, v.ok);
    set.add({
      case: name,
      in: { op: 'seal', key: hex(key), nonce: hex(nonce), protocolId, expiresAt, bytes: hex(b) },
      out: v.ok ? { sealed: hex(v.value) } : 'reject',
      ...note(n),
    });
    return v.ok ? v.value : null;
  };
  const openOp = (name: string, key: Uint8Array, nonce: Uint8Array, protocolId: number, expiresAt: number, expected: Uint8Array, sealed: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    if (omitted(name)) return;
    if (sealed.length < 88 || sealed.length > 1024) throw new GeneratorError('bad_value', `${name}: a sealed token outside the ConnectRequest domain (88..1024)`);
    const r = openConnectToken(key, protocolId, expiresAt, nonce, sealed, expected);
    check(name, expect, 'token' in r);
    set.add({
      case: name,
      in: { op: 'open', key: hex(key), nonce: hex(nonce), protocolId, expiresAt, expected_address: hex(expected), sealed: hex(sealed) },
      out: 'token' in r ? tokenFields(r.token) : 'reject',
      ...note(n === undefined && 'failure' in r ? r.failure : n),
    });
  };

  // token-a: decode rejects (C8 Tokens).
  decode('token-a-1', tokenPlaintext(plain({ n: 0, addresses: [] })), 'reject', 'n = 0');
  decode('token-a-2', tokenPlaintext(plain({ n: 2, addresses: [utf8('a'), utf8('b')] })), 'reject', 'n = 2');
  decode('token-a-3', tokenPlaintext(plain({ n: 9, addresses: Array.from({ length: 9 }, (_, i) => bytes(0x30 + i)) })), 'reject', 'n = 9');
  decode('token-a-4', tokenPlaintext(plain({ addresses: [bytes()] })), 'reject', 'an empty address');
  decode('token-a-5', tokenPlaintext(plain({ addresses: [fill(257, (i) => 0x41 + (i % 26))] })), 'reject', 'a 257-byte address');

  // token-b: opaque addresses, accepted and compared bytewise.
  const key = PINNED_TOKEN_KEY;
  const bom = concat(bytes(0xef, 0xbb, 0xbf), utf8('server.test:40000'));
  const badUtf8 = bytes(0xc3, 0x28, 0xff, 0xfe, 0x80, 0x00, 0x41);
  const nonceB = fill(12, (i) => 0xb0 + i);
  const sealedBom = sealToken(key, nonceB, PROTOCOL_ID, 2_000_000_000, tokenPlaintext(plain({ addresses: [bom] })));
  const sealedBad = sealToken(key, nonceB, PROTOCOL_ID, 2_000_000_000, tokenPlaintext(plain({ addresses: [badUtf8] })));
  openOp('token-b-1', key, nonceB, PROTOCOL_ID, 2_000_000_000, bom, sealedBom, 'accept', 'a BOM-prefixed address, opaque');
  openOp('token-b-2', key, nonceB, PROTOCOL_ID, 2_000_000_000, badUtf8, sealedBad, 'accept', 'an invalid-UTF-8 address, opaque');
  openOp('token-b-3', key, nonceB, PROTOCOL_ID, 2_000_000_000, utf8('server.test:40000'), sealedBom, 'reject', 'the BOM is not stripped: the addresses differ bytewise');
  decode('token-b-4', tokenPlaintext(plain({ addresses: [bom] })), 'accept', 'a BOM-prefixed address decodes as its bytes');
  decode('token-b-5', tokenPlaintext(plain({ addresses: [badUtf8] })), 'accept', 'an invalid-UTF-8 address decodes as its bytes');

  // decode: accepts at each field's bounds.
  decode('decode-min', tokenPlaintext(plain({ addresses: [bytes(0x01)] })), 'accept', 'a 1-byte address, no userData: the smallest plaintext (72 bytes)');
  decode('decode-address-256', tokenPlaintext(plain({ addresses: [fill(256, (i) => i)] })), 'accept');
  decode('decode-user-data-256', tokenPlaintext(plain({ userData: fill(256, (i) => 255 - i) })), 'accept');
  decode('decode-max', tokenPlaintext(plain({ clientId: 0xffffffff, addresses: [fill(256, (i) => i ^ 0x55)], userData: fill(256, (i) => i) })), 'accept', 'the largest plaintext (585 bytes)');
  // decode: rejects by failure class.
  const good = tokenPlaintext(plain());
  decode('decode-reject-trunc-client-id', good.subarray(0, 3), 'reject', 'truncated');
  decode('decode-reject-trunc-key', good.subarray(0, good.length - 40), 'reject', 'truncated');
  decode('decode-reject-trunc-user-data', concat(good.subarray(0, good.length - 1), bytes(0x05, 0x01)), 'reject', 'truncated');
  decode('decode-reject-empty', bytes(), 'reject', 'truncated');
  decode('decode-reject-trailing', concat(good, bytes(0)), 'reject', 'trailing bytes');
  decode('decode-reject-user-data-257', tokenPlaintext(plain({ userData: fill(257, (i) => i) })), 'reject', 'over a field maximum: userData over 256 bytes');
  const noncanonN = concat(u32le(1), varUPadded(1, 1), varU(1), bytes(0x41), C2S, S2C, varU(0));
  decode('decode-reject-noncanon-n', noncanonN, 'reject', 'non-canonical varint');
  const noncanonLen = concat(u32le(1), varU(1), varUPadded(1, 1), bytes(0x41), C2S, S2C, varU(0));
  decode('decode-reject-noncanon-address-length', noncanonLen, 'reject', 'non-canonical varint');
  decode('decode-reject-n-out-of-range', concat(u32le(1), bytes(0xff, 0xff, 0xff, 0xff, 0x10)), 'reject', 'out of range: a 5th varint byte over 0x0f');
  decode('decode-reject-n-max', concat(u32le(1), varU(0xffffffff), varU(1), bytes(0x41), C2S, S2C, varU(0)), 'reject', 'n = 2^32 − 1');

  // seal: every value explicit (C4 seal_token); a plaintext over 1008 bytes is refused (C-E6).
  const nonceS = fill(12, (i) => i + 1);
  sealOp('seal-min', key, nonceS, PROTOCOL_ID, 1_800_000_000, tokenPlaintext(plain({ addresses: [bytes(0x01)] })), 'accept', 'an 88-byte sealed token');
  sealOp('seal-typical', key, nonceS, PROTOCOL_ID, 1_800_000_030, good, 'accept');
  sealOp('seal-other-key', fill(32, (i) => 0xff - i), fill(12, () => 0), 0x4d500002, 0, good, 'accept');
  sealOp('seal-1008', key, nonceS, PROTOCOL_ID, 1, fill(1008, (i) => i), 'accept', 'the largest plaintext a 1024-byte sealed token holds');
  sealOp('seal-reject-1009', key, nonceS, PROTOCOL_ID, 1, fill(1009, (i) => i), 'reject', 'erratum C-E6: its sealed token could not travel');
  sealOp('seal-empty', key, nonceS, PROTOCOL_ID, 1, bytes(), 'accept', 'seal does not decode its plaintext');

  // open: steps 5 and 6 only, with no time.
  const nonceO = fill(12, (i) => 0x70 ^ i);
  const pub = utf8('203.0.113.7:40000');
  const sealedGood = sealToken(key, nonceO, PROTOCOL_ID, 1_900_000_000, good);
  openOp('open-ok', key, nonceO, PROTOCOL_ID, 1_900_000_000, pub, sealedGood, 'accept');
  openOp('open-reject-address', key, nonceO, PROTOCOL_ID, 1_900_000_000, utf8('203.0.113.7:40001'), sealedGood, 'reject');
  openOp('open-reject-address-prefix', key, nonceO, PROTOCOL_ID, 1_900_000_000, pub.subarray(0, pub.length - 1), sealedGood, 'reject');
  openOp('open-reject-key', fill(32, () => 7), nonceO, PROTOCOL_ID, 1_900_000_000, pub, sealedGood, 'reject');
  openOp('open-reject-expires-aad', key, nonceO, PROTOCOL_ID, 1_900_000_001, pub, sealedGood, 'reject', 'expiresAt is in the AAD');
  openOp('open-reject-protocol-aad', key, nonceO, 0x4d500002, 1_900_000_000, pub, sealedGood, 'reject', 'protocolId is in the AAD');
  const nonceO2 = nonceO.slice();
  nonceO2[0] = nonceO2[0]! ^ 1;
  openOp('open-reject-nonce', key, nonceO2, PROTOCOL_ID, 1_900_000_000, pub, sealedGood, 'reject');
  const forged = sealedGood.slice();
  forged[10] = forged[10]! ^ 0x04;
  openOp('open-reject-forged', key, nonceO, PROTOCOL_ID, 1_900_000_000, pub, forged, 'reject');
  const sealedTwo = sealToken(key, nonceO, PROTOCOL_ID, 1_900_000_000, tokenPlaintext(plain({ n: 2, addresses: [pub, utf8('198.51.100.1:1')] })));
  openOp('open-reject-two-addresses', key, nonceO, PROTOCOL_ID, 1_900_000_000, pub, sealedTwo, 'reject', 'authentic, but n = 2');
  const sealedJunk = sealToken(key, nonceO, PROTOCOL_ID, 1_900_000_000, fill(100, (i) => i));
  openOp('open-reject-malformed', key, nonceO, PROTOCOL_ID, 1_900_000_000, pub, sealedJunk, 'reject', 'authentic, but the plaintext does not decode');
  const sealedMax = sealToken(key, nonceO, PROTOCOL_ID, 1_900_000_000, tokenPlaintext(plain({ addresses: [fill(256, (i) => i)], userData: fill(256, () => 0xab) })));
  openOp('open-max', key, nonceO, PROTOCOL_ID, 1_900_000_000, fill(256, (i) => i), sealedMax, 'accept');
  const sealedMin = sealToken(key, nonceO, PROTOCOL_ID, 0, tokenPlaintext(plain({ clientId: 0, addresses: [bytes(0)] })));
  openOp('open-min', key, nonceO, PROTOCOL_ID, 0, bytes(0), sealedMin, 'accept', 'an 88-byte sealed token');
  return set;
}

export function clientTokenRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, b: Uint8Array, expect: Expect, n?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => deserializeConnectToken(b, PROTOCOL_ID), ProtocolError);
    check(name, expect, v.ok);
    const t = v.ok ? v.value : null;
    set.add({
      case: name,
      in: { bytes: hex(b) },
      out:
        t === null
          ? 'reject'
          : {
              protocolId: t.protocolId,
              clientId: t.clientId,
              expiresAt: t.expiresAt,
              nonce: hex(t.nonce),
              sealed: hex(t.sealed),
              addresses: [hex(t.address)],
              c2sKey: hex(t.clientToServerKey),
              s2cKey: hex(t.serverToClientKey),
            },
      ...note(n),
    });
  };
  const nonce = fill(12, (i) => 0x90 + i);
  const pub = utf8('203.0.113.7:40000');
  const sealedOf = (len: number): Uint8Array => fill(len, (i) => i * 5 + 3);
  // The reference's own encoder for the well-formed shapes.
  const encoded = serializeConnectToken({
    protocolId: PROTOCOL_ID,
    clientId: 42,
    expiresAt: 1_800_000_000,
    nonce,
    sealed: sealToken(PINNED_TOKEN_KEY, nonce, PROTOCOL_ID, 1_800_000_000, encodeTokenPlaintext({ clientId: 42, address: pub, clientToServerKey: C2S, serverToClientKey: S2C, userData: bytes() })),
    address: pub,
    clientToServerKey: C2S,
    serverToClientKey: S2C,
  });
  add('ct-reference-encoded', encoded, 'accept', 'serializeConnectToken output');
  const base = { protocolId: PROTOCOL_ID, clientId: 7, expiresAt: 1_700_000_000, nonce, sealed: sealedOf(88), addresses: [pub], c2sKey: C2S, s2cKey: S2C };
  add('ct-sealed-88', clientToken(base), 'accept');
  add('ct-sealed-1024', clientToken({ ...base, sealed: sealedOf(1024) }), 'accept');
  add('ct-address-1', clientToken({ ...base, addresses: [bytes(9)] }), 'accept');
  add('ct-address-256', clientToken({ ...base, addresses: [fill(256, (i) => i)] }), 'accept');
  add('ct-address-bom', clientToken({ ...base, addresses: [concat(bytes(0xef, 0xbb, 0xbf), pub)] }), 'accept', 'opaque bytes');
  add('ct-reject-protocol', clientToken({ ...base, protocolId: 0x4d500002 }), 'reject', 'a protocolId the decoder does not implement, checked first');
  add('ct-reject-protocol-truncated', u32le(0x4d500002), 'reject', 'a protocolId the decoder does not implement');
  add('ct-reject-empty', bytes(), 'reject', 'truncated');
  const good = clientToken(base);
  add('ct-reject-trunc-nonce', good.subarray(0, 15), 'reject', 'truncated');
  add('ct-reject-trunc-key', good.subarray(0, good.length - 1), 'reject', 'truncated');
  add('ct-reject-trailing', concat(good, bytes(0)), 'reject', 'trailing bytes');
  add('ct-reject-sealed-87', clientToken({ ...base, sealed: sealedOf(87) }), 'reject', 'out of range: a sealed token under 88 bytes');
  add('ct-reject-sealed-1025', clientToken({ ...base, sealed: sealedOf(1025) }), 'reject', 'over a field maximum');
  add('ct-reject-n-0', clientToken({ ...base, n: 0, addresses: [] }), 'reject', 'n = 0');
  add('ct-reject-n-2', clientToken({ ...base, addresses: [pub, pub] }), 'reject', 'n = 2');
  add('ct-reject-empty-address', clientToken({ ...base, addresses: [bytes()] }), 'reject', 'an empty address');
  add('ct-reject-address-257', clientToken({ ...base, addresses: [fill(257, (i) => i)] }), 'reject', 'a 257-byte address');
  const noncanon = concat(u32le(PROTOCOL_ID), u32le(7), u32le(1), nonce, varUPadded(88, 1), sealedOf(88), varU(1), varU(1), bytes(1), C2S, S2C);
  add('ct-reject-noncanon-sealed-length', noncanon, 'reject', 'non-canonical varint');
  return set;
}
