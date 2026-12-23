import { CLOSE_CODES, FATAL_CAUSES, WireErrorV2, decodeAddr, decodeAddrSet, decodeChallenge, decodeChallengeResponse, decodeClosePlaintext, decodeConnectRequestV2, decodeCookieReply, decodeRefuse, bodyCeiling, decodeRefusePlaintext, encodeAddr, hsBytes, readShortHeader, reconstructCounter, type Addr } from '../../../net/wire-v2.ts';
import { parseReliableV2 } from '../../../net/reliable-v2.ts';
import { ClientTokenError, TokenV2Error, decodeClientToken, decodeTokenV2Plaintext, openTokenV2, sealTokenV2, type TokenV2Plaintext } from '../../../security/token-v2.ts';
import { cookieMac, decodeBlobPlaintext, deriveAttemptSecrets, deriveRefuseKey, nextSecret, openBlob, packetKey, sealBlob, transcriptHash, type BlobPlaintext } from '../../../security/keys-v2.ts';
import { GeneratorError, RecordSet, bytes, concat, fill, hex, omitted, u64, verdict, type JsonObject } from '../record.ts';

/**
 * The v2 wire decoder categories of C8v2 (docs/m2/CONTRACTS.md C8v2; PROTOCOL v2 H.2, H.3, P.3,
 * P.10, P.11, P.12): `refuse_plaintext`, `addr_set`, `client_token_v2`, `short_header`,
 * `counter_reconstruct` and `disconnect`. Every output is the reference's own decoder's. Case
 * names follow C8v2's prefixes, a letter per minimum case of the cited design list (the grader's
 * table, crates/netcore-vectors/src/c8v2.rs, names them).
 *
 * Field names: `in.bytes`, and the non-grammar inputs `profile` (`sealed` or `transport_secured`),
 * `receiver` (`server` or `client`), and `highest` and `low`; `out` holds the grammar's fields.
 */

export const PROTOCOL_ID_V2 = 0x4d500002;

type Expect = 'accept' | 'reject';

function check(name: string, expect: Expect, ok: boolean): void {
  if ((expect === 'accept') !== ok) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference ${ok ? 'accepted' : 'rejected'}`);
}

const note = (n: string | undefined): { note?: string } => (n === undefined ? {} : { note: n });
const u16le = (v: number): Uint8Array => bytes(v & 0xff, (v >>> 8) & 0xff);
const u32le = (v: number): Uint8Array => bytes(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, v >>> 24);

/** A canonical varU. */
function varU(v: number): Uint8Array {
  const out: number[] = [];
  let x = v;
  do {
    const b = x % 128;
    x = Math.floor(x / 128);
    out.push(x > 0 ? b | 0x80 : b);
  } while (x > 0);
  return Uint8Array.from(out);
}

// ------------------------------------------------------------------ refuse_plaintext (H.3)

export function refusePlaintextRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeRefusePlaintext(plain), WireErrorV2);
    check(name, expect, v.ok);
    let out: JsonObject | 'reject' = 'reject';
    if (v.ok) {
      const r = v.value;
      out = r.known && r.retryAfterMs !== undefined ? { reason: r.reason, known: true, retryAfterMs: r.retryAfterMs } : { reason: r.reason, known: r.known };
    }
    s.add({ case: name, in: { bytes: hex(plain) }, out, ...note(why) });
  };
  [0, 1, 2, 4, 5].forEach((r, i) => add(`rfp-a-${i + 1}`, 'accept', varU(r), `known reason ${r}, no field`));
  add('rfp-b-1', 'accept', concat(varU(3), varU(0)), 'rejoin_backoff, retryAfterMs 0');
  add('rfp-b-2', 'accept', concat(varU(3), varU(300)));
  add('rfp-b-3', 'accept', concat(varU(3), varU(0xffffffff)), 'retryAfterMs at the u32 maximum');
  add('rfp-c', 'reject', varU(3), 'rejoin_backoff without retryAfterMs');
  [0, 1, 2, 4, 5].forEach((r, i) => add(`rfp-d-${i + 1}`, 'reject', concat(varU(r), varU(300)), `reason ${r} with a retryAfterMs: bytes after a known reason`));
  add('rfp-e-1', 'reject', bytes(0x80, 0x00), 'a non-canonical reason');
  add('rfp-e-2', 'reject', concat(varU(3), bytes(0x80, 0x00)), 'a non-canonical retryAfterMs');
  add('rfp-f-1', 'reject', bytes(0x00, 0x00), 'a trailing byte after a known reason');
  add('rfp-f-2', 'reject', concat(varU(3), varU(1), bytes(0x00)), 'a trailing byte after rejoin_backoff');
  add('rfp-g-1', 'accept', bytes(0x06), 'the first unknown reason');
  add('rfp-g-2', 'accept', concat(varU(6), fill(5, () => 0xff)), 'an unknown reason ignores its tail');
  add('rfp-g-3', 'accept', concat(varU(0xffffffff), bytes(0x80)), 'an unknown reason at the u32 maximum, with a malformed tail');
  add('rfp-empty', 'reject', bytes(), 'no reason');
  add('rfp-truncated', 'reject', bytes(0x80), 'a truncated reason');
  return s;
}

// ------------------------------------------------------------------ addr_set (H.2)

const V4 = bytes(192, 0, 2, 1);
const V6 = concat(bytes(0x20, 0x01, 0x0d, 0xb8), fill(11, () => 0), bytes(1));
const addr = (family: number, ip: Uint8Array, port: number): Uint8Array => concat(bytes(family), ip, u16le(port));
const set = (...addrs: Uint8Array[]): Uint8Array => concat(bytes(addrs.length), ...addrs);

function addrJson(a: Addr): JsonObject {
  return { family: a.family, address: hex(a.bytes), port: a.port };
}

export function addrSetRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeAddrSet(b), WireErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? { addrSet: v.value.map(addrJson) } : 'reject', ...note(why) });
  };
  add('as-a-1', 'accept', set(addr(4, V4, 7777)));
  add('as-a-2', 'accept', set(addr(4, bytes(255, 255, 255, 255), 1)), 'the broadcast address and port 1: H.2 refuses only the unspecified one');
  add('as-b-1', 'accept', set(addr(6, V6, 65535)), 'port 65535');
  add('as-b-2', 'accept', set(addr(6, concat(bytes(0xfe, 0xc0), fill(14, () => 1)), 7777)), 'fec0::/10 is not link-local');
  add('as-c', 'accept', set(addr(4, V4, 7777), addr(6, V6, 7777)), 'both families, ascending, one port');
  add('as-d', 'reject', bytes(0), 'a count of 0');
  add('as-e', 'reject', set(addr(4, V4, 1), addr(6, V6, 1), addr(6, V6, 1)), 'a count of 3');
  add('as-f-1', 'reject', set(addr(5, V4, 1)), 'family 5');
  add('as-f-2', 'reject', set(addr(0, V4, 1)), 'family 0');
  add('as-g-1', 'reject', set(addr(4, V4, 1), addr(4, bytes(192, 0, 2, 2), 1)), 'a repeated family 4');
  add('as-g-2', 'reject', set(addr(6, V6, 1), addr(6, concat(V6.subarray(0, 15), bytes(2)), 1)), 'a repeated family 6');
  add('as-h', 'reject', set(addr(6, V6, 1), addr(4, V4, 1)), 'descending families');
  add('as-i', 'reject', set(addr(4, V4, 1), addr(6, V6, 2)), 'unequal ports');
  add('as-j-1', 'reject', set(addr(4, V4, 0)), 'port 0, family 4');
  add('as-j-2', 'reject', set(addr(6, V6, 0)), 'port 0, family 6');
  add('as-k-1', 'reject', set(addr(4, bytes(0, 0, 0, 0), 1)), 'the unspecified IPv4 address');
  add('as-k-2', 'reject', set(addr(6, fill(16, () => 0), 1)), 'the unspecified IPv6 address');
  add('as-l', 'reject', set(addr(6, concat(fill(10, () => 0), bytes(0xff, 0xff), V4), 1)), 'an IPv4-mapped family 6');
  add('as-m-1', 'reject', set(addr(6, concat(bytes(0xfe, 0x80), fill(13, () => 0), bytes(1)), 1)), 'a link-local family 6 (fe80::/10)');
  add('as-m-2', 'reject', set(addr(6, concat(bytes(0xfe, 0xbf), fill(13, () => 0), bytes(1)), 1)), 'the top of fe80::/10');
  add('as-n', 'reject', concat(bytes(1, 7), bytes(0xfe, 0x80), fill(13, () => 0), bytes(1), u32le(1), u16le(1)), 'family 7 never appears in an address set');
  add('as-o', 'reject', concat(set(addr(4, V4, 1)), bytes(0)), 'a trailing byte');
  add('as-p-1', 'reject', bytes(1, 4, 192, 0, 2), 'truncated inside the address');
  add('as-p-2', 'reject', bytes(), 'empty');
  return s;
}

// ------------------------------------------------------------------ client_token_v2 (P.12)

const ENTRY_SEALED = 512;

function ct2Entry(setBytes: Uint8Array, suite: number, keyId: number, key: number): Uint8Array {
  return concat(setBytes, bytes(suite), u32le(keyId), fill(12, (i) => 0x10 + i), fill(ENTRY_SEALED, (i) => (i * 7) & 0xff), fill(32, (i) => (key + i) & 0xff));
}

function ct2(protocolId: number, n: number, entries: readonly Uint8Array[]): Uint8Array {
  return concat(u32le(protocolId), u32le(1_700_000_000), bytes(n), ...entries);
}

export function clientTokenV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeClientToken(b, PROTOCOL_ID_V2), ClientTokenError);
    check(name, expect, v.ok);
    let out: JsonObject | 'reject' = 'reject';
    if (v.ok) {
      out = {
        protocolId: v.value.protocolId,
        expiresAt: v.value.expiresAt,
        entries: v.value.entries.map((e) => ({ addrSet: e.addrSet.map(addrJson), suite: e.suite, keyId: e.keyId, nonce: hex(e.nonce), sealedToken: hex(e.sealedToken), K_tok: hex(e.kTok) })),
      };
    }
    const code = v.ok ? undefined : (v.error as ClientTokenError).code;
    s.add({ case: name, in: { bytes: hex(b) }, out, ...note(code === undefined ? why : why === undefined ? code : `${code}: ${why}`) });
  };
  const one = (last: number): Uint8Array => set(addr(4, bytes(192, 0, 2, last), 7777));
  add('ct2-a-1', 'accept', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 2, 9, 0x11)]));
  add('ct2-a-2', 'accept', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(set(addr(4, V4, 7777), addr(6, V6, 7777)), 1, 0xffffffff, 0x22)]), 'suite 1, keyId at its maximum, both families');
  add('ct2-a-3', 'accept', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(9), 2, 0, 0x33)]), 'keyId 0');
  add('ct2-b', 'accept', ct2(PROTOCOL_ID_V2, 4, [1, 2, 3, 4].map((i) => ct2Entry(one(i), 1 + (i % 2), i, i * 0x10))), 'four entries, the backend order kept');
  add('ct2-c', 'reject', ct2(PROTOCOL_ID_V2, 0, []), 'n = 0');
  add('ct2-d', 'reject', ct2(PROTOCOL_ID_V2, 5, [1, 2, 3, 4, 5].map((i) => ct2Entry(one(i), 2, i, i * 0x10))), 'n = 5');
  add('ct2-e-1', 'reject', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 0, 9, 0x11)]), 'suite 0');
  add('ct2-e-2', 'reject', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 3, 9, 0x11)]), 'suite 3');
  add('ct2-e-3', 'reject', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 255, 9, 0x11)]), 'suite 255');
  add('ct2-f-1', 'reject', ct2(PROTOCOL_ID_V2, 2, [ct2Entry(one(1), 2, 1, 0x11), ct2Entry(one(1), 2, 2, 0x22)]), 'equal address sets');
  add('ct2-f-2', 'reject', ct2(PROTOCOL_ID_V2, 2, [ct2Entry(one(1), 2, 1, 0x11), ct2Entry(set(addr(4, bytes(192, 0, 2, 1), 7777), addr(6, V6, 7777)), 2, 2, 0x22)]), 'sets sharing one address');
  add('ct2-g', 'reject', ct2(PROTOCOL_ID_V2, 2, [ct2Entry(one(1), 2, 1, 0x11), ct2Entry(one(2), 2, 2, 0x11)]), 'a duplicate K_tok');
  add('ct2-h', 'reject', ct2(0x4d500001, 1, [ct2Entry(one(1), 2, 9, 0x11)]), 'a protocolId the decoder does not implement (v1)');
  add('ct2-i', 'reject', concat(ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 2, 9, 0x11)]), bytes(0)), 'a trailing byte');
  const full = ct2(PROTOCOL_ID_V2, 1, [ct2Entry(one(1), 2, 9, 0x11)]);
  add('ct2-j-1', 'reject', full.subarray(0, full.length - 1), 'truncated inside K_tok');
  add('ct2-j-2', 'reject', full.subarray(0, 8), 'truncated before the count');
  add('ct2-k', 'reject', ct2(PROTOCOL_ID_V2, 1, [ct2Entry(set(addr(4, bytes(0, 0, 0, 0), 1)), 2, 9, 0x11)]), 'a malformed address set');
  return s;
}

// ------------------------------------------------------------------ short_header (P.3)

const CID = bytes(1, 2, 3, 4, 5, 6, 7, 8);
const shortBytes = (byte0: number, low: number, tail: number): Uint8Array => concat(bytes(byte0), CID, u16le(low), fill(tail, (i) => 0xe0 + (i % 16)));

export function shortHeaderRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, profile: 0 | 1, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => readShortHeader(b, profile), WireErrorV2);
    check(name, expect, v.ok);
    s.add({
      case: name,
      in: { profile: profile === 0 ? 'sealed' : 'transport_secured', bytes: hex(b) },
      out: v.ok ? { byte0: v.value.byte0, cid: hex(v.value.cid), counterLow: v.value.counterLow } : 'reject',
      ...note(why),
    });
  };
  add('sh-a', 'accept', 0, shortBytes(0x40, 0x1234, 16 + 6), 'Data, phase 0');
  add('sh-b', 'accept', 0, shortBytes(0x41, 0x1234, 16 + 6), 'Data, phase 1');
  add('sh-c-1', 'accept', 0, shortBytes(0x42, 7, 16 + 1), 'Disconnect, phase 0');
  add('sh-c-2', 'accept', 0, shortBytes(0x43, 7, 16 + 1), 'Disconnect, phase 1');
  add('sh-d-1', 'accept', 0, shortBytes(0x44, 1, 16), 'a reserved byte 0, raw: the state gate judges it');
  add('sh-d-2', 'accept', 1, shortBytes(0x00, 1, 0), 'byte 0 of 0, raw');
  add('sh-e-1', 'accept', 0, shortBytes(0x40, 0, 16), 'sealed at the 27-byte floor');
  add('sh-e-2', 'reject', 0, shortBytes(0x40, 0, 15), 'sealed at 26 bytes');
  add('sh-f-1', 'accept', 1, shortBytes(0x40, 0, 0), 'transport-secured at the 11-byte floor');
  add('sh-f-2', 'reject', 1, shortBytes(0x40, 0, 0).subarray(0, 10), 'transport-secured at 10 bytes');
  add('sh-g-1', 'accept', 0, shortBytes(0x40, 0, 1200 - 11), 'MAX_DATAGRAM');
  add('sh-g-2', 'reject', 0, shortBytes(0x40, 0, 1201 - 11), 'one over MAX_DATAGRAM');
  add('sh-g-3', 'reject', 1, shortBytes(0x40, 0, 1201 - 11), 'one over MAX_DATAGRAM, transport-secured');
  add('sh-h-1', 'accept', 0, shortBytes(0x40, 0xffff, 16), 'phase 0 at counterLow 0xffff, before a wrap');
  add('sh-h-2', 'accept', 0, shortBytes(0x41, 0x0000, 16), 'phase 1 at counterLow 0: the wrap and the key-phase change together');
  add('sh-empty', 'reject', 1, bytes(), 'empty');
  return s;
}

// ------------------------------------------------------------------ counter_reconstruct (P.10)

const LIMIT = 2n ** 53n;

export function counterReconstructRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, highest: bigint, low: number, why?: string): void => {
    if (omitted(name)) return;
    if (highest < 0n || highest >= LIMIT || low < 0 || low > 0xffff) throw new GeneratorError('bad_value', `${name}: outside the domain`);
    const v = verdict(() => reconstructCounter(low, Number(highest)), WireErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: { highest: u64(highest), low }, out: v.ok ? { counter: u64(v.value) } : 'reject', ...note(why) });
  };
  // e = H + 1 = 0x30000 + 0x8000: the candidate c is congruent to low in (e − 2^15, e + 2^15].
  const H = 0x37fffn;
  add('rc-a-1', 'accept', H, 0x0000, 'c + 2^15 = e: moves up by 2^16');
  add('rc-a-2', 'accept', H, 0x0001, 'c + 2^15 = e + 1: stays');
  add('rc-b-1', 'accept', H, 0xffff, 'c = e + 2^15 − 1 above e mod 2^16: stays below');
  add('rc-b-2', 'accept', 0x30000n, 0x8001, 'c = e + 2^15: stays');
  add('rc-b-3', 'accept', 0x30000n, 0x8002, 'c = e + 2^15 + 1: moves down by 2^16');
  add('rc-c-1', 'accept', 0x1fffen, 0x0000, 'the 2^16 wrap forward');
  add('rc-c-2', 'accept', 0xabcdfff0n, 0x0010, 'the 2^16 wrap forward, high in the range');
  add('rc-d-1', 'accept', 0x20005n, 0xfffe, 'back across the wrap');
  add('rc-d-2', 'accept', 0xabce0004n, 0xfff0, 'back across the wrap, high in the range');
  add('rc-e-1', 'accept', 0n, 0xffff, 'near 0 the lower alias does not exist: stays above e + 2^15');
  add('rc-e-2', 'accept', 0n, 0x0001, 'from the first committed counter');
  add('rc-f-1', 'accept', LIMIT - 2n, 0xffff, '2^53 − 1, the last counter');
  add('rc-f-2', 'reject', LIMIT - 2n, 0x0000, 'a result of 2^53: IGNORE (counter)');
  add('rc-f-3', 'reject', LIMIT - 1n, 0x0001, 'H at 2^53 − 1: every result is past the limit');
  add('rc-g-1', 'accept', 2n ** 52n + 5n, 0x0003, 'past 2^52, where the reference switches arithmetic');
  add('rc-g-2', 'accept', 2n ** 52n - 1n, 0x0000, 'H at 2^52 − 1, the last on the Number path: the result crosses 2^52');
  return s;
}

// ------------------------------------------------------------------ disconnect (P.11)

type Received = ReturnType<typeof decodeClosePlaintext>;

function closeJson(c: Received): JsonObject {
  if (c.reason === 'close_malformed') return c.code === null ? { class: 'malformed' } : { class: 'malformed', code: c.code };
  if (c.reason === 'generic') return { class: 'unknown', code: c.code };
  if ((c.reason === 'protocol_violation' && c.cause === 'generic') || (c.reason === 'exhausted' && c.which === 'generic')) return { class: 'generic_subcode', code: CLOSE_CODES[c.reason] };
  const code = CLOSE_CODES[c.reason];
  switch (c.reason) {
    case 'protocol_violation':
      return { class: 'reason', code, field: FATAL_CAUSES.indexOf(c.cause as (typeof FATAL_CAUSES)[number]) };
    case 'exhausted':
      return { class: 'reason', code, field: c.which as number };
    case 'too_slow':
      return { class: 'reason', code, field: c.retryAfterMs };
    case 'application':
      return { class: 'reason', code, field: c.appCode };
    default:
      return { class: 'reason', code };
  }
}

const SERVER_ONLY = new Set([3, 8, 9, 10, 12, 13, 15, 16, 18, 19]);
const CLIENT_ONLY = new Set([11, 17]);
const FIELD: ReadonlyMap<number, number> = new Map([
  [2, 12],
  [6, 4],
  [8, 300],
  [14, 7],
]);

export function disconnectRecords(): RecordSet {
  const s = new RecordSet();
  // The class PROTOCOL v2 P.11 gives each case: the reference must agree before a row is written.
  const expected = (name: string): string => (name.startsWith('dc-a-') || name.startsWith('dc-g-') ? 'reason' : name.startsWith('dc-b-') ? 'unknown' : name.startsWith('dc-f-') ? 'generic_subcode' : 'malformed');
  const add = (name: string, receiver: 'server' | 'client', plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const out = closeJson(decodeClosePlaintext(plain, receiver));
    if (out['class'] !== expected(name)) throw new GeneratorError('unexpected_verdict', `${name}: built as ${expected(name)}, the reference read ${String(out['class'])}`);
    s.add({ case: name, in: { receiver, bytes: hex(plain) }, out, ...note(why) });
  };
  for (let code = 0; code <= 19; code++) {
    // Each known reason to a receiver its sender's role may send it to.
    const receiver = SERVER_ONLY.has(code) ? 'client' : 'server';
    const field = FIELD.get(code);
    add(`dc-a-${code + 1}`, receiver, field === undefined ? varU(code) : concat(varU(code), varU(field)), `reason ${code}`);
  }
  add('dc-b-1', 'server', concat(varU(20), bytes(0xff, 0xff)), 'an unknown reason with a tail');
  add('dc-b-2', 'client', concat(varU(0xffffffff), bytes(0x80)), 'an unknown reason at the u32 maximum, a malformed tail ignored');
  add('dc-c-1', 'server', varU(2), 'protocol_violation with its cause missing');
  add('dc-c-2', 'server', bytes(0x00, 0x00), 'closed with a trailing byte');
  add('dc-c-3', 'server', concat(varU(2), bytes(0x80, 0x00)), 'a non-canonical cause');
  add('dc-c-4', 'client', concat(varU(8), varU(300), bytes(0)), 'too_slow with a trailing byte');
  add('dc-c-5', 'server', concat(varU(14)), 'application with its code missing');
  add('dc-d-1', 'server', bytes(), 'an empty plaintext');
  add('dc-d-2', 'client', bytes(0x80), 'an unreadable reason');
  [...SERVER_ONLY].forEach((code, i) => add(`dc-e-${i + 1}`, 'server', FIELD.has(code) ? concat(varU(code), varU(FIELD.get(code)!)) : varU(code), `reason ${code} is the server's: a client never sends it`));
  [...CLIENT_ONLY].forEach((code, i) => add(`dc-e-${SERVER_ONLY.size + i + 1}`, 'client', varU(code), `reason ${code} is the client's: a server never sends it`));
  add('dc-f-1', 'server', concat(varU(2), varU(FATAL_CAUSES.length)), 'an unknown cause: a generic protocol_violation');
  add('dc-f-2', 'server', concat(varU(6), varU(5)), 'an unknown which: a generic exhausted');
  add('dc-g-1', 'client', varU(18), 'session_cost');
  add('dc-g-2', 'client', varU(19), 'client_cost');
  return s;
}

// ------------------------------------------------------------------ the handshake packets (H.3)

const CR_HEAD = (protocolId: number, cookieTag: number, cookieByte: number): Uint8Array =>
  concat(bytes(0x50), u32le(protocolId), u32le(7), u32le(1_700_000_000), fill(12, (i) => 0x0c + i), fill(32, (i) => 0xc1 ^ i), fill(32, (i) => 0xc5 ^ i), bytes(cookieTag), fill(16, () => cookieByte), fill(512, (i) => (i * 13) & 0xff));

/** A ConnectRequest padded to `hs`, its byte at `at` (if any) set to `v`. */
function crBytes(hs: number, protocolId = PROTOCOL_ID_V2, cookieTag = 0, cookieByte = 0, at?: number, v?: number): Uint8Array {
  const out = new Uint8Array(hs);
  const head = CR_HEAD(protocolId, cookieTag, cookieByte);
  out.set(head.subarray(0, Math.min(head.length, hs)));
  if (at !== undefined && v !== undefined) out[at] = v;
  return out;
}

export function connectRequestV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, profile: 0 | 1, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const c = decodeConnectRequestV2(b, hsBytes(profile));
      if (c.protocolId !== PROTOCOL_ID_V2) throw new WireErrorV2('bad_field', 'protocolId');
      return c;
    }, WireErrorV2);
    check(name, expect, v.ok);
    const out: JsonObject | 'reject' = v.ok
      ? { protocolId: v.value.protocolId, keyId: v.value.keyId, expiresAt: v.value.expiresAt, nonce: hex(v.value.nonce), client_random: hex(v.value.clientRandom), client_share: hex(v.value.clientShare), cookieTag: v.value.cookieTag, cookie: hex(v.value.cookie), sealedToken: hex(v.value.sealedToken) }
      : 'reject';
    s.add({ case: name, in: { profile: profile === 0 ? 'sealed' : 'transport_secured', bytes: hex(b) }, out, ...note(why) });
  };
  add('cr2-a-1', 'accept', 0, crBytes(1200), 'sealed, no cookie');
  add('cr2-a-2', 'accept', 0, crBytes(1200, PROTOCOL_ID_V2, 1, 0xcc), 'sealed, cookie tag 1');
  add('cr2-a-3', 'accept', 0, crBytes(1200, PROTOCOL_ID_V2, 255, 0x00), 'cookie tag 255 with a zero cookie');
  add('cr2-b-1', 'accept', 1, crBytes(1148), 'transport-secured, HS_WT');
  add('cr2-b-2', 'accept', 1, crBytes(1148, PROTOCOL_ID_V2, 7, 0xcc), 'transport-secured with a cookie');
  add('cr2-c-1', 'reject', 0, crBytes(1199), '1199 bytes');
  add('cr2-c-2', 'reject', 1, crBytes(1147), 'HS_WT minus 1');
  add('cr2-d-1', 'reject', 0, crBytes(1201), '1201 bytes');
  add('cr2-d-2', 'reject', 1, crBytes(1149), 'HS_WT plus 1');
  add('cr2-e-1', 'reject', 0, crBytes(1200, PROTOCOL_ID_V2, 0, 0, 1199, 1), 'a non-zero last padding byte');
  add('cr2-e-2', 'reject', 0, crBytes(1200, PROTOCOL_ID_V2, 0, 0, 618, 0x80), 'a non-zero first padding byte');
  add('cr2-f', 'reject', 0, crBytes(1200, PROTOCOL_ID_V2, 0, 0xcc), 'cookie tag 0 with non-zero cookie bytes');
  add('cr2-g-1', 'reject', 0, crBytes(1200, 0x4d500001), 'a v1 protocolId');
  add('cr2-g-2', 'reject', 0, crBytes(1200, 0x4d510002), 'another application');
  add('cr2-h-1', 'reject', 0, crBytes(1148), 'HS_WT on a sealed listener');
  add('cr2-h-2', 'reject', 1, crBytes(1200), 'HS_UDP on a transport-secured listener');
  add('cr2-type', 'reject', 0, crBytes(1200, PROTOCOL_ID_V2, 0, 0, 0, 0x51), 'another type byte');
  return s;
}

const cyBytes = (tag: number, extra: Uint8Array = bytes()): Uint8Array => concat(bytes(0x51), u32le(PROTOCOL_ID_V2), fill(32, (i) => 0xc1 ^ i), bytes(tag), fill(16, (i) => 0xcc ^ i), extra);

export function cookieReplyRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeCookieReply(b), WireErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: { bytes: hex(b) }, out: v.ok ? { protocolId: v.value.protocolId, client_random: hex(v.value.clientRandom), cookieTag: v.value.cookieTag, cookie: hex(v.value.cookie) } : 'reject', ...note(why) });
  };
  [1, 2, 127, 128, 254, 255].forEach((t, i) => add(`cy-a-${i + 1}`, 'accept', cyBytes(t), `cookie tag ${t}`));
  add('cy-a-7', 'accept', concat(bytes(0x51), u32le(0x4d500001), cyBytes(1).subarray(5)), 'a protocolId is exposed, not judged: H.7 names no client check here');
  add('cy-b', 'reject', cyBytes(0), 'cookie tag 0 names no period');
  add('cy-c-1', 'reject', cyBytes(1, bytes(0)), 'a trailing byte');
  add('cy-c-2', 'reject', cyBytes(1, fill(1146, () => 0)), 'padded to MAX_DATAGRAM');
  add('cy-d-1', 'reject', cyBytes(1).subarray(0, 53), 'truncated by one byte');
  add('cy-d-2', 'reject', cyBytes(1).subarray(0, 5), 'only the header');
  add('cy-d-3', 'reject', bytes(), 'empty');
  add('cy-e-1', 'reject', concat(bytes(0x52), cyBytes(1).subarray(1)), 'a Challenge type byte');
  add('cy-e-2', 'reject', concat(bytes(0x50), cyBytes(1).subarray(1)), 'a ConnectRequest type byte');
  add('cy-e-3', 'reject', concat(bytes(0x01), cyBytes(1).subarray(1)), 'a v1 type byte');
  return s;
}

const chHead = (blob: number, blobLenBytes?: Uint8Array): Uint8Array =>
  concat(bytes(0x52), u32le(PROTOCOL_ID_V2), CID, fill(32, (i) => 0xc1 ^ i), bytes(1), fill(16, (i) => 0xcc ^ i), fill(32, (i) => 0x5a ^ i), fill(32, (i) => 0x55 ^ i), blobLenBytes ?? varU(blob), fill(blob, (i) => (0xb1 + i) & 0xff));

export function challengeRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeChallenge(b), WireErrorV2);
    check(name, expect, v.ok);
    const c = v.ok ? v.value : undefined;
    s.add({
      case: name,
      in: { bytes: hex(b) },
      out: c === undefined ? 'reject' : { protocolId: c.protocolId, cid: hex(c.cid), client_random: hex(c.clientRandom), cookieTag: c.cookieTag, cookie: hex(c.cookie), server_random: hex(c.serverRandom), server_share: hex(c.serverShare), blob: hex(c.blob), sealed: hex(c.sealed) },
      ...note(why),
    });
  };
  const tag = fill(16, (i) => 0x70 + i);
  add('ch-a-1', 'accept', concat(chHead(1), tag), 'a 1-byte blob and only the tag');
  add('ch-a-2', 'accept', concat(chHead(127), fill(40, () => 0), tag), 'the 1-byte length boundary');
  add('ch-a-3', 'accept', concat(chHead(128), tag), 'a 2-byte blob length');
  add('ch-b-1', 'accept', concat(chHead(455), tag), 'MAX_BLOB');
  add('ch-b-2', 'accept', concat(chHead(455), fill(1200 - chHead(455).length - 16, () => 0), tag), 'MAX_BLOB padded to MAX_DATAGRAM');
  add('ch-c-1', 'reject', concat(chHead(456), tag), 'MAX_BLOB plus 1');
  add('ch-c-2', 'reject', concat(chHead(0, varU(1000)), fill(1000, () => 0xb1), tag), 'a 1000-byte blob');
  add('ch-d', 'reject', concat(chHead(0), tag), 'an empty blob');
  add('ch-e-1', 'reject', concat(chHead(1), fill(15, () => 0x70)), 'one byte short of a tag');
  add('ch-e-2', 'reject', chHead(1), 'no tag');
  add('ch-e-3', 'reject', chHead(1).subarray(0, 100), 'truncated inside server_random');
  add('ch-f', 'reject', concat(chHead(455), fill(1201 - chHead(455).length - 16, () => 0), tag), 'one over MAX_DATAGRAM');
  add('ch-g-1', 'reject', concat(bytes(0x51), concat(chHead(1), tag).subarray(1)), 'a CookieReply type byte');
  add('ch-g-2', 'reject', concat(bytes(0x53), concat(chHead(1), tag).subarray(1)), 'a ChallengeResponse type byte');
  add('ch-h', 'reject', concat(chHead(0, bytes(0x81, 0x00)), tag), 'a non-canonical blob length');
  add('ch-i', 'accept', concat(chHead(2), fill(500, (i) => i & 0xff)), 'a long ciphertext: its size against the request is judged after it opens');
  return s;
}

const csBytes = (blob: number, counter: bigint, tagLen = 16, blobLenBytes?: Uint8Array): Uint8Array =>
  concat(bytes(0x53), u32le(PROTOCOL_ID_V2), CID, blobLenBytes ?? varU(blob), fill(blob, (i) => (0xb1 + i) & 0xff), u32le(Number(counter & 0xffffffffn)), u32le(Number(counter >> 32n)), fill(tagLen, (i) => 0x70 + i));

export function challengeResponseRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      const c = decodeChallengeResponse(b);
      if (c.counter >= LIMIT) throw new WireErrorV2('counter', 'a counter at or above 2^53');
      return c;
    }, WireErrorV2);
    check(name, expect, v.ok);
    const c = v.ok ? v.value : undefined;
    s.add({ case: name, in: { bytes: hex(b) }, out: c === undefined ? 'reject' : { protocolId: c.protocolId, cid: hex(c.cid), blob: hex(c.blob), counter: u64(c.counter), tag: hex(c.tag) }, ...note(why) });
  };
  add('cs-a-1', 'accept', csBytes(1, 0n), 'a 1-byte blob, counter 0');
  add('cs-a-2', 'accept', csBytes(128, 1n), 'a 2-byte blob length');
  add('cs-a-3', 'accept', csBytes(40, 0x1234_5678_9an), 'a counter above 2^32');
  add('cs-b', 'accept', csBytes(455, 7n), 'MAX_BLOB');
  add('cs-c-1', 'reject', csBytes(456, 7n), 'MAX_BLOB plus 1');
  add('cs-c-2', 'reject', csBytes(0, 7n), 'an empty blob');
  add('cs-c-3', 'reject', csBytes(0, 7n, 16, bytes(0x81, 0x00)), 'a non-canonical blob length');
  add('cs-d-1', 'reject', concat(csBytes(1, 0n), bytes(0)), 'a trailing byte');
  add('cs-d-2', 'reject', concat(csBytes(1, 0n), fill(100, () => 0)), 'zero bytes after the tag');
  add('cs-e-1', 'accept', csBytes(1, LIMIT - 1n), 'counter 2^53 minus 1');
  add('cs-e-2', 'reject', csBytes(1, LIMIT), 'counter 2^53: IGNORE (counter) at step 1');
  add('cs-e-3', 'reject', csBytes(1, 2n ** 64n - 1n), 'counter 2^64 minus 1');
  add('cs-f-1', 'reject', csBytes(1, 0n, 15), 'one byte short of a tag');
  add('cs-f-2', 'reject', csBytes(1, 0n, 0).subarray(0, 18), 'truncated inside the counter');
  add('cs-g', 'reject', concat(csBytes(455, 0n), fill(1201 - csBytes(455, 0n).length, () => 0)), 'over MAX_DATAGRAM');
  add('cs-type', 'reject', concat(bytes(0x52), csBytes(1, 0n).subarray(1)), 'a Challenge type byte');
  return s;
}

const rfBytes = (sealedLen: number): Uint8Array => concat(bytes(0x54), u32le(PROTOCOL_ID_V2), fill(32, (i) => 0xc1 ^ i), bytes(1), fill(16, (i) => 0xcc ^ i), fill(32, (i) => 0x5a ^ i), fill(sealedLen, (i) => 0x70 + (i % 64)));

export function refuseRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, b: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeRefuse(b), WireErrorV2);
    check(name, expect, v.ok);
    const c = v.ok ? v.value : undefined;
    s.add({ case: name, in: { bytes: hex(b) }, out: c === undefined ? 'reject' : { protocolId: c.protocolId, client_random: hex(c.clientRandom), cookieTag: c.cookieTag, cookie: hex(c.cookie), server_random: hex(c.serverRandom), sealed: hex(c.sealed) }, ...note(why) });
  };
  [17, 18, 22].forEach((n, i) => add(`rf-a-${i + 1}`, 'accept', rfBytes(n), `a ${n - 16}-byte reason ciphertext and its tag`));
  add('rf-a-4', 'accept', concat(rfBytes(17).subarray(0, 37), bytes(0), rfBytes(17).subarray(38)), 'cookie tag 0: exposed, not judged by the decoder');
  add('rf-b', 'accept', rfBytes(16), 'only the tag: it decodes, and its empty plaintext is judged after it opens (refuse_malformed)');
  add('rf-c-1', 'reject', rfBytes(15), 'one byte short of a tag');
  add('rf-c-2', 'reject', rfBytes(0), 'no tag');
  add('rf-c-3', 'reject', rfBytes(0).subarray(0, 40), 'truncated inside the cookie');
  add('rf-d-1', 'accept', rfBytes(1200 - 86), 'MAX_DATAGRAM');
  add('rf-d-2', 'reject', rfBytes(1201 - 86), 'one over MAX_DATAGRAM');
  add('rf-e-1', 'reject', concat(bytes(0x53), rfBytes(17).subarray(1)), 'a ChallengeResponse type byte');
  add('rf-e-2', 'reject', concat(bytes(0x55), rfBytes(17).subarray(1)), 'a reserved type byte');
  add('rf-e-3', 'reject', bytes(), 'empty');
  [20, 40, 80].forEach((n, i) => add(`rf-f-${i + 1}`, 'accept', rfBytes(n), `a ${n}-byte sealed tail`));
  return s;
}

// ------------------------------------------------------------------ token_v2 (H.3 token AEAD, P.12 plaintext)

const TOKEN_PLAIN = 496;
const EPOCH_KEY = fill(32, (i) => 0x40 + i);
const TOKEN_NONCE = fill(12, (i) => 0x20 + i);

function tokenPlain(o: { suite?: number; set?: Uint8Array; userData?: Uint8Array; tail?: Uint8Array; length?: number } = {}): Uint8Array {
  const userData = o.userData ?? fill(5, (i) => 0x61 + i);
  const body = concat(bytes(o.suite ?? 2), o.set ?? set(addr(4, V4, 7777)), fill(32, (i) => 0x90 + i), fill(16, (i) => 0xa0 + i), fill(32, (i) => 0xb0 + i), fill(32, (i) => 0xc0 + i), varU(userData.length), userData, o.tail ?? bytes());
  const out = new Uint8Array(o.length ?? TOKEN_PLAIN);
  out.set(body.subarray(0, Math.min(body.length, out.length)));
  return out;
}

function tokenJson(t: TokenV2Plaintext): JsonObject {
  return { suite: t.suite, addrSet: t.addrSet.map(addrJson), K_tok: hex(t.kTok), allocationId: hex(t.allocationId), playerId: hex(t.playerId), simId: hex(t.simId), userData: hex(t.userData) };
}

export function tokenV2Records(): RecordSet {
  const s = new RecordSet();
  const decode = (name: string, expect: Expect, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeTokenV2Plaintext(plain), TokenV2Error);
    check(name, expect, v.ok);
    s.add({ case: name, in: { op: 'decode', bytes: hex(plain) }, out: v.ok ? tokenJson(v.value) : 'reject', ...note(why) });
  };
  const params = { protocolId: PROTOCOL_ID_V2, keyId: 9, expiresAt: 1_700_000_000 };
  const seal = (name: string, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const sealed = sealTokenV2(EPOCH_KEY, TOKEN_NONCE, params.protocolId, params.keyId, params.expiresAt, plain);
    if (sealed.length !== 512) throw new GeneratorError('unexpected_verdict', `${name}: a sealed token of ${sealed.length} bytes`);
    s.add({ case: name, in: { op: 'seal', epochKey: hex(EPOCH_KEY), nonce: hex(TOKEN_NONCE), ...params, plaintext: hex(plain) }, out: { sealedToken: hex(sealed) }, ...note(why) });
  };
  // An open row carries the plaintext it was sealed from, so the Rust runner can reseal under the
  // row's parameters: it opens exactly when that reseal is the row's sealed token.
  const open = (name: string, expect: Expect, p: { protocolId: number; keyId: number; expiresAt: number }, sealed: Uint8Array, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const opened = openTokenV2(EPOCH_KEY, TOKEN_NONCE, p.protocolId, p.keyId, p.expiresAt, sealed);
    check(name, expect, opened !== null);
    s.add({ case: name, in: { op: 'open', epochKey: hex(EPOCH_KEY), nonce: hex(TOKEN_NONCE), ...p, sealedToken: hex(sealed), plaintext: hex(plain) }, out: opened === null ? 'reject' : { plaintext: hex(opened) }, ...note(why) });
  };
  decode('tk2-a-1', 'accept', tokenPlain(), 'one family, 5 bytes of userData');
  decode('tk2-a-2', 'accept', tokenPlain({ set: set(addr(4, V4, 7777), addr(6, V6, 7777)), userData: fill(256, (i) => i) }), 'both families and 256 bytes of userData: the largest plaintext, 398 bytes');
  decode('tk2-a-3', 'accept', tokenPlain({ userData: bytes() }), 'empty userData');
  decode('tk2-b-1', 'accept', tokenPlain({ suite: 0 }), 'suite 0 decodes; H.7 step 12 refuses it (unknown_suite)');
  decode('tk2-b-2', 'accept', tokenPlain({ suite: 3 }), 'suite 3 decodes; H.7 step 12 refuses it (unknown_suite)');
  decode('tk2-b-3', 'accept', tokenPlain({ suite: 1 }), 'suite 1');
  decode('tk2-c-1', 'reject', tokenPlain({ userData: fill(257, () => 1) }), 'userData of 257 bytes');
  decode('tk2-c-2', 'reject', tokenPlain({ tail: bytes(0, 0, 1) }), 'a non-zero padding byte');
  const lastPad = tokenPlain();
  lastPad[TOKEN_PLAIN - 1] = 0x80;
  decode('tk2-c-3', 'reject', lastPad, 'a non-zero last padding byte');
  decode('tk2-c-4', 'reject', tokenPlain({ set: set(addr(4, bytes(0, 0, 0, 0), 1)) }), 'a malformed address set');
  decode('tk2-c-5', 'reject', tokenPlain({ length: TOKEN_PLAIN - 1 }), 'a plaintext of 495 bytes');
  decode('tk2-c-6', 'reject', tokenPlain({ length: TOKEN_PLAIN + 1 }), 'a plaintext of 497 bytes');
  decode('tk2-c-7', 'reject', tokenPlain({ set: bytes(0) }), 'an empty address set');
  seal('tk2-d-1', tokenPlain(), 'the sealed length is TOKEN_SEALED whatever the plaintext holds');
  seal('tk2-d-2', tokenPlain({ set: set(addr(4, V4, 7777), addr(6, V6, 7777)), userData: fill(256, (i) => i) }), 'the largest plaintext, the same sealed length');
  const plain = tokenPlain();
  const sealed = sealTokenV2(EPOCH_KEY, TOKEN_NONCE, params.protocolId, params.keyId, params.expiresAt, plain);
  open('tk2-e', 'accept', params, sealed, plain, 'opens under its own AAD');
  open('tk2-f-1', 'reject', { ...params, protocolId: params.protocolId ^ 1 }, sealed, plain, 'protocolId flipped in the AAD');
  open('tk2-f-2', 'reject', { ...params, keyId: params.keyId ^ 1 }, sealed, plain, 'keyId flipped in the AAD');
  open('tk2-f-3', 'reject', { ...params, expiresAt: params.expiresAt ^ 1 }, sealed, plain, 'expiresAt flipped in the AAD');
  const flipped = sealed.slice();
  flipped[100] = flipped[100]! ^ 1;
  open('tk2-g', 'reject', params, flipped, plain, 'a ciphertext byte flipped');
  return s;
}

// ------------------------------------------------------------------ blob (H.3)

const BLOB_KEY = fill(32, (i) => 0x30 + i);

function blobPlain(o: { version?: number; source?: Uint8Array; userData?: Uint8Array; issuedAt?: bigint; tail?: Uint8Array } = {}): Uint8Array {
  const userData = o.userData ?? fill(3, (i) => 0x75 + i);
  const issued = o.issuedAt ?? 123_456_789n;
  return concat(bytes(o.version ?? 1), CID, fill(32, (i) => 0x10 + i), fill(32, (i) => 0x50 + i), u32le(9), fill(12, (i) => 0x20 + i), u32le(Number(issued & 0xffffffffn)), u32le(Number(issued >> 32n)), o.source ?? addr(4, V4, 40000), fill(16, (i) => 0xa0 + i), fill(32, (i) => 0xb0 + i), u32le(1_700_000_000), varU(userData.length), userData, o.tail ?? bytes());
}

function blobJson(b: BlobPlaintext): JsonObject {
  return { version: 1, cid: hex(b.cid), c2sSecret: hex(b.c2sSecret), s2cSecret: hex(b.s2cSecret), keyId: b.keyId, nonce: hex(b.nonce), issuedAt: u64(b.issuedAt), source: hex(encodeAddr(b.source)), allocationId: hex(b.allocationId), playerId: hex(b.playerId), expiresAt: b.expiresAt, userData: hex(b.userData) };
}

export function blobRecords(): RecordSet {
  const s = new RecordSet();
  const decode = (name: string, expect: Expect, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => decodeBlobPlaintext(plain), WireErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: { op: 'decode', bytes: hex(plain) }, out: v.ok ? blobJson(v.value) : 'reject', ...note(why) });
  };
  const seal = (name: string, tag: number, counter: bigint, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const blob = sealBlob(BLOB_KEY, PROTOCOL_ID_V2, tag, counter, decodeBlobPlaintext(plain));
    s.add({ case: name, in: { op: 'seal', blobKey: hex(BLOB_KEY), protocolId: PROTOCOL_ID_V2, blobKeyTag: tag, blobCounter: u64(counter), plaintext: hex(plain) }, out: { blob: hex(blob) }, ...note(why) });
  };
  const open = (name: string, expect: Expect, protocolId: number, blob: Uint8Array, plain: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const opened = openBlob(BLOB_KEY, protocolId, blob);
    check(name, expect, opened !== null);
    s.add({ case: name, in: { op: 'open', blobKey: hex(BLOB_KEY), protocolId, blob: hex(blob), plaintext: hex(plain) }, out: opened === null ? 'reject' : { plaintext: hex(opened) }, ...note(why) });
  };
  const ll = concat(bytes(7, 0xfe, 0x80), fill(13, () => 0), bytes(1), u32le(3), u16le(40000));
  decode('bl-a-1', 'accept', blobPlain(), 'a family 4 source');
  decode('bl-a-2', 'accept', blobPlain({ source: addr(6, V6, 40000) }), 'a family 6 source');
  decode('bl-a-3', 'accept', blobPlain({ source: ll, userData: fill(256, (i) => i) }), 'a family 7 source and 256 bytes of userData: the 430-byte maximum');
  decode('bl-a-4', 'accept', blobPlain({ userData: bytes() }), 'empty userData');
  decode('bl-b-1', 'reject', blobPlain({ version: 0 }), 'version 0');
  decode('bl-b-2', 'reject', blobPlain({ version: 2 }), 'version 2');
  decode('bl-b-3', 'reject', blobPlain({ source: addr(4, bytes(0, 0, 0, 0), 1) }), 'an unspecified source');
  decode('bl-b-4', 'reject', blobPlain({ tail: bytes(0) }), 'a trailing byte');
  decode('bl-b-5', 'reject', blobPlain({ userData: fill(257, () => 1) }), 'userData of 257 bytes');
  decode('bl-b-6', 'reject', blobPlain().subarray(0, 60), 'truncated inside the secrets');
  decode('bl-b-7', 'reject', blobPlain({ source: addr(5, V4, 1) }), 'family 5');
  const plain = blobPlain();
  seal('bl-c-1', 1, 0n, plain, 'tag 1, the first counter');
  seal('bl-c-2', 255, 2n ** 32n - 1n, blobPlain({ source: ll, userData: fill(256, (i) => i) }), 'MAX_BLOB: tag 255 at the last counter before rotation');
  const blob = sealBlob(BLOB_KEY, PROTOCOL_ID_V2, 7, 42n, decodeBlobPlaintext(plain));
  open('bl-d', 'accept', PROTOCOL_ID_V2, blob, plain, 'opens under its own AAD');
  open('bl-e-1', 'reject', PROTOCOL_ID_V2 ^ 1, blob, plain, 'protocolId flipped in the AAD');
  const tagFlip = blob.slice();
  tagFlip[0] = 8;
  open('bl-e-2', 'reject', PROTOCOL_ID_V2, tagFlip, plain, 'blobKeyTag flipped in the AAD');
  const ctrFlip = blob.slice();
  ctrFlip[1] = ctrFlip[1]! ^ 1;
  open('bl-f', 'reject', PROTOCOL_ID_V2, ctrFlip, plain, 'blobCounter flipped: another nonce');
  decode('bl-g-1', 'accept', blobPlain({ issuedAt: 0n }), 'issuedAt 0, a raw u64');
  decode('bl-g-2', 'accept', blobPlain({ issuedAt: 2n ** 64n - 1n }), 'issuedAt 2^64 minus 1, a raw u64');
  return s;
}

// ------------------------------------------------------------------ keyschedule (H.4)

/** Deterministic bytes for a schedule input: `n` bytes from `seed`. */
const seeded = (n: number, seed: number): Uint8Array => fill(n, (i) => (seed * 131 + i * 29 + 7) & 0xff);

interface ScheduleCase {
  kTok: Uint8Array;
  dh: Uint8Array;
  clientRandom: Uint8Array;
  serverRandom: Uint8Array;
  clientShare: Uint8Array;
  serverShare: Uint8Array;
  protocolId: number;
  profile: 0 | 1;
  addrSet: Uint8Array;
  request: Uint8Array;
}

function scheduleBase(seed: number): ScheduleCase {
  return {
    kTok: seeded(32, seed),
    dh: new Uint8Array(32),
    clientRandom: seeded(32, seed + 1),
    serverRandom: seeded(32, seed + 2),
    clientShare: new Uint8Array(32),
    serverShare: new Uint8Array(32),
    protocolId: PROTOCOL_ID_V2,
    profile: 0,
    addrSet: set(addr(4, V4, 7777)),
    request: crBytes(1200),
  };
}

/** key_0..key_3 and secret_1..secret_3 of one direction (H.4, H.8). */
function direction(secret0: Uint8Array): { keys: string[]; secrets: string[] } {
  const keys = [hex(packetKey(secret0))];
  const secrets: string[] = [];
  let s = secret0;
  for (let n = 1; n <= 3; n++) {
    s = nextSecret(s);
    secrets.push(hex(s));
    keys.push(hex(packetKey(s)));
  }
  return { keys, secrets };
}

export function keyscheduleRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, c: ScheduleCase, why?: string): void => {
    if (omitted(name)) return;
    // The address set must decode (H.2): the schedule takes its encoding.
    decodeAddrSet(c.addrSet);
    const th = transcriptHash(c.request);
    const { c2s, s2c } = deriveAttemptSecrets({ kTok: c.kTok, dh: c.dh, clientRandom: c.clientRandom, serverRandom: c.serverRandom, protocolId: c.protocolId, profile: c.profile, addrSet: c.addrSet, th, clientShare: c.clientShare, serverShare: c.serverShare });
    const refuse = deriveRefuseKey({ kTok: c.kTok, clientRandom: c.clientRandom, serverRandom: c.serverRandom, protocolId: c.protocolId, profile: c.profile, addrSet: c.addrSet, th });
    const up = direction(c2s);
    const down = direction(s2c);
    s.add({
      case: name,
      in: { K_tok: hex(c.kTok), dh: hex(c.dh), client_random: hex(c.clientRandom), server_random: hex(c.serverRandom), client_share: hex(c.clientShare), server_share: hex(c.serverShare), protocolId: c.protocolId, profile: c.profile === 0 ? 'sealed' : 'transport_secured', addrSet: hex(c.addrSet), request: hex(c.request) },
      out: { th: hex(th), c2s_0: hex(c2s), s2c_0: hex(s2c), c2s_keys: up.keys, c2s_secrets: up.secrets, s2c_keys: down.keys, s2c_secrets: down.secrets, refuse: hex(refuse) },
      ...note(why),
    });
  };
  for (let i = 1; i <= 4; i++) add(`ks-a-${i}`, scheduleBase(i), 'suite 2: a zero DH and zero shares; th, both secrets, the keys, three updates and the Refuse key');
  add('ks-b-1', { ...scheduleBase(1), profile: 1, request: crBytes(1148) }, 'transport-secured: the profile byte changes every key (T9)');
  add('ks-b-2', { ...scheduleBase(1), profile: 1 }, 'the profile byte alone, the same request');
  for (let i = 1; i <= 3; i++) add(`ks-c-${i}`, { ...scheduleBase(10 + i), dh: seeded(32, 20 + i), clientShare: seeded(32, 30 + i), serverShare: seeded(32, 40 + i) }, 'a non-zero DH and shares (suite 1’s schedule, the DH given)');
  add('ks-d', { ...scheduleBase(1), protocolId: 0x4d510002 }, 'another protocolId');
  add('ks-e-1', { ...scheduleBase(1), addrSet: set(addr(4, V4, 7777), addr(6, V6, 7777)) }, 'both families');
  add('ks-e-2', { ...scheduleBase(1), addrSet: set(addr(6, V6, 7777)) }, 'family 6 alone');
  add('ks-f-1', { ...scheduleBase(1), request: crBytes(1200, PROTOCOL_ID_V2, 3, 0xcc) }, 'another request: th changes');
  add('ks-f-2', { ...scheduleBase(1), request: bytes() }, 'th over an empty request');
  add('ks-g-1', { ...scheduleBase(1), clientRandom: scheduleBase(1).serverRandom, serverRandom: scheduleBase(1).clientRandom }, 'the randoms swapped: the salt is ordered');
  add('ks-g-2', { ...scheduleBase(1), kTok: seeded(32, 99) }, 'another K_tok');
  return s;
}

// ------------------------------------------------------------------ cookie (H.3)

const COOKIE_KEY = fill(32, (i) => 0x60 + i);

export function cookieRecords(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: Expect, protocolId: number, tag: number, source: Uint8Array, why?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => {
      if (tag < 1 || tag > 255) throw new WireErrorV2('cookie', `cookie tag ${tag}`);
      return cookieMac(COOKIE_KEY, protocolId, tag, decodeAddr(source));
    }, WireErrorV2);
    check(name, expect, v.ok);
    s.add({ case: name, in: { key: hex(COOKIE_KEY), protocolId, cookieTag: tag, source: hex(source) }, out: v.ok ? { cookie: hex(v.value) } : 'reject', ...note(why) });
  };
  const ll = (port: number): Uint8Array => concat(bytes(7, 0xfe, 0x80), fill(13, () => 0), bytes(1), u32le(3), u16le(port));
  add('ck-a-1', 'accept', PROTOCOL_ID_V2, 1, addr(4, V4, 40000), 'an IPv4 source');
  add('ck-a-2', 'accept', PROTOCOL_ID_V2, 1, addr(4, bytes(10, 0, 0, 1), 40000), 'another IPv4 source');
  add('ck-b-1', 'accept', PROTOCOL_ID_V2, 1, addr(6, V6, 40000), 'an IPv6 source');
  add('ck-b-2', 'accept', PROTOCOL_ID_V2, 1, ll(40000), 'a link-local source, its scope id included');
  add('ck-c-1', 'accept', PROTOCOL_ID_V2, 1, addr(4, V4, 1), 'port 1');
  add('ck-c-2', 'accept', PROTOCOL_ID_V2, 1, addr(4, V4, 65535), 'port 65535');
  add('ck-c-3', 'accept', PROTOCOL_ID_V2, 1, addr(6, V6, 65535), 'port 65535, family 6');
  [1, 2, 127, 128, 254, 255].forEach((t, i) => add(`ck-d-${i + 1}`, 'accept', PROTOCOL_ID_V2, t, addr(4, V4, 40000), `cookie tag ${t}`));
  add('ck-e', 'accept', 0x4d510002, 1, addr(4, V4, 40000), 'another protocolId');
  add('ck-f-1', 'reject', PROTOCOL_ID_V2, 0, addr(4, V4, 40000), 'cookie tag 0 names no period');
  add('ck-f-2', 'reject', PROTOCOL_ID_V2, 1, addr(4, bytes(0, 0, 0, 0), 1), 'an unspecified source');
  add('ck-f-3', 'reject', PROTOCOL_ID_V2, 1, addr(4, V4, 0), 'port 0');
  add('ck-f-4', 'reject', PROTOCOL_ID_V2, 1, concat(addr(4, V4, 1), bytes(0)), 'bytes after the source');
  return s;
}

// ------------------------------------------------------------------ reliable_packet_v2 (P.5, P.7 steps 11–12)

const vb = (b: Uint8Array): Uint8Array => concat(varU(b.length), b);
const RH = concat(u16le(0x1234), u32le(0x80000001));
const ext = (kind: number, body: Uint8Array): Uint8Array => concat(bytes(kind), vb(body));
const unrel = (b: Uint8Array): Uint8Array => concat(bytes(0), vb(b));
const frag = (id: number, b: Uint8Array, final = false): Uint8Array => concat(bytes(final ? 2 : 1), varU(id), vb(b));
const PATH = fill(8, (i) => 0xd0 + i);

type ParsedJson = JsonObject;

function parsedJson(r: ReturnType<typeof parseReliableV2>): ParsedJson {
  if (!r.ok) return { fatal: r.cause };
  const messages = r.messages.map((m): JsonObject => {
    switch (m.kind) {
      case 'unreliable':
        return { kind: 'unreliable', bytes: hex(m.bytes) };
      case 'fragment':
        return { kind: m.final ? 'final' : 'fragment', id: m.id, bytes: hex(m.bytes) };
      case 'ping':
        return { kind: 'ping' };
      default:
        return { kind: m.kind, data: hex(m.data) };
    }
  });
  const carriesData = r.messages.some((m) => m.kind === 'unreliable' || m.kind === 'fragment');
  return {
    ack: r.ack,
    ackBits: r.ackBits,
    messages,
    ...(r.ext.ecn === null ? {} : { ecn: [...r.ext.ecn] }),
    ...(r.ext.ackDelay === null ? {} : { ackDelay: r.ext.ackDelay }),
    extensionsSkipped: r.ext.skipped,
    ackEliciting: r.ackEliciting,
    carriesData,
  };
}

export function reliablePacketV2Records(): RecordSet {
  const s = new RecordSet();
  const add = (name: string, expect: string, receiver: 'server' | 'client', profile: 0 | 1, plain: Uint8Array, datagramBytes?: number, why?: string): void => {
    if (omitted(name)) return;
    const dg = datagramBytes ?? Math.min(1200, plain.length + (profile === 0 ? 27 : 11));
    const r = parseReliableV2(plain, { datagramBytes: dg, receiver, transportSecured: profile === 1 }, bodyCeiling(profile));
    const got = r.ok ? 'ok' : r.cause;
    if (got !== expect) throw new GeneratorError('unexpected_verdict', `${name}: built to ${expect}, the reference gave ${got}`);
    s.add({ case: name, in: { receiver, profile: profile === 0 ? 'sealed' : 'transport_secured', datagramBytes: dg, bytes: hex(plain) }, out: parsedJson(r), ...note(why) });
  };
  const pad = (n: number): Uint8Array => concat(bytes(3), fill(n, () => 0));
  add('rp2-a-1', 'ok', 'server', 0, concat(RH, bytes(4)), undefined, 'a ping: ack-eliciting');
  add('rp2-a-2', 'ok', 'server', 0, concat(RH, unrel(bytes(1, 2)), pad(10)), undefined, 'padding last');
  add('rp2-a-3', 'ok', 'client', 0, concat(RH, bytes(5), PATH, pad(1173 - 6 - 9 - 1)), 1200, 'a path challenge, to a client, padded to MAX_DATAGRAM');
  add('rp2-a-4', 'ok', 'server', 0, concat(RH, bytes(6), PATH, pad(1173 - 6 - 9 - 1)), 1200, 'a path response, to a server, padded to MAX_DATAGRAM');
  add('rp2-a-5', 'ok', 'server', 0, concat(RH, unrel(bytes(9)), frag(3, bytes(1, 2, 3)), frag(4, bytes(), true)), undefined, 'unreliable, fragment and an empty final');
  add('rp2-b', 'ok', 'server', 0, concat(RH, ext(0x40, concat(varU(5), varU(0), varU(300))), bytes(4)), undefined, 'ECN counts');
  add('rp2-c-1', 'ok', 'server', 0, concat(RH, ext(0x41, varU(12500)), bytes(4)), undefined, 'ack_delay at 12,500');
  add('rp2-c-2', 'ok', 'server', 0, concat(RH, ext(0x41, varU(0)), bytes(4)), undefined, 'ack_delay 0');
  add('rp2-d-1', 'ok', 'server', 0, concat(RH, ext(0x42, bytes(1, 2, 3)), bytes(4)), undefined, 'an unknown extension skipped and counted');
  add('rp2-d-2', 'ok', 'server', 0, concat(RH, ext(0xff, fill(255, () => 7)), ext(0x77, bytes())), undefined, 'two unknown extensions, one of 255 bytes');
  add('rp2-e-1', 'extension', 'server', 0, concat(RH, ext(0x40, concat(varU(1), varU(1), varU(1), fill(250, () => 0)))), undefined, 'a known extension body of 256 bytes');
  add('rp2-e-2', 'extension', 'server', 0, concat(RH, ext(0x99, fill(256, () => 7))), undefined, 'an unknown extension body of 256 bytes');
  add('rp2-f', 'extension', 'server', 0, concat(RH, ext(0x41, varU(1)), ext(0x41, varU(2))), undefined, 'a known extension twice');
  add('rp2-g', 'extension', 'server', 0, concat(RH, ext(0x41, varU(12501))), undefined, 'ack_delay 12,501');
  add('rp2-h-1', 'ok', 'server', 0, concat(RH, ext(0x40, concat(varU(1), varU(0), varU(0))), pad(20)), undefined, 'only extensions and padding: not ack-eliciting');
  add('rp2-h-2', 'ok', 'server', 0, RH, undefined, 'an empty body: not ack-eliciting');
  add('rp2-i-1', 'path', 'client', 0, concat(RH, bytes(5), PATH, pad(1173 - 6 - 9 - 2)), 1199, 'a path challenge in a 1,199-byte datagram');
  add('rp2-i-2', 'path', 'server', 0, concat(RH, bytes(6), PATH), 50, 'a path response in a small datagram');
  add('rp2-j-1', 'path', 'server', 0, concat(RH, bytes(5), PATH, pad(1173 - 6 - 9 - 1)), 1200, 'a path challenge received by the server');
  add('rp2-j-2', 'path', 'client', 0, concat(RH, bytes(6), PATH, pad(1173 - 6 - 9 - 1)), 1200, 'a path response received by the client');
  add('rp2-k', 'path', 'client', 1, concat(RH, bytes(5), PATH), 1148, 'a path challenge on transport-secured');
  add('rp2-l', 'padding', 'server', 0, concat(RH, bytes(3, 0, 0, 1)), undefined, 'a non-zero padding byte');
  add('rp2-m-1', 'kind', 'server', 0, concat(RH, bytes(7)), undefined, 'kind 7, reserved');
  add('rp2-m-2', 'kind', 'server', 0, concat(RH, bytes(0x3f)), undefined, 'kind 0x3F, reserved');
  add('rp2-n-1', 'truncated', 'server', 0, concat(RH, bytes(0, 5, 1)), undefined, 'a truncated unreliable message');
  add('rp2-n-2', 'empty_chunk', 'server', 0, concat(RH, frag(1, bytes())), undefined, 'a kind-1 fragment with an empty chunk');
  add('rp2-n-3', 'noncanonical', 'server', 0, concat(RH, bytes(0, 0x80, 0x00)), undefined, 'a non-canonical length');
  add('rp2-n-4', 'noncanonical', 'server', 0, concat(RH, bytes(0x42, 0x80, 0x00)), undefined, 'a non-canonical extension length, of an unknown kind');
  add('rp2-n-5', 'path', 'client', 0, concat(RH, bytes(5, 1, 2)), 1200, 'a truncated path challenge is path, not truncated (P.11: a specific cause takes precedence)');
  add('rp2-n-6', 'extension', 'server', 0, concat(RH, bytes(0x41, 2, 0x80)), undefined, 'a truncated known extension is extension, not truncated (P.11)');
  add('rp2-o-1', 'body_size', 'server', 0, bytes(1, 2, 3, 4, 5), undefined, 'under the 6-byte header');
  add('rp2-o-2', 'body_size', 'server', 0, concat(RH, pad(1167)), 1200, 'a body of 1,168 bytes on UDP');
  add('rp2-o-3', 'ok', 'server', 0, concat(RH, pad(1166)), 1200, 'a body of 1,167 bytes on UDP, the ceiling');
  add('rp2-o-4', 'body_size', 'server', 1, concat(RH, pad(1131)), 1148, 'a body of 1,132 bytes on transport-secured');
  return s;
}
