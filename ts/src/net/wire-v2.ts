import { ByteReader, ByteWriter, ProtocolError, EncodeError } from '../core/bytes.ts';
import { COUNTER_LIMIT, NONCE_BYTES, TAG_BYTES, nonceFromCounter, open, seal } from '../security/crypto.ts';

/**
 * Wire v2's packet layer (PROTOCOL Wire v2, H.1–H.3, P.1–P.3, P.10, P.11): byte 0, addresses, the
 * five long-header packets, the short header, counter reconstruction, and the Disconnect
 * plaintext. Everything here is stateless; the receive rules that judge these fields against a
 * connection are net/server-v2.ts's and net/client-v2.ts's.
 *
 * Every decoder takes untrusted bytes, caps every length by a protocol constant, and lets only
 * WireErrorV2 escape; decodeClosePlaintext returns its malformed cases instead, because a
 * Disconnect closes the connection whatever its plaintext holds.
 */

export const PacketTypeV2 = {
  DataPhase0: 0x40,
  DataPhase1: 0x41,
  DisconnectPhase0: 0x42,
  DisconnectPhase1: 0x43,
  ConnectRequest: 0x50,
  CookieReply: 0x51,
  Challenge: 0x52,
  ChallengeResponse: 0x53,
  Refuse: 0x54,
} as const;

/** 0 on a UDP listener (sealed), 1 on a WebTransport listener (transport-secured). */
export type Profile = 0 | 1;

/** The test harness's protocolId (P.9). */
export const TEST_PROTOCOL_ID_V2 = 0x4d500002;
export const MAX_DATAGRAM_V2 = 1200;
export const HS_UDP = MAX_DATAGRAM_V2;
export const HS_WT = 1148;
export const TOKEN_SEALED = 512;
export const CR_MIN = 106 + TOKEN_SEALED;
export const MAX_BLOB = 455;
export const CH_MAX = 599;
export const CID_BYTES = 8;
export const RANDOM_BYTES = 32;
export const SHARE_BYTES = 32;
export const COOKIE_BYTES = 16;
export const SHORT_HEADER_BYTES = 11;
/** The sealed profile's overhead on a Data or Disconnect plaintext: the short header and the tag. */
export const SEALED_OVERHEAD_V2 = SHORT_HEADER_BYTES + TAG_BYTES;
/** One COUNTER_LIMIT (C3v2): v1's. */
export const COUNTER_LIMIT_V2 = COUNTER_LIMIT;
/** The reliability header, u16 ack ‖ u32 ackBits. */
export const RELIABILITY_HEADER_BYTES = 6;

export function hsBytes(profile: Profile): number {
  return profile === 0 ? HS_UDP : HS_WT;
}

export function plaintextCeiling(profile: Profile): number {
  return profile === 0 ? 1173 : 1137;
}

export function bodyCeiling(profile: Profile): number {
  return plaintextCeiling(profile) - RELIABILITY_HEADER_BYTES;
}

export type WireErrorCode =
  | 'size'
  | 'truncated'
  | 'trailing'
  | 'wrong_type'
  | 'padding'
  | 'cookie'
  | 'blob_size'
  | 'bad_address'
  | 'address_set'
  | 'counter'
  | 'plaintext_size'
  | 'refuse_malformed'
  | 'blob_malformed'
  | 'bad_field';

/** A refused decode or encode of v2's packet layer; nothing was produced. */
export class WireErrorV2 extends ProtocolError {
  override name = 'WireErrorV2';
  readonly code: WireErrorCode;

  constructor(code: WireErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** Runs a decoder, turning ByteReader's truncation and range errors into the typed error. */
function decoding<T>(f: () => T, otherwise: WireErrorCode = 'truncated'): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof WireErrorV2) throw e;
    if (e instanceof ProtocolError) throw new WireErrorV2(otherwise, e.message);
    throw e;
  }
}

function checkLen(b: Uint8Array, n: number, what: string): void {
  if (b.length !== n) throw new WireErrorV2('bad_field', `${what} is ${b.length} bytes, not ${n}`);
}

function isZero(b: Uint8Array): boolean {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

// ------------------------------------------------------------------ H.2 addresses

export type Addr = { family: 4 | 6; bytes: Uint8Array; port: number } | { family: 7; bytes: Uint8Array; scopeId: number; port: number };

function validPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function encodeAddr(a: Addr): Uint8Array {
  const w = new ByteWriter(23).u8(a.family);
  checkLen(a.bytes, a.family === 4 ? 4 : 16, 'an address');
  w.bytes(a.bytes);
  if (a.family === 7) w.u32(a.scopeId);
  return w.u16(a.port).finish();
}

const isMapped = (b: Uint8Array): boolean => isZero(b.subarray(0, 10)) && b[10] === 0xff && b[11] === 0xff;
const isLinkLocal = (b: Uint8Array): boolean => b[0] === 0xfe && (b[1]! & 0xc0) === 0x80;

/** One addr, H.2's rejects (with V2). `sources` admits family 7, which never appears in a token. */
export function readAddr(r: ByteReader, sources: boolean): Addr {
  const family = r.u8();
  if (family !== 4 && family !== 6 && !(family === 7 && sources)) throw new WireErrorV2('bad_address', `address family ${family}`);
  const bytes = r.bytes(family === 4 ? 4 : 16).slice();
  if (isZero(bytes)) throw new WireErrorV2('bad_address', 'an unspecified address');
  if (family === 6 && (isMapped(bytes) || isLinkLocal(bytes))) throw new WireErrorV2('bad_address', 'family 6 with a mapped or link-local address');
  if (family === 7 && !isLinkLocal(bytes)) throw new WireErrorV2('bad_address', 'family 7 with an address that is not link-local');
  const scopeId = family === 7 ? r.u32() : 0;
  const port = r.u16();
  if (port === 0) throw new WireErrorV2('bad_address', 'port 0');
  return family === 7 ? { family, bytes, scopeId, port } : { family, bytes, port };
}

export function decodeAddr(data: Uint8Array): Addr {
  return decoding(() => {
    const r = new ByteReader(data);
    const a = readAddr(r, true);
    if (r.remaining !== 0) throw new WireErrorV2('trailing', 'bytes after an address');
    return a;
  });
}

export function encodeAddrSet(set: readonly Addr[]): Uint8Array {
  const w = new ByteWriter(32).u8(set.length);
  for (const a of set) w.bytes(encodeAddr(a));
  return w.finish();
}

/** Reads an address set from a longer buffer (a token plaintext). */
export function readAddrSet(r: ByteReader): Addr[] {
  const n = r.u8();
  if (n < 1 || n > 2) throw new WireErrorV2('address_set', `an address set of ${n}`);
  const out: Addr[] = [];
  for (let i = 0; i < n; i++) {
    const a = readAddr(r, false);
    const prev = out[i - 1];
    if (prev !== undefined && (a.family <= prev.family || a.port !== prev.port)) throw new WireErrorV2('address_set', 'families must ascend, on one port');
    out.push(a);
  }
  return out;
}

export function decodeAddrSet(data: Uint8Array): Addr[] {
  return decoding(() => {
    const r = new ByteReader(data);
    const set = readAddrSet(r);
    if (r.remaining !== 0) throw new WireErrorV2('trailing', 'bytes after an address set');
    return set;
  });
}

/**
 * Its encoding, or a WireErrorV2 for anything an H.2 decoder would refuse, or that could not be
 * encoded at all: not a list, a null entry, no bytes, a port no u16 holds. For a set a local caller gives.
 */
export function judgedAddrSet(set: readonly Addr[]): Uint8Array {
  if (!Array.isArray(set) || set.some((a: unknown) => a === null || typeof a !== 'object' || !((a as Addr).bytes instanceof Uint8Array))) throw new WireErrorV2('address_set', 'not a list of addresses');
  try {
    const bytes = encodeAddrSet(set);
    decodeAddrSet(bytes);
    return bytes;
  } catch (e) {
    if (e instanceof EncodeError) throw new WireErrorV2('address_set', e.message);
    throw e;
  }
}

export function sameAddr(a: Addr, b: Addr): boolean {
  if (a.family !== b.family || a.port !== b.port) return false;
  if (a.family === 7 && b.family === 7 && a.scopeId !== b.scopeId) return false;
  for (let i = 0; i < a.bytes.length; i++) if (a.bytes[i] !== b.bytes[i]) return false;
  return true;
}

export function sameAddrSet(a: readonly Addr[], b: readonly Addr[]): boolean {
  return a.length === b.length && a.every((x, i) => sameAddr(x, b[i]!));
}

/** The two sets share any address. */
export function addrSetsOverlap(a: readonly Addr[], b: readonly Addr[]): boolean {
  return a.some((x) => b.some((y) => sameAddr(x, y)));
}

function parseV4(text: string): Uint8Array | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i]!;
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    out[i] = Number(p);
  }
  return out;
}

function parseV6(text: string): Uint8Array | null {
  let tail: Uint8Array | null = null;
  let body = text;
  const lastColon = text.lastIndexOf(':');
  if (text.includes('.')) {
    tail = parseV4(text.slice(lastColon + 1));
    if (tail === null) return null;
    body = text.slice(0, lastColon + 1) + '0:0';
  }
  const halves = body.split('::');
  if (halves.length > 2) return null;
  const groups = (s: string): number[] | null => {
    if (s === '') return [];
    const out: number[] = [];
    for (const g of s.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = groups(halves[0]!);
  const rest = halves.length === 2 ? groups(halves[1]!) : [];
  if (head === null || rest === null) return null;
  if (halves.length === 1 ? head.length !== 8 : head.length + rest.length > 7) return null;
  const all = [...head, ...new Array<number>(8 - head.length - rest.length).fill(0), ...rest];
  const out = new Uint8Array(16);
  all.forEach((g, i) => {
    out[2 * i] = g >> 8;
    out[2 * i + 1] = g & 0xff;
  });
  if (tail !== null) out.set(tail, 12);
  return out;
}

/**
 * The canonical address of a socket address's text, `a.b.c.d:port` or `[v6%scope]:port` (SPEC
 * §4.4): an IPv4-mapped address is family 4, a link-local one family 7, and any other drops its
 * scope. Throws WireErrorV2
 * (bad_address) for anything else, which a driver counts as `source_invalid`.
 */
export function parseSocketAddress(text: string): Addr {
  const bad = (): never => {
    throw new WireErrorV2('bad_address', `bad socket address ${JSON.stringify(text)}`);
  };
  let host: string;
  let portText: string;
  if (text.startsWith('[')) {
    const close = text.indexOf(']:');
    if (close < 0) return bad();
    host = text.slice(1, close);
    portText = text.slice(close + 2);
  } else {
    const i = text.lastIndexOf(':');
    if (i <= 0) return bad();
    host = text.slice(0, i);
    portText = text.slice(i + 1);
  }
  if (!/^\d{1,5}$/.test(portText) || !validPort(Number(portText))) return bad();
  const port = Number(portText);
  if (!text.startsWith('[')) {
    const v4 = parseV4(host);
    if (v4 === null || isZero(v4)) return bad();
    return { family: 4, bytes: v4, port };
  }
  const pct = host.indexOf('%');
  const scopeText = pct < 0 ? null : host.slice(pct + 1);
  const v6 = parseV6(pct < 0 ? host : host.slice(0, pct));
  if (v6 === null || isZero(v6)) return bad();
  if (scopeText === '') return bad();
  if (isMapped(v6)) {
    const v4 = v6.slice(12);
    if (isZero(v4)) return bad();
    return { family: 4, bytes: v4, port };
  }
  if (isLinkLocal(v6)) {
    // A named scope (`%eth0`, as Node's rinfo gives on Linux) stays a typed refusal: only a driver can map it to an index.
    if (scopeText !== null && (!/^\d{1,10}$/.test(scopeText) || Number(scopeText) > 0xffffffff)) return bad();
    return { family: 7, bytes: v6, scopeId: scopeText === null ? 0 : Number(scopeText), port };
  }
  return { family: 6, bytes: v6, port }; // H.2: the scope ID only for link-local
}

// ------------------------------------------------------------------ H.3 long-header packets

export interface ConnectRequestV2 {
  protocolId: number;
  keyId: number;
  expiresAt: number;
  nonce: Uint8Array;
  clientRandom: Uint8Array;
  clientShare: Uint8Array;
  cookieTag: number;
  cookie: Uint8Array;
  sealedToken: Uint8Array;
}

/** The ConnectRequest, padded with zeros to exactly `hs` bytes. */
export function encodeConnectRequestV2(c: ConnectRequestV2, hs: number): Uint8Array {
  checkLen(c.nonce, NONCE_BYTES, 'nonce');
  checkLen(c.clientRandom, RANDOM_BYTES, 'client_random');
  checkLen(c.clientShare, SHARE_BYTES, 'client_share');
  checkLen(c.cookie, COOKIE_BYTES, 'cookie');
  checkLen(c.sealedToken, TOKEN_SEALED, 'sealed token');
  const out = new Uint8Array(hs);
  const head = new ByteWriter(CR_MIN).u8(PacketTypeV2.ConnectRequest).u32(c.protocolId).u32(c.keyId).u32(c.expiresAt).bytes(c.nonce).bytes(c.clientRandom).bytes(c.clientShare).u8(c.cookieTag).bytes(c.cookie).bytes(c.sealedToken).finish();
  out.set(head);
  return out;
}

/** The u32 protocolId of any long-header packet, for H.7 step 2, before the packet is decoded. */
export function longHeaderProtocolId(data: Uint8Array): number {
  if (data.length < 5) throw new WireErrorV2('truncated', 'no long header');
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(1, true);
}

/** H.7 ConnectRequest step 3, with step 1's size: exactly `hs` bytes, zero cookie under tag 0, zero padding. */
export function decodeConnectRequestV2(data: Uint8Array, hs: number): ConnectRequestV2 {
  if (data.length !== hs) throw new WireErrorV2('size', `a ConnectRequest of ${data.length} bytes, not ${hs}`);
  return decoding(() => {
    const r = new ByteReader(data);
    if (r.u8() !== PacketTypeV2.ConnectRequest) throw new WireErrorV2('wrong_type', 'not a ConnectRequest');
    const protocolId = r.u32();
    const keyId = r.u32();
    const expiresAt = r.u32();
    const nonce = r.bytes(NONCE_BYTES).slice();
    const clientRandom = r.bytes(RANDOM_BYTES).slice();
    const clientShare = r.bytes(SHARE_BYTES).slice();
    const cookieTag = r.u8();
    const cookie = r.bytes(COOKIE_BYTES).slice();
    if (cookieTag === 0 && !isZero(cookie)) throw new WireErrorV2('cookie', 'cookie tag 0 with cookie bytes');
    const sealedToken = r.bytes(TOKEN_SEALED).slice();
    if (!isZero(r.bytes(r.remaining))) throw new WireErrorV2('padding', 'non-zero padding');
    return { protocolId, keyId, expiresAt, nonce, clientRandom, clientShare, cookieTag, cookie, sealedToken };
  });
}

export interface CookieReply {
  protocolId: number;
  clientRandom: Uint8Array;
  cookieTag: number;
  cookie: Uint8Array;
}

export function encodeCookieReply(c: CookieReply): Uint8Array {
  return new ByteWriter(54).u8(PacketTypeV2.CookieReply).u32(c.protocolId).bytes(c.clientRandom).u8(c.cookieTag).bytes(c.cookie).finish();
}

export function decodeCookieReply(data: Uint8Array): CookieReply {
  return decoding(() => {
    const r = new ByteReader(data);
    if (r.u8() !== PacketTypeV2.CookieReply) throw new WireErrorV2('wrong_type', 'not a CookieReply');
    const protocolId = r.u32();
    const clientRandom = r.bytes(RANDOM_BYTES).slice();
    const cookieTag = r.u8();
    if (cookieTag === 0) throw new WireErrorV2('cookie', 'a CookieReply names no period');
    const cookie = r.bytes(COOKIE_BYTES).slice();
    if (r.remaining !== 0) throw new WireErrorV2('trailing', 'bytes after a CookieReply');
    return { protocolId, clientRandom, cookieTag, cookie };
  });
}

export interface ChallengeHead {
  protocolId: number;
  cid: Uint8Array;
  clientRandom: Uint8Array;
  cookieTag: number;
  cookie: Uint8Array;
  serverRandom: Uint8Array;
  serverShare: Uint8Array;
  blob: Uint8Array;
}

/** Every byte before the Challenge's ciphertext: its AAD. */
export function encodeChallengeHead(c: ChallengeHead): Uint8Array {
  checkLen(c.cid, CID_BYTES, 'CID');
  if (c.blob.length > MAX_BLOB) throw new WireErrorV2('blob_size', `a blob of ${c.blob.length}`);
  return new ByteWriter(CH_MAX).u8(PacketTypeV2.Challenge).u32(c.protocolId).bytes(c.cid).bytes(c.clientRandom).u8(c.cookieTag).bytes(c.cookie).bytes(c.serverRandom).bytes(c.serverShare).varBytes(c.blob).finish();
}

function readBlob(r: ByteReader): Uint8Array {
  const len = r.varU();
  if (len < 1 || len > MAX_BLOB) throw new WireErrorV2('blob_size', `a blob of ${len}`);
  return r.bytes(len).slice();
}

export interface ChallengeDecoded extends ChallengeHead {
  /** Every byte before the ciphertext. */
  aad: Uint8Array;
  /** The ciphertext and its tag. */
  sealed: Uint8Array;
}

export function decodeChallenge(data: Uint8Array): ChallengeDecoded {
  if (data.length > MAX_DATAGRAM_V2) throw new WireErrorV2('size', `a Challenge of ${data.length} bytes`);
  return decoding(() => {
    const r = new ByteReader(data);
    if (r.u8() !== PacketTypeV2.Challenge) throw new WireErrorV2('wrong_type', 'not a Challenge');
    const protocolId = r.u32();
    const cid = r.bytes(CID_BYTES).slice();
    const clientRandom = r.bytes(RANDOM_BYTES).slice();
    const cookieTag = r.u8();
    const cookie = r.bytes(COOKIE_BYTES).slice();
    const serverRandom = r.bytes(RANDOM_BYTES).slice();
    const serverShare = r.bytes(SHARE_BYTES).slice();
    const blob = readBlob(r);
    const sealedLength = r.remaining;
    if (sealedLength < TAG_BYTES) throw new WireErrorV2('truncated', 'a Challenge with no tag');
    const aad = data.subarray(0, data.length - sealedLength);
    const sealed = r.bytes(sealedLength);
    return { protocolId, cid, clientRandom, cookieTag, cookie, serverRandom, serverShare, blob, aad, sealed };
  });
}

/** Every byte before the ChallengeResponse's tag: its AAD. */
export function encodeChallengeResponseHead(c: { protocolId: number; cid: Uint8Array; blob: Uint8Array; counter: number }): Uint8Array {
  checkLen(c.cid, CID_BYTES, 'CID');
  if (!Number.isSafeInteger(c.counter) || c.counter < 0) throw new WireErrorV2('counter', `counter ${c.counter}`);
  const w = new ByteWriter(32 + c.blob.length).u8(PacketTypeV2.ChallengeResponse).u32(c.protocolId).bytes(c.cid).varBytes(c.blob);
  return w.u32(c.counter >>> 0).u32(Math.floor(c.counter / 0x100000000)).finish();
}

export interface ChallengeResponseDecoded {
  protocolId: number;
  cid: Uint8Array;
  blob: Uint8Array;
  /** The whole u64: H.7 judges it against COUNTER_LIMIT. */
  counter: bigint;
  aad: Uint8Array;
  tag: Uint8Array;
}

export function decodeChallengeResponse(data: Uint8Array): ChallengeResponseDecoded {
  if (data.length > MAX_DATAGRAM_V2) throw new WireErrorV2('size', `a ChallengeResponse of ${data.length} bytes`);
  return decoding(() => {
    const r = new ByteReader(data);
    if (r.u8() !== PacketTypeV2.ChallengeResponse) throw new WireErrorV2('wrong_type', 'not a ChallengeResponse');
    const protocolId = r.u32();
    const cid = r.bytes(CID_BYTES).slice();
    const blob = readBlob(r);
    const counter = r.u64();
    const aad = data.subarray(0, data.length - r.remaining);
    const tag = r.bytes(TAG_BYTES);
    if (r.remaining !== 0) throw new WireErrorV2('trailing', 'bytes after a ChallengeResponse');
    return { protocolId, cid, blob, counter, aad, tag };
  });
}

export interface RefuseHead {
  protocolId: number;
  clientRandom: Uint8Array;
  cookieTag: number;
  cookie: Uint8Array;
  serverRandom: Uint8Array;
}

export function encodeRefuseHead(c: RefuseHead): Uint8Array {
  return new ByteWriter(86).u8(PacketTypeV2.Refuse).u32(c.protocolId).bytes(c.clientRandom).u8(c.cookieTag).bytes(c.cookie).bytes(c.serverRandom).finish();
}

export function decodeRefuse(data: Uint8Array): RefuseHead & { aad: Uint8Array; sealed: Uint8Array } {
  if (data.length > MAX_DATAGRAM_V2) throw new WireErrorV2('size', `a Refuse of ${data.length} bytes`);
  return decoding(() => {
    const r = new ByteReader(data);
    if (r.u8() !== PacketTypeV2.Refuse) throw new WireErrorV2('wrong_type', 'not a Refuse');
    const protocolId = r.u32();
    const clientRandom = r.bytes(RANDOM_BYTES).slice();
    const cookieTag = r.u8();
    const cookie = r.bytes(COOKIE_BYTES).slice();
    const serverRandom = r.bytes(RANDOM_BYTES).slice();
    const sealedLength = r.remaining;
    if (sealedLength < TAG_BYTES) throw new WireErrorV2('truncated', 'a Refuse with no tag');
    const aad = data.subarray(0, data.length - sealedLength);
    return { protocolId, clientRandom, cookieTag, cookie, serverRandom, aad, sealed: r.bytes(sealedLength) };
  });
}

/** The Refuse reasons (H.3), a list of its own, separate from Disconnect's. */
export const RefuseReason = { incompatible: 0, allocation_unknown: 1, identity_refused: 2, rejoin_backoff: 3, session_full: 4, server_full: 5 } as const;
export type RefuseReasonName = keyof typeof RefuseReason;
const REFUSE_REASON_COUNT = 6;

export type RefusePlaintext = { reason: number; known: true; retryAfterMs?: number } | { reason: number; known: false };

export function encodeRefusePlaintext(p: { reason: number; retryAfterMs?: number }): Uint8Array {
  const w = new ByteWriter(10).varU(p.reason);
  if (p.reason === RefuseReason.rejoin_backoff) {
    if (p.retryAfterMs === undefined) throw new WireErrorV2('bad_field', 'rejoin_backoff needs retryAfterMs');
    w.varU(p.retryAfterMs);
  } else if (p.retryAfterMs !== undefined) throw new WireErrorV2('bad_field', 'only rejoin_backoff carries retryAfterMs');
  return w.finish();
}

/**
 * The Refuse plaintext grammar (H.3). An unknown reason reads as a generic refusal and every byte
 * after its varU is ignored. Throws refuse_malformed otherwise, which H.7 makes FATAL.
 */
export function decodeRefusePlaintext(plain: Uint8Array): RefusePlaintext {
  return decoding(() => {
    const r = new ByteReader(plain);
    const reason = r.varU();
    if (reason >= REFUSE_REASON_COUNT) return { reason, known: false } as const;
    const retryAfterMs = reason === RefuseReason.rejoin_backoff ? r.varU() : undefined;
    if (r.remaining !== 0) throw new WireErrorV2('refuse_malformed', 'bytes after a known reason');
    return retryAfterMs === undefined ? ({ reason, known: true } as const) : ({ reason, known: true, retryAfterMs } as const);
  }, 'refuse_malformed');
}

// ------------------------------------------------------------------ P.3 the short header

export type ShortKind = 'data' | 'disconnect';

export interface ShortHeader {
  /** Byte 0, raw (C3v2): the state gate judges it. */
  byte0: number;
  /** Null for a value P.1 reserves, which H.7's gate IGNORES (`wrong_type`). */
  kind: ShortKind | null;
  phase: 0 | 1;
  cid: Uint8Array;
  counterLow: number;
}

/** P.2's floor by profile and MAX_DATAGRAM above; byte 0, the CID and counterLow as they are. */
export function readShortHeader(data: Uint8Array, profile: Profile): ShortHeader {
  const floor = profile === 0 ? SEALED_OVERHEAD_V2 : SHORT_HEADER_BYTES;
  if (data.length < floor || data.length > MAX_DATAGRAM_V2) throw new WireErrorV2('size', `a short-header datagram of ${data.length} bytes`);
  const b = data[0]!;
  return { byte0: b, kind: b === 0x40 || b === 0x41 ? 'data' : b === 0x42 || b === 0x43 ? 'disconnect' : null, phase: (b & 1) as 0 | 1, cid: data.subarray(1, 1 + CID_BYTES), counterLow: data[9]! | (data[10]! << 8) };
}

function shortHeader(kind: ShortKind, phase: 0 | 1, cid: Uint8Array, counter: number): Uint8Array {
  checkLen(cid, CID_BYTES, 'CID');
  const out = new Uint8Array(SHORT_HEADER_BYTES);
  out[0] = (kind === 'data' ? 0x40 : 0x42) | phase;
  out.set(cid, 1);
  out[9] = counter % 256;
  out[10] = Math.floor(counter / 256) % 256;
  return out;
}

/** Seals a Data or Disconnect at the full counter (P.3): nonce 0⁴ ‖ u64le counter, AAD the 11 header bytes. */
export function sealShort(kind: ShortKind, phase: 0 | 1, cid: Uint8Array, counter: number, key: Uint8Array, plaintext: Uint8Array): Uint8Array {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new WireErrorV2('counter', `counter ${counter} is at or above 2^53`);
  if (plaintext.length > plaintextCeiling(0)) throw new WireErrorV2('plaintext_size', `a plaintext of ${plaintext.length} bytes`);
  const header = shortHeader(kind, phase, cid, counter);
  const sealed = seal(key, nonceFromCounter(counter), header, plaintext);
  const out = new Uint8Array(header.length + sealed.length);
  out.set(header);
  out.set(sealed, header.length);
  return out;
}

/** Opens a sealed short-header datagram at the reconstructed counter; null when it does not authenticate. */
export function openShort(data: Uint8Array, key: Uint8Array, counter: number): Uint8Array | null {
  return open(key, nonceFromCounter(counter), data.subarray(0, SHORT_HEADER_BYTES), data.subarray(SHORT_HEADER_BYTES));
}

/** P.3's transport-secured profile: no AEAD, no tag, the key-phase bit 0. */
export function frameTransportShort(kind: ShortKind, cid: Uint8Array, counter: number, plaintext: Uint8Array): Uint8Array {
  if (plaintext.length > plaintextCeiling(1)) throw new WireErrorV2('plaintext_size', `a plaintext of ${plaintext.length} bytes`);
  const header = shortHeader(kind, 0, cid, counter);
  const out = new Uint8Array(header.length + plaintext.length);
  out.set(header);
  out.set(plaintext, header.length);
  return out;
}

/**
 * P.10: the wire's low 16 bits against H, the highest committed counter of the direction's one
 * window. Throws WireErrorV2 (counter) for a result at or above 2^53, which is IGNORE before the
 * AEAD. Exact in doubles while H + 2^17 is below 2^53, and in BigInt above that.
 */
export function reconstructCounter(low: number, highest: number): number {
  if (highest < 2 ** 52) {
    const e = highest + 1;
    let c = e - e % 65536 + low;
    if (c + 32768 <= e) c += 65536;
    else if (c > e + 32768 && c >= 65536) c -= 65536;
    return c;
  }
  const e = BigInt(highest) + 1n;
  const t = BigInt(low);
  let c = e - e % 65536n + t;
  if (c + 32768n <= e) c += 65536n;
  else if (c > e + 32768n && c >= 65536n) c -= 65536n;
  if (c >= 1n << 53n) throw new WireErrorV2('counter', 'a reconstructed counter at or above 2^53');
  return Number(c);
}

// ------------------------------------------------------------------ P.11 Disconnect

export const CLOSE_CODES = {
  closed: 0,
  inactivity: 1,
  protocol_violation: 2,
  superseded: 3,
  integrity_limit: 4,
  key_update_violation: 5,
  exhausted: 6,
  congestion: 7,
  too_slow: 8,
  resync_timeout: 9,
  nondeterminism: 10,
  incompatible: 11,
  sim_fault: 12,
  server_shutdown: 13,
  application: 14,
  sim_culprit: 15,
  internal: 16,
  stalled: 17,
  session_cost: 18,
  client_cost: 19,
} as const;

export type CloseName = keyof typeof CLOSE_CODES;

/** Causes by code; `generic` is an unknown cause on receipt, never sent. */
export const FATAL_CAUSES = ['body_size', 'kind', 'truncated', 'empty_chunk', 'ack_unsent', 'fragment_window', 'fragment_conflict', 'message_size', 'model', 'extension', 'padding', 'path', 'noncanonical'] as const;
export type FatalCauseV2 = (typeof FATAL_CAUSES)[number];

/** 0 COUNTER_LIMIT, 1 unacknowledged (S2), 2 fragment ids (S3), 3 resync epoch, 4 tick_window. */
export type ExhaustedWhich = 0 | 1 | 2 | 3 | 4;

/** A close on the wire, sent or received. */
export type CloseWire =
  | { reason: Exclude<CloseName, 'protocol_violation' | 'exhausted' | 'too_slow' | 'application'> }
  | { reason: 'protocol_violation'; cause: FatalCauseV2 | 'generic' }
  | { reason: 'exhausted'; which: ExhaustedWhich | 'generic' }
  | { reason: 'too_slow'; retryAfterMs: number }
  | { reason: 'application'; appCode: number };

/** What a received Disconnect reads as. */
export type CloseReceived = CloseWire | { reason: 'close_malformed'; code: number | null } | { reason: 'generic'; code: number };

export function encodeClosePlaintext(c: CloseWire): Uint8Array {
  const w = new ByteWriter(11).varU(CLOSE_CODES[c.reason]);
  switch (c.reason) {
    case 'protocol_violation': {
      const cause = c.cause === 'generic' ? -1 : FATAL_CAUSES.indexOf(c.cause);
      if (cause < 0) throw new WireErrorV2('bad_field', `cause ${c.cause} is receive-only`);
      w.varU(cause);
      break;
    }
    case 'exhausted':
      if (c.which === 'generic') throw new WireErrorV2('bad_field', 'a generic exhausted is receive-only');
      w.varU(c.which);
      break;
    case 'too_slow':
      w.varU(c.retryAfterMs);
      break;
    case 'application':
      w.varU(c.appCode);
      break;
    default:
  }
  return w.finish();
}

const SERVER_ONLY: ReadonlySet<number> = new Set([3, 8, 9, 10, 12, 13, 15, 16, 18, 19]);
const CLIENT_ONLY: ReadonlySet<number> = new Set([11, 17]);
const CODE_NAMES = Object.keys(CLOSE_CODES) as CloseName[];

/**
 * A Disconnect's plaintext as `receiver` reads it (P.3, P.11). Never throws: the packet has
 * authenticated, so the connection closes whatever these bytes hold.
 */
export function decodeClosePlaintext(plain: Uint8Array, receiver: 'server' | 'client'): CloseReceived {
  const r = new ByteReader(plain);
  let code: number;
  try {
    code = r.varU();
  } catch (e) {
    if (e instanceof ProtocolError) return { reason: 'close_malformed', code: null };
    throw e;
  }
  const name = CODE_NAMES[code];
  if (name === undefined) return { reason: 'generic', code };
  if ((receiver === 'server' && SERVER_ONLY.has(code)) || (receiver === 'client' && CLIENT_ONLY.has(code))) return { reason: 'close_malformed', code };
  try {
    let out: CloseWire;
    switch (name) {
      case 'protocol_violation': {
        const v = r.varU();
        out = { reason: name, cause: FATAL_CAUSES[v] ?? 'generic' };
        break;
      }
      case 'exhausted': {
        const v = r.varU();
        out = { reason: name, which: v <= 4 ? (v as ExhaustedWhich) : 'generic' };
        break;
      }
      case 'too_slow':
        out = { reason: name, retryAfterMs: r.varU() };
        break;
      case 'application':
        out = { reason: name, appCode: r.varU() };
        break;
      default:
        out = { reason: name };
    }
    if (r.remaining !== 0) return { reason: 'close_malformed', code };
    return out;
  } catch (e) {
    if (e instanceof ProtocolError) return { reason: 'close_malformed', code };
    throw e;
  }
}
