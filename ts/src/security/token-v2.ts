import { randomBytes } from 'node:crypto';
import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { addrSetsOverlap, encodeAddrSet, judgedAddrSet, readAddrSet, TOKEN_SEALED, WireErrorV2, type Addr } from '../net/wire-v2.ts';
import { KEY_BYTES, NONCE_BYTES, TAG_BYTES, open, seal } from './crypto.ts';
import { lbl } from './keys-v2.ts';
import { wipe } from './wipe.ts';
import { DEFAULT_MAX_TTL_MS } from './token.ts';

/**
 * The v2 connect token (PROTOCOL H.3, P.12): the sealed plaintext, its AEAD under EK[keyId], the
 * client token the backend hands the client, and the issuer's limits (C4v2).
 */

export const TOKEN_PLAINTEXT_BYTES = TOKEN_SEALED - TAG_BYTES;
export const MAX_USER_DATA_V2 = 256;
export const ALLOCATION_ID_BYTES = 16;
export const PLAYER_ID_BYTES = 32;
export const SIM_ID_BYTES = 32;
/** C4v2: an issuer rotates an epoch key after 2^24 seals (H.5). */
export const EPOCH_SEAL_LIMIT = 2 ** 24;

export type TokenV2ErrorCode = 'token_malformed' | 'token_too_large' | 'bad_field';

export class TokenV2Error extends Error {
  override name = 'TokenV2Error';
  readonly code: TokenV2ErrorCode;

  constructor(code: TokenV2ErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export interface TokenV2Plaintext {
  /** Read as a u8 and not judged here: H.7 step 12 refuses another suite as `unknown_suite`. */
  suite: number;
  addrSet: Addr[];
  kTok: Uint8Array;
  allocationId: Uint8Array;
  playerId: Uint8Array;
  simId: Uint8Array;
  userData: Uint8Array;
}

function fixed(b: Uint8Array, n: number, what: string): void {
  if (b.length !== n) throw new TokenV2Error('bad_field', `${what} is ${b.length} bytes, not ${n}`);
}

/** Every field but K_tok, judged before an issuer draws (R2-15). */
function checkTokenFields(t: { userData: Uint8Array; allocationId: Uint8Array; playerId: Uint8Array; simId: Uint8Array }): void {
  if (t.userData.length > MAX_USER_DATA_V2) throw new TokenV2Error('token_too_large', `userData of ${t.userData.length} bytes`);
  fixed(t.allocationId, ALLOCATION_ID_BYTES, 'allocationId');
  fixed(t.playerId, PLAYER_ID_BYTES, 'playerId');
  fixed(t.simId, SIM_ID_BYTES, 'simId');
}

export function encodeTokenV2Plaintext(t: TokenV2Plaintext): Uint8Array {
  checkTokenFields(t);
  fixed(t.kTok, KEY_BYTES, 'K_tok');
  // K_tok goes in after the writer is done, so its internal buffer never holds it.
  const addrSet = encodeAddrSet(t.addrSet);
  const body = new ByteWriter(TOKEN_PLAINTEXT_BYTES).u8(t.suite).bytes(addrSet).bytes(new Uint8Array(KEY_BYTES)).bytes(t.allocationId).bytes(t.playerId).bytes(t.simId).varBytes(t.userData).finish();
  const out = new Uint8Array(TOKEN_PLAINTEXT_BYTES);
  out.set(body);
  out.set(t.kTok, 1 + addrSet.length);
  return out;
}

/** H.7 step 10. Throws TokenV2Error (token_malformed); the suite is left for step 12. */
export function decodeTokenV2Plaintext(plain: Uint8Array): TokenV2Plaintext {
  if (plain.length !== TOKEN_PLAINTEXT_BYTES) throw new TokenV2Error('token_malformed', `a token plaintext of ${plain.length} bytes`);
  let kTok: Uint8Array | null = null;
  try {
    const r = new ByteReader(plain);
    const suite = r.u8();
    const addrSet = readAddrSet(r);
    kTok = r.bytes(KEY_BYTES).slice();
    const allocationId = r.bytes(ALLOCATION_ID_BYTES).slice();
    const playerId = r.bytes(PLAYER_ID_BYTES).slice();
    const simId = r.bytes(SIM_ID_BYTES).slice();
    const userData = r.varBytes(MAX_USER_DATA_V2).slice();
    const padding = r.bytes(r.remaining);
    for (let i = 0; i < padding.length; i++) if (padding[i] !== 0) throw new TokenV2Error('token_malformed', 'non-zero padding');
    return { suite, addrSet, kTok, allocationId, playerId, simId, userData };
  } catch (e) {
    wipe('token.decodeKTok', kTok); // it is refused: nothing will ever wipe this copy
    if (e instanceof TokenV2Error) throw e;
    if (e instanceof ProtocolError) throw new TokenV2Error('token_malformed', e.message);
    throw e;
  }
}

const LBL_TOKEN = lbl('netcore v2 token');

function tokenAad(protocolId: number, keyId: number, expiresAt: number): Uint8Array {
  return new ByteWriter(LBL_TOKEN.length + 12).bytes(LBL_TOKEN).u32(protocolId).u32(keyId).u32(expiresAt).finish();
}

export function sealTokenV2(epochKey: Uint8Array, nonce: Uint8Array, protocolId: number, keyId: number, expiresAt: number, plaintext: Uint8Array): Uint8Array {
  fixed(plaintext, TOKEN_PLAINTEXT_BYTES, 'a token plaintext');
  return seal(epochKey, nonce, tokenAad(protocolId, keyId, expiresAt), plaintext);
}

/** H.7 step 9: the plaintext bytes, or null when the token does not open. */
export function openTokenV2(epochKey: Uint8Array, nonce: Uint8Array, protocolId: number, keyId: number, expiresAt: number, sealed: Uint8Array): Uint8Array | null {
  return open(epochKey, nonce, tokenAad(protocolId, keyId, expiresAt), sealed);
}

// ------------------------------------------------------------------ the client token (P.12)

export interface ClientTokenEntry {
  addrSet: Addr[];
  suite: number;
  keyId: number;
  nonce: Uint8Array;
  sealedToken: Uint8Array;
  kTok: Uint8Array;
}

export interface ClientTokenV2 {
  protocolId: number;
  expiresAt: number;
  entries: ClientTokenEntry[];
}

/** P.12's typed refusals; `protocol` is checked first, `truncated` and `address` are the encodings'. */
export type ClientTokenErrorCode = 'protocol' | 'entry_count' | 'suite' | 'address_overlap' | 'duplicate_key' | 'trailing' | 'truncated' | 'address';

export class ClientTokenError extends Error {
  override name = 'ClientTokenError';
  readonly code: ClientTokenErrorCode;

  constructor(code: ClientTokenErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export function encodeClientToken(t: ClientTokenV2): Uint8Array {
  const w = new ByteWriter(16 + t.entries.length * 600).u32(t.protocolId).u32(t.expiresAt).u8(t.entries.length);
  for (const e of t.entries) w.bytes(encodeAddrSet(e.addrSet)).u8(e.suite).u32(e.keyId).bytes(e.nonce).bytes(e.sealedToken).bytes(e.kTok);
  return w.finish();
}

function sameKey(a: Uint8Array, b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i]! ^ b[i]!;
  return acc === 0;
}

/** Decodes a client token, `protocolId` first (P.12; review J). Only ClientTokenError escapes. */
export function decodeClientToken(data: Uint8Array, implementedProtocolId: number): ClientTokenV2 {
  const entries: ClientTokenEntry[] = [];
  const read: Uint8Array[] = [];
  try {
    const r = new ByteReader(data);
    const protocolId = r.u32();
    if (protocolId !== implementedProtocolId) throw new ClientTokenError('protocol', `protocolId ${protocolId.toString(16)} is not implemented`);
    const expiresAt = r.u32();
    const n = r.u8();
    if (n < 1 || n > 4) throw new ClientTokenError('entry_count', `${n} entries`);
    for (let i = 0; i < n; i++) {
      const addrSet = readAddrSet(r);
      const suite = r.u8();
      if (suite !== 1 && suite !== 2) throw new ClientTokenError('suite', `suite ${suite}`);
      const keyId = r.u32();
      const nonce = r.bytes(NONCE_BYTES).slice();
      const sealedToken = r.bytes(TOKEN_SEALED).slice();
      const kTok = r.bytes(KEY_BYTES).slice();
      read.push(kTok);
      for (const prior of entries) {
        if (addrSetsOverlap(prior.addrSet, addrSet)) throw new ClientTokenError('address_overlap', 'two entries share an address');
        if (sameKey(prior.kTok, kTok)) throw new ClientTokenError('duplicate_key', 'two entries share K_tok');
      }
      entries.push({ addrSet, suite, keyId, nonce, sealedToken, kTok });
    }
    if (r.remaining !== 0) throw new ClientTokenError('trailing', 'bytes after the last entry');
    return { protocolId, expiresAt, entries };
  } catch (e) {
    wipe('token.clientTokenKeys', ...read); // it is refused: nothing will ever wipe these copies
    if (e instanceof ClientTokenError) throw e;
    if (e instanceof WireErrorV2) throw new ClientTokenError(e.code === 'truncated' ? 'truncated' : 'address', e.message);
    if (e instanceof ProtocolError) throw new ClientTokenError('truncated', e.message);
    throw e;
  }
}

// ------------------------------------------------------------------ issuance (C4v2)

export type IssueV2ErrorCode = 'lifetime_exceeds_max_ttl' | 'bad_lifetime' | 'bad_max_ttl' | 'bad_now' | 'bad_suite' | 'bad_protocol_id' | 'bad_key_id' | 'bad_seals' | 'bad_key' | 'bad_address_set' | 'expires_out_of_range' | 'epoch_exhausted';

export class IssueV2Error extends Error {
  override name = 'IssueV2Error';
  readonly code: IssueV2ErrorCode;

  constructor(code: IssueV2ErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** One epoch key at an issuer: it counts its seals, and refuses past 2^24 (H.5). */
export interface IssuerEpochKey {
  keyId: number;
  key: Uint8Array;
  seals: number;
}

export interface IssueV2Options {
  protocolId: number;
  epoch: IssuerEpochKey;
  suite: 1 | 2;
  addrSet: Addr[];
  allocationId: Uint8Array;
  playerId: Uint8Array;
  simId: Uint8Array;
  userData?: Uint8Array;
  /** The issuer's Unix time, ms. */
  nowMs: number;
  ttlSeconds: number;
  maxTtlMs?: number;
}

/** The secrets one entry draws. */
export interface IssueV2Secrets {
  nonce: Uint8Array;
  kTok: Uint8Array;
}

const isU32 = (v: number): boolean => Number.isInteger(v) && v >= 0 && v <= 0xffffffff;

/** Validates the options, draws once, seals; refuses a lifetime over maxTtl before anything is drawn. */
export function issueEntryWith(o: IssueV2Options, drawSecrets: () => IssueV2Secrets): { expiresAt: number; entry: ClientTokenEntry } {
  if (!Number.isSafeInteger(o.nowMs) || o.nowMs < 0) throw new IssueV2Error('bad_now', `nowMs ${String(o.nowMs)}`);
  if (!Number.isSafeInteger(o.ttlSeconds) || o.ttlSeconds <= 0) throw new IssueV2Error('bad_lifetime', `ttl ${String(o.ttlSeconds)}`);
  if (o.suite !== 1 && o.suite !== 2) throw new IssueV2Error('bad_suite', `suite ${String(o.suite)}`);
  if (!isU32(o.protocolId)) throw new IssueV2Error('bad_protocol_id', `protocolId ${String(o.protocolId)}`);
  if (!isU32(o.epoch.keyId)) throw new IssueV2Error('bad_key_id', `keyId ${String(o.epoch.keyId)}`);
  if (!Number.isSafeInteger(o.epoch.seals) || o.epoch.seals < 0) throw new IssueV2Error('bad_seals', `seals ${String(o.epoch.seals)}`);
  if (o.maxTtlMs !== undefined && (!Number.isSafeInteger(o.maxTtlMs) || o.maxTtlMs < 0)) throw new IssueV2Error('bad_max_ttl', `maxTtlMs ${String(o.maxTtlMs)}`);
  const expiresAt = Math.floor(o.nowMs / 1000) + o.ttlSeconds;
  if (expiresAt > 0xffffffff) throw new IssueV2Error('expires_out_of_range', `expiresAt ${expiresAt}`);
  if (expiresAt * 1000 - o.nowMs > (o.maxTtlMs ?? DEFAULT_MAX_TTL_MS)) throw new IssueV2Error('lifetime_exceeds_max_ttl', `a lifetime over maxTtl`);
  if (o.epoch.seals >= EPOCH_SEAL_LIMIT) throw new IssueV2Error('epoch_exhausted', 'the epoch key has sealed 2^24 tokens');
  if (o.epoch.key.length !== KEY_BYTES) throw new IssueV2Error('bad_key', `an epoch key of ${o.epoch.key.length} bytes`);
  checkTokenFields({ userData: o.userData ?? new Uint8Array(0), allocationId: o.allocationId, playerId: o.playerId, simId: o.simId });
  try {
    judgedAddrSet(o.addrSet);
  } catch (e) {
    if (!(e instanceof ProtocolError)) throw e; // WireErrorV2 is one
    throw new IssueV2Error('bad_address_set', e.message);
  }
  const { nonce, kTok } = drawSecrets();
  const plaintext = encodeTokenV2Plaintext({ suite: o.suite, addrSet: o.addrSet, kTok, allocationId: o.allocationId, playerId: o.playerId, simId: o.simId, userData: o.userData ?? new Uint8Array(0) });
  const sealedToken = sealTokenV2(o.epoch.key, nonce, o.protocolId, o.epoch.keyId, expiresAt, plaintext);
  wipe('token.issuerPlain', plaintext);
  o.epoch.seals++;
  return { expiresAt, entry: { addrSet: o.addrSet, suite: o.suite, keyId: o.epoch.keyId, nonce, sealedToken, kTok } };
}

/** A production issue: the nonce and K_tok come from node:crypto, always. */
export function issueTokenV2(o: IssueV2Options): ClientTokenV2 {
  const { expiresAt, entry } = issueEntryWith(o, () => {
    const raw = randomBytes(KEY_BYTES);
    const kTok = new Uint8Array(raw);
    wipe('token.issueDraw', raw);
    return { nonce: new Uint8Array(randomBytes(NONCE_BYTES)), kTok };
  });
  return { protocolId: o.protocolId, expiresAt, entries: [entry] };
}
