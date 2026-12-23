import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { checkNumber } from '../core/config.ts';
import { KEY_BYTES, NONCE_BYTES, open, randomKey, randomNonce, seal } from './crypto.ts';
import { checkProtocolIdAndExpiry, issueWith } from './token-issue.ts';

/**
 * Connect tokens (the netcode.io model; PROTOCOL §Connect token).
 *
 * An authenticated web backend (matchmaker) issues a token over HTTPS. The token holds a
 * private part sealed with a key shared only by the backend and the game servers, carrying the
 * client id, exactly one server address, fresh per-session keys for each direction, and
 * userData. The client receives the same keys in the clear (over HTTPS) plus the opaque sealed
 * part, and a socket address to send to, supplied alongside the token.
 *
 * An address is opaque: 1..256 bytes that the protocol never interprets. A server compares the
 * token's address bytewise with its configured public address; no text decoding takes part,
 * so two byte strings that decode to the same text never compare equal.
 */

export const MAX_USER_DATA_BYTES = 256;
export const MAX_ADDRESS_BYTES = 256;
/** The smallest valid sealed token: a plaintext with a 1-byte address and no userData, plus its tag. */
export const MIN_SEALED_TOKEN_BYTES = 88;
export const MAX_SEALED_TOKEN_BYTES = 1024;
/** The largest token plaintext: a 1024-byte sealed token less its 16-byte tag (C4 TokenScratch). */
export const MAX_TOKEN_PLAINTEXT_BYTES = MAX_SEALED_TOKEN_BYTES - 16;
/** PROTOCOL §Connect token › Validity: the skew allowed beyond maxTtl. */
export const TOKEN_SKEW_MS = 5000;
/** The deployment's maxTtl unless configured. */
export const DEFAULT_MAX_TTL_MS = 30_000;

export type TokenTimeVerdict = 'valid' | 'expired' | 'beyond_max_ttl';

/**
 * PROTOCOL ConnectRequest step 3, on the cleartext expiresAt (Unix seconds), against the server's
 * token time (the highest Unix ms it has seen): invalid once token time ≥ expiresAt × 1000, and
 * refused when expiresAt × 1000 exceeds token time + maxTtl + TOKEN_SKEW.
 */
export function checkTokenTime(expiresAt: number, tokenTimeMs: number, maxTtlMs: number): TokenTimeVerdict {
  // A NaN maxTtl would make the upper bound never refuse: a ConfigError, never a silent pass.
  checkNumber(maxTtlMs, 'maxTtlMs', { min: 0, integer: true });
  const expiresAtMs = expiresAt * 1000;
  if (tokenTimeMs >= expiresAtMs) return 'expired';
  if (expiresAtMs > tokenTimeMs + maxTtlMs + TOKEN_SKEW_MS) return 'beyond_max_ttl';
  return 'valid';
}

/** The token's private part, as the server opens it. */
export interface ConnectTokenPrivate {
  clientId: number;
  /** Opaque bytes, compared bytewise with the server's configured public address. */
  address: Uint8Array;
  clientToServerKey: Uint8Array;
  serverToClientKey: Uint8Array;
  userData: Uint8Array;
}

/** The client token: everything the client holds. Deliver over an authenticated, encrypted channel only. */
export interface ConnectToken {
  protocolId: number;
  clientId: number;
  /** Unix seconds. */
  expiresAt: number;
  nonce: Uint8Array;
  sealed: Uint8Array;
  /** The token's one server address, opaque to the client: it never sends to it. */
  address: Uint8Array;
  clientToServerKey: Uint8Array;
  serverToClientKey: Uint8Array;
}

export interface IssueTokenOptions {
  protocolId: number;
  /** The 32-byte token key shared by the backend and the game servers. */
  serverKey: Uint8Array;
  clientId: number;
  /** The one server address, 1..256 opaque bytes. */
  address: Uint8Array;
  /** The issuer's Unix time, ms. */
  nowMs: number;
  ttlSeconds: number;
  /** The deployment's maxTtl, shared with the servers; 30 000 ms unless configured. */
  maxTtlMs?: number;
  userData?: Uint8Array;
}

/**
 * Why the issuer (or sealToken) refused. bad_client_id / bad_protocol_id: not an integer in
 * [0, 2^32 − 1]. bad_now: nowMs is not a safe integer ≥ 0 (NaN, an infinity, a fraction, a
 * negative). expires_out_of_range: the expiresAt (floor(nowMs / 1000) + ttl, or sealToken's own)
 * is not a u32. bad_lifetime: ttl is not a positive integer. bad_max_ttl, lifetime_exceeds_max_ttl:
 * the Issuer limits MUST. bad_address, user_data_too_large, sealed_too_large, plaintext_too_large:
 * the sizes. entropy_option_refused: issueConnectToken was handed an `entropy` option; it draws
 * only from node:crypto, and refuses rather than ignore a source the caller meant it to use (a
 * deterministic test run goes through issueConnectTokenForTest).
 */
export type TokenIssueErrorCode =
  | 'bad_address'
  | 'user_data_too_large'
  | 'lifetime_exceeds_max_ttl'
  | 'bad_lifetime'
  | 'bad_max_ttl'
  | 'sealed_too_large'
  | 'plaintext_too_large'
  | 'bad_client_id'
  | 'bad_protocol_id'
  | 'bad_now'
  | 'expires_out_of_range'
  | 'entropy_option_refused';

/** An issuer refusal (PROTOCOL §Connect token › Issuer limits); nothing was issued. */
export class TokenIssueError extends Error {
  override name = 'TokenIssueError';
  readonly code: TokenIssueErrorCode;

  constructor(code: TokenIssueErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

function tokenAad(protocolId: number, expiresAt: number): Uint8Array {
  return new ByteWriter(8).u32(protocolId).u32(expiresAt).finish();
}

/**
 * Seals a token plaintext with every value explicit (C4 seal_token): ChaCha20-Poly1305 under the
 * token key, nonce = the ConnectRequest nonce, AAD = u32 protocolId ‖ u32 expiresAt. Refuses a
 * plaintext over 1008 bytes, which could not fit a 1024-byte sealed token.
 */
export function sealToken(key: Uint8Array, nonce: Uint8Array, protocolId: number, expiresAt: number, plaintext: Uint8Array): Uint8Array {
  checkProtocolIdAndExpiry(protocolId, expiresAt);
  if (plaintext.length > MAX_TOKEN_PLAINTEXT_BYTES) {
    throw new TokenIssueError('plaintext_too_large', `token plaintext of ${plaintext.length} bytes exceeds ${MAX_TOKEN_PLAINTEXT_BYTES}`);
  }
  return seal(key, nonce, tokenAad(protocolId, expiresAt), plaintext);
}

/** Encodes a token plaintext: u32 clientId | varU 1 | varBytes address | c2sKey | s2cKey | varBytes userData. */
export function encodeTokenPlaintext(p: ConnectTokenPrivate): Uint8Array {
  return new ByteWriter(128 + p.address.length + p.userData.length)
    .u32(p.clientId)
    .varU(1)
    .varBytes(p.address)
    .bytes(p.clientToServerKey)
    .bytes(p.serverToClientKey)
    .varBytes(p.userData)
    .finish();
}

function readAddress(r: ByteReader): Uint8Array {
  const count = r.varU();
  if (count !== 1) throw new ProtocolError(`a v1 token carries exactly one address, not ${count}`);
  const address = r.varBytes(MAX_ADDRESS_BYTES);
  if (address.length === 0) throw new ProtocolError('an address is 1..256 bytes, not empty');
  return address.slice();
}

/** Decodes a token plaintext (C9 0x08). Throws ProtocolError: n ≠ 1, a bad address, over-long userData, trailing bytes. */
export function decodeTokenPlaintext(plaintext: Uint8Array): ConnectTokenPrivate {
  const r = new ByteReader(plaintext);
  const clientId = r.u32();
  const address = readAddress(r);
  const clientToServerKey = r.bytes(KEY_BYTES).slice();
  const serverToClientKey = r.bytes(KEY_BYTES).slice();
  const userData = r.varBytes(MAX_USER_DATA_BYTES).slice();
  r.expectEnd();
  return { clientId, address, clientToServerKey, serverToClientKey, userData };
}

/**
 * Issues a token. Throws TokenIssueError rather than issue one the protocol forbids. Its keys and
 * nonce come from node:crypto, always: the options take no entropy source, and one passed anyway
 * is refused (entropy_option_refused), never ignored.
 */
export function issueConnectToken(o: IssueTokenOptions): ConnectToken {
  if (typeof o === 'object' && o !== null && 'entropy' in o) {
    throw new TokenIssueError('entropy_option_refused', 'issueConnectToken draws only from node:crypto; a seeded test run uses issueConnectTokenForTest');
  }
  return issueWith(o, () => ({ clientToServerKey: randomKey(), serverToClientKey: randomKey(), nonce: randomNonce() }));
}

export type TokenOpenFailure = 'authentication' | 'malformed' | 'address_mismatch';

/**
 * PROTOCOL ConnectRequest steps 5 and 6: opens and decodes a sealed token, then compares its
 * address bytewise with `expectedAddress`, which is required. Pure: it takes no time, because
 * every token-time check is the server's, made at step 3 (checkTokenTime). Never throws on
 * hostile input.
 */
export function openConnectToken(
  serverKey: Uint8Array,
  protocolId: number,
  expiresAt: number,
  nonce: Uint8Array,
  sealed: Uint8Array,
  expectedAddress: Uint8Array,
): { token: ConnectTokenPrivate } | { failure: TokenOpenFailure } {
  const plain = open(serverKey, nonce, tokenAad(protocolId, expiresAt), sealed);
  if (!plain) return { failure: 'authentication' };
  let token: ConnectTokenPrivate;
  try {
    token = decodeTokenPlaintext(plain);
  } catch (e) {
    if (e instanceof ProtocolError) return { failure: 'malformed' };
    throw e;
  }
  if (!sameBytes(token.address, expectedAddress)) return { failure: 'address_mismatch' };
  return { token };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Reads a sealed token: varBytes of 88..1024 bytes. Throws ProtocolError. */
export function readSealedToken(r: ByteReader): Uint8Array {
  const sealed = r.varBytes(MAX_SEALED_TOKEN_BYTES);
  if (sealed.length < MIN_SEALED_TOKEN_BYTES) throw new ProtocolError(`sealed token of ${sealed.length} bytes is under ${MIN_SEALED_TOKEN_BYTES}`);
  return sealed;
}

/**
 * The client token in PROTOCOL's layout: u32 protocolId | u32 clientId | u32 expiresAt | 12B nonce
 * | varBytes sealed(88..1024) | varU n | n × varBytes address(1..256) | c2sKey | s2cKey, with n = 1.
 */
export function serializeConnectToken(t: ConnectToken): Uint8Array {
  return new ByteWriter(128 + t.sealed.length + t.address.length)
    .u32(t.protocolId)
    .u32(t.clientId)
    .u32(t.expiresAt)
    .bytes(t.nonce)
    .varBytes(t.sealed)
    .varU(1)
    .varBytes(t.address)
    .bytes(t.clientToServerKey)
    .bytes(t.serverToClientKey)
    .finish();
}

/**
 * Decodes a client token (C9 0x0A). The protocolId is checked first, against the one the client
 * implements. Throws ProtocolError on any other protocolId, n ≠ 1, a bad address or sealed
 * length, truncation or trailing bytes.
 */
export function deserializeConnectToken(data: Uint8Array, implementedProtocolId: number): ConnectToken {
  const r = new ByteReader(data);
  const protocolId = r.u32();
  if (protocolId !== implementedProtocolId) throw new ProtocolError(`protocolId ${protocolId.toString(16)} is not implemented`);
  const clientId = r.u32();
  const expiresAt = r.u32();
  const nonce = r.bytes(NONCE_BYTES).slice();
  const sealed = readSealedToken(r).slice();
  const address = readAddress(r);
  const clientToServerKey = r.bytes(KEY_BYTES).slice();
  const serverToClientKey = r.bytes(KEY_BYTES).slice();
  r.expectEnd();
  return { protocolId, clientId, expiresAt, nonce, sealed, address, clientToServerKey, serverToClientKey };
}
