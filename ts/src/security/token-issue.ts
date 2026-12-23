import {
  DEFAULT_MAX_TTL_MS,
  MAX_ADDRESS_BYTES,
  MAX_USER_DATA_BYTES,
  TokenIssueError,
  encodeTokenPlaintext,
  sealToken,
  type ConnectToken,
  type IssueTokenOptions,
} from './token.ts';

/**
 * INTERNAL: token issuance with the secrets' source as a parameter (review A). Only token.ts
 * (issueConnectToken, node:crypto) and test-seam.ts (issueConnectTokenForTest, a
 * SeededTestEntropy) import it; src/index.ts never re-exports it, test/barrel.test.ts checks that
 * at run time, and test/seeded-seam.test.ts fails if any other module under src/ imports it.
 *
 * token.ts and this module import each other. Neither runs the other's code while it loads (each
 * binding is used only inside a function), so the cycle is safe in either load order.
 */

export const isU32 = (v: number): boolean => Number.isInteger(v) && v >= 0 && v <= 0xffffffff;

/** Refuses a protocolId or expiresAt that is not a u32, before anything is drawn or sealed. */
export function checkProtocolIdAndExpiry(protocolId: number, expiresAt: number): void {
  if (!isU32(protocolId)) throw new TokenIssueError('bad_protocol_id', `protocolId ${String(protocolId)} is not an integer in [0, 2^32 − 1]`);
  if (!isU32(expiresAt)) throw new TokenIssueError('expires_out_of_range', `expiresAt ${String(expiresAt)} is not an integer in [0, 2^32 − 1]`);
}

/** A token's secrets: both traffic keys and the nonce. */
export interface TokenSecrets {
  clientToServerKey: Uint8Array;
  serverToClientKey: Uint8Array;
  nonce: Uint8Array;
}

/** Validates the options, draws the secrets once, then seals. */
export function issueWith(o: IssueTokenOptions, drawSecrets: () => TokenSecrets): ConnectToken {
  // Every refusal comes before any key or nonce is drawn (review S2).
  if (!isU32(o.clientId)) throw new TokenIssueError('bad_client_id', `clientId ${String(o.clientId)} is not an integer in [0, 2^32 − 1]`);
  if (!isU32(o.protocolId)) throw new TokenIssueError('bad_protocol_id', `protocolId ${String(o.protocolId)} is not an integer in [0, 2^32 − 1]`);
  // A NaN now would also skip the max-TTL MUST below (NaN compares false).
  if (!Number.isSafeInteger(o.nowMs) || o.nowMs < 0) throw new TokenIssueError('bad_now', `nowMs ${String(o.nowMs)} is not a safe integer ≥ 0`);
  const userData = o.userData ?? new Uint8Array(0);
  if (o.address.length === 0 || o.address.length > MAX_ADDRESS_BYTES) throw new TokenIssueError('bad_address', `an address is 1..256 bytes, not ${o.address.length}`);
  if (userData.length > MAX_USER_DATA_BYTES) throw new TokenIssueError('user_data_too_large', `userData of ${userData.length} bytes exceeds ${MAX_USER_DATA_BYTES}`);
  if (!Number.isSafeInteger(o.ttlSeconds) || o.ttlSeconds <= 0) throw new TokenIssueError('bad_lifetime', `ttl ${o.ttlSeconds} s is not a positive integer`);
  const expiresAt = Math.floor(o.nowMs / 1000) + o.ttlSeconds;
  const maxTtlMs = o.maxTtlMs ?? DEFAULT_MAX_TTL_MS;
  // A NaN maxTtl would let any lifetime through; the issuer limits are a MUST.
  if (!Number.isSafeInteger(maxTtlMs) || maxTtlMs < 0) throw new TokenIssueError('bad_max_ttl', `maxTtl ${maxTtlMs} is not a whole number of milliseconds`);
  if (expiresAt * 1000 - o.nowMs > maxTtlMs) throw new TokenIssueError('lifetime_exceeds_max_ttl', `lifetime ${expiresAt * 1000 - o.nowMs} ms exceeds maxTtl ${maxTtlMs} ms`);
  checkProtocolIdAndExpiry(o.protocolId, expiresAt);
  const { clientToServerKey, serverToClientKey, nonce } = drawSecrets();
  const address = o.address.slice();
  const plaintext = encodeTokenPlaintext({ clientId: o.clientId, address, clientToServerKey, serverToClientKey, userData });
  const sealed = sealToken(o.serverKey, nonce, o.protocolId, expiresAt, plaintext);
  return { protocolId: o.protocolId, clientId: o.clientId, expiresAt, nonce, sealed, address, clientToServerKey, serverToClientKey };
}
