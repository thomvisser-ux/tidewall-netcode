import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { COUNTER_LIMIT, NONCE_BYTES, TAG_BYTES, nonceFromCounter, open, seal } from '../security/crypto.ts';
import { readSealedToken } from '../security/token.ts';
import type { FatalReason } from './reliable.ts';

/**
 * Outer datagram framing shared by NetServer and NetClient.
 *
 * ConnectRequest (plaintext, token sealed for the server):
 *   u8 type | u32 protocolId | u32 expiresAt | 12B nonce | varBytes sealedToken
 * All other packets:
 *   u8 type | u64le counter | ChaCha20-Poly1305(plaintext) | 16B tag
 *   AAD = u32 protocolId | u8 type; nonce = 0x00000000 | u64le counter
 */
export const PacketType = {
  ConnectRequest: 0,
  Challenge: 1,
  ChallengeResponse: 2,
  Data: 3,
  Disconnect: 4,
} as const;

/** PROTOCOL §Sizes: no datagram larger than this is sent, and a larger one is dropped on receipt. */
export const MAX_DATAGRAM = 1200;
/** Every received datagram ends in exactly one disposition (PROTOCOL §Receive processing). */
export type Disposition = 'ignore' | 'ignore_after_auth' | 'accept' | 'fatal';

/** Why a connection (or a client's attempt) closed (CONTRACTS C7 close reasons). */
export type CloseReason =
  | 'peer_disconnect' // an authenticated Disconnect
  | 'fatal_receive' // a FATAL receive (§Receive processing)
  | 'inactivity' // the inactivity timeout (S8)
  | 'handshake_timeout' // the client abandoned its attempt (§Handshake, local)
  | 'send_limit' // S2
  | 'ids_exhausted' // S3
  | 'counter_exhausted' // the next counter would be 2^53
  | 'internal' // a scheduler's InvalidPlan
  | 'local_disconnect'; // disconnect() or close()

/**
 * Why a fatal_receive close happened, for onClose (review C8): a Data plaintext's FatalReason
 * (PROTOCOL Data steps 8, 10 and 11), or an authenticated Challenge whose plaintext is not 16 bytes
 * (Challenge step 4). Every other CloseReason carries a null cause.
 */
export type FatalCause = FatalReason | 'challenge_length';

export const SEALED_HEADER_BYTES = 9;
export const SEALED_OVERHEAD = SEALED_HEADER_BYTES + TAG_BYTES;
export const CHALLENGE_BYTES = 16;
export { NONCE_BYTES };

/**
 * The packet AAD, u32 protocolId ‖ u8 type, written by ByteWriter (like tokenAad): a protocolId
 * or type out of range is a caller bug that throws EncodeError, never one masked into a
 * valid-looking AAD (review S3).
 */
function aad(protocolId: number, type: number): Uint8Array {
  return new ByteWriter(5).u32(protocolId).u8(type).finish();
}

export interface ConnectRequest {
  protocolId: number;
  /** Unix seconds, cleartext. */
  expiresAt: number;
  nonce: Uint8Array;
  sealedToken: Uint8Array;
}

/**
 * ConnectRequest step 1 (C9 0x07): u8 0 | u32 protocolId | u32 expiresAt | 12B nonce | varBytes
 * sealedToken(88..1024), no trailing bytes. Throws ProtocolError. The server's receive path calls
 * this same function. The returned byte fields are copies.
 */
export function decodeConnectRequest(data: Uint8Array): ConnectRequest {
  const r = new ByteReader(data);
  const type = r.u8();
  if (type !== PacketType.ConnectRequest) throw new ProtocolError(`type ${type} is not a ConnectRequest`);
  const protocolId = r.u32();
  const expiresAt = r.u32();
  const nonce = r.bytes(NONCE_BYTES).slice();
  const sealedToken = readSealedToken(r).slice();
  r.expectEnd();
  return { protocolId, expiresAt, nonce, sealedToken };
}

/** Counters are u64 with valid values [0, 2^53) (PROTOCOL §Keys, nonces and counters); defined in security/crypto.ts. */
export { COUNTER_LIMIT };

/** PROTOCOL §Sizes: the largest sealed plaintext, so the datagram is at most MAX_DATAGRAM (1175). */
export const MAX_SEALED_PLAINTEXT = MAX_DATAGRAM - SEALED_OVERHEAD;

/**
 * Why a seal was refused, sealing nothing. counter_exhausted: the counter is not in [0, 2^53), and
 * the sender closes the connection instead (C3). too_long: the plaintext is over 1175 bytes, so the
 * datagram would exceed MAX_DATAGRAM. bad_type: the type is not a sealed type (1–4). bad_start: a
 * send counter's start is not a counter in [0, 2^53).
 */
export type SealErrorCode = 'counter_exhausted' | 'too_long' | 'bad_type' | 'bad_start';

export class SealError extends Error {
  override name = 'SealError';
  readonly code: SealErrorCode;

  constructor(code: SealErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/**
 * One sender's counter sequence for one attempt: it starts at the drawn start and adds 1 per
 * sealed packet. take() refuses, without advancing, once the next counter would be 2^53.
 */
export class SendCounter {
  private next: number;

  constructor(start: number) {
    if (!Number.isSafeInteger(start) || start < 0 || start >= COUNTER_LIMIT) throw new SealError('bad_start', `counter start ${start} is not a counter in [0, 2^53)`);
    this.next = start;
  }

  get exhausted(): boolean {
    return this.next >= COUNTER_LIMIT;
  }

  /** The next counter to seal under. Throws SealError once 2^53 is reached. */
  take(): number {
    if (this.exhausted) throw new SealError('counter_exhausted', `counter ${this.next} is at or above 2^53`);
    return this.next++;
  }
}

/**
 * Seals a packet. Throws SealError (sealing nothing) for a type outside 1–4, a plaintext over 1175
 * bytes, or a counter outside [0, 2^53), and EncodeError (sealing nothing) for a protocolId that is
 * not a u32, a caller bug.
 */
export function sealPacket(
  type: number,
  protocolId: number,
  counter: number,
  key: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  if (!Number.isInteger(type) || type < PacketType.Challenge || type > PacketType.Disconnect) throw new SealError('bad_type', `type ${type} is not a sealed type (1–4)`);
  if (plaintext.length > MAX_SEALED_PLAINTEXT) throw new SealError('too_long', `plaintext of ${plaintext.length} bytes exceeds ${MAX_SEALED_PLAINTEXT}`);
  if (!Number.isSafeInteger(counter) || counter < 0 || counter >= COUNTER_LIMIT) throw new SealError('counter_exhausted', `counter ${counter} is not in [0, 2^53)`);
  const sealed = seal(key, nonceFromCounter(counter), aad(protocolId, type), plaintext);
  const out = new Uint8Array(SEALED_HEADER_BYTES + sealed.length);
  const view = new DataView(out.buffer);
  out[0] = type;
  view.setUint32(1, counter >>> 0, true);
  view.setUint32(5, Math.floor(counter / 0x100000000), true);
  out.set(sealed, SEALED_HEADER_BYTES);
  return out;
}

/**
 * PROTOCOL §Receive processing rule 3 (and rule 1's upper bound, so the decoder is safe on its own):
 * at least 25 and at most MAX_DATAGRAM bytes, and a counter below 2^53. The type byte is returned
 * raw; the state gate judges it.
 */
export function readSealedHeader(data: Uint8Array): { type: number; counter: number } | null {
  if (data.length < SEALED_OVERHEAD || data.length > MAX_DATAGRAM) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const high = view.getUint32(5, true);
  if (high >= COUNTER_LIMIT / 0x100000000) return null; // keep counters below 2^53
  return { type: data[0]!, counter: high * 0x100000000 + view.getUint32(1, true) };
}

/**
 * Opens a sealed packet whose header readSealedHeader returned. Returns null only for an
 * authentication failure (forged, corrupted, or sealed under another key, protocolId or type);
 * throws EncodeError for a protocolId that is not a u32, a caller bug, and opens nothing.
 */
export function openPacket(
  data: Uint8Array,
  protocolId: number,
  key: Uint8Array,
  header: { type: number; counter: number },
): Uint8Array | null {
  return open(key, nonceFromCounter(header.counter), aad(protocolId, header.type), data.subarray(SEALED_HEADER_BYTES));
}
