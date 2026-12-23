/**
 * The C10 interop transcript's fixed content (CONTRACTS C10 › Sequence), shared by the client and
 * server roles and by their tests.
 */

/** The test harness protocolId (PROTOCOL §Versioning). */
export const PROTOCOL_ID = 0x4d500001;
/** The session declares the client → server maximum as 1 MiB (C10). Server → client is 1 MiB anyway. */
export const MAX_CLIENT_TO_SERVER = 1 << 20;
/** Step 2: reliable messages of 1 B, 5,000 B, 64 KiB and 1 MiB, back to back, in order. */
export const RELIABLE_SIZES: readonly number[] = [1, 5000, 64 * 1024, 1 << 20];
/** Step 3: 1,000 unreliable messages of 100 bytes, at most one per 10 ms, a Backpressure retried 10 ms later. */
export const UNRELIABLE_COUNT = 1000;
export const UNRELIABLE_BYTES = 100;
export const UNRELIABLE_INTERVAL_MS = 10;
/** C10 › Deadline: 3 × 44 s + the 3 s blackout, counted from the client's Connected event. */
export const DEADLINE_MS = 135_000;

/**
 * Reliable message `index` of step 2. Its bytes are a position-dependent pattern, so an echo that
 * reorders, drops or duplicates a chunk fails the byte-for-byte check; the server echoes whatever it
 * delivers and the client compares with what it sent.
 */
export function reliableMessage(index: number): Uint8Array {
  const size = RELIABLE_SIZES[index];
  if (size === undefined) throw new RangeError(`no reliable message ${index}`);
  const out = new Uint8Array(size);
  for (let j = 0; j < size; j++) out[j] = (j * 131 + (j >>> 8) * 7 + index * 29 + 1) & 0xff;
  return out;
}

/** Unreliable message i of step 3: u32le i, then 96 bytes each equal to i mod 256. */
export function unreliableMessage(i: number): Uint8Array {
  if (!Number.isInteger(i) || i < 0 || i >= UNRELIABLE_COUNT) throw new RangeError(`no unreliable message ${i}`);
  const out = new Uint8Array(UNRELIABLE_BYTES).fill(i % 256);
  new DataView(out.buffer).setUint32(0, i, true);
  return out;
}

/** Why a received unreliable message is not one of step 3's. */
export type UnreliableDefect = 'length' | 'index' | 'filler';

/** The index of a received step-3 message, or why it is not intact. */
export function readUnreliable(payload: Uint8Array): { index: number } | { defect: UnreliableDefect } {
  if (payload.length !== UNRELIABLE_BYTES) return { defect: 'length' };
  const index = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, true);
  if (index >= UNRELIABLE_COUNT) return { defect: 'index' };
  for (let j = 4; j < UNRELIABLE_BYTES; j++) if (payload[j] !== index % 256) return { defect: 'filler' };
  return { index };
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
