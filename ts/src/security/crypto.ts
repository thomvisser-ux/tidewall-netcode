import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { wipe } from './wipe.ts';

/**
 * Authenticated encryption for every sealed packet: ChaCha20-Poly1305 (RFC 8439) with a
 * per-direction key and a nonce derived from the packet counter.
 *
 * The invariant is that no (key, nonce) pair is ever sealed twice (PROTOCOL §Keys, nonces and
 * counters). One direction per key is not enough on its own: a token's keys outlive any one
 * attempt, so every attempt that seals under them must use counters no other attempt uses.
 * v1 gets there from a random counter start per attempt (drawn from the protocol entropy), one
 * handshake state per token and a used-token record that outlives it, and a server and client
 * that never seal at or above 2^53. Only a server restarted inside a token's lifetime is left,
 * with the probabilistic bound of SPEC §4.5.
 */

/**
 * Counters are u64 with valid values [0, 2^53) (PROTOCOL §Keys, nonces and counters). Defined
 * once, here, beside the nonce and the replay window that bound counters by it; net/packet.ts
 * re-exports it (it imports this module, so the constant cannot live there without a cycle).
 */
export const COUNTER_LIMIT = 2 ** 53;

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;

export function randomKey(): Uint8Array {
  return new Uint8Array(randomBytes(KEY_BYTES));
}

export function randomNonce(): Uint8Array {
  return new Uint8Array(randomBytes(NONCE_BYTES));
}

/**
 * Why no nonce was derived. counter_out_of_range: the counter is not a safe integer in
 * [0, 2^53). A nonce must never repeat under one key, so the derivation refuses an
 * out-of-range counter itself rather than trust its caller (each caller judges it first).
 */
export type NonceErrorCode = 'counter_out_of_range';

export class NonceError extends Error {
  override name = 'NonceError';
  readonly code: NonceErrorCode;

  constructor(code: NonceErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** 4 zero bytes followed by the counter as u64 little-endian. Throws NonceError unless the counter is an integer in [0, 2^53). */
export function nonceFromCounter(counter: number): Uint8Array {
  if (!Number.isInteger(counter) || counter < 0 || counter >= COUNTER_LIMIT) throw new NonceError('counter_out_of_range', `counter ${String(counter)} is not in [0, 2^53)`);
  const nonce = new Uint8Array(NONCE_BYTES);
  const view = new DataView(nonce.buffer);
  view.setUint32(4, counter >>> 0, true);
  view.setUint32(8, Math.floor(counter / 0x100000000), true);
  return nonce;
}

/** Returns ciphertext || tag. */
export function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  const body = cipher.update(plaintext);
  const tail = cipher.final();
  const tag = cipher.getAuthTag();
  const out = new Uint8Array(body.length + tail.length + TAG_BYTES);
  out.set(body, 0);
  out.set(tail, body.length);
  out.set(tag, body.length + tail.length);
  return out;
}

/** Returns the plaintext, or null if the data was forged, corrupted, or sealed with another key. */
export function open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array | null {
  if (sealed.length < TAG_BYTES) return null;
  const bodyLength = sealed.length - TAG_BYTES;
  let body: Buffer | null = null;
  let tail: Buffer | null = null;
  try {
    const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad, { plaintextLength: bodyLength });
    decipher.setAuthTag(sealed.subarray(bodyLength));
    body = decipher.update(sealed.subarray(0, bodyLength));
    tail = decipher.final();
    const out = new Uint8Array(body.length + tail.length);
    out.set(body, 0);
    out.set(tail, body.length);
    return out;
  } catch {
    return null;
  } finally {
    wipe('crypto.openBody', body, tail); // what was opened, the AEAD's own copy: what `out` returns is the caller's
  }
}

/**
 * Sliding-window replay protection (PROTOCOL §Replay window, W = 256). A receiver calls
 * check() before the AEAD and commit() only after authentication succeeds, so a forged
 * packet cannot burn a valid counter. commit() re-evaluates acceptability and refuses (false)
 * when it no longer holds: a duplicate authenticated in the same batch, or a counter the window
 * moved past meanwhile. Without the re-check a stale commit would overwrite the ring slot of a
 * committed counter and make that counter acceptable again. A refused commit is IGNORE.
 */
export class ReplayWindow {
  static readonly SIZE = 256;
  /** Counter held in each slot; -1 when empty. Counters in (H − W, H] occupy distinct slots. */
  private readonly seen = new Float64Array(ReplayWindow.SIZE).fill(-1);
  /** H, the highest committed counter; -1 while nothing is committed. */
  private top = -1;

  /** acceptable(c) ⇔ c < 2^53 ∧ (nothing committed ∨ c + W > H) ∧ c has not been committed. */
  check(counter: number): boolean {
    if (!Number.isInteger(counter) || counter < 0 || counter >= COUNTER_LIMIT) return false;
    if (this.top >= 0 && counter + ReplayWindow.SIZE <= this.top) return false;
    return this.seen[counter % ReplayWindow.SIZE] !== counter;
  }

  /** H, the highest committed counter, or null while nothing is committed (C5, C-E7). */
  highest(): number | null {
    return this.top >= 0 ? this.top : null;
  }

  /** The committed counters in (H − W, H], ascending: the window's canonical part (C5, C-E7; C7). */
  committed(): number[] {
    if (this.top < 0) return [];
    const floor = this.top - ReplayWindow.SIZE;
    return [...this.seen].filter((c) => c > floor && c >= 0 && c <= this.top).sort((x, y) => x - y);
  }

  /** Commits c when it is still acceptable and returns true; otherwise changes nothing and returns false. */
  commit(counter: number): boolean {
    if (!this.check(counter)) return false;
    this.seen[counter % ReplayWindow.SIZE] = counter;
    if (counter > this.top) this.top = counter;
    return true;
  }
}
