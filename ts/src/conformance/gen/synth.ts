import { ByteWriter } from '../../core/bytes.ts';
import { concat } from './record.ts';

/**
 * The packet synthesizer (CONTRACTS C8 › Receiver traces › Sources): byte-exact builders for the
 * shapes the TS reference never emits (unreliable after reliable, descending ids, a repeated id in
 * one packet, an empty non-final chunk, reserved kinds, truncation, non-canonical varints) and for
 * the decoder categories' inputs. It only writes bytes: every verdict and output comes from the
 * reference's own decoders and engines, which the generator calls.
 */

/** Canonical varU, through the reference's writer. */
export function varU(v: number): Uint8Array {
  return new ByteWriter(5).varU(v).finish();
}

/** varBytes: canonical varU length, then the bytes. */
export function varBytes(b: Uint8Array): Uint8Array {
  return new ByteWriter(5 + b.length).varBytes(b).finish();
}

/** A non-canonical varU: the canonical encoding padded with continuation groups of zero. */
export function varUPadded(v: number, extraBytes: number): Uint8Array {
  const c = Array.from(varU(v));
  const last = c.length - 1;
  c[last] = c[last]! | 0x80;
  for (let i = 0; i < extraBytes; i++) c.push(i === extraBytes - 1 ? 0x00 : 0x80);
  return Uint8Array.from(c);
}

export function u16le(v: number): Uint8Array {
  return new ByteWriter(2).u16(v).finish();
}

export function u32le(v: number): Uint8Array {
  return new ByteWriter(4).u32(v).finish();
}

export function u64le(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, true);
  return out;
}

/** One reliability message as the synthesizer writes it; `raw` is spliced in as-is. */
export type SynthMessage =
  | { k: 'u'; b: Uint8Array }
  | { k: 'f'; id: number; b: Uint8Array }
  | { k: 'F'; id: number; b: Uint8Array }
  | { k: 'raw'; bytes: Uint8Array };

/** A Data plaintext: u16 seq | u16 ack | u32 ackBits | messages, in the order given. */
export function dataPlaintext(seq: number, ack: number, ackBits: number, messages: readonly SynthMessage[] = []): Uint8Array {
  const parts: Uint8Array[] = [u16le(seq), u16le(ack), u32le(ackBits >>> 0)];
  for (const m of messages) {
    if (m.k === 'raw') parts.push(m.bytes);
    else if (m.k === 'u') parts.push(Uint8Array.of(0), varBytes(m.b));
    else parts.push(Uint8Array.of(m.k === 'f' ? 1 : 2), varU(m.id), varBytes(m.b));
  }
  return concat(...parts);
}

/** A token plaintext with an explicit address count and list, so n ≠ 1 and bad lengths are writable. */
export interface SynthTokenPlaintext {
  clientId: number;
  /** The count written; the addresses' own number unless given. */
  n?: number;
  addresses: readonly Uint8Array[];
  c2sKey: Uint8Array;
  s2cKey: Uint8Array;
  userData: Uint8Array;
}

export function tokenPlaintext(t: SynthTokenPlaintext): Uint8Array {
  return concat(
    u32le(t.clientId),
    varU(t.n ?? t.addresses.length),
    ...t.addresses.map(varBytes),
    t.c2sKey,
    t.s2cKey,
    varBytes(t.userData),
  );
}

/** u8 type | u32 protocolId | u32 expiresAt | 12B nonce | varBytes sealedToken. */
export function connectRequest(protocolId: number, expiresAt: number, nonce: Uint8Array, sealedToken: Uint8Array, type = 0): Uint8Array {
  return concat(Uint8Array.of(type), u32le(protocolId), u32le(expiresAt), nonce, varBytes(sealedToken));
}

/** The client token layout, with an explicit address list (n written as the list's length unless given). */
export interface SynthClientToken {
  protocolId: number;
  clientId: number;
  expiresAt: number;
  nonce: Uint8Array;
  sealed: Uint8Array;
  n?: number;
  addresses: readonly Uint8Array[];
  c2sKey: Uint8Array;
  s2cKey: Uint8Array;
}

export function clientToken(t: SynthClientToken): Uint8Array {
  return concat(
    u32le(t.protocolId),
    u32le(t.clientId),
    u32le(t.expiresAt),
    t.nonce,
    varBytes(t.sealed),
    varU(t.n ?? t.addresses.length),
    ...t.addresses.map(varBytes),
    t.c2sKey,
    t.s2cKey,
  );
}
