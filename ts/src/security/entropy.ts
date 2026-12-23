import { randomFillSync } from 'node:crypto';
import { ConfigError } from '../core/config.ts';

/**
 * Injected entropy (SPEC §4.11, CONTRACTS C2). Each endpoint takes two sources: the protocol
 * source, drawn only for counter starts and challenge bytes (C7 fixes the order), and a policy
 * source for local-policy secrets such as the handshake limiter's key, so drawing those never
 * shifts the protocol stream that traces reproduce. Drivers supply the OS CSPRNG.
 */
export interface Entropy {
  /** Fills `out` entirely, or throws EntropyError and consumes nothing. */
  fill(out: Uint8Array): void;
}

/** A refused draw: the source could not supply the bytes. Distinct from ProtocolError and every other error. */
export class EntropyError extends Error {
  override name = 'EntropyError';
  readonly code = 'entropy_refused';
}

/** The OS CSPRNG. */
export const osEntropy: Entropy = {
  fill(out: Uint8Array): void {
    randomFillSync(out);
  },
};

/**
 * Refuses an entropy option written with no value, undefined or null (M2WP4-TS-ENTROPY-FALLBACK): a
 * caller that named the option meant a source, so a silent osEntropy would turn a seeded run into a
 * random one.
 */
export function refuseUndefinedEntropy(options: object, fields: readonly string[]): void {
  for (const field of fields) {
    const value = field in options ? (options as Record<string, unknown>)[field] : osEntropy;
    if (value === undefined || value === null) {
      throw new ConfigError(field, 'entropy_undefined', 'an entropy option is present with no value; leave the key out to mean the default');
    }
  }
}

/**
 * Test only: a finite byte stream. A draw longer than what remains is refused with EntropyError
 * and consumes nothing.
 */
export class ByteStreamEntropy implements Entropy {
  private readonly bytes: Uint8Array;
  private offset = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes.slice();
  }

  get remaining(): number {
    return this.bytes.length - this.offset;
  }

  fill(out: Uint8Array): void {
    if (out.length > this.remaining) throw new EntropyError(`draw of ${out.length} bytes with ${this.remaining} remaining`);
    out.set(this.bytes.subarray(this.offset, this.offset + out.length));
    this.offset += out.length;
  }
}

/** A counter start from 8 drawn bytes: read as u64 little-endian, low 52 bits kept, so it is below 2^52. */
export function counterStartFrom(bytes: Uint8Array): number {
  const v = new DataView(bytes.buffer, bytes.byteOffset, 8);
  return (v.getUint32(4, true) & 0xfffff) * 0x100000000 + v.getUint32(0, true);
}
