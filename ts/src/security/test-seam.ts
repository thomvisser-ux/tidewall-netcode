import { rngNext, rngSeed, type RngState } from '../core/rng.ts';
import { KEY_BYTES, NONCE_BYTES } from './crypto.ts';
import type { Entropy } from './entropy.ts';
import type { ConnectToken, IssueTokenOptions } from './token.ts';
import { attachTestHooks, testHooksOf, type TestHooks } from '../net/test-hooks-v2.ts';
import { issueWith } from './token-issue.ts';
import { setWipeObserver, type WipeObserver } from './wipe.ts';

export { referencePolicyV2 } from '../net/reference-policy-v2.ts';
export { NullSchedulerV2 } from '../net/null-scheduler-v2.ts';
export { WIPE_SITES, type WipeObserver, type WipeSite } from './wipe.ts';

/**
 * TEST ONLY: the seedable token and key randomness seam (docs/m2/CONTRACTS.md C16 › Entropy and
 * keys, M2PREP-P3). Everything here is predictable from a seed. It lives apart from entropy.ts,
 * crypto.ts and token.ts so that src/index.ts, which re-exports those, can never carry it
 * (review A): test/barrel.test.ts checks the barrel at run time, and test/seeded-seam.test.ts
 * fails if any module under src/ imports this one.
 */

/**
 * Why the test-only seeded seam refused. invalid_seed: the seed is not a u32.
 * invalid_stream_kind: a stream kind outside C16's layout (0..=4).
 * not_seeded_test_entropy: a test-only entry point (issueConnectTokenForTest, testKey) was handed
 * a source that is not a SeededTestEntropy, such as osEntropy or a ByteStreamEntropy. It throws
 * rather than draw from that source, so a run that asked for determinism never silently gets
 * real randomness, and the seam never accepts a look-alike object.
 */
export type TestEntropyErrorCode = 'invalid_seed' | 'invalid_stream_kind' | 'not_seeded_test_entropy';

/** A refusal of the test-only seeded seam (TestEntropyErrorCode). Nothing was drawn. */
export class TestEntropyError extends Error {
  override name = 'TestEntropyError';
  readonly code: TestEntropyErrorCode;

  constructor(code: TestEntropyErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/**
 * TEST ONLY: a deterministic source for byte-identical harness runs (docs/m2/CONTRACTS.md C16
 * › Entropy and keys, M2PREP-P3). Its bytes are predictable from the seed, so a key or token
 * drawn from it is no secret at all. Production code never constructs one: production keys,
 * nonces and endpoint entropy come from node:crypto (osEntropy, randomKey, randomNonce,
 * issueConnectToken), whose signatures take no source, and test/seeded-seam.test.ts fails if any
 * module under src/ imports this module, or imports anything dynamically.
 *
 * The bytes are successive rngNext() words of xoshiro128** seeded by rngSeed(seed), each written
 * little-endian. A fill of n bytes draws ceil(n / 4) words and discards the unused bytes of the
 * last, so every fill starts on a fresh word: the same layout as Rust's netcore_dst
 * StreamEntropy. It never refuses a draw.
 */
export class SeededTestEntropy implements Entropy {
  readonly #rng: RngState;

  constructor(seed: number) {
    if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff) throw new TestEntropyError('invalid_seed', `seed ${String(seed)} is not a u32`);
    this.#rng = rngSeed(seed);
  }

  /** Whether `source` is a SeededTestEntropy built by this module (a brand check, not duck typing). */
  static is(source: unknown): source is SeededTestEntropy {
    return typeof source === 'object' && source !== null && #rng in source;
  }

  fill(out: Uint8Array): void {
    for (let i = 0; i < out.length; i += 4) {
      const word = rngNext(this.#rng);
      for (let b = 0; b < 4 && i + b < out.length; b++) out[i + b] = (word >>> (8 * b)) & 0xff;
    }
  }
}

/** TEST ONLY: the hooks a set of options carries, for a harness that merges options into new ones. */
export { testHooksOf };

/** TEST ONLY: `observer` sees every wipe until the returned function is called (W12-V1). */
export function observeWipes(observer: WipeObserver): () => void {
  setWipeObserver(observer);
  return () => setWipeObserver(null);
}

/**
 * TEST ONLY: a v2 endpoint's options with test hooks attached: pinned keys, the key-update threshold,
 * a preset failure count, a breaker or scheduler mutant (review C8; C8v2's trace headers). Only this
 * seam can attach them, so production options cannot carry one.
 */
export function withTestHooks<T extends object>(options: T, hooks: TestHooks): T {
  return attachTestHooks(options, hooks);
}

/** Returns `source` when it is a SeededTestEntropy; otherwise throws not_seeded_test_entropy naming `what`. */
export function requireSeededTestEntropy(source: unknown, what: string): SeededTestEntropy {
  if (!SeededTestEntropy.is(source)) throw new TestEntropyError('not_seeded_test_entropy', `${what} draws only from a SeededTestEntropy`);
  return source;
}

/**
 * TEST ONLY: a key drawn from a SeededTestEntropy, for byte-deterministic harness runs (a server
 * token key). It is predictable from the seed. Throws TestEntropyError (not_seeded_test_entropy)
 * for any other source rather than fall back to randomKey().
 */
export function testKey(source: SeededTestEntropy): Uint8Array {
  const key = new Uint8Array(KEY_BYTES);
  requireSeededTestEntropy(source, 'testKey').fill(key);
  return key;
}

/**
 * TEST ONLY: issueConnectToken with its secrets drawn from a SeededTestEntropy, for
 * byte-deterministic harness runs (M2PREP-P3). The token's keys are predictable from the seed.
 * One 76-byte draw, after every refusal: bytes 0..12 the nonce, 12..44 the client → server key,
 * 44..76 the server → client key (Rust's token::issue layout). Throws TestEntropyError
 * (not_seeded_test_entropy), before anything else, for any other source.
 */
export function issueConnectTokenForTest(o: IssueTokenOptions, source: SeededTestEntropy): ConnectToken {
  const seeded = requireSeededTestEntropy(source, 'issueConnectTokenForTest');
  return issueWith(o, () => {
    const draw = new Uint8Array(NONCE_BYTES + 2 * KEY_BYTES);
    seeded.fill(draw);
    return {
      nonce: draw.slice(0, NONCE_BYTES),
      clientToServerKey: draw.slice(NONCE_BYTES, NONCE_BYTES + KEY_BYTES),
      serverToClientKey: draw.slice(NONCE_BYTES + KEY_BYTES),
    };
  });
}
