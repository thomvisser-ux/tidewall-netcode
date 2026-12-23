/**
 * Why an option was refused, enumerated so callers and tests match on it, never on the message.
 * The generic domain reasons: not_a_number (not a finite number: another type, NaN or an
 * infinity), not_an_integer (a fraction, or an integer beyond 2^53, where an integer belongs),
 * below_minimum, above_maximum, not_power_of_two. The reliable Config's rules, named as Rust's
 * ConfigError variants: maximum_too_large (a per-direction maximum over 1 MiB),
 * send_history_too_small (under 256), send_history_too_large (over 2^15), queue_too_large (a queue
 * bound over 2^30), queue_below_max_message (a reliable queue bound under the send maximum + 1).
 * entropy_undefined: an entropy option present with no value (M2WP4-TS-ENTROPY-FALLBACK).
 * address_not_in_set: a v2 client's server address is not in its token entry's address set.
 * entry_key_erased: a v2 client's token entry has an all-zero key: an attempt consumed it.
 * wrong_length: a key, nonce or token of a length its field cannot hold.
 * bad_address_set: an address set H.2's decoder would refuse.
 * not_for_production: a test-only policy or scheduler named without the test seam.
 * wrong_shape: a value of a form its field cannot hold, such as a hook's answer.
 */
export type ConfigErrorReason =
  | 'not_a_number'
  | 'not_an_integer'
  | 'below_minimum'
  | 'above_maximum'
  | 'not_power_of_two'
  | 'maximum_too_large'
  | 'send_history_too_small'
  | 'send_history_too_large'
  | 'queue_too_large'
  | 'queue_below_max_message'
  | 'entropy_undefined'
  | 'address_not_in_set'
  | 'entry_key_erased'
  | 'wrong_length'
  | 'bad_address_set'
  | 'not_for_production'
  | 'wrong_shape';

/**
 * Configuration checks. An option outside its domain is a ConfigError naming the field and its
 * reason, raised at construction: a NaN, an infinity, a fraction where a count belongs, or a value
 * that breaks a protocol rule is never accepted to misbehave later. `code` stays 'invalid_config'
 * for every refusal; `reason` says which.
 */
export class ConfigError extends Error {
  override name = 'ConfigError';
  readonly code = 'invalid_config';
  readonly field: string;
  readonly reason: ConfigErrorReason;

  constructor(field: string, reason: ConfigErrorReason, detail: string) {
    super(`${field}: ${detail}`);
    this.field = field;
    this.reason = reason;
  }
}

/**
 * The object without its undefined-valued keys, so spreading it never replaces a default with
 * undefined. Its type is the input's: a key it removes held undefined, so a required key survives.
 */
export function definedOnly<T extends object>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

/** The bounds a checkNumber call applies, and the reasons it reports when a bound is broken. */
export interface NumberDomain {
  min: number;
  max?: number;
  integer?: boolean;
  exclusiveMin?: boolean;
  /** The reason for a value below `min` (default below_minimum). */
  belowMinimum?: ConfigErrorReason;
  /** The reason for a value above `max` (default above_maximum). */
  aboveMaximum?: ConfigErrorReason;
}

/** 1, 2, 4, ...: for an integer already judged. */
export function isPowerOfTwo(v: number): boolean {
  return v >= 1 && 2 ** Math.round(Math.log2(v)) === v;
}

/**
 * A finite number in [min, max]; with `integer`, a safe integer. Otherwise a ConfigError whose
 * reason is the first rule broken: not_a_number, not_an_integer, the below-minimum reason, then
 * the above-maximum reason.
 */
export function checkNumber(v: unknown, field: string, o: NumberDomain): number {
  const max = o.max ?? Number.MAX_SAFE_INTEGER;
  const refuse = (reason: ConfigErrorReason): never => {
    throw new ConfigError(field, reason, `${String(v)} is not ${o.integer === true ? 'an integer' : 'a number'} in ${o.exclusiveMin === true ? '(' : '['}${o.min}, ${max}]`);
  };
  if (typeof v !== 'number' || !Number.isFinite(v)) return refuse('not_a_number');
  // A fraction, or an integer beyond 2^53 (which cannot be told from its neighbours), where an
  // integer belongs: not_an_integer, before either bound is judged.
  if (o.integer === true && !Number.isSafeInteger(v)) return refuse('not_an_integer');
  if (o.exclusiveMin === true ? v <= o.min : v < o.min) return refuse(o.belowMinimum ?? 'below_minimum');
  if (v > max) return refuse(o.aboveMaximum ?? 'above_maximum');
  return v;
}
