import type { PeriodKey } from '../security/keys-v2.ts';
import type { BreakerMutant } from './breaker.ts';
import type { SchedulerMutantV2 } from './reliable-v2.ts';

/**
 * INTERNAL: how a test reaches into v2's endpoints (review C8), and the policy mint. A registry, so no
 * key on the options can be named or found by proxying them (R3-8), and a copy of the options carries
 * no hook. test-seam.ts's withTestHooks sets it; src/index.ts and src/v2.ts never re-export this
 * module, test/barrel.test.ts checks that at run time, and test/seam-guard.ts holds who imports it.
 *
 * This is the half that mints and attaches (review S-seam-1). Shipping modules read through
 * test-hooks-read-v2.ts; the guard lets each importer here name only what it needs (the production
 * builder `mintProductionPolicy`, the endpoints that pass hooks on `attachTestHooks`) and use it only
 * as a call, so none can relay a mint or an attach.
 */

export interface TestHooks {
  /** Pinned keys, so a trace reaches the same bytes (C8v2). */
  keys?: { cookie: PeriodKey; blob: PeriodKey & { counter?: bigint } };
  /** The settable key-update threshold (C7v2). */
  keyUpdateAfterPackets?: number;
  /** A preset failed-verification count (handshake.md §7). */
  failedVerifications?: number;
  /** The null scheduler (C6): no Data packet, no deadline. */
  nullScheduler?: boolean;
  /** false runs no breaker: the positive control of the trip scenarios. */
  breaker?: boolean;
  breakerMutant?: BreakerMutant;
  schedulerMutant?: SchedulerMutantV2;
}

const MINTED = new WeakSet<object>();
const HOOKS = new WeakMap<object, TestHooks>();

/** Frozen all the way down, functions left as they are: a function's closure is not reachable from here. */
export function deepFreeze<T extends object>(value: T): T {
  for (const v of Object.values(value)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v as object);
  return Object.freeze(value);
}

/**
 * A policy the production builder or the test seam made, frozen so nothing can change it after. A
 * literal of the same shape, or a copy, is refused (R2-8, R3-3).
 */
export function mintPolicy<T extends object>(policy: T): T {
  deepFreeze(policy);
  MINTED.add(policy);
  return policy;
}

/**
 * The production builder's mint: `kind` and `scheduler` are set here, after the fields, so a policy
 * minted through this function is a production one with the default scheduler whatever it was given.
 */
export function mintProductionPolicy<T extends object>(fields: T): Omit<T, 'kind' | 'scheduler'> & { readonly kind: 'production'; readonly scheduler: 'default' } {
  return mintPolicy({ ...fields, kind: 'production' as const, scheduler: 'default' as const });
}

export function isMintedPolicy(policy: object): boolean {
  return MINTED.has(policy);
}

/** The options with hooks attached. */
export function attachTestHooks<T extends object>(options: T, hooks: TestHooks): T {
  const attached = { ...options };
  HOOKS.set(attached, hooks);
  return attached;
}

export function testHooksOf(options: object): TestHooks {
  return HOOKS.get(options) ?? {};
}
