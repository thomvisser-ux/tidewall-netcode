import type { Charge, ServerPolicyV2 } from './policy-v2.ts';
import { mintPolicy } from './test-hooks-v2.ts';

/**
 * INTERNAL, test only: reached through test-seam.ts, never through the barrel (W12-V12). Every budget
 * and rotation is off, so a production option must not be able to name it.
 */

const NO_CHARGE: Charge = { refund: () => {} };

/** Test only: every local step non-binding, the null scheduler, no periodic rotation (the blob key still rotates at its seal limit, H.3; C7v2, C9v2's traces). */
export function referencePolicyV2(overrides: Partial<ServerPolicyV2> = {}): ServerPolicyV2 {
  const open = { take: (): Charge => NO_CHARGE };
  return mintPolicy({
    kind: 'reference',
    scheduler: 'null',
    cookieRequired: () => false,
    cookieBudget: () => NO_CHARGE,
    openBudget: () => NO_CHARGE,
    allocationBudget: () => NO_CHARGE,
    handshakeBudget: () => NO_CHARGE,
    responseVerify: () => NO_CHARGE,
    prefixVerify: () => NO_CHARGE,
        connectionVerify: () => open,
    verifyPool: () => NO_CHARGE,

    inbound: () => ({ take: () => true }),
    challengePacingMs: 0,
    challengeCap: Infinity,
    coreTokenCap: Infinity,
    identityTokenCap: 4,
    defaultAllocationTokenCap: Infinity,
    blobLifetimeMs: 5000,
    previousKeyGraceMs: 3000,
    pathRetryMs: 500,
    pathValidationTimeoutMs: 3000,
    maxConnections: Infinity,
    cookiePeriodMs: null,
    blobPeriodMs: null,
    ...overrides,
  });
}
