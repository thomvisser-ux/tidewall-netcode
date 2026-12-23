/**
 * INTERNAL: the read-only half of the v2 test hooks (review S-seam-1), the one shipping modules
 * import: whether options carry hooks and which, whether a policy was minted, and the freeze the
 * mint uses. Nothing here mints a policy or attaches a hook; that half is test-hooks-v2.ts, which
 * test/seam-guard.ts holds to the modules that need it. Never re-exported by a barrel
 * (test/barrel.test.ts).
 */
export { deepFreeze, isMintedPolicy, testHooksOf, type TestHooks } from './test-hooks-v2.ts';
