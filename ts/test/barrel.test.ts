import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as pkg from '../src/index.ts';
import * as seam from '../src/security/test-seam.ts';
import * as issue from '../src/security/token-issue.ts';
import * as hooks from '../src/net/test-hooks-v2.ts';
import * as reference from '../src/net/reference-policy-v2.ts';
import * as nullScheduler from '../src/net/null-scheduler-v2.ts';
import { issueEntryWith } from '../src/security/token-v2.ts';
import { Breaker } from '../src/net/breaker.ts';

/**
 * The package's public surface never carries the test-only seeded seam (reviews A and V1). The
 * check is at run time, over what src/index.ts actually exports, and it compares VALUES by
 * identity: an export of the barrel that is the same object as any export of test-seam.ts, or
 * as the internal issueWith, fails however it is named, so a renamed re-export (`export {
 * SeededTestEntropy as DeterministicRng }`) is caught as surely as an `export *`.
 */

/**
 * The seam modules whose every export is a seam value (review S-seam-1): read from the module itself,
 * so an export added to one is covered without editing this list.
 */
const SEAM_MODULES: [string, object][] = [
  ['test-seam.ts', seam],
  ['test-hooks-v2.ts', hooks],
  ['reference-policy-v2.ts', reference],
  ['null-scheduler-v2.ts', nullScheduler],
];

/** Every value the seam modules export, keyed by the name it has there. */
const SEAM_VALUES = new Map<unknown, string>([
  ...SEAM_MODULES.flatMap(([file, m]) => Object.entries(m).map(([k, v]) => [v, `${file} ${k}`] as const)),
  [issue.issueWith, 'token-issue.ts issueWith'],
  [issueEntryWith, 'token-v2.ts issueEntryWith'],
  [Breaker, 'breaker.ts Breaker'],
]);

/** The barrel's exports whose value is a seam value, as `exported name = seam name`. */
const seamIn = (namespace: object): string[] =>
  Object.entries(namespace)
    .filter(([, v]) => SEAM_VALUES.has(v))
    .map(([k, v]) => `${k} = ${SEAM_VALUES.get(v)!}`);

test('src/index.ts exports no value of the test-only seam, under any name', () => {
  assert.ok(Object.keys(pkg).length > 50, 'the barrel read as nearly empty');
  assert.ok('issueConnectToken' in pkg && 'randomKey' in pkg, 'the production token API is exported');
  assert.deepEqual(seamIn(pkg), []);
});

test('src/index.ts\'s v2 namespace exports no value of the seam either (review C8)', () => {
  assert.ok(Object.keys(pkg.v2).length > 50, 'the namespace read as nearly empty');
  assert.ok('NetServerV2' in pkg.v2 && 'issueTokenV2' in pkg.v2, 'the production v2 API is exported');
  assert.deepEqual(seamIn(pkg.v2), []);
  for (const name of ['referencePolicyV2', 'NullSchedulerV2', 'Breaker', 'withTestHooks', 'TEST_HOOKS', 'issueEntryWith']) assert.equal(name in pkg.v2, false, name);
  assert.ok('productionPolicyV2' in pkg.v2 && 'ReliableEndpointV2' in pkg.v2, 'what stays public');
  // A plant in the namespace's shape is caught.
  assert.deepEqual(seamIn({ ...pkg.v2, mint: issueEntryWith }), ['mint = token-v2.ts issueEntryWith']);
  // Review S-seam-1's plant: policy-v2 relaying mintPolicy, which `export *` would carry into v2.
  assert.deepEqual(seamIn({ ...pkg.v2, mintPolicy: hooks.mintPolicy }), ['mintPolicy = test-hooks-v2.ts mintPolicy']);
});

test('positive controls: the check finds the seam values, renamed or not', () => {
  // Every seam export is a function or class, so identity is meaningful (no shared primitive).
  for (const [v, where] of SEAM_VALUES) assert.ok(typeof v === 'function' || typeof v === 'symbol' || Array.isArray(v), where);
  // Every export of every seam module is a key, so a module's export count is what the check finds in it.
  for (const [file, m] of SEAM_MODULES) {
    assert.ok(Object.keys(m).length > 0, `${file} read as empty`);
    assert.equal(seamIn(m).length, Object.keys(m).length, file);
  }
  // test-seam.ts re-exports three of the others' values (testHooksOf, referencePolicyV2, NullSchedulerV2);
  // nothing else is shared. The three named ones (issueWith, issueEntryWith, Breaker) are each distinct.
  const exported = SEAM_MODULES.reduce((n, [, m]) => n + Object.keys(m).length, 0);
  const shared = ['testHooksOf', 'referencePolicyV2', 'NullSchedulerV2'];
  for (const name of shared) assert.ok(name in seam, name);
  assert.equal(SEAM_VALUES.size, exported - shared.length + 3, 'two seam exports share a value');
  // A renamed re-export, the review's plant, is caught.
  assert.deepEqual(seamIn({ ...pkg, DeterministicRng: seam.SeededTestEntropy }), ['DeterministicRng = test-seam.ts SeededTestEntropy']);
  assert.deepEqual(seamIn({ ...pkg, mint: issue.issueWith }), ['mint = token-issue.ts issueWith']);
});
