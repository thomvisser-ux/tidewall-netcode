import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError, checkNumber, type ConfigErrorReason } from '../src/core/config.ts';
import { NetClient } from '../src/net/client.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import { randomKey } from '../src/security/crypto.ts';
import { DEFAULT_HANDSHAKE_LIMITER, HandshakeLimiter, MAX_LIMITER_SLOTS } from '../src/security/ratelimit.ts';
import { MAX_ADDRESS_BYTES, TokenIssueError, checkTokenTime, issueConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';
import { connectRequest, rig } from './support.ts';

/**
 * Options are validated, never trusted (review findings S5, C4): every numeric option of the
 * server, the client, the policy, the verify budget and the limiter is checked with a typed
 * ConfigError naming the field; an option given as undefined keeps its default; and a non-finite
 * maxTtl is refused by the token-time check and by the issuer (PROTOCOL §Connect token › Issuer
 * limits is a MUST).
 */

/** A ConfigError naming `field`, with the enumerated `reason` (asserted on, never the message). */
const configError = (field: string, reason: ConfigErrorReason) => (e: unknown): boolean =>
  e instanceof ConfigError && e.code === 'invalid_config' && e.field === field && e.reason === reason;

describe('option validation (review S5, C4)', () => {
  test('an option given as undefined keeps its default: a 1-hour token is still refused', () => {
    const r = rig(1, { maxTtlMs: undefined, maxClients: undefined, timeoutMs: undefined });
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: r.serverKey, clientId: 9, address: SERVER_PUBLIC_ADDRESS, nowMs: 0, ttlSeconds: 3600, maxTtlMs: 3_600_000 });
    assert.equal(r.server.handleDatagram('c:1', connectRequest(t), 0, 1), 'ignore');
  });

  test('every numeric server option is checked, naming the field', () => {
    const cases: [string, ConfigErrorReason, Record<string, unknown>][] = [
      ['maxTtlMs', 'not_a_number', { maxTtlMs: Number.NaN }],
      ['maxTtlMs', 'below_minimum', { maxTtlMs: -1 }],
      ['maxTtlMs', 'not_an_integer', { maxTtlMs: 0.5 }],
      ['maxClients', 'below_minimum', { maxClients: 0 }],
      ['maxClients', 'not_an_integer', { maxClients: 1.5 }],
      ['timeoutMs', 'below_minimum', { timeoutMs: 4999 }],
      ['timeoutMs', 'not_a_number', { timeoutMs: Number.POSITIVE_INFINITY }],
      ['maxPacketsPerSecond', 'not_a_number', { maxPacketsPerSecond: Number.NaN }],
      ['maxPacketsPerSecond', 'below_minimum', { maxPacketsPerSecond: -3 }],
      ['maxPacketsPerSecond', 'below_minimum', { maxPacketsPerSecond: 0 }],
      ['protocolId', 'below_minimum', { protocolId: -1 }],
      ['protocolId', 'above_maximum', { protocolId: 2 ** 32 }],
      ['verifyBudget.connectionBurst', 'not_a_number', { verifyBudget: { connectionBurst: Number.NaN } }],
      ['verifyBudget.sharedRatePerSecond', 'below_minimum', { verifyBudget: { sharedRatePerSecond: 0 } }],
      ['verifyBudget.implausibleRatePerSecond', 'not_a_number', { verifyBudget: { implausibleRatePerSecond: Number.NaN } }],
      ['verifyBudget.implausibleBurst', 'below_minimum', { verifyBudget: { implausibleBurst: 0 } }],
      ['handshakeLimiter.slots', 'not_power_of_two', { handshakeLimiter: { slots: 3 } }],
      ['handshakeLimiter.slots', 'not_an_integer', { handshakeLimiter: { slots: 2.5 } }],
      ['handshakeLimiter.slots', 'above_maximum', { handshakeLimiter: { slots: 1 << 21 } }],
      ['handshakeLimiter.globalBurst', 'below_minimum', { handshakeLimiter: { globalBurst: -1 } }],
      ['publicAddress', 'below_minimum', { publicAddress: new Uint8Array(0) }],
      ['publicAddress', 'above_maximum', { publicAddress: new Uint8Array(257) }],
      ['maxClientToServer', 'maximum_too_large', { maxClientToServer: (1 << 20) + 1 }],
      ['maxClientToServer', 'not_an_integer', { maxClientToServer: 0.5 }],
    ];
    for (const [field, reason, options] of cases) {
      assert.throws(() => rig(2, options), configError(field, reason), `${field} ${reason}: ${JSON.stringify(options)}`);
    }
    // MAX_ADDRESS_BYTES (256) is the largest public address.
    assert.doesNotThrow(() => rig(2, { publicAddress: new Uint8Array(MAX_ADDRESS_BYTES).fill(0x61) }));
  });

  test('every numeric client option is checked, naming the field', () => {
    const net = new SimNetwork(3);
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: randomKey(), clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: 0, ttlSeconds: 30 });
    const make = (o: Record<string, unknown>, i: number) => new NetClient({ socket: net.createSocket(`c:${i}`), token: t, now: () => 0, serverAddress: 's:1', ...o });
    const cases: [string, ConfigErrorReason, Record<string, unknown>][] = [
      ['timeoutMs', 'not_a_number', { timeoutMs: Number.NaN }],
      ['handshakeTimeoutMs', 'not_a_number', { handshakeTimeoutMs: Number.NaN }],
      ['handshakeTimeoutMs', 'below_minimum', { handshakeTimeoutMs: 0 }],
    ];
    cases.forEach(([field, reason, o], i) => assert.throws(() => make(o, i), configError(field, reason), field));
    assert.doesNotThrow(() => make({ timeoutMs: undefined, handshakeTimeoutMs: undefined }, 99));
  });

  test('checkNumber: an integer beyond 2^53 where an integer belongs is not_an_integer, whatever the max (V3)', () => {
    const reasonOf = (v: number, o: Parameters<typeof checkNumber>[2]): string => {
      try {
        checkNumber(v, 'f', o);
      } catch (e) {
        if (e instanceof ConfigError) return e.reason;
        throw e;
      }
      return 'ok';
    };
    for (const v of [2 ** 53, 2 ** 53 + 2, 1e300, -(2 ** 53), -1e300]) {
      assert.equal(reasonOf(v, { min: -(2 ** 60), max: 2 ** 60, integer: true }), 'not_an_integer', `${v}, max 2^60`);
      assert.equal(reasonOf(v, { min: 0, integer: true }), 'not_an_integer', `${v}, default max`);
    }
    assert.equal(reasonOf(2 ** 53 - 1, { min: 0, integer: true }), 'ok');
    // Without `integer`, a large finite number is judged only against the bounds.
    assert.equal(reasonOf(1e300, { min: 0 }), 'above_maximum');
    assert.equal(reasonOf(1e300, { min: 0, max: Number.MAX_VALUE }), 'ok');
  });

  test('the handshake limiter refuses a slot count that is not a power of two itself', () => {
    const entropy = { fill: (b: Uint8Array): void => void b.fill(7) };
    const config = (slots: number) => ({ ...DEFAULT_HANDSHAKE_LIMITER, slots });
    const cases: [number, ConfigErrorReason][] = [[3, 'not_power_of_two'], [0, 'below_minimum'], [2.5, 'not_an_integer'], [Number.NaN, 'not_a_number']];
    for (const [slots, reason] of cases) {
      assert.throws(() => new HandshakeLimiter(config(slots), entropy as never, 0), configError('handshakeLimiter.slots', reason), String(slots));
    }
    assert.doesNotThrow(() => new HandshakeLimiter(config(4), entropy as never, 0));
  });

  test('the slot count is capped at 2^16, as Rust MAX_LIMITER_SLOTS_LOG2, on both paths', () => {
    const entropy = { fill: (b: Uint8Array): void => void b.fill(7) };
    const config = (slots: number) => ({ ...DEFAULT_HANDSHAKE_LIMITER, slots });
    assert.equal(MAX_LIMITER_SLOTS, 2 ** 16);
    assert.doesNotThrow(() => new HandshakeLimiter(config(2 ** 16), entropy as never, 0));
    assert.doesNotThrow(() => rig(2, { handshakeLimiter: { slots: 2 ** 16 } }));
    for (const slots of [2 ** 17, 2 ** 20, 2 ** 31, 2 ** 32]) {
      assert.throws(() => new HandshakeLimiter(config(slots), entropy as never, 0), configError('handshakeLimiter.slots', 'above_maximum'), `limiter ${slots}`);
      assert.throws(() => rig(2, { handshakeLimiter: { slots } }), configError('handshakeLimiter.slots', 'above_maximum'), `server ${slots}`);
      // The reference policy builds no limiter, so only the server's up-front check refuses here.
      assert.throws(
        () => rig(2, { policy: 'reference', handshakeLimiter: { slots } }),
        configError('handshakeLimiter.slots', 'above_maximum'),
        `reference-policy server ${slots}`,
      );
    }
  });

  test('a non-finite maxTtl is refused by the token-time check and by the issuer', () => {
    assert.throws(() => checkTokenTime(3600, 0, Number.NaN), configError('maxTtlMs', 'not_a_number'));
    assert.throws(() => checkTokenTime(3600, 0, undefined as unknown as number), configError('maxTtlMs', 'not_a_number'));
    assert.throws(
      () => issueConnectToken({ protocolId: 1, serverKey: new Uint8Array(32), clientId: 1, address: new Uint8Array([1]), nowMs: 0, ttlSeconds: 86_400 * 365, maxTtlMs: Number.NaN }),
      (e) => e instanceof TokenIssueError && e.code === 'bad_max_ttl',
    );
  });
});
