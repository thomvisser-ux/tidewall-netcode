import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError } from '../src/core/config.ts';
import { NetClient } from '../src/net/client.ts';
import { NetServer } from '../src/net/server.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import { issueConnectToken } from '../src/security/token.ts';

/**
 * M2WP4-TS-ENTROPY-FALLBACK: an entropy option written with no value (a seeded source the caller
 * failed to build, say) is a typed refusal. It is never a silent osEntropy, which would turn a run
 * that asked for determinism into a random one. Leaving the key out is v1's documented default.
 */

const key = new Uint8Array(32).fill(7);

function serverOptions(net: SimNetwork): ConstructorParameters<typeof NetServer>[0] {
  return { socket: net.createSocket('s'), protocolId: 1, serverKey: key, now: () => 0, unixNow: () => 0, publicAddress: new Uint8Array([1]) };
}

function clientOptions(net: SimNetwork): ConstructorParameters<typeof NetClient>[0] {
  const token = issueConnectToken({ protocolId: 1, serverKey: key, clientId: 1, address: new Uint8Array([1]), nowMs: 0, ttlSeconds: 10 });
  return { socket: net.createSocket('c'), token, now: () => 0, serverAddress: 's' };
}

const refusal = (field: string) => (e: unknown) => e instanceof ConfigError && e.field === field && e.reason === 'entropy_undefined';

describe('an undefined entropy option is refused (M2WP4-TS-ENTROPY-FALLBACK)', () => {
  test('NetServer: protocolEntropy and policyEntropy', () => {
    assert.throws(() => new NetServer({ ...serverOptions(new SimNetwork()), protocolEntropy: undefined } as never), refusal('protocolEntropy'));
    assert.throws(() => new NetServer({ ...serverOptions(new SimNetwork()), policyEntropy: undefined } as never), refusal('policyEntropy'));
  });

  test('NetClient: protocolEntropy', () => {
    assert.throws(() => new NetClient({ ...clientOptions(new SimNetwork()), protocolEntropy: undefined } as never), refusal('protocolEntropy'));
  });

  test('control: the key left out keeps the documented default', () => {
    assert.ok(new NetServer(serverOptions(new SimNetwork())));
    assert.ok(new NetClient(clientOptions(new SimNetwork())));
  });
});
