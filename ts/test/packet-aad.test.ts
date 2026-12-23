import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { EncodeError } from '../src/core/bytes.ts';
import { ConfigError } from '../src/core/config.ts';
import { NetClient } from '../src/net/client.ts';
import { PacketType, openPacket, readSealedHeader, sealPacket } from '../src/net/packet.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import { randomKey } from '../src/security/crypto.ts';
import { issueConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';

/**
 * Review S3/C4 (fu-sec): the packet AAD is written by ByteWriter, so a protocolId that is not a
 * u32 is a caller bug that throws EncodeError, sealing nothing, rather than being masked into a
 * valid-looking AAD (2^32 + 0x4d500001 used to seal and open as 0x4d500001). NetClient refuses a
 * token whose protocolId or expiresAt is not a u32 at construction.
 */

const PROBE = 2 ** 32 + 0x4d500001;
const outOfRange = (e: unknown): boolean => e instanceof EncodeError && e.code === 'out_of_range';

describe('packet AAD and the client token domain (review S3/C4)', () => {
  test('sealPacket and openPacket throw EncodeError on a protocolId outside u32, sealing nothing', () => {
    const key = randomKey();
    const plaintext = new Uint8Array([1, 2, 3]);
    for (const bad of [PROBE, 2 ** 32, -1, 0.5, Number.NaN]) {
      assert.throws(() => sealPacket(PacketType.Data, bad, 5, key, plaintext), outOfRange, `seal ${bad}`);
    }
    const good = sealPacket(PacketType.Data, 0x4d500001, 5, key, plaintext);
    const header = readSealedHeader(good)!;
    assert.deepEqual(openPacket(good, 0x4d500001, key, header), plaintext);
    for (const bad of [PROBE, 2 ** 32, -1, 0.5, Number.NaN]) {
      assert.throws(() => openPacket(good, bad, key, header), outOfRange, `open ${bad}`);
    }
    // Authentication failure is still null, never a throw.
    assert.equal(openPacket(good, 0x4d500002, key, header), null);
    assert.equal(openPacket(good, 0xffffffff, key, header), null);
  });

  test('NetClient refuses a token whose protocolId or expiresAt is not a u32', () => {
    const net = new SimNetwork(3);
    const t = issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: randomKey(), clientId: 1, address: SERVER_PUBLIC_ADDRESS, nowMs: 0, ttlSeconds: 30 });
    let i = 0;
    const make = (token: object) => new NetClient({ socket: net.createSocket(`c:${i++}`), token: token as never, now: () => 0, serverAddress: 's:1' });
    const refused = (field: string, reason: string) => (e: unknown): boolean => e instanceof ConfigError && e.field === field && e.reason === reason;
    assert.doesNotThrow(() => make(t));
    assert.throws(() => make({ ...t, protocolId: PROBE }), refused('token.protocolId', 'above_maximum'));
    assert.throws(() => make({ ...t, protocolId: -1 }), refused('token.protocolId', 'below_minimum'));
    assert.throws(() => make({ ...t, protocolId: 0.5 }), refused('token.protocolId', 'not_an_integer'));
    assert.throws(() => make({ ...t, expiresAt: 2 ** 32 }), refused('token.expiresAt', 'above_maximum'));
    assert.throws(() => make({ ...t, expiresAt: Number.NaN }), refused('token.expiresAt', 'not_a_number'));
    assert.doesNotThrow(() => make({ ...t, protocolId: 0xffffffff, expiresAt: 0xffffffff }));
  });
});
