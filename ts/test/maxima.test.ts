import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConfigError } from '../src/core/config.ts';
import { SendError } from '../src/net/reliable.ts';
import { client, rig, run, token } from './support.ts';

/**
 * Per-direction maxima (PROTOCOL §Sizes; CONTRACTS WP-T 13): server → client 1 MiB; client →
 * server declared for the session and known to both ends, 16 KiB unless declared, never more than
 * 1 MiB. Enforced as S6 on send and as FATAL during assembly on receive.
 */

const KiB = 1024;
const tooLarge = (e: unknown): boolean => e instanceof SendError && e.code === 'too_large';

describe('per-direction maxima (WP-T 13)', () => {
  test('client → server defaults to 16 KiB: 16 KiB is sent and delivered, 16 KiB + 1 is refused on send (S6)', () => {
    const r = rig(1);
    const got: number[] = [];
    r.server.onMessage = (_, payload) => got.push(payload.length);
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    c.connect();
    run(r, 200);
    c.sendReliable(new Uint8Array(16 * KiB));
    assert.throws(() => c.sendReliable(new Uint8Array(16 * KiB + 1)), tooLarge);
    run(r, 500);
    assert.deepEqual(got, [16 * KiB]);
  });

  test('a message one byte over the server’s declared maximum is FATAL during assembly: the connection closes', () => {
    const r = rig(2);
    const closed: [string, string | null][] = [];
    r.server.onClose = (_, reason, _detail, cause) => closed.push([reason, cause]);
    // The client wrongly declares 1 MiB; the server keeps the session's 16 KiB.
    const c = client(r, r.net.createSocket('c:1'), token(r, 1), { maxClientToServer: 1 << 20 });
    c.connect();
    run(r, 200);
    // At the declared maximum + 1, so a maximum off by one is caught (review C8).
    c.sendReliable(new Uint8Array(16 * KiB + 1));
    run(r, 500);
    assert.equal(r.server.connections.length, 0);
    assert.deepEqual(closed, [['fatal_receive', 'message_too_large']]);
  });

  test('a session declaring 1 MiB client → server carries 64 KiB both ways', () => {
    const r = rig(3, { maxClientToServer: 1 << 20 });
    const atServer: number[] = [];
    const atClient: number[] = [];
    r.server.onMessage = (id, payload) => {
      atServer.push(payload.length);
      r.server.send(id, payload, true);
    };
    const c = client(r, r.net.createSocket('c:1'), token(r, 1), { maxClientToServer: 1 << 20 });
    c.onMessage = (payload) => atClient.push(payload.length);
    c.connect();
    run(r, 200);
    c.sendReliable(new Uint8Array(64 * KiB));
    run(r, 2000);
    assert.deepEqual([atServer, atClient], [[64 * KiB], [64 * KiB]]);
  });

  test('server → client is 1 MiB: 1 MiB + 1 is refused on send, and no declaration exceeds 1 MiB', () => {
    const r = rig(4);
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    c.connect();
    run(r, 200);
    const id = r.server.connections[0]!;
    assert.throws(() => r.server.send(id, new Uint8Array((1 << 20) + 1), true), tooLarge);
    assert.throws(
      () => rig(5, { maxClientToServer: (1 << 20) + 1 }),
      (e: unknown) => e instanceof ConfigError && e.field === 'maxClientToServer' && e.reason === 'maximum_too_large',
    );
  });
});
