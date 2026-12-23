import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import { decodeConnectRequest } from '../src/net/packet.ts';
import { open } from '../src/security/crypto.ts';
import { TokenIssueError, sealToken } from '../src/security/token.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';

/**
 * The decoder and sealing seams (CONTRACTS WP-T 10, C9 0x03 and 0x07, C4 seal_token): the
 * functions the generator and the oracle call are the ones the receive paths run.
 */

const key = new Uint8Array(32).map((_, i) => i); // the pinned test token key
const nonce = new Uint8Array(12).fill(9);

function request(o: { type?: number; sealed?: Uint8Array; trailing?: boolean } = {}): Uint8Array {
  const w = new ByteWriter(1100).u8(o.type ?? 0).u32(PROTOCOL_ID).u32(1234).bytes(nonce).varBytes(o.sealed ?? new Uint8Array(88).fill(5));
  if (o.trailing) w.u8(0);
  return w.finish();
}

describe('decoders and sealing seams (WP-T 10)', () => {
  test('ByteReader reads a u64 exactly, as a bigint (C9 0x03 kind u64)', () => {
    const r = new ByteReader(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]));
    assert.equal(r.u64(), 0x0807060504030201n);
    assert.equal(r.u64(), 2n ** 64n - 1n);
    assert.throws(() => r.u64(), ProtocolError);
  });

  test('decodeConnectRequest is ConnectRequest step 1: sealed token 88..1024, no trailing bytes (C9 0x07)', () => {
    const ok = decodeConnectRequest(request());
    assert.deepEqual(ok, { protocolId: PROTOCOL_ID, expiresAt: 1234, nonce, sealedToken: new Uint8Array(88).fill(5) });
    assert.equal(decodeConnectRequest(request({ sealed: new Uint8Array(1024) })).sealedToken.length, 1024);
    for (const [name, bytes] of [
      ['type byte 3', request({ type: 3 })],
      ['sealed 87', request({ sealed: new Uint8Array(87) })],
      ['sealed 1025', request({ sealed: new Uint8Array(1025) })],
      ['trailing byte', request({ trailing: true })],
      ['truncated', request().subarray(0, 30)],
    ] as const) {
      assert.throws(() => decodeConnectRequest(bytes), ProtocolError, name);
    }
  });

  test('sealToken takes every value explicitly and refuses a plaintext over 1008 bytes (C4 seal_token)', () => {
    const plaintext = new Uint8Array(1008).fill(1);
    const sealed = sealToken(key, nonce, PROTOCOL_ID, 1234, plaintext);
    assert.equal(sealed.length, 1024);
    const aad = new ByteWriter(8).u32(PROTOCOL_ID).u32(1234).finish();
    assert.deepEqual(open(key, nonce, aad, sealed), plaintext);
    assert.throws(
      () => sealToken(key, nonce, PROTOCOL_ID, 1234, new Uint8Array(1009)),
      (e) => e instanceof TokenIssueError && e.code === 'plaintext_too_large',
    );
  });
});
