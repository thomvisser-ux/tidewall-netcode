import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { PacketType, SealError, SendCounter, sealPacket } from '../src/net/packet.ts';
import { randomKey } from '../src/security/crypto.ts';
import { ByteStreamEntropy, EntropyError } from '../src/security/entropy.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, counterOf, rig, run, sentOfType, tapSend, token } from './support.ts';

/**
 * Counters (PROTOCOL §Keys, nonces and counters; CONTRACTS C3, C7 protocol entropy draws;
 * WP-T 5): each attempt's first counter is drawn from the injected protocol entropy, and no
 * counter at or above 2^53 is ever sealed.
 */

/** The counter start that 8 drawn bytes give: u64 LE, low 52 bits kept. */
function startFrom(bytes: Uint8Array): number {
  const v = new DataView(bytes.buffer, bytes.byteOffset, 8);
  return (v.getUint32(4, true) & 0xfffff) * 0x100000000 + v.getUint32(0, true);
}

describe('counters (WP-T 5)', () => {
  test('sealing refuses a counter at or above 2^53 (seal-a, seal-b)', () => {
    const key = randomKey();
    assert.equal(sealPacket(PacketType.Data, PROTOCOL_ID, 2 ** 53 - 1, key, new Uint8Array(8)).length, 9 + 8 + 16);
    for (const c of [2 ** 53, 2 ** 64, -1, 1.5]) {
      assert.throws(() => sealPacket(PacketType.Data, PROTOCOL_ID, c, key, new Uint8Array(8)), (e) => e instanceof SealError && e.code === 'counter_exhausted', String(c));
    }
  });

  test('sealing refuses a plaintext over 1175 bytes and a type outside 1–4, each with its code (review P1)', () => {
    const key = randomKey();
    const refused = (code: string) => (e: unknown): boolean => e instanceof SealError && e.code === code;
    assert.equal(sealPacket(PacketType.Data, PROTOCOL_ID, 1, key, new Uint8Array(1175)).length, 1200);
    assert.throws(() => sealPacket(PacketType.Data, PROTOCOL_ID, 1, key, new Uint8Array(1176)), refused('too_long'));
    for (const type of [PacketType.Challenge, PacketType.ChallengeResponse, PacketType.Data, PacketType.Disconnect]) {
      assert.equal(sealPacket(type, PROTOCOL_ID, 1, key, new Uint8Array(0)).length, 25);
    }
    for (const type of [PacketType.ConnectRequest, 5, 255, 256, -1, 1.5, Number.NaN]) {
      assert.throws(() => sealPacket(type, PROTOCOL_ID, 1, key, new Uint8Array(0)), refused('bad_type'), String(type));
    }
  });

  test('a send counter refuses a start that is not a counter as bad_start, not counter_exhausted', () => {
    for (const start of [-1, 1.5, Number.NaN, 2 ** 53]) {
      assert.throws(() => new SendCounter(start), (e) => e instanceof SealError && e.code === 'bad_start', String(start));
    }
    assert.equal(new SendCounter(2 ** 53 - 1).take(), 2 ** 53 - 1);
  });

  test('a send counter yields counters up to 2^53 − 1, then refuses without advancing', () => {
    const c = new SendCounter(2 ** 53 - 2);
    assert.equal(c.take(), 2 ** 53 - 2);
    assert.equal(c.take(), 2 ** 53 - 1);
    assert.equal(c.exhausted, true);
    assert.throws(() => c.take(), SealError);
    assert.throws(() => c.take(), SealError);
  });

  test('the server and the client draw their counter starts from the injected protocol entropy', () => {
    const serverBytes = new Uint8Array(24).map((_, i) => 0xa0 + i);
    serverBytes[7] = 0xff; // the top 12 bits of the u64 are discarded
    const clientBytes = new Uint8Array(8).map((_, i) => 0x30 + i);
    const r = rig(1, { protocolEntropy: new ByteStreamEntropy(serverBytes) });
    const sent: Uint8Array[] = [];
    const c = client(r, tapSend(r.net.createSocket('c:1'), (_, d) => (sent.push(d.slice()), d)), token(r, 1), { protocolEntropy: new ByteStreamEntropy(clientBytes) });
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    const challenge = sentOfType(r, PacketType.Challenge)[0]!.bytes;
    assert.equal(counterOf(challenge), startFrom(serverBytes));
    assert.ok(counterOf(challenge) < 2 ** 52);
    const response = sent.find((d) => d[0] === PacketType.ChallengeResponse)!;
    assert.equal(counterOf(response), startFrom(clientBytes));
    // The server's Data continues the handshake state's sequence (one counter, never copied).
    const firstData = sentOfType(r, PacketType.Data)[0]!.bytes;
    assert.equal(counterOf(firstData), startFrom(serverBytes) + 1);
  });

  test('a refused draw is an EntropyError, and the request that needed it changes nothing', () => {
    const r = rig(2, { protocolEntropy: new ByteStreamEntropy(new Uint8Array(23)) }); // one byte short of a handshake state
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    c.connect();
    run(r, 300);
    assert.equal(sentOfType(r, PacketType.Challenge).length, 0);
    assert.ok(r.server.counters.entropyErrors >= 1);
    assert.equal(r.server.handshakeCount, 0);
    assert.equal(r.server.tokenTime, 0, 'a call that failed on entropy raised token time');
    assert.throws(() => new ByteStreamEntropy(new Uint8Array(1)).fill(new Uint8Array(2)), EntropyError);
  });
});
