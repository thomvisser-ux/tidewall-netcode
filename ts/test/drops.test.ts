import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import { randomKey } from '../src/security/crypto.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, rig, run, token } from './support.ts';

/**
 * Every drop is counted under an enumerated reason (coding preferences; review finding S6): for
 * hostile datagrams, each IGNORE a receive path returns adds exactly one to one of its counters.
 */

const total = (c: Record<string, number>): number => Object.values(c).reduce((x, y) => x + y, 0);

function hostile(seed: number, key: Uint8Array): Uint8Array[] {
  const s = rngSeed(seed);
  const out: Uint8Array[] = [];
  for (let i = 0; i < 400; i++) {
    const kind = i % 5;
    if (kind === 0) out.push(new Uint8Array(1 + (rngNext(s) % 24)).map(() => rngNext(s) & 0xff)); // short: no sealed header
    else if (kind === 1) {
      const d = new Uint8Array(40).map(() => rngNext(s) & 0xff);
      d[0] = 1 + (rngNext(s) % 4);
      out.push(d); // a sealed type with a random (often ≥ 2^53) counter
    } else if (kind === 2) out.push(sealPacket(1 + (rngNext(s) % 4), PROTOCOL_ID, rngNext(s), randomKey(), new Uint8Array(16))); // forged
    else if (kind === 3) out.push(sealPacket(PacketType.Data, PROTOCOL_ID, rngNext(s) % 1000, key, new Uint8Array(8))); // authentic, likely stale or replayed
    else out.push(new Uint8Array([5 + (rngNext(s) % 250), 1, 2])); // reserved types
  }
  return out;
}

describe('drop counters (review S6)', () => {
  test('client: every IGNORE is counted under one reason', () => {
    const r = rig(1);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    let ignored = 0;
    const before = total(c.counters);
    for (const d of hostile(2, t.serverToClientKey)) if (c.handleDatagram('server:40000', d, r.net.now) === 'ignore') ignored++;
    for (const d of hostile(3, t.serverToClientKey)) if (c.handleDatagram('elsewhere:1', d, r.net.now) === 'ignore') ignored++;
    assert.ok(ignored > 700);
    assert.equal(total(c.counters) - before, ignored, JSON.stringify(c.counters));
  });

  test('server: every IGNORE is counted under one reason, the sealed-header failures included', () => {
    const r = rig(4);
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 300);
    let ignored = 0;
    const before = total(r.server.counters);
    for (const d of hostile(5, t.clientToServerKey)) if (r.server.handleDatagram('c:1', d, r.net.now, r.net.now) === 'ignore') ignored++;
    for (const d of hostile(6, t.clientToServerKey)) if (r.server.handleDatagram('stranger:1', d, r.net.now, r.net.now) === 'ignore') ignored++;
    assert.ok(ignored > 700);
    assert.equal(total(r.server.counters) - before, ignored, JSON.stringify(r.server.counters));
  });
});
