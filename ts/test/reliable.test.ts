import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { ReliableEndpoint, SendError } from '../src/net/reliable.ts';
import { SimNetwork } from '../src/net/simulated.ts';

function payload(i: number): Uint8Array {
  const size = i % 50 === 0 ? 5000 : ((i * 37) % 300) + 4;
  const p = new Uint8Array(size);
  new DataView(p.buffer).setUint32(0, i, true);
  for (let j = 4; j < size; j++) p[j] = (i + j) & 0xff;
  return p;
}

describe('ReliableEndpoint', () => {
  test('reliable messages arrive exactly once and in order under loss, duplication, and reordering', () => {
    const net = new SimNetwork(42);
    const bad = { latencyMs: 30, jitterMs: 40, loss: 0.25, duplicate: 0.1 };
    const sa = net.createSocket('a', bad);
    const sb = net.createSocket('b', bad);
    const ea = new ReliableEndpoint({ now: 0 });
    const eb = new ReliableEndpoint({ now: 0 });
    const reliable: Uint8Array[] = [];
    const unreliable: number[] = [];
    sb.onReceive((_, d) => {
      const r = eb.receive(d, net.now);
      assert.notEqual(r.disposition, 'fatal');
      if (r.disposition !== 'accept') return;
      for (const m of r.deliveries) {
        if (m.reliable) reliable.push(m.bytes);
        else unreliable.push(new DataView(m.bytes.buffer, m.bytes.byteOffset).getUint32(0, true));
      }
    });
    sa.onReceive((_, d) => ea.receive(d, net.now));

    const TOTAL = 400;
    let queued = 0;
    let seq = 0;
    while (reliable.length < TOTAL && net.now < 120_000) {
      net.advance(10);
      for (let k = 0; k < 8 && queued < TOTAL; k++) ea.sendReliable(payload(queued++));
      ea.sendUnreliable(new Uint8Array(new Uint32Array([seq++]).buffer));
      for (let p = ea.pollPacket(net.now); p !== null; p = ea.pollPacket(net.now)) sa.send('b', p);
      for (let p = eb.pollPacket(net.now); p !== null; p = eb.pollPacket(net.now)) sb.send('a', p);
    }

    assert.equal(reliable.length, TOTAL);
    reliable.forEach((m, i) => assert.deepEqual(m, payload(i), `message ${i}`));
    assert.equal(new Set(unreliable).size, unreliable.length, 'unreliable messages were duplicated');
    const loss = 1 - unreliable.length / seq;
    assert.ok(loss > 0.3 && loss < 0.6, `unreliable loss ${loss.toFixed(2)} (two lossy hops at 25%)`);
    const { rttMs, loss: estimated } = ea.stats;
    assert.ok(rttMs > 120 && rttMs < 320, `rtt ${rttMs}`);
    assert.ok(estimated > 0.25 && estimated < 0.65, `loss estimate ${estimated}`);
  });

  test('backpressure is reported instead of growing without bound', () => {
    const e = new ReliableEndpoint({ now: 0, config: { maxSendMessage: 999, reliableQueueBytes: 1000 } });
    assert.throws(
      () => {
        for (let i = 0; i < 100; i++) e.sendReliable(new Uint8Array(100));
      },
      (err) => err instanceof SendError && err.code === 'backpressure',
    );
  });

  test('hostile packets yield a disposition, never an exception, and leave the endpoint usable', () => {
    const e = new ReliableEndpoint({ now: 0 });
    const s = rngSeed(3);
    for (let i = 0; i < 5000; i++) {
      const data = new Uint8Array(8 + (rngNext(s) % 60)).map(() => rngNext(s) & 0xff);
      e.receive(data, i);
    }
    assert.notEqual(e.pollPacket(10_000), null);
  });
});
