// The floor's newest-only rule, TS and Rust on the same traces (C6v2; M2-WP16 review): the same submissions
// over the same lossy link until the breaker trips, then a clean one, on traces with no reliable traffic.
// `crates/netcore-proto/tests/floor_trace.rs` compares the Rust stack to the same committed record.
//
// Reliable traffic is out on purpose. The stacks may differ in what an S7 packet carries, which C6 and S7
// leave to the scheduler, so fragment traces part before the floor and their floor bytes cannot be compared.
//
// To regenerate: NETCORE_VECTORS_WRITE=1 node --test test/v2/floor-trace.test.ts (from ts/).

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { ReliableEndpointV2 } from '../../src/net/reliable-v2.ts';

const VECTORS = new URL('../../../crates/netcore-proto/tests/floor_trace/vectors.txt', import.meta.url);
/** The same traces with one message queued at a time, as a replication model sends (C15v2's wait). */
const VECTORS_ONE = new URL('../../../crates/netcore-proto/tests/floor_trace/vectors-one.txt', import.meta.url);

/** [unreliable message bytes (9999: varied), the step between polls in ms, the floor's body cap (0: none)] */
const TRACES: readonly (readonly [number, number, number])[] = [
  [100, 5, 0],
  [400, 5, 0],
  [1100, 5, 0],
  [9999, 5, 0],
  [1100, 16, 0],
  [9999, 16, 0],
  [1100, 5, 500],
  [9999, 5, 500],
];

const fnv = (h: number, b: Uint8Array): number => {
  for (const x of b) h = Math.imul(h ^ x, 0x01000193) >>> 0;
  return h;
};
const hex = (h: number): string => h.toString(16).padStart(8, '0');

const endpoint = (server: boolean): ReliableEndpointV2 =>
  new ReliableEndpointV2({
    now: 0,
    receiver: server ? 'server' : 'client',
    flushIntervalMs: 16,
    start: { sent: 0, remote: 0 },
    config: { sendWindow: server ? 1024 : 16, receiveWindow: server ? 16 : 1024, maxSendMessage: server ? 100_000 : 1159, maxReceiveMessage: server ? 1159 : 100_000, sendHistory: 256, reliableQueueBytes: (server ? 100_000 : 1159) + 1, unreliableQueueBytes: 2330 },
  } as never);

function trace(snap: number, step: number, cap: number, one = false): string[] {
  const lines = [`T ${snap} ${step} ${cap}`];
  const s = endpoint(true);
  const c = endpoint(false);
  let sSent = 0;
  let cSent = 0;
  let lfsr = 0xace1;
  let floored: number | null = null;
  let pre = 0x811c9dc5;
  let preCount = 0;
  let post = 0x811c9dc5;
  let postCount = 0;
  let k = -1;
  for (let ms = 0; ms < 24_000; ms += step) {
    k++;
    const lossy = floored === null;
    if ((step === 5 ? ms % 35 === 0 : k % 2 === 0) && ms > 0 && !(one && s.unreliableQueued)) {
      lfsr = (Math.imul(lfsr, 1664525) + 1013904223) >>> 0;
      const size = snap === 9999 ? 200 + ((lfsr >>> 16) % 960) : snap;
      s.sendUnreliable(new Uint8Array(size).fill((Math.floor(k / 2) % 240) + 1));
    }
    if (step === 5 ? ms % 50 === 0 : k % 3 === 0) c.sendUnreliable(new Uint8Array(40).fill(7));
    const limits = cap > 0 && !lossy ? { maxBodyBytes: cap } : undefined;
    for (let p = s.pollPacket(ms, limits); p !== null; p = s.pollPacket(ms, limits)) {
      sSent++;
      const lost = lossy && sSent % 10 < 7;
      if (lossy) {
        pre = fnv(pre, p);
        preCount++;
      } else {
        lines.push(`S ${ms} ${p.length} ${hex(fnv(0x811c9dc5, p))}`);
      }
      if (!lost) c.receive(p, ms, { counter: sSent, newest: true, datagramBytes: p.length + 27 });
    }
    for (let p = c.pollPacket(ms); p !== null; p = c.pollPacket(ms)) {
      cSent++;
      const lost = lossy && cSent % 10 < 7;
      if (lossy) {
        pre = fnv(pre, p);
        preCount++;
      } else {
        post = fnv(post, p);
        postCount++;
      }
      if (!lost) s.receive(p, ms, { counter: cSent, newest: true, datagramBytes: p.length + 27 });
    }
    // One at a time, the record ends with the floor: after it, what an S7 packet carries is the scheduler's.
    if (one && floored !== null && !s.onFloor) break;
    if (floored === null && s.onFloor) {
      floored = ms;
      lines.push(`FLOOR ${ms} ${preCount} ${hex(pre)}`);
    }
  }
  lines.push(`END ${postCount} ${hex(post)} ${s.stats.floorDrops} ${s.stats.unreliableDropped}`);
  return lines;
}

test('C6v2: the floor\'s newest-only packets, byte for byte the record Rust is held to', () => {
  const got = TRACES.flatMap(([a, b, c]) => trace(a, b, c));
  if (process.env['NETCORE_VECTORS_WRITE'] === '1') writeFileSync(VECTORS, `${got.join('\n')}\n`);
  const want = readFileSync(VECTORS, 'utf8').split('\n').filter((l) => l !== '');
  assert.deepEqual(got, want);
  // The record is about the floor: each trace trips, and the floor drops in at least one.
  assert.equal(got.filter((l) => l.startsWith('FLOOR ')).length, TRACES.length);
  assert.ok(got.filter((l) => l.startsWith('S ')).length > TRACES.length * 50);
  assert.ok(got.filter((l) => l.startsWith('END ')).some((l) => Number(l.split(' ')[3]) > 50));
});

test('C6v2: the same traces one message at a time, byte for byte the record Rust is held to', () => {
  const got = TRACES.flatMap(([a, b, c]) => trace(a, b, c, true));
  if (process.env['NETCORE_VECTORS_WRITE'] === '1') writeFileSync(VECTORS_ONE, `${got.join('\n')}\n`);
  const want = readFileSync(VECTORS_ONE, 'utf8').split('\n').filter((l) => l !== '');
  assert.deepEqual(got, want);
  assert.equal(got.filter((l) => l.startsWith('FLOOR ')).length, TRACES.length);
  // One at a time, the floor has nothing to pass over.
  assert.ok(got.filter((l) => l.startsWith('END ')).every((l) => l.split(' ')[3] === '0'), 'no floor drop');
});
