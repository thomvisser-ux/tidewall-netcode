import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { fnv1a32 } from '../src/core/hash.ts';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { SimNetwork, SimNetworkError, linkStreamSeed, type LinkConditions, type StreamMode } from '../src/net/simulated.ts';

/** SimNetwork's random streams (SPEC §7 M2 prep) and its typed refusals. */

const refusedWith = (code: string) => (e: unknown) => e instanceof SimNetworkError && e.code === code;

/** Arrival times at `s` of the packets `a` sends, in send order, while `noise` optionally floods another link. */
function arrivalsFromA(streams: StreamMode, noise: boolean, createOrder: 'a-first' | 'b-first' = 'a-first'): number[] {
  const net = new SimNetwork(42, undefined, { streams });
  const A: Partial<LinkConditions> = { latencyMs: 10, jitterMs: 20, loss: 0.2, duplicate: 0.1 };
  const B: Partial<LinkConditions> = { latencyMs: 40, jitterMs: 5, loss: 0.05 };
  let a;
  let b;
  if (createOrder === 'a-first') {
    a = net.createSocket('a', A);
    b = net.createSocket('b', B);
  } else {
    b = net.createSocket('b', B);
    a = net.createSocket('a', A);
  }
  const s = net.createSocket('s');
  const arrivals: number[] = [];
  s.onReceive((from, d) => {
    if (from === 'a') arrivals[d[0]!] = net.now;
  });
  for (let i = 0; i < 200; i++) {
    if (noise) {
      b.send('s', new Uint8Array([0]));
      if (i % 3 === 0) b.send('s', new Uint8Array([1]));
      if (i === 100) net.setConditions('b', { loss: 0.5, jitterMs: 30, duplicate: 0.3 });
    }
    a.send('s', new Uint8Array([i]));
    net.advance(7);
  }
  net.advance(1000);
  return arrivals;
}

describe('SimNetwork random streams', () => {
  test("per-link: another link's traffic and conditions do not shift a link's draws", () => {
    const quiet = arrivalsFromA('per-link', false);
    assert.ok(quiet.filter((t) => t !== undefined).length > 100, 'the link carried too little to compare');
    assert.deepEqual(arrivalsFromA('per-link', true), quiet);
  });

  test('control: with one shared stream, the same noise shifts the link', () => {
    assert.notDeepEqual(arrivalsFromA('shared', true), arrivalsFromA('shared', false));
  });

  test("per-link: a link's stream does not depend on socket creation order", () => {
    assert.deepEqual(arrivalsFromA('per-link', true, 'b-first'), arrivalsFromA('per-link', true, 'a-first'));
  });

  test('the per-link seed is the documented derivation', () => {
    // u32le(7) || u32le(1) || "a" || u32le(1) || "s", written out by hand.
    assert.equal(linkStreamSeed(7, 'a', 's'), fnv1a32(Uint8Array.of(7, 0, 0, 0, 1, 0, 0, 0, 0x61, 1, 0, 0, 0, 0x73)));
    assert.equal(linkStreamSeed(7, 'client0:5000', 'server:40000'), 0x3a7fdd97);
    assert.notEqual(linkStreamSeed(1, 'a', 'bc'), linkStreamSeed(1, 'ab', 'c'), 'the length prefixes keep the encoding injective');
    assert.notEqual(linkStreamSeed(7, 'a', 's'), linkStreamSeed(7, 's', 'a'), 'the two directions are distinct links');
  });

  /** One packet a → s with jitter only on `a`: its delay is jitter × the link's 4th draw (loss, loss, duplicate, jitter). */
  function firstDelay(streams: StreamMode): number {
    const net = new SimNetwork(7, undefined, { streams });
    const a = net.createSocket('a', { jitterMs: 1000 });
    const s = net.createSocket('s');
    let at = -1;
    s.onReceive(() => (at = net.now));
    a.send('s', new Uint8Array(1));
    net.advance(1000);
    return at;
  }

  const fourthDraw = (seed: number): number => {
    const rng = rngSeed(seed);
    for (let i = 0; i < 3; i++) rngNext(rng);
    return (rngNext(rng) / 0x100000000) * 1000;
  };

  test('per-link draws come from rngSeed(linkStreamSeed(seed, src, dst)) in the documented order', () => {
    assert.equal(firstDelay('per-link'), fourthDraw(linkStreamSeed(7, 'a', 's')));
  });

  test("shared mode is the pre-M2 stream: rngSeed(seed), drawn in the same order", () => {
    assert.equal(firstDelay('shared'), fourthDraw(7));
  });
});

describe('SimNetwork typed refusals', () => {
  test('constructor arguments', () => {
    for (const seed of [-1, 0x100000000, 1.5, Number.NaN]) assert.throws(() => new SimNetwork(seed), refusedWith('invalid_seed'));
    for (const mtu of [0, -5, 1.5, Number.POSITIVE_INFINITY]) assert.throws(() => new SimNetwork(1, mtu), refusedWith('invalid_mtu'));
    assert.throws(() => new SimNetwork(1, 1200, { streams: 'per-node' as StreamMode }), refusedWith('invalid_stream_mode'));
    assert.equal(new SimNetwork(0xffffffff).streams, 'per-link');
  });

  test('linkStreamSeed refuses a seed that is not a u32, as the constructor does (review S3)', () => {
    for (const seed of [-1, 2 ** 32, Number.NaN, 1.5]) assert.throws(() => linkStreamSeed(seed, 'a', 's'), refusedWith('invalid_seed'));
    assert.doesNotThrow(() => linkStreamSeed(0xffffffff, 'a', 's'));
  });

  test('link conditions, and a refused change leaves the old ones in force', () => {
    const net = new SimNetwork(1);
    const bad: Partial<LinkConditions>[] = [{ latencyMs: -1 }, { jitterMs: Number.NaN }, { loss: 1.01 }, { loss: -0.1 }, { duplicate: 2 }, { latencyMs: Number.POSITIVE_INFINITY }];
    for (const c of bad) assert.throws(() => net.createSocket(`x${JSON.stringify(c)}`, c), refusedWith('invalid_conditions'));
    const a = net.createSocket('a', { latencyMs: 30 });
    const s = net.createSocket('s');
    for (const c of bad) assert.throws(() => net.setConditions('a', c), refusedWith('invalid_conditions'));
    let at = -1;
    s.onReceive(() => (at = net.now));
    a.send('s', new Uint8Array(1));
    net.advance(100);
    assert.equal(at, 30);
    assert.throws(() => net.createSocket('a'), refusedWith('address_in_use'));
    assert.throws(() => net.setConditions('nobody', {}), refusedWith('unknown_address'));
  });

  test('an address that is not well-formed UTF-16 is refused, so link seeds stay injective (review P2)', () => {
    const net = new SimNetwork(1);
    for (const address of ['c\uD800', 'c\uDC00']) {
      // UTF-8 encoding would turn either lone surrogate into U+FFFD, colliding with 'c�'.
      assert.throws(() => net.createSocket(address), refusedWith('invalid_address'));
      assert.throws(() => linkStreamSeed(1, address, 's'), refusedWith('invalid_address'));
      assert.throws(() => linkStreamSeed(1, 's', address), refusedWith('invalid_address'));
    }
    // A refused address registers nothing: it stays unknown to every later call.
    const a = net.createSocket('a');
    for (const address of ['c\uD800', 'c\uDC00']) {
      assert.throws(() => net.setConditions(address, {}), refusedWith('unknown_address'));
      const before = net.stats.unknownAddress;
      a.send(address, new Uint8Array(1));
      assert.equal(net.stats.unknownAddress, before + 1, 'a send to a refused address is an unknownAddress drop');
    }
    assert.doesNotThrow(() => net.createSocket('c�'));
    assert.doesNotThrow(() => net.createSocket('c\u{1F600}'), 'a surrogate pair is well-formed');
    assert.doesNotThrow(() => net.createSocket('﻿c'), 'a leading U+FEFF is well-formed, not a byte order mark to strip');
  });

  test('a refused createSocket leaves its address free (review S4)', () => {
    const net = new SimNetwork(1);
    const bad: Partial<LinkConditions>[] = [{ latencyMs: -1 }, { loss: 2 }, { jitterMs: Number.NaN }, { duplicate: -1 }];
    bad.forEach((c, i) => {
      const address = `c:${i}`;
      assert.throws(() => net.createSocket(address, c), refusedWith('invalid_conditions'));
      assert.doesNotThrow(() => net.createSocket(address), 'the refused call must not have taken the address');
      assert.throws(() => net.createSocket(address), refusedWith('address_in_use'));
    });
  });

  test('advance refuses a negative or non-finite duration without moving the clock', () => {
    const net = new SimNetwork(1);
    net.advance(10);
    for (const ms of [-1, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => net.advance(ms), refusedWith('invalid_duration'));
    assert.equal(net.now, 10);
    net.advance(0);
    assert.equal(net.now, 10);
  });

  test('the clock is read-only outside advance (review C6)', () => {
    const net = new SimNetwork(1);
    net.advance(5);
    assert.throws(() => {
      (net as unknown as { now: number }).now = Number.NaN;
    }, TypeError);
    assert.equal(net.now, 5);
  });

  test('advance refuses a finite duration whose target time overflows (review C6)', () => {
    const net = new SimNetwork(1);
    net.advance(Number.MAX_VALUE);
    assert.throws(() => net.advance(Number.MAX_VALUE), refusedWith('invalid_duration'));
    assert.equal(net.now, Number.MAX_VALUE);
  });

  const NO_DROPS = { lost: 0, unknownAddress: 0, undeliverable: 0, oversize: 0 };
  const dropsOf = (net: SimNetwork) => ({ lost: net.stats.lost, unknownAddress: net.stats.unknownAddress, undeliverable: net.stats.undeliverable, oversize: net.stats.oversize });

  test('a packet to an unknown address is a drop counted as unknownAddress, not an error (review C6)', () => {
    const net = new SimNetwork(1);
    net.createSocket('a').send('nowhere', new Uint8Array(1));
    assert.deepEqual(dropsOf(net), { ...NO_DROPS, unknownAddress: 1 });
  });

  test('a send from a closed socket is refused, as a closed node:dgram socket refuses it', () => {
    const net = new SimNetwork(1);
    const a = net.createSocket('a');
    net.createSocket('s');
    a.close();
    assert.throws(() => a.send('s', new Uint8Array(1)), refusedWith('socket_closed'));
    assert.equal(net.stats.sent, 0, 'a refused send is not a sent packet');
    assert.deepEqual(dropsOf(net), NO_DROPS);
  });

  test('a loss draw is counted as lost (review C6)', () => {
    const net = new SimNetwork(1);
    const a = net.createSocket('a', { loss: 1 });
    net.createSocket('s');
    a.send('s', new Uint8Array(1));
    a.send('s', new Uint8Array(1));
    assert.deepEqual(dropsOf(net), { ...NO_DROPS, lost: 2 });
  });

  test('a packet reaching a closed socket or one with no handler is counted as undeliverable (review C6)', () => {
    const net = new SimNetwork(1);
    const a = net.createSocket('a', { latencyMs: 5 });
    const closed = net.createSocket('closed');
    closed.onReceive(() => assert.fail('a closed socket received'));
    net.createSocket('deaf');
    a.send('closed', new Uint8Array(1));
    a.send('deaf', new Uint8Array(1));
    closed.close();
    net.advance(10);
    assert.deepEqual(dropsOf(net), { ...NO_DROPS, undeliverable: 2 });
    assert.equal(net.stats.delivered, 0);
  });
});
