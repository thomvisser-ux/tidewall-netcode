import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { ConfigError, type ConfigErrorReason } from '../src/core/config.ts';
import { rngInt, rngNext, rngSeed, type RngState } from '../src/core/rng.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import * as policy from '../src/net/policy.ts';
import { DEFAULT_VERIFY_BUDGET } from '../src/security/ratelimit.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, counterOf, rig, run, tapSend, token, type Rig } from './support.ts';

/**
 * Spoofed junk Data at a victim's address cannot starve that victim (SPEC §4.5; review S3, the
 * TS reference's parity with the Rust fix). Data step 1 charges a counter inside [H − 256,
 * H + 2^20], H being the connection window's highest committed counter, to the connection's
 * verify budget and then the shared pool as before; any other counter is charged to a separate
 * server-wide implausible-counter pool alone. These tests mirror the Rust ones in
 * crates/netcore-proto/tests/conn_policy.rs and src/conn/tests.rs.
 */

const VICTIM = 'victim:1';

/** A uniform double in [0, 1) with 53 random bits. */
function unit(s: RngState): number {
  return ((rngNext(s) >>> 5) * 0x4000000 + (rngNext(s) >>> 6)) / 2 ** 53;
}

/** A uniform integer in [0, 2^53). */
function u53(s: RngState): number {
  return (rngNext(s) >>> 11) * 0x100000000 + rngNext(s);
}

/** What the spoofed junk Data carries as its counter. */
type Junk =
  /** Uniform in [0, 2^53): an off-path spoofer, who cannot see the connection's counters. */
  | 'uniform'
  /** 2^53 − 1, the largest counter rule 3 lets through. */
  | 'max'
  /** Within 1000 above the victim's latest counter: an on-path attacker (the positive control). */
  | 'inRange';

/** The victim's side of a flood run. */
interface VictimRun {
  /** The victim's packets the server processed (accepted, duplicate or stale) during the flood. */
  processed: number;
  /** The victim's reliable messages the server delivered during the flood. */
  delivered: number;
  /** Whether either side saw a close. */
  closed: boolean;
  r: Rig;
}

/** A 25-byte junk Data: the sealed header with `counter`, then 16 random bytes that never open. */
function junkData(counter: number, s: RngState): Uint8Array {
  const d = new Uint8Array(25);
  const v = new DataView(d.buffer);
  d[0] = PacketType.Data;
  v.setUint32(1, counter % 0x100000000, true);
  v.setUint32(5, Math.floor(counter / 0x100000000), true);
  for (let i = 9; i < 25; i += 4) v.setUint32(i, rngNext(s), true);
  return d;
}

/**
 * Poisson-many junk Data per millisecond (mean `rate / 1000`), from the connected victim's own
 * address, for `secs` simulated seconds; each millisecond's burst lands just before the victim's
 * packets. `null` is the no-attack baseline. The victim sends a reliable message every 10 ms.
 */
function victimUnderFlood(rate: number, secs: number, junk: Junk | null): VictimRun {
  const r = rig(7);
  let latest: number | null = null;
  const socket = tapSend(r.net.createSocket(VICTIM), (_, d) => {
    if (d[0] === PacketType.Data) latest = counterOf(d);
    return d;
  });
  const victim = client(r, socket, token(r, 1));
  let closed = false;
  let delivered = 0;
  r.server.onClose = () => (closed = true);
  victim.onClose = () => (closed = true);
  r.server.onMessage = () => delivered++;
  victim.connect();
  run(r, 300);
  assert.equal(victim.state, 'connected');
  const id = r.server.connections[0]!;
  // A closed connection has no stats: it processed nothing more (the close is judged separately).
  const processed = (): number => {
    const st = r.server.stats(id);
    return st === undefined ? 0 : st.packetsReceived + st.packetsDuplicate + st.packetsStale;
  };
  const processedBefore = processed();
  delivered = 0;
  const s = rngSeed(0x5eed);
  const limit = Math.exp(-rate / 1000);
  for (let ms = 0; ms < secs * 1000; ms++) {
    if (ms % 10 === 0 && victim.state === 'connected') victim.sendReliable(new ByteWriter(4).u32(ms).finish());
    if (junk !== null) {
      // Knuth's Poisson sampler.
      let k = 0;
      for (let p = unit(s); p > limit; p *= unit(s)) k++;
      for (let i = 0; i < k; i++) {
        let counter: number;
        if (junk === 'uniform') counter = u53(s);
        else if (junk === 'max') counter = 2 ** 53 - 1;
        else {
          if (latest === null) throw new Error('the victim has sent no Data');
          counter = latest + 1 + rngInt(s, 1000);
        }
        r.server.handleDatagram(VICTIM, junkData(counter, s), r.net.now, r.net.now);
      }
    }
    r.net.advance(1);
    r.server.update(r.net.now);
    victim.update(r.net.now);
  }
  run(r, 200);
  return { processed: processed() - processedBefore, delivered, closed, r };
}

const baselines = new Map<number, VictimRun>();
function baseline(secs: number): VictimRun {
  let b = baselines.get(secs);
  if (b === undefined) {
    b = victimUnderFlood(0, secs, null);
    baselines.set(secs, b);
  }
  return b;
}

/**
 * SPEC §4.5: 100k junk Data per second for 10 s, Poisson, from the victim's own ip:port, spends
 * the implausible-counter pool, never the victim's budget or the shared pool, so the victim keeps
 * at least 95% of its no-attack baseline and never closes.
 */
function assertNotStarved(junk: Junk, diagnostic: (m: string) => void): void {
  const base = baseline(10);
  assert.ok(base.processed > 1000, `baseline ${base.processed}`);
  assert.ok(base.delivered >= 990, `baseline delivered ${base.delivered}`);
  const f = victimUnderFlood(100_000, 10, junk);
  const c = f.r.server.counters as Record<string, number>;
  diagnostic(`${junk}: processed ${f.processed}/${base.processed}, delivered ${f.delivered}/${base.delivered}, implausible drops ${c['implausibleCounter'] ?? 0}`);
  assert.equal(f.closed, false, `${junk}: the victim closed`);
  assert.ok(f.processed * 100 >= base.processed * 95, `${junk}: ${f.processed} of the baseline's ${base.processed} packets processed`);
  assert.ok(f.delivered * 100 >= base.delivered * 95, `${junk}: ${f.delivered} of the baseline's ${base.delivered} messages delivered`);
  assert.ok((c['implausibleCounter'] ?? 0) > 900_000, JSON.stringify(c));
  assert.equal(c['verifyBudgetSpent'], 0, JSON.stringify(c));
}

describe('spoofed Data floods at a victim’s address (SPEC §4.5, review S3)', () => {
  test('a 100k/s spoofed flood with uniform counters does not starve the victim', (t) => {
    assertNotStarved('uniform', (m) => t.diagnostic(m));
  });

  test('a 100k/s spoofed flood at counter 2^53 − 1 does not starve the victim', (t) => {
    assertNotStarved('max', (m) => t.diagnostic(m));
  });

  test('in-range junk below the shared pool does not starve the victim (work-conserving fallback)', () => {
    // An on-path flood under the shared pool's rate: in-range junk spends the victim's own budget,
    // and the victim's packets fall back to the shared pool (WP-T 8; moved here from dos.test.ts,
    // where uniform junk now spends only the implausible-counter pool and no longer reached it).
    const base = baseline(2);
    const f = victimUnderFlood(4000, 2, 'inRange');
    assert.equal(f.closed, false);
    assert.ok(f.processed * 100 >= base.processed * 95, `${f.processed} of ${base.processed} processed under a 4000/s in-range flood`);
  });

  test('positive control: in-range counters still starve the victim', () => {
    // An on-path attacker who sees the victim's counters is outside the mitigation: junk in range
    // spends the victim's budget and the shared pool, so the checks above can fail.
    const base = baseline(2);
    const f = victimUnderFlood(100_000, 2, 'inRange');
    assert.ok(f.processed * 100 < base.processed * 95, `${f.processed} of ${base.processed} processed: the control did not starve the victim`);
    assert.ok(f.r.server.counters.verifyBudgetSpent > 0);
  });
});

/** All three verify pools at one verification per second, burst one. */
const ONE = {
  connectionRatePerSecond: 1,
  connectionBurst: 1,
  sharedRatePerSecond: 1,
  sharedBurst: 1,
  implausibleRatePerSecond: 1,
  implausibleBurst: 1,
};

describe('counter plausibility (review S3)', () => {
  test('plausibility follows the window, not the counter start; both boundaries are pinned', () => {
    const r = rig(8, { verifyBudget: ONE });
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    r.clients.length = 0; // the client goes quiet; the test speaks for it
    const H = (): number => {
      const a = r.server.canonicalState(['c:1']).addresses[0]!;
      if (a.phase !== 'connected' || a.window === null) throw new Error(`not connected: ${a.phase}`);
      return a.window.H;
    };
    let seq = c.stats.packetsSent + 1;
    const data = (counter: number): Uint8Array => sealPacket(PacketType.Data, PROTOCOL_ID, counter, t.clientToServerKey, new ByteWriter(8).u16(seq++ & 0xffff).u16(0).u32(0).finish());
    const forged = (counter: number): Uint8Array => {
      const d = data(counter);
      d[d.length - 1]! ^= 1;
      return d;
    };
    const send = (d: Uint8Array) => r.server.handleDatagram('c:1', d, r.net.now, r.net.now);
    const k = r.server.counters as Record<string, number>;
    const before = { ...k };
    const delta = (): number[] => ['forged', 'replayed', 'verifyBudgetSpent', 'implausibleCounter'].map((n) => (k[n] ?? 0) - (before[n] ?? 0));

    // Authentic packets walk H more than 2^20 past the start, each step within range.
    const start = H();
    let h = start;
    for (let i = 0; i < 3; i++) {
      h += 2 ** 19;
      assert.equal(send(data(h)), 'accept');
    }
    assert.equal(H(), h);
    assert.ok(h - start > 2 ** 20);

    // In range, both boundaries included: the connection's budget, then the shared pool, then
    // VerifyBudget. H − 256 fails the replay check after its charge; the implausible pool is untouched.
    assert.equal(send(forged(h + 2 ** 20)), 'ignore'); // own
    assert.equal(send(forged(h - 256)), 'ignore'); // shared, then replayed
    assert.equal(send(forged(h + 6)), 'ignore'); // spent
    assert.equal(send(forged(h - 256)), 'ignore'); // spent: H − 256 is charged normally
    assert.deepEqual(delta(), [1, 1, 2, 0]);

    // Out of range, either side: the implausible pool alone, then ImplausibleCounter. The other
    // pools are spent, yet the first of these reaches the AEAD.
    assert.equal(send(forged(h + 2 ** 20 + 1)), 'ignore');
    assert.equal(send(forged(h - 257)), 'ignore');
    assert.equal(send(forged(h + 2 ** 20 + 2)), 'ignore');
    assert.deepEqual(delta(), [2, 1, 2, 2]);

    // One second later every pool holds one token again. An authentic implausible-range packet
    // is charged to the implausible pool and refunded there: the next implausible forgery still
    // reaches the AEAD.
    r.net.advance(1000);
    const h2 = h + 2 ** 20 + 10;
    assert.equal(send(data(h2)), 'accept');
    assert.equal(H(), h2);
    assert.equal(send(forged(h2 + 2 ** 20 + 1)), 'ignore'); // the refunded token
    assert.equal(send(forged(h2 + 2 ** 20 + 2)), 'ignore'); // spent
    assert.deepEqual(delta(), [3, 1, 2, 3]);
    // Implausible traffic never spent the connection's budget or the shared pool.
    assert.equal(send(forged(h2 + 1)), 'ignore'); // own
    assert.equal(send(forged(h2 + 2)), 'ignore'); // shared
    assert.equal(send(forged(h2 + 3)), 'ignore'); // spent
    assert.deepEqual(delta(), [5, 1, 3, 3]);
    r.net.advance(1000);
    assert.equal(send(data(h2 + 4)), 'accept');
    assert.equal(r.server.connections.length, 1);
  });

  test('an authentic implausible-range packet refunds the implausible pool, not the connection’s budget', () => {
    // The implausible pool holds one token. An authentic Data at H + 2^20 + 1 spends it, opens and is
    // refunded; a forgery whose counter is implausible for the new window then still reaches the
    // AEAD (forged), and only the one after it finds the pool spent (implausibleCounter).
    const r = rig(10, { verifyBudget: { implausibleRatePerSecond: 1, implausibleBurst: 1 } });
    const t = token(r, 1);
    const c = client(r, r.net.createSocket('c:1'), t);
    c.connect();
    run(r, 300);
    assert.equal(c.state, 'connected');
    r.clients.length = 0;
    const a = r.server.canonicalState(['c:1']).addresses[0]!;
    if (a.phase !== 'connected' || a.window === null) throw new Error(`not connected: ${a.phase}`);
    const h = a.window.H;
    let seq = c.stats.packetsSent + 1;
    const data = (counter: number): Uint8Array => sealPacket(PacketType.Data, PROTOCOL_ID, counter, t.clientToServerKey, new ByteWriter(8).u16(seq++ & 0xffff).u16(0).u32(0).finish());
    const send = (d: Uint8Array) => r.server.handleDatagram('c:1', d, r.net.now, r.net.now);
    const k = r.server.counters;
    const before = { forged: k.forged, implausible: k.implausibleCounter };
    assert.equal(send(data(h + 2 ** 20 + 1)), 'accept');
    // The commit moved H to h + 2^20 + 1, so h + 2^20 + 2 is now plausible; the forgery's counter
    // must lie past the NEW window's lead to be charged to the implausible pool.
    const h1 = h + 2 ** 20 + 1;
    const forged = data(h1 + 2 ** 20 + 1);
    forged[forged.length - 1]! ^= 1;
    assert.equal(send(forged), 'ignore');
    assert.deepEqual([k.forged - before.forged, k.implausibleCounter - before.implausible], [1, 0], 'the authentic packet’s charge was not refunded');
    const again = data(h1 + 2 ** 20 + 2);
    again[again.length - 1]! ^= 1;
    assert.equal(send(again), 'ignore');
    assert.deepEqual([k.forged - before.forged, k.implausibleCounter - before.implausible], [1, 1]);
  });

  test('the plausible range: [H − 256, H + 2^20], from 0 when H < 256, exact at 2^53 − 1', () => {
    const plausible = (policy as Record<string, unknown>)['counterPlausible'] as ((h: number | null, c: number) => boolean) | undefined;
    assert.equal(typeof plausible, 'function', 'policy.ts exports no counterPlausible');
    const p = plausible!;
    const max = 2 ** 53 - 1;
    const cases: [number | null, number, boolean][] = [
      [null, 0, true], // nothing committed: every counter is acceptable, none implausible
      [null, max, true],
      [0, 0, true],
      [100, 0, true],
      [255, 0, true],
      [256, 0, true],
      [257, 0, false],
      [1000, 744, true],
      [1000, 743, false],
      [1000, 1000 + 2 ** 20, true],
      [1000, 1001 + 2 ** 20, false],
      [0, 2 ** 20, true],
      [0, 2 ** 20 + 1, false],
      [0, max, false],
      [max, max, true],
      [max, max - 256, true],
      [max, max - 257, false],
      [max - 2 ** 20, max, true],
      [max - 2 ** 20 - 1, max, false],
      [max - 5, max, true],
      [2 ** 52, 0, false],
    ];
    for (const [h, counter, want] of cases) assert.equal(p(h, counter), want, `H ${h}, counter ${counter}`);
  });

  test('under the reference policy the implausible pool is non-binding', () => {
    const r = rig(9, { policy: 'reference', verifyBudget: ONE });
    const a = client(r, r.net.createSocket('a:1'), token(r, 1), { policy: 'reference' });
    a.connect();
    run(r, 100);
    assert.equal(r.server.connections.length, 1);
    const s = rngSeed(3);
    for (let i = 0; i < 2000; i++) assert.equal(r.server.handleDatagram('a:1', junkData(i % 2 === 0 ? 2 ** 53 - 1 : u53(s), s), r.net.now, r.net.now), 'ignore');
    const k = r.server.counters as Record<string, number>;
    // Each reached the replay check (a uniform counter below H − 256 is refused there) or the AEAD.
    assert.equal(k['forged']! + k['replayed']!, 2000);
    assert.equal(k['implausibleCounter'] ?? 0, 0);
    assert.equal(k['verifyBudgetSpent'], 0);
  });
});

describe('implausible-counter pool configuration (review S3)', () => {
  const configError = (field: string, reason: ConfigErrorReason) => (e: unknown): boolean =>
    e instanceof ConfigError && e.field === field && e.reason === reason;

  test('the pool defaults to 100/s burst 100: legitimate traffic never needs it', () => {
    const d = DEFAULT_VERIFY_BUDGET as unknown as Record<string, number>;
    assert.equal(d['implausibleRatePerSecond'], 100);
    assert.equal(d['implausibleBurst'], 100);
    const c = policy.verifyBudgetConfig({}) as unknown as Record<string, number>;
    assert.equal(c['implausibleRatePerSecond'], 100);
    assert.equal(c['implausibleBurst'], 100);
    const u = policy.verifyBudgetConfig({ implausibleRatePerSecond: undefined, implausibleBurst: undefined } as never) as unknown as Record<string, number>;
    assert.equal(u['implausibleRatePerSecond'], 100, 'undefined keeps the default');
  });

  test('both fields are checked, naming the field, by the config and by the server', () => {
    const cases: [string, ConfigErrorReason, Record<string, number>][] = [
      ['verifyBudget.implausibleRatePerSecond', 'below_minimum', { implausibleRatePerSecond: 0 }],
      ['verifyBudget.implausibleRatePerSecond', 'below_minimum', { implausibleRatePerSecond: -1 }],
      ['verifyBudget.implausibleRatePerSecond', 'not_a_number', { implausibleRatePerSecond: Number.NaN }],
      ['verifyBudget.implausibleRatePerSecond', 'not_a_number', { implausibleRatePerSecond: Number.POSITIVE_INFINITY }],
      ['verifyBudget.implausibleBurst', 'below_minimum', { implausibleBurst: 0.5 }],
      ['verifyBudget.implausibleBurst', 'not_a_number', { implausibleBurst: Number.NaN }],
      ['verifyBudget.implausibleBurst', 'below_minimum', { implausibleBurst: -1 }],
    ];
    for (const [field, reason, o] of cases) {
      assert.throws(() => policy.verifyBudgetConfig(o), configError(field, reason), `${field}: ${JSON.stringify(o)}`);
      assert.throws(() => rig(2, { verifyBudget: o }), configError(field, reason), `server ${field}: ${JSON.stringify(o)}`);
    }
  });
});
