import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';
import type { DatagramSocket } from '../src/net/transport.ts';
import { SERVER_ADDRESS, StackError, StreamKind, checkStreams, createLockstepMatch, runLockstep, streamSeed, type StackEntropy } from '../examples/harness.ts';
import { linkStreamSeed } from '../src/net/simulated.ts';
import { TestEntropyError } from '../src/security/test-seam.ts';
import { committedVector, computeVector } from './dst-vector.ts';

/**
 * DST's TS half (docs/m2/PLAN.md M2-WP4): with every key, token and endpoint entropy stream
 * seeded from the run seed (M2PREP-P3, through the test-only seam in src/security), a harness
 * run on SimNetwork is byte-identical, and its controls diverge.
 */

describe('a seeded harness run (SimNetwork) is byte-identical', () => {
  const LINK = { latencyMs: 15, jitterMs: 4, loss: 0.02, duplicate: 0.01 };

  /** Every datagram every socket sent, in order, as one SHA-256 digest. */
  function runDigest(seed: number, entropy: StackEntropy): { digest: string; datagrams: number } {
    const h = createHash('sha256');
    let datagrams = 0;
    const tap = (address: string, socket: DatagramSocket, now: () => number): DatagramSocket => ({
      address: socket.address,
      send: (to, d) => {
        datagrams++;
        h.update(`${now()}|${address}|${to}|${d.length}|`);
        h.update(d);
        socket.send(to, d);
      },
      onReceive: (handler) => socket.onReceive(handler),
      close: () => socket.close(),
    });
    const m = createLockstepMatch({ seed, links: [LINK, LINK, LINK], tickRate: 30, tap, entropy });
    runLockstep(m, 2000);
    assert.equal(m.stack.clients.filter((c) => c.state === 'connected').length, 3);
    return { digest: h.digest('hex'), datagrams };
  }

  /**
   * The TS replay pin (C16 › Determinism: on both OSes): checked on Windows and in the WSL leg.
   * A deliberate change to the TS stack's bytes or timing, or to the harness, moves it; update
   * it in the same commit and say why.
   */
  const REPLAY_DIGEST = '257afd90b790e90c780181e4be4141df3a4b598c19b41f0fc1b0f774a95f29ab';

  test('one seed gives identical bytes twice, and the pin', () => {
    const a = runDigest(1, 'seeded');
    const b = runDigest(1, 'seeded');
    assert.ok(a.datagrams > 300, `only ${a.datagrams} datagrams`);
    assert.deepEqual(a, b);
    console.log(`ts replay: sha256 ${a.digest}, ${a.datagrams} datagrams`);
    assert.equal(a.digest, REPLAY_DIGEST, 'the TS replay pin moved');
  });

  test('controls: another seed diverges, and so does a run on node:crypto', () => {
    assert.notEqual(runDigest(2, 'seeded').digest, runDigest(1, 'seeded').digest);
    // Without the seam the same seed is not reproducible: the replay above is the seam's doing.
    assert.notEqual(runDigest(1, 'os').digest, runDigest(1, 'os').digest);
  });

  test('the harness streams use the C16 non-link layout, pinned beside Rust netcore-dst', () => {
    const anchors: [number, StreamKind, string, number][] = [
      [1, StreamKind.Clock, 'server', 0xc0fa5361],
      [1, StreamKind.TokenKeys, 'server', 0x1a979f04],
      [1, StreamKind.ProtocolEntropy, 'client-0', 0x066ac279],
      [7, StreamKind.Driver, 'client0:5000', 0x02b6336e],
      [1, StreamKind.TokenKeys, 'server:40000', 0x82ed6a44],
      [1, StreamKind.ProtocolEntropy, 'server:40000', 0x14fee96a],
      [1, StreamKind.PolicyEntropy, 'server:40000', 0x8644d1f3],
      [1, StreamKind.ProtocolEntropy, 'client0:5000', 0x802468eb],
    ];
    for (const [seed, kind, node, want] of anchors) assert.equal(streamSeed(seed, kind, node), want, `${kind} ${node}`);
  });
});

test('the committed per-packet vector is what TS SimNetwork decides (Rust netcore-dst checks it too)', () => {
  const v = computeVector();
  assert.ok(v.includes('\tlost\n') && /\t[0-9.]+,[0-9.]+\n/.test(v), 'the vector exercises loss and duplication');
  assert.equal(committedVector(), v, 'regenerate with: node test/dst-vector.ts write');
});

test('streamSeed refuses a seed that is not a u32, and a kind outside the layout, rather than wrap', () => {
  const refused = (e: unknown) => e instanceof TestEntropyError && e.code === 'invalid_seed';
  for (const seed of [-1, 0x100000000, 2 ** 32 + 1, 1.5, Number.NaN]) {
    assert.throws(() => streamSeed(seed, StreamKind.ProtocolEntropy, 'x'), refused, String(seed));
  }
  for (const kind of [5, -1, 0.5]) {
    assert.throws(
      () => streamSeed(1, kind as StreamKind, 'x'),
      (e: unknown) => e instanceof TestEntropyError && e.code === 'invalid_stream_kind',
    );
  }
  assert.equal(streamSeed(0xffffffff, StreamKind.ProtocolEntropy, 'x'), streamSeed(0xffffffff, StreamKind.ProtocolEntropy, 'x'));
});

test('the harness refuses a roster whose non-link stream shares a seed with any other stream (C16 › Collisions)', () => {
  // The planted collision Rust netcore-dst pins: at seed 1, link node-285 -> node-1422 and
  // node-5398's Clock stream share 0xc4bc1869.
  assert.equal(linkStreamSeed(1, 'node-285', 'node-1422'), 0xc4bc1869);
  assert.equal(streamSeed(1, StreamKind.Clock, 'node-5398'), 0xc4bc1869);
  const collides = (e: unknown) => e instanceof StackError && e.code === 'stream_collision';
  for (const roster of [['node-285', 'node-1422', 'node-5398'], ['node-5398', 'node-285', 'node-1422']]) {
    assert.throws(() => checkStreams(1, roster), collides, roster.join(' '));
  }
  // Controls: another seed, and the harness's own reference roster at C17's seeds.
  assert.doesNotThrow(() => checkStreams(2, ['node-285', 'node-1422', 'node-5398']));
  const reference = [SERVER_ADDRESS, ...Array.from({ length: 64 }, (_, i) => `client${i}:5000`)];
  for (let seed = 1; seed <= 8; seed++) assert.doesNotThrow(() => checkStreams(seed, reference));
});

test('a seeded stack refuses a client whose streams collide (the harness wiring of checkStreams)', () => {
  // Found by search: at seed 242050070, link server:40000 -> client0:5000 shares its seed
  // (3463224749) with server:40000's Clock stream, so the stack's first client is refused.
  assert.equal(linkStreamSeed(242050070, SERVER_ADDRESS, 'client0:5000'), 3463224749);
  assert.equal(streamSeed(242050070, StreamKind.Clock, SERVER_ADDRESS), 3463224749);
  assert.throws(
    () => createLockstepMatch({ seed: 242050070, links: [{}], tickRate: 30 }),
    (e: unknown) => e instanceof StackError && e.code === 'stream_collision',
  );
  // Controls: the next seed builds, and node:crypto keys draw nothing from the seed.
  assert.doesNotThrow(() => createLockstepMatch({ seed: 242050071, links: [{}], tickRate: 30 }));
  assert.doesNotThrow(() => createLockstepMatch({ seed: 242050070, links: [{}], tickRate: 30, entropy: 'os' }));
});
