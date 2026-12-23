import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter, ProtocolError } from '../src/core/bytes.ts';
import {
  runConnTrace,
  runReceiverTrace,
  runReplayOps,
  TraceHarnessError,
  type ConnTrace,
  type ConnTraceEvent,
  type ConnTraceToken,
} from '../src/conformance/trace.ts';
import { PacketType } from '../src/net/packet.ts';
import { EntropyError } from '../src/security/entropy.ts';
import { encodeTokenPlaintext, sealToken } from '../src/security/token.ts';
import { ClockError } from '../src/time/clock.ts';

/**
 * The one TS trace engine (CONTRACTS C9 0x0C–0x0E, WP-T 10): a parsed trace in, structured results
 * out, run on the code the reference ships. The cases are C8's named minimum cases.
 */

const PID = 0x4d500001;
const PINNED_KEY = new Uint8Array(32).map((_, i) => i);
const PUBLIC = new TextEncoder().encode('server.test:40000');
const plain = (seq: number, ack: number, ackBits: number, body: number[] = []): Uint8Array =>
  new ByteWriter(16).u16(seq).u16(ack).u32(ackBits).bytes(new Uint8Array(body)).finish();

describe('trace engine (WP-T 10)', () => {
  test('0x0C replay ops: a refused commit, and counters at and beyond 2^53 (replay-a, replay-c)', () => {
    const results = runReplayOps([
      { op: 'check', counter: 7n },
      { op: 'check', counter: 7n },
      { op: 'commit', counter: 7n },
      { op: 'commit', counter: 7n },
      { op: 'check', counter: 2n ** 53n - 1n },
      { op: 'check', counter: 2n ** 53n },
      { op: 'commit', counter: 2n ** 64n - 1n },
    ]);
    assert.deepEqual(results, [true, true, true, false, true, false, false]);
  });

  test('0x0D: the S2 limit is tx FATAL, and the trace ends there (rx-j)', () => {
    const results = runReceiverTrace({ maxMessage: 1000, events: [{ event: 'tx', count: 32767 }, { event: 'tx', count: 1 }, { event: 'rx', plaintext: plain(1, 0, 0) }] });
    assert.deepEqual(results, [{ code: 'tx_ok' }, { code: 'tx_fatal' }]);
  });

  test('0x0D: deliveries, newly acknowledged seqs among the 256 most recent, and the next ack state', () => {
    const results = runReceiverTrace({
      maxMessage: 1000,
      events: [
        { event: 'tx', count: 300 },
        // ack 300 with bits for 299 and, far back, 300 − 1 − 31 = 268: all inside the newest 256.
        { event: 'rx', plaintext: plain(5, 300, 0x80000001, [2, 0, 2, 0x61, 0x62, 0, 1, 0x7a]) },
        { event: 'rx', plaintext: plain(5, 0, 0) },
        { event: 'rx', plaintext: plain(6, 0, 0, [7]) },
      ],
    });
    assert.deepEqual(results[1], {
      code: 'accept',
      deliveries: [
        { kind: 'reliable', bytes: new Uint8Array([0x61, 0x62]) },
        { kind: 'unreliable', bytes: new Uint8Array([0x7a]) },
      ],
      acknowledged: [268, 299, 300],
      ack: 5,
      ackBits: 0,
    });
    assert.deepEqual(results[2], { code: 'ignore_after_auth', deliveries: [], acknowledged: [], ack: 5, ackBits: 0 });
    assert.deepEqual(results[3], { code: 'fatal' });
  });

  test('0x0D: an initial state applies, and an invalid one is a reject (rx-o)', () => {
    const init = { n: 5, acked: 0, hasRemote: false, remoteSeq: 0, bits: 0, nextExpected: 0 };
    const [r] = runReceiverTrace({ maxMessage: 10, init, events: [{ event: 'rx', plaintext: plain(1, 65535, 0xffffffff) }] });
    assert.deepEqual(r, { code: 'accept', deliveries: [], acknowledged: [], ack: 1, ackBits: 0 });
    assert.throws(() => runReceiverTrace({ maxMessage: 10, init: { ...init, acked: 6 }, events: [] }), ProtocolError);
    assert.throws(() => runReceiverTrace({ maxMessage: 2 ** 20 + 1, events: [] }), ProtocolError);
  });

  const token = (clientId: number, nonceByte: number, clientEntropyByte: number): ConnTraceToken => ({
    clientId,
    expiresAt: 100,
    nonce: new Uint8Array(12).fill(nonceByte),
    address: PUBLIC,
    c2sKey: new Uint8Array(32).fill(0x11 * clientId),
    s2cKey: new Uint8Array(32).fill(0x22 * clientId),
    userData: new Uint8Array([clientId]),
    clientEntropy: new Uint8Array(8).fill(clientEntropyByte),
  });
  const base = (tokens: ConnTraceToken[], events: ConnTraceEvent[]): ConnTrace => ({
    maxTtl: 200_000,
    publicAddress: PUBLIC,
    maxC2S: 16384,
    tokens,
    serverEntropy: new Uint8Array(24 * tokens.length).map((_, i) => i),
    events,
  });
  const connectEvents: ConnTraceEvent[] = [
    { target: 0, source: 1, unix: 1000, choice: 'deliver' }, // client 0's ConnectRequest
    { target: 1, source: 0, choice: 'deliver' }, // the Challenge
    { target: 0, source: 1, unix: 1000, choice: 'deliver' }, // the ChallengeResponse
  ];

  test('0x0E: a handshake, with canonical state and the transmits each event drains', () => {
    const { initial, results } = runConnTrace(base([token(1, 1, 9)], connectEvents));
    assert.deepEqual(initial.map((t) => [t.sender, t.destination, t.datagram[0]]), [[1, 0, PacketType.ConnectRequest]]);
    assert.deepEqual(
      results.map((r) => r.code),
      ['accept', 'accept', 'accept'],
    );
    assert.deepEqual(results[0]!.transmits.map((t) => [t.sender, t.destination, t.datagram[0]]), [[0, 1, PacketType.Challenge]]);
    assert.deepEqual(results[1]!.transmits.map((t) => [t.sender, t.destination, t.datagram[0]]), [[1, 0, PacketType.ChallengeResponse]]);
    const last = results[2]!;
    assert.equal(last.server.tokenTime, 1000);
    assert.equal(last.server.addresses[1]!.phase, 'connected');
    assert.equal(last.server.addresses[1]!.phase === 'connected' && last.server.addresses[1]!.clientId, 1);
    assert.deepEqual(last.server.addresses.map((a) => a.phase), ['none', 'connected', 'none', 'none']);
    assert.deepEqual(last.server.usedTokens, [{ nonce: new Uint8Array(12).fill(1), source: 1, expiresAt: 100 }]);
    assert.equal(last.clients[0]!.phase, 'responding', 'a client connects only on a Data packet');
  });

  test('0x0E: the null scheduler; a harness-sealed Data with ack 0 or 65535 is ACCEPT, ack 1 FATAL (hs-g)', () => {
    const t = token(1, 1, 9);
    const sealData = (seq: number, ack: number, ackBits: number, counter: bigint): ConnTraceEvent => ({
      target: 0,
      source: 1,
      unix: 1000,
      choice: 'seal',
      type: PacketType.Data,
      counter,
      token: 0,
      key: 'c2s',
      plaintext: plain(seq, ack, ackBits),
    });
    const { results } = runConnTrace(
      base([t], [...connectEvents, sealData(1, 0, 0, 2n ** 52n), sealData(2, 65535, 0xffffffff, 2n ** 52n + 1n), sealData(3, 1, 0, 2n ** 52n + 2n)]),
    );
    assert.deepEqual(
      results.slice(3).map((r) => r.code),
      ['accept', 'accept', 'fatal'],
    );
    assert.ok(results.every((r) => r.transmits.every((x) => x.datagram[0] !== PacketType.Data)));
    assert.equal(results[5]!.server.addresses[1]!.phase, 'none', 'FATAL closed the connection');
  });

  test('0x0E: a refused server draw is entropy_refused and changes nothing, token time included (hs-l)', () => {
    const header = token(1, 1, 9);
    const other = new Uint8Array(12).fill(7);
    const plaintext = encodeTokenPlaintext({ clientId: 2, address: PUBLIC, clientToServerKey: new Uint8Array(32), serverToClientKey: new Uint8Array(32), userData: new Uint8Array(0) });
    const sealed = sealToken(PINNED_KEY, other, PID, 100, plaintext);
    const raw = new ByteWriter(200).u8(0).u32(PID).u32(100).bytes(other).varBytes(sealed).finish();
    const { results } = runConnTrace(
      base(
        [header],
        [
          { target: 0, source: 2, unix: 1000, choice: 'raw', bytes: raw },
          { target: 0, source: 1, unix: 2000, choice: 'deliver' },
        ],
      ),
    );
    assert.deepEqual(
      results.map((r) => r.code),
      ['accept', 'entropy_refused'],
    );
    assert.equal(results[1]!.server.tokenTime, 1000);
    assert.deepEqual(results[1]!.server.addresses.map((a) => a.phase), ['none', 'none', 'handshake', 'none']);
  });

  test('0x0E: no peer transmit yet is no_datagram; choice 4 seals Disconnect at H + 1', () => {
    const { results } = runConnTrace(
      base(
        [token(1, 1, 9)],
        [
          { target: 1, source: 0, choice: 'deliver' }, // the server has sent nothing yet
          ...connectEvents,
          { target: 0, source: 1, unix: 1000, choice: 'disconnect', token: 0 },
        ],
      ),
    );
    assert.equal(results[0]!.code, 'no_datagram');
    assert.equal(results[4]!.code, 'accept');
    assert.equal(results[4]!.server.addresses[1]!.phase, 'none');
  });

  // Review C7: C9's two engine rules, reached through the test-only seam (no well-formed trace can).
  test('0x0E: only the coded entropy error maps to code 7; any other exception escapes (review C7)', () => {
    const trace = base([token(1, 1, 9)], connectEvents.slice(0, 1));
    const throwing = (err: Error) => ({ deliver: (): never => { throw err; } });
    assert.deepEqual(runConnTrace(trace, throwing(new EntropyError('refused'))).results.map((r) => r.code), ['entropy_refused']);
    const clock = new ClockError('backward_time', 'stepped backward');
    assert.throws(() => runConnTrace(trace, throwing(clock)), (e) => e === clock);
    const plainError = new Error('not an entropy error');
    assert.throws(() => runConnTrace(trace, throwing(plainError)), (e) => e === plainError);
  });

  test('0x0E: a Data transmit is a harness failure, never discarded; a Disconnect is discarded (review C7)', () => {
    const trace = base([token(1, 1, 9)], connectEvents.slice(0, 1));
    const sending = (type: number) => ({ send: () => [{ sender: 1, to: 'h0', data: new Uint8Array([type, 0, 0]) }] });
    // The seam reaches the drain: a handshake type is kept, a Disconnect is dropped (its copy count is local).
    const kept = runConnTrace(trace, sending(PacketType.ChallengeResponse)).results[0]!.transmits;
    assert.deepEqual(kept.map((x) => [x.sender, x.datagram[0]]), [[0, PacketType.Challenge], [1, PacketType.ChallengeResponse]]);
    const dropped = runConnTrace(trace, sending(PacketType.Disconnect)).results[0]!.transmits;
    assert.deepEqual(dropped.map((x) => [x.sender, x.datagram[0]]), [[0, PacketType.Challenge]]);
    assert.throws(() => runConnTrace(trace, sending(PacketType.Data)), TraceHarnessError);
  });
});
