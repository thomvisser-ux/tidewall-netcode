import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash } from 'node:crypto';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runConnTrace, type ConnTrace } from '../../src/conformance/trace.ts';
import { DEFAULT_MAX_FRAME, FrameDecoder, encodeResponse } from '../../src/conformance/oracle/framing.ts';
import { answer, Target, UNKNOWN_TARGET_DIAGNOSTIC, Verdict, type Answer } from '../../src/conformance/oracle/targets.ts';

/**
 * The TS oracle (CONTRACTS C9): every target answers an accept and a reject payload hand-built from
 * PROTOCOL bytes, the framing survives arbitrary bytes, and a seeded stream of random frames gets
 * only defined responses from a live process, byte-identical across runs and operating systems.
 */

const ORACLE_MAIN = fileURLToPath(new URL('../../src/conformance/oracle/main.ts', import.meta.url));
const PID = 0x4d500001;
const PINNED_KEY = new Uint8Array(32).map((_, i) => i);

// ------------------------------------------------------------------ byte builders

/** Concatenates byte arrays, numbers (one byte each) and nested arrays. */
type Part = number | Uint8Array | readonly Part[];
function b(...parts: Part[]): Uint8Array {
  const out: number[] = [];
  const add = (p: Part): void => {
    if (typeof p === 'number') {
      if (!Number.isInteger(p) || p < 0 || p > 255) throw new RangeError(`byte ${p}`);
      out.push(p);
    } else if (p instanceof Uint8Array) out.push(...p);
    else for (const q of p) add(q);
  };
  for (const p of parts) add(p);
  return new Uint8Array(out);
}
const u16 = (v: number): Uint8Array => b(v & 0xff, v >>> 8);
const u32 = (v: number): Uint8Array => {
  const o = new Uint8Array(4);
  new DataView(o.buffer).setUint32(0, v, true);
  return o;
};
const i32 = (v: number): Uint8Array => {
  const o = new Uint8Array(4);
  new DataView(o.buffer).setInt32(0, v, true);
  return o;
};
const u64 = (v: bigint | number): Uint8Array => {
  const o = new Uint8Array(8);
  new DataView(o.buffer).setBigUint64(0, BigInt(v), true);
  return o;
};
/** A C9 `bytes` field: u32le count, then the bytes. */
const cb = (x: Uint8Array): Uint8Array => b(u32(x.length), x);
const fill = (n: number, v: number): Uint8Array => new Uint8Array(n).fill(v);
const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

function aeadSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: plaintext.length });
  return b(c.update(plaintext), c.final(), c.getAuthTag());
}

const accepted = (a: Answer): Uint8Array => {
  assert.equal(a.verdict, Verdict.Accept, `expected accept, got ${a.verdict}: ${new TextDecoder().decode(a.output)}`);
  return a.output;
};
const rejected = (a: Answer, why = ''): void => {
  assert.equal(a.verdict, Verdict.Reject, `${why}: expected reject, got ${a.verdict}: ${new TextDecoder().decode(a.output)}`);
  assert.equal(a.output.length, 0, 'a reject has an empty output');
};
const ask = (target: number, payload: Uint8Array): Answer => answer(target, payload);

// PROTOCOL §Connect token: u32 clientId | varU n | n × varBytes address | 32B c2sKey | 32B s2cKey | varBytes userData.
const C2S = fill(32, 0x22);
const S2C = fill(32, 0x33);
const TOKEN_PLAINTEXT = b(u32(7), 0x01, 0x03, ascii('pub'), C2S, S2C, 0x01, 0x75);
const TOKEN_FIELDS = b(u32(7), u32(1), cb(ascii('pub')), C2S, S2C, cb(ascii('u')));
const NONCE = fill(12, 0x11);
const EXPIRES = 1000;
const SEALED = aeadSeal(PINNED_KEY, NONCE, b(u32(PID), u32(EXPIRES)), TOKEN_PLAINTEXT);
// A Data plaintext: u16 seq | u16 ack | u32 ackBits | messages.
const dataPlain = (seq: number, ack: number, ackBits: number, body: Part = []): Uint8Array => b(u16(seq), u16(ack), u32(ackBits), body);

// ------------------------------------------------------------------ 0x0E helpers

const TRACE_TOKEN = b(u32(7), u32(EXPIRES), NONCE, cb(ascii('pub')), C2S, S2C, cb(ascii('u')), fill(8, 0x44));
const traceHeader = (tokens: Uint8Array[], serverEntropy = fill(24 * tokens.length, 0x55)): Uint8Array =>
  b(u32(30_000), cb(ascii('pub')), u32(16_384), u32(tokens.length), tokens, serverEntropy);
/** An event: target, source, unix (server targets only), choice and its fields. */
const ev = (target: number, source: number, unix: number | null, choice: Part): Uint8Array => b(target, source, unix === null ? [] : u64(unix), choice);
const UNIX = 990_000;

/** The hand-built handshake: no datagram yet, ConnectRequest, Challenge, ChallengeResponse, a raw datagram. */
const HANDSHAKE_TRACE = b(
  traceHeader([TRACE_TOKEN]),
  ev(1, 0, null, 0), // the client: the server has sent nothing yet
  ev(0, 1, UNIX, 0), // the server: the client's ConnectRequest, from address 1
  ev(1, 0, null, 0), // the client: the server's Challenge
  ev(0, 1, UNIX, 0), // the server: the client's ChallengeResponse
  ev(0, 2, UNIX + 1, [5, cb(fill(30, 0xee))]), // the server: 30 bytes of noise from address 2
);

/** Reads a 0x0E output back into the engine's structure, so the encoding is checked field by field. */
function decodeConnOutput(out: Uint8Array, tokenCount: number) {
  let at = 0;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const u8 = (): number => out[at++]!;
  const r32 = (): number => ((at += 4), view.getUint32(at - 4, true));
  const r64 = (): number => ((at += 8), Number(view.getBigUint64(at - 8, true)));
  const bytes = (n: number): Uint8Array => ((at += n), out.slice(at - n, at));
  const list = <T>(item: () => T): T[] => Array.from({ length: r32() }, item);
  const transmits = () => list(() => ({ sender: u8(), destination: u8(), datagram: bytes(r32()) }));
  const window = () => (u8() === 0 ? null : { H: r64(), committed: list(r64) });
  const phases = ['requesting', 'responding', 'connected', 'closed'] as const;
  const codes = ['', '', 'ignore', 'ignore_after_auth', 'accept', 'fatal', 'no_datagram', 'entropy_refused'];
  const initial = transmits();
  const results = [];
  while (at < out.length) {
    const code = codes[u8()];
    const tokenTime = r64();
    const addresses = [0, 1, 2, 3].map(() => {
      const p = u8();
      return p === 0 ? { phase: 'none' } : p === 1 ? { phase: 'handshake' } : { phase: 'connected', clientId: r32(), window: window() };
    });
    const usedTokens = list(() => ({ nonce: bytes(12), source: u8(), expiresAt: r32() }));
    const clients = Array.from({ length: tokenCount }, () => {
      const phase = phases[u8()]!;
      return { phase, window: phase === 'closed' ? null : window() };
    });
    results.push({ code, server: { tokenTime, addresses, usedTokens }, clients, transmits: transmits() });
  }
  return { initial, results };
}

// ------------------------------------------------------------------ per-target tests

describe('oracle targets (C9), hand-built from PROTOCOL bytes', () => {
  test('0x01 varu: a prefix decode reports value and consumed; non-canonical, truncated and over-range forms reject', () => {
    assert.deepEqual(accepted(ask(Target.varu, b(0xac, 0x02, 0xff))), b(u32(300), u32(2)), 'the trailing byte is not examined');
    assert.deepEqual(accepted(ask(Target.varu, b(0xff, 0xff, 0xff, 0xff, 0x0f))), b(u32(0xffffffff), u32(5)));
    rejected(ask(Target.varu, b(0x80, 0x00)));
    rejected(ask(Target.varu, b(0x80)));
    rejected(ask(Target.varu, b(0xff, 0xff, 0xff, 0xff, 0x10)));
    rejected(ask(Target.varu, b()));
  });

  test('0x02 vari: zig-zag', () => {
    assert.deepEqual(accepted(ask(Target.vari, b(0x03))), b(i32(-2), u32(1)));
    assert.deepEqual(accepted(ask(Target.vari, b(0xfe, 0xff, 0xff, 0xff, 0x0f))), b(i32(0x7fffffff), u32(5)));
    assert.deepEqual(accepted(ask(Target.vari, b(0xff, 0xff, 0xff, 0xff, 0x0f))), b(i32(-0x80000000), u32(5)));
    rejected(ask(Target.vari, b(0x81, 0x80, 0x00)));
  });

  test('0x03 primitives: every kind at its width, and the refusals', () => {
    const word = b(1, 2, 3, 4, 5, 6, 7, 8, 9);
    assert.deepEqual(accepted(ask(Target.primitives, b(0, word))), b(1, u32(1)));
    assert.deepEqual(accepted(ask(Target.primitives, b(1, word))), b(1, 2, u32(2)));
    assert.deepEqual(accepted(ask(Target.primitives, b(2, word))), b(1, 2, 3, 4, u32(4)));
    assert.deepEqual(accepted(ask(Target.primitives, b(3, word))), b(1, 2, 3, 4, 5, 6, 7, 8, u32(8)));
    assert.deepEqual(accepted(ask(Target.primitives, b(4, 0xfe, 0xff, 0xff, 0xff))), b(i32(-2), u32(4)));
    assert.deepEqual(accepted(ask(Target.primitives, b(5, 1, 9))), b(1, u32(1)));
    assert.deepEqual(accepted(ask(Target.primitives, b(6, u32(3), 2, 0xaa, 0xbb, 0xcc))), b(cb(b(0xaa, 0xbb)), u32(3)));
    assert.deepEqual(accepted(ask(Target.primitives, b(7, 0x00))), b(fill(8, 0xff), u32(1)), 'tick+1 = 0 is tick −1, as i64le');
    assert.deepEqual(accepted(ask(Target.primitives, b(7, 0xff, 0xff, 0xff, 0xff, 0x0f))), b(u64(0xfffffffe), u32(5)));
    rejected(ask(Target.primitives, b(5, 2)));
    rejected(ask(Target.primitives, b(6, u32(1), 2, 0xaa, 0xbb)));
    rejected(ask(Target.primitives, b(6, u32(5), 2, 0xaa)));
    rejected(ask(Target.primitives, b(2, 1, 2, 3)));
    rejected(ask(Target.primitives, b(8, 0)));
    rejected(ask(Target.primitives, b(6, 0, 0)), 'var_bytes needs its u32 max');
    rejected(ask(Target.primitives, b()));
  });

  test('0x04 runs: a change-masked run, and each mask rule as a reject', () => {
    // count 3, mask 0b101: item 0 = 1, item 1 unchanged, item 2 = −1.
    assert.deepEqual(accepted(ask(Target.runs, b(u32(3), 0x05, 0x02, 0x01, 0x77))), b(u32(3), i32(1), i32(1), i32(-1), u32(3)));
    assert.deepEqual(accepted(ask(Target.runs, b(u32(0), 0x00))), b(u32(0), u32(1)));
    rejected(ask(Target.runs, b(u32(2), 0x02, 0x02)), 'a non-empty run without bit 0');
    rejected(ask(Target.runs, b(u32(1), 0x03, 0x02, 0x02)), 'a bit at or above the count');
    rejected(ask(Target.runs, b(u32(0), 0x01)), 'an empty run with a non-zero mask');
    rejected(ask(Target.runs, b(u32(33), 0x00)), 'a count over 32');
    rejected(ask(Target.runs, b(u32(1), 0x01)), 'a truncated item');
  });

  test('0x05 rows: a first row, a row against prev, and the refusals', () => {
    assert.deepEqual(accepted(ask(Target.rows, b(u32(2), 0, 0x03, 0x04, 0x06))), b(u32(2), i32(2), i32(3), u32(3)));
    assert.deepEqual(accepted(ask(Target.rows, b(u32(2), 1, u32(2), i32(5), i32(6), 0x02, 0x0e))), b(u32(2), i32(5), i32(7), u32(2)));
    rejected(ask(Target.rows, b(u32(2), 0, 0x01, 0x04)), 'a first row not full');
    rejected(ask(Target.rows, b(u32(2), 1, u32(1), i32(5), 0x00)), 'prev must hold exactly count items');
    rejected(ask(Target.rows, b(u32(2), 2, 0x03, 0x04, 0x06)), 'a presence flag of 2');
  });

  test('0x06 sealed_header: 25..=1200 bytes, a counter below 2^53, the type byte raw', () => {
    const sealed = (type: number, counter: bigint, length: number): Uint8Array => b(type, u64(counter), fill(length - 9, 0));
    assert.deepEqual(accepted(ask(Target.sealed_header, sealed(3, 2n ** 53n - 1n, 25))), b(3, u64(2n ** 53n - 1n)));
    assert.deepEqual(accepted(ask(Target.sealed_header, sealed(0xff, 0n, 1200))), b(0xff, u64(0)), 'the state gate, not the header, judges 5–255');
    rejected(ask(Target.sealed_header, sealed(3, 2n ** 53n, 25)));
    rejected(ask(Target.sealed_header, sealed(3, 0n, 24)));
    rejected(ask(Target.sealed_header, sealed(3, 0n, 1201)));
  });

  test('0x07 connect_request: the whole datagram, type byte 0 included', () => {
    const sealed88 = fill(88, 0x99);
    const request = (type: number, sealed: Uint8Array, tail: Part = []): Uint8Array => b(type, u32(PID), u32(EXPIRES), NONCE, 0x58 + (sealed.length - 88), sealed, tail);
    assert.deepEqual(accepted(ask(Target.connect_request, request(0, sealed88))), b(u32(PID), u32(EXPIRES), NONCE, cb(sealed88)));
    rejected(ask(Target.connect_request, request(0, fill(87, 0x99))), 'a sealed token under 88 bytes');
    rejected(ask(Target.connect_request, request(0, sealed88, 0x00)), 'a trailing byte');
    rejected(ask(Target.connect_request, request(1, sealed88)), 'type byte 1');
  });

  test('0x08 token_plaintext: n = 1, a 1..256-byte address, userData ≤ 256, no trailing bytes', () => {
    assert.deepEqual(accepted(ask(Target.token_plaintext, TOKEN_PLAINTEXT)), TOKEN_FIELDS);
    const bom = b(0xef, 0xbb, 0xbf, 0xff);
    assert.deepEqual(accepted(ask(Target.token_plaintext, b(u32(7), 0x01, 0x04, bom, C2S, S2C, 0x00))), b(u32(7), u32(1), cb(bom), C2S, S2C, cb(b())), 'an address is opaque bytes');
    rejected(ask(Target.token_plaintext, b(u32(7), 0x02, 0x01, 0x61, 0x01, 0x62, C2S, S2C, 0x00)), 'n = 2');
    rejected(ask(Target.token_plaintext, b(u32(7), 0x00, C2S, S2C, 0x00)), 'n = 0');
    rejected(ask(Target.token_plaintext, b(u32(7), 0x01, 0x00, C2S, S2C, 0x00)), 'an empty address');
    rejected(ask(Target.token_plaintext, b(TOKEN_PLAINTEXT, 0x00)), 'a trailing byte');
    rejected(ask(Target.token_plaintext, b(u32(7), 0x01, 0x01, 0x61, C2S, S2C, 0x81, 0x02, fill(257, 0))), 'userData of 257 bytes');
  });

  test('0x09 token_open_random: opens under the pinned key and compares the address bytewise', () => {
    const payload = (address: Uint8Array, sealed: Uint8Array, expiresAt = EXPIRES): Uint8Array => b(NONCE, u32(PID), u32(expiresAt), cb(address), sealed);
    assert.deepEqual(accepted(ask(Target.token_open_random, payload(ascii('pub'), SEALED))), TOKEN_FIELDS);
    rejected(ask(Target.token_open_random, payload(ascii('Pub'), SEALED)), 'an address mismatch');
    rejected(ask(Target.token_open_random, payload(ascii('pub'), SEALED, EXPIRES + 1)), 'expiresAt is in the AAD');
    const forged = SEALED.slice();
    forged[forged.length - 1]! ^= 1;
    rejected(ask(Target.token_open_random, payload(ascii('pub'), forged)), 'a forged tag');
    rejected(ask(Target.token_open_random, payload(ascii('pub'), SEALED.subarray(0, 87))), 'sealed outside 88..=1024');
  });

  test('0x0A client_token: protocolId first, then PROTOCOL\'s client token layout', () => {
    const token = (pid: number): Uint8Array => b(u32(pid), u32(7), u32(EXPIRES), NONCE, 0x58 + (SEALED.length - 88), SEALED, 0x01, 0x03, ascii('pub'), C2S, S2C);
    assert.deepEqual(accepted(ask(Target.client_token, token(PID))), b(u32(PID), u32(7), u32(EXPIRES), NONCE, cb(SEALED), u32(1), cb(ascii('pub')), C2S, S2C));
    rejected(ask(Target.client_token, token(PID + 1)), 'a protocolId it does not implement');
    rejected(ask(Target.client_token, token(PID).subarray(1)), 'truncated');
  });

  test('0x0B reliable_packet_decode: Data steps 8 and 10', () => {
    const plain = dataPlain(0x1234, 0xfffe, 0x80000001, [0x00, 0x02, ascii('hi'), 0x01, 0x05, 0x01, ascii('x'), 0x02, 0x06, 0x00]);
    assert.deepEqual(
      accepted(ask(Target.reliable_packet_decode, plain)),
      b(u16(0x1234), u16(0xfffe), u32(0x80000001), u32(3), 0, cb(ascii('hi')), 1, u32(5), cb(ascii('x')), 2, u32(6), cb(b())),
    );
    // A body of exactly 1167 bytes: one unreliable message of 1164 bytes (varU 0x8c 0x09).
    assert.deepEqual(accepted(ask(Target.reliable_packet_decode, dataPlain(1, 0, 0, [0x00, 0x8c, 0x09, fill(1164, 0x61)]))), b(u16(1), u16(0), u32(0), u32(1), 0, cb(fill(1164, 0x61))));
    rejected(ask(Target.reliable_packet_decode, fill(7, 0)), 'under the 8-byte header');
    rejected(ask(Target.reliable_packet_decode, dataPlain(1, 0, 0, fill(1168, 0))), 'a body over 1167 bytes');
    rejected(ask(Target.reliable_packet_decode, dataPlain(1, 0, 0, [0x03, 0x00])), 'a reserved kind');
    rejected(ask(Target.reliable_packet_decode, dataPlain(1, 0, 0, [0x01, 0x00, 0x00])), 'an empty non-final chunk');
    rejected(ask(Target.reliable_packet_decode, dataPlain(1, 0, 0, [0x00, 0x05, 0x61])), 'a truncated message');
  });

  test('0x0C replay_ops: one bool per op, a refused commit, counters at 2^53 and beyond', () => {
    const op = (o: number, c: bigint): Uint8Array => b(o, u64(c));
    const ops = b(op(0, 7n), op(1, 7n), op(1, 7n), op(0, 2n ** 53n - 1n), op(0, 2n ** 53n), op(1, 2n ** 64n - 1n));
    assert.deepEqual(accepted(ask(Target.replay_ops, ops)), b(1, 1, 0, 1, 0, 0));
    assert.deepEqual(accepted(ask(Target.replay_ops, b())), b(), 'no ops, no results');
    rejected(ask(Target.replay_ops, op(2, 7n)), 'an unknown op');
    rejected(ask(Target.replay_ops, op(0, 7n).subarray(0, 8)), 'a truncated counter');
  });

  test('0x0D reliable_receiver_trace: tx and rx results, ack state, and the domain', () => {
    // tx 1, then rx seq 1 acknowledging local seq 1 and carrying one unreliable 'z'.
    const trace = b(u32(1000), 0, 0, u16(1), 1, cb(dataPlain(1, 1, 0, [0x00, 0x01, 0x7a])));
    assert.deepEqual(accepted(ask(Target.reliable_receiver_trace, trace)), b(0, 4, u32(1), 0, cb(ascii('z')), u32(1), u64(1), u16(1), u32(0)));
    // The same seq again is IGNORE-AFTER-AUTH, then a reserved kind is FATAL, and the trace ends there.
    const more = b(trace, 1, cb(dataPlain(1, 1, 0)), 1, cb(dataPlain(2, 1, 0, [0x09])), 0, u16(1));
    assert.deepEqual(accepted(ask(Target.reliable_receiver_trace, more)), b(0, 4, u32(1), 0, cb(ascii('z')), u32(1), u64(1), u16(1), u32(0), 3, u32(0), u32(0), u16(1), u32(0), 5));
    // An initial state: n = 5, acked = 5, nextExpected = 2^32.
    const init = b(1, u64(5), u64(5), 1, u16(9), u32(0), u64(2n ** 32n));
    assert.deepEqual(accepted(ask(Target.reliable_receiver_trace, b(u32(0), init, 0, u16(1)))), b(0));
    rejected(ask(Target.reliable_receiver_trace, b(u32(2 ** 20 + 1))), 'maxMessage over 2^20');
    rejected(ask(Target.reliable_receiver_trace, b(u32(1000), 0, 0, u16(0))), 'a tx count of 0');
    rejected(ask(Target.reliable_receiver_trace, b(u32(1000), 0, 2)), 'an unknown event tag');
    rejected(ask(Target.reliable_receiver_trace, b(u32(1000), 1, u64(2n ** 53n), u64(0), 0, u16(0), u32(0), u64(0))), 'n of 2^53 does not parse');
    rejected(ask(Target.reliable_receiver_trace, b(u32(1000), 1, u64(1), u64(2), 1, u16(0), u32(0), u64(0))), 'an invalid initial state (acked > n)');
    rejected(ask(Target.reliable_receiver_trace, b(u32(1000), 0, 1, u32(5), 0)), 'a truncated plaintext');
  });

  test('0x0E conn_trace: a hand-built handshake, encoded field for field as the engine reports it', () => {
    const out = accepted(ask(Target.conn_trace, HANDSHAKE_TRACE));
    const decoded = decodeConnOutput(out, 1);
    // The engine, on the same trace parsed by hand, gives the structure the bytes must hold.
    const trace: ConnTrace = {
      maxTtl: 30_000,
      publicAddress: ascii('pub'),
      maxC2S: 16_384,
      tokens: [{ clientId: 7, expiresAt: EXPIRES, nonce: NONCE, address: ascii('pub'), c2sKey: C2S, s2cKey: S2C, userData: ascii('u'), clientEntropy: fill(8, 0x44) }],
      serverEntropy: fill(24, 0x55),
      events: [
        { target: 1, source: 0, choice: 'deliver' },
        { target: 0, source: 1, unix: UNIX, choice: 'deliver' },
        { target: 1, source: 0, choice: 'deliver' },
        { target: 0, source: 1, unix: UNIX, choice: 'deliver' },
        { target: 0, source: 2, unix: UNIX + 1, choice: 'raw', bytes: fill(30, 0xee) },
      ],
    };
    assert.deepEqual(decoded, runConnTrace(trace));
    // And the facts PROTOCOL fixes, by hand.
    assert.equal(decoded.initial.length, 1);
    assert.equal(decoded.initial[0]!.datagram[0], 0, 'the client opens with its ConnectRequest');
    assert.deepEqual(
      decoded.results.map((r) => r.code),
      ['no_datagram', 'accept', 'accept', 'accept', 'ignore'],
    );
    assert.equal(decoded.results[1]!.transmits[0]!.datagram.length, 41, 'a Challenge: 9 + 16 + 16 bytes');
    assert.deepEqual(decoded.results[1]!.server.addresses[1], { phase: 'handshake' });
    assert.deepEqual(decoded.results[2]!.clients[0]!.phase, 'responding');
    // The client's counter start: 8 bytes of 0x44 as u64le, low 52 bits.
    const start = 0x44444 * 2 ** 32 + 0x44444444;
    assert.deepEqual(decoded.results[3]!.server.addresses[1], { phase: 'connected', clientId: 7, window: { H: start, committed: [start] } });
    assert.equal(decoded.results[4]!.server.tokenTime, UNIX + 1, 'an IGNOREd datagram still raises token time');
    assert.deepEqual(decoded.results[4]!.server.usedTokens, [{ nonce: NONCE, source: 1, expiresAt: EXPIRES }]);
  });

  test('0x0E conn_trace: the entropy-refused code, and the domain refusals', () => {
    // A raw ConnectRequest for a second token, sealed under the pinned key, draws the only 24 bytes;
    // the header token's own ConnectRequest then finds the stream empty: code 7.
    const nonce2 = fill(12, 0x12);
    const sealed2 = aeadSeal(PINNED_KEY, nonce2, b(u32(PID), u32(EXPIRES)), b(u32(8), 0x01, 0x03, ascii('pub'), C2S, S2C, 0x00));
    const request2 = b(0, u32(PID), u32(EXPIRES), nonce2, 0x58 + (sealed2.length - 88), sealed2);
    const out = accepted(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(0, 2, UNIX, [5, cb(request2)]), ev(0, 1, UNIX + 5, 0))));
    const decoded = decodeConnOutput(out, 1);
    assert.deepEqual(decoded.results.map((r) => r.code), ['accept', 'entropy_refused']);
    assert.equal(decoded.results[1]!.server.tokenTime, UNIX, 'a refused draw raises no token time');

    rejected(ask(Target.conn_trace, traceHeader([])), 'no tokens');
    rejected(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(2, 0, null, 0))), 'a target with no client');
    rejected(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(0, 4, UNIX, 0))), 'source 4');
    rejected(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(0, 1, UNIX, [4, 1]))), 'a token index past the count');
    rejected(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(0, 1, UNIX, 6))), 'an unknown choice');
    rejected(ask(Target.conn_trace, b(traceHeader([TRACE_TOKEN]), ev(0, 1, 2 ** 53, 0))), 'unix of 2^53');
    rejected(ask(Target.conn_trace, traceHeader([TRACE_TOKEN], fill(23, 0x55))), 'serverEntropy short of 24 bytes per token');
    rejected(ask(Target.conn_trace, b(u32(30_000), cb(b()), u32(16_384), u32(1), TRACE_TOKEN, fill(24, 0x55))), 'an empty publicAddress');
  });

  test('an unknown target is reject with an empty output', () => {
    for (const t of [0x00, 0x0f, 0x10, 0xff]) rejected(ask(t, b(1, 2, 3)));
    // The default harness is v1's, so M1's callers keep C-E23's answer.
    for (const t of [0x00, 0xff]) assert.deepEqual(answer(t, b(1, 2, 3), 'v1'), ask(t, b(1, 2, 3)));
  });

  test('the v2 harness answers an unknown target oracle_error naming the byte (ERRATA-REVIEW-P4)', () => {
    for (const t of [0x00, 0xfe, 0xff]) {
      const a = answer(t, b(1, 2, 3), 'v2');
      assert.equal(a.verdict, Verdict.OracleError, `target ${t}`);
      const text = new TextDecoder().decode(a.output);
      assert.ok(text.startsWith(`${UNKNOWN_TARGET_DIAGNOSTIC}${t.toString(16).padStart(2, '0').toUpperCase()}:`), text);
    }
    // A known target answers as the v1 harness does: only the unknown byte's answer differs.
    for (const [t, p] of [[Target.varu, b(0xac, 0x02)], [Target.varu, b(0x80)], [Target.conn_trace, b()]] as const) assert.deepEqual(answer(t, p, 'v2'), answer(t, p, 'v1'));
  });
});

// ------------------------------------------------------------------ framing

const frame = (target: number, payload: Uint8Array): Uint8Array => b(u32(1 + payload.length), target, payload);

describe('oracle framing (C9)', () => {
  test('answers frames split anywhere, in order', () => {
    const stream = b(frame(Target.varu, b(0x05)), frame(Target.vari, b(0x03)), frame(0x42, b()));
    const expected = b(encodeResponse(answer(Target.varu, b(0x05))), encodeResponse(answer(Target.vari, b(0x03))), encodeResponse(answer(0x42, b())));
    for (let split = 0; split <= stream.length; split++) {
      const d = new FrameDecoder();
      const got = [...d.push(stream.subarray(0, split)), ...d.push(stream.subarray(split))];
      assert.deepEqual(b(got), expected, `split at ${split}`);
      assert.equal(d.midFrame, false);
    }
    const d = new FrameDecoder();
    for (const x of stream) d.push(b(x));
  });

  test('n = 0 and an oversized frame each get oracle_error, and the stream stays in step', () => {
    const d = new FrameDecoder(16);
    const big = frame(Target.varu, fill(40, 0x80));
    const got = d.push(b(u32(0), big.subarray(0, 10)));
    assert.equal(got.length, 2);
    for (const r of got) assert.equal(r[4], Verdict.OracleError);
    assert.equal(d.midFrame, true, 'still discarding the oversized frame');
    const tail = d.push(b(big.subarray(10), frame(Target.varu, b(0x07))));
    assert.deepEqual(b(tail), encodeResponse({ verdict: Verdict.Accept, output: b(u32(7), u32(1)) }));
    assert.equal(d.midFrame, false);
    assert.equal(new FrameDecoder().push(b(u32(DEFAULT_MAX_FRAME + 1)))[0]![4], Verdict.OracleError);
  });
});

// ------------------------------------------------------------------ seeded property test

/** splitmix64, test-side: a seeded generator of u64s. */
function splitmix64(seed: bigint): () => bigint {
  let x = BigInt.asUintN(64, seed);
  return () => {
    x = BigInt.asUintN(64, x + 0x9e3779b97f4a7c15n);
    let z = x;
    z = BigInt.asUintN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);
    z = BigInt.asUintN(64, (z ^ (z >> 27n)) * 0x94d049bb133111ebn);
    return z ^ (z >> 31n);
  };
}

/** Payloads that parse, for every target, so mutations reach past the first field. */
const SEEDS: [number, Uint8Array][] = [
  [Target.varu, b(0xac, 0x02)],
  [Target.vari, b(0x03)],
  [Target.primitives, b(6, u32(3), 2, 0xaa, 0xbb)],
  [Target.runs, b(u32(3), 0x05, 0x02, 0x01)],
  [Target.rows, b(u32(2), 1, u32(2), i32(5), i32(6), 0x02, 0x0e)],
  [Target.sealed_header, b(3, u64(9), fill(16, 0))],
  [Target.connect_request, b(0, u32(PID), u32(EXPIRES), NONCE, 0x58 + (SEALED.length - 88), SEALED)],
  [Target.token_plaintext, TOKEN_PLAINTEXT],
  [Target.token_open_random, b(NONCE, u32(PID), u32(EXPIRES), cb(ascii('pub')), SEALED)],
  [Target.client_token, b(u32(PID), u32(7), u32(EXPIRES), NONCE, 0x58 + (SEALED.length - 88), SEALED, 0x01, 0x03, ascii('pub'), C2S, S2C)],
  [Target.reliable_packet_decode, dataPlain(3, 1, 0, [0x00, 0x01, 0x61, 0x02, 0x00, 0x01, 0x62])],
  [Target.replay_ops, b(0, u64(7), 1, u64(7), 1, u64(300))],
  [Target.reliable_receiver_trace, b(u32(1000), 0, 0, u16(3), 1, cb(dataPlain(1, 3, 3, [0x02, 0x00, 0x01, 0x7a])))],
  [Target.conn_trace, HANDSHAKE_TRACE],
];

/** A seeded stream of requests: random targets and bytes, and mutations of payloads that parse. */
function randomRequests(seed: bigint, count: number): [number, Uint8Array][] {
  const next = splitmix64(seed);
  const int = (bound: number): number => Number(next() % BigInt(bound));
  const out: [number, Uint8Array][] = [];
  for (let i = 0; i < count; i++) {
    if (int(3) === 0) {
      const payload = new Uint8Array(int(48)).map(() => int(256));
      out.push([int(17), payload]);
      continue;
    }
    const [target, base] = SEEDS[int(SEEDS.length)]!;
    let payload: Uint8Array = base.slice();
    // One in eight goes unmutated: an authenticated payload (0x09) accepts no mutation at all.
    for (let m = int(8) === 0 ? -1 : int(4); m >= 0; m--) {
      switch (int(4)) {
        case 0:
          if (payload.length > 0) {
            const at = int(payload.length);
            payload[at] = payload[at]! ^ (1 << int(8));
          }
          break;
        case 1:
          if (payload.length > 0) payload[int(payload.length)] = int(256);
          break;
        case 2:
          payload = payload.subarray(0, int(payload.length + 1)).slice();
          break;
        default:
          payload = b(payload, new Uint8Array(int(12)).map(() => int(256)));
      }
    }
    out.push([target, payload]);
  }
  return out;
}

/** Checks one response frame: its length, a defined verdict, and an empty output on reject. */
function checkResponse(target: number, r: Uint8Array): void {
  assert.equal(new DataView(r.buffer, r.byteOffset).getUint32(0, true), r.length - 4);
  const verdict = r[4];
  if (verdict === Verdict.Reject) assert.equal(r.length, 5, 'a reject has an empty output');
  else assert.equal(verdict, Verdict.Accept, `target ${target}: verdict ${verdict}: ${new TextDecoder().decode(r.subarray(5))}`);
  if (target === 0 || target > Target.conn_trace) assert.equal(verdict, Verdict.Reject, 'an unknown target rejects');
}

/** Runs the oracle process on a request stream and returns its stdout, its stderr and its exit code. */
function runOracle(stream: Uint8Array, args: string[] = []): Promise<{ stdout: Uint8Array; stderr: string; code: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [ORACLE_MAIN, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
    const out: Buffer[] = [];
    let err = '';
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => (err += c.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ stdout: new Uint8Array(Buffer.concat(out)), stderr: err, code }));
    child.stdin.end(stream);
  });
}

function splitResponses(stdout: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let at = 0;
  while (at < stdout.length) {
    assert.ok(at + 4 <= stdout.length, 'a truncated response header');
    const n = new DataView(stdout.buffer, stdout.byteOffset + at).getUint32(0, true);
    assert.ok(n >= 1 && at + 4 + n <= stdout.length, 'a truncated response');
    out.push(stdout.subarray(at, at + 4 + n));
    at += 4 + n;
  }
  return out;
}

/**
 * The SHA-256 of the oracle's stdout for PROPERTY_SEED's request stream. Determinism across operating
 * systems is this one value, asserted on Windows and on Linux alike.
 */
const PROPERTY_SEED = 0x6f7261636c65n;
const PROCESS_REQUESTS = 3000;
const GOLDEN_STDOUT_SHA256 = '7121bf3a8f6e16595e9afa69c2f409663c400dace55af273b141fa00a1b557ab';

describe('oracle process (C9): seeded random frames', () => {
  test('in process: 20,000 seeded requests get only accept or reject, with empty rejects', () => {
    for (const [target, payload] of randomRequests(0x5eedn, 20_000)) checkResponse(target, encodeResponse(answer(target, payload)));
  });

  test('a live process answers every frame with a defined response, keeps running, and is byte-identical across runs and OSes', async () => {
    const requests = randomRequests(PROPERTY_SEED, PROCESS_REQUESTS);
    // Frame-level garbage in the middle: n = 0, and a frame over the cap given on the command line.
    const garbage = b(u32(0), frame(Target.varu, fill(5000, 0x80)));
    const stream = b(
      requests.slice(0, 1000).map(([t, p]) => frame(t, p)),
      garbage,
      requests.slice(1000).map(([t, p]) => frame(t, p)),
      frame(Target.varu, b(0xac, 0x02)),
    );
    const first = await runOracle(stream, ['--max-frame', '4096']);
    assert.equal(first.code, 0, first.stderr);
    assert.equal(first.stderr, '');
    const responses = splitResponses(first.stdout);
    assert.equal(responses.length, PROCESS_REQUESTS + 3);
    const targets = [...requests.slice(0, 1000).map(([t]) => t), -1, -1, ...requests.slice(1000).map(([t]) => t), Target.varu];
    responses.forEach((r, i) => {
      if (targets[i] === -1) assert.equal(r[4], Verdict.OracleError, 'frame-level garbage');
      else checkResponse(targets[i]!, r);
    });
    // The last request, after all of it, is still answered correctly: the process kept running.
    assert.deepEqual(responses.at(-1), encodeResponse({ verdict: Verdict.Accept, output: b(u32(300), u32(2)) }));
    // Every response equals the in-process answer, and a second run is byte-identical.
    const inProcess = requests.map(([t, p]) => encodeResponse(answer(t, p)));
    assert.deepEqual(b(responses.slice(0, 1000)), b(inProcess.slice(0, 1000)));
    assert.deepEqual(b(responses.slice(1002, -1)), b(inProcess.slice(1000)));
    const second = await runOracle(stream, ['--max-frame', '4096']);
    assert.deepEqual(second.stdout, first.stdout);
    const digest = createHash('sha256').update(first.stdout).digest('hex');
    assert.equal(digest, GOLDEN_STDOUT_SHA256, 'the same request stream gives the same bytes on every OS');
    // Every target was exercised in both verdict classes, so the stream is not all early rejects.
    // This is the v1 harness, whose targets end at conn_trace; v2's have their own suite.
    for (const t of Object.values(Target).filter((t) => t <= Target.conn_trace)) {
      const seen = new Set(responses.filter((_, i) => targets[i] === t).map((r) => r[4]));
      assert.ok(seen.has(Verdict.Accept) && seen.has(Verdict.Reject), `target ${t}: verdicts ${[...seen]}`);
    }
  });

  test('a raw random byte stream, framed or not, gets only well-formed responses and a clean exit', async () => {
    const next = splitmix64(0xb17e5n);
    const raw = new Uint8Array(64 * 1024).map(() => Number(next() & 0xffn));
    // A small cap, so random lengths fall on both sides of it.
    const r = await runOracle(raw, ['--max-frame', '200']);
    assert.ok(r.code === 0 || r.code === 3, `exit ${r.code}: ${r.stderr}`);
    const responses = splitResponses(r.stdout);
    assert.ok(responses.length > 0);
    for (const x of responses) assert.ok(x[4] === Verdict.Accept || x[4] === Verdict.Reject || x[4] === Verdict.OracleError);
  });

  test('--harness v2 answers an unknown target oracle_error and keeps running; --harness v1 and no flag reject it', async () => {
    const stream = b(frame(0xfe, b(1)), frame(Target.varu, b(0x05)));
    const v2 = await runOracle(stream, ['--harness', 'v2']);
    assert.equal(v2.code, 0, v2.stderr);
    const [unknown, varu] = splitResponses(v2.stdout);
    assert.equal(unknown![4], Verdict.OracleError);
    assert.ok(new TextDecoder().decode(unknown!.subarray(5)).startsWith(`${UNKNOWN_TARGET_DIAGNOSTIC}FE:`));
    assert.deepEqual(varu, encodeResponse({ verdict: Verdict.Accept, output: b(u32(5), u32(1)) }));
    for (const args of [['--harness', 'v1'], []]) {
      const v1 = await runOracle(stream, args);
      assert.equal(v1.code, 0, v1.stderr);
      assert.deepEqual(splitResponses(v1.stdout)[0], encodeResponse({ verdict: Verdict.Reject, output: b() }), `args ${args.join(' ')}`);
    }
    const bad = await runOracle(b(), ['--harness', 'v3']);
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /--harness takes v1 or v2/);
  });

  test('stdin ending mid-frame exits 3 after answering every complete frame', async () => {
    const r = await runOracle(b(frame(Target.varu, b(0x01)), u32(10), 0x01));
    assert.equal(r.code, 3);
    assert.deepEqual(r.stdout, encodeResponse({ verdict: Verdict.Accept, output: b(u32(1), u32(1)) }));
  });
});
