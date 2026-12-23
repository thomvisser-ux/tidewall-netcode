import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { answer, Target, Verdict, type Answer } from '../../src/conformance/oracle/targets.ts';
import { CLIENT_AT, Scenario, blobPin, cookiePin, payloadOf } from '../../src/conformance/gen/categories/handshake-v2.ts';
import { HS_SERVER, encodeHandshakeResults } from '../../src/conformance/oracle/handshake-v2.ts';
import { encodeKeyPhaseTrace, encodeKeyPhaseResults, runKeyPhaseTrace, type KpTrace } from '../../src/conformance/oracle/key-phase-v2.ts';

/**
 * The v2 harness's decoder targets (CONTRACTS C9v2), hand-built from PROTOCOL v2's bytes (H.2, H.3,
 * P.3, P.10, P.11). Their layouts are the Rust side's (crates/netcore-difftest/src/harness_v2.rs);
 * crates/netcore-difftest/tests/differential.rs compares the two on seeded inputs.
 */

type Part = number | Uint8Array | Part[];
function b(...parts: Part[]): Uint8Array {
  const out: number[] = [];
  const walk = (p: Part): void => {
    if (typeof p === 'number') out.push(p);
    else if (p instanceof Uint8Array) out.push(...p);
    else p.forEach(walk);
  };
  parts.forEach(walk);
  return new Uint8Array(out);
}
const u16 = (v: number): Uint8Array => b(v & 0xff, v >>> 8);
const u32 = (v: number): Uint8Array => b(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, v >>> 24);
const u64 = (v: bigint | number): Uint8Array => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(v), true);
  return out;
};
const fill = (n: number, v: number): Uint8Array => new Uint8Array(n).fill(v);

const ask = (target: number, payload: Uint8Array): Answer => answer(target, payload, 'v2');
const accepted = (a: Answer): Uint8Array => {
  assert.equal(a.verdict, Verdict.Accept, new TextDecoder().decode(a.output));
  return a.output;
};
const rejected = (a: Answer, why = ''): void => {
  assert.equal(a.verdict, Verdict.Reject, why);
  assert.equal(a.output.length, 0);
};

const V2 = [Target.keyschedule, Target.cookie, Target.token_v2, Target.connect_request_v2, Target.cookie_reply, Target.challenge, Target.challenge_response, Target.refuse, Target.refuse_plaintext, Target.blob, Target.addr_set, Target.client_token_v2, Target.short_header, Target.counter_reconstruct, Target.reliable_packet_v2, Target.disconnect, Target.lockstep_state_v2, Target.lockstep_inputs_v2, Target.lockstep_confirm_v2, Target.replication_welcome_v2, Target.replication_input_v2, Target.replication_snapshot_v2, Target.replication_apply_v2, Target.receiver_trace_v2, Target.handshake_trace_v2, Target.key_phase_trace_v2, Target.migration_trace_v2];

describe('v2 oracle targets (C9v2), hand-built from PROTOCOL v2 bytes', () => {
  test('the bytes follow C8v2 table order from 0x0F, and only the v2 harness serves them', () => {
    assert.deepEqual(V2, [0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a]);
    for (const t of V2) {
      rejected(answer(t, b(0x00), 'v1'), `the v1 harness does not know 0x${t.toString(16)}`);
      assert.notEqual(ask(t, b(0x00)).verdict, Verdict.OracleError);
    }
  });

  test('0x17 refuse_plaintext (H.3)', () => {
    assert.deepEqual(accepted(ask(Target.refuse_plaintext, b(0x04))), b(u32(4), 1, 0));
    assert.deepEqual(accepted(ask(Target.refuse_plaintext, b(0x03, 0xac, 0x02))), b(u32(3), 1, 1, u32(300)), 'rejoin_backoff carries retryAfterMs');
    assert.deepEqual(accepted(ask(Target.refuse_plaintext, b(0x06, 0xff, 0xff))), b(u32(6), 0, 0), 'an unknown reason ignores its tail');
    rejected(ask(Target.refuse_plaintext, b()), 'empty');
    rejected(ask(Target.refuse_plaintext, b(0x03)), 'rejoin_backoff without retryAfterMs');
    rejected(ask(Target.refuse_plaintext, b(0x00, 0x00)), 'bytes after a known reason');
    rejected(ask(Target.refuse_plaintext, b(0x80, 0x00)), 'a non-canonical reason');
  });

  test('0x1A addr_set (H.2)', () => {
    const v4 = b(4, 192, 0, 2, 1, u16(7777));
    const v6addr = b(0x20, 0x01, 0x0d, 0xb8, fill(11, 0), 1);
    const v6 = b(6, v6addr, u16(7777));
    assert.deepEqual(accepted(ask(Target.addr_set, b(1, v4))), b(u32(1), 4, 192, 0, 2, 1, u16(7777)));
    assert.deepEqual(accepted(ask(Target.addr_set, b(2, v4, v6))), b(u32(2), 4, 192, 0, 2, 1, u16(7777), 6, v6addr, u16(7777)));
    rejected(ask(Target.addr_set, b(0)), 'a count of 0');
    rejected(ask(Target.addr_set, b(3, v4, v6, v6)), 'a count of 3');
    rejected(ask(Target.addr_set, b(2, v6, v4)), 'descending families');
    rejected(ask(Target.addr_set, b(2, v4, 6, v6addr, u16(7778))), 'unequal ports');
    rejected(ask(Target.addr_set, b(1, 4, 192, 0, 2, 1, u16(0))), 'port 0');
    rejected(ask(Target.addr_set, b(1, 4, 0, 0, 0, 0, u16(1))), 'an unspecified address');
    rejected(ask(Target.addr_set, b(1, 6, fill(10, 0), 0xff, 0xff, 192, 0, 2, 1, u16(1))), 'an IPv4-mapped family 6');
    rejected(ask(Target.addr_set, b(1, 6, 0xfe, 0x80, fill(13, 0), 1, u16(1))), 'a link-local family 6');
    rejected(ask(Target.addr_set, b(1, 7, 0xfe, 0x80, fill(13, 0), 1, u32(1), u16(1))), 'family 7 is never in a set');
    rejected(ask(Target.addr_set, b(1, v4, 0)), 'trailing bytes');
    rejected(ask(Target.addr_set, b(1, 4, 192, 0, 2)), 'truncated');
  });

  test('0x1B client_token_v2 (P.12): protocolId first, then the count, suites, overlap, keys, trailing', () => {
    const v4 = (last: number): Uint8Array => b(1, 4, 192, 0, 2, last, u16(7777));
    const entry = (set: Uint8Array, suite: number, key: number): Uint8Array => b(set, suite, u32(9), fill(12, 0x0c), fill(512, 0x5e), fill(32, key));
    const token = (pid: number, n: number, ...entries: Uint8Array[]): Uint8Array => b(u32(pid), u32(1_700_000_000), n, entries);
    const PID2 = 0x4d500002;
    const one = token(PID2, 1, entry(v4(1), 2, 0x11));
    const fields = (set: Uint8Array, suite: number, key: number): Uint8Array => b(u32(1), set.subarray(1, 6), set.subarray(6, 8), suite, u32(9), fill(12, 0x0c), fill(512, 0x5e), fill(32, key));
    assert.deepEqual(accepted(ask(Target.client_token_v2, one)), b(u32(PID2), u32(1_700_000_000), u32(1), fields(v4(1), 2, 0x11)));
    const two = token(PID2, 2, entry(v4(1), 2, 0x11), entry(v4(2), 1, 0x22));
    assert.deepEqual(accepted(ask(Target.client_token_v2, two)), b(u32(PID2), u32(1_700_000_000), u32(2), fields(v4(1), 2, 0x11), fields(v4(2), 1, 0x22)), 'in the backend order');
    rejected(ask(Target.client_token_v2, token(0x4d500001, 1, entry(v4(1), 2, 0x11))), 'a v1 protocolId');
    rejected(ask(Target.client_token_v2, token(PID2, 0)), 'no entries');
    rejected(ask(Target.client_token_v2, token(PID2, 5, ...[1, 2, 3, 4, 5].map((i) => entry(v4(i), 2, i)))), 'five entries');
    rejected(ask(Target.client_token_v2, token(PID2, 1, entry(v4(1), 3, 0x11))), 'suite 3');
    rejected(ask(Target.client_token_v2, token(PID2, 2, entry(v4(1), 2, 0x11), entry(v4(1), 2, 0x22))), 'overlapping address sets');
    rejected(ask(Target.client_token_v2, token(PID2, 2, entry(v4(1), 2, 0x11), entry(v4(2), 2, 0x11))), 'a duplicate K_tok');
    rejected(ask(Target.client_token_v2, b(one, 0)), 'trailing');
    rejected(ask(Target.client_token_v2, one.subarray(0, one.length - 1)), 'truncated');
    rejected(ask(Target.client_token_v2, token(PID2, 1, entry(b(1, 4, 0, 0, 0, 0, u16(1)), 2, 0x11))), 'a malformed address set');
  });

  test('0x1C short_header (P.3, P.2 floor by profile)', () => {
    const cid = b(1, 2, 3, 4, 5, 6, 7, 8);
    const sealed = b(0x41, cid, u16(0xbeef), fill(16, 0xee));
    assert.deepEqual(accepted(ask(Target.short_header, b(0, sealed))), b(0x41, cid, u16(0xbeef)));
    assert.deepEqual(accepted(ask(Target.short_header, b(1, 0x42, cid, u16(1)))), b(0x42, cid, u16(1)), 'transport-secured: no tag');
    assert.deepEqual(accepted(ask(Target.short_header, b(1, 0x07, cid, u16(1)))), b(0x07, cid, u16(1)), 'byte 0 raw: the state gate judges it');
    rejected(ask(Target.short_header, b(0, 0x40, cid, u16(1))), 'sealed below the 27-byte floor');
    rejected(ask(Target.short_header, b(1, 0x40, cid, 1)), 'transport-secured below 11 bytes');
    rejected(ask(Target.short_header, b(1, 0x40, cid, u16(1), fill(1190, 0))), 'over MAX_DATAGRAM');
    rejected(ask(Target.short_header, b(2, sealed)), 'profile 2');
    rejected(ask(Target.short_header, b()), 'no profile');
  });

  test('0x1D counter_reconstruct (P.10)', () => {
    const rc = (h: bigint | number, low: number): bigint => new DataView(accepted(ask(Target.counter_reconstruct, b(u64(h), u16(low)))).buffer).getBigUint64(0, true);
    assert.equal(rc(0, 1), 1n);
    assert.equal(rc(0, 0xffff), 0xffffn, 'near 0 the lower alias does not exist');
    assert.equal(rc(0x1fffe, 0), 0x20000n, 'the window wraps forward');
    assert.equal(rc(0x20005, 0xfffe), 0x1fffen, 'and back');
    assert.equal(rc(2n ** 53n - 2n, 0xffff), 2n ** 53n - 1n);
    rejected(ask(Target.counter_reconstruct, b(u64(2n ** 53n - 2n), u16(0))), 'a result at 2^53 is IGNORE (counter)');
    rejected(ask(Target.counter_reconstruct, b(u64(2n ** 53n), u16(0))), 'H at 2^53 does not parse');
    rejected(ask(Target.counter_reconstruct, b(u64(1), u16(0), 0)), 'a trailing byte');
    rejected(ask(Target.counter_reconstruct, b(u64(1), 0)), 'truncated');
  });

  test('0x1F disconnect (P.11), by receiver', () => {
    const SERVER = 0;
    const CLIENT = 1;
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x00))), b(0, u32(0), 0), 'closed');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x02, 0x0c))), b(0, u32(2), 1, u32(12)), 'protocol_violation noncanonical');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x06, 0x04))), b(0, u32(6), 1, u32(4)), 'exhausted tick_window');
    assert.deepEqual(accepted(ask(Target.disconnect, b(CLIENT, 0x08, 0xac, 0x02))), b(0, u32(8), 1, u32(300)), 'too_slow to a client');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x0e, 0x05))), b(0, u32(14), 1, u32(5)), 'application');
    assert.deepEqual(accepted(ask(Target.disconnect, b(CLIENT, 0x13))), b(0, u32(19), 0), 'client_cost to a client');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x02, 0x0d))), b(1, u32(2)), 'an unknown cause: a generic violation');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x06, 0x05))), b(1, u32(6)), 'an unknown which: a generic exhausted');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x14, 0xff))), b(2, u32(20)), 'an unknown reason ignores its tail');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER))), b(3, 0), 'an empty plaintext');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x80))), b(3, 0), 'an unreadable reason');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x03))), b(3, 1, u32(3)), 'superseded is the server\'s');
    assert.deepEqual(accepted(ask(Target.disconnect, b(CLIENT, 0x0b))), b(3, 1, u32(11)), 'incompatible is the client\'s');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x00, 0x00))), b(3, 1, u32(0)), 'bytes after a known reason');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x02))), b(3, 1, u32(2)), 'a missing field');
    assert.deepEqual(accepted(ask(Target.disconnect, b(SERVER, 0x02, 0x80, 0x00))), b(3, 1, u32(2)), 'a non-canonical field');
    rejected(ask(Target.disconnect, b(2, 0x00)), 'receiver 2');
    rejected(ask(Target.disconnect, b()), 'no receiver');
  });

  test('20,000 seeded v2 requests get only accept or reject, with empty rejects', () => {
    let s = 0x5eed2n;
    const next = (): bigint => {
      s = (s + 0x9e3779b97f4a7c15n) & 0xffffffffffffffffn;
      let z = s;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffffffffffffffffn;
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffffffffffffffffn;
      return z ^ (z >> 31n);
    };
    const int = (n: number): number => Number(next() % BigInt(n));
    const seen = new Map<number, Set<number>>();
    for (let i = 0; i < 20_000; i++) {
      const t = V2[int(V2.length)]!;
      const payload = new Uint8Array(int(40)).map(() => (int(4) === 0 ? int(3) : int(256)));
      const a = ask(t, payload);
      assert.ok(a.verdict === Verdict.Accept || a.verdict === Verdict.Reject, new TextDecoder().decode(a.output));
      if (a.verdict === Verdict.Reject) assert.equal(a.output.length, 0);
      seen.set(t, (seen.get(t) ?? new Set()).add(a.verdict));
    }
    // Random bytes reach both classes here; the exact-size and structured targets reach theirs through the hand-built cases,
    // the vectors and the Rust corpus, whose replay requires both classes per target.
    for (const t of [Target.refuse_plaintext, Target.short_header]) assert.deepEqual([...seen.get(t)!].sort(), [Verdict.Accept, Verdict.Reject], `target ${t}`);
  });
});

describe('0x28 handshake_trace_v2 (erratum wording P)', () => {
  test('a full handshake: the oracle answers what the engine ran, and the server connects', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }] });
    s.connect(0);
    s.handshake(0, CLIENT_AT);
    assert.deepEqual(accepted(ask(Target.handshake_trace_v2, payloadOf(s))), encodeHandshakeResults(s.results));
    assert.equal(s.last().connections.length, 1);
    assert.deepEqual(s.results.map((r) => r.code), [0, 0, 4, 4, 4]);
  });

  test('the header and the events are judged: a cookie tag 0, an index past the queue, a flip of 0', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }] });
    s.connect(0);
    const ok = payloadOf(s);
    assert.ok(accepted(ask(Target.handshake_trace_v2, ok)).length > 0);
    const tag = 8 + 8 + 4 + 8 + 1 + 4 + 36;
    assert.equal(ok[tag], 1, 'the cookie pin’s tag');
    const zero = ok.slice();
    zero[tag] = 0;
    rejected(ask(Target.handshake_trace_v2, zero), 'a cookie tag of 0');
    const past = new Uint8Array([...ok, 3, 9, 0, 255, 1, 0]);
    rejected(ask(Target.handshake_trace_v2, past), 'datagram 9 of 0');
    const flip0 = new Uint8Array([...ok, 1, 0, 3, 0, 0, 255, 1, 1, 0, 0, 0]);
    rejected(ask(Target.handshake_trace_v2, flip0), 'a flip of 0');
    rejected(ask(Target.handshake_trace_v2, new Uint8Array([...ok, 9])), 'an event tag past 8');
  });

  // C-contract-3 (review of b5e91d7): both servers count a refused draw once (C7v2), so the trace compares
  // that counter on the code-7 event too; the old exemption hid it on exactly the events that exercise it.
  test('a refused Challenge draw is code 7 and counts the server’s entropy_refused', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }], serverEntropy: new Uint8Array(69).fill(1) });
    s.connect(0);
    const [req] = s.clientPoll(0);
    s.toServer(req!, CLIENT_AT, 'entropy_refused');
    assert.equal(s.last().code, 7);
    assert.deepEqual(s.last().drops, [{ endpoint: HS_SERVER, reason: 54, count: 1 }]);
  });

  // The campaign's crash on 0x2A at 3a0f243 (committed as fuzz/corpus/migration_trace_v2/regress-restart-drop-baseline):
  // a restart after a counted server drop reported that counter as moved by -1, which no u32 holds, so
  // the oracle answered oracle_error where Rust, whose restart counts from zero, answered.
  test('a restart after a counted server drop reports no drop: the new server counts from zero', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }] });
    s.connect(0);
    s.inject(HS_SERVER, CLIENT_AT, new Uint8Array(3), 'ignore');
    assert.ok(s.last().drops.some((d) => d.endpoint === HS_SERVER && d.count === 1), 'the drop is counted');
    s.restart(cookiePin(1, 0x44), blobPin(0, 0x55));
    assert.deepEqual(s.last().drops, [], 'a restart moves no counter');
    for (const target of [Target.handshake_trace_v2, Target.migration_trace_v2]) {
      assert.deepEqual(accepted(ask(target, payloadOf(s))), encodeHandshakeResults(s.results));
    }
  });
});

describe('0x29 key_phase_trace_v2 (erratum wording Q)', () => {
  const header = (events: KpTrace['events'], o: Partial<KpTrace> = {}): KpTrace => ({ startMs: 9_000_000, cid: new Uint8Array(8).fill(0x30), sendSecret: new Uint8Array(32).fill(0x51), receiveSecret: new Uint8Array(32).fill(0x52), committed: 0, sendFrom: 1, graceMs: 3000, updatePackets: 2 ** 30, updateMs: 3_600_000, failures: 0, events, ...o });
  const ping = Uint8Array.of(0, 0, 0, 0, 0, 0, 4);

  test('an update, then a violation: the oracle answers what the engine ran, and stops at the close', () => {
    const t = header([
      { op: 'rx', phase: 1, counter: 10, kind: 'data', plaintext: ping, flip: null },
      { op: 'rx', phase: 2, counter: 11, kind: 'data', plaintext: ping, flip: null },
      { op: 'rx', phase: 2, counter: 12, kind: 'data', plaintext: ping, flip: null },
    ]);
    const results = runKeyPhaseTrace(t);
    assert.deepEqual(results.map((r) => r.code), [4, 6]);
    assert.deepEqual(accepted(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(t))), encodeKeyPhaseResults(results));
  });

  test('the header and events are judged', () => {
    const ok = encodeKeyPhaseTrace(header([]));
    assert.equal(accepted(ask(Target.key_phase_trace_v2, ok)).length, 0, 'no events, no results');
    rejected(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(header([], { updatePackets: 0 }))), 'a threshold of 0');
    rejected(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(header([], { failures: 2 ** 36 }))), 'a preset at 2^36');
    rejected(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(header([{ op: 'tx', kind: 'disconnect', ackOf: 1, plaintext: ping }]))), 'an ackOf on a Disconnect');
    rejected(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(header([{ op: 'rx', phase: 64, counter: 1, kind: 'data', plaintext: ping, flip: null }]))), 'phase 64');
    rejected(ask(Target.key_phase_trace_v2, encodeKeyPhaseTrace(header([{ op: 'rx', phase: 0, counter: 1, kind: 'data', plaintext: ping, flip: { offset: 99, xor: 1 } }]))), 'a flip past the datagram');
  });
});

describe('0x2A migration_trace_v2 (erratum wording R)', () => {
  test('a data event moves the path; 0x28 refuses the data event', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }] });
    s.connect(0);
    const [req] = s.clientPoll(0);
    const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
    const [resp] = s.toClient(ch!, 0, 'accept');
    s.toServer(resp!, CLIENT_AT, 'accept');
    s.data(0, ch!, 2, 1, Uint8Array.of(0, 0, 0, 0, 0, 0, 4), 'accept');
    assert.equal(s.last().connections[0]!.validated, false, 'the path moved, unvalidated');
    assert.deepEqual(accepted(ask(Target.migration_trace_v2, payloadOf(s))), encodeHandshakeResults(s.results));
    rejected(ask(Target.handshake_trace_v2, payloadOf(s)), '0x28 has no tag 9');
  });

  test('a data event naming no Challenge is a reject', () => {
    const s = new Scenario({ clients: [{ nonce: 5, player: 0xb2 }] });
    s.connect(0);
    s.clientPoll(0);
    const p = payloadOf(s);
    rejected(ask(Target.migration_trace_v2, new Uint8Array([...p, 9, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), 'datagram 0 is the request');
  });
});
