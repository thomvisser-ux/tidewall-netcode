import { HS_DROP_REASONS } from '../../oracle/handshake-v2.ts';
import { runKeyPhaseTrace, type KpResult, type KpTrace } from '../../oracle/key-phase-v2.ts';
import { GeneratorError, RecordSet, bytes, fill, hex, omitted, u64, type JsonObject } from '../record.ts';

/**
 * C8v2's `key_phase_trace_v2` (S; PROTOCOL v2 H.8, P.7 steps 3–6; handshake.md §7's key-update
 * items and T19, each with its control), in C9v2 `0x29`'s layout (erratum wording Q): one end of an
 * established sealed connection, the peer's packets sealed by the trace under the phase it names.
 *
 * - a: an update across the window boundary: past counter 256, the first new-phase packet at the
 *   counter after the last old-phase one, and every later one, is accepted.
 * - b: a's control: the counter restarted at 0 under the new key is ignored by the window.
 * - c: the integrity limit across keys: 2^36 − 1 failures under phase n, an update, one failure
 *   under n + 1 closes; control: one failure under the limit does not.
 * - d: key_update_violation in a phase m ≥ 1 with no acknowledgement sent; the m = 0 exemption;
 *   control: after the acknowledgement, the next phase.
 * - e: a differing-bit packet below first_m opens as the previous phase, never as n + 2.
 * - f: the previous phase inside its grace is accepted, after it `old_phase`.
 * - g: an old-phase packet reordered behind new-phase ones, inside the window and the grace.
 * - h: phase 0 has no previous phase: a differing bit below first_0 is `phase`.
 * - i: first_m lowers on a same-phase commit; a differing bit between first_m and H is `phase`.
 * - j: the sender: the first update needs no acknowledgement, a later one waits for the peer's.
 * - k: the time threshold moves the sender too.
 * - l: replays and forgeries: `replayed`, `forged` (and its count), a header bit flipped.
 * - m: a Disconnect opens as Data does.
 */

const PING = bytes(0, 0, 0, 0, 0, 0, 4);
const START_MS = 9_000_000;

type Ev = KpTrace['events'][number];
const rx = (phase: number, counter: number, flip: { offset: number; xor: number } | null = null, kind: 'data' | 'disconnect' = 'data', plaintext = PING): Ev => ({ op: 'rx', phase, counter, kind, plaintext, flip });
const tx = (ackOf: number | null = null, kind: 'data' | 'disconnect' = 'data'): Ev => ({ op: 'tx', kind, ackOf, plaintext: kind === 'data' ? PING : bytes(0) });
const ack = (counter: number): Ev => ({ op: 'ack', counter });
const advance = (ms: number): Ev => ({ op: 'advance', ms });

interface Header {
  committed?: number;
  sendFrom?: number;
  graceMs?: number;
  updatePackets?: number;
  updateMs?: number;
  failures?: number;
}

function trace(h: Header, events: Ev[]): KpTrace {
  return {
    startMs: START_MS,
    cid: fill(8, (i) => 0x30 + i),
    sendSecret: fill(32, () => 0x51),
    receiveSecret: fill(32, () => 0x52),
    committed: h.committed ?? 0,
    sendFrom: h.sendFrom ?? 1,
    graceMs: h.graceMs ?? 3000,
    updatePackets: h.updatePackets ?? 2 ** 30,
    updateMs: h.updateMs ?? 3_600_000,
    failures: h.failures ?? 0,
    events,
  };
}

const CODES: Record<number, string> = { 0: 'ok', 2: 'ignore', 4: 'accept', 6: 'key_update_violation', 7: 'integrity_limit' };

function eventJson(e: Ev): JsonObject {
  switch (e.op) {
    case 'tx':
      return { op: e.op, kind: e.kind, ...(e.ackOf === null ? {} : { ackOf: u64(e.ackOf) }), plaintext: hex(e.plaintext) };
    case 'rx':
      return { op: e.op, phase: e.phase, counter: u64(e.counter), kind: e.kind, plaintext: hex(e.plaintext), ...(e.flip === null ? {} : { flip: { offset: e.flip.offset, xor: e.flip.xor } }) };
    case 'ack':
      return { op: e.op, counter: u64(e.counter) };
    case 'advance':
      return { op: e.op, ms: e.ms };
  }
}

function resultJson(r: KpResult): JsonObject {
  return {
    code: CODES[r.code]!,
    ...(r.datagram === null ? {} : { bit: r.bit!, datagram: hex(r.datagram) }),
    ...(r.reason === null ? {} : { reason: HS_DROP_REASONS[r.reason]! }),
    ...(r.code === 4 ? { counter: u64(r.counter!), newest: r.newest!, plaintext: hex(r.plaintext!) } : {}),
    ...(r.state === null ? {} : { state: { sendPhase: u64(r.state.sendPhase), receivePhase: u64(r.state.receivePhase), firstM: u64(r.state.firstM), highest: u64(r.state.highest), failures: u64(r.state.failures) } }),
  };
}

export function keyPhaseTraceV2Records(): RecordSet {
  const set = new RecordSet();
  /** `codes` is the sequence PROTOCOL v2 gives the trace (a reason after a colon); the reference must agree. */
  const add = (name: string, note: string, h: Header, events: Ev[], codes: string[]): void => {
    if (omitted(name)) return;
    const t = trace(h, events);
    const results = runKeyPhaseTrace(t);
    const got = results.map((r) => (r.reason === null ? CODES[r.code]! : `ignore:${HS_DROP_REASONS[r.reason]!}`));
    if (got.join(',') !== codes.join(',')) throw new GeneratorError('unexpected_verdict', `${name}: built to ${codes.join(',')}, the reference gave ${got.join(',')}`);
    set.add({
      case: name,
      in: { startMs: u64(t.startMs), cid: hex(t.cid), sendSecret: hex(t.sendSecret), receiveSecret: hex(t.receiveSecret), committed: u64(t.committed), sendFrom: u64(t.sendFrom), graceMs: t.graceMs, updatePackets: u64(t.updatePackets), updateMs: u64(t.updateMs), failures: u64(t.failures), events: t.events.map(eventJson) },
      out: { results: results.map(resultJson) },
      note,
    });
  };
  const A = 'accept';
  const OK = 'ok';
  // a, b
  add('kp-a-1', 'past counter 256: the first phase-1 packet at the counter after the last phase-0 one, and later ones, accepted', { committed: 300 }, [rx(0, 301), rx(0, 302), rx(1, 303), rx(1, 304), rx(1, 600)], [A, A, A, A, A]);
  add('kp-a-2', 'the same from the window’s edge: phase 1 at H + 256', { committed: 300 }, [rx(0, 301), rx(1, 557)], [A, A]);
  add('kp-b-1', 'a’s control: the counter restarted under the new key is ignored by the window (replayed)', { committed: 300 }, [rx(0, 301), rx(1, 302), rx(1, 5)], [A, A, 'ignore:replayed']);
  // c
  add('kp-c-1', 'the integrity limit counts across keys: 2^36 − 1 failures under phase 0, an update, one failure under phase 1 closes', { failures: 2 ** 36 - 1 }, [rx(0, 1), rx(1, 2), rx(1, 3, { offset: 20, xor: 1 })], [A, A, 'integrity_limit']);
  add('kp-c-2', 'c’s control: one failure under the limit (2^36 − 2 before it) does not close', { failures: 2 ** 36 - 2 }, [rx(0, 1), rx(1, 2), rx(1, 3, { offset: 20, xor: 1 }), rx(1, 3)], [A, A, 'ignore:forged', A]);
  // d
  add('kp-d-1', 'm = 0’s exemption: the first update is accepted with no acknowledgement sent', {}, [rx(1, 10)], [A]);
  add('kp-d-2', 'in phase 1 with no acknowledgement of a phase-1 packet sent, phase 2 is key_update_violation', {}, [rx(1, 10), rx(2, 11)], [A, 'key_update_violation']);
  add('kp-d-3', 'd’s control: after this end acknowledges a phase-1 packet, phase 2 is the next phase', {}, [rx(1, 10), tx(10), rx(2, 11)], [A, OK, A]);
  add('kp-d-4', 'an acknowledgement of a phase-0 packet only does not count for phase 1', {}, [rx(0, 5), rx(1, 10), tx(5), rx(2, 11)], [A, A, OK, 'key_update_violation']);
  // e
  add('kp-e-1', 'in phase 2, a differing bit below first_m opens as phase 1 (the previous), inside the grace', {}, [rx(1, 10), rx(1, 12), tx(12), rx(2, 20), rx(1, 15)], [A, A, OK, A, A]);
  add('kp-e-2', 'sealed under phase 3, the same counter fails as the previous phase’s: forged, never phase 3', {}, [rx(1, 10), tx(10), rx(2, 20), rx(3, 15)], [A, OK, A, 'ignore:forged']);
  // f
  add('kp-f-1', 'the previous phase inside its grace (2999 ms): accepted', {}, [rx(0, 20), rx(1, 40), advance(2999), rx(0, 30)], [A, A, OK, A]);
  add('kp-f-2', 'the previous phase at its grace’s end (3000 ms): old_phase', {}, [rx(0, 20), rx(1, 40), advance(3000), rx(0, 30)], [A, A, OK, 'ignore:old_phase']);
  add('kp-f-3', 'a grace of 0: the previous phase is gone at once', { graceMs: 0 }, [rx(0, 20), rx(1, 40), rx(0, 30)], [A, A, 'ignore:old_phase']);
  // g
  add('kp-g-1', 'an old-phase packet reordered behind new-phase ones, inside the window and the grace', {}, [rx(0, 20), rx(1, 40), rx(1, 41), rx(0, 30), rx(0, 21)], [A, A, A, A, A]);
  add('kp-g-2', 'a reordered old-phase packet already committed: replayed', {}, [rx(0, 20), rx(1, 40), rx(0, 20)], [A, A, 'ignore:replayed']);
  // h
  add('kp-h-1', 'phase 0 has no previous phase: a differing bit below first_0 is phase', { committed: 50 }, [rx(0, 60), rx(1, 40)], [A, 'ignore:phase']);
  // i
  add('kp-i-1', 'first_m lowers on a same-phase commit: phase 1 at 50, then at 45', {}, [rx(0, 40), rx(1, 50), rx(1, 45)], [A, A, A]);
  add('kp-i-2', 'a differing bit between first_m and H is phase, no AEAD, no failure counted', {}, [rx(0, 40), rx(1, 50), rx(1, 45), rx(0, 47)], [A, A, A, 'ignore:phase']);
  // j
  add('kp-j-1', 'the sender: at a threshold of 2 packets the third goes under phase 1, with no acknowledgement needed', { updatePackets: 2 }, [tx(), tx(), tx(), tx()], [OK, OK, OK, OK]);
  add('kp-j-2', 'in phase 1 the sender waits for the peer’s acknowledgement of a phase-1 packet before phase 2', { updatePackets: 2 }, [tx(), tx(), tx(), tx(), tx(), ack(2), tx(), ack(3), tx()], [OK, OK, OK, OK, OK, OK, OK, OK, OK]);
  add('kp-j-3', 'an acknowledgement below the phase’s first counter does not release the sender', { updatePackets: 1 }, [tx(), tx(), ack(1), tx(), ack(2), tx()], [OK, OK, OK, OK, OK, OK]);
  // k
  add('kp-k-1', 'the time threshold: after updateMs the next packet goes under phase 1', { updateMs: 1000 }, [tx(), advance(999), tx(), advance(1), tx()], [OK, OK, OK, OK, OK]);
  // l
  add('kp-l-1', 'a replay of a committed counter: replayed', {}, [rx(0, 5), rx(0, 5)], [A, 'ignore:replayed']);
  add('kp-l-2', 'a flipped ciphertext: forged, the failure counted; the original then opens', {}, [rx(0, 5, { offset: 15, xor: 0x80 }), rx(0, 5)], ['ignore:forged', A]);
  add('kp-l-3', 'a flipped kind bit (Data read as Disconnect): the header is in the AAD, forged', {}, [rx(0, 5, { offset: 0, xor: 0x02 })], ['ignore:forged']);
  add('kp-l-4', 'a flipped key-phase bit at a new counter in phase 0: tried as phase 1, forged', {}, [rx(0, 5, { offset: 0, xor: 1 })], ['ignore:forged']);
  add('kp-l-5', 'more than 2^15 above H (50000 + 40000): the low 16 bits reconstruct far below it, past the window: replayed, never opened', { committed: 50000 }, [rx(0, 90000)], ['ignore:replayed']);
  add('kp-l-6', 'l-5’s control: 2^15 − 1 above H reconstructs to itself', { committed: 50000 }, [rx(0, 50000 + 32767)], [A]);
  // m
  add('kp-m-1', 'a Disconnect opens as Data does, and a Disconnect is sealed with no acknowledgement', {}, [rx(0, 5, null, 'disconnect', bytes(0)), tx(null, 'disconnect')], [A, OK]);
  return set;
}
