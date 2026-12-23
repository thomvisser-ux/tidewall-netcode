import { ProtocolError } from '../../core/bytes.ts';
import { SealedState } from '../../net/conn-v2.ts';
import type { ReliableEndpointV2 } from '../../net/reliable-v2.ts';
import { WireErrorV2, readShortHeader, sealShort, type ShortKind } from '../../net/wire-v2.ts';
import { nextSecret, packetKey } from '../../security/keys-v2.ts';
import { OutputWriter, PayloadReader } from './codec.ts';
import { HS_DROP_REASONS } from './handshake-v2.ts';

/**
 * C9v2 `0x29` key_phase_trace_v2 (docs/m2/CONTRACTS.md C8v2, C9v2; PROTOCOL v2 H.8, P.7 steps
 * 3–6; M2-WP21 part 2's layout, erratum wording Q): one end of an established sealed connection,
 * its SealedState driven directly as `0x27` drives the C6v2 core. The peer's packets are sealed by
 * the trace under the phase it names, from the receive secret's chain. The TS engine; the Rust
 * harness is crates/netcore-difftest/src/harness_key_phase_v2.rs.
 *
 * Payload, C9's encoding. The header: startMs u64 (below 2^43), cid (8), sendSecret (32: this
 * end's secret_0), receiveSecret (32: the peer's), committed u64 (the handshake counter the window
 * commits, first_0; below 2^53), sendFrom u64 (this end's next counter, below 2^53), graceMs u32,
 * updatePackets u64 and updateMs u64 (the key-update threshold, the test hook; each at least 1,
 * below 2^53 and 2^43), failures u64 (the integrity count's preset, below 2^36). Then events
 * until the payload ends, each a tag u8: `0` tx, kind u8 (0 Data, 1 Disconnect), ackOf opt u64
 * (Data only: the counter its acknowledgement names), plaintext `bytes`; `1` rx, phase u32 (below
 * 64), counter u64 (below 2^53), kind u8, plaintext `bytes`, flip opt (offset u16, xor u8, not 0);
 * `2` ack, counter u64 (the peer acknowledged one of this end's packets); `3` advance, ms u32.
 *
 * Output: one result per event, a code u8 then its fields: `0` tx (phase bit u8, the datagram
 * `bytes`), ack and advance (nothing); `2` IGNORE (reason u8, by `0x28`'s drop codes); `4` ACCEPT
 * (counter u64, newest bool, plaintext `bytes`); `6` key_update_violation and `7`
 * integrity_limit, the connection's close, after which nothing. Every result but a close then
 * carries the state: sendPhase u64, receivePhase u64, firstM u64, highest u64, failures u64.
 */

const START_LIMIT = 2 ** 43;
const INTEGRITY_LIMIT = 2 ** 36;
const MAX_PHASE = 64;
const MAX_PLAINTEXT = 1200 - 27;

type Event =
  | { op: 'tx'; kind: ShortKind; ackOf: number | null; plaintext: Uint8Array }
  | { op: 'rx'; phase: number; counter: number; kind: ShortKind; plaintext: Uint8Array; flip: { offset: number; xor: number } | null }
  | { op: 'ack'; counter: number }
  | { op: 'advance'; ms: number };

export interface KpTrace {
  startMs: number;
  cid: Uint8Array;
  sendSecret: Uint8Array;
  receiveSecret: Uint8Array;
  committed: number;
  sendFrom: number;
  graceMs: number;
  updatePackets: number;
  updateMs: number;
  failures: number;
  events: Event[];
}

const kindOf = (p: PayloadReader): ShortKind => (p.enumU8(2, 'kind') === 0 ? 'data' : 'disconnect');

/** A plaintext the sealed profile can carry: at most MAX_DATAGRAM - 27 bytes (H.3). */
function plaintextOf(p: PayloadReader): Uint8Array {
  const b = p.bytes();
  if (b.length > MAX_PLAINTEXT) throw new ProtocolError(`a plaintext of ${b.length} bytes`);
  return b.slice();
}

export function parseKeyPhaseTrace(payload: Uint8Array): KpTrace {
  const p = new PayloadReader(payload);
  const startMs = p.u64Below2p53('startMs');
  if (startMs >= START_LIMIT) throw new ProtocolError('startMs at or above 2^43');
  const cid = p.fixed(8).slice();
  const sendSecret = p.fixed(32).slice();
  const receiveSecret = p.fixed(32).slice();
  const committed = p.u64Below2p53('committed');
  const sendFrom = p.u64Below2p53('sendFrom');
  const graceMs = p.u32();
  const updatePackets = p.u64Below2p53('updatePackets');
  const updateMs = p.u64Below2p53('updateMs');
  const failures = p.u64Below2p53('failures');
  if (updatePackets < 1 || updateMs < 1 || updateMs >= START_LIMIT) throw new ProtocolError('a threshold outside its domain');
  if (failures >= INTEGRITY_LIMIT) throw new ProtocolError('a failure preset at or above 2^36');
  const events: Event[] = [];
  while (p.remaining > 0) {
    switch (p.enumU8(4, 'event')) {
      case 0: {
        const kind = kindOf(p);
        const ackOf = p.bool() ? p.u64Below2p53('ackOf') : null;
        if (ackOf !== null && kind !== 'data') throw new ProtocolError('an ackOf on a Disconnect');
        events.push({ op: 'tx', kind, ackOf, plaintext: plaintextOf(p) });
        break;
      }
      case 1: {
        const phase = p.u32();
        if (phase >= MAX_PHASE) throw new ProtocolError('a phase at or above 64');
        const counter = p.u64Below2p53('counter');
        const kind = kindOf(p);
        const plaintext = plaintextOf(p);
        let flip: { offset: number; xor: number } | null = null;
        if (p.bool()) {
          flip = { offset: p.u16(), xor: p.u8() };
          if (flip.xor === 0) throw new ProtocolError('a flip of 0');
        }
        events.push({ op: 'rx', phase, counter, kind, plaintext, flip });
        break;
      }
      case 2:
        events.push({ op: 'ack', counter: p.u64Below2p53('counter') });
        break;
      default:
        events.push({ op: 'advance', ms: p.u32() });
    }
  }
  return { startMs, cid, sendSecret, receiveSecret, committed, sendFrom, graceMs, updatePackets, updateMs, failures, events };
}

export function encodeKeyPhaseTrace(t: KpTrace): Uint8Array {
  const out = new OutputWriter().u64(t.startMs).fixed(t.cid).fixed(t.sendSecret).fixed(t.receiveSecret).u64(t.committed).u64(t.sendFrom).u32(t.graceMs).u64(t.updatePackets).u64(t.updateMs).u64(t.failures);
  for (const e of t.events) {
    switch (e.op) {
      case 'tx':
        out.u8(0).u8(e.kind === 'data' ? 0 : 1);
        if (e.ackOf === null) out.u8(0);
        else out.u8(1).u64(e.ackOf);
        out.bytes(e.plaintext);
        break;
      case 'rx':
        out.u8(1).u32(e.phase).u64(e.counter).u8(e.kind === 'data' ? 0 : 1).bytes(e.plaintext);
        if (e.flip === null) out.u8(0);
        else out.u8(1).u16(e.flip.offset).u8(e.flip.xor);
        break;
      case 'ack':
        out.u8(2).u64(e.counter);
        break;
      case 'advance':
        out.u8(3).u32(e.ms);
    }
  }
  return out.finish();
}

export interface KpResult {
  code: number;
  bit: number | null;
  datagram: Uint8Array | null;
  reason: number | null;
  counter: number | null;
  newest: boolean | null;
  plaintext: Uint8Array | null;
  state: { sendPhase: number; receivePhase: number; firstM: number; highest: number; failures: number } | null;
}

const DROP = (name: (typeof HS_DROP_REASONS)[number]): number => HS_DROP_REASONS.indexOf(name);

/** Runs a judged trace; a ProtocolError for an event the run cannot place (a flip past its datagram, time past its bound, a counter past 2^53). */
export function runKeyPhaseTrace(t: KpTrace): KpResult[] {
  let now = t.startMs;
  const state = new SealedState({ cid: t.cid, sendSecret: t.sendSecret, receiveSecret: t.receiveSecret, committed: t.committed, now, previousKeyGraceMs: t.graceMs, keyUpdateAfterPackets: t.updatePackets, keyUpdateAfterMs: t.updateMs, failedVerifications: t.failures });
  /** The peer's packet keys, by phase. */
  const peerKeys: Uint8Array[] = [packetKey(t.receiveSecret)];
  let peerSecret = t.receiveSecret;
  const peerKey = (phase: number): Uint8Array => {
    while (peerKeys.length <= phase) {
      peerSecret = nextSecret(peerSecret);
      peerKeys.push(packetKey(peerSecret));
    }
    return peerKeys[phase]!;
  };
  let sendCounter = t.sendFrom;
  const results: KpResult[] = [];
  const blank = (code: number): KpResult => ({ code, bit: null, datagram: null, reason: null, counter: null, newest: null, plaintext: null, state: null });
  const snapshot = (): KpResult['state'] => ({ sendPhase: state.sendPhase, receivePhase: state.receivePhase, firstM: state.firstCommittedInPhase, highest: state.window.highest()!, failures: state.failedVerifications });
  for (const e of t.events) {
    let r: KpResult;
    switch (e.op) {
      case 'tx': {
        if (sendCounter >= 2 ** 53) throw new ProtocolError('a send counter at 2^53');
        // The ack the reliability header carries names `ackOf` (S10): as far as H.8 cares, the core's remote counter.
        const endpoint = { core: { remoteCounter: e.ackOf ?? -1 } } as unknown as ReliableEndpointV2;
        const datagram = state.seal(e.kind, e.plaintext, sendCounter, now, endpoint);
        sendCounter++;
        r = { ...blank(0), bit: datagram[0]! & 1, datagram };
        break;
      }
      case 'rx': {
        const data = sealShort(e.kind, (e.phase & 1) as 0 | 1, t.cid, e.counter, peerKey(e.phase), e.plaintext);
        if (e.flip !== null) {
          if (e.flip.offset >= data.length) throw new ProtocolError(`a flip at ${e.flip.offset} of ${data.length}`);
          data[e.flip.offset] = data[e.flip.offset]! ^ e.flip.xor;
        }
        let header;
        try {
          header = readShortHeader(data, 0);
        } catch (err) {
          if (!(err instanceof WireErrorV2)) throw err;
          r = { ...blank(2), reason: DROP('malformed') };
          break;
        }
        const o = state.open(data, header, now);
        if (!o.ok) {
          r = o.drop === 'forged' && state.failedVerifications >= INTEGRITY_LIMIT ? blank(7) : { ...blank(2), reason: DROP(o.drop) };
          break;
        }
        r = o.violation ? blank(6) : { ...blank(4), counter: o.counter, newest: o.newest, plaintext: o.plain.slice() };
        break;
      }
      case 'ack':
        state.noteAcknowledged([e.counter]);
        r = blank(0);
        break;
      case 'advance':
        now += e.ms;
        if (now >= START_LIMIT) throw new ProtocolError('time past its bound');
        state.expirePrevious(now);
        r = blank(0);
    }
    if (r.code !== 6 && r.code !== 7) r.state = snapshot();
    results.push(r);
    if (r.code === 6 || r.code === 7) break;
  }
  return results;
}

export function encodeKeyPhaseResults(results: readonly KpResult[]): Uint8Array {
  const out = new OutputWriter();
  for (const r of results) {
    out.u8(r.code);
    if (r.datagram !== null) out.u8(r.bit!).bytes(r.datagram);
    if (r.reason !== null) out.u8(r.reason);
    if (r.code === 4) out.u64(r.counter!).bool(r.newest!).bytes(r.plaintext!);
    if (r.state !== null) out.u64(r.state.sendPhase).u64(r.state.receivePhase).u64(r.state.firstM).u64(r.state.highest).u64(r.state.failures);
  }
  return out.finish();
}

/** `0x29`: the payload judged, run and written. */
export function keyPhaseTraceV2(payload: Uint8Array): Uint8Array {
  return encodeKeyPhaseResults(runKeyPhaseTrace(parseKeyPhaseTrace(payload)));
}
