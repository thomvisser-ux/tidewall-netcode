import { G_C2S, G_S2C, ReliableCoreV2, WriteErrorV2, type EcnCodepoint } from '../../../net/reliable-v2.ts';
import { GeneratorError, RecordSet, bytes, concat, fill, hex, omitted, u64, type JsonObject } from '../record.ts';

/**
 * C8v2's `receiver_trace_v2` (S; PROTOCOL v2 P.5, P.7 steps 10–14; wire-v2.md R4's
 * reliability-plaintext bullet's stateful items), the C6v2 core driven directly as C8's
 * `receiver_trace` drives C6's, in C9v2 `0x27`'s layout (erratum wording B as amended by M2-WP21):
 * the profile sealed, the send side fixed (maxSend 1159, its queue 1160, history 256, from counter 0).
 *
 * `in`: `receiver` (`server` or `client`), `maxMessage`, `firstRemote` (u64), `events`, each
 * `{ tx: count }` or `{ counter (u64), newest, datagramBytes, ecn, plaintext }`. `out.results`: one per
 * event up to the first FATAL, `{ code, ...fields }` with code `tx`, `tx_fatal`, `stale`, `accept`
 * or `fatal`.
 */

type Event = { tx: number } | { counter: number; newest?: boolean; datagramBytes?: number; ecn?: EcnCodepoint; plaintext: Uint8Array };

const u16le = (v: number): Uint8Array => bytes(v & 0xff, (v >>> 8) & 0xff);
const u32le = (v: number): Uint8Array => bytes(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, v >>> 24);

function varU(v: number): Uint8Array {
  const out: number[] = [];
  let x = v;
  do {
    const b = x % 128;
    x = Math.floor(x / 128);
    out.push(x > 0 ? b | 0x80 : b);
  } while (x > 0);
  return Uint8Array.from(out);
}

const vb = (b: Uint8Array): Uint8Array => concat(varU(b.length), b);
/** A plaintext: the reliability header (ack, ackBits), then `messages`. */
const plain = (ack: number, ackBits: number, ...messages: Uint8Array[]): Uint8Array => concat(u16le(ack), u32le(ackBits), ...messages);
const PING = bytes(4);
const unrel = (b: Uint8Array): Uint8Array => concat(bytes(0), vb(b));
const frag = (id: number, b: Uint8Array, final: boolean): Uint8Array => concat(bytes(final ? 2 : 1), varU(id), vb(b));
const ext = (kind: number, body: Uint8Array): Uint8Array => concat(bytes(kind), vb(body));
const ecnExt = (a: number, b: number, c: number): Uint8Array => ext(0x40, concat(varU(a), varU(b), varU(c)));

function run(receiver: 'server' | 'client', maxMessage: number, firstRemote: number, events: readonly Event[]): JsonObject[] {
  const server = receiver === 'server';
  const core = new ReliableCoreV2(
    { maxSendMessage: 1159, maxReceiveMessage: maxMessage, sendHistory: 256, reliableQueueBytes: 1160, unreliableQueueBytes: 2 * 1165, sendWindow: server ? G_S2C : G_C2S, receiveWindow: server ? G_C2S : G_S2C, profile: 0 },
    { sent: 0, remote: firstRemote },
  );
  const results: JsonObject[] = [];
  for (const e of events) {
    if ('tx' in e) {
      let fatal = false;
      for (let i = 0; i < e.tx && !fatal; i++) {
        try {
          core.writePacket({ fragmentIds: [], tickets: [] });
        } catch (err) {
          if (err instanceof WriteErrorV2 && err.code === 'send_limit') fatal = true;
          else throw err;
        }
      }
      results.push({ code: fatal ? 'tx_fatal' : 'tx' });
      if (fatal) break;
      continue;
    }
    core.noteEcn(e.ecn ?? 0);
    const r = core.receive(e.plaintext, { counter: e.counter, newest: e.newest ?? true, datagramBytes: e.datagramBytes ?? Math.min(1200, e.plaintext.length + 27), receiver });
    if (r.disposition === 'ignore_after_auth') {
      results.push({ code: 'stale' });
      continue;
    }
    if (r.disposition === 'fatal') {
      results.push({ code: 'fatal', cause: r.cause });
      break;
    }
    const { ack, ackBits } = core.ackState();
    results.push({
      code: 'accept',
      deliveries: r.deliveries.map((d) => ({ reliable: d.reliable, bytes: hex(d.bytes) })),
      acknowledged: r.acknowledged.map((a) => u64(a)),
      ackEliciting: r.ackEliciting,
      carriesData: r.carriesData,
      ...(r.ackDelay === null ? {} : { ackDelay: r.ackDelay }),
      ...(r.ecnApplied === null ? {} : { ecnApplied: [...r.ecnApplied] }),
      ecnDecreased: r.ecnDecreased,
      extensionsSkipped: r.extensionsSkipped,
      pathFrames: [...r.pathChallenges.map((d) => ({ kind: 'challenge', data: hex(d) })), ...r.pathResponses.map((d) => ({ kind: 'response', data: hex(d) }))],
      ack,
      ackBits,
    });
  }
  return results;
}

function eventJson(e: Event): JsonObject {
  if ('tx' in e) return { tx: e.tx };
  return { counter: u64(e.counter), newest: e.newest ?? true, datagramBytes: e.datagramBytes ?? Math.min(1200, e.plaintext.length + 27), ecn: e.ecn ?? 0, plaintext: hex(e.plaintext) };
}

export function receiverTraceV2Records(): RecordSet {
  const s = new RecordSet();
  /** `codes` is the code sequence PROTOCOL v2 gives the trace; the reference must agree. */
  const add = (name: string, receiver: 'server' | 'client', events: Event[], codes: string[], why?: string, o: { maxMessage?: number; firstRemote?: number } = {}): void => {
    if (omitted(name)) return;
    const maxMessage = o.maxMessage ?? 4096;
    const firstRemote = o.firstRemote ?? 0;
    const results = run(receiver, maxMessage, firstRemote, events);
    const got = results.map((r) => (r['code'] === 'fatal' ? `fatal:${String(r['cause'])}` : String(r['code'])));
    if (got.join(',') !== codes.join(',')) throw new GeneratorError('unexpected_verdict', `${name}: built to ${codes.join(',')}, the reference gave ${got.join(',')}`);
    s.add({ case: name, in: { receiver, maxMessage, firstRemote: u64(firstRemote), events: events.map(eventJson) }, out: { results }, ...(why === undefined ? {} : { note: why }) });
  };
  const P = (c: number, ...m: Uint8Array[]): Event => ({ counter: c, plaintext: plain(0, 0, ...m) });

  add('rx2-a-1', 'server', [P(1, PING)], ['accept'], 'a ping: ack-eliciting, the ack state moves to counter 1');
  add('rx2-a-2', 'client', [P(1, PING), P(2, PING), P(5, PING)], ['accept', 'accept', 'accept'], 'the ack state across a gap');
  add('rx2-b-1', 'server', [P(1, unrel(bytes(1, 2, 3)))], ['accept'], 'an unreliable delivery');
  add('rx2-b-2', 'client', [P(1, frag(0, fill(5, (i) => i), false)), P(2, frag(1, bytes(9), true))], ['accept', 'accept'], 'a reliable message reassembled from two fragments');
  add('rx2-b-3', 'client', [P(2, frag(1, bytes(9), true)), P(1, frag(0, fill(5, (i) => i), false))], ['accept', 'accept'], 'out of order: held until the first arrives');
  add('rx2-c-1', 'server', [P(1, frag(15, bytes(1), true))], ['accept'], 'G_c2s = 16: id 15 is inside the server window');
  add('rx2-c-2', 'server', [P(1, frag(16, bytes(1), true))], ['fatal:fragment_window'], 'id 16 is past it');
  add('rx2-c-3', 'client', [P(1, frag(1023, bytes(1), true))], ['accept'], 'G_s2c = 1024: id 1023 inside the client window');
  add('rx2-c-4', 'client', [P(1, frag(1024, bytes(1), true))], ['fatal:fragment_window'], 'id 1024 past it');
  add('rx2-d-1', 'server', [P(1, PING), P(1, PING)], ['accept', 'stale'], 'the same counter again: stale (P.5)');
  add('rx2-d-2', 'server', [P(40, PING), P(7, PING)], ['accept', 'stale'], 'more than 32 below remoteSeq: stale, nothing parsed');
  add('rx2-d-3', 'server', [P(40, PING), P(8, PING)], ['accept', 'accept'], 'exactly 32 below: accepted');
  add('rx2-d-4', 'server', [P(1, PING)], ['stale'], 'the handshake packet’s own counter again', { firstRemote: 1 });
  add('rx2-e', 'server', [P(3, PING), P(2, PING), P(2, PING)], ['accept', 'accept', 'stale'], 'a duplicate inside the bits: stale');
  add('rx2-f-1', 'server', [{ tx: 3 }, { counter: 1, plaintext: plain(3, 0b11, PING) }], ['tx', 'accept'], 'the newest packet acknowledges 1-3');
  add('rx2-f-2', 'server', [{ tx: 3 }, P(2, PING), { counter: 1, newest: false, plaintext: plain(3, 0b11, PING) }], ['tx', 'accept', 'accept'], 'an older packet’s acks are not processed (P.4 newest)');
  add('rx2-g', 'server', [{ tx: 2 }, { counter: 1, plaintext: plain(3, 0, PING) }], ['tx', 'fatal:ack_unsent'], 'an ack of a counter never sent');
  add('rx2-h', 'server', [{ tx: 4 }, { counter: 1, plaintext: plain(0, 0, ecnExt(1, 0, 1), PING) }], ['tx', 'accept'], 'ECN counts applied');
  add('rx2-i-1', 'server', [{ tx: 8 }, { counter: 1, plaintext: plain(0, 0, ecnExt(5, 0, 0)) }, { counter: 2, plaintext: plain(0, 0, ecnExt(2, 0, 0)) }], ['tx', 'accept', 'accept'], 'an ECN decrease: ignored and counted (ecn_decrease)');
  add('rx2-i-2', 'server', [{ tx: 8 }, { counter: 1, plaintext: plain(0, 0, ecnExt(5, 0, 0)) }, { counter: 2, plaintext: plain(0, 0, ecnExt(2 ** 32 - 1, 0, 0)) }], ['tx', 'accept', 'accept'], 'a jump from 5 to 2^32 - 1 is a decrease too (V5)');
  add('rx2-j-1', 'server', [{ tx: 3 }, { counter: 1, plaintext: plain(0, 0, ecnExt(2, 1, 1)) }], ['tx', 'accept'], 'ECN totals at exactly the packets sent + 1 (counters 0-3)');
  add('rx2-j-2', 'server', [{ tx: 3 }, { counter: 1, plaintext: plain(0, 0, ecnExt(2, 1, 2)) }], ['tx', 'fatal:extension'], 'ECN totals one more: FATAL extension');
  add('rx2-k', 'server', [P(1, ext(0x41, varU(125)), PING)], ['accept'], 'ack_delay applied on the newest packet');
  add('rx2-l', 'server', [P(1, ext(0x55, bytes(1, 2)), PING)], ['accept'], 'an unknown extension skipped and counted');
  add('rx2-m-1', 'server', [{ tx: 32767 }], ['tx'], 'S2: 2^15 - 1 packets past acked 0');
  add('rx2-m-2', 'server', [{ tx: 32768 }], ['tx_fatal'], 'S2: one more is the send limit');
  const pathPad = (kind: number): Uint8Array => concat(bytes(kind), fill(8, (i) => 0xd0 + i), bytes(3), fill(1173 - 6 - 9 - 1, () => 0));
  add('rx2-n-1', 'client', [{ counter: 1, datagramBytes: 1200, plaintext: plain(0, 0, pathPad(5)) }], ['accept'], 'a padded path challenge to a client: a path frame');
  add('rx2-n-2', 'server', [{ counter: 1, datagramBytes: 1200, plaintext: plain(0, 0, pathPad(6)) }], ['accept'], 'a padded path response to a server');
  add('rx2-o', 'server', [P(1, bytes(7)), P(2, PING), { tx: 1 }], ['fatal:kind'], 'after the first FATAL, nothing');
  add('rx2-p-1', 'client', [P(1, frag(0, fill(1100, () => 1), false)), P(2, frag(1, fill(1100, () => 2), true))], ['accept', 'fatal:message_size'], 'a message over maxMessage', { maxMessage: 2000 });
  add('rx2-p-2', 'client', [P(1, frag(0, fill(1000, () => 1), false)), P(2, frag(1, fill(1000, () => 2), true))], ['accept', 'accept'], 'a message at maxMessage', { maxMessage: 2000 });
  add('rx2-q', 'client', [P(70000, PING), P(70001, PING)], ['accept', 'accept'], 'counters past 2^16: the sequence model on the low 16 bits', { firstRemote: 69990 });
  return s;
}
