import { ByteWriter } from '../core/bytes.ts';
import { ConfigError, checkNumber, definedOnly, type NumberDomain } from '../core/config.ts';
import { RttEstimator } from '../time/clock.ts';
import { NullSchedulerV2 } from './null-scheduler-v2.ts';
import { MAX_IN_FLIGHT, MAX_MESSAGE_LIMIT, MAX_QUEUE_BYTES, MAX_SEND_HISTORY, MIN_SEND_HISTORY, seqDiff, type Delivery } from './reliable.ts';
import { Breaker, type BreakerStats } from './breaker.ts';
import { testHooksOf } from './test-hooks-read-v2.ts';
import { attachTestHooks } from './test-hooks-v2.ts';
import { COUNTER_LIMIT_V2, RELIABILITY_HEADER_BYTES, bodyCeiling, plaintextCeiling, type FatalCauseV2, type Profile } from './wire-v2.ts';

/**
 * The reliability layer of wire v2 (PROTOCOL P.5–P.7, C6v2), on C6's seam:
 *
 *  - ReliableCoreV2 is normative and takes no time. A Data packet's seq is its counter, so the core
 *    owns the direction's one counter sequence, of any packet type. writePacket builds the
 *    plaintext from its own state, so S1–S6 and S10 hold whatever a scheduler asks; receive() is
 *    P.7 steps 10–14.
 *  - SchedulerV2 is implementation-defined except for S7 and S11: it owns every clock. Its choices
 *    are the v1 default scheduler's (net/reliable.ts), which stays as it is for wire v1; what
 *    changes is S7: only ack-eliciting packets make an acknowledgement owed, and an endpoint with
 *    nothing to send pings every 100 ms.
 *  - ReliableEndpointV2 joins the two for the connection layer.
 *
 * Packet: u16 ack | u32 ackBits | message*
 */

/** The receive-window guarantee, client to server (P.9). */
export const G_C2S = 16;
/** The receive-window guarantee, server to client (P.9). */
export const G_S2C = 1024;
/** The guaranteed chunk on UDP (C6v2): the UDP body ceiling less kind, a 5-byte id and a 2-byte length. */
export const GUARANTEED_CHUNK = 1159;
/** On WebTransport (C6v2): the body ceiling 1,131 less 8. */
export const GUARANTEED_CHUNK_WT = 1123;
const MAX_FRAGMENT_ID = 0xffffffff;
const SEND_LIMIT = 0x8000;
const PATH_DATA_BYTES = 8;
export const MAX_EXTENSION_BODY = 255;
export const MAX_ACK_DELAY_UNITS = 12_500;
const KIND_UNRELIABLE = 0;
const KIND_FRAGMENT = 1;
const KIND_FINAL = 2;
const KIND_PADDING = 3;
const KIND_PING = 4;
const KIND_PATH_CHALLENGE = 5;
const KIND_PATH_RESPONSE = 6;
const KIND_EXTENSION_FIRST = 0x40;
const EXT_ECN = 0x40;
const EXT_ACK_DELAY = 0x41;
const TWO32 = 0x100000000;
const TWO31 = 0x80000000;

export interface ReliableConfigV2 {
  maxSendMessage: number;
  maxReceiveMessage: number;
  sendHistory: number;
  reliableQueueBytes: number;
  unreliableQueueBytes: number;
  /** S5's window: the peer's guarantee for the send direction, G_C2S at a client, G_S2C at a server. */
  sendWindow: number;
  /** This endpoint's guarantee for the receive direction (P.7 step 13). */
  receiveWindow: number;
  profile: Profile;
}

const DEFAULTS: Omit<ReliableConfigV2, 'sendWindow' | 'receiveWindow'> = {
  maxSendMessage: MAX_MESSAGE_LIMIT,
  maxReceiveMessage: MAX_MESSAGE_LIMIT,
  sendHistory: MIN_SEND_HISTORY,
  reliableQueueBytes: 2 << 20,
  unreliableQueueBytes: 64 << 10,
  profile: 0,
};

function resolveConfig(partial: Partial<ReliableConfigV2> & Pick<ReliableConfigV2, 'sendWindow' | 'receiveWindow'>): ReliableConfigV2 {
  const c: ReliableConfigV2 = { ...DEFAULTS, ...definedOnly(partial) };
  const intIn = (field: keyof ReliableConfigV2, lo: number, hi: number, reasons: Pick<NumberDomain, 'belowMinimum' | 'aboveMaximum'>): void => {
    checkNumber(c[field], field, { min: lo, max: hi, integer: true, ...reasons });
  };
  intIn('maxSendMessage', 0, MAX_MESSAGE_LIMIT, { aboveMaximum: 'maximum_too_large' });
  intIn('maxReceiveMessage', 0, MAX_MESSAGE_LIMIT, { aboveMaximum: 'maximum_too_large' });
  intIn('sendHistory', MIN_SEND_HISTORY, MAX_SEND_HISTORY, { belowMinimum: 'send_history_too_small', aboveMaximum: 'send_history_too_large' });
  intIn('reliableQueueBytes', 0, MAX_QUEUE_BYTES, { aboveMaximum: 'queue_too_large' });
  intIn('unreliableQueueBytes', 0, MAX_QUEUE_BYTES, { aboveMaximum: 'queue_too_large' });
  for (const w of ['sendWindow', 'receiveWindow'] as const) {
    if (c[w] !== G_C2S && c[w] !== G_S2C) throw new ConfigError(w, c[w] < G_C2S ? 'below_minimum' : 'above_maximum', `${c[w]} is neither protocol guarantee (${G_C2S}, ${G_S2C})`);
  }
  if (c.reliableQueueBytes < c.maxSendMessage + 1) {
    throw new ConfigError('reliableQueueBytes', 'queue_below_max_message', `${c.reliableQueueBytes} is below maxSendMessage + 1 (${c.maxSendMessage + 1})`);
  }
  return c;
}

/** Two 1,165-byte unreliable messages, each charged its length + 1 less the one its slot shares (resilience.md §2.3). */
const PER_MODEL_UNRELIABLE_QUEUE = 2 * 1165;

/**
 * The per-model reliable Config (C6v2; resilience.md §2.3): the server → client maximum is the
 * model's largest reliable message, the reliable queue that maximum + 1, the unreliable queue
 * 2 × 1,165 B, the client → server maximum 1,159 B, the send history 256.
 */
export function perModelReliableConfig(o: { role: 'server' | 'client'; maxServerToClient: number }): Omit<ReliableConfigV2, 'profile'> {
  const server = o.role === 'server';
  const maxSendMessage = server ? o.maxServerToClient : GUARANTEED_CHUNK;
  return {
    maxSendMessage,
    maxReceiveMessage: server ? GUARANTEED_CHUNK : o.maxServerToClient,
    sendHistory: MIN_SEND_HISTORY,
    reliableQueueBytes: maxSendMessage + 1,
    unreliableQueueBytes: PER_MODEL_UNRELIABLE_QUEUE,
    sendWindow: server ? G_S2C : G_C2S,
    receiveWindow: server ? G_C2S : G_S2C,
  };
}

export type SendErrorV2Code = 'too_large' | 'backpressure' | 'ids_exhausted' | 'unknown_connection' | 'not_connected';

/**
 * A refused submission; nothing was queued. ids_exhausted closes the connection (`exhausted`, 2).
 * unknown_connection: a server's handle that never existed or has closed. not_connected: a client
 * before it connects or after it closes.
 */
export class SendErrorV2 extends Error {
  override name = 'SendErrorV2';
  readonly code: SendErrorV2Code;

  constructor(code: SendErrorV2Code, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type WriteErrorV2Code = 'send_limit' | 'counter_limit' | 'invalid_plan';

/**
 * A refused write; nothing was written and no state changed. send_limit: the next counter breaks
 * S2 (`exhausted`, 1). counter_limit: it would be 2^53 (`exhausted`, 0). invalid_plan: a scheduler
 * defect (P.6 has no close for it; the connection layer closes `internal`).
 */
export class WriteErrorV2 extends Error {
  override name = 'WriteErrorV2';
  readonly code: WriteErrorV2Code;

  constructor(code: WriteErrorV2Code, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type PollErrorV2Code = 'backward_time' | 'time_overflow' | 'congestion' | WriteErrorV2Code;

/** A refused poll. `congestion` is the breaker's close (P.11, 7); the rest as WriteErrorV2 and C2. */
export class PollErrorV2 extends Error {
  override name = 'PollErrorV2';
  readonly code: PollErrorV2Code;

  constructor(code: PollErrorV2Code, detail: string) {
    super(detail);
    this.code = code;
  }
}

// ------------------------------------------------------------------ parsing (P.7 steps 11–12)

export type BodyMessageV2 = { kind: 'unreliable'; bytes: Uint8Array } | { kind: 'fragment'; id: number; bytes: Uint8Array; final: boolean } | { kind: 'ping' } | { kind: 'path_challenge'; data: Uint8Array } | { kind: 'path_response'; data: Uint8Array };

export interface ParsedExtensions {
  ecn: [number, number, number] | null;
  ackDelay: number | null;
  skipped: number;
}

export interface ParsedReliable {
  ok: true;
  ack: number;
  ackBits: number;
  messages: BodyMessageV2[];
  ext: ParsedExtensions;
  ackEliciting: boolean;
}

export type ParseResult = ParsedReliable | { ok: false; cause: FatalCauseV2; detail: string };

/** What the parse needs from the receive path. */
export interface ParseContext {
  datagramBytes: number;
  receiver: 'server' | 'client';
  transportSecured?: boolean;
}

/** One varU, or the reason it is not one. */
function readVarU(buf: Uint8Array, pos: number): { v: number; next: number } | 'truncated' | 'noncanonical' {
  let v = 0;
  let scale = 1;
  for (let i = 0; i < 5; i++) {
    if (pos + i >= buf.length) return 'truncated';
    const b = buf[pos + i]!;
    if (i === 4 && b > 0x0f) return 'noncanonical';
    v += (b & 0x7f) * scale;
    if ((b & 0x80) === 0) {
      if (i > 0 && b === 0) return 'noncanonical';
      return { v, next: pos + i + 1 };
    }
    scale *= 128;
  }
  return 'noncanonical';
}

function parseExtensionBody(kind: number, body: Uint8Array): [number, number, number] | number | null {
  if (kind === EXT_ACK_DELAY) {
    const d = readVarU(body, 0);
    if (typeof d === 'string' || d.next !== body.length || d.v > MAX_ACK_DELAY_UNITS) return null;
    return d.v;
  }
  const counts: number[] = [];
  let at = 0;
  for (let i = 0; i < 3; i++) {
    const c = readVarU(body, at);
    if (typeof c === 'string') return null;
    counts.push(c.v);
    at = c.next;
  }
  if (at !== body.length) return null;
  return counts as [number, number, number];
}

/**
 * P.7 steps 11 and 12 for one authenticated plaintext. Never throws, whatever the bytes: every
 * failure is a typed cause, and every length is bounded by the bytes remaining. The returned byte
 * fields are views.
 */
export function parseReliableV2(plain: Uint8Array, ctx: ParseContext, bodyLimit: number): ParseResult {
  const bad = (cause: FatalCauseV2, detail: string): ParseResult => ({ ok: false, cause, detail });
  if (plain.length < RELIABILITY_HEADER_BYTES || plain.length - RELIABILITY_HEADER_BYTES > bodyLimit) return bad('body_size', `a plaintext of ${plain.length} bytes`);
  const ack = plain[0]! | (plain[1]! << 8);
  const ackBits = (plain[2]! | (plain[3]! << 8) | (plain[4]! << 16) | (plain[5]! << 24)) >>> 0;
  const messages: BodyMessageV2[] = [];
  const ext: ParsedExtensions = { ecn: null, ackDelay: null, skipped: 0 };
  let ackEliciting = false;
  let at = RELIABILITY_HEADER_BYTES;
  const varBytes = (): { bytes: Uint8Array } | ParseResult => {
    const len = readVarU(plain, at);
    if (typeof len === 'string') return bad(len, 'a length that does not decode');
    if (len.next + len.v > plain.length) return bad('truncated', `a message of ${len.v} bytes with ${plain.length - len.next} left`);
    at = len.next + len.v;
    return { bytes: plain.subarray(len.next, at) };
  };
  while (at < plain.length) {
    const kind = plain[at++]!;
    if (kind === KIND_UNRELIABLE) {
      const m = varBytes();
      if ('ok' in m) return m;
      messages.push({ kind: 'unreliable', bytes: m.bytes });
      ackEliciting = true;
    } else if (kind === KIND_FRAGMENT || kind === KIND_FINAL) {
      const id = readVarU(plain, at);
      if (typeof id === 'string') return bad(id, 'a fragment id that does not decode');
      at = id.next;
      const m = varBytes();
      if ('ok' in m) return m;
      if (kind === KIND_FRAGMENT && m.bytes.length === 0) return bad('empty_chunk', `fragment ${id.v} is non-final and empty`);
      messages.push({ kind: 'fragment', id: id.v, bytes: m.bytes, final: kind === KIND_FINAL });
      ackEliciting = true;
    } else if (kind === KIND_PADDING) {
      for (; at < plain.length; at++) if (plain[at] !== 0) return bad('padding', 'a non-zero padding byte');
    } else if (kind === KIND_PING) {
      messages.push({ kind: 'ping' });
      ackEliciting = true;
    } else if (kind === KIND_PATH_CHALLENGE || kind === KIND_PATH_RESPONSE) {
      if (at + PATH_DATA_BYTES > plain.length) return bad('path', 'a truncated path frame');
      if (kind === KIND_PATH_CHALLENGE ? ctx.receiver === 'server' : ctx.receiver === 'client') return bad('path', 'a path frame in the wrong direction');
      if (ctx.datagramBytes < 1200) return bad('path', `a path frame in a datagram of ${ctx.datagramBytes} bytes`);
      if (ctx.transportSecured === true) return bad('path', 'a path frame on a transport-secured connection');
      const data = plain.subarray(at, at + PATH_DATA_BYTES);
      at += PATH_DATA_BYTES;
      messages.push(kind === KIND_PATH_CHALLENGE ? { kind: 'path_challenge', data } : { kind: 'path_response', data });
      ackEliciting = true;
    } else if (kind >= KIND_EXTENSION_FIRST) {
      const len = readVarU(plain, at);
      if (len === 'truncated') return bad('extension', 'a truncated extension');
      if (len === 'noncanonical') return bad('noncanonical', 'an extension length that is not canonical');
      if (len.v > MAX_EXTENSION_BODY) return bad('extension', `an extension body of ${len.v} bytes`);
      if (len.next + len.v > plain.length) return bad('extension', 'a truncated extension');
      const body = plain.subarray(len.next, len.next + len.v);
      at = len.next + len.v;
      if (kind === EXT_ECN || kind === EXT_ACK_DELAY) {
        const twice = kind === EXT_ECN ? ext.ecn !== null : ext.ackDelay !== null;
        if (twice) return bad('extension', `extension ${kind} twice in one packet`);
        const v = parseExtensionBody(kind, body);
        if (v === null) return bad('extension', `extension ${kind} does not decode`);
        if (typeof v === 'number') ext.ackDelay = v;
        else ext.ecn = v;
      } else ext.skipped++;
    } else return bad('kind', `reserved message kind ${kind}`);
  }
  return { ok: true, ack, ackBits, messages, ext, ackEliciting };
}

// ------------------------------------------------------------------ the core

export interface ReceiveContext extends ParseContext {
  /** The reconstructed counter (P.4). */
  counter: number;
  /** Whether c > H_before (P.4). */
  newest: boolean;
}

export type ReceiveResultV2 =
  | {
      disposition: 'accept';
      deliveries: Delivery[];
      /** The Data packets newly acknowledged among the send history, ascending. */
      acknowledged: number[];
      /** The counter the processed ack names, when it names a Data packet in the history. */
      ackNamed: number | null;
      ackEliciting: boolean;
      /** Whether the packet carried a kind 0, 1 or 2 message. */
      carriesData: boolean;
      pathChallenges: Uint8Array[];
      pathResponses: Uint8Array[];
      ackDelay: number | null;
      ecnApplied: [number, number, number] | null;
      ecnDecreased: boolean;
      extensionsSkipped: number;
    }
  | { disposition: 'ignore_after_auth'; reason: 'stale' }
  | { disposition: 'fatal'; cause: FatalCauseV2; detail: string };

/** One packet's plan: what it carries beyond the reliability header. */
export interface PacketPlanV2 {
  fragmentIds: readonly number[];
  tickets: readonly number[];
  ping?: boolean;
  pathChallenge?: Uint8Array;
  pathResponse?: Uint8Array;
  /** Pads the plaintext to the profile's ceiling, so the datagram is MAX_DATAGRAM. */
  pad?: boolean;
  ecn?: readonly [number, number, number];
  ackDelay?: number;
}

export interface WrittenPacket {
  counter: number;
  bytes: Uint8Array;
}

interface OutFragment {
  bytes: Uint8Array;
  final: boolean;
  wireBytes: number;
  charge: number;
}

interface LedgerEntry {
  counter: number;
  fragmentIds: readonly number[];
  acked: boolean;
  ackEliciting: boolean;
  ecn: readonly [number, number, number] | null;
}

/** The start state (P.5): `sent` the newest counter this endpoint has sealed, `remote` the handshake counter it committed. */
export interface CoreStart {
  sent: number;
  remote: number;
  /** The newest of its own counters the peer has acknowledged; its first counter of the attempt (0) until then. */
  acked?: number;
  /** Test only: S3's limit, reachable in a test. */
  nextFragmentId?: number;
}

export interface CoreStatsV2 {
  packetsSent: number;
  packetsReceived: number;
  packetsStale: number;
  bytesSent: number;
  bytesReceived: number;
  unreliableDropped: number;
  floorDrops: number;
  pendingFragments: number;
  reliableQueuedBytes: number;
  unreliableQueuedBytes: number;
  extensionSkipped: number;
  ecnDecrease: number;
}

function varUSize(v: number): number {
  return v < 0x80 ? 1 : v < 0x4000 ? 2 : v < 0x200000 ? 3 : v < 0x10000000 ? 4 : 5;
}

function queueCharge(length: number): number {
  return length + 1;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function concat(parts: Uint8Array[], total: number): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** ECN counts: 1 is ECT(1), 2 ECT(0), 3 CE; a Not-ECT datagram counts nowhere. */
export type EcnCodepoint = 0 | 1 | 2 | 3;

/** The C6v2 core. It takes no time and draws no entropy; every refusal changes nothing. */
export class ReliableCoreV2 {
  readonly config: Readonly<ReliableConfigV2>;
  private readonly bodyLimit: number;
  private readonly plaintextLimit: number;
  private readonly chunkBytes: number;
  private readonly maxUnreliable: number;

  /** The newest counter sealed in this direction, of any type (P.5). */
  private n: number;
  private acked: number;
  private readonly ledger: (LedgerEntry | undefined)[];

  private nextId: number;
  private readonly store = new Map<number, OutFragment>();
  private reliableBytes = 0;

  private nextTicket = 0;
  private readonly unreliable = new Map<number, Uint8Array>();
  private unreliableBytes = 0;
  private newestWinsFlag = false;

  private remoteSeq: number;
  private remoteCounterValue: number;
  private receivedBits = 0;
  private nextExpectedId = 0;
  private readonly inFragments = new Map<number, { bytes: Uint8Array; final: boolean }>();
  private assembling: Uint8Array[] = [];
  private assemblingBytes = 0;

  /** The peer's counts as applied, unwrapped (P.5). */
  private readonly peerEcn: [number, number, number] = [0, 0, 0];
  private readonly peerEcnWire: [number, number, number] = [0, 0, 0];
  /** The counts this endpoint has received, each mod 2^32 on the wire. */
  private readonly ecnReceived: [number, number, number] = [0, 0, 0];
  private ecnAcked: readonly [number, number, number] = [0, 0, 0];

  private readonly counters = { packetsSent: 0, packetsReceived: 0, packetsStale: 0, bytesSent: 0, bytesReceived: 0, unreliableDropped: 0, floorDrops: 0, extensionSkipped: 0, ecnDecrease: 0 };
  /** What the last write carried, for the breaker's signal. */
  private written: { counter: number; plaintextBytes: number; fragments: { id: number; bytes: number }[]; ackEliciting: boolean } | null = null;

  constructor(config: Partial<ReliableConfigV2> & Pick<ReliableConfigV2, 'sendWindow' | 'receiveWindow'>, start: CoreStart) {
    this.config = resolveConfig(config);
    this.bodyLimit = bodyCeiling(this.config.profile);
    this.plaintextLimit = plaintextCeiling(this.config.profile);
    this.chunkBytes = this.config.profile === 0 ? GUARANTEED_CHUNK : GUARANTEED_CHUNK_WT;
    this.maxUnreliable = this.bodyLimit - 3;
    this.ledger = new Array<LedgerEntry | undefined>(this.config.sendHistory);
    this.n = checkNumber(start.sent, 'start.sent', { min: 0, max: COUNTER_LIMIT_V2 - 1, integer: true });
    this.acked = checkNumber(start.acked ?? 0, 'start.acked', { min: 0, max: this.n, integer: true });
    this.remoteCounterValue = checkNumber(start.remote, 'start.remote', { min: 0, max: COUNTER_LIMIT_V2 - 1, integer: true });
    this.remoteSeq = start.remote % 65536;
    this.nextId = checkNumber(start.nextFragmentId ?? 0, 'start.nextFragmentId', { min: 0, max: MAX_FRAGMENT_ID + 1, integer: true });
  }

  get stats(): CoreStatsV2 {
    return { ...this.counters, pendingFragments: this.store.size, reliableQueuedBytes: this.reliableBytes, unreliableQueuedBytes: this.unreliableBytes };
  }

  /** The newest counter sealed in this direction. */
  get sendCount(): number {
    return this.n;
  }

  /** The newest of its own counters the peer has acknowledged. */
  get ackedCounter(): number {
    return this.acked;
  }

  /** The newest counter accepted from the peer (P.5's remoteSeq, unwrapped). */
  get remoteCounter(): number {
    return this.remoteCounterValue;
  }

  get nextFragmentId(): number {
    return this.nextId;
  }

  get lowestPendingId(): number {
    for (const id of this.store.keys()) return id;
    return this.nextId;
  }

  isPending(id: number): boolean {
    return this.store.has(id);
  }

  fragmentWireBytes(id: number): number | undefined {
    return this.store.get(id)?.wireBytes;
  }

  /** The chunk bytes of fragment `id`, for the reliable allowance. */
  fragmentChunkBytes(id: number): number | undefined {
    return this.store.get(id)?.bytes.length;
  }

  *queuedUnreliable(): IterableIterator<[number, number]> {
    for (const [ticket, payload] of this.unreliable) yield [ticket, 1 + varUSize(payload.length) + payload.length];
  }

  get highestQueuedTicket(): number | null {
    let last: number | null = null;
    for (const ticket of this.unreliable.keys()) last = ticket;
    return last;
  }

  ackState(): { ack: number; ackBits: number } {
    return { ack: this.remoteSeq, ackBits: this.receivedBits };
  }

  /** What the last writePacket carried. */
  get lastWritten(): { counter: number; plaintextBytes: number; fragments: { id: number; bytes: number }[]; ackEliciting: boolean } | null {
    return this.written;
  }

  /** While the breaker's floor holds the unreliable queue is newest-wins (C6v2). */
  set newestWins(on: boolean) {
    this.newestWinsFlag = on;
  }

  /** Counts a committed packet's codepoint, once per counter (P.5, P.7 step 6). */
  noteEcn(codepoint: EcnCodepoint): void {
    if (codepoint === 0) return;
    const i = codepoint === 2 ? 0 : codepoint === 1 ? 1 : 2;
    this.ecnReceived[i] = (this.ecnReceived[i]! + 1) % TWO32;
  }

  /** The counts to send, when a count has changed since the counts last sent were acknowledged (S11). */
  ecnToSend(): [number, number, number] | null {
    const c = this.ecnReceived;
    const a = this.ecnAcked;
    return c[0] === a[0] && c[1] === a[1] && c[2] === a[2] ? null : [c[0], c[1], c[2]];
  }

  /** The next counter, for a packet that is not a Data packet (ChallengeResponse, Disconnect). Throws WriteErrorV2. */
  takeCounter(): number {
    const counter = this.checkedNextCounter();
    this.n = counter;
    return counter;
  }

  private checkedNextCounter(): number {
    const counter = this.n + 1;
    if (counter >= COUNTER_LIMIT_V2) throw new WriteErrorV2('counter_limit', `counter ${counter} is at 2^53`);
    if (counter - this.acked >= SEND_LIMIT) throw new WriteErrorV2('send_limit', `counter ${counter} is 2^15 or more above acked ${this.acked}`);
    return counter;
  }

  // --- submission

  sendUnreliable(payload: Uint8Array): number {
    if (payload.length > this.maxUnreliable) throw new SendErrorV2('too_large', `unreliable message of ${payload.length} bytes exceeds ${this.maxUnreliable}`);
    const charge = queueCharge(payload.length);
    if (this.unreliableBytes + charge > this.config.unreliableQueueBytes) {
      if (!this.newestWinsFlag || charge > this.config.unreliableQueueBytes) throw new SendErrorV2('backpressure', `unreliable queue holds ${this.unreliableBytes} of ${this.config.unreliableQueueBytes} bytes`);
      for (const [ticket, oldest] of this.unreliable) {
        if (this.unreliableBytes + charge <= this.config.unreliableQueueBytes) break;
        this.unreliable.delete(ticket);
        this.unreliableBytes -= queueCharge(oldest.length);
        this.counters.floorDrops++;
      }
    }
    const ticket = this.nextTicket++;
    this.unreliable.set(ticket, new Uint8Array(payload));
    this.unreliableBytes += charge;
    return ticket;
  }

  dropUnreliableThrough(ticket: number): void {
    for (const [t, payload] of this.unreliable) {
      if (t > ticket) break;
      this.unreliable.delete(t);
      this.unreliableBytes -= queueCharge(payload.length);
      this.counters.unreliableDropped++;
    }
  }

  /** As dropUnreliableThrough, for the messages a floor packet passed over for newer ones (C6v2). */
  discardUnreliableOnFloor(ticket: number): void {
    for (const [t, payload] of this.unreliable) {
      if (t > ticket) break;
      this.unreliable.delete(t);
      this.unreliableBytes -= queueCharge(payload.length);
      this.counters.floorDrops++;
    }
  }

  sendReliable(payload: Uint8Array): number {
    const length = payload.length;
    if (length > this.config.maxSendMessage) throw new SendErrorV2('too_large', `reliable message of ${length} bytes exceeds ${this.config.maxSendMessage}`);
    const count = Math.max(1, Math.ceil(length / this.chunkBytes));
    const first = this.nextId;
    if (first + count - 1 > MAX_FRAGMENT_ID) throw new SendErrorV2('ids_exhausted', `fragment ids ${first}..${first + count - 1} pass 2^32 − 1`);
    if (this.reliableBytes + queueCharge(length) > this.config.reliableQueueBytes) {
      throw new SendErrorV2('backpressure', `reliable queue holds ${this.reliableBytes} of ${this.config.reliableQueueBytes} bytes`);
    }
    const copy = new Uint8Array(payload);
    for (let i = 0; i < count; i++) {
      const id = first + i;
      const bytes = copy.subarray(i * this.chunkBytes, (i + 1) * this.chunkBytes);
      const final = i === count - 1;
      this.store.set(id, { bytes, final, wireBytes: 1 + varUSize(id) + varUSize(bytes.length) + bytes.length, charge: bytes.length + (final ? 1 : 0) });
    }
    this.nextId = first + count;
    this.reliableBytes += queueCharge(length);
    return first;
  }

  // --- writing

  writePacket(plan: PacketPlanV2): WrittenPacket {
    const counter = this.checkedNextCounter();
    let size = RELIABILITY_HEADER_BYTES;
    if (plan.ecn !== undefined) size += 2 + plan.ecn.reduce((a, v) => a + varUSize(v), 0);
    if (plan.ackDelay !== undefined) {
      if (!Number.isInteger(plan.ackDelay) || plan.ackDelay < 0 || plan.ackDelay > MAX_ACK_DELAY_UNITS) throw new WriteErrorV2('invalid_plan', `ack_delay ${plan.ackDelay}`);
      size += 2 + varUSize(plan.ackDelay);
    }
    const tickets = new Set<number>();
    for (const t of plan.tickets) {
      const payload = this.unreliable.get(t);
      if (payload === undefined || tickets.has(t)) throw new WriteErrorV2('invalid_plan', `ticket ${t} is not queued`);
      tickets.add(t);
      size += 1 + varUSize(payload.length) + payload.length;
    }
    const windowEnd = this.lowestPendingId + this.config.sendWindow;
    const ids = new Set<number>();
    const fragments: { id: number; bytes: number }[] = [];
    for (const id of plan.fragmentIds) {
      if (ids.has(id)) throw new WriteErrorV2('invalid_plan', `fragment ${id} is named twice in the plan`);
      ids.add(id);
      const f = this.store.get(id);
      if (f === undefined) throw new WriteErrorV2('invalid_plan', `fragment ${id} is unknown or released`);
      if (id >= windowEnd) throw new WriteErrorV2('invalid_plan', `fragment ${id} is outside S5's window, below ${windowEnd}`);
      size += f.wireBytes;
      fragments.push({ id, bytes: f.bytes.length });
    }
    if (plan.ping === true) size += 1;
    if (plan.pathChallenge !== undefined) size += 1 + PATH_DATA_BYTES;
    if (plan.pathResponse !== undefined) size += 1 + PATH_DATA_BYTES;
    if (size > this.plaintextLimit) throw new WriteErrorV2('invalid_plan', `the plan needs ${size} plaintext bytes, over ${this.plaintextLimit}`);

    const w = new ByteWriter(plan.pad === true ? this.plaintextLimit : size).u16(this.remoteSeq).u32(this.receivedBits);
    if (plan.ecn !== undefined) {
      const body = new ByteWriter(15).varU(plan.ecn[0]).varU(plan.ecn[1]).varU(plan.ecn[2]).finish();
      w.u8(EXT_ECN).varBytes(body);
    }
    if (plan.ackDelay !== undefined) w.u8(EXT_ACK_DELAY).varBytes(new ByteWriter(3).varU(plan.ackDelay).finish());
    for (const t of plan.tickets) {
      const payload = this.unreliable.get(t)!; // validated above
      w.u8(KIND_UNRELIABLE).varBytes(payload);
      this.unreliable.delete(t);
      this.unreliableBytes -= queueCharge(payload.length);
    }
    for (const id of plan.fragmentIds) {
      const f = this.store.get(id)!; // validated above
      w.u8(f.final ? KIND_FINAL : KIND_FRAGMENT).varU(id).varBytes(f.bytes);
    }
    if (plan.ping === true) w.u8(KIND_PING);
    if (plan.pathChallenge !== undefined) w.u8(KIND_PATH_CHALLENGE).bytes(plan.pathChallenge);
    if (plan.pathResponse !== undefined) w.u8(KIND_PATH_RESPONSE).bytes(plan.pathResponse);
    if (plan.pad === true && w.length < this.plaintextLimit) {
      const zeros = this.plaintextLimit - w.length - 1;
      w.u8(KIND_PADDING).bytes(new Uint8Array(zeros));
    }
    const bytes = w.finish();
    const ackEliciting = plan.tickets.length > 0 || plan.fragmentIds.length > 0 || plan.ping === true || plan.pathChallenge !== undefined || plan.pathResponse !== undefined;
    this.n = counter;
    this.ledger[counter % this.ledger.length] = { counter, fragmentIds: [...plan.fragmentIds], acked: false, ackEliciting, ecn: plan.ecn ?? null };
    this.counters.packetsSent++;
    this.counters.bytesSent += bytes.length;
    this.written = { counter, plaintextBytes: bytes.length, fragments, ackEliciting };
    return { counter, bytes };
  }

  // --- receiving

  /**
   * P.7 steps 10–14 for one authenticated Data plaintext. Every check runs before anything
   * changes, so a FATAL or IGNORE-AFTER-AUTH result leaves the reliability state untouched.
   */
  receive(plain: Uint8Array, ctx: ReceiveContext): ReceiveResultV2 {
    // Step 10: stale, on the counter's low 16 bits as v1's §Sequence model; nothing is parsed.
    const seq = ctx.counter % 65536;
    const d = seqDiff(seq, this.remoteSeq);
    if (d === 0 || d < -32 || (d < 0 && (this.receivedBits & (1 << (-d - 1))) !== 0)) {
      this.counters.packetsStale++;
      return { disposition: 'ignore_after_auth', reason: 'stale' };
    }
    // Steps 11 and 12.
    const parsed = parseReliableV2(plain, ctx, this.bodyLimit);
    if (!parsed.ok) return { disposition: 'fatal', cause: parsed.cause, detail: parsed.detail };
    const { ack, ackBits, messages, ext } = parsed;

    // Step 13: validate against the current state.
    const back = ctx.newest ? seqDiff(this.n % 65536, ack) : 0;
    if (ctx.newest && back < 0) return { disposition: 'fatal', cause: 'ack_unsent', detail: `ack ${ack} with counter ${this.n} the newest sent` };
    let ecnApplied: [number, number, number] | null = null;
    let ecnDecreased = false;
    let ecnNextWire: [number, number, number] | null = null;
    if (ctx.newest && ext.ecn !== null) {
      const inc = ext.ecn.map((v, i) => (v - this.peerEcnWire[i]! + TWO32) % TWO32) as [number, number, number];
      if (inc.some((x) => x > TWO31)) ecnDecreased = true;
      else {
        const total = this.peerEcn[0] + inc[0] + this.peerEcn[1] + inc[1] + this.peerEcn[2] + inc[2];
        if (total > this.n + 1) return { disposition: 'fatal', cause: 'extension', detail: `ECN counts total ${total} with counter ${this.n} the newest sent` };
        ecnNextWire = ext.ecn;
        ecnApplied = ext.ecn;
      }
    }
    const next = this.nextExpectedId;
    const window = this.config.receiveWindow;
    const arriving = new Map<number, { bytes: Uint8Array; final: boolean }>();
    for (const m of messages) {
      if (m.kind !== 'fragment' || m.id < next) continue;
      if (m.id >= next + window) return { disposition: 'fatal', cause: 'fragment_window', detail: `fragment ${m.id} with nextExpected ${next}` };
      const prior = arriving.get(m.id) ?? this.inFragments.get(m.id);
      if (prior === undefined) arriving.set(m.id, { bytes: m.bytes, final: m.final });
      else if (prior.final !== m.final || !sameBytes(prior.bytes, m.bytes)) return { disposition: 'fatal', cause: 'fragment_conflict', detail: `fragment ${m.id} differs from its earlier copy` };
    }
    let assembled = this.assemblingBytes;
    for (let id = next; ; id++) {
      const f = this.inFragments.get(id) ?? arriving.get(id);
      if (f === undefined) break;
      assembled += f.bytes.length;
      if (assembled > this.config.maxReceiveMessage) return { disposition: 'fatal', cause: 'message_size', detail: `reliable message exceeds ${this.config.maxReceiveMessage} bytes` };
      if (f.final) assembled = 0;
    }

    // Step 14: ACCEPT.
    const named = this.n - back;
    const acknowledged = ctx.newest ? this.processAcks(named, ackBits) : [];
    let ackNamed: number | null = null;
    if (ctx.newest && named >= 0) {
      const entry = this.ledger[named % this.ledger.length];
      if (entry !== undefined && entry.counter === named && entry.ackEliciting) ackNamed = named;
    }
    if (ecnNextWire !== null) {
      for (let i = 0; i < 3; i++) {
        this.peerEcn[i] = this.peerEcn[i]! + ((ecnNextWire[i]! - this.peerEcnWire[i]! + TWO32) % TWO32);
        this.peerEcnWire[i] = ecnNextWire[i]!;
      }
    }
    if (ecnDecreased) this.counters.ecnDecrease++;
    this.counters.extensionSkipped += ext.skipped;
    this.counters.packetsReceived++;
    this.counters.bytesReceived += plain.length;
    if (d > 0) {
      const shifted = d >= 32 ? 0 : this.receivedBits << d;
      this.receivedBits = (d > 32 ? 0 : shifted | (1 << (d - 1))) >>> 0;
      this.remoteSeq = seq;
      this.remoteCounterValue = ctx.counter;
    } else {
      this.receivedBits = (this.receivedBits | (1 << (-d - 1))) >>> 0;
    }

    for (const [id, f] of arriving) this.inFragments.set(id, { bytes: new Uint8Array(f.bytes), final: f.final });
    const deliveries: Delivery[] = [];
    for (let f = this.inFragments.get(this.nextExpectedId); f; f = this.inFragments.get(this.nextExpectedId)) {
      this.inFragments.delete(this.nextExpectedId++);
      this.assembling.push(f.bytes);
      this.assemblingBytes += f.bytes.length;
      if (f.final) {
        deliveries.push({ reliable: true, bytes: concat(this.assembling, this.assemblingBytes) });
        this.assembling = [];
        this.assemblingBytes = 0;
      }
    }
    let carriesData = false;
    const pathChallenges: Uint8Array[] = [];
    const pathResponses: Uint8Array[] = [];
    for (const m of messages) {
      if (m.kind === 'unreliable') deliveries.push({ reliable: false, bytes: new Uint8Array(m.bytes) });
      if (m.kind === 'unreliable' || m.kind === 'fragment') carriesData = true;
      else if (m.kind === 'path_challenge') pathChallenges.push(new Uint8Array(m.data));
      else if (m.kind === 'path_response') pathResponses.push(new Uint8Array(m.data));
    }
    return {
      disposition: 'accept',
      deliveries,
      acknowledged,
      ackNamed,
      ackEliciting: parsed.ackEliciting,
      carriesData,
      pathChallenges,
      pathResponses,
      ackDelay: ctx.newest ? ext.ackDelay : null,
      ecnApplied,
      ecnDecreased,
      extensionsSkipped: ext.skipped,
    };
  }

  private processAcks(a: number, ackBits: number): number[] {
    if (a > this.acked) this.acked = a;
    const newly: number[] = [];
    for (let i = 32; i >= 0; i--) {
      if (i > 0 && (ackBits & (1 << (i - 1))) === 0) continue;
      const s = a - i;
      if (s < 0) continue; // names nothing
      const entry = this.ledger[s % this.ledger.length];
      if (entry === undefined || entry.counter !== s || entry.acked) continue;
      entry.acked = true;
      newly.push(s);
      if (entry.ecn !== null) this.ecnAcked = entry.ecn;
      for (const id of entry.fragmentIds) {
        const f = this.store.get(id);
        if (f === undefined) continue;
        this.store.delete(id);
        this.reliableBytes -= f.charge;
      }
    }
    return newly;
  }
}

// ------------------------------------------------------------------ the scheduler

const MAX_FLUSH_INTERVAL_MS = 3_600_000;
/** S7: an ack-eliciting packet at least every 100 ms, and an answer within 100 ms of an ack-eliciting packet. */
const KEEPALIVE_MS = 100;
const LOSS_GRACE_MS = 100;
/** S7: no later than after this many ack-eliciting packets. */
const MAX_RECEIVED_BEFORE_REPLY = 16;
/** S11: at most one packet with each feedback extension per 100 ms. */
const FEEDBACK_MS = 100;

export type SchedulerMutantV2 = 'no_collapse';

export interface SchedulerStatsV2 {
  rtoMs: number;
  rttSamples: number;
  timeouts: number;
  rttMs: number;
  rttVarMs: number;
  loss: number;
  inFlight: number;
  collapsed: boolean;
}

/** What the connection layer limits a poll by (H.9's path caps; C6v2's ReliableAllowance). */
export interface PollLimits {
  /** The largest body this poll may write. */
  maxBodyBytes?: number;
  /** The chunk bytes of reliable fragments, first sends and retransmissions alike, this poll may send. */
  reliableAllowance?: number;
  /** Pads the packet to MAX_DATAGRAM (a client's first packet on a new path, H.9). */
  pad?: boolean;
  /** The floor (M2-E8): no fragment has its first send; retransmissions continue. */
  holdFirst?: boolean;
  /** An off-cadence packet S7 forces on the floor (M2-E8): acknowledgements or a ping, and no flush starts. */
  ackOnly?: boolean;
  /** The floor's scheduled packet (C6v2, "its newest snapshot"): the newest that fit go, and those before are discarded and counted. */
  newestOnly?: boolean;
}

/** The seam (C6): a scheduler owns the clocks and has the core write each packet. */
export interface PacketSchedulerV2 {
  readonly stats: SchedulerStatsV2;
  /** The breaker's floor begins a hold (C6v2): its first floor packet is a due retransmission's turn. Each trip calls it. */
  floorEntered?(): void;
  checkNow(now: number): void;
  onReceive(now: number, result: ReceiveResultV2): void;
  pollPacket(now: number, limits?: PollLimits): Uint8Array | null;
  nextDeadline(): number | null;
  /** A packet the connection layer wrote (a path frame), so the S7 clocks and the signal see it. */
  noteWritten(now: number): void;
  /** Whether S7 owes a packet now, whatever cadence holds above the scheduler (the floor: S7 takes precedence). */
  owesS7(now: number): boolean;
  /** When S7 next owes a packet, absent receipts; null for never. */
  s7Deadline(): number | null;
  /** Whether the last poll held something back only because of limits.maxBodyBytes (S13: counted). */
  readonly heldByBodyLimit: boolean;
}

export function checkTime(now: number, last: number): void {
  if (!Number.isFinite(now) || now > Number.MAX_SAFE_INTEGER) throw new PollErrorV2('time_overflow', `now ${now} is not a finite time within 2^53 − 1 ms`);
  if (now < last) throw new PollErrorV2('backward_time', `now ${now} is before ${last}`);
}

interface Unresolved {
  sentAt: number;
  fragmentIds: readonly number[];
}

function mergeAscending(a: readonly number[], b: readonly number[]): number[] {
  if (b.length === 0) return [...a];
  const out = [...a, ...b].sort((x, y) => x - y);
  return out.filter((v, i) => i === 0 || v !== out[i - 1]);
}

/**
 * The default scheduler, as net/reliable.ts's (loss, timeouts, the collapse, the flush rule) over
 * the v2 core, with S7's v2 rule: a poll with no data owes a ping once 100 ms have passed since
 * its last ack-eliciting packet, and an ack-only packet only for data it has received (at a flush,
 * within the empty-packet rule) or at S7's own limits. A received ping or ack-only packet alone
 * never starts a flush acknowledgement, so two idle peers send one ping per 100 ms each way.
 */
export class SchedulerV2 implements PacketSchedulerV2 {
  private readonly core: ReliableCoreV2;
  private readonly flushInterval: number;
  private readonly emptyWindow: number;
  private readonly bodyLimit: number;
  private readonly rtt = new RttEstimator();

  private lastNow: number;
  private nextFlushAt: number;
  private flushOpen = false;
  private markedThrough: number | null = null;

  private lastElicitingAt: number;
  private lastFreeEmptyAt = -Infinity;
  private receivedSinceSend = 0;
  private firstReceiptSinceSend: number | null = null;
  private firstDataSinceSend: number | null = null;
  private receiptsAt = -Infinity;
  private lastEcnAt = -Infinity;

  private readonly unresolved = new Map<number, Unresolved>();
  private inFlight = 0;
  private readonly sentAt: Float64Array;
  private readonly sentSeq: Float64Array;
  private readonly sentFrag: Uint8Array;
  private highestAckedFragSeq = 0;
  private collapseAfterSeq = 0;
  private readonly mutant: SchedulerMutantV2 | undefined;
  private readonly lastCarrier = new Map<number, number>();
  private due: number[] = [];
  private firstSendCursor = 0;
  private preferRetx = true;
  private recovery = false;
  private lossEstimate = 0;
  private heldByLimit = false;
  /** On the floor: the next packet goes to a due retransmission, if one can go (C6v2). Each hold begins with it the retransmission's (floorEntered). */
  private floorRetxTurn = true;

  constructor(core: ReliableCoreV2, config: { flushIntervalMs?: number }, now: number) {
    const flush = config.flushIntervalMs ?? 5;
    checkNumber(flush, 'flushIntervalMs', { min: 1, max: MAX_FLUSH_INTERVAL_MS });
    if (!Number.isFinite(now)) throw new ConfigError('now', 'not_a_number', `${now} is not a finite time`);
    this.core = core;
    this.flushInterval = flush;
    this.emptyWindow = Math.min(flush, KEEPALIVE_MS);
    this.bodyLimit = bodyCeiling(core.config.profile);
    this.lastNow = now;
    this.nextFlushAt = now;
    this.lastElicitingAt = now - KEEPALIVE_MS;
    this.sentAt = new Float64Array(core.config.sendHistory);
    this.sentSeq = new Float64Array(core.config.sendHistory).fill(-1);
    this.sentFrag = new Uint8Array(core.config.sendHistory);
    this.mutant = testHooksOf(config).schedulerMutant;
    this.firstSendCursor = core.lowestPendingId;
  }

  get stats(): SchedulerStatsV2 {
    return { rtoMs: this.rtt.rto, rttSamples: this.rtt.samples, timeouts: this.rtt.timeouts, rttMs: this.rtt.srtt, rttVarMs: this.rtt.rttvar, loss: this.lossEstimate, inFlight: this.inFlight, collapsed: this.recovery };
  }

  owesS7(now: number): boolean {
    return now >= this.s7Deadline();
  }

  get heldByBodyLimit(): boolean {
    return this.heldByLimit;
  }

  s7Deadline(): number {
    if (this.receivedSinceSend >= MAX_RECEIVED_BEFORE_REPLY) return this.lastNow;
    const ping = this.lastElicitingAt + KEEPALIVE_MS;
    return this.firstReceiptSinceSend === null ? ping : Math.min(ping, this.firstReceiptSinceSend + KEEPALIVE_MS);
  }

  checkNow(now: number): void {
    checkTime(now, this.lastNow);
  }

  onReceive(now: number, result: ReceiveResultV2): void {
    this.lastNow = now;
    if (result.disposition !== 'accept') return;
    if (result.ackEliciting) {
      this.receivedSinceSend++;
      if (this.firstReceiptSinceSend === null) this.firstReceiptSinceSend = now;
      if (result.carriesData && this.firstDataSinceSend === null) this.firstDataSinceSend = now;
      this.receiptsAt = now;
    }
    for (const seq of result.acknowledged) {
      const slot = seq % this.sentSeq.length;
      if (this.sentSeq[slot] === seq && this.sentFrag[slot] === 1) {
        if (seq > this.highestAckedFragSeq) this.highestAckedFragSeq = seq;
        if (seq > this.collapseAfterSeq) this.recovery = false;
      }
      const p = this.unresolved.get(seq);
      if (p === undefined) continue;
      this.resolve(seq, p);
      this.lossEstimate *= 0.95;
    }
    const named = result.ackNamed;
    if (named !== null && result.acknowledged.includes(named) && this.sentSeq[named % this.sentSeq.length] === named) {
      this.rtt.sample(now - this.sentAt[named % this.sentAt.length]!);
    }
  }

  floorEntered(): void {
    this.floorRetxTurn = true;
  }

  pollPacket(now: number, limits: PollLimits = {}): Uint8Array | null {
    this.checkNow(now);
    const lost: number[] = [];
    const newlyDue: number[] = [];
    let timeout = false;
    let lostInFlight = 0;
    const rto = this.rtt.rto;
    for (const [seq, p] of this.unresolved) {
      if (now < p.sentAt + rto + LOSS_GRACE_MS) break;
      lost.push(seq);
      if (p.fragmentIds.length > 0) lostInFlight++;
      let carriedPending = false;
      for (const id of p.fragmentIds) {
        if (this.core.isPending(id) && this.lastCarrier.get(id) === seq) {
          newlyDue.push(id);
          carriedPending = true;
        }
      }
      if (carriedPending && !(this.highestAckedFragSeq > seq)) timeout = true;
    }
    const recoveryNow = this.recovery || timeout;
    const inFlight = this.inFlight - lostInFlight;
    const merged = mergeAscending(this.due, newlyDue);
    const due = merged.filter((id) => this.core.isPending(id));
    const released = merged.filter((id) => !this.core.isPending(id));

    const flushStarts = limits.ackOnly !== true && now >= this.nextFlushAt;
    let nextFlush = this.nextFlushAt;
    if (flushStarts) {
      nextFlush += (Math.floor((now - nextFlush) / this.flushInterval) + 1) * this.flushInterval;
      while (nextFlush <= now) {
        const before = nextFlush;
        nextFlush += this.flushInterval;
        if (nextFlush === before) throw new PollErrorV2('time_overflow', `the flush cadence cannot advance past ${now}`);
      }
    }
    let dropThrough = flushStarts ? this.markedThrough : null;
    // C6v2: on the floor the newest queued message is the next floor packet's, whatever this one goes to: it never
    // ages out, so a model that queues one Snapshot at a time loses none.
    if (limits.newestOnly === true && dropThrough !== null) {
      let highest: number | null = null;
      for (const [ticket] of this.core.queuedUnreliable()) highest = ticket;
      if (highest !== null && highest <= dropThrough) dropThrough = highest > 0 ? highest - 1 : null;
    }
    let markNext: number | null = this.markedThrough;
    if (flushStarts) {
      markNext = null;
      for (const [ticket] of this.core.queuedUnreliable()) if (dropThrough === null || ticket > dropThrough) markNext = ticket;
    }
    const dataOpen = limits.ackOnly !== true && (this.flushOpen || flushStarts);

    // S11: ECN counts, when they changed and the rate cap allows, and they fit.
    let budget = Math.min(this.bodyLimit, limits.maxBodyBytes ?? Infinity);
    const limited = budget < this.bodyLimit;
    let held = false;
    const ecnNow = now >= this.lastEcnAt + FEEDBACK_MS ? this.core.ecnToSend() : null;
    const ecnBytes = ecnNow === null ? 0 : 2 + ecnNow.reduce((a, v) => a + varUSize(v), 0);
    const ecn = ecnNow !== null && ecnBytes <= budget ? ecnNow : null;
    if (ecn !== null) budget -= ecnBytes;

    const tickets: number[] = [];
    const fragmentIds: number[] = [];
    let carriesRetx = false;
    let firstSent = this.firstSendCursor;
    let bothReady = false;
    let retxLeads = false;
    let allowance = limits.reliableAllowance ?? Infinity;
    let floorDiscardThrough: number | null = null;
    let retxTurn = false;
    if (dataOpen) {
      // C6v2, M2-E8: retransmissions continue at the floor's rate. Unreliable messages take a packet's room
      // first, and a floor packet is the only one with room, so a due retransmission that can go takes every
      // other floor packet; the unreliable messages wait for the next.
      const retxCanGo =
        inFlight < MAX_IN_FLIGHT &&
        (!(recoveryNow && this.mutant !== 'no_collapse') || inFlight === 0) &&
        due.length > 0 &&
        this.core.fragmentWireBytes(due[0]!)! <= budget &&
        this.core.fragmentChunkBytes(due[0]!)! <= allowance;
      retxTurn = limits.newestOnly === true && this.floorRetxTurn && retxCanGo;
      // On the floor only the newest that fit go: the eligible bytes past the budget are those passed over.
      let over = 0;
      if (limits.newestOnly === true && !retxTurn) {
        for (const [ticket, size] of this.core.queuedUnreliable()) if (dropThrough === null || ticket > dropThrough) over += size;
        over = Math.max(0, over - budget);
      }
      let passedOver: number | null = null;
      let newest: number | null = null;
      for (const [ticket, size] of this.core.queuedUnreliable()) {
        if (retxTurn) break;
        if (dropThrough !== null && ticket <= dropThrough) continue;
        newest = ticket;
        if (over > 0) {
          over = Math.max(0, over - size);
          passedOver = ticket;
          continue;
        }
        if (size > budget) {
          held = limited;
          break;
        }
        tickets.push(ticket);
        budget -= size;
      }
      // The newest alone did not fit a path's cap: it waits, and nothing is passed over for it.
      if (passedOver !== null && passedOver === newest) held ||= limited;
      else floorDiscardThrough = passedOver;
      const collapsing = recoveryNow && this.mutant !== 'no_collapse';
      const room = inFlight < MAX_IN_FLIGHT && (!collapsing || inFlight === 0);
      const retxOpen = room && due.length > 0;
      const windowEnd = Math.min(this.core.nextFragmentId, this.core.lowestPendingId + this.core.config.sendWindow);
      const firstOpen = room && firstSent < windowEnd && limits.holdFirst !== true;
      const takeRetx = (): void => {
        for (const id of due) {
          const size = this.core.fragmentWireBytes(id)!; // `due` holds pending ids only
          const chunk = this.core.fragmentChunkBytes(id)!;
          if (size > budget || chunk > allowance) {
            held = held || (limited && size > budget);
            break;
          }
          fragmentIds.push(id);
          budget -= size;
          allowance -= chunk;
          carriesRetx = true;
        }
      };
      const takeFirst = (): void => {
        while (firstSent < windowEnd) {
          const size = this.core.fragmentWireBytes(firstSent)!; // never sent, so never released
          const chunk = this.core.fragmentChunkBytes(firstSent)!;
          if (size > budget || chunk > allowance) {
            held = held || (limited && size > budget);
            break;
          }
          fragmentIds.push(firstSent++);
          budget -= size;
          allowance -= chunk;
        }
      };
      bothReady = retxOpen && firstOpen && !collapsing;
      retxLeads = retxOpen && (!firstOpen || collapsing || this.preferRetx);
      if (retxLeads) {
        takeRetx();
        if (firstOpen) takeFirst();
      } else if (firstOpen) {
        takeFirst();
        if (retxOpen) takeRetx();
      }
      fragmentIds.sort((x, y) => x - y);
    }
    const hasData = tickets.length > 0 || fragmentIds.length > 0;

    // S7, with no data to send: a ping when one is due; otherwise an ack-only packet if one is owed.
    let empty: 'none' | 'paid' | 'free' = 'none';
    let ping = false;
    if (!hasData) {
      ping = now >= this.lastElicitingAt + KEEPALIVE_MS && budget >= 1;
      if (!ping) {
        // A receipt at this instant pays for its answer: any packet clears what is owed, so each answer has its own.
        const paid = this.receiptsAt === now;
        const free = now >= this.lastFreeEmptyAt + this.emptyWindow;
        const owed = this.receivedSinceSend >= MAX_RECEIVED_BEFORE_REPLY || (this.firstReceiptSinceSend !== null && now >= this.firstReceiptSinceSend + KEEPALIVE_MS);
        const ackAtFlush = this.firstDataSinceSend !== null && dataOpen;
        if (paid && (owed || ackAtFlush)) empty = 'paid';
        else if (free && (owed || ackAtFlush)) empty = 'free';
        else if (owed) empty = 'free';
      }
    }

    let written: WrittenPacket | null = null;
    if (hasData || ping || empty !== 'none') {
      try {
        written = this.core.writePacket({ fragmentIds, tickets, ...(ping ? { ping } : {}), ...(ecn === null ? {} : { ecn }), ...(limits.pad === true ? { pad: true } : {}) });
      } catch (e) {
        if (e instanceof WriteErrorV2) throw new PollErrorV2(e.code, e.message);
        throw e;
      }
    }

    // Commit.
    this.heldByLimit = held;
    this.lastNow = now;
    if (flushStarts) {
      if (dropThrough !== null) this.core.dropUnreliableThrough(dropThrough);
      this.markedThrough = markNext;
      this.nextFlushAt = nextFlush;
    }
    for (const seq of lost) {
      const p = this.unresolved.get(seq)!; // collected from the map above
      this.resolve(seq, p);
      this.lossEstimate = this.lossEstimate * 0.95 + 0.05;
    }
    this.due = due;
    for (const id of released) this.lastCarrier.delete(id);
    if (timeout) {
      this.rtt.backoff();
      this.recovery = true;
      this.collapseAfterSeq = this.core.sendCount;
    }
    this.flushOpen = dataOpen && hasData;
    if (written === null) return null;
    if (limits.newestOnly === true) this.floorRetxTurn = !carriesRetx;
    if (floorDiscardThrough !== null) this.core.discardUnreliableOnFloor(floorDiscardThrough);

    const seq = written.counter;
    this.sentAt[seq % this.sentAt.length] = now;
    this.sentSeq[seq % this.sentSeq.length] = seq;
    this.sentFrag[seq % this.sentFrag.length] = fragmentIds.length > 0 ? 1 : 0;
    this.unresolved.set(seq, { sentAt: now, fragmentIds });
    if (fragmentIds.length > 0) {
      this.inFlight++;
      for (const id of fragmentIds) this.lastCarrier.set(id, seq);
      if (carriesRetx) {
        const sent = new Set(fragmentIds);
        this.due = this.due.filter((id) => !sent.has(id));
      }
      this.firstSendCursor = firstSent;
      if (bothReady) this.preferRetx = !retxLeads;
    }
    if (hasData || ping) this.lastElicitingAt = now;
    if (ecn !== null) this.lastEcnAt = now;
    this.clearReceipts();
    if (empty === 'free') this.lastFreeEmptyAt = now;
    return written.bytes;
  }

  noteWritten(now: number): void {
    const seq = this.core.sendCount;
    this.lastNow = now;
    this.sentAt[seq % this.sentAt.length] = now;
    this.sentSeq[seq % this.sentSeq.length] = seq;
    this.sentFrag[seq % this.sentFrag.length] = 0;
    this.unresolved.set(seq, { sentAt: now, fragmentIds: [] });
    this.lastElicitingAt = now;
    this.clearReceipts();
  }

  private clearReceipts(): void {
    this.receivedSinceSend = 0;
    this.firstReceiptSinceSend = null;
    this.firstDataSinceSend = null;
  }

  nextDeadline(): number {
    if (this.receivedSinceSend >= MAX_RECEIVED_BEFORE_REPLY) return this.lastNow;
    let at = this.lastElicitingAt + KEEPALIVE_MS;
    if (this.firstReceiptSinceSend !== null) at = Math.min(at, this.firstReceiptSinceSend + KEEPALIVE_MS);
    if (this.firstDataSinceSend !== null) at = Math.min(at, this.flushAtOrAfter(Math.max(this.nextFlushAt, this.lastFreeEmptyAt + this.emptyWindow)));
    if (this.hasSendableData()) at = Math.min(at, this.flushOpen ? this.lastNow : this.nextFlushAt);
    for (const [, p] of this.unresolved) {
      if (p.fragmentIds.length === 0) continue;
      at = Math.min(at, this.flushAtOrAfter(p.sentAt + this.rtt.rto + LOSS_GRACE_MS));
      break;
    }
    return Math.max(at, this.lastNow);
  }

  private flushAtOrAfter(t: number): number {
    if (t <= this.nextFlushAt) return this.nextFlushAt;
    return this.nextFlushAt + Math.ceil((t - this.nextFlushAt) / this.flushInterval) * this.flushInterval;
  }

  private hasSendableData(): boolean {
    if (this.core.highestQueuedTicket !== null) return true;
    const room = this.inFlight < MAX_IN_FLIGHT && (!this.recovery || this.mutant === 'no_collapse' || this.inFlight === 0);
    if (!room) return false;
    const windowEnd = Math.min(this.core.nextFragmentId, this.core.lowestPendingId + this.core.config.sendWindow);
    if (this.firstSendCursor < windowEnd) return true;
    return this.due.some((id) => this.core.isPending(id));
  }

  private resolve(seq: number, p: Unresolved): void {
    this.unresolved.delete(seq);
    if (p.fragmentIds.length === 0) return;
    this.inFlight--;
    for (const id of p.fragmentIds) if (!this.core.isPending(id) && this.lastCarrier.get(id) === seq) this.lastCarrier.delete(id);
  }
}

// ------------------------------------------------------------------ the endpoint

export interface EndpointStatsV2 extends CoreStatsV2, SchedulerStatsV2 {
  feedbackRate: number;
  peerAckDelay: number | null;
  /** The breaker's counters; null on an endpoint that runs none (the null scheduler). */
  breaker: BreakerStats | null;
}

export interface ReliableEndpointV2Options {
  now: number;
  config: Partial<ReliableConfigV2> & Pick<ReliableConfigV2, 'sendWindow' | 'receiveWindow'>;
  start: CoreStart;
  receiver: 'server' | 'client';
  flushIntervalMs?: number;
}

/** A ReliableCoreV2 driven by its scheduler: the reliability layer of one v2 connection. */
export class ReliableEndpointV2 {
  readonly core: ReliableCoreV2;
  private readonly scheduler: PacketSchedulerV2;
  private readonly breaker: Breaker | null;
  private readonly receiver: 'server' | 'client';
  private readonly transportSecured: boolean;
  private feedbackRate = 0;
  private peerAckDelay: number | null = null;
  private lastFeedback = { ecn: -Infinity, ackDelay: -Infinity };

  constructor(o: ReliableEndpointV2Options) {
    this.core = new ReliableCoreV2(o.config, o.start);
    this.receiver = o.receiver;
    this.transportSecured = this.core.config.profile === 1;
    if ((o as { scheduler?: unknown }).scheduler === 'null') throw new ConfigError('scheduler', 'not_for_production', 'the null scheduler needs the test seam');
    if (testHooksOf(o).nullScheduler === true) {
      this.breaker = null;
      this.scheduler = new NullSchedulerV2(o.now);
    } else {
      const hooks = testHooksOf(o);
      const inner = new SchedulerV2(this.core, attachTestHooks(o.flushIntervalMs === undefined ? {} : { flushIntervalMs: o.flushIntervalMs }, hooks), o.now);
      this.breaker = hooks.breaker === false ? null : new Breaker(inner, this.core, o.now, attachTestHooks({}, hooks));
      this.scheduler = this.breaker ?? inner;
    }
  }

  /** While the floor holds a pending State is paused and resync's clocks are suspended (C6v2). */
  get onFloor(): boolean {
    return this.breaker?.floor ?? false;
  }

  /** Whether an unreliable message is still queued unsent (C13's `unreliable_queued`): on the floor it waits for the next floor packet. */
  get unreliableQueued(): boolean {
    for (const _ of this.core.queuedUnreliable()) return true;
    return false;
  }

  get stats(): EndpointStatsV2 {
    return { ...this.core.stats, ...this.scheduler.stats, feedbackRate: this.feedbackRate, peerAckDelay: this.peerAckDelay, breaker: this.breaker?.breakerStats ?? null };
  }

  sendReliable(payload: Uint8Array): number {
    return this.core.sendReliable(payload);
  }

  sendUnreliable(payload: Uint8Array): number {
    return this.core.sendUnreliable(payload);
  }

  pollPacket(now: number, limits?: PollLimits): Uint8Array | null {
    return this.scheduler.pollPacket(now, limits);
  }

  /** Whether the last poll held something back only because of limits.maxBodyBytes (S13: counted). */
  get heldByBodyLimit(): boolean {
    return this.scheduler.heldByBodyLimit;
  }

  nextDeadline(): number | null {
    return this.scheduler.nextDeadline();
  }

  /** A padded path frame, at the next counter (P.6 S12). Throws WriteErrorV2. */
  writePathPacket(now: number, frame: { pathChallenge: Uint8Array } | { pathResponse: Uint8Array }): WrittenPacket {
    const written = this.core.writePacket({ fragmentIds: [], tickets: [], ...frame, pad: true });
    this.scheduler.noteWritten(now);
    return written;
  }

  /** A padded ping, a client's first packet on a new path (H.9). Throws WriteErrorV2. */
  writePaddedPing(now: number): WrittenPacket {
    const written = this.core.writePacket({ fragmentIds: [], tickets: [], ping: true, pad: true });
    this.scheduler.noteWritten(now);
    return written;
  }

  /** P.7 steps 10–14. Throws PollErrorV2 for a bad `now`, before anything changes. */
  receive(plain: Uint8Array, now: number, ctx: { counter: number; newest: boolean; datagramBytes: number }): ReceiveResultV2 {
    this.scheduler.checkNow(now);
    const result = this.core.receive(plain, { ...ctx, receiver: this.receiver, transportSecured: this.transportSecured });
    if (result.disposition === 'accept') {
      // P.5: a feedback extension received more than once in 100 ms is applied and counted.
      if (result.ackDelay !== null) {
        this.peerAckDelay = result.ackDelay;
        if (now < this.lastFeedback.ackDelay + FEEDBACK_MS) this.feedbackRate++;
        this.lastFeedback.ackDelay = now;
      }
      if (result.ecnApplied !== null) {
        if (now < this.lastFeedback.ecn + FEEDBACK_MS) this.feedbackRate++;
        this.lastFeedback.ecn = now;
      }
    }
    this.scheduler.onReceive(now, result);
    return result;
  }
}
