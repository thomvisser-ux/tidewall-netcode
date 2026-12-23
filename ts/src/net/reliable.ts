import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { ConfigError, checkNumber, definedOnly, type NumberDomain } from '../core/config.ts';
import { INITIAL_RTO_MS, RttEstimator } from '../time/clock.ts';

/**
 * Selective reliability over unreliable datagrams (the "ack bitfield" design), PROTOCOL
 * §Reliability layer, split along the CONTRACTS C6 seam:
 *
 *  - ReliableCore is normative and takes no time. It owns the sequence and ack state, the sent
 *    ledger, the fragment store (chunks fixed at submission), the unreliable queue (messages
 *    named by ticket) and reassembly. writePacket(plan) writes the whole Data plaintext from its
 *    own state, so S1–S6 and S10 hold by construction whatever a scheduler asks for; receive()
 *    is PROTOCOL Data steps 8–12.
 *  - Scheduler is implementation-defined (PROTOCOL §Conformance scope). It owns every clock:
 *    when to send, which fragments and messages a packet carries, RTT and the RTO, the in-flight
 *    limit and the flush rule. It never builds bytes; it hands the core a plan.
 *  - ReliableEndpoint joins the two for NetServer and NetClient.
 *
 * Every packet carries its 16-bit seq, an ack of the newest accepted remote seq and a 32-bit
 * field acknowledging the 32 before it, so each acknowledgement rides in about 33 packets.
 * Unreliable messages are sent once and superseded; reliable messages are fragments that are
 * retransmitted until a packet carrying them is acknowledged, and then released.
 *
 * Packet: u16 seq | u16 ack | u32 ackBits | message*
 * Message: u8 kind (0 unreliable, 1 fragment, 2 final fragment) | [varU id] | varBytes
 */

/** The reliability header: u16 seq, u16 ack, u32 ackBits. */
export const DATA_HEADER_BYTES = 8;
/** PROTOCOL §Sizes: MAX_DATAGRAM (1200) less the sealed overhead (25). */
export const MAX_DATA_PLAINTEXT = 1175;
/** The Data body limit, enforced on the whole body at Data step 8 (never per message, RX3). */
export const MAX_DATA_BODY = MAX_DATA_PLAINTEXT - DATA_HEADER_BYTES;
/** Fragment ids at or beyond nextExpected + this are FATAL (S5 keeps a conforming sender below it). */
export const FRAGMENT_WINDOW = 1024;
/**
 * The chunk size: the largest chunk a fragment carries alone in a body whatever its id
 * (1167 − kind − a 5-byte id − a 2-byte length). The scenarios' F uses the same 1159.
 */
export const CHUNK_BYTES = 1159;
/** The largest unreliable payload a body carries (1167 − kind − a 2-byte length). */
export const MAX_UNRELIABLE_BYTES = MAX_DATA_BODY - 3;
/** RX2's minimum send history. */
export const MIN_SEND_HISTORY = 256;
/** The longest useful send history (Rust MAX_SEND_HISTORY): S2 keeps unacknowledged seqs within 2^15 of `acked`. */
export const MAX_SEND_HISTORY = 1 << 15;
/** PROTOCOL §Sizes: no per-direction maximum exceeds 1 MiB; it is the server → client maximum. */
export const MAX_MESSAGE_LIMIT = 1 << 20;
/** PROTOCOL §Sizes: the client → server maximum unless the session declares one. */
export const DEFAULT_CLIENT_TO_SERVER_MAX = 16 * 1024;

/** Validates a session's declared client → server maximum (an integer in [0, 1 MiB]). */
export function checkClientToServerMax(declared: number): number {
  return checkNumber(declared, 'maxClientToServer', { min: 0, max: MAX_MESSAGE_LIMIT, integer: true, aboveMaximum: 'maximum_too_large' });
}
/**
 * The largest queue bound (C-E15; Rust MAX_QUEUE_BYTES and QueueTooLarge). A local limit, not
 * conformance: Rust reserves every queue byte at construction (C-E16), and the TS reference
 * refuses the same bounds.
 */
export const MAX_QUEUE_BYTES = 1 << 30;
/** S3: fragment ids are u32 and never wrap. */
const MAX_FRAGMENT_ID = 0xffffffff;
/** S2: no seq 2^15 or more above `acked`. */
const SEND_LIMIT = 0x8000;
const KIND_UNRELIABLE = 0;
const KIND_FRAGMENT = 1;
const KIND_FINAL = 2;

// ------------------------------------------------------------------ configuration and errors

/** CONTRACTS C6 Config. */
export interface ReliableConfig {
  /** This endpoint's send direction's maximum reliable message (S6), at most 1 MiB. */
  maxSendMessage: number;
  /**
   * The receive direction's maximum reliable message, declared for the session (PROTOCOL
   * §Sizes), at most 1 MiB. The only configuration a receive-path result depends on (RX3).
   */
  maxReceiveMessage: number;
  /** Sent packets whose acknowledgements are acted on (RX2); in [256, 2^15]. */
  sendHistory: number;
  /**
   * The reliable queue's bound: messages submitted and not yet acknowledged, each charged its
   * length + 1, so the count of queued messages (empty ones included) is bounded too. At least
   * maxSendMessage + 1, so a message of the send maximum fits an empty queue, and at most 2^30
   * (C-E15).
   */
  reliableQueueBytes: number;
  /** The unreliable queue's bound: messages queued and not yet sent or dropped, each charged its length + 1. At most 2^30; a small bound is legal (C-E15). */
  unreliableQueueBytes: number;
}

export const DEFAULT_RELIABLE_CONFIG: Readonly<ReliableConfig> = {
  maxSendMessage: MAX_MESSAGE_LIMIT,
  maxReceiveMessage: MAX_MESSAGE_LIMIT,
  sendHistory: MIN_SEND_HISTORY,
  reliableQueueBytes: 2 << 20, // C-E15: 2 MiB, as Rust's DEFAULT_RELIABLE_QUEUE_BYTES
  unreliableQueueBytes: 64 << 10,
};

/** A configuration value outside its domain; raised by constructors only. The shared ConfigError. */
export const ReliableConfigError = ConfigError;
export type ReliableConfigError = ConfigError;

export type SendErrorCode = 'too_large' | 'backpressure' | 'ids_exhausted' | 'unknown_connection' | 'not_connected';

/**
 * A refused submission; nothing was queued. `too_large`: over the direction's maximum (S6),
 * or an unreliable message that no packet can carry. `backpressure`: the queue's byte bound.
 * `ids_exhausted`: the message would need a fragment id above 2^32 − 1 (S3), and the caller
 * must close the connection.
 */
export class SendError extends Error {
  override name = 'SendError';
  readonly code: SendErrorCode;

  constructor(code: SendErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type WriteErrorCode = 'send_limit' | 'invalid_plan';

/**
 * A refused writePacket; nothing was written and no state changed. `send_limit`: the next seq
 * would be 2^15 or more above `acked` (S2), and the caller must close the connection.
 * `invalid_plan`: a fragment outside S5's window, an unknown or released fragment, a fragment id
 * or a ticket named twice (C-E22), a ticket not queued, or more than 1175 plaintext bytes — a
 * scheduler defect.
 */
export class WriteError extends Error {
  override name = 'WriteError';
  readonly code: WriteErrorCode;

  constructor(code: WriteErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

export type PollErrorCode = 'backward_time' | 'time_overflow' | WriteErrorCode;

/**
 * A refused pollPacket (or a refused `now` on receive); no state changed. `backward_time`: a
 * `now` lower than one already supplied (C2). `time_overflow`: a `now` that is not a finite
 * number. `send_limit` and `invalid_plan` pass up from writePacket; either way the caller
 * closes the connection.
 */
export class PollError extends Error {
  override name = 'PollError';
  readonly code: PollErrorCode;

  constructor(code: PollErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

function resolveConfig(partial: Partial<ReliableConfig>): ReliableConfig {
  const c = { ...DEFAULT_RELIABLE_CONFIG, ...definedOnly(partial) };
  // The reasons above a maximum (and under the history's minimum) are Rust's ConfigError variants.
  const intIn = (field: keyof ReliableConfig, lo: number, hi: number, reasons: Pick<NumberDomain, 'belowMinimum' | 'aboveMaximum'>): void => {
    checkNumber(c[field], field, { min: lo, max: hi, integer: true, ...reasons });
  };
  intIn('maxSendMessage', 0, MAX_MESSAGE_LIMIT, { aboveMaximum: 'maximum_too_large' });
  intIn('maxReceiveMessage', 0, MAX_MESSAGE_LIMIT, { aboveMaximum: 'maximum_too_large' });
  intIn('sendHistory', MIN_SEND_HISTORY, MAX_SEND_HISTORY, { belowMinimum: 'send_history_too_small', aboveMaximum: 'send_history_too_large' });
  intIn('reliableQueueBytes', 0, MAX_QUEUE_BYTES, { aboveMaximum: 'queue_too_large' });
  intIn('unreliableQueueBytes', 0, MAX_QUEUE_BYTES, { aboveMaximum: 'queue_too_large' });
  // C-E15 (Rust QueueBelowMaxMessage): a smaller reliable queue answers every send of the
  // maximum with backpressure even when empty.
  if (c.reliableQueueBytes < c.maxSendMessage + 1) {
    throw new ReliableConfigError('reliableQueueBytes', 'queue_below_max_message', `${c.reliableQueueBytes} is below maxSendMessage + 1 (${c.maxSendMessage + 1})`);
  }
  return c;
}

// ------------------------------------------------------------------ wire decode (steps 8 and 10)

/** A message delivered by an accepted packet: an owned copy, never a view of the datagram. */
export interface Delivery {
  reliable: boolean;
  bytes: Uint8Array;
}

/** Why a Data plaintext was FATAL (PROTOCOL Data steps 8, 10 and 11). */
export type FatalReason =
  | 'size' // step 8: under the 8-byte header, or a body over 1167 bytes
  | 'malformed' // step 10: an unknown kind, truncation, or an empty non-final chunk
  | 'ack_never_sent' // step 11: the newest packet acknowledges a seq never sent
  | 'fragment_out_of_window' // step 11: an id at or beyond nextExpected + 1024
  | 'conflicting_duplicate' // step 11, RX1
  | 'message_too_large'; // step 11: the message being assembled exceeds the maximum

/**
 * The disposition of one authenticated Data plaintext. Any result other than ACCEPT changed
 * nothing in the reliability state. On ACCEPT, `acknowledged` lists the local seqs newly
 * acknowledged among the send history, ascending, and `ackNamed` is the seq the processed ack
 * names (null when the packet was not the newest, or the ack names nothing).
 */
export type ReceiveResult =
  | { disposition: 'accept'; deliveries: Delivery[]; acknowledged: number[]; ackNamed: number | null }
  | { disposition: 'ignore_after_auth'; reason: 'duplicate' | 'stale' }
  | { disposition: 'fatal'; reason: FatalReason; detail: string };

export interface ReliableHeader {
  seq: number;
  ack: number;
  ackBits: number;
}

export type BodyMessage =
  | { kind: 'unreliable'; bytes: Uint8Array }
  | { kind: 'fragment'; id: number; bytes: Uint8Array; final: boolean };

/**
 * Data step 8: at least the 8-byte header, and a body of at most 1167 bytes. Throws ProtocolError.
 * The limit is a protocol constant, so no local option can change a receive result (RX3).
 */
export function readReliableHeader(plaintext: Uint8Array): ReliableHeader {
  if (plaintext.length < DATA_HEADER_BYTES) throw new ProtocolError(`Data plaintext of ${plaintext.length} bytes has no reliability header`);
  if (plaintext.length - DATA_HEADER_BYTES > MAX_DATA_BODY) {
    throw new ProtocolError(`Data body of ${plaintext.length - DATA_HEADER_BYTES} bytes exceeds ${MAX_DATA_BODY}`);
  }
  const r = new ByteReader(plaintext);
  return { seq: r.u16(), ack: r.u16(), ackBits: r.u32() };
}

/**
 * Data step 10: the messages after the header, until the plaintext ends. A kind other than 0–2,
 * truncation, and a non-final fragment with an empty chunk are ProtocolErrors. A message's
 * length is bounded only by the bytes remaining. The returned byte fields are views.
 */
export function parseReliableBody(plaintext: Uint8Array): BodyMessage[] {
  const r = new ByteReader(plaintext.subarray(DATA_HEADER_BYTES));
  const out: BodyMessage[] = [];
  while (r.remaining > 0) {
    const kind = r.u8();
    if (kind === KIND_UNRELIABLE) {
      out.push({ kind: 'unreliable', bytes: r.varBytes(r.remaining) });
    } else if (kind === KIND_FRAGMENT || kind === KIND_FINAL) {
      const id = r.varU();
      const bytes = r.varBytes(r.remaining);
      if (kind === KIND_FRAGMENT && bytes.length === 0) throw new ProtocolError(`fragment ${id} is non-final and empty`);
      out.push({ kind: 'fragment', id, bytes, final: kind === KIND_FINAL });
    } else {
      throw new ProtocolError(`reserved message kind ${kind}`);
    }
  }
  return out;
}

/** Data steps 8 and 10 together, the stateless decode (C9 0x0B). Throws ProtocolError. */
export function decodeReliablePacket(plaintext: Uint8Array): ReliableHeader & { messages: BodyMessage[] } {
  return { ...readReliableHeader(plaintext), messages: parseReliableBody(plaintext) };
}

/** a − b over the 16-bit sequence ring, in [−32768, 32767]; a difference of 0x8000 is −32768. */
export function seqDiff(a: number, b: number): number {
  const d = (a - b) & 0xffff;
  return d >= 0x8000 ? d - 0x10000 : d;
}

function varUSize(v: number): number {
  return v < 0x80 ? 1 : v < 0x4000 ? 2 : v < 0x200000 ? 3 : v < 0x10000000 ? 4 : 5;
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

// ------------------------------------------------------------------ core

/** A packet plan: the fragments and queued unreliable messages (by ticket) one packet carries. */
export interface PacketPlan {
  fragmentIds: readonly number[];
  tickets: readonly number[];
}

interface OutFragment {
  /** A view into the submission's private copy, fixed when the message was submitted (S4). */
  bytes: Uint8Array;
  final: boolean;
  /** kind + varU id + varU length + chunk. */
  wireBytes: number;
  /** Its share of the queue charge: the chunk, plus the message's extra byte on the final fragment. */
  charge: number;
}

/** The queue charge of one message: its length + 1, so empty messages count too. */
function queueCharge(length: number): number {
  return length + 1;
}

interface LedgerEntry {
  seq: number;
  fragmentIds: readonly number[];
  acked: boolean;
}

export interface CoreStats {
  packetsSent: number;
  packetsReceived: number;
  packetsDuplicate: number;
  packetsStale: number;
  bytesSent: number;
  bytesReceived: number;
  unreliableDropped: number;
  pendingFragments: number;
  reliableQueuedBytes: number;
  unreliableQueuedBytes: number;
}

/**
 * A receiver trace's initial state (CONTRACTS C8): local seqs 1..acked acknowledged, seqs in
 * (acked, n] unacknowledged and fragment-free, no fragment stored or queued in either direction,
 * no message being assembled.
 */
export interface CoreInitialState {
  n: number;
  acked: number;
  hasRemote: boolean;
  remoteSeq: number;
  bits: number;
  nextExpected: number;
}

function checkInitialState(i: CoreInitialState): void {
  const int = (v: number, lo: number, hi: number, what: string): void => {
    if (!Number.isSafeInteger(v) || v < lo || v > hi) throw new ProtocolError(`initial state: ${what} ${v} is not in [${lo}, ${hi}]`);
  };
  int(i.n, 0, 2 ** 52 - 1, 'n');
  int(i.acked, 0, i.n, 'acked');
  if (i.n - i.acked >= SEND_LIMIT) throw new ProtocolError(`initial state: n − acked = ${i.n - i.acked} is not below 2^15 (S2)`);
  int(i.remoteSeq, 0, 0xffff, 'remoteSeq');
  int(i.bits, 0, 0xffffffff, 'bits');
  int(i.nextExpected, 0, 2 ** 32, 'nextExpected');
  if (!i.hasRemote && (i.remoteSeq !== 0 || i.bits !== 0)) throw new ProtocolError('initial state: remoteSeq and bits must be 0 without a remote');
  if (!i.hasRemote && (i.acked > 0 || i.nextExpected > 0)) throw new ProtocolError('initial state: acked or nextExpected above 0 needs a remote');
}

/** Test-only starting state; production code never passes it. */
export interface CoreTestState {
  /** The next fragment id to assign, so S3's limit is reachable in a test. */
  nextFragmentId?: number;
}

/**
 * The CONTRACTS C6 core. It takes no time and draws no entropy. writePacket and receive are
 * atomic: on any refusal, and on any receive result other than ACCEPT, nothing changes.
 */
export class ReliableCore {
  readonly config: Readonly<ReliableConfig>;

  // Send state (§Sequence model). n is the packets sent, and so the newest unwrapped seq.
  private n = 0;
  private acked = 0;
  /** The sent ledger, indexed by seq mod sendHistory; an entry is live while its seq matches. */
  private readonly ledger: (LedgerEntry | undefined)[];

  // Reliable stream, send side. The store holds every unreleased fragment, in id order.
  private nextId = 0;
  private readonly store = new Map<number, OutFragment>();
  private reliableBytes = 0;

  // Unreliable queue, in ticket order.
  private nextTicket = 0;
  private readonly unreliable = new Map<number, Uint8Array>();
  private unreliableBytes = 0;

  // Receive state.
  private hasRemote = false;
  private remoteSeq = 0;
  private receivedBits = 0;
  private nextExpectedId = 0;
  /** Received fragments with nextExpected ≤ id < nextExpected + 1024, awaiting their predecessors. */
  private readonly inFragments = new Map<number, { bytes: Uint8Array; final: boolean }>();
  private assembling: Uint8Array[] = [];
  private assemblingBytes = 0;

  private readonly counters = {
    packetsSent: 0,
    packetsReceived: 0,
    packetsDuplicate: 0,
    packetsStale: 0,
    bytesSent: 0,
    bytesReceived: 0,
    unreliableDropped: 0,
  };

  constructor(config: Partial<ReliableConfig> = {}, testState: CoreTestState = {}) {
    this.config = resolveConfig(config);
    this.ledger = new Array<LedgerEntry | undefined>(this.config.sendHistory);
    if (testState.nextFragmentId !== undefined) {
      const id = testState.nextFragmentId;
      this.nextId = checkNumber(id, 'nextFragmentId', { min: 0, max: MAX_FRAGMENT_ID + 1, integer: true });
    }
  }

  /**
   * Test only (C8 receiver traces, C9 0x0D): a core in the given initial state. Throws
   * ProtocolError for a state C8 calls invalid, which a trace harness reports as a reject.
   */
  static fromInitialState(config: Partial<ReliableConfig>, init: CoreInitialState): ReliableCore {
    checkInitialState(init);
    const core = new ReliableCore(config);
    core.n = init.n;
    core.acked = init.acked;
    core.hasRemote = init.hasRemote;
    core.remoteSeq = init.remoteSeq;
    core.receivedBits = init.bits >>> 0;
    core.nextExpectedId = init.nextExpected;
    const history = core.ledger.length;
    for (let seq = Math.max(1, init.n - history + 1); seq <= init.n; seq++) {
      core.ledger[seq % history] = { seq, fragmentIds: [], acked: seq <= init.acked };
    }
    return core;
  }

  /** Test only: the next fragment id to assign, so S3's limit is reachable on a live connection. */
  testOnlySetNextFragmentId(id: number): void {
    this.nextId = checkNumber(id, 'nextFragmentId', { min: this.nextId, max: MAX_FRAGMENT_ID + 1, integer: true });
  }

  /** Test only: drops a fragment as if released, so a scheduler's plan naming it is refused (invalid_plan). */
  testOnlyForget(id: number): void {
    const f = this.store.get(id);
    if (f === undefined) return;
    this.store.delete(id);
    this.reliableBytes -= f.charge;
  }

  get stats(): CoreStats {
    return {
      ...this.counters,
      pendingFragments: this.store.size,
      reliableQueuedBytes: this.reliableBytes,
      unreliableQueuedBytes: this.unreliableBytes,
    };
  }

  // --- read-only views for a scheduler

  /** Packets sent: the newest unwrapped local seq. */
  get sendCount(): number {
    return this.n;
  }

  /** The next fragment id to be assigned; ids below it have been submitted. */
  get nextFragmentId(): number {
    return this.nextId;
  }

  /** S5's base: the lowest unacknowledged fragment id (the next to assign when none is pending). */
  get lowestPendingId(): number {
    for (const id of this.store.keys()) return id;
    return this.nextId;
  }

  /** Whether fragment `id` is submitted and not yet released by an acknowledgement. */
  isPending(id: number): boolean {
    return this.store.has(id);
  }

  /** The bytes fragment `id` takes in a body, or undefined once released. */
  fragmentWireBytes(id: number): number | undefined {
    return this.store.get(id)?.wireBytes;
  }

  /** Queued unreliable messages as [ticket, bytes in a body], in ticket order. */
  *queuedUnreliable(): IterableIterator<[number, number]> {
    for (const [ticket, payload] of this.unreliable) yield [ticket, 1 + varUSize(payload.length) + payload.length];
  }

  /** The highest ticket queued, or null when the queue is empty. */
  get highestQueuedTicket(): number | null {
    let last: number | null = null;
    for (const ticket of this.unreliable.keys()) last = ticket;
    return last;
  }

  /** The ack and ackBits the next packet would carry (S10), without writing one. */
  ackState(): { ack: number; ackBits: number } {
    return { ack: this.remoteSeq, ackBits: this.receivedBits };
  }

  // --- submission

  /**
   * Queues an unreliable message and returns its ticket, assigned in submission order and never
   * reused. The payload is copied. Throws SendError (too_large, backpressure).
   */
  sendUnreliable(payload: Uint8Array): number {
    if (payload.length > MAX_UNRELIABLE_BYTES) throw new SendError('too_large', `unreliable message of ${payload.length} bytes exceeds ${MAX_UNRELIABLE_BYTES}`);
    if (this.unreliableBytes + queueCharge(payload.length) > this.config.unreliableQueueBytes) {
      throw new SendError('backpressure', `unreliable queue holds ${this.unreliableBytes} of ${this.config.unreliableQueueBytes} bytes`);
    }
    const ticket = this.nextTicket++;
    this.unreliable.set(ticket, payload.slice());
    this.unreliableBytes += queueCharge(payload.length);
    return ticket;
  }

  /** Drops every queued unreliable message whose ticket is at most `ticket`, counting each. */
  dropUnreliableThrough(ticket: number): void {
    for (const [t, payload] of this.unreliable) {
      if (t > ticket) break;
      this.unreliable.delete(t);
      this.unreliableBytes -= queueCharge(payload.length);
      this.counters.unreliableDropped++;
    }
  }

  /**
   * Queues a reliable message and returns its id, the id of its first fragment. The payload is
   * copied and cut into chunks now, so every transmission of an id is byte-identical (S4); the
   * ids are consecutive, only the last chunk is final, and only an empty message has an empty
   * chunk (S3). Throws SendError (too_large, ids_exhausted, backpressure).
   */
  sendReliable(payload: Uint8Array): number {
    const length = payload.length;
    if (length > this.config.maxSendMessage) throw new SendError('too_large', `reliable message of ${length} bytes exceeds ${this.config.maxSendMessage}`);
    const count = Math.max(1, Math.ceil(length / CHUNK_BYTES));
    const first = this.nextId;
    if (first + count - 1 > MAX_FRAGMENT_ID) throw new SendError('ids_exhausted', `fragment ids ${first}..${first + count - 1} pass 2^32 − 1`);
    if (this.reliableBytes + queueCharge(length) > this.config.reliableQueueBytes) {
      throw new SendError('backpressure', `reliable queue holds ${this.reliableBytes} of ${this.config.reliableQueueBytes} bytes`);
    }
    const copy = payload.slice();
    for (let i = 0; i < count; i++) {
      const id = first + i;
      const bytes = copy.subarray(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES);
      const final = i === count - 1;
      this.store.set(id, { bytes, final, wireBytes: 1 + varUSize(id) + varUSize(bytes.length) + bytes.length, charge: bytes.length + (final ? 1 : 0) });
    }
    this.nextId = first + count;
    this.reliableBytes += queueCharge(length);
    return first;
  }

  // --- writing

  /**
   * Writes the next Data plaintext: seq n + 1, the receive state as ack and ackBits (S10), then
   * the plan's unreliable messages and fragments in plan order. Throws WriteError (send_limit,
   * invalid_plan) with nothing written and no state changed.
   */
  writePacket(plan: PacketPlan): { seq: number; bytes: Uint8Array } {
    const seq = this.n + 1;
    if (seq - this.acked >= SEND_LIMIT) throw new WriteError('send_limit', `seq ${seq} is 2^15 or more above acked ${this.acked}`);
    let size = DATA_HEADER_BYTES;
    const tickets = new Set<number>();
    for (const t of plan.tickets) {
      const payload = this.unreliable.get(t);
      if (payload === undefined || tickets.has(t)) throw new WriteError('invalid_plan', `ticket ${t} is not queued`);
      tickets.add(t);
      size += 1 + varUSize(payload.length) + payload.length;
    }
    const windowEnd = this.lowestPendingId + FRAGMENT_WINDOW;
    const ids = new Set<number>();
    for (const id of plan.fragmentIds) {
      // C-E22, as Rust's plan_len: a fragment id named twice in one plan is InvalidPlan.
      if (ids.has(id)) throw new WriteError('invalid_plan', `fragment ${id} is named twice in the plan`);
      ids.add(id);
      const f = this.store.get(id);
      if (f === undefined) throw new WriteError('invalid_plan', `fragment ${id} is unknown or released`);
      if (id >= windowEnd) throw new WriteError('invalid_plan', `fragment ${id} is outside S5's window, below ${windowEnd}`);
      size += f.wireBytes;
    }
    if (size > MAX_DATA_PLAINTEXT) throw new WriteError('invalid_plan', `the plan needs ${size} plaintext bytes, over ${MAX_DATA_PLAINTEXT}`);

    const w = new ByteWriter(size).u16(seq & 0xffff).u16(this.remoteSeq).u32(this.receivedBits);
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
    const bytes = w.finish();
    this.n = seq;
    this.ledger[seq % this.ledger.length] = { seq, fragmentIds: [...plan.fragmentIds], acked: false };
    this.counters.packetsSent++;
    this.counters.bytesSent += bytes.length;
    return { seq, bytes };
  }

  // --- receiving

  /**
   * Data steps 8–12 for one authenticated Data plaintext. Every check runs before anything
   * changes, so a FATAL or IGNORE-AFTER-AUTH result leaves the reliability state untouched.
   */
  receive(plaintext: Uint8Array): ReceiveResult {
    // Step 8.
    let header: ReliableHeader;
    try {
      header = readReliableHeader(plaintext);
    } catch (e) {
      if (e instanceof ProtocolError) return { disposition: 'fatal', reason: 'size', detail: e.message };
      throw e;
    }
    const { seq, ack, ackBits } = header;

    // Step 9: a duplicate or stale seq. The body is not parsed and its acks are not processed.
    let diff = 0;
    if (this.hasRemote) {
      diff = seqDiff(seq, this.remoteSeq);
      if (diff === 0 || diff < -32 || (diff < 0 && (this.receivedBits & (1 << (-diff - 1))) !== 0)) {
        if (diff < -32) this.counters.packetsStale++;
        else this.counters.packetsDuplicate++;
        return { disposition: 'ignore_after_auth', reason: diff < -32 ? 'stale' : 'duplicate' };
      }
    }
    const newest = !this.hasRemote || diff > 0;

    // Step 10.
    let messages: BodyMessage[];
    try {
      messages = parseReliableBody(plaintext);
    } catch (e) {
      if (e instanceof ProtocolError) return { disposition: 'fatal', reason: 'malformed', detail: e.message };
      throw e;
    }

    // Step 11: validate against the current state, before anything changes. Only the newest
    // packet's acks are processed (§Sequence model): that is what bounds an ack's unwrapped
    // value by S2, whatever the loss, reordering and send rate.
    const back = newest ? seqDiff(this.n & 0xffff, ack) : 0;
    if (newest && back < 0) return { disposition: 'fatal', reason: 'ack_never_sent', detail: `ack ${ack} with ${this.n} packets sent` };
    const next = this.nextExpectedId;
    const arriving = new Map<number, { bytes: Uint8Array; final: boolean }>();
    for (const m of messages) {
      if (m.kind !== 'fragment' || m.id < next) continue; // a delivered id: skipped, never compared (RX1)
      if (m.id >= next + FRAGMENT_WINDOW) {
        return { disposition: 'fatal', reason: 'fragment_out_of_window', detail: `fragment ${m.id} with nextExpected ${next}` };
      }
      const prior = arriving.get(m.id) ?? this.inFragments.get(m.id);
      if (prior === undefined) arriving.set(m.id, { bytes: m.bytes, final: m.final });
      else if (prior.final !== m.final || !sameBytes(prior.bytes, m.bytes)) {
        return { disposition: 'fatal', reason: 'conflicting_duplicate', detail: `fragment ${m.id} differs from its earlier copy` };
      }
    }
    // Walk the fragments that become contiguous, as delivery will, and judge the maximum as each
    // one is appended, whether or not the message's final fragment has arrived.
    let assembled = this.assemblingBytes;
    for (let id = next; ; id++) {
      const f = this.inFragments.get(id) ?? arriving.get(id);
      if (f === undefined) break;
      assembled += f.bytes.length;
      if (assembled > this.config.maxReceiveMessage) {
        return { disposition: 'fatal', reason: 'message_too_large', detail: `reliable message exceeds ${this.config.maxReceiveMessage} bytes` };
      }
      if (f.final) assembled = 0;
    }

    // Step 12: ACCEPT.
    const named = this.n - back;
    const acknowledged = newest ? this.processAcks(named, ackBits) : [];
    this.counters.packetsReceived++;
    this.counters.bytesReceived += plaintext.length;
    if (!this.hasRemote) {
      this.hasRemote = true;
      this.remoteSeq = seq;
      this.receivedBits = 0;
    } else if (diff > 0) {
      const shifted = diff >= 32 ? 0 : this.receivedBits << diff;
      this.receivedBits = (diff > 32 ? 0 : shifted | (1 << (diff - 1))) >>> 0;
      this.remoteSeq = seq;
    } else {
      this.receivedBits = (this.receivedBits | (1 << (-diff - 1))) >>> 0;
    }

    for (const [id, f] of arriving) this.inFragments.set(id, { bytes: f.bytes.slice(), final: f.final });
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
    for (const m of messages) if (m.kind === 'unreliable') deliveries.push({ reliable: false, bytes: m.bytes.slice() });
    return { disposition: 'accept', deliveries, acknowledged, ackNamed: newest && named >= 1 ? named : null };
  }

  /**
   * Processes the newest packet's (ack, ackBits), which name local seq `a` and the 32 before it.
   * `acked` follows §Sequence model whatever the seq; packets still in the send history are
   * marked and their fragments released (RX2). Returns the seqs newly acknowledged, ascending.
   */
  private processAcks(a: number, ackBits: number): number[] {
    if (a > this.acked) this.acked = a;
    const newly: number[] = [];
    for (let i = 32; i >= 0; i--) {
      if (i > 0 && (ackBits & (1 << (i - 1))) === 0) continue;
      const s = a - i;
      if (s < 1) continue; // names nothing
      const entry = this.ledger[s % this.ledger.length];
      if (entry === undefined || entry.seq !== s || entry.acked) continue;
      entry.acked = true;
      newly.push(s);
      for (const id of entry.fragmentIds) {
        const f = this.store.get(id);
        if (f === undefined) continue; // released by an earlier carrier's acknowledgement
        this.store.delete(id);
        this.reliableBytes -= f.charge;
      }
    }
    return newly;
  }
}

// ------------------------------------------------------------------ scheduler

/** The longest flush interval: an hour, far beyond any useful cadence. */
const MAX_FLUSH_INTERVAL_MS = 3_600_000;

/** S7: a packet at least every 100 ms, and within 100 ms of receiving a Data packet. */
const KEEPALIVE_MS = 100;
/**
 * The grace beyond the RTO before an unacknowledged packet counts as lost: S7 bounds the peer's
 * acknowledgement delay at 100 ms.
 */
const LOSS_GRACE_MS = 100;
/** S7: a packet goes out no later than after receiving this many Data packets. */
const MAX_RECEIVED_BEFORE_REPLY = 16;
/** The in-flight limit, in fragment-carrying packets (C6: at most 128). */
export const MAX_IN_FLIGHT = 128;

/**
 * Test only: a scheduler that breaks one C6 requirement on purpose, so the regression tests and the
 * exit 9 sim can show that they fail it (CONTRACTS C-E8's positive controls). Never in production.
 * no_collapse: no timeout collapse. starve_first: no first transmission while any retransmitted
 * fragment is unacknowledged (retransmissions served to the exclusion of new data).
 * ack_only_ends_collapse: any RTT sample ends the collapse, the behaviour C-E8 removed.
 * hold_when_nothing_due: while collapsed with nothing due, no first transmission either, the wedge
 * C-E31 removed from the Rust scheduler.
 */
export type SchedulerMutant = 'no_collapse' | 'starve_first' | 'ack_only_ends_collapse' | 'hold_when_nothing_due';

export interface SchedulerConfig {
  /** The scheduler's flush interval: when unreliable messages are marked and dropped (C6 flush rule). */
  flushIntervalMs: number;
  /** Test only: see SchedulerMutant. */
  testMutant?: SchedulerMutant;
}

export const DEFAULT_SCHEDULER_CONFIG: Readonly<SchedulerConfig> = { flushIntervalMs: 5 };

export interface SchedulerStats {
  /** The current retransmission timeout, backoff included. */
  rtoMs: number;
  /** RTT samples since the connection began. */
  rttSamples: number;
  /** Retransmission timeouts since the connection began. */
  timeouts: number;
  rttMs: number;
  rttVarMs: number;
  /** Smoothed fraction of sent packets declared lost rather than acknowledged. */
  loss: number;
  /** Fragment-carrying packets neither acknowledged nor declared lost. */
  inFlight: number;
  /** A timeout's collapse holds: one fragment-carrying packet in flight until a fresh RTT sample. */
  collapsed: boolean;
}

interface Unresolved {
  sentAt: number;
  fragmentIds: readonly number[];
}

/**
 * The core/scheduler pull seam (CONTRACTS C6). A scheduler is implementation-defined: it chooses
 * each packet's plan and has the core write it, one packet per pollPacket, so no transmit queue
 * hides inside a connection. Every call that takes a `now` refuses a backward one (PollError).
 */
export interface PacketScheduler {
  readonly stats: SchedulerStats;
  /** Throws PollError for a `now` that is not finite or is lower than one already supplied. */
  checkNow(now: number): void;
  /** Records a receipt the core has judged; call after core.receive, with a checked `now`. */
  onReceive(now: number, result: ReceiveResult): void;
  /** At most one packet due at `now`, written by the core, or null. Throws PollError, changing nothing. */
  pollPacket(now: number): Uint8Array | null;
  /** The earliest `now` at which pollPacket can return a packet, absent receipts and submissions; null for never. */
  nextDeadline(): number | null;
}

/**
 * The null scheduler (test only, CONTRACTS C6): it never writes a Data packet, so the endpoint's
 * send count n stays 0, and it names no deadline. It exists only under the C7 reference policy,
 * for connection traces, where it suspends S7; it is never a production scheduler.
 */
export class NullScheduler implements PacketScheduler {
  private lastNow: number;

  constructor(now: number) {
    if (!Number.isFinite(now)) throw new ReliableConfigError('now', 'not_a_number', `${now} is not a finite time`);
    this.lastNow = now;
  }

  get stats(): SchedulerStats {
    return { rtoMs: INITIAL_RTO_MS, rttSamples: 0, timeouts: 0, rttMs: 0, rttVarMs: 0, loss: 0, inFlight: 0, collapsed: false };
  }

  checkNow(now: number): void {
    // Beyond 2^53 − 1 ms a now cannot be added to without rounding: time_overflow, never a spin.
    if (!Number.isFinite(now) || now > Number.MAX_SAFE_INTEGER) throw new PollError('time_overflow', `now ${now} is not a finite time within 2^53 − 1 ms`);
    if (now < this.lastNow) throw new PollError('backward_time', `now ${now} is before ${this.lastNow}`);
  }

  onReceive(now: number): void {
    this.lastNow = now;
  }

  pollPacket(now: number): null {
    this.checkNow(now);
    this.lastNow = now;
    return null;
  }

  nextDeadline(): null {
    return null;
  }
}

/**
 * The default scheduler. Deterministic given its inputs (the `now` values and the calls it
 * receives); it draws no entropy. Data (unreliable messages, first transmissions and
 * retransmissions) goes out from the start of each flush until a poll finds nothing more to
 * send; S7's obligations go out whenever they fall due.
 *
 * Loss and timeouts. A packet is declared lost only when it is unacknowledged at sentAt + RTO +
 * 100 ms, never by how many packets followed it. A poll that declares lost a packet still
 * carrying an unacknowledged fragment is one retransmission timeout: the RTO doubles (up to
 * 60 s) until a fresh RTT sample recomputes it. A loss is not a timeout when a fragment-carrying
 * packet sent after it has been acknowledged (the path still carries full packets). After a
 * timeout the collapse holds (RFC 5681 §3.1; CONTRACTS C6 as amended by C-E3 and C-E8): no
 * fragment-carrying packet goes out while one is in flight, the one that goes carries the oldest
 * due retransmission, and only the acknowledgement of a fragment-carrying packet sent after the
 * timeout ends it. A sample from an ack-only packet updates the RTO but never ends the collapse,
 * so a timeout during an outage, or on a path that drops only large packets, costs one packet
 * per RTO, not a window.
 */
export class Scheduler implements PacketScheduler {
  private readonly core: ReliableCore;
  private readonly flushInterval: number;
  private readonly emptyWindow: number;
  private readonly rtt = new RttEstimator();

  private lastNow: number;
  private nextFlushAt: number;
  /** A flush is sending data; it closes when a poll finds no data to send. */
  private flushOpen = false;
  /** The highest ticket queued when the current flush started (C6 flush rule). */
  private markedThrough: number | null = null;

  private lastSendAt: number;
  /** When the last empty packet paid for by no receipt went out (the empty-packet rule). */
  private lastFreeEmptyAt = -Infinity;
  private receivedSinceSend = 0;
  private firstReceiptSinceSend: number | null = null;
  /** Receipts at `receiptsAt` not yet spent on an empty packet. */
  private receiptsAt = -Infinity;
  private unspentReceipts = 0;

  /** Every sent packet not yet acknowledged or declared lost, in seq order. */
  private readonly unresolved = new Map<number, Unresolved>();
  private inFlight = 0;
  /** Send times by seq, kept for RTT samples from late acknowledgements. */
  private readonly sentAt: Float64Array;
  private readonly sentSeq: Float64Array;
  /** Whether the packet with that seq carried fragments: only those acknowledgements end a collapse (C-E8). */
  private readonly sentFrag: Uint8Array;
  /** The highest seq of an acknowledged fragment-carrying packet: losses below it are not timeouts (C-E8). */
  private highestAckedFragSeq = 0;
  /** The collapse ends when a fragment-carrying packet with a seq above this is acknowledged. */
  private collapseAfterSeq = 0;
  private readonly mutant: SchedulerMutant | undefined;
  /** starve_first's bookkeeping only: fragments retransmitted at least once. */
  private readonly retransmitted = new Set<number>();
  /** Fragment id → the seq of the latest packet carrying it. */
  private readonly lastCarrier = new Map<number, number>();
  /** Fragments whose latest carrier was declared lost, ascending. */
  private due: number[] = [];
  /** Ids below this have been transmitted at least once. */
  private firstSendCursor = 0;
  private preferRetx = true;
  private recovery = false;
  private lossEstimate = 0;

  constructor(core: ReliableCore, config: Partial<SchedulerConfig>, now: number) {
    const flush = config.flushIntervalMs ?? DEFAULT_SCHEDULER_CONFIG.flushIntervalMs;
    checkNumber(flush, 'flushIntervalMs', { min: 1, max: MAX_FLUSH_INTERVAL_MS, integer: true });
    if (!Number.isFinite(now)) throw new ReliableConfigError('now', 'not_a_number', `${now} is not a finite time`);
    this.core = core;
    this.flushInterval = flush;
    this.emptyWindow = Math.min(flush, KEEPALIVE_MS);
    this.lastNow = now;
    this.nextFlushAt = now;
    // The first poll owes a packet: the server's first Data packet goes out within 100 ms (S7).
    this.lastSendAt = now - KEEPALIVE_MS;
    this.sentAt = new Float64Array(core.config.sendHistory);
    this.sentSeq = new Float64Array(core.config.sendHistory).fill(-1);
    this.sentFrag = new Uint8Array(core.config.sendHistory);
    this.mutant = config.testMutant;
    this.firstSendCursor = core.lowestPendingId;
  }

  get stats(): SchedulerStats {
    return {
      rtoMs: this.rtt.rto,
      rttSamples: this.rtt.samples,
      timeouts: this.rtt.timeouts,
      rttMs: this.rtt.srtt,
      rttVarMs: this.rtt.rttvar,
      loss: this.lossEstimate,
      inFlight: this.inFlight,
      collapsed: this.recovery,
    };
  }

  /** Throws PollError for a `now` that is not finite or is lower than one already supplied. */
  checkNow(now: number): void {
    // Beyond 2^53 − 1 ms a now cannot be added to without rounding: time_overflow, never a spin.
    if (!Number.isFinite(now) || now > Number.MAX_SAFE_INTEGER) throw new PollError('time_overflow', `now ${now} is not a finite time within 2^53 − 1 ms`);
    if (now < this.lastNow) throw new PollError('backward_time', `now ${now} is before ${this.lastNow}`);
  }

  /** Records a receipt the core has judged; call after core.receive, with a checked `now`. */
  onReceive(now: number, result: ReceiveResult): void {
    this.lastNow = now;
    if (result.disposition === 'fatal') return;
    this.receivedSinceSend++;
    if (this.firstReceiptSinceSend === null) this.firstReceiptSinceSend = now;
    if (this.receiptsAt === now) this.unspentReceipts++;
    else {
      this.receiptsAt = now;
      this.unspentReceipts = 1;
    }
    if (result.disposition !== 'accept') return;
    for (const seq of result.acknowledged) {
      const slot = seq % this.sentSeq.length;
      if (this.sentSeq[slot] === seq && this.sentFrag[slot] === 1) {
        if (seq > this.highestAckedFragSeq) this.highestAckedFragSeq = seq;
        // The collapse ends only when a fragment-carrying packet sent after the timeout is acknowledged.
        if (seq > this.collapseAfterSeq) this.recovery = false;
      }
      const p = this.unresolved.get(seq);
      if (p === undefined) continue;
      this.resolve(seq, p);
      this.lossEstimate *= 0.95;
    }
    // The packet the ack names, acknowledged for the first time, is an RTT sample. A packet
    // declared lost and acknowledged late still gives a true sample: its seq was never reused.
    const named = result.ackNamed;
    if (named !== null && result.acknowledged.includes(named) && this.sentSeq[named % this.sentSeq.length] === named) {
      // Any fresh sample updates the RTO and clears the backoff; on its own it never ends the
      // collapse, so a path that carries only small packets gets one probe per RTO (C-E8).
      this.rtt.sample(now - this.sentAt[named % this.sentAt.length]!);
      if (this.mutant === 'ack_only_ends_collapse') this.recovery = false;
    }
  }

  /**
   * Chooses at most one packet to send at `now` and has the core write it. Returns null when
   * nothing is due at `now`. Throws PollError; on any throw no state changed.
   */
  pollPacket(now: number): Uint8Array | null {
    this.checkNow(now);

    // Every decision is computed first and committed only after the core has written the packet,
    // so a refused write (S2's send_limit) leaves the scheduler as it was.
    const lost: number[] = [];
    const newlyDue: number[] = [];
    let timeout = false;
    let lostInFlight = 0;
    const rto = this.rtt.rto;
    for (const [seq, p] of this.unresolved) {
      if (now < p.sentAt + rto + LOSS_GRACE_MS) break; // sentAt rises with seq, so later ones are later
      lost.push(seq);
      if (p.fragmentIds.length > 0) lostInFlight++;
      let carriedPending = false;
      for (const id of p.fragmentIds) {
        if (this.core.isPending(id) && this.lastCarrier.get(id) === seq) {
          newlyDue.push(id);
          carriedPending = true;
        }
      }
      // A loss the RTO declares is a timeout unless a fragment-carrying packet sent after it (this
      // packet is the fragment's last transmission) has been acknowledged: the path still carries
      // full packets, and the loss is isolated (C-E8).
      if (carriedPending && !(this.highestAckedFragSeq > seq)) timeout = true;
    }
    const recoveryNow = this.recovery || timeout;
    const inFlight = this.inFlight - lostInFlight;
    const merged = mergeAscending(this.due, newlyDue);
    const due = merged.filter((id) => this.core.isPending(id));
    const released = merged.filter((id) => !this.core.isPending(id));

    const flushStarts = now >= this.nextFlushAt;
    // The next flush start, computed before anything changes; it must lie after now.
    let nextFlush = this.nextFlushAt;
    if (flushStarts) {
      nextFlush += (Math.floor((now - nextFlush) / this.flushInterval) + 1) * this.flushInterval;
      while (nextFlush <= now) {
        const before = nextFlush;
        nextFlush += this.flushInterval;
        if (nextFlush === before) throw new PollError('time_overflow', `the flush cadence cannot advance past ${now}`);
      }
    }
    const dropThrough = flushStarts ? this.markedThrough : null;
    let markNext: number | null = this.markedThrough;
    if (flushStarts) {
      markNext = null;
      for (const [ticket] of this.core.queuedUnreliable()) if (dropThrough === null || ticket > dropThrough) markNext = ticket;
    }
    const dataOpen = this.flushOpen || flushStarts;

    // Choose the packet.
    const tickets: number[] = [];
    const fragmentIds: number[] = [];
    let carriesRetx = false;
    let firstSent = this.firstSendCursor;
    let budget = MAX_DATA_BODY;
    let bothReady = false;
    let retxLeads = false;
    if (dataOpen) {
      for (const [ticket, size] of this.core.queuedUnreliable()) {
        if (dropThrough !== null && ticket <= dropThrough) continue;
        if (size > budget) break;
        tickets.push(ticket);
        budget -= size;
      }
      // The collapse: while it holds, a fragment-carrying packet goes out only with none in flight.
      const collapsing = recoveryNow && this.mutant !== 'no_collapse';
      const room = inFlight < MAX_IN_FLIGHT && (!collapsing || inFlight === 0);
      const retxOpen = room && due.length > 0;
      const windowEnd = Math.min(this.core.nextFragmentId, this.core.lowestPendingId + FRAGMENT_WINDOW);
      const starved = this.mutant === 'starve_first' && [...this.retransmitted].some((id) => this.core.isPending(id));
      const held = this.mutant === 'hold_when_nothing_due' && collapsing && due.length === 0;
      const firstOpen = room && firstSent < windowEnd && !starved && !held;
      const takeRetx = (): void => {
        for (const id of due) {
          const size = this.core.fragmentWireBytes(id)!; // `due` holds pending ids only
          if (size > budget) break;
          fragmentIds.push(id);
          budget -= size;
          carriesRetx = true;
        }
      };
      const takeFirst = (): void => {
        while (firstSent < windowEnd) {
          const size = this.core.fragmentWireBytes(firstSent)!; // never sent, so never released
          if (size > budget) break;
          fragmentIds.push(firstSent++);
          budget -= size;
        }
      };
      // Neither kind starves the other: when both are ready, packets alternate which leads. During
      // the collapse the one packet allowed carries the oldest due retransmission (C-E3), so a dead
      // path is not fed new fragments; alternation resumes with the next sample.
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

    // With no data to send, S7 may still owe an empty packet (an acknowledgement or keepalive).
    let empty: 'none' | 'paid' | 'free' = 'none';
    if (!hasData) {
      const paid = this.receiptsAt === now && this.unspentReceipts > 0;
      // Each due time is compared in the same form nextDeadline computes it (t + d), so a deadline the
      // scheduler names is due at exactly that time: now − t ≥ d can round below d in floating point.
      const free = now >= this.lastFreeEmptyAt + this.emptyWindow;
      const owed =
        this.receivedSinceSend >= MAX_RECEIVED_BEFORE_REPLY ||
        now >= this.lastSendAt + KEEPALIVE_MS ||
        (this.firstReceiptSinceSend !== null && now >= this.firstReceiptSinceSend + KEEPALIVE_MS);
      const ackAtFlush = this.firstReceiptSinceSend !== null && dataOpen;
      // An S7 obligation always goes out; an acknowledgement at a flush only within the empty-packet rule.
      if (paid && (owed || ackAtFlush)) empty = 'paid';
      else if (free && (owed || ackAtFlush)) empty = 'free';
      else if (owed) empty = 'free';
    }

    let written: { seq: number; bytes: Uint8Array } | null = null;
    if (hasData || empty !== 'none') {
      try {
        written = this.core.writePacket({ fragmentIds, tickets });
      } catch (e) {
        if (e instanceof WriteError) throw new PollError(e.code, e.message);
        throw e;
      }
    }

    // Commit.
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
      // Packets written from this call on are sent after the timeout.
      this.collapseAfterSeq = this.core.sendCount;
    }
    this.flushOpen = dataOpen && hasData;
    if (written === null) return null;

    const seq = written.seq;
    this.sentAt[seq % this.sentAt.length] = now;
    this.sentSeq[seq % this.sentSeq.length] = seq;
    this.sentFrag[seq % this.sentFrag.length] = fragmentIds.length > 0 ? 1 : 0;
    if (this.mutant === 'starve_first' && carriesRetx) for (const id of fragmentIds) this.retransmitted.add(id);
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
    this.lastSendAt = now;
    this.receivedSinceSend = 0;
    this.firstReceiptSinceSend = null;
    if (empty === 'paid') this.unspentReceipts--;
    else if (empty === 'free') this.lastFreeEmptyAt = now;
    return written.bytes;
  }

  /**
   * The earliest `now` at which pollPacket can return a packet if nothing is received or
   * submitted before then: a due S7 obligation, the next flush when it has data or an
   * acknowledgement to send, or the next loss declaration.
   */
  nextDeadline(): number {
    if (this.receivedSinceSend >= MAX_RECEIVED_BEFORE_REPLY) return this.lastNow;
    let at = this.lastSendAt + KEEPALIVE_MS;
    if (this.firstReceiptSinceSend !== null) {
      // The acknowledgement goes out at a flush once the empty-packet rule allows, or at S7's deadline.
      const atFlush = this.flushAtOrAfter(Math.max(this.nextFlushAt, this.lastFreeEmptyAt + this.emptyWindow));
      at = Math.min(at, this.firstReceiptSinceSend + KEEPALIVE_MS, atFlush);
    }
    if (this.hasSendableData()) at = Math.min(at, this.flushOpen ? this.lastNow : this.nextFlushAt);
    for (const [, p] of this.unresolved) {
      // The oldest fragment-carrying packet is the next to be declared lost; its fragments then
      // go out at the next flush.
      if (p.fragmentIds.length === 0) continue;
      at = Math.min(at, this.flushAtOrAfter(p.sentAt + this.rtt.rto + LOSS_GRACE_MS));
      break;
    }
    return Math.max(at, this.lastNow);
  }

  /** The first flush start at or after `t`. */
  private flushAtOrAfter(t: number): number {
    if (t <= this.nextFlushAt) return this.nextFlushAt;
    return this.nextFlushAt + Math.ceil((t - this.nextFlushAt) / this.flushInterval) * this.flushInterval;
  }

  private hasSendableData(): boolean {
    if (this.core.highestQueuedTicket !== null) return true;
    const room = this.inFlight < MAX_IN_FLIGHT && (!this.recovery || this.mutant === 'no_collapse' || this.inFlight === 0);
    if (!room) return false;
    const windowEnd = Math.min(this.core.nextFragmentId, this.core.lowestPendingId + FRAGMENT_WINDOW);
    if (this.firstSendCursor < windowEnd) return true;
    return this.due.some((id) => this.core.isPending(id));
  }

  private resolve(seq: number, p: Unresolved): void {
    this.unresolved.delete(seq);
    if (p.fragmentIds.length === 0) return;
    this.inFlight--;
    // Forget released fragments, so the map holds only what may still need a retransmission.
    for (const id of p.fragmentIds) if (!this.core.isPending(id) && this.lastCarrier.get(id) === seq) this.lastCarrier.delete(id);
  }
}

function mergeAscending(a: readonly number[], b: readonly number[]): number[] {
  if (b.length === 0) return [...a];
  const out = [...a, ...b].sort((x, y) => x - y);
  return out.filter((v, i) => i === 0 || v !== out[i - 1]);
}

// ------------------------------------------------------------------ endpoint

export interface EndpointStats extends CoreStats, SchedulerStats {}

export interface ReliableEndpointOptions {
  /** The connection's start time on the caller's monotonic clock, in milliseconds. */
  now: number;
  config?: Partial<ReliableConfig>;
  flushIntervalMs?: number;
  /** 'default' unless given; 'null' (test only) never sends, for connection traces under the reference policy. */
  scheduler?: 'default' | 'null';
  /** Test only: a deliberately broken default scheduler (SchedulerMutant), for positive controls. */
  testMutant?: SchedulerMutant;
}

/** A ReliableCore driven by the default Scheduler: the reliability layer of one connection. */
export class ReliableEndpoint {
  readonly core: ReliableCore;
  private readonly scheduler: PacketScheduler;

  constructor(o: ReliableEndpointOptions) {
    this.core = new ReliableCore(o.config ?? {});
    this.scheduler =
      o.scheduler === 'null'
        ? new NullScheduler(o.now)
        : new Scheduler(
            this.core,
            { ...(o.flushIntervalMs === undefined ? {} : { flushIntervalMs: o.flushIntervalMs }), ...(o.testMutant === undefined ? {} : { testMutant: o.testMutant }) },
            o.now,
          );
  }

  get stats(): EndpointStats {
    return { ...this.core.stats, ...this.scheduler.stats };
  }

  /** Returns the message id. Throws SendError. */
  sendReliable(payload: Uint8Array): number {
    return this.core.sendReliable(payload);
  }

  /** Returns the ticket. Throws SendError. */
  sendUnreliable(payload: Uint8Array): number {
    return this.core.sendUnreliable(payload);
  }

  /** The next Data plaintext to seal and send at `now`, or null when nothing is due. Throws PollError. */
  pollPacket(now: number): Uint8Array | null {
    return this.scheduler.pollPacket(now);
  }

  /** Null when nothing will ever be due without a receipt or a submission (the null scheduler). */
  nextDeadline(): number | null {
    return this.scheduler.nextDeadline();
  }

  /** Data steps 8–12. Throws PollError for a bad `now`, before anything changes. */
  receive(plaintext: Uint8Array, now: number): ReceiveResult {
    this.scheduler.checkNow(now);
    const result = this.core.receive(plaintext);
    this.scheduler.onReceive(now, result);
    return result;
  }
}
