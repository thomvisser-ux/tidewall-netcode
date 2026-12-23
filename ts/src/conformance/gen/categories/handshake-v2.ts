import { HS_DROP_REASONS, HS_PROTOCOL_ID, HS_SERVER, encodeHandshakeTrace, runHandshakeTrace, sealedData, type HsBlobPin, type HsClose, type HsEvent, type HsKeyPin, type HsResult, type HsTrace } from '../../oracle/handshake-v2.ts';
import { encodeAddr, encodeAddrSet, parseSocketAddress, type Addr } from '../../../net/wire-v2.ts';
import { encodeClientToken, issueEntryWith } from '../../../security/token-v2.ts';
import { GeneratorError, fill, hex, u64, type JsonObject } from '../record.ts';

/**
 * C8v2's `handshake_trace_v2` (S; PROTOCOL v2 H.5–H.7; handshake.md §7's M2-WP14 list and §6's
 * traces marked WP14, each guard with its positive control), in C9v2 `0x28`'s layout (erratum
 * wording P): one server under the reference policy and the reference admission policy, its
 * clients, and every datagram placed by an event. The engine is the oracle's
 * (`../../oracle/handshake-v2.ts`), whose header comment is the layout.
 *
 * `in`: the header's fields by name (`startMs`, `unixMs`, `addrSet`, `coreIndex`, `epochKeys`,
 * `cookieKey`, `blobKey`, `policy`, `admission`, `serverEntropy`, `addresses`, `clients`), then
 * `events`, each `{ op, ...fields }`. `out.results`: one per event, `{ code, drops, events,
 * transmits, server, clients }`.
 */

const START_MS = 7_000_000;
const UNIX_MS = 1_700_000_000_000;
const EPOCH = { keyId: 7, key: fill(32, () => 0x11), seals: 0 };
const ALLOCATION = fill(16, () => 0xa1);
const SIM = fill(32, () => 0xc3);
const player = (p: number): Uint8Array => fill(32, () => p);

/** The addresses every trace names: the server, two client sources, and a second server's address. */
const ADDRESSES = ['10.0.0.1:5000', '10.0.0.2:4000', '10.0.0.3:4000', '10.0.0.9:5000'] as const;
export const SERVER_AT = 0;
export const CLIENT_AT = 1;
export const OTHER_AT = 2;
export const FOREIGN_AT = 3;
const addr = (i: number): Addr => parseSocketAddress(ADDRESSES[i]!);
/** The trace's address `i`. */
export const addressOf = addr;

const CODE_NAMES: Record<number, string> = { 0: 'ok', 2: 'ignore', 3: 'ignore_after_auth', 4: 'accept', 5: 'fatal', 7: 'entropy_refused', 8: 'refuse', 9: 'not_connected' };
const PHASES = ['idle', 'requesting', 'responding', 'connected', 'closed'] as const;
const CLOSE_CLASSES = ['reason', 'generic', 'unknown', 'close_malformed', 'handshake_timeout', 'path_too_small', 'refused', 'refuse_malformed', 'challenge_malformed'] as const;
const REQUESTS = ['admit', 'incompatible', 'allocation_unknown', 'identity_refused', 'rejoin_backoff', 'session_full', 'server_full'] as const;
const RESPONSES = ['admit', 'refused_since', 'capacity'] as const;
export type Request = (typeof REQUESTS)[number];
export type Response = (typeof RESPONSES)[number];

export interface ClientSpec {
  nonce: number;
  player: number;
  /** The address-set index of the token's server (default the trace's server). */
  set?: number;
  /** Where it sends (default the token's server). */
  server?: number;
  source?: number;
  /** Its entropy (default 64 bytes of its nonce). */
  entropy?: Uint8Array;
  simId?: Uint8Array;
  /** The token's allocation's byte (default 0xa1, the trace's allocation). */
  allocation?: number;
  /** Seconds from the trace's Unix start to expiry (default 20). */
  ttl?: number;
}

export interface Setup {
  cookie?: 'never' | 'always';
  challengePacingMs?: number;
  challengeCap?: number;
  maxConnections?: number;
  /** Rows: one per player of the allocation. */
  rows?: { player: number; request?: Request; retryAfterMs?: number; response?: Response; simId?: Uint8Array }[];
  serverEntropy?: Uint8Array;
  /** The blob key pin (default tag 0, counter 0). */
  blob?: HsBlobPin;
  clients: ClientSpec[];
}

function token(c: ClientSpec): Uint8Array {
  const set = [addr(c.set ?? SERVER_AT)];
  const { expiresAt, entry } = issueEntryWith(
    { protocolId: HS_PROTOCOL_ID, epoch: EPOCH, suite: 2, addrSet: set, allocationId: c.allocation === undefined ? ALLOCATION : fill(16, () => c.allocation!), playerId: player(c.player), simId: c.simId ?? SIM, userData: Uint8Array.of(c.player), nowMs: UNIX_MS, ttlSeconds: c.ttl ?? 20, maxTtlMs: 3_600_000 },
    () => ({ nonce: fill(12, () => c.nonce), kTok: fill(32, () => c.nonce) }),
  );
  return encodeClientToken({ protocolId: HS_PROTOCOL_ID, expiresAt, entries: [entry] });
}

/** A key pin; `n` picks the key bytes. */
export const cookiePin = (tag: number, n: number): HsKeyPin => ({ tag, key: fill(32, () => n) });
export const blobPin = (tag: number, n: number, counter = 0): HsBlobPin => ({ tag, key: fill(32, () => n), counter });

/** A trace under construction: each step runs the whole trace so far and returns its own result. */
export class Scenario {
  readonly trace: HsTrace;
  results: HsResult[] = [];
  private readonly specs: ClientSpec[];
  /** Each step's transmits, as queue indices. */
  private sent = 0;

  constructor(s: Setup) {
    const rows = s.rows ?? [{ player: 0xb2 }];
    this.specs = s.clients;
    this.trace = {
      startMs: START_MS,
      unixMs: UNIX_MS,
      addrSet: encodeAddrSet([addr(SERVER_AT)]),
      coreIndex: 3,
      epochKeys: [{ keyId: EPOCH.keyId, key: EPOCH.key }],
      cookie: cookiePin(1, 0x22),
      blob: s.blob ?? blobPin(0, 0x33),
      cookieMode: s.cookie === 'always' ? 1 : 0,
      challengePacingMs: s.challengePacingMs ?? 0,
      challengeCap: s.challengeCap ?? 0xffffffff,
      maxConnections: s.maxConnections ?? 0xffffffff,
      admission: rows.map((r) => ({ allocation: ALLOCATION, player: player(r.player), simId: r.simId ?? SIM, request: REQUESTS.indexOf(r.request ?? 'admit'), retryAfterMs: r.retryAfterMs ?? 0, response: RESPONSES.indexOf(r.response ?? 'admit') })),
      serverEntropy: s.serverEntropy ?? fill(70 * 8, (i) => (i % 251) + 1),
      addresses: ADDRESSES.map((_, i) => encodeAddr(addr(i))),
      clients: s.clients.map((c) => ({ token: token(c), entry: 0, server: c.server ?? c.set ?? SERVER_AT, source: c.source ?? CLIENT_AT, entropy: c.entropy ?? fill(64, () => c.nonce) })),
      events: [],
    };
  }

  /** Appends an event, runs the trace, and returns its result and the queue indices it transmitted. */
  step(e: HsEvent, code?: string): { r: HsResult; tx: number[] } {
    this.trace.events.push(e);
    this.results = runHandshakeTrace(this.trace);
    const r = this.results[this.results.length - 1]!;
    const got = CODE_NAMES[r.code]!;
    if (code !== undefined && got !== code) throw new GeneratorError('unexpected_verdict', `event ${this.trace.events.length - 1} (${e.op}): built to ${code}, the reference gave ${got}`);
    const tx = r.transmits.map((_, i) => this.sent + i);
    this.sent += r.transmits.length;
    return { r, tx };
  }

  connect(c: number, code = 'ok'): void {
    this.step({ op: 'connect', client: c }, code);
  }

  clientPoll(c: number): number[] {
    return this.step({ op: 'client_poll', client: c }, 'ok').tx;
  }

  serverPoll(): number[] {
    return this.step({ op: 'server_poll' }, 'ok').tx;
  }

  toServer(index: number, from: number, code: string, flip?: { offset: number; xor: number }): number[] {
    return this.step({ op: 'deliver', index, to: HS_SERVER, from, flip: flip ?? null }, code).tx;
  }

  toClient(index: number, c: number, code: string, flip?: { offset: number; xor: number }, from = SERVER_AT): number[] {
    return this.step({ op: 'deliver', index, to: c, from, flip: flip ?? null }, code).tx;
  }

  inject(to: number, from: number, bytes: Uint8Array, code: string): number[] {
    return this.step({ op: 'inject', to, from, bytes }, code).tx;
  }

  advance(ms: number): void {
    this.step({ op: 'advance', ms }, 'ok');
  }

  restart(cookie: HsKeyPin, blob: HsBlobPin): void {
    this.step({ op: 'restart', cookie, blob }, 'ok');
  }

  admission(row: number, request: Request, response: Response = 'admit', retryAfterMs = 0): void {
    this.step({ op: 'admission', row, request: REQUESTS.indexOf(request), retryAfterMs, response: RESPONSES.indexOf(response) }, 'ok');
  }

  disconnect(c: number, code = 'ok'): void {
    this.step({ op: 'disconnect', client: c }, code);
  }

  /** `0x2A`: client `c`'s Data packet at `counter` under phase 0 of the attempt Challenge `challenge` answered, to the server from `from`. */
  data(c: number, challenge: number, from: number, counter: number, plaintext: Uint8Array, code: string): number[] {
    return this.step({ op: 'data', client: c, challenge, from, counter, plaintext }, code).tx;
  }

  /** The bytes that data event would deliver, for a forgery built from them. */
  sealed(c: number, challenge: number, counter: number, plaintext: Uint8Array): Uint8Array {
    const queue = this.results.flatMap((r) => r.transmits.map((t) => t.bytes));
    const spec = this.specs[c]!;
    return sealedData(queue, { challenge, counter, plaintext }, { kTok: fill(32, () => spec.nonce), addrSet: encodeAddrSet([addr(spec.set ?? SERVER_AT)]) });
  }

  /** The bytes of queued datagram `i`. */
  datagram(i: number): Uint8Array {
    let n = 0;
    for (const r of this.results) {
      for (const t of r.transmits) {
        if (n === i) return t.bytes;
        n++;
      }
    }
    throw new GeneratorError('unexpected_verdict', `no datagram ${i}`);
  }

  /** A whole handshake for client `c` from `from`: request, Challenge, response, connected. Returns the response's index. */
  handshake(c: number, from = CLIENT_AT): number {
    const [req] = this.clientPoll(c);
    const [ch] = this.toServer(req!, from, 'accept');
    const [resp] = this.toClient(ch!, c, 'accept', undefined, this.trace.clients[c]!.server);
    this.toServer(resp!, from, 'accept');
    return resp!;
  }

  last(): HsResult {
    return this.results[this.results.length - 1]!;
  }
}

// ------------------------------------------------------------------ JSON

const endpointJson = (e: number): number | string => (e === HS_SERVER ? 'server' : e);

function closeJson(c: HsClose): JsonObject {
  return { class: CLOSE_CLASSES[c.cls]!, ...(c.code === null ? {} : { code: c.code }), ...(c.field === null ? {} : { field: c.field }), ...(c.known === null ? {} : { known: c.known }), origin: c.origin === 0 ? 'peer' : 'local' };
}

function pinJson(p: HsKeyPin | HsBlobPin, blob: boolean): JsonObject {
  return { tag: p.tag, key: hex(p.key), ...(blob ? { counter: u64((p as HsBlobPin).counter) } : {}) };
}

function eventJson(e: HsEvent): JsonObject {
  switch (e.op) {
    case 'deliver':
      return { op: e.op, index: e.index, to: endpointJson(e.to), from: e.from, ...(e.flip === null ? {} : { flip: { offset: e.flip.offset, xor: e.flip.xor } }) };
    case 'inject':
      return { op: e.op, to: endpointJson(e.to), from: e.from, bytes: hex(e.bytes) };
    case 'restart':
      return { op: e.op, cookieKey: pinJson(e.cookie, false), blobKey: pinJson(e.blob, true) };
    case 'admission':
      return { op: e.op, row: e.row, request: REQUESTS[e.request]!, retryAfterMs: e.retryAfterMs, response: RESPONSES[e.response]! };
    case 'data':
      return { op: e.op, client: e.client, challenge: e.challenge, from: e.from, counter: u64(e.counter), plaintext: hex(e.plaintext) };
    default:
      return { ...e };
  }
}

export function traceJson(t: HsTrace): JsonObject {
  return {
    startMs: u64(t.startMs),
    unixMs: u64(t.unixMs),
    addrSet: hex(t.addrSet),
    coreIndex: t.coreIndex,
    epochKeys: t.epochKeys.map((k) => ({ keyId: k.keyId, key: hex(k.key) })),
    cookieKey: pinJson(t.cookie, false),
    blobKey: pinJson(t.blob, true),
    policy: { cookie: t.cookieMode === 1 ? 'always' : 'never', challengePacingMs: t.challengePacingMs, challengeCap: t.challengeCap, maxConnections: t.maxConnections },
    admission: t.admission.map((r) => ({ allocation: hex(r.allocation), player: hex(r.player), simId: hex(r.simId), request: REQUESTS[r.request]!, retryAfterMs: r.retryAfterMs, response: RESPONSES[r.response]! })),
    serverEntropy: hex(t.serverEntropy),
    addresses: t.addresses.map(hex),
    clients: t.clients.map((c) => ({ token: hex(c.token), entry: c.entry, server: c.server, source: c.source, entropy: hex(c.entropy) })),
    events: t.events.map(eventJson),
  };
}

export function resultJson(r: HsResult): JsonObject {
  return {
    code: CODE_NAMES[r.code]!,
    drops: r.drops.map((d) => ({ endpoint: endpointJson(d.endpoint), reason: HS_DROP_REASONS[d.reason]!, count: d.count })),
    events: r.events.map((e) =>
      e.kind === 'connected'
        ? { endpoint: endpointJson(e.endpoint), kind: e.kind, ...(e.conn === null ? {} : { conn: e.conn, allocation: hex(e.allocation!), player: hex(e.player!), userData: hex(e.userData!) }) }
        : { endpoint: endpointJson(e.endpoint), kind: e.kind, ...(e.conn === null ? {} : { conn: e.conn }), close: closeJson(e.close) },
    ),
    transmits: r.transmits.map((x) => ({ sender: endpointJson(x.sender), to: hex(x.to), bytes: hex(x.bytes) })),
    server: {
      tokenTime: u64(r.tokenTime),
      tokens: r.tokens.map((k) => ({ keyId: k.keyId, nonce: hex(k.nonce), source: hex(k.source), consumed: k.consumed, challenges: k.challenges })),
      connections: r.connections.map((c) => ({ cid: hex(c.cid), allocation: hex(c.allocation), player: hex(c.player), sendPhase: u64(c.sendPhase), receivePhase: u64(c.receivePhase), firstM: u64(c.firstM), path: hex(c.path), validated: c.validated, ...(c.budget === null ? {} : { budget: { received: u64(c.budget.received), sent: u64(c.budget.sent) } }) })),
    },
    clients: r.clients.map((p) => PHASES[p]!),
  };
}

/** Whether a scenario uses `0x2A`'s data event. */
export function isMigration(s: Scenario): boolean {
  return s.trace.events.some((e) => e.op === 'data');
}

/** The payload a record's `in` encodes, for the seeds and a round-trip check. */
export function payloadOf(s: Scenario): Uint8Array {
  return encodeHandshakeTrace(s.trace);
}

