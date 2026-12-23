import { ProtocolError } from '../../core/bytes.ts';
import { ConfigError } from '../../core/config.ts';
import { NetClientV2 } from '../../net/client-v2.ts';
import { DROP_REASONS, type CloseReasonV2, type DispositionV2, type DropReason } from '../../net/conn-v2.ts';
import type { Admission, Admit, AdmitResponse, ConnectionConfig } from '../../net/policy-v2.ts';
import { referencePolicyV2 } from '../../net/reference-policy-v2.ts';
import { NetServerV2 } from '../../net/server-v2.ts';
import { attachTestHooks } from '../../net/test-hooks-v2.ts';
import type { DatagramSocket } from '../../net/transport.ts';
import { CLOSE_CODES, FATAL_CAUSES, PacketTypeV2, decodeAddr, decodeAddrSet, encodeAddr, encodeAddrSet, parseSocketAddress, sameAddr, sealShort, type Addr } from '../../net/wire-v2.ts';
import { deriveAttemptSecrets, packetKey, transcriptHash } from '../../security/keys-v2.ts';
import { ByteStreamEntropy, EntropyError } from '../../security/entropy.ts';
import { ClientTokenError, decodeClientToken } from '../../security/token-v2.ts';
import { OutputWriter, PayloadReader } from './codec.ts';

/**
 * C9v2 `0x28` handshake_trace_v2 (docs/m2/CONTRACTS.md C8v2, C9v2; PROTOCOL v2 H.5–H.7; M2-WP21
 * part 2's layout, erratum wording P): one server under the reference policy and the reference
 * admission policy, and up to 16 clients, every datagram placed by an event. The TS engine; the
 * Rust harness is crates/netcore-difftest/src/harness_handshake_v2.rs.
 *
 * Payload, C9's encoding. The header: startMs u64 (the server's monotonic start, below 2^43),
 * unixMs u64 (below 2^53), addrSet `bytes` (H.2), coreIndex u8, epochKeys [keyId u32, key (32)]
 * (at most 8, distinct keyIds), the cookie key pin (tag u8, 1..255; key (32)), the blob key pin
 * (tag u8; key (32); blobCounter u64, below 2^32), cookie u8 (0 never, 1 always),
 * challengePacingMs u32, challengeCap u32, maxConnections u32 (at least 1), the reference
 * admission's rows [allocation (16), player (32), simId (32), request u8 (0 admit, else 1 + the
 * Refuse reason code), retryAfterMs u32, response u8 (0 admit, 1 refused_since, 2 capacity)], the
 * server's protocol entropy `bytes`, addresses [`bytes` (one H.2 address, family 4 or 6)], and
 * clients [token `bytes` (P.12's client token), entry u8, server u8 and source u8 (indices into the
 * addresses: where it sends, and from where), entropy `bytes`] (at most 16). Then events until the
 * payload ends, each a tag u8: `0` connect, client u8; `1` client_poll, client u8; `2`
 * server_poll; `3` deliver, index u16 (a datagram an earlier result transmitted), to u8 (255 the
 * server, else a client), from u8 (an address index), flip opt (offset u16, xor u8, not 0); `4`
 * inject, to u8, from u8, the datagram `bytes`; `5` advance, ms u32; `6` restart, the cookie and
 * blob key pins as in the header; `7` admission, row u8, request u8, retryAfterMs u32, response
 * u8; `8` disconnect, client u8. `0x2A` migration_trace_v2 (erratum wording R) is this layout and
 * engine with one more event: `9` data, client u8, challenge u16 (a queued Challenge), from u8,
 * counter u64 (below 2^53), plaintext `bytes` (at most 1173): the Data packet that client seals at
 * that counter under phase 0 of the attempt the Challenge answered, delivered to the server.
 *
 * Output: one result per event: code u8 (0 OK, 2 IGNORE, 3 IGNORE-AFTER-AUTH, 4 ACCEPT, 5 FATAL,
 * 7 entropy_refused, 8 REFUSE, 9 not_connected); drops [endpoint u8, reason u8, count u32] (each
 * counter that moved; endpoint 255 is the server); events [endpoint u8, kind u8: 0 connected (the
 * server's adds conn u32, allocation (16), player (32), userData `bytes`), 1 closed (the server's
 * adds conn u32; then the close)]; transmits [sender u8, destination `bytes` (H.2), datagram
 * `bytes`]; the server's canonical state (tokenTime u64; tokens [keyId u32, nonce (12), source
 * `bytes`, consumed bool, challenges u32] by (keyId, nonce), less those PROTOCOL lets a server
 * prune; connections [cid (8), allocation (16), player (32), sendPhase u64, receivePhase u64,
 * firstM u64, path `bytes`, validated bool, budget opt (received u64, sent u64)] by cid); and each
 * client's phase u8 (0 idle, 1 requesting, 2 responding, 3 connected, 4 closed). A close is a
 * class u8 (0 a known reason: code u32, field opt u32; 1 a generic sub-code of a known reason:
 * code u32; 2 an unknown reason: code u32; 3 close_malformed: code opt u32; 4 handshake_timeout;
 * 5 path_too_small; 6 refused: reason u32, known bool, retryAfterMs opt u32; 7 refuse_malformed;
 * 8 challenge_malformed), then origin u8 (0 peer, 1 local).
 */

export const HS_PROTOCOL_ID = 0x4d500002;
export const HS_SERVER = 255;
const MAX_CLIENTS = 16;
const MAX_EPOCH_KEYS = 8;
/** The largest sealed plaintext (H.3): MAX_DATAGRAM less the 27 bytes of header and tag. */
const MAX_PLAINTEXT = 1200 - 27;
const START_LIMIT = 2 ** 43;
const UNIX_LIMIT = 2 ** 53;
/** The reference policy's blob lifetime (C7v2; H.6): an entry past it and its token's expiry counts toward no cap and is never evicted (PROTOCOL v2 erratum), so nothing observes it. */
const BLOB_LIFETIME_MS = 5000;
/** The connection config every allocation of the reference admission answers with. */
const CONNECTION_CONFIG: ConnectionConfig = { maxServerToClient: 1 << 16, tickRate: 60 };
const REFUSALS = ['incompatible', 'allocation_unknown', 'identity_refused', 'rejoin_backoff', 'session_full', 'server_full'] as const;
const RESPONSES: readonly AdmitResponse[] = ['admit', 'refused_since', 'capacity'];
/** The drop reasons a trace reports, by code: PROTOCOL v2's and handshake.md §5's, in the one order both endpoints keep. `source_invalid` is a driver's (C18). */
export const HS_DROP_REASONS: readonly DropReason[] = DROP_REASONS.filter((r) => r !== 'source_invalid');

export interface HsKeyPin {
  tag: number;
  key: Uint8Array;
}

export interface HsBlobPin extends HsKeyPin {
  counter: number;
}

export interface HsAdmissionRow {
  allocation: Uint8Array;
  player: Uint8Array;
  simId: Uint8Array;
  request: number;
  retryAfterMs: number;
  response: number;
}

export interface HsClient {
  token: Uint8Array;
  entry: number;
  server: number;
  source: number;
  entropy: Uint8Array;
}

export type HsEvent =
  | { op: 'connect'; client: number }
  | { op: 'client_poll'; client: number }
  | { op: 'server_poll' }
  | { op: 'deliver'; index: number; to: number; from: number; flip: { offset: number; xor: number } | null }
  | { op: 'inject'; to: number; from: number; bytes: Uint8Array }
  | { op: 'advance'; ms: number }
  | { op: 'restart'; cookie: HsKeyPin; blob: HsBlobPin }
  | { op: 'admission'; row: number; request: number; retryAfterMs: number; response: number }
  | { op: 'disconnect'; client: number }
  /** `0x2A` only: a Data packet client `client` seals at `counter` under phase 0 of the attempt `challenge` answered. */
  | { op: 'data'; client: number; challenge: number; from: number; counter: number; plaintext: Uint8Array };

export interface HsTrace {
  startMs: number;
  unixMs: number;
  addrSet: Uint8Array;
  coreIndex: number;
  epochKeys: { keyId: number; key: Uint8Array }[];
  cookie: HsKeyPin;
  blob: HsBlobPin;
  cookieMode: number;
  challengePacingMs: number;
  challengeCap: number;
  maxConnections: number;
  admission: HsAdmissionRow[];
  serverEntropy: Uint8Array;
  addresses: Uint8Array[];
  clients: HsClient[];
  events: HsEvent[];
}

export interface HsClose {
  cls: number;
  code: number | null;
  field: number | null;
  known: boolean | null;
  origin: number;
}

export type HsEndpointEvent =
  | { endpoint: number; kind: 'connected'; conn: number | null; allocation: Uint8Array | null; player: Uint8Array | null; userData: Uint8Array | null }
  | { endpoint: number; kind: 'closed'; conn: number | null; close: HsClose };

export interface HsToken {
  keyId: number;
  nonce: Uint8Array;
  source: Uint8Array;
  consumed: boolean;
  challenges: number;
}

export interface HsConn {
  cid: Uint8Array;
  allocation: Uint8Array;
  player: Uint8Array;
  sendPhase: number;
  receivePhase: number;
  firstM: number;
  path: Uint8Array;
  validated: boolean;
  budget: { received: number; sent: number } | null;
}

export interface HsResult {
  code: number;
  drops: { endpoint: number; reason: number; count: number }[];
  events: HsEndpointEvent[];
  transmits: { sender: number; to: Uint8Array; bytes: Uint8Array }[];
  tokenTime: number;
  tokens: HsToken[];
  connections: HsConn[];
  clients: number[];
}

// ------------------------------------------------------------------ the payload

function readPin(p: PayloadReader, blob: boolean): HsBlobPin {
  const tag = p.u8();
  const key = p.fixed(32).slice();
  if (!blob) {
    if (tag === 0) throw new ProtocolError('a cookie tag of 0');
    return { tag, key, counter: 0 };
  }
  const counter = p.u64();
  if (counter >= 2n ** 32n) throw new ProtocolError('a blobCounter at or above 2^32');
  return { tag, key, counter: Number(counter) };
}

function checkAddress(bytes: Uint8Array): Addr {
  let a: Addr;
  try {
    a = decodeAddr(bytes);
  } catch {
    throw new ProtocolError('an address H.2 refuses');
  }
  if (a.family !== 4 && a.family !== 6) throw new ProtocolError('an address of family 7');
  return a;
}

/** The payload, judged; a ProtocolError for anything outside the layout's domain. `migration` admits `0x2A`'s data event. */
export function parseHandshakeTrace(payload: Uint8Array, migration = false): HsTrace {
  const p = new PayloadReader(payload);
  const startMs = p.u64Below2p53('startMs');
  if (startMs >= START_LIMIT) throw new ProtocolError('startMs at or above 2^43');
  const unixMs = p.u64Below2p53('unixMs');
  const addrSet = p.bytes().slice();
  try {
    decodeAddrSet(addrSet);
  } catch {
    throw new ProtocolError('an addrSet H.2 refuses');
  }
  const coreIndex = p.u8();
  const epochKeys = p.list(36, () => ({ keyId: p.u32(), key: p.fixed(32).slice() }));
  if (epochKeys.length > MAX_EPOCH_KEYS) throw new ProtocolError('more than 8 epoch keys');
  if (new Set(epochKeys.map((k) => k.keyId)).size !== epochKeys.length) throw new ProtocolError('a repeated keyId');
  const cookie = readPin(p, false);
  const blob = readPin(p, true);
  const cookieMode = p.enumU8(2, 'cookie');
  const challengePacingMs = p.u32();
  const challengeCap = p.u32();
  const maxConnections = p.u32();
  if (maxConnections < 1) throw new ProtocolError('maxConnections of 0');
  const admission = p.list(86, () => {
    const row = { allocation: p.fixed(16).slice(), player: p.fixed(32).slice(), simId: p.fixed(32).slice(), request: p.enumU8(7, 'request'), retryAfterMs: p.u32(), response: p.enumU8(3, 'response') };
    return row;
  });
  const serverEntropy = p.bytes().slice();
  const addresses = p.list(4, () => p.bytes().slice());
  for (const a of addresses) checkAddress(a);
  const clients = p.list(15, () => ({ token: p.bytes().slice(), entry: p.u8(), server: p.u8(), source: p.u8(), entropy: p.bytes().slice() }));
  if (clients.length > MAX_CLIENTS) throw new ProtocolError('more than 16 clients');
  const address = (i: number): number => {
    if (i >= addresses.length) throw new ProtocolError(`address ${i} of ${addresses.length}`);
    return i;
  };
  const client = (i: number): number => {
    if (i >= clients.length) throw new ProtocolError(`client ${i} of ${clients.length}`);
    return i;
  };
  for (const c of clients) {
    address(c.server);
    address(c.source);
  }
  const events: HsEvent[] = [];
  while (p.remaining > 0) {
    const tag = p.enumU8(migration ? 10 : 9, 'event');
    switch (tag) {
      case 0:
        events.push({ op: 'connect', client: client(p.u8()) });
        break;
      case 1:
        events.push({ op: 'client_poll', client: client(p.u8()) });
        break;
      case 2:
        events.push({ op: 'server_poll' });
        break;
      case 3: {
        const index = p.u16();
        const to = p.u8();
        const from = address(p.u8());
        let flip: { offset: number; xor: number } | null = null;
        if (p.bool()) {
          flip = { offset: p.u16(), xor: p.u8() };
          if (flip.xor === 0) throw new ProtocolError('a flip of 0');
        }
        if (to !== HS_SERVER) client(to);
        events.push({ op: 'deliver', index, to, from, flip });
        break;
      }
      case 4: {
        const to = p.u8();
        const from = address(p.u8());
        if (to !== HS_SERVER) client(to);
        events.push({ op: 'inject', to, from, bytes: p.bytes().slice() });
        break;
      }
      case 5:
        events.push({ op: 'advance', ms: p.u32() });
        break;
      case 6:
        events.push({ op: 'restart', cookie: readPin(p, false), blob: readPin(p, true) });
        break;
      case 7: {
        const row = p.u8();
        if (row >= admission.length) throw new ProtocolError(`admission row ${row} of ${admission.length}`);
        events.push({ op: 'admission', row, request: p.enumU8(7, 'request'), retryAfterMs: p.u32(), response: p.enumU8(3, 'response') });
        break;
      }
      case 8:
        events.push({ op: 'disconnect', client: client(p.u8()) });
        break;
      default: {
        const c = client(p.u8());
        const challenge = p.u16();
        const from = address(p.u8());
        const counter = p.u64Below2p53('counter');
        const plaintext = p.bytes().slice();
        if (plaintext.length > MAX_PLAINTEXT) throw new ProtocolError(`a plaintext of ${plaintext.length} bytes`);
        events.push({ op: 'data', client: c, challenge, from, counter, plaintext });
      }
    }
  }
  return { startMs, unixMs, addrSet, coreIndex, epochKeys, cookie, blob, cookieMode, challengePacingMs, challengeCap, maxConnections, admission, serverEntropy, addresses, clients, events };
}

function writePin(out: OutputWriter, pin: HsKeyPin | HsBlobPin, blob: boolean): void {
  out.u8(pin.tag).fixed(pin.key);
  if (blob) out.u64((pin as HsBlobPin).counter);
}

/** The payload of a trace (the generator's and the seeds' direction). */
export function encodeHandshakeTrace(t: HsTrace): Uint8Array {
  const out = new OutputWriter().u64(t.startMs).u64(t.unixMs).bytes(t.addrSet).u8(t.coreIndex);
  out.list(t.epochKeys, (k) => out.u32(k.keyId).fixed(k.key));
  writePin(out, t.cookie, false);
  writePin(out, t.blob, true);
  out.u8(t.cookieMode).u32(t.challengePacingMs).u32(t.challengeCap).u32(t.maxConnections);
  out.list(t.admission, (r) => out.fixed(r.allocation).fixed(r.player).fixed(r.simId).u8(r.request).u32(r.retryAfterMs).u8(r.response));
  out.bytes(t.serverEntropy);
  out.list(t.addresses, (a) => out.bytes(a));
  out.list(t.clients, (c) => out.bytes(c.token).u8(c.entry).u8(c.server).u8(c.source).bytes(c.entropy));
  for (const e of t.events) {
    switch (e.op) {
      case 'connect':
        out.u8(0).u8(e.client);
        break;
      case 'client_poll':
        out.u8(1).u8(e.client);
        break;
      case 'server_poll':
        out.u8(2);
        break;
      case 'deliver':
        out.u8(3).u16(e.index).u8(e.to).u8(e.from);
        if (e.flip === null) out.u8(0);
        else out.u8(1).u16(e.flip.offset).u8(e.flip.xor);
        break;
      case 'inject':
        out.u8(4).u8(e.to).u8(e.from).bytes(e.bytes);
        break;
      case 'advance':
        out.u8(5).u32(e.ms);
        break;
      case 'restart':
        out.u8(6);
        writePin(out, e.cookie, false);
        writePin(out, e.blob, true);
        break;
      case 'admission':
        out.u8(7).u8(e.row).u8(e.request).u32(e.retryAfterMs).u8(e.response);
        break;
      case 'disconnect':
        out.u8(8).u8(e.client);
        break;
      case 'data':
        out.u8(9).u8(e.client).u16(e.challenge).u8(e.from).u64(e.counter).bytes(e.plaintext);
    }
  }
  return out.finish();
}

// ------------------------------------------------------------------ the engine

/** An address as the TS endpoints spell it. */
export function addrText(a: Addr): string {
  if (a.family === 4) return `${a.bytes.join('.')}:${a.port}`;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((a.bytes[i]! << 8) | a.bytes[i + 1]!).toString(16));
  return `[${groups.join(':')}]:${a.port}`;
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

/** The reference admission policy (C7v2): its whole state is the trace's rows. */
class ReferenceAdmission implements Admission {
  /** Whether the last at_request answer was a step-16 refusal, which records a used-token entry. */
  lastStep16 = false;
  readonly rows: HsAdmissionRow[];

  constructor(rows: HsAdmissionRow[]) {
    this.rows = rows;
  }

  atRequest(allocation: Uint8Array, simId: Uint8Array, identity: Uint8Array): Admit {
    this.lastStep16 = false;
    if (!this.rows.some((r) => same(r.allocation, allocation))) return { admit: false, reason: 'allocation_unknown' };
    const row = this.rows.find((r) => same(r.allocation, allocation) && same(r.player, identity));
    if (row === undefined) return { admit: false, reason: 'identity_refused' };
    const asked = row.request === 0 ? null : REFUSALS[row.request - 1]!;
    if (asked === 'allocation_unknown' || asked === 'identity_refused') return { admit: false, reason: asked };
    if (asked === 'rejoin_backoff') return { admit: false, reason: 'rejoin_backoff', retryAfterMs: row.retryAfterMs };
    const reason = !same(row.simId, simId) ? 'incompatible' : asked;
    if (reason === null) return { admit: true };
    this.lastStep16 = true;
    return { admit: false, reason };
  }

  atResponse(allocation: Uint8Array, identity: Uint8Array): AdmitResponse {
    const row = this.rows.find((r) => same(r.allocation, allocation) && same(r.player, identity));
    return row === undefined ? 'refused_since' : RESPONSES[row.response]!;
  }

  connectionConfig(): ConnectionConfig {
    return CONNECTION_CONFIG;
  }
}

/** A socket that only records: every datagram is placed by an event. */
class TraceSocket implements DatagramSocket {
  readonly sent: { to: string; data: Uint8Array }[] = [];
  readonly address: string;

  constructor(address: string) {
    this.address = address;
  }

  send(to: string, data: Uint8Array): void {
    this.sent.push({ to, data: data.slice() });
  }

  onReceive(): void {}

  close(): void {}
}

function isLongHeader(b0: number | undefined): boolean {
  return b0 !== undefined && b0 >= PacketTypeV2.ConnectRequest && b0 <= PacketTypeV2.Refuse;
}

const DISPOSITION: Record<DispositionV2, number> = { ignore: 2, ignore_after_auth: 3, accept: 4, fatal: 5, refuse: 8 };
const PHASE = { idle: 0, requesting: 1, responding: 2, connected: 3, disconnected: 4 } as const;

function closeOf(r: CloseReasonV2): HsClose {
  const origin = r.origin === 'peer' ? 0 : 1;
  const c = (cls: number, code: number | null = null, field: number | null = null, known: boolean | null = null): HsClose => ({ cls, code, field, known, origin });
  switch (r.reason) {
    case 'handshake_timeout':
      return c(4);
    case 'path_too_small':
      return c(5);
    case 'refused':
      return c(6, r.refuse, r.retryAfterMs ?? null, r.known);
    case 'refuse_malformed':
      return c(7);
    case 'challenge_malformed':
      return c(8);
    case 'close_malformed':
      return c(3, r.code);
    case 'generic':
      return c(2, r.code);
    case 'protocol_violation':
      return r.cause === 'generic' ? c(1, CLOSE_CODES.protocol_violation) : c(0, CLOSE_CODES.protocol_violation, FATAL_CAUSES.indexOf(r.cause));
    case 'exhausted':
      return r.which === 'generic' ? c(1, CLOSE_CODES.exhausted) : c(0, CLOSE_CODES.exhausted, r.which);
    case 'too_slow':
      return c(0, CLOSE_CODES.too_slow, r.retryAfterMs);
    case 'application':
      return c(0, CLOSE_CODES.application, r.appCode);
    default:
      return c(0, CLOSE_CODES[r.reason]);
  }
}

interface ServerSlot {
  server: NetServerV2;
  socket: TraceSocket;
  ordinals: Map<number, number>;
  nextOrdinal: number;
  deferred: { to: string; data: Uint8Array }[];
}

/** Runs a judged trace. A ProtocolError for an event the run cannot place (an index past the queue, a flip past a datagram, time past its bound). */
export function runHandshakeTrace(t: HsTrace): HsResult[] {
  let now = t.startMs;
  let unix = t.unixMs;
  const addrs = t.addresses.map(checkAddress);
  const texts = addrs.map(addrText);
  const admission = new ReferenceAdmission(t.admission.map((r) => ({ ...r })));
  const serverEntropy = new ByteStreamEntropy(t.serverEntropy);
  const addressSet = decodeAddrSet(t.addrSet);
  const policy = referencePolicyV2({ cookieRequired: () => t.cookieMode === 1, challengePacingMs: t.challengePacingMs, challengeCap: t.challengeCap, maxConnections: t.maxConnections });
  const events: HsEndpointEvent[] = [];
  const queue: Uint8Array[] = [];
  /** Per (keyId, nonce): the token's expiresAt and the last answer that recorded its entry. */
  const answered = new Map<string, { expiresAt: number; at: number }>();

  const build = (cookie: HsKeyPin, blob: HsBlobPin, ordinalStart: number): ServerSlot => {
    const socket = new TraceSocket(texts[0] ?? '0.0.0.0:0');
    const options = attachTestHooks(
      { socket, protocolId: HS_PROTOCOL_ID, addressSet, epochKeys: t.epochKeys.map((k) => ({ keyId: k.keyId, key: k.key })), admission, now: () => now, unixNow: () => unix, protocolEntropy: serverEntropy, policyEntropy: new ByteStreamEntropy(new Uint8Array(0)), flushIntervalMs: 5, policy, coreIndex: t.coreIndex },
      { keys: { cookie: { tag: cookie.tag, key: cookie.key, startedAtMs: now }, blob: { tag: blob.tag, key: blob.key, startedAtMs: now, counter: BigInt(blob.counter) } } },
    );
    const server = new NetServerV2(options);
    const slot: ServerSlot = { server, socket, ordinals: new Map(), nextOrdinal: ordinalStart, deferred: [] };
    server.onConnect = (conn, info) => {
      const ordinal = slot.nextOrdinal++;
      slot.ordinals.set(conn, ordinal);
      events.push({ endpoint: HS_SERVER, kind: 'connected', conn: ordinal, allocation: info.allocation.slice(), player: info.player.slice(), userData: info.userData.slice() });
    };
    server.onClose = (conn, reason) => {
      const ordinal = slot.ordinals.get(conn);
      if (ordinal === undefined) throw new Error(`a close of connection ${conn}, never connected`);
      events.push({ endpoint: HS_SERVER, kind: 'closed', conn: ordinal, close: closeOf(reason) });
    };
    return slot;
  };

  let slot = build(t.cookie, t.blob, 0);
  /** Each client's K_tok and address set, kept for `0x2A`'s data event: the client wipes its own. */
  const keys: { kTok: Uint8Array; addrSet: Uint8Array }[] = [];
  const clients = t.clients.map((c, i) => {
    let token;
    try {
      token = decodeClientToken(c.token, HS_PROTOCOL_ID);
    } catch (e) {
      if (e instanceof ClientTokenError) throw new ProtocolError(`client ${i}: ${e.message}`);
      throw e;
    }
    const entry = token.entries[c.entry];
    if (entry === undefined) throw new ProtocolError(`client ${i}: entry ${c.entry} of ${token.entries.length}`);
    if (entry.suite !== 2) throw new ProtocolError(`client ${i}: suite ${entry.suite} (x25519 is gated, M2-E4)`);
    if (entry.kTok.every((b) => b === 0)) throw new ProtocolError(`client ${i}: an erased entry`);
    if (!entry.addrSet.some((a) => sameAddr(a, addrs[c.server]!))) throw new ProtocolError(`client ${i}: its server address is not in the entry's set`);
    const socket = new TraceSocket(texts[c.source]!);
    let client: NetClientV2;
    try {
      client = new NetClientV2({ socket, token, entry: c.entry, serverAddress: texts[c.server]!, now: () => now, protocolEntropy: new ByteStreamEntropy(c.entropy), maxServerToClient: 1 << 16, flushIntervalMs: 5 });
    } catch (e) {
      if (e instanceof ConfigError) throw new ProtocolError(`client ${i}: ${e.message}`);
      throw e;
    }
    keys.push({ kTok: entry.kTok.slice(), addrSet: encodeAddrSet(entry.addrSet) });
    client.onConnect = () => events.push({ endpoint: i, kind: 'connected', conn: null, allocation: null, player: null, userData: null });
    client.onClose = (reason) => events.push({ endpoint: i, kind: 'closed', conn: null, close: closeOf(reason) });
    return { client, socket, deferred: [] as { to: string; data: Uint8Array }[] };
  });

  const counters = (): number[][] => [slot.server.counters, ...clients.map((c) => c.client.counters)].map((k) => HS_DROP_REASONS.map((r) => k[r]));

  const results: HsResult[] = [];
  for (const e of t.events) {
    events.length = 0;
    const before = counters();
    const transmits: HsResult['transmits'] = [];
    const emit = (sender: number, sent: { to: string; data: Uint8Array }[]): void => {
      for (const s of sent) {
        transmits.push({ sender, to: encodeAddr(parseSocketAddress(s.to)), bytes: s.data });
        queue.push(s.data);
      }
      sent.length = 0;
    };
    /** What an endpoint sent outside a poll: its handshake answer stays with the event, the rest leaves at its next poll. */
    const deferOutside = (sender: number): void => {
      const s = sender === HS_SERVER ? slot.socket : clients[sender]!.socket;
      const d = sender === HS_SERVER ? slot.deferred : clients[sender]!.deferred;
      const keep = s.sent.filter((x) => isLongHeader(x.data[0]));
      d.push(...s.sent.filter((x) => !isLongHeader(x.data[0])));
      s.sent.length = 0;
      emit(sender, keep);
    };
    let code = 0;
    switch (e.op) {
      case 'connect': {
        const c = clients[e.client]!;
        if (c.client.state !== 'idle') code = 9;
        else {
          try {
            c.client.connect(now);
          } catch (err) {
            if (!(err instanceof EntropyError)) throw err;
            code = 7;
          }
        }
        break;
      }
      case 'client_poll': {
        const c = clients[e.client]!;
        emit(e.client, c.deferred);
        c.client.update(now);
        emit(e.client, c.socket.sent);
        break;
      }
      case 'server_poll': {
        const sent = [...slot.deferred];
        slot.deferred.length = 0;
        slot.server.update(now);
        sent.push(...slot.socket.sent);
        slot.socket.sent.length = 0;
        // Stable by destination: which connection a poll serves first is the implementation's.
        const keyed = sent.map((s, i) => ({ s, i, k: hex(encodeAddr(parseSocketAddress(s.to))) }));
        keyed.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.i - b.i));
        emit(HS_SERVER, keyed.map((x) => x.s));
        break;
      }
      case 'deliver':
      case 'inject':
      case 'data': {
        let data: Uint8Array;
        if (e.op === 'data') {
          data = sealedData(queue, e, keys[e.client]!);
        } else if (e.op === 'deliver') {
          const q = queue[e.index];
          if (q === undefined) throw new ProtocolError(`datagram ${e.index} of ${queue.length}`);
          data = q.slice();
          if (e.flip !== null) {
            if (e.flip.offset >= data.length) throw new ProtocolError(`a flip at ${e.flip.offset} of ${data.length}`);
            data[e.flip.offset] = data[e.flip.offset]! ^ e.flip.xor;
          }
        } else data = e.bytes.slice();
        const from = texts[e.from]!;
        if (e.op === 'data' || e.to === HS_SERVER) {
          try {
            const d = slot.server.handleDatagram(from, data, now, unix);
            code = DISPOSITION[d];
            noteAnswer(answered, data, d, admission, now);
          } catch (err) {
            if (!(err instanceof EntropyError)) throw err;
            code = 7;
          }
          deferOutside(HS_SERVER);
        } else {
          code = DISPOSITION[clients[e.to]!.client.handleDatagram(from, data, now)];
          deferOutside(e.to);
        }
        break;
      }
      case 'advance':
        now += e.ms;
        unix += e.ms;
        if (now >= START_LIMIT || unix >= UNIX_LIMIT) throw new ProtocolError('time past its bound');
        break;
      case 'restart':
        slot = build(e.cookie, e.blob, slot.nextOrdinal);
        answered.clear();
        break;
      case 'admission': {
        const row = admission.rows[e.row]!;
        row.request = e.request;
        row.retryAfterMs = e.retryAfterMs;
        row.response = e.response;
        break;
      }
      case 'disconnect': {
        const c = clients[e.client]!;
        if (c.client.state === 'disconnected') code = 9;
        else {
          c.client.disconnect({ reason: 'closed' });
          deferOutside(e.client);
        }
        break;
      }
    }
    const after = counters();
    // A restart's server counts from zero: what moved is the new server's, never the old one's.
    if (e.op === 'restart') before[0] = before[0]!.map(() => 0);
    const drops: HsResult['drops'] = [];
    after.forEach((row, k) => {
      row.forEach((v, reason) => {
        const moved = v - before[k]![reason]!;
        if (moved !== 0) drops.push({ endpoint: k === 0 ? HS_SERVER : k - 1, reason, count: moved });
      });
    });
    const state = slot.server.canonicalState();
    const tokens = state.usedTokens
      .map((u) => {
        const [id, nonce] = u.key.split(':');
        return { keyId: Number(id), nonce: Buffer.from(nonce!, 'hex'), source: Buffer.from(u.source, 'hex'), consumed: u.consumed, challenges: u.challenges };
      })
      .filter((k) => observable(answered, k.keyId, k.nonce, state.tokenTime, now))
      .map((k) => ({ ...k, nonce: new Uint8Array(k.nonce), source: new Uint8Array(k.source) }))
      .sort((a, b) => a.keyId - b.keyId || Buffer.compare(a.nonce, b.nonce));
    const connections = state.connections
      .map((c) => {
        const [allocation, player] = c.identity.split(':');
        return { cid: new Uint8Array(Buffer.from(c.cid, 'hex')), allocation: new Uint8Array(Buffer.from(allocation!, 'hex')), player: new Uint8Array(Buffer.from(player!, 'hex')), sendPhase: c.sendPhase, receivePhase: c.receivePhase, firstM: c.firstM, path: encodeAddr(parseSocketAddress(c.path)), validated: c.validated, budget: c.budget === null ? null : { ...c.budget } };
      })
      .sort((a, b) => Buffer.compare(a.cid, b.cid));
    const serverEvents = events.filter((x) => x.endpoint === HS_SERVER);
    const clientEvents = events.filter((x) => x.endpoint !== HS_SERVER).sort((a, b) => a.endpoint - b.endpoint);
    results.push({ code, drops, events: [...serverEvents, ...clientEvents], transmits, tokenTime: state.tokenTime, tokens, connections, clients: clients.map((c) => PHASE[c.client.state]) });
  }
  return results;
}

/**
 * `0x2A`'s data event: the Data packet the client would seal at `counter` under phase 0, its keys
 * derived (H.4) from the Challenge at `challenge` and the request it answers, the first queued
 * ConnectRequest with that Challenge's echo (client_random and cookie field).
 */
export function sealedData(queue: readonly Uint8Array[], e: { challenge: number; counter: number; plaintext: Uint8Array }, key: { kTok: Uint8Array; addrSet: Uint8Array }): Uint8Array {
  const ch = queue[e.challenge];
  if (ch === undefined || ch[0] !== PacketTypeV2.Challenge || ch.length < 126) throw new ProtocolError(`datagram ${e.challenge} is no Challenge`);
  const request = queue.find((q) => q[0] === PacketTypeV2.ConnectRequest && q.length >= 106 && same(q.subarray(25, 57), ch.subarray(13, 45)) && same(q.subarray(89, 106), ch.subarray(45, 62)));
  if (request === undefined) throw new ProtocolError(`no queued request draws datagram ${e.challenge}`);
  const secrets = deriveAttemptSecrets({ kTok: key.kTok, dh: new Uint8Array(32), clientRandom: ch.subarray(13, 45), serverRandom: ch.subarray(62, 94), protocolId: HS_PROTOCOL_ID, profile: 0, addrSet: key.addrSet, th: transcriptHash(request), clientShare: request.subarray(57, 89), serverShare: ch.subarray(94, 126) });
  return sealShort('data', 0, ch.slice(5, 13), e.counter, packetKey(secrets.c2s), e.plaintext);
}

function entryKey(keyId: number, nonce: Uint8Array): string {
  return `${keyId}:${hex(nonce)}`;
}

/** A ConnectRequest that drew a Challenge, or a step-16 Refuse, recorded its token's entry now (H.6). */
function noteAnswer(answered: Map<string, { expiresAt: number; at: number }>, data: Uint8Array, d: DispositionV2, admission: ReferenceAdmission, now: number): void {
  if (data[0] !== PacketTypeV2.ConnectRequest || data.length < 25) return;
  if (d !== 'accept' && !(d === 'refuse' && admission.lastStep16)) return;
  const v = new DataView(data.buffer, data.byteOffset, data.length);
  answered.set(entryKey(v.getUint32(5, true), data.subarray(13, 25)), { expiresAt: v.getUint32(9, true), at: now });
}

/** PROTOCOL v2 H.6: an entry past its token's expiry and more than a blob lifetime after its last Challenge answers nothing, so a server may have pruned it (strict, review IDX-1). */
function observable(answered: Map<string, { expiresAt: number; at: number }>, keyId: number, nonce: Uint8Array, tokenTime: number, now: number): boolean {
  const a = answered.get(entryKey(keyId, nonce));
  return a === undefined || !(tokenTime >= a.expiresAt * 1000 && now > a.at + BLOB_LIFETIME_MS);
}

// ------------------------------------------------------------------ the output

function writeClose(out: OutputWriter, c: HsClose): void {
  out.u8(c.cls);
  switch (c.cls) {
    case 0:
      out.u32(c.code!);
      if (c.field === null) out.u8(0);
      else out.u8(1).u32(c.field);
      break;
    case 1:
    case 2:
      out.u32(c.code!);
      break;
    case 3:
      if (c.code === null) out.u8(0);
      else out.u8(1).u32(c.code);
      break;
    case 6:
      out.u32(c.code!).bool(c.known!);
      if (c.field === null) out.u8(0);
      else out.u8(1).u32(c.field);
      break;
    default:
  }
  out.u8(c.origin);
}

export function encodeHandshakeResults(results: readonly HsResult[]): Uint8Array {
  const out = new OutputWriter();
  for (const r of results) {
    out.u8(r.code);
    out.list(r.drops, (d) => out.u8(d.endpoint).u8(d.reason).u32(d.count));
    out.list(r.events, (e) => {
      out.u8(e.endpoint).u8(e.kind === 'connected' ? 0 : 1);
      if (e.endpoint === HS_SERVER) out.u32(e.conn!);
      if (e.kind === 'connected') {
        if (e.endpoint === HS_SERVER) out.fixed(e.allocation!).fixed(e.player!).bytes(e.userData!);
      } else writeClose(out, e.close);
    });
    out.list(r.transmits, (x) => out.u8(x.sender).bytes(x.to).bytes(x.bytes));
    out.u64(r.tokenTime);
    out.list(r.tokens, (k) => out.u32(k.keyId).fixed(k.nonce).bytes(k.source).bool(k.consumed).u32(k.challenges));
    out.list(r.connections, (c) => {
      out.fixed(c.cid).fixed(c.allocation).fixed(c.player).u64(c.sendPhase).u64(c.receivePhase).u64(c.firstM).bytes(c.path).bool(c.validated);
      if (c.budget === null) out.u8(0);
      else out.u8(1).u64(c.budget.received).u64(c.budget.sent);
    });
    out.list(r.clients, (p) => out.u8(p));
  }
  return out.finish();
}

/** `0x28`: the payload judged, run and written. */
export function handshakeTraceV2(payload: Uint8Array): Uint8Array {
  return encodeHandshakeResults(runHandshakeTrace(parseHandshakeTrace(payload)));
}

/** `0x2A`: `0x28`'s layout and engine, with the data event (tag 9). */
export function migrationTraceV2(payload: Uint8Array): Uint8Array {
  return encodeHandshakeResults(runHandshakeTrace(parseHandshakeTrace(payload, true)));
}
