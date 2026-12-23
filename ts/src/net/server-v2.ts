import { ProtocolError } from '../core/bytes.ts';
import { ConfigError, checkNumber } from '../core/config.ts';
import type { MessageLinkV2, Now } from '../core/types.ts';
import { EntropyError, refuseUndefinedEntropy, type Entropy } from '../security/entropy.ts';
import { open as aeadOpen, seal as aeadSeal, nonceFromCounter } from '../security/crypto.ts';
import { BLOB_SEAL_LIMIT, BlobKeys, CookieKeys, cookieMac, decodeBlobPlaintext, deriveAttemptSecrets, deriveRefuseKey, openBlob, packetKey, sealBlob, transcriptHash, x25519Public, x25519Shared, type BlobPlaintext } from '../security/keys-v2.ts';
import { wipe } from '../security/wipe.ts';
import { TokenV2Error, decodeTokenV2Plaintext, openTokenV2, type TokenV2Plaintext } from '../security/token-v2.ts';
import { DEFAULT_MAX_TTL_MS, TOKEN_SKEW_MS, checkTokenTime } from '../security/token.ts';
import { ClockError, MonotonicGuard } from '../time/clock.ts';
import { DROP_REASONS, SealedState, checkCloseFields, hexOf, newDropCounters, type CloseReasonV2, type DispositionV2, type DropReason } from './conn-v2.ts';
import { checkAdmit, checkConnectionConfig, checkServerPolicy, checkVerdict, productionPolicyV2, sourceKey, type Admission, type Admit, type Charge, type InboundBudget, type ProductionPolicyV2Options, type ServerPolicyV2, type VerifyBudgetV2 } from './policy-v2.ts';
import { PollErrorV2, ReliableEndpointV2, SendErrorV2, WriteErrorV2, perModelReliableConfig, type EcnCodepoint, type EndpointStatsV2, type PollLimits } from './reliable-v2.ts';
import { isMintedPolicy, testHooksOf, type TestHooks } from './test-hooks-read-v2.ts';
import { attachTestHooks } from './test-hooks-v2.ts';
import type { DatagramSocket } from './transport.ts';
import {
  COUNTER_LIMIT_V2,
  HS_UDP,
  MAX_DATAGRAM_V2,
  PacketTypeV2,
  RefuseReason,
  SEALED_OVERHEAD_V2,
  WireErrorV2,
  decodeChallengeResponse,
  decodeClosePlaintext,
  decodeConnectRequestV2,
  judgedAddrSet,
  encodeChallengeHead,
  encodeClosePlaintext,
  encodeCookieReply,
  encodeRefuseHead,
  encodeRefusePlaintext,
  longHeaderProtocolId,
  parseSocketAddress,
  readShortHeader,
  sameAddr,
  sameAddrSet,
  type Addr,
  type CloseReceived,
  type CloseWire,
  type ConnectRequestV2,
  type ChallengeResponseDecoded,
  type ExhaustedWhich,
  type FatalCauseV2,
} from './wire-v2.ts';

/**
 * The v2 server endpoint, sealed profile (PROTOCOL H.6–H.9, P.7; C7v2): the stateless challenge,
 * the used-token record, admission, supersede, key update, migration and the typed closes. The
 * transport-secured listener lands with M5 (C7v2).
 */

export type ConnIdV2 = number;

/** The reasons a server may send (C7v2's ServerClose): `incompatible`, `stalled` and the generic forms are unrepresentable. */
export type ServerClose =
  | { reason: 'closed' | 'inactivity' | 'superseded' | 'integrity_limit' | 'key_update_violation' | 'congestion' | 'resync_timeout' | 'nondeterminism' | 'sim_fault' | 'server_shutdown' | 'sim_culprit' | 'internal' | 'session_cost' | 'client_cost' }
  | { reason: 'protocol_violation'; cause: FatalCauseV2 }
  | { reason: 'exhausted'; which: ExhaustedWhich }
  | { reason: 'too_slow'; retryAfterMs: number }
  | { reason: 'application'; appCode: number };

/** An epoch key this listener can open tokens with. Erased once token time passes end + maxTtl + skew. */
export interface EpochKeyV2 {
  keyId: number;
  key: Uint8Array;
  /** The epoch's end, Unix ms; omitted: never erased here. */
  endMs?: number;
}

export interface NetServerV2Options {
  socket: DatagramSocket;
  protocolId: number;
  /** This listener's address set: one core-listener's. */
  addressSet: Addr[];
  epochKeys: EpochKeyV2[];
  admission: Admission;
  now: Now;
  unixNow: Now;
  /** The protocol entropy, required: Challenges, Refuses, path challenges and key rotations. */
  protocolEntropy: Entropy;
  /** The policy entropy, required: local-policy secrets only, so they never shift the protocol stream. */
  policyEntropy: Entropy;
  maxTtlMs?: number;
  timeoutMs?: number;
  flushIntervalMs?: number;
  /** 'production' (with its options) unless given; a ServerPolicyV2 (test only) pins local steps. */
  policy?: ServerPolicyV2 | Partial<ProductionPolicyV2Options>;
  /** The core's index: the CID's high 8 routing bits (handshake.md §2.6). */
  coreIndex?: number;
}

const MIN_INACTIVITY_TIMEOUT_MS = 5000;
/** At most 10 s, H.6. */
/** 3× budget (H.9): the challenge's size, MAX_DATAGRAM. */
const PATH_FRAME_BYTES = MAX_DATAGRAM_V2;
const PATH_MULTIPLIER = 3;
const MIN_DATA_DATAGRAM = SEALED_OVERHEAD_V2 + 6;
const DISCONNECT_REPEATS = 3;

interface TokenEntry {
  key: string;
  source: string;
  consumed: boolean;
  challenges: number;
  lastChallengeAt: number;
  /** The last Challenge in whole µs: the `issuedAt` its blob seals, which step 5 measures the lifetime from. */
  lastChallengeAtUs: bigint;
  expiresAt: number;
  identity: string;
  allocation: string;
  order: number;
}

interface UnvalidatedPath {
  received: number;
  sent: number;
  largest: number;
  challengeSent: boolean;
  /** The bytes of every challenge sent to it; the newest last. */
  outstanding: Uint8Array[];
  lastChallengeAt: number;
  startedAt: number;
}

interface Connection {
  id: ConnIdV2;
  cidKey: string;
  identity: string;
  allocation: Uint8Array;
  player: Uint8Array;
  state: SealedState;
  endpoint: ReliableEndpointV2;
  verify: VerifyBudgetV2;
  inbound: InboundBudget;
  transfer: TransferBucket | null;
  lastReceiveAt: number;
  /** H.9: where this connection sends now. */
  path: string;
  /** Null while the path is validated. */
  unvalidated: UnvalidatedPath | null;
  lastValidated: string;
  lastValidatedReceiveAt: number;
}

/** The reliable rate's bucket (C7v2): bytes of chunk, per (allocation, identity), kept across a supersede. */
class TransferBucket {
  private tokens: number;
  private last: number;
  private readonly rate: number;
  private readonly depth: number;

  constructor(rate: { bytesPerSecond: number; depthBytes: number }, now: number) {
    this.rate = rate.bytesPerSecond;
    this.depth = rate.depthBytes;
    this.tokens = rate.depthBytes;
    this.last = now;
  }

  available(now: number): number {
    this.tokens = Math.min(this.depth, this.tokens + ((now - this.last) * this.rate) / 1000);
    this.last = now;
    return this.tokens;
  }

  spend(bytes: number): void {
    this.tokens -= bytes;
  }
}

/** The canonical state of C7v2 (test only). */
export interface ServerCanonicalStateV2 {
  tokenTime: number;
  usedTokens: { key: string; source: string; consumed: boolean; challenges: number }[];
  connections: { cid: string; identity: string; sendPhase: number; receivePhase: number; firstM: number; window: { H: number; committed: number[] }; path: string; validated: boolean; budget: { received: number; sent: number } | null }[];
}

/** Its encoding, or a ConfigError for a set H.2's decoder would refuse: empty, family 7, unequal ports. */
function checkedAddrSet(set: readonly Addr[]): Uint8Array {
  try {
    return judgedAddrSet(set);
  } catch (e) {
    if (e instanceof ProtocolError) throw new ConfigError('addressSet', 'bad_address_set', e.message); // WireErrorV2 is one
    throw e;
  }
}

/** A monotonic `now` in ms as the whole µs a blob seals (`issuedAt`): step 5 and retention both measure on it. */
function micros(now: number): bigint {
  return BigInt(Math.round(now * 1000));
}

export class NetServerV2 {
  /** A connection exists (H.6 step 5). A superseded connection's onClose comes first. */
  onConnect: ((conn: ConnIdV2, info: { allocation: Uint8Array; player: Uint8Array; userData: Uint8Array }) => void) | undefined;
  onClose: ((conn: ConnIdV2, reason: CloseReasonV2) => void) | undefined;
  onMessage: ((conn: ConnIdV2, payload: Uint8Array, reliable: boolean) => void) | undefined;
  /** Drops and refusals by enumerated reason; every drop is counted, never silent. */
  readonly counters = newDropCounters();
  /** Answers sent, by kind. */
  readonly answers = { challenge: 0, cookieReply: 0, refuse: 0 };

  private readonly o: NetServerV2Options;
  private readonly profile = 0 as const;
  private readonly addrSetBytes: Uint8Array;
  private readonly policy: ServerPolicyV2;
  private readonly clock = new MonotonicGuard();
  private readonly maxTtlMs: number;
  private readonly timeoutMs: number;
  private tokenTimeMs = 0;
  private readonly epochKeys = new Map<number, EpochKeyV2>();
  private readonly cookieKeys: CookieKeys;
  private readonly blobKeys: BlobKeys;
  private readonly entries = new Map<string, TokenEntry>();
  /**
   * Every entry by its token's `expiresAt`, and those seconds in ascending order (review C-new-3), so
   * finding the entries past retention visits only those whose token has expired. A token's
   * `expiresAt` is within `maxTtl` and the skew of the token time it arrives at, so few seconds are held
   * at once and the sorted array's insert stays cheap.
   */
  private readonly expiry = new Map<number, Set<TokenEntry>>();
  private readonly expirySeconds: number[] = [];
  private readonly unconsumedByIdentity = new Map<string, TokenEntry[]>();
  private readonly entriesByAllocation = new Map<string, number>();
  private entryOrder = 0;
  private readonly byCid = new Map<string, Connection>();
  private readonly byId = new Map<ConnIdV2, Connection>();
  private readonly byIdentity = new Map<string, Connection>();
  private readonly transfers = new Map<string, TransferBucket>();
  private connectionsCreated = 0;
  private lastNow: number;
  private readonly hooks: TestHooks;

  constructor(options: NetServerV2Options) {
    refuseUndefinedEntropy(options, ['protocolEntropy', 'policyEntropy']);
    for (const field of ['protocolEntropy', 'policyEntropy'] as const) {
      if (typeof options[field]?.fill !== 'function') throw new ConfigError(field, 'entropy_undefined', 'a v2 server names its entropy; pass osEntropy in production');
    }
    this.o = options;
    checkNumber(options.protocolId, 'protocolId', { min: 0, max: 0xffffffff, integer: true });
    if ((options.protocolId & 0xffff) !== 2) throw new ConfigError('protocolId', 'above_maximum', `wire version ${options.protocolId & 0xffff} is not 2`);
    this.addrSetBytes = checkedAddrSet(options.addressSet);
    this.maxTtlMs = checkNumber(options.maxTtlMs ?? DEFAULT_MAX_TTL_MS, 'maxTtlMs', { min: 0, integer: true });
    this.timeoutMs = checkNumber(options.timeoutMs ?? MIN_INACTIVITY_TIMEOUT_MS, 'timeoutMs', { min: MIN_INACTIVITY_TIMEOUT_MS });
    for (const k of options.epochKeys) {
      checkNumber(k.keyId, 'keyId', { min: 0, max: 0xffffffff, integer: true });
      if (k.key.length !== 32) throw new ConfigError('key', 'wrong_length', `an epoch key of ${k.key.length} bytes`);
      if (k.endMs !== undefined) checkNumber(k.endMs, 'endMs', { min: 0 });
      this.epochKeys.set(k.keyId, { ...k, key: new Uint8Array(k.key) }); // its own copy, zeroed at erasure
    }
    if (options.coreIndex !== undefined) checkNumber(options.coreIndex, 'coreIndex', { min: 0, max: 255, integer: true });
    if (options.flushIntervalMs !== undefined) checkNumber(options.flushIntervalMs, 'flushIntervalMs', { min: 1, max: 3_600_000 });
    const start = options.now();
    this.clock.check(start);
    this.clock.advance(start);
    this.lastNow = start;
    const given = options.policy;
    if (given !== undefined && 'kind' in given && !isMintedPolicy(given)) throw new ConfigError('policy', 'not_for_production', 'a policy object must come from productionPolicyV2 or the test seam');
    this.policy = given !== undefined && 'kind' in given ? (given as ServerPolicyV2) : productionPolicyV2((given ?? {}) as Partial<ProductionPolicyV2Options>, options.policyEntropy, start);
    checkServerPolicy(this.policy);
    this.hooks = testHooksOf(options);
    if (this.hooks.keys !== undefined) {
      this.cookieKeys = new CookieKeys(this.hooks.keys.cookie);
      this.blobKeys = new BlobKeys(this.hooks.keys.blob);
    } else {
      const keys = new Uint8Array(64);
      options.protocolEntropy.fill(keys);
      this.cookieKeys = new CookieKeys({ tag: 1, key: keys.subarray(0, 32), startedAtMs: start }); // each store takes its own copy
      this.blobKeys = new BlobKeys({ tag: 1, key: keys.subarray(32), startedAtMs: start });
      wipe('server.initKeys', keys);
    }
    options.socket.onReceive((from, data) => {
      try {
        this.handleDatagram(from, data, options.now(), options.unixNow());
      } catch (e) {
        // The driver's clock stepped back, or a draw was refused: the datagram counts as never received.
        if (e instanceof ClockError || e instanceof EntropyError) return;
        throw e;
      }
    });
  }

  get connections(): ConnIdV2[] {
    return [...this.byId.keys()];
  }

  get tokenTime(): number {
    return this.tokenTimeMs;
  }

  stats(conn: ConnIdV2): EndpointStatsV2 | undefined {
    return this.byId.get(conn)?.endpoint.stats;
  }

  /** Whether the connection's breaker floor holds: the model pauses a pending State (C6v2). */
  onFloor(conn: ConnIdV2): boolean {
    return this.byId.get(conn)?.endpoint.onFloor ?? false;
  }

  link(conn: ConnIdV2): MessageLinkV2 {
    return {
      sendReliable: (payload) => this.send(conn, payload, true),
      sendUnreliable: (payload) => this.send(conn, payload, false),
      unreliableQueued: () => this.byId.get(conn)?.endpoint.unreliableQueued ?? false,
    };
  }

  send(conn: ConnIdV2, payload: Uint8Array, reliable: boolean): void {
    const c = this.connection(conn);
    try {
      if (reliable) c.endpoint.sendReliable(payload);
      else c.endpoint.sendUnreliable(payload);
    } catch (e) {
      if (e instanceof SendErrorV2 && e.code === 'ids_exhausted') this.closeConnection(c, { reason: 'exhausted', which: 2 }, 'local', true);
      throw e;
    }
  }

  disconnect(conn: ConnIdV2, reason: ServerClose): void {
    checkCloseFields(reason);
    this.closeConnection(this.connection(conn), reason, 'local', true);
  }

  private connection(conn: ConnIdV2): Connection {
    const c = this.byId.get(conn);
    if (c === undefined) throw new SendErrorV2('unknown_connection', `connection ${conn} does not exist or has closed`);
    return c;
  }

  // ---------------------------------------------------------------- transmit

  /** Runs timers and sends. Throws ClockError for a backward `now`, changing nothing. */
  update(now = this.o.now()): void {
    this.clock.check(now);
    this.clock.advance(now);
    this.lastNow = now;
    this.rotateKeys(now);
    for (const conn of [...this.byId.values()]) {
      if (this.byId.get(conn.id) !== conn) continue; // an onClose earlier in this loop closed it: its keys are zero
      if (now - conn.lastReceiveAt > this.timeoutMs) {
        this.closeConnection(conn, { reason: 'inactivity' }, 'local', true);
        continue;
      }
      conn.state.expirePrevious(now);
      this.pathTimers(conn, now);
      if (this.byId.get(conn.id) === conn) this.transmit(conn, now);
    }
    this.pruneEntries(now);
  }

  private transmit(conn: Connection, now: number): void {
    for (;;) {
      if (conn.state.integrityExceeded) {
        this.closeConnection(conn, { reason: 'integrity_limit' }, 'local', true);
        return;
      }
      const limits: PollLimits = {};
      const room = this.pathRoom(conn);
      if (room !== null) {
        if (room < MIN_DATA_DATAGRAM) {
          if ((conn.endpoint.nextDeadline() ?? Infinity) <= now) this.counters.path_budget++;
          return;
        }
        limits.maxBodyBytes = room - MIN_DATA_DATAGRAM;
      }
      if (conn.transfer !== null) limits.reliableAllowance = conn.transfer.available(now);
      let plain: Uint8Array | null;
      try {
        plain = conn.endpoint.pollPacket(now, limits);
      } catch (e) {
        if (!(e instanceof PollErrorV2) || e.code === 'backward_time' || e.code === 'time_overflow') throw e;
        this.closeOnPollError(conn, e.code);
        return;
      }
      if (conn.endpoint.heldByBodyLimit) this.counters.path_budget++; // S13: not made, and counted
      if (plain === null) return;
      if (conn.transfer !== null) {
        const written = conn.endpoint.core.lastWritten;
        if (written !== null) for (const f of written.fragments) conn.transfer.spend(f.bytes);
      }
      const datagram = conn.state.seal('data', plain, conn.endpoint.core.sendCount, now, conn.endpoint);
      this.sendOnPath(conn, datagram);
    }
  }

  private closeOnPollError(conn: Connection, code: 'send_limit' | 'counter_limit' | 'invalid_plan' | 'congestion'): void {
    if (code === 'congestion') this.closeConnection(conn, { reason: 'congestion' }, 'local', true);
    else if (code === 'invalid_plan') this.closeConnection(conn, { reason: 'internal' }, 'local', true);
    else this.closeConnection(conn, { reason: 'exhausted', which: (code === 'counter_limit' ? 0 : 1) as ExhaustedWhich }, 'local', false);
  }

  /** The largest datagram H.9 lets go to an unvalidated path now; null when the path is validated. */
  private pathRoom(conn: Connection): number | null {
    const p = conn.unvalidated;
    if (p === null) return null;
    const left = PATH_MULTIPLIER * p.received - p.sent - (p.challengeSent ? 0 : PATH_FRAME_BYTES);
    return Math.min(left, p.largest);
  }

  private sendOnPath(conn: Connection, datagram: Uint8Array): void {
    if (conn.unvalidated !== null) conn.unvalidated.sent += datagram.length;
    this.o.socket.send(conn.path, datagram);
  }

  /** H.9: the challenge goes first once the budget covers it; a retry draws new bytes; a timeout goes back. */
  private pathTimers(conn: Connection, now: number): void {
    const p = conn.unvalidated;
    if (p === null) return;
    if (now >= p.startedAt + this.policy.pathValidationTimeoutMs) {
      conn.path = conn.lastValidated;
      conn.unvalidated = null;
      return;
    }
    const covered = PATH_MULTIPLIER * p.received - p.sent >= PATH_FRAME_BYTES;
    const due = !p.challengeSent || now >= p.lastChallengeAt + this.policy.pathRetryMs;
    if (!covered || !due) return;
    const bytes = new Uint8Array(8);
    try {
      this.o.protocolEntropy.fill(bytes);
    } catch (e) {
      if (!(e instanceof EntropyError)) throw e;
      this.counters.entropy_refused++; // sends nothing; the path stays capped; tried again next time (H.5)
      return;
    }
    try {
      const written = conn.endpoint.writePathPacket(now, { pathChallenge: bytes });
      this.sendOnPath(conn, conn.state.seal('data', written.bytes, written.counter, now, conn.endpoint));
    } catch (e) {
      if (!(e instanceof WriteErrorV2)) throw e;
      this.closeOnPollError(conn, e.code);
      return;
    }
    p.challengeSent = true;
    p.lastChallengeAt = now;
    p.outstanding.push(bytes);
    if (p.outstanding.length > 8) p.outstanding.shift();
  }

  private rotateKeys(now: number): void {
    const cookie = this.policy.cookiePeriodMs;
    if (cookie !== null && now >= this.cookieKeys.current.startedAtMs + cookie) {
      const key = this.drawKey();
      if (key !== null) this.cookieKeys.rotate(key, now);
    }
    const blob = this.policy.blobPeriodMs;
    if (blob !== null && now >= this.blobKeys.current.startedAtMs + blob) {
      const key = this.drawKey();
      if (key !== null) this.blobKeys.rotate(key, now);
    }
    for (const [id, k] of this.epochKeys) {
      if (k.endMs !== undefined && this.tokenTimeMs >= k.endMs + this.maxTtlMs + TOKEN_SKEW_MS) {
        wipe('server.epochKey', k.key);
        this.epochKeys.delete(id);
      }
    }
  }

  /**
   * A hook on the receive path (R2-4): what it returns can be wrong, and a token holder's datagram
   * must never throw through socket.onReceive, so a ConfigError is a counted drop. Another throw is
   * a bug, and propagates.
   */
  private admissionHook<T>(hook: () => T): T | null {
    try {
      return hook();
    } catch (e) {
      if (e instanceof ConfigError) return null;
      throw e;
    }
  }

  private drawKey(): Uint8Array | null {
    const key = new Uint8Array(32);
    try {
      this.o.protocolEntropy.fill(key);
      return key;
    } catch (e) {
      if (!(e instanceof EntropyError)) throw e;
      this.counters.entropy_refused++;
      return null;
    }
  }

  /** Frees every entry past H.6's retention at the stored token time (`update`). */
  private pruneEntries(now: number): void {
    this.freeEntries(this.deadEntries(now, this.tokenTimeMs));
  }

  /**
   * Whether `entry` is past H.6's retention at `tokenTime`: its token expired, and more than a blob lifetime since its
   * last Challenge. Strict, so retention ends exactly where step 5 stops accepting a blob (review IDX-1).
   */
  private pastRetention(entry: TokenEntry, now: number, tokenTime: number): boolean {
    // On the whole µs step 5 measures the blob on, so retention ends exactly where step 5 refuses (review IDX3-1).
    return tokenTime >= entry.expiresAt * 1000 && micros(now) - entry.lastChallengeAtUs > BigInt(this.policy.blobLifetimeMs * 1000);
  }

  /**
   * The entries past H.6's retention at `tokenTime`, which step 15 treats as absent (PROTOCOL v2 V13,
   * M2-E37). Nothing is freed here: a refused draw changes nothing (H.5), so step 15 frees them only once
   * its datagram commits (review C-new-1).
   */
  private deadEntries(now: number, tokenTime: number): TokenEntry[] {
    // Only an expired token's entry can be past retention: expiresAt × 1000 ≤ token time.
    const bound = Math.floor(tokenTime / 1000);
    const dead: TokenEntry[] = [];
    for (const second of this.expirySeconds) {
      if (second > bound) break;
      for (const e of this.expiry.get(second)!) if (this.pastRetention(e, now, tokenTime)) dead.push(e);
    }
    return dead;
  }

  /** The first index in `expirySeconds` at or above `second`. */
  private expiryPlace(second: number): number {
    let lo = 0;
    let hi = this.expirySeconds.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.expirySeconds[mid]! < second) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  private indexEntry(entry: TokenEntry): void {
    let set = this.expiry.get(entry.expiresAt);
    if (set === undefined) {
      set = new Set();
      this.expiry.set(entry.expiresAt, set);
      this.expirySeconds.splice(this.expiryPlace(entry.expiresAt), 0, entry.expiresAt);
    }
    set.add(entry);
  }

  private unindexEntry(entry: TokenEntry): void {
    const set = this.expiry.get(entry.expiresAt);
    if (set === undefined) return;
    set.delete(entry);
    if (set.size === 0) {
      this.expiry.delete(entry.expiresAt);
      this.expirySeconds.splice(this.expiryPlace(entry.expiresAt), 1);
    }
  }

  private freeEntries(dead: readonly TokenEntry[]): void {
    for (const e of dead) if (this.entries.get(e.key) === e) this.removeEntry(e);
  }

  /** A step-15-or-later drop: the datagram commits, so its dead entries are freed. */
  private ignoreFreeing(dead: readonly TokenEntry[], reason: DropReason): DispositionV2 {
    this.freeEntries(dead);
    return this.ignore(reason);
  }

  private removeEntry(entry: TokenEntry): void {
    this.entries.delete(entry.key);
    this.unindexEntry(entry);
    this.entriesByAllocation.set(entry.allocation, (this.entriesByAllocation.get(entry.allocation) ?? 1) - 1);
    const list = this.unconsumedByIdentity.get(entry.identity);
    if (list !== undefined) {
      const i = list.indexOf(entry);
      if (i >= 0) list.splice(i, 1);
      if (list.length === 0) this.unconsumedByIdentity.delete(entry.identity);
    }
  }

  // ---------------------------------------------------------------- receive

  /**
   * One received datagram, with the caller's monotonic `now`, Unix time and ECN codepoint. Throws
   * ClockError for a backward or non-finite `now`, and EntropyError for a refused draw; either way
   * the datagram counts as never received (H.5). Never throws on the bytes themselves.
   */
  handleDatagram(from: string, data: Uint8Array, now: number, unixMs: number, ecn: EcnCodepoint = 0): DispositionV2 {
    this.clock.check(now);
    if (!Number.isFinite(unixMs)) throw new ClockError('time_overflow', `Unix time ${unixMs} is not finite`);
    const tokenTime = Math.max(this.tokenTimeMs, unixMs);
    this.lastNow = now;
    const disposition = this.process(from, data, now, tokenTime, ecn);
    this.clock.advance(now);
    this.tokenTimeMs = tokenTime;
    return disposition;
  }

  private ignore(reason: DropReason): DispositionV2 {
    this.counters[reason]++;
    return 'ignore';
  }

  private process(from: string, data: Uint8Array, now: number, tokenTime: number, ecn: EcnCodepoint): DispositionV2 {
    if (data.length === 0 || data.length > MAX_DATAGRAM_V2) return this.ignore('size');
    let source: Addr;
    try {
      source = parseSocketAddress(from);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('source_invalid');
      throw e;
    }
    const b0 = data[0]!;
    if (b0 >= PacketTypeV2.DataPhase0 && b0 <= PacketTypeV2.DisconnectPhase1) return this.receiveShort(from, source, data, now, ecn);
    if (b0 === PacketTypeV2.ConnectRequest) return this.receiveConnectRequest(from, source, data, now, tokenTime);
    if (b0 === PacketTypeV2.ChallengeResponse) return this.receiveChallengeResponse(from, source, data, now);
    return this.ignore('wrong_type');
  }

  private commitCharges(charges: Charge[]): void {
    charges.length = 0;
  }

  private refundCharges(charges: Charge[]): void {
    for (const c of charges) c.refund();
    charges.length = 0;
  }

  /** H.7 ConnectRequest. Draw before state: a refused draw refunds every charge and changes nothing. */
  private receiveConnectRequest(from: string, source: Addr, data: Uint8Array, now: number, tokenTime: number): DispositionV2 {
    if (data.length !== HS_UDP) return this.ignore('size');
    if (longHeaderProtocolId(data) !== this.o.protocolId) return this.ignore('protocol');
    let cr: ConnectRequestV2;
    try {
      cr = decodeConnectRequestV2(data, HS_UDP);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('malformed');
      throw e;
    }
    if (checkTokenTime(cr.expiresAt, tokenTime, this.maxTtlMs) !== 'valid') return this.ignore('token_time');
    const epoch = this.epochKeys.get(cr.keyId);
    if (epoch === undefined) return this.ignore('unknown_key');
    // Step 6, local: the cookie, charging nothing else.
    if (this.policy.cookieRequired(now)) {
      const period = this.cookieKeys.byTag(cr.cookieTag);
      const present = cr.cookieTag !== 0 && period !== undefined;
      const good = present && timingSafeSame(cookieMac(period.key, this.o.protocolId, cr.cookieTag, source), cr.cookie);
      if (!good) {
        if (present) this.counters.bad_cookie++;
        if (this.policy.cookieBudget(source, data.length, now) === null) return this.ignore('cookie_budget');
        const current = this.cookieKeys.current;
        this.o.socket.send(from, encodeCookieReply({ protocolId: this.o.protocolId, clientRandom: cr.clientRandom, cookieTag: current.tag, cookie: cookieMac(current.key, this.o.protocolId, current.tag, source) }));
        this.answers.cookieReply++;
        return 'ignore';
      }
    }
    // Step 7, local: the pre-open budget. A drop anywhere below keeps it; a refused draw returns it.
    const charges: Charge[] = [];
    const open = this.policy.openBudget(source, data.length, now);
    if (open === null) return this.ignore('open_budget');
    charges.push(open);
    // Step 8: the used-token entry, before the AEAD.
    const entryKey = `${cr.keyId}:${hexOf(cr.nonce)}`;
    const sourceId = sourceKey(source);
    const entry = this.entries.get(entryKey);
    if (entry !== undefined) {
      if (entry.consumed) return this.ignore('token_consumed');
      if (entry.source !== sourceId) return this.ignore('token_elsewhere');
      if (now < entry.lastChallengeAt + this.policy.challengePacingMs) return this.ignore('challenge_pacing');
      if (entry.challenges >= this.policy.challengeCap) return this.ignore('challenge_cap');
    }
    // Steps 9–12.
    const plain = openTokenV2(epoch.key, cr.nonce, this.o.protocolId, cr.keyId, cr.expiresAt, cr.sealedToken);
    if (plain === null) return this.ignore('token_open');
    let token: TokenV2Plaintext;
    try {
      token = decodeTokenV2Plaintext(plain);
    } catch (e) {
      if (e instanceof TokenV2Error) return this.ignore('token_malformed');
      throw e;
    } finally {
      wipe('server.tokenPlain', plain);
    }
    try {
      return this.answerRequest(from, source, data, now, tokenTime, cr, token, entry, entryKey, sourceId, charges);
    } finally {
      wipe('server.kTok', token.kTok);
    }
  }

  /** H.7 ConnectRequest, steps 11–18, with the token open. */
  private answerRequest(from: string, source: Addr, data: Uint8Array, now: number, tokenTime: number, cr: ConnectRequestV2, token: TokenV2Plaintext, entry: TokenEntry | undefined, entryKey: string, sourceId: string, charges: Charge[]): DispositionV2 {
    if (!sameAddrSet(token.addrSet, this.o.addressSet)) return this.ignore('wrong_address');
    if (token.suite !== 1 && token.suite !== 2) return this.ignore('unknown_suite');
    const shareIsZero = isAllZero(cr.clientShare);
    if (token.suite === 2 ? !shareIsZero : shareIsZero) return this.ignore('malformed');
    const th = transcriptHash(data);
    // Steps 13 and 14: at_request, once. No entry is created or updated by these.
    const admit = this.admissionHook(() => {
      return checkAdmit(this.o.admission.atRequest(token.allocationId, token.simId, token.playerId));
    });
    if (admit === null) return this.ignore('admission_fault');
    if (!admit.admit && (admit.reason === 'allocation_unknown' || admit.reason === 'identity_refused' || admit.reason === 'rejoin_backoff')) {
      return this.sendRefuse(from, cr, token, th, admit, charges, null);
    }
    // Step 15, local, in order.
    const identity = `${hexOf(token.allocationId)}:${hexOf(token.playerId)}`;
    const allocation = hexOf(token.allocationId);
    // An entry past H.6's retention at this datagram's token time neither counts toward a cap nor is chosen
    // for eviction (PROTOCOL v2 V13, M2-E37). They are `dead`, and freed only when the datagram commits:
    // every drop from here on and the record, never a refused draw (H.5; review C-new-1). The identity's own
    // are read on every new entry, the whole record's only when a cap binds, as Rust's.
    let dead: TokenEntry[] = [];
    let whole = false;
    if (entry === undefined) {
      dead = (this.unconsumedByIdentity.get(identity) ?? []).filter((e) => this.pastRetention(e, now, tokenTime));
      if (this.entries.size - dead.length >= this.policy.coreTokenCap) {
        dead = this.deadEntries(now, tokenTime);
        whole = true;
      }
      if (this.entries.size - dead.length >= this.policy.coreTokenCap) return this.ignoreFreeing(dead, 'core_tokens');
    }
    const config = this.admissionHook(() => checkConnectionConfig(this.o.admission.connectionConfig(token.allocationId)));
    if (config === null) return this.ignoreFreeing(dead, 'admission_fault');
    let evict: TokenEntry | null = null;
    if (entry === undefined) {
      const live = (this.unconsumedByIdentity.get(identity) ?? []).filter((e) => !dead.includes(e));
      if (live.length >= this.policy.identityTokenCap) evict = live[0]!;
      const cap = config.tokenCap ?? this.policy.defaultAllocationTokenCap;
      const held = (d: readonly TokenEntry[]): number => (this.entriesByAllocation.get(allocation) ?? 0) - d.filter((e) => e.allocation === allocation).length - (evict === null ? 0 : 1);
      if (held(dead) >= cap && !whole) dead = this.deadEntries(now, tokenTime);
      if (held(dead) >= cap) return this.ignoreFreeing(dead, 'allocation_tokens');
    }
    const allocationCharge = this.policy.allocationBudget(allocation, config, now);
    if (allocationCharge === null) return this.ignoreFreeing(dead, 'allocation_budget');
    charges.push(allocationCharge);
    const serverCharge = this.policy.handshakeBudget(now);
    if (serverCharge === null) return this.ignoreFreeing(dead, 'handshake_budget');
    charges.push(serverCharge);
    const record = (): void => {
      this.freeEntries(dead);
      this.recordEntry(entryKey, entry, evict, sourceId, cr.expiresAt, identity, allocation, now);
    };
    // Step 16: policy.
    if (!admit.admit) return this.sendRefuse(from, cr, token, th, admit, charges, record);
    // A blob key at its seal limit rotates first: a refused rotation draw is a refused draw (H.5), before
    // the datagram has consumed anything.
    if (this.blobKeys.current.counter >= BLOB_SEAL_LIMIT) {
      const key = new Uint8Array(32);
      this.drawOrRefund(key, charges);
      this.blobKeys.rotate(key, now);
    }
    // Step 17: draw, then compute.
    const drawn = new Uint8Array(70);
    this.drawOrRefund(drawn, charges);
    const serverRandom = drawn.slice(0, 32);
    const secret = drawn.slice(32, 64);
    const cid = new Uint8Array(8);
    cid[0] = this.o.coreIndex ?? 0;
    cid.set(drawn.subarray(64, 70), 2);
    wipe('server.draw', drawn);
    let serverShare: Uint8Array;
    let dh: Uint8Array;
    if (token.suite === 1) {
      const shared = x25519Shared(secret, cr.clientShare);
      if (shared === null) {
        wipe('server.secretOnBadShare', secret);
        record(); // a `share` drop counts against the token's pacing and cap (review X)
        return this.ignore('share');
      }
      serverShare = x25519Public(secret);
      dh = shared;
    } else {
      serverShare = new Uint8Array(32);
      dh = new Uint8Array(32);
    }
    wipe('server.secret', secret);
    const secrets = deriveAttemptSecrets({ kTok: token.kTok, dh, clientRandom: cr.clientRandom, serverRandom, protocolId: this.o.protocolId, profile: this.profile, addrSet: this.addrSetBytes, th, clientShare: cr.clientShare, serverShare });
    wipe('server.dh', dh);
    const blobKey = this.blobKeys.current;
    const blob = sealBlob(blobKey.key, this.o.protocolId, blobKey.tag, this.blobKeys.nextCounter(), {
      cid,
      c2sSecret: secrets.c2s,
      s2cSecret: secrets.s2c,
      keyId: cr.keyId,
      nonce: cr.nonce,
      issuedAt: micros(now),
      source,
      allocationId: token.allocationId,
      playerId: token.playerId,
      expiresAt: cr.expiresAt,
      userData: token.userData,
    });
    const head = encodeChallengeHead({ protocolId: this.o.protocolId, cid, clientRandom: cr.clientRandom, cookieTag: cr.cookieTag, cookie: cr.cookie, serverRandom, serverShare, blob });
    const s2cKey = packetKey(secrets.s2c);
    const sealed = aeadSeal(s2cKey, nonceFromCounter(0), head, new Uint8Array(data.length - head.length - 16));
    wipe('server.attemptKeys', s2cKey, secrets.c2s, secrets.s2c);
    const out = new Uint8Array(data.length);
    out.set(head);
    out.set(sealed, head.length);
    // Step 18.
    record();
    this.commitCharges(charges);
    this.o.socket.send(from, out);
    this.answers.challenge++;
    return 'accept';
  }

  private drawOrRefund(out: Uint8Array, charges: Charge[]): void {
    try {
      this.o.protocolEntropy.fill(out);
    } catch (e) {
      if (e instanceof EntropyError) {
        this.refundCharges(charges);
        this.counters.entropy_refused++;
      }
      throw e;
    }
  }

  private recordEntry(key: string, entry: TokenEntry | undefined, evict: TokenEntry | null, source: string, expiresAt: number, identity: string, allocation: string, now: number): void {
    if (entry !== undefined) {
      entry.challenges++;
      entry.lastChallengeAt = now;
      entry.lastChallengeAtUs = micros(now);
      return;
    }
    if (evict !== null) this.removeEntry(evict);
    const fresh: TokenEntry = { key, source, consumed: false, challenges: 1, lastChallengeAt: now, lastChallengeAtUs: micros(now), expiresAt, identity, allocation, order: this.entryOrder++ };
    this.entries.set(key, fresh);
    this.indexEntry(fresh);
    this.entriesByAllocation.set(allocation, (this.entriesByAllocation.get(allocation) ?? 0) + 1);
    const list = this.unconsumedByIdentity.get(identity);
    if (list === undefined) this.unconsumedByIdentity.set(identity, [fresh]);
    else list.push(fresh);
  }

  private sendRefuse(from: string, cr: ConnectRequestV2, token: TokenV2Plaintext, th: Uint8Array, refusal: Extract<Admit, { admit: false }>, charges: Charge[], record: (() => void) | null): DispositionV2 {
    const plain = encodeRefusePlaintext(refusal.reason === 'rejoin_backoff' ? { reason: RefuseReason.rejoin_backoff, retryAfterMs: refusal.retryAfterMs } : { reason: RefuseReason[refusal.reason] });
    const serverRandom = new Uint8Array(32);
    this.drawOrRefund(serverRandom, charges);
    if (record !== null) record();
    this.commitCharges(charges);
    const key = deriveRefuseKey({ kTok: token.kTok, clientRandom: cr.clientRandom, serverRandom, protocolId: this.o.protocolId, profile: this.profile, addrSet: this.addrSetBytes, th });
    const head = encodeRefuseHead({ protocolId: this.o.protocolId, clientRandom: cr.clientRandom, cookieTag: cr.cookieTag, cookie: cr.cookie, serverRandom });
    const sealed = aeadSeal(key, nonceFromCounter(0), head, plain);
    wipe('server.refuseKey', key);
    const out = new Uint8Array(head.length + sealed.length);
    out.set(head);
    out.set(sealed, head.length);
    this.o.socket.send(from, out);
    this.answers.refuse++;
    return 'refuse';
  }

  /** H.7 ChallengeResponse. */
  private receiveChallengeResponse(from: string, source: Addr, data: Uint8Array, now: number): DispositionV2 {
    let cs: ChallengeResponseDecoded;
    try {
      cs = decodeChallengeResponse(data);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('malformed');
      throw e;
    }
    if (cs.counter >= BigInt(COUNTER_LIMIT_V2)) return this.ignore('counter');
    const charge = this.policy.responseVerify(source, cs.cid, data.length, now);
    if (charge === null) return this.ignore('verify_budget');
    const period = this.blobKeys.byTag(cs.blob[0]!);
    if (period === undefined) return this.ignore('blob_open');
    const opened = openBlob(period.key, this.o.protocolId, cs.blob);
    if (opened === null) return this.ignore('blob_open');
    let blob: BlobPlaintext;
    try {
      blob = decodeBlobPlaintext(opened);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('blob_malformed');
      throw e;
    } finally {
      wipe('server.blobPlain', opened);
    }
    try {
      return this.acceptResponse(from, source, now, cs, blob, charge);
    } finally {
      wipe('server.blobSecrets', blob.c2sSecret, blob.s2cSecret);
    }
  }

  /** H.7 ChallengeResponse, steps 5–12, with the blob open. */
  private acceptResponse(from: string, source: Addr, now: number, cs: ChallengeResponseDecoded, blob: BlobPlaintext, charge: Charge): DispositionV2 {
    if (micros(now) - blob.issuedAt > BigInt(this.policy.blobLifetimeMs * 1000)) return this.ignore('blob_expired');
    if (!sameAddr(blob.source, source)) return this.ignore('address_mismatch');
    if (!timingSafeSame(blob.cid, cs.cid)) return this.ignore('cid_mismatch');
    const entry = this.entries.get(`${blob.keyId}:${hexOf(blob.nonce)}`);
    if (entry === undefined || entry.consumed) return this.ignore('token_consumed');
    const counter = Number(cs.counter);
    const c2sKey = packetKey(blob.c2sSecret);
    const opensAs = aeadOpen(c2sKey, nonceFromCounter(counter), cs.aad, cs.tag);
    wipe('server.c2sKey', c2sKey);
    if (opensAs === null || opensAs.length !== 0) return this.ignore('response_open');
    const verdict = this.admissionHook(() => checkVerdict(this.o.admission.atResponse(blob.allocationId, blob.playerId)));
    if (verdict === null) return this.ignore('admission_fault');
    if (verdict === 'refused_since') return this.ignore('refused_since');
    const cidKey = hexOf(blob.cid);
    if (this.byCid.has(cidKey)) return this.ignore('cid_collision');
    const identity = `${hexOf(blob.allocationId)}:${hexOf(blob.playerId)}`;
    const old = this.byIdentity.get(identity);
    if (verdict === 'capacity' || this.byId.size - (old === undefined ? 0 : 1) >= this.policy.maxConnections) return this.ignore('capacity');
    // Judged after every H.7 drop, and before anything moves.
    const config = this.admissionHook(() => checkConnectionConfig(this.o.admission.connectionConfig(blob.allocationId)));
    if (config === null) return this.ignore('admission_fault');
    // Step 12: H.6 step 5.
    if (old !== undefined) this.closeConnection(old, { reason: 'superseded' }, 'local', true);
    entry.consumed = true;
    const list = this.unconsumedByIdentity.get(entry.identity);
    if (list !== undefined) {
      const i = list.indexOf(entry);
      if (i >= 0) list.splice(i, 1);
      if (list.length === 0) this.unconsumedByIdentity.delete(entry.identity);
    }
    const endpoint = new ReliableEndpointV2(
      attachTestHooks(
        {
          now,
          receiver: 'server' as const,
          start: { sent: 0, remote: counter },
          config: perModelReliableConfig({ role: 'server', maxServerToClient: config.maxServerToClient }),
          ...(this.o.flushIntervalMs === undefined ? {} : { flushIntervalMs: this.o.flushIntervalMs }),
        },
        this.policy.scheduler === 'null' ? { nullScheduler: true } : {},
      ),
    );
    const state = new SealedState({
      cid: blob.cid,
      sendSecret: blob.s2cSecret,
      receiveSecret: blob.c2sSecret,
      committed: counter,
      now,
      previousKeyGraceMs: this.policy.previousKeyGraceMs,
      ...(this.hooks.keyUpdateAfterPackets === undefined ? {} : { keyUpdateAfterPackets: this.hooks.keyUpdateAfterPackets }),
      ...(this.hooks.failedVerifications === undefined ? {} : { failedVerifications: this.hooks.failedVerifications }),
    });
    let transfer: TransferBucket | null = null;
    if (config.reliableRate !== undefined) {
      transfer = this.transfers.get(identity) ?? new TransferBucket(config.reliableRate, now);
      this.transfers.set(identity, transfer);
    }
    const conn: Connection = {
      id: ++this.connectionsCreated,
      cidKey,
      identity,
      allocation: blob.allocationId,
      player: blob.playerId,
      state,
      endpoint,
      verify: this.policy.connectionVerify(now),
      inbound: this.policy.inbound(config.tickRate, now),
      transfer,
      lastReceiveAt: now,
      path: from,
      unvalidated: null,
      lastValidated: from,
      lastValidatedReceiveAt: now,
    };
    this.byCid.set(cidKey, conn);
    this.byId.set(conn.id, conn);
    this.byIdentity.set(identity, conn);
    // Only the commit: every drop of steps 9 to 11 keeps its charge (M2-E14).
    charge.refund(); // an authenticated ChallengeResponse has no step 7 (C7v2)
    this.onConnect?.(conn.id, { allocation: blob.allocationId, player: blob.playerId, userData: blob.userData });
    return 'accept';
  }

  /** P.7, after H.7's gate. */
  private receiveShort(from: string, source: Addr, data: Uint8Array, now: number, ecn: EcnCodepoint): DispositionV2 {
    if (data.length < 11) return this.ignore('malformed');
    const conn = this.byCid.get(hexOf(data.subarray(1, 9)));
    if (conn === undefined) return this.ignore('unknown_cid');
    if (data.length < SEALED_OVERHEAD_V2) return this.ignore('malformed');
    const header = readShortHeader(data, this.profile);
    // Step 2, local.
    const onPath = from === conn.path;
    const charge = onPath ? (conn.verify.take(now) ?? this.policy.verifyPool(data.length, now)) : this.policy.prefixVerify(source, data.length, now);
    if (charge === null) return this.ignore('verify_budget');
    // Steps 3–6.
    const opened = conn.state.open(data, header, now);
    if (!opened.ok) {
      this.counters[opened.drop]++;
      if (conn.state.integrityExceeded) this.closeConnection(conn, { reason: 'integrity_limit' }, 'local', true);
      return 'ignore';
    }
    conn.lastReceiveAt = now;
    conn.endpoint.core.noteEcn(ecn);
    const validatedBefore = conn.lastValidatedReceiveAt;
    if (from === conn.lastValidated) conn.lastValidatedReceiveAt = now;
    if (onPath && conn.unvalidated !== null) {
      conn.unvalidated.received += data.length;
      conn.unvalidated.largest = Math.max(conn.unvalidated.largest, data.length);
    }
    if (opened.violation) {
      this.closeConnection(conn, { reason: 'key_update_violation' }, 'local', true);
      return 'fatal';
    }
    // Step 7, local: the inbound budget. Only a datagram that passes it refunds its verify charge (C7v2).
    if (!conn.inbound.take(data.length, now)) {
      this.counters.post_auth_limited++;
      return 'ignore_after_auth';
    }
    charge.refund();
    // Step 8.
    if (header.kind === 'disconnect') {
      const reason = decodeClosePlaintext(opened.plain, 'server');
      if (reason.reason === 'close_malformed') this.counters.close_malformed++;
      this.closeConnection(conn, reason, 'peer', false);
      return 'accept';
    }
    // Steps 10–14.
    const before = conn.endpoint.stats;
    const result = conn.endpoint.receive(opened.plain, now, { counter: opened.counter, newest: opened.newest, datagramBytes: data.length });
    if (result.disposition === 'ignore_after_auth') {
      this.counters.stale++;
      return 'ignore_after_auth';
    }
    if (result.disposition === 'fatal') {
      this.closeConnection(conn, { reason: 'protocol_violation', cause: result.cause }, 'local', true);
      return 'fatal';
    }
    const after = conn.endpoint.stats;
    this.counters.extension_skipped += result.extensionsSkipped;
    if (result.ecnDecreased) this.counters.ecn_decrease++;
    this.counters.feedback_rate += after.feedbackRate - before.feedbackRate;
    conn.state.noteAcknowledged(result.acknowledged);
    for (const response of result.pathResponses) this.recordPathResponse(conn, from, response, now);
    // Step 15: only an ACCEPTED newest packet moves the path.
    if (opened.newest && from !== conn.path) this.movePath(conn, from, data.length, now, validatedBefore);
    for (const d of result.deliveries) {
      if (this.byId.get(conn.id) !== conn) break;
      this.onMessage?.(conn.id, d.bytes, d.reliable);
    }
    return 'accept';
  }

  private recordPathResponse(conn: Connection, from: string, response: Uint8Array, now: number): void {
    const p = conn.unvalidated;
    if (p !== null && from === conn.path && p.outstanding.some((b) => timingSafeSame(b, response))) {
      conn.unvalidated = null;
      conn.lastValidated = from;
      conn.lastValidatedReceiveAt = now;
      return;
    }
    this.counters.path_unmatched++;
  }

  /** H.9's path change, at P.7 step 15. */
  private movePath(conn: Connection, from: string, bytes: number, now: number, validatedBefore: number): void {
    conn.path = from;
    if (from === conn.lastValidated && now <= validatedBefore + this.timeoutMs) {
      conn.unvalidated = null;
      return;
    }
    conn.unvalidated = { received: bytes, sent: 0, largest: bytes, challengeSent: false, outstanding: [], lastChallengeAt: -Infinity, startedAt: now };
  }

  private closeConnection(conn: Connection, reason: CloseReceived, origin: 'peer' | 'local', notify: boolean): void {
    if (this.byId.get(conn.id) !== conn) return;
    if (notify) this.sendDisconnects(conn, reason as CloseWire, this.lastNow);
    conn.state.wipe();
    this.byId.delete(conn.id);
    this.byCid.delete(conn.cidKey);
    if (this.byIdentity.get(conn.identity) === conn) this.byIdentity.delete(conn.identity);
    this.onClose?.(conn.id, { ...reason, origin } as CloseReasonV2);
  }

  /** Sent three times; every send on an unvalidated path counts (S13). Exhausted sequences seal nothing. */
  private sendDisconnects(conn: Connection, reason: CloseWire, now: number): void {
    const plain = encodeClosePlaintext(reason);
    for (let i = 0; i < DISCONNECT_REPEATS; i++) {
      const room = this.pathRoom(conn);
      if (room !== null && room < plain.length + SEALED_OVERHEAD_V2) {
        this.counters.path_budget++;
        continue;
      }
      let counter: number;
      try {
        counter = conn.endpoint.core.takeCounter();
      } catch (e) {
        if (e instanceof WriteErrorV2) return;
        throw e;
      }
      this.sendOnPath(conn, conn.state.seal('disconnect', plain, counter, now, conn.endpoint));
    }
  }

  // ---------------------------------------------------------------- test only

  /** Test only (C7v2's canonical state). */
  canonicalState(): ServerCanonicalStateV2 {
    return {
      tokenTime: this.tokenTimeMs,
      usedTokens: [...this.entries.values()].map((e) => ({ key: e.key, source: e.source, consumed: e.consumed, challenges: e.challenges })).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)),
      connections: [...this.byId.values()].map((c) => ({
        cid: c.cidKey,
        identity: c.identity,
        sendPhase: c.state.sendPhase,
        receivePhase: c.state.receivePhase,
        firstM: c.state.firstCommittedInPhase,
        window: { H: c.state.window.highest()!, committed: c.state.window.committed() },
        path: c.path,
        validated: c.unvalidated === null,
        budget: c.unvalidated === null ? null : { received: c.unvalidated.received, sent: c.unvalidated.sent },
      })),
    };
  }

  /** Test only: every drop reason this server can count, so a test can assert the list is whole. */
  static get dropReasons(): readonly DropReason[] {
    return DROP_REASONS;
  }
}

function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (const x of b) acc |= x;
  return acc === 0;
}

function timingSafeSame(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i]! ^ b[i]!;
  return acc === 0;
}
