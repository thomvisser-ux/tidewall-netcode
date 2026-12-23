import { timingSafeEqual } from 'node:crypto';
import { ProtocolError } from '../core/bytes.ts';
import { ConfigError, checkNumber, definedOnly } from '../core/config.ts';
import type { MessageLink, Now } from '../core/types.ts';
import { ReplayWindow } from '../security/crypto.ts';
import { EntropyError, counterStartFrom, osEntropy, refuseUndefinedEntropy, type Entropy } from '../security/entropy.ts';
import type { HandshakeCharge, HandshakeLimiterConfig, VerifyBudgetConfig } from '../security/ratelimit.ts';
import { counterPlausible, handshakeLimiterConfig, productionPolicy, referencePolicy, verifyBudgetConfig, type RateGate, type ServerLocalPolicy, type VerifyGate } from './policy.ts';
import { DEFAULT_MAX_TTL_MS, MAX_ADDRESS_BYTES, checkTokenTime, openConnectToken, type ConnectTokenPrivate } from '../security/token.ts';
import { ClockError, MonotonicGuard } from '../time/clock.ts';
import {
  CHALLENGE_BYTES,
  MAX_DATAGRAM,
  PacketType,
  SendCounter,
  decodeConnectRequest,
  openPacket,
  readSealedHeader,
  sealPacket,
  type CloseReason,
  type ConnectRequest,
  type Disposition,
  type FatalCause,
} from './packet.ts';
import { DEFAULT_CLIENT_TO_SERVER_MAX, MAX_MESSAGE_LIMIT, PollError, ReliableEndpoint, SendError, checkClientToServerMax, type EndpointStats, type ReliableCore } from './reliable.ts';
import type { DatagramSocket } from './transport.ts';

/**
 * Names one of a server's connections (CONTRACTS C7): an opaque handle that one NetServer never
 * reuses (it counts the connections that server has created). A closed connection's handle stays
 * unknown for good, even after the same clientId connects again; the clientId is not the handle,
 * because it is unique only among live connections.
 */
export type ConnId = number;

export interface NetServerOptions {
  socket: DatagramSocket;
  protocolId: number;
  /** Shared with the token-issuing backend. */
  serverKey: Uint8Array;
  /** The monotonic clock (ms) for every timer and rate limit. It must never decrease. */
  now: Now;
  /** Unix time (ms), read only as the server's token time (PROTOCOL §Connect token › Validity). */
  unixNow: Now;
  /** The deployment's maxTtl, shared with the issuer; 30 000 ms unless configured. */
  maxTtlMs?: number;
  /**
   * The client → server maximum reliable message the session declares (PROTOCOL §Sizes), known to
   * both ends out of band: 16 KiB unless declared, at most 1 MiB. Server → client is 1 MiB.
   */
  maxClientToServer?: number;
  /**
   * The configured public address: opaque bytes that a token's one address must equal bytewise
   * (ConnectRequest step 6). Servers sharing a token key must configure distinct addresses.
   */
  publicAddress: Uint8Array;
  maxClients?: number;
  /** The inactivity timeout, ms; S8 forbids less than 5000. */
  timeoutMs?: number;
  /**
   * The post-authentication rate limit per connection (Data step 5): authenticated packets over it
   * are IGNORE-AFTER-AUTH. 400/s with a burst of half that unless given.
   */
  maxPacketsPerSecond?: number;
  /** The pre-authentication verify budgets (Data and ChallengeResponse step 1); DEFAULT_VERIFY_BUDGET unless given. */
  verifyBudget?: Partial<VerifyBudgetConfig>;
  /** The protocol entropy: counter starts and challenge bytes only (C7 fixes the draws). OS CSPRNG unless given. */
  protocolEntropy?: Entropy;
  /** The policy entropy: local-policy secrets only, so they never shift the protocol stream. OS CSPRNG unless given. */
  policyEntropy?: Entropy;
  /** The handshake budget's shape (ConnectRequest step 4); DEFAULT_HANDSHAKE_LIMITER unless given. */
  handshakeLimiter?: Partial<HandshakeLimiterConfig>;
  /**
   * The local policy: 'production' (SPEC §4.5's v1 policy, from the options above) unless given;
   * 'reference' (test only, C7) makes every local step non-binding, never discards handshake
   * state, and runs the null scheduler.
   */
  policy?: 'production' | 'reference';
}

/** A replay window's canonical part: H and the committed counters in (H − 256, H]; null while nothing is committed. */
export type CanonicalWindow = { H: number; committed: number[] } | null;

export type CanonicalAddress = { phase: 'none' } | { phase: 'handshake' } | { phase: 'connected'; clientId: number; window: CanonicalWindow };

/** The server state PROTOCOL fixes (C7 canonical state, test only). */
export interface ServerCanonicalState {
  tokenTime: number;
  /** One per address asked for, in the order asked. */
  addresses: CanonicalAddress[];
  /** Used tokens a check can still consult (expiresAt × 1000 > token time), ascending by nonce. */
  usedTokens: { nonce: Uint8Array; source: string; expiresAt: number }[];
}

/** The canonical part of a replay window. */
export function canonicalWindow(w: ReplayWindow): CanonicalWindow {
  const H = w.highest();
  return H === null ? null : { H, committed: w.committed() };
}

/** S8: no endpoint closes for inactivity before 5000 ms. */
const MIN_INACTIVITY_TIMEOUT_MS = 5000;

interface Pending {
  address: string;
  token: ConnectTokenPrivate;
  nonceKey: string;
  challenge: Uint8Array;
  /** The attempt's one counter sequence: Challenges, then the connection's Data and Disconnect. */
  counter: SendCounter;
  createdAt: number;
  verify: VerifyGate;
}

interface Connection {
  id: ConnId;
  clientId: number;
  address: string;
  token: ConnectTokenPrivate;
  counter: SendCounter;
  replay: ReplayWindow;
  endpoint: ReliableEndpoint;
  verify: VerifyGate;
  postAuth: RateGate;
  lastReceiveAt: number;
}

const HANDSHAKE_TIMEOUT_MS = 5000;
const MAX_PENDING = 256;

/**
 * Secure connection server: token authentication, address-ownership challenge, per-packet
 * AEAD with replay protection, rate limiting, timeouts, and a ReliableEndpoint per connection.
 * It knows nothing about game models; those learn of connections through onConnect and onClose,
 * receive messages through onMessage, and send through link(conn).
 */
export class NetServer {
  /**
   * A connection exists (ChallengeResponse step 6). It always comes in an earlier call than any
   * delivery or close of that connection, so the clientId is known before the first message.
   */
  onConnect: ((conn: ConnId, clientId: number, userData: Uint8Array) => void) | undefined;
  /** A connection closed, with its enumerated reason and a human-readable detail. */
  /** `cause` is the typed FatalCause of a fatal_receive close, and null for every other reason. */
  onClose: ((conn: ConnId, reason: CloseReason, detail: string, cause: FatalCause | null) => void) | undefined;
  onMessage: ((conn: ConnId, payload: Uint8Array, reliable: boolean) => void) | undefined;

  private readonly o: Required<NetServerOptions>;
  private readonly byAddress = new Map<string, Connection>();
  private readonly byId = new Map<ConnId, Connection>();
  private readonly byClient = new Map<number, Connection>();
  private readonly pending = new Map<string, Pending>();
  private connectionsCreated = 0;
  /** Used tokens by nonce: retained while expiresAt × 1000 > token time. */
  private readonly usedTokens = new Map<string, { expiresAtMs: number; source: string }>();
  /** Every local step (budgets, rate limits, caps, the handshake-state lifetime) and the scheduler. */
  private readonly policy: ServerLocalPolicy;
  private readonly clock = new MonotonicGuard();
  /** The highest Unix ms supplied with a datagram (0 before any); it never decreases. */
  private tokenTimeMs = 0;
  /**
   * Drops by reason. sizeDropped: rule 1 (an empty datagram, or one over MAX_DATAGRAM).
   * malformed: a ConnectRequest that does not decode (step 1) or names another protocol (step 2).
   * clockErrors and entropyErrors: datagrams the socket callback could not hand over because the
   * monotonic clock stepped backward or an entropy draw was refused (faults, never clamped).
   * sealedHeader: rule 3 (under 25 bytes, or a counter at or above 2^53). internal: a refusal no
   * input should reach (a commit refused right after its check passed), counted, never silent.
   * implausibleCounter: Data step 1, a counter outside its connection's plausible range
   * (counterPlausible) while the implausible-counter pool is spent (review S3).
   */
  readonly counters = {
    sizeDropped: 0,
    stateGate: 0,
    sealedHeader: 0,
    malformed: 0,
    rejectedTokens: 0,
    displacementRefused: 0,
    clientIdInUse: 0,
    capacity: 0,
    rateLimited: 0,
    verifyBudgetSpent: 0,
    implausibleCounter: 0,
    postAuthLimited: 0,
    forged: 0,
    replayed: 0,
    protocolErrors: 0,
    clockErrors: 0,
    entropyErrors: 0,
    internal: 0,
  };

  constructor(options: NetServerOptions) {
    refuseUndefinedEntropy(options, ['protocolEntropy', 'policyEntropy']);
    this.o = {
      maxClients: 64,
      timeoutMs: MIN_INACTIVITY_TIMEOUT_MS,
      maxPacketsPerSecond: 400,
      maxTtlMs: DEFAULT_MAX_TTL_MS,
      maxClientToServer: DEFAULT_CLIENT_TO_SERVER_MAX,
      protocolEntropy: osEntropy,
      policyEntropy: osEntropy,
      handshakeLimiter: {},
      verifyBudget: {},
      policy: 'production',
      ...definedOnly(options),
      publicAddress: options.publicAddress.slice(),
    };
    // Every option in its domain, or a ConfigError naming it (review S5, C4).
    checkNumber(this.o.protocolId, 'protocolId', { min: 0, max: 0xffffffff, integer: true });
    const addressLength = this.o.publicAddress.length;
    if (addressLength < 1 || addressLength > MAX_ADDRESS_BYTES) {
      throw new ConfigError('publicAddress', addressLength < 1 ? 'below_minimum' : 'above_maximum', `${addressLength} bytes is not 1..${MAX_ADDRESS_BYTES}`);
    }
    checkNumber(this.o.maxTtlMs, 'maxTtlMs', { min: 0, integer: true });
    checkClientToServerMax(this.o.maxClientToServer);
    checkNumber(this.o.maxClients, 'maxClients', { min: 1, integer: true });
    checkNumber(this.o.timeoutMs, 'timeoutMs', { min: MIN_INACTIVITY_TIMEOUT_MS }); // S8
    checkNumber(this.o.maxPacketsPerSecond, 'maxPacketsPerSecond', { min: 0, exclusiveMin: true });
    verifyBudgetConfig(this.o.verifyBudget);
    handshakeLimiterConfig(this.o.handshakeLimiter);
    // The clock is read once at construction and seeds the guard, so no later call can go back
    // before the time the policy's buckets started from.
    const start = this.o.now();
    this.clock.check(start);
    this.clock.advance(start);
    // The limiter's key is a local-policy secret: drawn from the policy entropy, never the protocol's.
    this.policy =
      this.o.policy === 'reference'
        ? referencePolicy()
        : productionPolicy(
            {
              maxClients: this.o.maxClients,
              maxHandshakes: MAX_PENDING,
              handshakeLifetimeMs: HANDSHAKE_TIMEOUT_MS,
              maxPacketsPerSecond: this.o.maxPacketsPerSecond,
              verifyBudget: this.o.verifyBudget,
              handshakeLimiter: this.o.handshakeLimiter,
            },
            this.o.policyEntropy,
            start,
          );
    // The driver: it reads the clocks and hands each datagram over. A backward monotonic clock and
    // a refused entropy draw are reported to this caller as typed errors and counted, never thrown
    // out of the socket callback.
    this.o.socket.onReceive((from, data) => {
      try {
        this.handleDatagram(from, data, this.o.now(), this.o.unixNow());
      } catch (e) {
        if (e instanceof ClockError) this.counters.clockErrors++;
        else if (e instanceof EntropyError) this.counters.entropyErrors++;
        else throw e;
      }
    });
  }

  /** Handshake states held (each consumed by its connection, or discarded 5000 ms after creation). */
  get handshakeCount(): number {
    return this.pending.size;
  }

  /** The server's token time: the highest Unix ms supplied with a datagram. */
  get tokenTime(): number {
    return this.tokenTimeMs;
  }

  /** The live connections, in creation order. */
  get connections(): ConnId[] {
    return [...this.byId.keys()];
  }

  /** The clientId of a live connection, or undefined. */
  clientIdOf(conn: ConnId): number | undefined {
    return this.byId.get(conn)?.clientId;
  }

  link(conn: ConnId): MessageLink {
    return {
      sendReliable: (payload) => this.send(conn, payload, true),
      sendUnreliable: (payload) => this.send(conn, payload, false),
    };
  }

  stats(conn: ConnId): EndpointStats | undefined {
    return this.byId.get(conn)?.endpoint.stats;
  }

  /**
   * Queues a message on a connection. Throws SendError: unknown_connection for a handle that never
   * existed or has closed; too_large, backpressure or ids_exhausted from the connection, for the
   * caller to decide on. ids_exhausted also closes the connection, because S3 forbids an id above
   * 2^32 − 1.
   */
  send(conn: ConnId, payload: Uint8Array, reliable: boolean): void {
    const c = this.connection(conn);
    try {
      if (reliable) c.endpoint.sendReliable(payload);
      else c.endpoint.sendUnreliable(payload);
    } catch (e) {
      if (e instanceof SendError && e.code === 'ids_exhausted') this.drop(c, 'ids_exhausted', e.message, true);
      throw e;
    }
  }

  /** Closes a connection (reason local_disconnect). Throws SendError unknown_connection. */
  disconnect(conn: ConnId): void {
    this.drop(this.connection(conn), 'local_disconnect', 'closed by the server', true);
  }

  /** Runs timers and sends. Throws ClockError for a backward `now`, changing nothing. */
  update(now = this.o.now()): void {
    this.clock.check(now);
    this.clock.advance(now);
    for (const conn of [...this.byId.values()]) {
      if (now - conn.lastReceiveAt > this.o.timeoutMs) {
        this.drop(conn, 'inactivity', `nothing authenticated for ${now - conn.lastReceiveAt} ms`, false);
        continue;
      }
      for (;;) {
        // A sender closes rather than seal a counter at or above 2^53; no Disconnect can be sealed.
        if (conn.counter.exhausted) {
          this.drop(conn, 'counter_exhausted', 'the next counter would be 2^53', false);
          break;
        }
        let packet: Uint8Array | null;
        try {
          packet = conn.endpoint.pollPacket(now);
        } catch (e) {
          // S2 (or a scheduler defect, which wrote nothing): close rather than send.
          if (e instanceof PollError && (e.code === 'send_limit' || e.code === 'invalid_plan')) {
            this.drop(conn, e.code === 'send_limit' ? 'send_limit' : 'internal', e.message, true);
            break;
          }
          throw e;
        }
        if (packet === null) break;
        this.o.socket.send(conn.address, sealPacket(PacketType.Data, this.o.protocolId, conn.counter.take(), conn.token.serverToClientKey, packet));
      }
    }
    // The handshake state's discard timer (local): it runs from creation; the reference policy never fires it.
    const lifetime = this.policy.handshakeLifetimeMs;
    if (lifetime !== null) {
      for (const [address, p] of this.pending) {
        if (now - p.createdAt > lifetime) this.pending.delete(address);
      }
    }
    // Retention reads token time, so a backward Unix step never forgets a used token early.
    for (const [key, used] of this.usedTokens) {
      if (used.expiresAtMs <= this.tokenTimeMs) this.usedTokens.delete(key);
    }
  }

  /** Closes every connection (local_disconnect) and the socket. */
  close(): void {
    for (const conn of [...this.byId.values()]) this.drop(conn, 'local_disconnect', 'server closing', true);
    this.o.socket.close();
  }

  /** C6 ack_state of a live connection: the ack and ackBits its next packet would carry. Throws SendError unknown_connection. */
  ackState(conn: ConnId): { ack: number; ackBits: number } {
    return this.connection(conn).endpoint.core.ackState();
  }

  /**
   * Test only (C7 canonical state, for the C9 trace engine): token time; for each address asked
   * for, its phase, and when connected its clientId and window; and the used tokens a check can
   * still consult. Implementations that prune at different times compare equal on it.
   */
  canonicalState(addresses: readonly string[]): ServerCanonicalState {
    return {
      tokenTime: this.tokenTimeMs,
      addresses: addresses.map((a): CanonicalAddress => {
        const conn = this.byAddress.get(a);
        if (conn !== undefined) return { phase: 'connected', clientId: conn.clientId, window: canonicalWindow(conn.replay) };
        return this.pending.has(a) ? { phase: 'handshake' } : { phase: 'none' };
      }),
      usedTokens: [...this.usedTokens]
        .filter(([, u]) => u.expiresAtMs > this.tokenTimeMs)
        .sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
        .map(([nonce, u]) => ({ nonce: new Uint8Array(Buffer.from(nonce, 'hex')), source: u.source, expiresAt: u.expiresAtMs / 1000 })),
    };
  }

  /** Test only: a live connection's reliable core, so the S2, S3 and internal closes are reachable in a test. */
  testOnlyCore(conn: ConnId): ReliableCore {
    return this.connection(conn).endpoint.core;
  }

  /** Test only: sets a connection's next send counter, so the 2^53 close is reachable in a test. */
  testOnlySetSendCounter(conn: ConnId, next: number): void {
    this.connection(conn).counter = new SendCounter(next);
  }

  /**
   * Processes one received datagram with the caller's monotonic `now` and Unix time, and returns
   * its disposition (PROTOCOL §Receive processing). Throws ClockError for a backward or non-finite
   * `now`, or a non-finite Unix time, and EntropyError for a refused draw; either way nothing
   * changed. Otherwise the Unix time raises token time before any check, whatever the datagram's
   * disposition (PROTOCOL §Connect token › Validity).
   */
  handleDatagram(from: string, data: Uint8Array, now: number, unixMs: number): Disposition {
    this.clock.check(now);
    if (!Number.isFinite(unixMs)) throw new ClockError('time_overflow', `Unix time ${unixMs} is not finite`);
    // Committed only once the datagram has been processed, so a call that fails processed nothing.
    const tokenTime = Math.max(this.tokenTimeMs, unixMs);
    const disposition = this.process(from, data, now, tokenTime);
    this.clock.advance(now);
    this.tokenTimeMs = tokenTime;
    return disposition;
  }

  private connection(conn: ConnId): Connection {
    const c = this.byId.get(conn);
    if (c === undefined) throw new SendError('unknown_connection', `connection ${conn} does not exist or has closed`);
    return c;
  }

  private process(from: string, data: Uint8Array, now: number, tokenTime: number): Disposition {
    // Rule 1, before rate limiting, the replay check and the AEAD.
    if (data.length === 0 || data.length > MAX_DATAGRAM) {
      this.counters.sizeDropped++;
      return 'ignore';
    }
    // Rule 2, the state gate: a connected address takes Data and Disconnect; any other address
    // takes ConnectRequest, and ChallengeResponse while it holds handshake state.
    const conn = this.byAddress.get(from);
    if (conn !== undefined) return this.receiveConnected(conn, data, now);
    if (data[0] === PacketType.ConnectRequest) return this.receiveConnectRequest(from, data, now, tokenTime);
    const p = this.pending.get(from);
    if (data[0] === PacketType.ChallengeResponse && p !== undefined) return this.receiveChallengeResponse(from, p, data, now);
    this.counters.stateGate++;
    return 'ignore';
  }

  private receiveConnectRequest(from: string, data: Uint8Array, now: number, tokenTime: number): Disposition {
    // Step 1: decode, through the exported decoder (C9 0x07).
    let request: ConnectRequest;
    try {
      request = decodeConnectRequest(data);
    } catch (e) {
      if (!(e instanceof ProtocolError)) throw e;
      this.counters.malformed++;
      return 'ignore';
    }
    const { protocolId, expiresAt, nonce, sealedToken: sealed } = request;
    // Step 2: our protocol, silently.
    if (protocolId !== this.o.protocolId) {
      this.counters.malformed++;
      return 'ignore';
    }
    // Step 3: token time, ahead of the budget and any AEAD.
    if (checkTokenTime(expiresAt, tokenTime, this.o.maxTtlMs) !== 'valid') {
      this.counters.rejectedTokens++;
      return 'ignore';
    }
    // Step 4 (local): the handshake budget, ahead of the token's AEAD.
    const charge = this.policy.takeHandshake(from, now);
    if (charge === null) {
      this.counters.rateLimited++;
      return 'ignore';
    }
    // Steps 5 and 6: the token opens and decodes, and its one address is ours, bytewise.
    const opened = openConnectToken(this.o.serverKey, this.o.protocolId, expiresAt, nonce, sealed, this.o.publicAddress);
    if ('failure' in opened) {
      this.counters.rejectedTokens++;
      return 'ignore';
    }
    const token = opened.token;
    const nonceKey = Buffer.from(nonce).toString('hex');
    const here = this.pending.get(from);

    // Step 7: this token's handshake state, at this address, retransmits its Challenge at the
    // state's next counter (ACCEPT, retransmit). Any other used token (presented from another
    // address, or consumed by a connection) is IGNORED.
    if (here !== undefined && here.nonceKey === nonceKey) {
      this.sendChallenge(from, here);
      return 'accept';
    }
    if (this.usedTokens.has(nonceKey)) {
      this.counters.rejectedTokens++;
      return 'ignore';
    }
    // Step 8: no displacement. An address holds one handshake state, and another token never replaces it.
    if (here !== undefined) {
      this.counters.displacementRefused++;
      return 'ignore';
    }
    // Step 9: at most one live connection per clientId.
    if (this.byClient.has(token.clientId)) {
      this.counters.clientIdInUse++;
      return 'ignore';
    }
    // Step 10 (local): capacity, a free connection slot and the handshake-state cap.
    if (!this.policy.admitsHandshake(this.byId.size, this.pending.size)) {
      this.counters.capacity++;
      return 'ignore';
    }
    // Step 11: create handshake state and record the token as used, bound to this address. The
    // protocol draws (C7): one 24-byte draw, bytes 0..8 the counter start (u64 LE, low 52 bits)
    // and 8..24 the challenge, so a refusal consumes nothing; it throws EntropyError before any change.
    const drawn = new Uint8Array(8 + CHALLENGE_BYTES);
    this.draw(drawn, charge);
    const p: Pending = {
      address: from,
      token,
      nonceKey,
      challenge: drawn.slice(8),
      counter: new SendCounter(counterStartFrom(drawn)),
      createdAt: now,
      verify: this.policy.verifyGate('handshake', now),
    };
    this.pending.set(from, p);
    this.usedTokens.set(nonceKey, { expiresAtMs: expiresAt * 1000, source: from });
    this.sendChallenge(from, p);
    return 'accept';
  }

  /**
   * The protocol draw for a new handshake state. A refusal (EntropyError) is an implementation
   * fault, so the call must change nothing: the step-4 charge is refunded before it propagates.
   */
  private draw(out: Uint8Array, charge: HandshakeCharge): void {
    try {
      this.o.protocolEntropy.fill(out);
    } catch (e) {
      if (e instanceof EntropyError) this.policy.refundHandshake(charge);
      throw e;
    }
  }

  /**
   * Seals Challenge from handshake state at its next counter. The Challenge is smaller than the
   * request, so a spoofed source gains no amplification. A start below 2^52 leaves 2^52 counters,
   * more than any handshake state can retransmit, but the check stands.
   */
  private sendChallenge(to: string, p: Pending): void {
    if (p.counter.exhausted) return;
    this.o.socket.send(to, sealPacket(PacketType.Challenge, this.o.protocolId, p.counter.take(), p.token.serverToClientKey, p.challenge));
  }

  private receiveChallengeResponse(from: string, p: Pending, data: Uint8Array, now: number): Disposition {
    // Rule 3.
    const header = readSealedHeader(data);
    if (!header) {
      this.counters.sealedHeader++;
      return 'ignore';
    }
    // Step 1 (local): the handshake state's verify budget, then the shared pool.
    const charge = p.verify.take(now);
    if (charge === null) {
      this.counters.verifyBudgetSpent++;
      return 'ignore';
    }
    // Step 2: the AEAD under the state's c2sKey. An authentic packet is refunded.
    const plain = openPacket(data, this.o.protocolId, p.token.clientToServerKey, header);
    if (!plain) {
      this.counters.forged++;
      return 'ignore';
    }
    p.verify.refund(charge);
    // Step 3: the plaintext is the state's challenge.
    if (plain.length !== CHALLENGE_BYTES || !timingSafeEqual(plain, p.challenge)) {
      this.counters.forged++;
      return 'ignore';
    }
    // Step 4: another token with this clientId may have connected since ConnectRequest step 9.
    if (this.byClient.has(p.token.clientId)) {
      this.counters.clientIdInUse++;
      return 'ignore';
    }
    // Step 5 (local): capacity.
    if (!this.policy.admitsConnection(this.byId.size)) {
      this.counters.capacity++;
      return 'ignore';
    }
    // Step 6: creating the connection consumes the handshake state; its counter passes on, and the
    // connection's replay window commits this counter (a fresh window accepts any below 2^53).
    const replay = new ReplayWindow();
    if (!replay.commit(header.counter)) {
      this.counters.internal++; // a fresh window accepts every counter below 2^53
      return 'ignore';
    }
    this.pending.delete(from);
    const conn: Connection = {
      id: ++this.connectionsCreated,
      clientId: p.token.clientId,
      address: from,
      token: p.token,
      counter: p.counter,
      replay,
      // S6 on what this server sends; FATAL during assembly on what it receives (Data step 11).
      endpoint: new ReliableEndpoint({
        now,
        config: { maxSendMessage: MAX_MESSAGE_LIMIT, maxReceiveMessage: this.o.maxClientToServer },
        scheduler: this.policy.scheduler,
      }),
      verify: this.policy.verifyGate('connection', now),
      postAuth: this.policy.postAuthGate(now),
      lastReceiveAt: now,
    };
    this.byAddress.set(from, conn);
    this.byId.set(conn.id, conn);
    this.byClient.set(conn.clientId, conn);
    this.onConnect?.(conn.id, conn.clientId, conn.token.userData);
    return 'accept';
  }

  private receiveConnected(conn: Connection, data: Uint8Array, now: number): Disposition {
    // Rule 2 (a connected address takes Data and Disconnect only), then rule 3.
    const type = data[0];
    if (type !== PacketType.Data && type !== PacketType.Disconnect) {
      this.counters.stateGate++;
      return 'ignore';
    }
    const header = readSealedHeader(data);
    if (!header) {
      this.counters.sealedHeader++;
      return 'ignore';
    }
    // Step 1 (local): a plausible counter is charged to the connection's verify budget and then
    // the shared pool; an implausible one to the server-wide implausible-counter pool alone (S3).
    const plausible = counterPlausible(conn.replay.highest(), header.counter);
    const gate = plausible ? conn.verify : this.policy.implausibleVerify;
    const charge = gate.take(now);
    if (charge === null) {
      if (plausible) this.counters.verifyBudgetSpent++;
      else this.counters.implausibleCounter++;
      return 'ignore';
    }
    // Steps 2 and 3: an acceptable counter, then the AEAD. An authentic packet is refunded.
    if (!conn.replay.check(header.counter)) {
      this.counters.replayed++;
      return 'ignore';
    }
    const plain = openPacket(data, this.o.protocolId, conn.token.clientToServerKey, header);
    if (!plain) {
      this.counters.forged++;
      return 'ignore';
    }
    gate.refund(charge);
    // Step 4: commit (a refused commit is IGNORE) and refresh the inactivity timer. The check just
    // passed and nothing runs in between, so a refusal here is unreachable: counted as internal.
    if (!conn.replay.commit(header.counter)) {
      this.counters.internal++;
      return 'ignore';
    }
    conn.lastReceiveAt = now;
    // Step 5 (local): the post-authentication rate limit. Over it: IGNORE-AFTER-AUTH.
    if (!conn.postAuth.take(now)) {
      this.counters.postAuthLimited++;
      return 'ignore_after_auth';
    }
    // Step 6: Disconnect closes the connection, with no reply.
    if (header.type === PacketType.Disconnect) {
      this.drop(conn, 'peer_disconnect', 'the client disconnected', false);
      return 'accept';
    }
    // Steps 8–12.
    const result = conn.endpoint.receive(plain, now);
    if (result.disposition === 'fatal') {
      this.counters.protocolErrors++;
      this.drop(conn, 'fatal_receive', result.detail, true, result.reason);
      return 'fatal';
    }
    if (result.disposition !== 'accept') return 'ignore_after_auth';
    for (const d of result.deliveries) {
      if (this.byId.get(conn.id) !== conn) break;
      this.onMessage?.(conn.id, d.bytes, d.reliable);
    }
    return 'accept';
  }

  private drop(conn: Connection, reason: CloseReason, detail: string, notifyPeer: boolean, cause: FatalCause | null = null): void {
    if (this.byId.get(conn.id) !== conn) return;
    if (notifyPeer) {
      // Unacknowledged, so repeat it; the peer's timeout is the backstop.
      for (let i = 0; i < 3 && !conn.counter.exhausted; i++) {
        this.o.socket.send(conn.address, sealPacket(PacketType.Disconnect, this.o.protocolId, conn.counter.take(), conn.token.serverToClientKey, new Uint8Array(0)));
      }
    }
    this.byId.delete(conn.id);
    this.byClient.delete(conn.clientId);
    this.byAddress.delete(conn.address);
    this.onClose?.(conn.id, reason, detail, cause);
  }
}
