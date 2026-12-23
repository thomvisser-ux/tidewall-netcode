import { ByteWriter } from '../core/bytes.ts';
import { checkNumber } from '../core/config.ts';
import type { MessageLink, Now } from '../core/types.ts';
import { ReplayWindow } from '../security/crypto.ts';
import { EntropyError, counterStartFrom, osEntropy, refuseUndefinedEntropy, type Entropy } from '../security/entropy.ts';
import type { ConnectToken } from '../security/token.ts';
import { ClockError, MonotonicGuard } from '../time/clock.ts';
import { CHALLENGE_BYTES, MAX_DATAGRAM, PacketType, SendCounter, openPacket, readSealedHeader, sealPacket, type CloseReason, type Disposition, type FatalCause } from './packet.ts';
import { DEFAULT_CLIENT_TO_SERVER_MAX, MAX_MESSAGE_LIMIT, PollError, ReliableEndpoint, SendError, checkClientToServerMax, type EndpointStats, type ReliableCore } from './reliable.ts';
import type { DatagramSocket } from './transport.ts';

export type ClientState = 'idle' | 'requesting' | 'responding' | 'connected' | 'disconnected';

export interface NetClientOptions {
  socket: DatagramSocket;
  token: ConnectToken;
  /** The monotonic clock (ms) for every timer. A v1 client takes no Unix time. */
  now: Now;
  /**
   * The server's socket address, supplied by the deployment alongside the token. The client
   * sends only to it and accepts datagrams only from it; it never derives one from token bytes.
   */
  serverAddress: string;
  /** The inactivity timeout once connected, ms; S8 forbids less than 5000. */
  timeoutMs?: number;
  /** The handshake timeout (local, PROTOCOL §Handshake): abandon an attempt after this long without an authenticated packet; 5000 ms unless given. */
  handshakeTimeoutMs?: number;
  /** The protocol entropy: the counter start only (C7). OS CSPRNG unless given. */
  protocolEntropy?: Entropy;
  /**
   * The client → server maximum reliable message the session declares (PROTOCOL §Sizes): 16 KiB
   * unless declared, at most 1 MiB. Server → client is 1 MiB.
   */
  maxClientToServer?: number;
  /** 'production' unless given; 'reference' (test only, C7) runs the null scheduler. */
  policy?: 'production' | 'reference';
}

/** The client state PROTOCOL fixes (C7 canonical state, test only); a closed client has no window. */
export interface ClientCanonicalState {
  phase: 'idle' | 'requesting' | 'responding' | 'connected' | 'closed';
  window: { H: number; committed: number[] } | null;
}

const HANDSHAKE_RESEND_MS = 100;
/** S8: no endpoint closes for inactivity before 5000 ms. */
const MIN_INACTIVITY_TIMEOUT_MS = 5000;

export class NetClient implements MessageLink {
  /** The client is connected (PROTOCOL §Handshake step 4). */
  onConnect: (() => void) | undefined;
  /** The attempt or the connection closed, with its enumerated reason and a detail. */
  /** `cause` is the typed FatalCause of a fatal_receive close, and null for every other reason. */
  onClose: ((reason: CloseReason, detail: string, cause: FatalCause | null) => void) | undefined;
  onMessage: ((payload: Uint8Array, reliable: boolean) => void) | undefined;
  /**
   * Drops by reason, one per IGNORE. sizeDropped: rule 1. wrongSource: not the server's socket
   * address (rule 2). stateGate: a type the state does not take, or none expected (rule 2).
   * sealedHeader: rule 3. replayed: not acceptable to the replay window. forged: failed the AEAD.
   * internal: a refusal no input should reach (a commit refused right after its check passed).
   * clockErrors and entropyErrors: datagrams the socket callback could not hand over because the
   * monotonic clock stepped backward or the entropy draw was refused.
   */
  readonly counters = { sizeDropped: 0, wrongSource: 0, stateGate: 0, sealedHeader: 0, replayed: 0, forged: 0, internal: 0, clockErrors: 0, entropyErrors: 0 };
  private readonly clock = new MonotonicGuard();

  private stateValue: ClientState = 'idle';
  private closeReasonValue: CloseReason | undefined;
  private readonly socket: DatagramSocket;
  private readonly token: ConnectToken;
  private readonly now: Now;
  private readonly serverAddress: string;
  private readonly timeoutMs: number;
  private readonly handshakeTimeoutMs: number;
  private readonly endpoint: ReliableEndpoint;
  private readonly replay = new ReplayWindow();
  private readonly entropy: Entropy;
  /** Drawn before the first sealed packet (the first ChallengeResponse). */
  private counter: SendCounter | undefined;
  private challenge: Uint8Array | undefined;
  private lastHandshakeSendAt = -Infinity;
  private lastReceiveAt = 0;

  constructor(o: NetClientOptions) {
    refuseUndefinedEntropy(o, ['protocolEntropy']);
    this.socket = o.socket;
    this.token = o.token;
    this.now = o.now;
    this.serverAddress = o.serverAddress;
    // Every option in its domain, or a ConfigError naming it (review S5, C4); undefined keeps the default.
    this.timeoutMs = checkNumber(o.timeoutMs ?? MIN_INACTIVITY_TIMEOUT_MS, 'timeoutMs', { min: MIN_INACTIVITY_TIMEOUT_MS }); // S8
    this.handshakeTimeoutMs = checkNumber(o.handshakeTimeoutMs ?? 5000, 'handshakeTimeoutMs', { min: 0, exclusiveMin: true });
    // The token's cleartext fields are written as u32 (the ConnectRequest and the packet AAD): a
    // value outside u32 is refused here, not thrown later from a send (review S3/C4).
    checkNumber(o.token.protocolId, 'token.protocolId', { min: 0, max: 0xffffffff, integer: true });
    checkNumber(o.token.expiresAt, 'token.expiresAt', { min: 0, max: 0xffffffff, integer: true });
    this.entropy = o.protocolEntropy ?? osEntropy;
    // S6 on what this client sends; FATAL during assembly on what it receives (Data step 11).
    const maxClientToServer = checkClientToServerMax(o.maxClientToServer ?? DEFAULT_CLIENT_TO_SERVER_MAX);
    // The clock is read once at construction: the same value seeds the guard and the endpoint, so a
    // later call cannot go back before the endpoint's start and fail inside it after a change.
    const start = o.now();
    this.clock.check(start);
    this.clock.advance(start);
    this.endpoint = new ReliableEndpoint({
      now: start,
      config: { maxSendMessage: maxClientToServer, maxReceiveMessage: MAX_MESSAGE_LIMIT },
      scheduler: o.policy === 'reference' ? 'null' : 'default',
    });
    // The driver: a backward monotonic clock and a refused entropy draw are reported to this caller
    // as typed errors and counted, never thrown out of the socket callback.
    this.socket.onReceive((from, data) => {
      try {
        this.handleDatagram(from, data, this.now());
      } catch (e) {
        if (e instanceof ClockError) this.counters.clockErrors++;
        else if (e instanceof EntropyError) this.counters.entropyErrors++;
        else throw e;
      }
    });
  }

  get state(): ClientState {
    return this.stateValue;
  }

  /** Why the client closed, once it has. */
  get closeReason(): CloseReason | undefined {
    return this.closeReasonValue;
  }

  get stats(): EndpointStats {
    return this.endpoint.stats;
  }

  /**
   * Processes one received datagram and returns its disposition. Throws ClockError for a backward
   * `now` and EntropyError for a refused draw; either way nothing changed.
   */
  handleDatagram(from: string, data: Uint8Array, now: number): Disposition {
    this.clock.check(now);
    // Rule 1 (size) first, then the client's half of rule 2: only the server's socket address.
    let disposition: Disposition = 'ignore';
    if (data.length === 0 || data.length > MAX_DATAGRAM) this.counters.sizeDropped++;
    else if (from !== this.serverAddress) this.counters.wrongSource++;
    else disposition = this.receive(data, now);
    this.clock.advance(now);
    return disposition;
  }

  connect(now = this.now()): void {
    if (this.stateValue !== 'idle') throw new Error(`cannot connect from state ${this.stateValue}`);
    this.clock.check(now);
    this.clock.advance(now);
    this.stateValue = 'requesting';
    this.lastReceiveAt = now;
  }

  /**
   * Queues a reliable message. Throws SendError: not_connected before the client is connected and
   * after it closes; too_large, backpressure or ids_exhausted from the connection. ids_exhausted
   * also closes the connection, because S3 forbids assigning an id above 2^32 − 1.
   */
  sendReliable(payload: Uint8Array): void {
    this.requireConnected();
    try {
      this.endpoint.sendReliable(payload);
    } catch (e) {
      if (e instanceof SendError && e.code === 'ids_exhausted') this.close('ids_exhausted', e.message);
      throw e;
    }
  }

  /** Queues an unreliable message. Throws SendError (not_connected, too_large, backpressure). */
  sendUnreliable(payload: Uint8Array): void {
    this.requireConnected();
    this.endpoint.sendUnreliable(payload);
  }

  /** Ends the attempt or the connection (local_disconnect). Throws SendError not_connected once closed. */
  disconnect(): void {
    if (this.stateValue === 'disconnected') throw new SendError('not_connected', 'the client has closed');
    this.close('local_disconnect', 'closed by the client');
  }

  /** C6 ack_state: the ack and ackBits the next packet would carry. */
  ackState(): { ack: number; ackBits: number } {
    return this.endpoint.core.ackState();
  }

  /** Test only (C7 canonical state): the phase and, unless closed, the replay window's canonical part. */
  canonicalState(): ClientCanonicalState {
    if (this.stateValue === 'disconnected') return { phase: 'closed', window: null };
    const H = this.replay.highest();
    return { phase: this.stateValue, window: H === null ? null : { H, committed: this.replay.committed() } };
  }

  /** Test only: the reliable core, so the S2, S3 and internal closes are reachable in a test. */
  testOnlyCore(): ReliableCore {
    return this.endpoint.core;
  }

  /** Test only: sets the next send counter, so the 2^53 close is reachable in a test. */
  testOnlySetSendCounter(next: number): void {
    this.counter = new SendCounter(next);
  }

  /** Runs timers and sends. Throws ClockError for a backward `now`, changing nothing. */
  update(now = this.now()): void {
    this.clock.check(now);
    this.clock.advance(now);
    const s = this.stateValue;
    if (s === 'idle' || s === 'disconnected') return;
    if (s === 'connected' && now - this.lastReceiveAt > this.timeoutMs) {
      this.finish('inactivity', `nothing authenticated for ${now - this.lastReceiveAt} ms`);
      return;
    }
    if (s !== 'connected' && now - this.lastReceiveAt > this.handshakeTimeoutMs) {
      this.finish('handshake_timeout', `no authenticated packet for ${now - this.lastReceiveAt} ms`);
      return;
    }
    if (s === 'connected') {
      for (;;) {
        let packet: Uint8Array | null;
        try {
          packet = this.endpoint.pollPacket(now);
        } catch (e) {
          // S2 (or a scheduler defect, which wrote nothing): close rather than send.
          if (e instanceof PollError && (e.code === 'send_limit' || e.code === 'invalid_plan')) {
            this.close(e.code === 'send_limit' ? 'send_limit' : 'internal', e.message);
            return;
          }
          throw e;
        }
        if (packet === null) return;
        if (!this.sendSealed(PacketType.Data, packet)) return;
      }
    }
    if (now - this.lastHandshakeSendAt < HANDSHAKE_RESEND_MS) return;
    this.lastHandshakeSendAt = now;
    if (s === 'requesting') {
      const t = this.token;
      const request = new ByteWriter(128).u8(PacketType.ConnectRequest).u32(t.protocolId).u32(t.expiresAt).bytes(t.nonce).varBytes(t.sealed).finish();
      this.socket.send(this.serverAddress, request);
    } else if (this.challenge) {
      this.sendSealed(PacketType.ChallengeResponse, this.challenge);
    }
  }

  private requireConnected(): void {
    if (this.stateValue !== 'connected') throw new SendError('not_connected', `the client is ${this.stateValue}`);
  }

  /** PROTOCOL §Receive processing on the client, after rules 1 and 2's address check. */
  private receive(data: Uint8Array, now: number): Disposition {
    const s = this.stateValue;
    if (s === 'idle' || s === 'disconnected') {
      this.counters.stateGate++;
      return 'ignore';
    }
    // Rule 2, the state gate, before the replay check and the AEAD: requesting accepts only
    // Challenge; responding and connected accept only Data and Disconnect. Nothing else changes
    // any state, the replay window included.
    const type = data[0];
    const valid = s === 'requesting' ? type === PacketType.Challenge : type === PacketType.Data || type === PacketType.Disconnect;
    if (!valid) {
      this.counters.stateGate++;
      return 'ignore';
    }
    // Rule 3.
    const header = readSealedHeader(data);
    if (!header) {
      this.counters.sealedHeader++;
      return 'ignore';
    }
    return type === PacketType.Challenge ? this.receiveChallenge(data, header, now) : this.receiveDataOrDisconnect(data, header, now);
  }

  /** The Challenge steps (client, requesting). */
  private receiveChallenge(data: Uint8Array, header: { type: number; counter: number }, now: number): Disposition {
    // Steps 1 and 2: an acceptable counter, then the AEAD under s2cKey.
    if (!this.replay.check(header.counter)) {
      this.counters.replayed++;
      return 'ignore';
    }
    const plain = openPacket(data, this.token.protocolId, this.token.serverToClientKey, header);
    if (!plain) {
      this.counters.forged++;
      return 'ignore';
    }
    if (plain.length !== CHALLENGE_BYTES) {
      // Steps 3 and 4: commit and refresh, then FATAL: the client abandons the attempt.
      if (!this.replay.commit(header.counter)) return this.unreachableCommitRefusal();
      this.lastReceiveAt = now;
      this.finish('fatal_receive', `authenticated Challenge of ${plain.length} bytes, not ${CHALLENGE_BYTES}`, 'challenge_length');
      return 'fatal';
    }
    // Step 5 (ACCEPT) draws the client's counter start, the one protocol draw, before step 3's
    // commit, so a refused draw (EntropyError) leaves everything as it was.
    const drawn = new Uint8Array(8);
    this.entropy.fill(drawn);
    if (!this.replay.commit(header.counter)) return this.unreachableCommitRefusal();
    this.lastReceiveAt = now;
    this.counter = new SendCounter(counterStartFrom(drawn));
    this.challenge = plain;
    this.stateValue = 'responding';
    this.lastHandshakeSendAt = -Infinity;
    this.update(now);
    return 'accept';
  }

  /** The Data and Disconnect steps (client, responding or connected). */
  private receiveDataOrDisconnect(data: Uint8Array, header: { type: number; counter: number }, now: number): Disposition {
    // Steps 2–4: acceptable, authentic, committed (a refused commit is IGNORE); refresh the timer.
    if (!this.replay.check(header.counter)) {
      this.counters.replayed++;
      return 'ignore';
    }
    const plain = openPacket(data, this.token.protocolId, this.token.serverToClientKey, header);
    if (!plain) {
      this.counters.forged++;
      return 'ignore';
    }
    if (!this.replay.commit(header.counter)) return this.unreachableCommitRefusal();
    this.lastReceiveAt = now;
    // Step 6.
    if (header.type === PacketType.Disconnect) {
      this.finish('peer_disconnect', 'the server disconnected');
      return 'accept';
    }
    // Step 7: Data on a responding client connects it, whatever the packet's final disposition.
    if (this.stateValue === 'responding') {
      this.stateValue = 'connected';
      this.onConnect?.();
    }
    // Steps 8–12.
    const result = this.endpoint.receive(plain, now);
    if (result.disposition === 'fatal') {
      this.close('fatal_receive', result.detail, result.reason);
      return 'fatal';
    }
    if (result.disposition !== 'accept') return 'ignore_after_auth';
    for (const d of result.deliveries) if (this.stateValue === 'connected') this.onMessage?.(d.bytes, d.reliable);
    return 'accept';
  }

  /** A commit refused right after its check passed: unreachable, so counted as internal, never silent. */
  private unreachableCommitRefusal(): Disposition {
    this.counters.internal++;
    return 'ignore';
  }

  /** Closes, sending Disconnect three times when connected and a counter remains. */
  private close(reason: CloseReason, detail: string, cause: FatalCause | null = null): void {
    if (this.stateValue === 'connected') {
      for (let i = 0; i < 3 && this.counter !== undefined && !this.counter.exhausted; i++) this.sendSealed(PacketType.Disconnect, new Uint8Array(0));
    }
    this.finish(reason, detail, cause);
  }

  /** Seals and sends; closes instead (counter_exhausted), sealing nothing, when no counter remains. */
  private sendSealed(type: number, plaintext: Uint8Array): boolean {
    if (this.counter === undefined || this.counter.exhausted) {
      this.finish('counter_exhausted', 'the next counter would be 2^53');
      return false;
    }
    this.socket.send(this.serverAddress, sealPacket(type, this.token.protocolId, this.counter.take(), this.token.clientToServerKey, plaintext));
    return true;
  }

  private finish(reason: CloseReason, detail: string, cause: FatalCause | null = null): void {
    if (this.stateValue === 'disconnected') return;
    this.stateValue = 'disconnected';
    this.closeReasonValue = reason;
    this.onClose?.(reason, detail, cause);
  }
}
