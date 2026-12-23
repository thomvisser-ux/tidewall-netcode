import { ConfigError, checkNumber } from '../core/config.ts';
import type { MessageLink, Now } from '../core/types.ts';
import { EntropyError, refuseUndefinedEntropy, type Entropy } from '../security/entropy.ts';
import { KEY_BYTES, NONCE_BYTES, open as aeadOpen, nonceFromCounter, seal as aeadSeal } from '../security/crypto.ts';
import { deriveAttemptSecrets, deriveRefuseKey, packetKey, transcriptHash, x25519Public, x25519Shared } from '../security/keys-v2.ts';
import { wipe } from '../security/wipe.ts';
import type { ClientTokenEntry, ClientTokenV2 } from '../security/token-v2.ts';
import { ClockError, MonotonicGuard } from '../time/clock.ts';
import { SealedState, checkCloseFields, hexOf, newDropCounters, type CloseReasonV2, type DispositionV2, type DropReason } from './conn-v2.ts';
import { PollErrorV2, ReliableEndpointV2, SendErrorV2, WriteErrorV2, perModelReliableConfig, type EcnCodepoint, type EndpointStatsV2 } from './reliable-v2.ts';
import { testHooksOf } from './test-hooks-read-v2.ts';
import type { DatagramSocket } from './transport.ts';
import {
  HS_UDP,
  MAX_DATAGRAM_V2,
  PacketTypeV2,
  SEALED_OVERHEAD_V2,
  WireErrorV2,
  decodeChallenge,
  decodeClosePlaintext,
  decodeCookieReply,
  decodeRefuse,
  decodeRefusePlaintext,
  encodeAddrSet,
  encodeChallengeResponseHead,
  encodeClosePlaintext,
  encodeConnectRequestV2,
  TOKEN_SEALED,
  parseSocketAddress,
  readShortHeader,
  sameAddr,
  type CloseReceived,
  type CloseWire,
  type FatalCauseV2,
} from './wire-v2.ts';

/**
 * The v2 client endpoint, sealed profile (PROTOCOL H.6–H.9, P.7; C7v2). One NetClientV2 is one
 * attempt on one client-token entry: a token's entries are consumed entry by entry, each by the
 * attempt that uses it (C4v2), and a client never reuses a sealed token, client_random or its
 * ephemeral secret (H.6).
 */

export type ClientStateV2 = 'idle' | 'requesting' | 'responding' | 'connected' | 'disconnected';

/** The reasons a client may send (C7v2's ClientClose): `exhausted`'s which holds only 0, 1 and 2. */
export type ClientClose =
  | { reason: 'closed' | 'inactivity' | 'integrity_limit' | 'key_update_violation' | 'congestion' | 'incompatible' | 'stalled' }
  | { reason: 'protocol_violation'; cause: FatalCauseV2 }
  | { reason: 'exhausted'; which: 0 | 1 | 2 }
  | { reason: 'application'; appCode: number };

export interface NetClientV2Options {
  socket: DatagramSocket;
  /** The attempt ends by zeroing the entry it consumed: `K_tok` lasts until then (handshake.md), the other entries stay. */
  token: ClientTokenV2;
  /** Which entry this attempt consumes (default 0): entries are in the backend's order of preference. */
  entry?: number;
  /** The server address this attempt uses, one of the entry's address set. */
  serverAddress: string;
  now: Now;
  /** The protocol entropy, required: one 64-byte draw per attempt. */
  protocolEntropy: Entropy;
  /** The model's largest reliable message, server to client (C6v2). */
  maxServerToClient: number;
  timeoutMs?: number;
  /** Local: abandon after this long with no authenticated packet; 5000 ms unless given (H.6). */
  handshakeTimeoutMs?: number;
  flushIntervalMs?: number;
  /** The largest datagram the driver's path can send; under 1,200 B the attempt ends `path_too_small` (H.1). */
  maxDatagram?: number;
}

const RESEND_MS = 100;
const MIN_INACTIVITY_TIMEOUT_MS = 5000;
const MAX_COOKIES = 4;
/** H.7: at most 2 Challenges per 100 ms resend interval reach the DH. */
const CHALLENGES_PER_INTERVAL = 2;
const DISCONNECT_REPEATS = 3;
const NO_COOKIE = '00:00000000000000000000000000000000';

interface HeldRequest {
  cookieTag: number;
  cookie: Uint8Array;
  bytes: Uint8Array;
  th: Uint8Array;
}

function cookieId(tag: number, cookie: Uint8Array): string {
  return `${tag.toString(16).padStart(2, '0')}:${hexOf(cookie)}`;
}

function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (const x of b) acc |= x;
  return acc === 0;
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i]! ^ b[i]!;
  return acc === 0;
}

export class NetClientV2 implements MessageLink {
  onConnect: (() => void) | undefined;
  onClose: ((reason: CloseReasonV2) => void) | undefined;
  onMessage: ((payload: Uint8Array, reliable: boolean) => void) | undefined;
  readonly counters = newDropCounters();

  private stateValue: ClientStateV2 = 'idle';
  private closeReasonValue: CloseReasonV2 | undefined;
  private socket: DatagramSocket;
  private readonly entry: ClientTokenEntry;
  private readonly protocolId: number;
  private readonly expiresAt: number;
  private readonly serverAddress: string;
  private readonly now: Now;
  private readonly entropy: Entropy;
  private readonly clock = new MonotonicGuard();
  private readonly addrSetBytes: Uint8Array;
  private readonly timeoutMs: number;
  private readonly handshakeTimeoutMs: number;
  private readonly o: NetClientV2Options;

  private clientRandom: Uint8Array = new Uint8Array(0);
  private clientShare: Uint8Array = new Uint8Array(32);
  private ephemeral: Uint8Array | null = null;
  /** Requests this client sent and still holds, by the cookie field they carry. */
  private readonly requests = new Map<string, HeldRequest>();
  private cookies: { tag: number; cookie: Uint8Array }[] = [];
  private challengesThisInterval = 0;
  private intervalStart = -Infinity;

  private endpoint: ReliableEndpointV2 | null = null;
  private sealed: SealedState | null = null;
  private blob: Uint8Array | null = null;
  private cid: Uint8Array | null = null;
  private responseCounterSent = false;
  private lastHandshakeSendAt = -Infinity;
  private cookieSendUsed = false;
  private lastAuthenticatedAt = 0;
  private padNextPacket = false;
  private lastNow = 0;

  constructor(o: NetClientV2Options) {
    refuseUndefinedEntropy(o, ['protocolEntropy']);
    if (typeof o.protocolEntropy?.fill !== 'function') throw new ConfigError('protocolEntropy', 'entropy_undefined', 'a v2 client names its entropy; pass osEntropy in production');
    this.o = o;
    this.socket = o.socket;
    this.now = o.now;
    this.entropy = o.protocolEntropy;
    this.protocolId = o.token.protocolId;
    this.expiresAt = o.token.expiresAt;
    const index = checkNumber(o.entry ?? 0, 'entry', { min: 0, max: o.token.entries.length - 1, integer: true });
    this.entry = o.token.entries[index]!;
    if (!this.entry.addrSet.some((a) => sameAddr(a, parseSocketAddress(o.serverAddress)))) throw new ConfigError('serverAddress', 'address_not_in_set', `${o.serverAddress} is not in the entry's address set`);
    this.serverAddress = o.serverAddress;
    this.addrSetBytes = encodeAddrSet(this.entry.addrSet);
    this.timeoutMs = checkNumber(o.timeoutMs ?? MIN_INACTIVITY_TIMEOUT_MS, 'timeoutMs', { min: MIN_INACTIVITY_TIMEOUT_MS });
    this.handshakeTimeoutMs = checkNumber(o.handshakeTimeoutMs ?? 5000, 'handshakeTimeoutMs', { min: 0, exclusiveMin: true });
    checkNumber(o.maxServerToClient, 'maxServerToClient', { min: 0, max: 1 << 20, integer: true });
    checkNumber(o.token.expiresAt, 'expiresAt', { min: 0, max: 0xffffffff, integer: true });
    checkNumber(o.token.protocolId, 'protocolId', { min: 0, max: 0xffffffff, integer: true });
    checkNumber(this.entry.keyId, 'keyId', { min: 0, max: 0xffffffff, integer: true });
    for (const [field, value, length] of [['nonce', this.entry.nonce, NONCE_BYTES], ['sealedToken', this.entry.sealedToken, TOKEN_SEALED], ['kTok', this.entry.kTok, KEY_BYTES]] as const) {
      if (value.length !== length) throw new ConfigError(field, 'wrong_length', `${value.length} bytes, not ${length}`);
    }
    this.checkEntryKey();
    if (o.flushIntervalMs !== undefined) checkNumber(o.flushIntervalMs, 'flushIntervalMs', { min: 1, max: 3_600_000 });
    if (o.maxDatagram !== undefined) checkNumber(o.maxDatagram, 'maxDatagram', { min: 0, integer: true });
    const start = o.now();
    this.clock.check(start);
    this.clock.advance(start);
    this.lastNow = start;
    this.attachSocket(o.socket);
  }

  private attachSocket(socket: DatagramSocket): void {
    socket.onReceive((from, data) => {
      try {
        this.handleDatagram(from, data, this.now());
      } catch (e) {
        if (e instanceof ClockError || e instanceof EntropyError) return;
        throw e;
      }
    });
  }

  get state(): ClientStateV2 {
    return this.stateValue;
  }

  get closeReason(): CloseReasonV2 | undefined {
    return this.closeReasonValue;
  }

  get stats(): EndpointStatsV2 | undefined {
    return this.endpoint?.stats;
  }

  /** Whether the connection's breaker floor holds (C6v2). */
  get onFloor(): boolean {
    return this.endpoint?.onFloor ?? false;
  }

  /** A peer sharing this entry may have consumed it since this client was built: a token is one attempt per entry. */
  private checkEntryKey(): void {
    if (isAllZero(this.entry.kTok)) throw new ConfigError('entry', 'entry_key_erased', 'an attempt has consumed this entry: a token is one attempt per entry');
  }

  /** H.6 step 1: one 64-byte draw, under either suite. A refused draw throws EntropyError and changes nothing. */
  connect(now = this.now()): void {
    if (this.stateValue !== 'idle') throw new SendErrorV2('not_connected', `cannot connect from state ${this.stateValue}`);
    this.checkEntryKey();
    this.clock.check(now);
    if (this.o.maxDatagram !== undefined && this.o.maxDatagram < HS_UDP) {
      this.clock.advance(now);
      this.finish({ reason: 'path_too_small' }, 'local');
      return;
    }
    const drawn = new Uint8Array(64);
    this.entropy.fill(drawn);
    this.clock.advance(now);
    this.lastNow = now;
    this.clientRandom = drawn.slice(0, 32);
    if (this.entry.suite === 1) {
      this.ephemeral = drawn.slice(32);
      this.clientShare = x25519Public(this.ephemeral);
    }
    wipe('client.draw', drawn);
    this.stateValue = 'requesting';
    this.lastAuthenticatedAt = now;
  }

  sendReliable(payload: Uint8Array): void {
    const e = this.requireConnected();
    try {
      e.sendReliable(payload);
    } catch (err) {
      if (err instanceof SendErrorV2 && err.code === 'ids_exhausted') this.close({ reason: 'exhausted', which: 2 }, true);
      throw err;
    }
  }

  sendUnreliable(payload: Uint8Array): void {
    this.requireConnected().sendUnreliable(payload);
  }

  private requireConnected(): ReliableEndpointV2 {
    if (this.stateValue !== 'connected' || this.endpoint === null) throw new SendErrorV2('not_connected', `the client is ${this.stateValue}`);
    return this.endpoint;
  }

  disconnect(reason: ClientClose = { reason: 'closed' }): void {
    if (this.stateValue === 'disconnected') throw new SendErrorV2('not_connected', 'the client has closed');
    checkCloseFields(reason);
    this.close(reason, true);
  }

  /** The client's local address changed: its first packet on the new path is padded (H.9). */
  rebind(socket: DatagramSocket): void {
    this.socket = socket;
    this.attachSocket(socket);
    this.padNextPacket = true;
  }

  /** H.9 for a NAT rebinding the client cannot see, or a test: pads the next packet. */
  padNext(): void {
    this.padNextPacket = true;
  }

  /** Runs timers and sends. Throws ClockError for a backward `now`, changing nothing. */
  update(now = this.now()): void {
    this.clock.check(now);
    this.clock.advance(now);
    this.lastNow = now;
    const s = this.stateValue;
    if (s === 'idle' || s === 'disconnected') return;
    if (s === 'connected') {
      if (now - this.lastAuthenticatedAt > this.timeoutMs) {
        this.close({ reason: 'inactivity' }, true);
        return;
      }
      this.transmit(now);
      return;
    }
    if (now - this.lastAuthenticatedAt > this.handshakeTimeoutMs) {
      this.finish({ reason: 'handshake_timeout' }, 'local');
      return;
    }
    if (now < this.lastHandshakeSendAt + RESEND_MS) return;
    this.lastHandshakeSendAt = now;
    if (s === 'requesting') this.socket.send(this.serverAddress, this.currentRequest().bytes);
    else this.sendResponse(now);
  }

  private transmit(now: number): void {
    const endpoint = this.endpoint!;
    const sealed = this.sealed!;
    sealed.expirePrevious(now);
    if (sealed.integrityExceeded) {
      this.close({ reason: 'integrity_limit' }, true);
      return;
    }
    try {
      if (this.padNextPacket) {
        this.padNextPacket = false;
        const written = endpoint.writePaddedPing(now);
        this.socket.send(this.serverAddress, sealed.seal('data', written.bytes, written.counter, now, endpoint));
      }
      for (let p = endpoint.pollPacket(now); p !== null; p = endpoint.pollPacket(now)) {
        this.socket.send(this.serverAddress, sealed.seal('data', p, endpoint.core.sendCount, now, endpoint));
      }
    } catch (e) {
      if (e instanceof PollErrorV2 && e.code !== 'backward_time' && e.code !== 'time_overflow') this.closeOnSendError(e.code);
      else if (e instanceof WriteErrorV2) this.closeOnSendError(e.code);
      else throw e;
    }
  }

  private closeOnSendError(code: 'send_limit' | 'counter_limit' | 'invalid_plan' | 'congestion'): void {
    if (code === 'congestion') this.close({ reason: 'congestion' }, true);
    else if (code === 'invalid_plan') this.close({ reason: 'closed' }, true);
    else this.close({ reason: 'exhausted', which: code === 'counter_limit' ? 0 : 1 }, false);
  }

  private currentRequest(): HeldRequest {
    const newest = this.cookies[this.cookies.length - 1];
    const tag = newest?.tag ?? 0;
    const cookie = newest?.cookie ?? new Uint8Array(16);
    const id = newest === undefined ? NO_COOKIE : cookieId(tag, cookie);
    let held = this.requests.get(id);
    if (held === undefined) {
      const bytes = encodeConnectRequestV2({ protocolId: this.protocolId, keyId: this.entry.keyId, expiresAt: this.expiresAt, nonce: this.entry.nonce, clientRandom: this.clientRandom, clientShare: this.clientShare, cookieTag: tag, cookie, sealedToken: this.entry.sealedToken }, HS_UDP);
      held = { cookieTag: tag, cookie, bytes, th: transcriptHash(bytes) };
      this.requests.set(id, held);
    }
    return held;
  }

  /** H.6 step 4: ChallengeResponse at successive counters, an empty plaintext, the counter in its AAD. */
  private sendResponse(now: number): void {
    const endpoint = this.endpoint!;
    const counter = this.responseCounterSent ? endpoint.core.takeCounter() : 0;
    this.responseCounterSent = true;
    const head = encodeChallengeResponseHead({ protocolId: this.protocolId, cid: this.cid!, blob: this.blob!, counter });
    const tag = aeadSeal(this.sealed!.c2sPacketKey, nonceFromCounter(counter), head, new Uint8Array(0));
    const out = new Uint8Array(head.length + tag.length);
    out.set(head);
    out.set(tag, head.length);
    this.lastHandshakeSendAt = now;
    this.socket.send(this.serverAddress, out);
  }

  /**
   * One received datagram. Throws ClockError for a backward `now`; nothing changed. Never throws on
   * the bytes themselves.
   */
  handleDatagram(from: string, data: Uint8Array, now: number, ecn: EcnCodepoint = 0): DispositionV2 {
    this.clock.check(now);
    let d: DispositionV2 = 'ignore';
    this.lastNow = now;
    if (data.length === 0 || data.length > MAX_DATAGRAM_V2) d = this.ignore('size');
    else if (from !== this.serverAddress) d = this.ignore('wrong_source');
    else d = this.receive(data, now, ecn);
    this.clock.advance(now);
    return d;
  }

  private ignore(reason: DropReason): DispositionV2 {
    this.counters[reason]++;
    return 'ignore';
  }

  /** H.7's state gate at a client. */
  private receive(data: Uint8Array, now: number, ecn: EcnCodepoint): DispositionV2 {
    const s = this.stateValue;
    if (s === 'idle' || s === 'disconnected') return this.ignore('state');
    const b0 = data[0]!;
    const short = b0 >= PacketTypeV2.DataPhase0 && b0 <= PacketTypeV2.DisconnectPhase1;
    const clientLong = b0 === PacketTypeV2.CookieReply || b0 === PacketTypeV2.Challenge || b0 === PacketTypeV2.Refuse;
    if (!short && !clientLong) return this.ignore('wrong_type');
    if (s === 'requesting') {
      if (short) return this.ignore('state');
      if (b0 === PacketTypeV2.CookieReply) return this.receiveCookieReply(data);
      if (b0 === PacketTypeV2.Challenge) return this.receiveChallenge(data, now);
      return this.receiveRefuse(data);
    }
    if (!short) return this.ignore('state');
    return this.receiveShort(data, now, ecn);
  }

  private receiveCookieReply(data: Uint8Array): DispositionV2 {
    let c;
    try {
      c = decodeCookieReply(data);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('malformed');
      throw e;
    }
    if (!same(c.clientRandom, this.clientRandom)) return this.ignore('echo');
    this.cookies.push({ tag: c.cookieTag, cookie: c.cookie });
    if (this.cookies.length > MAX_COOKIES) {
      const old = this.cookies.shift()!;
      this.requests.delete(cookieId(old.tag, old.cookie));
    }
    // V10: one immediate send per attempt; later replies store the cookie and wait for the tick.
    if (!this.cookieSendUsed) {
      this.cookieSendUsed = true;
      this.lastHandshakeSendAt = -Infinity;
    }
    return 'accept';
  }

  private heldFor(tag: number, cookie: Uint8Array): HeldRequest | undefined {
    return this.requests.get(tag === 0 && isAllZero(cookie) ? NO_COOKIE : cookieId(tag, cookie));
  }

  private receiveChallenge(data: Uint8Array, now: number): DispositionV2 {
    let c;
    try {
      c = decodeChallenge(data);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('malformed');
      throw e;
    }
    if (!same(c.clientRandom, this.clientRandom)) return this.ignore('echo');
    const held = this.heldFor(c.cookieTag, c.cookie);
    if (held === undefined) return this.ignore('echo');
    if (this.entry.suite === 2 && !isAllZero(c.serverShare)) return this.ignore('malformed');
    // Local: at most 2 Challenges per resend interval reach the DH.
    if (now >= this.intervalStart + RESEND_MS) {
      this.intervalStart = now;
      this.challengesThisInterval = 0;
    }
    if (this.challengesThisInterval >= CHALLENGES_PER_INTERVAL) return this.ignore('challenge_budget');
    this.challengesThisInterval++;
    let dh: Uint8Array = new Uint8Array(32);
    if (this.entry.suite === 1) {
      const shared = x25519Shared(this.ephemeral!, c.serverShare);
      if (shared === null) return this.ignore('share');
      dh = shared;
    }
    const secrets = deriveAttemptSecrets({ kTok: this.entry.kTok, dh, clientRandom: this.clientRandom, serverRandom: c.serverRandom, protocolId: this.protocolId, profile: 0, addrSet: this.addrSetBytes, th: held.th, clientShare: this.clientShare, serverShare: c.serverShare });
    wipe('client.dh', dh);
    const s2cKey = packetKey(secrets.s2c);
    const plain = aeadOpen(s2cKey, nonceFromCounter(0), c.aad, c.sealed);
    wipe('client.s2cKey', s2cKey);
    if (plain === null) {
      wipe('client.secretsOnForged', secrets.c2s, secrets.s2c); // a forgery: the ephemeral stays, for the real Challenge
      return this.ignore('challenge_open');
    }
    if (!isAllZero(plain) || data.length !== held.bytes.length) {
      wipe('client.secretsOnMalformed', secrets.c2s, secrets.s2c);
      this.finish({ reason: 'challenge_malformed' }, 'local');
      return 'fatal';
    }
    // ACCEPT: H.6 step 4; the replay window commits counter 0. Only now, authenticated, does the
    // ephemeral go: a forged Challenge must not cost the attempt its secret.
    wipe('client.ephemeral', this.ephemeral);
    this.ephemeral = null;
    wipe('client.kTok', this.entry.kTok);
    this.lastAuthenticatedAt = now;
    this.cid = c.cid;
    this.blob = c.blob;
    this.endpoint = new ReliableEndpointV2({
      now,
      receiver: 'client',
      start: { sent: 0, remote: 0 },
      config: perModelReliableConfig({ role: 'client', maxServerToClient: this.o.maxServerToClient }),
      ...(this.o.flushIntervalMs === undefined ? {} : { flushIntervalMs: this.o.flushIntervalMs }),
    });
    const hooks = testHooksOf(this.o);
    this.sealed = new SealedState({
      cid: c.cid,
      sendSecret: secrets.c2s,
      receiveSecret: secrets.s2c,
      committed: 0,
      now,
      previousKeyGraceMs: 3000,
      ...(hooks.keyUpdateAfterPackets === undefined ? {} : { keyUpdateAfterPackets: hooks.keyUpdateAfterPackets }),
      ...(hooks.failedVerifications === undefined ? {} : { failedVerifications: hooks.failedVerifications }),
    });
    wipe('client.secrets', secrets.c2s, secrets.s2c);
    this.stateValue = 'responding';
    this.sendResponse(now);
    return 'accept';
  }

  private receiveRefuse(data: Uint8Array): DispositionV2 {
    let c;
    try {
      c = decodeRefuse(data);
    } catch (e) {
      if (e instanceof WireErrorV2) return this.ignore('malformed');
      throw e;
    }
    if (!same(c.clientRandom, this.clientRandom)) return this.ignore('echo');
    const held = this.heldFor(c.cookieTag, c.cookie);
    if (held === undefined) return this.ignore('echo');
    const key = deriveRefuseKey({ kTok: this.entry.kTok, clientRandom: this.clientRandom, serverRandom: c.serverRandom, protocolId: this.protocolId, profile: 0, addrSet: this.addrSetBytes, th: held.th });
    const plain = aeadOpen(key, nonceFromCounter(0), c.aad, c.sealed);
    wipe('client.refuseKey', key);
    if (plain === null) return this.ignore('refuse_open');
    let refused;
    try {
      refused = decodeRefusePlaintext(plain);
    } catch (e) {
      if (!(e instanceof WireErrorV2)) throw e;
      this.finish({ reason: 'refuse_malformed' }, 'local');
      return 'fatal';
    }
    this.finish(refused.known && refused.retryAfterMs !== undefined ? { reason: 'refused', refuse: refused.reason, known: true, retryAfterMs: refused.retryAfterMs } : { reason: 'refused', refuse: refused.reason, known: refused.known }, 'peer');
    return 'accept';
  }

  /** P.7 at a client: it has no verify or inbound budget (a client's budget would drop States). */
  private receiveShort(data: Uint8Array, now: number, ecn: EcnCodepoint): DispositionV2 {
    if (data.length < 11) return this.ignore('malformed');
    if (!same(data.subarray(1, 9), this.cid!)) return this.ignore('unknown_cid');
    if (data.length < SEALED_OVERHEAD_V2) return this.ignore('malformed');
    const header = readShortHeader(data, 0);
    const sealed = this.sealed!;
    const endpoint = this.endpoint!;
    const opened = sealed.open(data, header, now);
    if (!opened.ok) {
      this.counters[opened.drop]++;
      if (sealed.integrityExceeded) this.close({ reason: 'integrity_limit' }, true);
      return 'ignore';
    }
    this.lastAuthenticatedAt = now;
    endpoint.core.noteEcn(ecn);
    if (opened.violation) {
      this.close({ reason: 'key_update_violation' }, true);
      return 'fatal';
    }
    if (header.kind === 'disconnect') {
      const reason: CloseReceived = decodeClosePlaintext(opened.plain, 'client');
      if (reason.reason === 'close_malformed') this.counters.close_malformed++;
      this.finish(reason, 'peer');
      return 'accept';
    }
    // Step 9: Data on a responding client connects it, whatever the packet's final disposition.
    if (this.stateValue === 'responding') {
      this.stateValue = 'connected';
      this.onConnect?.();
      if (this.stateValue !== 'connected') return 'accept'; // the callback closed it
    }
    const before = endpoint.stats.feedbackRate;
    const result = endpoint.receive(opened.plain, now, { counter: opened.counter, newest: opened.newest, datagramBytes: data.length });
    if (result.disposition === 'ignore_after_auth') {
      this.counters.stale++;
      return 'ignore_after_auth';
    }
    if (result.disposition === 'fatal') {
      this.close({ reason: 'protocol_violation', cause: result.cause }, true);
      return 'fatal';
    }
    this.counters.extension_skipped += result.extensionsSkipped;
    if (result.ecnDecreased) this.counters.ecn_decrease++;
    this.counters.feedback_rate += endpoint.stats.feedbackRate - before;
    sealed.noteAcknowledged(result.acknowledged);
    // Step 14: answer a path challenge, padded, to the server (S12).
    for (const challenge of result.pathChallenges) {
      try {
        const written = endpoint.writePathPacket(now, { pathResponse: challenge });
        this.socket.send(this.serverAddress, sealed.seal('data', written.bytes, written.counter, now, endpoint));
      } catch (e) {
        if (!(e instanceof WriteErrorV2)) throw e;
        this.closeOnSendError(e.code);
        return 'accept';
      }
    }
    for (const d of result.deliveries) if (this.stateValue === 'connected') this.onMessage?.(d.bytes, d.reliable);
    return 'accept';
  }

  private close(reason: ClientClose, notify: boolean): void {
    if (notify && this.stateValue === 'connected') {
      const plain = encodeClosePlaintext(reason as CloseWire);
      for (let i = 0; i < DISCONNECT_REPEATS; i++) {
        let counter: number;
        try {
          counter = this.endpoint!.core.takeCounter();
        } catch (e) {
          if (e instanceof WriteErrorV2) break;
          throw e;
        }
        this.socket.send(this.serverAddress, this.sealed!.seal('disconnect', plain, counter, this.lastNow, this.endpoint!));
      }
    }
    this.finish(reason as CloseReceived, 'local');
  }

  private finish(reason: CloseReasonInput, origin: 'peer' | 'local'): void {
    if (this.stateValue === 'disconnected') return;
    this.stateValue = 'disconnected';
    wipe('client.finishEphemeral', this.ephemeral);
    this.ephemeral = null;
    wipe('client.finishKTok', this.entry.kTok);
    this.sealed?.wipe();
    const full = { ...reason, origin } as CloseReasonV2;
    this.closeReasonValue = full;
    this.onClose?.(full);
  }

  /** Test only: H.8's receive phase and the like, C7v2's canonical state. */
  canonicalState(): { phase: ClientStateV2; window: { H: number; committed: number[] } | null; sendPhase: number; receivePhase: number; firstM: number | null } {
    const s = this.sealed;
    if (s === null || this.stateValue === 'disconnected') return { phase: this.stateValue, window: null, sendPhase: 0, receivePhase: 0, firstM: null };
    return { phase: this.stateValue, window: { H: s.window.highest()!, committed: s.window.committed() }, sendPhase: s.sendPhase, receivePhase: s.receivePhase, firstM: s.firstCommittedInPhase };
  }

  /** Test only: the reliable core, so S2's and the 2^53 closes are reachable. */
  testOnlyEndpoint(): ReliableEndpointV2 | null {
    return this.endpoint;
  }
}

type CloseReasonInput = CloseReceived | { reason: 'handshake_timeout' | 'path_too_small' | 'refuse_malformed' | 'challenge_malformed' } | { reason: 'refused'; refuse: number; known: boolean; retryAfterMs?: number };
