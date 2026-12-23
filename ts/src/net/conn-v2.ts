import { nextSecret, packetKey } from '../security/keys-v2.ts';
import { wipe } from '../security/wipe.ts';
import { checkNumber } from '../core/config.ts';
import { ReplayWindow } from '../security/crypto.ts';
import type { ReliableEndpointV2 } from './reliable-v2.ts';
import { openShort, reconstructCounter, sealShort, WireErrorV2, type CloseReceived, type ShortHeader, type ShortKind } from './wire-v2.ts';

/**
 * What both ends of a sealed v2 connection keep: the one replay window per direction (H.5), the
 * key phases of H.8 and the integrity limit. P.7 steps 3–6 live here; a role's own steps are its.
 */

/** H.8: a sender moves after 2^30 packets or 1 hour under a phase. */
export const KEY_UPDATE_PACKETS = 2 ** 30;
export const KEY_UPDATE_MS = 3_600_000;
/** H.8: each endpoint closes at the 2^36th failed verification over all of a connection's keys. */
export const INTEGRITY_LIMIT = 2 ** 36;

export type OpenDrop = 'counter' | 'replayed' | 'old_phase' | 'phase' | 'forged' | 'internal';

export type OpenResult =
  | { ok: false; drop: OpenDrop }
  /** `violation`: it authenticated as the next phase with no acknowledgement sent under this one. */
  | { ok: true; plain: Uint8Array; counter: number; newest: boolean; violation: boolean };

export interface SealedStateOptions {
  cid: Uint8Array;
  sendSecret: Uint8Array;
  receiveSecret: Uint8Array;
  /** The handshake counter the receive window commits: first_0. */
  committed: number;
  now: number;
  previousKeyGraceMs: number;
  /** Test only: the settable threshold (C7v2). */
  keyUpdateAfterPackets?: number;
  keyUpdateAfterMs?: number;
  /** Test only: a failed-verification count preset (handshake.md §7). */
  failedVerifications?: number;
}

export class SealedState {
  readonly cid: Uint8Array;
  readonly window = new ReplayWindow();
  /** Failed AEAD verifications over all of this connection's keys. */
  failedVerifications: number;

  private sendSecret: Uint8Array;
  private sendKey: Uint8Array;
  private sendPhaseValue = 0;
  private packetsInPhase = 0;
  private phaseStartedAt: number;
  private firstSealedInPhase = -1;
  private peerAckedPhase = false;
  private readonly updateAfterPackets: number;
  private readonly updateAfterMs: number;

  private recvSecretNext: Uint8Array;
  private recvCurrent: Uint8Array;
  private recvNext: Uint8Array;
  private recvPrevious: Uint8Array | null = null;
  private previousUntil = -Infinity;
  private recvPhaseValue = 0;
  private firstM: number;
  /** Whether this endpoint has sent an acknowledgement covering a packet received under phase m. */
  private ackSentUnderM = false;
  private readonly graceMs: number;

  constructor(o: SealedStateOptions) {
    this.cid = o.cid;
    this.sendSecret = new Uint8Array(o.sendSecret); // its own copy: the caller wipes what it passed
    this.sendKey = packetKey(o.sendSecret);
    this.phaseStartedAt = o.now;
    this.updateAfterPackets = o.keyUpdateAfterPackets ?? KEY_UPDATE_PACKETS;
    this.updateAfterMs = o.keyUpdateAfterMs ?? KEY_UPDATE_MS;
    this.recvCurrent = packetKey(o.receiveSecret);
    this.recvSecretNext = nextSecret(o.receiveSecret);
    this.recvNext = packetKey(this.recvSecretNext);
    this.firstM = o.committed;
    this.graceMs = o.previousKeyGraceMs;
    this.failedVerifications = o.failedVerifications ?? 0;
    this.window.commit(o.committed);
  }

  /** Phase 0's send key: a ChallengeResponse is sealed under it (H.3), before any update. */
  get c2sPacketKey(): Uint8Array {
    return this.sendKey;
  }

  get sendPhase(): number {
    return this.sendPhaseValue;
  }

  get receivePhase(): number {
    return this.recvPhaseValue;
  }

  /** first_m, the lowest counter committed under the receive phase (C7v2's canonical state). */
  get firstCommittedInPhase(): number {
    return this.firstM;
  }

  get integrityExceeded(): boolean {
    return this.failedVerifications >= INTEGRITY_LIMIT;
  }

  /** Seals at `counter` under the send phase, moving to the next phase first when H.8 says it may. */
  seal(kind: ShortKind, plain: Uint8Array, counter: number, now: number, endpoint: ReliableEndpointV2): Uint8Array {
    const due = this.packetsInPhase >= this.updateAfterPackets || now >= this.phaseStartedAt + this.updateAfterMs;
    if (due && (this.sendPhaseValue === 0 || this.peerAckedPhase)) {
      const retired = this.sendSecret;
      const retiredKey = this.sendKey;
      this.sendSecret = nextSecret(retired);
      this.sendKey = packetKey(this.sendSecret);
      wipe('conn.retiredSend', retired, retiredKey);
      this.sendPhaseValue++;
      this.packetsInPhase = 0;
      this.phaseStartedAt = now;
      this.firstSealedInPhase = -1;
      this.peerAckedPhase = false;
    }
    if (this.firstSealedInPhase < 0) this.firstSealedInPhase = counter;
    this.packetsInPhase++;
    // A Data packet carries an acknowledgement of the newest accepted counter (S10).
    if (kind === 'data' && endpoint.core.remoteCounter >= this.firstM) this.ackSentUnderM = true;
    return sealShort(kind, (this.sendPhaseValue & 1) as 0 | 1, this.cid, counter, this.sendKey, plain);
  }

  /** An acknowledgement of one of this endpoint's packets, as far as H.8's send rule cares. */
  noteAcknowledged(counters: readonly number[]): void {
    if (this.firstSealedInPhase < 0) return;
    for (const c of counters) if (c >= this.firstSealedInPhase) this.peerAckedPhase = true;
  }

  /** P.7 steps 3–6 for a short-header datagram. */
  open(data: Uint8Array, header: ShortHeader, now: number): OpenResult {
    const H = this.window.highest()!; // committed at construction
    let counter: number;
    try {
      counter = reconstructCounter(header.counterLow, H);
    } catch (e) {
      if (e instanceof WireErrorV2) return { ok: false, drop: 'counter' };
      throw e;
    }
    if (!this.window.check(counter)) return { ok: false, drop: 'replayed' };
    // Step 4: H.8's selection.
    const same = header.phase === (this.recvPhaseValue & 1);
    let key: Uint8Array;
    let next = false;
    if (same) key = this.recvCurrent;
    else if (counter < this.firstM) {
      if (this.recvPhaseValue === 0) return { ok: false, drop: 'phase' };
      if (this.recvPrevious === null || now >= this.previousUntil) return { ok: false, drop: 'old_phase' };
      key = this.recvPrevious;
    } else if (counter > H) {
      key = this.recvNext;
      next = true;
    } else return { ok: false, drop: 'phase' };
    // Step 5.
    const plain = openShort(data, key, counter);
    if (plain === null) {
      this.failedVerifications++;
      return { ok: false, drop: 'forged' };
    }
    // Step 6.
    if (!this.window.commit(counter)) return { ok: false, drop: 'internal' };
    let violation = false;
    if (next) {
      violation = this.recvPhaseValue >= 1 && !this.ackSentUnderM;
      wipe('conn.olderPrevious', this.recvPrevious);
      this.recvPrevious = this.recvCurrent;
      this.previousUntil = now + this.graceMs;
      this.recvCurrent = this.recvNext;
      const retired = this.recvSecretNext;
      this.recvSecretNext = nextSecret(retired);
      this.recvNext = packetKey(this.recvSecretNext);
      wipe('conn.retiredReceive', retired);
      this.recvPhaseValue++;
      this.firstM = counter;
      this.ackSentUnderM = false;
    } else if (same && counter < this.firstM) {
      this.firstM = counter; // H.8: the lowest committed under this phase; a previous-phase commit never moves it
    }
    return { ok: true, plain, counter, newest: counter > H, violation };
  }

  /** Erases the previous key once its grace has ended (H.8). */
  expirePrevious(now: number): void {
    if (this.recvPrevious !== null && now >= this.previousUntil) {
      wipe('conn.expiredPrevious', this.recvPrevious);
      this.recvPrevious = null;
    }
  }

  /** The connection is over: every key and secret it holds is zeroed. */
  wipe(): void {
    wipe('conn.close', this.sendSecret, this.sendKey, this.recvSecretNext, this.recvCurrent, this.recvNext);
    wipe('conn.closePrevious', this.recvPrevious);
    this.recvPrevious = null;
  }
}

/** A close's local numbers, judged before anything moves: each is a varU on the wire (P.11). */
export function checkCloseFields(c: { reason: string; appCode?: number; retryAfterMs?: number }): void {
  if (c.reason === 'application') checkNumber(c.appCode, 'appCode', { min: 0, max: 0xffffffff, integer: true });
  if (c.reason === 'too_slow') checkNumber(c.retryAfterMs, 'retryAfterMs', { min: 0, max: 0xffffffff, integer: true });
}

/** Why a connection closed, as `Closed` reports it (C7v2): what the wire can say, and the local outcomes. */
export type CloseReasonV2 = (CloseReceived | { reason: 'handshake_timeout' | 'path_too_small' | 'refuse_malformed' | 'challenge_malformed' } | { reason: 'refused'; refuse: number; known: boolean; retryAfterMs?: number }) & { origin: 'peer' | 'local' };

/** The drop reasons, counted per core or per client (handshake.md §5; P.7; wire-v2.md R3). */
export const DROP_REASONS = [
  'size',
  'protocol',
  'malformed',
  'token_time',
  'admission_fault',
  'unknown_key',
  'cookie_budget',
  'bad_cookie',
  'open_budget',
  'token_consumed',
  'token_elsewhere',
  'challenge_pacing',
  'challenge_cap',
  'token_open',
  'token_malformed',
  'wrong_address',
  'unknown_suite',
  'core_tokens',
  'allocation_tokens',
  'allocation_budget',
  'handshake_budget',
  'share',
  'counter',
  'verify_budget',
  'blob_open',
  'blob_malformed',
  'blob_expired',
  'address_mismatch',
  'cid_mismatch',
  'response_open',
  'refused_since',
  'capacity',
  'cid_collision',
  'wrong_type',
  'unknown_cid',
  'state',
  'old_phase',
  'phase',
  'replayed',
  'forged',
  'internal',
  'post_auth_limited',
  'stale',
  'path_unmatched',
  'path_budget',
  'extension_skipped',
  'ecn_decrease',
  'feedback_rate',
  'close_malformed',
  'source_invalid',
  'wrong_source',
  'echo',
  'challenge_budget',
  'challenge_open',
  'refuse_open',
  'entropy_refused',
] as const;

export type DropReason = (typeof DROP_REASONS)[number];

export function newDropCounters(): Record<DropReason, number> {
  return Object.fromEntries(DROP_REASONS.map((r) => [r, 0])) as Record<DropReason, number>;
}

/** What a v2 datagram ended in (P. Dispositions). */
export type DispositionV2 = 'ignore' | 'ignore_after_auth' | 'accept' | 'fatal' | 'refuse';

export function hexOf(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}
