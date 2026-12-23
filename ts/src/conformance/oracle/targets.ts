import { ByteReader, ByteWriter, ProtocolError } from '../../core/bytes.ts';
import { decodeRow, decodeRun } from '../../core/runs.ts';
import type { Codec } from '../../core/types.ts';
import { decodeConnectRequest, readSealedHeader } from '../../net/packet.ts';
import { CLOSE_CODES, FATAL_CAUSES, bodyCeiling, decodeAddr, decodeAddrSet, decodeChallenge, decodeChallengeResponse, decodeConnectRequestV2, decodeCookieReply, decodeRefuse, encodeAddr, hsBytes, decodeClosePlaintext, decodeRefusePlaintext, readShortHeader, reconstructCounter } from '../../net/wire-v2.ts';
import { decodeReliablePacket, type BodyMessage } from '../../net/reliable.ts';
import { G_C2S, G_S2C, ReliableCoreV2, WriteErrorV2, parseReliableV2, type EcnCodepoint } from '../../net/reliable-v2.ts';
import { decodeConfirmV2, decodeInputsV2, decodeStateV2 } from '../../lockstep/wire-v2.ts';
import { applySnapshotBodyV2, decodeInputV2, decodeSnapshotHeaderV2, decodeWelcomeV2 } from '../../replication/wire-v2.ts';
import { ReplicationMsg, type EntityState } from '../../replication/snapshot.ts';
// The arena comes through the generator's arena.ts, the seam guard's one allowed edge out of src/.
import { arenaInputCodec, arenaLockstep, arenaSchema, type ArenaInput } from '../gen/categories/arena.ts';
import { decodeTokenPlaintext, deserializeConnectToken, openConnectToken, type ConnectTokenPrivate } from '../../security/token.ts';
import { ClientTokenError, TokenV2Error, decodeClientToken, decodeTokenV2Plaintext } from '../../security/token-v2.ts';
import { cookieMac, decodeBlobPlaintext, deriveAttemptSecrets, deriveRefuseKey, nextSecret, packetKey, transcriptHash } from '../../security/keys-v2.ts';
import {
  PINNED_TOKEN_KEY,
  TraceHarnessError,
  runConnTrace,
  runReceiverTrace,
  runReplayOps,
  type ConnChoice,
  type ConnTrace,
  type ConnTraceEvent,
  type ConnTraceResult,
  type ConnTraceToken,
  type ConnTransmit,
  type ReceiverResult,
  type ReceiverTrace,
  type ReplayOp,
} from '../trace.ts';
import { OutputWriter, PayloadReader } from './codec.ts';
import { handshakeTraceV2, migrationTraceV2 } from './handshake-v2.ts';
import { keyPhaseTraceV2 } from './key-phase-v2.ts';

/**
 * The TS side of every C9 target (CONTRACTS C9). Each handler parses its binary payload with the
 * C9 encoding rules, calls the reference's own exported decoder or the one TS trace engine
 * (WP-T 10), and encodes the output layout C9 gives. Every request builds fresh state.
 *
 * Verdicts: accept (0x00) with the output; reject (0x01) with an empty output, for a payload that
 * does not parse into its target's fields or that the decoder refuses (a ProtocolError, or a
 * decoder's null or failure result); oracle_error (0x02) for any other exception (SPEC §4.10),
 * never reject. The 0x0E entropy error is mapped to event code 7 inside the trace engine, before
 * this rule applies.
 */

export const Verdict = { Accept: 0x00, Reject: 0x01, OracleError: 0x02 } as const;
export type VerdictByte = (typeof Verdict)[keyof typeof Verdict];

export interface Answer {
  verdict: VerdictByte;
  output: Uint8Array;
}

export const Target = {
  varu: 0x01,
  vari: 0x02,
  primitives: 0x03,
  runs: 0x04,
  rows: 0x05,
  sealed_header: 0x06,
  connect_request: 0x07,
  token_plaintext: 0x08,
  token_open_random: 0x09,
  client_token: 0x0a,
  reliable_packet_decode: 0x0b,
  replay_ops: 0x0c,
  reliable_receiver_trace: 0x0d,
  conn_trace: 0x0e,
  // C9v2: one byte per C8v2 W category, in its table's order from 0x0F (keyschedule 0x0F …
  // replication_apply_v2 0x26). Only the v2 harness serves them.
  keyschedule: 0x0f,
  cookie: 0x10,
  token_v2: 0x11,
  connect_request_v2: 0x12,
  cookie_reply: 0x13,
  challenge: 0x14,
  challenge_response: 0x15,
  refuse: 0x16,
  refuse_plaintext: 0x17,
  blob: 0x19,
  addr_set: 0x1a,
  client_token_v2: 0x1b,
  short_header: 0x1c,
  counter_reconstruct: 0x1d,
  reliable_packet_v2: 0x1e,
  disconnect: 0x1f,
  lockstep_state_v2: 0x20,
  lockstep_inputs_v2: 0x21,
  lockstep_confirm_v2: 0x22,
  replication_welcome_v2: 0x23,
  replication_input_v2: 0x24,
  replication_snapshot_v2: 0x25,
  replication_apply_v2: 0x26,
  receiver_trace_v2: 0x27,
  handshake_trace_v2: 0x28,
  key_phase_trace_v2: 0x29,
  migration_trace_v2: 0x2a,
} as const;

/** The protocolId the oracle's decoders implement (C9 0x0A, 0x0E). */
const PROTOCOL_ID = 0x4d500001;
const EMPTY = new Uint8Array(0);
/** The longest diagnostic an oracle_error carries, in bytes. */
const MAX_DIAGNOSTIC = 256;

/** A refusal the decoder reports as a value (null, or a failure) rather than a ProtocolError. */
function refuse(what: string): never {
  throw new ProtocolError(what);
}

// ------------------------------------------------------------------ decoder targets

/** The C9 test item codec for runs and rows: an i32 written as varI; equal when the values are. */
const ITEM_CODEC: Codec<number> = {
  encode: (w: ByteWriter, v: number) => void w.varI(v),
  decode: (r: ByteReader) => r.varI(),
  equals: (a: number, b: number) => a === b,
};

/** 0x01 varu and 0x02 vari: a prefix decode of `rest`; the bytes after the value are not examined. */
function varint(payload: Uint8Array, signed: boolean): Uint8Array {
  const r = new ByteReader(payload);
  const value = signed ? r.varI() : r.varU();
  const out = new OutputWriter();
  if (signed) out.i32(value);
  else out.u32(value);
  return out.u32(payload.length - r.remaining).finish();
}

const PRIMITIVE_KINDS = 8;

/** 0x03 primitives: kind u8, max u32 (var_bytes only), bytes rest; a prefix decode. */
function primitives(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const kind = p.enumU8(PRIMITIVE_KINDS, 'primitive kind');
  const max = kind === 6 ? p.u32() : 0;
  const bytes = p.rest();
  const r = new ByteReader(bytes);
  const out = new OutputWriter();
  switch (kind) {
    case 0:
      out.u8(r.u8());
      break;
    case 1:
      out.u16(r.u16());
      break;
    case 2:
      out.u32(r.u32());
      break;
    case 3:
      out.u64(r.u64());
      break;
    case 4:
      out.i32(r.i32());
      break;
    case 5:
      out.bool(r.bool());
      break;
    case 6:
      out.bytes(r.varBytes(max));
      break;
    default:
      // 7, tick_plus_one: varU(tick + 1), so the tick is in [−1, 2^32 − 2].
      out.i64(r.varU() - 1);
      break;
  }
  return out.u32(bytes.length - r.remaining).finish();
}

const MAX_RUN_ITEMS = 32;

function itemCount(p: PayloadReader): number {
  const count = p.u32();
  if (count > MAX_RUN_ITEMS) throw new ProtocolError(`count ${count} is over ${MAX_RUN_ITEMS}`);
  return count;
}

function itemsOutput(items: readonly number[], bytes: Uint8Array, r: ByteReader): Uint8Array {
  const out = new OutputWriter();
  out.list(items, (v) => out.i32(v));
  return out.u32(bytes.length - r.remaining).finish();
}

/** 0x04 runs: count u32 (0..=32), bytes rest; a prefix decode. */
function runs(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const count = itemCount(p);
  const bytes = p.rest();
  const r = new ByteReader(bytes);
  return itemsOutput(decodeRun(ITEM_CODEC, r, count), bytes, r);
}

/** 0x05 rows: count u32 (0..=32), prev opt [i32] of exactly count items, bytes rest; a prefix decode. */
function rows(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const count = itemCount(p);
  const prev = p.opt(() => p.list(4, () => p.i32()));
  if (prev !== undefined && prev.length !== count) throw new ProtocolError(`prev holds ${prev.length} items, not ${count}`);
  const bytes = p.rest();
  const r = new ByteReader(bytes);
  return itemsOutput(decodeRow(ITEM_CODEC, r, count, prev), bytes, r);
}

/** 0x06 sealed_header: bytes rest. */
function sealedHeader(payload: Uint8Array): Uint8Array {
  const h = readSealedHeader(payload) ?? refuse('sealed header refused (rule 1 or 3)');
  return new OutputWriter().u8(h.type).u64(h.counter).finish();
}

/** 0x07 connect_request: bytes rest, the whole datagram including type byte 0. */
function connectRequest(payload: Uint8Array): Uint8Array {
  const c = decodeConnectRequest(payload);
  return new OutputWriter().u32(c.protocolId).u32(c.expiresAt).fixed(c.nonce).bytes(c.sealedToken).finish();
}

/** The token fields (0x08, 0x09): clientId, addresses [bytes], c2sKey, s2cKey, userData bytes. */
function tokenOutput(t: ConnectTokenPrivate): Uint8Array {
  const out = new OutputWriter().u32(t.clientId);
  out.list([t.address], (a) => out.bytes(a));
  return out.fixed(t.clientToServerKey).fixed(t.serverToClientKey).bytes(t.userData).finish();
}

/** 0x08 token_plaintext: bytes rest. */
function tokenPlaintext(payload: Uint8Array): Uint8Array {
  return tokenOutput(decodeTokenPlaintext(payload));
}

const MIN_SEALED = 88;
const MAX_SEALED = 1024;

/** 0x09 token_open_random: nonce, protocolId u32, expiresAt u32, expected_address bytes, sealed rest (88..=1024). */
function tokenOpenRandom(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const nonce = p.fixed(12);
  const protocolId = p.u32();
  const expiresAt = p.u32();
  const expectedAddress = p.bytes();
  const sealed = p.rest();
  if (sealed.length < MIN_SEALED || sealed.length > MAX_SEALED) throw new ProtocolError(`sealed token of ${sealed.length} bytes is outside 88..=1024`);
  const r = openConnectToken(PINNED_TOKEN_KEY, protocolId, expiresAt, nonce, sealed, expectedAddress);
  if ('failure' in r) refuse(`token open failed: ${r.failure}`);
  return tokenOutput(r.token);
}

/** 0x0A client_token: bytes rest; the decoder implements protocolId 0x4d500001 only. */
function clientToken(payload: Uint8Array): Uint8Array {
  const t = deserializeConnectToken(payload, PROTOCOL_ID);
  const out = new OutputWriter().u32(t.protocolId).u32(t.clientId).u32(t.expiresAt).fixed(t.nonce).bytes(t.sealed);
  out.list([t.address], (a) => out.bytes(a));
  return out.fixed(t.clientToServerKey).fixed(t.serverToClientKey).finish();
}

/** 0x0B reliable_packet_decode: bytes rest, through Data steps 8 and 10 exactly as receive applies them. */
function reliablePacket(payload: Uint8Array): Uint8Array {
  const d = decodeReliablePacket(payload);
  const out = new OutputWriter().u16(d.seq).u16(d.ack).u32(d.ackBits);
  out.list(d.messages, (m: BodyMessage) => {
    if (m.kind === 'unreliable') out.u8(0);
    else out.u8(m.final ? 2 : 1).u32(m.id);
    out.bytes(m.bytes);
  });
  return out.finish();
}

// ------------------------------------------------------------------ trace targets

/** 0x0C replay_ops: ops until the payload ends, each op u8 (0 check, 1 commit) and counter u64. */
function replayOps(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const ops: ReplayOp[] = [];
  while (p.remaining > 0) {
    const op = p.enumU8(2, 'replay op') === 0 ? 'check' : 'commit';
    ops.push({ op, counter: p.u64() });
  }
  // One bool per op, with no count: C9 writes no list here.
  const out = new OutputWriter();
  for (const ok of runReplayOps(ops)) out.bool(ok);
  return out.finish();
}

const RECEIVER_CODE: Record<ReceiverResult['code'], number> = { tx_ok: 0, tx_fatal: 1, ignore_after_auth: 3, accept: 4, fatal: 5 };

/** 0x0D reliable_receiver_trace: maxMessage u32, init opt {…}, then tagged events until the payload ends. */
function receiverTrace(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const maxMessage = p.u32();
  const init = p.opt(() => ({
    n: p.u64Below2p53('init n'),
    acked: p.u64Below2p53('init acked'),
    hasRemote: p.bool(),
    remoteSeq: p.u16(),
    bits: p.u32(),
    nextExpected: p.u64Below2p53('init nextExpected'),
  }));
  const events: ReceiverTrace['events'][number][] = [];
  while (p.remaining > 0) {
    if (p.enumU8(2, 'receiver event tag') === 0) events.push({ event: 'tx', count: p.u16() });
    else events.push({ event: 'rx', plaintext: p.bytes() });
  }
  // The engine judges the rest of the domain (maxMessage ≤ 2^20, count ≥ 1, the initial state's
  // validity, n plus every count below 2^53) and throws ProtocolError outside it.
  const results = runReceiverTrace(init === undefined ? { maxMessage, events } : { maxMessage, init, events });
  const out = new OutputWriter();
  for (const res of results) {
    out.u8(RECEIVER_CODE[res.code]);
    if (res.code !== 'accept' && res.code !== 'ignore_after_auth') continue;
    out.list(res.deliveries, (d) => out.u8(d.kind === 'reliable' ? 1 : 0).bytes(d.bytes));
    out.list(res.acknowledged, (s) => out.u64(s));
    out.u16(res.ack).u32(res.ackBits);
  }
  return out.finish();
}

const MAX_TOKENS = 4;
/** The smallest header token: every fixed field, empty counted fields. */
const MIN_TOKEN_BYTES = 4 + 4 + 12 + 4 + 32 + 32 + 4 + 8;
const SERVER_ENTROPY_PER_TOKEN = 24;
const CONN_CODE: Record<ConnTraceResult['code'], number> = { ignore: 2, ignore_after_auth: 3, accept: 4, fatal: 5, no_datagram: 6, entropy_refused: 7 };
const CLIENT_PHASE: Record<ConnTraceResult['clients'][number]['phase'], number> = { requesting: 0, responding: 1, connected: 2, closed: 3 };

function parseToken(p: PayloadReader): ConnTraceToken {
  return {
    clientId: p.u32(),
    expiresAt: p.u32(),
    nonce: p.fixed(12),
    address: p.bytes(),
    c2sKey: p.fixed(32),
    s2cKey: p.fixed(32),
    userData: p.bytes(),
    clientEntropy: p.fixed(8),
  };
}

function parseChoice(p: PayloadReader, tokenCount: number): ConnChoice {
  const tokenIndex = (): number => {
    const t = p.u8();
    if (t >= tokenCount) throw new ProtocolError(`token index ${t} is not below the token count ${tokenCount}`);
    return t;
  };
  switch (p.enumU8(6, 'choice')) {
    case 0:
      return { choice: 'deliver' };
    case 1:
      return { choice: 'replay', index: p.u16() };
    case 2:
      return { choice: 'corrupt', index: p.u16(), offset: p.u16(), xor: p.u8() };
    case 3: {
      const type = p.u8();
      const counter = p.u64();
      const token = tokenIndex();
      const key = p.enumU8(2, 'key') === 0 ? 'c2s' : 's2c';
      return { choice: 'seal', type, counter, token, key, plaintext: p.bytes() };
    }
    case 4:
      return { choice: 'disconnect', token: tokenIndex() };
    default:
      return { choice: 'raw', bytes: p.bytes() };
  }
}

function parseConnTrace(payload: Uint8Array): ConnTrace {
  const p = new PayloadReader(payload);
  const maxTtl = p.u32();
  const publicAddress = p.bytes();
  const maxC2S = p.u32();
  const tokens = p.list(MIN_TOKEN_BYTES, () => parseToken(p));
  if (tokens.length < 1 || tokens.length > MAX_TOKENS) throw new ProtocolError(`${tokens.length} tokens is outside 1..=4`);
  const serverEntropy = p.fixed(SERVER_ENTROPY_PER_TOKEN * tokens.length);
  const events: ConnTraceEvent[] = [];
  while (p.remaining > 0) {
    const target = p.u8();
    if (target > tokens.length) throw new ProtocolError(`target ${target} names no client`);
    const source = p.u8();
    if (source > 3) throw new ProtocolError(`source ${source} is not a harness address 0..=3`);
    const unix = target === 0 ? p.u64Below2p53('unix') : undefined;
    const choice = parseChoice(p, tokens.length);
    events.push(unix === undefined ? { target, source, ...choice } : { target, source, unix, ...choice });
  }
  // The engine judges the rest of the domain (address and userData lengths, maxC2S ≤ 2^20).
  return { maxTtl, publicAddress, maxC2S, tokens, serverEntropy, events };
}

function writeWindow(out: OutputWriter, w: { H: number; committed: number[] } | null): void {
  if (w === null) {
    out.u8(0);
    return;
  }
  out.u8(1).u64(w.H);
  out.list(w.committed, (c) => out.u64(c));
}

function writeTransmits(out: OutputWriter, ts: readonly ConnTransmit[]): void {
  out.list(ts, (t) => out.u8(t.sender).u8(t.destination).bytes(t.datagram));
}

/** 0x0E conn_trace: the header, then events until the payload ends. */
function connTrace(payload: Uint8Array): Uint8Array {
  const { initial, results } = runConnTrace(parseConnTrace(payload));
  const out = new OutputWriter();
  writeTransmits(out, initial);
  for (const res of results) {
    out.u8(CONN_CODE[res.code]);
    out.u64(res.server.tokenTime);
    for (const a of res.server.addresses) {
      if (a.phase === 'none') out.u8(0);
      else if (a.phase === 'handshake') out.u8(1);
      else {
        out.u8(2).u32(a.clientId);
        writeWindow(out, a.window);
      }
    }
    out.list(res.server.usedTokens, (u) => out.fixed(u.nonce).u8(u.source).u32(u.expiresAt));
    for (const c of res.clients) {
      out.u8(CLIENT_PHASE[c.phase]);
      // A closed client writes no window field, not even a presence flag.
      if (c.phase !== 'closed') writeWindow(out, c.window);
    }
    writeTransmits(out, res.transmits);
  }
  return out.finish();
}

// ------------------------------------------------------------------ v2 decoder targets (C9v2)

/** The v2 protocolId the v2 decoders implement (C8v2). */
const PROTOCOL_ID_V2 = 0x4d500002;

/** One direction's key_0..key_3, then secret_1..secret_3 (H.4, H.8). */
function writeDirection(out: OutputWriter, secret0: Uint8Array): void {
  const secrets: Uint8Array[] = [];
  out.fixed(packetKey(secret0));
  let s = secret0;
  for (let n = 0; n < 3; n++) {
    s = nextSecret(s);
    out.fixed(packetKey(s));
    secrets.push(s);
  }
  for (const x of secrets) out.fixed(x);
}

/** 0x0F keyschedule (H.4, H.8): the six 32-byte inputs, protocolId, profile, the address set counted, the request rest. */
function keyschedule(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const [kTok, dh, clientRandom, serverRandom, clientShare, serverShare] = [p.fixed(32), p.fixed(32), p.fixed(32), p.fixed(32), p.fixed(32), p.fixed(32)];
  const protocolId = p.u32();
  const profile = p.enumU8(2, 'profile') as 0 | 1;
  const addrSet = p.bytes();
  decodeAddrSet(addrSet);
  const th = transcriptHash(p.rest());
  const { c2s, s2c } = deriveAttemptSecrets({ kTok, dh, clientRandom, serverRandom, protocolId, profile, addrSet, th, clientShare, serverShare });
  const refuseKey = deriveRefuseKey({ kTok, clientRandom, serverRandom, protocolId, profile, addrSet, th });
  const out = new OutputWriter().fixed(th).fixed(c2s).fixed(s2c);
  writeDirection(out, c2s);
  writeDirection(out, s2c);
  return out.fixed(refuseKey).finish();
}

/** 0x10 cookie (H.3): key, protocolId, cookieTag 1..255, the source's addr as the rest. */
function cookie(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const key = p.fixed(32);
  const protocolId = p.u32();
  const tag = p.u8();
  if (tag === 0) refuse('cookie tag 0');
  return new OutputWriter().fixed(cookieMac(key, protocolId, tag, decodeAddr(p.rest()))).finish();
}

/** 0x11 token_v2: the plaintext counted, then a rest not examined (P.12; H.7 step 10). TokenV2Error is the typed refusal. */
function tokenV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const plain = p.bytes();
  let t: ReturnType<typeof decodeTokenV2Plaintext>;
  try {
    t = decodeTokenV2Plaintext(plain);
  } catch (e) {
    if (e instanceof TokenV2Error) refuse(`token: ${e.code}`);
    throw e;
  }
  const out = new OutputWriter().u8(t.suite);
  writeAddrSet(out, t.addrSet);
  return out.fixed(t.kTok).fixed(t.allocationId).fixed(t.playerId).fixed(t.simId).bytes(t.userData).finish();
}

/** 0x19 blob: the blob plaintext (H.3; H.7 ChallengeResponse step 4). */
function blobPlaintext(payload: Uint8Array): Uint8Array {
  const b = decodeBlobPlaintext(payload);
  return new OutputWriter().u8(1).fixed(b.cid).fixed(b.c2sSecret).fixed(b.s2cSecret).u32(b.keyId).fixed(b.nonce).u64(b.issuedAt).bytes(encodeAddr(b.source)).fixed(b.allocationId).fixed(b.playerId).u32(b.expiresAt).bytes(b.userData).finish();
}

/**
 * 0x12 connect_request_v2: profile u8, datagram bytes, then a rest not examined (H.3; H.7 steps 1–3,
 * protocolId 0x4d500002). A request ends in zero padding, so the trailer frees the last byte for C9's canaries.
 */
function connectRequestV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const profile = p.enumU8(2, 'profile') as 0 | 1;
  const datagram = p.bytes();
  const c = decodeConnectRequestV2(datagram, hsBytes(profile));
  if (c.protocolId !== PROTOCOL_ID_V2) refuse(`protocolId ${c.protocolId}`);
  return new OutputWriter().u32(c.protocolId).u32(c.keyId).u32(c.expiresAt).fixed(c.nonce).fixed(c.clientRandom).fixed(c.clientShare).u8(c.cookieTag).fixed(c.cookie).fixed(c.sealedToken).finish();
}

/** 0x13 cookie_reply (H.3). The reference judges the datagram cap at its receive path; a CookieReply over it has trailing bytes either way. */
function cookieReply(payload: Uint8Array): Uint8Array {
  const c = decodeCookieReply(payload);
  return new OutputWriter().u32(c.protocolId).fixed(c.clientRandom).u8(c.cookieTag).fixed(c.cookie).finish();
}

/** 0x14 challenge (H.3): its cleartext, then the sealed bytes. */
function challenge(payload: Uint8Array): Uint8Array {
  const c = decodeChallenge(payload);
  return new OutputWriter().u32(c.protocolId).fixed(c.cid).fixed(c.clientRandom).u8(c.cookieTag).fixed(c.cookie).fixed(c.serverRandom).fixed(c.serverShare).bytes(c.blob).bytes(c.sealed).finish();
}

/** 0x15 challenge_response (H.3; H.7 ChallengeResponse step 1, whose counter check is the decoder's here). */
function challengeResponse(payload: Uint8Array): Uint8Array {
  const c = decodeChallengeResponse(payload);
  if (c.counter >= 2n ** 53n) refuse('a counter at or above 2^53');
  return new OutputWriter().u32(c.protocolId).fixed(c.cid).bytes(c.blob).u64(c.counter).fixed(c.tag).finish();
}

/** 0x16 refuse (H.3): its cleartext, then the sealed bytes. */
function refuseCleartext(payload: Uint8Array): Uint8Array {
  const c = decodeRefuse(payload);
  return new OutputWriter().u32(c.protocolId).fixed(c.clientRandom).u8(c.cookieTag).fixed(c.cookie).fixed(c.serverRandom).bytes(c.sealed).finish();
}

/** 0x17 refuse_plaintext (H.3): reason u32, known bool, retryAfterMs opt u32. */
function refusePlaintext(payload: Uint8Array): Uint8Array {
  const r = decodeRefusePlaintext(payload);
  const out = new OutputWriter().u32(r.reason).bool(r.known);
  const retry = r.known ? r.retryAfterMs : undefined;
  if (retry === undefined) return out.u8(0).finish();
  return out.u8(1).u32(retry).finish();
}

/** An address set's fields: [family u8, address raw, port u16]. */
function writeAddrSet(out: OutputWriter, set: ReturnType<typeof decodeAddrSet>): void {
  out.list(set, (a) => out.u8(a.family).fixed(a.bytes).u16(a.port));
}

/** 0x1A addr_set (H.2): [family u8, address raw, port u16]. */
function addrSet(payload: Uint8Array): Uint8Array {
  const out = new OutputWriter();
  writeAddrSet(out, decodeAddrSet(payload));
  return out.finish();
}

/**
 * 0x1B client_token_v2 (P.12): protocolId u32, expiresAt u32, entries [addrSet, suite u8, keyId u32,
 * nonce, sealedToken, K_tok]. ClientTokenError is the decoder's typed refusal: reject (M2-E5: which
 * one is not normative).
 */
function clientTokenV2(payload: Uint8Array): Uint8Array {
  let t: ReturnType<typeof decodeClientToken>;
  try {
    t = decodeClientToken(payload, PROTOCOL_ID_V2);
  } catch (e) {
    if (e instanceof ClientTokenError) refuse(`client token: ${e.code}`);
    throw e;
  }
  const out = new OutputWriter().u32(t.protocolId).u32(t.expiresAt);
  out.list(t.entries, (e) => {
    writeAddrSet(out, e.addrSet);
    out.u8(e.suite).u32(e.keyId).fixed(e.nonce).fixed(e.sealedToken).fixed(e.kTok);
  });
  return out.finish();
}

/** 0x1C short_header: profile u8 (0 sealed, 1 transport-secured), bytes rest (P.3) → byte0 u8, cid raw, counterLow u16. */
function shortHeader(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const profile = p.enumU8(2, 'profile') as 0 | 1;
  const h = readShortHeader(p.rest(), profile);
  return new OutputWriter().u8(h.byte0).fixed(h.cid).u16(h.counterLow).finish();
}

/** 0x1D counter_reconstruct: highest u64 (below 2^53), low u16 (P.10) → counter u64. */
function counterReconstruct(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const highest = p.u64Below2p53('highest');
  const low = p.u16();
  if (p.remaining !== 0) throw new ProtocolError('bytes after low');
  return new OutputWriter().u64(reconstructCounter(low, highest)).finish();
}

/**
 * 0x1E reliable_packet_v2 (P.5; P.7 steps 11–12): receiver u8, profile u8, datagramBytes u16, plaintext rest.
 * Output code 0 and the parse, or 1 and the FATAL cause (P.11): a FATAL is an answer, not a refusal.
 */
function reliablePacketV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const receiver = p.enumU8(2, 'receiver') === 0 ? 'server' : 'client';
  const profile = p.enumU8(2, 'profile') as 0 | 1;
  const datagramBytes = p.u16();
  const r = parseReliableV2(p.rest(), { datagramBytes, receiver, transportSecured: profile === 1 }, bodyCeiling(profile));
  const out = new OutputWriter();
  if (!r.ok) return out.u8(1).u8(FATAL_CAUSES.indexOf(r.cause)).finish();
  out.u8(0).u16(r.ack).u32(r.ackBits);
  out.list(r.messages, (m) => {
    switch (m.kind) {
      case 'unreliable':
        out.u8(0).bytes(m.bytes);
        break;
      case 'fragment':
        out.u8(m.final ? 2 : 1).u32(m.id).bytes(m.bytes);
        break;
      case 'ping':
        out.u8(4);
        break;
      case 'path_challenge':
        out.u8(5).fixed(m.data);
        break;
      default:
        out.u8(6).fixed(m.data);
    }
  });
  if (r.ext.ecn === null) out.u8(0);
  else out.u8(1).u32(r.ext.ecn[0]).u32(r.ext.ecn[1]).u32(r.ext.ecn[2]);
  if (r.ext.ackDelay === null) out.u8(0);
  else out.u8(1).u32(r.ext.ackDelay);
  const carriesData = r.messages.some((m) => m.kind === 'unreliable' || m.kind === 'fragment');
  return out.u32(r.ext.skipped).bool(r.ackEliciting).bool(carriesData).finish();
}

/** The P.11 codes with one field, which output class 0 carries as its opt u32. */
function closeField(c: ReturnType<typeof decodeClosePlaintext>): number | undefined {
  switch (c.reason) {
    case 'protocol_violation':
      return c.cause === 'generic' ? undefined : FATAL_CAUSES.indexOf(c.cause);
    case 'exhausted':
      return c.which === 'generic' ? undefined : c.which;
    case 'too_slow':
      return c.retryAfterMs;
    case 'application':
      return c.appCode;
    default:
      return undefined;
  }
}

/**
 * 0x1F disconnect: receiver u8 (0 server, 1 client), bytes rest (P.11). Output class u8: 0 a known
 * reason (code u32, field opt u32), 1 a generic close of a known reason with an unknown sub-code
 * (code u32), 2 an unknown reason (code u32), 3 close_malformed (code opt u32).
 */
function disconnect(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const receiver = p.enumU8(2, 'receiver') === 0 ? 'server' : 'client';
  const c = decodeClosePlaintext(p.rest(), receiver);
  const out = new OutputWriter();
  if (c.reason === 'close_malformed') return (c.code === null ? out.u8(3).u8(0) : out.u8(3).u8(1).u32(c.code)).finish();
  if (c.reason === 'generic') return out.u8(2).u32(c.code).finish();
  if ((c.reason === 'protocol_violation' && c.cause === 'generic') || (c.reason === 'exhausted' && c.which === 'generic')) return out.u8(1).u32(CLOSE_CODES[c.reason]).finish();
  out.u8(0).u32(CLOSE_CODES[c.reason]);
  const field = closeField(c);
  return (field === undefined ? out.u8(0) : out.u8(1).u32(field)).finish();
}

// ------------------------------------------------------------------ lockstep model messages (C9v2 0x20–0x22)

/** Arena inputs as their wire bytes. */
function inputBytes(items: readonly ArenaInput[]): Uint8Array {
  const w = new ByteWriter(items.length + 1);
  for (const i of items) arenaInputCodec.encode(w, i);
  return w.finish();
}

/** 0x20 lockstep_state_v2 (P.8): the whole message counted, then a rest not examined (a canonical message's last byte is fixed, so the trailer frees it for C9's canaries). */
function lockstepStateV2(payload: Uint8Array): Uint8Array {
  const m = decodeStateV2(arenaLockstep.sim, new PayloadReader(payload).bytes());
  const state = new ByteWriter(1024);
  arenaLockstep.sim.serialize(m.state, state);
  return new OutputWriter().u8(m.reason).u32(m.epoch).fixed(m.simId).u32(m.slot).u32(m.playerCount).u32(m.tickRate).u32(m.hashInterval).i64(m.tick).bytes(inputBytes(m.lastInputs)).bytes(state.finish()).finish();
}

/** 0x21 lockstep_inputs_v2 (P.8): the message counted, then a rest not examined. */
function lockstepInputsV2(payload: Uint8Array): Uint8Array {
  const m = decodeInputsV2(arenaInputCodec, new PayloadReader(payload).bytes());
  const out = new OutputWriter().u16(m.startLow);
  if (m.confirmedLow === null) out.u8(0);
  else out.u8(1).u16(m.confirmedLow);
  out.bytes(inputBytes(m.inputs)).u32(m.epoch);
  return (m.hash === null ? out.u8(0) : out.u8(1).u16(m.hash.low).u32(m.hash.value)).finish();
}

/** 0x22 lockstep_confirm_v2: playerCount u8 (1..=32), the message counted, then a rest not examined (P.8). */
function lockstepConfirmV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const players = p.u8();
  if (players < 1 || players > 32) refuse(`playerCount ${players}`);
  const m = decodeConfirmV2(arenaInputCodec, p.bytes(), players);
  const out = new OutputWriter().i64(m.highestInputTick).i64(m.head).u32(m.start);
  out.list(m.rows, (row) => out.bytes(inputBytes(row)));
  return out.finish();
}

/** 0x23 replication_welcome_v2 (P.8). */
function replicationWelcomeV2(payload: Uint8Array): Uint8Array {
  const m = decodeWelcomeV2(payload);
  return new OutputWriter().u32(m.tickRate).u32(m.snapshotEveryTicks).i64(m.serverTick).fixed(m.simId).u32(m.maxWorldEntities).finish();
}

/** 0x24 replication_input_v2: ack u32 (the views are read against it), the message counted, then a rest not examined (P.8). */
function replicationInputV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const ack = p.u32();
  if (ack === 0xffffffff) refuse('ack is not a tick');
  const m = decodeInputV2(arenaInputCodec, p.bytes());
  const out = new OutputWriter().u16(m.newestSeqLow).bytes(inputBytes(m.inputs));
  if (m.ackLow === null) out.u8(0);
  else out.u8(1).u16(m.ackLow);
  out.u32(m.viewless);
  out.list(m.viewsFor(ack), (v) => out.i64(v));
  return out.finish();
}

/** A Snapshot's type byte and header (P.8). */
function snapshotHeader(r: ByteReader): ReturnType<typeof decodeSnapshotHeaderV2> {
  if (r.u8() !== ReplicationMsg.Snapshot) refuse('not a Snapshot');
  return decodeSnapshotHeaderV2(r);
}

/** 0x25 replication_snapshot_v2 (P.8): the Snapshot's header. */
function replicationSnapshotV2(payload: Uint8Array): Uint8Array {
  const h = snapshotHeader(new ByteReader(payload));
  return new OutputWriter().u32(h.tick).i64(h.baselineTick).i64(h.lastProcessedSeq).finish();
}

/** 0x26 replication_apply_v2: maxWorld u32, the base world, the Snapshot counted, a rest not examined (P.8, P.13). */
function replicationApplyV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const maxWorld = p.u32();
  const n = p.u32();
  const base = new Map<number, EntityState>();
  let last = -1;
  for (let i = 0; i < n; i++) {
    const id = p.u32();
    const type = p.u32();
    const count = p.u32();
    if (id <= last || arenaSchema[type] !== count) refuse('a base entity outside the domain');
    last = id;
    const fields = new Int32Array(count);
    for (let f = 0; f < count; f++) fields[f] = p.i32();
    base.set(id, { type, fields });
  }
  const r = new ByteReader(p.bytes());
  const h = snapshotHeader(r);
  const world = applySnapshotBodyV2(r, base, arenaSchema, maxWorld);
  const out = new OutputWriter().u32(h.tick).i64(h.baselineTick).i64(h.lastProcessedSeq);
  const ids = [...world.keys()].sort((a, b) => a - b);
  out.list(ids, (id) => {
    const e = world.get(id)!;
    out.u32(id).u32(e.type);
    out.list([...e.fields], (f) => out.i32(f));
  });
  return out.finish();
}

// ------------------------------------------------------------------ receiver_trace_v2 (C9v2 0x27)

/**
 * 0x27 receiver_trace_v2 (P.5, P.7 steps 10–14), the C6v2 core driven directly as 0x0D drives C6's:
 * receiver u8, maxMessage u32, firstRemote u64, then events (0 tx count u16; 1 rx counter u64, newest
 * u8, datagramBytes u16, ecn u8, plaintext bytes). The profile is sealed, the send side fixed
 * (maxSend 1159, its queue 1160, history 256, from counter 0). Results: 0/1 tx OK/FATAL (S2), 3
 * stale, 4 ACCEPT and its fields, 5 FATAL and its cause; nothing after the first FATAL.
 */
function receiverTraceV2(payload: Uint8Array): Uint8Array {
  const p = new PayloadReader(payload);
  const server = p.enumU8(2, 'receiver') === 0;
  const maxMessage = p.u32();
  const firstRemote = p.u64Below2p53('firstRemote');
  if (maxMessage > 2 ** 20) refuse('maxMessage over 2^20');
  type Ev = { tx: number } | { counter: number; newest: boolean; datagramBytes: number; ecn: EcnCodepoint; plain: Uint8Array };
  const events: Ev[] = [];
  while (p.remaining > 0) {
    if (p.enumU8(2, 'tag') === 0) {
      const n = p.u16();
      if (n < 1) refuse('a tx count of 0');
      events.push({ tx: n });
      continue;
    }
    const counter = p.u64Below2p53('counter');
    const newest = p.enumU8(2, 'newest') === 1;
    const datagramBytes = p.u16();
    const ecn = p.enumU8(4, 'ecn') as EcnCodepoint;
    const plain = p.bytes();
    if (datagramBytes > 1200) refuse('datagramBytes over 1200');
    events.push({ counter, newest, datagramBytes, ecn, plain });
  }
  const core = new ReliableCoreV2(
    { maxSendMessage: 1159, maxReceiveMessage: maxMessage, sendHistory: 256, reliableQueueBytes: 1160, unreliableQueueBytes: 2 * 1165, sendWindow: server ? G_S2C : G_C2S, receiveWindow: server ? G_C2S : G_S2C, profile: 0 },
    { sent: 0, remote: firstRemote },
  );
  const out = new OutputWriter();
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
      out.u8(fatal ? 1 : 0);
      if (fatal) break;
      continue;
    }
    core.noteEcn(e.ecn);
    const r = core.receive(e.plain, { counter: e.counter, newest: e.newest, datagramBytes: e.datagramBytes, receiver: server ? 'server' : 'client' });
    if (r.disposition === 'ignore_after_auth') {
      out.u8(3);
      continue;
    }
    if (r.disposition === 'fatal') {
      out.u8(5).u8(FATAL_CAUSES.indexOf(r.cause));
      break;
    }
    out.u8(4);
    out.list(r.deliveries, (d) => out.u8(d.reliable ? 1 : 0).bytes(d.bytes));
    out.list(r.acknowledged, (a) => out.u64(a));
    out.bool(r.ackEliciting).bool(r.carriesData);
    if (r.ackDelay === null) out.u8(0);
    else out.u8(1).u32(r.ackDelay);
    if (r.ecnApplied === null) out.u8(0);
    else out.u8(1).u32(r.ecnApplied[0]).u32(r.ecnApplied[1]).u32(r.ecnApplied[2]);
    out.bool(r.ecnDecreased).u32(r.extensionsSkipped);
    const frames = [...r.pathChallenges.map((d) => [5, d] as const), ...r.pathResponses.map((d) => [6, d] as const)];
    out.list(frames, ([k, d]) => out.u8(k).fixed(d));
    const { ack, ackBits } = core.ackState();
    out.u16(ack).u32(ackBits);
  }
  return out.finish();
}

// ------------------------------------------------------------------ dispatch

const HANDLERS: ReadonlyMap<number, (payload: Uint8Array) => Uint8Array> = new Map([
  [Target.varu, (b: Uint8Array) => varint(b, false)],
  [Target.vari, (b: Uint8Array) => varint(b, true)],
  [Target.primitives, primitives],
  [Target.runs, runs],
  [Target.rows, rows],
  [Target.sealed_header, sealedHeader],
  [Target.connect_request, connectRequest],
  [Target.token_plaintext, tokenPlaintext],
  [Target.token_open_random, tokenOpenRandom],
  [Target.client_token, clientToken],
  [Target.reliable_packet_decode, reliablePacket],
  [Target.replay_ops, replayOps],
  [Target.reliable_receiver_trace, receiverTrace],
  [Target.conn_trace, connTrace],
]);

/** An oracle_error's output: a short ASCII diagnostic (the error's class and message), never compared. */
export function diagnostic(text: string): Uint8Array {
  const ascii = text.replace(/[^\x20-\x7e]/g, '?').slice(0, MAX_DIAGNOSTIC);
  return new TextEncoder().encode(ascii);
}

/**
 * Which harness the oracle serves (CONTRACTS C9v2). `v1` is M1's: its fourteen targets, and an
 * unknown target byte is reject with an empty output (C-E23), as a payload outside its target's
 * domain is. `v2` serves v1's targets and v2's, and answers an unknown target byte oracle_error
 * (ERRATA-REVIEW-P4): a target one harness has and the other lacks is a version mismatch between
 * harnesses, a harness fault that must fail the run, never a verdict a reject on both sides could
 * agree with.
 */
export type Harness = 'v1' | 'v2';

/** The prefix of the diagnostic for an unknown target byte in the v2 harness, which the Rust side reads. */
export const UNKNOWN_TARGET_DIAGNOSTIC = 'unknown target 0x';

/** The v2 decoder targets (C9v2), which only the v2 harness serves. */
const V2_HANDLERS: ReadonlyMap<number, (payload: Uint8Array) => Uint8Array> = new Map([
  [Target.keyschedule, keyschedule],
  [Target.cookie, cookie],
  [Target.token_v2, tokenV2],
  [Target.connect_request_v2, connectRequestV2],
  [Target.cookie_reply, cookieReply],
  [Target.challenge, challenge],
  [Target.challenge_response, challengeResponse],
  [Target.refuse, refuseCleartext],
  [Target.refuse_plaintext, refusePlaintext],
  [Target.blob, blobPlaintext],
  [Target.addr_set, addrSet],
  [Target.client_token_v2, clientTokenV2],
  [Target.short_header, shortHeader],
  [Target.counter_reconstruct, counterReconstruct],
  [Target.reliable_packet_v2, reliablePacketV2],
  [Target.disconnect, disconnect],
  [Target.lockstep_state_v2, lockstepStateV2],
  [Target.lockstep_inputs_v2, lockstepInputsV2],
  [Target.lockstep_confirm_v2, lockstepConfirmV2],
  [Target.replication_welcome_v2, replicationWelcomeV2],
  [Target.replication_input_v2, replicationInputV2],
  [Target.replication_snapshot_v2, replicationSnapshotV2],
  [Target.replication_apply_v2, replicationApplyV2],
  [Target.receiver_trace_v2, receiverTraceV2],
  [Target.handshake_trace_v2, handshakeTraceV2],
  [Target.key_phase_trace_v2, keyPhaseTraceV2],
  [Target.migration_trace_v2, migrationTraceV2],
]);

/** The handlers each harness serves. */
const SERVED: Readonly<Record<Harness, ReadonlyMap<number, (payload: Uint8Array) => Uint8Array>>> = {
  v1: HANDLERS,
  v2: new Map([...HANDLERS, ...V2_HANDLERS]),
};

/**
 * Answers one request. An unknown target is reject with an empty output in the v1 harness (C-E23),
 * and oracle_error naming the byte in the v2 harness (ERRATA-REVIEW-P4). Never throws.
 */
export function answer(target: number, payload: Uint8Array, harness: Harness = 'v1'): Answer {
  const handler = SERVED[harness].get(target);
  if (handler === undefined) {
    if (harness === 'v1') return { verdict: Verdict.Reject, output: EMPTY };
    const hex = target.toString(16).padStart(2, '0').toUpperCase();
    return { verdict: Verdict.OracleError, output: diagnostic(`${UNKNOWN_TARGET_DIAGNOSTIC}${hex}: the v2 harness serves no target with this byte (a harness version mismatch)`) };
  }
  try {
    return { verdict: Verdict.Accept, output: handler(payload) };
  } catch (e) {
    if (e instanceof ProtocolError) return { verdict: Verdict.Reject, output: EMPTY };
    const what = e instanceof TraceHarnessError ? 'TraceHarnessError' : e instanceof Error ? e.name : 'thrown value';
    return { verdict: Verdict.OracleError, output: diagnostic(`${what}: ${e instanceof Error ? e.message : String(e)}`) };
  }
}
