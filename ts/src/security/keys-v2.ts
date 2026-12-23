import { createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman } from 'node:crypto';
import { ByteReader, ByteWriter, ProtocolError } from '../core/bytes.ts';
import { encodeAddr, encodeAddrSet, MAX_BLOB, WireErrorV2, readAddr, type Addr, type Profile } from '../net/wire-v2.ts';
import { KEY_BYTES, NONCE_BYTES, TAG_BYTES, open, seal } from './crypto.ts';
import { wipe } from './wipe.ts';

/**
 * Wire v2's key schedule (PROTOCOL H.4), the cookie and the blob (H.3), and the two periods their
 * keys live for. All derivations are HKDF-SHA256; `Expand` outputs 32 bytes.
 *
 * Erasure (H.6 steps 3 and 4, C4v2): every buffer this code owns that held a secret is zeroed when
 * its use ends: draws, ephemeral secrets, DH outputs, attempt secrets, K_tok, opened token and blob
 * plaintexts, retired keys. What JavaScript cannot wipe is out of reach and accepted: node's
 * KeyObjects and cipher contexts, OpenSSL's copies inside them, and any copy the garbage collector
 * or a Buffer pool has made. Buffers the caller owns (pinned test keys, epoch keys) are never
 * written: a key store takes its own copy, and an epoch key is only forgotten.
 */

export type KeyErrorCode = 'bad_length' | 'blob_counter_exhausted';

export class KeyError extends Error {
  override name = 'KeyError';
  readonly code: KeyErrorCode;

  constructor(code: KeyErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}

/** H.1: u8 len(s) ‖ the ASCII bytes of s. */
export function lbl(s: string): Uint8Array {
  const out = new Uint8Array(1 + s.length);
  out[0] = s.length;
  for (let i = 0; i < s.length; i++) out[i + 1] = s.charCodeAt(i);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  n = 0;
  for (const p of parts) {
    out.set(p, n);
    n += p.length;
  }
  return out;
}

function u32le(v: number): Uint8Array {
  return new ByteWriter(4).u32(v).finish();
}

function digestInto(digest: Buffer): Uint8Array {
  const out = new Uint8Array(digest);
  wipe('keys.digest', digest);
  return out;
}

export function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return digestInto(createHmac('sha256', salt).update(ikm).digest());
}

/** RFC 5869 Expand for one 32-byte block: HMAC(prk, info ‖ 0x01). */
export function hkdfExpand32(prk: Uint8Array, info: Uint8Array): Uint8Array {
  return digestInto(createHmac('sha256', prk).update(info).update(new Uint8Array([1])).digest());
}

const LBL_CR = lbl('netcore v2 cr');
const LBL_C2S = lbl('netcore v2 c2s');
const LBL_S2C = lbl('netcore v2 s2c');
const LBL_KEY = lbl('netcore v2 key');
const LBL_KU = lbl('netcore v2 ku');
const LBL_REFUSE = lbl('netcore v2 refuse');
const LBL_COOKIE = lbl('netcore v2 cookie');
const LBL_BLOB = lbl('netcore v2 blob');

/** th = SHA-256(lbl("netcore v2 cr") ‖ the ConnectRequest datagram, all HS bytes). */
export function transcriptHash(request: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(LBL_CR).update(request).digest());
}

export interface AttemptInputs {
  kTok: Uint8Array;
  dh: Uint8Array;
  clientRandom: Uint8Array;
  serverRandom: Uint8Array;
  protocolId: number;
  profile: Profile;
  /** The encoded address set, H.4: the server's own, or the client-token entry's. */
  addrSet: Uint8Array;
  th: Uint8Array;
  clientShare: Uint8Array;
  serverShare: Uint8Array;
}

export function deriveAttemptSecrets(a: AttemptInputs): { c2s: Uint8Array; s2c: Uint8Array } {
  const ikm = concat(a.kTok, a.dh);
  const prk = hkdfExtract(concat(a.clientRandom, a.serverRandom), ikm);
  const ctx = concat(u32le(a.protocolId), new Uint8Array([a.profile]), a.addrSet, a.th, a.clientShare, a.serverShare);
  const secrets = { c2s: hkdfExpand32(prk, concat(LBL_C2S, ctx)), s2c: hkdfExpand32(prk, concat(LBL_S2C, ctx)) };
  wipe('keys.ikmPrk', ikm, prk);
  return secrets;
}

/** key_n = Expand(secret_n, lbl("netcore v2 key")). */
export function packetKey(secret: Uint8Array): Uint8Array {
  return hkdfExpand32(secret, LBL_KEY);
}

/** secret_{n+1} = Expand(secret_n, lbl("netcore v2 ku")). */
export function nextSecret(secret: Uint8Array): Uint8Array {
  return hkdfExpand32(secret, LBL_KU);
}

export function deriveRefuseKey(a: { kTok: Uint8Array; clientRandom: Uint8Array; serverRandom: Uint8Array; protocolId: number; profile: Profile; addrSet: Uint8Array; th: Uint8Array }): Uint8Array {
  const prk0 = hkdfExtract(concat(a.clientRandom, a.serverRandom), a.kTok);
  const key = hkdfExpand32(prk0, concat(LBL_REFUSE, u32le(a.protocolId), new Uint8Array([a.profile]), a.addrSet, a.th));
  wipe('keys.prk0', prk0);
  return key;
}

// ------------------------------------------------------------------ X25519 (suite 1)

const PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const SPKI_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]);

function privateKeyObject(secret: Uint8Array): ReturnType<typeof createPrivateKey> {
  if (secret.length !== KEY_BYTES) throw new KeyError('bad_length', `an X25519 secret of ${secret.length} bytes`);
  const raw = concat(PKCS8_PREFIX, secret);
  const der = Buffer.from(raw);
  wipe('keys.pkcs8Raw', raw);
  const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  wipe('keys.der', der);
  return key;
}

/** The public share of a 32-byte ephemeral secret, as drawn (clamping is the library's). */
export function x25519Public(secret: Uint8Array): Uint8Array {
  const spki = createPublicKey(privateKeyObject(secret)).export({ format: 'der', type: 'spki' });
  return new Uint8Array(spki.subarray(SPKI_PREFIX.length));
}

/**
 * X25519(secret, peer share); null when the result is not contributory (the library's all-zero
 * test, the only rejection rule: review W). No point check is written by hand.
 */
export function x25519Shared(secret: Uint8Array, share: Uint8Array): Uint8Array | null {
  const privateKey = privateKeyObject(secret);
  if (share.length !== KEY_BYTES) throw new KeyError('bad_length', `an X25519 share of ${share.length} bytes`);
  const publicKey = createPublicKey({ key: Buffer.from(concat(SPKI_PREFIX, share)), format: 'der', type: 'spki' });
  let out: Uint8Array;
  try {
    out = digestInto(diffieHellman({ privateKey, publicKey }));
  } catch {
    return null; // OpenSSL refuses an all-zero result; that is the contributory rule itself.
  }
  let acc = 0;
  for (const b of out) acc |= b;
  return acc === 0 ? null : out;
}

// ------------------------------------------------------------------ H.3 the cookie

export const COOKIE_PERIOD_MS = 60_000;
/** Blob keys rotate at most every 30 s (C4v2) and before 2^32 seals (H.3). */
export const BLOB_PERIOD_MS = 30_000;
export const BLOB_SEAL_LIMIT = 2n ** 32n;

export function cookieMac(key: Uint8Array, protocolId: number, tag: number, source: Addr): Uint8Array {
  const mac = createHmac('sha256', key).update(LBL_COOKIE).update(u32le(protocolId)).update(new Uint8Array([tag])).update(encodeAddr(source)).digest();
  return new Uint8Array(mac.subarray(0, 16));
}

export interface PeriodKey {
  tag: number;
  key: Uint8Array;
  startedAtMs: number;
}

/** The next tag in 1..255; 0 means "no cookie" on the wire and never names a period. */
function nextTag(tag: number): number {
  return tag >= 255 ? 1 : tag + 1;
}

/** Two live cookie periods (H.3): the current key and the one before it. */
export class CookieKeys {
  private cur: PeriodKey;
  private prev: PeriodKey | undefined;

  /** Takes its own copy of `first`: a pinned test key stays the caller's. */
  constructor(first: PeriodKey) {
    this.cur = { ...first, key: new Uint8Array(first.key) };
  }

  get current(): PeriodKey {
    return this.cur;
  }

  byTag(tag: number): PeriodKey | undefined {
    if (tag === 0) return undefined;
    if (this.cur.tag === tag) return this.cur;
    return this.prev?.tag === tag ? this.prev : undefined;
  }

  /** Takes ownership of `key`, and wipes the period that falls out of the two. */
  rotate(key: Uint8Array, nowMs: number): void {
    wipe('keys.cookiePrev', this.prev?.key);
    this.prev = this.cur;
    this.cur = { tag: nextTag(this.cur.tag), key, startedAtMs: nowMs };
  }
}

// ------------------------------------------------------------------ H.3 the blob

export interface BlobPlaintext {
  cid: Uint8Array;
  c2sSecret: Uint8Array;
  s2cSecret: Uint8Array;
  keyId: number;
  nonce: Uint8Array;
  /** The core's monotonic time in µs (review Y). */
  issuedAt: bigint;
  source: Addr;
  allocationId: Uint8Array;
  playerId: Uint8Array;
  expiresAt: number;
  userData: Uint8Array;
}

const BLOB_VERSION = 1;

export function encodeBlobPlaintext(p: BlobPlaintext): Uint8Array {
  // The secrets go in after the writer is done, so its internal buffer never holds them.
  const blank = new Uint8Array(KEY_BYTES);
  const w = new ByteWriter(430).u8(BLOB_VERSION).bytes(p.cid).bytes(blank).bytes(blank).u32(p.keyId).bytes(p.nonce);
  w.u32(Number(p.issuedAt & 0xffffffffn)).u32(Number(p.issuedAt >> 32n));
  const out = w.bytes(encodeAddr(p.source)).bytes(p.allocationId).bytes(p.playerId).u32(p.expiresAt).varBytes(p.userData).finish();
  out.set(p.c2sSecret, 9);
  out.set(p.s2cSecret, 9 + KEY_BYTES);
  return out;
}

/** H.7 ChallengeResponse step 4. Throws WireErrorV2 (blob_malformed). */
export function decodeBlobPlaintext(plain: Uint8Array): BlobPlaintext {
  let c2sSecret: Uint8Array | null = null;
  let s2cSecret: Uint8Array | null = null;
  try {
    const r = new ByteReader(plain);
    if (r.u8() !== BLOB_VERSION) throw new WireErrorV2('blob_malformed', 'unknown blob version');
    const cid = r.bytes(8).slice();
    c2sSecret = r.bytes(KEY_BYTES).slice();
    s2cSecret = r.bytes(KEY_BYTES).slice();
    const keyId = r.u32();
    const nonce = r.bytes(NONCE_BYTES).slice();
    const issuedAt = r.u64();
    const source = readAddr(r, true); // H.2's rejects, an unspecified source among them
    const allocationId = r.bytes(16).slice();
    const playerId = r.bytes(32).slice();
    const expiresAt = r.u32();
    const userData = r.varBytes(256).slice();
    if (r.remaining !== 0) throw new WireErrorV2('blob_malformed', 'bytes after the blob plaintext');
    return { cid, c2sSecret, s2cSecret, keyId, nonce, issuedAt, source, allocationId, playerId, expiresAt, userData };
  } catch (e) {
    wipe('keys.blobDecodeSecrets', c2sSecret, s2cSecret); // it is refused: nothing will ever wipe these copies
    if (e instanceof ProtocolError) throw new WireErrorV2('blob_malformed', e.message); // WireErrorV2 is one too
    throw e;
  }
}

/** 0⁴ ‖ u64le blobCounter. */
export function blobNonce(counter: bigint): Uint8Array {
  const out = new Uint8Array(NONCE_BYTES);
  new DataView(out.buffer).setBigUint64(4, counter, true);
  return out;
}

function blobAad(protocolId: number, tag: number): Uint8Array {
  return concat(LBL_BLOB, u32le(protocolId), new Uint8Array([tag]));
}

/** blob = u8 blobKeyTag | u64 blobCounter | ciphertext | 16B tag. */
export function sealBlob(key: Uint8Array, protocolId: number, tag: number, counter: bigint, p: BlobPlaintext): Uint8Array {
  const plain = encodeBlobPlaintext(p);
  const sealed = seal(key, blobNonce(counter), blobAad(protocolId, tag), plain);
  wipe('keys.blobPlain', plain);
  const out = new Uint8Array(9 + sealed.length);
  out[0] = tag;
  new DataView(out.buffer).setBigUint64(1, counter, true);
  out.set(sealed, 9);
  return out;
}

/** The blob's plaintext bytes, or null when it does not open. It is only ever decoded after this. */
export function openBlob(key: Uint8Array, protocolId: number, blob: Uint8Array): Uint8Array | null {
  if (blob.length < 9 + TAG_BYTES || blob.length > MAX_BLOB) return null;
  const counter = new DataView(blob.buffer, blob.byteOffset, blob.byteLength).getBigUint64(1, true);
  return open(key, blobNonce(counter), blobAad(protocolId, blob[0]!), blob.subarray(9));
}

export interface BlobPeriod extends PeriodKey {
  /** The next blobCounter under this key. */
  counter: bigint;
}

/** Two live blob-key periods (C4v2): a blob sealed under the previous key still opens for its lifetime. */
export class BlobKeys {
  private cur: BlobPeriod;
  private prev: BlobPeriod | undefined;

  /** Takes its own copy of `first`: a pinned test key stays the caller's. */
  constructor(first: PeriodKey & { counter?: bigint }) {
    this.cur = { counter: 0n, ...first, key: new Uint8Array(first.key) };
  }

  get current(): BlobPeriod {
    return this.cur;
  }

  byTag(tag: number): BlobPeriod | undefined {
    if (this.cur.tag === tag) return this.cur;
    return this.prev?.tag === tag ? this.prev : undefined;
  }

  /** The next counter under the current key. A core rotates before 2^32 seals, so reaching it is typed. */
  nextCounter(): bigint {
    if (this.cur.counter >= BLOB_SEAL_LIMIT) throw new KeyError('blob_counter_exhausted', 'the blob key has sealed 2^32 blobs');
    return this.cur.counter++;
  }

  /** Takes ownership of `key`, and wipes the period that falls out of the two. */
  rotate(key: Uint8Array, nowMs: number): void {
    wipe('keys.blobPrev', this.prev?.key);
    this.prev = this.cur;
    // A blob tag is a plain u8 (0 names a key, unlike a cookie tag): after 255 comes 0, as in the Rust port.
    this.cur = { tag: (this.cur.tag + 1) % 256, key, startedAtMs: nowMs, counter: 0n };
  }
}

/** The encoded address set H.4 and the blob name. */
export function addrSetBytes(set: readonly Addr[]): Uint8Array {
  return encodeAddrSet(set);
}
