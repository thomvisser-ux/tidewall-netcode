// Generates M2-WP13's W-class v2 vectors (docs/m2/CONTRACTS.md C8v2's categories, prefixes and
// record shape) from PROTOCOL.md's v2 text alone, on node:crypto. It shares no code with the Rust
// under test, so a shared reading of the text is the only common cause. It is not the oracle: C8v2's
// `vectors/v2/` are the TS reference's, in M2-WP21, and those replace these. Deterministic: no
// randomness, so a rerun reproduces the committed files byte for byte.
//
//   node crates/netcore-proto/tests/wire_v2_vectors/generate.mjs
//
// A reject's `reason` names H.7's or P.11's counted reason; the runner checks the typed error for it.

import { createCipheriv, createHash, createHmac, hkdfSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const PID = 0x4d500002;
const TOKEN_SEALED = 512;
const TOKEN_PLAINTEXT = 496;
const HS = { 0: 1200, 1: 1148 };

const hex = (b) => Buffer.from(b).toString('hex');
const seq = (start, len) => Buffer.from(Array.from({ length: len }, (_, i) => (start + i) & 0xff));
const fill = (v, len) => Buffer.alloc(len, v);
const zero = (len) => Buffer.alloc(len);
const cat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
const u8 = (v) => Buffer.from([v]);
const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
const lbl = (s) => cat(u8(s.length), Buffer.from(s, 'ascii'));
const varU = (v) => {
  const out = [];
  let n = v >>> 0;
  do {
    let byte = n & 0x7f;
    n = n >>> 7;
    if (n !== 0) byte |= 0x80;
    out.push(byte);
  } while (n !== 0);
  return Buffer.from(out);
};
const varBytes = (b) => cat(varU(b.length), b);

const sha256 = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
const hmac = (key, ...parts) => {
  const h = createHmac('sha256', key);
  for (const p of parts) h.update(p);
  return h.digest();
};
const hkdfExtract = (salt, ikm) => hmac(salt, ikm);
// RFC 5869 Expand for 32 bytes is one HMAC block; node's hkdfSync does Extract too, so write it.
const hkdfExpand = (prk, info) => hmac(prk, info, u8(1));

function aeadSeal(key, nonce, aad, plaintext) {
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { ct, tag: c.getAuthTag() };
}
const counterNonce = (counter) => cat(zero(4), u64(counter));

// Check the hand-written HKDF against node's own, once.
{
  const a = hkdfExpand(hkdfExtract(fill(1, 8), fill(2, 32)), Buffer.from('info'));
  const b = Buffer.from(hkdfSync('sha256', fill(2, 32), fill(1, 8), Buffer.from('info'), 32));
  if (!a.equals(b)) throw new Error('hkdf mismatch');
}

const addrV4 = (ip, port) => cat(u8(4), ip, u16(port));
const addrV6 = (ip, port) => cat(u8(6), ip, u16(port));
const addrLL = (ip, scope, port) => cat(u8(7), ip, u32(scope), u16(port));
const IP4 = Buffer.from([192, 0, 2, 1]);
const IP6 = cat(Buffer.from([0x20, 0x01, 0x0d, 0xb8]), seq(0x10, 12));
const setV4 = cat(u8(1), addrV4(IP4, 443));
const setV6 = cat(u8(1), addrV6(IP6, 443));
const setBoth = cat(u8(2), addrV4(IP4, 443), addrV6(IP6, 443));

const records = {};
const add = (category, record) => {
  (records[category] ??= []).push(record);
};

// --- H.4: keyschedule ---

function schedule({ kTok, dh, cr, sr, cs, ss, addrSet, profile, pid, request }) {
  const th = sha256(lbl('netcore v2 cr'), request);
  const salt = cat(cr, sr);
  const prk = hkdfExtract(salt, cat(kTok, dh));
  const ctx = cat(u32(pid), u8(profile), addrSet, th, cs, ss);
  const c2s = hkdfExpand(prk, cat(lbl('netcore v2 c2s'), ctx));
  const s2c = hkdfExpand(prk, cat(lbl('netcore v2 s2c'), ctx));
  const prk0 = hkdfExtract(salt, kTok);
  const refuse = hkdfExpand(prk0, cat(lbl('netcore v2 refuse'), u32(pid), u8(profile), addrSet, th));
  const steps = (secret0) => {
    const out = [];
    let s = secret0;
    for (let n = 0; n < 4; n += 1) {
      out.push({ secret_n: hex(s), key_n: hex(hkdfExpand(s, lbl('netcore v2 key'))) });
      s = hkdfExpand(s, lbl('netcore v2 ku'));
    }
    return out;
  };
  return { th, c2s, s2c, refuse, c2s_steps: steps(c2s), s2c_steps: steps(s2c) };
}

const ksBase = {
  kTok: seq(0x10, 32), dh: zero(32), cr: seq(0x30, 32), sr: seq(0x50, 32), cs: zero(32), ss: zero(32),
  addrSet: setBoth, profile: 0, pid: PID, request: seq(0x70, 1200),
};
const ksCases = {
  'ks-base-suite2': {},
  'ks-profile-1': { profile: 1, request: seq(0x70, 1148) },
  'ks-v4-only': { addrSet: setV4 },
  'ks-v6-only': { addrSet: setV6 },
  'ks-other-protocol': { pid: 0x12340002 },
  'ks-dh-nonzero': { dh: seq(0x90, 32), cs: seq(0xA0, 32), ss: seq(0xC0, 32) },
  'ks-shares-only': { cs: seq(0xA0, 32), ss: seq(0xC0, 32) },
  'ks-client-share-only': { cs: seq(0xA0, 32) },
  'ks-server-share-only': { ss: seq(0xC0, 32) },
  'ks-other-ktok': { kTok: seq(0x11, 32) },
  'ks-other-client-random': { cr: seq(0x31, 32) },
  'ks-other-server-random': { sr: seq(0x51, 32) },
  'ks-other-request-byte': { request: Buffer.concat([seq(0x70, 1199), u8(0xFF)]) },
  'ks-other-port': { addrSet: cat(u8(1), addrV4(IP4, 444)) },
  'ks-all-ff': { kTok: fill(0xFF, 32), cr: fill(0xFF, 32), sr: fill(0xFF, 32) },
  'ks-all-zero-randoms': { cr: zero(32), sr: zero(32) },
};
for (const [name, change] of Object.entries(ksCases)) {
  const i = { ...ksBase, ...change };
  const o = schedule(i);
  add('keyschedule', {
    case: name,
    in: {
      K_tok: hex(i.kTok), DH: hex(i.dh), client_random: hex(i.cr), server_random: hex(i.sr),
      client_share: hex(i.cs), server_share: hex(i.ss), addrSet: hex(i.addrSet), profile: i.profile,
      protocolId: i.pid, request: hex(i.request),
    },
    out: {
      th: hex(o.th), c2s_0: hex(o.c2s), s2c_0: hex(o.s2c), refuse: hex(o.refuse),
      c2s_steps: o.c2s_steps, s2c_steps: o.s2c_steps,
    },
  });
}

// --- H.3: cookie ---

const cookie = (key, pid, tag, source) =>
  hmac(key, lbl('netcore v2 cookie'), u32(pid), u8(tag), source).subarray(0, 16);
const ck = (name, key, pid, tag, source) =>
  add('cookie', {
    case: name,
    in: { key: hex(key), protocolId: pid, cookieTag: tag, source: hex(source) },
    out: { cookie: hex(cookie(key, pid, tag, source)) },
  });
const K1 = seq(0x21, 32);
const LL = cat(Buffer.from([0xfe, 0x80]), seq(0x40, 14));
ck('ck-v4', K1, PID, 1, addrV4(IP4, 40000));
ck('ck-v6', K1, PID, 1, addrV6(IP6, 40000));
ck('ck-link-local', K1, PID, 1, addrLL(LL, 3, 40000));
ck('ck-link-local-other-scope', K1, PID, 1, addrLL(LL, 4, 40000));
ck('ck-v4-port-1', K1, PID, 1, addrV4(IP4, 1));
ck('ck-v4-port-max', K1, PID, 1, addrV4(IP4, 65535));
ck('ck-v6-port-1', K1, PID, 1, addrV6(IP6, 1));
ck('ck-v6-port-max', K1, PID, 1, addrV6(IP6, 65535));
ck('ck-tag-2', K1, PID, 2, addrV4(IP4, 40000));
ck('ck-tag-127', K1, PID, 127, addrV4(IP4, 40000));
ck('ck-tag-128', K1, PID, 128, addrV4(IP4, 40000));
ck('ck-tag-255', K1, PID, 255, addrV4(IP4, 40000));
ck('ck-other-key', seq(0x22, 32), PID, 1, addrV4(IP4, 40000));
ck('ck-other-protocol', K1, 0x12340002, 1, addrV4(IP4, 40000));
ck('ck-v4-other-host', K1, PID, 1, addrV4(Buffer.from([192, 0, 2, 2]), 40000));
ck('ck-v6-other-host', K1, PID, 1, addrV6(seq(0x80, 16), 40000));

// --- H.2: addr_set, with its rejects ---

const asOk = (name, bytes, out) => add('addr_set', { case: name, in: { bytes: hex(bytes) }, out });
const asNo = (name, bytes, reason) =>
  add('addr_set', { case: name, in: { bytes: hex(bytes) }, out: 'reject', reason });
asOk('as-v4', setV4, { v4: hex(IP4), port: 443 });
asOk('as-v6', setV6, { v6: hex(IP6), port: 443 });
asOk('as-both', setBoth, { v4: hex(IP4), v6: hex(IP6), port: 443 });
asOk('as-port-1', cat(u8(1), addrV4(IP4, 1)), { v4: hex(IP4), port: 1 });
asOk('as-port-max', cat(u8(1), addrV6(IP6, 65535)), { v6: hex(IP6), port: 65535 });
asNo('as-count-0', u8(0), 'count');
asNo('as-count-3', cat(u8(3), addrV4(IP4, 443)), 'count');
asNo('as-count-255', u8(255), 'count');
asNo('as-descending', cat(u8(2), addrV6(IP6, 443), addrV4(IP4, 443)), 'family_order');
asNo('as-repeated', cat(u8(2), addrV4(IP4, 443), addrV4(IP4, 443)), 'family_order');
asNo('as-unequal-ports', cat(u8(2), addrV4(IP4, 443), addrV6(IP6, 444)), 'unequal_ports');
asNo('as-port-0', cat(u8(1), addrV4(IP4, 0)), 'port_zero');
asNo('as-unspecified-v4', cat(u8(1), addrV4(zero(4), 443)), 'unspecified');
asNo('as-unspecified-v6', cat(u8(1), addrV6(zero(16), 443)), 'unspecified');
asNo('as-v6-mapped', cat(u8(1), addrV6(cat(zero(10), fill(0xff, 2), IP4), 443)), 'not_canonical');
asNo('as-v6-link-local', cat(u8(1), addrV6(LL, 443)), 'not_canonical');
asNo('as-v6-link-local-last', cat(u8(1), addrV6(cat(Buffer.from([0xfe, 0xbf]), fill(0xff, 14)), 443)), 'not_canonical');
asOk('as-v6-just-past-link-local', cat(u8(1), addrV6(cat(Buffer.from([0xfe, 0xc0]), fill(1, 14)), 443)), { v6: hex(cat(Buffer.from([0xfe, 0xc0]), fill(1, 14))), port: 443 });
asNo('as-family-5', cat(u8(1), u8(5), IP4, u16(443)), 'family');
asNo('as-family-7', cat(u8(1), addrLL(LL, 3, 443)), 'family');
asNo('as-trailing', cat(setV4, u8(0)), 'trailing');
asNo('as-truncated', setV4.subarray(0, setV4.length - 1), 'truncated');

// --- P.12 and H.3: token_v2 ---

const EK = seq(0xE0, 32);
const KEY_ID = 42;
const EXPIRES = 1760000000;
const NONCE = seq(0x0C, 12);
const tokenAad = (pid, keyId, exp) => cat(lbl('netcore v2 token'), u32(pid), u32(keyId), u32(exp));
const tokenPlain = ({ suite = 2, set = setBoth, kTok = seq(0x7A, 32), alloc = seq(0xA1, 16), player = seq(0xB2, 32), sim = seq(0x51, 32), user = zero(0) }) => {
  const body = cat(u8(suite), set, kTok, alloc, player, sim, varBytes(user));
  return cat(body, zero(TOKEN_PLAINTEXT - body.length));
};
const sealToken = (plain, ek = EK, keyId = KEY_ID, exp = EXPIRES, nonce = NONCE, pid = PID) => {
  const { ct, tag } = aeadSeal(ek, nonce, tokenAad(pid, keyId, exp), plain);
  return cat(ct, tag);
};
const fieldsOut = (f) => ({
  suite: f.suite ?? 2,
  addrSet: hex(f.set ?? setBoth),
  K_tok: hex(f.kTok ?? seq(0x7A, 32)),
  allocationId: hex(f.alloc ?? seq(0xA1, 16)),
  playerId: hex(f.player ?? seq(0xB2, 32)),
  simId: hex(f.sim ?? seq(0x51, 32)),
  userData: hex(f.user ?? zero(0)),
});
const tkSeal = (name, f) => {
  const plain = tokenPlain(f);
  add('token_v2', {
    case: name,
    in: { op: 'seal', epochKey: hex(EK), keyId: KEY_ID, expiresAt: EXPIRES, nonce: hex(NONCE), protocolId: PID, ...fieldsOut(f) },
    out: { sealedToken: hex(sealToken(plain)), plaintext: hex(plain) },
  });
};
tkSeal('tk2-seal-empty-user', {});
tkSeal('tk2-seal-user-1', { user: fill(0x55, 1) });
tkSeal('tk2-seal-user-256', { user: seq(0, 256) });
tkSeal('tk2-seal-v4-only', { set: setV4 });
tkSeal('tk2-seal-suite-0-raw', { suite: 0 });
tkSeal('tk2-seal-suite-1', { suite: 1 });
tkSeal('tk2-seal-suite-3-raw', { suite: 3 });
const tkOpenNo = (name, change, reason = 'token_open') => {
  const sealed = sealToken(tokenPlain({}));
  add('token_v2', {
    case: name,
    in: {
      op: 'open', epochKey: hex(EK), keyId: KEY_ID, expiresAt: EXPIRES, nonce: hex(NONCE), protocolId: PID,
      sealedToken: hex(sealed), ...change,
    },
    out: 'reject',
    reason,
  });
};
tkOpenNo('tk2-flip-keyid', { keyId: KEY_ID ^ 1, deliveredKeyId: KEY_ID ^ 1 });
tkOpenNo('tk2-flip-expiresat', { expiresAt: EXPIRES ^ 1 });
tkOpenNo('tk2-flip-protocolid', { protocolId: PID ^ 0x10000 });
tkOpenNo('tk2-flip-nonce', { nonce: hex(seq(0x0D, 12)) });
tkOpenNo('tk2-unknown-keyid', { keyId: KEY_ID + 1 }, 'unknown_key');
add('token_v2', {
  case: 'tk2-open-good',
  in: { op: 'open', epochKey: hex(EK), keyId: KEY_ID, expiresAt: EXPIRES, nonce: hex(NONCE), protocolId: PID, sealedToken: hex(sealToken(tokenPlain({ user: fill(0x66, 3) }))) },
  out: fieldsOut({ user: fill(0x66, 3) }),
});
const tkDecodeNo = (name, plain, reason = 'token_malformed') =>
  add('token_v2', { case: name, in: { op: 'decode', bytes: hex(plain) }, out: 'reject', reason });
{
  const p = tokenPlain({}); p[TOKEN_PLAINTEXT - 1] = 1;
  tkDecodeNo('tk2-padding-last', p);
  const q = tokenPlain({ user: fill(1, 2) }); q[1 + setBoth.length + 32 + 16 + 32 + 32 + 1 + 2] = 1;
  tkDecodeNo('tk2-padding-first', q);
  tkDecodeNo('tk2-bad-addr-set', tokenPlain({ set: cat(u8(3), addrV4(IP4, 443)) }));
  const over = zero(TOKEN_PLAINTEXT);
  cat(u8(2), setV4, seq(1, 32), seq(2, 16), seq(3, 32), seq(4, 32), Buffer.from([0x81, 0x02])).copy(over);
  tkDecodeNo('tk2-user-257', over);
  add('token_v2', { case: 'tk2-decode-suite-0', in: { op: 'decode', bytes: hex(tokenPlain({ suite: 0 })) }, out: fieldsOut({ suite: 0 }) });
  add('token_v2', { case: 'tk2-decode-suite-3', in: { op: 'decode', bytes: hex(tokenPlain({ suite: 3 })) }, out: fieldsOut({ suite: 3 }) });
}

// --- H.3: connect_request_v2 ---

const crBody = ({ pid = PID, keyId = KEY_ID, exp = EXPIRES, nonce = NONCE, cr = seq(0x30, 32), share = zero(32), tag = 0, mac = zero(16), sealed = seq(0x60, TOKEN_SEALED) }) =>
  cat(u8(0x50), u32(pid), u32(keyId), u32(exp), nonce, cr, share, u8(tag), mac, sealed);
const crPad = (body, size) => cat(body, zero(size - body.length));
const crOut = ({ pid = PID, keyId = KEY_ID, exp = EXPIRES, nonce = NONCE, cr = seq(0x30, 32), share = zero(32), tag = 0, mac = zero(16), sealed = seq(0x60, TOKEN_SEALED) }) => ({
  protocolId: pid, keyId, expiresAt: exp, nonce: hex(nonce), client_random: hex(cr), client_share: hex(share), cookieTag: tag, cookie: hex(mac), sealedToken: hex(sealed),
});
const crOk = (name, f, profile = 0) =>
  add('connect_request_v2', { case: name, in: { bytes: hex(crPad(crBody(f), HS[profile])), profile }, out: crOut(f) });
const crNo = (name, bytes, profile, reason) =>
  add('connect_request_v2', { case: name, in: { bytes: hex(bytes), profile }, out: 'reject', reason });
crOk('cr2-udp-no-cookie', {});
crOk('cr2-wt-1148-no-cookie', {}, 1);
crOk('cr2-udp-cookie', { tag: 1, mac: seq(0xD0, 16) });
crOk('cr2-wt-1148-cookie', { tag: 255, mac: seq(0xD0, 16) }, 1);
crOk('cr2-udp-tag-with-zero-mac', { tag: 7 });
crOk('cr2-udp-share', { share: seq(0xA0, 32) });
const good = crPad(crBody({}), 1200);
const goodWt = crPad(crBody({}), 1148);
crNo('cr2-1199', good.subarray(0, 1199), 0, 'size');
crNo('cr2-1201', cat(good, u8(0)), 0, 'size');
crNo('cr2-wt-1147', goodWt.subarray(0, 1147), 1, 'size');
crNo('cr2-wt-1149', cat(goodWt, u8(0)), 1, 'size');
crNo('cr2-udp-size-on-wt', good, 1, 'size');
crNo('cr2-wt-size-on-udp', goodWt, 0, 'size');
{
  const p = Buffer.from(good); p[1199] = 1;
  crNo('cr2-padding-last', p, 0, 'malformed');
  const q = Buffer.from(good); q[618] = 1;
  crNo('cr2-padding-first', q, 0, 'malformed');
  const w = Buffer.from(goodWt); w[1147] = 1;
  crNo('cr2-wt-padding-last', w, 1, 'malformed');
  crNo('cr2-tag0-nonzero-cookie', crPad(crBody({ tag: 0, mac: fill(1, 16) }), 1200), 0, 'malformed');
  crNo('cr2-other-protocol', crPad(crBody({ pid: 0x12340002 }), 1200), 0, 'protocol');
  const both = Buffer.from(crPad(crBody({ pid: 0x12340002 }), 1200)); both[1199] = 1;
  crNo('cr2-protocol-outranks-padding', both, 0, 'protocol');
}

// --- H.3: cookie_reply ---

const cyBytes = (tag, mac, cr = seq(0x30, 32), pid = PID) => cat(u8(0x51), u32(pid), cr, u8(tag), mac);
for (const [name, tag] of [['cy-tag-1', 1], ['cy-tag-2', 2], ['cy-tag-127', 127], ['cy-tag-128', 128], ['cy-tag-254', 254], ['cy-tag-255', 255]]) {
  add('cookie_reply', { case: name, in: { bytes: hex(cyBytes(tag, seq(0xD0, 16))) }, out: { protocolId: PID, client_random: hex(seq(0x30, 32)), cookieTag: tag, cookie: hex(seq(0xD0, 16)) } });
}
add('cookie_reply', { case: 'cy-other-protocol-unjudged', in: { bytes: hex(cyBytes(1, seq(0xD0, 16), seq(0x30, 32), 0x12340002)) }, out: { protocolId: 0x12340002, client_random: hex(seq(0x30, 32)), cookieTag: 1, cookie: hex(seq(0xD0, 16)) } });
add('cookie_reply', { case: 'cy-zero-mac', in: { bytes: hex(cyBytes(1, zero(16))) }, out: { protocolId: PID, client_random: hex(seq(0x30, 32)), cookieTag: 1, cookie: hex(zero(16)) } });
add('cookie_reply', { case: 'cy-other-random', in: { bytes: hex(cyBytes(3, seq(1, 16), fill(9, 32))) }, out: { protocolId: PID, client_random: hex(fill(9, 32)), cookieTag: 3, cookie: hex(seq(1, 16)) } });
const cyNo = (name, bytes, reason) => add('cookie_reply', { case: name, in: { bytes: hex(bytes) }, out: 'reject', reason });
const cyGood = cyBytes(1, seq(0xD0, 16));
cyNo('cy-truncated', cyGood.subarray(0, 53), 'malformed');
cyNo('cy-empty-after-type', cyGood.subarray(0, 1), 'malformed');
cyNo('cy-trailing', cat(cyGood, u8(0)), 'malformed');
cyNo('cy-tag-0', cyBytes(0, zero(16)), 'malformed');
cyNo('cy-tag-0-nonzero', cyBytes(0, seq(0xD0, 16)), 'malformed');
cyNo('cy-wrong-type', cat(u8(0x50), cyGood.subarray(1)), 'wrong_type');
cyNo('cy-1201', cat(cyGood, zero(1201 - cyGood.length)), 'size');

// --- H.3: challenge ---

const S2C = seq(0x71, 32);
const CID = seq(0x01, 8);
function challengeBytes({ size = 1200, key = S2C, blob = seq(0xB0, 64), plain, cookieTag = 0, cookieMac = zero(16), pid = PID }) {
  const head = cat(u8(0x52), u32(pid), CID, seq(0x30, 32), u8(cookieTag), cookieMac, seq(0x50, 32), zero(32), varBytes(blob));
  const body = plain ?? zero(size - head.length - 16);
  const { ct, tag } = aeadSeal(key, counterNonce(0), head, body);
  return cat(head, ct, tag);
}
const chOut = (o = {}) => ({
  protocolId: PID, CID: hex(CID), client_random: hex(seq(0x30, 32)), cookieTag: o.cookieTag ?? 0, cookie: hex(o.cookieMac ?? zero(16)),
  server_random: hex(seq(0x50, 32)), server_share: hex(zero(32)), blob: hex(o.blob ?? seq(0xB0, 64)),
});
const chOk = (name, o = {}) => {
  const size = o.size ?? 1200;
  add('challenge', {
    case: name,
    in: { bytes: hex(challengeBytes(o)), key: hex(S2C), requestSize: size },
    out: chOut(o),
    seal: { blob: hex(o.blob ?? seq(0xB0, 64)), cookieTag: o.cookieTag ?? 0, cookie: hex(o.cookieMac ?? zero(16)) },
  });
};
chOk('ch-udp-1200');
chOk('ch-wt-1148', { size: 1148 });
chOk('ch-blob-1', { blob: fill(1, 1) });
chOk('ch-blob-127', { blob: fill(1, 127) });
chOk('ch-blob-128', { blob: fill(1, 128) });
chOk('ch-blob-455', { blob: seq(0, 455) });
chOk('ch-cookie-echo', { cookieTag: 9, cookieMac: seq(0xD0, 16) });
chOk('ch-wt-blob-455', { size: 1148, blob: seq(0, 455) });
const chNo = (name, bytes, reason, extra = {}) =>
  add('challenge', { case: name, in: { bytes: hex(bytes), key: hex(S2C), requestSize: 1200, ...extra }, out: 'reject', reason });
{
  const g = challengeBytes({});
  const b = Buffer.from(g); b[126] = 0; // blob length 0.
  chNo('ch-blob-0', b, 'malformed');
  const over = Buffer.from(g); over[126] = 0xC8; over[127] = 0x03; // 456.
  chNo('ch-blob-456', over, 'malformed');
  chNo('ch-truncated-tag', g.subarray(0, 126 + 1 + 64 + 15), 'malformed');
  chNo('ch-1201', cat(g, u8(0)), 'size');
  chNo('ch-wrong-key', challengeBytes({ key: seq(0x72, 32) }), 'challenge_open');
  const t = Buffer.from(g); t[0x20] ^= 1;
  chNo('ch-tampered-random-echo', t, 'challenge_open');
  const blobFlip = Buffer.from(g); blobFlip[130] ^= 1;
  chNo('ch-tampered-blob', blobFlip, 'challenge_open');
  chNo('ch-other-size', challengeBytes({ size: 1148 }), 'challenge_size');
  const nz = zero(1200 - 126 - 1 - 64 - 16); nz[5] = 1;
  chNo('ch-nonzero-plaintext', challengeBytes({ plain: nz }), 'challenge_plaintext');
}

// --- H.3: challenge_response ---

const C2S = seq(0x91, 32);
function responseBytes({ key = C2S, blob = seq(0xB0, 64), counter = 0n, pid = PID }) {
  const head = cat(u8(0x53), u32(pid), CID, varBytes(blob), u64(counter));
  const { tag } = aeadSeal(key, counterNonce(counter), head, zero(0));
  return cat(head, tag);
}
const csOk = (name, o = {}) =>
  add('challenge_response', {
    case: name,
    in: { bytes: hex(responseBytes(o)), key: hex(C2S) },
    out: { protocolId: PID, CID: hex(CID), blob: hex(o.blob ?? seq(0xB0, 64)), counter: String(o.counter ?? 0n) },
  });
csOk('cs-counter-0');
csOk('cs-counter-1', { counter: 1n });
csOk('cs-counter-300', { counter: 300n });
csOk('cs-counter-2-32', { counter: 1n << 32n });
csOk('cs-counter-max', { counter: (1n << 53n) - 1n });
csOk('cs-blob-1', { blob: fill(7, 1) });
csOk('cs-blob-127', { blob: fill(7, 127) });
csOk('cs-blob-128', { blob: fill(7, 128) });
csOk('cs-blob-455', { blob: seq(0, 455) });
const csNo = (name, bytes, reason) => add('challenge_response', { case: name, in: { bytes: hex(bytes), key: hex(C2S) }, out: 'reject', reason });
{
  const g = responseBytes({});
  csNo('cs-truncated', g.subarray(0, g.length - 1), 'malformed');
  csNo('cs-trailing', cat(g, u8(0)), 'malformed');
  const z = Buffer.from(g); z[13] = 0;
  csNo('cs-blob-0', z, 'malformed');
  const o = cat(u8(0x53), u32(PID), CID, varU(456), zero(456 + 24));
  csNo('cs-blob-456', o, 'malformed');
  const nc = cat(u8(0x53), u32(PID), CID, Buffer.from([0x81, 0x00]), fill(1, 1), u64(0), zero(16));
  csNo('cs-noncanonical-blob-length', nc, 'malformed');
  csNo('cs-counter-2-53', responseBytes({ counter: 1n << 53n }), 'counter');
  csNo('cs-counter-u64-max', responseBytes({ counter: (1n << 64n) - 1n }), 'counter');
  csNo('cs-wrong-key', responseBytes({ key: seq(0x92, 32) }), 'response_open');
  const f = Buffer.from(g); f[g.length - 20] ^= 1; // A counter byte.
  csNo('cs-flipped-counter', f, 'response_open');
  const p = Buffer.from(g); p[1] ^= 1;
  csNo('cs-flipped-protocol', p, 'response_open');
  csNo('cs-1201', cat(u8(0x53), zero(1200)), 'size');
}

// --- H.3: refuse and refuse_plaintext ---

const REFUSE_KEY = seq(0xF1, 32);
function refuseBytes({ key = REFUSE_KEY, plain, tag = 0, mac = zero(16) }) {
  const head = cat(u8(0x54), u32(PID), seq(0x30, 32), u8(tag), mac, seq(0x50, 32));
  const s = aeadSeal(key, counterNonce(0), head, plain);
  return cat(head, s.ct, s.tag);
}
const rfOk = (name, plain, reason, o = {}) =>
  add('refuse', {
    case: name,
    in: { bytes: hex(refuseBytes({ plain, ...o })), key: hex(REFUSE_KEY) },
    out: { protocolId: PID, client_random: hex(seq(0x30, 32)), cookieTag: o.tag ?? 0, cookie: hex(o.mac ?? zero(16)), server_random: hex(seq(0x50, 32)), plaintext: hex(plain), ...reason },
  });
rfOk('rf-incompatible', varU(0), { reason: 0 });
rfOk('rf-allocation-unknown', varU(1), { reason: 1 });
rfOk('rf-identity-refused', varU(2), { reason: 2 });
rfOk('rf-rejoin-backoff', cat(varU(3), varU(5000)), { reason: 3, retryAfterMs: 5000 });
rfOk('rf-session-full', varU(4), { reason: 4 });
rfOk('rf-server-full', varU(5), { reason: 5 });
rfOk('rf-unknown-reason', varU(6), { reason: 6, unknown: true });
rfOk('rf-unknown-reason-tail', cat(varU(300), fill(0xFF, 20)), { reason: 300, unknown: true });
rfOk('rf-cookie-echo', varU(4), { reason: 4 }, { tag: 9, mac: seq(0xD0, 16) });
const rfNo = (name, bytes, reason) => add('refuse', { case: name, in: { bytes: hex(bytes), key: hex(REFUSE_KEY) }, out: 'reject', reason });
{
  const g = refuseBytes({ plain: varU(4) });
  rfNo('rf-tag-only', g.subarray(0, 86 + 16), 'refuse_open');
  rfNo('rf-under-a-tag', g.subarray(0, 86 + 15), 'malformed');
  rfNo('rf-truncated-header', g.subarray(0, 40), 'malformed');
  rfNo('rf-wrong-key', refuseBytes({ key: seq(0xF2, 32), plain: varU(4) }), 'refuse_open');
  const t = Buffer.from(g); t[50] ^= 1;
  rfNo('rf-tampered-cookie', t, 'refuse_open');
  rfNo('rf-1201', cat(u8(0x54), zero(1200)), 'size');
  rfNo('rf-malformed-known', refuseBytes({ plain: cat(varU(4), u8(0)) }), 'refuse_malformed');
  rfNo('rf-empty-plaintext', refuseBytes({ plain: zero(0) }), 'refuse_malformed');
}

const rfpOk = (name, bytes, out) => add('refuse_plaintext', { case: name, in: { bytes: hex(bytes) }, out });
const rfpNo = (name, bytes) => add('refuse_plaintext', { case: name, in: { bytes: hex(bytes) }, out: 'reject', reason: 'refuse_malformed' });
for (const r of [0, 1, 2, 4, 5]) {
  rfpOk(`rfp-reason-${r}`, varU(r), { reason: r });
  rfpNo(`rfp-reason-${r}-with-retry`, cat(varU(r), varU(100)));
}
rfpOk('rfp-reason-3-0', cat(varU(3), varU(0)), { reason: 3, retryAfterMs: 0 });
rfpOk('rfp-reason-3-127', cat(varU(3), varU(127)), { reason: 3, retryAfterMs: 127 });
rfpOk('rfp-reason-3-128', cat(varU(3), varU(128)), { reason: 3, retryAfterMs: 128 });
rfpOk('rfp-reason-3-max', cat(varU(3), varU(0xFFFFFFFF)), { reason: 3, retryAfterMs: 0xFFFFFFFF });
rfpNo('rfp-reason-3-missing', varU(3));
rfpNo('rfp-reason-3-noncanonical', Buffer.from([3, 0x80, 0x00]));
rfpNo('rfp-reason-3-trailing', cat(varU(3), varU(1), u8(0)));
rfpNo('rfp-noncanonical-reason', Buffer.from([0x80, 0x00]));
rfpNo('rfp-empty', zero(0));
rfpOk('rfp-unknown', varU(6), { reason: 6, unknown: true });
rfpOk('rfp-unknown-tail', cat(varU(6), fill(0xFF, 5)), { reason: 6, unknown: true });
rfpOk('rfp-unknown-large', varU(0xFFFFFFFF), { reason: 0xFFFFFFFF, unknown: true });

// --- H.3: blob ---

const BLOB_KEY = seq(0x61, 32);
const blobPlain = ({ version = 1, source = addrV4(IP4, 40000), user = zero(0), issued = 0x123456789ABCn }) =>
  cat(u8(version), CID, seq(0x11, 32), seq(0x31, 32), u32(KEY_ID), NONCE, u64(issued), source, seq(0xA1, 16), seq(0xB2, 32), u32(EXPIRES), varBytes(user));
const blobAad = (tag, pid = PID) => cat(lbl('netcore v2 blob'), u32(pid), u8(tag));
function sealBlob(plain, tag, counter, key = BLOB_KEY, pid = PID) {
  const s = aeadSeal(key, counterNonce(counter), blobAad(tag, pid), plain);
  return cat(u8(tag), u64(counter), s.ct, s.tag);
}
const blOk = (name, f, tag = 5, counter = 0n) =>
  add('blob', {
    case: name,
    in: { bytes: hex(sealBlob(blobPlain(f), tag, counter)), key: hex(BLOB_KEY), blobKeyTag: tag, protocolId: PID, plaintext: hex(blobPlain(f)) },
    out: {
      blobKeyTag: tag, blobCounter: String(counter), version: 1, CID: hex(CID), c2sSecret: hex(seq(0x11, 32)), s2cSecret: hex(seq(0x31, 32)),
      keyId: KEY_ID, nonce: hex(NONCE), issuedAt: String(f.issued ?? 0x123456789ABCn), source: hex(f.source ?? addrV4(IP4, 40000)),
      allocationId: hex(seq(0xA1, 16)), playerId: hex(seq(0xB2, 32)), expiresAt: EXPIRES, userData: hex(f.user ?? zero(0)),
    },
  });
blOk('bl-v4', {});
blOk('bl-v6', { source: addrV6(IP6, 40000) });
blOk('bl-link-local', { source: addrLL(LL, 3, 40000) });
blOk('bl-user-256', { user: seq(0, 256) });
blOk('bl-max-455', { source: addrLL(LL, 3, 40000), user: seq(0, 256) });
blOk('bl-counter-1', {}, 5, 1n);
blOk('bl-counter-2-32-minus-1', {}, 5, (1n << 32n) - 1n);
blOk('bl-tag-0', {}, 0);
blOk('bl-tag-255', {}, 255);
blOk('bl-issued-0', { issued: 0n });
blOk('bl-issued-max', { issued: (1n << 64n) - 1n });
const blOpenNo = (name, bytes, reason, extra = {}) =>
  add('blob', { case: name, in: { bytes: hex(bytes), key: hex(BLOB_KEY), blobKeyTag: 5, protocolId: PID, ...extra }, out: 'reject', reason });
{
  const good = sealBlob(blobPlain({}), 5, 0n);
  blOpenNo('bl-other-protocol', sealBlob(blobPlain({}), 5, 0n, BLOB_KEY, 0x12340002), 'blob_open');
  blOpenNo('bl-wire-tag-names-no-live-key', sealBlob(blobPlain({}), 6, 0n), 'blob_open');
  {
    // A live wire tag, its right key, and another tag in the AAD: only the AAD check refuses it.
    const s = aeadSeal(BLOB_KEY, counterNonce(0n), blobAad(6), blobPlain({}));
    blOpenNo('bl-aad-tag-differs-from-wire-tag', cat(u8(5), u64(0n), s.ct, s.tag), 'blob_open');
  }
  const flip = Buffer.from(good); flip[1] ^= 1;
  blOpenNo('bl-flipped-counter', flip, 'blob_open');
  const body = Buffer.from(good); body[20] ^= 1;
  blOpenNo('bl-flipped-body', body, 'blob_open');
  blOpenNo('bl-too-short', good.subarray(0, 24), 'blob_open');
  blOpenNo('bl-wrong-key', sealBlob(blobPlain({}), 5, 0n, seq(0x62, 32)), 'blob_open');
  blOpenNo('bl-version-2', sealBlob(blobPlain({ version: 2 }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-family-5', sealBlob(blobPlain({ source: cat(u8(5), IP4, u16(1)) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-v6-mapped', sealBlob(blobPlain({ source: addrV6(cat(zero(10), fill(0xff, 2), IP4), 1) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-v6-link-local', sealBlob(blobPlain({ source: addrV6(LL, 1) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-family-7-not-link-local', sealBlob(blobPlain({ source: addrLL(IP6, 3, 1) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-unspecified', sealBlob(blobPlain({ source: addrV4(zero(4), 1) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-source-port-0', sealBlob(blobPlain({ source: addrV4(IP4, 0) }), 5, 0n), 'blob_malformed');
  blOpenNo('bl-trailing', sealBlob(cat(blobPlain({}), u8(0)), 5, 0n), 'blob_malformed');
  blOpenNo('bl-empty-plaintext', sealBlob(zero(0), 5, 0n), 'blob_malformed');
  blOpenNo('bl-truncated', sealBlob(blobPlain({}).subarray(0, 100), 5, 0n), 'blob_malformed');
}

// --- P.12: client_token_v2 ---

const ctEntry = ({ set = setV4, suite = 2, keyId = 1, nonce = seq(1, 12), sealed = seq(0x60, TOKEN_SEALED), kTok = seq(0x10, 32) }) =>
  cat(set, u8(suite), u32(keyId), nonce, sealed, kTok);
const ctBytes = (entries, n = entries.length, pid = PID) => cat(u32(pid), u32(EXPIRES), u8(n), ...entries);
const ctEntryOut = ({ set = setV4, suite = 2, keyId = 1, nonce = seq(1, 12), sealed = seq(0x60, TOKEN_SEALED), kTok = seq(0x10, 32) }) => ({
  addrSet: hex(set), suite, keyId, nonce: hex(nonce), sealedToken: hex(sealed), K_tok: hex(kTok),
});
const otherSet = (i) => cat(u8(1), addrV4(Buffer.from([198, 51, 100, i]), 443));
const ctOk = (name, es) =>
  add('client_token_v2', { case: name, in: { bytes: hex(ctBytes(es.map(ctEntry))) }, out: { protocolId: PID, expiresAt: EXPIRES, entries: es.map(ctEntryOut) } });
const ctNo = (name, bytes, reason) => add('client_token_v2', { case: name, in: { bytes: hex(bytes) }, out: 'reject', reason });
const e = (i, more = {}) => ({ set: otherSet(i), kTok: fill(i, 32), keyId: i, ...more });
ctOk('ct2-one', [e(1)]);
ctOk('ct2-two', [e(1), e(2)]);
ctOk('ct2-three', [e(1), e(2), e(3)]);
ctOk('ct2-four', [e(1), e(2), e(3), e(4)]);
ctOk('ct2-suite-1', [e(1, { suite: 1 })]);
ctOk('ct2-mixed-suites', [e(1, { suite: 1 }), e(2, { suite: 2 })]);
ctOk('ct2-both-families', [e(1, { set: setBoth })]);
ctOk('ct2-same-ip-other-port', [e(1, { set: cat(u8(1), addrV4(IP4, 1)) }), e(2, { set: cat(u8(1), addrV4(IP4, 2)) })]);
ctNo('ct2-n-0', ctBytes([], 0), 'entry_count');
ctNo('ct2-n-5', ctBytes([e(1), e(2), e(3), e(4), e(5)].map(ctEntry)), 'entry_count');
ctNo('ct2-other-protocol', ctBytes([ctEntry(e(1))], 1, 0x12340002), 'protocol');
ctNo('ct2-protocol-outranks-count', ctBytes([], 0, 0x12340002), 'protocol');
ctNo('ct2-suite-0', ctBytes([ctEntry(e(1, { suite: 0 }))]), 'suite');
ctNo('ct2-suite-3', ctBytes([ctEntry(e(1, { suite: 3 }))]), 'suite');
ctNo('ct2-overlap-equal', ctBytes([ctEntry(e(1)), ctEntry(e(2, { set: otherSet(1) }))]), 'address_overlap');
ctNo('ct2-overlap-partial', ctBytes([ctEntry(e(1, { set: setV4 })), ctEntry(e(2, { set: setBoth }))]), 'address_overlap');
ctNo('ct2-duplicate-key', ctBytes([ctEntry(e(1)), ctEntry(e(2, { kTok: fill(1, 32) }))]), 'duplicate_key');
ctNo('ct2-trailing', cat(ctBytes([ctEntry(e(1))]), u8(0)), 'trailing');
ctNo('ct2-truncated', ctBytes([ctEntry(e(1))]).subarray(0, 100), 'truncated');
ctNo('ct2-bad-address-set', ctBytes([ctEntry(e(1, { set: cat(u8(3), addrV4(IP4, 443)) }))]), 'addr');

// --- P.2, P.3: short_header ---

const shKey = seq(0xC1, 32);
function shortSealed(byte0, counter, plain, key = shKey) {
  const head = cat(u8(byte0), CID, u16(Number(counter & 0xFFFFn)));
  const s = aeadSeal(key, counterNonce(counter), head, plain);
  return cat(head, s.ct, s.tag);
}
const shOk = (name, byte0, counter, plain) =>
  add('short_header', {
    case: name,
    in: { op: 'open', bytes: hex(shortSealed(byte0, counter, plain)), key: hex(shKey), counter: String(counter), profile: 0 },
    out: { byte0, CID: hex(CID), counterLow: Number(counter & 0xFFFFn), plaintext: hex(plain) },
  });
shOk('sh-data-phase0', 0x40, 0n, zero(0));
shOk('sh-data-phase1', 0x41, 1n, seq(1, 8));
shOk('sh-disconnect-phase0', 0x42, 2n, varU(0));
shOk('sh-disconnect-phase1', 0x43, 3n, varU(1));
shOk('sh-counter-wrap', 0x40, 0x10000n, seq(1, 8));
shOk('sh-counter-high', 0x40, 0x123456789ABCn, seq(1, 8));
shOk('sh-counter-max', 0x40, (1n << 53n) - 1n, seq(1, 8));
shOk('sh-plaintext-max', 0x40, 7n, seq(0, 1173));
const shHdr = (name, bytes, profile, out) => add('short_header', { case: name, in: { op: 'read', bytes: hex(bytes), profile }, out });
shHdr('sh-sealed-27', shortSealed(0x40, 0n, zero(0)), 0, { byte0: 0x40, CID: hex(CID), counterLow: 0 });
shHdr('sh-sealed-26', shortSealed(0x40, 0n, zero(0)).subarray(0, 26), 0, 'reject');
shHdr('sh-sealed-1201', zero(1201), 0, 'reject');
shHdr('sh-sealed-1200', shortSealed(0x40, 5n, zero(1173)), 0, { byte0: 0x40, CID: hex(CID), counterLow: 5 });
shHdr('sh-secured-11', cat(u8(0x40), CID, u16(9)), 1, { byte0: 0x40, CID: hex(CID), counterLow: 9 });
shHdr('sh-secured-10', cat(u8(0x40), CID, u8(9)), 1, 'reject');
shHdr('sh-secured-1201', zero(1201), 1, 'reject');
shHdr('sh-reserved-byte0-unjudged', cat(u8(0x44), CID, u16(9)), 1, { byte0: 0x44, CID: hex(CID), counterLow: 9 });
const shOpenNo = (name, bytes, counter) =>
  add('short_header', { case: name, in: { op: 'open', bytes: hex(bytes), key: hex(shKey), counter: String(counter), profile: 0 }, out: 'reject', reason: 'forged' });
{
  const g = shortSealed(0x40, 0x10005n, seq(1, 8));
  shOpenNo('sh-same-low-other-high', g, 5n);
  const a = Buffer.from(g); a[0] ^= 1;
  shOpenNo('sh-flipped-byte0', a, 0x10005n);
  const b = Buffer.from(g); b[1] ^= 1;
  shOpenNo('sh-flipped-cid', b, 0x10005n);
  const c = Buffer.from(g); c[9] ^= 1;
  shOpenNo('sh-flipped-counter-low', c, 0x10005n);
  const d = Buffer.from(g); d[12] ^= 1;
  shOpenNo('sh-flipped-body', d, 0x10005n);
}

// --- P.10: counter_reconstruct, written from its pseudocode with BigInt ---

function reconstruct(t, H) {
  const e = H + 1n;
  let c = e - e % 65536n + t;
  if (c + 32768n <= e) c += 65536n;
  else if (c > e + 32768n && c >= 65536n) c -= 65536n;
  return c >= 1n << 53n ? null : c;
}
const rc = (name, low, highest) => {
  const c = reconstruct(BigInt(low), highest);
  add('counter_reconstruct', {
    case: name,
    in: { low, highest: String(highest) },
    ...(c === null ? { out: 'reject', reason: 'counter' } : { out: { counter: String(c) } }),
  });
};
const top = (1n << 53n) - 1n;
rc('rc-start', 0, 0n);
rc('rc-next', 1, 0n);
rc('rc-start-no-negative-alias', 0xFFFF, 0n);
rc('rc-start-above-half', 0x8002, 0n);
rc('rc-half-above', 0x8000, 0x1FFFFn);
rc('rc-half-above-plus-one', 0x8001, 0x1FFFFn);
rc('rc-half-below-edge', 0x8001, 0x20000n);
rc('rc-half-below-edge-minus-one', 0x8000, 0x20000n);
rc('rc-wrap-forward', 0x0001, 0x1FFFFn);
rc('rc-wrap-backward', 0xFFFF, 0x20000n);
rc('rc-wrap-reorder', 0xFFF0, 0x10010n);
rc('rc-wrap-just-past-2-16', 0x0000, 0xFFFFn);
rc('rc-lower-edge-goes-up', 0x0000, 0x17FFFn);
rc('rc-lower-edge-plus-one-stays', 0x0001, 0x17FFFn);
rc('rc-upper-edge-stays', 0x8000, 0xFFFFn);
rc('rc-upper-edge-plus-one-goes-down', 0x8001, 0xFFFFn);
rc('rc-high', 0x1234, 0x123456789ABCn);
rc('rc-limit-minus-1', 0xFFFF, top - 1n);
rc('rc-limit-reached', 0xFFFF, top);
rc('rc-at-limit', 0, top);
rc('rc-past-limit', 0x7FFF, top);
rc('rc-below-limit-backward', 0x8001, top);

// --- P.11: disconnect ---

const dc = (name, bytes, sender, out) => add('disconnect', { case: name, in: { bytes: hex(bytes), sender }, out });
const reason = (code, fields = {}) => ({ close: 'reason', code, ...fields });
const fieldless = { 0: 'either', 1: 'either', 3: 'server', 4: 'either', 5: 'either', 7: 'either', 9: 'server', 10: 'server', 11: 'client', 12: 'server', 13: 'server', 15: 'server', 16: 'server', 17: 'client', 18: 'server', 19: 'server' };
for (const [code, by] of Object.entries(fieldless)) {
  const c = Number(code);
  const sender = by === 'client' ? 'client' : 'server';
  dc(`dc-reason-${c}`, varU(c), sender, reason(c));
  dc(`dc-reason-${c}-trailing`, cat(varU(c), u8(0)), sender, { close: 'malformed', code: c });
  if (by !== 'either') dc(`dc-reason-${c}-wrong-role`, varU(c), by === 'client' ? 'server' : 'client', { close: 'malformed', code: c });
}
for (let cause = 0; cause <= 12; cause += 1) dc(`dc-violation-${cause}`, cat(varU(2), varU(cause)), 'client', reason(2, { cause }));
dc('dc-violation-unknown-cause', cat(varU(2), varU(13)), 'client', { close: 'generic_violation', cause: 13 });
dc('dc-violation-missing-cause', varU(2), 'client', { close: 'malformed', code: 2 });
dc('dc-violation-trailing', cat(varU(2), varU(1), u8(0)), 'client', { close: 'malformed', code: 2 });
for (let which = 0; which <= 4; which += 1) dc(`dc-exhausted-${which}`, cat(varU(6), varU(which)), 'server', reason(6, { which }));
dc('dc-exhausted-3-from-client', cat(varU(6), varU(3)), 'client', reason(6, { which: 3 }));
dc('dc-exhausted-4-from-client', cat(varU(6), varU(4)), 'client', reason(6, { which: 4 }));
dc('dc-exhausted-unknown', cat(varU(6), varU(5)), 'server', { close: 'generic_exhausted', which: 5 });
dc('dc-exhausted-noncanonical', Buffer.from([6, 0x80, 0x00]), 'server', { close: 'malformed', code: 6 });
dc('dc-too-slow', cat(varU(8), varU(5000)), 'server', reason(8, { retryAfterMs: 5000 }));
dc('dc-too-slow-missing', varU(8), 'server', { close: 'malformed', code: 8 });
dc('dc-too-slow-from-client', cat(varU(8), varU(5000)), 'client', { close: 'malformed', code: 8 });
dc('dc-application', cat(varU(14), varU(0xFFFFFFFF)), 'client', reason(14, { code2: 0xFFFFFFFF }));
dc('dc-application-missing', varU(14), 'server', { close: 'malformed', code: 14 });
dc('dc-unknown', varU(20), 'server', { close: 'unknown', code: 20 });
dc('dc-unknown-tail', cat(varU(20), fill(0xFF, 9)), 'server', { close: 'unknown', code: 20 });
dc('dc-unknown-large', varU(0xFFFFFFFF), 'client', { close: 'unknown', code: 0xFFFFFFFF });
dc('dc-empty', zero(0), 'server', { close: 'malformed' });
dc('dc-noncanonical-reason', Buffer.from([0x80, 0x00]), 'server', { close: 'malformed' });
dc('dc-truncated-reason', Buffer.from([0x80]), 'server', { close: 'malformed' });

// --- Seeds for the v2_* fuzz targets: accepted vectors, sealed where a target opens under its fixed
// key, so each seed reaches the accepted path. tools/ci/fuzz-smoke.sh fails if one stops being accepted.

const FUZZ_KEY = fill(1, 32);
const shortSeed = (byte0, counter, plain) => {
  const head = cat(u8(byte0), zero(8), u16(counter));
  const s = aeadSeal(FUZZ_KEY, counterNonce(BigInt(counter)), head, plain);
  return cat(head, s.ct, s.tag);
};
const seeds = {
  v2_connect_request: {
    'udp-no-cookie': crPad(crBody({}), 1200),
    'udp-cookie-share': crPad(crBody({ tag: 1, mac: seq(0xD0, 16), share: seq(0xA0, 32) }), 1200),
    'wt-1148': crPad(crBody({}), 1148),
  },
  v2_cookie_reply: { 'tag-1': cyBytes(1, seq(0xD0, 16)), 'tag-255': cyBytes(255, seq(0xD0, 16)) },
  v2_challenge: {
    'udp-1200': challengeBytes({ key: FUZZ_KEY }),
    'blob-455': challengeBytes({ key: FUZZ_KEY, blob: seq(0, 455) }),
    'cookie-echo': challengeBytes({ key: FUZZ_KEY, cookieTag: 9, cookieMac: seq(0xD0, 16) }),
  },
  v2_challenge_response: {
    'counter-0': responseBytes({ key: FUZZ_KEY }),
    'counter-max': responseBytes({ key: FUZZ_KEY, counter: (1n << 53n) - 1n }),
    'blob-455': responseBytes({ key: FUZZ_KEY, blob: seq(0, 455) }),
  },
  v2_refuse: {
    'session-full': refuseBytes({ key: FUZZ_KEY, plain: varU(4) }),
    'rejoin-backoff': refuseBytes({ key: FUZZ_KEY, plain: cat(varU(3), varU(5000)) }),
    'cookie-echo': refuseBytes({ key: FUZZ_KEY, plain: varU(0), tag: 9, mac: seq(0xD0, 16) }),
  },
  v2_token_plaintext: {
    'empty-user': tokenPlain({}),
    'user-256': tokenPlain({ user: seq(0, 256) }),
    'v4-only-suite-1': tokenPlain({ suite: 1, set: setV4 }),
  },
  v2_client_token: {
    one: ctBytes([ctEntry(e(1))]),
    four: ctBytes([e(1), e(2), e(3), e(4)].map(ctEntry)),
    'both-families': ctBytes([ctEntry(e(1, { set: setBoth })), ctEntry(e(2))]),
  },
  v2_blob_plaintext: {
    v4: blobPlain({}),
    'link-local': blobPlain({ source: addrLL(LL, 3, 40000) }),
    'max-430': blobPlain({ source: addrLL(LL, 3, 40000), user: seq(0, 256) }),
  },
  v2_open_blob: {
    v4: sealBlob(blobPlain({}), 5, 0n, FUZZ_KEY),
    v6: sealBlob(blobPlain({ source: addrV6(IP6, 40000) }), 5, 1n, FUZZ_KEY),
    'max-455': sealBlob(blobPlain({ source: addrLL(LL, 3, 40000), user: seq(0, 256) }), 5, 2n, FUZZ_KEY),
  },
  v2_short_header: {
    data: shortSeed(0x40, 5, seq(1, 8)),
    'data-phase-1': shortSeed(0x41, 6, seq(1, 40)),
    'disconnect-phase-1': shortSeed(0x43, 7, varU(1)),
  },
  v2_disconnect: {
    closed: varU(0),
    violation: cat(varU(2), varU(11)),
    exhausted: cat(varU(6), varU(4)),
    'too-slow': cat(varU(8), varU(5000)),
    application: cat(varU(14), varU(0xFFFFFFFF)),
    stalled: varU(17),
  },
  v2_addr_set: { both: setBoth, v4: setV4, v6: setV6, 'addr-v4': addrV4(IP4, 40000), 'addr-link-local': addrLL(LL, 3, 40000) },
};
for (const [target, files] of Object.entries(seeds)) {
  const dir = join(here, '../../../../fuzz/seeds', target);
  mkdirSync(dir, { recursive: true });
  for (const [name, bytes] of Object.entries(files)) writeFileSync(join(dir, name), bytes);
}

for (const [category, list] of Object.entries(records)) {
  const text = list.map((r) => JSON.stringify(r)).join('\n') + '\n';
  writeFileSync(join(here, `${category}.jsonl`), text, { encoding: 'utf8' });
}
