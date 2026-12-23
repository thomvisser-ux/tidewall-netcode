import { HS_SERVER } from '../../oracle/handshake-v2.ts';
import { encodeAddrSet, openShort } from '../../../net/wire-v2.ts';
import { deriveAttemptSecrets, packetKey, transcriptHash } from '../../../security/keys-v2.ts';
import { GeneratorError, RecordSet, fill, omitted } from '../record.ts';
import { CLIENT_AT, OTHER_AT, SERVER_AT, Scenario, addressOf, resultJson, traceJson, type Setup } from './handshake-v2.ts';

/**
 * C8v2's `migration_trace_v2` (S; PROTOCOL v2 H.9, P.6 S12–S13; handshake.md T3's X5c traces and
 * M2-WP14's Done (2) traces), in C9v2 `0x2A`'s layout (erratum wording R): `0x28`'s, with a data
 * event that seals the client's Data packet under phase 0 of its attempt. Under the reference
 * policy the server sends no Data, so the only server sends are path challenges and Disconnects.
 *
 * - a: only an authenticated packet moves the path; a forged one does not.
 * - b: an older packet from a new source does not move the path.
 * - c: the 3× budget: a challenge goes, padded, only once covered.
 * - d: a padded response from the challenged address validates; from elsewhere it does not.
 * - e: path frames: a client's challenge, an unpadded challenge or response, is FATAL `path`.
 * - f: with the budget spent, the Disconnect copies are skipped and counted (`path_budget`).
 * - g: the validation timeout returns the path; the recency bound.
 * - h: a refused path-challenge draw sends nothing and leaves the path capped.
 * - i: a spoofed empty Data packet from a new source closes FATAL and sends that source nothing.
 */

const PLAIN = 1173;
/** A plaintext: the reliability header (ack 0, no bits), then a ping, padded with zeros to `size` bytes. */
const ping = (size = 7): Uint8Array => {
  const p = new Uint8Array(size);
  p[6] = 4;
  return p;
};
/** A padded path frame (5 challenge, 6 response) carrying `data`. */
function pathFrame(kind: 5 | 6, data: Uint8Array, size = PLAIN): Uint8Array {
  const p = new Uint8Array(size);
  p[6] = kind;
  p.set(data, 7);
  if (size > 15) p[15] = 3;
  return p;
}

const one = (o: Partial<Setup> = {}): Setup => ({ clients: [{ nonce: 5, player: 0xb2 }], ...o });

/** The attempt's keys from the Challenge at `ch` and the request at `req`, as the client derives them. */
function attemptKeys(s: Scenario, req: number, ch: number, nonce: number): { s2c: Uint8Array } {
  const request = s.datagram(req);
  const challenge = s.datagram(ch);
  const secrets = deriveAttemptSecrets({ kTok: fill(32, () => nonce), dh: new Uint8Array(32), clientRandom: challenge.subarray(13, 45), serverRandom: challenge.subarray(62, 94), protocolId: 0x4d500002, profile: 0, addrSet: encodeAddrSet([addressOf(SERVER_AT)]), th: transcriptHash(request), clientShare: request.subarray(57, 89), serverShare: challenge.subarray(94, 126) });
  return { s2c: packetKey(secrets.s2c) };
}

/** The 8 bytes of the server's path challenge in datagram `i`, opened as the client would. */
function challengeData(s: Scenario, i: number, s2c: Uint8Array): Uint8Array {
  const d = s.datagram(i);
  const counter = d[9]! | (d[10]! << 8);
  const plain = openShort(d, s2c, counter);
  if (plain === null || plain[6] !== 5) throw new GeneratorError('unexpected_verdict', `datagram ${i} is no path challenge`);
  return plain.slice(7, 15);
}

/** A connected client 0 at CLIENT_AT; the indices of its request and Challenge. */
function connected(o: Partial<Setup> = {}): { s: Scenario; req: number; ch: number } {
  const s = new Scenario(one(o));
  s.connect(0);
  const [req] = s.clientPoll(0);
  const [ch] = s.toServer(req!, CLIENT_AT, 'accept');
  const [resp] = s.toClient(ch!, 0, 'accept');
  s.toServer(resp!, CLIENT_AT, 'accept');
  return { s, req: req!, ch: ch! };
}

export function migrationTraceV2Records(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, note: string, build: () => Scenario): void => {
    if (omitted(name)) return;
    let s: Scenario;
    try {
      s = build();
    } catch (e) {
      if (e instanceof GeneratorError) throw new GeneratorError(e.code, `${name}: ${e.message}`);
      throw e;
    }
    set.add({ case: name, in: traceJson(s.trace), out: { results: s.results.map(resultJson) }, note });
  };
  const path = (s: Scenario, at: number, validated: boolean): void => {
    const c = s.last().connections[0];
    const want = addressOf(at);
    if (c === undefined || c.validated !== validated || c.path[0] !== 4 || c.path[4] !== want.bytes[3]) throw new GeneratorError('unexpected_verdict', `path ${JSON.stringify(c?.path)} validated ${String(c?.validated)}, built to address ${at} validated ${validated}`);
  };

  // a
  add('mg-a-1', 'an authenticated packet from a new source moves the path, unvalidated, under the 3× budget', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(), 'accept');
    path(s, OTHER_AT, false);
    return s;
  });
  add('mg-a-2', 'a forged packet from a new source moves nothing (forged)', () => {
    const { s, ch } = connected();
    s.data(0, ch, CLIENT_AT, 1, ping(), 'accept');
    const forged = s.sealed(0, ch, 2, ping());
    forged[forged.length - 1] = forged[forged.length - 1]! ^ 1;
    s.inject(HS_SERVER, OTHER_AT, forged, 'ignore');
    path(s, CLIENT_AT, true);
    return s;
  });
  // b
  add('mg-b-1', 'an older packet from a new source is accepted and does not move the path', () => {
    const { s, ch } = connected();
    s.data(0, ch, CLIENT_AT, 30, ping(), 'accept');
    s.data(0, ch, OTHER_AT, 25, ping(), 'accept');
    path(s, CLIENT_AT, true);
    return s;
  });
  // c
  add('mg-c-1', 'a small packet moves the path, but 3 × 34 B does not cover a 1200-byte challenge: nothing goes', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(), 'accept');
    s.advance(150);
    if (s.serverPoll().length !== 0) throw new GeneratorError('unexpected_verdict', 'a send under the challenge’s claim');
    return s;
  });
  add('mg-c-2', 'a padded packet covers it: the challenge goes to the new path, padded, at the next poll', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    const out = s.serverPoll();
    if (out.length !== 1 || s.datagram(out[0]!).length !== 1200) throw new GeneratorError('unexpected_verdict', 'one padded challenge');
    path(s, OTHER_AT, false);
    return s;
  });
  // d
  add('mg-d-1', 'a padded response from the challenged address validates the path', () => {
    const { s, req, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    const [challenge] = s.serverPoll();
    const data = challengeData(s, challenge!, attemptKeys(s, req, ch, 5).s2c);
    s.data(0, ch, OTHER_AT, 2, pathFrame(6, data), 'accept');
    path(s, OTHER_AT, true);
    return s;
  });
  add('mg-d-2', 'the same response from the last validated address does not validate the new path (path_unmatched); inside the recency bound the connection returns there', () => {
    const { s, req, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    const [challenge] = s.serverPoll();
    const data = challengeData(s, challenge!, attemptKeys(s, req, ch, 5).s2c);
    s.data(0, ch, CLIENT_AT, 2, pathFrame(6, data), 'accept');
    return s;
  });
  add('mg-d-3', 'a padded response naming no challenge: path_unmatched', () => {
    const { s, ch } = connected();
    s.data(0, ch, CLIENT_AT, 1, pathFrame(6, fill(8, () => 1)), 'accept');
    return s;
  });
  // e
  add('mg-e-1', 'a path challenge sent by a client is FATAL path at the server', () => {
    const { s, ch } = connected();
    s.data(0, ch, CLIENT_AT, 1, pathFrame(5, fill(8, () => 1)), 'fatal');
    return s;
  });
  add('mg-e-2', 'an unpadded path response is FATAL path, and draws no answer', () => {
    const { s, ch } = connected();
    s.data(0, ch, CLIENT_AT, 1, pathFrame(6, fill(8, () => 1), 15), 'fatal');
    return s;
  });
  // f
  add('mg-f-1', 'with the budget spent, the inactivity close’s Disconnect copies are skipped and counted path_budget', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(), 'accept');
    s.advance(5001);
    if (s.serverPoll().length !== 0) throw new GeneratorError('unexpected_verdict', 'a copy went');
    return s;
  });
  // g
  add('mg-g-1', 'the validation timeout (3000 ms) returns the connection to its last validated path', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    s.serverPoll();
    s.advance(3000);
    s.serverPoll();
    path(s, CLIENT_AT, true);
    return s;
  });
  add('mg-g-2', 'inside the recency bound a packet from the last validated path returns there, validated', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    s.data(0, ch, CLIENT_AT, 2, ping(), 'accept');
    path(s, CLIENT_AT, true);
    return s;
  });
  // h
  add('mg-h-1', 'a refused path-challenge draw (no entropy left) sends nothing, is counted, and the path stays capped', () => {
    const { s, ch } = connected({ serverEntropy: fill(70, (i) => i + 1) });
    s.data(0, ch, OTHER_AT, 1, ping(PLAIN), 'accept');
    if (s.serverPoll().length !== 0) throw new GeneratorError('unexpected_verdict', 'a challenge with no entropy');
    path(s, OTHER_AT, false);
    return s;
  });
  // i
  add('mg-i-1', 'a spoofed empty Data packet from a new source: FATAL body_size, nothing sent to it', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 30, new Uint8Array(0), 'fatal');
    s.serverPoll();
    return s;
  });
  add('mg-i-2', 'i’s control: the same source with a valid packet moves the path', () => {
    const { s, ch } = connected();
    s.data(0, ch, OTHER_AT, 30, ping(), 'accept');
    path(s, OTHER_AT, false);
    return s;
  });
  return set;
}
