import { ProtocolError } from '../../../core/bytes.ts';
import { PacketType } from '../../../net/packet.ts';
import { encodeTokenPlaintext, sealToken } from '../../../security/token.ts';
import { PINNED_TOKEN_KEY, runConnTrace, type ConnChoice, type ConnTrace, type ConnTraceEvent, type ConnTraceResult, type ConnTraceToken, type ConnTransmit } from '../../trace.ts';
import { GeneratorError, RecordSet, omitted, bytes, concat, fill, hex, u64, utf8, verdict, type Json } from '../record.ts';
import { connectRequest, dataPlaintext as pkt, tokenPlaintext, u64le } from '../synth.ts';
import { PROTOCOL_ID } from './wire.ts';

/**
 * Handshake traces (CONTRACTS C8 › Handshake traces; C9 0x0E `conn_trace`), run through the one TS
 * trace engine (runConnTrace) under the C7 reference policy and the null scheduler. The engine
 * resolves every choice, drains the transmits and extracts the canonical state; this file only
 * writes the traces and their JSON.
 */

// ------------------------------------------------------------------ JSON

const windowJson = (w: { H: number; committed: number[] } | null): { window?: Json } => (w === null ? {} : { window: { H: u64(w.H), committed: w.committed.map((c) => u64(c)) } });

const transmitJson = (t: ConnTransmit): Json => ({ sender: t.sender, destination: t.destination, datagram: hex(t.datagram) });

function resultJson(r: ConnTraceResult): Json {
  return {
    code: r.code,
    server: {
      tokenTime: u64(r.server.tokenTime),
      addresses: r.server.addresses.map((a): Json => (a.phase === 'connected' ? { phase: a.phase, clientId: a.clientId, ...windowJson(a.window) } : { phase: a.phase })),
      usedTokens: r.server.usedTokens.map((t) => ({ nonce: hex(t.nonce), source: t.source, expiresAt: t.expiresAt })),
    },
    clients: r.clients.map((c): Json => ({ phase: c.phase, ...windowJson(c.window) })),
    transmits: r.transmits.map(transmitJson),
  };
}

function tokenJson(k: ConnTraceToken): Json {
  return {
    clientId: k.clientId,
    expiresAt: k.expiresAt,
    nonce: hex(k.nonce),
    address: hex(k.address),
    c2sKey: hex(k.c2sKey),
    s2cKey: hex(k.s2cKey),
    userData: hex(k.userData),
    clientEntropy: hex(k.clientEntropy),
  };
}

function eventJson(e: ConnTraceEvent): Json {
  const head = { target: e.target, source: e.source, ...(e.unix === undefined ? {} : { unix: u64(e.unix) }), choice: e.choice };
  switch (e.choice) {
    case 'deliver':
      return head;
    case 'replay':
      return { ...head, index: e.index };
    case 'corrupt':
      return { ...head, index: e.index, offset: e.offset, xor: e.xor };
    case 'seal':
      return { ...head, type: e.type, counter: u64(e.counter), token: e.token, key: e.key, plaintext: hex(e.plaintext) };
    case 'disconnect':
      return { ...head, token: e.token };
    case 'raw':
      return { ...head, bytes: hex(e.bytes) };
  }
}

// ------------------------------------------------------------------ trace builders

/** The test harness's public address: opaque bytes. */
const PUBLIC = utf8('server.test:40000');
const MAX_TTL = 30_000;
/** expiresAt (Unix seconds) and a Unix time at which it is valid: 30 s before expiry, inside maxTtl + 5 s. */
const E = 1_700_000_030;
const U = 1_700_000_000_000;
/** The default counter starts. */
const S0 = 5000n;
const C0 = 1000n;

/** 8 entropy bytes whose counter start is `start` (u64 LE, low 52 bits kept). */
const startBytes = (start: bigint): Uint8Array => u64le(start);
/** A handshake state's 24-byte draw: counter start, then the 16 challenge bytes. */
const serverDraw = (start: bigint, challengeByte: number): Uint8Array => concat(startBytes(start), fill(16, (i) => challengeByte + i));

function token(j: number, o: Partial<ConnTraceToken> = {}): ConnTraceToken {
  return {
    clientId: j + 1,
    expiresAt: E,
    nonce: fill(12, (i) => 0x10 * (j + 1) + i),
    address: PUBLIC,
    c2sKey: fill(32, (i) => 0x40 + j * 0x20 + i),
    s2cKey: fill(32, (i) => 0x80 + j * 0x20 + i),
    userData: bytes(j),
    clientEntropy: startBytes(C0 + BigInt(j) * 100_000n),
    ...o,
  };
}

function trace(tokens: ConnTraceToken[], events: ConnTraceEvent[], o: Partial<Omit<ConnTrace, 'tokens' | 'events'>> = {}): ConnTrace {
  return {
    maxTtl: MAX_TTL,
    publicAddress: PUBLIC,
    maxC2S: 16384,
    tokens,
    serverEntropy: concat(...tokens.map((_, j) => serverDraw(S0 + BigInt(j) * 1_000_000n, 0xc0 + j))),
    events,
    ...o,
  };
}

const srv = (source: number, unix: number, c: ConnChoice): ConnTraceEvent => ({ target: 0, source, unix, ...c });
const cli = (j: number, c: ConnChoice, source = 0): ConnTraceEvent => ({ target: 1 + j, source, ...c });
const deliver: ConnChoice = { choice: 'deliver' };
const replay = (index: number): ConnChoice => ({ choice: 'replay', index });
const corrupt = (index: number, offset: number, xor: number): ConnChoice => ({ choice: 'corrupt', index, offset, xor });
const seal = (type: number, counter: bigint, tok: number, key: 'c2s' | 's2c', plaintext: Uint8Array): ConnChoice => ({ choice: 'seal', type, counter, token: tok, key, plaintext });
const disconnect = (tok: number): ConnChoice => ({ choice: 'disconnect', token: tok });
const raw = (b: Uint8Array): ConnChoice => ({ choice: 'raw', bytes: b });

/** Harness-sealed Data: ack 0 and ackBits 0 unless given (C8 › Acks in generated Data). */
const dataTo = (j: number, counter: bigint, seq: number, ack = 0, ackBits = 0, body: Parameters<typeof pkt>[3] = []): ConnTraceEvent => cli(j, seal(PacketType.Data, counter, j, 's2c', pkt(seq, ack, ackBits, body)));
const dataFrom = (source: number, tok: number, counter: bigint, seq: number, ack = 0, ackBits = 0, body: Parameters<typeof pkt>[3] = []): ConnTraceEvent =>
  srv(source, U, seal(PacketType.Data, counter, tok, 'c2s', pkt(seq, ack, ackBits, body)));

/** Token 0's handshake from address 1: ConnectRequest, Challenge, ChallengeResponse (all ACCEPT). */
const connect3: ConnTraceEvent[] = [srv(1, U, deliver), cli(0, deliver), srv(1, U, deliver)];
/** connect3, then a harness Data that connects client 0. */
const connected: ConnTraceEvent[] = [...connect3, dataTo(0, S0 + 1n, 1)];

/** A ConnectRequest for a token the header does not hold, sealed under the pinned key. */
function rawRequest(o: { clientId?: number; nonce: Uint8Array; expiresAt?: number; address?: Uint8Array; key?: Uint8Array; protocolId?: number; plaintext?: Uint8Array }): Uint8Array {
  const expiresAt = o.expiresAt ?? E;
  const plaintext =
    o.plaintext ?? encodeTokenPlaintext({ clientId: o.clientId ?? 99, address: o.address ?? PUBLIC, clientToServerKey: fill(32, () => 0x33), serverToClientKey: fill(32, () => 0x44), userData: bytes() });
  const sealed = sealToken(o.key ?? PINNED_TOKEN_KEY, o.nonce, PROTOCOL_ID, expiresAt, plaintext);
  return connectRequest(o.protocolId ?? PROTOCOL_ID, expiresAt, o.nonce, sealed);
}

type Code = ConnTraceResult['code'];

export function handshakeTraceRecords(): RecordSet {
  const set = new RecordSet();
  const add = (name: string, t: ConnTrace, codes: Code[] | 'reject', note?: string): void => {
    if (omitted(name)) return;
    const v = verdict(() => runConnTrace(t), ProtocolError);
    if (codes === 'reject') {
      if (v.ok) throw new GeneratorError('unexpected_verdict', `${name}: built to reject, the engine ran it`);
    } else {
      if (!v.ok) throw new GeneratorError('unexpected_verdict', `${name}: built to run, the engine rejected it: ${v.error.message}`);
      const got = v.value.results.map((r) => r.code);
      if (got.join(',') !== codes.join(',')) throw new GeneratorError('unexpected_verdict', `${name}: built for ${codes.join(',')}, the engine gave ${got.join(',')}`);
    }
    set.add({
      case: name,
      in: { maxTtl: t.maxTtl, publicAddress: hex(t.publicAddress), maxC2S: t.maxC2S, tokens: t.tokens.map(tokenJson), serverEntropy: hex(t.serverEntropy), events: t.events.map(eventJson) },
      out: v.ok ? { initial: v.value.initial.map(transmitJson), results: v.value.results.map(resultJson) } : 'reject',
      ...(note === undefined ? {} : { note }),
    });
  };
  const A: Code = 'accept';
  const I: Code = 'ignore';

  // (a) counter starts of 0 and 2^52 − 1, on both sides.
  {
    const t0 = token(0, { clientEntropy: startBytes(0n) });
    add('hs-a-1', trace([t0], [...connect3, dataTo(0, 1n, 1), dataFrom(1, 0, 1n, 1)], { serverEntropy: serverDraw(0n, 0xc0) }), [A, A, A, A, A], 'both counters start at 0');
    const ff = fill(8, () => 0xff);
    const t1 = token(0, { clientEntropy: ff });
    add('hs-a-2', trace([t1], [...connect3, dataTo(0, 2n ** 52n, 1), dataFrom(1, 0, 2n ** 52n, 1)], { serverEntropy: concat(ff, fill(16, (i) => i)) }), [A, A, A, A, A], 'both counters start at 2^52 − 1 (eight 0xff bytes, low 52 bits kept)');
  }
  // (b) the state gate: an authentic Challenge far ahead, to a connected client.
  add('hs-b', trace([token(0)], [...connected, cli(0, seal(PacketType.Challenge, S0 + 2n + 300n, 0, 's2c', fill(16, (i) => i))), dataTo(0, S0 + 2n, 2)]), [A, A, A, A, I, A], 'the window is unchanged by the gated Challenge');
  // (c) a repeated ConnectRequest from the same address retransmits at the next counter.
  add('hs-c', trace([token(0)], [srv(1, U, deliver), srv(1, U, replay(0)), srv(1, U, replay(0))]), [A, A, A], 'Challenges at S0, S0 + 1, S0 + 2');
  // (d) a used token from another address.
  add('hs-d', trace([token(0)], [srv(1, U, deliver), srv(2, U, replay(0)), cli(0, deliver), srv(2, U, deliver), srv(1, U, deliver)]), [A, I, A, I, A], 'the ChallengeResponse from address 2 meets no handshake state there');
  // (e) an authenticated Challenge of the wrong length is FATAL.
  add('hs-e-1', trace([token(0)], [srv(1, U, deliver), cli(0, seal(PacketType.Challenge, S0 + 7n, 0, 's2c', fill(15, (i) => i))), cli(0, deliver)]), [A, 'fatal', I], '15 bytes; the client abandons its attempt');
  add('hs-e-2', trace([token(0)], [cli(0, seal(PacketType.Challenge, 3n, 0, 's2c', fill(17, (i) => i)))]), ['fatal'], '17 bytes');
  add('hs-e-3', trace([token(0)], [cli(0, seal(PacketType.Challenge, 3n, 0, 's2c', bytes()))]), ['fatal'], 'an empty Challenge');
  // (f) consumption: connect, Disconnect, then the replayed ConnectRequest and ChallengeResponse.
  add('hs-f', trace([token(0)], [...connect3, srv(1, U, disconnect(0)), srv(1, U, replay(0)), srv(1, U, replay(1))]), [A, A, A, A, I, I], 'nothing is sealed and no connection exists');
  // (g) the null scheduler: ack 0, ack 65535 with every bit, and ack 1, at the server and the client.
  add('hs-g-1', trace([token(0)], [...connect3, dataFrom(1, 0, C0 + 1n, 1), dataFrom(1, 0, C0 + 2n, 2, 65535, 0xffffffff), dataFrom(1, 0, C0 + 3n, 3, 1)]), [A, A, A, A, A, 'fatal'], 'at the server');
  add('hs-g-2', trace([token(0)], [...connect3, dataTo(0, S0 + 1n, 1), dataTo(0, S0 + 2n, 2, 65535, 0xffffffff), dataTo(0, S0 + 3n, 3, 1)]), [A, A, A, A, A, 'fatal'], 'at the client');
  add('hs-g-3', trace([token(0)], [...connect3, dataFrom(1, 0, C0 + 1n, 1, 32769, 0x12345678), dataFrom(1, 0, C0 + 2n, 2, 32768)]), [A, A, A, A, 'fatal'], 'ack 32769 gives back 32767 and names nothing; ack 32768 gives back −32768');
  add('hs-g-4', trace([token(0)], [...connected, dataTo(0, S0 + 2n, 2, 32769, 1), dataTo(0, S0 + 3n, 3, 32768)]), [A, A, A, A, A, 'fatal'], 'the client twin of hs-g-3');
  // (h) no displacement.
  add('hs-h', trace([token(0), token(1)], [srv(1, U, replay(0)), srv(1, U, replay(1)), cli(0, deliver), srv(1, U, deliver)]), [A, I, A, A], 'token 1 from the address holding token 0\'s handshake state');
  // (i) one connection per clientId (ConnectRequest step 9).
  {
    const t = trace([token(0, { clientId: 7 }), token(1, { clientId: 7 })], [srv(1, U, replay(0)), cli(0, deliver), srv(1, U, deliver), srv(2, U, replay(1))]);
    add('hs-i', t, [A, A, A, I]);
  }
  // (j) ChallengeResponse step 4, and (k) the step-7 retransmit ahead of step 9.
  {
    const two = [token(0, { clientId: 7 }), token(1, { clientId: 7 })];
    const both = [srv(1, U, replay(0)), srv(2, U, replay(1)), cli(0, replay(0)), cli(1, replay(1)), srv(1, U, replay(2))];
    add('hs-j', trace(two, [...both, srv(2, U, replay(3))]), [A, A, A, A, A, I], 'both reach handshake state; the first connects; the second ChallengeResponse is IGNORED');
    add('hs-k', trace(two, [...both, srv(2, U, replay(1)), srv(2, U, replay(3))]), [A, A, A, A, A, A, I], 'the second ConnectRequest, resent from its own address, is a retransmit');
  }
  // (l) entropy: a token the header does not hold draws the stream's 24 bytes.
  add('hs-l', trace([token(0)], [srv(2, U, raw(rawRequest({ clientId: 2, nonce: fill(12, () => 0x77) }))), srv(1, U + 1000, deliver)]), [A, 'entropy_refused'], 'the refused call changes nothing, token time included');
  // (m) the expiry boundary.
  add('hs-m-1', trace([token(0)], [srv(1, E * 1000 - 1, deliver)]), [A], 'token time expiresAt × 1000 − 1');
  add('hs-m-2', trace([token(0)], [srv(1, E * 1000, deliver)]), [I], 'token time expiresAt × 1000');
  // (n) the upper bound.
  add('hs-n-1', trace([token(0)], [srv(1, E * 1000 - MAX_TTL - 5000, deliver)]), [A], 'token time expiresAt × 1000 − maxTtl − 5000');
  add('hs-n-2', trace([token(0)], [srv(1, E * 1000 - MAX_TTL - 5001, deliver)]), [I], 'one millisecond earlier');
  // (o) the ratchet.
  add('hs-o', trace([token(0)], [srv(3, E * 1000, raw(bytes(5))), srv(1, U, deliver)]), [I, I], 'token time never goes back');

  // Rules 1 and 2 at both ends.
  add('hs-size', trace([token(0)], [srv(1, U, raw(bytes())), srv(1, U, raw(fill(1201, () => 0))), srv(1, U, raw(fill(1200, () => 0))), cli(0, raw(bytes())), cli(0, raw(fill(1201, () => 1))), srv(1, U, deliver)]), [I, I, I, I, I, A]);
  add(
    'hs-state-gate-server',
    trace([token(0)], [
      srv(1, U, raw(fill(41, (i) => (i === 0 ? 5 : i)))),
      srv(1, U, raw(fill(41, (i) => (i === 0 ? 0xff : i)))),
      srv(1, U, seal(PacketType.Data, 1n, 0, 'c2s', pkt(1, 0, 0))),
      srv(1, U, seal(PacketType.Disconnect, 1n, 0, 'c2s', bytes())),
      srv(1, U, seal(PacketType.Challenge, 1n, 0, 'c2s', fill(16, () => 0))),
      srv(1, U, seal(PacketType.ChallengeResponse, 1n, 0, 'c2s', fill(16, () => 0))),
      ...connect3,
      srv(1, U, replay(0)),
      srv(1, U, seal(PacketType.ChallengeResponse, C0 + 1n, 0, 'c2s', fill(16, (i) => 0xc0 + i))),
      srv(1, U, seal(5, C0 + 1n, 0, 'c2s', bytes())),
    ]),
    [I, I, I, I, I, I, A, A, A, I, I, I],
    'reserved types, and types the address state does not take',
  );
  add(
    'hs-state-gate-client',
    trace([token(0)], [
      cli(0, seal(PacketType.Data, 10n, 0, 's2c', pkt(1, 0, 0))),
      cli(0, seal(PacketType.Disconnect, 11n, 0, 's2c', bytes())),
      cli(0, seal(PacketType.ChallengeResponse, 12n, 0, 's2c', fill(16, () => 1))),
      cli(0, raw(rawRequest({ nonce: fill(12, () => 1) }))),
      cli(0, seal(5, 12n, 0, 's2c', bytes())),
      srv(1, U, deliver),
      cli(0, deliver),
      cli(0, replay(0)),
      cli(0, seal(PacketType.Challenge, S0 + 1n, 0, 's2c', fill(16, () => 0))),
      cli(0, seal(PacketType.ChallengeResponse, S0 + 1n, 0, 's2c', fill(16, () => 0))),
    ]),
    [I, I, I, I, I, A, A, I, I, I],
    'requesting takes Challenge only; responding takes Data and Disconnect only',
  );
  add('hs-wrong-source', trace([token(0)], [srv(1, U, deliver), cli(0, deliver, 2), cli(0, deliver, 1), cli(0, deliver, 3), cli(0, deliver)]), [A, I, I, I, A], 'a client takes datagrams only from address 0');
  // ConnectRequest steps 1–6.
  {
    const n = (b: number): Uint8Array => fill(12, () => b);
    add(
      'hs-connect-request-checks',
      trace([token(0)], [
        srv(1, U, raw(rawRequest({ nonce: n(1) }).subarray(0, 60))),
        srv(1, U, raw(rawRequest({ nonce: n(2), protocolId: 0x4d500002 }))),
        srv(1, U, raw(connectRequest(PROTOCOL_ID, E, n(3), fill(87, (i) => i)))),
        srv(1, U, raw(rawRequest({ nonce: n(4), expiresAt: Math.floor(U / 1000) }))),
        srv(1, U, raw(rawRequest({ nonce: n(5), expiresAt: E + 10 }))),
        srv(1, U, raw(rawRequest({ nonce: n(6), key: fill(32, () => 9) }))),
        srv(1, U, raw(rawRequest({ nonce: n(7), address: utf8('server.test:40001') }))),
        srv(1, U, raw(rawRequest({ nonce: n(8), plaintext: tokenPlaintext({ clientId: 3, n: 2, addresses: [PUBLIC, PUBLIC], c2sKey: fill(32, () => 1), s2cKey: fill(32, () => 2), userData: bytes() }) }))),
        srv(1, U, raw(concat(rawRequest({ nonce: n(9) }), bytes(0)))),
        srv(1, U, deliver),
      ]),
      [I, I, I, I, I, I, I, I, I, A],
      'step 1 (truncated, a short token, trailing bytes), 2, 3 (expired, beyond maxTtl + skew), 5 (wrong key, malformed plaintext) and 6 (address); none draws entropy',
    );
  }
  // ChallengeResponse steps 2 and 3, and rule 3.
  add(
    'hs-challenge-response-checks',
    trace([token(0)], [
      srv(1, U, deliver),
      srv(1, U, seal(PacketType.ChallengeResponse, C0, 0, 'c2s', fill(16, () => 0xee))),
      srv(1, U, seal(PacketType.ChallengeResponse, C0, 0, 'c2s', fill(15, (i) => 0xc0 + i))),
      srv(1, U, seal(PacketType.ChallengeResponse, C0, 0, 'c2s', fill(17, (i) => 0xc0 + i))),
      srv(1, U, seal(PacketType.ChallengeResponse, C0, 0, 's2c', fill(16, (i) => 0xc0 + i))),
      srv(1, U, raw(fill(24, (i) => (i === 0 ? 2 : 0)))),
      srv(1, U, seal(PacketType.ChallengeResponse, 2n ** 53n, 0, 'c2s', fill(16, (i) => 0xc0 + i))),
      cli(0, deliver),
      srv(1, U, corrupt(1, 30, 0x01)),
      srv(1, U, deliver),
    ]),
    [A, I, I, I, I, I, I, A, I, A],
    'wrong challenge bytes, wrong lengths, the wrong key, a short datagram, a counter of 2^53, a corrupted copy; then the real one',
  );
  add('hs-challenge-response-any-counter', trace([token(0)], [srv(1, U, deliver), srv(1, U, seal(PacketType.ChallengeResponse, 2n ** 53n - 1n, 0, 'c2s', fill(16, (i) => 0xc0 + i)))]), [A, A], 'a fresh window accepts any counter below 2^53');
  // Data and Disconnect steps at the server.
  add(
    'hs-server-data-checks',
    trace([token(0)], [
      ...connect3,
      dataFrom(1, 0, C0, 1),
      srv(1, U, seal(PacketType.Data, C0 + 1n, 0, 's2c', pkt(1, 0, 0))),
      srv(1, U, corrupt(1, 30, 0x01)),
      srv(1, U, corrupt(1, 0, 0x01)),
      srv(1, U, seal(PacketType.Data, 2n ** 53n, 0, 'c2s', pkt(1, 0, 0))),
      srv(1, U, raw(fill(24, (i) => (i === 0 ? 3 : 0)))),
      dataFrom(1, 0, C0 + 1n, 1),
      dataFrom(1, 0, C0 + 1n, 2),
      dataFrom(1, 0, C0 + 2n, 1),
      dataFrom(1, 0, C0 + 3n, 2, 0, 0, [{ k: 'F', id: 0, b: utf8('hi') }, { k: 'u', b: bytes(1) }]),
      dataFrom(1, 0, C0 - 300n, 3),
      dataFrom(1, 0, C0 + 4n, 3, 0, 0, [{ k: 'raw', bytes: bytes(3) }]),
      srv(1, U, deliver),
    ]),
    [A, A, A, I, I, I, I, I, I, A, I, 'ignore_after_auth', A, I, 'fatal', I],
    'a replayed counter, the wrong key, a gated type, rule 3, a duplicate seq, an accepted message, a counter behind the window, then FATAL; the connection is gone',
  );
  add('hs-server-over-maximum', trace([token(0)], [...connect3, dataFrom(1, 0, C0 + 1n, 1, 0, 0, [{ k: 'F', id: 0, b: fill(4, (i) => i) }]), dataFrom(1, 0, C0 + 2n, 2, 0, 0, [{ k: 'F', id: 1, b: fill(5, (i) => i) }])], { maxC2S: 4 }), [A, A, A, A, 'fatal'], 'the declared client → server maximum, 4 bytes');
  add('hs-server-data-at-limit', trace([token(0)], [...connect3, dataFrom(1, 0, 2n ** 53n - 1n, 1), srv(1, U, disconnect(0)), srv(1, U, seal(PacketType.Disconnect, C0 + 1n, 0, 'c2s', bytes()))]), [A, A, A, A, I, I], 'H = 2^53 − 1: choice 4 seals at 2^53 (rule 3), and C0 + 1 is behind the window');
  // Data and Disconnect steps at the client.
  add(
    'hs-client-data-checks',
    trace([token(0)], [
      ...connected,
      dataTo(0, S0 + 1n, 2),
      cli(0, seal(PacketType.Data, S0 + 2n, 0, 'c2s', pkt(2, 0, 0))),
      dataTo(0, S0 + 2n, 1),
      dataTo(0, S0 + 3n, 2, 0, 0, [{ k: 'u', b: bytes(7) }]),
      cli(0, seal(PacketType.Data, 2n ** 53n, 0, 's2c', pkt(3, 0, 0))),
      cli(0, disconnect(0)),
      dataTo(0, S0 + 5n, 3),
      cli(0, disconnect(0)),
    ]),
    [A, A, A, A, I, I, 'ignore_after_auth', A, I, A, I, I],
    'a replayed counter, the wrong key, a duplicate seq, rule 3, then Disconnect closes the client',
  );
  add('hs-client-fatal', trace([token(0)], [...connect3, dataTo(0, S0 + 1n, 1, 0, 0, [{ k: 'f', id: 0, b: bytes() }]), dataTo(0, S0 + 2n, 2)]), [A, A, A, 'fatal', I], 'Data step 7 connects the client before its body is FATAL');
  add('hs-client-responding-ignore-after-auth', trace([token(0)], [...connect3, dataTo(0, S0 + 1n, 1), dataTo(0, S0 + 2n, 1)]), [A, A, A, A, 'ignore_after_auth']);
  add('hs-client-data-short', trace([token(0)], [...connect3, cli(0, seal(PacketType.Data, S0 + 1n, 0, 's2c', fill(7, () => 0)))]), [A, A, A, 'fatal'], 'under the 8-byte header: FATAL after step 7');
  // Choice 4 without a window, and Disconnects at either end.
  add('hs-disconnect-choices', trace([token(0)], [cli(0, disconnect(0)), srv(1, U, disconnect(0)), ...connect3, cli(0, disconnect(0)), cli(0, deliver)]), [I, I, A, A, A, A, I], 'counter 0 with no window: IGNORED by the state gate; a responding client takes Disconnect');
  add('hs-disconnect-wrong-token', trace([token(0), token(1)], [srv(1, U, replay(0)), cli(0, deliver), srv(1, U, deliver), srv(1, U, disconnect(1)), cli(0, disconnect(1)), srv(1, U, disconnect(0))]), [A, A, A, I, I, A], 'a token whose key the target does not hold');
  // A clientId may connect again once its connection has closed.
  {
    const two = [token(0, { clientId: 9 }), token(1, { clientId: 9 })];
    add('hs-reconnect-after-close', trace(two, [srv(1, U, replay(0)), cli(0, deliver), srv(1, U, deliver), srv(1, U, disconnect(0)), srv(2, U, replay(1)), cli(1, deliver), srv(2, U, deliver)]), [A, A, A, A, A, A, A]);
  }
  // Several clients at once.
  add(
    'hs-three-clients',
    trace([token(0), token(1), token(2), token(3)], [
      srv(1, U, replay(0)),
      srv(2, U, replay(1)),
      srv(3, U, replay(2)),
      srv(3, U, replay(3)),
      cli(0, replay(0)),
      cli(1, replay(1)),
      cli(2, replay(2)),
      srv(1, U, replay(4)),
      srv(2, U, replay(5)),
      srv(3, U, replay(6)),
      dataTo(1, S0 + 1_000_001n, 1),
      dataFrom(3, 2, C0 + 200_001n, 1),
      cli(3, deliver),
    ]),
    [A, A, A, I, A, A, A, A, A, A, A, A, I],
    'three connections; token 3 meets address 3\'s handshake state, then its connection; client 3 gets a Challenge sealed for token 2',
  );
  add('hs-used-token-retention', trace([token(0)], [...connect3, srv(3, U + 10_000, raw(bytes(5))), srv(3, E * 1000, raw(bytes(5)))]), [A, A, A, I, I], 'a used token leaves the canonical state once token time reaches its expiry');
  add('hs-challenge-corrupt', trace([token(0)], [srv(1, U, deliver), cli(0, corrupt(0, 20, 0xff)), cli(0, corrupt(0, 0, 0x03)), cli(0, corrupt(0, 1, 0x01)), cli(0, deliver), cli(0, deliver)]), [A, I, I, I, A, I], 'a corrupted body, type and counter; then the real Challenge, and its repeat to a responding client');
  add('hs-challenge-replayed-counter', trace([token(0)], [srv(1, U, deliver), srv(1, U, replay(0)), cli(0, replay(1)), cli(0, replay(0))]), [A, A, A, I], 'the client takes the second Challenge; the first is then gated');
  add('hs-no-datagram', trace([token(0)], [cli(0, deliver), cli(0, replay(3)), cli(0, corrupt(0, 0, 1)), srv(1, U, deliver), cli(0, replay(5))]), ['no_datagram', 'no_datagram', 'no_datagram', A, A]);
  add('hs-connected-request-gated', trace([token(0)], [...connect3, srv(1, U, replay(0)), srv(2, U, replay(0))]), [A, A, A, I, I], 'a connected address takes Data and Disconnect only; another address meets a used token');
  add('hs-max-c2s-zero', trace([token(0)], [...connect3, dataFrom(1, 0, C0 + 1n, 1, 0, 0, [{ k: 'F', id: 0, b: bytes() }]), dataFrom(1, 0, C0 + 2n, 2, 0, 0, [{ k: 'F', id: 1, b: bytes(1) }])], { maxC2S: 0 }), [A, A, A, A, 'fatal']);
  {
    const wide = fill(256, (i) => 0xff - i);
    const big = token(0, { address: wide, userData: fill(256, (i) => i) });
    add('hs-large-token', trace([big], [...connected, dataFrom(1, 0, C0 + 1n, 1)], { publicAddress: wide }), [A, A, A, A, A], 'a 256-byte address and 256-byte userData: the largest ConnectRequest a valid token makes (624 bytes)');
  }
  // Traces outside the C9 domain are rejects.
  add('hs-reject-entropy-length', trace([token(0)], [srv(1, U, deliver)], { serverEntropy: fill(23, () => 0) }), 'reject', 'serverEntropy is 24 bytes per token');
  add('hs-reject-target', trace([token(0)], [cli(1, deliver)]), 'reject', 'a target with no client');
  add('hs-reject-public-address', trace([token(0)], [], { publicAddress: bytes() }), 'reject', 'publicAddress is 1..256 bytes');
  add('hs-reject-max-c2s', trace([token(0)], [], { maxC2S: 2 ** 20 + 1 }), 'reject', 'maxC2S is at most 2^20');
  return set;
}
