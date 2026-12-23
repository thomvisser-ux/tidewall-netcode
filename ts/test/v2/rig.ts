import assert from 'node:assert/strict';
import { NetClientV2, type NetClientV2Options } from '../../src/net/client-v2.ts';
import type { Admission, Admit, AdmitResponse } from '../../src/net/policy-v2.ts';
import { NetServerV2, type NetServerV2Options } from '../../src/net/server-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { TEST_PROTOCOL_ID_V2, parseSocketAddress, type Addr } from '../../src/net/wire-v2.ts';
import { EntropyError, type Entropy } from '../../src/security/entropy.ts';
import { testHooksOf, withTestHooks } from '../../src/security/test-seam.ts';
import { issueEntryWith, type ClientTokenV2, type IssuerEpochKey } from '../../src/security/token-v2.ts';

/** A connected pair on a SimNetwork, for tests that place packets by hand. */

export const SERVER = '10.0.0.1:5000';
export const CLIENT = '10.0.0.2:4000';
export const OTHER = '10.0.0.3:4000';
export const SERVER_ADDR: Addr[] = [parseSocketAddress(SERVER)];
export const UNIX0 = 1_000_000;

export class CountingEntropy implements Entropy {
  readonly draws: number[] = [];
  refuse = false;
  private n = 1;

  fill(out: Uint8Array): void {
    if (this.refuse) throw new EntropyError('refused');
    this.draws.push(out.length);
    for (let i = 0; i < out.length; i++) out[i] = this.n++ % 251 || 1;
  }
}

export class TestAdmission implements Admission {
  request: Admit = { admit: true };
  response: AdmitResponse = 'admit';

  atRequest(): Admit {
    return this.request;
  }

  atResponse(): AdmitResponse {
    return this.response;
  }

  connectionConfig(): { maxServerToClient: number; tickRate: number } {
    return { maxServerToClient: 1 << 16, tickRate: 60 };
  }
}

export interface Rig {
  net: SimNetwork;
  server: NetServerV2;
  admission: TestAdmission;
  entropy: CountingEntropy;
  epoch: IssuerEpochKey;
  sent: { to: string; data: Uint8Array }[];
  token(suite?: 1 | 2, player?: number): ClientTokenV2;
  client(over?: Partial<NetClientV2Options>, suite?: 1 | 2): NetClientV2;
  run(ms: number, ...clients: NetClientV2[]): void;
}

let tokens = 1;

export function rig(over: Partial<NetServerV2Options> = {}): Rig {
  const net = new SimNetwork(1);
  const epoch: IssuerEpochKey = { keyId: 7, key: new Uint8Array(32).fill(0x11), seals: 0 };
  const admission = new TestAdmission();
  const entropy = new CountingEntropy();
  const socket = net.createSocket(SERVER);
  const sent: Rig['sent'] = [];
  const send = socket.send.bind(socket);
  socket.send = (to, data): void => {
    sent.push({ to, data });
    send(to, data);
  };
  const server = new NetServerV2(withTestHooks({ socket, protocolId: TEST_PROTOCOL_ID_V2, addressSet: SERVER_ADDR, epochKeys: [{ keyId: epoch.key.length === 32 ? 7 : 0, key: epoch.key }], admission, now: () => net.now, unixNow: () => UNIX0 + net.now, protocolEntropy: entropy, policyEntropy: new CountingEntropy(), flushIntervalMs: 5, ...over }, testHooksOf(over)));
  const token = (suite: 1 | 2 = 2, player = 0xb2): ClientTokenV2 => {
    const n = tokens++;
    const { expiresAt, entry } = issueEntryWith({ protocolId: TEST_PROTOCOL_ID_V2, epoch, suite, addrSet: SERVER_ADDR, allocationId: new Uint8Array(16).fill(0xa1), playerId: new Uint8Array(32).fill(player), simId: new Uint8Array(32).fill(0xc3), userData: new Uint8Array([1]), nowMs: UNIX0 + net.now, ttlSeconds: 20 }, () => ({ nonce: new Uint8Array(12).fill(n & 0xff), kTok: new Uint8Array(32).fill(n & 0xff) }));
    return { protocolId: TEST_PROTOCOL_ID_V2, expiresAt, entries: [entry] };
  };
  const client = (o: Partial<NetClientV2Options> = {}, suite: 1 | 2 = 2): NetClientV2 => new NetClientV2(withTestHooks({ socket: o.socket ?? net.createSocket(CLIENT), token: token(suite), serverAddress: SERVER, now: () => net.now, protocolEntropy: new CountingEntropy(), maxServerToClient: 1 << 16, flushIntervalMs: 5, ...o }, testHooksOf(o)));
  const run = (ms: number, ...clients: NetClientV2[]): void => {
    const end = net.now + ms;
    while (net.now < end) {
      server.update(net.now);
      for (const c of clients) c.update(net.now);
      net.advance(Math.min(5, end - net.now));
    }
    server.update(net.now);
    for (const c of clients) c.update(net.now);
  };
  return { net, server, admission, entropy, epoch, sent, token, client, run };
}

/** The connection's server-side state, for the tests that read a budget or a challenge's bytes. */
export function serverConn(r: Rig): { unvalidated: { outstanding: Uint8Array[]; received: number; sent: number } | null; path: string } {
  const byId = (r.server as unknown as { byId: Map<number, { unvalidated: { outstanding: Uint8Array[]; received: number; sent: number } | null; path: string }> }).byId;
  const conn = [...byId.values()][0];
  assert.ok(conn !== undefined);
  return conn;
}

/** A connected client whose packets the test seals itself. */
export function connectedPair(r: Rig, over: Partial<NetClientV2Options> = {}): { c: NetClientV2; inject: (from: string, plain: Uint8Array, kind?: 'data' | 'disconnect', ecn?: 0 | 1 | 2 | 3) => string; seal: (plain: Uint8Array, kind?: 'data' | 'disconnect') => Uint8Array } {
  const c = r.client(over);
  c.connect();
  r.run(60, c);
  assert.equal(c.state, 'connected');
  const inner = c as unknown as { sealed: { seal: (k: string, p: Uint8Array, n: number, t: number, e: unknown) => Uint8Array }; testOnlyEndpoint(): { core: { takeCounter(): number } } };
  const seal = (plain: Uint8Array, kind: 'data' | 'disconnect' = 'data'): Uint8Array => {
    const e = inner.testOnlyEndpoint();
    return inner.sealed.seal(kind, plain, e.core.takeCounter(), r.net.now, e);
  };
  const inject = (from: string, plain: Uint8Array, kind: 'data' | 'disconnect' = 'data', ecn: 0 | 1 | 2 | 3 = 0): string => r.server.handleDatagram(from, seal(plain, kind), r.net.now, UNIX0 + r.net.now, ecn);
  return { c, inject, seal };
}

/** A plaintext of `datagram` bytes on the wire: an ack of nothing, a ping, then padding. */
export function pingOf(datagram: number): Uint8Array {
  const plain = new Uint8Array(datagram - 27);
  plain[6] = 4;
  if (plain.length > 7) plain[7] = 3;
  return plain;
}

/** A padded path response echoing `data`. */
export function pathResponse(data: Uint8Array): Uint8Array {
  const plain = new Uint8Array(1173);
  plain[6] = 6;
  plain.set(data, 7);
  plain[15] = 3;
  return plain;
}
