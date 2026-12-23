import { ByteWriter } from '../src/core/bytes.ts';
import { NetClient, type NetClientOptions } from '../src/net/client.ts';
import { PacketType } from '../src/net/packet.ts';
import { NetServer, type NetServerOptions } from '../src/net/server.ts';
import { SimNetwork } from '../src/net/simulated.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { randomKey } from '../src/security/crypto.ts';
import { issueConnectToken, type ConnectToken } from '../src/security/token.ts';
import { PROTOCOL_ID, SERVER_ADDRESS, SERVER_PUBLIC_ADDRESS } from '../examples/harness.ts';

/** Shared test rig: a NetServer on a SimNetwork whose every outgoing datagram is recorded. */

export interface Sent {
  to: string;
  bytes: Uint8Array;
}

/** Wraps a socket so every datagram it sends is recorded (and optionally rewritten or dropped). */
export function tapSend(inner: DatagramSocket, record: (to: string, d: Uint8Array) => Uint8Array | null = (_, d) => d): DatagramSocket {
  return {
    address: inner.address,
    send: (to, d) => {
      const out = record(to, d);
      if (out !== null) inner.send(to, out);
    },
    onReceive: (h) => inner.onReceive(h),
    close: () => inner.close(),
  };
}

export interface Rig {
  net: SimNetwork;
  server: NetServer;
  serverKey: Uint8Array;
  /** The server's socket: a test sends through it to forge datagrams from the server's address. */
  serverSocket: DatagramSocket;
  /** Every datagram the server sent, in order. */
  out: Sent[];
  clients: NetClient[];
}

export function rig(seed: number, options: Partial<NetServerOptions> = {}): Rig {
  const net = new SimNetwork(seed);
  const serverKey = randomKey();
  const out: Sent[] = [];
  const serverSocket = net.createSocket(SERVER_ADDRESS);
  const server = new NetServer({
    socket: tapSend(serverSocket, (to, d) => (out.push({ to, bytes: d.slice() }), d)),
    protocolId: PROTOCOL_ID,
    serverKey,
    now: () => net.now,
    unixNow: () => net.now,
    publicAddress: SERVER_PUBLIC_ADDRESS,
    ...options,
  });
  return { net, server, serverKey, serverSocket, out, clients: [] };
}

export function token(r: Rig, clientId: number, o: { address?: Uint8Array } = {}): ConnectToken {
  return issueConnectToken({ protocolId: PROTOCOL_ID, serverKey: r.serverKey, clientId, address: o.address ?? SERVER_PUBLIC_ADDRESS, nowMs: r.net.now, ttlSeconds: 30 });
}

export function client(r: Rig, socket: DatagramSocket, t: ConnectToken, o: Partial<NetClientOptions> = {}): NetClient {
  const c = new NetClient({ socket, token: t, now: () => r.net.now, serverAddress: SERVER_ADDRESS, ...o });
  r.clients.push(c);
  return c;
}

export function run(r: Rig, ms: number, step = 5): void {
  for (let t = 0; t < ms; t += step) {
    r.net.advance(step);
    r.server.update(r.net.now);
    for (const c of r.clients) c.update(r.net.now);
  }
}

export function connectRequest(t: ConnectToken): Uint8Array {
  return new ByteWriter(128).u8(PacketType.ConnectRequest).u32(t.protocolId).u32(t.expiresAt).bytes(t.nonce).varBytes(t.sealed).finish();
}

/** The u64 LE counter of a sealed datagram (below 2^53). */
export function counterOf(d: Uint8Array): number {
  const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
  return v.getUint32(5, true) * 0x100000000 + v.getUint32(1, true);
}

export const sentOfType = (r: Rig, type: number, to?: string): Sent[] => r.out.filter((s) => s.bytes[0] === type && (to === undefined || s.to === to));
