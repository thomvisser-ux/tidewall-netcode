import { createSocket } from 'node:dgram';
import { isIPv4, isIPv6 } from 'node:net';
import type { DatagramSocket } from './transport.ts';

/**
 * The driver's canonical address (SPEC §4.4): an IPv4-mapped IPv6 address (::ffff:a.b.c.d, in any
 * case) becomes plain IPv4, so a dual-stack listener names an IPv4 peer as an IPv4 socket would.
 */
export function formatAddress(host: string, port: number): string {
  const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i.exec(host);
  if (mapped !== null && isIPv4(mapped[1]!)) return `${mapped[1]}:${port}`;
  return isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
}

function parseAddress(address: string): { host: string; port: number } {
  const i = address.lastIndexOf(':');
  const host = address.slice(0, i).replace(/^\[|\]$/g, '');
  const port = Number(address.slice(i + 1));
  if (i <= 0 || !Number.isInteger(port) || port <= 0 || port > 65535) throw new RangeError(`bad address ${address}`);
  return { host, port };
}

/** Binds a UDP socket. Use host '::' for dual-stack IPv4/IPv6. */
export function bindUdp(host: string, port: number): Promise<DatagramSocket> {
  const socket = createSocket({ type: isIPv6(host) ? 'udp6' : 'udp4', reuseAddr: false });
  return new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, host, () => {
      socket.off('error', reject);
      const bound = socket.address();
      let handler: ((from: string, data: Uint8Array) => void) | undefined;
      socket.on('message', (msg, rinfo) => handler?.(formatAddress(rinfo.address, rinfo.port), new Uint8Array(msg)));
      // Datagram errors (e.g. ICMP unreachable) are per-packet; the protocol's timeouts handle them.
      socket.on('error', () => {});
      resolve({
        address: formatAddress(bound.address, bound.port),
        send(to, data) {
          const { host: h, port: p } = parseAddress(to);
          socket.send(data, p, h);
        },
        onReceive(h) {
          handler = h;
        },
        close() {
          socket.close();
        },
      });
    });
  });
}
