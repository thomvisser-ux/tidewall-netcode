/**
 * The only thing the stack needs from the OS: unreliable, unordered datagrams.
 * Implemented by UDP (udp.ts) in production and SimNetwork (simulated.ts) in tests.
 */
export interface DatagramSocket {
  readonly address: string;
  send(to: string, data: Uint8Array): void;
  onReceive(handler: (from: string, data: Uint8Array) => void): void;
  close(): void;
}

/** Conservative payload size that avoids IP fragmentation on IPv4 and IPv6 paths. */
export const DEFAULT_MTU = 1200;
