import type { DatagramSocket } from '../../ts/src/net/transport.ts';

/** A real socket made bad on purpose, both ways: a fixed delay with a fifth of jitter, and random loss. */
export function impaired(socket: DatagramSocket, o: { lagMs: number; lossPercent: number }): DatagramSocket {
  let closed = false;
  const later = (deliver: () => void): void => {
    if (Math.random() * 100 < o.lossPercent) return;
    setTimeout(() => {
      if (!closed) deliver();
    }, o.lagMs * (0.9 + Math.random() * 0.2));
  };
  return {
    address: socket.address,
    send: (to, data) => later(() => socket.send(to, data)),
    onReceive: (handler) => socket.onReceive((from, data) => later(() => handler(from, data))),
    close: () => {
      closed = true;
      socket.close();
    },
  };
}

/** Sends what is meant for `address` to `actual`, and shows its answers as coming from `address`. */
export function redirected(socket: DatagramSocket, address: string, actual: string): DatagramSocket {
  return {
    address: socket.address,
    send: (to, data) => socket.send(to === address ? actual : to, data),
    onReceive: (handler) => socket.onReceive((from, data) => handler(from === actual ? address : from, data)),
    close: () => socket.close(),
  };
}
